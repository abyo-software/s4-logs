//! Overlap-aware aggregation over one log group's manifests.
//!
//! A drain skips a window only when a manifest exists for exactly the same
//! `(start, end)` ([`crate::job`]), so re-draining a range with a different
//! `--window` writes a second set of manifests whose windows overlap the
//! first. Both sets hold the same CloudWatch events. Summing every manifest
//! counts that data twice; taking the last window's end as the coverage end
//! and comparing neighbours for gaps both assume the windows are disjoint.
//!
//! [`dedupe`] resolves this from what the manifests record:
//!
//! - **Coverage** is the union of every manifest window. Gaps are the holes
//!   between the union's intervals.
//! - **Counting.** Manifests are visited largest window first (ties: earlier
//!   start, then later `completed_at_ms`), and each claims its window. A
//!   manifest whose window does not touch anything already claimed is
//!   counted whole. Otherwise each of its objects is classified by the time
//!   range it records (`min_ts..=max_ts`):
//!   - entirely outside the claimed time: counted;
//!   - entirely inside it, and already-counted objects' time ranges span all
//!     of its time: a **probable duplicate**, excluded. This is a time-range
//!     match, not content evidence (a daily object spanning 00:00-23:59
//!     "covers" noon even if it holds no noon event), so any exclusion marks
//!     the totals as a lower bound;
//!   - entirely inside it, but no counted object covers any of its time (the
//!     earlier drain found nothing there, e.g. the events arrived later):
//!     counted;
//!   - entirely inside it, and counted objects cover only part of its time:
//!     unresolved (below);
//!   - partly inside: **unresolved**. The manifest does not say how the
//!     object's bytes split across the boundary, so the object is excluded
//!     and reported rather than prorated.
//! - **Storage** ([`Dedup::stored`]) is every distinct object version any
//!   manifest records (`data_key`, `crc32c`, `body_len`): duplicates still
//!   occupy S3 and are billed, and a key rewritten by a cross-grid re-drain is
//!   priced once per version (a versioned bucket keeps them all; on an
//!   unversioned bucket this overstates the S3 side).
//!
//! The manifests record per-object time ranges only (no per-stream ranges or
//! event ids), so duplicates are detected at object granularity, by time.
//! Events that one drain saw and the other did not (late arrivals,
//! retention expiry between the drains) inside a duplicate object are not
//! counted. Excluded data only ever lowers the counted CloudWatch side, so a
//! report built on [`Dedup::counted`] and [`Dedup::stored`] understates, never
//! overstates, savings.

use crate::manifest::{Manifest, ManifestObject};

/// What [`dedupe`] found for one log group.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dedup<'a> {
    /// Objects to count, each once.
    pub counted: Vec<&'a ManifestObject>,
    /// Every distinct object version (`data_key`, `crc32c`, `body_len`) any
    /// manifest records.
    pub stored: Vec<&'a ManifestObject>,
    /// Union of every manifest window, sorted, merged (`[start, end)`).
    pub coverage: Vec<(i64, i64)>,
    /// Manifests whose window overlaps a window counted before it.
    pub overlapping_windows: u64,
    /// Time covered by more than one manifest window, ms (each instant once).
    pub overlap_ms: u64,
    /// Objects excluded because already-counted objects cover their time.
    pub duplicate_objects: Vec<&'a ManifestObject>,
    /// Objects excluded because they straddle the boundary of already-counted
    /// time, so their duplicated share cannot be determined.
    pub unresolved_objects: Vec<&'a ManifestObject>,
}

impl Dedup<'_> {
    /// Holes between the coverage intervals.
    #[must_use]
    pub fn gaps(&self) -> u64 {
        self.coverage.len().saturating_sub(1) as u64
    }

    #[must_use]
    pub fn coverage_from_ms(&self) -> Option<i64> {
        self.coverage.first().map(|w| w.0)
    }

    #[must_use]
    pub fn coverage_to_ms(&self) -> Option<i64> {
        self.coverage.last().map(|w| w.1)
    }
}

/// Merge half-open intervals into a sorted, disjoint union. Empty or
/// inverted intervals are dropped; touching intervals are merged.
#[must_use]
pub fn union(intervals: impl IntoIterator<Item = (i64, i64)>) -> Vec<(i64, i64)> {
    let mut v: Vec<(i64, i64)> = intervals.into_iter().filter(|(s, e)| s < e).collect();
    v.sort_unstable();
    let mut out: Vec<(i64, i64)> = Vec::with_capacity(v.len());
    for (s, e) in v {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// Length of `[s, e)` ∩ `set` (`set` sorted and disjoint), ms.
fn intersection_ms(set: &[(i64, i64)], s: i64, e: i64) -> u64 {
    set.iter()
        .map(|&(a, b)| {
            let lo = a.max(s);
            let hi = b.min(e);
            if hi > lo { hi.abs_diff(lo) } else { 0 }
        })
        .fold(0u64, u64::saturating_add)
}

/// `[s, e)` ∩ `set` as intervals.
fn intersections(set: &[(i64, i64)], s: i64, e: i64) -> impl Iterator<Item = (i64, i64)> + '_ {
    set.iter()
        .map(move |&(a, b)| (a.max(s), b.min(e)))
        .filter(|(lo, hi)| hi > lo)
}

/// Whether `[s, e)` lies inside a single interval of `set`.
fn contained(set: &[(i64, i64)], s: i64, e: i64) -> bool {
    set.iter().any(|&(a, b)| a <= s && e <= b)
}

/// An object's records as a half-open range.
fn object_range(o: &ManifestObject) -> (i64, i64) {
    let s = o.min_ts.min(o.max_ts);
    (s, o.max_ts.max(s).saturating_add(1))
}

/// Deduplicate one log group's manifests (any order). See the module docs.
#[must_use]
pub fn dedupe<'a>(manifests: &[&'a Manifest]) -> Dedup<'a> {
    let mut order: Vec<&'a Manifest> = manifests.to_vec();
    order.sort_by(|a, b| {
        let la = a.window_end_ms.saturating_sub(a.window_start_ms);
        let lb = b.window_end_ms.saturating_sub(b.window_start_ms);
        lb.cmp(&la)
            .then(a.window_start_ms.cmp(&b.window_start_ms))
            .then(b.completed_at_ms.cmp(&a.completed_at_ms))
    });

    let mut out = Dedup {
        coverage: union(
            manifests
                .iter()
                .map(|m| (m.window_start_ms, m.window_end_ms)),
        ),
        ..Dedup::default()
    };
    // Every distinct (data_key, crc32c, body_len) a manifest records is a
    // version some drain PUT. A key rewritten by a cross-grid re-drain is
    // priced for each version: versioned buckets keep and bill them all. On
    // an unversioned bucket this overstates the S3 side, which can only
    // understate savings.
    let mut seen_versions: std::collections::BTreeSet<(&str, u32, u64)> =
        std::collections::BTreeSet::new();
    let mut claimed: Vec<(i64, i64)> = Vec::new();
    let mut counted_time: Vec<(i64, i64)> = Vec::new();
    let mut overlaps: Vec<(i64, i64)> = Vec::new();
    for m in order {
        let (ws, we) = (m.window_start_ms, m.window_end_ms);
        for o in &m.objects {
            if seen_versions.insert((o.data_key.as_str(), o.crc32c, o.body_len)) {
                out.stored.push(o);
            }
        }
        let overlap = intersection_ms(&claimed, ws, we);
        if overlap == 0 {
            out.counted.extend(m.objects.iter());
            counted_time = union(
                counted_time
                    .into_iter()
                    .chain(m.objects.iter().map(object_range)),
            );
        } else {
            out.overlapping_windows += 1;
            overlaps.extend(intersections(&claimed, ws, we));
            let mut newly: Vec<(i64, i64)> = Vec::new();
            for o in &m.objects {
                let (s, e) = object_range(o);
                if intersection_ms(&claimed, s, e) == 0 {
                    out.counted.push(o);
                    newly.push((s, e));
                } else if contained(&claimed, s, e) {
                    let covered = intersection_ms(&counted_time, s, e);
                    if covered == 0 {
                        // The claiming drain archived nothing at this time.
                        out.counted.push(o);
                        newly.push((s, e));
                    } else if covered == e.abs_diff(s) {
                        // Counted objects' ranges span the whole object.
                        out.duplicate_objects.push(o);
                    } else {
                        out.unresolved_objects.push(o);
                    }
                } else {
                    out.unresolved_objects.push(o);
                }
            }
            counted_time = union(counted_time.into_iter().chain(newly));
        }
        claimed = union(claimed.into_iter().chain(std::iter::once((ws, we))));
    }
    out.overlap_ms = union(overlaps)
        .iter()
        .map(|&(a, b)| b.abs_diff(a))
        .fold(0u64, u64::saturating_add);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const H: i64 = 3_600_000;

    fn obj(min_ts: i64, max_ts: i64, raw: u64) -> ManifestObject {
        ManifestObject {
            data_key: format!("k{min_ts}-{max_ts}-{raw}"),
            etag: None,
            crc32c: 0,
            body_len: raw / 10,
            raw_bytes: Some(raw),
            storage_class: None,
            record_count: 1,
            min_ts,
            max_ts,
        }
    }

    fn m(start: i64, end: i64, objects: Vec<ManifestObject>) -> Manifest {
        Manifest {
            version: 1,
            account: "a".into(),
            log_group: "/g".into(),
            window_start_ms: start,
            window_end_ms: end,
            record_count: objects.len() as u64,
            objects,
            completed_at_ms: 0,
            drain_version: "t".into(),
            reconciled_at_ms: None,
            reconciled_added: None,
        }
    }

    fn raw(objs: &[&ManifestObject]) -> u64 {
        objs.iter().filter_map(|o| o.raw_bytes).sum()
    }

    #[test]
    fn union_merges_overlapping_and_touching() {
        assert_eq!(
            union([(5, 6), (0, 3), (1, 2), (3, 4), (7, 7)]),
            vec![(0, 4), (5, 6)]
        );
    }

    #[test]
    fn contained_window_is_counted_once_and_coverage_is_the_union() {
        // [0,5h) + a later re-drain of [1h,2h): coverage 0..5h, the inner
        // window's object duplicates the outer one's hour-1 object.
        let outer = m(
            0,
            5 * H,
            (0..5).map(|i| obj(i * H, (i + 1) * H - 1, 10)).collect(),
        );
        let inner = m(
            H,
            2 * H,
            vec![ManifestObject {
                data_key: "hourly".into(),
                ..obj(H, 2 * H - 1, 10)
            }],
        );
        let d = dedupe(&[&inner, &outer]);
        assert_eq!(d.coverage, vec![(0, 5 * H)]);
        assert_eq!(d.coverage_to_ms(), Some(5 * H));
        assert_eq!(d.gaps(), 0);
        assert_eq!(raw(&d.counted), 50);
        assert_eq!(d.duplicate_objects.len(), 1);
        assert!(d.unresolved_objects.is_empty());
        assert_eq!(d.overlapping_windows, 1);
        assert_eq!(d.overlap_ms, H as u64);
        assert_eq!(d.stored.len(), 6, "the duplicate is still stored");
    }

    #[test]
    fn contained_object_is_counted_when_the_larger_window_had_nothing_there() {
        // A 24h window drained empty, then an hourly drain found a late event:
        // that event is not a duplicate of anything.
        let day = m(0, 24 * H, vec![]);
        let hour = m(H, 2 * H, vec![obj(H + 5, H + 5, 9)]);
        let d = dedupe(&[&hour, &day]);
        assert_eq!(raw(&d.counted), 9);
        assert!(d.duplicate_objects.is_empty());
    }

    #[test]
    fn partly_covered_contained_object_is_unresolved() {
        // Codex R2 (commercial): counted data at [0,1h) of a [0,10h) window
        // does not make an object spanning [0.5h,4h) a whole duplicate.
        let big = m(0, 10 * H, vec![obj(0, H - 1, 10)]);
        let small = m(0, 5 * H, vec![obj(H / 2, 4 * H, 7)]);
        let d = dedupe(&[&small, &big]);
        assert!(d.duplicate_objects.is_empty());
        assert_eq!(raw(&d.unresolved_objects), 7);
    }

    #[test]
    fn rewritten_key_is_priced_per_version() {
        // Same key PUT twice with different bodies (cross-grid overwrite on a
        // versioned bucket): both versions are billed.
        let mut a = obj(0, H - 1, 10);
        a.data_key = "same".into();
        let mut b = obj(0, H - 1, 20);
        b.data_key = "same".into();
        b.crc32c = 1;
        let day = m(0, 24 * H, vec![a]);
        let hour = m(0, H, vec![b]);
        let d = dedupe(&[&hour, &day]);
        assert_eq!(d.stored.len(), 2);
    }

    #[test]
    fn overlap_time_counts_each_instant_once() {
        let a = m(0, H, vec![]);
        let b = m(0, H, vec![]);
        let c = m(0, H, vec![]);
        let d = dedupe(&[&a, &b, &c]);
        assert_eq!(d.overlapping_windows, 2);
        assert_eq!(d.overlap_ms, H as u64);
    }

    #[test]
    fn gaps_are_computed_on_the_union() {
        let a = m(0, 3 * H, vec![]);
        let b = m(H, 2 * H, vec![]);
        let c = m(5 * H / 2, 3 * H, vec![]);
        let d = dedupe(&[&a, &b, &c]);
        assert_eq!(d.gaps(), 0);
        let e = m(4 * H, 5 * H, vec![]);
        assert_eq!(dedupe(&[&a, &b, &c, &e]).gaps(), 1);
    }

    #[test]
    fn partial_overlap_excludes_duplicates_and_flags_straddlers() {
        // [0,3h) then [2h,5h). The second window's objects: [2h,3h) is a
        // duplicate, [3h,5h) is new, and one object spanning 2.5h..3.5h cannot
        // be split.
        let a = m(0, 3 * H, vec![obj(0, 3 * H - 1, 30)]);
        let b = m(
            2 * H,
            5 * H,
            vec![
                obj(2 * H, 3 * H - 1, 10),
                obj(3 * H, 5 * H - 1, 20),
                obj(5 * H / 2, 7 * H / 2, 7),
            ],
        );
        let d = dedupe(&[&a, &b]);
        assert_eq!(raw(&d.counted), 50);
        assert_eq!(raw(&d.duplicate_objects), 10);
        assert_eq!(raw(&d.unresolved_objects), 7);
        assert_eq!(d.coverage, vec![(0, 5 * H)]);
        assert_eq!(d.overlap_ms, H as u64);
    }

    #[test]
    fn disjoint_windows_are_counted_whole() {
        // Object timestamps outside their window (legacy fixtures) do not
        // matter when nothing overlaps.
        let a = m(0, H, vec![obj(0, 1, 1)]);
        let b = m(H, 2 * H, vec![obj(5, 6, 2)]);
        let d = dedupe(&[&a, &b]);
        assert_eq!(raw(&d.counted), 3);
        assert_eq!(d.overlapping_windows, 0);
    }
}
