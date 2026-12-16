//! `s4logs audit-archive` — read-only check for archives damaged by a
//! re-drain on a different `--window` grid (CHANGELOG, Unreleased).
//!
//! Data objects are named `{window_start_ms}-{seq}` without the window end,
//! so before the overlap refusal a drain / reconcile / follow on another
//! `--window` over an archived range wrote over the other window's objects
//! while that window's manifest kept claiming them. This command finds:
//!
//! - manifests whose windows overlap without being equal (another grid);
//! - data objects whose key more than one of those windows could have
//!   written (same window start), with each manifest's recorded ETag
//!   against the object's current ETag (a mismatch = overwritten);
//! - other objects those manifests claim that are missing or changed;
//! - the bucket's versioning status, and how many versions each such key
//!   has (with the version that still holds each manifest's recorded ETag).
//!
//! S3 reads only — `ListObjectsV2`, `GetObject` (manifests),
//! `GetBucketVersioning`, `ListObjectVersions` — and no CloudWatch call.
//! Exit 0 when clean, 4 ([`crate::cli::EXIT_AUDIT_FINDINGS`]) when anything
//! was found, 1 on errors.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use s4logs_core::layout::{MANIFEST_SEG, data_group_prefix, norm_prefix};
use s4logs_drain::{
    GroupSelector, Manifest, Window, format_window_len, parse_manifest_key_log_group,
    parse_manifest_key_window,
};
use serde::Serialize;

use crate::aws;
use crate::cli::{AuditArchiveArgs, AuditFindings, GlobalArgs, ReportOutput, UsageError};
use crate::timearg::fmt_ts;

/// One manifest key under the scanned prefix.
#[derive(Debug, Clone)]
struct ManifestRef {
    key: String,
    window: Window,
}

/// Current object (from `ListObjectsV2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObjectInfo {
    pub etag: String,
    pub size: i64,
}

/// One version of a key (from `ListObjectVersions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VersionInfo {
    pub version_id: String,
    /// Normalized (no quotes); empty for delete markers.
    pub etag: String,
    /// Object size, bytes (0 for delete markers).
    pub size: i64,
    pub is_latest: bool,
    pub delete_marker: bool,
}

/// What one manifest says about one data key, against the bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimStatus {
    /// The object's current ETag is the one this manifest recorded.
    Current,
    /// The object exists with another ETag: this manifest's data at this
    /// key was overwritten.
    Overwritten,
    /// The object is gone.
    Missing,
    /// The manifest recorded no ETag, or could not be read.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Claim {
    pub window_start_ms: i64,
    pub window_end_ms: i64,
    pub recorded_etag: Option<String>,
    pub status: ClaimStatus,
    /// Version id that still holds `recorded_etag`, for an `OVERWRITTEN` /
    /// `MISSING` claim (versioned buckets).
    pub recoverable_version_id: Option<String>,
    /// Version id holding `recorded_etag`, whatever the status: lets the
    /// bytes of every window be quarantined before anything is restored.
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyAudit {
    pub key: String,
    pub current_etag: Option<String>,
    /// Manifest windows that start where this key's name starts (the
    /// windows that could have written it) — or, for `changed_objects`, the
    /// manifests that claim it.
    pub claims: Vec<Claim>,
    /// Versions of the key, delete markers included; `None` when versions
    /// were not listed (bucket never versioned).
    pub versions: Option<usize>,
}

/// A connected set of overlapping manifest windows with more than one
/// extent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OverlapCluster {
    pub start_ms: i64,
    pub end_ms: i64,
    /// window length (ms) → number of manifests of that length.
    pub windows_by_length_ms: BTreeMap<i64, usize>,
    /// Every pair of manifest windows in the cluster that overlap without
    /// being equal: `[[start, end], [start, end]]`.
    pub overlapping_pairs: Vec<[[i64; 2]; 2]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupAudit {
    pub account: String,
    pub log_group: String,
    pub manifests: usize,
    pub unreadable_manifests: Vec<String>,
    pub overlap_clusters: Vec<OverlapCluster>,
    /// Keys more than one window could have written (same window start).
    pub multi_window_keys: Vec<KeyAudit>,
    /// Other objects claimed by manifests in an overlap cluster that are
    /// missing or whose ETag no longer matches.
    pub changed_objects: Vec<KeyAudit>,
    /// Every readable manifest with every object it claims (current ETag,
    /// claim status, version id): the complete inventory to quarantine
    /// from before a repair.
    pub manifest_inventory: Vec<ManifestInventory>,
    /// Why the repair in docs/archive-overwrite-recovery.md must not start
    /// (empty = the preconditions hold).
    pub repair_blockers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestInventory {
    pub window_start_ms: i64,
    pub window_end_ms: i64,
    /// Whether this window is a window of the `--keep-window` grid (UTC
    /// aligned, cut at day boundaries, exactly as drain builds it); `None`
    /// without `--keep-window`. A window shared by both grids is `true`.
    pub on_kept_grid: Option<bool>,
    /// Whether this manifest lies inside an overlap cluster (the damaged
    /// range). Repairs act only on these.
    pub in_overlap: bool,
    pub objects: Vec<InventoryObject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InventoryObject {
    pub key: String,
    pub current_etag: Option<String>,
    /// As recorded by the manifest (verify copies by these when the ETag is
    /// not an MD5, e.g. SSE-KMS / SSE-C).
    pub body_len: u64,
    pub crc32c: u32,
    pub storage_class: Option<String>,
    /// The claim is `overwritten` or `missing`: the object must be restored
    /// from `claim.recoverable_version_id` if this manifest is kept.
    pub needs_restore: bool,
    pub claim: Claim,
}

impl GroupAudit {
    fn affected(&self) -> bool {
        !self.overlap_clusters.is_empty()
            || self.multi_window_keys.iter().any(key_damaged)
            || !self.changed_objects.is_empty()
            || !self.unreadable_manifests.is_empty()
    }
}

fn key_damaged(k: &KeyAudit) -> bool {
    k.claims
        .iter()
        .any(|c| matches!(c.status, ClaimStatus::Overwritten | ClaimStatus::Missing))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditReport {
    pub bucket: String,
    pub prefix: String,
    /// `Enabled`, `Suspended`, `NeverEnabled` or `Unknown (...)`.
    pub versioning: String,
    pub groups_scanned: usize,
    pub groups: Vec<GroupAudit>,
    /// Keys under the manifest prefix that do not parse as
    /// `…/account=…/loggroup=…/window=<start>-<end>.json` (not audited, so
    /// reported as findings).
    pub unparsed_manifest_keys: Vec<String>,
    /// Manifest keys whose latest version is a delete marker (versioned
    /// buckets): a deleted manifest can hide an overwrite, so it is a
    /// finding. An unversioned bucket cannot show deleted manifests.
    pub deleted_manifest_keys: Vec<String>,
    /// Claims made by older versions of a current manifest that the current
    /// version no longer makes (versioned buckets; see [`history_conflicts`]).
    pub manifest_history_conflicts: Vec<String>,
}

impl AuditReport {
    fn has_findings(&self) -> bool {
        self.affected_groups().next().is_some()
            || !self.unparsed_manifest_keys.is_empty()
            || !self.deleted_manifest_keys.is_empty()
            || !self.manifest_history_conflicts.is_empty()
    }

    fn affected_groups(&self) -> impl Iterator<Item = &GroupAudit> {
        self.groups.iter().filter(|g| g.affected())
    }
}

fn norm_etag(e: &str) -> String {
    e.trim().trim_matches('"').to_owned()
}

/// Window start encoded in a data object basename (`{start}-…jsonl.zst`).
fn key_window_start(key: &str) -> Option<i64> {
    let base = key.rsplit('/').next()?;
    base.split_once('-')?.0.parse().ok()
}

/// Overlap clusters (sort + sweep, like the retention gate): connected sets
/// of windows that overlap, kept when they hold more than one extent.
pub fn overlap_clusters(windows: &[Window]) -> Vec<OverlapCluster> {
    let mut ws: Vec<Window> = windows.to_vec();
    ws.sort_unstable();
    ws.dedup();
    let mut out = Vec::new();
    let mut cluster: Vec<Window> = Vec::new();
    let mut max_end = i64::MIN;
    let flush = |cluster: &mut Vec<Window>, out: &mut Vec<OverlapCluster>| {
        if cluster.len() > 1 {
            let mut by_len = BTreeMap::new();
            for w in cluster.iter() {
                *by_len.entry(w.end_ms - w.start_ms).or_insert(0) += 1;
            }
            let mut pairs = Vec::new();
            for (i, a) in cluster.iter().enumerate() {
                for b in &cluster[i + 1..] {
                    if a.start_ms < b.end_ms && b.start_ms < a.end_ms && a != b {
                        pairs.push([[a.start_ms, a.end_ms], [b.start_ms, b.end_ms]]);
                    }
                }
            }
            out.push(OverlapCluster {
                start_ms: cluster.iter().map(|w| w.start_ms).min().unwrap_or(0),
                end_ms: cluster.iter().map(|w| w.end_ms).max().unwrap_or(0),
                windows_by_length_ms: by_len,
                overlapping_pairs: pairs,
            });
        }
        cluster.clear();
    };
    for w in ws {
        if !cluster.is_empty() && w.start_ms >= max_end {
            flush(&mut cluster, &mut out);
        }
        max_end = if cluster.is_empty() {
            w.end_ms
        } else {
            max_end.max(w.end_ms)
        };
        cluster.push(w);
    }
    flush(&mut cluster, &mut out);
    out
}

/// Inputs of one group's analysis (everything already read from S3).
pub struct GroupInputs<'a> {
    pub account: &'a str,
    pub log_group: &'a str,
    /// Every manifest window of the group with its decoded manifest (`None`
    /// = not fetched because outside any overlap cluster, or unreadable).
    pub manifests: &'a [(Window, Option<Manifest>)],
    pub unreadable_manifests: Vec<String>,
    /// Current data objects of the group, by full key.
    pub objects: &'a BTreeMap<String, ObjectInfo>,
    /// Versions by full key; `None` = versions not listed.
    pub versions: Option<&'a BTreeMap<String, Vec<VersionInfo>>>,
    /// `--keep-window`, for `on_kept_grid`.
    pub keep_window_ms: Option<i64>,
    /// Bucket versioning is `Enabled`.
    pub versioning_enabled: bool,
}

fn claim(
    window: Window,
    recorded: Option<String>,
    recorded_len: Option<u64>,
    current: Option<&ObjectInfo>,
    versions: Option<&Vec<VersionInfo>>,
) -> Claim {
    // Current only when both the ETag and the size match the manifest.
    let size_ok = |cur: &ObjectInfo| {
        recorded_len.is_none_or(|l| u64::try_from(cur.size).is_ok_and(|s| s == l))
    };
    let status = match (&recorded, current) {
        (None, _) => ClaimStatus::Unknown,
        (Some(_), None) => ClaimStatus::Missing,
        (Some(r), Some(cur)) if *r == cur.etag && size_ok(cur) => ClaimStatus::Current,
        (Some(_), Some(_)) => ClaimStatus::Overwritten,
    };
    let version_id = match (&recorded, versions) {
        (Some(r), Some(vs)) => vs
            .iter()
            .find(|v| {
                !v.delete_marker
                    && v.etag == *r
                    && recorded_len.is_none_or(|l| u64::try_from(v.size).is_ok_and(|s| s == l))
            })
            .map(|v| v.version_id.clone()),
        _ => None,
    };
    let recoverable_version_id = match status {
        ClaimStatus::Overwritten | ClaimStatus::Missing => version_id.clone(),
        _ => None,
    };
    Claim {
        window_start_ms: window.start_ms,
        window_end_ms: window.end_ms,
        recorded_etag: recorded,
        status,
        recoverable_version_id,
        version_id,
    }
}

/// Pure analysis of one group (unit-tested).
pub fn analyze_group(inp: GroupInputs<'_>) -> GroupAudit {
    let windows: Vec<Window> = inp.manifests.iter().map(|(w, _)| *w).collect();
    let clusters = overlap_clusters(&windows);

    // key → (window → recorded etag) for manifests in a cluster.
    let mut claimed: BTreeMap<String, BTreeMap<Window, Option<String>>> = BTreeMap::new();
    // Every manifest's recorded ETags are checked: an overwrite stays
    // visible after the other grid's manifests were removed.
    let mut claimed_len: BTreeMap<(String, Window), u64> = BTreeMap::new();
    for (w, m) in inp.manifests {
        if let Some(m) = m {
            for o in &m.objects {
                claimed_len.insert((o.data_key.clone(), *w), o.body_len);
                claimed.entry(o.data_key.clone()).or_default().insert(
                    *w,
                    o.etag.as_deref().map(norm_etag).filter(|e| !e.is_empty()),
                );
            }
        }
    }

    // Window starts shared by manifests of different extents.
    let mut by_start: BTreeMap<i64, BTreeSet<Window>> = BTreeMap::new();
    for w in &windows {
        by_start.entry(w.start_ms).or_default().insert(*w);
    }
    let shared: BTreeMap<i64, BTreeSet<Window>> = by_start
        .into_iter()
        .filter(|(_, ws)| ws.len() > 1)
        .collect();

    let versions_of = |key: &str| inp.versions.and_then(|v| v.get(key));
    let mut multi_window_keys = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut candidate_keys: BTreeSet<String> = inp.objects.keys().cloned().collect();
    candidate_keys.extend(claimed.keys().cloned());
    for key in &candidate_keys {
        let Some(start) = key_window_start(key) else {
            continue;
        };
        let Some(ws) = shared.get(&start) else {
            continue;
        };
        let current = inp.objects.get(key);
        let claims = ws
            .iter()
            .map(|w| {
                // A window that could have written the key but whose manifest
                // does not list it (or recorded no ETag) is `Unknown`.
                let recorded = claimed.get(key).and_then(|c| c.get(w)).cloned().flatten();
                let len = claimed_len.get(&(key.clone(), *w)).copied();
                claim(*w, recorded, len, current, versions_of(key))
            })
            .collect();
        multi_window_keys.push(KeyAudit {
            key: key.clone(),
            current_etag: current.map(|o| o.etag.clone()),
            claims,
            versions: inp.versions.map(|v| v.get(key).map_or(0, Vec::len)),
        });
        seen.insert(key.clone());
    }

    let mut changed_objects = Vec::new();
    for (key, by_window) in &claimed {
        if seen.contains(key) {
            continue;
        }
        let current = inp.objects.get(key);
        let claims: Vec<Claim> = by_window
            .iter()
            .map(|(w, r)| {
                let len = claimed_len.get(&(key.clone(), *w)).copied();
                claim(*w, r.clone(), len, current, versions_of(key))
            })
            .collect();
        // `Unknown` here = the manifest recorded no ETag: unverifiable, so
        // reported (never silently clean).
        if claims.iter().any(|c| {
            matches!(
                c.status,
                ClaimStatus::Overwritten | ClaimStatus::Missing | ClaimStatus::Unknown
            )
        }) {
            changed_objects.push(KeyAudit {
                key: key.clone(),
                current_etag: current.map(|o| o.etag.clone()),
                claims,
                versions: inp.versions.map(|v| v.get(key).map_or(0, Vec::len)),
            });
        }
    }

    let manifest_inventory = inp
        .manifests
        .iter()
        .filter_map(|(w, m)| m.as_ref().map(|m| (w, m)))
        .map(|(w, m)| ManifestInventory {
            window_start_ms: w.start_ms,
            window_end_ms: w.end_ms,
            on_kept_grid: inp.keep_window_ms.map(|k| on_grid(w, k)),
            in_overlap: clusters
                .iter()
                .any(|c| c.start_ms <= w.start_ms && w.end_ms <= c.end_ms),
            objects: m
                .objects
                .iter()
                .map(|o| {
                    let current = inp.objects.get(&o.data_key);
                    let recorded = o.etag.as_deref().map(norm_etag).filter(|e| !e.is_empty());
                    InventoryObject {
                        key: o.data_key.clone(),
                        current_etag: current.map(|c| c.etag.clone()),
                        body_len: o.body_len,
                        crc32c: o.crc32c,
                        storage_class: o.storage_class.clone(),
                        needs_restore: false,
                        claim: claim(
                            *w,
                            recorded,
                            Some(o.body_len),
                            current,
                            versions_of(&o.data_key),
                        ),
                    }
                })
                .collect(),
        })
        .collect::<Vec<ManifestInventory>>();
    let mut manifest_inventory = manifest_inventory;
    for inv in &mut manifest_inventory {
        for o in &mut inv.objects {
            o.needs_restore = matches!(
                o.claim.status,
                ClaimStatus::Overwritten | ClaimStatus::Missing
            );
        }
    }

    let mut repair_blockers = Vec::new();
    if !inp.versioning_enabled {
        repair_blockers.push("bucket versioning is not Enabled".to_owned());
    }
    if !inp.unreadable_manifests.is_empty() {
        repair_blockers.push(format!(
            "{} unreadable or mismatched manifest(s)",
            inp.unreadable_manifests.len()
        ));
    }
    match inp.keep_window_ms {
        None => repair_blockers
            .push("no --keep-window given: manifests are not classified by grid".to_owned()),
        Some(k) => {
            // The kept grid must fully cover every damaged range, or there is
            // no complete copy to keep.
            // Damaged ranges: the overlap clusters plus every manifest with an
            // overwritten or missing claim (its overwriting manifest may be
            // gone, leaving no cluster).
            let mut ranges: Vec<(i64, i64)> =
                clusters.iter().map(|c| (c.start_ms, c.end_ms)).collect();
            for inv in &manifest_inventory {
                if inv.objects.iter().any(|o| o.needs_restore) {
                    ranges.push((inv.window_start_ms, inv.window_end_ms));
                }
            }
            for c in ranges
                .iter()
                .map(|&(start_ms, end_ms)| Window { start_ms, end_ms })
            {
                // Every kept-grid window that overlaps the range counts, not
                // only those inside it: a damaged off-grid window (for
                // example an hourly window whose object now holds the
                // restored daily bytes) lies inside a larger kept window.
                // The union of those windows must cover the whole range.
                let kept: Vec<Window> = windows
                    .iter()
                    .filter(|w| w.start_ms < c.end_ms && c.start_ms < w.end_ms && on_grid(w, k))
                    .copied()
                    .collect();
                let covered =
                    s4logs_drain::coverage_union(kept.iter().map(|w| (w.start_ms, w.end_ms)));
                let full = covered
                    .iter()
                    .any(|&(s, e)| s <= c.start_ms && e >= c.end_ms);
                if !full {
                    repair_blockers.push(format!(
                        "the --keep-window grid does not cover the whole damaged range {}-{}",
                        c.start_ms, c.end_ms
                    ));
                }
            }
        }
    }
    for inv in &manifest_inventory {
        for o in &inv.objects {
            if o.claim.version_id.is_none() {
                repair_blockers.push(format!(
                    "no object version holds the recorded bytes of {} (window {}-{})",
                    o.key, inv.window_start_ms, inv.window_end_ms
                ));
            }
        }
    }

    GroupAudit {
        account: inp.account.to_owned(),
        log_group: inp.log_group.to_owned(),
        manifests: inp.manifests.len(),
        unreadable_manifests: inp.unreadable_manifests,
        overlap_clusters: clusters,
        multi_window_keys,
        changed_objects,
        manifest_inventory,
        repair_blockers,
    }
}

/// Whether `w` is a window of the `keep_ms` grid exactly as drain builds it
/// (UTC aligned, cut at day boundaries).
fn on_grid(w: &Window, keep_ms: i64) -> bool {
    s4logs_drain::windows(w.start_ms, w.end_ms, keep_ms).is_ok_and(|ws| ws == vec![*w])
}

/// Internal contradictions of a decoded manifest (pure; unit-tested). Any
/// problem makes the manifest unverifiable: duplicate data keys would mask
/// each other in the analysis, and a record total that does not match its
/// objects means the object list cannot be trusted.
/// Claims of older versions of a manifest key that the current manifest no
/// longer makes: a data key it no longer lists, or lists with another ETag.
/// Reconcile only adds objects and the drain never rewrites a valid
/// manifest's claims, so any such difference means the window was archived
/// again over earlier data (for example a pre-fix release re-draining over
/// an unreadable manifest after CloudWatch had expired part of the window).
/// Older versions that cannot be verified are reported by [`older_version`].
pub fn history_conflicts(
    manifest_key: &str,
    current: &Manifest,
    older: &[(String, Manifest)],
) -> Vec<String> {
    // A claim is the recorded (ETag, length, CRC32C) of a data key.
    type Claim = (Option<String>, u64, u32);
    let claim = |o: &s4logs_drain::ManifestObject| -> Claim {
        (o.etag.as_deref().map(norm_etag), o.body_len, o.crc32c)
    };
    let show = |c: &Claim| {
        format!(
            "ETag {} length {} crc32c {}",
            c.0.as_deref().unwrap_or("none"),
            c.1,
            c.2
        )
    };
    let now: BTreeMap<&str, Claim> = current
        .objects
        .iter()
        .map(|o| (o.data_key.as_str(), claim(o)))
        .collect();
    let mut out = Vec::new();
    for (vid, m) in older {
        for o in &m.objects {
            let was = claim(o);
            match now.get(o.data_key.as_str()) {
                None => out.push(format!(
                    "{manifest_key} version {vid} claimed {} ({}), which the current manifest \
                     no longer claims",
                    o.data_key,
                    show(&was)
                )),
                Some(cur) if *cur != was => out.push(format!(
                    "{manifest_key} version {vid} claimed {} with {}; the current manifest \
                     records {}",
                    o.data_key,
                    show(&was),
                    show(cur)
                )),
                Some(_) => {}
            }
        }
    }
    out
}

/// Decode one older version of the manifest at `manifest_key` for
/// [`history_conflicts`]. A version that does not decode, belongs to another
/// account / group / window, or is internally inconsistent cannot be
/// verified, which is itself a finding (Codex R18): `Err(finding)`.
pub fn older_version(
    current: &Manifest,
    data_prefix: &str,
    manifest_key: &str,
    version_id: &str,
    body: &[u8],
) -> Result<Manifest, String> {
    let fail =
        |why: String| format!("{manifest_key} version {version_id} cannot be verified ({why})");
    let m = Manifest::from_json_bytes(body).map_err(|e| fail(e.to_string()))?;
    if m.account != current.account
        || m.log_group != current.log_group
        || m.window_start_ms != current.window_start_ms
        || m.window_end_ms != current.window_end_ms
    {
        return Err(fail("contents do not match the key".to_owned()));
    }
    let problems = manifest_problems(&m, data_prefix);
    if !problems.is_empty() {
        return Err(fail(problems.join("; ")));
    }
    Ok(m)
}

pub fn manifest_problems(m: &Manifest, data_prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut keys = BTreeSet::new();
    for o in &m.objects {
        if !keys.insert(o.data_key.as_str()) {
            out.push(format!("duplicate data_key {}", o.data_key));
        }
        // The key must belong to this group and be named after this
        // window's start (`{start}-…` base or reconcile name).
        let rest = o.data_key.strip_prefix(data_prefix);
        let well_formed = rest.is_some_and(|r| {
            let mut parts = r.split('/');
            let want = format!(
                "dt={}",
                s4logs_core::layout::date_from_ts_ms(m.window_start_ms)
            );
            let dt = parts.next() == Some(want.as_str());
            let file = parts.next();
            dt && parts.next().is_none()
                && file.is_some_and(|f| f.ends_with(".jsonl.zst"))
                && key_window_start(&o.data_key) == Some(m.window_start_ms)
        });
        if !well_formed {
            out.push(format!(
                "data_key {} is not an object of this group named after window start {}",
                o.data_key, m.window_start_ms
            ));
        }
        if o.min_ts > o.max_ts || o.min_ts < m.window_start_ms || o.max_ts >= m.window_end_ms {
            out.push(format!(
                "object {} time range {}..={} is outside the window",
                o.data_key, o.min_ts, o.max_ts
            ));
        }
        if o.body_len == 0 || o.raw_bytes == Some(0) {
            out.push(format!("object {} records an empty body", o.data_key));
        }
        if o.record_count == 0 {
            out.push(format!("object {} has no records", o.data_key));
        }
    }
    let sum = m
        .objects
        .iter()
        .try_fold(0u64, |acc, o| acc.checked_add(o.record_count));
    if sum != Some(m.record_count) {
        out.push(format!(
            "record_count {} does not match the objects ({sum:?})",
            m.record_count
        ));
    }
    if m.window_end_ms <= m.window_start_ms {
        out.push("empty or inverted window".to_owned());
    }
    out
}

/// Human rendering (pure; unit-tested).
pub fn report_lines(r: &AuditReport) -> Vec<String> {
    let mut l = vec![
        format!(
            "Archive audit: s3://{}/{} ({} log group(s) with manifests)",
            r.bucket, r.prefix, r.groups_scanned
        ),
        format!("  bucket versioning: {}", r.versioning),
    ];
    let affected: Vec<&GroupAudit> = r.affected_groups().collect();
    if !r.unparsed_manifest_keys.is_empty() {
        l.push(format!(
            "  UNPARSEABLE KEYS under the manifest prefix (not audited): {}",
            r.unparsed_manifest_keys.len()
        ));
        for k in &r.unparsed_manifest_keys {
            l.push(format!("    {k}"));
        }
    }
    if !r.deleted_manifest_keys.is_empty() {
        l.push(format!(
            "  DELETED MANIFESTS (a delete marker in the version history, latest or not: \
             deleted, or deleted and written again; their windows may hide an overwrite, \
             inspect the previous versions): {}",
            r.deleted_manifest_keys.len()
        ));
        for k in &r.deleted_manifest_keys {
            l.push(format!("    {k}"));
        }
    }
    if !r.manifest_history_conflicts.is_empty() {
        l.push(format!(
            "  MANIFEST HISTORY (an older version of a current manifest claimed data the \
             current one no longer claims: the window was archived again over earlier data; \
             the earlier bytes may be in older object versions): {}",
            r.manifest_history_conflicts.len()
        ));
        for c in &r.manifest_history_conflicts {
            l.push(format!("    {c}"));
        }
    }
    if affected.is_empty()
        && r.unparsed_manifest_keys.is_empty()
        && r.deleted_manifest_keys.is_empty()
        && r.manifest_history_conflicts.is_empty()
    {
        l.push("  clean: no overlapping manifest windows and no overwritten objects".to_owned());
        return l;
    }
    let mut overwritten = 0usize;
    let mut recoverable = 0usize;
    for g in &affected {
        l.push(format!(
            "Log group {:?} (account {}): {} manifest(s)",
            g.log_group, g.account, g.manifests
        ));
        if !g.overlap_clusters.is_empty() {
            l.push(format!(
                "  OVERLAPPING MANIFEST WINDOWS (different --window grids): {} range(s)",
                g.overlap_clusters.len()
            ));
            for c in &g.overlap_clusters {
                let lens: Vec<String> = c
                    .windows_by_length_ms
                    .iter()
                    .rev()
                    .map(|(len, n)| format!("{n} x {}", format_window_len(*len)))
                    .collect();
                l.push(format!(
                    "    {} .. {}: {} ({} overlapping pair(s))",
                    fmt_ts(c.start_ms),
                    fmt_ts(c.end_ms),
                    lens.join(", "),
                    c.overlapping_pairs.len()
                ));
            }
        }
        let render = |title: &str, keys: &[KeyAudit], l: &mut Vec<String>| {
            if keys.is_empty() {
                return;
            }
            l.push(format!("  {title}: {}", keys.len()));
            for k in keys {
                let versions = k
                    .versions
                    .map_or(String::new(), |n| format!(", {n} version(s)"));
                l.push(format!(
                    "    {} (current etag {}{versions})",
                    k.key,
                    k.current_etag.as_deref().unwrap_or("-")
                ));
                for c in &k.claims {
                    let status = match c.status {
                        ClaimStatus::Current => "current".to_owned(),
                        ClaimStatus::Overwritten => "OVERWRITTEN".to_owned(),
                        ClaimStatus::Missing => "MISSING".to_owned(),
                        ClaimStatus::Unknown => "UNVERIFIABLE (not listed by this manifest, \
                                                 or no recorded etag)"
                            .to_owned(),
                    };
                    let rec = match (&c.status, &c.recoverable_version_id) {
                        (ClaimStatus::Overwritten | ClaimStatus::Missing, Some(v))
                            if r.versioning != "Enabled" =>
                        {
                            format!(
                                " — version {v} still holds it, but bucket versioning is {}: \
                                 enable versioning before restoring (a PUT on a suspended \
                                 bucket replaces the current null version); see \
                                 docs/archive-overwrite-recovery.md",
                                r.versioning
                            )
                        }
                        (ClaimStatus::Overwritten | ClaimStatus::Missing, Some(v)) => {
                            format!(
                                " — recoverable from version {v} (restore with the version's \
                                 storage class and encryption settings: \
                                 docs/archive-overwrite-recovery.md)"
                            )
                        }
                        (ClaimStatus::Overwritten | ClaimStatus::Missing, None) => {
                            if k.versions.is_some() {
                                " — no version with that etag: not recoverable from S3".to_owned()
                            } else {
                                " — bucket not versioned: not recoverable from S3".to_owned()
                            }
                        }
                        _ => String::new(),
                    };
                    l.push(format!(
                        "      window {} .. {} ({}): etag {} {status}{rec}",
                        fmt_ts(c.window_start_ms),
                        fmt_ts(c.window_end_ms),
                        format_window_len(c.window_end_ms - c.window_start_ms),
                        c.recorded_etag.as_deref().unwrap_or("-"),
                    ));
                }
            }
        };
        render(
            "OBJECTS MORE THAN ONE WINDOW COULD HAVE WRITTEN",
            &g.multi_window_keys,
            &mut l,
        );
        render(
            "OTHER MISSING / CHANGED / UNVERIFIABLE OBJECTS claimed by manifests",
            &g.changed_objects,
            &mut l,
        );
        for k in g.multi_window_keys.iter().chain(&g.changed_objects) {
            for c in &k.claims {
                if matches!(c.status, ClaimStatus::Overwritten | ClaimStatus::Missing) {
                    overwritten += 1;
                    if c.recoverable_version_id.is_some() {
                        recoverable += 1;
                    }
                }
            }
        }
        if g.repair_blockers.is_empty() {
            let off = g
                .manifest_inventory
                .iter()
                .filter(|m| m.on_kept_grid == Some(false))
                .count();
            l.push(format!(
                "  repair preconditions hold; {off} manifest(s) are off the --keep-window grid \
                 (see --output json manifest_inventory)"
            ));
        } else {
            l.push(format!(
                "  repair blocked ({}): {}",
                g.repair_blockers.len(),
                g.repair_blockers
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        if !g.unreadable_manifests.is_empty() {
            l.push(format!(
                "  UNREADABLE OR MISMATCHED MANIFESTS (not verified): {}",
                g.unreadable_manifests.join(", ")
            ));
        }
    }
    l.push(format!(
        "Summary: {} affected log group(s); {} manifest claim(s) overwritten or missing, \
         {} recoverable from an older object version",
        affected.len(),
        overwritten,
        recoverable
    ));
    l.push(
        "  Until resolved, do not shorten CloudWatch retention for these groups (no \
         --apply-retention): CloudWatch may hold the only copy. Recovery: \
         docs/archive-overwrite-recovery.md"
            .to_owned(),
    );
    l
}

// ---------------------------------------------------------------------------
// S3 wiring
// ---------------------------------------------------------------------------

async fn list_keys(
    s3: &aws_sdk_s3::Client,
    bucket: &str,
    prefix: &str,
) -> Result<BTreeMap<String, ObjectInfo>> {
    let mut out = BTreeMap::new();
    let mut token: Option<String> = None;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    loop {
        let resp = s3
            .list_objects_v2()
            .bucket(bucket)
            .prefix(prefix)
            .set_continuation_token(token.clone())
            .send()
            .await
            .with_context(|| format!("ListObjectsV2 s3://{bucket}/{prefix}"))?;
        for o in resp.contents() {
            // Fail closed on incomplete entries.
            let (Some(k), Some(size)) = (o.key(), o.size().filter(|s| *s >= 0)) else {
                anyhow::bail!("ListObjectsV2 s3://{bucket}/{prefix}: entry without key or size");
            };
            out.insert(
                k.to_owned(),
                ObjectInfo {
                    etag: norm_etag(o.e_tag().unwrap_or_default()),
                    size,
                },
            );
        }
        let next = next_page_marker(
            resp.next_continuation_token().map(str::to_owned),
            resp.is_truncated() == Some(true),
            token.as_deref(),
        )
        .with_context(|| format!("ListObjectsV2 s3://{bucket}/{prefix}"))?;
        match next {
            Some(t) if !seen.insert(t.clone()) => {
                anyhow::bail!("ListObjectsV2 s3://{bucket}/{prefix}: repeated page marker")
            }
            Some(t) => token = Some(t),
            None => break,
        }
    }
    Ok(out)
}

/// Next page marker, fail-closed: follow every marker the server returns
/// (whatever `IsTruncated` says); a truncated page without one, or a marker
/// equal to the previous one, is an error (a partial listing could report a
/// damaged archive as clean).
fn next_page_marker(
    next: Option<String>,
    truncated: bool,
    previous: Option<&str>,
) -> Result<Option<String>> {
    match next {
        Some(t) if Some(t.as_str()) == previous => {
            anyhow::bail!("listing returned the same page marker twice ({t:?})")
        }
        Some(t) if t.is_empty() => anyhow::bail!("listing returned an empty page marker"),
        Some(t) => Ok(Some(t)),
        _ if truncated => anyhow::bail!("truncated listing page without a next marker"),
        _ => Ok(None),
    }
}

async fn list_versions(
    s3: &aws_sdk_s3::Client,
    bucket: &str,
    prefix: &str,
) -> Result<BTreeMap<String, Vec<VersionInfo>>> {
    let mut out: BTreeMap<String, Vec<VersionInfo>> = BTreeMap::new();
    let mut key_marker: Option<String> = None;
    let mut vid_marker: Option<String> = None;
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    loop {
        let resp = s3
            .list_object_versions()
            .bucket(bucket)
            .prefix(prefix)
            .set_key_marker(key_marker.clone())
            .set_version_id_marker(vid_marker.clone())
            .send()
            .await
            .with_context(|| format!("ListObjectVersions s3://{bucket}/{prefix}"))?;
        // Fail closed on incomplete metadata: a missing key, version id or
        // IsLatest could hide a latest delete marker.
        let bad = || {
            anyhow::anyhow!(
                "ListObjectVersions s3://{bucket}/{prefix}: entry without key, version id or IsLatest"
            )
        };
        for v in resp.versions() {
            let (Some(k), Some(vid), Some(latest)) = (v.key(), v.version_id(), v.is_latest())
            else {
                return Err(bad());
            };
            let etag = norm_etag(v.e_tag().unwrap_or_default());
            let Some(size) = v.size().filter(|s| *s >= 0) else {
                return Err(bad());
            };
            if etag.is_empty() {
                return Err(bad());
            }
            out.entry(k.to_owned()).or_default().push(VersionInfo {
                version_id: vid.to_owned(),
                etag,
                size,
                is_latest: latest,
                delete_marker: false,
            });
        }
        for d in resp.delete_markers() {
            let (Some(k), Some(vid), Some(latest)) = (d.key(), d.version_id(), d.is_latest())
            else {
                return Err(bad());
            };
            out.entry(k.to_owned()).or_default().push(VersionInfo {
                version_id: vid.to_owned(),
                etag: String::new(),
                size: 0,
                is_latest: latest,
                delete_marker: true,
            });
        }
        let truncated = resp.is_truncated() == Some(true);
        key_marker = resp.next_key_marker().map(str::to_owned);
        vid_marker = resp.next_version_id_marker().map(str::to_owned);
        // Follow any marker the server returns (whatever IsTruncated says);
        // fail on a truncated page without one, or on a repeated pair.
        match &key_marker {
            Some(k) if !k.is_empty() => {
                let pair = (k.clone(), vid_marker.clone().unwrap_or_default());
                if !seen.insert(pair) {
                    anyhow::bail!(
                        "ListObjectVersions s3://{bucket}/{prefix}: repeated page marker"
                    );
                }
            }
            Some(_) => {
                anyhow::bail!("ListObjectVersions s3://{bucket}/{prefix}: empty next key marker")
            }
            None if truncated || vid_marker.is_some() => anyhow::bail!(
                "ListObjectVersions s3://{bucket}/{prefix}: truncated page without a next key marker"
            ),
            None => break,
        }
    }
    // Exactly one latest entry per key, or the listing cannot be trusted
    // (an all-false set could hide a latest delete marker).
    for (k, vs) in &out {
        if vs.iter().filter(|v| v.is_latest).count() != 1 {
            anyhow::bail!(
                "ListObjectVersions s3://{bucket}/{prefix}: key {k} does not have exactly one \
                 latest version"
            );
        }
    }
    Ok(out)
}

/// `Enabled` / `Suspended` / `NeverEnabled` / `Unknown (…)`; versions are
/// listed unless the bucket was never versioned.
/// Cross-check (fail closed): every current object must have exactly one
/// latest, non-delete version with the same ETag and size, or the version
/// listing is incomplete or inconsistent.
pub fn check_versions_match_current(
    objects: &BTreeMap<String, ObjectInfo>,
    versions: &BTreeMap<String, Vec<VersionInfo>>,
) -> Result<()> {
    for (k, o) in objects {
        let ok = versions.get(k).is_some_and(|vs| {
            vs.iter()
                .filter(|v| v.is_latest)
                .any(|v| !v.delete_marker && v.etag == o.etag && v.size == o.size)
        });
        if !ok {
            anyhow::bail!("current object {k} has no matching latest version");
        }
    }
    // And the other way: a latest, non-delete version must be listed as a
    // current object (an incomplete object listing could hide a manifest).
    for (k, vs) in versions {
        if vs.iter().any(|v| v.is_latest && !v.delete_marker) && !objects.contains_key(k) {
            anyhow::bail!("latest version of {k} is not in the current object listing");
        }
    }
    Ok(())
}

/// A failure is an error (exit 1): an audit without the versioning status
/// is incomplete and must not report clean.
async fn versioning_status(s3: &aws_sdk_s3::Client, bucket: &str) -> Result<(String, bool)> {
    let v = s3
        .get_bucket_versioning()
        .bucket(bucket)
        .send()
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "GetBucketVersioning s3://{bucket} failed (s3:GetBucketVersioning is \
                 required): {}",
                aws_sdk_s3::error::DisplayErrorContext(&e)
            )
        })?;
    Ok(match v.status() {
        Some(s) => (s.as_str().to_owned(), true),
        None => ("NeverEnabled".to_owned(), false),
    })
}

/// Manifest keys with a delete marker anywhere in their version history, in
/// the selected groups. A delete marker that is no longer the latest version
/// means the manifest was deleted and written again (for example deleted,
/// then re-drained after CloudWatch had expired part of the window): the
/// current manifest then validates against the rewritten objects, and only
/// the earlier version shows what was lost (Codex R16).
fn deleted_manifest_keys(
    vs: BTreeMap<String, Vec<VersionInfo>>,
    selector: &GroupSelector,
) -> Vec<String> {
    vs.into_iter()
        .filter(|(_, vs)| vs.iter().any(|v| v.delete_marker))
        .map(|(k, _)| k)
        // In scope only: a deleted key of an unselected group is not this
        // audit's finding.
        .filter(|k| parse_manifest_key_log_group(k).is_none_or(|g| selector.matches(&g)))
        .collect()
}

pub async fn run(global: &GlobalArgs, args: &AuditArchiveArgs) -> Result<()> {
    let bucket = global.require_bucket()?;
    let selector = match &args.log_group {
        Some(p) => GroupSelector::parse(p).map_err(|e| UsageError(format!("{e:#}")))?,
        None => GroupSelector::All,
    };
    let clients = aws::load(global).await;
    let s3 = clients.s3();
    let root = norm_prefix(&global.prefix);
    let manifest_root = match &global.account {
        Some(a) => format!("{root}{MANIFEST_SEG}/account={a}/"),
        None => format!("{root}{MANIFEST_SEG}/"),
    };
    let (versioning, list_versions_too) = versioning_status(&s3, &bucket).await?;

    // (account, group) → manifest refs.
    let mut groups: BTreeMap<(String, String), Vec<ManifestRef>> = BTreeMap::new();
    let mut unparsed = Vec::new();
    let manifest_objects = list_keys(&s3, &bucket, &manifest_root).await?;
    let manifest_versions = if list_versions_too {
        let vs = list_versions(&s3, &bucket, &manifest_root).await?;
        check_versions_match_current(&manifest_objects, &vs)
            .with_context(|| format!("ListObjectVersions s3://{bucket}/{manifest_root}"))?;
        Some(vs)
    } else {
        None
    };
    for key in manifest_objects.into_keys() {
        let parsed = parse_manifest_key_window(&key).and_then(|window| {
            let log_group = parse_manifest_key_log_group(&key)?;
            let account = key
                .split('/')
                .find_map(|s| s.strip_prefix("account="))
                .map(str::to_owned)?;
            Some((window, log_group, account))
        });
        // Only canonical keys are audited: reconstruct and compare.
        let parsed = parsed.filter(|(w, g, a)| {
            w.start_ms < w.end_ms
                && s4logs_core::layout::manifest_key(&global.prefix, a, g, w.start_ms, w.end_ms)
                    == key
        });
        let Some((window, log_group, account)) = parsed else {
            unparsed.push(key);
            continue;
        };
        if !selector.matches(&log_group) {
            continue;
        }
        groups
            .entry((account, log_group))
            .or_default()
            .push(ManifestRef { key, window });
    }

    let deleted_manifest_keys: Vec<String> = match &manifest_versions {
        Some(vs) => deleted_manifest_keys(vs.clone(), &selector),
        None => Vec::new(),
    };
    if groups.is_empty() && unparsed.is_empty() && deleted_manifest_keys.is_empty() {
        // A mistyped --prefix / --account / --log-group must not read as
        // "clean".
        return Err(UsageError(format!(
            "no drain manifests found under s3://{bucket}/{manifest_root}{}; check --prefix, \
             --account and --log-group",
            args.log_group
                .as_deref()
                .map_or(String::new(), |g| format!(" for --log-group {g:?}"))
        ))
        .into());
    }
    let mut report = AuditReport {
        bucket: bucket.clone(),
        prefix: global.prefix.clone(),
        versioning,
        groups_scanned: groups.len(),
        groups: Vec::new(),
        unparsed_manifest_keys: unparsed,
        deleted_manifest_keys,
        manifest_history_conflicts: Vec::new(),
    };
    for ((account, log_group), refs) in &groups {
        let mut manifests = Vec::with_capacity(refs.len());
        let mut unreadable = Vec::new();
        for r in refs {
            let body = s3
                .get_object()
                .bucket(&bucket)
                .key(&r.key)
                .send()
                .await
                .with_context(|| format!("GetObject s3://{bucket}/{}", r.key))?
                .body
                .collect()
                .await
                .with_context(|| format!("reading s3://{bucket}/{}", r.key))?
                .into_bytes();
            match Manifest::from_json_bytes(&body) {
                Ok(m)
                    if m.account == *account
                        && m.log_group == *log_group
                        && m.window_start_ms == r.window.start_ms
                        && m.window_end_ms == r.window.end_ms =>
                {
                    let problems = manifest_problems(
                        &m,
                        &data_group_prefix(&global.prefix, account, log_group),
                    );
                    if problems.is_empty() {
                        // Versioned bucket: compare the claims of every older
                        // version of this key with the current ones.
                        let older_ids: Vec<&str> = manifest_versions
                            .as_ref()
                            .and_then(|vs| vs.get(&r.key))
                            .into_iter()
                            .flatten()
                            .filter(|v| !v.is_latest && !v.delete_marker)
                            .map(|v| v.version_id.as_str())
                            .collect();
                        let mut older = Vec::new();
                        for vid in older_ids {
                            let body = s3
                                .get_object()
                                .bucket(&bucket)
                                .key(&r.key)
                                .version_id(vid)
                                .send()
                                .await
                                .with_context(|| {
                                    format!(
                                        "GetObject s3://{bucket}/{} version {vid} \
                                         (s3:GetObjectVersion is required)",
                                        r.key
                                    )
                                })?
                                .body
                                .collect()
                                .await
                                .with_context(|| format!("reading s3://{bucket}/{} {vid}", r.key))?
                                .into_bytes();
                            match older_version(
                                &m,
                                &data_group_prefix(&global.prefix, account, log_group),
                                &r.key,
                                vid,
                                &body,
                            ) {
                                Ok(om) => older.push((vid.to_owned(), om)),
                                Err(finding) => report.manifest_history_conflicts.push(finding),
                            }
                        }
                        report
                            .manifest_history_conflicts
                            .extend(history_conflicts(&r.key, &m, &older));
                        manifests.push((r.window, Some(m)));
                    } else {
                        unreadable.push(format!("{} ({})", r.key, problems.join("; ")));
                        manifests.push((r.window, None));
                    }
                }
                Ok(_) => {
                    unreadable.push(format!("{} (contents do not match the key)", r.key));
                    manifests.push((r.window, None));
                }
                Err(e) => {
                    unreadable.push(format!("{} ({e})", r.key));
                    manifests.push((r.window, None));
                }
            }
        }
        let data_prefix = data_group_prefix(&global.prefix, account, log_group);
        let objects = list_keys(&s3, &bucket, &data_prefix).await?;
        let versions = if list_versions_too {
            let vs = list_versions(&s3, &bucket, &data_prefix).await?;
            check_versions_match_current(&objects, &vs)
                .with_context(|| format!("ListObjectVersions s3://{bucket}/{data_prefix}"))?;
            Some(vs)
        } else {
            None
        };
        let mut g = analyze_group(GroupInputs {
            account,
            log_group,
            manifests: &manifests,
            unreadable_manifests: unreadable,
            objects: &objects,
            versions: versions.as_ref(),
            keep_window_ms: args.keep_window,
            versioning_enabled: report.versioning == "Enabled",
        });
        let group_prefix =
            s4logs_core::layout::manifest_group_prefix(&global.prefix, account, log_group);
        let deleted = report
            .deleted_manifest_keys
            .iter()
            .filter(|k| k.starts_with(&group_prefix))
            .count();
        if deleted > 0 {
            g.repair_blockers.push(format!(
                "{deleted} deleted manifest(s) of this group (inspect their previous versions)"
            ));
        }
        let history = report
            .manifest_history_conflicts
            .iter()
            .filter(|c| c.starts_with(&group_prefix))
            .count();
        if history > 0 {
            g.repair_blockers.push(format!(
                "{history} claim(s) of older manifest versions that the current manifests no \
                 longer make (inspect those versions)"
            ));
        }
        report.groups.push(g);
    }

    match args.output {
        ReportOutput::Table => {
            for line in report_lines(&report) {
                println!("{line}");
            }
        }
        ReportOutput::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).context("encoding audit JSON")?
            );
        }
    }
    let affected = report.affected_groups().count();
    if report.has_findings() {
        return Err(AuditFindings(format!(
            "findings reported above: {affected} affected log group(s), {} unparseable \
             manifest key(s), {} deleted manifest(s), {} manifest history conflict(s)",
            report.unparsed_manifest_keys.len(),
            report.deleted_manifest_keys.len(),
            report.manifest_history_conflicts.len()
        ))
        .into());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use s4logs_drain::{DRAIN_VERSION, MANIFEST_VERSION, ManifestObject};

    #[test]
    fn a_manifest_deleted_then_rewritten_is_a_deleted_manifest_finding() {
        let v = |id: &str, latest: bool, dm: bool| VersionInfo {
            version_id: id.into(),
            etag: if dm { String::new() } else { "e".into() },
            size: if dm { 0 } else { 10 },
            is_latest: latest,
            delete_marker: dm,
        };
        let key = |g: &str| s4logs_core::layout::manifest_key("s4logs", "1", g, 0, 3_600_000);
        let mut vs = BTreeMap::new();
        // Deleted, then re-drained: the delete marker is no longer latest.
        vs.insert(
            key("/a"),
            vec![
                v("3", true, false),
                v("2", false, true),
                v("1", false, false),
            ],
        );
        // Plainly deleted.
        vs.insert(key("/b"), vec![v("2", true, true), v("1", false, false)]);
        // Overwritten in place only (no delete marker): not this finding.
        vs.insert(key("/c"), vec![v("2", true, false), v("1", false, false)]);
        // Out of the selected groups.
        vs.insert(key("/x"), vec![v("2", true, true)]);
        let got = deleted_manifest_keys(vs, &GroupSelector::parse("/[abc]").unwrap());
        assert_eq!(got, vec![key("/a"), key("/b")]);
    }

    const D: i64 = 1_717_545_600_000; // 2024-06-05T00:00:00Z
    const H: i64 = 3_600_000;
    const DAY: i64 = 24 * H;
    const PFX: &str = "s4logs/data/account=1/loggroup=%2Fg/dt=2024-06-05/";
    const PFX_GROUP: &str = "s4logs/data/account=1/loggroup=%2Fg/";

    fn w(s: i64, e: i64) -> Window {
        Window {
            start_ms: s,
            end_ms: e,
        }
    }

    fn key(start: i64, seq: u32) -> String {
        format!("{PFX}{start}-{seq:06}.jsonl.zst")
    }

    /// Codex R17 High: a pre-fix release re-drained over an unreadable
    /// manifest and wrote a new valid one; the current manifest then matches
    /// the rewritten object. An older manifest version that claimed the same
    /// key with another ETag (or a key the current one lost) is a finding;
    /// reconcile history (older claims kept, objects added) is not.
    #[test]
    fn older_manifest_versions_with_lost_claims_are_findings() {
        let w = Window {
            start_ms: 0,
            end_ms: 3_600_000,
        };
        let k0 = key(0, 0);
        let k1 = key(0, 1);
        let current = manifest(w, &[(k0.clone(), "e2")]);
        let m1 = manifest(w, &[(k0.clone(), "e1"), (k1.clone(), "f1")]);
        let got = history_conflicts("mk", &current, &[("v1".into(), m1)]);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            got[0].contains("version v1") && got[0].contains("e1"),
            "{got:?}"
        );
        assert!(
            got[1].contains(&k1) && got[1].contains("no longer claims"),
            "{got:?}"
        );

        // Reconcile history: the older version is a subset of the current.
        let reconciled = manifest(w, &[(k0.clone(), "e1"), (key(0, 2), "r1")]);
        let older = manifest(w, &[(k0.clone(), "e1")]);
        assert!(history_conflicts("mk", &reconciled, &[("v1".into(), older.clone())]).is_empty());
        // Same bytes rewritten (manifest restored from a previous version).
        assert!(history_conflicts("mk", &older, &[("v1".into(), older.clone())]).is_empty());

        // Codex R18: same key and ETag but another length or CRC32C.
        let mut shorter = older.clone();
        shorter.objects[0].body_len = 0;
        let got = history_conflicts("mk", &shorter, &[("v1".into(), older.clone())]);
        assert_eq!(got.len(), 1, "{got:?}");
        let mut other_crc = older.clone();
        other_crc.objects[0].crc32c = 7;
        assert_eq!(
            history_conflicts("mk", &other_crc, &[("v1".into(), older.clone())]).len(),
            1
        );
    }

    /// Codex R18: an older manifest version that cannot be verified is a
    /// finding, not silently skipped.
    #[test]
    fn unverifiable_older_manifest_versions_are_findings() {
        let w = Window {
            start_ms: D,
            end_ms: D + H,
        };
        let current = manifest(w, &[(key(D, 0), "e1")]);
        let ok = current.to_json_bytes().unwrap();
        assert!(older_version(&current, PFX_GROUP, "mk", "v1", &ok).is_ok());
        let e = older_version(&current, PFX_GROUP, "mk", "v1", b"{").unwrap_err();
        assert!(
            e.contains("mk version v1") && e.contains("cannot be verified"),
            "{e}"
        );
        let other = Manifest {
            log_group: "/other".into(),
            ..current.clone()
        };
        assert!(
            older_version(
                &current,
                PFX_GROUP,
                "mk",
                "v1",
                &other.to_json_bytes().unwrap()
            )
            .is_err()
        );
        let mut bad = current.clone();
        bad.record_count = 99; // inconsistent with its objects
        assert!(
            older_version(
                &current,
                PFX_GROUP,
                "mk",
                "v1",
                &bad.to_json_bytes().unwrap()
            )
            .is_err()
        );
    }

    fn manifest(win: Window, objs: &[(String, &str)]) -> Manifest {
        Manifest {
            version: MANIFEST_VERSION,
            account: "1".into(),
            log_group: "/g".into(),
            window_start_ms: win.start_ms,
            window_end_ms: win.end_ms,
            objects: objs
                .iter()
                .map(|(k, e)| ManifestObject {
                    data_key: k.clone(),
                    etag: Some(format!("\"{e}\"")),
                    crc32c: 0,
                    body_len: 1,
                    raw_bytes: None,
                    storage_class: None,
                    record_count: 1,
                    min_ts: win.start_ms,
                    max_ts: win.start_ms,
                })
                .collect(),
            record_count: objs.len() as u64,
            completed_at_ms: 0,
            drain_version: DRAIN_VERSION.into(),
            reconciled_at_ms: None,
            reconciled_added: None,
        }
    }

    fn obj(etag: &str) -> ObjectInfo {
        ObjectInfo {
            etag: etag.into(),
            size: 1,
        }
    }

    fn run(
        manifests: &[(Window, Option<Manifest>)],
        objects: &BTreeMap<String, ObjectInfo>,
        versions: Option<&BTreeMap<String, Vec<VersionInfo>>>,
    ) -> GroupAudit {
        analyze_group(GroupInputs {
            account: "1",
            log_group: "/g",
            manifests,
            unreadable_manifests: Vec::new(),
            objects,
            versions,
            keep_window_ms: Some(DAY),
            versioning_enabled: true,
        })
    }

    #[test]
    fn clean_single_grid_has_no_findings() {
        let ms = vec![
            (
                w(D, D + H),
                Some(manifest(w(D, D + H), &[(key(D, 0), "a")])),
            ),
            (
                w(D + H, D + 2 * H),
                Some(manifest(w(D + H, D + 2 * H), &[(key(D + H, 0), "b")])),
            ),
        ];
        let objects = BTreeMap::from([(key(D, 0), obj("a")), (key(D + H, 0), obj("b"))]);
        let g = run(&ms, &objects, None);
        assert!(!g.affected(), "{g:?}");
    }

    #[test]
    fn daily_then_hourly_redrain_is_reported_overwritten_and_recoverable() {
        // The repro: 24h window wrote D-000000 (etag "day"); a 1h re-drain of
        // [D, D+2h) wrote D-000000 again (etag "h0") and D+1h-000000.
        let day = w(D, D + DAY);
        let ms = vec![
            (day, Some(manifest(day, &[(key(D, 0), "day")]))),
            (
                w(D, D + H),
                Some(manifest(w(D, D + H), &[(key(D, 0), "h0")])),
            ),
            (
                w(D + H, D + 2 * H),
                Some(manifest(w(D + H, D + 2 * H), &[(key(D + H, 0), "h1")])),
            ),
        ];
        let objects = BTreeMap::from([(key(D, 0), obj("h0")), (key(D + H, 0), obj("h1"))]);
        let versions = BTreeMap::from([(
            key(D, 0),
            vec![
                VersionInfo {
                    version_id: "v2".into(),
                    etag: "h0".into(),
                    size: 1,
                    is_latest: true,
                    delete_marker: false,
                },
                VersionInfo {
                    version_id: "v1".into(),
                    etag: "day".into(),
                    size: 1,
                    is_latest: false,
                    delete_marker: false,
                },
            ],
        )]);

        let g = run(&ms, &objects, None);
        assert!(g.affected());
        assert_eq!(g.overlap_clusters.len(), 1);
        let c = &g.overlap_clusters[0];
        assert_eq!((c.start_ms, c.end_ms), (D, D + DAY));
        assert_eq!(c.windows_by_length_ms, BTreeMap::from([(H, 2), (DAY, 1)]));
        assert_eq!(c.overlapping_pairs.len(), 2);
        assert_eq!(g.multi_window_keys.len(), 1, "only D-000000 shares a start");
        let k = &g.multi_window_keys[0];
        assert_eq!(k.key, key(D, 0));
        let statuses: Vec<_> = k.claims.iter().map(|c| c.status.clone()).collect();
        // Claims are ordered by window: [D, D+1h) then [D, D+24h).
        assert_eq!(
            statuses,
            vec![ClaimStatus::Current, ClaimStatus::Overwritten]
        );
        assert_eq!(k.versions, None);
        let text = report_lines(&AuditReport {
            bucket: "b".into(),
            prefix: "s4logs".into(),
            versioning: "NeverEnabled".into(),
            groups_scanned: 1,
            groups: vec![g],
            unparsed_manifest_keys: Vec::new(),
            deleted_manifest_keys: Vec::new(),
            manifest_history_conflicts: Vec::new(),
        })
        .join("\n");
        assert!(text.contains("OVERLAPPING MANIFEST WINDOWS"), "{text}");
        assert!(text.contains("1 x 24h, 2 x 1h"), "{text}");
        assert!(
            text.contains("OVERWRITTEN — bucket not versioned: not recoverable"),
            "{text}"
        );
        assert!(
            text.contains("1 manifest claim(s) overwritten or missing, 0 recoverable"),
            "{text}"
        );

        let g = run(&ms, &objects, Some(&versions));
        let k = &g.multi_window_keys[0];
        assert_eq!(k.versions, Some(2));
        assert_eq!(k.claims[1].recoverable_version_id.as_deref(), Some("v1"));
        let text = report_lines(&AuditReport {
            bucket: "b".into(),
            prefix: "s4logs".into(),
            versioning: "Enabled".into(),
            groups_scanned: 1,
            groups: vec![g],
            unparsed_manifest_keys: Vec::new(),
            deleted_manifest_keys: Vec::new(),
            manifest_history_conflicts: Vec::new(),
        })
        .join("\n");
        assert!(
            text.contains("recoverable from version v1 (restore with the version's storage class"),
            "{text}"
        );
        assert!(text.contains("1 recoverable"), "{text}");
    }

    #[test]
    fn overlap_without_shared_start_reports_cluster_and_missing_objects() {
        // [D, D+24h) and [D+1h, D+2h): no shared start (no overwrite by
        // name) but still another grid; a claimed object that vanished is
        // reported.
        let day = w(D, D + DAY);
        let ms = vec![
            (day, Some(manifest(day, &[(key(D, 0), "day")]))),
            (
                w(D + H, D + 2 * H),
                Some(manifest(w(D + H, D + 2 * H), &[(key(D + H, 0), "h1")])),
            ),
        ];
        let objects = BTreeMap::from([(key(D + H, 0), obj("h1"))]);
        let g = run(&ms, &objects, None);
        assert_eq!(g.overlap_clusters.len(), 1);
        assert!(g.multi_window_keys.is_empty());
        assert_eq!(g.changed_objects.len(), 1);
        assert_eq!(g.changed_objects[0].claims[0].status, ClaimStatus::Missing);
    }

    #[test]
    fn identical_rewrite_is_current_for_both_windows() {
        let day = w(D, D + DAY);
        let ms = vec![
            (day, Some(manifest(day, &[(key(D, 0), "same")]))),
            (
                w(D, D + H),
                Some(manifest(w(D, D + H), &[(key(D, 0), "same")])),
            ),
        ];
        let objects = BTreeMap::from([(key(D, 0), obj("same"))]);
        let g = run(&ms, &objects, None);
        assert_eq!(g.multi_window_keys.len(), 1);
        assert!(!key_damaged(&g.multi_window_keys[0]));
        assert!(g.affected(), "the overlap itself is still a finding");
    }

    #[test]
    fn clusters_ignore_equal_duplicates_and_touching_windows() {
        assert!(overlap_clusters(&[w(D, D + H), w(D, D + H), w(D + H, D + 2 * H)]).is_empty());
        let c = overlap_clusters(&[
            w(D, D + 3 * H),
            w(D + H, D + 2 * H),
            w(D + 5 * H, D + 6 * H),
        ]);
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].start_ms, c[0].end_ms), (D, D + 3 * H));
    }

    #[test]
    fn key_window_start_parses_base_and_reconcile_names() {
        assert_eq!(key_window_start(&key(D, 7)), Some(D));
        assert_eq!(
            key_window_start("p/data/a/dt=x/1717545600000-r010000.jsonl.zst"),
            Some(D),
            "reconcile-appended objects share the window start too"
        );
        assert_eq!(key_window_start("p/data/a/garbage"), None);
    }

    #[test]
    fn overwrite_is_reported_after_the_other_grid_was_removed() {
        // Codex R1 High: only the daily manifest is left, but its object still
        // holds the hourly bytes. Every manifest's ETags are checked.
        let day = w(D, D + DAY);
        let ms = vec![(day, Some(manifest(day, &[(key(D, 0), "day")])))];
        let objects = BTreeMap::from([(key(D, 0), obj("h0"))]);
        let g = run(&ms, &objects, None);
        assert!(g.affected());
        assert_eq!(
            g.changed_objects[0].claims[0].status,
            ClaimStatus::Overwritten
        );
    }

    #[test]
    fn missing_etag_and_unreadable_manifests_are_findings() {
        // Codex R1 High: unverifiable claims and unreadable manifests must
        // never yield a clean verdict.
        let win = w(D, D + H);
        let mut m = manifest(win, &[(key(D, 0), "a")]);
        m.objects[0].etag = None;
        let objects = BTreeMap::from([(key(D, 0), obj("a"))]);
        let g = run(&[(win, Some(m))], &objects, None);
        assert!(g.affected(), "{g:?}");
        assert_eq!(g.changed_objects[0].claims[0].status, ClaimStatus::Unknown);

        let g = analyze_group(GroupInputs {
            account: "1",
            log_group: "/g",
            manifests: &[(win, None)],
            unreadable_manifests: vec!["k (bad json)".into()],
            objects: &objects,
            versions: None,
            keep_window_ms: None,
            versioning_enabled: false,
        });
        assert!(g.affected());
    }

    #[test]
    fn restore_command_only_when_versioning_is_enabled() {
        // Codex R1 High: a PUT on a Suspended bucket replaces the null version.
        let day = w(D, D + DAY);
        let ms = vec![(day, Some(manifest(day, &[(key(D, 0), "day")])))];
        let objects = BTreeMap::from([(key(D, 0), obj("h0"))]);
        let versions = BTreeMap::from([(
            key(D, 0),
            vec![VersionInfo {
                version_id: "v1".into(),
                etag: "day".into(),
                size: 1,
                is_latest: false,
                delete_marker: false,
            }],
        )]);
        for (status, expect_cmd) in [("Enabled", true), ("Suspended", false)] {
            let g = run(&ms, &objects, Some(&versions));
            let text = report_lines(&AuditReport {
                bucket: "b".into(),
                prefix: "s4logs".into(),
                versioning: status.into(),
                groups_scanned: 1,
                groups: vec![g],
                unparsed_manifest_keys: Vec::new(),
                deleted_manifest_keys: Vec::new(),
                manifest_history_conflicts: Vec::new(),
            })
            .join("\n");
            assert_eq!(
                text.contains("recoverable from version"),
                expect_cmd,
                "{status}: {text}"
            );
            if !expect_cmd {
                assert!(
                    text.contains("enable versioning before restoring"),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn unparseable_manifest_keys_are_findings() {
        // Codex R2 High: discovery must not skip keys silently.
        let r = AuditReport {
            bucket: "b".into(),
            prefix: "s4logs".into(),
            versioning: "NeverEnabled".into(),
            groups_scanned: 0,
            groups: Vec::new(),
            unparsed_manifest_keys: vec![
                "s4logs/manifest/account=1/loggroup=%2Fg/window=x.json".into(),
            ],
            deleted_manifest_keys: Vec::new(),
            manifest_history_conflicts: Vec::new(),
        };
        assert!(r.has_findings());
        let text = report_lines(&r).join("\n");
        assert!(text.contains("UNPARSEABLE KEYS"), "{text}");
        assert!(!text.contains("clean"), "{text}");

        // Codex R9 High: a deleted manifest is a finding too.
        let r = AuditReport {
            unparsed_manifest_keys: Vec::new(),
            deleted_manifest_keys: vec![
                "s4logs/manifest/account=1/loggroup=%2Fg/window=1-2.json".into(),
            ],
            ..r
        };
        assert!(r.has_findings());
        assert!(report_lines(&r).join("\n").contains("DELETED MANIFESTS"));
    }

    #[test]
    fn manifest_contradictions_are_reported() {
        // Codex R3 Medium: duplicate keys / record totals must not pass.
        let win = w(D, D + H);
        let ok = manifest(win, &[(key(D, 0), "a")]);
        assert!(manifest_problems(&ok, PFX_GROUP).is_empty());
        let mut dup = manifest(win, &[(key(D, 0), "a"), (key(D, 0), "b")]);
        assert!(
            manifest_problems(&dup, PFX_GROUP)
                .iter()
                .any(|p| p.contains("duplicate"))
        );
        let mut empty = manifest(win, &[(key(D, 0), "a")]);
        empty.objects[0].body_len = 0;
        assert!(
            manifest_problems(&empty, PFX_GROUP)
                .iter()
                .any(|p| p.contains("empty body")),
            "Codex R15 Medium"
        );
        dup.objects.pop();
        dup.record_count = 5;
        assert!(
            manifest_problems(&dup, PFX_GROUP)
                .iter()
                .any(|p| p.contains("record_count 5"))
        );
    }

    #[test]
    fn foreign_or_out_of_window_objects_are_reported() {
        // Codex R4 High: a manifest claiming another window's object, or
        // timestamps outside its window, is not proof of coverage.
        let win = w(D + H, D + 2 * H);
        let foreign = manifest(win, &[(key(D, 0), "a")]);
        assert!(
            manifest_problems(&foreign, PFX_GROUP)
                .iter()
                .any(|p| p.contains("not an object of this group"))
        );
        let other_group = manifest(
            win,
            &[(
                format!(
                    "s4logs/data/account=1/loggroup=%2Fh/dt=2024-06-05/{}-000000.jsonl.zst",
                    D + H
                ),
                "a",
            )],
        );
        assert!(!manifest_problems(&other_group, PFX_GROUP).is_empty());
        let mut out_of_window = manifest(win, &[(key(D + H, 0), "a")]);
        out_of_window.objects[0].max_ts = D + 3 * H;
        assert!(
            manifest_problems(&out_of_window, PFX_GROUP)
                .iter()
                .any(|p| p.contains("outside the window"))
        );
        assert!(manifest_problems(&manifest(win, &[(key(D + H, 0), "a")]), PFX_GROUP).is_empty());
        // Codex R5 High: the date partition must be the window start's date.
        let wrong_dt = manifest(
            win,
            &[(
                format!("{PFX_GROUP}dt=2024-06-06/{}-000000.jsonl.zst", D + H),
                "a",
            )],
        );
        assert!(!manifest_problems(&wrong_dt, PFX_GROUP).is_empty());
    }

    #[test]
    fn inventory_lists_every_claimed_object_with_its_version() {
        // Codex R4 High: unique, current objects must be in the inventory.
        let h1 = w(D + H, D + 2 * H);
        let ms = vec![(h1, Some(manifest(h1, &[(key(D + H, 0), "h1")])))];
        let objects = BTreeMap::from([(key(D + H, 0), obj("h1"))]);
        let versions = BTreeMap::from([(
            key(D + H, 0),
            vec![VersionInfo {
                version_id: "v9".into(),
                etag: "h1".into(),
                size: 1,
                is_latest: true,
                delete_marker: false,
            }],
        )]);
        let g = run(&ms, &objects, Some(&versions));
        assert!(!g.affected());
        assert_eq!(g.manifest_inventory.len(), 1);
        let o = &g.manifest_inventory[0].objects[0];
        assert_eq!(o.key, key(D + H, 0));
        assert_eq!(o.claim.status, ClaimStatus::Current);
        assert_eq!(o.claim.version_id.as_deref(), Some("v9"));
    }

    #[test]
    fn kept_grid_classification_and_repair_blockers() {
        // Codex R6 High: classify by grid identity, not observed length, and
        // say why a repair must not start.
        assert!(
            s4logs_drain::windows(D + 21 * H, D + DAY, 7 * H)
                .is_ok_and(|ws| ws == vec![w(D + 21 * H, D + DAY)]),
            "a day-end remainder is on its own grid"
        );
        let day = w(D, D + DAY);
        let ms = vec![
            (day, Some(manifest(day, &[(key(D, 0), "day")]))),
            (
                w(D, D + H),
                Some(manifest(w(D, D + H), &[(key(D, 0), "h0")])),
            ),
        ];
        let objects = BTreeMap::from([(key(D, 0), obj("h0"))]);
        let versions = BTreeMap::from([(
            key(D, 0),
            vec![
                VersionInfo {
                    version_id: "v2".into(),
                    etag: "h0".into(),
                    size: 1,
                    is_latest: true,
                    delete_marker: false,
                },
                VersionInfo {
                    version_id: "v1".into(),
                    etag: "day".into(),
                    size: 1,
                    is_latest: false,
                    delete_marker: false,
                },
            ],
        )]);
        let g = run(&ms, &objects, Some(&versions));
        let grid: Vec<_> = g
            .manifest_inventory
            .iter()
            .map(|m| m.on_kept_grid)
            .collect();
        assert_eq!(grid, vec![Some(true), Some(false)], "24h kept, 1h off-grid");
        assert!(g.repair_blockers.is_empty(), "{:?}", g.repair_blockers);
        assert!(g.manifest_inventory.iter().all(|m| m.in_overlap));
        assert!(g.manifest_inventory[0].objects[0].needs_restore);

        // Codex R8 High: the overwriting grid's manifest is gone (no
        // cluster), yet the damaged daily manifest needs a restore and a
        // wrong --keep-window must still be blocked.
        let lone = vec![ms[0].clone()];
        let g1 = analyze_group(GroupInputs {
            account: "1",
            log_group: "/g",
            manifests: &lone,
            unreadable_manifests: Vec::new(),
            objects: &objects,
            versions: Some(&versions),
            keep_window_ms: Some(H),
            versioning_enabled: true,
        });
        assert!(g1.overlap_clusters.is_empty());
        assert!(g1.manifest_inventory[0].objects[0].needs_restore);
        assert!(
            g1.repair_blockers
                .iter()
                .any(|b| b.contains("does not cover the whole damaged range")),
            "{:?}",
            g1.repair_blockers
        );

        // Codex R7 High: a kept grid that does not cover the damaged range
        // (here 30m: no manifest of that grid exists) blocks the repair.
        let g30 = analyze_group(GroupInputs {
            account: "1",
            log_group: "/g",
            manifests: &ms,
            unreadable_manifests: Vec::new(),
            objects: &objects,
            versions: Some(&versions),
            keep_window_ms: Some(30 * 60_000),
            versioning_enabled: true,
        });
        assert!(
            g30.repair_blockers
                .iter()
                .any(|b| b.contains("does not cover the whole damaged range")),
            "{:?}",
            g30.repair_blockers
        );
        assert_eq!(g.manifest_inventory[0].objects[0].body_len, 1);

        // Without versions, or with versioning off, the repair is blocked.
        let g = run(&ms, &objects, None);
        assert!(
            g.repair_blockers
                .iter()
                .any(|b| b.contains("no object version"))
        );
        let g = analyze_group(GroupInputs {
            account: "1",
            log_group: "/g",
            manifests: &ms,
            unreadable_manifests: Vec::new(),
            objects: &objects,
            versions: Some(&versions),
            keep_window_ms: None,
            versioning_enabled: false,
        });
        assert!(g.repair_blockers.iter().any(|b| b.contains("not Enabled")));
        assert!(
            g.repair_blockers
                .iter()
                .any(|b| b.contains("--keep-window"))
        );
    }

    fn ver(id: &str, etag: &str, latest: bool) -> VersionInfo {
        VersionInfo {
            version_id: id.into(),
            etag: etag.into(),
            size: 1,
            is_latest: latest,
            delete_marker: false,
        }
    }

    fn blockers_of(
        ms: &[(Window, Option<Manifest>)],
        objects: &BTreeMap<String, ObjectInfo>,
        versions: Option<&BTreeMap<String, Vec<VersionInfo>>>,
        keep: i64,
    ) -> GroupAudit {
        analyze_group(GroupInputs {
            account: "1",
            log_group: "/g",
            manifests: ms,
            unreadable_manifests: Vec::new(),
            objects,
            versions,
            keep_window_ms: Some(keep),
            versioning_enabled: true,
        })
    }

    fn not_covered(g: &GroupAudit) -> bool {
        g.repair_blockers
            .iter()
            .any(|b| b.contains("does not cover the whole damaged range"))
    }

    type Fixture = (
        Vec<(Window, Option<Manifest>)>,
        BTreeMap<String, ObjectInfo>,
        BTreeMap<String, Vec<VersionInfo>>,
    );

    /// The 1.3.0 repro after the repair in docs/archive-overwrite-recovery.md
    /// section 2: a daily window (kept) and hourly windows that overwrote its
    /// first object; the daily bytes were restored.
    fn repaired_daily_over_hourly() -> Fixture {
        let day = w(D, D + DAY);
        let ms = vec![
            (day, Some(manifest(day, &[(key(D, 0), "day")]))),
            (
                w(D, D + H),
                Some(manifest(w(D, D + H), &[(key(D, 0), "h0")])),
            ),
            (
                w(D + H, D + 2 * H),
                Some(manifest(w(D + H, D + 2 * H), &[(key(D + H, 0), "h1")])),
            ),
        ];
        let objects = BTreeMap::from([(key(D, 0), obj("day")), (key(D + H, 0), obj("h1"))]);
        let versions = BTreeMap::from([
            (
                key(D, 0),
                vec![
                    ver("v3", "day", true),
                    ver("v2", "h0", false),
                    ver("v1", "day", false),
                ],
            ),
            (key(D + H, 0), vec![ver("w1", "h1", true)]),
        ]);
        (ms, objects, versions)
    }

    /// Real-AWS F1: after a correct repair the off-grid hourly manifest's
    /// claim is overwritten (by the restored daily bytes). Its window lies
    /// inside the kept daily window, so the kept grid covers it: no blocker.
    /// The overlap is still a finding (exit 4) until the other grid is
    /// removed.
    #[test]
    fn after_a_full_repair_there_is_no_blocker_and_the_overlap_is_still_a_finding() {
        let (ms, objects, versions) = repaired_daily_over_hourly();
        let g = blockers_of(&ms, &objects, Some(&versions), DAY);
        assert!(g.repair_blockers.is_empty(), "{:?}", g.repair_blockers);
        // Every kept-grid claim is current; the hourly claim is overwritten.
        for m in &g.manifest_inventory {
            for o in &m.objects {
                assert_eq!(
                    o.needs_restore,
                    m.on_kept_grid == Some(false) && o.key == key(D, 0),
                    "{m:?}"
                );
            }
        }
        assert!(g.affected());
        let r = AuditReport {
            bucket: "b".into(),
            prefix: "s4logs".into(),
            versioning: "Enabled".into(),
            groups_scanned: 1,
            groups: vec![g],
            unparsed_manifest_keys: Vec::new(),
            deleted_manifest_keys: Vec::new(),
            manifest_history_conflicts: Vec::new(),
        };
        assert!(
            r.has_findings(),
            "exit 4 stays until the other grid is removed"
        );
        let text = report_lines(&r).join("\n");
        assert!(text.contains("repair preconditions hold"), "{text}");
        assert!(!text.contains("repair blocked"), "{text}");
    }

    /// Mid-repair: one of two overwritten objects of the kept window was
    /// restored. Both the kept window (one claim left to restore) and the
    /// off-grid window (its claim now overwritten by the restored bytes) are
    /// damaged ranges, and the kept window covers both.
    #[test]
    fn mid_repair_with_one_of_two_objects_restored_has_no_blocker() {
        let day = w(D, D + DAY);
        let hour = w(D, D + H);
        let ms = vec![
            (
                day,
                Some(manifest(day, &[(key(D, 0), "day0"), (key(D, 1), "day1")])),
            ),
            (
                hour,
                Some(manifest(hour, &[(key(D, 0), "h0"), (key(D, 1), "h1")])),
            ),
        ];
        let objects = BTreeMap::from([(key(D, 0), obj("day0")), (key(D, 1), obj("h1"))]);
        let versions = BTreeMap::from([
            (
                key(D, 0),
                vec![
                    ver("a3", "day0", true),
                    ver("a2", "h0", false),
                    ver("a1", "day0", false),
                ],
            ),
            (
                key(D, 1),
                vec![ver("b2", "h1", true), ver("b1", "day1", false)],
            ),
        ]);
        let g = blockers_of(&ms, &objects, Some(&versions), DAY);
        assert!(g.repair_blockers.is_empty(), "{:?}", g.repair_blockers);
        let restore: Vec<(bool, String)> = g
            .manifest_inventory
            .iter()
            .flat_map(|m| {
                m.objects
                    .iter()
                    .filter(|o| o.needs_restore)
                    .map(|o| (m.on_kept_grid == Some(true), o.key.clone()))
            })
            .collect();
        assert_eq!(restore, vec![(true, key(D, 1)), (false, key(D, 0))]);
    }

    /// The kept grid truly does not cover the damaged range: 1h kept, but
    /// only the first hour of the daily range has an hourly manifest.
    #[test]
    fn a_kept_grid_that_does_not_cover_the_damaged_range_is_a_blocker() {
        let (ms, objects, versions) = repaired_daily_over_hourly();
        let g = blockers_of(&ms, &objects, Some(&versions), H);
        assert!(not_covered(&g), "{:?}", g.repair_blockers);
        // A grid with no manifest at all.
        let g = blockers_of(&ms, &objects, Some(&versions), 30 * 60_000);
        assert!(not_covered(&g), "{:?}", g.repair_blockers);
    }

    /// Two kept windows with a gap between them inside the damaged range.
    #[test]
    fn kept_windows_with_a_gap_are_a_blocker() {
        let three = w(D, D + 3 * H);
        let ms = vec![
            (three, Some(manifest(three, &[(key(D, 0), "t")]))),
            (
                w(D, D + H),
                Some(manifest(w(D, D + H), &[(key(D, 0), "h0")])),
            ),
            (
                w(D + 2 * H, D + 3 * H),
                Some(manifest(
                    w(D + 2 * H, D + 3 * H),
                    &[(key(D + 2 * H, 0), "h2")],
                )),
            ),
        ];
        let objects = BTreeMap::from([(key(D, 0), obj("h0")), (key(D + 2 * H, 0), obj("h2"))]);
        let versions = BTreeMap::from([
            (
                key(D, 0),
                vec![ver("v2", "h0", true), ver("v1", "t", false)],
            ),
            (key(D + 2 * H, 0), vec![ver("w1", "h2", true)]),
        ]);
        let g = blockers_of(&ms, &objects, Some(&versions), H);
        assert!(not_covered(&g), "{:?}", g.repair_blockers);
        // The 3h grid itself covers its range.
        let g = blockers_of(&ms, &objects, Some(&versions), 3 * H);
        assert!(!not_covered(&g), "{:?}", g.repair_blockers);
    }

    /// Codex F1 R1 Low: coverage assembled from several kept windows that
    /// each overlap only part of the damaged range, one of them a day-end
    /// remainder: 7h grid `[14h,21h)` + `[21h,24h)` cover an off-grid
    /// `[20h,22h)` window. An unreadable kept manifest still blocks.
    #[test]
    fn partial_overlaps_and_a_day_end_remainder_cover_the_range() {
        let a = w(D + 14 * H, D + 21 * H);
        let b = w(D + 21 * H, D + DAY);
        let off = w(D + 20 * H, D + 22 * H);
        let ms = vec![
            (a, Some(manifest(a, &[(key(D + 14 * H, 0), "a")]))),
            (b, Some(manifest(b, &[(key(D + 21 * H, 0), "b")]))),
            (off, Some(manifest(off, &[(key(D + 20 * H, 0), "o")]))),
        ];
        // The off-grid object was overwritten (e.g. by a later re-drain).
        let objects = BTreeMap::from([
            (key(D + 14 * H, 0), obj("a")),
            (key(D + 21 * H, 0), obj("b")),
            (key(D + 20 * H, 0), obj("x")),
        ]);
        let versions = BTreeMap::from([
            (key(D + 14 * H, 0), vec![ver("a1", "a", true)]),
            (key(D + 21 * H, 0), vec![ver("b1", "b", true)]),
            (
                key(D + 20 * H, 0),
                vec![ver("o2", "x", true), ver("o1", "o", false)],
            ),
        ]);
        let g = blockers_of(&ms, &objects, Some(&versions), 7 * H);
        assert_eq!(
            g.manifest_inventory
                .iter()
                .map(|m| m.on_kept_grid)
                .collect::<Vec<_>>(),
            vec![Some(true), Some(true), Some(false)]
        );
        assert!(g.manifest_inventory[2].objects[0].needs_restore);
        assert!(g.repair_blockers.is_empty(), "{:?}", g.repair_blockers);

        // Without the remainder window the range is not covered.
        let g = blockers_of(
            &[ms[0].clone(), ms[2].clone()],
            &objects,
            Some(&versions),
            7 * H,
        );
        assert!(not_covered(&g), "{:?}", g.repair_blockers);

        // The remainder's manifest is unreadable: its window still counts
        // for coverage, but the unreadable manifest blocks on its own.
        let unreadable = vec![ms[0].clone(), (b, None), ms[2].clone()];
        let g = analyze_group(GroupInputs {
            account: "1",
            log_group: "/g",
            manifests: &unreadable,
            unreadable_manifests: vec!["b (bad json)".into()],
            objects: &objects,
            versions: Some(&versions),
            keep_window_ms: Some(7 * H),
            versioning_enabled: true,
        });
        assert_eq!(
            g.repair_blockers,
            vec!["1 unreadable or mismatched manifest(s)"]
        );
    }

    /// The other blockers stay in the repaired state: versioning not
    /// Enabled, an unreadable manifest, no version holding a recorded ETag.
    #[test]
    fn other_blockers_are_reported_in_the_repaired_state() {
        let (ms, objects, versions) = repaired_daily_over_hourly();
        let base = || GroupInputs {
            account: "1",
            log_group: "/g",
            manifests: &ms,
            unreadable_manifests: Vec::new(),
            objects: &objects,
            versions: Some(&versions),
            keep_window_ms: Some(DAY),
            versioning_enabled: true,
        };
        let g = analyze_group(GroupInputs {
            versioning_enabled: false,
            ..base()
        });
        assert_eq!(g.repair_blockers, vec!["bucket versioning is not Enabled"]);

        let g = analyze_group(GroupInputs {
            unreadable_manifests: vec!["k (bad json)".into()],
            ..base()
        });
        assert_eq!(
            g.repair_blockers,
            vec!["1 unreadable or mismatched manifest(s)"]
        );

        // The hourly bytes h0 are in no version any more.
        let mut no_h0 = versions.clone();
        no_h0.insert(
            key(D, 0),
            vec![ver("v3", "day", true), ver("v1", "day", false)],
        );
        let g = analyze_group(GroupInputs {
            versions: Some(&no_h0),
            ..base()
        });
        assert_eq!(g.repair_blockers.len(), 1, "{:?}", g.repair_blockers);
        assert!(
            g.repair_blockers[0].starts_with("no object version holds the recorded bytes of"),
            "{:?}",
            g.repair_blockers
        );
    }

    #[test]
    fn every_claim_carries_its_version_id() {
        // Codex R3 High: the discarded grid's current bytes must be
        // locatable by version before anything is restored.
        let day = w(D, D + DAY);
        let ms = vec![
            (day, Some(manifest(day, &[(key(D, 0), "day")]))),
            (
                w(D, D + H),
                Some(manifest(w(D, D + H), &[(key(D, 0), "h0")])),
            ),
        ];
        let objects = BTreeMap::from([(key(D, 0), obj("h0"))]);
        let versions = BTreeMap::from([(
            key(D, 0),
            vec![
                VersionInfo {
                    version_id: "v2".into(),
                    etag: "h0".into(),
                    size: 1,
                    is_latest: true,
                    delete_marker: false,
                },
                VersionInfo {
                    version_id: "v1".into(),
                    etag: "day".into(),
                    size: 1,
                    is_latest: false,
                    delete_marker: false,
                },
            ],
        )]);
        let g = run(&ms, &objects, Some(&versions));
        let k = &g.multi_window_keys[0];
        assert_eq!(k.claims[0].status, ClaimStatus::Current);
        assert_eq!(k.claims[0].version_id.as_deref(), Some("v2"));
        assert_eq!(k.claims[1].version_id.as_deref(), Some("v1"));
    }

    #[test]
    fn same_etag_but_other_size_is_not_current() {
        // Codex R13 High: ETag alone is not enough.
        let win = w(D, D + H);
        let ms = vec![(win, Some(manifest(win, &[(key(D, 0), "a")])))];
        let objects = BTreeMap::from([(
            key(D, 0),
            ObjectInfo {
                etag: "a".into(),
                size: 99,
            },
        )]);
        let g = run(&ms, &objects, None);
        assert!(g.affected());
        assert_eq!(
            g.changed_objects[0].claims[0].status,
            ClaimStatus::Overwritten
        );
    }

    #[test]
    fn version_cross_check_and_size_matched_recovery() {
        // Codex R14 High: versions must agree with the current listing, and
        // a recovery version must match the recorded size too.
        let cur = BTreeMap::from([(key(D, 0), obj("a"))]);
        let good = BTreeMap::from([(
            key(D, 0),
            vec![VersionInfo {
                version_id: "v1".into(),
                etag: "a".into(),
                size: 1,
                is_latest: true,
                delete_marker: false,
            }],
        )]);
        assert!(check_versions_match_current(&cur, &good).is_ok());
        assert!(check_versions_match_current(&cur, &BTreeMap::new()).is_err());
        let wrong_size = BTreeMap::from([(
            key(D, 0),
            vec![VersionInfo {
                size: 7,
                ..good[&key(D, 0)][0].clone()
            }],
        )]);
        assert!(check_versions_match_current(&cur, &wrong_size).is_err());
        // Codex R15 High: a latest version missing from the object listing.
        assert!(check_versions_match_current(&BTreeMap::new(), &good).is_err());

        let day = w(D, D + DAY);
        let ms = vec![(day, Some(manifest(day, &[(key(D, 0), "day")])))];
        let objects = BTreeMap::from([(key(D, 0), obj("h0"))]);
        let vs = BTreeMap::from([(
            key(D, 0),
            vec![VersionInfo {
                version_id: "old".into(),
                etag: "day".into(),
                size: 5,
                is_latest: false,
                delete_marker: false,
            }],
        )]);
        let g = run(&ms, &objects, Some(&vs));
        let c = &g.manifest_inventory[0].objects[0].claim;
        assert_eq!(c.recoverable_version_id, None, "size 5 != body_len 1");
        assert!(
            g.repair_blockers
                .iter()
                .any(|b| b.contains("no object version"))
        );
    }

    #[test]
    fn page_markers_fail_closed() {
        // Codex R1 High: partial listings must not look complete.
        assert_eq!(next_page_marker(None, false, None).unwrap(), None);
        assert_eq!(
            next_page_marker(Some("t2".into()), false, Some("t1")).unwrap(),
            Some("t2".into()),
            "a marker is followed even when IsTruncated is false/missing"
        );
        assert!(next_page_marker(None, true, Some("t1")).is_err());
        assert!(next_page_marker(Some("t1".into()), true, Some("t1")).is_err());
        assert!(next_page_marker(Some(String::new()), true, None).is_err());
        assert!(
            next_page_marker(Some(String::new()), false, None).is_err(),
            "Codex R10: an empty marker is never a clean end"
        );
    }
}
