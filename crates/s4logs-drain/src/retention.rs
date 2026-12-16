//! Fail-closed retention gate (DESIGN.md §6 step 4, §7).
//!
//! `PutRetentionPolicy` is only allowed once **every** window that holds (or
//! could hold) events older than the proposed cutoff has a manifest —
//! including the window the cutoff falls inside (see
//! [`crate::window::windows_covering`]). If coverage cannot be proven, the
//! gate does **nothing**. Default is report-only; the actual API call
//! additionally requires `apply = true` (`--apply-retention` in wave 2D).

use s4logs_core::layout::manifest_key;

use crate::cw::CwSource;
use crate::job::DrainError;
use crate::manifest::{ManifestStore, manifest_covers_window};
use crate::window::{DAY_MS, Window, windows_covering};

/// Inputs to the retention gate.
#[derive(Debug, Clone)]
pub struct RetentionRequest {
    pub account: String,
    /// Raw CloudWatch log group name.
    pub log_group: String,
    /// Proposed CW retention, days (must be > 0; AWS validates the exact
    /// allowed set on apply).
    pub retention_days: i32,
    /// Where coverage must start — typically the log group creation time.
    pub coverage_from_ms: i64,
    /// "Now" for the cutoff computation (injectable for tests; CLI passes
    /// wall clock).
    pub now_ms: i64,
    /// Drain window length used for this group (must match what the drain
    /// ran with, or the manifest grid won't line up).
    pub window_ms: i64,
}

/// Outcome of the gate. `allowed()` ⇔ no missing and no conflicting windows; `applied` is true
/// only if `PutRetentionPolicy` was actually called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPlan {
    pub log_group: String,
    pub retention_days: i32,
    /// Events older than this would be expired by the proposed retention.
    pub cutoff_ms: i64,
    /// Windows that must have manifests (start < cutoff).
    pub required_windows: Vec<Window>,
    /// Required windows with no manifest — must be empty to proceed.
    pub missing_windows: Vec<Window>,
    /// Manifest windows that overlap a manifest of another extent anywhere
    /// in the group (another `--window` grid; data may have been
    /// overwritten). Must be empty to proceed, whatever the cutoff.
    pub conflicting_windows: Vec<Window>,
    /// Other manifest windows of the group (newer than the cutoff, or of
    /// another grid) whose listed manifest cannot be read (or is gone by the
    /// time it is fetched). Must be empty
    /// to proceed: once applied, the policy keeps expiring events as they
    /// age into those windows.
    pub unreadable_windows: Vec<Window>,
    pub applied: bool,
}

impl RetentionPlan {
    /// Fail-closed verdict: true only when every required window is covered
    /// and the group has no conflicting (overlapping, unequal) manifests.
    pub fn allowed(&self) -> bool {
        self.missing_windows.is_empty()
            && self.conflicting_windows.is_empty()
            && self.unreadable_windows.is_empty()
    }
}

/// Every window that overlaps at least one other window of the list
/// (sort + sweep: a chain of overlapping windows is one cluster, and every
/// member of a cluster of two or more overlaps some other member).
fn overlapping_windows(mut ws: Vec<Window>) -> Vec<Window> {
    ws.sort_unstable();
    ws.dedup();
    let mut out = Vec::new();
    let mut cluster: Vec<Window> = Vec::new();
    let mut max_end = i64::MIN;
    for w in ws {
        if !cluster.is_empty() && w.start_ms >= max_end {
            if cluster.len() > 1 {
                out.append(&mut cluster);
            }
            cluster.clear();
        }
        max_end = if cluster.is_empty() {
            w.end_ms
        } else {
            max_end.max(w.end_ms)
        };
        cluster.push(w);
    }
    if cluster.len() > 1 {
        out.append(&mut cluster);
    }
    out
}

/// Compute coverage without touching CloudWatch (report-only path).
pub async fn plan_retention(
    manifests: &dyn ManifestStore,
    key_prefix: &str,
    req: &RetentionRequest,
) -> Result<RetentionPlan, DrainError> {
    if req.retention_days <= 0 {
        return Err(DrainError::BadOptions(format!(
            "retention_days must be > 0, got {}",
            req.retention_days
        )));
    }
    let cutoff_ms = req
        .now_ms
        .saturating_sub(i64::from(req.retention_days).saturating_mul(DAY_MS));
    let required_windows = if cutoff_ms <= req.coverage_from_ms {
        // Nothing older than the cutoff can exist — trivially safe.
        Vec::new()
    } else {
        windows_covering(req.coverage_from_ms, cutoff_ms, req.window_ms)?
    };
    // This gate decides whether CloudWatch may DELETE logs, so a key merely
    // *existing* is not proof of coverage: a zero-byte, truncated,
    // wrong-version, or mismatched manifest object at the expected key would
    // otherwise green-light deletion of un-archived data. GET and validate
    // every required window's manifest; anything that does not decode into a
    // matching, complete manifest is treated as missing (fail-closed).
    // Manifests whose windows overlap a manifest of a different extent are
    // suspect: a re-drain on another `--window` grid could have overwritten
    // the other window's data objects (objects are named by window start
    // only), so such a manifest may claim data that is gone. Any required
    // window touching one is treated as not covered (fail-closed).
    let existing: Vec<Window> = manifests
        .list(&s4logs_core::layout::manifest_group_prefix(
            key_prefix,
            &req.account,
            &req.log_group,
        ))
        .await?
        .iter()
        .filter_map(|k| crate::manifest::parse_manifest_key_window(k))
        .collect();
    let conflicted = overlapping_windows(existing.clone());
    let mut missing_windows: Vec<Window> = Vec::new();
    for w in &required_windows {
        if conflicted
            .iter()
            .any(|c| c.start_ms < w.end_ms && w.start_ms < c.end_ms)
        {
            missing_windows.push(*w);
            continue;
        }
        let key = manifest_key(
            key_prefix,
            &req.account,
            &req.log_group,
            w.start_ms,
            w.end_ms,
        );
        let covered = match manifests.get(&key).await? {
            None => false,
            Some(bytes) => {
                manifest_covers_window(&bytes, &req.account, &req.log_group, w.start_ms, w.end_ms)
            }
        };
        if !covered {
            missing_windows.push(*w);
        }
    }
    // Every other manifest of the group must be readable too (Codex R16):
    // a corrupt manifest newer than the cutoff is not required today, but
    // the applied policy keeps expiring events as they age into it.
    let required: std::collections::HashSet<Window> = required_windows.iter().copied().collect();
    let mut unreadable_windows = Vec::new();
    let mut others: Vec<Window> = existing
        .into_iter()
        .filter(|w| !required.contains(w))
        .collect();
    others.sort_unstable();
    others.dedup();
    for w in others {
        let key = manifest_key(
            key_prefix,
            &req.account,
            &req.log_group,
            w.start_ms,
            w.end_ms,
        );
        let ok = match manifests.get(&key).await? {
            // Listed but gone by now: proves nothing (fail-closed).
            None => false,
            Some(bytes) => {
                manifest_covers_window(&bytes, &req.account, &req.log_group, w.start_ms, w.end_ms)
            }
        };
        if !ok {
            unreadable_windows.push(w);
        }
    }
    // Overlapping manifests anywhere in the group block the gate, also when
    // they are newer than the cutoff: once applied, the policy keeps
    // expiring events as they age into the damaged range.
    Ok(RetentionPlan {
        unreadable_windows,
        conflicting_windows: conflicted,
        log_group: req.log_group.clone(),
        retention_days: req.retention_days,
        cutoff_ms,
        required_windows,
        missing_windows,
        applied: false,
    })
}

/// Plan, then — only if coverage is complete **and** `apply` is true — call
/// `PutRetentionPolicy`. With `apply = false` (default) this is report-only.
/// On a coverage gap nothing is called regardless of `apply` (fail-closed).
pub async fn enforce_retention(
    cw: &dyn CwSource,
    manifests: &dyn ManifestStore,
    key_prefix: &str,
    req: &RetentionRequest,
    apply: bool,
) -> Result<RetentionPlan, DrainError> {
    let mut plan = plan_retention(manifests, key_prefix, req).await?;
    if !plan.allowed() {
        tracing::warn!(
            log_group = %req.log_group,
            missing = plan.missing_windows.len(),
            required = plan.required_windows.len(),
            "retention gate refused: coverage gap (fail-closed, nothing changed)"
        );
        return Ok(plan);
    }
    if apply {
        cw.put_retention_policy(&req.log_group, req.retention_days)
            .await?;
        plan.applied = true;
        tracing::info!(
            log_group = %req.log_group,
            retention_days = req.retention_days,
            "retention policy applied"
        );
    }
    Ok(plan)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::manifest::MemoryManifestStore;
    use crate::testutil::MockCw;
    use crate::window::HOUR_MS;
    use bytes::Bytes;
    use s4logs_core::layout::manifest_key;

    const DAY0: i64 = 1_717_545_600_000; // 2024-06-05T00:00:00Z
    const ACCT: &str = "123456789012";
    const GROUP: &str = "/aws/lambda/foo";
    const PREFIX: &str = "s4logs";

    fn req(retention_days: i32, now_ms: i64) -> RetentionRequest {
        RetentionRequest {
            account: ACCT.into(),
            log_group: GROUP.into(),
            retention_days,
            coverage_from_ms: DAY0,
            now_ms,
            window_ms: HOUR_MS,
        }
    }

    fn valid_manifest(w: &Window) -> Bytes {
        crate::manifest::Manifest {
            version: crate::manifest::MANIFEST_VERSION,
            account: ACCT.into(),
            log_group: GROUP.into(),
            window_start_ms: w.start_ms,
            window_end_ms: w.end_ms,
            objects: Vec::new(),
            record_count: 0,
            completed_at_ms: 0,
            drain_version: "test".into(),
            reconciled_at_ms: None,
            reconciled_added: None,
        }
        .to_json_bytes()
        .unwrap()
    }

    async fn seed(store: &MemoryManifestStore, windows: &[Window]) {
        for w in windows {
            store
                .put(
                    &manifest_key(PREFIX, ACCT, GROUP, w.start_ms, w.end_ms),
                    valid_manifest(w),
                )
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn full_coverage_allows_and_applies() {
        let store = MemoryManifestStore::new();
        let cw = MockCw::default();
        // now = day0 + 10d, retention 7d → cutoff = day0 + 3d → 72 windows.
        let r = req(7, DAY0 + 10 * DAY_MS);
        let required = windows_covering(DAY0, DAY0 + 3 * DAY_MS, HOUR_MS).unwrap();
        assert_eq!(required.len(), 72);
        seed(&store, &required).await;

        let plan = enforce_retention(&cw, &store, PREFIX, &r, true)
            .await
            .unwrap();
        assert!(plan.allowed());
        assert!(plan.applied);
        assert_eq!(plan.required_windows.len(), 72);
        assert_eq!(
            cw.retention_calls.lock().unwrap().as_slice(),
            &[(GROUP.to_owned(), 7)]
        );
    }

    #[tokio::test]
    async fn gap_refuses_even_with_apply_true() {
        let store = MemoryManifestStore::new();
        let cw = MockCw::default();
        let r = req(7, DAY0 + 10 * DAY_MS);
        let mut required = windows_covering(DAY0, DAY0 + 3 * DAY_MS, HOUR_MS).unwrap();
        let hole = required.remove(40);
        seed(&store, &required).await;

        let plan = enforce_retention(&cw, &store, PREFIX, &r, true)
            .await
            .unwrap();
        assert!(!plan.allowed());
        assert!(!plan.applied);
        assert_eq!(plan.missing_windows, vec![hole]);
        assert!(
            cw.retention_calls.lock().unwrap().is_empty(),
            "fail-closed: must not call AWS"
        );
    }

    #[tokio::test]
    async fn cross_grid_manifests_fail_the_gate() {
        // Codex B10 R2 Critical: an archive where a 1h re-drain overwrote the
        // objects of a 24h window still has every hourly manifest, and the
        // daily manifest claims data that is gone. Any window overlapping a
        // manifest of a different extent is treated as not covered.
        let store = MemoryManifestStore::new();
        let cw = MockCw::default();
        let r = req(7, DAY0 + 10 * DAY_MS);
        let required = windows_covering(DAY0, DAY0 + 3 * DAY_MS, HOUR_MS).unwrap();
        seed(&store, &required).await;
        seed(
            &store,
            &[Window {
                start_ms: DAY0,
                end_ms: DAY0 + DAY_MS,
            }],
        )
        .await;
        let plan = enforce_retention(&cw, &store, PREFIX, &r, true)
            .await
            .unwrap();
        assert!(!plan.allowed());
        assert_eq!(plan.missing_windows.len(), 24, "the first day is suspect");
        assert!(cw.retention_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn overlapping_manifests_after_the_cutoff_also_fail_the_gate() {
        // Codex R12 High: conflicts newer than the cutoff are not required
        // windows, but an applied policy would expire them later.
        let store = MemoryManifestStore::new();
        let cw = MockCw::default();
        let r = req(7, DAY0 + 10 * DAY_MS);
        let required = windows_covering(DAY0, DAY0 + 3 * DAY_MS + HOUR_MS, HOUR_MS).unwrap();
        seed(&store, &required).await;
        let recent = DAY0 + 8 * DAY_MS;
        seed(
            &store,
            &[
                Window {
                    start_ms: recent,
                    end_ms: recent + HOUR_MS,
                },
                Window {
                    start_ms: recent,
                    end_ms: recent + DAY_MS,
                },
            ],
        )
        .await;
        let plan = enforce_retention(&cw, &store, PREFIX, &r, true)
            .await
            .unwrap();
        assert!(!plan.allowed(), "{plan:?}");
        assert!(cw.retention_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn report_only_never_applies() {
        let store = MemoryManifestStore::new();
        let cw = MockCw::default();
        let r = req(7, DAY0 + 10 * DAY_MS);
        seed(
            &store,
            &windows_covering(DAY0, DAY0 + 3 * DAY_MS, HOUR_MS).unwrap(),
        )
        .await;

        let plan = enforce_retention(&cw, &store, PREFIX, &r, false)
            .await
            .unwrap();
        assert!(plan.allowed());
        assert!(!plan.applied);
        assert!(cw.retention_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn mid_window_cutoff_requires_containing_window() {
        let store = MemoryManifestStore::new();
        // retention 1d, now = day0 + 1d + 90min → cutoff = day0 + 90min →
        // windows [00,01) AND [01,02) both required.
        let r = req(1, DAY0 + DAY_MS + 90 * 60_000);
        seed(
            &store,
            &[Window {
                start_ms: DAY0,
                end_ms: DAY0 + HOUR_MS,
            }],
        )
        .await;
        let plan = plan_retention(&store, PREFIX, &r).await.unwrap();
        assert_eq!(plan.required_windows.len(), 2);
        assert_eq!(
            plan.missing_windows,
            vec![Window {
                start_ms: DAY0 + HOUR_MS,
                end_ms: DAY0 + 2 * HOUR_MS
            }]
        );
        assert!(!plan.allowed());
    }

    #[tokio::test]
    async fn no_data_older_than_cutoff_is_trivially_allowed() {
        let store = MemoryManifestStore::new();
        // Group created yesterday, retention 7d → cutoff before creation.
        let r = req(7, DAY0 + DAY_MS);
        let plan = plan_retention(&store, PREFIX, &r).await.unwrap();
        assert!(plan.allowed());
        assert!(plan.required_windows.is_empty());
    }

    #[tokio::test]
    async fn rejects_non_positive_retention() {
        let store = MemoryManifestStore::new();
        let r = req(0, DAY0);
        assert!(matches!(
            plan_retention(&store, PREFIX, &r).await.unwrap_err(),
            DrainError::BadOptions(_)
        ));
    }

    /// Codex R16 High 5: an unreadable manifest newer than the cutoff is
    /// not a required window today, but once the policy is applied CloudWatch
    /// keeps expiring events as they age into it. It blocks the gate.
    #[tokio::test]
    async fn unreadable_manifest_newer_than_the_cutoff_blocks_the_gate() {
        let now = DAY0 + 10 * DAY_MS;
        let r = req(7, now);
        let required = windows_covering(DAY0, DAY0 + 3 * DAY_MS, HOUR_MS).unwrap();
        let store = MemoryManifestStore::new();
        seed(&store, &required).await;
        assert!(plan_retention(&store, PREFIX, &r).await.unwrap().allowed());
        // A recent window (newer than the 7-day cutoff) with a corrupt
        // manifest.
        let recent = Window {
            start_ms: now - DAY_MS,
            end_ms: now - DAY_MS + HOUR_MS,
        };
        store
            .put(
                &manifest_key(PREFIX, ACCT, GROUP, recent.start_ms, recent.end_ms),
                Bytes::from_static(b"{\"version\""),
            )
            .await
            .unwrap();
        let plan = plan_retention(&store, PREFIX, &r).await.unwrap();
        assert!(!plan.allowed(), "{plan:?}");
        assert_eq!(plan.unreadable_windows, vec![recent]);
        assert!(plan.missing_windows.is_empty());
    }

    /// Codex R18 High: a manifest that LIST returned but GET no longer finds
    /// (deleted in between) is not proof of anything: it blocks the gate.
    #[tokio::test]
    async fn listed_then_vanished_manifest_blocks_the_gate() {
        struct Vanishing(MemoryManifestStore, Window);
        #[async_trait::async_trait]
        impl ManifestStore for Vanishing {
            async fn exists(&self, key: &str) -> Result<bool, crate::manifest::ManifestError> {
                self.0.exists(key).await
            }
            async fn get(
                &self,
                key: &str,
            ) -> Result<Option<Bytes>, crate::manifest::ManifestError> {
                let w = self.1;
                if key == manifest_key(PREFIX, ACCT, GROUP, w.start_ms, w.end_ms) {
                    return Ok(None);
                }
                self.0.get(key).await
            }
            async fn put(
                &self,
                key: &str,
                body: Bytes,
            ) -> Result<(), crate::manifest::ManifestError> {
                self.0.put(key, body).await
            }
            async fn list(
                &self,
                prefix: &str,
            ) -> Result<Vec<String>, crate::manifest::ManifestError> {
                self.0.list(prefix).await
            }
        }
        let now = DAY0 + 10 * DAY_MS;
        let required = windows_covering(DAY0, DAY0 + 3 * DAY_MS, HOUR_MS).unwrap();
        let inner = MemoryManifestStore::new();
        seed(&inner, &required).await;
        let recent = Window {
            start_ms: now - DAY_MS,
            end_ms: now - DAY_MS + HOUR_MS,
        };
        seed(&inner, &[recent]).await;
        let store = Vanishing(inner, recent);
        let plan = plan_retention(&store, PREFIX, &req(7, now)).await.unwrap();
        assert!(!plan.allowed(), "{plan:?}");
        assert_eq!(plan.unreadable_windows, vec![recent]);
    }

    #[tokio::test]
    async fn corrupt_or_partial_manifest_does_not_count_as_coverage() {
        // The gate decides whether CloudWatch may DELETE logs. A manifest
        // object that exists at the right key but is empty / truncated /
        // wrong-account must be treated as a gap (fail-closed), or a partial
        // archive could green-light deletion of un-archived data.
        let r = req(7, DAY0 + 10 * DAY_MS);
        let required = windows_covering(DAY0, DAY0 + 3 * DAY_MS, HOUR_MS).unwrap();

        // (a) zero-byte object at every required key
        let store = MemoryManifestStore::new();
        for w in &required {
            store
                .put(
                    &manifest_key(PREFIX, ACCT, GROUP, w.start_ms, w.end_ms),
                    Bytes::from_static(b""),
                )
                .await
                .unwrap();
        }
        assert!(
            !plan_retention(&store, PREFIX, &r).await.unwrap().allowed(),
            "zero-byte manifests must not satisfy coverage"
        );

        // (b) valid JSON but wrong account at one window → that window is a gap
        let store = MemoryManifestStore::new();
        seed(&store, &required).await;
        let bad = &required[5];
        let mut m = crate::manifest::Manifest::from_json_bytes(&valid_manifest(bad)).unwrap();
        m.account = "999999999999".into();
        store
            .put(
                &manifest_key(PREFIX, ACCT, GROUP, bad.start_ms, bad.end_ms),
                m.to_json_bytes().unwrap(),
            )
            .await
            .unwrap();
        let plan = plan_retention(&store, PREFIX, &r).await.unwrap();
        assert!(!plan.allowed(), "account-mismatched manifest is a gap");
        assert_eq!(plan.missing_windows, vec![*bad]);
    }
}
