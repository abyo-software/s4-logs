//! `s4logs drain` — Mode A wiring (DESIGN.md §7, §9, §11.4): glob/--all
//! group discovery, one independent DrainJob per group (failures skip +
//! aggregate, exit 1), the fail-closed retention gate per successful group,
//! and human-readable reports.

use std::sync::Arc;

use anyhow::{Context, Result};
use s4logs_core::store::ObjectStore;
use s4logs_drain::{
    AwsCwSource, DrainOptions, DrainReport, GroupSelector, LogGroupInfo, MultiDrainReport,
    OVERLAP_CONFLICTS_SHOWN, ObjectStoreChunkReader, ObjectStoreManifestStore, OverlapRefusal,
    Progress, ProgressEvent, ReconcileJob, ReconcileReport, Refusal, RetentionPlan,
    RetentionRequest, UnreadableManifestRefusal, discover_log_groups, drain_groups,
    enforce_retention, format_window_len,
};

use crate::aws;
use crate::cli::{DrainArgs, GlobalArgs, RefusedError, StorageClassArg, UsageError};
use crate::timearg::{fmt_ts, format_bytes};

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(super) fn selector(args: &DrainArgs) -> Result<GroupSelector> {
    if args.all {
        return Ok(GroupSelector::All);
    }
    let Some(pattern) = &args.log_group else {
        // clap's ArgGroup makes this unreachable; typed error just in case.
        return Err(UsageError("one of --log-group / --all is required".into()).into());
    };
    GroupSelector::parse(pattern).map_err(|e| UsageError(format!("{e:#}")).into())
}

pub async fn run(global: &GlobalArgs, args: &DrainArgs) -> Result<()> {
    if args.follow {
        // Resident-archiver mode (DESIGN.md §15) — separate wiring.
        return super::follow::run(global, args).await;
    }
    if let (Some(f), Some(t)) = (args.from, args.to)
        && f >= t
    {
        return Err(UsageError(format!(
            "--from ({}) must be before --to ({})",
            fmt_ts(f),
            fmt_ts(t)
        ))
        .into());
    }
    let selector = selector(args)?;
    let bucket = global.require_bucket()?;
    let account = global.require_account()?;

    let clients = aws::load(global).await;
    let store = ObjectStore::new(clients.s3(), bucket, &global.prefix)
        .with_storage_class(args.storage_class.map(StorageClassArg::to_sdk));
    let cw = Arc::new(AwsCwSource::new(clients.cwl()));
    let sink = Arc::new(store.clone());
    let reader_store = store.clone();
    let manifests = Arc::new(ObjectStoreManifestStore::new(store));

    let groups = discover_log_groups(&*cw, &selector)
        .await
        .context("discovering log groups")?;
    if groups.is_empty() {
        return Err(UsageError(format!("no log groups match {}", selector.describe())).into());
    }
    if groups.len() > 1 {
        tracing::info!(
            groups = groups.len(),
            group_concurrency = args.group_concurrency,
            "draining multiple log groups"
        );
    }

    let mut base = DrainOptions::new(account.clone(), String::new());
    base.from_ms = args.from;
    base.to_ms = args.to;
    base.window_ms = args.window;
    base.chunk_target_bytes = args.chunk_target;
    base.concurrency = args.concurrency;
    base.dry_run = args.dry_run;
    base.shard_streams = args.shard_streams.max(1);
    if args.progress {
        base.progress = Progress::callback(progress_renderer());
    }
    let window_ms = base.window_ms;

    // (group name, outcome) — drives the retention pass and the exit code
    // for both run modes.
    let outcomes: Vec<(String, Outcome)> = if args.reconcile {
        // Repair mode: re-page manifested windows too, dedup by event
        // identity, append only what is missing. Groups run sequentially —
        // reconcile is a targeted repair tool, not a throughput path.
        let reader = Arc::new(ObjectStoreChunkReader::new(reader_store));
        let mut outcomes = Vec::with_capacity(groups.len());
        for (name, _) in &groups {
            let mut opts = base.clone();
            opts.log_group = name.clone();
            let job = ReconcileJob::new(
                cw.clone(),
                sink.clone(),
                manifests.clone(),
                reader.clone(),
                opts,
            );
            match job.run().await {
                Ok(report) => {
                    for line in reconcile_lines(&report) {
                        println!("{line}");
                    }
                    outcomes.push((name.clone(), Outcome::Ok));
                }
                Err(err) => {
                    if let Some(refusal) = err.refusal() {
                        for line in refusal_lines("Reconcile", refusal, &global.prefix) {
                            println!("{line}");
                        }
                        outcomes.push((name.clone(), Outcome::Refused));
                    } else {
                        println!("Reconcile FAILED for {name:?}: {err:#}");
                        outcomes.push((name.clone(), Outcome::Failed));
                    }
                }
            }
        }
        outcomes
    } else {
        let multi = drain_groups(
            cw.clone(),
            sink,
            manifests.clone(),
            &base,
            groups.clone(),
            args.group_concurrency,
        )
        .await;

        for g in &multi.groups {
            match &g.result {
                Ok(report) => {
                    for line in report_lines(report) {
                        println!("{line}");
                    }
                }
                Err(err) => {
                    if let Some(refusal) = err.refusal() {
                        for line in refusal_lines("Drain", refusal, &global.prefix) {
                            println!("{line}");
                        }
                    } else {
                        println!("Drain FAILED for {:?}: {err:#}", g.log_group);
                    }
                }
            }
        }
        for line in aggregate_lines(&multi) {
            println!("{line}");
        }
        multi
            .groups
            .iter()
            .map(|g| {
                let outcome = match &g.result {
                    Ok(_) => Outcome::Ok,
                    Err(e) if e.refusal().is_some() => Outcome::Refused,
                    Err(_) => Outcome::Failed,
                };
                (g.log_group.clone(), outcome)
            })
            .collect()
    };

    if let Some(retention_days) = args.retention_days {
        let apply = args.apply_retention && !args.dry_run;
        if args.apply_retention && args.dry_run {
            tracing::warn!("--dry-run: retention stays report-only despite --apply-retention");
        }
        let infos: std::collections::HashMap<&str, &LogGroupInfo> =
            groups.iter().map(|(n, i)| (n.as_str(), i)).collect();
        for (name, outcome) in &outcomes {
            match outcome {
                Outcome::Ok => {}
                Outcome::Failed => {
                    println!("Retention gate for {name:?}: skipped (drain failed)");
                    continue;
                }
                Outcome::Refused => {
                    println!("Retention gate for {name:?}: skipped (drain refused)");
                    continue;
                }
            }
            // Coverage must start at the log group creation time (DESIGN.md
            // §6 step 4) — anything older than that cannot hold events. The
            // discovery info already carries it; no extra DescribeLogGroups.
            let Some(info) = infos.get(name.as_str()) else {
                continue; // unreachable: outcomes preserve the name set
            };
            let req = RetentionRequest {
                account: account.clone(),
                log_group: name.clone(),
                retention_days,
                coverage_from_ms: info.creation_time_ms,
                now_ms: now_ms(),
                window_ms,
            };
            let plan = enforce_retention(&*cw, &*manifests, &global.prefix, &req, apply)
                .await
                .with_context(|| format!("retention gate for {name:?}"))?;
            for line in retention_lines(&plan, apply) {
                println!("{line}");
            }
        }
    }

    exit_status(&outcomes)
}

/// Per-group result of a drain / reconcile run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Ok,
    Failed,
    /// Refused before writing ([`Refusal`]: overlapping `--window` grid, or
    /// an unreadable manifest over existing data objects).
    Refused,
}

/// Exit status: any real failure → error (exit 1, refusals included in the
/// list); only refusals → [`RefusedError`] (exit 3); else ok.
fn exit_status(outcomes: &[(String, Outcome)]) -> Result<()> {
    let names = |want: Outcome| -> Vec<&str> {
        outcomes
            .iter()
            .filter(|(_, o)| *o == want)
            .map(|(n, _)| n.as_str())
            .collect()
    };
    let failed = names(Outcome::Failed);
    let refused = names(Outcome::Refused);
    if !failed.is_empty() {
        let also = if refused.is_empty() {
            String::new()
        } else {
            format!(
                "; {} refused (nothing written for them; see the REFUSED lines): {}",
                refused.len(),
                refused.join(", ")
            )
        };
        anyhow::bail!(
            "{} of {} log group(s) failed: {}{also}",
            failed.len(),
            outcomes.len(),
            failed.join(", ")
        );
    }
    if !refused.is_empty() {
        return Err(RefusedError(format!(
            "{} of {} log group(s) refused (nothing written for the refused group(s), see \
             the REFUSED lines; other groups completed): {}",
            refused.len(),
            outcomes.len(),
            refused.join(", ")
        ))
        .into());
    }
    Ok(())
}

/// Human rendering of a refusal (pure; unit-tested).
fn refusal_lines(what: &str, r: &Refusal, prefix: &str) -> Vec<String> {
    match r {
        Refusal::UnreadableManifest(u) => unreadable_lines(what, u, prefix),
        Refusal::OverlappingWindow(o) => overlap_lines(what, o, prefix),
        // `Refusal` is non-exhaustive: any future kind still prints its
        // reason and keeps exit code 3.
        other => vec![format!(
            "{what} REFUSED for {:?}: {other}",
            other.log_group()
        )],
    }
}

/// Unreadable manifest over existing data objects: windows, problem, data
/// objects at risk, next steps.
fn unreadable_lines(what: &str, r: &UnreadableManifestRefusal, prefix: &str) -> Vec<String> {
    let mut lines = vec![
        format!("{what} REFUSED for {:?}: nothing was written.", r.log_group),
        format!(
            "  reason   : {} window(s) have a manifest that exists but cannot be read, and \
             data objects of those windows already exist. Draining them again would \
             rewrite those objects with what CloudWatch still holds, which after retention \
             can be less than the archive.",
            r.windows.len()
        ),
        "  windows:".to_owned(),
    ];
    for u in r.windows.iter().take(OVERLAP_CONFLICTS_SHOWN) {
        lines.push(format!(
            "    {} .. {} ({}): {} data object(s), e.g. {}",
            fmt_ts(u.window.start_ms),
            fmt_ts(u.window.end_ms),
            format_window_len(u.window.end_ms - u.window.start_ms),
            u.data_objects,
            u.first_data_key
        ));
        lines.push(format!("      manifest {}: {}", u.manifest_key, u.problem));
    }
    if r.windows.len() > OVERLAP_CONFLICTS_SHOWN {
        lines.push(format!(
            "    ... and {} more",
            r.windows.len() - OVERLAP_CONFLICTS_SHOWN
        ));
    }
    lines.push("  next steps (there is no flag that overwrites):".to_owned());
    lines.push(format!(
        "    - check the archive: s4logs audit-archive --log-group {:?}",
        r.log_group
    ));
    lines.push(
        "    - versioned bucket: restore the manifest from its previous object version, \
         then re-run"
            .to_owned(),
    );
    lines.push(
        "    - otherwise: only after verifying that CloudWatch still holds the whole \
         window, move the unreadable manifest and the window's data objects (and their \
         index sidecars) aside yourself, then re-run"
            .to_owned(),
    );
    lines.push(format!(
        "    - to archive the range again from scratch, drain under a new --prefix (the \
         existing archive stays readable with --prefix {prefix})"
    ));
    lines
}

/// Overlap refusal: reason, conflicting manifest windows, next steps.
fn overlap_lines(what: &str, r: &OverlapRefusal, prefix: &str) -> Vec<String> {
    let w = r.window;
    let mut lines = vec![
        format!("{what} REFUSED for {:?}: nothing was written.", r.log_group),
        format!(
            "  reason   : window {} .. {} ({}) overlaps {} already-drained window(s) of a \
             different size{}. Data objects are named by window start only: where windows \
             share a start, draining another --window grid overwrites archived data while \
             the existing manifest still claims it; other overlaps archive the same time \
             twice.",
            fmt_ts(w.start_ms),
            fmt_ts(w.end_ms),
            format_window_len(w.end_ms - w.start_ms),
            r.conflicts.len(),
            if r.refused_windows > 1 {
                format!(" ({} requested windows conflict)", r.refused_windows)
            } else {
                String::new()
            }
        ),
        "  conflicts with existing manifest window(s):".to_owned(),
    ];
    for c in r.conflicts.iter().take(OVERLAP_CONFLICTS_SHOWN) {
        lines.push(format!(
            "    {} .. {} ({})",
            fmt_ts(c.start_ms),
            fmt_ts(c.end_ms),
            format_window_len(c.end_ms - c.start_ms)
        ));
    }
    if r.conflicts.len() > OVERLAP_CONFLICTS_SHOWN {
        lines.push(format!(
            "    ... and {} more",
            r.conflicts.len() - OVERLAP_CONFLICTS_SHOWN
        ));
    }
    let lens: Vec<String> = r
        .existing_window_lengths()
        .into_iter()
        .map(format_window_len)
        .collect();
    lines.push("  next steps:".to_owned());
    lines.push(format!(
        "    - re-run with the --window this range was drained with; the conflicting \
         manifests are {} long (windows are cut at UTC day boundaries, so a shorter length \
         can be a day-end remainder: check the --window of your earlier runs)",
        lens.join(" / ")
    ));
    lines.push(format!(
        "    - or archive the new window size under a new --prefix (the existing archive \
         stays readable with --prefix {prefix})"
    ));
    lines.push(format!(
        "    - check whether earlier runs already overwrote data: s4logs audit-archive \
         --log-group {:?}",
        r.log_group
    ));
    lines
}

/// Aggregate footer for multi-group drains (pure; empty for single-group
/// runs, whose per-group report already says everything).
fn aggregate_lines(multi: &MultiDrainReport) -> Vec<String> {
    if multi.groups.len() <= 1 {
        return Vec::new();
    }
    let mut lines = report_lines(&multi.aggregate());
    let (refused, failed): (Vec<_>, Vec<_>) =
        multi.failures().partition(|(_, e)| e.refusal().is_some());
    let names = |v: &[(&str, &s4logs_drain::DrainError)]| {
        v.iter().map(|(g, _)| *g).collect::<Vec<_>>().join(", ")
    };
    if !failed.is_empty() {
        lines.push(format!(
            "  FAILED groups ({}): {}",
            failed.len(),
            names(&failed)
        ));
    }
    if !refused.is_empty() {
        lines.push(format!(
            "  REFUSED groups ({}, nothing written; see the REFUSED lines): {}",
            refused.len(),
            names(&refused)
        ));
    }
    lines
}

/// Pure report rendering (unit-tested without AWS).
fn report_lines(r: &DrainReport) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "Drain report for {:?}{}",
        r.log_group,
        if r.dry_run {
            " (dry-run: nothing written)"
        } else {
            ""
        }
    ));
    lines.push(format!(
        "  windows : {} total = {} processed ({} empty) + {} skipped (manifest exists)",
        r.windows_total, r.windows_processed, r.windows_empty, r.windows_skipped
    ));
    let dropped = if r.events_outside_window > 0 {
        format!(
            " ({} dropped outside their window)",
            r.events_outside_window
        )
    } else {
        String::new()
    };
    lines.push(format!("  records : {}{}", r.records, dropped));
    if r.compressed_bytes > 0 {
        lines.push(format!(
            "  bytes   : {} raw -> {} compressed ({:.1}x, {:.1}% of raw)",
            format_bytes(r.raw_bytes),
            format_bytes(r.compressed_bytes),
            r.raw_bytes as f64 / r.compressed_bytes as f64,
            100.0 * r.compressed_bytes as f64 / r.raw_bytes.max(1) as f64
        ));
    } else {
        lines.push(format!("  bytes   : {} raw", format_bytes(r.raw_bytes)));
    }
    lines.push(format!("  objects : {} written", r.objects_written));
    lines.push(format!(
        "  est. monthly storage: CloudWatch ${:.4} (gzip-billed, ~4x assumed) -> S3 ${:.4} (saves ${:.4}/month)",
        r.cw_monthly_storage_usd(),
        r.s3_monthly_storage_usd(),
        r.estimated_monthly_savings_usd()
    ));
    lines
}

const MISSING_WINDOWS_SHOWN: usize = 20;

/// Pure retention-plan rendering (unit-tested without AWS).
fn retention_lines(plan: &RetentionPlan, apply_requested: bool) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "Retention gate for {:?}: {} days (cutoff {})",
        plan.log_group,
        plan.retention_days,
        fmt_ts(plan.cutoff_ms)
    ));
    lines.push(format!(
        "  required windows: {}, missing manifests: {}",
        plan.required_windows.len(),
        plan.missing_windows.len()
    ));
    if !plan.conflicting_windows.is_empty() {
        lines.push(format!(
            "  REFUSED (fail-closed): nothing changed. {} manifest window(s) of this group \
             overlap manifests of another --window grid, so archived data may have been \
             overwritten. Run s4logs audit-archive --log-group {:?} \
             (docs/archive-overwrite-recovery.md).",
            plan.conflicting_windows.len(),
            plan.log_group
        ));
    } else if !plan.unreadable_windows.is_empty() {
        lines.push(format!(
            "  REFUSED (fail-closed): nothing changed. {} manifest(s) of this group exist \
             but cannot be read (first: {} .. {}). Run s4logs audit-archive --log-group {:?}.",
            plan.unreadable_windows.len(),
            fmt_ts(plan.unreadable_windows[0].start_ms),
            fmt_ts(plan.unreadable_windows[0].end_ms),
            plan.log_group
        ));
    } else if !plan.allowed() {
        lines.push(
            "  REFUSED (fail-closed): nothing changed. Drain these windows first:".to_owned(),
        );
        for w in plan.missing_windows.iter().take(MISSING_WINDOWS_SHOWN) {
            lines.push(format!(
                "    {} .. {}",
                fmt_ts(w.start_ms),
                fmt_ts(w.end_ms)
            ));
        }
        if plan.missing_windows.len() > MISSING_WINDOWS_SHOWN {
            lines.push(format!(
                "    ... and {} more",
                plan.missing_windows.len() - MISSING_WINDOWS_SHOWN
            ));
        }
    } else if plan.applied {
        lines.push(format!(
            "  applied: PutRetentionPolicy({} days) succeeded",
            plan.retention_days
        ));
    } else if apply_requested {
        lines.push("  coverage OK — not applied (--dry-run)".to_owned());
    } else {
        lines.push("  coverage OK — report only (pass --apply-retention to apply)".to_owned());
    }
    lines
}

/// Human summary of a reconcile run (mirrors `report_lines`).
fn reconcile_lines(r: &ReconcileReport) -> Vec<String> {
    let tag = if r.dry_run { " (dry-run)" } else { "" };
    vec![
        format!("Reconcile report for {:?}{tag}", r.log_group),
        format!(
            "  windows : {} total = {} drained (no manifest) + {} reconciled ({} repaired)",
            r.windows_total, r.windows_drained, r.windows_reconciled, r.windows_repaired
        ),
        format!(
            "  events  : {} in CloudWatch, {} already archived, {} appended",
            r.cw_events, r.already_archived, r.appended
        ),
        format!("  objects : {} written", r.objects_written),
    ]
}

/// Throttled stderr renderer for `--progress`. Window lifecycle events are
/// always printed; per-page events are sampled (one line per 5 s) so a
/// 90-minute drain stays readable.
pub(super) fn progress_renderer() -> impl Fn(ProgressEvent) + Send + Sync + 'static {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    let last_page = Mutex::new(Instant::now() - Duration::from_secs(10));
    move |ev| match ev {
        ProgressEvent::WindowStarted { window } => {
            eprintln!("[drain] window {} started", fmt_ts(window.start_ms));
        }
        ProgressEvent::WindowSkipped { window } => {
            eprintln!(
                "[drain] window {} skipped (manifest exists)",
                fmt_ts(window.start_ms)
            );
        }
        ProgressEvent::Page {
            window,
            events,
            bytes_so_far,
        } => {
            let mut last = last_page.lock().unwrap_or_else(|e| e.into_inner());
            if last.elapsed() >= Duration::from_secs(5) {
                *last = Instant::now();
                eprintln!(
                    "[drain] window {}: +{events} events, {} so far",
                    fmt_ts(window.start_ms),
                    format_bytes(bytes_so_far)
                );
            }
        }
        ProgressEvent::ObjectWritten {
            key,
            raw_bytes,
            compressed_bytes,
        } => {
            eprintln!(
                "[drain] wrote {key} ({} -> {})",
                format_bytes(raw_bytes),
                format_bytes(compressed_bytes)
            );
        }
        ProgressEvent::WindowDone { window, records } => {
            eprintln!(
                "[drain] window {} done: {records} records",
                fmt_ts(window.start_ms)
            );
        }
        ProgressEvent::ReconcileWindowDone {
            window,
            cw_events,
            already_archived,
            appended,
        } => {
            eprintln!(
                "[drain] window {} reconciled: {cw_events} in CW, {already_archived} archived, {appended} appended",
                fmt_ts(window.start_ms)
            );
        }
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use s4logs_drain::Window;

    const DAY0: i64 = 1_717_545_600_000; // 2024-06-05T00:00:00Z
    const HOUR: i64 = 3_600_000;

    #[test]
    fn report_lines_render_savings_and_ratio() {
        let r = DrainReport {
            log_group: "/aws/lambda/foo".into(),
            dry_run: true,
            windows_total: 4,
            windows_processed: 3,
            windows_skipped: 1,
            windows_empty: 1,
            records: 1000,
            events_outside_window: 2,
            raw_bytes: 10 << 30,
            compressed_bytes: 1 << 30,
            objects_written: 0,
        };
        let lines = report_lines(&r);
        let text = lines.join("\n");
        assert!(text.contains("dry-run"), "{text}");
        assert!(
            text.contains("10.0 GiB raw -> 1.0 GiB compressed (10.0x"),
            "{text}"
        );
        assert!(text.contains("2 dropped outside"), "{text}");
        // 10 GiB raw / 4 gzip-assumed * $0.03 = $0.075 CW vs 1 GiB S3
        // ($0.023) → saves $0.052.
        assert!(text.contains("saves $0.0520/month"), "{text}");
    }

    #[test]
    fn report_lines_handle_zero_compressed() {
        let r = DrainReport::default();
        let text = report_lines(&r).join("\n");
        assert!(text.contains("0 B raw"), "{text}");
        assert!(!text.contains("NaN"), "{text}");
        assert!(!text.contains("inf"), "{text}");
    }

    fn plan(missing: Vec<Window>, applied: bool) -> RetentionPlan {
        RetentionPlan {
            log_group: "/g".into(),
            retention_days: 7,
            cutoff_ms: DAY0,
            required_windows: vec![Window {
                start_ms: DAY0 - HOUR,
                end_ms: DAY0,
            }],
            missing_windows: missing,
            conflicting_windows: Vec::new(),
            unreadable_windows: Vec::new(),
            applied,
        }
    }

    #[test]
    fn retention_refusal_lists_missing_windows() {
        let p = plan(
            vec![Window {
                start_ms: DAY0 - HOUR,
                end_ms: DAY0,
            }],
            false,
        );
        let text = retention_lines(&p, true).join("\n");
        assert!(text.contains("REFUSED"), "{text}");
        assert!(
            text.contains("2024-06-04T23:00:00.000Z .. 2024-06-05T00:00:00.000Z"),
            "{text}"
        );
    }

    #[test]
    fn aggregate_lines_only_for_multi_group_runs() {
        use s4logs_drain::{DrainError, GroupDrainResult};
        let ok = |g: &str, records: u64| GroupDrainResult {
            log_group: g.into(),
            result: Ok(DrainReport {
                log_group: g.into(),
                records,
                windows_total: 1,
                windows_processed: 1,
                ..DrainReport::default()
            }),
        };
        let single = MultiDrainReport {
            groups: vec![ok("/g", 5)],
        };
        assert!(
            aggregate_lines(&single).is_empty(),
            "single group needs no aggregate footer"
        );
        let multi = MultiDrainReport {
            groups: vec![
                ok("/a", 5),
                GroupDrainResult {
                    log_group: "/bad".into(),
                    result: Err(DrainError::BadOptions("boom".into())),
                },
                ok("/c", 7),
            ],
        };
        let text = aggregate_lines(&multi).join("\n");
        assert!(text.contains("2/3 log groups"), "{text}");
        assert!(text.contains("records : 12"), "{text}");
        assert!(text.contains("FAILED groups (1): /bad"), "{text}");
        assert!(!text.contains("REFUSED"), "{text}");

        // Codex R2 Low: refusals get their own footer, not FAILED.
        let mut multi = multi;
        multi.groups.push(GroupDrainResult {
            log_group: "/refused".into(),
            result: Err(DrainError::Refused(Box::new(Refusal::OverlappingWindow(
                refusal(),
            )))),
        });
        let text = aggregate_lines(&multi).join("\n");
        assert!(text.contains("FAILED groups (1): /bad"), "{text}");
        assert!(
            text.contains("REFUSED groups (1, nothing written"),
            "{text}"
        );
    }

    fn refusal() -> OverlapRefusal {
        OverlapRefusal {
            log_group: "/app/orders".into(),
            window: Window {
                start_ms: DAY0,
                end_ms: DAY0 + HOUR,
            },
            refused_windows: 2,
            conflicts: vec![Window {
                start_ms: DAY0,
                end_ms: DAY0 + 24 * HOUR,
            }],
        }
    }

    #[test]
    fn refusal_lines_give_reason_conflicts_and_next_steps() {
        let text =
            refusal_lines("Drain", &Refusal::OverlappingWindow(refusal()), "s4logs").join("\n");
        assert!(
            text.contains("Drain REFUSED for \"/app/orders\": nothing was written"),
            "{text}"
        );
        assert!(
            text.contains("window 2024-06-05T00:00:00.000Z .. 2024-06-05T01:00:00.000Z (1h)"),
            "{text}"
        );
        assert!(text.contains("2 requested windows conflict"), "{text}");
        assert!(
            text.contains("    2024-06-05T00:00:00.000Z .. 2024-06-06T00:00:00.000Z (24h)"),
            "{text}"
        );
        assert!(
            text.contains(
                "re-run with the --window this range was drained with; the conflicting \
                 manifests are 24h long"
            ),
            "{text}"
        );
        assert!(text.contains("new --prefix"), "{text}");
        assert!(text.contains("--prefix s4logs)"), "{text}");
        assert!(
            text.contains("s4logs audit-archive --log-group \"/app/orders\""),
            "{text}"
        );
    }

    #[test]
    fn refusal_lines_cap_the_conflict_list() {
        let mut r = refusal();
        r.conflicts = (0..(OVERLAP_CONFLICTS_SHOWN as i64 + 3))
            .map(|i| Window {
                start_ms: DAY0 + i * 2 * HOUR,
                end_ms: DAY0 + i * 2 * HOUR + 2 * HOUR,
            })
            .collect();
        let text = refusal_lines("Reconcile", &Refusal::OverlappingWindow(r), "p").join("\n");
        assert!(text.starts_with("Reconcile REFUSED"), "{text}");
        assert!(text.contains("... and 3 more"), "{text}");
        assert!(text.contains("manifests are 2h long"), "{text}");
    }

    #[test]
    fn unreadable_manifest_refusal_lines_give_reason_objects_and_next_steps() {
        let r = Refusal::UnreadableManifest(UnreadableManifestRefusal {
            log_group: "/app/orders".into(),
            windows: vec![s4logs_drain::UnreadableWindow {
                window: Window {
                    start_ms: DAY0,
                    end_ms: DAY0 + HOUR,
                },
                manifest_key: "s4logs/manifest/k.json".into(),
                problem: "manifest decode failed".into(),
                data_objects: 2,
                first_data_key: "s4logs/data/x-000000.jsonl.zst".into(),
            }],
        });
        let text = refusal_lines("Drain", &r, "s4logs").join("\n");
        assert!(
            text.contains("Drain REFUSED for \"/app/orders\": nothing was written"),
            "{text}"
        );
        assert!(text.contains("cannot be read"), "{text}");
        assert!(
            text.contains("(1h): 2 data object(s), e.g. s4logs/data/x-000000.jsonl.zst"),
            "{text}"
        );
        assert!(
            text.contains("manifest s4logs/manifest/k.json: manifest decode failed"),
            "{text}"
        );
        assert!(text.contains("no flag that overwrites"), "{text}");
        assert!(
            text.contains("s4logs audit-archive --log-group \"/app/orders\""),
            "{text}"
        );
        assert!(text.contains("new --prefix"), "{text}");
        // The aggregate footer treats it like any refusal.
        use s4logs_drain::{DrainError, GroupDrainResult};
        let multi = MultiDrainReport {
            groups: vec![
                GroupDrainResult {
                    log_group: "/a".into(),
                    result: Ok(DrainReport::default()),
                },
                GroupDrainResult {
                    log_group: "/app/orders".into(),
                    result: Err(DrainError::Refused(Box::new(r))),
                },
            ],
        };
        let text = aggregate_lines(&multi).join("\n");
        assert!(
            text.contains("REFUSED groups (1, nothing written"),
            "{text}"
        );
        assert!(!text.contains("FAILED"), "{text}");
    }

    #[test]
    fn exit_status_distinguishes_refusals_from_failures() {
        use crate::cli::RefusedError;
        let o = |n: &str, x: Outcome| (n.to_owned(), x);
        assert!(exit_status(&[o("/a", Outcome::Ok)]).is_ok());

        let only_refused =
            exit_status(&[o("/a", Outcome::Ok), o("/b", Outcome::Refused)]).unwrap_err();
        let refused = only_refused
            .downcast_ref::<RefusedError>()
            .expect("refusal-only runs map to RefusedError (exit 3)");
        assert!(
            refused.0.contains("1 of 2 log group(s) refused"),
            "{refused}"
        );

        let mixed =
            exit_status(&[o("/b", Outcome::Refused), o("/c", Outcome::Failed)]).unwrap_err();
        assert!(
            mixed.downcast_ref::<RefusedError>().is_none(),
            "a real failure dominates (exit 1)"
        );
        let msg = format!("{mixed}");
        assert!(msg.contains("1 of 2 log group(s) failed: /c"), "{msg}");
        assert!(
            msg.contains("1 refused (nothing written for them; see the REFUSED lines): /b"),
            "{msg}"
        );
    }

    #[test]
    fn retention_refusal_for_conflicting_grids_points_to_audit() {
        let mut p = plan(vec![], false);
        p.conflicting_windows = vec![Window {
            start_ms: DAY0,
            end_ms: DAY0 + HOUR,
        }];
        assert!(!p.allowed());
        let text = retention_lines(&p, true).join("\n");
        assert!(
            text.contains("overlap manifests of another --window grid"),
            "{text}"
        );
        assert!(text.contains("audit-archive"), "{text}");
        assert!(!text.contains("Drain these windows first"), "{text}");
    }

    #[test]
    fn retention_report_only_vs_applied() {
        let report_only = retention_lines(&plan(vec![], false), false).join("\n");
        assert!(report_only.contains("--apply-retention"), "{report_only}");
        let applied = retention_lines(&plan(vec![], true), true).join("\n");
        assert!(
            applied.contains("PutRetentionPolicy(7 days) succeeded"),
            "{applied}"
        );
    }
}
