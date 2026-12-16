//! `s4logs drain --follow` — resident-archiver wiring (DESIGN.md §15).
//!
//! Thin shell over [`s4logs_drain::FollowJob`]: flag validation, AWS client
//! construction, the optional `--metrics-addr` observability endpoint
//! (`/health` `/ready` `/metrics` via `s4-observability`), and a single
//! SIGTERM/ctrl-c listener fanned out to the follow loop and the metrics
//! server. Graceful shutdown exits 0 — per-tick failures are the daemon's
//! runtime business (logged, counted, exported), not an exit code.

use std::sync::Arc;

use anyhow::{Context, Result};
use s4logs_core::store::ObjectStore;
use s4logs_drain::{
    AwsCwSource, DrainOptions, FollowJob, FollowOptions, FollowStatus, FollowSummary,
    ObjectStoreChunkReader, ObjectStoreManifestStore, Progress,
};

use crate::aws;
use crate::cli::{DrainArgs, GlobalArgs, StorageClassArg, UsageError};
use crate::timearg::format_bytes;

/// `/ready` face of the follow loop: 503 until the first successful tick,
/// then the most recent tick's outcome (DESIGN.md §15.2).
struct FollowReadiness(FollowStatus);

#[async_trait::async_trait]
impl s4_observability::ReadinessProbe for FollowReadiness {
    async fn ready(&self) -> bool {
        self.0.is_ready()
    }
}

/// Runtime double-check of the clap conflicts. clap already rejects these
/// combinations, but `requires`/group interactions have bitten this codebase
/// before (cf. `RestoreArgs::raw`), so follow re-validates defensively.
fn validate_args(args: &DrainArgs) -> Result<(), UsageError> {
    if args.from.is_some() || args.to.is_some() {
        return Err(UsageError(
            "--follow conflicts with --from/--to (follow owns the drain range)".into(),
        ));
    }
    if args.dry_run {
        return Err(UsageError("--follow conflicts with --dry-run".into()));
    }
    if args.reconcile {
        return Err(UsageError(
            "--follow conflicts with --reconcile (follow schedules its own \
             reconcile sweeps — see --reconcile-every/--reconcile-depth)"
                .into(),
        ));
    }
    Ok(())
}

pub async fn run(global: &GlobalArgs, args: &DrainArgs) -> Result<()> {
    validate_args(args)?;
    let selector = super::drain::selector(args)?;
    let bucket = global.require_bucket()?;
    let account = global.require_account()?;

    let mut template = DrainOptions::new(account, String::new());
    template.window_ms = args.window;
    template.chunk_target_bytes = args.chunk_target;
    template.concurrency = args.concurrency;
    template.shard_streams = args.shard_streams.max(1);
    if args.progress {
        template.progress = Progress::callback(super::drain::progress_renderer());
    }

    let mut opts = FollowOptions::new(template, selector);
    opts.interval_ms = args.interval;
    opts.min_age_ms = args.min_age;
    opts.reconcile_every_ms = args.reconcile_every;
    opts.reconcile_depth_ms = args.reconcile_depth;
    opts.retention_days = args.retention_days;
    opts.apply_retention = args.apply_retention;
    // Config errors are the only fatal class in follow mode — surface them
    // as usage errors (exit 2) before touching AWS.
    opts.validate().map_err(|e| UsageError(e.to_string()))?;

    if args.retention_days.is_some() && !args.apply_retention {
        tracing::warn!(
            "--retention-days without --apply-retention: follow skips the \
             report-only retention pass (it would repeat every tick); add \
             --apply-retention to enforce"
        );
    }
    if args.group_concurrency > 1 {
        tracing::warn!(
            "follow drains groups sequentially within each tick; \
             --group-concurrency is ignored"
        );
    }

    let clients = aws::load(global).await;
    let store = ObjectStore::new(clients.s3(), bucket, &global.prefix)
        .with_storage_class(args.storage_class.map(StorageClassArg::to_sdk));
    let cw = Arc::new(AwsCwSource::new(clients.cwl()));
    let sink = Arc::new(store.clone());
    let reader = Arc::new(ObjectStoreChunkReader::new(store.clone()));
    let manifests = Arc::new(ObjectStoreManifestStore::new(store));

    let job = FollowJob::new(cw, sink, manifests, reader, opts);
    let status = job.status();

    // One SIGTERM/ctrl-c listener fans out to the follow loop and the
    // metrics server through a watch channel.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        s4_observability::shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    if let Some(addr) = args.metrics_addr {
        // The Prometheus recorder is process-global; install it only when
        // metrics are actually exported so one-shot drains stay
        // recorder-free (DESIGN.md §15.2).
        let handle = s4_observability::install_recorder();
        let router = s4_observability::health_router(handle, Arc::new(FollowReadiness(status)));
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding metrics listener on {addr}"))?;
        tracing::info!(%addr, "follow: serving /health /ready /metrics");
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let shutdown = async move {
                while !*rx.borrow_and_update() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            if let Err(err) = axum::serve(listener, router)
                .with_graceful_shutdown(shutdown)
                .await
            {
                tracing::error!(error = %err, "follow: metrics server failed");
            }
        });
    }

    let mut rx = shutdown_rx;
    let shutdown = async move {
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    };
    let summary = job.run(shutdown).await?;
    for line in summary_lines(&summary) {
        println!("{line}");
    }
    Ok(())
}

/// Pure exit summary rendering (unit-tested without AWS).
fn summary_lines(s: &FollowSummary) -> Vec<String> {
    let mut lines = vec![
        format!(
            "Follow stopped after {} tick(s) ({} failed)",
            s.ticks_ok + s.ticks_failed,
            s.ticks_failed
        ),
        format!(
            "  group drains : {} ok, {} failed, {} skipped (no new complete window)",
            s.group_drains_ok, s.group_drains_failed, s.groups_skipped
        ),
        format!(
            "  sweeps       : {} ok, {} failed",
            s.sweeps_ok, s.sweeps_failed
        ),
        format!(
            "  archived     : {} records, {} raw -> {} compressed, {} objects",
            s.records,
            format_bytes(s.raw_bytes),
            format_bytes(s.compressed_bytes),
            s.objects_written
        ),
    ];
    if s.group_drains_refused > 0 {
        lines.push(format!(
            "  refused      : {} group-tick(s) refused or backed off (overlapping --window \
             grid or unreadable manifest; nothing written) — see logs",
            s.group_drains_refused
        ));
    }
    if s.retention_failures > 0 {
        lines.push(format!(
            "  retention    : {} gate error(s) — see logs",
            s.retention_failures
        ));
    }
    lines
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use clap::Parser;

    use crate::cli::{Cli, Cmd};

    fn drain_args(extra: &[&str]) -> DrainArgs {
        let argv: Vec<&str> = ["s4logs", "drain", "--log-group", "/g"]
            .iter()
            .copied()
            .chain(extra.iter().copied())
            .collect();
        match Cli::try_parse_from(argv).unwrap().cmd {
            Cmd::Drain(args) => args,
            other => panic!("expected drain, got {other:?}"),
        }
    }

    #[test]
    fn validate_accepts_plain_follow() {
        let args = drain_args(&["--follow"]);
        assert!(validate_args(&args).is_ok());
    }

    #[test]
    fn validate_rejects_range_dry_run_and_reconcile_defensively() {
        // clap blocks these at parse time; validate_args re-checks the same
        // combinations on hand-built args (the defensive layer).
        let mut args = drain_args(&["--follow"]);
        args.from = Some(0);
        assert!(validate_args(&args).is_err());

        let mut args = drain_args(&["--follow"]);
        args.to = Some(1);
        assert!(validate_args(&args).is_err());

        let mut args = drain_args(&["--follow"]);
        args.dry_run = true;
        assert!(validate_args(&args).is_err());

        let mut args = drain_args(&["--follow"]);
        args.reconcile = true;
        assert!(validate_args(&args).is_err());
    }

    #[test]
    fn summary_lines_render_counts_and_bytes() {
        let s = FollowSummary {
            ticks_ok: 11,
            ticks_failed: 1,
            group_drains_ok: 20,
            group_drains_failed: 2,
            group_drains_refused: 0,
            groups_skipped: 3,
            sweeps_ok: 1,
            sweeps_failed: 0,
            retention_failures: 0,
            records: 1000,
            raw_bytes: 10 << 20,
            compressed_bytes: 1 << 20,
            objects_written: 4,
        };
        let text = summary_lines(&s).join("\n");
        assert!(text.contains("12 tick(s) (1 failed)"), "{text}");
        assert!(text.contains("20 ok, 2 failed, 3 skipped"), "{text}");
        assert!(text.contains("1 ok, 0 failed"), "{text}");
        assert!(
            text.contains("1000 records, 10.0 MiB raw -> 1.0 MiB compressed, 4 objects"),
            "{text}"
        );
        assert!(!text.contains("retention"), "no retention line when clean");
        assert!(!text.contains("refused"), "no refusal line when clean");

        let with_retention = FollowSummary {
            retention_failures: 2,
            ..s
        };
        let text = summary_lines(&with_retention).join("\n");
        assert!(text.contains("retention    : 2 gate error(s)"), "{text}");

        let with_refusals = FollowSummary {
            group_drains_refused: 5,
            ..s
        };
        let text = summary_lines(&with_refusals).join("\n");
        assert!(
            text.contains("refused      : 5 group-tick(s) refused or backed off"),
            "{text}"
        );
    }
}
