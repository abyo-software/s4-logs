//! Follow mode — resident continuous archiver (DESIGN.md §15, wave 6).
//!
//! [`FollowJob`] turns Mode A from a cron-style one-shot into a daemon: a
//! tick loop that re-discovers log groups (glob/`--all` re-evaluated every
//! tick, so new groups are picked up automatically) and drains each group's
//! newly *completed* windows with an explicit `[from, to)` range computed
//! here — the inner [`DrainJob`]/[`ReconcileJob`] never fall back to their
//! own wall-clock defaults. Time is injected (`now_ms`) so unit tests drive
//! a virtual clock through ticks.
//!
//! # High-water mark (HWM)
//!
//! Per group, follow remembers the previous tick's `to_ms` and drains
//! `[HWM, now - min_age)` next. The HWM is **in-memory only** — it is an
//! optimization, not a correctness mechanism: correctness rests on manifest
//! idempotency. On restart the map is empty, so the first tick re-walks each
//! group from its creation time; every already-archived window costs one
//! manifest GET and is skipped without paging CloudWatch (cheap, but for
//! old, large groups it is a burst of S3 GETs — an honest restart cost).
//! The HWM is monotonic: if `now - min_age <= HWM` (clock regression, or an
//! interval shorter than the window), the group is skipped for the tick.
//!
//! # Reconcile sweep
//!
//! Every `reconcile_every` (0 = off), the tick additionally runs a
//! [`ReconcileJob`] over `[now - reconcile_depth, now - min_age)` per group
//! (clamped to the group's creation time). The sweep is **time-based and
//! stateless** — there is no per-window "already reconciled" record, because
//! a clean reconcile leaves the manifest byte-identical and is therefore
//! indistinguishable from "never checked". A sweep re-pages full windows
//! through FilterLogEvents, so a sweep over `reconcile_depth` costs roughly
//! as much CloudWatch time as draining that depth (see [`crate::reconcile`]
//! cost honesty); a failed sweep is retried one full period later, not on
//! the next tick. The first sweep fires one full period after start, not at
//! t = 0 (the start-up drain already covers the recent past).
//!
//! # Overlap refusals (different `--window` grid)
//!
//! A group whose drain is refused because its windows overlap
//! already-drained windows of another extent
//! ([`crate::job::OverlapRefusal`]) is a configuration problem that does not
//! heal by itself, so follow does not retry it every tick: the group is
//! backed off exponentially (2, 4, 8, … ticks' worth of `interval`, capped at
//! [`MAX_REFUSAL_BACKOFF_MS`] or one interval if that is longer), and every
//! tick in between still logs the refusal at WARN, keeps `/ready` at 503
//! (the tick is not ok) and exports `s4logs_follow_groups_refused`. Each
//! actual refused attempt increments
//! `s4logs_drain_refused_total{reason="overlapping_window"}`. Other groups
//! are unaffected.
//!
//! # Failure policy & shutdown
//!
//! Group failures are logged + counted and never stop the remaining groups;
//! whole-tick failures (e.g. discovery) never stop the daemon. The only
//! fatal errors are start-up option errors ([`FollowOptions::validate`]).
//! On shutdown the in-flight tick is **aborted**, deliberately: manifests
//! are written only when a window completes, so an interrupted window is
//! re-drained on the next start under the same object names, with what
//! CloudWatch holds then. That is complete only while CloudWatch still has
//! the whole window (DESIGN.md §15.1).

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use s4logs_core::sink::ChunkSink;

use crate::cw::CwSource;
use crate::discover::{GroupSelector, discover_log_groups};
use crate::job::{DrainError, DrainJob, DrainOptions, Refusal};
use crate::manifest::ManifestStore;
use crate::reconcile::{ChunkReader, ReconcileJob};
use crate::retention::RetentionRequest;

/// Upper bound of the per-group back-off after an overlap refusal (unless
/// `interval` itself is longer). See the module docs.
pub const MAX_REFUSAL_BACKOFF_MS: i64 = 3_600_000;

/// Gauge: groups currently refused for an overlapping `--window` grid.
pub const FOLLOW_GROUPS_REFUSED_METRIC: &str = "s4logs_follow_groups_refused";

/// Back-off after the `attempts`-th consecutive refusal: `interval * 2^attempts`,
/// capped at `max(MAX_REFUSAL_BACKOFF_MS, interval)`.
fn refusal_backoff_ms(interval_ms: i64, attempts: u32) -> i64 {
    let interval = interval_ms.max(1);
    let cap = MAX_REFUSAL_BACKOFF_MS.max(interval);
    interval.saturating_mul(1i64 << attempts.min(30)).min(cap)
}

/// Which operation was refused. Both kinds stay until follow restarts or
/// the group is no longer selected: a later success can mean only that the
/// conflicting manifest was deleted, or that the sweep range moved on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RefusalSource {
    Drain,
    Sweep,
}

/// Per-group refusal state (in-memory, like the HWM).
#[derive(Debug, Clone)]
struct Refused {
    attempts: u32,
    /// Wall time of the refusal; a clock that moved back before it retries
    /// at once instead of waiting past the cap.
    refused_at_ms: i64,
    next_retry_ms: i64,
    reason: Refusal,
}

/// Everything `s4logs drain --follow` configures (DESIGN.md §15.2).
#[derive(Debug, Clone)]
pub struct FollowOptions {
    /// Per-group [`DrainOptions`] template. `log_group`, `from_ms` and
    /// `to_ms` are owned by follow and overwritten every tick; they must be
    /// left empty/`None` here ([`FollowOptions::validate`]). `dry_run` is
    /// rejected — follow exists to write.
    pub template: DrainOptions,
    /// Which groups to archive; re-evaluated every tick.
    pub selector: GroupSelector,
    /// Tick period. Default 5 min.
    pub interval_ms: i64,
    /// Only archive events older than this (`to = now - min_age`). More
    /// conservative than the one-shot default 15 min because a daemon needs
    /// a *standing* defense against CloudWatch's ingestion lag (measured
    /// 3–5.5 min) plus agent delivery delay. Default 1 h.
    pub min_age_ms: i64,
    /// Reconcile sweep period; 0 disables the sweep. Default 24 h.
    pub reconcile_every_ms: i64,
    /// How far back each sweep re-pages. Default 48 h.
    pub reconcile_depth_ms: i64,
    /// CloudWatch retention (days) to enforce after successful ticks.
    /// Follow only runs the gate when [`Self::apply_retention`] is set —
    /// a report-only gate every 5 minutes would just be log spam.
    pub retention_days: Option<i32>,
    /// Actually call `PutRetentionPolicy` when coverage is proven
    /// (fail-closed, same gate as the one-shot drain).
    pub apply_retention: bool,
}

impl FollowOptions {
    /// DESIGN.md §15 defaults: 5 min ticks, 1 h min-age, 24 h sweep period
    /// over a 48 h depth, no retention enforcement.
    pub fn new(template: DrainOptions, selector: GroupSelector) -> Self {
        Self {
            template,
            selector,
            interval_ms: 5 * 60_000,
            min_age_ms: 3_600_000,
            reconcile_every_ms: 24 * 3_600_000,
            reconcile_depth_ms: 48 * 3_600_000,
            retention_days: None,
            apply_retention: false,
        }
    }

    /// Start-up validation — the only *fatal* error class in follow mode.
    pub fn validate(&self) -> Result<(), DrainError> {
        if self.interval_ms <= 0 {
            return Err(DrainError::BadOptions(format!(
                "--interval must be > 0, got {} ms",
                self.interval_ms
            )));
        }
        if self.min_age_ms < 0 {
            return Err(DrainError::BadOptions(format!(
                "--min-age must be >= 0, got {} ms",
                self.min_age_ms
            )));
        }
        if self.template.dry_run {
            return Err(DrainError::BadOptions(
                "follow mode cannot dry-run (--follow conflicts with --dry-run)".into(),
            ));
        }
        if self.template.from_ms.is_some() || self.template.to_ms.is_some() {
            return Err(DrainError::BadOptions(
                "follow owns the drain range; the DrainOptions template must leave \
                 from_ms/to_ms unset"
                    .into(),
            ));
        }
        if self.reconcile_every_ms < 0 {
            return Err(DrainError::BadOptions(format!(
                "--reconcile-every must be >= 0 (0 = off), got {} ms",
                self.reconcile_every_ms
            )));
        }
        if self.reconcile_every_ms > 0 && self.reconcile_depth_ms <= self.min_age_ms {
            return Err(DrainError::BadOptions(format!(
                "--reconcile-depth ({} ms) must exceed --min-age ({} ms), or every \
                 sweep range [now - depth, now - min_age) is empty",
                self.reconcile_depth_ms, self.min_age_ms
            )));
        }
        if self.apply_retention && self.retention_days.is_none() {
            return Err(DrainError::BadOptions(
                "apply_retention requires retention_days".into(),
            ));
        }
        Ok(())
    }
}

/// Shared readiness handle for `--metrics-addr`'s `/ready`: `false` until
/// the first successful tick, then it tracks the most recent tick's outcome
/// (DESIGN.md §15.2). Cheap to clone; the CLI wraps it in a
/// `ReadinessProbe`.
#[derive(Debug, Clone, Default)]
pub struct FollowStatus {
    last_tick_ok: Arc<AtomicBool>,
}

impl FollowStatus {
    pub fn is_ready(&self) -> bool {
        self.last_tick_ok.load(Ordering::SeqCst)
    }

    fn set(&self, ok: bool) {
        self.last_tick_ok.store(ok, Ordering::SeqCst);
    }
}

/// Lifetime totals returned when the follow loop exits (shutdown). Ticks
/// aborted mid-flight by shutdown are not counted anywhere — their windows
/// simply have no manifest yet and are re-drained on the next start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FollowSummary {
    pub ticks_ok: u64,
    pub ticks_failed: u64,
    /// Per-group drain outcomes summed over all ticks.
    pub group_drains_ok: u64,
    pub group_drains_failed: u64,
    /// Group-ticks refused or backed off for an overlapping `--window` grid
    /// (not included in `group_drains_failed`).
    pub group_drains_refused: u64,
    /// Group-ticks skipped because no new complete range existed
    /// (`now - min_age <= HWM`, clock regression included).
    pub groups_skipped: u64,
    pub sweeps_ok: u64,
    pub sweeps_failed: u64,
    pub retention_failures: u64,
    pub records: u64,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub objects_written: u64,
}

impl FollowSummary {
    fn absorb(&mut self, rep: &TickReport) {
        if rep.ok() {
            self.ticks_ok += 1;
        } else {
            self.ticks_failed += 1;
        }
        self.group_drains_ok += rep.groups_ok;
        self.group_drains_failed += rep.groups_failed;
        self.group_drains_refused += rep.groups_refused;
        self.groups_skipped += rep.groups_skipped;
        self.retention_failures += rep.retention_failed;
        self.records += rep.records;
        self.raw_bytes += rep.raw_bytes;
        self.compressed_bytes += rep.compressed_bytes;
        self.objects_written += rep.objects_written;
        if let Some(sweep) = &rep.sweep {
            if sweep.groups_failed == 0 && sweep.refused.is_empty() && sweep.backed_off == 0 {
                self.sweeps_ok += 1;
            } else {
                self.sweeps_failed += 1;
            }
        }
    }
}

/// One reconcile sweep's outcome (kept on the tick that ran it).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SweepOutcome {
    /// The `[from, to)` range handed to every group's [`ReconcileJob`]
    /// (before the per-group creation-time clamp).
    from_ms: i64,
    to_ms: i64,
    groups_ok: u64,
    groups_failed: u64,
    windows_reconciled: u64,
    windows_drained: u64,
    appended: u64,
    /// Groups whose sweep was refused for an overlapping `--window` grid
    /// (not counted in `groups_failed`; fed into the refusal back-off).
    refused: Vec<(String, Refusal)>,
    /// Groups whose sweep succeeded (informational; refusals are sticky).
    succeeded: Vec<String>,
    /// Groups left out because their sweep refusal is still backing off.
    backed_off: u64,
}

/// One tick's outcome (internal; aggregated into [`FollowSummary`]).
#[derive(Debug, Clone, Default)]
struct TickReport {
    now_ms: i64,
    discovery_failed: bool,
    groups_ok: u64,
    groups_failed: u64,
    /// Refused for an overlapping grid this tick, or still backing off.
    groups_refused: u64,
    groups_skipped: u64,
    windows_processed: u64,
    windows_skipped: u64,
    records: u64,
    raw_bytes: u64,
    compressed_bytes: u64,
    objects_written: u64,
    retention_failed: u64,
    sweep: Option<SweepOutcome>,
}

impl TickReport {
    /// Tick verdict for readiness + the `s4logs_follow_ticks_total` metric.
    /// Sweep failures are tracked separately
    /// (`s4logs_follow_reconcile_sweeps_total`) and do not flip the tick.
    fn ok(&self) -> bool {
        !self.discovery_failed
            && self.groups_failed == 0
            && self.groups_refused == 0
            && self.retention_failed == 0
    }
}

// ---------------------------------------------------------------------------
// Pure range/schedule math (unit-tested directly)
// ---------------------------------------------------------------------------

/// The drain range for one group this tick, or `None` to skip the group.
/// First tick (`hwm = None`) starts at the group's creation time; later
/// ticks resume at the previous `to_ms`. Skips whenever `to_ms <= from` —
/// which is exactly the monotonic-HWM clock-regression guard.
fn drain_range(hwm: Option<i64>, creation_time_ms: i64, to_ms: i64) -> Option<(i64, i64)> {
    let from = match hwm {
        Some(h) => h,
        None => creation_time_ms.max(0),
    };
    (to_ms > from).then_some((from, to_ms))
}

/// Whether a reconcile sweep is due. `every_ms = 0` disables sweeps; the
/// first sweep fires one full period after `last_sweep_ms` (initialized to
/// the first tick), never at t = 0.
fn sweep_due(last_sweep_ms: i64, now_ms: i64, every_ms: i64) -> bool {
    every_ms > 0 && now_ms.saturating_sub(last_sweep_ms) >= every_ms
}

/// The sweep range `[now - depth, now - min_age)`, clamped at epoch 0;
/// `None` when empty.
fn sweep_range(now_ms: i64, depth_ms: i64, min_age_ms: i64) -> Option<(i64, i64)> {
    let from = now_ms.saturating_sub(depth_ms).max(0);
    let to = now_ms.saturating_sub(min_age_ms);
    (to > from).then_some((from, to))
}

/// Per-group sweep range: the base range clamped to the group's creation
/// time (windows before creation cannot hold events; reconciling them would
/// only PUT useless empty manifests). `None` when the group is younger than
/// the whole sweep window.
fn group_sweep_range(from_ms: i64, to_ms: i64, creation_time_ms: i64) -> Option<(i64, i64)> {
    let from = from_ms.max(creation_time_ms.max(0));
    (to_ms > from).then_some((from, to_ms))
}

// ---------------------------------------------------------------------------
// Job
// ---------------------------------------------------------------------------

/// Resident continuous archiver (see module docs). Owns the clock and the
/// per-group HWM map; every inner job receives an explicit `[from, to)`.
pub struct FollowJob {
    cw: Arc<dyn CwSource>,
    sink: Arc<dyn ChunkSink>,
    manifests: Arc<dyn ManifestStore>,
    reader: Arc<dyn ChunkReader>,
    opts: FollowOptions,
    now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    status: FollowStatus,
    /// group name → previous tick's `to_ms` (in-memory; see module docs).
    hwm: HashMap<String, i64>,
    /// Baseline for [`sweep_due`]; set on the first tick.
    last_sweep_ms: Option<i64>,
    /// group name → overlap-refusal back-off state (see module docs).
    refused: HashMap<(String, RefusalSource), Refused>,
}

impl FollowJob {
    pub fn new(
        cw: Arc<dyn CwSource>,
        sink: Arc<dyn ChunkSink>,
        manifests: Arc<dyn ManifestStore>,
        reader: Arc<dyn ChunkReader>,
        opts: FollowOptions,
    ) -> Self {
        Self {
            cw,
            sink,
            manifests,
            reader,
            opts,
            now_ms: Arc::new(wall_clock_ms),
            status: FollowStatus::default(),
            hwm: HashMap::new(),
            last_sweep_ms: None,
            refused: HashMap::new(),
        }
    }

    /// Replace the wall clock (tests drive a virtual clock through ticks).
    #[must_use]
    pub fn with_clock(mut self, now_ms: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.now_ms = Arc::new(now_ms);
        self
    }

    /// Readiness handle for `/ready` (grab before [`FollowJob::run`]
    /// consumes the job).
    pub fn status(&self) -> FollowStatus {
        self.status.clone()
    }

    pub fn options(&self) -> &FollowOptions {
        &self.opts
    }

    /// Tick until `shutdown` resolves. An in-flight tick is aborted on
    /// shutdown — safe by manifest idempotency (module docs). The only
    /// error is start-up validation; everything after that is logged,
    /// counted and survived.
    pub async fn run(
        mut self,
        shutdown: impl Future<Output = ()>,
    ) -> Result<FollowSummary, DrainError> {
        self.opts.validate()?;
        let interval = Duration::from_millis(self.opts.interval_ms.max(1) as u64);
        tracing::info!(
            selector = %self.opts.selector.describe(),
            interval_ms = self.opts.interval_ms,
            min_age_ms = self.opts.min_age_ms,
            reconcile_every_ms = self.opts.reconcile_every_ms,
            reconcile_depth_ms = self.opts.reconcile_depth_ms,
            "follow starting"
        );
        let mut summary = FollowSummary::default();
        tokio::pin!(shutdown);
        loop {
            let tick = tokio::select! {
                () = &mut shutdown => None,
                rep = self.tick() => Some(rep),
            };
            let Some(rep) = tick else {
                tracing::info!(
                    "follow: shutdown — aborting any in-flight tick (safe: manifests \
                     are idempotent; interrupted windows re-drain next start)"
                );
                break;
            };
            summary.absorb(&rep);
            tokio::select! {
                () = &mut shutdown => {
                    tracing::info!("follow: shutdown");
                    break;
                }
                () = tokio::time::sleep(interval) => {}
            }
        }
        tracing::info!(
            ticks_ok = summary.ticks_ok,
            ticks_failed = summary.ticks_failed,
            records = summary.records,
            objects_written = summary.objects_written,
            "follow stopped"
        );
        Ok(summary)
    }

    /// One tick: discovery → per-group drain → optional retention gate →
    /// optional reconcile sweep. Never fails; failures are counted in the
    /// report and logged with structured fields.
    async fn tick(&mut self) -> TickReport {
        let now = (self.now_ms)();
        let mut rep = TickReport {
            now_ms: now,
            ..TickReport::default()
        };
        // First tick fixes the sweep baseline: the first sweep fires one
        // full period from now, not at t = 0.
        // A wall clock that moved back before the last sweep resets the
        // baseline, so sweeps (and sweep-refusal retries) are not postponed.
        if self.last_sweep_ms.is_some_and(|l| now < l) {
            self.last_sweep_ms = Some(now);
        }
        let last_sweep = *self.last_sweep_ms.get_or_insert(now);
        // (group, source) refusals already logged this tick; every other
        // unresolved refusal is logged once at the end of the tick.
        let mut refused_this_tick: std::collections::HashSet<(String, RefusalSource)> =
            std::collections::HashSet::new();

        let groups = match discover_log_groups(&*self.cw, &self.opts.selector).await {
            Ok(groups) => groups,
            Err(err) => {
                tracing::error!(
                    selector = %self.opts.selector.describe(),
                    error = %err,
                    "follow: group discovery failed; retrying next tick"
                );
                rep.discovery_failed = true;
                // Unresolved refusals still count (and are logged) this tick.
                let refused: std::collections::HashSet<&str> =
                    self.refused.keys().map(|(n, _)| n.as_str()).collect();
                rep.groups_refused = refused.len() as u64;
                for ((n, _), r) in &self.refused {
                    tracing::warn!(log_group = %n, reason = %r.reason,
                        "follow: refusal unresolved");
                }
                self.finish_tick(&rep);
                return rep;
            }
        };
        // Groups that are no longer selected drop their refusal state, so the
        // gauge and readiness describe only groups still being archived.
        self.refused
            .retain(|(n, _), _| groups.iter().any(|(g, _)| g == n));
        if groups.is_empty() {
            // Not fatal in a daemon: matching groups may be created later.
            tracing::warn!(
                selector = %self.opts.selector.describe(),
                "follow: no log groups match; nothing to drain this tick"
            );
        }
        let to_ms = now.saturating_sub(self.opts.min_age_ms);

        // Groups run sequentially: a daemon smooths work over ticks, and
        // per-window concurrency (template.concurrency) still applies.
        let mut succeeded: Vec<&(String, crate::cw::LogGroupInfo)> = Vec::new();
        for entry in &groups {
            let (name, info) = entry;
            if let Some(r) = self.refused.get(&(name.clone(), RefusalSource::Drain))
                && now < r.next_retry_ms
                && now >= r.refused_at_ms
            {
                refused_this_tick.insert((name.clone(), RefusalSource::Drain));
                tracing::warn!(
                    log_group = %name,
                    attempts = r.attempts,
                    retry_in_ms = r.next_retry_ms - now,
                    reason = %r.reason,
                    "follow: group drain still refused ({}); backing off — see the reason, \
                     then restart follow",
                    r.reason.short()
                );
                continue;
            }
            let Some((from, to)) =
                drain_range(self.hwm.get(name).copied(), info.creation_time_ms, to_ms)
            else {
                tracing::debug!(
                    log_group = %name,
                    hwm_ms = self.hwm.get(name).copied(),
                    to_ms,
                    "follow: no new complete range for group; skipping this tick"
                );
                rep.groups_skipped += 1;
                continue;
            };
            let mut opts = self.opts.template.clone();
            opts.log_group = name.clone();
            opts.from_ms = Some(from);
            opts.to_ms = Some(to);
            let job = DrainJob::new(
                self.cw.clone(),
                self.sink.clone(),
                self.manifests.clone(),
                opts,
            );
            match job.run().await {
                Ok(report) => {
                    // A successful retry does not clear a drain refusal: it can
                    // succeed only because the conflicting manifest was
                    // deleted, which proves nothing about the data. The state
                    // (and the retention block) stays until follow restarts
                    // after a verified repair (`audit-archive`).
                    // Monotonic by construction: drain_range required to > HWM.
                    self.hwm.insert(name.clone(), to);
                    rep.groups_ok += 1;
                    rep.windows_processed += report.windows_processed;
                    rep.windows_skipped += report.windows_skipped;
                    rep.records += report.records;
                    rep.raw_bytes += report.raw_bytes;
                    rep.compressed_bytes += report.compressed_bytes;
                    rep.objects_written += report.objects_written;
                    succeeded.push(entry);
                }
                Err(DrainError::Refused(reason)) => {
                    refused_this_tick.insert((name.clone(), RefusalSource::Drain));
                    // HWM not advanced. Not retried every tick: the refusal
                    // persists until the operator changes the configuration.
                    let (attempts, backoff) =
                        self.note_refusal(name, RefusalSource::Drain, (*reason).clone(), now);
                    tracing::error!(
                        log_group = %name,
                        attempts,
                        retry_in_ms = backoff,
                        from_ms = from,
                        to_ms = to,
                        "follow: group drain {reason}; nothing was written. Restart follow \
                         once the cause is fixed (see the reason), or with a new --prefix"
                    );
                }
                Err(err) => {
                    // HWM not advanced: the same range is retried next tick.
                    rep.groups_failed += 1;
                    tracing::error!(
                        log_group = %name,
                        error = %err,
                        from_ms = from,
                        to_ms = to,
                        "follow: group drain failed; continuing with remaining groups"
                    );
                }
            }
        }

        // Retention gate (DESIGN.md §15.1): only with --apply-retention, and
        // only for groups whose drain succeeded this tick. Fail-closed as
        // ever — a coverage gap changes nothing and is only logged.
        if self.opts.apply_retention
            && let Some(days) = self.opts.retention_days
        {
            for (name, info) in succeeded.iter().copied() {
                // A group with any unresolved overlap refusal (e.g. a sticky
                // sweep refusal) is suspect: never shorten its retention.
                if self.refused.keys().any(|(n, _)| n == name) {
                    tracing::warn!(
                        log_group = %name,
                        "follow: retention skipped: the group has an unresolved overlap refusal"
                    );
                    continue;
                }
                let req = RetentionRequest {
                    account: self.opts.template.account.clone(),
                    log_group: name.clone(),
                    retention_days: days,
                    coverage_from_ms: info.creation_time_ms,
                    now_ms: now,
                    window_ms: self.opts.template.window_ms,
                };
                match crate::retention::enforce_retention(
                    &*self.cw,
                    &*self.manifests,
                    self.sink.key_prefix(),
                    &req,
                    true,
                )
                .await
                {
                    Ok(plan) if plan.applied => {
                        tracing::info!(log_group = %name, retention_days = days,
                            "follow: retention policy applied");
                    }
                    Ok(plan) if !plan.allowed() => {
                        tracing::warn!(
                            log_group = %name,
                            missing_windows = plan.missing_windows.len(),
                            "follow: retention gate refused (coverage gap, fail-closed)"
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        rep.retention_failed += 1;
                        tracing::error!(log_group = %name, error = %err,
                            "follow: retention gate errored; continuing");
                    }
                }
            }
        }

        // Reconcile sweep (DESIGN.md §15.1 item 3).
        if sweep_due(last_sweep, now, self.opts.reconcile_every_ms) {
            // Re-arm regardless of outcome: a persistently failing sweep
            // must not turn every subsequent tick into a full re-page.
            self.last_sweep_ms = Some(now);
            if let Some((from, to)) =
                sweep_range(now, self.opts.reconcile_depth_ms, self.opts.min_age_ms)
            {
                // Groups whose sweep is still backing off are not re-paged.
                let mut sweep_groups = Vec::new();
                let mut backed_off = 0u64;
                for (n, info) in &groups {
                    match self.refused.get(&(n.clone(), RefusalSource::Sweep)) {
                        Some(r) if now < r.next_retry_ms && now >= r.refused_at_ms => {
                            backed_off += 1;
                            refused_this_tick.insert((n.clone(), RefusalSource::Sweep));
                            tracing::warn!(
                                log_group = %n,
                                attempts = r.attempts,
                                retry_in_ms = r.next_retry_ms - now,
                                reason = %r.reason,
                                "follow: reconcile sweep still refused ({}); backing off",
                                r.reason.short()
                            );
                        }
                        _ => sweep_groups.push((n.clone(), info.clone())),
                    }
                }
                let sweep = self.run_sweep(&sweep_groups, from, to, backed_off).await;
                refused_this_tick.extend(
                    sweep
                        .refused
                        .iter()
                        .map(|(n, _)| (n.clone(), RefusalSource::Sweep)),
                );
                // A later successful sweep does not clear a sweep refusal: its
                // range moves forward, so the conflict may simply have aged out
                // of --reconcile-depth without being repaired. It stays until
                // the group is no longer selected or follow restarts.
                for (name, reason) in &sweep.refused {
                    let (attempts, backoff) =
                        self.note_refusal(name, RefusalSource::Sweep, reason.clone(), now);
                    tracing::error!(
                        log_group = %name,
                        attempts,
                        retry_in_ms = backoff,
                        "follow: reconcile sweep {reason}; nothing was written"
                    );
                }
                rep.sweep = Some(sweep);
            }
        }

        for ((n, src), r) in &self.refused {
            if !refused_this_tick.contains(&(n.clone(), *src)) {
                tracing::warn!(
                    log_group = %n,
                    source = ?src,
                    attempts = r.attempts,
                    reason = %r.reason,
                    "follow: refusal unresolved ({}); it is cleared only by restarting \
                     follow after the archive is repaired",
                    r.reason.short()
                );
            }
        }
        // Readiness and the per-tick count come from the unresolved refusal
        // state itself: one per selected group, however many operations of
        // the group were refused or are backing off.
        rep.groups_refused = groups
            .iter()
            .filter(|(g, _)| self.refused.keys().any(|(n, _)| n == g))
            .count() as u64;
        self.finish_tick(&rep);
        rep
    }

    /// The reconcile sweep body: one [`ReconcileJob`] per group over
    /// `[from, to)` clamped to the group's creation time.
    async fn run_sweep(
        &self,
        groups: &[(String, crate::cw::LogGroupInfo)],
        from_ms: i64,
        to_ms: i64,
        backed_off: u64,
    ) -> SweepOutcome {
        tracing::info!(
            from_ms,
            to_ms,
            groups = groups.len(),
            "follow: reconcile sweep starting"
        );
        let mut sweep = SweepOutcome {
            from_ms,
            to_ms,
            groups_ok: 0,
            groups_failed: 0,
            windows_reconciled: 0,
            windows_drained: 0,
            appended: 0,
            refused: Vec::new(),
            succeeded: Vec::new(),
            backed_off,
        };
        for (name, info) in groups {
            let Some((from, to)) = group_sweep_range(from_ms, to_ms, info.creation_time_ms) else {
                continue; // group younger than the sweep window
            };
            let mut opts = self.opts.template.clone();
            opts.log_group = name.clone();
            opts.from_ms = Some(from);
            opts.to_ms = Some(to);
            let job = ReconcileJob::new(
                self.cw.clone(),
                self.sink.clone(),
                self.manifests.clone(),
                self.reader.clone(),
                opts,
            );
            match job.run().await {
                Ok(report) => {
                    sweep.groups_ok += 1;
                    sweep.succeeded.push(name.clone());
                    sweep.windows_reconciled += report.windows_reconciled;
                    sweep.windows_drained += report.windows_drained;
                    sweep.appended += report.appended;
                    if report.appended > 0 {
                        tracing::info!(
                            log_group = %name,
                            appended = report.appended,
                            windows_repaired = report.windows_repaired,
                            "follow: sweep repaired late-arriving events"
                        );
                    }
                }
                Err(err) if err.refusal().is_some() => {
                    if let Some(r) = err.refusal() {
                        sweep.refused.push((name.clone(), r.clone()));
                    }
                }
                Err(err) => {
                    sweep.groups_failed += 1;
                    tracing::error!(
                        log_group = %name,
                        error = %err,
                        from_ms = from,
                        to_ms = to,
                        "follow: sweep failed for group; continuing"
                    );
                }
            }
        }
        let result = if sweep.groups_failed > 0 {
            "error"
        } else if !sweep.refused.is_empty() || sweep.backed_off > 0 {
            "refused"
        } else {
            "ok"
        };
        metrics::counter!("s4logs_follow_reconcile_sweeps_total", "result" => result).increment(1);
        tracing::info!(
            from_ms,
            to_ms,
            groups_ok = sweep.groups_ok,
            groups_failed = sweep.groups_failed,
            appended = sweep.appended,
            "follow: reconcile sweep finished"
        );
        sweep
    }

    /// Record a refusal for `name`; returns `(attempts, backoff_ms)`.
    fn note_refusal(
        &mut self,
        name: &str,
        source: RefusalSource,
        reason: Refusal,
        now: i64,
    ) -> (u32, i64) {
        let key = (name.to_owned(), source);
        let attempts = self.refused.get(&key).map_or(0, |r| r.attempts) + 1;
        let backoff = refusal_backoff_ms(self.opts.interval_ms, attempts);
        self.refused.insert(
            key,
            Refused {
                attempts,
                refused_at_ms: now,
                next_retry_ms: now.saturating_add(backoff),
                reason,
            },
        );
        (attempts, backoff)
    }

    /// Readiness + metrics + the per-tick structured log line.
    fn finish_tick(&self, rep: &TickReport) {
        let ok = rep.ok();
        self.status.set(ok);
        let result = if ok { "ok" } else { "error" };
        metrics::counter!("s4logs_follow_ticks_total", "result" => result).increment(1);
        let groups: std::collections::HashSet<&str> =
            self.refused.keys().map(|(n, _)| n.as_str()).collect();
        metrics::gauge!(FOLLOW_GROUPS_REFUSED_METRIC).set(groups.len() as f64);
        if ok {
            metrics::gauge!("s4logs_follow_last_success_unix").set((rep.now_ms / 1000) as f64);
        }
        tracing::info!(
            ok,
            groups_ok = rep.groups_ok,
            groups_failed = rep.groups_failed,
            groups_refused = rep.groups_refused,
            groups_skipped = rep.groups_skipped,
            windows_processed = rep.windows_processed,
            records = rep.records,
            raw_bytes = rep.raw_bytes,
            compressed_bytes = rep.compressed_bytes,
            objects_written = rep.objects_written,
            "follow: tick finished"
        );
    }
}

fn wall_clock_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::cw::{CwError, CwEventPage, CwSource, LogGroupInfo};
    use crate::manifest::{
        DRAIN_VERSION, MANIFEST_VERSION, Manifest, ManifestStore, MemoryManifestStore,
    };
    use crate::testutil::{MockCw, event};
    use crate::window::HOUR_MS;
    use async_trait::async_trait;
    use s4logs_core::layout::manifest_key;
    use s4logs_core::sink::MemorySink;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicI64, AtomicU32, Ordering::SeqCst};

    const DAY0: i64 = 1_717_545_600_000; // 2024-06-05T00:00:00Z
    const ACCT: &str = "123456789012";

    fn group(name: &str, creation_time_ms: i64) -> (String, LogGroupInfo) {
        (
            name.to_owned(),
            LogGroupInfo {
                retention_days: None,
                stored_bytes: None,
                creation_time_ms,
            },
        )
    }

    /// [`MockCw`] plus a mutable group listing (groups appearing between
    /// ticks) and a listing-call counter (proves per-tick re-discovery).
    struct TestCw {
        inner: MockCw,
        groups: Mutex<Vec<(String, LogGroupInfo)>>,
        list_calls: AtomicU32,
    }

    #[async_trait]
    impl CwSource for TestCw {
        async fn filter_log_events(
            &self,
            log_group: &str,
            start_ms: i64,
            end_ms_exclusive: i64,
            next_token: Option<&str>,
            streams: Option<&[String]>,
        ) -> Result<CwEventPage, CwError> {
            self.inner
                .filter_log_events(log_group, start_ms, end_ms_exclusive, next_token, streams)
                .await
        }

        async fn describe_log_group(&self, log_group: &str) -> Result<LogGroupInfo, CwError> {
            // Clone out of the lock before any await (guards are not Send).
            let found = self
                .groups
                .lock()
                .unwrap()
                .iter()
                .find(|(n, _)| n == log_group)
                .map(|(_, info)| info.clone());
            match found {
                Some(info) => Ok(info),
                None => self.inner.describe_log_group(log_group).await,
            }
        }

        async fn list_log_streams(
            &self,
            log_group: &str,
            prefix_hint: Option<&str>,
        ) -> Result<Vec<String>, CwError> {
            self.inner.list_log_streams(log_group, prefix_hint).await
        }

        async fn list_log_groups(
            &self,
            prefix_hint: Option<&str>,
        ) -> Result<Vec<(String, LogGroupInfo)>, CwError> {
            self.list_calls.fetch_add(1, SeqCst);
            Ok(self
                .groups
                .lock()
                .unwrap()
                .iter()
                .filter(|(n, _)| prefix_hint.is_none_or(|p| n.starts_with(p)))
                .cloned()
                .collect())
        }

        async fn put_retention_policy(
            &self,
            log_group: &str,
            retention_days: i32,
        ) -> Result<(), CwError> {
            self.inner
                .put_retention_policy(log_group, retention_days)
                .await
        }
    }

    struct Fx {
        cw: Arc<TestCw>,
        sink: Arc<MemorySink>,
        manifests: Arc<MemoryManifestStore>,
        clock: Arc<AtomicI64>,
    }

    impl Fx {
        fn new(start_ms: i64, inner: MockCw, groups: Vec<(String, LogGroupInfo)>) -> Self {
            Self {
                cw: Arc::new(TestCw {
                    inner,
                    groups: Mutex::new(groups),
                    list_calls: AtomicU32::new(0),
                }),
                sink: Arc::new(MemorySink::new("s4logs")),
                manifests: Arc::new(MemoryManifestStore::new()),
                clock: Arc::new(AtomicI64::new(start_ms)),
            }
        }

        fn job(&self, opts: FollowOptions) -> FollowJob {
            let clock = self.clock.clone();
            FollowJob::new(
                self.cw.clone(),
                self.sink.clone(),
                self.manifests.clone(),
                self.sink.clone(), // MemorySink doubles as ChunkReader
                opts,
            )
            .with_clock(move || clock.load(SeqCst))
        }

        fn set_clock(&self, ms: i64) {
            self.clock.store(ms, SeqCst);
        }

        fn add_group(&self, name: &str, creation_time_ms: i64) {
            self.cw
                .groups
                .lock()
                .unwrap()
                .push(group(name, creation_time_ms));
        }

        fn filter_calls(&self) -> u32 {
            self.cw.inner.filter_calls.load(SeqCst)
        }
    }

    /// Deterministic test template: sequential windows, sweep off,
    /// min-age 0 (tests choose their own tick clock).
    fn follow_opts(selector: GroupSelector) -> FollowOptions {
        let mut template = DrainOptions::new(ACCT, String::new());
        template.concurrency = 1;
        FollowOptions {
            interval_ms: 60_000,
            min_age_ms: 0,
            reconcile_every_ms: 0,
            ..FollowOptions::new(template, selector)
        }
    }

    fn exact(name: &str) -> GroupSelector {
        GroupSelector::parse(name).unwrap()
    }

    async fn manifest_exists(fx: &Fx, group: &str, start: i64, end: i64) -> bool {
        fx.manifests
            .exists(&manifest_key("s4logs", ACCT, group, start, end))
            .await
            .unwrap()
    }

    fn valid_manifest(group: &str, start_ms: i64, end_ms: i64) -> bytes::Bytes {
        Manifest {
            version: MANIFEST_VERSION,
            account: ACCT.into(),
            log_group: group.into(),
            window_start_ms: start_ms,
            window_end_ms: end_ms,
            objects: Vec::new(),
            record_count: 0,
            completed_at_ms: 0,
            drain_version: DRAIN_VERSION.into(),
            reconciled_at_ms: None,
            reconciled_added: None,
        }
        .to_json_bytes()
        .unwrap()
    }

    // -- (a) HWM advance -----------------------------------------------------

    #[tokio::test]
    async fn two_ticks_advance_hwm_and_drain_only_new_windows() {
        let mut inner = MockCw::default();
        inner.events.push(event(DAY0 + 10 * 60_000, "w0"));
        inner.events.push(event(DAY0 + HOUR_MS + 10 * 60_000, "w1"));
        inner
            .events
            .push(event(DAY0 + 2 * HOUR_MS + 10 * 60_000, "w2"));
        let fx = Fx::new(DAY0 + 2 * HOUR_MS, inner, vec![group("/g/a", DAY0)]);
        let mut job = fx.job(follow_opts(exact("/g/a")));

        let t1 = job.tick().await;
        assert!(t1.ok());
        assert_eq!(t1.groups_ok, 1);
        assert_eq!(t1.windows_processed, 2, "[0,1h) and [1h,2h)");
        assert_eq!(t1.windows_skipped, 0);
        assert_eq!(t1.records, 2);
        assert_eq!(fx.filter_calls(), 2);
        assert!(job.status().is_ready(), "ready after first successful tick");

        fx.set_clock(DAY0 + 3 * HOUR_MS);
        let t2 = job.tick().await;
        assert_eq!(t2.groups_ok, 1);
        assert_eq!(t2.windows_processed, 1, "only [2h,3h) is new");
        assert_eq!(
            t2.windows_skipped, 0,
            "HWM must keep old windows out of the range entirely — \
             manifest-skip is never even consulted for them"
        );
        assert_eq!(t2.records, 1);
        assert_eq!(fx.filter_calls(), 3, "exactly one new window paged");
        for k in 0..3 {
            assert!(
                manifest_exists(&fx, "/g/a", DAY0 + k * HOUR_MS, DAY0 + (k + 1) * HOUR_MS).await,
                "window {k} manifest missing"
            );
        }
    }

    // -- (b) clock regression ------------------------------------------------

    #[tokio::test]
    async fn clock_regression_skips_group_and_hwm_stays_monotonic() {
        let mut inner = MockCw::default();
        inner.events.push(event(DAY0 + 10 * 60_000, "w0"));
        inner
            .events
            .push(event(DAY0 + 2 * HOUR_MS + 10 * 60_000, "w2"));
        let fx = Fx::new(DAY0 + 2 * HOUR_MS, inner, vec![group("/g/a", DAY0)]);
        let mut job = fx.job(follow_opts(exact("/g/a")));

        let t1 = job.tick().await;
        assert_eq!(t1.groups_ok, 1);
        let calls_after_t1 = fx.filter_calls();

        // Clock jumps backwards: now - min_age < HWM → group skipped, no CW.
        fx.set_clock(DAY0 + HOUR_MS);
        let t2 = job.tick().await;
        assert!(t2.ok(), "a skipped group is not a failure");
        assert_eq!(t2.groups_skipped, 1);
        assert_eq!(t2.groups_ok, 0);
        assert_eq!(fx.filter_calls(), calls_after_t1);

        // Exactly at the HWM is also a skip (range would be empty).
        fx.set_clock(DAY0 + 2 * HOUR_MS);
        let t3 = job.tick().await;
        assert_eq!(t3.groups_skipped, 1);
        assert_eq!(fx.filter_calls(), calls_after_t1);

        // Once the clock passes the HWM again, drains resume with no gap.
        fx.set_clock(DAY0 + 3 * HOUR_MS);
        let t4 = job.tick().await;
        assert_eq!(t4.groups_ok, 1);
        assert_eq!(t4.records, 1, "the [2h,3h) event archived after recovery");
    }

    // -- (c) group appearing between ticks ------------------------------------

    #[tokio::test]
    async fn group_appearing_later_is_drained_from_creation() {
        let mut inner = MockCw::default();
        inner
            .group_events
            .insert("/g/a".into(), vec![event(DAY0 + 10 * 60_000, "a event")]);
        inner
            .group_events
            .insert("/g/b".into(), vec![event(DAY0 + 30 * 60_000, "b event")]);
        let fx = Fx::new(DAY0 + 2 * HOUR_MS, inner, vec![group("/g/a", DAY0)]);
        let mut job = fx.job(follow_opts(GroupSelector::All));

        let t1 = job.tick().await;
        assert_eq!(t1.groups_ok, 1, "only /g/a exists on tick 1");
        assert!(!manifest_exists(&fx, "/g/b", DAY0, DAY0 + HOUR_MS).await);

        // /g/b (created at DAY0) shows up in discovery on tick 2.
        fx.add_group("/g/b", DAY0);
        fx.set_clock(DAY0 + 3 * HOUR_MS);
        let t2 = job.tick().await;
        assert_eq!(t2.groups_ok, 2);
        // /g/a: 1 new window; /g/b: full [creation, to) = 3 windows.
        assert_eq!(t2.windows_processed, 4);
        assert_eq!(t2.records, 1, "b's event archived from creation");
        assert!(manifest_exists(&fx, "/g/b", DAY0, DAY0 + HOUR_MS).await);
        assert_eq!(
            fx.cw.list_calls.load(SeqCst),
            2,
            "discovery must re-run every tick"
        );
    }

    // -- (d) failure isolation -------------------------------------------------

    #[tokio::test]
    async fn group_failure_continues_counts_and_keeps_hwm() {
        let mut inner = MockCw::default();
        inner
            .group_events
            .insert("/g/a".into(), vec![event(DAY0 + 10 * 60_000, "a event")]);
        inner.group_events.insert(
            "/g/bad".into(),
            vec![event(DAY0 + 10 * 60_000, "unreachable")],
        );
        inner.fail_filter_groups.insert("/g/bad".into());
        let fx = Fx::new(
            DAY0 + HOUR_MS,
            inner,
            vec![group("/g/a", DAY0), group("/g/bad", DAY0)],
        );
        let mut job = fx.job(follow_opts(GroupSelector::All));

        let t1 = job.tick().await;
        assert!(!t1.ok());
        assert_eq!(t1.groups_ok, 1, "healthy group unaffected");
        assert_eq!(t1.groups_failed, 1);
        assert!(!job.status().is_ready(), "failed tick → not ready");
        assert!(manifest_exists(&fx, "/g/a", DAY0, DAY0 + HOUR_MS).await);
        assert!(!manifest_exists(&fx, "/g/bad", DAY0, DAY0 + HOUR_MS).await);

        // Failed group's HWM did not advance: tick 2 retries from creation.
        fx.set_clock(DAY0 + 2 * HOUR_MS);
        let t2 = job.tick().await;
        assert_eq!(t2.groups_failed, 1);
        let ranges = fx.cw.inner.filter_ranges.lock().unwrap().clone();
        let bad_starts: Vec<i64> = ranges
            .iter()
            .filter(|(g, _, _)| g == "/g/bad")
            .map(|(_, s, _)| *s)
            .collect();
        assert_eq!(
            bad_starts,
            vec![DAY0, DAY0],
            "failed group must retry from its creation-time range each tick"
        );
    }

    // -- (e) reconcile sweep ----------------------------------------------------

    #[tokio::test]
    async fn reconcile_sweep_fires_after_period_over_the_right_range() {
        let mut inner = MockCw::default();
        // A late event in [3h,4h): that window already has a (pre-follow,
        // empty) manifest, so only the sweep can repair it.
        inner
            .events
            .push(event(DAY0 + 3 * HOUR_MS + 10 * 60_000, "late"));
        let fx = Fx::new(DAY0 + 4 * HOUR_MS, inner, vec![group("/g/a", DAY0)]);
        fx.manifests
            .put(
                &manifest_key(
                    "s4logs",
                    ACCT,
                    "/g/a",
                    DAY0 + 3 * HOUR_MS,
                    DAY0 + 4 * HOUR_MS,
                ),
                valid_manifest("/g/a", DAY0 + 3 * HOUR_MS, DAY0 + 4 * HOUR_MS),
            )
            .await
            .unwrap();
        let mut o = follow_opts(exact("/g/a"));
        o.reconcile_every_ms = 2 * HOUR_MS;
        o.reconcile_depth_ms = 3 * HOUR_MS;
        let mut job = fx.job(o);

        // t0: baseline only — no sweep at start.
        let t1 = job.tick().await;
        assert!(
            t1.sweep.is_none(),
            "first sweep is one full period in, not at t=0"
        );
        assert_eq!(
            t1.windows_skipped, 1,
            "[3h,4h) manifest-skipped by the drain"
        );
        assert_eq!(t1.records, 0, "the late event is invisible to the drain");

        // +1h: period (2h) not yet elapsed.
        fx.set_clock(DAY0 + 5 * HOUR_MS);
        let t2 = job.tick().await;
        assert!(t2.sweep.is_none());

        // +2h: sweep due, over [now - depth, now - min_age) = [3h, 6h).
        fx.set_clock(DAY0 + 6 * HOUR_MS);
        let t3 = job.tick().await;
        let sweep = t3.sweep.expect("sweep due after one full period");
        assert_eq!(
            (sweep.from_ms, sweep.to_ms),
            (DAY0 + 3 * HOUR_MS, DAY0 + 6 * HOUR_MS),
            "ReconcileJob must receive exactly [now - depth, now - min_age)"
        );
        assert_eq!(sweep.groups_ok, 1);
        assert_eq!(sweep.windows_reconciled, 3, "[3,4) [4,5) [5,6) re-paged");
        assert_eq!(sweep.appended, 1, "the late event is repaired");
        let start = DAY0 + 3 * HOUR_MS;
        assert!(
            fx.sink
                .keys()
                .iter()
                .any(|k| k.contains(&format!("/{start}-r01"))),
            "repair object must use reconcile naming: {:?}",
            fx.sink.keys()
        );

        // The period restarts from the sweep: not due again immediately.
        fx.set_clock(DAY0 + 7 * HOUR_MS);
        let t4 = job.tick().await;
        assert!(t4.sweep.is_none(), "sweep period restarts after a sweep");
    }

    // -- (f) shutdown aborts an in-flight tick ----------------------------------

    /// CwSource whose FilterLogEvents never resolves — parks a tick forever.
    struct HangingCw {
        groups: Vec<(String, LogGroupInfo)>,
    }

    #[async_trait]
    impl CwSource for HangingCw {
        async fn filter_log_events(
            &self,
            _log_group: &str,
            _start_ms: i64,
            _end_ms_exclusive: i64,
            _next_token: Option<&str>,
            _streams: Option<&[String]>,
        ) -> Result<CwEventPage, CwError> {
            std::future::pending().await
        }

        async fn describe_log_group(&self, log_group: &str) -> Result<LogGroupInfo, CwError> {
            self.groups
                .iter()
                .find(|(n, _)| n == log_group)
                .map(|(_, i)| i.clone())
                .ok_or(CwError::GroupNotFound {
                    log_group: log_group.to_owned(),
                })
        }

        async fn list_log_streams(
            &self,
            _log_group: &str,
            _prefix_hint: Option<&str>,
        ) -> Result<Vec<String>, CwError> {
            Ok(Vec::new())
        }

        async fn list_log_groups(
            &self,
            _prefix_hint: Option<&str>,
        ) -> Result<Vec<(String, LogGroupInfo)>, CwError> {
            Ok(self.groups.clone())
        }

        async fn put_retention_policy(
            &self,
            _log_group: &str,
            _retention_days: i32,
        ) -> Result<(), CwError> {
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_aborts_in_flight_tick_promptly() {
        let cw = Arc::new(HangingCw {
            groups: vec![group("/g/a", DAY0)],
        });
        let sink = Arc::new(MemorySink::new("s4logs"));
        let manifests = Arc::new(MemoryManifestStore::new());
        let job = FollowJob::new(
            cw,
            sink.clone(),
            manifests.clone(),
            sink.clone(),
            follow_opts(GroupSelector::All),
        )
        .with_clock(|| DAY0 + 2 * HOUR_MS);

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(job.run(async move {
            let _ = rx.await;
        }));
        // Let the tick start and park on the hanging FilterLogEvents call.
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        tx.send(()).unwrap();
        let summary = tokio::time::timeout(Duration::from_secs(60), handle)
            .await
            .expect("follow must abort the in-flight tick on shutdown, not drain it")
            .expect("join")
            .expect("run");
        assert_eq!(
            summary.ticks_ok + summary.ticks_failed,
            0,
            "an aborted tick is not counted"
        );
        assert!(
            manifests.is_empty(),
            "no manifest may exist for the interrupted window"
        );
    }

    // -- run loop scheduling ------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn run_loop_ticks_on_the_interval_until_shutdown() {
        let mut inner = MockCw::default();
        inner.events.push(event(DAY0 + 10 * 60_000, "w0"));
        inner.events.push(event(DAY0 + HOUR_MS + 10 * 60_000, "w1"));
        let fx = Fx::new(DAY0 + 2 * HOUR_MS, inner, vec![group("/g/a", DAY0)]);
        let job = fx.job(follow_opts(exact("/g/a"))); // interval 60 s

        // Ticks at t = 0 s, 60 s, 120 s; shutdown at 150 s (virtual time).
        let summary = job
            .run(tokio::time::sleep(Duration::from_millis(150_000)))
            .await
            .unwrap();
        assert_eq!(summary.ticks_ok, 3);
        assert_eq!(summary.ticks_failed, 0);
        assert_eq!(summary.group_drains_ok, 1, "only tick 1 had new windows");
        assert_eq!(summary.groups_skipped, 2, "static clock → later ticks skip");
        assert_eq!(summary.records, 2);
    }

    // -- retention -------------------------------------------------------------

    #[tokio::test]
    async fn retention_gate_runs_after_successful_tick_only_with_apply() {
        let mut inner = MockCw::default();
        inner.events.push(event(DAY0 + 10 * 60_000, "e"));
        // Group created recently → the 7-day cutoff predates creation →
        // trivially allowed → applied.
        let fx = Fx::new(DAY0 + 2 * HOUR_MS, inner, vec![group("/g/a", DAY0)]);
        let mut o = follow_opts(exact("/g/a"));
        o.retention_days = Some(7);
        o.apply_retention = true;
        let mut job = fx.job(o);
        let t1 = job.tick().await;
        assert!(t1.ok());
        assert_eq!(
            fx.cw.inner.retention_calls.lock().unwrap().as_slice(),
            &[("/g/a".to_owned(), 7)]
        );

        // Without --apply-retention the gate is skipped entirely in follow
        // mode (a report-only pass every tick would be log spam).
        let mut inner = MockCw::default();
        inner.events.push(event(DAY0 + 10 * 60_000, "e"));
        let fx = Fx::new(DAY0 + 2 * HOUR_MS, inner, vec![group("/g/a", DAY0)]);
        let mut o = follow_opts(exact("/g/a"));
        o.retention_days = Some(7);
        o.apply_retention = false;
        let mut job = fx.job(o);
        job.tick().await;
        assert!(fx.cw.inner.retention_calls.lock().unwrap().is_empty());
    }

    // -- startup validation ------------------------------------------------------

    #[tokio::test]
    async fn bad_options_are_fatal_at_startup() {
        let fx = Fx::new(DAY0, MockCw::default(), vec![group("/g/a", DAY0)]);

        let mut o = follow_opts(exact("/g/a"));
        o.interval_ms = 0;
        let err = fx.job(o).run(std::future::pending()).await.unwrap_err();
        assert!(matches!(err, DrainError::BadOptions(_)), "got {err:?}");

        let mut o = follow_opts(exact("/g/a"));
        o.template.dry_run = true;
        assert!(matches!(o.validate(), Err(DrainError::BadOptions(_))));

        let mut o = follow_opts(exact("/g/a"));
        o.template.from_ms = Some(DAY0);
        assert!(matches!(o.validate(), Err(DrainError::BadOptions(_))));

        let mut o = follow_opts(exact("/g/a"));
        o.reconcile_every_ms = HOUR_MS;
        o.reconcile_depth_ms = 0; // <= min_age → every sweep empty
        assert!(matches!(o.validate(), Err(DrainError::BadOptions(_))));

        let mut o = follow_opts(exact("/g/a"));
        o.apply_retention = true; // without retention_days
        assert!(matches!(o.validate(), Err(DrainError::BadOptions(_))));

        assert_eq!(fx.filter_calls(), 0, "startup errors touch nothing");
    }

    // -- pure range/schedule math ---------------------------------------------------

    // -- overlap refusal back-off -----------------------------------------------

    #[test]
    fn overlap_refusal_backs_off_keeps_reporting_and_spares_other_groups() {
        // /g/a was drained on a 24h grid; follow runs on the default 1h grid.
        // Every tick reports the refusal (tick not ok, /ready false), but the
        // drain is only re-attempted after 2, 4, 8 ... intervals; /g/b drains
        // normally throughout; nothing is written for /g/a.
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&recorder, || {
            rt.block_on(async {
                let t0 = DAY0 + 2 * HOUR_MS;
                let fx = Fx::new(
                    t0,
                    MockCw::default(),
                    vec![group("/g/a", DAY0), group("/g/b", DAY0)],
                );
                fx.manifests
                    .put(
                        &manifest_key("s4logs", ACCT, "/g/a", DAY0, DAY0 + crate::window::DAY_MS),
                        valid_manifest("/g/a", DAY0, DAY0 + crate::window::DAY_MS),
                    )
                    .await
                    .unwrap();
                let opts = follow_opts(GroupSelector::parse("/g/*").unwrap());
                let interval = opts.interval_ms;
                let mut job = fx.job(opts);
                let mut attempts_seen = Vec::new();
                for i in 0..8 {
                    fx.set_clock(t0 + i * interval);
                    let rep = job.tick().await;
                    assert_eq!(rep.groups_refused, 1, "tick {i} reports the refusal");
                    assert_eq!(rep.groups_failed, 0, "tick {i}");
                    assert_eq!(rep.groups_ok + rep.groups_skipped, 1, "/g/b unaffected");
                    assert!(!rep.ok(), "tick {i} is not ok while a group is refused");
                    assert!(!job.status().is_ready());
                    attempts_seen
                        .push(job.refused[&("/g/a".to_owned(), RefusalSource::Drain)].attempts);
                }
                // Attempts at ticks 0, 2 and 6 (back-off 2 then 4 intervals).
                assert_eq!(attempts_seen, vec![1, 1, 2, 2, 2, 2, 3, 3]);
                assert!(!job.hwm.contains_key("/g/a"), "HWM not advanced");
                assert!(
                    fx.sink
                        .keys()
                        .iter()
                        .all(|k| !k.contains("loggroup=%2Fg%2Fa")),
                    "nothing written for the refused group"
                );
                assert!(manifest_exists(&fx, "/g/b", DAY0, DAY0 + HOUR_MS).await);
            });
        });
        let rendered = handle.render();
        assert!(
            rendered.contains(r#"s4logs_drain_refused_total{reason="overlapping_window"} 3"#),
            "one count per actual attempt: {rendered}"
        );
        assert!(
            rendered.contains("s4logs_follow_groups_refused 1"),
            "{rendered}"
        );
    }

    /// Item 1 (follow): an unreadable manifest over existing data objects is
    /// refused like an overlap: no write, tick not ok, back-off, counted
    /// under `reason="unreadable_manifest"`, and retention is not applied.
    #[test]
    fn unreadable_manifest_over_objects_is_refused_and_blocks_retention() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&recorder, || {
            rt.block_on(async {
                let mut inner = MockCw::default();
                inner.events.push(event(DAY0 + 10 * 60_000, "e"));
                let fx = Fx::new(DAY0 + 2 * HOUR_MS, inner, vec![group("/g/a", DAY0)]);
                let mkey = manifest_key("s4logs", ACCT, "/g/a", DAY0, DAY0 + HOUR_MS);
                fx.manifests
                    .put(&mkey, bytes::Bytes::from_static(b"{"))
                    .await
                    .unwrap();
                let data_key = format!(
                    "{}dt={}/{DAY0}-000000.jsonl.zst",
                    s4logs_core::layout::data_group_prefix("s4logs", ACCT, "/g/a"),
                    s4logs_core::layout::date_from_ts_ms(DAY0)
                );
                fx.sink
                    .insert(data_key.clone(), bytes::Bytes::from_static(b"archived"));
                let mut o = follow_opts(exact("/g/a"));
                o.retention_days = Some(7);
                o.apply_retention = true;
                let mut job = fx.job(o);
                let rep = job.tick().await;
                assert!(!rep.ok());
                assert_eq!(rep.groups_refused, 1);
                assert_eq!(rep.groups_failed, 0);
                assert!(!job.status().is_ready());
                assert!(!job.hwm.contains_key("/g/a"), "HWM not advanced");
                assert_eq!(fx.sink.keys(), vec![data_key.clone()], "nothing written");
                assert_eq!(
                    &fx.sink.get(&data_key).unwrap()[..],
                    b"archived",
                    "not overwritten"
                );
                assert_eq!(&fx.manifests.get(&mkey).await.unwrap().unwrap()[..], b"{");
                assert!(fx.cw.inner.retention_calls.lock().unwrap().is_empty());
                assert_eq!(fx.filter_calls(), 0, "no event read for the refused group");
            });
        });
        let rendered = handle.render();
        assert!(
            rendered.contains(r#"s4logs_drain_refused_total{reason="unreadable_manifest"} 1"#),
            "{rendered}"
        );
        assert!(
            rendered.contains("s4logs_follow_groups_refused 1"),
            "{rendered}"
        );
    }

    /// Item 1 (follow): with no data object the unreadable manifest is
    /// drained over, as before.
    #[tokio::test]
    async fn unreadable_manifest_without_objects_is_drained_by_follow() {
        let mut inner = MockCw::default();
        inner.events.push(event(DAY0 + 10 * 60_000, "e"));
        let fx = Fx::new(DAY0 + 2 * HOUR_MS, inner, vec![group("/g/a", DAY0)]);
        let mkey = manifest_key("s4logs", ACCT, "/g/a", DAY0, DAY0 + HOUR_MS);
        fx.manifests
            .put(&mkey, bytes::Bytes::from_static(b"{"))
            .await
            .unwrap();
        let mut job = fx.job(follow_opts(exact("/g/a")));
        let rep = job.tick().await;
        assert!(rep.ok());
        assert_eq!(rep.records, 1);
        let m =
            Manifest::from_json_bytes(&fx.manifests.get(&mkey).await.unwrap().unwrap()).unwrap();
        assert_eq!(m.record_count, 1);
    }

    #[tokio::test]
    async fn sweep_refusal_counts_as_refused_and_unselected_groups_are_pruned() {
        // Codex R1 Medium: a reconcile sweep refused for an overlapping grid
        // must flip the tick and enter the back-off like a drain refusal.
        // Codex R1 Low: a group that is no longer selected drops its state.
        let fx = Fx::new(
            DAY0 + 2 * HOUR_MS,
            MockCw::default(),
            vec![group("/g/a", DAY0)],
        );
        let mut opts = follow_opts(GroupSelector::parse("/g/*").unwrap());
        opts.reconcile_every_ms = 2 * HOUR_MS;
        opts.reconcile_depth_ms = 3 * HOUR_MS;
        let mut job = fx.job(opts);
        assert!(job.tick().await.ok(), "first tick drains [0, 2h) hourly");
        // Another grid's manifest over hours 0-1 (e.g. a 2h drain elsewhere).
        fx.manifests
            .put(
                &manifest_key("s4logs", ACCT, "/g/a", DAY0, DAY0 + 2 * HOUR_MS),
                valid_manifest("/g/a", DAY0, DAY0 + 2 * HOUR_MS),
            )
            .await
            .unwrap();
        fx.set_clock(DAY0 + 4 * HOUR_MS);
        let rep = job.tick().await;
        assert_eq!(rep.groups_ok, 1, "the new windows [2h, 4h) do not conflict");
        let sweep = rep.sweep.as_ref().expect("sweep due");
        assert_eq!(sweep.groups_failed, 0);
        assert_eq!(sweep.refused.len(), 1);
        assert_eq!(rep.groups_refused, 1);
        let mut summary = FollowSummary::default();
        summary.absorb(&rep);
        assert_eq!(
            (summary.sweeps_ok, summary.sweeps_failed),
            (0, 1),
            "Codex R2 Medium: a refused sweep is not ok"
        );
        assert!(!rep.ok());
        assert!(
            job.refused
                .contains_key(&("/g/a".to_owned(), RefusalSource::Sweep))
        );
        // Codex R3 Medium: a successful forward drain does not clear a sweep
        // refusal, and a sweep in back-off is not retried every tick.
        fx.set_clock(DAY0 + 4 * HOUR_MS + 60_000);
        let rep = job.tick().await;
        assert_eq!(rep.groups_ok + rep.groups_skipped, 1);
        assert_eq!(rep.groups_refused, 1, "still refused");
        assert!(!rep.ok());

        fx.cw.groups.lock().unwrap().clear();
        fx.set_clock(DAY0 + 5 * HOUR_MS);
        let rep = job.tick().await;
        assert!(job.refused.is_empty(), "unselected group pruned");
        assert!(rep.ok());
    }

    #[test]
    fn a_sweep_that_skipped_backed_off_groups_is_not_ok() {
        // Codex R4 Medium: leaving a refused group out of the sweep is not a
        // successful sweep.
        let rep = TickReport {
            sweep: Some(SweepOutcome {
                from_ms: 0,
                to_ms: 1,
                groups_ok: 1,
                groups_failed: 0,
                windows_reconciled: 0,
                windows_drained: 0,
                appended: 0,
                refused: Vec::new(),
                succeeded: vec!["/g/b".into()],
                backed_off: 1,
            }),
            ..TickReport::default()
        };
        let mut summary = FollowSummary::default();
        summary.absorb(&rep);
        assert_eq!((summary.sweeps_ok, summary.sweeps_failed), (0, 1));
    }

    #[tokio::test]
    async fn clock_moving_back_does_not_extend_the_back_off() {
        // Codex R6 Medium: a backward wall-clock step retries at once.
        let t0 = DAY0 + 2 * HOUR_MS;
        let fx = Fx::new(t0, MockCw::default(), vec![group("/g/a", DAY0)]);
        fx.manifests
            .put(
                &manifest_key("s4logs", ACCT, "/g/a", DAY0, DAY0 + crate::window::DAY_MS),
                valid_manifest("/g/a", DAY0, DAY0 + crate::window::DAY_MS),
            )
            .await
            .unwrap();
        let mut job = fx.job(follow_opts(exact("/g/a")));
        job.tick().await;
        let key = ("/g/a".to_owned(), RefusalSource::Drain);
        assert_eq!(job.refused[&key].attempts, 1);
        fx.set_clock(t0 - HOUR_MS);
        job.tick().await;
        assert_eq!(
            job.refused[&key].attempts, 2,
            "retried despite the earlier deadline"
        );
    }

    #[tokio::test]
    async fn no_retention_for_a_group_with_an_unresolved_sweep_refusal() {
        // Codex R10 High: sweep refusal, then the conflicting manifest is
        // deleted, then a forward drain succeeds: retention must still not
        // be applied while follow knows the archive is suspect.
        let fx = Fx::new(
            DAY0 + 2 * HOUR_MS,
            MockCw::default(),
            vec![group("/g/a", DAY0)],
        );
        let mut opts = follow_opts(exact("/g/a"));
        opts.reconcile_every_ms = 2 * HOUR_MS;
        opts.reconcile_depth_ms = 3 * HOUR_MS;
        opts.retention_days = Some(1);
        opts.apply_retention = true;
        let mut job = fx.job(opts);
        job.tick().await;
        job.refused.insert(
            ("/g/a".to_owned(), RefusalSource::Sweep),
            Refused {
                attempts: 1,
                refused_at_ms: DAY0 + 2 * HOUR_MS,
                next_retry_ms: DAY0 + 100 * HOUR_MS,
                reason: Refusal::OverlappingWindow(crate::job::OverlapRefusal {
                    log_group: "/g/a".into(),
                    window: crate::window::Window {
                        start_ms: DAY0,
                        end_ms: DAY0 + HOUR_MS,
                    },
                    refused_windows: 1,
                    conflicts: Vec::new(),
                }),
            },
        );
        let calls_before = fx.cw.inner.retention_calls.lock().unwrap().len();
        fx.set_clock(DAY0 + 3 * HOUR_MS);
        let rep = job.tick().await;
        assert_eq!(rep.groups_ok, 1, "forward drain succeeds");
        assert_eq!(
            fx.cw.inner.retention_calls.lock().unwrap().len(),
            calls_before,
            "no PutRetentionPolicy while refused"
        );
        assert!(!rep.ok());
    }

    #[tokio::test]
    async fn a_drain_refusal_stays_after_the_conflict_disappears() {
        // Codex R11 High: refusal -> conflicting manifest deleted -> drain
        // succeeds: the refusal and the retention block must stay.
        let t0 = DAY0 + 2 * HOUR_MS;
        let fx = Fx::new(t0, MockCw::default(), vec![group("/g/a", DAY0)]);
        let day_key = manifest_key("s4logs", ACCT, "/g/a", DAY0, DAY0 + crate::window::DAY_MS);
        fx.manifests
            .put(
                &day_key,
                valid_manifest("/g/a", DAY0, DAY0 + crate::window::DAY_MS),
            )
            .await
            .unwrap();
        let mut opts = follow_opts(exact("/g/a"));
        opts.retention_days = Some(1);
        opts.apply_retention = true;
        let mut job = fx.job(opts);
        assert_eq!(job.tick().await.groups_refused, 1);
        // Simulate the conflicting manifest being deleted.
        let store = MemoryManifestStore::new();
        for k in fx.manifests.list("").await.unwrap() {
            if k != day_key {
                store
                    .put(&k, fx.manifests.get(&k).await.unwrap().unwrap())
                    .await
                    .unwrap();
            }
        }
        let mut job2 = FollowJob::new(
            fx.cw.clone(),
            fx.sink.clone(),
            Arc::new(store),
            fx.sink.clone(),
            job.opts.clone(),
        )
        .with_clock(move || t0 + 10 * 60_000);
        job2.refused = job.refused.clone();
        let rep = job2.tick().await;
        assert_eq!(rep.groups_ok, 1, "the retry drains successfully");
        assert_eq!(rep.groups_refused, 1, "the refusal stays");
        assert!(!rep.ok());
        assert!(
            fx.cw.inner.retention_calls.lock().unwrap().is_empty(),
            "no PutRetentionPolicy"
        );
    }

    #[test]
    fn refusal_backoff_doubles_and_caps() {
        assert_eq!(refusal_backoff_ms(60_000, 1), 120_000);
        assert_eq!(refusal_backoff_ms(60_000, 2), 240_000);
        assert_eq!(refusal_backoff_ms(60_000, 6), MAX_REFUSAL_BACKOFF_MS);
        assert_eq!(refusal_backoff_ms(60_000, 1_000), MAX_REFUSAL_BACKOFF_MS);
        // An interval longer than the cap backs off one interval at a time.
        let day = crate::window::DAY_MS;
        assert_eq!(refusal_backoff_ms(day, 3), day);
        assert_eq!(refusal_backoff_ms(0, 1), 2, "interval clamped to >= 1 ms");
    }

    #[test]
    fn drain_range_semantics() {
        // First tick: from = creation time.
        assert_eq!(
            drain_range(None, DAY0, DAY0 + HOUR_MS),
            Some((DAY0, DAY0 + HOUR_MS))
        );
        // Negative creation clamps to epoch 0.
        assert_eq!(drain_range(None, -5, 10), Some((0, 10)));
        // Later ticks resume at the HWM.
        assert_eq!(
            drain_range(Some(DAY0 + HOUR_MS), DAY0, DAY0 + 2 * HOUR_MS),
            Some((DAY0 + HOUR_MS, DAY0 + 2 * HOUR_MS))
        );
        // Regression / no-progress → skip (monotonic HWM).
        assert_eq!(
            drain_range(Some(DAY0 + HOUR_MS), DAY0, DAY0 + HOUR_MS),
            None
        );
        assert_eq!(drain_range(Some(DAY0 + HOUR_MS), DAY0, DAY0), None);
        // Group younger than the cutoff → skip.
        assert_eq!(drain_range(None, DAY0 + HOUR_MS, DAY0 + HOUR_MS), None);
        assert_eq!(drain_range(None, DAY0 + 2 * HOUR_MS, DAY0 + HOUR_MS), None);
    }

    #[test]
    fn sweep_due_semantics() {
        assert!(!sweep_due(100, 100, 50), "not due at t=0");
        assert!(!sweep_due(100, 149, 50));
        assert!(sweep_due(100, 150, 50), "due exactly at one period");
        assert!(sweep_due(100, 500, 50));
        assert!(!sweep_due(100, 500, 0), "0 = off");
        assert!(!sweep_due(100, 50, 50), "clock regression never triggers");
    }

    #[test]
    fn sweep_range_clamps_and_orders() {
        assert_eq!(
            sweep_range(100, 1_000, 10),
            Some((0, 90)),
            "clamped at epoch 0"
        );
        assert_eq!(sweep_range(1_000, 300, 100), Some((700, 900)));
        assert_eq!(sweep_range(100, 50, 60), None, "depth <= min_age → empty");
    }

    #[test]
    fn group_sweep_range_clamps_to_creation() {
        assert_eq!(group_sweep_range(700, 900, 0), Some((700, 900)));
        assert_eq!(group_sweep_range(700, 900, 800), Some((800, 900)));
        assert_eq!(
            group_sweep_range(700, 900, 900),
            None,
            "younger than the window"
        );
        assert_eq!(group_sweep_range(700, 900, -1), Some((700, 900)));
    }
}
