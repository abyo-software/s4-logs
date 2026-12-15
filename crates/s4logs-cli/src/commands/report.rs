//! `s4logs report` — manifest-only cost/coverage summary (DESIGN.md §11.3).
//!
//! Reads **drain manifests only**: one LIST of the account's manifest
//! prefix + one GET per manifest JSON. Zero CloudWatch API calls, zero S3
//! data-object (or sidecar) reads — safe to run as often as you like.
//!
//! Pre-wave-3G manifests lack per-object `raw_bytes`; their CloudWatch-side
//! cost is unknowable from the manifest alone, so those objects are counted
//! in `objects_missing_raw` and the savings estimate is a lower bound.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use s4logs_core::store::ObjectStore;
use s4logs_drain::{
    CW_ASSUMED_GZIP_RATIO, CW_STORAGE_USD_PER_GIB_MONTH, GroupSelector, Manifest, ManifestStore,
    ObjectStoreManifestStore, S3_STORAGE_USD_PER_GIB_MONTH, dedupe, manifest_account_prefix,
    parse_manifest_key_log_group,
};
use serde::Serialize;

// S3 storage list prices, USD per GiB-month, us-east-1 (2026-06, AWS pricing
// page). Only the instant-access tiers s4logs can write are listed; the
// Standard price is shared with the drain (`S3_STORAGE_USD_PER_GIB_MONTH`).
// These price *storage only* — retrieval / request / per-object-minimum
// charges are out of scope, as the report's own Limitations note says.
/// Canonical S3 storage-class label → storage price per GiB-month.
const S3_STANDARD_IA_USD_PER_GIB_MONTH: f64 = 0.0125;
const S3_GLACIER_IR_USD_PER_GIB_MONTH: f64 = 0.004;

/// Price one object's compressed bytes by its recorded storage class. An
/// absent class (legacy manifest, or an object drained without
/// `--storage-class`) bills at S3 Standard. Unknown labels also fall back to
/// Standard rather than guessing — a forward-compatible class we don't price
/// yet must not silently read as free.
fn s3_price_per_gib_month(storage_class: Option<&str>) -> f64 {
    match storage_class {
        Some("STANDARD_IA") => S3_STANDARD_IA_USD_PER_GIB_MONTH,
        Some("GLACIER_IR") => S3_GLACIER_IR_USD_PER_GIB_MONTH,
        // "STANDARD", None, or any forward-compatible label.
        _ => S3_STORAGE_USD_PER_GIB_MONTH,
    }
}

use crate::aws;
use crate::cli::{GlobalArgs, ReportArgs, ReportOutput, UsageError};
use crate::timearg::{fmt_ts, format_bytes};

/// Aggregates for one log group (or the cross-group total).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GroupReport {
    pub log_group: String,
    /// Windows drained (manifest count, empty windows included).
    pub windows: u64,
    /// `objects`, `records` and `raw_bytes` count each drained span once:
    /// when windows overlap (a range re-drained with a different `--window`)
    /// the duplicate objects are excluded (see `s4logs_drain::coverage`).
    /// `compressed_bytes`, `bytes_by_class` and the S3 cost are what is
    /// recorded as *stored*: every object PUT a manifest records, duplicates
    /// included (an upper bound on an unversioned bucket, where a rewritten
    /// key keeps only its last PUT).
    pub objects: u64,
    pub records: u64,
    /// Sum of the known per-object uncompressed sizes.
    pub raw_bytes: u64,
    /// Objects whose manifest predates raw-byte accounting — the savings
    /// estimate excludes their CloudWatch side (lower bound).
    pub objects_missing_raw: u64,
    pub compressed_bytes: u64,
    /// Objects with no recorded storage class (legacy manifest or drained
    /// without `--storage-class`); their S3 cost is priced at Standard.
    pub objects_assumed_standard: u64,
    /// Compressed bytes per storage-class label (`STANDARD`, `STANDARD_IA`,
    /// `GLACIER_IR`); objects with no recorded class are folded into
    /// `STANDARD`. Drives the per-class breakdown line when classes are mixed.
    pub bytes_by_class: BTreeMap<String, u64>,
    /// raw / compressed, only when every object reports its raw size.
    pub compression_ratio: Option<f64>,
    pub cw_monthly_usd: f64,
    /// Blended S3 storage cost: each object priced by its recorded class.
    pub s3_monthly_usd: f64,
    pub est_monthly_savings_usd: f64,
    /// First covered window start / last covered window end (epoch ms).
    pub coverage_from_ms: Option<i64>,
    pub coverage_to_ms: Option<i64>,
    /// Contiguous missing regions between covered windows.
    pub coverage_gaps: u64,
    /// Manifests whose window overlaps a window counted before it.
    pub overlapping_windows: u64,
    /// Time covered by more than one manifest window, ms.
    pub overlap_ms: u64,
    /// Objects excluded as duplicates of already-counted spans.
    pub duplicate_objects: u64,
    pub duplicate_raw_bytes: u64,
    /// Objects excluded because their recorded time range cannot be
    /// classified (it straddles an overlap edge, or counted objects cover only
    /// part of it). Non-zero makes the totals a lower bound.
    pub unresolved_overlap_objects: u64,
    pub unresolved_overlap_raw_bytes: u64,
    pub unresolved_overlap_compressed_bytes: u64,
    /// Object PUTs the manifests record (counted + duplicate + unresolved).
    pub stored_objects: u64,
    /// Compressed bytes of the counted objects only (the compression-ratio
    /// denominator, so the ratio compares like with like).
    pub counted_compressed_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct ReportSummary {
    /// Human description of the selector (`--all` or the glob/name).
    pub scope: String,
    pub groups: Vec<GroupReport>,
    /// Cross-group sums; coverage fields are `None` (spans don't add).
    pub total: GroupReport,
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / (1u64 << 30) as f64
}

/// Pure aggregation over one group's manifests (any order).
fn aggregate_group(log_group: String, manifests: &[Manifest]) -> GroupReport {
    let mut g = GroupReport {
        log_group,
        windows: manifests.len() as u64,
        objects: 0,
        records: 0,
        raw_bytes: 0,
        objects_missing_raw: 0,
        compressed_bytes: 0,
        objects_assumed_standard: 0,
        bytes_by_class: BTreeMap::new(),
        compression_ratio: None,
        cw_monthly_usd: 0.0,
        s3_monthly_usd: 0.0,
        est_monthly_savings_usd: 0.0,
        coverage_from_ms: None,
        coverage_to_ms: None,
        coverage_gaps: 0,
        overlapping_windows: 0,
        overlap_ms: 0,
        duplicate_objects: 0,
        duplicate_raw_bytes: 0,
        unresolved_overlap_objects: 0,
        unresolved_overlap_raw_bytes: 0,
        unresolved_overlap_compressed_bytes: 0,
        stored_objects: 0,
        counted_compressed_bytes: 0,
    };
    let refs: Vec<&Manifest> = manifests.iter().collect();
    let d = dedupe(&refs);
    for o in &d.counted {
        g.objects += 1;
        g.records = g.records.saturating_add(o.record_count);
        g.counted_compressed_bytes = g.counted_compressed_bytes.saturating_add(o.body_len);
        match o.raw_bytes {
            Some(raw) => g.raw_bytes = g.raw_bytes.saturating_add(raw),
            None => g.objects_missing_raw += 1,
        }
    }
    // S3 side: everything stored, duplicates included (they are billed).
    for o in &d.stored {
        g.stored_objects += 1;
        g.compressed_bytes = g.compressed_bytes.saturating_add(o.body_len);
        // An absent class bills at Standard, and is folded into the
        // STANDARD bucket so the breakdown still sums to the total.
        let class = o.storage_class.as_deref().unwrap_or("STANDARD");
        let b = g.bytes_by_class.entry(class.to_owned()).or_default();
        *b = b.saturating_add(o.body_len);
        if o.storage_class.is_none() {
            g.objects_assumed_standard += 1;
        }
    }
    // Coverage is the union of the windows; gaps are holes in the union.
    g.coverage_from_ms = d.coverage_from_ms();
    g.coverage_to_ms = d.coverage_to_ms();
    g.coverage_gaps = d.gaps();
    g.overlapping_windows = d.overlapping_windows;
    g.overlap_ms = d.overlap_ms;
    g.duplicate_objects = d.duplicate_objects.len() as u64;
    g.duplicate_raw_bytes = d
        .duplicate_objects
        .iter()
        .filter_map(|o| o.raw_bytes)
        .fold(0, u64::saturating_add);
    g.unresolved_overlap_objects = d.unresolved_objects.len() as u64;
    g.unresolved_overlap_raw_bytes = d
        .unresolved_objects
        .iter()
        .filter_map(|o| o.raw_bytes)
        .fold(0, u64::saturating_add);
    g.unresolved_overlap_compressed_bytes = d
        .unresolved_objects
        .iter()
        .map(|o| o.body_len)
        .fold(0, u64::saturating_add);
    finish_pricing(&mut g);
    g
}

/// Derive prices/ratio from the byte sums (shared by groups and the total).
fn finish_pricing(g: &mut GroupReport) {
    // CW bills archived storage on gzip-compressed bytes (pricing footnote),
    // estimated via CW_ASSUMED_GZIP_RATIO — see s4logs-drain::job.
    g.cw_monthly_usd = gib(g.raw_bytes) / CW_ASSUMED_GZIP_RATIO * CW_STORAGE_USD_PER_GIB_MONTH;
    // Blended S3 cost: each storage class's bytes at its own list price.
    g.s3_monthly_usd = g
        .bytes_by_class
        .iter()
        .map(|(class, bytes)| gib(*bytes) * s3_price_per_gib_month(Some(class.as_str())))
        .sum();
    g.est_monthly_savings_usd = g.cw_monthly_usd - g.s3_monthly_usd;
    g.compression_ratio =
        (g.objects_missing_raw == 0 && g.raw_bytes > 0 && g.counted_compressed_bytes > 0)
            .then(|| g.raw_bytes as f64 / g.counted_compressed_bytes as f64);
}

/// Pure summary over `log_group → manifests` (already selector-filtered).
fn build_summary(scope: String, by_group: BTreeMap<String, Vec<Manifest>>) -> ReportSummary {
    let groups: Vec<GroupReport> = by_group
        .into_iter()
        .map(|(name, manifests)| aggregate_group(name, &manifests))
        .collect();
    let mut total = GroupReport {
        log_group: "TOTAL".to_owned(),
        windows: 0,
        objects: 0,
        records: 0,
        raw_bytes: 0,
        objects_missing_raw: 0,
        compressed_bytes: 0,
        objects_assumed_standard: 0,
        bytes_by_class: BTreeMap::new(),
        compression_ratio: None,
        cw_monthly_usd: 0.0,
        s3_monthly_usd: 0.0,
        est_monthly_savings_usd: 0.0,
        coverage_from_ms: None,
        coverage_to_ms: None,
        coverage_gaps: 0,
        overlapping_windows: 0,
        overlap_ms: 0,
        duplicate_objects: 0,
        duplicate_raw_bytes: 0,
        unresolved_overlap_objects: 0,
        unresolved_overlap_raw_bytes: 0,
        unresolved_overlap_compressed_bytes: 0,
        stored_objects: 0,
        counted_compressed_bytes: 0,
    };
    for g in &groups {
        total.windows = total.windows.saturating_add(g.windows);
        total.objects = total.objects.saturating_add(g.objects);
        total.records = total.records.saturating_add(g.records);
        total.raw_bytes = total.raw_bytes.saturating_add(g.raw_bytes);
        total.objects_missing_raw = total
            .objects_missing_raw
            .saturating_add(g.objects_missing_raw);
        total.compressed_bytes = total.compressed_bytes.saturating_add(g.compressed_bytes);
        total.objects_assumed_standard = total
            .objects_assumed_standard
            .saturating_add(g.objects_assumed_standard);
        for (class, bytes) in &g.bytes_by_class {
            let t = total.bytes_by_class.entry(class.clone()).or_default();
            *t = t.saturating_add(*bytes);
        }
        total.coverage_gaps = total.coverage_gaps.saturating_add(g.coverage_gaps);
        total.overlapping_windows = total
            .overlapping_windows
            .saturating_add(g.overlapping_windows);
        total.overlap_ms = total.overlap_ms.saturating_add(g.overlap_ms);
        total.duplicate_objects = total.duplicate_objects.saturating_add(g.duplicate_objects);
        total.duplicate_raw_bytes = total
            .duplicate_raw_bytes
            .saturating_add(g.duplicate_raw_bytes);
        total.unresolved_overlap_objects = total
            .unresolved_overlap_objects
            .saturating_add(g.unresolved_overlap_objects);
        total.unresolved_overlap_raw_bytes = total
            .unresolved_overlap_raw_bytes
            .saturating_add(g.unresolved_overlap_raw_bytes);
        total.unresolved_overlap_compressed_bytes = total
            .unresolved_overlap_compressed_bytes
            .saturating_add(g.unresolved_overlap_compressed_bytes);
        total.stored_objects = total.stored_objects.saturating_add(g.stored_objects);
        total.counted_compressed_bytes = total
            .counted_compressed_bytes
            .saturating_add(g.counted_compressed_bytes);
    }
    finish_pricing(&mut total);
    ReportSummary {
        scope,
        groups,
        total,
    }
}

/// Human-readable rendering (pure; unit-tested without AWS).
fn render_table(s: &ReportSummary) -> Vec<String> {
    let mut lines = vec![format!(
        "Manifest report for {} — reads manifests only (no CloudWatch calls, no S3 data reads)",
        s.scope
    )];
    if s.groups.is_empty() {
        lines.push("  no manifests found".to_owned());
        return lines;
    }
    for g in &s.groups {
        lines.extend(group_lines(g));
    }
    if s.groups.len() > 1 {
        lines.push(format!("TOTAL ({} log groups)", s.groups.len()));
        lines.extend(group_lines(&s.total).into_iter().skip(1));
    }
    lines
}

fn group_lines(g: &GroupReport) -> Vec<String> {
    let mut lines = vec![g.log_group.to_string()];
    let coverage = match (g.coverage_from_ms, g.coverage_to_ms) {
        (Some(f), Some(t)) => format!(
            ", coverage {} .. {} ({} gap{})",
            fmt_ts(f),
            fmt_ts(t),
            g.coverage_gaps,
            if g.coverage_gaps == 1 { "" } else { "s" }
        ),
        _ => String::new(),
    };
    lines.push(format!("  windows : {} drained{coverage}", g.windows));
    lines.push(format!(
        "  records : {} in {} object(s)",
        g.records, g.objects
    ));
    let ratio = match g.compression_ratio {
        Some(r) => format!(" ({r:.1}x)"),
        None if g.objects_missing_raw > 0 => format!(
            " (ratio unknown: {} object(s) predate raw-size accounting)",
            g.objects_missing_raw
        ),
        None => String::new(),
    };
    if g.compressed_bytes != g.counted_compressed_bytes {
        lines.push(format!(
            "  bytes   : {} raw -> {} compressed{ratio}; {} priced on the S3 side ({} recorded PUT(s), re-drained copies included)",
            format_bytes(g.raw_bytes),
            format_bytes(g.counted_compressed_bytes),
            format_bytes(g.compressed_bytes),
            g.stored_objects
        ));
    } else {
        lines.push(format!(
            "  bytes   : {} raw -> {} compressed{ratio}",
            format_bytes(g.raw_bytes),
            format_bytes(g.compressed_bytes)
        ));
    }
    if g.overlapping_windows > 0 {
        lines.push(format!(
            "  overlap : {} window(s) re-drain time already covered ({:.1} h); \
             {} probable duplicate manifest reference(s) ({} known raw) excluded by time \
             range; the S3 side prices every recorded PUT",
            g.overlapping_windows,
            g.overlap_ms as f64 / 3_600_000.0,
            g.duplicate_objects,
            format_bytes(g.duplicate_raw_bytes)
        ));
        if g.unresolved_overlap_objects > 0 {
            lines.push(format!(
                "            {} object(s) ({} known raw) could not be classified from the \
                 recorded time ranges and are excluded from the CloudWatch side [lower bound]",
                g.unresolved_overlap_objects,
                format_bytes(g.unresolved_overlap_raw_bytes)
            ));
        }
    }
    // Any overlap exclusion is by time range, not content: lower bound.
    let floor =
        if g.objects_missing_raw > 0 || g.unresolved_overlap_objects > 0 || g.duplicate_objects > 0
        {
            " [lower bound]"
        } else {
            ""
        };
    lines.push(format!(
        "  est. monthly storage: CloudWatch ${:.4} (gzip-billed, ~4x assumed) -> S3 ${:.4} (saves ${:.4}/month){floor}",
        g.cw_monthly_usd, g.s3_monthly_usd, g.est_monthly_savings_usd
    ));
    // Break the S3 line down when more than one class is present (a single
    // class — the common case — needs no breakdown).
    if g.bytes_by_class.len() > 1 {
        let parts: Vec<String> = g
            .bytes_by_class
            .iter()
            .map(|(class, bytes)| format!("{class} {}", format_bytes(*bytes)))
            .collect();
        lines.push(format!("    S3 by class: {}", parts.join(", ")));
    }
    if g.objects_assumed_standard > 0 {
        lines.push(format!(
            "    note: {} object(s) assume Standard (pre-storage-class manifest)",
            g.objects_assumed_standard
        ));
    }
    lines
}

pub async fn run(global: &GlobalArgs, args: &ReportArgs) -> Result<()> {
    let selector = if args.all {
        GroupSelector::All
    } else {
        let Some(pattern) = &args.log_group else {
            // clap's ArgGroup makes this unreachable; typed error just in case.
            return Err(UsageError("one of --log-group / --all is required".into()).into());
        };
        GroupSelector::parse(pattern).map_err(|e| UsageError(format!("{e:#}")))?
    };
    let bucket = global.require_bucket()?;
    let account = global.require_account()?;

    let clients = aws::load(global).await;
    let store = ObjectStore::new(clients.s3(), bucket, &global.prefix);
    let manifests = ObjectStoreManifestStore::new(store);

    let prefix = manifest_account_prefix(&global.prefix, &account);
    let keys = manifests
        .list(&prefix)
        .await
        .with_context(|| format!("listing manifests under {prefix}"))?;

    let mut by_group: BTreeMap<String, Vec<Manifest>> = BTreeMap::new();
    for key in keys {
        let Some(group) = parse_manifest_key_log_group(&key) else {
            tracing::warn!(key = %key, "skipping foreign key under manifest prefix");
            continue;
        };
        if !selector.matches(&group) {
            continue;
        }
        let Some(bytes) = manifests
            .get(&key)
            .await
            .with_context(|| format!("reading manifest {key}"))?
        else {
            continue; // deleted between LIST and GET
        };
        match Manifest::from_json_bytes(&bytes) {
            Ok(m) => by_group.entry(group).or_default().push(m),
            Err(err) => {
                tracing::warn!(key = %key, error = %err, "skipping undecodable manifest");
            }
        }
    }

    let summary = build_summary(selector.describe(), by_group);
    match args.output {
        ReportOutput::Table => {
            for line in render_table(&summary) {
                println!("{line}");
            }
        }
        ReportOutput::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).context("serializing report")?
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use s4logs_drain::ManifestObject;

    const DAY0: i64 = 1_717_545_600_000; // 2024-06-05T00:00:00Z
    const HOUR: i64 = 3_600_000;

    fn obj(body_len: u64, raw_bytes: Option<u64>, record_count: u64) -> ManifestObject {
        obj_class(body_len, raw_bytes, record_count, None)
    }

    fn obj_class(
        body_len: u64,
        raw_bytes: Option<u64>,
        record_count: u64,
        storage_class: Option<&str>,
    ) -> ManifestObject {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ManifestObject {
            data_key: format!("obj-{n}"),
            etag: None,
            crc32c: 0,
            body_len,
            raw_bytes,
            storage_class: storage_class.map(str::to_owned),
            record_count,
            min_ts: DAY0,
            max_ts: DAY0 + 1,
        }
    }

    fn manifest(group: &str, start: i64, end: i64, objects: Vec<ManifestObject>) -> Manifest {
        Manifest {
            version: 1,
            account: "123456789012".into(),
            log_group: group.into(),
            window_start_ms: start,
            window_end_ms: end,
            record_count: objects.iter().map(|o| o.record_count).sum(),
            objects,
            completed_at_ms: 0,
            drain_version: "test".into(),
            reconciled_at_ms: None,
            reconciled_added: None,
        }
    }

    #[test]
    fn aggregate_math_and_gap_detection() {
        // Windows [0,1h) [1h,2h) [3h,4h): one gap at [2h,3h). Unsorted input.
        let manifests = vec![
            manifest(
                "/g",
                DAY0 + 3 * HOUR,
                DAY0 + 4 * HOUR,
                vec![obj(1 << 30, Some(5 << 30), 100)],
            ),
            manifest(
                "/g",
                DAY0,
                DAY0 + HOUR,
                vec![obj(1 << 30, Some(5 << 30), 200)],
            ),
            manifest("/g", DAY0 + HOUR, DAY0 + 2 * HOUR, vec![]), // empty window
        ];
        let g = aggregate_group("/g".into(), &manifests);
        assert_eq!(g.windows, 3);
        assert_eq!(g.objects, 2);
        assert_eq!(g.records, 300);
        assert_eq!(g.raw_bytes, 10 << 30);
        assert_eq!(g.compressed_bytes, 2 << 30);
        assert_eq!(g.objects_missing_raw, 0);
        assert_eq!(g.compression_ratio, Some(5.0));
        assert_eq!(g.coverage_from_ms, Some(DAY0));
        assert_eq!(g.coverage_to_ms, Some(DAY0 + 4 * HOUR));
        assert_eq!(g.coverage_gaps, 1);
        // 10 GiB raw / 4 gzip-assumed * $0.03 = $0.075 CW vs 2 GiB S3
        // ($0.046) → saves $0.029.
        assert!((g.cw_monthly_usd - 0.075).abs() < 1e-9);
        assert!((g.s3_monthly_usd - 0.046).abs() < 1e-9);
        assert!((g.est_monthly_savings_usd - 0.029).abs() < 1e-9);
    }

    #[test]
    fn prices_per_storage_class_and_blends_mixed() {
        // 1 GiB STANDARD ($0.023) + 1 GiB STANDARD_IA ($0.0125) + 1 GiB
        // GLACIER_IR ($0.004) = $0.0395 blended.
        let manifests = vec![manifest(
            "/g",
            DAY0,
            DAY0 + HOUR,
            vec![
                obj_class(1 << 30, Some(1 << 30), 1, Some("STANDARD")),
                obj_class(1 << 30, Some(1 << 30), 1, Some("STANDARD_IA")),
                obj_class(1 << 30, Some(1 << 30), 1, Some("GLACIER_IR")),
            ],
        )];
        let g = aggregate_group("/g".into(), &manifests);
        assert_eq!(g.compressed_bytes, 3 << 30);
        assert_eq!(g.objects_assumed_standard, 0);
        assert!(
            (g.s3_monthly_usd - (0.023 + 0.0125 + 0.004)).abs() < 1e-9,
            "blended per-class S3 price, got {}",
            g.s3_monthly_usd
        );
        let text = group_lines(&g).join("\n");
        assert!(text.contains("S3 by class:"), "{text}");
        assert!(text.contains("GLACIER_IR"), "{text}");
        assert!(!text.contains("assume Standard"), "{text}");
    }

    #[test]
    fn legacy_objects_assume_standard_and_note() {
        // No recorded class → priced at Standard, counted, and noted.
        let manifests = vec![manifest(
            "/g",
            DAY0,
            DAY0 + HOUR,
            vec![obj_class(2 << 30, Some(2 << 30), 1, None)],
        )];
        let g = aggregate_group("/g".into(), &manifests);
        assert_eq!(g.objects_assumed_standard, 1);
        assert!(
            (g.s3_monthly_usd - 2.0 * 0.023).abs() < 1e-9,
            "legacy objects bill at Standard, got {}",
            g.s3_monthly_usd
        );
        // Single class (folded STANDARD) → no breakdown line, but a note.
        let text = group_lines(&g).join("\n");
        assert!(!text.contains("S3 by class:"), "{text}");
        assert!(
            text.contains("1 object(s) assume Standard (pre-storage-class manifest)"),
            "{text}"
        );
    }

    #[test]
    fn contiguous_windows_have_no_gaps() {
        let manifests: Vec<Manifest> = (0..5)
            .map(|i| {
                manifest(
                    "/g",
                    DAY0 + i * HOUR,
                    DAY0 + (i + 1) * HOUR,
                    vec![obj(10, Some(100), 1)],
                )
            })
            .collect();
        let g = aggregate_group("/g".into(), &manifests);
        assert_eq!(g.coverage_gaps, 0);
        assert_eq!(g.coverage_from_ms, Some(DAY0));
        assert_eq!(g.coverage_to_ms, Some(DAY0 + 5 * HOUR));
    }

    #[test]
    fn missing_raw_bytes_disable_ratio_and_mark_lower_bound() {
        let manifests = vec![manifest(
            "/g",
            DAY0,
            DAY0 + HOUR,
            vec![
                obj(100, Some(1000), 1),
                obj(100, None, 1), // pre-wave-3G manifest object
            ],
        )];
        let g = aggregate_group("/g".into(), &manifests);
        assert_eq!(g.objects_missing_raw, 1);
        assert_eq!(g.raw_bytes, 1000, "only known raw bytes are summed");
        assert_eq!(g.compression_ratio, None);
        let text = group_lines(&g).join("\n");
        assert!(text.contains("ratio unknown"), "{text}");
        assert!(text.contains("[lower bound]"), "{text}");
    }

    #[test]
    fn summary_totals_across_groups_and_table_render() {
        let mut by_group = BTreeMap::new();
        by_group.insert(
            "/a".to_owned(),
            vec![manifest(
                "/a",
                DAY0,
                DAY0 + HOUR,
                vec![obj(1 << 30, Some(10 << 30), 10)],
            )],
        );
        by_group.insert(
            "/b".to_owned(),
            vec![
                manifest("/b", DAY0, DAY0 + HOUR, vec![obj(100, Some(500), 5)]),
                manifest("/b", DAY0 + 2 * HOUR, DAY0 + 3 * HOUR, vec![]),
            ],
        );
        let s = build_summary("--all".into(), by_group);
        assert_eq!(s.groups.len(), 2);
        assert_eq!(s.groups[0].log_group, "/a");
        assert_eq!(s.total.windows, 3);
        assert_eq!(s.total.records, 15);
        assert_eq!(s.total.raw_bytes, (10 << 30) + 500);
        assert_eq!(s.total.coverage_gaps, 1, "gap in /b counts in the total");
        assert_eq!(s.total.coverage_from_ms, None, "spans don't add");

        let text = render_table(&s).join("\n");
        assert!(
            text.contains("no CloudWatch calls, no S3 data reads"),
            "{text}"
        );
        assert!(text.contains("TOTAL (2 log groups)"), "{text}");
        assert!(text.contains("/a"), "{text}");
        assert!(text.contains("1 gap"), "{text}");
        assert!(!text.contains("NaN") && !text.contains("inf"), "{text}");
    }

    #[test]
    fn empty_summary_renders_no_manifests() {
        let s = build_summary("glob \"/none/*\"".into(), BTreeMap::new());
        let text = render_table(&s).join("\n");
        assert!(text.contains("no manifests found"), "{text}");
        assert_eq!(s.total.windows, 0);
        assert_eq!(s.total.est_monthly_savings_usd, 0.0);
    }

    fn obj_at(min_ts: i64, max_ts: i64, raw: u64) -> ManifestObject {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ManifestObject {
            data_key: format!("k{n}"),
            min_ts,
            max_ts,
            ..obj(raw / 10, Some(raw), 1)
        }
    }

    #[test]
    fn overlapping_redrain_is_not_double_counted() {
        // B10: hourly drains, then a 24h re-drain of the same events. The
        // CloudWatch raw side is 20 GiB, not 40.
        let g = 1u64 << 30;
        let manifests = vec![
            manifest(
                "/g",
                DAY0,
                DAY0 + HOUR,
                vec![obj_at(DAY0, DAY0 + HOUR - 1, 10 * g)],
            ),
            manifest(
                "/g",
                DAY0 + HOUR,
                DAY0 + 2 * HOUR,
                vec![obj_at(DAY0 + HOUR, DAY0 + 2 * HOUR - 1, 10 * g)],
            ),
            manifest(
                "/g",
                DAY0,
                DAY0 + 24 * HOUR,
                vec![
                    obj_at(DAY0, DAY0 + HOUR - 1, 10 * g),
                    obj_at(DAY0 + HOUR, DAY0 + 2 * HOUR - 1, 10 * g),
                ],
            ),
        ];
        let r = aggregate_group("/g".into(), &manifests);
        assert_eq!(r.raw_bytes, 20 * g);
        assert_eq!(r.objects, 2);
        assert_eq!(r.records, 2);
        assert_eq!(r.coverage_to_ms, Some(DAY0 + 24 * HOUR));
        assert_eq!(r.coverage_gaps, 0);
        assert_eq!(r.windows, 3);
        assert_eq!(r.overlapping_windows, 2);
        assert_eq!(r.overlap_ms, 2 * HOUR as u64);
        assert_eq!(r.duplicate_objects, 2);
        assert_eq!(r.duplicate_raw_bytes, 20 * g);
        assert_eq!(r.unresolved_overlap_objects, 0);
        // CloudWatch side: 20 GiB raw / 4 * $0.03 = $0.15. S3 side: all four
        // stored objects (2 GiB counted + 2 GiB duplicate) at $0.023/GiB.
        assert_eq!(r.stored_objects, 4);
        assert_eq!(r.compressed_bytes, 4 * g);
        assert!((r.cw_monthly_usd - 0.15).abs() < 1e-9);
        assert!((r.s3_monthly_usd - 4.0 * 0.023).abs() < 1e-9);
        assert_eq!(
            r.compression_ratio,
            Some(10.0),
            "ratio over counted objects"
        );
        let text = group_lines(&r).join("\n");
        assert!(text.contains("2 window(s) re-drain"), "{text}");
        assert!(text.contains("[lower bound]"), "{text}");
        assert!(
            text.contains("priced on the S3 side (4 recorded PUT(s)"),
            "{text}"
        );
        assert_eq!(r.counted_compressed_bytes, 2 * g);
    }

    #[test]
    fn unresolvable_overlap_is_excluded_and_flagged() {
        // [0,3h) then [2h,5h) whose single object spans 2h..5h: it holds both
        // re-drained and new data and cannot be split, so it is excluded and the
        // report says the totals are a lower bound.
        let manifests = vec![
            manifest(
                "/g",
                DAY0,
                DAY0 + 3 * HOUR,
                vec![obj_at(DAY0, DAY0 + 3 * HOUR - 1, 300)],
            ),
            manifest(
                "/g",
                DAY0 + 2 * HOUR,
                DAY0 + 5 * HOUR,
                vec![obj_at(DAY0 + 2 * HOUR, DAY0 + 5 * HOUR - 1, 300)],
            ),
        ];
        let r = aggregate_group("/g".into(), &manifests);
        assert_eq!(r.raw_bytes, 300);
        assert_eq!(r.unresolved_overlap_objects, 1);
        assert_eq!(r.unresolved_overlap_raw_bytes, 300);
        assert_eq!(r.coverage_to_ms, Some(DAY0 + 5 * HOUR));
        let text = group_lines(&r).join("\n");
        assert!(text.contains("could not be classified"), "{text}");
        assert!(text.contains("[lower bound]"), "{text}");
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["unresolved_overlap_raw_bytes"], 300);
    }

    #[test]
    fn coverage_end_is_the_union_end() {
        // [0,5h) + [1h,2h) covers 0..5h, not 0..2h.
        let manifests = vec![
            manifest("/g", DAY0, DAY0 + 5 * HOUR, vec![]),
            manifest("/g", DAY0 + HOUR, DAY0 + 2 * HOUR, vec![]),
        ];
        let r = aggregate_group("/g".into(), &manifests);
        assert_eq!(r.coverage_from_ms, Some(DAY0));
        assert_eq!(r.coverage_to_ms, Some(DAY0 + 5 * HOUR));
    }

    #[test]
    fn gaps_are_counted_on_the_union() {
        // [0,3h) [1h,2h) [2.5h,3h): no gap (the old neighbour scan said 1).
        let manifests = vec![
            manifest("/g", DAY0, DAY0 + 3 * HOUR, vec![]),
            manifest("/g", DAY0 + HOUR, DAY0 + 2 * HOUR, vec![]),
            manifest("/g", DAY0 + 5 * HOUR / 2, DAY0 + 3 * HOUR, vec![]),
        ];
        assert_eq!(aggregate_group("/g".into(), &manifests).coverage_gaps, 0);
    }

    #[test]
    fn json_shape_is_stable() {
        let mut by_group = BTreeMap::new();
        by_group.insert(
            "/g".to_owned(),
            vec![manifest(
                "/g",
                DAY0,
                DAY0 + HOUR,
                vec![obj(100, Some(1000), 7)],
            )],
        );
        let s = build_summary("/g".into(), by_group);
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["scope"], "/g");
        assert_eq!(v["groups"][0]["log_group"], "/g");
        assert_eq!(v["groups"][0]["records"], 7);
        assert_eq!(v["groups"][0]["raw_bytes"], 1000);
        assert_eq!(v["groups"][0]["compression_ratio"], 10.0);
        assert_eq!(v["groups"][0]["coverage_from_ms"], DAY0);
        assert_eq!(v["groups"][0]["coverage_gaps"], 0);
        assert_eq!(v["total"]["log_group"], "TOTAL");
    }
}
