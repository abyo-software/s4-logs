# S4 Logs

[![CI](https://github.com/abyo-software/s4-logs/actions/workflows/ci.yml/badge.svg)](https://github.com/abyo-software/s4-logs/actions/workflows/ci.yml)
[![E2E](https://github.com/abyo-software/s4-logs/actions/workflows/e2e.yml/badge.svg)](https://github.com/abyo-software/s4-logs/actions/workflows/e2e.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.94.1%2B-orange.svg)](https://www.rust-lang.org)

> **Cut the CloudWatch Logs bill by moving logs to zstd-compressed S3 —
> without changing your applications.**
> CloudWatch charges $0.50/GB to ingest and $0.03/GB-month to store. Most
> logs are written once and almost never read. S4 Logs archives them to S3
> as **standard zstd** (readable by `zstd -dc` and Athena, no S4 tooling
> required) at a storage cost 1–2 orders of magnitude lower.
>
> **Honest framing**: the "70–90% off the bill" number applies to **Mode B**
> (bypassing ingest, the dominant cost for most accounts). **Mode A** alone
> only cuts the *storage* line — by ~50–70% on S3 Standard, ~90% with
> `--storage-class glacier-ir` — the ingest you already paid is gone either
> way. The break-even table below tells you whether either mode is worth
> your time.

S4 Logs is the second product in the [S4 family](https://github.com/abyo-software/s4)
(S4 does the same thing to your **S3** bill; S4 Logs does it to your
**CloudWatch Logs** bill) and reuses s4-codec's S4IX range-read index format.

## Install

**Linux (x86_64 / aarch64)** — one-line installer (downloads the latest
release tarball, verifies its sha256, drops the static binary in
`~/.local/bin`):

```console
curl -fsSL https://raw.githubusercontent.com/abyo-software/s4-logs/main/scripts/install.sh | sh
```

Knobs (all optional):

- `S4LOGS_VERSION=v0.3.0` — pin a release tag instead of latest.
- `S4LOGS_INSTALL_DIR=/usr/local/bin` — install elsewhere (default
  `~/.local/bin`). The script `mkdir -p`s it and is safe to re-run.
- `S4LOGS_DOC_DIR=...` — where the release's `LICENSE`, `NOTICE` and
  `THIRD_PARTY_LICENSES.html` go (default: `share/doc/s4logs` next to the
  install dir's parent, e.g. `~/.local/share/doc/s4logs`).

The installer is POSIX `sh`, `set -eu`, checks for `curl`/`tar`/`sha256sum`
(or `shasum`), verifies the checksum before extracting, and prints a PATH
hint if the install dir isn't on `PATH`. Read it first if you'd rather not
pipe to a shell: [`scripts/install.sh`](scripts/install.sh).

Releases ship **static musl** binaries for `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl` (no glibc dependency). Prefer to do it by hand?
Grab the matching `s4logs-<version>-<target>.tar.gz` from the
[Releases page](https://github.com/abyo-software/s4-logs/releases), verify
its `.sha256`, and extract `s4logs`.

**macOS / other** — no prebuilt binary yet; build from source (the installer
will tell you this and stop):

```console
cargo install --git https://github.com/abyo-software/s4-logs s4logs-cli
```

**Docker** — `docker build -t s4logs .` (see [`Dockerfile`](Dockerfile);
the runtime image is ~176 MB and defaults to the Mode B gateway).

## How it works

Two independent modes; run either or both.

**Mode A — Drain** (archive what's already in CloudWatch):

```
CloudWatch Logs ──FilterLogEvents──▶ s4logs drain ──zstd──▶ S3 (data + index sidecars)
                                          │
                                          └─▶ PutRetentionPolicy (e.g. 90d → 7d)
                                              only AFTER every affected window has
                                              a verified manifest (fail-closed)
```

- Work unit = (log group, UTC-aligned 1h window). Each window's manifest
  proves it is fully archived; re-runs skip manifested windows (idempotent).
- **Archive first, shrink retention after.** `PutRetentionPolicy` is gated on
  complete manifest coverage of everything older than the proposed cutoff;
  any gap means nothing happens. Default is report-only
  (`--apply-retention` opt-in).

**Mode B — Bypass** (avoid CloudWatch ingest entirely):

```
Fluent Bit / CW Agent / SDK ──PutLogEvents (same wire protocol)──▶ s4logs serve
                                                                      │
                              first-match TOML routing per group/stream:
                                  ├── "s3"          → zstd → S3   ($0 ingest)
                                  ├── "cloudwatch"  → passthrough to real CW
                                  ├── "both"        → both
                                  └── "drop"
```

- The gateway speaks the CloudWatch Logs AWS JSON 1.1 API subset
  (`PutLogEvents`, `CreateLogGroup`, `CreateLogStream`, `DescribeLogGroups`,
  `DescribeLogStreams`) — agents migrate with an **endpoint override only**,
  the same customer experience as S4's S3-compatible endpoint.
- Keep the streams you alert on in CloudWatch via routing rules; everything
  else skips the $0.50/GB toll.

### S3 layout (open, query-engine-friendly)

```
{prefix}data/account={acct}/loggroup={g}/dt=YYYY-MM-DD/{name}.jsonl.zst      ← standard zstd, JSONL inside
{prefix}index/account={acct}/loggroup={g}/dt=YYYY-MM-DD/{name}.jsonl.zst.s4index   ← byte-range index (S4IX)
{prefix}index/...same.../{name}.jsonl.zst.s4lts                              ← per-frame timestamp ranges
{prefix}manifest/account={acct}/loggroup={g}/window={start}-{end}.json       ← drain idempotency + retention gate
```

Index sidecars live under a **separate prefix** so Athena/Spark pointed at
`data/` never see them. Each JSONL line is one event:
`{"timestamp":…,"stream":"…","message":"…","ingestion_time":…,"event_id":"…"}`
(epoch milliseconds; optional fields omitted when absent).

## Quickstart

> The `s4logs` CLI (crate `s4logs-cli`) wraps the library crates below.
> Flags shown are the documented interface (DESIGN.md §9) — run
> `s4logs --help` for the authoritative list.

### Start here: see your savings (read-only, no charges)

```console
# DescribeLogGroups + GetMetricData only — no writes, no bucket, read-only
# credentials suffice. storedBytes IS CloudWatch's storage billing basis,
# so the current-cost column needs no compression assumptions.
s4logs plan --all
```

Prints your log groups sorted by current monthly cost (storage on CW's
gzip-billed bytes + ingest projected from `IncomingBytes`), with projected
Mode A (S3 Standard and Glacier IR columns) and Mode B savings. Every
assumption behind the projections is printed in the footer.

### Drain a log group (Mode A)

```console
# Report-only first: what would be archived, what would it save?
s4logs drain --log-group /aws/lambda/payments \
  --bucket my-archive-bucket --prefix s4logs \
  --from 2026-01-01T00:00:00Z --to 2026-06-01T00:00:00Z \
  --window 1h --concurrency 2 --dry-run

# Archive for real. Re-running is safe (manifested windows are skipped).
s4logs drain --log-group /aws/lambda/payments \
  --bucket my-archive-bucket --prefix s4logs

# Archive straight to Glacier Instant Retrieval ($0.004/GB·mo, list price
# as of 2026-06, us-east-1). Applies to data objects only — index sidecars
# and manifests stay S3 Standard (see Cost model for why).
s4logs drain --log-group /aws/lambda/payments \
  --bucket my-archive-bucket --prefix s4logs --storage-class glacier-ir

# Shrink CW retention — only succeeds if every older window is archived.
s4logs drain --log-group /aws/lambda/payments \
  --bucket my-archive-bucket --retention-days 7 --apply-retention

# Whole-account sweeps: --log-group takes a glob, or use --all. Per-group
# failures are reported and skipped; exit code 1 if any group failed
# (3 if every unsuccessful group was refused: an overlapping --window grid
# or an unreadable manifest over existing data objects; see Exit codes).
s4logs drain --all --bucket my-archive-bucket --group-concurrency 2

# Big backlogs: page each window's streams in parallel shards and watch
# progress. Drain speed is FilterLogEvents-latency-bound (a real 5 GiB
# drain ran 94.6 min unsharded with zero throttling), so shards ≈ linear.
s4logs drain --log-group /app/api --bucket my-archive-bucket \
  --shard-streams 8 --progress

# Late-arrival repair: re-page manifested windows, dedup against the
# archive by event id, append only what is missing (see Limitations).
s4logs drain --log-group /app/api --bucket my-archive-bucket --reconcile

# What have I archived so far, and what is it saving? Reads manifests only —
# zero CloudWatch API calls, zero S3 data reads.
s4logs report --all --bucket my-archive-bucket
```

### Continuous archiving (`drain --follow`)

One-shot drains and cron lines work, but the safe schedule (drain late
enough that stragglers have landed, reconcile periodically anyway) is
exactly the kind of policy that should live in the tool, not in your
crontab. `--follow` runs drain as a daemon:

```console
s4logs drain --all --bucket my-archive-bucket --follow \
  --interval 5m --min-age 1h \
  --reconcile-every 24h --reconcile-depth 48h \
  --metrics-addr 127.0.0.1:9464
```

Every tick (`--interval`) it re-discovers matching groups (new groups are
picked up automatically) and drains complete windows older than
`--min-age` — a deliberately conservative default against CloudWatch's
backdated-event indexing lag (measured 3–5.5 min) *and* agents that
deliver late. Once per `--reconcile-every` it additionally re-pages the
trailing `--reconcile-depth` of archived windows and appends anything
that arrived after the drain (same event-identity dedup as
`--reconcile`). The sweep is time-based and stateless, so restarts never
lose repair coverage; a restart's first tick re-checks manifests from
group creation — cheap when the archive is complete (manifest reads
only), and any window found *without* a manifest is re-drained
through CloudWatch (complete only while CloudWatch still holds the whole
window). A window whose
manifest exists but cannot be read is re-drained only if it has no data
object yet; otherwise it is refused (see exit code 3).
SIGTERM aborts even a mid-window tick — manifests are written only on
window completion, so an interrupted window is re-drained on restart.
That re-drain rewrites the window's object names with what CloudWatch holds
at that time; a window with data objects but no manifest is not refused (it
is how interrupted windows resume), so never delete a manifest to force a
re-drain: use `--reconcile`, or a new `--prefix`.

`--metrics-addr` serves `/health`, `/ready` (503 until the first
successful tick) and Prometheus `/metrics`
(`s4logs_follow_ticks_total{result}`,
`s4logs_follow_reconcile_sweeps_total{result}`,
`s4logs_follow_last_success_unix`). An example systemd unit ships in
[`contrib/systemd/`](contrib/systemd/).

### Run the bypass gateway (Mode B)

```console
export S4LOGS_AUTH_ACCESS_KEY=client-key-id S4LOGS_AUTH_SECRET=client-secret
s4logs serve --listen 0.0.0.0:8080 \
  --bucket my-archive-bucket --prefix s4logs --account 123456789012 \
  --routing-config routing.toml --flush-bytes 8MiB --flush-interval 60s \
  --wal-dir /var/lib/s4logs/wal
```

`--wal-dir` makes acknowledged events crash-durable (fsync before the ack,
replay on restart — at-least-once).

**Authentication is required off loopback.** The default `--listen` is
`127.0.0.1:8080` and may run unauthenticated for local use. Any
non-loopback address (such as `0.0.0.0:8080`) refuses to start (exit 2)
unless SigV4 client credentials are configured: `S4LOGS_AUTH_ACCESS_KEY` /
`S4LOGS_AUTH_SECRET` (or `--auth-access-key` / `--auth-secret`), or a
keyring. Configured credentials imply `--auth-mode sigv4`; passing
`--auth-mode none` together with credentials is an error. Agents and SDKs
already sign, so no client change is needed beyond matching credentials.
The only escape hatch is `--insecure-allow-unauthenticated`, for
deployments where a component in front authenticates every request; it is
logged at ERROR on every start. For more than one client credential — or
operator-issued session-token triples — use `--auth-keyring keys.toml`
(or `S4LOGS_AUTH_KEYRING`) instead:

```toml
[[key]]
access_key_id = "AKIA...A"
secret_access_key = "..."

[[key]]
access_key_id = "AKIA...B"
secret_access_key = "..."
session_token = "..."   # verified as a static, operator-distributed value
```

Keep the keyring file mode 0600 (a group/other-readable file logs a
warning). The gateway cannot validate IAM/STS-issued temporary
credentials offline — a `session_token` here is a static value you issue
and distribute, not an STS integration.

`routing.toml` (first match wins):

```toml
default_action = "s3"            # s3 | cloudwatch | both | drop

[[rule]]
log_group = "/aws/lambda/payments-*"   # glob
action = "cloudwatch"                  # keep alert-critical streams in CW
```

Point **Fluent Bit** at it (endpoint override is the entire migration):

```ini
[OUTPUT]
    Name              cloudwatch_logs
    Match             *
    region            us-east-1
    log_group_name    /app/api
    log_stream_prefix node-
    auto_create_group On
    endpoint          http://s4logs-gateway.internal:8080
```

or the **CloudWatch Agent**:

```json
{ "logs": { "endpoint_override": "http://s4logs-gateway.internal:8080" } }
```

### Search and restore

```console
# grep without downloading whole objects: timestamp sidecar prunes frames,
# byte-range sidecar turns the survivors into S3 Range GETs. Output is
# timestamp-ordered across objects (streaming k-way merge, bounded memory).
s4logs grep 'ERROR.*timeout' --log-group /aws/lambda/payments \
  --from 2026-03-01T00:00:00Z --to 2026-03-02T00:00:00Z --output text

# Restore raw JSONL locally (the primary restore path):
s4logs restore --log-group /aws/lambda/payments \
  --from 2026-03-01T00:00:00Z --to 2026-03-02T00:00:00Z --to-file out.jsonl
```

### Local E2E

```console
./scripts/e2e.sh    # LocalStack up → full #[ignore] suite → down
```

## Cost model

Per-GB economics (AWS **list prices as of 2026-06, us-east-1** throughout
this section). One subtlety that most cost write-ups miss, and that we
initially got wrong too: **CloudWatch bills archived storage on
gzip-level-6 compressed bytes**, not raw (AWS pricing page footnote).
Typical text logs gzip ~3–5×, so the honest comparison is CW-gzip vs
S3-zstd:

### Where the archive lives (`--storage-class`)

Drained data objects can go to any instant-access S3 tier
(`--storage-class standard | standard-ia | glacier-ir`, default
`standard`):

| Tier | $/GB·mo (list, 2026-06, us-east-1) | ≈ $/GB-raw·mo at 6.2× zstd |
|---|---:|---:|
| CloudWatch Logs storage | $0.03 on gzip-6 bytes | ~$0.006–0.010 (gzip 3–5×) |
| S3 Standard (default) | $0.023 | ~$0.0037 |
| S3 Standard-IA | $0.0125 | ~$0.0020 |
| **S3 Glacier Instant Retrieval** | **$0.004** | **~$0.0007** |

Glacier Instant Retrieval keeps millisecond first-byte latency — it is
*not* the hours-long restore-request Glacier — so `s4logs grep`,
`restore` and Athena work unchanged against it. The catches, each stated
plainly:

- **90-day minimum storage charge.** A GIR object deleted (or
  transitioned) before day 90 is billed for the remainder of the 90 days
  anyway. A log archive satisfies this trivially — you drained the data
  precisely because you intend to keep it for months or years; if you'd
  delete it inside a quarter, you should be shortening retention instead
  of archiving.
- **Retrieval costs $0.03/GB, plus pricier GET requests.** Every data
  byte read back out of GIR — by grep, restore, or Athena — pays it.
  This is where the sidecar design earns its keep: the timestamp sidecar
  prunes frames *before* any data byte is fetched, and the byte-range
  sidecar turns survivors into Range GETs. In the real-AWS experiment
  below, a time-pruned query touched **78.6 MB of a 1.6 GiB archive** —
  about **$0.002** of GIR retrieval instead of ~$0.05 for a full scan.
  If you grep the archive heavily and broadly, Standard-IA ($0.01/GB
  retrieval) or Standard may price better; GIR is the
  write-once-read-rarely default.
- **128 KiB minimum billable object size.** GIR bills any smaller object
  as 128 KiB. This is why S4 Logs applies the storage class to **data
  objects only**: the `.s4index`/`.s4lts` sidecars and window manifests
  are KiB-scale and read on every query plan, so they always stay S3
  Standard — they'd cost *more* in GIR and would put retrieval pricing
  on the hot planning path. Their footprint is a rounding error next to
  the data.

### The bill, by mode

| | CloudWatch as-is | Mode A (drained) | Mode B (bypassed) |
|---|---|---|---|
| ingest | $0.50/GB (raw bytes + 26 B/event) | $0.50/GB (already paid — not recoverable) | **$0 (avoided)** + negligible S3 PUTs |
| storage | $0.03/GB·mo on gzip-6 bytes ≈ **$0.006–0.010/GB-raw·mo** | S3 Standard ≈ **$0.0037/GB-raw·mo**; Glacier IR ≈ **$0.0007/GB-raw·mo** (6.2× zstd) | same |
| reduction | — | **~50–70% of the storage line** on Standard, **~90%** on Glacier IR; retention shortening then removes the CW line entirely for drained data | **~90%+ of the whole bill** (ingest dominates) |

Worked example, 1 TiB of raw logs: CloudWatch storage ≈ **$7.7/mo** (at
gzip 4×) → S3 Standard at our measured 6.2× zstd **$3.8/mo** → Glacier
Instant Retrieval **$0.66/mo** (~91% off the storage line). Shrink CW
retention after draining and the CW line goes to ~0 for the drained
range. In Mode B the same TiB skips **$512** of one-time ingest —
storage-class tuning moves single dollars; ingest is where the bill
lives.

**Break-even honesty** (same policy as S4's README): if your CloudWatch
Logs bill is **under $500/month, the OSS version is all you need** — and
even that may be more moving parts than your problem deserves. Mode A on
its own is a storage optimization — ~90% with `glacier-ir`, but of what
is usually the smaller line; the compelling moves remain **retention
shortening** (Mode A's gate makes it safe) and **Mode B ingest
avoidance**. Draining itself costs ~$0 in API charges: FilterLogEvents
has no per-call price (verified on a real 5 GiB drain — see below), only
time and account quota.

### Measured compression (synthetic corpora)

Single-threaded `ChunkWriter` (zstd-3, 4 MiB frames, content checksum on),
~64–78 MiB **synthetic** corpora, AMD Ryzen 9 9950X, 2026-06-10
(`cargo test -p s4logs-e2e --release -- --ignored bench --nocapture` to
reproduce):

| Shape | Input | Ratio | Throughput |
|---|---:|---:|---:|
| nginx access log | 75 MiB | 8.3× | 546 MiB/s |
| JSON app logs | 78 MiB | 9.1× | 604 MiB/s |
| java app + stacktraces | 71 MiB | 11.0× | 742 MiB/s |

Synthetic generators underestimate real-log redundancy (real fleets repeat
themselves far more): the S4 family reference on a **real** corpus is
[s4's measured **155×** on 256 MiB of nginx logs at 3.7 GB/s](https://github.com/abyo-software/s4#headline-numbers)
(cpu-zstd-3, 2026-05-13). Treat 8–11× as the floor and 155× as what
repetitive access logs actually do.

### Verified against real AWS (controlled experiment, 2026-06-10)

We ran the full Mode A pipeline against a real us-east-1 account —
**controlled and synthetic** (we seeded the data ourselves; labeled as
such, not passed off as an organic workload):

| Step | Measured |
|---|---|
| Seed: PutLogEvents, 16 streams | 5.00 GiB message bytes, 33,163,647 events, 0 rejections, 592 s (**8.7 MiB/s** aggregate) |
| Backdated-event visibility | events ingested with past timestamps took **3–5.5 min** to appear in FilterLogEvents (see Limitations — this interacts with drain manifests) |
| Drain: 5 windows, `--concurrency 4` | **94.6 min wall**, **0 ThrottlingExceptions**, $0 API charges (FilterLogEvents is unmetered; per-page latency is the bottleneck) |
| Archive | 9.7 GiB JSONL → **1.6 GiB zstd (6.2×)**, 41 objects |
| Fidelity | spot 60 s slice: CW 160,000 = archive 160,000; Athena full count = drain count = **33,163,613** (34 events = 0.0001% vs the seeder's own count remain unattributed — see Limitations) |
| `FilterLogEvents` semantics | `endTime` verified **inclusive** with a live probe (the drain's window math depends on it) |
| 14-day PutLogEvents rejection | confirmed live (`tooOldLogEventEndIndex`) — the restore design constraint is real |
| Retention gate | `PutRetentionPolicy(1 day)` applied through the coverage gate on the real API |
| Athena | DDL + `count(*)` + `LIKE` query ran against the real archive; partition pruning scanned 1.68 GB / 78.6 MB respectively |

Total experiment cost: ~$2.60 (5 GiB × $0.50 ingest + cents of S3/Athena).

### Mode B + restore against real AWS (2026-06-12)

The gateway and restore paths — previously LocalStack-only — were validated
against a real us-east-1 account (KB-scale, ~cents):

| Step | Result |
|---|---|
| Gateway `/health` + `/ready` | 200; `/ready` succeeded against the real S3 `ListObjectsV2` probe |
| `PutLogEvents` via the gateway (aws CLI, endpoint override) | events landed in real S3 under the correct `dt=` layout; objects decode with plain `zstd -dc` |
| `both` routing | the routed event reached **real CloudWatch** (passthrough) **and** S3 |
| `s3`-only routing | no log group was created in real CloudWatch (verified absent) — routing isolates correctly |
| `grep` over the gateway-written archive | matched via real-S3 range reads (1 frame fetched, no full-object fallback) |
| `restore --to-log-group` to real CW | 2 events re-ingested at current time with the `{original_timestamp, original_stream, message}` wrap — the 14-day-constraint design works live |
| Graceful shutdown | flushed all buffers on SIGTERM |

All resources were deleted afterward (bucket, log groups, IAM detached).

### 24-hour sustained soak (2026-07-10→11)

A **24.02 h** LocalStack soak across 3 log groups:
**4,318,072 requests / 43,180,720 events acked / 0 failures**, all
**43,180,720 events durable** (0 loss), 43,207 flushes, and **no RSS
growth** (16.2 MiB → 8.1 MiB over the run — no leak). Measured on a dev
host (LocalStack + Docker) against the current code
(`./scripts/soak.sh 86400`). An earlier 2 h run (2026-06-12) recorded
715,817 requests / 7,158,170 events / 0 loss / RSS delta 2.3 MiB. The
same harness (`soak.yml`, `S4LOGS_SOAK_SECONDS=86400`) runs in CI on a
self-hosted runner (GitHub-hosted jobs cap at 6 h).

## No lock-in: your data is plain zstd

**Format stability**: from v1.0 the on-disk formats — the standard-zstd data
objects and their JSONL schema, the `.s4index` / `.s4lts` sidecars, the
manifest JSON, and the S3 key layout — are **frozen for the 1.x series**.
Any 1.x release reads data any other 1.x release wrote; new fields are only
ever added as optional. Breaking changes wait for 2.0 and keep a 1.x read
path. Full contract: [DESIGN.md §14](DESIGN.md). (The CLI flags, output
text, and metric names are implementation detail and may evolve under
semver-minor; only the persisted formats are frozen.)

Data objects are concatenated **standard RFC 8878 zstd frames** — not a
custom container. If S4 Logs disappears tomorrow:

```console
aws s3 cp s3://bucket/s4logs/data/.../1781042400000-000000.jsonl.zst - | zstd -dc | head
```

works, today (this exact property is asserted in the E2E suite, including
after deliberately deleting the index sidecar — sidecars only make reads
*fast*, they are never required). This is one notch stronger than S4
proper, whose S4F2 container needs the ~1k-LOC Apache-2.0 `s4-codec`
decoder; S4 Logs objects need nothing at all.

Query the archive in place with Athena (Hive-style partitions, zstd
detected by the `.zst` extension). The catch: log group names are
**percent-encoded** in the `loggroup=` partition values
(`/aws/lambda/foo` → `%2Faws%2Flambda%2Ffoo`), which trips `MSCK REPAIR
TABLE` on some Athena versions. The clean fix is **partition projection** —
Athena computes partitions from `TBLPROPERTIES`, so there is no crawler, no
`MSCK`, and no encoding ambiguity:

```sql
CREATE EXTERNAL TABLE s4logs_archive (
  `timestamp` bigint,
  stream string,
  message string,
  ingestion_time bigint,
  event_id string
)
PARTITIONED BY (account string, loggroup string, dt string)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
LOCATION 's3://YOUR_BUCKET/s4logs/data/'
TBLPROPERTIES (
  'projection.enabled' = 'true',
  'projection.account.type' = 'injected',   -- query by exact 12-digit id
  'projection.loggroup.type' = 'injected',  -- query by the %-encoded value
  'projection.dt.type' = 'date',
  'projection.dt.format' = 'yyyy-MM-dd',
  'projection.dt.range' = '2024-01-01,NOW',
  'projection.dt.interval' = '1',
  'projection.dt.interval.unit' = 'DAYS',
  'storage.location.template' =
    's3://YOUR_BUCKET/s4logs/data/account=${account}/loggroup=${loggroup}/dt=${dt}/'
);

SELECT from_unixtime(`timestamp` / 1000) AS t, stream, message
FROM s4logs_archive
WHERE account = '123456789012'
  AND loggroup = '%2Faws%2Flambda%2Fpayments'   -- percent-encoded
  AND dt BETWEEN '2026-06-01' AND '2026-06-09'
  AND message LIKE '%ERROR%'
LIMIT 100;
```

`account` and `loggroup` use the **`injected`** projection type: their value
sets are sparse and user-specific (and `loggroup` is percent-encoded), so
rather than enumerate them in DDL you pass the exact literal in `WHERE` —
which also means a query must filter on both (you query one log group at a
time anyway). `dt` is a real **`date`** range so `BETWEEN`/`>=` prune to just
the days touched. Full DDL, the readable-loggroup view trick, and the
explicit-`ADD PARTITION` alternative are in [`docs/athena.md`](docs/athena.md).

**What's verified, honestly:** the **explicit-`ADD PARTITION`** form (table
`LOCATION` at the `loggroup=` level, one `ADD PARTITION` per `dt=` directory
— see `docs/athena.md` §2) is what we ran **end-to-end on real Athena**
(2026-06-10): against a real 41-object / 1.6 GiB archive, `count(*)` returned
exactly the drained record count and a `LIKE` query with partition pruning
scanned 78.6 MB. The **partition-projection** config above is standard Athena
syntax that we validated **only for parse-correctness** — it has **not** been
run against a live Athena endpoint, so sanity-check a `count(*)` against a
known window before relying on it.

## Restore and the 14-day PutLogEvents constraint

The CloudWatch `PutLogEvents` API **rejects events older than 14 days**
(or older than the group's retention). Restoring 90-day-old logs to
CloudWatch *with their original timestamps* is therefore impossible — for
anyone, not just us. S4 Logs handles this honestly:

- **Primary restore path is local**: `s4logs restore --to-stdout / --to-file`
  emits raw JSONL. Combined with `s4logs grep`, this covers most
  investigations.
- `--to-log-group` is provided but ingests events at the **current time**,
  wrapping each message as
  `{"original_timestamp":…,"original_stream":"…","message":"…"}` so Logs
  Insights can still filter on `original_timestamp`. `--raw` disables the
  wrap and then only events newer than 14 days will be accepted.

## Limitations (read before deploying)

- **SigV4 verification is static.** SigV4 verifies incoming signatures
  against one static key pair, or several via `--auth-keyring` (each entry
  optionally carrying an operator-issued session token, verified as a
  static value). There is still no IAM/STS integration — the gateway
  cannot validate AWS-issued temporary credentials offline — and no
  presigned URLs. It is required on every non-loopback listener unless
  `--insecure-allow-unauthenticated` is given. Plaintext HTTP still
  exposes request bodies on the wire: add TLS (`--tls-cert`/`--tls-key` or
  `--acme-*`) outside a trusted network.
- **Durability is opt-in via `--wal-dir`.** With it, events are fsynced
  before the ack and replayed on restart (at-least-once: duplicates are
  possible after a crash, never silent loss). The segment file *and* its
  parent directory are fsynced on create and delete, so the lifecycle is
  power-loss-safe on ext4/xfs (FUSE/NFS mounts that reject directory fsync
  degrade to best-effort, counted in `s4logs_wal_dir_fsync_errors_total`).
  Without a WAL, a crash loses up to one flush window per (group, day)
  buffer. `both` routing keeps a CW copy if you need belt and braces.
- **Late-arriving events can be missed by a too-eager drain.** CloudWatch
  indexes backdated events with a lag we measured at **3–5.5 minutes** (and
  agents may deliver much later). A window drained before its stragglers
  arrive gets a manifest, and manifests are skipped on re-runs — so those
  events never reach the archive. Mitigations: drain data that is at least
  hours old (the normal archival pattern satisfies this trivially), and run
  `s4logs drain --reconcile` over suspect ranges — it re-pages manifested
  windows, dedups against the archive by event identity, and appends only
  what is missing. Reconcile re-pages the full window (same FilterLogEvents
  time cost as draining it), so it is a repair tool, not a cheap
  verification sweep. `drain --follow` bakes both mitigations in as
  defaults (`--min-age 1h` plus a periodic reconcile sweep) — if you run
  the daemon, this failure mode requires actively opting out of the
  safeguards.
- **The re-drain guard (1.4.0) has known gaps.** A drain refuses a window
  that overlaps an archived window of another size, but:
  (1) a window with data objects and no manifest is drained again (that is
  how an interrupted window resumes), so deleting a manifest by hand lets a
  re-drain rewrite that window's objects: never delete a manifest to force a
  re-drain;
  (2) the guard is LIST-then-write, not a lock: two drains of the same group
  with different `--window` started at the same moment can still overwrite
  each other;
  (3) the retention gate trusts a valid manifest and does not check that the
  objects it claims still exist with the recorded ETag (run `s4logs
  audit-archive` before any retention change);
  (4) a refused retention plan under `--apply-retention` still exits 0 (the
  refusal is only printed);
  (5) `s4logs report` does not check that a manifest's content matches its
  key;
  (6) a reconcile retry after a failed manifest update writes the late
  events again under the next attempt name (no loss; `grep` / `restore` may
  return them twice).
  See [`docs/archive-overwrite-recovery.md`](docs/archive-overwrite-recovery.md).
- **Drain speed is latency-bound, not quota-bound.** A real 5 GiB drain
  took 94.6 min at `--concurrency 4` with zero throttling and $0 in API
  charges; FilterLogEvents page latency is the bottleneck, so TB-scale
  initial drains are a *time* budget (raise `--concurrency`), not a money
  one.
- **One unattributed 0.0001% count gap.** In the controlled experiment the
  archive matched CloudWatch exactly on every cross-check we ran
  (slice-level FilterLogEvents counts, Athena vs drain totals), but 34 of
  33,163,647 seeder-counted events (1×10⁻⁶) were never observed in
  CloudWatch reads. We could not attribute them (seeder accounting vs CW
  ingestion); recorded here rather than rounded away.
- **Storage class is a per-deployment write-time choice; `report` now
  prices per class.** `--storage-class` only affects new data objects;
  archives with mixed classes read fine (grep/restore/Athena are
  class-agnostic for the instant-access tiers). `s4logs report` prices
  each object by its recorded class — STANDARD $0.023, STANDARD_IA
  $0.0125, GLACIER_IR $0.004 per GiB·mo (us-east-1 list, storage only) —
  and shows a per-class breakdown when a group mixes classes. Objects from
  pre-5L manifests (and any drained without `--storage-class`) have no
  recorded class and are billed at Standard, with the count noted as
  "*N* object(s) assume Standard (pre-storage-class manifest)". Retrieval
  / request / per-object-minimum charges are still out of scope.
- **grep / restore accept a glob or `--all`, like drain/report.**
  `--log-group` takes an exact name or a globset glob, and `--all` sweeps
  the whole account; results stay globally timestamp-ordered across groups
  (one shared k-way merge). An **exact** name reads S3 only — no CloudWatch
  call — so the common single-group case keeps the read-only-S3 property; a
  glob or `--all` first enumerates groups via `DescribeLogGroups`. With
  multiple source groups, `restore --to-log-group` funnels every event into
  the single target and records `original_log_group` in the wrap JSON
  (single-group restores wrap byte-identically to before).
- **Single account per deployment (P1).** AWS Organizations multi-account
  drain is part of the planned commercial tier, not the OSS core.
- **Compression numbers above are synthetic** except where explicitly
  labeled (s4's real nginx corpus; the real-AWS experiment used synthetic
  data too and is labeled as such).
- **Bill-line confirmation, partial.** Cost Explorer (captured 2026-06-11)
  confirmed the experiment's Athena line exactly ($0.008 for the 1.68 GB
  scan at $5/TB) and the S3 request pennies; the CloudWatch ingest line
  (list-price math: $2.50) had not yet posted when we tore the experiment
  down — CW billing lines can lag 24–48 h and we deleted the resources
  rather than keep them alive for a screenshot. `storedBytes` (the gzip
  billing basis) never materialized before the 1-day retention expired the
  test data, so the gzip-billed-storage statement in the cost model rests
  on the AWS pricing page footnote, not on our own measurement.
- **Restore to CloudWatch cannot reproduce original timestamps** older than
  14 days (AWS API constraint — see previous section).

## IAM

Minimal-permission policy documents ship in [`docs/`](docs/), one per role
(replace `YOUR_BUCKET` / `YOUR_ACCOUNT_ID`, and scope `log-group:*` down to
the groups you actually drain):

| File | Grants | Used by |
|---|---|---|
| [`docs/iam-policy-drain.json`](docs/iam-policy-drain.json) | `logs:FilterLogEvents`, `logs:DescribeLogGroups`, `logs:PutRetentionPolicy`; S3 Put/Get + prefix-scoped List | `s4logs drain` |
| [`docs/iam-policy-gateway.json`](docs/iam-policy-gateway.json) | S3 Put/Get + prefix-scoped List; **optional** `logs:PutLogEvents` / `logs:CreateLogGroup` / `logs:CreateLogStream` (delete that statement if no route targets CloudWatch) | `s4logs serve` |
| [`docs/iam-policy-restore.json`](docs/iam-policy-restore.json) | S3 Get + prefix-scoped List; `logs:PutLogEvents` / `logs:Create*` for `--to-log-group` | `s4logs restore` |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success (`audit-archive`: archive clean) |
| 1 | runtime error; for multi-group `drain`, at least one group failed |
| 2 | usage error |
| 3 | `drain` / `drain --reconcile` refused before writing: a window overlaps already-drained windows of another `--window` (data objects are named by window start only: where windows share a start the drain would overwrite archived data; other overlaps would archive the same time twice). The output lists the conflicting manifest windows; re-run with that `--window`, or use a new `--prefix`. Also refused: a window whose manifest exists at its exact key but cannot be read (decode error, empty object, unsupported version, or another window's manifest) while data objects named for that window already exist, because a re-drain would rewrite them with what CloudWatch still holds, which after retention can be less. The output names the windows, the manifest problem and the data objects; repair the manifest (for example from its previous object version), or archive again under a new `--prefix`. No flag overwrites. With no data object for the window, it is drained as before. A failed manifest read or listing is exit 1, not 3. `drain --follow` does not exit on a refusal: it backs the group off and keeps reporting it (see Observability) |
| 4 | `audit-archive` found something: overlapping manifest windows; overwritten or missing data objects; claims it cannot verify (no recorded ETag); unreadable, inconsistent or mismatched manifests; keys under the manifest prefix that are not canonical manifest keys; or (versioned buckets) deleted manifests, and older manifest versions whose claims the current manifest no longer makes |

`s4logs audit-archive [--log-group G] [--output json]` is a
read-only check (S3 `ListObjectsV2`, `GetObject` on every manifest,
`GetBucketVersioning`, `ListObjectVersions`, `GetObjectVersion` on older manifest versions; no CloudWatch, no writes) for
archives damaged by a re-drain on another `--window` before 1.4.0. Recovery:
[`docs/archive-overwrite-recovery.md`](docs/archive-overwrite-recovery.md).

## Observability

The gateway serves `/health` (unconditional 200), `/ready` (503 until the
sink probe — a cached `ListObjectsV2 max-keys=1` — succeeds and the last
flush did) and Prometheus `/metrics`: `s4logs_events_total{action=}`,
`s4logs_flush_total`, `s4logs_flush_bytes_total{kind=raw|compressed}`,
`s4logs_cw_passthrough_errors_total`, `s4logs_backpressure_total`, and the
WAL family (`s4logs_wal_appends_total`, `s4logs_wal_replayed_events_total`,
`s4logs_wal_torn_lines_total`, `s4logs_wal_fsync_errors_total`,
`s4logs_wal_dir_fsync_errors_total`). Logs via `tracing`
(`--log-format json|pretty`). `drain --follow --metrics-addr` additionally
exports `s4logs_follow_ticks_total{result=}`,
`s4logs_follow_reconcile_sweeps_total{result=}`,
`s4logs_follow_last_success_unix`,
`s4logs_drain_refused_total{reason="overlapping_window"|"unreadable_manifest"}`
(one per refused drain or reconcile attempt) and `s4logs_follow_groups_refused` (groups
currently refused; while it is non-zero `/ready` is 503 and follow does not
apply retention to the group. A refused drain is retried after 2, 4, 8 …
intervals, at most 1 h apart unless `--interval` is longer, and the refusal
stays even if a retry succeeds, until follow is restarted after the archive
is repaired; a refused reconcile sweep is retried at the next due sweep
(`--reconcile-every`) once its back-off has expired, and its refusal stays,
logged every tick, until follow is restarted after the archive is repaired:
a later sweep covers a later range and proves nothing about the conflict). A ready-to-import Grafana dashboard ships in
[`contrib/grafana/`](contrib/grafana/).

## Development

```console
cargo test --workspace          # unit + proptest (no network)
./scripts/e2e.sh                # LocalStack E2E (docker compose)
./scripts/soak.sh               # sustained-load soak (S4LOGS_SOAK_SECONDS, default 60)
cargo test -p s4logs-e2e --release -- --ignored bench --nocapture   # bench table
cargo test -p s4logs-core --test fuzz_bolero   # fuzz targets, test mode
cargo bench -p s4logs-core -- --quick          # criterion benches
docker build -t s4logs .                        # 176 MB runtime image
./scripts/check-third-party-licenses.sh         # license disclosure up to date (--write to regenerate; needs cargo-about 0.9.0)
```

Workspace crates: `s4logs-core` (format + S3 layout + read path),
`s4logs-drain` (Mode A), `s4logs-gateway` (Mode B), `s4logs-cli` (binary),
`s4logs-e2e` (LocalStack suites). Format and behavior contract:
[`DESIGN.md`](DESIGN.md).

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). Licenses of the
third-party crates compiled into `s4logs` are in
[docs/THIRD_PARTY_LICENSES.html](docs/THIRD_PARTY_LICENSES.html) (also shipped
in release tarballs and at `/usr/share/doc/s4logs/` in the Docker image).

Amazon CloudWatch, Amazon S3 and AWS are trademarks of Amazon.com, Inc. or
its affiliates. S4 Logs is not affiliated with, endorsed by, or sponsored
by Amazon; CloudWatch is referenced solely to describe interoperability.
