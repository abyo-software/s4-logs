# Changelog

All notable changes to S4 Logs will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.4.0] - 2026-12-16

### Fixed

- **`s4logs report` double-counted re-drained data, and its coverage and
  gap figures were wrong when windows overlapped.** Affected: every release
  with `report`, 0.2.0 through 1.3.0. A drain skips a window only when a
  manifest exists for exactly the same start and end, so re-draining a range
  with a different `--window` (e.g. hourly drains, then a 24h drain of the
  same day) leaves manifests whose windows overlap. `report` summed all of
  them, so records, raw bytes, the CloudWatch-side cost and the estimated
  savings counted the overlapping data twice (the S3 side, which really
  stores both copies, stays priced on every recorded PUT) (40 GiB raw
  reported for 20 GiB of logs in the example above). The coverage end was
  the end of the last-starting window (`[0,5h)` + `[1h,2h)` reported
  coverage to 2h instead of 5h), and gaps were counted between neighbouring
  windows (`[0,3h)`, `[1h,2h)`, `[2.5h,3h)` reported 1 gap instead of 0).
  Now coverage is the union of the windows and gaps are holes in the union.
  Overlapping manifests are deduplicated from the per-object time ranges the
  manifests record: an object entirely inside time that an earlier (larger)
  window already counted, where counted objects' time ranges cover that
  time, is excluded from the CloudWatch side as a probable duplicate (if the
  earlier window archived nothing there, the object is counted); an object
  that straddles the edge of the overlap, or that counted objects cover only
  in part, cannot be split, so it is excluded and reported. Both are time-range judgements, not content comparisons
  (manifests carry no event ids), so any exclusion marks the savings line
  `[lower bound]`. The S3 side prices every
  object PUT the manifests record, duplicates included, because they are
  still billed (on an unversioned bucket a rewritten key's earlier PUT is
  gone, so this is an upper bound there), and a key rewritten by a cross-grid re-drain is priced once per
  PUT a manifest records (identical bytes included): a versioned bucket
  keeps and bills every version; on an unversioned bucket
  this overstates the S3 side, which only lowers the savings estimate). An
  object inside already-counted time is a probable duplicate only when the
  counted objects' time ranges span all of it, and unresolved when they
  cover part of it. `compressed_bytes` is stored bytes, and
  `counted_compressed_bytes` (the compression-ratio denominator) is shown
  next to it when they differ. Manifests carry no event ids, so events
  that only one of two overlapping drains saw (late arrivals) can be left
  out of the CloudWatch side; excluded data only ever lowers the savings
  estimate. New JSON fields per group and in the total:
  `overlapping_windows`, `overlap_ms` (time covered more than once),
  `duplicate_objects`, `duplicate_raw_bytes`, `unresolved_overlap_objects`,
  `unresolved_overlap_raw_bytes`, `unresolved_overlap_compressed_bytes`,
  `stored_objects`, `counted_compressed_bytes`. `objects` and `records`
  count each drained span once.
  Library: `s4logs_drain::coverage` (`dedupe`, `union`).
- **`drain` with a different `--window` over an already-drained range
  overwrote archived data.** Affected: every release (0.1.0 through 1.3.0).
  Base data objects are named `{window_start_ms}-{seq}` without the window
  end, so draining `[D, D+24h)` and then `[D, D+1h)` wrote the hourly
  window's objects over the daily window's `D-000000...` objects, while the
  daily manifest kept listing them: the rest of that day's archived events
  were lost from S3, `grep` / `restore` no longer returned them, and the
  retention gate still counted the day as covered (so CloudWatch retention
  could delete the only remaining copy). Now:
  - a drain or reconcile (including `--follow`) lists the group's manifests
    first and refuses, before any event read or S3 write, to drain a window
    that overlaps an existing manifest's window without matching it exactly;
    re-run with the `--window` the range was drained with;
  - the retention gate treats every window that touches a manifest
    overlapping another manifest of a different extent as not covered, so
    an archive damaged this way can no longer approve CloudWatch retention.
  - the refusal names the conflicting manifest windows and the next steps
    (re-run with that `--window`, or use a new `--prefix`), exits **3**
    (one-shot `drain` / `--reconcile`; exit 1 still wins when another group
    failed for another reason) and increments
    `s4logs_drain_refused_total{reason="overlapping_window"}`. `--follow`
    keeps running: the refused group is backed off (2, 4, 8 … intervals,
    at most 1 h unless `--interval` is longer), every tick still logs it,
    `/ready` stays 503 and `s4logs_follow_groups_refused` counts it.
    Library: `DrainError::Refused(Refusal)` with
    `Refusal::OverlappingWindow(OverlapRefusal)`, `DrainError::refusal` /
    `overlap_refusal`, `ReconcileError::refusal` / `overlap_refusal`.
  - a window whose manifest exists at its exact key but cannot be read
    (decode error, empty object, unsupported version, or the manifest of
    another account / group / window) used to be treated as not drained and
    re-drained, rewriting its data objects with what CloudWatch still held;
    after retention had expired part of the source that replaced a good
    archive with less data. Now, when data objects named for that window
    already exist, drain, reconcile and `--follow` refuse it before any
    write, the same way as an overlap: exit **3**,
    `s4logs_drain_refused_total{reason="unreadable_manifest"}`, back-off in
    `--follow`, no retention for the group
    (`Refusal::UnreadableManifest`). The message names the windows, the
    manifest problem and the data objects, and the recovery steps (restore
    the manifest from a previous version; or archive again under a new
    `--prefix`). There is no flag that overwrites. A window with an
    unreadable manifest and no data object is drained as before (nothing can
    be overwritten). A failed manifest read or data listing is an error
    (exit 1); "no data objects" is never assumed. `ChunkSink` gained
    `list_keys` (the default implementation fails, so with a sink that cannot
    list, such a window is an error and nothing is written).
  - a drain whose windows overlap manifests of another window size is
    refused on any grid, including the original one, and the retention gate
    refuses while the group has any such manifests, whatever the cutoff
    (`RetentionPlan::conflicting_windows`): after
    upgrading, a `drain --apply-retention` job covering a damaged range
    exits 3 and no longer calls `PutRetentionPolicy` until the archive is
    repaired (a retention policy applied earlier stays in effect: check and
    lengthen or remove it before repairing). A
    damaged group whose overwriting run left no manifest is not detected
    this way: run `s4logs audit-archive` before any retention change.
  - new read-only `s4logs audit-archive` (exit 4 on findings) lists
    overlapping manifest windows, the data objects more than one window
    could have written with each manifest's recorded ETag against the
    current one (`OVERWRITTEN` / `MISSING`), the bucket's versioning
    status and each key's versions, and the version that still holds the
    overwritten bytes. `--keep-window` classifies manifests by grid and
    `--output json` lists every claim and the repair blockers. Recovery: `docs/archive-overwrite-recovery.md`.
    Without bucket versioning, overwritten data cannot be recovered from S3.

  Workaround for releases before the fix:
  - Do not change `--window` for a log group already archived under the same bucket and `--prefix` (`drain`, `--reconcile`, `--follow`).
  - If you ever did, stop `--apply-retention` (and any manual CloudWatch retention change) for that group until `audit-archive` is clean.
  - Need a different window? Drain it under a new `--prefix`; the old archive stays readable with `--prefix <old>`.

  - the retention gate also refuses while any other manifest of the group
    (newer than the cutoff, or of another grid) exists but cannot be read
    (`RetentionPlan::unreadable_windows`): the applied policy keeps
    expiring events as they age into such a window.
  - reconcile picks its next `-rNN` attempt number from the window's stored
    data objects as well as the manifest, so an earlier attempt whose
    manifest update failed is not overwritten. The "too many reconcile
    attempts" error no longer suggests deleting the manifest and
    re-draining.
  - `audit-archive` reports a manifest key with a delete marker anywhere in
    its version history (deleted and later written again included), not
    only a latest delete marker. It also compares the claims of every older version of a current
    manifest with the current ones and reports any it no longer makes
    (needs `s3:GetObjectVersion`); an older version that cannot be verified
    is reported as well. Claims compare ETag, length and CRC32C.

  Not fixed: a window with data objects but no manifest is drained again
  (that is how an interrupted window resumes), so a manifest deleted by
  hand still lets a re-drain rewrite that window's objects with what
  CloudWatch holds; never delete a manifest to force a re-drain. The
  retention gate trusts a valid manifest's claims without checking that
  the claimed objects still exist with the recorded ETag
  (`audit-archive` does). A refused retention plan under
  `--apply-retention` still exits 0. A reconcile retry after a failed
  manifest update writes the late events again under the next attempt
  name (no loss; `grep` / `restore` may return them twice). `s4logs report`
  files each manifest under the log group in its key and does not check that
  the manifest's own account, group and window match that key
  (`audit-archive` does). Archives that already have overlapping manifests are not
  repaired (`s4logs report` shows them as `overlapping_windows`; their data
  objects may already have been overwritten). The guard is LIST-then-write,
  so two drains of the same group with different `--window` started at the
  same moment can still race. `grep` and `restore` read every data object
  under the group and do not deduplicate overlapping drains.

## [1.3.0] - 2026-12-10

### Security

- **The Mode B gateway no longer runs unauthenticated on network
  addresses.** Previously `s4logs serve` defaulted to `--listen
  0.0.0.0:8080` with no authentication, and the Docker image /
  `scripts/run-gateway-docker.sh` hard-coded that bind: anyone who could
  reach the port could write forged (including backdated) events into
  the archive, forward events to CloudWatch on the operator's AWS
  credentials, and enumerate log groups/streams. Now:
  - the default `--listen` is `127.0.0.1:8080`;
  - a non-loopback `--listen` without SigV4 credentials exits 2 at
    startup (`s4logs_gateway::Gateway` enforces the same rule as
    `GatewayError::UnauthenticatedExposure`);
  - credentials (`--auth-keyring`, `--auth-access-key`/`--auth-secret`,
    `S4LOGS_AUTH_KEYRING`, `S4LOGS_AUTH_ACCESS_KEY`/`S4LOGS_AUTH_SECRET`)
    imply `--auth-mode sigv4` — before, without `--auth-mode sigv4` they
    were ignored with a warning and the gateway ran open.
    `--auth-mode none` together with credentials is now an error.
  - empty or whitespace-only credentials (`S4LOGS_AUTH_SECRET=`, or a
    keyring entry whose id/secret/token is only whitespace) are rejected
    at startup; the library refuses to serve with blank SigV4 credentials
    on any address (`GatewayError::InvalidCredentials`) and adds
    `Keyring::validate`.

### Added

- `serve --insecure-allow-unauthenticated` — explicit opt-in to serve
  without authentication on a non-loopback address (for a proxy that
  authenticates every request). Logged at ERROR on every start; rejected
  together with credentials. Library: `GatewayConfig::
  allow_unauthenticated_non_loopback`, `s4logs_gateway::is_loopback_bind`.
- `S4LOGS_AUTH_KEYRING` env fallback for `serve --auth-keyring`.
- Third-party license disclosure: `docs/THIRD_PARTY_LICENSES.html` lists the
  license texts of every Rust crate compiled into the `s4logs` binary
  (generated with `cargo about` from `about.toml` / `about.hbs`). It now ships
  in the release tarballs and in the Docker image at
  `/usr/share/doc/s4logs/`, next to `LICENSE` and `NOTICE`.
  `scripts/install.sh` now installs the release's `LICENSE`, `NOTICE` and
  `THIRD_PARTY_LICENSES.html` into `S4LOGS_DOC_DIR` (default
  `<install dir>/../share/doc/s4logs`, e.g. `~/.local/share/doc/s4logs`)
  instead of discarding them. The Docker build refuses architectures other
  than x86_64 / aarch64 (the disclosure is generated for those).
  `scripts/check-third-party-licenses.sh` regenerates it and fails on any
  difference; CI and the release workflow run it.
- The disclosure also carries what cargo-about alone omits
  (`scripts/third_party_notices.py`): NOTICE / COPYRIGHT / AUTHORS files
  (including the repository-root NOTICE of git dependencies), every license
  file a crate ships (outside test/example/fixture/bench directories, which
  are not linked into the binaries) that cargo-about did not reproduce (root files beyond the
  selected license, and licenses of bundled code, e.g. zstd, BoringSSL / AWS-LC parts), and each
  crate's real license text where cargo-about fell back to a generic template
  with `<year>` placeholders. Crates that ship no license file get a reviewed
  upstream copy under `third-party-licenses/<crate>-<version>/`. Bundled
  license files (nested ones, and root files with a non-conventional name
  such as `LICENSE-BoringSSL`) and any file mentioning a GPL/LGPL/AGPL license must be listed with
  their SHA-256 in
  `third-party-licenses/REVIEWED_BUNDLED` (`include`, or `omit` for an
  alternative we do not elect, e.g. zstd's GPL-2.0); the check fails on a new
  or changed one, or on a new crate without a usable license file.

### Changed

- Dependencies: `cargo update`; the AWS SDK crates are built with
  `default-features = false` (defaults minus the legacy `rustls` feature),
  which removes rustls 0.21 / rustls-webpki 0.101.7 / h2 0.3 from the tree
  and with them RUSTSEC-2026-0098/0099/0104/0258/0346/0349/0382 and the
  matching `deny.toml` ignores. `RUSTSEC-2026-0543` (chrono unmaintained,
  informational) is ignored with a tracking note.
- MSRV 1.92 → 1.94.1 (required by the current AWS SDK crates).
- `mutants.out*/` (cargo-mutants output) is no longer tracked.

### Upgrading

- If you run `s4logs serve` on a non-loopback address (including the
  Docker image, whose CMD binds `0.0.0.0:8080`), give it client
  credentials — `S4LOGS_AUTH_ACCESS_KEY` + `S4LOGS_AUTH_SECRET`, or a
  keyring via `S4LOGS_AUTH_KEYRING` — and configure your agents/SDKs to
  sign with them. Without credentials the gateway exits 2 with an
  explanatory error.
- If you relied on the old `0.0.0.0:8080` **default** (no `--listen`),
  the gateway now binds loopback only: pass `--listen 0.0.0.0:8080`
  explicitly.
- If you set `S4LOGS_AUTH_*` or `--auth-*` credentials without
  `--auth-mode sigv4`, SigV4 is now enforced: unsigned clients get
  `403`.
- `scripts/run-gateway-docker.sh` now publishes the port on host
  loopback only (`S4LOGS_PUBLISH=0.0.0.0:8080` to widen) and, unless
  `S4LOGS_AUTH_ACCESS_KEY`/`S4LOGS_AUTH_SECRET` are set, reuses or
  generates a client key pair in `~/.s4logs-gateway-client.env`
  (`S4LOGS_AUTH_FILE` to override; must be owned by you, mode 0600).
- `GatewayConfig` has a new public field; struct literals that do not use
  `..Default::default()` must add
  `allow_unauthenticated_non_loopback: false`.

## [1.2.0] — 2026-07-14

Hardening + continuous-archiving wave. **No on-disk format change** — the
1.x format-freeze contract (DESIGN.md §14) is intact. `drain --follow`
state is in-memory only; the SigV4 keyring and TLS/EMF/objstore changes
touch no persisted format.

**SemVer note.** A proper minor: the `drain --follow` flags,
`serve --auth-keyring`, `s4-emf::samples_bounded_bytes`, and new error
variants are additive public-API surface. The one source-breaking change
is the `s4logs_gateway::AuthMode::SigV4` variant shape
(`{ access_key, secret_key }` → `{ keyring }`); these workspace crates
are git-dependency-only (not published to crates.io) and the CLI —
their only in-tree consumer — is updated in lockstep, with
`AuthMode::sigv4_single()` preserving the old single-key construction.
The SemVer-stable surfaces (CLI subcommand set, on-disk formats) are
unchanged.

### Added

- **`s4logs drain --follow`** (DESIGN.md §15) — continuous-archiver daemon:
  re-discovers groups every `--interval` (5m), drains complete windows
  older than `--min-age` (1h), and runs a stateless time-based reconcile
  sweep every `--reconcile-every` (24h) over the trailing
  `--reconcile-depth` (48h), so late-arriving events are appended without
  any operator scheduling. Optional `--metrics-addr` serves
  `/health` `/ready` `/metrics`
  (`s4logs_follow_ticks_total{result}`,
  `s4logs_follow_reconcile_sweeps_total{result}`,
  `s4logs_follow_last_success_unix`). SIGTERM aborts mid-tick safely
  (manifest idempotency re-drains the interrupted window). Example
  systemd unit in `contrib/systemd/`.
- **`s4logs serve --auth-keyring <FILE>`** — SigV4 verification against
  multiple static keys from a TOML keyring (`[[key]]` with
  `access_key_id`, `secret_access_key`, optional `session_token`).
  Session tokens are verified as operator-issued static triples
  (constant-time compare, token header must be signed); the gateway still
  cannot validate IAM/STS-issued temporary credentials offline. Unknown
  key ids answer identically to bad signatures (dummy-verification path,
  no key-existence oracle). Group/other-readable keyring files log a
  warning.
- **`s4-emf::EmfDocument::samples_bounded_bytes(max_samples, max_values,
  max_metadata_bytes)`** — byte-aware expansion guard (the variant
  `samples_bounded`'s docs promised): additionally pre-estimates the
  metadata string bytes (`namespace`/metric name/unit/dimension key+value)
  that flattening would clone, rejecting with the new
  `EmfError::MetadataTooLarge` before any materialization.
- Bolero fuzz targets for the v1.1.0-extracted crates and the new
  surfaces: `s4-emf` (`emf_parse`, structured parse with
  bounded-expansion soundness invariants, builder→parse roundtrip) and
  the gateway keyring TOML parser; the nightly fuzz workflow matrix now
  also covers the four s4logs-gateway targets that previously ran only on
  the external fuzz farm (6 → 14 CI targets).
  *Note (2026-12-17):* until 2026-12-17 the nightly bolero step exited on
  a cargo-bolero CLI error without fuzzing, and the error was not
  reported as a failure. Fixed in #4; the nightly runs since then fuzz
  all 14 targets for 30 min each.

### Fixed

Findings from an adversarial review (Codex CLI) of the v1.1.x surface,
plus mutation-testing gaps — each landed failing-test-first:

- `s4-objstore::get_range` no longer trusts the endpoint: a response
  larger than the requested span is rejected (`RangeOverrun`) with peak
  allocation bounded by the request size, instead of buffering whatever
  a buggy or malicious S3-compatible endpoint returns.
- `s4-objstore::list_keys` returns a typed `ListTruncated` error when a
  page reports `IsTruncated` without a continuation token, instead of
  silently returning a partial listing.
- `s4-tls`: the ACME cache directory is created/tightened to mode 0700
  before use (account keys were previously umask-dependent).
- `s4-observability`: `/ready` answers 503 within a 5 s probe timeout
  instead of hanging indefinitely on a stuck S3 probe.
- `s4-emf`: `EmfBuilder::build()` now enforces its documented round-trip
  contract — referenced members are shape-validated (not just
  presence-checked), the reserved `_aws` member name is rejected
  (`ReservedMemberName`), and non-finite metric values fail the build
  (`NonFiniteMetricValue`) instead of being silently serialized as `0`.

### Security

- Dependency updates for two RUSTSEC advisories published since v1.1.1:
  anyhow 1.0.102 → 1.0.103 (RUSTSEC-2026-0190, unsound `downcast_mut`)
  and crossbeam-epoch 0.9.18 → 0.9.20 (RUSTSEC-2026-0204). Neither code
  path is reachable from S4 Logs' usage as far as we can tell; updated on
  principle (`cargo deny` gates the build).

### Quality / verification

- **24 h sustained soak** against this wave's code (the Marketplace-gate
  duration, previously only a 2 h run): 4,318,072 requests /
  **43,180,720 events acked / 0 failures**, all events durable, 43,207
  flushes, **no RSS growth** (16.2 MiB → 8.1 MiB over the run) — no leak.
  Measured 2026-07-10→11, LocalStack + Docker on a dev host
  (`S4LOGS_SOAK_SECONDS=86400`, ran 24.02 h); a CI self-hosted-runner
  soak is still the path to reproduce this in the pipeline (GitHub-hosted
  jobs cap at 6 h).
- cargo-mutants over the four v1.1.0-extracted crates: 15 surviving
  mutants closed (boundary tests, accessor pins, a real TLS-serve
  integration test with a test-generated certificate); `serve_acme`'s
  network path is documented as not locally testable. The two s4logs-core
  accessor mutants from the 1.0.0-era run are also closed (committed +
  pending sum pinned exactly).

Patch release wrapping up the two follow-ups left dangling at v1.1.0: an EMF
DoS guard in `s4-emf` and the CLI surface for the ACME path that already
existed in `s4-tls`. **No on-disk format change** — the 1.x format-freeze
contract (DESIGN.md §14) is intact.

**SemVer note.** A strict reading would version this as 1.2.0 (the EMF
`samples_bounded` method and the `--acme-*` CLI flags are public-API
additions). We intentionally ship it as 1.1.1 because both items are
follow-ups to v1.1.0 that should have been included there — the ACME path
was already in `s4-tls` and just needed a CLI surface; the EMF DoS guard
was a v1.1.0-era omission. Existing code that called v1.1.0 surfaces is
unaffected.

### Added

- **`s4-emf::EmfDocument::samples_bounded(max_samples, max_values)`** — a
  bounded version of `samples()` that rejects EMF expansion DoS *before* any
  materialization. An adversarial document (e.g. a long `values` array
  declared across many repeated dimension sets) amplifies into a
  multiplicative blow-up in cloned `f64` element count; `samples_bounded`
  computes a length-only pre-estimate with saturating arithmetic — counting
  both `values` and `counts` for histogram members, since `samples()` clones
  both per dimension set — and returns `EmfError::ExpansionTooLarge` when
  either cap would be exceeded. For valid documents it returns the same
  `Vec<EmfSample>` as `samples()`. Untrusted input should call
  `samples_bounded`; `samples()` is retained for trusted callers and is now
  documented as such.
- **`s4logs serve --acme-domain` / `--acme-contact` / `--acme-cache-dir` /
  `--acme-staging`** — CLI surface for the ACME (Let's Encrypt) TLS path the
  `s4-tls` crate has supported since v1.1.0. Mutually exclusive with
  `--tls-cert` / `--tls-key`; `--acme-contact` and `--acme-cache-dir` are
  required when `--acme-domain` is set. Uses the TLS-ALPN-01 challenge on
  the same socket as regular traffic.

### Fixed

- Documentation on `EmfDocument::samples()` now warns explicitly that it is
  unbounded and steers untrusted callers to `samples_bounded()`.
- **`s4-emf::parse` is now non-allocating during validation, and
  validation is memoized per top-level member.** Previous versions called
  `metric_values()` / `dimension_value()` to validate each metric and
  dimension reference, which materialized a `Vec<f64>` (and the histogram
  `Counts` vec) per metric reference and cloned the dimension `String` per
  dimension reference. A document with a large metric array — or one that
  referenced the same metric/dimension from several directives or
  dimension sets — could drive substantial parse-time allocation and CPU
  before any `samples_bounded` cap ran. New `validate_metric_value` and
  `validate_dimension_value` walk the same shape constraints without
  allocating, `parse()` calls them through a `HashSet<&str>` so each
  top-level member is validated at most once, and the allocating
  `metric_values()` is now reserved for `samples()`.
- `EmfDocument::samples()` skips a directive whose `Dimensions: []` is empty
  before allocating the metric's `(values, counts)` vectors, so a directive
  that declares a huge `Values` array but emits no samples never clones it.

## [1.1.0] — 2026-06-15

Reusable-layer extraction for the S4 family. **No on-disk format change** —
the 1.x format-freeze contract (DESIGN.md §14) is intact; this release only
adds crates, a TLS serve option, and CLI flags, all backward-compatible. The
extracted crates are shared verbatim with the forthcoming **S4 Metrics**
product so the family doesn't re-implement S3 I/O, observability, TLS, or EMF.

### Added

- **`s4-objstore`** — payload-agnostic S3 object store extracted from
  `s4logs-core` (CRC32C-on-PUT, range GET, paginated list, data-vs-sidecar
  storage-class handling). `s4logs-core::store::ObjectStore` is now a thin
  wrapper over it; the core public API is unchanged.
- **`s4-observability`** — shared `/health` + `/ready` + `/metrics` router
  (the `/ready` probe is a `ReadinessProbe` hook), process-global Prometheus
  recorder install, and the SIGTERM/ctrl-c shutdown future, extracted from
  `s4logs-gateway`.
- **`s4-tls`** — TLS termination (rustls `ServerConfig` from PEM, optional
  ACME/Let's Encrypt, axum TLS serve with graceful shutdown). Net-new: 1.0.0
  shipped HTTP-only ("deploy behind TLS + network boundary").
- **`s4-emf`** — CloudWatch Embedded Metric Format parser + serializer
  (net-new shared crate; consumed by S4 Metrics, available to the gateway).
- **Gateway TLS** — `Gateway::serve_tls(addr, TlsConfig)` and CLI
  `s4logs serve --tls-cert <PATH> --tls-key <PATH>` (both required together;
  absent → HTTP as before). ACME is available in `s4-tls` but not yet exposed
  as a CLI flag.

### Changed

- `s4logs-core` depends on `s4-objstore`; `s4logs-gateway` depends on
  `s4-observability` + `s4-tls`. Internal restructuring only — downstream
  behavior and the CLI's existing surface are unchanged.

## [1.0.0] — 2026-06-13

First stable release. **The on-disk formats are now frozen for the 1.x
series** (DESIGN.md §14): the JSONL record schema, the S3 key layout, the
`S4LT` timestamp sidecar, the manifest JSON, and the reused `s4-codec` S4IX
index. Any 1.x release reads what any other 1.x release wrote; new fields
are added as optional only, and breaking changes wait for a 2.0 that keeps a
1.x read path. The CLI subcommand set is the SemVer-stable command surface;
output text and metric names remain implementation detail.

No functional change from 0.4.3 — 1.0.0 is the stability commitment plus the
release-readiness work below.

### Added

- **Format-freeze contract** ([DESIGN.md §14](DESIGN.md)), surfaced in the
  README and in code-doc markers on the format modules.
- **Governance docs**: SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, and
  this changelog.
- **Supply-chain gate**: `deny.toml` + a `cargo deny check` CI job. The
  rustls-webpki 0.101.7 advisories from the AWS SDK's legacy connector are
  documented-and-ignored with justification (the active HTTPS client uses
  the patched rustls 0.23 / webpki 0.103.13; the legacy connector is
  compiled but never constructed).

### Quality / verification

- **Mutation testing** (cargo-mutants) pass; closed the surfaced test gaps
  in `TimeRange::overlaps`, `coalesce_spans`, the decompression bomb-cap
  boundary, and the `ChunkWriter` accessors.
- **Mode B (gateway) + restore validated against real AWS** (2026-06-12),
  previously LocalStack-only: real-S3 buffering, `both`/`s3` routing
  isolation, CloudWatch passthrough, real-S3 grep range reads, and
  `restore --to-log-group` with the 14-day wrap. (Mode A was validated in
  the 0.x experiment, 2026-06-10.)
- **2-hour sustained soak**: 715,817 requests / 7,158,170 events acked / 0
  failures, all events durable, RSS delta 2.3 MiB (no leak). The 24 h
  Marketplace-gate soak uses the same harness on a self-hosted runner.

## [0.4.3] — 2026-06-12

Review convergence. A `gateway flush-failure recovery` fix plus the
remaining findings from review rounds 2–5 (over the v0.4.2 fix wave).

### Fixed

- Gateway flush-failure recovery: a failed S3 flush no longer drops the
  buffered events on the floor — the buffer is retained so the next flush
  (or graceful-shutdown drain) retries them, instead of acknowledging
  events that never reached S3.
- Remaining review-round 2–5 findings resolved to convergence over the
  v0.4.2 fix wave.

## [0.4.2] — 2026-06-12

Codex CLI review pass. Six findings the prior self-review missed, fixed in
one wave.

### Fixed

- Six findings from an external Codex CLI review of the v0.4.x surface
  (the project's own self-review had missed all six). Bug fixes only — no
  format change, no new flags.

## [0.4.1] — 2026-06-11

Packaging fix.

### Fixed

- aarch64 release packaging: strip the binary at link time rather than via
  a host `strip`, which cannot strip a cross-compiled aarch64 ELF on an
  x86_64 builder (the prior release shipped an unstripped aarch64 binary).

## [0.4.0] — 2026-06-11

`grep`/`restore` reach feature parity with `drain`/`report` (glob + `--all`),
`report` prices each object by its recorded storage class, and the
sidecar-missing read path is now streaming.

### Added

- **`grep` / `restore` accept a glob or `--all`**, symmetric with
  `drain`/`report`. An exact `--log-group` reads S3 only (no CloudWatch
  call), preserving the read-only-S3 property for the common single-group
  case; a glob or `--all` first enumerates groups via `DescribeLogGroups`.
  Results stay globally timestamp-ordered across groups via one shared
  k-way merge. `restore --to-log-group` funnels every source group into the
  single target and records `original_log_group` in the wrap JSON.
- **Per-class `report` pricing.** `ManifestObject` gains an optional
  `storage_class` field (canonical S3 class label, omitted for
  Standard/unset). `s4logs report` prices each object by its recorded class
  (STANDARD $0.023, STANDARD_IA $0.0125, GLACIER_IR $0.004 per GiB·mo,
  us-east-1 list, storage only) and shows a per-class breakdown when a group
  mixes classes. Objects from pre-storage-class manifests are billed at
  Standard with the count noted. Additive: older manifests read as `None`.
- README installer/docs: the one-line `curl | sh` installer (sha256-verified
  static-musl tarballs), and the Athena partition-projection DDL (the
  `injected` projection type for the percent-encoded `loggroup` partition).

### Changed

- **Streaming sidecar-missing fallback.** When a sidecar is absent, the read
  path no longer decodes the whole object into one `Vec`; it streams
  (`zstd` `read::Decoder` + line-buffered reader), so peak working set is
  one line + the decoder window regardless of object size. The
  decompression-bomb cap is kept as a running ceiling.

## [0.3.0] — 2026-06-10

`s4logs plan`, Glacier IR, reconcile, sharded drain, progress — the
day-to-day operating commands.

### Added

- **`s4logs plan` / `--all`** — read-only savings diagnostic. Uses
  `DescribeLogGroups` `storedBytes` (CloudWatch's gzip-billed storage bytes)
  plus the `IncomingBytes` metric for ingest projection; needs no bucket or
  account argument and writes nothing. Prints current monthly cost per log
  group with projected Mode A (S3 Standard + Glacier IR) and Mode B savings,
  every assumption stated in the footer. Adds `aws-sdk-cloudwatch` for the
  `IncomingBytes` metrics.
- **Storage class for data objects** (`--storage-class standard |
  standard-ia | glacier-ir`, default `standard`). Applied to **data objects
  only** — the `.s4index`/`.s4lts` sidecars and window manifests stay S3
  Standard (Glacier IR's 128 KiB minimum-billable size + its retrieval
  pricing on the hot query-planning path would cost more there).
- **`s4logs drain --reconcile`** — late-arrival repair. Re-pages manifested
  windows, dedups against the archive by event identity, and appends only
  the missing events. Reconcile-added objects are named
  `{window_start_ms}-r{attempt:02}{seq:04}` (no collision with the base
  `{seq:06}`), and the manifest gains optional `reconciled_at_ms` /
  `reconciled_added` fields (byte-compat; a clean reconcile rewrites
  nothing).
- **Sharded drain** (`--shard-streams N`) — pages a window's streams in
  parallel shards for big backlogs. Object names stay deterministic; with
  `N > 1` the object *content* is no longer byte-deterministic (shard pages
  interleave on completion order) but the record set and manifest-skip
  idempotency are unchanged. `--progress` for a live progress display.

### Changed

- **Cost model corrected**: CloudWatch bills archived storage on
  **gzip-level-6** compressed bytes, not raw — the estimator and the README
  economics were fixed to compare CW-gzip against S3-zstd honestly.

## [0.2.0] — 2026-06-10

Productization wave: durability, optional auth, sorted/searchable reads,
the `report` command, and multi-group drain.

### Added

- **Gateway WAL** (`--wal-dir DIR`, opt-in) — append-only per-(group, day)
  segment files; events are fsynced before the `PutLogEvents` ack and
  replayed on restart (at-least-once: duplicates possible after a crash,
  never silent loss). Torn tail lines are warned-and-skipped on replay.
- **Optional SigV4 verification** (`--auth-mode none|sigv4`, default
  `none`) — verifies incoming signatures against one static key pair
  (canonical-request reconstruction, ±15 min clock skew, UNSIGNED-PAYLOAD +
  `x-amz-content-sha256`). Failures return 403
  `InvalidSignatureException`; `/health` `/ready` `/metrics` are exempt.
- **Real `/ready`** (cached `ListObjectsV2 max-keys=1` sink probe + last
  flush), paginated `DescribeLogGroups` / `DescribeLogStreams`, and
  gateway backpressure.
- **Time-ordered `grep`** — k-way merge across chunks for ascending
  timestamp output (stable on `(stream, input order)` for equal
  timestamps), with per-dt prefix listing to narrow the LIST range.
- **Streaming `restore --to-log-group`** — streams chunks in time order
  while building batches (bounded memory) instead of sorting everything in
  memory first.
- **`s4logs report`** (`--log-group X | --all`) — aggregates manifests
  (archived records / raw / compressed bytes / estimated monthly savings /
  window coverage). Reads manifests only — zero CloudWatch calls, zero S3
  data reads.
- **Multi-group drain** — `--log-group` accepts a globset glob and `--all`
  enumerates the account via `DescribeLogGroups`; each group is an
  independent job (failed groups are skipped and reported, exit code 1).
- Infra: `cargo-bolero` fuzz targets over the untrusted-input surfaces, a
  `[profile.fuzz]` for libfuzzer runs, criterion benches, a soak harness, a
  Dockerfile, and release CI.

### Fixed

- Gateway shutdown data-loss race found by the soak harness: the
  cooperative flush sweeper is now stopped before the final drain so a
  SIGTERM cannot lose a buffer that was mid-sweep.

### Changed

- Pin `s4-codec` to the public git tag `v1.0.0` — the S4IX index format is
  frozen on the s4 1.x line, so S4 Logs depends on a tagged release rather
  than a moving branch.

## [0.1.0] — 2026-06-09

Initial P1 OSS core. The two modes, the open S3 layout, the read path, and
the LocalStack E2E suite — built to the [DESIGN.md](DESIGN.md) contract.

### Added

- **Workspace + DESIGN contract** — five crates (`s4logs-core`,
  `s4logs-drain`, `s4logs-gateway`, `s4logs-cli`, `s4logs-e2e`) with the
  on-disk format / API / crate boundaries fixed in `DESIGN.md`.
- **`s4logs-core`** — the open S3 layout (separate `data/` / `index/` /
  `manifest/` prefixes), records as JSONL inside concatenated standard
  RFC 8878 zstd frames (zstd-3, ~4 MiB frames, XXH64 content checksum), the
  `.s4index` byte-range index (reused unchanged from `s4-codec`), the new
  `S4LT` (`.s4lts`) per-frame timestamp-range sidecar, and `ObjectStore`
  (CRC32C PUT, range GET, paginated list). Format-boundary proptests.
- **Mode A — `s4logs-drain`** — windowed `FilterLogEvents` drain (work unit
  = (log group, UTC-aligned 1h window)), manifest-driven idempotency
  (manifested windows are skipped on re-run), and a **fail-closed**
  retention gate: `PutRetentionPolicy` is issued only when every older
  window has a verified manifest, gated behind `--apply-retention`
  (report-only by default). `--dry-run` does API reads only.
- **Mode B — `s4logs-gateway`** — a `PutLogEvents`-compatible AWS-JSON 1.1
  endpoint (`PutLogEvents`, `CreateLogGroup`/`CreateLogStream`,
  `DescribeLogGroups`/`DescribeLogStreams`), first-match TOML routing
  (`s3` / `cloudwatch` / `both` / `drop`), buffered zstd flush, CloudWatch
  passthrough, and `/health` `/ready` `/metrics`. SigV4 not verified in
  this cut (network-boundary deployment assumed).
- **`s4logs-cli`** — the `drain` / `grep` / `restore` / `serve` subcommands.
- **LocalStack E2E** (`s4logs-e2e`) — Mode A (inject → drain → verify S3 →
  grep) and Mode B (gateway PutLogEvents via the AWS SDK → flush → verify
  S3) suites, plus the measured cost tables and the minimal-permission IAM
  policy documents.
