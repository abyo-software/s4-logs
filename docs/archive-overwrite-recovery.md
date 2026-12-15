# Recovering from a re-drain on a different `--window`

Releases before 1.4.0 name data objects `{window_start_ms}-{seq}`, without
the window end. Re-draining an archived range with another `--window`
(`drain`, `drain --reconcile`, `drain --follow`) whose windows start where an
existing window starts wrote over that window's objects, while its manifest
kept claiming them. The retention gate on the original `--window` still
passed, so `--apply-retention` could shorten CloudWatch retention over data
that existed only in the overwritten objects.

## 1. Check (read-only)

Stop every writer to the bucket and prefix first (`drain` cron jobs,
`drain --follow`): S3 listings are not a snapshot, so a drain that runs
during the check can make the result wrong.

```bash
s4logs audit-archive --bucket my-archive-bucket            # every group under --prefix
s4logs audit-archive --bucket my-archive-bucket --log-group /app/api --output json
```

It needs only S3 read permissions (`s3:ListBucket`, `s3:GetObject`,
`s3:GetBucketVersioning`, `s3:ListBucketVersions`). Exit 0 means clean;
exit 4 means it found something. It reads every manifest (one GET each) and
compares each recorded ETag with the object's current ETag. A manifest it
cannot read, or one that recorded no ETag, is reported as a finding and
never counts as clean. For each affected group it reports:

- the ranges where manifests of different window sizes overlap;
- each data object that more than one window could have written, with every
  manifest's recorded ETag: `current`, `OVERWRITTEN` (the object now holds
  another window's bytes) or `MISSING`;
- the bucket's versioning status, the number of versions of each such key,
  and the version that still holds the overwritten bytes.

Until the group is clean, **do not shorten its CloudWatch retention** (no
`--apply-retention`, no manual change). CloudWatch may hold the only
remaining copy. The 1.4.0 drain refuses (exit 3) when a window it would
drain overlaps manifests of another window size, and the retention gate
refuses when a window it requires touches them. So a retention job that
covers the damaged range stops on its own after the upgrade. **It does not catch every damaged
group.** If the overwriting run failed before it wrote its manifest, or its
manifest was removed later, the original manifest looks valid, the drain
skips it and the retention gate can pass. Run `audit-archive` on every
group before any retention change.

## 2. Repair on a versioned bucket

With versioning **Enabled**, every step below is reversible: a PUT adds a
new version and a DELETE adds a delete marker, so nothing is lost. Do not
use a lifecycle rule or `--version-id` deletes while you repair.

**Preconditions. Stop if any one fails.**

- Every writer to the bucket and prefix is stopped.
- Bucket versioning is `Enabled`. On a *Suspended* bucket, a PUT replaces
  the current `null` version, which permanently destroys its bytes. Enable
  versioning and re-run the check before anything else.
- `s4logs audit-archive --log-group G --keep-window <the --window you keep>
  --output json > audit.json` reports `"repair_blockers": []` for the group.
  A blocker means the repair cannot be done safely: an unreadable
  manifest, a claim whose recorded bytes are in no object version, or no
  `--keep-window`. In that case, copy the whole group prefix (every
  version) aside and stop.

`manifest_inventory` in `audit.json` lists every manifest. Each entry has
`on_kept_grid`, which is true for windows of the kept grid as drain builds
them (UTC-aligned, cut at day boundaries), including windows both grids
share. It also lists every object the manifest claims, with `body_len`,
`crc32c`, `storage_class` and the `version_id` that holds the recorded
bytes.

1. **Snapshot the events.** Save `s4logs restore --log-group G --from … --to
   … --to-file before.jsonl` over the affected range. It reads every data
   object, so it holds the events of both grids.
2. **Restore the kept grid.** For every object of an `on_kept_grid: true`
   manifest whose claim is `overwritten` or `missing`, with
   `recoverable_version_id` `V`:
   ```bash
   aws s3api get-object --bucket B --key "K" --version-id "V" restored.obj
   aws s3api put-object --bucket B --key "K" --body restored.obj \
     [--storage-class <storage_class>]
   ```
   This avoids `copy-object`, whose `--copy-source` must be URL-encoded
   (archive keys contain `%`). With SSE-C, add the `--sse-customer-*`
   parameters to both commands. Check that the restored object's length
   equals `body_len`.
3. Delete the two sidecars of every restored key,
   `index/…/<name>.jsonl.zst.s4index` and `….s4lts`. They describe the
   newer bytes. `grep` and `restore` fall back to reading the whole object,
   with a warning.
4. Delete every `on_kept_grid: false` manifest, together with the objects
   (and sidecars) that only such manifests claim.
5. **Compare.** Save `restore … --to-file after.jsonl` over the same range.
   Every event in `before.jsonl` must also be in `after.jsonl` (same
   timestamp, stream and message). An event that is missing comes from the
   other grid, for example a late arrival. Undo step 4 for its object by
   deleting the delete marker (`aws s3api delete-object --version-id
   <marker id>`), and bring the event in with `drain --reconcile` on the
   kept window while CloudWatch still has it.
6. Run `s4logs audit-archive` again. It must report clean (exit 0).
   - The new object's ETag matches the recorded one only when the ETag is
     the MD5 of the body (no encryption, or SSE-S3). With SSE-KMS or SSE-C
     the ETag changes, and the key stays `OVERWRITTEN`. In that case, check
     that the restored body's length and CRC32C equal the manifest's
     `body_len` and `crc32c`. Then put the manifest back with that object's
     new `etag`, edited in the JSON. This manual step has not been verified.

## 3. Without versioning

**Overwritten objects cannot be recovered from S3.** The only other copy is
in CloudWatch, and only while its retention still covers the range. While
it does:

1. Copy every manifest, data object and sidecar of the affected range (both
   window sizes) to a backup prefix, then delete them from the archive.
   Do not try to repair the kept manifest with `--reconcile`: it still
   records the overwritten object's size and ETag.
2. Drain the range again from CloudWatch with the kept window, into a new
   staging `--prefix` first:
   `s4logs drain --prefix staging --window <kept> --from … --to …`.
3. Check the staged data with `s4logs restore --prefix staging …`. Then
   drain into the archive prefix the same way, and run `audit-archive`.

This path has not been verified end to end. Once CloudWatch has expired the
events, they are lost.

Enabling versioning now protects the archive from here on. It does not bring
back data that was already overwritten.
