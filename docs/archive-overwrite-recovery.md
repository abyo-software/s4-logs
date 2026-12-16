# Recovering from a re-drain on a different `--window`

Data objects are named `{window_start_ms}-{seq}`, without the window end
(1.4.0 keeps this layout and adds the guard). Re-draining an archived range with another `--window`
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
`s3:GetBucketVersioning`, and on a versioned bucket `s3:ListBucketVersions`
and `s3:GetObjectVersion`). Exit 0 means clean;
exit 4 means it found something. It needs `s3:GetBucketVersioning` (exit 1 without it). It reads every
manifest (one GET each) and
compares each recorded ETag with the object's current ETag. A manifest
whose contents are malformed, inconsistent or recorded no ETag is a finding
(exit 4); an S3 request that fails is an error (exit 1). Neither counts as
clean. On a versioned bucket, a manifest with a delete marker anywhere in its
version history is also a finding, also when it was written again after
the delete (a re-drain after a deleted manifest validates against the
rewritten objects; only the earlier version shows what was lost). It also compares every older version of each current manifest with the
current one: a data key an older version claimed that the current one no
longer claims, or claims with another ETag, is a finding (the window was
archived again over earlier data, for example by a release before 1.4.0
re-draining over an unreadable manifest). An older version that cannot be
verified (does not decode, belongs to another window, or is inconsistent)
is a finding too. This reads older manifest versions, so it also needs
`s3:GetObjectVersion`. After you repaired an unreadable manifest by
restoring its previous version, the unreadable version stays in the
history and keeps being reported; once you have checked that it is the
unreadable one, delete only that noncurrent version
(`aws s3api delete-object --bucket B --key K --version-id <that version>`). A clean result cannot rule out an overwrite hidden
by a manifest that left no trace: one deleted while the bucket was not
versioned, or whose versions and delete markers were removed for good
(lifecycle rules, `--version-id` deletes). For each affected group it reports:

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
refuses while the group has any such overlapping manifests, whatever the
cutoff. So retention jobs for the group stop calling `PutRetentionPolicy`
after the upgrade. **That does not undo a policy that is already active:**
a retention applied earlier (for example by 1.3.0) keeps expiring events.
Before any repair, check the group's current retention
(`aws logs describe-log-groups --log-group-name-prefix G`; it also lists
other groups whose names start with `G`, so read the entry whose
`logGroupName` is exactly `G`) and, while you
repair, remove it (`aws logs delete-retention-policy --log-group-name G`)
or lengthen it so CloudWatch keeps the damaged range. **It does not catch every damaged
group.** If the overwriting run failed before it wrote its manifest, or its
manifest was removed later, the original manifest looks valid, the drain
skips it and the retention gate can pass. Run `audit-archive` on every
group before any retention change.

## 2. Repair on a versioned bucket

With versioning **Enabled**, every step below is reversible: a PUT adds a
new version, so nothing is lost. Do not use a lifecycle rule or
`--version-id` deletes while you repair.

**Preconditions. Stop if any one fails.**

- Every writer to the bucket and prefix is stopped.
- Bucket versioning is `Enabled`. On a *Suspended* bucket, a PUT replaces
  the current `null` version, which permanently destroys its bytes. Enable
  versioning and re-run the check before anything else.
- `s4logs audit-archive --log-group G --keep-window <the --window you keep>
  --output json > audit.json` reports `"repair_blockers": []` for the group.
  A blocker means the repair cannot be done safely: an unreadable
  manifest, a claim whose recorded bytes are in no object version, a kept
  grid that does not cover the whole damaged range, or no `--keep-window`. In that case, copy the whole group prefix (every
  version) aside and stop.

`manifest_inventory` in `audit.json` lists every manifest with
`in_overlap` (inside a damaged range), `on_kept_grid` (a window of the kept
grid as drain builds it: UTC-aligned, cut at day boundaries, including
windows both grids share) and every object it claims, with `body_len`,
`crc32c`, `storage_class` and the `version_id` that holds the recorded
bytes.

1. **Restore the kept grid.** For every object with `needs_restore: true`
   in a manifest with `on_kept_grid: true` (whether or not `in_overlap`:
   the manifest that overwrote it may be gone), with the claim's
   `recoverable_version_id` `V`:
   ```bash
   aws s3api head-object --bucket B --key "K" --version-id "V"   # first
   # A version in GLACIER / DEEP_ARCHIVE or an Intelligent-Tiering archive
   # tier must be restored first and the restore must have completed:
   #   aws s3api restore-object --bucket B --key "K" --version-id "V" \
   #     --restore-request Days=7
   aws s3api get-object --bucket B --key "K" --version-id "V" restored.obj
   aws s3api put-object --bucket B --key "K" --body restored.obj \
     --storage-class STANDARD|STANDARD_IA|GLACIER_IR \
     [--server-side-encryption aws:kms --ssekms-key-id <SSEKMSKeyId> \
      --bucket-key-enabled]   # as head-object reported for V
   ```
   Put the object into a class that `grep` / `restore` can read at once
   (`STANDARD`, `STANDARD_IA` or `GLACIER_IR`), with the encryption
   settings that `head-object` reports for version `V`. Otherwise the
   restored object gets the bucket defaults.
   This avoids `copy-object`, whose `--copy-source` must be URL-encoded
   (archive keys contain `%`). With SSE-C, add the `--sse-customer-*`
   parameters to both commands. Check that the restored object's length
   equals `body_len`.
2. Delete the two sidecars of every restored key,
   `index/…/<name>.jsonl.zst.s4index` and `….s4lts`. They describe the
   newer bytes. `grep` and `restore` fall back to reading the whole object,
   with a warning.
3. Run `audit-archive --keep-window <kept>` again. `repair_blockers`
   stays `[]`, and every kept-grid claim must now be `current` (with
   SSE-KMS or SSE-C, see the exception below: check length and CRC32C
   instead). The other
   grid's claims on the restored keys now show `OVERWRITTEN` (they hold the
   kept grid's bytes again); that is expected, and the exit code stays 4
   while the other grid's manifests remain (see below).
   - The ETag matches the recorded one only when the ETag is the MD5 of the
     body (no encryption, or SSE-S3). With SSE-KMS or SSE-C the ETag
     changes, and the claim stays `OVERWRITTEN`. In that case, check that
     the restored body's length and CRC32C equal `body_len` and `crc32c`.

Both steps are reversible: the overwritten state is still in an older
version.

**Not covered by this guide: removing the other grid.** Its manifests and
objects in the damaged range can hold events the kept grid lacks (late
arrivals), possibly only in older versions. `restore` and `grep` read only
current versions, so they cannot prove that nothing would be lost. Leave
the other grid in place. `grep` and `restore` may then return some events
from the overlap twice (where distinct objects of both grids cover the same
time), and 1.4.0 keeps refusing drains and retention changes that
touch the range. This is the safe state. `audit-archive` keeps reporting
the overlap (exit 4) until the other grid is removed.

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
