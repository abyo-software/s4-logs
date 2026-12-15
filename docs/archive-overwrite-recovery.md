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
remaining copy. The 1.4.0 drain refuses a group on every `--window` (exit 3)
while manifests of different window sizes overlap, so its retention job
stops on its own after the upgrade. **It does not catch every damaged
group.** If the overwriting run failed before it wrote its manifest, or its
manifest was removed later, the original manifest looks valid, the drain
skips it and the retention gate can pass. Run `audit-archive` on every
group before any retention change.

## 2. Repair on a versioned bucket

Bucket versioning must be **Enabled** while you repair. On a *Suspended*
bucket, a PUT replaces the current `null` version, which permanently
destroys the bytes that are there now. Re-enable versioning first
(`aws s3api put-bucket-versioning --versioning-configuration
Status=Enabled`). `audit-archive` prints a restore command only when
versioning is Enabled.

Keep every writer stopped until the end.

Choose the window size you keep for the range: normally the one your jobs
keep using. The other window size is the *discarded* grid. Save the report:
`s4logs audit-archive --log-group G --output json > audit.json`. Its
`manifest_inventory` lists every readable manifest with every object it
claims, including objects that are still current. Each claim's `version_id`
is the object version that holds the bytes that manifest recorded.

1. **Quarantine first, before restoring anything.** Use one quarantine
   prefix per discarded window size, for example `quarantine-1h/`. With
   three or more window sizes, several grids can claim the same key, and a
   shared quarantine would keep only the last copy. For every object in the
   `manifest_inventory` entries of that window size, including keys the kept
   grid also claims, copy the version named by `claim.version_id` to
   `quarantine-<size>/<same key>`:
   ```bash
   aws s3api get-object --bucket B --key "K" --version-id "<claim version_id>" q.obj
   aws s3api put-object --bucket B --key "quarantine-1h/K" --body q.obj
   ```
   Copy that window size's manifests to the same quarantine prefix too. Then check
   that every inventory object exists in the quarantine with the recorded
   ETag (`aws s3api head-object`) before you delete anything. The
   quarantine keeps the archive layout, so
   `s4logs restore --prefix quarantine-<size>/<prefix> …` can read it.
2. **Restore the kept grid.** For every kept-grid claim reported as
   `OVERWRITTEN` or `MISSING`, with `recoverable_version_id` `V`:
   ```bash
   aws s3api get-object --bucket B --key "K" --version-id "V" restored.obj
   aws s3api put-object --bucket B --key "K" --body restored.obj \
     [--storage-class <the manifest's storage_class, if it recorded one>]
   ```
   This avoids `copy-object`, whose `--copy-source` must be URL-encoded
   (archive keys contain `%`). With SSE-C, add the `--sse-customer-*`
   parameters to both commands.
3. Delete the two sidecars of every restored key:
   `index/…/<name>.jsonl.zst.s4index` and `….s4lts`. They describe the
   newer bytes. `grep` and `restore` fall back to reading the whole object,
   with a warning.
4. Delete the discarded grid's manifests from the archive, together with
   the data objects (and sidecars) that only they claim.
5. **Compare before you drop the quarantine.** Drains run at different
   times can hold events that the kept grid lacks (late arrivals). Compare
   `s4logs restore` over the range on the archive and on each quarantine prefix. Events found only in
   the quarantine must be brought back, either with `drain --reconcile` on
   the kept window while CloudWatch still has them, or by keeping the
   quarantine as their archive.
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
