# Recovering from a re-drain on a different `--window`

Releases before 1.4.0 name data objects `{window_start_ms}-{seq}`, without
the window end. Re-draining an archived range with another `--window`
(`drain`, `drain --reconcile`, `drain --follow`) whose windows start where an
existing window starts wrote over that window's objects, while its manifest
kept claiming them. The retention gate on the original `--window` still
passed, so `--apply-retention` could shorten CloudWatch retention over data
that existed only in the overwritten objects.

## 1. Check (read-only)

```bash
s4logs audit-archive --bucket my-archive-bucket            # every group under --prefix
s4logs audit-archive --bucket my-archive-bucket --log-group /app/api --output json
```

It needs only S3 read permissions (`s3:ListBucket`, `s3:GetObject`,
`s3:GetBucketVersioning`, `s3:ListBucketVersions`). Exit 0 means clean;
exit 4 means it found something. For each affected group it reports:

- the ranges where manifests of different window sizes overlap;
- each data object that more than one window could have written, with every
  manifest's recorded ETag: `current`, `OVERWRITTEN` (the object now holds
  another window's bytes) or `MISSING`;
- the bucket's versioning status, the number of versions of each such key,
  and the version that still holds the overwritten bytes.

Until the group is clean, **do not shorten its CloudWatch retention** (no
`--apply-retention`, no manual change). CloudWatch may hold the only
remaining copy. The 1.4.0 drain refuses such a group on every `--window`
(exit 3), so its retention job stops on its own after the upgrade.

## 2. Repair on a versioned bucket

Choose the window size you keep for the range: normally the one your jobs
keep using. In the steps below, `K` is an object that the kept window's
manifest claims and that `audit-archive` reported as `OVERWRITTEN`, and `V`
is the version the report printed for it.

1. Restore the bytes of version `V`:
   ```bash
   aws s3api get-object --bucket B --key "K" --version-id "V" restored.obj
   aws s3api put-object --bucket B --key "K" --body restored.obj
   ```
   (`copy-object` with `?versionId=` works too, but its `--copy-source` must
   be URL-encoded, and archive keys contain `%`.)
2. Delete K's two sidecars, `index/…/<name>.jsonl.zst.s4index` and
   `….s4lts`. They describe the newer bytes. `grep` and `restore` fall back
   to reading the whole object, with a warning.
3. Move the other window size's manifests in that range out of
   `<prefix>/manifest/`, together with their data objects that the kept
   manifests do not claim (and those objects' sidecars). They duplicate
   the kept window's data. Copy them to a backup prefix first if you want
   to keep them.
4. Run `s4logs audit-archive --verify-all`. It reads every manifest and must
   report clean. Without `--verify-all`, an object that is still overwritten
   is not reported once the overlapping manifests are gone.

## 3. Without versioning

**Overwritten objects cannot be recovered from S3.** The only other copy is
in CloudWatch, and only while its retention still covers the range. While
it does, remove the other window size's manifests and objects (step 3), then
re-page the range on the kept window with
`s4logs drain --reconcile --window <kept> --from … --to …`. Reconcile appends
the events missing from the archive. This path has not been verified
end to end. Check the result with `s4logs restore` before you shorten
retention. Once CloudWatch has expired the events, they are lost.

Enabling versioning now protects the archive from here on. It does not bring
back data that was already overwritten.
