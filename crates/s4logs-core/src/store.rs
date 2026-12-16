//! `ObjectStore` — the S3 implementation of [`crate::sink::ChunkSink`] plus
//! generic read/list helpers used by grep/restore and drain manifests.
//!
//! Since v1.1.0 the generic, payload-agnostic primitives live in the
//! [`s4_objstore`] crate; this `ObjectStore` is a thin log-aware wrapper that
//! delegates `put_bytes` / `get_bytes` / `get_range` / `list_keys` / `exists`
//! to the inner store and adds the chunk/sidecar surface. The public method
//! set is unchanged so drain / gateway / cli compile against the same API.
//!
//! Contract (DESIGN.md §6), preserved across the wrapper boundary:
//! - `put_bytes` uses `ChecksumAlgorithm::Crc32C` so S3 verifies end-to-end
//!   and always writes S3 Standard (the inner `put_bytes` omits the
//!   storage-class header).
//! - `put_chunk` writes data (via the inner `put_data_bytes`, which applies
//!   the configured storage class), then `.s4index`, then `.s4lts`
//!   (write-after-data), stamping sidecars via `sink::encode_sidecars`. The
//!   two sidecar PUTs go through the inner `put_bytes`, so they stay Standard.
//! - `get_range` issues `Range: bytes=start-(end-1)`.
//! - `list_keys` paginates `ListObjectsV2` to exhaustion.

use aws_sdk_s3::types::StorageClass;
use bytes::Bytes;
use s4_codec::index::{FrameIndex, IndexError, decode_index};

use crate::layout::ChunkLocation;
use crate::sink::{ChunkSink, PutReceipt, SinkError, encode_sidecars};
use crate::tsindex::{TsIndex, TsIndexError, decode_ts_index};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    #[error("s3 {op} failed for key {key}: {source}")]
    Aws {
        op: &'static str,
        key: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("object not found: {key}")]
    NotFound { key: String },
    #[error("bad S4IX sidecar")]
    Index(#[from] IndexError),
    #[error("bad S4LT sidecar")]
    TsIndex(#[from] TsIndexError),
}

/// Maps the generic object-store error onto the log-specific `StoreError`
/// field-for-field, so `?` on inner calls and the existing `StoreError::Aws {
/// op: "PutObject", .. }` match arms both keep working.
impl From<s4_objstore::ObjStoreError> for StoreError {
    fn from(err: s4_objstore::ObjStoreError) -> Self {
        match err {
            s4_objstore::ObjStoreError::Aws { op, key, source } => {
                StoreError::Aws { op, key, source }
            }
            s4_objstore::ObjStoreError::NotFound { key } => StoreError::NotFound { key },
            // `ObjStoreError` is `#[non_exhaustive]`; any future generic
            // variant boxes into `Aws` rather than panicking. Today only the
            // two arms above are reachable.
            other => StoreError::Aws {
                op: "ObjStore",
                key: String::new(),
                source: Box::new(other),
            },
        }
    }
}

/// Log-aware S3 store. Holds a generic [`s4_objstore::ObjectStore`] and adds
/// the chunk/sidecar surface (`load_indexes`, `list_chunks`, the
/// [`ChunkSink`] impl). Generic reads/writes delegate to the inner store.
#[derive(Debug, Clone)]
pub struct ObjectStore {
    inner: s4_objstore::ObjectStore,
}

impl ObjectStore {
    pub fn new(client: aws_sdk_s3::Client, bucket: impl Into<String>, prefix: &str) -> Self {
        Self {
            // The inner store normalizes the prefix identically (generic
            // `norm_prefix`); the log layout keys are built from
            // `inner.prefix()`.
            inner: s4_objstore::ObjectStore::new(client, bucket, prefix),
        }
    }

    /// Builder-style: set the storage class for **data objects only**.
    /// Sidecars and direct [`Self::put_bytes`] writes (manifests) always stay
    /// S3 Standard. `None` restores the default (no `x-amz-storage-class`
    /// header). See the s4-objstore field doc for the cost rationale.
    #[must_use]
    pub fn with_storage_class(self, storage_class: Option<StorageClass>) -> Self {
        Self {
            inner: self.inner.with_storage_class(storage_class),
        }
    }

    /// The configured data-object storage class, if any.
    pub fn storage_class(&self) -> Option<&StorageClass> {
        self.inner.storage_class()
    }

    pub fn bucket(&self) -> &str {
        self.inner.bucket()
    }

    pub fn client(&self) -> &aws_sdk_s3::Client {
        self.inner.client()
    }

    /// The normalized key prefix this store writes under.
    fn prefix(&self) -> &str {
        self.inner.prefix()
    }

    /// PUT with CRC32C checksum; returns the backend ETag. Always S3
    /// Standard — manifests and sidecars must stay hot and small-object
    /// friendly. Data objects go through the inner `put_data_bytes` (used by
    /// [`ChunkSink::put_chunk`]).
    pub async fn put_bytes(&self, key: &str, body: Bytes) -> Result<Option<String>, StoreError> {
        Ok(self.inner.put_bytes(key, body).await?)
    }

    pub async fn get_bytes(&self, key: &str) -> Result<Bytes, StoreError> {
        Ok(self.inner.get_bytes(key).await?)
    }

    /// Fetch `[start, end_exclusive)` of the object body.
    pub async fn get_range(
        &self,
        key: &str,
        start: u64,
        end_exclusive: u64,
    ) -> Result<Bytes, StoreError> {
        Ok(self.inner.get_range(key, start, end_exclusive).await?)
    }

    /// All keys under `key_prefix` (paginated to exhaustion, lexicographic).
    pub async fn list_keys(&self, key_prefix: &str) -> Result<Vec<String>, StoreError> {
        Ok(self.inner.list_keys(key_prefix).await?)
    }

    pub async fn exists(&self, key: &str) -> Result<bool, StoreError> {
        Ok(self.inner.exists(key).await?)
    }

    /// Fetch + decode both sidecars for one data object.
    pub async fn load_indexes(
        &self,
        loc: &ChunkLocation,
    ) -> Result<(FrameIndex, TsIndex), StoreError> {
        let idx = decode_index(self.get_bytes(&loc.index_key(self.prefix())).await?)?;
        let ts = decode_ts_index(self.get_bytes(&loc.ts_index_key(self.prefix())).await?)?;
        Ok((idx, ts))
    }

    /// Every data object of one log group, parsed back to locations.
    /// Keys that don't parse (foreign objects under the prefix) are skipped
    /// with a `tracing::warn!`.
    pub async fn list_chunks(
        &self,
        account: &str,
        log_group: &str,
    ) -> Result<Vec<ChunkLocation>, StoreError> {
        let prefix = crate::layout::data_group_prefix(self.prefix(), account, log_group);
        let keys = self.list_keys(&prefix).await?;
        Ok(keys
            .iter()
            .filter_map(|k| {
                let parsed = ChunkLocation::parse_data_key(self.prefix(), k);
                if parsed.is_none() {
                    tracing::warn!(key = %k, "skipping unparseable key under data prefix");
                }
                parsed
            })
            .collect())
    }
}

#[async_trait::async_trait]
impl ChunkSink for ObjectStore {
    fn key_prefix(&self) -> &str {
        self.prefix()
    }

    async fn list_keys(&self, key_prefix: &str) -> Result<Vec<String>, SinkError> {
        Ok(ObjectStore::list_keys(self, key_prefix).await?)
    }

    async fn put_chunk(
        &self,
        loc: &ChunkLocation,
        chunk: &crate::chunk::EncodedChunk,
    ) -> Result<PutReceipt, SinkError> {
        let data_key = loc.data_key(self.prefix());
        let index_key = loc.index_key(self.prefix());
        let ts_index_key = loc.ts_index_key(self.prefix());
        // Write-after-data (DESIGN.md §6): a crash between PUTs may leave
        // data without sidecars (recoverable, re-derivable) but never a
        // sidecar pointing at data that was never acknowledged. Only the
        // data object gets the configured storage class — it is written via
        // the inner `put_data_bytes`; the sidecar `put_bytes` calls below go
        // through the inner `put_bytes`, which stays Standard by design.
        // `put_data_bytes` returns `ObjStoreError`; convert to the core
        // `StoreError` (field-for-field) so the existing `?` → `SinkError`
        // path and the `StoreError::Aws { op: "PutObject", .. }` match arms in
        // the failure tests keep working.
        let etag = self
            .inner
            .put_data_bytes(&data_key, chunk.body.clone())
            .await
            .map_err(StoreError::from)?;
        // Sidecars are stamped with the post-PUT etag + body length before
        // encoding; any sidecar PUT failure surfaces — a half-indexed chunk
        // must fail the drain window, not silently pass.
        let (idx_bytes, ts_bytes) = encode_sidecars(chunk, etag.as_deref());
        self.put_bytes(&index_key, idx_bytes).await?;
        self.put_bytes(&ts_index_key, ts_bytes).await?;
        Ok(PutReceipt {
            data_key,
            index_key,
            ts_index_key,
            etag,
            crc32c: chunk.crc32c,
            body_len: chunk.body.len() as u64,
            storage_class: self.storage_class().map(|sc| sc.as_str().to_owned()),
        })
    }
}

// HTTP-free tests via aws-smithy-mocks (operation-level interception).
// Live-S3 behavior (real checksums, real pagination) is wave 2E's
// LocalStack E2E; these pin the log-specific request construction (write
// order, storage-class placement) and sidecar error surfacing. The generic
// primitives' own tests live in the `s4-objstore` crate.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use aws_sdk_s3::error::ErrorMetadata;
    use aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output;
    use aws_sdk_s3::operation::put_object::{PutObjectError, PutObjectOutput};
    use aws_sdk_s3::types::{ChecksumAlgorithm, Object};
    use aws_smithy_mocks::{RuleMode, mock, mock_client};

    use crate::chunk::{ChunkConfig, ChunkWriter};
    use crate::record::LogRecord;

    fn store(client: aws_sdk_s3::Client) -> ObjectStore {
        ObjectStore::new(client, "test-bucket", "s4logs")
    }

    fn sample_chunk() -> crate::chunk::EncodedChunk {
        let mut w = ChunkWriter::new(ChunkConfig::default());
        w.push(&LogRecord {
            timestamp: 1_717_900_000_123,
            stream: "app/i-0abc".into(),
            message: "hello".into(),
            ingestion_time: None,
            event_id: None,
        })
        .unwrap();
        w.finish().unwrap().unwrap()
    }

    fn sample_loc() -> ChunkLocation {
        ChunkLocation {
            account: "123456789012".into(),
            log_group: "/aws/lambda/foo".into(),
            date: "2026-06-10".into(),
            name: "1717900000000-000001".into(),
        }
    }

    #[tokio::test]
    async fn put_chunk_writes_data_then_index_then_ts_index() {
        let chunk = sample_chunk();
        // RuleMode::Sequential + per-key matchers pins the write order:
        // data → .s4index → .s4lts. A sidecar-first implementation would
        // fail rule 1's matcher.
        let put_data = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| {
                inp.key()
                    .is_some_and(|k| k.starts_with("s4logs/data/") && k.ends_with(".jsonl.zst"))
                    && inp.checksum_algorithm() == Some(&ChecksumAlgorithm::Crc32C)
            })
            .then_output(|| PutObjectOutput::builder().e_tag("\"data-etag\"").build());
        let put_index = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| {
                inp.key()
                    .is_some_and(|k| k.starts_with("s4logs/index/") && k.ends_with(".s4index"))
            })
            .then_output(|| PutObjectOutput::builder().build());
        let put_ts = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| {
                inp.key()
                    .is_some_and(|k| k.starts_with("s4logs/index/") && k.ends_with(".s4lts"))
            })
            .then_output(|| PutObjectOutput::builder().build());
        let client = mock_client!(
            aws_sdk_s3,
            RuleMode::Sequential,
            [&put_data, &put_index, &put_ts]
        );
        let receipt = store(client)
            .put_chunk(&sample_loc(), &chunk)
            .await
            .unwrap();
        assert_eq!(put_data.num_calls(), 1);
        assert_eq!(put_index.num_calls(), 1);
        assert_eq!(put_ts.num_calls(), 1);
        assert_eq!(receipt.etag.as_deref(), Some("\"data-etag\""));
        assert_eq!(receipt.crc32c, chunk.crc32c);
        assert_eq!(receipt.body_len, chunk.body.len() as u64);
        assert_eq!(receipt.storage_class, None);
        assert_eq!(receipt.data_key, sample_loc().data_key("s4logs"));
        assert_eq!(receipt.index_key, sample_loc().index_key("s4logs"));
        assert_eq!(receipt.ts_index_key, sample_loc().ts_index_key("s4logs"));
    }

    #[tokio::test]
    async fn put_chunk_storage_class_applies_to_data_object_only() {
        let chunk = sample_chunk();
        // Data PUT must carry GLACIER_IR; both sidecar PUTs must carry no
        // storage class at all (they stay Standard — 128 KiB minimum
        // billing would punish KiB-scale hot objects).
        let put_data = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| {
                inp.key().is_some_and(|k| k.ends_with(".jsonl.zst"))
                    && inp.storage_class() == Some(&StorageClass::GlacierIr)
            })
            .then_output(|| PutObjectOutput::builder().e_tag("\"e\"").build());
        let put_index = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| {
                inp.key().is_some_and(|k| k.ends_with(".s4index")) && inp.storage_class().is_none()
            })
            .then_output(|| PutObjectOutput::builder().build());
        let put_ts = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| {
                inp.key().is_some_and(|k| k.ends_with(".s4lts")) && inp.storage_class().is_none()
            })
            .then_output(|| PutObjectOutput::builder().build());
        let client = mock_client!(
            aws_sdk_s3,
            RuleMode::Sequential,
            [&put_data, &put_index, &put_ts]
        );
        let receipt = store(client)
            .with_storage_class(Some(StorageClass::GlacierIr))
            .put_chunk(&sample_loc(), &chunk)
            .await
            .unwrap();
        assert_eq!(put_data.num_calls(), 1);
        assert_eq!(put_index.num_calls(), 1);
        assert_eq!(put_ts.num_calls(), 1);
        assert_eq!(receipt.storage_class.as_deref(), Some("GLACIER_IR"));
    }

    #[tokio::test]
    async fn put_chunk_without_storage_class_sends_no_header_anywhere() {
        let chunk = sample_chunk();
        // None ⇒ `set_storage_class(None)` ⇒ no x-amz-storage-class on any
        // of the three PUTs (bucket default applies).
        let put_any = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| inp.storage_class().is_none())
            .then_output(|| PutObjectOutput::builder().build());
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&put_any]);
        store(client)
            .put_chunk(&sample_loc(), &chunk)
            .await
            .unwrap();
        assert_eq!(put_any.num_calls(), 3, "data + .s4index + .s4lts");
    }

    #[tokio::test]
    async fn put_chunk_data_failure_skips_sidecars() {
        let chunk = sample_chunk();
        let put_data_fail = mock!(aws_sdk_s3::Client::put_object).then_error(|| {
            // Non-retryable 4xx so the SDK surfaces it on the first attempt.
            PutObjectError::generic(
                ErrorMetadata::builder()
                    .code("AccessDenied")
                    .message("denied")
                    .build(),
            )
        });
        let put_sidecar = mock!(aws_sdk_s3::Client::put_object)
            .then_output(|| PutObjectOutput::builder().build());
        let client = mock_client!(
            aws_sdk_s3,
            RuleMode::Sequential,
            [&put_data_fail, &put_sidecar]
        );
        let err = store(client)
            .put_chunk(&sample_loc(), &chunk)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                SinkError::Store(StoreError::Aws {
                    op: "PutObject",
                    ..
                })
            ),
            "got {err:?}"
        );
        assert_eq!(put_sidecar.num_calls(), 0, "sidecars must not be written");
    }

    #[tokio::test]
    async fn put_chunk_sidecar_failure_surfaces() {
        let chunk = sample_chunk();
        let put_data = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| inp.key().is_some_and(|k| k.ends_with(".jsonl.zst")))
            .then_output(|| PutObjectOutput::builder().e_tag("\"e\"").build());
        let put_index_fail = mock!(aws_sdk_s3::Client::put_object).then_error(|| {
            PutObjectError::generic(
                ErrorMetadata::builder()
                    .code("AccessDenied")
                    .message("denied")
                    .build(),
            )
        });
        let client = mock_client!(
            aws_sdk_s3,
            RuleMode::Sequential,
            [&put_data, &put_index_fail]
        );
        let err = store(client)
            .put_chunk(&sample_loc(), &chunk)
            .await
            .unwrap_err();
        assert!(
            matches!(err, SinkError::Store(StoreError::Aws { .. })),
            "sidecar failure must surface, got {err:?}"
        );
    }

    #[tokio::test]
    async fn list_chunks_skips_foreign_keys() {
        let rule = mock!(aws_sdk_s3::Client::list_objects_v2).then_output(|| {
            ListObjectsV2Output::builder()
                .contents(
                    Object::builder()
                        .key(
                            "s4logs/data/account=123456789012/loggroup=%2Fg/\
                             dt=2026-06-10/1-000000.jsonl.zst",
                        )
                        .build(),
                )
                .contents(Object::builder().key("s4logs/data/garbage.txt").build())
                .build()
        });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let chunks = store(client)
            .list_chunks("123456789012", "/g")
            .await
            .unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].log_group, "/g");
        assert_eq!(chunks[0].name, "1-000000");
    }
}
