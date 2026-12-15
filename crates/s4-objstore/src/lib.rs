//! s4-objstore — payload-agnostic S3 wrapper.
//!
//! Extracted from `s4logs-core::store` (v1.1.0) so the S4 family can share one
//! S3 access layer. Owns the generic primitives and their contracts
//! (DESIGN.md §6 of the s4-logs repo, preserved verbatim where they apply):
//! - [`ObjectStore::put_bytes`] uses `ChecksumAlgorithm::Crc32C` so S3 verifies
//!   end-to-end, and always writes S3 Standard (omits the storage-class header).
//! - [`ObjectStore::put_data_bytes`] is the same PUT but applies the configured
//!   data-object storage class.
//! - [`ObjectStore::get_range`] issues `Range: bytes=start-(end-1)` and
//!   short-circuits empty ranges.
//! - [`ObjectStore::list_keys`] paginates `ListObjectsV2` to exhaustion.
//! - `NoSuchKey` / `NotFound` map to [`ObjStoreError::NotFound`].
//!
//! Log-specific chunk/sidecar logic (the `ChunkSink` impl, index decoding,
//! `ChunkLocation` parsing) stays in `s4logs-core`, which wraps this type.

use std::error::Error;

use aws_sdk_s3::operation::get_object::GetObjectError;
use aws_sdk_s3::operation::head_object::HeadObjectError;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{ChecksumAlgorithm, StorageClass};
use bytes::{Bytes, BytesMut};

/// Errors from the generic S3 primitives. Callers (e.g. `s4logs-core`) that
/// carry their own richer error type convert via `From`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ObjStoreError {
    #[error("s3 {op} failed for key {key}: {source}")]
    Aws {
        op: &'static str,
        key: String,
        #[source]
        source: Box<dyn Error + Send + Sync>,
    },
    #[error("object not found: {key}")]
    NotFound { key: String },
    /// A ranged GET returned more bytes than the request asked for — the
    /// endpoint ignored or mishandled the `Range` header. The body read is
    /// aborted as soon as the overrun is observed, so `got` is the byte count
    /// seen up to that point (a lower bound on what the endpoint tried to
    /// send), or the declared `Content-Length` when the overrun is already
    /// visible in the response headers.
    #[error(
        "range GET for key {key} overran the request: expected at most {expected} bytes, endpoint sent {got}+"
    )]
    RangeOverrun {
        key: String,
        expected: u64,
        got: u64,
    },
    /// `ListObjectsV2` reported `IsTruncated = true` without a
    /// `NextContinuationToken`. The listing cannot be continued, and returning
    /// the partial key set as success would silently drop keys.
    #[error(
        "ListObjectsV2 for prefix {prefix} reported a truncated page without a continuation token"
    )]
    ListTruncated { prefix: String },
}

/// Boxes any SDK error into [`ObjStoreError::Aws`]. `key` is the object key for
/// single-object ops, or the listing prefix for `ListObjectsV2`.
fn aws_err(
    op: &'static str,
    key: &str,
    source: impl Error + Send + Sync + 'static,
) -> ObjStoreError {
    ObjStoreError::Aws {
        op,
        key: key.to_owned(),
        source: Box::new(source),
    }
}

/// Normalize a key prefix to `""` or `"…/"` (trims surrounding slashes; an
/// empty/slash-only prefix becomes the empty string). Generic counterpart of
/// the layout-aware `norm_prefix` in `s4logs-core::layout`.
fn norm_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

/// Payload-agnostic S3 wrapper: CRC32C PUT, range/whole GET, paginated list,
/// existence check, and data-object storage-class control.
#[derive(Debug, Clone)]
pub struct ObjectStore {
    client: aws_sdk_s3::Client,
    bucket: String,
    prefix: String,
    /// Storage class for **data objects only** (applied by
    /// [`Self::put_data_bytes`]).
    ///
    /// Everything written via [`Self::put_bytes`] directly (sidecars,
    /// manifests) always goes to S3 Standard regardless of this setting: such
    /// objects are tiny (KiB-scale) and hot (every grep/restore/report reads
    /// them), and Glacier Instant Retrieval bills a 128 KiB minimum per object
    /// plus per-GB retrieval — archiving them would cost more, not less.
    /// `None` (the default) omits the `x-amz-storage-class` header entirely,
    /// i.e. the bucket default (Standard) applies to data objects too.
    storage_class: Option<StorageClass>,
}

impl ObjectStore {
    pub fn new(client: aws_sdk_s3::Client, bucket: impl Into<String>, prefix: &str) -> Self {
        Self {
            client,
            bucket: bucket.into(),
            prefix: norm_prefix(prefix),
            storage_class: None,
        }
    }

    /// Builder-style: set the storage class for data objects (see the field
    /// doc for why direct [`Self::put_bytes`] writes are deliberately
    /// excluded). `None` restores the default (no `x-amz-storage-class`
    /// header).
    #[must_use]
    pub fn with_storage_class(mut self, storage_class: Option<StorageClass>) -> Self {
        self.storage_class = storage_class;
        self
    }

    /// The configured data-object storage class, if any.
    pub fn storage_class(&self) -> Option<&StorageClass> {
        self.storage_class.as_ref()
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn client(&self) -> &aws_sdk_s3::Client {
        &self.client
    }

    /// The normalized key prefix (`""` or `"…/"`).
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// PUT with CRC32C checksum; returns the backend ETag. Always S3
    /// Standard — manifests and sidecars must stay hot and small-object
    /// friendly (see the `storage_class` field doc). Data objects go
    /// through [`Self::put_data_bytes`].
    pub async fn put_bytes(&self, key: &str, body: Bytes) -> Result<Option<String>, ObjStoreError> {
        self.put_object_inner(key, body, None).await
    }

    /// PUT for **data objects**: like [`Self::put_bytes`] but applies the
    /// configured storage class (if any).
    pub async fn put_data_bytes(
        &self,
        key: &str,
        body: Bytes,
    ) -> Result<Option<String>, ObjStoreError> {
        self.put_object_inner(key, body, self.storage_class.clone())
            .await
    }

    async fn put_object_inner(
        &self,
        key: &str,
        body: Bytes,
        storage_class: Option<StorageClass>,
    ) -> Result<Option<String>, ObjStoreError> {
        let out = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            // DESIGN.md §6: the SDK computes CRC32C over the wire body and
            // S3 verifies it server-side — end-to-end integrity per PUT.
            .checksum_algorithm(ChecksumAlgorithm::Crc32C)
            // None ⇒ the header is omitted (bucket default applies).
            .set_storage_class(storage_class)
            .body(ByteStream::from(body))
            .send()
            .await
            .map_err(|e| aws_err("PutObject", key, e))?;
        Ok(out.e_tag().map(str::to_owned))
    }

    pub async fn get_bytes(&self, key: &str) -> Result<Bytes, ObjStoreError> {
        let resp = match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                if err
                    .as_service_error()
                    .is_some_and(GetObjectError::is_no_such_key)
                {
                    return Err(ObjStoreError::NotFound {
                        key: key.to_owned(),
                    });
                }
                return Err(aws_err("GetObject", key, err));
            }
        };
        let data = resp
            .body
            .collect()
            .await
            .map_err(|e| aws_err("GetObject(body)", key, e))?;
        Ok(data.into_bytes())
    }

    /// Fetch `[start, end_exclusive)` of the object body.
    ///
    /// Sends `Range: bytes=start-(end_exclusive-1)` and enforces the response
    /// against the requested span:
    ///
    /// - **Longer than requested** → [`ObjStoreError::RangeOverrun`]. A
    ///   malicious or broken S3-compatible endpoint could ignore the `Range`
    ///   header and stream the whole object; the body is read incrementally
    ///   and aborted the moment the accumulated length would exceed the span,
    ///   so peak allocation stays bounded by the requested length (plus one
    ///   in-flight transport chunk), never by the object size. A response
    ///   whose `Content-Length` already declares the overrun is rejected
    ///   before any body byte is buffered.
    /// - **Shorter than requested** → returned as-is. S3 legitimately clamps
    ///   a range whose end exceeds the object size and returns the shorter
    ///   tail, so a short body is not an error at this layer. Callers that
    ///   require the exact span validate the returned length themselves (the
    ///   CLI scan path refuses to decode a short frame, and the zstd/sidecar
    ///   checks catch corruption downstream).
    pub async fn get_range(
        &self,
        key: &str,
        start: u64,
        end_exclusive: u64,
    ) -> Result<Bytes, ObjStoreError> {
        // An empty range cannot be expressed as an HTTP `Range` header
        // (`bytes=N-(N-1)` would be rejected); there is nothing to fetch.
        if start >= end_exclusive {
            return Ok(Bytes::new());
        }
        let want = end_exclusive - start;
        let resp = match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .range(format!("bytes={start}-{}", end_exclusive - 1))
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                if err
                    .as_service_error()
                    .is_some_and(GetObjectError::is_no_such_key)
                {
                    return Err(ObjStoreError::NotFound {
                        key: key.to_owned(),
                    });
                }
                return Err(aws_err("GetObject(range)", key, err));
            }
        };
        // Fast-fail on a *declared* overrun before buffering anything.
        let declared = resp.content_length().and_then(|l| u64::try_from(l).ok());
        if let Some(declared) = declared
            && declared > want
        {
            return Err(ObjStoreError::RangeOverrun {
                key: key.to_owned(),
                expected: want,
                got: declared,
            });
        }
        // A correct response is at most `want` bytes (the caller's own span),
        // so pre-reserving it is bounded by the request, not by the endpoint.
        // A declared shorter body reserves only what was declared; an
        // unconvertible capacity (32-bit target) degrades to growth-on-demand.
        let cap = declared.unwrap_or(want).min(want);
        let mut buf = BytesMut::with_capacity(usize::try_from(cap).unwrap_or(0));
        let mut body = resp.body;
        while let Some(chunk) = body
            .try_next()
            .await
            .map_err(|e| aws_err("GetObject(range body)", key, e))?
        {
            let total = buf.len() as u64 + chunk.len() as u64;
            if total > want {
                // Abort the stream: a lying endpoint must not force an
                // object-sized allocation.
                return Err(ObjStoreError::RangeOverrun {
                    key: key.to_owned(),
                    expected: want,
                    got: total,
                });
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf.freeze())
    }

    /// All keys under `key_prefix` (paginated to exhaustion, lexicographic).
    ///
    /// Pagination follows `NextContinuationToken`. A page that reports
    /// `IsTruncated = true` but carries no token cannot be continued and fails
    /// with [`ObjStoreError::ListTruncated`] — returning the partial key set
    /// as success would silently drop keys. (The reverse inconsistency —
    /// a missing/false `IsTruncated` alongside a present token, seen on some
    /// S3-compatible stores — still follows the token.)
    ///
    /// Trust model / memory: the returned `Vec` grows with the number of keys
    /// under the prefix — there is deliberately no cap. The bucket and
    /// endpoint are operator-owned infrastructure configured at deploy time,
    /// not an untrusted input source, and legitimate archives can be huge.
    /// Callers keep listings small by narrowing the prefix (e.g. the per-`dt`
    /// day partitions in s4logs); pointing this at a prefix with tens of
    /// millions of keys costs memory proportional to the key count.
    pub async fn list_keys(&self, key_prefix: &str) -> Result<Vec<String>, ObjStoreError> {
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        let mut seen = std::collections::HashSet::new();
        loop {
            let page = self
                .client
                .list_objects_v2()
                .bucket(&self.bucket)
                .prefix(key_prefix)
                .set_continuation_token(token.take())
                .send()
                .await
                .map_err(|e| aws_err("ListObjectsV2", key_prefix, e))?;
            keys.extend(
                page.contents()
                    .iter()
                    .filter_map(|obj| obj.key().map(str::to_owned)),
            );
            // Loop on the token, not `is_truncated` — S3-compatible stores
            // (MinIO, LocalStack) are inconsistent about the boolean, but a
            // present token always means another page.
            token = page.next_continuation_token().map(str::to_owned);
            // A repeated (or empty) token would loop forever on a faulty
            // endpoint: surface it like an uncontinuable page.
            if let Some(t) = &token
                && (t.is_empty() || !seen.insert(t.clone()))
            {
                return Err(ObjStoreError::ListTruncated {
                    prefix: key_prefix.to_owned(),
                });
            }
            if token.is_none() {
                // No way to continue: a page that still claims truncation
                // would mean silently dropped keys — surface it instead.
                if page.is_truncated() == Some(true) {
                    return Err(ObjStoreError::ListTruncated {
                        prefix: key_prefix.to_owned(),
                    });
                }
                break;
            }
        }
        Ok(keys)
    }

    pub async fn exists(&self, key: &str) -> Result<bool, ObjStoreError> {
        match self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
        {
            Ok(_) => Ok(true),
            Err(err)
                if err
                    .as_service_error()
                    .is_some_and(HeadObjectError::is_not_found) =>
            {
                Ok(false)
            }
            Err(err) => Err(aws_err("HeadObject", key, err)),
        }
    }
}

// HTTP-free tests via aws-smithy-mocks (operation-level interception).
// Live-S3 behavior (real checksums, real pagination) is the dependents' E2E;
// these pin request construction and error mapping for the generic surface.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use aws_sdk_s3::error::ErrorMetadata;
    use aws_sdk_s3::operation::get_object::GetObjectOutput;
    use aws_sdk_s3::operation::head_object::HeadObjectOutput;
    use aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output;
    use aws_sdk_s3::operation::put_object::PutObjectOutput;
    use aws_sdk_s3::types::Object;
    use aws_sdk_s3::types::error::{NoSuchKey, NotFound};
    use aws_smithy_mocks::{RuleMode, mock, mock_client};

    fn store(client: aws_sdk_s3::Client) -> ObjectStore {
        ObjectStore::new(client, "test-bucket", "s4logs")
    }

    #[test]
    fn norm_prefix_trims_and_normalizes() {
        assert_eq!(norm_prefix(""), "");
        assert_eq!(norm_prefix("/"), "");
        assert_eq!(norm_prefix("s4logs"), "s4logs/");
        assert_eq!(norm_prefix("/s4logs/"), "s4logs/");
        assert_eq!(norm_prefix("a/b"), "a/b/");
    }

    #[test]
    fn prefix_is_normalized_on_construction() {
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, []);
        let s = ObjectStore::new(client, "b", "/p/");
        assert_eq!(s.prefix(), "p/");
        assert_eq!(s.bucket(), "b");
        assert_eq!(s.storage_class(), None);
    }

    #[test]
    fn storage_class_accessor_reflects_builder() {
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, []);
        let s =
            ObjectStore::new(client, "b", "p").with_storage_class(Some(StorageClass::GlacierIr));
        assert_eq!(s.storage_class(), Some(&StorageClass::GlacierIr));
        let s = s.with_storage_class(None);
        assert_eq!(s.storage_class(), None);
    }

    #[tokio::test]
    async fn put_bytes_sets_crc32c_and_returns_etag() {
        let rule = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| {
                inp.bucket() == Some("test-bucket")
                    && inp.key() == Some("k/v")
                    && inp.checksum_algorithm() == Some(&ChecksumAlgorithm::Crc32C)
            })
            .then_output(|| PutObjectOutput::builder().e_tag("\"abc123\"").build());
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let etag = store(client)
            .put_bytes("k/v", Bytes::from_static(b"payload"))
            .await
            .unwrap();
        assert_eq!(etag.as_deref(), Some("\"abc123\""));
        assert_eq!(rule.num_calls(), 1);
    }

    #[tokio::test]
    async fn put_bytes_stays_standard_even_when_storage_class_configured() {
        // Manifests/sidecars go through put_bytes directly; the configured
        // class must not leak onto them.
        let rule = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| {
                inp.key() == Some("s4logs/manifest/m.json") && inp.storage_class().is_none()
            })
            .then_output(|| PutObjectOutput::builder().build());
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        store(client)
            .with_storage_class(Some(StorageClass::GlacierIr))
            .put_bytes("s4logs/manifest/m.json", Bytes::from_static(b"{}"))
            .await
            .unwrap();
        assert_eq!(rule.num_calls(), 1);
    }

    #[tokio::test]
    async fn put_data_bytes_applies_configured_storage_class() {
        let rule = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| {
                inp.key() == Some("s4logs/data/d")
                    && inp.storage_class() == Some(&StorageClass::GlacierIr)
                    && inp.checksum_algorithm() == Some(&ChecksumAlgorithm::Crc32C)
            })
            .then_output(|| PutObjectOutput::builder().e_tag("\"e\"").build());
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let etag = store(client)
            .with_storage_class(Some(StorageClass::GlacierIr))
            .put_data_bytes("s4logs/data/d", Bytes::from_static(b"x"))
            .await
            .unwrap();
        assert_eq!(etag.as_deref(), Some("\"e\""));
        assert_eq!(rule.num_calls(), 1);
    }

    #[tokio::test]
    async fn put_data_bytes_omits_header_when_unconfigured() {
        let rule = mock!(aws_sdk_s3::Client::put_object)
            .match_requests(|inp| inp.storage_class().is_none())
            .then_output(|| PutObjectOutput::builder().build());
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        store(client)
            .put_data_bytes("s4logs/data/d", Bytes::from_static(b"x"))
            .await
            .unwrap();
        assert_eq!(rule.num_calls(), 1);
    }

    #[tokio::test]
    async fn get_bytes_collects_body() {
        let rule = mock!(aws_sdk_s3::Client::get_object)
            .match_requests(|inp| inp.key() == Some("k/v"))
            .then_output(|| {
                GetObjectOutput::builder()
                    .body(ByteStream::from_static(b"hello world"))
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let body = store(client).get_bytes("k/v").await.unwrap();
        assert_eq!(body, Bytes::from_static(b"hello world"));
    }

    #[tokio::test]
    async fn get_bytes_no_such_key_maps_to_not_found() {
        let rule = mock!(aws_sdk_s3::Client::get_object)
            .then_error(|| GetObjectError::NoSuchKey(NoSuchKey::builder().build()));
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let err = store(client).get_bytes("missing").await.unwrap_err();
        assert!(
            matches!(err, ObjStoreError::NotFound { ref key } if key == "missing"),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn get_bytes_other_error_maps_to_aws() {
        let rule = mock!(aws_sdk_s3::Client::get_object).then_error(|| {
            GetObjectError::generic(
                ErrorMetadata::builder()
                    .code("AccessDenied")
                    .message("denied")
                    .build(),
            )
        });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let err = store(client).get_bytes("k").await.unwrap_err();
        match err {
            ObjStoreError::Aws { op, key, .. } => {
                assert_eq!(op, "GetObject");
                assert_eq!(key, "k");
            }
            other => panic!("expected Aws, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn get_range_sends_inclusive_range_header() {
        let rule = mock!(aws_sdk_s3::Client::get_object)
            .match_requests(|inp| inp.range() == Some("bytes=10-19"))
            .then_output(|| {
                GetObjectOutput::builder()
                    .body(ByteStream::from_static(b"0123456789"))
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let body = store(client).get_range("k", 10, 20).await.unwrap();
        assert_eq!(body.len(), 10);
        assert_eq!(rule.num_calls(), 1);
    }

    #[tokio::test]
    async fn get_range_oversized_body_is_range_overrun() {
        // A hostile/broken endpoint ignores `Range: bytes=0-9` and streams a
        // 100-byte body. The read must abort with a typed error instead of
        // collecting (and returning) the whole thing.
        let rule = mock!(aws_sdk_s3::Client::get_object)
            .match_requests(|inp| inp.range() == Some("bytes=0-9"))
            .then_output(|| {
                GetObjectOutput::builder()
                    .body(ByteStream::from_static(&[0u8; 100]))
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let err = store(client).get_range("k", 0, 10).await.unwrap_err();
        match err {
            ObjStoreError::RangeOverrun { key, expected, got } => {
                assert_eq!(key, "k");
                assert_eq!(expected, 10);
                assert!(got > 10, "got must reflect the overrun, was {got}");
            }
            other => panic!("expected RangeOverrun, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn get_range_declared_overrun_rejected_from_content_length() {
        // The response *declares* the overrun in Content-Length; it must be
        // rejected before any body byte is buffered (got = declared length).
        let rule = mock!(aws_sdk_s3::Client::get_object)
            .match_requests(|inp| inp.range() == Some("bytes=0-9"))
            .then_output(|| {
                GetObjectOutput::builder()
                    .content_length(1_000_000)
                    .body(ByteStream::from_static(b"0123456789"))
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let err = store(client).get_range("k", 0, 10).await.unwrap_err();
        match err {
            ObjStoreError::RangeOverrun { expected, got, .. } => {
                assert_eq!(expected, 10);
                assert_eq!(got, 1_000_000, "declared Content-Length is the evidence");
            }
            other => panic!("expected RangeOverrun, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn get_range_overrun_detected_with_nonzero_start() {
        // The span length is end - start, NOT a function of end alone: for
        // 10..20 an 11-byte body is one over. Pins the `want` arithmetic
        // (an end+start slip would make want=30 and accept this body).
        let rule = mock!(aws_sdk_s3::Client::get_object)
            .match_requests(|inp| inp.range() == Some("bytes=10-19"))
            .then_output(|| {
                GetObjectOutput::builder()
                    .body(ByteStream::from_static(&[0u8; 11]))
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let err = store(client).get_range("k", 10, 20).await.unwrap_err();
        match err {
            ObjStoreError::RangeOverrun { expected, got, .. } => {
                assert_eq!(expected, 10);
                assert_eq!(got, 11);
            }
            other => panic!("expected RangeOverrun, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn get_range_exactly_declared_and_sized_body_is_accepted() {
        // Boundary: a body of EXACTLY the requested length — with the
        // Content-Length declaring exactly that — is the correct case and
        // must never be flagged as overrun (both the declared check and the
        // streaming check are strict `>`).
        let rule = mock!(aws_sdk_s3::Client::get_object)
            .match_requests(|inp| inp.range() == Some("bytes=10-19"))
            .then_output(|| {
                GetObjectOutput::builder()
                    .content_length(10)
                    .body(ByteStream::from_static(b"0123456789"))
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let body = store(client).get_range("k", 10, 20).await.unwrap();
        assert_eq!(body, Bytes::from_static(b"0123456789"));
    }

    #[tokio::test]
    async fn get_range_short_tail_is_returned_as_is() {
        // S3 legitimately clamps a range whose end exceeds the object size and
        // returns the shorter tail; that stays a success here — callers that
        // need the exact span validate the length themselves (see method doc).
        let rule = mock!(aws_sdk_s3::Client::get_object)
            .match_requests(|inp| inp.range() == Some("bytes=0-99"))
            .then_output(|| {
                GetObjectOutput::builder()
                    .body(ByteStream::from_static(b"0123456789"))
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let body = store(client).get_range("k", 0, 100).await.unwrap();
        assert_eq!(body, Bytes::from_static(b"0123456789"));
    }

    #[tokio::test]
    async fn get_range_empty_span_skips_the_request() {
        // Unmatchable rule: any GetObject call would panic the mock harness.
        let rule = mock!(aws_sdk_s3::Client::get_object)
            .match_requests(|_| false)
            .then_output(|| GetObjectOutput::builder().build());
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let s = store(client);
        assert!(s.get_range("k", 5, 5).await.unwrap().is_empty());
        assert!(s.get_range("k", 7, 5).await.unwrap().is_empty());
        assert_eq!(rule.num_calls(), 0);
    }

    #[tokio::test]
    async fn list_keys_paginates_to_exhaustion() {
        let page1 = mock!(aws_sdk_s3::Client::list_objects_v2)
            .match_requests(|inp| {
                inp.prefix() == Some("s4logs/data/") && inp.continuation_token().is_none()
            })
            .then_output(|| {
                ListObjectsV2Output::builder()
                    .contents(Object::builder().key("s4logs/data/a").build())
                    .contents(Object::builder().key("s4logs/data/b").build())
                    .is_truncated(true)
                    .next_continuation_token("tok-1")
                    .build()
            });
        let page2 = mock!(aws_sdk_s3::Client::list_objects_v2)
            .match_requests(|inp| inp.continuation_token() == Some("tok-1"))
            .then_output(|| {
                ListObjectsV2Output::builder()
                    .contents(Object::builder().key("s4logs/data/c").build())
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, [&page1, &page2]);
        let keys = store(client).list_keys("s4logs/data/").await.unwrap();
        assert_eq!(
            keys,
            vec!["s4logs/data/a", "s4logs/data/b", "s4logs/data/c"]
        );
    }

    #[tokio::test]
    async fn list_keys_truncated_page_without_token_is_typed_error() {
        // IsTruncated=true with no NextContinuationToken: the listing cannot
        // be continued — partial keys must not be returned as success.
        let rule = mock!(aws_sdk_s3::Client::list_objects_v2).then_output(|| {
            ListObjectsV2Output::builder()
                .contents(Object::builder().key("s4logs/data/a").build())
                .is_truncated(true)
                .build()
        });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let err = store(client).list_keys("s4logs/data/").await.unwrap_err();
        assert!(
            matches!(err, ObjStoreError::ListTruncated { ref prefix } if prefix == "s4logs/data/"),
            "expected ListTruncated, got {err:?}"
        );
    }

    #[tokio::test]
    async fn list_keys_repeated_token_is_typed_error() {
        // A cycling continuation token must not loop forever.
        let rule = mock!(aws_sdk_s3::Client::list_objects_v2).then_output(|| {
            ListObjectsV2Output::builder()
                .contents(Object::builder().key("s4logs/data/a").build())
                .is_truncated(true)
                .next_continuation_token("same")
                .build()
        });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let err = store(client).list_keys("s4logs/data/").await.unwrap_err();
        assert!(
            matches!(err, ObjStoreError::ListTruncated { .. }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn exists_maps_head_object() {
        let found = mock!(aws_sdk_s3::Client::head_object)
            .match_requests(|inp| inp.key() == Some("present"))
            .then_output(|| HeadObjectOutput::builder().build());
        let missing = mock!(aws_sdk_s3::Client::head_object)
            .match_requests(|inp| inp.key() == Some("absent"))
            .then_error(|| HeadObjectError::NotFound(NotFound::builder().build()));
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&found, &missing]);
        let s = store(client);
        assert!(s.exists("present").await.unwrap());
        assert!(!s.exists("absent").await.unwrap());
    }

    #[tokio::test]
    async fn exists_surfaces_non_not_found_errors() {
        // Only a genuine 404 means "doesn't exist"; anything else (here an
        // AccessDenied) must surface as an error — reporting it as `false`
        // would let a permissions problem masquerade as a missing object.
        let rule = mock!(aws_sdk_s3::Client::head_object).then_error(|| {
            HeadObjectError::generic(
                ErrorMetadata::builder()
                    .code("AccessDenied")
                    .message("denied")
                    .build(),
            )
        });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&rule]);
        let err = store(client).exists("k").await.unwrap_err();
        match err {
            ObjStoreError::Aws { op, key, .. } => {
                assert_eq!(op, "HeadObject");
                assert_eq!(key, "k");
            }
            other => panic!("expected Aws, got {other:?}"),
        }
    }
}
