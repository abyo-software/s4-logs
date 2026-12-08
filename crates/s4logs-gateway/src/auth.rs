//! Opt-in SigV4 verification of incoming requests (DESIGN.md §11.2).
//!
//! Static credential keyring: the `Authorization: AWS4-HMAC-SHA256` header
//! is decomposed, the access key id in its credential scope selects one
//! operator-configured [`Keyring`] entry, the canonical request is rebuilt
//! from the request actually received (method, path, query, the headers the
//! client signed, payload hash), the signing key is derived for whatever
//! region/service the client put in its credential scope (scope enforcement
//! is the access-key match), and the signature is compared in constant time
//! (`hmac::Mac::verify_slice`).
//!
//! # Session tokens — honest scope
//!
//! The gateway **cannot validate IAM/STS-issued temporary credentials
//! offline** — that would require calling AWS. What
//! [`KeyEntry::session_token`] supports is an *operator-configured
//! credential triple* (access key id, secret, session token) distributed to
//! clients out of band. Verification rules:
//!
//! - **(a)** if the configured entry HAS a `session_token`, the request must
//!   carry exactly one `x-amz-security-token` header, its value must equal
//!   the configured token (constant-time compare, see below), and the header
//!   must be listed in `SignedHeaders` so the signature covers it.
//! - **(b)** if the configured entry has NO token, a request carrying
//!   `x-amz-security-token` (any value, even non-UTF-8) is rejected — mixing
//!   an unknown token with a static key is suspicious, and the
//!   canonical-request reconstruction never silently includes or excludes
//!   headers the client did not sign.
//!
//! # Unknown key ids, error uniformity and timing
//!
//! Whether an access key id exists in the keyring is not observable from the
//! response: an unknown id is verified against a fixed dummy entry through
//! the identical pipeline (token rules, canonicalization, full HMAC chain),
//! and every key-dependent failure — unknown id, wrong signature, any
//! session-token rule violation — collapses into the single
//! `Invalid("signature mismatch")`. The dummy secret is public source code,
//! so a signature that verifies against it is still rejected: the keyring
//! lookup result (`known`), not the dummy comparison, is the gate.
//! Key-independent structural failures (missing/malformed headers, malformed
//! credential scope, clock skew) keep distinct messages — they reveal
//! nothing about configured keys. Session-token equality maps both sides
//! through HMAC-SHA256 under a fixed key and compares the 32-byte tags with
//! the `subtle`-backed [`Mac::verify_slice`] — constant time in the token
//! contents, and the fixed-width tag hides token length differences.
//!
//! Accepted payload hashes: the literal SHA-256 of the body, and
//! `UNSIGNED-PAYLOAD` (`x-amz-content-sha256` header). Clock skew: the
//! `x-amz-date` must be within ±15 minutes of server time.
//!
//! Failure mapping (done by the HTTP layer in `handlers`): missing
//! `Authorization` → 403 `MissingAuthenticationTokenException`; everything
//! else → 403 `InvalidSignatureException`. `/health`, `/ready` and
//! `/metrics` are exempt.
//!
//! Implementation note: HMAC-SHA256/SHA-256 come from the RustCrypto `hmac` /
//! `sha2` crates — deliberately *not* a full SigV4 crate; the official
//! `aws-sigv4` signer appears only as a dev-dependency to generate
//! known-answer requests for the verifier tests.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// `GatewayConfig::auth` — default [`AuthMode::None`] (P1-compatible).
#[derive(Debug, Clone, Default)]
pub enum AuthMode {
    /// No verification; deploy behind TLS + a network boundary.
    #[default]
    None,
    /// Verify every API request against the operator-configured [`Keyring`].
    SigV4 { keyring: Keyring },
}

impl AuthMode {
    /// Single static credential pair — equivalent to the pre-keyring
    /// `AuthMode::SigV4 { access_key, secret_key }` (CLI
    /// `--auth-access-key`/`--auth-secret`).
    pub fn sigv4_single(access_key: impl Into<String>, secret_key: impl Into<String>) -> Self {
        Self::SigV4 {
            keyring: Keyring::single(access_key, secret_key),
        }
    }
}

/// One operator-configured credential entry (module docs: session-token
/// rules (a)/(b); this is *not* an IAM/STS credential — no online
/// validation happens).
#[derive(Clone)]
pub struct KeyEntry {
    pub secret_access_key: String,
    /// When set, requests for this key must carry a matching, signed
    /// `x-amz-security-token` header (rule (a)); when unset, any request
    /// carrying that header is rejected (rule (b)).
    pub session_token: Option<String>,
}

/// Redacted — a `Debug`-formatted `GatewayConfig` must never print secrets.
impl fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyEntry")
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Ordered (id-sorted, deterministic) map `access_key_id` → [`KeyEntry`].
///
/// Built by the CLI from either the legacy single pair
/// ([`Keyring::single`]) or a TOML file ([`Keyring::from_toml_file`]):
///
/// ```toml
/// [[key]]
/// access_key_id = "AKIAEXAMPLE"
/// secret_access_key = "..."
///
/// [[key]]
/// access_key_id = "ASIAEXAMPLE"
/// secret_access_key = "..."
/// session_token = "..."   # optional — module docs, rules (a)/(b)
/// ```
///
/// Unknown TOML fields are rejected (`deny_unknown_fields`): a typo like
/// `session_tokn` would otherwise silently demote a token-bearing entry to a
/// static key, *weakening* what the operator configured.
#[derive(Clone, Default)]
pub struct Keyring {
    keys: BTreeMap<String, KeyEntry>,
}

/// Key ids only — a `Debug`-formatted config must never print secrets.
impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field("access_key_ids", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Keyring construction failure (typed — the CLI maps these to usage
/// errors).
#[derive(Debug, Error)]
pub enum KeyringError {
    #[error("keyring file {path:?} unreadable")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("keyring TOML parse failed: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("keyring has no [[key]] entries")]
    Empty,
    #[error("duplicate access_key_id {0:?} in keyring")]
    DuplicateKeyId(String),
    #[error("keyring entry {index}: {field} must be non-empty (and not only whitespace)")]
    EmptyField {
        /// 1-based position of the offending entry.
        index: usize,
        field: &'static str,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyringFile {
    #[serde(default, rename = "key")]
    keys: Vec<KeyringFileEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyringFileEntry {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    session_token: Option<String>,
}

impl Keyring {
    /// Single static pair, no session token — the legacy
    /// `--auth-access-key`/`--auth-secret` shape. Not validated here (the
    /// constructor is infallible); the gateway's serve entry points call
    /// [`Keyring::validate`] and refuse to start on blank credentials.
    pub fn single(access_key_id: impl Into<String>, secret_access_key: impl Into<String>) -> Self {
        Self {
            keys: BTreeMap::from([(
                access_key_id.into(),
                KeyEntry {
                    secret_access_key: secret_access_key.into(),
                    session_token: None,
                },
            )]),
        }
    }

    /// Build from explicit entries, validating: at least one entry, unique
    /// ids, non-empty id/secret/token strings.
    pub fn from_entries(
        entries: impl IntoIterator<Item = (String, KeyEntry)>,
    ) -> Result<Self, KeyringError> {
        let mut keys = BTreeMap::new();
        for (index, (id, entry)) in entries.into_iter().enumerate() {
            check_entry(index + 1, &id, &entry)?;
            if keys.insert(id.clone(), entry).is_some() {
                return Err(KeyringError::DuplicateKeyId(id));
            }
        }
        if keys.is_empty() {
            return Err(KeyringError::Empty);
        }
        Ok(Self { keys })
    }

    /// Parse `[[key]]` TOML (see type docs for the schema) and validate as
    /// in [`Keyring::from_entries`].
    pub fn from_toml_str(toml: &str) -> Result<Self, KeyringError> {
        let file: KeyringFile = toml::from_str(toml)?;
        Self::from_entries(file.keys.into_iter().map(|k| {
            (
                k.access_key_id,
                KeyEntry {
                    secret_access_key: k.secret_access_key,
                    session_token: k.session_token,
                },
            )
        }))
    }

    /// Read + parse a keyring TOML file (the CLI calls this with
    /// `--auth-keyring <path>`). If the file's unix mode has group/other
    /// read bits a `tracing` warning is emitted — secrets should be
    /// `chmod 600` — but loading does not fail hard.
    pub fn from_toml_file(path: &Path) -> Result<Self, KeyringError> {
        let text = std::fs::read_to_string(path).map_err(|source| KeyringError::Io {
            path: path.to_owned(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(path) {
                let mode = meta.permissions().mode();
                if mode_is_group_or_other_readable(mode) {
                    tracing::warn!(
                        path = %path.display(),
                        mode = format!("{:04o}", mode & 0o7777),
                        "keyring file is readable by group/other; chmod 600 recommended"
                    );
                }
            }
        }
        Self::from_toml_str(&text)
    }

    /// Re-check the invariants [`Keyring::from_entries`] enforces: at least
    /// one entry and no empty / whitespace-only id, secret or token. Needed
    /// for keyrings built with the infallible [`Keyring::single`].
    pub fn validate(&self) -> Result<(), KeyringError> {
        if self.keys.is_empty() {
            return Err(KeyringError::Empty);
        }
        for (index, (id, entry)) in self.keys.iter().enumerate() {
            check_entry(index + 1, id, entry)?;
        }
        Ok(())
    }

    pub fn get(&self, access_key_id: &str) -> Option<&KeyEntry> {
        self.keys.get(access_key_id)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Reject empty or whitespace-only id / secret / session token (an empty
/// secret yields a predictable signing key).
fn check_entry(index: usize, id: &str, entry: &KeyEntry) -> Result<(), KeyringError> {
    let empty = |field| KeyringError::EmptyField { index, field };
    if id.trim().is_empty() {
        return Err(empty("access_key_id"));
    }
    if entry.secret_access_key.trim().is_empty() {
        return Err(empty("secret_access_key"));
    }
    if entry
        .session_token
        .as_deref()
        .is_some_and(|t| t.trim().is_empty())
    {
        return Err(empty("session_token"));
    }
    Ok(())
}

/// Unix mode has group- or other-read bits set (0o044).
#[cfg(unix)]
fn mode_is_group_or_other_readable(mode: u32) -> bool {
    mode & 0o044 != 0
}

/// Maximum tolerated |server time − x-amz-date|.
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(15 * 60);

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
const TOKEN_HEADER: &str = "x-amz-security-token";
/// Secret for the unknown-key-id dummy verification (module docs). Public
/// source code — a signature that verifies against it is still rejected via
/// the `known` flag in [`verify`]; this only equalizes the work performed.
const DUMMY_SECRET: &str = "s4logs-dummy-secret-for-unknown-key-ids";

/// Verification failure, mapped to the wire by `handlers`.
#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    /// No `Authorization` header at all.
    MissingToken,
    /// Anything else — the reason goes to the response message and the
    /// access log, never the signature internals.
    Invalid(&'static str),
}

/// The signature-relevant view of one received request. `query` is the raw
/// (still percent-encoded) query string; `body` the full payload.
///
/// `pub` (not `pub(crate)`) so the bolero fuzz target in `tests/` can drive
/// [`verify`] with adversarial requests; not part of the supported API.
#[doc(hidden)]
pub struct RequestView<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
}

/// Verify one request against the configured keyring.
///
/// `pub` + `#[doc(hidden)]` for the fuzz target only — see [`RequestView`].
#[doc(hidden)]
pub fn verify(keyring: &Keyring, req: &RequestView<'_>, now: SystemTime) -> Result<(), AuthError> {
    let authorization = req
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(AuthError::MissingToken)?;
    let parsed = parse_authorization(authorization)?;

    let amz_date = req
        .headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .ok_or(AuthError::Invalid("missing x-amz-date header"))?;
    let request_time =
        parse_amz_date(amz_date).ok_or(AuthError::Invalid("malformed x-amz-date"))?;
    let skew = match now.duration_since(request_time) {
        Ok(behind) => behind,
        Err(ahead) => ahead.duration(),
    };
    if skew > MAX_CLOCK_SKEW {
        return Err(AuthError::Invalid("request time too skewed (±15 min)"));
    }
    if parsed.scope_date != &amz_date[..8] {
        return Err(AuthError::Invalid("credential scope date mismatch"));
    }

    // Keyring lookup. Unknown id → fixed dummy entry: the identical
    // token-rule + canonicalization + HMAC-chain work runs and the error is
    // byte-identical to a wrong signature, so neither the response nor (to
    // first order) the timing reveals whether the id exists. `known` is the
    // real gate — the dummy secret is public source, so even a signature
    // that verifies against it must be rejected.
    static DUMMY_ENTRY: LazyLock<KeyEntry> = LazyLock::new(|| KeyEntry {
        secret_access_key: DUMMY_SECRET.to_owned(),
        session_token: None,
    });
    let (entry, known) = match keyring.get(parsed.access_key) {
        Some(entry) => (entry, true),
        None => (&*DUMMY_ENTRY, false),
    };

    // Session-token rules (a)/(b) — evaluated but NOT short-circuited, so a
    // token failure performs the same signature work as a token success.
    let token_ok = token_rules_ok(entry, req.headers, &parsed.signed_headers);

    let canonical = canonical_request(req, &parsed.signed_headers)?;
    let string_to_sign = format!(
        "{ALGORITHM}\n{amz_date}\n{}/{}/{}/aws4_request\n{}",
        parsed.scope_date,
        parsed.scope_region,
        parsed.scope_service,
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    // Signing key derived for the region/service the client chose — accepted
    // as-is (static keyring; scope enforcement is the access-key match).
    let mut key = hmac256(
        format!("AWS4{}", entry.secret_access_key).as_bytes(),
        parsed.scope_date.as_bytes(),
    );
    for part in [parsed.scope_region, parsed.scope_service, "aws4_request"] {
        key = hmac256(&key, part.as_bytes());
    }
    let provided =
        hex::decode(parsed.signature).map_err(|_| AuthError::Invalid("malformed signature"))?;
    let mut mac = mac256(&key);
    mac.update(string_to_sign.as_bytes());
    // Constant-time comparison via the `subtle`-backed MAC verifier.
    let signature_ok = mac.verify_slice(&provided).is_ok();
    if known && token_ok && signature_ok {
        Ok(())
    } else {
        // Unified verdict for every key-dependent failure (module docs).
        Err(AuthError::Invalid("signature mismatch"))
    }
}

/// Session-token rules (a)/(b) from the module docs. Returns a bool so the
/// caller folds it into the uniform "signature mismatch" verdict without
/// skipping the signature work.
fn token_rules_ok(entry: &KeyEntry, headers: &HeaderMap, signed_headers: &[String]) -> bool {
    let mut values = headers.get_all(TOKEN_HEADER).iter();
    let first = values.next();
    let duplicated = values.next().is_some();
    match (&entry.session_token, first) {
        // No token configured, none sent: plain static-key verification.
        (None, None) => true,
        // Rule (b): static key + any token header (even non-UTF-8). Burn the
        // same token HMAC a token-bearing entry would (black_box so the
        // padding cannot be optimized out), so whether the key id resolves
        // to a token entry (or exists at all — the dummy entry has no token)
        // is not distinguishable by the work done on this path.
        (None, Some(value)) => {
            std::hint::black_box(
                value
                    .to_str()
                    .is_ok_and(|provided| constant_time_token_eq(DUMMY_SECRET, provided)),
            );
            false
        }
        // Rule (a): configured token absent from the request.
        (Some(_), None) => false,
        (Some(configured), Some(value)) => {
            // Evaluate every component eagerly — no short-circuit — so a
            // duplicated or unsigned token header does the same token-HMAC
            // work as the happy path (mirrors the rule-(b) padding above).
            let not_duplicated = !duplicated;
            let signed = signed_headers.iter().any(|h| h == TOKEN_HEADER);
            let token_matches = std::hint::black_box(
                value
                    .to_str()
                    .is_ok_and(|provided| constant_time_token_eq(configured, provided)),
            );
            not_duplicated & signed & token_matches
        }
    }
}

/// Constant-time string equality: both sides are mapped through HMAC-SHA256
/// under a fixed key and the 32-byte tags are compared with the
/// `subtle`-backed [`Mac::verify_slice`]. The fixed-width tag also hides
/// length differences between the two tokens. (No direct `subtle`
/// dependency needed — `hmac` already provides the constant-time verifier.)
fn constant_time_token_eq(configured: &str, provided: &str) -> bool {
    const EQ_KEY: &[u8] = b"s4logs-session-token-eq";
    let expected = hmac256(EQ_KEY, configured.as_bytes());
    let mut mac = mac256(EQ_KEY);
    mac.update(provided.as_bytes());
    mac.verify_slice(&expected).is_ok()
}

struct ParsedAuthorization<'a> {
    access_key: &'a str,
    scope_date: &'a str,
    scope_region: &'a str,
    scope_service: &'a str,
    /// Lowercased, sorted, deduped — SigV4 requires sorted signed headers,
    /// so re-sorting cannot diverge from a conforming signer.
    signed_headers: Vec<String>,
    signature: &'a str,
}

fn parse_authorization(header: &str) -> Result<ParsedAuthorization<'_>, AuthError> {
    let rest = header
        .strip_prefix(ALGORITHM)
        .ok_or(AuthError::Invalid("unsupported authorization algorithm"))?;
    let (mut credential, mut signed_headers, mut signature) = (None, None, None);
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            credential = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed_headers = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            signature = Some(v);
        }
    }
    let credential = credential.ok_or(AuthError::Invalid("authorization missing Credential"))?;
    let signed_headers =
        signed_headers.ok_or(AuthError::Invalid("authorization missing SignedHeaders"))?;
    let signature = signature.ok_or(AuthError::Invalid("authorization missing Signature"))?;

    let scope: Vec<&str> = credential.split('/').collect();
    let [
        access_key,
        scope_date,
        scope_region,
        scope_service,
        terminal,
    ] = scope[..]
    else {
        return Err(AuthError::Invalid("malformed credential scope"));
    };
    if terminal != "aws4_request" {
        return Err(AuthError::Invalid("malformed credential scope"));
    }
    let mut signed_headers: Vec<String> = signed_headers
        .split(';')
        .filter(|h| !h.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    signed_headers.sort();
    signed_headers.dedup();
    if signed_headers.is_empty() {
        return Err(AuthError::Invalid("empty SignedHeaders"));
    }
    Ok(ParsedAuthorization {
        access_key,
        scope_date,
        scope_region,
        scope_service,
        signed_headers,
        signature,
    })
}

/// Rebuild the SigV4 canonical request from what was actually received.
///
/// Canonical headers are built *generically* from the `SignedHeaders` list —
/// whatever the client signed (including `x-amz-security-token`) is included
/// with its received value; headers the client did not sign are never
/// included. The session-token rules in [`token_rules_ok`] sit on top of
/// this: they force the token header to be signed (rule (a)) or absent
/// (rule (b)), so the reconstruction never has to guess.
fn canonical_request(
    req: &RequestView<'_>,
    signed_headers: &[String],
) -> Result<String, AuthError> {
    let canonical_uri = if req.path.is_empty() { "/" } else { req.path };

    // Already-encoded pairs as sent, sorted by (name, value) — clients send
    // the encoding they signed with.
    let mut pairs: Vec<(&str, &str)> = req
        .query
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect();
    pairs.sort_unstable();
    let canonical_query = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut canonical_headers = String::new();
    for name in signed_headers {
        let mut values = req.headers.get_all(name.as_str()).iter().peekable();
        if values.peek().is_none() {
            return Err(AuthError::Invalid("signed header absent from request"));
        }
        let joined = values
            .map(|v| {
                v.to_str()
                    .map(normalize_header_value)
                    .map_err(|_| AuthError::Invalid("signed header is not valid UTF-8"))
            })
            .collect::<Result<Vec<_>, _>>()?
            .join(",");
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&joined);
        canonical_headers.push('\n');
    }

    let payload_hash = match req
        .headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
    {
        Some(UNSIGNED_PAYLOAD) => UNSIGNED_PAYLOAD.to_owned(),
        // Header absent (CW Logs style) or a literal hash: always hash the
        // body we received, so a tampered payload breaks verification even
        // if the attacker keeps the original header value.
        _ => hex::encode(Sha256::digest(req.body)),
    };

    Ok(format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{}\n{payload_hash}",
        req.method,
        signed_headers.join(";")
    ))
}

/// Trim and collapse runs of spaces/tabs (SigV4 header canonicalization).
fn normalize_header_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut in_space = false;
    for c in value.trim().chars() {
        if c == ' ' || c == '\t' {
            if !in_space {
                out.push(' ');
            }
            in_space = true;
        } else {
            out.push(c);
            in_space = false;
        }
    }
    out
}

fn mac256(key: &[u8]) -> HmacSha256 {
    // HMAC accepts keys of any length; `InvalidLength` is unreachable.
    #[allow(clippy::expect_used)]
    HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key length")
}

fn hmac256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = mac256(key);
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Parse `YYYYMMDD'T'HHMMSS'Z'` into a `SystemTime` (no chrono dependency —
/// Howard Hinnant's days-from-civil algorithm).
fn parse_amz_date(s: &str) -> Option<SystemTime> {
    let b = s.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> { s.get(range)?.parse::<i64>().ok() };
    let (y, m, d) = (num(0..4)?, num(4..6)?, num(6..8)?);
    let (hh, mm, ss) = (num(9..11)?, num(11..13)?, num(13..15)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let days = days_from_civil(y, m, d);
    let secs = days.checked_mul(86_400)? + hh * 3_600 + mm * 60 + ss;
    if secs < 0 {
        return None;
    }
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs as u64))
}

/// Days since 1970-01-01 for a proleptic Gregorian civil date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    // Official AWS SigV4 documentation example (IAM ListUsers,
    // 2015-08-30T12:36:00Z): independently published known-answer vector.
    const AKID: &str = "AKIDEXAMPLE";
    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    const DOC_SIGNATURE: &str = "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7";
    const TOKEN: &str = "IQoJb3JpZ2luX2VjEXAMPLESESSIONTOKEN/abc+def=";

    fn doc_headers(signature: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            "content-type",
            HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
        );
        h.insert("host", HeaderValue::from_static("iam.amazonaws.com"));
        h.insert("x-amz-date", HeaderValue::from_static("20150830T123600Z"));
        h.insert(
            "authorization",
            HeaderValue::from_str(&format!(
                "AWS4-HMAC-SHA256 Credential={AKID}/20150830/us-east-1/iam/aws4_request, \
                 SignedHeaders=content-type;host;x-amz-date, Signature={signature}"
            ))
            .unwrap(),
        );
        h
    }

    fn doc_now() -> SystemTime {
        parse_amz_date("20150830T123600Z").unwrap()
    }

    fn doc_view<'a>(headers: &'a HeaderMap, query: &'a str) -> RequestView<'a> {
        RequestView {
            method: "GET",
            path: "/",
            query: Some(query),
            headers,
            body: b"",
        }
    }

    fn doc_keyring() -> Keyring {
        Keyring::single(AKID, SECRET)
    }

    fn entry(secret: &str, token: Option<&str>) -> KeyEntry {
        KeyEntry {
            secret_access_key: secret.to_owned(),
            session_token: token.map(str::to_owned),
        }
    }

    fn keyring_of(entries: &[(&str, &str, Option<&str>)]) -> Keyring {
        Keyring::from_entries(
            entries
                .iter()
                .map(|(id, sk, tok)| ((*id).to_owned(), entry(sk, *tok))),
        )
        .unwrap()
    }

    fn doc_verify(headers: &HeaderMap, now: SystemTime) -> Result<(), AuthError> {
        verify(
            &doc_keyring(),
            &doc_view(headers, "Action=ListUsers&Version=2010-05-08"),
            now,
        )
    }

    // ------------------------------------------------- hand-signing helper

    /// Sign with the same primitives the verifier uses — for vectors the
    /// official signer cannot produce (dummy-secret, unsigned-token,
    /// token-mismatch). The doc known-answer vector above and the
    /// `aws-sigv4`-signed integration tests anchor against references.
    fn hand_sign_authorization(
        access_key: &str,
        secret: &str,
        view: &RequestView<'_>,
        amz_date: &str,
        signed_headers: &[&str],
    ) -> String {
        let sh: Vec<String> = signed_headers.iter().map(|s| (*s).to_owned()).collect();
        let canonical = canonical_request(view, &sh).unwrap();
        let scope_date = &amz_date[..8];
        let string_to_sign = format!(
            "{ALGORITHM}\n{amz_date}\n{scope_date}/us-east-1/iam/aws4_request\n{}",
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
        let mut key = hmac256(format!("AWS4{secret}").as_bytes(), scope_date.as_bytes());
        for part in ["us-east-1", "iam", "aws4_request"] {
            key = hmac256(&key, part.as_bytes());
        }
        format!(
            "{ALGORITHM} Credential={access_key}/{scope_date}/us-east-1/iam/aws4_request, \
             SignedHeaders={}, Signature={}",
            signed_headers.join(";"),
            hex::encode(hmac256(&key, string_to_sign.as_bytes()))
        )
    }

    /// `GET /` headers hand-signed as `access_key`/`secret`, optionally
    /// carrying `x-amz-security-token` (and optionally signing it).
    fn hand_signed_headers(
        access_key: &str,
        secret: &str,
        token_header: Option<&str>,
        sign_token: bool,
    ) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("iam.amazonaws.com"));
        h.insert("x-amz-date", HeaderValue::from_static("20150830T123600Z"));
        if let Some(t) = token_header {
            h.insert(TOKEN_HEADER, HeaderValue::from_str(t).unwrap());
        }
        let mut signed = vec!["host", "x-amz-date"];
        if sign_token {
            signed.push(TOKEN_HEADER);
        }
        signed.sort_unstable();
        let auth = {
            let view = RequestView {
                method: "GET",
                path: "/",
                query: None,
                headers: &h,
                body: b"",
            };
            hand_sign_authorization(access_key, secret, &view, "20150830T123600Z", &signed)
        };
        h.insert("authorization", HeaderValue::from_str(&auth).unwrap());
        h
    }

    fn verify_hand(keyring: &Keyring, headers: &HeaderMap) -> Result<(), AuthError> {
        verify(
            keyring,
            &RequestView {
                method: "GET",
                path: "/",
                query: None,
                headers,
                body: b"",
            },
            doc_now(),
        )
    }

    const MISMATCH: Result<(), AuthError> = Err(AuthError::Invalid("signature mismatch"));

    // -------------------------------------------------- existing behaviors

    #[test]
    fn aws_docs_known_answer_vector_verifies() {
        doc_verify(&doc_headers(DOC_SIGNATURE), doc_now()).unwrap();
    }

    #[test]
    fn hand_signer_round_trips() {
        // Guards the hand-signing helper itself: what it signs, we accept.
        let headers = hand_signed_headers(AKID, SECRET, None, false);
        verify_hand(&doc_keyring(), &headers).unwrap();
    }

    #[test]
    fn tampered_signature_rejected() {
        let mut bad = DOC_SIGNATURE.to_owned();
        bad.replace_range(..1, "6");
        assert_eq!(doc_verify(&doc_headers(&bad), doc_now()), MISMATCH);
    }

    #[test]
    fn tampered_query_rejected() {
        let headers = doc_headers(DOC_SIGNATURE);
        let res = verify(
            &doc_keyring(),
            &doc_view(&headers, "Action=DeleteUsers&Version=2010-05-08"),
            doc_now(),
        );
        assert_eq!(res, MISMATCH);
    }

    #[test]
    fn skewed_clock_rejected_and_boundary_accepted() {
        let headers = doc_headers(DOC_SIGNATURE);
        let res = doc_verify(&headers, doc_now() + Duration::from_secs(16 * 60));
        assert_eq!(
            res,
            Err(AuthError::Invalid("request time too skewed (±15 min)"))
        );
        let res = doc_verify(&headers, doc_now() - Duration::from_secs(16 * 60));
        assert_eq!(
            res,
            Err(AuthError::Invalid("request time too skewed (±15 min)"))
        );
        // 14 minutes off in either direction is fine.
        doc_verify(&headers, doc_now() + Duration::from_secs(14 * 60)).unwrap();
        doc_verify(&headers, doc_now() - Duration::from_secs(14 * 60)).unwrap();
    }

    #[test]
    fn missing_authorization_is_missing_token() {
        let mut headers = doc_headers(DOC_SIGNATURE);
        headers.remove("authorization");
        assert_eq!(
            doc_verify(&headers, doc_now()),
            Err(AuthError::MissingToken)
        );
    }

    #[test]
    fn amz_date_parses_known_epochs() {
        assert_eq!(
            parse_amz_date("19700101T000000Z").unwrap(),
            SystemTime::UNIX_EPOCH
        );
        assert_eq!(
            parse_amz_date("20150830T123600Z")
                .unwrap()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            1_440_938_160
        );
        assert!(parse_amz_date("2015-08-30T12:36:00Z").is_none());
        assert!(parse_amz_date("20151330T123600Z").is_none());
    }

    #[test]
    fn header_value_normalization_collapses_spaces() {
        assert_eq!(normalize_header_value("  a   b\t c  "), "a b c");
    }

    // ------------------------------------------------------------ keyring

    #[test]
    fn multi_key_lookup_selects_matching_entry() {
        let keyring = keyring_of(&[("AKIDOTHER", "other-secret", None), (AKID, SECRET, None)]);
        // Doc vector still verifies with a second key present…
        verify(
            &keyring,
            &doc_view(
                &doc_headers(DOC_SIGNATURE),
                "Action=ListUsers&Version=2010-05-08",
            ),
            doc_now(),
        )
        .unwrap();
        // …and the second key verifies its own signature.
        let headers = hand_signed_headers("AKIDOTHER", "other-secret", None, false);
        verify_hand(&keyring, &headers).unwrap();
    }

    #[test]
    fn unknown_key_id_error_identical_to_bad_signature() {
        // Same request, keyring without the id: exact same error as a wrong
        // signature — key existence must not be observable.
        let keyring = keyring_of(&[("AKIDOTHER", SECRET, None)]);
        let res = verify(
            &keyring,
            &doc_view(
                &doc_headers(DOC_SIGNATURE),
                "Action=ListUsers&Version=2010-05-08",
            ),
            doc_now(),
        );
        assert_eq!(res, MISMATCH);
        let mut bad = DOC_SIGNATURE.to_owned();
        bad.replace_range(..1, "6");
        assert_eq!(doc_verify(&doc_headers(&bad), doc_now()), res);
    }

    #[test]
    fn unknown_key_id_signed_with_dummy_secret_still_rejected() {
        // The dummy secret is public source; signing with it must not grant
        // access under an unknown key id (the `known` flag is the gate).
        let headers = hand_signed_headers("AKIDNOSUCHKEY", DUMMY_SECRET, None, false);
        assert_eq!(verify_hand(&doc_keyring(), &headers), MISMATCH);
    }

    // ---------------------------------------------- session token rule (a)

    #[test]
    fn token_configured_but_missing_rejected() {
        // Perfectly signed request (doc vector), but the entry requires a
        // session token the request does not carry.
        let keyring = keyring_of(&[(AKID, SECRET, Some(TOKEN))]);
        let res = verify(
            &keyring,
            &doc_view(
                &doc_headers(DOC_SIGNATURE),
                "Action=ListUsers&Version=2010-05-08",
            ),
            doc_now(),
        );
        assert_eq!(res, MISMATCH);
    }

    #[test]
    fn token_mismatch_rejected() {
        // Token header present and signed, but not the configured one.
        let keyring = keyring_of(&[(AKID, SECRET, Some(TOKEN))]);
        let headers = hand_signed_headers(AKID, SECRET, Some("wrong-token"), true);
        assert_eq!(verify_hand(&keyring, &headers), MISMATCH);
    }

    #[test]
    fn token_present_but_not_signed_rejected() {
        // Correct token value, but the header is not in SignedHeaders — the
        // signature does not cover it, so rule (a) rejects.
        let keyring = keyring_of(&[(AKID, SECRET, Some(TOKEN))]);
        let headers = hand_signed_headers(AKID, SECRET, Some(TOKEN), false);
        assert_eq!(verify_hand(&keyring, &headers), MISMATCH);
    }

    #[test]
    fn token_signed_and_matching_accepted() {
        let keyring = keyring_of(&[(AKID, SECRET, Some(TOKEN))]);
        let headers = hand_signed_headers(AKID, SECRET, Some(TOKEN), true);
        verify_hand(&keyring, &headers).unwrap();
    }

    #[test]
    fn token_swap_after_signing_breaks_signature() {
        // Signed with a different token value, then the header is swapped to
        // the configured one: the token rule passes but the signature
        // (which covers the header) must break — proves the token header
        // flows through the canonical reconstruction.
        let keyring = keyring_of(&[(AKID, SECRET, Some(TOKEN))]);
        let mut headers = hand_signed_headers(AKID, SECRET, Some("other-token"), true);
        headers.insert(TOKEN_HEADER, HeaderValue::from_str(TOKEN).unwrap());
        assert_eq!(verify_hand(&keyring, &headers), MISMATCH);
    }

    #[test]
    fn duplicated_token_header_rejected() {
        let keyring = keyring_of(&[(AKID, SECRET, Some(TOKEN))]);
        let mut headers = hand_signed_headers(AKID, SECRET, Some(TOKEN), true);
        headers.append(TOKEN_HEADER, HeaderValue::from_str(TOKEN).unwrap());
        assert_eq!(verify_hand(&keyring, &headers), MISMATCH);
    }

    // ---------------------------------------------- session token rule (b)

    #[test]
    fn static_entry_rejects_token_bearing_request() {
        // Entry without a token: a request carrying x-amz-security-token is
        // rejected even when the token header is signed and the signature is
        // otherwise valid.
        let headers = hand_signed_headers(AKID, SECRET, Some(TOKEN), true);
        assert_eq!(verify_hand(&doc_keyring(), &headers), MISMATCH);
        // …and also when it is unsigned.
        let headers = hand_signed_headers(AKID, SECRET, Some(TOKEN), false);
        assert_eq!(verify_hand(&doc_keyring(), &headers), MISMATCH);
    }

    #[test]
    fn static_entry_rejects_non_utf8_token_header() {
        // Presence, not decodability, drives rule (b).
        let mut headers = doc_headers(DOC_SIGNATURE);
        headers.insert(TOKEN_HEADER, HeaderValue::from_bytes(&[0xff]).unwrap());
        assert_eq!(doc_verify(&headers, doc_now()), MISMATCH);
    }

    #[test]
    fn constant_time_token_eq_semantics() {
        assert!(constant_time_token_eq("abc", "abc"));
        assert!(!constant_time_token_eq("abc", "abd"));
        assert!(!constant_time_token_eq("abc", "abcd"));
        assert!(!constant_time_token_eq("", "abc"));
        assert!(constant_time_token_eq("", ""));
    }

    // ----------------------------------------------------- keyring config

    #[test]
    fn keyring_from_toml_parses_entries_and_tokens() {
        let keyring = Keyring::from_toml_str(
            r#"
            [[key]]
            access_key_id = "AKIAONE"
            secret_access_key = "s1"

            [[key]]
            access_key_id = "ASIATWO"
            secret_access_key = "s2"
            session_token = "tok2"
            "#,
        )
        .unwrap();
        assert_eq!(keyring.len(), 2);
        assert!(!keyring.is_empty());
        let one = keyring.get("AKIAONE").unwrap();
        assert_eq!(one.secret_access_key, "s1");
        assert_eq!(one.session_token, None);
        let two = keyring.get("ASIATWO").unwrap();
        assert_eq!(two.secret_access_key, "s2");
        assert_eq!(two.session_token.as_deref(), Some("tok2"));
        assert!(keyring.get("AKIAUNKNOWN").is_none());
    }

    #[test]
    fn keyring_toml_duplicate_id_rejected() {
        let res = Keyring::from_toml_str(
            r#"
            [[key]]
            access_key_id = "AKIAONE"
            secret_access_key = "s1"

            [[key]]
            access_key_id = "AKIAONE"
            secret_access_key = "s2"
            "#,
        );
        assert!(matches!(res, Err(KeyringError::DuplicateKeyId(id)) if id == "AKIAONE"));
    }

    #[test]
    fn keyring_toml_empty_rejected() {
        assert!(matches!(
            Keyring::from_toml_str(""),
            Err(KeyringError::Empty)
        ));
        assert!(matches!(
            Keyring::from_entries(std::iter::empty()),
            Err(KeyringError::Empty)
        ));
    }

    #[test]
    fn keyring_whitespace_only_fields_rejected() {
        for toml in [
            "[[key]]\naccess_key_id = \"  \"\nsecret_access_key = \"s\"\n",
            "[[key]]\naccess_key_id = \"AK\"\nsecret_access_key = \" \\t\"\n",
            "[[key]]\naccess_key_id = \"AK\"\nsecret_access_key = \"s\"\nsession_token = \" \"\n",
        ] {
            assert!(
                matches!(
                    Keyring::from_toml_str(toml),
                    Err(KeyringError::EmptyField { .. })
                ),
                "{toml:?} must be rejected"
            );
        }
    }

    #[test]
    fn keyring_validate_rejects_blank_single_pair() {
        assert!(Keyring::single("", "").validate().is_err());
        assert!(Keyring::single("AK", " ").validate().is_err());
        assert!(Keyring::single(" ", "s").validate().is_err());
        Keyring::single("AK", "s").validate().unwrap();
    }

    #[test]
    fn keyring_toml_empty_fields_rejected() {
        for (toml, field) in [
            (
                "[[key]]\naccess_key_id = \"\"\nsecret_access_key = \"s\"",
                "access_key_id",
            ),
            (
                "[[key]]\naccess_key_id = \"A\"\nsecret_access_key = \"\"",
                "secret_access_key",
            ),
            (
                "[[key]]\naccess_key_id = \"A\"\nsecret_access_key = \"s\"\nsession_token = \"\"",
                "session_token",
            ),
        ] {
            let res = Keyring::from_toml_str(toml);
            assert!(
                matches!(res, Err(KeyringError::EmptyField { index: 1, field: f }) if f == field),
                "{field}: {res:?}"
            );
        }
    }

    #[test]
    fn keyring_toml_unknown_field_rejected() {
        // deny_unknown_fields: a typo'd `session_tokn` must not silently
        // demote a token-bearing entry to a static key.
        let res = Keyring::from_toml_str(
            "[[key]]\naccess_key_id = \"A\"\nsecret_access_key = \"s\"\nsession_tokn = \"t\"",
        );
        assert!(matches!(res, Err(KeyringError::Toml(_))), "{res:?}");
    }

    #[cfg(unix)]
    #[test]
    fn keyring_file_mode_predicate() {
        assert!(!mode_is_group_or_other_readable(0o600));
        assert!(!mode_is_group_or_other_readable(0o400));
        assert!(mode_is_group_or_other_readable(0o640));
        assert!(mode_is_group_or_other_readable(0o604));
        assert!(mode_is_group_or_other_readable(0o644));
    }

    #[cfg(unix)]
    #[test]
    fn keyring_world_readable_file_warns_but_loads() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");
        std::fs::write(
            &path,
            "[[key]]\naccess_key_id = \"AKIAONE\"\nsecret_access_key = \"s1\"\n",
        )
        .unwrap();
        for mode in [0o644, 0o600] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            // 0o644 takes the warn path; both must load fine (warn ≠ fail).
            let keyring = Keyring::from_toml_file(&path).unwrap();
            assert_eq!(keyring.len(), 1);
        }
    }

    #[test]
    fn keyring_missing_file_is_io_error() {
        let res = Keyring::from_toml_file(Path::new("/nonexistent/keyring.toml"));
        assert!(matches!(res, Err(KeyringError::Io { .. })), "{res:?}");
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let keyring = keyring_of(&[(AKID, SECRET, Some(TOKEN))]);
        let debug = format!("{keyring:?} {:?}", keyring.get(AKID).unwrap());
        assert!(!debug.contains(SECRET), "{debug}");
        assert!(!debug.contains(TOKEN), "{debug}");
        assert!(debug.contains(AKID), "{debug}");
    }
}
