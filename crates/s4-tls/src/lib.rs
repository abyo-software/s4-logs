//! s4-tls — TLS termination for S4 daemons.
//!
//! Net-new (s4-logs shipped v1.0.0 without TLS, "deploy behind TLS + network
//! boundary"). Provides a rustls [`ServerConfig`](rustls::ServerConfig) from PEM
//! cert/key files, optional ACME (Let's Encrypt via TLS-ALPN-01), and an axum
//! TLS serve helper with graceful shutdown. Shared by S4 Logs (gateway) and
//! S4 Metrics.
//!
//! ## Provider
//!
//! The AWS SDK in this workspace pulls `rustls` 0.23 with the **aws-lc-rs**
//! provider. This crate uses the SAME provider; [`serve`] installs the
//! aws-lc-rs provider as the process default if none is installed yet, which
//! avoids the "no process-level CryptoProvider" panic and duplicate-provider
//! conflicts.
//!
//! ## Example
//!
//! ```no_run
//! use std::net::SocketAddr;
//! use std::path::PathBuf;
//! use s4_tls::{serve, PemPaths, TlsConfig};
//!
//! # async fn run() -> Result<(), s4_tls::TlsError> {
//! let tls = TlsConfig::Pem {
//!     cert_path: PathBuf::from("/etc/s4/tls/cert.pem"),
//!     key_path: PathBuf::from("/etc/s4/tls/key.pem"),
//! };
//! let app = axum::Router::new();
//! let addr: SocketAddr = "0.0.0.0:8443".parse().expect("static addr");
//! serve(app, addr, &tls, async { /* shutdown signal */ }).await?;
//! # Ok(())
//! # }
//! ```

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;

/// How long axum-server waits for in-flight connections to drain after a
/// graceful shutdown is requested before forcefully closing them.
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// ALPN protocols advertised by the server, in preference order: HTTP/2 then
/// HTTP/1.1.
const ALPN_PROTOCOLS: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// Paths to a PEM-encoded certificate chain and its matching private key.
///
/// The certificate file must contain the leaf certificate first, followed by
/// any intermediate certificates. The key file must contain a single private
/// key in PKCS#8, PKCS#1 (RSA) or SEC1 (EC) form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemPaths {
    /// Path to the PEM certificate chain file.
    pub cert_path: PathBuf,
    /// Path to the PEM private key file.
    pub key_path: PathBuf,
}

impl PemPaths {
    /// Construct a new [`PemPaths`] from a certificate and key path.
    pub fn new(cert_path: impl Into<PathBuf>, key_path: impl Into<PathBuf>) -> Self {
        Self {
            cert_path: cert_path.into(),
            key_path: key_path.into(),
        }
    }
}

/// TLS configuration: either a static PEM cert/key pair, or automatic
/// certificate management via ACME (Let's Encrypt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsConfig {
    /// Static PEM certificate chain + private key loaded from disk.
    Pem {
        /// Path to the PEM certificate chain file.
        cert_path: PathBuf,
        /// Path to the PEM private key file.
        key_path: PathBuf,
    },
    /// Automatic certificate management via ACME (Let's Encrypt), using the
    /// TLS-ALPN-01 challenge. Certificates are obtained and renewed
    /// automatically and cached under `cache_dir`.
    Acme {
        /// Domains to obtain certificates for (SNI names).
        domains: Vec<String>,
        /// Contact addresses for the ACME account (e.g. `admin@example.com`;
        /// the `mailto:` scheme is added automatically if absent).
        contacts: Vec<String>,
        /// Directory used to cache the ACME account key and issued
        /// certificates across restarts. Created if missing and, on unix,
        /// forced to mode `0o700` before use (it holds private keys; see
        /// `harden_acme_cache_dir`).
        cache_dir: PathBuf,
        /// Use the Let's Encrypt staging environment instead of production.
        /// Staging has relaxed rate limits but issues untrusted certificates;
        /// use it for testing.
        staging: bool,
    },
}

impl TlsConfig {
    /// View this config as [`PemPaths`] if it is the [`TlsConfig::Pem`]
    /// variant.
    pub fn as_pem_paths(&self) -> Option<PemPaths> {
        match self {
            TlsConfig::Pem {
                cert_path,
                key_path,
            } => Some(PemPaths::new(cert_path.clone(), key_path.clone())),
            TlsConfig::Acme { .. } => None,
        }
    }
}

/// Errors produced when loading TLS material or serving TLS traffic.
#[derive(Debug, Error)]
pub enum TlsError {
    /// An I/O error while reading a certificate or key file.
    #[error("tls i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// The key file contained no usable private key (no PKCS#8, PKCS#1 or
    /// SEC1 key was found).
    #[error("no private key found in key file")]
    NoPrivateKey,

    /// The certificate file contained no certificates.
    #[error("no certificates found in cert file")]
    NoCertificates,

    /// rustls failed to build the server configuration (e.g. the certificate
    /// and key do not match, or the key is malformed for its algorithm).
    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),

    /// An error originating from the ACME certificate-management layer.
    #[error("acme error: {0}")]
    Acme(String),
}

/// Map a PEM structural/decode failure onto [`TlsError`]. File I/O is handled
/// separately by the callers (`std::fs::read` → [`TlsError::Io`]); reaching
/// here means the bytes were read but a section was malformed, so we surface it
/// as an `InvalidData` I/O error — matching the previous `rustls_pemfile`
/// behavior, which reported decode failures as `std::io::Error`. `NoItemsFound`
/// is handled by the callers, which map "no cert"/"no key" onto the dedicated
/// variants.
fn pem_decode_error(err: rustls::pki_types::pem::Error) -> TlsError {
    TlsError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        err.to_string(),
    ))
}

/// Read the PEM certificate chain at `cert_path`.
///
/// Returns [`TlsError::NoCertificates`] if the file parses but contains no
/// certificate, and [`TlsError::Io`] if the file cannot be read or contains
/// malformed PEM.
fn load_certs(cert_path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let pem = std::fs::read(cert_path)?;
    // `pem_slice_iter` yields only CERTIFICATE sections, skipping any other
    // (e.g. a stray key), so a cert-free file collects to an empty vec.
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem_decode_error)?;
    if certs.is_empty() {
        return Err(TlsError::NoCertificates);
    }
    Ok(certs)
}

/// Read the first private key at `key_path`, supporting PKCS#8, PKCS#1 (RSA)
/// and SEC1 (EC) encodings.
///
/// Returns [`TlsError::NoPrivateKey`] if the file parses but contains no
/// recognised private key.
fn load_private_key(key_path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let pem = std::fs::read(key_path)?;
    // `from_pem_slice` returns the first PKCS#8 / PKCS#1 / SEC1 key it finds,
    // or `NoItemsFound` when the file holds no key section at all.
    match PrivateKeyDer::from_pem_slice(&pem) {
        Ok(key) => Ok(key),
        Err(rustls::pki_types::pem::Error::NoItemsFound) => Err(TlsError::NoPrivateKey),
        Err(other) => Err(pem_decode_error(other)),
    }
}

/// Build a rustls [`ServerConfig`] from PEM certificate and key files.
///
/// The configuration has no client authentication and advertises ALPN
/// protocols `h2` and `http/1.1` (in that preference order).
///
/// # Errors
///
/// - [`TlsError::Io`] if a file cannot be read.
/// - [`TlsError::NoCertificates`] if the cert file has no certificates.
/// - [`TlsError::NoPrivateKey`] if the key file has no private key.
/// - [`TlsError::Rustls`] if the cert/key are otherwise invalid (e.g. the key
///   does not match the certificate).
pub fn rustls_server_config(pem: &PemPaths) -> Result<Arc<ServerConfig>, TlsError> {
    let certs = load_certs(&pem.cert_path)?;
    let key = load_private_key(&pem.key_path)?;

    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.alpn_protocols = ALPN_PROTOCOLS.iter().map(|p| p.to_vec()).collect();

    Ok(Arc::new(config))
}

/// Install the aws-lc-rs crypto provider as the process default if no provider
/// is installed yet. The error returned when one is already installed is
/// intentionally ignored — being installed (by us or by the AWS SDK) is the
/// success condition.
fn ensure_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Serve `router` over TLS on `addr`, terminating when `shutdown` resolves.
///
/// For [`TlsConfig::Pem`], the certificate/key are loaded eagerly via
/// [`rustls_server_config`] and served with `axum-server`; a background task
/// triggers a graceful shutdown (draining in-flight connections, up to a
/// fixed timeout) once `shutdown` resolves.
///
/// For [`TlsConfig::Acme`], certificates are obtained and renewed
/// automatically via the ACME TLS-ALPN-01 challenge. The listener is bound to
/// `addr` (ACME validation and regular traffic share the same port, so this is
/// typically `:443`). Graceful shutdown is wired identically to the PEM path.
///
/// # Errors
///
/// Returns [`TlsError`] if certificate material cannot be loaded or the
/// underlying server fails to bind/serve.
pub async fn serve<F>(
    router: axum::Router,
    addr: SocketAddr,
    tls: &TlsConfig,
    shutdown: F,
) -> Result<(), TlsError>
where
    F: Future<Output = ()> + Send + 'static,
{
    ensure_crypto_provider();

    match tls {
        TlsConfig::Pem {
            cert_path,
            key_path,
        } => {
            let pem = PemPaths::new(cert_path.clone(), key_path.clone());
            serve_pem(router, addr, &pem, shutdown).await
        }
        TlsConfig::Acme {
            domains,
            contacts,
            cache_dir,
            staging,
        } => {
            serve_acme(
                router, addr, domains, contacts, cache_dir, *staging, shutdown,
            )
            .await
        }
    }
}

/// Serve over TLS using a static PEM cert/key pair with graceful shutdown.
async fn serve_pem<F>(
    router: axum::Router,
    addr: SocketAddr,
    pem: &PemPaths,
    shutdown: F,
) -> Result<(), TlsError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let server_config = rustls_server_config(pem)?;
    let rustls_config = axum_server::tls_rustls::RustlsConfig::from_config(server_config);

    let handle = axum_server::Handle::new();
    spawn_graceful_shutdown(handle.clone(), shutdown);

    axum_server::bind_rustls(addr, rustls_config)
        .handle(handle)
        .serve(router.into_make_service())
        .await
        .map_err(TlsError::Io)
}

/// Create the ACME cache directory (and any missing parents) and, on unix,
/// force its mode to `0o700`.
///
/// The cache holds the ACME account key and issued certificate private keys;
/// left to the process umask (typically `022`) it would be group/world
/// readable. The mode is enforced on pre-existing directories too — tightening
/// an already-populated cache is correct, it must be private. On non-unix
/// targets the directory is only created (there is no mode to harden).
///
/// Honest limitation: modes of files *inside* a pre-existing directory are
/// left untouched; the `0o700` directory itself denies traversal to other
/// users, which is what makes the contents unreachable.
fn harden_acme_cache_dir(cache_dir: &Path) -> Result<(), TlsError> {
    std::fs::create_dir_all(cache_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(cache_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// The ACME directory URL for the requested environment. Pure and extracted
/// so the staging/production selection is unit-testable: picking the wrong
/// directory is otherwise only observable against a live ACME endpoint, and
/// shipping production traffic to staging (or vice versa, burning production
/// rate limits) is an expensive mistake.
fn acme_directory_url(staging: bool) -> &'static str {
    if staging {
        rustls_acme::acme::LETS_ENCRYPT_STAGING_DIRECTORY
    } else {
        rustls_acme::acme::LETS_ENCRYPT_PRODUCTION_DIRECTORY
    }
}

/// Serve over TLS using ACME (Let's Encrypt) certificate management.
///
/// The [`AcmeState`](rustls_acme::AcmeState) stream MUST be driven for
/// certificates to be acquired and renewed; we spawn a task that polls it for
/// the lifetime of the server. `axum-server`'s [`AxumAcceptor`] performs the
/// TLS-ALPN-01 challenge inline on the same socket as regular traffic.
///
/// Testing note: cache-dir hardening, listener bind, TCP accept and graceful
/// shutdown of this path are covered end-to-end in `tests/serve_roundtrip.rs`
/// (no certificate needs to exist for any of those). The
/// certificate-lifecycle events inside the driver loop below
/// (`Some(Ok)`/`Some(Err)`/`None` arms) are only reachable against a live
/// ACME directory and are accepted as untested locally.
async fn serve_acme<F>(
    router: axum::Router,
    addr: SocketAddr,
    domains: &[String],
    contacts: &[String],
    cache_dir: &Path,
    staging: bool,
    shutdown: F,
) -> Result<(), TlsError>
where
    F: Future<Output = ()> + Send + 'static,
{
    use futures::StreamExt;
    use rustls_acme::AcmeConfig;
    use rustls_acme::caches::DirCache;

    // `mailto:` is the only contact scheme ACME accepts; add it if the caller
    // gave a bare address.
    let contacts: Vec<String> = contacts
        .iter()
        .map(|c| {
            if c.contains(':') {
                c.clone()
            } else {
                format!("mailto:{c}")
            }
        })
        .collect();

    // The cache stores the ACME account key and certificate private keys;
    // make the directory private *before* DirCache ever touches it.
    harden_acme_cache_dir(cache_dir)?;

    let mut state = AcmeConfig::new(domains.iter().map(String::as_str))
        .contact(contacts.iter().map(String::as_str))
        .cache(DirCache::new(cache_dir.to_path_buf()))
        .directory(acme_directory_url(staging))
        .state();

    let acceptor = state.axum_acceptor(state.default_rustls_config());

    // Drive the ACME state machine. `state.next()` yields events/errors for
    // the cert lifecycle; we log rather than panic so a transient ACME error
    // never tears down the serving task.
    tokio::spawn(async move {
        loop {
            match state.next().await {
                Some(Ok(ok)) => tracing::debug!(event = ?ok, "acme event"),
                Some(Err(err)) => tracing::error!(error = ?err, "acme error"),
                None => {
                    tracing::warn!("acme state stream ended");
                    break;
                }
            }
        }
    });

    let handle = axum_server::Handle::new();
    spawn_graceful_shutdown(handle.clone(), shutdown);

    axum_server::bind(addr)
        .handle(handle)
        .acceptor(acceptor)
        .serve(router.into_make_service())
        .await
        .map_err(TlsError::Io)
}

/// Spawn a task that requests a graceful shutdown on `handle` once `shutdown`
/// resolves, allowing in-flight connections up to [`GRACEFUL_SHUTDOWN_TIMEOUT`]
/// to drain.
fn spawn_graceful_shutdown<F>(handle: axum_server::Handle<SocketAddr>, shutdown: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        shutdown.await;
        handle.graceful_shutdown(Some(GRACEFUL_SHUTDOWN_TIMEOUT));
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    /// Generate a self-signed cert + key and write them as PEM into `dir`,
    /// returning the resulting [`PemPaths`].
    fn write_self_signed(dir: &TempDir) -> PemPaths {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");

        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        PemPaths::new(cert_path, key_path)
    }

    #[test]
    fn loads_self_signed_pem_into_server_config() {
        let dir = TempDir::new().unwrap();
        let pem = write_self_signed(&dir);

        let config = rustls_server_config(&pem).expect("config should build");

        // ALPN must advertise h2 then http/1.1.
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        // The cert chain that was loaded must be non-empty: re-load it
        // directly to assert we parsed at least one certificate.
        let certs = load_certs(&pem.cert_path).unwrap();
        assert!(!certs.is_empty(), "cert chain should be non-empty");
    }

    #[test]
    fn loads_certs_returns_chain() {
        let dir = TempDir::new().unwrap();
        let pem = write_self_signed(&dir);

        let certs = load_certs(&pem.cert_path).unwrap();
        assert_eq!(certs.len(), 1, "self-signed leaf is a single cert");
    }

    #[test]
    fn missing_cert_file_is_io_error() {
        let dir = TempDir::new().unwrap();
        let pem = PemPaths::new(
            dir.path().join("nope-cert.pem"),
            dir.path().join("nope-key.pem"),
        );

        let err = rustls_server_config(&pem).expect_err("missing files should error");
        assert!(matches!(err, TlsError::Io(_)), "expected Io, got {err:?}");
    }

    #[test]
    fn key_file_without_private_key_is_no_private_key() {
        let dir = TempDir::new().unwrap();
        let pem = write_self_signed(&dir);

        // Overwrite the key file with a PEM that holds a cert, not a key.
        let cert_pem = std::fs::read_to_string(&pem.cert_path).unwrap();
        let mut f = std::fs::File::create(&pem.key_path).unwrap();
        f.write_all(cert_pem.as_bytes()).unwrap();
        drop(f);

        let err = rustls_server_config(&pem).expect_err("no key should error");
        assert!(
            matches!(err, TlsError::NoPrivateKey),
            "expected NoPrivateKey, got {err:?}"
        );
    }

    #[test]
    fn cert_file_without_certificates_is_no_certificates() {
        let dir = TempDir::new().unwrap();
        let pem = write_self_signed(&dir);

        // Overwrite the cert file with a PEM that holds a key, not a cert.
        let key_pem = std::fs::read_to_string(&pem.key_path).unwrap();
        let mut f = std::fs::File::create(&pem.cert_path).unwrap();
        f.write_all(key_pem.as_bytes()).unwrap();
        drop(f);

        let err = rustls_server_config(&pem).expect_err("no cert should error");
        assert!(
            matches!(err, TlsError::NoCertificates),
            "expected NoCertificates, got {err:?}"
        );
    }

    #[test]
    fn empty_cert_file_is_no_certificates() {
        let dir = TempDir::new().unwrap();
        let cert_path = dir.path().join("empty-cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, b"").unwrap();
        std::fs::write(&key_path, b"").unwrap();
        let pem = PemPaths::new(cert_path, key_path);

        let err = rustls_server_config(&pem).expect_err("empty cert should error");
        assert!(
            matches!(err, TlsError::NoCertificates),
            "expected NoCertificates, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn acme_cache_dir_is_created_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();

        // Fresh directory (with a missing parent): created and private.
        let fresh = dir.path().join("acme").join("cache");
        harden_acme_cache_dir(&fresh).unwrap();
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "fresh ACME cache dir must be 0700");

        // Pre-existing 0755 directory: tightened to 0700 (an existing ACME
        // cache holding account keys must become private, not stay open).
        let existing = dir.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
        harden_acme_cache_dir(&existing).unwrap();
        let mode = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "pre-existing ACME cache dir must be tightened to 0700"
        );
    }

    #[test]
    fn acme_directory_url_selects_environment() {
        let staging = acme_directory_url(true);
        let production = acme_directory_url(false);
        assert_ne!(staging, production);
        assert!(
            staging.contains("acme-staging-v02"),
            "staging must hit the staging directory, got {staging}"
        );
        assert!(
            production.starts_with("https://acme-v02.api.letsencrypt.org"),
            "production must hit the production directory, got {production}"
        );
        assert!(
            !production.contains("staging"),
            "production must never point at staging, got {production}"
        );
    }

    #[test]
    fn tls_config_as_pem_paths() {
        let pem = TlsConfig::Pem {
            cert_path: PathBuf::from("/c.pem"),
            key_path: PathBuf::from("/k.pem"),
        };
        assert_eq!(pem.as_pem_paths(), Some(PemPaths::new("/c.pem", "/k.pem")));

        let acme = TlsConfig::Acme {
            domains: vec!["example.com".into()],
            contacts: vec!["admin@example.com".into()],
            cache_dir: PathBuf::from("/cache"),
            staging: true,
        };
        assert_eq!(acme.as_pem_paths(), None);
    }
}
