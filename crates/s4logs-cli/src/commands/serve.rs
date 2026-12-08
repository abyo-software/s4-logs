//! `s4logs serve` — Mode B gateway wiring (DESIGN.md §8, §9, §11). Runs
//! until SIGTERM / ctrl-c, then flushes all buffers and exits.

use std::sync::Arc;

use anyhow::{Context, Result};
use s4logs_core::chunk::ChunkConfig;
use s4logs_core::store::ObjectStore;
use s4logs_gateway::{
    AuthMode, CwForward, Gateway, GatewayConfig, Keyring, NoopCwForward, ProbedStore,
    RoutingConfig, SdkCwForward, TlsConfig, is_loopback_bind,
};

use crate::aws;
use crate::cli::{AuthModeArg, GlobalArgs, ServeArgs, UsageError};

/// Resolve the TLS configuration from the `--tls-*` and `--acme-*` flags.
///
/// Three modes, exactly one is selected:
///
/// - `--tls-cert` + `--tls-key` → `Some(TlsConfig::Pem { .. })` (static PEM).
/// - `--acme-domain ...` (+ `--acme-contact ...` + `--acme-cache-dir`) →
///   `Some(TlsConfig::Acme { .. })` (Let's Encrypt via TLS-ALPN-01).
/// - none → `None` (plaintext HTTP, the v1.0.0 default).
///
/// Mixing PEM and ACME flags is rejected; ACME requires `--acme-domain` plus
/// both `--acme-contact` and `--acme-cache-dir`. Omitting the cache dir would
/// re-register the account on every restart and trip Let's Encrypt rate
/// limits. The ACME protocol itself treats contact as optional, but S4 Logs
/// requires one so renewal / expiry notices reach an operator instead of
/// disappearing.
fn resolve_tls(args: &ServeArgs) -> Result<Option<TlsConfig>, UsageError> {
    let pem_present = args.tls_cert.is_some() || args.tls_key.is_some();
    let acme_present = !args.acme_domain.is_empty()
        || !args.acme_contact.is_empty()
        || args.acme_cache_dir.is_some()
        || args.acme_staging;

    if pem_present && acme_present {
        return Err(UsageError(
            "--tls-cert / --tls-key and --acme-* are mutually exclusive \
             (pick static PEM or ACME, not both)"
                .into(),
        ));
    }

    if acme_present {
        if args.acme_domain.is_empty() {
            return Err(UsageError(
                "--acme-contact / --acme-cache-dir / --acme-staging require --acme-domain".into(),
            ));
        }
        // Catch obvious typos (empty strings, surrounding whitespace,
        // scheme-prefixed URLs, path / query characters) at the CLI layer
        // instead of letting them surface as ACME error logs after the server
        // is already bound. Trim and pass the cleaned values downstream.
        let mut domains: Vec<String> = Vec::with_capacity(args.acme_domain.len());
        for d in &args.acme_domain {
            let trimmed = d.trim();
            if trimmed.is_empty() {
                return Err(UsageError(
                    "--acme-domain value is empty (give a bare DNS name)".into(),
                ));
            }
            if trimmed.contains("://")
                || trimmed.contains('/')
                || trimmed.contains('?')
                || trimmed.contains(':')
            {
                return Err(UsageError(format!(
                    "--acme-domain {d:?} is not a bare DNS name — drop any \
                     scheme, port, path, or query (e.g. logs.example.com)"
                )));
            }
            if trimmed.contains('*') {
                // Let's Encrypt only validates wildcard certificates via the
                // DNS-01 challenge, but `s4-tls` uses TLS-ALPN-01. Fail fast
                // here instead of surfacing an ACME validation error after
                // the listener is already bound.
                return Err(UsageError(format!(
                    "--acme-domain {d:?} is a wildcard — TLS-ALPN-01 (the \
                     challenge used by s4logs) cannot validate wildcard \
                     certificates; list each FQDN explicitly"
                )));
            }
            validate_dns_name(d, trimmed)?;
            domains.push(trimmed.to_owned());
        }
        if args.acme_contact.is_empty() {
            return Err(UsageError(
                "--acme-domain requires --acme-contact (S4 Logs requires an \
                 operator address so ACME renewal / expiry notices have a \
                 recipient — the ACME protocol itself treats contact as optional)"
                    .into(),
            ));
        }
        let mut contacts: Vec<String> = Vec::with_capacity(args.acme_contact.len());
        for c in &args.acme_contact {
            let trimmed = c.trim();
            if trimmed.is_empty() {
                return Err(UsageError(
                    "--acme-contact value is empty (give an operator email or \
                     mailto: URI)"
                        .into(),
                ));
            }
            // ACME / Let's Encrypt accept `mailto:` URIs (s4-tls also adds
            // `mailto:` to bare addresses for ergonomics). Any other scheme
            // (`https://...`, `tel:`, free-form `foo:bar`) is silently
            // rejected by the directory at runtime — surface that here.
            if let Some(idx) = trimmed.find(':')
                && !trimmed.starts_with("mailto:")
            {
                return Err(UsageError(format!(
                    "--acme-contact {c:?} has unsupported scheme {:?} \
                     (use a bare email like ops@example.com or a `mailto:` URI)",
                    &trimmed[..idx]
                )));
            }
            if trimmed == "mailto:" {
                return Err(UsageError(
                    "--acme-contact \"mailto:\" has an empty address \
                     (give an operator email)"
                        .into(),
                ));
            }
            // Strip the optional `mailto:` and apply a light sanity check on
            // the address portion: no whitespace, no control characters, no
            // stray `//` (RFC 2368 mailto URIs have no authority component).
            let address = trimmed.strip_prefix("mailto:").unwrap_or(trimmed);
            if address.contains("//")
                || address
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(UsageError(format!(
                    "--acme-contact {c:?} has an invalid address (no whitespace, \
                     control characters, or `//` are allowed; use a bare email \
                     like ops@example.com or `mailto:ops@example.com`)"
                )));
            }
            contacts.push(trimmed.to_owned());
        }
        let Some(cache_dir) = args.acme_cache_dir.clone() else {
            return Err(UsageError(
                "--acme-domain requires --acme-cache-dir (omitting it would \
                 re-register on every restart and trip Let's Encrypt rate limits)"
                    .into(),
            ));
        };
        return Ok(Some(TlsConfig::Acme {
            domains,
            contacts,
            cache_dir,
            staging: args.acme_staging,
        }));
    }

    match (&args.tls_cert, &args.tls_key) {
        (Some(cert_path), Some(key_path)) => Ok(Some(TlsConfig::Pem {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
        })),
        (None, None) => Ok(None),
        (Some(_), None) => Err(UsageError(
            "--tls-cert requires --tls-key (PEM cert and key must be given together)".into(),
        )),
        (None, Some(_)) => Err(UsageError(
            "--tls-key requires --tls-cert (PEM cert and key must be given together)".into(),
        )),
    }
}

/// Light LDH (Letter-Digit-Hyphen) validator for `--acme-domain` values.
/// Catches obvious typos (whitespace, double dots, leading/trailing hyphens,
/// non-ASCII / non-LDH characters) at the CLI layer so they don't surface as
/// ACME error logs after the server is already bound. Not a full RFC 1035
/// implementation — `s4-tls` / `rustls-acme` does the strict check at
/// certificate request time; this only filters mistakes a human would
/// recognize as wrong.
fn validate_dns_name(raw: &str, trimmed: &str) -> Result<(), UsageError> {
    if trimmed.len() > 253 {
        return Err(UsageError(format!(
            "--acme-domain {raw:?} is longer than 253 characters"
        )));
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        // Empty label means a leading dot, trailing dot, or `..` in the middle.
        return Err(UsageError(format!(
            "--acme-domain {raw:?} has an empty DNS label (leading/trailing dot or `..`)"
        )));
    }
    for label in labels {
        if label.len() > 63 {
            return Err(UsageError(format!(
                "--acme-domain {raw:?} has a DNS label longer than 63 characters: {label:?}"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(UsageError(format!(
                "--acme-domain {raw:?} has a DNS label that starts or ends with `-`: {label:?}"
            )));
        }
        for ch in label.chars() {
            if !(ch.is_ascii_alphanumeric() || ch == '-') {
                return Err(UsageError(format!(
                    "--acme-domain {raw:?} has a non-LDH character in label \
                     {label:?}: {ch:?} (allowed: ASCII letters, digits, `-`)"
                )));
            }
        }
    }
    Ok(())
}

/// Resolve `--auth-mode` / `--auth-access-key` / `--auth-secret` /
/// `--auth-keyring` into the gateway [`AuthMode`].
///
/// Credentials imply sigv4: when `--auth-mode` is omitted and any credential
/// source (flag or `S4LOGS_AUTH_*` env var) is set, sigv4 is selected. An
/// explicit `--auth-mode none` together with credentials is a usage error
/// (fail closed — configured credentials must never be silently ignored).
///
/// In sigv4 mode exactly one credential source must be given: a TOML keyring
/// file (multi-key, optional operator-issued session tokens) or the legacy
/// single access-key/secret pair. clap already rejects mixing them
/// (`conflicts_with`); the match here re-checks defensively because the env
/// fallbacks (`S4LOGS_AUTH_*`) bypass clap conflict tracking.
fn resolve_auth(args: &ServeArgs) -> Result<AuthMode, UsageError> {
    let credentials_given =
        args.auth_access_key.is_some() || args.auth_secret.is_some() || args.auth_keyring.is_some();
    let mode = match (args.auth_mode, credentials_given) {
        (Some(AuthModeArg::None), true) => {
            return Err(UsageError(
                "--auth-mode none conflicts with the configured credentials \
                 (--auth-keyring / --auth-access-key / --auth-secret or \
                 S4LOGS_AUTH_KEYRING / S4LOGS_AUTH_ACCESS_KEY / S4LOGS_AUTH_SECRET); \
                 remove the credentials or drop --auth-mode none"
                    .into(),
            ));
        }
        (Some(mode), _) => mode,
        (None, true) => AuthModeArg::Sigv4,
        (None, false) => AuthModeArg::None,
    };
    Ok(match mode {
        AuthModeArg::None => AuthMode::None,
        AuthModeArg::Sigv4 => {
            match (&args.auth_keyring, &args.auth_access_key, &args.auth_secret) {
                (Some(path), None, None) => {
                    let keyring = Keyring::from_toml_file(path).map_err(|e| {
                        UsageError(format!("--auth-keyring {}: {e}", path.display()))
                    })?;
                    AuthMode::SigV4 { keyring }
                }
                (None, Some(access_key), Some(secret_key)) => {
                    if access_key.trim().is_empty() || secret_key.trim().is_empty() {
                        return Err(UsageError(
                            "--auth-access-key / --auth-secret (S4LOGS_AUTH_ACCESS_KEY / \
                             S4LOGS_AUTH_SECRET) must not be empty"
                                .into(),
                        ));
                    }
                    AuthMode::sigv4_single(access_key.clone(), secret_key.clone())
                }
                _ => {
                    return Err(UsageError(
                        "sigv4 authentication requires --auth-keyring, or both \
                         --auth-access-key and --auth-secret (or S4LOGS_AUTH_KEYRING, \
                         or S4LOGS_AUTH_ACCESS_KEY + S4LOGS_AUTH_SECRET), not a mix"
                            .into(),
                    ));
                }
            }
        }
    })
}

/// Secure-by-default exposure check (runs before any AWS setup so a
/// misconfiguration exits 2 immediately). Unauthenticated serving is allowed
/// on loopback only, unless `--insecure-allow-unauthenticated` is given; that
/// flag cannot be combined with credentials. The gateway library enforces
/// the same rule again at bind time and logs the ERROR banner.
fn check_exposure(args: &ServeArgs, auth: &AuthMode) -> Result<(), UsageError> {
    let authenticated = !matches!(auth, AuthMode::None);
    if args.insecure_allow_unauthenticated {
        if authenticated {
            return Err(UsageError(
                "--insecure-allow-unauthenticated cannot be combined with SigV4 \
                 credentials (drop one of them)"
                    .into(),
            ));
        }
        if is_loopback_bind(&args.listen) {
            // ERROR on every start whenever the opt-out is accepted, even
            // where it is currently a no-op (loopback).
            tracing::error!(
                listen = %args.listen,
                "--insecure-allow-unauthenticated is set (no effect on this loopback \
                 listener; a non-loopback --listen would serve WITHOUT authentication)"
            );
        }
        return Ok(());
    }
    if !authenticated && !is_loopback_bind(&args.listen) {
        return Err(UsageError(format!(
            "refusing to serve without authentication on non-loopback address {}: \
             anyone reaching the port could write forged events into the archive and \
             forward to CloudWatch with this gateway's AWS credentials. Configure SigV4 \
             (--auth-keyring FILE, or --auth-access-key/--auth-secret / \
             S4LOGS_AUTH_ACCESS_KEY + S4LOGS_AUTH_SECRET), bind loopback \
             (--listen 127.0.0.1:8080), or explicitly opt in with \
             --insecure-allow-unauthenticated",
            args.listen
        )));
    }
    Ok(())
}

pub async fn run(global: &GlobalArgs, args: &ServeArgs) -> Result<()> {
    let bucket = global.require_bucket()?;
    let account = global.require_account()?;
    // Validate the TLS flags before any AWS setup so any usage error
    // (cert/key mismatch, malformed --acme-* flags, or mixing PEM with ACME)
    // fails fast with exit code 2.
    let tls = resolve_tls(args)?;

    let routing = match &args.routing_config {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading routing config {}", path.display()))?;
            RoutingConfig::from_toml_str(&text)
                .with_context(|| format!("parsing routing config {}", path.display()))?
        }
        None => RoutingConfig::default(), // everything → s3
    };

    let auth = resolve_auth(args)?;
    check_exposure(args, &auth)?;

    let clients = aws::load(global).await;
    let store = ObjectStore::new(clients.s3(), bucket, &global.prefix)
        .with_storage_class(args.storage_class.map(crate::cli::StorageClassArg::to_sdk));
    let forward: Arc<dyn CwForward> = if args.no_cloudwatch {
        tracing::info!("--no-cloudwatch: cloudwatch/both routes are no-ops");
        Arc::new(NoopCwForward)
    } else {
        Arc::new(SdkCwForward::new(clients.cwl()))
    };

    if args.wal_dir.is_none() {
        tracing::warn!(
            "running without --wal-dir: a crash loses buffered events below the flush thresholds"
        );
    }

    let gateway = Gateway::new(
        GatewayConfig {
            account,
            routing,
            flush_bytes: args.flush_bytes,
            flush_interval: args.flush_interval,
            chunk: ChunkConfig::default(),
            wal_dir: args.wal_dir.clone(),
            auth,
            max_buffered_bytes: args.max_buffered_bytes,
            allow_unauthenticated_non_loopback: args.insecure_allow_unauthenticated,
        },
        // ProbedStore turns /ready into a real (cached) S3 listing probe.
        Arc::new(ProbedStore::new(store)),
        forward,
    );
    match tls {
        Some(tls) => {
            match &tls {
                TlsConfig::Pem { .. } => {
                    tracing::info!(listen = %args.listen, "serving over TLS (PEM)");
                }
                TlsConfig::Acme {
                    domains, staging, ..
                } => {
                    tracing::info!(
                        listen = %args.listen,
                        domains = ?domains,
                        staging = *staging,
                        "serving over TLS (ACME / Let's Encrypt)"
                    );
                }
            }
            gateway
                .serve_tls(args.listen, tls)
                .await
                .context("gateway serve (tls)")?;
        }
        None => {
            tracing::info!(listen = %args.listen, "serving plaintext HTTP");
            gateway.serve(args.listen).await.context("gateway serve")?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use clap::Parser;

    use crate::cli::{Cli, Cmd};

    /// Parse a full `s4logs serve ...` invocation into its [`ServeArgs`].
    fn serve_args(extra: &[&str]) -> ServeArgs {
        let argv: Vec<&str> = ["s4logs", "serve"]
            .iter()
            .copied()
            .chain(extra.iter().copied())
            .collect();
        match Cli::try_parse_from(argv).unwrap().cmd {
            Cmd::Serve(args) => args,
            other => panic!("expected serve, got {other:?}"),
        }
    }

    #[test]
    fn no_tls_flags_is_plaintext() {
        let args = serve_args(&[]);
        assert!(resolve_tls(&args).unwrap().is_none());
    }

    #[test]
    fn both_tls_flags_yield_pem_config() {
        let args = serve_args(&["--tls-cert", "/c.pem", "--tls-key", "/k.pem"]);
        let tls = resolve_tls(&args).unwrap();
        match tls {
            Some(TlsConfig::Pem {
                cert_path,
                key_path,
            }) => {
                assert_eq!(cert_path.to_str(), Some("/c.pem"));
                assert_eq!(key_path.to_str(), Some("/k.pem"));
            }
            other => panic!("expected Pem config, got {other:?}"),
        }
    }

    #[test]
    fn cert_without_key_is_usage_error() {
        let args = serve_args(&["--tls-cert", "/c.pem"]);
        let err = resolve_tls(&args).expect_err("cert alone must be a usage error");
        assert!(err.0.contains("--tls-key"), "message: {}", err.0);
    }

    #[test]
    fn auth_keyring_conflicts_with_single_pair_flags() {
        for pair_flag in [
            &["--auth-access-key", "AKID"][..],
            &["--auth-secret", "sec"][..],
        ] {
            let argv: Vec<&str> = ["s4logs", "serve", "--auth-keyring", "/k.toml"]
                .iter()
                .copied()
                .chain(pair_flag.iter().copied())
                .collect();
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "--auth-keyring with {} must be a clap conflict",
                pair_flag[0]
            );
        }
    }

    #[test]
    fn default_listen_is_loopback() {
        let args = serve_args(&[]);
        assert_eq!(args.listen, "127.0.0.1:8080".parse().unwrap());
    }

    /// M1: credentials without `--auth-mode` used to be ignored with a
    /// warning (gateway ran open). They now imply sigv4.
    #[test]
    fn credentials_without_auth_mode_imply_sigv4() {
        let args = serve_args(&["--auth-access-key", "AKID", "--auth-secret", "sec"]);
        assert!(matches!(
            resolve_auth(&args).unwrap(),
            AuthMode::SigV4 { .. }
        ));
    }

    #[test]
    fn partial_credentials_without_auth_mode_are_usage_error() {
        let args = serve_args(&["--auth-access-key", "AKID"]);
        let err = resolve_auth(&args).expect_err("half a key pair must fail closed");
        assert!(err.0.contains("--auth-secret"), "message: {}", err.0);
    }

    /// Empty values (e.g. `S4LOGS_AUTH_SECRET=` in an env file) are
    /// configured-but-unusable credentials: fail closed instead of running
    /// with an empty secret.
    #[test]
    fn empty_credential_values_are_usage_error() {
        for argv in [
            &["--auth-access-key", "", "--auth-secret", ""][..],
            &["--auth-access-key", "AKID", "--auth-secret", ""][..],
            &["--auth-access-key", " ", "--auth-secret", "sec"][..],
        ] {
            let args = serve_args(argv);
            let err = resolve_auth(&args).expect_err("empty credential must fail closed");
            assert!(err.0.contains("empty"), "message: {}", err.0);
        }
    }

    #[test]
    fn keyring_without_auth_mode_implies_sigv4() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.toml");
        std::fs::write(
            &path,
            "[[key]]\naccess_key_id = \"AK1\"\nsecret_access_key = \"s1\"\n",
        )
        .unwrap();
        let args = serve_args(&["--auth-keyring", path.to_str().unwrap()]);
        assert!(matches!(
            resolve_auth(&args).unwrap(),
            AuthMode::SigV4 { .. }
        ));
    }

    #[test]
    fn explicit_auth_mode_none_with_credentials_is_usage_error() {
        let args = serve_args(&[
            "--auth-mode",
            "none",
            "--auth-access-key",
            "AKID",
            "--auth-secret",
            "sec",
        ]);
        let err = resolve_auth(&args).expect_err("contradictory auth config must fail closed");
        assert!(err.0.contains("--auth-mode none"), "message: {}", err.0);
    }

    /// H1: no auth on a non-loopback bind refuses to start.
    #[test]
    fn unauthenticated_non_loopback_listen_is_usage_error() {
        for listen in ["0.0.0.0:8080", "[::]:8080", "10.1.2.3:8080"] {
            let args = serve_args(&["--listen", listen]);
            let auth = resolve_auth(&args).unwrap();
            let err = check_exposure(&args, &auth).expect_err("must refuse");
            assert!(
                err.0.contains("--insecure-allow-unauthenticated"),
                "message: {}",
                err.0
            );
        }
    }

    #[test]
    fn unauthenticated_loopback_listen_is_allowed() {
        for listen in ["127.0.0.1:8080", "[::1]:8080"] {
            let args = serve_args(&["--listen", listen]);
            let auth = resolve_auth(&args).unwrap();
            check_exposure(&args, &auth).unwrap();
        }
    }

    #[test]
    fn insecure_opt_in_allows_unauthenticated_non_loopback() {
        let args = serve_args(&[
            "--listen",
            "0.0.0.0:8080",
            "--insecure-allow-unauthenticated",
        ]);
        let auth = resolve_auth(&args).unwrap();
        check_exposure(&args, &auth).unwrap();
    }

    #[test]
    fn sigv4_non_loopback_listen_is_allowed() {
        let args = serve_args(&[
            "--listen",
            "0.0.0.0:8080",
            "--auth-access-key",
            "AKID",
            "--auth-secret",
            "sec",
        ]);
        let auth = resolve_auth(&args).unwrap();
        check_exposure(&args, &auth).unwrap();
    }

    #[test]
    fn insecure_opt_in_with_credentials_is_usage_error() {
        let args = serve_args(&[
            "--listen",
            "0.0.0.0:8080",
            "--insecure-allow-unauthenticated",
            "--auth-access-key",
            "AKID",
            "--auth-secret",
            "sec",
        ]);
        let auth = resolve_auth(&args).unwrap();
        let err = check_exposure(&args, &auth).expect_err("contradictory flags");
        assert!(
            err.0.contains("--insecure-allow-unauthenticated"),
            "message: {}",
            err.0
        );
    }

    #[test]
    fn auth_sigv4_single_pair_resolves() {
        let args = serve_args(&[
            "--auth-mode",
            "sigv4",
            "--auth-access-key",
            "AKID",
            "--auth-secret",
            "sec",
        ]);
        match resolve_auth(&args).unwrap() {
            AuthMode::SigV4 { keyring } => assert_eq!(keyring.len(), 1),
            other => panic!("expected SigV4, got {other:?}"),
        }
    }

    #[test]
    fn auth_sigv4_keyring_file_resolves_multi_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.toml");
        std::fs::write(
            &path,
            r#"
[[key]]
access_key_id = "AKIDA"
secret_access_key = "s1"

[[key]]
access_key_id = "AKIDB"
secret_access_key = "s2"
session_token = "tok"
"#,
        )
        .unwrap();
        let path_str = path.to_str().unwrap();
        let args = serve_args(&["--auth-mode", "sigv4", "--auth-keyring", path_str]);
        match resolve_auth(&args).unwrap() {
            AuthMode::SigV4 { keyring } => assert_eq!(keyring.len(), 2),
            other => panic!("expected SigV4, got {other:?}"),
        }
    }

    #[test]
    fn auth_sigv4_keyring_parse_error_is_usage_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.toml");
        std::fs::write(&path, "not toml [").unwrap();
        let path_str = path.to_str().unwrap();
        let args = serve_args(&["--auth-mode", "sigv4", "--auth-keyring", path_str]);
        let err = resolve_auth(&args).expect_err("bad keyring must be a usage error");
        assert!(err.0.contains("--auth-keyring"), "message: {}", err.0);
    }

    #[test]
    fn auth_sigv4_without_credentials_is_usage_error() {
        let args = serve_args(&["--auth-mode", "sigv4"]);
        let err = resolve_auth(&args).expect_err("sigv4 without creds must be a usage error");
        assert!(err.0.contains("--auth-keyring"), "message: {}", err.0);
    }

    #[test]
    fn key_without_cert_is_usage_error() {
        let args = serve_args(&["--tls-key", "/k.pem"]);
        let err = resolve_tls(&args).expect_err("key alone must be a usage error");
        assert!(err.0.contains("--tls-cert"), "message: {}", err.0);
    }

    #[test]
    fn acme_full_flags_yield_acme_config() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com",
            "--acme-domain",
            "logs2.example.com",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/var/lib/s4logs/acme",
        ]);
        let tls = resolve_tls(&args).unwrap();
        match tls {
            Some(TlsConfig::Acme {
                domains,
                contacts,
                cache_dir,
                staging,
            }) => {
                assert_eq!(domains, vec!["logs.example.com", "logs2.example.com"]);
                assert_eq!(contacts, vec!["ops@example.com"]);
                assert_eq!(cache_dir.to_str(), Some("/var/lib/s4logs/acme"));
                assert!(!staging, "default is production");
            }
            other => panic!("expected Acme config, got {other:?}"),
        }
    }

    #[test]
    fn acme_staging_flag_propagates() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/var/lib/s4logs/acme",
            "--acme-staging",
        ]);
        match resolve_tls(&args).unwrap() {
            Some(TlsConfig::Acme { staging, .. }) => assert!(staging),
            other => panic!("expected Acme config, got {other:?}"),
        }
    }

    #[test]
    fn acme_without_contact_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("missing contact must error");
        assert!(err.0.contains("--acme-contact"), "message: {}", err.0);
    }

    #[test]
    fn acme_without_cache_dir_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com",
            "--acme-contact",
            "ops@example.com",
        ]);
        let err = resolve_tls(&args).expect_err("missing cache dir must error");
        assert!(err.0.contains("--acme-cache-dir"), "message: {}", err.0);
    }

    #[test]
    fn acme_contact_without_domain_is_usage_error() {
        let args = serve_args(&["--acme-contact", "ops@example.com"]);
        let err = resolve_tls(&args).expect_err("acme-contact alone must error");
        assert!(err.0.contains("--acme-domain"), "message: {}", err.0);
    }

    #[test]
    fn acme_empty_domain_value_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("empty domain must error");
        assert!(err.0.contains("--acme-domain"), "message: {}", err.0);
    }

    #[test]
    fn acme_url_shaped_domain_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "https://logs.example.com",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("URL-shaped domain must error");
        assert!(err.0.contains("bare DNS"), "message: {}", err.0);
    }

    #[test]
    fn acme_domain_with_whitespace_inside_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs example.com",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("interior whitespace must error");
        assert!(err.0.contains("non-LDH"), "message: {}", err.0);
    }

    #[test]
    fn acme_domain_with_double_dot_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs..example.com",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("double dot must error");
        assert!(err.0.contains("empty DNS label"), "message: {}", err.0);
    }

    #[test]
    fn acme_domain_with_trailing_hyphen_label_is_usage_error() {
        // A leading-hyphen label would also be caught by `validate_dns_name`,
        // but clap interprets a leading `-` as a flag, so we test the
        // trailing-hyphen case which exercises the same validator branch.
        let args = serve_args(&[
            "--acme-domain",
            "bad-.example.com",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("trailing hyphen label must error");
        assert!(
            err.0.contains("starts or ends with `-`"),
            "message: {}",
            err.0
        );
    }

    #[test]
    fn acme_contact_mailto_with_double_slash_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com",
            "--acme-contact",
            "mailto://ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("mailto:// must error");
        assert!(err.0.contains("invalid address"), "message: {}", err.0);
    }

    #[test]
    fn acme_contact_with_whitespace_in_address_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com",
            "--acme-contact",
            "mailto:ops example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("whitespace in address must error");
        assert!(err.0.contains("invalid address"), "message: {}", err.0);
    }

    #[test]
    fn acme_contact_with_https_scheme_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com",
            "--acme-contact",
            "https://example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("https contact must error");
        assert!(err.0.contains("unsupported scheme"), "message: {}", err.0);
    }

    #[test]
    fn acme_contact_with_bare_mailto_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com",
            "--acme-contact",
            "mailto:",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("empty mailto must error");
        assert!(err.0.contains("empty address"), "message: {}", err.0);
    }

    #[test]
    fn acme_contact_with_mailto_uri_is_accepted() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com",
            "--acme-contact",
            "mailto:ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        match resolve_tls(&args).unwrap() {
            Some(TlsConfig::Acme { contacts, .. }) => {
                assert_eq!(contacts, vec!["mailto:ops@example.com"]);
            }
            other => panic!("expected Acme config, got {other:?}"),
        }
    }

    #[test]
    fn acme_wildcard_domain_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "*.example.com",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("wildcard must error under TLS-ALPN-01");
        assert!(err.0.contains("wildcard"), "message: {}", err.0);
    }

    #[test]
    fn acme_port_in_domain_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com:443",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("port in domain must error");
        assert!(err.0.contains("bare DNS"), "message: {}", err.0);
    }

    #[test]
    fn acme_path_in_domain_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com/foo",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("path in domain must error");
        assert!(err.0.contains("bare DNS"), "message: {}", err.0);
    }

    #[test]
    fn acme_trims_surrounding_whitespace_from_domain_and_contact() {
        let args = serve_args(&[
            "--acme-domain",
            "  logs.example.com  ",
            "--acme-contact",
            "  ops@example.com  ",
            "--acme-cache-dir",
            "/cache",
        ]);
        match resolve_tls(&args).unwrap() {
            Some(TlsConfig::Acme {
                domains, contacts, ..
            }) => {
                assert_eq!(
                    domains,
                    vec!["logs.example.com"],
                    "domain must be trimmed before reaching s4-tls"
                );
                assert_eq!(
                    contacts,
                    vec!["ops@example.com"],
                    "contact must be trimmed before reaching s4-tls"
                );
            }
            other => panic!("expected Acme config, got {other:?}"),
        }
    }

    #[test]
    fn acme_empty_contact_value_is_usage_error() {
        let args = serve_args(&[
            "--acme-domain",
            "logs.example.com",
            "--acme-contact",
            "  ",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("whitespace contact must error");
        assert!(err.0.contains("--acme-contact"), "message: {}", err.0);
    }

    #[test]
    fn acme_and_pem_together_is_usage_error() {
        let args = serve_args(&[
            "--tls-cert",
            "/c.pem",
            "--tls-key",
            "/k.pem",
            "--acme-domain",
            "logs.example.com",
            "--acme-contact",
            "ops@example.com",
            "--acme-cache-dir",
            "/cache",
        ]);
        let err = resolve_tls(&args).expect_err("PEM + ACME must be mutually exclusive");
        assert!(err.0.contains("mutually exclusive"), "message: {}", err.0);
    }
}
