//! `s4logs serve` — Mode B gateway wiring (DESIGN.md §8, §9, §11). Runs
//! until SIGTERM / ctrl-c, then flushes all buffers and exits.

use std::sync::Arc;

use anyhow::{Context, Result};
use s4logs_core::chunk::ChunkConfig;
use s4logs_core::store::ObjectStore;
use s4logs_gateway::{
    AuthMode, CwForward, Gateway, GatewayConfig, NoopCwForward, ProbedStore, RoutingConfig,
    SdkCwForward, TlsConfig,
};

use crate::aws;
use crate::cli::{AuthModeArg, GlobalArgs, ServeArgs, UsageError};

/// Resolve the TLS configuration from `--tls-cert` / `--tls-key`.
///
/// - Both present → `Some(TlsConfig::Pem { .. })` (HTTPS).
/// - Neither present → `None` (plaintext HTTP, the v1.0.0 default).
/// - Exactly one present → [`UsageError`]: the pair is required together
///   (PEM cert and key are meaningless apart).
///
/// ACME is deliberately not exposed as a CLI flag in v1 — it remains available
/// in the `s4-tls` crate for later.
fn resolve_tls(args: &ServeArgs) -> Result<Option<TlsConfig>, UsageError> {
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

pub async fn run(global: &GlobalArgs, args: &ServeArgs) -> Result<()> {
    let bucket = global.require_bucket()?;
    let account = global.require_account()?;
    // Validate the TLS flags before any AWS setup so a usage error (cert
    // without key, or vice versa) fails fast with exit code 2.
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

    let auth = match args.auth_mode {
        AuthModeArg::None => {
            if args.auth_access_key.is_some() || args.auth_secret.is_some() {
                tracing::warn!(
                    "--auth-access-key/--auth-secret are ignored without --auth-mode sigv4"
                );
            }
            AuthMode::None
        }
        AuthModeArg::Sigv4 => match (&args.auth_access_key, &args.auth_secret) {
            (Some(access_key), Some(secret_key)) => AuthMode::SigV4 {
                access_key: access_key.clone(),
                secret_key: secret_key.clone(),
            },
            _ => {
                return Err(UsageError(
                    "--auth-mode sigv4 requires --auth-access-key and --auth-secret \
                     (or S4LOGS_AUTH_ACCESS_KEY / S4LOGS_AUTH_SECRET)"
                        .into(),
                )
                .into());
            }
        },
    };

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
        },
        // ProbedStore turns /ready into a real (cached) S3 listing probe.
        Arc::new(ProbedStore::new(store)),
        forward,
    );
    match tls {
        Some(tls) => {
            tracing::info!(listen = %args.listen, "serving over TLS (PEM)");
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
    fn key_without_cert_is_usage_error() {
        let args = serve_args(&["--tls-key", "/k.pem"]);
        let err = resolve_tls(&args).expect_err("key alone must be a usage error");
        assert!(err.0.contains("--tls-cert"), "message: {}", err.0);
    }
}
