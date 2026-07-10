//! Process-isolated crypto-provider test.
//!
//! The rustls process-default `CryptoProvider` is global state, and rustls
//! builders auto-install the sole compiled provider on first use — so the
//! fact that `serve` installs the provider *itself, up front* is only
//! observable in a process where nothing else has touched rustls yet. This
//! file is its own test binary (own process) with exactly one test for that
//! reason; do not add tests here that construct rustls configs first.

use std::net::SocketAddr;

use s4_tls::{TlsConfig, TlsError, serve};

#[tokio::test]
async fn serve_installs_the_process_crypto_provider_before_any_rustls_builder() {
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_none(),
        "test invariant: no provider may be installed before serve runs \
         (this test must stay alone in its own binary)"
    );

    // Nonexistent PEM paths: `serve` fails at certificate load, which happens
    // BEFORE any rustls builder runs — so no auto-install can mask a missing
    // explicit install.
    let tls = TlsConfig::Pem {
        cert_path: "/nonexistent/s4-tls-test/cert.pem".into(),
        key_path: "/nonexistent/s4-tls-test/key.pem".into(),
    };
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("static addr");
    let err = serve(axum::Router::new(), addr, &tls, async {})
        .await
        .expect_err("missing PEM files must fail serve");
    assert!(matches!(err, TlsError::Io(_)), "expected Io, got {err:?}");

    assert!(
        rustls::crypto::CryptoProvider::get_default().is_some(),
        "serve must install the aws-lc-rs process provider before doing \
         anything else with rustls (AWS SDK coexistence contract, lib.rs \
         'Provider' section)"
    );
}
