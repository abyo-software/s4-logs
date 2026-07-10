//! End-to-end serve tests: real sockets, real TLS.
//!
//! Covers what the unit tests cannot: `serve` → `serve_pem` actually binding,
//! terminating TLS (which requires `ensure_crypto_provider` to have run), and
//! `spawn_graceful_shutdown` actually ending the serve future. The ACME test
//! pins the pre-certificate half of `serve_acme` (bind, accept, hardened
//! cache dir, graceful shutdown) — certificate acquisition itself needs a
//! live ACME directory and stays untested locally (see the note on
//! `serve_acme` in lib.rs).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use s4_tls::{TlsConfig, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Reserve an ephemeral 127.0.0.1 port. The probe listener is dropped before
/// the server binds, so another process could steal the port in between —
/// an accepted, test-only race.
fn ephemeral_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
    listener.local_addr().expect("local addr")
}

/// Bounded-retry TCP connect: the server task binds asynchronously.
async fn connect_when_up(addr: SocketAddr) -> tokio::net::TcpStream {
    for _ in 0..100 {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => return stream,
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    panic!("server on {addr} never started accepting connections");
}

#[tokio::test]
async fn serve_pem_tls_roundtrip_then_graceful_shutdown() {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("self-signed");
    let dir = tempfile::TempDir::new().expect("tempdir");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write key");

    let addr = ephemeral_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let router = axum::Router::new().route("/", axum::routing::get(|| async { "hello-tls" }));
    let tls = TlsConfig::Pem {
        cert_path,
        key_path,
    };
    let server = tokio::spawn(async move {
        serve(router, addr, &tls, async {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let tcp = connect_when_up(addr).await;

    // Client trusting exactly the test certificate. Built after the server is
    // demonstrably up, so the process crypto provider `serve` installs is in
    // place for the client-side builder too.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).expect("trust test cert");
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("sni");
    let mut tls_stream = connector
        .connect(server_name, tcp)
        .await
        .expect("TLS handshake against serve() must succeed");

    tls_stream
        .write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .await
        .expect("write request");
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    // `connection: close` — read until EOF; tolerate a torn final read (a
    // peer that skips close_notify) once the response bytes are in hand.
    loop {
        match tls_stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200"), "response was: {text}");
    assert!(text.contains("hello-tls"), "response was: {text}");
    drop(tls_stream);

    shutdown_tx
        .send(())
        .expect("server task must still be alive");
    let served = tokio::time::timeout(Duration::from_secs(15), server)
        .await
        .expect("serve must return once the shutdown future resolves")
        .expect("serve task must not panic");
    served.expect("serve must return Ok after graceful shutdown");
}

#[tokio::test]
async fn serve_acme_binds_serves_and_shuts_down_before_any_certificate() {
    // No certificate can be issued here ("localhost" is not issuable and no
    // live ACME directory is assumed reachable); this pins everything the
    // ACME path must do *before* issuance: harden + create the cache dir,
    // bind the listener, accept TCP, and shut down gracefully. The background
    // driver's failed directory fetches are logged, never fatal, by design.
    // `staging: true` so any stray network attempt could only ever hit the
    // staging directory.
    let dir = tempfile::TempDir::new().expect("tempdir");
    let cache_dir = dir.path().join("acme-cache");
    let addr = ephemeral_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let tls = TlsConfig::Acme {
        domains: vec!["localhost".into()],
        contacts: vec!["admin@example.invalid".into()],
        cache_dir: cache_dir.clone(),
        staging: true,
    };
    let server = tokio::spawn(async move {
        serve(axum::Router::new(), addr, &tls, async {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // The listener must accept TCP even with no certificate yet (a TLS
    // handshake would fail at cert resolution — deliberately not asserted).
    let tcp = connect_when_up(addr).await;
    drop(tcp);

    // The cache dir was created — and on unix made private — before serving.
    assert!(cache_dir.is_dir(), "cache dir must have been created");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cache_dir)
            .expect("cache dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "cache dir must be private");
    }

    shutdown_tx
        .send(())
        .expect("server task must still be alive");
    let served = tokio::time::timeout(Duration::from_secs(15), server)
        .await
        .expect("serve must return once the shutdown future resolves")
        .expect("serve task must not panic");
    served.expect("serve must return Ok after graceful shutdown");
}
