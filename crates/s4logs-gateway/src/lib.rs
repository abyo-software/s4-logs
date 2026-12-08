//! s4logs-gateway — Mode B (迂回). Wave 1C implements this crate; wave 3F
//! hardens it (WAL, SigV4, real /ready, pagination, backpressure).
//!
//! Contract: DESIGN.md §8 + §11.1–11.2. AWS JSON 1.1 dispatch on
//! `X-Amz-Target: Logs_20140328.*`, first-match-wins TOML routing,
//! per-log-group `ChunkWriter` buffers with size/age/shutdown flush, CW
//! passthrough, /health /ready /metrics.
//!
//! # Durability / security posture (honest notes)
//!
//! - **Unauthenticated serving is loopback-only.** Default
//!   [`AuthMode::None`] ignores the `Authorization` header, so
//!   [`Gateway::serve`] / [`Gateway::serve_tls`] /
//!   [`Gateway::serve_listener`] refuse (with
//!   [`GatewayError::UnauthenticatedExposure`]) to listen on a
//!   non-loopback address unless SigV4 is configured
//!   ([`GatewayConfig::auth`], DESIGN.md §11.2) or the embedder sets
//!   [`GatewayConfig::allow_unauthenticated_non_loopback`] (CLI:
//!   `--insecure-allow-unauthenticated`), which logs at ERROR on every
//!   start.
//! - **Buffer durability** (DESIGN.md §8.3, §11.1): by default events
//!   routed to S3 sit in process memory until a flush trigger fires; a
//!   crash loses up to `flush_bytes` / `flush_interval` worth of events per
//!   (group, date) buffer. With `wal_dir` set, every accepted event is
//!   fsynced to a write-ahead log before the PutLogEvents 200 and replayed
//!   on startup — at-least-once, duplicates possible after a crash (see
//!   `crate::wal` for the precise contract).
//!
//! # Usage (CLI `s4logs serve`)
//!
//! ```ignore
//! let routing = RoutingConfig::from_toml_str(&fs::read_to_string(path)?)?;
//! let gateway = Gateway::new(
//!     GatewayConfig { account, routing, flush_bytes, flush_interval, ..Default::default() },
//!     Arc::new(ProbedStore::new(ObjectStore::new(s3_client, bucket, &prefix))),
//!     Arc::new(SdkCwForward::new(cw_client)),                   // or NoopCwForward
//! );
//! gateway.serve("127.0.0.1:8080".parse()?).await?;              // SIGTERM/ctrl_c → flush → exit
//! ```

pub mod api;
pub mod auth;
pub mod buffer;
pub mod forward;
pub mod handlers;
pub mod registry;
pub mod routing;
pub mod sink;
pub mod wal;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use s4_observability::shutdown_signal;
use s4logs_core::chunk::ChunkConfig;
use thiserror::Error;
use tokio::net::TcpListener;

pub use crate::auth::{AuthMode, KeyEntry, Keyring, KeyringError};
pub use crate::buffer::{BufferConfig, BufferError, BufferManager};
pub use crate::forward::{CwForward, NoopCwForward, SdkCwForward};
pub use crate::routing::{RouteAction, RoutingConfig, RoutingError};
pub use crate::sink::{GatewaySink, ProbedStore};
/// TLS configuration surface (PEM or ACME) re-exported from `s4-tls` so
/// embedders and the CLI configure TLS through the gateway crate.
pub use s4_tls::{PemPaths, TlsConfig};

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GatewayError {
    #[error("gateway server io error")]
    Io(#[from] std::io::Error),
    #[error("final buffer flush failed on shutdown")]
    Flush(#[source] BufferError),
    #[error("wal replay failed on startup")]
    WalReplay(#[source] BufferError),
    #[error("tls serving failed")]
    Tls(#[source] s4_tls::TlsError),
    /// Refusing to serve without authentication on a non-loopback address.
    #[error(
        "refusing to serve unauthenticated on non-loopback address {addr}: configure SigV4 \
         (GatewayConfig::auth) or explicitly opt in with allow_unauthenticated_non_loopback"
    )]
    UnauthenticatedExposure { addr: SocketAddr },
    /// SigV4 is configured but the credentials are unusable (empty or
    /// whitespace-only id / secret / token): refuse to start (fail closed).
    #[error("refusing to serve: SigV4 credentials are invalid: {0}")]
    InvalidCredentials(String),
}

/// `true` when `addr` only accepts connections from the local host
/// (`127.0.0.0/8`, `::1`, or an IPv4-mapped loopback). Unspecified
/// addresses (`0.0.0.0`, `::`) and every routable address are exposed.
pub fn is_loopback_bind(addr: &SocketAddr) -> bool {
    addr.ip().to_canonical().is_loopback()
}

/// Gateway configuration (CLI flags map 1:1 — DESIGN.md §8.3, §11.1–11.2).
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// `--account`; `ChunkLocation::account` partition label.
    pub account: String,
    /// Compiled `--routing-config` TOML (default: everything → s3).
    pub routing: RoutingConfig,
    /// `--flush-bytes` (default 8 MiB uncompressed).
    pub flush_bytes: u64,
    /// `--flush-interval` (default 60 s, oldest-event age).
    pub flush_interval: Duration,
    /// Chunk frame target / zstd level (defaults from s4logs-core).
    pub chunk: ChunkConfig,
    /// `--wal-dir` (default `None` = memory-only buffering, DESIGN.md
    /// §11.1). When set, accepted events are fsynced here before the
    /// PutLogEvents response and replayed on startup.
    pub wal_dir: Option<PathBuf>,
    /// `--auth-mode` plus either the legacy single pair
    /// (`--auth-access-key`/`--auth-secret` → [`AuthMode::sigv4_single`])
    /// or a keyring TOML file ([`Keyring::from_toml_file`]). Default
    /// [`AuthMode::None`] (DESIGN.md §11.2).
    pub auth: AuthMode,
    /// `--max-buffered-bytes` (default 256 MiB): cap on total uncompressed
    /// buffered bytes; beyond it the largest buffer is force-flushed, then
    /// requests get 503 backpressure.
    pub max_buffered_bytes: u64,
    /// Explicit opt-in to serve with [`AuthMode::None`] on a non-loopback
    /// address (CLI: `--insecure-allow-unauthenticated`). Default `false`:
    /// the serve entry points return
    /// [`GatewayError::UnauthenticatedExposure`] instead. When `true` and
    /// the bind is exposed, every start logs an ERROR. Only for deployments
    /// where something in front of the gateway authenticates every request.
    pub allow_unauthenticated_non_loopback: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        let b = BufferConfig::default();
        Self {
            account: b.account,
            routing: RoutingConfig::default(),
            flush_bytes: b.flush_bytes,
            flush_interval: b.flush_interval,
            chunk: b.chunk,
            wal_dir: b.wal_dir,
            auth: AuthMode::None,
            max_buffered_bytes: b.max_buffered_bytes,
            allow_unauthenticated_non_loopback: false,
        }
    }
}

/// The Mode B gateway: axum app + buffer manager + sweep + shutdown flush.
pub struct Gateway {
    state: handlers::AppState,
    buffers: Arc<BufferManager>,
    flush_interval: Duration,
    authenticated: bool,
    credentials_error: Option<String>,
    allow_unauthenticated_non_loopback: bool,
}

impl Gateway {
    pub fn new(
        cfg: GatewayConfig,
        sink: Arc<dyn GatewaySink>,
        forward: Arc<dyn CwForward>,
    ) -> Self {
        let authenticated = !matches!(cfg.auth, AuthMode::None);
        // Validated here (Gateway::new is infallible) and reported by every
        // serve entry point before binding.
        let credentials_error = match &cfg.auth {
            AuthMode::SigV4 { keyring } => keyring.validate().err().map(|e| e.to_string()),
            AuthMode::None => None,
        };
        let allow_unauthenticated_non_loopback = cfg.allow_unauthenticated_non_loopback;
        let buffers = Arc::new(BufferManager::new(
            BufferConfig {
                account: cfg.account,
                flush_bytes: cfg.flush_bytes,
                flush_interval: cfg.flush_interval,
                chunk: cfg.chunk,
                wal_dir: cfg.wal_dir,
                max_buffered_bytes: cfg.max_buffered_bytes,
            },
            sink,
        ));
        let state = handlers::AppState::new(
            cfg.routing,
            buffers.clone(),
            forward,
            cfg.auth,
            s4_observability::install_recorder(),
        );
        Self {
            state,
            buffers,
            flush_interval: cfg.flush_interval,
            authenticated,
            credentials_error,
            allow_unauthenticated_non_loopback,
        }
    }

    /// Secure-by-default exposure guard, run before any socket is bound or
    /// served: unauthenticated + non-loopback is refused unless explicitly
    /// allowed, and the allowed case is logged at ERROR on every start.
    fn check_exposure(&self, addr: SocketAddr) -> Result<(), GatewayError> {
        if let Some(msg) = &self.credentials_error {
            return Err(GatewayError::InvalidCredentials(msg.clone()));
        }
        if self.authenticated || is_loopback_bind(&addr) {
            return Ok(());
        }
        if !self.allow_unauthenticated_non_loopback {
            return Err(GatewayError::UnauthenticatedExposure { addr });
        }
        tracing::error!(
            addr = %addr,
            "INSECURE: serving WITHOUT authentication on a non-loopback address \
             (--insecure-allow-unauthenticated). Anyone who can reach this port can \
             write arbitrary log events into the archive, forward events to CloudWatch \
             with this gateway's AWS credentials, and enumerate log groups/streams. \
             Only run this way behind a component that authenticates every request."
        );
        Ok(())
    }

    /// The axum application — used directly by tests
    /// (`tower::ServiceExt::oneshot`) and embedders.
    pub fn app(&self) -> axum::Router {
        handlers::build_app(self.state.clone())
    }

    /// Buffer manager handle (tests / embedders: explicit `flush_all`).
    pub fn buffers(&self) -> Arc<BufferManager> {
        self.buffers.clone()
    }

    /// Bind `addr` and serve plaintext HTTP until SIGTERM / ctrl_c, then stop
    /// accepting, flush all buffers, and return.
    pub async fn serve(self, addr: SocketAddr) -> Result<(), GatewayError> {
        self.check_exposure(addr)?;
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(addr = %addr, "s4logs gateway listening");
        self.serve_checked(listener, shutdown_signal()).await
    }

    /// Like [`Gateway::serve`] but with a caller-provided listener and
    /// shutdown future (tests bind port 0 and trigger shutdown manually).
    ///
    /// WAL replay (DESIGN.md §11.1) happens here, before any request is
    /// served — connections arriving meanwhile queue in the accept backlog.
    pub async fn serve_listener<F>(
        self,
        listener: TcpListener,
        shutdown: F,
    ) -> Result<(), GatewayError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.check_exposure(listener.local_addr()?)?;
        self.serve_checked(listener, shutdown).await
    }

    /// [`Gateway::serve_listener`] after the exposure guard has run.
    async fn serve_checked<F>(self, listener: TcpListener, shutdown: F) -> Result<(), GatewayError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let app = self.app();
        // Shared lifecycle: WAL replay → start sweeper. The plaintext path
        // serves via `axum::serve`; the TLS path (`serve_tls`) serves via
        // `s4_tls::serve`. Both then run the identical stop-sweeper + flush
        // teardown so the two paths cannot drift.
        let sweeper = self.start_lifecycle().await?;
        let served = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await;
        self.finish_lifecycle(sweeper, served.map_err(GatewayError::Io))
            .await
    }

    /// Bind `addr` and serve HTTPS (TLS termination via `s4-tls`) until
    /// SIGTERM / ctrl_c, then stop accepting, flush all buffers, and return.
    ///
    /// Mirrors [`Gateway::serve_listener`]'s lifecycle exactly (WAL replay →
    /// spawn sweeper → SERVE → stop sweeper → `flush_all`); only the serving
    /// primitive differs (`s4_tls::serve` instead of `axum::serve`). The
    /// shutdown trigger is the shared [`s4_observability::shutdown_signal`].
    pub async fn serve_tls(self, addr: SocketAddr, tls: TlsConfig) -> Result<(), GatewayError> {
        self.check_exposure(addr)?;
        let app = self.app();
        tracing::info!(addr = %addr, "s4logs gateway listening (TLS)");
        let sweeper = self.start_lifecycle().await?;
        let served = s4_tls::serve(app, addr, &tls, shutdown_signal())
            .await
            .map_err(GatewayError::Tls);
        self.finish_lifecycle(sweeper, served).await
    }

    /// WAL replay (DESIGN.md §11.1) before any request is served, then spawn
    /// the age-flush sweeper. Returned handle is stopped + awaited by
    /// [`Gateway::finish_lifecycle`].
    async fn start_lifecycle(&self) -> Result<SweeperHandle, GatewayError> {
        self.buffers
            .replay_wal()
            .await
            .map_err(GatewayError::WalReplay)?;
        // The sweeper must be stopped *cooperatively*: `abort()` could land
        // mid-`sweep_expired`, after buffers were taken but before
        // `put_chunk` completed — dropping acknowledged events at the
        // cancelled await (caught by the wave-3H soak). The oneshot is only
        // polled between sweeps, so an in-flight flush always completes
        // before the task exits.
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(sweep_loop(
            self.buffers.clone(),
            sweep_period(self.flush_interval),
            stop_rx,
        ));
        Ok(SweeperHandle { stop_tx, task })
    }

    /// Stop the sweeper cooperatively and flush all buffers. `served` is the
    /// serve loop's outcome; a flush error supersedes a clean serve, but a
    /// serve error is surfaced even if the final flush succeeds.
    async fn finish_lifecycle(
        self,
        sweeper: SweeperHandle,
        served: Result<(), GatewayError>,
    ) -> Result<(), GatewayError> {
        let _ = sweeper.stop_tx.send(());
        if let Err(err) = sweeper.task.await {
            // Panic inside the sweeper: events it was flushing are still in
            // the WAL (delete-after-flush), so proceed to flush_all rather
            // than bailing out.
            tracing::error!(error = %err, "sweeper task failed during shutdown");
        }
        tracing::info!("shutdown: flushing all buffers");
        let flushed = self.buffers.flush_all().await;
        served?;
        flushed.map_err(GatewayError::Flush)
    }
}

/// Cooperative-stop handle for the age-flush sweeper task.
struct SweeperHandle {
    stop_tx: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

/// Age-flush sweep cadence: a quarter of the flush interval, clamped to
/// [100 ms, 1 s] so the age bound is honored with ≤1 s slack.
fn sweep_period(flush_interval: Duration) -> Duration {
    (flush_interval / 4).clamp(Duration::from_millis(100), Duration::from_secs(1))
}

async fn sweep_loop(
    buffers: Arc<BufferManager>,
    period: Duration,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) {
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => buffers.sweep_expired().await,
            _ = &mut stop => break,
        }
    }
}
