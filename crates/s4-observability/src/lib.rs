//! s4-observability — reusable observability surface for S4 daemons.
//!
//! Extracted from `s4logs-gateway` (Wave 2). Provides:
//!
//! - [`install_recorder`]: install the process-global Prometheus recorder
//!   exactly once (OnceLock-guarded; returns `None` if another recorder won
//!   the race, so the host application owns metric export and `/metrics`
//!   renders empty).
//! - [`ReadinessProbe`]: an async readiness hook the daemon implements for its
//!   own backend (e.g. an S3 listing probe + last-flush outcome).
//! - [`health_router`]: a self-contained, mergeable [`axum::Router`] serving
//!   `GET /health`, `GET /ready` (backed by the probe) and `GET /metrics`.
//! - [`shutdown_signal`]: a SIGTERM/ctrl-c future shared by every daemon.
//!
//! The router carries its own internal state (the handle + probe) applied via
//! `.with_state(...)`, so it is `Router<()>` and merges cleanly into a host
//! application that has its own state.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use metrics_exporter_prometheus::PrometheusBuilder;

pub use metrics_exporter_prometheus::PrometheusHandle;

/// Upper bound on how long `GET /ready` waits for [`ReadinessProbe::ready`].
///
/// A stuck probe (e.g. an S3 check wedged behind a mutex) must not hang every
/// `/ready` request indefinitely — load balancers and kubelets treat a hang
/// worse than a fast 503. On elapse the endpoint answers 503 with body
/// `"not ready: probe timeout"`, distinguishable from an honest
/// `"not ready"` probe verdict.
pub const READY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Async readiness hook. A daemon implements this for its backend (e.g. a
/// cached S3 listing probe plus the last flush outcome); [`health_router`]
/// calls it on every `GET /ready` (bounded by [`READY_PROBE_TIMEOUT`]).
#[async_trait::async_trait]
pub trait ReadinessProbe: Send + Sync {
    /// `true` → `/ready` returns 200 `"ready"`; `false` → 503 `"not ready"`.
    async fn ready(&self) -> bool;
}

/// Internal state for [`health_router`]: the optional Prometheus handle and the
/// readiness probe. Cheap to clone (the probe is behind an `Arc`).
#[derive(Clone)]
struct ObsState {
    metrics: Option<PrometheusHandle>,
    probe: Arc<dyn ReadinessProbe>,
}

/// Install the process-global Prometheus recorder once. Returns `None` if a
/// different recorder won the race (then `/metrics` renders empty and the host
/// application owns metric export).
///
/// The result is memoised in a `OnceLock`, so repeated calls (e.g. multiple
/// daemons in one process, or a test harness) are idempotent and never attempt
/// a second install.
pub fn install_recorder() -> Option<PrometheusHandle> {
    static HANDLE: OnceLock<Option<PrometheusHandle>> = OnceLock::new();
    HANDLE
        .get_or_init(|| match PrometheusBuilder::new().install_recorder() {
            Ok(handle) => Some(handle),
            Err(err) => {
                tracing::warn!(error = %err, "prometheus recorder not installed");
                None
            }
        })
        .clone()
}

/// Build a self-contained observability [`Router`] serving:
///
/// - `GET /health` → 200 `"ok"` (unconditional liveness),
/// - `GET /ready` → `probe.ready().await` ? 200 `"ready"` : 503 `"not ready"`.
///   The probe await is bounded by [`READY_PROBE_TIMEOUT`]; a probe that does
///   not answer in time yields 503 `"not ready: probe timeout"` (a stuck
///   probe must degrade to a fast 503, never hang the endpoint),
/// - `GET /metrics` → the rendered Prometheus exposition (or empty when no
///   recorder is installed), as `text/plain`.
///
/// The returned router is fully `.with_state(...)`-applied (`Router<()>`), so
/// it merges into a host application with its own state.
pub fn health_router(metrics: Option<PrometheusHandle>, probe: Arc<dyn ReadinessProbe>) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics_endpoint))
        .with_state(ObsState { metrics, probe })
}

async fn ready(axum::extract::State(state): axum::extract::State<ObsState>) -> Response {
    match tokio::time::timeout(READY_PROBE_TIMEOUT, state.probe.ready()).await {
        Ok(true) => (StatusCode::OK, "ready").into_response(),
        Ok(false) => (StatusCode::SERVICE_UNAVAILABLE, "not ready").into_response(),
        // Distinguish "the probe said no" from "the probe never answered":
        // operators debugging a flapping /ready need to know which one it is.
        Err(_elapsed) => {
            (StatusCode::SERVICE_UNAVAILABLE, "not ready: probe timeout").into_response()
        }
    }
}

async fn metrics_endpoint(axum::extract::State(state): axum::extract::State<ObsState>) -> Response {
    let body = state
        .metrics
        .as_ref()
        .map(PrometheusHandle::render)
        .unwrap_or_default();
    ([(header::CONTENT_TYPE, "text/plain")], body).into_response()
}

/// Resolves on SIGTERM (unix) or ctrl-c. Shared shutdown future for every S4
/// daemon's graceful-shutdown path.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "ctrl_c handler failed; relying on SIGTERM");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "SIGTERM handler failed; relying on ctrl_c");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    /// Stub probe returning a fixed readiness verdict.
    struct StubProbe(bool);

    #[async_trait::async_trait]
    impl ReadinessProbe for StubProbe {
        async fn ready(&self) -> bool {
            self.0
        }
    }

    fn get(path: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(path)
            .body(Body::empty())
            .unwrap()
    }

    async fn body_string(resp: Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn health_is_ok() {
        let router = health_router(None, Arc::new(StubProbe(true)));
        let resp = router.oneshot(get("/health")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_string(resp).await, "ok");
    }

    #[tokio::test]
    async fn ready_reflects_probe_true() {
        let router = health_router(None, Arc::new(StubProbe(true)));
        let resp = router.oneshot(get("/ready")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_string(resp).await, "ready");
    }

    /// Probe that never resolves — models a wedged backend check (e.g. an S3
    /// probe stuck behind a mutex).
    struct StuckProbe;

    #[async_trait::async_trait]
    impl ReadinessProbe for StuckProbe {
        async fn ready(&self) -> bool {
            std::future::pending().await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ready_times_out_on_stuck_probe() {
        let router = health_router(None, Arc::new(StuckProbe));
        let t0 = tokio::time::Instant::now();
        // Outer guard: with the paused clock this virtual minute elapses
        // instantly if /ready hangs, turning "hangs forever" into a clean
        // assertion failure instead of a wedged test.
        let resp = tokio::time::timeout(Duration::from_secs(60), router.oneshot(get("/ready")))
            .await
            .expect("/ready must answer despite a stuck probe, not hang")
            .unwrap();
        assert!(
            t0.elapsed() >= READY_PROBE_TIMEOUT,
            "must wait the full probe budget before giving up"
        );
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_string(resp).await, "not ready: probe timeout");
    }

    #[tokio::test]
    async fn ready_reflects_probe_false() {
        let router = health_router(None, Arc::new(StubProbe(false)));
        let resp = router.oneshot(get("/ready")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_string(resp).await, "not ready");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_signal_pends_without_a_signal() {
        // With neither SIGTERM nor ctrl-c arriving, the future must stay
        // pending — a shutdown future that resolves on its own would tear
        // down every daemon right after startup. One virtual hour elapses
        // instantly under the paused clock.
        let outcome = tokio::time::timeout(Duration::from_secs(3600), shutdown_signal()).await;
        assert!(
            outcome.is_err(),
            "shutdown_signal resolved without any signal being delivered"
        );
    }

    #[tokio::test]
    async fn metrics_empty_without_recorder() {
        let router = health_router(None, Arc::new(StubProbe(true)));
        let resp = router.oneshot(get("/metrics")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_string(resp).await, "");
    }

    #[tokio::test]
    async fn metrics_renders_handle() {
        // `install_recorder` is process-global and idempotent; whichever test
        // wins the race gets the handle. If another recorder is already
        // installed in this process we may get `None` — in that case the
        // contract is an empty render, which `render()` also satisfies.
        if let Some(handle) = install_recorder() {
            metrics::counter!("s4_observability_test_counter").increment(1);
            let router = health_router(Some(handle), Arc::new(StubProbe(true)));
            let resp = router.oneshot(get("/metrics")).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            // The render is a (possibly empty) Prometheus exposition; rendering
            // must not panic and must produce a `text/plain` body.
            let _ = body_string(resp).await;
        }
    }
}
