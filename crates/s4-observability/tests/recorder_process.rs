//! Process-isolated recorder tests.
//!
//! `install_recorder` installs a process-global Prometheus recorder, so its
//! success path can only be asserted deterministically in a binary where
//! nothing else races for the slot. Integration tests run as their own
//! process — the crate's unit tests (which also touch `install_recorder`)
//! cannot interfere here.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use s4_observability::{ReadinessProbe, health_router, install_recorder};
use tower::ServiceExt;

struct AlwaysReady;

#[async_trait::async_trait]
impl ReadinessProbe for AlwaysReady {
    async fn ready(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn install_recorder_returns_handle_and_metrics_render_registered_counters() {
    // First (and only) install in this process must win the slot.
    let handle = install_recorder().expect("first install in a fresh process must return Some");

    // Memoised: a second call must hand back the same outcome, not attempt
    // (and fail) a second install.
    assert!(install_recorder().is_some(), "repeat call must stay Some");

    metrics::counter!("s4_observability_itest_counter").increment(3);

    let router = health_router(Some(handle), Arc::new(AlwaysReady));
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .expect("static request"),
        )
        .await
        .expect("router must answer");

    assert_eq!(resp.status(), StatusCode::OK);
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .expect("/metrics must declare a content type")
        .to_str()
        .expect("ascii content type")
        .to_owned();
    assert_eq!(content_type, "text/plain");

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    let body = String::from_utf8(bytes.to_vec()).expect("utf8 exposition");
    assert!(
        body.contains("s4_observability_itest_counter"),
        "rendered exposition must contain the registered counter, got: {body:?}"
    );
    assert!(
        body.contains('3'),
        "rendered exposition must contain the incremented value, got: {body:?}"
    );
}
