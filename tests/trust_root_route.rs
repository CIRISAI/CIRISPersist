//! v63.0.0 — the edition-2 trust-root body is served at
//! `/v1/trust-root/statements`; the two earlier paths are not routes (404), so
//! an old Verify client is never answered with edition 2.
#![cfg(all(feature = "server", feature = "sqlite"))]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ciris_persist::server::{trust_root_router, TRUST_ROOT_STATEMENTS_PATH};
use ciris_persist::store::test_backend::test_backend;
use http_body_util::BodyExt;
use tower::Service;

async fn get(path: &str) -> (StatusCode, Vec<u8>) {
    let mut router = trust_root_router(Arc::new(test_backend()));
    let req = Request::builder()
        .uri(path)
        .body(Body::empty())
        .expect("request");
    let resp = router.call(req).await.expect("infallible");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, bytes.to_vec())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_statements_path_serves_and_both_earlier_paths_are_404() {
    assert_eq!(TRUST_ROOT_STATEMENTS_PATH, "/v1/trust-root/statements");
    let (status, body) = get(TRUST_ROOT_STATEMENTS_PATH).await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(v, serde_json::json!({ "statements": [] }));
    for old in ["/v1/trust-root/bundle", "/v1/steward-key"] {
        let (status, _) = get(old).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{old} must 404");
    }
}
