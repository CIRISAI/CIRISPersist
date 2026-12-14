//! axum HTTP listener — Phase 1.1 deployment shape (FSD §1).
//!
//! # Mission alignment (MISSION.md §2 — `server/`)
//!
//! The network edge. Verification is meaningless if the wire edge is
//! exploitable. Memory-safe parsing of untrusted bytes is the
//! recurring CVE class for federation services; Rust's static
//! guarantees are the answer.
//!
//! Constraint: bounded queue; backpressure via 429, never via dropping
//! bytes silently. Every error response is a defined type, not an
//! opportunistic string.
//!
//! Endpoints (TRACE_WIRE_FORMAT.md §1):
//!   - `POST /api/v1/accord/events` — submit a batch envelope.
//!   - `GET /health` — liveness + queue depth + journal pending count.
//!   - `GET /v1/trust-root/statements` ([`trust_root_router`]) — the CC 5.3.4
//!     edition-2 body `{"statements": [hex, …]}`: the held voices of the
//!     bundles in force. v63.0.0: moved from `/v1/trust-root/bundle` and
//!     `/v1/steward-key`, which are not served (404): old Verify clients
//!     parse the v4 body at those paths and must never be answered with
//!     edition 2.
//!   - [`edition2::router`] / [`edition2::serve_router`] (v62.0.0, opt-in) —
//!     edition-2 statement ingest, the serve listing, the bundles in force.
//!
//! Status codes (TRACE_WIRE_FORMAT.md §1, §12 + FSD §3.4 #5):
//!   - 200 — accepted (queued for persistence).
//!   - 422 — schema-version / required-field / shape failure.
//!   - 429 — queue full (mission backpressure; agent retries).
//!   - 503 — persister closed (lens shutting down).

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::federation::FederationDirectory;
use crate::journal::Journal;
use crate::queue::{IngestHandle, QueueError};
use crate::store::Backend;

// v62.0.0 (JSON-cut slice D) — the edition-2 routes, an opt-in router.
pub mod edition2;
pub mod pipeline;
#[cfg(feature = "secrets-server")]
pub mod secrets;

/// Server state shared across handlers.
///
/// # Type parameter `F`
///
/// v1.1.0 (CIRISPersist#33 part 3) introduced the `F: FederationDirectory`
/// type parameter so the `POST /api/v1/pipeline/ingest` route can call
/// `verify_hybrid_via_directory` against whichever concrete backend the
/// deployment composed (memory / postgres / sqlite). The
/// `FederationDirectory` trait uses Rust 1.75+ `async fn in trait`
/// (`impl Future + Send` return-position syntax) which is NOT
/// object-safe, so we can't hide it behind `Arc<dyn _>`. Composing the
/// server pins a concrete backend, mirroring the `BackendDispatch`
/// shape on [`crate::Engine`].
///
/// Callers that don't need the new route can use any `F` —
/// `store::test_backend::test_backend()` for tests is the conventional choice.
pub struct AppState<F>
where
    F: FederationDirectory + Backend + 'static,
{
    /// Producer-side handle into the bounded ingest queue.
    pub handle: IngestHandle,
    /// Shared local journal for outage tolerance (FSD §3.4 #2).
    pub journal: Arc<Journal>,
    /// v1.1.0 (CIRISPersist#33 part 3) — federation directory used by
    /// the pipeline ingest route to look up the edge's hybrid pubkey
    /// pair for signature verification. Same directory the legacy
    /// trace-verify path consults (`Backend::lookup_public_key`)
    /// inside the persister — mission constraint MISSION.md §3
    /// anti-pattern #3: one path for key lookup.
    pub directory: Arc<F>,
}

// Manual `Clone` impl — derive would require `F: Clone`, but we only
// need `Arc<F>` to clone and `IngestHandle` is already `Clone`.
impl<F> Clone for AppState<F>
where
    F: FederationDirectory + Backend + 'static,
{
    fn clone(&self) -> Self {
        Self {
            handle: self.handle.clone(),
            journal: self.journal.clone(),
            directory: self.directory.clone(),
        }
    }
}

/// Maximum body size for `POST /api/v1/accord/events`.
///
/// THREAT_MODEL.md AV-7: 8 MiB caps the largest legitimate
/// production fixture (a `full_traces` 16-component trace lands
/// at ~3 MB) with 2.6× headroom. Larger bodies hit
/// `413 Payload Too Large` before reaching the queue or backend.
/// The lens deployment-edge proxy can also enforce a body cap;
/// this is defense-in-depth at the crate level.
pub const MAX_INGEST_BODY_BYTES: usize = 8 * 1024 * 1024;

/// CC 5.3.4 — the trust-root route (v63.0.0: moved from
/// `/v1/trust-root/bundle`; no alias).
pub const TRUST_ROOT_STATEMENTS_PATH: &str = "/v1/trust-root/statements";

/// The trust-root router: `GET` [`TRUST_ROOT_STATEMENTS_PATH`] and nothing else.
/// v63.0.0: the earlier paths (`/v1/trust-root/bundle`, `/v1/steward-key`) are
/// not routes, so they answer 404.
pub fn trust_root_router<F>(directory: Arc<F>) -> axum::Router
where
    F: FederationDirectory + 'static,
{
    axum::Router::new()
        .route(
            TRUST_ROOT_STATEMENTS_PATH,
            axum::routing::get(get_trust_root_statements::<F>),
        )
        .with_state(directory)
}

/// CC 5.3.4 — the trust-root route: the edition-2 body
/// ([`edition2::TrustRootStatements`]), the held named rows and voices of each
/// `ceg-genesis-bundle/2` in force, in lineage order. A node that holds no
/// genesis serves an empty `statements` list — honest, not an error.
///
/// v62.0.0 (C5-fix1; ceremony gap 1): the bundle/1 JSON body (the compiled-in
/// v4 GenesisBundle with the `ciris-canonical` row beside it) is deleted with
/// the baked genesis, so this route no longer depends on the earlier-form
/// switch.
async fn get_trust_root_statements<F>(State(directory): State<Arc<F>>) -> Response
where
    F: FederationDirectory + 'static,
{
    match edition2::trust_root_statements(&*directory).await {
        Ok(body) => (StatusCode::OK, Json(body)).into_response(),
        Err(e) => {
            // The detail is logged, not served: an unauthenticated read gets a
            // generic body.
            tracing::warn!(kind = e.kind(), error = %e, "trust-root statements route failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(TrustRootErrorResponse {
                    detail: "trust-root statements unavailable",
                }),
            )
                .into_response()
        }
    }
}

/// The typed failure body of [`get_trust_root_statements`].
#[derive(Debug, Clone, Serialize)]
struct TrustRootErrorResponse {
    detail: &'static str,
}

/// Health response (TRACE_WIRE_FORMAT.md §1 doesn't formalize this;
/// we follow the convention CIRISLens already uses).
#[derive(Debug, Clone, Serialize)]
pub struct Health {
    /// `"ok"` when the service is accepting writes; otherwise a
    /// short status token ("degraded", "draining", etc.).
    pub status: &'static str,
    /// Bounded-queue slots still available (saturation watcher).
    pub queue_capacity_remaining: usize,
    /// Pending entries in the local journal (reflects outage
    /// recovery state; non-zero means we're replaying).
    pub journal_pending: u64,
    /// Wire-format schema versions this build accepts.
    pub schema_versions_supported: &'static [&'static str],
}

/// Owned variant for tests (deserialization).
#[cfg(test)]
#[derive(Debug, Clone, Deserialize)]
pub struct HealthOwned {
    /// Owned mirror of [`Health::status`].
    pub status: String,
    /// Owned mirror of [`Health::queue_capacity_remaining`].
    pub queue_capacity_remaining: usize,
    /// Owned mirror of [`Health::journal_pending`].
    pub journal_pending: u64,
    /// Owned mirror of [`Health::schema_versions_supported`].
    pub schema_versions_supported: Vec<String>,
}

async fn get_health<F>(State(state): State<AppState<F>>) -> impl IntoResponse
where
    F: FederationDirectory + Backend + 'static,
{
    let pending = state.journal.pending_count().unwrap_or(0);
    Json(Health {
        status: "ok",
        queue_capacity_remaining: state.handle.capacity_remaining(),
        journal_pending: pending,
        schema_versions_supported: crate::schema::SUPPORTED_VERSIONS,
    })
}

/// Submit a batch envelope.
///
/// The handler owns the bytes briefly to enqueue them on the bounded
/// channel; the persister task is the single consumer that does
/// schema/verify/scrub/decompose/store. Mission constraint: 429 on
/// full queue, never silent drop.
async fn post_events<F>(State(state): State<AppState<F>>, body: axum::body::Bytes) -> Response
where
    F: FederationDirectory + Backend + 'static,
{
    // We *could* parse + verify here on the request thread before
    // queuing, to fail-fast on malformed bodies. Phase 1 keeps the
    // handler thin: queue first, persister handles the typed
    // pipeline. This keeps backpressure honest — schema-malformed
    // bodies land in the journal with the rest, surfaced via
    // operations rather than blocking the request thread.
    //
    // Two trade-offs here:
    //   * thin handler: simple, easy to audit, no double-parse.
    //   * fat handler: 422 surfaces immediately on malformed bodies.
    //
    // We chose thin for Phase 1; the schema check inside the
    // persister still produces a typed error and is logged.
    let bytes = body.to_vec();
    match state.handle.try_submit(bytes) {
        Ok(()) => (StatusCode::OK, Json(AcceptedResponse { status: "ok" })).into_response(),
        Err(QueueError::Full) => {
            // 429 + Retry-After per FSD §3.4 #5.
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrorResponse {
                    detail: "queue full",
                    retry_after_seconds: Some(1),
                }),
            )
                .into_response();
            resp.headers_mut()
                .insert("Retry-After", HeaderValue::from_static("1"));
            resp
        }
        Err(QueueError::Closed) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                detail: "persister closed",
                retry_after_seconds: Some(5),
            }),
        )
            .into_response(),
        Err(QueueError::Journal(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                detail: Box::leak(e.to_string().into_boxed_str()),
                retry_after_seconds: None,
            }),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AcceptedResponse {
    status: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ErrorResponse {
    detail: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u32>,
}

#[cfg(all(test, feature = "sqlite"))]
mod trust_root_route_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::Service;

    async fn get(path: &str) -> (StatusCode, Vec<u8>) {
        let dir = Arc::new(crate::store::test_backend::test_backend());
        let mut router = trust_root_router(dir);
        let req = Request::builder()
            .uri(path)
            .body(Body::empty())
            .expect("request");
        let resp = router.call(req).await.expect("infallible");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        (status, bytes.to_vec())
    }

    /// v63.0.0: the new path serves the edition-2 body; the two earlier paths
    /// are not routes (404), so an old Verify client is never answered with
    /// edition 2.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_statements_path_serves_and_both_earlier_paths_are_404() {
        let (status, body) = get(TRUST_ROOT_STATEMENTS_PATH).await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(v, serde_json::json!({ "statements": [] }));
        assert_eq!(TRUST_ROOT_STATEMENTS_PATH, "/v1/trust-root/statements");
        for old in ["/v1/trust-root/bundle", "/v1/steward-key"] {
            let (status, _) = get(old).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{old} must 404");
        }
    }
}
