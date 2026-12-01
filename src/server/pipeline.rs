//! v1.1.0 (CIRISPersist#33 part 3) — `POST /api/v1/pipeline/ingest`
//! route.
//!
//! # What this route does (FSD §4.3)
//!
//! Accepts a federation-internal [`PipelineEnvelope`] from a CIRISLens
//! edge: a typed sidecar carrying pre-computed classify / extract /
//! encrypt-and-store outputs, wrapped around the agent's original
//! (now scrubbed) [`BatchEnvelope`]. The edge is a federation peer
//! holding a live edition-2 `key:record`; the wrapper is signed with ONE
//! composite (ML-DSA-65-Ed25519) signature by that key (v62.0.0, F0-cp5).
//!
//! Pipeline (FSD §4.3 invariants 1-7):
//!
//! 1. `pipeline_schema_version` in
//!    [`PipelineEnvelope::SCHEMA_VERSION_V1`] — reject unknown with 422.
//! 2. Verify `edge_signature.composite` under `edge_key_id`'s LIVE
//!    edition-2 key via [`verify_composite_via_directory`]. Reject with 422
//!    (a key not held yet, or a record that waits, is the 424 wait). The
//!    earlier `{ed25519, ml_dsa_65}` pair is refused by name
//!    (`verify_component_signature`).
//! 3. Each inner [`CompleteTrace`] carries its `trace:complete:v1` statement
//!    (the agent's composite), checked by the edition-2 statement door when
//!    the persister ingests the batch; one without is the earlier form,
//!    refused `earlier_form_object` with 422 (v62.0.0).
//! 4. `pii_scrubbed == true` whenever `stages_executed` contains
//!    `"scrub"`. Reject with 422.
//! 5. `sidecar.classifications.len() == sum(components per event)`.
//!    Reject with 422.
//! 6. Each `encrypted_secret.secret_uuid` appears at least once in
//!    the scrubbed envelope as `{SECRET:uuid:description}`. Reject
//!    with 422.
//! 7. `pipeline_metadata.fields_modified` is non-decreasing across
//!    replays. NOT enforced at the route (requires prior state);
//!    persister dedupes.
//!
//! On success: submit the inner [`BatchEnvelope`] bytes + sidecar to
//! the ingest queue via [`IngestHandle::try_submit_with_sidecar`].
//! Backpressure shape matches `POST /api/v1/accord/events`:
//! `200 OK` accepted, `429` queue full, `503` persister closed. v62.0.0
//! (CC 2.7): an edge or agent key this node does not hold yet is `424`
//! [`KIND_KEY_NOT_HELD`] (`verify_unknown_key`) with `retry_after_seconds`,
//! a wait, never the terminal 422.
//!
//! # Persister-side sidecar consumption (open question)
//!
//! The route handler verifies edge signature + every FSD §4.3 invariant
//! BEFORE submitting; downstream the persister TRUSTS the sidecar. But
//! today's persister still runs its own in-process pipeline on every
//! [`BatchEnvelope`] (via `IngestPipeline::receive_and_persist`'s
//! inline extract). If the [`PipelineEnvelope`] arrives with a sidecar
//! that ALREADY has classifications / features / encrypted_secrets
//! filled, the persister should NOT re-run those stages — it should
//! consume the edge-signed sidecar instead. Persister-side sidecar
//! consumption (writing classifications / features / encrypted secrets
//! rows in the same transaction as the BatchEnvelope decompose) is a
//! v1.1.x follow-up. For now the sidecar is plumbed through the queue
//! and logged at debug level. The persister re-running the pipeline
//! today is wasted work but not incorrect: the sidecar's stages are
//! deterministic, and re-running them yields the same outputs.
//!
//! # Deploy ordering (v62.0.0) — the composite flag day
//!
//! v62.0.0 (JSON-cut slice F, F0-cp5; RULINGS "composite signatures only")
//! changes what invariant 2 accepts. The edge signs the same bytes as
//! before ([`canonicalize_raw_for_edge_signing`]: the envelope less
//! `edge_signature`, under CEG-produce/JCS, the v37.0.0 re-pin of
//! CIRISPersist#716), but with ONE composite signature by its edition-2 key,
//! named by its identity-ref in `edge_key_id`. The two-field form is refused
//! by name on every request from the instant v62 serves traffic; there is no
//! window. Roll the edge's composite signer with (or before) persist v62.
//!
//! Nothing re-verifies from storage on this plane — `edge_signature` is
//! checked once at admission — so the outage is bounded to in-flight
//! requests from edges still on the earlier form.
//!
//! [`PipelineEnvelope`]: crate::pipeline::types::PipelineEnvelope
//! [`BatchEnvelope`]: crate::schema::BatchEnvelope
//! [`CompleteTrace`]: crate::schema::CompleteTrace
//! [`verify_composite_via_directory`]: crate::federation::edition2::composite_verify::verify_composite_via_directory
//! [`IngestHandle::try_submit_with_sidecar`]: crate::queue::IngestHandle::try_submit_with_sidecar

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::federation::edition2::composite_verify::CompositeVerifyError;
use crate::federation::FederationDirectory;
use crate::ingest::IngestError;
use crate::store::Backend;
use crate::verify::canonical::ceg_produce_canonicalize;

// ── Stable error kind tokens (THREAT_MODEL.md AV-15) ─────────────────

/// `pipeline_schema_version` not in the allowed set.
pub const KIND_SCHEMA_VERSION: &str = "pipeline_invariant_schema_version";
/// Edge composite signature refused (v62.0.0: the refusal's own token leads
/// the detail).
pub const KIND_EDGE_SIGNATURE: &str = "pipeline_invariant_edge_signature";
/// v62.0.0 (wave P7) — the body is not JSON, or not a `PipelineEnvelope`
/// (once any row-form trace event is expanded).
pub const KIND_ENVELOPE_MALFORMED: &str = "pipeline_invariant_envelope_malformed";
/// `pii_scrubbed=false` despite `stages_executed.contains("scrub")`.
pub const KIND_PII_SCRUBBED: &str = "pipeline_invariant_pii_scrubbed";
/// `sidecar.classifications.len()` != inner envelope component count.
pub const KIND_CLASSIFICATIONS_COUNT: &str = "pipeline_invariant_classifications_count";
/// An `encrypted_secret.secret_uuid` doesn't appear as
/// `{SECRET:uuid:description}` anywhere in the scrubbed envelope.
pub const KIND_ORPHAN_SECRET: &str = "pipeline_invariant_orphan_secret";
/// v62.0.0 (F0-cp5b; the lead's ruling) — the edge holds no LIVE
/// `self:delegates_to` from this node's owner bearing
/// [`INFRA_PIPELINE_WRITER`](crate::federation::types::delegation_scope::INFRA_PIPELINE_WRITER)
/// (a grant not yet seated with the edge's voice is not live). `403`. It
/// replaces the earlier role-tag kind (`pipeline_invariant_role_tag`).
pub const KIND_WRITER_NOT_DELEGATED: &str = "pipeline_writer_not_delegated";
/// v62.0.0 (F0-cp5b) — this node has no identity, no live owner, or more than
/// one: no owner can confer the writer scope. `403`, fail closed.
pub const KIND_CONFERRER_UNRESOLVED: &str = "pipeline_conferrer_unresolved";

/// v62.0.0 (CC 2.7) — the edge's or the agent's key record is not held
/// here YET: a WAIT, answered `424 Failed Dependency` with
/// `retry_after_seconds`, never the terminal 422. The token is the ingest
/// path's own for the same fact ([`crate::verify::Error::UnknownKey`]'s
/// `kind()`), so a lens edge reads one token on both doors. Re-send the
/// same envelope after the key plane catches up.
pub const KIND_KEY_NOT_HELD: &str = "verify_unknown_key";

/// How long a sender waits before re-offering an envelope whose key was not
/// held (the route's other retryable answers use the same).
const KEY_NOT_HELD_RETRY_AFTER_SECONDS: u32 = 5;

/// v62.0.0 (F0-cp5b) — why [`authorize_pipeline_writer`] refused an edge.
#[derive(Debug)]
pub enum WriterRefusal {
    /// This node has no identity (`node_key_id` unset).
    NoNodeIdentity,
    /// This node has no live owner.
    NoOwner(String),
    /// More than one live owner holds the seat (fail closed).
    AmbiguousOwner(String),
    /// The edge holds no live owner grant bearing the scope.
    NotDelegated {
        /// The edge's identity-ref.
        edge: String,
        /// The node's owner.
        owner: String,
    },
    /// A directory read failed (retryable).
    Directory(crate::federation::Error),
}

impl WriterRefusal {
    /// The stable kind token.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::NoNodeIdentity | Self::NoOwner(_) | Self::AmbiguousOwner(_) => {
                KIND_CONFERRER_UNRESOLVED
            }
            Self::NotDelegated { .. } => KIND_WRITER_NOT_DELEGATED,
            Self::Directory(_) => "store_lookup_failed",
        }
    }
}

impl std::fmt::Display for WriterRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::federation::types::delegation_scope::INFRA_PIPELINE_WRITER as S;
        match self {
            Self::NoNodeIdentity => write!(
                f,
                "this node has no identity (node_key_id unset), so no owner can confer {S}"
            ),
            Self::NoOwner(node) => {
                write!(
                    f,
                    "node {node} has no live owner, so no owner can confer {S}"
                )
            }
            Self::AmbiguousOwner(e) => {
                write!(
                    f,
                    "{e} — no single owner confers {S}; refused (fail closed)"
                )
            }
            Self::NotDelegated { edge, owner } => write!(
                f,
                "{edge} holds no live self:delegates_to from this node's owner {owner} bearing \
                 scope {S:?} (a grant counts once the edge's own voice seats it; \
                 secrets:writer does not cover it)"
            ),
            Self::Directory(e) => write!(f, "{e}"),
        }
    }
}

// ── Route handler ────────────────────────────────────────────────────

// ── Helpers ──────────────────────────────────────────────────────────

/// Build a 422 response carrying a stable kind token + detail. The
/// shape matches [`IngestError::PipelineInvariant`] — the wire body
/// is the AV-15-safe surface lens consumers parse.
/// v62.0.0 (F0-cp5) — the answer to an edge signature
/// [`verify_composite_via_directory`] refused. A key not held yet, a record
/// that waits on a key, and an instant no record covers are the WAIT (`424`,
/// [`KIND_KEY_NOT_HELD`], CC 2.7); a failed directory read is `503`; every
/// other refusal is the terminal `422` [`KIND_EDGE_SIGNATURE`], its detail
/// led by the refusal's own token.
fn edge_signature_refusal(e: &CompositeVerifyError) -> Response {
    match e {
        CompositeVerifyError::UnknownKey(_)
        | CompositeVerifyError::Waiting { .. }
        | CompositeVerifyError::NotCovered { .. } => key_not_held_response(format!("{e}")),
        CompositeVerifyError::Directory(inner) => {
            tracing::error!(error = %inner, "edge key read failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    kind: "store_lookup_failed",
                    detail: format!("{e}"),
                    retry_after_seconds: Some(5),
                }),
            )
                .into_response()
        }
        CompositeVerifyError::NotIdentityRef(_)
        | CompositeVerifyError::Revoked(_)
        | CompositeVerifyError::ComponentSignature { .. }
        | CompositeVerifyError::Invalid(_) => {
            invariant_response(KIND_EDGE_SIGNATURE, format!("{e}"))
        }
    }
}

/// v62.0.0 (CC 2.7) — the WAIT: `424`, [`KIND_KEY_NOT_HELD`], with
/// `retry_after_seconds`.
fn key_not_held_response(detail: String) -> Response {
    tracing::info!(kind = KIND_KEY_NOT_HELD, detail = %detail, "pipeline ingest waits");
    (
        StatusCode::FAILED_DEPENDENCY,
        Json(ErrorResponse {
            kind: KIND_KEY_NOT_HELD,
            detail,
            retry_after_seconds: Some(KEY_NOT_HELD_RETRY_AFTER_SECONDS),
        }),
    )
        .into_response()
}

fn invariant_response(kind: &'static str, detail: String) -> Response {
    tracing::warn!(kind = %kind, detail = %detail, "pipeline ingest rejected");
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(ErrorResponse {
            kind,
            detail,
            retry_after_seconds: None,
        }),
    )
        .into_response()
}

/// v62.0.0 (wave P7) — [`canonicalize_for_edge_signing`] over the envelope
/// JSON as received: the route checks the edge signature over what the edge
/// sent (a row-form trace event's `statement` / `trace_blob` included), never
/// over a re-serialisation of the typed struct. For an envelope that is a
/// serialised `PipelineEnvelope` the two agree byte for byte.
fn canonicalize_raw_for_edge_signing(envelope: &serde_json::Value) -> Result<Vec<u8>, String> {
    let mut value = envelope.clone();
    if let Some(obj) = value.as_object_mut() {
        obj.remove("edge_signature");
    }
    ceg_produce_canonicalize(&value).map_err(|e| format!("canonicalize: {e}"))
}

// ── Wire shapes ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AcceptedResponse {
    status: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ErrorResponse {
    /// Stable kind token — same surface as [`IngestError::kind`].
    kind: &'static str,
    /// Variant-specific detail string.
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u32>,
}

// ── IngestError convenience constructors ─────────────────────────────
//
// Crate-internal: build a `PipelineInvariant` error from a kind token
// + detail without callers repeating the struct-literal shape.

impl IngestError {
    /// v1.1.0 (CIRISPersist#33 part 3) — construct a typed
    /// `PipelineInvariant` error. Wrap-up for the route handler so the
    /// invariant arms don't repeat the struct-literal shape.
    pub fn pipeline_invariant(kind: &'static str, detail: impl Into<String>) -> Self {
        IngestError::PipelineInvariant {
            kind,
            detail: detail.into(),
        }
    }
}

// ── Tests ────────────────────────────────────────────────────────────
