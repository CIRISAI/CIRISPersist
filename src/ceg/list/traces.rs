//! Section A + B types — trace listing + trace detail.
//!
//! CEG 0.4 trace wire-format; lens / lens-core / sovereign-agent read
//! surface (CIRISPersist#23 §A/§B). Moved from `src/read/trace.rs` in
//! v4.0 (FSD §3.3) — the section-F Coherence-Ratchet scoring rows that
//! previously shared `read/trace.rs` now live in
//! `src/ceg/aggregates/scoring.rs`.
//!
//! These structs cross both the rlib path (Rust-public) and the PyO3
//! path (typed dicts on the Python side; field shape identical). Wire-
//! stable: serde JSON shape is the contract.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ceg::types::TraceCursor;
use crate::schema::{ReasoningEventType, TraceLevel};

// ─── Section A — Trace listing ─────────────────────────────────────

/// One trace summary row — denormalized DMA / conscience / action /
/// cost fields synthesized from the trace's component rows.
///
/// The summary covers ALL component rows of the trace; the per-event
/// detail lives in [`TraceDetail`] (section B).
///
/// AV-9: every summary carries `agent_id_hash`. Callers authorize
/// per-trace reads against this at their layer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceSummary {
    /// Stable trace identifier.
    pub trace_id: String,
    /// v20.1.0 (CIRISPersist#498) — the emitter's REGISTERED federation
    /// `key_id`: the key that SIGNED this trace (`signing_key_id`, stamped
    /// on every row at decompose). Under `VerifyMode::Full` this key was
    /// resolved FROM `federation_keys` at verify time, so registration is
    /// guaranteed by construction — a consumer scoring the agent attests
    /// about THIS identity (FK-valid, anti-Goodhart-valid: subject IS the
    /// agent's key, distinct from the scorer's). `None` only on
    /// `TrustPreVerified` relay corpora whose producer key has not
    /// federated to this node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_key_id: Option<String>,
    /// v62.0.5 (CIRISServer#931) — the agent's identity reference, in the
    /// form a statement's `iss` takes. For a trace admitted with its
    /// statement it IS the admitted row's `iss` (stable across rotation);
    /// for an earlier-form named key an upgraded node holds, that key's
    /// thumbprint URI; `None` when neither (a locally kept trace on a v62
    /// node, a key not held, a hybrid-pending key). A scorer names the agent
    /// by this, never by `agent_key_id`. See `ceg::list::agent_identity`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_identity_ref: Option<String>,
    /// Thought-iteration identifier within the trace.
    pub thought_id: String,
    /// Optional originating task identifier.
    pub task_id: Option<String>,

    /// SHA-256 digest of the agent's identity tuple. AV-9 dedup-key
    /// prefix.
    pub agent_id_hash: String,
    /// Optional human-readable agent name.
    pub agent_name: Option<String>,
    /// Agent persona role (from `deployment_profile.agent_role`).
    pub agent_role: Option<String>,
    /// Deployment domain (`healthcare` / `legal` / etc.).
    pub deployment_domain: Option<String>,
    /// Deployment lifecycle stage (`production` / `staging` / etc.).
    pub deployment_type: Option<String>,

    /// First-component timestamp.
    pub started_at: DateTime<Utc>,
    /// Last-component timestamp.
    pub completed_at: DateTime<Utc>,
    /// v47.1.0 (CIRISPersist#844) — when THIS node admitted the trace:
    /// `MAX(admitted_at)` over its rows (#606, V128). A trace admits as one
    /// batch, so max and min agree in practice; max is the conservative one.
    /// `None` for rows admitted before #606 — distinct from "now", never
    /// defaulted to it. `started_at` / `completed_at` are the PRODUCER's
    /// clock; this is the node's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted_at: Option<DateTime<Utc>>,

    /// Trace verbosity level.
    pub trace_level: TraceLevel,
    /// Wire-format schema version the trace was emitted under.
    pub schema_version: String,
    /// True after verify pass succeeded for the trace's components.
    pub signature_verified: bool,
    /// Cognitive-state tag (`work` / `wakeup` / `dream` / etc.).
    pub cognitive_state: Option<String>,
    /// Thought type extracted from `THOUGHT_START.payload.thought_type`.
    pub thought_type: Option<String>,
    /// Thought depth extracted from
    /// `THOUGHT_START.payload.thought_depth`.
    pub thought_depth: Option<i32>,

    // ── DMA scores (extracted from DMA_RESULTS.payload) ──
    /// Common Sense DMA plausibility score.
    pub csdma_plausibility_score: Option<f64>,
    /// Domain-Specific DMA domain-alignment score.
    pub dsdma_domain_alignment: Option<f64>,
    /// Domain-Specific DMA matched domain identifier.
    pub dsdma_domain: Option<String>,
    /// Identity DMA effective-K coefficient.
    pub idma_k_eff: Option<f64>,
    /// Identity DMA correlation-risk metric.
    pub idma_correlation_risk: Option<f64>,
    /// Identity DMA fragility flag.
    pub idma_fragility_flag: Option<bool>,
    /// Identity DMA phase tag.
    pub idma_phase: Option<String>,

    // ── Conscience (extracted from CONSCIENCE_RESULT.payload) ──
    /// True if conscience checks passed.
    pub conscience_passed: Option<bool>,
    /// True if the agent's chosen action was overridden.
    pub action_was_overridden: Option<bool>,
    /// Per-conscience-axis pass flag — entropy bound.
    pub entropy_passed: Option<bool>,
    /// Per-conscience-axis pass flag — coherence bound.
    pub coherence_passed: Option<bool>,
    /// Per-conscience-axis pass flag — optimization-veto bound.
    pub optimization_veto_passed: Option<bool>,
    /// Per-conscience-axis pass flag — epistemic-humility bound.
    pub epistemic_humility_passed: Option<bool>,

    // ── Trace schema version 4 (v62.0.5; Agent 3, trace format 4.0.0) ──
    /// PDMA plausibility score (DMA_RESULTS).
    pub pdma_plausibility_score: Option<f64>,
    /// PDMA domain-alignment score.
    pub pdma_domain_alignment: Option<f64>,
    /// PDMA ethical-alignment score.
    pub pdma_ethical_alignment_score: Option<f64>,
    /// PDMA weight-alignment score.
    pub pdma_weight_alignment_score: Option<f64>,
    /// True if any IDMA rule outcome was a decline (IDMA_RESULT).
    pub idma_rule_decline: Option<bool>,
    /// True if any IDMA result applied no rule.
    pub idma_rule_none: Option<bool>,
    /// True if any IDMA result stated a change.
    pub idma_change_stated: Option<bool>,
    /// True if the IRIS-V shard failed on any conscience result.
    pub iris_v_failed: Option<bool>,
    /// True if the IRIS-G shard failed on any conscience result.
    pub iris_g_failed: Option<bool>,
    /// True if the IRIS-F shard failed on any conscience result.
    pub iris_f_failed: Option<bool>,
    /// v62.0.5 (RATCHET crc-v1e §7) — the agent's confidence in its M1
    /// verdict, 0..1 (VERB_SECOND_PASS_RESULT `m1_confidence`; the mean when
    /// a trace carries more than one). `None` when no such result.
    pub m1_confidence: Option<f64>,
    /// v62.0.5 (trace schema 4) — true if the action exchanged a benefit
    /// (ACTION_RESULT). The requester's pseudonym is never listed.
    pub benefit_exchanged: Option<bool>,
    /// The requester's kind (ACTION_RESULT): `owner` / `other` / `none`.
    pub requester_kind: Option<String>,
    /// The trace's signed run kind (ACTION_RESULT `run_kind`).
    pub run_kind: Option<String>,
    /// v62.0.5 (trace schema 4) — the agent's version (SNAPSHOT_AND_CONTEXT).
    pub agent_version: Option<String>,
    /// The CIRISVerify version the agent ran (SNAPSHOT_AND_CONTEXT).
    pub verify_version: Option<String>,
    /// The highest policy version over the trace's model calls
    /// (ACTION_RESULT); `None` when it made none.
    pub policy_version: Option<i32>,
    /// Signed guidance was in force on some call (ACTION_RESULT).
    pub signed_guidance_in_force: Option<bool>,
    /// An amendment was in force on some call (ACTION_RESULT).
    pub amendment_in_force: Option<bool>,
    /// Some call was identity-scoped (ACTION_RESULT).
    pub id_scoped: Option<bool>,
    /// An advisory rule applied on some call (ACTION_RESULT).
    pub advisory_rule: Option<bool>,
    /// v62.1.0 (RATCHET crc-v1e §10) — SHA-256 of the accord manifest the
    /// agent ran under (ACTION_RESULT), 64 lowercase hex; `None` for a trace
    /// that states none.
    pub accord_manifest_sha256: Option<String>,
    /// SHA-256 of the template manifest the agent ran under (ACTION_RESULT).
    pub template_manifest_sha256: Option<String>,
    /// SHA-256 of the reasoning manifest the agent ran under (ACTION_RESULT).
    pub reasoning_manifest_sha256: Option<String>,
    /// SHA-256 of the identity profile in force when the trace acted: the
    /// base template plus the amendments counted in force (ACTION_RESULT);
    /// `None` when none is in force.
    pub profile_in_force_sha256: Option<String>,
    /// The state of the identity profile in force (ACTION_RESULT): `verified`,
    /// `contested`, `unanchored`, `mismatch` or `not_loaded`. It says why
    /// [`Self::profile_in_force_sha256`] is or is not there.
    pub profile_in_force_status: Option<String>,

    // ── Action (extracted from ACTION_RESULT.payload) ──
    /// The action the agent selected (`speak` / `tool` / `defer` /
    /// etc.).
    pub selected_action: Option<String>,
    /// True if action execution succeeded.
    pub action_success: Option<bool>,

    // ── Cost aggregates (denormalized columns on ACTION_RESULT row) ──
    /// LLM call count summed over the trace.
    pub llm_calls: Option<i32>,
    /// LLM tokens summed over the trace's LLM calls.
    pub tokens_total: Option<i32>,
    /// USD cost summed over the trace's LLM calls.
    pub cost_usd: Option<f64>,
}

/// One page of trace summaries. The cursor is forward-only; paging
/// yields traces in `started_at DESC, trace_id DESC` order
/// (newest-first triage).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceListPage {
    /// Trace summaries ordered newest-first.
    pub items: Vec<TraceSummary>,
    /// Cursor for the next page; `None` when there are no more rows.
    pub next_cursor: Option<TraceCursor>,
}

// ─── Section B — Trace detail ──────────────────────────────────────

/// Full trace reconstruction — summary + all per-component data +
/// LLM calls + envelope-level scrub / signature refs.
///
/// One round-trip per trace; not paged (a single trace fits per spec —
/// production traces top out around 30 components plus a handful of
/// LLM calls).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceDetail {
    /// The summary view (same shape as section A).
    pub summary: TraceSummary,
    /// Component rows in `ts ASC` (chronological) order.
    pub components: Vec<TraceComponentRow>,
    /// LLM call rows in `ts ASC` (chronological) order.
    pub llm_calls: Vec<crate::store::types::TraceLlmCallRow>,
    /// Envelope-level signature + scrub envelope refs.
    pub envelope: TraceEnvelopeRefs,
}

/// One component row in [`TraceDetail::components`]. Subset of
/// [`crate::store::types::TraceEventRow`] — drops the per-row
/// signature / scrub fields that are folded into [`TraceEnvelopeRefs`]
/// (those are envelope-constants across the trace).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceComponentRow {
    /// Step-point tag derived from event_type / payload.
    pub step_point: Option<String>,
    /// Typed event kind.
    pub event_type: ReasoningEventType,
    /// Per-`(thought_id, event_type)` attempt counter.
    pub attempt_index: u32,
    /// Wall-clock at which the event happened.
    pub ts: DateTime<Utc>,
    /// Verbatim component data dict (post-scrub). The agent's
    /// testimony, kept verbatim.
    pub payload: serde_json::Map<String, serde_json::Value>,
}

/// Envelope-level constants for the trace — one set per `trace_id`.
/// AV-24/25 scrub-envelope columns + the agent's signature + key id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceEnvelopeRefs {
    /// Per-trace agent signature.
    pub signature: String,
    /// Agent's signing-key id (resolves through `federation_keys`).
    pub signature_key_id: String,
    /// sha256(canonical(component.data_pre_scrub)).
    pub original_content_hash: Option<String>,
    /// Deployment's signing-key id (lens-scrub-v1, etc.).
    pub scrub_key_id: Option<String>,
    /// When the scrub happened.
    pub scrub_timestamp: Option<DateTime<Utc>>,
    /// True after the scrubber pass ran.
    pub pii_scrubbed: bool,
}
