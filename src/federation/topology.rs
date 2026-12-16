//! Federation directory aggregate-query types + builders (v2.7.0,
//! CIRISPersist#104).
//!
//! Three read-only aggregate queries that feed the CIRISAgent 2.10.0
//! Epistemic Commons Framework UI (CIRISAgent#800):
//!
//! 1. [`build_trust_topology`] — Trust-Topology graph (nodes + edges
//!    with `direct` / `delegated` / `adversarial` classification),
//!    derived by walking [`crate::federation::types::attestation_type`]
//!    rows on `federation_attestations` and resolving granter/grantee
//!    keys through [`crate::federation::FederationDirectory`].
//! 2. [`build_delegation_graph`] — BFS over `delegates_to:*`
//!    attestations from a root key, depth-bounded, with cycle
//!    detection and per-edge `withdraws` / `recants` annotation.
//! 3. [`AuditChainProof`] — genesis → trace-id audit-chain walk,
//!    composed at the PyO3 surface by routing through the per-backend
//!    [`crate::audit::AuditService`] (the audit walk is backend-local;
//!    the type lives here so all three #104 wire-shapes land in one
//!    module).
//!
//! # Why these don't live on the [`FederationDirectory`] trait
//!
//! The three aggregates compose on top of the trait's CRUD surface
//! ([`AttestationQuery::by`](crate::federation::attestation_query::AttestationQuery::by) /
//! [`AttestationQuery::to`](crate::federation::attestation_query::AttestationQuery::to) /
//! [`FederationDirectory::lookup_public_key`]) and the
//! [`crate::audit::AuditService`] surface. They don't add new
//! backend-level SQL; they're pure aggregations over what already
//! exists. Keeping them out of the trait surface preserves the
//! "persist exposes the edges, the consumer composes the traversal"
//! architectural invariant from
//! `docs/FEDERATION_DIRECTORY.md` §"Explicit non-goals" while still
//! giving CIRISAgent the three load-bearing wire shapes the
//! Epistemic Commons UI needs.

use std::collections::{HashMap, HashSet, VecDeque};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use std::num::NonZeroU32;

use super::admission::envelope_dimension;
use super::attestation_query::{AttestationQuery, AttestationReads, FOLD_PAGE};
use super::types::attestation_type;
use super::{Attestation, Error, FederationDirectory, KeyRecord};

// ─── 1. Trust topology ────────────────────────────────────────────

/// Edge-type classification per CIRISPersist#104.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeType {
    /// No `delegates_to` step in the path — the granter scored the
    /// grantee directly.
    Direct,
    /// The granter received delegation (via a `delegates_to:*`
    /// attestation issued BY some third party TO the granter) before
    /// emitting this score. Surfaced as "indirect trust" in the UI.
    Delegated,
    /// A `withdraws` or `recants` row exists by the granter against
    /// the grantee — the edge is annulled. Filtered out by default;
    /// only surfaced when `include_revoked = true` on the filter.
    Adversarial,
}

// ─── 2. Delegation graph ──────────────────────────────────────────

/// One edge in the delegation BFS — `from_key` delegates to `to_key`
/// within the given `scope`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationEdge {
    /// Granter — the key that issued the `delegates_to` attestation.
    pub from_key: String,
    /// Recipient — the key authorized to act on the granter's behalf.
    pub to_key: String,
    /// Scope of the delegation — pulled from the attestation
    /// envelope's `scope` field (falls back to `dimension`, then to
    /// the empty string).
    pub scope: String,
    /// `asserted_at` of the `delegates_to` attestation row.
    pub granted_at: DateTime<Utc>,
    /// Evidence URIs / refs the granter included in the attestation
    /// envelope (`evidence_refs` field). Empty when the envelope has
    /// no such field.
    pub evidence_refs: Vec<String>,
    /// `withdraws` / `recants` annotation if the delegation has been
    /// retracted by a later row from the same granter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_by: Option<WithdrawalEntry>,
    /// BFS depth from the root key. `0` is unused (the root is not
    /// itself an edge); the root's direct delegations are depth `1`.
    pub depth: usize,
}

/// Annotation when a `delegates_to` edge has been retracted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithdrawalEntry {
    /// `key_id` of the row that issued the retraction (typically the
    /// same as the original granter, but persist accepts retractions
    /// from any key — consumer policy decides whose retraction
    /// counts).
    pub key_id: String,
    /// `asserted_at` of the retraction row.
    pub withdrawn_at: DateTime<Utc>,
    /// `"withdraws"` or `"recants"` — wire-distinct per FSD-002
    /// §2.2.4 even when consumer UIs collapse the two.
    pub kind: String,
}

/// Result of [`build_delegation_graph`] — the BFS tree rooted at
/// `from_key`, sorted by `(depth, from_key, to_key)` for byte-stable
/// JSON output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationGraph {
    /// The BFS root.
    pub root_key: String,
    /// Depth bound the BFS was run with.
    pub max_depth: usize,
    /// Edges discovered in the walk.
    pub edges: Vec<DelegationEdge>,
    /// v50.0.0 (CIRISPersist#928, CC 4.1.1) — did the chain continue past
    /// [`Self::max_depth`]? Distinguishes "too deep" from "nothing there":
    /// edges beyond the cap exist and carry no transitive trust.
    /// `#[serde(default)]` so a pre-v50 payload reads as `WithinCap`.
    #[serde(default)]
    pub depth_outcome: DelegationDepthOutcome,
}

/// v50.0.0 (CIRISPersist#928, CC 4.1.1) — how a depth-capped delegation walk
/// ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationDepthOutcome {
    /// The walk reached every recipient its chains lead to within the cap.
    #[default]
    WithinCap,
    /// A chain continues past the effective cap. CC 4.1.1: a chain longer
    /// than the cap is treated as `attestation:self_verify` only — no
    /// transitive trust — until a caller explicitly opts into a deeper walk.
    BeyondCapSelfVerify,
}

/// Maximum `max_depth` value [`build_delegation_graph`] honors. Above
/// this the caller's `max_depth` is clamped — protects against UI
/// hot-path runaway BFS on a pathologically deep delegation graph.
///
/// v50.0.0 (CIRISPersist#928, CC 4.1.1) — a CEILING, not a default: the
/// ceiling bounds the walk, it does not raise [`DEFAULT_DELEGATION_DEPTH`].
pub const MAX_DELEGATION_DEPTH: usize = 16;

/// v50.0.0 (CIRISPersist#928, CC 4.1.1) — the depth a delegation walk runs at
/// when its caller names none: "Consumer policy MUST cap traversal depth at 5
/// hops by default (configurable)". A deeper walk, up to
/// [`MAX_DELEGATION_DEPTH`], is an explicit caller opt-in.
pub const DEFAULT_DELEGATION_DEPTH: usize = 5;

/// v50.0.0 (CIRISPersist#928) — the depth a walk actually runs at: the CC
/// 4.1.1 default when the caller names none, the caller's choice clamped at
/// the ceiling when it does.
#[must_use]
pub fn effective_delegation_depth(requested: Option<usize>) -> usize {
    requested
        .unwrap_or(DEFAULT_DELEGATION_DEPTH)
        .min(MAX_DELEGATION_DEPTH)
}

/// BFS [`crate::federation::types::attestation_type::DELEGATES_TO`]
/// out-edges from `from_key`. Cycle-safe (visited set on the granter
/// side) and depth-bounded: `max_depth = None` walks
/// [`DEFAULT_DELEGATION_DEPTH`] hops (CC 4.1.1); `Some(n)` is the caller's
/// explicit opt-in, clamped at [`MAX_DELEGATION_DEPTH`]. A chain that
/// continues past the effective cap is reported as
/// [`DelegationDepthOutcome::BeyondCapSelfVerify`], never as an empty walk.
///
/// # Algorithm
///
/// 1. Queue `(from_key, 0)`. Maintain a `visited` set keyed on
///    granter key.
/// 2. For each `(current, depth)` dequeued: call
///    [`AttestationQuery::by`](crate::federation::attestation_query::AttestationQuery::by)`(current)`.
/// 3. Partition into `delegates_to` (out-edges) and `withdraws` /
///    `recants` (annotations).
/// 4. For each `delegates_to` row at `depth < max_depth`: emit a
///    [`DelegationEdge`] with `depth + 1`, check for a matching
///    retraction by `(current → attested_key_id)`, and enqueue
///    `attested_key_id` if not yet visited.
/// 5. Return when the queue drains.
pub async fn build_delegation_graph(
    directory: &dyn FederationDirectory,
    from_key: &str,
    max_depth: Option<usize>,
) -> Result<DelegationGraph, Error> {
    if from_key.is_empty() {
        return Err(Error::InvalidArgument("from_key must be non-empty".into()));
    }
    let effective_depth = effective_delegation_depth(max_depth);
    let mut depth_outcome = DelegationDepthOutcome::WithinCap;
    // PR #921 review (Codex F4) — a ZERO cap (an explicit `Some(0)`, which the
    // capsule op passes through) puts the ROOT at the cap: the walk below
    // follows nothing, so the root's own onward delegation is the chain past
    // the cap. Same probe as a recipient at the cap.
    if effective_depth == 0 && delegates_onward(directory, from_key).await? {
        depth_outcome = DelegationDepthOutcome::BeyondCapSelfVerify;
    }

    let mut edges: Vec<DelegationEdge> = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    queue.push_back((from_key.to_owned(), 0));
    visited.insert(from_key.to_owned());

    while let Some((current, depth)) = queue.pop_front() {
        if depth >= effective_depth {
            continue;
        }
        // The node's edges and its retractions of them.
        let mut rows = Vec::new();
        let mut pages = AttestationQuery::by(&current, FOLD_PAGE)
            .types(&[
                attestation_type::DELEGATES_TO,
                attestation_type::WITHDRAWS,
                attestation_type::RECANTS,
            ])
            .pages();
        while let Some(page) = pages.next(directory).await? {
            rows.extend(page);
        }
        // Bucket retractions by recipient for fast lookup.
        let mut retractions: HashMap<String, WithdrawalEntry> = HashMap::new();
        for r in &rows {
            if r.attestation_type == attestation_type::WITHDRAWS
                || r.attestation_type == attestation_type::RECANTS
            {
                retractions
                    .entry(r.attested_key_id.clone())
                    .or_insert(WithdrawalEntry {
                        key_id: r.attesting_key_id.clone(),
                        withdrawn_at: r.asserted_at,
                        kind: r.attestation_type.clone(),
                    });
            }
        }
        for r in rows {
            if r.attestation_type != attestation_type::DELEGATES_TO {
                continue;
            }
            let scope = envelope_field_str_or_set(&r.attestation_envelope, "scope")
                .or_else(|| envelope_field_str(&r.attestation_envelope, "dimension"))
                .unwrap_or_default();
            let evidence_refs = envelope_evidence_refs(&r.attestation_envelope);
            let withdrawn_by = retractions.get(&r.attested_key_id).cloned();
            edges.push(DelegationEdge {
                from_key: r.attesting_key_id.clone(),
                to_key: r.attested_key_id.clone(),
                scope,
                granted_at: r.asserted_at,
                evidence_refs,
                withdrawn_by,
                depth: depth + 1,
            });
            if !visited.contains(&r.attested_key_id) && depth + 1 < effective_depth {
                visited.insert(r.attested_key_id.clone());
                queue.push_back((r.attested_key_id, depth + 1));
            } else if depth_outcome == DelegationDepthOutcome::WithinCap
                && depth + 1 == effective_depth
                && !visited.contains(&r.attested_key_id)
                && delegates_onward(directory, &r.attested_key_id).await?
            {
                // A recipient AT the cap that delegates onward: the chain is
                // longer than this walk may follow (CC 4.1.1 self_verify).
                depth_outcome = DelegationDepthOutcome::BeyondCapSelfVerify;
            }
        }
    }

    edges.sort_by(|a, b| (a.depth, &a.from_key, &a.to_key).cmp(&(b.depth, &b.from_key, &b.to_key)));

    Ok(DelegationGraph {
        root_key: from_key.to_owned(),
        max_depth: effective_depth,
        edges,
        depth_outcome,
    })
}

/// The cap probe (CC 4.1.1 `self_verify`): does `key`, standing AT the walk's
/// depth cap, emit a `delegates_to` the walk may not follow? One read. Used
/// for a recipient at the cap and, under a zero cap, for the root itself.
async fn delegates_onward(directory: &dyn FederationDirectory, key: &str) -> Result<bool, Error> {
    let q = AttestationQuery::by(key, NonZeroU32::MIN).types(&[attestation_type::DELEGATES_TO]);
    Ok(!directory
        .query_attestations(&q)
        .await
        .served()?
        .rows
        .is_empty())
}

// ─── 2b. Outbound delegate standing ───────────────────────────────

/// Has a `delegates_to` envelope's CC 3.4.12 adult-incapacity `valid_until`
/// lapsed as of `now`?
///
/// An adult-incapacity binding carries a mandatory `valid_until`; on lapse the
/// edge goes non-live and the adult auto-re-sovereigns with no steward assent.
/// A row of any other shape carries no such field, and this returns `false`
/// for it. An unparseable value is treated as NOT lapsed — a malformed binding
/// is rejected at admission, so that branch is unreachable for admitted rows
/// and we do not un-live a row on a parse quirk.
///
/// The FIELD NAME has one spelling
/// ([`crate::federation::capacity::binding_field::VALID_UNTIL`]) — the part
/// that could drift. The predicate itself duplicates
/// `admission::delegation_valid_until_lapsed`, which is private to that
/// module; hoisting the two into one shared spelling is filed as follow-up
/// work and is deliberately not smuggled into this cut.
fn delegation_valid_until_lapsed(envelope: &serde_json::Value, now: DateTime<Utc>) -> bool {
    envelope
        .get(crate::federation::capacity::binding_field::VALID_UNTIL)
        .and_then(serde_json::Value::as_str)
        .and_then(|s| s.parse::<DateTime<Utc>>().ok())
        .is_some_and(|vu| vu <= now)
}

fn envelope_field_str(envelope: &serde_json::Value, field: &str) -> Option<String> {
    envelope
        .get(field)
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned())
}

/// v6.7.1 (CIRISPersist#219) — read a delegation envelope field that may be
/// EITHER a bare string (`"scope": "consent_revocation"`) OR a set of tokens
/// (`"scope": ["act_on_behalf", "message_io", …]`, the shape
/// [`self_at_login::delegates_to_agent_envelope`](crate::federation::self_at_login::delegates_to_agent_envelope)
/// emits per §8.1.12.7). A bare string passes through unchanged; an array is
/// comma-joined into the set-as-string form persist already uses for
/// multi-valued columns (matching the `identity_type` set encoding), so
/// `DelegationEdge::scope` is populated for both shapes and a consumer can
/// `scope.split(',')` for membership. Returns `None` for an absent field or
/// an array with no string tokens (so the `dimension` fallback still fires).
fn envelope_field_str_or_set(envelope: &serde_json::Value, field: &str) -> Option<String> {
    match envelope.get(field) {
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(serde_json::Value::Array(arr)) => {
            let tokens: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
            (!tokens.is_empty()).then(|| tokens.join(","))
        }
        _ => None,
    }
}

fn envelope_evidence_refs(envelope: &serde_json::Value) -> Vec<String> {
    envelope
        .get("evidence_refs")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

// ─── 3. Audit-chain proof ─────────────────────────────────────────

/// One entry on the audit-chain walk surfaced by
/// [`AuditChainProof`]. Mirrors the user-visible columns of
/// `cirislens_audit_log` — the BYTEA hashes are hex-encoded for the
/// UI wire (matches the rest of persist's hash serialization
/// discipline).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainEntry {
    /// `cirislens_audit_log.sequence_number`. Genesis is `1`.
    pub sequence_number: i64,
    /// `cirislens_audit_log.tenant_id` — AV-51 per-tenant scope.
    pub tenant_id: String,
    /// `cirislens_audit_log.action_type` (e.g. `trust_grant`,
    /// `contribution_received`).
    pub action_type: String,
    /// `cirislens_audit_log.recorded_at`.
    pub timestamp: DateTime<Utc>,
    /// Hex-encoded `entry_hash` — the canonical sha256 of this row.
    pub row_hash: String,
    /// Hex-encoded `prev_hash`. `None` for the genesis row (where
    /// `prev_hash` is the all-zero genesis sentinel and surfacing it
    /// as a string would mislead UIs into showing a "chain start"
    /// hash).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
}

/// Result of an audit-chain walk — the chain from genesis up to the
/// row that references `trace_id` as its `subject_id`. The
/// `head_signature` field carries the JSON-serialized
/// [`ciris_verify_core::transparency::SignedTreeHead`] when the
/// tenant's Merkle log has signed one; `None` otherwise.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainProof {
    /// The `trace_id` the proof was built for — echoed for the UI.
    pub trace_id: String,
    /// Genesis → trace entries in `sequence_number` order. Empty
    /// when no audit_log row references the given `trace_id`.
    pub entries: Vec<AuditChainEntry>,
    /// JSON-serialized
    /// [`ciris_verify_core::transparency::SignedTreeHead`] for the
    /// tenant's Merkle log, when one has been signed. `None` when
    /// the Merkle hook is disabled (no local signer installed) or no
    /// STH has been emitted yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_signature: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_type_serializes_snake_case() {
        assert_eq!(
            serde_json::to_string(&EdgeType::Direct).unwrap(),
            r#""direct""#
        );
        assert_eq!(
            serde_json::to_string(&EdgeType::Delegated).unwrap(),
            r#""delegated""#
        );
        assert_eq!(
            serde_json::to_string(&EdgeType::Adversarial).unwrap(),
            r#""adversarial""#
        );
    }

    // Compile-time bounds check on MAX_DELEGATION_DEPTH — UI can't
    // request runaway BFS depth (low bound) and the constant stays
    // within a sane register (high bound).
    const _: () = {
        assert!(MAX_DELEGATION_DEPTH >= 4);
        assert!(MAX_DELEGATION_DEPTH <= 64);
    };

    #[test]
    fn envelope_evidence_refs_handles_missing_and_malformed() {
        let v = serde_json::json!({"evidence_refs": ["a", "b"]});
        assert_eq!(envelope_evidence_refs(&v), vec!["a", "b"]);
        let v = serde_json::json!({});
        assert_eq!(envelope_evidence_refs(&v), Vec::<String>::new());
        let v = serde_json::json!({"evidence_refs": "not-an-array"});
        assert_eq!(envelope_evidence_refs(&v), Vec::<String>::new());
        let v = serde_json::json!({"evidence_refs": ["a", 42, "b"]});
        // Non-string entries silently dropped.
        assert_eq!(envelope_evidence_refs(&v), vec!["a", "b"]);
    }

    #[test]
    fn envelope_field_str_pulls_string_field() {
        let v = serde_json::json!({"scope": "manifest:foo"});
        assert_eq!(envelope_field_str(&v, "scope"), Some("manifest:foo".into()));
        assert_eq!(envelope_field_str(&v, "missing"), None);
        let v2 = serde_json::json!({"scope": 42});
        assert_eq!(envelope_field_str(&v2, "scope"), None);
    }
}
