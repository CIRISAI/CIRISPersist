//! v56.0.0 (CIRISPersist#934 step 1) — **the attestation plane's write door,
//! decided once.**
//!
//! # What was here before
//!
//! `put_attestation_with_origin` — the door under `put_attestation`,
//! `put_attestation_authored` and, for a fresh id,
//! [`apply_planned`](super::attestation_apply::apply_planned) — was written
//! three times: ~1,000 lines in each of `store/{memory,sqlite,postgres}.rs`,
//! 59 gates long, byte-identical in its gate SEQUENCE by the #670 scan
//! (`store::parity`) and different only in the two reads and the one write
//! the substrate does. The scan could DETECT a gate one backend lacked; it
//! could not make the lack impossible, and v21.11–21.17.1 shipped seven
//! "passed on Memory, broke on sqlite/postgres" defects of exactly that shape.
//!
//! # The shape
//!
//! - [`plan_put_attestation`] is the decision: every admission gate, in the
//!   AV-76 tier order, over the row and the directory. It returns an
//!   [`AttestationPlan`] — settled before any write, or a
//!   [`PlannedAttestation`] carrying the row exactly as it will be stored
//!   (canonical envelope, stamped `withdraws_admission_rule`, computed
//!   `persist_row_hash`).
//! - [`AttestationStore`] is the executor each backend implements: two reads
//!   the plan asks ([`AttestationStore::attesting_identity_type`],
//!   [`AttestationStore::composer_replay_held`]) and two writes
//!   ([`AttestationStore::store_planned_attestation`],
//!   [`AttestationStore::repair_withdraws_depth`]). SQL dialect, row mapping,
//!   transactions and locks — no admission decision.
//! - [`put_attestation_planned`] is the body every backend's
//!   `put_attestation_with_origin` is now one call to: plan, execute, and the
//!   two after-steps that were also written three times (the #771 re-put
//!   verdict on an occupied id, the #963 re-wrap after a consent-list change).
//!
//! # No re-ask
//!
//! v62.0.0 (kernel pass 2) — the executor re-asked one gate under a lock: the
//! v54 delegation cycle gate (CIRISPersist#1031), re-run under the delegation
//! write lock in the INSERT's step. The kernel's walk visits a cycle once and
//! refuses no edge for closing one (CC 4.4.3.34), so the gate, its lock and
//! the re-ask are deleted; the executor decides nothing.

use std::sync::Arc;

use super::replication::admission::PeerWriteQuota;
use super::types::Attestation;
use super::{AdmissionGate, Error, FederationDirectory, SchemaResolver};

/// The per-backend-instance state the plan reads: the AV-76 quota, the
/// installed trust gate, this node's identity and the installed schema
/// resolver. Snapshotted once per call by [`AttestationStore::admission_cx`].
pub(crate) struct AdmissionCx<'a> {
    /// The per-peer write quota (AV-76), per backend instance.
    pub(crate) quota: &'a PeerWriteQuota,
    /// The v3.4.0 trust-threshold gate, if a host installed one.
    pub(crate) admission_gate: Option<AdmissionGate>,
    /// This node's own key id, if the host declared one.
    pub(crate) self_key_id: Option<String>,
    /// The v2.5.0 envelope-schema resolver (a no-op by default).
    pub(crate) schema_resolver: Arc<dyn SchemaResolver>,
}

/// v56.0.0 (CIRISPersist#934 step 1; CIRISConstitution review, condition 1)
/// — **the two instants a plan judges at, named.** Nothing inside a plan
/// reads the clock; every time-dependent gate takes one of these.
///
/// - `fold_at` — the row's signed instant. A judgement of OTHER rows (which
///   are live, chain validity, membership, supersession) belongs here, so
///   `V(rows, t)` replays a plan with `fold_at = t`. The live door passes the
///   row's own `asserted_at`.
/// - `received_at` — the receiving node's clock at the door. The receipt
///   bounds read it: the future-skew bound (`check_instant_binding`) and the
///   attach-freshness window W (`check_attach_freshness`, CC 2.6.7).
///
/// #934 changes no behaviour, so each gate reads the instant it read before
/// the plan existed. Three folds read the receipt clock today and still read
/// `received_at` (`check_capacity_consent_admission`,
/// `check_peer_deadmission`, `check_trust_charter_admission`): candidates for
/// #1049. (v62.0.0: the fourth, the delegation cycle gate, is deleted.)
/// Which gate reads which is pinned by `store::parity`'s `PLAN_INSTANTS`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PlanInstants {
    /// The row's signed instant: where folds over other rows are judged.
    pub(crate) fold_at: chrono::DateTime<chrono::Utc>,
    /// The receiving node's clock at the door: the receipt bounds only.
    pub(crate) received_at: chrono::DateTime<chrono::Utc>,
}

/// The attestation-plane executor: what a backend does for the shared plan.
/// Storage only — every refusal is [`plan_put_attestation`]'s.
#[async_trait::async_trait]
pub(crate) trait AttestationStore:
    FederationDirectory + super::renditions::HeldBlobScope + super::group_plane::GroupPlaneStore + Sized
{
    /// Snapshot the per-instance admission state.
    fn admission_cx(&self) -> AdmissionCx<'_>;

    /// The attesting key's `identity_type`, `None` when this node holds no
    /// such key.
    async fn attesting_identity_type(&self, key_id: &str) -> Result<Option<String>, Error>;

    /// v61 (CIRISPersist#1157, CC rc14 3.1.9.4) — is THIS composer held
    /// already: a row under `attestation_id` asserting the same signed content
    /// (`original_content_hash`), any tier? Idempotence keys on the row, never
    /// on its `(type, attester, reference)` triple: a DISTINCT same-type row
    /// from the same attester on the same target is not a replay, it is
    /// stored and ranked at read time ([`super::attestation_query::lifecycle_predicate`]).
    async fn composer_replay_held(
        &self,
        attestation_id: &str,
        original_content_hash: &str,
    ) -> Result<bool, Error>;

    /// Record `depth` for `attestation_id` in the V157 depth table when the
    /// id is held and has none (insert-if-absent).
    async fn repair_withdraws_depth(&self, attestation_id: &str, depth: usize)
        -> Result<(), Error>;

    /// Store a planned local-tier row: for an upsert, first delete every local
    /// row of `(attester, dimension)` (and their renditions); then insert the
    /// row if its id is free (a concurrent writer that took it makes this a
    /// no-op), its subject and rendition projections, and its depth.
    async fn store_planned_local_attestation(
        &self,
        planned: PlannedLocalAttestation,
    ) -> Result<(), Error>;

    /// Delete one attestation row (its subject projection follows: `ON DELETE
    /// CASCADE` on the SQL backends, by hand on memory). With `only_if_hash`,
    /// a compare-and-delete in one step: a row whose `persist_row_hash` moved
    /// is left alone. `false` when nothing was deleted.
    async fn delete_attestation(
        &self,
        attestation_id: &str,
        only_if_hash: Option<&str>,
    ) -> Result<bool, Error>;

    /// v61 (CC 2.6.2) — remove `row` from `federation_attestations` and
    /// record it in the V211 ledger `federation_attestations_form_refused`
    /// (its id, attester, row hash, the member that failed, its value and
    /// `at`; no row body), in one transaction: a compare-and-delete on the
    /// row's `persist_row_hash`, then the ledger row. A row whose hash moved,
    /// or that is gone, is left alone: `false`. The caller removes the row's
    /// projections first ([`FederationDirectory::purge_attestation_projections`]).
    async fn set_aside_form_refused(
        &self,
        row: &Attestation,
        member: &str,
        value: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, Error>;

    /// v57.0.0 (CIRISPersist#988 item 2) — store a planned `hard_case` row:
    /// the row (insert-if-absent on its id, so a re-recorded event is a no-op)
    /// and, when the row landed, its `hard_case_events` projection, in one
    /// transaction.
    async fn store_planned_hard_case(&self, planned: PlannedHardCase) -> Result<(), Error>;

    /// v58.0.0 (CIRISPersist#1094 item 2) — the `agent_id_hash` of the trace
    /// `trace_id` as this node holds it (`trace_events`), `None` when no row of
    /// it is held.
    async fn trace_agent_id_hash(&self, trace_id: &str) -> Result<Option<String>, Error>;
}

tokio::task_local! {
    /// v62.0.0 (wave G0) — set while [`recheck_planned`] runs the plan.
    static RECHECK: ();
}

/// An edition-2 row id from its hex spelling (`None` for an earlier-form id).
fn row_id_of_hex(id: &str) -> Option<super::edition2::names::RowId> {
    let b = hex::decode(id).ok()?;
    <[u8; 32]>::try_from(b.as_slice())
        .ok()
        .map(super::edition2::names::RowId)
}

/// v62.0.0 (PIN-fix2, KR-fix17) — **the wait of a composer whose target this
/// node does not hold**: the target's row is declared as a read, and the row
/// is held `link_unheld` with `WithdrawsTargetUnheld` (re-folded when the
/// target arrives). ONE construction, for the dimension gate
/// ([`composer_gate_dimension`]) and the placement gate
/// (`membership_acceptance::composer_placement`).
pub(crate) fn withdraws_target_unheld(
    attestation_id: &str,
    target: &str,
) -> crate::federation::Error {
    if let Some(dep) = crate::federation::edition2::fold::Dep::row_hex(target) {
        crate::federation::edition2::fold::reads(dep);
    }
    crate::federation::edition2::fold::hold(
        crate::federation::edition2::fold::reason::LINK_UNHELD,
        crate::federation::Error::WithdrawsTargetUnheld {
            attestation_id: attestation_id.to_owned(),
            target_attestation_id: target.to_owned(),
        },
    )
}

/// An admitted local-tier row, exactly as the executor stores it.
pub(crate) struct PlannedLocalAttestation {
    /// The row: stamped mirror and instants, computed `persist_row_hash`.
    pub(crate) row: Attestation,
    /// The `(attester, dimension)` key an upsert replaces.
    pub(crate) dimension: String,
    /// Upsert (`true`) or insert.
    pub(crate) replace: bool,
    /// The delegation depth a local `withdraws` is recorded at (V157).
    pub(crate) withdraws_depth: Option<usize>,
}

/// v56.0.0 (CIRISPersist#934 step 1, door 4) — an admitted re-seal
/// (`reseal_attestation_v31`).
pub(crate) struct PlannedReseal {
    resealed: Attestation,
    received_at: chrono::DateTime<chrono::Utc>,
}

impl PlannedReseal {
    /// The row the re-seal names.
    pub(crate) fn attestation_id(&self) -> &str {
        &self.resealed.attestation_id
    }
}

// ─────────────────────────────────────────────────────────────────────────
//  v57.0.0 (CIRISPersist#988 item 2, CC 3.1.9.4) — the hard_case door
// ─────────────────────────────────────────────────────────────────────────

/// The attester of every `hard_case:*` row (CC 3.1.9.4, CLM-hard-case-on-base:
/// "attester = the node key"): this node's declared key, held in
/// `federation_keys`, with its `identity_type` for the dimension gate.
#[derive(Debug, Clone)]
pub(crate) struct HardCaseAttester {
    /// This node's key id.
    pub(crate) key_id: String,
    /// Its `identity_type`, as held.
    pub(crate) identity_type: String,
}

/// v57.0.0 (CIRISPersist#988 item 2) — **resolve the hard_case attester**,
/// before any mutation. Every emitter calls this first: the hard_case door
/// below, and each backend's in-transaction emitters (the two trace
/// erasures, the membership removal, the peer removal) BEFORE they open
/// their transaction, because the row's attester must exist for the row's
/// foreign key and a refusal must leave the act undone, never done
/// unaudited.
///
/// A directory with no node identity, or one whose declared key it does not
/// hold, refuses with [`Error::HardCaseAttesterUnavailable`] (named
/// [`super::hard_case::refusal::ATTESTER_UNAVAILABLE`]).
///
/// v62.0.0 (JSON-cut slice F, ruling 4) — the pre-v57 `hard_case_events`
/// rehome it ran is deleted: a V300 store holds no earlier row to rehome.
pub(crate) async fn hard_case_attester<D>(dir: &D) -> Result<HardCaseAttester, Error>
where
    D: AttestationStore,
{
    let key_id = dir
        .node_key_id()
        .ok_or(Error::HardCaseAttesterUnavailable {
            reason: super::hard_case::refusal::NODE_KEY_UNSET,
            node_key_id: None,
        })?;
    let identity_type = dir.attesting_identity_type(&key_id).await?.ok_or_else(|| {
        Error::HardCaseAttesterUnavailable {
            reason: super::hard_case::refusal::NODE_KEY_NOT_HELD,
            node_key_id: Some(key_id.clone()),
        }
    })?;
    let attester = HardCaseAttester {
        key_id,
        identity_type,
    };
    Ok(attester)
}

/// v57.0.0 (CIRISPersist#988 item 2) — what an in-transaction emitter does
/// when this node has no attester for the row ([`hard_case_attester`]
/// refused). Every ACT (an erasure, a peer removal, `record_hard_case`)
/// resolves its attester before it moves anything and refuses typed there,
/// so the only in-transaction emitter left without one is an observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HardCaseEmitter {
    /// An observation riding on a row being admitted (a membership removal
    /// applied from a peer): not recorded, and the admission proceeds. A node
    /// with no identity cannot attest what it saw, and refusing the removal
    /// would leave the removed member keyed.
    Observation,
}

impl HardCaseEmitter {
    /// The outcome without an attester: logged, and the admission proceeds.
    pub(crate) fn without_attester(self, event_id: &str, refusal: &str) -> Result<(), String> {
        match self {
            Self::Observation => {
                tracing::warn!(
                    event_id,
                    refusal,
                    "hard_case observation not recorded: this node has no attester"
                );
                Ok(())
            }
        }
    }
}

/// A planned `hard_case:{kind}:v1` row and the `hard_case_events` row it
/// projects to, written by the executor in one step.
#[derive(Debug, Clone)]
pub(crate) struct PlannedHardCase {
    /// The local-tier row, exactly as stored.
    pub(crate) row: Attestation,
    /// [`super::hard_case::project_hard_case_row`] of `row`.
    pub(crate) projection: super::hard_case::HardCaseEvent,
    /// v61.1.0 (H3, as ruled) — the same event planned under its
    /// emitter-bound id
    /// ([`hard_case_attestation_id_for_emitter`](super::hard_case::hard_case_attestation_id_for_emitter)):
    /// what the writer stores when another key holds `row`'s v1 id, so the
    /// act commits with this node's record. `None` on the fallback itself.
    pub(crate) emitter_bound: Option<Box<PlannedHardCase>>,
}

/// v57.0.0 (CIRISPersist#988 item 2, CC 3.1.9.4) — **the hard_case door's
/// decision**, once for all three backends, and PURE: no directory read, no
/// clock. That is what lets each backend call it inside its own transaction,
/// after an erasure has counted what it deleted, so the row commits with the
/// act it records (no erasure without its audit row, no audit row without
/// the erasure).
///
/// The row: `scores`, dimension `hard_case:{kind}:v1`
/// ([`super::hard_case::hard_case_dimension`]), attester = attested = the
/// node key, `cohort_scope = self`, local tier, the event whole under the
/// `hard_case` member, id derived from `event_id`
/// ([`super::hard_case::hard_case_attestation_id`]). Its signature is
/// deferred, as on every local-tier row this node attests (the
/// `trace:complete:v1` precedent): the node signs as the actor at the
/// crossing (`Engine::enter_mesh`), and the crossed row replicates like any
/// attestation row (v60.0.0, CIRISConstitution#170 closed).
///
/// The gates, in order: the envelope size, the dimension gate, the reserved
/// genesis ids, the mirror and instant stamp, the size of the row as stored,
/// the instant binding at `received_at`. A hard_case row judges no other row;
/// its own signed instant is `fold_at` (a live door passes the receipt clock
/// for both; the rehome passes the silo row's recorded `emitted_at`).
///
/// The #570 attribution gate is the `record_hard_case` DOOR's
/// ([`record_hard_case_planned`]), as it was before v57: the in-transaction
/// emitters build their own events, and the peer removal's
/// `admin_action:peer_removal` carries a REQUIRED reason and an optional
/// delegation (#721), which that gate would refuse.
pub(crate) fn plan_hard_case_row(
    event: &super::hard_case::HardCaseEvent,
    attester: &HardCaseAttester,
    instants: PlanInstants,
) -> Result<PlannedHardCase, Error> {
    use crate::federation::types::{attestation_type, cohort_scope, LocalAttestationInput};
    let envelope = super::hard_case::hard_case_envelope(event)
        .map_err(|e| Error::Backend(format!("hard_case envelope: {e}")))?;
    crate::federation::admission::check_envelope_size_admission(&envelope)?;
    let dimension = super::hard_case::hard_case_dimension(&event.kind);
    crate::federation::admission::DimensionAdmissionPolicy::default().check(
        attestation_type::SCORES,
        Some(&dimension),
        &attester.identity_type,
    )?;
    let attestation_id = super::hard_case::hard_case_attestation_id(&event.event_id);
    let input = LocalAttestationInput {
        attestation_id: Some(attestation_id.clone()),
        attesting_key_id: attester.key_id.clone(),
        attested_key_id: None,
        attestation_type: attestation_type::SCORES.to_owned(),
        weight: None,
        expires_at: None,
        attestation_envelope: crate::federation::envelope::EnvelopeCore::from_value(envelope)?,
        subject_key_ids: Vec::new(),
        cohort_scope: cohort_scope::SELF.to_owned(),
        scrub_signature_classical: None,
        scrub_signature_pqc: None,
    };
    // The row's signed instant is `fold_at` (PlanInstants: "the row's signed
    // instant"): the receipt clock at a live door, the silo row's own
    // recorded instant when a pre-v57 row is rehomed (never the boot clock).
    let mut row = input.into_local_row(attestation_id, instants.fold_at);
    crate::federation::envelope::RowMirror::stamp_local_row(&mut row, false)?;
    crate::federation::admission::check_envelope_size_admission(&row.attestation_envelope)?;
    crate::federation::admission::check_instant_binding(
        &row,
        instants.received_at,
        crate::federation::admission::DEFAULT_MAX_TOUCH_SKEW,
    )?;
    row.persist_row_hash = crate::federation::types::compute_persist_row_hash(&row)?;
    let projection = super::hard_case::project_hard_case_row(&row).ok_or_else(|| {
        Error::Backend(format!(
            "hard_case row {} does not project: the door built a row its own projection \
             cannot read",
            row.attestation_id
        ))
    })?;
    // v61.1.0 (H3, as ruled) — the same row under its emitter-bound id, for
    // the writer to store when another key holds the v1 id. The id is the
    // only difference (the mirror carries none), and it re-derives the hash.
    let mut bound = row.clone();
    bound.attestation_id =
        super::hard_case::hard_case_attestation_id_for_emitter(&attester.key_id, &event.event_id);
    bound.persist_row_hash = String::new();
    bound.persist_row_hash = crate::federation::types::compute_persist_row_hash(&bound)?;
    let bound_projection = super::hard_case::project_hard_case_row(&bound).ok_or_else(|| {
        Error::Backend(format!(
            "hard_case row {} does not project under its emitter-bound id",
            bound.attestation_id
        ))
    })?;
    Ok(PlannedHardCase {
        row,
        projection,
        emitter_bound: Some(Box::new(PlannedHardCase {
            row: bound,
            projection: bound_projection,
            emitter_bound: None,
        })),
    })
}

/// v57.0.0 (CIRISPersist#988 item 2) — the door: every backend's
/// `record_hard_case` is this call. The attribution gate runs first, so an
/// unattributed admin action is refused naming which half is missing on a
/// node with or without an identity (the #570 refusal, unchanged); then the
/// attester, the one clock read, the plan, the write.
pub(crate) async fn record_hard_case_planned<D>(
    dir: &D,
    event: super::hard_case::HardCaseEvent,
) -> Result<(), Error>
where
    D: AttestationStore,
{
    super::hard_case::check_admin_action_attribution(&event)?;
    let attester = hard_case_attester(dir).await?;
    let now = crate::host::clock::now();
    let planned = plan_hard_case_row(
        &event,
        &attester,
        PlanInstants {
            fold_at: now,
            received_at: now,
        },
    )?;
    dir.store_planned_hard_case(planned).await
}

// ─────────────────────────────────────────────────────────────────────────
//  v57.0.0 (CIRISPersist#988 item 3, CC 3.4.8) — the detection door.
//  v62.0.0 (P8-fix11) — the earlier-form door (`put_detection_planned`,
//  `plan_detection_row`, `detection_reput_verdict`, `PlannedDetection`,
//  `AttestationStore::store_planned_detection`) is deleted: it refused at its
//  first line once the earlier form was shut. A detection is its detector's
//  own statement (`derived::detection_row::state_detection`); the subject
//  reader below is that producer's.
// ─────────────────────────────────────────────────────────────────────────
