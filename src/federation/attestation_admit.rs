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

use super::replication::admission::{PeerWriteQuota, WriteOrigin};
use super::types::Attestation;
use super::{AdmissionGate, AttestationOutcome, Error, FederationDirectory, SchemaResolver};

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

/// v61.1.0 (CIRISPersist#1198, CIRISPersist#1220) — the instant this node
/// first held a row, for the windows that start there (V213 vote windows,
/// V199 self-roster receipts): the plan's `received_at` at microseconds, the
/// precision every backend stores (`TIMESTAMPTZ`; sqlite's fixed-width text),
/// so a window reads back as it was written. One spelling for both, so the two
/// windows a node opens on one receipt open at one instant.
pub(crate) fn first_held_instant(
    received_at: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    chrono::SubsecRound::trunc_subsecs(received_at, 6)
}

/// What [`plan_put_attestation`] decided.
pub(crate) enum AttestationPlan {
    /// A byte-identical federation-tier re-offer this node already holds
    /// (CIRISPersist#672): settled ahead of the quota and every verify.
    AlreadyHeld,
    /// A CEG §6.1 structural-composer replay: the `(references_attestation_id,
    /// attestation_type, attesting_key_id)` triple is already held. Nothing is
    /// stored; a held `withdraws` whose admission depth is missing gets it
    /// recorded (`(attestation_id, depth)`, v50.0.0 review H2).
    ComposerReplay {
        /// The depth repair to run, for a `withdraws` replay.
        repair_withdraws_depth: Option<(String, usize)>,
    },
    /// Admitted: store it.
    Insert(Box<PlannedAttestation>),
}

/// An admitted row, exactly as the executor stores it.
pub(crate) struct PlannedAttestation {
    /// The row: canonical envelope (#647), stamped
    /// `withdraws_admission_rule`, computed `persist_row_hash`.
    pub(crate) row: Attestation,
    /// The delegation depth a `withdraws` was admitted under (V157), written
    /// in the same transaction as the row; `None` for every other type.
    pub(crate) withdraws_depth: Option<usize>,
    /// The inbound `trace:*` projection (#501), decomposed from the envelope.
    pub(crate) projected_trace: Option<crate::store::decompose::Decomposed>,
    /// v57.0.0 (CIRISPersist#988 item 3) — the `detection_events` row a
    /// `detection:*` row carrying a detection body projects to, written in the
    /// row's transaction.
    pub(crate) projected_detection: Option<crate::derived::detection_row::DetectionProjection>,
    /// v60.0.0 (CIRISConstitution#170 closed) — the `hard_case_events` row a
    /// `hard_case:*` row carrying a readable event projects to, written in the
    /// row's transaction: a peer's replicated row is in this node's table as
    /// its rebuild has it, the detection precedent.
    pub(crate) projected_hard_case: Option<super::hard_case::HardCaseEvent>,
    /// v60.0.0 (CIRISPersist#988 item 1) — the `credits_ledger` /
    /// `expertise_ledger` row a ledger row signed by this node projects to,
    /// written in the row's transaction when it supersedes the held one
    /// ([`super::ledger_projection::supersedes`]).
    pub(crate) projected_ledger: Option<super::ledger_projection::LedgerProjection>,
    /// v60.0.0 (CIRISPersist#988 item 4) — the goal declaration this row
    /// touches ([`super::goal_projection::goal_to_refold`]): the executor
    /// refolds its `goals` row in the row's transaction, after the insert.
    pub(crate) projected_goal: Option<String>,
    /// CIRISPersist#1198 (V213) — the action a cohort objection names and this
    /// door's receipt instant ([`first_held_instant`]): the vote window's
    /// start, written first-held-wins
    /// in the row's transaction, so no objection is ever held without one and
    /// a later row can never set a later start.
    pub(crate) vote_window: Option<(String, chrono::DateTime<chrono::Utc>)>,
    /// v61.1.0 (CIRISPersist#1220, V199) — a self-roster proposal row's self
    /// and this node's receipt instant, the same [`first_held_instant`] as
    /// [`Self::vote_window`]: the window's start, written first-seen-wins in
    /// the row's transaction, so a failed receipt fails the
    /// row and no proposal is ever held without its window (the #1198 shape
    /// for vote windows).
    pub(crate) self_roster_receipt: Option<(String, chrono::DateTime<chrono::Utc>)>,
    /// v61.3.0 (CIRISPersist#1252, V214) — a `cosign:pending:v1` row's
    /// receipt: written first-seen-wins in the row's transaction, so no hold
    /// is held without its window.
    pub(crate) cosign_receipt: Option<super::cosign::ReceiptSeed>,
    /// v61.3.0 (CIRISPersist#1252, V214) — a `cosign:signature:v1` row's
    /// `(quorum key, signer)`, recorded in the row's transaction.
    pub(crate) cosign_signature: Option<(String, String)>,
    /// The signed-wire-index locator (#507b), federation tier only; the hash
    /// comes from the stored row (#646).
    pub(crate) wire_index_key: Option<String>,
}

/// What the executor's store step found.
pub(crate) enum StoredAttestation {
    /// The row landed, with its projections, depth, trace rows and index.
    Inserted,
    /// The id was already occupied; nothing was written. Carries the STORED
    /// row's `persist_row_hash` (`None`: it vanished before the re-read).
    Occupied {
        /// The stored row's hash, for the #771 verdict.
        stored_persist_row_hash: Option<String>,
    },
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

    /// v57.0.0 (CIRISPersist#988; CLM-silo-projection-rebuildable) — the
    /// projection's live rows and its from-rows rebuild through the same
    /// writer, rendered for a byte comparison
    /// ([`super::silo_projection::check_projection_rebuild`]).
    #[cfg_attr(not(any(feature = "sqlite", feature = "postgres")), allow(dead_code))]
    async fn projection_rebuild(
        &self,
        projection: super::silo_projection::SiloProjection,
    ) -> Result<super::silo_projection::ProjectionRebuild, Error>;

    /// v58.0.0 (CIRISPersist#1094 item 2) — the `agent_id_hash` of the trace
    /// `trace_id` as this node holds it (`trace_events`), `None` when no row of
    /// it is held.
    async fn trace_agent_id_hash(&self, trace_id: &str) -> Result<Option<String>, Error>;

    /// v58.0.0 (CIRISPersist#1094 item 2) — the ids of the `detection:*` rows
    /// whose detection names (by its body's `trace_id`) a trace of
    /// `agent_id_hash` this node holds, restricted to traces signed by
    /// `signing_key_id` when given (the key-scoped DSAR door). What a DSAR
    /// erasure of that agent reaches on the attestation plane. Sorted.
    async fn detection_row_ids_for_agent(
        &self,
        agent_id_hash: &str,
        signing_key_id: Option<&str>,
    ) -> Result<Vec<String>, Error>;
}

tokio::task_local! {
    /// v62.0.0 (wave G0) — set while [`recheck_planned`] runs the plan.
    static RECHECK: ();
}

/// Is the plan running as the fold's re-check ([`recheck_planned`])?
fn rechecking() -> bool {
    RECHECK.try_with(|_| ()).is_ok()
}

/// v62.0.0 (WD-fix4; CC 2.7.3, CC 6.1.5 N5) — **the JSON attestation door
/// routed into the statement door.** A row that carries its edition-2
/// statement (`ceg_statement`) is that statement's mapping, so it is
/// admitted through [`put_statement_with_origin`](super::edition2::ingest::put_statement_with_origin)
/// under the call's write origin, at the row's tier: the statement's own
/// verdict, the fold (a held row is kept, not refused), and the descent step
/// every admission runs. The JSON row's other fields are not read: the
/// statement is the row. `None` (the plan runs, as before) for a row that
/// carries no statement, and for the funnel's own tail for this same row
/// (`fold::arriving_for`: the attestation gates the statement door runs).
///
/// The answer in this door's terms (WD-fix4 rev 2): a statement whose row
/// landed (or a further voice, a key-plane statement) is `Inserted` when new
/// here, `AlreadyHeld` when not; a row the door HOLDS answers the gate's own
/// error, exactly as before the routing, while its statement is now kept and
/// concludes when what it waits for arrives.
///
/// # Errors
/// A `ceg_statement` member that is not hex; the statement door's refusals.
/// v62.0.0 (VD-step1e) — **the JSON door's answer for a row its statement
/// door KEPT but did not land**: an [`Error::InvalidArgument`] (kind
/// `federation_invalid_argument`) whose message starts with this prefix.
/// A HELD row (`Pending`) with no gate error of its own answers
/// `"<prefix>: <reason>: <detail>"` (with one, that error); a statement kept
/// as a VOICE awaiting others answers `"<prefix>: voice_kept_awaiting_others"`
/// ([`VOICE_KEPT_AWAITING_OTHERS`]). The statement is kept: do not re-submit
/// it; it concludes when what it waits for arrives.
pub const ROW_HELD_NOT_LANDED: &str = "the row is held, not landed";

/// v62.0.0 (VD-step1e) — the reason [`ROW_HELD_NOT_LANDED`] names for a
/// statement kept as a voice of a row that has not concluded (a lone second
/// signer's voice, a cosign voice).
pub const VOICE_KEPT_AWAITING_OTHERS: &str = "voice_kept_awaiting_others";

/// v62.0.0 (WD-fix6) — **is `row` KEPT and WAITING here?** The structural
/// test that tells a HOLD (the statement kept, folded, concluding when what
/// it waits for arrives) from a REFUSAL (nothing kept) after the JSON door
/// answered an error: the row carries its statement, no attestation row is
/// stored under its id, and the fold holds it (`fold::why_held`, the fold's
/// own held state). Never the error's text.
///
/// # Errors
/// Directory reads.
pub(crate) async fn kept_waiting<D>(dir: &D, row: &super::Attestation) -> Result<bool, Error>
where
    D: super::FederationDirectory + ?Sized,
{
    let Some(row_id) = super::edition2::voices::carried_row_id(row) else {
        return Ok(false);
    };
    if dir.get_attestation(&row.attestation_id).await?.is_some() {
        return Ok(false);
    }
    Ok(super::edition2::fold::why_held(dir, &row_id)
        .await?
        .is_some())
}

/// v62.0.0 (wave GC2; CC 2.7.3) — **a `withdraws` naming a cosignature**:
/// a cosignature already sent is irrevocable (CIRISPersist#1252), but the
/// target is ANOTHER row, so this is a fold condition, never a refusal. The
/// target is a declared read whether or not it is held (`row:<target>`), so a
/// withdrawal admitted before its target lands is re-folded, and
/// un-concluded, when the target turns out to be a cosignature; one that
/// names a held cosignature is HELD with reason
/// `cosign_signature_irrevocable`. A no-op for every other row.
///
/// # Errors
/// The held refusal ([`super::cosign::check_withdraws_target`]); reads.
async fn check_cosign_withdraws_target<D>(dir: &D, row: &Attestation) -> Result<(), Error>
where
    D: AttestationStore,
{
    if row.attestation_type != super::types::attestation_type::WITHDRAWS {
        return Ok(());
    }
    let Some(target_id) =
        super::precedence::references_attestation_id_from_envelope(&row.attestation_envelope)
    else {
        return Ok(());
    };
    if let Some(id) = row_id_of_hex(target_id) {
        super::edition2::fold::reads(super::edition2::fold::Dep::Row(id));
    }
    if let Some(target) = dir.get_attestation(target_id).await? {
        super::cosign::check_withdraws_target(&target).map_err(|e| {
            super::edition2::fold::hold(
                super::edition2::fold::reason::COSIGN_SIGNATURE_IRREVOCABLE,
                e,
            )
        })?;
    }
    Ok(())
}

/// An edition-2 row id from its hex spelling (`None` for an earlier-form id).
fn row_id_of_hex(id: &str) -> Option<super::edition2::names::RowId> {
    let b = hex::decode(id).ok()?;
    <[u8; 32]>::try_from(b.as_slice())
        .ok()
        .map(super::edition2::names::RowId)
}

/// v62.0.0 (wave GC2) — the read key every change to this node's trust
/// graph touches: the v1.3 trust plane's grant and revoke doors
/// ([`super::consent_admit`]).
pub(crate) const TRUST_GRAPH_KEY: &str = "trust:graph";

/// v62.0.0 (wave GC2) — what the trust-threshold gate reads for `signer`:
/// grants naming it (`key:<signer>`: a v1.3 grant door touches it, and an
/// edition-2 trust edge about the signer touches it as its `sub`) and the
/// whole graph its score walks ([`TRUST_GRAPH_KEY`], touched by the v1.3
/// grant and revoke doors). (G0 v4: no `family:` read keys.)
pub(crate) fn trust_graph_deps(signer: &str) -> [super::edition2::fold::Dep; 2] {
    use super::edition2::fold::Dep;
    [Dep::key(signer), Dep::key(TRUST_GRAPH_KEY)]
}

/// Store a planned row; an occupied id is decided by the #771 verdict.
/// v62.0.0 (PIN-fix2) — **the dimension the dimension gate asks of a
/// `withdraws` / `recants`**: its held target's (the composer carries none,
/// CIRISVerify 23.4.1). `None` for every other row (the gate reads the row's
/// own dimension), for a row that carries no edition-2 statement, and for a
/// target whose family scores no dimension.
///
/// # Errors
/// The held `link_unheld` wait (`WithdrawsTargetUnheld`) when the composer
/// names a target this node does not hold; directory reads.
pub(crate) async fn composer_gate_dimension(
    dir: &dyn crate::federation::FederationDirectory,
    row: &crate::federation::Attestation,
) -> Result<Option<String>, crate::federation::Error> {
    if !crate::federation::edition2::emit::carries_no_dimension(&row.attestation_type) {
        return Ok(None);
    }
    let Some(statement) = crate::federation::edition2::emit::carried_statement(row) else {
        return Ok(None);
    };
    match crate::federation::edition2::typed::held_target_row(dir, &statement).await? {
        Some(t) => Ok(t
            .payload
            .get_text("dimension")
            .and_then(ciris_verify_core::cde::Value::as_text)
            .map(str::to_owned)),
        None => {
            let named = row
                .attestation_envelope
                .get(crate::federation::envelope::paths::REFERENCES_ATTESTATION_ID)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let Some(target) = named else {
                // A composer naming no target: Verify's reader refuses it.
                return Ok(None);
            };
            // A target held as a mapped row only (no edition-2 statement of
            // it, e.g. one stored before edition 2): its own dimension.
            if let Some(t) = dir.get_attestation(&target).await? {
                return Ok(crate::federation::admission::envelope_dimension(
                    &t.attestation_envelope,
                )
                .map(str::to_owned));
            }
            Err(withdraws_target_unheld(&row.attestation_id, &target))
        }
    }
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

/// v56.0.0 (CIRISPersist#934 step 1, door 2) — what the local door's plan
/// decided.
pub(crate) enum LocalPlan {
    /// An insert (`attestation_insert_local`) whose id is already held: the
    /// held row stands and nothing is written (the #473 replay idempotence of
    /// a deterministic trace-ingest id).
    Held(String),
    /// Write it.
    Write(Box<PlannedLocalAttestation>),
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

/// What a caller-chosen `attestation_id` that is already held means.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LocalIdVerdict {
    /// Nothing holds the id.
    Free,
    /// An upsert, and the held row is one it replaces: the local row of the
    /// same `(attester, dimension)`.
    Replaces,
    /// An insert: the held row stands, nothing is written.
    Held,
}

/// v56.0.0 (CIRISPersist#934 step 1, door 2; lead ruling on I951) — **the
/// occupied-id clause, once.** Before #934 the three backends disagreed (I951):
/// memory returned before the upsert's replace; sqlite and postgres replaced,
/// and on a held row of ANOTHER dimension deleted the upsert's own row and
/// stored nothing. The ruling: an upsert REPLACES its own `(attester,
/// dimension)` local row, whatever id that row holds; an id held by any other
/// row is [`Error::LocalAttestationIdOccupied`], with nothing written and
/// nothing deleted. An insert of a held id writes nothing (unchanged).
pub(crate) fn local_occupied_id_verdict(
    held: Option<&Attestation>,
    row: &Attestation,
    dimension: &str,
    replace: bool,
) -> Result<LocalIdVerdict, Error> {
    let Some(held) = held else {
        return Ok(LocalIdVerdict::Free);
    };
    if !replace {
        return Ok(LocalIdVerdict::Held);
    }
    let held_dimension =
        crate::federation::admission::envelope_dimension(&held.attestation_envelope);
    if held.tier == crate::federation::types::attestation_tier::LOCAL
        && held.attesting_key_id == row.attesting_key_id
        && held_dimension == Some(dimension)
    {
        return Ok(LocalIdVerdict::Replaces);
    }
    Err(Error::LocalAttestationIdOccupied {
        attestation_id: row.attestation_id.clone(),
        held_attesting_key_id: held.attesting_key_id.clone(),
        held_dimension: held_dimension.map(str::to_owned),
        held_tier: held.tier.clone(),
    })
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

    /// **The re-seal against the row the executor holds** in its write step:
    /// the shape gate (`migration::check_reseal_admission`) asked again on
    /// `found`, then `found` with the re-seal's seal fields and its new row
    /// hash. Before v56.0.0 sqlite and postgres judged the row they read
    /// before their transaction and overwrote whatever was there by then
    /// (I953); memory alone re-asked under its lock.
    pub(crate) fn sealed_over(&self, found: &Attestation) -> Result<Attestation, Error> {
        let resealed = &self.resealed;
        crate::federation::migration::check_reseal_admission(found, resealed, self.received_at)?;
        let mut row = found.clone();
        row.attestation_envelope = resealed.attestation_envelope.clone();
        row.original_content_hash = resealed.original_content_hash.clone();
        row.scrub_signature_classical = resealed.scrub_signature_classical.clone();
        row.scrub_signature_pqc = resealed.scrub_signature_pqc.clone();
        row.scrub_key_id = resealed.scrub_key_id.clone();
        row.scrub_timestamp = resealed.scrub_timestamp;
        row.additional_scrubs = resealed.additional_scrubs.clone();
        row.asserted_at = resealed.asserted_at;
        row.expires_at = resealed.expires_at;
        row.pqc_completed_at = resealed
            .scrub_signature_pqc
            .as_ref()
            .map(|_| resealed.scrub_timestamp);
        row.persist_row_hash = String::new();
        row.persist_row_hash = crate::federation::types::compute_persist_row_hash(&row)?;
        Ok(row)
    }
}

/// v56.0.0 (CIRISPersist#934 step 1, door 4) — **the re-seal decision**, once
/// for all three backends: the shape gate (AV-76 tier order: the pure gate
/// leads) and the seal gate (#656), over the row as read.
pub(crate) async fn plan_reseal_attestation<D>(
    dir: &D,
    stored: &Attestation,
    resealed: &Attestation,
    received_at: chrono::DateTime<chrono::Utc>,
) -> Result<PlannedReseal, Error>
where
    D: AttestationStore,
{
    crate::federation::migration::check_reseal_admission(stored, resealed, received_at)?;
    crate::federation::admission::check_reseal_seal_admission(dir, stored, resealed).await?;
    Ok(PlannedReseal {
        resealed: resealed.clone(),
        received_at,
    })
}

/// v56.0.0 (CIRISPersist#934 step 1, door 5) — `purge_attestation_v31`,
/// decided once: the exclusion gate (`migration::check_purge_admission`) over
/// the row as read, then the delete. The read and the delete are two steps on
/// every backend, as they were before (no backend re-asks under its lock).
pub(crate) async fn purge_attestation_planned<D>(
    dir: &D,
    attestation_id: &str,
) -> Result<bool, Error>
where
    D: AttestationStore,
{
    if let Some(row) = dir.get_attestation(attestation_id).await? {
        crate::federation::migration::check_purge_admission(&row)?;
    }
    let gone = dir.delete_attestation(attestation_id, None).await?;
    Ok(gone)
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

/// v58.0.0 (CIRISPersist#1094 item 2, CC 4.5.3) — **whose detection this
/// is**: the canonical subject
/// ([`subject_erasure::agent_subject`](super::subject_erasure::agent_subject))
/// of the agent whose trace it scored, read from the trace as THIS node holds
/// it. `None` when the trace is not held (or names an agent outside the CC
/// 2.3.2.1 `{id}` production): the door never guesses a subject. One reader
/// for the live door and the legacy rehome.
///
/// # Errors
///
/// Directory reads.
pub(crate) async fn detection_subject<D>(
    dir: &D,
    trace_id: Option<&str>,
) -> Result<Option<String>, Error>
where
    D: AttestationStore,
{
    let Some(trace_id) = trace_id else {
        return Ok(None);
    };
    Ok(dir
        .trace_agent_id_hash(trace_id)
        .await?
        .and_then(|agent| super::subject_erasure::agent_subject(&agent).ok()))
}

/// v62.0.0 (wave GC2; CC 2.7.3) — I3710–I3713: the attestation door's fold
/// conversions (held, concluded on arrival, un-concluded on withdrawal, the
/// same in either arrival order).
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
#[path = "attestation_fold_invariants.rs"]
mod attestation_fold_invariants;
