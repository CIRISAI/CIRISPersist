//! v58.0.0 (CIRISPersist#1094 item 2; CC 4.5.3 "Erasure at the subject's
//! request", CLM-erasure-subject-route; CIRISConstitution#174) — **an adverse
//! row about a subject is erased by its PRODUCER, and the replicated fact is
//! the tombstone.**
//!
//! v57.0.0 hard-deleted an erased trace's signed `detection:*` rows under a
//! node-local purge basis (`art17_erasure`) whose notice was the erasure's own
//! `hard_case:trace_erasure:v1` row: a basis outside CIRISConstitution#165, a
//! header never served (so a peer holding a replica kept it), and a hard case
//! naming the erased subject. The steward's ruling (2026-10-15, the
//! controller-only reading of CC 4.5.3; `formal/withdraws_admission`) replaces
//! all three:
//!
//! - **Authority.** A `detection:*` row is ADVERSE (CC 2.4.1.1's carve-out:
//!   `capacity:*`, `detection:*`, `licensure:*`, `revocation:*`): no
//!   subject-authority path (rules 2–4) reaches it, and none is added here.
//!   The subject's Article 17 request is executed by the row's PRODUCER under
//!   rule 1 — the data controller withdrawing its own row. The DSAR door plans
//!   that `withdraws` as the producer's row (attester = the detector key that
//!   signed the detection, held by the host; its signature deferred to the
//!   crossing exactly as the detection row's own is) through the ordinary
//!   local door, and asks the ONE withdraws predicate
//!   (`admission::check_withdraws_admission_at`) to admit it as rule 1
//!   ([`plan_store_erasure`]). Where the host does not hold the producer's key
//!   the row is refused with a reason ([`ErasureRefusal`], CC 4.4
//!   `erasure_policy`'s refused-with-reason shape, GDPR Art. 17(3)) and
//!   reported in the summary — never skipped silently.
//! - **The replicated fact.** Each erased row leaves one tombstone by digest
//!   on the attestation plane, under a header whose notice is
//!   [`ErasureNotice`] — `{withdraws, target}` ids, nothing else — and whose
//!   `legal_basis` column is [`WITHDRAWS_AUTHORITY`]. That header is the
//!   node's informational ledger entry: never a notice of its own, never a
//!   basis; the authority it cites is the producer's withdraws, which a peer
//!   re-derives against ITS OWN state ([`apply_replicated_erasure`]). The
//!   header IS served (`list_purge_bundles_since`).
//! - **The subject is named, not empowered.** A detection row names the
//!   scored agent's canonical subject ([`agent_subject`]) so rows about the
//!   subject are discoverable (DSAR export, the door's own lookup); it is not
//!   an authority path.
//! - **The hard case names nobody** (`hard_case::trace_erasure_event`).
//!
//! The trace corpus (`trace_events`, `trace_llm_calls`) is not on the
//! attestation plane and is hard-deleted by the DSAR door as before. The door
//! touches no ORDINARY row about the subject; such a row is erased by the
//! subject's own withdraws (rule 2, or rule 3 through a consent_revocation
//! proxy chain), unchanged.

use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use super::steward_purge::{self as sp, origin, PurgeExecution, PurgePlane, PurgeTombstone};
use super::types::{attestation_type, Attestation};
use super::{Error, FederationDirectory};

/// The CC 2.3.2.1 `{platform}` of an agent subject: this federation.
pub const AGENT_SUBJECT_PLATFORM: &str = "ciris";
/// The CC 2.3.2.1 `{entity_kind}` of an agent subject.
pub const AGENT_SUBJECT_ENTITY_KIND: &str = "agent";

/// The `legal_basis` column of an erasure's tombstone header. Not a purge
/// basis (CC 4.5.3: "there is no node-local purge basis for erasure"): the
/// column names what authorised the tombstone, and for an erasure that is the
/// subject's `withdraws`, cited by the header's [`ErasureNotice`]. Settles at
/// execution: an erased row is destroyed on receipt, never after a dwell.
pub const WITHDRAWS_AUTHORITY: &str = "withdraws";

/// The `kind` member of an [`ErasureNotice`].
pub const NOTICE_KIND: &str = "subject_erasure";

/// The closed set of refusal tokens the erasure raises, each the
/// [`Error::kind`] of an [`Error::PurgeRefused`] (the one tombstone plane's
/// error).
pub mod token {
    /// A replicated erasure whose withdraws this node does not hold yet: the
    /// authority is the withdraws row, and it has not replicated here.
    /// RETRYABLE. Body: `{notice_id, withdraws_attestation_id, retryable}`.
    pub const WITHDRAWS_UNHELD: &str = "subject_erasure_withdraws_unheld";
    /// A replicated erasure whose cited row is not the target's PRODUCER's
    /// `withdraws` admitted by this node's own gate as rule 1, or whose bundle
    /// names anything but the one target on the attestation plane. Body:
    /// `{notice_id, reason}`.
    pub const UNAUTHORISED: &str = "subject_erasure_unauthorised";
    /// A row's erasure is refused: the host does not hold a live record of
    /// the row's producer key, so the producer cannot withdraw it (CC 4.5.3:
    /// "refused with reason under Article 17(3)"). Carried per row in
    /// [`super::ErasureRefusal::reason`], never raised as an error.
    pub const PRODUCER_KEY_NOT_HELD: &str = "erasure_producer_key_not_held";
    /// v62.0.0 (v62 P8) — an edition-2 row's erasure is refused: its
    /// producer holds a live key but has not STATED its `withdraws` yet (a
    /// statement is signed by the producer's composite key; the door holds
    /// no signer and never writes an unsigned withdraws on the clean mesh).
    /// The producer states it (`state_erasure_withdraws`, or signs
    /// `withdraws_draft`) and the door is re-run. Carried per row in
    /// [`super::ErasureRefusal::reason`], never raised as an error.
    pub const PRODUCER_WITHDRAWS_UNSTATED: &str = "erasure_producer_withdraws_unstated";
    /// Every token.
    pub const ALL: &[&str] = &[
        WITHDRAWS_UNHELD,
        UNAUTHORISED,
        PRODUCER_KEY_NOT_HELD,
        PRODUCER_WITHDRAWS_UNSTATED,
    ];
}

/// The CC 2.3.2.1 tagged canonical hash naming the agent `agent_id_hash` as a
/// subject: `canonical:sha256:{hex}` over the preimage
/// `ciris:agent:{agent_id_hash}`, hashed exactly (P1: no normalization). The
/// `{id}` production is checked, never repaired.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for an `agent_id_hash` outside the CC 2.3.2.1
/// `{id}` production (empty, a control character, U+FEFF, or leading /
/// trailing whitespace).
pub fn agent_subject(agent_id_hash: &str) -> Result<String, Error> {
    let bad = agent_id_hash.is_empty()
        || agent_id_hash
            .chars()
            .any(|c| c.is_control() || c == '\u{FEFF}' || ('\u{7F}'..='\u{9F}').contains(&c))
        || agent_id_hash.starts_with(char::is_whitespace)
        || agent_id_hash.ends_with(char::is_whitespace);
    if bad {
        return Err(Error::InvalidArgument(format!(
            "agent_id_hash {agent_id_hash:?} is outside the CC 2.3.2.1 {{id}} production; it \
             cannot name a canonical subject"
        )));
    }
    let preimage = format!("{AGENT_SUBJECT_PLATFORM}:{AGENT_SUBJECT_ENTITY_KIND}:{agent_id_hash}");
    Ok(format!(
        "{}{}",
        super::admission::CANONICAL_KEY_ID_PREFIX,
        hex::encode(sha2::Sha256::digest(preimage.as_bytes()))
    ))
}

/// The notice an erasure's tombstone header cites: the subject's `withdraws`
/// and the row it erased, by id. No subject, no content. Its JCS is the
/// header's `notice_jcs`, so `notice_id = sha256(JCS)` is the same on every
/// node that records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureNotice {
    /// Always [`NOTICE_KIND`].
    pub kind: String,
    /// The subject's `withdraws` row.
    pub withdraws_attestation_id: String,
    /// The erased row.
    pub target_attestation_id: String,
}

impl ErasureNotice {
    /// The notice for `withdraws` erasing `target`.
    #[must_use]
    pub fn new(withdraws_attestation_id: &str, target_attestation_id: &str) -> Self {
        Self {
            kind: NOTICE_KIND.to_owned(),
            withdraws_attestation_id: withdraws_attestation_id.to_owned(),
            target_attestation_id: target_attestation_id.to_owned(),
        }
    }

    /// `(notice_jcs, notice_id)`.
    ///
    /// # Errors
    ///
    /// The notice does not canonicalize (unreachable for this shape).
    pub fn jcs_and_id(&self) -> Result<(String, String), Error> {
        let value = serde_json::to_value(self)
            .map_err(|e| Error::Backend(format!("erasure notice: {e}")))?;
        let jcs = String::from_utf8(super::attestation_emit::canonicalize(&value)?)
            .map_err(|e| Error::Backend(format!("erasure notice jcs: {e}")))?;
        let id = hex::encode(sha2::Sha256::digest(jcs.as_bytes()));
        Ok((jcs, id))
    }

    /// The notice `envelope` is, when it is one.
    #[must_use]
    pub fn parse(envelope: &serde_json::Value) -> Option<Self> {
        serde_json::from_value::<Self>(envelope.clone())
            .ok()
            .filter(|n| n.kind == NOTICE_KIND)
    }
}

/// v62.0.0 (WD-fix1) — the `kind` of a DESCENT's notice: an admitted rule
/// 1–4 withdrawal's tombstone (`withdrawn_content::descend`). The same
/// `{kind, withdraws, target}` shape as an erasure, a different kind, so a
/// peer never applies one as a producer's erasure: a peer descends from the
/// withdrawal it holds itself (the Engine's sweep), never from a bundle.
pub const DESCENT_NOTICE_KIND: &str = "withdrawal_descent";

impl ErasureNotice {
    /// The descent notice for `withdraws` withdrawing `target`.
    #[must_use]
    pub fn descent(withdraws_attestation_id: &str, target_attestation_id: &str) -> Self {
        Self {
            kind: DESCENT_NOTICE_KIND.to_owned(),
            withdraws_attestation_id: withdraws_attestation_id.to_owned(),
            target_attestation_id: target_attestation_id.to_owned(),
        }
    }
}

/// v62.0.0 (WD-fix1) — the notice id of the descent for `withdraws`
/// withdrawing `target`: deterministic, so the delete door's re-derivation
/// (`steward_purge::withdrawal_descent_lifts`) and the sweep's "already
/// descended" read both find it from the two ids alone.
///
/// # Errors
/// The notice does not canonicalize (unreachable for this shape).
pub fn descent_notice_id(
    withdraws_attestation_id: &str,
    target_attestation_id: &str,
) -> Result<String, Error> {
    Ok(
        ErasureNotice::descent(withdraws_attestation_id, target_attestation_id)
            .jcs_and_id()?
            .1,
    )
}

/// v62.0.0 (WD-fix1) — is `envelope` a DESCENT notice? The Engine's
/// replicated-bundle dispatch applies none (a peer descends from its own
/// held withdrawal).
#[must_use]
pub fn is_descent_notice_envelope(envelope: &serde_json::Value) -> bool {
    serde_json::from_value::<ErasureNotice>(envelope.clone())
        .is_ok_and(|n| n.kind == DESCENT_NOTICE_KIND)
}

/// Is `envelope` an [`ErasureNotice`]? The Engine's replicated-bundle
/// dispatch asks this before the steward purge's own verification.
#[must_use]
pub fn is_erasure_notice_envelope(envelope: &serde_json::Value) -> bool {
    ErasureNotice::parse(envelope).is_some()
}

/// One erasure the store may execute: `target` erased under `withdraws`.
#[derive(Debug, Clone)]
pub struct ErasureCitation {
    /// The erased row's id.
    pub target: String,
    /// The subject's admitted `withdraws` of it.
    pub withdraws: Attestation,
}

/// The tombstone header and its one tombstone for `citation`, executed by
/// `executed_by` at `at` (`origin`: [`origin::LOCAL`] for this node's erasure,
/// [`origin::REPLICATED`] for a peer's). `finalized_at` is `Some(at)` when the
/// row is deleted in the same transaction.
///
/// # Errors
///
/// The notice does not canonicalize.
pub fn erasure_execution(
    citation: &ErasureCitation,
    executed_by: &str,
    origin: &str,
    at: chrono::DateTime<chrono::Utc>,
    finalized_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(PurgeExecution, PurgeTombstone), Error> {
    let (execution, mut tombstones) = withdrawal_execution(
        &ErasureNotice::new(&citation.withdraws.attestation_id, &citation.target),
        &citation.withdraws.attesting_key_id,
        WITHDRAWS_AUTHORITY,
        vec![(PurgePlane::Attestation, citation.target.clone(), None)],
        executed_by,
        origin,
        at,
        finalized_at,
    )?;
    let tombstone = tombstones
        .pop()
        .ok_or_else(|| Error::Backend("erasure_execution: one record, one tombstone".to_owned()))?;
    Ok((execution, tombstone))
}

/// v62.0.0 (WD-fix1) — **the tombstone header and tombstones of a
/// withdrawal's purge**, the ONE builder an erasure ([`erasure_execution`],
/// basis [`WITHDRAWS_AUTHORITY`], the target row only) and a descent
/// (`withdrawn_content::descend`, basis
/// [`sp::WITHDRAWAL_DESCENT_BASIS`], the target row and the blobs only it
/// bound) both build with. `records` are `(plane, record_ref, derived_from)`;
/// each tombstone's ordinal is its record id's index in sorted (JCS) order,
/// the selection digest is over the same order. `claimant` is the
/// withdrawal's signer.
///
/// # Errors
///
/// The notice does not canonicalize.
#[allow(clippy::too_many_arguments)]
pub fn withdrawal_execution(
    notice: &ErasureNotice,
    claimant: &str,
    legal_basis: &str,
    records: Vec<(PurgePlane, String, Option<String>)>,
    executed_by: &str,
    origin: &str,
    at: chrono::DateTime<chrono::Utc>,
    finalized_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(PurgeExecution, Vec<PurgeTombstone>), Error> {
    let (notice_jcs, notice_id) = notice.jcs_and_id()?;
    let mut record_ids: Vec<String> = records
        .iter()
        .map(|(p, r, _)| format!("{}:{r}", p.as_str()))
        .collect();
    record_ids.sort();
    record_ids.dedup();
    let tombstones = records
        .into_iter()
        .map(|(plane, record_ref, derived_from)| {
            let id = format!("{}:{record_ref}", plane.as_str());
            PurgeTombstone {
                notice_id: notice_id.clone(),
                ordinal: record_ids.iter().position(|r| *r == id).unwrap_or(0) as u64,
                plane,
                record_ref,
                derived_from,
            }
        })
        .collect();
    let execution = PurgeExecution {
        notice_id,
        selection_digest: sp::selection_digest(&record_ids),
        claimant_key_id: claimant.to_owned(),
        legal_basis: legal_basis.to_owned(),
        record_count: record_ids.len() as u64,
        notice_jcs,
        cosignatures_json: "[]".to_owned(),
        executed_by: executed_by.to_owned(),
        origin: origin.to_owned(),
        executed_at: at,
        admitted_at: at,
        finalized_at,
    };
    Ok((execution, tombstones))
}

/// **The authority, re-derived**: the first `withdraws` naming `target`
/// that its PRODUCER (`target.attesting_key_id`) issued and THIS node's own
/// `withdraws` gate admits as rule 1 — `check_withdraws_admission_as_admitted`,
/// the read-time form of the one predicate. Rules 2–4 never reach an adverse
/// row (the CC 2.4.1.1 carve-out); the producer's owner lift (also recorded as
/// rule 1) is not the producer. A stored rule is never read.
///
/// # Errors
///
/// Directory reads.
pub async fn erasing_withdraws<F>(
    directory: &F,
    target: &Attestation,
) -> Result<Option<Attestation>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let mut referencing = directory
        .list_attestations_referencing(&target.attestation_id)
        .await?;
    referencing.sort_by(|a, b| a.attestation_id.cmp(&b.attestation_id));
    for w in referencing {
        if w.attestation_type != attestation_type::WITHDRAWS
            || w.attesting_key_id != target.attesting_key_id
            || super::precedence::references_attestation_id_from_envelope(&w.attestation_envelope)
                != Some(target.attestation_id.as_str())
        {
            continue;
        }
        let dir = directory.as_dyn_directory();
        match super::admission::check_withdraws_admission_as_admitted(dir, &w).await {
            Ok(Some(1)) => return Ok(Some(w)),
            Ok(_) | Err(Error::WithdrawsNotAdmitted { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// One row the erasure refused, and why: CC 4.4 `erasure_policy`'s
/// refused-with-reason shape (GDPR Art. 17(3)). `reason` is a [`token`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureRefusal {
    /// `attestation:{id}` — the row, by its plane identifier.
    pub record_id: String,
    /// Why it was not erased.
    pub reason: String,
}

/// The store door's decision: what it erases, the producer `withdraws` rows it
/// writes first, and what it refuses.
#[derive(Debug, Clone, Default)]
pub(crate) struct ErasurePlan {
    /// Rows erased, each under its producer's `withdraws`.
    pub(crate) citations: Vec<ErasureCitation>,
    /// The planned producer `withdraws` rows the door stores in its
    /// transaction (a citation whose withdraws was already held has none).
    pub(crate) new_withdraws: Vec<PlannedErasureWithdraws>,
    /// Rows refused with a reason.
    pub(crate) refused: Vec<ErasureRefusal>,
}

/// v62.0.0 (v62 P8; CC 4.5.3, CC 2.4.1.1 rule 1, P1's composer rule) — **a
/// `withdraws` of `target` stated by `iss`, as its parts** `(sub, family,
/// payload)`: `sub` = `iss`, the family the target's own (a composer carries
/// its target's family, CC-READING(next-edition)), and the composer payload
/// (common members only): `asserted_at`, `refs.target` = the target's row id,
/// and `author` = `iss` when the family is authored (read with the target's
/// `dimension`, which the withdrawal itself does not state: CIRISVerify
/// 23.4.1). Who may withdraw is NOT decided here: the one withdraws
/// predicate decides at the door (rule 1 for the producer; rules 2–4 never
/// reach an adverse `detection:*` row).
///
/// # Errors
/// `edition2_payload_invalid` for a target that carries no edition-2
/// statement, or whose id is not an edition-2 row id.
pub fn withdraws_statement_parts(
    target: &Attestation,
    iss: &str,
    asserted_at_ms: u64,
) -> Result<(String, String, ciris_verify_core::cde::Value), Error> {
    use ciris_verify_core::cde::Value;
    let invalid = |m: String| Error::InvalidArgument(format!("edition2_payload_invalid: {m}"));
    let statement = super::edition2::emit::carried_statement(target).ok_or_else(|| {
        invalid(format!(
            "{} carries no edition-2 statement to withdraw",
            target.attestation_id
        ))
    })?;
    let (family, _) = super::edition2::emit::family_of_statement(&statement)
        .ok_or_else(|| invalid("the target's statement names no family".into()))?;
    let digest = super::edition2::store::id_of_hex(&target.attestation_id)
        .ok_or_else(|| invalid(format!("{} is not a row id", target.attestation_id)))?;
    let dimension = target
        .attestation_envelope
        .get("dimension")
        .and_then(serde_json::Value::as_str);
    let text = |s: &str| Value::Text(s.to_owned());
    let mut m = vec![
        (text("asserted_at"), Value::Uint(asserted_at_ms)),
        (text("refs"), super::edition2::emit::refs_target(&digest)),
    ];
    // v62.0.0 (PIN-fix4; CIRISVerify 23.4.1) — a `withdraws` states NO
    // `dimension` (Verify refuses one, `malformed:dimension`; its leaf is its
    // target's, read from the held target). The target's dimension still
    // decides whether the family is authored here, as at the door.
    if super::edition2::emit::family_is_authored(&family, dimension) {
        m.push((text("author"), text(iss)));
    }
    Ok((iss.to_owned(), family, super::edition2::emit::sorted_map(m)))
}

/// v62.0.0 (v62 P8) — **a `withdraws` of `target`, drafted for `iss`'s pen**
/// ([`withdraws_statement_parts`]): an external producer (LensCore's
/// detector) signs `sig_structure` and submits `Draft::assemble(signature)`
/// through the statement door.
///
/// # Errors
/// As [`withdraws_statement_parts`]; `iss` that is not an identity-ref.
pub fn withdraws_draft(
    target: &Attestation,
    iss: &str,
    asserted_at_ms: u64,
) -> Result<super::edition2::emit::Draft, Error> {
    let (sub, family, payload) = withdraws_statement_parts(target, iss, asserted_at_ms)?;
    let kid = super::edition2::ingest::kid_of_identity_ref(iss).ok_or_else(|| {
        Error::InvalidArgument(format!("withdraws_draft: {iss} is not an identity-ref"))
    })?;
    super::edition2::emit::draft_row(
        &kid,
        iss,
        &sub,
        attestation_type::WITHDRAWS,
        &family,
        &payload,
    )
    .map_err(|e| super::edition2::emit::produce_error("erasure_withdraws", e))
}

/// v62.0.0 (v62 P8) — what [`state_erasure_withdraws`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatedErasure {
    /// `(target, withdraws)` row ids: the producer's rule-1 withdraws now
    /// held (stated now, or already held).
    pub stated: Vec<(String, String)>,
    /// Rows the erasure reaches whose producer is not `signer`: another
    /// producer's pen states theirs.
    pub not_this_producer: Vec<String>,
}

/// A planned producer `withdraws`: the local-tier row, exactly as stored, and
/// the delegation depth its admission walked (V157).
#[derive(Debug, Clone)]
pub(crate) struct PlannedErasureWithdraws {
    /// The row: attester = the producer, signature deferred, rule 1 stamped.
    pub(crate) row: Attestation,
    /// The depth recorded beside it.
    pub(crate) depth: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The CC 2.3.2.1 vector shape: tag, 64 lowercase hex, the exact preimage.
    #[test]
    fn agent_subject_is_the_tagged_canonical_hash_of_the_preimage() {
        let s = agent_subject("abc").unwrap();
        let hex = s.strip_prefix("canonical:sha256:").unwrap();
        assert_eq!(hex.len(), 64);
        assert_eq!(hex, hex::encode(sha2::Sha256::digest(b"ciris:agent:abc")));
        assert!(agent_subject("").is_err());
        assert!(agent_subject(" abc").is_err());
        assert!(agent_subject("a\nb").is_err());
        // An id MAY contain a colon (CC 2.3.2.1 split-on-first-two-colons).
        assert!(agent_subject("a:b").is_ok());
    }

    #[test]
    fn the_notice_round_trips_and_names_no_subject() {
        let n = ErasureNotice::new("w-1", "t-1");
        let (jcs, id) = n.jcs_and_id().unwrap();
        assert_eq!(
            jcs,
            r#"{"kind":"subject_erasure","target_attestation_id":"t-1","withdraws_attestation_id":"w-1"}"#
        );
        assert_eq!(id, hex::encode(sha2::Sha256::digest(jcs.as_bytes())));
        let v: serde_json::Value = serde_json::from_str(&jcs).unwrap();
        assert_eq!(ErasureNotice::parse(&v), Some(n));
        assert!(!is_erasure_notice_envelope(
            &serde_json::json!({"kind": "other"})
        ));
    }
}
