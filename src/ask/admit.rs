//! The v62 statement door. Lane DOOR.
//!
//! One statement in, one outcome out. Three questions, in this order, and
//! nothing else:
//!
//! 1. **What is it?** The bytes are decoded and named: the statement id and
//!    the row id, by the same functions the earlier door uses
//!    ([`RowId::of_statement`], [`statement_id_of`]). An id the sender offers
//!    that is not the computed one is a refusal ([`token::ROW_ID_MISMATCH`]).
//! 2. **Is it valid?** That is CIRISVerify's alone
//!    ([`verify_row_in_family_with`], the call the earlier door makes in
//!    `door::admit_row`), read through a [`HeldKeys`] built from the key
//!    records this node holds and carrying NO revocation (a revocation is
//!    never an admission refusal). Valid goes on; a wait on a key or record
//!    keeps the statement and reports it held; Invalid is refused under
//!    Verify's own label.
//! 3. **Persist's own one-row checks**, each reading only this statement:
//!    the earlier-form and edition-one refusals, the family being in the
//!    vendored registry, and `delegation_purpose = owner_binding` only under
//!    the ownership family.
//!
//! Then the bytes are stored as received, less any disclosures they present
//! (`receipts::held_bytes`: blind members are minted as disclosures and held
//! on the bytes plane, [`crate::ask::disclosures`]), with the names they carry
//! ([`FederationDirectory::put_edition2_statement`]), and the row is reported
//! [`Admitted::Kept`] or, when it names a row or object this node does not
//! hold or waits on a key, [`Admitted::Held`]. A held row is kept, never
//! refused. Persist stores no verdict: what a row waits on is computed on
//! demand from the names index ([`lacks`], [`waiting_on`]).
//!
//! There is no `Origin` here: the earlier door's write origin only meters
//! quotas on the attestation tail, and the storage call takes none.

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyFault, FamilyVerdict, SelectContext,
};
use ciris_verify_core::edition2::keys::{KeyRecordDirectory, KEY_RECORD_FAMILY};
use ciris_verify_core::edition2::{
    identity_ref, identity_ref_thumbprint, verify_row_statement, Digest32, Invalid, MissingKey,
    Verdict,
};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use super::agent_keys::{KeyOfAgent, WithFurtherKey};

use crate::federation::admission::NamespaceConformanceReason;
use crate::federation::edition2::door::{
    self, fault_label, invalid_label, refuse_edition_one, require_statement_form, AdmittedRow,
};
use crate::federation::edition2::emit::family_of_statement;
use crate::federation::edition2::ingest::{statement_kid, StatementOutcome};
use crate::federation::edition2::liveness::statement_parts;
use crate::federation::edition2::liveness::{recorded_kid, KEY_REVOCATION_FAMILY};
use crate::federation::edition2::names::{names_of, Name, RowId};
use crate::federation::edition2::occurrence::OCCURRENCE_FAMILY;
use crate::federation::edition2::receipts::statement_id_of;
use crate::federation::edition2::{token, typed};
use crate::federation::namespace::registry::family_stem;
use crate::federation::{operational, Error, FederationDirectory};

/// Which `identity:occurrence` rows count NOW, supplied by the caller: the
/// door never decides it. `is_concluded(row)` means "the kernel reads this
/// occurrence's add as counted AND its seat as not ended, over the caller's
/// concluded set". An evicted device's occurrence MUST answer false.
///
/// The door gives Verify no occurrence revocation (a revocation is never an
/// admission refusal), so this trait is the ONLY thing that ends a device
/// key's belonging to a person. An occurrence enters the key directory
/// ([`KeyRecordDirectory::insert_occurrence`]) only when it answers true, so
/// a device key never speaks as the person before the add is counted.
///
/// Admission is not re-judged: a statement already Kept stays stored and is
/// not touched when an occurrence stops being concluded. Only a later
/// admission or a [`recheck`] reads the new answer (and a statement that
/// speaks as the person through that occurrence is then Held,
/// `key_not_yet_of_iss`).
#[async_trait::async_trait]
pub trait ConcludedOccurrences: Sync {
    /// Is the occurrence row `occurrence_row_id` concluded? Asked only for
    /// rows whose inclusion could change a not-Kept answer: a statement that
    /// verifies without any occurrence costs no question.
    async fn is_concluded(&self, occurrence_row_id: &RowId) -> bool;
}

/// No occurrence is concluded.
#[derive(Clone, Copy, Debug, Default)]
pub struct NothingConcluded;

#[async_trait::async_trait]
impl ConcludedOccurrences for NothingConcluded {
    async fn is_concluded(&self, _: &RowId) -> bool {
        false
    }
}

/// What the door did with a statement it did not refuse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admitted {
    /// Kept, and everything it names is held and no key is awaited.
    Kept {
        /// The row id, computed by this node.
        row_id: RowId,
        /// This voice's statement id.
        statement_id: Digest32,
        /// Whether this node held the statement before (`false`) or not.
        new: bool,
    },
    /// Kept, and waiting: on rows or objects it names that are not held,
    /// and/or on a key or record Verify needs.
    Held {
        /// The row id, computed by this node.
        row_id: RowId,
        /// This voice's statement id.
        statement_id: Digest32,
        /// Whether the statement was new to this node.
        new: bool,
        /// The row ids (or object ids) the statement names and this node
        /// does not hold.
        lacks: Vec<RowId>,
        /// What Verify waits on (a key, a covering record, a record, a
        /// voice, a bundle), when it waits on anything.
        waits_on_key: Option<Vec<MissingKey>>,
        /// Verify could not decide the row's authorship even with the
        /// selector facts supplied: not a fault in the row, a later row can
        /// settle it.
        undetermined_authorship: bool,
        /// CC 2.6.1.7: "Where no way reaches the genesis key and a row one
        /// needs is not held, the statement answers Waiting on that row ...
        /// Otherwise it is Invalid, `kid_not_of_iss`: each held record of the
        /// key is of another identity, or its chain does not reach."
        /// CIRISVerify v23.8.0 answers `kid_not_of_iss` both where the store
        /// holds a disproof and where it holds nothing; until Verify
        /// distinguishes them every one is held (Constitution, 2026-11-29).
        /// Remove the blanket hold when Verify answers Waiting for the
        /// unprovable case. A key record or occurrence of `iss` landing
        /// settles it: see [`recheck`]. Since v63.12.0 also what a key signs under a
        /// person's name in a room that has seated it as a machine's (CC 4.5.4):
        /// that is nobody's, and nothing settles it ([`voice_reading`] says which).
        key_not_yet_of_iss: Option<KeyNotYetOfIss>,
        /// The walk that gathers the key directory hit [`MAX_DIRECTORY_KEYS`]
        /// and dropped keys (and their rival rotations): whatever Verify
        /// answered over the partial directory cannot be trusted to say Yes,
        /// so the statement is Held. The bound holds statements back; it
        /// never admits one.
        key_walk_truncated: bool,
    },
    /// v62.0.3 (CC 3.1.3.4) — NOT kept, and not refused: the statement's row
    /// is a file row carrying its `bytes` that was erased (dropped whole on
    /// its withdrawal), and this node holds the withdrawal that erased it.
    /// "A node that holds that record does not keep the dropped row if it is
    /// offered again, a deletion duty and not a verdict on the row."
    /// Nothing is stored.
    Dropped {
        /// The row id, computed by this node.
        row_id: RowId,
        /// This voice's statement id.
        statement_id: Digest32,
    },
}

/// A statement held because its signing key is not (yet) provably a key of
/// its `iss`: the identity whose key records or occurrences would settle it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyNotYetOfIss {
    /// The statement's CWT `iss`.
    pub iss: String,
    /// The signing key (`kid`) as an identity reference.
    pub key: String,
}

impl Admitted {
    /// The row id of the statement.
    #[must_use]
    pub fn row_id(&self) -> RowId {
        match self {
            Self::Kept { row_id, .. }
            | Self::Held { row_id, .. }
            | Self::Dropped { row_id, .. } => *row_id,
        }
    }

    /// The statement id.
    #[must_use]
    pub fn statement_id(&self) -> Digest32 {
        match self {
            Self::Kept { statement_id, .. }
            | Self::Held { statement_id, .. }
            | Self::Dropped { statement_id, .. } => *statement_id,
        }
    }

    /// Whether the statement was new to this node.
    #[must_use]
    pub fn is_new(&self) -> bool {
        match self {
            Self::Kept { new, .. } | Self::Held { new, .. } => *new,
            Self::Dropped { .. } => false,
        }
    }
}

fn refuse(reason: &'static str, message: impl Into<String>) -> Error {
    Error::malformed_row(door::PLANE, reason, message)
}

fn malformed(member: &'static str) -> Error {
    refuse(
        token::STATEMENT_INVALID,
        invalid_label(&Invalid::Malformed { member }),
    )
}

/// **The ids of a statement**, from its bytes alone: `(statement id, row
/// id)`. Pure; it admits and checks nothing, so a consumer can drop an exact
/// duplicate before the door.
///
/// # Errors
/// [`token::STATEMENT_INVALID`] when the bytes are not a row statement.
pub fn ids_of(statement: &[u8]) -> Result<(Digest32, RowId), Error> {
    let statement_id = statement_id_of(statement)
        .ok_or_else(|| refuse(token::STATEMENT_INVALID, "not_cose_sign1"))?;
    let row_id = RowId::of_statement(statement)
        .ok_or_else(|| refuse(token::STATEMENT_INVALID, "not_a_row_statement"))?;
    Ok((statement_id, row_id))
}

/// The header and payload members the store keeps, read from the bytes.
struct Decoded {
    payload: Value,
    kid: Digest32,
    iss: String,
    sub: String,
    row_type: String,
    family: String,
    author: Option<String>,
    asserted_at_ms: u64,
}

fn decode(bytes: &[u8]) -> Result<Decoded, Error> {
    let Some((protected, payload)) = statement_parts(bytes) else {
        return Err(refuse(token::STATEMENT_INVALID, "not_cose_sign1"));
    };
    let kid = protected
        .get_int(4)
        .and_then(Value::as_bytes)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| malformed("kid"))?;
    let claims = protected.get_int(15).ok_or_else(|| malformed("cwt"))?;
    let iss = claims
        .get_int(1)
        .and_then(Value::as_text)
        .ok_or_else(|| malformed("iss"))?
        .to_owned();
    let sub = claims
        .get_int(2)
        .and_then(Value::as_text)
        .ok_or_else(|| malformed("sub"))?
        .to_owned();
    let row_type = protected
        .get_int(-70001)
        .and_then(Value::as_text)
        .ok_or_else(|| malformed("row_type"))?
        .to_owned();
    let family = protected
        .get_int(-70002)
        .and_then(Value::as_text)
        .ok_or_else(|| malformed("family"))?
        .to_owned();
    let author = payload
        .get_text("author")
        .and_then(Value::as_text)
        .map(str::to_owned);
    let asserted_at_ms = payload
        .get_text("asserted_at")
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed("asserted_at"))?;
    Ok(Decoded {
        payload,
        kid,
        iss,
        sub,
        row_type,
        family,
        author,
        asserted_at_ms,
    })
}

/// The ownership family's id: the one family an owner binding may be filed
/// under.
fn ownership_family() -> String {
    ciris_verify_core::namespace_match::family_id("ownership:{relation}:{target_kind}:{version}")
}

/// Persist's own one-row checks (the whole list): the earlier form, an
/// edition-one name, the family's registration, and the owner-binding
/// purpose under another family. Each reads this statement alone.
fn one_row_checks(bytes: &[u8]) -> Result<(), Error> {
    // (a) the earlier form, then an edition-one `row-ref`.
    require_statement_form(bytes)?;
    let Some((protected, payload)) = statement_parts(bytes) else {
        return Err(refuse(token::STATEMENT_INVALID, "not_cose_sign1"));
    };
    let is_object = protected
        .get_int(16)
        .and_then(Value::as_text)
        .is_some_and(|t| ciris_verify_core::edition2::OBJECT_TYPS.contains(&t));
    if is_object {
        return Err(refuse(
            token::NOT_A_ROW,
            "a signed object that is not a row (its typ is an object's) at a row door \
             (CC 2.6.1.11)",
        ));
    }
    refuse_edition_one(&payload)?;
    // (b) the family is in the vendored registry at the pin.
    if let Some(family) = protected.get_int(-70002).and_then(Value::as_text) {
        if !ciris_verify_core::namespace_match::is_registered_family_id(family) {
            return Err(unregistered(family));
        }
        // (b2) v62.0.3 (CC 2.6.1.10; Kernel 0.6.6 `blind`): a member the
        // family blinds is never carried in clear. The crate decides; the
        // door states how the row carries each member.
        if let super::super::present::k5::blind::Answer::Refused(r) =
            super::super::present::k5::blind::admits(&crate::present::blind::BlindView::new(
                family, &payload,
            ))
        {
            return Err(refuse(
                r.as_str(),
                format!(
                    "the family `{family}` blinds a member this row carries in clear, or                      names no family pattern (CC 2.6.1.10)"
                ),
            ));
        }
        // (b3) v62.0.3 (CC 5.3): a file row addressed by `digest` carries its
        // bytes in the row exactly when the file is at most 16,384 bytes, and
        // they are the bytes the digest names (the producer's own check).
        if crate::present::audience::registry_pattern(family) == "file:{version}" {
            if let Some(body) = payload.get_text("body") {
                if let (Some(d), Some(size)) = (
                    body.get_text("digest").and_then(Value::as_text),
                    body.get_text("size").and_then(Value::as_u64),
                ) {
                    let bytes = match body.get_text("bytes") {
                        None => None,
                        Some(Value::Bytes(b)) => Some(b.as_slice()),
                        Some(_) => {
                            return Err(refuse(
                                crate::federation::malformed_row::EDITION2_PAYLOAD_INVALID,
                                "file:v1 `bytes` is a byte string",
                            ))
                        }
                    };
                    if let Err(why) = crate::ask::produce::check_file_bytes(d, size, bytes) {
                        return Err(refuse(
                            crate::federation::malformed_row::EDITION2_PAYLOAD_INVALID,
                            format!("file:v1: {why}"),
                        ));
                    }
                } else if body.get_text("bytes").is_some() {
                    return Err(refuse(
                        crate::federation::malformed_row::EDITION2_PAYLOAD_INVALID,
                        "file:v1 `bytes` belongs only beside a `digest`",
                    ));
                }
            }
        }
        // (b4) v62.0.3 (CIRISServer#912; CC 2.6.6, 2.6.6.1) — a location
        // proof's cell, the v61 door's one-row gate restored: lowercase hex,
        // a valid H3 cell, its own resolution equal to `cell_resolution`,
        // and at most 7 (rough-only). Its `withdraws` carries no cell.
        if crate::present::audience::registry_pattern(family) == "location_proof:{version}"
            && protected.get_int(-70001).and_then(Value::as_text)
                == Some(crate::federation::types::attestation_type::SCORES)
        {
            let res = payload
                .get_text("cell_resolution")
                .and_then(Value::as_u64)
                .and_then(|r| u8::try_from(r).ok());
            let cell = payload.get_text("cell_id").and_then(Value::as_text);
            let checked = match (cell, res) {
                (Some(c), Some(r)) => crate::federation::location::validate_location_cell(c, r)
                    .map_err(|e| e.to_string()),
                _ => Err("`cell_id` and `cell_resolution` are required".to_owned()),
            };
            if let Err(why) = checked {
                return Err(refuse(
                    crate::federation::malformed_row::EDITION2_PAYLOAD_INVALID,
                    format!("location_proof: {why}"),
                ));
            }
            // CC 4.5.9, ruling C38: subject-only. The attester (`iss`), the
            // `author` and the subject (`sub`) are one.
            let claims = protected.get_int(15);
            let iss = claims.and_then(|c| c.get_int(1)).and_then(Value::as_text);
            let sub = claims.and_then(|c| c.get_int(2)).and_then(Value::as_text);
            let author = payload.get_text("author").and_then(Value::as_text);
            if iss.is_none() || iss != sub || iss != author {
                return Err(refuse(
                    crate::federation::malformed_row::EDITION2_PAYLOAD_INVALID,
                    format!(
                        "location_proof: a proof is its subject's own (CC 4.5.9): iss {iss:?}, \
                         author {author:?}, sub {sub:?}"
                    ),
                ));
            }
        }
        // (b5) v63.5.0 (CIRISPersist#1373; CC 3.4.5): a capacity score names
        // the grant it relied on, and its signer does not score itself.
        if let Err(why) = crate::ask::scoring::check_score_row(&protected, &payload) {
            return Err(refuse(
                crate::federation::malformed_row::EDITION2_PAYLOAD_INVALID,
                why,
            ));
        }
        // (b4) v62.0.3 (CC 2.1, CC 3.1.2.1) — a root grant is placed: every
        // row carries `cohort_scope`, and a grant with none is malformed.
        let dimension = payload.get_text("dimension").and_then(Value::as_text);
        if dimension == Some(crate::ask::produce::GRANT_DIMENSION)
            && payload.get_text("cohort_scope").is_none()
        {
            return Err(malformed("cohort_scope"));
        }
        // (c) `delegation_purpose = owner_binding` is the ownership family's
        // alone (Verify checks the other half).
        let purpose = payload
            .get_text("delegation_purpose")
            .and_then(Value::as_text);
        if purpose == Some(crate::federation::types::owner_binding::PURPOSE)
            && family != ownership_family()
        {
            return Err(refuse(
                crate::federation::malformed_row::EDITION2_PAYLOAD_INVALID,
                format!(
                    "delegation_purpose = owner_binding under the family `{family}`: an owner \
                     binding is a row of the ownership family only"
                ),
            ));
        }
    }
    Ok(())
}

/// v62.0.3 (CC 3.1.3.4): "A file row that carries `bytes` is erased by
/// dropping the whole row, on each route that erases a file's bytes ... A
/// node that holds that record does not keep the dropped row if it is offered
/// again." True when `statement` is a `file:v1` row carrying `bytes` and a
/// held withdrawal retracts its row (the Kernel's `copy::withdrawn_by` with
/// every party persist reads, [`crate::ask::withdrawals`], as
/// [`crate::ask::blobs::cut_if_withdrawn`] reads it).
async fn erased_file_row<D>(dir: &D, statement: &[u8], row_id: &RowId) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some((protected, payload)) = statement_parts(statement) else {
        return Ok(false);
    };
    let family = protected.get_int(-70002).and_then(Value::as_text);
    if !family.is_some_and(|f| crate::present::audience::registry_pattern(f) == "file:{version}")
        || payload
            .get_text("body")
            .and_then(|b| b.get_text("bytes"))
            .is_none()
    {
        return Ok(false);
    }
    let ws = dir.edition2_rows_naming(row_id, "target").await?;
    if ws.is_empty() {
        return Ok(false);
    }
    let Ok(v) = crate::ask::rows::decode_statement(statement) else {
        return Ok(false);
    };
    let Ok(target) = crate::present::PRow::from_voices(&[v], &[None]) else {
        return Ok(false);
    };
    let withdrawals = crate::ask::withdrawals::withdrawals_naming(dir, row_id)
        .await
        .map_err(|e| Error::Backend(format!("erased file row: {e}")))?;
    let read = crate::ask::withdrawals::withdrawn_over(dir, &target, &withdrawals)
        .await
        .map_err(|e| Error::Backend(format!("erased file row: {e}")))?;
    Ok(matches!(read, Ok(Some(_))))
}

/// v62.0.3 (CC 4.5.3) — refuse a row a tombstone stands for on the
/// attestation plane: `purge_tombstoned`, its detail naming the row, the
/// record that stands (`withdrawal`: an admitted withdrawal's descent;
/// `purge`: a steward purge; `notice`: any other notice) and the header's
/// notice id.
async fn tombstoned_row<D>(dir: &D, row_id: &RowId) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    use crate::federation::steward_purge::{
        self as sp, PurgePlane, STEWARD_PURGE_BASIS, WITHDRAWAL_DESCENT_BASIS,
    };
    // A directory with no tombstone store holds no tombstone.
    let Some(notice_id) = (match dir
        .purge_tombstoned(PurgePlane::Attestation.as_str(), &row_id.hex())
        .await
    {
        Err(Error::Unsupported { .. }) => None,
        r => r?,
    }) else {
        return Ok(());
    };
    let basis = match dir.purge_execution(&notice_id).await {
        Err(Error::Unsupported { .. }) => None,
        r => r?,
    }
    .map(|e| e.legal_basis)
    .unwrap_or_default();
    // CC 4.5.3: a counted ruling `reversed` lifts a steward purge's
    // standing, and a lifted record may be offered again.
    if basis == STEWARD_PURGE_BASIS {
        let mut id = [0u8; 32];
        if hex::decode_to_slice(&notice_id, &mut id).is_ok()
            && crate::ask::steward::reversed(dir, &RowId(id)).await?
        {
            return Ok(());
        }
    }
    let record = match basis.as_str() {
        WITHDRAWAL_DESCENT_BASIS => "withdrawal",
        STEWARD_PURGE_BASIS => "purge",
        _ => "notice",
    };
    Err(refuse(
        sp::token::TOMBSTONED,
        format!(
            "row {} was dropped here and is not kept again: a {record} stands for it \
             (notice_id={notice_id}); a deletion duty, not a verdict on the row (CC 4.5.3)",
            row_id.hex()
        ),
    ))
}

fn unregistered(family: &str) -> Error {
    Error::NamespaceFamilyUnregistered {
        namespace: family.to_owned(),
        family_stem: family_stem(family).to_owned(),
        reason: NamespaceConformanceReason::FamilyUnregistered.as_str(),
    }
}

/// **Admit one statement.**
///
/// `offered_row_id` is the row id the sender names the row by, if any; it is
/// compared with the computed one and never used.
///
/// Verify's answer maps: Valid goes on; a wait (a key or covering record not
/// held, a named record, voice or bundle not held, a composer's target not
/// held) keeps the statement and answers [`Admitted::Held`] with
/// `waits_on_key`; Invalid is refused under Verify's own label.
///
/// # Errors
/// A refusal of the one-row checks or of Verify, or a directory failure.
pub async fn admit<D>(
    dir: &D,
    statement: &[u8],
    offered_row_id: Option<&[u8; 32]>,
    concluded: &dyn ConcludedOccurrences,
    now_ms: u64,
) -> Result<Admitted, Error>
where
    D: FederationDirectory + ?Sized,
{
    judge(
        dir,
        statement,
        offered_row_id,
        concluded,
        now_ms,
        true,
        Ask::Lazy,
    )
    .await
}

/// When the door asks the [`ConcludedOccurrences`] trait.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ask {
    /// Only when Verify, run without any occurrence, did not read Valid.
    Lazy,
    /// Always, for every occurrence found (the proof that Lazy changes nothing).
    Always,
}

/// CC 2.6.7: refuse a statement whose `asserted_at` is more than the
/// tolerance (300 s, [`operational::CLOCK_SKEW_TOLERANCE`]) ahead of `now_ms`.
/// The clock is an input; the door never reads it.
fn check_skew(statement: &[u8], now_ms: u64) -> Result<(), Error> {
    use chrono::{DateTime, Utc};
    let at = |ms: u64| {
        i64::try_from(ms)
            .ok()
            .and_then(DateTime::<Utc>::from_timestamp_millis)
    };
    if let (Some(asserted), Some(now)) = (asserted_at_of(statement), at(now_ms)) {
        let asserted = at(asserted).unwrap_or(DateTime::<Utc>::MAX_UTC);
        operational::check_skew_bound(asserted, now)?;
    }
    Ok(())
}

/// The context Verify's family check reads a statement under, at the door
/// and at the read proof alike: [`door_context`] with `act` from the author
/// column (as `door::door_context`).
async fn family_context<D>(dir: &D, statement: &[u8]) -> Result<SelectContext, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut ctx = door_context(dir, statement).await?;
    if ctx.act.is_none() {
        ctx.act = statement_parts(statement).map(|(_, p)| {
            if p.get_text("author").is_some() {
                Act::Own
            } else {
                Act::Group
            }
        });
    }
    Ok(ctx)
}

/// The role the old key's co-sign of a rotation fills (CC 3.1.3).
pub const PREDECESSOR_ROLE: &str = "predecessor_key";

/// The whole door; `store` false is the read-only form ([`recheck`], the
/// identity scan): it writes nothing and reports `new: false`.
async fn judge<D>(
    dir: &D,
    statement: &[u8],
    offered_row_id: Option<&[u8; 32]>,
    concluded: &dyn ConcludedOccurrences,
    now_ms: u64,
    store: bool,
    ask: Ask,
) -> Result<Admitted, Error>
where
    D: FederationDirectory + ?Sized,
{
    // The one size cap, before any decode (the old door's, exactly).
    if statement.len() > door::MAX_STATEMENT_BYTES {
        return Err(Error::EnvelopeTooLarge {
            bytes: statement.len(),
            cap: door::MAX_STATEMENT_BYTES,
        });
    }
    one_row_checks(statement)?;
    check_skew(statement, now_ms)?;
    let (statement_id, row_id) = ids_of(statement)?;
    if let Some(offered) = offered_row_id {
        if *offered != row_id.0 {
            return Err(refuse(
                token::ROW_ID_MISMATCH,
                format!(
                    "the row was offered as {}, but its bytes name it {}: a row is stored under \
                     the id this node computes, never a given one (CC 2.6.1.3)",
                    hex::encode(offered),
                    row_id.hex()
                ),
            ));
        }
    }

    // v62.0.3 (CC 4.5.3, CC 6.1.5): a row this node dropped (its family
    // descends `row` on an admitted withdrawal, or a notice or purge took it
    // down) is refused when offered again, under the tombstone that stands
    // for its id. A deletion duty, not a verdict on the row: nothing is
    // stored and the row is never read Invalid.
    tombstoned_row(dir, &row_id).await?;

    // v62.0.3 (CC 3.1.3.4): an erased small file is not kept again. Not a
    // refusal: a deletion duty, answered before anything is stored.
    if erased_file_row(dir, statement, &row_id).await? {
        return Ok(Admitted::Dropped {
            row_id,
            statement_id,
        });
    }

    // The key directory is CIRISVerify's own `KeyRecordDirectory`, filled
    // with the held key records and occurrences of the keys this statement
    // involves, and NO revocation: a revocation is never an admission
    // refusal. A key record is its own key source, so the statement itself
    // is inserted when it is one.
    let gathered = gather_keys(dir, statement, None).await?;
    let truncated = gathered.truncated;

    let ctx = family_context(dir, statement).await?;

    // Verify WITHOUT occurrences first; ask the trait only when that did not
    // read Valid (an occurrence only ever makes a key belong, so a Valid
    // answer cannot change), then read again with the concluded ones.
    let read = |include: &BTreeSet<RowId>| {
        verify_row_in_family_with(
            statement,
            &gathered.directory(include),
            &door::DoorModel::of(statement),
            &ctx,
        )
    };
    let mut verdict = read(&BTreeSet::new());
    if (ask == Ask::Always || !matches!(verdict, FamilyVerdict::Valid { .. }))
        && !gathered.occurrences.is_empty()
    {
        let mut include = BTreeSet::new();
        for (row, _) in &gathered.occurrences {
            if concluded.is_concluded(row).await {
                include.insert(*row);
            }
        }
        if !include.is_empty() {
            verdict = read(&include);
        }
    }
    // v63.8.0 (CC 3.3.6) -- an agent's further key. Verify takes an occurrence
    // only from the identity it binds under, and an agent's is authored by its
    // owner: whose key it is is read here, and the statement judged once more
    // with the answer.
    if matches!(
        verdict,
        FamilyVerdict::Invalid(Invalid::KidNotOfIss | Invalid::MachineKeyUnderPerson)
            | FamilyVerdict::Waiting(_)
    ) {
        if let FurtherKey::Of { kid, iss } = further_key(dir, statement).await? {
            verdict = verify_row_in_family_with(
                statement,
                &WithFurtherKey {
                    keys: &gathered.directory(&BTreeSet::new()),
                    kid,
                    iss,
                },
                &door::DoorModel::of(statement),
                &ctx,
            );
        }
    }

    // v63.1.0 -- the old key's co-sign of a rotation fills `predecessor_key`.
    // A target not yet held leaves the voice held and unproven (never noted).
    let mut predecessor_waits = false;
    if matches!(
        verdict,
        FamilyVerdict::FamilyInvalid(FamilyFault::IssNotInRole)
    ) {
        match predecessor_voice(dir, statement).await? {
            PredecessorVoice::Yes => {
                verdict =
                    match verify_row_statement(statement, &gathered.directory(&BTreeSet::new())) {
                        Verdict::Valid(row) => FamilyVerdict::Valid {
                            row,
                            role: Some(PREDECESSOR_ROLE.to_owned()),
                        },
                        Verdict::Invalid(i) => FamilyVerdict::Invalid(i),
                        Verdict::Waiting { missing } => FamilyVerdict::Waiting(missing),
                    };
            }
            PredecessorVoice::WaitsOn(_) => {
                predecessor_waits = true;
                verdict = FamilyVerdict::FamilyInvalid(FamilyFault::AuthorshipUndetermined);
            }
            PredecessorVoice::No => {}
        }
    }
    let mut undetermined = false;
    let mut not_of_iss = false;
    let (role, waits) = match verdict {
        FamilyVerdict::Valid { row, role } => {
            if row.row_id != row_id.0 || row.statement_id != statement_id {
                return Err(refuse(
                    token::ROW_ID_MISMATCH,
                    "the reader's ids are not the ids computed over the bytes received",
                ));
            }
            (role, None)
        }
        FamilyVerdict::Waiting(missing) => (None, Some(missing)),
        // Held, never refused (Constitution, 2026-11-29; see
        // `Admitted::Held::key_not_yet_of_iss`). So is a machine's key that signs as a person
        // (CIRISVerify 27.4.1): a row held later can say that it is that person's.
        FamilyVerdict::Invalid(Invalid::KidNotOfIss | Invalid::MachineKeyUnderPerson) => {
            not_of_iss = true;
            (None, None)
        }
        FamilyVerdict::Invalid(Invalid::ValidUntilNotAfterAssertedAt) => {
            return Err(refuse(
                crate::federation::malformed_row::VALID_UNTIL_NOT_AFTER_ASSERTED_AT,
                "valid_until is not after asserted_at: the window [asserted_at, valid_until) \
                 covers no instant (CC 2.6.1.8 step 4)",
            ));
        }
        FamilyVerdict::Invalid(Invalid::BodyNumberUnrepresentable) => {
            return Err(refuse(
                crate::federation::malformed_row::BODY_NUMBER_UNREPRESENTABLE,
                "a body number outside CBOR's integer range (CC 2.6.1.4)",
            ));
        }
        FamilyVerdict::Invalid(Invalid::UnregisteredFamily) => {
            let family = statement_parts(statement)
                .and_then(|(p, _)| {
                    p.get_int(-70002)
                        .and_then(Value::as_text)
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            return Err(unregistered(&family));
        }
        // v62.0.5 (M3b): Verify's statement reader now owns the trace row's
        // payload shape (`family_shapes::check_trace_complete`) and its
        // signer's kind (`KeyDirectory::identity_types_at`); persist names
        // the refusals by Verify's own tokens, as its own checks did.
        FamilyVerdict::Invalid(
            i @ (Invalid::TraceFieldShape { .. } | Invalid::TraceSignerNotAgent),
        ) => {
            let token = i.token().unwrap_or(token::STATEMENT_INVALID);
            return Err(refuse(token, invalid_label(&i)));
        }
        FamilyVerdict::Invalid(i) => {
            return Err(refuse(token::STATEMENT_INVALID, invalid_label(&i)));
        }
        // Cannot be decided yet: kept and held, never refused.
        FamilyVerdict::FamilyInvalid(FamilyFault::AuthorshipUndetermined) => {
            undetermined = true;
            (None, None)
        }
        FamilyVerdict::FamilyInvalid(f) => {
            return Err(refuse(token::FAMILY_INVALID, fault_label(&f)));
        }
    };

    // v63.11.0 (CC 4.5.4) — a key that the room had seated as a machine's by then speaks there for
    // itself. That is read from the past that the statement names, so nothing held later changes
    // it. Where not all of that past is held, it is read as its signer says for now, and asked
    // again ([`voice_proof`]).
    //
    // v63.12.0 (CC 4.5.4, CC 2.7.3) — it is kept, and it is nobody's: a row is never refused for
    // what another row says. 63.11.0 refused it where the row that seats the key was held, and kept
    // it where it came first, so two nodes ended up with different rows.
    let mut for_now = false;
    match for_itself_there(dir, statement).await? {
        ThereFor::Nobody(VoiceReading::Invalid(_)) => not_of_iss = true,
        ThereFor::Nobody(_) => undetermined = true,
        ThereFor::ItsIssuer { settled } => for_now = !settled,
    }

    // CC 3.3.6.2: only a node carries a transport binding. A node's identity
    // type is read from its held record; with none held (or records that
    // disagree) the row is held, never refused and never admitted unchecked.
    // The door alone applies it: a statement already stored is read again
    // (`recheck`) without it, and stays the voice it was.
    let transport = if store {
        occurrence_transport_reading(dir, statement).await?
    } else {
        TransportReading::Allowed
    };
    match transport {
        TransportReading::Allowed => {}
        TransportReading::NotNode(member) => {
            return Err(refuse(
                crate::federation::malformed_row::OCCURRENCE_TRANSPORT_NOT_NODE,
                format!(
                    "`{member}` is a transport member and the `identity_type` set of the \
                     occurrence's `identity_key_id` does not contain `node`: only a node \
                     carries a transport binding (CC 3.3.6.2)"
                ),
            ));
        }
        TransportReading::Undetermined => undetermined = true,
    }

    // Store: the statement as received, this node's first-held instant and
    // admission position (the store's), and the names it carries.
    let d = decode(statement)?;
    // Verify 23.9.0: a key not yet proven of its `iss`, where nothing held
    // disproves it, WAITS as `MissingKey::Proof` (23.8 answered
    // `KidNotOfIss`). It is the same held reason for the host.
    if waits.as_ref().is_some_and(|w| {
        w.iter()
            .any(|m| matches!(m, MissingKey::Proof { kid, .. } if *kid == d.kid))
    }) {
        not_of_iss = true;
    }
    let not_of_iss = not_of_iss.then(|| KeyNotYetOfIss {
        iss: d.iss.clone(),
        key: identity_ref(&d.kid),
    });
    let names: Vec<Name> = names_of(&d.payload)
        .map_err(|e| refuse(token::STATEMENT_INVALID, format!("refs: {e:?}")))?;
    let admitted = AdmittedRow {
        row_id,
        statement_id,
        kid: d.kid,
        iss: d.iss,
        sub: d.sub,
        row_type: d.row_type,
        family: d.family,
        author: d.author,
        asserted_at_ms: d.asserted_at_ms,
        payload: d.payload,
        names,
        role,
        bytes: statement.to_vec(),
    };
    // 63.3.0 (CC 3.4) — a row from a peer this node refuses is not taken,
    // except a row of a room both are in and a row the node needs to read
    // what it holds. Between the proof and the keep; the read-only form
    // (`recheck`) never refuses what it already holds.
    if store {
        super::refusal_door::refuse_refused_peer(dir, &admitted).await?;
    }
    let new = if store {
        use crate::federation::edition2::halt::{halts_it_is_about, settle_halts};
        // What is held is written down before a row about a halt is kept, at the time it had,
        // and what the row itself does as soon as it is: its signer may revoke their key in the
        // next one, and a halt fires on receipt (CC 4.2.1.1).
        let accord = halts_it_is_about(statement);
        if let Some(accord) = &accord {
            settle_halts(dir, accord).await?;
        }
        let new = dir.put_edition2_statement(&admitted).await?;
        if let Some(accord) = accord.filter(|_| new) {
            settle_halts(dir, &accord).await?;
        }
        new
    } else {
        false
    };

    // v62.8.0 — the door has just PROVEN this voice: Verify read the
    // statement Valid over the key directory (its signature under the key of
    // its `kid`, and `kid` a key of its `iss`), no key is awaited and the key
    // walk is complete. That is the reader's proof ([`voice_reading`]: the
    // same reading, over a directory holding at least the occurrences this
    // one counted), so it is remembered in the store's kept state now and the
    // row's first read runs no second proof. A statement the door holds for a
    // key, for an undetermined authorship or over a truncated walk is NOT
    // noted: its proof is asked at the read. The note goes to THIS store's
    // kept state by its own generation (`Scan::kept`), never to a read door's
    // task-local one, which could be another store's.
    if store
        && waits.is_none()
        && !undetermined
        && !predecessor_waits
        && not_of_iss.is_none()
        && !truncated
        && !for_now
    {
        if let Ok(Some(kept)) = crate::ask::rows::Scan::kept(dir).await {
            kept.proof_note(statement_id, true);
        }
    }

    let lacking = unheld(dir, &admitted.names).await?;
    if lacking.is_empty() && waits.is_none() && !undetermined && not_of_iss.is_none() && !truncated
    {
        Ok(Admitted::Kept {
            row_id,
            statement_id,
            new,
        })
    } else {
        Ok(Admitted::Held {
            row_id,
            statement_id,
            new,
            lacks: lacking,
            waits_on_key: waits,
            undetermined_authorship: undetermined,
            key_not_yet_of_iss: not_of_iss,
            key_walk_truncated: truncated,
        })
    }
}

/// v62.8.0 (CC 2.6.1.7, CC 2.6.1.8 step 8) — **is this held statement a
/// voice of its `iss`?** Verify's own statement reading
/// (`verify_row_statement`) over the key directory the door gathers for it:
/// the held key records, the genesis bundles' placed rows, and every held
/// occurrence that binds a key involved to an identity involved. True only when that reading is Valid:
/// the signature verifies under the key of `kid`, and `kid` is a key of
/// `iss` (the key `iss` names, a record or rotation of it, a bundle's seat,
/// or an occurrence whose two voices Verify itself checks one level deeper,
/// `KeyRecordDirectory::occurrence_row`). A statement that waits on a key, a
/// record or a proof, or that is Invalid, is no voice; neither is one whose
/// key walk was cut short ([`MAX_DIRECTORY_KEYS`]: the bound holds back, it
/// never admits).
///
/// It asks no seat reading and no row loader, so a row loader may call it.
/// Every occurrence is offered because Verify checks each one it reaches
/// (payload, both voices, span); which of the two admission paths of CC
/// 3.3.6.4 an occurrence landed under is a seat reading's question, asked by
/// the readers that conclude from a roster. It writes nothing.
///
/// # Errors
/// Directory read failures.
pub(crate) async fn voice_is_proven<D>(dir: &D, statement: &[u8]) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(voice_reading(dir, statement).await? == VoiceReading::Proven)
}

/// v63.11.0 — what the proof of a held statement is worth ([`voice_proof`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Proof {
    /// It is a voice of its `iss`, and nothing held later takes that away.
    Holds,
    /// It is one by what is held. Not all that it names is, and a row that comes can say that its
    /// key speaks for itself in that room ([`for_itself_there`]). Asked again with the next state
    /// of the store.
    HoldsForNow,
    /// It is none yet.
    No,
}

/// [`voice_is_proven`], and whether the answer can be kept.
///
/// # Errors
/// Directory read failures.
pub(crate) async fn voice_proof<D>(dir: &D, statement: &[u8]) -> Result<Proof, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match read_voice(dir, statement).await? {
        (VoiceReading::Proven, true) => Proof::Holds,
        (VoiceReading::Proven, false) => Proof::HoldsForNow,
        _ => Proof::No,
    })
}

/// v62.8.0 — the keys a PROVEN landing makes provable: the statements
/// SIGNED BY these keys may now read. For a `key:record`, the key it records;
/// for an `identity:occurrence`, its `occurrence_key_id` (the key it binds).
/// Nothing else of the payload and nothing of the landed row's own signer or
/// issuer: a row proves the key it states, not the keys it mentions. Empty
/// for every other statement.
pub(crate) fn keys_proved_by(statement: &[u8]) -> Vec<Digest32> {
    let Some((family, _)) = family_of_statement(statement) else {
        return Vec::new();
    };
    if family == KEY_RECORD_FAMILY {
        return recorded_kid(statement).into_iter().collect();
    }
    if family == OCCURRENCE_FAMILY {
        return statement_parts(statement)
            .and_then(|(_, payload)| {
                payload
                    .get_text("occurrence_key_id")
                    .and_then(Value::as_text)
                    .and_then(identity_ref_thumbprint)
            })
            .into_iter()
            .collect();
    }
    Vec::new()
}

/// v62.8.0 — what [`voice_reading`] answers for one held statement: whether
/// it is a voice of its `iss`, and when it is not, what the proof waits on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoiceReading {
    /// The signature verifies and the signing key is a key of the `iss`.
    Proven,
    /// The proof waits on these: a key by its identity reference (no record
    /// of it held, or none covering the statement's instant), `proof:<key>`
    /// where no held row makes the key the issuer's, a record or voice by
    /// `row:<hex>`, a bundle by `bundle:<hex>`.
    Waiting(Vec<String>),
    /// Verify reads the statement Invalid; its stable label.
    Invalid(String),
    /// The walk that gathers the key directory was cut short: unproven until
    /// fewer keys are involved.
    KeyWalkTruncated,
}

pub(super) fn missing_label(m: &MissingKey) -> String {
    match m {
        MissingKey::Kid(k) | MissingKey::CoveringRecord { kid: k, .. } => identity_ref(k),
        MissingKey::Proof { kid, .. } => format!("proof:{}", identity_ref(kid)),
        MissingKey::Record(r) | MissingKey::Row(r) | MissingKey::Placement(r) => {
            format!("row:{}", hex::encode(r))
        }
        MissingKey::Voice { kid, row } => {
            format!("row:{}:{}", hex::encode(row), identity_ref(kid))
        }
        MissingKey::Bundle(b) => format!("bundle:{}", hex::encode(b)),
        other => format!("{other:?}"),
    }
}

/// v62.8.0 — **why a held statement is or is not a voice** (the reading
/// behind [`voice_is_proven`], for a host that expected a row to read).
///
/// # Errors
/// Directory read failures.
pub async fn voice_reading<D>(dir: &D, statement: &[u8]) -> Result<VoiceReading, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(read_voice(dir, statement).await?.0)
}

/// [`voice_reading`], and whether nothing held later can change a [`VoiceReading::Proven`].
async fn read_voice<D>(dir: &D, statement: &[u8]) -> Result<(VoiceReading, bool), Error>
where
    D: FederationDirectory + ?Sized,
{
    let gathered = gather_keys(dir, statement, None).await?;
    if gathered.truncated {
        return Ok((VoiceReading::KeyWalkTruncated, true));
    }
    let mut every: BTreeSet<RowId> = gathered.occurrences.iter().map(|(r, _)| *r).collect();
    // v63.8.0 (CC 3.3.6) — an agent adds no key to itself: an occurrence it
    // authored proves none, and its owner's is read below.
    if !every.is_empty() && signed_as_an_agent(dir, statement).await? {
        every.clear();
    }
    let keys = gathered.directory(&every);
    let plain = verify_row_statement(statement, &keys);
    if matches!(plain, Verdict::Valid(_)) {
        return Ok(match for_itself_there(dir, statement).await? {
            ThereFor::Nobody(told) => (told, true),
            ThereFor::ItsIssuer { settled } => {
                (voice_in_family(dir, statement, &keys).await?, settled)
            }
        });
    }
    // v63.8.0 — what the proof that the key is an agent's further key waits on.
    let mut adding_waits = Vec::new();
    match further_key(dir, statement).await? {
        FurtherKey::Of { kid, iss } => {
            let keys = WithFurtherKey {
                keys: &keys,
                kid,
                iss,
            };
            if matches!(verify_row_statement(statement, &keys), Verdict::Valid(_)) {
                return Ok((voice_in_family(dir, statement, &keys).await?, true));
            }
        }
        FurtherKey::Waits(on) => adding_waits = on,
        FurtherKey::No => {}
    }
    // A key's own record, read as Verify reads it (its `own_records`): the
    // statement proves possession of the key it records, and that is all it
    // says. The issuer it names is not its word: whether the key is that
    // issuer's is for an occurrence or a rotation to prove, and every reader
    // asks those. A device's record is dated at or before the occurrence
    // that binds it, so no occurrence covers the record's own instant.
    // Only where the plain reading WAITS: what it reads Invalid (a rotation
    // after its predecessor's revocation, a disproved key) stays Invalid.
    if matches!(plain, Verdict::Waiting { .. }) {
        if let Some(own) = OwnRecord::of(statement, &keys) {
            if matches!(verify_row_statement(statement, &own), Verdict::Valid(_)) {
                return Ok((VoiceReading::Proven, true));
            }
        }
    }
    let told = match plain {
        Verdict::Valid(_) => VoiceReading::Proven,
        Verdict::Waiting { missing } => VoiceReading::Waiting(
            missing
                .iter()
                .map(missing_label)
                .chain(adding_waits)
                .collect(),
        ),
        // The signature holds, and a held row says whose key it is that is not
        // proven yet.
        Verdict::Invalid(Invalid::KidNotOfIss | Invalid::MachineKeyUnderPerson)
            if !adding_waits.is_empty() =>
        {
            VoiceReading::Waiting(adding_waits)
        }
        Verdict::Invalid(i) => VoiceReading::Invalid(invalid_label(&i)),
    };
    Ok((told, true))
}

/// v63.10.0 — whether the key that `statement` names did sign it, and all that is missing is a
/// record of that key which covers its instant: the one it had has lapsed. Of a key that no
/// record of is held nobody can say so: its signature is not looked at then.
///
/// # Errors
/// Directory read failures.
pub(crate) async fn waits_for_a_newer_record<D>(dir: &D, statement: &[u8]) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    let gathered = gather_keys(dir, statement, None).await?;
    let every: BTreeSet<RowId> = gathered.occurrences.iter().map(|(r, _)| *r).collect();
    let read = verify_row_statement(statement, &gathered.directory(&every));
    let lapsed = |m: &MissingKey| matches!(m, MissingKey::CoveringRecord { .. });
    Ok(
        matches!(read, Verdict::Waiting { missing } if !missing.is_empty() && missing.iter().all(lapsed)),
    )
}

/// The label of a statement that a machine's key signed under a person's name in a room that had
/// seated it as a machine's ([`for_itself_there`]).
const SEATED_AS_A_MACHINE: &str = "kid_not_of_iss:seated_as_a_machine";

/// For whom a statement is that its key signed in a room under another name ([`for_itself_there`]).
enum ThereFor {
    /// Whom it says, as far as this goes: it is read on. `settled`: nothing held later changes that.
    ItsIssuer { settled: bool },
    /// Not for whom it says, or that cannot be told yet.
    Nobody(VoiceReading),
}

/// v63.11.0 (CC 4.5.4) — what becomes of a statement placed in a room that its key signed as
/// somebody else, where that room had seated the key as a machine's by then
/// ([`super::seats::is_seated_as_a_machine`]): it is not theirs. A row of the seat law's own
/// families is read on: the Kernel reads whose voice that is itself.
async fn for_itself_there<D>(dir: &D, statement: &[u8]) -> Result<ThereFor, Error>
where
    D: FederationDirectory + ?Sized,
{
    use super::seats::MachinePlace;
    let read_on = ThereFor::ItsIssuer { settled: true };
    let Some((kid, _, _)) = signed_as_another(statement) else {
        return Ok(read_on);
    };
    let Ok(row) = super::rows::decode_statement(statement) else {
        return Ok(read_on);
    };
    let placed = ["community_id", "family_id", "group"]
        .into_iter()
        .find_map(|m| row.payload.get_text(m).and_then(Value::as_text));
    let Some(group) = placed.filter(|_| !super::seats::is_seat_family(&row.family)) else {
        return Ok(read_on);
    };
    let past =
        |n: &&Name| crate::federation::edition2::index_reads::is_past_name(&row.family, &n.role);
    let names: Vec<RowId> = row.names.iter().filter(past).map(|n| n.row).collect();
    let key = identity_ref(&kid);
    let place = super::seats::is_seated_as_a_machine(dir, group, &names, &key).await;
    let place = place.map_err(|e| {
        let what = "whether a room had seated the key as a machine's";
        super::wait_error::federation_error(e, "ask:seats", what)
    })?;
    Ok(match place {
        MachinePlace::Seated => {
            ThereFor::Nobody(VoiceReading::Invalid(SEATED_AS_A_MACHINE.to_owned()))
        }
        MachinePlace::No => read_on,
        MachinePlace::NotByWhatIsHeld => ThereFor::ItsIssuer { settled: false },
        MachinePlace::TooMany => ThereFor::Nobody(VoiceReading::KeyWalkTruncated),
        MachinePlace::Waits(on) => {
            let on = on.iter().map(|r| format!("row:{}", r.hex())).collect();
            ThereFor::Nobody(VoiceReading::Waiting(on))
        }
    })
}

/// A statement Verify reads Valid over `keys`, read under its family's checks.
async fn voice_in_family<D>(
    dir: &D,
    statement: &[u8],
    keys: &(dyn ciris_verify_core::edition2::KeyDirectory + Sync),
) -> Result<VoiceReading, Error>
where
    D: FederationDirectory + ?Sized,
{
    // A voice proven late is read under the family checks the door ran
    // (or would have run) at arrival: one that fails them is no voice.
    let ctx = family_context(dir, statement).await?;
    if let FamilyVerdict::FamilyInvalid(f) =
        verify_row_in_family_with(statement, keys, &door::DoorModel::of(statement), &ctx)
    {
        // An undetermined authorship is not a refusal here, and the door
        // does not count it as one: it holds the row. The read proof
        // still reads such a voice Proven, by design. A counted floor
        // family's group and seats are a count over other rows, judged
        // downstream (N4), so the door leaves them unread and answers
        // undetermined for good. A gap cell is undetermined by the text.
        // The occurrence families decide from the signer's own key
        // record, which the plain proof above already needs, so nothing
        // reaches this arm with that record missing today.
        let predecessor = if matches!(f, FamilyFault::IssNotInRole) {
            predecessor_voice(dir, statement).await?
        } else {
            PredecessorVoice::No
        };
        match predecessor {
            // The target is not held: the voice waits for it.
            PredecessorVoice::WaitsOn(t) => {
                return Ok(VoiceReading::Waiting(vec![format!("row:{}", t.hex())]));
            }
            PredecessorVoice::Yes => {}
            PredecessorVoice::No => {
                if !matches!(f, FamilyFault::AuthorshipUndetermined) {
                    return Ok(VoiceReading::Invalid(fault_label(&f).to_owned()));
                }
            }
        }
    }
    Ok(VoiceReading::Proven)
}

/// The signing key, the identity signed as and the instant of a statement a
/// key signed as another identity; `None` for a key signing as itself.
fn signed_as_another(statement: &[u8]) -> Option<(Digest32, String, u64)> {
    let (protected, payload) = statement_parts(statement)?;
    let kid = statement_kid(statement)?;
    let iss = protected.get_int(15)?.get_int(1)?.as_text()?.to_owned();
    let at = payload.get_text("asserted_at").and_then(Value::as_u64)?;
    (identity_ref(&kid) != iss).then_some((kid, iss, at))
}

/// v63.8.0 — whether `statement` is signed as an agent by another key than the
/// agent's first.
async fn signed_as_an_agent<D>(dir: &D, statement: &[u8]) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    match signed_as_another(statement) {
        Some((_, iss, _)) => super::agent_keys::is_agent(dir, &iss).await,
        None => Ok(false),
    }
}

/// v63.8.0 (CC 3.3.6) — whether a statement is signed as an agent by one of the
/// agent's further keys.
enum FurtherKey {
    /// It is: the signing key and the agent.
    Of { kid: Digest32, iss: Digest32 },
    /// Nothing held says so.
    No,
    /// A held row says so and is not proven yet; what it waits on.
    Waits(Vec<String>),
}

/// [`super::agent_keys::key_of_agent`] of the key, the identity and the instant
/// `statement` states.
async fn further_key<D>(dir: &D, statement: &[u8]) -> Result<FurtherKey, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some((kid, as_whom, at)) = signed_as_another(statement) else {
        return Ok(FurtherKey::No);
    };
    let Some(iss) = identity_ref_thumbprint(&as_whom) else {
        return Ok(FurtherKey::No);
    };
    Ok(
        match super::agent_keys::key_of_agent(dir, &kid, &as_whom, at).await? {
            KeyOfAgent::Yes => FurtherKey::Of { kid, iss },
            KeyOfAgent::No => FurtherKey::No,
            KeyOfAgent::Waits(on) => FurtherKey::Waits(on),
        },
    )
}

/// The view a key's own record is verified through (Verify's own, in
/// `KeyRecordDirectory`): the signing key is the one the payload records,
/// and for that key alone the issuer question is not asked. Every other key
/// is the directory's to prove.
struct OwnRecord<'a> {
    keys: &'a KeyRecordDirectory,
    own: Digest32,
    key: ciris_crypto::composite::CompositePublicKey,
}

impl<'a> OwnRecord<'a> {
    /// The view for a statement signed by `own`, whose key is `key`.
    fn under(
        own: Digest32,
        key: ciris_crypto::composite::CompositePublicKey,
        keys: &'a KeyRecordDirectory,
    ) -> Self {
        Self { keys, own, key }
    }

    /// `Some` where `statement` is a `key:record` signed by the key its
    /// payload records.
    fn of(statement: &[u8], keys: &'a KeyRecordDirectory) -> Option<Self> {
        let (family, _) = family_of_statement(statement)?;
        if family != KEY_RECORD_FAMILY {
            return None;
        }
        let (_, payload) = statement_parts(statement)?;
        let rec = ciris_verify_core::edition2::keys::check_key_record(&payload).ok()?;
        (statement_kid(statement)? == rec.kid).then_some(Self {
            keys,
            own: rec.kid,
            key: rec.key,
        })
    }
}

impl ciris_verify_core::edition2::KeyDirectory for OwnRecord<'_> {
    fn lookup(&self, kid: &Digest32, asserted_at: u64) -> ciris_verify_core::edition2::KeyLookup {
        if *kid == self.own {
            return ciris_verify_core::edition2::KeyLookup::Held(Box::new(self.key.clone()));
        }
        self.keys.lookup(kid, asserted_at)
    }

    fn placed_by_genesis(&self, row_id: &Digest32) -> bool {
        self.keys.placed_by_genesis(row_id)
    }

    fn key_of(&self, kid: &Digest32, iss: &Digest32) -> ciris_verify_core::edition2::KeyOf {
        self.key_of_at(kid, iss, u64::MAX)
    }

    fn key_of_at(
        &self,
        kid: &Digest32,
        iss: &Digest32,
        at: u64,
    ) -> ciris_verify_core::edition2::KeyOf {
        if *kid == self.own {
            return ciris_verify_core::edition2::KeyOf::Yes;
        }
        self.keys.key_of_at(kid, iss, at)
    }

    fn identity_types_at(&self, kid: &Digest32, at: u64) -> Option<Vec<String>> {
        self.keys.identity_types_at(kid, at)
    }
}

/// The selector facts Verify's authorship cells read, from held rows only.
///
/// - `identity:occurrence_revocation` (`identity=user => counted ; authored`):
///   `identity` = the `identity_type` of the held `key:record` of the row's
///   `identity_key_id`. With no such record held it stays unknown, and
///   Verify answers authorship undetermined: the statement is Held, never
///   filled from its own author column.
/// - every other family: the one named target row and
///   `typed::fill_context_from_bytes` (the statement's own bytes only).
// DRY(lead): ask::rows (the identity-type read of a held key record).
async fn door_context<D>(dir: &D, statement: &[u8]) -> Result<SelectContext, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some((protected, payload)) = statement_parts(statement) else {
        return Ok(SelectContext::default());
    };
    let family = protected.get_int(-70002).and_then(Value::as_text);
    let revocation_family =
        ciris_verify_core::namespace_match::family_id(typed::OCCURRENCE_REVOCATION_PREFIX);
    let occurrence_family = ciris_verify_core::namespace_match::family_id(OCCURRENCE_FAMILY);
    if family == Some(revocation_family.as_str()) || family == Some(occurrence_family.as_str()) {
        let mut ctx = SelectContext {
            target: typed::held_target_row(dir, statement).await?,
            ..Default::default()
        };
        ctx.identity = concerned_identity_types(dir, &payload).await?;
        return Ok(ctx);
    }
    // Item 7 (Kernel): no affiliation or roster reading at the door. The
    // context is the statement's own bytes and the one named target row; a
    // floor-family row Verify cannot decide is kept and Held.
    let mut ctx = SelectContext {
        target: typed::held_target_row(dir, statement).await?,
        ..Default::default()
    };
    // N4: a floor family's group and seats are a count over other rows; the
    // row's own bytes must not assert them (`fill_context_from_bytes` would).
    // DRY(lead): typed::fill_context_from_bytes without its floor arm.
    // v62.0.3 (CC ruling C36, rc23-pre11): an AUTHORED notice is not Held
    // for want of a group: the door checks its signature and shape and admits
    // it under the authored arm (no deciding seats), and the rule crate says
    // whether it counts. Only a COUNTED floor-family row's group and seats
    // stay unread here (N4).
    if !family.is_some_and(typed::is_floor_family) || payload.get_text("author").is_some() {
        typed::fill_context_from_bytes(statement, &mut ctx);
    }
    Ok(ctx)
}

/// The `identity_type` of an identity, from its OWN key records that read
/// Valid by their own signature: the record is signed by the identity's key
/// (`kid` = recorded key = the identity's thumbprint) and verifies over a
/// directory holding that one self-signed record (so no other identity's type
/// is ever needed: depth one). Records that disagree, or none: `None`
/// (authorship undetermined, Held).
///
/// # Errors
/// Directory read failures.
pub async fn identity_types_of<D>(dir: &D, identity: &str) -> Result<Option<Vec<String>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match types_state(dir, identity).await? {
        TypesState::Agreed(t) => Some(t),
        _ => None,
    })
}

/// v63.11.0 — every identity type that a record of the identity's own key states, whatever its
/// other records say ([`identity_types_of`] answers only where they agree). For what one of them
/// settles for good: a key signs a further record of itself whenever it likes, and that takes back
/// nothing that was read from an earlier one (CIRISConstitution#335). Empty where none is held.
///
/// # Errors
/// Directory read failures.
pub async fn all_identity_types_of<D>(dir: &D, identity: &str) -> Result<BTreeSet<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let records = own_record_types(dir, identity).await?;
    Ok(records.into_iter().flatten().collect())
}

/// The identity types a KEY states: its OWN self-signed record first
/// ([`identity_types_of`]); where it holds none, the type of the person the
/// key speaks for (`seats::person_of_key`, the device a person issued a
/// record for). A key that is nobody's device and holds no record of its own
/// is `None`. A list that waits on a row passes the wait up.
///
/// # Errors
/// [`AskError::Waiting`] where the person cannot be read yet; the directory's
/// failures.
pub async fn type_of_key_or_its_person<D>(
    dir: &D,
    key: &str,
) -> Result<Option<Vec<String>>, crate::ask::seats::AskError>
where
    D: FederationDirectory + ?Sized,
{
    if let Some(own) = identity_types_of(dir, key).await? {
        return Ok(Some(own));
    }
    match crate::ask::seats::person_of_key(
        dir,
        &key.to_owned(),
        crate::ask::seats::Reader::Everyone,
    )
    .await?
    {
        Some(person) if person != key => Ok(identity_types_of(dir, &person).await?),
        _ => Ok(None),
    }
}

enum TypesState {
    Absent,
    Agreed(Vec<String>),
    Disagree,
}

/// The identity types of the row's concerned identity: the verified own
/// record of its `identity_key_id` FIRST, else that of its
/// `occurrence_key_id`. Records of the first key that disagree settle
/// nothing: unknown (Held), with no fall back to the second.
async fn concerned_identity_types<D>(dir: &D, payload: &Value) -> Result<Option<Vec<String>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    for member in ["identity_key_id", "occurrence_key_id"] {
        let Some(key) = payload.get_text(member).and_then(Value::as_text) else {
            continue;
        };
        match types_state(dir, key).await? {
            TypesState::Agreed(t) => return Ok(Some(t)),
            TypesState::Disagree => return Ok(None),
            TypesState::Absent => {}
        }
    }
    Ok(None)
}

/// What the in-force genesis bundles state for Verify's key directory.
struct GenesisFacts {
    /// The rows they place (CC 2.6.1.11, pre12): a key record or seat binding
    /// that states no `cohort_scope` is placed at `federation` only by one of
    /// them.
    placed: Vec<Digest32>,
    /// v63.4.0 (CC 2.6.1.7: a recovery key signs no row) -- the holders'
    /// recovery commitments (`KeyRecordDirectory::hold_recovery_commitment`),
    /// every counted bundle's: one is never dropped by a later bundle. The
    /// statement door refuses such a signer itself
    /// (`edition2::recovery_signer`).
    recovery: Vec<(String, Digest32)>,
}

/// [`GenesisFacts`], in one read.
async fn genesis_placed_rows<D>(dir: &D) -> Result<GenesisFacts, Error>
where
    D: FederationDirectory + ?Sized,
{
    let held = crate::federation::edition2::genesis::genesis_in_force_shared(dir).await?;
    Ok(GenesisFacts {
        placed: held.valid.iter().flat_map(|p| p.placing_rows()).collect(),
        recovery: held
            .valid
            .iter()
            .flat_map(|p| p.charter.recovery_commitments.iter())
            .map(|(h, c)| (h.clone(), *c))
            .collect(),
    })
}

async fn types_state<D>(dir: &D, identity: &str) -> Result<TypesState, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut records = own_record_types(dir, identity).await?;
    let Some(one) = records.pop() else {
        return Ok(TypesState::Absent);
    };
    Ok(if records.iter().all(|t| *t == one) {
        TypesState::Agreed(one)
    } else {
        TypesState::Disagree
    })
}

/// What each record of the identity's own key that reads Valid by its own signature states
/// ([`identity_types_of`]).
async fn own_record_types<D>(dir: &D, identity: &str) -> Result<Vec<Vec<String>>, Error>
where
    D: FederationDirectory + ?Sized,
{
    use ciris_verify_core::edition2::keys::check_key_record;
    let mut found = Vec::new();
    let Some(genesis) = identity_ref_thumbprint(identity) else {
        return Ok(found);
    };
    let records = dir
        .edition2_statements_about(KEY_RECORD_FAMILY, identity)
        .await?;
    if records.is_empty() {
        return Ok(found);
    }
    // 63.1.0: a node's record that states no `cohort_scope` is placed by a
    // genesis bundle (CC 2.6.1.11); alone it waits on that placement, so the
    // in-force bundles' placed rows are held here as the door holds them
    // (`possession_proven`). Without them a seated node's record never read
    // and its transport binding stayed held.
    let placed = genesis_placed_rows(dir).await?.placed;
    for st in records {
        if statement_kid(&st) != Some(genesis) || recorded_kid(&st) != Some(genesis) {
            continue;
        }
        let Some(rec) = statement_parts(&st).and_then(|(_, p)| check_key_record(&p).ok()) else {
            continue;
        };
        let mut alone = KeyRecordDirectory::new();
        alone.hold_genesis_placed_rows(placed.iter().copied());
        alone.insert(st.clone());
        if matches!(verify_row_statement(&st, &alone), Verdict::Valid(_)) {
            found.push(rec.identity_type);
        }
    }
    Ok(found)
}

/// The transport members of an `identity:occurrence` (CC 3.3.6.2).
const TRANSPORT_MEMBERS: [&str; 5] = [
    "transport_destination",
    "transit_xwing_pubkey",
    "onion_hop_xwing_pubkey",
    "onion_relay",
    "dial_hints",
];

/// What CC 3.3.6.2 says of one statement's transport members.
#[derive(Debug, PartialEq, Eq)]
enum TransportReading {
    /// The statement is no occurrence, carries no transport member, or its
    /// `identity_key_id` is a node.
    Allowed,
    /// It carries this member and its identity is not a node.
    NotNode(&'static str),
    /// It carries a member and the identity's type is not held (or its
    /// records disagree): the row waits for it.
    Undetermined,
}

/// **Only a node carries a transport binding** (CC 3.3.6.2): an
/// `identity:occurrence` that carries a transport member is admitted only where
/// the held, self-signed `key:record` of its `identity_key_id` gives an
/// `identity_type` set containing `node`.
///
/// The door refuses only where the identity's record is already held when the
/// row arrives. A row that arrives first is held, and is read again without
/// this check once the record lands (`recheck`), so it stays the voice it was.
///
/// # Errors
/// Directory read failures.
async fn occurrence_transport_reading<D>(
    dir: &D,
    statement: &[u8],
) -> Result<TransportReading, Error>
where
    D: FederationDirectory + ?Sized,
{
    if family_of_statement(statement).map(|(f, _)| f).as_deref() != Some(OCCURRENCE_FAMILY) {
        return Ok(TransportReading::Allowed);
    }
    let Some((_, payload)) = statement_parts(statement) else {
        return Ok(TransportReading::Allowed);
    };
    let Some(member) = TRANSPORT_MEMBERS
        .into_iter()
        .find(|m| payload.get_text(m).is_some())
    else {
        return Ok(TransportReading::Allowed);
    };
    let Some(identity) = payload.get_text("identity_key_id").and_then(Value::as_text) else {
        return Ok(TransportReading::Undetermined);
    };
    Ok(match types_state(dir, identity).await? {
        TypesState::Agreed(t) if t.iter().any(|x| x == "node") => TransportReading::Allowed,
        TypesState::Agreed(_) => TransportReading::NotNode(member),
        TypesState::Absent | TypesState::Disagree => TransportReading::Undetermined,
    })
}

/// The most keys one directory gathers.
const MAX_DIRECTORY_KEYS: usize = 64;

/// One held key-record statement, ready to insert.
#[derive(Clone)]
struct RecordToInsert {
    /// The key it records.
    key: Digest32,
    asserted_at: u64,
    valid_until: Option<u64>,
    row_id: Digest32,
    statement: Vec<u8>,
}

impl RecordToInsert {
    fn of(statement: Vec<u8>) -> Option<Self> {
        let key = recorded_kid(&statement)?;
        let (_, payload) = statement_parts(&statement)?;
        Some(Self {
            key,
            asserted_at: payload.get_text("asserted_at").and_then(Value::as_u64)?,
            valid_until: payload.get_text("valid_until").and_then(Value::as_u64),
            row_id: RowId::of_statement(&statement)?.0,
            statement,
        })
    }

    /// Does this record's `[asserted_at, valid_until)` cover `at`?
    fn covers(&self, at: u64) -> bool {
        self.asserted_at <= at && self.valid_until.is_none_or(|u| at < u)
    }
}

/// The most keys one statement's directory walks, and (separately) the most
/// keys proposed by a row's voices or rotations that are tried and proved.
const MAX_CANDIDATES_TRIED: usize = 16 * MAX_DIRECTORY_KEYS;

/// A key some held row offers as a key of an identity: a rotation successor
/// of a needed key, or the signer of another voice of an occurrence row. It
/// joins the needed keys only when the directory proves it that identity's.
#[derive(Clone)]
struct Candidate {
    key: Digest32,
    /// The identity the key is asked about.
    iss: Digest32,
    /// The instant it is asked at.
    at: u64,
}

/// One statement's key walk: the keys its verdict can ask the directory
/// about, and the rows those answers are read from.
#[derive(Clone, Default)]
struct Walk {
    records: Vec<RecordToInsert>,
    occurrences: Vec<(RowId, Vec<u8>)>,
    /// Keys whose own records and occurrences have been read.
    needed: BTreeSet<Digest32>,
    pending: VecDeque<Digest32>,
    /// Occurrence statements found by their occurrence key, with the identity
    /// and the key they state: admitted once that identity is a needed key.
    raw_occurrences: Vec<(Digest32, Digest32, Vec<u8>)>,
    candidates: VecDeque<Candidate>,
    /// The statements held in `records`, `occurrences` and `raw_occurrences`,
    /// by their bytes, so that none is searched for in a list.
    seen_records: HashSet<Vec<u8>>,
    seen_occurrences: HashSet<Vec<u8>>,
    seen_raw: HashSet<Vec<u8>>,
    /// Whether a voice's signature verifies under a given key's record, by
    /// the voice and the key: each is verified once in a walk.
    signed: HashMap<(Vec<u8>, Digest32), bool>,
    truncated: bool,
    /// The statement's issuer and instant, for a rotation successor.
    iss: Option<Digest32>,
    at: u64,
}

/// A key record that renews an earlier one (names it under `refs.target`) and
/// is not among `allowed` is a later end of the key it replaces, and is not
/// read. A key's first record is read whatever the set.
fn later_renewal(allowed: Option<&BTreeSet<RowId>>, st: &[u8]) -> bool {
    let Some(a) = allowed else { return false };
    let Some(row) = RowId::of_statement(st) else {
        return false;
    };
    if a.contains(&row) {
        return false;
    }
    statement_parts(st)
        .and_then(|(_, p)| names_of(&p).ok())
        .is_some_and(|ns| ns.iter().any(|n| n.role == "target"))
}

/// Does `st`, a key record, verify under the key it records, signed by that
/// key itself? The possession proof asks the directory nothing of any other
/// key.
fn possession_proven(st: &[u8], placed: &[Digest32]) -> bool {
    let mut empty = KeyRecordDirectory::new();
    empty.hold_genesis_placed_rows(placed.iter().copied());
    OwnRecord::of(st, &empty)
        .is_some_and(|own| matches!(verify_row_statement(st, &own), Verdict::Valid(_)))
}

impl Walk {
    fn need(&mut self, key: Digest32) {
        if !self.needed.contains(&key) && !self.pending.contains(&key) {
            self.pending.push_back(key);
        }
    }

    /// Hold a key record; the key it records.
    fn add_record(&mut self, st: Vec<u8>) -> Option<Digest32> {
        let r = RecordToInsert::of(st)?;
        let key = r.key;
        if self.seen_records.insert(r.statement.clone()) {
            self.records.push(r);
        }
        Some(key)
    }

    /// Hold an occurrence statement once; true when it is new.
    fn add_occurrence(&mut self, st: Vec<u8>) -> bool {
        let Some(row) = RowId::of_statement(&st) else {
            return false;
        };
        if !self.seen_occurrences.insert(st.clone()) {
            return false;
        }
        self.occurrences.push((row, st));
        true
    }

    /// Whether `voice`, a statement whose kid is `key`, carries a signature
    /// that verifies under a held record of `key`. Only the signature is
    /// asked: the issuer question is the directory's, and a key the walk
    /// holds no record of verifies nothing.
    fn voice_signed_by(&mut self, voice: &[u8], key: &Digest32) -> bool {
        if let Some(known) = self.signed.get(&(voice.to_vec(), *key)) {
            return *known;
        }
        let mut empty = KeyRecordDirectory::new();
        empty.hold_genesis_placed_rows(std::iter::empty());
        let mut ok = false;
        for r in self.records.iter().filter(|r| r.key == *key) {
            let Some(rec) = statement_parts(&r.statement)
                .and_then(|(_, p)| ciris_verify_core::edition2::keys::check_key_record(&p).ok())
            else {
                continue;
            };
            let under = OwnRecord::under(rec.kid, rec.key, &empty);
            if !matches!(verify_row_statement(voice, &under), Verdict::Invalid(_)) {
                ok = true;
                break;
            }
        }
        self.signed.insert((voice.to_vec(), *key), ok);
        ok
    }

    /// Read the needed keys named in `pending`, and what each one's lookups
    /// reach, until none is left.
    async fn drain<D>(
        &mut self,
        dir: &D,
        allowed: Option<&BTreeSet<RowId>>,
        placed: &[Digest32],
    ) -> Result<(), Error>
    where
        D: FederationDirectory + ?Sized,
    {
        while let Some(key) = self.pending.pop_front() {
            if !self.needed.insert(key) {
                continue;
            }
            if self.needed.len() > MAX_DIRECTORY_KEYS {
                self.truncated = true;
                continue;
            }
            self.read_key(dir, &key, allowed, placed).await?;
            self.admit_occurrences();
        }
        Ok(())
    }

    /// What a verdict reads of one needed key: the records that record it;
    /// for each record it signed itself, the record that record renews
    /// (and that record's key, which is then needed) and the rows that renew
    /// it in turn; and the occurrences that bind it.
    async fn read_key<D>(
        &mut self,
        dir: &D,
        key: &Digest32,
        allowed: Option<&BTreeSet<RowId>>,
        placed: &[Digest32],
    ) -> Result<(), Error>
    where
        D: FederationDirectory + ?Sized,
    {
        let subject = identity_ref(key);
        for st in dir
            .edition2_statements_about(KEY_RECORD_FAMILY, &subject)
            .await?
        {
            if recorded_kid(&st) != Some(*key) || later_renewal(allowed, &st) {
                continue;
            }
            let Some(row) = RowId::of_statement(&st) else {
                continue;
            };
            let own = statement_kid(&st) == Some(*key) && possession_proven(&st, placed);
            let names = statement_parts(&st).and_then(|(_, p)| names_of(&p).ok());
            self.add_record(st);
            if !own {
                continue;
            }
            // The record it renews, every voice, and the key of that record.
            for n in names.iter().flatten().filter(|n| n.role == "target") {
                for v in dir.edition2_voices(&n.row).await? {
                    if let Some(prev) = self.add_record(v) {
                        self.need(prev);
                    }
                }
            }
            // The rows that renew this record: a rotation of the key to
            // another key, rivals included (all voices). A row the key itself
            // voiced offers its signer as a key of the identity.
            for rival in dir.edition2_rows_naming(&row, "target").await? {
                let voices = dir.edition2_voices(&rival).await?;
                let mut voiced_by_key = false;
                for v in &voices {
                    if statement_kid(v) == Some(*key) && self.voice_signed_by(v, key) {
                        voiced_by_key = true;
                        break;
                    }
                }
                for v in voices {
                    if !family_of_statement(&v).is_some_and(|(f, _)| f == KEY_RECORD_FAMILY)
                        || later_renewal(allowed, &v)
                    {
                        continue;
                    }
                    if let Some(next) = self.add_record(v) {
                        if let (true, true, Some(iss)) = (voiced_by_key, next != *key, self.iss) {
                            self.candidates.push_back(Candidate {
                                key: next,
                                iss,
                                at: self.at,
                            });
                        }
                    }
                }
            }
        }
        for st in dir
            .edition2_statements_about(OCCURRENCE_FAMILY, &subject)
            .await?
        {
            let Some((_, p)) = statement_parts(&st) else {
                continue;
            };
            let thumb = |m: &str| {
                p.get_text(m)
                    .and_then(Value::as_text)
                    .and_then(identity_ref_thumbprint)
            };
            if let (Some(identity), Some(bound)) =
                (thumb("identity_key_id"), thumb("occurrence_key_id"))
            {
                if bound == *key && self.seen_raw.insert(st.clone()) {
                    self.raw_occurrences.push((identity, bound, st));
                }
            }
        }
        Ok(())
    }

    /// An occurrence enters when the identity it states is a needed key and
    /// one of its voices is a needed key's own, with a signature that
    /// verifies under that key's record: a row nobody of the walk has signed
    /// links no key. Once it enters, the signers of its other voices are
    /// offered as keys of the identity.
    fn admit_occurrences(&mut self) {
        let raw = std::mem::take(&mut self.raw_occurrences);
        let mut rows: std::collections::BTreeMap<RowId, Vec<(Digest32, Digest32, Vec<u8>)>> =
            std::collections::BTreeMap::new();
        for (identity, bound, st) in raw {
            match RowId::of_statement(&st) {
                Some(row) => rows.entry(row).or_default().push((identity, bound, st)),
                None => self.raw_occurrences.push((identity, bound, st)),
            }
        }
        for (_, voices) in rows {
            let identity = voices[0].0;
            let linked = self.needed.contains(&identity)
                && voices.iter().any(|(_, _, st)| {
                    statement_kid(st).is_some_and(|w| self.needed.contains(&w))
                        && statement_kid(st).is_some_and(|w| self.voice_signed_by(st, &w))
                });
            if !linked {
                self.raw_occurrences.extend(voices);
                continue;
            }
            for (identity, bound, st) in voices {
                let at = statement_parts(&st)
                    .and_then(|(_, p)| p.get_text("asserted_at").and_then(Value::as_u64))
                    .unwrap_or(u64::MAX);
                if let Some(w) = statement_kid(&st) {
                    if w != bound && !self.needed.contains(&w) {
                        self.candidates.push_back(Candidate {
                            key: w,
                            iss: identity,
                            at,
                        });
                    }
                }
                self.add_occurrence(st);
            }
        }
    }

    /// The key records in Verify's insert order and the genesis rows.
    fn gathered(&self, placed: &[Digest32], at: Option<u64>, truncated: bool) -> Gathered {
        // INTERIM(Verify 23.8.x): order-dependent resolve; delete at the
        // release that fixes it. Verify 23.8.x's `KeyRecordDirectory::resolve`
        // judges coverage on a key's LATEST-INSERTED own record only. So per
        // key the records go in ascending (asserted_at, row id), and the
        // record that covers the EXAMINED statement's `asserted_at` goes in
        // LAST (the greatest asserted_at, then row id, among several). It
        // reads one record's own interval against one instant: not a rule
        // over rows.
        let mut by_key: std::collections::BTreeMap<Digest32, Vec<&RecordToInsert>> =
            std::collections::BTreeMap::new();
        for r in &self.records {
            by_key.entry(r.key).or_default().push(r);
        }
        let mut ordered: Vec<&RecordToInsert> = Vec::new();
        for (_, mut recs) in by_key {
            recs.sort_by_key(|a| (a.asserted_at, a.row_id));
            if let Some(at) = at {
                // EVERY voice (statement) of the covering row goes last.
                if let Some(i) = recs.iter().rposition(|r| r.covers(at)) {
                    let row = recs[i].row_id;
                    let (last, mut rest): (Vec<_>, Vec<_>) =
                        recs.into_iter().partition(|r| r.row_id == row);
                    rest.extend(last);
                    recs = rest;
                }
            }
            ordered.extend(recs);
        }
        Gathered {
            records: ordered.into_iter().map(|r| r.statement.clone()).collect(),
            occurrences: self.occurrences.clone(),
            truncated,
            genesis_placed: placed.to_vec(),
            recovery: Vec::new(),
        }
    }
}

/// **The key directory for one statement**: what Verify's reading of the
/// statement can ask of a directory, and nothing else.
///
/// A verdict asks about the statement's `kid` and `iss` only (the signer's
/// key, whether it is a key of the issuer, the signer's roles, the genesis
/// placement). The directory holds, for each key those answers need: the
/// `key:record`s that record it; for each record the key signed itself, the
/// record it renews by `refs.target` (all voices) and that record's key, and
/// the rows that renew the record in turn (a rival rotation has another key
/// as its `sub`, so no walk by `sub` reaches it); and the
/// `identity:occurrence`s that bind it to an identity that is itself a needed
/// key. A key a row only names is not followed: a rotation successor or the
/// signer of another voice of an occurrence row joins the needed keys when
/// the directory proves it a key of the identity asked about. Occurrences
/// enter only when `concluded` says so. Never a revocation.
///
/// The bound of [`MAX_DIRECTORY_KEYS`] holds statements back and never
/// admits one: when it drops a needed key, or the keys offered by rows pass
/// [`MAX_CANDIDATES_TRIED`] (which ends the offers and drops no needed key,
/// so holds back only a statement the keys read do not prove), the walk
/// reports `truncated`, and the statement
/// is Held whatever Verify answered over the partial directory (a missing
/// rival rotation turns No into Yes). The needed keys are read before any
/// offered one.
// DRY(lead): ask::rows
// SLOW(lead): cache the directory per engine
async fn gather_keys<D>(
    dir: &D,
    statement: &[u8],
    allowed: Option<&BTreeSet<RowId>>,
) -> Result<Gathered, Error>
where
    D: FederationDirectory + ?Sized,
{
    // v62.0.3 (CC 2.6.1.11, pre12): a key record or seat binding that states
    // no `cohort_scope` is placed at `federation` only by a genesis bundle
    // Valid under the anchor that names it, else it waits
    // (`MissingKey::Placement`). The verifier asks about the statement's own
    // row and, resolving the key that signed it, about that key's record (a
    // grant voiced by a holder whose record the bundle places), so the placed
    // rows are held for every statement. The verifier decides when to ask.
    let GenesisFacts {
        placed: genesis_placed,
        recovery,
    } = genesis_placed_rows(dir).await?;
    let at = statement_parts(statement)
        .and_then(|(_, p)| p.get_text("asserted_at").and_then(Value::as_u64));
    let mut walk = Walk {
        at: at.unwrap_or(u64::MAX),
        ..Walk::default()
    };
    if let Some(k) = statement_kid(statement) {
        walk.need(k);
    }
    if let Some((protected, _)) = statement_parts(statement) {
        let claim = |member: i64| {
            protected
                .get_int(15)
                .and_then(|c| c.get_int(member))
                .and_then(Value::as_text)
                .and_then(identity_ref_thumbprint)
        };
        walk.iss = claim(1);
        // The subject is asked of the directory only by a key record, whose
        // own key it is (a rotation reads the record's key); no other
        // verdict asks about it, so another row's subject is not walked.
        let is_record = family_of_statement(statement).is_some_and(|(f, _)| f == KEY_RECORD_FAMILY);
        if let Some(k) = claim(1) {
            walk.need(k);
        }
        if let (true, Some(k)) = (is_record, claim(2)) {
            walk.need(k);
        }
    }
    walk.drain(dir, allowed, &genesis_placed).await?;

    // Keys the held rows offer, tried after every needed key is read; one
    // joins when the directory built so far proves it the identity's. A
    // candidate not proven yet is put aside, and tried again whenever the
    // walk gains a key; the keys its own trial offered are queued either way
    // (a device several steps from the genesis key is proven through the
    // ones before it). Reaching the bound ends the offers and drops no
    // needed key, so it holds nothing back.
    let mut tried_keys: BTreeSet<Digest32> = BTreeSet::new();
    let mut attempts = 0usize;
    let mut offers_cut = false;
    let mut deferred: Vec<Candidate> = Vec::new();
    let mut seen: BTreeSet<(Digest32, Digest32, u64)> = BTreeSet::new();
    while let Some(c) = walk.candidates.pop_front() {
        if walk.needed.contains(&c.key) || !seen.insert((c.key, c.iss, c.at)) {
            continue;
        }
        if dir
            .edition2_statements_about(KEY_RECORD_FAMILY, &identity_ref(&c.key))
            .await?
            .is_empty()
        {
            // No record of it is held: nothing to read, and the verdict waits
            // on it by itself.
            continue;
        }
        // Each key counts once, however often it is tried again, and the
        // number of trials has a bound of its own.
        tried_keys.insert(c.key);
        attempts += 1;
        // The bound is reported, not silent. A key that signs a voice of an
        // honest row can still be offered by a stranger, so the offers can be
        // used up. The reading of v63.1-standing grows its set of keys forward
        // from the identity (strangers cost it nothing); the walk is to use it
        // after the merge, and this bound goes then.
        if tried_keys.len() > MAX_CANDIDATES_TRIED || attempts > 4 * MAX_CANDIDATES_TRIED {
            offers_cut = true;
            break;
        }
        let base = walk.candidates.len();
        let mut trial = walk.clone();
        trial.need(c.key);
        trial.drain(dir, allowed, &genesis_placed).await?;
        let proven = {
            let g = trial.gathered(&genesis_placed, at, false);
            let every: BTreeSet<RowId> = g.occurrences.iter().map(|(r, _)| *r).collect();
            matches!(
                ciris_verify_core::edition2::KeyDirectory::key_of_at(
                    &g.directory(&every),
                    &c.key,
                    &c.iss,
                    c.at
                ),
                ciris_verify_core::edition2::KeyOf::Yes
            )
        };
        if proven {
            walk = trial;
            for d in deferred.drain(..) {
                seen.remove(&(d.key, d.iss, d.at));
                walk.candidates.push_back(d);
            }
        } else {
            for n in trial.candidates.into_iter().skip(base) {
                if !seen.contains(&(n.key, n.iss, n.at)) {
                    walk.candidates.push_back(n);
                }
            }
            deferred.push(c);
        }
    }
    // The statement itself, when it is a key record: its own key source.
    walk.add_record(statement.to_vec());
    let mut truncated = walk.truncated;
    // Offers that were cut hold a statement back only where the keys read
    // do not prove it: a Valid answer cannot change with another key.
    if offers_cut && !truncated {
        let g = walk.gathered(&genesis_placed, at, false);
        let every: BTreeSet<RowId> = g.occurrences.iter().map(|(r, _)| *r).collect();
        truncated = !matches!(
            verify_row_statement(statement, &g.directory(&every)),
            Verdict::Valid(_)
        );
    }
    let mut g = walk.gathered(&genesis_placed, at, truncated);
    g.recovery = recovery;
    Ok(g)
}

/// What the walk found: the key records in insert order, every occurrence
/// statement (with its row id), and whether the bound dropped keys.
struct Gathered {
    records: Vec<Vec<u8>>,
    occurrences: Vec<(RowId, Vec<u8>)>,
    truncated: bool,
    /// The rows Valid genesis bundles place (`GenesisPlacement::placing_rows`).
    genesis_placed: Vec<Digest32>,
    /// The recovery commitments of those bundles, by holder.
    recovery: Vec<(String, Digest32)>,
}

impl Gathered {
    /// Verify's directory over every record and the occurrences in `include`.
    fn directory(&self, include: &BTreeSet<RowId>) -> KeyRecordDirectory {
        let mut kd = KeyRecordDirectory::new();
        kd.hold_genesis_placed_rows(self.genesis_placed.iter().copied());
        for (holder, commitment) in &self.recovery {
            kd.hold_recovery_commitment(holder, *commitment);
        }
        for r in &self.records {
            kd.insert(r.clone());
        }
        for (row, st) in &self.occurrences {
            if include.contains(row) {
                kd.insert_occurrence(st.clone());
            }
        }
        kd
    }
}

/// **Verify's key directory over the keys `statements` involve**: every held
/// key record the walk of the door reaches for each (as [`admit`] gathers),
/// with the genesis bundles' placed rows and the occurrences the kernel
/// concludes, and no revocation.
/// For a reader that hands the bytes to a Verify reading
/// (`build_standing::grant_in_force`).
///
/// # Errors
/// Directory read failures.
pub async fn key_directory_over<D>(
    dir: &D,
    statements: &[&[u8]],
) -> Result<KeyRecordDirectory, Error>
where
    D: FederationDirectory + ?Sized,
{
    key_directory_over_in(dir, statements, None).await
}

/// v63.8.0 — [`key_directory_over`] for the proof that `person` added a key to an
/// agent: of the occurrences, only those of `person`'s own devices are read. An
/// occurrence about the added key is what the proof is of, and asking whether it
/// concludes would ask for the proof again; a person's device rows ask nothing of
/// an agent's.
///
/// # Errors
/// As [`key_directory_over`].
pub(super) async fn key_directory_of_person<D>(
    dir: &D,
    statements: &[&[u8]],
    person: &str,
) -> Result<KeyRecordDirectory, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut kd = KeyRecordDirectory::new();
    let concluded = ConcludedOver { dir };
    for s in statements {
        let mut g = gather_keys(dir, s, None).await?;
        g.occurrences.retain(|(_, st)| {
            statement_parts(st).is_some_and(|(_, p)| {
                p.get_text("identity_key_id").and_then(Value::as_text) == Some(person)
            })
        });
        kd.hold_genesis_placed_rows(g.genesis_placed.iter().copied());
        for (holder, commitment) in &g.recovery {
            kd.hold_recovery_commitment(holder, *commitment);
        }
        for r in &g.records {
            kd.insert(r.clone());
        }
        for (row, st) in &g.occurrences {
            if concluded.is_concluded(row).await {
                kd.insert_occurrence(st.clone());
            }
        }
    }
    Ok(kd)
}

/// v62.8.0 — [`key_directory_over`], reading no key record that renews an
/// earlier one unless it is among `allowed` (the rows of a causal past).
///
/// # Errors
/// As [`key_directory_over`].
pub async fn key_directory_over_in<D>(
    dir: &D,
    statements: &[&[u8]],
    allowed: Option<&BTreeSet<RowId>>,
) -> Result<KeyRecordDirectory, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut kd = KeyRecordDirectory::new();
    for s in statements {
        let g = gather_keys(dir, s, allowed).await?;
        kd.hold_genesis_placed_rows(g.genesis_placed.iter().copied());
        for (holder, commitment) in &g.recovery {
            kd.hold_recovery_commitment(holder, *commitment);
        }
        for r in &g.records {
            kd.insert(r.clone());
        }
        // A seated device's key belongs to its person once the kernel
        // concludes its occurrence: those enter as `admit` offers them.
        let concluded = ConcludedOver { dir };
        let mut include = BTreeSet::new();
        for (row, _) in &g.occurrences {
            if concluded.is_concluded(row).await {
                include.insert(*row);
            }
        }
        for (row, st) in &g.occurrences {
            if include.contains(row) {
                kd.insert_occurrence(st.clone());
            }
        }
    }
    Ok(kd)
}

/// The occurrences the kernel concludes over `dir`
/// ([`crate::ask::seats::occurrence_concluded`]); an error answers false.
struct ConcludedOver<'d, D: ?Sized> {
    dir: &'d D,
}

#[async_trait::async_trait]
impl<D> ConcludedOccurrences for ConcludedOver<'_, D>
where
    D: FederationDirectory + ?Sized,
{
    async fn is_concluded(&self, occurrence_row_id: &RowId) -> bool {
        matches!(
            crate::ask::seats::occurrence_concluded(self.dir, occurrence_row_id).await,
            Ok(true)
        )
    }
}

/// What [`predecessor_voice`] answers.
enum PredecessorVoice {
    /// The old key's co-sign: the target is held and is a record of the
    /// voice's own key, other than the rotation's.
    Yes,
    /// Not a predecessor's voice (the target is held and is not).
    No,
    /// The target is not held: the voice is neither proven nor refused until
    /// it lands.
    WaitsOn(RowId),
}

/// v63.1.0 (CC 3.1.3, `key:record` `second_signers`: `predecessor_key`, member
/// `target`) -- **whether this statement is the old key's co-sign of a
/// rotation**: a voice over a `key:record` that names its predecessor's
/// record by `refs.target`. Verify drops the `target` member as unresolvable
/// from the statement (`family::UNRESOLVED_MEMBERS`), so it reads the voice
/// `iss_not_in_role`; the member is the row `refs.target` resolves to. The
/// voice stands in that role when the target is a record of the voice's own
/// key and of a key other than the rotation's (`sub`). A target held and a
/// record of any other key, a record of the rotation's own key (a renewal), or
/// no record at all is no predecessor, and the voice stays refused. A target
/// not yet held is no one's proof: the voice WAITS ([`PredecessorVoice::WaitsOn`]),
/// is held and noted proven by no one, and is judged when the target lands.
async fn predecessor_voice<D>(dir: &D, statement: &[u8]) -> Result<PredecessorVoice, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some((protected, payload)) = statement_parts(statement) else {
        return Ok(PredecessorVoice::No);
    };
    if protected.get_int(-70002).and_then(Value::as_text) != Some(KEY_RECORD_FAMILY) {
        return Ok(PredecessorVoice::No);
    }
    let claims = protected.get_int(15);
    let text = |n: i64| {
        claims
            .and_then(|c| c.get_int(n))
            .and_then(Value::as_text)
            .map(str::to_owned)
    };
    let (Some(iss), Some(sub)) = (text(1), text(2)) else {
        return Ok(PredecessorVoice::No);
    };
    let Ok(names) = names_of(&payload) else {
        return Ok(PredecessorVoice::No);
    };
    let Some(target) = crate::federation::edition2::names::single(&names, "target") else {
        return Ok(PredecessorVoice::No);
    };
    let held = dir.edition2_voices(&target).await?;
    let Some((tp, _)) = held.iter().find_map(|st| statement_parts(st)) else {
        // Not held: no one's voice yet. It waits for the target (an unheld
        // target is not a grant of the role to any key).
        return Ok(PredecessorVoice::WaitsOn(target));
    };
    let t_family = tp.get_int(-70002).and_then(Value::as_text);
    let t_sub = tp
        .get_int(15)
        .and_then(|c| c.get_int(2))
        .and_then(Value::as_text);
    Ok(
        if t_family == Some(KEY_RECORD_FAMILY) && t_sub == Some(iss.as_str()) && iss != sub {
            PredecessorVoice::Yes
        } else {
            PredecessorVoice::No
        },
    )
}

/// The names that no held statement or object carries as its row id,
/// without repeats, in the order of the names.
async fn unheld<D>(dir: &D, names: &[Name]) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out: Vec<RowId> = Vec::new();
    for n in names {
        if out.contains(&n.row) {
            continue;
        }
        if dir.edition2_voices(&n.row).await?.is_empty() {
            out.push(n.row);
        }
    }
    Ok(out)
}

/// **What a held row lacks**: the ids its signed `refs` name that this node
/// does not hold, from the held statement's own names. Empty when the row is
/// not held or lacks nothing. Computed on demand; nothing is stored.
///
/// # Errors
/// Directory read failures.
pub async fn lacks<D>(dir: &D, row_id: &RowId) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(first) = dir.edition2_voices(row_id).await?.into_iter().next() else {
        return Ok(Vec::new());
    };
    let Some((_, payload)) = statement_parts(&first) else {
        return Ok(Vec::new());
    };
    let names =
        names_of(&payload).map_err(|e| refuse(token::STATEMENT_INVALID, format!("refs: {e:?}")))?;
    unheld(dir, &names).await
}

/// The `refs` member paths a row names another by (`names.rs`): the plain members and the closed five `also` roles
/// (ack, cites, under, stands_on, voice).
const NAME_ROLES: [&str; 12] = [
    "head",
    "further_heads",
    "prev",
    "further_prev",
    "answers",
    "target",
    "trusted_through",
    "also:ack",
    "also:cites",
    "also:under",
    "also:stands_on",
    "also:voice",
];

/// **What waits on an id**: the held rows whose signed `refs` name
/// `named_id` under any member, from the names index. Computed on demand.
///
/// # Errors
/// Directory read failures.
pub async fn waiting_on<D>(dir: &D, named_id: &RowId) -> Result<Vec<RowId>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out: Vec<RowId> = Vec::new();
    for role in NAME_ROLES {
        for r in dir.edition2_rows_naming(named_id, role).await? {
            if !out.contains(&r) {
                out.push(r);
            }
        }
    }
    Ok(out)
}

/// **Admit a genesis bundle object** (its voices, with the rows it names)
/// through the existing object door, rooted by `anchor` for a first bundle
/// this node does not hold. A thin pass to
/// [`put_genesis_bundle`](crate::federation::edition2::genesis::put_genesis_bundle):
/// objects are not rows and have their own gates.
///
/// # Errors
/// As `put_genesis_bundle`.
pub async fn admit_object<D>(
    dir: &D,
    voices: &[Vec<u8>],
    anchor: Option<&ciris_verify_core::edition2::genesis::Anchor>,
) -> Result<crate::federation::edition2::genesis::GenesisAdmission, Error>
where
    D: FederationDirectory + ?Sized,
{
    crate::federation::edition2::genesis::put_genesis_bundle(dir, voices, anchor).await
}

/// **Re-read a held statement**: re-run the door's reading over the stored bytes of
/// `statement_id` with a freshly built key directory, and return the new
/// outcome (Kept if it now verifies, still Held otherwise). It WRITES
/// NOTHING (no put, no receipt merge) and never deletes; a statement now Invalid is an `Err`, and stays stored. "Held" is
/// derived by this re-verification, not stored: persist keeps no verdict.
/// The ask layer calls it when a key record or occurrence of an identity is
/// admitted.
///
/// # Errors
/// The statement is not held ([`token::STATEMENT_INVALID`]), a refusal of
/// [`admit`], or a directory failure.
pub async fn recheck<D>(
    dir: &D,
    statement_id: &[u8; 32],
    concluded: &dyn ConcludedOccurrences,
    now_ms: u64,
) -> Result<Admitted, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(bytes) = dir.edition2_statement(statement_id).await? else {
        return Err(refuse(
            token::STATEMENT_INVALID,
            "recheck: statement not held",
        ));
    };
    judge(dir, &bytes, None, concluded, now_ms, false, Ask::Lazy).await
}

/// [`recheck`] asking the trait about every occurrence found, even when
/// Verify reads Valid without any: the reference the lazy form is proven
/// against (tests only).
///
/// # Errors
/// As [`recheck`].
#[doc(hidden)]
pub async fn recheck_asking_always<D>(
    dir: &D,
    statement_id: &[u8; 32],
    concluded: &dyn ConcludedOccurrences,
    now_ms: u64,
) -> Result<Admitted, Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(bytes) = dir.edition2_statement(statement_id).await? else {
        return Err(refuse(
            token::STATEMENT_INVALID,
            "recheck: statement not held",
        ));
    };
    judge(dir, &bytes, None, concluded, now_ms, false, Ask::Always).await
}

/// **The held statements of an identity**: the statement ids of stored row
/// statements whose CWT `iss` is `iss` and which, read again now, are still
/// [`Admitted::Held`].
// SLOW(lead): scans every held statement in admission order; an index by
// `iss` would make this a point read.
///
/// # Errors
/// Directory read failures.
pub async fn held_for_identity<D>(
    dir: &D,
    iss: &str,
    concluded: &dyn ConcludedOccurrences,
    now_ms: u64,
) -> Result<Vec<Digest32>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let page = dir.edition2_statements_since(cursor.as_ref(), 1000).await?;
        let Some(last) = page.last() else { break };
        let next = last.cursor;
        for st in &page {
            let mine = statement_parts(&st.bytes).is_some_and(|(p, _)| {
                p.get_int(15)
                    .and_then(|c| c.get_int(1))
                    .and_then(Value::as_text)
                    == Some(iss)
            });
            if !mine {
                continue;
            }
            if let Ok(Admitted::Held { statement_id, .. }) =
                judge(dir, &st.bytes, None, concluded, now_ms, false, Ask::Lazy).await
            {
                out.push(statement_id);
            }
        }
        cursor = Some(next);
    }
    Ok(out)
}

/// A statement's payload `asserted_at`, POSIX ms (test and reference helper).
#[must_use]
pub fn asserted_at_of(statement: &[u8]) -> Option<u64> {
    statement_parts(statement).and_then(|(_, p)| p.get_text("asserted_at").and_then(Value::as_u64))
}

/// A key record's `(asserted_at, valid_until)` (test and reference helper).
#[must_use]
pub fn payload_u64s(statement: &[u8]) -> (u64, Option<u64>) {
    statement_parts(statement).map_or((0, None), |(_, p)| {
        (
            p.get_text("asserted_at")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            p.get_text("valid_until").and_then(Value::as_u64),
        )
    })
}

/// The key a `key:record` statement records (test and reference helper).
#[must_use]
pub fn recorded_key_of(statement: &[u8]) -> Option<Digest32> {
    recorded_kid(statement)
}

/// **The door's answer as the existing [`StatementOutcome`]**, so no public
/// signature changes in the switch: [`Admitted::Kept`] is `KeyPlane` when
/// `family` is `key:record` or `key:revocation` (the old `Route::Key` test),
/// else `Row`; [`Admitted::Held`] is `Pending`. Pure: nothing is read or
/// written. Nothing calls it yet.
///
/// What the mapping LOSES:
/// - the Held reason: `lacks`, `waits_on_key`, `undetermined_authorship`,
///   `key_not_yet_of_iss`, `key_walk_truncated` (a caller that turned
///   `Pending` into a "held, not landed" error by reading the old fold's
///   reason would print `count_short`);
/// - `Voice`: a further statement of a row already held is a `Row` here, so
///   a caller that treats `Voice` as "kept, not landed" reads it as landed;
/// - the difference between a waiting statement (it used to be the retryable
///   `Err(federation_attester_key_unknown)`, not kept, cursor held) and a
///   count-short row: both are `Pending`, kept, and the cursor advances;
/// - the statement id (`StatementOutcome` carries only the row id).
#[must_use]
pub fn statement_outcome(admitted: &Admitted, family: &str) -> StatementOutcome {
    match admitted {
        Admitted::Kept { row_id, new, .. } => {
            if family == KEY_RECORD_FAMILY || family == KEY_REVOCATION_FAMILY {
                StatementOutcome::KeyPlane {
                    row_id: *row_id,
                    new: *new,
                }
            } else {
                StatementOutcome::Row {
                    row_id: *row_id,
                    new: *new,
                }
            }
        }
        Admitted::Held { row_id, new, .. } => StatementOutcome::Pending {
            row_id: *row_id,
            new: *new,
        },
        Admitted::Dropped { row_id, .. } => StatementOutcome::Dropped {
            row_id: *row_id,
            new: false,
        },
    }
}
