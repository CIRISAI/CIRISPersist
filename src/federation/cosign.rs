//! v61.3.0 (CIRISPersist#1252; CC 3.3.4 step 2, CC 3.1.3 `cosign:{state}`,
//! CC 2.4, CC 4.5.13; `CLM-cosign-collection-held`) — **the cosign hold.**
//!
//! A widening or removal of a quorum room (or family) needs the signatures
//! its `consensus_protocol` counts. Before this cut the typed door refused an
//! event that arrived with too few of them, and nothing collected the rest:
//! a room of three or more could not widen or remove inside the mesh. Now an
//! event whose ONLY refusal is the consensus shortfall is HELD, and its
//! cosignatures are collected as rows until the protocol is met.
//!
//! # When an event is held
//!
//! v62.0.0 (WD-fix7): the earlier-form hold this section describes (the
//! minted pending row, `cosign::hold`) is retired; an edition-2 group change
//! is counted voices, kept and `Pending` at the statement door (T1). The
//! conditions below are the earlier form's, kept as the record of the rule.
//!
//! Only when every condition held (the retired `cosign::hold`):
//!
//! - the standing verdict is [`StandingVerdict::ConsensusShort`]
//!   (`roster_event_verdict`): detected structurally, every signer an ACTIVE
//!   member at the event's signed instant, the last-founder rule met as if
//!   admitted; and every later check of the door is met too (the member's
//!   acceptance of a growth, the infrastructure founder gates, the steward
//!   binding). Any other refusal refuses exactly as before: same error, same
//!   Python type.
//! - the door is the LOCAL door (not a replicated apply, not this module's
//!   own executor), on the node that speaks for the primary signer
//!   ([`self_collective::speaks_for`](super::self_collective::speaks_for)).
//!   A replicated under-signed event keeps its refusal: only the primary's
//!   node mints the pending row, and every other node carries its bytes.
//! - the primary has no other open pending event in the group (one open
//!   proposal per proposer, as on the self roster; V214's partial UNIQUE).
//!
//! The door then returns [`Error::RosterChangeNotLanded`]
//! (`federation_roster_change_not_landed`) and nothing changed on the roster.
//!
//! # The rows (`cosign:{state}`, CC 3.1.3)
//!
//! | row | dimension | attester → attested | id | carries |
//! |---|---|---|---|---|
//! | pending | [`DIMENSION_PENDING`] | primary → the member | the quorum key | [`PENDING_MEMBER`]: the event with no cosignature; the row's scrub is the primary's own signature |
//! | signature | [`DIMENSION_SIGNATURE`] | cosigner → the member | `sha256(domain ‖ quorum key ‖ signer)` | [`SIGNATURE_MEMBER`]: the quorum key, the signer and the unsigned event; exactly one `additional_scrubs` entry, the signer's hybrid signature over the event's signing bytes |
//!
//! **The quorum key** ([`quorum_key_of`]) is
//! `sha256("ciris-persist/cosign-pending/v1" ‖ JCS(the event with no
//! signature in it))`, the primary's included, as the key plane names a
//! minted row (first 16 bytes as a UUID). It names the act, not a signature
//! set: two nodes that assembled the act from different sufficient subsets,
//! or kept different randomised ML-DSA bytes, name it alike (CC 2.6.1.8,
//! built so v62 changes the encoding and not the mechanism).
//!
//! **The edition-2 name (v62.0.0 slice E2a).** An edition-2 counted act is
//! several statements over one payload, found by the row id (CC 2.6.1.9).
//! Its pending hold IS its row, named by the event's edition-2 row id:
//! [`event_row_id`], and the fold [`edition2_voices`] keys on
//! `(event_row_id, attesting_key_id)`, CC 3.1.3's token, by person. There
//! the token is spelled as CC spells it. The `quorum_key` below is the
//! earlier form's name and goes with the earlier store (`TODO(json-cut)`).
//!
//! **The name, at CC rc20 (v62.0.0, CIRISPersist#1274).** CC rc20's
//! `cosign:{state}` fold keys on `event_row_id,attesting_key_id` (CC 8.x,
//! citing CC 3.1.3): the edition-2 name of the act, the event's row id of
//! CC 2.6.1.3. On today's earlier-form wire the act is named by the quorum
//! key, and CC 8.11.18 keeps that name: "A `cosign:{state}` row … of the
//! earlier form names its event by the event's **quorum key**". So every
//! `quorum_key` here stays: the signature row's member [`field::QUORUM_KEY`]
//! is an earlier-form wire member, and `quorum_key` is a V214 column on both
//! backends. Persist holds no fold text that spells the token. The rename
//! arrives with the edition-2 row id, which is a different digest (CC
//! 2.6.1.3), not a re-spelling of this one.
//!
//! A cosignature is over the event's own signing bytes, the same bytes the
//! primary signed. A vote signed over its own row (the `objection:assent`
//! family) is never read as one.
//!
//! # The executor
//!
//! [`execute_for`] unions the held signature rows by signer (deterministic,
//! by key id), offers the merged event through the SAME typed door, and the
//! event lands as the existing widening or removal row. It runs after a cosign
//! row is admitted (the attestation door's hook) and in the sweep
//! [`execute_due`] (`Engine::execute_cosign_due`), which also expires.
//!
//! # The window (CC 3.3.4, 4.5.13)
//!
//! The single number the governance table names on `community_invite` /
//! `community_remove` (the `standing_72h` class, 259 200 s), unless the
//! community's signed record sets `policy_blob.cosign_window_secs`; a value
//! under the floor is refused as policy. Families take the default. Counted
//! from THIS node's first-held instant. Expiry drops only the pending and
//! signature rows: the typed door never asks the window, so an assembled
//! event that meets the protocol on its own signatures is admitted wherever
//! a hold lapsed.

use chrono::{DateTime, Utc};

use super::group_plane::{GroupKind, GroupPlaneFamily, GroupSigned};
use super::key_plane::{MintedFamily, MintedPlacement, PlaneSignature};
use super::types::{attestation_type, Attestation, RosterCosignature, ScrubSig};
use super::{Error, FederationDirectory, StandingVerdict};

/// The pending row's dimension (CC 3.1.3 `cosign:{state}`).
pub const DIMENSION_PENDING: &str = "cosign:pending:v1";
/// A cosignature row's dimension (CC 3.1.3 `cosign:{state}`).
pub const DIMENSION_SIGNATURE: &str = "cosign:signature:v1";
/// The envelope member a pending row carries its object under.
pub const PENDING_MEMBER: &str = "cosign_pending";
/// The envelope member a signature row carries its object under.
pub const SIGNATURE_MEMBER: &str = "cosign_signature";
/// The quorum key's id domain.
pub const PENDING_ID_DOMAIN: &[u8] = b"ciris-persist/cosign-pending/v1";
/// A signature row's id domain.
pub const SIGNATURE_ID_DOMAIN: &[u8] = b"ciris-persist/cosign-signature/v1";
/// The window's floor and the class default (CC 4.5.13 `standing_72h`).
pub const WINDOW_FLOOR_SECS: i64 = 259_200;
/// The community record's `policy_blob` member that sets its window.
pub const POLICY_BLOB_WINDOW: &str = "cosign_window_secs";
/// The governance reason a window under the floor is refused with.
pub const WINDOW_BELOW_FLOOR: &str = "cosign_window_below_floor";
/// The refusal token of a re-offer of a settled hold.
pub const COSIGN_PENDING_SETTLED: &str = "cosign_pending_settled";
/// The refusal token of a pending row this node would BEGIN to hold whose
/// event was signed more than one hold window before this node's receipt
/// (CC 3.3.4, rc18): stateless, beside [`COSIGN_PENDING_SETTLED`], so no node
/// holds a change later than two windows after its signed instant.
pub const COSIGN_PENDING_TOO_OLD: &str = "cosign_pending_too_old";
/// The refusal token of a second open pending event by one proposer.
pub const COSIGN_OPEN_PENDING_EXISTS: &str = "cosign_open_pending_exists";
/// The refusal token of a `withdraws` naming a signature row.
pub const COSIGN_SIGNATURE_IRREVOCABLE: &str = "cosign_signature_irrevocable";
/// The refusal token of a cosign row whose signer is not an active member.
pub const COSIGN_SIGNER_NOT_MEMBER: &str = "cosign_signer_not_member";

/// The settle outcomes a receipt is written with.
pub mod outcome {
    /// The assembled event landed (here, or arrived assembled).
    pub const LANDED: &str = "landed";
    /// The window closed first.
    pub const EXPIRED: &str = "expired";
    /// The proposer withdrew the pending row.
    pub const WITHDRAWN: &str = "withdrawn";
}

/// One hold this node holds or held (V214).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CosignReceipt {
    /// The pending row's `attestation_id`.
    pub quorum_key: String,
    /// `family` / `community`.
    pub group_kind: String,
    /// The group.
    pub group_key_id: String,
    /// The primary signer.
    pub proposer_key_id: String,
    /// When THIS node first held it: the window's start.
    pub received_at: DateTime<Utc>,
    /// When it was settled, if it was.
    pub settled_at: Option<DateTime<Utc>>,
    /// [`outcome`]'s token, if settled.
    pub outcome: Option<String>,
}

/// What the attestation executor writes beside a pending row, in its
/// transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReceiptSeed {
    /// `family` / `community`.
    pub(crate) group_kind: &'static str,
    /// The group.
    pub(crate) group_key_id: String,
    /// The primary signer.
    pub(crate) proposer_key_id: String,
    /// The first-held instant.
    pub(crate) received_at: DateTime<Utc>,
}

const PENDING_FAMILY: MintedFamily = MintedFamily {
    dimension: DIMENSION_PENDING,
    member: PENDING_MEMBER,
    score: 1,
    id_domain: PENDING_ID_DOMAIN,
};

const SIGNATURE_FAMILY: MintedFamily = MintedFamily {
    dimension: DIMENSION_SIGNATURE,
    member: SIGNATURE_MEMBER,
    score: 1,
    id_domain: SIGNATURE_ID_DOMAIN,
};

/// The members of a cosign row's object.
pub mod field {
    /// The assembled row's family dimension (`membership:widening:v1`, …).
    pub const EVENT_FAMILY: &str = "event_family";
    /// `family` / `community`.
    pub const GROUP_KIND: &str = "group_kind";
    /// The event with no signature in it.
    pub const EVENT: &str = "event";
    /// A signature row's quorum key.
    pub const QUORUM_KEY: &str = "quorum_key";
    /// A signature row's signer.
    pub const SIGNER_KEY_ID: &str = "signer_key_id";
}

/// The signed object's signature members, removed to name the act.
const SIGNATURE_MEMBERS: [&str; 3] = [
    "scrub_signature_classical",
    "scrub_signature_pqc",
    "cosignatures",
];

/// Is `signed` an event the hold covers: a widening or a removal (a
/// resignation is a member's own act, never short)?
#[must_use]
pub fn is_cosignable(signed: &GroupSigned) -> bool {
    matches!(
        signed.family(),
        GroupPlaneFamily::Widening | GroupPlaneFamily::Removal
    )
}

/// The event as the quorum key names it: the signed object with no signature
/// in it — the primary's scrub, its ML-DSA half and every cosignature gone;
/// the signer's id kept (it is part of what was said, not a signature).
///
/// # Errors
///
/// The object's encode refusal.
pub fn unsigned_event(signed: &GroupSigned) -> Result<serde_json::Value, Error> {
    let mut v = signed.object()?;
    if let Some(o) = v.as_object_mut() {
        for m in SIGNATURE_MEMBERS {
            o.remove(m);
        }
    }
    super::canonical_at_rest::canonicalize_in_place(&mut v)?;
    Ok(v)
}

/// **The quorum key** of an event: `sha256("ciris-persist/cosign-pending/v1"
/// ‖ JCS(`[`unsigned_event`]`))`, first 16 bytes as a UUID — the pending
/// row's id, the same on every node that holds the act however many and
/// whichever signatures it carries.
///
/// # Errors
///
/// The object's encode or canonicalization refusal.
pub fn quorum_key_of(signed: &GroupSigned) -> Result<String, Error> {
    super::key_plane::minted_attestation_id(PENDING_ID_DOMAIN, &unsigned_event(signed)?)
}

/// A signature row's id: `sha256("ciris-persist/cosign-signature/v1" ‖
/// quorum key ‖ signer)`, first 16 bytes as a UUID. One signer, one row: a
/// second (randomised) signature from the same signer is the same row.
#[must_use]
pub fn signature_row_id(quorum_key: &str, signer_key_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(SIGNATURE_ID_DOMAIN);
    h.update(quorum_key.as_bytes());
    h.update(signer_key_id.as_bytes());
    let digest = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    uuid::Uuid::from_bytes(b).to_string()
}

fn malformed(row: &Attestation, what: &str) -> Error {
    Error::malformed_row(
        "cosign",
        super::malformed_row::ENVELOPE_MEMBER_INVALID,
        format!(
            "cosign row {}: {what} (CIRISPersist#1252)",
            row.attestation_id
        ),
    )
}

fn hybrid_of(
    by: &str,
    classical: &str,
    pqc: Option<&str>,
    at: DateTime<Utc>,
) -> Result<PlaneSignature, Error> {
    let Some(pqc) = pqc else {
        return Err(Error::SignatureInvalid(format!(
            "cosign: {by}'s signature is Ed25519-only — a cosign row's signature is hybrid (CC 2.4)"
        )));
    };
    Ok(PlaneSignature {
        scrub_key_id: by.to_owned(),
        classical: classical.to_owned(),
        pqc: Some(pqc.to_owned()),
        scrub_timestamp: at,
        pqc_completed_at: Some(at),
    })
}

fn object_of(signed: &GroupSigned) -> Result<serde_json::Map<String, serde_json::Value>, Error> {
    let mut o = serde_json::Map::new();
    o.insert(
        field::EVENT_FAMILY.to_owned(),
        signed.family().dimension().into(),
    );
    o.insert(field::GROUP_KIND.to_owned(), signed.kind().as_str().into());
    o.insert(field::EVENT.to_owned(), unsigned_event(signed)?);
    Ok(o)
}

fn subject_of(signed: &GroupSigned) -> Result<&str, Error> {
    signed
        .member_key_id()
        .ok_or_else(|| Error::InvalidArgument("cosign: a group record is not held".into()))
}

fn primary_signature(signed: &GroupSigned) -> (String, Option<String>) {
    let v = signed.object().unwrap_or_default();
    let classical = v
        .get("scrub_signature_classical")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let pqc = v
        .get("scrub_signature_pqc")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    (classical, pqc)
}

/// Which cosign row, by its signed dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CosignRow {
    /// `cosign:pending:v1`.
    Pending,
    /// `cosign:signature:v1`.
    Signature,
}

/// The cosign row `row` is, if it is one.
#[must_use]
pub fn cosign_row_kind(row: &Attestation) -> Option<CosignRow> {
    if row.attestation_type != attestation_type::SCORES {
        return None;
    }
    match super::admission::envelope_dimension(&row.attestation_envelope)? {
        DIMENSION_PENDING => Some(CosignRow::Pending),
        DIMENSION_SIGNATURE => Some(CosignRow::Signature),
        _ => None,
    }
}

/// Is `row` a cosign row?
#[must_use]
pub fn is_cosign_row(row: &Attestation) -> bool {
    cosign_row_kind(row).is_some()
}

/// A cosign row read back: the event (for a pending row, carrying the
/// primary's signature from the row's scrub; for a signature row, with no
/// signature at all) and, for a signature row, the cosignature.
#[derive(Debug, Clone, PartialEq)]
pub struct CosignRowRead {
    /// Which row.
    pub kind: CosignRow,
    /// The event.
    pub event: GroupSigned,
    /// The quorum key.
    pub quorum_key: String,
    /// A signature row's cosignature.
    pub cosignature: Option<RosterCosignature>,
}

// ─────────────────────────────────────────────────────────────────────────
//  Membership at the event's instant
// ─────────────────────────────────────────────────────────────────────────

fn not_member(group: &str, signer: &str) -> Error {
    Error::RosterAuthorityUnauthorized {
        group_key_id: group.to_owned(),
        offered_authority_key_id: signer.to_owned(),
        rule: COSIGN_SIGNER_NOT_MEMBER,
        shortfall: None,
    }
}

fn settled_refusal(quorum_key: &str, outcome: &str) -> Error {
    Error::InvalidArgument(format!(
        "{COSIGN_PENDING_SETTLED}: the hold {quorum_key} was settled `{outcome}` on this node — a \
         settled hold is not held again (CIRISPersist#1252)"
    ))
}

/// What the attestation door does with a cosign row ahead of its generic plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CosignAdmit {
    /// This node holds the row's id already (a re-offer, or the same signer's
    /// other randomised signature): nothing is written.
    Held,
    /// The row passes the hold's gates; the generic plan stores it.
    Store,
}

// ─────────────────────────────────────────────────────────────────────────
//  The hold, at the typed doors
// ─────────────────────────────────────────────────────────────────────────

tokio::task_local! {
    /// Set while [`execute_for`] offers a merged event through its typed
    /// door: the door neither holds it again nor reads a fresh receipt, and a
    /// window gate that bounds the local door on receipt reads the hold's
    /// first-held instant instead of the clock.
    static EXECUTING: DateTime<Utc>;
}

/// The first-held instant of the hold the current task executes, if it is
/// executing one (`open:self_admit`'s removal window is evaluated against it).
#[must_use]
pub(crate) fn executing_received_at() -> Option<DateTime<Utc>> {
    EXECUTING.try_with(|t| *t).ok()
}

/// The window of a group's holds, in seconds (CC 3.3.4, 4.5.13).
///
/// # Errors
///
/// [`Error::GovernancePolicyRefused`] for a community record whose
/// `policy_blob.cosign_window_secs` is not whole seconds at or above
/// [`WINDOW_FLOOR_SECS`]; the governance table's own refusal.
pub fn window_secs(
    kind: GroupKind,
    direction: GroupPlaneFamily,
    policy_blob: Option<&serde_json::Value>,
) -> Result<i64, Error> {
    let family = match direction {
        GroupPlaneFamily::Removal => "community_remove",
        _ => "community_invite",
    };
    let table = super::governance_policy::table()?;
    let row = table.row(family)?;
    let default = table
        .window_classes
        .get(&row.window_class)
        .copied()
        .filter(|w| *w == row.window_secs)
        .unwrap_or(WINDOW_FLOOR_SECS);
    if kind == GroupKind::Family {
        return Ok(default);
    }
    match policy_blob.and_then(|b| b.get(POLICY_BLOB_WINDOW)) {
        None => Ok(default),
        Some(v) => check_window_value(v),
    }
}

/// A `policy_blob.cosign_window_secs` value: whole seconds, at or above the
/// floor (CC 4.5.13: a window below its class's floor is refused as policy).
///
/// # Errors
///
/// [`Error::GovernancePolicyRefused`] (`cosign_window_below_floor`).
pub fn check_window_value(v: &serde_json::Value) -> Result<i64, Error> {
    match v.as_i64() {
        Some(w) if w >= WINDOW_FLOOR_SECS => Ok(w),
        _ => Err(Error::GovernancePolicyRefused {
            family: POLICY_BLOB_WINDOW.to_owned(),
            reason: WINDOW_BELOW_FLOOR,
        }),
    }
}

/// The community-record door's half of the window policy: a record whose
/// `policy_blob` sets `cosign_window_secs` under the floor is refused.
///
/// # Errors
///
/// [`check_window_value`]'s refusal.
pub fn check_community_record_window(row: &super::types::Community) -> Result<(), Error> {
    if let Some(v) = row
        .policy_blob
        .as_ref()
        .and_then(|b| b.get(POLICY_BLOB_WINDOW))
    {
        check_window_value(v)?;
    }
    Ok(())
}

/// A door's later check refused under a short verdict: the short event keeps
/// the shortfall refusal it met first before the split (`e` otherwise).
pub(crate) fn keep_shortfall(short: &mut Option<Error>, e: Error) -> Error {
    short.take().unwrap_or(e)
}

/// The door's step after its plan: with no shortfall, the event goes on to
/// the write (`Ok(signed)`); with one, the shortfall refusal unchanged (the
/// edition-2 door reads it, `edition2::group::note_short`). v62.0.0
/// (WD-fix7): the earlier-form hold is retired.
///
/// # Errors
///
/// The shortfall refusal.
pub(crate) async fn hold_if_short<D>(
    dir: &D,
    short: Option<Error>,
    signed: GroupSigned,
) -> Result<GroupSigned, Error>
where
    D: FederationDirectory + ?Sized,
{
    match short {
        None => Ok(signed),
        // v62.0.0 (wave T1) — an edition-2 group statement's typed record is
        // never held as an earlier-form object: its voices are kept in
        // `ceg_statements`, and the edition-2 door reads the shortfall
        // (`edition2::group`).
        // v62.0.0 (WD-fix7; the lead's ruling) — the earlier-form hold
        // (`hold` / `hold_inner`: a minted pending row and signature rows, no
        // statement) is retired: this door runs only under the edition-2
        // vouch (`door::refuse_earlier_form` refuses every other caller
        // first), where a short change is counted voices, kept and `Pending`.
        Some(shortfall) => {
            if super::edition2::group::vouched() {
                super::edition2::group::note_short();
            }
            let _ = (dir, signed);
            Err(shortfall)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
//  The executor
// ─────────────────────────────────────────────────────────────────────────

/// Did the proposer withdraw the pending row `quorum_key`?
async fn withdrawn_by_proposer<D>(dir: &D, quorum_key: &str, proposer: &str) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    let composers = dir
        .list_composers_referencing_any(&[quorum_key.to_owned()], None, None)
        .await?;
    Ok(composers.iter().any(|w| {
        w.attestation_type == attestation_type::WITHDRAWS
            && w.attesting_key_id == proposer
            && super::precedence::references_attestation_id_from_envelope(&w.attestation_envelope)
                == Some(quorum_key)
    }))
}

/// Does this node hold the act `event` names as its assembled row?
async fn assembled_held<D>(dir: &D, event: &GroupSigned) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    match dir.read_group_plane_object(&event.link()).await {
        Ok(Some((held, _))) => same_act(&held, event),
        Ok(None) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Do `a` and `b` name the same act (the same event with no signature, every
/// instant at the substrate's microsecond resolution)?
///
/// # Errors
///
/// An encode refusal.
pub fn same_act(a: &GroupSigned, b: &GroupSigned) -> Result<bool, Error> {
    let at_substrate = |s: &GroupSigned| -> Result<serde_json::Value, Error> {
        let mut v = unsigned_event(s)?;
        super::types::truncate_instants_to_microseconds(&mut v);
        Ok(v)
    };
    Ok(a.family() == b.family() && at_substrate(a)? == at_substrate(b)?)
}

/// v61.3.0 (CIRISPersist#1252) — **does this node hold `offered`'s act under
/// another row?** The projection row the event lands in holds the same act
/// (the same event with no signature) and points at a row other than
/// `offered_row`: the held row's `attestation_id`. `None` otherwise (nothing
/// held, a different act under the same key, or the very row offered).
///
/// # Errors
///
/// The read's.
pub(crate) async fn held_equivalent<D>(
    dir: &D,
    offered: &GroupSigned,
    offered_row: &Attestation,
) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let held = match dir.read_group_plane_object(&offered.link()).await {
        Ok(Some((held, Some(id)))) => (held, id),
        Ok(_) => return Ok(None),
        Err(e) => return Err(e),
    };
    if held.1 == offered_row.attestation_id || !same_act(&held.0, offered)? {
        return Ok(None);
    }
    Ok(Some(held.1))
}

/// What [`execute_for`] did with one hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Executed {
    /// The merged event landed through its typed door (or arrived assembled).
    Landed,
    /// The window closed: the rows are dropped.
    Expired,
    /// The proposer withdrew it: the rows are dropped.
    Withdrawn,
    /// Still short (or not executable now); the hold stays open.
    Open,
    /// Nothing to do: no open hold under that key.
    NotOpen,
}

// ─────────────────────────────────────────────────────────────────────────
//  Withdrawal
// ─────────────────────────────────────────────────────────────────────────

/// A `withdraws` naming a `cosign:signature:v1` row is REFUSED: a cosignature
/// already sent is irrevocable (the pending row's proposer withdraws the
/// pending row; an assembled event is retracted by a cosigned `withdraws`).
///
/// # Errors
///
/// [`Error::InvalidArgument`] ([`COSIGN_SIGNATURE_IRREVOCABLE`]).
pub(crate) fn check_withdraws_target(target: &Attestation) -> Result<(), Error> {
    if cosign_row_kind(target) == Some(CosignRow::Signature) {
        // v62.0.0 (wave GC5; CC 2.7.3) — the named target's kind is another
        // row's content: the `withdraws` is held, concluding nothing (it
        // withdraws nothing), never refused. Outside a fold attempt it is
        // the refusal it was.
        return Err(super::edition2::fold::hold(
            super::edition2::fold::reason::COSIGN_SIGNATURE_IRREVOCABLE,
            Error::InvalidArgument(format!(
                "{COSIGN_SIGNATURE_IRREVOCABLE}: withdraws names the cosignature row {} — a \
                 cosignature already sent is irrevocable (CIRISPersist#1252, CC 3.1.3)",
                target.attestation_id
            )),
        ));
    }
    Ok(())
}

/// Is `standing` a hold candidate (for a caller holding a raw verdict)?
#[must_use]
pub fn is_short(standing: &StandingVerdict) -> bool {
    matches!(standing, StandingVerdict::ConsensusShort { .. })
}

// ─────────────────────────────────────────────────────────────────────────
//  Audience
// ─────────────────────────────────────────────────────────────────────────

/// **Who receives a cosign row** — [`may_receive`](super::replication_audience::may_receive)'s
/// first arm: a recipient whose principals (and itself) contain a member of
/// the group ACTIVE at the event's signed instant and still active now (CC
/// 3.3.4, rc18). A restriction only: it never admits anything else. Every kind of group,
/// public ones included; the invitee of a widening is not a member, the
/// target of a removal is. `Ok(None)` for a row that is not a cosign row.
///
/// # Errors
///
/// The roster fold's and the principal fold's.
pub async fn may_receive<D>(
    dir: &D,
    recipient: &str,
    row: &Attestation,
) -> Result<Option<super::replication_audience::Verdict>, Error>
where
    D: FederationDirectory + ?Sized,
{
    // v62: re-sourced on ask::* (was deleted code)
    unimplemented!("v62: may_receive re-sourced on ask::*")
}

// ─────────────────────────────────────────────────────────────────────────
//  Withdraws by id (CC 2.4.1.1 rule 0, shape (a))
// ─────────────────────────────────────────────────────────────────────────

/// The row a `withdraws` naming `target_id` retracts on this node: the row
/// held under that id, else the assembled row an alias of it names (the same
/// act another node holds under `target_id`, recorded when its offer settled
/// as held equivalent). `None` when neither is held.
///
/// # Errors
///
/// The reads'.
pub async fn resolve_withdraws_target<D>(
    dir: &D,
    target_id: &str,
) -> Result<Option<Attestation>, Error>
where
    D: FederationDirectory + ?Sized,
{
    if let Some(row) = dir.get_attestation(target_id).await? {
        return Ok(Some(row));
    }
    match dir.cosign_alias(target_id).await {
        Ok(Some((_, held))) => dir.get_attestation(&held).await,
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    }
}

/// v62.0.0 (LF-fix2, P5; CC 2.4.1.1 "Never withdrawn") — **is `target_id` a
/// statement held on a plane no `withdraws` retracts?** For a target
/// [`resolve_withdraws_target`] does not find (no attestation row, no alias),
/// the edition-2 statement store is read under the same id, on every plane.
/// Answers the held statement's family when it is one of:
///
/// - an entity revocation (`revocation:{entity_type}:{reason}`; a peer
///   DE-ADMISSION, which rides the attestation plane, is not one);
/// - an occurrence revocation (`identity:occurrence_revocation`);
/// - a cosignature (`cosign:{state}`);
/// - a key grant (`key_grant:{axis}`).
///
/// CC 2.4.1.1: "An entity revocation, an occurrence revocation, a key grant
/// and a cosignature already sent are never withdrawn". Such a target is
/// held and simply not retractable, so the withdrawal SETTLES (not admitted)
/// instead of waiting for an attestation row that never comes. `None` when
/// no statement is held under the id (the withdrawal still waits), or the
/// held one is on a retractable plane (it behaves as before). An id that is
/// not an edition-2 row id (64 hex) names no statement.
///
/// # Errors
///
/// The read's.
pub async fn held_unretractable_target<D>(dir: &D, target_id: &str) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    use super::edition2::typed::{typed_plane_of, TypedPlane};
    let Some(row_id) = hex::decode(target_id)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .map(super::edition2::names::RowId)
    else {
        return Ok(None);
    };
    for statement in dir.edition2_voices(&row_id).await? {
        let Some((family, row_type)) = super::edition2::emit::family_of_statement(&statement)
        else {
            continue;
        };
        let never_withdrawn = match typed_plane_of(&row_type, &family) {
            Some(TypedPlane::Revocation) => !super::edition2::liveness::statement_parts(&statement)
                .and_then(|(_, payload)| {
                    payload
                        .get_text("dimension")
                        .and_then(ciris_verify_core::cde::Value::as_text)
                        .map(super::admission::is_peer_deadmission_dimension)
                })
                .unwrap_or(false),
            Some(TypedPlane::OccurrenceRevocation | TypedPlane::Cosign | TypedPlane::KeyGrant) => {
                true
            }
            Some(TypedPlane::Takedown | TypedPlane::Custody | TypedPlane::DeliveryReceipt)
            | None => false,
        };
        return Ok(never_withdrawn.then_some(family));
    }
    Ok(None)
}

/// v61.3.0 (CIRISPersist#1252, CC 2.4.1.1 rule 0) — **is the act `signed`
/// names retracted on this node?** A held `withdraws` names ANY row of the
/// act this node knows of: a held row of the same act (any subset of its
/// cosignatures, withdrawn rows included), an alias of the act (another
/// node's id for it, recorded at a held-equivalent settle), or `offered_id`.
/// Asked from stored rows, never from the order rows arrived in, so every
/// node that holds the act reads its retraction alike — the admission's
/// `after_withdraws` (which resolves through [`resolve_withdraws_target`]),
/// a later offer of another subset, and the projection rebuild.
///
/// # Errors
///
/// The reads'.
pub async fn act_retracted<D>(
    dir: &D,
    signed: &GroupSigned,
    offered_id: &str,
) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    if !is_cosignable(signed) {
        return Ok(false);
    }
    let mut ids = vec![offered_id.to_owned()];
    for row in held_rows_of_act(dir, signed).await? {
        ids.push(row.attestation_id);
    }
    match dir.list_cosign_aliases(&quorum_key_of(signed)?).await {
        Ok(aliases) => {
            for (alias, held) in aliases {
                ids.push(alias);
                ids.push(held);
            }
        }
        Err(e) => return Err(e),
    }
    ids.sort();
    ids.dedup();
    Ok(dir
        .list_composers_referencing_any(&ids, None, None)
        .await?
        .iter()
        .any(|w| w.attestation_type == attestation_type::WITHDRAWS))
}

/// Every held group-plane row of `signed`'s act (withdrawn ones included):
/// the rows of its family placed at its group whose object names the same
/// act.
pub(crate) async fn held_rows_of_act<D>(
    dir: &D,
    signed: &GroupSigned,
) -> Result<Vec<Attestation>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let rows = dir
        .list_targeted_by_dimension_prefix(
            &[signed.kind().as_str()],
            signed.group_key_id(),
            signed.family().dimension(),
        )
        .await?;
    let mut out = Vec::new();
    for row in rows {
        if let Ok(Some(held)) = super::group_plane::group_signed_of_row(&row) {
            if same_act(&held, signed)? {
                out.push(row);
            }
        }
    }
    Ok(out)
}

/// v62.0.0 (slice E2a; CC 3.1.3 `cosign:{state}`, CC 2.6.1.9) — **the
/// edition-2 name of a counted act**: the event's row id, the same for every
/// voice (signatures are outside it, CC 2.6.1.3). The pending hold of an
/// edition-2 event is named by this, never by a quorum key.
#[must_use]
pub fn event_row_id(event: &super::edition2::door::AdmittedRow) -> super::edition2::names::RowId {
    event.row_id
}

/// v62.0.0 (slice E2a; CC 3.1.3, CC 4.5.13) — **the fold of a held edition-2
/// event's voices**, keyed `(event_row_id, attesting_key_id)`: the distinct
/// signers (`iss`, by person) whose statement over the event verifies under
/// the edition-2 key plane and names exactly `event_row_id`. A voice that
/// does not verify, or waits, is not counted.
///
/// # Errors
/// Directory read failures.
pub async fn edition2_voices<D>(
    dir: &D,
    event_row_id: &super::edition2::names::RowId,
) -> Result<std::collections::BTreeSet<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    // v62: re-sourced on ask::* (was deleted code)
    unimplemented!("v62: edition2_voices re-sourced on ask::*")
}

/// Test-only: suppress [`after_admission`] on this thread, so a witness of
/// the sweep sees the rows the hook would otherwise have executed at once.
#[cfg(test)]
pub(crate) mod test_hook {
    use std::cell::Cell;
    thread_local! {
        static OFF: Cell<bool> = const { Cell::new(false) };
    }
    pub(super) fn suppressed() -> bool {
        OFF.with(Cell::get)
    }
}
