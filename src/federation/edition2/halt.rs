//! The accord's halt and invocation door (v62.0.0, JSON-cut slice A; CC
//! 4.2.1.1, CC 4.2.1.3, CC 4.2.6).
//!
//! An invocation (`accord:invoke:{constitutional,notify,drill}:…`) is ONE
//! row with ONE composite statement from a SINGLE accord holder: no count. The
//! halt names no head.
//!
//! A statement is read by CIRISVerify's `edition2::accord_halt`
//! ([`verify_invocation_row`], [`verify_lifecycle_row`]), re-exported here with
//! its types, under the holders a held bundle seats ([`HaltRoster`]). It answers
//! in three ways ([`HaltReading`], `#[must_use]`):
//! - `valid`;
//! - `waiting:{kid,bundle,kid+bundle}`: the statement's key is not one the
//!   roster holds (a later bundle may seat it). A halt is never refused while
//!   the roster that would judge it is unknown;
//! - `refused:{token}` ([`HaltRefusal`]): `iss_not_holder` (the key is a
//!   holder's, but `iss` is not that holder), `statement_invalid:*`,
//!   `family:*`, `member:*`, `wrong_row_type`, `wrong_family`,
//!   `other_accord`, `valid_until_not_after_asserted_at`.
//!
//! v63.9.0 (CIRISPersist#1398) — everything beyond the one statement is the
//! KERNEL's (`k5::accord_halt`, asked by [`crate::ask::halts`]): which bundles
//! are in force, who may stop the agents there, what a confirmation and a
//! resumption count, how long an unconfirmed halt lasts.
//!
//! [`put_accord_row`] is the one door a host calls: it routes an admitted
//! accord statement to [`put_invocation`] or [`put_lifecycle`].
//!
//! - **An invocation** ([`put_invocation`]) is kept in `ceg_statements`. A drill
//!   or a notify that repeats one of its kind is held
//!   (`accord_invocation_replayed`). A constitutional halt of a holder in force
//!   LATCHES: each by itself, whatever else stands, once. An `invocation_id` or
//!   a nonce it shares with another row neither ranks, joins nor clears it (CC
//!   4.2.1.1): both are the signer's to write, and anybody's to copy.
//! - **A lifecycle row** ([`put_lifecycle`]; `accord:lifecycle:{confirmed,active}`)
//!   is counted, over the halt its `refs.target` names and the bundle its
//!   `refs.head` names. Its voices are kept as they arrive; short of a strict
//!   majority the row is held (`count_short`). A confirmation counted before the
//!   fuse ran makes the halt stand until it is resumed; a resumption ends it at
//!   any time, and keeps a halt that comes later from latching.
//! - **The fuse** is ELAPSED time counted on this node's monotonic clock from
//!   receipt ([`halt_reading`]), never a wall-clock deadline, and never across a
//!   restart: it runs long, never short. Its length is the one in force when the
//!   halt latched (`halt_fuse_secs` of the charter; a day where it states none).
//! - **The record** ([`HaltNotes`]) is stored with the active halt
//!   (`accord_active_halt.latch_json`), also while none stands: it says which
//!   halts this node has had, so none latches twice. Every read brings it up to
//!   date with what is held ([`halt_in_force`]): a halt whose signer only a later
//!   bundle seats, a row another door kept, and what an earlier release kept and
//!   never applied. A host's tick stores the time ([`checkpoint_fuse`]).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::family::SelectContext;
use ciris_verify_core::edition2::identity_ref;

pub use crate::ask::halts::{HaltNotes, NotedHalt, NotedRow};
pub use ciris_verify_core::accord_halt_latch::MonotonicReading;
pub use ciris_verify_core::edition2::accord_halt::{
    named_accord_root, named_head, verify_invocation_row, verify_lifecycle_row, HaltReading,
    HaltRefusal, HaltRoster, HaltWaiting, InvocationRow, InvokeKind, LifecycleKind, LifecycleRow,
    RosterHolder, ACCORD_ROW_TYPE, DEFAULT_HALT_FUSE_SECS, FAMILY_CONSTITUTIONAL, FAMILY_DRILL,
    FAMILY_LIFECYCLE, FAMILY_NOTIFY,
};

use super::door::AdmittedRow;
use super::liveness::statement_parts;
use super::names::RowId;
use crate::ask::halts::{a_holders_halt, root_error, AccordHalts};
use crate::ask::root::{accord_lane, AccordLane};
use crate::federation::{malformed_row, Error, FederationDirectory};

/// The plane name the halt door's refusals carry.
pub const PLANE: &str = "accord_halt";
/// v62.0.0 (HL-fix1; CC 4.2.1.3) — the detail token of a lifecycle voice
/// whose `refs.head` names a superseded bundle: refused under
/// `accord_invocation_invalid`, nothing kept.
pub const LIFECYCLE_HEAD_NOT_IN_FORCE: &str = "accord_lifecycle_head_not_in_force";
/// The `typ` a waiting halt names when it waits on the accord's bundle.
const GENESIS_BUNDLE_TYP: &str = "ceg-genesis-bundle/2";
/// The three invocation families.
pub const INVOCATION_FAMILIES: [&str; 3] = [FAMILY_CONSTITUTIONAL, FAMILY_NOTIFY, FAMILY_DRILL];

/// Is `statement` of an invocation family (by its header, unverified)?
#[must_use]
pub fn is_invocation(statement: &[u8]) -> bool {
    statement_parts(statement).is_some_and(|(h, _)| {
        h.get_int(-70002)
            .and_then(Value::as_text)
            .is_some_and(|f| InvokeKind::from_family(f).is_some())
    })
}

/// Is `statement` of the lifecycle family (by its header, unverified)?
#[must_use]
pub fn is_lifecycle(statement: &[u8]) -> bool {
    statement_parts(statement)
        .is_some_and(|(h, _)| h.get_int(-70002).and_then(Value::as_text) == Some(FAMILY_LIFECYCLE))
}

/// What [`put_invocation`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvocationOutcome {
    /// The invocation.
    pub invocation: InvocationRow,
    /// Was the statement new here.
    pub new: bool,
    /// Did it latch (a constitutional halt), by itself or beside others.
    pub latched: bool,
    /// v62.0.0 (wave GC4; CC 2.7.2, 2.7.3) — the statement is HELD and
    /// concludes nothing: an earlier invocation of the same accord carries
    /// its `invocation_id` or `nonce` (a replay). The fold reason is
    /// `accord_invocation_replayed` (`edition2::fold::why_held`). The
    /// ingest door answers `StatementOutcome::Pending` for it.
    pub held: bool,
}

/// The retryable error of a waiting reading, naming the first key the
/// roster does not hold, else the bundle it waits on.
fn waiting_error(w: &HaltWaiting) -> Error {
    let named = w.kids.first().map_or_else(
        || {
            w.bundles.first().map_or_else(
                || GENESIS_BUNDLE_TYP.to_owned(),
                |b| format!("{GENESIS_BUNDLE_TYP}:{}", hex::encode(b)),
            )
        },
        identity_ref,
    );
    Error::unknown_signer(&named, PLANE)
}

/// The terminal error of a refused reading: `iss_not_holder` by that name,
/// every other refusal `accord_invocation_invalid` with the reader's token.
fn refusal_error(r: &HaltRefusal) -> Error {
    match r {
        HaltRefusal::IssNotHolder => Error::malformed_row(
            PLANE,
            malformed_row::ISS_NOT_HOLDER,
            "the statement's key is an accord holder's, but its iss is not that holder \
             (CC 4.2.1.1)",
        ),
        other => Error::malformed_row(
            PLANE,
            malformed_row::ACCORD_INVOCATION_INVALID,
            format!("refused:{}", other.token()),
        ),
    }
}

/// v62.0.0 (wave GC4; CC 2.7.2 "one set, one answer") — one held
/// invocation statement of an accord, as the replay fold reads it.
#[derive(Debug, Clone)]
struct HeldInvocation {
    row: RowId,
    asserted_at: u64,
    valid_until: u64,
    invocation_id: String,
    nonce: Vec<u8>,
}

impl HeldInvocation {
    fn of(statement: &[u8]) -> Option<Self> {
        let (_, p) = statement_parts(statement)?;
        Some(Self {
            row: RowId::of_statement(statement)?,
            asserted_at: p.get_text("asserted_at").and_then(Value::as_u64)?,
            valid_until: p.get_text("valid_until").and_then(Value::as_u64)?,
            invocation_id: p
                .get_text("invocation_id")
                .and_then(Value::as_text)?
                .to_owned(),
            nonce: p.get_text("nonce").and_then(Value::as_bytes)?.to_vec(),
        })
    }

    /// The fold's order: `asserted_at`, then the row id.
    fn rank(&self) -> (u64, RowId) {
        (self.asserted_at, self.row)
    }

    /// Is `later` (ranked after `self`) a replay of `self`: the same
    /// `invocation_id` or `nonce`, asserted before `self`'s `valid_until`?
    fn replayed_by(&self, later: &Self) -> bool {
        (self.invocation_id == later.invocation_id || self.nonce == later.nonce)
            && later.asserted_at < self.valid_until
    }
}

/// v62.0.0 (wave GC4; CC 2.7.2, 2.7.3) — **the replay fold** over every held
/// invocation of one accord: in rank order, an invocation is a REPLAY when
/// it is [`HeldInvocation::replayed_by`] an earlier invocation that is not
/// itself a replay ("a replayed or second row changes nothing", CC 4.2.1.1:
/// it excludes nothing). A function of the held set: the same invocations
/// count whichever arrived first. Returns the replays, each with the row
/// that excludes it.
fn replay_fold(mut held: Vec<HeldInvocation>) -> BTreeMap<RowId, RowId> {
    held.sort_by_key(HeldInvocation::rank);
    held.dedup_by_key(|h| h.row);
    let mut counted: Vec<&HeldInvocation> = Vec::new();
    let mut replays = BTreeMap::new();
    for h in &held {
        match counted.iter().find(|c| c.replayed_by(h)) {
            Some(by) => {
                replays.insert(h.row, by.row);
            }
            None => counted.push(h),
        }
    }
    replays
}

/// What [`put_accord_row`] did: the invocation door's or the lifecycle
/// door's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccordRowOutcome {
    /// An invocation (`accord:invoke:*`).
    Invocation(InvocationOutcome),
    /// A lifecycle row (`accord:lifecycle:*`).
    Lifecycle(LifecycleOutcome),
}

/// v62.0.3 — **the accord row door a host calls**: route one admitted accord
/// statement by its family header to [`put_invocation`] or
/// [`put_lifecycle`]. Nothing here judges the statement: Verify's
/// reader does, inside the two doors. A statement of neither family is
/// refused: `accord_invocation_invalid`, `refused:family:not_an_accord_row`.
///
/// # Errors
/// As [`put_invocation`] and [`put_lifecycle`].
pub async fn put_accord_row<F>(dir: &F, bytes: &[u8]) -> Result<AccordRowOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    if is_invocation(bytes) {
        put_invocation(dir, bytes)
            .await
            .map(AccordRowOutcome::Invocation)
    } else if is_lifecycle(bytes) {
        put_lifecycle(dir, bytes)
            .await
            .map(AccordRowOutcome::Lifecycle)
    } else {
        Err(Error::malformed_row(
            PLANE,
            malformed_row::ACCORD_INVOCATION_INVALID,
            "refused:family:not_an_accord_row",
        ))
    }
}

/// v62.0.0 (CE-fix1) — **the invocation door's pure reading** under
/// `roster` (the holders of one bundle of the statement's accord): the statement
/// form, Verify's [`verify_invocation_row`], then the edition-2 door's
/// [`admit_row`](super::door::admit_row) under the roster's keys. No store,
/// no clock: what [`put_invocation_at`] reads before it keeps anything, and
/// what an offline ceremony checks a pre-signed halt against before sealing
/// it. The replay fold and the latch are the store's.
///
/// # Errors
/// `earlier_form_object`; a waiting reading as the retryable
/// `federation_attester_key_unknown`; `iss_not_holder`; every other refusal
/// `accord_invocation_invalid` with the reader's token; the door's own
/// refusals.
pub fn read_invocation(
    bytes: &[u8],
    roster: &HaltRoster,
) -> Result<(InvocationRow, AdmittedRow), Error> {
    super::door::require_statement_form(bytes)?;
    let inv = match verify_invocation_row(bytes, roster) {
        HaltReading::Valid(inv) => inv,
        HaltReading::Waiting(w) => return Err(waiting_error(&w)),
        HaltReading::Refused(r) => return Err(refusal_error(&r)),
    };
    // No holder check here: Verify's verify_invocation_row already requires
    // iss to be the bundle-placed holder key and author == iss (Verify
    // v23.3.1 edition2/accord_halt.rs:718 and :800), under this same roster.
    let admitted = super::door::admit_row(bytes, roster, None, SelectContext::default())?;
    Ok((inv, admitted))
}

/// v62.0.0 (CE-fix1; CC 4.2.1.1) — **what an invocation states**: the
/// closed member set Verify's reader takes (`author`, `accord_root`,
/// `invocation_id`, `nonce`, `asserted_at`, `valid_until`, and
/// `payload_digest` on a notify only). No `refs`: the reader's map is
/// closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvocationTerms {
    /// Which invocation (the row's family).
    pub kind: InvokeKind,
    /// The holder's identity-ref: `author`, `iss`.
    pub holder: String,
    /// The accord's `family_key_id`: `accord_root` and the CWT `sub`.
    pub accord_root: String,
    /// `invocation_id`.
    pub invocation_id: String,
    /// `nonce`, 32 bytes the signer chooses (the store's replay key).
    pub nonce: [u8; 32],
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// `valid_until`, POSIX ms, after `asserted_at`: it bounds the replay
    /// window only, never the halt's reach.
    pub valid_until_ms: u64,
    /// `payload_digest` (SHA-256), a notify's only.
    pub payload_digest: Option<super::Digest32>,
}

/// v62.0.0 (CE-fix1) — the payload of an invocation, in the deterministic
/// map order.
#[must_use]
pub fn invocation_payload(t: &InvocationTerms) -> Value {
    let text = |s: &str| Value::Text(s.to_owned());
    let mut m = vec![
        (text("author"), text(t.holder.as_str())),
        (text("accord_root"), text(t.accord_root.as_str())),
        (text("invocation_id"), text(t.invocation_id.as_str())),
        (text("nonce"), Value::Bytes(t.nonce.to_vec())),
        (text("asserted_at"), Value::Uint(t.asserted_at_ms)),
        (text("valid_until"), Value::Uint(t.valid_until_ms)),
    ];
    if let Some(d) = &t.payload_digest {
        m.push((
            text("payload_digest"),
            ciris_verify_core::edition2::hash_digest_value(d),
        ));
    }
    super::emit::sorted_map(m)
}

/// v62.0.0 (CE-fix1; CC 4.2.1.1) — **an invocation drafted for its holder
/// to sign** (a pre-signed, sealed halt included): row type `scores`, the
/// kind's family, `sub` the accord, `iss` and `author` the holder's
/// identity-ref, `kid` the thumbprint of the key the bundle in force places
/// for the holder (its own identity-ref's key until a recovery re-seats it).
/// The holder signs `Draft::sig_structure` with that composite key (both
/// halves); `Draft::assemble` is the statement.
///
/// # Errors
/// `edition2_payload_invalid`: a payload the door would refuse.
pub fn invocation_draft(
    t: &InvocationTerms,
    kid: &super::Digest32,
) -> Result<super::emit::Draft, Error> {
    super::emit::draft_row(
        kid,
        &t.holder,
        &t.accord_root,
        ACCORD_ROW_TYPE,
        t.kind.family(),
        &invocation_payload(t),
    )
    .map_err(|e| super::emit::produce_error("accord_invocation", e))
}

/// v63.6.0 (CIRISPersist#1377; CC 4.2.1.3) — **what a lifecycle row states**:
/// the closed member set Verify's reader takes, over one halt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleTerms {
    /// `Confirmed` (the halt stands past its fuse) or `Active` (the halt ends).
    pub kind: LifecycleKind,
    /// The accord's `family_key_id`: `accord_root` and the CWT `sub`.
    pub accord_root: String,
    /// The halt's row id (`refs.target`; [`HaltInForce::halt_row`]).
    pub halt: super::Digest32,
    /// The trust-root bundle IN FORCE (`refs.head`): the holders it seats are
    /// counted. One a later bundle replaced is refused
    /// ([`LIFECYCLE_HEAD_NOT_IN_FORCE`]): draft again over the new one.
    pub head: super::Digest32,
    /// `invocation_id`.
    pub invocation_id: String,
    /// `nonce`, 32 bytes the first signer chooses.
    pub nonce: [u8; 32],
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// `valid_until`, POSIX ms, after `asserted_at`.
    pub valid_until_ms: u64,
}

/// v63.6.0 (CIRISPersist#1377; CC 4.2.1.3) — **the confirmation or the end of a
/// halt, drafted for one holder to sign**. The row is COUNTED: a strict majority
/// of the holders sign this one payload, so it names no author, and a second
/// holder signs [`further_voice`](crate::ask::produce::further_voice) over the
/// first one's statement, never a draft of their own (another payload is another
/// row, and their voices do not add up). `kid` is the thumbprint of the key the
/// bundle in force places for `holder`.
///
/// Whether the row counts is the door's ([`put_lifecycle`]); this draft decides
/// nothing.
///
/// # Errors
/// `edition2_payload_invalid`: a payload the door would refuse;
/// `InvalidArgument` where `valid_until` is not after `asserted_at`.
pub fn lifecycle_draft(
    t: &LifecycleTerms,
    holder: &str,
    kid: &super::Digest32,
) -> Result<super::emit::Draft, Error> {
    if t.valid_until_ms <= t.asserted_at_ms {
        return Err(Error::InvalidArgument(
            "lifecycle_draft: `valid_until` is after `asserted_at`".into(),
        ));
    }
    let text = |s: &str| Value::Text(s.to_owned());
    let row_ref = ciris_verify_core::edition2::row_ref;
    let word = match t.kind {
        LifecycleKind::Confirmed => "confirmed",
        LifecycleKind::Active => "active",
    };
    let payload = super::emit::sorted_map(vec![
        (
            text("dimension"),
            text(&format!("accord:lifecycle:{word}:v1")),
        ),
        (text("accord_root"), text(&t.accord_root)),
        (text("invocation_id"), text(&t.invocation_id)),
        (text("nonce"), Value::Bytes(t.nonce.to_vec())),
        (text("asserted_at"), Value::Uint(t.asserted_at_ms)),
        (text("valid_until"), Value::Uint(t.valid_until_ms)),
        (
            text("refs"),
            super::emit::sorted_map(vec![
                (text("head"), row_ref(&t.head)),
                (text("target"), row_ref(&t.halt)),
            ]),
        ),
    ]);
    super::emit::draft_row(
        kid,
        holder,
        &t.accord_root,
        ACCORD_ROW_TYPE,
        FAMILY_LIFECYCLE,
        &payload,
    )
    .map_err(|e| super::emit::produce_error("accord_lifecycle", e))
}

/// v63.9.0 — **the invocation `bytes` states**, read under the bundles this node holds of its
/// accord: those in force first. The holders of an earlier one are asked for a halt alone: a
/// holder who moved their key twice still stops the agents under the first (CC 4.2.1.1), and
/// whether they do is the kernel's.
///
/// # Errors
/// As [`read_invocation`]; with no bundle of the accord held, the retryable
/// unknown-signer error naming the bundle.
async fn judge_invocation<F>(dir: &F, bytes: &[u8]) -> Result<(InvocationRow, AdmittedRow), Error>
where
    F: FederationDirectory + ?Sized,
{
    super::door::require_statement_form(bytes)?;
    let accord_root = named_accord_root(bytes).ok_or_else(|| malformed_member("accord_root"))?;
    let AccordLane { lane, valid, .. } =
        accord_lane(dir, &accord_root).await.map_err(root_error)?;
    let heads = lane.root().heads(&lane.reader).unwrap_or_default();
    let is_halt = statement_parts(bytes).is_some_and(|(h, _)| {
        h.get_int(-70002).and_then(Value::as_text) == Some(FAMILY_CONSTITUTIONAL)
    });
    let (tips, earlier): (Vec<_>, Vec<_>) = valid
        .iter()
        .partition(|p| heads.contains(&RowId(p.object_id)));
    // The first reading that finds a fault in the statement itself says it; else what it waits on.
    let mut fault: Option<Error> = None;
    let asked = tips
        .into_iter()
        .chain(earlier.into_iter().filter(|_| is_halt));
    for bundle in asked {
        match read_invocation(bytes, &HaltRoster::from_placement(bundle)) {
            Ok(read) => return Ok(read),
            Err(e) => {
                let waits = |e: &Error| matches!(e, Error::AttesterKeyUnknown { .. });
                if fault.as_ref().is_none_or(|f| waits(f) && !waits(&e)) {
                    fault = Some(e);
                }
            }
        }
    }
    Err(fault.unwrap_or_else(|| {
        Error::unknown_signer(&format!("{GENESIS_BUNDLE_TYP}:{accord_root}"), PLANE)
    }))
}

/// **The invocation store door.**
///
/// - a waiting reading is the retryable `federation_attester_key_unknown`,
///   naming the key or the bundle, and nothing is kept. So is a halt whose signer
///   holds no seat in force: it latches once a bundle in force seats that key;
/// - `iss_not_holder` is refused by that name; every other refusal is
///   `accord_invocation_invalid` with the reader's token;
/// - v62.0.0 (wave GC4; CC 2.7.2, 2.7.3) — a drill or a notify that collides
///   with an earlier-ranked one of its kind (the same `invocation_id` or
///   `nonce`, within that one's `valid_until`) is a replay: KEPT, concluding
///   nothing (`held`, fold reason `accord_invocation_replayed`), never refused.
///   Whichever arrives first, the same one counts. v63.8.0 — a constitutional
///   halt is no replay of anything;
/// - a valid invocation is kept in `ceg_statements`; a constitutional halt
///   latches (this module's header): ONE holder's statement, no count.
///
/// # Errors
/// As above; directory failures.
pub async fn put_invocation<F>(dir: &F, bytes: &[u8]) -> Result<InvocationOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    put_invocation_at(dir, bytes, FuseClock::Process).await
}

/// v62.0.0 (HALT-235) — [`put_invocation`] at an explicit fuse `reading`
/// (the witnesses' seam). The wall instant of receipt is the store's own
/// (`edition2_first_held_us`), and nothing decides on it.
///
/// # Errors
/// As [`put_invocation`].
pub(crate) async fn put_invocation_at<F>(
    dir: &F,
    bytes: &[u8],
    clock: impl Into<FuseClock>,
) -> Result<InvocationOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    let clock = clock.into();
    let (inv, admitted) = judge_invocation(dir, bytes).await?;
    let accord_root = admitted.sub.as_str();
    if inv.kind() == InvokeKind::Constitutional {
        let held = AccordHalts::held(dir, accord_root, Some(bytes), None).await?;
        if !held.is_some_and(|h| h.takes(&RowId(*inv.row_id()))) {
            let key = super::ingest::statement_kid(bytes).map(|k| identity_ref(&k));
            return Err(Error::unknown_signer(&key.unwrap_or_default(), PLANE));
        }
    }
    // v62.0.3 — has THIS door judged the row before? The statement door
    // (`ask::admit`) may have kept the bytes first (a replicated arrival), so
    // "new to the store" is not "new to the halt": the door records its
    // judgement of a constitutional halt below, and only a row it has never
    // judged is a fresh receipt. A re-put of a judged halt (latched, lapsed
    // or second) latches nothing and never restarts a fuse.
    let judged = dir.fold_state(&RowId(*inv.row_id())).await?.is_some();
    let new = dir.put_edition2_statement(&admitted).await?;
    // v62.0.0 (wave GC4; CC 2.7.2, 2.7.3) — the replay fold over every held
    // invocation of the accord, this one included (it is kept first: a
    // replay is held, never refused). Each row whose standing changed is
    // recorded: a replay held `accord_invocation_replayed`, a row no longer a
    // replay cleared.
    let mut held = Vec::new();
    let mut family_of: BTreeMap<RowId, &'static str> = BTreeMap::new();
    for family in INVOCATION_FAMILIES {
        for st in dir.edition2_statements_about(family, accord_root).await? {
            if let Some(h) = HeldInvocation::of(&st) {
                family_of.insert(h.row, family);
                held.push(h);
            }
        }
    }
    let own = RowId(*inv.row_id());
    if let std::collections::btree_map::Entry::Vacant(e) = family_of.entry(own) {
        // The store lists what it holds; this one was just kept.
        if let Some(f) = INVOCATION_FAMILIES
            .iter()
            .copied()
            .find(|f| *f == admitted.family)
        {
            if let Some(h) = HeldInvocation::of(bytes) {
                e.insert(f);
                held.push(h);
            }
        }
    }
    // A drill repeats a drill, and a notify a notify. A constitutional halt
    // repeats nothing: each is a halt of its own (CC 4.2.1.1).
    let mut replays = BTreeMap::new();
    for kind in [FAMILY_NOTIFY, FAMILY_DRILL] {
        let of_kind = |h: &&HeldInvocation| family_of.get(&h.row) == Some(&kind);
        replays.extend(replay_fold(held.iter().filter(of_kind).cloned().collect()));
    }
    for (row, family) in &family_of {
        let held_as_replay = |h: super::fold::HeldReason| {
            h.reason == super::fold::reason::ACCORD_INVOCATION_REPLAYED
        };
        let was_held = super::fold::why_held(dir, row)
            .await?
            .is_some_and(held_as_replay);
        match replays.get(row) {
            Some(by) if !was_held || *row == own => {
                record_replay(
                    dir,
                    *row,
                    family,
                    format!(
                        "{}: invocation row {} repeats the invocation_id or nonce of the \
                         earlier invocation row {} of {accord_root}, within its valid_until \
                         (CC 4.2.1.1)",
                        malformed_row::ACCORD_INVOCATION_REPLAYED,
                        row.hex(),
                        by.hex(),
                    ),
                )
                .await?;
            }
            None if was_held => {
                super::fold::record(
                    dir,
                    *row,
                    family,
                    super::ingest::INGEST_TIER,
                    None,
                    std::iter::once(super::fold::Dep::Row(*row).read_key()).collect(),
                )
                .await?;
            }
            _ => {}
        }
    }
    let replay = replays.contains_key(&own);
    if inv.kind() == InvokeKind::Constitutional && !judged {
        super::fold::record(
            dir,
            own,
            admitted.family.as_str(),
            super::ingest::INGEST_TIER,
            None,
            std::iter::once(super::fold::Dep::Row(own).read_key()).collect(),
        )
        .await?;
    }
    // Every held halt this node has no note of latches, this one among them: each by itself,
    // whether or not another stands (CC 4.2.1.1).
    let known = |h: &Option<AccordHalts>| h.as_ref().is_some_and(|h| h.notes.of(&own).is_some());
    let before = AccordHalts::held(dir, accord_root, None, None).await?;
    let after = settle(dir, accord_root, clock, None).await?;
    let latched = inv.kind() == InvokeKind::Constitutional
        && !known(&before)
        && after.is_some_and(|h| h.standing().iter().any(|(id, _)| *id == own));
    Ok(InvocationOutcome {
        invocation: inv,
        new,
        latched,
        held: replay,
    })
}

/// v62.0.0 (wave GC4) — record an invocation row as a replay: held,
/// concluding nothing, reason `accord_invocation_replayed`. It reads only
/// its own row: the replay fold is re-run by [`put_invocation`] for every
/// invocation of the accord that arrives (it is not a re-fold of
/// `edition2::fold`, whose door tail does not re-enter the halt plane).
async fn record_replay<F>(dir: &F, row: RowId, family: &str, detail: String) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    super::fold::record(
        dir,
        row,
        family,
        super::ingest::INGEST_TIER,
        Some((
            super::fold::reason::ACCORD_INVOCATION_REPLAYED.to_owned(),
            detail,
        )),
        std::iter::once(super::fold::Dep::Row(row).read_key()).collect(),
    )
    .await
}

// ------------------------------------------------------------------ the latch

/// v62.0.0 (C2-fix; HALT-235) — the halt in force for an accord
/// ([`halt_in_force`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaltInForce {
    /// The active halt's id as the table keeps it (the halt's row id, hex).
    pub halt_id: String,
    /// The halt's row id; `None` for an id that is not one (a halt of the
    /// earlier form, which no edition-2 row confirms or ends).
    pub halt_row: Option<RowId>,
    /// When THIS node received it, on its wall clock: a REPORT. Nothing
    /// decides on it (the fuse is the latch's counted elapsed time).
    pub received_at: DateTime<Utc>,
    /// Confirmed by a counted `confirmed` row before its fuse ran.
    pub confirmed: bool,
    /// v62.0.0 (HALT-235) — the fuse time a lone halt has left, in
    /// milliseconds of counted (monotonic) time; `None` once confirmed, and for
    /// an earlier-form halt or one that cannot be read here (which never
    /// lapses).
    pub remaining_ms: Option<u64>,
    /// v62.0.0 (HALT-235) — what this node has written down of the accord's
    /// halts, at the reading this answer was made at (`None` for an earlier-form
    /// halt or one that cannot be read here). The door stores it. v63.9.0 — it
    /// is [`HaltNotes`], no longer CIRISVerify's latch.
    pub latch: Option<HaltNotes>,
    /// v63.8.0 — every halt that stands, by row id, in the order this node
    /// latched them; `halt_row` is the first. The node is paused while any
    /// stands, and `remaining_ms` is the time until none does.
    pub standing: Vec<RowId>,
}

/// v62.0.0 (HALT-235; CIRISVerify 23.5.0) — **one reading of this node's
/// fuse clock**: the host clock seam's monotonic reading, under a boot
/// identity drawn once per process. Persist's node profile carries no
/// verify-core `host` tier (`FuseMeter`), so every process start is a new
/// boot, and nothing is counted across a restart, which only ever extends a
/// halt (it runs long, never short). A wall-clock change moves nothing here.
#[must_use]
pub fn halt_reading() -> MonotonicReading {
    use std::sync::OnceLock;
    static BOOT: OnceLock<[u8; 16]> = OnceLock::new();
    let boot = *BOOT.get_or_init(|| {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(b"ciris.persist.fuse-boot.v1");
        h.update(
            crate::host::clock::now()
                .timestamp_nanos_opt()
                .unwrap_or_default()
                .to_le_bytes(),
        );
        h.update(
            crate::host::clock::current()
                .monotonic()
                .as_nanos()
                .to_le_bytes(),
        );
        let d = h.finalize();
        let mut b = [0u8; 16];
        b.copy_from_slice(&d[..16]);
        b
    });
    MonotonicReading {
        monotonic_ms: u64::try_from(crate::host::clock::current().monotonic().as_millis())
            .unwrap_or(u64::MAX),
        boot,
    }
}

/// What a fuse is counted on: this process's clock, read once the record has been (or a slow
/// read would count twice what another process counted meanwhile), or one reading (the
/// witnesses' seam).
#[derive(Clone, Copy, Debug)]
pub(crate) enum FuseClock {
    /// [`halt_reading`], when it is asked.
    Process,
    /// This reading.
    At(MonotonicReading),
}

impl FuseClock {
    fn now(self) -> MonotonicReading {
        match self {
            Self::Process => halt_reading(),
            Self::At(reading) => reading,
        }
    }
}

impl From<MonotonicReading> for FuseClock {
    fn from(reading: MonotonicReading) -> Self {
        Self::At(reading)
    }
}

fn row_id_of_hex(s: &str) -> Option<RowId> {
    hex::decode(s)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .map(RowId)
}

/// The leaf of a lifecycle statement's `dimension`
/// (`accord:lifecycle:{kind}:vN`), unverified: read only from rows this door
/// counted.
fn lifecycle_leaf(statement: &[u8]) -> Option<String> {
    let (_, p) = statement_parts(statement)?;
    let d = p.get_text("dimension").and_then(Value::as_text)?;
    d.strip_prefix("accord:lifecycle:")
        .and_then(|rest| rest.split(':').next())
        .map(str::to_owned)
}

/// Is there a counted lifecycle row of `kind` naming `halt` as its target,
/// concluded by this door (its fold state clear)?
async fn concluded_lifecycle<F>(dir: &F, halt: &RowId, kind: LifecycleKind) -> Result<bool, Error>
where
    F: FederationDirectory + ?Sized,
{
    for row in dir.edition2_rows_naming(halt, "target").await? {
        let Some(state) = dir.fold_state(&row).await? else {
            continue;
        };
        // v62.0.3 — the kernel's verdict (`verdict::row_state`) reads the
        // seat lane and answers nothing for an accord lifecycle row, so the
        // conclusion is THIS door's own record: `put_lifecycle` records a
        // counted row's fold state with no hold ([`super::fold::record`]),
        // and a short row is recorded held `count_short`
        // ([`super::fold::record_pending`]). A row with a hold concludes
        // nothing.
        if state.family != FAMILY_LIFECYCLE || dir.fold_held(&row).await?.is_some() {
            continue;
        }
        let voices = dir.edition2_voices(&row).await?;
        if voices
            .first()
            .and_then(|v| lifecycle_leaf(v))
            .is_some_and(|leaf| leaf == kind.as_str())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What this node holds of `accord_root`'s halts, brought up to `clock`, with the count of
/// the lifecycle row `asked`.
async fn read<F>(
    dir: &F,
    accord_root: &str,
    clock: FuseClock,
    asked: Option<&RowId>,
) -> Result<Option<AccordHalts>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let mut held = AccordHalts::held(dir, accord_root, None, asked).await?;
    if let Some(h) = &mut held {
        h.settle(clock.now());
    }
    Ok(held)
}

/// [`read`], and store what is written down: every door that judges an accord
/// row keeps the time counted so far (HALT-235).
async fn settle<F>(
    dir: &F,
    accord_root: &str,
    clock: FuseClock,
    asked: Option<&RowId>,
) -> Result<Option<AccordHalts>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let held = read(dir, accord_root, clock, asked).await?;
    if let Some(h) = &held {
        store(dir, accord_root, h).await?;
    }
    Ok(held)
}

/// v63.9.0 (CC 4.2.1.1) — **count the time, and write down what stands**, at a door that keeps
/// an accord row or a bundle: before it does, and once more when it has. The Kernel's answers
/// are to be stored "before anything else is admitted". A confirmation that comes when the
/// fuse has run is then not counted at the time somebody last asked; and a halt has latched
/// before a later bundle replaces its holder, or the holder revokes their key. Its type is
/// erased: the doors that ask it are asked by its own readings' futures.
pub(crate) fn settle_halts<'a, F>(
    dir: &'a F,
    accord_root: &'a str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'a>>
where
    F: FederationDirectory + ?Sized,
{
    Box::pin(async move {
        settle(dir, accord_root, FuseClock::Process, None).await?;
        Ok(())
    })
}

/// The accord whose halts the row `statement` can change: a halt, or a row that confirms or
/// resumes one.
pub(crate) fn halts_it_is_about(statement: &[u8]) -> Option<String> {
    let (header, _) = statement_parts(statement)?;
    let family = header.get_int(-70002).and_then(Value::as_text)?;
    [FAMILY_LIFECYCLE, FAMILY_CONSTITUTIONAL]
        .contains(&family)
        .then(|| named_accord_root(statement))?
}

/// v62.0.0 (C2-fix, ceremony gap 8; HALT-235) — **the halt in force** for
/// `accord_root`: the first that stands of those this node holds, unless it is a
/// lone halt whose fuse has run (its COUNTED elapsed time, on this node's
/// monotonic fuse clock; never the wall clock) or a counted `active` row has
/// ended it. A read. It stores only what it found and nobody had written down: a
/// held halt that had not latched is counted from here, one whose fuse has run
/// has lapsed for good, and the time counted, every ten seconds. Where it cannot
/// store that (a full disk), it answers all the same and says so in the log.
///
/// `now` is the wall clock and decides NOTHING.
///
/// # Errors
/// Directory read failures.
pub async fn halt_in_force<F>(
    dir: &F,
    accord_root: &str,
    now: DateTime<Utc>,
) -> Result<Option<HaltInForce>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let _ = now;
    halt_in_force_at(dir, accord_root, FuseClock::Process).await
}

/// v62.0.0 (HALT-235) — [`halt_in_force`] at an explicit fuse `reading`
/// (the witnesses' seam).
///
/// # Errors
/// Directory read failures.
pub(crate) async fn halt_in_force_at<F>(
    dir: &F,
    accord_root: &str,
    clock: impl Into<FuseClock>,
) -> Result<Option<HaltInForce>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let held = read(dir, accord_root, clock.into(), None).await?;
    if let Some(h) = held.as_ref().filter(|h| h.wrote) {
        // What was read is the answer, also where it cannot be written down: a full disk
        // must not turn a halt into "not known". The time counted is then not kept, so
        // after a restart the halt lasts longer, never shorter.
        if let Err(e) = store(dir, accord_root, h).await {
            tracing::error!(
                accord_root,
                error = %e,
                "the accord's halt is read, and what was counted of it cannot be stored"
            );
        }
    }
    in_force_of(dir, accord_root, held).await
}

/// Whether the halt the table names, `active`, is one the notes cannot speak
/// of: a halt of the earlier form, or one whose row cannot be read here. No
/// edition-2 row confirms, ends or lapses it, so it stays as it stands (never
/// un-halted), unless this door counted a resumption of it.
async fn stands_unread<F>(
    dir: &F,
    active: &crate::federation::types::ActiveHalt,
    notes: Option<&HaltNotes>,
) -> Result<bool, Error>
where
    F: FederationDirectory + ?Sized,
{
    let Some(row) = row_id_of_hex(&active.active_halt_id) else {
        return Ok(true);
    };
    Ok(notes.is_none_or(|n| n.of(&row).is_none())
        && !concluded_lifecycle(dir, &row, LifecycleKind::Active).await?)
}

/// What `held` says is in force, or a halt the table names that it cannot speak
/// of ([`stands_unread`]).
async fn in_force_of<F>(
    dir: &F,
    accord_root: &str,
    held: Option<AccordHalts>,
) -> Result<Option<HaltInForce>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let active = dir.get_active_halt(accord_root).await?;
    if let Some(a) = &active {
        if stands_unread(dir, a, held.as_ref().map(|h| &h.notes)).await? {
            let halt_row = row_id_of_hex(&a.active_halt_id);
            let confirmed = match &halt_row {
                Some(h) => concluded_lifecycle(dir, h, LifecycleKind::Confirmed).await?,
                None => false,
            };
            return Ok(Some(HaltInForce {
                halt_id: a.active_halt_id.clone(),
                standing: halt_row.into_iter().collect(),
                halt_row,
                received_at: a.set_at,
                confirmed,
                remaining_ms: None,
                latch: None,
            }));
        }
    }
    let Some(held) = held else {
        return Ok(None);
    };
    let standing = held.standing();
    let Some((first, left)) = standing.first().copied() else {
        return Ok(None);
    };
    let halt_id = first.hex();
    let set_at = active
        .filter(|a| a.active_halt_id == halt_id)
        .map(|a| a.set_at);
    let received = held.notes.of(&first).and_then(|n| n.received_ms);
    let received = received
        .and_then(|ms| i64::try_from(ms).ok())
        .and_then(DateTime::from_timestamp_millis);
    // The node is paused until the last of them has lapsed; a confirmed one has no end but a
    // resumption.
    let lefts: Option<Vec<u64>> = standing.iter().map(|(_, left)| *left).collect();
    Ok(Some(HaltInForce {
        halt_id,
        halt_row: Some(first),
        received_at: set_at.or(received).unwrap_or_else(crate::host::clock::now),
        confirmed: left.is_none(),
        remaining_ms: lefts.and_then(|l| l.into_iter().max()),
        latch: Some(held.notes),
        standing: standing.into_iter().map(|(id, _)| id).collect(),
    }))
}

/// v62.0.0 (HALT-235) — store what this node has written down ([`HaltNotes`] as
/// JSON). v63.8.0 — also while no halt stands: it says which halts this node has
/// had. The row names the first halt that stands, or none. One the notes cannot
/// speak of ([`stands_unread`]) stays named, unless its row is held after all.
async fn store<F>(dir: &F, accord_root: &str, held: &AccordHalts) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    // v63.11.0 (CC 4.2.1.1) — and, before the latch says so, by the record of its own row each
    // halt that latched, and each confirmation or resumption that was counted. Where the latch is
    // lost, or cannot be read, that says what this node had found, whoever holds a seat by then
    // ([`AccordHalts::held`]). The accord's own doors write it ([`put_invocation`],
    // [`put_lifecycle`]); the statement door did not.
    let latched = held.notes.latched.iter().map(|l| l.halt);
    let latched = latched.map(|row| (row, FAMILY_CONSTITUTIONAL));
    let counted = held.notes.counted.keys();
    let counted = counted.map(|row| (*row, FAMILY_LIFECYCLE));
    for (NotedRow(row), family) in latched.chain(counted) {
        // The latch is what halts, so it is written whatever becomes of this. The next write of
        // it tries the record again.
        if let Err(e) = record_judged(dir, row, family).await {
            tracing::error!(
                accord_root,
                row = %row.hex(),
                error = %e,
                "what was judged of an accord's row cannot be recorded; the latch has it"
            );
        }
    }
    let mut named = held.standing().first().map(|(id, _)| id.hex());
    if let Some(a) = dir.get_active_halt(accord_root).await? {
        let held_row = match row_id_of_hex(&a.active_halt_id) {
            Some(h) => !dir.edition2_voices(&h).await?.is_empty(),
            None => false,
        };
        if !held_row && stands_unread(dir, &a, Some(&held.notes)).await? {
            named = Some(a.active_halt_id);
        }
    }
    let stored = dir.get_halt_latch(accord_root).await?;
    let json = serde_json::to_string(&held.to_store(stored.as_deref()))
        .map_err(|e| Error::Backend(format!("halt notes: serialize: {e}")))?;
    dir.set_active_halt(accord_root, &named.unwrap_or_default(), Some(&json))
        .await
}

/// Record that this node judged a row of `family`, if its own record does not say so yet and the
/// row is held.
async fn record_judged<F>(dir: &F, row: RowId, family: &str) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    let is_written = match dir.fold_state(&row).await? {
        Some(_) => family == FAMILY_CONSTITUTIONAL || dir.fold_held(&row).await?.is_none(),
        None => false,
    };
    if is_written || dir.edition2_voices(&row).await?.is_empty() {
        return Ok(());
    }
    super::fold::record(
        dir,
        row,
        family,
        super::ingest::INGEST_TIER,
        None,
        std::iter::once(super::fold::Dep::Row(row).read_key()).collect(),
    )
    .await
}

/// v62.0.0 (HALT-235) — **checkpoint the accord's fuse now** (the periodic
/// store a host's tick drives): count the time to this node's reading and store
/// it; clear a halt whose fuse has run. Without a tick every read of
/// [`halt_in_force`] counts it all the same, and stores it every ten seconds, so a
/// restart costs at most that. The fuse runs long, never short. The halt in force.
///
/// # Errors
/// Directory failures.
pub async fn checkpoint_fuse<F>(dir: &F, accord_root: &str) -> Result<Option<HaltInForce>, Error>
where
    F: FederationDirectory + ?Sized,
{
    checkpoint_fuse_at(dir, accord_root, FuseClock::Process).await
}

/// [`checkpoint_fuse`] at an explicit fuse `reading` (the witnesses' seam).
///
/// # Errors
/// As [`checkpoint_fuse`].
pub(crate) async fn checkpoint_fuse_at<F>(
    dir: &F,
    accord_root: &str,
    clock: impl Into<FuseClock>,
) -> Result<Option<HaltInForce>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let held = settle(dir, accord_root, clock.into(), None).await?;
    in_force_of(dir, accord_root, held).await
}

/// What [`put_lifecycle`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleOutcome {
    /// The voice is kept; the row's voices are short of a strict majority
    /// (held `count_short`).
    Pending {
        /// The lifecycle row.
        row_id: RowId,
        /// Was the statement new.
        new: bool,
    },
    /// The row is counted and changed the latch.
    Applied {
        /// The lifecycle row.
        row_id: RowId,
        /// Was the statement new.
        new: bool,
        /// `Confirmed` or `Active` (resumed).
        kind: LifecycleKind,
    },
    /// The row is counted and changed nothing: it names no halt in force
    /// (another halt, one that lapsed, or none).
    Unchanged {
        /// The lifecycle row.
        row_id: RowId,
        /// Was the statement new.
        new: bool,
    },
}

impl LifecycleOutcome {
    /// The lifecycle row.
    #[must_use]
    pub fn row_id(&self) -> RowId {
        match self {
            Self::Pending { row_id, .. }
            | Self::Applied { row_id, .. }
            | Self::Unchanged { row_id, .. } => *row_id,
        }
    }

    /// Was the statement new.
    #[must_use]
    pub fn is_new(&self) -> bool {
        match self {
            Self::Pending { new, .. } | Self::Applied { new, .. } | Self::Unchanged { new, .. } => {
                *new
            }
        }
    }
}

fn malformed_member(member: &str) -> Error {
    Error::malformed_row(
        PLANE,
        malformed_row::ACCORD_INVOCATION_INVALID,
        format!("refused:member:{member}"),
    )
}

/// v62.0.0 (C2-fix, ceremony gap 8; CC 4.2.1.1, CC 4.2.1.3) — **the
/// lifecycle store door**:
///
/// - the bundle `refs.head` names must be a held Valid bundle, else the
///   statement WAITS on it (retryable `federation_attester_key_unknown`
///   naming `ceg-genesis-bundle/2:<id>`). v62.0.0 (HL-fix1) — it must be a
///   bundle IN FORCE: a held bundle a later one superseded is refused by name
///   ([`LIFECYCLE_HEAD_NOT_IN_FORCE`], under `accord_invocation_invalid`),
///   nothing kept, and its voices count nothing: the holders sign again over the
///   one in force. The halt `refs.target` names must be held and verify under a
///   held bundle, else it waits on that row;
/// - the statement alone is read by [`verify_lifecycle_row`] under that
///   bundle's roster: a key the roster does not hold WAITS; `iss_not_holder`
///   is refused by name; every other statement fault is
///   `accord_invocation_invalid` with the reader's token. Nothing of a
///   refused or waiting statement is kept;
/// - a valid voice is kept (`ceg_statements`), and the kernel counts the row's
///   held voices, at every bundle in force: short of a strict majority of one it is held
///   `count_short` ([`LifecycleOutcome::Pending`]). A row that confirmed the halt
///   in force, and every counted resumption, concludes; a confirmation that
///   changed nothing is not concluded.
///
/// # Errors
/// As above; directory failures.
pub async fn put_lifecycle<F>(dir: &F, bytes: &[u8]) -> Result<LifecycleOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    put_lifecycle_at(dir, bytes, FuseClock::Process).await
}

/// v62.0.0 (HALT-235) — [`put_lifecycle`] at an explicit fuse `reading` (the
/// witnesses' seam).
///
/// # Errors
/// As [`put_lifecycle`].
pub(crate) async fn put_lifecycle_at<F>(
    dir: &F,
    bytes: &[u8],
    clock: impl Into<FuseClock>,
) -> Result<LifecycleOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    super::door::require_statement_form(bytes)?;
    let head = named_head(bytes).ok_or_else(|| malformed_member("head"))?;
    let target = statement_parts(bytes)
        .and_then(|(_, p)| super::names::names_of(&p).ok())
        .and_then(|n| super::names::single(&n, "target"))
        .ok_or_else(|| malformed_member("target"))?;
    let accord_root = named_accord_root(bytes).ok_or_else(|| malformed_member("accord_root"))?;
    let clock = clock.into();
    let AccordLane {
        lane,
        valid,
        provisional,
    } = accord_lane(dir, &accord_root).await.map_err(root_error)?;
    let Some(bundle) = valid.iter().find(|p| p.object_id == head) else {
        return Err(Error::unknown_signer(
            &format!("{GENESIS_BUNDLE_TYP}:{}", hex::encode(head)),
            PLANE,
        ));
    };
    // v62.0.0 (HL-fix1, SECURITY; CC 4.2.1.3 "against the bundle in force") — a refusal,
    // nothing kept: the holders sign again over the one in force. (Where a rival of the
    // later bundle takes both out of force, the earlier one is in force again, and a voice
    // over it is taken when it is offered again.)
    let heads = lane.root().heads(&lane.reader);
    let superseded = heads.is_some_and(|h| !h.contains(&RowId(head)));
    if superseded && provisional {
        // Which bundles are in force here cannot be told yet: it is offered again.
        return Err(Error::unknown_signer(
            &format!("{GENESIS_BUNDLE_TYP}:{}", hex::encode(head)),
            PLANE,
        ));
    }
    if superseded {
        return Err(Error::malformed_row(
            PLANE,
            malformed_row::ACCORD_INVOCATION_INVALID,
            format!(
                "{LIFECYCLE_HEAD_NOT_IN_FORCE}: `refs.head` names bundle {}, which a later \
                 held bundle superseded; a lifecycle row is counted against the bundle in \
                 force (CC 4.2.1.3)",
                hex::encode(head)
            ),
        ));
    }
    let wait_on_halt = || Error::unknown_signer(&format!("row:{}", target.hex()), PLANE);
    let halt = dir.edition2_voices(&target).await?.into_iter().next();
    let halt = halt.and_then(|st| a_holders_halt(&st, &valid));
    let halt = halt.ok_or_else(wait_on_halt)?;
    let roster = HaltRoster::from_placement(bundle);
    // The statement alone: a voice, a wait, or a refusal.
    match verify_lifecycle_row(&[bytes.to_vec()], &roster, &halt) {
        HaltReading::Valid(_) => {}
        HaltReading::Refused(HaltRefusal::CountUnmet { have, .. }) if have >= 1 => {}
        HaltReading::Refused(HaltRefusal::CountUnmet { .. }) => {
            // No voice counted and nothing refused: its key is one the
            // roster does not hold (CC 4.2.1.1: it waits, never refused).
            let named = super::ingest::statement_kid(bytes)
                .map_or_else(|| format!("row:{}", target.hex()), |k| identity_ref(&k));
            return Err(Error::unknown_signer(&named, PLANE));
        }
        HaltReading::Waiting(w) => return Err(waiting_error(&w)),
        HaltReading::Refused(r) => return Err(refusal_error(&r)),
    }
    let admitted: AdmittedRow =
        super::door::admit_row(bytes, &roster, None, SelectContext::default())?;
    let row_id = admitted.row_id;
    // How the halt stands without this voice, at the time counted now.
    let of_target = |h: Option<&AccordHalts>| {
        let standing = h.map(AccordHalts::standing).unwrap_or_default();
        standing.into_iter().find(|(id, _)| *id == target)
    };
    let before = settle(dir, &accord_root, clock, Some(&row_id)).await?;
    let before = of_target(before.as_ref());
    let new = dir.put_edition2_statement(&admitted).await?;
    let after = settle(dir, &accord_root, clock, Some(&row_id)).await?;
    let reads_target = std::iter::once(super::fold::Dep::Row(target).read_key()).collect();
    if !after.as_ref().is_some_and(|h| h.is_counted(&row_id)) {
        let why = after.as_ref().and_then(AccordHalts::why_not_counted);
        super::fold::record_pending(
            dir,
            row_id,
            FAMILY_LIFECYCLE,
            super::ingest::INGEST_TIER,
            why.map(|why| (super::fold::reason::COUNT_SHORT.to_owned(), why.to_owned())),
            reads_target,
        )
        .await?;
        return Ok(LifecycleOutcome::Pending { row_id, new });
    }
    let after = of_target(after.as_ref());
    let kind = match lifecycle_leaf(bytes) {
        Some(leaf) if leaf == LifecycleKind::Active.as_str() => LifecycleKind::Active,
        _ => LifecycleKind::Confirmed,
    };
    let applied = before != after;
    // A counted resumption is remembered whether or not it ended a halt in
    // force: a late halt it names never fires.
    if applied || kind == LifecycleKind::Active {
        super::fold::record(
            dir,
            row_id,
            FAMILY_LIFECYCLE,
            super::ingest::INGEST_TIER,
            None,
            reads_target,
        )
        .await?;
    }
    Ok(if applied {
        LifecycleOutcome::Applied { row_id, new, kind }
    } else {
        LifecycleOutcome::Unchanged { row_id, new }
    })
}
