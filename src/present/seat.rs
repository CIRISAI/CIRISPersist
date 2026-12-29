//! `seat::SeatRow` for [`PRow`] (`WIRE_MAP.md` sections 6.1 and 7.2). Lane SEAT.
//!
//! [`derive`] reads ONE row (its raw fields, its payload, its refs, its
//! voices) and fills [`SeatFacts`]; the trait methods only read the facts.
//! Whatever the wire map marks as coming from elsewhere (a **T** table cell, a
//! **D** over other rows, a group id's founding row, the 0.5.0 bridge's
//! withdrawal targets) is an input the caller supplies in [`SeatCtx`]; this
//! file computes none of it and states no rule.
//!
//! The election's opening family `ballot:moderator_opening` is named by the
//! Constitution (2026-11-29) and is not in the registry at bd4337d; the close
//! is shut at the door until the registry carries it. The mapping below is
//! built now and stays unreachable until then. The acts table
//! (`governance_policy_acts.tsv`) had the row `election_open  moderate
//! community  election_open  fixed` until CC pre17 removed it (v62.0.5), so
//! the opening has no act rule in the vendored tables. The mapping below
//! still names the word `election_open`; with the close shut at the door it
//! stays unreachable.
//!
//! A row the crate would need as SEVERAL crate rows sharing one id (a `scope[]`
//! of several duty tokens; an `act:ack` naming several acts) is NOT readable:
//! the crate's seat lane keeps only the first copy of an id (KERNEL ANSWERS
//! section 31 items 6 and 7, gaps for Kernel 0.5.3). [`derive`] refuses such a
//! row with [`SeatPresentError::SplitNotReadable`]; the caller decides (the
//! answer layer answers Undecided). A resignation over several roster tips is
//! ONE row (section 31 item 4), not a split.

use super::k5::cut::CutSpec;
use super::k5::key_end::KeyView;
use super::k5::root::RootView;
use super::k5::seat::{
    self as kseat, Conf, ElectionId, Fact, LoneWindow, MachineKind, Obj, SeatCut, SeatKind,
};
use super::{Id, Key, PRow, Word};
use crate::federation::edition2::emit::is_of_target_family;
use crate::federation::edition2::names::{Name, RowId};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use std::collections::BTreeSet;

// ---------------------------------------------------------------------------
// Wire spellings used here. Each is a family prefix of the registry, a leaf, a
// scope word or a payload member the wire map names (WIRE_MAP.md 2, 6.1, 7.2).
// ---------------------------------------------------------------------------

const P_ROSTER: &str = "group:roster";
const P_MEMBERSHIP: &str = "membership:{stage}";
const P_DELEGATES: &str = "self:delegates_to";
const P_OWNERSHIP: &str = "ownership:{relation}:{target_kind}:{version}";
const P_KEY_RECORD: &str = "key:record";
const P_KEY_REVOCATION: &str = "key:revocation";
const P_OCCURRENCE: &str = "identity:occurrence";
const P_OCCURRENCE_REVOCATION: &str = "identity:occurrence_revocation";
const P_ACK: &str = "act:ack";
const P_BALLOT: &str = "ballot:moderator";
const P_BALLOT_ACCEPTANCE: &str = "ballot:moderator_acceptance";
const P_BALLOT_DECLINE: &str = "ballot:moderator_decline";
const P_DUTY_END: &str = "duty_seat:end";
const P_WINDOW: &str = "window:{state}";
const P_QUARANTINE: &str = "quarantine:{state}";
const P_SLASHING: &str = "slashing:{outcome}";
const P_TAKEDOWN: &str = "takedown_notice:{basis}";
const P_RECONSIDERATION: &str = "reconsideration:{grounds}";
const P_CONTENT_CLASS: &str = "content_class:{class}";
const P_MODERATION_BALLOT: &str = "ballot:moderation_action";
const P_OBJECTION: &str = "objection:{state}";
const P_CONFIG: &str = "config:{scope}";
/// The cohort a self-roster vote states.
const COHORT_SELF: &str = "self";

const ROLE_HEAD: &str = "head";
const ROLE_FURTHER_HEADS: &str = "further_heads";
const ROLE_ANSWERS: &str = "answers";
const ROLE_TARGET: &str = "target";
const ROLE_ACK: &str = "also:ack";
const ROLE_CITES: &str = "also:cites";
const ROLE_UNDER: &str = "also:under";
const ROLE_STANDS_ON: &str = "also:stands_on";

const SCOPE_MEMBER: &str = "member";
const SCOPE_AGENT: &str = "agent";
const SCOPE_FOUNDER: &str = "founder";
const SCOPE_RECORD: &str = "record";
const SCOPE_OWNER: &str = "owner";
const SCOPE_REGISTERED: &str = "registered";
const SCOPE_SELF: &str = "self";
const SCOPE_KEY: &str = "key";
const SCOPE_MODERATE: &str = "moderate";
/// Whether `word` can name a duty of a room: no scope the seat lane reads as something else,
/// and no capability (CC 4.5.13: "an `infra:*` name in it declares no duty").
pub(crate) fn is_a_duty(word: &str) -> bool {
    !word.is_empty() && !NO_DUTY.contains(&word) && !word.starts_with("infra:")
}

/// The scopes the seat lane reads that are no duty of a room.
const NO_DUTY: [&str; 12] = [
    SCOPE_MEMBER,
    SCOPE_AGENT,
    SCOPE_FOUNDER,
    SCOPE_RECORD,
    SCOPE_OWNER,
    SCOPE_REGISTERED,
    SCOPE_SELF,
    SCOPE_KEY,
    "act",
    "duty",
    "license",
    "node",
];
const SUB_DELEGATION: &str = "sub_delegation";
const POLICY_MODERATOR_ELECTION: &str = "moderator_election";
const POLICY_COSIGNED_ACT: &str = "cosigned_act";
const OUTCOME_LANDED: &str = "landed";
const OUTCOME_REFUSED: &str = "refused";
const GROUP_PREFIX: &str = "group-";
const SUBKIND_INFRASTRUCTURE: &str = "infrastructure";

/// A counted `withdraws` read as an `Unseat` takes the TARGET row's cells
/// (`WIRE_MAP.md` G10): the target is another row, so the caller supplies them.
#[derive(Clone, Debug, Default)]
pub struct TargetSeat {
    /// The target's `to`.
    pub to: Vec<Key>,
    /// The target's scope.
    pub scope: Option<Word>,
    /// The target's object.
    pub obj: Option<Obj<Id, Key>>,
}

/// A row that cannot be presented as a seat row: a wire value the presentation
/// needs is absent, so nothing is presented (never a default in its place).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SeatPresentError {
    /// A self roster row (`identity:occurrence`, its revocation) with no
    /// founding row id of the self roster in [`SeatCtx::self_roster_founding`].
    #[error("self roster row without its founding row id")]
    NoSelfRosterFounding,
    /// A self roster row whose payload has no `occurrence_key_id`.
    #[error("self roster row without occurrence_key_id")]
    NoOccurrenceKey,
    /// An owner binding with no statement whose `iss` is the payload `author`.
    #[error("owner binding without the owner's statement")]
    NoOwnerStatement,
    /// An owner binding with several statements whose `iss` is the `author`
    /// (the owner's key to name is not one key).
    #[error("owner binding with several statements by the owner")]
    AmbiguousOwnerStatement,
    /// A genesis-first `key:record` whose signer is not the key it is of: the
    /// genesis key founds its own roster, no other key does.
    #[error("founding record not signed by its own key")]
    FoundingNotByItsKey,
    /// A row the crate's seat lane cannot read: it would need several crate
    /// rows under one id and the lane keeps only the first. Never presented
    /// as if all were read; the caller decides (Undecided).
    #[error("row {row:?} is not readable by the seat lane: {why}")]
    SplitNotReadable {
        /// The row.
        row: Id,
        /// Which gap.
        why: &'static str,
    },
    /// A `key:record` with no [`SeatCtx::key_record_role`]: there is no
    /// default, the role needs other rows.
    #[error("key record without its role")]
    NoKeyRecordRole,
}

/// How a `key:record` is presented in the seat lane (Kernel, 2026-11-29).
/// ONE row, ONE id: the same row is the key lane's record
/// (`KeyEndRow::record()`, not this file) and, per the role, ONE seat-lane
/// shape. Never also present a second row under the id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRecordRole {
    /// The genesis key's FIRST record of a PERSON's identity: the self roster's
    /// FOUNDING ROW. An Offer, scope `self`, `obj` its OWN row id,
    /// `Conf::Own`, signer the genesis key, `to` [the key], no cosigners.
    GenesisFirst,
    /// A voice's FIRST room key's record (it carries `room`; `iss` = `kid`; no
    /// `refs.target`; no earlier record of that key): the voice roster's
    /// founding row, ONE row. The same shape as `GenesisFirst` at scope `key`
    /// (section 25 item 1): Offer, scope `key`, obj its own row id,
    /// `Conf::Own`, signer and `to` the key. No `registered` Offer for it.
    RoomFirst,
    /// Any other key record (an agent's, a node's, a non-genesis key): the
    /// `registered` Offer over `Obj::Key(k)`, `Conf::Own`.
    Registered,
    /// A RENEWAL record of the genesis key: read in the key lane only, so
    /// `SeatKind::Other`. Only the FIRST record founds; a second founding by
    /// the same identity with its roster in its past concludes nothing.
    KeyLaneOnly,
}

/// A group id (`group-...`) resolved to its founding version's row id.
pub type GroupResolver<'a> = &'a dyn Fn(&Id) -> Option<Id>;

/// What this lane must not compute: inputs the wire map marks as coming from
/// elsewhere. Every field is optional; an absent input leaves the accessor at
/// the trait's "absent" value. Each field names the crate function that
/// produces the fact; a persist-written producer would be a rule written here.
#[derive(Default)]
pub struct SeatCtx<'a> {
    /// A group id (`group-...`) to the row id of its founding version [G4].
    /// Producer: `seat::group_of` over the held founding rows (resolves only
    /// where exactly one founding row is held under the id).
    ///
    /// EVERY group id passed to `seat::group_of` must be transformed by
    /// [`group_id_bytes`], the same function [`SeatFacts::group_id`] uses
    /// (Kernel, 2026-11-29: compared by equality only, in `group_of`).
    pub resolve_group: Option<GroupResolver<'a>>,
    /// The founding row id of the self roster of the identity this row is of
    /// (`identity:occurrence`, `identity:occurrence_revocation`, and the
    /// lone-path openers over them). Resolving an identity to its founding
    /// row is another row's fact. Producer: the `id` of
    /// the genesis key's first `key:record` ([`KeyRecordRole::GenesisFirst`]),
    /// the one row that founds the roster.
    /// Absent: such a row is not presentable and [`derive`] refuses it.
    pub self_roster_founding: Option<Id>,
    /// The founding record the occurrence's `refs.head` walks back to carries
    /// `room`: the roster is a voice's key roster (scope `key`), not a
    /// person's self roster (scope `self`). Never read off a member of the
    /// occurrence. Producer: the row gatherer, walking `refs.head` back to the
    /// founding record and reading its payload (`room` present). Read by the
    /// occurrence and its revocation.
    pub founding_carries_room: bool,
    /// REQUIRED for a `key:record` (no default: `derive` refuses one without
    /// it). Producer: the ask layer decides it from the key lane: the first
    /// record (no resolved `refs.target`) of a genesis key whose
    /// `identity_type` is a person's is `GenesisFirst`; a renewal of the
    /// genesis key (by the resolved `refs.target`) is `KeyLaneOnly`; every
    /// other record is `Registered`.
    pub key_record_role: Option<KeyRecordRole>,
    /// The subject key's `key:record` `identity_type` contains `agent`, in the
    /// record covering the admission's instant [G17]. Producer: the key lane's
    /// record cover (`key_end` records over the held `key:record` rows); the
    /// crate has no single function, so it is read off the covering record.
    pub subject_is_agent: bool,
    /// The row an acceptance answers is a grant (`self:delegates_to`,
    /// `trust:confers`) [G7]. Producer: the answered row's family, read from
    /// the held row it names under `refs.answers` (a lookup, no rule).
    pub answered_is_grant: bool,
    /// v63.9.0 (Kernel 0.13; CC 4.5.13) — the election a ballot, a decline, an
    /// acceptance or a window row over one belongs to: the room and its latest seating
    /// rows, which the row's election id is the digest of. Producer: the ask layer, which
    /// finds the seating rows whose digest the row states
    /// ([`crate::ask::elections`]). `None` where none does: the row is no election's.
    pub election: Option<ElectionId<Id, Key>>,
    /// v63.9.0 — an acceptance's set: the rows it was counted over, which it names one by
    /// one under `also.ack`. Producer: as [`Self::election`].
    pub election_set: Vec<Id>,
    /// v63.9.0 — a `window:held` over an election that holds a candidate's grace: the
    /// candidate. Producer: as [`Self::election`].
    pub window_cand: Option<Key>,
    /// A resignation's ONE target [G9, section 31 item 4]: the member's own
    /// acceptance of the stay standing at the head `refs.head` names (for a
    /// founding voice, the founding record). One row ends the stay on every
    /// tip: the crate reads a member's own end at the level of the person.
    /// Producer: the seat walk (`Seats::recs()` over the rows concluded at
    /// that head, the `.offer` / acceptance of the member's seated key).
    pub resignation_target: Option<Id>,
    /// The scope a single-statement `withdraws` carries (a founder laying
    /// down one duty, [N2]); the payload member's name is not yet in the text.
    /// Producer: none until the text names the member.
    pub withdraw_scope: Option<Word>,
    /// A counted `withdraws`'s target cells [G10]. Producer: the target row's
    /// own presented `to`/`scope`/`obj` (the held target row).
    pub target_seat: Option<TargetSeat>,
    /// The family of the row a `withdraws` names as its target. Producer: the
    /// presented target (a lookup); `None` where the target is not presented.
    /// A withdrawal that states another family is a row of no seat act
    /// (`emit::is_of_target_family`).
    pub target_family: Option<String>,
    /// A reader's row over a room naming a head [G11]: the room. Producer:
    /// `head`'s group of the head the row names (`seat::group_of`).
    pub reader_ack_room: Option<Obj<Id, Key>>,
    /// A counted receipt's heads per act [N10]: each named act's own head.
    /// Producer: the crate's head reading of each act (`seat::Seats::tips`).
    pub receipt_heads: Vec<(Id, Vec<Id>)>,
    /// A takedown notice's `of()`: the attestation `content_sha256` binds
    /// [G22]. Producer: a lookup of held rows by content hash.
    pub takedown_of: Option<Id>,
    /// v63.7.0 — a content flag's item where the flag cites other rows too (the
    /// withholds' ends it comes after, the answers its signer's voice cites).
    /// Producer: a lookup of the cited rows.
    pub flag_item: Option<Id>,
    /// v62.0.3 — a content row a takedown notice takes down: the room it is
    /// placed in (its `community_id` / `family_id` resolved by
    /// `seat::group_of`), read by the crate as `SeatRow::room` (the lone-act
    /// rule: "its content row is the room's (its `room`, or its object)").
    /// Set only on a row that is `Other`; the room's own rows are untouched.
    /// Producer: the ask layer, for the `refs.target` of a gathered notice.
    pub content_room: Option<Obj<Id, Key>>,
    /// v63.7.0 — the duties a delegation's room declares beside the four every
    /// community has: the `policy.duties` of its record's first version alone
    /// (CC 4.5.13). Read by a delegation that names the seat it stands under: a
    /// deputy's edge. Producer: the presented founding row, a lookup.
    pub room_duties: Vec<Word>,
    /// An authored `delegates_to` over a room whose signer is the room's
    /// founding key (the founding row's signer): `Conf::Own`. Producer: the
    /// room's founding row (`seat::group_of`) signer equals this row's.
    pub signer_founds_room: bool,
    /// A key rotation's `(old key, new key)` for `SeatRow::rotates`. Producer:
    /// the key lane's `RecordFacts` (`succ_of`, `key`) after `keys::derive`.
    pub rotation: Option<(Key, Key)>,
    /// `policy` (**T**). Producer: `seat::policy_for` over `seat::act_of`.
    pub policy: Option<Word>,
    /// `counted` (**T**). Producer: `seat::act_of` and the policy row.
    pub counted: Option<Word>,
    /// `over` (**T**). Producer: `seat::act_of` and the policy row.
    pub over: Option<Obj<Id, Key>>,
    /// `need` (**T**). Producer: the policy row (`seat::policy_for`).
    pub need: Option<usize>,
    /// `regime` (**D**): the protocol in force and the act's policy as one
    /// value. Producer: `seat::protocol_of` with `seat::policy_for`.
    pub regime: Option<Word>,
    /// A later `group:roster` version: the founder set of the version it
    /// names under `refs.head` (the head's members whose `role` is
    /// `founder`), so a community's version is presented as a founders'
    /// amendment only where that set CHANGES (Kernel, 2026-12-01). Producer:
    /// the row gatherer, reading the held head row's payload (a lookup, no
    /// rule). `None` where the head is not held.
    pub head_founders: Option<Vec<Key>>,
}

/// What the seat view reads off a row, derived once by [`derive`].
#[derive(Clone, Debug)]
pub struct SeatFacts {
    /// v63.7.0 — what the Kernel's refusal reading asks beside the seat's.
    /// Boxed: a presented row is moved through many stack frames.
    pub refused: Box<super::refused::RefusedFacts>,
    /// `seat_kind`.
    pub kind: SeatKind,
    /// `to`.
    pub to: Vec<Key>,
    /// `scope`.
    pub scope: Option<Word>,
    /// `obj`.
    pub obj: Option<Obj<Id, Key>>,
    /// `conf`.
    pub conf: Option<Conf>,
    /// `under`.
    pub under: Option<Id>,
    /// `refs.trusted_through` (CC R1 / M10.6): on an END of a key's voice (a
    /// self roster's eviction of it, a revocation of it), the newest rows of
    /// the key held good, at most 64.
    pub trusted_through: Vec<Id>,
    /// `cosigners`.
    pub cosigners: Vec<Key>,
    /// `subjects`.
    pub subjects: Vec<Key>,
    /// `sub`.
    pub sub: bool,
    /// `head`.
    pub head: Vec<Id>,
    /// `key_revocation` (Kernel 0.6.25, CC 2.4.1.1 "Who may revoke a key"):
    /// the key a `key:revocation` row revokes (the key
    /// `KeyEndRow::revocation`
    /// gives), whoever signed it.
    pub key_revocation: Option<Key>,
    /// `consensus_protocol`.
    pub consensus_protocol: Option<Word>,
    /// `cohort_subkind`.
    pub cohort_subkind: Option<Word>,
    /// `group_kind`.
    pub group_kind: Option<Word>,
    /// `official`.
    pub official: Option<Key>,
    /// `overseen_by`.
    pub overseen_by: Option<Id>,
    /// `family_param`.
    pub family_param: Option<Word>,
    /// `outcome`.
    pub outcome: Option<Word>,
    /// `agent_registration`.
    pub agent_registration: bool,
    /// `author`: on an owner binding, the payload's `author` (the `iss` of
    /// the one who authors the row); `None` on any other row, and on a
    /// binding whose payload states none (kernel 0.6.27).
    pub author: Option<Key>,
    /// Kernel 0.6 `answers`: the proposal an acceptance or decline answers.
    pub answers: Option<Id>,
    /// Kernel 0.6.12 `says`: a self-roster vote's state (`assent` | `raised`).
    pub says: Option<Word>,
    /// Kernel 0.6 `expires`: a proposal's `expires_at` (ms).
    pub expires: Option<i64>,
    /// Kernel 0.6 `asserted`: the row's `asserted_at` (ms).
    pub asserted: Option<i64>,
    /// Kernel 0.6 `user_registration`: a key's own record typed `user`.
    pub user_registration: bool,
    /// Kernel 0.7.16 `node_registration`: a key record (scope `registered`
    /// over its key) whose identity types include `node`. A key any held
    /// record of which says `node` or `agent` is no person.
    pub node_registration: bool,
    /// Kernel 0.6 `resigns`: a membership resignation (no target).
    pub resigns: bool,
    /// `target_key`.
    pub target_key: Option<Key>,
    /// `protocol_entrenched`.
    pub protocol_entrenched: Option<bool>,
    /// v63.9.0 (Kernel 0.13; CC 2.7.8) — what the tips of a roster are compared by,
    /// where they stand under different versions of the group's record: the flag, the
    /// policy (the digest of its encoding, equal where the maps are) and whether the room
    /// is private. `Unread` on every row that is no version of a record.
    pub regime_entrenched: Fact<bool>,
    /// See [`Self::regime_entrenched`].
    pub regime_policy: Fact<Word>,
    /// See [`Self::regime_entrenched`].
    pub regime_membership: Fact<bool>,
    /// v63.9.0 (Kernel 0.13; CC 3.3.4) — a family's record: how long the window of a lone
    /// admission of a member who lost every key runs (`policy.lone_admit_window_secs`).
    pub lone_admit_window: LoneWindow,
    /// v63.9.0 (Kernel 0.15) — an owner binding's `{target_kind}`: whose machine its key
    /// says it is.
    pub target_kind: Option<MachineKind>,
    /// v63.9.0 (Kernel 0.13; CC 4.5.13) — [`SeatCtx::election`].
    pub election_id: Option<ElectionId<Id, Key>>,
    /// [`SeatCtx::election_set`].
    pub election_set: Vec<Id>,
    /// [`SeatCtx::window_cand`].
    pub window_cand: Option<Key>,
    /// A `window:landed` over an election: the held row it names (`refs.prev`).
    pub window_held: Option<Id>,
    /// A founding record's `policy.election_grace_secs`.
    pub election_grace_secs: Option<u64>,
    /// `admission_quorum_basis`.
    pub admission_quorum_basis: Option<Word>,
    /// `dissolves`.
    pub dissolves: bool,
    /// `bundle`.
    pub bundle: Option<Id>,
    /// `group_id`: a founding record's declared group id, as the 32 bytes the
    /// `group-` text decodes to ([`group_id_bytes`]).
    pub group_id: Option<Id>,
    /// `landing`: the opener a `window:landed` / `window:refused` row lands
    /// (`refs.target`) and the outcome word it states.
    pub landing: Option<(Id, Word)>,
    /// `evicts`: the key a self roster's lone-path eviction opener proposes
    /// to evict (its `occurrence_key_id`).
    pub evicts: Option<Key>,
    /// `adds`: the keys a self roster's lone-path addition opener proposes
    /// (its `occurrence_key_id`); `None` on every other row.
    pub adds: Option<Vec<Key>>,
    /// `role`.
    pub role: Option<Word>,
    /// `regime`.
    pub regime: Option<Word>,
    /// `lifts`.
    pub lifts: bool,
    /// `policy`.
    pub policy: Option<Word>,
    /// `counted`.
    pub counted: Option<Word>,
    /// `over`.
    pub over: Option<Obj<Id, Key>>,
    /// `need`.
    pub need: Option<usize>,
    /// `of`.
    pub of_row: Option<Id>,
    /// v63.7.0 — a content flag's item ([`PRow::flagged_item`]).
    pub flag_item: Option<Id>,
    /// `target`.
    pub target: Option<Id>,
    /// `cites`.
    pub cites: Vec<Id>,
    /// `duties`.
    pub duties: Vec<Word>,
    /// `duty_holders`.
    pub duty_holders: Vec<(Word, Vec<Key>)>,
    /// `merge`.
    pub merge: bool,
    /// `merge_members`.
    pub merge_members: Vec<Key>,
    /// `weights`.
    pub weights: Vec<(Key, u64)>,
    /// `ranking`.
    pub ranking: Vec<Key>,
    /// `signing_key`.
    pub signing_key: Option<Key>,
    /// `room`.
    pub room: Option<Obj<Id, Key>>,
    /// `licence_classes`.
    pub licence_classes: Option<Vec<(Word, bool)>>,
    /// `declared_cohort`.
    pub declared_cohort: Option<Word>,
    /// `private_room`.
    pub private_room: bool,
    /// v62.0.3 (Kernel 0.6.11 `ModerationRow::view_placed`): a
    /// `view_consent:{class}` row is placed where the item it cites is
    /// placed. Set by the ask layer, which holds both rows; `false` otherwise.
    pub view_placed: bool,
    /// `rotates`.
    pub rotates: Option<(Key, Key)>,
    /// The head of a counted receipt's one act.
    pub ack_heads: Vec<(Id, Vec<Id>)>,
}

impl Default for SeatFacts {
    fn default() -> Self {
        SeatFacts {
            refused: Box::default(),
            kind: SeatKind::Other,
            to: Vec::new(),
            scope: None,
            obj: None,
            conf: None,
            trusted_through: Vec::new(),
            under: None,
            cosigners: Vec::new(),
            subjects: Vec::new(),
            sub: false,
            head: Vec::new(),
            key_revocation: None,
            consensus_protocol: None,
            cohort_subkind: None,
            group_kind: None,
            official: None,
            overseen_by: None,
            family_param: None,
            outcome: None,
            agent_registration: false,
            author: None,
            answers: None,
            says: None,
            expires: None,
            asserted: None,
            user_registration: false,
            node_registration: false,
            resigns: false,
            target_key: None,
            protocol_entrenched: None,
            regime_entrenched: Fact::Unread,
            regime_policy: Fact::Unread,
            regime_membership: Fact::Unread,
            lone_admit_window: LoneWindow::Unread,
            target_kind: None,
            election_id: None,
            election_set: Vec::new(),
            window_cand: None,
            window_held: None,
            election_grace_secs: None,
            admission_quorum_basis: None,
            dissolves: false,
            bundle: None,
            group_id: None,
            landing: None,
            evicts: None,
            adds: None,
            role: None,
            regime: None,
            lifts: false,
            policy: None,
            counted: None,
            over: None,
            need: None,
            of_row: None,
            flag_item: None,
            target: None,
            cites: Vec::new(),
            duties: Vec::new(),
            duty_holders: Vec::new(),
            merge: false,
            merge_members: Vec::new(),
            weights: Vec::new(),
            ranking: Vec::new(),
            signing_key: None,
            room: None,
            licence_classes: None,
            declared_cohort: None,
            private_room: false,
            view_placed: false,
            rotates: None,
            ack_heads: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Payload readers (no rule: a member read as the wire states it).
// ---------------------------------------------------------------------------

fn member<'v>(p: &'v Value, name: &str) -> Option<&'v Value> {
    p.get_text(name)
}

fn text_of(p: &Value, name: &str) -> Option<String> {
    member(p, name)?.as_text().map(str::to_owned)
}

fn bool_of(p: &Value, name: &str) -> Option<bool> {
    match member(p, name)? {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

/// A member of a group's record as the Kernel compares it: stated, or not stated.
fn fact<T>(stated: Option<T>) -> Fact<T> {
    stated.map_or(Fact::Unstated, Fact::Stated)
}

fn texts_of(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_text)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn ids_of(names: &[Name], role: &str) -> Vec<Id> {
    names
        .iter()
        .filter(|n| n.role == role)
        .map(|n| n.row)
        .collect()
}

fn one_of(names: &[Name], role: &str) -> Option<Id> {
    let v = ids_of(names, role);
    match v.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

fn is_family(row: &PRow, prefix: &str) -> bool {
    row.family == family_id(prefix)
}

/// `dimension` split on `:`.
fn dimension_segment(p: &Value, at: usize) -> Option<String> {
    let d = member(p, "dimension")?.as_text()?;
    d.split(':').nth(at).map(str::to_owned)
}

/// The keys a roster version names with `role` `founder`.
fn founders_of(members: &[(Key, Option<String>)]) -> Vec<Key> {
    members
        .iter()
        .filter(|(_, r)| r.as_deref() == Some(SCOPE_FOUNDER))
        .map(|(k, _)| k.clone())
        .collect()
}

/// The founder set of a `group:roster` version's payload (its members whose
/// `role` is `founder`): the [`SeatCtx::head_founders`] lookup.
#[must_use]
pub fn roster_founders(p: &Value) -> Vec<Key> {
    founders_of(&members_of(p))
}

/// The keys a roster version lists under `members`.
#[must_use]
pub fn roster_keys(p: &Value) -> BTreeSet<Key> {
    members_of(p).into_iter().map(|(k, _)| k).collect()
}

fn members_of(p: &Value) -> Vec<(Key, Option<String>)> {
    member(p, "members")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|m| {
                    let key = m.get_text("key")?.as_text()?.to_owned();
                    let role = m
                        .get_text("role")
                        .and_then(Value::as_text)
                        .map(str::to_owned);
                    Some((key, role))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn group_obj(_row: &PRow, ctx: &SeatCtx<'_>, group: &str) -> Option<Obj<Id, Key>> {
    let f = ctx.resolve_group?;
    // The one transform: the text becomes the 32 bytes the crate compares.
    f(&group_id_bytes(group)?).map(Obj::Row)
}

fn counted(row: &PRow) -> bool {
    row.author.is_none()
}

// ---------------------------------------------------------------------------
// derive
// ---------------------------------------------------------------------------

/// Fill `row.seat` from the row's own bytes and the caller's inputs.
///
/// # Errors
/// [`SeatPresentError`]: a wire value the row needs is absent (a self roster
/// row with no founding row id or no `occurrence_key_id`; an owner binding
/// without exactly one owner statement). `row.seat` is left as it was.
pub fn derive(row: &mut PRow, ctx: &SeatCtx<'_>) -> Result<(), SeatPresentError> {
    let mut facts = facts_of(row, ctx)?;
    // Kernel 0.12 (`refused_peer`): the node a configuration row is about is
    // its `sub`; the row states no `subject_key_ids`.
    if is_family(row, P_CONFIG) && facts.subjects.is_empty() {
        facts.subjects = vec![row.sub.clone()];
    }
    let founding = |g: &Id| ctx.resolve_group.and_then(|f| f(g));
    facts.refused = Box::new(super::refused::facts(row, &facts, &founding));
    row.seat = facts;
    Ok(())
}

fn facts_of(row: &PRow, ctx: &SeatCtx<'_>) -> Result<SeatFacts, SeatPresentError> {
    let mut f = SeatFacts::default();
    let empty = Value::Null;
    let p = row.payload.as_ref().unwrap_or(&empty);
    // Kernel 0.6: every row's stated instant.
    f.asserted = member(p, "asserted_at").and_then(Value::as_i64);

    // Common cells: voices, refs, the table cells the caller supplies.
    let mut cos: Vec<Key> = row
        .voices
        .iter()
        .map(|v| v.key.clone())
        .filter(|k| *k != row.signer)
        .collect();
    cos.sort();
    cos.dedup();
    f.cosigners = cos;
    f.head = ids_of(&row.refs, ROLE_HEAD)
        .into_iter()
        .chain(ids_of(&row.refs, ROLE_FURTHER_HEADS))
        .collect();
    f.under = one_of(&row.refs, ROLE_UNDER);
    f.trusted_through = ids_of(&row.refs, "trusted_through");
    f.cites = ids_of(&row.refs, ROLE_CITES);
    f.subjects = texts_of(member(p, "subject_key_ids"));
    f.lifts = bool_of(p, "lifts") == Some(true);
    f.regime = ctx.regime.clone();
    // PROVISIONAL (asked Kernel 2026-11-29): the exact shape of `rotates`.
    f.rotates = ctx.rotation.clone();
    f.policy = ctx.policy.clone();
    // The body a counted END of a duty counts is what tells the act apart
    // (acts table note: `recall` and `duty_withdraw` both end a duty seat):
    // the duty holders for `duty_withdraw`, the members for `moderator_recall`.
    // Where the caller states none, the row's stated policy names it; with
    // neither the crate's default (`member`) stands.
    f.counted = ctx.counted.clone().or_else(|| match ctx.policy.as_deref() {
        Some("duty_withdraw") => Some("duty".into()),
        Some("moderator_recall") => Some("member".into()),
        _ => None,
    });
    f.over = ctx.over.clone();
    f.need = ctx.need;
    // The signing key: a counted statement is already the key that signed.
    f.signing_key = if counted(row) {
        None
    } else {
        Some(row.signer.clone())
    };

    match row.row_type.as_str() {
        "withdraws" => withdraws(row, ctx, &mut f),
        "recants" => {}
        _ => by_family(row, ctx, p, &mut f)?,
    }

    // A reader's acknowledgement (G11) is read off any row the reader signs
    // over a room: the caller names the room; the row is otherwise Other.
    if let Some(room) = &ctx.reader_ack_room {
        if f.kind == SeatKind::Other {
            f.kind = SeatKind::Ack;
            f.room = Some(room.clone());
        }
    }
    // v62.0.3 — a content row a notice takes down carries its room.
    if let Some(room) = &ctx.content_room {
        if f.kind == SeatKind::Other && f.room.is_none() {
            f.room = Some(room.clone());
        }
    }
    Ok(f)
}

fn withdraws(row: &PRow, ctx: &SeatCtx<'_>, f: &mut SeatFacts) {
    if ctx
        .target_family
        .as_deref()
        .is_some_and(|t| !is_of_target_family(&row.row_type, &row.family, t))
    {
        return;
    }
    // v63.5.0 (CC 4.5.13): a counted withdrawal takes the seats of the row it
    // targets, and a room's own record seats every founder at once. It ends no
    // seat (`Other`): a member leaves by a removal or a resignation, a room by
    // its signed dissolution. Nor does one over a key record, the founding row
    // of a person's or a room voice's own list: a key leaves that by its
    // occurrence revocation.
    if counted(row) && (is_family(row, P_ROSTER) || is_family(row, P_KEY_RECORD)) {
        return;
    }
    f.target = one_of(&row.refs, ROLE_TARGET);
    if counted(row) {
        f.kind = SeatKind::Unseat;
        f.conf = Some(Conf::Group);
        if let Some(t) = &ctx.target_seat {
            f.to = t.to.clone();
            f.scope = t.scope.clone();
            f.obj = t.obj.clone();
        }
    } else {
        // v63.9.0 (CC 4.5.13; Kernel WIRE_MAP N2): a holder lays down the one duty the row
        // states, and keeps every other seat its target gave them. A room's record seats
        // its founders in the room and in their duties at once, so a row about it that
        // states no duty ends nothing (who leaves the room resigns); a conferral or an
        // election's acceptance seats one duty, and a row that states another ends nothing.
        let duty = row.payload.as_ref().and_then(|p| text_of(p, "duty"));
        let seated_in = ctx.target_seat.as_ref().and_then(|t| t.scope.as_ref());
        if is_family(row, P_ROSTER) && duty.is_none() {
            return;
        }
        if !is_family(row, P_ROSTER) && duty.is_some() && duty.as_ref() != seated_in {
            return;
        }
        f.kind = SeatKind::Withdraw;
        f.scope = ctx.withdraw_scope.clone().or(duty);
    }
}

#[allow(clippy::too_many_lines)]
fn by_family(
    row: &PRow,
    ctx: &SeatCtx<'_>,
    p: &Value,
    f: &mut SeatFacts,
) -> Result<(), SeatPresentError> {
    if is_family(row, P_ROSTER) {
        roster(row, ctx, p, f);
    } else if is_family(row, P_MEMBERSHIP) {
        membership(row, ctx, p, f);
    } else if is_family(row, P_DELEGATES) {
        delegates(row, ctx, p, f)?;
    } else if is_family(row, P_OWNERSHIP) {
        f.kind = SeatKind::Offer;
        f.scope = Some(SCOPE_OWNER.into());
        // kernel 0.6.27 (`SeatRow::author`): the payload's author, as stated.
        f.author = row.author.clone();
        // Kernel, 2026-11-29 (answers, section 5): the node's statement
        // signs (`iss` == `sub`), the owner's statement is a cosigner, and
        // `to` is the KEY of the owner's statement (the voice whose `iss` is
        // the payload `author`), the same value `cosigners()` carries. Not
        // `author` (a device key signing would leave the node ownerless), not
        // `sub` (the node would be its own owner).
        f.to = vec![owner_statement_key(row)?];
        f.obj = Some(Obj::Key(row.sub.clone()));
        f.conf = Some(Conf::Own);
        // Kernel 0.15 (WIRE_MAP 7.2): what the binding says its key is, from the family
        // name's dimension; a guardian's (`person`) types nobody.
        f.target_kind = match dimension_segment(p, 2).as_deref() {
            Some("node") => Some(MachineKind::Node),
            Some("agent") => Some(MachineKind::Agent),
            _ => None,
        };
    } else if is_family(row, P_KEY_RECORD) {
        let mut role = ctx
            .key_record_role
            .ok_or(SeatPresentError::NoKeyRecordRole)?;
        // Ruling 19: a record whose identity types include an agent or node
        // type never takes a person's founding shape, even with `user` also
        // listed; a node's room key founds nothing either (section 25 item 7; confirmed, section 31 item 2).
        // An agent's room key is the one founding of a voice of one key.
        let types = texts_of(member(p, "identity_type"));
        let is = |t: &str| types.iter().any(|x| x == t);
        if (role == KeyRecordRole::GenesisFirst && (is("agent") || is("node")))
            || (role == KeyRecordRole::RoomFirst && is("node"))
        {
            role = KeyRecordRole::Registered;
        }
        match role {
            KeyRecordRole::GenesisFirst | KeyRecordRole::RoomFirst => {
                if row.signer != row.sub {
                    return Err(SeatPresentError::FoundingNotByItsKey);
                }
                f.kind = SeatKind::Offer;
                f.conf = Some(Conf::Own);
                f.scope = Some(
                    if role == KeyRecordRole::RoomFirst {
                        SCOPE_KEY
                    } else {
                        SCOPE_SELF
                    }
                    .into(),
                );
                f.to = vec![row.signer.clone()];
                f.obj = Some(Obj::Row(row.id));
                // Kernel 0.12: the room a voice's founding record states, by its
                // group id (a key record can be held before the room is): the
                // owner in one room is read over the voices of that room.
                if role == KeyRecordRole::RoomFirst {
                    f.room = text_of(p, "room")
                        .and_then(|g| crate::ask::seats::group_id32(&g))
                        .map(|g| Obj::Row(crate::federation::edition2::names::RowId(g)));
                }
                f.cosigners.clear();
                f.head.clear();
                // A voice's founding row (scope `key`) whose room key's own
                // record is typed agent is an agent's voice of one key
                // (WIRE_MAP `agent_registration`; section 25 item 7): the
                // crate then seats no further key under it.
                f.agent_registration = role == KeyRecordRole::RoomFirst && is("agent");
                // A voice's founding row (scope `key`) whose room key's own
                // record is typed agent is an agent's voice of one key
                // (WIRE_MAP `agent_registration`; section 25 item 7): the
                // crate then seats no further key under it.
                f.agent_registration = role == KeyRecordRole::RoomFirst && is("agent");
                f.user_registration = role == KeyRecordRole::GenesisFirst && is("user");
            }
            KeyRecordRole::Registered => {
                f.kind = SeatKind::Offer;
                f.conf = Some(Conf::Own);
                f.scope = Some(SCOPE_REGISTERED.into());
                f.to = vec![row.sub.clone()];
                f.obj = Some(Obj::Key(row.sub.clone()));
                f.agent_registration = texts_of(member(p, "identity_type"))
                    .iter()
                    .any(|t| t == "agent");
                f.node_registration = is("node");
                f.user_registration = row.signer == row.sub && is("user");
            }
            KeyRecordRole::KeyLaneOnly => {}
        }
    } else if is_family(row, P_KEY_REVOCATION) {
        // Kernel 0.6.25 (CC 2.4.1.1): the key it revokes, whoever signed it:
        // the owner's revocation ends the binding it names in `refs.head`.
        f.key_revocation = Some(row.sub.clone());
        // By the key itself only; another's revocation is the key lane's.
        if row.signer == row.sub {
            f.kind = SeatKind::Unseat;
            f.conf = Some(Conf::Own);
            f.scope = Some(SCOPE_REGISTERED.into());
            f.to = vec![row.sub.clone()];
            f.obj = Some(Obj::Key(row.sub.clone()));
        }
    } else if is_family(row, P_OCCURRENCE) || is_family(row, P_OCCURRENCE_REVOCATION) {
        self_roster_row(row, ctx, p, f)?;
    } else if is_family(row, P_WINDOW) {
        // A landing (`window:landed`, `window:refused`): the opener it lands
        // (`refs.target`) and the outcome it states. Only a concluded
        // "landed" landing of a concluded opener changes a self roster; the
        // crate reads that, this reads the two wire members.
        let outcome = match dimension_segment(p, 1).as_deref() {
            Some("landed") => Some(OUTCOME_LANDED),
            Some("refused") => Some(OUTCOME_REFUSED),
            _ => None,
        };
        if let (Some(op), Some(w)) = (one_of(&row.refs, ROLE_TARGET), outcome) {
            f.landing = Some((op, w.into()));
        }
        // The window the row is a step of: its opener (`refs.target`), the
        // window lane's `of()` (a receipt's, a landing's).
        f.of_row = one_of(&row.refs, ROLE_TARGET);
        // Kernel 0.13 (CC 4.5.13): a step of an election's ballot window or of a
        // candidate's grace. A row of no election stays a row of no seat act.
        if let Some(e) = &ctx.election {
            f.kind = match dimension_segment(p, 1).as_deref() {
                Some("held") => SeatKind::WindowHeld,
                Some("landed") => SeatKind::WindowLanded,
                _ => f.kind,
            };
            f.obj = Some(e.room.clone());
            f.election_id = Some(e.clone());
            f.window_cand.clone_from(&ctx.window_cand);
            if f.kind == SeatKind::WindowLanded {
                f.window_held = one_of(&row.refs, "prev");
            }
        }
    } else if is_family(row, P_ACK) {
        f.kind = SeatKind::Ack;
        let acts = ids_of(&row.refs, ROLE_ACK);
        if acts.len() > 1 {
            return Err(SeatPresentError::SplitNotReadable {
                row: row.id,
                why: "a receipt over several acts (crate gap, Kernel 0.5.3)",
            });
        }
        if let [one] = acts.as_slice() {
            f.of_row = Some(*one);
        }
        f.ack_heads = ctx
            .receipt_heads
            .iter()
            .filter(|(a, _)| acts.contains(a))
            .cloned()
            .collect();
        if counted(row) {
            f.conf = Some(Conf::Group);
            f.obj = group_obj(row, ctx, &row.sub);
            // N10: each act is read at its own head; a row naming one act
            // carries that act's heads.
            if f.head.is_empty() && acts.len() == 1 {
                f.head = f
                    .ack_heads
                    .first()
                    .map(|(_, h)| h.clone())
                    .unwrap_or_default();
            }
        }
    } else if is_family(row, P_BALLOT) || is_family(row, P_BALLOT_DECLINE) {
        // CC 3.1.4, CC 4.5.13: a member's ballot, best first, or a candidate's decline,
        // over the room, under the election its id names.
        f.kind = if is_family(row, P_BALLOT) {
            f.ranking = texts_of(member(p, "ranks"));
            SeatKind::Ballot
        } else {
            SeatKind::Decline
        };
        f.obj = text_of(p, "community_id").and_then(|g| group_obj(row, ctx, &g));
        f.election_id.clone_from(&ctx.election);
    } else if is_family(row, P_BALLOT_ACCEPTANCE) {
        // CC 3.1.4: the winner's acceptance. It names the roster in `refs.head`, under
        // `also.cites` the landing it rests on, and under `also.ack` the rows it was
        // counted over ([`SeatCtx::election_set`]).
        f.kind = SeatKind::Offer;
        f.scope = Some(SCOPE_MODERATE.into());
        f.conf = Some(Conf::Group);
        f.to = vec![row.signer.clone()];
        f.obj = text_of(p, "community_id").and_then(|g| group_obj(row, ctx, &g));
        f.policy = Some(POLICY_MODERATOR_ELECTION.into());
        f.election_id.clone_from(&ctx.election);
        f.election_set.clone_from(&ctx.election_set);
    } else if is_family(row, P_DUTY_END) {
        // Kernel 0.13 (CC 3.1.3, CC 4.5.13 "Recall"): the counted row that ends one
        // holder's seat for one duty, however they were seated. It names no row that seated
        // them; whether the members' count or the duty holders' is met is the Kernel's.
        // One that states a word of the seat lane that is no duty (a place on the roster, the
        // record) is no seat act: it says it ends a duty, and concludes nothing.
        if let Some(duty) = text_of(p, "duty").filter(|d| is_a_duty(d)) {
            f.kind = SeatKind::Unseat;
            f.conf = Some(Conf::Group);
            f.obj = text_of(p, "community_id").and_then(|g| group_obj(row, ctx, &g));
            f.to = text_of(p, "holder").into_iter().collect();
            f.scope = Some(duty);
        }
    } else if is_family(row, P_QUARANTINE) {
        f.kind = SeatKind::Quarantine;
        param_row(row, p, f, 1);
        f.obj = text_of(p, "community_id")
            .or_else(|| text_of(p, "family_id"))
            .and_then(|g| group_obj(row, ctx, &g));
        f.target_key = Some(row.sub.clone());
        f.target = one_of(&row.refs, ROLE_TARGET);
    } else if is_family(row, P_SLASHING) {
        f.kind = SeatKind::Slashing;
        param_row(row, p, f, 1);
        f.obj = text_of(p, "community_id")
            .or_else(|| text_of(p, "family_id"))
            .and_then(|g| group_obj(row, ctx, &g));
        // On `slashing:{outcome}` the outcome is the `{outcome}` segment.
        f.outcome = f.family_param.clone();
        f.target_key = Some(row.sub.clone());
    } else if is_family(row, P_TAKEDOWN) {
        f.kind = SeatKind::TakedownNotice;
        param_row(row, p, f, 1);
        f.of_row = ctx.takedown_of;
        // v62.0.3 — `obj()` the room the notice is placed in (ADOPTING, "A
        // duty holder's lone acts": "each with `obj()` the room").
        f.obj = text_of(p, "community_id")
            .or_else(|| text_of(p, "family_id"))
            .and_then(|g| group_obj(row, ctx, &g));
    } else if is_family(row, P_CONTENT_CLASS) {
        // v62.0.3 (CC 4.5.13, the members' action): a flag raised in a room is
        // the window's opener; it is no seat act (`Other`), and the room is
        // its object, as every row placed in a room.
        f.flag_item = ctx.flag_item;
        f.obj = text_of(p, "community_id")
            .or_else(|| text_of(p, "family_id"))
            .and_then(|g| group_obj(row, ctx, &g));
    } else if is_family(row, P_MODERATION_BALLOT) || is_family(row, P_OBJECTION) {
        // A member's answer: it names the proposal answered, or the act
        // objected to, under `refs.answers` (`of()`; no seat act).
        f.of_row = one_of(&row.refs, ROLE_ANSWERS);
        // CC 4.5.13: a moderator's approve-to-keep is judged by the seat its signer held in
        // the room, so it states the room as every row placed in one.
        if row.is_moderators_keep() {
            f.obj = text_of(p, "community_id").and_then(|g| group_obj(row, ctx, &g));
        }
        // Kernel 0.6.12 (CC 3.3.6.4; WIRE_MAP `objection:{state}`): an
        // `objection:{state}` vote whose cohort is `self` is a vote in a
        // person's self roster, a `SeatKind::Answer`: the voter signs it,
        // `answers()` the proposal, `says()` the state leaf, `obj()` the
        // identity of the roster it votes in (`cohort_key_id`). Any other
        // objection stays a window answer (`Other`).
        if is_family(row, P_OBJECTION) && text_of(p, "cohort").as_deref() == Some(COHORT_SELF) {
            if let (Some(state), Some(identity)) = (
                dimension_segment(p, 1).filter(|w| w == "assent" || w == "raised"),
                text_of(p, "cohort_key_id"),
            ) {
                f.kind = SeatKind::Answer;
                f.answers = f.of_row;
                f.says = Some(state);
                f.obj = Some(Obj::Key(identity));
            }
        }
    } else if is_family(row, P_RECONSIDERATION) {
        f.kind = SeatKind::Reconsideration;
        param_row(row, p, f, 1);
        f.outcome = text_of(p, "outcome");
        // v62.0.3 (CC ruling C35, rc23-pre11): the action contested is named
        // under `refs.target`; the crate reads it as `cites()` (WIRE_MAP G23
        // still says `also.cites`: ASKED OF KERNEL). A row naming it only
        // under `also.cites` keeps that reading.
        let target = ids_of(&row.refs, ROLE_TARGET);
        if !target.is_empty() {
            f.cites = target;
        }
    }
    Ok(())
}

/// The key of the owner's statement on an owner binding: the one voice whose
/// `iss` is the payload `author` (Kernel, 2026-11-29).
pub(crate) fn owner_statement_key(row: &PRow) -> Result<Key, SeatPresentError> {
    let author = row
        .author
        .as_deref()
        .ok_or(SeatPresentError::NoOwnerStatement)?;
    let mut owner = row.voices.iter().filter(|v| v.iss == author);
    let first = owner.next().ok_or(SeatPresentError::NoOwnerStatement)?;
    if owner.next().is_some() {
        return Err(SeatPresentError::AmbiguousOwnerStatement);
    }
    Ok(first.key.clone())
}

/// `identity:occurrence` and `identity:occurrence_revocation` over a person's
/// self roster (Kernel, 2026-11-29, answers section 1): ALWAYS `Conf::Group`
/// (never `Own`: under `Own` the genesis key alone seats a key with no
/// count), scope `self`, object the self roster's FOUNDING ROW, `to` the one
/// key added or evicted. The new key's own statement is a voice of the row,
/// so it is among `cosigners()` when it is among the voices. The head, the
/// policy and the counted cells are the common cells (`refs.head`, ctx).
///
/// The lone path is the same row: it carries [`SeatRow::adds`] /
/// [`SeatRow::evicts`] beside its seat facts (the Kernel's one presentation of
/// a self roster's proposal).
fn self_roster_row(
    row: &PRow,
    ctx: &SeatCtx<'_>,
    p: &Value,
    f: &mut SeatFacts,
) -> Result<(), SeatPresentError> {
    let key = text_of(p, "occurrence_key_id").ok_or(SeatPresentError::NoOccurrenceKey)?;
    // An occurrence naming the GENESIS key itself seats nothing new: `Other`.
    // Only the ADD: a revocation naming the genesis key is a real Unseat (the
    // other devices evict a stolen genesis key by a count).
    if is_family(row, P_OCCURRENCE)
        && (text_of(p, "identity_key_id").as_deref() == Some(key.as_str())
            || row.author.as_deref() == Some(key.as_str()))
    {
        return Ok(());
    }
    let founding = ctx
        .self_roster_founding
        .ok_or(SeatPresentError::NoSelfRosterFounding)?;
    let adds = is_family(row, P_OCCURRENCE);
    f.obj = Some(Obj::Row(founding));
    // One row, both ways: the counted change, and the opener of its one-day
    // window, which says the key it adds or removes. Without it a landing
    // changes nothing.
    if adds {
        f.adds = Some(vec![key.clone()]);
    } else {
        f.evicts = Some(key.clone());
    }
    f.kind = if adds {
        SeatKind::Offer
    } else {
        SeatKind::Unseat
    };
    f.scope = Some(
        if ctx.founding_carries_room {
            SCOPE_KEY
        } else {
            SCOPE_SELF
        }
        .into(),
    );
    f.to = vec![key];
    f.conf = Some(Conf::Group);
    Ok(())
}

fn param_row(_row: &PRow, p: &Value, f: &mut SeatFacts, at: usize) {
    f.family_param = dimension_segment(p, at);
}

fn roster(row: &PRow, ctx: &SeatCtx<'_>, p: &Value, f: &mut SeatFacts) {
    f.kind = SeatKind::Offer;
    f.consensus_protocol = text_of(p, "consensus_protocol");
    f.group_kind = text_of(p, "group_kind");
    f.cohort_subkind = member(p, "cohort_subkind")
        .and_then(Value::as_text)
        .map(str::to_owned);
    f.protocol_entrenched = member(p, "consensus_protocol_entrenched").and_then(|v| match v {
        Value::Bool(b) => Some(*b),
        _ => None,
    });
    // Kernel 0.13 (CC 2.7.8): what two versions of the record are compared by.
    f.regime_entrenched = fact(bool_of(p, "consensus_protocol_entrenched"));
    f.regime_policy = fact(member(p, "policy").map(|v| {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(ciris_verify_core::cde::encode(v)))
    }));
    f.regime_membership = fact(text_of(p, "membership").map(|m| m == "private"));
    let policy_secs = |m: &str| {
        let v = member(p, "policy").and_then(|pol| pol.get_text(m));
        v.and_then(Value::as_u64)
    };
    f.lone_admit_window =
        policy_secs("lone_admit_window_secs").map_or(LoneWindow::Unstated, LoneWindow::Secs);
    f.election_grace_secs = policy_secs("election_grace_secs");
    f.dissolves = member(p, "dissolved_at").is_some();
    f.admission_quorum_basis = member(p, "cohort_subkind_payload")
        .and_then(|v| v.get_text("infrastructure_constraint"))
        .and_then(|v| v.get_text("admission_quorum_basis"))
        .and_then(Value::as_text)
        .map(str::to_owned);
    f.declared_cohort = member(p, "declared_cohort")
        .and_then(Value::as_text)
        .map(str::to_owned);
    // Exactly one entry, else None: a wrong pick lets that key's countersign
    // decide an act with no end cutting it (crate seat.rs:2326, :2368); which
    // role the text means with several entries is with the Constitution.
    f.official = member(p, "designated_officials")
        .and_then(Value::as_map)
        .and_then(|m| match m {
            [(_, v)] => v.as_text().map(str::to_owned),
            _ => None,
        });
    f.duties = texts_of(member(p, "policy").and_then(|pol| pol.get_text("duties")));
    let roster_members = members_of(p);
    let first = ids_of(&row.refs, ROLE_HEAD).is_empty();
    if first {
        f.conf = Some(Conf::Own);
        f.obj = Some(Obj::Row(row.id));
        // The id the founding record declares, as the 32 bytes its text
        // decodes to; a text that is no such id declares none.
        f.group_id = text_of(p, "group").as_deref().and_then(group_id_bytes);
        f.scope = Some(
            if f.cohort_subkind.as_deref() == Some(SUBKIND_INFRASTRUCTURE) {
                SCOPE_FOUNDER
            } else {
                SCOPE_MEMBER
            }
            .into(),
        );
        f.to = roster_members.iter().map(|(k, _)| k.clone()).collect();
        f.private_room = text_of(p, "membership").as_deref() == Some("private");
        f.duty_holders = member(p, "duty_holders")
            .and_then(Value::as_map)
            .map(|m| {
                m.iter()
                    .filter_map(|(d, ks)| Some((d.as_text()?.to_owned(), texts_of(Some(ks)))))
                    .collect()
            })
            .unwrap_or_default();
        // A family's wire carries no `duty_holders` (CC 2.6.1.4): its
        // founders are its members whose `role` is `founder`, presented as
        // the `founder` entry, which the crate reads under `founder_only`
        // (Kernel, 2026-12-01; the crate does not parse `members[]`).
        if f.group_kind.as_deref() == Some("family") {
            let founders = founders_of(&roster_members);
            if !founders.is_empty() {
                f.duty_holders = vec![(SCOPE_FOUNDER.into(), founders)];
            }
        }
    } else {
        f.conf = Some(Conf::Group);
        // A merge (two or more heads) seats its members in the row's own
        // scope, which the crate reads as `member`; one head is a change of
        // the record.
        let merge = f.head.len() >= 2;
        f.scope = Some(if merge { SCOPE_MEMBER } else { SCOPE_RECORD }.into());
        f.obj = text_of(p, "group").and_then(|g| group_obj(row, ctx, &g));
        // A founders' amendment: scope `record`, role `founder`, `to`
        // every key the version names with role `founder`, ONLY for an
        // infrastructure community and only where that set changes from the
        // head's. The crate reads `role` on a record change for that one act
        // and concludes nothing for any other stated role, so a family's and
        // a plain community's later version carry none (a family's founders
        // change only by seat acts) (Kernel, 2026-12-01).
        let infrastructure = f.cohort_subkind.as_deref() == Some(SUBKIND_INFRASTRUCTURE);
        if !merge && infrastructure {
            let mut founders = founders_of(&roster_members);
            founders.sort();
            let changed = ctx.head_founders.as_ref().is_none_or(|h| {
                let mut h = h.clone();
                h.sort();
                h != founders
            });
            if !founders.is_empty() && changed {
                f.role = Some(SCOPE_FOUNDER.into());
                f.to = founders;
            }
        }
        if merge {
            f.merge = true;
            f.merge_members = roster_members.iter().map(|(k, _)| k.clone()).collect();
            f.to = f.merge_members.clone();
        }
    }
}

fn membership(row: &PRow, ctx: &SeatCtx<'_>, p: &Value, f: &mut SeatFacts) {
    let leaf = dimension_segment(p, 1);
    let group = text_of(p, "group");
    let group_obj_ = group.as_deref().and_then(|g| group_obj(row, ctx, g));
    match leaf.as_deref() {
        Some("widening") | Some("removal") => {
            let widening = leaf.as_deref() == Some("widening");
            f.kind = if widening {
                SeatKind::Offer
            } else {
                SeatKind::Unseat
            };
            f.conf = Some(Conf::Group);
            // INTERIM(Kernel 0.5.x): the crate will resolve the word from the
            // row's shape. KERNEL ANSWERS section 32: a COUNTED widening or
            // removal (no author, several statements over one payload) with no
            // window landing is counted under the room's declared
            // `consensus_protocol`: `cosigned_act`. `community_invite` is the
            // window-landed path, which persist does not present in v62.0. A
            // caller's `ctx.policy` wins.
            if f.policy.is_none() && counted(row) && row.voices.len() > 1 {
                f.policy = Some(POLICY_COSIGNED_ACT.into());
            }
            f.to = text_of(p, "member").into_iter().collect();
            f.scope = Some(
                if ctx.subject_is_agent {
                    SCOPE_AGENT
                } else {
                    SCOPE_MEMBER
                }
                .into(),
            );
            f.obj = group_obj_;
            if widening {
                f.role = text_of(p, "role");
                // The grant the widening stands on (N3); the bundle is that
                // grant's `refs.head`, which the root lane reads.
                f.bundle = one_of(&row.refs, ROLE_STANDS_ON);
            }
        }
        Some("acceptance") => {
            f.kind = SeatKind::Accept;
            // The acceptance states the scope of the offer it accepts: the
            // payload `role`, else the roster seat of its signer: `agent` where
            // the signer's own key record is typed agent (`subject_is_agent`,
            // the offer for an agent is at scope `agent`: ADOPTING, "An AI
            // agent's key"), else `member`.
            f.scope = Some(text_of(p, "role").unwrap_or_else(|| {
                if ctx.subject_is_agent {
                    SCOPE_AGENT
                } else {
                    SCOPE_MEMBER
                }
                .into()
            }));
            f.obj = group_obj_;
            // Kernel 0.6: the proposal it answers.
            f.answers = one_of(&row.refs, ROLE_ANSWERS);
            if ctx.answered_is_grant {
                f.of_row = one_of(&row.refs, ROLE_ANSWERS);
            }
        }
        Some("decline") => {
            f.kind = SeatKind::Decline;
            f.answers = one_of(&row.refs, ROLE_ANSWERS);
            f.obj = group_obj_;
        }
        Some("resignation") => {
            // Kernel 0.6: the crate derives what a resignation ends.
            f.kind = SeatKind::Withdraw;
            f.resigns = true;
            f.target = None;
            f.scope = None;
            f.obj = group_obj_;
        }
        Some("proposal") => {
            // Kernel 0.6: the invitation (CC 3.1.3.2 Admission).
            f.kind = SeatKind::Proposal;
            f.obj = group_obj_;
            f.to = texts_of(member(p, "subject_key_ids"));
            f.role = text_of(p, "role");
            f.expires = member(p, "expires_at").and_then(Value::as_i64);
        }
        // `keeps` is `Other` with the group as its object.
        Some("keeps") => {
            f.obj = group_obj_;
        }
        _ => {}
    }
}

fn delegates(
    row: &PRow,
    ctx: &SeatCtx<'_>,
    p: &Value,
    f: &mut SeatFacts,
) -> Result<(), SeatPresentError> {
    f.kind = SeatKind::Offer;
    f.to = vec![row.sub.clone()];
    let tokens = texts_of(member(p, "scope"));
    f.sub = tokens.iter().any(|t| t == SUB_DELEGATION);
    let tokens: Vec<Word> = tokens.into_iter().filter(|t| t != SUB_DELEGATION).collect();
    if tokens.len() > 1 {
        return Err(SeatPresentError::SplitNotReadable {
            row: row.id,
            why: "several scope tokens on one row (crate gap, Kernel 0.5.3)",
        });
    }
    f.scope = tokens.first().cloned();
    let room = text_of(p, "community_id").or_else(|| text_of(p, "family_id"));
    if counted(row) {
        f.obj = room.and_then(|g| group_obj(row, ctx, &g));
        f.conf = Some(Conf::Group);
        return Ok(());
    }
    // KERNEL_ANSWERS section 8. Own key (no room named): `Obj::Key(signer)`,
    // `Conf::Own`. Over a room: `Own` only for the room's founding key;
    // otherwise `Seat` under the ONE live seat; with neither, or a room that
    // does not resolve, the row is not a seat offer (`Other`).
    let Some(room) = room else {
        f.obj = Some(Obj::Key(row.signer.clone()));
        f.conf = Some(Conf::Own);
        return Ok(());
    };
    f.obj = group_obj(row, ctx, &room);
    // CC 4.5.5: a duty delegated under a seat the row itself names is a
    // deputy's edge and seats nobody; a conferral of the seat names none.
    // `under` is what the wire states and nothing else: the Kernel reads it so.
    let deputy = f.under.is_some()
        && f.scope.as_deref().is_some_and(|s| {
            // The crate's own reading of a duty: the scope's first segment.
            let duty = s.split(':').next().unwrap_or(s);
            duty == "duty"
                || crate::ask::in_force::DUTY_SCOPES.contains(&duty)
                || ctx.room_duties.iter().any(|d| d == duty)
        });
    let conf = if f.obj.is_none() || deputy {
        None
    } else if ctx.signer_founds_room {
        Some(Conf::Own)
    } else if f.under.is_some() {
        Some(Conf::Seat)
    } else {
        None
    };
    if conf.is_none() {
        f.kind = SeatKind::Other;
        f.to.clear();
        f.scope = None;
        f.sub = false;
        f.obj = None;
        f.under = None;
    }
    f.conf = conf;
    Ok(())
}

// ---------------------------------------------------------------------------
// Group ids, the self roster's founding row, the room-key check
// ---------------------------------------------------------------------------

/// The 32 bytes a group id text decodes to: `group-` followed by the unpadded
/// base64url of a 32-byte SHA-256. `None` where the prefix or the length is
/// wrong, or the text is not base64url.
///
/// EVERY group id passed to the crate's `seat::group_of` must go through THIS
/// function, the same one [`SeatFacts::group_id`] uses: the crate compares ids
/// by equality only (`group_of`), so a founding row's `group_id()` and the id
/// a reference names must be the same 32 bytes. `overseen_by` and a seat row's
/// `bundle` are presented ALREADY RESOLVED to a founding row id (through
/// `group_of`), never the raw group id; they stay [`SeatCtx`] inputs.
#[must_use]
pub fn group_id_bytes(text: &str) -> Option<Id> {
    let body = text.strip_prefix(GROUP_PREFIX)?;
    let raw = URL_SAFE_NO_PAD.decode(body).ok()?;
    <[u8; 32]>::try_from(raw.as_slice()).ok().map(RowId)
}

/// A thin cut for a store with key records: EVERY [`CutSpec`] method is
/// `SeatCut`'s, unchanged; only `key_view` and `trust_root` (the store's own
/// readings, which the crate's cut leaves to the caller) are supplied. It
/// decides nothing: pass it wherever the crate asks for a spec.
pub struct PersistCut<'a> {
    /// The key lane (`key_end::KeyReading` over the store's one concluded set).
    pub key_view: Option<&'a dyn KeyView<Id, Key>>,
    /// The trust root this node reads, for a stalled recovery.
    pub trust_root: Option<&'a dyn RootView<Id, Key, Obj<Id, Key>>>,
    /// The device links the reader holds, for a conclusion rule to read beside
    /// a row's own past. Always the links of a reading concluded WITHOUT links
    /// (`seat::Links::of`), never of one that had them.
    pub links: Option<&'a super::k5::seat::Links<'a, PRow>>,
    /// Kernel 0.7.16 `held_records`: the key records the reader holds
    /// beside a row's own past ([`is_key_record`] over every presented row).
    /// A key's identity type is read from every record held, never from a
    /// founding's own past alone.
    pub held_records: &'a [&'a PRow],
    /// v63.6.0 (Kernel 0.12.1 `roster_memo`) — what this reading has read of
    /// the persons behind keys. It is keyed by row ids alone, so it belongs to
    /// ONE cut: the key view, the links and the records above are fixed for as
    /// long as it lives, and every step of a reading makes a new one.
    pub rosters: super::k5::seat::RosterMemo<Id, Key>,
}

/// A row presented as a key record: an offer of scope `registered` over a
/// key (the shape the crate's `held_records` reads).
#[must_use]
pub fn is_key_record(r: &PRow) -> bool {
    r.seat.kind == SeatKind::Offer
        && r.seat.scope.as_deref() == Some(SCOPE_REGISTERED)
        && matches!(r.seat.obj, Some(Obj::Key(_)))
}

impl CutSpec<PRow> for PersistCut<'_> {
    type Slot = <SeatCut as CutSpec<PRow>>::Slot;
    type Say = <SeatCut as CutSpec<PRow>>::Say;
    fn key_slot(&self, k: &Key) -> Self::Slot {
        <SeatCut as CutSpec<PRow>>::key_slot(&SeatCut, k)
    }
    fn held_records(&self) -> &[&PRow] {
        self.held_records
    }
    fn on_slots(&self, r: &PRow) -> BTreeSet<Self::Slot> {
        SeatCut.on_slots(r)
    }
    fn cuts_of(&self, r: &PRow) -> BTreeSet<Self::Slot> {
        SeatCut.cuts_of(r)
    }
    fn says(&self, r: &PRow) -> Self::Say {
        SeatCut.says(r)
    }
    fn need(&self, r: &PRow) -> usize {
        SeatCut.need(r)
    }
    fn rejects(&self, r: &PRow) -> Vec<Id> {
        SeatCut.rejects(r)
    }
    fn is_voice_for(&self, cosign: &PRow, cut: &PRow) -> bool {
        SeatCut.is_voice_for(cosign, cut)
    }
    fn trust_root(&self) -> Option<&dyn RootView<Id, Key, Obj<Id, Key>>> {
        self.trust_root
    }
    fn key_view(&self) -> Option<&dyn KeyView<Id, Key>> {
        self.key_view
    }
    fn links(&self) -> Option<&super::k5::seat::Links<'_, PRow>> {
        self.links
    }
    fn roster_memo(&self) -> Option<&super::k5::seat::RosterMemo<Id, Key>> {
        Some(&self.rosters)
    }
    /// The crate's rule for a landing, read under THIS cut (its key view and
    /// links), not the plain seat cut's.
    fn landing_stands(
        &self,
        c: &super::k5::layers::Concluded<'_, PRow>,
        law: &super::k5::seat::SeatLaw,
        l: usize,
        cut_counts: &dyn Fn(usize) -> bool,
    ) -> bool {
        super::k5::window::self_roster_stands(c, law, self, l, cut_counts)
    }
    /// v63.9.0 (Kernel 0.13; CC 4.5.13) — is a community without a duty holder locked
    /// there? The trait's own answer is always yes, so this has to be asked.
    fn room_locked(
        &self,
        c: &super::k5::layers::Concluded<'_, PRow>,
        law: &kseat::SeatLaw,
        room: &Obj<Id, Key>,
        untaken: &BTreeSet<Id>,
    ) -> bool {
        kseat::room_locked_in(c, law, self, room, untaken)
    }
    /// v63.9.0 (Kernel 0.13) — which acceptances of the election seat somebody.
    fn election_stands(
        &self,
        c: &super::k5::layers::Concluded<'_, PRow>,
        law: &kseat::SeatLaw,
        void: &BTreeSet<usize>,
        untaken: &BTreeSet<Id>,
    ) -> Option<BTreeSet<usize>> {
        Some(kseat::election_stands(c, law, self, void, untaken))
    }
    /// v63.9.0 (Kernel 0.13) — does an acceptance conclude over its own past?
    fn election_counts(
        &self,
        c: &super::k5::layers::Concluded<'_, PRow>,
        law: &kseat::SeatLaw,
        acceptance: usize,
        past: &[usize],
        untaken: &BTreeSet<Id>,
    ) -> bool {
        kseat::election_counts(c, law, self, acceptance, past, untaken)
    }
    /// v63.9.0 (Kernel 0.13; CC 3.3.4) — the landing of a family's lone admission of a
    /// member who lost every key.
    fn family_lone_stands(
        &self,
        c: &super::k5::layers::Concluded<'_, PRow>,
        law: &kseat::SeatLaw,
        l: usize,
        memo: &kseat::LoneMemo<Id>,
        cut_counts: &dyn Fn(usize) -> bool,
    ) -> bool {
        super::k5::window::family_lone_stands(c, law, self, l, memo, cut_counts)
    }
}

// ---------------------------------------------------------------------------
// The trait
// ---------------------------------------------------------------------------

impl super::k5::seat::SeatRow for PRow {
    type Word = Word;
    /// A key's own revocation spares an act of that key that states an instant
    /// before the revocation's stated moment (rows of the key before it
    /// stand, those at or after it are void). Every row states its instant, so
    /// the act-in-past arm is not needed; a revocation stating no moment
    /// spares nothing.
    fn revocation_spares(&self, act: &Self, _act_in_past: bool) -> bool {
        self.key
            .revocation
            .as_ref()
            .and_then(|(_, moment)| *moment)
            .is_some_and(|m| act.asserted_at_ms < m)
    }
    /// Does a key's own revocation state a moment (`revoked_after`)?
    fn revocation_bounded(&self) -> bool {
        matches!(self.key.revocation, Some((_, Some(_))))
    }
    /// v63.5.0 (Kernel 0.10.1; CC 2.4.1.1 "An end is a cut") — did this node
    /// hold the act before it held its key's end? The statement the REVOKED key
    /// signed on this row against that key's own revocation; another key's
    /// statement says nothing of it, equal instants are not first, and an
    /// unknown instant is no. This node's fact: another may answer otherwise.
    /// The Kernel asks the act's own date beside it: held first saves no act
    /// dated at or after the stated moment.
    ///
    /// v63.5.0 (Kernel 0.11): `end` may be a ROTATION record, which both keys
    /// sign. The key that ended is then the OLD one, and its own statement on
    /// that record is the end's.
    fn held_first(&self, end: &Self) -> bool {
        let rotated = || {
            super::k5::key_end::KeyEndRow::record(end)
                .and_then(|r| r.succ_of)
                .or(end.seat.rotates.as_ref().map(|(old, _)| old))
        };
        let Some(k) = end.key.revocation.as_ref().map(|(k, _)| k).or_else(rotated) else {
            return false;
        };
        let first = |r: &Self| {
            r.voices
                .iter()
                .filter(|v| v.key == *k)
                .filter_map(|v| v.first_held_us)
                .min()
        };
        matches!((first(self), first(end)), (Some(a), Some(e)) if a < e)
    }
    fn trusted_through(&self) -> &[Id] {
        &self.seat.trusted_through
    }
    fn content_flag(&self) -> bool {
        self.is_content_flag()
    }
    fn seat_kind(&self) -> SeatKind {
        self.seat.kind
    }
    fn word(s: &'static str) -> Word {
        s.into()
    }
    fn author(&self) -> Option<&Key> {
        self.seat.author.as_ref()
    }
    fn to(&self) -> &[Key] {
        &self.seat.to
    }
    fn scope(&self) -> Option<&Word> {
        self.seat.scope.as_ref()
    }
    fn obj(&self) -> Option<Obj<Id, Key>> {
        self.seat.obj.clone()
    }
    fn conf(&self) -> Option<Conf> {
        self.seat.conf
    }
    fn under(&self) -> Option<&Id> {
        self.seat.under.as_ref()
    }
    fn cosigners(&self) -> &[Key] {
        &self.seat.cosigners
    }
    fn subjects(&self) -> &[Key] {
        &self.seat.subjects
    }
    fn sub(&self) -> bool {
        self.seat.sub
    }
    fn head(&self) -> &[Id] {
        &self.seat.head
    }
    fn key_revocation(&self) -> Option<&Key> {
        self.seat.key_revocation.as_ref()
    }
    fn consensus_protocol(&self) -> Option<&Word> {
        self.seat.consensus_protocol.as_ref()
    }
    fn cohort_subkind(&self) -> Option<&Word> {
        self.seat.cohort_subkind.as_ref()
    }
    fn group_kind(&self) -> Option<&Word> {
        self.seat.group_kind.as_ref()
    }
    fn official(&self) -> Option<&Key> {
        self.seat.official.as_ref()
    }
    fn overseen_by(&self) -> Option<&Id> {
        self.seat.overseen_by.as_ref()
    }
    fn family_param(&self) -> Option<&Word> {
        self.seat.family_param.as_ref()
    }
    fn outcome(&self) -> Option<&Word> {
        self.seat.outcome.as_ref()
    }
    fn agent_registration(&self) -> bool {
        self.seat.agent_registration
    }
    fn answers(&self) -> Option<&Id> {
        self.seat.answers.as_ref()
    }
    fn says(&self) -> Option<&Word> {
        self.seat.says.as_ref().or(self.win.says.as_ref())
    }
    fn expires(&self) -> Option<i64> {
        self.seat.expires
    }
    fn asserted(&self) -> Option<i64> {
        self.seat.asserted
    }
    fn user_registration(&self) -> bool {
        self.seat.user_registration
    }
    fn node_registration(&self) -> bool {
        self.seat.node_registration
    }
    fn resigns(&self) -> bool {
        self.seat.resigns
    }
    fn target_key(&self) -> Option<&Key> {
        self.seat.target_key.as_ref()
    }
    fn protocol_entrenched(&self) -> Option<bool> {
        self.seat.protocol_entrenched
    }
    fn admission_quorum_basis(&self) -> Option<&Word> {
        self.seat.admission_quorum_basis.as_ref()
    }
    fn dissolves(&self) -> bool {
        self.seat.dissolves
    }
    fn bundle(&self) -> Option<&Id> {
        self.seat.bundle.as_ref()
    }
    fn role(&self) -> Option<&Word> {
        // Kernel (2026-12-01): `member` IS the member scope, so a row stating
        // `role: "member"` states no role beyond membership. (The crate reads
        // it so itself from 0.6.8; presenting None stays correct.)
        self.seat.role.as_ref().filter(|r| r.as_str() != "member")
    }
    fn regime(&self) -> Option<&Word> {
        self.seat.regime.as_ref()
    }
    fn lifts(&self) -> bool {
        self.seat.lifts
    }
    fn policy(&self) -> Option<&Word> {
        self.seat.policy.as_ref()
    }
    fn counted(&self) -> Option<&Word> {
        self.seat.counted.as_ref()
    }
    fn over(&self) -> Option<Obj<Id, Key>> {
        self.seat.over.clone()
    }
    fn need(&self) -> Option<usize> {
        self.seat.need
    }
    fn of(&self) -> Option<&Id> {
        self.seat.of_row.as_ref()
    }
    fn target(&self) -> Option<&Id> {
        self.seat.target.as_ref()
    }
    fn cites(&self) -> &[Id] {
        &self.seat.cites
    }
    fn duties(&self) -> &[Word] {
        &self.seat.duties
    }
    /// Whether the PAYLOAD carries the member, an empty one too (CC 4.5.4): not
    /// the entry a family's founders are presented as.
    fn duty_holders_carried(&self) -> bool {
        self.payload
            .as_ref()
            .is_some_and(|p| p.get_text("duty_holders").is_some())
    }
    fn duty_holders(&self) -> &[(Word, Vec<Key>)] {
        &self.seat.duty_holders
    }
    fn merge(&self) -> bool {
        self.seat.merge
    }
    fn merge_members(&self) -> &[Key] {
        &self.seat.merge_members
    }
    fn weights(&self) -> &[(Key, u64)] {
        &self.seat.weights
    }
    fn ranking(&self) -> &[Key] {
        &self.seat.ranking
    }
    fn signing_key(&self) -> Option<&Key> {
        self.seat.signing_key.as_ref()
    }
    fn room(&self) -> Option<Obj<Id, Key>> {
        self.seat.room.clone()
    }
    fn licence_classes(&self) -> Option<&[(Word, bool)]> {
        self.seat.licence_classes.as_deref()
    }
    fn declared_cohort(&self) -> Option<&Word> {
        self.seat.declared_cohort.as_ref()
    }
    fn private_room(&self) -> bool {
        self.seat.private_room
    }
    fn rotates(&self) -> Option<(&Key, &Key)> {
        self.seat.rotates.as_ref().map(|(a, b)| (a, b))
    }
    fn group_id(&self) -> Option<&Id> {
        self.seat.group_id.as_ref()
    }
    fn landing(&self) -> Option<(&Id, &Word)> {
        self.seat.landing.as_ref().map(|(i, w)| (i, w))
    }
    fn evicts(&self) -> Option<&Key> {
        self.seat.evicts.as_ref()
    }
    fn adds(&self) -> Option<&[Key]> {
        self.seat.adds.as_deref()
    }
    fn regime_entrenched(&self) -> Fact<bool> {
        self.seat.regime_entrenched
    }
    fn regime_policy(&self) -> Fact<&Word> {
        match &self.seat.regime_policy {
            Fact::Unread => Fact::Unread,
            Fact::Unstated => Fact::Unstated,
            Fact::Stated(w) => Fact::Stated(w),
        }
    }
    fn regime_membership(&self) -> Fact<bool> {
        self.seat.regime_membership
    }
    fn lone_admit_window(&self) -> LoneWindow {
        self.seat.lone_admit_window
    }
    fn target_kind(&self) -> Option<MachineKind> {
        self.seat.target_kind
    }
    fn election_id(&self) -> Option<ElectionId<Id, Key>> {
        self.seat.election_id.clone()
    }
    fn set(&self) -> &[Id] {
        &self.seat.election_set
    }
    fn window_cand(&self) -> Option<&Key> {
        self.seat.window_cand.as_ref()
    }
    fn window_held(&self) -> Option<&Id> {
        self.seat.window_held.as_ref()
    }
    fn election_grace_secs(&self) -> Option<u64> {
        self.seat.election_grace_secs
    }
}
