//! Seat answers the host asks of the store: is this key a member of this
//! room, who receives a wrap, what kind of roster change concluded, and
//! whether a device's add has concluded (the door's question). Lane ASK-SEATS.
//!
//! Every answer is the rule crate's over rows gathered by [`super::rows`] and
//! presented by [`crate::present`]. Nothing here decides a rule. Each function
//! takes a directory handle and a question, GATHERS the rows the crate needs
//! for it (WIRE_MAP section 8), leaves out each row whose past is not all held
//! ([`stalled_rows`]: only one asked for by id, or a room's founding row, makes
//! the reading wait, [`AskError::Waiting`]), PRESENTS each row, CONCLUDES the
//! set with the crate and returns what the crate says.
//!
//! # The rows gathered (WIRE_MAP section 8, "Rows to present, per function")
//!
//! - ROOM (`concluded_room` and everything on top of it). Item 1: the room's
//!   founding row and every held row OVER it (`rows::over_in`: rows whose
//!   causal past contains the founding row: concurrent cuts, tips, held
//!   growth), kept to the families the seat law reads
//!   ([`seat_families`]); a content row that merely names a head is no seat
//!   row and is not gathered. Item 2: the key lane of every key those rows
//!   name or are signed by (`rows::key_lane`, a fixpoint by names and keys: the
//!   keys' `key:record` rows, their `key:revocation` rows, their self roster
//!   rows, the persons those rows name). Everything gathered is closed under
//!   what it NAMES (a row's past), and loaded as one [`RowSet`].
//! - PERSON (`person_keys`, `person_at`, `row_concluded`,
//!   `occurrence_concluded`): item 2 alone, from the key asked about (and
//!   the keys of the row asked at).
//! - Item 3 (the reader's own rows) is not gathered: every answer here is read
//!   for no reader (`Seats::new(.., None)`, `KeyReading::reader` `None`).
//!
//! # How a row is presented (every `SeatCtx` / `KeyCtx` input, and its ruling)
//!
//! Rows are presented in causal order (a row after every row it names), so
//! every input that reads another row reads an ancestor already presented.
//!
//! - `resolve_group`: `seat::group_of` over the presented FOUNDING
//!   `group:roster` rows (no `refs.head`); rivals resolve to nothing
//!   (CALLER_DUTIES: rivals conclude nothing, no wait). Every group id goes
//!   through `group_id_bytes` (KERNEL_ANSWERS 3).
//! - `key_record_role` (KERNEL_ANSWERS 14, 19): a `key:record` of a key that
//!   is its OWN identity (`author` equals `sub`) and whose `identity_type`
//!   holds `user` is the genesis key's. One that names no other held record
//!   of the same key (under any `refs` member: `target`, or the `also.cites`
//!   Verify's minter writes) is the FIRST record,
//!   [`KeyRecordRole::GenesisFirst`] (the self roster's founding row); one
//!   that names such a record is a renewal, [`KeyRecordRole::KeyLaneOnly`];
//!   any other record (a device's, an agent's, a node's, an accord holder's,
//!   a rotation's new key) is [`KeyRecordRole::Registered`]. Every record
//!   that begins a key's self ([`begins_a_self`]) is presented as a founding
//!   (Kernel 0.8.1: the crate reads them as the key's one genesis head), and
//!   a self and a voice of one key are read apart. Not decided
//!   ([`AskError::UndecidedAt`]): first records of one key naming two
//!   rooms, and first records of one room that disagree on whether the
//!   voice is an agent's.
//! - `self_roster_founding` (an occurrence and its revocation): the ONE
//!   `GenesisFirst` record `refs.head` / `further_heads` walk back to
//!   (KERNEL_ANSWERS 1, 14; WIRE_MAP: the first occurrence's head names the
//!   genesis key's own record). A walk reaching none or several leaves the
//!   input absent, and `derive` refuses the row.
//! - `rotation`: `(predecessor, the record's key)` from the key lane's own
//!   `succ_of` after `keys::derive`.
//! - `KeyCtx::predecessor_key`: the `sub` of the held `key:record` that
//!   `refs.target` names; a target that is not a held record leaves it absent
//!   and the row is refused.
//! - `KeyCtx::roster_end`: an `identity:occurrence_revocation`'s
//!   `occurrence_key_id`. The crate reads it only for an id of
//!   `seat::self_roster_ends` (r116).
//! - `KeyCtx::cover`: never supplied: no row here is an attestation or an
//!   edge (`KeyEndRow::statement`); seat rows are judged by their signed
//!   instant (`KeyEndRow::instant`).
//! - `policy`, `counted` (**T**): `seat::act_of` over the row as first
//!   derived, then `seat::policy_for`. A FIXED act states the table's one
//!   policy word. An act whose choice is `row` is a decision the wire does
//!   not carry: the word comes from the row's shape (section 32), which
//!   `present::seat::derive` sets. `counted` is
//!   the act's own body as ADOPTING states it: `duty` for the duty holders'
//!   acts, the founding row's scope for a self roster or a voice's roster,
//!   `founder` over an infrastructure community, `holder` over an accord,
//!   nothing otherwise (the crate's own `body_of` is private: DRY(lead)).
//!   `over`, `need`, `regime`: absent.
//! - `subject_is_agent` (G17): whether the place that the row gives, or the
//!   seat that it ends, is an agent's, read at the row that gives it over that
//!   row's own past ([`Place::is_an_agents`]).
//! - `election`, `election_set`, `window_cand`: read off the row's own names
//!   ([`election_of`]);
//! - `answered_is_grant`: the family of the
//!   held row `refs.answers` names.
//! - `resignation_target` (G9, section 31 item 4): see [`resignation_target`]; formerly the `Live.offer` of every
//!   live seat of the resignation's SIGNER over the room, read from `Seats`
//!   over the presented rows in the past of the heads the resignation names.
//! - `target_seat` (G10): the `to`, scope and object of the held row a counted
//!   `withdraws` targets, as presented.
//! - `signer_founds_room`: the room's founding row lists the row's signer.
//! - Never produced (left at the default): `withdraw_scope`, `reader_ack_room`, `receipt_heads`,
//!   `takedown_of`. See the report's NEEDS A RULE.
//!
//! # What is not answered here
//!
//! Voice rosters (a private room, KERNEL_ANSWERS_SEAT 25) are presented: a
//! record carrying `room` whose key is its own identity and that names no
//! earlier record of the key is `RoomFirst` (a node's founds nothing);
//! `founding_carries_room` is read by walking an occurrence's `refs.head`
//! back to the founding record and checking that record carries `room`.
//!
//! Held, not presented (section 31 item 1, RULED): a device's or further room
//! key's own record whose add has not concluded; the only names dropped for it
//! are the `refs.also.cites` entries of the rows that cite it. A row that names
//! it under any other member waits, by itself.
//!
//! Not expressible: any window row among the gathered rows (the lone path,
//! KERNEL_ANSWERS_SEAT 21); a wire row that would present as several crate rows
//! under one id (`Graph::new` keeps the first); a counted unseat of a duty
//! (recall or withdrawal: the wire does not say). Such a row is read as a row of
//! no kind and stops nobody's reading; a member's is told
//! ([`Presented::unread_about`]), and one asked for by id is `UndecidedAt`. The
//! admission word comes from the row's shape (section 32).

use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::key_end::{self, KeyReading};
use crate::present::k5::layers::{self, Concluded, Past};
use crate::present::k5::seat::{
    self, Act, Choice, CommunityKind, Obj, RosterChange, SeatKind, SeatLaw, Seats, StatementVoice,
    AGENT, NODE,
};
use crate::present::k5::window as kwindow;
use crate::present::keys::{self as key_lane, KeyCtx, KeyDeriveError};
use crate::present::seat::{
    group_id_bytes, KeyRecordRole, PersistCut, SeatCtx, SeatPresentError, TargetSeat,
    SUBKIND_INFRASTRUCTURE,
};
use crate::present::tables::seat_law;
use crate::present::{Id, Key, PRow, PresentError, Word};

use super::rows::{self, Incomplete, RowSet};

mod counted_cites;
mod devices_read;
mod machine_place;
mod removal_asks;
mod removal_steps;
mod restart;
pub mod room_content;
use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{identity_ref, identity_ref_thumbprint};
use ciris_verify_core::namespace_match::family_id;
pub use counted_cites::{counted_cites, keeps_cites, CountedCites};
pub(crate) use counted_cites::{
    given_to_the_room, is_placed_for_the_room, resignations_to_name, By,
};
pub(crate) use devices_read::devices_of_read_in;
pub use devices_read::{devices_of_read, gap_adding, DevicesRead};
pub(crate) use machine_place::{is_seated_as_a_machine, MachinePlace};
pub use removal_asks::{removal_requests_against, AskedRemoval, RemovalAsks};
pub use removal_steps::{
    device_removal_next, device_removal_next_citing, next_list_change, room_key_removal_next,
    ListChange, RemovalStep,
};
pub use restart::{restart_pending, RestartError, Restarted};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

mod act_targets;
mod behind;
mod dropped_rows;
#[cfg(test)]
mod fixtures;
mod kept_reading;
mod life_signs;

// The door asks it once the host's facts and the measurements are in.
#[allow(dead_code)]
pub(crate) mod refused;

pub(crate) use kept_reading::{keep_answer, kept_answer};
mod kept_sets;
pub(crate) use kept_sets::KeptSets;
#[cfg(all(test, feature = "sqlite"))]
mod payload_only_tests;
mod stalled_rows;
mod trusted_names;
mod window_rows;

// ---------------------------------------------------------------------------
// Wire spellings (family prefixes of the registry, as `present::seat` and
// `present::keys` spell them; payload members the wire map names).
// ---------------------------------------------------------------------------

const P_ROSTER: &str = "group:roster";
const P_MEMBERSHIP: &str = "membership:{stage}";
const P_DELEGATES: &str = "self:delegates_to";
const P_OWNERSHIP: &str = "ownership:{relation}:{target_kind}:{version}";
const P_KEY_RECORD: &str = "key:record";
const P_KEY_REVOCATION: &str = "key:revocation";
const P_OCCURRENCE: &str = "identity:occurrence";
const P_OCCURRENCE_REVOCATION: &str = "identity:occurrence_revocation";
pub(crate) const P_WINDOW: &str = "window:{state}";
const P_ACK: &str = "act:ack";
const P_BALLOT: &str = "ballot:moderator";
const P_BALLOT_ACCEPTANCE: &str = "ballot:moderator_acceptance";
const P_BALLOT_DECLINE: &str = "ballot:moderator_decline";
/// v63.9.0 (CC 3.1.3): the counted row that ends one holder's seat for one duty.
const P_DUTY_END: &str = "duty_seat:end";
pub(crate) const P_QUARANTINE: &str = "quarantine:{state}";
const P_SLASHING: &str = "slashing:{outcome}";
pub(crate) const P_TAKEDOWN: &str = "takedown_notice:{basis}";
const P_RECONSIDERATION: &str = "reconsideration:{grounds}";
const P_OBJECTION: &str = "objection:{state}";
const P_CONTENT_CLASS: &str = "content_class:{class}";
/// A member's ballot on a report, and a moderator's keep of the item.
const P_BALLOT_ON_REPORT: &str = "ballot:moderation_action";

const ROLE_HEAD: &str = "head";
const ROLE_FURTHER_HEADS: &str = "further_heads";
const ROLE_TARGET: &str = "target";
const ROLE_ANSWERS: &str = "answers";
const ROLE_CITES: &str = "also:cites";

/// The pinned tables, vendored by the Constitution lane (`src/federation/namespace`).
const POLICY_JSON: &str = include_str!("../federation/namespace/governance_policy.json");
const ACTS_TSV: &str = include_str!("../federation/namespace/governance_policy_acts.tsv");

const WHAT_ROW_CHOICE: &str = "the act takes one of several policy rows (acts table choice `row`) and the row is not a counted one that may take cosigned_act: KERNEL_ANSWERS_SEAT section 32";
const WHAT_TWO_ROOMS: &str = "first key records of one key that begin several lists: which of them is the list asked for is not told";
const WHAT_AFFILIATION: &str =
    "the body an affiliation's counted act is counted over (officers) is not produced here";
const WHAT_NOT_OCCURRENCE: &str = "the row asked about is not an identity:occurrence";
const WHAT_LONE_PATH: &str = "a window row (window:{state}) bears on a gathered roster; the window lane is not presented here yet, so the lone path of KERNEL_ANSWERS_SEAT 21 cannot be read";
const WHAT_RESIGNATION_TARGET: &str = "the member's own acceptance of the stay at the resignation's head is not exactly one row in the gathered set";
const WHAT_SPLIT: &str = "one wire row yields several crate rows under one id and the crate keeps only the first (graph.rs): how split rows are presented is asked of Kernel";
const WHAT_RECALL: &str = "a counted unseat of a duty reads as a recall or as the duty holders' withdrawal by its `counted` body, which the wire does not state";
pub(crate) const WHAT_UNREAD_ABOUT: &str = "a member's row that names the act cannot be expressed to the crate, so whether the act is in force is not known";
const WHAT_UNPROVEN_DEVICE: &str = "the row asked for names the key:record of a device that no list has yet, as more than a cite: it waits for the device to be on its list";

/// A group id: the 32 bytes the text `group-...` decodes to, or the digest of
/// the room's founding row (the crate resolves either by `seat::group_of`).
pub type GroupId32 = [u8; 32];

/// The text a [`GroupId32`] is written as: `group-` and unpadded base64url.
#[must_use]
pub fn group_text(gid: &GroupId32) -> String {
    use base64::Engine as _;
    format!(
        "group-{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(gid)
    )
}

/// The [`GroupId32`] a `group-...` text names (the one transform every group
/// id goes through: `present::seat::group_id_bytes`).
#[must_use]
pub fn group_id32(text: &str) -> Option<GroupId32> {
    group_id_bytes(text).map(|r| r.0)
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a row could not be presented.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PresentFault {
    /// The seat view refused the row (a wire value it needs is absent).
    Seat(SeatPresentError),
    /// The key lane refused the row (an unresolved `refs.target`).
    Key(KeyDeriveError),
}

/// Why a seat question was not answered.
#[derive(Debug, thiserror::Error)]
pub enum AskError {
    /// A directory read failed.
    #[error("directory: {0}")]
    Directory(Box<crate::federation::Error>),
    /// Gathering held rows failed.
    #[error("gather: {0}")]
    Gather(#[from] rows::Error),
    /// A held row could not be presented.
    #[error("row {row:?} cannot be presented: {error:?}")]
    Present {
        /// The row.
        row: RowId,
        /// Why.
        error: PresentFault,
    },
    /// The set gathered is incomplete: the crate is not asked over it.
    #[error("waiting on {lacks:?} (not presentable: {not_presentable:?})")]
    Waiting {
        /// Named rows not held.
        lacks: Vec<RowId>,
        /// Held rows that cannot be presented as one row yet.
        not_presentable: Vec<(RowId, PresentError)>,
    },
    /// A step needs a decision the crate does not make.
    #[error("undecided: {what}")]
    Undecided {
        /// What is undecided.
        what: &'static str,
    },
    /// As `Undecided`, naming the row it is undecided about.
    #[error("undecided at {row:?}: {what}")]
    UndecidedAt {
        /// What is undecided.
        what: &'static str,
        /// The row.
        row: RowId,
    },
    /// A key asked to score itself: the subject of a capacity score cannot be
    /// its own scorer (CC 3.4.5).
    #[error("the subject cannot score itself (CC 3.4.5)")]
    SelfScoring,
    /// The seat law could not be built from the vendored tables.
    #[error("the seat law: {0}")]
    Law(String),
    /// No founding row is held under the group id (`seat::group_of`: none).
    #[error("no founding row is held under the group id")]
    NoRoom,
    /// Several founding rows are held under the group id
    /// (`seat::group_of`: `Rivals`): the reference concludes nothing.
    #[error("rival founding rows {0:?}")]
    Rivals(Vec<RowId>),
}

impl From<crate::federation::Error> for AskError {
    fn from(e: crate::federation::Error) -> Self {
        AskError::Directory(Box::new(e))
    }
}

impl From<Incomplete> for AskError {
    fn from(i: Incomplete) -> Self {
        AskError::Waiting {
            lacks: i.lacks,
            not_presentable: i.not_presentable,
        }
    }
}

// ---------------------------------------------------------------------------
// Small readers over a raw row (no rule: a member read as the wire states it)
// ---------------------------------------------------------------------------

/// Whether an authored conferral over a room is the room's founders': the
/// founding row's own signer signed it, or its proven author is a person the
/// founding record lists as a founder, whichever of that person's devices
/// signed it. A row with no proven author counts by its signer alone.
fn founds_room(
    signer: &str,
    author: Option<&str>,
    founding_signer: &str,
    founders: &[Key],
) -> bool {
    founding_signer == signer || author.is_some_and(|a| founders.iter().any(|f| f == a))
}

fn fam(row: &PRow, prefix: &str) -> bool {
    row.family == family_id(prefix)
}

fn names_of(row: &PRow, roles: &[&str]) -> Vec<RowId> {
    row.refs
        .iter()
        .filter(|n| roles.contains(&n.role.as_str()))
        .map(|n| n.row)
        .collect()
}

fn member<'p>(row: &'p PRow, name: &str) -> Option<&'p Value> {
    row.payload.as_ref().and_then(|p| p.get_text(name))
}

fn text_member(row: &PRow, name: &str) -> Option<String> {
    member(row, name)?.as_text().map(str::to_owned)
}

/// The text members of a set (a tagged or plain array) or one text.
// DRY(lead): `present::keys::texts` is private; this is its twin.
fn texts(v: &Value) -> Vec<&str> {
    match v {
        Value::Tag(_, inner) => texts(inner),
        Value::Array(a) => a.iter().filter_map(Value::as_text).collect(),
        Value::Text(t) => vec![t.as_str()],
        _ => Vec::new(),
    }
}

fn identity_types(row: &PRow) -> Vec<String> {
    member(row, "identity_type")
        .map(|v| texts(v).into_iter().map(str::to_owned).collect())
        .unwrap_or_default()
}

fn carries_room(row: &PRow) -> bool {
    member(row, "room").is_some_and(|v| !matches!(v, Value::Null))
}

/// The families the seat law and the key lane read: a held row of another
/// family (content) is no seat row and is not gathered as one.
// DRY(lead): `present::seat`'s `P_*` constants are private; these are the
// same prefixes.
pub(crate) fn seat_families() -> &'static BTreeSet<String> {
    static FAMILIES: std::sync::LazyLock<BTreeSet<String>> =
        std::sync::LazyLock::new(families_of_the_seat_law);
    &FAMILIES
}

/// Whether `family` is one of [`seat_families`].
pub(crate) fn is_seat_family(family: &str) -> bool {
    seat_families().contains(family)
}

fn families_of_the_seat_law() -> BTreeSet<String> {
    [
        P_ROSTER,
        P_MEMBERSHIP,
        P_DELEGATES,
        P_OWNERSHIP,
        P_KEY_RECORD,
        P_KEY_REVOCATION,
        P_OCCURRENCE,
        P_OCCURRENCE_REVOCATION,
        P_WINDOW,
        P_ACK,
        P_BALLOT,
        P_BALLOT_ACCEPTANCE,
        P_BALLOT_DECLINE,
        P_DUTY_END,
        P_QUARANTINE,
        P_SLASHING,
        P_TAKEDOWN,
        P_RECONSIDERATION,
        P_OBJECTION,
    ]
    .iter()
    .map(|p| family_id(p))
    .collect()
}

/// Every identity reference a payload names, anywhere in it: "the keys
/// seated or named". A name-walk; nothing is judged.
fn named_keys(v: &Value, out: &mut BTreeSet<Key>) {
    match v {
        Value::Text(t) if identity_ref_thumbprint(t).is_some() => {
            out.insert(t.clone());
        }
        Value::Array(a) => a.iter().for_each(|x| named_keys(x, out)),
        Value::Map(m) => m.iter().for_each(|(k, x)| {
            named_keys(k, out);
            named_keys(x, out);
        }),
        Value::Tag(_, inner) => named_keys(inner, out),
        _ => {}
    }
}

fn keys_of_row(row: &PRow, out: &mut BTreeSet<Key>) {
    out.extend(row.voices.iter().map(|v| v.key.clone()));
    if identity_ref_thumbprint(&row.sub).is_some() {
        out.insert(row.sub.clone());
    }
    if let Some(p) = &row.payload {
        named_keys(p, out);
    }
}

// ---------------------------------------------------------------------------
// The seat law
// ---------------------------------------------------------------------------

fn law() -> Result<&'static SeatLaw, AskError> {
    static LAW: OnceLock<Result<SeatLaw, String>> = OnceLock::new();
    LAW.get_or_init(|| seat_law(POLICY_JSON, ACTS_TSV).map_err(|e| format!("{e:?}")))
        .as_ref()
        .map_err(|e| AskError::Law(e.clone()))
}

// ---------------------------------------------------------------------------
// GATHER
// ---------------------------------------------------------------------------

/// What an ask is about: a room (its founding row), rows, keys. All of it is the question a
/// reading is kept under ([`kept_sets`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Seed {
    founding: Option<RowId>,
    /// The rows asked for by id: the reading waits for each of them.
    rows: Vec<RowId>,
    /// v63.10.0 — rows a caller found by a selector: those of an MLS group, the reports of an
    /// item and what answers them. They are read with the others; one whose past is not all held
    /// is left out as any other row, or waited for (`waits_for_members`).
    found: Vec<RowId>,
    /// One of `found` whose past is not all held is waited for where a key with a live seat
    /// signed it ([`stalled_rows`]).
    waits_for_members: bool,
    keys: Vec<Key>,
    /// v62.0.3 (Kernel's ruling on Server's three-node room): in a room read a
    /// membership change whose past is not all held is pending, one asked for
    /// by id as well: the caller finds it absent. Elsewhere a row asked for by
    /// id is waited for ([`stalled_rows`]).
    prune_stalled: bool,
    /// v62.8.0 — where given, the causal past an occurrence that cites its
    /// build is judged over: an occurrence that cites a build and is outside
    /// it is not seen.
    allowed: Option<BTreeSet<RowId>>,
    /// v62.8.0 -- an OWNER reading about this node: an owner binding of it
    /// that holds no proven voice of the node is no part of the reading (left
    /// out alone, never waited on, never followed): see
    /// [`foreign_owner_bindings`].
    owner_node: Option<Key>,
    /// v62.8.0 -- rows an owner reading leaves out, decided by
    /// [`owner_left_out`] (set on the inner reading that decides it).
    left_out: Option<BTreeSet<RowId>>,
    /// The reading asks whose voice a key is and nothing about duties: a
    /// delegation the seat lane cannot present (several scopes on one row) is
    /// read as a row of no kind. It stands in no device list. Neither does
    /// (v63.8.0) a row that adds a key to an agent or takes one off.
    signers_only: bool,
    /// v63.10.0 — the keys the reading answers for: whose word a row of theirs is, or which keys
    /// their list has. Where it cannot be told which list of such a key is meant, there is no
    /// answer ([`leaves_undecided`]).
    answers_for: Vec<Key>,
    /// v63.10.0 — the room (its group id, as text) that the caller reads, in which the lists are
    /// asked ([`list_here`]). It is the caller's to say, for what the answer is compared with: never
    /// taken from a row of somebody whose word is in question, who writes there what they like.
    at_room: Option<String>,
    /// v63.3.0 — the reading reads each asked row for its past alone
    /// (`person_at` reads the concluded rows in the past of `at`, never its
    /// kind): an asked receipt over several acts is read as a row of no kind
    /// that names every act it acknowledges.
    past_of_asked: bool,
}

/// A gathered row left out of a room read because its past is not all held:
/// the row, and the rows it waits on (lacking or held-not-presentable).
#[derive(Clone, Debug)]
struct Stalled {
    row: PRow,
    lacks: Vec<RowId>,
    /// v63.10.0 — a key with a live seat in a roster of the reading signed it: a change that is
    /// pending. Any other is nobody's word yet, and nothing waits for it.
    seated: bool,
}

/// The rows of `set` whose past (by `names`, within the set) reaches a row that is not held or
/// cannot be presented, each with those rows. With `objects`, a held signed object is a gap too.
fn gaps_in(set: &RowSet, objects: bool) -> BTreeMap<RowId, BTreeSet<RowId>> {
    let mut missing: BTreeSet<RowId> = set.lacks.iter().copied().collect();
    missing.extend(set.not_presentable.iter().map(|(id, _)| *id));
    if objects {
        missing.extend(set.objects.iter().copied());
    }
    let mut gaps: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
    if missing.is_empty() {
        return gaps;
    }
    // In causal order: what a row names was looked at before it.
    for id in topo(&set.rows) {
        let mut g: BTreeSet<RowId> = BTreeSet::new();
        for n in &set.rows[&id].names {
            if missing.contains(n) {
                g.insert(*n);
            }
            g.extend(gaps.get(n).into_iter().flatten().copied());
        }
        if !g.is_empty() {
            gaps.insert(id, g);
        }
    }
    gaps
}

/// Take the rows of `set` that have a gap ([`gaps_in`]) out of it. Returns them with what each
/// waits on; `set` is left complete.
fn prune_stalled(set: &mut RowSet, objects: bool) -> Vec<Stalled> {
    let gaps = gaps_in(set, objects);
    let mut out = Vec::new();
    for (id, lacks) in gaps {
        if let Some(row) = set.rows.remove(&id) {
            set.statements.remove(&id);
            out.push(Stalled {
                row,
                lacks: lacks.into_iter().collect(),
                seated: false,
            });
        }
    }
    set.lacks.clear();
    set.not_presentable.clear();
    out
}

async fn gather<D>(dir: &D, seed: &Seed) -> Result<(GatheredSet, Vec<Stalled>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    // v62.5.3 — over the store's kept state, whoever asks: a gather is a
    // pure read, and the kept generation is read as it starts, so it sees
    // everything committed. A seat reading asked outside a read door (the
    // host's `person_of_key`, `owned_nodes`, `node_member`) loaded every row
    // of its lane from the directory each time and kept none: on the seat,
    // 16,249 row reads in a minute in which 3 rows changed.
    crate::ask::rows::held(dir, Box::pin(gather_read(dir, seed))).await
}

/// The rows a room reading selects over the room `f`: the founding row, if
/// held, and every held row of the seat families over it, and the authored
/// `self:delegates_to` and membership rows that name the room by a payload
/// member (`community_id`, `family_id`, `group`) and by no `refs` name. The
/// ONE selector of the room.
///
/// # Errors
/// [`AskError`] from the store's reads.
async fn selected_over_room<D>(dir: &D, f: &RowId) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let families = seat_families();
    let mut ids: BTreeSet<RowId> = BTreeSet::new();
    let seeds = BTreeSet::from([*f]);
    ids.extend(rows::over_in(dir, &seeds, families).await?);
    // The founding row itself, held, whatever its family.
    if !rows::heads(dir, &[*f]).await?.is_empty() {
        ids.insert(*f);
    }
    // The scan cannot see payloads, so each candidate is loaded and read, once
    // ([`named_groups`]).
    let founder = RowSet::gather(dir, &[*f]).await?;
    let mut texts: BTreeSet<String> = BTreeSet::from([group_text(&f.0)]);
    texts.extend(founder.rows.get(f).and_then(|r| text_member(r, "group")));
    // An objection names the act it answers, not the room: where that act is
    // not held, only the payload says which room it belongs to. A live member's
    // objection is then waited for like any other row of theirs.
    let linked = linked_families();
    // v62.6.0 — by the family index: the rows of these families, not
    // every row of the store (still in id order).
    let mut cands: BTreeSet<RowId> = BTreeSet::new();
    for fam in linked {
        cands.extend(
            rows::rows_of_groups(dir, fam, &texts)
                .await?
                .into_iter()
                .filter(|i| !ids.contains(i)),
        );
    }
    // What a row states is in its id, proven or not, so its bytes say which groups it
    // names. Loaded as a row, one that nothing proves yet kept no room's reading.
    for i in named_groups::not_noted(&cands) {
        let held = dir.edition2_voices(&i).await?;
        let stated = held
            .first()
            .and_then(|st| crate::federation::edition2::liveness::statement_parts(st));
        if let Some((_, payload)) = stated {
            named_groups::note(i, &named_groups::of(&payload));
        }
    }
    let cands = named_groups::less_those_of_others(cands, &texts);
    let loaded = RowSet::gather(dir, &cands).await?;
    for (i, r) in &loaded.rows {
        let named = r.payload.as_ref().map(named_groups::of);
        if named.is_some_and(|n| n.iter().any(|g| texts.contains(g))) {
            ids.insert(*i);
        }
    }
    Ok(ids)
}

/// The families whose rows may name a room in their payload alone.
fn linked_families() -> &'static [String; 3] {
    static LINKED: std::sync::LazyLock<[String; 3]> = std::sync::LazyLock::new(|| {
        [
            family_id(P_DELEGATES),
            family_id(P_MEMBERSHIP),
            family_id(P_OBJECTION),
        ]
    });
    &LINKED
}

/// Whether the payload of a row of `family` says which group it is of: one of
/// [`linked_families`], or a roster.
pub(crate) fn names_groups(family: &str) -> bool {
    linked_families().iter().any(|f| f == family) || family == family_id(P_ROSTER)
}

/// The groups a payload names, as a reading of a room looks for them.
pub(crate) fn groups_named_by(payload: &Value) -> Vec<String> {
    named_groups::of(payload)
}

/// v63.9.0 — which groups the payload of a row names. A row id is the digest of what the row
/// states, so what is noted here never goes stale. Without it every reading of a room loaded
/// every conferral, admission and objection of every other room this node holds.
mod named_groups {
    use super::RowId;
    use ciris_verify_core::cde::Value;
    use std::collections::{BTreeSet, HashMap};
    use std::hash::{Hash as _, Hasher as _};
    use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

    /// The most rows noted.
    const MAX: usize = 100_000;

    /// Each row's groups, as a digest of each: two groups of one digest cost a load.
    static NOTED: LazyLock<Mutex<HashMap<RowId, Box<[u64]>>>> = LazyLock::new(Mutex::default);

    fn noted() -> MutexGuard<'static, HashMap<RowId, Box<[u64]>>> {
        NOTED.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn digest(group: &str) -> u64 {
        let mut h = std::hash::DefaultHasher::new();
        group.hash(&mut h);
        h.finish()
    }

    /// The groups `payload` names.
    pub(super) fn of(payload: &Value) -> Vec<String> {
        let text = |m: &&str| Some(payload.get_text(m)?.as_text()?.to_owned());
        let members = ["community_id", "family_id", "group"];
        members.iter().filter_map(text).collect()
    }

    /// Those of `rows` of which nothing is noted.
    pub(super) fn not_noted(rows: &BTreeSet<RowId>) -> Vec<RowId> {
        let n = noted();
        let new = rows.iter().filter(|r| !n.contains_key(r));
        new.copied().collect()
    }

    pub(super) fn note(row: RowId, groups: &[String]) {
        let mut n = noted();
        if n.len() >= MAX {
            n.clear();
        }
        n.insert(row, groups.iter().map(|g| digest(g)).collect());
    }

    /// `rows` less those known to name none of `groups`.
    pub(super) fn less_those_of_others(
        rows: BTreeSet<RowId>,
        groups: &BTreeSet<String>,
    ) -> Vec<RowId> {
        let groups: Vec<u64> = groups.iter().map(|g| digest(g)).collect();
        let n = noted();
        let may = |i: &RowId| {
            let named = n.get(i);
            named.is_none_or(|of| of.iter().any(|g| groups.contains(g)))
        };
        rows.into_iter().filter(may).collect()
    }
}

async fn gather_read<D>(dir: &D, seed: &Seed) -> Result<(GatheredSet, Vec<Stalled>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    crate::ask::counters::bump(&crate::ask::counters::SEAT_GATHERS);
    // v62.7.0 (CIRISPersist#1330) — no whole-store scan: every lookup below
    // reads the store's own indexes ([`rows::over_in`], [`rows::past`],
    // [`rows::key_lane`], [`rows::heads`]), so what a gather holds is its own
    // answer, not the store.
    // Item 1: the founding row and every held row over it, of the seat
    // families, and the rows that name the room only in their payload.
    let mut ids: BTreeSet<RowId> = seed.rows.iter().chain(&seed.found).copied().collect();
    if let Some(f) = seed.founding {
        ids.extend(rows::apart(|| selected_over_room(dir, &f)).await?);
    }
    let left_out: BTreeSet<RowId> = match (&seed.left_out, &seed.owner_node) {
        (Some(l), _) => l.clone(),
        (None, Some(n)) => rows::apart(|| owner_left_out(dir, n, seed)).await?,
        (None, None) => BTreeSet::new(),
    };
    ids.retain(|i| !left_out.contains(i));
    // v62.8.0 — a row a selector found, no statement of which is proven, is
    // stored and is no voice: it is not part of the reading and is not
    // FOLLOWED (the rows it names are not gathered for it, so one it names
    // that is not held does not make the reading wait). One asked for by id,
    // or named by a row of the reading, still waits.
    let asked_by_id: BTreeSet<RowId> = seed.rows.iter().copied().chain(seed.founding).collect();
    let ids = rows::apart(|| without_unproven(dir, ids, &asked_by_id)).await?;
    // The rows the reading starts from, before what lies behind them.
    let mut picked = ids.clone();
    let (ids, first) = rows::apart(|| dropped_rows::gather_past(dir, &ids)).await?;
    // Item 2: the keys those rows are signed by or name, and their key lane.
    let mut keys: BTreeSet<Key> = seed.keys.iter().cloned().collect();
    for r in first.rows.values() {
        keys_of_row(r, &mut keys);
    }
    let keys: Vec<Key> = keys.into_iter().collect();
    let mut lane = rows::apart(|| rows::key_lane(dir, &keys)).await?;
    lane.retain(|i| !left_out.contains(i));
    picked.extend(lane.iter().copied());
    let mut all = ids;
    all.extend(lane);
    // Rows that NAME a gathered row and are window rows (a lone-path opener's
    // `window:landed` / `window:refused` names the opener, so it lies BELOW
    // a lane row): gathered, so that `present_all` can refuse them.
    let windows = family_id(P_WINDOW);
    // Kernel 0.6.12 (CC 3.3.6.4): a self roster's counted change stands by the
    // answers that name it under `refs.answers`, which lie BELOW it too: every
    // held `objection:{state}` below a gathered row is gathered, so the quorum
    // reading sees the votes (a row that is no self-roster change is read as
    // before, its answers an `Other` row).
    let answers = family_id(P_OBJECTION);
    let of = BTreeSet::from([windows, answers]);
    let below = rows::apart(|| rows::over_in(dir, &all, &of)).await?;
    picked.extend(below.iter().copied());
    all.extend(below);
    let all = rows::apart(|| without_unproven(dir, all, &asked_by_id)).await?;
    let roots = all.clone();
    let (_, mut set) = rows::apart(|| dropped_rows::gather_past(dir, &all)).await?;
    let mut over = set.key();
    // v62.1.1 (CIRISPersist#1315) — a held voice of a row whose author has
    // stated nothing here is not yet a row. Where only a selector brought it
    // in (the key lane, the rows over the room) it is left out; asked for by
    // id or named by a presented row, it still waits. `over` is taken first,
    // so the author's statement landing changes the key.
    let asked: BTreeSet<RowId> = seed.rows.iter().copied().chain(seed.founding).collect();
    for id in set.leave_out_unauthored(&asked) {
        crate::ask::verdict_log::verdict(
            "in_room",
            Some(&id),
            "left_out",
            "selected_row_author_stated_nothing_here",
            &[],
        );
    }
    // v62.8.0 — a row asked for by id that no statement proves yet is held and
    // no voice: the answer waits on it by name. One a selector brought in is
    // left out, as it stood before it was kept.
    for id in set.unproven.clone() {
        if asked.contains(&id) {
            set.lacks.insert(id);
        }
    }
    // v62.0.3 (CC rc23-pre11, the stub ruling) — a content row a takedown
    // dropped whole (a small file's in-row bytes, at hard delete) is
    // presented as the kept set CC 2.7.10 names, so the notice naming it
    // stays readable.
    rows::apart(|| present_dropped_rows(dir, &mut set)).await?;
    // A withdrawal does not wait for the file it withdrew, which another node
    // has dropped and this one never held.
    dropped_rows::strip(&mut set, &asked);
    // A flag, a takedown or a withdrawal of content does not wait for what that
    // content names.
    act_targets::leave_out_behind(&mut set, &picked);
    // v63.1.0 -- a row the reading leaves out is never waited on, at any depth
    // of the past: a row that names it (T over E, E erased) reads as if it
    // named nothing there.
    // v63.9.0 (CIRISPersist#1303) -- nor is one that is held and cannot be read: a
    // binding in one voice that its author has ended is named by the row that ends it.
    for id in &left_out {
        set.lacks.remove(id);
    }
    set.not_presentable.retain(|(id, _)| !left_out.contains(id));
    // CC 3.3.6 — the build an occurrence names never gates its seat: it is read
    // as if it cited no build row, and never waits on that row.
    strip_build_cites(&mut set, &roots);
    // A change of a device list does not wait for the rows it only names as
    // trusted, nor a window step over it for the rows it only cites.
    trusted_names::strip(&mut set);
    trusted_names::leave_out_cited_only(&mut set, &roots, &asked);
    // A window row that can conclude nothing is not part of the reading, and
    // the rows only it names are not waited on. `over` was taken above, so a
    // later landing still changes the key.
    let mut here = rows::apart(|| room_names(dir, seed, &set.rows)).await?;
    here.persons = say_they_are_persons(&set.rows);
    let reading = stalled_rows::reading(&set, seed, law()?, &here)?;
    let gone = window_rows::left_out(&set.rows, law()?, &asked, &reading, &here)?;
    if crate::ask::verdict_log::enabled() {
        for id in &gone {
            if let Some(r) = set.rows.get(id) {
                crate::ask::verdict_log::verdict_fam(
                    "in_room",
                    id,
                    &r.family,
                    "left_out",
                    "window_row_outside_the_rosters_read",
                    &[],
                    &[],
                );
            }
        }
    }
    window_rows::leave_out(&mut set, &gone, &asked);
    // The reading goes on without a row whose past is not all held, whoever signed it, and waits
    // for the founding row and the rows asked for by id alone.
    let mut stalled = stalled_rows::leave_out(&mut set, seed, &asked, &reading);
    set.complete()?;
    // An occurrence that names a signed object (an `also.cites`
    // an object id) is left out alone, as one whose past is not held.
    if !set.objects.is_empty() {
        let occurrence = family_id(P_OCCURRENCE);
        let over = gaps_in(&set, true);
        let alone = |id: &RowId| {
            !asked.contains(id) && set.rows.get(id).is_some_and(|r| r.family == occurrence)
        };
        if !over.is_empty() && over.keys().all(alone) {
            stalled.extend(prune_stalled(&mut set, true));
        }
    }
    // A row naming a held signed object (a genesis bundle) is read without
    // that one name; the root lane reads the object itself.
    if !set.objects.is_empty() {
        let objects = set.objects.clone();
        for r in set.rows.values_mut() {
            r.names.retain(|n| !objects.contains(n));
            r.refs.retain(|n| !objects.contains(&n.row));
        }
    }
    // v63.3.0 (the Kernel, 12-18) — the crate takes a receipt over several
    // acts as several rows under one id and keeps the first, so such a row is
    // refused where a reading counts the receipt itself (`final_by_ack`). A
    // reading of the asked row's past alone reads it as a row of no kind with
    // every act it names, as the Kernel's own vectors present the row asked
    // at (VECTORS.md, "presented as Other").
    if seed.past_of_asked {
        for id in &asked {
            if set
                .rows
                .get(id)
                .is_some_and(|r| fam(r, P_ACK) && names_of(r, &["also:ack"]).len() > 1)
            {
                set.standins.insert(*id);
            }
        }
    }
    // A row that cannot be presented is read as a row of no kind, unless the reading cannot do
    // without it.
    let no_kind: Vec<RowId> = reading
        .defects
        .iter()
        .filter(|(id, _)| set.rows.contains_key(id))
        .filter(|(id, fault)| !leaves_undecided(seed, &set, id, **fault))
        .map(|(id, _)| *id)
        .collect();
    set.standins.extend(no_kind);
    for s in &mut stalled {
        s.seated = reading.seated(&s.row);
    }
    // What a removed device signed beside the landing of its removal: the
    // Kernel undoes a one-day removal by it. A later row changes the key.
    let given = rows::apart(|| life_signs::add(dir, &mut set)).await?;
    if !given.is_empty() {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(over);
        for id in &given {
            h.update(id.0);
        }
        over = h.finalize().into();
    }
    if crate::ask::verdict_log::enabled() {
        rows::apart(|| log_live_signers_rows(dir, seed, &set, &reading, &stalled)).await;
    }
    let gathered = GatheredSet {
        set,
        over,
        reading,
        here,
    };
    Ok((gathered, stalled))
}

/// Whether the row `id`, which cannot be presented (`fault`), leaves the whole reading undecided.
/// Read as a row of no kind it stops nobody; but it may then say something, where it should say
/// nothing. So it does where
///
/// - the reading was asked for that very row (the founding row among them). One that asks only
///   whose voice a key is ([`Seed::signers_only`]) is asked for no row that stands in no device
///   list;
/// - it is one of several first records of a key the reading answers for, and which list of the
///   key is meant is not told ([`WHAT_TWO_ROOMS`]). A list without a founding record holds nobody
///   to it: a key that was taken off would speak for its person again;
/// - the room is an affiliation, of which none can be founded yet: none of its acts can be
///   counted here, and one that is passed over would leave a removed member in.
fn leaves_undecided(seed: &Seed, set: &RowSet, id: &RowId, fault: Fault) -> bool {
    let Some(r) = set.rows.get(id) else {
        return false;
    };
    if seed.rows.contains(id) || seed.founding == Some(*id) {
        let in_no_list = fam(r, P_DELEGATES) || super::agent_keys::is_about_an_agent(r);
        return !(seed.signers_only && in_no_list);
    }
    match fault.what {
        Some(WHAT_TWO_ROOMS) => seed.answers_for.contains(&r.sub),
        Some(WHAT_AFFILIATION | WHAT_ROW_CHOICE) => {
            let founding = seed.founding.and_then(|f| set.rows.get(&f));
            let cohort = founding.and_then(|f| text_member(f, "declared_cohort"));
            cohort.as_deref() == Some("affiliations")
        }
        _ => false,
    }
}

/// Whether a reading gives no answer because a key it answers for founds a list in more than one
/// room. Such a key is nobody's outside those rooms.
fn is_of_two_rooms(e: &AskError) -> bool {
    matches!(e, AskError::UndecidedAt { what, .. } if *what == WHAT_TWO_ROOMS)
}

/// The rows `set` lacks that this node dropped whole, presented from the sets it kept.
async fn present_dropped_rows<D>(dir: &D, set: &mut RowSet) -> Result<(), AskError>
where
    D: FederationDirectory + ?Sized,
{
    for id in set.lacks.clone() {
        if let Some(stub) = crate::ask::takedown::stub_row(dir, &id).await? {
            set.rows.insert(id, stub);
            set.lacks.remove(&id);
        }
    }
    Ok(())
}

/// The verdict lines that say what became of the rows a LIVE member signed:
/// one `seen` line for each row of the reading (with the refs it names that
/// are not among its `names`, the likely place a missing row goes unnoticed)
/// and one `not_gathered` line for each held row of a live key that never
/// reached the set. Only where the verdict target is on.
async fn log_live_signers_rows<D>(
    dir: &D,
    seed: &Seed,
    set: &RowSet,
    reading: &stalled_rows::Reading,
    stalled: &[Stalled],
) where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::verdict_log::verdict_fam;
    if seed.founding.is_none() {
        return;
    }
    for r in set.rows.values() {
        if !r.voices.iter().any(|v| reading.live.contains(&v.key)) {
            continue;
        }
        let unnamed: Vec<RowId> = r
            .refs
            .iter()
            .map(|n| n.row)
            .filter(|n| !r.names.contains(n))
            .collect();
        let names: Vec<RowId> = r.names.to_vec();
        if unnamed.is_empty() {
            verdict_fam(
                "in_room",
                &r.id,
                &r.family,
                "seen",
                "live_signer_row_read",
                &names,
                &[],
            );
        } else {
            verdict_fam(
                "in_room",
                &r.id,
                &r.family,
                "seen",
                "live_signer_row_names_a_ref_it_does_not_follow",
                &names,
                &unnamed,
            );
        }
    }
    let known: BTreeSet<RowId> = set
        .rows
        .keys()
        .copied()
        .chain(stalled.iter().map(|s| s.row.id))
        .collect();
    for key in &reading.live {
        let Ok(held) = rows::select(
            dir,
            &crate::federation::edition2::index_reads::RowSelector::Signer(key.clone()),
        )
        .await
        else {
            continue;
        };
        for id in held {
            if !known.contains(&id) {
                crate::ask::verdict_log::verdict(
                    "in_room",
                    Some(&id),
                    "not_gathered",
                    "held_row_of_a_live_key_never_reached_the_reading",
                    &[],
                );
            }
        }
    }
}

/// The most rows [`waits_among`] reads in one call.
const WAITS_LIMIT: usize = 50_000;

/// The rows of `ids` whose causal past is not all held, each with the rows it
/// waits on (lacking, or held and not presentable; itself when it is held and
/// not presentable). The past is walked by the names of each statement as
/// held ([`rows::load_row`]), so a row held and not yet admitted (its past
/// not all held) is followed too. A row dropped whole by a takedown is
/// present as its stub, as the reader has it.
///
/// # Errors
/// The directory's; [`rows::Error::PastLimit`] past [`WAITS_LIMIT`] rows.
pub(crate) async fn waits_among<D>(
    dir: &D,
    ids: &BTreeSet<RowId>,
    counting: &BTreeMap<RowId, BTreeSet<Key>>,
) -> Result<BTreeMap<RowId, BTreeSet<RowId>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut names: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
    let mut signers: BTreeMap<RowId, Key> = BTreeMap::new();
    // The content each act is about, and the rows that are content.
    let mut acts: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
    let mut content: BTreeSet<RowId> = BTreeSet::new();
    let mut bad: BTreeSet<RowId> = BTreeSet::new();
    let mut queue: Vec<RowId> = ids.iter().copied().collect();
    while let Some(id) = queue.pop() {
        if names.contains_key(&id) || bad.contains(&id) {
            continue;
        }
        if names.len() + bad.len() > WAITS_LIMIT {
            return Err(rows::Error::PastLimit { limit: WAITS_LIMIT }.into());
        }
        let followed: BTreeSet<RowId> = match rows::load_row(dir, &id).await? {
            rows::Loaded::Row(p) => {
                signers.insert(id, p.signer.clone());
                acts.insert(id, act_targets::targets(&p));
                if act_targets::is_content(&p) {
                    content.insert(id);
                }
                row_names_without_build(dir, &p).await?
            }
            rows::Loaded::Object { names: n, .. } => n,
            rows::Loaded::NotPresentable { names: n, .. } => {
                bad.insert(id);
                n
            }
            rows::Loaded::Absent | rows::Loaded::Unproven { .. } => {
                match crate::ask::takedown::stub_row(dir, &id).await? {
                    Some(kept) => kept.names.iter().copied().collect(),
                    None => {
                        bad.insert(id);
                        BTreeSet::new()
                    }
                }
            }
        };
        queue.extend(followed.iter().copied());
        names.insert(id, followed);
    }
    let mut out = BTreeMap::new();
    for id in ids {
        let present = counting.get(id);
        let (mut seen, mut stack) = (BTreeSet::from([*id]), vec![*id]);
        let mut waits: BTreeSet<RowId> = BTreeSet::new();
        while let Some(n) = stack.pop() {
            if bad.contains(&n) {
                waits.insert(n);
            }
            // A row that is not the kept row itself is followed only where
            // its signer counts: a gap behind a row of someone who does not
            // count is no gap of the read. Where the standing could not be
            // read (`present` absent) or the signer is not known, every
            // name is followed.
            if n != *id {
                if let (Some(present), Some(by)) = (present, signers.get(&n)) {
                    if !present.contains(by) {
                        continue;
                    }
                }
            }
            for m in names.get(&n).into_iter().flatten() {
                // What lies behind the content an act is about is no gap of the
                // act (CC 2.7.3); the content row itself is.
                if content.contains(m) && acts.get(&n).is_some_and(|on| on.contains(m)) {
                    if bad.contains(m) {
                        waits.insert(*m);
                    }
                    continue;
                }
                if seen.insert(*m) {
                    stack.push(*m);
                }
            }
        }
        if !waits.is_empty() {
            out.insert(*id, waits);
        }
    }
    Ok(out)
}

/// The names of a presented row, the file a withdrawal withdrew left out where
/// it is not held (CC 2.7.10), and an occurrence's build cites (CC 3.3.6: a
/// build never gates): a cite held as a build row, and the one cite
/// not held of an occurrence that states a build manifest hash and cites no
/// held build.
async fn row_names_without_build<D>(
    dir: &D,
    p: &crate::present::PRow,
) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out: BTreeSet<RowId> = p.names.iter().copied().collect();
    // A withdrawal does not wait for the file it withdrew.
    if let Some(t) = dropped_rows::droppable_target(p) {
        if matches!(rows::load_row(dir, &t).await?, rows::Loaded::Absent) {
            out.remove(&t);
        }
    }
    if p.family != family_id(P_OCCURRENCE) {
        return Ok(out);
    }
    let mut unheld: Vec<RowId> = Vec::new();
    let mut held_build = false;
    let mut builds: Vec<RowId> = Vec::new();
    for n in p.refs.iter().filter(|n| n.role == ROLE_CITES) {
        match rows::load_row(dir, &n.row).await? {
            rows::Loaded::Row(b) if rows::is_build_family(&b.family) => {
                held_build = true;
                builds.push(n.row);
            }
            rows::Loaded::Absent => unheld.push(n.row),
            _ => {}
        }
    }
    let states_build = p
        .payload
        .as_ref()
        .is_some_and(|x| x.get_text("build_manifest_hash").is_some());
    if !held_build && states_build && unheld.len() == 1 {
        builds.push(unheld[0]);
    }
    for b in builds {
        // Dropped only where nothing but the cite names it.
        let other = p.refs.iter().any(|m| m.row == b && m.role != ROLE_CITES);
        if !other {
            out.remove(&b);
        }
    }
    Ok(out)
}

/// v62.8.0 — `ids` without the rows that are no row yet: those no statement
/// of which is proven ([`rows::Loaded::Unproven`]), and those held only as a
/// voice whose author, or for a founding record whose listed members, have
/// stated nothing here ([`PresentError::is_no_row_yet`]: a key's voice over
/// a row it names another as the author of). Such a row is not
/// part of the reading and is not followed, so a row it names that is not
/// held does not make the reading wait. Those in `asked` stay (a row asked
/// for by id still waits by name), and one a row of the reading names is
/// gathered again by the closure over that row.
async fn without_unproven<D>(
    dir: &D,
    ids: BTreeSet<RowId>,
    asked: &BTreeSet<RowId>,
) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeSet::new();
    for id in ids {
        let no_row_yet = !asked.contains(&id)
            && match rows::load_row(dir, &id).await? {
                rows::Loaded::Unproven { .. } => true,
                rows::Loaded::NotPresentable { error, .. } => error.is_no_row_yet(),
                _ => false,
            };
        if !no_row_yet {
            out.insert(id);
        } else {
            crate::ask::verdict_log::verdict(
                "in_room",
                Some(&id),
                "left_out",
                "selected_row_no_statement_proven",
                &[],
            );
        }
    }
    Ok(out)
}

/// The owner bindings an owner reading about `seed.owner_node` leaves out.
///
/// v63.4.0 (CC 3.2: an owner binding "counts toward ownership only when the
/// node's own key cosigned it") -- every binding of the node held in ONE
/// voice, the owner's or the node's ([`half_owner_bindings`]): it is held and
/// no binding in force, no reading counts it and none waits on it. A node
/// with nothing else reads as having no owner. Until 63.3.0 such a binding
/// made the reading wait where no other binding of the node concluded
/// (CIRISPersist#1327), so one row by any stranger stalled every read behind
/// the node's owner. The pending listing names it
/// (`Engine::owner_bindings_pending_for`). When the second voice arrives the
/// binding is read; a host asks again for that node then.
async fn owner_left_out<D>(dir: &D, node: &Key, seed: &Seed) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // The candidates are owner bindings whose `sub` is the node: the rows the
    // reading was given, and every other one the lane would find, by the
    // family index on `sub`.
    let mut pool: BTreeSet<RowId> = seed.rows.iter().copied().collect();
    pool.extend(
        rows::rows_about_in_family(
            dir,
            &family_id(crate::ask::audience::OWNERSHIP_PREFIX),
            node,
        )
        .await?,
    );
    let mut out = withdrawals_of_nothing_here(dir, node, pool.iter()).await?;
    out.extend(half_owner_bindings(dir, node, pool.iter()).await?);
    Ok(out)
}

/// Of `pool`, the `withdraws` and `recants` rows of the ownership family that take back no
/// binding of `node` this store holds: none names a held binding of the node as its target, or
/// the past of the one that does is not all held and it is by neither a person who may withdraw
/// that binding (its owner, or the node it binds:
/// [`crate::ask::withdrawals::withdrawal_may_count`], the one rule). Such a row changes
/// nothing, and the owner reading does not wait on what it names; one by the owner or the node
/// waits. Anybody can write one about any node, naming whatever they like.
async fn withdrawals_of_nothing_here<'a, D, I>(
    dir: &D,
    node: &Key,
    pool: I,
) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
    I: Iterator<Item = &'a RowId>,
{
    let mut out = BTreeSet::new();
    for id in pool {
        let nothing = match takes_back(dir, node, id).await? {
            None | Some((_, TakesBack::ByOneWhoMay)) => false,
            Some((_, TakesBack::Nothing)) => true,
            Some((w, TakesBack::BySomebody)) => {
                crate::ask::withdrawals::past_not_held(dir, &w).await?
            }
        };
        if nothing {
            out.insert(*id);
        }
    }
    Ok(out)
}

/// What a row of the ownership family that is no binding takes back.
enum TakesBack {
    /// No binding of the node that is held here.
    Nothing,
    /// One, by a person who may ([`crate::ask::withdrawals::withdrawal_may_count`]).
    ByOneWhoMay,
    /// One, by somebody else, as far as the row itself says.
    BySomebody,
}

/// What the row `id` takes back of the bindings of `node`, with the row; `None` for a row that
/// takes nothing back (a binding), or cannot be read.
async fn takes_back<D>(
    dir: &D,
    node: &Key,
    id: &RowId,
) -> Result<Option<(Box<PRow>, TakesBack)>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let rows::Loaded::Row(w) = rows::load_row(dir, id).await? else {
        return Ok(None);
    };
    if !fam(&w, P_OWNERSHIP) || crate::present::row::is_owner_binding(&w.row_type, &w.family) {
        return Ok(None);
    }
    let mut out = TakesBack::Nothing;
    for n in names_of(&w, &[ROLE_TARGET]) {
        let rows::Loaded::Row(t) = rows::load_row(dir, &n).await? else {
            continue;
        };
        if !crate::present::row::is_owner_binding(&t.row_type, &t.family) || t.sub != *node {
            continue;
        }
        if crate::ask::withdrawals::withdrawal_may_count(dir, &t, &w).await? {
            return Ok(Some((w, TakesBack::ByOneWhoMay)));
        }
        out = TakesBack::BySomebody;
    }
    Ok(Some((w, out)))
}

/// The rows of the ownership family about one node, as a reading of whose it is takes them.
#[derive(Clone, Debug, Default)]
pub(crate) struct AboutNode {
    /// Its bindings, and what somebody who may took back: the reading is asked for them.
    pub asked: Vec<RowId>,
    /// What anybody else signed to take one back: read with the others and never waited for. The
    /// Kernel says whose word it is.
    pub found: Vec<RowId>,
    /// What says nothing of whose the node is ([`owner_left_out`]).
    pub left_out: BTreeSet<RowId>,
}

/// `ids`, held rows of the ownership family about `node`, sorted for a reading ([`AboutNode`]).
///
/// # Errors
/// As [`owner_reading`].
pub(crate) async fn about_node<D>(dir: &D, node: &Key, ids: &[RowId]) -> Result<AboutNode, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let left_out = owner_bindings_left_out(dir, node, ids).await?;
    let ids = ids.iter().copied().filter(|i| !left_out.contains(i));
    let (asked, found) = asked_and_found(dir, node, ids).await?;
    Ok(AboutNode {
        asked,
        found,
        left_out,
    })
}

/// `ids` as the rows a reading about `node` is asked for, and those it only found: somebody's
/// withdrawal of a binding of the node, who as far as it says may not take it back.
async fn asked_and_found<D>(
    dir: &D,
    node: &Key,
    ids: impl Iterator<Item = RowId>,
) -> Result<(Vec<RowId>, Vec<RowId>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let (mut asked, mut found) = (Vec::new(), Vec::new());
    for id in ids {
        match takes_back(dir, node, &id).await? {
            None | Some((_, TakesBack::ByOneWhoMay)) => asked.push(id),
            Some(_) => found.push(id),
        }
    }
    Ok((asked, found))
}

/// Of `bindings` (owner bindings found about `node` by the `sub` index), the
/// ones a SEAT reading over them leaves out: those held in one voice
/// ([`owner_left_out`], the one rule).
///
/// # Errors
/// As [`owner_reading`].
pub(crate) async fn owner_bindings_left_out<D>(
    dir: &D,
    node: &Key,
    bindings: &[RowId],
) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        rows: bindings.to_vec(),
        keys: vec![node.clone()],
        owner_node: Some(node.clone()),
        ..Seed::default()
    };
    rows::held(dir, Box::pin(owner_left_out(dir, node, &seed))).await
}

/// `bindings` minus [`owner_bindings_left_out`].
///
/// # Errors
/// As [`owner_reading`].
pub(crate) async fn owner_bindings_read<D>(
    dir: &D,
    node: &Key,
    bindings: Vec<RowId>,
) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let out = owner_bindings_left_out(dir, node, &bindings).await?;
    Ok(bindings.into_iter().filter(|i| !out.contains(i)).collect())
}

/// [`presented_over`] leaving `left_out` out of the ids AND of the key lane (a binding of a
/// party is also found by that party's key lane), and with the rows `found` by a selector, none
/// of which it waits for: anybody can write one, so the caller finds one that cannot be read
/// absent.
///
/// # Errors
/// As [`presented_over`].
pub(crate) async fn presented_beside<D>(
    dir: &D,
    rows: Vec<RowId>,
    found: Vec<RowId>,
    keys: Vec<Key>,
    left_out: BTreeSet<RowId>,
) -> Result<Presented, AskError>
where
    D: FederationDirectory + ?Sized,
{
    present_for(
        dir,
        &Seed {
            rows,
            found,
            keys,
            left_out: Some(left_out),
            ..Seed::default()
        },
    )
    .await
}

/// [`presented_over`] for a reading that asks whose voice a key is:
/// a delegation of several scopes, valid on the wire, is read as a row of no
/// kind, whether it is asked about or named. Who signed a row never depends on
/// how many scopes it has. A row about an agent's key (v63.8.0) is read so too:
/// it changes no person's device list.
/// The first of `keys` is the one that signed. `at_room`: the room the answer is asked for
/// ([`Seed::at_room`]).
pub(super) async fn presented_for_signers<D>(
    dir: &D,
    rows: Vec<RowId>,
    keys: Vec<Key>,
    left_out: BTreeSet<RowId>,
    at_room: Option<String>,
) -> Result<Presented, AskError>
where
    D: FederationDirectory + ?Sized,
{
    present_for(
        dir,
        &Seed {
            rows,
            answers_for: keys.first().cloned().into_iter().collect(),
            left_out: Some(left_out),
            keys,
            signers_only: true,
            at_room,
            ..Seed::default()
        },
    )
    .await
}

/// v62.8.0, v63.4.0 -- of `ids`, the owner bindings (`ownership:*`) whose
/// `sub` is `node` and that are held in fewer than both PROVEN voices, the
/// owner's and the node's. "Proven" is the loader's own proof
/// (`rows::read_row` presents a row from its proven statements): a binding
/// that presents carries both. Not one that both did sign, the node under a
/// record that had lapsed: the reading waits for a newer one, and names the
/// binding. Nobody but the two can make one.
async fn half_owner_bindings<'a, D>(
    dir: &D,
    node: &Key,
    ids: impl Iterator<Item = &'a RowId>,
) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let ids: Vec<RowId> = ids.copied().collect();
    let owner_family = family_id(crate::ask::audience::OWNERSHIP_PREFIX);
    let heads = rows::heads(dir, &ids).await?;
    let mut out = BTreeSet::new();
    for (id, h) in &heads {
        if h.family != owner_family || h.sub != *node {
            continue;
        }
        // Only a row that IS a binding is a candidate: the withdrawal of a
        // binding has the same family and `sub` and carries the voice of
        // whoever ends it, and is never left out here.
        let decoded: Vec<_> = dir
            .edition2_voices(id)
            .await?
            .iter()
            .filter_map(|st| rows::decode_statement(st).ok())
            .collect();
        if decoded
            .iter()
            .any(|v| !crate::present::row::is_owner_binding(&v.row_type, &v.family))
        {
            continue;
        }
        let half = match rows::load_row(dir, id).await? {
            rows::Loaded::Row(r) => !r.voices.iter().any(|v| v.iss == *node),
            rows::Loaded::Unproven { .. } => true,
            rows::Loaded::NotPresentable { error, .. } => {
                let lapsed = matches!(error, PresentError::VoiceUnproven)
                    && lacks_a_newer_record(dir, node, &decoded).await?;
                error.is_no_row_yet() || (error.is_half_a_binding() && !lapsed)
            }
            _ => false,
        };
        if half {
            out.insert(*id);
        }
    }
    Ok(out)
}

/// Whether both parties signed the owner binding `statements`, and all that is
/// missing is a newer record of the node's key: the one it signed it under had
/// lapsed.
async fn lacks_a_newer_record<D>(
    dir: &D,
    node: &Key,
    statements: &[crate::federation::edition2::door::AdmittedRow],
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let kept = rows::proof_state(dir).await;
    let (mut lapsed, mut owner) = (false, false);
    for v in statements {
        if v.iss == *node && identity_ref(&v.kid) == *node {
            lapsed |= crate::ask::admit::waits_for_a_newer_record(dir, &v.bytes).await?;
        } else if v.author.as_ref() == Some(&v.iss) {
            owner |= crate::ask::voice_gate::is_proven(dir, kept.as_deref(), v).await?;
        }
    }
    Ok(lapsed && owner)
}

/// CC 3.3.6 ("The build an occurrence runs"): **the build an occurrence names
/// never gates its seat.** A reader judges the occurrence as if it cited no
/// build row, and never waits on that row for the roster. Every
/// `refs.also.cites` of an `identity:occurrence` that names a build row
/// (a build manifest, its locale sub-manifest or an agent's approval) held in
/// the set, or a row not held that no other row of the set names, is dropped
/// from the occurrence's names; the build row, and what only it reaches (its
/// bundle), leave the set. The build is read apart
/// ([`crate::ask::claim_build`]), through its own path.
fn strip_build_cites(set: &mut RowSet, roots: &BTreeSet<RowId>) {
    let occurrence_family = family_id(P_OCCURRENCE);
    let mut cuts: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
    for (id, r) in &set.rows {
        if r.family != occurrence_family {
            continue;
        }
        for n in &r.refs {
            if n.role != ROLE_CITES {
                continue;
            }
            let build = set
                .rows
                .get(&n.row)
                .is_some_and(|b| rows::is_build_family(&b.family));
            // Not held: its family is unknown, so it is the build's only where
            // the occurrence names a build (`build_manifest_hash`) and this is
            // the one cite not held (a key record it cites that is not held
            // still waits), and nothing but occurrence cites names it.
            let unheld = set.lacks.contains(&n.row)
                && r.payload
                    .as_ref()
                    .is_some_and(|p| p.get_text("build_manifest_hash").is_some())
                && r.refs
                    .iter()
                    .filter(|m| m.role == ROLE_CITES && set.lacks.contains(&m.row))
                    .count()
                    == 1
                // A held build cite accounts for the build: every unheld cite
                // keeps waiting.
                && !r.refs.iter().any(|m| {
                    m.role == ROLE_CITES
                        && set
                            .rows
                            .get(&m.row)
                            .is_some_and(|b| rows::is_build_family(&b.family))
                })
                && set.rows.values().all(|o| {
                    !o.names.contains(&n.row)
                        || (o.family == occurrence_family
                            && o.refs
                                .iter()
                                .filter(|m| m.row == n.row)
                                .all(|m| m.role == ROLE_CITES))
                });
            if build || unheld {
                cuts.entry(*id).or_default().insert(n.row);
            }
        }
    }
    if cuts.is_empty() {
        return;
    }
    for (occurrence, builds) in &cuts {
        if let Some(r) = set.rows.get_mut(occurrence) {
            r.names.retain(|n| !builds.contains(n));
            r.refs.retain(|n| !builds.contains(&n.row));
        }
    }
    // What is left is what the asked-for rows reach without those cites.
    let mut keep: BTreeSet<RowId> = roots.clone();
    let mut queue: Vec<RowId> = keep.iter().copied().collect();
    while let Some(id) = queue.pop() {
        if let Some(r) = set.rows.get(&id) {
            for n in &r.names {
                if keep.insert(*n) {
                    queue.push(*n);
                }
            }
        }
    }
    set.rows.retain(|i, _| keep.contains(i));
    set.lacks.retain(|i| keep.contains(i));
    set.not_presentable.retain(|(i, _)| keep.contains(i));
    set.objects.retain(|i| keep.contains(i));
    set.statements.retain(|i, _| keep.contains(i));
}

/// A gathered set and the key of the set as gathered (before any stalled row
/// was left out): a lacking row landing changes it.
struct GatheredSet {
    set: RowSet,
    over: [u8; 32],
    /// Whose rows the reading stands behind.
    reading: stalled_rows::Reading,
    /// What the room it reads is called.
    here: RoomNames,
}

// ---------------------------------------------------------------------------
// PRESENT
// ---------------------------------------------------------------------------

/// A key record as the key lane's facts read it, for the inputs that read
/// another row's record.
struct KeyRec {
    /// The record's row id.
    id: RowId,
    key: Key,
    types: Vec<String>,
    /// Signed by the key it is of.
    own: bool,
    /// The key issued it for itself: its author is the key.
    self_issued: bool,
    /// The record names another held record of the same key (under any
    /// `refs` member): a renewal, not a first record.
    renews: bool,
    /// The record names no other row. Whoever holds it has all of it.
    alone: bool,
    /// The `room` the record names (a voice's room key), where it names one.
    room: Option<Value>,
    /// For each held bind in which this record's key speaks, the first key
    /// records its walk reaches ([`bind_walks`]). The same for every record
    /// of one key.
    stands: Vec<BTreeSet<RowId>>,
}

/// Whether record `r` names another held record of its own key.
fn renews(r: &PRow, raw: &BTreeMap<RowId, PRow>) -> bool {
    r.names.iter().any(|n| {
        raw.get(n)
            .is_some_and(|p| fam(p, P_KEY_RECORD) && p.sub == r.sub)
    })
}

/// The rows a row of a key list stands on: the heads it names. A landing names
/// none and is a head itself (CC 3.3.6.4: a change that landed by the lone path
/// is named by its landing), so it stands on the request it lands.
///
/// v63.9.0 -- before, the walk back to the list's first record ended at a
/// landing. No change made after a one-day removal or addition was read as one,
/// so the list stayed as it was: no further device came off and none was added.
fn stands_on(p: &PRow) -> Vec<RowId> {
    if fam(p, P_WINDOW) {
        names_of(p, &[ROLE_TARGET])
    } else {
        names_of(p, &[ROLE_HEAD, ROLE_FURTHER_HEADS])
    }
}

/// The first key records each held bind walks back to, with the keys that
/// speak in the bind. A bind is an `identity:occurrence` or its revocation.
/// Its walk follows `refs.head` and `further_heads` through the earlier
/// binds ([`stands_on`]), and through every record of the same key a renewal names
/// ([`founding_of`]'s walk), so a bind on a renewal stands on each first
/// record the renewal names. The keys that speak are the bind's `author` (a
/// row presents only over a held statement by its author) and the key of
/// every verified statement over it: a bind counts for a key only where that
/// key speaks in it, so another identity's bind naming the key's record
/// moves nothing.
fn bind_walks(raw: &BTreeMap<RowId, PRow>) -> Vec<(BTreeSet<Key>, BTreeSet<RowId>)> {
    // Each row's reach once, in causal order (a row after the rows it names).
    let mut reach: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
    for id in topo(raw) {
        let Some(p) = raw.get(&id) else { continue };
        let from: Vec<RowId> = if fam(p, P_KEY_RECORD) {
            if !renews(p, raw) {
                reach.insert(id, BTreeSet::from([id]));
                continue;
            }
            p.names
                .iter()
                .copied()
                .filter(|n| {
                    raw.get(n)
                        .is_some_and(|q| fam(q, P_KEY_RECORD) && q.sub == p.sub)
                })
                .collect()
        } else {
            stands_on(p)
        };
        let on: BTreeSet<RowId> = from
            .iter()
            .filter_map(|n| reach.get(n))
            .flatten()
            .copied()
            .collect();
        reach.insert(id, on);
    }
    raw.values()
        .filter(|r| fam(r, P_OCCURRENCE) || fam(r, P_OCCURRENCE_REVOCATION))
        .map(|r| {
            let speak: BTreeSet<Key> = r
                .author
                .iter()
                .cloned()
                .chain(r.voices.iter().map(|v| v.key.clone()))
                .collect();
            (speak, reach.get(&r.id).cloned().unwrap_or_default())
        })
        .collect()
}

fn key_recs(raw: &BTreeMap<RowId, PRow>) -> Vec<KeyRec> {
    let mut stands: BTreeMap<Key, Vec<BTreeSet<RowId>>> = BTreeMap::new();
    for (speak, on) in bind_walks(raw) {
        if on.is_empty() {
            continue;
        }
        for k in speak {
            stands.entry(k).or_default().push(on.clone());
        }
    }
    raw.values()
        .filter(|r| fam(r, P_KEY_RECORD))
        .map(|r| KeyRec {
            id: r.id,
            key: r.sub.clone(),
            types: identity_types(r),
            own: r.signer == r.sub,
            self_issued: r.author.as_deref() == Some(r.sub.as_str()),
            renews: renews(r, raw),
            alone: r.names.is_empty(),
            room: member(r, "room")
                .filter(|v| !matches!(v, Value::Null))
                .cloned(),
            stands: stands.get(&r.sub).cloned().unwrap_or_default(),
        })
        .collect()
}

/// A record that begins a self (CC 2.4.1.1, "Which record begins a self"):
/// typed `user`, carrying no `room`, its `author` its `sub`, and naming no
/// earlier record of the key. A record typed `agent` or `node` beside
/// `user` is refused at the door (CC 2.6.1.7) and begins nothing where an
/// older store holds it. For one key such records are alike by definition:
/// `asserted_at` and `attestation_evidence` may differ, to no effect.
fn begins_a_self(k: &KeyRec) -> bool {
    k.self_issued
        && !k.renews
        && k.room.is_none()
        && k.types.iter().any(|t| t == "user")
        && !k.types.iter().any(|t| t == "agent" || t == "node")
}

/// A room key's first record that founds a voice (KERNEL_ANSWERS 25 items
/// 1, 7): issued by the key for itself, naming a `room`, typed `user` or
/// `agent` and not `node` (a node's room key founds nothing), naming no
/// earlier record of the key.
fn begins_a_voice(k: &KeyRec) -> bool {
    k.self_issued
        && !k.renews
        && k.room.is_some()
        && k.types.iter().any(|t| t == "user" || t == "agent")
        && !k.types.iter().any(|t| t == "node")
}

/// The rows in causal order: every row after the rows it names.
fn topo(raw: &BTreeMap<RowId, PRow>) -> Vec<RowId> {
    let mut left: BTreeMap<RowId, usize> = BTreeMap::new();
    let mut named_by: BTreeMap<RowId, Vec<RowId>> = BTreeMap::new();
    for (id, r) in raw {
        let held: BTreeSet<RowId> = r
            .names
            .iter()
            .filter(|n| raw.contains_key(n) && *n != id)
            .copied()
            .collect();
        left.insert(*id, held.len());
        for n in held {
            named_by.entry(n).or_default().push(*id);
        }
    }
    let mut ready: BTreeSet<RowId> = left
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(i, _)| *i)
        .collect();
    let mut out = Vec::with_capacity(raw.len());
    while let Some(id) = ready.pop_first() {
        out.push(id);
        for w in named_by.remove(&id).into_iter().flatten() {
            if let Some(n) = left.get_mut(&w) {
                *n -= 1;
                if *n == 0 {
                    ready.insert(w);
                }
            }
        }
    }
    out
}

fn is_founding(r: &PRow) -> bool {
    r.seat.kind == SeatKind::Offer && r.seat.obj == Some(Obj::Row(r.id))
}

/// A founding row whose id recomputes from the row's own members, time and
/// nonce. Who signed it is decided where it is presented
/// ([`crate::present::PRow::from_voices`]).
fn is_candidate(r: &PRow) -> bool {
    r.payload.as_ref().is_some_and(|p| {
        crate::federation::edition2::group_id::check_group_roster_founding(p).is_ok()
    })
}

/// The one test of a founding row for the room under `gid`: a founding row
/// whose id recomputes from its own members, time and nonce, and that is
/// held under `gid` or declares it. A presented founding row has a listed
/// member's voice ([`crate::present::PRow::from_voices`]); a copy signed by
/// anyone else is not presented, so it is no candidate.
fn founding_candidate(r: &PRow, gid: &Id) -> bool {
    is_founding(r) && is_candidate(r) && (r.id == *gid || r.seat.group_id.as_ref() == Some(gid))
}

/// Whether a held row that cannot be presented is the first founding row of
/// the room under `gid`, by the group its own payload declares.
async fn unpresentable_founding_of<D>(dir: &D, id: &RowId, gid: &Id) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if id == gid {
        return Ok(true);
    }
    for bytes in dir.edition2_voices(id).await? {
        let Ok(v) = rows::decode_statement(&bytes) else {
            continue;
        };
        let first = v
            .payload
            .get_text("refs")
            .and_then(|r| r.get_text("head"))
            .is_none();
        let declared = v
            .payload
            .get_text("group")
            .and_then(Value::as_text)
            .and_then(group_id_bytes);
        if first
            && declared.as_ref() == Some(gid)
            && crate::federation::edition2::group_id::check_group_roster_founding(&v.payload)
                .is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a row of `not_presentable` makes the reading of the room under
/// `gid` wait: a founding row of that group that cannot be presented yet. A
/// roster row of another group is passed over, and so is a founding record
/// no member it lists has voiced ([`PresentError::NoMemberStatement`]): it
/// founds no room. One whose AUTHOR's statement is not here
/// ([`PresentError::NoAuthorStatement`]) waits.
async fn founding_waits<D>(
    dir: &D,
    not_presentable: &[(RowId, PresentError)],
    gid: &Id,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    for (id, error) in not_presentable {
        if *error != PresentError::NoMemberStatement
            && unpresentable_founding_of(dir, id, gid).await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A founding record of the room under `gid` held in a statement no proof
/// yet reaches, claiming a person it lists, whose proof only WAITS on a held
/// row (never one Verify reads invalid). A proven record always wins over it.
async fn unproven_founding_of<D>(
    dir: &D,
    unproven: &BTreeSet<RowId>,
    gid: &Id,
) -> Result<Option<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    for id in unproven {
        for bytes in dir.edition2_voices(id).await? {
            let Ok(v) = rows::decode_statement(&bytes) else {
                continue;
            };
            let first = v
                .payload
                .get_text("refs")
                .and_then(|r| r.get_text("head"))
                .is_none();
            let declared = v
                .payload
                .get_text("group")
                .and_then(Value::as_text)
                .and_then(group_id_bytes);
            let listed = crate::present::seat::roster_keys(&v.payload);
            if first
                && (*id == *gid || declared.as_ref() == Some(gid))
                && crate::federation::edition2::group_id::check_group_roster_founding(&v.payload)
                    .is_ok()
                && crate::present::row::is_members_voice(&v, &listed)
                && matches!(
                    crate::ask::admit::voice_reading(dir, &bytes).await?,
                    crate::ask::admit::VoiceReading::Waiting(_)
                )
            {
                return Ok(Some(*id));
            }
        }
    }
    Ok(None)
}

/// The keys that say of themselves, in any row held here, that they are a machine's: by a record of
/// their own, or by an owner binding of an agent that they signed.
fn say_they_are_machines(raw: &BTreeMap<RowId, PRow>, recs: &[KeyRec]) -> BTreeSet<Key> {
    let bound = raw
        .values()
        .filter(|r| fam(r, P_OWNERSHIP) && r.signer == r.sub)
        .filter(|r| {
            let family = text_member(r, "dimension");
            family.is_some_and(|d| d.split(':').nth(2) == Some("agent"))
        });
    let own = recs.iter().filter(|k| k.own && says_a_machine(k));
    own.map(|k| k.key.clone())
        .chain(bound.map(|r| r.sub.clone()))
        .collect()
}

fn says_a_machine(k: &KeyRec) -> bool {
    k.types.iter().any(|t| t == "agent" || t == "node")
}

/// v63.11.0 (CIRISConstitution#335) — the keys that say of themselves, in any record of their own
/// that is gathered, that they are no machine's. One that waits for a row it names says it too, and
/// so does a renewal: whoever has the key decides what its records name. One that names somebody
/// else as its issuer does not: whose device the key is, is for a list to say.
fn say_they_are_persons(raw: &BTreeMap<RowId, PRow>) -> BTreeSet<Key> {
    let of_itself = |r: &&PRow| r.signer == r.sub && r.author.as_ref() == Some(&r.sub);
    let own = raw
        .values()
        .filter(|r| fam(r, P_KEY_RECORD))
        .filter(of_itself);
    let of_no_machine = own.filter(|r| {
        let types = identity_types(r);
        !types.iter().any(|t| t == "agent" || t == "node")
    });
    of_no_machine.map(|r| r.sub.clone()).collect()
}

fn says_agent(k: &KeyRec) -> bool {
    k.types.iter().any(|t| t == "agent")
}

/// A place in a room: the row that gives it or takes it away, and whose it is.
struct Place<'a> {
    row: &'a PRow,
    key: &'a Key,
    room: Option<&'a Obj<Id, Key>>,
}

impl Place<'_> {
    /// v63.11.0 (CIRISConstitution#335; Kernel 0.18.0, "A key's kind, by its place") — **whether
    /// this place is an agent's.** The signed bytes of a membership row state no scope, so Persist
    /// states it, and a removal states the scope of the seat it ends.
    ///
    /// A key's kind is read at the place: the key is an agent's there where the row that gives the
    /// place has the key's own word for it in its past. A word that is no part of that past changes
    /// nothing there, whenever it is held, dated or signed.
    fn is_an_agents(
        &self,
        done: &BTreeMap<RowId, PRow>,
        recs: &[KeyRec],
        law: &SeatLaw,
        here: &RoomNames,
    ) -> bool {
        let mut past = past_among(self.row, done);
        if membership_leaf(self.row).as_deref() == Some("removal") {
            return self.is_an_agents_seat(done, &past, law);
        }
        let of_itself = |k: &&KeyRec| k.key == *self.key && k.own && k.self_issued;
        let own = || recs.iter().filter(of_itself);
        let is_named = own().any(|k| past.contains_key(&k.id));
        past.insert(self.row.id, self.row);
        if seat::kinds_at_in(law, past.into_values(), &self.row.id, self.key).1 {
            return true;
        }
        // Up to v63.10 an agent's admission to an open room named no record of it: its key is on
        // no list that a row could stand on. So where the past has no record of the key's own, the
        // ones that are held are read in its stead, and every one of them has to be a machine's: a
        // person's beside an agent's is enough for a person, whatever that one names or waits for.
        // Whoever reads the admission holds such a record: the key signed its acceptance, and a
        // statement whose signer's record is not held waits (CC 2.6.1.8). It can change with a
        // later word of the key's own; the seat of a row that names a record of it cannot. The
        // Constitution's reading of 2026-12-31, and the next Kernel reads it so itself. (A node's
        // key among them: an agent's seat is in no count. Where nodes sit as nodes it stays one.)
        let of_nodes = self.room.is_some_and(|room| match room {
            Obj::Row(f) => done
                .get(f)
                .is_some_and(|f| f.seat.cohort_subkind.as_deref() == Some(SUBKIND_INFRASTRUCTURE)),
            _ => false,
        });
        let says_a_persons = here.persons.contains(self.key) || !own().all(says_a_machine);
        let says_a_machines = own().any(|k| says_agent(k) || !of_nodes);
        !is_named && says_a_machines && !says_a_persons
    }

    /// Whether the seat that a removal ends is an agent's. Where the rows in its past give the key
    /// places of one kind alone, those rows say it. Where some give it a person's and some an
    /// agent's, the seat that the key holds at the removal's heads does, as the Kernel concludes it
    /// over that past: a member can admit their own key as an agent's, alone and as often as they
    /// like, and none of it is counted. A key with both seats loses the person's, which counts, and
    /// so does one of which no seat can be told there.
    fn is_an_agents_seat(
        &self,
        done: &BTreeMap<RowId, PRow>,
        past: &BTreeMap<RowId, &PRow>,
        law: &SeatLaw,
    ) -> bool {
        let gives = |p: &&&PRow| {
            p.seat.kind == SeatKind::Offer
                && p.seat.to.contains(self.key)
                && p.seat.obj.as_ref() == self.room
                && (fam(p, P_MEMBERSHIP) || fam(p, P_ROSTER))
        };
        let as_an_agents = |p: &&PRow| p.seat.scope.as_deref() == Some("agent");
        let given: Vec<&PRow> = past.values().filter(gives).copied().collect();
        if !given.iter().any(as_an_agents) {
            return false;
        }
        if given.iter().all(as_an_agents) {
            return true;
        }
        let Some(room) = self.room else { return false };
        let mut heads = names_of(self.row, &[ROLE_HEAD]);
        heads.extend(names_of(self.row, &[ROLE_FURTHER_HEADS]));
        let rows = with_lanes(done, &past.keys().copied().collect());
        with_concluded(&rows, law, |c, spec| {
            let there: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
            let before = |a: &RowId, b: &RowId| match (c.g.idx(a), c.g.idx(b)) {
                (Some(a), Some(b)) => c.g.in_past(a, b),
                _ => false,
            };
            let holds = |scope| {
                let at = seat::members_in(&there, &before, law, spec, room, &heads, scope);
                at.contains(self.key)
            };
            holds(AGENT) && !holds("member")
        })
    }
}

/// The rows of `past`, and beside them the key records and the lists of devices that are held. What
/// a second device signed for its person counts by the person's list, and no row of an open room
/// names that one: read without it, a head that such a vote decided would seat nobody. And a change
/// of a list stands by the answers to it and by its landing, which lie below it.
fn with_lanes(done: &BTreeMap<RowId, PRow>, past: &BTreeSet<RowId>) -> Vec<PRow> {
    let mut beside: BTreeSet<RowId> = BTreeSet::new();
    beside.extend(done.iter().filter(|(_, r)| is_lane(r)).map(|(i, _)| *i));
    let step = |r: &PRow| fam(r, P_WINDOW) || fam(r, P_OBJECTION);
    let mut steps: Vec<(&RowId, &PRow)> = done.iter().filter(|(_, r)| step(r)).collect();
    loop {
        let (of_a_list, others): (Vec<_>, Vec<_>) =
            (steps.into_iter()).partition(|(_, r)| r.names.iter().any(|n| beside.contains(n)));
        beside.extend(of_a_list.iter().map(|(i, _)| **i));
        steps = others;
        if of_a_list.is_empty() {
            break;
        }
    }
    let there = done.iter();
    let there = there.filter(|(i, _)| past.contains(i) || beside.contains(i));
    there.map(|(_, r)| r.clone()).collect()
}

/// Every row in the past of `row` that is presented, the row itself apart.
fn past_among<'a>(row: &PRow, done: &'a BTreeMap<RowId, PRow>) -> BTreeMap<RowId, &'a PRow> {
    let mut past = BTreeMap::new();
    let mut next: Vec<RowId> = row.names.clone();
    while let Some(id) = next.pop() {
        let Some(p) = done.get(&id).filter(|_| id != row.id) else {
            continue;
        };
        if past.insert(id, p).is_none() {
            next.extend(p.names.iter().copied());
        }
    }
    past
}

fn key_record_role(
    row: &PRow,
    raw: &BTreeMap<RowId, PRow>,
    recs: &[KeyRec],
    here: &RoomNames,
) -> Result<KeyRecordRole, AskError> {
    // KERNEL_ANSWERS 14 and 19: only a PERSON's genesis key (its own
    // identity, `identity_type` user) founds a self roster.
    // (A record typed with an agent or node type never takes a person's
    // founding shape: `present::seat::derive` downgrades it, ruling 19.)
    let types = identity_types(row);
    let user = types.iter().any(|t| t == "user");
    let agent = types.iter().any(|t| t == "agent");
    let node = types.iter().any(|t| t == "node");
    let own_identity = row.author.as_deref() == Some(row.sub.as_str());
    // KERNEL_ANSWERS 25 items 1, 7 and section 31 item 2: a voice's FIRST room
    // key (carries `room`, `iss` = `kid`, names no earlier record of the key)
    // founds a voice (`user` or `agent`); a node's room key founds nothing.
    let room_first = carries_room(row) && own_identity && (user || agent) && !node;
    let genesis = own_identity && user && !carries_room(row);
    if !genesis && !room_first {
        return Ok(KeyRecordRole::Registered);
    }
    // A record naming another record of the same key (`refs.target`, or the
    // `also.cites` Verify's minter writes) is a renewal; one naming none is a
    // first record. A RENEWAL of the genesis key is the key lane's only. Only
    // a record the key issued for itself counts as a first record of its own
    // list; a record another key issued about it is not counted.
    if renews(row, raw) {
        return Ok(KeyRecordRole::KeyLaneOnly);
    }
    // Kernel 0.8.1: every first record of a key is a founding of it, and
    // the crate reads those of one list as one (its genesis head). v63.10.0 —
    // the key has one list here; a first record of another is the key's own
    // record and founds nothing.
    let room = member(row, "room").and_then(Value::as_text);
    match list_here(recs, &row.sub, here) {
        ListHere::Persons if genesis => return Ok(KeyRecordRole::GenesisFirst),
        ListHere::Voices(n) if room == Some(n) => {}
        ListHere::Untold => {
            return Err(AskError::UndecidedAt {
                what: WHAT_TWO_ROOMS,
                row: row.id,
            })
        }
        _ => return Ok(KeyRecordRole::Registered),
    }
    // Where the key signed one that says a person's and one that says an agent's
    // for the same room, both found the voice, and the crate reads them together:
    // one that is no word of a machine is enough for a person's (0.18.0).
    Ok(KeyRecordRole::RoomFirst)
}

/// The one genesis-first record the heads walk back to.
fn founding_of(
    row: &PRow,
    done: &BTreeMap<RowId, PRow>,
    roles: &BTreeMap<RowId, KeyRecordRole>,
) -> Option<RowId> {
    // The walk back from `refs.head` to the founding record; the caller reads
    // whether that record carries `room` (`founding_carries_room`).
    let mut stack = stands_on(row);
    let mut seen: BTreeSet<RowId> = BTreeSet::new();
    let mut found: BTreeSet<RowId> = BTreeSet::new();
    while let Some(h) = stack.pop() {
        if !seen.insert(h) {
            continue;
        }
        let Some(p) = done.get(&h) else { continue };
        if fam(p, P_KEY_RECORD) {
            match roles.get(&h) {
                Some(KeyRecordRole::GenesisFirst | KeyRecordRole::RoomFirst) => {
                    found.insert(h);
                }
                // a renewal: the earlier record of the same key it names
                _ => stack.extend(p.names.iter().copied().filter(|n| {
                    done.get(n)
                        .is_some_and(|q| fam(q, P_KEY_RECORD) && q.sub == p.sub)
                })),
            }
        } else {
            stack.extend(stands_on(p));
        }
    }
    if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    }
}

/// The `membership:{stage}` leaf of a row (`dimension` segment 1).
fn membership_leaf(row: &PRow) -> Option<String> {
    let d = member(row, "dimension")?.as_text()?;
    d.split(':').nth(1).map(str::to_owned)
}

/// The body an act is counted over, as ADOPTING states it ("State
/// `counted()` as the act's own body or not at all").
// DRY(lead): the crate's `body_of` is private; this restates its table.
fn counted_word(
    law: &SeatLaw,
    act: Act,
    kind: CommunityKind,
    row: &PRow,
    done: &BTreeMap<RowId, PRow>,
) -> Result<Option<Word>, AskError> {
    Ok(match kind {
        CommunityKind::SelfRoster | CommunityKind::Voice => match &row.seat.obj {
            Some(Obj::Row(i)) => done.get(i).and_then(|g| g.seat.scope.clone()),
            _ => Some("key".to_owned()),
        },
        // ADOPTING: "Under `founder_only` state `counted()` `founder`": a
        // family's body is read off the protocol in force in the row's past
        // (`seat::protocol_of`).
        // Kernel (2026-11-30): the crate's `counted_body` is `member` for a
        // family row that is not founder_only.
        CommunityKind::Family => Some(if founder_only(law, done, row) {
            "founder".to_owned()
        } else {
            "member".to_owned()
        }),
        CommunityKind::Infrastructure => Some("founder".to_owned()),
        CommunityKind::Accord => Some("holder".to_owned()),
        CommunityKind::Affiliation => {
            return Err(AskError::UndecidedAt {
                what: WHAT_AFFILIATION,
                row: row.id,
            })
        }
        _ => match act {
            Act::DutyConfer | Act::DutyWithdraw | Act::SeatConfer | Act::SeatWithdraw => {
                Some("duty".to_owned())
            }
            _ => None,
        },
    })
}

/// Whether the room's declared protocol in force in `row`'s past is
/// `founder_only`: the crate's `seat::protocol_of`, over the presented rows
/// in the past of `row`, concluded with `row`.
fn founder_only(law: &SeatLaw, done: &BTreeMap<RowId, PRow>, row: &PRow) -> bool {
    let Some(obj) = row.seat.obj.clone() else {
        return false;
    };
    let mut rows: Vec<PRow> = past_among(row, done).into_values().cloned().collect();
    rows.push(row.clone());
    with_concluded(&rows, law, |sc, spec| {
        let Some(x) = sc.g.idx(&row.id) else {
            return false;
        };
        let anc: Vec<usize> = sc
            .cs()
            .iter()
            .copied()
            .filter(|&q| sc.g.in_past(q, x))
            .collect();
        let p = Past::new(&sc.g, x, &anc);
        seat::protocol_of(&p, law, spec, &obj).is_some_and(|w| w == "founder_only")
    })
}

/// The `(policy, counted)` pair of a derived row.
type TableInputs = (Option<Word>, Option<Word>);

/// `policy` and `counted` (**T**) for a derived row; `None`: the row is left
/// out of the seat read.
fn table_inputs(
    law: &SeatLaw,
    done: &BTreeMap<RowId, PRow>,
    row: &PRow,
) -> Result<Option<TableInputs>, AskError> {
    let get = |i: &RowId| done.get(i);
    let Some((act, sc, kind)) = seat::act_of(law, &get, row) else {
        return Ok(Some((None, None)));
    };
    let Some((listed, choice)) = seat::policy_for(law, act, sc, kind) else {
        return Ok(Some((None, None)));
    };
    let policy = match choice {
        Choice::Fixed => listed.first().cloned(),
        // KERNEL_ANSWERS_SEAT section 32: the word of a counted widening comes
        // from the row's shape and `present::seat::derive` sets it (the one
        // place). Any other act the table lets the row choose is not decided.
        // INTERIM(Kernel 0.5.x), section 32: a COUNTED widening or removal states
        // `cosigned_act` whatever its voice count; the crate, not the count of
        // voices, decides whether the room's protocol is met.
        _ if fam(row, P_MEMBERSHIP) && row.author.is_none() => {
            listed.iter().find(|w| *w == "cosigned_act").cloned()
        }
        _ if fam(row, P_MEMBERSHIP) => None,
        _ => {
            return Err(AskError::UndecidedAt {
                what: WHAT_ROW_CHOICE,
                row: row.id,
            })
        }
    };
    if act == Act::Recall {
        // Kernel 0.6.26: a counted withdrawal of a duty seat (a `withdraws`
        // whose target is a `self:delegates_to` row) states neither count; the
        // Kernel judges both. The row is presented as it is.
        let of_duty_seat = row.row_type == "withdraws"
            && row.author.is_none()
            && names_of(row, &[ROLE_TARGET])
                .first()
                .and_then(|t| done.get(t))
                .is_some_and(|t| fam(t, P_DELEGATES));
        // v63.9.0: nor does `duty_seat:end`, the row the text has for it.
        if of_duty_seat || fam(row, P_DUTY_END) {
            return Ok(Some((policy, None)));
        }
        return Err(AskError::UndecidedAt {
            what: WHAT_RECALL,
            row: row.id,
        });
    }
    let counted = counted_word(law, act, kind, row, done)?;
    Ok(Some((policy, counted)))
}

/// A resignation's ONE target (KERNEL_ANSWERS_SEAT section 31 item 4): the
/// member's own acceptance of the stay standing at the head `refs.head`
/// names; for a founding member, the founding record (the room's roster row
/// the head chain holds). The stays are read from `Seats::recs()` over the
/// presented rows in the past of the heads and every lane row: each live seat
/// of the signer over the room has an offer; an offer that is a founding
/// record is its own target, any other offer's target is the acceptance row
/// signed by the signer that the offer cites. No stay: no target. Several
/// distinct targets: not decided.
///
/// v63.9.0 -- a duty they hold is no stay. A conferral is accepted by a voice on the
/// conferral itself, and an elected holder by a row that is the offer as well: neither cites
/// an acceptance, and where such a member left, nobody could read the room any more.
fn resignation_target(
    law: &SeatLaw,
    done: &BTreeMap<RowId, PRow>,
    row: &PRow,
    room: &RowId,
) -> Result<Option<RowId>, AskError> {
    let mut past: BTreeSet<RowId> = BTreeSet::new();
    let mut stack = names_of(row, &[ROLE_HEAD, ROLE_FURTHER_HEADS]);
    while let Some(i) = stack.pop() {
        if past.insert(i) {
            if let Some(p) = done.get(&i) {
                stack.extend(p.names.iter().copied());
            }
        }
    }
    let rows = with_lanes(done, &past);
    let obj = Obj::Row(*room);
    let offers: BTreeSet<RowId> = with_concluded(&rows, law, |sc, spec| {
        // the same for everyone: a row's own resignation target
        seats_of(sc, law, spec, Reader::Everyone, |seats, _| {
            seats
                .recs()
                .iter()
                .filter(|l| l.obj == obj && l.k == row.signer)
                .filter(|l| !crate::present::seat::is_a_duty(l.scope.as_ref()))
                .map(|l| l.offer)
                .collect()
        })
    });
    let mut targets: BTreeSet<RowId> = BTreeSet::new();
    for o in offers {
        let Some(offer) = done.get(&o) else { continue };
        if is_founding(offer) {
            targets.insert(o);
            continue;
        }
        let accepts: Vec<RowId> = offer
            .names
            .iter()
            .copied()
            .filter(|n| {
                done.get(n)
                    .is_some_and(|a| a.seat.kind == SeatKind::Accept && a.signer == row.signer)
            })
            .collect();
        match accepts.as_slice() {
            [one] => {
                targets.insert(*one);
            }
            _ => {
                return Err(AskError::UndecidedAt {
                    what: WHAT_RESIGNATION_TARGET,
                    row: row.id,
                })
            }
        }
    }
    match targets.len() {
        0 => Ok(None),
        1 => Ok(targets.into_iter().next()),
        _ => Err(AskError::UndecidedAt {
            what: WHAT_RESIGNATION_TARGET,
            row: row.id,
        }),
    }
}

/// v63.11.0 (CC 4.5.4; Kernel 0.18.0, `seat::machine_seated_in`) -- whether a row behind `row` has
/// seated its signer in `room` as a machine's.
///
/// A resignation of such a key ends its own stay, which [`resignation_target`] names. Where that has
/// ended already the Kernel would read the row as the leaving of the person whose list names the key
/// (a person resigns from any device of theirs), and the key has no voice of theirs in that room. So
/// it is presented as no seat act, as a withdrawal by a stranger is ([`withdrawals_of_occurrences`]).
fn signs_as_a_machine(
    law: &SeatLaw,
    done: &BTreeMap<RowId, PRow>,
    row: &PRow,
    room: &RowId,
) -> bool {
    let mut behind: BTreeSet<RowId> = BTreeSet::new();
    let mut stack = row.names.clone();
    while let Some(i) = stack.pop() {
        if let (true, Some(p)) = (behind.insert(i), done.get(&i)) {
            stack.extend(p.names.iter().copied());
        }
    }
    let rows = with_lanes(done, &behind);
    with_concluded(&rows, law, |c, spec| {
        let there: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
        seat::machine_seated_in(&there, law, spec, &Obj::Row(*room), &row.signer)
    })
}

/// A `hash-digest` (`[-16, bytes32]`).
fn hash_digest_of(v: &Value) -> Option<[u8; 32]> {
    match v.as_array()? {
        [alg, d] if alg.as_i64() == Some(-16) => <[u8; 32]>::try_from(d.as_bytes()?).ok(),
        _ => None,
    }
}

/// The bytes digest a held file row names (`body.digest`, `sha256:` and hex).
pub(crate) fn file_digest_of(row: &PRow) -> Option<[u8; 32]> {
    file_digest_in(row.payload.as_ref()?)
}

/// [`file_digest_of`], of a payload.
fn file_digest_in(payload: &Value) -> Option<[u8; 32]> {
    let d = payload.get_text("body")?.get_text("digest")?.as_text()?;
    let mut out = [0u8; 32];
    hex::decode_to_slice(d.strip_prefix("sha256:")?, &mut out).ok()?;
    Some(out)
}

/// v63.9.0 (CC 4.5.3, CC C18; CIRISPersist#1393) — **the digests a row commits
/// to**: the bytes its `digest` addresses, and each blind member's (a message's
/// words, a file's name). What a takedown notice may name of it, whatever its
/// family.
pub(crate) fn committed_digests(row: &PRow) -> BTreeSet<[u8; 32]> {
    row.payload.as_ref().map(committed_in).unwrap_or_default()
}

/// [`committed_digests`], of a payload.
pub(crate) fn committed_in(payload: &Value) -> BTreeSet<[u8; 32]> {
    crate::federation::erasable::digests(payload)
        .into_iter()
        .chain(file_digest_in(payload))
        .collect()
}

/// v62.0.3 (WIRE_MAP G22) — a takedown notice's `of()`: the ONE row it names
/// under `refs.target`, when that row is held and presented and commits to the
/// notice's `content_sha256` ([`committed_digests`]). A lookup, no rule:
/// otherwise `None`, and the crate concludes nothing for the notice.
fn takedown_of(notice: &PRow, done: &BTreeMap<RowId, PRow>) -> Option<RowId> {
    let [target] = names_of(notice, &[ROLE_TARGET])[..] else {
        return None;
    };
    let want = member(notice, "content_sha256").and_then(hash_digest_of)?;
    committed_digests(done.get(&target)?)
        .contains(&want)
        .then_some(target)
}

/// v63.7.0 — the item of a content flag that cites several rows: the one that is
/// no withdrawal, no answer in a roster or to an act, and (v63.9.0) no landing, no
/// keep and no end of a seat: what a new report comes after
/// ([`super::moderation::new_report_names`]).
/// `None` where not every cited row is there to be asked, or more than one is left.
pub(crate) fn flag_item_among<'a>(
    flag: &PRow,
    get: impl Fn(&RowId) -> Option<&'a PRow>,
) -> Option<RowId> {
    let mut found = None;
    for id in names_of(flag, &[ROLE_CITES]) {
        let r = get(&id)?;
        let comes_after = [
            P_OBJECTION,
            P_WINDOW,
            P_BALLOT_ON_REPORT,
            P_DUTY_END,
            P_MEMBERSHIP,
        ];
        if matches!(r.row_type.as_str(), "withdraws" | "recants")
            || comes_after.iter().any(|f| fam(r, f))
        {
            continue;
        }
        if found.replace(id).is_some() {
            return None;
        }
    }
    found
}

/// A key-lane row: a record, a revocation, an occurrence or its revocation.
fn is_lane(r: &PRow) -> bool {
    [
        P_KEY_RECORD,
        P_KEY_REVOCATION,
        P_OCCURRENCE,
        P_OCCURRENCE_REVOCATION,
    ]
    .iter()
    .any(|p| fam(r, p))
}

/// A window row of a moderation report: its opener is a `content_class` row.
fn is_moderation_window(raw: &BTreeMap<RowId, PRow>, r: &PRow) -> bool {
    names_of(r, &[ROLE_TARGET])
        .first()
        .and_then(|t| raw.get(t))
        .is_some_and(|o| fam(o, P_CONTENT_CLASS))
}

/// v63.9.0 (CC 4.5.13) — a window row of a moderator election: a held row that states an
/// election's id where an opener would stand, or a landing of such a row (`refs.prev`).
fn is_election_window(raw: &BTreeMap<RowId, PRow>, r: &PRow) -> bool {
    let states_one = |w: &PRow| fam(w, P_WINDOW) && super::elections::stated(w).is_some();
    states_one(r)
        || (fam(r, P_WINDOW)
            && names_of(r, &["prev"])
                .first()
                .and_then(|h| raw.get(h))
                .is_some_and(states_one))
}

/// v63.9.0 (CC 4.5.13, "One result on every node") — **the election a row states**: its
/// `election_id` is the digest of the room and of the latest seating rows, and the row
/// names those rows ([`super::elections`]). `None` where the digest is of no rows it names,
/// or the room is not held: the row is no election's, and concludes nothing.
///
/// A room never seated has its founding record there, and so has one that only its
/// founding record seated: which of the two it is, the Kernel reads off that record
/// (`seats`), and `tips` is empty for the first.
fn election_of(
    row: &PRow,
    done: &BTreeMap<RowId, PRow>,
    resolve: &dyn Fn(&Id) -> Option<Id>,
    seats: &mut dyn FnMut(&RowId) -> bool,
) -> Option<seat::ElectionId<RowId, Key>> {
    let (stated, community) = super::elections::stated(row)?;
    let room = group_id_bytes(&community).and_then(|g| resolve(&g))?;
    let seating = |r: &PRow| {
        !matches!(r.row_type.as_str(), "withdraws" | "recants")
            && (r.id == room || fam(r, P_DELEGATES) || fam(r, P_BALLOT_ACCEPTANCE))
    };
    let mut tips: Vec<RowId> = names_of(row, &[ROLE_CITES])
        .into_iter()
        .filter(|i| done.get(i).is_some_and(seating))
        .collect();
    tips.sort_unstable();
    tips.dedup();
    let ids: Vec<[u8; 32]> = tips.iter().map(|r| r.0).collect();
    if tips.is_empty() || super::elections::election_id(&community, &ids) != stated {
        return None;
    }
    if tips == [room] && !seats(&room) {
        tips.clear();
    }
    Some(seat::ElectionId {
        room: Obj::Row(room),
        tips,
    })
}

/// Whether the founding record `room` seats somebody in a duty: the election the Kernel
/// reads at that record names it, or names none.
fn founding_seats(
    raw: &BTreeMap<RowId, PRow>,
    done: &BTreeMap<RowId, PRow>,
    law: &SeatLaw,
    room: &RowId,
) -> bool {
    let Some(past) = window_rows::closure(raw, &[*room]) else {
        return false;
    };
    let rows: Vec<PRow> = past.iter().filter_map(|i| done.get(i)).cloned().collect();
    with_concluded(&rows, law, |c, spec| {
        seat::room_answer(c, law, spec, &Obj::Row(*room), None)
            .ok()
            .and_then(|a| a.election)
            .is_some_and(|e| !e.tips.is_empty())
    })
}

/// Whether a window row is a step of a change of a device list: its
/// `refs.target` names a held `identity:occurrence` or
/// `identity:occurrence_revocation`.
fn is_list_window(raw: &BTreeMap<RowId, PRow>, r: &PRow) -> bool {
    names_of(r, &[ROLE_TARGET])
        .first()
        .and_then(|t| raw.get(t))
        .is_some_and(|o| fam(o, P_OCCURRENCE) || fam(o, P_OCCURRENCE_REVOCATION))
}

/// The window lane's facts of `row` in a seat reading (CC 3.3.6.4): a counted
/// change of a device list opens its one-day window, and the votes, waiting
/// rows and landings that name one are its answers and steps. Every row states
/// its instant. Any other row has no window kind here: the moderation lane
/// sets its own.
fn list_window_facts(row: &mut PRow, done: &BTreeMap<RowId, PRow>) {
    let opens = matches!(row.seat.kind, SeatKind::Offer | SeatKind::Unseat)
        && (fam(row, P_OCCURRENCE) || fam(row, P_OCCURRENCE_REVOCATION));
    let window = opens
        .then(|| row.seat.policy.clone())
        .flatten()
        .filter(|w| LIST_WINDOWS.keys().any(|(f, _)| f == w));
    crate::present::window::derive(row, &crate::present::window::WinCtx { window });
    let named_opens = row
        .seat
        .of_row
        .as_ref()
        .and_then(|o| done.get(o))
        .is_some_and(|o| o.win.kind == Some(kwindow::WinKind::Open));
    if row.win.kind != Some(kwindow::WinKind::Open) && !named_opens {
        row.win.kind = None;
        row.win.says = None;
        row.win.receipt = None;
        row.win.cited = None;
    }
}

/// The windows of a device list, by window name, from the vendored policy
/// table and by the kind of list (a person's devices `self`, a voice's keys
/// `key`: the rows count both, and the crate gives a table only for a named
/// one). Empty where the table gives none: no change of a list then opens a
/// window, and a majority is the only way.
static LIST_WINDOWS: std::sync::LazyLock<
    BTreeMap<(String, &'static str), kwindow::WindowSpec<crate::present::Ms>>,
> = std::sync::LazyLock::new(|| {
    use crate::present::tables::{policy_rows, policy_table, window_spec};
    let (Ok(rows), Ok(table)) = (policy_rows(POLICY_JSON), policy_table(POLICY_JSON)) else {
        return BTreeMap::new();
    };
    rows.iter()
        .filter(|r| matches!(r.family.as_str(), "self_roster_add" | "self_roster_evict"))
        .flat_map(|r| ["self", "key"].map(|seat| (r, seat)))
        .filter_map(|(r, seat)| {
            let active = (r.base == "active" && r.stated_census.is_none())
                .then_some(kwindow::Active::WithinK);
            let spec = window_spec(r, &table, active, Some(seat)).ok()?;
            Some(((r.family.clone(), seat), spec))
        })
        .collect()
});

/// The table of the device-list window `name` that the row of `p` opens or
/// answers: of a person's devices or of a voice's keys, as the founding row of
/// the list says. `None` for any other window, or where that row is not held.
fn list_window_of(
    p: &Past<'_, '_, PRow>,
    name: &str,
) -> Option<kwindow::WindowSpec<crate::present::Ms>> {
    let opener = match p.row().seat.of_row.as_ref() {
        Some(of) => p.get(of)?,
        None => p.row(),
    };
    let Some(Obj::Row(list)) = &opener.seat.obj else {
        return None;
    };
    let seat = match p.get(list)?.seat.scope.as_deref() {
        Some("self") => "self",
        Some("key") => "key",
        _ => return None,
    };
    LIST_WINDOWS.get(&(name.to_owned(), seat)).cloned()
}

/// The room a presentation is made for. Outside any room it has no name.
#[derive(Clone, Debug, Default)]
struct RoomNames {
    /// Whether the founding row was read: of a room that is not held, only somebody's word for
    /// it is known, and not whether it is a private one.
    read: bool,
    /// What a row may call it: its group id first, then the digest of its founding row.
    names: Vec<String>,
    /// Its founding row is here and says nothing of a private room: persons sit in it, and
    /// nobody by a room key.
    open: bool,
    /// The keys gathered for the reading that say of themselves that they are no machine's
    /// ([`say_they_are_persons`]).
    persons: BTreeSet<Key>,
}

impl RoomNames {
    fn of_founding(f: &RowId, r: Option<&PRow>) -> Self {
        let declared = r.and_then(|r| text_member(r, "group"));
        let private = |r: &PRow| text_member(r, "membership").as_deref() == Some("private");
        Self {
            names: declared.into_iter().chain([group_text(&f.0)]).collect(),
            open: r.is_some_and(|r| !private(r)),
            read: r.is_some(),
            persons: BTreeSet::new(),
        }
    }

    /// A room this store does not hold has the one name.
    fn not_held(name: String) -> Self {
        Self {
            names: vec![name],
            open: false,
            read: false,
            persons: BTreeSet::new(),
        }
    }
}

/// Which first records of a key found a list of it ([`list_here`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListHere<'a> {
    /// Those that name no room: the list of a person's devices.
    Persons,
    /// Those that name the room so: the list of a voice's room keys.
    Voices(&'a str),
    /// None of them.
    NoList,
    /// The key began lists in several rooms, and which one is meant is not told.
    Untold,
}

/// **The one list that `key` has in a presentation made for `here`.** A key can sign any number
/// of first records of itself, and each founds a list that it is on, also when the list it is
/// known by has taken it off. The Kernel reads all lists of a key together. So one of them is
/// presented: in a private room the one of the voice that the key began for it ("the key has
/// standing in that room only", CC 3.1.3.2), everywhere else the one of a person. Outside any
/// room a room key has the list it began, where it began one.
fn list_here<'a>(recs: &'a [KeyRec], key: &Key, here: &'a RoomNames) -> ListHere<'a> {
    let first = || recs.iter().filter(|k| k.key == *key);
    let voices = || {
        let voices = first().filter(|k| begins_a_voice(k));
        voices.filter_map(|k| Some((k, k.room.as_ref()?.as_text()?)))
    };
    let person = first().any(begins_a_self);
    let named = |n: &&'a String| voices().any(|(_, t)| t == n.as_str());
    // Where records name it by both its names, the one that changes of the list stand on.
    let changed = |n: &&'a String| {
        voices().any(|(k, t)| t == n.as_str() && k.stands.iter().any(|on| on.contains(&k.id)))
    };
    let this = here.names.iter().find(changed);
    match this.or_else(|| here.names.iter().find(named)) {
        // Which of the two is meant depends on what the room is.
        Some(_) if person && !here.read => return ListHere::Untold,
        Some(n) if !(person && here.open) => return ListHere::Voices(n),
        _ if person => return ListHere::Persons,
        _ if !here.names.is_empty() => return ListHere::NoList,
        _ => {}
    }
    let mut rooms: BTreeSet<&str> = voices().map(|(_, t)| t).collect();
    match (rooms.pop_first(), rooms.is_empty()) {
        (Some(only), true) => ListHere::Voices(only),
        (Some(_), false) => ListHere::Untold,
        (None, _) => ListHere::NoList,
    }
}

/// The room a row is placed in, or is a change of, as its payload names it.
pub(super) fn room_of_row(r: &PRow) -> Option<String> {
    ["community_id", "family_id", "group"]
        .into_iter()
        .find_map(|m| text_member(r, m))
}

/// The room `seed` reads, for the gathered rows `raw`: the one it is of, or its caller names. A
/// reading that answers for no key is asked about its rows in the room they are all placed in.
///
/// Whoever writes a row writes the name of its room as they like, by the group id or by the
/// digest of the founding row. The room is looked up, so that both are one.
async fn room_names<D>(
    dir: &D,
    seed: &Seed,
    raw: &BTreeMap<RowId, PRow>,
) -> Result<RoomNames, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if let Some(f) = &seed.founding {
        return Ok(RoomNames::of_founding(f, raw.get(f)));
    }
    // Which room is meant is asked of the record of a room key alone.
    let a_room_key = |r: &PRow| fam(r, P_KEY_RECORD) && carries_room(r);
    if !raw.values().any(a_room_key) {
        return Ok(RoomNames::default());
    }
    let placed = || -> Option<String> {
        let mut asked = seed.rows.iter().map(|i| raw.get(i).and_then(room_of_row));
        let first = asked.next().flatten()?;
        let all = seed.answers_for.is_empty() && asked.all(|r| r.as_ref() == Some(&first));
        all.then_some(first)
    };
    match seed.at_room.clone().or_else(placed) {
        Some(name) => names_of_room(dir, name).await,
        None => Ok(RoomNames::default()),
    }
}

/// The room that somebody calls `name`.
async fn names_of_room<D>(dir: &D, name: String) -> Result<RoomNames, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(gid) = group_id32(&name) else {
        return Ok(RoomNames::not_held(name));
    };
    match find_room(dir, &gid).await {
        Ok(f) => Ok(match rows::load_row(dir, &f).await? {
            rows::Loaded::Row(r) => RoomNames::of_founding(&f, Some(&r)),
            _ => RoomNames::of_founding(&f, None),
        }),
        Err(e) if super::key_grants::is_storage_failure(&e) => Err(e),
        Err(_) => Ok(RoomNames::not_held(name)),
    }
}

/// The row a defective row is read as: its id, signer, instant and names,
/// and no kind.
fn stand_in(raw: &PRow) -> PRow {
    let mut r = raw.clone();
    // A row with no instant would be read as signed at any time.
    r.win.at = Some(r.asserted_at_ms);
    r
}

/// Whether `e` says the wire row `row` itself reads as several crate rows under
/// its one id: a malformed row, and not a reading that is not decided yet.
pub(crate) fn is_split(e: &AskError, row: &RowId) -> bool {
    matches!(e, AskError::UndecidedAt { what, row: r } if *what == WHAT_SPLIT && r == row)
}

/// The record of a device that is in no list yet, where `e` says a row of the
/// set names it: the set is read without it.
pub(super) fn unlisted_record(e: &AskError) -> Option<RowId> {
    match e {
        AskError::UndecidedAt { what, row } if *what == WHAT_UNPROVEN_DEVICE => Some(*row),
        _ => None,
    }
}

/// The two classes of a row that cannot be presented. A: the text gives the
/// shape no effect. B: the text gives it a meaning this crate cannot express.
/// Both are read as a row of no kind; one of class B that a key with a live
/// seat signed is told ([`Presented::unread_about`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    A,
    B,
}

/// Why a row cannot be presented, as far as a reading asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fault {
    class: Class,
    /// The step that is not decided ([`AskError::UndecidedAt`]).
    what: Option<&'static str>,
}

fn fault_of(e: &AskError) -> Fault {
    Fault {
        class: class_of(e),
        what: match e {
            AskError::UndecidedAt { what, .. } => Some(what),
            _ => None,
        },
    }
}

/// The one table: shape to class.
fn class_of(e: &AskError) -> Class {
    match e {
        AskError::Present {
            error: PresentFault::Seat(SeatPresentError::NoOccurrenceKey),
            ..
        } => Class::A,
        AskError::Present {
            error: PresentFault::Key(_),
            ..
        } => Class::A,
        AskError::Present {
            error: PresentFault::Seat(SeatPresentError::NoSelfRosterFounding),
            ..
        } => Class::A,
        _ => Class::B,
    }
}

/// `raw` presented, the rows `standins` read as rows of no kind, and so every row that cannot be
/// presented: those come back too, each with what it fails with. One never hides another, and
/// none fails the pass.
fn present_all(
    raw: &BTreeMap<RowId, PRow>,
    law: &SeatLaw,
    standins: &BTreeSet<RowId>,
    here: &RoomNames,
) -> Result<(Vec<PRow>, BTreeMap<RowId, AskError>), AskError> {
    let mut standins = standins.clone();
    let mut found: BTreeMap<RowId, AskError> = BTreeMap::new();
    loop {
        let mut errors = BTreeMap::new();
        let rows = present_pass(raw, law, &standins, here, &mut errors)?;
        errors.retain(|id, _| raw.contains_key(id) && !standins.contains(id));
        if errors.is_empty() {
            return Ok((rows, found));
        }
        // What other rows were read as before one of these failed is read again without it.
        standins.extend(errors.keys().copied());
        found.extend(errors);
    }
}

/// The row an error names: every presentation error carries its row.
fn error_row(e: &AskError) -> Option<RowId> {
    match e {
        AskError::Present { row, .. } | AskError::UndecidedAt { row, .. } => Some(*row),
        _ => None,
    }
}

/// One presentation pass. A row that fails is recorded in `errors` under the
/// row its error names and read as a stand-in, and the pass goes on.
fn present_pass(
    raw: &BTreeMap<RowId, PRow>,
    law: &SeatLaw,
    standins: &BTreeSet<RowId>,
    here: &RoomNames,
    errors: &mut BTreeMap<RowId, AskError>,
) -> Result<Vec<PRow>, AskError> {
    let mut standins = standins.clone();
    // A window row of a moderation report (its opener a `content_class`
    // row; CC 4.5.13), of a change of a device list (CC 3.3.6.4) and of a
    // moderator election (CC 4.5.13) is presented; any other is read as a row
    // of no kind.
    for w in raw
        .values()
        .filter(|r| {
            fam(r, P_WINDOW)
                && !is_moderation_window(raw, r)
                && !is_list_window(raw, r)
                && !is_election_window(raw, r)
                && !standins.contains(&r.id)
        })
        .collect::<Vec<_>>()
    {
        errors.entry(w.id).or_insert(AskError::UndecidedAt {
            what: WHAT_LONE_PATH,
            row: w.id,
        });
        standins.insert(w.id);
    }
    let standins = &standins;
    let fail = |row: RowId, e: SeatPresentError| match e {
        SeatPresentError::SplitNotReadable { row, .. } => AskError::UndecidedAt {
            what: WHAT_SPLIT,
            row,
        },
        e => AskError::Present {
            row,
            error: PresentFault::Seat(e),
        },
    };
    // Phase 0: the founding rows, derived alone (they need no input), so a
    // group id resolves.
    let mut founding: Vec<PRow> = Vec::new();
    for r in raw.values() {
        if fam(r, P_ROSTER) && names_of(r, &[ROLE_HEAD]).is_empty() {
            let mut c = r.clone();
            match crate::present::seat::derive(&mut c, &SeatCtx::default()) {
                Ok(()) => founding.push(c),
                Err(e) => {
                    errors.entry(r.id).or_insert(fail(r.id, e));
                }
            }
        }
    }
    let resolve = |gid: &Id| -> Option<Id> {
        match seat::group_of(founding.iter().filter(|r| founding_candidate(r, gid)), gid) {
            Ok(Some(Obj::Row(i))) => Some(i),
            _ => None,
        }
    };
    let recs = key_recs(raw);
    let machines = say_they_are_machines(raw, &recs);
    // v62.0.3 — the content rows a gathered takedown notice names under
    // `refs.target`: each is presented with its room.
    let taken: BTreeSet<RowId> = raw
        .values()
        .filter(|r| fam(r, P_TAKEDOWN))
        .flat_map(|r| names_of(r, &[ROLE_TARGET]))
        .collect();
    let mut done: BTreeMap<RowId, PRow> = BTreeMap::new();
    let mut seated: BTreeMap<RowId, bool> = BTreeMap::new();
    let mut roles: BTreeMap<RowId, KeyRecordRole> = BTreeMap::new();
    let mut out: Vec<PRow> = Vec::with_capacity(raw.len());
    let mut order: Vec<RowId> = Vec::with_capacity(raw.len());
    // One row, over those that are presented by then. `None`: it is left out.
    let mut step = |mut row: PRow,
                    done: &BTreeMap<RowId, PRow>,
                    roles: &mut BTreeMap<RowId, KeyRecordRole>|
     -> Result<Option<PRow>, AskError> {
        let id = row.id;
        // The key lane's inputs.
        let mut kctx = KeyCtx::default();
        if fam(&row, P_KEY_RECORD) {
            if let Some(t) = names_of(&row, &[ROLE_TARGET]).first() {
                kctx.predecessor_key = done
                    .get(t)
                    .filter(|p| fam(p, P_KEY_RECORD))
                    .map(|p| p.sub.clone());
            }
        }
        if fam(&row, P_OCCURRENCE_REVOCATION) {
            kctx.roster_end = text_member(&row, "occurrence_key_id");
        }
        key_lane::derive(&mut row, &kctx).map_err(|e| AskError::Present {
            row: id,
            error: PresentFault::Key(e),
        })?;

        // The seat view's inputs.
        let mut ctx = SeatCtx {
            resolve_group: Some(&resolve),
            ..SeatCtx::default()
        };
        if fam(&row, P_KEY_RECORD) {
            let role = key_record_role(&row, raw, &recs, here)?;
            roles.insert(id, role);
            ctx.key_record_role = Some(role);
            ctx.rotation = row
                .key
                .record
                .as_ref()
                .and_then(|r| r.succ_of.clone())
                .map(|old| (old, row.sub.clone()));
        }
        if fam(&row, P_OCCURRENCE) || fam(&row, P_OCCURRENCE_REVOCATION) {
            ctx.self_roster_founding = founding_of(&row, done, roles);
            // `founding_carries_room`: the founding record `refs.head` walks
            // back to carries `room` (a voice's key roster, scope `key`),
            // read off that record's payload, never off the occurrence.
            ctx.founding_carries_room = ctx
                .self_roster_founding
                .and_then(|f| done.get(&f))
                .is_some_and(carries_room);
        }
        if fam(&row, P_ROSTER) {
            // A later version: its head's founder set, read off the held
            // head row (a lookup; the presentation compares the two).
            ctx.head_founders = names_of(&row, &[ROLE_HEAD])
                .first()
                .and_then(|h| done.get(h))
                .and_then(|h| h.payload.as_ref())
                .map(crate::present::seat::roster_founders);
        }
        if fam(&row, P_MEMBERSHIP) {
            // the subject: the member a widening or removal names; an
            // acceptance names none and is the subject's own (`sub`)
            let subject = text_member(&row, "member").unwrap_or_else(|| row.sub.clone());
            let room: Option<Obj<Id, Key>> = text_member(&row, "group")
                .and_then(|g| resolve(&group_id_bytes(&g)?))
                .map(Obj::Row);
            let place = Place {
                row: &row,
                key: &subject,
                room: room.as_ref(),
            };
            // Of nearly every key nothing of the kind is said, and no past is walked.
            ctx.subject_is_agent =
                machines.contains(&subject) && place.is_an_agents(done, &recs, law, here);
            let answered = names_of(&row, &[ROLE_ANSWERS])
                .first()
                .and_then(|a| done.get(a));
            ctx.answered_is_grant = answered.is_some_and(|p| fam(p, P_DELEGATES));
        }
        if fam(&row, P_TAKEDOWN) {
            ctx.takedown_of = takedown_of(&row, done);
        }
        if fam(&row, P_CONTENT_CLASS) {
            ctx.flag_item = flag_item_among(&row, |i| done.get(i));
        }
        if fam(&row, P_BALLOT)
            || fam(&row, P_BALLOT_DECLINE)
            || fam(&row, P_BALLOT_ACCEPTANCE)
            || is_election_window(raw, &row)
        {
            ctx.election = election_of(&row, done, &resolve, &mut |room| {
                *seated
                    .entry(*room)
                    .or_insert_with(|| founding_seats(raw, done, law, room))
            })
            // A landing states no id: it is a step of the window it lands.
            .or_else(|| {
                if !fam(&row, P_WINDOW) {
                    return None;
                }
                let held = names_of(&row, &["prev"])
                    .first()
                    .and_then(|h| done.get(h))?;
                held.seat.election_id.clone()
            });
            if fam(&row, P_BALLOT_ACCEPTANCE) {
                ctx.election_set = names_of(&row, &["also:ack"]);
            }
            ctx.window_cand = text_member(&row, "candidate");
        }
        if taken.contains(&id) {
            ctx.content_room = text_member(&row, "community_id")
                .or_else(|| text_member(&row, "family_id"))
                .and_then(|g| group_id_bytes(&g))
                .and_then(|g| resolve(&g))
                .map(Obj::Row);
        }
        if fam(&row, P_DELEGATES) {
            let room = text_member(&row, "community_id")
                .or_else(|| text_member(&row, "family_id"))
                .and_then(|g| group_id_bytes(&g))
                .and_then(|g| resolve(&g));
            // CC 4.5.13: a room's duties are declared by its record's first
            // version alone; an `infra:*` name declares none.
            if row.author.is_some() && !names_of(&row, &["also:under"]).is_empty() {
                ctx.room_duties = room
                    .and_then(|f| done.get(&f))
                    .map(|f| f.seat.duties.clone())
                    .unwrap_or_default();
                ctx.room_duties
                    .retain(|d| d.split(':').next() != Some("infra"));
            }
            // Of the founders the founding row LISTS, not of those whose
            // statement is held or presents it: what the row is must not
            // change when another founder's statement arrives.
            ctx.signer_founds_room = room
                .and_then(|f| done.get(&f))
                .is_some_and(|f| f.seat.to.contains(&row.signer));
        }
        if row.row_type == "withdraws" {
            if let Some(t) = names_of(&row, &[ROLE_TARGET])
                .first()
                .and_then(|t| done.get(t))
            {
                ctx.target_family = Some(t.family.clone());
                ctx.target_seat = Some(TargetSeat {
                    to: t.seat.to.clone(),
                    scope: t.seat.scope.clone(),
                    obj: t.seat.obj.clone(),
                });
            }
        }

        // First derivation: the shape. Then the table inputs, read off that
        // shape by the crate's own `act_of`, and the second derivation.
        crate::present::seat::derive(&mut row, &ctx).map_err(|e| fail(id, e))?;
        let Some((policy, counted)) = table_inputs(law, done, &row)? else {
            return Ok(None);
        };
        if policy.is_some() || counted.is_some() {
            ctx.policy = policy;
            ctx.counted = counted;
            crate::present::seat::derive(&mut row, &ctx).map_err(|e| fail(id, e))?;
        }
        list_window_facts(&mut row, done);
        Ok(Some(row))
    };
    let mut failed: BTreeSet<RowId> = standins.clone();
    for id in topo(raw) {
        if standins.contains(&id) {
            done.insert(id, stand_in(&raw[&id]));
            order.push(id);
            continue;
        }
        match step(raw[&id].clone(), &done, &mut roles) {
            Ok(Some(row)) => {
                done.insert(id, row);
                order.push(id);
            }
            Ok(None) => {}
            Err(e) => {
                errors.entry(error_row(&e).unwrap_or(id)).or_insert(e);
                // A row of no kind founds no list.
                roles.remove(&id);
                done.insert(id, stand_in(&raw[&id]));
                order.push(id);
                failed.insert(id);
            }
        }
    }
    // Second pass: what is read over the presented rows in the past of the heads a row names AND
    // every presented key-lane row. That is a resignation's target, and
    // v63.11.0 the scope of the seat that a removal ends. Whether a list's row is presented before
    // a removal that does not name it goes by their ids, and whoever signs it can choose that one.
    // In causal order: each reads what those before it came to.
    let mut anew: BTreeSet<RowId> = BTreeSet::new();
    for id in &order {
        let row = &done[id];
        let leaf = fam(row, P_MEMBERSHIP)
            .then(|| membership_leaf(row))
            .flatten();
        if leaf.as_deref() != Some("resignation") {
            let ends_a_seat = leaf.as_deref() == Some("removal")
                && text_member(row, "member").is_some_and(|m| machines.contains(&m));
            // a withdrawal of such a row takes the seat from it
            let takes_one_back = row.row_type == "withdraws"
                && names_of(row, &[ROLE_TARGET])
                    .iter()
                    .any(|t| anew.contains(t));
            if !(ends_a_seat || takes_one_back) || failed.contains(id) {
                continue;
            }
            match step(raw[id].clone(), &done, &mut roles) {
                Ok(Some(new)) => {
                    if new.seat.scope != row.seat.scope {
                        anew.insert(*id);
                    }
                    done.insert(*id, new);
                }
                Ok(None) => {}
                Err(e) => {
                    errors.entry(error_row(&e).unwrap_or(*id)).or_insert(e);
                    done.insert(*id, stand_in(&raw[id]));
                }
            }
            continue;
        }
        let room = text_member(row, "group")
            .and_then(|g| group_id_bytes(&g))
            .and_then(|g| resolve(&g));
        if let Some(room) = room {
            let target = match resignation_target(law, &done, row, &room) {
                Ok(t) => t,
                Err(e) => {
                    errors.entry(error_row(&e).unwrap_or(*id)).or_insert(e);
                    done.insert(*id, stand_in(&raw[id]));
                    continue;
                }
            };
            let is_nobodys = target.is_none() && signs_as_a_machine(law, &done, row, &room);
            if let Some(r) = done.get_mut(id) {
                // what `derive` does with `SeatCtx::resignation_target`
                r.seat.target = target;
                if is_nobodys {
                    r.seat.kind = SeatKind::Other;
                    r.seat.resigns = false;
                }
            }
        }
    }
    for id in &order {
        out.push(done[id].clone());
    }
    withdrawals_of_occurrences(&mut out, law, errors, raw);
    Ok(out)
}

const WHAT_WITHDRAWAL_ANSWERED: &str =
    "an assent to an occurrence has a withdrawal of that occurrence in its own past";

/// A withdrawal of an `identity:occurrence` ends where it is placed, never a
/// seat. Where the occurrence stands as a landed or an unchanged roster
/// change, read without any such withdrawal, the withdrawal is presented as
/// no seat act and names no target; its id and every row it names stay. An
/// occurrence that is still open keeps its withdrawal as a proposer's.
///
/// An interim reading: it is removed when the kernel reads these withdrawals.
///
/// A withdrawal that cannot be read is recorded in `errors` under its row, and
/// read as a stand-in for its row of `raw`.
fn withdrawals_of_occurrences(
    out: &mut [PRow],
    law: &SeatLaw,
    errors: &mut BTreeMap<RowId, AskError>,
    raw: &BTreeMap<RowId, PRow>,
) {
    let occurrences: BTreeMap<RowId, usize> = out
        .iter()
        .enumerate()
        .filter(|(_, r)| fam(r, P_OCCURRENCE))
        .map(|(i, r)| (r.id, i))
        .collect();
    // Only the key that signed the proposal can withdraw it: a withdrawal
    // signed by another is a row of no seat act.
    let mut ws: Vec<usize> = Vec::new();
    for i in 0..out.len() {
        if out[i].seat.kind != SeatKind::Withdraw {
            continue;
        }
        let Some(t) = out[i].seat.target else {
            continue;
        };
        let Some(&ti) = occurrences.get(&t) else {
            continue;
        };
        let proposer = &out[ti].voices;
        if out[i]
            .voices
            .iter()
            .any(|v| proposer.iter().any(|p| p.key == v.key))
        {
            ws.push(i);
        } else {
            out[i].seat.kind = SeatKind::Other;
            out[i].seat.target = None;
        }
    }
    if ws.is_empty() {
        return;
    }
    let mut variant = out.to_vec();
    for &i in &ws {
        variant[i].seat.kind = SeatKind::Other;
        variant[i].seat.target = None;
    }
    type Verdict = Result<(bool, Vec<RowId>), AskError>;
    let verdicts: Vec<Verdict> = with_concluded(&variant, law, |c, spec| {
        // the same for everyone: the planner's and delivery's reading
        let live: BTreeMap<Obj<RowId, Key>, BTreeSet<Key>> =
            seats_of(c, law, spec, Reader::Everyone, |seats, _| {
                seats.recs().iter().fold(
                    BTreeMap::<Obj<RowId, Key>, BTreeSet<Key>>::new(),
                    |mut m, l| {
                        m.entry(l.obj.clone()).or_default().insert(l.k.clone());
                        m
                    },
                )
            });
        ws.iter()
            .map(|&i| -> Verdict {
                let Some(t) = out[i].seat.target else {
                    return Ok((false, Vec::new()));
                };
                let Some(ti) = c.g.idx(&t) else {
                    return Ok((false, Vec::new()));
                };
                let roster = out[occurrences[&t]]
                    .seat
                    .obj
                    .as_ref()
                    .and_then(|o| live.get(o));
                let is_live =
                    |r: &PRow| roster.is_some_and(|m| r.voices.iter().any(|v| m.contains(&v.key)));
                if !is_live(&out[i]) {
                    return Ok((true, Vec::new()));
                }
                if !matches!(
                    seat::quorum_standing(c, law, spec, None, ti),
                    seat::Quorum::Landed | seat::Quorum::NoChange
                ) {
                    return Ok((false, Vec::new()));
                }
                let mut neutral: Vec<RowId> = Vec::new();
                if let Some(wi) = c.g.idx(&out[i].id) {
                    for k in 0..c.g.len() {
                        let a = c.g.row(k);
                        if a.seat.kind == SeatKind::Answer
                            && a.seat.answers == Some(t)
                            && c.g.in_past(wi, k)
                        {
                            if is_live(a) {
                                // The assent is the row that cannot be read, so the
                                // addition stays open: nobody is let in by it.
                                return Err(AskError::UndecidedAt {
                                    what: WHAT_WITHDRAWAL_ANSWERED,
                                    row: a.id,
                                });
                            }
                            neutral.push(a.id);
                        }
                    }
                }
                Ok((true, neutral))
            })
            .collect::<Vec<Verdict>>()
    });
    for (&i, verdict) in ws.iter().zip(verdicts) {
        let (end, neutral) = match verdict {
            Ok(v) => v,
            Err(e) => {
                let id = error_row(&e).unwrap_or(out[i].id);
                errors.entry(id).or_insert(e);
                if let Some(r) = out.iter_mut().find(|r| r.id == id) {
                    *r = stand_in(&raw[&id]);
                }
                continue;
            }
        };
        if end {
            out[i].seat.kind = SeatKind::Other;
            out[i].seat.target = None;
            for r in out.iter_mut().filter(|r| neutral.contains(&r.id)) {
                r.seat.kind = SeatKind::Other;
                r.seat.answers = None;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CONCLUDE
// ---------------------------------------------------------------------------

/// The key lane's rule for a record or a revocation; the seat rule for every
/// other row; BOTH for the one row that is both (the founding record):
/// KERNEL_ANSWERS 15, and the crate's own `founding_record.rs`.
fn lane_conclude<'a>(
    rows: &[&'a PRow],
    law: &SeatLaw,
    spec: &PersistCut<'_>,
    windows: Option<&kwindow::Tables<'_, PRow>>,
) -> Concluded<'a, PRow> {
    layers::conclude(
        rows.iter().copied(),
        |p: &Past<'_, 'a, PRow>| {
            // The whole rule (key rows, seat rows, window rule) is one
            // closure: where the cut carries links, a row that concluded
            // without them stays concluded and any other is asked with the
            // links beside its past (`Links::rule`).
            let rule = |p: &Past<'_, 'a, PRow>| {
                // v62.0.3: a window row (an opener, an answer, a receipt, a
                // landing) concludes by the window lane's rule where the
                // caller supplies the tables; every other row by the seat's.
                // A device list's own windows are read in every pass: a
                // landing exists for a later pass only if it concluded in
                // this one.
                let tables =
                    |n: &String| windows.and_then(|w| w(n)).or_else(|| list_window_of(p, n));
                if let Some(v) = kwindow::rule(p, &tables, law, spec) {
                    return v;
                }
                let r = p.row();
                let key = r.key.record.is_some() || r.key.revocation.is_some();
                let seat_lane = !key || is_founding(r);
                (!key || key_end::conclude_rule_with_seat(p))
                    && (!seat_lane || seat::seat_rule(p, law, spec, &|_| true))
            };
            match spec.links {
                Some(l) => l.rule(p, true, rule),
                None => rule(p),
            }
        },
        None,
    )
}

/// Conclude `rows` as the crate's key view asks and hand it to `f`. The
/// order of a reading (the Kernel's seven steps):
/// 1. the key lane alone;
/// 2. `c0`: the seat rows, no key view, no links;
/// 3. `self_roster_ends` over `c0`;
/// 4. `c1`: concluded with the links of `c0` and no key view, `final_by_ack`
///    read over it;
/// 5. the key reading from 1, 3 and 4;
/// 6. `c2`: concluded with the key view and NO links;
/// 7. `c3`: with the key view and the links of `c2` (never those of `c0`):
///    the one every answer is asked of.
///
/// Everything here is the same for every reader: what a counted row means,
/// the links, the key ends and finality. No reader's own key (`own`) is read
/// in any step; a reading that is a reader's (`Seats::new(.., Some(own))`,
/// `seat::for_reader`) is made over `c3` by the caller, in
/// [`seats_of`].
pub(crate) fn with_concluded<T>(
    rows: &[PRow],
    law: &SeatLaw,
    f: impl FnOnce(&Concluded<'_, PRow>, &PersistCut<'_>) -> T,
) -> T {
    conclude_in_steps(rows, law, None, f)
}

/// The seven steps over any set of `rows` (a sub-reading's rows included): the
/// one function every conclusion goes through. `windows` is the window lane's
/// tables, where the caller reads windows.
pub(crate) fn conclude_in_steps<T>(
    rows: &[PRow],
    law: &SeatLaw,
    windows: Option<&kwindow::Tables<'_, PRow>>,
    f: impl FnOnce(&Concluded<'_, PRow>, &PersistCut<'_>) -> T,
) -> T {
    conclude_in_steps_at(rows, law, windows, kept_key(rows, law), f)
}

/// [`conclude_in_steps`], the rows' fingerprint taken by the caller.
fn conclude_in_steps_at<T>(
    rows: &[PRow],
    law: &SeatLaw,
    windows: Option<&kwindow::Tables<'_, PRow>>,
    key: Option<[u8; 32]>,
    f: impl FnOnce(&Concluded<'_, PRow>, &PersistCut<'_>) -> T,
) -> T {
    // v63.6.0: what steps 6 and 7 find with no window tables is kept beside the
    // reading ([`kept_reading`]); a caller's tables are its own.
    let had = key
        .filter(|_| windows.is_none())
        .and_then(|k| kept_reading::get(&k))
        .and_then(|k| k.steps);
    with_reading_at(rows, law, key, |reading, refs| {
        // step 6: the key view, no links
        let c2 = match &had {
            Some(h) => concluded_as(refs, &h.c2),
            None => conclude_unlinked(refs, law, windows, Some(reading)),
        };
        crate::ask::verdict_log::step("c2", c2.cs().len(), refs.len());
        // step 7: the key view and the links of `c2`
        let l2 = seat::Links::of(&c2);
        let spec3 = PersistCut {
            key_view: Some(reading),
            trust_root: None,
            links: Some(&l2),
            rosters: seat::RosterMemo::default(),
        };
        let c3 = match &had {
            Some(h) => concluded_as(refs, &h.c3),
            None => lane_conclude(refs, law, &spec3, windows),
        };
        crate::ask::verdict_log::step("c3", c3.cs().len(), refs.len());
        if let (Some(k), None, None) = (key, &had, windows) {
            if let Some(mut kept) = kept_reading::get(&k) {
                kept.steps = Some(std::sync::Arc::new(kept_reading::Steps {
                    c2: concluded_ids(&c2),
                    c3: concluded_ids(&c3),
                }));
                kept_reading::put(k, kept);
            }
        }
        if crate::ask::verdict_log::enabled() {
            log_list_windows(refs, &c3, law, &spec3);
        }
        f(&c3, &spec3)
    })
}

/// One line per row of a device list's windows, as the kernel reads it: what
/// the row is, whether it concluded, and, for a change that opened one, how
/// the window came out. Only where the verdict log is on.
fn log_list_windows(rows: &[&PRow], c: &Concluded<'_, PRow>, law: &SeatLaw, spec: &PersistCut<'_>) {
    for r in rows {
        let Some(kind) = r.win.kind else { continue };
        let concluded = if c.concluded_id(&r.id) {
            "concluded"
        } else {
            "not_concluded"
        };
        let (question, reason) = match kind {
            kwindow::WinKind::Open => ("list_window", "a change of the list that opened a window"),
            kwindow::WinKind::Receipt => ("list_window_waiting", "a waiting row of a window"),
            kwindow::WinKind::Landing => ("list_window_landing", "a landing of a window"),
            kwindow::WinKind::Answer => ("list_window_answer", "an answer to a change"),
        };
        let mut rests: Vec<RowId> = r.seat.of_row.iter().copied().collect();
        rests.extend(r.win.receipt);
        crate::ask::verdict_log::verdict_on(question, Some(&r.id), concluded, reason, &rests, &[]);
        let Some(i) = c.g.idx(&r.id).filter(|_| kind == kwindow::WinKind::Open) else {
            continue;
        };
        let (answer, reason) = match list_window_outcome(c, i, law, spec) {
            kwindow::Outcome::None => ("none", "the kernel has no window for this change"),
            kwindow::Outcome::Open => ("open", "no landing concluded and no count is met"),
            kwindow::Outcome::Contested => ("contested", "no landing of the window stands"),
            kwindow::Outcome::Landed(w) if w == "landed" => ("landed", "the change took effect"),
            kwindow::Outcome::Landed(_) => ("refused", "the change was refused"),
        };
        crate::ask::verdict_log::verdict("list_window", Some(&r.id), answer, reason, &[]);
    }
}

/// How the window of the list change at index `i` came out (`window::outcome`).
fn list_window_outcome(
    c: &Concluded<'_, PRow>,
    i: usize,
    law: &SeatLaw,
    spec: &PersistCut<'_>,
) -> kwindow::Outcome {
    let seat = match &c.g.row(i).seat.obj {
        Some(Obj::Row(list)) => c.g.idx(list).and_then(|l| c.g.row(l).seat.scope.clone()),
        _ => None,
    };
    let tables = |n: &String| {
        LIST_WINDOWS
            .iter()
            .find(|((f, s), _)| f == n && Some(*s) == seat.as_deref())
            .map(|(_, w)| w.clone())
    };
    kwindow::outcome(c, i, &tables, law, spec, &|_| true)
}

/// Whose reading a question is asked for. A required parameter of every
/// public function that reads a list, a room or an owner: no default.
///
/// - [`Reader::Everyone`]: the same for every node. What a counted row means,
///   device links, key ends and finality, `person_keys`, and what is owed in
///   delivery are read with no reader.
/// - [`Reader::Device`]: this device, by its own key. Its own later rows are
///   marks that close the older heads for it (CC 2.7.9): who may receive, the
///   link address, whose a node is, a room's members and who may speak, the
///   device seated for an MLS group, the mailbox. The crate takes exactly one
///   key per reading; only rows signed or cosigned by that one key are the
///   reader's marks, and answers of several keys are never merged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reader<'k> {
    /// The same for everyone.
    Everyone,
    /// This device, by its own key.
    Device(&'k Key),
}

impl<'k> Reader<'k> {
    /// The reader for a device that holds `keys` (as the host reported them):
    /// [`Reader::Device`] where there is exactly one key, else
    /// [`Reader::Everyone`] with a verdict line saying why.
    #[must_use]
    pub fn of_keys(keys: Option<&'k BTreeSet<Key>>) -> Self {
        match keys.map(|k| (k.len(), k.iter().next())) {
            Some((1, Some(k))) => Reader::Device(k),
            Some(_) => {
                crate::ask::verdict_log::verdict(
                    "reader",
                    None,
                    "everyone",
                    "the device holds several keys; the crate takes one",
                    &[],
                );
                Reader::Everyone
            }
            None => {
                crate::ask::verdict_log::verdict(
                    "reader",
                    None,
                    "everyone",
                    "the device keys were not reported",
                    &[],
                );
                Reader::Everyone
            }
        }
    }
}

/// The ONE place a `Seats` is made. `f` gets the seats and the set they are
/// read over: for [`Reader::Everyone`] the concluded set itself; for
/// [`Reader::Local`] the rows as they conclude for that reader
/// (`seat::for_reader`) and the reader's roster (`Seats::for_reader`).
pub(crate) fn seats_of<'a, T>(
    sc: &Concluded<'a, PRow>,
    law: &SeatLaw,
    spec: &PersistCut<'_>,
    reader: Reader<'_>,
    f: impl FnOnce(&Seats<'_, 'a, PRow, PersistCut<'_>>, &Concluded<'a, PRow>) -> T,
) -> T {
    match reader {
        Reader::Everyone => f(&Seats::new(sc, law, spec, None), sc),
        Reader::Device(own) => {
            let (cr, void) = seat::for_reader(sc, law, spec, Some(own));
            f(&Seats::for_reader(&cr, law, spec, own, &void), &cr)
        }
    }
}

/// The fingerprint `rows` are kept under, where they are concluded under the
/// one pinned law; `None` for any other law (a test's), which keeps nothing.
fn kept_key(rows: &[PRow], at: &SeatLaw) -> Option<[u8; 32]> {
    law()
        .is_ok_and(|pinned| std::ptr::eq(pinned, at))
        .then(|| kept_reading::fingerprint(rows))
}

/// `refs` concluded with no links (steps 2 and 6).
fn conclude_unlinked<'a>(
    refs: &[&'a PRow],
    law: &SeatLaw,
    windows: Option<&kwindow::Tables<'_, PRow>>,
    key_view: Option<&dyn key_end::KeyView<Id, Key>>,
) -> Concluded<'a, PRow> {
    let spec = PersistCut {
        key_view,
        trust_root: None,
        links: None,
        rosters: seat::RosterMemo::default(),
    };
    lane_conclude(refs, law, &spec, windows)
}

/// The ids of the rows of `c` that concluded.
fn concluded_ids(c: &Concluded<'_, PRow>) -> BTreeSet<Id> {
    c.cs().iter().map(|&i| c.g.row(i).id).collect()
}

/// `refs` with exactly the rows of `ids` concluded: the set a rule found them
/// in, without asking the rule again.
fn concluded_as<'a>(refs: &[&'a PRow], ids: &BTreeSet<Id>) -> Concluded<'a, PRow> {
    layers::conclude(refs.iter().copied(), |p| ids.contains(&p.row().id), None)
}

/// The crate's key view over `rows` (steps 1 to 5 of [`with_concluded`]):
/// the key lane concluded alone, and `roster` = `seat::self_roster_ends` over
/// the seat rows concluded with no key view and no links; the counts final by
/// acknowledgement read over those concluded again with their links. Every
/// key reading (the seat answers, a key's ends, "revoked at t") is read from
/// this one set.
fn with_reading<T>(
    rows: &[PRow],
    law: &SeatLaw,
    f: impl FnOnce(&KeyReading<'_, '_, PRow>, &[&PRow]) -> T,
) -> T {
    with_reading_at(rows, law, kept_key(rows, law), f)
}

/// [`with_reading`], the rows' fingerprint taken by the caller.
fn with_reading_at<T>(
    rows: &[PRow],
    law: &SeatLaw,
    key: Option<[u8; 32]>,
    f: impl FnOnce(&KeyReading<'_, '_, PRow>, &[&PRow]) -> T,
) -> T {
    let refs: Vec<&PRow> = rows.iter().collect();
    if let Some(kept) = key.as_ref().and_then(kept_reading::get) {
        crate::ask::counters::bump(&crate::ask::counters::SETS_CONCLUDED_SHARED);
        let kc = concluded_as(&refs, &kept.reading.key_lane);
        let reading = KeyReading {
            c: &kc,
            reader: None,
            final_: kept.reading.final_.clone(),
            roster: kept.reading.roster.clone(),
        };
        return f(&reading, &refs);
    }
    crate::ask::counters::bump(&crate::ask::counters::SETS_CONCLUDED);
    let (kc, roster, final_) = key_steps(&refs, law);
    if let Some(k) = key {
        kept_reading::put(
            k,
            kept_reading::Kept {
                reading: std::sync::Arc::new(kept_reading::Reading {
                    key_lane: concluded_ids(&kc),
                    roster: roster.clone(),
                    final_: final_.clone(),
                }),
                steps: None,
            },
        );
    }
    // step 5
    let reading = KeyReading {
        c: &kc,
        reader: None,
        final_,
        roster,
    };
    f(&reading, &refs)
}

/// Steps 1 to 4 over `refs`: the key lane concluded, the self rosters' ends,
/// and the counts final by acknowledgement.
fn key_steps<'a>(
    refs: &[&'a PRow],
    law: &SeatLaw,
) -> (Concluded<'a, PRow>, BTreeSet<Id>, BTreeSet<Id>) {
    // step 1
    let kc = layers::conclude(
        refs.iter().copied(),
        |p| key_end::conclude_rule_with_seat(p),
        None,
    );
    // step 2
    let plain = PersistCut {
        key_view: None,
        trust_root: None,
        links: None,
        rosters: seat::RosterMemo::default(),
    };
    let c0 = conclude_unlinked(refs, law, None, None);
    crate::ask::verdict_log::step("c0", c0.cs().len(), refs.len());
    // step 3: a device list is counted by KEY; no removal depends on a link
    let roster = seat::self_roster_ends(&c0, law, &plain);
    // step 4
    let l0 = seat::Links::of(&c0);
    let linked = PersistCut {
        key_view: None,
        trust_root: None,
        links: Some(&l0),
        rosters: seat::RosterMemo::default(),
    };
    let c1 = lane_conclude(refs, law, &linked, None);
    crate::ask::verdict_log::step("c1", c1.cs().len(), refs.len());
    let final_: BTreeSet<Id> = (0..c1.g.len())
        .filter(|&i| seat::final_by_ack(&c1, law, &linked, i, Some((&kc, &roster))))
        .map(|i| c1.g.row(i).id)
        .collect();
    (kc, roster, final_)
}

/// Rows presented and ready to conclude: the crate is asked through
/// [`Presented::read`]. A clone shares the rows.
#[derive(Clone, Debug)]
pub struct Presented {
    rows: Arc<Vec<PRow>>,
    over: [u8; 32],
    law: &'static SeatLaw,
    /// Rows left out because their past is not all held (room reads only).
    stalled: Arc<Vec<Stalled>>,
    /// v63.10.0 — the rows of keys with a live seat that this crate cannot express, read as rows
    /// of no kind.
    unread: Arc<BTreeSet<RowId>>,
    /// v63.10.0 — the keys among their signers that say in one that they leave this room, with
    /// when: a resignation of a seat they took twice names no one of the two.
    leaving: Arc<BTreeMap<Key, i64>>,
    /// CC 3.2 (K39) — the rows of a geographic room the Kernel's
    /// `location::admits_member` does not admit: left out of the rows, so
    /// they conclude nothing.
    geographic_held: BTreeSet<RowId>,
    /// [`kept_key`] of `rows`, taken once.
    key: Arc<OnceLock<Option<[u8; 32]>>>,
}

impl Presented {
    /// The fingerprint this set's conclusion and answers are kept under.
    fn key(&self) -> Option<[u8; 32]> {
        *self.key.get_or_init(|| kept_key(&self.rows, self.law))
    }

    /// Every presented row, in causal order.
    #[must_use]
    pub fn rows(&self) -> &[PRow] {
        &self.rows
    }

    /// `RowSet::key` of the set this was presented from: it changes when a
    /// voice is added to any row, or a row arrives that the gather selects.
    #[must_use]
    pub fn over(&self) -> [u8; 32] {
        self.over
    }

    /// What an answer over everything GATHERED for this set is kept under: the
    /// presented rows, and `over`, which also moves with a row that was
    /// gathered and is not presented.
    pub(crate) fn fingerprint(&self) -> Option<[u8; 32]> {
        use sha2::{Digest as _, Sha256};
        let rows = self.key()?;
        Some(
            Sha256::new()
                .chain_update(rows)
                .chain_update(self.over)
                .finalize()
                .into(),
        )
    }

    /// The answer to `question` over exactly these rows: the one kept, else
    /// `ask`'s, then kept ([`kept_reading`]). `question` spells out everything
    /// `ask` reads beside the rows and the law.
    pub(crate) fn kept<T: Send + Sync + 'static>(
        &self,
        question: &str,
        ask: impl FnOnce() -> T,
    ) -> std::sync::Arc<T> {
        kept_reading::answer(self.key(), question, ask)
    }

    /// v62.0.3 (lane moderation) — the same set with `f` applied to each
    /// row's presented facts (the window lane's facts, a ballot's words read
    /// the other way round): a PRESENTATION, never a verdict.
    #[must_use]
    pub fn mapped(&self, f: impl Fn(&mut PRow)) -> Presented {
        let mut rows = (*self.rows).clone();
        rows.iter_mut().for_each(f);
        Presented {
            rows: Arc::new(rows),
            over: self.over,
            law: self.law,
            stalled: self.stalled.clone(),
            unread: self.unread.clone(),
            leaving: self.leaving.clone(),
            geographic_held: self.geographic_held.clone(),
            key: Arc::default(),
        }
    }

    /// v63.11.0 — the instants right after which this node held one statement more of the row `id` or
    /// of what is behind it, in order ([`Self::as_held_before`]).
    pub(crate) fn held_behind(&self, id: &RowId) -> BTreeSet<i64> {
        let by_id: BTreeMap<&RowId, &PRow> = self.rows.iter().map(|r| (&r.id, r)).collect();
        let (mut seen, mut next) = (BTreeSet::from([id]), vec![id]);
        let mut out = BTreeSet::new();
        while let Some(i) = next.pop() {
            let Some(r) = by_id.get(i) else { continue };
            let held = r.voices.iter().filter_map(|v| v.first_held_us);
            out.extend(held.map(|us| us.div_euclid(1_000).saturating_add(1)));
            next.extend(r.names.iter().filter(|n| seen.insert(n)));
        }
        out
    }

    /// v63.11.0 — **the set as this node held it before the instant `ms`**: each row with the voices
    /// that had come by then, without one that had none yet, and without what stands on a row that
    /// is not in it. So what concludes over it had concluded here by then. A voice of which no
    /// instant is known had come.
    #[must_use]
    pub(crate) fn as_held_before(&self, ms: i64) -> Presented {
        let had_come = |v: &crate::present::row::PVoice| {
            v.first_held_us.is_none_or(|us| us.div_euclid(1_000) < ms)
        };
        let all: BTreeSet<RowId> = self.rows.iter().map(|r| r.id).collect();
        let mut there: BTreeSet<RowId> = BTreeSet::new();
        let mut rows = Vec::with_capacity(self.rows.len());
        // in causal order: what a row names comes before it
        for r in self.rows.iter() {
            let stands = |n: &RowId| !all.contains(n) || there.contains(n);
            let Some(first) = r.voices.first() else {
                there.insert(r.id);
                rows.push(r.clone());
                continue;
            };
            // the statement of an author is the row; of a counted one any voice is
            let is_stated = r.author.is_none() || had_come(first);
            let mut then = r.clone();
            then.voices.retain(had_come);
            if !is_stated || then.voices.is_empty() || !r.names.iter().all(stands) {
                continue;
            }
            if then.voices.len() < r.voices.len() {
                let came: BTreeSet<&Key> = then.voices.iter().map(|v| &v.key).collect();
                then.signer.clone_from(&then.voices[0].key);
                then.seat.cosigners.retain(|k| came.contains(k));
                let signer = then.signer.clone();
                then.seat.cosigners.retain(|k| *k != signer);
            }
            there.insert(r.id);
            rows.push(then);
        }
        Presented {
            rows: Arc::new(rows),
            over: self.over,
            law: self.law,
            stalled: self.stalled.clone(),
            unread: self.unread.clone(),
            leaving: self.leaving.clone(),
            geographic_held: self.geographic_held.clone(),
            key: Arc::default(),
        }
    }

    /// v62.0.3 (lane moderation) — the same set with one more presented row.
    #[must_use]
    pub fn with_row(&self, row: PRow) -> Presented {
        let mut rows = (*self.rows).clone();
        rows.push(row);
        Presented {
            rows: Arc::new(rows),
            over: self.over,
            law: self.law,
            stalled: self.stalled.clone(),
            unread: self.unread.clone(),
            leaving: self.leaving.clone(),
            geographic_held: self.geographic_held.clone(),
            key: Arc::default(),
        }
    }

    /// [`Self::read`], the set concluded with the window lane's rule for every
    /// window row (`window::rule`, over `windows`: the opener's table by its
    /// window name) and the seat's for the rest.
    pub fn read_windows<T>(
        &self,
        windows: &kwindow::Tables<'_, PRow>,
        f: impl FnOnce(&Concluded<'_, PRow>, &PersistCut<'_>) -> T,
    ) -> T {
        conclude_in_steps_at(&self.rows, self.law, Some(windows), self.key(), f)
    }

    /// The crate's conclusion of the set and the cut it was read under.
    pub fn read<T>(&self, f: impl FnOnce(&Concluded<'_, PRow>, &PersistCut<'_>) -> T) -> T {
        conclude_in_steps_at(&self.rows, self.law, None, self.key(), f)
    }

    /// v62.0.3 (lane mls) — as [`Presented::read`], over `rows`: this set's
    /// rows with a reader's inputs set on them (the MLS facts no single row
    /// carries). `rows` is this set's rows in this set's order, changed only
    /// in those inputs.
    pub fn read_over<T>(
        &self,
        rows: &[PRow],
        f: impl FnOnce(&Concluded<'_, PRow>, &PersistCut<'_>) -> T,
    ) -> T {
        with_concluded(rows, self.law, f)
    }

    /// The rows a held row waits on, where `id` is a gathered row left out of
    /// the set because its past is not all held (v62.0.5, `ask::mls`).
    #[must_use]
    pub(super) fn stalled_lacks(&self, id: &RowId) -> Option<Vec<RowId>> {
        self.stalled
            .iter()
            .find(|s| s.row.id == *id)
            .map(|s| s.lacks.clone())
    }

    /// v63.10.0 (the Kernel, 2026-12-30) — a row of a member that names the duty holder's act
    /// `act` and that the crate cannot express: nobody here knows what it says of the act. A
    /// receipt over several acts may keep one in force whose signer has left. It ends none, so
    /// it matters only where the act is not in force without it (`in_force`).
    pub(crate) fn unread_about(&self, act: &RowId, in_force: bool) -> Option<RowId> {
        self.rows
            .iter()
            .filter(|r| self.unread.contains(&r.id))
            .filter(|r| r.refs.iter().any(|n| n.row == *act))
            .find(|r| !(in_force && fam(r, P_ACK)))
            .map(|r| r.id)
    }

    /// The seat law the set is concluded under (the vendored tables).
    #[must_use]
    pub fn law(&self) -> &'static SeatLaw {
        self.law
    }

    /// The crate's key view over the set (`key_end::KeyReading`: the key lane
    /// concluded alone, the self roster's ends), the one [`Presented::read`]
    /// concludes the seat rows under.
    pub fn read_keys<T>(&self, f: impl FnOnce(&KeyReading<'_, '_, PRow>) -> T) -> T {
        with_reading_at(&self.rows, self.law, self.key(), |reading, _| f(reading))
    }
}

/// v62.0.3 — `rows` (with their past) and the key lanes of `keys`, presented
/// as every seat ask presents them, ready for the crate ([`Presented::read`]).
/// For a lane that asks the crate over rows of its own families (consent)
/// with the one key view, persons and owner reading of the seat lane.
///
/// # Errors
/// As [`person_keys`].
pub async fn presented_over<D>(
    dir: &D,
    rows: Vec<RowId>,
    keys: Vec<Key>,
) -> Result<Presented, AskError>
where
    D: FederationDirectory + ?Sized,
{
    present_for(
        dir,
        &Seed {
            rows,
            keys,
            ..Seed::default()
        },
    )
    .await
}

/// KERNEL_ANSWERS_SEAT 18: a device's own `key:record` (a user key that is not
/// its own identity) stays held, unpresented, until the counted add of that
/// key concludes. The ids of those held with no concluded add in the set.
fn unproven_devices(rows: &[PRow], law: &SeatLaw) -> BTreeSet<RowId> {
    let devices: Vec<&PRow> = rows
        .iter()
        .filter(|r| {
            fam(r, P_KEY_RECORD)
                && r.author.as_deref() != Some(r.sub.as_str())
                && identity_types(r).iter().any(|t| t == "user")
        })
        .collect();
    if devices.is_empty() {
        return BTreeSet::new();
    }
    with_concluded(rows, law, |sc, _| {
        devices
            .iter()
            .filter(|d| {
                !rows.iter().any(|o| {
                    fam(o, P_OCCURRENCE)
                        && o.seat.kind == SeatKind::Offer
                        && text_member(o, "occurrence_key_id").as_deref() == Some(d.sub.as_str())
                        && sc.concluded_id(&o.id)
                })
            })
            .map(|d| d.id)
            .collect()
    })
}

/// The record of a device no list has is held and not presented, so it is nobody's parent, in
/// whatever row cites it (the Kernel, 2026-12-30; its section 31 item 1 said so of the row that adds
/// the device). Take it out of the `names` of each row that names it under `refs.also.cites`
/// alone; the `refs` keep it, and every other name of the row stays. The set is read again when a
/// row arrives, so the cite counts from the moment the device is on its list.
fn drop_held_record_cites(rows: &mut [PRow], unlisted: &BTreeSet<RowId>) {
    if unlisted.is_empty() {
        return;
    }
    for r in rows.iter_mut() {
        let only_cited: BTreeSet<RowId> = r
            .names
            .iter()
            .filter(|n| unlisted.contains(n))
            .filter(|n| {
                let mut under = r.refs.iter().filter(|m| m.row == **n).peekable();
                under.peek().is_some() && under.all(|m| m.role == ROLE_CITES)
            })
            .copied()
            .collect();
        if !only_cited.is_empty() {
            r.names.retain(|n| !only_cited.contains(n));
        }
    }
}

/// The rows of `rows` (in causal order) that name one of `unlisted`, or a row that does, each
/// with that record.
fn over_unlisted(rows: &[PRow], unlisted: &BTreeSet<RowId>) -> BTreeMap<RowId, RowId> {
    let mut over: BTreeMap<RowId, RowId> = BTreeMap::new();
    for r in rows {
        let behind = r.names.iter().find_map(|n| {
            let itself = unlisted.contains(n).then_some(*n);
            itself.or_else(|| over.get(n).copied())
        });
        if let Some(record) = behind {
            over.insert(r.id, record);
        }
    }
    over
}

/// Leave the records of devices no list has out of `rows` ([`unproven_devices`]), and with them
/// every row that names one as more than a cite: it waits for the device to be on its list, by
/// itself. Those rows come back as left out. One asked for by id leaves the reading undecided.
fn without_unlisted(
    mut rows: Vec<PRow>,
    law: &SeatLaw,
    seed: &Seed,
    reading: &stalled_rows::Reading,
) -> Result<(Vec<PRow>, Vec<Stalled>), AskError> {
    let mut left: Vec<Stalled> = Vec::new();
    loop {
        let unlisted = unproven_devices(&rows, law);
        drop_held_record_cites(&mut rows, &unlisted);
        // One the caller leaves out ([`unlisted_record`]) is found again by the rows
        // that name it: they are read as if they named nothing there.
        if let Some(out) = &seed.left_out {
            for r in &mut rows {
                r.names
                    .retain(|n| !(out.contains(n) && unlisted.contains(n)));
            }
        }
        rows.retain(|r| !unlisted.contains(&r.id));
        let over = over_unlisted(&rows, &unlisted);
        if over.is_empty() {
            return Ok((rows, left));
        }
        // A member's row that a caller found is waited for like one asked for ([`stalled_rows`]).
        let member_found =
            |r: &&PRow| seed.waits_for_members && seed.found.contains(&r.id) && reading.seated(r);
        let found = rows.iter().filter(member_found).map(|r| &r.id);
        let mut asked = seed.rows.iter().chain(&seed.founding).chain(found);
        if let Some(record) = asked.find_map(|id| over.get(id)) {
            return Err(AskError::UndecidedAt {
                what: WHAT_UNPROVEN_DEVICE,
                row: *record,
            });
        }
        // A row left out may have been what put a device on its list: look again.
        let (out, kept) = rows
            .into_iter()
            .partition::<Vec<PRow>, _>(|r| over.contains_key(&r.id));
        left.extend(out.into_iter().map(|row| Stalled {
            lacks: vec![over[&row.id]],
            seated: reading.seated(&row),
            row,
        }));
        rows = kept;
    }
}

/// The constraint cell of a geographic community's record
/// (`cohort_subkind_payload.geographic_constraint.cell_id`), as the H3 index
/// it spells; `None` where the record states none (the Kernel contains
/// nothing in a cell that is no cell).
fn geographic_cell(r: &PRow) -> Option<u64> {
    r.payload
        .as_ref()
        .and_then(|p| p.get_text("cohort_subkind_payload"))
        .and_then(|v| v.get_text("geographic_constraint"))
        .and_then(|v| v.get_text("cell_id"))
        .and_then(ciris_verify_core::cde::Value::as_text)
        .and_then(crate::present::location::cell_index)
}

fn is_geographic_version(r: &PRow) -> bool {
    fam(r, P_ROSTER)
        && r.seat.cohort_subkind.as_deref()
            == Some(crate::federation::edition2::payloads::GEOGRAPHIC_SUBKIND)
}

/// The rows among `rows` the Kernel's `location::admits_member` does not
/// admit (CC 3.2, K39), and `rows` without them. A candidate is a `group:roster`
/// version of a `geographic` community (the members it adds: those it lists
/// that no version it extends lists, every member for a founding) and a
/// counted `membership:widening` whose `refs.head` is such a version (its
/// joiner). Persist presents the location proofs, the version's cites and
/// the constraint cell; the Kernel decides. A row that is left out can leave
/// out what stands on it, so the reading repeats until none is added.
fn without_unadmitted_geographic(rows: Vec<PRow>, law: &SeatLaw) -> (Vec<PRow>, BTreeSet<RowId>) {
    let mut held: BTreeSet<RowId> = BTreeSet::new();
    if !rows.iter().any(is_geographic_version) {
        return (rows, held);
    }
    loop {
        let kept: Vec<PRow> = rows
            .iter()
            .filter(|r| !held.contains(&r.id))
            .cloned()
            .collect();
        let found: BTreeSet<RowId> = with_concluded(&kept, law, |sc, _| {
            let same_author = |a: &Key, b: &Key| a == b;
            let mut out = BTreeSet::new();
            for r in &kept {
                let (room, new_members): (&PRow, Vec<Key>) =
                    if is_geographic_version(r) {
                        let mut prior: BTreeSet<Key> = BTreeSet::new();
                        for pid in &r.seat.head {
                            if let Some(pp) = kept.iter().find(|x| x.id == *pid) {
                                if let Some(p) = pp.payload.as_ref() {
                                    prior.extend(crate::present::seat::roster_keys(p));
                                }
                            }
                        }
                        let listed = r
                            .payload
                            .as_ref()
                            .map(crate::present::seat::roster_keys)
                            .unwrap_or_default();
                        (r, listed.difference(&prior).cloned().collect())
                    } else if fam(r, P_MEMBERSHIP)
                        && r.author.is_none()
                        && text_member(r, "dimension")
                            .is_some_and(|d| d.starts_with("membership:widening"))
                    {
                        match r.seat.head.iter().find_map(|h| {
                            kept.iter().find(|x| x.id == *h && is_geographic_version(x))
                        }) {
                            Some(v) => (v, vec![r.sub.clone()]),
                            None => continue,
                        }
                    } else {
                        continue;
                    };
                let cell = geographic_cell(room).unwrap_or(0);
                // `Ok(false)`: the version concludes nothing. `Err(Wait)`: a
                // proof it cites is not held; it is not kept until it is.
                if !matches!(
                    crate::present::k5::location::admits_member(
                        sc,
                        &same_author,
                        &r.id,
                        cell,
                        &new_members
                    ),
                    Ok(true)
                ) {
                    out.insert(r.id);
                }
            }
            out
        });
        if found.is_empty() {
            return (kept, held);
        }
        held.extend(found);
    }
}

/// v63.1.0 — **the answers a row naming `head` on `person`'s device list
/// must also cite** (`refs.also.cites`): every answer through which a change
/// of the list landed (a counted change's assents, Kernel
/// `seat::next_change_names`), where that change is `head` or in its past and
/// the answer itself is not. Kernel 0.7.7 reads a device's place in a room's
/// seat readings (an acceptance, a withdrawal of a seat) from the act's own
/// past: a place that landed by a later yes the act does not have in its past
/// is not in force there, and the act is nobody's. Sorted; empty where the
/// place landed with no later answer.
///
/// # Errors
/// As [`presented_over`].
pub(crate) async fn voice_landing_cites<D>(
    dir: &D,
    person: &Key,
    signer: &Key,
    head: &RowId,
    at_room: Option<&str>,
) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let p = present_for(
        dir,
        &Seed {
            keys: vec![person.clone(), signer.clone()],
            at_room: at_room.map(str::to_owned),
            ..Seed::default()
        },
    )
    .await?;
    let law = p.law();
    Ok(p.read(|c, spec| {
        let of_person = |r: &PRow| text_member(r, "identity_key_id").as_ref() == Some(person);
        let Some(list) = c
            .cs()
            .iter()
            .map(|&i| c.g.row(i))
            .filter(|r| (fam(r, P_OCCURRENCE) || fam(r, P_OCCURRENCE_REVOCATION)) && of_person(r))
            .find_map(|r| r.seat.obj.clone())
        else {
            return Vec::new();
        };
        let Some(h) = c.g.idx(head) else {
            return Vec::new();
        };
        let (_, cites) = seat::next_change_names(c, law, spec, &list, &[], Some(signer));
        let mut out: Vec<RowId> = cites
            .into_iter()
            .filter(|a| {
                let Some(ai) = c.g.idx(a) else {
                    return false;
                };
                if c.g.in_past(ai, h) {
                    return false;
                }
                c.g.row(ai)
                    .seat
                    .answers
                    .and_then(|x| c.g.idx(&x))
                    .is_some_and(|xi| xi == h || c.g.in_past(xi, h))
            })
            .collect();
        out.sort();
        out
    }))
}

/// What is gathered for `seed`, presented: the reading kept since a row last came that could
/// change it, else made now ([`kept_sets`]). A reading can ask another inside it, so the
/// future is a boxed one.
fn present_for<'a, D>(dir: &'a D, seed: &'a Seed) -> rows::Asked<'a, Presented, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Box::pin(async move {
        let read = || -> rows::Asked<'a, Presented, AskError> { Box::pin(present_now(dir, seed)) };
        let kept = kept_sets::answer(dir, |k| &k.sets, seed.clone(), read);
        rows::held(dir, Box::pin(kept)).await
    })
}

/// [`present_for`], gathered now.
async fn present_now<D>(dir: &D, seed: &Seed) -> Result<Presented, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let law = law()?;
    let (gathered, mut stalled) = gather(dir, seed).await?;
    let GatheredSet {
        set,
        over,
        reading,
        here,
    } = gathered;
    // Most rows that cannot be presented are known by now. One that shows only here (it names a
    // held signed object, say) is read by the same rule.
    let (rows, mut errors) = present_all(&set.rows, law, &set.standins, &here)?;
    let stops = |(id, e): &(&RowId, &AskError)| leaves_undecided(seed, &set, id, fault_of(e));
    let stopped = errors.iter().find(stops).map(|(id, _)| *id);
    if let Some(e) = stopped.and_then(|id| errors.remove(&id)) {
        return Err(e);
    }
    let found = errors.iter().map(|(id, e)| (*id, fault_of(e)));
    let mut unread: BTreeSet<RowId> = BTreeSet::new();
    let mut leaving: BTreeMap<Key, i64> = BTreeMap::new();
    for (id, fault) in reading.defects.iter().map(|(i, f)| (*i, *f)).chain(found) {
        let row = set.rows.get(&id).filter(|r| reading.seated(r));
        let Some(r) = row.filter(|_| fault.class == Class::B) else {
            continue;
        };
        unread.insert(id);
        let here = text_member(r, "group").is_some_and(|g| here.names.contains(&g));
        if fault.what == Some(WHAT_RESIGNATION_TARGET) && here {
            let at = leaving.entry(r.signer.clone()).or_insert(r.asserted_at_ms);
            *at = r.asserted_at_ms.max(*at);
        }
    }
    // Held, not presented: a device's (or a further room key's) own record
    // whose add has not concluded.
    let (rows, waiting) = without_unlisted(rows, law, seed, &reading)?;
    stalled.extend(waiting);
    // CC 3.2 (K39): a geographic room's version, or a counted widening over
    // one, concludes only as the Kernel's `location::admits_member` admits
    // the members it adds. The ones it does not admit are left out, so they
    // conclude nothing (and what stands on them with them).
    let (mut rows, geographic_held) = without_unadmitted_geographic(rows, law);
    name_owner_records(&mut rows);
    Ok(Presented {
        rows: Arc::new(rows),
        over,
        law,
        stalled: Arc::new(stalled),
        unread: Arc::new(unread),
        leaving: Arc::new(leaving),
        geographic_held,
        key: Arc::default(),
    })
}

/// v62.0.5 (CC ruling T1; Kernel `seat::owner_at_rows`) -- an owner binding
/// stands on the owner's own registration (the Kernel's `ru~W` offer): the
/// owner is seated only where its `key:record` is concluded. The reading over
/// a row's own causal past must therefore carry that record, so an owner
/// binding NAMES, in the presentation, the `key:record` rows of the keys it is
/// offered to (held in the set). A presentation fact: no signed byte changes.
///
/// v63.10.0 — but no record that brings anything else with it. Nobody can say
/// when a record was signed. Named here, a later one would seem to be in the
/// past of the binding, and with it every row it names; and what is in the past
/// of a binding that a removal holds good is held good too (the Kernel's
/// `end_reaches`). So only a record is named that stands on nothing but records
/// of keys, none of them a machine's: an honest one names none, or an earlier.
fn name_owner_records(rows: &mut [PRow]) {
    let by_id: BTreeMap<RowId, &PRow> = rows.iter().map(|r| (r.id, r)).collect();
    let stands_on_records_alone = |r: &PRow| {
        let (mut seen, mut todo) = (BTreeSet::from([r.id]), vec![r]);
        while let Some(r) = todo.pop() {
            let a_machines = r.seat.agent_registration || r.seat.node_registration;
            if !fam(r, P_KEY_RECORD) || a_machines {
                return false;
            }
            let named = r.names.iter().filter_map(|n| by_id.get(n).copied());
            todo.extend(named.filter(|q| seen.insert(q.id)));
        }
        true
    };
    let records: BTreeMap<Key, Vec<RowId>> = rows
        .iter()
        .filter(|r| fam(r, P_KEY_RECORD) && stands_on_records_alone(r))
        .fold(BTreeMap::new(), |mut m, r| {
            m.entry(r.sub.clone()).or_default().push(r.id);
            m
        });
    for r in rows.iter_mut() {
        if r.seat.kind == SeatKind::Offer && r.seat.scope.as_deref() == Some("owner") {
            for k in r.seat.to.clone() {
                for id in records.get(&k).into_iter().flatten() {
                    if *id != r.id && !r.names.contains(id) {
                        r.names.push(*id);
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// A. concluded_room
// ---------------------------------------------------------------------------

/// The founding row of the room held under a group id (`seat::group_of`), kept as
/// [`present_for`] keeps a reading.
async fn find_room<D>(dir: &D, gid: &GroupId32) -> Result<RowId, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let read = || -> rows::Asked<'_, RowId, AskError> { Box::pin(find_room_now(dir, gid)) };
    let kept = kept_sets::answer(dir, |k| &k.rooms, *gid, read);
    rows::held(dir, Box::pin(kept)).await
}

/// [`find_room`], looked up now.
async fn find_room_now<D>(dir: &D, gid: &GroupId32) -> Result<RowId, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // Every held roster row that declares the group id is a candidate, so a
    // rival founding row under another `sub` is found by what it declares
    // (`group_id`), not by where it is filed.
    // v63.9.0 — by the index over what a membership record declares (V318); every
    // roster row of every room was loaded for each lookup.
    let of_room = rows::select(dir, &RowSelector::RoomRoster(*gid)).await?;
    let of_room: Vec<RowId> = of_room.into_iter().collect();
    let roster = family_id(P_ROSTER);
    let mut cands: BTreeSet<RowId> = rows::heads(dir, &of_room)
        .await?
        .into_iter()
        .filter(|(_, h)| h.family == roster)
        .map(|(i, _)| i)
        .collect();
    // The founding row is its group's object by its own digest.
    cands.insert(RowId(*gid));
    let set = RowSet::gather(dir, &cands.into_iter().collect::<Vec<_>>()).await?;
    if founding_waits(dir, &set.not_presentable, &RowId(*gid)).await? {
        return Err(AskError::Waiting {
            lacks: Vec::new(),
            not_presentable: set.not_presentable.clone(),
        });
    }
    let mut derived: Vec<PRow> = Vec::new();
    for (id, r) in &set.rows {
        if !fam(r, P_ROSTER) {
            continue;
        }
        let mut c = r.clone();
        crate::present::seat::derive(&mut c, &SeatCtx::default()).map_err(|e| {
            AskError::Present {
                row: *id,
                error: PresentFault::Seat(e),
            }
        })?;
        derived.push(c);
    }
    let candidates: Vec<&PRow> = derived
        .iter()
        .filter(|r| founding_candidate(r, &RowId(*gid)))
        .collect();
    if candidates.is_empty() {
        if let Some(id) = unproven_founding_of(dir, &set.unproven, &RowId(*gid)).await? {
            return Err(AskError::Waiting {
                lacks: vec![id],
                not_presentable: Vec::new(),
            });
        }
    }
    match seat::group_of(candidates, &RowId(*gid)) {
        Ok(Some(Obj::Row(f))) => Ok(f),
        Ok(_) => Err(AskError::NoRoom),
        Err(seat::Rivals(v)) => Err(AskError::Rivals(v)),
    }
}

/// A room concluded by the crate: its roster, each seated key's live keys,
/// and the removals a writer's mint must cover. The crate is asked anything
/// else through [`ConcludedRoom::read`].
#[derive(Debug)]
pub struct ConcludedRoom {
    room: RowId,
    presented: Presented,
    roster: BTreeSet<Key>,
    keys_of: BTreeMap<Key, BTreeSet<Key>>,
    /// Seated keys that are an agent's or a node's own (no voice roster).
    own: BTreeSet<Key>,
    /// [`ConcludedRoom::machines`].
    machines: BTreeSet<Key>,
    /// Read when asked: the Kernel derives it from every row of the room, and
    /// most readings of a room never look (CIRISServer#1121).
    removals: OnceLock<Vec<RowId>>,
    kind: Option<CommunityKind>,
    /// Whose reading this is: everyone's, or the local device's.
    reader: Option<Key>,
}

/// What [`ConcludedRoom::heads_with_members`] answers.
#[derive(Debug)]
pub(crate) struct HeadsWithMembers {
    /// Each roster head, by row id, with the voices seated at it.
    pub(crate) heads: Vec<(RowId, BTreeSet<Key>)>,
    /// The voices seated at all the heads together.
    pub(crate) together: BTreeSet<Key>,
    /// The removals that are no head and in no head's past.
    pub(crate) left: Vec<RowId>,
}

/// v62.3.0 (CIRISPersist#1323; CC rc23 3.3.2, the Constitution's ruling of
/// 2026-12-07) — one key a wrap goes to, with what its key grant states: the
/// voice (`sub`), the key (`recipient_key`) and the heads of the voice's key
/// roster the grant cites (`refs.also.cites`), so the key is the voice's,
/// and any end of it on that roster is seen, in the grant's causal past.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrapTo {
    /// The voice: the seated key (a person's genesis key, a private room's
    /// seated voice, an agent's or a node's own key).
    pub voice: Key,
    /// One live key of the voice.
    pub key: Key,
    /// The heads of the voice's key roster (`Seats::tips` over the voice);
    /// where the roster has no counted act yet, the voice's own first
    /// concluded `key:record` (the roster's founding). Empty for a seat of
    /// no roster (an agent's or a node's own key). v63.11.0: with the answers
    /// through which its changes landed, where those are in no head's past.
    pub roster_heads: Vec<RowId>,
}

impl WrapTo {
    /// The producer's [`crate::ask::produce::GrantTo`] for this key.
    #[must_use]
    pub fn grant_to(&self) -> crate::ask::produce::GrantTo<'_> {
        crate::ask::produce::GrantTo {
            voice: &self.voice,
            key: &self.key,
            roster: &self.roster_heads,
        }
    }
}

/// The heads of `voice`'s key roster over the concluded set: the Kernel's
/// `Seats::tips` over each roster the voice founded (a concluded `key:record`
/// the voice signed whose seat object is its own row: the self roster of a
/// person's genesis key, the voice roster of a private room's first key). The
/// tips include the founding row while nothing has been added. Shared by
/// [`ConcludedRoom::wrap_to`] and [`devices_of`].
fn voice_roster_heads(
    seats: &Seats<'_, '_, PRow, PersistCut<'_>>,
    sc: &Concluded<'_, PRow>,
    voice: &Key,
) -> Vec<RowId> {
    let mut out: BTreeSet<RowId> = BTreeSet::new();
    for &i in sc.cs() {
        let r = sc.g.row(i);
        if fam(r, P_KEY_RECORD) && r.signer == *voice && is_founding(r) {
            out.extend(
                seats
                    .tips(&Obj::Row(r.id))
                    .into_iter()
                    .map(|t| sc.g.row(t).id),
            );
        }
    }
    out.into_iter().collect()
}

/// The voices whose key list has a change that somebody answered in a row of their own.
fn lists_answered(sc: &Concluded<'_, PRow>) -> BTreeSet<Key> {
    let rows = sc.cs().iter().map(|&i| sc.g.row(i));
    let answers = rows.filter(|r| r.seat.kind == SeatKind::Answer);
    answers
        .filter_map(|r| sc.g.idx(r.seat.answers.as_ref()?))
        .map(|i| sc.g.row(i))
        .filter(|c| fam(c, P_OCCURRENCE) || fam(c, P_OCCURRENCE_REVOCATION))
        .filter_map(|c| text_member(c, "identity_key_id"))
        .collect()
}

/// v63.11.0 (CIRISPersist#1395) — the answers through which a change of `voice`'s key list landed
/// and that are in no head's past: the yes of another key in a row of its own. A grant is read in
/// its own past, and without them a key that they let in is on no list there. The Kernel names
/// them for the list's next change (`seat::next_change_names`).
fn answers_of_the_list(
    sc: &Concluded<'_, PRow>,
    law: &SeatLaw,
    spec: &PersistCut<'_>,
    voice: &Key,
) -> BTreeSet<RowId> {
    let rows = sc.cs().iter().map(|&i| sc.g.row(i));
    let begun = rows.filter(|r| fam(r, P_KEY_RECORD) && r.signer == *voice && is_founding(r));
    begun
        .flat_map(|r| seat::next_change_names(sc, law, spec, &Obj::Row(r.id), &[], None).1)
        .collect()
}

/// v62.3.0 (CIRISPersist#1323; CC rc23 3.3.2) — is `key` a live key of
/// `voice` in the causal past of the held row `x`? The Kernel's
/// `seat::person_at` (the person, or the private-room voice, whose roster has
/// the key live there); where no roster has it, `seat::author_person_at`,
/// which is the key itself only for a key of no roster (an agent's, a node's
/// seat) and nothing for one revoked in that past.
pub(crate) fn key_of_voice_at(
    c: &Concluded<'_, PRow>,
    x: usize,
    law: &SeatLaw,
    spec: &PersistCut<'_>,
    key: &Key,
    voice: &Key,
) -> bool {
    match seat::person_at(c, x, law, spec, key) {
        Some(Obj::Key(v)) => v == *voice,
        Some(_) => false,
        None => key == voice && seat::author_person_at(c, x, law, spec, key).as_ref() == Some(key),
    }
}

/// Whether the member `who`, with the keys `keys`, was taken in again on an invitation they
/// accepted after `at`: a widening about them that concluded and names an acceptance since. The
/// device they accepted on may be off their list by now.
fn taken_in_since(p: &Presented, who: &Key, keys: &BTreeSet<Key>, at: i64) -> bool {
    let by_id: BTreeMap<RowId, &PRow> = p.rows().iter().map(|r| (r.id, r)).collect();
    let accepted = |i: &RowId| {
        by_id.get(i).is_some_and(|a| {
            fam(a, P_MEMBERSHIP) && a.seat.kind == SeatKind::Accept && a.asserted_at_ms > at
        })
    };
    let widening = |r: &&PRow| {
        fam(r, P_MEMBERSHIP)
            && membership_leaf(r).as_deref() == Some("widening")
            && (r.sub == *who || keys.contains(&r.sub))
            && names_of(r, &[ROLE_CITES]).iter().any(accepted)
    };
    let mut in_again = p.rows().iter().filter(widening).peekable();
    in_again.peek().is_some() && p.read(|c, _| in_again.any(|r| c.concluded_id(&r.id)))
}

/// v63.11.0 — the keys that one of `rows` has seated in `room` as a machine's
/// ([`seat::machine_seated_in`]). That is asked of each key with a word of its own for it, and of
/// each that a row seats as one: of nearly every room that is none.
fn seated_as_machines(
    rows: &[&PRow],
    law: &SeatLaw,
    spec: &PersistCut<'_>,
    room: &Obj<Id, Key>,
) -> BTreeSet<Key> {
    let offers = rows.iter().map(|r| &r.seat);
    let offers = offers.filter(|s| s.kind == SeatKind::Offer && s.obj.as_ref() == Some(room));
    let (mut listed, mut as_one) = (BTreeSet::new(), BTreeSet::new());
    for s in offers {
        listed.extend(s.to.iter());
        if matches!(s.scope.as_deref(), Some("agent" | "node")) {
            as_one.extend(s.to.iter());
        }
    }
    let of_a_machine = |r: &&&PRow| {
        let said = identity_types(r);
        said.iter().any(|t| t == "agent" || t == "node")
    };
    let words = rows
        .iter()
        .filter(|r| fam(r, P_KEY_RECORD) && r.signer == r.sub);
    as_one.extend(words.filter(of_a_machine).map(|r| &r.sub));
    let bound = rows.iter().filter(|r| fam(r, P_OWNERSHIP));
    as_one.extend(
        bound
            .filter(|r| r.voices.iter().any(|v| v.key == r.sub))
            .map(|r| &r.sub),
    );
    listed
        .intersection(&as_one)
        .filter(|k| seat::machine_seated_in(rows, law, spec, room, k))
        .map(|k| (*k).clone())
        .collect()
}

impl ConcludedRoom {
    /// v63.4.2 — did this reading use every row gathered for the room? `false`
    /// where rows were left out because their past is not all held.
    pub(crate) fn is_whole(&self) -> bool {
        self.presented.stalled.is_empty()
    }

    /// The same room read for `reader`: the roster, the keys and the answers of
    /// [`Self::read`] are the reader's (the local device's, where it is
    /// named).
    ///
    /// # Errors
    /// As [`concluded_room`].
    pub fn for_reader(self, reader: Reader<'_>) -> Result<Self, AskError> {
        Self::build(self.room, self.presented, reader)
    }

    fn build(room: RowId, presented: Presented, reader: Reader<'_>) -> Result<Self, AskError> {
        let law = presented.law;
        let obj = Obj::Row(room);
        // The crate's `seat::kind_of` over the founding row: a family's
        // record (`group_kind` `family`) is `CommunityKind::Family`.
        let kind = seat::kind_of(
            law,
            &|i: &RowId| presented.rows().iter().find(|r| r.id == *i),
            &obj,
        );
        let question = format!("room {room:+?} {reader:?}");
        let ask = || {
            presented.read(|sc, spec| {
                seats_of(sc, law, spec, reader, |seats, sc| {
                    let roster = seats.roster(&obj);
                    // Keys, not nodes (KERNEL_ANSWERS 20, 23, 27): a person's live keys
                    // (`person_keys`, no instant); an agent's or a node's own key.
                    // v63.8.0 (CC 2.6.1.7): one that has revoked itself has none, and
                    // nobody else's revocation of it changes the room
                    // (`seat::live_holders`). Before, any held `key:revocation` of a
                    // seated agent's key, a stranger's too, left the room unread.
                    let mut own: BTreeSet<Key> = [AGENT, NODE]
                        .iter()
                        .flat_map(|s| seat::live_holders(sc, law, spec, s, &obj))
                        .collect();
                    // v63.11.0 (CC 4.5.4, CIRISConstitution#335): and one that sits in a member's
                    // seat which is a machine's place.
                    let placed = seats.placed("member", &obj, false).into_iter();
                    own.extend(placed.filter(|k| !key_end::revoked_at(sc, k, None)));
                    // A device of somebody that the room has seated as a machine is owed by that
                    // seat alone: by no person's, also once it has ended.
                    let rows: Vec<&PRow> = sc.cs().iter().map(|&i| sc.g.row(i)).collect();
                    let machines = seated_as_machines(&rows, law, spec, &obj);
                    let keys_of: BTreeMap<Key, BTreeSet<Key>> = roster
                        .iter()
                        .map(|k| {
                            let ks = if own.contains(k) {
                                BTreeSet::from([k.clone()])
                            } else {
                                let mut ks = seat::person_keys(sc, law, spec, k);
                                ks.retain(|d| d == k || !machines.contains(d));
                                ks
                            };
                            (k.clone(), ks)
                        })
                        .collect();
                    (roster, keys_of, own, machines)
                })
            })
        };
        let answer = presented.kept(&question, ask);
        let (roster, mut keys_of, own, machines) = (*answer).clone();
        // Somebody who says that they leave is given nothing more, also where it cannot be told
        // which of two seats they give up: unless they accepted one again since.
        for (key, at) in presented.leaving.iter() {
            for (who, ks) in keys_of.iter_mut().filter(|(_, ks)| ks.contains(key)) {
                if !taken_in_since(&presented, who, ks, *at) {
                    ks.clear();
                }
            }
        }
        Ok(ConcludedRoom {
            room,
            presented,
            roster,
            keys_of,
            own,
            machines,
            removals: OnceLock::new(),
            kind,
            reader: match reader {
                Reader::Everyone => None,
                Reader::Device(k) => Some(k.clone()),
            },
        })
    }

    /// The room's kind, the crate's `seat::kind_of` over its founding row
    /// (`Family` for a family's record, `Community` for a community's, and
    /// the crate's other kinds). `None` where the crate names none.
    #[must_use]
    pub fn kind(&self) -> Option<CommunityKind> {
        self.kind
    }

    /// The room's founding row: the crate's `Obj::Row` of it.
    #[must_use]
    pub fn room(&self) -> RowId {
        self.room
    }

    /// v63.11.0 (CC 4.5.4) — the keys that a row of the room has seated as a machine's, whether or
    /// not that seat stands: in this room they speak for themselves, on whoever's list they are.
    pub(crate) fn machines(&self) -> &BTreeSet<Key> {
        &self.machines
    }

    /// Whether its members sit in it by room keys: its founding row says that it is private.
    pub(crate) fn is_private(&self) -> bool {
        let founding = self.presented.rows().iter().find(|r| r.id == self.room);
        founding.is_some_and(|f| text_member(f, "membership").as_deref() == Some("private"))
    }

    /// The rows presented, and the crate's conclusion of them.
    #[must_use]
    pub fn presented(&self) -> &Presented {
        &self.presented
    }

    /// `RowSet::key` of the set the answers were concluded over.
    #[must_use]
    pub fn over(&self) -> [u8; 32] {
        self.presented.over()
    }

    /// `Seats::roster(room)`: the seated keys (members, agents, nodes).
    #[must_use]
    pub fn roster(&self) -> &BTreeSet<Key> {
        &self.roster
    }

    /// Per seated key, the keys it speaks through: `seat::person_keys` for a
    /// person; its own key for an agent or a node.
    #[must_use]
    pub fn keys_of(&self) -> &BTreeMap<Key, BTreeSet<Key>> {
        &self.keys_of
    }

    /// The wrap set: every key of every seated key (KERNEL_ANSWERS 20, 23,
    /// 27). Not filtered by content-KEM keys: that is the caller's.
    #[must_use]
    pub fn wrap_keys(&self) -> BTreeSet<Key> {
        self.keys_of.values().flatten().cloned().collect()
    }

    /// v62.3.0 (CIRISPersist#1323) — the wrap set as key grants state it:
    /// per seated voice, per live key of it, a [`WrapTo`] (voice, key, the
    /// voice roster's heads to cite). Ordered by voice, then key. Not
    /// filtered by content-KEM keys. v62.3.1: the heads are read here, when
    /// asked, not on every [`concluded_room`] (the audience read builds one
    /// per room row and never reads them).
    #[must_use]
    pub fn wrap_to(&self) -> Vec<WrapTo> {
        let question = format!("wrap_to {:+?} {:?}", self.room, self.reader);
        let law = self.presented.law;
        let reader = || {
            let own = self.reader.as_ref();
            own.map_or(Reader::Everyone, Reader::Device)
        };
        let ask = || {
            self.presented.read(|sc, spec| {
                seats_of(sc, law, spec, reader(), |seats, sc| {
                    let answered = lists_answered(sc);
                    self.keys_of
                        .iter()
                        .flat_map(|(voice, ks)| {
                            let mut heads = Vec::new();
                            if !self.own.contains(voice) {
                                heads = voice_roster_heads(seats, sc, voice);
                            }
                            if answered.contains(voice) {
                                heads.extend(answers_of_the_list(sc, law, spec, voice));
                                heads.sort_unstable();
                                heads.dedup();
                            }
                            ks.iter().map(move |k| WrapTo {
                                voice: voice.clone(),
                                key: k.clone(),
                                roster_heads: heads.clone(),
                            })
                        })
                        .collect()
                })
            })
        };
        self.presented.kept::<Vec<WrapTo>>(&question, ask).to_vec()
    }

    /// The room's roster heads (`Seats::tips`, by row id), each with the
    /// voices seated AT it: the Kernel reads who is a member at the head a row
    /// names, whatever else the row cites. Then the voices seated at all the
    /// heads together, as a row that names every one of them reads the roster
    /// (CC 2.7.8). And the room's removals that are no head and in no head's
    /// past.
    pub(crate) fn heads_with_members(&self) -> HeadsWithMembers {
        let removals = self.removals().to_vec();
        let (law, obj) = (self.presented.law, Obj::Row(self.room));
        self.presented.read(|sc, spec| {
            let reader = self
                .reader
                .as_ref()
                .map_or(Reader::Everyone, Reader::Device);
            seats_of(sc, law, spec, reader, |seats, c| {
                let tips = seats.tips(&obj);
                let rows: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
                let past = |a: &RowId, b: &RowId| match (c.g.idx(a), c.g.idx(b)) {
                    (Some(a), Some(b)) => c.g.in_past(a, b),
                    _ => false,
                };
                // The seats `Seats::roster` reads (as `seat::members_at_row`).
                let mut scopes = vec!["member", AGENT];
                if self.kind == Some(CommunityKind::Infrastructure) {
                    scopes.push(NODE);
                }
                let at = |heads: &[RowId]| -> BTreeSet<Key> {
                    seat::members_in_scopes(&rows, &past, law, spec, &obj, heads, &scopes)
                        .into_iter()
                        .flatten()
                        .collect()
                };
                let mut ids: Vec<RowId> = tips.iter().map(|&t| c.g.row(t).id).collect();
                ids.sort_unstable();
                let heads: Vec<(RowId, BTreeSet<Key>)> =
                    ids.iter().map(|h| (*h, at(&[*h]))).collect();
                let together = at(&ids);
                let left = removals
                    .iter()
                    .copied()
                    .filter(|r| !heads.iter().any(|(h, _)| h == r || past(r, h)))
                    .collect();
                HeadsWithMembers {
                    heads,
                    together,
                    left,
                }
            })
        })
    }

    /// The `kem_xwing_pubkey` a concluded `key:record` of `key`, signed by
    /// `key` itself, states.
    pub(crate) fn kem_xwing_pubkey(&self, key: &Key) -> Option<Vec<u8>> {
        self.presented.read(|sc, _| {
            self.presented
                .rows()
                .iter()
                .filter(|r| fam(r, P_KEY_RECORD) && r.sub == *key && r.signer == *key)
                .filter(|r| sc.concluded_id(&r.id))
                .find_map(|r| Some(member(r, "kem_xwing_pubkey")?.as_bytes()?.to_vec()))
        })
    }

    /// `seat::room_removals(seats, room)`: the rows a mint of the room must have
    /// in its past. Kernel 0.12.3 names no removal of a member's device that one
    /// other device landed alone, or that was approved in rows of its own:
    /// [`crate::ask::key_grants::mint_is_open`] reads those by where the key went.
    #[must_use]
    pub fn removals(&self) -> &[RowId] {
        self.removals.get_or_init(|| {
            let obj = Obj::Row(self.room);
            self.read(|seats, _| seat::room_removals(seats, &obj))
        })
    }

    /// The crate's `Seats` over the room's concluded set, for any question
    /// the crate answers (`stands`, `holders`, `dissolved`, `roster_change`).
    pub fn read<T>(
        &self,
        f: impl FnOnce(&Seats<'_, '_, PRow, PersistCut<'_>>, &Concluded<'_, PRow>) -> T,
    ) -> T {
        let law = self.presented.law;
        self.presented.read(|sc, spec| {
            seats_of(
                sc,
                law,
                spec,
                self.reader
                    .as_ref()
                    .map_or(Reader::Everyone, Reader::Device),
                f,
            )
        })
    }

    /// v62.0.3 (lane moderation) — the room's concluded set, its cut spec
    /// and the seat law, for a crate function that takes them directly
    /// (`seat::act_in_force`, `seat::members_at`). Read for no reader.
    pub fn ask<T>(
        &self,
        f: impl FnOnce(&Concluded<'_, PRow>, &PersistCut<'_>, &'static SeatLaw) -> T,
    ) -> T {
        let law = self.presented.law;
        self.presented.read(|sc, spec| f(sc, spec, law))
    }
}

/// Gather, present and conclude a room's rows: those whose past is all held. Any other is
/// left out with what stands on it, and names nobody's change until its past is here;
/// [`rows_left_out`] names those that members signed.
///
/// # Errors
/// [`AskError::Waiting`] when the past of the founding row is not all held, or that of a row
/// asked for by id ([`concluded_room_with`]); [`AskError::NoRoom`] / [`AskError::Rivals`] from
/// `seat::group_of`;
/// [`AskError::Undecided`] where a step needs a decision the crate does not
/// make; [`AskError::Present`]; [`AskError::Gather`].
pub async fn concluded_room<D>(dir: &D, room: &GroupId32) -> Result<ConcludedRoom, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let founding = find_room(dir, room).await?;
    let seed = Seed {
        founding: Some(founding),
        prune_stalled: true,
        ..Seed::default()
    };
    let presented = present_for(dir, &seed).await?;
    ConcludedRoom::build(founding, presented, Reader::Everyone)
}

/// v62.0.3 (lane moderation, CIRISServer#911/#914) — as [`concluded_room`],
/// with `rows` (and their past) gathered into the same concluded set: rows of
/// families the seat law does not read (a `content_class:{class}` flag, the
/// item it names), so that a crate answer AT one of them (`seat::members_at`
/// over its past) reads the room's seat rows. A row of `rows` whose past is not
/// all held makes the read wait; a membership change among them is left out as
/// any pending one is, and the caller finds it absent from [`Presented::rows`].
///
/// # Errors
/// As [`concluded_room`].
pub async fn concluded_room_with<D>(
    dir: &D,
    room: &GroupId32,
    rows: Vec<RowId>,
) -> Result<ConcludedRoom, AskError>
where
    D: FederationDirectory + ?Sized,
{
    concluded_room_over(dir, room, rows, Vec::new()).await
}

/// [`concluded_room_with`], and with the rows `found`: rows of the room a caller found by a
/// selector and not by id. One of them whose past is not all held is waited for only where a key
/// with a live seat signed it, and one that cannot be read is left out, so nobody else's row
/// holds the reading up. The caller finds such a row absent, or as a row of no kind.
///
/// # Errors
/// As [`concluded_room`].
pub(crate) async fn concluded_room_over<D>(
    dir: &D,
    room: &GroupId32,
    rows: Vec<RowId>,
    found: Vec<RowId>,
) -> Result<ConcludedRoom, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let founding = find_room(dir, room).await?;
    let seed = Seed {
        founding: Some(founding),
        rows,
        found,
        waits_for_members: true,
        prune_stalled: true,
        ..Seed::default()
    };
    let presented = present_for(dir, &seed).await?;
    ConcludedRoom::build(founding, presented, Reader::Everyone)
}

/// [`concluded_room`] with the rows `found` by a selector, none of which it waits for: the
/// caller finds one that cannot be read absent.
///
/// # Errors
/// As [`concluded_room`].
pub(crate) async fn concluded_room_beside<D>(
    dir: &D,
    room: &GroupId32,
    found: Vec<RowId>,
) -> Result<ConcludedRoom, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let founding = find_room(dir, room).await?;
    let seed = Seed {
        founding: Some(founding),
        found,
        prune_stalled: true,
        ..Seed::default()
    };
    let presented = present_for(dir, &seed).await?;
    ConcludedRoom::build(founding, presented, Reader::Everyone)
}

/// The room as read for drafting or co-signing the removal of `member`, the
/// rows a key of `member` signed that the reading left out, because their past is
/// not all held, and the room's current roster heads (the kernel's `tips`), which
/// a removal's `head` is.
///
/// Before drafting, ask the other members for the missing row (at least one of
/// them signed it if it is a real change). If the removal is signed again at that
/// change, the first removal must not be in its past.
///
/// # Errors
/// As [`concluded_room`].
pub async fn room_for_removal<D>(
    dir: &D,
    room: &GroupId32,
    member: &Key,
) -> Result<(ConcludedRoom, Vec<RowId>, RosterHeads), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut keys = vec![member.clone()];
    if let Ok(more) = person_keys_in(dir, member, Some(&group_text(room))).await {
        keys.extend(more);
    }
    let cr = concluded_room(dir, room).await?;
    let left: Vec<RowId> = cr
        .presented
        .stalled
        .iter()
        .filter(|s| s.row.voices.iter().any(|v| keys.contains(&v.key)))
        .map(|s| s.row.id)
        .collect();
    let heads = heads_of(&cr);
    Ok((cr, left, heads))
}

// ---------------------------------------------------------------------------
// B. the asks on top
// ---------------------------------------------------------------------------

/// Whether a key is a member of a room.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Member {
    /// The key is in the room's wrap/seat set.
    Member {
        /// The person (or voice, or agent) the key belongs to: the seated key.
        identity: Key,
        /// The verifying key, from the key's held `key:record`, as written
        /// there (the composite key's bytes).
        verifying_key: Vec<u8>,
        /// `RowSet::key` of the set the answer was concluded over.
        over: [u8; 32],
    },
    /// The key is in no seated key's set.
    NotMember,
    /// The set is incomplete: these rows are lacking, or held and not
    /// presentable yet. Nothing is answered.
    Waiting {
        /// The rows.
        lacks: Vec<RowId>,
    },
}

/// The verifying key of `key`, from a held `key:record` of that key that is
/// the key's OWN (signed by the key), concluded in the set, and whose bytes
/// hash to the thumbprint asked (Verify's `thumbprint`, as the door computes
/// it). `None`: the record is not (yet) held in that shape.
fn verifying_key_of(cr: &ConcludedRoom, key: &Key, thumb: &[u8; 32]) -> Option<Vec<u8>> {
    cr.presented.read(|sc, _| {
        cr.presented
            .rows()
            .iter()
            .filter(|r| fam(r, P_KEY_RECORD) && r.sub == *key && r.signer == *key)
            .filter(|r| sc.concluded_id(&r.id))
            .filter_map(|r| {
                member(r, "key")?
                    .get_int(-1)?
                    .as_bytes()
                    .map(<[u8]>::to_vec)
            })
            .find(|b| {
                CompositePublicKey::from_bytes(b)
                    .is_ok_and(|pk| &ciris_verify_core::edition2::thumbprint(&pk) == thumb)
            })
    })
}

/// Whether a key (a thumbprint) is a member of a room: in the wrap/seat set the crate gives.
/// Whether a key (a thumbprint) is a member of a room: in the wrap/seat set the crate gives.
///
/// # Errors
/// As [`concluded_room`], except an incomplete set is [`Member::Waiting`].
pub async fn room_member<D>(
    dir: &D,
    room: &GroupId32,
    key_thumbprint: [u8; 32],
    reader: Reader<'_>,
) -> Result<Member, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let key = identity_ref(&key_thumbprint);
    let cr = match concluded_room(dir, room).await {
        Ok(c) => match reader {
            Reader::Everyone => c,
            Reader::Device(_) => match c.for_reader(reader) {
                Ok(c) => c,
                Err(e) => return Err(e),
            },
        },
        Err(AskError::Waiting {
            mut lacks,
            not_presentable,
        }) => {
            lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
            return Ok(Member::Waiting { lacks });
        }
        Err(e) => return Err(e),
    };
    // Persist compares the thumbprint to keys; the crate decided who is seated
    // and which keys each seated key speaks through.
    let Some(identity) = cr
        .keys_of
        .iter()
        .find(|(_, ks)| ks.contains(&key))
        .map(|(i, _)| i.clone())
    else {
        return Ok(Member::NotMember);
    };
    // Without the key's own concluded record the answer is Waiting on it, not
    // Member (`lacks` is empty: nothing names a row to fetch).
    let Some(verifying_key) = verifying_key_of(&cr, &key, &key_thumbprint) else {
        return Ok(Member::Waiting { lacks: Vec::new() });
    };
    Ok(Member::Member {
        identity,
        verifying_key,
        over: cr.over(),
    })
}

/// The keys a wrap goes to (KERNEL_ANSWERS 20, 23, 27): keys, not nodes, not filtered by KEM keys.
/// The keys a wrap goes to (KERNEL_ANSWERS 20, 23, 27): keys, not nodes, not filtered by KEM keys.
///
/// # Errors
/// As [`concluded_room`].
pub async fn wrap_set<D>(dir: &D, room: &GroupId32) -> Result<Vec<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(concluded_room(dir, room)
        .await?
        .wrap_keys()
        .into_iter()
        .collect())
}

/// v62.3.0 (CIRISPersist#1323) — [`wrap_set`] as key grants state it
/// ([`ConcludedRoom::wrap_to`]): per key, its voice and the voice roster's
/// heads a grant cites.
///
/// # Errors
/// As [`concluded_room`].
pub async fn wrap_set_to<D>(dir: &D, room: &GroupId32) -> Result<Vec<WrapTo>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(concluded_room(dir, room).await?.wrap_to())
}

/// The crate's `seat::roster_change` for a row of the room, as is.
/// The crate's `seat::roster_change` for a row of the room, as is.
///
/// # Errors
/// As [`concluded_room`].
pub async fn roster_change<D>(
    dir: &D,
    room: &GroupId32,
    row: &RowId,
) -> Result<Option<RosterChange<Key>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cr = concluded_room(dir, room).await?;
    let obj = Obj::Row(cr.room);
    Ok(cr.read(|seats, _| seat::roster_change(seats, &obj, row)))
}

/// The crate's `seat::room_removals`: the rows a writer's mint must cover.
///
/// # Errors
/// As [`concluded_room`].
pub async fn room_removals<D>(dir: &D, room: &GroupId32) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(concluded_room(dir, room).await?.removals().to_vec())
}

// ---------------------------------------------------------------------------
// Person asks (the keys of a person, read at a row, whether a row concluded)
// ---------------------------------------------------------------------------

/// `seat::person_keys`: the person's live keys over the concluded rows of its
/// key lane (WIRE_MAP section 8, `person_keys`: item 2).
///
/// # Errors
/// As [`concluded_room`], except no room is asked.
pub async fn person_keys<D>(dir: &D, person: &Key) -> Result<BTreeSet<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    person_keys_in(dir, person, None).await
}

/// v63.11.0 (CC 4.5.4) — [`person_keys_in`] less the keys that the room has seated as a machine's:
/// what one of them signs there is its own word, and not the person's.
///
/// # Errors
/// As [`person_keys_in`].
pub(crate) async fn persons_own_keys_in<D>(
    dir: &D,
    person: &Key,
    room: Option<&str>,
) -> Result<BTreeSet<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut keys = person_keys_in(dir, person, room).await?;
    if let Some(gid) = room.and_then(group_id32).filter(|_| keys.len() > 1) {
        match concluded_room(dir, &gid).await {
            Ok(cr) => keys.retain(|k| k == person || !cr.machines().contains(k)),
            Err(e) if super::key_grants::is_storage_failure(&e) => return Err(e),
            // whoever asks reads that the room cannot be read by itself
            Err(_) => {}
        }
    }
    Ok(keys)
}

/// [`person_keys`] of a seated voice in the room `room` (its group id, as text): a room key's
/// list is the one it began for that room, whatever else the key signed.
///
/// # Errors
/// As [`person_keys`].
pub(crate) async fn person_keys_in<D>(
    dir: &D,
    person: &Key,
    room: Option<&str>,
) -> Result<BTreeSet<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        keys: vec![person.clone()],
        answers_for: vec![person.clone()],
        at_room: room.map(str::to_owned),
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    Ok(p.read(|sc, spec| seat::person_keys(sc, law, spec, person)))
}

/// v63.9.0 (CC 3.3.6.4) — **has `key` been taken off its own list?** A person is
/// named by their first key, and a private room's voice by its first room key. That
/// key can be taken off the list like any other. The name is the person's still, and
/// stands for the keys that are left; the key itself then stands for nobody, also when
/// the last of the others has ended itself since.
///
/// v63.10.0 — asked of every list the key began: it can sign another first record of itself, for
/// another room or for none, and is on that list; the one that took it off still did.
///
/// # Errors
/// Storage failures. A list that cannot be read yet has taken nothing off, but for one of which
/// it cannot be told what founds it: then nothing says that the key is on it.
pub(crate) async fn is_off_its_own_list<D>(dir: &D, key: &Key) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let recs = records_of(dir, key).await?;
    let first = recs.iter().filter(|k| begins_a_voice(k));
    let rooms = first.filter_map(|k| k.room.as_ref()?.as_text().map(str::to_owned));
    let mut lists: BTreeSet<Option<String>> = rooms.map(Some).collect();
    // An app makes a key for one room. Whoever begins lists in many is read no further.
    if lists.len() > LISTS_READ {
        return Ok(true);
    }
    if lists.is_empty() || recs.iter().any(begins_a_self) {
        lists.insert(None);
    }
    for at_room in lists {
        if is_off_the_list_of(dir, key, at_room).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The most lists of one key that [`is_off_its_own_list`] reads.
const LISTS_READ: usize = 4;

/// The held records of `key`.
async fn records_of<D>(dir: &D, key: &Key) -> Result<Vec<KeyRec>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut raw: BTreeMap<RowId, PRow> = BTreeMap::new();
    for id in rows::rows_about_in_family(dir, &family_id(P_KEY_RECORD), key).await? {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? {
            raw.insert(id, *r);
        }
    }
    Ok(key_recs(&raw)
        .into_iter()
        .filter(|k| k.key == *key)
        .collect())
}

/// [`presented_over`] with no row but the lanes of `keys`, the lists asked in `at_room`.
///
/// # Errors
/// As [`presented_over`].
pub(crate) async fn lanes_in<D>(
    dir: &D,
    keys: Vec<Key>,
    at_room: Option<&str>,
) -> Result<Presented, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        keys,
        at_room: at_room.map(str::to_owned),
        ..Seed::default()
    };
    present_for(dir, &seed).await
}

/// v63.10.0 — **is a row that `key` wrote, placed in the room `placed` or in none, a room key's
/// word?** So it is where the key is a room key and no person's; and where a person's first
/// record of it is held too, in the private room that it signed a room key's record for. Whoever
/// has a key can sign either record at any time, and what it bound before stays what it was.
///
/// # Errors
/// Read failures.
pub(crate) async fn wrote_as_a_room_key<D>(
    dir: &D,
    key: &Key,
    placed: Option<String>,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let recs = records_of(dir, key).await?;
    let mut rooms = recs.iter().filter_map(|k| k.room.as_ref()?.as_text());
    if !recs.iter().any(begins_a_self) {
        return Ok(rooms.next().is_some());
    }
    let Some(placed) = placed.filter(|_| recs.iter().any(|k| k.room.is_some())) else {
        return Ok(false);
    };
    let here = names_of_room(dir, placed).await?;
    Ok(!here.open && rooms.any(|r| here.names.iter().any(|n| n == r)))
}

/// v63.10.0 — **the room that `key` is a room key of**, by the records it signed of itself: the
/// one they name, where the key began no person's list. For a key of this node's own host, to say
/// in which room its list is asked ([`person_of_key_in`]). Of somebody else's key it says no more
/// than they wrote.
///
/// # Errors
/// Read failures.
pub(crate) async fn room_of_own_key<D>(dir: &D, key: &Key) -> Result<Option<String>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let recs = records_of(dir, key).await?;
    if recs.iter().any(begins_a_self) {
        return Ok(None);
    }
    let own = recs.iter().filter(|k| k.own);
    let mut rooms: BTreeSet<&str> = own.filter_map(|k| k.room.as_ref()?.as_text()).collect();
    let room = rooms.pop_first().map(str::to_owned);
    Ok(room.filter(|_| rooms.is_empty()))
}

/// v63.11.0 (CIRISConstitution#335) — **the first records of `key`**, in the order of their ids:
/// those that it signed of itself and that name no earlier one of it. A row that gives the key a
/// place cites them ([`crate::ask::produce::accept_invitation`]). What a key is, is read from the
/// row's own past, and an agent's key is on no list that would bring its record there.
///
/// One that names another row is left out: whoever does not hold that row could not read the row
/// that cites the record.
///
/// # Errors
/// [`AskError::UndecidedAt`] where that leaves none, and the key says in one that it is an agent's
/// or a node's: a row that names none of them can seat it as a person. Have it sign a record that
/// names no other row. Read failures.
pub async fn own_first_records<D>(dir: &D, key: &Key) -> Result<Vec<[u8; 32]>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let recs = records_of(dir, key).await?;
    let first: Vec<&KeyRec> = recs.iter().filter(|k| is_a_first_record(k)).collect();
    let alone = first.iter().filter(|k| k.alone);
    let mut ids: Vec<[u8; 32]> = alone.map(|k| k.id.0).collect();
    let a_machines = first.iter().find(|k| says_a_machine(k));
    if let Some(k) = a_machines.filter(|_| ids.is_empty()) {
        return Err(AskError::UndecidedAt {
            what: "each first record of a machine's key names a row that others may not hold",
            row: k.id,
        });
    }
    ids.sort_unstable();
    Ok(ids)
}

fn is_a_first_record(k: &KeyRec) -> bool {
    k.own && k.self_issued && !k.renews
}

/// v63.11.0 (CIRISConstitution#335) — **the first records of a machine's key**: every first record
/// of it, where one of them says that the key is an agent's or a node's; none of any other key. A
/// founding record that lists such a key names them ([`crate::ask::produce::Founding::cites`]). One
/// that names another row is left out, as in [`own_first_records`].
///
/// # Errors
/// As [`own_first_records`]: found the room without such a key, for it would count as a person's.
pub async fn a_machines_first_records<D>(dir: &D, key: &Key) -> Result<Vec<[u8; 32]>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let recs = records_of(dir, key).await?;
    let mut first = recs.iter().filter(|k| is_a_first_record(k));
    if !first.any(says_a_machine) {
        return Ok(Vec::new());
    }
    own_first_records(dir, key).await
}

/// v63.11.0 (CC 2.6.1.4) — **the head of `key`'s device list that a resignation from the open room
/// `room` names** ([`crate::ask::produce::ResignRefs::PublicRoom`]), and none where the key is on no
/// list, as an agent's is, or where the row that is its head is placed at `self`.
///
/// # Errors
/// Read failures.
pub async fn voice_to_name<D>(
    dir: &D,
    room: &GroupId32,
    key: &Key,
) -> Result<Option<[u8; 32]>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let voice = Box::pin(super::consent::consent_refs(dir, key, key)).await?;
    let Some(head) = voice.voice else {
        return Ok(None);
    };
    let at = roster_heads(dir, room).await?.heads;
    let is_placed = is_placed_for_the_room(dir, room, &at, &head).await?;
    Ok(is_placed.then_some(head.0))
}

/// [`is_off_its_own_list`] of the list the key has in `at_room`, or outside any room.
async fn is_off_the_list_of<D>(
    dir: &D,
    key: &Key,
    at_room: Option<String>,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        keys: vec![key.clone()],
        answers_for: vec![key.clone()],
        at_room,
        ..Seed::default()
    };
    let p = match present_for(dir, &seed).await {
        Ok(p) => p,
        Err(e) if super::key_grants::is_storage_failure(&e) => return Err(e),
        Err(e) => return Ok(is_of_two_rooms(&e)),
    };
    let (law, me) = (p.law, Some(key.as_str()));
    let takes_it_off = |r: &PRow| {
        fam(r, P_OCCURRENCE_REVOCATION)
            && text_member(r, "identity_key_id").as_deref() == me
            && text_member(r, "occurrence_key_id").as_deref() == me
    };
    Ok(p.read(|sc, spec| {
        let live = seat::person_keys(sc, law, spec, key);
        if !live.contains(key) && !live.is_empty() {
            return true;
        }
        // Whether it sits on the very list a row took it off, that is, came back to it.
        let on: BTreeSet<Obj<RowId, Key>> =
            seats_of(sc, law, spec, Reader::Everyone, |seats, _| {
                let its = seats.recs().iter().filter(|l| l.k == *key);
                its.map(|l| l.obj.clone()).collect()
            });
        let taken = p.rows().iter().filter(|r| takes_it_off(r));
        taken
            .filter(|r| r.seat.obj.as_ref().is_some_and(|list| !on.contains(list)))
            .any(|r| stands_id(sc, law, spec, &r.id))
    }))
}

/// A row of a person's list, or of a room, that the reading left out because its past is
/// not all held, with the rows it waits on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOutRow {
    /// The row left out.
    pub row: RowId,
    /// The rows it waits on.
    pub lacks: Vec<RowId>,
}

/// The person's live keys, with the rows of its list left out of the reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonKeys {
    /// The person's live keys, read without the rows left out.
    pub keys: BTreeSet<Key>,
    /// The rows of the list left out because their past is not all held. A
    /// removal among them has not taken effect: its key stays in `keys`
    /// until the rows it waits on are held.
    pub left_out: Vec<LeftOutRow>,
}

/// [`person_keys`] with the rows of the list the reading left out.
///
/// # Errors
/// As [`person_keys`].
pub async fn person_keys_read<D>(dir: &D, person: &Key) -> Result<PersonKeys, AskError>
where
    D: FederationDirectory + ?Sized,
{
    person_keys_read_in(dir, person, None).await
}

/// [`person_keys_read`] of a voice in the room `room` ([`person_keys_in`]).
///
/// # Errors
/// As [`person_keys_read`].
pub(crate) async fn person_keys_read_in<D>(
    dir: &D,
    person: &Key,
    room: Option<&str>,
) -> Result<PersonKeys, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        keys: vec![person.clone()],
        answers_for: vec![person.clone()],
        at_room: room.map(str::to_owned),
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    let keys = p.read(|sc, spec| seat::person_keys(sc, law, spec, person));
    // Every held row of the person's list whose past is not all held, with
    // what it waits on: an add, a removal, the end of a key of the person.
    // A removal does not wait on a row it names only as trusted.
    // Only a row with a voice of a key of the person is the person's: a row
    // another writes about the person is no part of the list.
    let mut mine: BTreeSet<Key> = keys.clone();
    mine.insert(person.clone());
    let spoken = |r: &PRow| r.voices.iter().any(|v| mine.contains(&v.key));
    let mut left: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
    for s in p.stalled.iter().filter(|s| spoken(&s.row)) {
        left.entry(s.row.id)
            .or_default()
            .extend(s.lacks.iter().copied());
    }
    let mut selected: BTreeSet<RowId> = BTreeSet::new();
    let occ = RowSelector::OccurrenceKey(person.clone());
    selected.extend(rows::select(dir, &occ).await?);
    for k in &mine {
        selected.extend(rows::select(dir, &RowSelector::LaneRows(k.clone())).await?);
    }
    let mut cand: Vec<(RowId, BTreeSet<RowId>)> = Vec::new();
    let mut removals: Vec<RowId> = Vec::new();
    for id in selected {
        let r = match rows::load_row(dir, &id).await? {
            rows::Loaded::Row(r) => r,
            other => {
                crate::ask::verdict_log::verdict(
                    "person_list",
                    Some(&id),
                    "not_reported",
                    match other {
                        rows::Loaded::Unproven { .. } => "no_statement_proven",
                        rows::Loaded::NotPresentable { .. } => "not_presentable",
                        _ => "absent_or_object",
                    },
                    &[],
                );
                continue;
            }
        };
        let about = if fam(&r, P_KEY_REVOCATION) {
            mine.contains(&r.sub)
        } else if fam(&r, P_OCCURRENCE) || fam(&r, P_OCCURRENCE_REVOCATION) {
            r.payload
                .as_ref()
                .and_then(|pl| pl.get_text("identity_key_id"))
                .and_then(Value::as_text)
                == Some(person.as_str())
        } else {
            false
        };
        if !about || !spoken(&r) {
            crate::ask::verdict_log::verdict_fam(
                "person_list",
                &id,
                &r.family,
                "not_reported",
                if about {
                    "no_voice_of_a_key_of_the_person"
                } else {
                    "not_about_the_person"
                },
                &[],
                &[],
            );
            continue;
        }
        let names: BTreeSet<RowId> = row_names_without_build(dir, &r)
            .await?
            .into_iter()
            .filter(|n| trusted_names::must_be_held_alone(&r, n))
            .collect();
        if fam(&r, P_OCCURRENCE_REVOCATION) {
            removals.push(id);
        }
        cand.push((id, names));
    }
    let ids: BTreeSet<RowId> = cand.iter().flat_map(|(_, n)| n.iter().copied()).collect();
    let waits = waits_among(dir, &ids, &BTreeMap::new()).await?;
    for (id, names) in cand {
        for n in names {
            if let Some(w) = waits.get(&n) {
                left.entry(id).or_default().extend(w.iter().copied());
            }
        }
    }
    // A removal left out has not taken effect: its key goes on counting.
    for id in &removals {
        if let Some(l) = left.get(id) {
            let lacks: Vec<RowId> = l.iter().copied().collect();
            crate::ask::verdict_log::verdict(
                "list_removal",
                Some(id),
                "left out",
                "past not held",
                &lacks,
            );
        }
    }
    let left_out = left
        .into_iter()
        .map(|(row, lacks)| LeftOutRow {
            row,
            lacks: lacks.into_iter().collect(),
        })
        .collect();
    Ok(PersonKeys { keys, left_out })
}

/// The family id of an owner binding.
pub(crate) fn ownership_family() -> String {
    family_id(P_OWNERSHIP)
}

/// `seat::linked_keys`: the keys one step from `key` over the concluded rows
/// held (CC 5.4.6 item 1): its owners by an owner binding, live or ended;
/// every key of a self roster it is or was seated in; the keys of its person;
/// and the keys it owns or owned by an owner binding, so a node reaches its
/// owner and, through the owner, every node any key of that person bound. No
/// end and no instant is read: a link once made stays. The step
/// [`crate::ask::reads::key_linked_bound`] follows to its end.
///
/// The rows gathered: the owner bindings ABOUT the key, and the owner bindings
/// the key SIGNED as an owner (a binding of another key that carries both of
/// its statements). A binding of another key that holds the owner's statement
/// alone is left out: the node did not sign it, and it links nothing.
///
/// # Errors
/// As [`person_keys`]; a held binding of the key that does not present is the
/// error naming it.
pub async fn linked_keys_of<D>(dir: &D, key: &Key) -> Result<BTreeSet<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let ownership = family_id(P_OWNERSHIP);
    // as `owner_reading_seeded`: a binding no statement of which is proven is no voice
    let about = rows::rows_about_in_family(dir, &ownership, key).await?;
    let about = rows::drop_unproven(dir, about).await?;
    // One in a single voice links nothing, and a row about the key that takes back nothing here
    // is anybody's.
    let AboutNode {
        asked: mut bindings,
        found,
        left_out,
    } = about_node(dir, key, &about).await?;
    // The bindings the key signed as an owner: by the `(kid, row_id)` index,
    // kept to the ownership family by the rows' heads.
    let signed: Vec<RowId> = rows::select(
        dir,
        &crate::federation::edition2::index_reads::RowSelector::Signer(key.clone()),
    )
    .await?
    .into_iter()
    .collect();
    let heads = rows::heads(dir, &signed).await?;
    for id in signed {
        let owned = heads
            .get(&id)
            .is_some_and(|h| h.family == ownership && h.sub != *key);
        if owned
            && !bindings.contains(&id)
            && matches!(rows::load_row(dir, &id).await?, rows::Loaded::Row(_))
        {
            bindings.push(id);
        }
    }
    let seed = Seed {
        rows: bindings,
        found,
        keys: vec![key.clone()],
        left_out: Some(left_out),
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    Ok(p.read(|sc, spec| seat::linked_keys(sc, law, spec, key)))
}

/// One end of a key, as the crate's `key_end::key_ends` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEnd {
    /// The row that ends the key: its own revocation, an unvoided rotation
    /// of it, the self roster's void of a rotation to it, or its concluded
    /// unseat of its own `registered` seat.
    pub row: RowId,
    /// The row's family as held (`key:revocation`, `key:record`, ...).
    pub family: String,
    /// Whether the row is a key-lane revocation (`key:revocation` by the key
    /// itself): the rows `federation_revocations` holds.
    pub revocation: bool,
    /// The instant the end takes effect from, POSIX ms: a revocation's
    /// `revoked_after`; `None` for a revoke-all and for every other end
    /// (each ends the key from the first): the crate's `Reach::After` is
    /// `Some`, `Reach::All` and `Reach::Past` are `None`.
    pub bound: Option<i64>,
}

/// `key_end::key_ends(c, key, roster)`: the ends of `key` over its key lane
/// and its person's self roster (WIRE_MAP section 8 item 2, the PERSON
/// gather), read under the one key view every seat answer reads
/// ([`Presented::read_keys`]): `roster` is `seat::self_roster_ends`, so a
/// rotation the roster voided (CC 2.4.1.1 T3) is no end of the old key.
/// Empty for a key with no end.
///
/// # Errors
/// As [`person_keys`].
pub async fn key_ends_of<D>(dir: &D, key: &Key) -> Result<Vec<KeyEnd>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        keys: vec![key.clone()],
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    Ok(p.read_keys(|kr| {
        key_end::key_ends(kr.c, key, &kr.roster)
            .into_iter()
            .map(|(e, bound)| {
                let r = kr.c.g.row(e);
                KeyEnd {
                    row: r.id,
                    family: r.family.clone(),
                    revocation: r.key.revocation.is_some(),
                    bound: match bound {
                        key_end::Reach::After(t) => Some(t),
                        key_end::Reach::Past | key_end::Reach::All => None,
                    },
                }
            })
            .collect()
    }))
}

/// `key_end::revoked_at(c, key, at)`: whether `key` has revoked itself, read
/// at `at_ms` (`None`: any revocation), over the same key view as
/// [`key_ends_of`].
///
/// NOTE (listed for Kernel): kernel 0.6.7's `revoked_at` reads `key_ends`
/// with an EMPTY roster, so a revocation that stands only because the self
/// roster voided a rotation (TR1v2) is in [`key_ends_of`] and not here.
///
/// # Errors
/// As [`person_keys`].
pub async fn key_revoked_at<D>(dir: &D, key: &Key, at_ms: Option<i64>) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        keys: vec![key.clone()],
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    Ok(p.read_keys(|kr| key_end::revoked_at(kr.c, key, at_ms)))
}

/// `seat::person_at`: the person key `key` is at row `at` (the crate's
/// answer, as is: `Obj::Key` of the genesis key, or `None`).
///
/// `at` is read for its past alone: a receipt (`act:ack`) over several acts
/// is read as a row of no kind naming each of them (v63.3.0; before, it was
/// [`AskError::UndecidedAt`]).
///
/// # Errors
/// As [`person_keys`]. A row `at` that is not held is [`AskError::Waiting`].
pub async fn person_at<D>(
    dir: &D,
    key: &Key,
    at: &RowId,
) -> Result<Option<Obj<RowId, Key>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        rows: vec![*at],
        keys: vec![key.clone()],
        past_of_asked: true,
        answers_for: vec![key.clone()],
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    Ok(p.read(|sc, spec| {
        sc.g.idx(at)
            .and_then(|i| seat::person_at(sc, i, law, spec, key))
    }))
}

/// v63.3.0 (CC 3.3.6.4; the Kernel, 2026-12-18) — `seat::device_list_owed`:
/// **the rows of `person`'s device list a peer is owed**, read over every row
/// of the person, each with its instant (the rows about each of `keys`, every
/// key the list ever held), and the row `received`: a row a device signed as
/// the person that the peer may receive. The crate only asks whether the peer
/// received any such row, so one stands for all of them. Returned with the
/// ids an owed row cites that are not owed: a row of no list (a private
/// row), which the peer can never be given. Both are sorted.
///
/// The gates (who serves, who asks, what the peer may receive) are the
/// caller's ([`crate::ask::list_owed::list_owed_by_the_kernel`]).
///
/// # Errors
/// As [`person_keys`]; a `received` row whose past is not held is
/// [`AskError::Waiting`].
pub async fn device_list_owed<D>(
    dir: &D,
    person: &Key,
    keys: &[Key],
    received: &RowId,
) -> Result<(Vec<RowId>, Vec<RowId>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        rows: vec![*received],
        keys: keys.to_vec(),
        answers_for: vec![person.clone()],
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    Ok(p.read(|sc, spec| {
        let owed = seat::device_list_owed(sc, law, spec, person, std::slice::from_ref(received));
        let not_giveable: BTreeSet<RowId> = owed
            .iter()
            .filter_map(|id| sc.g.idx(id).map(|i| sc.g.row(i)))
            .flat_map(|r| names_of(r, &["also:cites"]))
            .filter(|c| !owed.contains(c))
            .collect();
        (
            owed.into_iter().collect(),
            not_giveable.into_iter().collect(),
        )
    }))
}

/// v62.3.0 (CIRISPersist#1323) — [`key_of_voice_at`] at the held row `at`,
/// over the rows presented for it. `false` where `at` is not held.
///
/// # Errors
/// As [`person_keys`].
pub async fn key_of_voice_at_row<D>(
    dir: &D,
    key: &Key,
    voice: &Key,
    at: &RowId,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    key_of_voice_in(dir, key, voice, at, None).await
}

/// [`key_of_voice_at_row`] of a voice in the room `room` ([`person_keys_in`]).
///
/// # Errors
/// As [`key_of_voice_at_row`].
pub(crate) async fn key_of_voice_in<D>(
    dir: &D,
    key: &Key,
    voice: &Key,
    at: &RowId,
    room: Option<&str>,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        rows: vec![*at],
        keys: vec![key.clone(), voice.clone()],
        answers_for: vec![key.clone()],
        at_room: room.map(str::to_owned),
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    Ok(p.read(|sc, spec| {
        sc.g.idx(at)
            .is_some_and(|i| key_of_voice_at(sc, i, law, spec, key, voice))
    }))
}

/// [`key_of_voice_at_row`] for several `(key, voice)` claims at once: ONE
/// fold over the rows presented for `at`, one answer per claim, in order.
/// Every answer is `false` where `at` is not held.
///
/// # Errors
/// As [`person_keys`].
pub async fn keys_of_voices_at_row<D>(
    dir: &D,
    claims: &[(Key, Key)],
    at: &RowId,
) -> Result<Vec<bool>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if claims.is_empty() {
        return Ok(Vec::new());
    }
    let mut keys: Vec<Key> = Vec::new();
    for (k, v) in claims {
        for x in [k, v] {
            if !keys.contains(x) {
                keys.push(x.clone());
            }
        }
    }
    let seed = Seed {
        rows: vec![*at],
        keys,
        answers_for: claims.iter().map(|(k, _)| k.clone()).collect(),
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    Ok(p.read(|sc, spec| {
        let Some(i) = sc.g.idx(at) else {
            return vec![false; claims.len()];
        };
        claims
            .iter()
            .map(|(k, v)| key_of_voice_at(sc, i, law, spec, k, v))
            .collect()
    }))
}

/// v63.4.0 — the rows a key-grant reading asks the Kernel over: `rows` and the
/// key lanes of `keys`, with the rows of `room` where the grant is placed in
/// one (its founding row's id is answered beside them).
///
/// # Errors
/// As [`concluded_room_with`] and [`person_keys`].
pub(crate) async fn presented_for_grant<D>(
    dir: &D,
    room: Option<&GroupId32>,
    rows: Vec<RowId>,
    keys: Vec<Key>,
) -> Result<(Presented, Option<RowId>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let founding = match room {
        Some(r) => Some(find_room(dir, r).await?),
        None => None,
    };
    let seed = Seed {
        founding,
        rows,
        keys,
        prune_stalled: founding.is_some(),
        ..Seed::default()
    };
    Ok((present_for(dir, &seed).await?, founding))
}

/// v62.0.3 — `seat::deferral_seat_at`: the seat `attester` holds for
/// `agent`'s deferrals at the held row `head` (the head a `deferral:response`
/// names in `refs.head`), read over the concluded rows in `head`'s past, in
/// `domain` when the deferral names one. `None` where `head` is not held or
/// did not conclude: the reading waits on it. The kernel's
/// `amendment::profile` takes this reading as its `Seated`.
///
/// # Errors
/// As [`person_keys`].
pub async fn deferral_seat_at<D>(
    dir: &D,
    head: &RowId,
    agent: &Key,
    attester: &Key,
    domain: Option<&str>,
) -> Result<Option<seat::DeferralSeat>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        rows: vec![*head],
        keys: vec![agent.clone(), attester.clone()],
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    Ok(p.read(|sc, spec| seat::deferral_seat_at(sc, law, spec, head, agent, attester, domain)))
}

/// Whether the crate concludes row `row` over the rows it needs (its past and
/// the key lane of the keys it names).
///
/// # Errors
/// As [`person_keys`].
pub async fn row_concluded<D>(dir: &D, row: &RowId) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(row_reading(dir, row).await? == RowReading::Concluded)
}

/// [`row_concluded`] in the room `room` (its group id, as text), whichever name of it the row
/// states.
///
/// # Errors
/// As [`row_concluded`].
pub(crate) async fn row_concluded_in<D>(dir: &D, row: &RowId, room: &str) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(row_reading_in(dir, row, Some(room)).await? == RowReading::Concluded)
}

/// Whether a row concluded AND, where it is a self roster's counted change,
/// landed: Kernel 0.6.12 `seat::stands`, which reads `seat::quorum_standing`
/// (CC 3.3.6.4: a strict majority of the roster approving, the proposer
/// counted). Every other row stands as it concluded.
fn stands_id(sc: &Concluded<'_, PRow>, law: &SeatLaw, spec: &PersistCut<'_>, id: &RowId) -> bool {
    sc.g.idx(id).is_some_and(|i| seat::stands(sc, law, spec, i))
}

/// What the seat lane reads of one row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowReading {
    /// The crate concludes it.
    Concluded,
    /// CC 3.2 (K39): a geographic room's version, or a counted widening over
    /// one, that adds a member the Kernel's `location::admits_member` does
    /// not admit: it concludes nothing (the held reason
    /// `geographic_member_unlocated`).
    GeographicMemberUnlocated,
    /// Not concluded.
    NotConcluded,
}

/// [`row_concluded`], telling the K39 verdict apart.
///
/// # Errors
/// As [`row_concluded`].
pub async fn row_reading<D>(dir: &D, row: &RowId) -> Result<RowReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    row_reading_in(dir, row, None).await
}

async fn row_reading_in<D>(dir: &D, row: &RowId, room: Option<&str>) -> Result<RowReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        rows: vec![*row],
        at_room: room.map(str::to_owned),
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    if p.geographic_held.contains(row) {
        return Ok(RowReading::GeographicMemberUnlocated);
    }
    let law = p.law;
    Ok(if p.read(|sc, spec| stands_id(sc, law, spec, row)) {
        RowReading::Concluded
    } else {
        RowReading::NotConcluded
    })
}

/// True iff the crate reads that occurrence's add as counted AND its seat as
/// not ended, over the self roster it belongs to: the row concluded as an
/// Offer (the one-row shape of an add; an occurrence naming its own identity
/// seats nothing and is not an add) and its `occurrence_key_id` is among the
/// live keys of its `identity_key_id` (`seat::person_keys`).
///
/// The door's `ConcludedOccurrences` trait (in `ask::admit`, not in this
/// tree) calls this.
///
/// # Errors
/// As [`person_keys`]; [`AskError::Undecided`] where the row is not an
/// `identity:occurrence`.
pub async fn occurrence_concluded<D>(dir: &D, occurrence_row: &RowId) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        rows: vec![*occurrence_row],
        ..Seed::default()
    };
    occurrence_read(dir, occurrence_row, &seed).await
}

/// v63.10.0 — [`occurrence_concluded`] on the list that its identity has in the room `at_room`, or
/// outside any room: a key that began another list in another room adds nobody to this one.
///
/// # Errors
/// As [`occurrence_concluded`].
pub(crate) async fn occurrence_concluded_in<D>(
    dir: &D,
    occurrence_row: &RowId,
    at_room: Option<&str>,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let identity = match rows::load_row(dir, occurrence_row).await? {
        rows::Loaded::Row(r) => text_member(&r, "identity_key_id"),
        _ => None,
    };
    let seed = Seed {
        rows: vec![*occurrence_row],
        answers_for: identity.into_iter().collect(),
        at_room: at_room.map(str::to_owned),
        ..Seed::default()
    };
    occurrence_read(dir, occurrence_row, &seed).await
}

async fn occurrence_read<D>(dir: &D, occurrence_row: &RowId, seed: &Seed) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let p = present_for(dir, seed).await?;
    let law = p.law;
    let Some(row) = p.rows().iter().find(|r| r.id == *occurrence_row) else {
        return Ok(false);
    };
    if !fam(row, P_OCCURRENCE) {
        return Err(AskError::Undecided {
            what: WHAT_NOT_OCCURRENCE,
        });
    }
    let (Some(identity), Some(key)) = (
        text_member(row, "identity_key_id"),
        text_member(row, "occurrence_key_id"),
    ) else {
        return Ok(false);
    };
    let is_add = row.seat.kind == SeatKind::Offer;
    Ok(is_add
        && p.read(|sc, spec| {
            stands_id(sc, law, spec, occurrence_row)
                && seat::person_keys(sc, law, spec, &identity).contains(&key)
        }))
}

// ---------------------------------------------------------------------------
// The reads a host asks by QUESTION. Each is a thin wrapper over the above;
// none decides anything, and each returns `Waiting` / `Undecided` exactly as
// the others do, never an empty answer on an error.
// ---------------------------------------------------------------------------

fn bytes_member(v: Option<&Value>, name: &str) -> Option<Vec<u8>> {
    v?.get_text(name)?.as_bytes().map(<[u8]>::to_vec)
}

/// One device key of an identity, with what its occurrence row writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// The device key (identity reference).
    pub key: Key,
    /// The `identity:occurrence` row that adds it (`None` for the identity's
    /// own genesis key, which no occurrence adds).
    pub occurrence_row: Option<RowId>,
    /// v62.3.0 (CIRISPersist#1323; the Constitution's ruling of 2026-12-07)
    /// — the heads of the identity's self roster (as [`WrapTo::roster_heads`]).
    /// A key grant to the key cites them (`refs.also.cites`), so the key is
    /// the identity's in the grant's causal past. Empty on history rows.
    pub roster_heads: Vec<RowId>,
    /// In `seat::person_keys(identity)`.
    pub live: bool,
    /// On the list now after a removal of this key that took effect (a
    /// concluded `identity:occurrence_revocation`): a device that returns to
    /// the list is not given earlier content by itself.
    pub returned: bool,
    /// `device_class`.
    pub device_class: Option<String>,
    /// `encryption_pubkeys.ml_kem_768`.
    pub ml_kem_768: Option<Vec<u8>>,
    /// `encryption_pubkeys.x25519`.
    pub x25519: Option<Vec<u8>>,
    /// `room_binding_xwing_pubkey` (X-Wing, 1216 bytes).
    pub room_binding_xwing_pubkey: Option<Vec<u8>>,
    /// Whether `occurrence_row` SEATS the key (an add of the key to the list).
    /// `false` for the identity's own first key, whose entry is filled from
    /// its own pair row (identity = occurrence key = the key): that row is
    /// kind `Other`, seats nothing, and a reader that needs the row that
    /// seats the key (the voice head, [`crate::ask::consent`]) must not take
    /// it for one.
    pub row_seats: bool,
}

fn device_of(row: Option<&PRow>, key: &Key, live: bool) -> Device {
    Device {
        key: key.clone(),
        occurrence_row: row.map(|r| r.id),
        row_seats: true,
        roster_heads: Vec::new(),
        live,
        returned: false,
        device_class: row.and_then(|r| text_member(r, "device_class")),
        ml_kem_768: row.and_then(|r| bytes_member(member(r, "encryption_pubkeys"), "ml_kem_768")),
        x25519: row.and_then(|r| bytes_member(member(r, "encryption_pubkeys"), "x25519")),
        room_binding_xwing_pubkey: row.and_then(|r| {
            member(r, "room_binding_xwing_pubkey")?
                .as_bytes()
                .map(<[u8]>::to_vec)
        }),
    }
}

/// The identity's device keys.
///
/// `history` false: the live ones, the crate's `seat::person_keys(identity)`,
/// each with the members its concluded occurrence row writes (where several
/// concluded rows add one key, the one with the latest stated `asserted_at`,
/// then the greatest row id: a selection, nothing is decided from it).
/// `history` true: every held `identity:occurrence` row whose
/// `identity_key_id` is the identity, one [`Device`] per row, `live` by
/// membership of its key in `person_keys`; ordered by stated instant, then id.
///
/// # Errors
/// As [`person_keys`].
pub async fn devices_of<D>(
    dir: &D,
    identity: &Key,
    history: bool,
    reader: Reader<'_>,
) -> Result<Vec<Device>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    devices_of_in(dir, identity, None, history, reader).await
}

/// [`devices_of`] a seated voice in the room `room`, as [`person_keys_in`].
///
/// # Errors
/// As [`person_keys`].
pub(crate) async fn devices_of_in<D>(
    dir: &D,
    identity: &Key,
    room: Option<&str>,
    history: bool,
    reader: Reader<'_>,
) -> Result<Vec<Device>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        keys: vec![identity.clone()],
        answers_for: vec![identity.clone()],
        at_room: room.map(str::to_owned),
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    let (live_keys, concluded, heads): (BTreeSet<Key>, BTreeSet<RowId>, Vec<RowId>) =
        p.read(|sc, spec| {
            seats_of(sc, law, spec, reader, |seats, sc| {
                (
                    seat::person_keys(sc, law, spec, identity),
                    sc.cs().iter().map(|&i| sc.g.row(i).id).collect(),
                    voice_roster_heads(seats, sc, identity),
                )
            })
        });
    let mut occ: Vec<&PRow> = p
        .rows()
        .iter()
        .filter(|r| {
            fam(r, P_OCCURRENCE)
                && text_member(r, "identity_key_id").as_deref() == Some(identity.as_str())
        })
        .collect();
    occ.sort_by_key(|r| (r.asserted_at_ms, r.id));
    // Keys whose removal from this list took effect: a concluded revocation
    // (a held one that never concluded, e.g. by a signer with no standing,
    // is not one).
    let removed: BTreeSet<Key> = p
        .rows()
        .iter()
        .filter(|r| {
            fam(r, P_OCCURRENCE_REVOCATION)
                && concluded.contains(&r.id)
                && text_member(r, "identity_key_id").as_deref() == Some(identity.as_str())
        })
        .filter_map(|r| text_member(r, "occurrence_key_id"))
        .collect();
    if history {
        return Ok(occ
            .iter()
            .filter_map(|r| {
                let k = text_member(r, "occurrence_key_id")?;
                let live = live_keys.contains(&k);
                let mut d = device_of(Some(r), &k, live);
                d.returned = live && removed.contains(&k);
                Some(d)
            })
            .collect());
    }
    Ok(live_keys
        .iter()
        .map(|k| {
            let row = occ
                .iter()
                .rev()
                .find(|r| {
                    text_member(r, "occurrence_key_id").as_deref() == Some(k.as_str())
                        && r.seat.kind == SeatKind::Offer
                        && concluded.contains(&r.id)
                })
                .copied();
            // The identity's own first key: no add seats it. Its entry is
            // the newest pair row its OWN key signed (see [`own_pair_row`]).
            let (row, row_seats) = match row {
                Some(r) => (Some(r), true),
                None if k == identity => (
                    own_pair_row(&occ, &p, identity, &live_keys, &concluded),
                    false,
                ),
                None => (None, true),
            };
            let mut d = device_of(row, k, true);
            d.row_seats = row_seats;
            d.roster_heads.clone_from(&heads);
            d.returned = removed.contains(k);
            d
        })
        .collect())
}

/// The newest pair row of `identity`'s own first key P: an
/// `identity:occurrence` whose `identity_key_id` and `occurrence_key_id` are
/// both P, that P's OWN KEY signed (a voice whose signing key is P: another
/// device of the person may sign as the person, and must not replace P's room
/// key, or an invitation would be sealed to somebody else), that the crate
/// concludes, and that no held `withdraws` / `supersedes` / `recants` by a
/// live key of the person ends. Latest stated instant, then greatest row id,
/// as for every other device. The row stays kind `Other`: it seats nothing,
/// so lists and counts do not change; `occ` is sorted by that order.
fn own_pair_row<'a>(
    occ: &[&'a PRow],
    p: &Presented,
    identity: &Key,
    live_keys: &BTreeSet<Key>,
    concluded: &BTreeSet<RowId>,
) -> Option<&'a PRow> {
    let ended = |id: &RowId| {
        p.rows().iter().any(|w| {
            matches!(w.row_type.as_str(), "withdraws" | "supersedes" | "recants")
                && w.names.contains(id)
                && w.voices.iter().any(|v| live_keys.contains(&v.key))
        })
    };
    occ.iter()
        .rev()
        .find(|r| {
            text_member(r, "occurrence_key_id").as_deref() == Some(identity.as_str())
                && r.voices.iter().any(|v| v.key == *identity)
                && concluded.contains(&r.id)
                && !ended(&r.id)
        })
        .copied()
}

/// The identities the occurrence rows (an add or its revocation) held in `p`
/// name for `key`: the persons it is, or was, a device of.
fn identities_named(p: &Presented, key: &Key) -> BTreeSet<Key> {
    identities_where(p, key, |r| {
        fam(r, P_OCCURRENCE) || fam(r, P_OCCURRENCE_REVOCATION)
    })
}

/// The identities the adds held in `p` name for `key` that `key` signed too: an
/// add counts with the added key's own voice alone.
pub(super) fn identities_accepted(p: &Presented, key: &Key) -> BTreeSet<Key> {
    identities_where(p, key, |r| is_accepted_add(r, key))
}

/// Whether `r` is an add that `key` signed.
fn is_accepted_add(r: &PRow, key: &Key) -> bool {
    fam(r, P_OCCURRENCE) && r.voices.iter().any(|v| v.key == *key)
}

/// `p` read for `person` alone: the founding record of every other person's
/// device list is a row of no kind, so the Kernel reads `person`'s list without
/// the others. A statement names its person, so a key on two persons' lists
/// speaks for the one named. An agent's record founds no such list and stays.
/// `None` where no other list is held.
pub(super) fn read_for_person(p: &Presented, person: &Key) -> Option<Presented> {
    let other = |r: &PRow| {
        fam(r, P_KEY_RECORD)
            && is_founding(r)
            && r.seat.scope.as_deref() == Some("self")
            && r.signer != *person
    };
    p.rows().iter().any(other).then(|| {
        p.mapped(|r| {
            if other(r) {
                r.seat = Default::default();
            }
        })
    })
}

/// Whether `person`'s list has or had `key` (the Kernel's `seat::linked_keys`),
/// by an add `key` signed too. Never by an add of a key that was an agent's
/// there (CIRISConstitution#335): what the key says of itself after the add
/// changes nothing in it.
pub(super) fn was_listed(p: &Presented, key: &Key, person: &Key) -> bool {
    let law = p.law();
    identities_accepted(p, key).contains(person)
        && p.read(|sc, spec| {
            let as_a_persons =
                |r: &PRow| is_accepted_add(r, key) && !seat::kinds_at(sc, law, &r.id, key).1;
            identities_where(p, key, as_a_persons).contains(person)
                && seat::linked_keys(sc, law, spec, key).contains(person)
        })
}

/// Whether `key` signed the founding record of a list of its own held in `p`.
pub(super) fn founded_a_list(p: &Presented, key: &Key) -> bool {
    p.rows()
        .iter()
        .any(|r| fam(r, P_KEY_RECORD) && r.signer == *key && is_founding(r))
}

fn identities_where(p: &Presented, key: &Key, keep: impl Fn(&PRow) -> bool) -> BTreeSet<Key> {
    let mut cands: BTreeSet<Key> = BTreeSet::new();
    for r in p.rows().iter().filter(|r| keep(r)) {
        if text_member(r, "occurrence_key_id").as_deref() == Some(key.as_str()) {
            cands.extend(text_member(r, "identity_key_id"));
        }
    }
    cands
}

/// v62.0.5 — `rows` (with their past) and the key lane of `key` AND of every
/// identity the key's occurrence rows name (its self rosters, the evicted
/// ones too), presented as every seat ask presents them. The set a row's
/// signer is read for its person in ([`crate::ask::party::party_at`]).
///
/// # Errors
/// As [`presented_over`].
pub(super) async fn presented_with_identities<D>(
    dir: &D,
    rows: Vec<RowId>,
    key: &Key,
) -> Result<Presented, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let first = presented_over(dir, rows.clone(), vec![key.clone()]).await?;
    let mut keys: Vec<Key> = vec![key.clone()];
    keys.extend(identities_named(&first, key));
    presented_over(dir, rows, keys).await
}

/// The identity a device key acts for, or `None`. The crate's `person_at`
/// needs a row to be asked at; none is chosen here. Instead each identity the
/// key's occurrence rows name (and the key itself) is asked
/// `seat::person_keys`, and the key's person is the one whose live keys hold
/// it: exactly one, else `None` (the crate reads two persons as none).
///
/// `_reader`: the crate's `person_keys` is the same for every reader (the
/// links, key ends and finality are not a reader's), so both readers get the
/// same answer; the parameter is required so a caller states whose question
/// it asks.
///
/// v63.10.0 — `None` as well for a key of a voice whose first key began lists in several rooms:
/// outside a room it is nobody's, and anybody can make one. An add that the key did not sign
/// itself puts it on no list and says nothing of whose it is.
///
/// # Errors
/// As [`person_keys`].
pub async fn person_of_key<D>(
    dir: &D,
    key: &Key,
    _reader: Reader<'_>,
) -> Result<Option<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    person_of_key_in(dir, key, None).await
}

/// [`person_of_key`] of a key of this node's own host, asked in the room that its own records
/// name ([`room_of_own_key`]), and that room. Whatever the first key of its voice signed of other
/// rooms, it goes on as its voice there. Of somebody else's key this says what they wrote.
///
/// # Errors
/// As [`person_keys`].
pub(crate) async fn person_of_own_key<D>(
    dir: &D,
    key: &Key,
) -> Result<Option<(Key, Option<String>)>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let room = room_of_own_key(dir, key).await?;
    let person = person_of_key_in(dir, key, room.as_deref()).await?;
    Ok(person.map(|p| (p, room)))
}

/// [`person_of_key`], the lists asked in the room `room`, as [`person_keys_in`].
///
/// # Errors
/// As [`person_keys`].
pub(crate) async fn person_of_key_in<D>(
    dir: &D,
    key: &Key,
    room: Option<&str>,
) -> Result<Option<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        keys: vec![key.clone()],
        answers_for: vec![key.clone()],
        at_room: room.map(str::to_owned),
        ..Seed::default()
    };
    let p = match present_for(dir, &seed).await {
        Err(e) if is_of_two_rooms(&e) => return Ok(None),
        p => p?,
    };
    let law = p.law;
    // The identities whose adds the key signed too. A key that is no one's
    // device is its own identity; a key that IS a device (even an evicted one)
    // is never counted as its own identity: `person_keys` of an evicted key
    // reads it as a bare key of its own.
    let mut cands = identities_accepted(&p, key);
    if cands.is_empty() {
        cands.insert(key.clone());
    }
    let hit: Vec<Key> = p.read(|sc, spec| {
        cands
            .iter()
            .filter(|c| seat::person_keys(sc, law, spec, c).contains(key))
            .cloned()
            .collect()
    });
    Ok(match hit.as_slice() {
        [one] => Some(one.clone()),
        _ => None,
    })
}

/// A room, by its group id and founding row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomRef {
    /// The group id asked about.
    pub group: GroupId32,
    /// The founding row (`seat::group_of`).
    pub room: RowId,
    /// The room's kind ([`ConcludedRoom::kind`]): a family and a community
    /// are both rooms; the caller's admission keeps them apart by this.
    pub kind: Option<CommunityKind>,
}

/// The rooms of an identity and the candidates that could not be answered.
#[derive(Debug)]
pub struct RoomsOf {
    /// Rooms whose roster seats the identity.
    pub rooms: Vec<RoomRef>,
    /// Candidate rooms whose answer is `Waiting` / `Undecided` / other:
    /// never dropped.
    pub undecided: Vec<(GroupId32, AskError)>,
}

/// The rooms this identity is seated in. Candidates are the groups named by
/// held membership rows whose `sub` is one of the identity's keys, and by held
/// roster rows that name one of those keys anywhere in their payload; each
/// candidate is asked `concluded_room` and kept when its roster seats the
/// identity.
/// SLOW(lead): the roster candidates are a whole-store scan.
///
/// # Errors
/// As [`person_keys`] for the identity's own keys; a candidate's error goes
/// to [`RoomsOf::undecided`].
pub async fn rooms_of<D>(dir: &D, identity: &Key) -> Result<RoomsOf, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut keys = person_keys(dir, identity).await?;
    keys.insert(identity.clone());
    let mut groups: BTreeSet<GroupId32> = BTreeSet::new();
    let membership = family_id(P_MEMBERSHIP);
    for k in &keys {
        let ids = rows::rows_about_in_family(dir, &membership, k).await?;
        let set = RowSet::gather(dir, &ids).await?;
        for r in set.rows.values() {
            groups.extend(text_member(r, "group").and_then(|g| group_id32(&g)));
        }
    }
    // v62.7.0 (CIRISPersist#1330) — by the family index, no scan.
    let ids: Vec<RowId> = rows::rows_by_family(dir, &family_id(P_ROSTER)).await?;
    let set = RowSet::gather(dir, &ids).await?;
    for r in set.rows.values() {
        let mut named = BTreeSet::new();
        keys_of_row(r, &mut named);
        if named.iter().any(|k| keys.contains(k)) {
            groups.extend(text_member(r, "group").and_then(|g| group_id32(&g)));
        }
    }
    let mut out = RoomsOf {
        rooms: Vec::new(),
        undecided: Vec::new(),
    };
    for g in groups {
        match concluded_room(dir, &g).await {
            Ok(cr) if cr.roster().contains(identity) => out.rooms.push(RoomRef {
                group: g,
                room: cr.room(),
                kind: cr.kind(),
            }),
            Ok(_) => {}
            Err(e) => out.undecided.push((g, e)),
        }
    }
    Ok(out)
}

/// A room's record as held, and its active roster.
#[derive(Debug)]
pub struct GroupView {
    /// The group id asked about.
    pub group: GroupId32,
    /// The founding row.
    pub room: RowId,
    /// The founding row's `name`.
    pub name: Option<String>,
    /// The founding row's `group_kind`.
    pub group_kind: Option<String>,
    /// The founders it names: `duty_holders.founder` and every `members[]`
    /// entry whose `role` is `founder`.
    pub founders: BTreeSet<Key>,
    /// The founding row's declared `consensus_protocol`.
    pub consensus_protocol: Option<String>,
    /// `Seats::roster(room)` over the concluded set.
    pub roster: BTreeSet<Key>,
}

impl GroupView {
    /// Whether a key (a thumbprint) is a member: [`room_member`].
    ///
    /// # Errors
    /// As [`room_member`].
    pub async fn is_member<D>(&self, dir: &D, key_thumbprint: [u8; 32]) -> Result<Member, AskError>
    where
        D: FederationDirectory + ?Sized,
    {
        room_member(dir, &self.group, key_thumbprint, Reader::Everyone).await
    }
}

/// The room's record as held and its active roster.
///
/// # Errors
/// As [`concluded_room`].
pub async fn group_view<D>(dir: &D, room: &GroupId32) -> Result<GroupView, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cr = concluded_room(dir, room).await?;
    let f = cr
        .presented()
        .rows()
        .iter()
        .find(|r| r.id == cr.room())
        .ok_or(AskError::NoRoom)?;
    let mut founders: BTreeSet<Key> = BTreeSet::new();
    if let Some(Value::Array(ms)) = member(f, "members") {
        for m in ms {
            let is_founder = m.get_text("role").and_then(Value::as_text) == Some("founder");
            if let (true, Some(k)) = (is_founder, m.get_text("key").and_then(Value::as_text)) {
                founders.insert(k.to_owned());
            }
        }
    }
    if let Some(dh) = member(f, "duty_holders").and_then(|d| d.get_text("founder")) {
        founders.extend(texts(dh).into_iter().map(str::to_owned));
    }
    Ok(GroupView {
        group: *room,
        room: cr.room(),
        name: text_member(f, "name"),
        group_kind: text_member(f, "group_kind"),
        founders,
        consensus_protocol: text_member(f, "consensus_protocol"),
        roster: cr.roster().clone(),
    })
}

/// A room's roster heads and its latest concluded roster change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterHeads {
    /// The crate's tips over the room (`Seats::tips`).
    pub heads: Vec<RowId>,
    /// The concluded row that changes the roster (`seat::roster_changes`)
    /// with the greatest stated `asserted_at` (ties: greatest id), and that
    /// instant in POSIX ms. A STATED instant: nothing is decided from it.
    pub latest_change: Option<(RowId, i64)>,
}

/// The room's roster heads and the stated instant of its latest concluded
/// roster change.
///
/// # Errors
/// As [`concluded_room`].
pub async fn roster_heads<D>(dir: &D, room: &GroupId32) -> Result<RosterHeads, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cr = concluded_room(dir, room).await?;
    Ok(heads_of(&cr))
}

/// The roster heads of a concluded room, as the kernel's `tips` gives them.
fn heads_of(cr: &ConcludedRoom) -> RosterHeads {
    let obj = Obj::Row(cr.room());
    let instants: BTreeMap<RowId, i64> = cr
        .presented()
        .rows()
        .iter()
        .map(|r| (r.id, r.asserted_at_ms))
        .collect();
    cr.read(|seats, c| {
        let heads = seats
            .tips(&obj)
            .into_iter()
            .map(|i| c.g.row(i).id)
            .collect();
        let latest_change = seat::roster_changes(seats, &obj)
            .into_iter()
            .filter_map(|(id, _)| instants.get(&id).map(|t| (*t, id)))
            .max()
            .map(|(t, id)| (id, t));
        RosterHeads {
            heads,
            latest_change,
        }
    })
}

/// A held admission or removal over a room that has not concluded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// The row.
    pub row: RowId,
    /// Its leaf: `widening` or `removal`.
    pub leaf: String,
    /// The keys of the statements held on it so far.
    pub voices: Vec<Key>,
    /// v62.0.3 — rows its past names that this node does not hold (or holds
    /// and cannot present yet): the room read leaves it out until they land.
    /// Empty for a row whose past is all held.
    pub waiting_on: Vec<RowId>,
}

/// The room's held `membership:widening` / `membership:removal` rows the crate
/// does not conclude, as a plain listing: no judgement of whether they will.
///
/// # Errors
/// As [`concluded_room`].
pub async fn pending_of<D>(dir: &D, room: &GroupId32) -> Result<Vec<Pending>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cr = concluded_room(dir, room).await?;
    let rows = cr.presented().rows();
    let superseded = cr.read(|_, c| restarted_rows(rows, c, cr.roster()));
    Ok(cr
        .read(|_, c| {
            rows.iter()
                .filter(|r| fam(r, P_MEMBERSHIP))
                .filter_map(|r| {
                    let leaf = membership_leaf(r)?;
                    (matches!(leaf.as_str(), "widening" | "removal") && !c.concluded_id(&r.id))
                        .then(|| Pending {
                            row: r.id,
                            leaf,
                            voices: r.voices.iter().map(|v| v.key.clone()).collect(),
                            waiting_on: Vec::new(),
                        })
                })
                .collect::<Vec<_>>()
        })
        .into_iter()
        .filter(|p| !superseded.contains(&p.row))
        .chain(cr.presented().stalled.iter().filter_map(|st| {
            if !fam(&st.row, P_MEMBERSHIP) || !st.seated {
                return None;
            }
            let leaf = membership_leaf(&st.row)?;
            matches!(leaf.as_str(), "widening" | "removal").then(|| Pending {
                row: st.row.id,
                leaf,
                voices: st.row.voices.iter().map(|v| v.key.clone()).collect(),
                waiting_on: st.lacks.clone(),
            })
        }))
        .collect())
}

/// v63.10.0 — **the rows members signed that the reading of the room goes on without**, each with
/// the rows it waits for: a change of the room among them (as [`pending_of`]), an eviction, an
/// objection, the end of a key. Each counts once what it waits for is held. A host fetches those
/// rows, and may put off a mint while the end of a member is among them (the Kernel,
/// 2026-12-30: until then the member is still on the roster here). One that waits for nothing
/// (`lacks` is empty) is whole, and the rules have no reading for its shape yet: a receipt over
/// several acts, a conferral of several duties, a resignation from a seat taken twice.
///
/// # Errors
/// As [`concluded_room`].
pub async fn rows_left_out<D>(dir: &D, room: &GroupId32) -> Result<Vec<LeftOutRow>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cr = concluded_room(dir, room).await?;
    let p = cr.presented();
    let waiting = p.stalled.iter().filter(|s| s.seated);
    let mut out: Vec<LeftOutRow> = waiting
        .map(|s| LeftOutRow {
            row: s.row.id,
            lacks: s.lacks.clone(),
        })
        .collect();
    out.extend(p.unread.iter().map(|row| LeftOutRow {
        row: *row,
        lacks: Vec::new(),
    }));
    out.sort_by_key(|l| l.row);
    out.dedup();
    Ok(out)
}

/// The leaf, the member and the acceptances of a membership change.
type SameChange = (String, String, Vec<RowId>);

/// What makes two membership rows the same change: the leaf, the member and,
/// for a widening, the acceptances it cites. No stated time is read.
fn change_of(row: &PRow, rows: &[PRow]) -> Option<SameChange> {
    let leaf = membership_leaf(row)?;
    if !matches!(leaf.as_str(), "widening" | "removal") {
        return None;
    }
    let member = text_member(row, "member")?;
    let mut acceptances: Vec<RowId> = if leaf == "widening" {
        names_of(row, &[ROLE_CITES])
            .into_iter()
            .filter(|id| {
                rows.iter().any(|r| {
                    r.id == *id
                        && fam(r, P_MEMBERSHIP)
                        && membership_leaf(r).as_deref() == Some("acceptance")
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    acceptances.sort();
    Some((leaf, member, acceptances))
}

/// The indexes of the concluded removals of a member voice's room key (an
/// `identity:occurrence_revocation` of a voice that is on the roster).
fn landed_removals(c: &Concluded<'_, PRow>, roster: &BTreeSet<Key>) -> Vec<usize> {
    c.cs()
        .iter()
        .copied()
        .filter(|&i| {
            let r = c.g.row(i);
            fam(r, P_OCCURRENCE_REVOCATION)
                && text_member(r, "identity_key_id").is_some_and(|k| roster.contains(&k))
        })
        .collect()
}

/// The rows a held restart of the same change replaces in the list of pending
/// changes: a held row of the same change whose past holds a landed removal of
/// a voice's room key that the row's past does not. A change proposed again
/// with nothing of the kind behind it hides nothing.
fn restarted_rows(
    rows: &[PRow],
    c: &Concluded<'_, PRow>,
    roster: &BTreeSet<Key>,
) -> BTreeSet<RowId> {
    let removals = landed_removals(c, roster);
    let mut out = BTreeSet::new();
    if removals.is_empty() {
        return out;
    }
    let keyed: Vec<(&PRow, SameChange)> = rows
        .iter()
        .filter(|r| fam(r, P_MEMBERSHIP))
        .filter_map(|r| change_of(r, rows).map(|k| (r, k)))
        .collect();
    for (old, key) in &keyed {
        let Some(o) = c.g.idx(&old.id) else { continue };
        for (new, other) in &keyed {
            if new.id == old.id || other != key {
                continue;
            }
            let Some(n) = c.g.idx(&new.id) else { continue };
            if removals
                .iter()
                .any(|&r| c.g.in_past(r, n) && !c.g.in_past(r, o) && r != o)
            {
                out.insert(old.id);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The owner reading (CC 3.2), for an occurrence's placement (0.5.4)
// ---------------------------------------------------------------------------

/// What the seat lane says of a node key's owner bindings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnerReading {
    /// `Seats::owner(node)`: the one owner, `None` for none or for two live
    /// owners.
    pub owner: Option<Key>,
    /// The asked binding rows the lane keeps live: concluded offers of the
    /// `owner` seat over the node, held by the one owner. A withdrawn,
    /// re-bound or rival binding is not here.
    pub live: Vec<RowId>,
    /// `seat::nodes_of` of every key the gathered rows name or are signed by:
    /// the node keys each owns. A key that owns no node is not in the map.
    pub nodes_of: BTreeMap<Key, BTreeSet<Key>>,
}

/// v62.0.3 (Kernel K22; CC 2.4.1.1 rule 5) — **the agent key's live owner
/// at a withdrawal's head**: the crate's `seat::live_binding_at` over the
/// concluded set of the HEAD row's own past (the head included), at the
/// instant the head states (`seat::live_binding` where it states none),
/// passed through unchanged: `None` for two owners, a withdrawn or unseated
/// binding, a revoked key, or a head not held.
///
/// # Errors
/// As [`person_keys`]: a head whose past is not all held is
/// [`AskError::Waiting`].
pub async fn live_binding_at_head<D>(
    dir: &D,
    head: &RowId,
    agent: &Key,
) -> Result<Option<(Key, BTreeSet<RowId>)>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let seed = Seed {
        rows: vec![*head],
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    let at = p
        .rows()
        .iter()
        .find(|r| r.id == *head)
        .map(|r| r.asserted_at_ms);
    Ok(p.read(|sc, spec| match at {
        Some(t) => seat::live_binding_at(sc, law, spec, agent, &t),
        None => seat::live_binding(sc, law, spec, agent),
    }))
}

/// The owner reading of `node` over its held owner-binding rows `bindings`
/// (the caller finds them by key: `rows_about_in_family` over the ownership
/// family) and the key lane of the keys they name. The crate answers; nothing
/// here decides which binding is live.
///
/// # Errors
/// As [`person_keys`]: a named row not held is [`AskError::Waiting`], never an
/// empty answer. A binding held in one voice is left out and nothing waits on
/// it (v63.4.0, CC 3.2): a node with nothing else has no owner.
pub async fn owner_reading<D>(
    dir: &D,
    node: &Key,
    bindings: &[RowId],
    reader: Reader<'_>,
) -> Result<OwnerReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    owner_reading_in(dir, node, bindings, None, reader).await
}

/// [`owner_reading`] with the node's other owner bindings `left_out` of the
/// reading (no decision made on them): the bindings of one room read on
/// their own, the node's general binding and its bindings in other rooms
/// set aside. What ends a binding (a withdrawal, the owner's revocation, a
/// re-binding among `bindings`) stays in the reading.
///
/// # Errors
/// As [`owner_reading`].
pub(crate) async fn owner_reading_leaving_out<D>(
    dir: &D,
    node: &Key,
    bindings: &[RowId],
    left_out: BTreeSet<RowId>,
    room: &GroupId32,
) -> Result<OwnerReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(
        dir,
        Box::pin(owner_reading_seeded(
            dir,
            node,
            bindings,
            None,
            Some((left_out, *room)),
            Reader::Everyone,
        )),
    )
    .await
}

/// [`owner_reading`] over the rows of `allowed` only, where given (v62.8.0).
///
/// # Errors
/// As [`owner_reading`].
pub async fn owner_reading_in<D>(
    dir: &D,
    node: &Key,
    bindings: &[RowId],
    allowed: Option<&BTreeSet<RowId>>,
    reader: Reader<'_>,
) -> Result<OwnerReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // One read door for the whole reading: the binding checks before the
    // gather load rows too, and under the kept state they are answered from
    // memory and share its proof memo (nested doors keep the outer state).
    rows::held(
        dir,
        Box::pin(owner_reading_seeded(
            dir, node, bindings, allowed, None, reader,
        )),
    )
    .await
}

/// [`owner_reading_in`] with `in_room` given: the rows it leaves out, no
/// decision made, and the room the owner is asked in. `None`: the reading
/// decides, and asks the general owner.
async fn owner_reading_seeded<D>(
    dir: &D,
    node: &Key,
    bindings: &[RowId],
    allowed: Option<&BTreeSet<RowId>>,
    in_room: Option<(BTreeSet<RowId>, GroupId32)>,
    reader: Reader<'_>,
) -> Result<OwnerReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // v62.8.0 — the callers find these rows by an index (`sub`, family): a
    // row no statement of which is proven is no voice and is not part of the
    // reading, and does not make it wait. A binding held only as a voice
    // whose author has stated nothing STAYS: a caller may pass it by id, and
    // a row asked for by id waits for its author (the lane's own find of it
    // is left out by `leave_out_unauthored`). So this is not
    // `rows::drop_unproven`, which drops both.
    //
    // v63.5.0 — a room key's binding is the node's place in ONE room and no
    // rival of the person's own: read together they are two owners, so none.
    // Set aside HERE, so that no caller can forget it; a reading of one room
    // says so by giving `left_out` itself.
    let (left_out, room) = in_room.unzip();
    let outside: Vec<RowId> = if left_out.is_none() {
        crate::ask::audience::outside_rooms(dir, bindings).await?
    } else {
        bindings.to_vec()
    };
    let bindings: &[RowId] = &outside;
    let mut bindings_proven: Vec<RowId> = Vec::with_capacity(bindings.len());
    // 63.1.0: the keys that signed a binding are read too, so a signer's own
    // end of its key (a key revocation it signed, which no binding names) is
    // in the reading and the Kernel decides whether the binding stands.
    let mut keys: Vec<Key> = vec![node.clone()];
    for id in bindings {
        // Every held statement's key, presentable or not (a binding with the
        // owner's statement alone is not presentable yet).
        for st in dir.edition2_voices(id).await? {
            if let Some(kid) = crate::federation::edition2::ingest::statement_kid(&st) {
                let k = identity_ref(&kid);
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
        let loaded = rows::load_row(dir, id).await?;
        if !matches!(loaded, rows::Loaded::Unproven { .. }) {
            bindings_proven.push(*id);
        }
    }
    let bindings: &[RowId] = &bindings_proven;
    let (rows, found) = asked_and_found(dir, node, bindings.iter().copied()).await?;
    let seed = Seed {
        rows,
        found,
        keys,
        allowed: allowed.cloned(),
        owner_node: Some(node.clone()),
        left_out,
        at_room: room.map(|r| group_text(&r)),
        ..Seed::default()
    };
    let p = present_for(dir, &seed).await?;
    let law = p.law;
    let question = format!("owner {node:?} {bindings:+?} {room:?} {reader:?}");
    let ask = || {
        p.read(|sc, spec| {
            // The Kernel's own answer: the one owner and every binding row of
            // it still in force (withdrawals, re-bindings and the owner's
            // revocation applied), cut down to the bindings asked for.
            // whose a node is, for `reader`
            let (owner, in_force) =
            // 63.1.0 (Kernel 0.7.6, ADOPTING): the LIVE binding, which also
            // drops a binding whose signing key revoked itself and reads the
            // node key's own revocation; `Seats::owner_binding` is the raw
            // seat reading and reads no key's own end.
            // v63.6.0 (Kernel 0.12): in a room, the owner is the room key bound
            // there; the person's own binding and its end say nothing of it.
            match seats_of(sc, law, spec, reader, |_, c| match &room {
                Some(g) => seat::live_binding_in(c, law, spec, node, &Obj::Row(RowId(*g))),
                None => seat::live_binding(c, law, spec, node),
            }) {
                Some((o, ids)) => (Some(o), ids),
                None => (None, BTreeSet::new()),
            };
            let live: Vec<RowId> = p
                .rows()
                .iter()
                .filter(|r| bindings.contains(&r.id) && in_force.contains(&r.id))
                .map(|r| r.id)
                .collect();
            let mut keys: BTreeSet<Key> = BTreeSet::new();
            for r in p.rows() {
                keys.extend(r.voices.iter().map(|v| v.key.clone()));
                keys.insert(r.sub.clone());
                keys.extend(r.seat.to.iter().cloned());
            }
            // 63.1.0: only keys that own a node. A key with none is left out,
            // so a stranger's row that merely names a key (its own key record,
            // a voice the door holds but does not count) changes no answer.
            let nodes_of = keys
                .into_iter()
                .map(|k| {
                    let n = seat::nodes_of(sc, law, spec, &k);
                    (k, n)
                })
                .filter(|(_, n)| !n.is_empty())
                .collect();
            OwnerReading {
                owner,
                live,
                nodes_of,
            }
        })
    };
    let reading = p.kept(&question, ask);
    Ok((*reading).clone())
}

/// v62.0.0 — **the room a room key is in**: the `room` that the held `key:record`s of
/// `key_thumbprint`'s key name (a room key's record names its room; an ordinary key record names
/// none). `None` when no held record of the key names one. v63.10.0 — also where they name
/// several, or the key began a person's list: it is no room key then, whatever it signed.
///
/// # Errors
/// [`AskError::Gather`].
pub async fn room_of_key<D>(
    dir: &D,
    key_thumbprint: [u8; 32],
) -> Result<Option<GroupId32>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let room = room_of_own_key(dir, &identity_ref(&key_thumbprint)).await?;
    Ok(room.as_deref().and_then(group_id32))
}

/// How a node stands in a room ([`node_member`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeStanding {
    /// The node's own key is a member.
    Itself(Member),
    /// The node is owned in the room by a member: the concluded owner binding
    /// placed there, and the member's answer. A member's key is a room key in a
    /// private room, and one of the person's own in an open one.
    Through {
        /// The concluded owner binding of the node. Its row says who signed it.
        binding: RowId,
        /// The member's answer ([`Member::Member`]), by a live key of theirs: in
        /// a private room the one that bound the node, if it is live, in an open
        /// one their first key, if that is.
        member: Member,
    },
    /// Neither.
    NotMember,
    /// A row the answer needs is not held or not presentable yet.
    Waiting {
        /// The rows.
        lacks: Vec<RowId>,
    },
}

/// v62.0.0 — **does a NODE stand in a room, and through which key**: its own
/// key is a member ([`room_member`]), or it is owned in the room by a key that
/// is a member. In a private room that is a member's room key (CC 3.1.3.2: a
/// node's room key "is a key owned in the room by a member's room key, through
/// the in-room owner-binding"). In an open room, whose members are persons, it
/// is a key of the person's own.
///
/// `Through` reads only a binding PLACED IN THIS ROOM. Such a binding states the room in `community_id`
/// or `family_id`, which is what `produce::owner_binding` writes for
/// `BindingScope::Community(room)` and `BindingScope::Family(room)`. A
/// binding at `BindingScope::Federation` (a plain announcement, CC 5.4.6)
/// states no room and never answers `Through`.
///
/// v63.10.0 — whose the node is in the room is asked by the one reading of
/// that, which what a node is owed is answered from too: a binding that was
/// taken back, or that a key put off a member's list signed in their name, is
/// none, and nobody else's row about the node makes the answer wait.
///
/// v63.10.1 — in an open room that is the reading of the node's one owner.
/// 63.10.0 asked for room keys alone, and answered `NotMember` there.
///
/// # Errors
/// [`AskError`] other than a wait.
pub async fn node_member<D>(
    dir: &D,
    room: &GroupId32,
    node_thumbprint: [u8; 32],
) -> Result<NodeStanding, AskError>
where
    D: FederationDirectory + ?Sized,
{
    match room_member(dir, room, node_thumbprint, Reader::Everyone).await? {
        m @ Member::Member { .. } => return Ok(NodeStanding::Itself(m)),
        Member::Waiting { lacks } => return Ok(NodeStanding::Waiting { lacks }),
        Member::NotMember => {}
    }
    let (node, here) = (identity_ref(&node_thumbprint), group_text(room));
    let bindings = crate::ask::audience::in_room_bindings(dir, &node, &here).await;
    let mut bindings = bindings.map_err(|e| e.of_a_seat("whose a node is in the room"))?;
    let cr = concluded_room(dir, room).await?;
    // v63.11.0 — asked of an open room alone: in a private one nobody sits by a key of their own,
    // and what that person's reading waits for is no matter of the room.
    if bindings.is_empty() && !cr.is_private() {
        let theirs = crate::ask::audience::owners_bindings_in(dir, &node, &here).await;
        match theirs.map_err(|e| e.of_a_seat("whose a node is"))? {
            Ok(theirs) => bindings = theirs,
            Err(lacks) => return Ok(NodeStanding::Waiting { lacks }),
        }
    }
    let mut waits = None;
    for b in bindings {
        // A voice is named by its first key, also once that is off its list: any key of the
        // voice stands for it, the one that bound the node before the others.
        let live = cr.keys_of.get(&b.voice).cloned().unwrap_or_default();
        let bound_it = b.key.filter(|k| live.contains(k));
        for key in bound_it.iter().chain(&live) {
            let Some(thumb) = identity_ref_thumbprint(key) else {
                continue;
            };
            match room_member(dir, room, thumb, Reader::Everyone).await? {
                m @ Member::Member { .. } => {
                    return Ok(NodeStanding::Through {
                        binding: b.row,
                        member: m,
                    })
                }
                Member::Waiting { lacks } => waits = waits.or(Some(lacks)),
                Member::NotMember => {}
            }
        }
    }
    Ok(
        waits.map_or(NodeStanding::NotMember, |lacks| NodeStanding::Waiting {
            lacks,
        }),
    )
}

// ---------------------------------------------------------------------------
// C. a duty holder's takedown (v62.0.3, lane-takedown)
// ---------------------------------------------------------------------------

/// The crate's reading of one `takedown_notice:{basis}` row over its room.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakedownReading {
    /// The notice row.
    pub notice: RowId,
    /// The room it is placed in: its founding row.
    pub room: RowId,
    /// The content row the crate reads the notice as taking down (`of()`).
    pub of: Option<RowId>,
    /// The crate concludes the notice: one holder of the `takedown` duty over
    /// the room signed it, at the newest counted change in its past, naming a
    /// content row of the room in its past (`seat::seat_rule`'s lone act).
    pub concluded: bool,
    /// `seat::act_in_force` for no reader: concluded, its signer's standing
    /// live, not reversed by a concluded `reconsideration`, not lifted by the
    /// members. A tombstone withholds only while this holds.
    pub in_force: bool,
    /// v63.10.0 — what the members' lift waits for, where it cannot be read yet, and a member's
    /// row about the notice that the crate cannot express. The notice stands meanwhile, and
    /// nothing is destroyed on it.
    pub lift_waits: Vec<RowId>,
    /// `RowSet::key` of the set read.
    pub over: [u8; 32],
}

/// v62.0.3 (CC 4.5.3, CC 4.5.5) — **is this takedown notice in force?** The
/// notice's room is gathered with the notice, its content row and every
/// reconsideration over the room, presented, and the crate asked
/// (`seat::act_in_force`), and then whether the members lifted it (CC 4.5.13,
/// [`crate::ask::moderation::act_standing`]): that count is over the instants this
/// node first held the notice and the objections at, which no row states. Nothing
/// here decides who holds `takedown` or `review`, nor whether a ruling reverses.
///
/// # Errors
/// [`AskError::Waiting`] when the notice is not held, or is held but waits on
/// a row this node does not hold (its content row among them);
/// [`AskError::NoRoom`] when the notice names no room this node holds; as
/// [`concluded_room`] otherwise.
pub async fn takedown_reading<D>(dir: &D, notice: &RowId) -> Result<TakedownReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let rows::Loaded::Row(n) = rows::load_row(dir, notice).await? else {
        return Err(AskError::Waiting {
            lacks: vec![*notice],
            not_presentable: Vec::new(),
        });
    };
    if !fam(&n, P_TAKEDOWN) {
        return Err(AskError::Undecided {
            what: "the row asked about is not a takedown_notice:{basis} row",
        });
    }
    let gid = text_member(&n, "community_id")
        .or_else(|| text_member(&n, "family_id"))
        .and_then(|g| group_id32(&g))
        .ok_or(AskError::NoRoom)?;
    let founding = find_room(dir, &gid).await?;
    let seed = Seed {
        founding: Some(founding),
        rows: vec![*notice],
        prune_stalled: true,
        ..Seed::default()
    };
    let presented = present_for(dir, &seed).await?;
    if let Some(s) = presented.stalled.iter().find(|s| s.row.id == *notice) {
        return Err(AskError::Waiting {
            lacks: s.lacks.clone(),
            not_presentable: Vec::new(),
        });
    }
    let law = presented.law;
    let (of, concluded, in_force) = presented.read(|sc, spec| {
        let Some(i) = sc.g.idx(notice) else {
            return (None, false, false);
        };
        (
            sc.g.row(i).seat.of_row,
            sc.concluded(i),
            seat::act_in_force(sc, law, spec, notice, None),
        )
    });
    let unread = presented.unread_about(notice, in_force);
    if let Some(row) = unread.filter(|_| concluded && !in_force) {
        return Err(AskError::UndecidedAt {
            what: WHAT_UNREAD_ABOUT,
            row,
        });
    }
    // What nobody can lift waits for no row about it.
    let mut lift_waits: Vec<RowId> = Vec::new();
    if super::moderation::can_be_lifted(dir, notice).await? {
        lift_waits.extend(unread);
    }
    let lifted = in_force
        && match super::moderation::lifted_by_the_members(dir, &gid, notice).await? {
            super::moderation::Lift::Lifted => true,
            super::moderation::Lift::Not => false,
            super::moderation::Lift::Unread(lacks) => {
                lift_waits.extend(lacks);
                false
            }
        };
    Ok(TakedownReading {
        notice: *notice,
        room: founding,
        of,
        concluded,
        in_force: in_force && !lifted,
        lift_waits,
        over: presented.over(),
    })
}

/// The held `membership:{stage}` rows about the signer of takedown notice
/// `notice` that the room read leaves out because their past is not all held
/// (a removal not yet presentable) and that a key with a live seat signed. While
/// there is one, the notice's standing is not settled and a delete waits; one
/// that nobody in the room signed holds nothing up. Read only.
///
/// # Errors
/// As [`takedown_reading`].
pub(crate) async fn stalled_membership_about_signer<D>(
    dir: &D,
    notice: &RowId,
) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let rows::Loaded::Row(n) = rows::load_row(dir, notice).await? else {
        return Err(AskError::Waiting {
            lacks: vec![*notice],
            not_presentable: Vec::new(),
        });
    };
    let gid = text_member(&n, "community_id")
        .or_else(|| text_member(&n, "family_id"))
        .and_then(|g| group_id32(&g))
        .ok_or(AskError::NoRoom)?;
    let founding = find_room(dir, &gid).await?;
    let seed = Seed {
        founding: Some(founding),
        rows: vec![*notice],
        prune_stalled: true,
        ..Seed::default()
    };
    let presented = present_for(dir, &seed).await?;
    let membership = family_id(P_MEMBERSHIP);
    // The row is about the signer's key or about the person the signer
    // speaks for; where the person cannot be read the answer waits.
    let mut speaks_for: BTreeSet<Key> = BTreeSet::new();
    speaks_for.insert(n.signer.clone());
    speaks_for.extend(person_of_key(dir, &n.signer, Reader::Everyone).await?);
    // A room key speaks for the member whose voice it is: the seated key
    // whose keys hold it. A room that cannot be read waits.
    let room = concluded_room(dir, &gid).await?;
    for (seated, keys) in room.keys_of() {
        if keys.contains(&n.signer) {
            speaks_for.insert(seated.clone());
        }
    }
    Ok(presented
        .stalled
        .iter()
        .filter(|s| s.seated && s.row.family == membership && speaks_for.contains(&s.row.sub))
        .map(|s| s.row.id)
        .collect())
}

/// v62.0.5 (CC ruling T1; CC 3.1.8.1) -- the owner-binding rows a row of the
/// agent names: its `refs.head` (the newest live binding) and its
/// `refs.further_heads` (the other live bindings of the same owner).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnerHeads {
    /// The newest live owner binding; `None` for an agent that has none.
    pub head: Option<RowId>,
    /// The other live bindings, newest first. Empty where `head` is `None`.
    pub further_heads: Vec<RowId>,
    /// v62.8.0 (CC rc24, 3.1.8.1 "A trace names its owner"; CC 3.3.6) -- the
    /// trace signer's own `identity:occurrence` rows that no held row of the
    /// same key supersedes, in row-id order. A trace names them under
    /// `refs.also.cites`, "so the build the agent ran is in the trace's causal
    /// past". Empty where the signer holds none: such a trace names none (the
    /// CC text: "a trace of an agent with neither names none").
    pub occurrences: Vec<RowId>,
}

/// The live owner bindings of `o` as [`OwnerHeads`]: the crate's `live` set
/// (never a withdrawn, re-bound or rival binding), the newest signed instant
/// (then the larger row id) first. Shared by the trace producer and, in
/// shape, by `consent_refs`.
///
/// # Errors
/// A row read failure.
pub async fn live_heads<D>(dir: &D, o: &OwnerReading) -> Result<OwnerHeads, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut live: Vec<(i64, RowId)> = Vec::new();
    for id in &o.live {
        if let rows::Loaded::Row(r) = rows::load_row(dir, id).await? {
            live.push((r.asserted_at_ms, *id));
        }
    }
    live.sort_by(|a, b| b.cmp(a));
    let mut it = live.into_iter().map(|(_, id)| id);
    Ok(OwnerHeads {
        head: it.next(),
        further_heads: it.collect(),
        occurrences: Vec::new(),
    })
}

/// v62.0.5 -- **the heads a trace row of `agent` names**: the agent's live
/// owner bindings by the existing owner reading ([`owner_reading`] over the
/// ownership rows about the agent). An agent with no owner names none.
///
/// # Errors
/// As [`owner_reading`].
pub async fn owner_heads<D>(dir: &D, agent: &Key) -> Result<OwnerHeads, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = rows::rows_about_in_family(dir, &family_id(super::claims::OWNERSHIP), agent).await?;
    let mut heads = if ids.is_empty() {
        OwnerHeads::default()
    } else {
        let o = owner_reading(dir, agent, &ids, Reader::Everyone).await?;
        live_heads(dir, &o).await?
    };
    heads.occurrences = occurrence_heads(dir, agent).await?;
    Ok(heads)
}

/// v62.8.0 (CC rc24, 3.1.8.1; CC 3.3.6) -- **the occurrence rows of `key`
/// that stand unsuperseded**: every held `identity:occurrence` row whose
/// `sub` is `key`, less those another such row names as its predecessor
/// (`refs.target` of a supersession, `refs.prev`). "An occurrence whose build
/// changes supersedes its row before it signs again, so the occurrence row in
/// a claim's causal past names the build its signer ran" (CC 3.3.6): a trace
/// cites these. Row-id order. A key with no occurrence row yields none.
///
/// Only the ones NOT addressed (CC rc24, 3.1.8.1: "the occurrence's row
/// addressed to no contact"): a row that carries `for_key_id` is for one
/// contact and is never cited, and does not supersede an unaddressed one in
/// this reading. More than one tip (a fork) are all returned: a reader never
/// picks one.
///
/// A held `identity:occurrence` counts only when a statement of the row is
/// the key's own: its `iss` is `key`, the identity its `identity_key_id`
/// names, and its kid is proven a key of that issuer (signed by the issuer's
/// genesis key, or by a key the issuer's key records prove,
/// `door::require_key_of_iss` over `key_directory_over`). A row any other
/// registered key wrote with `sub` = `key` is neither a tip nor a replacement
/// of one. LEFT OUT: a device key that only an occurrence binds (no
/// occurrence enters `key_directory_over`), so a row signed by such a key is
/// not counted here.
///
/// A WITHDRAWN occurrence is still a tip and is still cited, on purpose: the
/// trace cites the row that bound its signer to the build it ran, withdrawn
/// or not. A `withdraws` row of the family is never itself cited; whether the
/// occurrence stands is judged elsewhere, by the reader of the cited row.
///
/// # Errors
/// A row read failure.
pub async fn occurrence_heads<D>(dir: &D, key: &Key) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = rows::rows_about_in_family(
        dir,
        &family_id(crate::federation::edition2::occurrence::OCCURRENCE_FAMILY),
        key,
    )
    .await?;
    // Only a `scores` or a `supersedes` row is an occurrence; a `withdraws`
    // row of the family is never cited. The `for_key_id` is read from the
    // statement bytes read here.
    let mut open = Vec::with_capacity(ids.len());
    for id in ids {
        let mut kept = false;
        let mut addressed = false;
        for v in dir.edition2_voices(&id).await? {
            if let Ok(d) = rows::decode_statement(&v) {
                kept |= (d.row_type == crate::federation::types::attestation_type::SCORES
                    || d.row_type == crate::federation::types::attestation_type::SUPERSEDES)
                    && occurrence_voice_is_keys(dir, key, &d).await?;
            }
            if let Some((_, payload)) = crate::federation::edition2::liveness::statement_parts(&v) {
                addressed |= payload.get_text("for_key_id").is_some();
            }
        }
        if kept && !addressed {
            open.push(id);
        }
    }
    let ids = open;
    let mut tips = Vec::new();
    for id in &ids {
        let mut replaced = false;
        for role in ["target", "prev"] {
            for n in rows::rows_naming_role(dir, id, role).await? {
                if n != *id && ids.contains(&n) {
                    replaced = true;
                }
            }
        }
        if !replaced {
            tips.push(*id);
        }
    }
    Ok(tips)
}

/// Why a set of trace rows names no one owner (the Kernel's `OwnerSplit`,
/// with each row named by its POSITION in the rows asked, not its graph index).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerSplitAt {
    /// No rows asked.
    NoRows,
    /// The first row whose own causal past reads no owner (or that is not
    /// held): its position.
    NoOwner(usize),
    /// Two owners: the position of the FIRST row that reads the second one.
    Two(usize),
}

/// **The one owner `agent` has over each of `rows`' own causal past** (CC
/// 2.4.1.1 rule 5; CC 3.1.8.1): the Kernel's `seat::one_owner` over ONE
/// presentation of all the rows (and the agent's and the voices' key lane), by
/// causal past, never by instant. A withdrawal or re-binding that came after a
/// row is not in its past, so the row still reads the owner it named. A row
/// not held reads no owner. `rows` in completion order.
///
/// # Errors
/// As [`person_keys`]: a row whose past is not all held is
/// [`AskError::Waiting`].
pub async fn one_owner_of_rows<D>(
    dir: &D,
    agent: &Key,
    rows: &[RowId],
) -> Result<Result<Key, OwnerSplitAt>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if rows.is_empty() {
        return Ok(Err(OwnerSplitAt::NoRows));
    }
    let p0 = present_for(
        dir,
        &Seed {
            rows: rows.to_vec(),
            keys: vec![agent.clone()],
            ..Seed::default()
        },
    )
    .await?;
    // The owner's own key lane too: an owner that ended its key is no longer
    // the owner.
    let mut keys: BTreeSet<Key> = BTreeSet::new();
    keys.insert(agent.clone());
    for r in p0.rows() {
        keys.extend(r.voices.iter().map(|v| v.key.clone()));
        keys.extend(r.seat.to.iter().cloned());
    }
    let p = present_for(
        dir,
        &Seed {
            rows: rows.to_vec(),
            keys: keys.into_iter().collect(),
            ..Seed::default()
        },
    )
    .await?;
    let law = p.law;
    Ok(p.read(|sc, spec| {
        // A row not in the graph reads no owner.
        let mut ix: Vec<usize> = Vec::with_capacity(rows.len());
        for (pos, id) in rows.iter().enumerate() {
            match sc.g.idx(id) {
                Some(i) => ix.push(i),
                None => return Err(OwnerSplitAt::NoOwner(pos)),
            }
        }
        match seat::one_owner(sc, law, spec, agent, &ix) {
            Ok(o) => Ok(o),
            Err(seat::OwnerSplit::NoRows) => Err(OwnerSplitAt::NoRows),
            Err(seat::OwnerSplit::NoOwner(gi)) => Err(OwnerSplitAt::NoOwner(
                ix.iter().position(|i| *i == gi).unwrap_or(0),
            )),
            Err(seat::OwnerSplit::Two(_, b)) => {
                let per = seat::owner_at_rows(sc, law, spec, agent, &ix);
                Err(OwnerSplitAt::Two(
                    per.iter()
                        .position(|o| o.as_ref().is_some_and(|(k, _)| *k == b))
                        .unwrap_or(0),
                ))
            }
        }
    }))
}

/// Whether the statement `d` of an occurrence row is `key`'s own voice (see
/// [`occurrence_heads`]).
async fn occurrence_voice_is_keys<D>(
    dir: &D,
    key: &Key,
    d: &crate::federation::edition2::door::AdmittedRow,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let names_key = d
        .payload
        .get_text("identity_key_id")
        .and_then(Value::as_text)
        .is_some_and(|i| i == key);
    if d.iss != *key || !names_key {
        return Ok(false);
    }
    if crate::federation::edition2::ingest::kid_of_identity_ref(key) == Some(d.kid) {
        return Ok(true);
    }
    // v63.1.0: a removed device's row is the person's only where the removal
    // reaches it (Kernel 0.7.4: in its past, or named as trusted), the
    // Kernel's `seat::author_person_at` through `authority::speaks_for`.
    if let Ok(rows::Loaded::Row(r)) = rows::load_row(dir, &d.row_id).await {
        let device = identity_ref(&d.kid);
        match Box::pin(super::authority::speaks_for(
            dir,
            &r,
            &device,
            key,
            &[],
            None,
        ))
        .await?
        {
            super::authority::Speaks::Yes { party } if party == *key => {}
            _ => return Ok(false),
        }
    }
    // Over the row's own past (`seat::statement_voice_at`). A past not held
    // waits; any answer but `SpeaksFor` and `KidNotOfIss` is no voice of the key.
    let device = identity_ref(&d.kid);
    match super::party::statement_voice_in(dir, &d.row_id, &device, &d.iss, false, None).await {
        Ok(StatementVoice::SpeaksFor(party)) => Ok(party == *key),
        // Where the Kernel reads the key as not of the `iss` over the row's
        // past, the key records held decide: replaced by the Kernel's reading
        // of a seating from the rows held.
        Ok(StatementVoice::KidNotOfIss) => {
            let keys = super::admit::key_directory_over(dir, &[d.bytes.as_slice()]).await?;
            Ok(
                crate::federation::edition2::door::require_key_of_iss(&keys, &d.kid, &d.iss)
                    .is_ok(),
            )
        }
        Ok(_) | Err(AskError::Undecided { .. } | AskError::UndecidedAt { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod error_row_tests {
    use super::*;

    #[test]
    fn every_error_of_a_row_names_its_row() {
        let r = RowId([7; 32]);
        let at = AskError::UndecidedAt {
            what: WHAT_TWO_ROOMS,
            row: r,
        };
        let present = AskError::Present {
            row: r,
            error: PresentFault::Key(KeyDeriveError::UnresolvedTarget),
        };
        assert_eq!(error_row(&at), Some(r));
        assert_eq!(error_row(&present), Some(r));
    }

    #[test]
    fn an_error_of_no_row_names_none() {
        assert_eq!(error_row(&AskError::NoRoom), None);
    }
}

#[cfg(test)]
mod founding_tests {
    use super::fixtures::{admitted, key, map, text, v, V};
    use super::*;

    fn presented(listed: &[u8], voices: &[V]) -> Result<PRow, PresentError> {
        presented_by(listed, None, voices)
    }

    fn presented_by(listed: &[u8], author: Option<u8>, voices: &[V]) -> Result<PRow, PresentError> {
        let keys: Vec<String> = listed.iter().map(|n| key(*n)).collect();
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let nonce = [7u8; 32];
        let group = crate::federation::edition2::group_id::derive_group_id(
            "community",
            &refs,
            1000,
            &nonce,
        );
        let members = Value::Array(keys.iter().map(|k| map(vec![("key", text(k))])).collect());
        let payload = map(vec![
            ("group_kind", text("community")),
            ("founded_at", Value::Uint(1000)),
            ("members", members),
            ("group", text(&group)),
            ("nonce", Value::Bytes(nonce.to_vec())),
        ]);
        let vs = admitted(1, "group:roster", listed[0], author, payload, voices);
        let mut r = PRow::from_voices(&vs, &vec![None; vs.len()])?;
        crate::present::seat::derive(&mut r, &SeatCtx::default()).expect("derive");
        Ok(r)
    }

    fn founding(listed: &[u8], voices: &[V]) -> PRow {
        presented(listed, voices).expect("a presentable founding record")
    }

    fn gid(r: &PRow) -> Id {
        r.seat.group_id.expect("declared group")
    }

    #[test]
    fn a_founding_record_signed_by_a_listed_person_is_a_candidate() {
        let r = founding(&[1, 2], &[v(1, 1, 1)]);
        assert!(founding_candidate(&r, &gid(&r)));
    }

    #[test]
    fn a_founding_record_signed_by_a_device_of_a_listed_person_is_a_candidate() {
        let r = founding(&[1, 2], &[v(1, 9, 2)]);
        assert!(founding_candidate(&r, &gid(&r)));
    }

    #[test]
    fn a_copy_of_a_founding_record_signed_by_anyone_else_is_not_presented() {
        assert_eq!(
            presented(&[1, 2], &[v(1, 8, 8)]).unwrap_err(),
            PresentError::NoMemberStatement
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_founding_record_lacking_its_author_waits_and_one_lacking_a_member_does_not() {
        let dir = crate::store::sqlite::SqliteBackend::open_in_memory()
            .await
            .expect("open");
        let id = RowId([1; 32]);
        // Key 1 is the author and has stated nothing here; the listed key 2 has.
        let no_author = presented_by(&[1, 2], Some(1), &[v(1, 2, 2)]).unwrap_err();
        assert_eq!(no_author, PresentError::NoAuthorStatement);
        let no_member = presented_by(&[1, 2], Some(1), &[v(1, 8, 8)]).unwrap_err();
        assert_eq!(no_member, PresentError::NoMemberStatement);
        for (held, waits) in [
            (vec![(id, no_author.clone())], true),
            (vec![(id, no_member.clone())], false),
            // Another row's missing member does not stop the wait.
            (vec![(RowId([2; 32]), no_member), (id, no_author)], true),
            (vec![(id, PresentError::Incomplete)], true),
        ] {
            assert_eq!(
                founding_waits(&dir, &held, &id).await.expect("read"),
                waits,
                "{held:?}"
            );
        }
    }

    #[test]
    fn the_voices_of_a_founding_record_are_its_listed_members() {
        // Key 8 is not listed and has the least statement id; key 9 signs
        // for the listed key 2.
        let r = founding(&[1, 2], &[v(1, 8, 8), v(2, 9, 2), v(3, 1, 1)]);
        let voices: Vec<Key> = r.voices.iter().map(|x| x.key.clone()).collect();
        assert_eq!(voices, [key(9), key(1)]);
        assert_eq!(r.signer, key(9));
        assert_eq!(r.seat.cosigners, [key(1)]);
    }

    #[test]
    fn a_founding_record_is_a_candidate_for_its_own_group_only() {
        let r = founding(&[1, 2], &[v(1, 1, 1)]);
        assert!(!founding_candidate(&r, &RowId([0; 32])));
    }
}

#[cfg(test)]
mod first_record_tests {
    use super::fixtures::{map, row, text, v};
    use super::*;

    /// A record of key `sub` issued by `author`; the key itself signs it, as a
    /// key record is presented by the statement of the key it is of.
    fn record(id: u8, sub: u8, author: u8) -> PRow {
        let payload = map(vec![("identity_type", Value::Array(vec![text("user")]))]);
        row(
            id,
            "key:record",
            sub,
            Some(author),
            payload,
            &[v(id, sub, author)],
        )
    }

    fn roles(rows: Vec<PRow>) -> Vec<Result<KeyRecordRole, AskError>> {
        roles_in(&RoomNames::default(), rows)
    }

    /// The roles in the reading of the room `here` names.
    fn roles_in(here: &RoomNames, rows: Vec<PRow>) -> Vec<Result<KeyRecordRole, AskError>> {
        let raw: BTreeMap<RowId, PRow> = rows.iter().cloned().map(|r| (r.id, r)).collect();
        let recs = key_recs(&raw);
        rows.iter()
            .map(|r| key_record_role(r, &raw, &recs, here))
            .collect()
    }

    #[test]
    fn a_record_issued_by_another_key_is_no_second_first_record() {
        for (own_id, other_id) in [(1u8, 2u8), (2, 1)] {
            let own = record(own_id, 5, 5);
            let other = record(other_id, 5, 6);
            let got = roles(vec![own, other]);
            assert!(matches!(got[0], Ok(KeyRecordRole::GenesisFirst)));
            assert!(matches!(got[1], Ok(KeyRecordRole::Registered)));
        }
    }

    /// A record of key `sub` the key issued for itself and signed, typed
    /// `types`, with a `room` where asked.
    fn own_record(id: u8, sub: u8, types: &[&str], room: bool) -> PRow {
        own_record_with(id, sub, types, room, vec![])
    }

    /// [`own_record`] with the further payload members `more`.
    fn own_record_with(
        id: u8,
        sub: u8,
        types: &[&str],
        room: bool,
        more: Vec<(&str, Value)>,
    ) -> PRow {
        let mut m = vec![(
            "identity_type",
            Value::Array(types.iter().map(|t| text(t)).collect()),
        )];
        if room {
            m.push(("room", text("a room key")));
        }
        m.extend(more);
        row(id, "key:record", sub, Some(sub), map(m), &[v(id, sub, sub)])
    }

    /// A bind of the self roster of `sub` (an `identity:occurrence`) whose
    /// `refs.head` names row `head`.
    fn bind(id: u8, sub: u8, head: u8) -> PRow {
        let mut r = row(
            id,
            "identity:occurrence",
            sub,
            Some(sub),
            map(vec![]),
            &[v(id, sub, sub)],
        );
        let h = RowId([head; 32]);
        r.names.push(h);
        r.refs.push(crate::federation::edition2::names::Name {
            role: ROLE_HEAD.to_owned(),
            row: h,
        });
        r
    }

    /// A row of `family` about `sub`, authored and signed by `sub`, naming
    /// `head` under `refs.head` and each of `further` under
    /// `refs.further_heads`.
    fn bind_with(id: u8, family: &str, sub: u8, head: u8, further: &[u8]) -> PRow {
        let mut r = row(id, family, sub, Some(sub), map(vec![]), &[v(id, sub, sub)]);
        let named = std::iter::once((ROLE_HEAD, head))
            .chain(further.iter().map(|f| (ROLE_FURTHER_HEADS, *f)));
        for (role, n) in named {
            let h = RowId([n; 32]);
            r.names.push(h);
            r.refs.push(crate::federation::edition2::names::Name {
                role: role.to_owned(),
                row: h,
            });
        }
        r
    }

    /// A record of key `sub` the key issued for itself naming the records
    /// `renews` (`refs.target`): a renewal of them.
    fn renewal(id: u8, sub: u8, renews: &[u8]) -> PRow {
        let mut r = own_record(id, sub, &["user"], false);
        for n in renews {
            let h = RowId([*n; 32]);
            r.names.push(h);
            r.refs.push(crate::federation::edition2::names::Name {
                role: "target".to_owned(),
                row: h,
            });
        }
        r
    }

    fn undecided(g: &Result<KeyRecordRole, AskError>) -> bool {
        matches!(g, Err(e) if is_of_two_rooms(e))
    }

    /// Kernel 0.8.1: every record that begins a key's self is a founding of
    /// it, presented as it is, whichever arrived first, whatever binds stand
    /// on it (one, both, a renewal of either, a revocation, a further head)
    /// and whatever further type it carries; the crate reads them as the
    /// key's one genesis head. A renewal stays the key lane's.
    #[test]
    fn every_record_that_begins_a_self_is_a_founding() {
        let evidence = || {
            own_record_with(
                2,
                5,
                &["user"],
                false,
                vec![("attestation_evidence", map(vec![("format", text("x"))]))],
            )
        };
        let one = || own_record(1, 5, &["user"], false);
        let two = || own_record(2, 5, &["user"], false);
        let worlds: Vec<Vec<PRow>> = vec![
            vec![one(), two()],
            vec![two(), one()],
            vec![one(), evidence()],
            vec![one(), own_record(2, 5, &["user", "accord_holder"], false)],
            vec![one(), two(), bind(9, 5, 2), bind(10, 5, 9)],
            vec![one(), two(), bind(9, 5, 1), bind(10, 5, 2)],
            vec![one(), two(), bind(9, 6, 2), bind(10, 5, 1)],
            vec![
                one(),
                two(),
                bind_with(9, P_OCCURRENCE_REVOCATION, 5, 2, &[]),
            ],
            vec![
                one(),
                two(),
                bind(9, 5, 1),
                bind_with(10, P_OCCURRENCE, 5, 99, &[2]),
            ],
            vec![one(), two(), renewal(3, 5, &[2]), bind(9, 5, 3)],
            vec![
                one(),
                two(),
                renewal(3, 5, &[1, 2]),
                bind(9, 5, 3),
                bind(10, 5, 2),
            ],
        ];
        for rows in worlds {
            let ids: Vec<u8> = rows.iter().map(|r| r.id.0[0]).collect();
            let got = roles(rows);
            for (id, g) in ids.iter().zip(&got) {
                match id {
                    1 | 2 => assert!(
                        matches!(g, Ok(KeyRecordRole::GenesisFirst)),
                        "{ids:?}: {got:?}"
                    ),
                    3 => assert!(
                        matches!(g, Ok(KeyRecordRole::KeyLaneOnly)),
                        "{ids:?}: {got:?}"
                    ),
                    _ => {}
                }
            }
        }
    }

    /// A self and a voice of one key are never read together (v63.10.0). Outside
    /// any room the plain record founds the self and the room record nothing,
    /// whichever has the lesser row id.
    #[test]
    fn a_self_and_a_room_record_of_one_key_are_read_apart() {
        for (plain, room) in [(1u8, 2u8), (2, 1)] {
            for types in [&["user"][..], &["agent"][..]] {
                let got = roles(vec![
                    own_record(plain, 5, &["user"], false),
                    own_record(room, 5, types, true),
                ]);
                assert!(
                    matches!(got[0], Ok(KeyRecordRole::GenesisFirst))
                        && matches!(got[1], Ok(KeyRecordRole::Registered)),
                    "{plain} {room} {types:?}: {got:?}"
                );
            }
        }
    }

    /// Two first records of one room key naming the same room each found the
    /// one voice, as for a person.
    #[test]
    fn two_first_records_of_one_room_each_found_the_voice() {
        for rows in [
            vec![
                own_record(1, 5, &["user"], true),
                own_record(2, 5, &["user"], true),
            ],
            vec![
                own_record(2, 5, &["user"], true),
                own_record(1, 5, &["user"], true),
            ],
        ] {
            let got = roles(rows);
            assert!(
                got.iter()
                    .all(|g| matches!(g, Ok(KeyRecordRole::RoomFirst))),
                "{got:?}"
            );
        }
    }

    /// A record typed `agent` or `node` beside `user` begins no self (the
    /// door refuses it, CC 2.6.1.7; `present::seat::derive` reads it as a
    /// registration, ruling 19): the plain `user` record alone founds, and
    /// neither is undecided.
    #[test]
    fn a_record_typed_beyond_a_person_is_no_second_founding() {
        for (plain, typed) in [(1u8, 2u8), (2, 1)] {
            for types in [&["user", "node"][..], &["user", "agent"][..]] {
                let got = roles(vec![
                    own_record(plain, 5, &["user"], false),
                    own_record(typed, 5, types, false),
                ]);
                assert!(
                    matches!(got[0], Ok(KeyRecordRole::GenesisFirst)),
                    "{plain} {typed} {types:?}: {got:?}"
                );
                assert!(
                    matches!(got[1], Ok(KeyRecordRole::GenesisFirst)),
                    "left to derive's downgrade: {got:?}"
                );
            }
        }
    }

    /// First records of one key naming two rooms: by the text each founds a
    /// voice in its own room, but the Kernel counts voice foundings across
    /// rooms and waits on both, so they stay undecided here until it reads
    /// each room alone.
    #[test]
    fn first_records_of_one_key_in_two_rooms_stay_undecided() {
        let got = roles(vec![
            own_record(1, 5, &["user"], true),
            own_record_with(2, 5, &["user"], false, vec![("room", text("another room"))]),
        ]);
        assert!(undecided(&got[0]) && undecided(&got[1]), "{got:?}");
    }

    /// In the reading of a room the record that names it founds the voice there, whatever the
    /// key signed for other rooms, or by the room's other name: those found nothing here.
    #[test]
    fn a_record_for_another_room_founds_nothing_in_this_one() {
        let here = room(false);
        for other in ["another room", "its other name"] {
            let got = roles_in(&here, vec![named(1, other), named(2, "this room")]);
            assert!(matches!(got[0], Ok(KeyRecordRole::Registered)), "{got:?}");
            assert!(matches!(got[1], Ok(KeyRecordRole::RoomFirst)), "{got:?}");
        }
        // Alone, one for another room founds nothing either; one by the other name does.
        let got = roles_in(&here, vec![named(1, "another room")]);
        assert!(matches!(got[0], Ok(KeyRecordRole::Registered)), "{got:?}");
        let got = roles_in(&here, vec![named(1, "its other name")]);
        assert!(matches!(got[0], Ok(KeyRecordRole::RoomFirst)), "{got:?}");
    }

    /// A key that signed a person's first record and one for a room has one list in each
    /// reading: the voice's in that private room, the person's everywhere else.
    #[test]
    fn a_key_has_one_list_in_one_reading() {
        let both = || vec![own_record(1, 5, &["user"], false), named(2, "this room")];
        let voice = |got: &[Result<KeyRecordRole, AskError>]| {
            matches!(got[0], Ok(KeyRecordRole::Registered))
                && matches!(got[1], Ok(KeyRecordRole::RoomFirst))
        };
        let person = |got: &[Result<KeyRecordRole, AskError>]| {
            matches!(got[0], Ok(KeyRecordRole::GenesisFirst))
                && matches!(got[1], Ok(KeyRecordRole::Registered))
        };
        let elsewhere = RoomNames {
            names: vec!["another room".to_owned()],
            ..room(false)
        };
        assert!(voice(&roles_in(&room(false), both())));
        for here in [room(true), elsewhere, RoomNames::default()] {
            let got = roles_in(&here, both());
            assert!(person(&got), "{here:?}: {got:?}");
        }
        // Of a room that is not here nobody knows whether it is a private one: neither list is
        // read for it, and a key with one of the two is read as ever.
        let not_here = RoomNames::not_held("this room".to_owned());
        let got = roles_in(&not_here, both());
        assert!(undecided(&got[0]) && undecided(&got[1]), "{got:?}");
        let got = roles_in(&not_here, vec![named(2, "this room")]);
        assert!(matches!(got[0], Ok(KeyRecordRole::RoomFirst)), "{got:?}");
        let got = roles_in(&not_here, vec![own_record(1, 5, &["user"], false)]);
        assert!(matches!(got[0], Ok(KeyRecordRole::GenesisFirst)), "{got:?}");
    }

    /// The room of these tests; `open`: no private one.
    fn room(open: bool) -> RoomNames {
        RoomNames {
            names: vec!["this room".to_owned(), "its other name".to_owned()],
            open,
            read: true,
            ..RoomNames::default()
        }
    }

    /// A first record of key 5 that names the room `room`.
    fn named(id: u8, room: &str) -> PRow {
        own_record_with(id, 5, &["user"], false, vec![("room", text(room))])
    }

    /// Of two first records for one room, one of which says that the voice is a person's and one
    /// an agent's, both found it, whichever has the lesser id: the Kernel reads them as one, and
    /// one that is no word of a machine is enough for a person's.
    #[test]
    fn two_first_records_of_one_room_both_found_the_voice() {
        for (agent, user) in [(1u8, 2u8), (2, 1)] {
            let agents = || own_record(agent, 5, &["agent"], true);
            for records in [
                vec![agents(), own_record(user, 5, &["user"], true)],
                vec![agents()],
            ] {
                let got = roles(records);
                let both = got
                    .iter()
                    .all(|r| matches!(r, Ok(KeyRecordRole::RoomFirst)));
                assert!(both, "{got:?}");
            }
        }
    }
}

#[cfg(test)]
mod list_window_tests {
    use super::LIST_WINDOWS;

    /// A missing table would switch the one-day way off without a word: both
    /// changes of both kinds of list have one, a day long.
    #[test]
    fn each_kind_of_list_has_its_one_day_windows() {
        for family in ["self_roster_add", "self_roster_evict"] {
            for seat in ["self", "key"] {
                let w = LIST_WINDOWS
                    .get(&(family.to_owned(), seat))
                    .unwrap_or_else(|| panic!("no table for {family} over {seat}"));
                assert_eq!(w.secs, 86_400_000, "{family} over {seat}");
            }
        }
        assert_eq!(LIST_WINDOWS.len(), 4);
    }
}

#[cfg(test)]
mod founds_room_tests {
    use super::founds_room;

    #[test]
    fn a_listed_founders_conferral_is_the_rooms_on_any_of_its_devices() {
        let founders = vec!["lead".to_owned(), "co".to_owned()];
        // the lead founder's own key
        assert!(founds_room("lead", Some("lead"), "lead", &founders));
        // a co-founder's first device and its second device
        assert!(founds_room("co", Some("co"), "lead", &founders));
        assert!(founds_room("co-phone", Some("co"), "lead", &founders));
        // the lead founder's second device
        assert!(founds_room("lead-phone", Some("lead"), "lead", &founders));
        // a key whose author is no founder, and a row with no proven author
        assert!(!founds_room("x", Some("other"), "lead", &founders));
        assert!(!founds_room("x", None, "lead", &founders));
    }
}

/// What [`answers_for`] says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answers {
    /// The node's live owner, as the reader sees it, is the person or one of
    /// their live devices.
    Yes,
    /// It is not: no owner, another owner, or two.
    No,
    /// The reading waits for these rows (held rows that do not present yet are
    /// not named: only the rows the reading lacks).
    Waiting(Vec<RowId>),
}

/// Whether `node` answers for `person`: the node's live owner, read for
/// `reader`, is the person or one of the person's live devices (the devices
/// as the same reader reads them). The mailbox claim asks it. Never `Yes` on
/// a wait: what cannot be read yet is [`Answers::Waiting`] with the rows
/// lacking.
///
/// # Errors
/// A read that failed for a reason other than a wait.
pub async fn answers_for<D>(
    dir: &D,
    node: &Key,
    person: &Key,
    reader: Reader<'_>,
) -> Result<Answers, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::root::RootError;
    let owner = match crate::ask::accord_root::owner_of(dir, node, reader).await {
        Ok(o) => o.owner,
        Err(RootError::Waiting { lacks, .. }) => return Ok(Answers::Waiting(lacks)),
        Err(_) => {
            return Err(AskError::Undecided {
                what: "the owner reading failed",
            })
        }
    };
    let Some(owner) = owner else {
        return Ok(Answers::No);
    };
    if owner == *person {
        return Ok(Answers::Yes);
    }
    match devices_of(dir, person, false, reader).await {
        Ok(ds) => Ok(if ds.iter().any(|d| d.key == owner) {
            Answers::Yes
        } else {
            Answers::No
        }),
        Err(AskError::Waiting { lacks, .. }) => Ok(Answers::Waiting(lacks)),
        Err(e) => Err(e),
    }
}
