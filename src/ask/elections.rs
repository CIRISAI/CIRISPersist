//! v63.9.0 — **a community without a moderator, and how it gets one** (CC 4.5.13,
//! CC 4.5.4; Kernel 0.13, `models/causal_kernel/ELECTION.md`). Lane MODERATION.
//!
//! A community that has no duty holder left is LOCKED: its members read on, and nothing is
//! posted or counted until somebody holds `moderate` again. No admission and no removal
//! concludes there; a client offers no post. (This store's door does not refuse one yet, as
//! CC 4.5.13 asks: chats founded without a moderator would fall silent until everybody in
//! them has an app that can elect.) The members choose.
//! Each ranks up to three of them, the count is instant runoff, and the winner accepts.
//! Nothing opens an election and nothing closes one: it is there as soon as the room is
//! locked, and it is NAMED by what every node holds, the room and its latest seating rows.
//!
//! WHAT IS HERE. The rows ([`ballot`], [`decline`], [`acceptance`], [`window_held`],
//! [`window_landed`]; [`lay_down`], by which a holder leaves a duty, and [`duty_seat_end`],
//! by which a room takes one from a holder), and the reads of a room ([`room_election`],
//! [`election_now`]). Persist builds the row; the caller's key
//! signs it and the statement goes to the door, `Engine::put_edition2_statement`. What a
//! row means is the Kernel's: whether the room is locked (`seat::room_answer`), whether an
//! acceptance concludes and stands (`seat::election_counts`, `seat::election_stands`,
//! answered through [`crate::present::seat::PersistCut`]). Persist counts no ballot.
//!
//! THE ID ([`election_id`]). SHA-256 over the deterministic encoding of
//! `["CEG-election/1", community, seatings]`: the room's group id as its rows state it,
//! and the row references of its latest seating rows, a set as every array of `refs` is.
//! A room never seated has its founding record there ("the genesis of the roster"). A row
//! that states an id NAMES those rows under `refs.also.cites`, and with a conferral the
//! acceptance that makes it a seating row. So its own past holds what the id is read from,
//! and a reader checks the digest from the row's own bytes ([`stated`]).
//!
//! THE FORMS are the Constitution session's answer of 2026-12-28, derived from CC 3.1.4 and
//! CC 4.5.13 and agreed with the Kernel session; the payload rules follow in the text's
//! next batch. A row of this kind that breaks them is held and concludes nothing.

use std::collections::{BTreeMap, BTreeSet};

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{hash_digest_value, row_ref, Digest32};
use ciris_verify_core::namespace_match::family_id;

use super::produce::{Pen, RoomVoice, VoiceEntries};
use super::rows::{self, Loaded};
use super::seats::{self, AskError, GroupId32};
use crate::federation::edition2::emit::{
    draft_row, family_of_dimension, produce_error, sorted_map, Draft,
};
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::names::RowId;
use crate::federation::types::attestation_type;
use crate::federation::{Error, FederationDirectory};
use crate::present::k5::seat::{self as kseat, Obj};
use crate::present::{Key, PRow};

/// The most members one ballot ranks (CC 4.5.13: "Each person ranks up to three"). A
/// ballot that ranks more is void as a whole.
pub const RANKS: usize = 3;

/// The name the election id's preimage starts with.
const ID_NAME: &str = "CEG-election/1";

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn bad(m: &str) -> Error {
    Error::InvalidArgument(m.to_owned())
}

/// Row references as a set: sorted by each one's encoding, once each.
fn set_of(ids: &[Digest32]) -> Value {
    let mut v: Vec<Value> = ids.iter().map(row_ref).collect();
    v.sort_by_key(ciris_verify_core::cde::encode);
    v.dedup();
    Value::Array(v)
}

/// `refs.head` and, with several, `refs.further_heads`. `None` for no head.
fn at_heads(heads: &[RowId]) -> Option<Vec<(Value, Value)>> {
    let (head, further) = heads.split_first()?;
    let mut refs = vec![(t("head"), row_ref(&head.0))];
    if !further.is_empty() {
        let further: Vec<Digest32> = further.iter().map(|r| r.0).collect();
        refs.push((t("further_heads"), set_of(&further)));
    }
    Some(refs)
}

/// **The id of an election** of the community `community` (its group id, `group-…`) whose
/// latest seating rows are `seatings`: the module's preimage. For a room never seated,
/// `seatings` is its founding record alone.
#[must_use]
pub fn election_id(community: &str, seatings: &[Digest32]) -> Digest32 {
    use sha2::Digest as _;
    let preimage = Value::Array(vec![t(ID_NAME), t(community), set_of(seatings)]);
    sha2::Sha256::digest(ciris_verify_core::cde::encode(&preimage)).into()
}

/// An election as a row names it ([`room_election`] gives it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Election {
    /// [`election_id`].
    pub id: Digest32,
    /// The rows every row of the election names under `refs.also.cites`: the latest seating
    /// rows (for a room never seated its founding record), and with a conferral among them
    /// the acceptance that makes it one.
    pub names: Vec<RowId>,
}

/// Whose row it is, and where: the room, its election, and the voice that signs.
#[derive(Clone, Copy, Debug)]
pub struct ElectionAct<'a> {
    /// The room: its group id (`group-…`).
    pub group: &'a str,
    /// The election.
    pub election: &'a Election,
    /// The room's privacy; a private room's row names the signer's voice head.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

impl ElectionAct<'_> {
    fn members(&self, author: &str, dimension: &str) -> Vec<(Value, Value)> {
        vec![
            (t("author"), t(author)),
            (t("dimension"), t(dimension)),
            (t("asserted_at"), Value::Uint(self.asserted_at_ms)),
            (t("cohort_scope"), t("community")),
            (t("community_id"), t(self.group)),
            (t("election_id"), hash_digest_value(&self.election.id)),
        ]
    }

    /// `refs`: `own`, and under `also` the election's rows with `cites`, and `ack`.
    fn refs(&self, own: Vec<(Value, Value)>, cites: &[RowId], ack: &[RowId]) -> Value {
        let mut named: Vec<Digest32> = self.election.names.iter().map(|r| r.0).collect();
        named.extend(cites.iter().map(|r| r.0));
        let mut also = match self.voice.value() {
            Some(v) => v.also_with(&named),
            None => vec![(t("cites"), set_of(&named))],
        };
        if !ack.is_empty() {
            let ack: Vec<Digest32> = ack.iter().map(|r| r.0).collect();
            also.push((t("ack"), set_of(&ack)));
        }
        let mut m = own;
        m.push((t("also"), sorted_map(also)));
        sorted_map(m)
    }
}

/// A `scores` row signed by `pen` about itself, or about `sub`.
fn draft(
    pen: &Pen,
    sub: &str,
    dimension: &str,
    members: Vec<(Value, Value)>,
    what: &'static str,
) -> Result<Draft, Error> {
    let family = family_of_dimension(dimension).ok_or_else(|| {
        Error::InvalidArgument(format!(
            "edition2_payload_invalid: the dimension {dimension:?} resolves to no registered family"
        ))
    })?;
    draft_row(
        &pen.kid,
        &pen.iss,
        sub,
        attestation_type::SCORES,
        &family,
        &sorted_map(members),
    )
    .map_err(|e| produce_error(what, e))
}

/// **A MEMBER'S BALLOT** (CC 3.1.4): up to [`RANKS`] members, best first, each as the
/// roster seats them (a person; in a private room a voice). One ballot a person, whatever
/// device signs it: two that disagree are none until one is taken back
/// ([`content_withdraw`](super::produce::content_withdraw)). A member may vote for
/// themselves, and in a room of one that seats them.
///
/// # Errors
/// `InvalidArgument` for no rank, more than [`RANKS`], or a member ranked twice.
pub fn ballot(pen: &Pen, act: &ElectionAct<'_>, ranks: &[Key]) -> Result<Draft, Error> {
    let once: BTreeSet<&Key> = ranks.iter().collect();
    if ranks.is_empty() || ranks.len() > RANKS || once.len() != ranks.len() {
        return Err(bad("ballot: ranks one to three members, each once"));
    }
    let dimension = "ballot:moderator:v1";
    let mut m = act.members(&pen.iss, dimension);
    m.push((
        t("ranks"),
        Value::Array(ranks.iter().map(|k| t(k)).collect()),
    ));
    m.push((t("refs"), act.refs(Vec::new(), &[], &[])));
    draft(pen, &pen.iss, dimension, m, "ballot")
}

/// **A MEMBER DECLINES THE SEAT** in one election (CC 3.1.4): the count goes on without
/// them as a candidate, and their own ballot still counts. It cannot be taken back.
///
/// # Errors
/// As [`ballot`], without its own.
pub fn decline(pen: &Pen, act: &ElectionAct<'_>) -> Result<Draft, Error> {
    let dimension = "ballot:moderator_decline:v1";
    let mut m = act.members(&pen.iss, dimension);
    m.push((t("refs"), act.refs(Vec::new(), &[], &[])));
    draft(pen, &pen.iss, dimension, m, "decline")
}

/// What an acceptance rests on: the Kernel's answer ([`ElectionNow::counted`]), never the
/// caller's own list.
#[derive(Clone, Copy, Debug)]
pub struct Counted<'a> {
    /// The newest counted changes of the room's roster (`refs.head`, `refs.further_heads`).
    pub heads: &'a [RowId],
    /// Exactly the rows it was counted over (`refs.also.ack`): every ballot and decline of
    /// the election in its past, every withdrawal of one or of such a withdrawal, every
    /// resignation, and each row that shows a person of the roster has no key left that
    /// stands. One too many or one too few and the acceptance concludes nothing.
    pub set: &'a [RowId],
    /// What it names beside them (`refs.also.cites`): the landing of the ballot window it
    /// rests on, and the end of the last duty seat where its holder laid it down.
    pub cites: &'a [RowId],
}

/// **THE WINNER ACCEPTS** (CC 3.1.4): the one row that seats them. Nobody else can write
/// it: a row by anybody but the member the count over `counted.set` elects concludes
/// nothing. A client offers it to no person whose own band is minor (CC 4.5.13).
///
/// # Errors
/// `InvalidArgument` where no head or no counted row is named.
pub fn acceptance(pen: &Pen, act: &ElectionAct<'_>, counted: &Counted<'_>) -> Result<Draft, Error> {
    let own = at_heads(counted.heads)
        .ok_or_else(|| bad("acceptance: names the roster it was counted over"))?;
    if counted.set.is_empty() {
        return Err(bad("acceptance: names the ballots it was counted over"));
    }
    let dimension = "ballot:moderator_acceptance:v1";
    let mut m = act.members(&pen.iss, dimension);
    m.push((t("refs"), act.refs(own, counted.cites, counted.set)));
    draft(pen, &pen.iss, dimension, m, "acceptance")
}

/// **A MEMBER HOLDS A WINDOW OF THE ELECTION OPEN** (CC 3.1.3, CC 4.5.13): the ballot's 24
/// hours, or the grace of `candidate`, who has won and does not answer. It runs between
/// this row's instant and that of the landing the same key signs ([`window_landed`]).
/// Nobody else's clock is read.
///
/// # Errors
/// As [`decline`].
pub fn window_held(
    pen: &Pen,
    act: &ElectionAct<'_>,
    candidate: Option<&Key>,
) -> Result<Draft, Error> {
    let dimension = "window:held:v1";
    let mut m = act.members(&pen.iss, dimension);
    if let Some(c) = candidate {
        m.push((t("candidate"), t(c)));
    }
    m.push((t("refs"), act.refs(Vec::new(), &[], &[])));
    draft(pen, &pen.iss, dimension, m, "election_window_held")
}

/// **AND LANDS IT** once it has run: it names the held row `held` under `refs.prev` and
/// states nothing else of the election.
///
/// # Errors
/// As [`decline`].
pub fn window_landed(pen: &Pen, act: &ElectionAct<'_>, held: &RowId) -> Result<Draft, Error> {
    let dimension = "window:landed:v1";
    let m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(dimension)),
        (t("asserted_at"), Value::Uint(act.asserted_at_ms)),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(act.group)),
        (t("refs"), {
            let mut refs = vec![(t("prev"), row_ref(&held.0))];
            if let Some(v) = act.voice.value() {
                refs.push((t("also"), sorted_map(v.also_with(&[]))));
            }
            sorted_map(refs)
        }),
    ];
    draft(pen, &pen.iss, dimension, m, "election_window_landed")
}

/// One holder's seat for one duty, to be ended by a count ([`duty_seat_end`]).
#[derive(Clone, Copy, Debug)]
pub struct DutySeat<'a> {
    /// The room: its group id.
    pub group: &'a str,
    /// The holder, as the roster seats them.
    pub holder: &'a str,
    /// The duty: `moderate`, `review`, `slash`, `takedown`, or one the room declares.
    pub duty: &'a str,
    /// The newest counted changes of the room's roster.
    pub heads: &'a [RowId],
    /// The room's privacy, as every counted row of a room states it.
    pub voice: RoomVoice<'a>,
    /// What every counted row of a room names (`ask::seats::counted_cites`): the places of
    /// the voices' keys, and the resignations held. Required, no default.
    pub voice_entries: VoiceEntries<'a>,
    /// What the holder did as a moderator and what is to stand after them
    /// ([`acts_of_holder`]). Required, no default: show the members what they take away.
    pub stands: &'a [RowId],
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **A ROOM TAKES A DUTY FROM A HOLDER** (CC 3.1.3, CC 4.5.13 "Recall", CC 4.5.4): a
/// `duty_seat:end:v1` row, counted and with no author. It ends that holder's seat for that
/// duty, however they were seated, and nothing else: not their place in the room and no
/// other duty. More than two thirds of the members can sign it, the holder apart, or the
/// majority of the other duty holders; the Kernel reads both counts, and the row states
/// neither. The others sign the same payload ([`super::produce::further_voice`]).
///
/// Where it leaves no duty holder the room is locked, and its members elect.
///
/// # Errors
/// `InvalidArgument` for no head, an empty holder, or a word that is no duty: a member's
/// place in the room ends by a removal.
pub fn duty_seat_end(pen: &Pen, seat: &DutySeat<'_>) -> Result<Draft, Error> {
    let mut refs = at_heads(seat.heads)
        .ok_or_else(|| bad("duty_seat_end: names the roster it is counted over"))?;
    if seat.holder.is_empty() || !crate::present::seat::is_a_duty(seat.duty) {
        return Err(bad("duty_seat_end: names one holder and one duty"));
    }
    let dimension = "duty_seat:end:v1";
    let mut entries = seat.voice_entries.ids().to_vec();
    entries.extend(seat.stands.iter().map(|r| r.0));
    entries.sort_unstable();
    entries.dedup();
    let also = match seat.voice.value() {
        Some(v) => v.also_with(&entries),
        None if entries.is_empty() => Vec::new(),
        None => vec![(t("cites"), set_of(&entries))],
    };
    if !also.is_empty() {
        refs.push((t("also"), sorted_map(also)));
    }
    let m = vec![
        (t("dimension"), t(dimension)),
        (t("asserted_at"), Value::Uint(seat.asserted_at_ms)),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(seat.group)),
        (t("holder"), t(seat.holder)),
        (t("duty"), t(seat.duty)),
        (t("refs"), sorted_map(refs)),
    ];
    draft(pen, seat.holder, dimension, m, "duty_seat_end")
}

/// One holder's own end of a duty ([`lay_down`]).
#[derive(Clone, Copy, Debug)]
pub struct LayDown<'a> {
    /// The room: its group id.
    pub group: &'a str,
    /// The row that seated the holder: the founding record, the conferral, or their
    /// acceptance of an election (the bytes of any statement of it).
    pub seated_by: &'a [u8],
    /// The duty laid down.
    pub duty: &'a str,
    /// The newest counted changes of the room's roster the holder knows.
    pub heads: &'a [RowId],
    /// What they did as a moderator and what is to stand after them ([`acts_of_holder`]).
    pub stands: &'a [RowId],
    /// The room's privacy; a private room's row names the signer's voice head.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **What a moderator did in `room` that ends with their duty unless the row that ends it
/// has it in its past** (CC 4.5.13): every content flag and every keep of a reported item that
/// this node holds from `holder` whole, whichever of their devices signed it, by row id. For
/// [`LayDown::stands`] and [`DutySeat::stands`]; a removal names them with its
/// `voice_entries`.
///
/// A withhold that falls no longer hides an item that nobody reported. A reported item that a
/// fallen withhold or keep had answered goes behind the consent gate, and is not removed
/// ([`super::moderation::report_state`]). A node reads the room again only once it holds what
/// the row names, so name what is still wanted.
///
/// # Errors
/// As [`room_election`].
pub async fn acts_of_holder<D>(
    dir: &D,
    room: &GroupId32,
    holder: &Key,
) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeSet::new();
    for family in [family_id(P_CONTENT_CLASS), family_id(P_KEEP)] {
        // Whichever device signed for them, one taken off since too.
        let theirs = crate::ask::rows::rows_authored(dir, &family, holder);
        for id in theirs.await.map_err(rows::Error::from)? {
            let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
                continue;
            };
            let there = r.payload.as_ref().and_then(|p| {
                let group = p.get_text("community_id")?.as_text()?;
                seats::group_id32(group)
            });
            if there.as_ref() == Some(room) && r.may_be_a_moderators_act() {
                out.insert(id);
            }
        }
    }
    // One that lacks a row of its past counts for nothing here, and a row that named it would
    // conclude nowhere: a moderator could so make their own recall impossible.
    let gaps = seats::waits_among(dir, &out, &Default::default()).await?;
    Ok(out.into_iter().filter(|r| !gaps.contains_key(r)).collect())
}

/// The family of a member's ballot on a report, and of a moderator's keep.
const P_KEEP: &str = "ballot:moderation_action";
const P_CONTENT_CLASS: &str = "content_class:{class}";

/// **A HOLDER LAYS A DUTY DOWN** (CC 4.5.13: "A duty holder may leave by their own
/// forward-only act, the last one included") and stays a member: their own `withdraws` of
/// the row that seated them, stating the one duty in `duty`. Nobody counts it, it binds
/// every reader that holds it, and there is no way back but to be seated again. Where they
/// were the last holder the room is locked, and its members elect ([`room_election`]).
///
/// To leave the room is a resignation ([`super::produce::resign`]), which ends their
/// duties with it.
///
/// # Errors
/// `InvalidArgument` for bytes that are no row statement, no duty, or no head.
pub fn lay_down(pen: &Pen, d: &LayDown<'_>) -> Result<Draft, Error> {
    let target = super::produce::TargetRow::read(d.seated_by)?;
    if d.duty.is_empty() {
        return Err(bad("lay_down: names the duty laid down"));
    }
    let mut refs = at_heads(d.heads).ok_or_else(|| bad("lay_down: names the roster head"))?;
    refs.push((t("target"), row_ref(&target.id)));
    let stands: Vec<Digest32> = d.stands.iter().map(|r| r.0).collect();
    let also = match d.voice.value() {
        Some(v) => v.also_with(&stands),
        None if stands.is_empty() => Vec::new(),
        None => vec![(t("cites"), set_of(&stands))],
    };
    if !also.is_empty() {
        refs.push((t("also"), sorted_map(also)));
    }
    let m = vec![
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(d.asserted_at_ms)),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(d.group)),
        (t("duty"), t(d.duty)),
        (t("refs"), sorted_map(refs)),
    ];
    draft_row(
        &pen.kid,
        &pen.iss,
        &target.sub,
        attestation_type::WITHDRAWS,
        &target.family,
        &sorted_map(m),
    )
    .map_err(|e| produce_error("lay_down", e))
}

/// The election id a row states, and the community it states it for. `None`: it states
/// none.
pub(crate) fn stated(row: &PRow) -> Option<(Digest32, String)> {
    let p = row.payload.as_ref()?;
    let id = match p.get_text("election_id")?.as_array()? {
        [alg, d] if alg.as_i64() == Some(-16) => Digest32::try_from(d.as_bytes()?).ok()?,
        _ => return None,
    };
    let community = p.get_text("community_id")?.as_text()?.to_owned();
    Some((id, community))
}

/// Whether a room is locked, and the election its members can hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomElection {
    /// The room has no duty holder: offer no post, admission or removal until somebody is
    /// seated. `false` for every room that is no community (a family, an affiliation).
    pub locked: bool,
    /// Where the lock comes from: the latest rows that ended a seat, to look at, not each a
    /// proof that it was the last holder's. Empty for a room that never had a holder, and
    /// for one that is not locked.
    pub since: Vec<RowId>,
    /// The election a row written now would name. `None` for a room that is no community.
    pub election: Option<Election>,
}

/// **IS THE ROOM LOCKED, AND WHAT IS ITS ELECTION?** (CC 4.5.13; the Kernel's
/// `seat::room_answer` over every row of the room this node holds and has concluded.)
///
/// # Errors
/// As [`seats::concluded_room`].
pub async fn room_election<D>(dir: &D, room: &GroupId32) -> Result<RoomElection, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cr = seats::concluded_room(dir, room).await?;
    let founding = cr.room();
    let answer = cr.ask(|c, spec, law| kseat::room_answer(c, law, spec, &Obj::Row(founding), None));
    // Only a named head can be missing, and none is named here.
    let Ok(answer) = answer else {
        return Err(AskError::Undecided {
            what: "the room's election is not read",
        });
    };
    let rows: BTreeMap<RowId, &PRow> = cr.presented().rows().iter().map(|r| (r.id, r)).collect();
    let group = rows
        .get(&founding)
        .and_then(|f| f.payload.as_ref())
        .and_then(|p| p.get_text("group")?.as_text())
        .map(str::to_owned);
    let election = match (answer.election, group) {
        (Some(e), Some(group)) => {
            let seatings = match e.tips.is_empty() {
                true => vec![founding],
                false => e.tips,
            };
            let ids: Vec<Digest32> = seatings.iter().map(|r| r.0).collect();
            let mut names = seatings.clone();
            names.extend(acceptances_of(&rows, &seatings));
            Some(Election {
                id: election_id(&group, &ids),
                names,
            })
        }
        _ => None,
    };
    Ok(RoomElection {
        locked: answer.locked == Some(true),
        since: match answer.since {
            Some(kseat::LockSince::Ends(ids)) => ids,
            _ => Vec::new(),
        },
        election,
    })
}

/// A window of an election as it stands ([`ElectionNow::windows`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    /// The held row ([`window_held`]).
    pub held: RowId,
    /// The winner whose grace it holds; `None` for the ballot's own day.
    pub candidate: Option<Key>,
    /// The landings that close it; empty while it is open.
    pub landings: Vec<RowId>,
}

/// **An election as it stands on this node** ([`election_now`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElectionNow {
    /// The election every row of it names.
    pub election: Election,
    /// The members who may vote and be elected.
    pub electorate: BTreeSet<Key>,
    /// Those with one ballot that counts.
    pub voted: BTreeSet<Key>,
    /// Those who declined.
    pub declined: BTreeSet<Key>,
    /// Those passed over because their grace ran out.
    pub passed: BTreeSet<Key>,
    /// The least number of ballots.
    pub floor: usize,
    /// Whom the ballots elect so far. Another ballot can change it until [`Self::may_accept`].
    pub winner: Option<Key>,
    /// The windows members hold open for it, or have landed.
    pub windows: Vec<Window>,
    /// The winner can accept now: everybody has voted, or the ballot's day has run and was
    /// landed.
    pub may_accept: bool,
    heads: Vec<RowId>,
    set: Vec<RowId>,
    cites: Vec<RowId>,
}

impl ElectionNow {
    /// Exactly what the winner's [`acceptance`] names, as the Kernel says it. One that names
    /// this, signed by [`Self::winner`], seats them.
    #[must_use]
    pub fn counted(&self) -> Counted<'_> {
        Counted {
            heads: &self.heads,
            set: &self.set,
            cites: &self.cites,
        }
    }
}

/// **HOW THE ELECTION OF A LOCKED ROOM STANDS** (CC 4.5.13; the Kernel's
/// `seat::election_now` over every row of the room this node holds and has concluded): who
/// has voted, who has won so far, what is missing, and what the winner's acceptance names.
/// `None` where there is nothing to elect: the room has a duty holder, or is no community.
///
/// # Errors
/// As [`room_election`].
pub async fn election_now<D>(dir: &D, room: &GroupId32) -> Result<Option<ElectionNow>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cr = seats::concluded_room(dir, room).await?;
    let obj = Obj::Row(cr.room());
    let now = cr.ask(|c, spec, law| kseat::election_now(c, law, spec, &obj));
    let Ok(now) = now else {
        return Ok(None);
    };
    let Some(election) = room_election(dir, room).await?.election else {
        return Ok(None);
    };
    let may_accept = now.winner.is_some() && (now.early || !now.landings.is_empty());
    let mut cites = now.cites;
    if !now.early {
        cites.extend(now.landings.first().copied());
    }
    Ok(Some(ElectionNow {
        election,
        electorate: now.electorate,
        voted: now.voted,
        declined: now.declined,
        passed: now.passed,
        floor: now.floor,
        winner: now.winner,
        windows: now
            .windows
            .into_iter()
            .map(|w| Window {
                held: w.held,
                candidate: w.candidate,
                landings: w.landings,
            })
            .collect(),
        may_accept,
        heads: now.head,
        set: now.set,
        cites,
    }))
}

/// The acceptances of the conferrals among `seatings`: by the holder, naming the conferral.
fn acceptances_of(rows: &BTreeMap<RowId, &PRow>, seatings: &[RowId]) -> Vec<RowId> {
    seatings
        .iter()
        .filter_map(|s| rows.get(s))
        .flat_map(|s| {
            rows.values()
                .filter(|a| a.seat.kind == kseat::SeatKind::Accept)
                .filter(|a| a.seat.of_row == Some(s.id) && s.seat.to.contains(&a.signer))
                .map(|a| a.id)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::election_id;

    /// The two known answers of the id, from the Constitution session's inputs
    /// (2026-12-28), computed apart from this code by a hand-written encoder. The seating
    /// rows are a set: their order says nothing, and one named twice is one.
    #[test]
    fn the_id_of_an_election_is_the_same_bytes_everywhere() {
        let room = "group-8ezU3QIqqrhTRYMAeKoBxdDL3mmvmAnKC1_wsrnJ3hI";
        let of = |rows: &[u8]| {
            let rows: Vec<[u8; 32]> = rows.iter().map(|b| [*b; 32]).collect();
            hex::encode(election_id(room, &rows))
        };
        let two = "00b2d883995568ffcda0e4aa59a6a4df18b43dd623dc19fe4a219f89c224aceb";
        assert_eq!(of(&[0x29, 0x2a]), two);
        assert_eq!(of(&[0x2a, 0x29, 0x2a]), two);
        assert_eq!(
            of(&[0x28]),
            "52a8a035ddceff5c995de9665ba7ed6c5436bc345cd826291761c30d621fcf61"
        );
    }
}
