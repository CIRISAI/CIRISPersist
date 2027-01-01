//! v62.0.3 — a room's moderation rows, restored onto the v62 statement layer
//! (CIRISServer#911 room moderation flags, CIRISServer#914 the admin ladder).
//! Lane MODERATION.
//!
//! WHAT WAS THERE. Server 0.5 (`room_moderation.rs`, `admin_ops.rs`) wrote a
//! moderator's `content_class:{class}` flag, a `slash` holder's quarantine
//! marker and a node's peer de-admission through persist's v61 door, and
//! DECIDED on read: a flag counted iff persist's `is_named_moderator` walk
//! said its signer held `moderate`; a quarantine held iff persist's
//! `resolve_quarantine` fold said so; a de-admitted peer's next write was
//! refused by persist's `check_peer_deadmission`. v62 deleted all of it.
//!
//! WHAT IS HERE. The PRODUCERS (persist builds the row; the caller's key signs
//! [`Draft::sig_structure`] and the statement goes to the door,
//! `Engine::put_edition2_statement`) and the READS, each the crate's answer:
//!
//! - whether a lone act of a duty holder (a quarantine marker, a slashing
//!   verdict) is in force: `seat::act_in_force` ([`lone_act_in_force`]);
//! - whether a flag's signer held `moderate` in the room at the head the flag
//!   names: `seat::members_at` over the flag's own past ([`content_class_flags`]).
//!
//! Persist's own decisions (`is_named_moderator`, the quarantine fold, the
//! de-admission gate) are NOT restored. Where the crate has no reading the
//! read returns the crate's answers it has and says what is missing; it
//! never composes a verdict (whether a flag HOLDS an item for a viewer is not
//! answered here: no crate reading names a `content_class` flag).
//!
//! THE SHAPES. The Constitution's `family_payloads_v2.cddl` (rc23-pre10) has
//! no table for `quarantine:{state}`, `slashing:{outcome}` or
//! `content_class:{class}`. The quarantine and slashing shapes are the ones the
//! crate's seat lane reads (Kernel ADOPTING, "A duty holder's lone acts":
//! `target_key()` the row's `sub`, `obj()` the room, `head()` the roster head,
//! a release a `supersedes` naming the withhold by `refs.target`), as
//! `present::seat` presents them. The flag's shape rests on Server 0.5's row
//! (`about` the item's author, the item named, `community_id` the room) with
//! the item under `refs.also.cites`, the closed also-role registry's role for
//! "the row a row cites" (`signed_object_v2.cddl`). A node's refused peers
//! are its own configuration, `config:admission:v1` (CC's ruling on #914),
//! made by the one config producer (`produce::config_set`) and read through
//! the slot rule (`claims::live_config`): never a `revocation:*` row.
//! A carried members' vote (CC 4.5.13) is a CC 2.3 bytes-plane tombstone
//! naming the proposal ([`members_action_tombstone`]); its count is the
//! Kernel's ([`members_vote`], [`report_state`]: Kernel 0.6.11's window lane).
//!
//! WHAT DOES NOT COME ACROSS (CC ruling on the 0.5 rows): THROTTLE has no
//! family and no producer here; DESCEND has no family and no
//! `hard_case:admin_action:descend` row — its v62 form is the existing
//! counted removals (a steward purge across a mesh; in a room the members'
//! action or the moderator's notice); the 0.5 key-plane "deadmit" and the
//! `revocation:peer_admission` row are not restored. No `delegation_id`
//! member is written (CC 4.5.5).

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{row_ref, Digest32};

use std::collections::{BTreeMap, BTreeSet};

use super::produce::{config_set, ClaimScope, ConfigSet, GroupKind, Pen, RoomVoice, TargetRow};
use super::rows::{self, Scan};
use super::seats::{self, AskError, GroupId32};
use crate::federation::edition2::emit::{
    draft_row, family_of_dimension, is_of_target_family, produce_error, sorted_map, Draft,
};
use crate::federation::edition2::names::RowId;
use crate::federation::types::attestation_type;
use crate::federation::{Error, FederationDirectory};
use crate::present::k5::layers::Past;
use crate::present::k5::moderation::{
    flag_readings, held_for, item_answer, item_held_for, keep_counts, lift_standing,
    objections_missing, report_state as kreport_state, Item, ItemRead, ItemReport, LiftStanding,
    Missing, Objection, Readings, ReportState, ReportWord, Viewer, Vote, WindowCloses,
};
use crate::present::k5::seat::{self as kseat, Obj, SeatKind};
use crate::present::k5::window::{
    self as kwindow, Active, Outcome as KOutcome, WinKind as KWinKind, WindowSpec,
};
use crate::present::window::WinCtx;
use crate::present::{Key, PRow};
use ciris_verify_core::namespace_match::family_id;

const P_CONTENT_CLASS: &str = "content_class:{class}";
const ROLE_CITES: &str = "also:cites";
const ROLE_TARGET: &str = "target";
/// The duty a `content_class` flag is the room's decision under (CC 4.5.5;
/// the family model's `moderation:{allegation_type}` signer rule names the
/// same seat role; Kernel's `tables.rs` duties).
pub const DUTY_MODERATE: &str = "moderate";

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn set_of(ids: &[Digest32]) -> Value {
    let mut v: Vec<Value> = ids.iter().map(row_ref).collect();
    v.sort_by_key(ciris_verify_core::cde::encode);
    v.dedup();
    Value::Array(v)
}

fn room_parts(kind: GroupKind) -> (&'static str, &'static str) {
    match kind {
        GroupKind::Family => ("family", "family_id"),
        GroupKind::Community => ("community", "community_id"),
    }
}

fn family_of(dimension: &str) -> Result<String, Error> {
    family_of_dimension(dimension).ok_or_else(|| {
        Error::InvalidArgument(format!(
            "edition2_payload_invalid: the dimension {dimension:?} resolves to no registered family"
        ))
    })
}

fn bad(m: &str) -> Error {
    Error::InvalidArgument(m.to_owned())
}

/// One word of a dimension (`{state}`, `{outcome}`, `{class}`):
/// non-empty, no `:`. The word itself is the caller's; the vocabulary is the
/// crate's to read (an unknown word concludes nothing).
fn word(w: &str, what: &str) -> Result<(), Error> {
    if w.is_empty() || w.contains(':') {
        return Err(bad(&format!("{what}: empty or contains ':'")));
    }
    Ok(())
}

/// Where a duty holder's act is exercised: the room and its roster head.
#[derive(Clone, Copy, Debug)]
pub struct RoomAct<'a> {
    /// The room's kind.
    pub kind: GroupKind,
    /// The room: its group id (`group-…`).
    pub group: &'a str,
    /// The newest counted roster change the signer held (`refs.head`): the
    /// rule crate's answer for the room (`seats::roster_heads`). REQUIRED: the
    /// crate reads the signer's duty seat at this head.
    pub head: &'a Digest32,
    /// The room's privacy; a private room's row names the signer's voice head.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

impl RoomAct<'_> {
    fn members(&self, pen: &Pen, dimension: &str) -> Vec<(Value, Value)> {
        let (scope, room_member) = room_parts(self.kind);
        vec![
            (t("author"), t(&pen.iss)),
            (t("dimension"), t(dimension)),
            (t("asserted_at"), Value::Uint(self.asserted_at_ms)),
            (t("cohort_scope"), t(scope)),
            (t(room_member), t(self.group)),
        ]
    }

    fn refs(&self, target: Option<&Digest32>, cites: &[Digest32]) -> Value {
        let mut m: Vec<(Value, Value)> = vec![(t("head"), row_ref(self.head))];
        if let Some(x) = target {
            m.push((t("target"), row_ref(x)));
        }
        let mut also: Vec<(Value, Value)> = Vec::new();
        if let Some(v) = self.voice.value() {
            also.extend(v.also_with(cites));
        } else if !cites.is_empty() {
            also.push((t("cites"), set_of(cites)));
        }
        if !also.is_empty() {
            m.push((t("also"), sorted_map(also)));
        }
        sorted_map(m)
    }
}

fn finish(
    pen: &Pen,
    sub: &str,
    row_type: &str,
    family: &str,
    members: Vec<(Value, Value)>,
    producer: &'static str,
) -> Result<Draft, Error> {
    draft_row(
        &pen.kid,
        &pen.iss,
        sub,
        row_type,
        family,
        &sorted_map(members),
    )
    .map_err(|e| produce_error(producer, e))
}

// ---------------------------------------------------------------------------
// Producers
// ---------------------------------------------------------------------------

/// **QUARANTINE A KEY** (0.5 `/v1/admin/quarantine`, tier 2): a
/// `quarantine:withhold:v1` row (`scores`) about `key` (`sub`), authored by
/// the `slash` holder (`pen`), at the room and head of `act`. Whether it is
/// in force is [`lone_act_in_force`] (the crate's `act_in_force`: the
/// signer's `slash` standing at the head, not lifted by the members, not
/// released). Who may sign it is the crate's; this draft does not check.
///
/// # Errors
/// `InvalidArgument` for an empty key; `edition2_payload_invalid` for a
/// dimension of no registered family.
pub fn quarantine_withhold(pen: &Pen, act: &RoomAct<'_>, key: &str) -> Result<Draft, Error> {
    if key.is_empty() {
        return Err(bad("quarantine: no key"));
    }
    let dimension = "quarantine:withhold:v1";
    let mut m = act.members(pen, dimension);
    m.push((t("refs"), act.refs(None, &[])));
    finish(
        pen,
        key,
        attestation_type::SCORES,
        &family_of(dimension)?,
        m,
        "quarantine_withhold",
    )
}

/// **RELEASE A QUARANTINE** (0.5 `/v1/admin/un-quarantine`): a
/// `quarantine:release:v1` `supersedes` naming the withhold (`refs.target`),
/// about the same key, signed by the holder that withheld it (Kernel
/// ADOPTING: "a release's `target()` the withhold it supersedes, signed by the
/// holder that withheld it"). The crate reads whether the release lifts it.
/// `withhold` is the withhold's statement.
///
/// # Errors
/// As [`quarantine_withhold`]; a `withhold` that is no row statement of the
/// quarantine family.
pub fn quarantine_release(
    pen: &Pen,
    act: &RoomAct<'_>,
    key: &str,
    withhold: &[u8],
) -> Result<Draft, Error> {
    if key.is_empty() {
        return Err(bad("quarantine: no key"));
    }
    let dimension = "quarantine:release:v1";
    let family = family_of(dimension)?;
    let target = TargetRow::read_of(withhold, &family)?;
    let mut m = act.members(pen, dimension);
    m.push((t("refs"), act.refs(Some(&target.id), &[])));
    finish(
        pen,
        key,
        attestation_type::SUPERSEDES,
        &family,
        m,
        "quarantine_release",
    )
}

/// **A SLASHING VERDICT** about `key` (0.5 tier 3's judgement): a
/// `slashing:{outcome}:v1` row (`scores`), authored by the `slash` holder.
/// The outcome words the crate reads are `proven_rogue` and `not_proven`
/// (Kernel `SeatKind::Slashing`; a verdict fires only on a proven ground);
/// the word is the caller's and the crate's to read, not checked here. In
/// force: [`lone_act_in_force`].
///
/// # Errors
/// As [`quarantine_withhold`]; an outcome that is empty or has `:`.
pub fn slashing_verdict(
    pen: &Pen,
    act: &RoomAct<'_>,
    key: &str,
    outcome: &str,
) -> Result<Draft, Error> {
    if key.is_empty() {
        return Err(bad("slashing: no key"));
    }
    word(outcome, "slashing outcome")?;
    let dimension = format!("slashing:{outcome}:v1");
    let mut m = act.members(pen, &dimension);
    m.push((t("refs"), act.refs(None, &[])));
    finish(
        pen,
        key,
        attestation_type::SCORES,
        &family_of(&dimension)?,
        m,
        "slashing_verdict",
    )
}

/// What a moderator's flag names (the inputs of [`content_class_flag`]).
#[derive(Clone, Copy, Debug)]
pub struct Flag<'a> {
    /// The item flagged: a content row of the room (`refs.also.cites`).
    pub item: &'a Digest32,
    /// v63.7.0 (CC 4.5.13) — what was decided on this item before, as far as the
    /// signer holds it: [`new_report_names`] gives the rows. A decision answers every
    /// report that does not have it in its past, so a report made without them is one
    /// that was answered already. Empty where nothing was decided yet.
    pub after: &'a [Digest32],
    /// The item's author (the row's `sub`): the party with standing to
    /// appeal (CC 4.5.5).
    pub author: &'a str,
    /// The class (`content_class:{class}`; Server 0.5's `infohazard` and
    /// `reported`). Open vocabulary at the door (CC 3.3.12).
    pub class: &'a str,
}

/// **FLAG AN ITEM** (0.5 `room_moderation`; CIRISServer#911): a
/// `content_class:{class}:v1` row (`scores`) authored by `pen`, about the
/// item's author, naming the item under `refs.also.cites`, at the room and
/// head of `act`.
///
/// Two readings, both the crate's (Kernel K26, CC rc23-pre11; read by Kernel
/// 0.6.11):
/// - `content_class:reported` is ANY member's row, not a duty act: it opens a
///   48-hour window, ended by the moderator's single signature inside the
///   window, by the members' ballot at its end ([`moderation_ballot`], naming
///   the flag in `refs.answers`), or by its signer's withdrawal;
/// - a `moderate` holder's own class label or gate is a lone duty act, ended
///   by its signer's withdrawal, a `review` holder's reconsideration
///   `reversed` naming it (`refs.target`; lane-takedown's
///   `ask::produce::reconsideration`, generic over the act contested), or
///   the members' lift.
///
/// A signer WITHDRAWS its flag with
/// [`content_withdraw`](super::produce::content_withdraw) over the flag's
/// statement (a `withdraws`, author = the flag's author).
///
/// # Errors
/// `InvalidArgument` for an empty author or a class that is empty or has
/// `:`; `edition2_payload_invalid` for a dimension of no registered family.
pub fn content_class_flag(pen: &Pen, act: &RoomAct<'_>, flag: &Flag<'_>) -> Result<Draft, Error> {
    if flag.author.is_empty() {
        return Err(bad("content_class: no author of the item"));
    }
    word(flag.class, "content_class class")?;
    let dimension = format!("content_class:{}:v1", flag.class);
    let mut m = act.members(pen, &dimension);
    let mut cites = vec![*flag.item];
    cites.extend_from_slice(flag.after);
    m.push((t("refs"), act.refs(None, &cites)));
    finish(
        pen,
        flag.author,
        attestation_type::SCORES,
        &family_of(&dimension)?,
        m,
        "content_class_flag",
    )
}

/// **A MEMBER'S BALLOT ON A FLAG** (CC 4.5.13, the members' moderation
/// action; Kernel K26): a `ballot:moderation_action:v1` row (`scores`)
/// authored by the member, its word in `choice` (`for` or `against`: the
/// registry's description, and the `says` Kernel's window reads), naming the
/// `content_class:reported` flag it answers in `refs.answers`, placed in the
/// room. It names no head: a ballot is an answer, not an act at a head, and a `for` that
/// names one is a moderator's keep ([`moderator_keep`]). Whether it is counted is the
/// crate's window reading.
///
/// # Errors
/// `InvalidArgument` for a choice other than `for` / `against`;
/// `edition2_payload_invalid` for a row persist's own payload check refuses.
pub fn moderation_ballot(
    pen: &Pen,
    act: &RoomAct<'_>,
    flag: &Digest32,
    choice: &str,
) -> Result<Draft, Error> {
    if choice != "for" && choice != "against" {
        return Err(bad("moderation_ballot: choice is for or against"));
    }
    let dimension = "ballot:moderation_action:v1";
    let mut m = act.members(pen, dimension);
    m.push((t("choice"), t(choice)));
    let mut refs: Vec<(Value, Value)> = vec![(t("answers"), row_ref(flag))];
    if let Some(v) = act.voice.value() {
        refs.push((t("also"), sorted_map(v.also_with(&[]))));
    }
    m.push((t("refs"), sorted_map(refs)));
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &family_of(dimension)?,
        m,
        "moderation_ballot",
    )
}

/// v63.9.0 — **A MODERATOR'S APPROVE-TO-KEEP** (CC 4.5.13, protective default, A): the
/// one signature by which a holder of `moderate` keeps a reported item in view, at any
/// point in the window. A `ballot:moderation_action:v1` row that says `for` and names the
/// head its signer holds the duty at; the head is what makes it a duty act and no vote
/// ([`moderation_ballot`] names none, whoever signs it). It answers the item's other
/// reports too, except one that has it in its past. After its signer's seat has ended it
/// goes on counting where the row that ended the seat has it in its past
/// ([`super::elections::acts_of_holder`]); else the item is gated from then on, and not
/// removed. Whether it counts at all is the Kernel's reading (`moderation::keep_counts`).
///
/// # Errors
/// As [`moderation_ballot`].
pub fn moderator_keep(pen: &Pen, act: &RoomAct<'_>, report: &Digest32) -> Result<Draft, Error> {
    let dimension = "ballot:moderation_action:v1";
    let mut m = act.members(pen, dimension);
    m.push((t("choice"), t("for")));
    let Value::Map(mut refs) = act.refs(None, &[]) else {
        return Err(bad("moderator_keep: the row's references"));
    };
    refs.push((t("answers"), row_ref(report)));
    m.push((t("refs"), sorted_map(refs)));
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &family_of(dimension)?,
        m,
        "moderator_keep",
    )
}

/// **A MEMBER'S OBJECTION TO A DUTY HOLDER'S ACT** (CC 4.5.13, "the members'
/// check"): an `objection:raised:v1` row (`scores`) authored by the member,
/// naming the act it objects to in `refs.answers` (exactly one row), carrying
/// the standing set it is cast in (`cohort` the room's scope word,
/// `cohort_key_id` its group id) and, where the member states them, its
/// `grounds`. It is placed in the room (`cohort_scope` and the room's id), as
/// the ballot is. It carries no head and no count: whether it is a voice is
/// the Kernel's reading of the members seated at the ACT's head
/// ([`act_standing`]), which needs, beside the row, the instant THIS node
/// first held it (the store keeps it per statement; nothing here writes it).
///
/// # Errors
/// `InvalidArgument` for empty grounds; `edition2_payload_invalid` for a row
/// persist's own payload check refuses.
pub fn objection_raised(
    pen: &Pen,
    act: &RoomAct<'_>,
    objects_to: &Digest32,
    grounds: Option<&str>,
) -> Result<Draft, Error> {
    let (scope, _) = room_parts(act.kind);
    let members = act.members(pen, VoteState::Raised.dimension());
    let voice = act.voice.value();
    vote_row(
        pen,
        VoteState::Raised,
        members,
        (scope, act.group),
        objects_to,
        grounds,
        voice,
        "objection_raised",
    )
}

/// The two states of an `objection:{state}` vote (CC 3.1.9.2: closed at these).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteState {
    /// `objection:assent:v1`.
    Assent,
    /// `objection:raised:v1`.
    Raised,
}

impl VoteState {
    fn dimension(self) -> &'static str {
        match self {
            VoteState::Assent => "objection:assent:v1",
            VoteState::Raised => "objection:raised:v1",
        }
    }
}

/// **A SELF-ROSTER VOTE** (CC 3.3.6.4, ruled 12-02): `objection:assent:v1` or
/// `objection:raised:v1` by a live roster key of one person on a proposal of
/// another of that person's keys. `cohort` is `self`, `cohort_key_id` the
/// person's fedID, `refs.answers` the proposal (the proposer's
/// `identity:occurrence` or `identity:occurrence_revocation` row), and the row
/// is placed at `self` (`cohort_scope: "self"`, CC 2.1: where every roster key
/// holds it), whatever the proposal's own placement. The signer is another
/// live roster key: a vote whose signer is the proposer is refused here.
/// Nothing is counted and nothing is presented to the seat quorum (Kernel
/// 0.6.12).
///
/// **Whoever is owed the person's list gets it with that list** (CC 3.3.6.4): the members of an
/// open room and contacts do, from the person's own nodes, and a private room's do not. Where
/// those are to see the change, the yes is a further voice on the change itself
/// ([`crate::ask::produce::further_voice`]).
///
/// One answer per key per proposal: a key that answers a proposal both ways
/// says nothing (CC 3.3.6.4), so before drafting, the held answers of the
/// signer in the family (`edition2_rows_authored_in_family`, the indexed read)
/// are read and a draft is refused when one already names the proposal, either
/// way.
///
/// # Errors
/// `InvalidArgument` for a signer that is the proposer, an empty fedID, empty
/// grounds, or a key that already answered this proposal;
/// `edition2_payload_invalid` for a row persist's own payload check refuses;
/// the directory's and the row loader's errors.
#[allow(clippy::too_many_arguments)]
pub async fn roster_vote<D>(
    dir: &D,
    pen: &Pen,
    state: VoteState,
    fed_id: &str,
    proposal: &Digest32,
    proposer: &str,
    grounds: Option<&str>,
    asserted_at_ms: u64,
) -> Result<Draft, Error>
where
    D: FederationDirectory + ?Sized,
{
    // A vote is per KEY: the signer is the key the pen's `kid` names.
    let own = ciris_verify_core::edition2::identity_ref(&pen.kid);
    if own == proposer {
        return Err(bad("roster_vote: the signer is the proposer"));
    }
    if fed_id.is_empty() {
        return Err(bad("roster_vote: the fedID is empty"));
    }
    // v63.1.0 — a key on a person's list speaks only as that person (Kernel
    // 0.7.4: a seated key under its own name is no voice), so the vote is
    // signed as `fed_id` whatever `iss` the pen carries. A key that is not on
    // the list signs as the person too and is no voice of it.
    let as_person = Pen {
        kid: pen.kid,
        iss: fed_id.to_owned(),
    };
    let pen = &as_person;
    let family = family_id(P_OBJECTION);
    for held in dir
        .edition2_rows_authored_in_family(&family, &pen.iss)
        .await?
    {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &held)
            .await
            .map_err(|e| bad(&format!("roster_vote: a held answer is unreadable: {e}")))?
        {
            if r.signer == own
                && r.refs
                    .iter()
                    .any(|n| n.role == "answers" && n.row.0 == *proposal)
            {
                return Err(bad(
                    "roster_vote: this key already answered the proposal (one answer per key)",
                ));
            }
        }
    }
    let members = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(state.dimension())),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
        (t("cohort_scope"), t("self")),
    ];
    vote_row(
        pen,
        state,
        members,
        ("self", fed_id),
        proposal,
        grounds,
        None,
        "roster_vote",
    )
}

#[allow(clippy::too_many_arguments)]
fn vote_row(
    pen: &Pen,
    state: VoteState,
    mut m: Vec<(Value, Value)>,
    cohort: (&str, &str),
    answers: &Digest32,
    grounds: Option<&str>,
    voice: Option<crate::ask::produce::VoiceRef>,
    producer: &'static str,
) -> Result<Draft, Error> {
    m.push((t("cohort"), t(cohort.0)));
    m.push((t("cohort_key_id"), t(cohort.1)));
    if let Some(g) = grounds {
        if g.is_empty() {
            return Err(bad(&format!(
                "{producer}: grounds, where given, are not empty"
            )));
        }
        m.push((t("grounds"), t(g)));
    }
    let mut refs: Vec<(Value, Value)> = vec![(t("answers"), row_ref(answers))];
    if let Some(v) = voice {
        refs.push((t("also"), sorted_map(v.also_with(&[]))));
    }
    m.push((t("refs"), sorted_map(refs)));
    let dimension = state.dimension();
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &family_of(dimension)?,
        m,
        producer,
    )
}

/// **A VIEWER'S CONSENT TO VIEW AN ITEM BEHIND THE INTERSTITIAL** (CC 4.5.13,
/// "Infohazard consent gate"; Kernel 0.6.11 `moderation::consented`): a
/// `view_consent:{class}:v1` row (`scores`), the viewer's own (author, `iss`
/// and `sub` are the viewer: nobody signs one for another), `{class}` the flag
/// it answers (`reported`, `infohazard`), placed where the item is placed
/// (`act` names the room), the item under `refs.also.cites` and no other row.
/// It binds nobody but the viewer and enters no count; the viewer takes it
/// back by a `withdraws` of its own (`content_withdraw`).
///
/// # Errors
/// `InvalidArgument` for a class that is empty or holds a `:`;
/// `edition2_payload_invalid` for a row persist's own payload check refuses.
pub fn view_consent(
    pen: &Pen,
    act: &RoomAct<'_>,
    class: &str,
    item: &Digest32,
) -> Result<Draft, Error> {
    word(class, "view_consent: class")?;
    let dimension = format!("view_consent:{class}:v1");
    let mut m = act.members(pen, &dimension);
    m.push((
        t("refs"),
        sorted_map(vec![(
            t("also"),
            sorted_map(vec![(t("cites"), set_of(&[*item]))]),
        )]),
    ));
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &family_of(&dimension)?,
        m,
        "view_consent",
    )
}

// ---------------------------------------------------------------------------
// The node's refused peers: `config:admission` (CC 3.1.9 / 3.4.5)
// ---------------------------------------------------------------------------

/// The config key of a node's refused peers: the row is `config:admission:v1`.
pub const ADMISSION_CONFIG_KEY: &str = "admission";

/// The `body` member listing the refused peers (read only: CC 3.4, "a
/// producer writes none").
const REFUSED_PEERS: &str = "refused_peers";

pub use super::claims::{
    refusals_in_force, refused_at, refused_list, Refusals, RefusedAt, REFUSED_PEER_KEY,
};

/// One refusal of one peer (the inputs of [`refuse_peer`]).
#[derive(Clone, Copy, Debug)]
pub struct RefusedPeer<'a> {
    /// The node that refuses (`sub`).
    pub node: &'a str,
    /// The refused peer's identity reference (`body.refused_peer`).
    pub peer: &'a str,
    /// `refs.head`: on the node's OWNER's row, the owner binding it stands
    /// on (else `act_names_no_head`); `None` on the node's own row.
    pub head: Option<&'a Digest32>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **REFUSE ONE PEER** (CC 3.4): a `config:refused_peer:v1` row about the
/// node, signed by the node or its live owner, whose `body` carries exactly
/// `refused_peer`. It supersedes nothing: two rows naming one peer both
/// stand, and each is lifted only by its own withdrawal
/// ([`crate::ask::produce::claim_withdraw`] of this row; the owner may
/// withdraw a row its node signed). This is the one refusal a producer
/// writes; a legacy `refused_peers` set is read ([`refused_peers`]) and no
/// longer written.
///
/// # Errors
/// As [`config_set`]; `InvalidArgument` for an empty peer.
pub fn refuse_peer(pen: &Pen, r: &RefusedPeer<'_>) -> Result<Draft, Error> {
    if r.peer.is_empty() {
        return Err(bad("refuse_peer: an empty identity reference"));
    }
    let value = sorted_map(vec![(t(REFUSED_PEER_KEY), t(r.peer))]);
    config_set(
        pen,
        &ConfigSet {
            node: r.node,
            key: REFUSED_PEER_KEY,
            value: &value,
            scope: ClaimScope::SelfCollective,
            head: r.head,
            replaces: None,
            asserted_at_ms: r.asserted_at_ms,
        },
    )
}

/// **THE NODE'S REFUSED PEERS**: `body.refused_peers` of the `admission`
/// row in force in the node's live config ([`live_config`](super::claims::live_config),
/// the slot rule between the node and its owner). No row in force: none.
///
/// # Errors
/// As `live_config`; [`AskError::UndecidedAt`]/[`AskError::Undecided`] when
/// the slot rule gives no single row; [`AskError::Waiting`] when the row in
/// force is not held.
pub async fn refused_peers<D>(dir: &D, node: &str) -> Result<BTreeSet<String>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use super::claims::ConfigLive;
    let live = super::claims::live_config(dir, node).await?;
    let row = match live.live.get(ADMISSION_CONFIG_KEY) {
        None | Some(ConfigLive::Unset) => return Ok(BTreeSet::new()),
        Some(ConfigLive::InForce { row, .. }) => *row,
        Some(ConfigLive::Undecided(_)) => {
            return Err(AskError::Undecided {
                what: "config:admission: the slot rule gives no single row in force",
            })
        }
    };
    let set = super::rows::RowSet::gather(dir, &[row]).await?;
    let Some(payload) = set.rows.get(&row).and_then(|r| r.payload.as_ref()) else {
        return Err(AskError::Waiting {
            lacks: vec![row],
            not_presentable: set.not_presentable,
        });
    };
    Ok(payload
        .get_text("body")
        .and_then(|b| b.get_text(REFUSED_PEERS))
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_text)
        .map(str::to_owned)
        .collect())
}

// ---------------------------------------------------------------------------
// The members' moderation action: the tombstone of a carried vote (CC 4.5.13)
// ---------------------------------------------------------------------------

/// The basis a carried members' vote withholds under: `community_standards`
/// (a 30-day counter-notice window, `COUNTER_NOTICE_BASES`).
pub const MEMBERS_ACTION_BASIS: &str = "community_standards";

/// The members' count on a `content_class:reported` proposal in `room`, read
/// as Kernel 0.6.11's window lane reads it (K26): the proposal presented as
/// the window's opener (`moderation_action`, the policy row), each
/// `ballot:moderation_action` naming it in `refs.answers` presented as an
/// answer with its `choice` as the word it says, a ballot withdrawn by its own
/// signer dropped, a holder of `moderate` resolving the window by its own
/// ballot and two holders that disagree resolving nothing. Persist counts
/// nothing: the `keep` reading is `window::outcome` over the table as written
/// (`for` carries), the `against` reading the same ballots with the two words
/// swapped (`moderation::Vote::read`).
///
/// A holder of `moderate` resolves the window at once by its own ballot (`for` /
/// `against`), and two holders that disagree resolve nothing. The members'
/// fallback (a strict majority of those who voted, floor two voices) is the
/// table's `at_close` clause: it carries through a member's landing
/// ([`members_window_step`]). Until one concludes, members' ballots read as
/// [`Vote::Uncarried`], never as carried. [`Vote::None`] is a report on which no vote
/// was counted: only such a report can be removed by the close (Kernel 0.13).
///
/// # Errors
/// [`AskError::Waiting`] naming the proposal when it is not held;
/// [`AskError::Undecided`] when the row is not a `content_class` proposal of
/// this room; otherwise as [`seats::concluded_room_with`].
pub async fn members_vote<D>(dir: &D, room: &GroupId32, proposal: &RowId) -> Result<Vote, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(vote_of(dir, room, proposal).await?.vote)
}

/// The members' count with whether it is disputed ([`members_count`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MembersCount {
    /// As [`members_vote`].
    pub vote: Vote,
    /// The Kernel's window reading is Contested: concluded landings state
    /// different outcomes. Nothing the count would change has changed
    /// ([`report_state`] reads the window as open, and nothing is
    /// tombstoned); a client may show the dispute.
    pub contested: bool,
}

/// [`members_vote`], with whether the count is contested.
///
/// # Errors
/// As [`members_vote`].
pub async fn members_count<D>(
    dir: &D,
    room: &GroupId32,
    proposal: &RowId,
) -> Result<MembersCount, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let r = vote_of(dir, room, proposal).await?;
    Ok(MembersCount {
        vote: r.vote,
        contested: r.contested,
    })
}

/// The set with the window lane's facts presented: the `reported` flag as the
/// window's opener (`moderation_action`), a ballot's `choice` and a step's
/// word as the word it says. `swap` reads each ballot the other way round
/// (`moderation::Vote::read`'s `against`). A PRESENTATION, never a verdict.
///
/// The rows of a moderator election are left as the seat lane has them. Its ballots answer
/// no report: read as answers here they concluded nothing, nor did the acceptance that
/// stands on them, and no report in a room that had elected its moderator opened a window.
fn with_window_facts(p: &seats::Presented, swap: bool) -> seats::Presented {
    let election = |r: &&PRow| super::elections::stated(r).is_some();
    let elections: BTreeSet<RowId> = p.rows().iter().filter(election).map(|r| r.id).collect();
    p.mapped(move |r| {
        // A device list's window facts are already on the row.
        if r.win.kind.is_some() {
            return;
        }
        let mut names = r.refs.iter().filter(|n| n.role == "prev");
        if elections.contains(&r.id) || names.any(|n| elections.contains(&n.row)) {
            return;
        }
        let ctx = WinCtx {
            window: (r.family == family_id(P_CONTENT_CLASS)
                && dimension_leaf(r, 1).as_deref() == Some("reported"))
            .then(|| FAMILY_ACTION.to_owned()),
        };
        crate::present::window::derive(r, &ctx);
        if swap {
            let landing = r.win.kind == Some(KWinKind::Landing);
            r.win.says = r.win.says.take().map(|w| match w.as_str() {
                "for" => "against".to_owned(),
                "against" => "for".to_owned(),
                // the mirror of a landing's word: the landing that says the
                // keep side carried nothing is the against side's, were it
                // to carry
                "refused" if landing => "landed".to_owned(),
                "landed" if landing => "refused".to_owned(),
                _ => w,
            });
        }
    })
}

/// The opener's table by its window name: the `moderation_action` row.
fn moderation_tables(spec: &WindowSpec<i64>) -> impl Fn(&String) -> Option<WindowSpec<i64>> + '_ {
    move |w: &String| (w == FAMILY_ACTION).then(|| spec.clone())
}

/// What the window lane gives about one proposal.
struct VoteReading {
    vote: Vote,
    /// The Kernel's window reading is itself Contested (two concluded
    /// landings state different outcomes): the count is disputed.
    contested: bool,
    /// The row raised an action in the room. That is a member's act (CC 4.5.13), so one by a
    /// key with no member's seat at the head it names raises none.
    raised: bool,
    /// Its signer took it back, or their seat ended beside it ([`left_beside`]) before its window
    /// had closed here, and no landing had settled it: nothing is removed on it any more. What was decided on it stands: a
    /// moderator's keep and a vote are their signers' own, and answer the item's other reports
    /// as before.
    over: bool,
    /// The instant this node first held the proposal (the window opens
    /// there), ms.
    opened: Option<i64>,
    /// The proposal's signer: the reporter.
    reporter: Key,
    /// How many ballots name the proposal (held, withdrawn or not) whose
    /// signer counts at the proposal's head.
    ballots: usize,
    /// The concluded landings of its window, by row id: the members' ballots
    /// were read there, whatever they came to.
    landings: Vec<RowId>,
}

impl VoteReading {
    /// When its window opened; `None` for one that has none (any more).
    fn window(&self) -> Option<i64> {
        self.opened.filter(|_| self.raised && !self.over)
    }

    /// Whether ballots on it are held that no landing has counted: a member's landing can
    /// still say what they come to, also once its signer took the report back.
    fn to_be_counted(&self) -> bool {
        self.raised && self.landings.is_empty() && self.ballots > 0
    }
}

/// The scopes whose holders count in a moderation window: `member` and
/// `moderate` (an agent that moderates is on the roster as a holder of
/// `moderate`), and the scopes the window's table names as counted and as the
/// concluder, where each is a plain scope word.
fn counting_scopes(spec: &WindowSpec<i64>) -> Vec<String> {
    let mut v: Vec<String> = vec!["member".to_owned(), "moderate".to_owned()];
    for w in [&spec.counted, &spec.concluder] {
        let plain = !w.is_empty()
            && w != "local"
            && w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if plain && !v.contains(w) {
            v.push(w.clone());
        }
    }
    v
}

/// Who counts at some heads: `seated`, the keys that hold any of the scopes
/// there (each seated key with its other keys and the live keys of its person), and `present`, those of them
/// whose seat is on the room's roster now (not removed, not left; seated
/// again counts).
#[derive(Clone, Debug, Default)]
struct Counting {
    seated: BTreeSet<Key>,
    present: BTreeSet<Key>,
}

/// The most rows read behind a head to tell whose it is.
const HEAD_PAST_LIMIT: usize = 4096;

/// The keys that hold any of `scopes` at `heads` over `room`: the Kernel's
/// `seat::members_in` over the whole room as held, at the heads themselves.
/// No head named, or nobody seated in the scopes, is an empty answer. So is a head whose whole
/// past is here and which the room's reading does not have, another room's row or a step that
/// this room passes over: nobody is seated in the room there, and the writer of a row chooses what
/// it names. `None` only where a head cannot be read (the room does not read, or the head is not
/// held here, or waits): a caller leaves such a row's reading to wait for the head, or leaves
/// the row out, as its kind says.
///
/// `about`: the row that is asked about, a report or a moderator's act. Whoever had left when it was
/// made is not seated for it: a resignation is no head, so the row names it
/// ([`new_report_names`]). Whoever left since is.
async fn counting_at<D>(
    dir: &D,
    room: &GroupId32,
    heads: &[RowId],
    scopes: &[String],
    about: Option<&RowId>,
) -> Option<Counting>
where
    D: FederationDirectory + ?Sized,
{
    if heads.is_empty() {
        return Some(Counting::default());
    }
    let cr = seats::concluded_room(dir, room).await.ok()?;
    let read = |h: &RowId| cr.presented().rows().iter().any(|r| r.id == *h);
    let mut of_the_room: Vec<RowId> = Vec::new();
    for h in heads {
        if read(h) {
            of_the_room.push(*h);
            continue;
        }
        let past = rows::past_of(dir, h, HEAD_PAST_LIMIT).await.ok()?;
        past.complete().ok()?;
    }
    if of_the_room.is_empty() {
        return Some(Counting::default());
    }
    let heads = &of_the_room;
    let mut names = Vec::new();
    if let Some(row) = about {
        if let rows::Loaded::Row(p) = rows::load_row(dir, row).await.ok()? {
            names.extend(p.names.iter().copied());
        }
    }
    let room_obj: Obj<RowId, Key> = Obj::Row(cr.room());
    let seated = cr.ask(|c, spec, law| {
        let g = &c.g;
        let past = |a: &RowId, b: &RowId| match (g.idx(a), g.idx(b)) {
            (Some(a), Some(b)) => g.in_past(a, b),
            _ => false,
        };
        // Who was seated at the heads is asked, and the crate reads a leaving with the heads
        // wherever among the rows it is. One that came after them, and that the row asked about
        // does not know of, is not given to it: what somebody signed as a member counts as a
        // member's, whoever left since.
        // (Whoever lays down a duty stays: that is read as the crate reads it.)
        let left_since = |r: &PRow| {
            let before = |h: &RowId| *h == r.id || past(&r.id, h);
            r.seat.kind == SeatKind::Withdraw
                && !ends_a_duty(c, r)
                && !heads.iter().chain(&names).any(before)
        };
        let rows = c.cs().iter().map(|&i| g.row(i));
        let rows: Vec<&PRow> = rows.filter(|r| !left_since(r)).collect();
        let mut seated: BTreeSet<Key> = BTreeSet::new();
        for sc in scopes {
            seated.extend(kseat::members_in(
                &rows, &past, law, spec, &room_obj, heads, sc,
            ));
        }
        seated
    });
    let mut out = Counting::default();
    for m in &seated {
        let mut keys = BTreeSet::from([m.clone()]);
        if let Some(ks) = cr.keys_of().get(m) {
            keys.extend(ks.iter().cloned());
        }
        // The seat is the person's (or a voice's): a key of that person, a
        // second device included, speaks for the seat. Where one person's list cannot be
        // told, the key that is seated speaks for it alone: nobody else's count waits for it.
        // One that the room has seated as an agent speaks for nobody: an agent has no vote.
        match seats::persons_own_keys_in(dir, m, Some(&seats::group_text(room))).await {
            Ok(list) => keys.extend(list),
            Err(e) if super::key_grants::is_storage_failure(&e) => return None,
            Err(_) => {}
        }
        if cr.roster().contains(m) {
            out.present.extend(keys.iter().cloned());
        }
        out.seated.extend(keys);
    }
    Some(out)
}

/// The heads and the scopes of one [`counting_at`] ask.
type CountingAsk = (Vec<RowId>, Vec<String>);

/// [`counting_at`], read once for each distinct set of heads, scopes and row asked about.
struct CountingCache<'a, D: ?Sized> {
    dir: &'a D,
    room: &'a GroupId32,
    seen: std::collections::BTreeMap<(CountingAsk, Option<RowId>), Option<Counting>>,
}

impl<'a, D: FederationDirectory + ?Sized> CountingCache<'a, D> {
    fn new(dir: &'a D, room: &'a GroupId32) -> Self {
        Self {
            dir,
            room,
            seen: std::collections::BTreeMap::new(),
        }
    }

    /// Who holds a scope at the heads and is in the room now: [`Counting::present`] is asked.
    async fn at(&mut self, heads: &[RowId], scopes: &[String]) -> Option<Counting> {
        self.for_row(None, heads, scopes).await
    }

    /// Who counts for the row `about`, made at these heads.
    async fn for_row(
        &mut self,
        about: Option<&RowId>,
        heads: &[RowId],
        scopes: &[String],
    ) -> Option<Counting> {
        let key = ((heads.to_vec(), scopes.to_vec()), about.copied());
        if let Some(got) = self.seen.get(&key) {
            return got.clone();
        }
        let got = counting_at(self.dir, self.room, heads, scopes, about).await;
        self.seen.insert(key, got.clone());
        got
    }
}

/// The `refs.head` rows of a held row.
async fn heads_of<D>(dir: &D, id: &RowId) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match rows::load_row(dir, id).await? {
        rows::Loaded::Row(p) => p
            .refs
            .iter()
            .filter(|n| n.role == "head" || n.role == "further_heads")
            .map(|n| n.row)
            .collect(),
        _ => Vec::new(),
    })
}

/// The rows of `ids` the read keeps, and those it leaves out: a row whose past
/// is all held (`incomplete` does not hold it) stays; one whose past is not
/// all held stays only where a verified signer of it is `present` at the
/// heads. Where the count could not be read every row stays.
async fn keep_counting<D>(
    dir: &D,
    standing: &Option<Counting>,
    incomplete: &BTreeSet<RowId>,
    ids: Vec<RowId>,
) -> Result<(Vec<RowId>, Vec<RowId>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(st) = standing else {
        return Ok((ids, Vec::new()));
    };
    let (mut kept, mut left) = (Vec::new(), Vec::new());
    for id in ids {
        let counts = !incomplete.contains(&id)
            || match rows::load_row(dir, &id).await? {
                rows::Loaded::Row(p) => st.present.contains(&p.signer),
                _ => true,
            };
        if counts {
            kept.push(id);
        } else {
            left.push(id);
        }
    }
    if !left.is_empty() {
        tracing::debug!(
            rows = ?left.iter().map(|i| hex::encode(i.0)).collect::<Vec<_>>(),
            "rows whose past is not all held and whose signer does not count are not read"
        );
    }
    Ok((kept, left))
}

/// `standing`'s present keys for each of `ids`: where the count could not be
/// read there is none (every name is followed).
fn counted_by(
    ids: &BTreeSet<RowId>,
    standing: &Option<Counting>,
) -> BTreeMap<RowId, BTreeSet<Key>> {
    match standing {
        Some(st) => ids.iter().map(|i| (*i, st.present.clone())).collect(),
        None => BTreeMap::new(),
    }
}

/// What a kept row waits on: a row the read keeps whose past is not all held
/// makes the read wait for what it lacks. `waits` is [`seats::waits_among`]'s
/// answer over the rows asked about.
fn wait_for_kept(waits: &BTreeMap<RowId, BTreeSet<RowId>>, kept: &[RowId]) -> Result<(), AskError> {
    let lacks: BTreeSet<RowId> = kept
        .iter()
        .filter_map(|i| waits.get(i))
        .flatten()
        .copied()
        .collect();
    if lacks.is_empty() {
        return Ok(());
    }
    Err(AskError::Waiting {
        lacks: lacks.into_iter().collect(),
        not_presentable: Vec::new(),
    })
}

/// Whether `r` is by one of `keys`: signed by it, or by a device that signed for it. The
/// device may have been taken off since; which of its rows still count is the Kernel's to
/// say, over the row's own past, and it is given every one.
fn is_by(r: &PRow, keys: &BTreeSet<Key>) -> bool {
    keys.contains(&r.signer) || r.author.as_ref().is_some_and(|a| keys.contains(a))
}

/// The key that signed a held row.
async fn signer_of<D>(dir: &D, id: &RowId) -> Result<Option<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match rows::load_row(dir, id).await? {
        rows::Loaded::Row(p) => Some(p.signer.clone()),
        _ => None,
    })
}

/// The rows found that answer a proposal, and the ballots among them.
///
/// Who counts is the set at the head the proposal (the opener) names: the
/// Kernel counts a ballot against the roster at the opener's head
/// (kernel-v0.7.2 `crates/ciris-kernel/src/window.rs:658`; the opener's head
/// is `p.head()` at `window.rs:778`), so a key seated after it does not
/// count, and a window step names no other head. The set is the holders of
/// `member` and of `moderate` there, and of the scopes the window's table
/// names. A ballot or step whose past is not all held stays only where its
/// signer is in the set; the withdrawals taken are those the ballot's own
/// signer wrote (`window.rs:520-546`: the Kernel reads no other). Where the
/// head cannot be read every row stays.
struct ProposalRows {
    seed: Vec<RowId>,
    /// How many of the ballots kept are by a signer who counts at the
    /// proposal's head (all of them where that set cannot be read).
    counted: usize,
    /// How many of those the read leaves out: held, and not readable yet.
    unread: usize,
    /// The keys that count at the proposal's head; `None` where that head
    /// cannot be read.
    seated: Option<BTreeSet<Key>>,
}

async fn proposal_rows<D>(
    dir: &D,
    room: &GroupId32,
    scan: &Scan,
    proposal: &RowId,
) -> Result<ProposalRows, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let fam_ballot = family_id("ballot:moderation_action");
    let fam_window = family_id("window:{state}");
    let spec = policy_window(FAMILY_ACTION)?;
    let scopes = counting_scopes(&spec);
    let proposal_heads = heads_of(dir, proposal).await?;
    let standing = if proposal_heads.is_empty() {
        None
    } else {
        CountingCache::new(dir, room)
            .for_row(Some(proposal), &proposal_heads, &scopes)
            .await
    };
    let named = rows::drop_unproven(dir, scan.naming(proposal)).await?;
    let (mut ballots, mut steps) = (Vec::new(), Vec::new());
    for i in named {
        match scan.rows.get(&i).map(|r| &r.family) {
            // A moderator's keep is no vote, whoever signed it (CC 4.5.13).
            Some(f) if *f == fam_ballot => match rows::load_row(dir, &i).await? {
                rows::Loaded::Row(p) if p.is_moderators_keep() => {}
                _ => ballots.push(i),
            },
            Some(f) if *f == fam_window => steps.push(i),
            _ => {}
        }
    }
    let mut withdrawals: Vec<(RowId, RowId)> = Vec::new();
    for b in &ballots {
        let by = signer_of(dir, b).await?;
        for w in rows::drop_unproven(dir, scan.naming(b)).await? {
            if let rows::Loaded::Row(p) = rows::load_row(dir, &w).await? {
                if p.seat.kind == SeatKind::Withdraw && Some(&p.signer) == by.as_ref() {
                    withdrawals.push((*b, w));
                }
            }
        }
    }
    let mut asked: BTreeSet<RowId> = ballots.iter().chain(steps.iter()).copied().collect();
    asked.extend(withdrawals.iter().map(|(_, w)| *w));
    let waits = seats::waits_among(dir, &asked, &counted_by(&asked, &standing)).await?;
    let incomplete: BTreeSet<RowId> = waits.keys().copied().collect();
    // The Kernel counts no ballot of a key that is not seated at the
    // proposal's head (the proposal's own signer apart): such a ballot is
    // left out, complete or not.
    let ballots = match &standing {
        Some(st) => {
            let reporter = signer_of(dir, proposal).await?;
            let mut mine = Vec::new();
            for b in ballots {
                let theirs = match rows::load_row(dir, &b).await? {
                    rows::Loaded::Row(p) => {
                        is_by(&p, &st.seated) || Some(&p.signer) == reporter.as_ref()
                    }
                    _ => true,
                };
                if theirs {
                    mine.push(b);
                }
            }
            mine
        }
        None => ballots,
    };
    let all_ballots = ballots.clone();
    let (ballots, unread) = keep_counting(dir, &standing, &incomplete, ballots).await?;
    let (steps, _) = keep_counting(dir, &standing, &incomplete, steps).await?;
    wait_for_kept(&waits, &ballots)?;
    wait_for_kept(&waits, &steps)?;
    // Every proven ballot is counted against the seating at the proposal's
    // head, before any is left out: a ballot of a key seated there holds a
    // removal back whether or not the key has left since, and a ballot that
    // cannot be read yet is not for that reason no ballot.
    let mut counted = 0;
    for b in &all_ballots {
        let counts = match (&standing, rows::load_row(dir, b).await?) {
            (Some(st), rows::Loaded::Row(p)) => is_by(&p, &st.seated),
            _ => true,
        };
        counted += usize::from(counts);
    }
    let mut seed = steps;
    seed.extend(ballots.iter().copied());
    let own: Vec<RowId> = withdrawals
        .iter()
        .filter(|(b, _)| ballots.contains(b))
        .map(|(_, w)| *w)
        .collect();
    let (own, _) = keep_counting(dir, &standing, &incomplete, own).await?;
    wait_for_kept(&waits, &own)?;
    seed.extend(own);
    Ok(ProposalRows {
        seed,
        counted,
        unread: unread.len(),
        seated: standing.map(|st| st.seated),
    })
}

/// Whether `proposal` raised an action in its room: who may is the Kernel's rule (the policy
/// row's `opener`).
fn raises(c: &crate::present::k5::layers::Concluded<'_, PRow>, proposal: &RowId) -> bool {
    c.g.idx(proposal)
        .is_some_and(|i| c.concluded(i) && c.g.row(i).win.kind == Some(KWinKind::Open))
}

/// The ballots on `proposal` that the Kernel counts from: the concluded ones less
/// each that its own signer took back, with who signed it and what it says.
fn standing_ballots<'c>(
    c: &'c crate::present::k5::layers::Concluded<'_, PRow>,
    spec: &WindowSpec<i64>,
    proposal: &RowId,
) -> Vec<&'c PRow> {
    let all: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
    let answers: Vec<&PRow> = all
        .iter()
        .copied()
        .filter(|r| r.win.kind == Some(KWinKind::Answer) && r.seat.of_row == Some(*proposal))
        .collect();
    kwindow::unwithdrawn(answers, &all, &kwindow::ballot_words(spec), |r| {
        r.win.says.as_deref()
    })
}

/// Whether the end `end` is of a duty, which leaves its holder a member. A withdrawal of the row that
/// conferred it can state none, and is of what that row says then, as the Kernel reads it.
fn ends_a_duty(c: &crate::present::k5::layers::Concluded<'_, PRow>, end: &PRow) -> bool {
    let conferred = end.seat.target.and_then(|t| c.g.idx(&t));
    let conferred = conferred.and_then(|t| c.g.row(t).seat.scope.as_deref());
    matches!(
        end.seat.scope.as_deref().or(conferred),
        Some("moderate" | "duty")
    )
}

/// v63.11.0 (CIRISPersist#1404; CC 3.3.4, CC 2.4.1.1; CIRISConstitution#332) — the rows that ended
/// the seat of the member who made the report `row` beside it: such a row does not have the report
/// in its past, nor the report that row. Nothing says then that they were a member when they made
/// it, so it asks nobody and no item goes because nobody answered. The Kernel reads a moderator's
/// act so (`seat::row_counts`), and a report not yet: its answer takes this one's place.
fn left_beside(
    c: &crate::present::k5::layers::Concluded<'_, PRow>,
    law: &kseat::SeatLaw,
    spec: &crate::present::seat::PersistCut<'_>,
    row: &RowId,
) -> Vec<RowId> {
    let Some(x) = c.g.idx(row) else {
        return Vec::new();
    };
    let report = c.g.row(x);
    let Some(room) = report.seat.obj.clone() else {
        return Vec::new();
    };
    let before = c.cs().iter().copied().filter(|&q| c.g.in_past(q, x));
    let before: Vec<usize> = before.collect();
    let past = Past::new(&c.g, x, &before);
    let members = kseat::members_at(&past, law, spec, &room, &report.seat.head, "member");
    let seats = kseat::Seats::new(c, law, spec, None);
    let persons = kseat::persons_over(c, law, spec, &room);
    let theirs = |m: &&Key| {
        report.author.as_ref() == Some(*m) || kseat::same_person(&persons, &report.signer, m)
    };
    let ends = members
        .iter()
        .filter(theirs)
        .flat_map(|m| kseat::seat_ends(c, law, &seats, &persons, m, &room));
    let beside =
        |e: &usize| !ends_a_duty(c, c.g.row(*e)) && !c.g.in_past(*e, x) && !c.g.in_past(x, *e);
    ends.filter(beside).map(|e| c.g.row(e).id).collect()
}

async fn vote_of<D>(dir: &D, room: &GroupId32, proposal: &RowId) -> Result<VoteReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::shared(dir).await?;
    let ProposalRows {
        seed,
        counted: ballots,
        unread,
        seated,
    } = proposal_rows(dir, room, &scan, proposal).await?;
    let cr = seats::concluded_room_over(dir, room, vec![*proposal], seed).await?;
    let held = |i: &RowId| cr.presented().rows().iter().find(|r| r.id == *i);
    let Some(flag) = held(proposal) else {
        return Err(AskError::Waiting {
            lacks: vec![*proposal],
            not_presentable: Vec::new(),
        });
    };
    if !flag.family.eq(&family_id(P_CONTENT_CLASS)) || flag.seat.obj != Some(Obj::Row(cr.room())) {
        return Err(AskError::Undecided {
            what: "the row asked about is not a content_class proposal raised in this room",
        });
    }
    let opened = first_held_ms(dir, proposal).await?;
    let spec = policy_window(FAMILY_ACTION)?;
    let tables = moderation_tables(&spec);
    // The Kernel's recount is over a landing's causal past plus what is
    // concurrent with it (CC 3.3.6.4), whichever ballots the landing cites:
    // every answer is presented, and `window::outcome` reads it.
    let windowed = |swap: bool| {
        let pres = with_window_facts(cr.presented(), swap);
        let law = pres.law();
        pres.read_windows(&tables, |c, cut| {
            let Some(i) = c.g.idx(proposal) else {
                return KOutcome::None;
            };
            kwindow::outcome(c, i, &tables, law, cut, &|_| true)
        })
    };
    let keep = windowed(false);
    let against = windowed(true);
    // A disputed count (concluded landings stating different outcomes): the
    // Kernel's reading is Contested, and nothing it would change has changed.
    let contested = matches!(keep, KOutcome::Contested) || matches!(against, KOutcome::Contested);
    // v63.9.0 (Kernel 0.13; CC 4.5.13, "How the fallback closes") — was ANY vote
    // counted? A report on which one was is never removed. A person has one voice: their
    // `for` beside their own `against` is none, and a ballot they took back is none.
    let pres = with_window_facts(cr.presented(), false);
    let person = |k: &Key| {
        cr.keys_of()
            .iter()
            .find(|(_, ks)| ks.contains(k))
            .map_or_else(|| k.clone(), |(m, _)| m.clone())
    };
    // Whose voice a ballot is: the person its signer is a key of now, or was when it signed.
    let voice_of = |r: &PRow| {
        let of_now = person(&r.signer);
        let gone = of_now == r.signer && !cr.keys_of().contains_key(&of_now);
        let author = r.author.as_ref().filter(|_| gone);
        author.map_or(of_now, person)
    };
    let law = pres.law();
    let (raised, left, said, landings) = pres.read_windows(&tables, |c, cut| {
        let raised = raises(c, proposal);
        let left = left_beside(c, law, cut, proposal);
        let said: Vec<(Key, Option<String>)> = standing_ballots(c, &spec, proposal)
            .into_iter()
            .filter(|r| seated.as_ref().is_none_or(|s| is_by(r, s)))
            .map(|r| (voice_of(r), r.win.says.clone()))
            .collect();
        let landings: Vec<RowId> = c
            .cs()
            .iter()
            .map(|&i| c.g.row(i))
            .filter(|r| r.win.kind == Some(KWinKind::Landing) && r.seat.of_row == Some(*proposal))
            .map(|r| r.id)
            .collect();
        (raised, left, said, landings)
    });
    // Where the window had closed here before such an end counted, the item had gone by then on
    // the report of somebody who was a member as far as anybody here could tell, and nobody had
    // answered it: it stays gone (CC 4.5.13). Both instants are this node's own, as the window is.
    // An end counts once all it names is held and its count is met, whoever had signed it before.
    // And a report that had asked nobody by the close, for not all it stands on counted here, let
    // nothing go before it did.
    let closed = opened.map(|ms| ms.saturating_add(spec.secs));
    let left_in_time = match closed.filter(|_| !left.is_empty()) {
        None => !left.is_empty(),
        Some(close) => {
            let asked = |ms: i64| {
                let by_then = pres.as_held_before(ms);
                by_then.read_windows(&tables, |c, _| raises(c, proposal))
            };
            let mut at = vec![close];
            at.extend(
                pres.held_behind(proposal)
                    .into_iter()
                    .filter(|ms| *ms > close),
            );
            // what counts goes on counting, so the first is found by halves
            let first = at.partition_point(|ms| !asked(*ms));
            let went = at.get(first).copied().unwrap_or(close);
            let by_then = pres.as_held_before(went);
            by_then.read_windows(&tables, |c, cut| {
                !left_beside(c, law, cut, proposal).is_empty()
            })
        }
    };
    // One whose withdrawal by its own signer cannot be read yet is over as well: nobody else
    // has to wait for what that row names, and nothing is removed on a report its signer
    // does not stand by.
    let taken_back = !matches!(
        super::withdrawals::withdrawn_held(dir, flag).await?,
        Ok(None)
    );
    let mut voices: BTreeMap<Key, BTreeSet<Option<String>>> = BTreeMap::new();
    for (by, word) in said {
        voices.entry(by).or_default().insert(word);
    }
    let counted = if ballots == 0 {
        Some(false)
    } else if seated.is_none() || unread > 0 {
        // Held, and not readable here yet: this node cannot say that none counts.
        voices.values().any(|w| w.len() == 1).then_some(true)
    } else {
        Some(voices.values().any(|w| w.len() == 1))
    };
    let mut landings = landings;
    landings.sort();
    Ok(VoteReading {
        vote: Vote::read(&keep, &against, counted),
        contested,
        raised,
        over: (taken_back || left_in_time) && landings.is_empty(),
        opened,
        reporter: flag.signer.clone(),
        ballots,
        landings,
    })
}

/// **WHAT A REPORT RAISED IN THE ROOM IS** at `now_ms` (CC 4.5.13, the
/// protective default): the Kernel's `moderation::report_state` over the
/// readings the crate's lanes give it: the window opened at the instant this
/// node first held the proposal; the members' count ([`members_vote`]); and
/// the members' lift of `lifted_act` (a duty holder's lone act on the item,
/// [`act_standing`]) when the caller names one. Removed means the window
/// closed with no decision on the item and no vote counted: no notice is signed, and
/// [`members_action_tombstone`] writes the bytes plane's mark.
///
/// v63.9.0 (Kernel 0.15, `REPORTS.md`): the ITEM is read over every report of it this
/// node holds ([`read_item`]).
/// - A moderator's withhold answers a report, for good. While it stands, and once the
///   members lifted it, the report is `Gated`. Taken back by its signer the item is shown
///   again (`Open`). Where its signer's own seat ended, the report is `Gated`, or `Keep`
///   where the members kept it.
/// - A moderator's approve-to-keep ([`moderator_keep`]) is `Keep` at once, and stays so
///   when that moderator has left.
/// - A decision on one report (a count of ballots, a withhold, a keep) answers the item's
///   other reports too, except one raised after it was seen ([`new_report_names`]).
/// - A report with a counted vote is never `Removed`. Where nothing carried it is `Gated`
///   from the close on, and a landing can still settle it.
/// - A takedown notice in force is `TakenDown`; one the members lifted leaves the item
///   `Gated`.
///
/// # Errors
/// As [`members_vote`], [`content_class_flags`] and [`act_standing`]: an act on
/// the item that cannot be read yet makes this wait, so nothing is deleted on a
/// reading that missed one.
pub async fn report_state<D>(
    dir: &D,
    room: &GroupId32,
    proposal: &RowId,
    lifted_act: Option<&RowId>,
    now_ms: i64,
) -> Result<ReportState, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut read = item_reported_by(dir, room, proposal, now_ms).await?;
    if let Some(a) = lifted_act {
        if act_standing(dir, room, a, now_ms).await?.standing == Standing::Lifted {
            read.lift(&BTreeSet::new());
        }
    }
    read.report(proposal, now_ms)
}

/// One item of a room as this node reads it, over every report of it.
struct ItemReading {
    /// The members' count on each report of it.
    votes: BTreeMap<RowId, VoteReading>,
    /// What the Kernel reads of each report: the word a moderator's withhold makes of it,
    /// and what the item is by that report alone.
    reports: BTreeMap<RowId, (ReportWord, Item)>,
    /// The reports a moderator's approve-to-keep answers: the one it names and every other
    /// that does not come after it (R10).
    kept: BTreeSet<RowId>,
    /// What was decided on it so far ([`new_report_names`]).
    decided: BTreeSet<RowId>,
    /// A takedown notice on it is in force.
    taken_down: bool,
    /// The item itself; `None` for a report that does not say which row it is about.
    item: Option<ItemRead<RowId, Key>>,
}

impl ItemReading {
    /// The members lifted an act that answers every report of the item, a takedown notice: it
    /// is behind the interstitial from there on and never plain again (CC 4.5.13), whatever
    /// else came first. A withhold that stands still holds it. A report made after the lift
    /// (`anew`) is a new matter, as after the lift of a withhold, which is the Kernel's
    /// ([`lifts_of`]).
    fn lift(&mut self, anew: &BTreeSet<RowId>) {
        let held = self.item.as_ref().is_some_and(|i| !i.flags.is_empty());
        let answered = self.reports.iter_mut().filter(|(r, _)| !anew.contains(*r));
        for (_, r) in answered {
            if !(held && r.0 == ReportWord::Standing) {
                *r = (ReportWord::Lifted, Item::Gated);
            }
        }
        let gone = self.reports.values().any(|(_, i)| *i == Item::Removed);
        if let Some(read) = self.item.as_mut().filter(|_| !gone) {
            let undone = matches!(read.item, Item::Shown | Item::Removed);
            if undone || (read.item == Item::Held && !held) {
                read.item = Item::Gated;
            }
            if read.needs.is_empty() {
                read.needs.push(REPORTED.to_owned());
            }
        }
    }

    /// What `report` is at `now_ms`.
    fn report(&self, report: &RowId, now_ms: i64) -> Result<ReportState, AskError> {
        let vote = self.votes.get(report).ok_or(AskError::Waiting {
            lacks: vec![*report],
            not_presentable: Vec::new(),
        })?;
        let mut readings = Readings::new(vote.window(), vote.vote);
        readings.taken_down = self.taken_down;
        readings.keep = self.kept.contains(report);
        let read = self.reports.get(report);
        if let Some((word, _)) = read {
            readings.word = *word;
        }
        let own = kreport_state(&policy_window(FAMILY_ACTION)?, &readings, now_ms);
        // A report nobody answered can be answered by a decision on another report of the
        // item. "A host deletes in the name of a report that reads `Removed`, and only where
        // the item is removed as well" (the Kernel's `ReportRead`).
        let gone = self.item.as_ref().is_none_or(|i| i.item == Item::Removed);
        Ok(match (own, read.map(|(_, by_it)| *by_it)) {
            (ReportState::Removed, None | Some(Item::Removed)) if gone => ReportState::Removed,
            (ReportState::Removed, None | Some(Item::Removed | Item::TakenDown)) => {
                ReportState::TakenDown
            }
            (ReportState::Removed, Some(Item::Shown)) => ReportState::Keep,
            (ReportState::Removed, Some(_)) => ReportState::Gated,
            (own, _) => own,
        })
    }
}

/// [`ItemReading`] of the item `proposal` reports, that report among its reports.
async fn item_reported_by<D>(
    dir: &D,
    room: &GroupId32,
    proposal: &RowId,
    now_ms: i64,
) -> Result<ItemReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let rows::Loaded::Row(p) = rows::load_row(dir, proposal).await? else {
        return Err(AskError::Waiting {
            lacks: vec![*proposal],
            not_presentable: Vec::new(),
        });
    };
    match item_of(dir, &p).await? {
        Some(item) => {
            let flags = content_class_flags(dir, room, &item).await?;
            read_item(dir, room, &item, &flags, Some(proposal), now_ms).await
        }
        None => Ok(ItemReading {
            votes: BTreeMap::from([(*proposal, vote_of(dir, room, proposal).await?)]),
            reports: BTreeMap::new(),
            kept: BTreeSet::new(),
            decided: BTreeSet::new(),
            taken_down: false,
            item: None,
        }),
    }
}

/// The item a held flag is about. One that cites several rows is asked of the
/// rows themselves; `None` where they do not say which.
async fn item_of<D>(dir: &D, flag: &PRow) -> Result<Option<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if let Some(one) = flag.flagged_item() {
        return Ok(Some(*one));
    }
    let mut cited: BTreeMap<RowId, PRow> = BTreeMap::new();
    for n in flag.refs.iter().filter(|n| n.role == ROLE_CITES) {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &n.row).await? {
            cited.insert(n.row, *r);
        }
    }
    Ok(seats::flag_item_among(flag, |i| cited.get(i)))
}

/// v63.9.0 (CC 4.5.13; Kernel 0.15, R9 and R10) — **the decisions on `item` a new
/// report of it comes after**, as this node holds them: what ended a moderator's withhold
/// (its signer's withdrawal, or the end of that moderator's seat), the objections by which
/// the members lifted one, the moderators' approve-to-keeps that count, and the landings
/// where the ballots on its earlier reports were counted. A new report names them
/// ([`Flag::after`]). One that does not is read as answered by them, whatever has
/// happened since.
///
/// v63.11.0 (CC 3.3.4) — **and each resignation held for the room**, as a counted row names them
/// ([`seats::counted_cites`]). Nothing else tells that somebody had left when the report was made: a
/// resignation is no head, and whoever is seated at the report's head has a vote on it.
///
/// (63.7.0's `withholds_ended` gave the withdrawals alone.)
///
/// What the report has to name is in `cites`. In `left_out` is what it cannot: a decision there
/// answers the new report as well, and who left by a resignation there has a vote on it.
///
/// # Errors
/// As [`report_state`].
pub async fn new_report_names<D>(
    dir: &D,
    room: &GroupId32,
    item: &RowId,
) -> Result<seats::CountedCites, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let flags = content_class_flags(dir, room, item).await?;
    let now_ms = crate::host::clock::now().timestamp_millis();
    let mut names = read_item(dir, room, item, &flags, None, now_ms)
        .await?
        .decided;
    let left = seats::resignations_to_name(dir, room).await?;
    names.extend(left.cites);
    let heads = seats::roster_heads(dir, room).await?.heads;
    let names = names.into_iter().collect();
    let by = seats::By::AReport;
    let mut named = seats::given_to_the_room(dir, room, &heads, names, by).await?;
    named.left_out.extend(left.left_out);
    Ok(named)
}

/// The class of a member's report (CC 3.3.12).
const REPORTED: &str = "reported";

/// [`ItemReading`] of `item`, `flags` being the flags on it: each report that opened a
/// window, and `asked` where the caller asks about one. The Kernel reads all of them at once
/// (`moderation::item_answer`).
async fn read_item<D>(
    dir: &D,
    room: &GroupId32,
    item: &RowId,
    flags: &ItemFlags,
    asked: Option<&RowId>,
    now_ms: i64,
) -> Result<ItemReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut votes = BTreeMap::new();
    for f in &flags.flags {
        let asked = asked == Some(&f.flag);
        let a_members_report = f.class == REPORTED && !f.by_moderator && f.by_member;
        if !a_members_report && !asked {
            continue;
        }
        let vote = vote_of(dir, room, &f.flag).await?;
        // One that raised nothing asked the members nothing, and says nothing of the item. Nor
        // does one its signer took back, unless something was decided on it.
        let mut says = vote.raised && (!vote.over || vote.ballots > 0);
        for b in f.ballots.iter().filter(|_| vote.over) {
            let row = rows::load_row(dir, b).await?;
            says |= matches!(row, rows::Loaded::Row(k) if k.is_moderators_keep());
        }
        if says || asked {
            votes.insert(f.flag, vote);
        }
    }
    let (taken_down, takedown_lifted) = takedowns_of(dir, room, item, now_ms).await?;
    let seed: BTreeSet<RowId> = flags
        .flags
        .iter()
        .flat_map(|f| {
            let answers = f.retractions.iter().chain(f.ballots.iter()).copied();
            std::iter::once(f.flag).chain(answers)
        })
        .collect();
    let cr = seats::concluded_room_over(dir, room, vec![], seed.into_iter().collect()).await?;
    let window = policy_window(FAMILY_ACTION)?;
    // The members' lift of a withhold is a count this node reads over the instants it
    // first held the flag and the objections at (CC 4.5.13): no row states it, so the
    // Kernel is told. Every withhold is asked, one its signer has taken back since too: an
    // item once lifted is never plain again.
    let lifts = lifts_of(dir, room, flags, now_ms).await?;
    // A withhold or a keep is judged by the seat its signer held in the room it is placed
    // in. One placed in another room is about what that room shows, so here it stands over
    // no room: whoever founds a room of their own moderates nothing in this one.
    let here = Obj::Row(cr.room());
    let elsewhere = |r: &PRow| r.may_be_a_moderators_act() && r.seat.obj.as_ref() != Some(&here);
    let mut pres = cr.presented().clone();
    if pres.rows().iter().any(elsewhere) {
        pres = pres.mapped(|r| {
            if elsewhere(r) {
                r.seat.obj = None;
            }
        });
    }
    let law = pres.law();
    let mut decided: BTreeSet<RowId> = lifts.values().flatten().copied().collect();
    decided.extend(votes.values().flat_map(|v| v.landings.iter().copied()));
    decided.extend(takedown_lifted.iter().flatten().copied());
    // The moderators' acts on the item: their withholds, and their keeps on a report of it.
    let mut acts: BTreeMap<RowId, Act> = BTreeMap::new();
    for f in &flags.flags {
        if f.by_moderator {
            let taken_back = f.retractions.clone();
            acts.insert(f.flag, Act::Withhold { taken_back });
        } else if votes.contains_key(&f.flag) {
            acts.extend(f.ballots.iter().map(|k| (*k, Act::Keep { of: f.flag })));
        }
    }
    let (reports, kept, state, anew) = pres.read(|c, spec| {
        // A report is a new matter as to a decision it has in its past: a count, whichever
        // member's landing states it, or a moderator's keep.
        let in_past = |decision: &RowId, r: &RowId| match (c.g.idx(decision), c.g.idx(r)) {
            (Some(d), Some(r)) => c.g.in_past(d, r),
            _ => false,
        };
        let keeps: Vec<(RowId, RowId)> = c
            .cs()
            .iter()
            .map(|&i| c.g.row(i))
            .filter(|k| k.is_moderators_keep())
            .filter_map(|k| Some((k.seat.of_row.filter(|r| votes.contains_key(r))?, k.id)))
            .filter(|(_, k)| keep_counts(c, law, spec, k, None))
            .collect();
        // Several moderators may keep it on one report, and a later report may come after
        // one of them and not after another. The Kernel takes one keep with a report, so
        // the report is stated once with each.
        let stated: Vec<ItemReport<RowId, i64>> = votes
            .iter()
            .flat_map(|(r, v)| {
                let mut on: Vec<Option<RowId>> = keeps
                    .iter()
                    .filter(|(of, _)| of == r)
                    .map(|(_, k)| Some(*k))
                    .collect();
                if on.is_empty() {
                    on.push(None);
                }
                // One count, whichever members' landings state it: the one the most reports
                // come after.
                let after = |l: &RowId| votes.keys().filter(|r| in_past(l, r)).count();
                let landing = v.landings.iter().max_by_key(|l| (after(l), **l)).copied();
                on.into_iter().map(move |keep| {
                    let mut readings = Readings::new(v.window(), v.vote);
                    readings.taken_down = taken_down;
                    readings.keep = keep.is_some();
                    let mut one = ItemReport::new(*r, readings);
                    one.keep_row = keep;
                    one.landing = landing;
                    one
                })
            })
            .collect();
        let lifted = |w: &RowId| lifts.get(w).cloned();
        let read = item_answer(
            c, law, spec, item, None, &stated, &window, now_ms, false, REPORTED, &lifted,
        );
        let mut each: BTreeMap<RowId, (ReportWord, Item)> = (read.reports.iter())
            .map(|r| (r.id, (r.word, r.item)))
            .collect();
        let mut state = read.read;
        // An act "that counted goes on counting after its signer's seat ends" (CC 4.5.13).
        // Where the row that ended the seat does not name it, no row says whether it was made
        // before. The node cannot say then what a report it had answered makes of the item, and
        // removes nothing on it ("it gates the item and removes nothing").
        let fell: Vec<(&RowId, &Act, Vec<RowId>)> = acts
            .iter()
            .filter_map(|(x, act)| Some((x, act, fell_with_the_seat(c, law, spec, x)?)))
            .collect();
        for (r, read) in each.iter_mut().filter(|(_, (_, i))| *i == Item::Removed) {
            let landed = |x: &RowId| votes[r].landings.iter().any(|l| in_past(l, x));
            if fell.iter().any(|(x, act, ends)| match act {
                Act::Keep { of } => of == r || !in_past(x, r),
                Act::Withhold { taken_back } => {
                    !ends.iter().chain(taken_back).any(|e| in_past(e, r)) && !landed(x)
                }
            }) {
                *read = (ReportWord::CannotSay, Item::Gated);
            }
        }
        if state.item == Item::Removed && !each.values().any(|(_, i)| *i == Item::Removed) {
            let held = !state.flags.is_empty();
            state.item = if held { Item::Held } else { Item::Gated };
            if !state.needs.iter().any(|n| n == REPORTED) {
                state.needs.push(REPORTED.to_owned());
            }
        }
        // "Consent-gated ... a withhold that fell with its signer's seat" (CC 4.5.13), also one
        // the end names: a gate always says what a reader's consent has to answer.
        if state.item == Item::Gated && state.needs.is_empty() {
            state.needs.push(REPORTED.to_owned());
        }
        // A new report names them, and is a new matter then.
        for (x, _, ends) in &fell {
            decided.insert(**x);
            decided.extend(ends.iter().copied());
        }
        let kept = votes.keys().filter(|r| {
            let answers = |(on, keep): &(RowId, RowId)| on == *r || !in_past(keep, r);
            keeps.iter().any(answers)
        });
        let kept: BTreeSet<RowId> = kept.copied().collect();
        // What ended a withhold: its signer's withdrawal, or the end of that one's seat.
        for (_, _, ends) in flag_readings(c, law, spec, item, None).flags {
            decided.extend(ends.into_iter().map(|e| c.g.row(e).id));
        }
        decided.extend(keeps.iter().map(|(_, k)| *k));
        // The reports made after the members lifted a takedown: they name the objections.
        let anew = votes.keys().filter(|r| {
            let by = takedown_lifted.iter().flatten();
            by.clone().next().is_some() && by.clone().all(|o| in_past(o, r))
        });
        let anew: BTreeSet<RowId> = anew.copied().collect();
        (each, kept, state, anew)
    });
    let mut out = ItemReading {
        votes,
        reports,
        kept,
        decided,
        taken_down,
        item: Some(state),
    };
    if takedown_lifted.is_some() {
        out.lift(&anew);
    }
    Ok(out)
}

/// What a moderator did to an item of their room.
enum Act {
    /// A withhold, and the held withdrawals that name it.
    Withhold { taken_back: Vec<RowId> },
    /// An approve-to-keep on the report `of`.
    Keep { of: RowId },
}

/// The ends of its signer's seat that have taken the act `row` out of force, where nothing but
/// these has: its signer held the duty when they made it, as far as its own past says, and none
/// of these ends has it in its past. `None` for an act no such end stands beside, and for a row
/// that never was a moderator's.
fn fell_with_the_seat(
    c: &crate::present::k5::layers::Concluded<'_, PRow>,
    law: &kseat::SeatLaw,
    spec: &crate::present::seat::PersistCut<'_>,
    row: &RowId,
) -> Option<Vec<RowId>> {
    let x = c.g.idx(row).filter(|&x| c.concluded(x))?;
    let act = c.g.row(x);
    let room = act.seat.obj.clone()?;
    if !held_the_duty(c, law, spec, x, &room, &act.seat.head) {
        return None;
    }
    let key = kseat::seat_key(c, law, spec, x, &room);
    let seats = kseat::Seats::new(c, law, spec, None);
    let persons = kseat::persons_over(c, law, spec, &room);
    let ends = kseat::seat_ends(c, law, &seats, &persons, &key, &room);
    // One they were seated again after says nothing of what they did since.
    let seated_again = |e: usize| {
        c.cs().iter().any(|&m| {
            let s = &c.g.row(m).seat;
            let duty = matches!(s.scope.as_deref(), Some("moderate" | "duty"));
            let seats_them = s.kind == SeatKind::Offer && s.to.contains(&key) && duty;
            seats_them && s.obj.as_ref() == Some(&room) && c.g.in_past(e, m) && c.g.in_past(m, x)
        })
    };
    if ends.iter().any(|&e| c.g.in_past(e, x) && !seated_again(e)) {
        return None;
    }
    let beside = ends
        .iter()
        .filter(|&&e| !c.g.in_past(e, x) && !c.g.in_past(x, e));
    let beside: Vec<RowId> = beside.map(|&e| c.g.row(e).id).collect();
    (!beside.is_empty()).then_some(beside)
}

/// Whether the signer of the row at `x` held `moderate` over `room` at `heads`, read over the
/// row's own past. The seats are persons: a device acts for the person its voice proves.
fn held_the_duty(
    c: &crate::present::k5::layers::Concluded<'_, PRow>,
    law: &kseat::SeatLaw,
    spec: &crate::present::seat::PersistCut<'_>,
    x: usize,
    room: &Obj<RowId, Key>,
    heads: &[RowId],
) -> bool {
    if heads.is_empty() {
        return false;
    }
    let before = c.cs().iter().copied().filter(|&q| c.g.in_past(q, x));
    let before: Vec<usize> = before.collect();
    let past = Past::new(&c.g, x, &before);
    let holders = kseat::members_at(&past, law, spec, room, heads, DUTY_MODERATE);
    is_by(c.g.row(x), &holders)
}

/// The withholds among `flags` that the members lifted, each with the objections the lift
/// was counted over.
async fn lifts_of<D>(
    dir: &D,
    room: &GroupId32,
    flags: &ItemFlags,
    now_ms: i64,
) -> Result<BTreeMap<RowId, Vec<RowId>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeMap::new();
    for f in flags.flags.iter().filter(|f| f.by_moderator) {
        let act = act_standing(dir, room, &f.flag, now_ms).await?;
        if act.standing == Standing::Lifted {
            let by = act.objections.iter().filter(|o| o.counts).map(|o| o.row);
            out.insert(f.flag, by.collect());
        }
    }
    Ok(out)
}

/// The takedown notices of `room` on `item`: whether one is in force, and whether the
/// members lifted one.
async fn takedowns_of<D>(
    dir: &D,
    room: &GroupId32,
    item: &RowId,
    now_ms: i64,
) -> Result<(bool, Option<Vec<RowId>>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let fam = family_id(seats::P_TAKEDOWN);
    let scan = Scan::shared(dir).await?;
    let notices = rows::drop_unproven(
        dir,
        scan.naming(item)
            .into_iter()
            .filter(|i| scan.rows.get(i).is_some_and(|r| r.family == fam)),
    )
    .await?;
    let (mut in_force, mut lifted) = (false, None);
    for notice in notices {
        let r = match seats::takedown_reading(dir, &notice).await {
            Ok(r) => r,
            Err(e) if super::key_grants::is_storage_failure(&e) => return Err(e),
            // One a member signed may count once its past is held, so the item waits for it;
            // so may one that a member's row names, since a receipt keeps a notice whose
            // signer has left. One of anybody else's stops no reading.
            Err(e @ AskError::Waiting { .. }) => {
                let mut may_count = by_a_member(dir, room, &notice).await?;
                for r in scan.naming(&notice) {
                    may_count = may_count || by_a_member(dir, room, &r).await?;
                }
                if may_count {
                    return Err(e);
                }
                continue;
            }
            Err(e @ AskError::UndecidedAt { what, .. }) if what == seats::WHAT_UNREAD_ABOUT => {
                return Err(e)
            }
            Err(_) => continue,
        };
        if r.of != Some(*item) || !r.concluded {
            continue;
        }
        let act = act_standing(dir, room, &notice, now_ms).await?;
        let lift = act.standing == Standing::Lifted;
        if lift {
            let by = act.objections.iter().filter(|o| o.counts).map(|o| o.row);
            lifted.get_or_insert_with(Vec::new).extend(by);
        }
        in_force |= r.in_force && !lift;
    }
    Ok((in_force, lifted))
}

/// Whether a key of somebody seated in `room` signed the row.
async fn by_a_member<D>(dir: &D, room: &GroupId32, row: &RowId) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let rows::Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(false);
    };
    let cr = seats::concluded_room(dir, room).await?;
    let seated: BTreeSet<&Key> = cr.keys_of().values().flatten().collect();
    Ok(p.voices.iter().any(|v| seated.contains(&v.key)))
}

/// **The state a members' action is deleted on**: [`report_state`] with no act named.
/// `Removed` only where the window closed, nobody decided on the item, and no vote was
/// counted. The tombstone ([`members_action_tombstone`]) and the delete both ask this
/// one reading.
///
/// # Errors
/// As [`report_state`].
pub async fn members_report_removed<D>(
    dir: &D,
    room: &GroupId32,
    proposal: &RowId,
    now_ms: i64,
) -> Result<ReportState, AskError>
where
    D: FederationDirectory + ?Sized,
{
    report_state(dir, room, proposal, None, now_ms).await
}

/// One report the members of a room can still answer ([`open_reports`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenReport {
    /// The report: a member's `content_class:reported` row.
    pub report: RowId,
    /// The item it is about.
    pub item: Option<RowId>,
    /// The key that reported it.
    pub reporter: Key,
    /// When the window closes for THIS node, ms: the instant it first held the
    /// report plus the window's length. Another node held it at another instant.
    pub closes_at_ms: i64,
    /// The held ballots of members on it.
    pub ballots: usize,
    /// Two landings state different outcomes: nothing changes.
    pub contested: bool,
}

/// What [`open_reports`] answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenReports {
    /// The open reports, the one that closes first at the front.
    pub open: Vec<OpenReport>,
    /// Reports of the room that cannot be read yet: the rows they wait on.
    /// Never left out in silence, and never listed as open.
    pub waiting: Vec<(RowId, Vec<RowId>)>,
}

/// v63.6.0 (CC 4.5.13; CIRISServer#1035) -- **the open reports of `room`**: what
/// a member's node asks [`members_window_step`] about, and what a client shows
/// with "closes on".
///
/// A report is open while the members' ballots can still settle it. One with
/// ballots stays open past `closes_at_ms` until a member's landing counts them (the item
/// is behind the interstitial meanwhile); one with none is removed by itself there and
/// leaves the list. A moderator's own `reported` row is a withhold and opens no window,
/// so it is not listed; nor does one raised by a key with no member's seat at the head it
/// names. Nor is a report a duty holder answered: the item is taken down,
/// or a moderator withheld it (whether or not the withhold still stands). Where that
/// moderator's own seat ended since, the ballots are asked again (Kernel 0.15, R6). Nor is
/// one by a member who was removed since, or left, by a row that does not name the report: a
/// removal and a resignation name the open reports of the one who goes, where those are to go on.
///
/// The cost grows with the flags this node holds, not with its messages.
///
/// # Errors
/// A storage failure. A report that cannot be read is in
/// [`OpenReports::waiting`] and does not fail the list.
pub async fn open_reports<D>(
    dir: &D,
    room: &GroupId32,
    now_ms: i64,
) -> Result<OpenReports, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let window = policy_window(FAMILY_ACTION)?.secs;
    let scan = Scan::shared(dir).await?;
    let flags = rows::drop_unproven(dir, scan.of_family(&family_id(P_CONTENT_CLASS))).await?;
    let mut out = OpenReports::default();
    for report in flags {
        let rows::Loaded::Row(r) = rows::load_row(dir, &report).await? else {
            continue;
        };
        if !placed_in(&r, room) || dimension_leaf(&r, 1).as_deref() != Some(REPORTED) {
            continue;
        }
        // (One its reporter took back is listed only while ballots on it are not counted.)
        let item = item_of(dir, &r).await?;
        match Box::pin(open_report(dir, room, &report, item, window, now_ms)).await {
            Ok(one) => out.open.extend(one),
            Err(e) if super::key_grants::is_storage_failure(&e) => return Err(e),
            Err(AskError::Waiting {
                mut lacks,
                not_presentable,
            }) => {
                lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
                out.waiting.push((report, lacks));
            }
            Err(_) => out.waiting.push((report, Vec::new())),
        }
    }
    out.open.sort_by_key(|o| (o.closes_at_ms, o.report));
    Ok(out)
}

/// v63.11.0 (CC 3.3.4, CC 4.5.13) — **the open reports of `member` that the row by which they go
/// names**, where those are to go on: a removal of them
/// ([`crate::ask::produce::Change::voice_entries`], beside what [`seats::counted_cites`] gives) or
/// their own resignation ([`crate::ask::produce::ResignRefs`]). A report that it does not name asks
/// nobody any more.
///
/// A report of an item whose row goes whole when it is withdrawn is in `left_out`, a small file's
/// above all: a removal that leads to it would keep whoever is let in after that out of the room. So
/// is one that stands on a row the other members are never given. Report the item anew instead.
///
/// # Errors
/// As [`open_reports`].
pub async fn reports_to_name<D>(
    dir: &D,
    room: &GroupId32,
    member: &Key,
    now_ms: i64,
) -> Result<seats::CountedCites, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let here = seats::group_text(room);
    let mut keys = match seats::person_keys_in(dir, member, Some(&here)).await {
        Ok(keys) => keys,
        Err(e) if super::key_grants::is_storage_failure(&e) => return Err(e),
        Err(_) => BTreeSet::new(),
    };
    keys.insert(member.clone());
    let open = open_reports(dir, room, now_ms).await?.open;
    let theirs = open.into_iter().filter(|o| keys.contains(&o.reporter));
    let theirs: Vec<RowId> = theirs.map(|o| o.report).collect();
    let heads = seats::roster_heads(dir, room).await?.heads;
    seats::given_to_the_room(dir, room, &heads, theirs, seats::By::ACountedRow).await
}

/// `report` as an [`OpenReport`], or `None` where it is settled or is a
/// moderator's own act.
async fn open_report<D>(
    dir: &D,
    room: &GroupId32,
    report: &RowId,
    item: Option<RowId>,
    window: i64,
    now_ms: i64,
) -> Result<Option<OpenReport>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if let Some(item) = &item {
        let read = content_class_flags(dir, room, item).await?;
        match read.flags.iter().find(|f| f.flag == *report) {
            Some(f) if f.by_moderator || !f.by_member => return Ok(None),
            Some(_) => {}
            None => {
                return Err(AskError::Waiting {
                    lacks: vec![*report],
                    not_presentable: Vec::new(),
                })
            }
        }
    }
    let mut read = item_reported_by(dir, room, report, now_ms).await?;
    let state = read.report(report, now_ms)?;
    let word = read.reports.get(report).map(|(word, _)| *word);
    let unanswered = matches!(
        word,
        None | Some(ReportWord::NotAnswered | ReportWord::OutOfForce)
    );
    let v = read.votes.remove(report).ok_or(AskError::Waiting {
        lacks: vec![*report],
        not_presentable: Vec::new(),
    })?;
    // Ballots that no landing has counted yet settle nothing: the item is gated from the
    // close on, and a member's landing can still say what they come to. One gated by the
    // votes on another report has none of its own to count, and one its reporter took back
    // stays only for its ballots.
    let open = v.window().is_some() && state == ReportState::Open;
    let counting = v.to_be_counted() && (v.over || state == ReportState::Gated);
    if !unanswered || !(open || counting) {
        return Ok(None);
    }
    let opened = v.opened.ok_or(AskError::Undecided {
        what: "the instant this node first held the report is not known",
    })?;
    Ok(Some(OpenReport {
        report: *report,
        item,
        reporter: v.reporter,
        closes_at_ms: opened + window,
        ballots: v.ballots,
        contested: v.contested,
    }))
}

/// What [`members_action_tombstone`] wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembersTombstone {
    /// The tombstone's notice id: the report's row id (hex).
    pub notice_id: String,
    /// The reported item, which it takes down.
    pub item: RowId,
    /// The bytes-plane records marked (hex): every address the item's bytes and
    /// words are kept at. Empty for an item that commits to none: there is nothing
    /// to withhold, and nothing was written.
    pub records: Vec<String>,
    /// `true` when this call wrote the tombstones (`false`: already held).
    pub tombstoned: bool,
    /// When the 30-day window ends and `purge_finalize` may delete the bytes.
    pub settles_at: chrono::DateTime<chrono::Utc>,
}

/// **TOMBSTONE AN UNDEFENDED REPORT** (CC 4.5.13, "report undefended"): when the
/// report `proposal` is removed ([`report_state`]: the window closed with
/// no decision on the item and no vote counted), the CC 2.3 tombstones on the bytes plane
/// for the item it reports, naming the report's row id where a notice id stands,
/// basis [`MEMBERS_ACTION_BASIS`] (withheld at once, settling after 30 days).
///
/// v63.9.0 (CC 4.5.13, CC 4.5.3): they are read off the item, which used to be the
/// caller's to state, and they bind the item and no other row
/// ([`crate::ask::takedown::content_marks`]). A notice names bytes, and takes them down
/// in every row of its room; a report names a row, and nobody was asked about another.
/// What a row says of a digest is text its author typed: anybody could have had somebody
/// else's file taken down by reporting a row of their own that states it.
///
/// Every node computing the count writes the same tombstones (the header is keyed
/// by the report's id, so a re-run writes nothing). No claimant and no
/// notice JCS: the removal is read from the closed window, not authored; the
/// claimant column holds the reporter (the report's signer).
///
/// # Errors
/// [`AskError::Waiting`] while the count has no reading, or the item is not held;
/// [`AskError::Undecided`] when the vote did not carry, or the report does not say
/// which row it is about; the store door's errors.
pub async fn members_action_tombstone<D>(
    dir: &D,
    room: &GroupId32,
    proposal: &RowId,
    executed_by: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<MembersTombstone, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::federation::steward_purge::{origin, selection_digest, PurgeExecution};
    let reading = vote_of(dir, room, proposal).await?;
    if members_report_removed(dir, room, proposal, now.timestamp_millis()).await?
        != ReportState::Removed
    {
        return Err(AskError::Undecided {
            what: "members' action: the report is not removed (its window is open, a vote on it was counted, or a decision answers it)",
        });
    }
    let missing = |row: RowId| AskError::Waiting {
        lacks: vec![row],
        not_presentable: Vec::new(),
    };
    let rows::Loaded::Row(report) = rows::load_row(dir, proposal).await? else {
        return Err(missing(*proposal));
    };
    let item = item_of(dir, &report).await?.ok_or(AskError::Undecided {
        what: "members' action: the report does not say which row it is about",
    })?;
    let days = crate::federation::takedown_tombstone::COUNTER_NOTICE_BASES
        .iter()
        .find(|(b, _)| *b == MEMBERS_ACTION_BASIS)
        .map_or(30, |(_, d)| *d);
    let notice_id = hex::encode(proposal.0);
    let mut out = MembersTombstone {
        notice_id: notice_id.clone(),
        item,
        records: Vec::new(),
        tombstoned: false,
        settles_at: now + chrono::Duration::days(days),
    };
    let marks = match rows::load_row(dir, &item).await? {
        rows::Loaded::Row(r) => {
            crate::ask::takedown::content_marks(dir, &notice_id, &r, None).await?
        }
        // The item itself is gone, and what it committed to with it.
        _ if crate::ask::takedown::stub_row(dir, &item).await?.is_some() => Vec::new(),
        _ => return Err(missing(item)),
    };
    if marks.is_empty() {
        return Ok(out);
    }
    out.records = marks.iter().map(|t| t.record_ref.clone()).collect();
    let ids: Vec<String> = marks.iter().map(|t| t.record_id()).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let put = dir
        .purge_put_execution(
            &PurgeExecution {
                notice_id,
                selection_digest: selection_digest(&ids),
                claimant_key_id: reading.reporter.clone(),
                legal_basis: MEMBERS_ACTION_BASIS.to_owned(),
                record_count: ids.len() as u64,
                notice_jcs: String::new(),
                cosignatures_json: "[]".to_owned(),
                executed_by: executed_by.to_owned(),
                origin: origin::LOCAL.to_owned(),
                executed_at: now,
                admitted_at: now,
                finalized_at: None,
            },
            &marks,
        )
        .await?;
    out.tombstoned = put.header_inserted;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

/// **IS A DUTY HOLDER'S LONE ACT IN FORCE** — a quarantine marker or a
/// slashing verdict (also a takedown notice) in `room`: the crate's
/// `seat::act_in_force` over the room's concluded set, read for no reader
/// (`own` = `None`: the reader's own line is not gathered, as every
/// `ask::seats` answer), and not lifted by the members ([`act_standing`]).
/// Replaces v61's `Engine::resolve_quarantine` fold.
///
/// # Errors
/// [`AskError::Waiting`] naming `act` when it is not held, or held with a
/// past not all held; otherwise as [`seats::concluded_room`].
pub async fn lone_act_in_force<D>(dir: &D, room: &GroupId32, act: &RowId) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cr = seats::concluded_room_with(dir, room, vec![*act]).await?;
    if !cr.presented().rows().iter().any(|r| r.id == *act) {
        return Err(AskError::Waiting {
            lacks: vec![*act],
            not_presentable: Vec::new(),
        });
    }
    let (concluded, in_force) = cr.ask(|c, spec, law| {
        let concluded = c.concluded_id(act);
        (concluded, kseat::act_in_force(c, law, spec, act, None))
    });
    if !in_force {
        let unread = cr.presented().unread_about(act, in_force);
        return match unread.filter(|_| concluded) {
            Some(row) => Err(AskError::UndecidedAt {
                what: seats::WHAT_UNREAD_ABOUT,
                row,
            }),
            None => Ok(false),
        };
    }
    Ok(!matches!(
        lifted_by_the_members(dir, room, act).await?,
        Lift::Lifted
    ))
}

/// Whether the members lifted a duty holder's act.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Lift {
    /// They did.
    Lifted,
    /// They did not, or no lift reaches the act: it stands.
    Not,
    /// It cannot be read yet: what it waits for. The act stands meanwhile (CC 4.5.13: a duty
    /// holder's single signature "takes effect at once"), and nothing that cannot be undone is
    /// done on it.
    Unread(Vec<RowId>),
}

/// Whether the members lifted the duty holder's act `act` ([`act_standing`],
/// CC 4.5.13). The crate's `act_in_force` does not know: the count is over the instants this
/// node first held the act and the objections at, which no row states. An act nobody can lift,
/// or one whose first-held instant this node does not know, is not lifted. Its type is erased: a
/// reading that asks it is asked by others.
///
/// # Errors
/// A storage failure alone.
pub(crate) fn lifted_by_the_members<'a, D>(
    dir: &'a D,
    room: &'a GroupId32,
    act: &'a RowId,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Lift, AskError>> + Send + 'a>>
where
    D: FederationDirectory + ?Sized,
{
    Box::pin(async move {
        if !can_be_lifted(dir, act).await? {
            return Ok(Lift::Not);
        }
        let now_ms = crate::host::clock::now().timestamp_millis();
        match act_standing(dir, room, act, now_ms).await {
            Ok(a) if a.standing == Standing::Lifted => Ok(Lift::Lifted),
            Ok(_) | Err(AskError::Undecided { .. }) => Ok(Lift::Not),
            Err(e) if super::key_grants::is_storage_failure(&e) => Err(e),
            Err(AskError::Waiting { lacks, .. }) => Ok(Lift::Unread(lacks)),
            Err(_) => Ok(Lift::Unread(vec![*act])),
        }
    })
}

/// Whether the members' lift reaches the held act `act` by its basis: `false` for a takedown
/// that destroys on receipt, whatever anybody objects (the crate's `liftable_basis`).
pub(crate) async fn can_be_lifted<D>(dir: &D, act: &RowId) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let rows::Loaded::Row(mut r) = rows::load_row(dir, act).await? else {
        return Ok(true);
    };
    if r.family != family_id(seats::P_TAKEDOWN) {
        return Ok(true);
    }
    let derived = crate::present::seat::derive(&mut r, &crate::present::seat::SeatCtx::default());
    Ok(derived.is_ok() && kseat::liftable_basis(&*r))
}

/// One `content_class` flag naming an item, with the crate's answers about
/// it. No verdict about the item is composed from these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlagReading {
    /// The flag row.
    pub flag: RowId,
    /// Its class (the `{class}` leaf).
    pub class: String,
    /// Its signer (the key that signed it).
    pub signer: Key,
    /// The crate's answer: the signer held [`DUTY_MODERATE`] over the room at
    /// the heads the flag names (`seat::members_at` over the flag's own past).
    /// `false` for a flag that names no head.
    pub by_moderator: bool,
    /// v63.9.0 — its signer held a member's seat (or that duty) at the heads the flag
    /// names. Raising an action in the room is a member's act, so a `reported` flag of
    /// anybody else opens no window.
    pub by_member: bool,
    /// Held `withdraws` / `recants` rows naming the flag (`refs.target`): a
    /// moderator's clear. NOT judged here: whether one admits is
    /// `withdraws::admits`, which persist does not present yet (no
    /// `WithdrawRow` for `PRow`).
    pub retractions: Vec<RowId>,
    /// Held `reconsideration:{grounds}` rows naming the flag. NOT judged: the
    /// crate's reconsideration rule reads only one naming a takedown notice.
    pub reconsiderations: Vec<RowId>,
    /// Held `ballot:moderation_action` rows answering the flag
    /// (`refs.answers`; Kernel K26). NOT counted here: the members' window
    /// over a `content_class:reported` flag is the crate's (Kernel 0.6.11).
    pub ballots: Vec<RowId>,
}

/// The flags of `room` naming `item`, the rows that answer them, and the
/// crate's answer about each flag's signer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemFlags {
    /// Every held flag naming the item in this room, in causal order.
    pub flags: Vec<FlagReading>,
    /// Flags naming the item that are not read: those whose past is not all
    /// held (not read yet), and those whose past is not all held and whose
    /// signer does not hold `moderate` at the head they name (not counted).
    pub waiting: Vec<RowId>,
}

/// Whether the row is placed in `room`. A flag or a keep placed in another room is about
/// what that room shows: it hides, keeps and removes nothing in this one.
fn placed_in(r: &PRow, room: &GroupId32) -> bool {
    placement_of(r).and_then(|(_, g)| seats::group_id32(&g)) == Some(*room)
}

fn dimension_leaf(r: &PRow, at: usize) -> Option<String> {
    let d = r.payload.as_ref()?.get_text("dimension")?.as_text()?;
    d.split(':').nth(at).map(str::to_owned)
}

/// **THE FLAGS ON AN ITEM** (CIRISServer#911; 0.5 `room_moderation::view_of`'s
/// reading half): every held `content_class:{class}` row of `room` naming
/// `item` (`refs.also.cites`), and for each the crate's answer to "did its
/// signer hold `moderate` at the head it names", with the retractions and
/// reconsiderations naming it, held.
///
/// NOT ANSWERED (no crate reading; listed for Kernel): whether a flag is IN
/// FORCE (no `SeatKind` presents a `content_class` flag, so
/// `seat::act_in_force` reads it only as "concluded"), whether a moderator's
/// clear or a reviewer's reversal ends it, and whether a viewer's own consent
/// to view lifts it for that viewer. Persist composes none of these.
///
/// # Errors
/// As [`seats::concluded_room`]; a directory scan error as
/// [`AskError::Gather`].
pub async fn content_class_flags<D>(
    dir: &D,
    room: &GroupId32,
    item: &RowId,
) -> Result<ItemFlags, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::shared(dir).await?;
    let fam = family_id(P_CONTENT_CLASS);
    // v62.8.0: found by the naming index, so an unproven row is left out.
    let mut flag_ids: Vec<RowId> = rows::drop_unproven(
        dir,
        scan.naming(item)
            .into_iter()
            .filter(|i| scan.rows.get(i).is_some_and(|r| r.family == fam)),
    )
    .await?;
    let mut elsewhere: BTreeSet<RowId> = BTreeSet::new();
    for f in &flag_ids {
        if let rows::Loaded::Row(r) = rows::load_row(dir, f).await? {
            if !placed_in(&r, room) {
                elsewhere.insert(*f);
            }
        }
    }
    flag_ids.retain(|f| !elsewhere.contains(f));
    // A flag whose past is not all held stays in the read only where its
    // signer holds `moderate` in the room and is on the roster (the
    // Kernel's `seat::members_in`, over the heads themselves): at the heads the
    // flag names, or, where those cannot be read, at the room's newest. The read
    // then waits for it. Any other such flag is left out and listed in `waiting`: the
    // flag is listed, and the read is not held up by it. (A moderator whose seat has
    // ended is among those: a withhold that is not in that end's past counts for nothing,
    // and one that is would be held whole.)
    let mut counting = CountingCache::new(dir, room);
    let moderate = [DUTY_MODERATE.to_owned()];
    let both = ["member".to_owned(), DUTY_MODERATE.to_owned()];
    let asked: BTreeSet<RowId> = flag_ids.iter().copied().collect();
    let mut flag_counting = BTreeMap::new();
    for f in &flag_ids {
        let heads = heads_of(dir, f).await?;
        if let Some(st) = counting.at(&heads, &both).await {
            flag_counting.insert(*f, st.present.clone());
        }
    }
    let flag_waits = seats::waits_among(dir, &asked, &flag_counting).await?;
    let incomplete: BTreeSet<RowId> = flag_waits.keys().copied().collect();
    let mut left_out: Vec<RowId> = Vec::new();
    let mut kept_flags: Vec<RowId> = Vec::new();
    for f in flag_ids {
        let stays = if incomplete.contains(&f) {
            let mut heads = heads_of(dir, &f).await?;
            if counting.at(&heads, &moderate).await.is_none() {
                heads = seats::roster_heads(dir, room).await?.heads;
            }
            match (
                counting.at(&heads, &moderate).await,
                signer_of(dir, &f).await?,
            ) {
                (Some(st), Some(signer)) => st.present.contains(&signer),
                _ => false,
            }
        } else {
            true
        };
        if stays {
            kept_flags.push(f);
        } else {
            left_out.push(f);
        }
    }
    if !left_out.is_empty() {
        tracing::debug!(
            rows = ?left_out.iter().map(|i| hex::encode(i.0)).collect::<Vec<_>>(),
            "flags whose past is not all held and whose signer does not count are not read"
        );
    }
    let flag_ids = kept_flags;
    wait_for_kept(&flag_waits, &flag_ids)?;
    // Rows that answer a flag: retractions (`refs.target`), reconsiderations
    // and ballots naming it, and no other family. One whose past is not all
    // held stays only where its signer is on the roster and could make it count: a member
    // or a moderator at the flag's head; for a keep, a moderator there or at the room's
    // newest heads, who may hold the duty since the report was made; for a withdrawal, a
    // moderator at the flag's head. A member who takes a report back makes nobody wait
    // ([`vote_of`]).
    let recon_fam = family_id("reconsideration:{grounds}");
    let ballot_fam = family_id("ballot:moderation_action");
    let mut answers: Vec<(RowId, RowId)> = Vec::new();
    let mut who: BTreeMap<RowId, Vec<CountingAsk>> = BTreeMap::new();
    for f in &flag_ids {
        let at_flag = heads_of(dir, f).await?;
        for i in rows::drop_unproven(dir, scan.naming(f)).await? {
            let Some(r) = scan.rows.get(&i) else { continue };
            let rows::Loaded::Row(p) = rows::load_row(dir, &i).await? else {
                if r.family == recon_fam || r.family == ballot_fam {
                    answers.push((*f, i));
                    who.insert(i, vec![(at_flag.clone(), both.to_vec())]);
                }
                continue;
            };
            let asks = if p.is_moderators_keep() {
                let now = seats::roster_heads(dir, room).await?.heads;
                [now, at_flag.clone()]
                    .map(|heads| (heads, moderate.to_vec()))
                    .to_vec()
            } else if r.family == recon_fam || r.family == ballot_fam {
                vec![(at_flag.clone(), both.to_vec())]
            } else if p.row_type == attestation_type::WITHDRAWS
                || p.row_type == attestation_type::RECANTS
            {
                vec![(at_flag.clone(), moderate.to_vec())]
            } else {
                continue;
            };
            answers.push((*f, i));
            who.insert(i, asks);
        }
    }
    let asked: BTreeSet<RowId> = answers.iter().map(|(_, i)| *i).collect();
    let mut answer_counting = BTreeMap::new();
    for (i, asks) in &who {
        for (heads, scopes) in asks {
            if let Some(st) = counting.at(heads, scopes).await {
                let present: &mut BTreeSet<Key> = answer_counting.entry(*i).or_default();
                present.extend(st.present.iter().cloned());
            }
        }
    }
    let answer_waits = seats::waits_among(dir, &asked, &answer_counting).await?;
    let incomplete: BTreeSet<RowId> = answer_waits.keys().copied().collect();
    let mut answer_ids: Vec<RowId> = Vec::new();
    let mut left_answers: Vec<RowId> = Vec::new();
    for (_, i) in answers {
        let stays = !incomplete.contains(&i)
            || match signer_of(dir, &i).await? {
                Some(signer) => answer_counting
                    .get(&i)
                    .is_some_and(|present| present.contains(&signer)),
                None => false,
            };
        if stays {
            answer_ids.push(i);
        } else {
            left_answers.push(i);
        }
    }
    wait_for_kept(&answer_waits, &answer_ids)?;
    // The item is in each flag's past; it is not seeded itself, so an item
    // no flag names asks nothing it does not hold.
    let mut seed = flag_ids.clone();
    seed.extend(answer_ids.iter().copied());
    let cr = seats::concluded_room_over(dir, room, vec![], seed).await?;
    let room_obj: Obj<RowId, Key> = Obj::Row(cr.room());
    let rows = cr.presented().rows();
    let held = |i: &RowId| rows.iter().find(|r| r.id == *i);
    let recon = family_id("reconsideration:{grounds}");
    let mut out = ItemFlags {
        flags: Vec::new(),
        waiting: Vec::new(),
    };
    for r in rows.iter().filter(|r| flag_ids.contains(&r.id)) {
        // A flag names this item under `also:cites` (a row that merely has
        // the item in its past, or cites it beside another, is not a flag on
        // it).
        if r.flagged_item() != Some(item) {
            continue;
        }
        let heads = r.seat.head.clone();
        let by_moderator = cr.ask(|c, spec, law| {
            let x = c.g.idx(&r.id);
            x.is_some_and(|x| held_the_duty(c, law, spec, x, &room_obj, &heads))
        });
        let by_member = by_moderator
            || counting
                .for_row(Some(&r.id), &heads, &both)
                .await
                .is_some_and(|st| is_by(r, &st.seated));
        let naming: Vec<&PRow> = answer_ids
            .iter()
            .filter_map(&held)
            .filter(|a| a.refs.iter().any(|n| n.row == r.id))
            .collect();
        let retractions = naming
            .iter()
            .filter(|a| {
                (a.row_type == attestation_type::WITHDRAWS
                    || a.row_type == attestation_type::RECANTS)
                    && is_of_target_family(&a.row_type, &a.family, &r.family)
                    && a.refs
                        .iter()
                        .any(|n| n.role == ROLE_TARGET && n.row == r.id)
            })
            .map(|a| a.id)
            .collect();
        let reconsiderations = naming
            .iter()
            .filter(|a| a.family == recon)
            .map(|a| a.id)
            .collect();
        let ballot = family_id("ballot:moderation_action");
        let ballots = naming
            .iter()
            .filter(|a| {
                a.family == ballot && a.refs.iter().any(|n| n.role == "answers" && n.row == r.id)
            })
            .map(|a| a.id)
            .collect();
        out.flags.push(FlagReading {
            flag: r.id,
            class: dimension_leaf(r, 1).unwrap_or_default(),
            signer: r.signer.clone(),
            by_moderator,
            by_member,
            retractions,
            reconsiderations,
            ballots,
        });
    }
    out.waiting = flag_ids
        .iter()
        .filter(|i| held(i).is_none())
        .copied()
        .chain(left_out)
        .chain(left_answers)
        .collect();
    Ok(out)
}

// ---------------------------------------------------------------------------
// The members' lift of a duty holder's act (CC 4.5.13, the policy row
// `moderation_overturn`; Kernel 0.6.11 `moderation`)
// ---------------------------------------------------------------------------

const P_OBJECTION: &str = "objection:{state}";
const FAMILY_OVERTURN: &str = "moderation_overturn";
const FAMILY_ACTION: &str = "moderation_action";
const POLICY_JSON: &str = include_str!("../federation/namespace/governance_policy.json");

/// W, the freshness window of CC 2.6.7, in the milliseconds persist's instants
/// are in: an objection counts only where this node first held it within W of
/// its signed instant. The one reading of W (`self_roster::PAST_FRESHNESS_W_SECS`).
pub const FRESHNESS_W_MS: i64 = crate::federation::self_roster::PAST_FRESHNESS_W_SECS * 1000;

/// Where the members' lift of an act stands at the caller's instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Not lifted, and the window is still open: objections can still arrive.
    Stands,
    /// Lifted: a strict majority of the members seated at the act's head, its
    /// author apart, objected in time (never fewer than two voices).
    Lifted,
    /// Not lifted and the window closed: the act stands for good.
    WindowClosed,
    /// v63.5.0 — a takedown the members do not lift (CC 4.5.3, CC 4.5.13):
    /// its basis is no counter-notice basis (an immediate removal, whose bytes
    /// are destroyed on receipt), or cannot be read. Objections to it are
    /// listed and count for nothing.
    NoLift,
}

/// One `objection:raised` row naming an act, as this node holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectionReading {
    /// The objection row.
    pub row: RowId,
    /// The key that signed it.
    pub signer: Key,
    /// The seated member it speaks for (the signer's seat, or the signer).
    pub member: Key,
    /// Its signed instant (`asserted_at`), ms.
    pub signed_ms: i64,
    /// The instant THIS node first held it, ms (`None`: not known; such an
    /// objection is not handed to the Kernel, which would count it).
    pub first_held_ms: Option<i64>,
    /// v63.9.0 — the Kernel counts it: a member's other than the act's author, signed and
    /// first held in time. One that comes after the author took the act back does not.
    pub counts: bool,
}

/// The crate's answers about one duty holder's lone act and the members' lift
/// of it. Every count is the Kernel's (`moderation::lift_standing`,
/// `moderation::objections_missing`, `seat::act_in_force`); nothing is
/// counted here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActStanding {
    /// The act.
    pub act: RowId,
    /// The act's author.
    pub author: Key,
    /// The seat lane's answer: concluded, its signer's standing live, not
    /// released or reversed. NOT the members' lift (that is [`Self::standing`]).
    pub in_force: bool,
    /// The members' lift.
    pub standing: Standing,
    /// The voices the lift still needs, and the members not yet heard.
    pub missing: Missing<Key>,
    /// Every held objection naming the act (counted or not). One counts only
    /// where its [`ObjectionReading::member`] is among [`Self::members`]; a
    /// reader that shows who objected shows the others as no member's.
    pub objections: Vec<ObjectionReading>,
    /// The instant this node first held the act, ms: the window opens there.
    pub act_held_ms: i64,
    /// The window's length, ms (the policy row's, `moderation_overturn`).
    pub window_ms: i64,
    /// The members seated at the act's head.
    pub members: BTreeSet<Key>,
}

/// The instant this node first held the row, ms: the earliest of its
/// statements, whether it is held in one statement or several. (The door
/// takes a second statement of a flag only from the author's own device, so
/// the several-statements arm is the author's second device.)
async fn first_held_ms<D>(dir: &D, id: &RowId) -> Result<Option<i64>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let rows::Loaded::Row(p) = rows::load_row(dir, id).await? else {
        return Ok(None);
    };
    if let Some(ms) = first_held_ms_of(&p) {
        return Ok(Some(ms));
    }
    Ok(dir
        .edition2_first_held_us(id)
        .await
        .map_err(|e| AskError::Directory(Box::new(e)))?
        .map(|us| us.div_euclid(1000)))
}

fn first_held_ms_of(r: &PRow) -> Option<i64> {
    r.voices
        .iter()
        .filter_map(|v| v.first_held_us)
        .min()
        .map(|us| us.div_euclid(1000))
}

/// A window's table from the vendored policy row `family`: the crate's
/// `window::spec_from_policy` through `tables::window_spec`, its refusals
/// returned unchanged. `active` is the base of an `active` row with no stated
/// census, as Kernel's own readers pass it.
fn policy_window(family: &str) -> Result<WindowSpec<i64>, AskError> {
    use crate::present::tables::{policy_rows, policy_table, window_spec};
    let bad_table = AskError::Law;
    let rows = policy_rows(POLICY_JSON).map_err(|e| bad_table(format!("{e:?}")))?;
    let table = policy_table(POLICY_JSON).map_err(|e| bad_table(format!("{e:?}")))?;
    let row = rows
        .iter()
        .find(|r| r.family == family)
        .ok_or_else(|| bad_table(format!("no policy row {family}")))?;
    let active = (row.base == "active" && row.stated_census.is_none()).then_some(Active::WithinK);
    window_spec(row, &table, active, None).map_err(|e| bad_table(format!("{e:?}")))
}

/// **WHERE THE MEMBERS' LIFT OF A DUTY HOLDER'S ACT STANDS** at `now_ms`
/// (CC 4.5.13): the act's standing (stands / lifted / window closed) and the
/// objections still missing (the count, and the seated voices not heard).
///
/// The act (a quarantine marker, a slashing verdict, a takedown notice or a
/// moderator's flag, of `room`) is presented by kind with its room and head; the members are the
/// persons seated at the head it names (`seat::members_at`); every held
/// `objection:raised` row naming it is handed to the Kernel with the instant
/// THIS node first held it (the store's per-statement `first_held_us`) beside
/// its signed instant; the window is the policy table's `moderation_overturn`
/// row (`window::spec_from_policy`), opened at the instant this node first
/// held the act; W is [`FRESHNESS_W_MS`]. The count is
/// `moderation::lift_standing` / `moderation::objections_missing` (the seat
/// lane's `Policy::Lift` count). A takedown on a basis without a window
/// answers [`Standing::NoLift`] whoever objected. Persist counts nothing: not the author's own
/// objection (no voice), not an objection first held outside W of its signed
/// instant, not one held after the window closed, not one by a non-member.
///
/// A lone removal of an agent's key is the seat lane's own re-seating row and
/// is not read here.
///
/// # Errors
/// [`AskError::Waiting`] naming the act when it is not held (or its past is
/// not all held), or a row that an objection of somebody still in the room waits for;
/// [`AskError::Undecided`] when the row is not a lone act of a
/// duty holder, names no head, or its first-held instant is not known;
/// [`AskError::UndecidedAt`] a member's row about the act that cannot be read, where the act
/// would else be over, or stand for good; otherwise as [`seats::concluded_room_with`].
#[allow(clippy::too_many_lines)]
pub async fn act_standing<D>(
    dir: &D,
    room: &GroupId32,
    act: &RowId,
    now_ms: i64,
) -> Result<ActStanding, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::shared(dir).await?;
    let fam_obj = family_id(P_OBJECTION);
    let objection_ids: Vec<RowId> = rows::drop_unproven(
        dir,
        scan.naming(act)
            .into_iter()
            .filter(|i| scan.rows.get(i).is_some_and(|r| r.family == fam_obj)),
    )
    .await?;
    // An objection whose past is not all held stays in the read only where
    // its verified signer is a member at the head the act names; any other
    // such objection counts for nothing and is left out. Where that head
    // cannot be read, every objection stays.
    // The lift counts the members seated at the act's head, the act's author
    // apart, and has no rule about who has left since: an objection of a key
    // that has left stays as the Kernel counts it. One of theirs whose past is not all held is
    // not waited for (the Kernel, 2026-12-30): the act stands, and it counts once that past is
    // here. Whoever was put out of a room would else hold up every act made before they left.
    let act_heads = heads_of(dir, act).await?;
    let mut standing = if act_heads.is_empty() {
        None
    } else {
        CountingCache::new(dir, room)
            .for_row(Some(act), &act_heads, &["member".to_owned()])
            .await
    };
    if let (Some(st), Some(author)) = (standing.as_mut(), signer_of(dir, act).await?) {
        st.seated.remove(&author);
        st.present.remove(&author);
    }
    let asked: BTreeSet<RowId> = objection_ids.iter().copied().collect();
    let waits = seats::waits_among(dir, &asked, &counted_by(&asked, &standing)).await?;
    let incomplete: BTreeSet<RowId> = waits.keys().copied().collect();
    let (objection_ids, _) = keep_counting(dir, &standing, &incomplete, objection_ids).await?;
    // The count is made without the members' objections that cannot be read yet; only where it
    // does not lift the act do they matter (below).
    let (unread, objection_ids): (Vec<RowId>, Vec<RowId>) = objection_ids
        .into_iter()
        .partition(|i| incomplete.contains(i));
    let cr = seats::concluded_room_over(dir, room, vec![*act], objection_ids.clone()).await?;
    let rows = cr.presented().rows();
    let Some(a) = rows.iter().find(|r| r.id == *act) else {
        return Err(AskError::Waiting {
            lacks: vec![*act],
            not_presentable: Vec::new(),
        });
    };
    if !matches!(
        a.seat.kind,
        SeatKind::Quarantine | SeatKind::Slashing | SeatKind::TakedownNotice
    ) && !a.is_content_flag()
    {
        return Err(AskError::Undecided {
            what: "the row asked about is not a duty holder's lone act (quarantine, slashing, takedown, content flag)",
        });
    }
    let heads = a.seat.head.clone();
    if heads.is_empty() {
        return Err(AskError::Undecided {
            what: "the act names no head: the members seated at it are not read",
        });
    }
    let author_key = a.signer.clone();
    let no_lift = !kseat::liftable_basis(a);
    let room_obj: Obj<RowId, Key> = Obj::Row(cr.room());
    let (members, in_force) = cr.ask(|c, spec, law| {
        let Some(x) = c.g.idx(act) else {
            return (BTreeSet::new(), false);
        };
        let anc: Vec<usize> = c
            .cs()
            .iter()
            .copied()
            .filter(|&q| c.g.in_past(q, x))
            .collect();
        let p = Past::new(&c.g, x, &anc);
        (
            kseat::members_at(&p, law, spec, &room_obj, &heads, "member"),
            kseat::act_in_force(c, law, spec, act, None),
        )
    });

    // The first-held instants: the store's, per statement.
    let act_held_ms = first_held_ms(dir, act).await?.ok_or(AskError::Undecided {
        what: "the instant this node first held the act is not known",
    })?;
    let seat_of = |signer: &Key| -> Key {
        cr.keys_of()
            .iter()
            .find(|(_, ks)| ks.contains(signer))
            .map_or_else(|| signer.clone(), |(m, _)| m.clone())
    };
    // The members are persons: the act's author is the seat its signer speaks
    // for, so a duty holder's second device sets its person apart.
    let author = seat_of(&author_key);
    // An objection that comes after the author took the act back objects to nothing: the act
    // is over, and stays so.
    let ended: Vec<RowId> = rows
        .iter()
        .filter(|r| r.row_type == attestation_type::WITHDRAWS && r.seat.target == Some(*act))
        .filter(|r| seat_of(&r.signer) == author)
        .map(|r| r.id)
        .collect();
    let too_late: BTreeSet<RowId> = cr.ask(|c, _, _| {
        let after = |o: &RowId, w: &RowId| match (c.g.idx(w), c.g.idx(o)) {
            (Some(w), Some(o)) => c.g.in_past(w, o),
            _ => false,
        };
        let late = |o: &&RowId| ended.iter().any(|w| after(o, w));
        objection_ids.iter().filter(late).copied().collect()
    });
    let mut readings: Vec<ObjectionReading> = Vec::new();
    for id in &objection_ids {
        let Some(r) = rows.iter().find(|r| r.id == *id) else {
            continue;
        };
        let raised = dimension_leaf(r, 1).as_deref() == Some("raised");
        let answers_act = r.refs.iter().any(|n| n.role == "answers" && n.row == *act);
        if !raised || !answers_act {
            continue;
        }
        let held = first_held_ms(dir, id).await?;
        readings.push(ObjectionReading {
            row: r.id,
            signer: r.signer.clone(),
            member: seat_of(&r.signer),
            signed_ms: r.asserted_at_ms,
            first_held_ms: held,
            counts: false,
        });
    }
    // An objection whose first-held instant is unknown is not handed over:
    // the Kernel would read it as held in time.
    let objections: Vec<Objection<Key, i64>> = readings
        .iter()
        .filter(|o| !too_late.contains(&o.row))
        .filter_map(|o| {
            Some(Objection {
                by: o.member.clone(),
                signed: o.signed_ms,
                first_held: o.first_held_ms?,
            })
        })
        .collect();
    let window = policy_window(FAMILY_OVERTURN)?;
    // Whether each counts, asked of it alone while the window is open: its member is then
    // heard, or is not.
    let base = members.iter().filter(|m| **m != author).count();
    for o in &mut readings {
        let Some(first_held) = o.first_held_ms.filter(|_| !too_late.contains(&o.row)) else {
            continue;
        };
        let alone = Objection {
            by: o.member.clone(),
            signed: o.signed_ms,
            first_held,
        };
        let unheard = objections_missing(
            &members,
            &author,
            &[alone],
            act_held_ms,
            &window,
            FRESHNESS_W_MS,
            act_held_ms,
            WindowCloses::default(),
        )
        .unheard;
        o.counts = unheard.len() < base;
    }
    let lift = lift_standing(
        &members,
        &author,
        &objections,
        act_held_ms,
        &window,
        FRESHNESS_W_MS,
        now_ms,
        // The lift of an agent's lone removal is the seat lane's own row and is
        // not read here; every act that is reads the close.
        WindowCloses::default(),
    );
    let missing = objections_missing(
        &members,
        &author,
        &objections,
        act_held_ms,
        &window,
        FRESHNESS_W_MS,
        now_ms,
        // The lift of an agent's lone removal is the seat lane's own row and is
        // not read here; every act that is reads the close.
        WindowCloses::default(),
    );
    let standing = match lift {
        _ if no_lift => Standing::NoLift,
        LiftStanding::Lifted => Standing::Lifted,
        LiftStanding::Stands { open: true } => Standing::Stands,
        LiftStanding::Stands { open: false } => Standing::WindowClosed,
    };
    // An act that is not lifted without them is not said to stand past the objections of members
    // that wait. The others need no one's: a member could else keep them from lifting an act.
    if !matches!(standing, Standing::Lifted | Standing::NoLift) {
        wait_for_kept(&waits, &unread)?;
    }
    // Neither "it is over" nor "it stands for good" is said past a member's row about the act
    // that cannot be read.
    let ended = !in_force && cr.ask(|c, _, _| c.concluded_id(act));
    if ended || standing == Standing::WindowClosed {
        if let Some(row) = cr.presented().unread_about(act, in_force) {
            return Err(AskError::UndecidedAt {
                what: seats::WHAT_UNREAD_ABOUT,
                row,
            });
        }
    }
    Ok(ActStanding {
        act: *act,
        author,
        in_force,
        standing,
        missing,
        objections: readings,
        act_held_ms,
        window_ms: window.secs,
        members,
    })
}

fn placement_of(r: &PRow) -> Option<(String, String)> {
    let p = r.payload.as_ref()?;
    let scope = p.get_text("cohort_scope")?.as_text()?.to_owned();
    let room = p
        .get_text("community_id")
        .or_else(|| p.get_text("family_id"))?
        .as_text()?
        .to_owned();
    Some((scope, room))
}

/// **WHAT A VIEWER IS SHOWN OF AN ITEM UNDER A LIFTED ACT** (CC 4.5.13: "An
/// item restored by a lift returns consent-gated, behind the interstitial, and
/// is never restored to plain view"). `None` when the members have not lifted
/// `act` ([`act_standing`]): the act's own effect governs and this answers
/// nothing. When they have, the item's report state is the Kernel's `Gated`
/// (`moderation::report_state` with the lift read), and what the viewer is
/// shown is `moderation::held_for`: [`Viewer::Held`] behind the interstitial,
/// or [`Viewer::ShownByChoice`] where the viewer's OWN live `view_consent` row
/// of `class` naming the item, placed where the item is placed and not
/// withdrawn by its signer, is held. Another person's consent never counts;
/// plain view is never returned.
///
/// # Errors
/// As [`act_standing`]; [`AskError::Waiting`] naming `item` when it is not
/// held in the room.
#[allow(clippy::too_many_arguments)]
pub async fn lifted_item_view<D>(
    dir: &D,
    room: &GroupId32,
    act: &RowId,
    item: &RowId,
    viewer: &Key,
    class: &str,
    now_ms: i64,
) -> Result<Option<Viewer>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if act_standing(dir, room, act, now_ms).await?.standing != Standing::Lifted {
        return Ok(None);
    }
    let spec = policy_window(FAMILY_ACTION)?;
    let mut lifted = Readings::new(None, Vote::None);
    lifted.word = ReportWord::Lifted;
    let state = kreport_state(&spec, &lifted, now_ms);
    view_of(dir, room, item, viewer, class, state)
        .await
        .map(Some)
}

/// What a reader is shown of a reported item, with the state that decides
/// it (CIRISServer#911).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ItemView {
    /// The report's state ([`report_state`]).
    pub state: ReportState,
    /// What the reader is shown (the Kernel's `moderation::held_for`).
    pub viewer: Viewer,
}

/// **WHAT A READER IS SHOWN OF A REPORTED ITEM** (CC 4.5.13; CIRISServer#911):
/// the report's state ([`report_state`] of `report`, the `content_class`
/// flag raised on `item`, with the members' lift of `lifted_act` when the
/// caller names one), then the Kernel's `moderation::held_for` for `viewer`:
/// Shown while the report is open or kept, Held when it was removed or taken
/// down, and, when it is gated, Held unless the viewer's OWN live
/// `view_consent` of `class` naming the item is held (ShownByChoice). Only a
/// gated item reads the viewer's consents, so only a gated item can wait on
/// the viewer's device list.
///
/// # Errors
/// As [`report_state`]; [`AskError::Waiting`] naming `item` when it is not
/// held in the room, or the viewer's rows a gated view waits on.
#[allow(clippy::too_many_arguments)]
pub async fn item_view<D>(
    dir: &D,
    room: &GroupId32,
    report: &RowId,
    item: &RowId,
    viewer: &Key,
    class: &str,
    lifted_act: Option<&RowId>,
    now_ms: i64,
) -> Result<ItemView, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let state = report_state(dir, room, report, lifted_act, now_ms).await?;
    let viewer = view_of(dir, room, item, viewer, class, state).await?;
    Ok(ItemView { state, viewer })
}

/// A withhold that hides an item: the flag row, who signed it and its class.
pub type Withhold = crate::present::k5::moderation::Flag<RowId, Key>;

/// What a reader is shown of one item of a page ([`items_view`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageItem {
    /// In plain view.
    Shown,
    /// Behind the interstitial, and the reader's own consent opens it.
    ShownByChoice {
        /// The classes the reader consented to.
        classes: Vec<String>,
    },
    /// Hidden from this reader.
    Held {
        /// The withholds that stand, ascending by id. Empty where the item is
        /// held for another reason: a withhold the members lifted, a vote
        /// against it, or a report that closed undefended.
        flags: Vec<Withhold>,
        /// The classes a reader's own consent must answer to see it. Empty
        /// where no consent opens it.
        classes: Vec<String>,
    },
    /// It cannot be told yet: the rows waited on. Never shown as `Shown`.
    Undecided {
        /// The rows to fetch; the item itself where none is named.
        rows: Vec<RowId>,
    },
}

/// v63.4.0 (CC 4.5.13, "A moderator's withhold"; CIRISServer#911) -- **what
/// `viewer` is shown of each item of a page of `room`**, in the order given.
///
/// A `content_class:{class}` flag whose signer holds `moderate` at the head it
/// names hides the item from everyone at once (the Kernel's
/// `moderation::item_state`). It ends by its signer's withdrawal. The members
/// may lift it ([`act_standing`]); the item then stays behind the
/// interstitial and is never plain again. A reader's own `view_consent` of
/// every class asked opens it for that reader alone. A flag by a member with
/// no such duty hides nothing by itself: it opens the members' window, whose
/// outcome is read here too ([`report_state`]).
///
/// An item no flag names costs one index look. One item that cannot be read
/// is [`PageItem::Undecided`] and does not fail the page.
///
/// # Errors
/// A storage failure.
pub async fn items_view<D>(
    dir: &D,
    room: &GroupId32,
    items: &[RowId],
    viewer: &Key,
    now_ms: i64,
) -> Result<Vec<(RowId, PageItem)>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::shared(dir).await?;
    // A flag, or a takedown notice: an item nobody reported can be taken down as well.
    let acts = [family_id(P_CONTENT_CLASS), family_id(seats::P_TAKEDOWN)];
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let flagged = scan
            .naming(item)
            .into_iter()
            .any(|i| scan.rows.get(&i).is_some_and(|r| acts.contains(&r.family)));
        let answer = if flagged {
            match Box::pin(page_item(dir, room, item, viewer, now_ms)).await {
                Ok(a) => a,
                Err(e) if super::key_grants::is_storage_failure(&e) => return Err(e),
                Err(AskError::Waiting {
                    mut lacks,
                    not_presentable,
                }) => {
                    lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
                    if lacks.is_empty() {
                        lacks.push(*item);
                    }
                    PageItem::Undecided { rows: lacks }
                }
                Err(_) => PageItem::Undecided { rows: vec![*item] },
            }
        } else {
            PageItem::Shown
        };
        out.push((*item, answer));
    }
    Ok(out)
}

async fn page_item<D>(
    dir: &D,
    room: &GroupId32,
    item: &RowId,
    viewer: &Key,
    now_ms: i64,
) -> Result<PageItem, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // The members' window over each report is in it: a vote against gates the item; a
    // report nobody answered removed it, and no consent opens that.
    let flags = content_class_flags(dir, room, item).await?;
    let read = read_item(dir, room, item, &flags, None, now_ms).await?;
    let gone = PageItem::Held {
        flags: Vec::new(),
        classes: Vec::new(),
    };
    let state = match read.item {
        _ if read.taken_down => return Ok(gone),
        Some(i) if matches!(i.item, Item::Removed | Item::TakenDown) => return Ok(gone),
        Some(i) if i.item != Item::Shown => i,
        _ => return Ok(PageItem::Shown),
    };
    // Only an item that is held or gated asks the viewer's own consents, so only such an
    // item can wait on the viewer's device list.
    let seed = consent_seed(dir, item, viewer).await?;
    let cr = seats::concluded_room_over(dir, room, vec![*item], seed.clone()).await?;
    let pres = placed_beside(cr.presented(), item)?;
    let ask = Viewing {
        keys: cr.keys_of(),
        pres: &pres,
        seed: &seed,
        item,
        viewer,
    };
    Ok(
        match ask.read(|c, _, _, same| item_held_for(c, same, &state, viewer, item)) {
            Viewer::Shown => PageItem::Shown,
            Viewer::ShownByChoice => PageItem::ShownByChoice {
                classes: state.needs,
            },
            Viewer::Held => PageItem::Held {
                flags: state.flags,
                classes: state.needs,
            },
        },
    )
}

/// `presented` with each `view_consent` row marked by whether it is placed
/// where `item` is.
///
/// # Errors
/// [`AskError::Waiting`] naming `item` where it is not held in the room.
fn placed_beside(presented: &seats::Presented, item: &RowId) -> Result<seats::Presented, AskError> {
    let fam_consent = family_id(crate::present::moderation::P_VIEW_CONSENT);
    let Some(item_row) = presented.rows().iter().find(|r| r.id == *item) else {
        return Err(AskError::Waiting {
            lacks: vec![*item],
            not_presentable: Vec::new(),
        });
    };
    let at = placement_of(item_row);
    Ok(presented.mapped(|r| {
        if r.family == fam_consent {
            r.seat.view_placed = at.is_some() && placement_of(r) == at;
        }
    }))
}

/// The reading of one item for one viewer, and who is the same person in it.
struct Viewing<'a> {
    keys: &'a BTreeMap<Key, BTreeSet<Key>>,
    pres: &'a seats::Presented,
    /// The viewer's consent rows (the item among them is passed over).
    seed: &'a [RowId],
    item: &'a RowId,
    viewer: &'a Key,
}

/// What the Kernel's `moderation::held_for` gives `viewer` of `item` in
/// `state`. Only a `Gated` item is read against consents, so only then are
/// the viewer's consents gathered (and only then can the view wait on the
/// viewer's device list); otherwise the room is read with the item alone.
async fn view_of<D>(
    dir: &D,
    room: &GroupId32,
    item: &RowId,
    viewer: &Key,
    class: &str,
    state: ReportState,
) -> Result<Viewer, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut seed = vec![*item];
    if state == ReportState::Gated {
        seed = consent_seed(dir, item, viewer).await?;
    }
    let cr = seats::concluded_room_over(dir, room, vec![*item], seed.clone()).await?;
    let pres = placed_beside(cr.presented(), item)?;
    for i in seed.iter().filter(|i| **i != *item) {
        if !cr.presented().rows().iter().any(|r| r.id == *i) {
            crate::ask::verdict_log::verdict(
                "consent",
                Some(i),
                "left_out",
                "the room's reading did not present the row",
                &[],
            );
        }
    }
    let ask = Viewing {
        keys: cr.keys_of(),
        pres: &pres,
        seed: &seed,
        item,
        viewer,
    };
    Ok(ask.read(|c, _, _, same| held_for(c, same, state, viewer, item, class)))
}

impl Viewing<'_> {
    /// `f` over the concluded rows, with the test of two keys being one
    /// person's in this reading.
    fn read<T>(
        &self,
        f: impl FnOnce(
            &crate::present::k5::layers::Concluded<'_, PRow>,
            &crate::present::seat::PersistCut<'_>,
            &kseat::SeatLaw,
            &dyn Fn(&Key, &Key) -> bool,
        ) -> T,
    ) -> T {
        let Self {
            keys,
            pres,
            seed,
            item,
            viewer,
        } = *self;
        let law = pres.law();
        pres.read(|c, spec| {
            // The viewer and the signer of a consent are the same person when
            // they are one seat's keys: a consent taken back on another device
            // of the viewer is taken back.
            let seat_of = |k: &Key| -> Key {
                keys.iter()
                    .find(|(_, ks)| ks.contains(k))
                    .map_or_else(|| k.clone(), |(m, _)| m.clone())
            };
            // 63.1.0 (Kernel 0.7.6): a device is the viewer's for a row where it
            // signed that row as the viewer (`seat::author_person_at` at the row),
            // not only while it is live: what a device did before its own end or
            // its removal stays the viewer's. A key read both ways over the seed
            // is read by its live seat, as before.
            let (mut spoke, mut not) = (BTreeSet::new(), BTreeSet::new());
            for i in seed.iter().filter(|i| **i != *item) {
                let Some(at) = c.g.idx(i).filter(|&at| c.concluded(at)) else {
                    continue;
                };
                let Some(k) = pres
                    .rows()
                    .iter()
                    .find(|r| r.id == *i)
                    .and_then(|r| r.voices.first())
                    .map(|v| v.key.clone())
                else {
                    continue;
                };
                if kseat::author_person_at(c, at, law, spec, &k).as_ref() == Some(viewer) {
                    spoke.insert(k);
                } else {
                    not.insert(k);
                }
            }
            let viewers = |k: &Key| *k == *viewer || (spoke.contains(k) && !not.contains(k));
            f(c, spec, law, &|a: &Key, b: &Key| {
                a == b || seat_of(a) == seat_of(b) || (viewers(a) && viewers(b))
            })
        })
    }
}

/// The item and the viewer's own consents naming it, with the viewer's rows
/// naming those consents: the seed of a gated item's view.
async fn consent_seed<D>(dir: &D, item: &RowId, viewer: &Key) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::shared(dir).await?;
    let fam_consent = family_id(crate::present::moderation::P_VIEW_CONSENT);
    // Only the viewer's own consent counts (`consented`: the row's signer is
    // the viewer): a consent of another signer, and a row naming a consent
    // that its signer did not write, are left out of the read.
    // Every key that was ever on the viewer's list, live now or not, keeps
    // its rows in the read: this only keeps strangers out. Whether a device's
    // act counts (a removal later does not undo what it did before, CC 2.4.1.1)
    // is the Kernel's reading over the rows. A list that cannot be read
    // completely yet is a wait: the view is not given.
    let list = seats::person_keys_read(dir, viewer).await?;
    if !list.left_out.is_empty() {
        let lacks: Vec<RowId> = list.left_out.iter().flat_map(|l| l.lacks.clone()).collect();
        crate::ask::verdict_log::verdict(
            "consent",
            Some(item),
            "waits",
            "the viewer's device list is not all held",
            &lacks,
        );
        return Err(AskError::Waiting {
            lacks,
            not_presentable: Vec::new(),
        });
    }
    let mut viewer_keys = list.keys;
    viewer_keys.extend(
        seats::devices_of(dir, viewer, true, crate::ask::seats::Reader::Everyone)
            .await?
            .into_iter()
            .map(|d| d.key),
    );
    viewer_keys.insert(viewer.clone());
    let is_viewers = |k: Option<Key>| k.is_some_and(|k| viewer_keys.contains(&k));
    let mut consents: Vec<RowId> = Vec::new();
    for i in rows::drop_unproven(
        dir,
        scan.naming(item)
            .into_iter()
            .filter(|i| scan.rows.get(i).is_some_and(|r| r.family == fam_consent)),
    )
    .await?
    {
        if is_viewers(signer_of(dir, &i).await?) {
            consents.push(i);
        } else {
            crate::ask::verdict_log::verdict(
                "consent",
                Some(&i),
                "left_out",
                "the consent is signed by no key of the viewer",
                &[],
            );
        }
    }
    let mut seed = vec![*item];
    seed.extend(consents.iter().copied());
    for c in &consents {
        for i in rows::drop_unproven(dir, scan.naming(c)).await? {
            if is_viewers(signer_of(dir, &i).await?) {
                crate::ask::verdict_log::verdict(
                    "consent",
                    Some(&i),
                    "counts",
                    "a row of a key of the viewer names the consent",
                    &[],
                );
                seed.push(i);
            } else {
                crate::ask::verdict_log::verdict(
                    "consent",
                    Some(&i),
                    "left_out",
                    "the row naming the consent is signed by no key of the viewer",
                    &[],
                );
            }
        }
    }
    // The viewer's own consent, or a row of the viewer's naming it, whose
    // past is not all held: the view waits for it.
    let own: BTreeSet<RowId> = seed.iter().copied().filter(|i| i != item).collect();
    let gaps = seats::waits_among(dir, &own, &BTreeMap::new()).await?;
    wait_for_kept(&gaps, &own.iter().copied().collect::<Vec<_>>())?;
    Ok(seed)
}

// ---------------------------------------------------------------------------
// The clock of a window: `window:held` and `window:landed` / `window:refused`
// (CC 4.5.13 "The clock of a window", CC 3.3.6.4, CC 3.1.3)
// ---------------------------------------------------------------------------

/// Where a window's rows are placed: the opener's own scope and group id
/// (CC 2.1). Generic over the opener; 62.0.3 wires only the moderation
/// fallback.
#[derive(Clone, Copy, Debug)]
pub struct WindowAt<'a> {
    /// The opener's `cohort_scope`.
    pub cohort_scope: &'a str,
    /// The opener's group member and id (`community_id` / `family_id`), where
    /// its scope names a group.
    pub group: Option<(&'a str, &'a str)>,
}

/// The outcome a landing states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Landing {
    /// `window:landed:v1`: the count carried.
    Landed,
    /// `window:refused:v1`: it did not.
    Refused,
}

impl Landing {
    fn dimension(self) -> &'static str {
        match self {
            Landing::Landed => "window:landed:v1",
            Landing::Refused => "window:refused:v1",
        }
    }
}

fn window_members(pen: &Pen, at: &WindowAt<'_>, dimension: &str, ms: u64) -> Vec<(Value, Value)> {
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(dimension)),
        (t("asserted_at"), Value::Uint(ms)),
        (t("cohort_scope"), t(at.cohort_scope)),
    ];
    if let Some((member, id)) = at.group {
        m.push((t(member), t(id)));
    }
    m
}

/// **A MEMBER'S HELD ROW** (`window:held:v1`): the member starts counting the
/// opener's window from `asserted_at_ms`. It names the opener under
/// `refs.target`, no head and no `prev`, and is placed where the opener is.
///
/// # Errors
/// `edition2_payload_invalid` for a row persist's own payload check refuses.
pub fn window_held(
    pen: &Pen,
    at: &WindowAt<'_>,
    opener: &Digest32,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    window_held_citing(pen, at, opener, &[], asserted_at_ms)
}

/// **THE WAITING ROW OF A ONE-DAY REMOVAL** (CC 3.3.6.4): [`window_held`],
/// naming under `refs.also.cites` the newest rows of the device being removed
/// that the asker holds. Only a row that device signed later than the newest
/// one cited is a sign of life; where none is cited, every row of the device
/// outside the request's past is one, and the device stays on the list. A
/// cited row is a reference: a reader that does not hold it does not wait for
/// it.
///
/// # Errors
/// As [`window_held`].
pub fn window_held_citing(
    pen: &Pen,
    at: &WindowAt<'_>,
    opener: &Digest32,
    cited: &[Digest32],
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    let dimension = "window:held:v1";
    let mut m = window_members(pen, at, dimension, asserted_at_ms);
    let mut refs = vec![(t("target"), row_ref(opener))];
    if !cited.is_empty() {
        refs.push((t("also"), sorted_map(vec![(t("cites"), set_of(cited))])));
    }
    m.push((t("refs"), sorted_map(refs)));
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &family_of(dimension)?,
        m,
        "window_held",
    )
}

/// **A MEMBER'S LANDING** (`window:landed:v1` / `window:refused:v1`): names
/// the opener under `refs.target`, the signer's own held row under
/// `refs.prev` (exactly one) and every row it counted under `refs.also.cites`
/// (absent where none). The window has run when this row's `asserted_at` less
/// the held row's is at least the window's length. Which word the landing
/// states is the Kernel's reading ([`members_window_step`]); a landing that
/// states the other word concludes nothing.
///
/// # Errors
/// `edition2_payload_invalid` for a row persist's own payload check refuses.
pub fn window_landing(
    pen: &Pen,
    at: &WindowAt<'_>,
    state: Landing,
    opener: &Digest32,
    held: &Digest32,
    counted: &[Digest32],
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    let dimension = state.dimension();
    let mut m = window_members(pen, at, dimension, asserted_at_ms);
    let mut refs = vec![(t("target"), row_ref(opener)), (t("prev"), row_ref(held))];
    if !counted.is_empty() {
        refs.push((t("also"), sorted_map(vec![(t("cites"), set_of(counted))])));
    }
    m.push((t("refs"), sorted_map(refs)));
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &family_of(dimension)?,
        m,
        "window_landing",
    )
}

/// What a member's node does next for a report's window.
#[derive(Clone, Debug)]
pub enum WindowStep {
    /// Nothing to draft (and why).
    Nothing(&'static str),
    /// The member has no held row for the report yet: this is it.
    Hold(Draft),
    /// The member's window has not run: it has run at this instant (ms).
    Waiting {
        /// `held.asserted_at + the window's length`.
        ready_at_ms: i64,
    },
    /// The window has run and the Kernel concludes this landing.
    Land(Draft),
}

/// **THE NEXT STEP OF A MEMBER'S WINDOW ON A REPORT** (CC 4.5.13): a held
/// draft when the member's node holds an open report and the member has no
/// held row for it; nothing until the member's own window has run (the
/// landing's instant less the held row's is at least `moderation_action`'s
/// length); then a landing draft whose word is the Kernel's: each candidate
/// landing is presented and kept only if `window::rule` concludes it over the
/// rows held. Persist computes no outcome. The ballots it cites are the
/// answers the Kernel counts (`window::unwithdrawn` over the concluded
/// ballots). Unsigned drafts, for `pen`'s key to sign.
///
/// # Errors
/// As [`members_vote`].
#[allow(clippy::too_many_lines)]
pub async fn members_window_step<D>(
    dir: &D,
    room: &GroupId32,
    proposal: &RowId,
    pen: &Pen,
    now_ms: i64,
) -> Result<WindowStep, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::shared(dir).await?;
    let fam_window = family_id("window:{state}");
    let ProposalRows {
        seed,
        counted: ballots,
        ..
    } = proposal_rows(dir, room, &scan, proposal).await?;
    let cr = seats::concluded_room_over(dir, room, vec![*proposal], seed).await?;
    let rows = cr.presented().rows();
    let Some(flag) = rows.iter().find(|r| r.id == *proposal) else {
        return Err(AskError::Waiting {
            lacks: vec![*proposal],
            not_presentable: Vec::new(),
        });
    };
    if flag.family != family_id(P_CONTENT_CLASS)
        || dimension_leaf(flag, 1).as_deref() != Some("reported")
        || flag.seat.obj != Some(Obj::Row(cr.room()))
    {
        return Err(AskError::Undecided {
            what: "the row asked about is not a reported proposal raised in this room",
        });
    }
    let Some((scope, group)) = placement_of(flag) else {
        return Err(AskError::Undecided {
            what: "the proposal states no placement",
        });
    };
    let member = if scope == "family" {
        "family_id"
    } else {
        "community_id"
    };
    let at = WindowAt {
        cohort_scope: &scope,
        group: Some((member, &group)),
    };
    // Nobody lands the window of a report that raised nothing, or that its signer took back
    // before anybody voted. Ballots are counted whatever became of the report.
    let spec = policy_window(FAMILY_ACTION)?;
    let tables = moderation_tables(&spec);
    let pres = with_window_facts(cr.presented(), false);
    let raised = pres.read_windows(&tables, |c, _| raises(c, proposal));
    let stands = super::withdrawals::withdrawn_held(dir, flag).await?;
    if !raised || (ballots == 0 && !matches!(stands, Ok(None))) {
        return Ok(WindowStep::Nothing(
            "the report opens no window: no member raised it, or its signer took it back",
        ));
    }
    let own_held = rows.iter().find(|r| {
        r.family == fam_window
            && dimension_leaf(r, 1).as_deref() == Some("held")
            && r.signer == ciris_verify_core::edition2::identity_ref(&pen.kid)
            && r.seat.of_row == Some(*proposal)
    });
    let ms = |n: i64| {
        u64::try_from(n).map_err(|_| AskError::Undecided {
            what: "an instant before 1970",
        })
    };
    let Some(held) = own_held else {
        return Ok(WindowStep::Hold(
            window_held(pen, &at, &proposal.0, ms(now_ms)?)
                .map_err(|e| AskError::Directory(Box::new(e)))?,
        ));
    };
    let ready = held.asserted_at_ms + spec.secs;
    if now_ms < ready {
        return Ok(WindowStep::Waiting { ready_at_ms: ready });
    }
    let held_id = held.id;
    // The answers the Kernel counts: concluded ballots less a ballot its own
    // signer withdrew.
    let counted: Vec<RowId> = pres.read_windows(&tables, |c, _| {
        let ballots = standing_ballots(c, &spec, proposal);
        ballots.into_iter().map(|r| r.id).collect()
    });
    for (word, state, fake) in [
        ("landed", Landing::Landed, RowId([0xFE; 32])),
        ("refused", Landing::Refused, RowId([0xFD; 32])),
    ] {
        // The candidate landing, presented as the held row's signer's own.
        let mut cand = (*held).clone();
        cand.id = fake;
        cand.asserted_at_ms = now_ms;
        cand.names = std::iter::once(*proposal)
            .chain(std::iter::once(held_id))
            .chain(counted.iter().copied())
            .collect();
        cand.win = crate::present::window::WinFacts {
            kind: Some(KWinKind::Landing),
            says: Some(word.to_owned()),
            receipt: Some(held_id),
            at: Some(now_ms),
            ..Default::default()
        };
        cand.seat.of_row = Some(*proposal);
        let with = pres.with_row(cand);
        let stands = with.read_windows(&tables, |c, _| c.concluded_id(&fake));
        if stands {
            let cites: Vec<Digest32> = counted.iter().map(|i| i.0).collect();
            return Ok(WindowStep::Land(
                window_landing(
                    pen,
                    &at,
                    state,
                    &proposal.0,
                    &held_id.0,
                    &cites,
                    ms(now_ms)?,
                )
                .map_err(|e| AskError::Directory(Box::new(e)))?,
            ));
        }
    }
    Ok(WindowStep::Nothing(
        "the Kernel concludes no landing for this window at this instant",
    ))
}

// ---------------------------------------------------------------------------
// The objection of a device that is being removed, or was removed
// ---------------------------------------------------------------------------

/// The family of a removal request on a device list.
const P_REMOVAL_REQUEST: &str = "identity:occurrence_revocation";
/// The family of an `objection:{state}` row.
const P_OBJECTION_FAMILY: &str = "objection:{state}";
/// The most rows of a past read to decide where a landing stands.
const REMOVAL_PAST_LIMIT: usize = 4096;

/// Where a removal request stands, as far as the held rows tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalLanding {
    /// The request concluded by a count: the device is off the list.
    Landed,
    /// Held, not concluded.
    Open,
    /// The reading cannot say (a one-day request is read only by the Kernel's
    /// window outcome; a row is missing). Listed all the same: an objection
    /// to a request that never landed changes nothing.
    Unknown,
}

/// One request on a device list that the device it names may object to.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RemovalToObject {
    /// The request row (the FIRST request of its landing).
    #[serde(serialize_with = "ser_row_hex")]
    pub request: RowId,
    /// Where the request is placed (`self`, or the room's scope word).
    pub scope: String,
    /// The head the request was made at: what the device had BEFORE any landing.
    #[serde(serialize_with = "ser_opt_row_hex")]
    pub head: Option<RowId>,
    /// Where it stands.
    pub landing: RemovalLanding,
}

fn ser_row_hex<S: serde::Serializer>(r: &RowId, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&r.hex())
}

fn ser_opt_row_hex<S: serde::Serializer>(r: &Option<RowId>, s: S) -> Result<S::Ok, S::Error> {
    match r {
        Some(r) => s.serialize_str(&r.hex()),
        None => s.serialize_none(),
    }
}

/// What the producer needs of a request row.
struct RemovalRequest {
    id: RowId,
    target: String,
    identity: String,
    scope: String,
    room: Option<(&'static str, String)>,
    head: Option<RowId>,
    voice: Option<Value>,
}

fn payload_text(r: &PRow, member: &str) -> Option<String> {
    r.payload
        .as_ref()
        .and_then(|p| p.get_text(member))
        .and_then(|v| v.as_text())
        .map(str::to_owned)
}

fn removal_request_of(r: &PRow) -> Option<RemovalRequest> {
    if r.family != family_id(P_REMOVAL_REQUEST) {
        return None;
    }
    let scope = payload_text(r, "cohort_scope")?;
    let room = ["community_id", "family_id"]
        .into_iter()
        .find_map(|m| payload_text(r, m).map(|id| (m, id)));
    let voice = r
        .payload
        .as_ref()
        .and_then(|p| p.get_text("refs"))
        .and_then(|x| x.get_text("also"))
        .and_then(|x| x.get_text("voice"))
        .cloned();
    Some(RemovalRequest {
        id: r.id,
        target: payload_text(r, "occurrence_key_id")?,
        identity: payload_text(r, "identity_key_id")?,
        scope,
        room,
        head: r.refs.iter().find(|n| n.role == "head").map(|n| n.row),
        voice,
    })
}

async fn removal_requests_naming<D>(dir: &D, key: &str) -> Result<Vec<RemovalRequest>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for id in rows::rows_by_family(dir, &family_id(P_REMOVAL_REQUEST)).await? {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? {
            if let Some(q) = removal_request_of(&r) {
                if q.target == key {
                    out.push(q);
                }
            }
        }
    }
    out.sort_by_key(|q| q.id);
    Ok(out)
}

/// The requests `key` (the device key's identity reference) has already
/// objected to: `objection:raised` rows the key signed, by `refs.answers`.
async fn objected_by<D>(dir: &D, key: &str) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeSet::new();
    for id in rows::rows_by_family(dir, &family_id(P_OBJECTION_FAMILY)).await? {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? {
            if r.signer == key
                && payload_text(&r, "dimension").as_deref() == Some("objection:raised:v1")
            {
                out.extend(r.refs.iter().filter(|n| n.role == "answers").map(|n| n.row));
            }
        }
    }
    Ok(out)
}

async fn landing_of<D>(dir: &D, request: &RowId) -> Result<RemovalLanding, AskError>
where
    D: FederationDirectory + ?Sized,
{
    match seats::row_concluded(dir, request).await {
        Ok(true) => Ok(RemovalLanding::Landed),
        Ok(false) => Ok(RemovalLanding::Open),
        Err(
            AskError::Waiting { .. } | AskError::Undecided { .. } | AskError::UndecidedAt { .. },
        ) => Ok(RemovalLanding::Unknown),
        Err(e) => Err(e),
    }
}

/// The landing rows of a request that the held rows state: every
/// `window:landed` whose `refs.target` is the request.
async fn landing_rows_of<D>(dir: &D, request: &RowId) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeSet::new();
    for id in rows::rows_by_family(dir, &family_id("window:{state}")).await? {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? {
            if payload_text(&r, "dimension").as_deref() == Some(Landing::Landed.dimension())
                && r.refs
                    .iter()
                    .any(|n| n.role == "target" && n.row == *request)
            {
                out.insert(r.id);
            }
        }
    }
    Ok(out)
}

/// A request whose past holds the landing of an earlier request for the same
/// key is a SECOND request, signed on top of the landing: an answer to it
/// changes nothing. Returns that earlier request.
async fn landed_request_in_past<D>(
    dir: &D,
    key: &str,
    of: &RowId,
) -> Result<Option<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let past = rows::past_of(dir, of, REMOVAL_PAST_LIMIT).await?;
    for q in removal_requests_naming(dir, key).await? {
        if q.id == *of || !past.rows.contains_key(&q.id) {
            continue;
        }
        let landing_rows = landing_rows_of(dir, &q.id).await?;
        let landed_by_window = landing_rows.iter().any(|l| past.rows.contains_key(l));
        if landed_by_window || landing_of(dir, &q.id).await? == RemovalLanding::Landed {
            return Ok(Some(q.id));
        }
    }
    Ok(None)
}

/// **The requests a device may still object to** (Kernel's rule for a device
/// that is being removed or was removed): every request on a device list that
/// names `key` (its identity reference), landed or open, that the key has not
/// objected to, and that is the FIRST of its landing. A request signed on top
/// of an earlier request's landing is left out (an answer to it changes
/// nothing). Several changes that landed while the device was away are each
/// listed, and each needs its own objection.
///
/// A request that was withdrawn or never landed is listed while open;
/// where the landing cannot be read ([`RemovalLanding::Unknown`]) it is
/// listed too.
///
/// # Errors
/// [`AskError`] for a failed read; [`AskError::Waiting`] where a held row's
/// past is not complete.
pub async fn removals_to_object<D>(dir: &D, key: &str) -> Result<Vec<RemovalToObject>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let objected = objected_by(dir, key).await?;
    let mut out = Vec::new();
    for q in removal_requests_naming(dir, key).await? {
        if objected.contains(&q.id) {
            continue;
        }
        if let Some(first) = landed_request_in_past(dir, key, &q.id).await? {
            crate::ask::verdict_log::verdict(
                "removal_to_object",
                Some(&q.id),
                "left_out",
                "signed on top of the landing of an earlier request: an answer changes nothing",
                &[first],
            );
            continue;
        }
        out.push(RemovalToObject {
            request: q.id,
            scope: q.scope.clone(),
            head: q.head,
            landing: landing_of(dir, &q.id).await?,
        });
    }
    Ok(out)
}

/// The refusal tokens of [`object_to_removal`].
pub mod removal_objection_token {
    /// The signer is not the device the request names.
    pub const NOT_THE_REMOVED_DEVICE: &str = "removal_objection_not_the_removed_device";
    /// The row is no request on a device list.
    pub const NOT_A_REQUEST: &str = "removal_objection_not_a_request";
    /// A ref given has the landing in its past: the answer would change nothing.
    pub const NAMES_THE_LANDING: &str = "removal_objection_names_the_landing";
    /// The request is a second one, signed on top of a landing.
    pub const SECOND_REQUEST: &str = "removal_objection_second_request";
    /// The request is not held.
    pub const REQUEST_NOT_HELD: &str = "removal_objection_request_not_held";
}

/// **THE OBJECTION OF A DEVICE THAT IS BEING REMOVED OR WAS REMOVED**
/// (`objection:raised:v1`, signed by the device the request names; Kernel's
/// rule: an answer that has the landing in its past, or answers a second
/// request signed on top of the landing, changes nothing).
///
/// The refs name ONLY what the device had before the landing: `refs.answers`
/// the request, `refs.head` the head the request was made at (or `head`, where
/// the caller gives one), and, in a private room, the voice head the request
/// itself names. Never the current heads, never the newest rows. The row is
/// placed where the request is.
///
/// The trap: a `head` the caller gives is refused with a name
/// ([`removal_objection_token::NAMES_THE_LANDING`]) where any landing of the
/// request is in its past, and a request that is itself signed on top of a
/// landing is refused ([`removal_objection_token::SECOND_REQUEST`]). Only the
/// landing rows the held rows state are known here (`window:landed`); a count's
/// landing is `Landed` by [`removals_to_object`]'s reading.
///
/// Call it from a person's real use of the device, never from a background
/// task: persist cannot check that. `pen` is the device key's own pen
/// (`iss` its own identity reference).
///
/// # Errors
/// `InvalidArgument` naming a token above; the directory's and the row
/// loader's errors; a wait where the request's past is incomplete.
pub async fn object_to_removal<D>(
    dir: &D,
    pen: &Pen,
    request: &RowId,
    head: Option<&RowId>,
    asserted_at_ms: u64,
) -> Result<Draft, Error>
where
    D: FederationDirectory + ?Sized,
{
    let wait = |e: AskError| {
        crate::ask::wait_error::federation_error(e, "ask:removal_objection", "removal objection")
    };
    let rows::Loaded::Row(row) = rows::load_row(dir, request)
        .await
        .map_err(|e| wait(e.into()))?
    else {
        return Err(bad(&format!(
            "{}: the request is not held",
            removal_objection_token::REQUEST_NOT_HELD
        )));
    };
    let Some(req) = removal_request_of(&row) else {
        return Err(bad(&format!(
            "{}: the row is no removal request on a device list",
            removal_objection_token::NOT_A_REQUEST
        )));
    };
    let own = ciris_verify_core::edition2::identity_ref(&pen.kid);
    if req.target != own || pen.iss != own {
        return Err(bad(&format!(
            "{}: the objection is signed by the device the request names, as itself",
            removal_objection_token::NOT_THE_REMOVED_DEVICE
        )));
    }
    if let Some(first) = landed_request_in_past(dir, &req.target, request)
        .await
        .map_err(wait)?
    {
        return Err(bad(&format!(
            "{}: the request is signed on top of the landing of {}",
            removal_objection_token::SECOND_REQUEST,
            first.hex()
        )));
    }
    let landings = landing_rows_of(dir, request).await.map_err(wait)?;
    let head = head.copied().or(req.head);
    if let Some(h) = head {
        let past = rows::past_of(dir, &h, REMOVAL_PAST_LIMIT)
            .await
            .map_err(|e| wait(e.into()))?;
        if let Some(l) = landings
            .iter()
            .find(|l| **l == h || past.rows.contains_key(*l))
        {
            return Err(bad(&format!(
                "{}: the head {} has the landing {} in its past",
                removal_objection_token::NAMES_THE_LANDING,
                h.hex(),
                l.hex()
            )));
        }
    }
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t("objection:raised:v1")),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
        (t("cohort_scope"), t(&req.scope)),
    ];
    if let Some((member, id)) = &req.room {
        m.push((t(member), t(id)));
    }
    // The vote is the list's own, a voice's list in a private room as a
    // person's: the room's members have no say in it (CC 3.1.3.2). Named after
    // the room, as before v63.8.0, no reader counts it as an answer, and a
    // waiting row that cites it lands the removal over the device's no.
    m.push((t("cohort"), t("self")));
    m.push((t("cohort_key_id"), t(&req.identity)));
    let mut refs: Vec<(Value, Value)> = vec![(t("answers"), row_ref(&request.0))];
    if let Some(h) = head {
        refs.push((t("head"), row_ref(&h.0)));
    }
    if let Some(v) = req.voice {
        refs.push((t("also"), sorted_map(vec![(t("voice"), v)])));
    }
    m.push((t("refs"), sorted_map(refs)));
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &family_of("objection:raised:v1")?,
        m,
        "object_to_removal",
    )
}
