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
    held_for, lift_standing, objections_missing, report_state as kreport_state, LiftStanding,
    Missing, Objection, Readings, ReportState, Viewer, Vote, WindowCloses,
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
    /// v63.7.0 (CC 4.5.13) — the withdrawals by which withholds of this item
    /// ended and that the signer holds: [`withholds_ended`] gives them. A
    /// moderator's withhold answers every report that does not have its end in
    /// its past, so a report made without them opens no window. Empty where the
    /// item was never withheld.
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
/// room. It names no head: a ballot is an answer, not an act at a head.
/// Whether it is counted is the crate's window reading.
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
/// **It changes the list for the person's own nodes alone**: nobody else ever holds a
/// row at `self`. A device that joins by such a yes is given no key in any room, and
/// one that leaves by it stays on the list for the others. Where others are to see the
/// change, the yes is a further voice on the change itself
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
/// [`Vote::None`] (the window open), never as carried.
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
fn with_window_facts(p: &seats::Presented, swap: bool) -> seats::Presented {
    p.mapped(move |r| {
        // A device list's window facts are already on the row.
        if r.win.kind.is_some() {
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
    /// The instant this node first held the proposal (the window opens
    /// there), ms.
    opened: Option<i64>,
    /// The proposal's signer: the reporter.
    reporter: Key,
    /// The proposal.
    proposal: RowId,
    /// How many ballots name the proposal (held, withdrawn or not) whose
    /// signer counts at the proposal's head.
    ballots: usize,
    /// The Kernel's window reading over the proposal concluded a `refused`
    /// landing: the members' count was read at the close and carried nothing.
    refused: bool,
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

/// The keys that hold any of `scopes` at `heads` over `room`: the Kernel's
/// `seat::members_in` over the whole room as held, at the heads themselves.
/// No head named, or nobody seated in the scopes, is an empty answer. `None`
/// only where a head cannot be read (the room does not read, or the head is
/// not a row of it): a caller leaves such a row's reading to wait for the
/// head, or leaves the row out, as its kind says.
async fn counting_at<D>(
    dir: &D,
    room: &GroupId32,
    heads: &[RowId],
    scopes: &[String],
) -> Option<Counting>
where
    D: FederationDirectory + ?Sized,
{
    if heads.is_empty() {
        return Some(Counting::default());
    }
    let cr = seats::concluded_room(dir, room).await.ok()?;
    if !heads
        .iter()
        .all(|h| cr.presented().rows().iter().any(|r| r.id == *h))
    {
        return None;
    }
    let room_obj: Obj<RowId, Key> = Obj::Row(cr.room());
    let seated = cr.ask(|c, spec, law| {
        let g = &c.g;
        let rows: Vec<&PRow> = c.cs().iter().map(|&i| g.row(i)).collect();
        let past = |a: &RowId, b: &RowId| match (g.idx(a), g.idx(b)) {
            (Some(a), Some(b)) => g.in_past(a, b),
            _ => false,
        };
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
        // second device included, speaks for the seat. Where the person's
        // keys cannot be read the count cannot be read: every row stays.
        keys.extend(seats::person_keys(dir, m).await.ok()?);
        if cr.roster().contains(m) {
            out.present.extend(keys.iter().cloned());
        }
        out.seated.extend(keys);
    }
    Some(out)
}

/// The heads and the scopes of one [`counting_at`] ask.
type CountingAsk = (Vec<RowId>, Vec<String>);

/// [`counting_at`], read once for each distinct set of heads and scopes.
struct CountingCache<'a, D: ?Sized> {
    dir: &'a D,
    room: &'a GroupId32,
    seen: std::collections::BTreeMap<CountingAsk, Option<Counting>>,
}

impl<'a, D: FederationDirectory + ?Sized> CountingCache<'a, D> {
    fn new(dir: &'a D, room: &'a GroupId32) -> Self {
        Self {
            dir,
            room,
            seen: std::collections::BTreeMap::new(),
        }
    }

    async fn at(&mut self, heads: &[RowId], scopes: &[String]) -> Option<Counting> {
        let key = (heads.to_vec(), scopes.to_vec());
        if let Some(got) = self.seen.get(&key) {
            return got.clone();
        }
        let got = counting_at(self.dir, self.room, heads, scopes).await;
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
            .filter(|n| n.role == "head")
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

/// The rows a proposal's reading is seeded with, and the ballots among them.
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
            .at(&proposal_heads, &scopes)
            .await
    };
    let named = rows::drop_unproven(dir, scan.naming(proposal)).await?;
    let (mut ballots, mut steps) = (Vec::new(), Vec::new());
    for i in named {
        match scan.rows.get(&i).map(|r| &r.family) {
            Some(f) if *f == fam_ballot => ballots.push(i),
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
                let by = signer_of(dir, &b).await?;
                if by
                    .as_ref()
                    .is_none_or(|k| st.seated.contains(k) || Some(k) == reporter.as_ref())
                {
                    mine.push(b);
                }
            }
            mine
        }
        None => ballots,
    };
    let all_ballots = ballots.clone();
    let (ballots, _) = keep_counting(dir, &standing, &incomplete, ballots).await?;
    let (steps, _) = keep_counting(dir, &standing, &incomplete, steps).await?;
    wait_for_kept(&waits, &ballots)?;
    wait_for_kept(&waits, &steps)?;
    // Every proven ballot is counted against the seating at the proposal's
    // head, before any is left out: a ballot of a key seated there holds a
    // removal back whether or not the key has left since, and a ballot that
    // cannot be read yet is not for that reason no ballot.
    let mut counted = 0;
    for b in &all_ballots {
        let counts = match (&standing, signer_of(dir, b).await?) {
            (Some(st), Some(signer)) => st.seated.contains(&signer),
            _ => true,
        };
        counted += usize::from(counts);
    }
    let mut seed = vec![*proposal];
    seed.extend(steps);
    seed.extend(ballots.iter().copied());
    let own: Vec<RowId> = withdrawals
        .iter()
        .filter(|(b, _)| ballots.contains(b))
        .map(|(_, w)| *w)
        .collect();
    let (own, _) = keep_counting(dir, &standing, &incomplete, own).await?;
    wait_for_kept(&waits, &own)?;
    seed.extend(own);
    Ok(ProposalRows { seed, counted })
}

async fn vote_of<D>(dir: &D, room: &GroupId32, proposal: &RowId) -> Result<VoteReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let scan = Scan::shared(dir).await?;
    let ProposalRows { seed, counted } = proposal_rows(dir, room, &scan, proposal).await?;
    let cr = seats::concluded_room_with(dir, room, seed).await?;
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
    let refused = matches!(&keep, KOutcome::Landed(w) if w == "refused");
    Ok(VoteReading {
        vote: Vote::read(&keep, &against),
        contested,
        refused,
        opened,
        reporter: flag.signer.clone(),
        proposal: *proposal,
        ballots: counted,
    })
}

/// **WHAT A REPORT RAISED IN THE ROOM IS** at `now_ms` (CC 4.5.13, the
/// protective default): the Kernel's `moderation::report_state` over the
/// readings the crate's lanes give it: the window opened at the instant this
/// node first held the proposal; the members' count ([`members_vote`]); and
/// the members' lift of `lifted_act` (a duty holder's lone act on the item,
/// [`act_standing`]) when the caller names one. Removed means the window
/// closed with no keep-decision and no vote carried: no notice is signed, and
/// [`members_action_tombstone`] writes the bytes plane's mark.
///
/// What the duty holders did to the ITEM is read with it (v63.7.0): while a
/// moderator's withhold on it stands the report is `Gated`, a withhold or a
/// takedown the members lifted leaves it `Gated`, and a takedown notice in
/// force is `TakenDown`. A withhold also ANSWERS the report, for good: "The
/// community fallback fires only on genuine absence". Once its signer takes it
/// back the report reads `Keep`, never `Removed` for want of votes. A
/// moderator's `for` ballot resolves the window and is counted.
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
    let mut acts = acts_on_item_of(dir, room, proposal, now_ms).await?;
    if let Some(a) = lifted_act {
        acts.lifted |= act_standing(dir, room, a, now_ms).await?.standing == Standing::Lifted;
    }
    state_with(&vote_of(dir, room, proposal).await?, &acts, now_ms)
}

/// What the duty holders did to one item, as this node reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ItemActs {
    /// A moderator's withhold on it stands.
    withhold: bool,
    /// The members lifted a withhold or a takedown of it.
    lifted: bool,
    /// A takedown notice on it is in force.
    taken_down: bool,
    /// The members' reports a moderator's withhold answered: every report,
    /// unless the withhold's end is in the report's past (it was raised anew),
    /// or the report's window had landed in the withhold's past. No date is read.
    answered: BTreeSet<RowId>,
}

/// [`ItemActs`] of the item `proposal` reports. A report that names no item
/// has none.
async fn acts_on_item_of<D>(
    dir: &D,
    room: &GroupId32,
    proposal: &RowId,
    now_ms: i64,
) -> Result<ItemActs, AskError>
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
            let read = content_class_flags(dir, room, &item).await?;
            acts_on_item(dir, room, &item, &read, now_ms).await
        }
        None => Ok(ItemActs::default()),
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

/// v63.7.0 (CC 4.5.13) — **the withdrawals by which moderators ended their
/// withholds of `item`**, as this node holds them: what a new report of it names
/// ([`Flag::after`]). Without them it is read as one the old withhold answered.
///
/// # Errors
/// As [`content_class_flags`].
pub async fn withholds_ended<D>(
    dir: &D,
    room: &GroupId32,
    item: &RowId,
) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let read = content_class_flags(dir, room, item).await?;
    let mut out: Vec<RowId> = read
        .flags
        .iter()
        .filter(|f| f.by_moderator)
        .flat_map(|f| f.retractions.iter().copied())
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// [`ItemActs`] of `item`, `read` being the flags on it.
async fn acts_on_item<D>(
    dir: &D,
    room: &GroupId32,
    item: &RowId,
    read: &ItemFlags,
    now_ms: i64,
) -> Result<ItemActs, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::present::k5::moderation::{item_state, Item};
    let mut acts = ItemActs::default();
    // Which flags are withholds, and which their signer took back, is the
    // Kernel's; the members' lift is read by its window on this node.
    if let Some(any) = read.flags.iter().find(|f| f.by_moderator) {
        let mut seed: BTreeSet<RowId> = BTreeSet::new();
        for f in &read.flags {
            seed.insert(f.flag);
            seed.extend(f.retractions.iter().copied());
        }
        let cr = seats::concluded_room_with(dir, room, seed.into_iter().collect()).await?;
        let ask = Viewing {
            keys: cr.keys_of(),
            pres: cr.presented(),
            seed: &[],
            item,
            // No reader is asked about: no consent is read here.
            viewer: &any.signer,
        };
        let state = ask.read(|c, spec, law, same| {
            item_state(c, law, spec, same, item, None, Vote::None, "reported")
        });
        let shown = state.item == Item::Shown;
        let party = |r: &PRow| r.author.clone().unwrap_or_else(|| r.signer.clone());
        let landing = family_id(seats::P_WINDOW);
        acts.answered = ask.read(|c, _, _, same| {
            let past = |of: &RowId, x: usize| {
                c.g.idx(of)
                    .is_some_and(|q| c.concluded(q) && c.g.in_past(q, x))
            };
            let answers = |f: &FlagReading, report: usize| {
                let Some(w) = c.g.idx(&f.flag) else {
                    return false;
                };
                let by = party(c.g.row(w));
                let ended = f.retractions.iter().any(|e| {
                    past(e, report) && c.g.idx(e).is_some_and(|e| same(&party(c.g.row(e)), &by))
                });
                let landed = c.cs().iter().any(|&q| {
                    let l = c.g.row(q);
                    l.family == landing
                        && c.g.in_past(q, w)
                        && l.refs
                            .iter()
                            .any(|n| n.role == ROLE_TARGET && n.row == c.g.row(report).id)
                });
                !ended && !landed
            };
            read.flags
                .iter()
                .filter(|r| r.class == "reported" && !r.by_moderator)
                .filter(|r| {
                    c.g.idx(&r.flag)
                        .is_some_and(|x| read.flags.iter().any(|f| f.by_moderator && answers(f, x)))
                })
                .map(|r| r.flag)
                .collect()
        });
        acts.withhold = !standing_withholds(dir, room, state.flags, now_ms)
            .await?
            .is_empty();
        acts.lifted = !shown && !acts.withhold;
    }
    let fam = family_id(seats::P_TAKEDOWN);
    let scan = Scan::shared(dir).await?;
    let notices = rows::drop_unproven(
        dir,
        scan.naming(item)
            .into_iter()
            .filter(|i| scan.rows.get(i).is_some_and(|r| r.family == fam)),
    )
    .await?;
    for notice in notices {
        let r = seats::takedown_reading(dir, &notice).await?;
        if r.of != Some(*item) || !r.concluded {
            continue;
        }
        let lifted = act_standing(dir, room, &notice, now_ms).await?.standing == Standing::Lifted;
        acts.lifted |= lifted;
        acts.taken_down |= r.in_force && !lifted;
    }
    Ok(acts)
}

/// The withholds of `flags` the members have not lifted: the window of a lift
/// opens at the instant this node first held the flag, which the Kernel's row
/// reading does not see.
async fn standing_withholds<D>(
    dir: &D,
    room: &GroupId32,
    flags: Vec<Withhold>,
    now_ms: i64,
) -> Result<Vec<Withhold>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut stands = Vec::new();
    for f in flags {
        if act_standing(dir, room, &f.id, now_ms).await?.standing != Standing::Lifted {
            stands.push(f);
        }
    }
    Ok(stands)
}

/// The Kernel's `moderation::report_state` over a vote and the acts on the item.
fn state_with(read: &VoteReading, acts: &ItemActs, now_ms: i64) -> Result<ReportState, AskError> {
    let spec = policy_window(FAMILY_ACTION)?;
    let answered = acts.answered.contains(&read.proposal);
    // A contested count changes nothing, past the close too (CC 4.5.13): the
    // Kernel keeps such a report open.
    Ok(kreport_state(
        &spec,
        &Readings {
            opened: read.opened,
            // A withhold answered it: its votes are not tallied (CC 4.5.13).
            keep: answered,
            withhold: acts.withhold,
            lifted: acts.lifted,
            taken_down: acts.taken_down,
            vote: if answered { Vote::None } else { read.vote },
        },
        now_ms,
    ))
}

/// **The state a members' action is deleted on**: [`report_state`], and
/// `Removed` only where no ballot is held without a concluded
/// `window:refused` landing: "no vote carried" is not known until a member's
/// landing states it (the Kernel's window reading, `window::outcome`). Where
/// ballots are held and none concludes, the answer is `Open`. The tombstone
/// ([`members_action_tombstone`]) and the delete both ask this one reading.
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
    let acts = acts_on_item_of(dir, room, proposal, now_ms).await?;
    removed_with(&vote_of(dir, room, proposal).await?, &acts, now_ms)
}

/// [`members_report_removed`] over a vote and the acts on the item.
fn removed_with(read: &VoteReading, acts: &ItemActs, now_ms: i64) -> Result<ReportState, AskError> {
    let state = state_with(read, acts, now_ms)?;
    if state == ReportState::Removed && read.ballots > 0 && !read.refused {
        return Ok(ReportState::Open);
    }
    Ok(state)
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
/// A report is open while [`members_report_removed`] reads it open. One with
/// ballots stays open past `closes_at_ms` until a member's landing counts them;
/// one with none is removed by itself there and leaves the list. A moderator's
/// own `reported` row is a withhold and opens no window, so it is not listed.
/// Nor is a report a duty holder answered: the item is taken down, or a
/// moderator withheld it (whether or not the withhold still stands).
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
        let here = placement_of(&r).and_then(|(_, g)| seats::group_id32(&g)) == Some(*room);
        if !here || dimension_leaf(&r, 1).as_deref() != Some("reported") {
            continue;
        }
        // A report its reporter took back opens no window any more.
        match super::withdrawals::withdrawn_held(dir, &r).await? {
            Ok(None) => {}
            Ok(Some(_)) => continue,
            Err(_) => {
                out.waiting.push((report, Vec::new()));
                continue;
            }
        }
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
    let mut acts = ItemActs::default();
    if let Some(item) = &item {
        let read = content_class_flags(dir, room, item).await?;
        match read.flags.iter().find(|f| f.flag == *report) {
            Some(f) if f.by_moderator => return Ok(None),
            Some(_) => {}
            None => {
                return Err(AskError::Waiting {
                    lacks: vec![*report],
                    not_presentable: Vec::new(),
                })
            }
        }
        acts = acts_on_item(dir, room, item, &read, now_ms).await?;
    }
    let v = vote_of(dir, room, report).await?;
    if removed_with(&v, &acts, now_ms)? != ReportState::Open {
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
/// no keep-decision and no vote carried), the CC 2.3 tombstones on the bytes plane
/// for the item it reports, naming the report's row id where a notice id stands,
/// basis [`MEMBERS_ACTION_BASIS`] (withheld at once, settling after 30 days).
///
/// v63.9.0 (CC 4.5.13, CC 4.5.3): they are read off the item, which used to be the
/// caller's to state. A reported FILE's bytes are taken down in every row of `room`
/// that commits to them, and in no other room's; its name, and a message's words, are
/// the item's alone ([`crate::ask::takedown::content_marks`]).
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
            what: "members' action: the report is not removed (a keep-decision or a vote carried, its window is open, or ballots are held with no concluded landing)",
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
            let file = seats::file_digest_of(&r);
            crate::ask::takedown::content_marks(dir, &notice_id, &r, file.as_ref()).await?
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
/// `ask::seats` answer). Replaces v61's `Engine::resolve_quarantine` fold.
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
    Ok(cr.ask(|c, spec, law| kseat::act_in_force(c, law, spec, act, None)))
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
    let flag_ids: Vec<RowId> = rows::drop_unproven(
        dir,
        scan.naming(item)
            .into_iter()
            .filter(|i| scan.rows.get(i).is_some_and(|r| r.family == fam)),
    )
    .await?;
    // A flag whose past is not all held stays in the read only where its
    // signer holds `moderate` at the head it names and is on the roster (the
    // Kernel's `seat::members_in`, over the heads themselves); any other such
    // flag is left out and listed in `waiting`, a head that cannot be read
    // included: the flag is listed, and the read is not held up by it.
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
            let heads = heads_of(dir, &f).await?;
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
    // held stays only where its signer is a member or a moderator at the
    // flag's head and is on the roster.
    let recon_fam = family_id("reconsideration:{grounds}");
    let ballot_fam = family_id("ballot:moderation_action");
    let mut answers: Vec<(RowId, RowId)> = Vec::new();
    for f in &flag_ids {
        for i in rows::drop_unproven(dir, scan.naming(f)).await? {
            let Some(r) = scan.rows.get(&i) else { continue };
            let wanted = r.family == recon_fam || r.family == ballot_fam || {
                matches!(
                    rows::load_row(dir, &i).await?,
                    rows::Loaded::Row(p) if p.row_type == attestation_type::WITHDRAWS
                        || p.row_type == attestation_type::RECANTS
                )
            };
            if wanted {
                answers.push((*f, i));
            }
        }
    }
    let asked: BTreeSet<RowId> = answers.iter().map(|(_, i)| *i).collect();
    let mut answer_counting = BTreeMap::new();
    for (f, i) in &answers {
        let heads = heads_of(dir, f).await?;
        if let Some(st) = counting.at(&heads, &both).await {
            answer_counting.insert(*i, st.present.clone());
        }
    }
    let answer_waits = seats::waits_among(dir, &asked, &answer_counting).await?;
    let incomplete: BTreeSet<RowId> = answer_waits.keys().copied().collect();
    let mut answer_ids: Vec<RowId> = Vec::new();
    let mut left_answers: Vec<RowId> = Vec::new();
    for (f, i) in answers {
        let stays = if incomplete.contains(&i) {
            let heads = heads_of(dir, &f).await?;
            match (counting.at(&heads, &both).await, signer_of(dir, &i).await?) {
                (Some(st), Some(signer)) => st.present.contains(&signer),
                _ => false,
            }
        } else {
            true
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
    let cr = seats::concluded_room_with(dir, room, seed).await?;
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
        let by_moderator = !heads.is_empty()
            && cr.ask(|c, spec, law| {
                let Some(x) = c.g.idx(&r.id) else {
                    return false;
                };
                let anc: Vec<usize> = c
                    .cs()
                    .iter()
                    .copied()
                    .filter(|&q| c.g.in_past(q, x))
                    .collect();
                let p = Past::new(&c.g, x, &anc);
                let holders = kseat::members_at(&p, law, spec, &room_obj, &heads, DUTY_MODERATE);
                // The seats are persons: a device flags for the person its
                // voice proves.
                holders.contains(&r.signer)
                    || r.author.as_ref().is_some_and(|a| holders.contains(a))
            });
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
/// not all held); [`AskError::Undecided`] when the row is not a lone act of a
/// duty holder, names no head, or its first-held instant is not known;
/// otherwise as [`seats::concluded_room_with`].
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
    // that has left stays as the Kernel counts it.
    let act_heads = heads_of(dir, act).await?;
    let mut standing = if act_heads.is_empty() {
        None
    } else {
        CountingCache::new(dir, room)
            .at(&act_heads, &["member".to_owned()])
            .await
    };
    if let (Some(st), Some(author)) = (standing.as_mut(), signer_of(dir, act).await?) {
        st.seated.remove(&author);
        st.present = st.seated.clone();
    }
    let asked: BTreeSet<RowId> = objection_ids.iter().copied().collect();
    let waits = seats::waits_among(dir, &asked, &counted_by(&asked, &standing)).await?;
    let incomplete: BTreeSet<RowId> = waits.keys().copied().collect();
    let (objection_ids, _) = keep_counting(dir, &standing, &incomplete, objection_ids).await?;
    wait_for_kept(&waits, &objection_ids)?;
    let mut seed = vec![*act];
    seed.extend(objection_ids.iter().copied());
    let cr = seats::concluded_room_with(dir, room, seed).await?;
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
        });
    }
    // An objection whose first-held instant is unknown is not handed over:
    // the Kernel would read it as held in time.
    let objections: Vec<Objection<Key, i64>> = readings
        .iter()
        .filter_map(|o| {
            Some(Objection {
                by: o.member.clone(),
                signed: o.signed_ms,
                first_held: o.first_held_ms?,
            })
        })
        .collect();
    let window = policy_window(FAMILY_OVERTURN)?;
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
    Ok(ActStanding {
        act: *act,
        author,
        in_force,
        standing: match lift {
            _ if no_lift => Standing::NoLift,
            LiftStanding::Lifted => Standing::Lifted,
            LiftStanding::Stands { open: true } => Standing::Stands,
            LiftStanding::Stands { open: false } => Standing::WindowClosed,
        },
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
    let state = kreport_state(
        &spec,
        &Readings {
            opened: None,
            keep: false,
            withhold: false,
            lifted: true,
            taken_down: false,
            vote: Vote::None,
        },
        now_ms,
    );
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
/// outcome is read here too ([`members_report_removed`]).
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
    let fam = family_id(P_CONTENT_CLASS);
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let flagged = scan
            .naming(item)
            .into_iter()
            .any(|i| scan.rows.get(&i).is_some_and(|r| r.family == fam));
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
    use crate::present::k5::moderation::{item_held_for, item_state, Item};
    let read = content_class_flags(dir, room, item).await?;
    // The members' window over each report: a vote against gates the item; a
    // report that closed undefended removed it, and no consent opens that.
    let mut vote = Vote::None;
    let reports: Vec<RowId> = read
        .flags
        .iter()
        .filter(|f| f.class == "reported" && !f.by_moderator)
        .map(|f| f.flag)
        .collect();
    let acts = if reports.is_empty() {
        ItemActs::default()
    } else {
        acts_on_item(dir, room, item, &read, now_ms).await?
    };
    for report in &reports {
        let v = vote_of(dir, room, report).await?;
        if !v.contested && v.vote == Vote::Against && !acts.answered.contains(report) {
            vote = Vote::Against;
        }
        if matches!(
            removed_with(&v, &acts, now_ms)?,
            ReportState::Removed | ReportState::TakenDown
        ) {
            return Ok(PageItem::Held {
                flags: Vec::new(),
                classes: Vec::new(),
            });
        }
    }
    let mut seed: BTreeSet<RowId> = consent_seed(dir, item, viewer).await?.into_iter().collect();
    let consents: Vec<RowId> = seed.iter().copied().collect();
    for f in &read.flags {
        seed.insert(f.flag);
        seed.extend(f.retractions.iter().copied());
    }
    let cr = seats::concluded_room_with(dir, room, seed.into_iter().collect()).await?;
    let pres = placed_beside(cr.presented(), item)?;
    let ask = Viewing {
        keys: cr.keys_of(),
        pres: &pres,
        seed: &consents,
        item,
        viewer,
    };
    let mut state =
        ask.read(|c, spec, law, same| item_state(c, law, spec, same, item, None, vote, "reported"));
    // The members' lift of a withhold: its window opens at the instant this
    // node first held the flag, which the Kernel's row reading does not see.
    let stands = standing_withholds(dir, room, state.flags, now_ms).await?;
    if stands.is_empty() && state.item == Item::Held {
        state.item = Item::Gated;
    }
    state.flags = stands;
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
    let cr = seats::concluded_room_with(dir, room, seed.clone()).await?;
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
    let ProposalRows { seed, .. } = proposal_rows(dir, room, &scan, proposal).await?;
    let cr = seats::concluded_room_with(dir, room, seed).await?;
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
    let spec = policy_window(FAMILY_ACTION)?;
    let ready = held.asserted_at_ms + spec.secs;
    if now_ms < ready {
        return Ok(WindowStep::Waiting { ready_at_ms: ready });
    }
    let held_id = held.id;
    let pres = with_window_facts(cr.presented(), false);
    let tables = moderation_tables(&spec);
    // The answers the Kernel counts: concluded ballots less a ballot its own
    // signer withdrew.
    let counted: Vec<RowId> = pres.read_windows(&tables, |c, _| {
        let all: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
        let answers: Vec<&PRow> = all
            .iter()
            .copied()
            .filter(|r| r.win.kind == Some(KWinKind::Answer) && r.seat.of_row == Some(*proposal))
            .collect();
        kwindow::unwithdrawn(answers, &all, &kwindow::ballot_words(&spec), |r| {
            r.win.says.as_deref()
        })
        .into_iter()
        .map(|r| r.id)
        .collect()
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
