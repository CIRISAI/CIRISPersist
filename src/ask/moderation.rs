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
//! Kernel's ([`members_action_carried`], Waiting until Kernel 0.6.11).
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

use std::collections::BTreeSet;

use super::produce::{config_set, ClaimScope, ConfigSet, GroupKind, Pen, RoomVoice};
use super::rows::Scan;
use super::seats::{self, AskError, GroupId32};
use crate::federation::edition2::emit::{
    draft_row, family_of_dimension, produce_error, sorted_map, Draft,
};
use crate::federation::edition2::names::RowId;
use crate::federation::types::attestation_type;
use crate::federation::{Error, FederationDirectory};
use crate::present::k5::layers::Past;
use crate::present::k5::seat::{self as kseat, Obj};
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

    fn refs(&self, target: Option<&Digest32>, cites: Option<&Digest32>) -> Value {
        let mut m: Vec<(Value, Value)> = vec![(t("head"), row_ref(self.head))];
        if let Some(x) = target {
            m.push((t("target"), row_ref(x)));
        }
        let mut also: Vec<(Value, Value)> = Vec::new();
        if let Some(c) = cites {
            also.push((t("cites"), set_of(&[*c])));
        }
        if let RoomVoice::Private(h) = self.voice {
            also.push((t("voice"), set_of(&[*h])));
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
    m.push((t("refs"), act.refs(None, None)));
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
///
/// # Errors
/// As [`quarantine_withhold`].
pub fn quarantine_release(
    pen: &Pen,
    act: &RoomAct<'_>,
    key: &str,
    withhold: &Digest32,
) -> Result<Draft, Error> {
    if key.is_empty() {
        return Err(bad("quarantine: no key"));
    }
    let dimension = "quarantine:release:v1";
    let mut m = act.members(pen, dimension);
    m.push((t("refs"), act.refs(Some(withhold), None)));
    finish(
        pen,
        key,
        attestation_type::SUPERSEDES,
        &family_of(dimension)?,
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
    m.push((t("refs"), act.refs(None, None)));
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
    m.push((t("refs"), act.refs(None, Some(flag.item))));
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
    if let RoomVoice::Private(h) = act.voice {
        refs.push((t("also"), sorted_map(vec![(t("voice"), set_of(&[*h]))])));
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

/// **A VIEWER'S CHOICE TO SEE A FLAGGED ITEM** (Kernel K27, CC C32): a
/// `consent:state:granted:v1` row (`scores`, CDDL `consent-leaf`) authored by
/// the viewer about itself (`sub`, the subject of the stance), `scope`
/// `["view"]`, at `cohort_scope` self, naming the item (the stance's target)
/// under `refs.also.cites`, the role the flag names it by. The crate folds a
/// viewer's stance rows on one item by `consent_state::stance_fold` (Kernel
/// 0.6.10); it passes no age gate. A viewer takes it back with a
/// `consent:state:revoked` row or a `withdraws`.
///
/// # Errors
/// `edition2_payload_invalid` for a row persist's own payload check refuses.
pub fn reveal(pen: &Pen, item: &Digest32, asserted_at_ms: u64) -> Result<Draft, Error> {
    let dimension = "consent:state:granted:v1";
    let m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(dimension)),
        (t("scope"), Value::Array(vec![t("view")])),
        (t("cohort_scope"), t("self")),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
        (
            t("refs"),
            sorted_map(vec![(
                t("also"),
                sorted_map(vec![(t("cites"), set_of(&[*item]))]),
            )]),
        ),
    ];
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &family_of(dimension)?,
        m,
        "reveal",
    )
}

// ---------------------------------------------------------------------------
// The node's refused peers: `config:admission` (CC 3.1.9 / 3.4.5)
// ---------------------------------------------------------------------------

/// The config key of a node's refused peers: the row is `config:admission:v1`.
pub const ADMISSION_CONFIG_KEY: &str = "admission";

/// The `body` member listing the refused peers.
const REFUSED_PEERS: &str = "refused_peers";

/// A node's refused peers as one `config:admission:v1` row states them (the
/// inputs of [`peer_refusal`], [`peer_refusal_update`], [`peer_readmission`]).
#[derive(Clone, Copy, Debug)]
pub struct PeerRefusal<'a> {
    /// The node the configuration is for (`sub`).
    pub node: &'a str,
    /// The refused peers' identity references (`body.refused_peers`, a set).
    pub refused: &'a BTreeSet<String>,
    /// `refs.head`: on the node's OWNER's row, the owner binding it stands
    /// on (else `act_names_no_head`); `None` on the node's own row.
    pub head: Option<&'a Digest32>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

fn refusal_row(pen: &Pen, r: &PeerRefusal<'_>, replaces: Option<&[u8]>) -> Result<Draft, Error> {
    if r.refused.iter().any(String::is_empty) {
        return Err(bad("peer_refusal: an empty identity reference"));
    }
    let value = sorted_map(vec![(
        t(REFUSED_PEERS),
        Value::Array(r.refused.iter().map(|p| t(p)).collect()),
    )]);
    config_set(
        pen,
        &ConfigSet {
            node: r.node,
            key: ADMISSION_CONFIG_KEY,
            value: &value,
            scope: ClaimScope::SelfCollective,
            head: r.head,
            replaces,
            asserted_at_ms: r.asserted_at_ms,
        },
    )
}

/// **REFUSE PEERS** (0.5 `/v1/admin/refuse-writes`; CC's ruling on
/// CIRISServer#914): the node's own configuration, a `config:admission:v1`
/// row ([`config_set`], the one config producer) about the node, authored by
/// the node or its owner, placed at `self`, `body.refused_peers` the set. A
/// peer refusal is not a `revocation:*` row. Which of the node's and its
/// owner's rows is in force is the slot rule's
/// ([`live_config`](super::claims::live_config)), read by [`refused_peers`].
///
/// # Errors
/// As [`config_set`]; `InvalidArgument` for an empty identity reference.
pub fn peer_refusal(pen: &Pen, r: &PeerRefusal<'_>) -> Result<Draft, Error> {
    refusal_row(pen, r, None)
}

/// **CHANGE THE REFUSED PEERS**: a `supersedes` of the signer's own earlier
/// `config:admission:v1` row (`replaces`, its statement) stating the whole
/// new set.
///
/// # Errors
/// As [`peer_refusal`]; `InvalidArgument` for a `replaces` that is not the
/// signer's own row of this node and key.
pub fn peer_refusal_update(
    pen: &Pen,
    r: &PeerRefusal<'_>,
    replaces: &[u8],
) -> Result<Draft, Error> {
    refusal_row(pen, r, Some(replaces))
}

/// **RE-ADMIT A PEER** (0.5 `/v1/admin/accept-writes`): a superseding
/// `config:admission:v1` row stating `r.refused` without `peer`.
///
/// # Errors
/// As [`peer_refusal_update`]; `InvalidArgument` when `peer` is not in the
/// set.
pub fn peer_readmission(
    pen: &Pen,
    r: &PeerRefusal<'_>,
    peer: &str,
    replaces: &[u8],
) -> Result<Draft, Error> {
    let mut rest = r.refused.clone();
    if !rest.remove(peer) {
        return Err(bad("peer_readmission: the peer is not refused"));
    }
    refusal_row(
        pen,
        &PeerRefusal {
            refused: &rest,
            ..*r
        },
        Some(replaces),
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

/// **DID THE MEMBERS' VOTE CARRY** on a `content_class:reported` proposal in
/// `room`? The count is Kernel 0.6.11's window reading (K26: the window, the
/// ballots naming the proposal in `refs.answers`, the moderator's signature
/// inside it, its signer's withdrawal). Until the pin reaches 0.6.11 this
/// answers [`AskError::Waiting`]: persist does not count.
///
/// # Errors
/// [`AskError::Waiting`] (no reading yet; `lacks` is empty: nothing a peer
/// could send would answer it).
pub async fn members_action_carried<D>(
    dir: &D,
    room: &GroupId32,
    proposal: &RowId,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // NEEDS FROM KERNEL 0.6.11: the window reading. Swap this body for it.
    let _ = (dir, room, proposal);
    Err(AskError::Waiting {
        lacks: Vec::new(),
        not_presentable: Vec::new(),
    })
}

/// What [`members_action_tombstone`] wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembersTombstone {
    /// The tombstone's notice id: the proposal's row id (hex).
    pub notice_id: String,
    /// The bytes-plane record: the content digest (hex).
    pub content_sha256: String,
    /// `true` when this call wrote the tombstone (`false`: already held).
    pub tombstoned: bool,
    /// When the 30-day window ends and `purge_finalize` may delete the bytes.
    pub settles_at: chrono::DateTime<chrono::Utc>,
}

/// **TOMBSTONE A CARRIED MEMBERS' VOTE** (CC 4.5.13; CC's ruling): when the
/// vote on `proposal` carried ([`members_action_carried`]), the CC 2.3
/// tombstone on the bytes plane for `content_sha256` (the flagged item's
/// bytes), naming the proposal's row id where a notice id stands, basis
/// [`MEMBERS_ACTION_BASIS`] (withheld at once, settling after 30 days). Every
/// node computing the count writes the same tombstone (the header is keyed
/// by the proposal id, so a re-run writes nothing). No claimant and no
/// notice JCS: the vote is counted, not authored. A vote not (yet) counted
/// writes nothing.
///
/// # Errors
/// [`AskError::Waiting`] while the count has no reading;
/// [`AskError::Undecided`] when the vote did not carry; `InvalidArgument`
/// (as a directory error) for a digest that is not 64 lowercase hex; the
/// store door's errors.
pub async fn members_action_tombstone<D>(
    dir: &D,
    room: &GroupId32,
    proposal: &RowId,
    content_sha256: &str,
    executed_by: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<MembersTombstone, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::federation::steward_purge::{
        origin, selection_digest, PurgeExecution, PurgePlane, PurgeTombstone,
    };
    if content_sha256.len() != 64
        || !content_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad("members_action_tombstone: the digest is 64 lowercase hex").into());
    }
    if !members_action_carried(dir, room, proposal).await? {
        return Err(AskError::Undecided {
            what: "members' action: the vote did not carry",
        });
    }
    let days = crate::federation::takedown_tombstone::COUNTER_NOTICE_BASES
        .iter()
        .find(|(b, _)| *b == MEMBERS_ACTION_BASIS)
        .map_or(30, |(_, d)| *d);
    let notice_id = hex::encode(proposal.0);
    let record_id = format!("{}:{content_sha256}", PurgePlane::Blob.as_str());
    let put = dir
        .purge_put_execution(
            &PurgeExecution {
                notice_id: notice_id.clone(),
                selection_digest: selection_digest(&[record_id.as_str()]),
                claimant_key_id: String::new(),
                legal_basis: MEMBERS_ACTION_BASIS.to_owned(),
                record_count: 1,
                notice_jcs: String::new(),
                cosignatures_json: "[]".to_owned(),
                executed_by: executed_by.to_owned(),
                origin: origin::LOCAL.to_owned(),
                executed_at: now,
                admitted_at: now,
                finalized_at: None,
            },
            &[PurgeTombstone {
                notice_id: notice_id.clone(),
                ordinal: 0,
                plane: PurgePlane::Blob,
                record_ref: content_sha256.to_owned(),
                derived_from: None,
            }],
        )
        .await?;
    Ok(MembersTombstone {
        notice_id,
        content_sha256: content_sha256.to_owned(),
        tombstoned: put.tombstones_inserted.first().copied().unwrap_or(false),
        settles_at: now + chrono::Duration::days(days),
    })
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
    /// Flags naming the item whose past is not all held: not read yet.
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
    let scan = Scan::of(dir).await?;
    let fam = family_id(P_CONTENT_CLASS);
    let flag_ids: Vec<RowId> = scan
        .naming(item)
        .into_iter()
        .filter(|i| scan.rows.get(i).is_some_and(|r| r.family == fam))
        .collect();
    // Rows that answer a flag: retractions (`refs.target`) and
    // reconsiderations naming it.
    let mut answer_ids: Vec<RowId> = Vec::new();
    for f in &flag_ids {
        answer_ids.extend(scan.naming(f));
    }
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
        // the item in its past is not a flag on it).
        if !r
            .refs
            .iter()
            .any(|n| n.role == ROLE_CITES && n.row == *item)
        {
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
                kseat::members_at(&p, law, spec, &room_obj, &heads, DUTY_MODERATE)
                    .contains(&r.signer)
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
        .collect();
    Ok(out)
}
