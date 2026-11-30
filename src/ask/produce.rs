//! Producing: the rows of the mesh that persist builds and a person's key
//! signs. Lane MAKE.
//!
//! THE SPLIT (the project owner's ruling, `FSD/v62_release/CALLER_DUTIES.md`,
//! "WHO OWNS WHAT ON v62"). Persist owns the PRODUCERS: it builds the row a
//! caller asks for and returns a [`Draft`]. The signing key of a person is
//! not here: the caller has THAT person's key sign
//! [`Draft::sig_structure`] (software, a TPM, a hardware token, a phone),
//! calls [`Draft::assemble`] over the signature, and submits the statement
//! to the door. Persist does no crypto for content: a chat message arrives
//! ALREADY SEALED from the transport.
//!
//! WHAT IS NOT HERE. No rule decision. Where a payload needs an answer of the
//! rule crate (`ciris-kernel`: the roster head a row is counted over, the
//! proposal being answered, the member's newest content rows held good) the
//! function takes it as an ARGUMENT and its doc names the answer that
//! supplies it. Nothing is read from a store.
//!
//! ONE ENCODER. Every draft goes through [`draft_row`] (the one COSE header
//! and payload encoder, the same one `Engine::statement_draft` ends in), and
//! the payloads are built with the same deterministic map as
//! [`payload_from_envelope`](crate::federation::edition2::emit::payload_from_envelope).
//!
//! THE SCHEMA IS THE AUTHORITY: the member names and the `refs` roles are
//! those of the Constitution's `family_payloads_v2.cddl` and
//! `signed_object_v2.cddl` at `v1.0-rc23-pre2`. Where it has no table
//! (resignation; a chat content row) the doc of the function says so and
//! says what the shape rests on.

use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{row_ref, Digest32};

use crate::federation::edition2::emit::{
    draft_row, family_of_dimension, family_of_statement, produce_error, sorted_map, Draft,
};
use crate::federation::edition2::group_id::derive_group_id;
use crate::federation::edition2::liveness::statement_parts;
use crate::federation::edition2::names::RowId;
use crate::federation::types::attestation_type;
use crate::federation::Error;

/// The pen a draft is made for: the signer's key id (`kid`, header label 4:
/// the RFC 9679 thumbprint of the key that will sign) and identity reference
/// (`iss`, the person's stable identity, its genesis key's thumbprint URI).
/// They are equal in form for a person who has never rotated; after a
/// rotation `kid` is the current key's and `iss` stays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pen {
    /// The thumbprint of the key that signs.
    pub kid: Digest32,
    /// The signer's identity reference.
    pub iss: String,
}

/// Which record a group is: a family's or a community's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKind {
    /// A family.
    Family,
    /// A community.
    Community,
}

impl GroupKind {
    /// The `group_kind` member's text and the placement members a row of this
    /// group states: `cohort_scope` and the member that names the room
    /// (`community_id` or `family_id`).
    fn parts(self) -> (&'static str, &'static str, &'static str) {
        match self {
            GroupKind::Family => ("family", "family", "family_id"),
            GroupKind::Community => ("community", "community", "community_id"),
        }
    }
}

/// The privacy of the room a row is for, and the voice head a private room's
/// row names. REQUIRED on every producer that makes a room row: a private
/// room's row names exactly one voice head in `refs.also.voice`; a public
/// room's names none (Constitution, 2026-11-30). The caller says which and
/// supplies the head (the rule crate's answer); nothing is looked up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomVoice<'a> {
    /// A public (identity) room: the row carries no voice head.
    Public,
    /// A private room, the row signed by a room key: the signer's voice-roster
    /// head.
    Private(&'a Digest32),
}

impl RoomVoice<'_> {
    fn value(&self) -> Option<Value> {
        match self {
            RoomVoice::Public => None,
            RoomVoice::Private(h) => Some(set_of(&[**h])),
        }
    }
}

/// A founder of a room as its first roster version lists them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Founder {
    /// The founder's identity reference (a person, never an occurrence).
    pub key: String,
    /// The founder's role (`founder` or `member`), absent where the record
    /// gives none.
    pub role: Option<String>,
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn set_of(ids: &[Digest32]) -> Value {
    let mut v: Vec<Value> = ids.iter().map(row_ref).collect();
    v.sort_by_key(cde::encode);
    v.dedup();
    Value::Array(v)
}

/// The `refs` map of a row, from the roles it names. Absent roles are left
/// out; an empty `refs` is refused by the schema, so the caller never calls
/// this with nothing.
#[derive(Default)]
struct Refs<'a> {
    head: Option<&'a Digest32>,
    prev: Option<&'a Digest32>,
    further_prev: &'a [Digest32],
    answers: Option<&'a Digest32>,
    target: Option<&'a Digest32>,
    trusted_through: &'a [Digest32],
    voice: Option<Value>,
}

impl Refs<'_> {
    fn value(&self) -> Value {
        let mut m: Vec<(Value, Value)> = Vec::new();
        if let Some(h) = self.head {
            m.push((t("head"), row_ref(h)));
        }
        if let Some(p) = self.prev {
            m.push((t("prev"), row_ref(p)));
        }
        if !self.further_prev.is_empty() {
            m.push((t("further_prev"), set_of(self.further_prev)));
        }
        if let Some(a) = self.answers {
            m.push((t("answers"), row_ref(a)));
        }
        if let Some(x) = self.target {
            m.push((t("target"), row_ref(x)));
        }
        if !self.trusted_through.is_empty() {
            m.push((t("trusted_through"), set_of(self.trusted_through)));
        }
        if let Some(v) = &self.voice {
            m.push((t("also"), sorted_map(vec![(t("voice"), v.clone())])));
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
) -> Result<Draft, Error> {
    draft_row(
        &pen.kid,
        &pen.iss,
        sub,
        row_type,
        family,
        &sorted_map(members),
    )
    .map_err(|e| produce_error("produce", e))
}

fn stage_family(dimension: &str) -> Result<String, Error> {
    family_of_dimension(dimension).ok_or_else(|| {
        Error::InvalidArgument(format!(
            "edition2_payload_invalid: the dimension {dimension:?} resolves to no registered family"
        ))
    })
}

/// A membership-ceremony row's members that every stage states: the group,
/// its kind, the dimension, `asserted_at` and the placement (`cohort_scope`
/// and the room's name, `community_id` or `family_id`).
fn stage_members(
    kind: GroupKind,
    group: &str,
    dimension: &str,
    asserted_at_ms: u64,
) -> Vec<(Value, Value)> {
    let (kind_text, scope, room_member) = kind.parts();
    vec![
        (t("group_kind"), t(kind_text)),
        (t("group"), t(group)),
        (t("dimension"), t(dimension)),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
        (t("cohort_scope"), t(scope)),
        (t(room_member), t(group)),
    ]
}

/// What a room's founding states (the inputs of [`found_room`]).
#[derive(Clone, Copy, Debug)]
pub struct Founding<'a> {
    /// The group's kind.
    pub kind: GroupKind,
    /// The human-readable name (not unique).
    pub name: &'a str,
    /// The founders, as the first roster version lists them.
    pub founders: &'a [Founder],
    /// A duty name to the founders who hold it at founding.
    pub duty_holders: &'a [(&'a str, &'a [&'a str])],
    /// One word of the closed vocabulary of CC 3.3.4.
    pub consensus_protocol: &'a str,
    /// The founding instant, POSIX milliseconds.
    pub founded_at_ms: u64,
    /// 32 fresh random bytes the group id covers.
    pub nonce: &'a [u8; 32],
    /// `Some("private")` or `Some("public")`: the top-level `membership`
    /// member of the CDDL rule `group-roster` (not `policy.membership`).
    /// `None` states none (absent reads public).
    pub membership: Option<&'a str>,
    /// A private room's founding cites its rows under `refs.also.cites`
    /// (the vector `g/m1` of `seat.private.removed_room_key_not_reseated`).
    pub cites: &'a [Digest32],
    /// A private room's `refs.also.voice` (a set of exactly one): REQUIRED
    /// when `membership` is `Some("private")`, REFUSED otherwise.
    pub voice: Option<&'a Digest32>,
}

/// What a counted membership change (a widening or a removal) names.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
    /// The group's kind.
    pub kind: GroupKind,
    /// The group id.
    pub group: &'a str,
    /// The member seated or removed (also the row's `sub`).
    pub member: &'a str,
    /// The roster version the change is counted over (`refs.head`).
    pub head: &'a Digest32,
    /// The change instant (`effective_at`).
    pub effective_at_ms: u64,
    /// `asserted_at`.
    pub asserted_at_ms: u64,
    /// The room's privacy and, if private, the voice head: required.
    pub voice: RoomVoice<'a>,
}

/// The room a founding draft founds: the id its members derive and the first
/// voice's draft.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundedRoom {
    /// The derived group id (`group-` + 43 characters). Nobody chooses it:
    /// it is [`derive_group_id`] over the founding's own members, time and
    /// nonce.
    pub group: String,
    /// The first voice's draft of the founding record.
    pub draft: Draft,
}

/// **FOUND A ROOM**: the first version of a `group:roster` (row type
/// `scores`, family `group:roster`; the founding record).
///
/// WHO SIGNS. A counted row: several statements over ONE payload, no
/// `author`, `sub` the group id. Each listed founder signs the same payload
/// (the second signers are "listed_member", `members`): this draft is the
/// voice of `pen`, a founder; the other founders' voices are
/// [`further_voice`] drafts over the statement this one assembles to. The
/// caller has each founder's own key sign.
///
/// INPUTS THE CALLER SUPPLIES. `founders` (their identity references),
/// `consensus_protocol` (one word of the closed vocabulary of CC 3.3.4:
/// the rule crate's, never decided here), `duty_holders` (a duty name to
/// the founders who hold it; each a listed founder who signs the record),
/// `nonce` (32 FRESH random bytes the group id covers: persist invents none),
/// and the instant. `asserted_at` and every member's `joined_at` are
/// `founded_at_ms`, as the minted case `seat.duty.three_founders` states
/// them.
///
/// `membership` (`private` / `public`) is the top-level member of the CDDL
/// rule; a private room's founding also names its voice head (see
/// [`Founding`]). `duty_holders` is admitted by persist's `group:roster` table
/// (first version of a community only).
///
/// SHAPE ORACLE: the minted founding rows `g/A`, `g/B`, `g/C` of
/// `seat.duty.three_founders` (public) and `g/m1` of
/// `seat.private.removed_room_key_not_reseated` (private). The optional
/// members `policy`, `transparency_services`, `receipt_quorum`,
/// `cohort_subkind` and `dissolved_at` are not produced here: no input
/// states them.
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload
/// check; `InvalidArgument` for no founder or `pen` not among them.
pub fn found_room(pen: &Pen, founding: &Founding<'_>) -> Result<FoundedRoom, Error> {
    let Founding {
        kind,
        name,
        founders,
        duty_holders,
        consensus_protocol,
        founded_at_ms,
        nonce,
        membership,
        cites,
        voice,
    } = *founding;
    if !founders.iter().any(|f| f.key == pen.iss) {
        return Err(Error::InvalidArgument(
            "found_room: the signer is not a listed founder".into(),
        ));
    }
    // `family_payloads_v2.cddl` line 17: `members` is "the roster at this
    // version: a set", so a repeated identity is refused; line 26: each duty
    // holder "is a listed member" (that they sign the record is the voices').
    if (membership == Some("private")) != voice.is_some() {
        return Err(Error::InvalidArgument(
            "found_room: a private room's founding names exactly one voice head; a public room's names none".into(),
        ));
    }
    let mut seen: Vec<&str> = Vec::new();
    for f in founders {
        if seen.contains(&f.key.as_str()) {
            return Err(Error::InvalidArgument(
                "found_room: a founder is listed twice (`members` is a set)".into(),
            ));
        }
        seen.push(&f.key);
    }
    for (duty, who) in duty_holders {
        if let Some(k) = who.iter().find(|k| !seen.contains(k)) {
            return Err(Error::InvalidArgument(format!(
                "found_room: a holder of {duty:?} ({k}) is not a listed founder"
            )));
        }
    }
    let (kind_text, _, _) = kind.parts();
    let keys: Vec<&str> = founders.iter().map(|f| f.key.as_str()).collect();
    let group = derive_group_id(kind_text, &keys, founded_at_ms, nonce);
    let mut members: Vec<Value> = founders
        .iter()
        .map(|f| {
            let mut m = vec![
                (t("key"), t(&f.key)),
                (t("joined_at"), Value::Uint(founded_at_ms)),
            ];
            if let Some(r) = &f.role {
                m.push((t("role"), t(r)));
            }
            sorted_map(m)
        })
        .collect();
    members.sort_by_key(cde::encode);
    let mut m = vec![
        (t("group_kind"), t(kind_text)),
        (t("group"), t(&group)),
        (t("name"), t(name)),
        (t("version"), Value::Uint(1)),
        (t("members"), Value::Array(members)),
        (t("founded_at"), Value::Uint(founded_at_ms)),
        (t("nonce"), Value::Bytes(nonce.to_vec())),
        (t("consensus_protocol"), t(consensus_protocol)),
        (t("asserted_at"), Value::Uint(founded_at_ms)),
    ];
    let mut also: Vec<(Value, Value)> = Vec::new();
    if !cites.is_empty() {
        also.push((t("cites"), set_of(cites)));
    }
    if let Some(v) = voice {
        also.push((t("voice"), set_of(&[*v])));
    }
    if !also.is_empty() {
        m.push((t("refs"), sorted_map(vec![(t("also"), sorted_map(also))])));
    }
    if let Some(mem) = membership {
        if !matches!(mem, "private" | "public") {
            return Err(Error::InvalidArgument(
                "found_room: membership is private or public".into(),
            ));
        }
        m.push((t("membership"), t(mem)));
    }
    if !duty_holders.is_empty() {
        let duties = duty_holders
            .iter()
            .map(|(d, who)| {
                let mut w: Vec<Value> = who.iter().map(|k| t(k)).collect();
                w.sort_by_key(cde::encode);
                (t(d), Value::Array(w))
            })
            .collect();
        m.push((t("duty_holders"), sorted_map(duties)));
    }
    let draft = finish(pen, &group, attestation_type::SCORES, "group:roster", m)?;
    Ok(FoundedRoom { group, draft })
}

/// **ACCEPT AN INVITATION**: `membership:acceptance:v1` (row type
/// `scores`, family `membership:.stage`) answering a proposal.
///
/// WHO SIGNS. A person: the invitee, authored (`author` = `pen.iss`, `sub`
/// the invitee). The caller must have THAT person's key sign the draft.
///
/// INPUTS THE CALLER SUPPLIES. `proposal`: the row id of the proposal being
/// answered (named in `refs.answers`; the schema gives a reply no head and no
/// target); the caller learns it from the proposal it holds. `group` and
/// `kind` are the proposal's own. `role`, where the proposal offered one, is
/// restated.
///
/// SHAPE ORACLE: `acc.md/D` of `seat.duty.r5_resignation_ends_duty_seats`.
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload check.
pub fn accept_invitation(
    pen: &Pen,
    kind: GroupKind,
    group: &str,
    proposal: &Digest32,
    role: Option<&str>,
    voice: &RoomVoice<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    const DIM: &str = "membership:acceptance:v1";
    let mut m = stage_members(kind, group, DIM, asserted_at_ms);
    m.push((t("author"), t(&pen.iss)));
    m.push((
        t("refs"),
        Refs {
            answers: Some(proposal),
            voice: voice.value(),
            ..Refs::default()
        }
        .value(),
    ));
    if let Some(r) = role {
        m.push((t("role"), t(r)));
    }
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(DIM)?,
        m,
    )
}

/// **A COUNTED REMOVAL**: `membership:removal:v1` (row type `scores`,
/// family `membership:.stage`).
///
/// WHO SIGNS. A counted row: no `author`, `sub` the removed member; roster
/// members sign the SAME payload under the group's consensus protocol. This
/// draft is the voice of `pen`, a roster member; the further voices are
/// [`further_voice`] drafts over the assembled statement. The caller has each
/// member's own key sign.
///
/// INPUTS THE CALLER SUPPLIES. `head`: the roster version the change is
/// counted over (`refs.head`): the head the rule crate reads the room at.
/// `trusted_through`: the member's newest content rows held good (a removal
/// MAY carry them, at most 64): the answer of the rule crate's content
/// tips (`content::answers`); empty states none. `removed_at_ms`,
/// `effective_at_ms` (the change instant) and `asserted_at_ms` are the
/// caller's; `reason` is a code of the closed registry. `witness_set` (keys
/// that vouch for the removal) is not produced: no vector row states one.
///
/// SHAPE ORACLE: `xd/A`, `xd/B`, `xd/C` of
/// `seat.duty.r6_removal_ends_duty_seats`.
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload check.
pub fn counted_removal(
    pen: &Pen,
    change: &Change<'_>,
    removed_at_ms: u64,
    trusted_through: &[Digest32],
    reason: Option<u64>,
) -> Result<Draft, Error> {
    const DIM: &str = "membership:removal:v1";
    let (member, head) = (change.member, change.head);
    let mut m = stage_members(change.kind, change.group, DIM, change.asserted_at_ms);
    m.push((t("member"), t(member)));
    m.push((t("removed_at"), Value::Uint(removed_at_ms)));
    m.push((t("effective_at"), Value::Uint(change.effective_at_ms)));
    if let Some(r) = reason {
        m.push((t("reason"), Value::Uint(r)));
    }
    m.push((
        t("refs"),
        Refs {
            head: Some(head),
            trusted_through,
            voice: change.voice.value(),
            ..Refs::default()
        }
        .value(),
    ));
    finish(
        pen,
        member,
        attestation_type::SCORES,
        &stage_family(DIM)?,
        m,
    )
}

/// **A RESIGNATION**: `membership:resignation:v1` (row type `scores`,
/// family `membership:.stage`), the leaving member's own act.
///
/// WHO SIGNS. A person: the leaving member, authored (`author`, `member` and
/// `sub` are `pen.iss`). Day-one rule: under the member's GENESIS key, so the
/// caller passes the pen of the genesis key.
///
/// INPUTS THE CALLER SUPPLIES. [`ResignRefs`]: in a public room `head`, the
/// roster version the member acts from (`refs.head`; the rule crate's head
/// for the room); in a private room that head and the leaver's voice head
/// (`refs.also.voice`) AND the same `refs.head`, both required. The caller
/// says which; nothing is inferred. The stay being ended is not named by the row.
///
/// THE SCHEMA HAS NO TABLE for a resignation: `family_payloads_v2.cddl`
/// carries `membership-change` (widening, removal) and `membership-reply`
/// (acceptance, decline) only; the family model's `names_head` cell says a
/// resignation names "the roster version the leaving member acts from". The
/// members stated are those of the minted vector `wd/D` of
/// `seat.duty.r5_resignation_ends_duty_seats`, which is the oracle.
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload check.
pub fn resign(
    pen: &Pen,
    kind: GroupKind,
    group: &str,
    refs: &ResignRefs<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    const DIM: &str = "membership:resignation:v1";
    let mut m = stage_members(kind, group, DIM, asserted_at_ms);
    m.push((t("author"), t(&pen.iss)));
    m.push((t("member"), t(&pen.iss)));
    let refs = match refs {
        ResignRefs::PublicRoom { head } => Refs {
            head: Some(head),
            ..Refs::default()
        },
        ResignRefs::PrivateRoom { head, voice } => Refs {
            head: Some(head),
            voice: Some(set_of(&[**voice])),
            ..Refs::default()
        },
    };
    m.push((t("refs"), refs.value()));
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(DIM)?,
        m,
    )
}

/// What a resignation names, by the kind of room (required, no default).
#[derive(Clone, Copy, Debug)]
pub enum ResignRefs<'a> {
    /// A public room: `refs.head` the roster version the member acts from
    /// (as the minted `wd/D`).
    PublicRoom {
        /// The roster head (the rule crate's answer).
        head: &'a Digest32,
    },
    /// A private room, signed by the leaver's room key: `refs.head` the
    /// roster version the leaver read AND `refs.also.voice` the leaver's
    /// voice head (a set of exactly one); no target. Both required
    /// (Constitution, 2026-11-30).
    PrivateRoom {
        /// The roster head (the rule crate's answer).
        head: &'a Digest32,
        /// The leaver's voice-roster head.
        voice: &'a Digest32,
    },
}

/// **THE COUNTED ADMISSION**: `membership:widening:v1` (row type `scores`,
/// family `membership:.stage`).
///
/// WHO SIGNS. A counted row: no `author`, `sub` the joiner; roster members
/// sign the same payload (this draft is the voice of `pen`; the others are
/// [`further_voice`] drafts).
///
/// INPUTS THE CALLER SUPPLIES. `head`: the roster version the widening is
/// counted over (the rule crate's head). `acceptance`: the row id of the
/// joiner's acceptance, cited under `refs.also.cites`. `joined_at_ms`,
/// `effective_at_ms`, `asserted_at_ms`; `role` where the acceptance restated
/// one.
///
/// SHAPE ORACLE: `md/A`, `md/B` of `seat.duty.r5_resignation_ends_duty_seats`.
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload check.
pub fn counted_widening(
    pen: &Pen,
    change: &Change<'_>,
    acceptance: &Digest32,
    role: Option<&str>,
    joined_at_ms: u64,
) -> Result<Draft, Error> {
    const DIM: &str = "membership:widening:v1";
    let (member, head) = (change.member, change.head);
    let mut m = stage_members(change.kind, change.group, DIM, change.asserted_at_ms);
    m.push((t("member"), t(member)));
    m.push((t("joined_at"), Value::Uint(joined_at_ms)));
    m.push((t("effective_at"), Value::Uint(change.effective_at_ms)));
    if let Some(r) = role {
        m.push((t("role"), t(r)));
    }
    let refs = sorted_map(vec![
        (t("head"), row_ref(head)),
        (
            t("also"),
            sorted_map({
                let mut a = vec![(t("cites"), set_of(&[*acceptance]))];
                if let Some(v) = change.voice.value() {
                    a.push((t("voice"), v));
                }
                a
            }),
        ),
    ]);
    m.push((t("refs"), refs));
    finish(
        pen,
        member,
        attestation_type::SCORES,
        &stage_family(DIM)?,
        m,
    )
}

/// **A FURTHER VOICE on a counted row**: the same payload, another signer.
/// A counted row is several statements over ONE payload (CC 2.6.1.9); this
/// is the draft of `pen`'s statement over the payload of an existing row's
/// statement (`statement`: the bytes of any voice of the row). The `sub`,
/// row type, family and payload are the row's own; only the protected header
/// names the new signer.
///
/// The protected header names `pen.kid` (the key that signs: a device or a
/// rotated key has its own kid) and `pen.iss` (the identity). Same payload
/// bytes, so the same row id.
///
/// # Errors
/// `InvalidArgument` for bytes that are no row statement.
pub fn further_voice(statement: &[u8], pen: &Pen) -> Result<Draft, Error> {
    let target = TargetRow::read(statement)?;
    draft_row(
        &pen.kid,
        &pen.iss,
        &target.sub,
        &target.row_type,
        &target.family,
        &target.payload,
    )
    .map_err(|e| produce_error("further_voice", e))
}

/// What a content row states beyond its body.
#[derive(Clone, Copy, Debug)]
pub struct ContentFacts<'a> {
    /// The room's kind.
    pub kind: GroupKind,
    /// The room: its founding row's group id.
    pub group: &'a str,
    /// The roster version the row is placed at (`refs.head`): the rule
    /// crate's head for the room (the family model: a content row's
    /// `names_head` is `by_placement`; CC 2.7.8: each write names the head it
    /// held). REQUIRED.
    pub head: &'a Digest32,
    /// The author's previous content row in this room (`refs.prev`).
    pub prev: Option<&'a Digest32>,
    /// Further content rows of the same author in the same room, beside
    /// `prev` (`refs.further_prev`).
    pub further_prev: &'a [Digest32],
    /// The row this one replies to (`refs.answers`).
    pub answers: Option<&'a Digest32>,
    /// The room's privacy; in a private room the head of the voice roster a
    /// room key signs for (`refs.also.voice`, a set of exactly one).
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

fn content_members(
    pen: &Pen,
    dimension: &str,
    body: &Value,
    f: &ContentFacts<'_>,
    target: Option<&Digest32>,
    voice: Option<Value>,
) -> Vec<(Value, Value)> {
    let (_, scope, room_member) = f.kind.parts();
    vec![
        (t("dimension"), t(dimension)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(f.asserted_at_ms)),
        (t("cohort_scope"), t(scope)),
        (t(room_member), t(f.group)),
        (t("body"), body.clone()),
        (
            t("refs"),
            Refs {
                head: Some(f.head),
                prev: f.prev,
                further_prev: f.further_prev,
                answers: f.answers,
                target,
                voice,
                ..Refs::default()
            }
            .value(),
        ),
    ]
}

/// **A CONTENT ROW**: a message, reaction, call or file row in a room
/// (row type `scores`; family of the caller's `dimension`, a registered
/// `chat:*` leaf with its version or a `file:{version}` dimension). Authored
/// (`author` = `pen.iss`, `sub` the author); the caller has that person's key
/// sign.
///
/// The body's members (the sealed ciphertext, the epoch or key reference, a
/// file's digest) are named by the server and the client; persist carries
/// the map and reads none of it (Constitution, 2026-11-29). `body` is a CDE
/// map the caller built; it is placed under the `body` member as given.
/// Ciphertext is sealed by the transport; persist does not seal or read it.
///
/// The body is carried as a value and encoded with the row's canonical
/// encoding (map entries sorted by their encoded keys); a caller who needs
/// byte-exact content puts it in a byte string.
///
/// A CALL ROW is a plain `chat:*` content row: `content_row(.., "chat:call:v1",
/// ..)`. `alert`, the call's id and everything else about a call live in the
/// caller's body; a call's end or a participant leaving has no wire form at
/// this pin, and a `withdraws` of a call row means the row is taken back, not
/// that the call ended.
///
/// INPUTS THE CALLER SUPPLIES: [`ContentFacts`] (the head is the rule
/// crate's answer for the room). `refs` roles are those stated by the rule
/// crate: `prev` / `further_prev` (the author's series), `answers` (a reply),
/// `also.voice` (private room).
///
/// # Errors
/// `edition2_payload_invalid`: a dimension of no registered family, or a row
/// persist's own payload check refuses.
pub fn content_row(
    pen: &Pen,
    dimension: &str,
    body: &Value,
    facts: &ContentFacts<'_>,
) -> Result<Draft, Error> {
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(dimension)?,
        content_members(pen, dimension, body, facts, None, facts.voice.value()),
    )
}

/// **EDIT a content row**: a `supersedes` naming the target statement's row
/// (`refs.target`), a full replacement statement judged by its own family,
/// with a new body. Its placement (scope, id, voice) and `sub` come from the
/// TARGET statement; `facts` must agree with the target's placement, and a
/// differing room or voice is refused (`InvalidArgument`). Refused too when
/// the target does not decode or `pen.iss` is not its author.
///
/// The body's members (the sealed ciphertext, the epoch or key reference, a
/// file's digest) are named by the server and the client; persist carries
/// the map and reads none of it (Constitution, 2026-11-29).
///
/// # Errors
/// As [`content_row`].
pub fn content_edit(
    pen: &Pen,
    dimension: &str,
    target_statement: &[u8],
    body: &Value,
    facts: &ContentFacts<'_>,
) -> Result<Draft, Error> {
    let target = TargetRow::read(target_statement)?;
    target.require_author(pen)?;
    // The placement is the target's. A `facts` that states another is refused.
    let (_, scope, room_member) = facts.kind.parts();
    if target.text("cohort_scope").as_deref() != Some(scope)
        || target.text(room_member).as_deref() != Some(facts.group)
    {
        return Err(Error::InvalidArgument(
            "target statement: the edit's placement differs from the target's".into(),
        ));
    }
    // Only the PRIVACY must be the target's (a private target names a voice
    // head, a public one none). The head written is the CALLER's: the
    // signer's own voice head as it stands when the edit is signed.
    if facts.voice.value().is_some() != target.voice().is_some() {
        return Err(Error::InvalidArgument(
            "target statement: the edit's room privacy differs from the target's".into(),
        ));
    }
    // An edit is judged by its own family, which is the target's.
    let family = stage_family(dimension)?;
    if family != target.family {
        return Err(Error::InvalidArgument(
            "target statement: the edit's family differs from the target's".into(),
        ));
    }
    finish(
        pen,
        &target.sub,
        attestation_type::SUPERSEDES,
        &family,
        content_members(
            pen,
            dimension,
            body,
            facts,
            Some(&target.id),
            facts.voice.value(),
        ),
    )
}

/// A held target statement, decoded: what a retraction or an edit copies.
struct TargetRow {
    family: String,
    row_type: String,
    sub: String,
    payload: Value,
    id: Digest32,
}

impl TargetRow {
    fn read(statement: &[u8]) -> Result<Self, Error> {
        let bad = |m: &str| Error::InvalidArgument(format!("target statement: {m}"));
        let (family, row_type) =
            family_of_statement(statement).ok_or_else(|| bad("not a row statement"))?;
        let (protected, payload) = statement_parts(statement).ok_or_else(|| bad("undecodable"))?;
        let sub = protected
            .get_int(15)
            .and_then(|c| c.get_int(2))
            .and_then(Value::as_text)
            .ok_or_else(|| bad("no sub"))?
            .to_owned();
        let id = RowId::of_statement(statement)
            .ok_or_else(|| bad("no row id"))?
            .0;
        Ok(Self {
            family,
            row_type,
            sub,
            payload,
            id,
        })
    }

    /// The signer must be the target's author (a one-row comparison).
    fn require_author(&self, pen: &Pen) -> Result<(), Error> {
        match self.payload.get_text("author").and_then(Value::as_text) {
            Some(a) if a == pen.iss => Ok(()),
            _ => Err(Error::InvalidArgument(
                "target statement: the signer is not the target's author".into(),
            )),
        }
    }

    fn text(&self, member: &str) -> Option<String> {
        self.payload
            .get_text(member)
            .and_then(Value::as_text)
            .map(str::to_owned)
    }

    fn voice(&self) -> Option<Value> {
        self.payload
            .get_text("refs")?
            .get_text("also")?
            .get_text("voice")
            .cloned()
    }
}

/// What a withdraw or recant names.
#[derive(Clone, Copy, Debug)]
pub struct Retraction<'a> {
    /// The target's statement bytes (any voice). Its row id is `refs.target`;
    /// its family, `sub`, placement (`cohort_scope` and `community_id` /
    /// `family_id`) are copied from it; `also.voice` is the CALLER's.
    pub target_statement: &'a [u8],
    /// The room's roster head the act is exercised at (`refs.head`; the rule
    /// crate's answer; a retraction "names the head it is at", CC 2.4.1.1 and
    /// 2.7.8). REQUIRED.
    pub head: &'a Digest32,
    /// The room's privacy as the caller states it; the target must agree:
    /// private needs a target that names a voice head, public one that names
    /// none.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

fn retract(pen: &Pen, row_type: &str, r: &Retraction<'_>) -> Result<Draft, Error> {
    let target = TargetRow::read(r.target_statement)?;
    target.require_author(pen)?;
    // Only the privacy must be the target's; the head written is the
    // caller's (the signer's voice head as it stands now).
    if r.voice.value().is_some() != target.voice().is_some() {
        return Err(Error::InvalidArgument(
            "target statement: the retraction's room privacy differs from the target's".into(),
        ));
    }
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(r.asserted_at_ms)),
    ];
    for member in ["cohort_scope", "community_id", "family_id"] {
        if let Some(v) = target.text(member) {
            m.push((t(member), t(&v)));
        }
    }
    m.push((
        t("refs"),
        Refs {
            head: Some(r.head),
            target: Some(&target.id),
            voice: r.voice.value(),
            ..Refs::default()
        }
        .value(),
    ));
    finish(pen, &target.sub, row_type, &target.family, m)
}

/// **WITHDRAW a content row**: a `withdraws` naming the target
/// (`refs.target`); no `dimension`; the target's family, `sub`, placement and
/// voice, copied from the target statement. Refused when the target does not
/// decode or `pen.iss` is not the target's author.
///
/// The body's members (the sealed ciphertext, the epoch or key reference, a
/// file's digest) are named by the server and the client; persist carries
/// the map and reads none of it (Constitution, 2026-11-29).
///
/// # Errors
/// `InvalidArgument` as above; `edition2_payload_invalid` when persist's own
/// payload check refuses it.
pub fn content_withdraw(pen: &Pen, r: &Retraction<'_>) -> Result<Draft, Error> {
    retract(pen, attestation_type::WITHDRAWS, r)
}

/// **RECANT a content row**: as [`content_withdraw`], a `recants`.
///
/// # Errors
/// As [`content_withdraw`].
pub fn content_recant(pen: &Pen, r: &Retraction<'_>) -> Result<Draft, Error> {
    retract(pen, attestation_type::RECANTS, r)
}

/// The two wrap strings `key_grant:{axis}` allows (CDDL rule `key-grant`).
pub const WRAP_ALGORITHMS: [&str; 2] = [
    "x25519_mlkem768_aes256_gcm_hkdf_sha256",
    "xwing_hpke_aes256_gcm_hkdf_sha256",
];

/// Where a key grant is placed: the family model allows self, a family or a
/// room (CDDL / `family_model.json`: `self_collective | targeted_family |
/// targeted_room`). There is no default.
///
/// A grant at a room names the room's ROSTER head the minter held in
/// `refs.head`, in every room (CC 2.7.8; the family model's `names_head` for
/// `key_grant:{axis}` is `standing`); a private room's grant also names the
/// minter's voice head in `refs.also.voice`. Both heads are the caller's (the
/// rule crate's answers).
#[derive(Clone, Copy, Debug)]
pub enum GrantAt<'a> {
    /// `cohort_scope` self: no room. NEEDS A RULE: the family model says a
    /// grant names the head of "the standing that lets it seal" and the
    /// CDDL names none for self scope, so nothing is stated here.
    SelfScope,
    /// A family or a community (an identity room): `cohort_scope`, the id
    /// member, and `refs.head` the roster head.
    Room {
        /// Family or community.
        kind: GroupKind,
        /// The group id.
        id: &'a str,
        /// The roster head the minter held (`refs.head`).
        head: &'a Digest32,
    },
    /// A PRIVATE room (the grant signed by a room key): as `Room`, plus
    /// `refs.also.voice`, the minter's voice head.
    PrivateRoom {
        /// Family or community.
        kind: GroupKind,
        /// The group id.
        id: &'a str,
        /// The roster head the minter held (`refs.head`).
        head: &'a Digest32,
        /// The minter's voice-roster head (`refs.also.voice`).
        voice: &'a Digest32,
    },
}

/// Where an eviction (or a row of a voice's own key roster) is placed. There
/// is no default.
#[derive(Clone, Copy, Debug)]
pub enum GrantPlacement<'a> {
    /// `cohort_scope` self: a person's self roster.
    SelfScope,
    /// A family or a community: `cohort_scope` and its id member.
    Group(GroupKind, &'a str),
    /// A room key evicted from a private room's voice roster: as `Group`. The
    /// eviction is a row of the voice's own key roster, so its head is in
    /// `refs.head` and it names no `also.voice`; the head carried here is not
    /// written.
    PrivateRoom(GroupKind, &'a str, &'a Digest32),
}

/// What a key grant opens.
#[derive(Clone, Copy, Debug)]
pub enum GrantAxis<'a> {
    /// A community's epoch key, as minted by `minter` at `epoch`.
    Epoch {
        /// The room's group id.
        community: &'a str,
        /// Whoever minted the room key (the minting device's key, ruled in
        /// KERNEL_ANSWERS_SEAT.md section 27; an identity reference): supplied by
        /// the caller; not always a content row's author.
        minter: &'a str,
        /// The epoch index: a room-level counter whose next value is an
        /// answer over the room's rows, never computed here.
        epoch: u64,
    },
    /// One content item's key.
    Content {
        /// SHA-256 of the content at rest.
        at_rest_sha256: Digest32,
        /// The content's owner (an identity reference).
        owner: &'a str,
    },
    /// A stream's key at an epoch.
    Stream {
        /// The stream.
        stream_id: &'a str,
        /// The epoch index.
        epoch: u64,
        /// The stream's owner (an identity reference).
        owner: &'a str,
    },
}

/// **A KEY GRANT**: `key_grant:{axis}:v1` (row type `scores`, authored by the
/// sealer, `sub` the recipient), one row per call.
///
/// WHO SIGNS. The sealer (`pen`): the caller has the sealer's key sign.
/// The recipient may be the signer: it is not refused.
///
/// PLACEMENT is required: [`GrantAt`] (self, a family or a community) states
/// `cohort_scope` and the id member. A grant at a room names the room's
/// ROSTER head the minter held in `refs.head`, in every room (CC 2.7.8; the
/// family model's `names_head` for `key_grant:{axis}` is `standing`); in a
/// PRIVATE room (`PrivateRoom`, signed by a room key) it also names the
/// minter's voice head in `refs.also.voice`. The caller supplies both heads;
/// nothing is looked up. `SelfScope` states no head: NEEDS A RULE (the
/// CDDL names none for a grant at self scope).
///
/// INPUTS THE CALLER SUPPLIES. `wrapped_dek`, already wrapped by the
/// transport (persist wraps nothing); `wrap_algorithm` (one of
/// [`WRAP_ALGORITHMS`], checked); the axis members including `minter` and
/// `epoch` (computed here: nothing; chosen here: no recipient, no filter, no
/// roster read). One row per recipient DEVICE of the roster after a roster
/// change; `epoch` is supplied by the caller (it is a room-level counter
/// whose next value is an answer over the room's rows, never computed here).
/// `refs` are stated only for `PrivateRoom` (the voice head); otherwise none.
///
/// `Engine::emit_key_grant` is the earlier producer: it wraps inside persist
/// and states `score`, `confidence` and the placement members; this draft
/// states the members of the CDDL rule `key-grant` only.
///
/// # Errors
/// `InvalidArgument` for a `wrap_algorithm` outside [`WRAP_ALGORITHMS`] or an
/// empty `wrapped_dek`; `edition2_payload_invalid` from persist's own check.
pub fn key_grant(
    pen: &Pen,
    recipient: &str,
    axis: &GrantAxis<'_>,
    placement: &GrantAt<'_>,
    wrap_algorithm: &str,
    wrapped_dek: &[u8],
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    if !WRAP_ALGORITHMS.contains(&wrap_algorithm) {
        return Err(Error::InvalidArgument(format!(
            "key_grant: wrap_algorithm {wrap_algorithm:?} is not one the rule allows"
        )));
    }
    if wrapped_dek.is_empty() {
        return Err(Error::InvalidArgument(
            "key_grant: empty wrapped_dek".into(),
        ));
    }
    // One-row consistency: an epoch grant sits at the community whose key it
    // names, and at no other placement.
    if let GrantAxis::Epoch { community, .. } = axis {
        match placement {
            GrantAt::Room {
                kind: GroupKind::Community,
                id,
                ..
            }
            | GrantAt::PrivateRoom {
                kind: GroupKind::Community,
                id,
                ..
            } if id == community => {}
            _ => {
                return Err(Error::InvalidArgument(
                    "key_grant: an epoch grant is placed at the community its key names".into(),
                ))
            }
        }
    }
    let (token, mut m) = match axis {
        GrantAxis::Epoch {
            community,
            minter,
            epoch,
        } => (
            "epoch",
            vec![
                (t("community"), t(community)),
                (t("minter"), t(minter)),
                (t("epoch"), Value::Uint(*epoch)),
            ],
        ),
        GrantAxis::Content {
            at_rest_sha256,
            owner,
        } => (
            "content",
            vec![
                (
                    t("at_rest_sha256"),
                    Value::Array(vec![Value::Nint(15), Value::Bytes(at_rest_sha256.to_vec())]),
                ),
                (t("owner"), t(owner)),
            ],
        ),
        GrantAxis::Stream {
            stream_id,
            epoch,
            owner,
        } => (
            "stream",
            vec![
                (t("stream_id"), t(stream_id)),
                (t("epoch"), Value::Uint(*epoch)),
                (t("owner"), t(owner)),
            ],
        ),
    };
    let dimension = format!("key_grant:{token}:v1");
    m.push((t("author"), t(&pen.iss)));
    m.push((t("dimension"), t(&dimension)));
    m.push((t("axis"), t(token)));
    m.push((t("wrap_algorithm"), t(wrap_algorithm)));
    m.push((t("wrapped_dek"), Value::Bytes(wrapped_dek.to_vec())));
    m.push((t("asserted_at"), Value::Uint(asserted_at_ms)));
    match placement {
        GrantAt::SelfScope => m.push((t("cohort_scope"), t("self"))),
        GrantAt::Room { kind, id, head } => {
            let (_, scope, room_member) = kind.parts();
            m.push((t("cohort_scope"), t(scope)));
            m.push((t(room_member), t(id)));
            m.push((
                t("refs"),
                Refs {
                    head: Some(head),
                    ..Refs::default()
                }
                .value(),
            ));
        }
        GrantAt::PrivateRoom {
            kind,
            id,
            head,
            voice,
        } => {
            let (_, scope, room_member) = kind.parts();
            m.push((t("cohort_scope"), t(scope)));
            m.push((t(room_member), t(id)));
            m.push((
                t("refs"),
                Refs {
                    head: Some(head),
                    voice: Some(set_of(&[**voice])),
                    ..Refs::default()
                }
                .value(),
            ));
        }
    }
    finish(
        pen,
        recipient,
        attestation_type::SCORES,
        &stage_family(&dimension)?,
        m,
    )
}

/// One key-grant draft per `(recipient, wrapped_dek)`, in order. A convenience
/// over [`key_grant`]: nothing is chosen or filtered.
///
/// # Errors
/// The first refusal of [`key_grant`].
pub fn key_grants(
    pen: &Pen,
    recipients: &[(&str, &[u8])],
    axis: &GrantAxis<'_>,
    placement: &GrantAt<'_>,
    wrap_algorithm: &str,
    asserted_at_ms: u64,
) -> Result<Vec<Draft>, Error> {
    recipients
        .iter()
        .map(|(r, dek)| key_grant(pen, r, axis, placement, wrap_algorithm, dek, asserted_at_ms))
        .collect()
}

/// **EVICT A DEVICE**: `identity:occurrence_revocation` (row type `scores`),
/// `sub` the evicted occurrence key. Members are those of the CDDL rule
/// (`identity_key_id`, `occurrence_key_id`, `revoked_at`, `effective_at`,
/// `refs {head, further_heads?, also.cites}`, `asserted_at`, optional
/// `author`), stated as `typed::occurrence_revocation_payload` states them.
/// No vector exists; the CDDL rule is the authority.
///
/// WHAT WAS RUN (`tests/produce_drafts.rs`): the AUTHORED form (`author`
/// `Some`, identity set `node`), and the COUNTED form (`author` `None`,
/// identity set `user`) with two voices (this draft plus a
/// [`further_voice`]); Verify reads each statement Valid and the two voices
/// give one row id. That is Verify's row and family check only.
///
/// WHAT THE COUNTED PATH NEEDS BEYOND THIS ROW (`KERNEL_ANSWERS_SEAT.md`
/// section 21): on a self roster of TWO keys a lone eviction does not
/// conclude by the count. It needs the window opener and the landing. There
/// is NO producer here for the window rows, so for that case this draft is
/// necessary and not sufficient.
///
/// INPUTS THE CALLER SUPPLIES: `placement` (required: self for a person's
/// self roster; a room's kind and id for a room key evicted from a voice's
/// roster), `head` (the last landed self-roster row, the
/// rule crate's answer), `further_heads`, and `cites` (each voice's key
/// record and, where bound, its occurrence).
///
/// # Errors
/// `InvalidArgument` for no `cites`; `edition2_payload_invalid` from persist's
/// own check.
pub fn evict_device(pen: &Pen, e: &Eviction<'_>) -> Result<Draft, Error> {
    let Eviction {
        placement,
        identity_key_id,
        occurrence_key_id,
        author,
        revoked_at_ms,
        effective_at_ms,
        head,
        further_heads,
        cites,
        asserted_at_ms,
    } = *e;
    if cites.is_empty() {
        return Err(Error::InvalidArgument("evict_device: no cites".into()));
    }
    let mut refs = vec![
        (t("head"), row_ref(head)),
        (t("also"), sorted_map(vec![(t("cites"), set_of(cites))])),
    ];
    if !further_heads.is_empty() {
        refs.push((t("further_heads"), set_of(further_heads)));
    }
    let mut m = vec![
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
        (t("identity_key_id"), t(identity_key_id)),
        (t("occurrence_key_id"), t(occurrence_key_id)),
        (t("revoked_at"), Value::Uint(revoked_at_ms)),
        (t("effective_at"), Value::Uint(effective_at_ms)),
        (t("refs"), sorted_map(refs)),
    ];
    if let Some(a) = author {
        m.push((t("author"), t(a)));
    }
    match placement {
        GrantPlacement::SelfScope => m.push((t("cohort_scope"), t("self"))),
        GrantPlacement::Group(kind, id) => {
            let (_, scope, room_member) = kind.parts();
            m.push((t("cohort_scope"), t(scope)));
            m.push((t(room_member), t(id)));
        }
        // A room key's eviction is a row of the voice's own key roster: its
        // head is in `refs.head` and it names no `also.voice`, so the head
        // `PrivateRoom` carries is not written.
        GrantPlacement::PrivateRoom(kind, id, _) => {
            let (_, scope, room_member) = kind.parts();
            m.push((t("cohort_scope"), t(scope)));
            m.push((t(room_member), t(id)));
        }
    }
    let family = ciris_verify_core::namespace_match::family_id("identity:occurrence_revocation");
    finish(pen, occurrence_key_id, attestation_type::SCORES, &family, m)
}

/// The inputs of [`evict_device`].
#[derive(Clone, Copy, Debug)]
pub struct Eviction<'a> {
    /// Where the row sits: [`GrantPlacement::SelfScope`] for a person's self
    /// roster, `Group(kind, room)` for a room key evicted from a voice's
    /// roster. Required; there is no default.
    pub placement: GrantPlacement<'a>,
    /// The identity the occurrence speaks for.
    pub identity_key_id: &'a str,
    /// The evicted occurrence key (the row's `sub`).
    pub occurrence_key_id: &'a str,
    /// The revoker for an authored row; `None` for a counted user self.
    pub author: Option<&'a str>,
    /// `revoked_at`, POSIX ms.
    pub revoked_at_ms: u64,
    /// `effective_at`, POSIX ms.
    pub effective_at_ms: u64,
    /// The last landed self-roster row the signers stood on.
    pub head: &'a Digest32,
    /// Further tips the row merges.
    pub further_heads: &'a [Digest32],
    /// Each voice's key record and, where bound, its occurrence.
    pub cites: &'a [Digest32],
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
}

/// **ACCEPT A ROOT**: the owner's `trust:accepts:v1` edge to a root lineage
/// (row type `delegates_to`, family `trust:{job}:{version}`), `sub` the
/// lineage's name (`family_key_id`).
///
/// WHO SIGNS. A person: the owner (`author` = `pen.iss`), whose key signs; any
/// live key of the owner's roster may.
///
/// The members are those of the CDDL rule `trust-accepts`
/// (`family_payloads_v2.cddl` lines 286-296): `author`, `dimension`,
/// `asserted_at`, and optionally `attached_head_digest` and `trust_classes`.
/// The edge carries NO `scope` and NO `refs` ("the edge names no refs.head and
/// carries no scope"; CIRISVerify's `check_trust_accepts` refuses either). No
/// genesis-package row of this form is vendored, so the CDDL is the authority.
///
/// INPUTS THE CALLER SUPPLIES. `attached_head`: the object id of the bundle in
/// force the edge attaches on (the rule crate's / the held lineage's answer;
/// "the member is what makes the edge one that attaches a root"); `None` for an
/// edge that attaches none. `trust_classes`: a non-empty set of class ids, or
/// empty for "every class the charter declares". The `transparency` class
/// needs a `service_key` this producer does not state, so it is refused.
///
/// # Errors
/// `InvalidArgument` for a repeated class; `edition2_payload_invalid` from
/// persist's own check.
pub fn accept_root(
    pen: &Pen,
    root: &str,
    attached_head: Option<&Digest32>,
    trust_classes: &[&str],
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    const DIM: &str = "trust:accepts:v1";
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(DIM)),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
    ];
    if let Some(h) = attached_head {
        m.push((
            t("attached_head_digest"),
            Value::Array(vec![Value::Nint(15), Value::Bytes(h.to_vec())]),
        ));
    }
    if trust_classes.contains(&"transparency") {
        // CDDL line 292: `service_key` is "on an edge of the class
        // transparency"; Verify refuses the class without it. This producer
        // states no `service_key`.
        return Err(Error::InvalidArgument(
            "accept_root: the transparency class needs a service_key, which this producer does not state"
                .into(),
        ));
    }
    if !trust_classes.is_empty() {
        let mut classes: Vec<Value> = trust_classes.iter().map(|c| t(c)).collect();
        classes.sort_by_key(cde::encode);
        let n = classes.len();
        classes.dedup();
        if classes.len() != n {
            return Err(Error::InvalidArgument(
                "accept_root: a trust class is listed twice (a set)".into(),
            ));
        }
        m.push((t("trust_classes"), Value::Array(classes)));
    }
    finish(
        pen,
        root,
        attestation_type::DELEGATES_TO,
        &stage_family(DIM)?,
        m,
    )
}
