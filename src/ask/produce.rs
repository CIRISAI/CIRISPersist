//! Producing: the rows of the mesh that persist builds and a person's key
//! signs. Lane MAKE.
//!
//! THE SPLIT (the project owner's ruling, `FSD/archive/v62_release/CALLER_DUTIES.md`,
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
use crate::federation::erasable::{BlindDraft, DisclosureSet};
use crate::federation::types::attestation_type;
use crate::federation::Error;

pub mod mls;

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

impl Pen {
    /// v62.8.0 (CIRISPersist#1325) — **the pen of the key an identity
    /// reference names**: `iss` is `identity_ref` as given and `kid` the
    /// thumbprint it carries. That is the pen of a key that has never
    /// rotated, where `kid` and `iss` agree in form; a rotated key signs
    /// under a `kid` that is the current key's and not the reference's, which
    /// this cannot know. `None` where `identity_ref` is no identity reference.
    #[must_use]
    pub fn from_identity_ref(identity_ref: &str) -> Option<Self> {
        Some(Self {
            kid: ciris_verify_core::edition2::identity_ref_thumbprint(identity_ref)?,
            iss: identity_ref.to_owned(),
        })
    }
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
    pub(crate) fn parts(self) -> (&'static str, &'static str, &'static str) {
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
    /// v62.0.5 (CC M10): a DEVICE key of a person's self roster signs (an MLS
    /// row, in a public room too): a head of that self's key roster that is
    /// the signing key's own seating row or has it in its past (the newest by
    /// causal past), `refs.also.voice`. The caller
    /// gets it from [`crate::Engine::mls_signer_voice`] ([`SignerVoice::room_voice`]).
    /// An agent (a key in no roster) signs with [`RoomVoice::Public`], and
    /// speaks for no party.
    ///
    /// v63.1.0 — the second member: the answers through which that place
    /// landed, where they are not in its past ([`SignerVoice::cites`]). The
    /// row cites them under `refs.also.cites`, so the place is in force in the
    /// row's own past.
    Roster(&'a Digest32, &'a [Digest32]),
}

/// v63.1.0 — **a device key's voice on its person's list**, as
/// [`crate::Engine::mls_signer_voice`] reads it: the place the row names
/// (`refs.also.voice`) and the answers it cites with it (`refs.also.cites`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerVoice {
    /// The head of the person's list the row names: the signer's own place or
    /// a newer one with it in its past.
    pub head: Digest32,
    /// The answers through which that place landed and that are not in its
    /// past, sorted.
    pub cites: Vec<Digest32>,
}

impl SignerVoice {
    /// The [`RoomVoice::Roster`] a producer takes.
    #[must_use]
    pub fn room_voice(&self) -> RoomVoice<'_> {
        RoomVoice::Roster(&self.head, &self.cites)
    }
}

/// What a voice adds to a row's `refs.also`: the `voice` set and the rows it
/// cites with it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct VoiceRef {
    pub(crate) set: Value,
    pub(crate) cites: Vec<Digest32>,
}

impl VoiceRef {
    /// A voice set that cites nothing with it (a room key's voice head, or a
    /// set the caller built).
    pub(crate) fn plain(set: Value) -> Self {
        VoiceRef {
            set,
            cites: Vec::new(),
        }
    }

    /// The `refs.also` entries of this voice: `voice`, and `cites` with the
    /// row's own `cites` merged in (sorted, once each).
    pub(crate) fn also_with(&self, cites: &[Digest32]) -> Vec<(Value, Value)> {
        let mut a = vec![(t("voice"), self.set.clone())];
        let mut c: Vec<Digest32> = cites.to_vec();
        c.extend(self.cites.iter().copied());
        c.sort_unstable();
        c.dedup();
        if !c.is_empty() {
            a.push((t("cites"), set_of(&c)));
        }
        a
    }
}

impl RoomVoice<'_> {
    /// `refs.also.voice`: a set of the one head, for a [`RoomVoice::Private`]
    /// and a [`RoomVoice::Roster`] voice alike, with the rows a
    /// [`RoomVoice::Roster`] voice cites; none for [`RoomVoice::Public`].
    /// The one place a producer asks the question.
    pub(crate) fn value(&self) -> Option<VoiceRef> {
        self.head().map(|h| VoiceRef {
            set: set_of(&[*h]),
            cites: self.cites().to_vec(),
        })
    }

    /// `refs.also.voice` alone: the one head, with none of the rows a
    /// [`RoomVoice::Roster`] voice cites. For a row whose shape takes no
    /// such cite (CC 5.1): a leaf vouch names the voice role alone, and a
    /// KeyPackage and a Welcome cite exactly the one Commit.
    pub(crate) fn head_alone(&self) -> Option<VoiceRef> {
        self.head().map(|h| VoiceRef::plain(set_of(&[*h])))
    }

    /// The head [`Self::value`] names, if any.
    pub(crate) fn head(&self) -> Option<&Digest32> {
        match self {
            RoomVoice::Public => None,
            RoomVoice::Private(h) | RoomVoice::Roster(h, _) => Some(h),
        }
    }

    /// The rows a [`RoomVoice::Roster`] voice cites with its head.
    pub(crate) fn cites(&self) -> &[Digest32] {
        match self {
            RoomVoice::Roster(_, c) => c,
            _ => &[],
        }
    }
}

/// The rows a counted room row names under `refs.also.cites`, as
/// [`crate::ask::seats::counted_cites`] answers them for the room:
///
/// - the places of the voices' room keys in a private room, so that a second
///   device's vote counts: its place on its voice's key list is then in the
///   row's own past;
/// - v63.4.0 -- the resignations held for the room, in every room (CC
///   3.3.4: "A counted widening, removal or roster version names in
///   `refs.also.cites` every resignation its signers hold. From that row on,
///   the resigner is out of the members that are counted").
///
/// A caller asks [`crate::ask::seats::counted_cites`] for every room and
/// passes what it answers; `NoneCited` says the row names none. There is no
/// default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoiceEntries<'a> {
    /// The row names none: [`crate::ask::seats::counted_cites`] answered none
    /// for the room, or the row is not one that names them.
    NoneCited,
    /// The rows to name, as [`crate::ask::seats::counted_cites`] returns them.
    Cite(&'a [Digest32]),
}

impl<'a> VoiceEntries<'a> {
    pub(super) fn ids(&self) -> &'a [Digest32] {
        match self {
            VoiceEntries::NoneCited => &[],
            VoiceEntries::Cite(ids) => ids,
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
    /// `further_heads`: the other roster versions a row realises (a set).
    further_heads: &'a [Digest32],
    prev: Option<&'a Digest32>,
    further_prev: &'a [Digest32],
    answers: Option<&'a Digest32>,
    target: Option<&'a Digest32>,
    trusted_through: &'a [Digest32],
    voice: Option<VoiceRef>,
    /// `also.cites`: the rows a row cites (a Commit's KeyPackages, a
    /// Welcome's Commit), with the rows its voice cites.
    cites: &'a [Digest32],
    /// v62.6.0 — `also.stands_on`: the acceptance a build row stands on
    /// (CC 3.1.2.1, two standings).
    stands_on: &'a [Digest32],
}

impl Refs<'_> {
    fn value(&self) -> Value {
        let mut m: Vec<(Value, Value)> = Vec::new();
        if let Some(h) = self.head {
            m.push((t("head"), row_ref(h)));
        }
        if !self.further_heads.is_empty() {
            m.push((t("further_heads"), set_of(self.further_heads)));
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
        let mut also: Vec<(Value, Value)> = Vec::new();
        if let Some(v) = &self.voice {
            also.push((t("voice"), v.set.clone()));
        }
        let mut cites: Vec<Digest32> = self.cites.to_vec();
        if let Some(v) = &self.voice {
            cites.extend(v.cites.iter().copied());
        }
        cites.sort_unstable();
        cites.dedup();
        if !cites.is_empty() {
            also.push((t("cites"), set_of(&cites)));
        }
        if !self.stands_on.is_empty() {
            also.push((t("stands_on"), set_of(self.stands_on)));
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
    /// In every room it cites the records of a listed key that is an agent's or a
    /// node's ([`crate::ask::seats::a_machines_first_records`]): the key is one here
    /// where the row names its word for it (CIRISConstitution#335).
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
    /// v63.7.0 (CC 2.6.1.9, CC 2.7.8) — the room's other heads
    /// (`refs.further_heads`; [`crate::ask::seats::roster_heads`] gives them
    /// all). Two changes counted over one head leave the room with two; the next
    /// change names both, is counted over the roster they give together, and is
    /// the one head after it. Empty where the room has one.
    pub further_heads: &'a [Digest32],
    /// The change instant (`effective_at`).
    pub effective_at_ms: u64,
    /// `asserted_at`.
    pub asserted_at_ms: u64,
    /// The room's privacy and, if private, the voice head: required.
    pub voice: RoomVoice<'a>,
    /// The voices' key list entries the row names under `refs.also.cites`
    /// ([`VoiceEntries`]): required, no default.
    pub voice_entries: VoiceEntries<'a>,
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
/// EACH FOUNDER'S FIRST KEY SIGNS. A founder is listed by the signature of
/// their own key (`pen.kid` is the key `pen.iss` names): a signature from a
/// later device of the founder changes nothing, so this refuses a `pen` that
/// signs for a listed founder with another key. Found the room with the
/// person's first key, or let another founder found it and invite the person
/// (an acceptance from a later device seats them).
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
/// check; `InvalidArgument` for no founder, `pen` not among them, or `pen`
/// signing for a founder with a key that is not the founder's own.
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
    if ciris_verify_core::edition2::identity_ref(&pen.kid) != pen.iss {
        return Err(Error::InvalidArgument(
            "found_room: a founder is listed by their own key's signature; found the room with \
             the person's first key, or let another founder found it and invite the person"
                .into(),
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
    // CC 2.6.1.4 (ruled 2026-12-01): a family states no `duty_holders`; its
    // founders are its members whose `role` is `founder`.
    if kind == GroupKind::Family && !duty_holders.is_empty() {
        return Err(Error::InvalidArgument(
            "found_room: a family states no duty_holders; its founders are members with role \"founder\"".into(),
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
    // CC 4.5.4 (Kernel 0.12, `founding_duty_unheld`): `moderate` is a duty of every
    // community, so a record that names holders and none of it seats nobody.
    if kind == GroupKind::Community
        && !duty_holders.is_empty()
        && !duty_holders
            .iter()
            .any(|(d, who)| *d == "moderate" && !who.is_empty())
    {
        return Err(Error::InvalidArgument(
            "found_room: founding_duty_unheld: a community's record that names duty holders names \
             one of `moderate`"
                .into(),
        ));
    }
    for (duty, who) in duty_holders {
        if let Some(k) = who.iter().find(|k| !seen.contains(k)) {
            return Err(Error::InvalidArgument(format!(
                "found_room: a holder of {duty:?} ({k}) is not a listed founder"
            )));
        }
    }
    let (kind_text, scope, room_member) = kind.parts();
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
        // CC 5.1 (pre14): every `group:roster` version states its MLS group,
        // `{gen, suite}`; a founding room is generation 0 under suite 77. Later
        // versions restate it from the head ([`carried`]).
        (
            t("mls"),
            sorted_map(vec![
                (t("gen"), Value::Uint(0)),
                (t("suite"), Value::Uint(77)),
            ]),
        ),
        // CC 2.1 at pre12 (`group:roster` is family or room only): a roster
        // is placed in its own group. Later versions restate it from the head.
        (t("cohort_scope"), t(scope)),
        (t(room_member), t(&group)),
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
/// `own_records`: what [`crate::ask::seats::own_first_records`] answers for `pen.iss`, the key that
/// the room will seat. Not for the signing key, where that is another one: an agent's further key
/// signs as the agent, and its own record says nothing of the agent's. The row cites them, and so
/// the place that it is given is read as what they say (CIRISConstitution#335): an agent's key is
/// on no list, so nothing else in the row's past says that it is an agent's.
///
/// SHAPE ORACLE: `acc.md/D` of `seat.duty.r5_resignation_ends_duty_seats`.
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload check.
#[allow(clippy::too_many_arguments)]
pub fn accept_invitation(
    pen: &Pen,
    kind: GroupKind,
    group: &str,
    proposal: &Digest32,
    role: Option<&str>,
    voice: &RoomVoice<'_>,
    own_records: &[Digest32],
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    const DIM: &str = "membership:acceptance:v1";
    // the one it names as its voice is in its past already
    let own_records: Vec<Digest32> = own_records
        .iter()
        .filter(|r| Some(*r) != voice.head())
        .copied()
        .collect();
    let mut m = stage_members(kind, group, DIM, asserted_at_ms);
    m.push((t("author"), t(&pen.iss)));
    m.push((
        t("refs"),
        Refs {
            answers: Some(proposal),
            voice: voice.value(),
            cites: &own_records,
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

/// What a membership proposal names (the input of [`propose_member`]).
#[derive(Clone, Copy, Debug)]
pub struct Proposal<'a> {
    /// The room's kind.
    pub kind: GroupKind,
    /// The room: its founding row's group id.
    pub group: &'a str,
    /// The roster version the proposal is made over (`refs.head`).
    pub head: &'a Digest32,
    /// The role offered, if any (absent when none: never an explicit null).
    pub role: Option<&'a str>,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// `expires_at`, POSIX ms: after `asserted_at_ms`, at most 30 days later.
    pub expires_at_ms: u64,
    /// The room's privacy and, in a private room, its voice head.
    pub voice: RoomVoice<'a>,
    /// The voices' key list entries the row names under `refs.also.cites`
    /// ([`VoiceEntries`]): required, no default.
    pub voice_entries: VoiceEntries<'a>,
}

fn proposal_members(pen: &Pen, p: &Proposal<'_>, invitees: &[&str]) -> Vec<(Value, Value)> {
    const DIM: &str = "membership:proposal:v1";
    let mut m = stage_members(p.kind, p.group, DIM, p.asserted_at_ms);
    m.push((t("author"), t(&pen.iss)));
    m.push((t("expires_at"), Value::Uint(p.expires_at_ms)));
    let mut subs: Vec<Value> = invitees.iter().map(|k| t(k)).collect();
    subs.sort_by_key(cde::encode);
    subs.dedup();
    m.push((t("subject_key_ids"), Value::Array(subs)));
    if let Some(r) = p.role {
        m.push((t("role"), t(r)));
    }
    m.push((
        t("refs"),
        Refs {
            head: Some(p.head),
            voice: p.voice.value(),
            cites: p.voice_entries.ids(),
            ..Refs::default()
        }
        .value(),
    ));
    m
}

/// **PROPOSE A MEMBER**: `membership:proposal:v1` (row type `scores`, family
/// `membership:.stage`), the invitation the invitee answers with
/// [`accept_invitation`] or [`decline_invitation`].
///
/// WHO SIGNS. A roster member, authored (`author` = `pen.iss`); `sub` is the
/// invitee. SHAPE ORACLE: `prop.md` of the seat cases.
///
/// # Errors
/// `InvalidArgument` naming `membership_proposal_expiry_invalid` for an end that
/// is not after `asserted_at`, or more than 30 days later (CC 3.1.3.2): nobody
/// could be seated on it. `edition2_payload_invalid` when the row fails persist's
/// own payload check.
pub fn propose_member(pen: &Pen, invitee: &str, p: &Proposal<'_>) -> Result<Draft, Error> {
    if !super::replies::proposal_end_is_valid(p.asserted_at_ms, Some(p.expires_at_ms)) {
        return Err(Error::InvalidArgument(format!(
            "{}: a proposal ends after its `asserted_at` and at most 30 days later",
            super::replies::MEMBERSHIP_PROPOSAL_EXPIRY_INVALID
        )));
    }
    finish(
        pen,
        invitee,
        attestation_type::SCORES,
        &stage_family("membership:proposal:v1")?,
        proposal_members(pen, p, &[invitee]),
    )
}

/// **DECLINE AN INVITATION**: `membership:decline:v1` (row type `scores`,
/// family `membership:.stage`) answering a proposal (`refs.answers`), signed
/// by the invitee, authored. The shape of [`accept_invitation`].
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload check.
pub fn decline_invitation(
    pen: &Pen,
    kind: GroupKind,
    group: &str,
    proposal: &Digest32,
    voice: &RoomVoice<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    const DIM: &str = "membership:decline:v1";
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
/// tips (`content::answers`); empty states none. A tip is not in the row's past. What a
/// moderator decided stands after their removal only where it is
/// ([`crate::ask::elections::acts_of_holder`]): name it with `change.voice_entries`.
/// `removed_at_ms`,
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
            further_heads: change.further_heads,
            trusted_through,
            voice: change.voice.value(),
            cites: change.voice_entries.ids(),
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

/// What a row that keeps a former member's content states (the input of
/// [`membership_keeps`]).
#[derive(Clone, Copy, Debug)]
pub struct Keeps<'a> {
    /// The group's kind.
    pub kind: GroupKind,
    /// The room's group id.
    pub group: &'a str,
    /// The member whose stay ended (also the row's `sub`).
    pub member: &'a str,
    /// The roster head the row is counted over (`refs.head`).
    pub head: &'a Digest32,
    /// The one end it adds to, a removal or a resignation of `member`, cited
    /// under `refs.also.cites`.
    pub end: &'a Digest32,
    /// What else it cites, as every counted row: the places of the voices' room
    /// keys and OTHER members' resignations. Never another end of `member`: two
    /// conclude nothing. Take them from
    /// [`crate::ask::seats::keeps_cites`]; there is no default.
    pub voice_entries: VoiceEntries<'a>,
    /// 1 to 64 content rows of the member held good, from their stay that `end`
    /// ended (`refs.trusted_through`): a list of
    /// [`RoomTips::in_rows`](crate::ask::party::RoomTips::in_rows).
    pub tips: &'a [Digest32],
    /// The room's privacy and, if private, the voice head.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
}

/// v63.7.0 (CC 3.1.3.2, "The tips"; CIRISPersist#1381) — **a row that keeps
/// content of a member whose stay ended**: `membership:keeps:v1`. Several add
/// up, and add to the tips the end itself names.
///
/// WHO SIGNS. A counted row, as a removal of that member; the member is no
/// voice of it, and one the member alone signs is never read. This draft is
/// the voice of `pen`; the others are [`further_voice`] drafts.
///
/// # Errors
/// `InvalidArgument` for no tip or more than 64, a tip named twice, or the
/// member's own pen; `edition2_payload_invalid` when persist's payload check
/// refuses it.
pub fn membership_keeps(pen: &Pen, k: &Keeps<'_>) -> Result<Draft, Error> {
    const DIM: &str = "membership:keeps:v1";
    const MAX: usize = crate::federation::edition2::produce::TRUSTED_THROUGH_MAX;
    let bad = |m: &str| Error::InvalidArgument(format!("membership_keeps: {m}"));
    let distinct: std::collections::BTreeSet<&Digest32> = k.tips.iter().collect();
    if k.tips.is_empty() || k.tips.len() > MAX || distinct.len() != k.tips.len() {
        return Err(bad("it names 1 to 64 tips, each once"));
    }
    if pen.iss == k.member {
        return Err(bad("the member whose stay ended is no voice of it"));
    }
    let mut cites = vec![*k.end];
    cites.extend(k.voice_entries.ids().iter().filter(|c| *c != k.end));
    let mut m = stage_members(k.kind, k.group, DIM, k.asserted_at_ms);
    m.push((t("member"), t(k.member)));
    m.push((
        t("refs"),
        Refs {
            head: Some(k.head),
            trusted_through: k.tips,
            voice: k.voice.value(),
            cites: &cites,
            ..Refs::default()
        }
        .value(),
    ));
    finish(
        pen,
        k.member,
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
/// INPUTS THE CALLER SUPPLIES. [`ResignRefs`]: `head`, the roster version the
/// member acts from (`refs.head`; the rule crate's head for the room), and the
/// leaver's voice head (`refs.also.voice`), required in a private room. The
/// caller says which; nothing is inferred. The stay being ended is not named by
/// the row.
///
/// THE MEMBERS stated are those of `membership-resignation`
/// (`family_payloads_v2.cddl`, pre14: `author`, `member`, `group_kind`,
/// `group`, an optional numeric `reason` code, the placement, and `refs` with
/// the roster head the leaving member acts from, and optionally
/// `trusted_through`) and of the minted vector `wd/D` of
/// `seat.duty.r5_resignation_ends_duty_seats`. `reason` is a code CC's
/// vocabulary states; persist writes the number it is given and reads none.
/// `refs.trusted_through` (M10.6): the leaver's newest rows held good, at
/// most 64 ([`crate::Engine::trusted_through_of`]).
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload check.
pub fn resign(
    pen: &Pen,
    kind: GroupKind,
    group: &str,
    refs: &ResignRefs<'_>,
    reason: Option<u64>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    const DIM: &str = "membership:resignation:v1";
    let mut m = stage_members(kind, group, DIM, asserted_at_ms);
    m.push((t("author"), t(&pen.iss)));
    m.push((t("member"), t(&pen.iss)));
    if let Some(r) = reason {
        m.push((t("reason"), Value::Uint(r)));
    }
    let refs = match refs {
        ResignRefs::PublicRoom {
            head,
            voice,
            cites,
            trusted_through,
        } => {
            check_trusted_through("resign", trusted_through)?;
            Refs {
                head: Some(head),
                voice: voice.map(|v| VoiceRef::plain(set_of(&[*v]))),
                cites,
                trusted_through,
                ..Refs::default()
            }
        }
        ResignRefs::PrivateRoom {
            head,
            voice,
            cites,
            trusted_through,
        } => {
            check_trusted_through("resign", trusted_through)?;
            Refs {
                head: Some(head),
                voice: Some(VoiceRef::plain(set_of(&[**voice]))),
                cites,
                trusted_through,
                ..Refs::default()
            }
        }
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
    /// A public room: `refs.head`, the roster version the member acts from
    /// (as the minted `wd/D`), and the head of the signer's own device list
    /// where there is one that the others have.
    PublicRoom {
        /// The roster head (the rule crate's answer).
        head: &'a Digest32,
        /// The head of the signer's own device list, `refs.also.voice`: what
        /// [`crate::ask::seats::voice_to_name`] answers.
        ///
        /// v63.11.0 (CC 2.6.1.4, CC 4.5.4) — none for a key that is on no list,
        /// an agent's, which could not leave such a room before. And none
        /// where that row is placed at `self`, as a person's is from their
        /// second device on: the other members are owed it (CC 3.3.6.4) and
        /// get it afterwards, and until then a resignation that names it waits.
        voice: Option<&'a Digest32>,
        /// v63.11.0 — `refs.also.cites`: the leaver's open reports that are to
        /// go on ([`crate::ask::moderation::reports_to_name`]).
        cites: &'a [Digest32],
        /// `refs.trusted_through`: the leaver's newest rows held good, at
        /// most 64. Empty names none.
        trusted_through: &'a [Digest32],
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
        /// v63.11.0 — as in a public room.
        cites: &'a [Digest32],
        /// `refs.trusted_through`: the leaver's newest rows held good, at
        /// most 64. Empty names none.
        trusted_through: &'a [Digest32],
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
    let mut refs = vec![
        (t("head"), row_ref(head)),
        (
            t("also"),
            sorted_map({
                let mut cited = vec![*acceptance];
                cited.extend_from_slice(change.voice_entries.ids());
                match change.voice.value() {
                    Some(v) => v.also_with(&cited),
                    None => vec![(t("cites"), set_of(&cited))],
                }
            }),
        ),
    ];
    if !change.further_heads.is_empty() {
        refs.push((t("further_heads"), set_of(change.further_heads)));
    }
    let refs = sorted_map(refs);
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

/// A member of a roster version as [`roster_version`] lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterMember {
    /// The member's identity reference.
    pub key: String,
    /// When the member joined (`joined_at`, POSIX ms).
    pub joined_at_ms: u64,
    /// The member's role (`founder` / `member`), absent where none is stated.
    pub role: Option<String>,
}

/// What a group's record change states (the input of [`roster_version`]).
#[derive(Clone, Copy, Debug)]
pub struct RecordChange<'a> {
    /// The roster version this one extends: the bytes of any voice of it.
    /// Its row id is `refs.head`; `group_kind`, `group`, `founded_at` and
    /// `membership` are copied from it, and `version` is its own plus one.
    pub head_statement: &'a [u8],
    /// The roster at the new version (a set).
    pub members: &'a [RosterMember],
    /// A new `name`; `None` keeps the head's.
    pub name: Option<&'a str>,
    /// A new `consensus_protocol`; `None` keeps the head's.
    pub consensus_protocol: Option<&'a str>,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// The room's privacy and, if private, the signer's voice head.
    pub voice: RoomVoice<'a>,
    /// The voices' key list entries the row names under `refs.also.cites`
    /// ([`VoiceEntries`]): required, no default.
    pub voice_entries: VoiceEntries<'a>,
    /// The version's MLS group, `{gen, suite}` (CC 5.1); `None` restates the
    /// head's. See [`MlsGroupChange`] for what is refused.
    pub mls: Option<MlsGroupChange>,
    /// The statements (any voice) of the versions before the head that this
    /// one's `mls` is also checked against: a gen never goes below any version
    /// in the past, and a suite once left is not returned to. The head is always
    /// checked; pass the older versions a node holds for the rest.
    /// **A host that passes nothing gets only the head checked, and nothing
    /// says so**: a gen lower than an older version, or a return to 77 after an
    /// older version stated 61517, is then NOT refused. Take it from
    /// [`crate::Engine::roster_versions_before`] (the head's id).
    pub past: &'a [&'a [u8]],
}

/// The MLS group a roster version states, `{gen, suite}` (CC 5.1).
///
/// The producer refuses (`InvalidArgument`): a `gen` LOWER than any version
/// in the past (any higher gen is accepted, not only +1); a suite change
/// without a gen change (whoever keeps the gen keeps the suite); and a return
/// to a suite an earlier version left (once any version in the past states
/// 61517, no later one states 77, whatever its gen). A gen and suite equal to
/// the head's is a restatement and is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlsGroupChange {
    /// The generation.
    pub gen: u64,
    /// The cipher suite (77 or 61517).
    pub suite: u64,
}

/// The `{gen, suite}` a roster version statement states, if it states one.
fn mls_of(payload: &Value) -> Option<(u64, u64)> {
    let m = payload.get_text("mls")?;
    Some((
        m.get_text("gen").and_then(Value::as_u64)?,
        m.get_text("suite").and_then(Value::as_u64)?,
    ))
}

/// The `mls` a new roster version states: the head's where `change` is `None`,
/// else `change` after the checks of [`MlsGroupChange`].
fn next_mls(
    head: &TargetRow,
    past: &[&[u8]],
    change: Option<MlsGroupChange>,
) -> Result<Option<(u64, u64)>, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("roster_version: mls: {m}"));
    let head_mls = mls_of(&head.payload);
    let Some(c) = change else {
        return Ok(head_mls);
    };
    let mut seen: Vec<(u64, u64)> = head_mls.into_iter().collect();
    for st in past {
        let row = TargetRow::read(st)?;
        if row.family != "group:roster" {
            return Err(bad("a past version is not a group:roster version"));
        }
        seen.extend(mls_of(&row.payload));
    }
    if let Some(&(g, _)) = seen.iter().find(|(g, _)| c.gen < *g) {
        return Err(bad(&format!(
            "gen {} is lower than a version in the past ({g})",
            c.gen
        )));
    }
    if let Some((hg, hs)) = head_mls {
        if c.gen == hg && c.suite != hs {
            return Err(bad("a suite change needs a gen change"));
        }
    }
    // No way back: a suite 77 after any past version stated 61517.
    if c.suite == 77 && seen.iter().any(|&(_, s)| s == 61517) {
        return Err(bad("suite 61517 was stated in the past; no return to 77"));
    }
    Ok(Some((c.gen, c.suite)))
}

/// The head roster version a change extends, read from its statement.
fn roster_head(statement: &[u8]) -> Result<(TargetRow, u64), Error> {
    let head = TargetRow::read(statement)?;
    if head.family != "group:roster" {
        return Err(Error::InvalidArgument(
            "roster_version: the head is not a group:roster version".into(),
        ));
    }
    if head.payload.get_text("dissolved_at").is_some() {
        return Err(Error::InvalidArgument(
            "roster_version: the head is a dissolution; nothing extends it".into(),
        ));
    }
    let version = head
        .payload
        .get_text("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::InvalidArgument("roster_version: the head has no version".into()))?;
    Ok((head, version))
}

/// The members every later roster version restates from its head, and the
/// ones it never carries: `nonce` and `duty_holders` are on the first
/// version only; `refs` is the new version's own.
fn carried(head: &TargetRow) -> Vec<(Value, Value)> {
    head.payload
        .as_map()
        .unwrap_or_default()
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_text(),
                Some("nonce" | "duty_holders" | "refs" | "version" | "asserted_at")
            )
        })
        .cloned()
        .collect()
}

fn head_refs(head: &Digest32, voice: &RoomVoice<'_>, entries: &VoiceEntries<'_>) -> Value {
    Refs {
        head: Some(head),
        voice: voice.value(),
        cites: entries.ids(),
        ..Refs::default()
    }
    .value()
}

fn put(m: &mut Vec<(Value, Value)>, key: &str, v: Value) {
    m.retain(|(k, _)| k.as_text() != Some(key));
    m.push((t(key), v));
}

/// **A RECORD CHANGE**: the next `group:roster` version (row type `scores`,
/// family `group:roster`; CC 2.6.1.4, CC 3.3.4). The changed members,
/// `version` one greater than the head's, the head in `refs.head`, no
/// `nonce` and no `duty_holders`; `group_kind`, `group`, `founded_at` and
/// `membership` restated from the head, `name` and `consensus_protocol` the
/// head's unless changed.
///
/// WHO SIGNS. A counted row, as [`found_room`]: no `author`, `sub` the group
/// id; members at the head sign the same payload under the group's
/// `consensus_protocol` (this draft is the voice of `pen`; the others are
/// [`further_voice`] drafts). Whether it is counted is the rule crate's.
///
/// # Errors
/// `InvalidArgument` for a head that is no roster version, is a
/// dissolution, a repeated member, or a protocol word left empty;
/// `edition2_payload_invalid` when persist's own payload check refuses it.
pub fn roster_version(pen: &Pen, change: &RecordChange<'_>) -> Result<Draft, Error> {
    let (head, version) = roster_head(change.head_statement)?;
    let mut seen: Vec<&str> = Vec::new();
    for m in change.members {
        if seen.contains(&m.key.as_str()) {
            return Err(Error::InvalidArgument(
                "roster_version: a member is listed twice (`members` is a set)".into(),
            ));
        }
        seen.push(&m.key);
    }
    let mut members: Vec<Value> = change
        .members
        .iter()
        .map(|f| {
            let mut m = vec![
                (t("key"), t(&f.key)),
                (t("joined_at"), Value::Uint(f.joined_at_ms)),
            ];
            if let Some(r) = &f.role {
                m.push((t("role"), t(r)));
            }
            sorted_map(m)
        })
        .collect();
    members.sort_by_key(cde::encode);
    let mls = next_mls(&head, change.past, change.mls)?;
    let mut m = carried(&head);
    put(&mut m, "members", Value::Array(members));
    if let Some((gen, suite)) = mls {
        put(
            &mut m,
            "mls",
            sorted_map(vec![
                (t("gen"), Value::Uint(gen)),
                (t("suite"), Value::Uint(suite)),
            ]),
        );
    }
    if let Some(n) = change.name {
        put(&mut m, "name", t(n));
    }
    if let Some(p) = change.consensus_protocol {
        put(&mut m, "consensus_protocol", t(p));
    }
    put(&mut m, "version", Value::Uint(version + 1));
    put(&mut m, "asserted_at", Value::Uint(change.asserted_at_ms));
    put(
        &mut m,
        "refs",
        head_refs(&head.id, &change.voice, &change.voice_entries),
    );
    finish(pen, &head.sub, &head.row_type, "group:roster", m)
}

/// **A SIGNED DISSOLUTION**: a terminal `group:roster` version that carries
/// `dissolved_at` and changes nothing else (CC 2.6.1.4): the head's members
/// restated as they are, `version` one greater, the head in `refs.head`, no
/// `nonce`. Counted and voiced as [`roster_version`] (`voice_entries` as
/// there). An UNSIGNED dissolution
/// (the room's lapse) is the rule crate's reading; persist produces nothing
/// for it.
///
/// # Errors
/// As [`roster_version`].
pub fn dissolve_room(
    pen: &Pen,
    head_statement: &[u8],
    dissolved_at_ms: u64,
    asserted_at_ms: u64,
    voice: &RoomVoice<'_>,
    voice_entries: &VoiceEntries<'_>,
) -> Result<Draft, Error> {
    let (head, version) = roster_head(head_statement)?;
    let mut m = carried(&head);
    put(&mut m, "dissolved_at", Value::Uint(dissolved_at_ms));
    put(&mut m, "version", Value::Uint(version + 1));
    put(&mut m, "asserted_at", Value::Uint(asserted_at_ms));
    put(&mut m, "refs", head_refs(&head.id, voice, voice_entries));
    finish(pen, &head.sub, &head.row_type, "group:roster", m)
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
    voice: Option<VoiceRef>,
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

/// Where a file's bytes are addressed (CC 3.3.13, 5.3.3.8): exactly one.
#[derive(Clone, Copy, Debug)]
pub enum FileAddress<'a> {
    /// An inline file: one blob, `sha256:<hex>` over the bytes as stored and
    /// forwarded (ciphertext in a private room).
    Digest(&'a str),
    /// A chunked file: its stream id, `file-` and 64 hex.
    Stream(&'a str),
}

/// A file row's clear members (CC 3.3.13, 5.3.3.8). No bytes member: the
/// bytes live on the blob plane at the address.
#[derive(Clone, Copy, Debug)]
pub enum FileBody<'a> {
    /// A private room's file: the name, format and codec are inside
    /// `sealed`.
    Private {
        /// The key epoch the file is sealed under.
        epoch: u64,
        /// The epoch's minter (identity-ref).
        minter: &'a str,
        /// The sealed metadata.
        sealed: &'a [u8],
    },
    /// A public room's file: its metadata in clear.
    Public {
        /// The media type.
        format: &'a str,
        /// The file name.
        name: &'a str,
        /// The codec, where the format needs one.
        codec: Option<&'a str>,
    },
}

/// v62.0.3 (CC 5.3; Kernel 0.6.4 `planes::SHAPED_FILE_MAX_BYTES`) — a file
/// whose whole size is at most this many bytes carries them in its row.
pub const FILE_BYTES_IN_ROW_MAX: u64 = 16_384;

/// The `bytes` rule of a `file:v1` row addressed by `digest` (`sha256:` and
/// hex): present exactly when `size` is at most [`FILE_BYTES_IN_ROW_MAX`];
/// when present, its length is `size` and its SHA-256 is the digest. The
/// producer and the door ask the same check.
///
/// # Errors
/// Why the row breaks the rule.
pub fn check_file_bytes(digest: &str, size: u64, bytes: Option<&[u8]>) -> Result<(), String> {
    use sha2::{Digest as _, Sha256};
    match bytes {
        None if size <= FILE_BYTES_IN_ROW_MAX => Err(format!(
            "a file of {size} bytes (at most {FILE_BYTES_IN_ROW_MAX}) carries its `bytes` in the row"
        )),
        None => Ok(()),
        Some(_) if size > FILE_BYTES_IN_ROW_MAX => Err(format!(
            "a file of {size} bytes (over {FILE_BYTES_IN_ROW_MAX}) carries no `bytes`: its bytes are a blob"
        )),
        Some(b) if b.len() as u64 != size => Err(format!(
            "`bytes` is {} bytes, `size` says {size}",
            b.len()
        )),
        Some(b) => {
            let got = format!("sha256:{}", hex::encode(Sha256::digest(b)));
            if got == digest {
                Ok(())
            } else {
                Err(format!("`bytes` hash to {got}, not the row's `digest` {digest}"))
            }
        }
    }
}

/// **A FILE ROW**: `file:v1`, a [`content_row`] whose body is the file's
/// clear members: `digest` or `stream_id` (exactly one), `size` (the whole
/// file's), and the private or public members of [`FileBody`].
///
/// # Errors
/// `InvalidArgument` for a digest not of the form `sha256:` and 64 lowercase
/// hex, a stream id not `file-` and 64 hex, a public body on a private room
/// or the reverse; then as [`content_row`].
pub fn file_row(
    pen: &Pen,
    address: FileAddress<'_>,
    size: u64,
    bytes: Option<&[u8]>,
    body: &FileBody<'_>,
    facts: &ContentFacts<'_>,
) -> Result<BlindDraft, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("file:v1: {m}"));
    let hex64 = |h: &str| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let mut m: Vec<(Value, Value)> = vec![(t("size"), Value::Uint(size))];
    match address {
        FileAddress::Digest(d) => {
            if !d.strip_prefix("sha256:").is_some_and(hex64) {
                return Err(bad("`digest` is `sha256:` and 64 lowercase hex"));
            }
            m.push((t("digest"), t(d)));
            // v62.0.3 (CC 5.3): a file of at most FILE_BYTES_IN_ROW_MAX bytes
            // carries its bytes in the row, exactly the bytes `digest` names
            // (the ciphertext in a private room); a larger one never does.
            check_file_bytes(d, size, bytes).map_err(|why| bad(&why))?;
            if let Some(b) = bytes {
                m.push((t("bytes"), Value::Bytes(b.to_vec())));
            }
        }
        FileAddress::Stream(sid) => {
            if !sid.strip_prefix("file-").is_some_and(hex64) {
                return Err(bad("`stream_id` is `file-` and 64 lowercase hex"));
            }
            if bytes.is_some() {
                return Err(bad("a chunked file (`stream_id`) carries no `bytes`"));
            }
            m.push((t("stream_id"), t(sid)));
        }
    }
    let private = facts.voice.value().is_some();
    match body {
        FileBody::Private {
            epoch,
            minter,
            sealed,
        } => {
            if !private {
                return Err(bad("a sealed file body belongs to a private room"));
            }
            m.push((t("epoch"), Value::Uint(*epoch)));
            m.push((t("minter"), t(minter)));
            m.push((t("sealed"), Value::Bytes(sealed.to_vec())));
        }
        FileBody::Public {
            format,
            name,
            codec,
        } => {
            if private {
                return Err(bad(
                    "a private room's file keeps its name, format and codec sealed",
                ));
            }
            m.push((t("format"), t(format)));
            m.push((t("name"), t(name)));
            if let Some(c) = codec {
                m.push((t("codec"), t(c)));
            }
        }
    }
    content_row(pen, "file:v1", &sorted_map(m), facts)
}

/// What a small file at its author's own `self` states ([`self_file`]).
#[derive(Clone, Copy, Debug)]
pub struct SelfFile<'a> {
    /// The bytes as stored and forwarded: the ciphertext. At most
    /// [`FILE_BYTES_IN_ROW_MAX`] of them, carried in the row.
    pub sealed: &'a [u8],
    /// The media type, in clear.
    pub format: &'a str,
    /// `refs.head`: for an agent's file the binding by which its owner has it
    /// (CC 2.4.1.1), which puts the row at the owner's nodes. `None` for a
    /// person's, and for an agent no one owns yet.
    pub head: Option<&'a Digest32>,
    /// `refs.also.cites`.
    pub cites: &'a [Digest32],
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
}

/// v63.8.0 (CC 3.3.13, CC 3.1.3.4) -- **A SMALL FILE AT THE AUTHOR'S OWN
/// `self`**: `file:v1` (row type `scores`), `author` and `sub` the signer's
/// identity, its bytes in the row. It reaches the author's own places and
/// nobody else, and states no name. Sealing the bytes is the caller's; so is
/// saying inside them which file it replaces. A file at `self` drops whole when
/// it is withdrawn, and a row that names a dropped one waits wherever that one
/// was never held (CC 2.7.10).
///
/// # Errors
/// `InvalidArgument` for more bytes than a row carries, or none;
/// `edition2_payload_invalid`.
pub fn self_file(pen: &Pen, f: &SelfFile<'_>) -> Result<Draft, Error> {
    use sha2::{Digest as _, Sha256};
    let bad = |m: &str| Error::InvalidArgument(format!("file:v1: {m}"));
    let size = f.sealed.len() as u64;
    if size == 0 {
        return Err(bad(
            "a file at `self` carries its bytes, and there are none",
        ));
    }
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(f.sealed)));
    check_file_bytes(&digest, size, Some(f.sealed)).map_err(|why| bad(&why))?;
    let refs = Refs {
        head: f.head,
        cites: f.cites,
        ..Refs::default()
    }
    .value();
    let mut m = vec![
        (t("dimension"), t("file:v1")),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(f.asserted_at_ms)),
        (t("cohort_scope"), t("self")),
        (
            t("body"),
            sorted_map(vec![
                (t("digest"), t(&digest)),
                (t("size"), Value::Uint(size)),
                (t("format"), t(f.format)),
                (t("bytes"), Value::Bytes(f.sealed.to_vec())),
            ]),
        ),
    ];
    if matches!(&refs, Value::Map(r) if !r.is_empty()) {
        m.push((t("refs"), refs));
    }
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family("file:v1")?,
        m,
    )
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
/// crate's answer for the room). The members the row's family blinds (CC
/// 2.6.1.10: table data read through the Kernel) are minted as disclosures;
/// the returned [`BlindDraft`] carries them beside the draft for the host to
/// hold and present (`BlindDraft::assemble`). The caller cannot opt out. `refs` roles are those stated by the rule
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
) -> Result<BlindDraft, Error> {
    let (body, disclosures) = blind_body(&stage_family(dimension)?, body)?;
    let draft = finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(dimension)?,
        content_members(pen, dimension, &body, facts, None, facts.voice.value()),
    )?;
    Ok(BlindDraft { draft, disclosures })
}

/// v62.0.3 (CC 2.6.1.10) — mint the members the row's FAMILY blinds as
/// disclosures ([`crate::federation::erasable::seal`]): each leaves the body,
/// its digest stands in the body's `redacted_claim_keys`, and its disclosure
/// is returned for the host to hold and present beside the statement.
///
/// Which members are blind is the family's, table data read through the
/// Kernel (`blind::blinds`, `blind::read`), never the caller's and never
/// decided here. A family with no blind cell mints nothing; a blind member
/// the body does not carry is nothing to mint.
fn blind_body(family_id: &str, body: &Value) -> Result<(Value, DisclosureSet), Error> {
    use crate::present::k5::blind;
    let pattern = crate::present::audience::registry_pattern(family_id);
    let Some(cell) = blind::blinds(&pattern) else {
        return Ok((body.clone(), DisclosureSet::default()));
    };
    let carried: Vec<&str> = blind::read(cell)
        .iter()
        .filter_map(|m| m.strip_prefix("body."))
        .filter(|m| body.get_text(m).is_some())
        .collect();
    if carried.is_empty() {
        return Ok((body.clone(), DisclosureSet::default()));
    }
    Ok(crate::federation::erasable::seal(body, &carried)?)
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
) -> Result<BlindDraft, Error> {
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
    let (body, disclosures) = blind_body(&family, body)?;
    let draft = finish(
        pen,
        &target.sub,
        attestation_type::SUPERSEDES,
        &family,
        content_members(
            pen,
            dimension,
            &body,
            facts,
            Some(&target.id),
            facts.voice.value(),
        ),
    )?;
    Ok(BlindDraft { draft, disclosures })
}

/// A held target statement, decoded: what a retraction or an edit copies.
pub(super) struct TargetRow {
    pub(super) family: String,
    row_type: String,
    pub(super) sub: String,
    payload: Value,
    pub(super) id: Digest32,
}

impl TargetRow {
    pub(super) fn read(statement: &[u8]) -> Result<Self, Error> {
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

    /// [`TargetRow::read`], refused where the target is not of `family`, the
    /// family the new row states (CC 2.4.1).
    pub(super) fn read_of(statement: &[u8], family: &str) -> Result<Self, Error> {
        let target = Self::read(statement)?;
        if target.family != family {
            return Err(Error::InvalidArgument(format!(
                "target statement: its family {} is not the row's family {family}",
                target.family
            )));
        }
        Ok(target)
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
    // The placement is copied whole and no wider: an id member is stated only
    // at the scope that asks for it (`community_id` at a community or an
    // affiliations placement, `family_id` at a family one).
    let scope = target.text("cohort_scope");
    if let Some(v) = &scope {
        m.push((t("cohort_scope"), t(v)));
    }
    let id_member = match scope.as_deref() {
        Some("community" | "affiliations") => Some("community_id"),
        Some("family") => Some("family_id"),
        _ => None,
    };
    if let Some(member) = id_member {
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

/// What a custody receipt ([`custody_ack`]) names.
#[derive(Clone, Copy, Debug)]
pub struct Receipt<'a> {
    /// The `file:v1` statement the receipt is about (any voice). Its
    /// `body.digest` is the blob, its `body.size` the `size` of a `here`, and
    /// its placement (`cohort_scope` and `community_id` / `family_id`) is
    /// copied: a receipt sits at its content's own scope (CC 3.1.3.3 rule 1),
    /// never one the signer chooses.
    pub file_statement: &'a [u8],
    /// `here` (the signer holds the bytes) or `none` (it holds no copy).
    pub state: crate::federation::custody_ack::CustodyState,
    /// The room's privacy as the caller states it; the file row must agree.
    /// In a private room the receipt is signed by the ROOM key the node keeps
    /// there (never its node key) and names that key's voice head.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds: the signer's instant, which orders a
    /// `none` after a `here` (Kernel `blob::held_here`).
    pub asserted_at_ms: u64,
}

/// **A CUSTODY RECEIPT**: `custody:ack:v1` (CC 3.1.3.3; CDDL rule
/// `custody-ack`), the holder's own report that it holds (`here`) or holds no
/// copy of (`none`) the blob a file row names. Authored: `author`, `iss` and
/// `sub` are the holder (`pen.iss`), the device's own key at a clear scope or
/// the room key in a private room. `evidence_refs` is exactly the blob's
/// address digest; `size` rides a `here` only.
///
/// "CIRIS has no concept of a blob without a receipt" (Kernel 0.6.6, `blob`):
/// a sender offers a blob only under its own held `here`, and a receiver takes
/// one only from a sender whose `here` it holds. After the bytes verify, the
/// receiver signs its own `here` from this draft (Edge signs no row).
///
/// The old producer of the same row was `holding_claim::holding_claim_row`
/// (the earlier form); the members are the CDDL's, and the placement is the
/// file row's.
///
/// # Errors
/// `InvalidArgument` for a statement that is not a `file:v1` row, a file with
/// no blob (a chunked file names a stream; a file of at most
/// [`FILE_BYTES_IN_ROW_MAX`] bytes carries its bytes in its row), or a room
/// privacy that is not the file row's; then as [`content_row`].
pub fn custody_ack(pen: &Pen, r: &Receipt<'_>) -> Result<Draft, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("custody:ack:v1: {m}"));
    let file = TargetRow::read(r.file_statement)?;
    if crate::present::audience::registry_pattern(&file.family) != "file:{version}" {
        return Err(bad("the statement named is not a `file:v1` row"));
    }
    let body = file
        .payload
        .get_text("body")
        .ok_or_else(|| bad("the file row has no body"))?;
    if body.get_text("bytes").is_some() {
        return Err(bad(
            "the file carries its bytes in its row: it has no blob, so no receipt (CC 5.3)",
        ));
    }
    let digest = body
        .get_text("digest")
        .and_then(Value::as_text)
        .and_then(|d| d.strip_prefix("sha256:"))
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| {
            bad("the file row names no blob `digest` (a chunked file is not received whole)")
        })?;
    let size = body
        .get_text("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("the file row states no `size`"))?;
    custody_ack_of(pen, &file, r, &digest, size)
}

/// v62.0.3 (CIRISPersist#1283) — **A CUSTODY RECEIPT FOR ONE BLOB OF A
/// CHUNKED FILE**: `custody:ack:v1` as [`custody_ack`], for a `file:v1` row
/// that names a `stream_id`, its `evidence_refs` the digest of one blob of
/// that file (its manifest or a chunk) and its `size` that blob's stored
/// size. One report per holder per blob, as v61's holding claims were per
/// chunk. The members are the CDDL's; that a chunked file's custody is
/// reported per blob is not stated in the Constitution's text (listed).
///
/// # Errors
/// `InvalidArgument` for a statement that is not a chunked `file:v1` row or
/// a room privacy that is not the file row's; then as [`content_row`].
pub fn chunk_custody_ack(
    pen: &Pen,
    r: &Receipt<'_>,
    digest: &[u8; 32],
    size: u64,
) -> Result<Draft, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("custody:ack:v1: {m}"));
    let file = TargetRow::read(r.file_statement)?;
    if crate::present::audience::registry_pattern(&file.family) != "file:{version}" {
        return Err(bad("the statement named is not a `file:v1` row"));
    }
    if file
        .payload
        .get_text("body")
        .and_then(|b| b.get_text("stream_id"))
        .is_none()
    {
        return Err(bad(
            "the file row names no `stream_id`: it is not a chunked file",
        ));
    }
    custody_ack_of(pen, &file, r, digest, size)
}

/// v63.1.0 -- **A CUSTODY RECEIPT FOR A FILE-TREE MANIFEST'S BLOB**:
/// `custody:ack:v1` as [`custody_ack`], for a `provenance:file_manifest:`
/// row (planned and served as a file row, `ask::blobs::file_row_of`), its
/// `evidence_refs` the manifest's digest and its `size` the manifest's size,
/// both read by the caller from that file reading. The manifest's bytes are a
/// blob, never inside the row, so a receipt is the same one a file row's blob
/// gets. The placement is the tree row's (`cohort_scope`).
///
/// # Errors
/// `InvalidArgument` for a statement that is not a file-tree manifest row or
/// a room privacy that is not the row's; then as [`content_row`].
pub fn tree_custody_ack(
    pen: &Pen,
    r: &Receipt<'_>,
    digest: &[u8; 32],
    size: u64,
) -> Result<Draft, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("custody:ack:v1: {m}"));
    let tree = TargetRow::read(r.file_statement)?;
    if tree.family
        != ciris_verify_core::namespace_match::family_id(
            crate::ask::file_trees::FILE_MANIFEST_FAMILY,
        )
    {
        return Err(bad("the statement named is not a file-tree manifest row"));
    }
    custody_ack_of(pen, &tree, r, digest, size)
}

/// v63.4.0 (CIRISServer#1074) -- **A CUSTODY RECEIPT FOR A MANIFEST'S
/// BLOB**: [`tree_custody_ack`] for a row of either manifest family
/// (CC 3.1.2.1), a `provenance:build_manifest:` row or a
/// `provenance:file_manifest:` row. Its `evidence_refs` is the manifest's
/// digest and its `size` the manifest's size, both read by the caller
/// (`ask::blobs::file_row_of`). The placement is the manifest row's
/// (`cohort_scope`). The receipt says the bytes are held; it says nothing of
/// whether the manifest stands.
///
/// # Errors
/// `InvalidArgument` for a statement of neither family or a room privacy
/// that is not the row's; then as [`content_row`].
pub fn manifest_custody_ack(
    pen: &Pen,
    r: &Receipt<'_>,
    digest: &[u8; 32],
    size: u64,
) -> Result<Draft, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("custody:ack:v1: {m}"));
    let id = ciris_verify_core::namespace_match::family_id;
    let row = TargetRow::read(r.file_statement)?;
    if row.family != id(crate::ask::builds::BUILD_MANIFEST_FAMILY)
        && row.family != id(crate::ask::file_trees::FILE_MANIFEST_FAMILY)
    {
        return Err(bad(
            "the statement named is neither a build manifest row nor a file-tree manifest row",
        ));
    }
    custody_ack_of(pen, &row, r, digest, size)
}

/// The receipt's members for `digest` of `size` bytes, at `file`'s placement.
fn custody_ack_of(
    pen: &Pen,
    file: &TargetRow,
    r: &Receipt<'_>,
    digest: &[u8; 32],
    size: u64,
) -> Result<Draft, Error> {
    use crate::federation::custody_ack::{CustodyState, CUSTODY_ACK_DIMENSION};
    let bad = |m: &str| Error::InvalidArgument(format!("custody:ack:v1: {m}"));
    if r.voice.value().is_some() != file.voice().is_some() {
        return Err(bad(
            "the receipt's room privacy differs from the file row's",
        ));
    }
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(CUSTODY_ACK_DIMENSION)),
        (t("custody_state"), t(r.state.as_str())),
        (
            t("evidence_refs"),
            Value::Array(vec![ciris_verify_core::edition2::hash_digest_value(digest)]),
        ),
        (t("asserted_at"), Value::Uint(r.asserted_at_ms)),
    ];
    if r.state == CustodyState::Here {
        m.push((t("size"), Value::Uint(size)));
    }
    for member in ["cohort_scope", "community_id", "family_id"] {
        if let Some(v) = file.text(member) {
            m.push((t(member), t(&v)));
        }
    }
    if let Some(v) = r.voice.value() {
        m.push((
            t("refs"),
            Refs {
                voice: Some(v),
                ..Refs::default()
            }
            .value(),
        ));
    }
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(CUSTODY_ACK_DIMENSION)?,
        m,
    )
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
        /// v63.7.0 (CC 2.6.1.4) — further heads (`refs.further_heads`): the
        /// grant is read at the roster all of them give together. Where the
        /// recipient and the minter are seated at no one head
        /// ([`crate::ask::key_grants::GrantRecipient`] says so). Else empty.
        further_heads: &'a [Digest32],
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
        /// v63.7.0 (CC 2.6.1.4) — further heads (`refs.further_heads`): the
        /// grant is read at the roster all of them give together. Where the
        /// recipient and the minter are seated at no one head
        /// ([`crate::ask::key_grants::GrantRecipient`] says so). Else empty.
        further_heads: &'a [Digest32],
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
    /// `cohort_scope` federation: the revocation of an occurrence placed at the
    /// commons states the scope it ends.
    Federation,
    /// `cohort_scope` species (commons).
    Species,
    /// `cohort_scope` biosphere (commons).
    Biosphere,
    /// `cohort_scope` affiliations, with its `community_id` (targeted room).
    Affiliations(&'a str),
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
    /// A stream's key at an epoch. The reading judges the signer against
    /// the `owner` it names; the binding of that owner to the stream is not
    /// yet readable (nothing held names a stream's writer), so a concluding
    /// stream grant is never "this key holds stream X" by the stream id alone.
    Stream {
        /// The stream.
        stream_id: &'a str,
        /// The epoch index.
        epoch: u64,
        /// The stream's owner (an identity reference).
        owner: &'a str,
    },
}

/// v62.3.0 (CIRISPersist#1323; CC rc23 3.3.2) — whom a key grant is to: the
/// voice (`sub`), the one key of it the wrap is made to (`recipient_key`),
/// and the newest heads the sealer holds of the voice's key roster, in which
/// that key is seated (`refs.also.cites`; the Constitution's ruling of
/// 2026-12-07: a key is the voice's only where such a head is in the row's
/// causal past). Read them with [`crate::ask::seats::wrap_set_to`] (a room)
/// or [`crate::ask::seats::devices_of`] (a person). `roster` is empty only
/// where the key IS the voice and the voice has no roster (an agent's, a
/// node's seat).
#[derive(Clone, Copy, Debug)]
pub struct GrantTo<'a> {
    /// The recipient voice: the person, or a private room's seated voice.
    pub voice: &'a str,
    /// The one key of the voice the wrap is made to.
    pub key: &'a str,
    /// The heads of the voice's key roster that seats `key` (a self roster
    /// for an identity key, the voice roster for a room key), cited.
    pub roster: &'a [RowId],
}

/// **A KEY GRANT**: `key_grant:{axis}:v1` (row type `scores`, authored by the
/// sealer), one row per recipient KEY per call. v62.3.0 (CIRISPersist#1323;
/// CC rc23 3.3.2): `sub` is the recipient VOICE (the person where a roster
/// seats identity keys; in a private room the seated room voice, named by its
/// first room key) and `recipient_key` the one key of that voice the wrap is
/// made to. A later device of the voice gets new rows of the same mint;
/// nothing is re-wrapped. Whether the voice is seated and the key is the
/// voice's is the roster's reading ([`crate::ask::key_grants`]): a row that
/// fails it is held and concludes nothing.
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
/// roster read). One row per recipient KEY of each seated voice after a
/// roster change, the voice, the key and the roster head that seats it
/// ([`GrantTo`]) as the caller read them;
/// `epoch` is supplied by the caller (it is a room-level counter
/// whose next value is an answer over the room's rows, never computed here).
/// `refs` are stated only for `PrivateRoom` (the voice head); otherwise none.
///
/// `Engine::emit_key_grant` is the earlier producer: it wraps inside persist
/// and states `score`, `confidence` and the placement members; this draft
/// states the members of the CDDL rule `key-grant` only.
///
/// # Errors
/// `InvalidArgument` for a `wrap_algorithm` outside [`WRAP_ALGORITHMS`], one
/// other than `x25519_mlkem768_aes256_gcm_hkdf_sha256` on the content axis,
/// or an empty `wrapped_dek`; `edition2_payload_invalid` from persist's own check.
pub fn key_grant(
    pen: &Pen,
    to: &GrantTo<'_>,
    axis: &GrantAxis<'_>,
    placement: &GrantAt<'_>,
    wrap_algorithm: &str,
    wrapped_dek: &[u8],
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    key_grant_signed(
        pen,
        &[],
        to,
        axis,
        placement,
        wrap_algorithm,
        wrapped_dek,
        asserted_at_ms,
    )
}

/// [`key_grant`] by a signer that is NOT the first key of its voice (an added
/// device, a second room key). The grant is read at its own causal past: the
/// signer speaks for the sealer (the content's writer, the epoch's minter)
/// only where the row's past holds the signer's seating. `signer_roster` is
/// the heads of the SIGNER's own voice roster (the minter's self roster, or the
/// room-key roster of its voice) and is cited beside the recipient's
/// (`refs.also.cites`), so a grant signed by a device added after the room was
/// founded concludes. A signer that is the first key of its voice, or a node
/// or agent that is its own identity, passes `&[]` ([`key_grant`]).
///
/// # Errors
/// As [`key_grant`].
#[allow(clippy::too_many_arguments)]
pub fn key_grant_signed(
    pen: &Pen,
    signer_roster: &[RowId],
    to: &GrantTo<'_>,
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
    // A content grant is kept in the at-rest grant table, which takes one wrap
    // algorithm; the epoch and stream axes take both.
    if matches!(axis, GrantAxis::Content { .. })
        && wrap_algorithm != crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2
    {
        return Err(Error::InvalidArgument(format!(
            "key_grant: a content grant takes wrap_algorithm {:?}, not {wrap_algorithm:?}",
            crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2
        )));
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
    m.push((t("recipient_key"), t(to.key)));
    m.push((t("wrap_algorithm"), t(wrap_algorithm)));
    m.push((t("wrapped_dek"), Value::Bytes(wrapped_dek.to_vec())));
    m.push((t("asserted_at"), Value::Uint(asserted_at_ms)));
    // The recipient voice's roster head, cited so the key is the voice's in
    // the row's causal past (CC rc23 3.3.2, the Constitution's ruling).
    let mut cites: Vec<Digest32> = to.roster.iter().map(|r| r.0).collect();
    for r in signer_roster {
        if !cites.contains(&r.0) {
            cites.push(r.0);
        }
    }
    match placement {
        GrantAt::SelfScope => {
            m.push((t("cohort_scope"), t("self")));
            if !cites.is_empty() {
                m.push((
                    t("refs"),
                    Refs {
                        cites: &cites,
                        ..Refs::default()
                    }
                    .value(),
                ));
            }
        }
        GrantAt::Room {
            kind,
            id,
            head,
            further_heads,
        } => {
            let (_, scope, room_member) = kind.parts();
            m.push((t("cohort_scope"), t(scope)));
            m.push((t(room_member), t(id)));
            m.push((
                t("refs"),
                Refs {
                    head: Some(head),
                    further_heads,
                    cites: &cites,
                    ..Refs::default()
                }
                .value(),
            ));
        }
        GrantAt::PrivateRoom {
            kind,
            id,
            head,
            further_heads,
            voice,
        } => {
            let (_, scope, room_member) = kind.parts();
            m.push((t("cohort_scope"), t(scope)));
            m.push((t(room_member), t(id)));
            m.push((
                t("refs"),
                Refs {
                    head: Some(head),
                    further_heads,
                    voice: Some(VoiceRef::plain(set_of(&[**voice]))),
                    cites: &cites,
                    ..Refs::default()
                }
                .value(),
            ));
        }
    }
    finish(
        pen,
        to.voice,
        attestation_type::SCORES,
        &stage_family(&dimension)?,
        m,
    )
}

/// **A HOLDER'S FORWARD**: an epoch grant by a member who holds the epoch, to
/// another key of its OWN voice. As [`key_grant`], and the row also CITES
/// `entitling`, the grant the author's voice holds of the same mint (the
/// minter's grant to the voice, or a forward that cites it). A forward
/// concludes only where that grant is in the row's own causal past, so a
/// grant the node merely holds, and does not cite, entitles nothing. The id
/// goes under `refs.also.cites`, beside the voice's roster heads.
///
/// # Errors
/// As [`key_grant`].
#[allow(clippy::too_many_arguments)]
pub fn forward_grant(
    pen: &Pen,
    signer_roster: &[RowId],
    to: &GrantTo<'_>,
    entitling: &RowId,
    axis: &GrantAxis<'_>,
    placement: &GrantAt<'_>,
    wrap_algorithm: &str,
    wrapped_dek: &[u8],
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    let mut roster = to.roster.to_vec();
    if !roster.contains(entitling) {
        roster.push(*entitling);
    }
    key_grant_signed(
        pen,
        signer_roster,
        &GrantTo {
            roster: &roster,
            ..*to
        },
        axis,
        placement,
        wrap_algorithm,
        wrapped_dek,
        asserted_at_ms,
    )
}

/// One key-grant draft per `(recipient, wrapped_dek)`, in order. A
/// convenience over [`key_grant`]: nothing is chosen or filtered.
///
/// # Errors
/// The first refusal of [`key_grant`].
pub fn key_grants(
    pen: &Pen,
    recipients: &[(GrantTo<'_>, &[u8])],
    axis: &GrantAxis<'_>,
    placement: &GrantAt<'_>,
    wrap_algorithm: &str,
    asserted_at_ms: u64,
) -> Result<Vec<Draft>, Error> {
    recipients
        .iter()
        .map(|(to, dek)| {
            key_grant(
                pen,
                to,
                axis,
                placement,
                wrap_algorithm,
                dek,
                asserted_at_ms,
            )
        })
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
        for_key_id,
        revoked_at_ms,
        effective_at_ms,
        head,
        further_heads,
        cites,
        trusted_through,
        asserted_at_ms,
    } = *e;
    if cites.is_empty() {
        return Err(Error::InvalidArgument("evict_device: no cites".into()));
    }
    check_trusted_through("evict_device", trusted_through)?;
    let mut refs = vec![
        (t("head"), row_ref(head)),
        (t("also"), sorted_map(vec![(t("cites"), set_of(cites))])),
    ];
    if !further_heads.is_empty() {
        refs.push((t("further_heads"), set_of(further_heads)));
    }
    if !trusted_through.is_empty() {
        refs.push((t("trusted_through"), set_of(trusted_through)));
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
        GrantPlacement::Federation => m.push((t("cohort_scope"), t("federation"))),
        GrantPlacement::Species => m.push((t("cohort_scope"), t("species"))),
        GrantPlacement::Biosphere => m.push((t("cohort_scope"), t("biosphere"))),
        GrantPlacement::Affiliations(id) => {
            m.push((t("cohort_scope"), t("affiliations")));
            m.push((t("community_id"), t(id)));
        }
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
    if let Some(k) = for_key_id {
        if !matches!(placement, GrantPlacement::SelfScope) {
            return Err(Error::InvalidArgument(
                "evict_device: an addressed revocation is at `self` (CC 6.1.9)".into(),
            ));
        }
        m.push((t("for_key_id"), t(k)));
    }
    let family = ciris_verify_core::namespace_match::family_id("identity:occurrence_revocation");
    finish(pen, occurrence_key_id, attestation_type::SCORES, &family, m)
}

/// The most tips a `refs.trusted_through` names (Verify's cap).
pub use crate::federation::edition2::produce::TRUSTED_THROUGH_MAX;

/// Refuse more than [`TRUSTED_THROUGH_MAX`] tips at draft time, as the door
/// refuses them at admission (`trusted_through_too_many`).
fn check_trusted_through(what: &str, tips: &[Digest32]) -> Result<(), Error> {
    if tips.len() > TRUSTED_THROUGH_MAX {
        return Err(Error::InvalidArgument(format!(
            "{what}: {}: {} tips, at most {TRUSTED_THROUGH_MAX}",
            crate::federation::edition2::produce::TRUSTED_THROUGH_TOO_MANY,
            tips.len()
        )));
    }
    Ok(())
}

/// The inputs of [`revoke_key`].
#[derive(Clone, Copy, Debug)]
pub struct KeyRevocation<'a> {
    /// The key revoked (the row's `sub`): its identity reference.
    pub revoked_key: &'a str,
    /// `revoked_after`, POSIX ms: the revocation ends the key's rows after
    /// this instant. `None` is revoke-all.
    pub revoked_after_ms: Option<u64>,
    /// Where the revocation is placed: `cohort_scope` is REQUIRED (the
    /// commons or a room), `Federation` for a key revoked mesh-wide.
    pub placement: GrantPlacement<'a>,
    /// `refs.also.cites`: rows this revocation has in its past. A key that
    /// revokes ITSELF must name here the room acceptances and founding records
    /// its person keeps: a row it only trusts is not in its past, and the
    /// person loses the room. A removal by the person's other devices needs
    /// none of them.
    ///
    /// v63.5.0 (Kernel 0.9.1; CC 2.4.1.1 "An end is a cut") — with a
    /// `revoked_after_ms`, name here the acts and owner bindings of the key that
    /// are to stand. One not named stands only at the nodes that held it before
    /// this revocation, so nodes may answer differently for good; its own date
    /// holds nothing up.
    pub cites: &'a [Digest32],
    /// `refs.trusted_through` (CC R1, M10.6): the revoked key's newest rows
    /// held good, at most 64 ([`TRUSTED_THROUGH_MAX`]). Empty names none: no
    /// row of the key reaches past the revocation.
    pub trusted_through: &'a [Digest32],
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
}

/// **A KEY REVOCATION** (`key:revocation:v1`, CC 2.4.1.1; row type
/// `scores`, family `key:revocation`): authored by the revoker (`author` and
/// `iss` are `pen.iss`), `sub` the revoked key. Only a revocation the key
/// signs itself ends its liveness at the door; any other is a standing claim
/// the readers weigh. A key revoking another is the caller's act; persist
/// decides none of it.
///
/// `refs.trusted_through` (M10.6): the revoked key's newest rows held good,
/// from [`crate::Engine::trusted_through_of`] (from the rows held, as
/// `consent_refs` is). Persist had no producer for this row before 62.0.5.
///
/// # Errors
/// `InvalidArgument` for more than 64 tips (`trusted_through_too_many`), a
/// `sub` that is no identity reference; `edition2_payload_invalid` where the
/// row fails the check.
pub fn revoke_key(pen: &Pen, r: &KeyRevocation<'_>) -> Result<Draft, Error> {
    revoke_key_naming(pen, r, None)
}

/// **THE OWNER'S REVOCATION OF A NODE KEY** (`key:revocation:v1`, CC 2.4.1.1
/// "Who may revoke a key"; Kernel 0.6.25): the same row as [`revoke_key`] with
/// `refs.head` naming the owner-binding `binding` it ends. Signed by the owner
/// key or a key of the owner's person, it ends that binding and no other: the
/// node key stays live and unowned, and a later first binding stands.
///
/// v63.4.0 (CC 2.4.1.1: "Only the key's own revocation ends its liveness,
/// and only it carries `revoked_after`") -- the row carries no
/// `revoked_after`: one given in `r` is refused. The row is a key revocation,
/// so it is placed where the node key's record is placed, and every node
/// that holds the record receives it. To end a binding addressed to one
/// contact and tell nobody else, withdraw the binding ([`claim_withdraw`]).
///
/// v63.9.0 -- refused at `self`: a binding kept there is known to the person
/// alone, and this row would name them to everybody who holds the node key's
/// record. Such a binding is withdrawn ([`claim_withdraw`]).
///
/// # Errors
/// As [`revoke_key`]; `InvalidArgument` for a `revoked_after_ms`, and for
/// [`GrantPlacement::SelfScope`].
pub fn revoke_owner_binding(
    pen: &Pen,
    r: &KeyRevocation<'_>,
    binding: &Digest32,
) -> Result<Draft, Error> {
    if r.revoked_after_ms.is_some() {
        return Err(Error::InvalidArgument(
            "revoke_owner_binding: an owner's revocation carries no `revoked_after` (CC 2.4.1.1)"
                .into(),
        ));
    }
    if matches!(r.placement, GrantPlacement::SelfScope) {
        return Err(Error::InvalidArgument(
            "revoke_owner_binding: a binding kept at `self` is ended by its withdrawal \
             (claim_withdraw); a key revocation goes to everybody who holds the key's record"
                .into(),
        ));
    }
    revoke_key_naming(pen, r, Some(binding))
}

fn revoke_key_naming(
    pen: &Pen,
    r: &KeyRevocation<'_>,
    binding: Option<&Digest32>,
) -> Result<Draft, Error> {
    check_trusted_through("revoke_key", r.trusted_through)?;
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t("key:revocation:v1")),
        (t("asserted_at"), Value::Uint(r.asserted_at_ms)),
    ];
    if let Some(after) = r.revoked_after_ms {
        m.push((t("revoked_after"), Value::Uint(after)));
    }
    match r.placement {
        GrantPlacement::SelfScope => m.push((t("cohort_scope"), t("self"))),
        GrantPlacement::Federation => m.push((t("cohort_scope"), t("federation"))),
        GrantPlacement::Species => m.push((t("cohort_scope"), t("species"))),
        GrantPlacement::Biosphere => m.push((t("cohort_scope"), t("biosphere"))),
        GrantPlacement::Affiliations(id) => {
            m.push((t("cohort_scope"), t("affiliations")));
            m.push((t("community_id"), t(id)));
        }
        GrantPlacement::Group(kind, id) | GrantPlacement::PrivateRoom(kind, id, _) => {
            let (_, scope, room_member) = kind.parts();
            m.push((t("cohort_scope"), t(scope)));
            m.push((t(room_member), t(id)));
        }
    }
    if !r.trusted_through.is_empty() || !r.cites.is_empty() || binding.is_some() {
        m.push((
            t("refs"),
            Refs {
                head: binding,
                cites: r.cites,
                trusted_through: r.trusted_through,
                ..Refs::default()
            }
            .value(),
        ));
    }
    finish(
        pen,
        r.revoked_key,
        attestation_type::SCORES,
        "key:revocation",
        m,
    )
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
    /// `for_key_id`: the contact an ADDRESSED occurrence's revocation is for
    /// (the pair the occurrence stated); with [`GrantPlacement::SelfScope`].
    pub for_key_id: Option<&'a str>,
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
    /// `refs.trusted_through` (CC R1, M10.6; pre14): the newest rows of the
    /// evicted key held good, at most 64 ([`TRUSTED_THROUGH_MAX`]; 65 is
    /// `trusted_through_too_many`). A row of the key this does not reach (and
    /// that is not in the end's past) speaks for no party for a reader that
    /// holds the eviction. [`crate::Engine::trusted_through_of`] computes it
    /// from the rows held; empty states none (the eviction holds no row of
    /// the key good).
    pub trusted_through: &'a [Digest32],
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
/// INPUTS THE CALLER SUPPLIES. `at`: where the edge is placed (REQUIRED, no
/// default). `attached_head`: the object id of the bundle in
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
    at: &BindingScope<'_>,
) -> Result<Draft, Error> {
    accept_root_citing(
        pen,
        root,
        attached_head,
        trust_classes,
        asserted_at_ms,
        at,
        &[],
    )
}

/// v63.1.0 -- [`accept_root`] citing `cites` (`refs.also.cites`): the roster
/// row(s) that seat the signing key under the identity it signs as, so the
/// seat is in the edge's own causal past (a row signed as an identity by one
/// of its keys reads for that identity only then).
///
/// # Errors
/// As [`accept_root`].
#[allow(clippy::too_many_arguments)]
pub fn accept_root_citing(
    pen: &Pen,
    root: &str,
    attached_head: Option<&Digest32>,
    trust_classes: &[&str],
    asserted_at_ms: u64,
    at: &BindingScope<'_>,
    cites: &[Digest32],
) -> Result<Draft, Error> {
    const DIM: &str = "trust:accepts:v1";
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(DIM)),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
    ];
    // CC 2.1 at pre12: `cohort_scope` REQUIRED; the family takes self, a
    // family, a room or the commons. The CALLER chooses.
    let (cohort, id) = at.members();
    m.push((t("cohort_scope"), t(cohort)));
    if let Some((member, v)) = id {
        m.push((t(member), t(v)));
    }
    if !cites.is_empty() {
        m.push((
            t("refs"),
            sorted_map(vec![(
                t("also"),
                sorted_map(vec![(t("cites"), set_of(cites))]),
            )]),
        ));
    }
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

/// v62.9.0 — **WITHDRAW an acceptance of a root**: a `withdraws` naming a held
/// `trust:accepts:v1` edge (`refs.target`), so the signer no longer accepts
/// that root. The `trust:{job}:{version}` family has the `withdraw` verb and
/// CC 3.2 reads "the edge withdrawn" as `NotRooted`. The edge has no room
/// roster and no voice, so the row names no `refs.head` and no voice; its
/// family, `sub` (the lineage) and placement are the edge's, and it carries
/// no `dimension`.
///
/// Refused when the statement is not a `delegates_to` of the acceptance
/// dimension, or `pen.iss` is not the edge's author.
///
/// # Errors
/// `InvalidArgument` as above; `edition2_payload_invalid` when persist's own
/// payload check refuses it.
pub fn accept_root_withdraw(
    pen: &Pen,
    acceptance_statement: &[u8],
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    let target = TargetRow::read(acceptance_statement)?;
    if target.row_type != attestation_type::DELEGATES_TO
        || target.text("dimension").as_deref() != Some("trust:accepts:v1")
    {
        return Err(Error::InvalidArgument(
            "accept_root_withdraw: the target is not a trust:accepts:v1 acceptance".into(),
        ));
    }
    target.require_author(pen)?;
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
    ];
    for member in ["cohort_scope", "community_id", "family_id"] {
        if let Some(v) = target.text(member) {
            m.push((t(member), t(&v)));
        }
    }
    m.push((
        t("refs"),
        Refs {
            target: Some(&target.id),
            ..Refs::default()
        }
        .value(),
    ));
    finish(
        pen,
        &target.sub,
        attestation_type::WITHDRAWS,
        &target.family,
        m,
    )
}

/// A set of text members as the wire carries a set: sorted by encoding,
/// refused when one is repeated or the set is empty.
fn text_set(what: &str, items: &[&str]) -> Result<Value, Error> {
    let mut v: Vec<Value> = items.iter().map(|c| t(c)).collect();
    v.sort_by_key(cde::encode);
    let n = v.len();
    v.dedup();
    if v.len() != n || v.is_empty() {
        return Err(Error::InvalidArgument(format!(
            "edition2_payload_invalid: {what} must be a non-empty set with no repeat"
        )));
    }
    Ok(Value::Array(v))
}

/// The scope tokens a pipeline's grant may hold (CC 3.1.2.1, CC 4.2.1
/// bound 1): any other is `pipeline_grant_out_of_role`.
///
/// v62.8.0 (CC rc24, `trust-confers`): `infra:attest`, or any of
/// `infra:attest:provenance:build_manifest`,
/// `infra:attest:provenance:file_manifest` and
/// `infra:attest:agent_files:build`, and no other.
pub const PIPELINE_GRANT_SCOPES: &[&str] = &[
    "infra:attest",
    "infra:attest:provenance:build_manifest",
    "infra:attest:provenance:file_manifest",
    "infra:attest:agent_files:build",
];

/// The refusal of a pipeline grant naming any other scope token.
pub const PIPELINE_GRANT_OUT_OF_ROLE: &str = "pipeline_grant_out_of_role";

/// v62.6.0 (CIRISPersist#1325; CC 3.1.2.1, CC 2.6.1.4) — what a build
/// manifest row states.
#[derive(Clone, Debug)]
pub struct BuildManifest<'a> {
    /// The dimension's `{target}`: the target triple, as the blob states it.
    pub target: &'a str,
    /// `build.project`, as the blob and the pipeline's grant state it.
    pub project: &'a str,
    /// `build.version`, as the blob states it.
    pub version: &'a str,
    /// `build.manifest_hash`: the SHA-256 of the manifest blob.
    pub manifest_hash: &'a Digest32,
    /// `build.manifest_size`: the blob's length in bytes, at least 1.
    pub manifest_size: u64,
    /// `refs.head`: the bundle in force when the row is signed (the one the
    /// pipeline's grant names, or a later bundle of its lineage).
    pub head: &'a Digest32,
    /// `refs.also.stands_on`: the owner's acceptance of the grant the row
    /// stands on, where known.
    pub stands_on: Option<&'a Digest32>,
    /// A later row of the same (project, version, target) by the same
    /// signer: the statement of the earlier row it supersedes (`refs.target`
    /// is its row id). Refused where that row is of another family.
    pub supersedes: Option<&'a [u8]>,
    /// `refs.also.cites` (CC 3.1.2.1, "Builds that compose"): the manifest
    /// rows of the builds this one is made of; each must stand for this row
    /// to. New in 62.8.0: a compile-time change for a struct literal.
    pub cites: &'a [Digest32],
    /// `asserted_at`, POSIX ms: the manifest's signed instant.
    pub asserted_at_ms: u64,
}

/// **A BUILD MANIFEST ROW** (CC 3.1.2.1): family
/// `provenance:build_manifest:{target}`, dimension
/// `provenance:build_manifest:{target}:v1`, row type `scores` (or
/// `supersedes` naming the earlier row). Signed by the build pipeline, which
/// is its `author` and its `sub`. It states the closed `build` descriptor
/// {project, version, manifest_hash, manifest_size}, the blob's digest in
/// `evidence_refs`, and the bundle in force in `refs.head`. The blob itself
/// is unsigned: the row's signature covers its digest, and it is kept
/// beside the row (`Engine::put_build_manifest_bytes`). Whether the row
/// STANDS is Verify's reading (`ask::builds::build_standing`).
///
/// # Errors
/// `edition2_payload_invalid` for a `manifest_size` of 0 or an unregistered
/// dimension; `InvalidArgument` for a `supersedes` that is no row statement of
/// this row's family; what persist's own check refuses.
pub fn build_manifest(pen: &Pen, b: &BuildManifest<'_>) -> Result<Draft, Error> {
    if b.manifest_size == 0 {
        return Err(Error::InvalidArgument(
            "edition2_payload_invalid: build.manifest_size must be at least 1".into(),
        ));
    }
    let dim = format!("provenance:build_manifest:{}:v1", b.target);
    let family = stage_family(&dim)?;
    let earlier = b
        .supersedes
        .map(|st| TargetRow::read_of(st, &family))
        .transpose()?;
    let digest = ciris_verify_core::edition2::hash_digest_value(b.manifest_hash);
    let build = sorted_map(vec![
        (t("project"), t(b.project)),
        (t("version"), t(b.version)),
        (t("manifest_hash"), digest.clone()),
        (t("manifest_size"), Value::Uint(b.manifest_size)),
    ]);
    let stands_on: Vec<Digest32> = b.stands_on.copied().into_iter().collect();
    let m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(&dim)),
        (t("build"), build),
        (t("evidence_refs"), Value::Array(vec![digest])),
        // v62.6.1 — the family is placed at the commons
        // (`manifests/family_placement.tsv`), and the door requires the
        // placement stated (CC 2.1): a build row is public, at `federation`.
        (t("cohort_scope"), t("federation")),
        (t("asserted_at"), Value::Uint(b.asserted_at_ms)),
        (
            t("refs"),
            Refs {
                head: Some(b.head),
                target: earlier.as_ref().map(|e| &e.id),
                stands_on: &stands_on,
                cites: b.cites,
                ..Refs::default()
            }
            .value(),
        ),
    ];
    let row_type = if earlier.is_some() {
        attestation_type::SUPERSEDES
    } else {
        attestation_type::SCORES
    };
    finish(pen, &pen.iss, row_type, &family, m)
}

/// v62.8.0 (CIRISPersist#1325; CC rc24, 3.1.2.1) — what a file-tree manifest
/// row states: the build manifest's members (`tree` for `build`), and the
/// manifest rows of the builds it bundles.
#[derive(Clone, Debug)]
pub struct FileManifest<'a> {
    /// The dimension's `{target}`.
    pub target: &'a str,
    /// `tree.project`, as the blob and the pipeline's grant state it.
    pub project: &'a str,
    /// `tree.version`, as the blob states it.
    pub version: &'a str,
    /// `tree.manifest_hash`: the SHA-256 of the `ciris-file-manifest/1` blob.
    pub manifest_hash: &'a Digest32,
    /// `tree.manifest_size`: the blob's length in bytes, at least 1.
    pub manifest_size: u64,
    /// `refs.head`: the bundle in force when the row is signed.
    pub head: &'a Digest32,
    /// `refs.also.stands_on`: the owner's acceptance of the grant the row
    /// stands on ([`crate::ask::accord_root::KeyConfers::Yes`] carries it).
    pub stands_on: Option<&'a Digest32>,
    /// `refs.also.cites`: "a manifest row of a build that bundles other
    /// builds MUST name, under `refs.also.cites`, the manifest row of each
    /// build it bundles" (CC rc24, 3.1.2.1, "Builds that compose").
    pub cites: &'a [Digest32],
    /// A later row of the same (project, version, target) by the same
    /// signer: the statement of the earlier row it supersedes (`refs.target`
    /// is its row id). Refused where that row is of another family.
    pub supersedes: Option<&'a [u8]>,
    /// `asserted_at`, POSIX ms: the manifest's signed instant, which the blob
    /// does not state.
    pub asserted_at_ms: u64,
}

/// **A FILE-TREE MANIFEST ROW** (CC rc24, 3.1.2.1): family
/// `provenance:file_manifest:{target}`, dimension
/// `provenance:file_manifest:{target}:v1`, row type `scores` (or
/// `supersedes` naming the earlier row). Built as [`build_manifest`] is, with
/// the closed `tree` descriptor {project, version, manifest_hash,
/// manifest_size} in place of `build`: the blob's digest in `evidence_refs`,
/// the bundle in force in `refs.head`, the acceptance in `refs.also.stands_on`.
/// The blob itself is unsigned and is kept beside the row
/// (`Engine::put_file_tree_bytes`). Whether the row STANDS is Verify's
/// reading (`ask::file_trees::file_tree_standing`).
///
/// # Errors
/// `edition2_payload_invalid` for a `manifest_size` of 0 or an unregistered
/// dimension; `InvalidArgument` for a `supersedes` that is no row statement of
/// this row's family; what persist's own check refuses.
pub fn file_manifest(pen: &Pen, f: &FileManifest<'_>) -> Result<Draft, Error> {
    if f.manifest_size == 0 {
        return Err(Error::InvalidArgument(
            "edition2_payload_invalid: tree.manifest_size must be at least 1".into(),
        ));
    }
    let dim = format!("provenance:file_manifest:{}:v1", f.target);
    let family = stage_family(&dim)?;
    let earlier = f
        .supersedes
        .map(|st| TargetRow::read_of(st, &family))
        .transpose()?;
    let digest = ciris_verify_core::edition2::hash_digest_value(f.manifest_hash);
    let tree = sorted_map(vec![
        (t("project"), t(f.project)),
        (t("version"), t(f.version)),
        (t("manifest_hash"), digest.clone()),
        (t("manifest_size"), Value::Uint(f.manifest_size)),
    ]);
    let stands_on: Vec<Digest32> = f.stands_on.copied().into_iter().collect();
    let m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(&dim)),
        (t("tree"), tree),
        (t("evidence_refs"), Value::Array(vec![digest])),
        (t("cohort_scope"), t("federation")),
        (t("asserted_at"), Value::Uint(f.asserted_at_ms)),
        (
            t("refs"),
            Refs {
                head: Some(f.head),
                target: earlier.as_ref().map(|e| &e.id),
                stands_on: &stands_on,
                cites: f.cites,
                ..Refs::default()
            }
            .value(),
        ),
    ];
    let row_type = if earlier.is_some() {
        attestation_type::SUPERSEDES
    } else {
        attestation_type::SCORES
    };
    finish(pen, &pen.iss, row_type, &family, m)
}

/// v62.8.0 (CIRISPersist#1325; CC rc24, 3.1.2.1, CC#279) — what an
/// **approval of a file tree** states: the pipeline vouches that the tree
/// whose blob has this digest is the one an agent build ships.
#[derive(Clone, Debug)]
pub struct BuildApproval<'a> {
    /// The dimension's `{target}`: the one the tree blob names.
    pub target: &'a str,
    /// The tree blob's digest (`evidence_refs`): the blob's `project` must be
    /// one the pipeline's grant lists.
    pub tree_hash: &'a Digest32,
    /// `refs.head`: a bundle of the pipeline grant's lineage.
    pub head: &'a Digest32,
    /// `refs.also.stands_on`: the owner's acceptance of the pipeline's grant.
    pub stands_on: &'a Digest32,
    /// `refs.also.cites`: the manifest row of the build the agent runs on.
    pub build_row: &'a Digest32,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
}

/// **AN AGENT-FILES BUILD APPROVAL** (CC rc24, 3.1.2.1): a `scores` row of
/// family `agent_files:build:{target}`, dimension
/// `agent_files:build:{target}:v1`, signed by the pipeline. It states the
/// tree blob's digest in `evidence_refs`, `refs.head`, `refs.also.stands_on`
/// (the owner's acceptance) and `refs.also.cites` (the build's manifest row);
/// no descriptor, no score and no `subject_key_ids`. `cohort_scope` is
/// `federation`. Whether it STANDS is Verify's reading
/// (`ask::file_trees::approval_standing`).
///
/// # Errors
/// An unregistered dimension; what persist's own check refuses.
pub fn build_approval(pen: &Pen, a: &BuildApproval<'_>) -> Result<Draft, Error> {
    let dim = format!("agent_files:build:{}:v1", a.target);
    let digest = ciris_verify_core::edition2::hash_digest_value(a.tree_hash);
    let m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(&dim)),
        (t("evidence_refs"), Value::Array(vec![digest])),
        (t("cohort_scope"), t("federation")),
        (t("asserted_at"), Value::Uint(a.asserted_at_ms)),
        (
            t("refs"),
            Refs {
                head: Some(a.head),
                stands_on: &[*a.stands_on],
                cites: &[*a.build_row],
                ..Refs::default()
            }
            .value(),
        ),
    ];
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(&dim)?,
        m,
    )
}

/// **A PIPELINE GRANT** (the accord's bless of a CI build-signing key, CC
/// 3.1.2.1, CC 4.2.1): `trust:confers:v1` (row type `delegates_to`, family
/// `trust:{job}:{version}`), `sub` the pipeline's key by identity-ref.
///
/// WHO SIGNS. A counted row: no `author`. Each statement is one holder's
/// voice over the one payload; the voices are the holders of the bundle
/// named in `refs.head`, counted at a strict majority (CC 4.2.1). No voice
/// issues it. This draft is the voice of `pen`, a holder; the others are
/// [`further_voice`] drafts. The pipeline's own key never signs it. Whether
/// it stands is the crate's (`ask::root::grant_in_force`), and it confers
/// nothing until the owner of the pipeline's key accepts it
/// ([`grant_acceptance`]).
///
/// The members are those of the CDDL rule `trust-confers`
/// (`family_payloads_v2.cddl`, CC rc23): `dimension`, `scope` (a set;
/// [`PIPELINE_GRANT_SCOPES`] only), `projects` (a set of at least one
/// project name), `cohort_scope` (`federation`, required on every row: CC
/// ruling C23), `refs.head` (the bundle in force) and `asserted_at`. The
/// key record is not cited. A serve node has no grant row: its standing is
/// the bundle's own `serve_nodes` (a later bundle moves it).
///
/// # Errors
/// [`PIPELINE_GRANT_OUT_OF_ROLE`] for any other scope token;
/// `edition2_payload_invalid` for an empty or repeated scope or project set,
/// or what persist's own check refuses.
pub fn pipeline_grant(
    pen: &Pen,
    key: &str,
    scope: &[&str],
    projects: &[&str],
    head: &Digest32,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    const DIM: &str = "trust:confers:v1";
    if let Some(bad) = scope.iter().find(|s| !PIPELINE_GRANT_SCOPES.contains(s)) {
        return Err(Error::InvalidArgument(format!(
            "{PIPELINE_GRANT_OUT_OF_ROLE}: {bad:?} is no pipeline scope ({PIPELINE_GRANT_SCOPES:?})"
        )));
    }
    let m = vec![
        (t("dimension"), t(DIM)),
        (t("scope"), text_set("scope", scope)?),
        (t("projects"), text_set("projects", projects)?),
        (t("cohort_scope"), t("federation")),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
        (
            t("refs"),
            Refs {
                head: Some(head),
                ..Refs::default()
            }
            .value(),
        ),
    ];
    finish(
        pen,
        key,
        attestation_type::DELEGATES_TO,
        &stage_family(DIM)?,
        m,
    )
}

/// **THE OWNER'S ACCEPTANCE OF A GRANT** (CC 3.1.2.1, CC 4.2.1):
/// `membership:acceptance:v1` (row type `scores`, family
/// `membership:.stage`) at `cohort_scope` `federation`, in no room.
///
/// WHO SIGNS. A person: the owner of the key the grant names (`author` =
/// `pen.iss`), never the grantee's own key (CDDL `membership-reply`).
///
/// The members: `author`, `dimension`, `cohort_scope` (`federation`),
/// `refs.answers` (the grant), `refs.also.cites` (exactly one live owner
/// binding of the grantee's key, placed at `federation`) and `asserted_at`.
/// No `group`, no `group_kind`, no head, no target. `sub` is the GRANTEE, the
/// key the grant names (CC ruling C22, 2026-12-01).
///
/// # Errors
/// [`ACCEPTANCE_BY_GRANTEE`] when `pen` is the grantee's own key;
/// `edition2_payload_invalid` when the row fails persist's own payload check.
pub fn grant_acceptance(
    pen: &Pen,
    grantee: &str,
    grant: &Digest32,
    owner_binding: &Digest32,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    const DIM: &str = "membership:acceptance:v1";
    if pen.iss == grantee {
        return Err(Error::InvalidArgument(format!(
            "{ACCEPTANCE_BY_GRANTEE}: the grantee {grantee} never signs the acceptance of its own grant"
        )));
    }
    let refs = sorted_map(vec![
        (t("answers"), row_ref(grant)),
        (
            t("also"),
            sorted_map(vec![(t("cites"), set_of(&[*owner_binding]))]),
        ),
    ]);
    let m = vec![
        (t("author"), t(&pen.iss)),
        (t("dimension"), t(DIM)),
        (t("cohort_scope"), t("federation")),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
        (t("refs"), refs),
    ];
    finish(
        pen,
        grantee,
        attestation_type::SCORES,
        &stage_family(DIM)?,
        m,
    )
}

/// The token a producer names when asked to state a grant's acceptance under
/// the grantee's own key (CC 3.1.2.1: the owner answers). The door admits such
/// a row; it concludes nothing (Verify's reading).
pub const ACCEPTANCE_BY_GRANTEE: &str = "acceptance_by_grantee";

/// The dimension of a root grant (`trust-confers`).
pub const GRANT_DIMENSION: &str = "trust:confers:v1";

// ---------------------------------------------------------------------------
// Key records, owner bindings, occurrences (round 10)
// ---------------------------------------------------------------------------

/// The facts a ROOM key's `key:record` adds to the member set of any key's
/// record (CDDL `key-record`: `room`, `kem_xwing_pubkey`, `seat_commitment`;
/// KERNEL_ANSWERS_SEAT.md section 25).
#[derive(Clone, Copy, Debug)]
pub struct RoomKeyFacts<'a> {
    /// The room (a group id) the key belongs to.
    pub room: &'a str,
    /// The room's kind: the record is placed in its room (CC 2.1 at pre12:
    /// `cohort_scope` REQUIRED; `community` with `community_id`, or `family`
    /// with `family_id`). The caller says which; it is not read off the id.
    pub kind: GroupKind,
    /// The key's X-Wing public key, 1216 bytes.
    pub kem_xwing_pubkey: &'a [u8],
    /// The commitment the key's binding opens (a hash-digest, 32 bytes).
    pub seat_commitment: &'a Digest32,
    /// `None` for a voice's FIRST room key (`iss` = the key's own identity
    /// reference, no earlier record). `Some(voice)` for a FURTHER room key: the
    /// record's `iss` and `author` are the voice (section 25 item 2).
    pub voice: Option<&'a str>,
}

/// What a `key:record` states.
#[derive(Clone, Copy, Debug)]
pub struct KeyRecord<'a> {
    /// The key the record is about.
    pub key: &'a ciris_crypto::composite::CompositePublicKey,
    /// The identity set (`user`, `agent`, `node`, ...; REQUIRED, non-empty).
    pub identity_types: &'a [&'a str],
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// `valid_until`, POSIX ms. A `node` or `agent` record asked none ends at
    /// `asserted_at` plus the longest a record may run
    /// (`emit::key_record_end`, CC 2.4.1.1); a `user` record carries none.
    pub valid_until_ms: Option<u64>,
    /// The custody evidence object (`attestation_evidence`), where there is one.
    pub evidence: Option<&'a serde_json::Value>,
    /// The room-key members, for a room key's record.
    pub room: Option<RoomKeyFacts<'a>>,
    /// The identity the record is issued under, where it is not the key's own:
    /// a person issuing a device key's record (the device add). `None` for a
    /// self-issued record. A room key's `voice` takes precedence.
    pub issuer: Option<&'a str>,
}

/// **A KEY RECORD**: `key:record` (row type `scores`), `sub` the key's identity
/// reference, `kid` its thumbprint. Authored by the key itself, so the key's
/// own composite key signs the draft (a node, an agent, a person's genesis key,
/// a hardware-custodied key).
///
/// The members are those `emit::self_key_record_payload` states for a node, an
/// agent or a person (what `Engine::register_self_federation_key` and
/// `ceremony::key_record_draft` write): `key`, `identity_type`, `asserted_at`,
/// `author`, the end per `emit::key_record_end`, and the evidence. A room key's
/// record also states `room`, `kem_xwing_pubkey` and `seat_commitment`
/// (vector `rec.q/q` of `seat.private.removed_room_key_not_reseated`); a
/// record names no voice head and no `refs`.
///
/// A key record is the key's own statement about itself, so it keeps the key's
/// own reference as `iss` and `author` unless a person issues it
/// ([`KeyRecord::issuer`]) or it is a room key's further record.
///
/// A rotation record (one naming the earlier record in `refs.target`) is not
/// produced: the earlier code has no producer for it.
///
/// # Errors
/// `edition2_payload_invalid` for an empty identity set, evidence that is not an
/// object, an X-Wing key that is not 1216 bytes, or what persist's own check
/// refuses.
pub fn key_record(r: &KeyRecord<'_>) -> Result<Draft, Error> {
    use crate::federation::edition2::emit::{key_record_end, key_record_payload, with_member};
    use ciris_verify_core::edition2::{identity_ref, thumbprint};
    let kid = thumbprint(r.key);
    let own = identity_ref(&kid);
    let iss = r
        .room
        .and_then(|f| f.voice)
        .or(r.issuer)
        .unwrap_or(&own)
        .to_owned();
    let mut payload = key_record_payload(
        r.key,
        r.identity_types,
        &iss,
        r.asserted_at_ms,
        key_record_end(r.identity_types, r.asserted_at_ms, r.valid_until_ms),
        r.evidence,
    )
    .map_err(|e| produce_error("key_record", e))?;
    if let Some(f) = r.room {
        if f.kem_xwing_pubkey.len() != 1216 {
            return Err(Error::InvalidArgument(
                "edition2_payload_invalid: key_record: kem_xwing_pubkey is 1216 bytes".into(),
            ));
        }
        let (_, scope, room_member) = f.kind.parts();
        for (name, v) in [
            ("room", t(f.room)),
            ("cohort_scope", t(scope)),
            (room_member, t(f.room)),
            (
                "kem_xwing_pubkey",
                Value::Bytes(f.kem_xwing_pubkey.to_vec()),
            ),
            (
                "seat_commitment",
                Value::Array(vec![
                    Value::Nint(15),
                    Value::Bytes(f.seat_commitment.to_vec()),
                ]),
            ),
        ] {
            payload = with_member(payload, name, v).map_err(|e| produce_error("key_record", e))?;
        }
    }
    draft_row(
        &kid,
        &iss,
        &own,
        attestation_type::SCORES,
        crate::federation::edition2::emit::KEY_RECORD_FAMILY,
        &payload,
    )
    .map_err(|e| produce_error("key_record", e))
}

/// Where an owner binding is placed: one of the seven `cohort_scope` values of
/// the CDDL, with the id member the scope needs (`community_id` for
/// community and affiliations, `family_id` for family; none for the rest).
/// REQUIRED: Verify refuses a binding that states none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingScope<'a> {
    /// `self`.
    SelfScope,
    /// `family`, with its `family_id`.
    Family(&'a str),
    /// `community`, with its `community_id`.
    Community(&'a str),
    /// `affiliations`, with a `community_id`.
    Affiliations(&'a str),
    /// `species`.
    Species,
    /// `biosphere`.
    Biosphere,
    /// `federation`: what a serve seat's owner binding is carried at
    /// (CC 3.1.3.2).
    Federation,
}

impl<'a> BindingScope<'a> {
    /// v63.7.0 (CC 2.1) — the placement of a `cohort_scope` word and the group
    /// id it asks.
    ///
    /// # Errors
    /// `edition2_payload_invalid` for a word outside the seven, a group id
    /// missing where the scope asks one, or one given where it asks none.
    pub fn of(cohort_scope: &str, group: Option<&'a str>) -> Result<Self, Error> {
        let bad = |m: String| Error::InvalidArgument(format!("edition2_payload_invalid: {m}"));
        match (cohort_scope, group) {
            ("self", None) => Ok(BindingScope::SelfScope),
            ("family", Some(i)) => Ok(BindingScope::Family(i)),
            ("community", Some(i)) => Ok(BindingScope::Community(i)),
            ("affiliations", Some(i)) => Ok(BindingScope::Affiliations(i)),
            ("species", None) => Ok(BindingScope::Species),
            ("biosphere", None) => Ok(BindingScope::Biosphere),
            ("federation", None) => Ok(BindingScope::Federation),
            ("family" | "community" | "affiliations", None) => Err(bad(format!(
                "cohort_scope {cohort_scope:?} names its group"
            ))),
            ("self" | "species" | "biosphere" | "federation", Some(_)) => {
                Err(bad(format!("cohort_scope {cohort_scope:?} names no group")))
            }
            _ => Err(bad(format!("{cohort_scope:?} is no cohort_scope"))),
        }
    }

    /// The `cohort_scope` word and the id member the scope needs.
    pub(crate) fn members(&self) -> (&'static str, Option<(&'static str, &str)>) {
        match self {
            BindingScope::SelfScope => ("self", None),
            BindingScope::Family(i) => ("family", Some(("family_id", *i))),
            BindingScope::Community(i) => ("community", Some(("community_id", *i))),
            BindingScope::Affiliations(i) => ("affiliations", Some(("community_id", *i))),
            BindingScope::Species => ("species", None),
            BindingScope::Biosphere => ("biosphere", None),
            BindingScope::Federation => ("federation", None),
        }
    }
}

/// **AN OWNER BINDING**, the owner's statement: `ownership:{relation}:{target_kind}:{version}`
/// (`delegates_to`), `delegation_purpose` = `owner_binding`, `sub` the bound
/// node. Authored by the owner (`author` = `pen.iss`): the caller has the
/// OWNER's key sign it. The NODE's own voice over the same payload is
/// [`further_voice`] over the assembled statement, signed by the node's key
/// (the family model's second signer, `bound_node`).
///
/// Members, as `Engine::owner_binding_draft` states them: `dimension`,
/// `delegation_purpose`, `scope` (the `infra:*` tokens as a SET, sorted, no
/// repeat), `cohort_scope`, `author`, `asserted_at`; plus the id member the
/// scope needs. The `scope` list is the caller's: `infra:*` tokens only, at
/// least one.
///
/// # Errors
/// `InvalidArgument` for no scope token or a token outside `infra:*`;
/// `edition2_payload_invalid` from persist's own check.
pub fn owner_binding(
    pen: &Pen,
    node: &str,
    infra_scopes: &[String],
    at: &BindingScope<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    owner_binding_for(pen, node, infra_scopes, at, None, asserted_at_ms)
}

/// v62.3.0 (CC rc23 2.6.8, CC 5.4.6, 6.1.9) — the one contact an owner
/// binding is addressed to (`for_key_id`), and the code the contact was added
/// from (`contact_code`, the FedCode exactly as handed, `CIRIS-V4-…`). The
/// code rides only an addressed binding, so it lives here.
#[derive(Clone, Copy, Debug)]
pub struct Addressed<'a> {
    /// The contact (`for_key_id`).
    pub contact: &'a str,
    /// The FedCode the contact was added from, if any. Unsigned, no
    /// authority: the signature says only that this is the code handed over.
    pub contact_code: Option<&'a str>,
}

/// [`owner_binding`] addressed to one contact ([`Addressed`]): at `self` only,
/// and the row's audience is the owner's self and that contact. `None` is
/// [`owner_binding`].
///
/// # Errors
/// As [`owner_binding`]; `InvalidArgument` for an addressed binding not at
/// `self`.
pub fn owner_binding_for(
    pen: &Pen,
    node: &str,
    infra_scopes: &[String],
    at: &BindingScope<'_>,
    to: Option<&Addressed<'_>>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    if infra_scopes.is_empty() || infra_scopes.iter().any(|s| !s.starts_with("infra:")) {
        return Err(Error::InvalidArgument(format!(
            "owner binding: its scope is infra:* tokens only, and at least one; got {infra_scopes:?}"
        )));
    }
    let scope = crate::federation::self_at_login::scope_set(infra_scopes);
    let scope = Value::Array(scope.iter().map(|s| t(s)).collect());
    binding_row(pen, node, Some(scope), at, to, asserted_at_ms)
}

/// v63.12.0 (CC 2.6.1.4, CC 3.1.1) — **THE OWNER BINDING OF AN AGENT**, the owner's statement:
/// [`owner_binding`] with the agent's own leaf (`ownership:responsible_party:agent:v1`) and no
/// `scope`, for what an agent may do is its template's (CC 2.7.11). `agent` is the agent's first
/// key; its own voice over the same payload is [`further_voice`], as a node's is.
///
/// Every reader of an owner binding here reads both leaves, and a binding of an agent's key with
/// the node's leaf goes on standing as the agent's. A release before 63.12.0 keeps this row and
/// reads the agent's owner from it, and its `submit_owner_binding` refuses it.
///
/// # Errors
/// `edition2_payload_invalid` from persist's own check.
pub fn owner_binding_of_agent(
    pen: &Pen,
    agent: &str,
    at: &BindingScope<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    binding_row(pen, agent, None, at, None, asserted_at_ms)
}

/// An owner binding: a node's with its `scope`, an agent's without one.
fn binding_row(
    pen: &Pen,
    key: &str,
    scope: Option<Value>,
    at: &BindingScope<'_>,
    to: Option<&Addressed<'_>>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    use crate::federation::types::owner_binding as ob;
    let dimension = match scope {
        Some(_) => ob::DIMENSION,
        None => ob::DIMENSION_OF_AGENT,
    };
    let mut m = vec![
        (t("dimension"), t(dimension)),
        (t("delegation_purpose"), t(ob::PURPOSE)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
    ];
    m.extend(scope.map(|scope| (t("scope"), scope)));
    let (cohort, id) = at.members();
    if to.is_some() && !matches!(at, BindingScope::SelfScope) {
        return Err(Error::InvalidArgument(
            "owner binding: an addressed binding is at `self` (CC 6.1.9)".into(),
        ));
    }
    m.push((t("cohort_scope"), t(cohort)));
    if let Some(a) = to {
        m.push((t("for_key_id"), t(a.contact)));
        if let Some(code) = a.contact_code {
            m.push((t("contact_code"), t(code)));
        }
    }
    if let Some((member, v)) = id {
        m.push((t(member), t(v)));
    }
    finish(
        pen,
        key,
        attestation_type::DELEGATES_TO,
        &stage_family(dimension)?,
        m,
    )
}

/// A node's transport members on an `identity:occurrence` row (CC 3.3.6.2): the
/// Reticulum link keys, the app name and aspects. The `destination_hash` is
/// DERIVED from them by Verify's `transport_binding::compute_destination_hash`.
#[derive(Clone, Debug)]
pub struct OccurrenceTransport<'a> {
    /// Reticulum X25519 public key.
    pub reticulum_x25519_pubkey: &'a [u8],
    /// Reticulum Ed25519 public key.
    pub reticulum_ed25519_pubkey: &'a [u8],
    /// The destination's app name.
    pub app_name: &'a str,
    /// The destination's aspects.
    pub aspects: &'a [String],
    /// `transit_xwing_pubkey` (1216 bytes), if any.
    pub transit_xwing_pubkey: Option<&'a [u8]>,
    /// `onion_hop_xwing_pubkey` (1216 bytes), if any.
    pub onion_hop_xwing_pubkey: Option<&'a [u8]>,
}

/// Which `identity:occurrence` row this is.
#[derive(Clone, Copy, Debug)]
pub enum OccurrenceKind<'a> {
    /// A node's own route row: `author`, `identity_key_id` and
    /// `occurrence_key_id` are the node's own key (the self pair, one
    /// statement).
    SelfRoute,
    /// A device added under a person: the occurrence key's own statement plus
    /// the person's counted voices. `bound_key_types` is the identity set of the
    /// key being bound (from its key record); a `node` or `agent` key, or the
    /// `agent` device class, is refused: an occurrence never binds a machine to
    /// a person (CC 3.3.6).
    DeviceUnderPerson {
        /// The identity types of the bound key.
        bound_key_types: &'a [&'a str],
    },
    /// v63.8.0 (CC 3.3.6): a key of an agent, authored by the agent's owner and
    /// bound under the agent's own identity, with the key's own statement: a
    /// further key, one per place the agent runs in beside its first, or its
    /// first key, whose row adds no key and states its content keys.
    /// [`crate::ask::agent_keys::add`] drafts one from the rows held.
    KeyOfAgent,
}

/// What an `identity:occurrence` row states.
#[derive(Clone, Debug)]
pub struct Occurrence<'a> {
    /// Self route or device add.
    pub kind: OccurrenceKind<'a>,
    /// The identity the occurrence speaks for.
    pub identity_key_id: &'a str,
    /// The occurrence key (the row's `sub`).
    pub occurrence_key_id: &'a str,
    /// `phone | laptop | server | embedded | agent | service`.
    pub device_class: &'a str,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// `valid_until`, POSIX ms.
    pub valid_until_ms: Option<u64>,
    /// The hardware attestation's bytes.
    pub hardware_attestation: Option<&'a [u8]>,
    /// The content-KEM keys `(x25519, ml_kem_768)`.
    pub encryption_pubkeys: Option<(&'a [u8], &'a [u8])>,
    /// The route members.
    pub transport: Option<OccurrenceTransport<'a>>,
    /// `dial_hints`, most preferred first (Verify's encoder writes them).
    pub dial_hints: &'a [ciris_verify_core::edition2::fedcode::Hint],
    /// `refs.head`: the identity's current self-roster head (the rule crate's
    /// answer). REQUIRED.
    pub head: &'a Digest32,
    /// `refs.further_heads`, for a forked roster.
    pub further_heads: &'a [Digest32],
    /// `refs.also.cites`: for a device add, the device's key record, when given.
    pub cites: &'a [Digest32],
    /// `room_binding_xwing_pubkey` (1216 bytes: ML-KEM-768 then X25519), the
    /// device's key an invitation into a private room is sealed to (CC
    /// 3.3.6.1). Neither half may be another KEM half on the row.
    pub room_binding_xwing_pubkey: Option<&'a [u8]>,
    /// `for_key_id`: the one contact an ADDRESSED occurrence is for (CC 5.4.6,
    /// 6.1.9). With `at` [`BindingScope::SelfScope`] the row's audience is the
    /// signer's self and that contact. `None` for every other row.
    pub for_key_id: Option<&'a str>,
    /// Where the row is placed (CC 2.1 at pre12: `cohort_scope` REQUIRED; the
    /// first bundle's seat bindings alone state none). The CALLER says which:
    /// an occurrence may sit at self, a family, a room, or the commons
    /// (`manifests/family_placement.tsv`). A node's own route is `self` unless
    /// a LIVE owner binding of that node sits at `federation` (CC 5.4.6): a
    /// caller that places its own route decides nothing, it asks
    /// [`crate::ask::occurrence_plan::self_route`] (or `own_route_scope`),
    /// which reads the held bindings.
    pub at: BindingScope<'a>,
}

/// **AN OCCURRENCE ROW**: `identity:occurrence` (row type `scores`), `sub` the
/// occurrence key. It states the `cohort_scope` of [`Occurrence::at`]. `author` is the identity
/// itself (a node's own route, the self pair), the person authoring the add, or
/// the owner of the agent a further key is added to.
///
/// For [`OccurrenceKind::SelfRoute`] the one statement is the node's own: `pen`
/// is the node's pen, and `identity_key_id` = `occurrence_key_id` = `pen.iss`.
/// For [`OccurrenceKind::DeviceUnderPerson`] this draft is the person's voice
/// (`pen.iss` = `identity_key_id`, signed by a live key of the person's roster);
/// the occurrence key's own statement is [`further_voice`] over it, signed by
/// the device's key, and further roster voices likewise.
/// For [`OccurrenceKind::KeyOfAgent`] it is the owner's voice, and the
/// added key's own statement is [`further_voice`] over it.
///
/// The members and the derived destination hash are those of
/// `occurrence::bind_payload` (CC 3.3.6).
///
/// # Errors
/// `InvalidArgument` for a self route whose three keys are not one, a device
/// add that binds a machine to a person, a key added to an agent by the agent
/// (`agent_occurrence_not_owner_authored`) or naming no owner binding
/// (`agent_occurrence_unowned`), or an add that carries a transport member
/// (`occurrence_transport_not_node`); `edition2_payload_invalid` for an
/// X-Wing key that is not 1216 bytes, hints Verify will not write, a
/// destination hash that does not derive, or what persist's check refuses.
pub fn occurrence(pen: &Pen, o: &Occurrence<'_>) -> Result<Draft, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("identity:occurrence: {m}"));
    // CC 3.3.6.2: only a node carries a transport binding; a key added under a
    // person or an agent states no address (`occurrence_transport_not_node`).
    let no_transport = |what: &str| {
        if o.transport.is_none() && o.dial_hints.is_empty() {
            return Ok(());
        }
        Err(Error::InvalidArgument(format!(
            "identity:occurrence: {}: {what} carries no transport \
             member (`transport_destination`, `transit_xwing_pubkey`, \
             `onion_hop_xwing_pubkey`, `onion_relay`, `dial_hints`); only a node carries \
             a transport binding (CC 3.3.6.2)",
            crate::federation::malformed_row::OCCURRENCE_TRANSPORT_NOT_NODE
        )))
    };
    match o.kind {
        OccurrenceKind::SelfRoute => {
            if o.identity_key_id != o.occurrence_key_id || pen.iss != o.occurrence_key_id {
                return Err(bad(
                    "a self route's author, identity and occurrence are the signer's own key",
                ));
            }
        }
        OccurrenceKind::DeviceUnderPerson { bound_key_types } => {
            if pen.iss != o.identity_key_id {
                return Err(bad("a device add is authored by the identity"));
            }
            let machine = bound_key_types
                .iter()
                .any(|k| matches!(*k, "node" | "agent"));
            if machine || o.device_class == "agent" {
                return Err(Error::InvalidArgument(
                    "identity:occurrence: an occurrence never binds a node or agent key to a \
                     person (CC 3.3.6)"
                        .into(),
                ));
            }
            no_transport("a device under a person")?;
        }
        OccurrenceKind::KeyOfAgent => {
            use crate::federation::malformed_row::{
                AGENT_OCCURRENCE_NOT_OWNER_AUTHORED, AGENT_OCCURRENCE_UNOWNED,
            };
            if pen.iss == o.identity_key_id || pen.iss == o.occurrence_key_id {
                return Err(bad(&format!(
                    "{AGENT_OCCURRENCE_NOT_OWNER_AUTHORED}: a key is added to an agent by the \
                     agent's owner (CC 3.3.6)"
                )));
            }
            if o.identity_key_id == o.occurrence_key_id && o.encryption_pubkeys.is_none() {
                return Err(bad(
                    "an agent's first key is its identity and is not added: a row about it states \
                     its content keys (`encryption_pubkeys`)",
                ));
            }
            if o.device_class != crate::ask::agent_keys::DEVICE_CLASS {
                return Err(bad(
                    "the `device_class` of an agent's key is `agent` (CC 3.3.6)",
                ));
            }
            if o.cites.is_empty() {
                return Err(bad(&format!(
                    "{AGENT_OCCURRENCE_UNOWNED}: it names the owner binding the owner acts under \
                     in `refs.also.cites`"
                )));
            }
            no_transport("an agent's key")?;
        }
    }
    // CC 5.4.6: one shared check with the bind path (`occurrence::bind_payload`).
    crate::federation::edition2::occurrence::check_dial_hints_placement(
        Some(o.at.members().0),
        !o.dial_hints.is_empty(),
    )?;
    let invalid = |m: String| Error::InvalidArgument(format!("edition2_payload_invalid: {m}"));
    let mut m: Vec<(Value, Value)> = vec![
        (t("asserted_at"), Value::Uint(o.asserted_at_ms)),
        (t("author"), t(&pen.iss)),
        (t("identity_key_id"), t(o.identity_key_id)),
        (t("occurrence_key_id"), t(o.occurrence_key_id)),
        (t("device_class"), t(o.device_class)),
    ];
    let (cohort, id) = o.at.members();
    m.push((t("cohort_scope"), t(cohort)));
    if let Some((member, v)) = id {
        m.push((t(member), t(v)));
    }
    if let Some(k) = o.for_key_id {
        if !matches!(o.at, BindingScope::SelfScope) {
            return Err(bad("an addressed occurrence is at `self` (CC 6.1.9)"));
        }
        m.push((t("for_key_id"), t(k)));
    }
    if let Some(u) = o.valid_until_ms {
        m.push((t("valid_until"), Value::Uint(u)));
    }
    if let Some(h) = o.hardware_attestation {
        m.push((t("hardware_attestation"), Value::Bytes(h.to_vec())));
    }
    if let Some((x, k)) = o.encryption_pubkeys {
        m.push((
            t("encryption_pubkeys"),
            sorted_map(vec![
                (t("x25519"), Value::Bytes(x.to_vec())),
                (t("ml_kem_768"), Value::Bytes(k.to_vec())),
            ]),
        ));
    }
    if let Some(tr) = &o.transport {
        let dest = ciris_verify_core::transport_binding::compute_destination_hash(
            tr.app_name,
            tr.aspects,
            tr.reticulum_x25519_pubkey,
            tr.reticulum_ed25519_pubkey,
        )
        .ok_or_else(|| {
            invalid("`transport_destination`: the destination hash does not derive".into())
        })?;
        m.push((
            t("transport_destination"),
            sorted_map(vec![
                (
                    t("reticulum_x25519_pubkey"),
                    Value::Bytes(tr.reticulum_x25519_pubkey.to_vec()),
                ),
                (
                    t("reticulum_ed25519_pubkey"),
                    Value::Bytes(tr.reticulum_ed25519_pubkey.to_vec()),
                ),
                (t("app_name"), t(tr.app_name)),
                (
                    t("aspects"),
                    Value::Array(tr.aspects.iter().map(|a| t(a)).collect()),
                ),
                (t("destination_hash"), Value::Bytes(dest.to_vec())),
            ]),
        ));
        for (name, key) in [
            (
                crate::federation::self_at_login::TRANSIT_XWING_PUBKEY_MEMBER,
                tr.transit_xwing_pubkey,
            ),
            (
                crate::federation::self_at_login::ONION_HOP_XWING_PUBKEY_MEMBER,
                tr.onion_hop_xwing_pubkey,
            ),
        ] {
            if let Some(k) = key {
                m.push((t(name), Value::Bytes(k.to_vec())));
            }
        }
    }
    if let Some(k) = o.room_binding_xwing_pubkey {
        use crate::federation::self_at_login::{
            check_xwing_halves, XWingKeyRole, XWingPublicKey, ROOM_BINDING_XWING_PUBKEY_MEMBER,
        };
        let key = XWingPublicKey::from_bytes(k).ok_or_else(|| {
            invalid(format!(
                "`{ROOM_BINDING_XWING_PUBKEY_MEMBER}` is {} bytes, not 1216",
                k.len()
            ))
        })?;
        let mut others: Vec<&[u8]> = Vec::new();
        if let Some((x, kem)) = o.encryption_pubkeys {
            others.push(x);
            others.push(kem);
        }
        if let Some(tr) = &o.transport {
            others.push(tr.reticulum_x25519_pubkey);
            others.push(tr.reticulum_ed25519_pubkey);
            for xw in [tr.transit_xwing_pubkey, tr.onion_hop_xwing_pubkey]
                .into_iter()
                .flatten()
            {
                if xw.len() == 1216 {
                    others.push(&xw[..1184]);
                    others.push(&xw[1184..]);
                }
            }
        }
        check_xwing_halves(XWingKeyRole::RoomBinding, &key, others).map_err(|r| {
            Error::InvalidArgument(format!(
                "{}: a half of `{ROOM_BINDING_XWING_PUBKEY_MEMBER}` is another KEM key on the row",
                r.as_str()
            ))
        })?;
        m.push((
            t(ROOM_BINDING_XWING_PUBKEY_MEMBER),
            Value::Bytes(k.to_vec()),
        ));
    }
    if !o.dial_hints.is_empty() {
        m.push((
            t("dial_hints"),
            ciris_verify_core::edition2::dial_hints_value(o.dial_hints)
                .map_err(|e| invalid(format!("`dial_hints`: {e:?}")))?,
        ));
    }
    let mut refs = vec![(t("head"), row_ref(o.head))];
    if !o.further_heads.is_empty() {
        refs.push((t("further_heads"), set_of(o.further_heads)));
    }
    if !o.cites.is_empty() {
        refs.push((t("also"), sorted_map(vec![(t("cites"), set_of(o.cites))])));
    }
    m.push((t("refs"), sorted_map(refs)));
    finish(
        pen,
        o.occurrence_key_id,
        attestation_type::SCORES,
        crate::federation::edition2::occurrence::OCCURRENCE_FAMILY,
        m,
    )
}

// ---------------------------------------------------------------------------
// The Agent's deferrals and identity amendments (CC 3.1.5; rc21 ruling)
// ---------------------------------------------------------------------------

/// The members every deferral-plane row states: the dimension, the author,
/// `asserted_at`, scope `self`, and the room the deferral is raised in
/// (`community_id`, a pair or room id) where there is one.
fn self_members(pen: &Pen, dimension: &str, asserted_at_ms: u64) -> Vec<(Value, Value)> {
    cell_members(pen, dimension, DeferralCell::Steward, asserted_at_ms)
}

/// v63.7.0 (CC 3.1.9, CC 4.3) — **the cell a deferral stays in**: "a hard case
/// goes up the chain it came down and to nobody outside it". Where a matter AROSE
/// decides nothing and is not on the row: what the deferral is about travels in
/// the request's own content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferralCell<'a> {
    /// The steward's own devices (`cohort_scope` `self`): the usual case.
    Steward,
    /// The seated Wise Authority is ANOTHER person: the smallest group that
    /// holds the steward and that person, such as their family or a room of two.
    /// Everybody in it reads that the agent deferred, so a larger one is wrong,
    /// the room the matter arose in included, unless it is the smallest they
    /// share.
    SharedWithWiseAuthority {
        /// A family or a room.
        kind: GroupKind,
        /// Its group id.
        id: &'a str,
    },
}

fn cell_members(
    pen: &Pen,
    dimension: &str,
    cell: DeferralCell<'_>,
    asserted_at_ms: u64,
) -> Vec<(Value, Value)> {
    let mut m = vec![
        (t("dimension"), t(dimension)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
    ];
    match cell {
        DeferralCell::Steward => m.push((t("cohort_scope"), t("self"))),
        DeferralCell::SharedWithWiseAuthority { kind, id } => {
            m.extend(room_placement(kind, id));
        }
    }
    m
}

/// **A DEFERRAL REQUEST**: `deferral:request:v1` (row type `scores`), the
/// agent's own row about itself (`sub` = the agent): `deferral_id` and
/// `reason_digest` (the reason text stays local). Signed by the agent's key.
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload check.
pub fn deferral_request(
    pen: &Pen,
    deferral_id: &str,
    reason_digest: &Digest32,
    cell: DeferralCell<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    deferral_request_citing(pen, deferral_id, reason_digest, cell, asserted_at_ms, &[])
}

/// v63.8.0 -- [`deferral_request`] by a further key of an agent, with the row
/// that adds the key (`refs.also.cites`; [`crate::ask::party::seating_cites`]).
/// The answer names the request, and an [`identity_amendment`] names the answer,
/// so the adding is in the past of all three.
///
/// # Errors
/// As [`deferral_request`].
pub fn deferral_request_citing(
    pen: &Pen,
    deferral_id: &str,
    reason_digest: &Digest32,
    cell: DeferralCell<'_>,
    asserted_at_ms: u64,
    cites: &[Digest32],
) -> Result<Draft, Error> {
    const DIM: &str = "deferral:request:v1";
    let mut m = cell_members(pen, DIM, cell, asserted_at_ms);
    m.push((t("deferral_id"), t(deferral_id)));
    m.push((
        t("reason_digest"),
        ciris_verify_core::edition2::hash_digest_value(reason_digest),
    ));
    if !cites.is_empty() {
        let refs = Refs {
            cites,
            ..Refs::default()
        };
        m.push((t("refs"), refs.value()));
    }
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(DIM)?,
        m,
    )
}

/// The five bands a person may declare about themselves (CC 3.4.11): the
/// coarse `minor` and the four finer ones. `level` is reserved and refused.
pub const AGE_SELF_DECLARED_BANDS: &[&str] = &["minor", "under_13", "13_15", "16_17", "adult"];

/// **A SELF-DECLARED AGE BAND**: `age_self_declared:band:{band}:v1` (row type
/// `scores`), a person's own row about themselves (`sub` = the signer),
/// placed at `self` ONLY: no placement parameter (CC ruling 2026-12-04).
/// Admission is the door's own: a row signed by another key is held, never
/// read. `expires_at_ms` is optional.
///
/// # Errors
/// `edition2_payload_invalid` for a band outside the five (including
/// `level`) or a row that fails persist's own payload check.
pub fn age_self_declared(
    pen: &Pen,
    band: &str,
    asserted_at_ms: u64,
    expires_at_ms: Option<u64>,
) -> Result<Draft, Error> {
    if !AGE_SELF_DECLARED_BANDS.contains(&band) {
        return Err(Error::InvalidArgument(format!(
            "edition2_payload_invalid: {band:?} is not an age band (minor, under_13, 13_15, 16_17, adult)"
        )));
    }
    let dim = format!("age_self_declared:band:{band}:v1");
    let mut m = self_members(pen, &dim, asserted_at_ms);
    if let Some(e) = expires_at_ms {
        m.push((t("expires_at"), Value::Uint(e)));
    }
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(&dim)?,
        m,
    )
}

/// The Wise Authority's answer to a deferral request.
#[derive(Clone, Copy, Debug)]
pub enum DeferralAnswer<'a> {
    /// Approved; for an identity amendment, the digest of the exact text
    /// approved.
    Approved {
        /// `amendment_digest`.
        amendment_digest: Option<&'a Digest32>,
    },
    /// Rejected.
    Rejected,
}

/// **A DEFERRAL RESPONSE**: `deferral:response:approved:v1` or
/// `deferral:response:rejected:v1`, signed by the Wise Authority (the node
/// owner's own key: never the node, never a delegated session). `sub` is the
/// agent the request is about; the request is named under `refs.answers`;
/// `deferral_id` and `cell` are the request's.
///
/// `head` (v62.0.3) is written as `refs.head`: the row the attester's seat is
/// read at (CC 4.3: "the newest its signer holds of the record that seats
/// it"; the kernel's `amendment::profile` reads the seat there, through
/// [`crate::ask::seats::deferral_seat_at`]). A response with no head reads as
/// unseated, so an amendment it authorises is
/// `identity_amendment_unauthorized`.
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload check.
#[allow(clippy::too_many_arguments)]
pub fn deferral_response(
    pen: &Pen,
    agent: &str,
    request: &Digest32,
    head: Option<&Digest32>,
    deferral_id: &str,
    answer: DeferralAnswer<'_>,
    cell: DeferralCell<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    let dim = match answer {
        DeferralAnswer::Approved { .. } => "deferral:response:approved:v1",
        DeferralAnswer::Rejected => "deferral:response:rejected:v1",
    };
    let mut m = cell_members(pen, dim, cell, asserted_at_ms);
    m.push((t("deferral_id"), t(deferral_id)));
    if let DeferralAnswer::Approved {
        amendment_digest: Some(d),
    } = answer
    {
        m.push((
            t("amendment_digest"),
            ciris_verify_core::edition2::hash_digest_value(d),
        ));
    }
    m.push((
        t("refs"),
        Refs {
            head,
            answers: Some(request),
            ..Refs::default()
        }
        .value(),
    ));
    finish(pen, agent, attestation_type::SCORES, &stage_family(dim)?, m)
}

/// **AN IDENTITY AMENDMENT**: `identity_amendment:v1`, the agent's own row
/// (`sub` = the agent): `amendment_digest`, the approving response under
/// `refs.also.cites` (exactly one), and the previous amendment under
/// `refs.prev` (absent on the base link). Signed by the agent's key.
///
/// # Errors
/// `edition2_payload_invalid` when the row fails persist's own payload check.
pub fn identity_amendment(
    pen: &Pen,
    amendment_digest: &Digest32,
    authorized_by: &Digest32,
    prev: Option<&Digest32>,
    cell: DeferralCell<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    const DIM: &str = "identity_amendment:v1";
    let mut m = cell_members(pen, DIM, cell, asserted_at_ms);
    m.push((
        t("amendment_digest"),
        ciris_verify_core::edition2::hash_digest_value(amendment_digest),
    ));
    let mut refs: Vec<(Value, Value)> = Vec::new();
    if let Some(p) = prev {
        refs.push((t("prev"), row_ref(p)));
    }
    refs.push((
        t("also"),
        sorted_map(vec![(t("cites"), set_of(&[*authorized_by]))]),
    ));
    m.push((t("refs"), sorted_map(refs)));
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(DIM)?,
        m,
    )
}

/// v62.0.3 — the legal bases a duty holder's notice may rest on (CC 3.3.2's
/// closed `legal-basis` set less `steward_purge`, which is a counted row:
/// [`steward_purge_notice`]).
pub const DUTY_HOLDER_BASES: [&str; 10] = [
    "dmca512",
    "dsa_article16",
    "tvec_terrorist",
    "ncmec_csam",
    "gifct_cip",
    "community_standards",
    "perceptual_hash_csam",
    "osa_illegal_content",
    "avmsd_age_inappropriate",
    "court_order",
];

/// What a duty holder's takedown notice states (CDDL rule `takedown-notice`,
/// CC 3.3.2), beside the room it is placed in.
#[derive(Clone, Copy, Debug)]
pub struct TakedownNotice<'a> {
    /// The legal basis: one of [`DUTY_HOLDER_BASES`].
    pub legal_basis: &'a str,
    /// The room's kind.
    pub kind: GroupKind,
    /// The room the `takedown` duty is held over: its group id. The notice is
    /// placed there (`cohort_scope` and `community_id` / `family_id`).
    pub group: &'a str,
    /// The room's roster head the act is exercised at (`refs.head`; the rule
    /// crate's head for the room). REQUIRED: a lone act names the newest
    /// counted change in its past.
    pub head: &'a Digest32,
    /// The content row taken down (`refs.target`, "the row ... cut or
    /// removed"): the row whose bytes `content_sha256` names. The rule crate
    /// reads the notice's `of()` as that row and requires it in the notice's
    /// past.
    pub content_row: &'a Digest32,
    /// SHA-256 of the content (the file's bytes as stored and forwarded).
    pub content_sha256: &'a Digest32,
    /// Peers known to hold the bytes (identity references): a set.
    pub content_holders: &'a [&'a str],
    /// The identity issuing the notice (`claimant`).
    pub claimant: &'a str,
    /// ISO 3166-1 alpha-2 with an optional subdivision.
    pub jurisdiction: &'a str,
    /// The claimant's good-faith assertion.
    pub good_faith_statement: &'a str,
    /// The claim made.
    pub claim_text: &'a str,
    /// A URI where counter-notices may be filed, where the notice names one.
    pub counter_notice_channel: Option<&'a str>,
    /// The notice's own end, POSIX milliseconds, where it states one.
    pub expires_at_ms: Option<u64>,
    /// The room's privacy; in a private room the signer's voice head.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

fn room_placement(kind: GroupKind, group: &str) -> [(Value, Value); 2] {
    let (_, scope, room_member) = kind.parts();
    [(t("cohort_scope"), t(scope)), (t(room_member), t(group))]
}

/// **A TAKEDOWN NOTICE**: `takedown_notice:{basis}:v1` (row type `scores`),
/// a duty holder's lone act (CC 4.5.5). Authored: `author` and `sub` are
/// `pen.iss`; the caller has the holder's key sign. Whether the signer holds
/// the `takedown` duty over the room is the rule crate's answer over the
/// held rows ([`crate::ask::seats::takedown_reading`]), never this function's.
///
/// Members: the CDDL rule `takedown-notice` (`dimension`, `legal_basis`,
/// `claimant`, `content_sha256`, `content_holders`, `jurisdiction`,
/// `good_faith_statement`, `claim_text`, the optional
/// `counter_notice_channel` and `expires_at`, `asserted_at`), the placement
/// members of a room row, and `refs` (`head`, `target` the content row,
/// `also.voice` in a private room).
///
/// # Errors
/// `InvalidArgument` for a basis outside [`DUTY_HOLDER_BASES`] or a
/// `content_holders` that repeats a key; `edition2_payload_invalid` when
/// persist's own payload check refuses it.
pub fn takedown_notice(pen: &Pen, n: &TakedownNotice<'_>) -> Result<Draft, Error> {
    if !DUTY_HOLDER_BASES.contains(&n.legal_basis) {
        return Err(Error::InvalidArgument(format!(
            "takedown_notice: {:?} is not a duty holder's legal basis (CC 3.3.2)",
            n.legal_basis
        )));
    }
    let holders = holders_set("takedown_notice", n.content_holders)?;
    let dimension = format!("takedown_notice:{}:v1", n.legal_basis);
    let mut m = vec![
        (t("dimension"), t(&dimension)),
        (t("author"), t(&pen.iss)),
        (t("legal_basis"), t(n.legal_basis)),
        (t("claimant"), t(n.claimant)),
        (
            t("content_sha256"),
            ciris_verify_core::edition2::hash_digest_value(n.content_sha256),
        ),
        (t("content_holders"), holders),
        (t("jurisdiction"), t(n.jurisdiction)),
        (t("good_faith_statement"), t(n.good_faith_statement)),
        (t("claim_text"), t(n.claim_text)),
        (t("asserted_at"), Value::Uint(n.asserted_at_ms)),
        (
            t("refs"),
            Refs {
                head: Some(n.head),
                target: Some(n.content_row),
                voice: n.voice.value(),
                ..Refs::default()
            }
            .value(),
        ),
    ];
    m.extend(room_placement(n.kind, n.group));
    if let Some(c) = n.counter_notice_channel {
        m.push((t("counter_notice_channel"), t(c)));
    }
    if let Some(e) = n.expires_at_ms {
        m.push((t("expires_at"), Value::Uint(e)));
    }
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(&dimension)?,
        m,
    )
}

/// The grounds a reconsideration rests on (`reconsideration:{grounds}`).
pub const RECONSIDERATION_GROUNDS: [&str; 3] =
    ["new_evidence", "procedural_error", "quorum_compromise"];

/// The rulings a reconsideration states (`outcome`).
pub const RECONSIDERATION_OUTCOMES: [&str; 3] = ["reversed", "partial", "upheld"];

/// A reconsideration of a takedown (CC 4.5.3, CC 4.5.5; CC ruling C35 at
/// `v1.0-rc23-pre11`): a FILING (the content's subject contests the action:
/// no `outcome`, no head) or a RULING (a `review` holder decides it: an
/// `outcome`, the review standing's head).
#[derive(Clone, Copy, Debug)]
pub struct Reconsideration<'a> {
    /// One of [`RECONSIDERATION_GROUNDS`].
    pub grounds: &'a str,
    /// A ruling's outcome, one of [`RECONSIDERATION_OUTCOMES`] (`reversed`
    /// lifts the takedown); `None` on a filing.
    pub outcome: Option<&'a str>,
    /// The room's kind (the action's).
    pub kind: GroupKind,
    /// The room (the action's).
    pub group: &'a str,
    /// A ruling's `refs.head`: the head of the review standing it is made
    /// under (the room's roster version). REQUIRED on a ruling, absent on a
    /// filing.
    pub head: Option<&'a Digest32>,
    /// The action contested, a takedown notice (`refs.target`: a reversal
    /// cuts it).
    pub notice: &'a Digest32,
    /// The room's privacy; in a private room the signer's voice head.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **A RECONSIDERATION**: `reconsideration:{grounds}:v1` (row type
/// `scores`), authored: `author`, `outcome` on a ruling (absent on a
/// filing), `refs.target` the action contested, `refs.head` the review
/// standing's head on a ruling, placed as the action is (CC ruling C35).
/// Whether the signer is the subject (a filing) or holds `review` (a ruling)
/// is the rule crate's answer, never this function's.
///
/// # Errors
/// `InvalidArgument` for grounds or an outcome outside the closed sets, or a
/// ruling without its head (a filing with one); `edition2_payload_invalid`
/// when persist's own payload check refuses it.
pub fn reconsideration(pen: &Pen, r: &Reconsideration<'_>) -> Result<Draft, Error> {
    if !RECONSIDERATION_GROUNDS.contains(&r.grounds) {
        return Err(Error::InvalidArgument(format!(
            "reconsideration: {:?} is not a ground (CC 3.1.9.2)",
            r.grounds
        )));
    }
    if let Some(o) = r.outcome {
        if !RECONSIDERATION_OUTCOMES.contains(&o) {
            return Err(Error::InvalidArgument(format!(
                "reconsideration: {o:?} is not an outcome (CC 3.1.9.2)"
            )));
        }
    }
    if r.outcome.is_some() != r.head.is_some() {
        return Err(Error::InvalidArgument(
            "reconsideration: a ruling names the review standing's head; a filing names none"
                .into(),
        ));
    }
    let dimension = format!("reconsideration:{}:v1", r.grounds);
    let mut m = vec![
        (t("dimension"), t(&dimension)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(r.asserted_at_ms)),
        (
            t("refs"),
            Refs {
                head: r.head,
                target: Some(r.notice),
                voice: r.voice.value(),
                ..Refs::default()
            }
            .value(),
        ),
    ];
    if let Some(o) = r.outcome {
        m.push((t("outcome"), t(o)));
    }
    m.extend(room_placement(r.kind, r.group));
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(&dimension)?,
        m,
    )
}

/// v62.0.3 — what a STEWARD PURGE notice states (CDDL rule
/// `takedown-notice`, "on a steward purge"; CC 2.4.1.1, CC 3.3.2, CC 4.5.3):
/// a counted row over the holders of the genesis bundle in force, with no
/// author and no claimant, `sub` the lineage's name and the bundle in
/// `refs.head`.
#[derive(Clone, Copy, Debug)]
pub struct StewardPurgeNotice<'a> {
    /// The lineage's name (the bundle's `family_key_id`): the row's `sub`.
    pub lineage: &'a str,
    /// The bundle in force (its object id): `refs.head`, the bundle whose
    /// holders count the purge (the root lane's head on this node).
    pub bundle: &'a Digest32,
    /// The selection: every purged record's `"plane:id"` string, derived
    /// included (`crate::ask::steward::row_record`, `blob_record`). Its
    /// digest is `content_sha256`; the strings themselves travel beside the
    /// notice, never in it.
    pub selection: &'a [String],
    /// The counts of the selection by plane, where the notice states them
    /// (`selection_counts`).
    pub selection_counts: Option<&'a [(&'a str, u64)]>,
    /// Peers known to hold the bytes (identity references): a set.
    pub content_holders: &'a [&'a str],
    /// ISO 3166-1 alpha-2 with an optional subdivision.
    pub jurisdiction: &'a str,
    /// The good-faith assertion.
    pub good_faith_statement: &'a str,
    /// The claim made.
    pub claim_text: &'a str,
    /// The notice's own end, POSIX milliseconds, where it states one.
    pub expires_at_ms: Option<u64>,
    /// Where the notice is placed (CC pre12: `cohort_scope`). The table
    /// allows the commons, a room, a family or self; a purge's reach is the
    /// caller's to state, never guessed here.
    pub placement: PurgePlacement<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// Where a steward purge notice (or its ruling) is placed. A ruling is placed
/// as the notice it rules on.
#[derive(Clone, Copy, Debug)]
pub enum PurgePlacement<'a> {
    /// The commons: `cohort_scope` `federation`.
    Commons,
    /// One room, with its privacy.
    Room {
        /// The room's kind.
        kind: GroupKind,
        /// The room.
        group: &'a str,
        /// The room's privacy; in a private room the signer's voice head.
        voice: RoomVoice<'a>,
    },
}

impl PurgePlacement<'_> {
    fn members(&self) -> Vec<(Value, Value)> {
        match self {
            PurgePlacement::Commons => vec![(t("cohort_scope"), t("federation"))],
            PurgePlacement::Room { kind, group, .. } => room_placement(*kind, group).to_vec(),
        }
    }

    fn voice(&self) -> Option<VoiceRef> {
        match self {
            PurgePlacement::Commons => None,
            PurgePlacement::Room { voice, .. } => voice.value(),
        }
    }
}

fn holders_set(what: &str, holders: &[&str]) -> Result<Value, Error> {
    let mut v: Vec<Value> = holders.iter().map(|k| t(k)).collect();
    v.sort_by_key(cde::encode);
    let before = v.len();
    v.dedup();
    if v.len() != before {
        return Err(Error::InvalidArgument(format!(
            "{what}: `content_holders` is a set"
        )));
    }
    Ok(Value::Array(v))
}

/// **A STEWARD PURGE NOTICE**: `takedown_notice:steward_purge:v1` (row type
/// `scores`), the first voice of a counted row. `pen` is one holder of the
/// bundle in force; the other holders' voices are [`further_voice`] drafts
/// over the assembled statement. Whether the voices count (a strict majority
/// of the bundle's holders) is the rule crate's answer
/// (`crate::ask::steward::steward_purge_counted`), never this function's.
///
/// Members: `dimension`, `legal_basis` (`steward_purge`), `content_sha256`
/// (the selection digest, `steward_purge::selection_digest_bytes`),
/// `content_holders`, `jurisdiction`, `good_faith_statement`, `claim_text`,
/// the optional `selection_counts` and `expires_at`, `asserted_at`, and
/// `refs.head` the bundle. No `author`, no `claimant`, no `refs.target` (the
/// CDDL names the bundle alone; the selection is bound by its digest), and
/// the placement members the caller states ([`PurgePlacement`]).
///
/// # Errors
/// `InvalidArgument` for an empty selection, a malformed record id (a key is
/// refused by name) or a `content_holders` that repeats a key;
/// `edition2_payload_invalid` when persist's own payload check refuses it.
pub fn steward_purge_notice(pen: &Pen, n: &StewardPurgeNotice<'_>) -> Result<Draft, Error> {
    use crate::federation::steward_purge::{
        parse_record_id, selection_digest_bytes, STEWARD_PURGE_BASIS,
    };
    if n.selection.is_empty() {
        return Err(Error::InvalidArgument(
            "steward_purge_notice: the selection is empty".into(),
        ));
    }
    for r in n.selection {
        parse_record_id(r)?;
    }
    let dimension = format!("takedown_notice:{STEWARD_PURGE_BASIS}:v1");
    let digest = selection_digest_bytes(n.selection);
    let mut m = vec![
        (t("dimension"), t(&dimension)),
        (t("legal_basis"), t(STEWARD_PURGE_BASIS)),
        (
            t("content_sha256"),
            ciris_verify_core::edition2::hash_digest_value(&digest),
        ),
        (
            t("content_holders"),
            holders_set("steward_purge_notice", n.content_holders)?,
        ),
        (t("jurisdiction"), t(n.jurisdiction)),
        (t("good_faith_statement"), t(n.good_faith_statement)),
        (t("claim_text"), t(n.claim_text)),
        (t("asserted_at"), Value::Uint(n.asserted_at_ms)),
        (
            t("refs"),
            Refs {
                head: Some(n.bundle),
                voice: n.placement.voice(),
                ..Refs::default()
            }
            .value(),
        ),
    ];
    m.extend(n.placement.members());
    if let Some(c) = n.selection_counts {
        m.push((
            t("selection_counts"),
            sorted_map(c.iter().map(|(k, v)| (t(k), Value::Uint(*v))).collect()),
        ));
    }
    if let Some(e) = n.expires_at_ms {
        m.push((t("expires_at"), Value::Uint(e)));
    }
    finish(
        pen,
        n.lineage,
        attestation_type::SCORES,
        &stage_family(&dimension)?,
        m,
    )
}

/// v62.0.3 — a RULING on a steward purge (CC 4.5.5; CC ruling C35): the
/// holders' reconsideration of the purge, `refs.target` the notice and
/// `refs.head` the bundle in force (the standing the ruling is made under).
/// Placed as the notice it rules on ([`PurgePlacement`]).
#[derive(Clone, Copy, Debug)]
pub struct StewardPurgeRuling<'a> {
    /// One of [`RECONSIDERATION_GROUNDS`].
    pub grounds: &'a str,
    /// One of [`RECONSIDERATION_OUTCOMES`]: `reversed` restores the purged
    /// rows' standing (never their bytes, CC 4.5.3).
    pub outcome: &'a str,
    /// The bundle in force: `refs.head`.
    pub bundle: &'a Digest32,
    /// The steward purge notice ruled on: `refs.target`.
    pub notice: &'a Digest32,
    /// Where the ruling is placed: as the notice it rules on is.
    pub placement: PurgePlacement<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **A RULING ON A STEWARD PURGE**: `reconsideration:{grounds}:v1` (row type
/// `scores`), authored by `pen` (one holder; C35: a reconsideration has an
/// author), the other holders' voices [`further_voice`] drafts. Whether it
/// counts is the rule crate's answer, as the purge's.
///
/// # Errors
/// `InvalidArgument` for grounds or an outcome outside the closed sets;
/// `edition2_payload_invalid` when persist's own payload check refuses it.
pub fn steward_purge_ruling(pen: &Pen, r: &StewardPurgeRuling<'_>) -> Result<Draft, Error> {
    if !RECONSIDERATION_GROUNDS.contains(&r.grounds) {
        return Err(Error::InvalidArgument(format!(
            "steward_purge_ruling: {:?} is not a ground (CC 3.1.9.2)",
            r.grounds
        )));
    }
    if !RECONSIDERATION_OUTCOMES.contains(&r.outcome) {
        return Err(Error::InvalidArgument(format!(
            "steward_purge_ruling: {:?} is not an outcome (CC 3.1.9.2)",
            r.outcome
        )));
    }
    let dimension = format!("reconsideration:{}:v1", r.grounds);
    let m = vec![
        (t("dimension"), t(&dimension)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(r.asserted_at_ms)),
        (t("outcome"), t(r.outcome)),
        (
            t("refs"),
            Refs {
                head: Some(r.bundle),
                target: Some(r.notice),
                voice: r.placement.voice(),
                ..Refs::default()
            }
            .value(),
        ),
    ];
    let mut m = m;
    m.extend(r.placement.members());
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(&dimension)?,
        m,
    )
}

// ---------------------------------------------------------------------------
// A location proof (CC 3.3.3; CIRISServer#912)
// ---------------------------------------------------------------------------

/// Where a location proof is placed. The family's cell is `commons |
/// targeted_room` (`ciris-kernel`'s `audience_table`, CC 3.3.3).
#[derive(Clone, Copy, Debug)]
pub enum LocationPlacement<'a> {
    /// The commons: `cohort_scope` `federation`, served to anyone.
    Commons,
    /// One room: `cohort_scope` `community` and its `community_id`, with the
    /// room's privacy ([`RoomVoice`]).
    Room {
        /// The room (`community_id`).
        community_id: &'a str,
        /// The room's privacy and, for a private room, the signer's voice head.
        voice: RoomVoice<'a>,
    },
}

/// What a `location_proof:v1` row states (CC ruling C38): `cell_id` (15
/// lower-case hex characters, an H3 cell), `cell_resolution` (at most 7 and
/// the cell's own), `asserted_at`, and `valid_until` (the producer may omit it, but
/// the Kernel's `location::in_force` reads a proof that states none as NOT in
/// force, so no geographic room admits a member on it). `author` = `sub` =
/// the subject, `pen.iss`.
///
/// `attestation_evidence` is NOT written: this struct has no field for it and
/// [`location_proof`] returns a plain [`Draft`], no disclosures. The member is
/// blind (ruling C39, other-authored evidence): a producer that carried it
/// would mint it as a disclosure from the family's blind cell, as
/// [`content_row`] does (`blind_body`), never in clear.
#[derive(Clone, Copy, Debug)]
pub struct LocationProofFacts<'a> {
    /// The H3 cell, lowercase hex.
    pub cell_id: &'a str,
    /// The cell's resolution: at most
    /// [`MAX_LOCATION_PROOF_RESOLUTION`](crate::federation::location::MAX_LOCATION_PROOF_RESOLUTION)
    /// (rough-only, CC 2.6.6.1), and equal to the cell's own.
    pub cell_resolution: u8,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// `valid_until`, POSIX ms. Required for the proof ever to be in force
    /// (`location::in_force`); whether it is in force at an instant is the
    /// rule crate's reading, not this row's.
    pub valid_until_ms: Option<u64>,
    /// Where the row is placed.
    pub placement: LocationPlacement<'a>,
}

/// **A LOCATION PROOF** (v62.0.3, CIRISServer#912; restores v61's
/// `put_location_proof` producer): `location_proof:v1`, row type `scores`,
/// subject-only (CC 4.5.9: `sub` = `author` = `pen.iss`, signed by the
/// subject's own key).
///
/// The cell passes persist's one-row gate before anything is drafted
/// ([`validate_location_cell`](crate::federation::location::validate_location_cell):
/// lowercase hex, a valid H3 cell, its own resolution equal to
/// `cell_resolution`, at most 7), the gate the door runs, so a refusal
/// surfaces here rather than after a signature.
///
/// Whether the proof is in force, whether its cell is inside a geographic
/// room's constraint, and whether a room's admission needs one are NOT read
/// here: they are rules over rows.
///
/// # Errors
/// `InvalidArgument` for a cell the gate refuses, a `valid_until` not after
/// `asserted_at`, or a room placement with an empty room;
/// `edition2_payload_invalid` when persist's own payload check refuses it.
pub fn location_proof(pen: &Pen, p: &LocationProofFacts<'_>) -> Result<Draft, Error> {
    const DIM: &str = "location_proof:v1";
    crate::federation::location::validate_location_cell(p.cell_id, p.cell_resolution)?;
    if p.valid_until_ms.is_some_and(|u| u <= p.asserted_at_ms) {
        return Err(Error::InvalidArgument(
            "location_proof: `valid_until` is not after `asserted_at`".into(),
        ));
    }
    let mut m: Vec<(Value, Value)> = vec![
        (t("dimension"), t(DIM)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(p.asserted_at_ms)),
        (t("cell_id"), t(p.cell_id)),
        (
            t("cell_resolution"),
            Value::Uint(u64::from(p.cell_resolution)),
        ),
    ];
    if let Some(u) = p.valid_until_ms {
        m.push((t("valid_until"), Value::Uint(u)));
    }
    match p.placement {
        LocationPlacement::Commons => m.push((t("cohort_scope"), t("federation"))),
        LocationPlacement::Room {
            community_id,
            voice,
        } => {
            if community_id.is_empty() {
                return Err(Error::InvalidArgument(
                    "location_proof: a room placement names its room".into(),
                ));
            }
            m.push((t("cohort_scope"), t("community")));
            m.push((t("community_id"), t(community_id)));
            if let Some(v) = voice.value() {
                m.push((
                    t("refs"),
                    Refs {
                        voice: Some(v),
                        ..Refs::default()
                    }
                    .value(),
                ));
            }
        }
    }
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &stage_family(DIM)?,
        m,
    )
}

/// **WITHDRAW A LOCATION PROOF** (v62.0.3; restores v61's
/// `withdraw_location_proof`): a `withdraws` naming the proof
/// (`refs.target`), its family, `sub` and placement copied from the target
/// statement, signed by the proof's own author (CC 3.3.3: only the proof's
/// attester ends it). No `refs.head`: the family keeps none (`head_rule`:
/// `location_proof:{version}` is `NoHead`). A private room's withdrawal names
/// the signer's voice head (`voice`), as the target did.
///
/// # Errors
/// `InvalidArgument` when the target does not decode, is not a
/// `location_proof` `scores` row, `pen.iss` is not its author, or the
/// privacy differs from the target's; `edition2_payload_invalid` when
/// persist's own payload check refuses it.
pub fn location_proof_withdraw(
    pen: &Pen,
    target_statement: &[u8],
    voice: RoomVoice<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    let target = TargetRow::read(target_statement)?;
    if target.family != ciris_verify_core::namespace_match::family_id("location_proof:{version}")
        || target.row_type != attestation_type::SCORES
    {
        return Err(Error::InvalidArgument(
            "target statement: not a location_proof row".into(),
        ));
    }
    target.require_author(pen)?;
    if voice.value().is_some() != target.voice().is_some() {
        return Err(Error::InvalidArgument(
            "target statement: the withdrawal's room privacy differs from the target's".into(),
        ));
    }
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
    ];
    for member in ["cohort_scope", "community_id"] {
        if let Some(v) = target.text(member) {
            m.push((t(member), t(&v)));
        }
    }
    m.push((
        t("refs"),
        Refs {
            target: Some(&target.id),
            voice: voice.value(),
            ..Refs::default()
        }
        .value(),
    ));
    finish(
        pen,
        &target.sub,
        attestation_type::WITHDRAWS,
        &target.family,
        m,
    )
}

// ---------------------------------------------------------------------------
// v62.0.3 — the claim producers Server calls (CIRISServer#899, #900): a node's
// config, a consent grant, a person's consent row; and a file's revision.
// Restored from the earlier envelope path (`config:{leaf}:v1` rows about the
// node, renewed by a `supersedes`; `consent:replication:v1` grants naming one
// peer, `for_key_id` the machine a steward's grant is for) onto the statement
// layer. Which row is in force is the crate's: `ask::claims`.
// ---------------------------------------------------------------------------

/// Where a claim row is placed (`cohort_scope`): the two placements of the
/// family model's cell this producer states without a room head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimScope {
    /// `self`: the signer's own collective (the owner's nodes).
    SelfCollective,
    /// `federation`: the commons.
    Federation,
}

impl ClaimScope {
    fn word(self) -> &'static str {
        match self {
            ClaimScope::SelfCollective => "self",
            ClaimScope::Federation => "federation",
        }
    }
}

/// A body map the caller supplies, checked against the family's blind rule:
/// every family this lane produces blinds `body.note` (family model, `blind`),
/// so a clear note is refused; a note is minted as a disclosure, never here.
fn claim_body(body: &Value) -> Result<Value, Error> {
    let Value::Map(m) = body else {
        return Err(Error::InvalidArgument("claim: `body` is a CDE map".into()));
    };
    if m.iter().any(|(k, _)| k.as_text() == Some("note")) {
        return Err(Error::InvalidArgument(
            "claim: `body.note` is blinded by the family (minted as a disclosure), never written clear".into(),
        ));
    }
    Ok(body.clone())
}

/// The row a renewal replaces, read from its statement: it must be of the same
/// family, `sub` and dimension, and the signer its author (the earlier door's
/// "a renewal replaces its OWN row", a one-row comparison).
fn renewal_target(
    pen: &Pen,
    family: &str,
    sub: &str,
    dimension: &str,
    statement: &[u8],
) -> Result<Digest32, Error> {
    let target = TargetRow::read(statement)?;
    target.require_author(pen)?;
    if target.family != family
        || target.sub != sub
        || target.text("dimension").as_deref() != Some(dimension)
    {
        return Err(Error::InvalidArgument(
            "target statement: a renewal replaces a row of the same family, sub and dimension"
                .into(),
        ));
    }
    Ok(target.id)
}

/// What a config row sets (the inputs of [`config_set`]).
#[derive(Clone, Copy, Debug)]
pub struct ConfigSet<'a> {
    /// The node the config is for (`sub`): its identity reference.
    pub node: &'a str,
    /// The key the row sets: the leaf of `config:{key}:v1`.
    pub key: &'a str,
    /// The value, a CDE map under `body` (no `note`: the family blinds it).
    pub value: &'a Value,
    /// The placement.
    pub scope: ClaimScope,
    /// `refs.head`: on an OWNER's row about its node, the owner binding it
    /// stands on (REQUIRED, else `act_names_no_head`, CC 3.3.1); `None` on
    /// the node's own self-report.
    pub head: Option<&'a Digest32>,
    /// The node's earlier config row of this key, by this signer, that this one
    /// replaces (a renewal is a `supersedes` naming it in `refs.target`).
    /// `None` for a first setting.
    pub replaces: Option<&'a [u8]>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **SET A NODE'S CONFIG** (Server's "config set"; CIRISServer#899): a
/// `config:{key}:v1` row about the node (`sub`), authored by `pen` (the node
/// itself or its owner: family model `signer_rule` self | owner_of_subject),
/// the value under `body`. A renewal names the row it replaces
/// ([`ConfigSet::replaces`]) and is a `supersedes`; the crate's claim reading
/// ([`crate::ask::claims::live_config`]) reads two rows of one key that do
/// not name each other as a split, never a winner.
///
/// # Errors
/// `InvalidArgument` for an empty key or one with `:`, a body that is no map
/// or carries `note`, a `replaces` that is not the signer's own row of this
/// node and key; `edition2_payload_invalid` for a dimension of no registered
/// family.
pub fn config_set(pen: &Pen, c: &ConfigSet<'_>) -> Result<Draft, Error> {
    config_set_citing(pen, c, &[])
}

/// v63.8.0 -- [`config_set`] by a key that signs as another identity, with the
/// rows that seat it there (`refs.also.cites`; [`crate::ask::party::seating_cites`]).
/// A key that was taken off and added again counts only on a row that names its
/// new place (CC 2.6.1.7).
///
/// # Errors
/// As [`config_set`].
pub fn config_set_citing(pen: &Pen, c: &ConfigSet<'_>, cites: &[Digest32]) -> Result<Draft, Error> {
    if c.key.is_empty() || c.key.contains(':') {
        return Err(Error::InvalidArgument(
            "config_set: the key is one non-empty leaf (no `:`)".into(),
        ));
    }
    let self_report = pen.iss == c.node;
    if self_report == c.head.is_some() {
        return Err(Error::InvalidArgument(if self_report {
            "config_set: the node's own self-report names no head".into()
        } else {
            "config_set: act_names_no_head: an owner's row about its node names the owner binding in `refs.head`".into()
        }));
    }
    let dimension = format!("config:{}:v1", c.key);
    let family = stage_family(&dimension)?;
    let mut m = vec![
        (t("dimension"), t(&dimension)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(c.asserted_at_ms)),
        (t("cohort_scope"), t(c.scope.word())),
        (t("body"), claim_body(c.value)?),
    ];
    let target = match c.replaces {
        None => None,
        Some(st) => Some(renewal_target(pen, &family, c.node, &dimension, st)?),
    };
    if target.is_some() || c.head.is_some() || !cites.is_empty() {
        m.push((
            t("refs"),
            Refs {
                head: c.head,
                target: target.as_ref(),
                cites,
                ..Refs::default()
            }
            .value(),
        ));
    }
    let row_type = if target.is_some() {
        attestation_type::SUPERSEDES
    } else {
        attestation_type::SCORES
    };
    finish(pen, c.node, row_type, &family, m)
}

/// **WITHDRAW A CLAIM ROW** (a config row, a consent grant or a consent row,
/// and from v62.10.0 a session claim, a device grant or a duty conferral):
/// a `withdraws` naming the target (`refs.target`), its family, `sub` and
/// placement (`cohort_scope`, and the `community_id` or `family_id` a room
/// placement states) copied from the target statement; `author` is the
/// signer.
///
/// v63.4.0 (CC 2.4.1.1, CC 2.6.8) -- the withdrawal of an ADDRESSED row (a
/// row at `self` that names one recipient in `for_key_id`, of a family whose
/// placement admits `addressed`: an owner binding, an `identity:occurrence`
/// or its revocation, a census share) carries that `for_key_id`: a
/// withdrawal reaches its target's audience, so the contact that holds the
/// row holds its end too. Removing a contact is this withdrawal of each
/// binding addressed to it.
/// Who may withdraw is the crate's reading (for a grant,
/// `consent::may_withdraw`: the grant's signer as a person, the peer, the
/// node it is for, the signer's owner); this draft does not decide it.
///
/// `head` is written as `refs.head`: the row the signer's standing is read
/// at. An OWNER withdrawing its node's row names the owner binding it stands
/// on (the crate reads the owner over the withdrawal's own past, CC 2.4.1.1
/// rule 5); `None` for the author's or the subject's own withdrawal.
///
/// # Errors
/// `InvalidArgument` for a target that is not a row statement.
pub fn claim_withdraw(
    pen: &Pen,
    target_statement: &[u8],
    head: Option<&Digest32>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    withdraw_of(pen, target_statement, head, None, asserted_at_ms, true, &[])
}

/// [`claim_withdraw`] that also names the signer's voice head
/// (`refs.also.voice`), as a consent grant does (`consent_refs`): a
/// withdrawal that names its signer's roster head has the signer's seat in
/// its own causal past, so the party it is read as is the person, not the
/// bare key. An owner withdrawing its node's consent passes the owner binding
/// as `head` and its roster head as `voice`
/// (`ask::consent::community_trust_refs`).
///
/// v63.1.0 — `voice_cites`: the answers through which the voice's place
/// landed (`ConsentRefs::voice_cites`), cited with it so the place is in
/// force in the withdrawal's own past.
///
/// # Errors
/// As [`claim_withdraw`].
pub fn claim_withdraw_voiced(
    pen: &Pen,
    target_statement: &[u8],
    head: Option<&Digest32>,
    voice: Option<&Digest32>,
    voice_cites: &[Digest32],
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    withdraw_of(
        pen,
        target_statement,
        head,
        voice,
        asserted_at_ms,
        true,
        voice_cites,
    )
}

/// **WITHDRAW A COUNTED ROW** (v62.10.0; CC 2.7.5): [`claim_withdraw`] with
/// no `author`, the voice of one holder of a group's counted withdrawal. A
/// duty conferral is counted, so its way back is counted: each holder's
/// statement over this one payload ([`further_voice`] for the others) is a
/// voice, and the conferral ends when a strict majority of the holders other
/// than its delegate have voiced it. One holder's alone ends nothing.
///
/// `head` names the newest counted change over the object that is in the
/// withdrawal's own past: for a duty conferral not yet withdrawn, the
/// conferral's own row id. With `head` `None` it is derived from the target:
/// the target's own row id, which is that row for a conferral not yet changed.
/// (A target already changed by a later counted row needs that row's id given
/// explicitly.) An explicit `head` is written as given; a withdrawal whose
/// `head` is the room's roster head concludes nothing, whatever its voices.
///
/// Over a room's own record (`group:roster`), or the first record of a key list,
/// it ends no seat: [`dissolve_room`] ends a room, [`counted_removal`] a seat.
///
/// # Errors
/// As [`claim_withdraw`].
pub fn counted_withdraw(
    pen: &Pen,
    target_statement: &[u8],
    head: Option<&Digest32>,
    asserted_at_ms: u64,
    voice_entries: &VoiceEntries<'_>,
) -> Result<Draft, Error> {
    withdraw_of(
        pen,
        target_statement,
        head,
        None,
        asserted_at_ms,
        false,
        voice_entries.ids(),
    )
}

fn withdraw_of(
    pen: &Pen,
    target_statement: &[u8],
    head: Option<&Digest32>,
    voice: Option<&Digest32>,
    asserted_at_ms: u64,
    authored: bool,
    cites: &[Digest32],
) -> Result<Draft, Error> {
    let target = TargetRow::read(target_statement)?;
    // A counted withdrawal states the counted head it stands on; unstated, it
    // is the target itself (the newest change over a row not yet changed).
    let derived: Option<Digest32> = (!authored && head.is_none()).then_some(target.id);
    let head = head.or(derived.as_ref());
    let mut m = vec![(t("asserted_at"), Value::Uint(asserted_at_ms))];
    if authored {
        m.push((t("author"), t(&pen.iss)));
    }
    // The placement is copied whole and no wider: an id member is stated only
    // at the scope that asks for it (`community_id` at a community or an
    // affiliations placement, `family_id` at a family one).
    let scope = target.text("cohort_scope");
    if let Some(v) = &scope {
        m.push((t("cohort_scope"), t(v)));
    }
    let id_member = match scope.as_deref() {
        Some("community" | "affiliations") => Some("community_id"),
        Some("family") => Some("family_id"),
        _ => None,
    };
    if let Some(member) = id_member {
        if let Some(v) = target.text(member) {
            m.push((t(member), t(&v)));
        }
    }
    // CC 2.4.1.1: "The withdrawal reaches the row's audience, the named
    // party among them". An addressed row (CC 2.1: a row of a family whose
    // placement admits `addressed`, at `self`, naming one recipient in
    // `for_key_id`) is placed by that member, so its withdrawal carries it
    // too (CC 2.6.8: "The withdrawal carries the binding's for_key_id ... so
    // the contact's node stops reading the binding as live"). Without it the
    // withdrawal is placed at the signer's self alone. The payload check
    // every producer runs before it signs (`payloads::check_by_id`) admits
    // the member on a composer of these families only.
    if scope.as_deref() == Some("self")
        && crate::federation::edition2::payloads::is_addressed_family_id(&target.family)
    {
        if let Some(k) = target.text("for_key_id") {
            m.push((t("for_key_id"), t(&k)));
        }
    }
    m.push((
        t("refs"),
        Refs {
            head,
            target: Some(&target.id),
            cites,
            voice: voice.map(|v| VoiceRef::plain(set_of(&[*v]))),
            ..Refs::default()
        }
        .value(),
    ));
    finish(
        pen,
        &target.sub,
        attestation_type::WITHDRAWS,
        &target.family,
        m,
    )
}

/// One entry of an owner's `cohorts` allow list (CC 3.3.7, CC 6.1.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cohort<'a> {
    /// `self`, `family`, `community` or `affiliations`.
    pub scope: &'a str,
    /// The group id: absent on `self`, a non-empty id otherwise.
    pub target: Option<&'a str>,
}

/// The `scope` words of a `cohorts` entry (CC 3.3.7).
pub const COHORT_SCOPES: [&str; 4] = ["self", "family", "community", "affiliations"];

/// The `cohorts` member: each entry well formed, the set sorted by its
/// canonical encoding with no repeat (CC 3.3.7: an unsorted or repeated set,
/// an unknown scope, an empty target, or a target on `self` is malformed).
/// Sorted here; a repeat is refused.
fn cohorts_value(cohorts: &[Cohort<'_>]) -> Result<Value, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("consent_grant: `cohorts`: {m}"));
    let mut v: Vec<Value> = Vec::with_capacity(cohorts.len());
    for c in cohorts {
        if !COHORT_SCOPES.contains(&c.scope) {
            return Err(bad(
                "an entry's `scope` is self, family, community or affiliations",
            ));
        }
        let mut e = vec![(t("scope"), t(c.scope))];
        match (c.scope, c.target) {
            ("self", None) => {}
            ("self", Some(_)) => return Err(bad("a `self` entry names no target")),
            (_, Some(x)) if !x.is_empty() => e.push((t("target"), t(x))),
            _ => return Err(bad("a group entry names its group id as `target`")),
        }
        v.push(sorted_map(e));
    }
    let n = v.len();
    v.sort_by_key(cde::encode);
    v.dedup();
    if v.len() != n {
        return Err(bad("an entry is repeated"));
    }
    Ok(Value::Array(v))
}

/// What a replication grant states (the inputs of [`consent_grant`]).
#[derive(Clone, Copy, Debug)]
pub struct ReplicationGrant<'a> {
    /// The one peer the grant names (`subject_key_ids = [P]`, and `sub`).
    pub peer: &'a str,
    /// The classes it moves (`attestation_prefixes`): an entry ending in `:`
    /// is a namespace prefix, any other a class name. Sorted and
    /// de-duplicated here, as the grant must state them.
    pub classes: &'a [&'a str],
    /// The machine the grant is for (`for_key_id`): on an owner's or a
    /// person's grant for a node it owns or stewards (a human's consent is
    /// for THIS machine); `None` on a node's own grant.
    pub for_key: Option<&'a str>,
    /// `valid_until`, POSIX milliseconds: the term. `None`: until withdrawn.
    pub valid_until_ms: Option<u64>,
    /// The placement. `Federation`: the grant names the two nodes' federation
    /// owner-bindings ([`ReplicationGrant::cites`]); the crate places it only
    /// where both are held (CC 3.3.7: an unannounced node's grant is never at
    /// federation). `SelfCollective`: the grant between two nodes where either
    /// is unannounced, at `self`, addressed to the peer and held by the two
    /// alone (CC 5.4.6); also an owner's `cohorts` grant.
    pub scope: ClaimScope,
    /// On a `Federation` grant: the owner-binding at `cohort_scope:
    /// federation` of each of the two nodes (the granting node's and the
    /// peer's: each node's announcement, CC 2.7.7), under `refs.also.cites`.
    /// A binding not held makes the grant WAIT. Empty at `SelfCollective`.
    pub cites: &'a [Digest32],
    /// An owner's allow list for one of its own nodes (`cohorts`, CC 3.3.7):
    /// only with `for_key` and at `SelfCollective`. `Some(&[])` states
    /// explicitly none; `None` leaves the class default.
    pub cohorts: Option<&'a [Cohort<'a>]>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
    /// The signer's earlier grant to this peer that this one replaces: an
    /// edit is a `supersedes` naming it in `refs.target` (the crate's fold,
    /// causal first, reads this one as later).
    pub replaces: Option<&'a [u8]>,
}

/// **A CONSENT GRANT** (CIRISServer#900; CC 3.3.7): `consent:replication:v1`,
/// one signer's directed grant to one peer, authored by `pen` (the node, its
/// owner, or a person whose grant names the machine in `for_key_id`). Members
/// as the Constitution states the payload (Kernel `WIRE_MAP_CONSENT.md`):
/// `subject_kind: "consent_replication"`, `grants: "replication"`,
/// `attestation_prefixes`, `subject_key_ids = [peer]`, `cohort_scope`
/// ([`ReplicationGrant::scope`]), optional `valid_until`, `for_key_id` and
/// `cohorts`; on a federation grant, the two nodes' owner-bindings under
/// `refs.also.cites`. An edit is a `supersedes` of the grant it replaces.
///
/// # Errors
/// `InvalidArgument` for no class or an empty class, a term not after
/// `asserted_at`, a federation grant not citing exactly two bindings, a
/// `self` grant citing any, malformed `cohorts` or `cohorts` on a grant that
/// is not an owner's for its node at `self`, a `replaces` that is not the
/// signer's own grant to this peer; `edition2_payload_invalid` for a row
/// persist's own payload check refuses.
pub fn consent_grant(pen: &Pen, g: &ReplicationGrant<'_>) -> Result<Draft, Error> {
    const DIM: &str = "consent:replication:v1";
    let bad = |m: &str| Error::InvalidArgument(format!("consent_grant: {m}"));
    let family = stage_family(DIM)?;
    let mut classes: Vec<&str> = g.classes.to_vec();
    // CC 2.6.1.13: a set is in CDE deterministic order (encoded length first,
    // then bytewise), the order Verify checks; not the strings' own order.
    classes.sort_unstable_by_key(|c| cde::encode(&t(c)));
    classes.dedup();
    if classes.is_empty() || classes.iter().any(|c| c.is_empty()) {
        return Err(bad("at least one class, none empty"));
    }
    match g.scope {
        ClaimScope::Federation if g.cites.len() != 2 => {
            return Err(bad(
                "a federation grant cites the federation owner-binding of each of the two nodes",
            ))
        }
        ClaimScope::SelfCollective if !g.cites.is_empty() => {
            return Err(bad("a grant at `self` cites no binding"))
        }
        _ => {}
    }
    let mut m = vec![
        (t("dimension"), t(DIM)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(g.asserted_at_ms)),
        (t("cohort_scope"), t(g.scope.word())),
        (t("subject_kind"), t("consent_replication")),
        (t("grants"), t("replication")),
        (
            t("attestation_prefixes"),
            Value::Array(classes.iter().map(|c| t(c)).collect()),
        ),
        (t("subject_key_ids"), Value::Array(vec![t(g.peer)])),
    ];
    if let Some(k) = g.for_key {
        // CC: a node's own grant carries no `for_key_id`; an owner's names
        // the one node it is for (that the signer owns it is the crate's).
        if k == pen.iss {
            return Err(bad("a node's own grant carries no `for_key_id`"));
        }
        m.push((t("for_key_id"), t(k)));
    }
    if let Some(cs) = g.cohorts {
        if g.for_key.is_none() || g.scope != ClaimScope::SelfCollective {
            return Err(bad(
                "`cohorts` rides only an owner's grant for one of its own nodes (`for_key_id`), at `self`",
            ));
        }
        m.push((t("cohorts"), cohorts_value(cs)?));
    }
    if let Some(u) = g.valid_until_ms {
        if u <= g.asserted_at_ms {
            return Err(bad("`valid_until` is later than `asserted_at`"));
        }
        m.push((t("valid_until"), Value::Uint(u)));
    }
    let mut refs: Vec<(Value, Value)> = Vec::new();
    let row_type = match g.replaces {
        None => attestation_type::SCORES,
        Some(st) => {
            let target = renewal_target(pen, &family, g.peer, DIM, st)?;
            refs.push((t("target"), row_ref(&target)));
            attestation_type::SUPERSEDES
        }
    };
    if !g.cites.is_empty() {
        refs.push((t("also"), sorted_map(vec![(t("cites"), set_of(g.cites))])));
    }
    if !refs.is_empty() {
        m.push((t("refs"), sorted_map(refs)));
    }
    finish(pen, g.peer, row_type, &family, m)
}

/// The `consent:{kind}` rows a person authors as their subject (CC 3.3.1;
/// the Constitution's answer C12). The scope a grant is for is the `scope`
/// member of `consent:state:granted`; a `consent:scope:{kind}` row is
/// admitted as any row and no fold reads it.
const PERSON_CONSENT: [&str; 4] = [
    "consent:state:granted",
    "consent:state:revoked",
    "consent:stream:",
    "consent:partnership_grant",
];
/// The `consent:{kind}` row a node's owner authors about its node.
const OWNER_CONSENT: &str = "consent:community_trust";

/// What a consent row states (the inputs of [`consent_row`]).
#[derive(Clone, Copy, Debug)]
pub struct ConsentStatement<'a> {
    /// The dimension, of the families in [`consent_row`]'s table (for
    /// example `consent:state:granted:v1`).
    pub dimension: &'a str,
    /// The subject (`sub`): the person itself for a person's row; the node
    /// for an owner's `consent:community_trust`.
    pub subject: &'a str,
    /// The consent scope (the payload member `scope`): REQUIRED on
    /// `consent:state:granted`.
    pub consent_scope: Option<&'a str>,
    /// The machine the person's consent is for (`for_key_id`).
    pub for_key: Option<&'a str>,
    /// Further members the dimension's row states, under `body` (no `note`).
    pub body: Option<&'a Value>,
    /// The placement.
    pub scope: ClaimScope,
    /// `valid_until`, POSIX milliseconds.
    pub valid_until_ms: Option<u64>,
    /// The earlier row of this dimension about the subject that this one
    /// replaces: its statement, written as `refs.prev` (CC pre13 R3), never a
    /// `supersedes`. Where `prev` is also set, both name the one row.
    pub replaces: Option<&'a [u8]>,
    /// `refs.head`: the owner binding a STEWARD's row stands on (CC 3.4.5,
    /// 2.4.1.1: a row that exercises a standing names its head, else it
    /// concludes nothing, `act_names_no_head`). REQUIRED where the key the row
    /// is about (`for_key`, else `subject`) is not the signer's own, so the
    /// signer is its owner (CC pre13 R2); `None` on a person's or node's own
    /// row.
    pub head: Option<&'a Digest32>,
    /// `refs.also.voice`, a set of exactly one (CC C2.2): the head of the
    /// signer's self key roster, the newest the signer holds at signing in
    /// which the signing key is seated. What makes the person of a roster key
    /// resolve at the row. `None` for an agent or node signing for itself.
    pub voice: Option<&'a Digest32>,
    /// `refs.prev` (CC C2.3): the party's latest earlier concluded consent row
    /// for this key (a grant, a revoke, or a withdrawal of one). The series is
    /// the PERSON's, not the key's. `None` on the first row of a series.
    pub prev: Option<&'a Digest32>,
    /// `refs.also.cites` (CC C2.4): the party's other standing Revoked rows
    /// concurrent with `prev`, so every one is in the row's causal past.
    /// Sorted and de-duplicated as written.
    pub cites: &'a [Digest32],
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **A CONSENT ROW** (CIRISServer#900): a person's `consent:state:granted`
/// (with its `scope`), `consent:state:revoked`, `consent:stream:{kind}` or
/// `consent:partnership_grant`, the person its subject (`sub` = `pen.iss`),
/// for the machine named in `for_key_id`; or an owner's
/// `consent:community_trust` about its node (that the signer owns the node is
/// the crate's reading, not checked here). A renewal is a `scores` row naming
/// the row it replaces under `refs.prev` (CC pre13 R3: no `supersedes`, no
/// `refs.target` on a consent-leaf family; `consent:replication`, which is
/// [`consent_grant`]'s, keeps its `supersedes` + `refs.target`).
///
/// # Errors
/// `InvalidArgument` for a dimension outside the table, a person's row whose subject is not the signer, a `granted`
/// without `scope`, a body with `note`; `edition2_payload_invalid` for a
/// dimension of no registered family.
pub fn consent_row(pen: &Pen, c: &ConsentStatement<'_>) -> Result<Draft, Error> {
    consent_row_naming(pen, c, &[])
}

/// **A NODE'S `consent:community_trust` GRANT** (CC 3.3.1): the row about
/// `node`, signed by the node itself or by a roster key of its owner, whose
/// `subject_key_ids` names the node, its OWNER and, where the host passes
/// one, the AGENT key that acts on it, so the owner can always withdraw it
/// (CC 2.4.1.1 rule 2: the target names its subjects). `st` is the
/// statement as [`consent_row`] takes it, with `dimension`
/// `consent:community_trust:v1` and `subject` the node; the owner is the node's
/// owner at the draft's instant (the caller reads it: this producer reads no
/// store). An owner's grant names `st.head`, the live owner binding
/// (`ask::consent::community_trust_refs` gives it); the node's own names none.
///
/// # Errors
/// `InvalidArgument` as [`consent_row`], and for a `st` that is not a
/// community-trust grant about `node`.
pub fn community_trust_grant(
    pen: &Pen,
    st: &ConsentStatement<'_>,
    owner: &str,
    agent: Option<&str>,
) -> Result<Draft, Error> {
    if !st.dimension.starts_with(OWNER_CONSENT) {
        return Err(Error::InvalidArgument(
            "community_trust_grant: the dimension is consent:community_trust".into(),
        ));
    }
    let mut subjects: Vec<&str> = vec![st.subject, owner];
    subjects.extend(agent);
    consent_row_naming(pen, st, &subjects)
}

fn consent_row_naming(
    pen: &Pen,
    c: &ConsentStatement<'_>,
    subjects: &[&str],
) -> Result<Draft, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("consent_row: {m}"));
    let person = PERSON_CONSENT.iter().any(|p| c.dimension.starts_with(p));
    // CC 3.3.1 (corrected): a `consent:scope:{kind}` row is admitted as any
    // row; no fold reads it.
    let scope_row = c.dimension.starts_with("consent:scope:");
    if !person && !scope_row && !c.dimension.starts_with(OWNER_CONSENT) {
        return Err(bad(
            "the dimension is consent:state:granted|revoked, consent:stream:{kind}, \
             consent:partnership_grant, consent:community_trust or consent:scope:{kind}",
        ));
    }
    if person && c.subject != pen.iss {
        return Err(bad("a person's consent row has the person as its subject"));
    }
    if c.dimension.starts_with("consent:state:granted") && c.consent_scope.is_none_or(str::is_empty)
    {
        return Err(bad("`consent:state:granted` states its `scope`"));
    }
    let family = stage_family(c.dimension)?;
    let mut m = vec![
        (t("dimension"), t(c.dimension)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(c.asserted_at_ms)),
        (t("cohort_scope"), t(c.scope.word())),
    ];
    if let Some(s) = c.consent_scope {
        m.push((t("scope"), t(s)));
    }
    if let Some(b) = c.body {
        m.push((t("body"), claim_body(b)?));
    }
    if let Some(k) = c.for_key {
        m.push((t("for_key_id"), t(k)));
    }
    if !subjects.is_empty() {
        let mut subs: Vec<Value> = subjects.iter().map(|k| t(k)).collect();
        subs.sort_by_key(cde::encode);
        subs.dedup();
        m.push((t("subject_key_ids"), Value::Array(subs)));
    }
    if let Some(u) = c.valid_until_ms {
        m.push((t("valid_until"), Value::Uint(u)));
    }
    // CC 3.3.1 (pre13 ruling R2): a row names its head where its signer is
    // the OWNER of the key the row is about, whether that key is stated as
    // `for_key_id` or as the attested key (`sub`). The one decision: the key
    // the row is about is not the signer's own.
    let about = c.for_key.unwrap_or(c.subject);
    let stewards = about != pen.iss;
    if stewards && c.head.is_none() {
        return Err(bad(
            "act_names_no_head: a row for another key exercises a standing and names its head (`head`, the owner binding)",
        ));
    }
    if !stewards && c.head.is_some() {
        return Err(bad(
            "`head` rides only a row about another key (its `for_key_id`, else its subject)",
        ));
    }
    // CC pre13 (ruling R3): a consent-leaf renewal or changed grant is a
    // `scores` row naming the party's latest earlier row under `refs.prev`:
    // no `supersedes`, no `refs.target`. `replaces` is that earlier row,
    // read from its statement and checked (same family, sub, dimension and
    // author); it IS `refs.prev`.
    let replaced = c
        .replaces
        .map(|st| renewal_target(pen, &family, c.subject, c.dimension, st))
        .transpose()?;
    if let (Some(r), Some(p)) = (replaced.as_ref(), c.prev) {
        if r != p {
            return Err(bad("`replaces` and `prev` name different rows"));
        }
    }
    let prev: Option<Digest32> = replaced.or_else(|| c.prev.copied());
    let row_type = attestation_type::SCORES;
    // The consent's voice cites with it: `c.cites` carries the answers
    // through which its place landed (`ConsentRefs::cites`).
    let voice = c.voice.map(|v| VoiceRef::plain(set_of(&[*v])));
    if c.head.is_some() || voice.is_some() || prev.is_some() || !c.cites.is_empty() {
        m.push((
            t("refs"),
            Refs {
                head: c.head,
                prev: prev.as_ref(),
                target: None,
                voice,
                cites: c.cites,
                ..Refs::default()
            }
            .value(),
        ));
    }
    finish(pen, c.subject, row_type, &family, m)
}

/// The two drafts of a file's MOVE ([`file_move`]).
#[derive(Clone, Debug)]
pub struct FileMove {
    /// The new `file:v1` row in the target room, naming the old row in
    /// `refs.prev`, with the disclosures of its blind members.
    pub placed: BlindDraft,
    /// The withdrawal of the old row in its own room.
    pub withdrawn: Draft,
}

/// The row id of a held `file:v1` statement of `pen`'s, for a revision's
/// `refs.prev`: refused when the statement is no file row or `pen` is not its
/// author.
///
/// # Errors
/// `InvalidArgument` as above.
pub fn file_revision_of(pen: &Pen, old_statement: &[u8]) -> Result<Digest32, Error> {
    let old = TargetRow::read(old_statement)?;
    old.require_author(pen)?;
    if stage_family("file:v1")? != old.family {
        return Err(Error::InvalidArgument(
            "target statement: a file's revision names a file row".into(),
        ));
    }
    Ok(old.id)
}

/// **A FILE'S REVISION** (Server's shape): a new [`file_row`] whose
/// `refs.prev` names the row it supersedes (`old_statement`, the author's own
/// file row). A RENAME states the same address and size with a new name; a
/// REPLACE states a new address. `refs.prev` is set from the old row (a
/// `facts.prev` naming another row is refused). Which revision is the head
/// is the crate's ([`crate::ask::claims::file_heads`]). The members its
/// family blinds are minted as disclosures, as [`file_row`]'s are.
///
/// # Errors
/// As [`file_revision_of`] and [`file_row`].
#[allow(clippy::too_many_arguments)]
pub fn file_revise(
    pen: &Pen,
    old_statement: &[u8],
    address: FileAddress<'_>,
    size: u64,
    bytes: Option<&[u8]>,
    body: &FileBody<'_>,
    facts: &ContentFacts<'_>,
) -> Result<BlindDraft, Error> {
    let old = file_revision_of(pen, old_statement)?;
    if facts.prev.is_some_and(|p| *p != old) {
        return Err(Error::InvalidArgument(
            "file_revise: `facts.prev` names another row than the one revised".into(),
        ));
    }
    file_row(
        pen,
        address,
        size,
        bytes,
        body,
        &ContentFacts {
            prev: Some(&old),
            ..*facts
        },
    )
}

/// **A FILE'S MOVE** (Server's shape): a new `file:v1` in the target room
/// (`facts`, its placement) citing the old row in `refs.prev`, and a
/// withdrawal of the old row in its own room (its head and privacy:
/// `old_room_head`, `old_room_voice`). The caller signs and submits both.
/// The members its family blinds are minted as disclosures (CC 2.6.1.10).
///
/// # Errors
/// As [`file_revise`] and [`content_withdraw`].
#[allow(clippy::too_many_arguments)]
pub fn file_move(
    pen: &Pen,
    old_statement: &[u8],
    address: FileAddress<'_>,
    size: u64,
    bytes: Option<&[u8]>,
    body: &FileBody<'_>,
    facts: &ContentFacts<'_>,
    old_room_head: &Digest32,
    old_room_voice: RoomVoice<'_>,
) -> Result<FileMove, Error> {
    let placed = file_revise(pen, old_statement, address, size, bytes, body, facts)?;
    let withdrawn = content_withdraw(
        pen,
        &Retraction {
            target_statement: old_statement,
            head: old_room_head,
            voice: old_room_voice,
            asserted_at_ms: facts.asserted_at_ms,
        },
    )?;
    Ok(FileMove { placed, withdrawn })
}

#[cfg(test)]
mod blind_tests {
    use super::*;

    fn body(members: &[&str]) -> Value {
        Value::Map(members.iter().map(|k| (t(k), t("x"))).collect())
    }

    /// CC 2.6.1.10: the family's table decides, never the caller.
    #[test]
    fn the_family_table_decides_what_is_minted() {
        // chat blinds `emoji`, `note`, `sealed`, `text`: each one carried is
        // minted, the identifiers stay.
        let (b, set) = blind_body("chat:.", &body(&["text", "note", "epoch"])).unwrap();
        assert_eq!(set.disclosures.len(), 2);
        assert!(b.get_text("text").is_none() && b.get_text("note").is_none());
        assert!(b.get_text("epoch").is_some());
        // A blind member the body does not carry: nothing to mint, no error.
        let (b, set) = blind_body("chat:.", &body(&["epoch"])).unwrap();
        assert!(set.is_empty());
        assert_eq!(b, body(&["epoch"]));
        // A family whose cell blinds nothing mints nothing, a note included.
        let (b, set) = blind_body("archive_release:.basis", &body(&["note"])).unwrap();
        assert!(set.is_empty());
        assert!(b.get_text("note").is_some());
        // A family no pattern matches mints nothing.
        let (_, set) = blind_body("no_such_family:.x", &body(&["note"])).unwrap();
        assert!(set.is_empty());
        // A file blinds its name and its sealed descriptor.
        let (_, set) = blind_body("file:.version", &body(&["name", "format"])).unwrap();
        assert_eq!(set.disclosures.len(), 1);
    }
}

/// What one reachability observation states (CC 3.1.9.4, the
/// `observation:reachability:v1` family). The row is the signer's own: there
/// is no subject parameter, so a row about, or on behalf of, another key
/// cannot be drafted.
///
/// Mapping from the CIRISPersist#1340 sketch to the members CC registers:
/// `status` is CC's `score` (`operational` / `degraded` / `outage`, stated as
/// `+1` / `0` / `-1`); `expires_at_ms` is CC's `valid_until`; `observed` is a
/// stable label (`service:us.billing`, `provider:groq`), not a federation key.
#[derive(Clone, Copy, Debug)]
pub struct ReachabilityObservation<'a> {
    /// `observed`: the target's stable label. Never a federation key.
    pub observed: &'a str,
    /// `endpoint`: what was hit, where the probe has one.
    pub endpoint: Option<&'a str>,
    /// `via`: the vantage or path (`FSD/MULTI_VANTAGE.md`), where stated.
    pub via: Option<&'a str>,
    /// `score`: `operational`, `degraded` or `outage`.
    pub score: &'a str,
    /// `latency_ms`, where measured.
    pub latency_ms: Option<u64>,
    /// `confidence`, in `[0, 1]`, where stated.
    pub confidence: Option<f64>,
    /// `evidence_refs`: the probe results, as digests.
    pub evidence_refs: &'a [Digest32],
    /// `asserted_at`, POSIX ms: the instant of the observation.
    pub asserted_at_ms: u64,
    /// `valid_until`, POSIX ms: the freshness window's end.
    pub valid_until_ms: Option<u64>,
    /// Where the row is placed (`cohort_scope`). A status node publishes at
    /// [`BindingScope::Federation`]; the family's `attest` widens by scope
    /// (CC 8.11.9), so a host that places it wider than `self` states the
    /// choice here.
    pub at: BindingScope<'a>,
}

/// **A REACHABILITY OBSERVATION** (v62.9.0, CIRISPersist#1340; the producer
/// the retired `Engine::emit_attestation_self` left a status node without):
/// `observation:reachability:v1`, row type `scores`, first-person
/// (CC 3.1.9.4): `attesting_key_id` = `attested_key_id` = `sub` =
/// `pen.iss`, `witness_relation: self`, no `subject_key_ids`. The host signs
/// the draft (`Engine::sign_draft`) and lands it
/// (`Engine::put_edition2_statement`).
///
/// A LATER OBSERVATION OF THE SAME TARGET SITS BESIDE THE EARLIER ONE. The
/// family is `ByPlacement` (CC 2.4.1.1): that names which roster or binding
/// head a row cites, not one live row per placement; the fold is
/// `key=attested_key_id; pick=union`, so every held observation of a signer
/// is read. A row ends only by an explicit `withdraws` (self) or `supersedes`
/// (its author) naming it under `refs.target`; a newer observation names
/// nothing. A host that wants one row per target retires the old one itself
/// (a retention pass is still needed). Witnessed by
/// `tests/reachability_observation.rs`.
///
/// # Errors
/// `InvalidArgument` for a `score` outside the three words, an empty
/// `observed` or one that is a federation key id, a `confidence` outside
/// `[0, 1]`, a `valid_until` not after `asserted_at`, or an empty
/// `endpoint` / `via`; `edition2_payload_invalid` when persist's payload
/// check refuses it.
pub fn reachability_observation(
    pen: &Pen,
    o: &ReachabilityObservation<'_>,
) -> Result<Draft, Error> {
    const DIM: &str = "observation:reachability:v1";
    let bad = |m: &str| Error::InvalidArgument(format!("reachability_observation: {m}"));
    let score: i64 = match o.score {
        "operational" => 1,
        "degraded" => 0,
        "outage" => -1,
        _ => return Err(bad("`score` is operational, degraded or outage")),
    };
    if o.observed.is_empty() {
        return Err(bad("`observed` names the target"));
    }
    if o.observed.starts_with("urn:ietf:params:oauth:ckt:") {
        return Err(bad(
            "`observed` is a label, not a federation key (CC 3.1.9.4)",
        ));
    }
    for (name, v) in [("endpoint", o.endpoint), ("via", o.via)] {
        if v.is_some_and(str::is_empty) {
            return Err(bad(&format!("`{name}` is empty")));
        }
    }
    if let Some(c) = o.confidence {
        if !c.is_finite() || !(0.0..=1.0).contains(&c) {
            return Err(bad("`confidence` is within [0, 1]"));
        }
    }
    if o.valid_until_ms.is_some_and(|u| u <= o.asserted_at_ms) {
        return Err(bad("`valid_until` is not after `asserted_at`"));
    }
    let fixed6 = |v: i64| {
        if v >= 0 {
            Value::Uint(v.unsigned_abs())
        } else {
            Value::Nint(v.unsigned_abs() - 1)
        }
    };
    let family = stage_family(DIM)?;
    let mut m: Vec<(Value, Value)> = vec![
        (t("dimension"), t(DIM)),
        (t("asserted_at"), Value::Uint(o.asserted_at_ms)),
        (t("witness_relation"), t("self")),
        (t("observed"), t(o.observed)),
        (t("score"), fixed6(score * 1_000_000)),
    ];
    let (cohort, id) = o.at.members();
    m.push((t("cohort_scope"), t(cohort)));
    if let Some((member, v)) = id {
        m.push((t(member), t(v)));
    }
    if crate::federation::edition2::emit::family_is_authored(&family, Some(DIM)) {
        m.push((t("author"), t(&pen.iss)));
    }
    if let Some(e) = o.endpoint {
        m.push((t("endpoint"), t(e)));
    }
    if let Some(v) = o.via {
        m.push((t("via"), t(v)));
    }
    if let Some(l) = o.latency_ms {
        m.push((t("latency_ms"), Value::Uint(l)));
    }
    if let Some(c) = o.confidence {
        #[allow(clippy::cast_possible_truncation)]
        let n = (c * 1_000_000.0).round() as i64;
        m.push((t("confidence"), fixed6(n)));
    }
    if !o.evidence_refs.is_empty() {
        m.push((t("evidence_refs"), set_of(o.evidence_refs)));
    }
    if let Some(u) = o.valid_until_ms {
        m.push((t("valid_until"), Value::Uint(u)));
    }
    finish(pen, &pen.iss, attestation_type::SCORES, &family, m)
}

/// **WITHDRAW A REACHABILITY OBSERVATION** (v62.9.0, CIRISPersist#1340): the
/// way back CC 3.1.9.4 gives `observation:reachability` (`withdraw`, self,
/// selfAct), the replacement for a status node's `purge_attestation_v31`
/// retention pass. A `withdraws` row naming the observation under
/// `refs.target`, family and `sub` copied from it, placement copied from it,
/// signed by the observation's own signer.
///
/// Withdrawal retires the row from reads (`withdrawals::withdrawn_held`
/// answers `Some`); it does NOT delete the row's bytes, which stay held.
///
/// # Errors
/// `InvalidArgument` when the target does not decode, is not an
/// `observation:reachability` `scores` row, or is not `pen.iss`'s own (its
/// `sub`, and its `author` where it states one, is not the signer);
/// `edition2_payload_invalid` when persist's payload check refuses it.
pub fn reachability_observation_withdraw(
    pen: &Pen,
    target_statement: &[u8],
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    let target = TargetRow::read(target_statement)?;
    if target.family != ciris_verify_core::namespace_match::family_id("observation:reachability")
        || target.row_type != attestation_type::SCORES
    {
        return Err(Error::InvalidArgument(
            "target statement: not an observation:reachability row".into(),
        ));
    }
    if target.sub != pen.iss
        || target
            .payload
            .get_text("author")
            .and_then(Value::as_text)
            .is_some_and(|a| a != pen.iss)
    {
        return Err(Error::InvalidArgument(
            "target statement: the signer is not the observation's own signer".into(),
        ));
    }
    let mut m = vec![(t("asserted_at"), Value::Uint(asserted_at_ms))];
    if crate::federation::edition2::emit::family_is_authored(
        &target.family,
        Some("observation:reachability:v1"),
    ) {
        m.push((t("author"), t(&pen.iss)));
    }
    for member in ["cohort_scope", "community_id", "family_id"] {
        if let Some(v) = target.text(member) {
            m.push((t(member), t(&v)));
        }
    }
    m.push((
        t("refs"),
        Refs {
            target: Some(&target.id),
            ..Refs::default()
        }
        .value(),
    ));
    finish(
        pen,
        &target.sub,
        attestation_type::WITHDRAWS,
        &target.family,
        m,
    )
}

/// The `{digest, size}` of some bytes (CC 5.3.2.11), as a
/// [`ResultObservation`] names the bytes its call sent and received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BytesDescriptor<'a> {
    /// SHA-256 over the bytes.
    pub digest: &'a Digest32,
    /// How many bytes.
    pub size: u64,
}

impl BytesDescriptor<'_> {
    fn value(&self) -> Value {
        sorted_map(vec![
            (
                t("digest"),
                ciris_verify_core::edition2::hash_digest_value(self.digest),
            ),
            (t("size"), Value::Uint(self.size)),
        ])
    }
}

/// What a node's adapter was answered (CC 3.1.9.4, the
/// `observation:result:{kind}:v1` family). The row is the signing node's own:
/// there is no subject parameter, so a row about, or on behalf of, another key
/// cannot be drafted. An adapter has no key, and the row says nothing of who
/// owns the endpoint.
///
/// **A SECRET STANDS AS ITS REFERENCE, NEVER AS ITS VALUE** (CC 3.1.9.4, CC
/// 2.7.11), and that is the caller's to do: persist sees digests alone and
/// cannot tell. Compute `call` and `request` over a form in which each secret (an
/// API key, a token, a signed URL's signature) is replaced by its reference. A
/// digest over the value lets whoever holds the row test guesses of it.
/// `endpoint` stands in clear: give it no query, no credentials and nothing a
/// person asked.
#[derive(Clone, Copy, Debug)]
pub struct ResultObservation<'a> {
    /// `{kind}`: `llm`, `search` or `http`.
    pub kind: &'a str,
    /// `call`: the call's fingerprint (CC 2.7.11, `CEG-call/2`).
    pub call: &'a Digest32,
    /// `unit`: the adapter's digest, as its `admission:unit` row or the node's
    /// attested build names it. Persist does not look for either.
    pub unit: &'a Digest32,
    /// `endpoint`: what was asked, a label of 1 to 2048 bytes: the host and the
    /// path, never the query, and no part of the path that holds the question.
    /// Never a federation key.
    pub endpoint: &'a str,
    /// `request`: what the adapter asked, before any secret is opened (above): over
    /// HTTP the method and the address, and the body where one is sent.
    pub request: BytesDescriptor<'a>,
    /// `response`: the body as the service meant it, its content coding and its
    /// transfer coding undone and its headers left out. An empty body that came back
    /// has the size 0.
    ///
    /// v63.12.0 (CC 2.6.1.4, CIRISConstitution#334) — `None` where nothing came back:
    /// the row then states no `response` and cites nothing. An `answered` row always
    /// states one.
    pub response: Option<BytesDescriptor<'a>>,
    /// `status`: `answered`, `refused` or `failed`.
    pub status: &'a str,
    /// Evidence beside the response, whose digest the producer always cites
    /// itself, first: the request's digest where the node keeps those bytes, or an
    /// endpoint's own signature over its response. None without a response.
    pub further_evidence: &'a [Digest32],
    /// `asserted_at`, POSIX ms: the instant of the answer.
    pub asserted_at_ms: u64,
    /// Where the row is placed. `self`, unless the node's OWNER chose wider: a
    /// request can hold a person's question, and widening is never the adapter's
    /// act (CC 3.1.9.4). Persist cannot see whose choice it was.
    pub at: BindingScope<'a>,
    /// `refs.head` (CC 2.4.1.1). At `self` or in the commons: for a node that has
    /// an owner the binding it signs under
    /// ([`crate::Engine::trace_owner_heads`] answers it for a node's key too),
    /// `None` for one that has none. In a room or a family: the roster version,
    /// REQUIRED.
    pub head: Option<&'a Digest32>,
    /// The signer's own earlier row that this one replaces, as its statement:
    /// of the same kind and at the same placement. `None` for a row that stands
    /// beside what is held.
    pub replaces: Option<&'a [u8]>,
}

/// **WHAT AN ADAPTER WAS ANSWERED** (CIRISPersist#1362):
/// `observation:result:{kind}:v1`, first-person (CC 3.1.9.4):
/// `attesting_key_id` = `attested_key_id` = `sub` = `pen.iss`,
/// `witness_relation: self`, no `subject_key_ids`. The host signs the draft with
/// the NODE's key (`Engine::sign_draft`) and lands it
/// (`Engine::put_edition2_statement`). The bytes need not be held here.
///
/// THE ENCODING (CC 2.6.1.4): `call` and `unit` are `hash-digest`s, `request` and
/// `response` are `{"digest": hash-digest, "size": uint}`, and `status` stands as its
/// word beside the `score` it maps to (`+1` / `0` / `-1`). `evidence_refs` is a sequence
/// of content hashes (CC 5.3.2.11): the response's, then what stands beside it.
///
/// HOW A ROW ENDS. Two rows of one call stand beside each other (`pick=union`).
/// [`ResultObservation::replaces`] drafts a `supersedes` instead. The family's card
/// gives it no other way back; the signer may still withdraw its own row (CC
/// 2.4.1.1 rule 1) with [`claim_withdraw`].
///
/// # Errors
/// `InvalidArgument` for a `kind` or a `status` outside its three words, an
/// `endpoint` that is empty, too long or a federation key id, or that has a query, an
/// `answered` row without a response, evidence beside none, no `head` in a room or a family
/// (`act_names_no_head`), and a `replaces` that is not the signer's own row of this
/// kind at this placement; `edition2_payload_invalid` when persist's payload check
/// refuses it.
pub fn result_observation(pen: &Pen, o: &ResultObservation<'_>) -> Result<Draft, Error> {
    use crate::federation::edition2::head_rule::{head_kind, Placement, SignerCapacity};
    use ciris_verify_core::edition2::hash_digest_value;
    let bad = |m: &str| Error::InvalidArgument(format!("result_observation: {m}"));
    if !matches!(o.kind, "llm" | "search" | "http") {
        return Err(bad("`kind` is llm, search or http"));
    }
    // Millionths, as every score is written.
    let score = match o.status {
        "answered" => Value::Uint(1_000_000),
        "refused" => Value::Uint(0),
        "failed" => Value::Nint(999_999),
        _ => return Err(bad("`status` is answered, refused or failed")),
    };
    if !(1..=2048).contains(&o.endpoint.len()) {
        return Err(bad("`endpoint` names what was asked, in 1 to 2048 bytes"));
    }
    if o.endpoint.contains('?') {
        return Err(bad("`endpoint` has no query (CC 3.1.9.4)"));
    }
    if o.response.is_none() && (o.status == "answered" || !o.further_evidence.is_empty()) {
        return Err(bad(
            "nothing came back: such a row is not `answered`, and it cites nothing",
        ));
    }
    if o.endpoint.starts_with("urn:ietf:params:oauth:ckt:") {
        return Err(bad(
            "`endpoint` is a label, not a federation key (CC 3.1.9.4)",
        ));
    }
    let dimension = format!("observation:result:{}:v1", o.kind);
    let family = stage_family(&dimension)?;
    let (cohort, group) = o.at.members();
    // Whether the node has an owner is not known here, so only what is asked of
    // every signer is required: a roster version in a room or a family.
    let asked = head_kind(
        &family,
        Some(o.kind),
        Placement::of_scope(Some(cohort)),
        SignerCapacity::Person,
    );
    if o.head.is_none() && asked.requires_a_head() {
        return Err(bad(
            "act_names_no_head: a row in a room or a family names the roster version in `refs.head`",
        ));
    }
    let target = match o.replaces {
        None => None,
        Some(st) => {
            let id = renewal_target(pen, &family, &pen.iss, &dimension, st)?;
            let earlier = TargetRow::read(st)?;
            if earlier.text("cohort_scope").as_deref() != Some(cohort)
                || group.is_some_and(|(k, v)| earlier.text(k).as_deref() != Some(v))
            {
                return Err(bad("a replacement stays where the earlier row is placed"));
            }
            Some(id)
        }
    };
    let mut evidence: Vec<&Digest32> = Vec::new();
    for digest in o
        .response
        .iter()
        .map(|r| r.digest)
        .chain(o.further_evidence)
    {
        if !evidence.contains(&digest) {
            evidence.push(digest);
        }
    }
    let mut m: Vec<(Value, Value)> = vec![
        (t("dimension"), t(&dimension)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(o.asserted_at_ms)),
        (t("witness_relation"), t("self")),
        (t("cohort_scope"), t(cohort)),
        (t("call"), hash_digest_value(o.call)),
        (t("unit"), hash_digest_value(o.unit)),
        (t("endpoint"), t(o.endpoint)),
        (t("request"), o.request.value()),
        (t("status"), t(o.status)),
        (t("score"), score),
    ];
    if let Some(response) = &o.response {
        let evidence = evidence.into_iter().map(hash_digest_value).collect();
        m.push((t("response"), response.value()));
        m.push((t("evidence_refs"), Value::Array(evidence)));
    }
    if let Some((member, v)) = group {
        m.push((t(member), t(v)));
    }
    if o.head.is_some() || target.is_some() {
        m.push((
            t("refs"),
            Refs {
                head: o.head,
                target: target.as_ref(),
                ..Refs::default()
            }
            .value(),
        ));
    }
    let row_type = if target.is_some() {
        attestation_type::SUPERSEDES
    } else {
        attestation_type::SCORES
    };
    finish(pen, &pen.iss, row_type, &family, m)
}

// ---------------------------------------------------------------------------
// v62.10.0 — the three rows Server 0.6.10 writes through the retired
// `put_attestation_authored` / `emit_attestation_self`: a device grant, a
// session claim and a duty conferral. Each is a draft the host signs
// (`Engine::sign_draft`) and lands (`Engine::put_edition2_statement`); the way
// back of each is [`claim_withdraw`].
// ---------------------------------------------------------------------------

/// The longest lease a session claim may state (CC 3.1.3.1): one day, in
/// milliseconds. `valid_until` minus `claimed_at` is at most this.
pub const SESSION_LEASE_MAX_MS: u64 = 86_400_000;

/// A `scope` word of a device grant or a duty conferral that no grant of its
/// kind holds.
pub const DELEGATION_SCOPE_OUT_OF_ROLE: &str = "delegation_scope_out_of_role";

/// What a session claim states (the input of [`session_claim`]).
#[derive(Clone, Copy, Debug)]
pub struct SessionClaimFacts<'a> {
    /// The room the session is in (`community_id`): the group id of its
    /// founding row. The claim is placed there (`cohort_scope` `community`),
    /// so the room's members read which occurrence handles the session.
    pub community_id: &'a str,
    /// The session (`session_id`).
    pub session_id: &'a str,
    /// `claimed_at`, POSIX ms: this row's own instant. Its lease runs from
    /// here; the session's place in the fold is the `claimed_at` of the first
    /// row of the supersedes chain (provisional pending the Kernel's fold).
    pub claimed_at_ms: u64,
    /// `valid_until`, POSIX ms: the lease's end, after `claimed_at` and at
    /// most [`SESSION_LEASE_MAX_MS`] past it.
    pub valid_until_ms: u64,
    /// The signer's earlier claim this one renews: a `supersedes` naming it
    /// in `refs.target` (CC 3.1.3.1: "replace: by=same_attester"). `None` for
    /// a first claim.
    pub replaces: Option<&'a [u8]>,
    /// The room's privacy and, in a private room, the signer's voice head.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
}

/// **A SESSION CLAIM** (v62.10.0; the producer the retired
/// `Engine::emit_attestation_self` left a node without): `session:claim:v1`,
/// row type `scores`, family `session:{kind}` (CC 3.1.3.1, CC 3.4.5).
///
/// WHO SIGNS. The occurrence itself: a self-report, `author` = `sub` =
/// `pen.iss`, the occurrence key that will act. There is no subject
/// parameter, so a claim for another key cannot be drafted.
///
/// PLACEMENT. In the room it keys: `cohort_scope` `community` and
/// `community_id` the room's group id, which is also the member the claim is
/// keyed by (a placement id is stated only at a `community` placement, so a
/// claim at `self` would carry no `community_id` and be no claim). The room
/// reads who handles each of its sessions.
///
/// Members: `dimension`, `author`, `asserted_at`, `cohort_scope`,
/// `community_id`, `session_id`, `claimed_at` and `valid_until` (POSIX ms),
/// and in a private room `refs.voice`. The lease runs forward from the claim
/// for at most [`SESSION_LEASE_MAX_MS`]; the family refuses a claim that
/// states neither. It names no head: the occurrence's own report.
///
/// The claim is signed with the key's own reference (`pen.kid`), whatever
/// identity `pen.iss` names.
///
/// WAY BACK. A renewal is a `supersedes` ([`SessionClaimFacts::replaces`]);
/// an end is [`claim_withdraw`], by the author or the subject (the same key).
/// Which occurrence handles a session is the earliest place, ties on the
/// lowest key (`federation::session_claim::resolve_claim`); a claim's place is
/// the `claimed_at` of the first row of its supersedes chain, and each row's
/// lease runs from its own `claimed_at` (provisional pending the Kernel's
/// fold; `ask::in_force::session_holder`).
///
/// # Errors
/// `InvalidArgument` for an empty `session_id`, a `community_id` that is no
/// group id, a lease that does not run forward or runs past a day, or a
/// `replaces` that is not the signer's own claim; `edition2_payload_invalid`
/// when persist's payload check refuses it.
pub fn session_claim(pen: &Pen, c: &SessionClaimFacts<'_>) -> Result<Draft, Error> {
    use crate::federation::session_claim::SESSION_CLAIM_DIMENSION as DIM;
    // A claim is the occurrence's own report (CC 3.4.3): it is signed with the
    // key's own reference, whatever identity the pen signs as, so a seated
    // device's claim names the device and not its person.
    let own = Pen {
        kid: pen.kid,
        iss: ciris_verify_core::edition2::identity_ref(&pen.kid),
    };
    let pen = &own;
    let bad = |m: &str| Error::InvalidArgument(format!("session_claim: {m}"));
    if c.session_id.is_empty() {
        return Err(bad("a claim names its session"));
    }
    if !crate::federation::edition2::group_id::is_group_ref(c.community_id) {
        return Err(bad(
            "`community_id` is the room's group id (CC 3.1.3.1, CC 2.1)",
        ));
    }
    if c.valid_until_ms <= c.claimed_at_ms {
        return Err(bad(
            "a lease runs forward: `valid_until` is after `claimed_at`",
        ));
    }
    if c.valid_until_ms - c.claimed_at_ms > SESSION_LEASE_MAX_MS {
        return Err(bad(
            "a lease is at most a day (86400 s); renew by superseding",
        ));
    }
    let family = stage_family(DIM)?;
    let mut m: Vec<(Value, Value)> = vec![
        (t("dimension"), t(DIM)),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(c.asserted_at_ms)),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(c.community_id)),
        (t("session_id"), t(c.session_id)),
        (t("claimed_at"), Value::Uint(c.claimed_at_ms)),
        (t("valid_until"), Value::Uint(c.valid_until_ms)),
    ];
    let target = match c.replaces {
        None => None,
        Some(st) => Some(renewal_target(pen, &family, &pen.iss, DIM, st)?),
    };
    if target.is_some() || c.voice.value().is_some() {
        m.push((
            t("refs"),
            Refs {
                target: target.as_ref(),
                voice: c.voice.value(),
                ..Refs::default()
            }
            .value(),
        ));
    }
    let row_type = if target.is_some() {
        attestation_type::SUPERSEDES
    } else {
        attestation_type::SCORES
    };
    finish(pen, &pen.iss, row_type, &family, m)
}

/// What a device-authorization grant states (the input of [`device_grant`]).
#[derive(Clone, Copy, Debug)]
pub struct DeviceGrant<'a> {
    /// The client key the owner delegates to (the row's `sub`).
    pub delegate: &'a str,
    /// The capability the grant confers: a set of scope tokens, at least one,
    /// none an `infra:*` token (those are an owner binding's).
    pub scope: &'a [&'a str],
    /// `delegation_purpose`: what the grant is for (Server's `goal`). It is
    /// never `owner_binding`, the ownership family's one purpose.
    pub purpose: Option<&'a str>,
    /// `delegation_valid_from`, POSIX ms; absent reads `asserted_at`.
    pub valid_from_ms: Option<u64>,
    /// `delegation_valid_until`, POSIX ms: the grant's expiry, after
    /// `asserted_at` and after `valid_from`.
    pub valid_until_ms: u64,
    /// Where the grant is placed.
    pub at: BindingScope<'a>,
    /// The head the placement is read at (`refs.head`), where it has one.
    pub head: Option<&'a Digest32>,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
}

/// **A DEVICE-AUTHORIZATION GRANT** (v62.10.0; CC 4.4.3.19, CC 2.6.1.9): an
/// owner's delegation to a client key, as `self:delegates_to` (row type
/// `delegates_to`, `dimension` `self:delegates_to:v1`), `sub` the client key.
///
/// WHO SIGNS. The owner, authored (`author` = `pen.iss`): the family's signer
/// is `self`, and the act is the owner's own. The client key's own statement
/// over the same payload (`delegate`, by `sub`) and the voice of the owner of
/// that key (`delegate_owner`) are [`further_voice`] drafts, which the family
/// reads "when act=own". The grant confers nothing past what those voices
/// and the crate's reading give it.
///
/// Members: `dimension`, `author`, `asserted_at`, `scope` (a set),
/// `subject_key_ids` (the client: the key the crate's withdrawal reading
/// lets withdraw it, CC 2.4.1.1 rule 2), `delegation_valid_until`, `cohort_scope` (and its id member), and where
/// stated `delegation_valid_from`, `delegation_purpose` and `refs.head`. The
/// family has no member for a re-delegation budget, so none is written: a
/// grant is a leaf, and what Server called `constraints` is the `scope` set
/// and the purpose.
///
/// WAY BACK. [`claim_withdraw`] names the grant, by the owner (its author) or
/// the client (its subject).
///
/// # Errors
/// [`DELEGATION_SCOPE_OUT_OF_ROLE`] for an `infra:*` scope token;
/// `InvalidArgument` for no delegate, the owner delegating to itself, an
/// empty or repeated scope, a purpose that is empty or `owner_binding`, or a
/// term that does not run forward; `edition2_payload_invalid` when persist's
/// payload check refuses it.
pub fn device_grant(pen: &Pen, g: &DeviceGrant<'_>) -> Result<Draft, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("device_grant: {m}"));
    if g.delegate.is_empty() || g.delegate == pen.iss {
        return Err(bad("a grant names a client key other than the owner's"));
    }
    delegation_scope_check("device_grant", g.scope)?;
    if let Some(p) = g.purpose {
        if p.is_empty() || p == crate::federation::types::owner_binding::PURPOSE {
            return Err(bad(
                "`delegation_purpose` is non-empty and is never `owner_binding`",
            ));
        }
    }
    if g.valid_until_ms <= g.asserted_at_ms
        || g.valid_from_ms.is_some_and(|f| f >= g.valid_until_ms)
    {
        return Err(bad(
            "the term runs forward: `delegation_valid_until` is after `asserted_at` and the start",
        ));
    }
    let mut m: Vec<(Value, Value)> = vec![
        (
            t("dimension"),
            t(crate::federation::self_at_login::DIMENSION_DELEGATES_TO),
        ),
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(g.asserted_at_ms)),
        (t("scope"), text_set("scope", g.scope)?),
        (t("subject_key_ids"), Value::Array(vec![t(g.delegate)])),
        (t("delegation_valid_until"), Value::Uint(g.valid_until_ms)),
    ];
    if let Some(f) = g.valid_from_ms {
        m.push((t("delegation_valid_from"), Value::Uint(f)));
    }
    if let Some(p) = g.purpose {
        m.push((t("delegation_purpose"), t(p)));
    }
    let (cohort, id) = g.at.members();
    m.push((t("cohort_scope"), t(cohort)));
    if let Some((member, v)) = id {
        m.push((t(member), t(v)));
    }
    if let Some(h) = g.head {
        m.push((
            t("refs"),
            Refs {
                head: Some(h),
                ..Refs::default()
            }
            .value(),
        ));
    }
    finish(
        pen,
        g.delegate,
        attestation_type::DELEGATES_TO,
        crate::federation::edition2::emit::DELEGATES_TO_FAMILY,
        m,
    )
}

/// The scope set of a device grant: non-empty, no repeat, no empty token, no
/// `infra:*` token.
fn delegation_scope_check(what: &str, scope: &[&str]) -> Result<(), Error> {
    if let Some(bad) = scope
        .iter()
        .find(|s| s.is_empty() || s.starts_with("infra:"))
    {
        return Err(Error::InvalidArgument(format!(
            "{what}: {DELEGATION_SCOPE_OUT_OF_ROLE}: {bad:?} is no capability a grant of this kind confers"
        )));
    }
    Ok(())
}

/// What a duty conferral states (the input of [`duty_conferral`]).
#[derive(Clone, Copy, Debug)]
pub struct DutyConferral<'a> {
    /// The key the duty seat is conferred on (the row's `sub`).
    pub delegate: &'a str,
    /// The duty: one of `moderate`, `review`, `slash`, `takedown` (CC 2.7.5).
    /// One duty to a row: the crate's seat view reads one scope token a row.
    pub duty: &'a str,
    /// `delegation_valid_until`, POSIX ms: the seat's own stated end, after
    /// `asserted_at`. `None` states none.
    pub valid_until_ms: Option<u64>,
    /// The community the seat is over (`community_id`): its group id.
    pub room: &'a str,
    /// The roster head the duty holders are counted at (`refs.head`): a head
    /// of the room (`ask::seats::roster_heads`).
    pub head: &'a Digest32,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// The voices' key list entries the row names under `refs.also.cites`
    /// ([`VoiceEntries`]): required, no default.
    pub voice_entries: VoiceEntries<'a>,
}

/// **A DUTY SEAT CONFERRAL** (v62.10.0; CC 2.7.5, CC 4.5.4 line (iv), CC
/// 3.1.3, CC 4.4.3.34): a community's duty holders confer a duty (`moderate`,
/// `review`, `slash` or `takedown`) on a key, as the `delegates_to` row of
/// family `self:delegates_to` placed at the community (`cohort_scope`
/// `community`, `community_id` the room), `sub` the new holder. It is not a
/// root grant: the accord confers no duty, and no federation-wide duty seat
/// exists (`trust:{job}` labels are not a `self:` family, CC 3.1.3).
///
/// WHO SIGNS. The room's duty holders, so a COUNTED row (no `author`; each
/// statement is one holder's voice over this one payload, counted at the
/// roster `head`): a strict majority of the duty holders, or the lone holder
/// alone; where two or more hold the duty, a lone holder's voice concludes
/// nothing (`duty_conferral_counted_required`). The NEW holder's own
/// statement over the same payload is its acceptance ([`further_voice`]
/// signed by the delegate): no one holds a duty they did not accept. This
/// draft is the voice of `pen`, a holder; the others are [`further_voice`]
/// drafts. The delegate must be on the room's roster for the seat to stand.
///
/// Members: `dimension`, `asserted_at`, `scope` (the one duty), `cohort_scope`
/// and `community_id`, `refs.head`, and where stated `delegation_valid_until`.
///
/// WAY BACK. [`counted_withdraw`] on the conferral: a strict majority of the
/// other duty holders, the holder concerned not counted, neither of two
/// holders taking fewer than two voices. Who holds a duty is read by
/// `ask::in_force::duty_holders`. Kernel 0.6.26 judges a counted withdrawal
/// of a duty seat under both the duty holders' count and the members' recall.
///
/// # Errors
/// [`DELEGATION_SCOPE_OUT_OF_ROLE`] for a duty outside the four;
/// `InvalidArgument` for no delegate, a `room` that is no group id, or a term
/// that does not end after `asserted_at`; `edition2_payload_invalid` when
/// persist's payload check refuses it.
pub fn duty_conferral(pen: &Pen, d: &DutyConferral<'_>) -> Result<Draft, Error> {
    let bad = |m: &str| Error::InvalidArgument(format!("duty_conferral: {m}"));
    if d.delegate.is_empty() {
        return Err(bad("a conferral names the key it confers on"));
    }
    if !crate::ask::in_force::DUTY_SCOPES.contains(&d.duty) {
        return Err(Error::InvalidArgument(format!(
            "duty_conferral: {DELEGATION_SCOPE_OUT_OF_ROLE}: {:?} is no duty of a community seat ({:?})",
            d.duty,
            crate::ask::in_force::DUTY_SCOPES
        )));
    }
    if !crate::federation::edition2::group_id::is_group_ref(d.room) {
        return Err(bad("`room` is the community's group id"));
    }
    if d.valid_until_ms.is_some_and(|u| u <= d.asserted_at_ms) {
        return Err(bad("`delegation_valid_until` is after `asserted_at`"));
    }
    let mut m: Vec<(Value, Value)> = vec![
        (
            t("dimension"),
            t(crate::federation::self_at_login::DIMENSION_DELEGATES_TO),
        ),
        (t("asserted_at"), Value::Uint(d.asserted_at_ms)),
        (t("scope"), text_set("scope", &[d.duty])?),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(d.room)),
    ];
    if let Some(u) = d.valid_until_ms {
        m.push((t("delegation_valid_until"), Value::Uint(u)));
    }
    m.push((
        t("refs"),
        Refs {
            head: Some(d.head),
            cites: d.voice_entries.ids(),
            ..Refs::default()
        }
        .value(),
    ));
    finish(
        pen,
        d.delegate,
        attestation_type::DELEGATES_TO,
        crate::federation::edition2::emit::DELEGATES_TO_FAMILY,
        m,
    )
}
