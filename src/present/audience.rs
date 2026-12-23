//! `audience::AudienceRow` for [`PRow`] and the closures `audience::place`
//! and `audiences` take (`WIRE_MAP.md` sections 6.1, 7.7; `ADOPTING.md`,
//! "Caller duties for content and audience"). Lane CONTENT.
//!
//! [`derive`] reads this row's own bytes plus an [`AudCtx`] of what other
//! rows decide. The constructors at the foot only pass through what the
//! caller computed with `seat::Seats::roster`, `seat::Persons::voice`,
//! `seat::person_keys` and `seat::members_at`.

use super::content::{room_of, text, under, ContentError};
use super::k5::audience::{History, Joins, KeyRoom, PersonsOf, Placed, SeatAct};
use super::{Id, Key, PRow};
use std::collections::BTreeSet;

/// What the audience view reads off a row, derived once by [`derive`].
#[derive(Clone, Debug, Default)]
pub struct AudFacts {
    /// The registry pattern of the family id.
    pub family: String,
    /// `cohort_scope`, `addressed`, or the placing row's scope (ctx); empty
    /// where none is stated.
    pub scope: String,
    /// The room's founding row id.
    pub room: Option<Id>,
    /// The keys the row names: `sub`, `subject_key_ids`, `for_key_id`.
    pub named: Vec<Key>,
    /// 0.6.12 (`AudienceRow::recipient`): the one key a row stating `self` is
    /// addressed to: `for_key_id`, else a Welcome's `sub`.
    pub recipient: Option<Key>,
    /// Every row the row names.
    pub names: Vec<Id>,
    /// Offer on a widening, Unseat on a removal.
    pub seat_act: Option<SeatAct>,
    /// A seat row's object: the group's founding row.
    pub obj: Option<Id>,
    /// A seat row's keys: the `member`.
    pub to: Vec<Key>,
    /// The caller's: the row concludes.
    pub concluded: bool,
    /// A custody report's content row (ctx).
    pub evidence: Option<Id>,
    /// A stream head's stream (ctx).
    pub stream: Option<Id>,
    /// `delegation_purpose`.
    pub purpose: Option<String>,
    /// `refs.also.cites`.
    pub cites: Vec<Id>,
    /// `history_on_join`, decoded.
    pub history_on_join: Option<History>,
    /// A key row's room (0.5.3, `AudienceRow::key_room`), filled by
    /// [`derive_key`]; `None` where not presented.
    pub key_room: Option<KeyRoomFact>,
    /// The row is cited by a held bundle (0.5.3), filled by [`derive_key`].
    pub cited_by_bundle: bool,
    /// On an owner binding (0.5.4): the key of the OWNER's statement, the
    /// one whose `iss` is the payload `author` (the node key's statement is
    /// the presented `signer`). `None` on every other row, and where the
    /// owner's statement is not held or not one.
    pub binding_owner: Option<Key>,
    /// v62.0.3 (Kernel 0.6.6 `blob::FileRow::digest`): on a `file:v1` row
    /// addressed by `digest`, the SHA-256 it names; `None` on every other row
    /// (and on a chunked file, which names a stream).
    pub digest: Option<[u8; 32]>,
    /// v63.1.0 (Kernel 0.7.2 `blob::FileRow::carries_bytes`, CC 3.1.2.1): the
    /// row cites its blob by digest and never carries it in the row, at any
    /// size: a file-tree manifest row read as the file `file_row_of` plans
    /// (CIRISEdge#1128). `false` on a `file:v1` row.
    pub blob_by_digest: bool,
    /// v62.0.3 (Kernel 0.6.10 `blob::FileRow::names_digest`, CC C18): on a
    /// `file:v1` row, the digests of its blind members (the SD-CWT
    /// `redacted_claim_keys` of its payload and its body, CC 2.6.1.10): the
    /// SHA-256 of each disclosure's bytes, as CIRISVerify's
    /// `edition2::disclosure::open` yields it. A takedown may cite one as its
    /// `content_sha256`. Empty on every other row.
    pub blind: Vec<[u8; 32]>,
    /// On a self roster's removal proposal (`identity:occurrence_revocation`):
    /// the key it removes, its `occurrence_key_id`. `None` on every other row,
    /// the add (`identity:occurrence`), the held row, the landing and the
    /// answers included.
    pub removal_target: Option<Key>,
}

/// What a key row says of its room, owned (the crate's `KeyRoom` borrows).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyRoomFact {
    /// The record carries no `room`.
    Absent,
    /// The record carries `room`: the room's id as resolved by the caller.
    Room(Id),
    /// A revocation whose revoked key has no held record.
    RecordNotHeld,
    /// A revocation whose revoked key's records name two rooms.
    TwoRooms,
}

/// What [`derive_key`] is given that reads more than this row (0.5.3). It is
/// a second context, beside [`AudCtx`], so a caller of [`derive`] that does
/// not place key rows or bundle-cited rows is unchanged.
pub struct AudKeyCtx<'a> {
    /// The founding row id of a group id (G4), as in [`AudCtx`]: a record's
    /// `room` is "the room's derived id, as `room`" (WIRE_MAP 7.7).
    pub room_of_group: &'a dyn Fn(&str) -> Option<Id>,
    /// On a `key:revocation`: the `room` of EVERY held record of the revoked
    /// key (its `sub`), each resolved (`None` for a record with no `room`).
    /// `Some(&[])` is "the key has no held record" (`RecordNotHeld`); `None`
    /// is "not supplied" (no `key_room` is presented). The gatherer supplies
    /// it from `ask::rows` key-lane reads; nothing is read from a store here.
    pub revoked_key_record_rooms: Option<&'a [Option<Id>]>,
    /// The row id is among the rows any held bundle cites: the gatherer
    /// supplies it from `ask::accord`'s one walk of the bundles' cites.
    pub cited_by_bundle: bool,
}

/// A `key:record`'s own room: its payload `room`, resolved. `Ok(None)` where
/// it carries none (absent or null).
///
/// # Errors
/// [`ContentError::RoomUnresolved`] where it carries a `room` that does not
/// resolve to a founding row (or is not text).
pub fn key_record_room(
    row: &PRow,
    resolve: &dyn Fn(&str) -> Option<Id>,
) -> Result<Option<Id>, ContentError> {
    match row.payload.as_ref().and_then(|p| p.get_text("room")) {
        None | Some(ciris_verify_core::cde::Value::Null) => Ok(None),
        Some(v) => v
            .as_text()
            .and_then(resolve)
            .map(Some)
            .ok_or_else(|| ContentError::RoomUnresolved(format!("{v:?}"))),
    }
}

/// Fill `row.aud.key_room` (a `key:record`: its own room; a `key:revocation`:
/// the crate's `audience::key_room_of_records` over the rooms of every held
/// record of the revoked key) and `row.aud.cited_by_bundle`. Reads only this
/// row and `ctx`.
///
/// # Errors
/// [`ContentError::RoomUnresolved`] as [`key_record_room`].
pub fn derive_key(row: &mut PRow, ctx: &AudKeyCtx<'_>) -> Result<(), ContentError> {
    row.aud.cited_by_bundle = ctx.cited_by_bundle;
    row.aud.key_room = if row.family == "key:record" {
        Some(match key_record_room(row, ctx.room_of_group)? {
            None => KeyRoomFact::Absent,
            Some(id) => KeyRoomFact::Room(id),
        })
    } else if row.family == "key:revocation" {
        ctx.revoked_key_record_rooms.map(|rooms| {
            let refs: Vec<Option<&Id>> = rooms.iter().map(Option::as_ref).collect();
            match super::k5::audience::key_room_of_records(&refs) {
                KeyRoom::Absent => KeyRoomFact::Absent,
                KeyRoom::Room(id) => KeyRoomFact::Room(*id),
                KeyRoom::RecordNotHeld => KeyRoomFact::RecordNotHeld,
                KeyRoom::TwoRooms => KeyRoomFact::TwoRooms,
            }
        })
    } else {
        None
    };
    Ok(())
}

/// What [`derive`] is given that reads more than this row.
///
/// A row is presented only once its room resolves to exactly one founding
/// row (`seat::group_of`); none or rivals is no room and the row waits
/// ([`ContentError::RoomUnresolved`]).
pub struct AudCtx<'a> {
    /// The founding row id of a group id (G4).
    pub room_of_group: &'a dyn Fn(&str) -> Option<Id>,
    /// The scope of the row `audience::followed_of` names, for a row of a
    /// `follows` family with no `cohort_scope` (G3, G34); the caller resolves
    /// it, the crate checks it. Ignored for any other family.
    pub placed_scope: Option<&'a str>,
    /// The row concludes (D).
    pub concluded: bool,
    /// A custody report's content row, its `evidence_refs` resolved (G34).
    pub evidence: Option<Id>,
    /// A stream head's stream, its `sub` resolved (G34).
    pub stream: Option<Id>,
}

// DRY(lead): present::kind::registry_pattern. The family id respelled as the
// registry pattern: `.name` is `{name}`, `.` is `*`.
pub(crate) fn registry_pattern(family_id: &str) -> String {
    family_id
        .split(':')
        .map(|seg| match seg.strip_prefix('.') {
            Some("") => "*".to_owned(),
            Some(name) => format!("{{{name}}}"),
            None => seg.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(":")
}

/// The family as the crate's placement reads it: the registry pattern, its
/// `{stage}` filled in from the row's own `dimension` where that dimension
/// spells the pattern's literal segments (`membership:{stage}` with
/// `membership:acceptance:v1` is `membership:acceptance`). The crate places a
/// stage by its name (CC 3.1.2.1: of the `membership` family only a grant's
/// acceptance and its decline are placed outside a group); the bare pattern
/// names no stage, so a row of every stage read as refused at the commons.
/// Any other pattern, or a dimension that does not line up, is kept as is.
pub(crate) fn stage_named(pattern: &str, dimension: Option<&str>) -> String {
    const STAGE: &str = "{stage}";
    let Some(dim) = dimension else {
        return pattern.to_owned();
    };
    let p: Vec<&str> = pattern.split(':').collect();
    let d: Vec<&str> = dim.split(':').collect();
    if !p.contains(&STAGE) || d.len() < p.len() {
        return pattern.to_owned();
    }
    let mut out = Vec::with_capacity(p.len());
    for (a, b) in p.iter().zip(&d) {
        if *a == STAGE {
            if b.is_empty() || b.starts_with('{') {
                return pattern.to_owned();
            }
            out.push(*b);
        } else if a == b {
            out.push(*a);
        } else {
            return pattern.to_owned();
        }
    }
    out.join(":")
}

// is the family id's registry pattern a `follows` family of the crate's table?
pub(crate) fn follows_family(family_id: &str) -> bool {
    use super::k5::audience::{family_of, FOLLOWS};
    family_of(&registry_pattern(family_id)).is_some_and(|f| FOLLOWS.iter().any(|(p, _)| *p == f.0))
}

const KEY_PREFIX: &str = "urn:ietf:params:oauth:ckt:sha-256:";

/// The key of the owner's statement on an owner binding (WIRE_MAP 7.7
/// `binding_owner`, 0.5.4): the ONE voice whose `iss` is the author, as
/// `PRow::from_voices` identifies it. `None` on any other row.
fn binding_owner(r: &PRow) -> Option<Key> {
    if !super::k5::seat::owner_binding(&registry_pattern(&r.family)) {
        return None;
    }
    let author = r.author.as_deref()?;
    let mut by_author = r.voices.iter().filter(|v| v.iss == author);
    let one = by_author.next()?;
    by_author.next().is_none().then(|| one.key.clone())
}

/// The SHA-256 a `file:v1` row's `body.digest` (`sha256:` and 64 hex)
/// names; `None` for any other row or a digest not of that form.
fn file_digest(r: &PRow) -> Option<[u8; 32]> {
    if registry_pattern(&r.family) != "file:{version}" {
        return None;
    }
    let d = r
        .payload
        .as_ref()?
        .get_text("body")?
        .get_text("digest")?
        .as_text()?;
    <[u8; 32]>::try_from(hex::decode(d.strip_prefix("sha256:")?).ok()?.as_slice()).ok()
}

/// The CDE simple value whose map entry holds a map's redacted-key digests
/// (SD-CWT `redacted_claim_keys`).
const SIMPLE_REDACTED_KEYS: u8 = 59;

/// The digests of a `file:v1` row's blind members: the 32-byte entries of the
/// `redacted_claim_keys` array of its payload and of its `body`. Empty on
/// any other row, and on an entry that is not 32 bytes.
#[must_use]
pub fn blind_digests(r: &PRow) -> Vec<[u8; 32]> {
    if registry_pattern(&r.family) != "file:{version}" {
        return Vec::new();
    }
    let Some(p) = r.payload.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for map in [Some(p), p.get_text("body")].into_iter().flatten() {
        let Some(a) = map
            .get(&ciris_verify_core::cde::Value::Simple(SIMPLE_REDACTED_KEYS))
            .and_then(ciris_verify_core::cde::Value::as_array)
        else {
            continue;
        };
        out.extend(
            a.iter()
                .filter_map(ciris_verify_core::cde::Value::as_bytes)
                .filter_map(|b| <[u8; 32]>::try_from(b).ok()),
        );
    }
    out
}

/// Fill `row.aud` from its own bytes and `ctx`. Reads nothing else.
/// # Errors
/// [`ContentError::RoomUnresolved`] where the row names a room (or a seat
/// row's group) that does not resolve; the row is not presented.
pub fn derive(row: &mut PRow, ctx: &AudCtx<'_>) -> Result<(), ContentError> {
    let r: &PRow = row;
    let for_key = text(r, "for_key_id");
    let dim_stage = |s: &str| {
        r.family.starts_with("membership:")
            && r.author.is_none()
            && text(r, "dimension").is_some_and(|d| d.split(':').nth(1) == Some(s))
    };
    // Kernel 0.6.3: a membership proposal (authored, unlike the counted
    // stages) puts its invitee within its audience; it seats nobody.
    let proposal = r.family.starts_with("membership:")
        && text(r, "dimension").is_some_and(|d| d.split(':').nth(1) == Some("proposal"));
    let seat_act = if dim_stage("widening") {
        Some(SeatAct::Offer)
    } else if dim_stage("removal") {
        Some(SeatAct::Unseat)
    } else if proposal {
        Some(SeatAct::Propose)
    } else {
        None
    };
    let scope = match text(r, "cohort_scope") {
        Some(s) => s.to_owned(),
        None if for_key.is_some() => "addressed".to_owned(),
        // only a `follows` family takes the scope of the row it follows (the
        // caller resolves it); no other family has a scope decided here
        None if follows_family(&r.family) => ctx.placed_scope.unwrap_or("").to_owned(),
        None => String::new(),
    };
    // Kernel 0.6.12 (`AudienceRow::recipient`; CC 5.1): an addressed row is,
    // on the wire, a row that states `self` and names one recipient, its
    // `for_key_id` where it carries one, else a Welcome's `sub` (the joiner).
    let recipient: Option<Key> = for_key.map(str::to_owned).or_else(|| {
        (r.family == ciris_verify_core::namespace_match::family_id(crate::present::mls::P_WELCOME)
            && r.sub.starts_with(KEY_PREFIX))
        .then(|| r.sub.clone())
    });
    let mut named: Vec<Key> = Vec::new();
    if r.sub.starts_with(KEY_PREFIX) {
        named.push(r.sub.clone());
    }
    if let Some(a) = r
        .payload
        .as_ref()
        .and_then(|p| p.get_text("subject_key_ids"))
        .and_then(|v| v.as_array())
    {
        named.extend(a.iter().filter_map(|v| v.as_text()).map(str::to_owned));
    }
    named.extend(for_key.map(str::to_owned));
    let room = room_of(r, ctx.room_of_group, seat_act.is_some())?;
    let (obj, to) = match seat_act {
        Some(_) => (
            match text(r, "group") {
                Some(g) => Some(
                    (ctx.room_of_group)(g)
                        .ok_or_else(|| ContentError::RoomUnresolved(g.to_owned()))?,
                ),
                None => None,
            },
            if proposal {
                // The invitee: the proposal's `subject_key_ids`.
                r.payload
                    .as_ref()
                    .and_then(|p| p.get_text("subject_key_ids"))
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_text())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                text(r, "member")
                    .map(|m| vec![m.to_owned()])
                    .unwrap_or_default()
            },
        ),
        None => (None, Vec::new()),
    };
    let facts = AudFacts {
        family: stage_named(&registry_pattern(&r.family), text(r, "dimension")),
        scope,
        room,
        named,
        recipient,
        names: r.names.clone(),
        seat_act,
        obj,
        to,
        concluded: ctx.concluded,
        evidence: ctx.evidence,
        stream: ctx.stream,
        purpose: text(r, "delegation_purpose").map(str::to_owned),
        cites: under(&r.refs, "also:cites"),
        history_on_join: text(r, "history_on_join").and_then(History::from_word),
        key_room: None,
        cited_by_bundle: false,
        binding_owner: binding_owner(r),
        digest: file_digest(r),
        blob_by_digest: false,
        blind: blind_digests(r),
        removal_target: (r.family == "identity:occurrence_revocation")
            .then(|| text(r, "occurrence_key_id").map(str::to_owned))
            .flatten(),
    };
    row.aud = facts;
    Ok(())
}

impl super::k5::audience::AudienceRow for PRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn family(&self) -> &str {
        &self.aud.family
    }
    fn scope(&self) -> &str {
        &self.aud.scope
    }
    /// v62.0.3 (Kernel 0.6.11; CC 2.6.1.11 at pre12): the scope the row STATES,
    /// `None` where it states none (an empty fact), never a defaulted one.
    fn stated_scope(&self) -> Option<&str> {
        (!self.aud.scope.is_empty()).then_some(self.aud.scope.as_str())
    }
    /// v62.0.3 (Kernel 0.6.11): what this node holds of the genesis bundles
    /// that name the row. A row a counted bundle (one Valid under the reader's
    /// anchor: `ask::accord::bundle_facts`) cites under `refs.also.cites` is
    /// named by a Valid bundle; otherwise no held bundle is read as naming it.
    fn genesis(&self) -> super::k5::audience::Genesis {
        if self.aud.cited_by_bundle {
            super::k5::audience::Genesis::Valid
        } else {
            super::k5::audience::Genesis::Absent
        }
    }
    fn room(&self) -> Option<&Id> {
        self.aud.room.as_ref()
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn named(&self) -> &[Key] {
        &self.aud.named
    }
    fn recipient(&self) -> Option<&Key> {
        self.aud.recipient.as_ref()
    }
    fn names(&self) -> &[Id] {
        &self.aud.names
    }
    fn seat_act(&self) -> Option<SeatAct> {
        self.aud.seat_act
    }
    fn obj(&self) -> Option<&Id> {
        self.aud.obj.as_ref()
    }
    fn to(&self) -> &[Key] {
        &self.aud.to
    }
    fn concluded(&self) -> bool {
        self.aud.concluded
    }
    fn removal_target(&self) -> Option<&Key> {
        self.aud.removal_target.as_ref()
    }
    fn is_withdrawal(&self) -> bool {
        self.row_type == "withdraws"
    }
    fn evidence(&self) -> Option<&Id> {
        self.aud.evidence.as_ref()
    }
    fn stream(&self) -> Option<&Id> {
        self.aud.stream.as_ref()
    }
    fn purpose(&self) -> Option<&str> {
        self.aud.purpose.as_deref()
    }
    fn cites(&self) -> &[Id] {
        &self.aud.cites
    }
    fn history_on_join(&self) -> Option<History> {
        self.aud.history_on_join
    }
    fn key_room(&self) -> Option<KeyRoom<'_, Id>> {
        self.aud.key_room.as_ref().map(|k| match k {
            KeyRoomFact::Absent => KeyRoom::Absent,
            KeyRoomFact::Room(id) => KeyRoom::Room(id),
            KeyRoomFact::RecordNotHeld => KeyRoom::RecordNotHeld,
            KeyRoomFact::TwoRooms => KeyRoom::TwoRooms,
        })
    }
    fn cited_by_bundle(&self) -> bool {
        self.aud.cited_by_bundle
    }
    fn binding_owner(&self) -> Option<&Key> {
        self.aud.binding_owner.as_ref()
    }
}

/// The room's roster, as `seat::Seats::roster` read it over the rows held.
pub type Roster<'a> = &'a dyn Fn(&Id) -> BTreeSet<Key>;

/// `PersonsOf` over the seat model's one persons function: `voice` is
/// `seat::Persons::voice`, `keys` is `seat::person_keys`. Passed through.
pub fn persons<'a>(
    voice: &'a dyn Fn(&Key) -> Option<Key>,
    keys: &'a dyn Fn(&Key) -> BTreeSet<Key>,
) -> PersonsOf<'a, Key> {
    PersonsOf { voice, keys }
}

/// The members at a row's own head (`Joins::at_head`, Kernel 0.6): waits
/// when the head is not held.
pub type AtHead<'a> = dyn Fn(&Id, &Id) -> Result<BTreeSet<Key>, super::k5::Wait<Id>> + 'a;

/// `Joins`: the room record's `history_on_join` and the members at a row's
/// own head (`seat::members_at`). Passed through.
pub fn joins<'a>(
    history: &'a dyn Fn(&Id) -> Option<History>,
    at_head: &'a AtHead<'a>,
) -> Joins<'a, Id, Key> {
    Joins { history, at_head }
}

/// One row through `audience::place` with the caller's closures.
pub fn place_row(
    row: &PRow,
    roster: Roster<'_>,
    person: &PersonsOf<'_, Key>,
    joins: &Joins<'_, Id, Key>,
) -> Placed<Id, Key> {
    super::k5::audience::place(row, roster, person, joins)
}

/// `audience::audiences` over the rows, passed through: an owner binding
/// (`ownership:*`) is placed by its own scope like any other row.
pub fn audiences_of(
    rows: &[&PRow],
    roster: Roster<'_>,
    person: &PersonsOf<'_, Key>,
    joins: &Joins<'_, Id, Key>,
) -> std::collections::BTreeMap<Id, Placed<Id, Key>> {
    super::k5::audience::audiences(rows, roster, person, joins)
}

#[cfg(test)]
mod stage_named_tests {
    use super::stage_named;

    #[test]
    fn a_stage_is_named_from_the_dimension() {
        let m = "membership:{stage}";
        assert_eq!(
            stage_named(m, Some("membership:acceptance:v1")),
            "membership:acceptance"
        );
        assert_eq!(
            stage_named(m, Some("membership:decline:v1")),
            "membership:decline"
        );
        assert_eq!(
            stage_named(m, Some("membership:proposal:v1")),
            "membership:proposal"
        );
        // No dimension, or one that does not spell the pattern: kept.
        assert_eq!(stage_named(m, None), m);
        assert_eq!(stage_named(m, Some("consent:decay:v1")), m);
        assert_eq!(stage_named(m, Some("membership")), m);
        // A pattern with no stage is never respelled.
        assert_eq!(stage_named("chat:{x}", Some("chat:general")), "chat:{x}");
    }
}
