//! `audience::AudienceRow` for [`PRow`] and the closures `audience::place`
//! and `audiences` take (`WIRE_MAP.md` sections 6.1, 7.7; `ADOPTING.md`,
//! "Caller duties for content and audience"). Lane CONTENT.
//!
//! [`derive`] reads this row's own bytes plus an [`AudCtx`] of what other
//! rows decide. The constructors at the foot only pass through what the
//! caller computed with `seat::Seats::roster`, `seat::Persons::voice`,
//! `seat::person_keys` and `seat::members_at`.

use super::content::{room_of, text, under, ContentError};
use super::k5::audience::{History, Joins, PersonsOf, Placed, SeatAct};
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

// is the family id's registry pattern a `follows` family of the crate's table?
fn follows_family(family_id: &str) -> bool {
    use super::k5::audience::{family_of, FOLLOWS};
    family_of(&registry_pattern(family_id)).is_some_and(|f| FOLLOWS.iter().any(|(p, _)| *p == f.0))
}

const KEY_PREFIX: &str = "urn:ietf:params:oauth:ckt:sha-256:";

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
    let seat_act = if dim_stage("widening") {
        Some(SeatAct::Offer)
    } else if dim_stage("removal") {
        Some(SeatAct::Unseat)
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
            text(r, "member")
                .map(|m| vec![m.to_owned()])
                .unwrap_or_default(),
        ),
        None => (None, Vec::new()),
    };
    let facts = AudFacts {
        family: registry_pattern(&r.family),
        scope,
        room,
        named,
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
    fn room(&self) -> Option<&Id> {
        self.aud.room.as_ref()
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn named(&self) -> &[Key] {
        &self.aud.named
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
    fn evidence(&self) -> Option<&Id> {
        if is_owner_binding_row(self) {
            return None;
        }
        self.aud.evidence.as_ref()
    }
    fn stream(&self) -> Option<&Id> {
        if is_owner_binding_row(self) {
            return None;
        }
        self.aud.stream.as_ref()
    }
    fn purpose(&self) -> Option<&str> {
        self.aud.purpose.as_deref()
    }
    fn cites(&self) -> &[Id] {
        // an owner binding follows nothing
        if is_owner_binding_row(self) {
            return &[];
        }
        &self.aud.cites
    }
    fn history_on_join(&self) -> Option<History> {
        self.aud.history_on_join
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

/// `Joins`: the room record's `history_on_join` and the members at a row's
/// own head (`seat::members_at`). Passed through.
pub fn joins<'a>(
    history: &'a dyn Fn(&Id) -> Option<History>,
    at_head: &'a dyn Fn(&Id, &Id) -> BTreeSet<Key>,
) -> Joins<'a, Id, Key> {
    Joins { history, at_head }
}

/// One row through `audience::place` with the caller's closures.
pub fn place_row(
    row: &PRow,
    roster: Roster<'_>,
    person: &PersonsOf<'_, Key>,
    joins: &Joins<'_, Id, Key>,
) -> Placed<Key> {
    super::k5::audience::place(row, roster, person, joins)
}

/// An owner binding as persist presents it: a row of an `ownership:*` family.
fn is_owner_binding_row(r: &PRow) -> bool {
    r.family.starts_with("ownership:")
}

/// Why a row cannot take a path.
#[derive(Debug, PartialEq, Eq)]
pub enum AudienceError {
    /// An owner binding (`ownership:*`) must take [`place_owner_binding`]
    /// alone, never `audience::audiences`.
    OwnerBinding(Id),
    /// [`place_owner_binding`] was given a row that is no owner binding.
    NotAnOwnerBinding(Id),
}

/// Place an owner binding at the scope it states, following nothing.
///
/// ciris-kernel 0.5.0: `audience::audiences` refuses an `ownership:*` owner
/// binding (`follows_not_named`); Kernel sanctioned placing it through
/// `place()` alone. Remove at the 0.5.1 pin.
///
/// # Errors
/// [`AudienceError::NotAnOwnerBinding`] for any other row.
pub fn place_owner_binding(
    row: &PRow,
    roster: Roster<'_>,
    person: &PersonsOf<'_, Key>,
    joins: &Joins<'_, Id, Key>,
) -> Result<Placed<Key>, AudienceError> {
    if !is_owner_binding_row(row) {
        return Err(AudienceError::NotAnOwnerBinding(row.id));
    }
    Ok(super::k5::audience::place(row, roster, person, joins))
}

/// `audience::audiences` over the rows, refusing an owner binding among them
/// (it takes [`place_owner_binding`] alone; the crate refuses it at 0.5.0).
///
/// # Errors
/// [`AudienceError::OwnerBinding`] naming the first owner binding given.
pub fn audiences_of(
    rows: &[&PRow],
    roster: Roster<'_>,
    person: &PersonsOf<'_, Key>,
    joins: &Joins<'_, Id, Key>,
) -> Result<std::collections::BTreeMap<Id, Placed<Key>>, AudienceError> {
    if let Some(o) = rows.iter().find(|r| is_owner_binding_row(r)) {
        return Err(AudienceError::OwnerBinding(o.id));
    }
    Ok(super::k5::audience::audiences(rows, roster, person, joins))
}
