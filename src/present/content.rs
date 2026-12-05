//! `content::ContentRow` for [`PRow`] (`WIRE_MAP.md` sections 6.1 and 7.6).
//! Lane CONTENT.
//!
//! No rule is decided here. [`derive`] reads this row's own bytes and takes
//! every fact that reads other rows as a [`ContentCtx`] input the caller
//! computed: which families are content (table data), which group id is
//! which founding row (G4), whether a target is a content row, what a roster
//! version is to the member (`seat`), whether an eviction met the self
//! roster's count (`concludes`), and whether a key is one key of a member.

use super::k5::content::{Kind, SeatAt};
use super::{Id, Key, PRow};
use crate::federation::edition2::names::Name;

/// What the content view reads off a row, derived once by [`derive`].
#[derive(Clone, Debug)]
pub struct ContentFacts {
    /// `content::Kind`.
    pub kind: Kind,
    /// `refs.head`.
    pub head: Option<Id>,
    /// `refs.prev`, then `refs.further_prev`.
    pub prev: Vec<Id>,
    /// `refs.trusted_through`.
    pub tips: Vec<Id>,
    /// The `refs.target` of a retraction of a content row.
    pub retracts: Option<Id>,
    /// A keeps row's one end (`refs.also.cites`).
    pub extends: Option<Id>,
    /// What a roster version is to the member (ctx).
    pub seat: SeatAt,
    /// A roster version's `refs.head` and `refs.further_heads`.
    pub parents: Vec<Id>,
    /// The founding row id of the row's room.
    pub room: Option<Id>,
    /// The key a key removal removes.
    pub removes: Option<Key>,
    /// Whether the eviction met the self roster's count (ctx).
    pub concludes: bool,
}

impl Default for ContentFacts {
    fn default() -> Self {
        ContentFacts {
            kind: Kind::Other,
            head: None,
            prev: Vec::new(),
            tips: Vec::new(),
            retracts: None,
            extends: None,
            seat: SeatAt::Sits,
            parents: Vec::new(),
            room: None,
            removes: None,
            concludes: false,
        }
    }
}

/// Why a row is not presentable to the content view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentError {
    /// The row names a group id that does not resolve to exactly one
    /// founding row (none held, or rivals). It is not presented: it must
    /// not share the "names no room" bucket of `content::answers`.
    RoomUnresolved(String),
}

/// What [`derive`] is given that reads more than this row. Every member is
/// the caller's answer; nothing here is computed from other rows.
///
/// A row's [`content::Kind`](Kind) is RELATIVE to the call: `member` is the
/// member `content::answers` is about, `reader` the reader whose line is
/// read. A row is presented only once its room resolves to exactly one
/// founding row (`seat::group_of`); none or rivals is no room and the row
/// waits ([`ContentError::RoomUnresolved`]). Another member's counted removal
/// is a `Head`, another member's resignation `Other`. Derive the rows again
/// per (member, reader). `ContentRow::room` is
/// `None` only where a row names no room at all; give `content::answers`
/// rows of one room, or rows each with its own resolved room.
pub struct ContentCtx<'a> {
    /// Is a row of this family id (label -70002), at this payload
    /// `dimension`, placed at this `cohort_scope`, a room's content? Table
    /// data: build it from [`RoomContentTable::is_room_content`].
    pub is_content: &'a dyn Fn(&str, Option<&str>, &str) -> bool,
    /// The founding row id of a group id (G4): `None` where not exactly one
    /// first version is held.
    pub room_of_group: &'a dyn Fn(&str) -> Option<Id>,
    /// The group id's founding row for the room a head belongs to (an
    /// acknowledgement's room is "the group of the head it names", G11).
    pub room_of_head: &'a dyn Fn(&Id) -> Option<Id>,
    /// Is this row id a held content row (the target of a withdrawal, recant
    /// or edit)?
    pub is_content_row: &'a dyn Fn(&Id) -> bool,
    /// The key whose seat the target row is (a row id the counted
    /// `withdraws` names): `None` where it is no seat.
    pub seat_subject_of: &'a dyn Fn(&Id) -> Option<Key>,
    /// The member's keys (from `seat::person_keys`).
    pub member: &'a std::collections::BTreeSet<Key>,
    /// The reader's keys.
    pub reader: &'a std::collections::BTreeSet<Key>,
    /// What a roster version is to the member (`SeatAt`); read for a Head.
    pub seat: SeatAt,
    /// Whether the eviction met the self roster's count.
    pub concludes: bool,
    /// Is the key a revocation names, revoking itself, one key of a member?
    pub one_key_of_member: bool,
}

/// The Constitution's `room_content` column, decoded from the family model
/// (`rows[].family` and `rows[].room_content`; nothing else is read).
#[derive(Clone, Debug, Default)]
pub struct RoomContentTable {
    rows: std::collections::BTreeMap<String, Cell>,
}

#[derive(Clone, Debug)]
enum Cell {
    Bool(bool),
    // leaf -> value, from the `leaf=NAME` selectors
    ByLeaf(std::collections::BTreeMap<String, bool>),
    // a selector form this reader does not know: no answer
    Unrecognised,
}

/// Why the family model does not decode.
#[derive(Debug, PartialEq, Eq)]
pub enum RoomContentError {
    /// Not JSON, or no `rows` array.
    Malformed(String),
    /// A row with no `family`, or no `room_content` cell.
    MissingCell(String),
}

/// Decode ONLY `family` and `room_content` from the family model's JSON. A
/// cell is a bare bool, or an object whose `value` is a bool or a map by
/// selector (the form in the file is `leaf=NAME`).
pub fn room_content_table(family_model_json: &str) -> Result<RoomContentTable, RoomContentError> {
    let v: serde_json::Value = serde_json::from_str(family_model_json)
        .map_err(|e| RoomContentError::Malformed(e.to_string()))?;
    let rows = v
        .get("rows")
        .and_then(|r| r.as_array())
        .ok_or_else(|| RoomContentError::Malformed("no rows array".into()))?;
    let mut out = std::collections::BTreeMap::new();
    for r in rows {
        let fam = r
            .get("family")
            .and_then(|f| f.as_str())
            .ok_or_else(|| RoomContentError::MissingCell("family".into()))?;
        let cell = r
            .get("room_content")
            .ok_or_else(|| RoomContentError::MissingCell(fam.into()))?;
        let val = cell.get("value").unwrap_or(cell);
        let c = match val {
            serde_json::Value::Bool(b) => Cell::Bool(*b),
            serde_json::Value::Object(m) => {
                let mut by = std::collections::BTreeMap::new();
                let mut bad = None;
                for (k, x) in m {
                    match (k.strip_prefix("leaf="), x.as_bool()) {
                        (Some(leaf), Some(b)) => {
                            by.insert(leaf.to_owned(), b);
                        }
                        _ => bad = Some(k.clone()),
                    }
                }
                match bad {
                    Some(_) => Cell::Unrecognised,
                    None => Cell::ByLeaf(by),
                }
            }
            _ => return Err(RoomContentError::MissingCell(fam.into())),
        };
        out.insert(fam.to_owned(), c);
    }
    Ok(RoomContentTable { rows: out })
}

// the dimension's segment after the pattern's literal segments
fn leaf_under<'a>(pattern: &str, dimension: &'a str) -> Option<&'a str> {
    let literal = pattern
        .split(':')
        .take_while(|s| !(s.starts_with('{') || *s == "*"))
        .count();
    dimension.split(':').nth(literal)
}

impl RoomContentTable {
    /// Is a row of the family `family_pattern`, whose `dimension` is given,
    /// a room's content (the cell, whatever the placement)? `None` where the
    /// family is not in the table, the cell names a selector form this reader
    /// does not know, or a map cell has no leaf to read.
    pub fn is_content(&self, family_pattern: &str, dimension: Option<&str>) -> Option<bool> {
        match self.rows.get(family_pattern)? {
            Cell::Bool(b) => Some(*b),
            Cell::Unrecognised => None,
            // a leaf the map does not name is false (CC 3.1.3.2)
            Cell::ByLeaf(m) => {
                let leaf = leaf_under(family_pattern, dimension?)?;
                Some(m.get(leaf).copied().unwrap_or(false))
            }
        }
    }

    /// The `ContentCtx::is_content` input: the cell, and a placement at a
    /// room or a family (`cohort_scope` community, affiliations, family).
    pub fn is_room_content(&self, family_id: &str, dimension: Option<&str>, scope: &str) -> bool {
        crate::federation::edition2::room_content::ROOM_PLACEMENTS.contains(&scope)
            && self
                .is_content(&super::audience::registry_pattern(family_id), dimension)
                .unwrap_or(false)
    }
}

// DRY(lead): a payload text reader shared by the present views.
pub(crate) fn text<'a>(r: &'a PRow, member: &str) -> Option<&'a str> {
    r.payload.as_ref()?.get_text(member)?.as_text()
}

// DRY(lead): the ids stood under a `refs` role, in order.
pub(crate) fn under(names: &[Name], role: &str) -> Vec<Id> {
    names
        .iter()
        .filter(|n| n.role == role)
        .map(|n| n.row)
        .collect()
}

fn first(names: &[Name], role: &str) -> Option<Id> {
    names.iter().find(|n| n.role == role).map(|n| n.row)
}

fn only(names: &[Name], role: &str) -> Option<Id> {
    let v = under(names, role);
    (v.len() == 1).then(|| v[0])
}

fn dim_is(r: &PRow, stage: &str) -> bool {
    r.family.starts_with("membership:")
        && text(r, "dimension").is_some_and(|d| d.split(':').nth(1) == Some(stage))
}

/// The row's room: `community_id`, else `family_id`, else (`with_group`) a
/// change's `group` (G4). `Ok(None)` where it names none; an error where the
/// id it names does not resolve to exactly one founding row.
pub(crate) fn room_of(
    r: &PRow,
    resolve: &dyn Fn(&str) -> Option<Id>,
    with_group: bool,
) -> Result<Option<Id>, ContentError> {
    let Some(g) = text(r, "community_id")
        .or_else(|| text(r, "family_id"))
        .or_else(|| if with_group { text(r, "group") } else { None })
    else {
        return Ok(None);
    };
    resolve(g)
        .map(Some)
        .ok_or_else(|| ContentError::RoomUnresolved(g.to_owned()))
}

/// Fill `row.content` from its own bytes and `ctx`. Reads nothing else.
///
/// # Errors
/// [`ContentError::RoomUnresolved`] where the row names a room that does not
/// resolve; the row is not presented and `row.content` is left as it was.
pub fn derive(row: &mut PRow, ctx: &ContentCtx<'_>) -> Result<(), ContentError> {
    let r: &PRow = row;
    let dim = text(r, "dimension");
    let scope = text(r, "cohort_scope").unwrap_or("");
    let counted = r.author.is_none();
    let target = first(&r.refs, "target");
    let target_is_content = target.as_ref().is_some_and(|t| (ctx.is_content_row)(t));
    let self_revoke = r.family == "key:revocation" && r.sub == r.signer;
    let of_member = |k: &str| ctx.member.contains(k);
    // the subject of a removal: its `member` (equals `sub`)
    let removed = text(r, "member").unwrap_or(&r.sub);
    let seat_subject = if counted && r.row_type == "withdraws" {
        target.as_ref().and_then(|t| (ctx.seat_subject_of)(t))
    } else {
        None
    };

    let mut kind = if r.family == "group:roster" || (dim_is(r, "widening") && counted) {
        Kind::Head
    } else if dim_is(r, "removal") && counted {
        // End to the member it removes; a roster change to every other
        // (it names its head, so a later row may name it)
        if of_member(removed) {
            Kind::End
        } else {
            Kind::Head
        }
    } else if dim_is(r, "resignation") {
        if of_member(&r.signer) {
            Kind::End
        } else {
            Kind::Other
        }
    } else if dim_is(r, "keeps") {
        Kind::Tips
    } else if r.family == "identity:occurrence_revocation" || (self_revoke && ctx.one_key_of_member)
    {
        Kind::KeyEnd
    } else if seat_subject.as_ref().is_some_and(|k| of_member(k)) {
        // a counted withdrawal that ends a member's seat
        Kind::End
    } else if (target_is_content
        && (r.row_type == "recants"
            || r.row_type == "supersedes"
            || (r.row_type == "withdraws" && r.author.is_some())))
        || (ctx.is_content)(&r.family, dim, scope)
    {
        Kind::Content
    } else {
        Kind::Other
    };

    let head = first(&r.refs, "head");
    let mut room = room_of(r, ctx.room_of_group, true)?;
    // G11: any row the reader signed over a room, naming a head, is an
    // acknowledgement, with that head's room. A structural act keeps its
    // kind; so does the member's own content row (it is judged).
    if matches!(kind, Kind::Content | Kind::Other) && ctx.reader.contains(&r.signer) {
        if let Some(h) = head.as_ref() {
            let member_content = kind == Kind::Content && of_member(&r.signer);
            if !member_content {
                if let Some(rm) = (ctx.room_of_head)(h) {
                    kind = Kind::Ack;
                    room = Some(rm);
                }
            }
        }
    }

    let retracts =
        if kind == Kind::Content && matches!(r.row_type.as_str(), "withdraws" | "recants") {
            target
        } else {
            None
        };
    let mut prev = under(&r.refs, "prev");
    prev.extend(under(&r.refs, "further_prev"));
    let mut parents = Vec::new();
    if kind == Kind::Head {
        parents.extend(head);
        parents.extend(under(&r.refs, "further_heads"));
    }
    // v62.0.5 (CC ruling T1; CC 2.4.1.1 rule 5) -- a sealed trace row names the
    // owner binding it was signed under in `refs.head` (`further_heads` for the
    // others): that is its causal past, so the owner is read over the row's
    // own past (`seat::owner_at_rows`), never over a later withdrawal.
    if kind != Kind::Head && r.family == crate::ingest::TRACE_FAMILY_ID {
        parents.extend(first(&r.refs, "head"));
        parents.extend(under(&r.refs, "further_heads"));
    }
    let removes = match kind {
        Kind::KeyEnd if r.family == "identity:occurrence_revocation" => {
            text(r, "occurrence_key_id").map(str::to_owned)
        }
        // DRY(lead): the crate reads a key's own revocation as removing the
        // signer (`content.rs`: `removes() == Some(signer)`); the wire map is
        // silent, so this is `sub`, which equals the signer on this arm.
        Kind::KeyEnd => Some(r.sub.clone()),
        _ => None,
    };
    let facts = ContentFacts {
        kind,
        head: first(&r.refs, "head"),
        prev,
        tips: under(&r.refs, "trusted_through"),
        retracts,
        extends: if kind == Kind::Tips {
            only(&r.refs, "also:cites")
        } else {
            None
        },
        seat: if kind == Kind::Head {
            ctx.seat
        } else {
            SeatAt::Sits
        },
        parents,
        room,
        removes,
        concludes: ctx.concludes,
    };
    row.content = facts;
    Ok(())
}

impl super::k5::content::ContentRow for PRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn kind(&self) -> Kind {
        self.content.kind
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn head(&self) -> Option<&Id> {
        self.content.head.as_ref()
    }
    fn prev(&self) -> &[Id] {
        &self.content.prev
    }
    fn tips(&self) -> &[Id] {
        &self.content.tips
    }
    fn retracts(&self) -> Option<&Id> {
        self.content.retracts.as_ref()
    }
    fn extends(&self) -> Option<&Id> {
        self.content.extends.as_ref()
    }
    fn seat(&self) -> SeatAt {
        self.content.seat
    }
    fn parents(&self) -> &[Id] {
        &self.content.parents
    }
    fn room(&self) -> Option<&Id> {
        self.content.room.as_ref()
    }
    fn removes(&self) -> Option<&Key> {
        self.content.removes.as_ref()
    }
    fn concludes(&self) -> bool {
        self.content.concludes
    }
}
