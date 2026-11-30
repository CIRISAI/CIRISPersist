//! May a peer be served a row? The NARROW first read.
//!
//! The transport must not send a row to a peer unless the rule crate says
//! the peer may be served it. This read answers YES only where the crate
//! places the row at COMMONS (`audience::Placement::Commons`, audience
//! `Everyone`); every other answer of the crate is `Undecided` here. It never
//! answers yes by a rule of persist's, and there is deliberately NO `No`
//! variant: a "no" for a room row needs the room's roster, which this read
//! does not take.
//!
//! The row is presented through [`crate::present::audience`] and placed by
//! `audience::place` over the crate's own `FAMILIES` table, and the crate's
//! value is returned unchanged by [`placement_of`].
//!
//! The closures `place` takes (roster, persons, joins) are EMPTY here. For a
//! commons placement `place` returns before it reads any of them (the crate:
//! `Placement::Commons => return Placed::Placed(placement, Audience::Everyone)`
//! ahead of the match that reads the roster), so they cannot change a
//! `Yes`. For any other placement the audience they would have produced is
//! WRONG (an empty roster), so [`placement_of`]'s value for a non-commons row
//! must not be read for its audience; [`may_receive`] never does.
//!
//! The context the presentation takes ([`AudCtx`]) is what this read cannot
//! resolve from the row itself: a room's founding row (`room_of_group`), the
//! scope of the row a `follows` family follows, a custody report's content
//! row, a stream head's stream. None is invented: a row that names a room is
//! [`AudienceError::RoomUnresolved`], and the other three are absent, so a
//! `follows` row with no scope of its own has an empty scope and the crate
//! refuses it (`ScopeUnknown`), which is `Undecided` here.
//!
//! 0.5.3 (Kernel `kernel-v0.5.3`): a key record is placed by its `room`, a
//! revocation where its key's records are placed, a row any held bundle cites
//! at commons, and a bundle that counts on this node by `bundle_placed()`; an
//! occurrence's placement is built in 0.5.4 ([`occurrence_placement_of`]):
//! another node's route row follows its owner's bindings.
//!
//! Any other signed object has no placement: [`may_receive`] answers
//! `Undecided { why: "no rule read for a signed object" }`.

use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::occurrence::OCCURRENCE_FAMILY;
use crate::federation::FederationDirectory;
use crate::present::audience::{derive, derive_key, key_record_room, AudCtx, AudKeyCtx};
use crate::present::content::ContentError;
use crate::present::k5::audience::{
    bundle_placed, place, place_occurrence, Audience, Joins, OccurrenceOwner, OccurrencePlaced,
    PersonsOf, Placed, Placement,
};
use crate::present::route::PRoute;
use crate::present::{Id, Key};
use ciris_verify_core::namespace_match::family_id;
use std::collections::BTreeSet;

/// Why a placement could not be read.
#[derive(Debug, thiserror::Error)]
pub enum AudienceError {
    /// A gathering read failed.
    #[error("gathering rows: {0}")]
    Gather(rows::Error),
    /// The row is not held, or held and not presentable yet (a voice is
    /// missing): it waits on these rows.
    #[error("waiting on {lacks:?}")]
    Waiting {
        /// The rows waited on.
        lacks: Vec<RowId>,
    },
    /// The row is a signed object (a genesis bundle), not a row: it has no
    /// placement.
    #[error("row {0:?} is a signed object, not a row")]
    SignedObject(RowId),
    /// A seat-lane read failed ([`crate::ask::seats::owner_reading`]).
    #[error("seat lane: {0}")]
    Seats(Box<crate::ask::seats::AskError>),
    /// The held bundles could not be read.
    #[error("bundles: {0}")]
    Bundles(Box<crate::ask::accord::AccordError>),
    /// The row names a room (a group id) this read does not resolve to a
    /// founding row.
    #[error("row {row:?} names room {room:?}, which this read does not resolve")]
    RoomUnresolved {
        /// The row.
        row: RowId,
        /// The group id it names.
        room: String,
    },
}

impl From<crate::ask::accord::AccordError> for AudienceError {
    fn from(e: crate::ask::accord::AccordError) -> Self {
        AudienceError::Bundles(Box::new(e))
    }
}

impl From<crate::federation::Error> for AudienceError {
    fn from(e: crate::federation::Error) -> Self {
        AudienceError::Gather(rows::Error::Directory(Box::new(e)))
    }
}

impl From<crate::ask::seats::AskError> for AudienceError {
    fn from(e: crate::ask::seats::AskError) -> Self {
        match e {
            crate::ask::seats::AskError::Waiting {
                mut lacks,
                not_presentable,
            } => {
                lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
                AudienceError::Waiting { lacks }
            }
            other => AudienceError::Seats(Box::new(other)),
        }
    }
}

impl From<rows::Error> for AudienceError {
    fn from(e: rows::Error) -> Self {
        AudienceError::Gather(e)
    }
}

/// What does not depend on the row: the counted bundle ids and the rows
/// they cite. Computed ONCE by [`AudienceContext::load`] (one run of Verify's
/// lineage reader and the kernel's root). The caller holds it; persist caches
/// nothing across calls. It is valid only until the next statement is stored.
#[derive(Clone, Debug, Default)]
pub struct AudienceContext {
    /// Object ids of the bundles that count on this node.
    pub counted: BTreeSet<RowId>,
    /// Rows any counted bundle cites.
    pub cited: BTreeSet<RowId>,
}

impl AudienceContext {
    /// Compute the context once.
    ///
    /// # Errors
    /// [`AudienceError::Bundles`].
    pub async fn load<D>(dir: &D) -> Result<Self, AudienceError>
    where
        D: FederationDirectory + ?Sized,
    {
        let (counted, cited) = crate::ask::accord::bundle_facts(dir).await?;
        Ok(Self { counted, cited })
    }
}

/// The crate's placement of one held row, unchanged (`audience::place` over
/// `FAMILIES`). A refused or undecided placement is the crate's value, not an
/// error. See the module doc for the closures: do not read the AUDIENCE of a
/// placement other than commons from this value.
///
/// # Errors
/// [`AudienceError::Waiting`] for a row not held or not yet presentable;
/// [`AudienceError::SignedObject`]; [`AudienceError::RoomUnresolved`];
/// [`AudienceError::Gather`].
pub async fn placement_of<D>(dir: &D, row: &RowId) -> Result<Placed<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let ctx = AudienceContext::load(dir).await?;
    placement_of_in(dir, &ctx, row).await
}

/// [`placement_of`] over a loaded [`AudienceContext`].
///
/// # Errors
/// As [`placement_of`].
pub async fn placement_of_in<D>(
    dir: &D,
    ctx: &AudienceContext,
    row: &RowId,
) -> Result<Placed<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    placement_of_resolving_in(dir, ctx, row, &|_: &str| None).await
}

/// [`placement_of`] with the caller's resolution of a group id to the room's
/// founding row (`room_of_group`; `seat::group_of`'s answer). Without one
/// ([`placement_of`]) a row, or a held key record, that names a room is
/// [`AudienceError::RoomUnresolved`].
///
/// 0.5.3: a `key:record` is placed by its own `room` and a `key:revocation`
/// by the rooms of every held record of the revoked key
/// (`audience::key_room_of_records`; those records are read here through the
/// key-lane read `rows_about_in_family`), a row any held bundle cites is
/// placed at commons, and a signed object that is a bundle which counts on
/// this node is `audience::bundle_placed()`.
///
/// # Errors
/// As [`placement_of`].
pub async fn placement_of_resolving<D>(
    dir: &D,
    row: &RowId,
    room_of_group: &(dyn Fn(&str) -> Option<Id> + Sync),
) -> Result<Placed<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let ctx = AudienceContext::load(dir).await?;
    placement_of_resolving_in(dir, &ctx, row, room_of_group).await
}

/// [`placement_of_resolving`] over a loaded [`AudienceContext`].
///
/// # Errors
/// As [`placement_of`].
pub async fn placement_of_resolving_in<D>(
    dir: &D,
    ctx: &AudienceContext,
    row: &RowId,
    room_of_group: &(dyn Fn(&str) -> Option<Id> + Sync),
) -> Result<Placed<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let mut p = match rows::load_row(dir, row).await? {
        Loaded::Row(p) => *p,
        Loaded::Absent | Loaded::NotPresentable { .. } => {
            return Err(AudienceError::Waiting { lacks: vec![*row] })
        }
        Loaded::Object { .. } => {
            // A bundle that counts on this node is a signed object the crate
            // places (commons); any other object has no placement.
            return if ctx.counted.contains(row) {
                Ok(bundle_placed())
            } else {
                Err(AudienceError::SignedObject(*row))
            };
        }
    };
    let unresolved = |e: ContentError| match e {
        ContentError::RoomUnresolved(room) => AudienceError::RoomUnresolved { row: *row, room },
    };
    // Scoped so the context (it holds a non-`Sync` `&dyn Fn`) is dropped
    // before the next `.await`: the future must be `Send` for host callers.
    {
        let ctx = AudCtx {
            room_of_group,
            placed_scope: None,
            // `place` does not read it (it is read by `carried`).
            concluded: false,
            evidence: None,
            stream: None,
        };
        derive(&mut p, &ctx).map_err(unresolved)?;
    }
    // The rooms of every held record of a revoked key: the gatherer's duty.
    let rooms: Option<Vec<Option<Id>>> = if p.family == "key:revocation" {
        let mut rooms = Vec::new();
        for rec in rows::rows_about_in_family(dir, "key:record", &p.sub).await? {
            match rows::load_row(dir, &rec).await? {
                Loaded::Row(r) => {
                    rooms.push(key_record_room(&r, room_of_group).map_err(unresolved)?)
                }
                Loaded::Absent | Loaded::NotPresentable { .. } => {
                    return Err(AudienceError::Waiting { lacks: vec![rec] })
                }
                Loaded::Object { .. } => {}
            }
        }
        Some(rooms)
    } else {
        None
    };
    let cited = ctx.cited.contains(row);
    derive_key(
        &mut p,
        &AudKeyCtx {
            room_of_group,
            revoked_key_record_rooms: rooms.as_deref(),
            cited_by_bundle: cited,
        },
    )
    .map_err(unresolved)?;
    let roster = |_: &Id| -> BTreeSet<Key> { BTreeSet::new() };
    let voice = |_: &Key| -> Option<Key> { None };
    let keys = |_: &Key| -> BTreeSet<Key> { BTreeSet::new() };
    let person = PersonsOf {
        voice: &voice,
        keys: &keys,
    };
    let history = |_: &Id| None;
    let at_head = |_: &Id, _: &Id| -> BTreeSet<Key> { BTreeSet::new() };
    let joins = Joins {
        history: &history,
        at_head: &at_head,
    };
    Ok(place(&p, &roster, &person, &joins))
}

/// The family id of an owner binding (`ownership:{relation}:{target_kind}:{version}`).
const OWNERSHIP_PREFIX: &str = "ownership:{relation}:{target_kind}:{version}";

/// 0.5.4: where another node's route row is placed, as the crate's SET of
/// cohorts (`audience::place_occurrence`): an `identity:occurrence` that
/// carries a route and states no `cohort_scope` follows its node's owner
/// bindings. `Ok(None)` for any other row (and for a route row a held bundle
/// cites, which `place` answers the commons).
///
/// The owner input is the seat lane's: the node key's held owner-binding rows
/// by key, read by [`crate::ask::seats::owner_reading`]; only the bindings it
/// keeps live are passed. `Unowned` (the commons) is answered ONLY when no
/// owner-binding row of the node is held and that reading is complete; an
/// incomplete set is `Waiting`, never `Unowned`. A node that has held
/// bindings but none live is `Cohorts` with none (served to no one). The
/// roster, person and joins closures are EMPTY: a binding at `federation`
/// (commons) does not read them; the audience of any other cohort from this
/// read is incomplete and [`may_receive`] never reads it.
///
/// # Errors
/// [`AudienceError::Waiting`] for an incomplete set; [`AudienceError::Seats`],
/// [`AudienceError::RoomUnresolved`] (a binding re-signed in a room this read
/// does not resolve), [`AudienceError::Gather`].
pub async fn occurrence_placement_of<D>(
    dir: &D,
    row: &RowId,
) -> Result<Option<OccurrencePlaced<RowId, Key>>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let ctx = AudienceContext::load(dir).await?;
    occurrence_placement_of_in(dir, &ctx, row).await
}

/// [`occurrence_placement_of`] over a loaded [`AudienceContext`].
///
/// # Errors
/// As [`occurrence_placement_of`].
pub async fn occurrence_placement_of_in<D>(
    dir: &D,
    ctx: &AudienceContext,
    row: &RowId,
) -> Result<Option<OccurrencePlaced<RowId, Key>>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(None);
    };
    if p.family != OCCURRENCE_FAMILY
        || p.payload
            .as_ref()
            .and_then(|x| x.get_text("cohort_scope"))
            .is_some()
    {
        return Ok(None);
    }
    let Ok(pr) = PRoute::new(*p, 0, false) else {
        return Ok(None);
    };
    let Some(node) = pr.route().map(|r| r.node_key.clone()) else {
        return Ok(None);
    };
    if ctx.cited.contains(row) {
        return Ok(None);
    }
    let ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), &node).await?;
    let reading = crate::ask::seats::owner_reading(dir, &node, &ids).await?;
    if ids.is_empty() && reading.owner.is_none() {
        return Ok(Some(OccurrencePlaced::Unowned));
    }
    let no_room = |_: &str| -> Option<Id> { None };
    let mut bindings: Vec<crate::present::PRow> = Vec::new();
    for id in &reading.live {
        let Loaded::Row(mut b) = rows::load_row(dir, id).await? else {
            return Err(AudienceError::Waiting { lacks: vec![*id] });
        };
        let ctx = AudCtx {
            room_of_group: &no_room,
            placed_scope: None,
            concluded: false,
            evidence: None,
            stream: None,
        };
        derive(&mut b, &ctx).map_err(|e| match e {
            ContentError::RoomUnresolved(room) => AudienceError::RoomUnresolved { row: *id, room },
        })?;
        bindings.push(*b);
    }
    let refs: Vec<&crate::present::PRow> = bindings.iter().collect();
    let roster = |_: &Id| -> BTreeSet<Key> { BTreeSet::new() };
    let voice = |_: &Key| -> Option<Key> { None };
    let keys = |_: &Key| -> BTreeSet<Key> { BTreeSet::new() };
    let person = PersonsOf {
        voice: &voice,
        keys: &keys,
    };
    let nodes = |k: &Key| -> BTreeSet<Key> { reading.nodes_of.get(k).cloned().unwrap_or_default() };
    let history = |_: &Id| None;
    let at_head = |_: &Id, _: &Id| -> BTreeSet<Key> { BTreeSet::new() };
    let joins = Joins {
        history: &history,
        at_head: &at_head,
    };
    Ok(Some(place_occurrence(
        OccurrenceOwner::Bindings(&refs),
        &roster,
        &person,
        &nodes,
        &joins,
    )))
}

/// The answer of [`may_receive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MayReceive {
    /// The crate places the row at commons, for everyone.
    Yes,
    /// This read does not answer: the crate placed the row elsewhere,
    /// refused or left it undecided, or the row cannot be read here. There is
    /// no `No` in this version.
    Undecided {
        /// Why.
        why: &'static str,
    },
    /// The row is not held, or not yet presentable: it waits on these rows.
    Waiting {
        /// The rows waited on.
        lacks: Vec<RowId>,
    },
}

/// Why a non-commons placement is not answered.
pub const ONLY_COMMONS: &str = "only commons-placed rows are answered by this read";
/// Why a signed object is not answered.
pub const NO_RULE_FOR_OBJECT: &str = "no rule read for a signed object";
/// Why a row naming a room is not answered.
pub const ROOM_NOT_RESOLVED: &str = "the row names a room this read does not resolve";

/// May `peer` be served `row`? `Yes` iff the crate places the row at
/// `Placement::Commons` with `Audience::Everyone`. `peer` is accepted and
/// UNUSED in this version: a commons row is for everyone, and nothing else is
/// answered.
///
/// # Errors
/// [`AudienceError::Gather`] only; every other case is a [`MayReceive`].
pub async fn may_receive<D>(dir: &D, row: &RowId, peer: &Key) -> Result<MayReceive, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let ctx = AudienceContext::load(dir).await?;
    may_receive_in(dir, &ctx, row, peer).await
}

/// Each of `rows`, with one [`AudienceContext`]: the same answer per row as
/// [`may_receive`].
///
/// # Errors
/// As [`may_receive`], at the first row that errs.
pub async fn may_receive_many<D>(
    dir: &D,
    rows: &[RowId],
    peer: &Key,
) -> Result<Vec<(RowId, MayReceive)>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let ctx = AudienceContext::load(dir).await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push((*r, may_receive_in(dir, &ctx, r, peer).await?));
    }
    Ok(out)
}

/// [`may_receive`] over a loaded [`AudienceContext`].
///
/// # Errors
/// As [`may_receive`].
pub async fn may_receive_in<D>(
    dir: &D,
    ctx: &AudienceContext,
    row: &RowId,
    peer: &Key,
) -> Result<MayReceive, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let _ = peer;
    // 0.5.4: another node's route row follows its owner's bindings.
    match occurrence_placement_of_in(dir, ctx, row).await {
        Ok(Some(op)) => {
            return Ok(match &op {
                OccurrencePlaced::Unowned => MayReceive::Yes,
                OccurrencePlaced::Cohorts { left_out, .. } => {
                    if op.served() == Audience::Everyone {
                        MayReceive::Yes
                    } else if !left_out.is_empty() {
                        MayReceive::Waiting {
                            lacks: left_out.iter().map(|(i, _)| *i).collect(),
                        }
                    } else {
                        MayReceive::Undecided { why: ONLY_COMMONS }
                    }
                }
            });
        }
        Ok(None) => {}
        Err(AudienceError::Waiting { lacks }) => return Ok(MayReceive::Waiting { lacks }),
        Err(AudienceError::RoomUnresolved { .. }) => {
            return Ok(MayReceive::Undecided {
                why: ROOM_NOT_RESOLVED,
            })
        }
        Err(e) => return Err(e),
    }
    Ok(match placement_of_in(dir, ctx, row).await {
        Ok(Placed::Placed(Placement::Commons, Audience::Everyone)) => MayReceive::Yes,
        Ok(_) => MayReceive::Undecided { why: ONLY_COMMONS },
        Err(AudienceError::Waiting { lacks }) => MayReceive::Waiting { lacks },
        Err(AudienceError::SignedObject(_)) => MayReceive::Undecided {
            why: NO_RULE_FOR_OBJECT,
        },
        Err(AudienceError::RoomUnresolved { .. }) => MayReceive::Undecided {
            why: ROOM_NOT_RESOLVED,
        },
        Err(e) => return Err(e),
    })
}
