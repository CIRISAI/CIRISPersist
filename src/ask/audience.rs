//! May a peer be served a row?
//!
//! The transport must not send a row to a peer unless the rule crate says
//! the peer may be served it. This read answers YES where the crate places
//! the row for `Everyone`, or for an audience the peer node is in: the node
//! key itself, or its one live owner and that owner's live keys. A row that
//! names a room is placed over the room's concluded wrap set (the seat
//! lane's `concluded_room`). It never answers yes by a rule of persist's:
//! the placement and the audience are the crate's.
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
use crate::present::k5::Wait;
use crate::present::route::PRoute;
use crate::present::{Id, Key};
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};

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
pub async fn placement_of<D>(dir: &D, row: &RowId) -> Result<Placed<Id, Key>, AudienceError>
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
) -> Result<Placed<Id, Key>, AudienceError>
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
) -> Result<Placed<Id, Key>, AudienceError>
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
) -> Result<Placed<Id, Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let no_roster = |_: &Id| -> BTreeSet<Key> { BTreeSet::new() };
    placement_with_roster_in(dir, ctx, row, room_of_group, &no_roster).await
}

/// [`placement_of_resolving_in`] with the caller's room rosters: `roster` is
/// the member keys of a room by its founding row (the seat lane's wrap set,
/// [`crate::ask::seats::concluded_room`]). It also answers the members at a
/// row's head with the current roster: a row naming a key removed since is
/// refused (`named_outside_audience`), never widened.
///
/// # Errors
/// As [`placement_of`].
pub async fn placement_with_roster_in<D>(
    dir: &D,
    ctx: &AudienceContext,
    row: &RowId,
    room_of_group: &(dyn Fn(&str) -> Option<Id> + Sync),
    roster_of: &(dyn Fn(&Id) -> BTreeSet<Key> + Sync),
) -> Result<Placed<Id, Key>, AudienceError>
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
    // A `follows` family's row (a custody receipt) is placed ONLY by
    // following its followed row's answer (the crate's `audiences`, the
    // follows rule), never by `place` alone (Kernel K16/K17). Read here,
    // before the closures below, so the future stays `Send`.
    let followed: Option<Option<crate::present::PRow>> = if p.aud.family == CUSTODY_PATTERN {
        let f = followed_file_row(dir, &p, room_of_group).await?;
        p.aud.evidence = f.as_ref().map(|f| f.id);
        Some(f)
    } else {
        None
    };
    let roster = |r: &Id| -> BTreeSet<Key> { roster_of(r) };
    let voice = |_: &Key| -> Option<Key> { None };
    let keys = |_: &Key| -> BTreeSet<Key> { BTreeSet::new() };
    let person = PersonsOf {
        voice: &voice,
        keys: &keys,
    };
    let history = |_: &Id| None;
    let at_head = |r: &Id, _: &Id| -> Result<BTreeSet<Key>, Wait<Id>> { Ok(roster_of(r)) };
    let joins = Joins {
        history: &history,
        at_head: &at_head,
    };
    if let Some(followed) = followed {
        let mut set: Vec<&crate::present::PRow> = vec![&p];
        set.extend(followed.as_ref());
        let mut out = crate::present::k5::audience::audiences(&set, &roster, &person, &joins);
        return Ok(out
            .remove(&p.id)
            .unwrap_or_else(|| place(&p, &roster, &person, &joins)));
    }
    Ok(place(&p, &roster, &person, &joins))
}

/// The custody family's registry pattern.
const CUSTODY_PATTERN: &str = "custody:{kind}";

/// The row a custody receipt follows: the held `file:v1` row whose digest is
/// the receipt's `evidence_refs` (the least id where several name it),
/// presented, with whether it concludes. `None` when none is held.
async fn followed_file_row<D>(
    dir: &D,
    receipt: &crate::present::PRow,
    room_of_group: &(dyn Fn(&str) -> Option<Id> + Sync),
) -> Result<Option<crate::present::PRow>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(want) = crate::present::blob::PCustody::of(receipt, false).and_then(|c| c.digest)
    else {
        return Ok(None);
    };
    let mut ids = rows::rows_by_family(dir, "file:.version").await?;
    ids.sort();
    for id in ids {
        let Loaded::Row(mut f) = rows::load_row(dir, &id).await? else {
            continue;
        };
        {
            let ctx = AudCtx {
                room_of_group,
                placed_scope: None,
                concluded: false,
                evidence: None,
                stream: None,
            };
            if derive(&mut f, &ctx).is_err() {
                continue;
            }
        }
        if f.aud.digest == Some(want) {
            f.aud.concluded = crate::ask::seats::row_concluded(dir, &id).await?;
            return Ok(Some(*f));
        }
    }
    Ok(None)
}

/// The family id of an owner binding (`ownership:{relation}:{target_kind}:{version}`).
pub(crate) const OWNERSHIP_PREFIX: &str = "ownership:{relation}:{target_kind}:{version}";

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
        && p.family != crate::federation::edition2::occurrence::OCCURRENCE_REVOCATION_FAMILY
    {
        return Ok(None);
    }
    // A row a counted bundle cites is the bundle's, served to anyone (CC 5.4.6):
    // `place` answers it the commons.
    if ctx.cited.contains(row) {
        return Ok(None);
    }
    // v62.0.3 (Kernel ruling, CC 5.4.6: "served to no audience beyond those"):
    // an occurrence's audience is `place_occurrence` over its OWNER BINDINGS,
    // whether or not the row states a `cohort_scope` (the door judged that;
    // it is never read here). A revocation is placed as the occurrence it ends.
    let text = |m: &str| {
        p.payload
            .as_ref()
            .and_then(|x| x.get_text(m))
            .and_then(|v| v.as_text())
            .map(str::to_owned)
    };
    let (Some(identity), Some(occurrence)) = (text("identity_key_id"), text("occurrence_key_id"))
    else {
        return Ok(None);
    };
    // A node's own occurrence (the self pair) follows THAT node key's
    // bindings; a person's follows the bindings of every node the person owns.
    let own_node = identity == occurrence;
    let nodes: Vec<Key> = if own_node {
        vec![identity.clone()]
    } else {
        let mut ns: BTreeSet<Key> = BTreeSet::new();
        for id in rows::rows_by_family(dir, &family_id(OWNERSHIP_PREFIX)).await? {
            if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
                if r.author.as_deref() == Some(identity.as_str()) {
                    ns.insert(r.sub.clone());
                }
            }
        }
        ns.into_iter().collect()
    };
    let mut rooms: BTreeMap<String, (Id, BTreeSet<Key>)> = BTreeMap::new();
    let mut bindings: Vec<crate::present::PRow> = Vec::new();
    let mut nodes_of: BTreeMap<Key, BTreeSet<Key>> = BTreeMap::new();
    let mut any_held = false;
    for node in &nodes {
        let ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), node).await?;
        let ids = not_by_room_keys(dir, &ids).await?;
        let reading = crate::ask::seats::owner_reading(dir, node, &ids).await?;
        any_held |= !ids.is_empty() || reading.owner.is_some();
        for (k, v) in &reading.nodes_of {
            nodes_of
                .entry(k.clone())
                .or_default()
                .extend(v.iter().cloned());
        }
        for id in &reading.live {
            let Loaded::Row(mut b) = rows::load_row(dir, id).await? else {
                return Err(AudienceError::Waiting { lacks: vec![*id] });
            };
            loop {
                let attempt = {
                    let rog = |g: &str| -> Option<Id> { rooms.get(g).map(|(f, _)| *f) };
                    let c = AudCtx {
                        room_of_group: &rog,
                        placed_scope: None,
                        concluded: false,
                        evidence: None,
                        stream: None,
                    };
                    derive(&mut b, &c)
                };
                match attempt {
                    Ok(()) => break,
                    Err(ContentError::RoomUnresolved(room))
                        if !rooms.contains_key(&room) && rooms.len() < MAX_ROOMS_PER_ROW =>
                    {
                        let unresolved = AudienceError::RoomUnresolved {
                            row: *id,
                            room: room.clone(),
                        };
                        let Some(gid) = crate::ask::seats::group_id32(&room) else {
                            return Err(unresolved);
                        };
                        match crate::ask::seats::concluded_room(dir, &gid).await {
                            Ok(cr) => {
                                rooms.insert(room, (cr.room(), cr.wrap_keys()));
                            }
                            Err(crate::ask::seats::AskError::Waiting { lacks, .. })
                                if !lacks.is_empty() =>
                            {
                                return Err(AudienceError::Waiting { lacks })
                            }
                            Err(_) => return Err(unresolved),
                        }
                    }
                    Err(ContentError::RoomUnresolved(room)) => {
                        return Err(AudienceError::RoomUnresolved { row: *id, room })
                    }
                }
            }
            bindings.push(*b);
        }
    }
    // `Unowned` (the commons) ONLY for a node KNOWN to have no owner: no
    // binding row of it held and the lane complete. Never for a person's
    // device, never as a default: a person with no owned-node binding is
    // `Bindings(&[])`, served nowhere.
    if own_node && !any_held {
        return Ok(Some(OccurrencePlaced::Unowned));
    }
    let refs: Vec<&crate::present::PRow> = bindings.iter().collect();
    let roster = |r: &Id| -> BTreeSet<Key> {
        rooms
            .values()
            .find(|(x, _)| x == r)
            .map(|(_, k)| k.clone())
            .unwrap_or_default()
    };
    let voice = |_: &Key| -> Option<Key> { None };
    let keys = |_: &Key| -> BTreeSet<Key> { BTreeSet::new() };
    let person = PersonsOf {
        voice: &voice,
        keys: &keys,
    };
    let nodes_fn = |k: &Key| -> BTreeSet<Key> { nodes_of.get(k).cloned().unwrap_or_default() };
    let history = |_: &Id| None;
    let at_head = |r: &Id, _: &Id| -> Result<BTreeSet<Key>, Wait<Id>> { Ok(roster(r)) };
    let joins = Joins {
        history: &history,
        at_head: &at_head,
    };
    Ok(Some(place_occurrence(
        OccurrenceOwner::Bindings(&refs),
        &roster,
        &person,
        &nodes_fn,
        &joins,
    )))
}

/// The answer of [`may_receive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MayReceive {
    /// The crate places the row at commons, for everyone.
    Yes,
    /// The crate places the row for an audience the peer node is not in:
    /// neither the node key nor its one live owner's keys.
    No,
    /// This read does not answer: the crate refused the row or left it
    /// undecided, or the row cannot be read here.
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
    // v62.0.3 (CC 4.5.3, CC 5.3) — a small file's row IS its bytes: while a
    // standing takedown tombstone names its digest it is withheld whole.
    if crate::ask::takedown::withheld_row(dir, row)
        .await
        .map_err(|e| AudienceError::Seats(Box::new(e.into())))?
        .is_some()
    {
        return Ok(MayReceive::No);
    }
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
                    } else if let Audience::Keys(ks) = op.served() {
                        // Served to the cohorts' keys alone: nowhere when none.
                        if !ks.is_empty() && peer_holds_one_of(dir, peer, &ks).await? {
                            MayReceive::Yes
                        } else {
                            MayReceive::No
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
    // A row that names a room: resolve each room it names through the seat
    // lane (its founding row and its concluded wrap set), then place it.
    let mut rooms: BTreeMap<String, (Id, BTreeSet<Key>)> = BTreeMap::new();
    let placed = loop {
        let attempt = {
            let rog = |g: &str| -> Option<Id> { rooms.get(g).map(|(f, _)| *f) };
            let roster = |f: &Id| -> BTreeSet<Key> {
                rooms
                    .values()
                    .find(|(x, _)| x == f)
                    .map(|(_, k)| k.clone())
                    .unwrap_or_default()
            };
            placement_with_roster_in(dir, ctx, row, &rog, &roster).await
        };
        match attempt {
            Err(AudienceError::RoomUnresolved { room, .. })
                if !rooms.contains_key(&room) && rooms.len() < MAX_ROOMS_PER_ROW =>
            {
                let Some(gid) = crate::ask::seats::group_id32(&room) else {
                    return Ok(MayReceive::Undecided {
                        why: ROOM_NOT_RESOLVED,
                    });
                };
                match crate::ask::seats::concluded_room(dir, &gid).await {
                    Ok(cr) => {
                        rooms.insert(room, (cr.room(), cr.wrap_keys()));
                    }
                    Err(crate::ask::seats::AskError::Waiting { lacks, .. })
                        if !lacks.is_empty() =>
                    {
                        return Ok(MayReceive::Waiting { lacks })
                    }
                    Err(_) => {
                        return Ok(MayReceive::Undecided {
                            why: ROOM_NOT_RESOLVED,
                        })
                    }
                }
            }
            other => break other,
        }
    };
    Ok(match placed {
        Ok(Placed::Placed(_, Audience::Everyone)) => MayReceive::Yes,
        Ok(Placed::Placed(_, Audience::Keys(ks))) => {
            if peer_holds_one_of(dir, peer, &ks).await? {
                MayReceive::Yes
            } else {
                MayReceive::No
            }
        }
        // Kernel 0.6: the members at the row's head need a row not held.
        Ok(Placed::Wait(w)) => MayReceive::Waiting { lacks: vec![w.0] },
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

/// A row names at most this many rooms before the read stops resolving.
const MAX_ROOMS_PER_ROW: usize = 4;

/// Whether the peer node receives for one of `audience`: the node key itself,
/// or its one live owner and that owner's live keys (the seat lane's owner
/// reading and person keys). A node with no owner, or two, receives only as
/// itself.
async fn peer_holds_one_of<D>(
    dir: &D,
    peer: &Key,
    audience: &BTreeSet<Key>,
) -> Result<bool, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    if audience.contains(peer) {
        return Ok(true);
    }
    let ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), peer).await?;
    // A private room's wrap set holds ROOM keys. A room key maps to its
    // voice, never to the person behind it (CC 3.1.3.2: that binding is not
    // a row). So a node receives a room's rows only if it holds one of the
    // room keys (handled above) or is owned IN-ROOM by one: a concluded owner
    // binding of this node authored by a key in the audience. Stand-in until
    // the crate's `audience::receives` (Kernel 0.6).
    for id in &ids {
        if let Loaded::Row(r) = rows::load_row(dir, id).await? {
            let in_room = r.payload.as_ref().is_some_and(|p| {
                p.get_text("community_id").is_some() || p.get_text("family_id").is_some()
            });
            let by = r.author.as_deref().unwrap_or(r.signer.as_str());
            if in_room && audience.contains(by) && crate::ask::seats::row_concluded(dir, id).await?
            {
                return Ok(true);
            }
        }
    }
    let Some(owner) = live_owner_of(dir, peer).await? else {
        return Ok(false);
    };
    if audience.contains(&owner) {
        return Ok(true);
    }
    // `person_keys` takes the person (its voice), not a device key.
    let person = crate::ask::seats::person_of_key(dir, &owner)
        .await?
        .unwrap_or_else(|| owner.clone());
    if audience.contains(&person) {
        return Ok(true);
    }
    let keys = crate::ask::seats::person_keys(dir, &person).await?;
    if keys.iter().any(|k| audience.contains(k)) {
        return Ok(true);
    }
    Ok(false)
}

/// The node's one live owner, as the seat lane reads it over the node's
/// federation (not in-room) owner bindings; `None` when it has none, two, or
/// its bindings are not all held here (fail closed: the transport asks again
/// when an identity row lands).
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn live_owner_of<D>(dir: &D, node: &Key) -> Result<Option<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), node).await?;
    let federation_ids = not_by_room_keys(dir, &ids).await?;
    let reading = match crate::ask::seats::owner_reading(dir, node, &federation_ids).await {
        Ok(r) => r,
        Err(crate::ask::seats::AskError::Waiting { .. }) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let Some(owner) = reading.owner else {
        return Ok(None);
    };
    // The crate's `nodes_of` drops a node whose key or owner revoked itself;
    // `Seats::owner` does not: the node receives for its owner only when the
    // owner's nodes still include it (Kernel, 2026-11-30).
    Ok(reading
        .nodes_of
        .get(&owner)
        .is_some_and(|ns| ns.contains(node))
        .then_some(owner))
}

/// The room keys that own `node` IN-ROOM in the room `group` names (a
/// concluded owner binding of the node whose `community_id` / `family_id` is
/// `group`, authored by the room key): the keys the node holds a private
/// room's content under.
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn room_keys_of<D>(
    dir: &D,
    node: &Key,
    group: &str,
) -> Result<BTreeSet<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeSet::new();
    for id in rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), node).await? {
        if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
            let in_this_room = r.payload.as_ref().is_some_and(|p| {
                ["community_id", "family_id"]
                    .iter()
                    .any(|m| p.get_text(m).and_then(|v| v.as_text()) == Some(group))
            });
            if in_this_room && crate::ask::seats::row_concluded(dir, &id).await? {
                out.insert(r.author.clone().unwrap_or_else(|| r.signer.clone()));
            }
        }
    }
    Ok(out)
}

/// The owner bindings among `ids` NOT authored by a room key. A room key's
/// in-room binding of a node (a member's device owning it inside one room) is
/// another axis than the node's owner: counted with the owner's bindings, a
/// node in a private room would read as having two owners, i.e. none.
pub(crate) async fn not_by_room_keys<D>(dir: &D, ids: &[RowId]) -> Result<Vec<RowId>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let key_record = family_id("key:record");
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        // A binding not presentable yet stays in: the owner reading then
        // waits on it (fail closed), never reads the node as unowned.
        let Loaded::Row(r) = rows::load_row(dir, id).await? else {
            out.push(*id);
            continue;
        };
        let by = r.author.clone().unwrap_or_else(|| r.signer.clone());
        let mut room_key = false;
        for rec in rows::rows_about_in_family(dir, &key_record, &by).await? {
            if let Loaded::Row(k) = rows::load_row(dir, &rec).await? {
                if k.payload
                    .as_ref()
                    .is_some_and(|p| p.get_text("room").is_some())
                {
                    room_key = true;
                    break;
                }
            }
        }
        if !room_key {
            out.push(*id);
        }
    }
    Ok(out)
}
