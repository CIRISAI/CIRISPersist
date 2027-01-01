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
//! at commons, and a bundle that counts on this node by `bundle_placed()`. An
//! occurrence is placed by its stated scope like any row (CC 2.1, CC 3.1.3;
//! joint ruling 2026-12-02): nothing is derived from owner bindings.
//!
//! AN ADDRESSED ROW (CC 2.1: placed at the signer's own `self` and at its ONE
//! recipient; CC 5.4.6 and CC 6.1.9: an `identity:occurrence` at `self` that
//! names one contact in a signed `for_key_id`; Kernel `place`, which reads
//! `for_key_id` among the keys a row names). Its audience is the signer's self
//! and that one recipient; no widening applies. The peer is served it when the
//! peer is a key in that audience, or when the peer node's ONE live owner is
//! (or is a key of the person of) a key in it: a person-addressed row is
//! served to the person's nodes, to a third node never. A row that is not
//! addressed, at `self`, is served only to the signer's own keys the same way.
//!
//! Any other signed object has no placement: [`may_receive`] answers
//! `Undecided { why: "no rule read for a signed object" }`.

use crate::ask::counters;
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::Generation;
use crate::federation::FederationDirectory;
use crate::present::audience::{derive, derive_key, key_record_room, AudCtx, AudKeyCtx};
use crate::present::content::ContentError;
use crate::present::k5::audience as kaudience;
use crate::present::k5::audience::{
    bundle_placed, place, Audience, Joins, PersonsOf, Placed, Placement,
};
use crate::present::k5::seat::{self as kseat, Obj};
use crate::present::k5::Wait;
use crate::present::{Id, Key};
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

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

impl AudienceError {
    /// This error for a reading of the seat lane, which asked `what`.
    pub(crate) fn of_a_seat(self, what: &'static str) -> crate::ask::seats::AskError {
        use crate::ask::seats::AskError;
        match self {
            AudienceError::Gather(e) => AskError::Gather(e),
            AudienceError::Waiting { lacks } => AskError::Waiting {
                lacks,
                not_presentable: Vec::new(),
            },
            AudienceError::Seats(e) => *e,
            _ => AskError::Undecided { what },
        }
    }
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
/// they cite, and each peer's standing as it is asked. It is valid only until
/// the next statement is stored or removed.
///
/// v62.5.0 — [`AudienceContext::load`] hands out ONE context per store
/// generation (`edition2_generation`, V307): every load until the next change
/// to the held statements shares it, with the standings read so far. Nothing
/// in it reads the clock or anything but the held statements, and the
/// generation moves in the same transaction as any change to them, so a
/// caller that loads per page (Edge) holds a current one and pays for a
/// peer's standing once per store change, not once per page. A directory
/// that keeps no generation gets a fresh context per load, as before.
#[derive(Clone, Debug, Default)]
pub struct AudienceContext {
    /// Object ids of the bundles that count on this node.
    pub counted: BTreeSet<RowId>,
    /// Rows any counted bundle cites.
    pub cited: BTreeSet<RowId>,
    /// 63.3.0 — object ids of the later bundles held short of their count
    /// (`genesis::held_successors`). CC 2.6.1.11 with 3.3.4 (rc24): a node
    /// may serve one with its voices to anyone, as pending; it places and
    /// counts nothing until its count is met.
    pub pending: BTreeSet<RowId>,
    /// v62.3.1 — each peer's standing, read once per context (see
    /// `PeerStanding`). Shared by clones of the context.
    peers: Arc<std::sync::Mutex<BTreeMap<Key, KeptStanding>>>,
    /// v63.4.2 — each room a row names, resolved once per context
    /// ([`KeptRoom`]): the answer is the same for every row of the room, and
    /// it was read again for each message of a chat. Shared by clones of the
    /// context.
    rooms: Arc<std::sync::Mutex<BTreeMap<String, KeptRoom>>>,
    /// v63.7.0 — whom a row that names somebody who is no member now may name
    /// ([`seated_at_row`]), read once per context.
    seated: Arc<std::sync::Mutex<BTreeMap<RowId, BTreeSet<Key>>>>,
    /// v63.5.0 (CIRISPersist#1368) — the persons this node holds a standing
    /// minor statement of (`age_guard::minors_on_record`). Which rows stand is
    /// read at the clock's now when the context is built.
    minors: Arc<BTreeSet<Key>>,
    /// v62.5.1 — the store's kept state of this context's generation
    /// (`rows::Kept`): each audience read runs over it, so a row is loaded
    /// once however many peers are asked about it. `None` for a directory
    /// that keeps no generation.
    held: Option<Arc<rows::Kept>>,
}

/// The contexts [`AudienceContext::load`] keeps, newest first, by generation.
static KEPT_CONTEXTS: std::sync::LazyLock<std::sync::Mutex<Vec<KeptOf>>> =
    std::sync::LazyLock::new(Default::default);

type KeptContext = Arc<tokio::sync::OnceCell<AudienceContext>>;

/// A generation token and the context kept for it.
type KeptOf = ([u8; 16], KeptContext);

/// One peer's standing in a context: read once, by whoever asks first.
type KeptStanding = Arc<tokio::sync::OnceCell<Arc<PeerStanding>>>;

/// A room's founding row, its concluded wrap set, the names of its seated voices
/// (a voice is named by its first key, which may be off the voice's list and then is
/// in no wrap set), and what the room's own records come to
/// ([`crate::ask::seats::Presented::fingerprint`]): another one as soon as a record
/// or a voice of the room's membership lands, the same after a message or a grant.
type RoomOf = (Id, BTreeSet<Key>, BTreeSet<Key>, Option<[u8; 32]>);

/// A room in a context: read once, by whoever asks first.
///
/// Kept only where the reading left no row out ([`crate::ask::seats::ConcludedRoom::is_whole`]).
/// A room is read without the rows whose past is not all held, and one of those
/// can come to count with no change to the held statements (an erased row's
/// kept set, or its tombstone, is recorded beside them). A removal is among
/// them, so such a reading is made again for each row, as before. A read that
/// errs is not kept either.
type KeptRoom = Arc<tokio::sync::OnceCell<RoomOf>>;

/// Why a room read is not kept in its context.
enum NotKept {
    /// The reading left rows out: right for this row, asked again for the next.
    RowsLeftOut(RoomOf),
    /// The room could not be read.
    Failed(crate::ask::seats::AskError),
}

/// The room `gid` that rows name as `room`, kept in `ctx` where it may be.
async fn room_in<D>(
    dir: &D,
    ctx: &AudienceContext,
    room: &str,
    gid: &crate::ask::seats::GroupId32,
) -> Result<RoomOf, crate::ask::seats::AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cell = ctx
        .rooms
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(room.to_owned())
        .or_default()
        .clone();
    let read = cell
        .get_or_try_init(|| async {
            let cr = crate::ask::seats::concluded_room(dir, gid)
                .await
                .map_err(NotKept::Failed)?;
            let of = (
                cr.room(),
                cr.wrap_keys(),
                cr.keys_of().keys().cloned().collect(),
                cr.presented().fingerprint(),
            );
            if cr.is_whole() {
                Ok(of)
            } else {
                Err(NotKept::RowsLeftOut(of))
            }
        })
        .await;
    match read {
        Ok(of) => Ok(of.clone()),
        Err(NotKept::RowsLeftOut(of)) => Ok(of),
        Err(NotKept::Failed(e)) => Err(e),
    }
}

/// The most generations [`KEPT_CONTEXTS`] keeps (as `rows::Scan::shared`).
/// v62.6.1 (CIRISPersist#1330): was 8; each context holds its generation's
/// kept scan alive.
const KEPT_CONTEXTS_MAX: usize = 2;

impl AudienceContext {
    /// The context of the store's present generation: built on the first
    /// load after a change, shared until the next.
    ///
    /// # Errors
    /// [`AudienceError::Bundles`].
    pub async fn load<D>(dir: &D) -> Result<Self, AudienceError>
    where
        D: FederationDirectory + ?Sized,
    {
        // The token is read BEFORE the facts: a context may be newer than
        // its token (the next load then builds again), never older.
        let build = || async {
            let (counted, cited) = crate::ask::accord::bundle_facts(dir).await?;
            let pending = crate::federation::edition2::genesis::held_successors(dir)
                .await?
                .into_iter()
                .map(|h| h.object)
                .collect();
            counters::bump(&counters::CONTEXTS_BUILT);
            Ok::<_, AudienceError>(Self {
                counted,
                cited,
                pending,
                peers: Arc::default(),
                rooms: Arc::default(),
                seated: Arc::default(),
                minors: Arc::new(
                    crate::ask::age_guard::minors_on_record(dir)
                        .await
                        .map_err(|e| AudienceError::Seats(Box::new(e.into())))?,
                ),
                held: rows::Scan::kept(dir).await?,
            })
        };
        let Some(Generation { token, .. }) = dir.edition2_generation().await? else {
            return build().await;
        };
        let cell = {
            let mut kept = KEPT_CONTEXTS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((_, c)) = kept.iter().find(|(t, _)| *t == token) {
                c.clone()
            } else {
                let c: KeptContext = Arc::default();
                kept.insert(0, (token, c.clone()));
                kept.truncate(KEPT_CONTEXTS_MAX);
                c
            }
        };
        if let Some(ctx) = cell.get() {
            counters::bump(&counters::CONTEXTS_SHARED);
            return Ok(ctx.clone());
        }
        // One build for every load of this generation; a failed build
        // leaves the cell empty for the next load.
        cell.get_or_try_init(build).await.cloned()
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
    placement_at(dir, ctx, row, room_of_group, roster_of, &BTreeSet::new()).await
}

/// [`placement_with_roster_in`], `at_head` the keys seated at the head the row
/// names: whom it may name beside the members of today ([`seated_at_row`]).
async fn placement_at<D>(
    dir: &D,
    ctx: &AudienceContext,
    row: &RowId,
    room_of_group: &(dyn Fn(&str) -> Option<Id> + Sync),
    roster_of: &(dyn Fn(&Id) -> BTreeSet<Key> + Sync),
    at_head: &BTreeSet<Key>,
) -> Result<Placed<Id, Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let mut p = match rows::load_row_as_stored(dir, row).await? {
        Loaded::Row(p) => *p,
        Loaded::Absent | Loaded::NotPresentable { .. } | Loaded::Unproven { .. } => {
            return Err(AudienceError::Waiting { lacks: vec![*row] })
        }
        Loaded::Object { .. } => {
            // A bundle that counts on this node is a signed object the crate
            // places (commons), and so is a later bundle held short of its
            // count, served as pending (CC 2.6.1.11, 3.3.4); any other object
            // has no placement.
            return if ctx.counted.contains(row) || ctx.pending.contains(row) {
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
                // v62.8.0 — an unproven key record found by the index is not
                // a voice yet: skipped.
                Loaded::Object { .. } | Loaded::Unproven { .. } => {}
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
    // v63.8.0 (CC 5.2, CC 3.3.6) — a row by an agent's further key is the
    // agent's: at `self` it is for the nodes of the agent's owner, whichever
    // of the agent's keys signed it.
    let agent = crate::ask::agent_keys::agent_behind(dir, &p).await?;
    let signer = p.signer.clone();
    let roster = |r: &Id| -> BTreeSet<Key> { roster_of(r) };
    let voice = |k: &Key| -> Option<Key> { agent.clone().filter(|_| *k == signer) };
    let keys = |k: &Key| -> BTreeSet<Key> { agent.iter().filter(|a| *a == k).cloned().collect() };
    let person = PersonsOf {
        voice: &voice,
        keys: &keys,
    };
    let history = |_: &Id| None;
    let within = |r: &Id, _: &Id| -> Result<BTreeSet<Key>, Wait<Id>> {
        let mut keys = roster_of(r);
        keys.extend(at_head.iter().cloned());
        Ok(keys)
    };
    let joins = Joins {
        history: &history,
        at_head: &within,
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

/// The row a custody receipt follows: a held row that names the receipt's
/// `evidence_refs`, presented, with whether it concludes. `None` when none is
/// held. A row names the digest when it is
///
/// - a `file:v1` row whose `digest` it is (for a chunked file, its verified
///   manifest's digest or a chunk's); or
/// - v63.4.0: a build manifest row or a file-tree manifest row whose
///   `manifest_hash` it is (CC 3.1.2.1: the blob is cited by digest, never in
///   the row), as the blob gates read it
///   ([`crate::ask::blobs::manifest_rows_naming`]). Before 63.4.0 a receipt
///   for a manifest's blob followed nothing, so no peer was served it.
///
/// A receipt does not name its row by id. Its placement is copied from the
/// row it is for (`ask::produce::custody_ack_of`), so where several held rows
/// name the digest, the one presented is one that states the receipt's own
/// placement (`cohort_scope`, `community_id`, `family_id`), and among those
/// one that concludes; else one that concludes; then file rows before
/// manifest rows, by row id. The crate holds the receipt to the presented
/// row's placement and audience (`Follows::Same`), so a row at another
/// placement is never the row a receipt is for.
///
/// Manifest rows are placed only at `federation`: they are read only for a
/// receipt that states `federation` and has no file row that both states its
/// placement and concludes. A receipt of an ordinary file reads none.
///
/// The choice is fixed by the held rows: every candidate list is ascending by
/// row id on both backends, and the first of the best rank is taken. A
/// candidate whose room `room_of_group` does not resolve is not presentable
/// and is passed over, so under [`may_receive`] (which resolves only the
/// rooms the receipt itself names) a file row of another room is never a
/// candidate. The placement term decides for a reader that resolves several
/// rooms ([`placement_with_roster_in`] with the host's own resolver): there
/// two rooms' file rows naming one digest are both candidates, and a receipt
/// followed by the other room's row would be refused (`follows_wider`).
async fn followed_file_row<D>(
    dir: &D,
    receipt: &crate::present::PRow,
    room_of_group: &(dyn Fn(&str) -> Option<Id> + Sync),
) -> Result<Option<crate::present::PRow>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    /// A candidate that states the receipt's placement and concludes.
    const BEST: u8 = 3;
    let Some(want) = crate::present::blob::PCustody::of(receipt, false).and_then(|c| c.digest)
    else {
        return Ok(None);
    };
    let derived = |f: &mut crate::present::PRow| {
        let ctx = AudCtx {
            room_of_group,
            placed_scope: None,
            concluded: false,
            evidence: None,
            stream: None,
        };
        derive(f, &ctx).is_ok()
    };
    // The placement a row states, as the receipt's producer copies it.
    let stated = |p: &crate::present::PRow| -> [Option<String>; 3] {
        ["cohort_scope", "community_id", "family_id"].map(|m| {
            p.payload
                .as_ref()
                .and_then(|v| v.get_text(m))
                .and_then(ciris_verify_core::cde::Value::as_text)
                .map(str::to_owned)
        })
    };
    let own = stated(receipt);
    let mut best: Option<(u8, crate::present::PRow)> = None;
    // v62.2.0 (V306) — the file rows that may name the digest, by address.
    for id in rows::file_rows_naming(dir, &want).await? {
        let Loaded::Row(mut f) = rows::load_row(dir, &id).await? else {
            continue;
        };
        if !derived(&mut f) {
            continue;
        }
        // A chunked file row names a stream and carries no digest: it names
        // the receipt's blob when its VERIFIED manifest does (Kernel K41: the
        // manifest's digest or a chunk's). It is presented with that digest,
        // as the blob gates present it.
        if f.aud.digest.is_none() {
            let stream = f
                .payload
                .as_ref()
                .and_then(|p| p.get_text("body"))
                .and_then(|b| b.get_text("stream_id"))
                .and_then(ciris_verify_core::cde::Value::as_text)
                .map(str::to_owned);
            if let Some(sid) = stream {
                let named = dir
                    .stream_named_digests(&sid)
                    .await
                    .map_err(|e| AudienceError::Gather(rows::Error::Directory(Box::new(e))))?;
                if named.is_some_and(|(m, chunks)| m == want || chunks.contains(&want)) {
                    f.aud.digest = Some(want);
                }
            }
        }
        if f.aud.digest != Some(want) {
            continue;
        }
        f.aud.concluded = crate::ask::seats::row_concluded(dir, &id).await?;
        let rank = u8::from(stated(&f) == own) * 2 + u8::from(f.aud.concluded);
        if best.as_ref().is_none_or(|(r, _)| rank > *r) {
            best = Some((rank, *f));
        }
        if rank == BEST {
            break;
        }
    }
    // v63.4.0 — the manifest rows that name the digest, as the blob gates
    // find them.
    let full = best.as_ref().is_some_and(|(r, _)| *r == BEST);
    if !full && own[0].as_deref() == Some(crate::ask::blobs::MANIFEST_SCOPE) {
        // Boxed: this read sits inside every audience answer for a custody
        // receipt, and the manifest readers are not laid out inline in it.
        let manifest_rows = Box::pin(crate::ask::blobs::manifest_rows_naming(dir, &want))
            .await
            .map_err(|e| {
                use crate::ask::blobs::BlobPlaneError as B;
                match e {
                    B::Rows(g) => AudienceError::Gather(g),
                    B::Audience(a) => a,
                    B::Waiting { lacks } => AudienceError::Waiting { lacks },
                    B::Directory(d) => AudienceError::Gather(rows::Error::Directory(Box::new(d))),
                    other => AudienceError::Gather(rows::Error::Directory(Box::new(
                        crate::federation::Error::Backend(other.to_string()),
                    ))),
                }
            })?;
        for id in manifest_rows {
            let Loaded::Row(mut f) = rows::load_row(dir, &id).await? else {
                continue;
            };
            if !derived(&mut f) {
                continue;
            }
            f.aud.digest = Some(want);
            f.aud.concluded = crate::ask::seats::row_concluded(dir, &id).await?;
            let rank = u8::from(stated(&f) == own) * 2 + u8::from(f.aud.concluded);
            if best.as_ref().is_none_or(|(r, _)| rank > *r) {
                best = Some((rank, *f));
            }
            if rank == BEST {
                break;
            }
        }
    }
    Ok(best.map(|(_, f)| f))
}

/// The family id of an owner binding (`ownership:{relation}:{target_kind}:{version}`).
pub const OWNERSHIP_PREFIX: &str = "ownership:{relation}:{target_kind}:{version}";

/// The answer of [`may_receive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MayReceive {
    /// The crate places the row at commons, for everyone, or for an audience
    /// the peer is in: the peer's own key, or a key of its one live owner
    /// (an ADDRESSED row's recipient included, CC 2.1, CC 6.1.9).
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

/// Why a placement the crate does not decide is not answered.
pub const ONLY_COMMONS: &str = "only commons-placed rows are answered by this read";
/// Why a signed object is not answered.
pub const NO_RULE_FOR_OBJECT: &str = "no rule read for a signed object";
/// Why a row naming a room is not answered.
pub const ROOM_NOT_RESOLVED: &str = "the row names a room this read does not resolve";

/// May `peer` be served `row`? `Yes` iff the crate places the row at
/// commons for everyone, or for an audience `peer` is in: `peer` itself, or a
/// key of the one live owner of the node `peer` (`peer_holds_one_of`). An
/// addressed row (CC 2.1, CC 6.1.9) is placed at its signer's self and its one
/// `for_key_id` recipient, so it is `Yes` for the recipient and the
/// recipient's nodes, and `No` for any other peer. A placement the crate
/// leaves undecided or refuses is `Undecided`.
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
    // v62.5.1 — over the context's kept state: a row is loaded once
    // however many peers are asked about it, until it changes.
    let got = rows::held_in(
        ctx.held.as_ref(),
        Box::pin(may_receive_read(dir, ctx, row, peer, MayReceive::Yes)),
    )
    .await;
    log_may_receive("may_receive", row, &got);
    got
}

/// One verdict line for a `may_receive` answer ([`crate::ask::verdict_log`]).
fn log_may_receive(question: &'static str, row: &RowId, got: &Result<MayReceive, AudienceError>) {
    use crate::ask::verdict_log::verdict;
    match got {
        Ok(MayReceive::Yes) => verdict(
            question,
            Some(row),
            "counts",
            "the peer is in the row's audience",
            &[],
        ),
        Ok(MayReceive::No) => verdict(
            question,
            Some(row),
            "no_effect",
            "the peer is not in the row's audience",
            &[],
        ),
        Ok(MayReceive::Undecided { why }) => verdict(question, Some(row), "left_out", why, &[]),
        Ok(MayReceive::Waiting { lacks }) => verdict(
            question,
            Some(row),
            "waits",
            "a row the audience needs is not held",
            lacks,
        ),
        Err(_) => {}
    }
}

/// v62.5.2 — [`may_receive_in`] where a row placed for EVERYONE answers
/// `No`: is `peer` in an audience the row NAMES (its keys: a room's, an
/// addressed row's, a self)? A public row says nothing about who its signer
/// chose (see [`may_show_address_in`]).
pub(crate) async fn may_receive_named_in<D>(
    dir: &D,
    ctx: &AudienceContext,
    row: &RowId,
    peer: &Key,
) -> Result<MayReceive, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let got = rows::held_in(
        ctx.held.as_ref(),
        Box::pin(may_receive_read(dir, ctx, row, peer, MayReceive::No)),
    )
    .await;
    log_may_receive("may_receive_named", row, &got);
    got
}

/// A live owner binding of one of a person's nodes that is addressed to one
/// contact (`for_key_id`), as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressedBinding {
    /// The contact (`for_key_id`).
    pub contact: Key,
    /// `contact_code`, as handed.
    pub contact_code: Option<String>,
    /// The person's node the binding binds.
    pub node: Key,
    /// The binding row.
    pub binding: RowId,
}

/// The LIVE owner bindings of `owned` that are addressed to one contact
/// (CC rc23 2.6.8). A withdrawn or replaced binding is not live and is not
/// listed ([`owned_nodes`] keeps the live ones). Ordered by node, then
/// binding.
///
/// # Errors
/// [`AudienceError`].
pub async fn addressed_bindings<D>(
    dir: &D,
    owned: &[OwnedNode],
) -> Result<Vec<AddressedBinding>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for n in owned {
        for id in &n.bindings {
            let Loaded::Row(r) = rows::load_row(dir, id).await? else {
                continue;
            };
            let Some(p) = r.payload.as_ref() else {
                continue;
            };
            let text = |m: &str| {
                p.get_text(m)
                    .and_then(ciris_verify_core::cde::Value::as_text)
                    .map(str::to_owned)
            };
            if let Some(contact) = text("for_key_id") {
                out.push(AddressedBinding {
                    contact,
                    contact_code: text("contact_code"),
                    node: n.node.clone(),
                    binding: *id,
                });
            }
        }
    }
    Ok(out)
}

/// The owner bindings of `nodes`, addressed to one of `keys`, that the node they bind signed
/// itself and that are not whole yet: the owner's own statement is here and not proven (a row of
/// their device list is still missing, say). No reading of whose the node is waits for them, for
/// anybody can write in the owner's name; the contact is told that the answer waits.
async fn addressed_and_not_proven<D>(
    dir: &D,
    nodes: &BTreeSet<Key>,
    keys: &BTreeSet<Key>,
) -> Result<Vec<RowId>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for node in nodes {
        for id in rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), node).await? {
            let Loaded::NotPresentable {
                error: crate::present::PresentError::VoiceUnproven,
                ..
            } = rows::load_row(dir, &id).await?
            else {
                continue;
            };
            let kept = rows::proof_state(dir).await;
            for st in dir.edition2_voices(&id).await? {
                let Ok(v) = rows::decode_statement(&st) else {
                    continue;
                };
                let to = v.payload.get_text("for_key_id").and_then(|k| k.as_text());
                let by_it = v.iss == *node
                    && to.is_some_and(|k| keys.contains(k))
                    && crate::ask::voice_gate::is_proven(dir, kept.as_deref(), &v).await?;
                if by_it {
                    out.push(id);
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// What [`chosen_by_owner_read`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Chosen {
    /// A ground holds.
    Yes,
    /// Every row about `me`, the peer and `me`'s person was read and none
    /// holds.
    No,
    /// No ground holds yet and these rows, about `me`, the peer or `me`'s
    /// person's nodes, are not held. Never a `Yes`.
    Waiting(Vec<RowId>),
}

/// v62.5.2 (Eric, 2026-10-30 and 2026-12-08: a direct link forms only after
/// the contact is accepted; someone holding your code must not get your IP
/// until you say yes) — **has `me`'s own person chosen `peer`?** `Yes`
/// where:
///
/// - `peer` is `me`, or a node of `me`'s own person (the person's second
///   device needs no contact row); or
/// - `me`'s person holds a LIVE owner binding, of any of its nodes,
///   ADDRESSED to `peer`: to the peer's own key, its one live owner, that
///   owner's person or one of the person's keys ([`PeerStanding`]: the walk
///   node, owner, person, which also reads an unannounced peer whose binding
///   is held because it was addressed here). A person who addressed a
///   binding to a contact has made each of its devices known to that
///   contact (CC 5.4.6: "each of a person's devices is held wherever one of
///   them is placed"), so any node of the person's counts.
///
/// ONE direction only: what `me`'s person addressed to `peer`. A binding
/// that `peer`'s person addressed to `me`'s says nothing here; that is the
/// other end's answer, and a punch needs both. A node with no live owner has
/// chosen nobody.
///
/// The one reading of "has `me`'s person chosen `peer`", in three values: `Yes` where ANY
/// ground holds (a node that waits never blocks another node's `Yes`);
/// otherwise `Waiting` naming the rows missing about `me`, the peer and the
/// nodes of `me`'s person; `No` only where all of them were read. A missing
/// row is never turned into a `Yes`.
///
/// Rows missing are those the owner reading of the node waits on
/// ([`live_owner_read`]): a stranger's row about `me` that the reading leaves
/// out (a half-voiced binding where another concludes, a withdrawal of a
/// binding by no one who may withdraw it) is not among them.
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn chosen_by_owner_read<D>(
    dir: &D,
    ctx: &AudienceContext,
    me: &Key,
    peer: &Key,
) -> Result<Chosen, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let standing = ctx.standing(dir, peer).await?;
    if me == peer || standing.self_nodes.contains(me) {
        crate::ask::verdict_log::verdict(
            "chosen_by_owner",
            None,
            "counts",
            "the peer is the node itself or a node of its person",
            &[],
        );
        return Ok(Chosen::Yes);
    }
    let mut lacks: BTreeSet<RowId> = standing.lacks.clone();
    let mut nodes: BTreeSet<Key> = BTreeSet::from([me.clone()]);
    match live_owner_read(dir, me).await? {
        OwnerRead::Owner(owner) => {
            let person = person_of_owner(dir, &owner).await?;
            let (owned, waiting) = owned_nodes_waiting(dir, &person).await?;
            nodes.extend(owned.iter().map(|n| n.node.clone()));
            if addressed_bindings(dir, &owned)
                .await?
                .iter()
                .any(|b| standing.keys.contains(&b.contact))
            {
                crate::ask::verdict_log::verdict(
                    "chosen_by_owner",
                    None,
                    "counts",
                    "a live owner binding of my person is addressed to the peer",
                    &[],
                );
                return Ok(Chosen::Yes);
            }
            lacks.extend(waiting);
        }
        OwnerRead::NoOwner => {}
        OwnerRead::Waiting(l) => lacks.extend(l),
    }
    lacks.extend(addressed_and_not_proven(dir, &nodes, &standing.keys).await?);
    let lacks: Vec<RowId> = lacks.into_iter().collect();
    use crate::ask::verdict_log::verdict;
    Ok(if lacks.is_empty() {
        verdict(
            "chosen_by_owner",
            None,
            "no_effect",
            "every row about me, the peer and my person's nodes was read, none addresses the peer",
            &[],
        );
        Chosen::No
    } else {
        verdict(
            "chosen_by_owner",
            None,
            "waits",
            "no ground holds and a row about me, the peer or my person's nodes is not held",
            &lacks,
        );
        Chosen::Waiting(lacks)
    })
}

/// `everyone`: the answer for a row placed for everyone.
async fn may_receive_read<D>(
    dir: &D,
    ctx: &AudienceContext,
    row: &RowId,
    peer: &Key,
    everyone: MayReceive,
) -> Result<MayReceive, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let _ = peer;
    // v63.7.0 (CC 3.1.9.2; CIRISPersist#1369) — a row of a member quarantined in
    // the row's room goes to no peer, that member's own nodes among them.
    match crate::ask::quarantine::withheld(dir, row)
        .await
        .map_err(|e| AudienceError::Seats(Box::new(e)))?
    {
        crate::present::k5::quarantine::Withheld::Free => {}
        crate::present::k5::quarantine::Withheld::Waits(w) => {
            return Ok(MayReceive::Waiting { lacks: vec![w] })
        }
        _ => return Ok(MayReceive::No),
    }
    // v62.0.3 (CC 4.5.3, CC 5.3) — a small file's row IS its bytes: while a
    // standing takedown tombstone names its digest it is withheld whole.
    if crate::ask::takedown::withheld_row(dir, row)
        .await
        .map_err(|e| AudienceError::Seats(Box::new(e.into())))?
        .is_some()
    {
        return Ok(MayReceive::No);
    }
    // CC 2.1 + CC 3.1.3 (part_3:1998), joint CC+Kernel ruling 2026-12-02: an
    // occurrence's audience is its STATED scope, read by `place` like any
    // row. Persist derives nothing from the owner's bindings.
    // A row that names a room: resolve each room it names through the seat
    // lane (its founding row and its concluded wrap set), then place it.
    let mut rooms: BTreeMap<String, RoomOf> = BTreeMap::new();
    // v63.7.0 — whom the row may name: a member at the head it names, though gone
    // since. Read only where the members of today do not do, for it concludes the
    // room with the row in it.
    let mut at_head: Option<BTreeSet<Key>> = None;
    let placed = loop {
        let attempt = {
            let rog = |g: &str| -> Option<Id> { rooms.get(g).map(|(f, ..)| *f) };
            let roster = |f: &Id| -> BTreeSet<Key> {
                rooms
                    .values()
                    .find(|(x, ..)| x == f)
                    .map(|(_, k, ..)| k.clone())
                    .unwrap_or_default()
            };
            // v63.9.0 — and a member by their name, whatever became of the key it
            // is (CIRISPersist#1396).
            let mut may_name: BTreeSet<Key> = at_head.clone().unwrap_or_default();
            may_name.extend(rooms.values().flat_map(|(_, _, names, _)| names.clone()));
            placement_at(dir, ctx, row, &rog, &roster, &may_name).await
        };
        match attempt {
            Ok(Placed::Refused(kaudience::Refusal::NamedOutsideAudience)) if at_head.is_none() => {
                at_head = Some(seated_at_row(dir, ctx, row, &rooms).await?);
            }
            Err(AudienceError::RoomUnresolved { room, .. })
                if !rooms.contains_key(&room) && rooms.len() < MAX_ROOMS_PER_ROW =>
            {
                let Some(gid) = crate::ask::seats::group_id32(&room) else {
                    return Ok(MayReceive::Undecided {
                        why: ROOM_NOT_RESOLVED,
                    });
                };
                match room_in(dir, ctx, &room, &gid).await {
                    Ok(of) => {
                        rooms.insert(room, of);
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
        // v63.5.0 (CC 5.4.6) — a public owner binding of a person placed in a
        // minor band here goes to the person's own nodes and to no one else.
        Ok(Placed::Placed(_, Audience::Everyone))
            if crate::ask::age_guard::withheld(dir, &ctx.minors, row)
                .await
                .map_err(|e| AudienceError::Seats(Box::new(e.into())))? =>
        {
            let own = own_owner_of(dir, row).await?;
            if ctx.standing(dir, peer).await?.within(&own, true) {
                MayReceive::Yes
            } else {
                MayReceive::No
            }
        }
        Ok(Placed::Placed(_, Audience::Everyone)) => everyone,
        Ok(Placed::Placed(at, Audience::Keys(ks))) => {
            // A row at `self` (addressed or not) is held by the signer's
            // whole self. The presenting signer of an owner binding is the
            // bound NODE, and a node's self is its owner's: the person's
            // other nodes hold the row too.
            let selfs = matches!(at, Placement::SelfCollective | Placement::Addressed);
            let standing = ctx.standing(dir, peer).await?;
            if !standing.within(&ks, selfs)
                && !(standing.off_its_own_list
                    && ks.contains(peer)
                    && is_about_the_key(dir, row, peer).await?)
            {
                return Ok(MayReceive::No);
            }
            // v63.8.0 (CC 6.1.5.3) — what an agent kept under a former owner is
            // not the owner's of today, sealed or not.
            #[cfg(any(feature = "postgres", feature = "sqlite"))]
            if matches!(at, Placement::SelfCollective)
                && crate::ask::agent_records::is_another_owners_row(dir, row)
                    .await
                    .map_err(|e| AudienceError::Gather(rows::Error::Directory(Box::new(e))))?
            {
                return Ok(MayReceive::No);
            }
            MayReceive::Yes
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

/// The keys seated at the head `row` names, in the one room it is placed in (the
/// Kernel's `seat::members_at_row`): "a row there may name only keys that were
/// members at its own head, so its placement never changes with a later removal".
/// Without it a row ABOUT somebody who has left the room (a report of their
/// message, a moderator's hold, a quarantine's release) went to nobody. None where
/// the room or the row cannot be read: the refusal stands.
///
/// v63.8.0 (CC 3.1.3.2) — a change of the room keys of a voice seated in the
/// room stands at a head of that voice's own list, and names the key it puts on
/// it or takes off. No member of the room is asked for there, so the key is named
/// here. Without it nobody was served such a change once the key was off the
/// list, or before it was on: the others never learned that it had landed.
///
/// Asked for every peer, so it is kept, an answer that changes nothing too: for
/// this context, and beyond it for as long as the room's records stay as they are.
/// Not for good: a voice that lands later can still conclude an admission.
async fn seated_at_row<D>(
    dir: &D,
    ctx: &AudienceContext,
    row: &RowId,
    rooms: &BTreeMap<String, RoomOf>,
) -> Result<BTreeSet<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let seated = || {
        ctx.seated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    if let Some(kept) = seated().get(row) {
        return Ok(kept.clone());
    }
    let mut out = BTreeSet::new();
    let question = format!("seated at the head of {row:+?}");
    for (name, (.., over)) in rooms {
        let Some(gid) = crate::ask::seats::group_id32(name) else {
            continue;
        };
        if let Some(kept) = crate::ask::seats::kept_answer::<BTreeSet<Key>>(*over, &question) {
            out.extend(kept.iter().cloned());
            continue;
        }
        match crate::ask::seats::concluded_room_with(dir, &gid, vec![*row]).await {
            Ok(cr) => {
                let room = Obj::Row(cr.room());
                let at = cr.ask(|c, spec, law| kseat::members_at_row(c, law, spec, row, &room));
                let at = at.map(|mut at| {
                    at.extend(changed_key(&cr, row));
                    at
                });
                // One that waits is asked again when the store has changed.
                if let Ok(at) = at {
                    crate::ask::seats::keep_answer(*over, &question, at.clone());
                    out.extend(at);
                }
            }
            Err(e) if crate::ask::key_grants::is_storage_failure(&e) => {
                return Err(AudienceError::Seats(Box::new(e)))
            }
            Err(_) => {}
        }
    }
    seated().insert(*row, out.clone());
    Ok(out)
}

/// The key `row` puts on or takes off the key list of a voice seated in the room,
/// where it is such a change.
fn changed_key(cr: &crate::ask::seats::ConcludedRoom, row: &RowId) -> Option<Key> {
    let of = |r: &crate::present::PRow, member: &str| {
        let v = r.payload.as_ref()?.get_text(member)?;
        v.as_text().map(str::to_owned)
    };
    let r = cr.presented().rows().iter().find(|r| r.id == *row)?;
    let change = ["identity:occurrence", "identity:occurrence_revocation"]
        .iter()
        .any(|p| r.family == family_id(p));
    let seated = change && cr.roster().contains(&of(r, "identity_key_id")?);
    seated.then(|| of(r, "occurrence_key_id")).flatten()
}

/// v63.9.0 — is the held row `row` about `key` as a key, and not merely about the
/// person who is named by it: the row that puts it on a list or takes it off, its
/// record, its end, a grant made to it, one it signed itself? A key that is off its
/// list is owed that much (CC 5.2: a removed key is served its removal).
async fn is_about_the_key<D>(dir: &D, row: &RowId, key: &Key) -> Result<bool, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(r) = rows::load_row_as_stored(dir, row).await? else {
        return Ok(false);
    };
    let names = |member: &str| {
        let v = r.payload.as_ref().and_then(|p| p.get_text(member));
        v.and_then(|v| v.as_text()) == Some(key.as_str())
    };
    let of_a_key = r.family == family_id("key:record") || r.family == family_id("key:revocation");
    Ok(r.signer == *key
        || names("occurrence_key_id")
        || names("recipient_key")
        || (of_a_key && r.sub == *key))
}

/// The owner a held owner binding names, as an audience.
async fn own_owner_of<D>(dir: &D, row: &RowId) -> Result<BTreeSet<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match rows::load_row(dir, row).await? {
        Loaded::Row(r) => r.author.into_iter().collect(),
        _ => BTreeSet::new(),
    })
}

/// A row names at most this many rooms before the read stops resolving.
const MAX_ROOMS_PER_ROW: usize = 4;

/// What a peer node receives for, read once per peer per [`AudienceContext`]
/// (v62.3.1): every answer in it is the same for every row the context is
/// asked about, so `may_receive_in` reads none of it per row.
#[derive(Debug, Default)]
pub(crate) struct PeerStanding {
    /// The keys whose audiences the peer is within: the node key itself, unless it
    /// was taken off its own list
    /// ([`crate::ask::seats::is_off_its_own_list`]: a person's rows name them by
    /// their first key, and a device that is off the list is none of theirs); the
    /// voices that own it IN-ROOM by a concluded binding, each with its live room keys
    /// (a private room's wrap set holds ROOM keys, and a room key maps to its voice,
    /// never to the person behind it, CC 3.1.3.2); and, where it has one live owner,
    /// that owner, the owner's person and the person's live keys. A node with
    /// no owner, or two, receives only as itself and its in-room owners.
    keys: BTreeSet<Key>,
    /// The person's nodes ([`owned_nodes`]): at `self` a row is the signer's
    /// whole self, and the presenting signer of an owner binding is the bound
    /// NODE, so a node of the same person is within it (CIRISServer#942).
    self_nodes: BTreeSet<Key>,
    /// Rows about the peer (its owner bindings, and the bindings of the
    /// nodes of its owner's person) that are not all held: what the peer's
    /// standing could not read. Read by [`chosen_by_owner_read`] alone, which
    /// answers a wait where it would answer a no; every other asker takes the
    /// standing as read.
    lacks: BTreeSet<RowId>,
    /// The peer is a key that was taken off its own list: it stands for nobody, and
    /// is owed what is about the key itself alone ([`is_about_the_key`]).
    off_its_own_list: bool,
}

impl PeerStanding {
    /// Is the peer within `audience`? `selfs`: the row is placed at `self`
    /// (addressed or not).
    fn within(&self, audience: &BTreeSet<Key>, selfs: bool) -> bool {
        audience
            .iter()
            .any(|k| self.keys.contains(k) || (selfs && self.self_nodes.contains(k)))
    }
}

impl AudienceContext {
    /// The peer's standing, read on the first ask in this context and kept
    /// for its life (the context is valid only until the next statement is
    /// stored). A failed read is not kept.
    async fn standing<D>(&self, dir: &D, peer: &Key) -> Result<Arc<PeerStanding>, AudienceError>
    where
        D: FederationDirectory + ?Sized,
    {
        let cell = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(peer.clone())
            .or_default()
            .clone();
        // Askers of one peer at once share one read; a failed read is not
        // kept.
        cell.get_or_try_init(|| async {
            let s = Arc::new(peer_standing(dir, peer).await?);
            counters::bump(&counters::STANDINGS_READ);
            Ok::<_, AudienceError>(s)
        })
        .await
        .cloned()
    }
}

/// Read a peer's [`PeerStanding`]. Stand-in for the in-room part until the
/// crate's `audience::receives` (Kernel 0.6).
async fn peer_standing<D>(dir: &D, peer: &Key) -> Result<PeerStanding, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let mut keys: BTreeSet<Key> = BTreeSet::new();
    let off_its_own_list = crate::ask::seats::is_off_its_own_list(dir, peer).await?;
    if !off_its_own_list {
        keys.insert(peer.clone());
    }
    // The voices that own the node in-room: each room's bindings are read
    // once, by the one reading `in_room_bindings` makes, so a binding that
    // has ended names no one.
    let mut rooms: BTreeSet<String> = BTreeSet::new();
    for id in &rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), peer).await? {
        if let Loaded::Row(r) = rows::load_row(dir, id).await? {
            if let Some(p) = r.payload.as_ref() {
                for m in ["community_id", "family_id"] {
                    if let Some(g) = p.get_text(m).and_then(|v| v.as_text()) {
                        rooms.insert(g.to_owned());
                    }
                }
            }
        }
    }
    // What of it could not be read: a voice whose key list waits on a row receives in no
    // room until it is held, and the node goes on receiving in every other one.
    let mut unread: BTreeSet<RowId> = BTreeSet::new();
    for g in &rooms {
        for InRoomBinding { voice, .. } in in_room_bindings(dir, peer, g).await? {
            match crate::ask::seats::person_keys_in(dir, &voice, Some(g)).await {
                Ok(live) => {
                    keys.extend(live);
                    keys.insert(voice);
                }
                Err(crate::ask::seats::AskError::Waiting {
                    lacks,
                    not_presentable,
                }) => {
                    unread.extend(lacks);
                    unread.extend(not_presentable.into_iter().map(|(i, _)| i));
                }
                Err(crate::ask::seats::AskError::UndecidedAt { row, .. }) => {
                    unread.insert(row);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    let owner = match live_owner_read(dir, peer).await? {
        OwnerRead::Owner(o) => o,
        OwnerRead::NoOwner => {
            return Ok(PeerStanding {
                keys,
                self_nodes: BTreeSet::new(),
                lacks: unread,
                off_its_own_list,
            })
        }
        OwnerRead::Waiting(lacks) => {
            unread.extend(lacks);
            return Ok(PeerStanding {
                keys,
                self_nodes: BTreeSet::new(),
                lacks: unread,
                off_its_own_list,
            });
        }
    };
    let person = person_of_owner(dir, &owner).await?;
    keys.extend(crate::ask::seats::person_keys(dir, &person).await?);
    keys.insert(owner);
    keys.insert(person.clone());
    let (owned, lacks) = owned_nodes_waiting(dir, &person).await?;
    unread.extend(lacks);
    let self_nodes = owned.into_iter().map(|n| n.node).collect();
    Ok(PeerStanding {
        keys,
        self_nodes,
        lacks: unread,
        off_its_own_list,
    })
}

/// The person an owner key acts for (`person_keys` takes the person, its
/// voice, not a device key); the key itself where it is no one's.
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn person_of_owner<D>(dir: &D, owner: &Key) -> Result<Key, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(
        crate::ask::seats::person_of_key(dir, owner, crate::ask::seats::Reader::Everyone)
            .await?
            .unwrap_or_else(|| owner.clone()),
    )
}

/// **Do these two keys stand for the same person?** Each is brought to its
/// person first ([`person_of_owner`]: the person whose live list has the key,
/// else the key itself), then the persons are compared, so the answer is the
/// same where an owner is read as a device key and where it is read as its
/// person. A key that has left a person's list stands for itself alone. Where
/// a list is not complete here the answer is a wait (an error), never a no;
/// where neither key has a list only equal keys are equal.
///
/// # Errors
/// [`AskError`](crate::ask::seats::AskError): a wait on rows not held
/// ([`crate::ask::wait_error::federation_error`] carries it to a host as a
/// wait), or a read failure.
pub(crate) async fn stand_for_one_person<D>(
    dir: &D,
    a: &Key,
    b: &Key,
) -> Result<bool, crate::ask::seats::AskError>
where
    D: FederationDirectory + ?Sized,
{
    let of = |k: &Key| {
        let k = k.clone();
        async move {
            Ok::<Key, crate::ask::seats::AskError>(
                crate::ask::seats::person_of_key(dir, &k, crate::ask::seats::Reader::Everyone)
                    .await?
                    .unwrap_or(k),
            )
        }
    };
    let same = of(a).await? == of(b).await?;
    crate::ask::verdict_log::verdict(
        "same_person",
        None,
        if same { "counts" } else { "no_effect" },
        if same {
            "both keys stand for one person"
        } else {
            "the keys stand for different persons"
        },
        &[],
    );
    Ok(same)
}

/// The nodes of one self: the nodes `person` owns ([`owned_nodes`]). The one
/// reading of "two nodes of one self", for the audience read here and the
/// addressed door (`ask::addressed`).
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn self_nodes_of<D>(dir: &D, person: &Key) -> Result<BTreeSet<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(owned_nodes(dir, person)
        .await?
        .into_iter()
        .map(|n| n.node)
        .collect())
}

/// What the owner reading of one node answers (CC 3.2): its one live owner,
/// none, or the rows it waits on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OwnerRead {
    /// The node's one live owner.
    Owner(Key),
    /// The node has none, or two, or its owner no longer lists it. Everything
    /// about the node was read.
    NoOwner,
    /// A row the reading needs is not held: no answer yet. The ids are rows
    /// about this node.
    Waiting(Vec<RowId>),
}

/// The node's one live owner, as the seat lane reads it over the node's
/// federation (not in-room) owner bindings, in three values
/// ([`OwnerRead`]): the one place that reads it. [`live_owner_of`] is this
/// with a wait taken as no owner.
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn live_owner_read<D>(dir: &D, node: &Key) -> Result<OwnerRead, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(live_owner_bindings(dir, node).await?.0)
}

/// v63.8.0 — [`live_owner_read`] with the live bindings the owner has the node
/// by; none beside any other answer.
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn live_owner_bindings<D>(
    dir: &D,
    node: &Key,
) -> Result<(OwnerRead, Vec<RowId>), AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), node).await?;
    let federation_ids = not_by_room_keys(dir, &ids).await?;
    let reading = match crate::ask::seats::owner_reading(
        dir,
        node,
        &federation_ids,
        crate::ask::seats::Reader::Everyone,
    )
    .await
    {
        Ok(r) => r,
        Err(crate::ask::seats::AskError::Waiting {
            mut lacks,
            not_presentable,
        }) => {
            lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
            return Ok((OwnerRead::Waiting(lacks), Vec::new()));
        }
        Err(e) => return Err(e.into()),
    };
    let Some(owner) = reading.owner else {
        return Ok((OwnerRead::NoOwner, Vec::new()));
    };
    // The crate's `nodes_of` drops a node whose key or owner revoked itself;
    // `Seats::owner` does not: the node receives for its owner only when the
    // owner's nodes still include it (Kernel, 2026-11-30).
    Ok(
        if reading
            .nodes_of
            .get(&owner)
            .is_some_and(|ns| ns.contains(node))
        {
            (OwnerRead::Owner(owner), reading.live)
        } else {
            (OwnerRead::NoOwner, Vec::new())
        },
    )
}

/// The node's one live owner; `None` when it has none, two, or its bindings
/// are not all held here (fail closed: the transport asks again when an
/// identity row lands). A caller that must tell a wait from a no reads
/// [`live_owner_read`].
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn live_owner_of<D>(dir: &D, node: &Key) -> Result<Option<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match live_owner_read(dir, node).await? {
        OwnerRead::Owner(o) => Some(o),
        OwnerRead::NoOwner | OwnerRead::Waiting(_) => None,
    })
}

/// A live owner binding of a node in one room ([`in_room_bindings`]).
pub(crate) struct InRoomBinding {
    /// The binding.
    pub(crate) row: RowId,
    /// The voice it speaks as.
    pub(crate) voice: Key,
    /// The key it is asked by first: the one of the owner's statement, if it has exactly one
    /// ([`in_room_bindings`]), or the first key of the person ([`owners_bindings_in`]).
    pub(crate) key: Option<Key>,
}

/// v63.10.1 — the live bindings by which `node`'s owner has it in the room `group` names, where the
/// owner is a person: the members of an open room are persons, and [`in_room_bindings`] reads the
/// bindings of room keys alone. Whose the node is, is the general reading's answer
/// ([`live_owner_bindings`]): two owners are none, and so is a binding that was taken back. The
/// inner error is the rows that reading waits on.
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn owners_bindings_in<D>(
    dir: &D,
    node: &Key,
    group: &str,
) -> Result<Result<Vec<InRoomBinding>, Vec<RowId>>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let mut here = BTreeSet::new();
    for id in rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), node).await? {
        if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
            if crate::ask::seats::room_of_row(&r).as_deref() == Some(group) {
                here.insert(id);
            }
        }
    }
    if here.is_empty() {
        return Ok(Ok(Vec::new()));
    }
    let (owner, live) = live_owner_bindings(dir, node).await?;
    let owner = match owner {
        OwnerRead::Owner(o) => o,
        OwnerRead::NoOwner => return Ok(Ok(Vec::new())),
        OwnerRead::Waiting(lacks) => return Ok(Err(lacks)),
    };
    let person = person_of_owner(dir, &owner).await?;
    let live = live.into_iter().filter(|id| here.contains(id));
    Ok(Ok(live
        .map(|row| InRoomBinding {
            row,
            voice: person.clone(),
            key: Some(owner.clone()),
        })
        .collect()))
}

/// The concluded in-room owner bindings of `node` in the room `group` names
/// (a binding whose `community_id` / `family_id` is `group`, authored by the
/// room key).
pub(crate) async fn in_room_bindings<D>(
    dir: &D,
    node: &Key,
    group: &str,
) -> Result<Vec<InRoomBinding>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let all = rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), node).await?;
    let mut ids = Vec::new();
    for id in &all {
        if let Loaded::Row(r) = rows::load_row(dir, id).await? {
            let in_this_room = r.payload.as_ref().is_some_and(|p| {
                ["community_id", "family_id"]
                    .iter()
                    .any(|m| p.get_text(m).and_then(|v| v.as_text()) == Some(group))
            });
            if !in_this_room {
                continue;
            }
            // A binding whose own rows are not all held yet is left out, on
            // its own: it counts when they land, and never stops the
            // node's other bindings.
            match crate::ask::seats::row_concluded_in(dir, id, group).await {
                Ok(true) => ids.push(*id),
                Ok(false) => {}
                Err(crate::ask::seats::AskError::Waiting {
                    lacks,
                    not_presentable,
                }) => {
                    let mut lacks = lacks;
                    lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
                    crate::ask::verdict_log::verdict(
                        "in_room",
                        Some(id),
                        "left_out",
                        "a row the binding names is not held yet",
                        &lacks,
                    );
                }
                Err(e) if crate::ask::key_grants::is_storage_failure(&e) => return Err(e.into()),
                Err(_) => crate::ask::verdict_log::verdict(
                    "in_room",
                    Some(id),
                    "left_out",
                    "the row cannot be read",
                    &[],
                ),
            }
        }
    }
    // A binding by a key or voice of the room's wrap set is the room's own;
    // a binding by a key outside it is read only where the room's own give no
    // owner (the key may have left the room: the kernel answers whether its
    // binding stands).
    let this_room = ids;
    let mut candidates: Vec<Vec<RowId>> = Vec::new();
    let mut room_now = None;
    if !this_room.is_empty() {
        let Some(gid) = crate::ask::seats::group_id32(group) else {
            return Ok(Vec::new());
        };
        // What a room cannot answer (not held, rivals, waiting, undecided)
        // gives nothing for THIS room and never stops the rest of the node's
        // standing; only a store failure is passed on.
        let room = match crate::ask::seats::concluded_room(dir, &gid).await {
            Ok(r) => r,
            Err(
                e @ (crate::ask::seats::AskError::Directory(_)
                | crate::ask::seats::AskError::Gather(_)),
            ) => return Err(e.into()),
            Err(_) => return Ok(Vec::new()),
        };
        let mut members = room.wrap_keys();
        members.extend(room.keys_of().keys().cloned());
        let mut kept = Vec::new();
        for id in &this_room {
            if let Loaded::Row(r) = rows::load_row(dir, id).await? {
                let author = r.author.clone().unwrap_or_else(|| r.signer.clone());
                if members.contains(&author) {
                    kept.push(*id);
                }
            }
        }
        if !kept.is_empty() {
            candidates.push(kept.clone());
        }
        if kept.len() != this_room.len() {
            candidates.push(this_room);
        }
        room_now = Some((
            room.keys_of().keys().cloned().collect::<Vec<Key>>(),
            members,
        ));
    }
    // The seat lane reads this room's bindings on their own: the node's
    // general binding and its bindings in other rooms are left out, so they
    // never make a second owner. A binding something ended, re-bound or
    // rivalled in this room is not live; a reading that waits answers nobody
    // yet.
    let mut found = None;
    let Some(gid) = crate::ask::seats::group_id32(group) else {
        return Ok(Vec::new());
    };
    for ids in candidates {
        let left_out: BTreeSet<RowId> = all.iter().filter(|i| !ids.contains(i)).copied().collect();
        let reading =
            match crate::ask::seats::owner_reading_leaving_out(dir, node, &ids, left_out, &gid)
                .await
            {
                Ok(r) => r,
                Err(
                    e @ (crate::ask::seats::AskError::Directory(_)
                    | crate::ask::seats::AskError::Gather(_)),
                ) => return Err(e.into()),
                Err(_) => return Ok(Vec::new()),
            };
        if reading.owner.is_some() {
            found = Some(reading);
            break;
        }
    }
    let Some(reading) = found else {
        return Ok(Vec::new());
    };
    let Some((voices, members)) = room_now else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for id in reading.live {
        if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
            let author = r.author.clone().unwrap_or_else(|| r.signer.clone());
            // The key of the owner's statement (the voice whose `iss` is the
            // author); a binding with none, or two, names no holder.
            let key = crate::present::seat::owner_statement_key(&r).ok();
            if members.contains(&author) {
                out.push(InRoomBinding {
                    row: id,
                    voice: author,
                    key,
                });
                continue;
            }
            // A binding whose author is no longer a key of the room is the
            // voice's that the author speaks for on this row: the kernel's
            // answer, asked of each voice in the room now. Exactly one yes
            // names the voice; none names no one; two name no one; a voice
            // that cannot be told yet makes the room wait.
            let mut yes: Vec<Key> = Vec::new();
            let mut waits: Vec<RowId> = Vec::new();
            for voice in &voices {
                let speaks =
                    crate::ask::authority::speaks_for(dir, &r, &author, voice, &[], Some(group));
                match speaks.await? {
                    crate::ask::authority::Speaks::Yes { party } if party == *voice => {
                        yes.push(voice.clone());
                    }
                    crate::ask::authority::Speaks::Yes { .. }
                    | crate::ask::authority::Speaks::No => {}
                    crate::ask::authority::Speaks::NotYet { waits_on } => waits.push(waits_on),
                }
            }
            if !waits.is_empty() {
                // This binding alone waits: it is left out, and the node's
                // other bindings count.
                crate::ask::verdict_log::verdict(
                    "in_room",
                    Some(&id),
                    "waits",
                    "the key that bound the node has left the room and whose it is cannot be told yet",
                    &waits,
                );
                continue;
            }
            match yes.as_slice() {
                [voice] => {
                    crate::ask::verdict_log::verdict(
                        "in_room",
                        Some(&id),
                        "counts",
                        "the key that bound the node has left the room and speaks for one voice of it on this row",
                        &[],
                    );
                    out.push(InRoomBinding {
                        row: id,
                        voice: voice.clone(),
                        key,
                    });
                }
                [] => crate::ask::verdict_log::verdict(
                    "in_room",
                    Some(&id),
                    "no_effect",
                    "the key that bound the node speaks for no voice of the room on this row",
                    &[],
                ),
                _ => crate::ask::verdict_log::verdict(
                    "in_room",
                    Some(&id),
                    "no_effect",
                    "the key that bound the node speaks for more than one voice of the room",
                    &[],
                ),
            }
        }
    }
    Ok(out)
}

/// **Who may receive**: the room VOICES that own `node` IN-ROOM in the room
/// `group` names (the author of each concluded in-room owner binding of the
/// node): the keys of the room's wrap set the node receives a private room's
/// content for. Any live room key of a voice speaks as that voice, so a node
/// bound by a person's second device is the person's node.
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn room_voices_owning<D>(
    dir: &D,
    node: &Key,
    group: &str,
) -> Result<BTreeSet<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(in_room_bindings(dir, node, group)
        .await?
        .into_iter()
        .map(|b| b.voice)
        .collect())
}

/// **Who holds a copy**: the room KEYS that own `node` IN-ROOM in the room
/// `group` names, each the key that signed the owner's statement of a
/// concluded in-room binding (never the node's own signature on it). A
/// receipt's holder is the key that signed it, so a copy is the node's
/// exactly when the receipt's signer is one of these.
///
/// # Errors
/// [`AudienceError`] for a read failure.
pub(crate) async fn room_keys_holding_for<D>(
    dir: &D,
    node: &Key,
    group: &str,
) -> Result<BTreeSet<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(in_room_bindings(dir, node, group)
        .await?
        .into_iter()
        .filter_map(|b| b.key)
        .collect())
}

/// v62.2.0 (CIRISPersist#1283) — the nodes that the room keys `keys` own
/// IN-ROOM in the room `group` names: the inverse of
/// [`room_keys_holding_for`], which stays the one rule (a node is answered
/// only when `room_keys_holding_for` of it holds one of `keys`). A private
/// room's receipt is signed by a room key; a peer is linked by its node key.
///
/// # Errors
/// [`AudienceError`] for a read failure.
// SLOW(lead): the candidates are found by a scan of the owner bindings held;
// needs an index of in-room bindings by room.
pub(crate) async fn nodes_of_room_keys<D>(
    dir: &D,
    keys: &BTreeSet<Key>,
    group: &str,
) -> Result<BTreeSet<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let mut candidates = BTreeSet::new();
    if keys.is_empty() {
        return Ok(candidates);
    }
    for id in rows::rows_by_family(dir, &family_id(OWNERSHIP_PREFIX)).await? {
        if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
            let in_this_room = r.payload.as_ref().is_some_and(|p| {
                ["community_id", "family_id"]
                    .iter()
                    .any(|m| p.get_text(m).and_then(|v| v.as_text()) == Some(group))
            });
            if in_this_room
                && crate::present::seat::owner_statement_key(&r).is_ok_and(|k| keys.contains(&k))
            {
                candidates.insert(r.sub.clone());
            }
        }
    }
    let mut out = BTreeSet::new();
    for node in candidates {
        if room_keys_holding_for(dir, &node, group)
            .await?
            .iter()
            .any(|k| keys.contains(k))
        {
            out.insert(node);
        }
    }
    Ok(out)
}

/// A node a live owner binding of a person binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedNode {
    /// The node key.
    pub node: Key,
    /// The live owner (the identity or one of its keys).
    pub owner: Key,
    /// The live binding rows (withdrawn ones are absent).
    pub bindings: Vec<RowId>,
}

/// **The nodes `person` owns**: every node an owner binding authored by the
/// person or one of its live keys is about (read by author through the
/// `(family, author, row_id)` index, V303), kept where the seat lane's
/// [`crate::ask::seats::owner_reading`] over the node's bindings (room keys'
/// in-room bindings set aside, [`not_by_room_keys`]) reads one of those keys
/// as its owner with at least one live binding. A node whose bindings are not
/// all held is not listed (a wait is not an answer). Ordered by node. The one
/// reading of "the person's nodes" for `person::person_directory`,
/// `person::contacts_of`, `occurrence_plan::read_facts`, and (through
/// [`self_nodes_of`]) the audience read and the addressed door.
///
/// # Errors
/// [`AudienceError`].
pub async fn owned_nodes<D>(dir: &D, person: &Key) -> Result<Vec<OwnedNode>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(owned_nodes_waiting(dir, person).await?.0)
}

/// [`owned_nodes`] with what it could not read: the nodes of the person whose
/// bindings are not all held are left out of the list (as there), and the
/// rows they wait on are returned beside it, so a caller that needs a wait
/// told from a no has them. One reading: [`owned_nodes`] is this one's list.
///
/// # Errors
/// [`AudienceError`].
pub(crate) async fn owned_nodes_waiting<D>(
    dir: &D,
    person: &Key,
) -> Result<(Vec<OwnedNode>, BTreeSet<RowId>), AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    // v62.5.3 — over the kept state (a pure read; see `seats::gather`).
    rows::held(dir, Box::pin(owned_nodes_read(dir, person))).await
}

async fn owned_nodes_read<D>(
    dir: &D,
    person: &Key,
) -> Result<(Vec<OwnedNode>, BTreeSet<RowId>), AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let family = family_id(OWNERSHIP_PREFIX);
    let mut owners = crate::ask::seats::person_keys(dir, person).await?;
    owners.insert(person.clone());
    // The keys the list had earlier too: a binding a removed device signed is
    // found under its key, and the owner reading below says whether it still
    // stands (a removal that names it, or has it in its past, leaves it).
    owners.extend(
        crate::ask::seats::devices_of(dir, person, true, crate::ask::seats::Reader::Everyone)
            .await?
            .into_iter()
            .map(|d| d.key),
    );
    let mut nodes: BTreeSet<Key> = BTreeSet::new();
    for owner in &owners {
        for id in dir.edition2_rows_authored_in_family(&family, owner).await? {
            match rows::load_row(dir, &id).await? {
                Loaded::Row(r) => {
                    nodes.insert(r.sub.clone());
                }
                // 63.1.0: a binding held in the owner's voice alone (the node
                // has not signed yet) is not presentable, but its node is
                // still one the owner reading must answer for: there it
                // waits on the binding instead of reading as no node.
                Loaded::NotPresentable { .. } => {
                    for st in dir.edition2_voices(&id).await? {
                        if let Ok(v) = rows::decode_statement(&st) {
                            nodes.insert(v.sub.clone());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    let mut waiting: BTreeSet<RowId> = BTreeSet::new();
    for node in nodes {
        let ids = rows::rows_about_in_family(dir, &family, &node).await?;
        let ids = not_by_room_keys(dir, &ids).await?;
        let reading = match crate::ask::seats::owner_reading(
            dir,
            &node,
            &ids,
            crate::ask::seats::Reader::Everyone,
        )
        .await
        {
            Ok(r) => r,
            Err(crate::ask::seats::AskError::Waiting {
                lacks,
                not_presentable,
            }) => {
                waiting.extend(lacks);
                waiting.extend(not_presentable.into_iter().map(|(i, _)| i));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let Some(owner) = reading.owner else { continue };
        if !owners.contains(&owner)
            || reading.live.is_empty()
            || !reading
                .nodes_of
                .get(&owner)
                .is_some_and(|n| n.contains(&node))
        {
            continue;
        }
        out.push(OwnedNode {
            node,
            owner,
            bindings: reading.live,
        });
    }
    Ok((out, waiting))
}

/// **The held owner bindings of `key` outside any room**, with those by a room
/// key apart, for a reading that presents them itself. A reading through
/// [`crate::ask::seats::owner_reading`] needs no call: it sets them aside.
///
/// # Errors
/// Read failures.
pub(crate) async fn bindings_outside_rooms<D>(
    dir: &D,
    key: &str,
) -> Result<(Vec<RowId>, BTreeSet<RowId>), crate::ask::seats::AskError>
where
    D: FederationDirectory + ?Sized,
{
    let all = rows::rows_about_in_family(dir, &family_id(OWNERSHIP_PREFIX), key).await?;
    let kept = outside_rooms(dir, &all).await?;
    let in_rooms = all.into_iter().filter(|i| !kept.contains(i)).collect();
    Ok((kept, in_rooms))
}

/// [`not_by_room_keys`], for the seat lane.
///
/// # Errors
/// Read failures.
pub(crate) async fn outside_rooms<D>(
    dir: &D,
    ids: &[RowId],
) -> Result<Vec<RowId>, crate::ask::seats::AskError>
where
    D: FederationDirectory + ?Sized,
{
    let kept = not_by_room_keys(dir, ids).await;
    kept.map_err(|e| e.of_a_seat("whether a binding is by a room key"))
}

/// The owner bindings among `ids` NOT authored by a room key. A room key's
/// in-room binding of a node (a member's device owning it inside one room) is
/// another axis than the node's owner: counted with the owner's bindings, a
/// node in a private room would read as having two owners, i.e. none.
pub(crate) async fn not_by_room_keys<D>(dir: &D, ids: &[RowId]) -> Result<Vec<RowId>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        // Who wrote the binding: its author where it is presentable; where it
        // is not yet (one voice held of two), the issuer of each held
        // statement. v62.6.1 (CIRISPersist#1327): a half-voiced binding by a
        // room key was kept in, the owner reading waited on it, and the node
        // read as unowned until the node's own voice landed: on agent CI a
        // contact's direct link was retired for a minute while the pair's
        // room formed. v63.4.0: a half-voiced binding by any other key is
        // left out by the owner reading itself (`seats::owner_left_out`).
        let by: Vec<(Key, Option<String>)> = match rows::load_row(dir, id).await? {
            Loaded::Row(r) => {
                let author = r.author.clone().unwrap_or_else(|| r.signer.clone());
                vec![(author, crate::ask::seats::room_of_row(&r))]
            }
            Loaded::NotPresentable { .. } => dir
                .edition2_voices(id)
                .await?
                .iter()
                .filter_map(|st| rows::decode_statement(st).ok())
                .map(|v| {
                    let mut placed = ["community_id", "family_id"].into_iter();
                    let placed = placed.find_map(|m| v.payload.get_text(m)?.as_text());
                    (v.author.unwrap_or(v.iss), placed.map(str::to_owned))
                })
                .collect(),
            // v62.8.0 — no statement of it is proven: no voice, not read.
            Loaded::Unproven { .. } => continue,
            _ => Vec::new(),
        };
        let mut room_key = false;
        for (k, placed) in by {
            room_key |= crate::ask::seats::wrote_as_a_room_key(dir, &k, placed).await?;
        }
        if !room_key {
            out.push(*id);
        }
    }
    Ok(out)
}
