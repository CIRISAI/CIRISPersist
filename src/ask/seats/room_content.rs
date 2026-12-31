//! v63.7.0 (CC 3.1.3.2, "A room's content after a member's seat ends";
//! CIRISPersist#1381) -- **which held content rows are not in a room's
//! content**, and why. The rule is the Kernel's `content::answers`; this gives
//! it the room's roster versions, the ends of each member's stay and that
//! member's content rows, and hands the answers on.
//!
//! A room in which no stay has ended is not read at all: every row a member
//! signed at a head they sat at is in its content.
//!
//! What is not read yet:
//! - `membership:keeps` rows: the pinned Kernel does not count them, so none is
//!   given to it. A row that only such a row holds good is answered as OUT: a
//!   host must not hide rows by this answer before that is read;
//! - the removal of one device from a person's own list, and a retraction by a
//!   party the row names. Either would take a further row out; without them it
//!   is answered as in.

use super::{
    concluded_room, fam, group_id32, group_text, membership_leaf, person_keys_in, rows, seat,
    seat_families, text_member, AskError, ConcludedRoom, GroupId32, AGENT, NODE, P_MEMBERSHIP,
    P_ROSTER,
};
use crate::ask::key_grants::is_storage_failure;
use crate::federation::edition2::index_reads::{room_of, RowSelector};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::room_content::{is_room_content, ROOM_CONTENT};
use crate::federation::edition2::store::Generation;
use crate::federation::FederationDirectory;
use crate::present::content::{self, ContentCtx};
use crate::present::k5::content::{answers, Answer, Kind, Rule, Seat as Who, SeatAt};
use crate::present::k5::seat::{CommunityKind, Obj};
use crate::present::{Id, Key, PRow};
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

/// Why a held content row is not in its room's content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum WhyOut {
    /// The author did not sit at the roster head the row names.
    NoSeat,
    /// The row was written over the end of the author's stay, or over a roster
    /// version later than it.
    AfterEnd,
    /// The author's stay ended, and no row that ended it holds this one good.
    NotHeldGood,
    /// The author, or a party the row names, took it back.
    Retracted,
}

impl WhyOut {
    /// The stable token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSeat => "no_seat",
            Self::AfterEnd => "after_end",
            Self::NotHeldGood => "not_held_good",
            Self::Retracted => "retracted",
        }
    }
}

/// One held content row that is not in its room's content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutRow {
    /// The row.
    pub row: RowId,
    /// Its author, as the row states it.
    pub author: Key,
    /// Why.
    pub why: WhyOut,
    /// This node came to hold the row only after it held an end of the author's
    /// stay: for a person, "came after they left". This node's own knowledge;
    /// another node may say otherwise. `None` where it cannot tell.
    pub came_after_end: Option<bool>,
}

/// What is not in one room's content.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoomOut {
    /// The rows, by row id.
    pub out: Vec<OutRow>,
    /// Content rows that cannot be told yet, each with a row to fetch. They are
    /// not in `out`: nothing says they are not in the content. v63.10.0 — where the room
    /// itself cannot be told, the one entry names the room by its id ([`rooms_out`]).
    pub undecided: Vec<(RowId, RowId)>,
}

/// One store's answer, and what it rests on: enough to tell whether a change of
/// the store can move it.
#[derive(Debug)]
struct KeptOut {
    at: Generation,
    rooms: BTreeMap<String, RoomOut>,
    /// The members whose stay ended in some room, with every key of theirs.
    ended: BTreeSet<Key>,
    /// Some row waits for one not held, which may be any row.
    waits: bool,
}

/// The answers kept, newest first, one for each store read lately.
static KEPT_OUT: Mutex<Vec<Arc<KeptOut>>> = Mutex::new(Vec::new());
const KEPT_OUT_MAX: usize = 8;

/// **The rows of every room that are not in its content**, by group id. A room
/// where nobody's stay ended, or where every row is in, is not listed.
///
/// The answer is kept until a change of the store could move it: a message by
/// anybody who left no room, or a trace, moves nothing.
///
/// # Errors
/// As [`room_out`].
pub async fn rooms_out<D>(dir: &D) -> Result<BTreeMap<String, RoomOut>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // Read first: a change that lands while the rooms are read is after it.
    let Some(now) = dir.edition2_generation().await? else {
        return Ok(read_all(dir).await?.0);
    };
    let kept: Vec<Arc<KeptOut>> = KEPT_OUT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    for k in &kept {
        if k.at.token == now.token || !moved_since(dir, k).await? {
            if k.at.token != now.token {
                keep(
                    KeptOut {
                        at: now,
                        rooms: k.rooms.clone(),
                        ended: k.ended.clone(),
                        waits: k.waits,
                    },
                    Some(k.at.token),
                );
            }
            return Ok(k.rooms.clone());
        }
    }
    let (rooms, ended) = read_all(dir).await?;
    let waits = rooms.values().any(|r| !r.undecided.is_empty());
    keep(
        KeptOut {
            at: now,
            rooms: rooms.clone(),
            ended,
            waits,
        },
        None,
    );
    Ok(rooms)
}

fn keep(k: KeptOut, instead_of: Option<[u8; 16]>) {
    let mut all = KEPT_OUT.lock().unwrap_or_else(PoisonError::into_inner);
    all.retain(|o| o.at.token != k.at.token && Some(o.at.token) != instead_of);
    all.insert(0, Arc::new(k));
    all.truncate(KEPT_OUT_MAX);
}

/// Could anything that changed since `k` move its answer? Yes where a changed
/// row
/// - is gone (an erased one has no head left to read);
/// - is of a family a seat is read from (`seat_families`);
/// - is by a member whose stay ended in some room, or signed by a key of theirs;
/// - is named by a held row, whose past it may complete.
///
/// Every other row (a trace, a consent, a message by anybody who left no room)
/// says nothing of who sat where or of what an end holds good. A store that
/// cannot name its changes, or is another one, says yes.
async fn moved_since<D>(dir: &D, k: &KeptOut) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if k.waits {
        return Ok(true);
    }
    let Some((_, changed)) = dir.edition2_changed_since(&k.at).await? else {
        return Ok(true);
    };
    let seats = seat_families();
    let heads = rows::heads(dir, &changed).await?;
    for id in &changed {
        let Some(h) = heads.get(id) else {
            return Ok(true);
        };
        let theirs =
            h.author.as_ref().is_some_and(|a| k.ended.contains(a)) || !h.keys.is_disjoint(&k.ended);
        if theirs || seats.contains(&h.family) || !rows::rows_naming(dir, id).await?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Every room read, and the members whose stay ended in one, with their keys.
async fn read_all<D>(dir: &D) -> Result<(BTreeMap<String, RoomOut>, BTreeSet<Key>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut rooms: BTreeSet<GroupId32> = BTreeSet::new();
    for id in rows::rows_by_family(dir, &family_id(P_MEMBERSHIP)).await? {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? {
            if is_end(&r) {
                rooms.extend(r.payload.as_ref().and_then(|p| room_of(&r.family, p)));
            }
        }
    }
    let mut all = BTreeMap::new();
    let mut ended = BTreeSet::new();
    for g in rooms {
        let room = group_text(&g);
        let (one, who) = match read_room(dir, &room).await {
            Ok(o) => o,
            // A room whose own record is not held has no content to read here.
            Err(AskError::NoRoom) => continue,
            Err(e) if is_storage_failure(&e) => return Err(e),
            // One that cannot be told says so by itself; the others are told.
            Err(e) => {
                let of = RowId(g);
                let undecided = vec![(of, crate::ask::authority::waits_on(e, of)?)];
                let out = Vec::new();
                (RoomOut { out, undecided }, BTreeSet::new())
            }
        };
        ended.extend(who);
        if one != RoomOut::default() {
            all.insert(room, one);
        }
    }
    Ok((all, ended))
}

/// **The held content rows of `room` that are not in its content.** Empty where
/// no stay in it has ended.
///
/// # Errors
/// [`AskError::NoRoom`] for no group id, or a room not held; as
/// [`concluded_room`].
pub async fn room_out<D>(dir: &D, room: &str) -> Result<RoomOut, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(read_room(dir, room).await?.0)
}

async fn read_room<D>(dir: &D, room: &str) -> Result<(RoomOut, BTreeSet<Key>), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let gid = group_id32(room).ok_or(AskError::NoRoom)?;
    let mut out = RoomOut::default();
    let mut held_end = false;
    for id in rows::select(dir, &RowSelector::RoomRoster(gid)).await? {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? {
            held_end |= is_end(&r);
        }
    }
    if !held_end {
        return Ok((out, BTreeSet::new()));
    }
    let cr = concluded_room(dir, &gid).await?;
    // The ends that concluded, by the member whose stay each ended.
    let mut ended: BTreeMap<Key, Vec<RowId>> = BTreeMap::new();
    cr.presented().read(|c, _| {
        for r in cr.presented().rows() {
            let member = text_member(r, "member").unwrap_or_else(|| r.sub.clone());
            if is_end(r) && c.concluded_id(&r.id) {
                ended.entry(member).or_default().push(r.id);
            }
        }
    });
    let versions = versions(&cr);
    let mut who: BTreeSet<Key> = BTreeSet::new();
    for (member, ends) in &ended {
        // Whoever has left can still sign what they like of their own key: where their list
        // cannot be told, what they wrote is read by the key that was seated.
        let mut keys = match person_keys_in(dir, member, Some(&group_text(&gid))).await {
            Ok(keys) => keys,
            Err(e) if is_storage_failure(&e) => return Err(e),
            Err(_) => BTreeSet::new(),
        };
        keys.insert(member.clone());
        one_member(dir, &cr, &gid, member, &mut keys, ends, &versions, &mut out).await?;
        who.extend(keys);
    }
    out.out.sort_by_key(|o| o.row);
    out.out.dedup_by_key(|o| o.row);
    out.undecided.sort_unstable();
    out.undecided.dedup();
    Ok((out, who))
}

/// A removal, or a resignation.
fn is_end(r: &PRow) -> bool {
    fam(r, P_MEMBERSHIP)
        && match membership_leaf(r).as_deref() {
            Some("removal") => r.author.is_none(),
            Some("resignation") => true,
            _ => false,
        }
}

/// One concluded version of a room's roster.
struct Version {
    /// The keys on it.
    on: BTreeSet<Key>,
    /// The versions it was made over.
    over: Vec<Id>,
    /// The ends of anybody's stay in its past.
    ends: BTreeSet<RowId>,
}

/// Every concluded version of the room's roster.
fn versions(cr: &ConcludedRoom) -> BTreeMap<RowId, Version> {
    let obj = Obj::Row(cr.room());
    let mut scopes = vec!["member", AGENT];
    if cr.kind() == Some(CommunityKind::Infrastructure) {
        scopes.push(NODE);
    }
    cr.ask(|c, spec, law| {
        let held: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
        let past = |a: &RowId, b: &RowId| match (c.g.idx(a), c.g.idx(b)) {
            (Some(a), Some(b)) => c.g.in_past(a, b),
            _ => false,
        };
        held.iter()
            .filter(|r| {
                fam(r, P_ROSTER)
                    || (fam(r, P_MEMBERSHIP)
                        && r.author.is_none()
                        && matches!(
                            membership_leaf(r).as_deref(),
                            Some("widening") | Some("removal")
                        ))
            })
            .map(|r| {
                // The roster AT the version: over its own past alone. A later
                // resignation is no version and would be read into this one.
                let own: Vec<&PRow> = held
                    .iter()
                    .copied()
                    .filter(|x| x.id == r.id || past(&x.id, &r.id))
                    .collect();
                let at = seat::members_in_scopes(&own, &past, law, spec, &obj, &[r.id], &scopes);
                let v = Version {
                    on: at.into_iter().flatten().collect(),
                    over: r.seat.head.clone(),
                    ends: own
                        .iter()
                        .filter(|x| x.id != r.id && is_end(x))
                        .map(|x| x.id)
                        .collect(),
                };
                (r.id, v)
            })
            .collect()
    })
}

/// The past of the rows given, from what each names. A gap that lies only
/// behind a content row's predecessors is none: it does not wait for them
/// (CC 3.1.3.2, "The series").
struct Pasts {
    names: BTreeMap<RowId, Vec<RowId>>,
    past: BTreeMap<RowId, (BTreeSet<RowId>, Option<RowId>)>,
}

impl Pasts {
    /// Read the pasts of `given`, kept to the rows of `acts` in them.
    async fn read<D>(dir: &D, given: &[&PRow], acts: &BTreeSet<RowId>) -> Result<Self, AskError>
    where
        D: FederationDirectory + ?Sized,
    {
        let ids: BTreeSet<RowId> = given.iter().map(|r| r.id).collect();
        let all: Vec<RowId> = rows::past(dir, &ids).await?.into_iter().collect();
        let mut names: BTreeMap<RowId, Vec<RowId>> = BTreeMap::new();
        for (id, h) in rows::heads(dir, &all).await? {
            names.insert(id, h.names.iter().copied().collect());
        }
        let soft: BTreeMap<RowId, BTreeSet<RowId>> = given
            .iter()
            .map(|r| {
                let prev = r
                    .refs
                    .iter()
                    .filter(|n| matches!(n.role.as_str(), "prev" | "further_prev"))
                    .map(|n| n.row)
                    .collect();
                (r.id, prev)
            })
            .collect();
        let mut me = Self {
            names,
            past: BTreeMap::new(),
        };
        for id in ids {
            me.walk(id, acts, &soft);
        }
        Ok(me)
    }

    /// The acts behind `top`, and the first row its past lacks: from the leaves
    /// up, without recursion (a series may be thousands of rows long).
    fn walk(
        &mut self,
        top: RowId,
        acts: &BTreeSet<RowId>,
        soft: &BTreeMap<RowId, BTreeSet<RowId>>,
    ) {
        let mut todo = vec![(top, false)];
        let mut open: BTreeSet<RowId> = BTreeSet::new();
        while let Some((id, below_done)) = todo.pop() {
            if self.past.contains_key(&id) {
                continue;
            }
            let Some(named) = self.names.get(&id).cloned() else {
                self.past.insert(id, (BTreeSet::new(), Some(id)));
                continue;
            };
            if !below_done {
                // A cycle of names ends where it is met again.
                if open.insert(id) {
                    todo.push((id, true));
                    todo.extend(named.into_iter().map(|n| (n, false)));
                }
                continue;
            }
            let mut behind = BTreeSet::new();
            let mut lacks: Option<RowId> = None;
            for n in named {
                if acts.contains(&n) {
                    behind.insert(n);
                }
                if let Some((b, l)) = self.past.get(&n) {
                    behind.extend(b.iter().copied());
                    if !soft.get(&id).is_some_and(|s| s.contains(&n)) {
                        lacks = lacks.or(*l);
                    }
                }
            }
            self.past.insert(id, (behind, lacks));
        }
    }

    fn in_past(&self, a: &RowId, b: &RowId) -> Result<bool, RowId> {
        match self.past.get(b) {
            Some((behind, _)) if behind.contains(a) => Ok(true),
            Some((_, Some(lacks))) => Err(*lacks),
            Some((_, None)) => Ok(false),
            None => Err(*b),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn one_member<D>(
    dir: &D,
    cr: &ConcludedRoom,
    gid: &GroupId32,
    member: &Key,
    keys: &mut BTreeSet<Key>,
    ends: &[RowId],
    versions: &BTreeMap<RowId, Version>,
    out: &mut RoomOut,
) -> Result<(), AskError>
where
    D: FederationDirectory + ?Sized,
{
    // The member's content rows in the room, and their retractions of them.
    let here = |r: &PRow| {
        ["community_id", "family_id"]
            .iter()
            .find_map(|m| text_member(r, m))
            .and_then(|g| group_id32(&g))
            == Some(*gid)
    };
    let mut mine: Vec<PRow> = Vec::new();
    for (prefix, _) in ROOM_CONTENT {
        for id in dir
            .edition2_rows_authored_in_family(&family_id(prefix), member)
            .await?
        {
            if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? {
                if here(&r) {
                    // Any key of the member signs; the author is proven by the
                    // door, so a signer of one of these rows is one.
                    keys.insert(r.signer.clone());
                    mine.push(*r);
                }
            }
        }
    }
    let content_ids: BTreeSet<RowId> = mine
        .iter()
        .filter(|r| {
            is_room_content(
                &r.family,
                text_member(r, "dimension").as_deref(),
                &text_member(r, "cohort_scope").unwrap_or_default(),
            )
        })
        .map(|r| r.id)
        .collect();
    if content_ids.is_empty() {
        return Ok(());
    }
    let presented: BTreeMap<RowId, &PRow> =
        cr.presented().rows().iter().map(|r| (r.id, r)).collect();
    let ends: BTreeSet<RowId> = ends.iter().copied().collect();
    let acts: BTreeSet<RowId> = versions.keys().chain(ends.iter()).copied().collect();
    let founding = cr.room();
    let nobody = BTreeSet::new();
    let derived = |r: &PRow, seat: SeatAt| -> Option<PRow> {
        let ctx = ContentCtx {
            is_content: &is_room_content,
            room_of_group: &|g| (group_id32(g) == Some(*gid)).then_some(founding),
            room_of_head: &|_| Some(founding),
            is_content_row: &|id| content_ids.contains(id),
            seat_subject_of: &|_| None,
            member: keys,
            reader: &nobody,
            seat,
            concludes: false,
            one_key_of_member: false,
        };
        let mut r = r.clone();
        content::derive(&mut r, &ctx).ok()?;
        Some(r)
    };
    let mut given: Vec<PRow> = Vec::new();
    for id in &acts {
        let Some(r) = presented.get(id) else { continue };
        let on = |v: &Version| v.on.iter().any(|k| keys.contains(k));
        // A version seats the member as before where one it was made over does
        // and no end of theirs came between: else a new stay begins here.
        let as_before = |v: &Version| {
            v.over.iter().filter_map(|o| versions.get(o)).any(|o| {
                on(o)
                    && v.ends
                        .iter()
                        .filter(|e| ends.contains(e))
                        .all(|e| o.ends.contains(e))
            })
        };
        let at = match versions.get(id) {
            Some(v) if !on(v) => SeatAt::Out,
            Some(v) if !as_before(v) => SeatAt::Admits,
            _ => SeatAt::Sits,
        };
        given.extend(derived(r, at));
    }
    given.extend(mine.iter().filter_map(|r| derived(r, SeatAt::Sits)));
    let refs: Vec<&PRow> = given.iter().collect();
    let pasts = Pasts::read(dir, &refs, &acts).await?;
    let past = |a: &Id, b: &Id| pasts.in_past(a, b);
    // Who signs a counted row here: the rows given are concluded ones.
    let counted: BTreeSet<&Key> = given
        .iter()
        .filter(|r| r.author.is_none() && matches!(r.content.kind, Kind::End | Kind::Head))
        .map(|r| &r.signer)
        .collect();
    let who = Who {
        member: &|k: &Key| keys.contains(k),
        counted: &|k: &Key| counted.contains(k),
    };
    let first = |r: &PRow| r.voices.iter().filter_map(|v| v.first_held_us).min();
    // The first end this node held.
    let ended_at = ends
        .iter()
        .filter_map(|e| presented.get(e))
        .map(|r| first(r))
        .min()
        .flatten();
    let by: BTreeMap<RowId, &PRow> = mine.iter().map(|r| (r.id, r)).collect();
    for (id, answer) in answers(&refs, &who, &past) {
        if !content_ids.contains(&id) {
            continue;
        }
        let judged = match answer {
            Answer::Judged(j) if j.in_force => continue,
            Answer::Judged(j) => j,
            Answer::Undecided(lacks) => {
                out.undecided.push((id, lacks));
                continue;
            }
        };
        let why = match judged.rule {
            Rule::NoSeat => WhyOut::NoSeat,
            Rule::NamesEnd | Rule::LaterHead => WhyOut::AfterEnd,
            Rule::Retracted => WhyOut::Retracted,
            Rule::Forward => WhyOut::NotHeldGood,
            // In the content by its rule; never with `in_force` false.
            Rule::NoEnd | Rule::HeldGood | Rule::KeyRemoved => continue,
        };
        let held = by.get(&id).and_then(|r| first(r));
        out.out.push(OutRow {
            row: id,
            author: member.clone(),
            why,
            came_after_end: held.zip(ended_at).map(|(h, e)| h > e),
        });
    }
    Ok(())
}
