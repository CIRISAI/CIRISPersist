//! v63.7.0 (CC 3.4, "A node's refusal of a peer") -- **the store's side of the
//! Kernel's `refused_peer_gather`**: a reading asks round by round for the few
//! rows it needs, and this answers each question by one index lookup, presents
//! the rows as every seat reading does, and hands them back with the
//! conclusion flags of that same reading. Nothing is decided here.

use super::{
    fam, family_id, find_room, gather, group_id32, law, names_of_room, present_all, present_for,
    room_of_row, rows, stand_in, AskError, GatheredSet, Presented, RoomNames, Seed, P_KEY_RECORD,
    P_KEY_REVOCATION, P_MEMBERSHIP, P_OWNERSHIP, P_ROSTER,
};
use crate::ask::refusal_facts::{RefusalFacts, RoomKeyOf};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::room_content::is_content_family;
use crate::federation::FederationDirectory;
use crate::present::k5::refused_peer::{
    Facts, RefusedPeerRow, RoomKey, Take, ADMISSION, REFUSED_PEER,
};
use crate::present::k5::refused_peer_gather::{
    known, step, Gather, Got, Held, KnownPart, PastAnswer, Question, VOTE_FAMILIES,
};
use crate::present::k5::seat::{Obj, SeatLaw};
use crate::present::kind::registry_pattern;
use crate::present::seat::PersistCut;
use crate::present::{Key, PRow};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;

/// The Kernel's answer for one arriving row.
pub(crate) type Answer = Take<RowId, Key, [u8; 32]>;
/// What the host says of room keys and voices ([`Facts`]).
pub(crate) type HostFacts = Facts<RowId, Key>;
type Asked = Question<RowId, Key>;

/// The rounds one reading may take. A reading of a few rows takes under ten;
/// one that does not end is a fault, never an answer.
const MAX_ROUNDS: usize = 64;

const WHAT_ROUNDS: &str = "the refusal reading did not end";

/// The wire roles of `VOTE_ROLES`, as this store writes them.
const ROLES: [&str; 3] = ["answers", "also:ack", "target"];

/// The arriving row, presented over the held rows it names.
struct Arriving {
    row: PRow,
    /// It could not be presented as what it is (a row it rests on is not
    /// held): it is read as a row of no kind.
    bare: bool,
    /// The rows of its past this node does not hold.
    lacks: BTreeSet<RowId>,
    /// Those of them that are a gap for it: content does not wait for the earlier rows of
    /// its author's series (CC 3.1.3.2), and a row of the series this node took without
    /// its own predecessor leaves no gap for the rows after it either.
    gaps: BTreeSet<RowId>,
}

/// What the host said, as the Kernel reads it: a room by its founding row. A
/// room whose record is not held is left out; a proposal into it waits for the
/// record before any voice is asked for.
///
/// # Errors
/// Directory failures.
pub(crate) async fn host_facts(
    dir: &dyn FederationDirectory,
    said: &RefusalFacts,
) -> Result<HostFacts, AskError> {
    let mut out = HostFacts {
        room_keys: said.room_keys.as_ref().map(|m| {
            m.iter()
                .map(|(k, of)| {
                    let of = match of {
                        RoomKeyOf::Person(p) | RoomKeyOf::Claimed(p) => RoomKey::Person(p.clone()),
                        RoomKeyOf::Unread => RoomKey::Unread,
                    };
                    (k.clone(), of)
                })
                .collect()
        }),
        ..HostFacts::default()
    };
    for (room, voices) in &said.voices {
        let Some(gid) = group_id32(room) else {
            continue;
        };
        match find_room(dir, &gid).await {
            Ok(founding) => {
                out.voices.insert(founding, voices.clone());
            }
            Err(AskError::Directory(e)) => return Err(AskError::Directory(e)),
            Err(_) => {}
        }
    }
    Ok(out)
}

/// **Does the node take this row** (CC 3.4), by the Kernel's gather. `None`:
/// the statement alone is no row to present (one voice of an owner binding, a
/// cosigner's voice of an authored row): the caller judges it otherwise.
///
/// The row counts as concluded: the door proved its voice, and whether a
/// counted row stands is asked of the voices once they are held.
///
/// # Errors
/// Directory failures; a reading that does not end.
pub(crate) fn take<'a>(
    dir: &'a dyn FederationDirectory,
    node: &'a Key,
    row: &'a AdmittedRow,
    facts: &'a HostFacts,
) -> Boxed<'a, Option<Answer>> {
    Box::pin(taken(dir, node, row, facts))
}

/// A reading, its type erased: it is called deep inside the door, and calls
/// itself for the keys the node knows.
type Boxed<'a, T> = Pin<Box<dyn Future<Output = Result<T, AskError>> + Send + 'a>>;

async fn taken(
    dir: &dyn FederationDirectory,
    node: &Key,
    row: &AdmittedRow,
    facts: &HostFacts,
) -> Result<Option<Answer>, AskError> {
    let Ok(raw) = PRow::from_voices(std::slice::from_ref(row), &[None]) else {
        return Ok(None);
    };
    let arriving = Box::pin(arriving_row(dir, raw)).await?;
    let mut store = Answers::new(dir, node, facts, Some(&arriving));
    let got = Box::pin(store.run(|got, row, law, spec| {
        let row = row.expect("the arriving row is given");
        step(node, row, true, facts, got, law, spec, None)
    }))
    .await?;
    Ok(Some(match got {
        End::Done(take) => match (&take, arriving.bare, arriving.lacks.first()) {
            // Not read as what it may be: the row it rests on decides.
            (Take::NotTaken(_), true, Some(x)) => {
                Take::Waits(crate::present::k5::refused_peer::WaitOn::Row(*x))
            }
            _ => take,
        },
        End::Waits(x) => Take::Waits(crate::present::k5::refused_peer::WaitOn::Row(x)),
    }))
}

/// Present `raw`, which is not held, over the held rows it names.
async fn arriving_row(dir: &dyn FederationDirectory, raw: PRow) -> Result<Arriving, AskError> {
    let named: BTreeSet<RowId> = raw.names.iter().copied().collect();
    let past = rows::past(dir, &named).await?;
    let ids: Vec<RowId> = past.iter().copied().collect();
    let held = rows::heads(dir, &ids).await?;
    let lacks: BTreeSet<RowId> = past.into_iter().filter(|i| !held.contains_key(i)).collect();
    let seeds: Vec<RowId> = named
        .iter()
        .filter(|i| held.contains_key(i))
        .copied()
        .collect();
    let (seeds, _) = readable(dir, seeds).await?;
    let (GatheredSet { set, .. }, _) = gather(dir, &seed_of(seeds)).await?;
    let id = raw.id;
    let mut all = set.rows.clone();
    all.insert(id, raw.clone());
    // Which list of a key is meant is asked in the room the row is placed in. Another row that
    // cannot be read makes this one no other row.
    let here = match room_of_row(&raw) {
        Some(room) => names_of_room(dir, room).await?,
        None => RoomNames::default(),
    };
    let (rows, unread) = present_all(&all, law()?, &set.standins, &here)?;
    let presented = rows.into_iter().find(|r| r.id == id);
    let presented = presented.filter(|r| !unread.contains_key(&r.id));
    let bare = presented.is_none();
    let mut gaps = lacks.clone();
    for x in lacks.iter().filter(|x| !named.contains(x)) {
        if named_in_series_alone(dir, x, &held.keys().copied().collect()).await? {
            gaps.remove(x);
        }
    }
    Ok(Arriving {
        row: presented.unwrap_or_else(|| stand_in(&raw)),
        bare,
        lacks,
        gaps,
    })
}

/// Whether every row among `past` that names `x`, which is not held, is content and names
/// it as an earlier row of its author's series and in no other role.
async fn named_in_series_alone(
    dir: &dyn FederationDirectory,
    x: &RowId,
    past: &BTreeSet<RowId>,
) -> Result<bool, AskError> {
    for id in rows::rows_naming(dir, x).await? {
        if !past.contains(&id) {
            continue;
        }
        let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            return Ok(false);
        };
        let dimension = r.payload.as_ref().and_then(crate::present::kind::dimension);
        let series = |role: &str| matches!(role, "prev" | "further_prev");
        if !is_content_family(&r.family, dimension)
            || r.refs.iter().any(|n| n.row == *x && !series(&n.role))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn seed_of(rows: Vec<RowId>) -> Seed {
    Seed {
        rows,
        prune_stalled: true,
        ..Seed::default()
    }
}

/// The rows of `ids` a reading may be given, and beside them those held and
/// proven whose past is not all held, each with its signers. A row not held,
/// not proven or not presentable is in neither: it is absent.
async fn readable(
    dir: &dyn FederationDirectory,
    ids: Vec<RowId>,
) -> Result<(Vec<RowId>, BTreeMap<RowId, BTreeSet<Key>>), AskError> {
    let mut good = Vec::new();
    let mut gaps = BTreeMap::new();
    for id in ids {
        let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let past = rows::past(dir, &BTreeSet::from([id])).await?;
        let all: Vec<RowId> = past.iter().copied().collect();
        if rows::heads(dir, &all).await?.len() == all.len() {
            good.push(id);
        } else {
            gaps.insert(id, r.voices.iter().map(|v| v.key.clone()).collect());
        }
    }
    Ok((good, gaps))
}

/// How a run of rounds ended.
enum End<T> {
    Done(T),
    Waits(RowId),
}

/// What has been asked and answered so far.
struct Answers<'a> {
    dir: &'a dyn FederationDirectory,
    node: &'a Key,
    facts: &'a HostFacts,
    arriving: Option<&'a Arriving>,
    rows: BTreeMap<Asked, BTreeSet<RowId>>,
    gaps: BTreeMap<RowId, BTreeSet<Key>>,
    seen: BTreeSet<RowId>,
    named: BTreeMap<RowId, bool>,
    pasts: BTreeMap<(RowId, RowId), PastAnswer<RowId>>,
    presented: Option<Presented>,
}

/// One part of the keys the node knows; `None` where it waits.
fn known_part<'a>(
    dir: &'a dyn FederationDirectory,
    node: &'a Key,
    facts: &'a HostFacts,
    part: KnownPart<RowId>,
) -> Boxed<'a, Option<BTreeSet<Key>>> {
    Box::pin(async move {
        let mut answers = Answers::new(dir, node, facts, None);
        let end = answers
            .run(|got, _, law, spec| known(&part, node, facts, got, law, spec))
            .await?;
        Ok(match end {
            End::Done(keys) => Some(keys),
            End::Waits(_) => None,
        })
    })
}

impl<'a> Answers<'a> {
    fn new(
        dir: &'a dyn FederationDirectory,
        node: &'a Key,
        facts: &'a HostFacts,
        arriving: Option<&'a Arriving>,
    ) -> Self {
        Self {
            dir,
            node,
            facts,
            arriving,
            rows: BTreeMap::new(),
            gaps: BTreeMap::new(),
            seen: BTreeSet::new(),
            named: BTreeMap::new(),
            pasts: BTreeMap::new(),
            presented: None,
        }
    }

    /// Ask `read` until it answers.
    async fn run<T, F>(&mut self, read: F) -> Result<End<T>, AskError>
    where
        F: Sync
            + for<'r> Fn(
                &Got<'r, PRow>,
                Option<&'r PRow>,
                &SeatLaw,
                &PersistCut<'_>,
            ) -> Gather<T, RowId, Key>,
    {
        for _ in 0..MAX_ROUNDS {
            if self.presented.is_none() {
                let ids: Vec<RowId> = self.seen.iter().copied().collect();
                self.presented = Some(Box::pin(present_for(self.dir, &seed_of(ids))).await?);
            }
            match self.round(&read) {
                Gather::Done(t) => return Ok(End::Done(t)),
                Gather::Waits(x) => return Ok(End::Waits(x)),
                Gather::Ask { questions, pasts } => {
                    for q in questions {
                        self.answer(q).await?;
                    }
                    for p in pasts {
                        self.past(p.row, p.others).await?;
                    }
                }
                _ => break,
            }
        }
        Err(AskError::Undecided { what: WHAT_ROUNDS })
    }

    /// One round over what is answered.
    fn round<T, F>(&self, read: &F) -> Gather<T, RowId, Key>
    where
        F: Sync
            + for<'r> Fn(
                &Got<'r, PRow>,
                Option<&'r PRow>,
                &SeatLaw,
                &PersistCut<'_>,
            ) -> Gather<T, RowId, Key>,
    {
        let presented = self.presented.as_ref().expect("presented before a round");
        let arriving = self.arriving.map(|a| &a.row);
        presented.read(|c, spec| {
            let concluded: BTreeSet<usize> = c.cs().iter().copied().collect();
            let mut got: Got<'_, PRow> = Got::new();
            for (q, ids) in &self.rows {
                let rows = ids
                    .iter()
                    .filter_map(|id| c.g.idx(id))
                    .map(|i| Held {
                        row: c.g.row(i),
                        concluded: concluded.contains(&i),
                    })
                    .filter(|h| is_an_answer(q, h.row))
                    .collect();
                let gaps = ids
                    .iter()
                    .filter_map(|id| self.gaps.get(id).map(|k| (*id, k.clone())))
                    .collect();
                got.give(q.clone(), rows, gaps);
            }
            for (id, yes) in &self.named {
                got.give_named(*id, *yes);
            }
            for ((b, a), answer) in &self.pasts {
                got.give_past(*b, *a, answer.clone());
            }
            read(&got, arriving, presented.law(), spec)
        })
    }

    /// Answer one question by its index lookup.
    async fn answer(&mut self, q: Asked) -> Result<(), AskError> {
        if let Question::IsNamed(id) = &q {
            let yes = Box::pin(self.named_by_known(*id)).await?;
            self.named.insert(*id, yes);
            return Ok(());
        }
        let found = self.lookup(&q).await?;
        let new: Vec<RowId> = found
            .iter()
            .filter(|i| !self.seen.contains(i) && !self.gaps.contains_key(i))
            .copied()
            .collect();
        let (good, gaps) = readable(self.dir, new).await?;
        if !good.is_empty() {
            self.seen.extend(good);
            self.presented = None;
        }
        self.gaps.extend(gaps);
        self.rows.insert(q, found);
        Ok(())
    }

    async fn lookup(&self, q: &Asked) -> Result<BTreeSet<RowId>, AskError> {
        let dir = self.dir;
        let mut out: BTreeSet<RowId> = BTreeSet::new();
        match q {
            Question::Refusals(k) => {
                out.extend(rows::rows_about_in_family(dir, &family_id("config:{scope}"), k).await?);
            }
            Question::Row(id) => {
                out.insert(*id);
            }
            Question::Ends(id) => {
                out.extend(rows::rows_naming_role(dir, id, "target").await?);
            }
            Question::Owners(k) => {
                out.extend(rows::rows_about_in_family(dir, &family_id(P_OWNERSHIP), k).await?);
            }
            // A person's or a voice's list: its changes, and the record that
            // begins it.
            Question::Seats(k) | Question::Roster(Obj::Key(k)) => {
                out.extend(rows::select(dir, &RowSelector::OccurrenceKey(k.clone())).await?);
                out.extend(rows::rows_about_in_family(dir, &family_id(P_KEY_RECORD), k).await?);
            }
            Question::RoomRoster(Obj::Row(g)) | Question::Roster(Obj::Row(g)) => {
                out.extend(rows::select(dir, &RowSelector::RoomRoster(g.0)).await?);
            }
            Question::NamersIn(id) => {
                for role in ROLES {
                    out.extend(rows::rows_naming_role(dir, id, role).await?);
                }
            }
            Question::KeyRows(k) => {
                let records = rows::rows_about_in_family(dir, &family_id(P_KEY_RECORD), k).await?;
                for r in &records {
                    out.extend(rows::select(dir, &RowSelector::TargetedByRecord(*r)).await?);
                }
                out.extend(records);
                out.extend(rows::rows_about_in_family(dir, &family_id(P_KEY_REVOCATION), k).await?);
            }
            Question::Contacts(k) => {
                out.extend(
                    dir.edition2_rows_authored_in_family(&family_id(P_OWNERSHIP), k)
                        .await?,
                );
            }
            _ => {}
        }
        Ok(out)
    }

    /// Is each of `others` in the past of `row`? A held row given to the
    /// reading has its whole past here; the arriving row may lack some.
    async fn past(&mut self, row: RowId, others: Vec<RowId>) -> Result<(), AskError> {
        let arriving = self.arriving.filter(|a| a.row.id == row);
        let seeds: BTreeSet<RowId> = match arriving {
            Some(a) => a.row.names.iter().copied().collect(),
            None => BTreeSet::from([row]),
        };
        let past = rows::past(self.dir, &seeds).await?;
        // What it lacks beside its author's earlier rows first: content does not wait for
        // those (CC 3.1.3.2 "The series"), and the Kernel passes such a gap by.
        let gap = arriving.and_then(|a| {
            let series = a.row.prev_names();
            let beside = a.gaps.iter().find(|x| !series.contains(x));
            beside.or(a.gaps.first())
        });
        for a in others {
            let answer = match gap {
                _ if a != row && past.contains(&a) => PastAnswer::Yes,
                Some(x) => PastAnswer::Waits(*x),
                None => PastAnswer::No,
            };
            self.pasts.insert((row, a), answer);
        }
        Ok(())
    }

    /// Does a held row whose signer the node knows name `id`?
    async fn named_by_known(&self, id: RowId) -> Result<bool, AskError> {
        let namers = rows::rows_naming(self.dir, &id).await?;
        let mut signers: BTreeSet<Key> = BTreeSet::new();
        for n in namers {
            if let rows::Loaded::Row(r) = rows::load_row(self.dir, &n).await? {
                signers.extend(r.voices.iter().map(|v| v.key.clone()));
            }
        }
        if signers.is_empty() {
            return Ok(false);
        }
        let mut parts = vec![KnownPart::Trusted, KnownPart::Person, KnownPart::Contacts];
        parts.extend(self.rooms().await?.into_iter().map(KnownPart::Room));
        for part in parts {
            // A part that waits says nobody: a key it may hold is not known.
            let keys = known_part(self.dir, self.node, self.facts, part).await?;
            if keys.is_some_and(|k| !k.is_disjoint(&signers)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The group ids of the rooms whose records are held.
    async fn rooms(&self) -> Result<BTreeSet<RowId>, AskError> {
        let mut out = BTreeSet::new();
        for id in rows::rows_by_family(self.dir, &family_id(P_ROSTER)).await? {
            if let rows::Loaded::Row(r) = rows::load_row(self.dir, &id).await? {
                out.extend(
                    r.payload
                        .as_ref()
                        .and_then(|p| {
                            crate::federation::edition2::index_reads::room_of(&r.family, p)
                        })
                        .map(RowId),
                );
            }
        }
        Ok(out)
    }
}

/// Whether a row the lookup found is one the question asks for: a lookup is by
/// one column, and a question by what the row is.
fn is_an_answer(q: &Asked, r: &PRow) -> bool {
    match q {
        Question::Refusals(_) => matches!(r.family(), Some(REFUSED_PEER | ADMISSION)),
        Question::Ends(_) => matches!(r.row_type.as_str(), "withdraws" | "recants"),
        Question::Roster(name) => r.roster_name().as_ref() == Some(name),
        Question::Seats(k) => r.seat.to.contains(k) || r.roster_name() == Some(Obj::Key(k.clone())),
        Question::NamersIn(_) => {
            let family = r
                .payload
                .as_ref()
                .and_then(crate::present::kind::dimension)
                .unwrap_or_default();
            VOTE_FAMILIES.iter().any(|v| {
                family == *v
                    || family
                        .strip_prefix(v)
                        .is_some_and(|rest| rest.starts_with(':'))
                    || registry_pattern(&r.family) == *v
            })
        }
        Question::RoomRoster(_) => fam(r, P_ROSTER) || fam(r, P_MEMBERSHIP),
        Question::Contacts(_) => {
            use crate::present::k5::contact_end::ContactRow;
            r.for_key().is_some()
        }
        _ => true,
    }
}
