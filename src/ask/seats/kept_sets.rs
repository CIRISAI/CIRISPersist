//! v63.9.0 — **a seat reading is kept until a row comes that can change it.**
//!
//! What a seat reading gathers and presents ([`super::present_for`]) is a function of the
//! rows held and of its question. It was made anew each time, and a store that takes in one
//! message is asked some sixty: whose key each peer is, that person's keys and devices, the
//! owner of each of their nodes, who sits in each room. A device that came back after some
//! days spent minutes on nothing else.
//!
//! While a reading is made, everything it asks the store for is noted
//! ([`crate::ask::touches::Reads`]), and a change ends the readings that asked for something
//! it can answer ([`crate::ask::touches::Change::touches`]); every other one is given out as it
//! was. Where a change cannot be told of (a row erased, very many rows at once), every kept
//! reading ends. A reading that asked in a way the notes do not cover is good for the state of
//! the store it was made at. One that met a statement nothing proves yet, or asked whether a
//! row was erased, is not kept: both can change beside the rows.
//!
//! Nothing here decides anything. In a test build with `CIRIS_PERSIST_CHECK_KEPT_SETS` set,
//! every kept reading that is given out is made again and compared.

use super::{AskError, GroupId32, Presented, Seed};
use crate::ask::rows::{self, Asked};
use crate::ask::touches::{Change, Reads};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::Generation;
use crate::federation::FederationDirectory;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Debug;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The most one shelf holds, in presented rows. A room of a few people is some fifty. Each
/// reading counts one more, for one that found nothing is held as well, and so does what it
/// asked for ([`ASKED_TO_A_ROW`]).
const ROWS_MAX: usize = 8_192;

/// So many notes of what was asked take the room of one presented row.
const ASKED_TO_A_ROW: usize = 32;

/// The most the changes remembered for the readings still being made hold together
/// ([`Change::len`]).
const CHANGES_MAX: usize = 32_768;

/// What a shelf holds.
pub(super) trait Keep: Clone + Debug + Send + Sync {
    /// The presented rows in it.
    fn rows(&self) -> usize;
    /// Whether `other` says the same.
    fn same(&self, other: &Self) -> bool;
}

impl Keep for Presented {
    fn rows(&self) -> usize {
        self.rows.len() + self.stalled.len()
    }

    fn same(&self, other: &Self) -> bool {
        let of = |p: &Self| {
            let whole = format!("{:?} {:?}", p.rows, p.stalled);
            format!("{whole} {:?} {:?}", p.unread, p.leaving)
        };
        self.over == other.over
            && self.geographic_held == other.geographic_held
            && of(self) == of(other)
    }
}

impl Keep for RowId {
    fn rows(&self) -> usize {
        0
    }

    fn same(&self, other: &Self) -> bool {
        self == other
    }
}

/// The seat readings kept for one store, carried from each of its states to the next.
#[derive(Debug, Default)]
pub(crate) struct KeptSets {
    /// What each question gathered and presented.
    pub(super) sets: Shelf<Seed, Presented>,
    /// The founding row of each group id asked for.
    pub(super) rooms: Shelf<GroupId32, RowId>,
    /// The state of the store these were last carried to.
    tip: Mutex<Option<Generation>>,
}

impl KeptSets {
    /// These, carried from the state `from` to `to`; `None` where they went on from there to
    /// another state already. Two copies of one store, opened in one process, share a state
    /// until each takes in a row of its own, and what is read of one is nothing of the other.
    pub(crate) fn carried(self: &Arc<Self>, from: Generation, to: Generation) -> Option<Arc<Self>> {
        let mut tip = self.tip.lock().unwrap_or_else(PoisonError::into_inner);
        if tip.is_some_and(|t| t != from) {
            return None;
        }
        *tip = Some(to);
        Some(self.clone())
    }

    /// The store's count of changes is `at` now, by `change`; `None`: it cannot be told which
    /// readings that touches.
    pub(crate) fn changed(&self, at: u64, change: Option<Change>) {
        let change = change.map(Arc::new);
        self.sets.changed(at, change.as_ref());
        self.rooms.changed(at, change.as_ref());
    }

    /// Nothing is kept, so a change has nothing to spare.
    pub(crate) fn is_empty(&self) -> bool {
        self.sets.held().ones.is_empty() && self.rooms.held().ones.is_empty()
    }
}

/// One kept reading.
#[derive(Debug)]
struct One<V> {
    value: V,
    /// What it asked for.
    reads: Arc<Reads>,
    /// The one state of the store it is good for, where it is good for one only.
    only_at: Option<u64>,
    /// The state it was made at. It says nothing of an earlier one.
    made_at: u64,
    /// What it counts for ([`ROWS_MAX`]).
    weight: usize,
    used: u64,
}

#[derive(Debug)]
struct Held<K, V> {
    ones: HashMap<Arc<K>, One<V>>,
    /// The use of each, the last used last.
    order: BTreeMap<u64, Arc<K>>,
    tick: u64,
    rows: usize,
    /// A reading begun before this count of changes is not taken in any more.
    floor: u64,
    /// The changes since, each with the count it was learned at, the last learned last: a
    /// reading begun before one may have seen the rows as they were.
    changes: VecDeque<(u64, Arc<Change>)>,
    /// What those hold.
    noted: usize,
}

impl<K, V> Default for Held<K, V> {
    fn default() -> Self {
        Held {
            ones: HashMap::new(),
            order: BTreeMap::new(),
            tick: 0,
            rows: 0,
            floor: 0,
            changes: VecDeque::new(),
            noted: 0,
        }
    }
}

impl<K: Eq + Hash, V: Keep> Held<K, V> {
    fn take(&mut self, key: &K) {
        if let Some(o) = self.ones.remove(key) {
            self.order.remove(&o.used);
            self.rows -= o.weight;
        }
    }
}

/// The readings of one kind, the least recently used let go first.
#[derive(Debug)]
pub(super) struct Shelf<K, V>(Mutex<Held<K, V>>);

impl<K, V> Default for Shelf<K, V> {
    fn default() -> Self {
        Shelf(Mutex::default())
    }
}

impl<K: Eq + Hash, V: Keep> Shelf<K, V> {
    fn held(&self) -> MutexGuard<'_, Held<K, V>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The reading of `key` that is good at `at`, with what it had read.
    fn get(&self, key: &K, at: u64) -> Option<(V, Arc<Reads>)> {
        let mut h = self.held();
        let h = &mut *h;
        let (key, _) = h.ones.get_key_value(key)?;
        let key = key.clone();
        let o = h.ones.get_mut(&key)?;
        if o.made_at > at || o.only_at.is_some_and(|only| only != at) {
            return None;
        }
        h.tick += 1;
        h.order.remove(&o.used);
        o.used = h.tick;
        h.order.insert(h.tick, key);
        Some((o.value.clone(), o.reads.clone()))
    }

    /// Keep `value`, read over the store as it was at `at` or later.
    fn put(&self, key: K, value: V, reads: Reads, at: u64) {
        let weight = 1 + value.rows() + reads.len() / ASKED_TO_A_ROW;
        if reads.unsettled || reads.facts || weight > ROWS_MAX / 4 {
            return;
        }
        let mut h = self.held();
        let missed = |(learned, c): &(u64, Arc<Change>)| *learned > at && c.touches(&reads);
        if at < h.floor || h.changes.iter().any(missed) {
            return;
        }
        h.take(&key);
        h.tick += 1;
        h.rows += weight;
        let (key, used) = (Arc::new(key), h.tick);
        h.order.insert(used, key.clone());
        h.ones.insert(
            key,
            One {
                value,
                only_at: reads.wide.then_some(at),
                reads: Arc::new(reads),
                made_at: at,
                weight,
                used,
            },
        );
        while h.rows > ROWS_MAX {
            let Some((_, oldest)) = h.order.first_key_value() else {
                break;
            };
            let oldest = oldest.clone();
            h.take(&oldest);
        }
    }

    fn changed(&self, at: u64, change: Option<&Arc<Change>>) {
        let mut h = self.held();
        let Some(change) = change else {
            *h = Held {
                floor: h.floor.max(at),
                ..Held::default()
            };
            return;
        };
        h.noted += change.len();
        h.changes.push_back((at, change.clone()));
        while h.noted > CHANGES_MAX {
            let Some((learned, oldest)) = h.changes.pop_front() else {
                break;
            };
            h.noted -= oldest.len();
            h.floor = h.floor.max(learned);
        }
        let over = |o: &One<V>| o.only_at.is_some_and(|only| only < at) || change.touches(&o.reads);
        let gone: Vec<Arc<K>> = h
            .ones
            .iter()
            .filter(|(_, o)| over(o))
            .map(|(k, _)| k.clone())
            .collect();
        for k in gone {
            h.take(&k);
        }
    }
}

/// The answer to `key`: the kept one, else `ask`'s, then kept. Asked under a read door's
/// kept state ([`rows::held`]); without one nothing is kept. Neither is anything while the
/// verdict log is on, which says what each reading left out and why.
pub(super) async fn answer<'a, D, K, V>(
    dir: &'a D,
    shelf: fn(&KeptSets) -> &Shelf<K, V>,
    key: K,
    ask: impl Fn() -> Asked<'a, V, AskError> + Send,
) -> Result<V, AskError>
where
    D: FederationDirectory + ?Sized,
    K: Eq + Hash + Debug + Send + Sync,
    V: Keep,
{
    let Some((kept, at)) = rows::kept_sets_here() else {
        return ask().await;
    };
    if crate::ask::verdict_log::enabled() || crate::ask::voice_gate::as_stored() {
        return ask().await;
    }
    if let Some((v, reads)) = shelf(&kept).get(&key, at) {
        crate::ask::counters::bump(&crate::ask::counters::SEAT_SETS_SHARED);
        rows::note(|n| n.add(&reads));
        #[cfg(any(test, feature = "test-anchor"))]
        rows::apart(|| check(dir, at, &key, &v, ask())).await;
        return Ok(v);
    }
    // `dir` is read by the check alone.
    let _ = dir;
    let (v, reads) = rows::noting(ask()).await;
    let v = v?;
    shelf(&kept).put(key, v.clone(), reads, at);
    Ok(v)
}

/// The check of a kept reading: `fresh`, made now, says the same. Not asked where the store
/// has moved on since the reader began.
#[cfg(any(test, feature = "test-anchor"))]
async fn check<D, K, V>(dir: &D, at: u64, key: &K, kept: &V, fresh: Asked<'_, V, AskError>)
where
    D: FederationDirectory + ?Sized,
    K: Debug + Sync,
    V: Keep,
{
    static ON: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var_os("CIRIS_PERSIST_CHECK_KEPT_SETS").is_some());
    if !*ON {
        return;
    }
    let fresh = fresh.await;
    let now = dir.edition2_generation().await.ok().flatten();
    if now.is_none_or(|g| g.seq != at) {
        return;
    }
    assert!(
        matches!(&fresh, Ok(f) if f.same(kept)),
        "a kept seat reading is not what the store gives now\n{key:?}\nkept: {kept:?}\nnow: {fresh:?}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> RowId {
        RowId([n; 32])
    }

    fn reads(ids: &[u8]) -> Reads {
        Reads {
            ids: ids.iter().map(|n| id(*n)).collect(),
            ..Reads::default()
        }
    }

    /// The change of these rows.
    fn of(ids: &[u8]) -> Option<Arc<Change>> {
        Some(Arc::new(Change {
            ids: ids.iter().map(|n| id(*n)).collect(),
            ..Change::default()
        }))
    }

    /// A reading is given out until a row it asked for changes, or one nothing can be told of.
    #[test]
    fn a_reading_is_kept_until_a_row_it_asked_for_changes() {
        let s: Shelf<u8, RowId> = Shelf::default();
        s.put(1, id(0xa), reads(&[1, 2]), 5);
        s.put(2, id(0xb), reads(&[3]), 5);
        s.changed(6, of(&[9]).as_ref());
        assert_eq!(s.get(&1, 6).map(|x| x.0), Some(id(0xa)));
        s.changed(7, of(&[2]).as_ref());
        assert!(s.get(&1, 7).is_none(), "it asked for 2");
        assert_eq!(s.get(&2, 7).map(|x| x.0), Some(id(0xb)));
        s.changed(8, None);
        assert!(s.get(&2, 8).is_none(), "a change that ends them all");
        assert_eq!(s.held().rows, 0);
    }

    /// A reading begun before a change is not taken in after it where the change can have
    /// passed it by.
    #[test]
    fn a_reading_begun_before_a_change_is_not_taken_in_after_it() {
        let s: Shelf<u8, RowId> = Shelf::default();
        s.changed(6, of(&[2]).as_ref());
        s.put(1, id(0xa), reads(&[1, 2]), 5);
        assert!(s.get(&1, 6).is_none(), "2 changed since it began");
        s.put(1, id(0xa), reads(&[1]), 5);
        assert!(s.get(&1, 6).is_some(), "2 is none of its rows");
        s.put(2, id(0xb), reads(&[2]), 6);
        assert!(s.get(&2, 6).is_some(), "it began at the change");
        s.changed(7, None);
        s.put(3, id(0xc), reads(&[1]), 6);
        assert!(s.get(&3, 7).is_none(), "everything ended since it began");
        s.put(3, id(0xc), reads(&[1]), 7);
        assert!(s.get(&3, 7).is_some());
        // A late word of an earlier change does not lower the count.
        s.changed(9, of(&[1]).as_ref());
        s.changed(8, of(&[1]).as_ref());
        s.put(4, id(0xd), reads(&[1]), 8);
        assert!(s.get(&4, 9).is_none());
        // Changes forgotten: a reading begun before the last of those is not taken in.
        let many: Change = Change {
            behind: (0..=CHANGES_MAX)
                .map(|n| RowId(std::array::from_fn(|i| (n >> (8 * (i % 4))) as u8)))
                .collect(),
            ..Change::default()
        };
        s.changed(12, Some(&Arc::new(many)));
        s.put(5, id(0xe), reads(&[7]), 11);
        assert!(s.get(&5, 12).is_none());
        s.put(5, id(0xe), reads(&[7]), 12);
        assert!(s.get(&5, 12).is_some());
    }

    /// One that used another selector is good for one state; one that met an unproven
    /// statement for none, and one that read a fact beside the rows for none.
    #[test]
    fn what_a_reading_used_says_how_long_it_is_kept() {
        let s: Shelf<u8, RowId> = Shelf::default();
        s.put(
            1,
            id(0xa),
            Reads {
                wide: true,
                ..Reads::default()
            },
            5,
        );
        assert!(s.get(&1, 5).is_some_and(|(_, r)| r.wide));
        assert!(s.get(&1, 6).is_none(), "another state");
        s.changed(6, of(&[9]).as_ref());
        assert!(s.get(&1, 5).is_none(), "and let go with the next change");
        let unsettled = Reads {
            unsettled: true,
            ..Reads::default()
        };
        s.put(2, id(0xb), unsettled, 6);
        assert!(s.get(&2, 6).is_none());
        let fact = Reads {
            facts: true,
            ..reads(&[1])
        };
        s.put(3, id(0xc), fact, 6);
        assert!(s.get(&3, 6).is_none(), "no change tells of a fact");
    }

    /// Whether a blob is held, and what chunks a manifest names, are facts beside the rows: a
    /// reading that asked is not kept, not even for the state it was made in.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_reading_that_looked_at_a_blob_is_not_kept() {
        use crate::ask::rows::noting;
        use crate::federation::BlobStorage as _;
        let dir = crate::store::SqliteBackend::open_in_memory().await.unwrap();
        crate::store::Backend::run_migrations(&dir).await.unwrap();
        let (held, looked) = noting(dir.holds_blob(&[1; 32])).await;
        assert!(!held.unwrap());
        let (list, read) = noting(dir.chunk_manifest(&[1; 32])).await;
        assert!(list.unwrap().is_none());
        for (what, noted) in [("holds_blob", looked), ("chunk_manifest", read)] {
            let s: Shelf<u8, RowId> = Shelf::default();
            s.put(1, id(0xa), noted, 5);
            assert!(s.get(&1, 5).is_none(), "{what}");
        }
    }

    /// What is read of a later state is not given to a reader of an earlier one, and two
    /// copies of a store go on apart.
    #[test]
    fn a_later_reading_is_none_of_an_earlier_state() {
        let s: Shelf<u8, RowId> = Shelf::default();
        s.put(1, id(0xa), reads(&[1]), 7);
        assert!(s.get(&1, 6).is_none(), "made later");
        assert!(s.get(&1, 7).is_some());
        let at = |n: u8, seq| Generation {
            token: [n; 16],
            seq,
        };
        let k = Arc::new(KeptSets::default());
        let one = k.carried(at(1, 5), at(2, 6)).expect("the first to go on");
        assert!(k.carried(at(1, 5), at(3, 6)).is_none(), "the other copy");
        assert!(one.carried(at(2, 6), at(4, 7)).is_some());
    }

    /// The least recently used goes first, and the rows are counted.
    #[test]
    fn the_least_recently_used_goes_first() {
        let s: Shelf<usize, RowId> = Shelf::default();
        for n in 0..ROWS_MAX {
            s.put(n, id(1), reads(&[]), 1);
        }
        assert!(s.get(&0, 1).is_some(), "used last now");
        s.put(ROWS_MAX, id(1), reads(&[]), 1);
        assert!(s.get(&1, 1).is_none(), "the oldest");
        assert!(s.get(&0, 1).is_some());
        let h = s.held();
        assert_eq!((h.rows, h.order.len()), (ROWS_MAX, h.ones.len()));
    }
}
