//! v63.9.0 — **a seat reading is kept until a row comes that can change it.**
//!
//! What a seat reading gathers and presents ([`super::present_for`]) is a function of the
//! rows held and of its question. It was made anew each time, and a store that takes in one
//! message is asked some sixty: whose key each peer is, that person's keys and devices, the
//! owner of each of their nodes, who sits in each room. A device that came back after some
//! days spent minutes on nothing else.
//!
//! A reading finds its rows in two ways ([`Reads`] notes which it used):
//!
//! - by a selector that gives rows of the seat families only ([`super::is_seat_family`]);
//! - by id: a row it was asked for, or one that a row it has names, held or not.
//!
//! So a changed row leaves every reading as it was where the row
//!
//! 1. is still held and is of no seat family, and
//! 2. lies in the past of no held row of a seat family. Without this one, a message that
//!    came late could join such a row to its room, and nobody would have asked for either;
//!
//! and leaves one reading as it was where that reading did not ask for it by id. A change
//! that fails 1 or 2 ends every kept reading ([`KeptSets::changed`]), the others only the
//! readings that asked for the row. A reading that used any other selector is good for the
//! state of the store it was made at. One that met a statement nothing proves yet, or asked
//! whether a row was erased, is not kept: both can change beside the rows.
//!
//! Nothing here decides anything. In a test build with `CIRIS_PERSIST_CHECK_KEPT_SETS` set,
//! every kept reading that is given out is made again and compared.

use super::{AskError, GroupId32, Presented, Seed};
use crate::ask::rows::{self, Asked, Reads};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::Generation;
use crate::federation::FederationDirectory;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Debug;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The most one shelf holds, in presented rows. A room of a few people is some fifty. Each
/// reading counts one more, for one that found nothing is held as well, and so do the ids
/// it asked for ([`IDS_TO_A_ROW`]).
const ROWS_MAX: usize = 8_192;

/// So many ids take the room of one presented row.
const IDS_TO_A_ROW: usize = 32;

/// The most changed rows remembered for the readings still being made.
const CHANGES_MAX: usize = 4_096;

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
        let of = |p: &Self| format!("{:?} {:?}", p.rows, p.stalled);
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

    /// The rows `rows` changed, and the store's count of changes is `at` now. `ends_all`:
    /// one of them may change any reading (1 and 2 above).
    pub(crate) fn changed(&self, at: u64, rows: &[RowId], ends_all: bool) {
        self.sets.changed(at, rows, ends_all);
        self.rooms.changed(at, rows, ends_all);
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
    /// The rows it asked for by id.
    ids: Arc<BTreeSet<RowId>>,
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
    /// The rows changed since that did not end everything, each with the count it last
    /// changed at: a reading begun before may have seen the row as it was.
    changed: BTreeMap<RowId, u64>,
}

impl<K, V> Default for Held<K, V> {
    fn default() -> Self {
        Held {
            ones: HashMap::new(),
            order: BTreeMap::new(),
            tick: 0,
            rows: 0,
            floor: 0,
            changed: BTreeMap::new(),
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
    fn get(&self, key: &K, at: u64) -> Option<(V, Reads)> {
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
        let reads = Reads::kept(&o.ids, o.only_at.is_some());
        Some((o.value.clone(), reads))
    }

    /// Keep `value`, read over the store as it was at `at` or later.
    fn put(&self, key: K, value: V, reads: Reads, at: u64) {
        let weight = 1 + value.rows() + reads.ids.len() / IDS_TO_A_ROW;
        if reads.unsettled || weight > ROWS_MAX / 4 {
            return;
        }
        let mut h = self.held();
        let moved = |id: &RowId| h.changed.get(id).is_some_and(|c| *c > at);
        if at < h.floor || reads.ids.iter().any(moved) {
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
                ids: Arc::new(reads.ids),
                only_at: reads.wide.then_some(at),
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

    fn changed(&self, at: u64, rows: &[RowId], ends_all: bool) {
        let mut h = self.held();
        let floor = h.floor.max(at);
        if ends_all {
            *h = Held {
                floor,
                ..Held::default()
            };
            return;
        }
        for r in rows {
            let last = h.changed.entry(*r).or_default();
            *last = (*last).max(at);
        }
        if h.changed.len() > CHANGES_MAX {
            h.changed.clear();
            h.floor = floor;
        }
        let over = |o: &One<V>| {
            o.only_at.is_some_and(|only| only < at) || rows.iter().any(|r| o.ids.contains(r))
        };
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
        let ids: BTreeSet<RowId> = ids.iter().map(|n| id(*n)).collect();
        Reads::kept(&ids, false)
    }

    /// A reading is given out until a row it asked for changes, or one that ends them all.
    #[test]
    fn a_reading_is_kept_until_a_row_it_asked_for_changes() {
        let s: Shelf<u8, RowId> = Shelf::default();
        s.put(1, id(0xa), reads(&[1, 2]), 5);
        s.put(2, id(0xb), reads(&[3]), 5);
        s.changed(6, &[id(9)], false);
        assert_eq!(s.get(&1, 6).map(|x| x.0), Some(id(0xa)));
        s.changed(7, &[id(2)], false);
        assert!(s.get(&1, 7).is_none(), "it asked for 2");
        assert_eq!(s.get(&2, 7).map(|x| x.0), Some(id(0xb)));
        s.changed(8, &[id(9)], true);
        assert!(s.get(&2, 8).is_none(), "a change that ends them all");
        assert_eq!(s.held().rows, 0);
    }

    /// A reading begun before a change is not taken in after it where the change can have
    /// passed it by.
    #[test]
    fn a_reading_begun_before_a_change_is_not_taken_in_after_it() {
        let s: Shelf<u8, RowId> = Shelf::default();
        s.changed(6, &[id(2)], false);
        s.put(1, id(0xa), reads(&[1, 2]), 5);
        assert!(s.get(&1, 6).is_none(), "2 changed since it began");
        s.put(1, id(0xa), reads(&[1]), 5);
        assert!(s.get(&1, 6).is_some(), "2 is none of its rows");
        s.put(2, id(0xb), reads(&[2]), 6);
        assert!(s.get(&2, 6).is_some(), "it began at the change");
        s.changed(7, &[id(9)], true);
        s.put(3, id(0xc), reads(&[1]), 6);
        assert!(s.get(&3, 7).is_none(), "everything ended since it began");
        s.put(3, id(0xc), reads(&[1]), 7);
        assert!(s.get(&3, 7).is_some());
        // A late word of an earlier change does not lower the count.
        s.changed(9, &[id(1)], false);
        s.changed(8, &[id(1)], false);
        s.put(4, id(0xd), reads(&[1]), 8);
        assert!(s.get(&4, 9).is_none());
    }

    /// One that used another selector is good for one state; one that met an unproven
    /// statement for none.
    #[test]
    fn what_a_reading_used_says_how_long_it_is_kept() {
        let s: Shelf<u8, RowId> = Shelf::default();
        s.put(1, id(0xa), Reads::kept(&BTreeSet::new(), true), 5);
        assert!(s.get(&1, 5).is_some_and(|(_, r)| r.wide));
        assert!(s.get(&1, 6).is_none(), "another state");
        s.changed(6, &[id(9)], false);
        assert!(s.get(&1, 5).is_none(), "and let go with the next change");
        let unsettled = Reads {
            unsettled: true,
            ..Reads::default()
        };
        s.put(2, id(0xb), unsettled, 6);
        assert!(s.get(&2, 6).is_none());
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
