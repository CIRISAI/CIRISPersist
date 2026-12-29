//! The held statements: every change of them, and what this backend keeps beside the store for them.
//!
//! **Whoever puts or erases a statement does it here** ([`CegBackend::statements`]). The store alone does not move
//! the generation, and Persist would go on serving what it kept.
//!
//! - **One lock for every writer of the backend** ([`Statements::lock`]), as SQLite has one writer. Whatever looks
//!   before it writes takes it first: a put of statements, a fold record, a tombstone, a blob. A read never takes it, but for
//!   `has_blob`, and that only where a blob has no row and a takedown names it or a delete of it was cut: then it removes
//!   the file and says no. `stream_chunks`, and a read of bytes whose piece is gone, look once more under it. So code that
//!   holds the lock must not call these; it asks `blobs::is_held`, which takes no lock.
//! - **A new statement's time** is the clock or one more than the last, so the times rise with the store's numbers, and
//!   the feed's cursor rests on that.
//! - **The generation**: a random token that is new at each change of a held statement (a new one, a merge of
//!   receipts, an erasure) and at nothing else, a count of these changes, and the last 4,096 changed rows. It is in
//!   memory and begins anew at each open. It moves **after** the store's commit: a reader may hold rows newer than
//!   its token, never older ones.
//! - **The merged receipts.** Receipts are outside what a statement signs, and a later copy can bring new ones. SQLite
//!   rewrites the held bytes then and moves the statement to the end of the feed. The log is not rewritten here: the
//!   receipts and the new time are a fact, and are put into the bytes when these are read.
//!
//! `design/ceg-store/step2/ROWS.md`, sections 2, 4 and 6, says why and what a power cut leaves.
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};

use ceg_store::log::Change;
use ceg_store::store::{Text, Voice};
use ceg_store::types::{Id, Put};
use ceg_store::Error as StoreError;

use super::rule::Keys;
use super::{spaces, CegStore};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::receipts;
use crate::federation::edition2::store::{next_admitted_us, Changed, Generation};

/// So many changes are kept to say what changed since, as SQLite does (V308).
const CHANGES: usize = 4096;

/// What is kept in memory beside the store. One for each open store.
pub(super) struct HeldState {
    last: Mutex<Last>,
    moves: Mutex<Moves>,
    merged: RwLock<Merged>,
    /// Damaged statements that were told of, by number: each is told once.
    told: Mutex<HashSet<u64>>,
    pub(super) subjects: Mutex<super::rows::Subjects>,
    #[cfg(test)]
    panics: Mutex<Option<Step>>,
}

/// The largest time given to a statement, POSIX microseconds.
struct Last(Option<i64>);

struct Moves {
    now: Generation,
    /// The last changes, the oldest first: the generation each one made and the row it was about.
    changes: VecDeque<(Generation, RowId)>,
}

/// The statements whose receipts were merged.
#[derive(Default)]
struct Merged {
    time: HashMap<Id, i64>,
    order: BTreeSet<(i64, Id)>,
    /// Those whose fact cannot be read, found at the open or by a read since. One goes when the statement goes, or when
    /// new receipts come.
    hurt: HashSet<Id>,
}

/// The right to write. One at a time has it. [`Statements::lock`] says what must not be done with it.
pub(super) struct Lock<'a>(
    MutexGuard<'a, Last>,
    #[cfg(feature = "ceg-under-test")] &'a CegStore,
);

#[cfg(feature = "ceg-under-test")]
impl Drop for Lock<'_> {
    fn drop(&mut self) {
        self.1.locked(false);
    }
}

/// A statement to keep.
pub(super) struct New<'a> {
    pub(super) statement: Id,
    pub(super) row: Id,
    /// As it was offered.
    pub(super) bytes: &'a [u8],
}

impl HeldState {
    /// For a store that has just been opened, before anybody else has it.
    pub(super) fn open(store: &CegStore) -> Result<Self, StoreError> {
        let mut merged = Merged::default();
        let mut gone = vec![];
        for key in store.facts(spaces::RECEIPTS, &[], usize::MAX)? {
            let id = Id::try_from(&key[..]).ok();
            let held = id.map(|id| store.held(&id)).transpose()?.flatten();
            let Some(id) = id.filter(|_| held.is_some_and(|h| !h.erased)) else {
                // its row was erased, and a power cut came before this went too
                gone.push(key);
                continue;
            };
            match value(store, &id)?.as_deref().and_then(decode) {
                Some((time, _)) => merged.set(id, time),
                // The statement is whole. It is served as it came and at its first place: an older truth, which a peer
                // that has the receipts mends. One damaged fact must not keep the whole store shut.
                None => merged.hurts(id),
            }
        }
        let changes: Vec<_> = gone.iter().map(|key| delete(key)).collect();
        store.change(&changes)?;
        let newest = store.newest()?.map(|h| h.first_held as i64);
        let last = newest.max(merged.order.last().map(|(time, _)| *time));
        let now = Generation {
            token: random()?,
            seq: 0,
        };
        // its whole length at once: it is short, and else it grows by leaps while the store is used
        let mut changes = VecDeque::with_capacity(CHANGES + 1);
        // So that "since the open" can be answered: this entry is of no change, and its row is never given. A store that
        // never held a statement has none, as SQLite's list, which begins with the first change.
        changes.extend(newest.map(|_| (now, RowId([0; 32]))));
        Ok(Self {
            last: Mutex::new(Last(last)),
            moves: Mutex::new(Moves { now, changes }),
            merged: RwLock::new(merged),
            told: Mutex::default(),
            subjects: Mutex::default(),
            #[cfg(test)]
            panics: Mutex::default(),
        })
    }

    /// For [`super::for_tests`]: another token, and no change before now is known.
    #[cfg(feature = "ceg-under-test")]
    pub(super) fn go_another_way(&self) {
        let mut moves = self.moves();
        moves.now.token = random().unwrap();
        let now = moves.now;
        moves.changes.clear();
        moves.changes.push_back((now, RowId([0; 32])));
    }

    /// The same: the list of changes is empty.
    #[cfg(feature = "ceg-under-test")]
    pub(super) fn forget_changes(&self) {
        self.moves().changes.clear();
    }

    /// How many held statements are served without the receipts that were merged into them, because the fact that has
    /// these cannot be read. The statements are whole, and so are all their voices. It is known at the open for the
    /// facts that were damaged then, and for others from the first read that meets them. One that gets receipts again,
    /// or is erased, is not counted any more.
    pub(super) fn without_merged_receipts(&self) -> usize {
        self.merged().hurt.len()
    }

    fn merged(&self) -> RwLockReadGuard<'_, Merged> {
        self.merged.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn moves(&self) -> MutexGuard<'_, Moves> {
        self.moves.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Merged {
    fn set(&mut self, id: Id, time: i64) {
        self.remove(&id);
        self.time.insert(id, time);
        self.order.insert((time, id));
    }

    /// The fact of this statement cannot be read. It is told once.
    fn hurts(&mut self, id: Id) {
        if self.hurt.insert(id) {
            tracing::warn!(
                statement = %hex::encode(id),
                "ceg: the receipts merged into a held statement are damaged: it is served with those it came with"
            );
        }
    }

    fn remove(&mut self, id: &Id) {
        self.hurt.remove(id);
        if let Some(time) = self.time.remove(id) {
            self.order.remove(&(time, *id));
        }
    }
}

/// The store together with what is kept beside it. What a function here does with statements goes through this.
#[derive(Clone, Copy)]
pub(super) struct Statements<'a> {
    pub(super) store: &'a CegStore,
    pub(super) state: &'a HeldState,
}

impl<'a> Statements<'a> {
    /// **The one writer's lock of the backend.** Every other writer waits until it is dropped. A function takes it once,
    /// before it looks, and keeps it until its last write has returned:
    ///
    /// ```ignore
    /// self.statements("put_fold_record", move |s| {
    ///     let mut lock = s.lock();
    ///     let old = s.store.fact(SPACE, &key)?;
    ///     // `s.put(&mut lock, ..)` and `s.erase(&mut lock, ..)` take the lock along
    ///     s.store.change(&changes)?;
    ///     Ok(())
    /// })
    /// ```
    ///
    /// While it is held, **never**:
    /// - take it again, also not through another function of the backend: that waits for ever;
    /// - wait for anything but the store's own files: no network, no signer, no `block_on`. All other writers wait too;
    /// - keep it over an `.await`. It lives and ends in the work given to [`super::CegBackend::statements`];
    /// - take it in the rule (`rule.rs`): the store asks the rule while it holds its own log, and whoever has this lock may
    ///   wait for that log;
    /// - give the store a reader for a piece that waits for something else. Bytes in memory are fine;
    /// - call `tidy`, `check` or `flush` of the store. It waits for nobody, but every writer would wait for all of it.
    ///
    /// **A panic while it is held does not close it.** The next writer finds the work half done, as after a power cut, but
    /// in a running process where no open mends it. So each sequence of several calls under it has to bear that: the
    /// same call made again has to finish it.
    pub(super) fn lock(&self) -> Lock<'a> {
        let lock = Lock(
            self.state
                .last
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            #[cfg(feature = "ceg-under-test")]
            self.store,
        );
        #[cfg(feature = "ceg-under-test")]
        self.store.locked(true);
        lock
    }

    /// Keep statements: the new ones in one commit, then the receipts that the others bring in one more. Which of them
    /// were new, in the order given.
    ///
    /// What is held is what [`receipts::held_bytes`] makes of the offered bytes. **Only what is written takes a time**, one
    /// after the other in the order given, as SQLite does (`tests/ceg_rows_clock.rs`). So all is looked at first.
    pub(super) fn put(&self, lock: &mut Lock, new: &[New]) -> Result<Vec<bool>, StoreError> {
        let mut puts: Vec<(&New, i64, Vec<u8>)> = vec![];
        let mut merges: HashMap<Id, (i64, Vec<Vec<u8>>)> = HashMap::new();
        // what is served of each statement, after those before it in this call
        let mut served: HashMap<Id, Vec<u8>> = HashMap::new();
        let (mut changed, mut said) = (vec![], vec![]);
        for n in new {
            let known = served.contains_key(&n.statement);
            let held = match self.store.held(&n.statement)?.filter(|h| !h.erased) {
                // one that is damaged is put again, and takes a time
                Some(_) if !known => self.statement(&n.statement)?,
                None if !known => {
                    // receipts of a time before an erasure are not of the statement that comes now
                    self.forget_receipts(&[n.statement])?;
                    None
                }
                _ => served.remove(&n.statement),
            };
            said.push(held.is_none());
            let now = if let Some(held) = held {
                match receipts::merged(&held, n.bytes) {
                    Some(merged) => {
                        let all = receipts::receipts_of(&merged);
                        merges.insert(n.statement, (lock.next(), all));
                        changed.push(RowId(n.row));
                        merged
                    }
                    None => held,
                }
            } else {
                let bytes = receipts::held_bytes(n.bytes);
                puts.push((n, lock.next(), bytes.clone()));
                changed.push(RowId(n.row));
                bytes
            };
            served.insert(n.statement, now);
        }

        // after an error or a panic a commit may be there
        let _moves = self.will_move(changed);
        let puts: Vec<Put> = puts
            .iter()
            .map(|(n, time, bytes)| Put {
                statement: n.statement,
                row: n.row,
                first_held: *time as u64,
                bytes,
            })
            .collect();
        if !puts.is_empty() {
            self.store.put(&puts)?;
            self.may_panic(Step::Put);
        }
        let values: Vec<(Id, Vec<u8>)> = merges
            .iter()
            .map(|(id, (time, all))| (*id, encode(*time, all)))
            .collect();
        let changes: Vec<Change> = values
            .iter()
            .map(|(id, value)| Change {
                space: spaces::RECEIPTS,
                key: id,
                value: Some(value),
            })
            .collect();
        if !changes.is_empty() {
            self.store.change(&changes)?;
            self.may_panic(Step::Merge);
            let mut state = self
                .state
                .merged
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            for (id, (time, _)) in merges {
                state.set(id, time);
            }
        }
        Ok(said)
    }

    /// Erase a row: the text of all its voices, and the receipts that were merged into them. How many voices were
    /// erased.
    ///
    /// A second call after a power cut finds no voice left and still takes the receipts away.
    pub(super) fn erase(&self, _lock: &mut Lock, row: &RowId) -> Result<usize, StoreError> {
        let voices = self.store.voices(&row.0)?;
        let left = voices.iter().filter(|v| !v.erased).count();
        let moves = self.will_move(std::iter::repeat_n(*row, left));
        let erased = self.store.erase(&row.0)?;
        self.may_panic(Step::Erase);
        drop(moves);
        let ids: BTreeSet<Id> = voices.iter().map(|v| v.statement).collect();
        self.forget_receipts(&ids.into_iter().collect::<Vec<_>>())?;
        Ok(erased)
    }

    /// Erase one voice of a signed object of this type; the object's other voices stay. Any other statement is left
    /// alone, as by SQLite's `drop_object_sqlite`. Was there something to erase?
    pub(super) fn erase_voice_of_object(
        &self,
        _lock: &mut Lock,
        typ: &str,
        statement: &Id,
    ) -> Result<bool, StoreError> {
        // by the index and not by the text: a damaged voice goes too
        let objects = self.store.under(&Keys::typ(typ), usize::MAX)?;
        let Some(held) = objects.iter().find(|h| h.statement == *statement) else {
            return Ok(false);
        };
        // after an error a copy may be erased
        let mut moves = self.will_move([RowId(held.row)]);
        let erased = self.store.erase_voice(statement)?;
        self.may_panic(Step::EraseVoice);
        if !erased {
            moves.rows.clear();
        }
        drop(moves);
        self.forget_receipts(&[*statement])?;
        Ok(erased)
    }

    fn forget_receipts(&self, statements: &[Id]) -> Result<(), StoreError> {
        let had: Vec<&Id> = {
            let merged = self.state.merged();
            let has = |id: &&Id| merged.time.contains_key(*id) || merged.hurt.contains(*id);
            statements.iter().filter(has).collect()
        };
        let changes: Vec<_> = had.iter().map(|id| delete(&id[..])).collect();
        self.store.change(&changes)?;
        let mut merged = self
            .state
            .merged
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        had.into_iter().for_each(|id| merged.remove(id));
        Ok(())
    }

    /// These rows are about to change, one change for each. The generation moves when this is dropped, so also when the
    /// store gives an error or somebody panics: the lock goes on to the next writer then, and the commit may be there.
    fn will_move(&self, rows: impl IntoIterator<Item = RowId>) -> WillMove<'a> {
        WillMove {
            statements: *self,
            rows: rows.into_iter().collect(),
        }
    }

    /// Where a test lets a writer panic, between two of its steps.
    #[cfg(test)]
    fn may_panic(&self, step: Step) {
        let mut at = self
            .state
            .panics
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *at == Some(step) {
            *at = None;
            drop(at);
            panic!("planted at {step:?}");
        }
    }
    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    fn may_panic(&self, _: Step) {}

    /// The next writer that comes to this step panics.
    #[cfg(test)]
    pub(super) fn panic_at(&self, step: Step) {
        *self
            .state
            .panics
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(step);
    }

    /// Held statements of these rows changed, one change for each.
    pub(super) fn moved(&self, rows: impl IntoIterator<Item = RowId>) {
        let mut moves = self.state.moves();
        for row in rows {
            let seq = moves.now.seq + 1;
            // Without randomness there is no token that is surely new, and none to go on with. The hash of the last
            // one is new in this store, and only a copy with the same past could have it.
            let token = random().unwrap_or_else(|_| {
                use sha2::{Digest, Sha256};
                let mut token = [0; 16];
                token.copy_from_slice(&Sha256::digest(moves.now.token)[..16]);
                token
            });
            moves.now = Generation { token, seq };
            let now = moves.now;
            moves.changes.push_back((now, row));
            if moves.changes.len() > CHANGES {
                moves.changes.pop_front();
            }
        }
    }

    /// So many changes of one row that no store saw.
    #[cfg(test)]
    pub(super) fn move_for_a_test(&self, n: usize) {
        self.moved(std::iter::repeat_n(RowId([1; 32]), n));
    }

    pub(super) fn generation(&self) -> Generation {
        self.state.moves().now
    }

    /// The rows changed after `from`, each once, in order of their first change. `None`: it cannot be said, for
    /// `from` is too far back or not of this store since its open.
    pub(super) fn changed_since(&self, from: &Generation) -> Changed {
        let moves = self.state.moves();
        if moves.now == *from {
            return Some((moves.now, vec![]));
        }
        let first = moves.changes.front().map_or(0, |(g, _)| g.seq);
        let at = usize::try_from(from.seq.checked_sub(first)?).ok()?;
        if moves.changes.get(at)?.0 != *from {
            return None;
        }
        let mut seen = HashSet::new();
        let changed = moves.changes.iter().skip(at + 1).map(|(_, row)| *row);
        Some((moves.now, changed.filter(|r| seen.insert(*r)).collect()))
    }

    /// The bytes of a voice as they are served, with the receipts merged since. `None`: its row was erased, or the
    /// record is damaged, and to the caller it is missing.
    pub(super) fn bytes(&self, voice: Voice) -> Result<Option<Vec<u8>>, StoreError> {
        let bytes = match voice.text {
            Text::Whole(bytes) => bytes,
            Text::Erased => return Ok(None),
            Text::Damaged => {
                let mut told = self
                    .state
                    .told
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if told.insert(voice.held.number) {
                    tracing::warn!(
                        statement = %hex::encode(voice.held.statement),
                        "ceg: a held statement is damaged and counts as missing until it is put again"
                    );
                }
                return Ok(None);
            }
        };
        let id = voice.held.statement;
        let Some(time) = self.merged_time(&id) else {
            return Ok(Some(bytes));
        };
        let Some((_, mut all)) = value(self.store, &id)?.as_deref().and_then(decode) else {
            let mut merged = self
                .state
                .merged
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            // a writer may have mended it since, or taken it away
            if merged.time.get(&id) == Some(&time) {
                merged.hurts(id);
            }
            return Ok(Some(bytes));
        };
        // a copy that was put again after damage may have brought others
        all.extend(receipts::receipts_of(&bytes));
        Ok(Some(receipts::with_receipts(&bytes, &all).unwrap_or(bytes)))
    }

    /// One held statement, as it is served.
    pub(super) fn statement(&self, id: &Id) -> Result<Option<Vec<u8>>, StoreError> {
        let voice = self.store.statement(id)?;
        Ok(voice.map(|v| self.bytes(v)).transpose()?.flatten())
    }

    /// When a statement was last moved to the end of the feed by a merge, if ever.
    pub(super) fn merged_time(&self, id: &Id) -> Option<i64> {
        self.state.merged().time.get(id).copied()
    }

    /// The statements that a merge has moved, behind this place in the feed, in its order.
    pub(super) fn merged_after(&self, place: (i64, Id), limit: usize) -> Vec<(i64, Id)> {
        use std::ops::Bound::{Excluded, Unbounded};
        let merged = self.state.merged();
        let behind = merged.order.range((Excluded(place), Unbounded));
        behind.take(limit).copied().collect()
    }
}

/// Moves the generation when it is dropped ([`Statements::will_move`]).
struct WillMove<'a> {
    statements: Statements<'a>,
    rows: Vec<RowId>,
}

impl Drop for WillMove<'_> {
    fn drop(&mut self) {
        self.statements.moved(self.rows.drain(..));
    }
}

/// What has just been done in the store, with more to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    Put,
    Merge,
    Erase,
    EraseVoice,
}

/// A statement's fact of merged receipts. `None`: there is none, or it is damaged.
fn value(store: &CegStore, id: &Id) -> Result<Option<Vec<u8>>, StoreError> {
    match store.fact(spaces::RECEIPTS, id) {
        Err(StoreError::Damaged { .. }) => Ok(None),
        read => read,
    }
}

impl Lock<'_> {
    /// The time of the next statement: the clock, or one more than the last one given.
    fn next(&mut self) -> i64 {
        let next = next_admitted_us(crate::host::clock::now(), self.0 .0);
        self.0 .0 = Some(next);
        next
    }
}

fn delete(key: &[u8]) -> Change<'_> {
    Change {
        space: spaces::RECEIPTS,
        key,
        value: None,
    }
}

fn random() -> Result<[u8; 16], StoreError> {
    let mut token = [0; 16];
    getrandom::getrandom(&mut token)
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    Ok(token)
}

/// The time, then each receipt with its length before it.
fn encode(time: i64, receipts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = time.to_be_bytes().to_vec();
    for r in receipts {
        out.extend((r.len() as u64).to_be_bytes());
        out.extend(r);
    }
    out
}

fn decode(fact: &[u8]) -> Option<(i64, Vec<Vec<u8>>)> {
    let (time, mut rest) = fact.split_first_chunk::<8>()?;
    let mut receipts = vec![];
    while !rest.is_empty() {
        let (len, more) = rest.split_first_chunk::<8>()?;
        let len = usize::try_from(u64::from_be_bytes(*len)).ok()?;
        let (receipt, more) = more.split_at_checked(len)?;
        receipts.push(receipt.to_vec());
        rest = more;
    }
    Some((i64::from_be_bytes(*time), receipts))
}
