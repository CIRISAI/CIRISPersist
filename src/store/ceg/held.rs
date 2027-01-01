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
//!   its token, never older ones. **A change that the store refused moves nothing** ([`WillMove::refused`]): a kept reading takes a changed
//!   row that is not held for one that went, and a node on a full disk would work out all its rooms again at each refused message.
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
    /// The numbers of the rules under which there are proofs, or were: one, or two after they changed.
    proof_rules: Mutex<BTreeSet<u64>>,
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
            proof_rules: Mutex::new(rules_of_proofs(store)?),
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

    fn proof_rules(&self) -> MutexGuard<'_, BTreeSet<u64>> {
        self.proof_rules
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
        // held, and cannot be read
        let mut damaged = vec![];
        for n in new {
            let known = served.contains_key(&n.statement);
            let place = self.store.held(&n.statement)?;
            let was_erased = place.is_some_and(|h| h.erased);
            let held = match place.filter(|h| !h.erased) {
                // one that is damaged is put again, and takes a time
                Some(_) if !known => self.statement(&n.statement)?,
                None if !known => {
                    // receipts and proofs of a time before an erasure are not of the statement that comes now
                    self.forget_receipts(&[n.statement])?;
                    if was_erased {
                        let old = self.proofs_of(&[n.statement])?;
                        if !old.is_empty() {
                            self.store.change(&deletes(&old))?;
                        }
                    }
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
                        changed.push((RowId(n.row), Some(n.statement)));
                        merged
                    }
                    None => held,
                }
            } else {
                let bytes = receipts::held_bytes(n.bytes);
                if place.is_some_and(|h| !h.erased) {
                    damaged.push(n.statement);
                }
                puts.push((n, lock.next(), bytes.clone()));
                changed.push((RowId(n.row), None));
                bytes
            };
            served.insert(n.statement, now);
        }

        // after an error or a panic a commit may be there
        let mut moves = self.will_move(changed.iter().map(|(row, _)| *row));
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
            if let Err(e) = self.store.put(&puts) {
                moves.refused(&e, || {
                    let mut there = vec![];
                    for p in &puts {
                        let held = self.store.held(&p.statement)?;
                        if held.is_some_and(|h| !h.erased) {
                            there.push(RowId(p.row));
                        }
                    }
                    Ok(there)
                });
                return Err(e);
            }
            self.store.absence().statements_are_whole(&damaged);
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
            if let Err(e) = self.store.change(&changes) {
                moves.refused(&e, || {
                    let mut there = vec![];
                    for (row, merge) in &changed {
                        let done = match merge {
                            None => true,
                            Some(id) => {
                                let new = values.iter().find(|(of, _)| of == id);
                                value(self.store, id)?.as_ref() == new.map(|(_, value)| value)
                            }
                        };
                        if done {
                            there.push(*row);
                        }
                    }
                    Ok(there)
                });
                return Err(e);
            }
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
        let mut moves = self.will_move(std::iter::repeat_n(*row, left));
        let erased = match self.store.erase(&row.0) {
            Ok(erased) => erased,
            Err(e) => {
                moves.refused(&e, || {
                    let voices = self.store.voices(&row.0)?;
                    let still = voices.iter().filter(|v| !v.erased).count();
                    Ok(vec![*row; left.saturating_sub(still)])
                });
                return Err(e);
            }
        };
        self.may_panic(Step::Erase);
        drop(moves);
        let ids: BTreeSet<Id> = voices.iter().map(|v| v.statement).collect();
        let ids: Vec<Id> = ids.into_iter().collect();
        self.forget_receipts(&ids)?;
        self.store.later(&deletes(&self.proofs_of(&ids)?))?;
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
        let erased = match self.store.erase_voice(statement) {
            Ok(erased) => erased,
            Err(e) => {
                moves.refused(&e, || {
                    let now = self.store.held(statement)?;
                    let still = now.is_some_and(|h| h.number == held.number && !h.erased);
                    Ok(if still { vec![] } else { vec![RowId(held.row)] })
                });
                return Err(e);
            }
        };
        self.may_panic(Step::EraseVoice);
        if !erased {
            moves.rows.clear();
        }
        drop(moves);
        self.forget_receipts(&[*statement])?;
        self.store
            .later(&deletes(&self.proofs_of(&[*statement])?))?;
        Ok(erased)
    }

    /// Remember that these statements were proven under these rules. Those that are not held are passed over, as SQLite does.
    ///
    /// **A proof is a fact and no cache.** It rests on what was held when it was made, and made anew it can come out
    /// otherwise (`tests/ceg_proofs.rs`). It waits for the next commit of facts, for a reader must not wait for the disk;
    /// what a kill of the process takes with it is proven anew.
    ///
    /// It takes no lock. If a statement is erased meanwhile, its proof is left behind; it is of no statement, and goes when
    /// this one comes again ([`Self::put`]).
    pub(super) fn note_proofs(&self, statements: &[Id], rules: u64) -> Result<(), StoreError> {
        let mut held = vec![];
        for id in statements {
            if self.store.held(id)?.is_some_and(|h| !h.erased) {
                held.push(*id);
            }
        }
        self.state.proof_rules().insert(rules);
        // a statement has one proof, under the last rules
        let there: BTreeSet<Vec<u8>> = self.proofs_of(&held)?.into_iter().collect();
        let mut new: Vec<Vec<u8>> = held.iter().map(|id| proof_key(rules, id)).collect();
        new.retain(|key| !there.contains(key));
        let mut old: Vec<Vec<u8>> = there.into_iter().collect();
        old.retain(|key| !key.starts_with(&rules.to_be_bytes()));
        let mut changes = deletes(&old);
        changes.extend(new.iter().map(|key| Change {
            space: spaces::VOICE_PROOF,
            key,
            value: Some(&[]),
        }));
        self.store.later(&changes)
    }

    /// The statements proven under these rules, in order of their ids.
    pub(super) fn proven_under(&self, rules: u64) -> Result<Vec<Id>, StoreError> {
        let of_these = rules.to_be_bytes();
        // first what waits: what is written between the two is then in the store
        let waiting = self.store.waiting(spaces::VOICE_PROOF);
        let mut keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut from = of_these.to_vec();
        loop {
            let page = self.store.facts(spaces::VOICE_PROOF, &from, CHANGES)?;
            let last = page.last().cloned();
            let all = page.len();
            keys.extend(page.into_iter().take_while(|k| k.starts_with(&of_these)));
            match last {
                Some(last) if all == CHANGES && last.starts_with(&of_these) => {
                    from = [&last[..], &[0]].concat();
                }
                _ => break,
            }
        }
        for (key, put) in waiting {
            if !put {
                keys.remove(&key);
            } else if key.starts_with(&of_these) {
                keys.insert(key);
            }
        }
        let ids = keys.iter().filter_map(|k| Id::try_from(&k[8..]).ok());
        Ok(ids.collect())
    }

    /// The keys of all proofs of these statements that are there, kept or waiting, under whatever rules.
    fn proofs_of(&self, statements: &[Id]) -> Result<Vec<Vec<u8>>, StoreError> {
        // asked first, and the store after it: what is written in between is in both
        let waiting: HashMap<Vec<u8>, bool> = self
            .store
            .waiting(spaces::VOICE_PROOF)
            .into_iter()
            .collect();
        let rules: Vec<u64> = self.state.proof_rules().iter().copied().collect();
        let mut keys = vec![];
        for id in statements {
            for one in &rules {
                let key = proof_key(*one, id);
                let there = match waiting.get(&key) {
                    Some(put) => *put,
                    None => has_proof(self.store, &key)?,
                };
                if there {
                    keys.push(key);
                }
            }
        }
        Ok(keys)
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
                // It was put again since, and this is the copy of before: whoever reads the row has the whole one too.
                let best = self.store.statement(&voice.held.statement)?;
                if best.is_some_and(|v| matches!(v.text, Text::Whole(_))) {
                    return Ok(None);
                }
                super::unread::met(voice.held.statement);
                if self.store.absence().damaged_statement(voice.held.statement) {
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

impl WillMove<'_> {
    /// The store gave this error. If it is one that is given before anything is written, only those rows are said to have changed that did:
    /// `changed` looks for them. After any other, or if that cannot be seen, a commit may be there, and all are said.
    fn refused(
        &mut self,
        why: &StoreError,
        changed: impl FnOnce() -> Result<Vec<RowId>, StoreError>,
    ) {
        if matches!(
            why,
            StoreError::Full | StoreError::Stopped | StoreError::Invalid(_)
        ) {
            if let Ok(rows) = changed() {
                self.rows = rows;
            }
        }
    }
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

/// Under which rules there are proofs: one step for each number.
fn rules_of_proofs(store: &CegStore) -> Result<BTreeSet<u64>, StoreError> {
    let (mut rules, mut from) = (BTreeSet::new(), Some(0u64));
    while let Some(least) = from {
        let key = store
            .facts(spaces::VOICE_PROOF, &least.to_be_bytes(), 1)?
            .pop();
        let Some(one) = key.as_ref().and_then(|k| k.first_chunk::<8>()) else {
            break;
        };
        let one = u64::from_be_bytes(*one);
        rules.insert(one);
        from = one.checked_add(1);
    }
    Ok(rules)
}

fn has_proof(store: &CegStore, key: &Vec<u8>) -> Result<bool, StoreError> {
    let next = store.facts(spaces::VOICE_PROOF, key, 1)?;
    Ok(next.first() == Some(key))
}

pub(super) fn proof_key(rules: u64, statement: &Id) -> Vec<u8> {
    [&rules.to_be_bytes()[..], statement].concat()
}

/// These proofs go.
fn deletes(proofs: &[Vec<u8>]) -> Vec<Change<'_>> {
    let gone = proofs.iter().map(|key| Change {
        space: spaces::VOICE_PROOF,
        key,
        value: None,
    });
    gone.collect()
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
pub(super) fn encode(time: i64, receipts: &[Vec<u8>]) -> Vec<u8> {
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
