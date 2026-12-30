//! **Tests only** (feature `ceg-under-test`): the store, and beside it what each function of the backend does with it. A
//! test can ask which function made which writes under the one lock, and let a function panic behind one of them.
//!
//! No part of the backend knows of this: [`CegStore`] has the store's own writes by the same names and hands over all the
//! rest. What is noted is noted for the thread that works, since a function's work is done by one thread from its
//! beginning to its end ([`super::CegBackend::store`]).
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ceg_store::index::RedbIndex;
use ceg_store::log::Change;
use ceg_store::store::{Kept, Opening, Settings};
use ceg_store::types::{Id, Number, Put, Space};
use ceg_store::{Error, Result};

use super::{CegRule, HostFiles};

type Inner = super::noted::Noted;

/// The store of this crate, watched.
pub(crate) struct CegStore {
    store: Inner,
    watch: Watch,
    folder: Option<PathBuf>,
}

/// The kinds of facts for which the disk gives an error, by the store's folder: how many errors are left.
static CANNOT_READ: Mutex<BTreeMap<(PathBuf, Space), usize>> = Mutex::new(BTreeMap::new());

/// How many were left before.
pub(super) fn cannot_read(folder: &Path, space: Space, times: usize) -> usize {
    let it = (folder.to_owned(), space);
    open(&CANNOT_READ).insert(it, times).unwrap_or(0)
}

/// Whether this read is to fail. It takes one of the errors.
fn fails_now(folder: &Path, space: Space) -> bool {
    let mut errors = open(&CANNOT_READ);
    let Some(left) = errors.get_mut(&(folder.to_owned(), space)) else {
        return false;
    };
    let fails = *left > 0;
    *left = left.saturating_sub(1);
    fails
}

/// What one call of a function did.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Did {
    /// How often it took the lock.
    pub locks: usize,
    /// Its writes in their order. One that was made without the lock has a `!` before it.
    pub writes: Vec<String>,
}

/// One call of a function that a thread gave a number ([`number`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Turn {
    /// The caller's number.
    pub call: u64,
    /// The turn with the lock, counted for the store.
    pub turn: u64,
    /// The function.
    pub function: &'static str,
}

#[derive(Default)]
struct Watch {
    on: AtomicBool,
    turns: AtomicU64,
    seen: Mutex<Seen>,
    /// The function that is to panic, and behind which of its writes.
    panics: Mutex<Option<(&'static str, usize)>>,
    /// The disk is full, as far as this store is told.
    full: AtomicBool,
    /// No bytes are taken away, as if the disk had no room for that alone.
    bytes_stay: AtomicBool,
    /// How long a read of bytes waits before it reads them, in microseconds.
    pause: AtomicU64,
    /// What the next read of bytes does before it reads them.
    before_bytes: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[derive(Default)]
struct Seen {
    /// In the order in which they ended.
    calls: Vec<(&'static str, Did)>,
    /// The spaces whose facts were read, by function.
    reads: BTreeMap<&'static str, BTreeSet<Space>>,
    turns: Vec<Turn>,
}

/// The call under way on this thread.
#[derive(Default)]
struct Call {
    function: &'static str,
    number: Option<u64>,
    has_lock: bool,
    turn: Option<u64>,
    did: Did,
}

thread_local! {
    static CALL: RefCell<Option<Call>> = const { RefCell::new(None) };
    static NUMBER: RefCell<Option<u64>> = const { RefCell::new(None) };
}

fn open<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// If `CIRIS_CEG_WATCH` names a file, each way in which a function wrote is one line there, once for each process: the
/// function, how often it took the lock, its writes. So a run of all tests tells what every function does.
fn note(call: &Call) {
    static TOLD: Mutex<BTreeSet<(&'static str, Did)>> = Mutex::new(BTreeSet::new());
    let Some(file) = std::env::var_os("CIRIS_CEG_WATCH").filter(|f| !f.is_empty()) else {
        return;
    };
    let nothing = call.did.locks == 0 && call.did.writes.is_empty();
    if nothing || !open(&TOLD).insert((call.function, call.did.clone())) {
        return;
    }
    let (locks, writes) = (call.did.locks, call.did.writes.join(" "));
    let line = format!("{}\t{locks}\t{writes}\n", call.function);
    let mut options = std::fs::OpenOptions::new();
    let added = options.create(true).append(true).open(&file);
    let added = added.and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
    if let Err(e) = added {
        tracing::warn!(error = %e, "ceg: a call was not noted");
    }
}

/// The number of the calls that this thread makes from now on. The function takes it over to where its work is done.
pub fn number(n: Option<u64>) {
    NUMBER.set(n);
}

/// The number of this thread's calls.
pub(super) fn numbered() -> Option<u64> {
    NUMBER.with_borrow(|n| *n)
}

/// A function's work begins, and ends when this is dropped, also by a panic.
pub(super) struct Works<'a>(&'a CegStore);

impl Drop for Works<'_> {
    fn drop(&mut self) {
        let Some(call) = CALL.take() else { return };
        note(&call);
        let watch = &self.0.watch;
        if !watch.on.load(Ordering::Relaxed) {
            return;
        }
        let mut seen = open(&watch.seen);
        if let (Some(number), Some(turn)) = (call.number, call.turn) {
            seen.turns.push(Turn {
                call: number,
                turn,
                function: call.function,
            });
        }
        seen.calls.push((call.function, call.did));
    }
}

impl CegStore {
    pub(super) fn open(
        files: Arc<HostFiles>,
        index: impl FnOnce() -> Result<RedbIndex<HostFiles>>,
        rule: CegRule,
        settings: Settings,
        folder: Option<&std::path::Path>,
    ) -> Result<(Self, Opening)> {
        let (store, opening) = Inner::open(files, index, rule, settings, folder)?;
        let folder = folder.map(std::path::Path::to_owned);
        let watch = Watch::default();
        let this = Self {
            store,
            watch,
            folder,
        };
        Ok((this, opening))
    }

    /// The facts of this space are read.
    fn reads(&self, space: Space) {
        if !self.watch.on.load(Ordering::Relaxed) {
            return;
        }
        let function = CALL.with_borrow(|call| call.as_ref().map_or("", |c| c.function));
        let mut seen = open(&self.watch.seen);
        seen.reads.entry(function).or_default().insert(space);
    }

    /// The spaces whose facts were read since [`Self::watch`], by the function that read them.
    pub(super) fn facts_read(&self) -> BTreeMap<&'static str, BTreeSet<Space>> {
        open(&self.watch.seen).reads.clone()
    }

    /// The store's own.
    pub(crate) fn facts(&self, space: Space, from: &[u8], limit: usize) -> Result<Vec<Vec<u8>>> {
        self.reads(space);
        self.store.facts(space, from, limit)
    }

    /// The store's own, but where a test says that the disk gives an error ([`cannot_read`]).
    pub(crate) fn fact(&self, space: Space, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.reads(space);
        let folder = self.folder.as_ref();
        if self.store.fact(space, key)?.is_some() && folder.is_some_and(|f| fails_now(f, space)) {
            return Err(Error::Io(std::io::Error::other(
                "a test's: the disk gives an error",
            )));
        }
        self.store.fact(space, key)
    }

    /// This thread works for this function now.
    pub(super) fn works(&self, function: &'static str, number: Option<u64>) -> Works<'_> {
        CALL.set(Some(Call {
            function,
            number,
            ..Call::default()
        }));
        Works(self)
    }

    /// The lock was taken, or is let go.
    pub(super) fn locked(&self, has: bool) {
        CALL.with_borrow_mut(|call| {
            let Some(call) = call else { return };
            call.has_lock = has;
            if has {
                call.did.locks += 1;
                call.turn = Some(self.watch.turns.fetch_add(1, Ordering::Relaxed));
            }
        });
    }

    pub(super) fn watch(&self) {
        *open(&self.watch.seen) = Seen::default();
        self.watch.on.store(true, Ordering::Relaxed);
    }

    /// The calls in the order in which they ended.
    pub(super) fn calls(&self) -> Vec<(&'static str, Did)> {
        open(&self.watch.seen).calls.clone()
    }

    pub(super) fn turns(&self) -> Vec<Turn> {
        open(&self.watch.seen).turns.clone()
    }

    pub(super) fn panics_behind(&self, function: &'static str, write: usize) {
        *open(&self.watch.panics) = Some((function, write));
    }

    /// Is a panic planted that nobody came to?
    pub(super) fn is_to_panic(&self) -> bool {
        open(&self.watch.panics).is_some()
    }

    pub(super) fn pause_before_bytes(&self, micros: u64) {
        self.watch.pause.store(micros, Ordering::Relaxed);
    }

    pub(super) fn before_bytes(&self, todo: Box<dyn FnOnce() + Send>) {
        *open(&self.watch.before_bytes) = Some(todo);
    }

    /// The store's own, after a pause if a test wants one: a delete can come between a look at a row and its bytes then.
    pub(crate) fn read_piece(&self, hash: &Id, from: u64, len: usize) -> Result<Option<Vec<u8>>> {
        let todo = open(&self.watch.before_bytes).take();
        if let Some(todo) = todo {
            todo();
        }
        let pause = self.watch.pause.load(Ordering::Relaxed);
        if pause > 0 {
            std::thread::sleep(std::time::Duration::from_micros(pause));
        }
        self.store.read_piece(hash, from, len)
    }

    /// From now on each write is refused as by a full disk, before it reaches the store; or no more.
    pub(super) fn is_full(&self, full: bool) {
        self.watch.full.store(full, Ordering::Relaxed);
    }

    /// From now on no bytes are taken away, and each other write goes on; or no more.
    pub(super) fn bytes_stay(&self, stay: bool) {
        self.watch.bytes_stay.store(stay, Ordering::Relaxed);
    }

    fn room(&self) -> Result<()> {
        match self.watch.full.load(Ordering::Relaxed) {
            true => Err(ceg_store::Error::Full),
            false => Ok(()),
        }
    }

    /// A write has returned.
    fn wrote<T>(&self, what: &str, done: Result<T>) -> Result<T> {
        let at = CALL.with_borrow_mut(|call| {
            let call = call.as_mut()?;
            let without = if call.has_lock { "" } else { "!" };
            call.did.writes.push(format!("{without}{what}"));
            Some((call.function, call.did.writes.len()))
        });
        let mut panics = open(&self.watch.panics);
        if at.is_some() && *panics == at {
            *panics = None;
            drop(panics);
            panic!("planted behind {at:?}");
        }
        done
    }

    pub(crate) fn put(&self, puts: &[Put]) -> Result<Vec<Kept>> {
        self.wrote("put", self.room().and_then(|()| self.store.put(puts)))
    }

    pub(crate) fn erase(&self, row: &Id) -> Result<usize> {
        self.wrote("erase", self.room().and_then(|()| self.store.erase(row)))
    }

    pub(crate) fn erase_voice(&self, statement: &Id) -> Result<bool> {
        self.wrote(
            "erase_voice",
            self.room().and_then(|()| self.store.erase_voice(statement)),
        )
    }

    pub(crate) fn change(&self, changes: &[Change]) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        self.wrote(
            "change",
            self.room().and_then(|()| self.store.change(changes)),
        )
    }

    pub(crate) fn set_proof(&self, number: Number, rules: u64, proof: &[u8]) -> Result<()> {
        self.wrote("set_proof", self.store.set_proof(number, rules, proof))
    }

    pub(crate) fn set_proofs(&self, proofs: &[(Number, u64, &[u8])]) -> Result<()> {
        self.wrote("set_proofs", self.store.set_proofs(proofs))
    }

    pub(crate) fn put_piece(&self, hash: &Id, len: u64, from: &mut dyn Read) -> Result<bool> {
        self.wrote(
            "put_piece",
            self.room()
                .and_then(|()| self.store.put_piece(hash, len, from)),
        )
    }

    pub(crate) fn remove_piece(&self, hash: &Id) -> Result<bool> {
        self.wrote(
            "remove_piece",
            match self.watch.bytes_stay.load(Ordering::Relaxed) {
                true => Err(ceg_store::Error::Full),
                false => self.room().and_then(|()| self.store.remove_piece(hash)),
            },
        )
    }
}

/// Every read, and what has no name of its own above.
impl Deref for CegStore {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.store
    }
}
