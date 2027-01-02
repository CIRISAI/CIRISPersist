//! The index in redb: one file, `index`, that can be deleted at any time.
//!
//! Every key and every value is a byte string, for each type of table costs some 20 KB of code: there are two,
//! lists of keys alone, and maps. A number in a key is one byte that says how many follow, then those, the
//! highest first and none for a leading zero: it sorts as numbers do, and takes 4 bytes up to 16,777,215.
//!
//! Every commit of the log is one
//! transaction of redb that redb does not sync; `flush` is one that it does. A synced one is in two phases and
//! keeps redb's list of free pages, so an open after a power cut reads as little as any other.
use super::{
    blocks::{Backend, Blocks, Leave},
    rising, Commit, Fact, Index, Walk,
};
#[cfg(feature = "check")]
use super::{Line, Table};
use crate::{
    files::{
        self,
        noted::{Noted, NotedFile, Places},
        File as _, Files,
    },
    types::{At, Entry, Held, Id, Key, Number, Position, Space},
    Error, Result,
};
use redb::{
    Builder, Database, Durability, ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition,
};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, BinaryHeap},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

/// The file's name.
const FILE: &str = "index";
/// The index's cache where nothing else is said, in bytes: see [`RedbIndex::open_with_cache`].
pub const CACHE: usize = 8 << 20;
type List = TableDefinition<'static, &'static [u8], ()>;
type Map = TableDefinition<'static, &'static [u8], &'static [u8]>;

/// Number → what `row_bytes` makes of it.
const ROWS: Map = TableDefinition::new("rows");
/// Row id, number.
const VOICES: List = TableDefinition::new("voices");
/// Statement id → number.
const STATEMENTS: Map = TableDefinition::new("statements");
/// Named row id, number.
const NAMED: List = TableDefinition::new("named");
/// Key, number.
const KEYS: List = TableDefinition::new("keys");
/// Key, the first 8 bytes of the row id, number: `Reading::by_row`. The rest of the id is with the number.
const BY_ROW: List = TableDefinition::new("by row");
/// Room, family, number: beside the other keys, since the store does not know which of them is a room.
const ROOMS: List = TableDefinition::new("rooms");
/// Missing row id, number.
const WAITING: List = TableDefinition::new("waiting");
/// Number → the rules' version, then the proof.
const PROOFS: Map = TableDefinition::new("proofs");
/// Space, key → place.
const FACTS: Map = TableDefinition::new("facts");
/// Two values: under no key, see `Meta`, and under [`LOG`].
const META: Map = TableDefinition::new("meta");
/// The key of the log that the index is tied to. There is none before it is, nor in a file of an older program.
const LOG: &[u8] = b"log";

/// Bytes side by side.
fn join<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut all = [0; N];
    for (to, from) in all.iter_mut().zip(parts.iter().copied().flatten()) {
        *to = *from;
    }
    all
}

/// A big-endian number.
fn be(b: &[u8]) -> u64 {
    b.iter().fold(0, |n, x| n << 8 | u64::from(*x))
}

/// A prefix, then a number as keys have it.
fn numbered(prefix: &[u8], number: Number) -> Vec<u8> {
    let zeros = number.leading_zeros() as usize / 8;
    [prefix, &[8 - zeros as u8], &number.to_be_bytes()[zeros..]].concat()
}

/// The number behind a prefix of this length.
fn number_at(key: &[u8], prefix: usize) -> Number {
    be(key.get(prefix + 1..).unwrap_or_default())
}

/// Behind every number under a prefix. The prefix itself is before them.
fn behind(prefix: &[u8]) -> Vec<u8> {
    [prefix, &[0xFF]].concat()
}

fn at_bytes(at: At) -> [u8; 12] {
    join(&[&at.segment.to_be_bytes(), &at.offset.to_be_bytes(), &at.len.to_be_bytes()])
}

fn at_from(b: &[u8]) -> At {
    At { segment: be(&b[..4]) as u32, offset: be(&b[4..8]) as u32, len: be(&b[8..12]) as u32 }
}

/// place [12] · erased [1] · first held [8] · statement [32] · row [32]
const ROW: usize = 85;

fn row_bytes(h: &Held) -> [u8; ROW] {
    join(&[&at_bytes(h.at), &[h.erased.into()], &h.first_held.to_be_bytes(), &h.statement, &h.row])
}

fn row_from(number: Number, b: &[u8]) -> Held {
    let b: [u8; ROW] = join(&[b]);
    Held {
        number,
        at: at_from(&b[..12]),
        erased: b[12] != 0,
        first_held: be(&b[13..21]),
        statement: join(&[&b[21..53]]),
        row: join(&[&b[53..]]),
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Meta {
    covers: Position,
    covers_facts: Position,
    rule_version: u64,
    /// The highest number it has.
    last: Number,
    /// The log it is tied to. It is not among the bytes below.
    log: u64,
}

impl Meta {
    fn bytes(&self) -> [u8; 32] {
        let p = |p: Position| (u64::from(p.segment) << 32 | u64::from(p.offset)).to_be_bytes();
        join(&[&p(self.covers), &p(self.covers_facts), &self.rule_version.to_be_bytes(), &self.last.to_be_bytes()])
    }
    fn from(b: &[u8]) -> Self {
        let b: [u8; 32] = join(&[b]);
        let p = |b: &[u8]| Position { segment: be(&b[..4]) as u32, offset: be(&b[4..]) as u32 };
        Meta {
            covers: p(&b[..8]),
            covers_facts: p(&b[8..16]),
            rule_version: be(&b[16..24]),
            last: be(&b[24..]),
            log: 0,
        }
    }
}

/// An error on its way out of redb.
struct Fault(Error);

macro_rules! faults {
    ($($e:ty),*) => {$(
        impl From<$e> for Fault {
            fn from(e: $e) -> Self {
                Fault(ours(e.into()))
            }
        }
    )*};
}
faults!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
    redb::SetDurabilityError
);

/// Our own error out of redb's, where the file layer or `blocks` gave it.
fn ours(e: redb::Error) -> Error {
    match e {
        redb::Error::Io(e) => e.downcast::<Error>().unwrap_or_else(Error::Io),
        redb::Error::PreviousIo | redb::Error::DatabaseClosed => Error::Stopped,
        redb::Error::Corrupted(_) => damaged(),
        e => Error::Io(std::io::Error::other(e.to_string())),
    }
}

fn damaged() -> Error {
    Error::Damaged { file: FILE.into(), at: 0 }
}

type Done<T> = std::result::Result<T, Fault>;

/// redb, and its file below it.
type Opened<F> = (Database, Arc<Blocks<NotedFile<<F as Files>::File>>>);

/// The index in redb over a [`Files`].
pub struct RedbIndex<F: Files> {
    files: Noted<F>,
    cache: usize,
    /// `None` only when a `reset` or an `open_again` failed half way, or an open found no room to begin one.
    db: Option<Database>,
    meta: Meta,
    /// Something was added since the last flush.
    unsafe_yet: AtomicBool,
    stopped: AtomicBool,
    leave: Leave,
    thrown_away: Option<Error>,
}

impl<F: Files> RedbIndex<F> {
    /// Open the index, or begin a new one if it is not there or does not open. Nothing is repaired: the log
    /// has all of it. The caller compares `covers` with its log and its rule.
    ///
    /// No room to begin one is no error here: that is an index that covers nothing, under rule 0, and is stopped, and its `reset` says
    /// [`Error::Full`] until there is room. [`Index::thrown_away`] says as ever why the old one was not used.
    pub fn open(files: F) -> Result<Self> {
        Self::open_with_cache(files, CACHE)
    }

    /// The same with another size of redb's cache of the index's pages, in bytes. It is a bound on what the open
    /// index keeps in memory, not taken at once; [`CACHE`] is what [`RedbIndex::open`] takes.
    ///
    /// No size is too small, so none is an error: with 0 every page comes from the file each time, and all
    /// answers are the same. What a small one costs, with 100,000 rows (`tests/index_cache.rs` measures it):
    ///
    /// | cache | reads of the file for `held` | for a put of one row | KB written for that put | memory |
    /// |---|---|---|---|---|
    /// | 0 | 15 | 116 | 309 | 0.5 MB |
    /// | 64 KB | 7.6 | 78 | 278 | 0.6 MB |
    /// | 1 MB | 3.7 | 23 | 110 | 1.6 MB |
    /// | 8 MB | 2.0 | 6 | 57 | 9 MB |
    /// | 32 MB | 0.01 | 2 | 57 | 34 MB |
    ///
    /// The reads cost little while the system has the file in its own memory, and a read of the disk each when
    /// it has not. The bytes written wear a phone's memory: below 1 MB they are the reason to take more.
    pub fn open_with_cache(files: F, cache: usize) -> Result<Self> {
        let mut index = Self::look(files, cache)?;
        if index.db.is_none() {
            match Self::fresh(&index.files, cache, &index.leave, 0) {
                Ok((db, meta)) => index.begin(db, meta),
                // no error of opening: it covers nothing, says why the old one was not used, and `reset` says `Full`
                Err(Error::Full) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(index)
    }

    /// Open the index that is there, and change no file if it is of no use or there is none: then this is an index that covers nothing,
    /// under rule 0, and is stopped. [`Index::thrown_away`] says why it was not used, though it is still there, and `reset` deletes it and
    /// begins a new one. So whoever has to remember the reason can write it down first.
    pub fn look(files: F, cache: usize) -> Result<Self> {
        let (files, leave) = (Noted::new(Arc::new(files)), Leave::default());
        let mut thrown_away = None;
        let (db, meta) = match Self::existing(&files, cache, &leave) {
            Ok(Some((db, meta))) => (Some(db), meta),
            // the two states of "not usable": there is no index yet, or this one is of no use
            not => {
                thrown_away = not.err();
                (None, Meta::default())
            }
        };
        let stopped = AtomicBool::new(db.is_none());
        Ok(RedbIndex { files, cache, db, meta, unsafe_yet: AtomicBool::new(false), stopped, leave, thrown_away })
    }

    fn database(files: &Noted<F>, file: NotedFile<F::File>, cache: usize, leave: &Leave) -> Done<Opened<F>> {
        // Compare all the sums before redb is given anything: see `Blocks::open`. In a program that a panic ends this is done on
        // every volume, for there nothing catches redb's panic on a mix of two times, and as the file stays as it is the
        // program would end at every start. The price: 4 KB read at each open for every 4 MB of the index, and of 13,548 cuts in
        // the middle of a flush 321 cost a sound index, which is made again from the log (13.1 s for 1,000,000 rows of
        // 600 bytes). With it the proofs are gone, for the log has none, and the host makes them again. And if the log has lost
        // facts, the names that only that index had go too: `facts_lost` turns true and the count of losses rises, though
        // nothing more is damaged. It does not help against a panic for another reason, nor against a mix that comes about while the
        // store runs.
        let distrust = files.durability() != files::Durability::Synced || cfg!(panic = "abort");
        let blocks = Arc::new(Blocks::open(file, FILE, leave.clone(), distrust).map_err(Fault)?);
        let mut builder = Builder::new();
        // redb's repair reads the whole file several times. Every commit here is one that needs none
        builder.set_cache_size(cache).set_repair_callback(|repair| repair.abort());
        Ok((builder.create_with_backend(Backend(blocks.clone()))?, blocks))
    }

    /// A panic of redb is an error here like any other. One is known, on a file that is a mix of two times, as a drive leaves
    /// it that says `Synced` and lies: `what_a_volume_that_lies_costs` in `tests/proof_few_syncs.rs`. Where a panic ends the
    /// process nothing catches it.
    ///
    /// Unless it gives an index it has changed nothing in the file, and closing redb changes nothing any more: see [`Blocks::accept`].
    fn existing(files: &Noted<F>, cache: usize, leave: &Leave) -> Result<Option<(Database, Meta)>> {
        let Some(file) = files.open(FILE, false)? else { return Ok(None) };
        // emptied, for it was damaged or a sync of it failed: redb would begin a new one in it
        if file.size()? == 0 {
            return Err(damaged());
        }
        let read = || -> Done<_> {
            let (db, blocks) = Self::database(files, file, cache, leave)?;
            let table = db.begin_read()?.open_table(META)?;
            let log = table.get(LOG)?.map_or(0, |b| be(b.value()));
            let meta = table.get(&[][..])?.map(|b| Meta { log, ..Meta::from(b.value()) });
            let Some(meta) = meta else { return Ok(None) };
            blocks.accept().map_err(Fault)?;
            Ok(Some((db, meta)))
        };
        catch_unwind(AssertUnwindSafe(read))
            .unwrap_or_else(|_| Err(Fault(Error::Invalid("the index's engine panicked on its file"))))
            .map_err(|e| e.0)
    }

    /// Throw away what is there and make an empty index.
    fn fresh(files: &Noted<F>, cache: usize, leave: &Leave, rule_version: u64) -> Result<(Database, Meta)> {
        files.delete(FILE)?;
        let file = files.open(FILE, true)?.ok_or(Error::Invalid("a file that was created is not there"))?;
        let meta = Meta { rule_version, ..Meta::default() };
        let make = || -> Done<_> {
            let (db, _) = Self::database(files, file, cache, leave)?;
            let mut t = db.begin_write()?;
            t.set_quick_repair(true);
            t.open_table(ROWS)?;
            t.open_table(VOICES)?;
            t.open_table(STATEMENTS)?;
            t.open_table(NAMED)?;
            t.open_table(KEYS)?;
            t.open_table(BY_ROW)?;
            t.open_table(ROOMS)?;
            t.open_table(WAITING)?;
            t.open_table(PROOFS)?;
            t.open_table(FACTS)?;
            t.open_table(META)?.insert(&[][..], &meta.bytes()[..])?;
            t.commit()?;
            Ok(db)
        };
        let made = make();
        if made.is_err() {
            // else the next open takes what was begun for an index that broke
            let _ = files.delete(FILE);
        }
        Ok((made.map_err(|e| e.0)?, meta))
    }

    /// redb writes when it is closed, and can panic there too if it is broken. That is of no use to anybody: nothing
    /// that was not flushed is safe.
    fn close(&mut self) {
        let db = self.db.take();
        let _ = catch_unwind(AssertUnwindSafe(|| drop(db)));
    }

    fn begin(&mut self, db: Database, meta: Meta) {
        (self.db, self.meta) = (Some(db), meta);
        self.unsafe_yet.store(false, Ordering::Relaxed);
        self.stopped.store(false, Ordering::Relaxed);
    }

    /// Run something on the database, and stop at its first error.
    fn with<T>(&self, f: impl FnOnce(&Database) -> Done<T>) -> Result<T> {
        let db = match &self.db {
            Some(db) if !self.stopped.load(Ordering::Relaxed) => db,
            _ => return Err(Error::Stopped),
        };
        f(db).map_err(|Fault(e)| {
            self.stopped.store(true, Ordering::Relaxed);
            e
        })
    }

    fn read<T>(&self, f: impl FnOnce(ReadTransaction) -> Done<T>) -> Result<T> {
        self.with(|db| f(db.begin_read()?))
    }

    /// The rows whose numbers end the keys of a table, under one prefix.
    fn listed(&self, table: List, prefix: &[u8], newest_first: bool, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.read(|t| {
            let (rows, table) = (t.open_table(ROWS)?, t.open_table(table)?);
            let mut keys = table.range(prefix..&behind(prefix)[..])?;
            while let Some(key) = if newest_first { keys.next_back() } else { keys.next() } {
                if f(held(&rows, number_at(key?.0.value(), prefix.len()))?) == Walk::Stop {
                    break;
                }
            }
            Ok(())
        })
    }
}

impl<F: Files> Drop for RedbIndex<F> {
    fn drop(&mut self) {
        self.close();
    }
}

fn held(rows: &impl ReadableTable<&'static [u8], &'static [u8]>, number: Number) -> Done<Held> {
    find(rows, number)?.ok_or(Fault(damaged()))
}

fn find(rows: &impl ReadableTable<&'static [u8], &'static [u8]>, number: Number) -> Done<Option<Held>> {
    Ok(rows.get(&numbered(&[], number)[..])?.map(|b| row_from(number, b.value())))
}

/// Apply a commit in one transaction. What the index then says of itself.
fn apply(db: &Database, commit: &Commit, mut meta: Meta) -> Done<Meta> {
    let mut t = db.begin_write()?;
    t.set_durability(Durability::None)?;
    {
        let mut rows = t.open_table(ROWS)?;
        let mut voices = t.open_table(VOICES)?;
        if !commit.entries.is_empty() {
            let mut statements = t.open_table(STATEMENTS)?;
            let mut named = t.open_table(NAMED)?;
            let mut keys = t.open_table(KEYS)?;
            let mut by_row = t.open_table(BY_ROW)?;
            let mut rooms = t.open_table(ROOMS)?;
            let mut waiting = t.open_table(WAITING)?;
            for e in &commit.entries {
                let Entry { number, statement, row, first_held, at, .. } = *e;
                meta.last = number;
                let held = Held { number, statement, row, first_held, at, erased: false };
                rows.insert(&numbered(&[], number)[..], &row_bytes(&held)[..])?;
                voices.insert(&numbered(&e.row, number)[..], ())?;
                if statements.get(&e.statement[..])?.is_none() {
                    statements.insert(&e.statement[..], &numbered(&[], number)[..])?;
                }
                // nobody waits for this row any more
                waiting.retain_in(&e.row[..]..&behind(&e.row)[..], |_, ()| false)?;
                for name in &e.reading.names {
                    named.insert(&numbered(name, number)[..], ())?;
                    if voices.range(&name[..]..&behind(name)[..])?.next().transpose()?.is_none() {
                        waiting.insert(&numbered(name, number)[..], ())?;
                    }
                }
                for key in &e.reading.keys {
                    keys.insert(&numbered(key, number)[..], ())?;
                }
                for key in &e.reading.by_row {
                    by_row.insert(&numbered(&key_row(key, row_begins(&row)), number)[..], ())?;
                }
                if let Some((room, family)) = &e.reading.room {
                    rooms.insert(&numbered(&room_family(room, *family), number)[..], ())?;
                }
            }
        }
        if !(commit.erased.is_empty() && commit.erased_voices.is_empty()) {
            let mut proofs = t.open_table(PROOFS)?;
            let mut erased = commit.erased_voices.clone();
            for row in &commit.erased {
                for key in voices.range(&row[..]..&behind(row)[..])? {
                    erased.push(number_at(key?.0.value(), row.len()));
                }
            }
            for number in erased {
                // one it does not have is passed over
                let Some(mut held) = find(&rows, number)? else { continue };
                held.erased = true;
                rows.insert(&numbered(&[], number)[..], &row_bytes(&held)[..])?;
                proofs.remove(&numbered(&[], number)[..])?;
            }
        }
        if !commit.facts.is_empty() {
            let mut facts = t.open_table(FACTS)?;
            for fact in &commit.facts {
                match fact {
                    Fact::Put(space, key, at) => _ = facts.insert(&fact_key(*space, key)[..], &at_bytes(*at)[..])?,
                    Fact::Deleted(space, key) => _ = facts.remove(&fact_key(*space, key)[..])?,
                }
            }
        }
        for (number, at) in &commit.moved {
            // one it does not have is passed over
            let Some(held) = find(&rows, *number)? else { continue };
            if held.at != *at {
                rows.insert(&numbered(&[], *number)[..], &row_bytes(&Held { at: *at, ..held })[..])?;
            }
        }
        (meta.covers, meta.covers_facts) = (commit.covers, commit.covers_facts);
        t.open_table(META)?.insert(&[][..], &meta.bytes()[..])?;
    }
    t.commit()?;
    Ok(meta)
}

/// The length of what is before the number in `BY_ROW`.
const KEY_ROW: usize = 24;

fn key_row(key: &Key, begins: u64) -> [u8; KEY_ROW] {
    join(&[key, &begins.to_be_bytes()])
}

/// The first 8 bytes of a row id: they sort as the id does, but two ids can have the same.
fn row_begins(row: &Id) -> u64 {
    be(&row[..8])
}

/// The length of what is before the number in `ROOMS`.
const ROOM_FAMILY: usize = 18;

fn room_family(room: &Key, family: u16) -> [u8; ROOM_FAMILY] {
    join(&[room, &family.to_be_bytes()])
}

fn fact_key(space: Space, key: &[u8]) -> Vec<u8> {
    [&space.to_be_bytes(), key].concat()
}

impl<F: Files> Index for RedbIndex<F> {
    fn covers(&self) -> (Position, Position, u64) {
        (self.meta.covers, self.meta.covers_facts, self.meta.rule_version)
    }

    fn tied_to(&self) -> u64 {
        self.meta.log
    }

    fn tie(&mut self, log: u64) -> Result<()> {
        self.with(|db| {
            let mut t = db.begin_write()?;
            t.set_durability(Durability::None)?;
            t.open_table(META)?.insert(LOG, &log.to_be_bytes()[..])?;
            Ok(t.commit()?)
        })?;
        self.meta.log = log;
        self.unsafe_yet.store(true, Ordering::Release);
        Ok(())
    }

    fn thrown_away(&self) -> Option<&Error> {
        self.thrown_away.as_ref()
    }

    fn add(&mut self, commit: &Commit) -> Result<()> {
        // a stopped index says so first, whatever it is asked
        self.with(|_| Ok(()))?;
        rising(self.meta.last, &commit.entries)?;
        self.meta = self.with(|db| apply(db, commit, self.meta))?;
        self.unsafe_yet.store(true, Ordering::Release);
        Ok(())
    }

    fn written(&self, go_on: bool) -> Option<Places> {
        // it has one file
        self.files.notes.take(go_on).map(|notes| notes.into_values().flatten().collect())
    }

    #[cfg(feature = "check")]
    fn leave_file(&self, leave: bool) {
        self.leave.set(leave);
    }

    fn flush(&self) -> Result<()> {
        if self.leave.is_set() {
            return Err(Error::Invalid("a flush while the index's file is to be left as it is"));
        }
        self.with(|db| {
            // nothing is added meanwhile, for that takes `&mut self`
            if self.unsafe_yet.load(Ordering::Acquire) {
                let mut t = db.begin_write()?;
                t.set_quick_repair(true);
                t.commit()?;
                self.unsafe_yet.store(false, Ordering::Release);
            }
            Ok(())
        })
    }

    /// redb takes no more after one write that failed, not even when there is room again. So it needs a new `Database`.
    ///
    /// With 1,000,000 rows (1.1 GB, `what_a_full_disk_costs` in `tests/index_measure.rs`) that took 1 to 700 ms and read 0.2 to 4 MB.
    /// It then took thousands of rows on the full disk, for the file had free places. Had it none, all has to fit in the cache:
    /// 53 commits of one row with 8 MB, 2 with 1 MB, and not one commit of 100 rows.
    fn open_again(&mut self) -> Result<()> {
        if self.leave.is_set() {
            return Err(Error::Invalid("opening again while the index's file is to be left as it is"));
        }
        self.close();
        self.meta = Meta::default();
        let (db, meta) = Self::existing(&self.files, self.cache, &self.leave)?.ok_or_else(damaged)?;
        self.begin(db, meta);
        Ok(())
    }

    /// Works on a stopped index too: it begins a new file.
    fn reset(&mut self, rule_version: u64) -> Result<()> {
        if self.leave.is_set() {
            return Err(Error::Invalid("a reset while the index's file is to be left as it is"));
        }
        self.close();
        self.meta = Meta::default();
        let (db, meta) = Self::fresh(&self.files, self.cache, &self.leave, rule_version)?;
        self.begin(db, meta);
        Ok(())
    }

    fn feed(&self, after: Number, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        let Some(from) = after.checked_add(1) else { return Ok(()) };
        self.read(|t| {
            for row in t.open_table(ROWS)?.range(&numbered(&[], from)[..]..)? {
                let (number, row) = row?;
                if f(row_from(number_at(number.value(), 0), row.value())) == Walk::Stop {
                    break;
                }
            }
            Ok(())
        })
    }

    fn voices(&self, row: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.listed(VOICES, row, false, f)
    }

    fn rows_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.read(|t| {
            let mut before = None;
            for key in t.open_table(VOICES)?.range(&from[..]..)? {
                let row: Id = join(&[key?.0.value()]);
                if before == Some(row) {
                    continue;
                }
                before = Some(row);
                if f(&row) == Walk::Stop {
                    break;
                }
            }
            Ok(())
        })
    }

    fn statement(&self, statement: &Id) -> Result<Option<Held>> {
        self.read(|t| {
            let number = t.open_table(STATEMENTS)?.get(&statement[..])?.map(|n| number_at(n.value(), 0));
            number.map(|n| held(&t.open_table(ROWS)?, n)).transpose()
        })
    }

    fn statements_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.read(|t| {
            let (rows, voices) = (t.open_table(ROWS)?, t.open_table(VOICES)?);
            for entry in t.open_table(STATEMENTS)?.range(&from[..]..)? {
                let (id, number) = entry?;
                let id: Id = join(&[id.value()]);
                let first = held(&rows, number_at(number.value(), 0))?;
                let mut live = !first.erased;
                if !live {
                    // the first of its numbers is erased: it may have been put again
                    for key in voices.range(&first.row[..]..&behind(&first.row)[..])? {
                        let held = held(&rows, number_at(key?.0.value(), first.row.len()))?;
                        live |= held.statement == id && !held.erased;
                    }
                }
                if live && f(&id) == Walk::Stop {
                    break;
                }
            }
            Ok(())
        })
    }

    fn newest(&self) -> Result<Option<Held>> {
        self.read(|t| find(&t.open_table(ROWS)?, self.meta.last))
    }

    fn namers(&self, named: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.listed(NAMED, named, true, f)
    }

    fn under(&self, key: &Key, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.listed(KEYS, key, true, f)
    }

    /// One walk for each key, side by side. Entries whose row ids begin alike are taken together, for only the
    /// whole ids say their order.
    fn rows_under(&self, keys: &[Key], after: Option<&Id>, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.read(|t| {
            let (rows, by_row) = (t.open_table(ROWS)?, t.open_table(BY_ROW)?);
            let entry = |key: &[u8]| (be(key.get(16..KEY_ROW).unwrap_or_default()), number_at(key, KEY_ROW));
            let mut walks = Vec::with_capacity(keys.len());
            let mut next = BinaryHeap::with_capacity(keys.len());
            for key in keys {
                let from = key_row(key, after.map_or(0, row_begins));
                let mut walk = by_row.range(&from[..]..&behind(&key_row(key, u64::MAX))[..])?;
                if let Some(e) = walk.next() {
                    next.push(Reverse((entry(e?.0.value()), walks.len())));
                    walks.push(walk);
                }
            }
            let mut alike = BTreeSet::new();
            while let Some(Reverse(((begins, number), i))) = next.pop() {
                if let Some(e) = walks[i].next() {
                    next.push(Reverse((entry(e?.0.value()), i)));
                }
                let held = held(&rows, number)?;
                if !held.erased && after.is_none_or(|a| held.row > *a) {
                    alike.insert(held.row);
                }
                if next.peek().is_none_or(|n| n.0 .0 .0 != begins) {
                    for row in std::mem::take(&mut alike) {
                        if f(&row) == Walk::Stop {
                            return Ok(());
                        }
                    }
                }
            }
            Ok(())
        })
    }

    /// One walk for each family, side by side, always taking the smallest number next.
    fn room(&self, room: &Key, families: &[u16], f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.read(|t| {
            let (rows, rooms) = (t.open_table(ROWS)?, t.open_table(ROOMS)?);
            let mut walks = Vec::with_capacity(families.len());
            let mut next = BinaryHeap::with_capacity(families.len());
            for family in families {
                let prefix = room_family(room, *family);
                let mut walk = rooms.range(&prefix[..]..&behind(&prefix)[..])?;
                if let Some(key) = walk.next() {
                    next.push(Reverse((number_at(key?.0.value(), ROOM_FAMILY), walks.len())));
                    walks.push(walk);
                }
            }
            // a family given twice gives its numbers twice
            let mut before = 0;
            while let Some(Reverse((number, i))) = next.pop() {
                if let Some(key) = walks[i].next() {
                    next.push(Reverse((number_at(key?.0.value(), ROOM_FAMILY), i)));
                }
                if number != before && f(held(&rows, number)?) == Walk::Stop {
                    break;
                }
                before = number;
            }
            Ok(())
        })
    }

    fn waiting(&self, missing: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.listed(WAITING, missing, false, f)
    }

    fn proof(&self, number: Number) -> Result<Option<(u64, Vec<u8>)>> {
        self.read(|t| {
            let proof = t.open_table(PROOFS)?.get(&numbered(&[], number)[..])?;
            Ok(proof.and_then(|b| b.value().split_at_checked(8).map(|(rules, proof)| (be(rules), proof.to_vec()))))
        })
    }

    fn set_proofs(&mut self, proofs: &[(Number, u64, &[u8])]) -> Result<()> {
        let live = self.read(|t| {
            let rows = t.open_table(ROWS)?;
            proofs.iter().map(|p| Ok(find(&rows, p.0)?.map(|h| !h.erased))).collect::<Done<Option<Vec<bool>>>>()
        })?;
        let Some(live) = live else {
            return Err(Error::Invalid("a proof for a number the index does not have"));
        };
        self.with(|db| {
            let mut t = db.begin_write()?;
            t.set_durability(Durability::None)?;
            {
                let mut table = t.open_table(PROOFS)?;
                for ((number, rules, proof), _) in proofs.iter().zip(live).filter(|p| p.1) {
                    table.insert(&numbered(&[], *number)[..], &[&rules.to_be_bytes(), *proof].concat()[..])?;
                }
            }
            t.commit()?;
            Ok(())
        })?;
        self.unsafe_yet.store(true, Ordering::Release);
        Ok(())
    }

    fn proofs_under(&self, rules: u64, after: Number, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        let Some(from) = after.checked_add(1) else { return Ok(()) };
        self.read(|t| {
            let rows = t.open_table(ROWS)?;
            for proof in t.open_table(PROOFS)?.range(&numbered(&[], from)[..]..)? {
                let (number, proof) = proof?;
                let under = proof.value().starts_with(&rules.to_be_bytes());
                if under && f(held(&rows, number_at(number.value(), 0))?) == Walk::Stop {
                    break;
                }
            }
            Ok(())
        })
    }

    fn fact(&self, space: Space, key: &[u8]) -> Result<Option<At>> {
        self.read(|t| Ok(t.open_table(FACTS)?.get(&fact_key(space, key)[..])?.map(|at| at_from(at.value()))))
    }

    fn facts(&self, space: Space, from: &[u8], f: &mut dyn FnMut(&[u8], At) -> Walk) -> Result<()> {
        self.read(|t| {
            for fact in t.open_table(FACTS)?.range(&fact_key(space, from)[..]..)? {
                let (key, at) = fact?;
                match key.value().strip_prefix(&space.to_be_bytes()) {
                    Some(key) if f(key, at_from(at.value())) == Walk::On => {}
                    _ => break,
                }
            }
            Ok(())
        })
    }

    fn all_facts(&self, f: &mut dyn FnMut(Space, &[u8], At) -> Walk) -> Result<()> {
        self.read(|t| {
            for fact in t.open_table(FACTS)?.iter()? {
                let (key, at) = fact?;
                let (space, key) = key.value().split_first_chunk().ok_or(Fault(damaged()))?;
                if f(Space::from_be_bytes(*space), key, at_from(at.value())) == Walk::Stop {
                    break;
                }
            }
            Ok(())
        })
    }

    /// The engine keeps both numbers, so this reads next to nothing.
    fn counts(&self) -> Result<(u64, u64)> {
        self.read(|t| Ok((t.open_table(ROWS)?.len()?, t.open_table(FACTS)?.len()?)))
    }

    #[cfg(feature = "check")]
    fn lines(&self, table: Table, f: &mut dyn FnMut(Line) -> Walk) -> Result<()> {
        let map = match table {
            Table::Statements => STATEMENTS,
            Table::Proofs => PROOFS,
            Table::Facts => FACTS,
            Table::Voices => return self.list_lines(VOICES, f, |k| Some(Line::Voice(whole(k, 32)?, last(k, 32)?))),
            Table::Names => return self.list_lines(NAMED, f, |k| Some(Line::Name(whole(k, 32)?, last(k, 32)?))),
            Table::Keys => return self.list_lines(KEYS, f, |k| Some(Line::Key(whole(k, 16)?, last(k, 16)?))),
            Table::ByRow => {
                let line = |k: &[u8]| Some(Line::ByRow(whole(k, 16)?, be(k.get(16..24)?), last(k, KEY_ROW)?));
                return self.list_lines(BY_ROW, f, line);
            }
            Table::Rooms => {
                let line = |k: &[u8]| Some(Line::Room(whole(k, 16)?, be(k.get(16..18)?) as u16, last(k, ROOM_FAMILY)?));
                return self.list_lines(ROOMS, f, line);
            }
            Table::Waiting => return self.list_lines(WAITING, f, |k| Some(Line::Waiting(whole(k, 32)?, last(k, 32)?))),
        };
        let line = |k: &[u8], v: &[u8]| {
            Some(match table {
                Table::Statements if k.len() == 32 => Line::Statement(whole(k, 32)?, last(v, 0)?),
                Table::Proofs => Line::Proof(last(k, 0)?, be(v.get(..8)?), v.get(8..)?.to_vec()),
                Table::Facts if v.len() == 12 => Line::Fact(be(k.get(..2)?) as Space, k.get(2..)?.to_vec(), at_from(v)),
                _ => return None,
            })
        };
        self.read(|t| {
            for entry in t.open_table(map)?.iter()? {
                let (k, v) = entry?;
                if f(line(k.value(), v.value()).ok_or(Fault(damaged()))?) == Walk::Stop {
                    break;
                }
            }
            Ok(())
        })
    }
}

/// The first bytes of a key, and the number behind them: `None` if they cannot be of any entry.
#[cfg(feature = "check")]
fn whole<const N: usize>(key: &[u8], len: usize) -> Option<[u8; N]> {
    key.get(..len)?.try_into().ok()
}

#[cfg(feature = "check")]
fn last(key: &[u8], prefix: usize) -> Option<Number> {
    let number = number_at(key, prefix);
    (key.get(prefix..)? == numbered(&[], number)).then_some(number)
}

#[cfg(feature = "check")]
impl<F: Files> RedbIndex<F> {
    fn list_lines(
        &self,
        table: List,
        f: &mut dyn FnMut(Line) -> Walk,
        line: impl Fn(&[u8]) -> Option<Line>,
    ) -> Result<()> {
        self.read(|t| {
            for entry in t.open_table(table)?.iter()? {
                if f(line(entry?.0.value()).ok_or(Fault(damaged()))?) == Walk::Stop {
                    break;
                }
            }
            Ok(())
        })
    }
}
