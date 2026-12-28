//! The index in redb: one file, `index`, that can be deleted at any time.
//!
//! Every key is a byte string that sorts as it should: numbers are big-endian. Every commit of the log is one
//! transaction of redb that redb does not sync; `flush` is one that it does. A synced one is in two phases and
//! keeps redb's list of free pages, so an open after a power cut reads as little as any other.
use super::{blocks::Blocks, rising, Commit, Fact, Index, Walk};
use crate::{
    files::Files,
    types::{At, Entry, Held, Id, Key, Number, Position, Space},
    Error, Result,
};
use redb::{Builder, Database, Durability, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition};
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    ops::RangeInclusive,
    sync::atomic::{AtomicBool, Ordering},
};

/// The file's name.
const FILE: &str = "index";
/// redb's cache, in bytes.
const CACHE: usize = 8 << 20;
/// A file of another format is thrown away.
const FORMAT: u64 = 1;

/// An id or a missing row's id, then a number.
type IdNumber = [u8; 40];
type Table<K, V> = TableDefinition<'static, K, V>;

const ROWS: Table<u64, &[u8]> = TableDefinition::new("rows");
const VOICES: Table<&IdNumber, ()> = TableDefinition::new("voices");
const STATEMENTS: Table<&Id, u64> = TableDefinition::new("statements");
const NAMED: Table<&IdNumber, ()> = TableDefinition::new("named");
const KEYS: Table<&[u8; 24], ()> = TableDefinition::new("keys");
/// Room, family, number: beside the other keys, since the store does not know which of them is a room.
const ROOMS: Table<&[u8; 26], ()> = TableDefinition::new("rooms");
const WAITING: Table<&IdNumber, ()> = TableDefinition::new("waiting");
/// Number → the rules' version, then the proof.
const PROOFS: Table<u64, &[u8]> = TableDefinition::new("proofs");
/// Space, then key.
const FACTS: Table<&[u8], &[u8; 12]> = TableDefinition::new("facts");
/// One value, at 0: see `Meta`. The tables share few types of keys and values: each type costs some 20 KB of code.
const META: Table<u64, &[u8]> = TableDefinition::new("meta");

/// Bytes side by side.
fn join<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut all = [0; N];
    for (to, from) in all.iter_mut().zip(parts.iter().copied().flatten()) {
        *to = *from;
    }
    all
}

/// The big-endian number at the end of a key, or in a field.
fn be(b: &[u8]) -> u64 {
    b.iter().fold(0, |n, x| n << 8 | u64::from(*x))
}

fn numbered<const N: usize>(prefix: &[u8], number: Number) -> [u8; N] {
    join(&[prefix, &number.to_be_bytes()])
}

/// Every number under a prefix.
fn all<const N: usize>(prefix: &[u8]) -> [[u8; N]; 2] {
    [numbered(prefix, 0), numbered(prefix, Number::MAX)]
}

fn span<const N: usize>(ends: &[[u8; N]; 2]) -> RangeInclusive<&[u8; N]> {
    &ends[0]..=&ends[1]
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
}

impl Meta {
    fn bytes(&self) -> [u8; 40] {
        let p = |p: Position| (u64::from(p.segment) << 32 | u64::from(p.offset)).to_be_bytes();
        join(&[
            &FORMAT.to_be_bytes(),
            &p(self.covers),
            &p(self.covers_facts),
            &self.rule_version.to_be_bytes(),
            &self.last.to_be_bytes(),
        ])
    }
    fn from(b: &[u8; 40]) -> Option<Self> {
        let p = |b: &[u8]| Position { segment: be(&b[..4]) as u32, offset: be(&b[4..]) as u32 };
        (be(&b[..8]) == FORMAT).then(|| Meta {
            covers: p(&b[8..16]),
            covers_facts: p(&b[16..24]),
            rule_version: be(&b[24..32]),
            last: be(&b[32..]),
        })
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

/// The index in redb over a [`Files`].
pub struct RedbIndex<F: Files> {
    files: F,
    cache: usize,
    /// `None` only when a `reset` failed half way.
    db: Option<Database>,
    meta: Meta,
    /// Something was added since the last flush.
    unsafe_yet: AtomicBool,
    stopped: AtomicBool,
}

impl<F: Files> RedbIndex<F> {
    /// Open the index, or begin a new one if it is not there or does not open. Nothing is repaired: the log
    /// has all of it. The caller compares `covers` with its log and its rule.
    pub fn open(files: F) -> Result<Self> {
        Self::open_with_cache(files, CACHE)
    }

    /// The same with another size of redb's cache, in bytes.
    pub fn open_with_cache(files: F, cache: usize) -> Result<Self> {
        let (db, meta) = match Self::existing(&files, cache) {
            Ok(Some(it)) => it,
            // the two states of "not usable": there is no index yet, or this one is of no use
            Ok(None) | Err(_) => Self::fresh(&files, cache, 0)?,
        };
        Ok(RedbIndex {
            files,
            cache,
            db: Some(db),
            meta,
            unsafe_yet: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        })
    }

    fn database(file: F::File, cache: usize) -> Done<Database> {
        let blocks = Blocks::open(file, FILE).map_err(Fault)?;
        let mut builder = Builder::new();
        // redb's repair reads the whole file several times. Every commit here is one that needs none
        builder.set_cache_size(cache).set_repair_callback(|repair| repair.abort());
        Ok(builder.create_with_backend(blocks)?)
    }

    fn existing(files: &F, cache: usize) -> Result<Option<(Database, Meta)>> {
        let Some(file) = files.open(FILE, false)? else { return Ok(None) };
        let read = || -> Done<_> {
            let db = Self::database(file, cache)?;
            let meta = db.begin_read()?.open_table(META)?.get(0)?.and_then(|b| Meta::from(&join(&[b.value()])));
            Ok(meta.map(|meta| (db, meta)))
        };
        read().map_err(|e| e.0)
    }

    /// Throw away what is there and make an empty index.
    fn fresh(files: &F, cache: usize, rule_version: u64) -> Result<(Database, Meta)> {
        files.delete(FILE)?;
        let file = files.open(FILE, true)?.ok_or(Error::Invalid("a file that was created is not there"))?;
        let meta = Meta { rule_version, ..Meta::default() };
        let make = || -> Done<_> {
            let db = Self::database(file, cache)?;
            let mut t = db.begin_write()?;
            t.set_quick_repair(true);
            t.open_table(ROWS)?;
            t.open_table(VOICES)?;
            t.open_table(STATEMENTS)?;
            t.open_table(NAMED)?;
            t.open_table(KEYS)?;
            t.open_table(ROOMS)?;
            t.open_table(WAITING)?;
            t.open_table(PROOFS)?;
            t.open_table(FACTS)?;
            t.open_table(META)?.insert(0, &meta.bytes()[..])?;
            t.commit()?;
            Ok(db)
        };
        Ok((make().map_err(|e| e.0)?, meta))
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
    fn listed<const N: usize>(
        &self,
        table: Table<&'static [u8; N], ()>,
        prefix: &[u8],
        newest_first: bool,
        f: &mut dyn FnMut(Held) -> Walk,
    ) -> Result<()> {
        self.read(|t| {
            let (rows, table) = (t.open_table(ROWS)?, t.open_table(table)?);
            let ends = all(prefix);
            let mut keys = table.range::<&[u8; N]>(span(&ends))?;
            while let Some(key) = if newest_first { keys.next_back() } else { keys.next() } {
                if f(held(&rows, last_number(key?.0.value()))?) == Walk::Stop {
                    break;
                }
            }
            Ok(())
        })
    }
}

fn last_number(key: &[u8]) -> Number {
    be(&key[key.len() - 8..])
}

fn held(rows: &impl ReadableTable<u64, &'static [u8]>, number: Number) -> Done<Held> {
    find(rows, number)?.ok_or(Fault(damaged()))
}

fn find(rows: &impl ReadableTable<u64, &'static [u8]>, number: Number) -> Done<Option<Held>> {
    Ok(rows.get(number)?.map(|b| row_from(number, b.value())))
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
            let mut rooms = t.open_table(ROOMS)?;
            let mut waiting = t.open_table(WAITING)?;
            for e in &commit.entries {
                let Entry { number, statement, row, first_held, at, .. } = *e;
                meta.last = number;
                let held = Held { number, statement, row, first_held, at, erased: false };
                rows.insert(number, &row_bytes(&held)[..])?;
                voices.insert(&numbered(&e.row, number), ())?;
                if statements.get(&e.statement)?.is_none() {
                    statements.insert(&e.statement, number)?;
                }
                // nobody waits for this row any more
                waiting.retain_in::<&IdNumber, _>(span(&all(&e.row)), |_, ()| false)?;
                for name in &e.reading.names {
                    named.insert(&numbered(name, number), ())?;
                    if voices.range::<&IdNumber>(span(&all(name)))?.next().transpose()?.is_none() {
                        waiting.insert(&numbered(name, number), ())?;
                    }
                }
                for key in &e.reading.keys {
                    keys.insert(&numbered(key, number), ())?;
                }
                if let Some((room, family)) = &e.reading.room {
                    rooms.insert(&join(&[room, &family.to_be_bytes(), &number.to_be_bytes()]), ())?;
                }
            }
        }
        if !commit.erased.is_empty() {
            let mut proofs = t.open_table(PROOFS)?;
            for row in &commit.erased {
                for key in voices.range::<&IdNumber>(span(&all(row)))? {
                    let mut held = held(&rows, last_number(key?.0.value()))?;
                    held.erased = true;
                    rows.insert(held.number, &row_bytes(&held)[..])?;
                    proofs.remove(held.number)?;
                }
            }
        }
        if !commit.facts.is_empty() {
            let mut facts = t.open_table(FACTS)?;
            for fact in &commit.facts {
                match fact {
                    Fact::Put(space, key, at) => _ = facts.insert(&fact_key(*space, key)[..], &at_bytes(*at))?,
                    Fact::Deleted(space, key) => _ = facts.remove(&fact_key(*space, key)[..])?,
                }
            }
        }
        for (number, at) in &commit.moved {
            // one it does not have is passed over
            let Some(held) = find(&rows, *number)? else { continue };
            if held.at != *at {
                rows.insert(*number, &row_bytes(&Held { at: *at, ..held })[..])?;
            }
        }
        (meta.covers, meta.covers_facts) = (commit.covers, commit.covers_facts);
        t.open_table(META)?.insert(0, &meta.bytes()[..])?;
    }
    t.commit()?;
    Ok(meta)
}

fn fact_key(space: Space, key: &[u8]) -> Vec<u8> {
    [&space.to_be_bytes(), key].concat()
}

impl<F: Files> Index for RedbIndex<F> {
    fn covers(&self) -> (Position, Position, u64) {
        (self.meta.covers, self.meta.covers_facts, self.meta.rule_version)
    }

    fn add(&mut self, commit: &Commit) -> Result<()> {
        // a stopped index says so first, whatever it is asked
        self.with(|_| Ok(()))?;
        rising(self.meta.last, &commit.entries)?;
        self.meta = self.with(|db| apply(db, commit, self.meta))?;
        self.unsafe_yet.store(true, Ordering::Release);
        Ok(())
    }

    fn flush(&self) -> Result<()> {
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

    /// Works on a stopped index too: it begins a new file.
    fn reset(&mut self, rule_version: u64) -> Result<()> {
        self.db = None;
        self.meta = Meta::default();
        let (db, meta) = Self::fresh(&self.files, self.cache, rule_version)?;
        (self.db, self.meta) = (Some(db), meta);
        self.unsafe_yet.store(false, Ordering::Relaxed);
        self.stopped.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn feed(&self, after: Number, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        let Some(from) = after.checked_add(1) else { return Ok(()) };
        self.read(|t| {
            for row in t.open_table(ROWS)?.range(from..)? {
                let (number, row) = row?;
                if f(row_from(number.value(), row.value())) == Walk::Stop {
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
            for key in t.open_table(VOICES)?.range::<&IdNumber>(&numbered::<40>(from, 0)..)? {
                let row: Id = join(&[&key?.0.value()[..32]]);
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
            let number = t.open_table(STATEMENTS)?.get(statement)?.map(|n| n.value());
            number.map(|n| held(&t.open_table(ROWS)?, n)).transpose()
        })
    }

    fn namers(&self, named: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.listed(NAMED, named, true, f)
    }

    fn under(&self, key: &Key, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.listed(KEYS, key, true, f)
    }

    /// One walk for each family, side by side, always taking the smallest number next.
    fn room(&self, room: &Key, families: &[u16], f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.read(|t| {
            let (rows, rooms) = (t.open_table(ROWS)?, t.open_table(ROOMS)?);
            let mut walks = Vec::with_capacity(families.len());
            let mut next = BinaryHeap::with_capacity(families.len());
            for family in families {
                let mut walk = rooms.range::<&[u8; 26]>(span(&all(&join::<18>(&[room, &family.to_be_bytes()]))))?;
                if let Some(key) = walk.next() {
                    next.push(Reverse((last_number(key?.0.value()), walks.len())));
                    walks.push(walk);
                }
            }
            // a family given twice gives its numbers twice
            let mut before = 0;
            while let Some(Reverse((number, i))) = next.pop() {
                if let Some(key) = walks[i].next() {
                    next.push(Reverse((last_number(key?.0.value()), i)));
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
            let proof = t.open_table(PROOFS)?.get(number)?;
            Ok(proof.and_then(|b| b.value().split_at_checked(8).map(|(rules, proof)| (be(rules), proof.to_vec()))))
        })
    }

    fn set_proof(&mut self, number: Number, rules: u64, proof: &[u8]) -> Result<()> {
        let Some(row) = self.read(|t| find(&t.open_table(ROWS)?, number))? else {
            return Err(Error::Invalid("a proof for a number the index does not have"));
        };
        if row.erased {
            return Ok(());
        }
        self.with(|db| {
            let mut t = db.begin_write()?;
            t.set_durability(Durability::None)?;
            t.open_table(PROOFS)?.insert(number, &[&rules.to_be_bytes(), proof].concat()[..])?;
            t.commit()?;
            Ok(())
        })?;
        self.unsafe_yet.store(true, Ordering::Release);
        Ok(())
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
}
