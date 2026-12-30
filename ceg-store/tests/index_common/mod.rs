//! What the index's tests share: a disk in memory that records, cuts and fails; the same over `std::fs`;
//! random commits; and everything an index says, as text to compare.
#![allow(dead_code)]
use ceg_store::{
    files::{Durability, File, Files},
    index::{Commit, Fact, Index, Walk},
    sim::{SimFile, SimFiles},
    types::{At, Entry, Id, Key, Number, Position, Reading},
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    io::{Read, Seek, SeekFrom, Write as _},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
};

/// splitmix64: the same numbers on every system.
#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Below `n`.
    pub fn to(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn one_in(&mut self, n: u64) -> bool {
        self.to(n) == 0
    }
}

/// The seed of a workload. With `SHIFT=1`, `2`, .. every test has other workloads than in a plain run, as with `seeded` of the
/// store's tests: what finds a mistake only without that rests on luck. What makes the ids and the rows is not shifted, nor a
/// disk that is known by its number.
pub fn shifted(seed: u64) -> u64 {
    seed.wrapping_add(env("SHIFT", 0) * 1_000_003)
}

pub fn env(name: &str, or: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(or)
}

// ---------------------------------------------------------------------------------------------- disks

/// One operation that changed the disk.
#[derive(Clone, Debug)]
pub enum Op {
    Create(String),
    Delete(String),
    Write(String, u64, Vec<u8>),
    Truncate(String, u64),
    Sync(String),
}

/// What fails, at the read, write or sync with this number; a full disk stays full.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault {
    /// Nothing more fits: a write that makes the file longer fails.
    Full,
    /// A write arrives in part and fails.
    Short,
    /// A sync fails.
    Sync,
    /// A read fails.
    Read,
    /// One bit of what is read is wrong, once.
    Flip(u64),
}

impl Fault {
    /// The place of what it hits in `Disk::count`.
    pub fn kind(self) -> usize {
        match self {
            Fault::Read | Fault::Flip(_) => 0,
            Fault::Full | Fault::Short => 1,
            Fault::Sync => 2,
        }
    }
}

#[derive(Default)]
pub struct Disk {
    pub files: BTreeMap<String, Vec<u8>>,
    pub ops: Vec<Op>,
    pub record: bool,
    /// Reads, writes, syncs.
    pub count: [u64; 3],
    pub fault: Option<(u64, Fault)>,
    /// The fault happened.
    pub hit: bool,
}

#[derive(Clone, Default)]
pub struct MemFiles(pub Arc<Mutex<Disk>>);

impl MemFiles {
    pub fn with(files: BTreeMap<String, Vec<u8>>) -> Self {
        MemFiles(Arc::new(Mutex::new(Disk { files, ..Disk::default() })))
    }
    pub fn recording() -> Self {
        let m = Self::default();
        m.disk().record = true;
        m
    }
    pub fn disk(&self) -> MutexGuard<'_, Disk> {
        self.0.lock().unwrap()
    }
}

pub struct MemFile(MemFiles, String);

impl Disk {
    fn note(&mut self, op: impl FnOnce() -> Op) {
        if self.record {
            self.ops.push(op());
        }
    }
    /// Count one operation of a kind; the fault, if it is due.
    fn step(&mut self, kind: usize) -> Option<Fault> {
        self.count[kind] += 1;
        let now = self.count[kind];
        let due = |(at, f): &(u64, Fault)| f.kind() == kind && (now == *at || *f == Fault::Full && now > *at);
        self.fault.filter(due).map(|f| f.1)
    }
    pub fn apply(&mut self, op: &Op) {
        match op {
            Op::Create(n) => _ = self.files.entry(n.clone()).or_default(),
            Op::Delete(n) => _ = self.files.remove(n),
            Op::Write(n, at, b) => {
                let Some(f) = self.files.get_mut(n) else { return };
                let end = *at as usize + b.len();
                if f.len() < end {
                    f.resize(end, 0);
                }
                f[*at as usize..end].copy_from_slice(b);
            }
            Op::Truncate(n, len) => {
                if let Some(f) = self.files.get_mut(n) {
                    f.resize(*len as usize, 0);
                }
            }
            Op::Sync(_) => {}
        }
    }
    fn run(&mut self, op: Op) {
        self.apply(&op);
        self.note(|| op);
    }
}

impl Files for MemFiles {
    type File = MemFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<MemFile>> {
        let mut d = self.disk();
        if !d.files.contains_key(name) {
            if !create {
                return Ok(None);
            }
            d.run(Op::Create(name.into()));
        }
        Ok(Some(MemFile(self.clone(), name.into())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.disk().run(Op::Delete(name.into()));
        Ok(())
    }
    // no test asks this one
    fn names(&self, _: &str) -> Result<Option<Vec<String>>> {
        Ok(None)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::Synced
    }
}

impl File for MemFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        let mut d = self.0.disk();
        let fault = d.step(0);
        let f = d.files.get(&self.1).ok_or(Error::Io(std::io::ErrorKind::NotFound.into()))?;
        let from = f.get((at as usize).min(f.len())..).unwrap_or_default();
        let n = from.len().min(buf.len());
        buf[..n].copy_from_slice(&from[..n]);
        match fault {
            Some(Fault::Read) => {
                d.hit = true;
                return Err(Error::Io(std::io::Error::other("a read that fails")));
            }
            Some(Fault::Flip(bit)) if n > 0 => {
                buf[(bit / 8) as usize % n] ^= 1 << (bit % 8);
                d.hit = true;
            }
            _ => {}
        }
        Ok(n)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let mut d = self.0.disk();
        let write = |b: &[u8]| Op::Write(self.1.clone(), at, b.to_vec());
        match d.step(1) {
            Some(Fault::Full) if at as usize + buf.len() > d.files.get(&self.1).map_or(0, Vec::len) => {
                d.hit = true;
                d.run(write(&buf[..buf.len() / 3]));
                Err(Error::Full)
            }
            Some(Fault::Short) => {
                d.hit = true;
                d.run(write(&buf[..buf.len() / 2]));
                Err(Error::Io(std::io::ErrorKind::WriteZero.into()))
            }
            _ => {
                d.run(write(buf));
                Ok(())
            }
        }
    }
    fn sync(&self) -> Result<()> {
        let mut d = self.0.disk();
        if d.step(2) == Some(Fault::Sync) {
            d.hit = true;
            return Err(Error::Io(std::io::Error::other("a sync that fails")));
        }
        d.note(|| Op::Sync(self.1.clone()));
        Ok(())
    }
    fn truncate(&self, len: u64) -> Result<()> {
        let mut d = self.0.disk();
        d.run(Op::Truncate(self.1.clone(), len));
        Ok(())
    }
    fn size(&self) -> Result<u64> {
        Ok(self.0.disk().files.get(&self.1).map_or(0, Vec::len) as u64)
    }
}

/// `Files` over a folder, plainly, and counting: for the tests here only.
#[derive(Clone)]
pub struct StdFiles {
    pub dir: PathBuf,
    /// Bytes read, bytes written, syncs.
    pub io: Arc<Mutex<[u64; 3]>>,
    /// The disk is full: a write that goes past this byte of a file fails.
    pub full: Arc<AtomicU64>,
}

impl StdFiles {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ceg-index-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self::at(dir)
    }
    pub fn at(dir: PathBuf) -> Self {
        std::fs::create_dir_all(&dir).unwrap();
        StdFiles { dir, io: Arc::default(), full: Arc::new(AtomicU64::new(u64::MAX)) }
    }
    pub fn io(&self) -> [u64; 3] {
        *self.io.lock().unwrap()
    }
}

pub struct StdFile(Mutex<std::fs::File>, StdFiles);

impl Files for StdFiles {
    type File = StdFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<StdFile>> {
        let path = self.dir.join(name);
        match std::fs::OpenOptions::new().read(true).write(true).create(create).truncate(false).open(path) {
            Ok(f) => Ok(Some(StdFile(Mutex::new(f), self.clone()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn delete(&self, name: &str) -> Result<()> {
        match std::fs::remove_file(self.dir.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
    // no test asks this one
    fn names(&self, _: &str) -> Result<Option<Vec<String>>> {
        Ok(None)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::Synced
    }
}

impl File for StdFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        let mut f = self.0.lock().unwrap();
        f.seek(SeekFrom::Start(at))?;
        let mut n = 0;
        while n < buf.len() {
            match f.read(&mut buf[n..])? {
                0 => break,
                m => n += m,
            }
        }
        self.1.io.lock().unwrap()[0] += n as u64;
        Ok(n)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let mut f = self.0.lock().unwrap();
        if at + buf.len() as u64 > self.1.full.load(Ordering::SeqCst) {
            return Err(Error::Full);
        }
        f.seek(SeekFrom::Start(at))?;
        f.write_all(buf)?;
        self.1.io.lock().unwrap()[1] += buf.len() as u64;
        Ok(())
    }
    fn sync(&self) -> Result<()> {
        self.1.io.lock().unwrap()[2] += 1;
        Ok(self.0.lock().unwrap().sync_data()?)
    }
    fn truncate(&self, len: u64) -> Result<()> {
        Ok(self.0.lock().unwrap().set_len(len)?)
    }
    fn size(&self) -> Result<u64> {
        Ok(self.0.lock().unwrap().metadata()?.len())
    }
}

/// The file layer refuses one write or sync of the index, by its number, and says why.
#[derive(Clone)]
pub struct Refuses(pub SimFiles, pub Arc<Mutex<Option<Refusal>>>);
/// Whether it is a sync, how many come before it, and the error.
pub type Refusal = (bool, u32, fn() -> Error);
pub struct RefusesFile(SimFile, Refuses, bool);

impl Refuses {
    fn due(&self, sync: bool) -> Result<()> {
        let mut at = self.1.lock().unwrap();
        match &mut *at {
            Some((s, 0, e)) if *s == sync => {
                let e = e();
                *at = None;
                Err(e)
            }
            Some((s, n, _)) if *s == sync => {
                *n -= 1;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
impl Files for Refuses {
    type File = RefusesFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<RefusesFile>> {
        Ok(self.0.open(name, create)?.map(|f| RefusesFile(f, self.clone(), name == "index")))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        Durability::Synced
    }
}
impl File for RefusesFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.2.then(|| self.1.due(false)).transpose()?;
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.2.then(|| self.1.due(true)).transpose()?;
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

// ------------------------------------------------------------------------------------- random commits

/// Few ids, keys and rooms, so that everything meets everything.
pub fn id(n: u64) -> Id {
    let mut r = Rng(n);
    let mut id = [0; 32];
    id.chunks_mut(8).for_each(|c| c.copy_from_slice(&r.next().to_be_bytes()));
    // neighbours that share all but the last byte, and the two ends
    match n % 16 {
        0 => [0; 32],
        1 => [0xFF; 32],
        2 => join_last(id, 0),
        3 => {
            let mut r = Rng(n - 1);
            id.chunks_mut(8).for_each(|c| c.copy_from_slice(&r.next().to_be_bytes()));
            join_last(id, 1)
        }
        _ => id,
    }
}

fn join_last(mut id: Id, last: u8) -> Id {
    id[31] = last;
    id
}

pub fn key(n: u64) -> Key {
    match n {
        0 => [0; 16],
        1 => [0xFF; 16],
        n => {
            let mut k = [7; 16];
            k[15] = n as u8;
            k
        }
    }
}

pub const FAMILIES: [u16; 5] = [0, 1, 7, 256, u16::MAX];

#[derive(Clone)]
pub struct Maker {
    pub rng: Rng,
    /// How many different rows there are to be named, held and erased.
    pub ids: u64,
    /// The last number given, and where each record is.
    pub last: Number,
    places: BTreeMap<Number, At>,
    at: u32,
    statements: u64,
    /// Which row each statement is of.
    rows: BTreeMap<u64, Id>,
}

impl Maker {
    pub fn new(seed: u64, ids: u64) -> Self {
        Self::exactly(shifted(seed), ids)
    }
    /// The same, whatever `SHIFT` says.
    pub fn exactly(seed: u64, ids: u64) -> Self {
        Maker { rng: Rng(seed), ids, last: 0, places: BTreeMap::new(), at: 0, statements: 0, rows: BTreeMap::new() }
    }
    /// The index was emptied.
    pub fn empty(&mut self) {
        (self.last, self.places) = (0, BTreeMap::new());
    }
    /// Is this the number of a record?
    pub fn has(&self, number: Number) -> bool {
        self.places.contains_key(&number)
    }
    /// One that asks about what `other` made.
    pub fn asking(seed: u64, other: &Maker) -> Self {
        Maker { rng: Rng(shifted(seed)), ..other.clone() }
    }
    pub fn at(&mut self) -> At {
        self.at += 1;
        At { segment: self.at >> 8, offset: self.at << 4, len: 100 + self.rng.to(9000) as u32 }
    }
    pub fn id(&mut self) -> Id {
        id(self.rng.to(self.ids))
    }
    fn many<T>(&mut self, up_to: u64, mut f: impl FnMut(&mut Self) -> T) -> Vec<T> {
        (0..self.rng.to(up_to + 1)).map(|_| f(self)).collect()
    }
    pub fn fact_key(&mut self) -> Vec<u8> {
        self.many(3, |m| [0, 1, 0xFF][m.rng.to(3) as usize])
    }
    pub fn space(&mut self) -> u16 {
        [0, 1, 255, 256, u16::MAX][self.rng.to(5) as usize]
    }
    pub fn entry(&mut self) -> Entry {
        self.statements += 1;
        // now and then a statement that was there before
        let statement = if self.rng.one_in(20) { self.rng.to(self.statements) } else { self.statements };
        let row = self.id();
        let row = *self.rows.entry(statement).or_insert(row);
        // now and then a number is missing
        self.last += if self.rng.one_in(6) { 1 + self.rng.to(4) } else { 1 };
        let at = self.at();
        self.places.insert(self.last, at);
        Entry {
            number: self.last,
            statement: id(1 << 40 | statement << 4 | 5),
            row,
            first_held: self.rng.next(),
            at,
            reading: Reading {
                names: self.many(3, Self::id),
                keys: self.many(3, |m| key(m.rng.to(6))),
                by_row: self.many(3, |m| key(m.rng.to(4))),
                room: (!self.rng.one_in(3)).then(|| (key(self.rng.to(4)), FAMILIES[self.rng.to(5) as usize])),
            },
        }
    }
    pub fn commit(&mut self) -> Commit {
        let entries = if self.rng.one_in(4) { vec![] } else { self.many(4, Self::entry) };
        let erased = if self.rng.one_in(5) { self.many(2, Self::id) } else { vec![] };
        // some of the newest too, whose row has others, and numbers that are missing or were never given
        let erased_voices = if self.rng.one_in(6) { self.many(3, |m| m.rng.to(m.last + 4)) } else { vec![] };
        // numbers that are missing or were never given too, and the place a record has already
        let moved = if self.rng.one_in(6) {
            self.many(4, |m| {
                let n = m.rng.to(m.last + 4);
                let at = m.places.get(&n).copied().filter(|_| m.rng.one_in(3)).unwrap_or_else(|| m.at());
                m.places.entry(n).and_modify(|x| *x = at);
                (n, at)
            })
        } else {
            vec![]
        };
        let facts = if self.rng.one_in(3) {
            self.many(4, |m| {
                let (space, key) = (m.space(), m.fact_key());
                if m.rng.one_in(3) {
                    Fact::Deleted(space, key)
                } else {
                    Fact::Put(space, key, m.at())
                }
            })
        } else {
            vec![]
        };
        // each commit has a position of its own: it is how a test knows which one an index is at
        self.at += 1;
        let covers = Position { segment: 1 + (self.at >> 8), offset: self.at };
        Commit {
            entries,
            erased,
            erased_voices,
            facts,
            moved,
            covers,
            covers_facts: Position { segment: self.at, offset: 9 },
        }
    }
}

// ------------------------------------------------------------------------------------ what it says

/// Collect what a walk gives, up to `limit`.
fn list<T: std::fmt::Debug>(
    out: &mut String,
    limit: usize,
    walk: impl FnOnce(&mut dyn FnMut(T) -> Walk) -> Result<()>,
) -> Result<()> {
    let mut n = 0;
    walk(&mut |x| {
        n += 1;
        write!(out, " {x:?}").unwrap();
        if n >= limit {
            Walk::Stop
        } else {
            Walk::On
        }
    })?;
    out.push('\n');
    Ok(())
}

/// Every read of the index once, for arguments chosen by `m`.
pub fn some_reads(i: &dyn Index, m: &mut Maker) -> Result<String> {
    let mut s = format!("{:?}\n", i.covers());
    let limit = [1, 2, 5, usize::MAX][m.rng.to(4) as usize];
    let from = match m.rng.to(20) {
        0 => Number::MAX,
        1 => 0,
        _ => (m.last + 1).saturating_sub(m.rng.to(12)),
    };
    list(&mut s, limit, |f| i.feed(from, f))?;
    let (a, b, c, d) = (m.id(), m.id(), m.id(), m.id());
    list(&mut s, limit, |f| i.voices(&a, f))?;
    list(&mut s, limit, |f| i.rows_from(&b, &mut |r| f(*r)))?;
    let statement = 1 << 40 | m.rng.to(m.statements + 2) << 4 | 5;
    writeln!(s, "{:?}", i.statement(&id(statement))?).unwrap();
    list(&mut s, limit, |f| i.namers(&c, f))?;
    list(&mut s, limit, |f| i.waiting(&d, f))?;
    let (k, room) = (key(m.rng.to(6)), key(m.rng.to(4)));
    list(&mut s, limit, |f| i.under(&k, f))?;
    // these walk long lists: in one step of four, and `everything` asks them all
    if m.rng.one_in(4) {
        let keys = m.many(4, |m| key(m.rng.to(5)));
        let after = m.many(1, Maker::id).pop();
        list(&mut s, limit, |f| i.rows_under(&keys, after.as_ref(), &mut |r| f(*r)))?;
        let statement = id(1 << 40 | m.rng.to(m.statements + 2) << 4 | 5);
        list(&mut s, limit, |f| i.statements_from(&statement, &mut |r| f(*r)))?;
        let rules = m.rng.to(4);
        list(&mut s, limit, |f| i.proofs_under(rules, from, f))?;
    }
    writeln!(s, "{:?}", i.newest()?).unwrap();
    let families = m.many(5, |m| FAMILIES[m.rng.to(5) as usize]);
    list(&mut s, limit, |f| i.room(&room, &families, f))?;
    let n = m.rng.to(m.last + 2);
    writeln!(s, "{:?}", i.proof(n)?).unwrap();
    let (space, key) = (m.space(), m.fact_key());
    writeln!(s, "{:?}", i.fact(space, &key)?).unwrap();
    list(&mut s, limit, |f| i.facts(space, &key, &mut |k, at| f((k.to_vec(), at))))?;
    Ok(s)
}

/// Everything the index says, for rows made by a `Maker` with this many ids.
pub fn everything(i: &dyn Index, ids: u64) -> Result<String> {
    let all = usize::MAX;
    let mut s = format!("{:?}\n", i.covers());
    let (mut statements, mut last) = (BTreeSet::new(), 0);
    list(&mut s, all, |f| {
        i.feed(0, &mut |h| {
            statements.insert(h.statement);
            last = h.number;
            f(h)
        })
    })?;
    list(&mut s, all, |f| i.rows_from(&[0; 32], &mut |r| f(*r)))?;
    for x in 0..ids {
        write!(s, "row {x}").unwrap();
        list(&mut s, all, |f| i.voices(&id(x), f))?;
        list(&mut s, all, |f| i.namers(&id(x), f))?;
        list(&mut s, all, |f| i.waiting(&id(x), f))?;
    }
    for x in statements {
        writeln!(s, "{:?}", i.statement(&x)?.map(|h| h.number)).unwrap();
    }
    for k in 0..6 {
        list(&mut s, all, |f| i.under(&key(k), f))?;
        list(&mut s, all, |f| i.room(&key(k), &FAMILIES, f))?;
    }
    for n in 0..last + 2 {
        writeln!(s, "{:?}", i.proof(n)?).unwrap();
    }
    // one key at a time gives every entry; several at once are in `some_reads`
    for k in 0..4 {
        list(&mut s, all, |f| i.rows_under(&[key(k)], None, &mut |r| f(*r)))?;
    }
    list(&mut s, all, |f| i.statements_from(&[0; 32], &mut |r| f(*r)))?;
    writeln!(s, "{:?}", i.newest()?).unwrap();
    for rules in 0..4 {
        list(&mut s, all, |f| i.proofs_under(rules, 0, f))?;
    }
    for space in [0, 1, 2, 255, 256, u16::MAX - 1, u16::MAX] {
        list(&mut s, all, |f| i.facts(space, &[], &mut |k, at| f((k.to_vec(), at))))?;
    }
    for limit in [all, 1] {
        list(&mut s, limit, |f| i.all_facts(&mut |space, k, at| f((space, k.to_vec(), at))))?;
    }
    Ok(s)
}

/// `lines` without what an index made again from the log does not have: the by-row entries of erased statements.
#[cfg(feature = "check")]
pub fn lines_of_the_log(i: &dyn Index) -> Result<Vec<ceg_store::index::Line>> {
    let mut erased = BTreeSet::new();
    i.feed(0, &mut |h| {
        erased.extend(h.erased.then_some(h.number));
        Walk::On
    })?;
    let mut all = lines(i)?;
    all.retain(|line| !matches!(line, ceg_store::index::Line::ByRow(_, _, n) if erased.contains(n)));
    Ok(all)
}

/// Every entry of every table, which must come in the order of `Line`.
#[cfg(feature = "check")]
pub fn lines(i: &dyn Index) -> Result<Vec<ceg_store::index::Line>> {
    let mut all = vec![];
    for table in ceg_store::index::Table::ALL {
        let from = all.len();
        i.lines(table, &mut |line| {
            all.push(line);
            Walk::On
        })?;
        assert!(all[from..].is_sorted_by(|a, b| a < b), "{table:?} is not in order, or has something twice");
        // and it stops where it is told to
        let mut n = 0;
        i.lines(table, &mut |_| {
            n += 1;
            Walk::Stop
        })?;
        assert_eq!(n, (all.len() - from).min(1));
    }
    Ok(all)
}

/// The highest number it has.
pub fn last_number(i: &dyn Index) -> Result<Number> {
    let mut last = 0;
    i.feed(0, &mut |h| {
        last = h.number;
        Walk::On
    })?;
    Ok(last)
}

/// The first line that differs, for a message one can read.
#[track_caller]
pub fn same(a: &str, b: &str, what: impl std::fmt::Display) {
    if a != b {
        let d = a.lines().zip(b.lines()).enumerate().find(|(_, (a, b))| a != b);
        panic!("{what}: line {d:#?} differs");
    }
}
