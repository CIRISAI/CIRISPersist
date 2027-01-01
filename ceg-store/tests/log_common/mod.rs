//! A disk in memory that remembers every operation, and a workload whose every step is known. Only for
//! the log's own tests, until the simulator of part A is there.
#![allow(dead_code)]
use ceg_store::{
    files::{check_name, Durability, File, Files},
    index::{Commit, Fact},
    log::{Change, Current, Damage, Log, PieceWriter, Settings, Tidying, LOOSE, PIECES},
    sim::SimFiles,
    types::{At, Entry, Id, Key, Number, Position, Put, Reading, Rule, Space},
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

/// How many of these are not what there is where nothing happened: **a floor for that**, and not for how often a loop ran, fails a
/// test whose cut or damage does nothing.
pub struct Others<T> {
    whole: T,
    pub n: usize,
}

impl<T: PartialEq> Others<T> {
    pub fn than(whole: T) -> Others<T> {
        Others { whole, n: 0 }
    }
    pub fn see(&mut self, it: &T) {
        self.n += usize::from(*it != self.whole);
    }
}

/// The random numbers of all tests of the log. With `SHIFT=1`, `2`, .. every workload is another one than in a plain run: a test that
/// finds a planted mistake only without it rests on luck. As in `store_common`.
pub struct Rng(pub u64);

fn shift() -> u64 {
    static SHIFT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SHIFT.get_or_init(|| {
        let n: u64 = std::env::var("SHIFT").map_or(0, |n| n.parse().expect("SHIFT is a number"));
        n.wrapping_mul(0xD6E8_FEB8_6659_FD93)
    })
}

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0 ^ shift();
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn coin(&mut self) -> bool {
        self.next() & 1 == 0
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn id(&mut self) -> Id {
        let mut id = [0; 32];
        id.chunks_mut(8).for_each(|c| c.copy_from_slice(&self.next().to_le_bytes()));
        id
    }
}

// ---- the disk ----

#[derive(Clone, Debug)]
pub enum Op {
    Create(String),
    Write(String, u64, Arc<Vec<u8>>),
    Truncate(String, u64),
    Sync(String),
    /// A sync that failed: what it should have made safe can be read and never reaches the disk.
    LostSync(String),
    Delete(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// From this operation on nothing grows.
    Full,
    /// And nothing is written over what is there either: some file systems need room for that too.
    FullForAll,
    /// This write stops in the middle.
    ShortWrite,
    /// This sync fails, and what it should have made safe is lost.
    FailedSync,
    /// The same, and the system says that there is no room.
    FullAtSync,
    /// This read has one wrong bit.
    WrongBit,
}

#[derive(Default)]
struct State {
    files: BTreeMap<String, Vec<u8>>,
    trace: Vec<Op>,
    /// Operations of the kind the fault is for.
    count: usize,
    fault: Option<(Fault, usize)>,
    hit: bool,
}

pub type Image = BTreeMap<String, Vec<u8>>;

#[derive(Clone, Default)]
pub struct Mem(Arc<Mutex<State>>);

pub struct MemFile(Mem, String);

impl Mem {
    pub fn from(files: Image) -> Self {
        let m = Mem::default();
        m.0.lock().unwrap().files = files;
        m
    }
    pub fn image(&self) -> Image {
        self.0.lock().unwrap().files.clone()
    }
    pub fn ops(&self) -> usize {
        self.0.lock().unwrap().trace.len()
    }
    pub fn trace(&self) -> Vec<Op> {
        self.0.lock().unwrap().trace.clone()
    }
    /// Let the `n`th operation of its kind go wrong from now on.
    pub fn fail(&self, fault: Fault, n: usize) {
        let mut s = self.0.lock().unwrap();
        (s.count, s.fault, s.hit) = (0, Some((fault, n)), false);
    }
    /// Nothing goes wrong any more. Whether something did.
    pub fn heal(&self) -> bool {
        let mut s = self.0.lock().unwrap();
        s.fault = None;
        s.hit
    }
}

impl State {
    /// Whether this operation is the one that goes wrong.
    fn now(&mut self, fault: Fault) -> bool {
        let Some((f, n)) = self.fault else { return false };
        if f != fault {
            return false;
        }
        self.count += 1;
        let hit = if matches!(f, Fault::Full | Fault::FullForAll) { self.count > n } else { self.count == n + 1 };
        self.hit |= hit;
        hit
    }
}

impl Files for Mem {
    type File = MemFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<MemFile>> {
        check_name(name).unwrap();
        let mut s = self.0.lock().unwrap();
        if !s.files.contains_key(name) {
            if !create {
                return Ok(None);
            }
            s.files.insert(name.into(), vec![]);
            s.trace.push(Op::Create(name.into()));
        }
        Ok(Some(MemFile(self.clone(), name.into())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        let mut s = self.0.lock().unwrap();
        if s.files.remove(name).is_some() {
            s.trace.push(Op::Delete(name.into()));
        }
        Ok(())
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        let within = |name: &String| {
            let rest = if folder.is_empty() { name } else { name.strip_prefix(folder)?.strip_prefix('/')? };
            Some(rest.split('/').next()?.to_owned())
        };
        let names: std::collections::BTreeSet<_> = self.0.lock().unwrap().files.keys().filter_map(within).collect();
        Ok(Some(names.into_iter().collect()))
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::Synced
    }
}

fn write(f: &mut Vec<u8>, at: usize, b: &[u8]) {
    if f.len() < at + b.len() {
        f.resize(at + b.len(), 0);
    }
    f[at..at + b.len()].copy_from_slice(b);
}

impl File for MemFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        let mut s = self.0 .0.lock().unwrap();
        let wrong = s.now(Fault::WrongBit);
        // a file that was deleted is empty to those who have it open
        let Some(f) = s.files.get(&self.1) else { return Ok(0) };
        let from = (at as usize).min(f.len());
        let n = buf.len().min(f.len() - from);
        buf[..n].copy_from_slice(&f[from..from + n]);
        if wrong && n > 0 {
            let bit = (at as usize * 31 + n * 7 + s.count * 13) % (n * 8);
            buf[bit / 8] ^= 1 << (bit % 8);
        }
        Ok(n)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let mut s = self.0 .0.lock().unwrap();
        let grows = at as usize + buf.len() > s.files[&self.1].len();
        let (short, full) = (s.now(Fault::ShortWrite), grows && s.now(Fault::Full) || s.now(Fault::FullForAll));
        let buf = if short || full { &buf[..buf.len() / 2] } else { buf };
        write(s.files.get_mut(&self.1).unwrap(), at as usize, buf);
        s.trace.push(Op::Write(self.1.clone(), at, Arc::new(buf.to_vec())));
        match (short, full) {
            (_, true) => Err(Error::Full),
            (true, _) => Err(Error::Io(std::io::ErrorKind::WriteZero.into())),
            _ => Ok(()),
        }
    }
    fn sync(&self) -> Result<()> {
        let mut s = self.0 .0.lock().unwrap();
        if s.now(Fault::FullAtSync) {
            s.trace.push(Op::LostSync(self.1.clone()));
            return Err(Error::Full);
        }
        if s.now(Fault::FailedSync) {
            s.trace.push(Op::LostSync(self.1.clone()));
            return Err(Error::Io(std::io::Error::other("the sync failed")));
        }
        s.trace.push(Op::Sync(self.1.clone()));
        Ok(())
    }
    fn truncate(&self, len: u64) -> Result<()> {
        let mut s = self.0 .0.lock().unwrap();
        s.files.get_mut(&self.1).unwrap().resize(len as usize, 0);
        s.trace.push(Op::Truncate(self.1.clone(), len));
        Ok(())
    }
    fn size(&self) -> Result<u64> {
        Ok(self.0 .0.lock().unwrap().files.get(&self.1).map_or(0, |f| f.len() as u64))
    }
}

/// What a power cut leaves of the operations so far.
#[derive(Default)]
struct OnDisk {
    safe: Vec<u8>,
    pending: Vec<Op>,
    /// Deleted, which nothing makes safe: it may come back.
    deleted: bool,
}

#[derive(Default)]
pub struct Disk(BTreeMap<String, OnDisk>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// Every later write is there.
    All,
    /// None is.
    None,
    /// Each is there, missing, or torn: only its first part, or any of its sectors.
    Torn,
}

impl Disk {
    pub fn from(files: Image) -> Self {
        Disk(files.into_iter().map(|(n, safe)| (n, OnDisk { safe, ..OnDisk::default() })).collect())
    }

    pub fn run(&mut self, op: &Op) {
        match op {
            Op::Create(n) => _ = self.0.insert(n.clone(), OnDisk::default()),
            Op::Write(n, ..) | Op::Truncate(n, _) => self.0.get_mut(n).unwrap().pending.push(op.clone()),
            Op::LostSync(n) => self.0.get_mut(n).unwrap().pending.clear(),
            Op::Delete(n) => self.0.get_mut(n).unwrap().deleted = true,
            Op::Sync(n) => {
                let f = self.0.get_mut(n).unwrap();
                for op in std::mem::take(&mut f.pending) {
                    apply(&mut f.safe, &op, None);
                }
            }
        }
    }

    pub fn image(&self, cut: Cut, rng: &mut Rng) -> Image {
        let mut out = Image::new();
        for (name, f) in &self.0 {
            if f.deleted && (cut == Cut::All || cut == Cut::Torn && rng.coin()) {
                continue;
            }
            let mut img = f.safe.clone();
            for op in &f.pending {
                match cut {
                    Cut::All => apply(&mut img, op, None),
                    Cut::None => {}
                    Cut::Torn => match rng.next() % 4 {
                        0 => apply(&mut img, op, None),
                        1 => {}
                        _ => apply(&mut img, op, Some(rng)),
                    },
                }
            }
            out.insert(name.clone(), img);
        }
        out
    }
}

fn apply(img: &mut Vec<u8>, op: &Op, torn: Option<&mut Rng>) {
    let (from, b) = match op {
        Op::Truncate(_, len) => return img.resize(*len as usize, 0),
        Op::Write(_, at, b) => (*at as usize, b),
        _ => return,
    };
    let Some(r) = torn else { return write(img, from, b) };
    if b.is_empty() {
        return;
    }
    let to = from + b.len();
    // the file may have grown to its new length or only as far as what arrived
    if r.coin() && img.len() < to {
        img.resize(to, 0);
    }
    let stop = (r.coin()).then(|| from + r.below(b.len()) / 512 * 512);
    let mut p = from;
    while p < to {
        let q = ((p / 512 + 1) * 512).min(to);
        if stop.map_or_else(|| r.coin(), |s| q <= s) {
            write(img, p, &b[p - from..q - from]);
        }
        p = q;
    }
}

// ---- the rule and the index of the tests ----

/// A statement of the tests says how much it names, and the rest follows from its first bytes.
pub struct TestRule;

impl Rule for TestRule {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, b: &[u8]) -> Reading {
        let Some(h) = b.get(..11) else { return Reading::default() };
        let mut r = Rng(u64::from_le_bytes(h[3..11].try_into().unwrap()));
        let key = |r: &mut Rng| Key::try_from(&r.id()[..16]).unwrap();
        Reading {
            names: (0..h[0]).map(|_| r.id()).collect(),
            keys: (0..h[1]).map(|_| key(&mut r)).collect(),
            room: (h[2] > 0).then(|| (key(&mut r), u16::from(h[2]))),
            ..Reading::default()
        }
    }
}

/// An index with no more in it than the tests ask.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Model {
    pub rows: BTreeMap<Number, Entry>,
    /// The voices, by number.
    pub erased: BTreeSet<Number>,
    pub facts: BTreeMap<(Space, Vec<u8>), At>,
    pub covers: (Position, Position),
}

impl Model {
    pub fn add(&mut self, c: &Commit) {
        for e in &c.entries {
            if let Some(last) = self.rows.keys().next_back() {
                assert!(e.number > *last, "numbers rise: {} after {last}", e.number);
            }
            self.rows.insert(e.number, e.clone());
        }
        for row in &c.erased {
            self.erased.extend(self.rows.values().filter(|e| e.row == *row).map(|e| e.number));
        }
        self.erased.extend(c.erased_voices.iter().filter(|n| self.rows.contains_key(n)));
        for f in &c.facts {
            match f {
                Fact::Put(s, k, at) => _ = self.facts.insert((*s, k.clone()), *at),
                Fact::Deleted(s, k) => _ = self.facts.remove(&(*s, k.clone())),
            }
        }
        for (n, at) in &c.moved {
            if let Some(e) = self.rows.get_mut(n) {
                e.at = *at;
            }
        }
        assert!(c.covers >= self.covers.0 && c.covers_facts >= self.covers.1, "positions rise");
        self.covers = (c.covers, c.covers_facts);
    }
    pub fn fact(&self, space: Space, key: &[u8]) -> Result<Option<At>> {
        Ok(self.facts.get(&(space, key.to_vec())).copied())
    }
    pub fn voices(&self, row: &Id) -> Vec<At> {
        self.rows.values().filter(|e| e.row == *row).map(|e| e.at).collect()
    }
}

/// A statement's id, its row's, when it was first held, what was read from it, and its bytes.
pub type Row = (Id, Id, u64, Reading, Option<Vec<u8>>);

/// Two indexes say the same.
pub fn same(a: &Model, b: &Model) {
    assert_eq!((&a.covers, &a.erased, &a.facts), (&b.covers, &b.erased, &b.facts));
    assert!(a.rows.keys().eq(b.rows.keys()), "{:?} {:?}", a.rows.keys(), b.rows.keys());
    a.rows.values().zip(b.rows.values()).for_each(|(a, b)| assert_eq!(a, b));
}

/// All a store can be asked, with every byte read from the log.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Content {
    pub rows: BTreeMap<Number, Row>,
    /// The voices, by number.
    pub erased: BTreeSet<Number>,
    pub facts: BTreeMap<(Space, Vec<u8>), Vec<u8>>,
    pub pieces: BTreeMap<Id, Vec<u8>>,
}

pub type Store<F = Mem> = (Log<F>, Model);

/// The two calls that give a commit beside an error, for a test in which there is room: that error as any other.
pub trait Pieces<F: Files> {
    fn begin(&mut self, hash: &Id, len: u64, current: Current) -> Result<(PieceWriter<F>, Commit)>;
    fn put_whole(&mut self, hash: &Id, len: u64, from: &mut dyn std::io::Read, current: Current) -> Result<Commit>;
}
impl<F: Files> Pieces<F> for Log<F> {
    fn begin(&mut self, hash: &Id, len: u64, current: Current) -> Result<(PieceWriter<F>, Commit)> {
        self.begin_piece(hash, len, current).and_then(|(w, c)| Ok((w?, c)))
    }
    fn put_whole(&mut self, hash: &Id, len: u64, from: &mut dyn std::io::Read, current: Current) -> Result<Commit> {
        self.put_piece(hash, len, from, current).and_then(|(done, c)| done.map(|()| c))
    }
}

pub fn content<F: Files>((log, m): &Store<F>) -> Result<Content> {
    let mut c = Content { erased: m.erased.clone(), ..Content::default() };
    for (n, e) in &m.rows {
        let s = log.statement(e.at, &e.statement)?;
        assert_eq!((s.number, s.row, s.first_held), (*n, e.row, e.first_held));
        c.rows.insert(*n, (e.statement, e.row, e.first_held, e.reading.clone(), s.bytes));
    }
    for ((space, key), at) in &m.facts {
        let v = log.fact(*at, *space, key)?;
        if *space == LOOSE {
            continue; // being written
        }
        if *space == PIECES {
            let hash = Id::try_from(&key[..]).unwrap();
            let len = log.piece_len(*at, &hash)?;
            c.pieces.insert(hash, log.read_piece(*at, &hash, 0, len as usize)?);
        } else {
            c.facts.insert((*space, key.clone()), v);
        }
    }
    Ok(c)
}

pub const SETTINGS: Settings =
    Settings { statements: 6 << 10, facts: 4 << 10, salt: Some(0x5a17), begin_lost_anew: false };

/// Open as the store will: with the index as it was, then what it misses.
pub fn open<F: Files + Clone>(files: &F, settings: Settings, mut m: Model) -> Result<(Store<F>, Vec<Damage>)> {
    let files = Arc::new(files.clone());
    let (mut log, found) = Log::open_saying(files, settings, m.covers, &TestRule, &mut |_| Ok(()))?;
    if !found.index_fits {
        m = Model::default();
    }
    let damage = log.walk(m.covers, &TestRule, &mut |c| {
        m.add(&c);
        Ok(())
    })?;
    assert_eq!(m.covers, log.covers(), "a walk covers all");
    let loose: Vec<Vec<u8>> = m.facts.keys().filter(|k| k.0 == LOOSE).map(|k| k.1.clone()).collect();
    for key in loose {
        let c = log.remove_piece(&Id::try_from(&key[..]).unwrap(), &|s, k| m.fact(s, k))?;
        m.add(&c);
    }
    assert!(m.facts.keys().all(|k| k.0 != LOOSE), "a file that must go is still there");
    Ok(((log, m), damage))
}

/// The same store on a disk that is full, and what it had for erasing is used up. Give it room by `set_free`.
pub fn without_reserve(files: &SimFiles, settings: Settings, (log, m): Store<SimFiles>) -> Store<SimFiles> {
    drop(log);
    files.delete("reserve").unwrap();
    files.set_free(Some(0));
    let s = open(files, settings, m).unwrap().0;
    assert_eq!(s.0.reserve(), 0);
    s
}

/// No place of `confirmed` has a word of the statements, or of the facts. These words have the log's salt too, so a log whose headers are
/// gone is lost only without them.
pub fn no_words(confirmed: &mut [u8], facts: bool) {
    let from = if facts { 1536 } else { 0 };
    confirmed.iter_mut().skip(from).take(1536).for_each(|b| *b = 0);
}

/// The same with an index made from nothing.
pub fn made_again<F: Files>(log: &Log<F>) -> Result<Model> {
    let mut m = Model::default();
    log.walk(m.covers, &TestRule, &mut |c| {
        m.add(&c);
        Ok(())
    })?;
    Ok(m)
}

// ---- the text in the files ----

const TEXT: &[u8] = b"TEXT";

/// Some text nothing else has, long enough to be in every sector.
pub fn text(r: &mut Rng, len: usize) -> Vec<u8> {
    let tag = format!("TEXT{:016x}", r.next());
    tag.bytes().cycle().take(len.max(20)).collect()
}

pub fn tags<'a>(b: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
    b.windows(4).enumerate().filter(|(_, w)| *w == TEXT).map(move |(i, _)| &b[i..(i + 20).min(b.len())])
}

/// Text that is in a file and in no answer.
pub fn left_over(files: &Image, c: &Content) -> Option<String> {
    let mut live: BTreeSet<&[u8]> = BTreeSet::new();
    let bytes = c.rows.values().filter_map(|r| r.4.as_ref()).chain(c.facts.values()).chain(c.pieces.values());
    bytes.for_each(|b| live.extend(tags(b)));
    let whole: BTreeSet<&[u8]> = live.iter().copied().filter(|t| t.len() == 20).collect();
    for (name, f) in files {
        // the last text of a body may be cut short, so only its beginning can be compared
        if let Some(t) = tags(f).find(|t| !whole.iter().any(|w| w.starts_with(&t[..12.min(t.len())]))) {
            return Some(format!("{name}: {}", String::from_utf8_lossy(t)));
        }
    }
    None
}

/// Every segment has one file, but the one that is being tidied. A tidying that was dropped may leave its own
/// until the next one or the next open.
pub fn one_file_each(files: &Image) {
    let there = |n: &String| files.get(n).is_some_and(|f| !f.is_empty());
    let both = files.keys().filter(|n| n.ends_with("-b") && there(n) && there(&n.replace("-b", ""))).count();
    assert!(both <= 1, "{both} segments have two files");
}

// ---- the workload ----

/// A step's end: after which operation, what is there, and what the index was told.
pub struct Mark {
    pub op: usize,
    pub content: Content,
    pub model: Model,
    /// Before this mark the index cannot be after a power cut: it was flushed there.
    pub flushed: usize,
    pub what: &'static str,
}

/// The kind of a step that tidies a segment of statements.
pub const TIDY: usize = 17;
/// And those that do it in steps.
pub const TIDY_IN_STEPS: std::ops::RangeInclusive<usize> = TIDY_IN_STEPS_FROM..=33;
const TIDY_IN_STEPS_FROM: usize = 24;
/// The kind of a step that removes a piece.
pub const REMOVE: usize = 16;

/// A disk the workload can run on.
pub trait TestDisk: Files + Clone {
    fn operations_so_far(&self) -> usize;
    fn now(&self) -> Image;
}

impl TestDisk for Mem {
    fn operations_so_far(&self) -> usize {
        self.ops()
    }
    fn now(&self) -> Image {
        self.image()
    }
}

impl TestDisk for SimFiles {
    fn operations_so_far(&self) -> usize {
        self.operations() as usize
    }
    fn now(&self) -> Image {
        self.disk().0.into_iter().map(|(n, f)| (n, f.to_vec())).collect()
    }
}

/// Called before a step changes anything, with what is there and what is to be.
pub type Before<'a> = Box<dyn Fn(&Content, &Content) + 'a>;
/// Called where the index is flushed, with the number of the mark it is at.
pub type Flush<'a> = Box<dyn Fn(usize) -> Result<()> + 'a>;

pub struct Work<'a, F: TestDisk = Mem> {
    pub files: F,
    pub settings: Settings,
    pub store: Option<Store<F>>,
    /// A piece that is being written, all its bytes, and how many are.
    pub writer: Option<(PieceWriter<F>, Vec<u8>, usize)>,
    /// A segment that is being tidied in steps.
    pub tidying: Option<Tidying<F>>,
    /// The log is not closed and opened again on the way.
    pub stay_open: bool,
    pub before: Option<Before<'a>>,
    pub flush: Option<Flush<'a>>,
    pub marks: Vec<Mark>,
    pub rng: Rng,
    /// The number of the last step's kind.
    pub kind: usize,
    now: Content,
    flushed: usize,
}

impl<F: TestDisk> Work<'_, F> {
    pub fn new(files: F, settings: Settings, seed: u64) -> Self {
        let now = Content::default();
        let first = Mark { op: 0, content: now.clone(), model: Model::default(), flushed: 0, what: "nothing" };
        Work {
            files,
            settings,
            store: None,
            writer: None,
            tidying: None,
            stay_open: false,
            before: None,
            flush: None,
            marks: vec![first],
            rng: Rng(seed),
            kind: 0,
            now,
            flushed: 0,
        }
    }

    /// The same on files that have something in them already.
    pub fn go_on(files: F, settings: Settings, seed: u64, content: &Content) -> Self {
        let mut w = Work::new(files, settings, !seed);
        (w.now, w.marks[0].content) = (content.clone(), content.clone());
        w
    }

    pub fn statement(rng: &mut Rng) -> Vec<u8> {
        let names = [0, 0, 1, 2, 5][rng.below(5)];
        let mut b = vec![names, rng.below(6) as u8, rng.below(3) as u8];
        b.extend(rng.next().to_le_bytes());
        let len = [20, 60, 300, 700, 1500][rng.below(5)];
        b.extend(text(rng, len));
        b
    }

    /// One step. On an error `now` is what it would have been.
    pub fn step(&mut self) -> Result<&'static str> {
        let kind = if self.store.is_none() { 99 } else { self.rng.below(34) };
        self.kind = kind;
        let r = self.do_step(kind);
        if let Ok(what) = &r {
            let (op, content) = (self.files.operations_so_far(), self.now.clone());
            let model = self.store.as_ref().unwrap().1.clone();
            self.marks.push(Mark { op, content, model, flushed: self.flushed, what });
        }
        r
    }

    /// The caller flushed the index as it is after the last step.
    pub fn index_is_flushed(&mut self) {
        self.flushed = self.marks.len() - 1;
    }

    /// The last step was refused and has changed nothing.
    pub fn undone(&mut self) {
        self.now = self.marks.last().unwrap().content.clone();
    }

    /// The content the last step was to lead to.
    pub fn wanted(&self) -> &Content {
        &self.now
    }

    fn do_step(&mut self, kind: usize) -> Result<&'static str> {
        let rng = &mut self.rng;
        if kind == 99 {
            (self.writer, self.tidying) = (None, None);
            let model = self.marks.last().unwrap().model.clone();
            self.store = Some(open(&self.files, self.settings, model)?.0);
            return Ok("open");
        }
        let (log, m) = self.store.as_mut().unwrap();
        let latest = self.marks.len() - 1;
        let now = &mut self.now;
        let was = now.clone();
        let tell = |now: &Content| self.before.iter().for_each(|f| f(&was, now));
        let current = m.clone();
        let current = |s: Space, k: &[u8]| current.fact(s, k);
        let (what, commit) = match kind {
            0..=6 => {
                let n = [1, 1, 1, 2, 4][rng.below(5)];
                let bytes: Vec<_> = (0..n).map(|_| Work::<F>::statement(rng)).collect();
                let puts: Vec<Put> = bytes
                    .iter()
                    .map(|b| {
                        // some are one more voice of a row that is there
                        let old: Vec<Id> = now.rows.values().map(|r| r.1).collect();
                        let row =
                            if !old.is_empty() && rng.below(4) == 0 { old[rng.below(old.len())] } else { rng.id() };
                        Put { statement: rng.id(), row, first_held: rng.next(), bytes: b }
                    })
                    .collect();
                for (p, number) in puts.iter().zip(log.next_number()..) {
                    let r = (p.statement, p.row, p.first_held, TestRule.read(p.bytes), Some(p.bytes.to_vec()));
                    now.rows.insert(number, r);
                }
                tell(now);
                ("put", log.put(&puts, &TestRule)?)
            }
            7 => {
                let live: Vec<Number> = now.rows.iter().filter(|r| r.1 .4.is_some()).map(|r| *r.0).collect();
                if live.is_empty() {
                    return Ok("nothing");
                }
                let number = live[rng.below(live.len())];
                let e = &m.rows[&number];
                now.rows.get_mut(&number).unwrap().4 = None;
                now.erased.insert(number);
                tell(now);
                ("erase a voice", log.erase_voice(&e.row, number, e.at, &TestRule)?)
            }
            8 | 9 => {
                let live: Vec<Id> = now.rows.values().filter(|r| r.4.is_some()).map(|r| r.1).collect();
                if live.is_empty() {
                    return Ok("nothing");
                }
                let row = live[rng.below(live.len())];
                for (number, r) in now.rows.iter_mut().filter(|r| r.1 .1 == row) {
                    r.4 = None;
                    now.erased.insert(*number);
                }
                tell(now);
                ("erase", log.erase(&row, &m.voices(&row), &TestRule)?)
            }
            10..=14 => {
                let n = [1, 1, 2, 3][rng.below(4)];
                let changes: Vec<_> = (0..n)
                    .map(|_| {
                        let value = (rng.below(4) > 0).then(|| {
                            let len = [20, 100, 600, 1300][rng.below(4)];
                            text(rng, len)
                        });
                        (rng.below(2) as Space, vec![b'k'; 1 + rng.below(4)], value)
                    })
                    .collect();
                for (s, k, v) in &changes {
                    match v {
                        Some(v) => _ = now.facts.insert((*s, k.clone()), v.clone()),
                        None => _ = now.facts.remove(&(*s, k.clone())),
                    }
                }
                let changes: Vec<_> =
                    changes.iter().map(|(s, k, v)| Change { space: *s, key: k, value: v.as_deref() }).collect();
                tell(now);
                ("change", log.change(&changes, &current)?)
            }
            15 => {
                let hash = rng.id();
                let len = [0, 20, 3000][rng.below(3)];
                let bytes = if len == 0 { vec![] } else { text(rng, len) };
                now.pieces.insert(hash, bytes.clone());
                tell(now);
                let (done, c) = log.put_piece(&hash, bytes.len() as u64, &mut &bytes[..], &current)?;
                if let Err(e) = done {
                    m.add(&c);
                    return Err(e);
                }
                ("put piece", c)
            }
            REMOVE => {
                let Some(hash) = now.pieces.keys().next().copied() else { return Ok("nothing") };
                now.pieces.remove(&hash);
                tell(now);
                ("remove piece", log.remove_piece(&hash, &current)?)
            }
            TIDY => {
                self.flushed = latest;
                self.flush.iter().try_for_each(|f| f(latest))?;
                let last = log.segments().min(m.covers.0.segment);
                if last < 2 || self.tidying.is_some() {
                    return Ok("nothing");
                }
                let segment = 1 + rng.below(last as usize - 1) as u32;
                match log.tidy(segment, m.covers.0)? {
                    Some(c) => ("tidy", c),
                    None => return Ok("nothing"),
                }
            }
            18 => {
                self.flushed = latest;
                self.flush.iter().try_for_each(|f| f(latest))?;
                match log.tidy_facts(m.covers.1, &current, false)? {
                    Some(c) => ("tidy facts", c),
                    None => return Ok("tidy facts, only dropped"),
                }
            }
            // a piece in steps, with other steps between them
            20..=23 => match self.writer.take() {
                None => {
                    let (hash, len) = (rng.id(), [0, 20, 700, 3000][rng.below(4)]);
                    let bytes = if len == 0 { vec![] } else { text(rng, len) };
                    let (w, c) = log.begin_piece(&hash, bytes.len() as u64, &current)?;
                    let w = match w {
                        Ok(w) => w,
                        Err(e) => {
                            m.add(&c);
                            return Err(e);
                        }
                    };
                    self.writer = Some((w, bytes, 0));
                    ("begin piece", c)
                }
                Some((w, ..)) if rng.below(5) == 0 => ("give up piece", log.give_up_piece(w, &current)?),
                Some((mut w, bytes, done)) if w.missing() > 0 => {
                    let n = 1 + rng.below(w.missing() as usize);
                    w.write(&bytes[done..done + n])?;
                    self.writer = Some((w, bytes, done + n));
                    return Ok("write piece");
                }
                Some((mut w, bytes, _)) => {
                    now.pieces.insert(*w.hash(), bytes);
                    tell(now);
                    ("finish piece", log.finish_piece(&mut w, &current)?)
                }
            },
            // a segment tidied in steps, with other steps between them
            TIDY_IN_STEPS_FROM..=33 => match self.tidying.take() {
                None => {
                    self.flushed = latest;
                    self.flush.iter().try_for_each(|f| f(latest))?;
                    let last = log.segments().min(m.covers.0.segment);
                    if last < 2 {
                        return Ok("nothing");
                    }
                    let segment = 1 + rng.below(last as usize - 1) as u32;
                    self.tidying = Some(log.begin_tidy(segment, m.covers.0)?);
                    return Ok("begin tidying");
                }
                Some(t) if rng.below(40) == 0 => {
                    if rng.coin() {
                        log.give_up_tidy(t)?;
                        return Ok("give up tidying");
                    }
                    return Ok("drop a tidying");
                }
                Some(mut t) => match t.step() {
                    // as the store does: the new file goes at once
                    Err(e) => {
                        _ = log.give_up_tidy(t);
                        return Err(e);
                    }
                    Ok(true) => {
                        self.tidying = Some(t);
                        return Ok("tidying step");
                    }
                    Ok(false) => match log.finish_tidy(&mut t)? {
                        Some(c) => ("finish tidying", c),
                        None => return Ok("nothing"),
                    },
                },
            },
            _ if self.stay_open => return Ok("nothing"),
            _ => {
                // a close and an open, with an index that may lag behind
                let (from, model) = (self.flushed, self.marks.len());
                let model = self.marks[from + rng.below(model - from)].model.clone();
                self.tidying = None;
                (self.store, self.writer) = (None, None);
                self.store = Some(open(&self.files, self.settings, model)?.0);
                return Ok("open again");
            }
        };
        m.add(&commit);
        assert_eq!(m.covers, log.covers());
        Ok(what)
    }

    /// Whether the store answers what it should.
    pub fn check(&self) {
        let store = self.store.as_ref().unwrap();
        assert_eq!(content(store).unwrap(), self.now);
        let mut now = self.now.clone();
        // what is being written may be in its file
        now.pieces.extend(self.writer.iter().map(|w| (*w.0.hash(), w.1.clone())));
        assert_eq!(left_over(&self.files.now(), &now), None, "after {:?}", self.marks.last().unwrap().what);
        let again = made_again(&store.0).unwrap();
        same(&again, &store.1);
        one_file_each(&self.files.now());
    }
}
