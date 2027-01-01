//! What the tests of the seldom side of a condition have in common: files and an index into which a test can reach, and
//! records that the log did not write, with checksums that are right.
#![allow(dead_code)]
use ceg_store::{
    files::{Durability, File, Files},
    index::{Commit, Index, Line, MemoryIndex, Table, Walk},
    sim::SimFiles,
    types::{At, Held, Id, Key, Number, Position, Space},
    Result,
};
use std::sync::{Arc, Mutex};

// ---- files ----

/// What is done to a file. What was read, opened or listed can be changed; the others are told before they are done.
pub enum Act<'a> {
    /// Whether it is there.
    Open(&'a mut bool),
    /// From where, what was read, and how much of it there is.
    Read(u64, &'a mut [u8], &'a mut usize),
    Write(u64),
    Sync,
    Names(&'a mut Option<Vec<String>>),
}

type Hook = Box<dyn FnMut(&str, Act) -> Result<()> + Send>;

/// A disk that calls a hook at each thing that is done to it. An error of the hook is the error of that.
#[derive(Clone)]
pub struct Hooked {
    pub disk: SimFiles,
    hook: Arc<Mutex<Option<Hook>>>,
}
pub struct HookedFile(<SimFiles as Files>::File, String, Hooked);

impl Hooked {
    pub fn new(disk: SimFiles) -> Self {
        Hooked { disk, hook: Arc::default() }
    }
    pub fn set(&self, hook: impl FnMut(&str, Act) -> Result<()> + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(hook));
    }
    /// From here on all is well.
    pub fn heal(&self) {
        *self.hook.lock().unwrap() = None;
    }
    fn call(&self, name: &str, act: Act) -> Result<()> {
        self.hook.lock().unwrap().as_mut().map_or(Ok(()), |hook| hook(name, act))
    }
}

impl Files for Hooked {
    type File = HookedFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<HookedFile>> {
        let file = self.disk.open(name, create)?;
        let mut there = file.is_some();
        self.call(name, Act::Open(&mut there))?;
        Ok(file.filter(|_| there).map(|f| HookedFile(f, name.into(), self.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.disk.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        let mut names = self.disk.names(folder)?;
        self.call(folder, Act::Names(&mut names))?;
        Ok(names)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.disk.free_space()
    }
    fn durability(&self) -> Durability {
        self.disk.durability()
    }
}

impl File for HookedFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        let mut n = self.0.read_at(buf, at)?;
        self.2.call(&self.1, Act::Read(at, buf, &mut n))?;
        Ok(n)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.2.call(&self.1, Act::Write(at))?;
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.2.call(&self.1, Act::Sync)?;
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// The reads of this file that come to this byte, counted from 0, give one wrong bit in it where `wrong` says so.
pub fn wrong_reads(name: &str, byte: u64, wrong: impl Fn(usize) -> bool + Send + 'static) -> Hook {
    let (name, mut reads) = (name.to_owned(), 0);
    Box::new(move |file, act| {
        if let Act::Read(at, buf, n) = act {
            if file == name && (at..at + *n as u64).contains(&byte) {
                if wrong(reads) {
                    buf[(byte - at) as usize] ^= 4;
                }
                reads += 1;
            }
        }
        Ok(())
    })
}

pub fn bytes(files: &SimFiles, name: &str) -> Vec<u8> {
    files.disk().0.get(name).map(|b| b.to_vec()).unwrap_or_default()
}

/// Put these bytes in the place of a file.
pub fn replace(files: &SimFiles, name: &str, bytes: &[u8]) {
    let f = files.open(name, true).unwrap().unwrap();
    f.truncate(0).unwrap();
    f.write_at(bytes, 0).unwrap();
}

/// Cut a file, as something else than the store does it.
pub fn cut(files: &SimFiles, name: &str, len: u64) {
    files.open(name, false).unwrap().unwrap().truncate(len).unwrap();
}

/// Is this text in any file?
pub fn is_in_a_file(files: &SimFiles, text: &[u8]) -> bool {
    files.disk().0.values().any(|b| b.windows(text.len()).any(|w| w == text))
}

// ---- records that the log did not write ----

/// A record as `src/log/mod.rs` says it, for this place. `len` and `body_len` are what its head says of itself.
pub struct Forged<'a> {
    pub kind: u8,
    pub fields: &'a [u8],
    pub body: &'a [u8],
    /// What the head says of the body's length, if that is not so.
    pub says: Option<u32>,
}

impl Forged<'_> {
    pub fn bytes(&self, salt: u64, segment: u32, offset: u32) -> Vec<u8> {
        let padded = |n: usize| n.next_multiple_of(8);
        let head = padded(40 + self.fields.len());
        let len = head + padded(self.body.len());
        let mut b = vec![0xCE, self.kind, 0, 0];
        for n in [len as u32, head as u32, self.says.unwrap_or(self.body.len() as u32), crc32fast::hash(self.body)] {
            b.extend(n.to_le_bytes());
        }
        b.extend([0; 20]);
        b.extend(self.fields);
        b.resize(head, 0);
        let mut c = crc32fast::Hasher::new();
        c.update(&salt.to_le_bytes());
        c.update(&segment.to_le_bytes());
        c.update(&offset.to_le_bytes());
        c.update(&b[..20]);
        c.update(&b[40..]);
        b[20..24].copy_from_slice(&c.finalize().to_le_bytes());
        b.extend(self.body);
        b.resize(len, 0);
        b
    }
}

/// The end of a commit.
pub fn end(salt: u64, segment: u32, offset: u32, start: u32, records: u32, next: u64) -> Vec<u8> {
    let fields = [&start.to_le_bytes()[..], &records.to_le_bytes(), &next.to_le_bytes()].concat();
    Forged { kind: 7, fields: &fields, body: &[], says: None }.bytes(salt, segment, offset)
}

/// A file of two numbers behind a magic, twice, as the notes beside the log are.
pub fn note(magic: &[u8; 8], a: u32, b: u32) -> Vec<u8> {
    let mut one = [&magic[..], &a.to_le_bytes(), &b.to_le_bytes()].concat();
    one.extend(crc32fast::hash(&one).to_le_bytes());
    let mut both = one.clone();
    both.resize(512, 0);
    both.extend(one);
    both
}

/// One of the words of how far a log is confirmed.
pub fn word(kind: u32, segment: u32, offset: u32, salt: u64) -> Vec<u8> {
    let mut b = b"cegsures".to_vec();
    [kind, segment, offset].iter().for_each(|n| b.extend(n.to_le_bytes()));
    b.extend(salt.to_le_bytes());
    b.extend(crc32fast::hash(&b).to_le_bytes());
    b
}

// ---- an index ----

/// What an index is asked. What it answers can be changed by an error, or as the fields of [`Odd`] say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    Add,
    Flush,
    OpenAgain,
    Reset,
    Tie,
    Read,
}

/// How an index goes wrong. Shared, so that a test can change it while a store has the index.
#[derive(Default)]
pub struct Odds {
    /// Called before each of these; its error is that of the call.
    pub fails: Option<Box<dyn FnMut(Ask) -> Result<()> + Send>>,
    /// Each row that it gives, as it is given.
    pub gives: Option<Box<dyn Fn(Held) -> Held + Send>>,
    /// No list comes to an end: it has its last entry again and again.
    pub twice: bool,
    /// It says that it covers this.
    pub covers: Option<(Position, Position)>,
    /// It says that it is tied to this, and is of this rule, once it was opened again.
    pub after_open_again: Option<(u64, u64)>,
    pub opened_again: bool,
    /// Opened again it is tied and has nothing else, as one that was flushed when it was begun and never after.
    pub forgets: bool,
}

/// An index in memory that can go wrong.
#[derive(Default)]
pub struct Odd {
    pub it: MemoryIndex,
    pub odds: Arc<Mutex<Odds>>,
}

impl Odd {
    pub fn new() -> (Odd, Arc<Mutex<Odds>>) {
        let odd = Odd::default();
        let odds = odd.odds.clone();
        (odd, odds)
    }
    fn asked(&self, what: Ask) -> Result<()> {
        self.odds.lock().unwrap().fails.as_mut().map_or(Ok(()), |f| f(what))
    }
    fn walk(
        &self,
        f: &mut dyn FnMut(Held) -> Walk,
        walk: impl FnOnce(&mut dyn FnMut(Held) -> Walk) -> Result<()>,
    ) -> Result<()> {
        self.asked(Ask::Read)?;
        let mut all = vec![];
        walk(&mut |h| {
            all.push(h);
            Walk::On
        })?;
        let odds = self.odds.lock().unwrap();
        let again = all.last().copied().filter(|_| odds.twice);
        let gives = odds.gives.as_ref();
        let all: Vec<Held> = all.into_iter().map(|h| gives.map_or(h, |g| g(h))).collect();
        drop(odds);
        for h in all {
            if f(h) == Walk::Stop {
                return Ok(());
            }
        }
        if let Some(h) = again {
            assert!((0..1000).any(|_| f(h) == Walk::Stop), "a list that does not end is read for ever");
        }
        Ok(())
    }
}

impl Index for Odd {
    fn covers(&self) -> (Position, Position, u64) {
        let (odds, (a, b, version)) = (self.odds.lock().unwrap(), self.it.covers());
        let (a, b) = odds.covers.unwrap_or((a, b));
        let other = odds.after_open_again.filter(|_| odds.opened_again);
        (a, b, other.map_or(version, |o| o.1))
    }
    fn tied_to(&self) -> u64 {
        let odds = self.odds.lock().unwrap();
        odds.after_open_again.filter(|_| odds.opened_again).map_or(self.it.tied_to(), |o| o.0)
    }
    fn tie(&mut self, log: u64) -> Result<()> {
        self.asked(Ask::Tie)?;
        self.it.tie(log)
    }
    fn add(&mut self, commit: &Commit) -> Result<()> {
        self.asked(Ask::Add)?;
        self.it.add(commit)
    }
    fn flush(&self) -> Result<()> {
        self.asked(Ask::Flush)
    }
    /// What is in memory is all there is, so nothing is lost by it.
    fn open_again(&mut self) -> Result<()> {
        self.asked(Ask::OpenAgain)?;
        let mut odds = self.odds.lock().unwrap();
        odds.opened_again = true;
        if odds.forgets {
            let (version, log) = (self.it.covers().2, self.it.tied_to());
            self.it.reset(version)?;
            self.it.tie(log)?;
        }
        Ok(())
    }
    fn reset(&mut self, rule_version: u64) -> Result<()> {
        self.asked(Ask::Reset)?;
        self.odds.lock().unwrap().opened_again = false;
        self.it.reset(rule_version)
    }
    fn feed(&self, after: Number, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        // the feed itself is as it should be: the lists are what goes wrong
        self.asked(Ask::Read)?;
        self.it.feed(after, f)
    }
    fn voices(&self, row: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.walk(f, |f| self.it.voices(row, f))
    }
    fn rows_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.it.rows_from(from, f)
    }
    fn statement(&self, statement: &Id) -> Result<Option<Held>> {
        self.asked(Ask::Read)?;
        self.it.statement(statement)
    }
    fn statements_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.it.statements_from(from, f)
    }
    fn newest(&self) -> Result<Option<Held>> {
        self.it.newest()
    }
    fn namers(&self, named: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.walk(f, |f| self.it.namers(named, f))
    }
    fn under(&self, key: &Key, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.walk(f, |f| self.it.under(key, f))
    }
    fn rows_under(&self, keys: &[Key], after: Option<&Id>, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.it.rows_under(keys, after, f)
    }
    fn room(&self, room: &Key, families: &[u16], f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.walk(f, |f| self.it.room(room, families, f))
    }
    fn waiting(&self, missing: &Id, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.walk(f, |f| self.it.waiting(missing, f))
    }
    fn proof(&self, number: Number) -> Result<Option<(u64, Vec<u8>)>> {
        self.it.proof(number)
    }
    fn set_proofs(&mut self, proofs: &[(Number, u64, &[u8])]) -> Result<()> {
        self.it.set_proofs(proofs)
    }
    fn proofs_under(&self, rules: u64, after: Number, f: &mut dyn FnMut(Held) -> Walk) -> Result<()> {
        self.walk(f, |f| self.it.proofs_under(rules, after, f))
    }
    fn lines(&self, table: Table, f: &mut dyn FnMut(Line) -> Walk) -> Result<()> {
        self.it.lines(table, f)
    }
    fn fact(&self, space: Space, key: &[u8]) -> Result<Option<At>> {
        self.it.fact(space, key)
    }
    fn facts(&self, space: Space, from: &[u8], f: &mut dyn FnMut(&[u8], At) -> Walk) -> Result<()> {
        self.it.facts(space, from, f)
    }
}
