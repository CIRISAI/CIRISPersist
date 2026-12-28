//! A workload over the whole store, for the harness of `sim` and for tests without it.
//!
//! [`Work`] is a [`Subject`]: `power_cuts(&Work::new(seed, steps), plan)`, `faults(..)` and `flipped_bits(..)` all
//! take it. Every second step is a put; the others go through [`KINDS`] in turn, so that
//! `2 * KINDS.len()` steps have done each once. What it does depends on the seed alone.
#![allow(dead_code)]
use ceg_store::{
    log::{self, Change as Fact},
    sim::{
        harness::{Change, Found, Ledger, Seen, Subject},
        Disk, Rng, SimFiles,
    },
    store::{Opening, Settings, Store, Text},
    types::{Id, Key, Number, Put, Reading, Rule, Space},
    Error, Result,
};
use std::{collections::BTreeMap, fmt::Write, sync::Arc};

#[cfg(not(feature = "redb"))]
pub type Engine = ceg_store::index::MemoryIndex;
#[cfg(feature = "redb")]
pub type Engine = ceg_store::index::RedbIndex<SimFiles>;

#[cfg(not(feature = "redb"))]
fn engine(_: &SimFiles) -> Result<Engine> {
    Ok(Engine::new())
}
#[cfg(feature = "redb")]
fn engine(files: &SimFiles) -> Result<Engine> {
    Engine::open(files.clone())
}

pub type Sim<I = Engine> = Store<SimFiles, I, ByBytes>;

/// Rows, and what they may name.
pub const IDS: u64 = 16;
pub const FAMILIES: [u16; 4] = [0, 1, 256, 65535];
const SPACES: [Space; 3] = [0, 1, 255];

pub fn env(name: &str, or: u64) -> u64 {
    std::env::var(name).map_or(or, |v| v.parse().unwrap())
}

/// Bytes that are in no text.
pub fn id(n: u64) -> Id {
    let mut id = [0xAB; 32];
    id[..8].copy_from_slice(&n.to_be_bytes());
    id
}
pub fn key(n: u64) -> Key {
    let mut key = [0xCD; 16];
    key[8..].copy_from_slice(&n.to_be_bytes());
    key
}

/// A statement is: how many names, the names; how many keys, the keys; room; family; then text.
/// Version 2 reads each key as the one after it.
#[derive(Clone, Copy)]
pub struct ByBytes(pub u64);

impl Rule for ByBytes {
    fn version(&self) -> u64 {
        self.0
    }
    fn read(&self, b: &[u8]) -> Reading {
        let mut b = b.iter().map(|x| u64::from(*x));
        let mut next = || b.next().unwrap_or(0);
        let names = (0..next()).map(|_| id(next())).collect();
        let keys = (0..next()).map(|_| key(next() + u64::from(self.0 == 2))).collect();
        let room = next();
        Reading { names, keys, room: (room > 0).then(|| (key(room), FAMILIES[next() as usize % 4])) }
    }
}

pub fn settings() -> Settings {
    // small segments, so that a workload has several
    let log = log::Settings { statements: 6 << 10, facts: 4 << 10, salt: Some(7) };
    let mut settings = Settings::default();
    (settings.log, settings.flush_every) = (log, 5);
    settings
}

pub fn open_as(files: &SimFiles, version: u64, settings: Settings) -> Result<(Sim, Opening)> {
    Store::open(Arc::new(files.clone()), || engine(files), ByBytes(version), settings)
}

pub fn open(files: &SimFiles) -> Result<(Sim, Opening)> {
    open_as(files, 1, settings())
}

pub fn text(rng: &mut Rng, len: u64) -> Vec<u8> {
    (0..len).map(|_| rng.next() as u8).collect()
}

/// Most are short. A long one lies in several sectors: only then can the middle of it be torn out alone, which
/// is what a store without checksums does not see.
fn length(rng: &mut Rng) -> u64 {
    20 + match rng.below(4) {
        0 => rng.below(2500),
        _ => rng.below(700),
    }
}

/// A statement that names, is under and belongs to these.
pub fn statement(names: &[u8], keys: &[u8], room: u8, family: u8, text: &[u8]) -> Vec<u8> {
    [&[names.len() as u8][..], names, &[keys.len() as u8], keys, &[room, family], text].concat()
}

pub fn random_statement(rng: &mut Rng) -> Vec<u8> {
    let names: Vec<u8> = (0..rng.below(4)).map(|_| rng.below(IDS) as u8).collect();
    let keys: Vec<u8> = (0..rng.below(3)).map(|_| rng.below(6) as u8).collect();
    let (room, family, len) = (rng.below(4) as u8, rng.below(4) as u8, length(rng));
    let text = text(rng, len);
    statement(&names, &keys, room, family, &text)
}

pub type Names = BTreeMap<Vec<u8>, Found>;

pub fn voice_name(statement: &Id) -> Vec<u8> {
    [&b"r"[..], statement].concat()
}
pub fn fact_name(space: Space, key: &[u8]) -> Vec<u8> {
    [&b"f"[..], &space.to_be_bytes(), key].concat()
}
pub fn piece_name(hash: &Id) -> Vec<u8> {
    [&b"p"[..], hash].concat()
}

/// Everything the store has, by name. What it reports damaged is left out: it is missing.
pub fn content<I: ceg_store::index::Index>(store: &Sim<I>) -> Result<Names> {
    let mut names = Names::new();
    for held in store.feed(0, usize::MAX)? {
        match store.read(&held)?.text {
            Text::Whole(b) => _ = names.insert(voice_name(&held.statement), Found::Value(b)),
            Text::Erased => _ = names.insert(voice_name(&held.statement), Found::Erased),
            Text::Damaged => {}
        }
    }
    let mut add = |name, value: Result<Option<Vec<u8>>>| match value {
        Ok(Some(b)) => {
            names.insert(name, Found::Value(b));
            Ok(())
        }
        Ok(None) => Err(Error::Invalid("a list with something that is not there")),
        Err(Error::Damaged { .. }) => Ok(()),
        Err(e) => Err(e),
    };
    for space in SPACES {
        for key in store.facts(space, &[], usize::MAX)? {
            add(fact_name(space, &key), store.fact(space, &key))?;
        }
    }
    for hash in store.pieces(&[0; 32], usize::MAX)? {
        add(piece_name(&hash), store.read_piece(&hash, 0, usize::MAX))?;
    }
    Ok(names)
}

/// Everything the index says, in every way it can be asked.
pub fn lists<I: ceg_store::index::Index>(store: &Sim<I>) -> Result<String> {
    let mut s = String::new();
    for held in store.feed(0, usize::MAX)? {
        _ = writeln!(s, "{held:?} {:?}", store.held(&held.statement)?.map(|h| h.number));
    }
    let numbers = |held: Vec<ceg_store::types::Held>| held.iter().map(|h| h.number).collect::<Vec<Number>>();
    for row in store.rows_from(&[0; 32], usize::MAX)? {
        _ = writeln!(s, "row {:?} {:?}", &row[..8], numbers(store.voices(&row)?));
    }
    for n in 0..IDS {
        _ = writeln!(s, "{n}: {:?}", numbers(store.namers(&id(n), usize::MAX)?));
        _ = writeln!(s, "{n}: {:?}", numbers(store.waiting(&id(n))?));
        _ = writeln!(s, "{n}: {:?}", numbers(store.under(&key(n), usize::MAX)?));
        _ = writeln!(s, "{n}: {:?}", numbers(store.room(&key(n), &FAMILIES)?));
        _ = writeln!(s, "{n}: {:?}", numbers(store.room(&key(n), &FAMILIES[1..3])?));
    }
    for space in SPACES {
        _ = writeln!(s, "{space}: {:?}", store.facts(space, &[], usize::MAX)?);
    }
    _ = writeln!(s, "{:?}", store.pieces(&[0; 32], usize::MAX)?);
    Ok(s)
}

/// Does the index say what one made from nothing says? That one works on a copy of the disk.
pub fn index_is_right<I: ceg_store::index::Index>(store: &Sim<I>, disk: Disk, settings: Settings) -> Result<bool> {
    let files = Arc::new(SimFiles::from_disk(disk, false));
    let (again, _) = Store::open(files, || Ok(ceg_store::index::MemoryIndex::new()), ByBytes(1), settings)?;
    Ok(lists(store)? == lists(&again)? && content(store)? == content(&again)?)
}

/// What a step does beside putting statements.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Facts,
    PieceWhole,
    Erase,
    PieceInSteps,
    /// Closed and opened.
    Close,
    TidyFacts,
    PieceRemoved,
    Tidy,
    /// The store is dropped, not closed, and opened again. A killed process is what the harness's cuts leave.
    End,
    PieceGivenUp,
    Proof,
    /// The index is made again since the rule is new, takes a statement, and is made again for the old rule.
    NewRule,
    Flush,
    /// The index is deleted between two runs.
    NoIndex,
}

pub const KINDS: [Kind; 20] = [
    Kind::Facts,
    Kind::Erase,
    Kind::PieceWhole,
    Kind::Erase,
    Kind::Tidy,
    Kind::Facts,
    Kind::TidyFacts,
    Kind::Close,
    Kind::PieceInSteps,
    Kind::Erase,
    Kind::Facts,
    Kind::End,
    Kind::Tidy,
    Kind::PieceRemoved,
    Kind::TidyFacts,
    Kind::PieceGivenUp,
    Kind::Proof,
    Kind::NewRule,
    Kind::Flush,
    Kind::NoIndex,
];

/// What the workload has put, by its own account.
#[derive(Clone, Debug, Default)]
pub struct Truth {
    /// Statement → row, and its text while it is not erased.
    pub voices: BTreeMap<Id, (Id, Option<Vec<u8>>)>,
    pub facts: BTreeMap<(Space, Vec<u8>), Vec<u8>>,
    pub pieces: BTreeMap<Id, Vec<u8>>,
}

impl Truth {
    pub fn names(&self) -> Names {
        let voices = self.voices.iter().map(|(s, (_, text))| (voice_name(s), text));
        let voices = voices.map(|(n, text)| (n, text.clone().map_or(Found::Erased, Found::Value)));
        let facts = self.facts.iter().map(|((s, k), v)| (fact_name(*s, k), Found::Value(v.clone())));
        let pieces = self.pieces.iter().map(|(h, b)| (piece_name(h), Found::Value(b.clone())));
        voices.chain(facts).chain(pieces).collect()
    }
}

/// The store at work: one step after another.
pub struct Run<'a> {
    pub files: SimFiles,
    pub settings: Settings,
    /// `None` only while it is opened again.
    store: Option<Sim>,
    pub truth: Truth,
    ledger: Option<&'a Ledger>,
    rng: Rng,
    steps: usize,
    /// How often each kind did something, and segments that were tidied and began.
    pub did: BTreeMap<String, usize>,
}

impl<'a> Run<'a> {
    pub fn new(files: &SimFiles, seed: u64, settings: Settings, ledger: Option<&'a Ledger>) -> Result<Self> {
        let store = Some(open_as(files, 1, settings)?.0);
        let (truth, did) = Default::default();
        Ok(Run { files: files.clone(), settings, store, truth, ledger, rng: Rng(seed), steps: 0, did })
    }

    pub fn store(&self) -> &Sim {
        self.store.as_ref().unwrap()
    }

    /// Tell the ledger, do it, tell the ledger, and keep account.
    fn commit<T>(&mut self, changes: Vec<Change>, now: Truth, f: impl FnOnce(&Sim) -> Result<T>) -> Result<T> {
        if let Some(l) = self.ledger {
            l.begin(changes);
        }
        let done = f(self.store())?;
        if let Some(l) = self.ledger {
            l.confirm();
        }
        self.truth = now;
        Ok(done)
    }

    fn did(&mut self, what: &str) {
        *self.did.entry(what.to_owned()).or_default() += 1;
    }

    fn put(&mut self, how_many: u64) -> Result<()> {
        let mut now = self.truth.clone();
        let mut puts = vec![];
        for _ in 0..how_many {
            let statement = id(1 << 32 | now.voices.len() as u64);
            let (row, bytes) = (id(self.rng.below(IDS)), random_statement(&mut self.rng));
            now.voices.insert(statement, (row, Some(bytes.clone())));
            puts.push((statement, row, bytes));
        }
        let changes = puts.iter().map(|p| Change::Put(voice_name(&p.0), p.2.clone())).collect();
        let puts: Vec<Put> =
            puts.iter().map(|p| Put { statement: p.0, row: p.1, first_held: 5, bytes: &p.2 }).collect();
        let segments = self.store().segments();
        self.commit(changes, now, |s| s.put(&puts))?;
        if self.store().segments() > segments {
            self.did("a new segment");
        }
        self.did(if how_many == 1 { "a put" } else { "a batch" });
        Ok(())
    }

    /// Open the store again after `between`, with or without closing it before.
    fn again(&mut self, close: bool, version: u64, between: impl FnOnce(&SimFiles) -> Result<()>) -> Result<Opening> {
        if let (Some(store), true) = (self.store.take(), close) {
            store.close()?;
        }
        between(&self.files)?;
        let (store, opening) = open_as(&self.files, version, self.settings)?;
        self.store = Some(store);
        Ok(opening)
    }

    fn piece(&mut self) -> (Id, Vec<u8>) {
        let len = 1 + self.rng.below(2500);
        (id(2 << 32 | self.rng.below(1 << 30)), text(&mut self.rng, len))
    }

    fn facts(&mut self) -> Result<()> {
        let mut now = self.truth.clone();
        let mut all = vec![];
        for _ in 0..1 + self.rng.below(3) {
            let space = SPACES[self.rng.below(3) as usize];
            let key = vec![b'k' + self.rng.below(3) as u8; 1 + self.rng.below(2) as usize];
            // the last one counts, and the ledger wants each name once
            if all.iter().any(|(s, k, _)| (*s, k) == (space, &key)) {
                continue;
            }
            let there = now.facts.contains_key(&(space, key.clone()));
            let len = length(&mut self.rng);
            let value = (!there || self.rng.below(3) > 0).then(|| text(&mut self.rng, len));
            match &value {
                Some(v) => _ = now.facts.insert((space, key.clone()), v.clone()),
                None => _ = now.facts.remove(&(space, key.clone())),
            }
            all.push((space, key, value));
        }
        let changes = all.iter().map(|(s, k, v)| match v {
            Some(v) => Change::Put(fact_name(*s, k), v.clone()),
            None => Change::Delete(fact_name(*s, k)),
        });
        let facts: Vec<Fact> =
            all.iter().map(|(space, key, v)| Fact { space: *space, key, value: v.as_deref() }).collect();
        self.commit(changes.collect(), now, |s| s.change(&facts))
    }

    /// One step. An error is the store's.
    pub fn step(&mut self) -> Result<()> {
        let n = self.steps;
        self.steps += 1;
        if n.is_multiple_of(2) {
            let how_many = [1, 1, 3, 4][n / 2 % 4];
            return self.put(how_many);
        }
        let kind = KINDS[n / 2 % KINDS.len()];
        let mut did = true;
        match kind {
            Kind::Facts => self.facts()?,
            Kind::Erase => {
                let live: Vec<Id> = self.truth.voices.values().filter(|v| v.1.is_some()).map(|v| v.0).collect();
                // one with several voices, if there is one: half of them erased must be found out
                let several = live.iter().find(|r| live.iter().filter(|x| x == r).count() > 1);
                let Some(row) = several.or(live.first()).copied() else { return Ok(()) };
                let mut now = self.truth.clone();
                let mut changes = vec![];
                for (s, voice) in now.voices.iter_mut().filter(|v| v.1 .0 == row && v.1 .1.is_some()) {
                    voice.1 = None;
                    changes.push(Change::Erase(voice_name(s)));
                }
                let voices = changes.len();
                let erased = self.commit(changes, now, |s| s.erase(&row))?;
                assert_eq!(erased, voices);
                if voices > 1 {
                    self.did("several voices erased");
                }
            }
            Kind::PieceWhole => {
                let (hash, b) = self.piece();
                let mut now = self.truth.clone();
                now.pieces.insert(hash, b.clone());
                let changes = vec![Change::Put(piece_name(&hash), b.clone())];
                self.commit(changes, now, |s| s.put_piece(&hash, b.len() as u64, &mut &b[..]))?;
            }
            Kind::PieceInSteps => {
                let (hash, b) = self.piece();
                let mut w = self.store().begin_piece(&hash, b.len() as u64)?;
                let (one, two) = b.split_at(b.len() / 2);
                w.write(one)?;
                // the store goes on meanwhile
                self.put(1)?;
                w.write(two)?;
                let mut now = self.truth.clone();
                now.pieces.insert(hash, b.clone());
                self.commit(vec![Change::Put(piece_name(&hash), b.clone())], now, |s| s.finish_piece(&mut w))?;
            }
            Kind::PieceGivenUp => {
                let (hash, b) = self.piece();
                let mut w = self.store().begin_piece(&hash, b.len() as u64 + 1)?;
                w.write(&b)?;
                self.store().give_up_piece(w)?;
                // and one that is just dropped, then written after all
                let (hash, b) = self.piece();
                let mut w = self.store().begin_piece(&hash, b.len() as u64)?;
                w.write(&b[..b.len() / 2])?;
                drop(w);
                let mut now = self.truth.clone();
                now.pieces.insert(hash, b.clone());
                let changes = vec![Change::Put(piece_name(&hash), b.clone())];
                self.commit(changes, now, |s| s.put_piece(&hash, b.len() as u64, &mut &b[..]))?;
            }
            Kind::PieceRemoved => {
                let Some(hash) = self.truth.pieces.keys().next().copied() else { return Ok(()) };
                let mut now = self.truth.clone();
                now.pieces.remove(&hash);
                self.commit(vec![Change::Delete(piece_name(&hash))], now, |s| s.remove_piece(&hash))?;
            }
            Kind::Tidy => {
                did = false;
                for segment in 1..self.store().segments() {
                    did |= self.store().tidy(segment)?;
                }
            }
            Kind::TidyFacts => {
                did = false;
                for _ in 0..2 {
                    did |= self.store().tidy_facts(false)?;
                }
            }
            Kind::Close => _ = self.again(true, 1, |_| Ok(()))?,
            Kind::End => _ = self.again(false, 1, |_| Ok(()))?,
            Kind::NewRule => {
                assert!(self.again(true, 2, |_| Ok(()))?.index_made_again);
                self.put(2)?;
                assert!(self.again(false, 1, |_| Ok(()))?.index_made_again);
            }
            Kind::NoIndex => {
                let delete = |files: &SimFiles| ceg_store::files::Files::delete(files, "index");
                assert!(self.again(false, 1, delete)?.index_made_again);
            }
            Kind::Proof => {
                let last = self.store().feed(0, usize::MAX)?.pop().map_or(0, |h| h.number);
                self.store().set_proof(last, 1, b"a proof")?;
            }
            Kind::Flush => self.store().flush()?,
        }
        if did {
            self.did(&format!("{kind:?}"));
        }
        Ok(())
    }
}

/// The workload as the harness takes it.
pub struct Work {
    pub seed: u64,
    pub steps: usize,
    pub settings: Settings,
    /// A store with a mistake in it may fail by itself: the work ends there, and what was done until then is
    /// looked at.
    pub may_fail: bool,
}

impl Work {
    pub fn new(seed: u64, steps: usize) -> Self {
        Work { seed, steps, settings: settings(), may_fail: false }
    }
}

impl Subject for Work {
    type Store = Sim;

    fn open(&self, files: &SimFiles) -> Result<Sim> {
        Ok(open_as(files, 1, self.settings)?.0)
    }

    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let mut run = Run::new(files, self.seed, self.settings, Some(ledger))?;
        for _ in 0..self.steps {
            match run.step() {
                Err(_) if self.may_fail => return Ok(()),
                done => done?,
            }
        }
        Ok(())
    }

    fn look(&self, store: Sim, files: &SimFiles, _: &[Vec<u8>]) -> Result<Seen> {
        let found = content(&store)?;
        let index_right = index_is_right(&store, files.disk(), self.settings)?;
        let (new, bytes) = (id(u64::MAX), statement(&[1], &[2], 1, 1, b"a new row"));
        store.put(&[Put { statement: new, row: new, first_held: 1, bytes: &bytes }])?;
        store.close()?;
        let voice = self.open(files)?.statement(&new)?;
        Ok(Seen { found, index_right, takes_a_new_row: voice.is_some_and(|v| v.text == Text::Whole(bytes)) })
    }
}
