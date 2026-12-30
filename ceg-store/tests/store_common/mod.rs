//! A workload over the whole store, for the harness of `sim` and for tests without it.
//!
//! [`Work`] is a [`Subject`]: `power_cuts(&Work::new(seed, steps), plan)`, `faults(..)` and `flipped_bits(..)` all
//! take it. Every second step is a put; the others go through [`KINDS`] in turn, so that
//! `2 * KINDS.len()` steps have done each once. What it does depends on the seed alone.
#![allow(dead_code)]
use ceg_store::{
    files::Files,
    log::{self, Change as Fact},
    sim::{
        harness::{Change, Found, Ledger, Seen, Subject, FALSE_DAMAGE, NOT_AGAIN},
        Disk, Rng, SimFiles,
    },
    store::{Opening, Settings, Store, Text, Unrecorded},
    types::{Held, Id, Key, Number, Put, Reading, Rule, Space},
    Error, Result,
};
use std::{collections::BTreeMap, fmt::Write, sync::Arc};

#[cfg(not(feature = "redb"))]
pub type Engine = ceg_store::index::MemoryIndex;
#[cfg(feature = "redb")]
pub type EngineOn<F> = ceg_store::index::RedbIndex<F>;
#[cfg(feature = "redb")]
pub type Engine = EngineOn<SimFiles>;

#[cfg(not(feature = "redb"))]
pub fn engine(_: &SimFiles) -> Result<Engine> {
    Ok(Engine::new())
}
#[cfg(feature = "redb")]
pub fn engine(files: &SimFiles) -> Result<Engine> {
    Engine::open(files.clone())
}

pub type Sim<I = Engine> = Store<SimFiles, I, ByBytes>;

/// An empty disk of one of three hosts: a delete is safe at once, as on Unix; it is not; and names are safe with
/// their files, as on Windows.
pub fn any_disk(n: u64) -> SimFiles {
    match n % 3 {
        0 => SimFiles::new().deletes_are_safe(),
        1 => SimFiles::new(),
        _ => SimFiles::new().names_by_file(),
    }
}

/// Where a store can be: the simulated disk, or a folder of this system.
pub trait Place {
    type Files: Files;
    type Index: ceg_store::index::Index;
    fn open_store(&self, version: u64, settings: Settings) -> Result<(On<Self>, Opening)>;
    /// The store is not open.
    fn delete_index(&self) -> Result<()>;
    /// Operations so far, where somebody counts them.
    fn operations(&self) -> u64;
    /// Which file each of them was done to.
    fn touched(&self, _: std::ops::Range<u64>) -> Vec<(u64, String)> {
        vec![]
    }
}
pub type On<P> = Store<<P as Place>::Files, <P as Place>::Index, ByBytes>;

impl Place for SimFiles {
    type Files = SimFiles;
    type Index = Engine;
    fn open_store(&self, version: u64, settings: Settings) -> Result<(Sim, Opening)> {
        open_as(self, version, settings)
    }
    fn delete_index(&self) -> Result<()> {
        self.delete("index")
    }
    fn operations(&self) -> u64 {
        SimFiles::operations(self)
    }
    fn touched(&self, operations: std::ops::Range<u64>) -> Vec<(u64, String)> {
        SimFiles::touched(self, operations)
    }
}

/// Open a folder that nobody has open. If it is locked all the same, say who has it before the test fails.
#[cfg(all(feature = "redb", any(unix, windows)))]
pub fn open_folder(folder: &std::path::Path, version: u64, settings: Settings) -> Result<(On<Folder>, Opening)> {
    let opened = Store::open_folder(folder, ByBytes(version), settings);
    #[cfg(target_os = "linux")]
    if matches!(opened, Err(Error::Locked)) {
        use std::os::unix::fs::MetadataExt;
        let inode = std::fs::metadata(folder.join("lock")).map(|m| m.ino());
        let locks = std::fs::read_to_string("/proc/locks").unwrap_or_default();
        println!("LOCKED: inode {inode:?}, this process is {}; /proc/locks:\n{locks}", std::process::id());
    }
    opened
}

/// A folder of this system, opened as a caller opens it, with its lock.
#[cfg(all(feature = "redb", any(unix, windows)))]
#[derive(Clone)]
pub struct Folder(pub std::path::PathBuf);

#[cfg(all(feature = "redb", any(unix, windows)))]
impl Place for Folder {
    type Files = ceg_store::files::SystemFiles;
    type Index = EngineOn<Self::Files>;
    fn open_store(&self, version: u64, settings: Settings) -> Result<(On<Self>, Opening)> {
        open_folder(&self.0, version, settings)
    }
    fn delete_index(&self) -> Result<()> {
        Ok(std::fs::remove_file(self.0.join("index"))?)
    }
    fn operations(&self) -> u64 {
        0
    }
}

/// Rows, and what they may name.
pub const IDS: u64 = 16;
pub const FAMILIES: [u16; 4] = [0, 1, 256, 65535];
pub const SPACES: [Space; 3] = [0, 1, 255];

pub fn env(name: &str, or: u64) -> u64 {
    std::env::var(name).map_or(or, |v| v.parse().unwrap())
}

/// The random numbers of a workload. With `SHIFT=1`, `2`, .. every test has other workloads than in a plain run: a test that finds
/// a breakage only without that rests on luck, and is blind after the next change of what the log writes.
pub fn seeded(seed: u64) -> Rng {
    Rng(seed.wrapping_add(env("SHIFT", 0) * 1_000_003))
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
        let keys: Vec<Key> = (0..next()).map(|_| key(next() + u64::from(self.0 == 2))).collect();
        let room = next();
        Reading {
            names,
            // the same keys for the lists in order of the row's id
            by_row: keys.clone(),
            keys,
            room: (room > 0).then(|| (key(room), FAMILIES[next() as usize % 4])),
        }
    }
}

pub fn settings() -> Settings {
    // small segments, so that a workload has several
    let log = log::Settings { statements: 6 << 10, facts: 4 << 10, salt: Some(7), begin_lost_anew: false };
    let mut settings = Settings::default();
    (settings.log, settings.flush_every) = (log, 5);
    settings
}

pub fn open_as(files: &SimFiles, version: u64, settings: Settings) -> Result<(Sim, Opening)> {
    #[cfg(feature = "redb")]
    let index = || settings.open_index(files.clone());
    #[cfg(not(feature = "redb"))]
    let index = || engine(files);
    Store::open(Arc::new(files.clone()), index, ByBytes(version), settings)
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
pub fn content<F: Files, I: ceg_store::index::Index>(store: &Store<F, I, ByBytes>) -> Result<Names> {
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
pub fn lists<F: Files, I: ceg_store::index::Index>(store: &Store<F, I, ByBytes>) -> Result<String> {
    let mut s = String::new();
    for held in store.feed(0, usize::MAX)? {
        _ = writeln!(s, "{held:?} {:?}", store.held(&held.statement)?.map(|h| h.number));
    }
    let numbers = |held: Vec<Held>| held.iter().map(|h| h.number).collect::<Vec<Number>>();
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
    for keys in [vec![key(1)], (0..6).map(key).collect()] {
        _ = writeln!(s, "{:?}", store.rows_under(&keys, None, usize::MAX)?);
    }
    _ = writeln!(s, "{:?} {:?}", store.statements_from(&[0; 32], usize::MAX)?, store.newest()?);
    for space in SPACES {
        _ = writeln!(s, "{space}: {:?}", store.facts(space, &[], usize::MAX)?);
    }
    _ = writeln!(s, "{:?}", store.pieces(&[0; 32], usize::MAX)?);
    Ok(s)
}

/// A proof that says whose it is: the statement, the rules, which commit of proofs it was in, and the numbers of all
/// that were set together.
fn proof_of(statement: &Id, rules: u64, commit: u64, together: &[Number]) -> Vec<u8> {
    let numbers = [rules, commit].into_iter().chain(together.iter().copied());
    statement.iter().copied().chain(numbers.flat_map(u64::to_be_bytes)).collect()
}

/// Proofs for these, in one commit whose number is greater than that of any before. Every other commit is made under
/// other rules.
pub fn set_some_proofs<F: Files, I: ceg_store::index::Index>(
    store: &Store<F, I, ByBytes>,
    held: &[Held],
    commit: u64,
) -> Result<()> {
    let (rules, together) = (1 + commit % 2, held.iter().map(|h| h.number).collect::<Vec<_>>());
    let all: Vec<_> = held.iter().map(|h| (h.number, proof_of(&h.statement, rules, commit, &together))).collect();
    store.set_proofs(&all.iter().map(|(n, p)| (*n, rules, &p[..])).collect::<Vec<_>>())
}

/// Proofs may be lost, all or none of a commit. Those that are there are the ones that were given to that very
/// statement, no erased one has one, and the list by rules says the same. How many there are.
pub fn proofs_are_right<F: Files, I: ceg_store::index::Index>(store: &Store<F, I, ByBytes>) -> Result<usize> {
    loop {
        // an index that is made again in the middle of this has no proofs from then on
        let before = store.index_news().len();
        let found = all_proofs_are_right(store);
        if store.index_news().len() == before {
            return found;
        }
    }
}

fn all_proofs_are_right<F: Files, I: ceg_store::index::Index>(store: &Store<F, I, ByBytes>) -> Result<usize> {
    let mut by_rules = [vec![], vec![]];
    // of each number that has a proof: its commit, and who was in that
    let mut there: BTreeMap<Number, (u64, Vec<Number>)> = BTreeMap::new();
    let mut erased = std::collections::BTreeSet::new();
    for h in store.feed(0, usize::MAX)? {
        if h.erased {
            erased.insert(h.number);
        }
        let Some((rules, proof)) = store.proof(h.number)? else { continue };
        let numbers: Vec<u64> = proof
            .get(32..)
            .unwrap_or_default()
            .chunks_exact(8)
            .map(|b| b.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
            .collect();
        let [_, commit, together @ ..] = &numbers[..] else { return Err(Error::Invalid("a proof that is not whole")) };
        if h.erased || proof != proof_of(&h.statement, rules, *commit, together) {
            return Err(Error::Invalid("a proof of another statement, or of an erased one"));
        }
        by_rules.get_mut(rules as usize - 1).ok_or(Error::Invalid("a proof under other rules"))?.push(h.number);
        there.insert(h.number, (*commit, together.to_vec()));
    }
    // whoever was set with it has its proof too, or a later one, or was erased since
    for (commit, together) in there.values() {
        if !together.iter().all(|n| erased.contains(n) || there.get(n).is_some_and(|t| t.0 >= *commit)) {
            return Err(Error::Invalid("a part of the proofs that were set together"));
        }
    }
    for (rules, numbers) in (1..).zip(&by_rules) {
        let listed: Vec<Number> = store.proofs(rules, 0, usize::MAX)?.iter().map(|h| h.number).collect();
        if listed != *numbers {
            return Err(Error::Invalid("the list of proofs by rules is another"));
        }
    }
    Ok(there.len())
}

/// Does the index say what one made from nothing says? That one works on a copy of the disk.
pub fn index_is_right<F: Files, I: ceg_store::index::Index>(
    store: &Store<F, I, ByBytes>,
    disk: Disk,
    settings: Settings,
) -> Result<bool> {
    let files = Arc::new(SimFiles::from_disk(disk, false));
    let (again, _) = Store::open(files, || Ok(ceg_store::index::MemoryIndex::new()), ByBytes(1), settings)?;
    Ok(lists(store)? == lists(&again)? && content(store)? == content(&again)?)
}

/// Open the store and ask it everything: its content and its lists. A damaged index may be found out only when it
/// is read. That is an error, once: the next open makes the index again. Whether it came to that.
pub fn open_and_ask(files: &SimFiles) -> Result<(Sim, Opening, Names, String, bool)> {
    let ask = || {
        let (s, opening) = open(files)?;
        let (names, lists) = (content(&s)?, lists(&s)?);
        Ok((s, opening, names, lists))
    };
    let (all, twice) = match ask() {
        Err(Error::Damaged { file, .. }) if file == "index" => (ask()?, true),
        all => (all?, false),
    };
    Ok((all.0, all.1, all.2, all.3, twice))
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
    /// One statement of a row that has others, if there is one.
    EraseVoice,
    /// The index is made again since the rule is new, takes a statement, and is made again for the old rule.
    NewRule,
    Flush,
    /// The index is deleted between two runs.
    NoIndex,
}

pub const KINDS: [Kind; 21] = [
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
    Kind::EraseVoice,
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

pub type Told<'a> = Box<dyn FnMut(&Truth) + 'a>;

/// The store at work: one step after another.
pub struct Run<'a, P: Place = SimFiles> {
    pub files: P,
    pub settings: Settings,
    /// `None` only while it is opened again.
    store: Option<On<P>>,
    pub truth: Truth,
    /// Called with what the store must have after each commit that was confirmed.
    pub confirmed: Option<Told<'a>>,
    ledger: Option<&'a Ledger>,
    rng: Rng,
    pub long: bool,
    /// A disk that is full refuses a change and no more: the ledger is told that it was refused, and the work goes on.
    pub goes_on: bool,
    steps: usize,
    /// How often each kind did something, and segments that were tidied and began. The ledger is told of the same
    /// names as parts of the work.
    pub did: BTreeMap<String, usize>,
}

impl<'a, P: Place + Clone> Run<'a, P> {
    pub fn new(files: &P, seed: u64, settings: Settings, ledger: Option<&'a Ledger>) -> Result<Self> {
        let store = Some(files.open_store(1, settings)?.0);
        let (truth, did) = Default::default();
        Ok(Run {
            files: files.clone(),
            settings,
            store,
            truth,
            confirmed: None,
            ledger,
            rng: seeded(seed),
            long: false,
            goes_on: false,
            steps: 0,
            did,
        })
    }

    pub fn store(&self) -> &On<P> {
        self.store.as_ref().unwrap()
    }

    /// Tell the ledger, do it, tell the ledger, and keep account.
    fn commit<T>(&mut self, changes: Vec<Change>, now: Truth, f: impl FnOnce(&On<P>) -> Result<T>) -> Result<T> {
        if let Some(l) = self.ledger {
            l.begin(changes);
        }
        let done = f(self.store());
        if let (Err(Error::Full), true, Some(l)) = (&done, self.goes_on, self.ledger) {
            l.refused();
        }
        let done = done?;
        if let Some(l) = self.ledger {
            l.confirm();
        }
        self.truth = now;
        if let Some(f) = &mut self.confirmed {
            f(&self.truth);
        }
        Ok(done)
    }

    /// Whether there is a store: a close that failed has none.
    pub fn is_open(&self) -> bool {
        self.store.is_some()
    }

    /// Open it again after an open or a close that failed.
    pub fn open_again(&mut self) -> Result<Opening> {
        self.again(false, 1, |_| Ok(()))
    }

    /// The operations since `from` did this.
    fn did(&mut self, what: &str, from: u64) {
        if let Some(l) = self.ledger {
            l.part(what, from..self.files.operations());
        }
        *self.did.entry(what.to_owned()).or_default() += 1;
    }

    fn put(&mut self, how_many: u64) -> Result<()> {
        let mut now = self.truth.clone();
        let mut puts = vec![];
        for _ in 0..how_many {
            let statement = id(1 << 32 | now.voices.len() as u64);
            let (row, mut bytes) = (id(self.rng.below(IDS)), random_statement(&mut self.rng));
            if self.long {
                bytes.extend(text(&mut self.rng, 2500));
            }
            now.voices.insert(statement, (row, Some(bytes.clone())));
            puts.push((statement, row, bytes));
        }
        let changes = puts.iter().map(|p| Change::Put(voice_name(&p.0), p.2.clone())).collect();
        let puts: Vec<Put> =
            puts.iter().map(|p| Put { statement: p.0, row: p.1, first_held: 5, bytes: &p.2 }).collect();
        let (segments, from) = (self.store().segments(), self.files.operations());
        self.commit(changes, now, |s| s.put(&puts))?;
        if self.store().segments() > segments {
            self.did("a new segment", from);
        }
        self.did(if how_many == 1 { "a put" } else { "a batch" }, from);
        if let Some(l) = self.ledger {
            // the log's write, which is the first thing a put does, and what is done last
            let to = self.files.operations();
            l.part("a put begins", from..from + 1);
            l.part("a put ends", to - 2..to);
        }
        Ok(())
    }

    /// Open the store again after `between`, with or without closing it before.
    fn again(&mut self, close: bool, version: u64, between: impl FnOnce(&P) -> Result<()>) -> Result<Opening> {
        if let (Some(store), true) = (self.store.take(), close) {
            store.close()?;
        }
        between(&self.files)?;
        let (store, opening) = self.files.open_store(version, self.settings)?;
        self.store = Some(store);
        Ok(opening)
    }

    /// A segment was tidied since `from`: the note that says so, the copying, and the end, which begins with the
    /// word in the log.
    fn did_tidy(&mut self, from: u64) {
        let touched = self.files.touched(from..self.files.operations());
        let Some(note) = touched.iter().rposition(|t| t.1 == "tidying") else { return };
        let begins = touched.iter().find(|t| t.1 == "tidying").map_or(0, |t| t.0);
        let Some((copy, new)) = touched.get(note + 1) else { return };
        let ends = touched[note + 1..].iter().find(|t| t.1 != *new).map_or(from, |t| t.0);
        if let Some(l) = self.ledger {
            l.part("a tidying's note", begins..*copy);
            l.part("a tidying copies", *copy..ends);
        }
        *self.did.entry("a tidying copies".into()).or_default() += (ends - copy) as usize;
        self.did("a tidying ends", ends);
    }

    fn piece(&mut self) -> (Id, Vec<u8>) {
        let len = 1 + self.rng.below(2500);
        (id(2 << 32 | self.rng.below(1 << 30)), text(&mut self.rng, len))
    }

    fn facts(&mut self) -> Result<()> {
        let mut now = self.truth.clone();
        let (mut all, mut what) = (vec![], std::collections::BTreeSet::new());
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
            what.insert(match (&value, there) {
                (Some(_), false) => "a new fact",
                (Some(_), true) => "a fact replaced",
                _ => "a fact deleted",
            });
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
        let from = self.files.operations();
        self.commit(changes.collect(), now, |s| s.change(&facts))?;
        what.into_iter().for_each(|w| self.did(w, from));
        Ok(())
    }

    /// Put one statement.
    pub fn put_one(&mut self) -> Result<()> {
        self.put(1)
    }

    /// Delete one fact, and nothing else in the same commit. False: there is none.
    pub fn delete_a_fact(&mut self) -> Result<bool> {
        let Some((space, key)) = self.truth.facts.keys().next().cloned() else { return Ok(false) };
        let mut now = self.truth.clone();
        now.facts.remove(&(space, key.clone()));
        let changes = vec![Change::Delete(fact_name(space, &key))];
        self.commit(changes, now, |s| s.change(&[Fact { space, key: &key, value: None }]))?;
        Ok(true)
    }

    /// Delete one fact and put a new one, in one commit.
    pub fn delete_a_fact_and_put_one(&mut self) -> Result<()> {
        let (space, key) = self.truth.facts.keys().next().cloned().unwrap();
        let (new, value) = (self.steps.to_be_bytes(), text(&mut self.rng, 40));
        let mut now = self.truth.clone();
        now.facts.remove(&(space, key.clone()));
        now.facts.insert((space, new.to_vec()), value.clone());
        let changes = vec![Change::Delete(fact_name(space, &key)), Change::Put(fact_name(space, &new), value.clone())];
        let facts = [Fact { space, key: &key, value: None }, Fact { space, key: &new, value: Some(&value) }];
        self.commit(changes, now, |s| s.change(&facts))
    }

    /// One step. An error is the store's.
    pub fn step(&mut self) -> Result<()> {
        let n = self.steps;
        self.steps += 1;
        if n.is_multiple_of(2) {
            let how_many = [1, 1, 3, 4][n / 2 % 4];
            return self.put(how_many);
        }
        self.kind(KINDS[n / 2 % KINDS.len()])
    }

    /// One thing beside putting statements.
    pub fn kind(&mut self, kind: Kind) -> Result<()> {
        let from = self.files.operations();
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
                    self.did("several voices erased", from);
                }
            }
            Kind::EraseVoice => {
                let live: Vec<(Id, Id)> =
                    self.truth.voices.iter().filter(|v| v.1 .1.is_some()).map(|(s, v)| (*s, v.0)).collect();
                // not the first one of its row, so that a whole voice stays before it
                let second = live.iter().rfind(|(s, row)| live.iter().any(|(t, r)| r == row && t != s));
                let Some((statement, _)) = second.or(live.last()).copied() else { return Ok(()) };
                let mut now = self.truth.clone();
                now.voices.get_mut(&statement).unwrap().1 = None;
                let changes = vec![Change::Erase(voice_name(&statement))];
                assert!(self.commit(changes, now, |s| s.erase_voice(&statement))?);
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
                    let from = self.files.operations();
                    if self.store().tidy(segment)? {
                        did = true;
                        self.did_tidy(from);
                    }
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
                assert!(self.again(false, 1, P::delete_index)?.index_made_again);
            }
            Kind::Proof => {
                // the newest and some before it, in one commit
                let mut held = self.store().feed(0, usize::MAX)?;
                held.retain(|h| !h.erased);
                let some = held.split_off(held.len().saturating_sub(5));
                set_some_proofs(self.store(), &some, self.steps as u64)?;
            }
            Kind::Flush => self.store().flush()?,
        }
        if did {
            self.did(&format!("{kind:?}"), from);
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
    /// Every statement lies in five sectors or more: a cut in its write tears its middle out often.
    pub long: bool,
    /// Nothing was damaged, only cut: an open that tells of damage is wrong. And a second open finds what the first
    /// one found ([`same_again`]).
    pub strict: bool,
}

impl Work {
    pub fn new(seed: u64, steps: usize) -> Self {
        Work { seed, steps, settings: settings(), may_fail: false, long: false, strict: false }
    }
    pub fn strict(seed: u64, steps: usize) -> Self {
        Work { strict: true, ..Work::new(seed, steps) }
    }
}

impl Subject for Work {
    type Store = Sim;

    fn open(&self, files: &SimFiles) -> Result<Sim> {
        let (store, opening) = open_as(files, 1, self.settings)?;
        unrecorded_is_right(&store, &files.disk(), &opening)?;
        match self.strict && (!opening.damage.is_empty() || opening.facts_lost) {
            true => Err(Error::Invalid(FALSE_DAMAGE)),
            false => Ok(store),
        }
    }

    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let mut run = Run::new(files, self.seed, self.settings, Some(ledger))?;
        run.long = self.long;
        for _ in 0..self.steps {
            match run.step() {
                Err(_) if self.may_fail => return Ok(()),
                done => done?,
            }
        }
        Ok(())
    }

    fn look(&self, store: Sim, files: &SimFiles, _: &[Vec<u8>]) -> Result<Seen> {
        if self.strict && every_so_often(&files.disk()) {
            same_again(&store, files, true, &|files| open_as(files, 1, self.settings))?;
        }
        look_at(store, files, self.settings, || self.open(files))
    }
}

/// In a plain run about one of sixteen, and always the same ones; with `CUTS` or `FULL` every one.
fn every_so_often(disk: &Disk) -> bool {
    static ALL: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| ["CUTS", "FULL"].iter().any(|v| std::env::var(v).is_ok()));
    *ALL || disk.0.values().map(|b| b.len() as u64 / 8).sum::<u64>().is_multiple_of(16)
}

/// The files of large pieces that no fact names are told of, and nothing else is, if facts are lost. If none are, the open
/// says that there is no such file, and does not look.
pub fn unrecorded_is_right<F: Files, I: ceg_store::index::Index>(
    store: &Store<F, I, ByBytes>,
    disk: &Disk,
    opening: &Opening,
) -> Result<()> {
    let hash = |name: &str| -> Option<Id> {
        let hex = name.strip_prefix("bytes/")?.rsplit('/').next()?;
        let byte = |i: usize| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok();
        (0..32).map(byte).collect::<Option<Vec<u8>>>()?.try_into().ok()
    };
    let there: BTreeMap<Id, u64> =
        disk.0.iter().filter_map(|(n, b)| Some((hash(n)?, b.len() as u64))).filter(|f| f.1 > 0).collect();
    let known = store.pieces(&[0; 32], usize::MAX)?;
    let right = match (&opening.unrecorded, opening.facts_lost) {
        (Unrecorded::Nothing, false) => true,
        (Unrecorded::Files(files), true) => {
            let told: BTreeMap<Id, u64> = files.iter().filter(|f| f.1 > 0).copied().collect();
            told == there.into_iter().filter(|f| !known.contains(&f.0)).collect()
        }
        _ => false,
    };
    match right {
        true => Ok(()),
        false => Err(Error::Invalid("files that no fact names are not told of as they are")),
    }
}

pub fn without_index(mut disk: Disk) -> SimFiles {
    disk.0.remove("index");
    SimFiles::from_disk(disk, false)
}

/// How often [`same_again`] let a later open be silent about the words of how far a log is confirmed.
pub static WORDS_TOLD_ONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

type Opened<F, I> = Result<(Store<F, I, ByBytes>, Opening)>;

/// An open is the same the second time: it shows the same, cuts nothing off, and with the index gone it tells of the
/// same damage. Works on copies of the disk as the open store has left it.
///
/// `gone`: also with the index gone. Where there is damage, ask that only of a store that was opened without its index
/// the first time too: an index knows of rows that the log has lost.
pub fn same_again<F: Files, I: ceg_store::index::Index>(
    store: &Store<F, I, ByBytes>,
    files: &SimFiles,
    gone: bool,
    open: &dyn Fn(&SimFiles) -> Opened<F, I>,
) -> Result<()> {
    let (mut disk, shown) = (files.disk(), (content(store)?, lists(store)?));
    // what was found is told until the host does something. Without that a second open has to find nothing itself
    disk.0.remove("not-told");
    let look = |files: &SimFiles| {
        let (store, opening) = open(files)?;
        if opening.cut > 0 {
            return Err(Error::Invalid("a second open cuts something off"));
        }
        unrecorded_is_right(&store, &files.disk(), &opening)?;
        match (content(&store)?, lists(&store)?) == shown {
            true => Ok(opening),
            false => Err(Error::Invalid("a second open finds other things")),
        }
    };
    look(&SimFiles::from_disk(disk.clone(), false))?;
    if !gone {
        return Ok(());
    }
    let second = without_index(disk);
    let first = look(&second)?;
    let third = look(&without_index(second.disk()))?;
    let told_once = |d: &log::Damage| match (&*d.file, d.may_hide()) {
        // it is mended
        ("tidying", _) => true,
        // The words of how far a log is confirmed: they are written again, and that something of this log may be lost is
        // written down for good.
        ("confirmed", which) => {
            let still = match which {
                Some(log::Which::Statements) => first.statements_lost && third.statements_lost,
                _ => first.facts_lost && third.facts_lost,
            };
            WORDS_TOLD_ONCE.fetch_add(still.into(), std::sync::atomic::Ordering::Relaxed);
            still
        }
        _ => false,
    };
    match first.damage.iter().all(|d| third.damage.contains(d) || told_once(d)) {
        true => Ok(()),
        false => Err(Error::Invalid("a later open does not tell of damage that is still there")),
    }
}

/// A cut may leave a file that nothing reads: that shows only when what is in it is erased. So erase one row of each
/// segment, and then one statement alone. The rows, and the texts that must be gone.
fn erase_some<'a, F: Files, I: ceg_store::index::Index>(
    store: &Store<F, I, ByBytes>,
    found: &'a Names,
) -> Result<(Vec<Id>, Vec<&'a [u8]>)> {
    let mut rows = BTreeMap::new();
    let live = store.feed(0, usize::MAX)?.into_iter().filter(|h| !h.erased);
    live.for_each(|h| _ = rows.entry(h.at.segment).or_insert(h.row));
    let rows: Vec<Id> = rows.into_values().collect();
    let mut gone = vec![];
    for row in &rows {
        for voice in store.voices(row)? {
            if let Some(Found::Value(text)) = found.get(&voice_name(&voice.statement)) {
                gone.push(&text[..]);
            }
        }
        store.erase(row)?;
    }
    // and one statement alone
    let newest = store.feed(0, usize::MAX)?.into_iter().rfind(|h| !h.erased);
    if let Some(h) = newest {
        if let Some(Found::Value(text)) = found.get(&voice_name(&h.statement)) {
            gone.push(&text[..]);
        }
        if !store.erase_voice(&h.statement)? {
            return Err(Error::Invalid("a statement that is held was not erased"));
        }
    }
    Ok((rows, gone))
}

/// Is something of these texts in a file of the statements?
fn text_left(disk: &Disk, gone: &[&[u8]]) -> bool {
    // sixteen random bytes are in no other text
    let pieces: std::collections::HashSet<&[u8]> = gone.iter().flat_map(|t| t.rchunks_exact(16).take(8)).collect();
    // most of a file needs no look into them: how each begins
    let two = |w: &[u8]| usize::from(w[0]) << 8 | usize::from(w[1]);
    let mut begins = vec![false; 1 << 16];
    pieces.iter().for_each(|p| begins[two(p)] = true);
    let mut logs = disk.0.iter().filter(|f| f.0.starts_with("log-"));
    logs.any(|(_, b)| b.windows(16).any(|w| begins[two(w)] && pieces.contains(w)))
}

/// Everything a store on this disk has, and whether its index is right. Then it must take one of each change: a put, a
/// new fact and one replaced, a piece, and erasures; and open again with all of them there. `takes_a_new_row` is all of
/// that.
pub fn look_at<F: Files, I: ceg_store::index::Index>(
    store: Store<F, I, ByBytes>,
    files: &SimFiles,
    settings: Settings,
    again: impl Fn() -> Result<Store<F, I, ByBytes>>,
) -> Result<Seen> {
    let found = content(&store)?;
    // every entry of every table by the rule; and what a store made from this disk without its index says
    // and it only reads, but for the pages of a small cache that the index writes: what is asked after it is asked of
    // the disk that the open has left
    let but_the_index = |mut disk: Disk| {
        disk.0.remove("index");
        disk
    };
    let before = but_the_index(files.disk());
    let checked = store.check()?;
    if but_the_index(files.disk()) != before {
        return Err(Error::Invalid("Store::check has written to a file"));
    }
    // the index gave an error and the store has stopped: that error is why the next call fails
    if let Some(Error::Damaged { file, at }) = &checked.answer.broke_off {
        return Err(Error::Damaged { file: file.clone(), at: *at });
    }
    let index_right = checked.found_nothing() && index_is_right(&store, files.disk(), settings)?;
    proofs_are_right(&store)?;
    let (new, bytes) = (id(u64::MAX), statement(&[1], &[2], 1, 1, b"a new row"));
    let old = store.facts(1, &[], 1)?;
    let mut changes = vec![Fact { space: 1, key: b"a new fact", value: Some(b"its value") }];
    changes.extend(old.iter().map(|key| Fact { space: 1, key, value: Some(b"another value") }));
    // a proof for each, and an erasure takes it away again
    let mut live = store.feed(0, usize::MAX)?;
    live.retain(|h| !h.erased);
    set_some_proofs(&store, &live, u64::MAX)?;
    let (rows, gone) = erase_some(&store, &found)?;
    store.put(&[Put { statement: new, row: new, first_held: 1, bytes: &bytes }])?;
    store.change(&changes)?;
    store.put_piece(&new, 5, &mut &b"bytes"[..])?;
    store.close()?;
    let store = match again() {
        Err(Error::Invalid(FALSE_DAMAGE)) => return Err(Error::Invalid(FALSE_DAMAGE)),
        store => store.map_err(|_| Error::Invalid(NOT_AGAIN))?,
    };
    if text_left(&files.disk(), &gone) {
        return Err(Error::Invalid("an erasure after the cut left the text in a file"));
    }
    let mut there = store.statement(&new)?.is_some_and(|v| v.text == Text::Whole(bytes));
    // All or none: the store was closed, but the index may have been made again, after a wrong bit or where syncs are
    // not kept. That a flush keeps them is in `proof_rest.rs`.
    let left = store.feed(0, usize::MAX)?.iter().filter(|h| !h.erased && h.statement != new).count();
    let proofs = proofs_are_right(&store)?;
    there &= proofs == left || proofs == 0;
    for c in &changes {
        there &= store.fact(c.space, c.key)?.as_deref() == c.value;
    }
    there &= store.read_piece(&new, 0, 99)?.as_deref() == Some(b"bytes");
    for row in &rows {
        there &= store.row(row)?.iter().all(|v| v.text == Text::Erased);
    }
    Ok(Seen { found, index_right, takes_a_new_row: there })
}

/// A record that this file finds in the bytes of a segment by itself, by what is written at the top of `src/log/mod.rs`
/// and with none of the store's code: a second reader.
pub struct Raw {
    pub kind: u8,
    pub from: usize,
    pub to: usize,
    pub fields: Vec<u8>,
    /// The body, if it is whole and was not overwritten.
    pub body: Option<Vec<u8>>,
}

/// Every record with a sound head in this file, a segment of a log of [`settings`], whatever lies between them.
pub fn raw_records(name: &str, file: &[u8]) -> Vec<Raw> {
    let segment: u32 = name[4..12].parse().unwrap();
    // the facts have the salt with its halves changed
    let salt = if name.starts_with("own-") { 7u64 << 32 } else { 7 };
    let word = |at: usize| Some(u32::from_le_bytes(file.get(at..at + 4)?.try_into().ok()?) as usize);
    let sound = |at: usize| -> Option<Raw> {
        let (len, head, body, crc, own) =
            (word(at + 4)?, word(at + 8)?, word(at + 12)?, word(at + 16)?, word(at + 20)?);
        let whole = file.get(at..at.checked_add(len)?)?;
        let head = whole.get(..head).filter(|h| h.len() >= 40 && h[0] == 0xCE)?;
        let mut c = crc32fast::Hasher::new();
        let place = [&salt.to_le_bytes()[..], &segment.to_le_bytes(), &(at as u32).to_le_bytes()];
        place.into_iter().chain([&head[..20], &head[40..]]).for_each(|b| c.update(b));
        if c.finalize() as usize != own {
            return None;
        }
        let live = head[24..40].iter().all(|b| *b == 0);
        let body = whole.get(head.len()..head.len() + body).filter(|b| live && crc32fast::hash(b) as usize == crc);
        Some(Raw { kind: head[1], from: at, to: at + len, fields: head[40..].to_vec(), body: body.map(<[u8]>::to_vec) })
    };
    let (mut all, mut at) = (vec![], 1024);
    while at < file.len() {
        match sound(at) {
            Some(r) => {
                at = r.to;
                all.push(r);
            }
            None => at += 8,
        }
    }
    all
}

/// What is wholly on the disk that an open found is shown, or was erased: each statement whose record is whole, in a segment
/// with one file that was not set aside. And what the open cut off had no whole commit in it. How many statements were asked for.
pub fn nothing_on_the_disk_is_passed_over<F: Files, I: ceg_store::index::Index>(
    store: &Store<F, I, ByBytes>,
    before: &Disk,
    after: &Disk,
) -> std::result::Result<u64, String> {
    let number = |n: &str| n.strip_prefix("log-").and_then(|n| n.trim_end_matches("-b").parse::<u32>().ok());
    // the files of a lost log are before the number that this note says
    let begins =
        after.0.get("log-first").and_then(|b| b.get(12..16)).map_or(1, |b| u32::from_le_bytes(b.try_into().unwrap()));
    // nobody has said here that a lost log may be begun anew, so no open may leave files out by itself
    if begins > 1 && before.0.get("log-first") != after.0.get("log-first") {
        return Err(format!("the open takes the log before segment {begins} for lost, and nobody allowed it"));
    }
    let of_the_log = |n: &String| number(n).filter(|n| *n >= begins);
    let logs: Vec<_> = before.0.iter().filter_map(|(n, b)| Some((n, of_the_log(n)?, raw_records(n, b)))).collect();
    // an erasure, wherever it is, may have reached any statement of its row
    let (mut rows, mut numbers) = (std::collections::HashSet::new(), std::collections::HashSet::new());
    for r in logs.iter().flat_map(|l| &l.2) {
        match r.kind {
            4 => _ = rows.insert(r.fields[..32].to_vec()),
            5 => _ = numbers.insert(r.fields[..8].to_vec()),
            _ => {}
        }
    }
    let mut asked = 0;
    for (name, n, records) in logs.iter().filter(|l| logs.iter().filter(|o| o.1 == l.1).count() == 1) {
        let kept = after.0.get(*name).map_or(0, |b| b.len());
        for (i, r) in records.iter().enumerate() {
            // the end of a commit, which says where it begins and how many records it has
            if r.kind == 7 && r.to > kept {
                let part = |at: usize| u32::from_le_bytes(r.fields[at..at + 4].try_into().unwrap()) as usize;
                let (start, many) = (part(0), part(4));
                let of_it = &records[i.saturating_sub(many)..i];
                let ends =
                    of_it.windows(2).all(|w| w[0].to == w[1].from) && of_it.last().is_some_and(|l| l.to == r.from);
                if of_it.len() == many && ends && of_it[0].from == start && of_it.iter().all(|r| r.body.is_some()) {
                    return Err(format!("a whole commit at {start} of {name} was cut off, at {kept}"));
                }
            }
            let (1, Some(body)) = (r.kind, &r.body) else { continue };
            if r.to > kept || rows.contains(&r.fields[48..80]) || numbers.contains(&r.fields[..8]) {
                continue;
            }
            asked += 1;
            let id: Id = r.fields[16..48].try_into().unwrap();
            let of_row = store.row(&r.fields[48..80].try_into().unwrap()).map_err(|e| e.to_string())?;
            if !of_row.iter().any(|v| matches!(&v.text, Text::Whole(b) if b == body)) {
                let is = store.statement(&id).map(|v| v.map(|v| matches!(v.text, Text::Erased)));
                return Err(format!(
                    "the statement at {} of {name} (segment {n}) is whole and not shown: {is:?}",
                    r.from
                ));
            }
        }
    }
    Ok(asked)
}

/// No fact is served with a value that is not its last: `disk` is as the open has left it. What came last for a key is
/// the last record of it with a sound head, also if its value was overwritten or is damaged, for then something newer was
/// written. How many facts were asked for.
pub fn no_older_value_is_served<F: Files, I: ceg_store::index::Index>(
    store: &Store<F, I, ByBytes>,
    disk: &Disk,
) -> std::result::Result<u64, String> {
    let mut last = BTreeMap::new();
    // the names of the files are in the order of the log
    for (name, bytes) in disk.0.iter().filter(|f| f.0.starts_with("own-0")) {
        for r in raw_records(name, bytes).into_iter().filter(|r| matches!(r.kind, 2 | 3)) {
            let two = |at: usize| u16::from_le_bytes([r.fields[at], r.fields[at + 1]]);
            let key = r.fields[16..16 + usize::from(two(2))].to_vec();
            let value = r.body.filter(|_| r.kind == 2);
            last.insert((two(0), key), (value, format!("{name} at {}", r.from)));
        }
    }
    let mut asked = 0;
    for ((space, key), (value, place)) in last.iter().filter(|f| SPACES.contains(&f.0 .0)) {
        asked += 1;
        if let Ok(Some(is)) = store.fact(*space, key) {
            if Some(&is) != value.as_ref() {
                return Err(format!("an older value of a fact is served, its last record is in {place}"));
            }
        }
    }
    Ok(asked)
}

/// Disks that a power cut leaves. A cut that takes nothing says nothing: when this goes, at the end of a test, one disk in ten has to have
/// lost something that was written and not safe.
#[derive(Default)]
pub struct Cuts {
    disks: u64,
    lost: u64,
}

impl Cuts {
    pub fn disk(&mut self, record: &ceg_store::sim::Record, after: usize, variant: u64, rng: &mut Rng) -> Disk {
        self.seen(record, after, record.disk(after, variant, rng))
    }
    pub fn seen(&mut self, record: &ceg_store::sim::Record, after: usize, disk: Disk) -> Disk {
        self.disks += 1;
        self.lost += u64::from(disk != record.killed(after).disk());
        disk
    }
}

impl Drop for Cuts {
    fn drop(&mut self) {
        println!("{} disks of a power cut, {} have lost something", self.disks, self.lost);
        assert!(std::thread::panicking() || self.disks > 0 && self.lost * 10 >= self.disks, "the cuts took nothing");
    }
}
