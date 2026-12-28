//! A real log on the simulated disk, walked into both indexes: they say the same, and what the log has.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    index::{Commit, Index, MemoryIndex, RedbIndex, Walk},
    log::{Change, Log, Settings},
    sim::SimFiles,
    types::{Held, Id, Number, Put, Reading, Rule},
    Error,
};
use index_common::{env, everything, id, key, same, Rng, FAMILIES};
use std::{collections::BTreeMap, sync::Arc};

const IDS: u64 = 24;
const SETTINGS: Settings = Settings { statements: 6 << 10, facts: 4 << 10, salt: Some(7) };

/// A statement is: how many names, the names; how many keys, the keys; room; family; then text.
struct ByBytes;

impl Rule for ByBytes {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, b: &[u8]) -> Reading {
        let mut b = b.iter().map(|x| u64::from(*x));
        let mut next = || b.next().unwrap_or(0);
        let names = (0..next()).map(|_| id(next())).collect();
        let keys = (0..next()).map(|_| key(next())).collect();
        let room = next();
        Reading { names, keys, room: (room > 0).then(|| (key(room), FAMILIES[next() as usize % 5])) }
    }
}

/// What the commits were about.
#[derive(Default, Debug)]
struct Told {
    entries: usize,
    erased: usize,
    facts: usize,
    moved: usize,
    /// Moves to where the record is already, and moves of a number the index does not have.
    there_already: usize,
    not_there: usize,
}

struct Pair {
    real: RedbIndex<SimFiles>,
    model: MemoryIndex,
    told: Told,
}

impl Pair {
    fn add(&mut self, c: &Commit) -> ceg_store::Result<()> {
        self.told.entries += c.entries.len();
        self.told.erased += c.erased.len();
        self.told.facts += c.facts.len();
        self.told.moved += c.moved.len();
        let before = held(&self.model);
        let new = |n: &Number| c.entries.iter().any(|e| e.number == *n);
        for (n, at) in c.moved.iter().filter(|m| !new(&m.0)) {
            self.told.there_already += usize::from(before.get(n).is_some_and(|h| h.at == *at));
            self.told.not_there += usize::from(!before.contains_key(n));
        }
        self.real.add(c)?;
        self.model.add(c)
    }

    /// Tell both what the log has after what they cover. How many places were damaged.
    fn walk(&mut self, log: &Log<SimFiles>) -> usize {
        let (a, b, _) = self.real.covers();
        assert_eq!(self.model.covers().0, a, "they are at the same commit");
        let damage = log.walk((a, b), &ByBytes, &mut |c| self.add(&c)).unwrap();
        assert_eq!((self.real.covers().0, self.real.covers().1), log.covers());
        damage.len()
    }

    fn agree(&self, what: &str) {
        same(&everything(&self.real, IDS).unwrap(), &everything(&self.model, IDS).unwrap(), what);
    }
}

fn held(i: &dyn Index) -> BTreeMap<Number, Held> {
    let mut all = BTreeMap::new();
    i.feed(0, &mut |h| {
        all.insert(h.number, h);
        Walk::On
    })
    .unwrap();
    all
}

/// A pair made from nothing by one walk.
fn from_nothing(log: &Log<SimFiles>) -> (Pair, usize) {
    let real = RedbIndex::open(SimFiles::new()).unwrap();
    let mut p = Pair { real, model: MemoryIndex::new(), told: Told::default() };
    let damage = p.walk(log);
    p.agree("made from nothing");
    (p, damage)
}

/// What each number's text was, and whether it was erased.
type Texts = BTreeMap<Number, (Vec<u8>, bool)>;

struct Work {
    files: SimFiles,
    log: Option<Log<SimFiles>>,
    p: Pair,
    /// The model as it was when the index in redb was flushed.
    flushed: MemoryIndex,
    texts: Texts,
    values: BTreeMap<(u16, Vec<u8>), Vec<u8>>,
    pieces: Vec<Id>,
    rng: Rng,
    statements: u64,
}

impl Work {
    fn new(seed: u64) -> Self {
        let files = SimFiles::new();
        let real = RedbIndex::open(files.clone()).unwrap();
        let log = Log::open(Arc::new(files.clone()), SETTINGS, Default::default()).unwrap().0;
        let p = Pair { real, model: MemoryIndex::new(), told: Told::default() };
        let (texts, values, pieces) = Default::default();
        let (log, flushed, rng) = (Some(log), MemoryIndex::new(), Rng(seed));
        Work { files, log, p, flushed, texts, values, pieces, rng, statements: 0 }
    }

    fn put(&mut self, n: u64) {
        let r = &mut self.rng;
        let mut puts = vec![];
        for _ in 0..n {
            let mut b = vec![];
            for (up_to, of) in [(4, IDS), (3, 6)] {
                let n = r.to(up_to);
                b.push(n as u8);
                b.extend((0..n).map(|_| r.to(of) as u8));
            }
            b.extend([r.to(4) as u8, r.to(5) as u8]);
            b.extend((0..20 + r.to(600)).map(|_| r.next() as u8));
            self.statements += 1;
            puts.push((id(1 << 40 | self.statements << 4 | 5), id(r.to(IDS)), r.next(), b));
        }
        let log = self.log.as_mut().unwrap();
        self.texts.extend((log.next_number()..).zip(puts.iter().map(|p| (p.3.clone(), false))));
        let puts: Vec<_> =
            puts.iter().map(|p| Put { statement: p.0, row: p.1, first_held: p.2, bytes: &p.3 }).collect();
        let c = log.put(&puts, &ByBytes).unwrap();
        self.p.add(&c).unwrap();
    }

    fn flush(&mut self) {
        self.p.real.flush().unwrap();
        self.flushed = self.p.model.clone();
    }

    /// One segment tidied, if it gains something.
    fn tidy(&mut self, segment: u32) {
        self.flush();
        let safe = self.flushed.covers().0;
        let log = self.log.as_mut().unwrap();
        if segment < log.segments().min(safe.segment) {
            if let Some(c) = log.tidy(segment, safe).unwrap() {
                assert!(!c.moved.is_empty());
                self.p.add(&c).unwrap();
            }
        }
    }

    /// The process dies: the index is where it was flushed, and the log says the rest. How much was damaged.
    fn die_and_open(&mut self) -> usize {
        self.log = None;
        self.files = SimFiles::from_disk(self.files.disk(), true);
        let told = std::mem::take(&mut self.p.told);
        self.p = Pair { real: RedbIndex::open(self.files.clone()).unwrap(), model: self.flushed.clone(), told };
        let covers = self.p.real.covers();
        assert_eq!(covers, self.flushed.covers(), "it is at the last flush");
        let (log, opening) = Log::open(Arc::new(self.files.clone()), SETTINGS, (covers.0, covers.1)).unwrap();
        assert!(opening.index_fits);
        let damage = self.p.walk(&log);
        self.log = Some(log);
        damage
    }

    fn step(&mut self) {
        let real = &self.p.real;
        let current = |s: u16, k: &[u8]| real.fact(s, k);
        match self.rng.to(20) {
            0..=6 => {
                let n = 1 + self.rng.to(4);
                self.put(n);
            }
            7..=9 => {
                let row = id(self.rng.to(IDS));
                let (mut places, mut numbers) = (vec![], vec![]);
                real.voices(&row, &mut |h| {
                    places.push(h.at);
                    numbers.push(h.number);
                    Walk::On
                })
                .unwrap();
                let c = self.log.as_mut().unwrap().erase(&row, &places, &ByBytes).unwrap();
                self.p.add(&c).unwrap();
                numbers.iter().for_each(|n| self.texts.get_mut(n).unwrap().1 = true);
            }
            10..=13 => {
                let r = &mut self.rng;
                let space = [0, 1, 255][r.to(3) as usize];
                let k = vec![r.to(3) as u8; 1 + r.to(3) as usize];
                let value = (r.to(4) > 0).then(|| vec![r.next() as u8; 20 + r.to(900) as usize]);
                let change = Change { space, key: &k, value: value.as_deref() };
                let c = self.log.as_mut().unwrap().change(&[change], &current).unwrap();
                self.p.add(&c).unwrap();
                match value {
                    Some(v) => _ = self.values.insert((space, k), v),
                    None => _ = self.values.remove(&(space, k)),
                }
            }
            14 => {
                let (hash, b) = (id(self.rng.next() << 4 | 5), vec![3; 1 + self.rng.to(3000) as usize]);
                let c = self.log.as_mut().unwrap().put_piece(&hash, b.len() as u64, &mut &b[..], &current).unwrap();
                self.p.add(&c).unwrap();
                self.pieces.push(hash);
            }
            15 => {
                if let Some(hash) = self.pieces.pop() {
                    let c = self.log.as_mut().unwrap().remove_piece(&hash, &current).unwrap();
                    self.p.add(&c).unwrap();
                }
            }
            16 => self.flush(),
            17 => {
                let segment = 1 + self.rng.to(u64::from(self.log.as_ref().unwrap().segments())) as u32;
                self.tidy(segment);
            }
            18 => {
                self.flush();
                let (safe, real) = (self.flushed.covers().1, &self.p.real);
                let log = self.log.as_mut().unwrap();
                if let Some(c) = log.tidy_facts(safe, &|s, k| real.fact(s, k), false).unwrap() {
                    self.p.add(&c).unwrap();
                }
            }
            _ => assert_eq!(self.die_and_open(), 0),
        }
    }

    /// Every place the index gives is that of the right record, and the numbers are the log's.
    fn check(&self, what: &str) {
        self.p.agree(what);
        let log = self.log.as_ref().unwrap();
        let held = held(&self.p.real);
        assert!(held.keys().eq(self.texts.keys()), "{what}: other numbers");
        for (n, h) in held {
            let (text, erased) = &self.texts[&n];
            let s = log.statement(h.at, &h.statement).unwrap();
            assert_eq!((s.number, s.row, s.first_held), (n, h.row, h.first_held), "{what}");
            assert_eq!((s.bytes.as_ref(), h.erased), ((!erased).then_some(text), *erased), "{what}: number {n}");
        }
        for ((space, key), value) in &self.values {
            let at = self.p.real.fact(*space, key).unwrap().unwrap();
            assert_eq!(log.fact(at, *space, key).unwrap(), *value, "{what}");
        }
    }
}

#[test]
fn both_say_what_the_log_has() {
    for seed in 0..env("LOGS", 6) {
        let mut w = Work::new(seed);
        for step in 0..400 {
            w.step();
            let what = format!("seed {seed}, step {step}");
            w.check(&what);
            if step % 20 == 19 {
                // an index made from nothing says the same: numbers, places, erasures and facts
                let (again, damage) = from_nothing(w.log.as_ref().unwrap());
                assert_eq!(damage, 0);
                let all = everything(&w.p.real, IDS).unwrap();
                same(&everything(&again.real, IDS).unwrap(), &all, what);
            }
        }
        let t = &w.p.told;
        println!("seed {seed}: {t:?}");
        assert!(t.entries * t.erased * t.facts * t.moved > 0);
    }
}

/// Flip a bit of a record, so many bytes after its first.
fn damage(files: &SimFiles, h: &Held, byte: u64) {
    let names = ["", "-b"].map(|b| format!("log-{:08}{b}", h.at.segment));
    let disk = files.disk();
    let name = names.iter().find(|n| disk.0.get(*n).is_some_and(|f| !f.is_empty())).unwrap();
    assert!(files.damage(name, u64::from(h.at.offset) + byte, 3));
}

/// In a record's head, and in the text behind it.
const HEAD: u64 = 60;
const TEXT: u64 = 125;

/// After a damaged head the log tells again where everything in the tidied segments is: also what the index has
/// there already, and what it does not have since the walk that made it left it out.
#[test]
fn damage_leaves_a_hole_and_moves_that_change_nothing() {
    let mut w = Work::new(11);
    for _ in 0..12 {
        w.put(3);
    }
    // something is erased in the first segment, so that tidying gains
    let first = held(&w.p.real)[&1];
    let mut places = vec![];
    w.p.real
        .voices(&first.row, &mut |h| {
            places.push(h.at);
            Walk::On
        })
        .unwrap();
    let c = w.log.as_mut().unwrap().erase(&first.row, &places, &ByBytes).unwrap();
    w.p.add(&c).unwrap();
    w.tidy(1);
    assert!(w.p.told.moved > 0);

    // one that moved is damaged, and the index is made again: that number is missing, and no other
    let lost = *held(&w.p.real).values().find(|h| h.at.segment == 1 && !h.erased).unwrap();
    damage(&w.files, &lost, TEXT);
    let covers = w.p.real.covers();
    let log = w.log.as_ref().unwrap();
    assert!(matches!(log.statement(lost.at, &lost.statement), Err(Error::Damaged { .. })));
    let mut want = held(&w.p.real);
    want.remove(&lost.number);
    w.p.real.reset(covers.2).unwrap();
    w.p.model.reset(covers.2).unwrap();
    assert_eq!(w.p.walk(log), 1);
    w.p.agree("with a hole");
    assert_eq!(held(&w.p.real), want);
    w.flush();

    // more arrives and one of it is damaged before the index was flushed
    let next = w.log.as_ref().unwrap().next_number();
    for _ in 0..3 {
        w.put(3);
    }
    let mut want = held(&w.p.real);
    let new = want.remove(&next).unwrap();
    // its head: it could have said that a segment was tidied
    damage(&w.files, &new, HEAD);
    w.p.told = Told::default();
    assert_eq!(w.die_and_open(), 1);
    println!("{:?}", w.p.told);
    assert!(w.p.told.there_already > 0 && w.p.told.not_there == 1, "{:?}", w.p.told);
    w.p.agree("told again");
    assert_eq!(held(&w.p.real), want);
}
