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
#[cfg(feature = "check")]
use index_common::{lines_of_the_log, shifted};
use std::{collections::BTreeMap, sync::Arc};

const IDS: u64 = 24;
const SETTINGS: Settings = Settings { statements: 6 << 10, facts: 4 << 10, salt: Some(7), begin_lost_anew: false };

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
        let keys: Vec<_> = (0..next()).map(|_| key(next())).collect();
        let room = next();
        Reading {
            names,
            by_row: Vec::clone(&keys),
            keys,
            room: (room > 0).then(|| (key(room), FAMILIES[next() as usize % 5])),
        }
    }
}

/// What the commits were about.
#[derive(Default, Debug)]
struct Told {
    entries: usize,
    erased: usize,
    erased_voices: usize,
    facts: usize,
    moved: usize,
    /// Moves to where the record is already.
    there_already: usize,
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
        self.told.erased_voices += c.erased_voices.len();
        self.told.facts += c.facts.len();
        self.told.moved += c.moved.len();
        let before = held(&self.model);
        let new = |n: &Number| c.entries.iter().any(|e| e.number == *n);
        for (n, at) in c.moved.iter().filter(|m| !new(&m.0)) {
            self.told.there_already += usize::from(before.get(n).is_some_and(|h| h.at == *at));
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
        let (log, flushed, rng) = (Some(log), MemoryIndex::new(), Rng(shifted(seed)));
        Work { files, log, p, flushed, texts, values, pieces, rng, statements: 0 }
    }

    fn put(&mut self, n: u64) {
        let there: Vec<Held> = held(&self.p.model).into_values().collect();
        let r = &mut self.rng;
        let mut puts = vec![];
        for _ in 0..n {
            // now and then a statement that is there already, erased or not, once more
            if let Some(h) = there.get(r.to(1 + 8 * there.len() as u64) as usize) {
                puts.push((h.statement, h.row, r.next(), self.texts[&h.number].0.clone()));
                continue;
            }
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
        self.keep(&puts);
    }

    /// Statement, row, when it was first held, text.
    fn keep(&mut self, puts: &[(Id, Id, u64, Vec<u8>)]) {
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
            // it need not move anything: a segment can have only records of erasures
            if let Some(c) = log.tidy(segment, safe).unwrap() {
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
        match self.rng.to(22) {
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
                let c = self.log.as_mut().unwrap().put_piece(&hash, b.len() as u64, &mut &b[..], &current).unwrap().1;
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
            20 | 21 => {
                // any one, erased already or not
                let numbers: Vec<Number> = self.texts.keys().copied().collect();
                if !numbers.is_empty() {
                    let n = self.rng.to(numbers.len() as u64) as usize;
                    self.erase_voice(numbers[n]);
                }
            }
            _ => assert_eq!(self.die_and_open(), 0),
        }
    }

    /// One voice, and not the others of its row.
    fn erase_voice(&mut self, number: Number) {
        let h = held(&self.p.real)[&number];
        let c = self.log.as_mut().unwrap().erase_voice(&h.row, number, h.at, &ByBytes).unwrap();
        assert_eq!((&c.erased[..], &c.erased_voices[..]), (&[][..], &[number][..]));
        self.p.add(&c).unwrap();
        self.texts.get_mut(&number).unwrap().1 = true;
    }

    /// An index made from nothing says what the kept one says, and so does one that opens after a dead process.
    fn check_all_ways(&mut self, what: &str) {
        self.check(what);
        let (again, damage) = from_nothing(self.log.as_ref().unwrap());
        assert_eq!(damage, 0);
        same(&everything(&again.real, IDS).unwrap(), &everything(&self.p.real, IDS).unwrap(), what);
        assert_eq!(self.die_and_open(), 0);
        self.check(what);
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
                #[cfg(feature = "check")]
                assert!(
                    lines_of_the_log(&again.real).unwrap() == lines_of_the_log(&w.p.real).unwrap(),
                    "other entries"
                );
            }
        }
        let t = &w.p.told;
        println!("seed {seed}: {t:?}");
        assert!([t.entries, t.erased, t.erased_voices, t.facts, t.moved].iter().all(|n| *n > 8), "{t:?}");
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

impl Work {
    /// Where all voices of a row are, and the erasure of it.
    fn erase(&mut self, row: &Id) {
        let mut places = vec![];
        let voices = self.p.real.voices(row, &mut |h| {
            places.push(h.at);
            Walk::On
        });
        voices.unwrap();
        let c = self.log.as_mut().unwrap().erase(row, &places, &ByBytes).unwrap();
        self.p.add(&c).unwrap();
    }

    /// Both indexes emptied and made again. How much was damaged.
    fn make_again(&mut self) -> usize {
        self.p.real.reset(1).unwrap();
        self.p.model.reset(1).unwrap();
        let damage = self.p.walk(self.log.as_ref().unwrap());
        self.p.agree("made again");
        damage
    }

    /// Is it a statement in the first segment that is there and is under a key?
    fn is_under_a_key(&self, h: &Held) -> bool {
        h.at.segment == 1 && !h.erased && !ByBytes.read(&self.texts[&h.number].0).keys.is_empty()
    }

    /// Is the end of this text in a file?
    fn in_a_file(&self, text: &[u8]) -> bool {
        let end = &text[text.len() - 16..];
        self.files.disk().0.values().any(|f| f.windows(16).any(|w| w == end))
    }
}

/// A log of some segments whose first one was tidied: the first of some that has what is asked for here, whatever `SHIFT` is.
fn tidied() -> Work {
    let one = |seed| {
        let mut w = Work::new(seed);
        (0..12).for_each(|_| w.put(3));
        // something is erased in it, so that tidying gains
        let first = held(&w.p.real)[&1];
        w.erase(&first.row);
        w.tidy(1);
        let is_left = held(&w.p.real).values().any(|h| w.is_under_a_key(h));
        (w.p.told.moved > 0 && is_left).then_some(w)
    };
    (11..31).find_map(one).expect("no log of twenty has a segment that was tidied and says something")
}

/// A statement whose text is damaged is in an index made again, with nothing read from it: it is found by its
/// row, so that an erasure reaches what is left of the text.
#[test]
fn a_damaged_text_is_found_and_erased() {
    let mut w = tidied();
    let before = held(&w.p.real);
    let read = |n: &Number| ByBytes.read(&w.texts[n].0);
    let bad = *before.values().find(|h| w.is_under_a_key(h)).unwrap();
    let (text, key) = (w.texts[&bad.number].0.clone(), read(&bad.number).keys[0]);
    let under = |p: &Pair| {
        let mut there = false;
        p.real
            .under(&key, &mut |h| {
                there |= h.number == bad.number;
                Walk::On
            })
            .unwrap();
        there
    };
    assert!(under(&w.p));
    damage(&w.files, &bad, TEXT);
    assert!(matches!(w.log.as_ref().unwrap().statement(bad.at, &bad.statement), Err(Error::Damaged { .. })));

    assert_eq!(w.make_again(), 1);
    assert_eq!(held(&w.p.real), before, "every number and every place");
    assert!(!under(&w.p), "nothing was read from it");

    assert!(w.in_a_file(&text));
    w.erase(&bad.row);
    assert!(!w.in_a_file(&text));
    w.p.agree("erased");
    assert!(held(&w.p.real)[&bad.number].erased);
    let after = held(&w.p.real);
    w.make_again();
    assert_eq!(held(&w.p.real), after);
}

/// A statement whose head is damaged is a hole in the numbers. Its record could have said that a segment was
/// tidied, so the log tells once more where everything in those is, which the index has already.
///
/// The log makes no move for a number the index does not have. `index_model.rs` does.
#[test]
fn a_damaged_head_leaves_a_hole() {
    let mut w = tidied();
    // the index was flushed before it came
    let bad = w.log.as_ref().unwrap().next_number();
    (0..3).for_each(|_| w.put(3));
    let mut want = held(&w.p.real);
    damage(&w.files, &want.remove(&bad).unwrap(), HEAD);
    w.p.told = Told::default();
    assert_eq!(w.die_and_open(), 1);
    println!("{:?}", w.p.told);
    assert!(w.p.told.there_already > 0, "{:?}", w.p.told);
    w.p.agree("told again");
    assert_eq!(held(&w.p.real), want);

    // the same in one made from nothing, and numbers go on behind it
    assert_eq!(w.make_again(), 1);
    assert_eq!(held(&w.p.real), want);
    let next = w.log.as_ref().unwrap().next_number();
    w.put(1);
    w.p.agree("one more");
    assert_eq!(held(&w.p.real).len(), want.len() + 1);
    assert!(held(&w.p.real).contains_key(&next));
}

/// Single voices, erased through the log.
#[test]
fn a_voice_is_erased_and_the_others_stay() {
    let mut w = Work::new(3);
    let (row, other) = (id(6), id(7));
    let mut number = 0;
    // a statement under one key, both in order of arrival and of row id, with a text of its own
    let mut put = |w: &mut Work, statement: u64, row: Id| {
        let text = [&[0, 1, 2, 0, 0][..], &Rng(statement).next().to_be_bytes(), &Rng(!statement).next().to_be_bytes()];
        w.keep(&[(id(statement << 4 | 5), row, 1, text.concat())]);
        number += 1;
        number
    };
    let rows = |w: &Work| {
        let mut v = vec![];
        w.p.real
            .rows_under(&[key(2)], None, &mut |r| {
                v.push(*r);
                Walk::On
            })
            .unwrap();
        v.sort_unstable();
        v
    };
    let listed = |w: &Work, statement: u64| {
        let mut there = false;
        w.p.real
            .statements_from(&id(statement << 4 | 5), &mut |s| {
                there = *s == id(statement << 4 | 5);
                Walk::Stop
            })
            .unwrap();
        there
    };
    let voices = |w: &Work, row: &Id| {
        let mut v = vec![];
        w.p.real
            .voices(row, &mut |h| {
                v.push((h.number, h.erased));
                Walk::On
            })
            .unwrap();
        v
    };
    let both = |a: Id, b: Id| if a < b { vec![a, b] } else { vec![b, a] };

    let (a, b, c) = (put(&mut w, 1, row), put(&mut w, 2, row), put(&mut w, 3, row));
    let d = put(&mut w, 4, other);
    w.erase_voice(b);
    w.check_all_ways("the one in the middle");
    assert_eq!(voices(&w, &row), [(a, false), (b, true), (c, false)]);
    assert_eq!((listed(&w, 1), listed(&w, 2), rows(&w)), (true, false, both(row, other)));
    assert!(!w.in_a_file(&w.texts[&b].0) && w.in_a_file(&w.texts[&a].0));

    // a statement that is there twice: each is erased by itself
    let twice = put(&mut w, 1, row);
    w.erase_voice(a);
    w.check_all_ways("the first of two");
    assert!(listed(&w, 1) && w.in_a_file(&w.texts[&a].0), "the other is there");
    w.erase_voice(twice);
    w.check_all_ways("both of them");
    assert!(!listed(&w, 1) && !w.in_a_file(&w.texts[&a].0));

    // the last voice of a row, and one that comes after it
    w.erase_voice(c);
    w.check_all_ways("the last one");
    assert_eq!(voices(&w, &row), [(a, true), (b, true), (c, true), (twice, true)], "the row is still found");
    assert_eq!(rows(&w), [other], "and in no list of live rows");
    let new = put(&mut w, 9, row);
    w.check_all_ways("a new one");
    assert_eq!((voices(&w, &row).pop(), rows(&w)), (Some((new, false)), both(row, other)));

    // a segment that holds only such records
    let many: Vec<Number> = (100..190).map(|n| put(&mut w, n, other)).collect();
    let before = w.log.as_ref().unwrap().segments();
    many.iter().for_each(|n| w.erase_voice(*n));
    assert!(w.log.as_ref().unwrap().segments() > before + 1, "one of them has nothing else");
    w.flush();
    let safe = w.flushed.covers().0;
    let c = w.log.as_mut().unwrap().tidy(before + 1, safe).unwrap().expect("there was something to gain");
    assert_eq!((c.moved.len(), c.erased_voices.len()), (0, 0), "nothing in it moves");
    w.p.add(&c).unwrap();
    w.check_all_ways("its segment tidied");
    // and those with the statements
    (1..=before).for_each(|n| w.tidy(n));
    w.check_all_ways("all tidied");
    assert_eq!(voices(&w, &other).iter().filter(|v| !v.1).map(|v| v.0).collect::<Vec<_>>(), [d]);
}
