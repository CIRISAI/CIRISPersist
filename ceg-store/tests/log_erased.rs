//! Part C's indexes and the log agree on what is erased, also where the record of an erasure is damaged.
mod log_common;
use ceg_store::{
    files::Files,
    index::{Index, MemoryIndex, Walk},
    log::Log,
    types::{Held, Id, Position, Put, Rule},
};
use log_common::*;
use std::{collections::BTreeMap, sync::Arc};

/// Open the log with this index and bring it up to date, as the store will.
fn follow<F: Files + Clone>(files: &F, index: &mut dyn Index) -> Log<F> {
    let (s, o, _) = index.covers();
    let (log, found) = Log::open(Arc::new(files.clone()), SETTINGS, (s, o)).unwrap();
    if !found.index_fits {
        index.reset(TestRule.version()).unwrap();
    }
    let (s, o, _) = index.covers();
    log.walk((s, o), &TestRule, &mut |c| index.add(&c)).unwrap();
    log
}

/// Every voice the index has that the log can read: erased in both or in neither. How many are erased.
fn agree<F: Files>(log: &Log<F>, index: &dyn Index, what: &str) -> BTreeMap<u64, bool> {
    let mut all: Vec<Held> = vec![];
    index
        .feed(0, &mut |h| {
            all.push(h);
            Walk::On
        })
        .unwrap();
    let mut seen = BTreeMap::new();
    for h in all {
        let Ok(s) = log.statement(h.at, &h.statement) else { continue };
        assert_eq!(h.erased, s.bytes.is_none(), "{what}: voice {} of row {:?}", h.number, &h.row[..2]);
        seen.insert(h.number, h.erased);
    }
    seen
}

#[cfg(feature = "redb")]
fn in_redb() -> Box<dyn Index> {
    Box::new(ceg_store::index::RedbIndex::open(ceg_store::sim::SimFiles::new()).unwrap())
}
#[cfg(not(feature = "redb"))]
fn in_redb() -> Box<dyn Index> {
    Box::new(MemoryIndex::new())
}

fn voice(n: u8, row: u8, bytes: &[u8]) -> Put<'_> {
    Put { statement: [n; 32], row: [row; 32], first_held: 1, bytes }
}

/// Where a commit begins and ends.
type FromTo = (Position, Position);

/// Row 7 has voices 1 and 3; it is erased, gets voice 5, and row 8 is erased after that.
/// Given back: the commits of the two erasures, the later one last if nothing follows, and what the index
/// covered after each commit.
fn story(tidy: bool, goes_on: bool) -> (Mem, [FromTo; 2], Vec<(Position, Position)>) {
    let files = Mem::default();
    let mut log = Log::open(Arc::new(files.clone()), SETTINGS, Default::default()).unwrap().0;
    let mut index = MemoryIndex::new();
    let mut covers = vec![log.covers()];
    let text: Id = [0; 32];
    let places = |index: &MemoryIndex, row: u8| {
        let mut at = vec![];
        let mut add = |h: Held| {
            at.push(h.at);
            Walk::On
        };
        index.voices(&[row; 32], &mut add).unwrap();
        at
    };
    // where the last commit begins and ends: at the head of a new segment if it did not fit
    let commit = |from: Position, to: Position| match from.segment == to.segment {
        true => (from, to),
        false => (Position { offset: 1024, ..to }, to),
    };
    let mut add = |index: &mut MemoryIndex, c| {
        index.add(&c).unwrap();
        covers.push((c.covers, c.covers_facts));
    };
    add(&mut index, log.put(&[voice(1, 7, &text), voice(2, 8, &text)], &TestRule).unwrap());
    add(&mut index, log.put(&[voice(3, 7, &text), voice(4, 9, &text)], &TestRule).unwrap());
    let first = log.covers().0;
    let at = places(&index, 7);
    add(&mut index, log.erase(&[7; 32], &at, &TestRule).unwrap());
    let first = commit(first, log.covers().0);
    add(&mut index, log.put(&[voice(5, 7, &text), voice(6, 10, &text)], &TestRule).unwrap());
    if tidy {
        let big = vec![0; 6000];
        add(&mut index, log.put(&[voice(20, 20, &big)], &TestRule).unwrap());
        add(&mut index, log.put(&[voice(21, 21, &big)], &TestRule).unwrap());
    }
    let second = log.covers().0;
    let at = places(&index, 8);
    add(&mut index, log.erase(&[8; 32], &at, &TestRule).unwrap());
    let second = commit(second, log.covers().0);
    if goes_on {
        add(&mut index, log.put(&[voice(7, 8, &text)], &TestRule).unwrap());
        add(&mut index, log.put(&[voice(8, 11, &text)], &TestRule).unwrap());
    }
    agree(&log, &index, "undamaged");
    (files, [first, second], covers)
}

#[test]
fn a_damaged_record_of_an_erasure() {
    for (tidy, goes_on) in [(false, true), (true, true), (false, false)] {
        let (files, erasures, covers) = story(tidy, goes_on);
        // which bytes of the two erasures' commits: of the record its magic, kind, length, checksum, row;
        // and of the end of the commit
        let end = |i: usize| erasures[i].1.offset - erasures[i].0.offset - 56;
        let one = |i: usize| [0, 1, 5, 21, 45, end(i), end(i) + 45].map(|b| vec![(i, b)]);
        let mut damages: Vec<Vec<(usize, u32)>> = one(0).into_iter().chain(one(1)).collect();
        // both erasures: a row that has a new voice by then must not be told of at the second
        damages.push(vec![(0, 1), (1, 1)]);
        if goes_on {
            // nothing of the commit is left to be read; the voice is what comes next
            damages.push(vec![(0, 1), (0, end(0) + 1)]);
            damages.push(vec![(1, 1), (1, end(1) + 1)]);
        }
        for damage in damages {
            {
                let mut image = files.image();
                for (i, byte) in &damage {
                    let at = erasures[*i].0;
                    image.get_mut(&format!("log-{:08}", at.segment)).unwrap()[(at.offset + byte) as usize] ^= 4;
                }
                // from nothing, and from every commit before
                for from in &covers {
                    for (kind, mut index) in
                        [Box::new(MemoryIndex::new()) as Box<dyn Index>, in_redb()].into_iter().enumerate()
                    {
                        let what = format!("tidy {tidy} on {goes_on} {damage:?} from {from:?} index {kind}");
                        // as it was when it covered so much
                        let log = Log::open(Arc::new(files.clone()), SETTINGS, Default::default()).unwrap().0;
                        log.walk(Default::default(), &TestRule, &mut |c| {
                            if c.covers <= from.0 {
                                index.add(&c)?;
                            }
                            Ok(())
                        })
                        .unwrap();
                        let files = Mem::from(image.clone());
                        let log = follow(&files, &mut *index);
                        let seen = agree(&log, &*index, &what);
                        assert_eq!((seen[&1], seen[&3], seen[&5], seen[&4]), (true, true, false, false), "{what}");
                        assert!(seen[&2], "{what}");
                        drop(log);
                        // and it stays so: with nothing at the next open
                        let mut again = MemoryIndex::new();
                        let log = follow(&files, &mut again);
                        assert_eq!(agree(&log, &again, &what), seen, "{what}, opened again");
                    }
                }
            }
        }
    }
}

/// One wrong bit anywhere in the log of a random workload, in which erased rows get new voices.
#[test]
fn a_wrong_bit_and_what_is_erased() {
    let (mut erased, mut bits) = (0, 0);
    for seed in 0..40 {
        let mut w = Work::new(Mem::default(), SETTINGS, seed);
        (0..50).for_each(|_| _ = w.step().unwrap());
        (w.store, w.writer) = (None, None);
        let (image, mut rng) = (w.files.image(), Rng(seed));
        let mut commits = vec![];
        let log = Log::open(Arc::new(Mem::from(image.clone())), SETTINGS, Default::default()).unwrap().0;
        log.walk(Default::default(), &TestRule, &mut |c| {
            commits.push(c);
            Ok(())
        })
        .unwrap();
        for (name, f) in image.iter().filter(|(n, f)| n.starts_with("log") && !f.is_empty()) {
            for _ in 0..200 {
                let at = rng.below(f.len());
                let mut image = image.clone();
                image.get_mut(name).unwrap()[at] ^= 1 << rng.below(8);
                bits += usize::from(image[name] != *f);
                for n in [0, rng.below(commits.len() + 1)] {
                    let mut index = MemoryIndex::new();
                    commits[..n].iter().for_each(|c| index.add(c).unwrap());
                    let log = follow(&Mem::from(image.clone()), &mut index);
                    let seen = agree(&log, &index, &format!("seed {seed} {name} {at} after {n} commits"));
                    erased += seen.values().filter(|e| **e).count();
                }
            }
        }
    }
    assert!(erased > 100_000 && bits > 10_000, "{erased} {bits}");
}
