//! The index in redb says what the model says, after every one of many random steps.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::index::{Commit, Index, MemoryIndex, RedbIndex};
use index_common::*;

const IDS: u64 = 40;

/// `steps` random steps on both, with every read compared after each.
fn compare<F: ceg_store::files::Files + Clone>(files: F, seed: u64, steps: u64, cache: usize) {
    let mut m = Maker::new(seed, IDS);
    let mut real = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
    let mut model = MemoryIndex::new();
    let mut count = [0; 6];
    for step in 0..steps {
        let kind = match m.rng.to(400) {
            0 if m.last > 300 => 0,
            1..=8 => 1,
            9..=60 => 2,
            61..=100 => 3,
            101..=105 => 4,
            _ => 5,
        };
        count[kind] += 1;
        match kind {
            0 => {
                let version = m.rng.next();
                real.reset(version).unwrap();
                model.reset(version).unwrap();
                m.empty();
            }
            1 => {
                // closed and opened: nothing is lost by it, flushed or not
                same(&everything(&real, IDS).unwrap(), &everything(&model, IDS).unwrap(), format!("step {step}"));
                drop(real);
                real = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
                same(&everything(&real, IDS).unwrap(), &everything(&model, IDS).unwrap(), format!("reopened, {step}"));
            }
            2 => real.flush().unwrap(),
            3 => {
                let (n, rules, len) = (m.rng.to(m.last + 2), m.rng.next(), m.rng.to(300) as usize);
                let proof = vec![n as u8; len];
                let (a, b) = (real.set_proof(n, rules, &proof), model.set_proof(n, rules, &proof));
                assert_eq!(format!("{a:?}"), format!("{b:?}"));
                assert_eq!(a.is_ok(), m.has(n));
            }
            4 => {
                // refused whole, and the index goes on
                let before = m.clone();
                let (mut bad, mut e) = (m.commit(), m.entry());
                e.number = before.last.max(bad.entries.last().map_or(0, |e| e.number)) - m.rng.to(2).min(before.last);
                bad.entries.push(e);
                m = Maker::asking(m.rng.next(), &before);
                assert!(matches!(real.add(&bad), Err(ceg_store::Error::Invalid(_))));
                assert!(matches!(model.add(&bad), Err(ceg_store::Error::Invalid(_))));
            }
            _ => {
                let commit = m.commit();
                real.add(&commit).unwrap();
                model.add(&commit).unwrap();
            }
        }
        // the same questions to both
        let mut ask = Maker::asking(m.rng.next(), &m);
        let a = some_reads(&real, &mut ask.clone()).unwrap();
        let b = some_reads(&model, &mut ask).unwrap();
        same(&a, &b, format!("seed {seed}, step {step}"));
    }
    same(&everything(&real, IDS).unwrap(), &everything(&model, IDS).unwrap(), "at the end");
    println!("seed {seed}: resets, reopened, flushes, proofs, refused, commits: {count:?}");
    assert!(steps < 5000 || count.iter().all(|c| *c > 0));
}

/// 100,000 steps in all, in four threads.
#[test]
fn says_what_the_model_says() {
    let steps = env("STEPS", 100_000) / 4;
    std::thread::scope(|s| {
        for seed in 0..4 {
            // a cache of nothing sends every page through the file layer
            s.spawn(move || compare(MemFiles::default(), seed, steps, if seed % 2 == 0 { 0 } else { 8 << 20 }));
        }
    });
}

#[test]
fn says_it_over_the_systems_files_too() {
    let files = StdFiles::new("model");
    compare(files.clone(), 77, 500, 8 << 20);
    std::fs::remove_dir_all(files.dir).unwrap();
}

/// The points of the two versions' common rules, by hand, so that both cannot be wrong alike.
#[test]
fn does_what_it_promises() {
    promises(&mut MemoryIndex::new());
    promises(&mut RedbIndex::open(MemFiles::default()).unwrap());
}

fn promises(i: &mut dyn Index) {
    use ceg_store::{
        index::Walk,
        types::{At, Entry, Position, Reading},
    };
    let at = |offset| At { segment: 1, offset, len: 10 };
    let entry = |number, statement: u8, row: u8, names: &[u8], room| Entry {
        number,
        statement: [statement; 32],
        row: [row; 32],
        first_held: 5,
        at: at(u32::from(statement)),
        reading: Reading {
            names: names.iter().map(|n| [*n; 32]).collect(),
            keys: vec![[1; 16], [1; 16]],
            room: Some(([9; 16], room)),
        },
    };
    fn numbers(walk: impl FnOnce(&mut dyn FnMut(ceg_store::types::Held) -> Walk) -> ceg_store::Result<()>) -> Vec<u64> {
        let mut v = vec![];
        walk(&mut |h| {
            v.push(h.number);
            Walk::On
        })
        .unwrap();
        v
    }
    assert_eq!(i.covers(), (Position::default(), Position::default(), 0));
    i.add(&Commit {
        // 1 names a row that is missing, one that comes later in the same commit, and itself
        entries: vec![
            entry(1, 1, 10, &[50, 11, 10, 50], 3),
            entry(2, 2, 11, &[10], 1),
            // 3 is missing
            entry(4, 3, 10, &[], 3),
            entry(5, 1, 12, &[50], 2),
        ],
        covers: Position { segment: 1, offset: 40 },
        ..Commit::default()
    })
    .unwrap();
    assert_eq!(i.covers().0, Position { segment: 1, offset: 40 });
    assert_eq!(numbers(|f| i.feed(1, f)), [2, 4, 5]);
    assert_eq!(numbers(|f| i.voices(&[10; 32], f)), [1, 4]);
    assert_eq!(numbers(|f| i.namers(&[50; 32], f)), [5, 1], "newest first, and once");
    assert_eq!(numbers(|f| i.under(&[1; 16], f)), [5, 4, 2, 1]);
    assert_eq!(numbers(|f| i.room(&[9; 16], &[3, 1, 3], f)), [1, 2, 4], "in order of arrival, and once");
    assert_eq!(numbers(|f| i.waiting(&[50; 32], f)), [1, 5]);
    assert_eq!(numbers(|f| i.waiting(&[11; 32], f)), [0; 0]);
    assert_eq!(numbers(|f| i.waiting(&[10; 32], f)), [0; 0]);
    assert_eq!(i.statement(&[1; 32]).unwrap().unwrap().number, 1, "the first of two");

    i.set_proof(1, 7, b"proof").unwrap();
    i.set_proof(2, 7, b"proof").unwrap();
    i.add(&Commit {
        entries: vec![entry(8, 5, 50, &[], 3)],
        erased: vec![[10; 32], [99; 32]],
        // 2 is there already, and there is no 3, no 6 and no 99
        moved: vec![(4, at(77)), (2, at(2)), (3, at(70)), (8, at(78)), (6, at(71)), (99, at(72))],
        ..Commit::default()
    })
    .unwrap();
    i.set_proof(4, 7, b"proof").unwrap();
    for n in [0, 3, 9] {
        assert!(matches!(i.set_proof(n, 7, b"proof"), Err(ceg_store::Error::Invalid(_))));
    }
    assert_eq!(numbers(|f| i.waiting(&[50; 32], f)), [0; 0], "it came");
    assert_eq!(numbers(|f| i.namers(&[50; 32], f)), [5, 1], "and is named still");
    assert_eq!([1, 2, 4].map(|n| i.proof(n).unwrap().is_some()), [false, true, false], "erased rows have none");
    assert_eq!(i.proof(2).unwrap().unwrap(), (7, b"proof".to_vec()));
    i.add(&Commit { entries: vec![entry(9, 6, 10, &[99], 3)], ..Commit::default() }).unwrap();
    // a number that does not rise, from the last commit or in this one: nothing of it is applied
    for bad in [vec![entry(9, 7, 60, &[], 3)], vec![entry(12, 7, 60, &[], 3), entry(11, 8, 60, &[], 3)]] {
        assert!(matches!(i.add(&Commit { entries: bad, ..Commit::default() }), Err(ceg_store::Error::Invalid(_))));
        assert_eq!(numbers(|f| i.voices(&[60; 32], f)), [0; 0]);
    }
    let mut said = vec![];
    i.feed(0, &mut |h| {
        said.push((h.erased, h.at.offset));
        Walk::On
    })
    .unwrap();
    assert_eq!(said, [(true, 1), (false, 2), (true, 77), (false, 1), (false, 78), (false, 6)]);
    assert_eq!(numbers(|f| i.room(&[9; 16], &[3], f)), [1, 4, 8, 9], "erased rows keep their places");
    assert_eq!(numbers(|f| i.waiting(&[99; 32], f)), [9], "erasing what is not held does not hold it");
}
