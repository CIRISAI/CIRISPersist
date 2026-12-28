//! A full disk, a short write, a failed sync, a wrong bit; and files with anything in them.
mod log_common;
use ceg_store::{log::LOOSE, types::Put, Error};
use log_common::*;

fn row(bytes: &[u8]) -> Put<'_> {
    Put { statement: [1; 32], row: [1; 32], first_held: 1, bytes }
}

/// After the fault nothing is written, everything confirmed is still read, and the next open has the
/// state before the step or after it.
#[test]
fn the_log_stops_and_goes_on_after_an_open() {
    for fault in [Fault::Full, Fault::ShortWrite, Fault::FailedSync] {
        let (mut hits, mut stops, mut freed) = (0, 0, 0);
        for seed in 0..36 {
            for n in 0..70 {
                let mut w = Work::new(Mem::default(), SETTINGS, seed);
                w.files.fail(fault, n);
                let mut failed = None;
                while w.marks.len() < 45 && failed.is_none() {
                    failed = w.step().err();
                }
                let Some(e) = failed else { continue };
                assert!(w.files.heal());
                hits += 1;
                assert!(matches!((fault, &e), (Fault::Full, Error::Full) | (_, Error::Io(_))), "{fault:?} {e:?}");
                let last = w.marks.last().unwrap();
                if let Some((mut log, m)) = w.store.take() {
                    if log.is_stopped() {
                        stops += 1;
                        let ops = w.files.ops();
                        let r = log.put(&[row(b"no")], &TestRule);
                        assert!(matches!(r, Err(Error::Stopped)));
                        let r = log.change(&[], &|_, _| Ok(None));
                        assert!(matches!(r, Err(Error::Stopped)));
                        assert_eq!(w.files.ops(), ops, "it writes after it stopped");
                    }
                    // an erasure may have come to its overwriting, and a tidying to its deleting; all else
                    // still answers
                    for (n, e) in &m.rows {
                        let gone = w.wanted().rows.get(n).is_some_and(|r| r.4.is_none());
                        match log.statement(e.at, &e.statement) {
                            Ok(s) if s.bytes.is_some() => assert_eq!(s.bytes, last.content.rows[n].4),
                            Ok(_) | Err(Error::Damaged { .. }) if gone => {}
                            Err(Error::Damaged { .. }) if w.kind == TIDY || TIDY_IN_STEPS.contains(&w.kind) => {}
                            other => panic!("{n}: {other:?}"),
                        }
                    }
                }
                let (mut store, damage) = open(&w.files, SETTINGS, last.model.clone()).unwrap();
                assert_eq!(damage, []);
                let c = match content(&store) {
                    // A piece had to be freed before the record that it goes, and even then there was no room
                    // for that. Nothing is left of it but its name, and it can be removed again.
                    Err(Error::Damaged { file, .. }) if fault == Fault::Full && w.kind == REMOVE => {
                        assert!(!w.files.image().contains_key(&file), "{file}");
                        let gone = last.content.pieces.keys().find(|h| !w.wanted().pieces.contains_key(*h)).unwrap();
                        let (log, m) = &mut store;
                        let c = log.remove_piece(gone, &|s, k| m.fact(s, k)).unwrap();
                        m.add(&c);
                        freed += 1;
                        content(&store).unwrap()
                    }
                    c => c.unwrap(),
                };
                assert!(c == last.content || c == *w.wanted(), "{fault:?} seed {seed} operation {n}");
                assert_eq!(left_over(&w.files.image(), &c), None);
                drop(store);
                let mut on = Work::go_on(w.files.clone(), SETTINGS, seed, &c);
                (0..3).for_each(|_| _ = on.step().unwrap());
                on.check();
            }
        }
        println!("{fault:?}: {hits} faults, {stops} stopped the log, {freed} freed a piece first");
        assert!(hits > 1000 && stops > 700);
    }
}

/// One wrong bit in what is read, and right when it is read again: nothing is lost by it.
#[test]
fn a_wrong_bit_on_the_way() {
    let mut hits = 0;
    for seed in 0..30 {
        for n in 0..150 {
            let mut w = Work::new(Mem::default(), SETTINGS, seed);
            (0..30).for_each(|_| _ = w.step().unwrap());
            w.files.fail(Fault::WrongBit, n);
            w.store = None;
            let model = w.marks[w.marks.last().unwrap().flushed].model.clone();
            let (store, damage) = open(&w.files, SETTINGS, model).unwrap();
            let seen = content(&store).unwrap();
            hits += usize::from(w.files.heal());
            assert_eq!((seen == *w.wanted(), damage), (true, vec![]), "seed {seed} read {n}");
            w.store = Some(store);
            w.check();
        }
    }
    println!("{hits} wrong bits");
    assert!(hits > 1000);
}

/// A bit that is wrong on the disk: what it hits is missing or damaged, nothing wrong is served, and all
/// other rows and facts are there. Also with the index gone.
#[test]
fn a_wrong_bit_on_the_disk() {
    let (mut hits, mut harmless, mut most) = (0, 0, 0);
    for seed in 0..12 {
        let mut w = Work::new(Mem::default(), SETTINGS, seed);
        (0..40).for_each(|_| _ = w.step().unwrap());
        w.store = None;
        let (image, last) = (w.files.image(), w.marks.last().unwrap());
        let mut rng = Rng(seed);
        for (name, f) in image.iter().filter(|f| !f.1.is_empty()) {
            for _ in 0..150 {
                hits += 1;
                let mut image = image.clone();
                let at = rng.below(f.len());
                image.get_mut(name).unwrap()[at] ^= 1 << rng.below(8);
                let files = Mem::from(image);
                for model in [last.model.clone(), Model::default()] {
                    let with_index = model != Model::default();
                    let ((log, m), damage) = open(&files, SETTINGS, model).unwrap();
                    let mut lost = 0;
                    for (n, want) in &last.content.rows {
                        let got = m.rows.get(n).map(|e| (e, log.statement(e.at, &e.statement)));
                        match got {
                            Some((e, Ok(s))) => {
                                assert_eq!((e.statement, e.row, e.first_held), (want.0, want.1, want.2));
                                assert!(s.bytes == want.4, "{name} {at}: row {n} is another one");
                            }
                            Some((_, Err(Error::Damaged { .. }))) | None => lost += 1,
                            Some((_, Err(e))) => panic!("{name} {at}: {e}"),
                        }
                    }
                    assert!(m.rows.keys().all(|n| last.content.rows.contains_key(n)));
                    for ((space, key), at_) in &m.facts {
                        match log.fact(*at_, *space, key) {
                            Ok(v) if *space < 2 => assert_eq!(Some(&v), last.content.facts.get(&(*space, key.clone()))),
                            Ok(_) => {}
                            Err(Error::Damaged { .. }) => lost += 1,
                            Err(e) => panic!("{name} {at}: {e}"),
                        }
                    }
                    // but for a piece that was being written: its file is removed at open
                    let facts = last.model.facts.keys().filter(|k| k.0 != LOOSE);
                    let gone = facts.filter(|k| !m.facts.contains_key(*k)).count();
                    lost += gone;
                    // a commit has four rows at most
                    assert!(lost <= 4, "{name} {at}: {lost} lost, with the index: {with_index}");
                    if gone > 0 && !with_index {
                        // only the last commit can go without a word, for it looks like one never confirmed
                        let end = f.len() - 2500.min(f.len());
                        assert!(!damage.is_empty() || at >= end, "{name} {at}: {gone} facts gone and nothing said");
                    }
                    if with_index {
                        assert_eq!(gone, 0);
                    }
                    harmless += usize::from(lost == 0);
                    most = most.max(lost);
                }
            }
        }
    }
    println!("{hits} wrong bits, opened twice each; {harmless} of these harmless; {most} lost at most");
}

/// Files with anything in them: an error or an answer, and never a wrong one.
#[test]
fn anything_in_the_files() {
    let (mut opened, mut refused) = (0, 0);
    for seed in 0..1500 {
        let mut rng = Rng(seed);
        let mut w = Work::new(Mem::default(), SETTINGS, seed % 20);
        (0..30).for_each(|_| _ = w.step().unwrap());
        w.store = None;
        let last = w.marks.last().unwrap();
        let mut image = w.files.image();
        for _ in 0..=rng.below(4) {
            let names: Vec<String> = image.keys().cloned().collect();
            let name = &names[rng.below(names.len())];
            let other = image[&names[rng.below(names.len())]].clone();
            let f = image.get_mut(name).unwrap();
            let at = rng.below(f.len() + 1);
            match rng.below(6) {
                0 => f.truncate(at),
                1 => f[at..].iter_mut().take(700).for_each(|b| *b = rng.next() as u8),
                2 => f[at..].fill(0),
                3 => f.extend((0..rng.below(3000)).map(|_| rng.next() as u8)),
                4 => *f = other,
                _ => _ = image.remove(name),
            }
        }
        for model in [last.model.clone(), Model::default()] {
            let files = Mem::from(image.clone());
            let Ok(((mut log, m), _)) = open(&files, SETTINGS, model) else {
                refused += 1;
                continue;
            };
            opened += 1;
            for (n, e) in &m.rows {
                if let Ok(s) = log.statement(e.at, &e.statement) {
                    assert!(
                        last.content.rows.get(n).is_some_and(|r| r.4 == s.bytes || s.bytes.is_none()),
                        "{seed} {n}"
                    );
                }
            }
            for ((space, key), at) in &m.facts {
                _ = log.fact(*at, *space, key);
            }
            // and it takes a row, unless it says why not
            if let Ok(c) = log.put(&[row(b"a new row")], &TestRule) {
                let e = &c.entries[0];
                assert_eq!(log.statement(e.at, &e.statement).unwrap().bytes.unwrap(), b"a new row");
            }
            _ = log.usage_facts();
            _ = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), true);
            (1..log.segments()).for_each(|n| _ = log.tidy(n, m.covers.0));
        }
    }
    println!("{opened} opened, {refused} refused");
    assert!(opened > 1500);
}
