//! A full disk, a short write, a failed sync, a wrong bit; and files with anything in them.
mod log_common;
use ceg_store::{
    files::Files,
    index::Commit,
    log::{Change, Log, LOOSE, PIECES},
    sim::{Fault as SimFault, SimFiles},
    types::{Id, Position, Put},
    Error,
};
use log_common::*;
use std::collections::BTreeMap;

fn row(bytes: &[u8]) -> Put<'_> {
    Put { statement: [1; 32], row: [1; 32], first_held: 1, bytes }
}

/// After the fault nothing is written, but where there was no room and nothing is left of what was tried. Everything confirmed is
/// still read, and the next open has the state before the step or after it.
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
                        assert!(fault != Fault::Full, "{}", w.kind);
                        let ops = w.files.ops();
                        let r = log.put(&[row(b"no")], &TestRule);
                        assert!(matches!(r, Err(Error::Stopped)));
                        let r = log.change(&[], &|_, _| Ok(None));
                        assert!(matches!(r, Err(Error::Stopped)));
                        assert_eq!(w.files.ops(), ops, "it writes after it stopped");
                    }
                    // an erasure may have come to its overwriting, and a tidying to its deleting; all else
                    // still answers
                    let mut tidied = None;
                    for (n, e) in &m.rows {
                        let gone = w.wanted().rows.get(n).is_some_and(|r| r.4.is_none());
                        match log.statement(e.at, &e.statement) {
                            Ok(s) if s.bytes.is_some() => assert_eq!(s.bytes, last.content.rows[n].4),
                            Ok(_) | Err(Error::Damaged { .. }) if gone => {}
                            Err(Error::Damaged { .. }) if w.kind == TIDY || TIDY_IN_STEPS.contains(&w.kind) => {
                                assert_eq!(*tidied.get_or_insert(e.at.segment), e.at.segment, "in one segment alone");
                            }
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
        assert!(hits > 1000);
        assert!(fault == Fault::Full || stops > 700, "{stops}");
    }
}

/// The disk is full, and later there is room again: **the same log takes the next change**, whatever was tried and wherever in
/// it the room ended. Everything confirmed is there and nothing of what was refused. It stops only where a commit was made and
/// the rest of that step did not fit; and, where writing over old bytes needs room too, where that is what did not fit.
#[test]
fn a_full_disk_refuses_and_the_same_log_goes_on() {
    let name = |kind| match kind {
        0..=6 => "put",
        7 => "erase a voice",
        8 | 9 => "erase",
        10..=14 => "change",
        15 => "put piece",
        REMOVE => "remove piece",
        TIDY => "tidy",
        18 => "tidy facts",
        20..=23 => "a piece in steps",
        99 => "open",
        _ => "tidy in steps",
    };
    for fault in [Fault::Full, Fault::FullForAll] {
        let (mut on, mut stops, mut first_facts) = (BTreeMap::new(), BTreeMap::new(), 0);
        for seed in 0..60 {
            for n in 0..90 {
                let mut w = Work::new(Mem::default(), SETTINGS, seed);
                w.stay_open = true;
                w.step().unwrap();
                w.files.fail(fault, n);
                let mut failed = None;
                let mut before = Image::new();
                while w.marks.len() < 60 && failed.is_none() {
                    before = w.files.image();
                    failed = w.step().err();
                }
                let Some(e) = failed else { continue };
                let what = format!("{fault:?}, seed {seed}, operation {n}, {}", name(w.kind));
                assert!(matches!(e, Error::Full), "{what}: {e}");
                let (log, m) = w.store.as_mut().unwrap();
                if log.is_stopped() {
                    *stops.entry(name(w.kind)).or_insert(0) += 1;
                    continue;
                }
                *on.entry(name(w.kind)).or_insert(0) += 1;
                // still full
                assert!(matches!(log.put(&[row(&[7; 900])], &TestRule), Err(Error::Full)), "{what}");
                assert!(!log.is_stopped(), "{what}: the second time");
                assert!(w.files.heal());
                // as the host does a while after a change: so that a piece that is being written goes on too
                log.note_the_end().unwrap();
                // Before the first fact of all an empty commit goes to the statements. If only that had room it stays, and nothing of the
                // change is there. The index hears of it with the next change, and the steps below may make none.
                let (seen, now) = (m.covers, log.put(&[], &TestRule).unwrap());
                if (now.covers, now.covers_facts) != seen {
                    let end = |offset| Position { segment: 1, offset };
                    assert_eq!(
                        (seen, now.covers, now.covers_facts),
                        ((end(1024), end(1024)), end(1080), end(1024)),
                        "{what}"
                    );
                    assert!(w.kind >= 10 && w.kind != TIDY, "{what}");
                    m.add(&now);
                    first_facts += 1;
                }
                // the file of a piece whose writer is gone, and a piece that was freed before there was no room to say so
                let was = &w.marks.last().unwrap().content;
                let freed = was.pieces.keys().find(|h| w.kind == REMOVE && !log.has_piece_file(h).unwrap()).copied();
                let loose = m.facts.keys().filter(|k| k.0 == LOOSE && w.writer.is_none());
                let loose: Vec<_> = loose.map(|k| Id::try_from(&k.1[..]).unwrap()).chain(freed).collect();
                for hash in loose {
                    let c = log.remove_piece(&hash, &|s, k| m.fact(s, k)).unwrap();
                    m.add(&c);
                }
                if freed.is_none() {
                    w.undone();
                }
                let (store, now) = (w.store.as_ref().unwrap(), w.wanted().clone());
                assert!(content(store).unwrap() == now, "{what}");
                let mut there = now.clone();
                there.pieces.extend(w.writer.iter().map(|w| (*w.0.hash(), w.1.clone())));
                assert_eq!(left_over(&w.files.image(), &there), None, "{what}");
                let copy = |n: &String, f: &Vec<u8>| {
                    n.ends_with("-b") && !f.is_empty() && !before.contains_key(n) && w.tidying.is_none()
                };
                assert!(!w.files.image().iter().any(|(n, f)| copy(n, f)), "{what}: a copy is left");
                let steps = w.marks.len();
                while w.marks.len() < steps + 6 {
                    w.step().unwrap_or_else(|e| panic!("{what}: {e}"));
                }
                w.check();
                // and all of it is on the disk
                let now = w.wanted().clone();
                let (_, damage) = open(&w.files, SETTINGS, Model::default()).unwrap();
                assert_eq!(damage, [], "{what}");
                assert!(content(&open(&w.files, SETTINGS, Model::default()).unwrap().0).unwrap() == now, "{what}");
            }
        }
        println!("{fault:?}: went on {on:?}, stopped {stops:?}, {first_facts} times the first fact had no room");
        assert!(on.len() == 10 && on.values().all(|n| *n > 5), "{on:?}");
        // 21 to 26 with a disk that is full for new bytes, twice as many where it is full for all, with `SHIFT` 0 to 6
        assert!(first_facts > 10, "{first_facts}");
        assert!(stops.is_empty() || fault != Fault::Full, "{stops:?}");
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
                let mut image = image.clone();
                let at = rng.below(f.len());
                image.get_mut(name).unwrap()[at] ^= 1 << rng.below(8);
                hits += usize::from(image[name] != *f);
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
    assert!(hits > 10_000 && harmless < 2 * hits && most > 0, "{hits} {harmless} {most}");
}

/// Files with anything in them: an error or an answer, and never a wrong one.
#[test]
fn anything_in_the_files() {
    let (mut opened, mut refused) = (0, 0);
    for seed in 0..3000 {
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
    assert!(opened > 1500 && refused > 100, "{opened} {refused}");
}

/// One change that finds no room, of each kind: its name, and what it does to the log.
type Refused<F> = (&'static str, fn(&mut Log<F>, &Model) -> Result<Commit, Error>);

fn refused<F: Files>() -> [Refused<F>; 5] {
    fn big<F: Files>(log: &mut Log<F>, m: &Model, key: &[u8]) -> Result<Commit, Error> {
        log.change(&[Change { space: 1, key, value: Some(&[7; 1500]) }], &|s, k| m.fact(s, k))
    }
    [
        ("put", |log, _| log.put(&[row(&[7; 1500])], &TestRule)),
        ("a new fact", |log, m| big(log, m, b"new")),
        ("a fact in place of an old one", |log, m| big(log, m, b"old")),
        ("erase", |log, m| log.erase(&[9; 32], &m.voices(&[9; 32]), &TestRule)),
        ("begin a piece", |log, m| log.begin(&[5; 32], 9, &|s, k| m.fact(s, k)).map(|c| c.1)),
    ]
}

/// A log with so much in it, and its index.
fn some(fill: usize, first: bool) -> (SimFiles, Log<SimFiles>, Model) {
    let files = SimFiles::new();
    let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
    if !first {
        let bytes = [&[0, 0, 0][..], &vec![b's'; 100 + fill]].concat();
        m.add(&log.put(&[Put { statement: [9; 32], row: [9; 32], first_held: 1, bytes: &bytes }], &TestRule).unwrap());
        let change = [Change { space: 1, key: b"old", value: Some(&vec![b'v'; 100 + fill]) }];
        m.add(&log.change(&change, &|_, _| Ok(None)).unwrap());
    }
    (files, log, m)
}

/// What did not fit is taken back, and wherever the power goes meanwhile the next open has all that was confirmed, nothing of
/// the change that was refused, and no word of damage. With the index and without; at the end of a segment too, where the change
/// had begun the next one, and as the first change of all.
#[test]
fn a_power_cut_while_a_refused_change_is_taken_back() {
    let (mut refusals, mut disks, mut cut) = (0, 0, 0);
    for (fill, first) in [(0, true), (0, false), (1000, false), (3100, false), (3600, false)] {
        for (what, change) in refused() {
            for free in [0, 30, 200, 700, 1030, 1400, 2100] {
                let (files, log, m) = some(fill, first);
                let store = (log, m.clone());
                let was = content(&store).unwrap();
                let mut log = store.0;
                files.set_free(Some(free));
                let from = files.record().len();
                match change(&mut log, &m) {
                    Err(Error::Full) => {}
                    // it fits
                    _ => continue,
                }
                let what = format!("{what}, {fill} before it, {free} free");
                assert!(!log.is_stopped(), "{what}");
                refusals += 1;
                let (record, mut others) = (files.record(), Others::than(files.disk()));
                for after in from..=record.len() {
                    for variant in 0..6 {
                        let disk = record.disk(after, variant, &mut ceg_store::sim::Rng(after as u64 * 31 + variant));
                        others.see(&disk);
                        for index in [m.clone(), Model::default()] {
                            let files = SimFiles::from_disk(disk.clone(), false);
                            let (store, damage) = open(&files, SETTINGS, index).unwrap();
                            assert_eq!(damage, [], "{what}, cut after {}", after - from);
                            assert!(content(&store).unwrap() == was, "{what}, cut after {}", after - from);
                            disks += 1;
                        }
                    }
                }
                cut += others.n;
                // and the same log takes it now
                files.set_free(None);
                change(&mut log, &m).unwrap();
            }
        }
    }
    println!("{refusals} refusals, {disks} disks, {cut} times another than without a cut");
    assert!(refusals > 60 && disks > 3000 && cut > 1000, "{refusals} {disks} {cut}");
}

/// If what did not fit cannot be taken back, nobody knows what the disk holds: the log stops.
#[test]
fn a_taking_back_that_fails_stops_the_log() {
    for (what, change) in refused() {
        // part of the record arrives, it is cut off, and that is synced: the third operation
        for (at, stops) in [(2, true), (1000, false)] {
            let (files, mut log, mut m) = some(1000, false);
            if what == "erase" {
                (log, m) = without_reserve(&files, SETTINGS, (log, m));
            }
            files.set_free(Some(30));
            files.fail_at(files.operations() + at, SimFault::Sync);
            assert!(matches!(change(&mut log, &m), Err(Error::Full)), "{what}");
            assert_eq!(log.is_stopped(), stops, "{what}");
        }
    }
}

/// A piece that does not fit, wherever the room ends: its file goes and its name too, or the name alone is left. The log goes on,
/// **and the index is told of all that the log has**, although the call says that there was no room.
#[test]
fn a_piece_that_does_not_fit_does_not_stop_the_log() {
    let (mut last_word, mut names) = (0, 0);
    for free in (0..4000).step_by(20) {
        let (files, mut log, mut m) = some(0, false);
        files.set_free(Some(free));
        let done = log.put_piece(&[5; 32], 2500, &mut &[3; 2500][..], &|s, k| m.fact(s, k));
        assert!(!log.is_stopped(), "{free}");
        let refused = match done {
            Err(Error::Full) => true,
            Ok((done, c)) => {
                m.add(&c);
                assert!(matches!(done, Ok(()) | Err(Error::Full)), "{free}");
                done.is_err()
            }
            Err(e) => panic!("{free}: {e}"),
        };
        same(&made_again(&log).unwrap(), &m);
        assert!(!refused || files.now().iter().all(|(n, f)| !n.starts_with("bytes") || f.is_empty()), "{free}");
        last_word += usize::from(refused && free > 2700);
        files.set_free(None);
        if m.fact(LOOSE, &[5; 32]).unwrap().is_some() {
            names += 1;
            m.add(&log.remove_piece(&[5; 32], &|s, k| m.fact(s, k)).unwrap());
        }
        if refused {
            m.add(&log.put_whole(&[5; 32], 2500, &mut &[3; 2500][..], &|s, k| m.fact(s, k)).unwrap());
        }
        same(&made_again(&log).unwrap(), &m);
        assert_eq!(content(&(log, m)).unwrap().pieces.len(), 1);
    }
    println!("{last_word} times it was the last word, {names} times the name was left");
    assert!(last_word > 2 && names > 2);
}

/// A removal on a full disk whose reserve is used up: the piece is gone and the call says so, or it is refused and the piece is there whole. Never
/// "no room" with the piece gone.
#[test]
fn a_removal_on_a_full_disk_is_done_or_it_is_not() {
    let (mut done, mut refused) = (0, 0);
    for len in [0, 1, 300, 1000, 2047, 2048, 5000] {
        // so that the record needs a new segment for some of them
        for (fill, free) in (0..34).flat_map(|n| (0..600).step_by(50).map(move |free| (n * 100, free))) {
            let (files, mut log, mut m) = some(fill, false);
            let bytes = vec![3; len];
            m.add(&log.put_whole(&[5; 32], len as u64, &mut &bytes[..], &|s, k| m.fact(s, k)).unwrap());
            (log, m) = without_reserve(&files, SETTINGS, (log, m));
            files.set_free(Some(free));
            let what = format!("{len} bytes, {fill} before, {free} free");
            match log.remove_piece(&[5; 32], &|s, k| m.fact(s, k)) {
                Ok(c) => {
                    m.add(&c);
                    done += 1;
                    assert!(m.fact(PIECES, &[5; 32]).unwrap().is_none(), "{what}");
                }
                Err(Error::Full) => {
                    refused += 1;
                    let at = m.fact(PIECES, &[5; 32]).unwrap().unwrap();
                    assert_eq!(log.read_piece(at, &[5; 32], 0, len).unwrap(), bytes, "{what}");
                    assert!(len < 2048, "{what}");
                }
                Err(e) => panic!("{what}: {e}"),
            }
            assert!(!log.is_stopped(), "{what}");
            same(&made_again(&log).unwrap(), &m);
        }
    }
    println!("{done} removed, {refused} refused");
    assert!(done > 1000 && refused > 200);
}

/// "No room" from a sync is a sync that failed: the log stops, whatever was done, and the next open is right.
#[test]
fn no_room_at_a_sync_stops_the_log() {
    let mut stops = 0;
    for seed in 0..12 {
        for n in 1..70 {
            let mut w = Work::new(Mem::default(), SETTINGS, seed);
            w.stay_open = true;
            w.step().unwrap();
            w.files.fail(Fault::FullAtSync, n);
            let mut failed = None;
            while w.marks.len() < 60 && failed.is_none() {
                failed = w.step().err();
            }
            if failed.is_none() {
                // it was the word of how far the log is confirmed
                continue;
            }
            assert!(w.files.heal());
            let last = w.marks.last().unwrap();
            let (log, m) = w.store.take().unwrap();
            // the bytes of a piece, or the new file of a tidying: they are thrown away
            if log.is_stopped() {
                stops += 1;
            } else {
                assert!([15, TIDY].contains(&w.kind) || w.kind >= 20, "{}", w.kind);
            }
            drop((log, m, w.writer.take(), w.tidying.take()));
            let c = content(&open(&w.files, SETTINGS, last.model.clone()).unwrap().0).unwrap();
            assert!(c == last.content || c == *w.wanted(), "seed {seed}, sync {n}");
        }
    }
    println!("{stops} stopped the log");
    assert!(stops > 300, "{stops}");
}
