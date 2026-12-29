//! What part D said has no test (PROOF.md, "Of the store's own list"): a rule that panics, an index made again that is
//! too large for one commit of the index, and a new rule over rows that were erased under the old one.
mod store_common;
use ceg_store::{
    files::Files,
    log::Change as Fact,
    sim::SimFiles,
    store::{Store, Text},
    types::{Put, Reading, Rule},
    Error,
};
// only the test with the index in redb uses these
#[cfg(feature = "redb")]
use ceg_store::{sim::Rng, store::Settings};
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc,
    },
};
use store_common::*;

/// [`ByBytes`], until it is told to panic.
struct Panics(Arc<AtomicBool>);
impl Rule for Panics {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, bytes: &[u8]) -> Reading {
        assert!(!self.0.load(SeqCst), "the caller's rule panics");
        ByBytes(1).read(bytes)
    }
}

/// In a put and in an erasure, the two changes that ask the rule. The store takes no change after that and still
/// answers; opened again it has all that was confirmed.
#[test]
fn a_rule_that_panics_stops_the_store() {
    for erasing in [false, true] {
        let files = SimFiles::new();
        let mut run = Run::new(&files, 3, settings(), None).unwrap();
        (0..24).for_each(|_| run.step().unwrap());
        let want = run.truth.names();
        let row = run.truth.voices.values().find(|v| v.1.is_some()).unwrap().0;
        drop(run);
        let panics = Arc::new(AtomicBool::new(false));
        let index = || engine(&files);
        let (s, _) = Store::open(Arc::new(files.clone()), index, Panics(panics.clone()), settings()).unwrap();
        panics.store(true, SeqCst);
        let bytes = statement(&[1], &[1], 1, 1, b"new");
        let new = Put { statement: id(1 << 50), row: id(1 << 50), first_held: 1, bytes: &bytes };
        let done = catch_unwind(AssertUnwindSafe(|| match erasing {
            true => s.erase(&row).map(drop),
            false => s.put(&[new]).map(drop),
        }));
        assert!(done.is_err(), "the panic is the caller's: erasing {erasing}");
        panics.store(false, SeqCst);
        // every kind of change, and none of them does anything
        let before = files.operations();
        assert!(matches!(s.put(&[new]), Err(Error::Stopped)));
        assert!(matches!(s.erase(&row), Err(Error::Stopped)));
        assert!(matches!(s.change(&[Fact { space: 1, key: b"k", value: None }]), Err(Error::Stopped)));
        assert!(matches!(s.flush(), Err(Error::Stopped)));
        assert!(s.is_stopped());
        assert_eq!(files.operations(), before);
        // reads go on
        let voices = s.row(&row).unwrap();
        assert!(!voices.is_empty() && voices.iter().all(|v| v.text != Text::Damaged));
        drop(s);
        let (s, opening, found, _, _) = open_and_ask(&files).unwrap();
        assert!(opening.damage.is_empty());
        let mut left = want.clone();
        if s.row(&row).unwrap().iter().all(|v| v.text == Text::Erased) {
            // it may have come so far as to be in the log
            assert!(erasing);
            left.iter_mut()
                .filter(|(n, _)| s.voices(&row).unwrap().iter().any(|h| voice_name(&h.statement) == **n))
                .for_each(|(_, v)| *v = ceg_store::sim::harness::Found::Erased);
        }
        assert!(found == left, "erasing {erasing}");
        s.put(&[new]).unwrap();
    }
}

/// More statements than 64 commits of 1,024: the index is flushed in the middle of being made. The power goes at any
/// moment of that, and the next open goes on, or begins anew, and says what an index made in one go says.
#[test]
#[cfg(feature = "redb")]
fn a_cut_while_a_large_index_is_made_again() {
    // a put of 1,024 is one commit of the index
    const ROWS: u64 = 76 * 1024;
    let settings = Settings { flush_every: 256, ..Settings::default() };
    let files = SimFiles::from_disk(Default::default(), false);
    let mut rng = seeded(5);
    {
        let (s, _) = open_as(&files, 1, settings).unwrap();
        for from in (0..ROWS).step_by(1024) {
            let all: Vec<_> = (from..from + 1024)
                .map(|n| (n, statement(&[rng.below(200) as u8], &[rng.below(200) as u8], 1, 1, b"")))
                .collect();
            let puts: Vec<_> = all
                .iter()
                .map(|(n, b)| Put { statement: id(1 << 32 | n), row: id(n / 2), first_held: 1, bytes: b })
                .collect();
            s.put(&puts).unwrap();
        }
        // some of them in what is flushed first
        (0..20).for_each(|n| _ = s.erase(&id(n * 1700)).unwrap());
        s.close().unwrap();
    }
    let mut disk = files.disk();
    disk.0.remove("index");
    let files = SimFiles::from_disk(disk, true);
    let (s, opening) = open_as(&files, 1, settings).unwrap();
    assert!(opening.index_made_again);
    let want = lists(&s).unwrap();
    drop(s);
    let record = files.record();
    let (mut went_on, mut anew) = (0, 0);
    let cuts = env("CUTS", 6).min(2000);
    for n in 0..cuts {
        // most of them in the last part, where the first flush is behind
        let all = record.len() as u64;
        let after = if n % 3 == 0 { rng.below(all) } else { all - 1 - rng.below(all / 10) };
        let cut = SimFiles::from_disk(record.disk(after as usize, n, &mut rng), false);
        let (s, opening) = open_as(&cut, 1, settings).unwrap();
        match opening.index_made_again {
            true => anew += 1,
            false => went_on += 1,
        }
        assert!(opening.damage.is_empty(), "after {after}, disk {n}: {opening:?}");
        assert!(lists(&s).unwrap() == want, "after {after}, disk {n}");
    }
    println!("{cuts} cuts in {} operations: {went_on} went on from the flush, {anew} began anew", record.len());
    assert!(went_on > 0 && anew > 0);
}

/// Version 2 of the rule reads other keys. A row that was erased under version 1 has no text any more, so it keeps
/// what version 1 read; every other row is where version 2 puts it.
#[test]
fn a_new_rule_over_rows_erased_under_the_old_one() {
    let files = SimFiles::new();
    let numbers = |held: Vec<ceg_store::types::Held>| held.iter().map(|h| h.number).collect::<Vec<_>>();
    let (s, _) = open(&files).unwrap();
    let bytes = |n: u8| statement(&[9], &[4], 2, 1, &[n; 30]);
    let all: Vec<_> = (1..=3).map(bytes).collect();
    for (n, b) in (1..).zip(&all) {
        s.put(&[Put { statement: id(100 + n), row: id(n), first_held: 1, bytes: b }]).unwrap();
    }
    s.erase(&id(2)).unwrap();
    assert_eq!(numbers(s.under(&key(4), 9).unwrap()), [3, 2, 1]);
    s.close().unwrap();
    for tidied in [false, true] {
        let (s, opening) = open_as(&files, 2, settings()).unwrap();
        assert!(opening.index_made_again && opening.damage.is_empty());
        assert_eq!(numbers(s.under(&key(4), 9).unwrap()), [2], "tidied: {tidied}");
        assert_eq!(numbers(s.under(&key(5), 9).unwrap()), [3, 1]);
        // names and the room are read the same way
        assert_eq!(numbers(s.namers(&id(9), 9).unwrap()), [3, 2, 1]);
        assert_eq!(numbers(s.room(&key(2), &FAMILIES).unwrap()), [1, 2, 3]);
        assert!(s.row(&id(2)).unwrap().iter().all(|v| v.text == Text::Erased));
        // the same when the record was written again by a tidying
        if !tidied {
            let long = statement(&[], &[], 0, 0, &[1; 3000]);
            for n in 10..14 {
                s.put(&[Put { statement: id(100 + n), row: id(n), first_held: 1, bytes: &long }]).unwrap();
            }
            s.close().unwrap();
            // back to version 1, so that version 2 makes the index again
            let (s, _) = open(&files).unwrap();
            assert_eq!(numbers(s.under(&key(4), 9).unwrap()), [3, 2, 1]);
            assert!(s.tidy(1).unwrap());
            s.close().unwrap();
        }
    }
}

/// What an erased statement leaves in the files: the names and keys that the rule read from it, in the log and in the
/// index, so that the row keeps its place in every list. Whoever guesses what a key was made from can see that an
/// erased row had it. Its text is in no file. Should this fail because less is left, PROOF.md can promise more.
#[test]
#[cfg(feature = "redb")]
fn names_and_keys_of_an_erased_row_stay() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let bytes = statement(&[9], &[4], 3, 1, b"the text of a statement");
    s.put(&[Put { statement: id(100), row: id(1), first_held: 1, bytes: &bytes }]).unwrap();
    s.erase(&id(1)).unwrap();
    s.close().unwrap();
    let disk = files.disk();
    let is_in = |what: &[u8]| -> Vec<&str> {
        disk.0.iter().filter(|f| f.1.windows(what.len()).any(|w| w == what)).map(|f| &f.0[..]).collect()
    };
    for left in [&id(9)[..], &key(4), &key(3)] {
        assert_eq!(is_in(left), ["index", "log-00000001"]);
    }
    assert!(is_in(b"the text of a statement").is_empty());
}

/// Proofs are in the index alone. The power goes after every operation: of a commit of proofs all are there or none,
/// each is that of its own statement, an erased row has none, and **all that was set before a flush is there after it**.
#[test]
#[cfg(feature = "redb")]
fn proofs_after_a_cut_are_whole_and_kept_by_a_flush() {
    let files = SimFiles::new();
    let mut set = settings();
    set.flush_every = 1000;
    let (s, _) = open_as(&files, 1, set).unwrap();
    // after so many operations so many proofs must be there
    let mut safe = vec![(0, 0)];
    let mut most = 0;
    for round in 1..=6u64 {
        for n in 0..5 {
            let bytes = statement(&[], &[1], 1, 1, &[round as u8; 40]);
            s.put(&[Put { statement: id(round * 100 + n), row: id(round * 100 + n), first_held: 1, bytes: &bytes }])
                .unwrap();
        }
        let held = s.feed(0, usize::MAX).unwrap();
        if round % 3 == 0 {
            // so that the proofs are all that the next flush has to do
            s.flush().unwrap();
        }
        set_some_proofs(&s, &held[held.len() - 5..], round).unwrap();
        if round % 3 == 0 {
            s.flush().unwrap();
            safe.push((files.operations(), proofs_are_right(&s).unwrap()));
        }
        // one of the round before goes, and its proof with it
        s.erase(&id((round - 1) * 100 + 2)).unwrap();
        most = proofs_are_right(&s).unwrap();
        if round % 2 == 0 {
            s.flush().unwrap();
            safe.push((files.operations(), most));
        }
    }
    drop(s);
    let record = files.record();
    let (mut disks, mut fewer) = (0, 0);
    for after in 0..=record.len() {
        for variant in 0..env("CUTS", 300) / 100 {
            disks += 1;
            let mut rng = Rng(after as u64 * 1000 + variant);
            let cut = SimFiles::from_disk(record.disk(after, variant, &mut rng), false);
            let (s, _) = open_as(&cut, 1, set).unwrap();
            let there = proofs_are_right(&s).unwrap_or_else(|e| panic!("after {after}, disk {variant}: {e}"));
            let (_, must) = safe.iter().rfind(|(at, _)| *at <= after as u64).unwrap();
            // two erasures may have come before the next flush
            assert!(there + 2 >= *must, "after {after}, disk {variant}: {there} proofs and not {must}");
            fewer += usize::from(there < most);
        }
    }
    println!("{disks} disks, on {fewer} not all of {most} proofs");
    assert!(fewer > 0 && most > 20);
}

/// A statement that was damaged and put again is there twice, and is erased in one commit for each copy. The power goes
/// after every operation of that. As long as the statement can be read it is not erased, and erasing it again does the
/// rest: then its text is in no file.
#[test]
#[cfg(feature = "redb")]
fn a_statement_that_is_there_twice_is_erased_after_any_cut() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let bytes = statement(&[9], &[4], 1, 1, &text(&mut seeded(3), 900));
    let twice = Put { statement: id(100), row: id(1), first_held: 1, bytes: &bytes };
    let other = Put { statement: id(101), bytes: b"\0\0\0\0another voice", ..twice };
    s.put(&[twice, other]).unwrap();
    let at = s.held(&id(100)).unwrap().unwrap().at;
    s.close().unwrap();
    assert!(files.damage("log-00000001", u64::from(at.offset + at.len) - 300, 1));
    let files = SimFiles::from_disk(files.disk(), true);
    let (s, _) = open(&files).unwrap();
    s.put(&[twice]).unwrap();
    assert_eq!(s.statement(&id(100)).unwrap().unwrap().text, Text::Whole(bytes.clone()));
    let begun = files.operations();
    assert!(s.erase_voice(&id(100)).unwrap());
    let confirmed = files.operations();
    drop(s);
    let record = files.record();
    let left = |files: &SimFiles| {
        files.disk().0.values().any(|f| f.windows(16).any(|w| bytes[8..].chunks_exact(16).any(|c| c == w)))
    };
    let (mut disks, mut half) = (0, 0);
    for after in begun..=record.len() as u64 {
        for variant in 0..12 {
            for gone in [false, true] {
                disks += 1;
                let disk = record.disk(after as usize, variant, &mut Rng(after * 100 + variant));
                let cut = SimFiles::from_disk(disk, false);
                if gone {
                    cut.delete("index").unwrap();
                }
                let place = format!("after {after}, disk {variant}, the index gone: {gone}");
                let (s, _) = open(&cut).unwrap();
                let read = s.statement(&id(100)).unwrap().unwrap().text;
                if after >= confirmed {
                    assert_eq!(read, Text::Erased, "{place}");
                }
                if read == Text::Erased {
                    assert!(!left(&cut), "{place}: it reads as erased and is in a file");
                } else {
                    half += 1;
                    assert!(s.erase_voice(&id(100)).unwrap(), "{place}");
                }
                assert_eq!(s.statement(&id(100)).unwrap().unwrap().text, Text::Erased, "{place}");
                assert!(!left(&cut), "{place}: its text is left");
                // the other voice of the row stays
                assert_eq!(s.statement(&id(101)).unwrap().unwrap().text, Text::Whole(other.bytes.into()), "{place}");
            }
        }
    }
    println!("{disks} disks, on {half} it had to be erased again");
    assert!(half > 0 && half < disks);
}

/// Thousands of facts in one call are one commit: after a cut all of them have the new value or none, and a value that
/// was replaced is in no file once the call has come back.
#[test]
fn a_change_of_thousands_of_facts_is_whole_after_a_cut() {
    const MANY: u32 = 4000;
    let files = SimFiles::new();
    let set = Settings { flush_every: 64, ..Settings::default() };
    let (s, _) = open_as(&files, 1, set).unwrap();
    let keys: Vec<_> = (0..MANY).map(|n| n.to_be_bytes()).collect();
    let value = |n: u32, round: u8| text(&mut Rng(u64::from(n) << 8 | u64::from(round)), 24);
    let change = |to: u32, round| {
        let values: Vec<_> = (0..to).map(|n| value(n, round)).collect();
        let all = values.iter().zip(&keys).map(|(v, key)| Fact { space: 1, key, value: Some(v) });
        s.change(&all.collect::<Vec<_>>())
    };
    // half of them are there and are replaced
    change(MANY / 2, 1).unwrap();
    let begun = files.operations();
    change(MANY, 2).unwrap();
    let confirmed = files.operations();
    drop(s);
    let record = files.record();
    let old: std::collections::HashSet<Vec<u8>> = (0..MANY / 2).map(|n| value(n, 1)[..16].to_vec()).collect();
    let (mut rng, mut new, mut before) = (seeded(6), 0, 0);
    for n in 0..env("CUTS", 45).min(3000) {
        // the beginning, the end, and anywhere
        let after = match n % 3 {
            0 => begun + n % 12 / 3,
            1 => confirmed - n % 9 / 3,
            _ => begun + rng.below(confirmed - begun),
        };
        let cut = SimFiles::from_disk(record.disk(after as usize, n / 3, &mut rng), false);
        let (s, opening) = open_as(&cut, 1, set).unwrap();
        assert!(opening.damage.is_empty() && !opening.facts_lost, "after {after}, disk {n}: {opening:?}");
        let has = |n: u32| s.fact(1, &keys[n as usize]).unwrap();
        let is_new = has(MANY - 1).is_some();
        let right = (0..MANY).all(|n| match (is_new, n < MANY / 2) {
            (true, _) => has(n) == Some(value(n, 2)),
            (false, true) => has(n) == Some(value(n, 1)),
            (false, false) => has(n).is_none(),
        });
        assert!(right, "after {after}, disk {n}: a part of the change is there");
        assert!(is_new || after < confirmed, "after {after}, disk {n}: a confirmed change is gone");
        if is_new {
            let left = cut.disk().0.values().any(|f| f.windows(16).any(|w| old.contains(w)));
            assert!(!left, "after {after}, disk {n}: a replaced value is in a file");
        }
        (new, before) = (new + u32::from(is_new), before + u32::from(!is_new));
    }
    println!("{} operations; {new} times all of it was there, {before} times nothing", confirmed - begun);
    assert!(new > 0 && before > 0);
}
