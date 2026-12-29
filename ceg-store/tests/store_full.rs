//! The disk is full for a while, as a phone's is now and then: reads go on, what finds no room is refused whole, and with room
//! again the same open store takes the next change.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change,
    sim::{Fault, SimFiles},
    store::{Broke, Opening, Settings, Text, Trouble},
    types::{Id, Put},
    Error, Result,
};
use store_common::*;

fn row(n: u64) -> Vec<u8> {
    statement(&[1], &[2], 1, 1, &text(&mut seeded(n), 600))
}

fn put(s: &Sim, n: u64) -> Result<()> {
    s.put(&[Put { statement: id(n), row: id(9000 + n), first_held: 1, bytes: &row(n) }]).map(drop)
}

/// Everything that was kept is there, each way that it is asked.
fn all_there(s: &Sim, rows: u64, what: &str) {
    for n in 0..rows {
        let v = s.statement(&id(n)).unwrap_or_else(|e| panic!("{what}, {n}: {e}"));
        assert!(matches!(v.unwrap().text, Text::Whole(b) if b == row(n)), "{what}, {n}");
    }
    assert_eq!(s.feed(0, 9999).unwrap().len() as u64, rows, "{what}");
    assert!(s.statement(&id(rows)).unwrap().is_none(), "{what}: it was refused, and is there");
}

/// The index finds no room for its flush: it goes on from its file, with the proofs, and is not made again.
#[test]
fn a_flush_without_room_costs_nothing() {
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, Settings { flush_every: 5, ..settings() }).unwrap();
    (0..40).for_each(|n| put(&s, n).unwrap());
    s.set_proof(7, 1, b"proof").unwrap();
    s.flush().unwrap();
    let mut seen = 0;
    for round in 0..3 {
        // the flush is due with one of these: the index's file alone finds no room
        files.set_free(Some(0));
        for n in 0..30 {
            s.set_proof(n + 2 + u64::from(n > 4), 2, &[9; 60_000]).unwrap();
        }
        let found = s.trouble();
        assert!(found.no_room > seen && found.stopped.is_none() && found.no_index.is_none(), "{found:?}");
        seen = found.no_room;
        all_there(&s, 40 + round, "full");
        files.set_free(None);
        put(&s, 40 + round).unwrap();
        s.flush().unwrap();
        all_there(&s, 41 + round, "room again");
        assert_eq!(s.proof(7).unwrap().unwrap().1, b"proof");
        assert!(s.index_news().is_empty(), "{:?}", s.index_news());
    }
    assert!(s.check().unwrap().found_nothing());
}

/// Rows are put until something refuses, whichever of the log, the index and the notes is the first without room. Reads are
/// right throughout, what was refused is not there, and with room again the same store takes the next change: it is not opened
/// anew, its index is not made again, and the proofs are there.
#[test]
fn whoever_is_the_first_without_room() {
    let (mut by_the_log, mut by_the_index) = (0, 0);
    for free in (0..120_000).step_by(1171) {
        let files = SimFiles::new();
        let (s, _) = open_as(&files, 1, Settings { flush_every: 7, ..settings() }).unwrap();
        (0..30).for_each(|n| put(&s, n).unwrap());
        s.set_proof(7, 1, b"proof").unwrap();
        s.flush().unwrap();
        files.set_free(Some(free));
        let what = format!("{free} bytes free");
        let mut rows = 30;
        for _ in 0..3 {
            let refused = loop {
                match put(&s, rows) {
                    Ok(()) => rows += 1,
                    Err(e) => break e,
                }
            };
            assert!(matches!(refused, Error::Full), "{what}: {refused}");
            all_there(&s, rows, &what);
            // a read that keeps a proof, and an erasure's record that does not fit
            s.set_proof(8, 1, &[1; 5000]).unwrap();
            // what needs a flush is refused, or finds places that are free in the file
            for r in [s.flush(), s.tidy_facts(false).map(drop), s.tidy(1).map(drop)] {
                assert!(matches!(r, Ok(()) | Err(Error::Full)), "{what}: {r:?}");
            }
        }
        let found = s.trouble();
        assert!(found.stopped.is_none() && found.no_index.is_none(), "{what}: {found:?}");
        *if found.no_room > 0 { &mut by_the_index } else { &mut by_the_log } += 1;
        files.set_free(None);
        for _ in 0..20 {
            put(&s, rows).unwrap();
            rows += 1;
        }
        s.flush().unwrap();
        all_there(&s, rows, &what);
        assert_eq!(s.proof(7).unwrap().unwrap().1, b"proof", "{what}");
        assert!(s.index_news().is_empty() && s.check().unwrap().found_nothing(), "{what}");
        s.close().unwrap();
        let (s, opening) = open_as(&files, 1, settings()).unwrap();
        assert_eq!(opening, Opening::default(), "{what}");
        all_there(&s, rows, &what);
    }
    println!("the index too found no room {by_the_index} times, the log alone {by_the_log} times");
    assert!(by_the_index > 10 && by_the_log > 10);
}

const STEPS: u64 = 60;

/// Every kind of change there is.
fn step(s: &Sim, n: u64) -> Result<()> {
    let bytes = statement(&[1], &[2], 1, 1, &text(&mut seeded(n), 200 + n * 13 % 900));
    let row = |n: u64| Put { statement: id(n), row: id(1000 + n), first_held: 1, bytes: &bytes };
    match n % 10 {
        0 | 1 | 2 | 5 => s.put(&[row(n), row(500 + n)]).map(drop),
        3 | 6 | 8 => s.change(&[Change { space: 1, key: &[n as u8 % 4], value: Some(&bytes) }]),
        4 => s.erase(&id(1000 + n - 4)).map(drop),
        7 => s.put_piece(&id(n), 300, &mut &[n as u8; 300][..]).map(drop),
        _ => match n / 10 % 3 {
            0 => s.tidy_facts(false).map(drop),
            1 => s.tidy(1).map(drop),
            _ => s.remove_piece(&id(n - 2)).map(drop),
        },
    }
}

type All = (Names, Vec<Option<Vec<u8>>>, Vec<Id>);

fn all(s: &Sim) -> All {
    let facts = (0..4).map(|k| s.fact(1, &[k]).unwrap()).collect();
    (content(s).unwrap(), facts, s.pieces(&[0; 32], 99).unwrap())
}

/// The disk is full from each operation on, for one try or for four, and then there is room. The same open store does the rest of
/// the work; what was refused has left nothing; and at the end everything is as without that, also after a power cut.
#[test]
fn full_from_each_operation_on() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let states: Vec<All> = (0..STEPS)
        .map(|n| {
            step(&s, n).unwrap();
            all(&s)
        })
        .collect();
    let (operations, last) = (files.operations(), states.last().unwrap());
    let run = |at: u64, tries: u32| -> u64 {
        let files = SimFiles::new();
        files.fail_at(at, Fault::Full);
        // a store needs some room to begin
        let Ok((s, _)) = open(&files) else { return 0 };
        let mut refused = 0;
        for n in 0..STEPS {
            let mut tried = 0;
            while let Err(e) = step(&s, n) {
                let what = format!("full from {at} on, step {n}: {e}, {:?}", s.trouble());
                tried += 1;
                assert!(matches!(e, Error::Full) && !s.is_stopped() && tried <= tries, "{what}");
                if tried == tries {
                    files.heal();
                }
                // a piece may have left its file, which nobody sees
                if let Some(before) = n.checked_sub(1).and_then(|n| states.get(n as usize)) {
                    assert_eq!(all(&s), *before, "{what}: it has left something");
                }
                refused += 1;
            }
            files.heal();
        }
        assert_eq!(all(&s), *last, "full from {at} on");
        assert!(s.check().unwrap().found_nothing() && s.index_news().is_empty(), "full from {at} on");
        std::mem::forget(s);
        let record = files.record();
        for variant in 0..3 {
            for index in [true, false] {
                let mut disk = record.disk(record.len(), variant, &mut seeded(variant + at));
                if !index {
                    disk.0.remove("index");
                }
                let (s, opening) = open(&SimFiles::from_disk(disk, false)).unwrap();
                assert!(opening.damage.is_empty() && !opening.facts_lost, "full from {at} on, then a cut: {opening:?}");
                assert_eq!(all(&s), *last, "full from {at} on, then a cut");
            }
        }
        refused
    };
    let refused: u64 = std::thread::scope(|scope| {
        let of = |part: u64| (part..operations).step_by(4).map(|at| run(at, 1) + run(at, 4)).sum::<u64>();
        let threads: Vec<_> = (0..4).map(|part| scope.spawn(move || of(part))).collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    println!("{operations} operations, twice each, {refused} refusals");
    assert!(refused > 50);
}

/// The index is broken for another reason and cannot be made for want of room. It is said, what does not need it goes on, and as
/// soon as there is room it is made by whoever needs it.
#[test]
fn an_index_that_could_not_be_made_comes_back() {
    let files = SimFiles::new();
    // it keeps nothing in memory, so a read sees the damage
    let (s, _) = open_as(&files, 1, Settings { index_cache: Some(0), ..settings() }).unwrap();
    (0..30).for_each(|n| put(&s, n).unwrap());
    s.flush().unwrap();
    let held = s.held(&id(3)).unwrap().unwrap();
    for block in 0..files.disk().0["index"].len() as u64 / 4096 {
        files.damage("index", block * 4096 + 100, 1);
    }
    files.fail_at(files.operations(), Fault::Full);
    let broken = (0..30).find_map(|n| s.statement(&id(n)).err());
    assert!(matches!(broken, Some(Error::Full)), "{broken:?}");
    let found = s.trouble();
    let index = found.no_index.unwrap();
    assert!(index.why == Broke::Full && index.before == 31 && found.stopped.is_none(), "{index:?}");
    assert!((60_000..1_000_000).contains(&found.room_at_least), "{}", found.room_at_least);
    // the same is not tried again and again
    let news = s.index_news().len();
    for n in 0..5 {
        assert!(matches!(s.statement(&id(n)), Err(Error::Full)));
    }
    assert_eq!(s.index_news().len(), news);
    assert!(matches!(s.read(&held).unwrap().text, Text::Whole(b) if b == row(3)));
    files.set_free(Some(1 << 30));
    all_there(&s, 30, "room again");
    assert_eq!((s.trouble().no_index, s.is_stopped()), (None, false));
    put(&s, 30).unwrap();
}

/// A store that stops says why and since when, before anybody tries a change.
#[test]
fn why_it_stopped() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    (0..3).for_each(|n| put(&s, n).unwrap());
    assert_eq!(s.trouble(), Trouble { reserve: 65_536, ..Trouble::default() });
    files.fail_at(files.operations(), Fault::Sync);
    assert!(matches!(put(&s, 3), Err(Error::Io(_))));
    let stopped = s.trouble().stopped.unwrap();
    assert!(stopped.why == Broke::Io && stopped.before == 4 && s.is_stopped(), "{stopped:?}");
    // the first reason stays
    assert!(matches!(put(&s, 3), Err(Error::Stopped)));
    assert_eq!(s.trouble().stopped.unwrap(), stopped);
    all_there(&s, 3, "stopped");
}

/// A full disk and an index that has to be made. For a new rule the old one goes first, and what it had is enough. Without one the
/// store does not open and says how much room it takes; with that much it does, and nothing is lost.
#[test]
fn an_open_that_has_to_make_the_index() {
    for rows in [3u64, 40, 400, 3000] {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        for from in (0..rows).step_by(100) {
            let all: Vec<_> = (from..rows.min(from + 100)).map(|n| (n, row(n))).collect();
            let puts: Vec<_> = all
                .iter()
                .map(|(n, b)| Put { statement: id(*n), row: id(9000 + n), first_held: 1, bytes: b })
                .collect();
            s.put(&puts).unwrap();
        }
        s.close().unwrap();
        let full = |files: &SimFiles| {
            files.set_free(Some(0));
            files.clone()
        };
        let copy = full(&SimFiles::from_disk(files.disk(), false));
        let (s, opening) = open_as(&copy, 2, settings()).unwrap();
        assert!(opening.index_made_again && !s.is_stopped());
        all_there(&s, rows, "a new rule");
        drop(s);

        let mut disk = files.disk();
        disk.0.remove("index");
        let copy = full(&SimFiles::from_disk(disk, false));
        let had = files.disk().0["index"].len() as u64;
        let Err(Error::NoRoomForIndex { at_least }) = open(&copy).map(drop) else { panic!("{rows} rows") };
        assert!(at_least > 60_000 && at_least <= had, "{rows} rows: {at_least} of {had}");
        copy.set_free(Some(at_least / 2));
        assert!(matches!(open(&copy).map(drop), Err(Error::NoRoomForIndex { .. })), "{rows} rows");
        copy.set_free(Some(had));
        let (s, _) = open(&copy).unwrap();
        all_there(&s, rows, "no index");
    }
}

/// Many rows since the last flush, and no room for the index. With its usual cache they fit, and all is answered; a flush is
/// refused, and not tried for ever. Without a cache they do not. Then what needs the index says that the disk is full, never that a
/// row is not there; a place that is known is read. Nothing is deleted, and with room the next call has the index
/// back, with its proofs, whichever call that is.
#[test]
fn where_the_rest_does_not_fit_nobody_gets_a_wrong_answer() {
    let (mut waited, mut unflushed) = (0, 0);
    for (n, free) in (0..400_000).step_by(9001).enumerate() {
        for index_cache in [Some(0), None] {
            let files = SimFiles::new();
            let set = Settings { flush_every: 1000, index_cache, ..settings() };
            let (s, _) = open_as(&files, 1, set).unwrap();
            (0..60).for_each(|n| put(&s, n).unwrap());
            s.set_proof(7, 1, b"proof").unwrap();
            s.flush().unwrap();
            let held = s.held(&id(5)).unwrap().unwrap();
            files.set_free(Some(free));
            let mut rows = 60;
            while put(&s, rows).is_ok() {
                rows += 1;
            }
            let flushed = s.flush();
            assert!(matches!(flushed, Ok(()) | Err(Error::Full)), "{flushed:?}");
            unflushed += u32::from(flushed.is_err() && index_cache.is_none());
            let what = format!("{free} bytes free, {rows} rows, cache {index_cache:?}");
            let mut full = 0;
            for n in 0..rows {
                match s.statement(&id(n)) {
                    Ok(Some(v)) => assert!(matches!(v.text, Text::Whole(b) if b == row(n)), "{what}"),
                    Err(Error::Full) => full += 1,
                    other => panic!("{what}, {n}: {other:?}"),
                }
            }
            assert!(matches!(s.read(&held).unwrap().text, Text::Whole(b) if b == row(5)), "{what}");
            let found = s.trouble();
            assert!(full == 0 || index_cache.is_some() && full == rows, "{what}: {full}");
            assert_eq!(found.no_index.map(|i| i.why), (full > 0).then_some(Broke::Full), "{what}");
            assert!(found.stopped.is_none());
            waited += u32::from(full > 0);
            files.set_free(Some(1 << 30));
            match n % 2 {
                0 => all_there(&s, rows, &what),
                _ => put(&s, rows).unwrap(),
            }
            assert_eq!(s.proof(7).unwrap().unwrap().1, b"proof", "{what}");
            assert!(s.trouble().no_index.is_none() && s.index_news().is_empty(), "{what}");
            assert!(s.check().unwrap().found_nothing(), "{what}");
        }
    }
    println!("{waited} times the index waited for room, {unflushed} times a flush was refused");
    assert!(waited > 5 && unflushed > 5, "{waited}, {unflushed}");
}

/// On a disk without a free byte rows are still erased, each for good, until what is kept back for that is used up; how much is
/// left can be asked. With room again it is whole again.
#[test]
fn an_erasure_finds_room_on_a_full_disk() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    (0..40).for_each(|n| put(&s, n).unwrap());
    let whole = s.trouble().reserve;
    assert_eq!(whole, 65_536);
    files.set_free(Some(0));
    assert!(matches!(put(&s, 40), Err(Error::Full)));
    for n in 0..30 {
        assert_eq!(s.erase(&id(9000 + n)).unwrap(), 1);
        assert_eq!(s.statement(&id(n)).unwrap().unwrap().text, Text::Erased);
        assert!(
            !files.disk().0.values().any(|b| b.windows(99).any(|w| w == &row(n)[200..299])),
            "{n}: the text is there"
        );
    }
    let found = s.trouble();
    assert!(found.reserve < whole && found.stopped.is_none() && found.no_index.is_none(), "{found:?}");
    files.set_free(Some(1 << 30));
    put(&s, 40).unwrap();
    s.flush().unwrap();
    assert_eq!(s.trouble().reserve, whole);
    assert!(s.check().unwrap().found_nothing());
}
