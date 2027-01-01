//! The disk is full for a while, as a phone's is now and then: reads go on, what finds no room is refused whole, and with room
//! again the same open store takes the next change.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::Files,
    log::{self, Change, RESERVE_WHOLE},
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

fn fill(s: &Sim, rows: u64) {
    for from in (0..rows).step_by(100) {
        let all: Vec<_> = (from..rows.min(from + 100)).map(|n| (n, row(n))).collect();
        let puts: Vec<_> =
            all.iter().map(|(n, b)| Put { statement: id(*n), row: id(9000 + n), first_held: 1, bytes: b }).collect();
        s.put(&puts).unwrap();
    }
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

/// The disk is full from each operation of an open store on, for one try or for four, and then there is room. The same open store does the rest of
/// the work; what was refused has left nothing; and at the end everything is as without that, also after a power cut.
#[test]
fn full_from_each_operation_on() {
    let took = std::sync::atomic::AtomicU64::new(0);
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
        let (s, _) = open(&files).unwrap();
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
            // healed before, the fault would never come
            if files.free_space().unwrap() == Some(0) {
                files.heal();
            }
        }
        assert_eq!(all(&s), *last, "full from {at} on");
        assert!(s.check().unwrap().found_nothing() && s.index_news().is_empty(), "full from {at} on");
        std::mem::forget(s);
        let record = files.record();
        let whole = files.disk();
        for variant in 0..3 {
            for index in [true, false] {
                let mut disk = record.disk(record.len(), variant, &mut seeded(variant + at));
                if disk != whole {
                    took.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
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
    let opened = {
        let files = SimFiles::new();
        open(&files).unwrap();
        files.operations()
    };
    let refused: u64 = std::thread::scope(|scope| {
        let of = |part: u64| (opened + part..operations).step_by(4).map(|at| run(at, 1) + run(at, 4)).sum::<u64>();
        let threads: Vec<_> = (0..4).map(|part| scope.spawn(move || of(part))).collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    println!("{operations} operations, {opened} of them in the open; each behind that twice, {refused} refusals, {took:?} cuts took something");
    assert!(refused > 1000 && took.into_inner() > 1000, "{refused}");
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
    assert_eq!(s.trouble(), Trouble { reserve: RESERVE_WHOLE, ..Trouble::default() });
    files.fail_at(files.operations(), Fault::Sync);
    assert!(matches!(put(&s, 3), Err(Error::Io(_))));
    let stopped = s.trouble().stopped.unwrap();
    assert!(stopped.why == Broke::Io && stopped.before == 4 && s.is_stopped(), "{stopped:?}");
    // the first reason stays
    assert!(matches!(put(&s, 3), Err(Error::Stopped)));
    assert_eq!(s.trouble().stopped.unwrap(), stopped);
    all_there(&s, 3, "stopped");
}

/// A full disk and an index that has to be made and is not there. The store does not open and says how much room it takes; with that much it does, and nothing is lost.
#[test]
fn an_open_that_has_to_make_the_index() {
    for rows in [3u64, 40, 400, 3000] {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        fill(&s, rows);
        s.close().unwrap();
        let mut disk = files.disk();
        disk.0.remove("index");
        let copy = SimFiles::from_disk(disk, false);
        copy.set_free(Some(0));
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

/// A new rule and a disk without a free byte. The old index goes first, and mostly its room is enough. A close cuts the end off
/// its file, so it can lack a little: then the store does not open and says how much it takes, and with that much it opens. Of the
/// stores of 1 to 3,000 rows, each tried once, 2,506 started and 494 did not: 201 to 214 rows, 595 to 636, 1,568 to 1,700, 1,801 to
/// 1,905, 2,001 to 2,200. The five at the end are of those.
#[test]
fn a_new_rule_on_a_full_disk() {
    let (mut stores, mut lack) = (0, vec![]);
    // the index has no texts, so it is the number of rows that has to be another one
    let mut rng = seeded(3);
    let any = [3u64, 40, 400, 3000].repeat(9).into_iter().map(|n| n + rng.below(n));
    for rows in any.chain([205, 615, 1650, 1850, 2100]) {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        fill(&s, rows);
        s.close().unwrap();
        files.set_free(Some(0));
        let opened = open_as(&files, 2, settings());
        stores += 1;
        let (s, opening) = opened.unwrap_or_else(|e| {
            let Error::NoRoomForIndex { at_least } = e else { panic!("{rows} rows: {e}") };
            lack.push((rows, at_least));
            files.set_free(Some(at_least));
            open_as(&files, 2, settings()).unwrap_or_else(|e| panic!("{rows} rows, {at_least} bytes free: {e}"))
        });
        assert!(opening.damage.is_empty() && !s.is_stopped(), "{rows} rows: {opening:?}");
        all_there(&s, rows, "a new rule");
    }
    println!("{} of {stores} started; the others and what they asked for: {lack:?}", stores - lack.len());
    assert!(lack.len() >= 5 && lack.len() * 2 < stores, "{lack:?}");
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
    assert_eq!(whole, RESERVE_WHOLE);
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

/// 400 rows on a full disk, of which as many are erased as there is room for.
fn used_up(settings: Settings) -> (SimFiles, Sim, u64) {
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, settings).unwrap();
    fill(&s, 400);
    s.change(&[Change { space: 1, key: b"k", value: Some(b"v") }]).unwrap();
    s.flush().unwrap();
    files.set_free(Some(0));
    let refused = (0..400).find_map(|n| s.erase(&id(9000 + n)).err().map(|e| (n, e)));
    let Some((erased, Error::Full)) = refused else { panic!("{refused:?}") };
    (files, s, erased)
}

/// Two things can want room, and a host can tell them apart: what is kept back for erasures, which the log makes whole before it
/// takes anything new, and the index.
#[test]
fn erasures_and_the_index_want_room_each_for_itself() {
    let (files, s, _) = used_up(settings());
    let used = s.trouble();
    assert!(used.reserve_missing > 50_000 && used.reserve + used.reserve_missing == RESERVE_WHOLE, "{used:?}");
    assert!(used.no_index.is_none() && used.room_at_least == 0 && used.stopped.is_none(), "{used:?}");
    // there is room for the row, but not for what comes before it
    files.set_free(Some(used.reserve_missing - 1));
    assert!(matches!(put(&s, 400), Err(Error::Full)));
    assert!(s.statement(&id(400)).unwrap().is_none());
    let missing = s.trouble().reserve_missing;
    assert!((1..used.reserve_missing).contains(&missing), "{missing}");
    files.set_free(Some(missing + 4000));
    put(&s, 400).unwrap();
    assert_eq!(s.trouble(), Trouble { reserve: RESERVE_WHOLE, no_room: used.no_room, ..Trouble::default() });

    // a tidying gives room back, and what is said is what is there then
    let (files, s, erased) =
        used_up(Settings { log: log::Settings { statements: 100_000, ..log::Settings::default() }, ..settings() });
    assert!(s.trouble().reserve_missing > 0 && erased > 100);
    files.set_free(Some(1 << 30));
    assert!(s.tidy(1).unwrap());
    assert_eq!((s.trouble().reserve, s.trouble().reserve_missing), (RESERVE_WHOLE, 0));
    // and the index alone: without a cache it is read again, and is broken
    let (s, _) = open_as(&files, 1, Settings { index_cache: Some(0), ..settings() }).unwrap();
    for block in 0..files.disk().0["index"].len() as u64 / 4096 {
        files.damage("index", block * 4096 + 100, 1);
    }
    files.fail_at(files.operations(), Fault::Full);
    assert!((0..400).any(|n| matches!(s.statement(&id(n)), Err(Error::Full))));
    let found = s.trouble();
    assert!(found.no_index.is_some_and(|i| i.why == Broke::Full) && found.reserve_missing == 0);
    assert!(found.room_at_least > 0);
}

/// What the store writes for itself is no change of the log: the index's flush, a proof, an index that is made again and the note of
/// what was lost with the old one. While what is kept for erasures is used up none of them is refused for that, and none takes of it.
#[test]
fn what_the_store_writes_for_itself_is_not_refused() {
    let set = Settings { flush_every: 1, ..settings() };
    let (files, s, _) = used_up(set);
    let kept = || files.disk().0["reserve"].len() as u64;
    let (before, at) = (s.trouble(), kept());
    assert!(before.reserve_missing > 50_000 && before.reserve == at);
    // less than is missing, and enough for this
    files.set_free(Some(before.reserve_missing - 1));
    s.set_proof(399, 1, &[7; 3000]).unwrap();
    assert_eq!((s.trouble(), kept()), (before.clone(), at), "a proof, flushed at once");

    // the only fact is damaged, and then the index breaks that knows its name
    let (name, bytes) =
        files.disk().0.iter().find(|(n, _)| n.starts_with("own-0")).map(|(n, b)| (n.clone(), b.clone())).unwrap();
    let last = bytes.iter().rposition(|b| *b != 0).unwrap() as u64;
    files.damage(&name, last - 8, 1);
    // as much as the note takes, to the byte
    files.set_free(Some(40));
    // the next sync is that of the index's flush
    files.fail_at(files.operations(), Fault::Sync);
    let made = s.set_proof(398, 1, &[7; 30]);
    assert!(matches!(made, Ok(()) | Err(Error::Full)), "{made:?}");
    assert_eq!((files.disk().0["facts-lost"].len(), kept()), (40, at), "the note, whole, and what is kept");
    files.set_free(Some(1 << 20));
    all_erased_or_there(&s);
    let news = s.index_news();
    assert!(news[0].facts_lost && news.last().unwrap().made_again == Some(true), "{news:?}");
    assert_eq!((s.trouble().reserve_missing, kept()), (before.reserve_missing, at), "an index made again, and a note");
    files.set_free(Some(before.reserve_missing - 1));
    assert!(matches!(put(&s, 400), Err(Error::Full)), "the log takes nothing new");
}

fn all_erased_or_there(s: &Sim) {
    for n in 0..400 {
        let text = s.statement(&id(n)).unwrap().unwrap().text;
        assert!(text == Text::Erased || text == Text::Whole(row(n)), "{n}: {text:?}");
    }
}

/// The power goes at each third operation of a workload, some of the disk is hurt too, and when the store is opened there is no room
/// or little. It opens all the same, if its index was ever flushed before. It tells of the damage that an open with room tells of, the index is
/// not made for want of room, and once there is room everything is as after that other open. With a cache of nothing what the log has behind the index does not fit
/// anywhere: then the store is open too, and the index waits.
#[test]
fn an_open_after_a_cut_on_a_full_disk() {
    let mut cuts = Cuts::default();
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    // before the first flush there is no index on the disk, and to make one takes room
    put(&s, 5000).unwrap();
    s.flush().unwrap();
    let flushed = files.record().len();
    (0..STEPS).for_each(|n| step(&s, n).unwrap());
    std::mem::forget(s);
    let record = files.record();
    let (mut opened, mut waited, mut hurts) = (0, 0, 0);
    for cut in (flushed..=record.len()).step_by(3) {
        for hurt in ["", "newest-own", "own-first", "own-0", "log-0"] {
            let mut disk = cuts.disk(&record, cut, cut as u64 % 3, &mut seeded(cut as u64));
            if !hurt.is_empty() {
                let used = |b: &[u8]| b.iter().any(|b| *b != 0);
                let Some((_, b)) = disk.0.iter_mut().rfind(|(n, b)| n.starts_with(hurt) && used(b)) else { continue };
                let b = std::sync::Arc::make_mut(b);
                match hurt {
                    "own-0" | "log-0" => b.iter_mut().skip(60).step_by(700).for_each(|b| *b ^= 0x55),
                    _ => b.fill(0),
                }
                hurts += 1;
            }
            for (free, index_cache) in [(0, None), (0, Some(0)), (3000, None), (30_000, Some(0))] {
                let what =
                    format!("cut after {cut} of {}, hurt: {hurt}, {free} free, cache {index_cache:?}", record.len());
                let set = Settings { index_cache, ..settings() };
                let (roomy, right) = open_as(&SimFiles::from_disk(disk.clone(), false), 1, set).unwrap();
                let files = SimFiles::from_disk(disk.clone(), false);
                files.set_free(Some(free));
                let (s, opening) = open_as(&files, 1, set).unwrap_or_else(|e| panic!("{what}: {e}"));
                opened += 1;
                let index = s.trouble().no_index.map(|i| i.why);
                assert!(index.is_none() || index == Some(Broke::Full) && index_cache == Some(0), "{what}: {index:?}");
                waited += u32::from(index.is_some());
                assert_eq!(opening.damage, right.damage, "{what}");
                assert_eq!(opening.index_made_again, right.index_made_again, "{what}");
                let lost = |o: &Opening| (o.facts_lost, o.statements_lost);
                assert_eq!(lost(&opening), lost(&right), "{what}");
                files.set_free(None);
                assert_eq!(content(&s).unwrap(), content(&roomy).unwrap(), "{what}");
                for k in 0..4 {
                    assert_eq!(format!("{:?}", s.fact(1, &[k])), format!("{:?}", roomy.fact(1, &[k])), "{what}, {k}");
                }
                assert!(s.trouble().no_index.is_none() && s.index_news().is_empty(), "{what}");
            }
        }
    }
    println!("{opened} opens, of them on {hurts} hurt disks four each; the index waited after {waited}");
    assert!(waited > 20 && hurts > 100);
}

/// Facts are lost, the old index alone knows their names, and a new rule has it made again without a free byte. That they are on
/// their way has to be written down first. The open finds room for it, and a lost fact is still "damaged" and not "not there".
#[test]
fn names_move_on_a_full_disk() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    fill(&s, 40);
    for k in 0..30u8 {
        s.change(&[Change { space: 1, key: &[k], value: Some(&[k; 90]) }]).unwrap();
    }
    s.close().unwrap();
    let mut disk = files.disk();
    let (_, b) = disk.0.iter_mut().find(|(n, _)| n.starts_with("own-0")).unwrap();
    std::sync::Arc::make_mut(b).iter_mut().skip(1100).take(900).for_each(|b| *b ^= 0x55);
    let files = SimFiles::from_disk(disk, false);
    files.set_free(Some(0));
    let (s, opening) = open_as(&files, 2, settings()).unwrap();
    assert!(opening.index_made_again && opening.used_reserve && !opening.damage.is_empty(), "{opening:?}");
    let left = s.trouble();
    assert!(left.reserve + left.reserve_missing == RESERVE_WHOLE, "{left:?}");
    let facts: Vec<_> = (0..30u8).map(|k| s.fact(1, &[k])).collect();
    assert!(facts.iter().all(|f| matches!(f, Ok(Some(_)) | Err(Error::Damaged { .. }))), "{facts:?}");
    assert!(facts.iter().filter(|f| f.is_err()).count() > 2, "{facts:?}");
    all_there(&s, 40, "names that moved");
}

/// Rows that name `names` others, and are under one key.
fn fill_naming(s: &Sim, rows: u64, names: u8) {
    let named: Vec<u8> = (0..names).collect();
    let all: Vec<_> = (0..rows).map(|n| (n, statement(&named, &[2], 1, 1, &n.to_le_bytes()))).collect();
    for part in all.chunks(100) {
        let puts: Vec<_> =
            part.iter().map(|(n, b)| Put { statement: id(*n), row: id(9000 + n), first_held: 1, bytes: b }).collect();
        s.put(&puts).unwrap();
    }
}

/// The index is gone and the disk is full. A host frees exactly what the store asks for and tries again, and that comes to an end
/// after three rounds at the most, for rows that name up to 8 others: on the same disk, where the index that was begun lies in the way, on one that is as it was before,
/// and in a store that is open. What it asked for last is not six times what it takes.
#[test]
fn a_host_that_frees_what_it_is_told_gets_there() {
    let mut rng = seeded(4);
    let (mut most, mut rounds, mut worst, mut while_open) = (0, [0; 4], 0f64, 0);
    for n in 0..160u64 {
        let rows = 1 + rng.below([20, 300, 1000, 4000][n as usize % 4]);
        let names = rng.below(9) as u8;
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        fill_naming(&s, rows, names);
        s.close().unwrap();
        let mut disk = files.disk();
        disk.0.remove("index");
        let with = |free: u64| {
            let files = SimFiles::from_disk(disk.clone(), false);
            files.set_free(Some(free));
            files
        };
        for anew in [true, false] {
            let (mut files, mut free, mut round) = (with(0), 0, 0);
            loop {
                match open(&files) {
                    Ok((s, _)) => break assert_eq!(s.feed(0, 9999).unwrap().len() as u64, rows),
                    Err(Error::NoRoomForIndex { at_least }) => {
                        round += 1;
                        assert!(
                            at_least > free && round <= 3,
                            "{rows} rows, {names} names, {round}: {at_least} after {free}"
                        );
                        free = at_least;
                        match anew {
                            true => files = with(free),
                            false => files.set_free(Some(free)),
                        }
                    }
                    Err(e) => panic!("{rows} rows: {e}"),
                }
            }
            rounds[round] += 1;
            most = most.max(round);
            if anew && n % 4 == 0 {
                let (mut no, mut yes) = (0, free);
                while yes - no > 4096 {
                    let half = (no + yes) / 2;
                    *if open(&with(half)).is_ok() { &mut yes } else { &mut no } = half;
                }
                worst = worst.max(free as f64 / yes as f64);
            }
        }

        // the same in a store that is open and loses its index
        let files = SimFiles::from_disk(files.disk(), false);
        let (s, _) = open_as(&files, 1, Settings { index_cache: Some(0), ..settings() }).unwrap();
        for block in 0..files.disk().0["index"].len() as u64 / 4096 {
            files.damage("index", block * 4096 + 100, 1);
        }
        files.set_free(Some(0));
        let (mut free, mut round) = (0, 0);
        while let Err(e) = s.feed(0, 9999) {
            let asked = s.trouble().room_at_least;
            round += 1;
            assert!(
                matches!(e, Error::Full) && asked > free && round <= 3,
                "{rows} rows, {round}: {e}, {asked} after {free}"
            );
            free = asked;
            files.set_free(Some(free));
        }
        while_open += round;
        assert_eq!(s.trouble().room_at_least, 0);
    }
    println!("opened after so many rounds: {rounds:?}; at the most {worst:.1} times what it takes was asked for");
    assert!(most > 1 && worst < 6.0 && while_open > 5, "{most}, {worst}, {while_open}");
}

/// Two disks on which a store does not open while there is no room. It says so with `Error::Full`, and with room it opens, with its
/// index, and tells of the loss as if nothing had been.
#[test]
fn what_does_not_open_loses_nothing() {
    let set = Settings { index_cache: Some(0), flush_every: 1000, ..settings() };
    let begun = || {
        let files = SimFiles::new();
        let (s, _) = open_as(&files, 1, set).unwrap();
        fill(&s, 40);
        s.change(&[Change { space: 1, key: b"k", value: Some(&[1; 90]) }]).unwrap();
        s.flush().unwrap();
        let index = files.disk().0["index"].clone();
        (files, s, index)
    };
    // the disk as the power left it, with this many bytes before and in what is looked for destroyed
    let hurt = |files: &SimFiles, log: &str, what: &[u8], before: usize, len: usize| {
        let mut disk = files.disk();
        let (_, b) = disk.0.iter_mut().rfind(|(n, _)| n.starts_with(log)).unwrap();
        let at = b.windows(what.len()).position(|w| w == what).unwrap() - before;
        std::sync::Arc::make_mut(b)[at..at + len].iter_mut().for_each(|b| *b ^= 0x55);
        disk
    };
    // A loss that is not written down yet, and nothing is left of what is kept for erasures. It is a hole and no lost end, for that is
    // cut off and gives room.
    let (files, s, _) = begun();
    (40..44).for_each(|n| put(&s, n).unwrap());
    std::mem::forget(s);
    let mut no_note = hurt(&files, "log-0", &row(41)[200..299], 400, 400);
    std::sync::Arc::make_mut(no_note.0.get_mut("reserve").unwrap()).clear();
    // the last word on a fact is lost, and the index cannot be told what the log has more
    let (files, s, index) = begun();
    for value in [[3; 90], [2; 90]] {
        s.change(&[Change { space: 1, key: b"new", value: Some(&value) }]).unwrap();
    }
    (40..400).for_each(|n| put(&s, n).unwrap());
    std::mem::forget(s);
    let mut last_word = hurt(&files, "own-0", &[2; 90], 60, 150);
    // its file as long as at the flush: what it was made longer for since would be given back, and be room
    last_word.0.insert("index".into(), index);

    for (what, disk) in [("no room for the note", no_note), ("the last word", last_word)] {
        let (_, right) = open_as(&SimFiles::from_disk(disk.clone(), false), 1, set).unwrap();
        let files = SimFiles::from_disk(disk, false);
        files.set_free(Some(0));
        let refused = open_as(&files, 1, set).map(drop);
        assert!(matches!(refused, Err(Error::Full)), "{what}: {refused:?}");
        // an index that is closed cuts its file, and that can be room enough for the next open
        let again = (0..3).find_map(|_| match open_as(&files, 1, set) {
            Err(Error::Full) => None,
            other => Some(other.unwrap()),
        });
        println!("{what}: opened later without more room: {}", again.is_some());
        files.set_free(None);
        let (s, opening) = again.unwrap_or_else(|| open_as(&files, 1, set).unwrap());
        assert!(!right.damage.is_empty() && opening.damage == right.damage, "{what}: {opening:?}");
        assert!(!opening.index_made_again, "{what}");
        assert_eq!((opening.facts_lost, opening.statements_lost), (right.facts_lost, right.statements_lost), "{what}");
        for n in 0..40 {
            assert!(matches!(s.statement(&id(n)).unwrap().unwrap().text, Text::Whole(b) if b == row(n)), "{what}, {n}");
        }
        let fact = s.fact(1, if what == "the last word" { b"new" } else { b"k" });
        match what {
            "the last word" => assert!(matches!(fact, Err(Error::Damaged { .. })), "{fact:?}"),
            _ => assert!(opening.statements_lost && fact.unwrap() == Some(vec![1; 90]), "{opening:?}"),
        }
    }
}

/// An open that gives an error has mended what it found, and the next one cannot find that any more. So it is written down, and the
/// next open that succeeds tells the same as one that succeeds at once: after one refused open and after three, with the index as it was or
/// gone, after an error of the disk in the open, and after the power went right behind the refused one or in the middle of it.
#[test]
fn what_a_refused_open_found_is_told() {
    let mut cuts = Cuts::default();
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    (0..STEPS).for_each(|n| step(&s, n).unwrap());
    std::mem::forget(s);
    let record = files.record();
    let told = |o: &Opening| {
        let mut all: Vec<_> = o.damage.iter().map(|d| format!("{d:?}")).collect();
        all.sort();
        (all, o.cut, o.facts_lost, o.statements_lost, o.aside.clone())
    };
    let hurts = ["", "newest-own", "newest-log", "own-first", "confirmed", "own-0", "log-0", "a cut end", "index"];
    let (mut refused, mut something, mut kinds) = (0, 0, std::collections::BTreeMap::new());
    for (n, after) in (150..=record.len()).step_by(7).enumerate() {
        for hurt in hurts {
            let mut disk = cuts.disk(&record, after, n as u64 % 4, &mut seeded(after as u64));
            let name = if hurt == "a cut end" { "log-0" } else { hurt };
            let used = |b: &[u8]| b.iter().any(|b| *b != 0);
            if let Some((_, b)) = disk.0.iter_mut().rfind(|(n, b)| !hurt.is_empty() && n.starts_with(name) && used(b)) {
                let b = std::sync::Arc::make_mut(b);
                match hurt {
                    "a cut end" => b.truncate((b.len() / 2).max(1100)),
                    "own-0" | "log-0" | "index" => b.iter_mut().skip(60).step_by(700).for_each(|b| *b ^= 0x55),
                    _ => b.fill(0),
                }
            }
            for gone in [false, true] {
                let mut disk = disk.clone();
                if gone {
                    disk.0.remove("index");
                }
                let (s, right) = open(&SimFiles::from_disk(disk.clone(), false)).unwrap();
                let content_of = |s: &Sim| content(s).unwrap();
                let all = content_of(&s);
                let what = |how: &str| format!("cut after {after}, hurt: {hurt}, index gone: {gone}, {how}");
                let compare = |files: &SimFiles, how: &str| {
                    let (s, opening) = open(files).unwrap_or_else(|e| panic!("{}: {e}", what(how)));
                    assert_eq!(told(&opening), told(&right), "{}", what(how));
                    assert_eq!(opening.index_broke, right.index_broke, "{}", what(how));
                    assert_eq!(opening.counts, right.counts, "{}", what(how));
                    assert!(content_of(&s) == all, "{}", what(how));
                    drop(s);
                    // it stays until the host does something, for it may die before it has read that
                    let (s, again) = open(files).unwrap();
                    assert_eq!((told(&again), again.counts), (told(&right), right.counts), "{}, once more", what(how));
                    assert_eq!(again.index_broke, right.index_broke, "{}, once more", what(how));
                    assert!(!again.index_made_again || right.index_made_again, "{}, once more", what(how));
                    match after % 2 {
                        0 => s.close().unwrap(),
                        _ => put(&s, 7000).unwrap(),
                    }
                    assert!(!files.disk().0.contains_key("not-told"), "{}", what(how));
                };
                // no room
                let files = SimFiles::from_disk(disk.clone(), true);
                files.set_free(Some(0));
                if let Err(e) = open(&files).map(drop) {
                    assert!(matches!(e, Error::NoRoomForIndex { .. } | Error::Full), "{}: {e}", what("full"));
                    refused += 1;
                    let is_told = !right.damage.is_empty() || right.cut > 0 || right.index_broke.is_some();
                    something += u32::from(is_told);
                    for d in &right.damage {
                        *kinds.entry(format!("{:?}", d.kind)).or_insert(0) += 1;
                    }
                    // killed: only what was synced is there
                    let killed = files.record();
                    let once = files.disk();
                    #[cfg(feature = "check")]
                    if is_told {
                        let noted = ceg_store::store::not_told(&files).unwrap();
                        assert!(noted.cut == right.cut && noted.index_broke == right.index_broke, "{}", what("noted"));
                        assert!(right.damage.iter().all(|d| noted.damage.contains(d)) && noted.unread == 0);
                    }
                    for _ in 0..2 {
                        files.set_free(Some(0));
                        assert!(open(&files).is_err());
                    }
                    files.set_free(None);
                    compare(&files, "refused three times");
                    compare(&SimFiles::from_disk(once, false), "refused once");
                    let disk = killed.disk(killed.len(), after as u64 % 4, &mut seeded(after as u64));
                    compare(&SimFiles::from_disk(disk, false), "refused, and the power went");
                }
            }
        }
    }
    println!("{refused} refused opens, {something} of them had found something: {kinds:?}");
    assert!(refused > 200 && something > 100, "{refused}, {something}");
}

/// The same if the open does not come as far as its error: the power goes at each of its operations, or a sync fails at each. The
/// next open tells all damage, all that was cut off, and why the index was of no use.
#[test]
fn an_open_that_is_killed_takes_no_evidence_along() {
    let mut cuts = Cuts::default();
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    (0..STEPS).for_each(|n| step(&s, n).unwrap());
    std::mem::forget(s);
    let record = files.record();
    let (mut killed, mut failed, mut told_of_a_cut) = (0, 0, 0);
    for (n, after) in (150..=record.len()).step_by(61).enumerate() {
        for hurt in ["newest-own", "newest-log", "own-first", "confirmed", "log-0", "index"] {
            let mut disk = record.disk(after, n as u64 % 4, &mut seeded(after as u64));
            let used = |b: &[u8]| b.iter().any(|b| *b != 0);
            let Some((_, b)) = disk.0.iter_mut().rfind(|(n, b)| n.starts_with(hurt) && used(b)) else { continue };
            match hurt {
                "log-0" | "index" => {
                    std::sync::Arc::make_mut(b).iter_mut().skip(60).step_by(700).for_each(|b| *b ^= 0x55)
                }
                _ => std::sync::Arc::make_mut(b).fill(0),
            }
            if hurt != "index" {
                disk.0.remove("index");
            }
            let (_, right) = open(&SimFiles::from_disk(disk.clone(), false)).unwrap();
            // an index that was being made when the power went is of no use, and there was no reason to write anything down
            let broken_since = |o: &Opening| right.index_broke.is_none() && o.index_made_again;
            let mut compare = |files: &SimFiles, how: String| {
                let what = format!("cut after {after}, hurt: {hurt}, {how}");
                let (_, opening) = open(files).unwrap_or_else(|e| panic!("{what}: {e}"));
                let set = |o: &Opening| {
                    let key = |d: &ceg_store::log::Damage| format!("{:?} {} {} {}", d.kind, d.file, d.at, d.len);
                    o.damage.iter().map(key).collect::<std::collections::BTreeSet<_>>()
                };
                assert_eq!(set(&opening), set(&right), "{what}");
                assert_eq!(opening.damage.len(), right.damage.len(), "{what}: told twice");
                assert!(opening.facts_lost || !right.facts_lost, "{what}");
                assert!(opening.statements_lost || !right.statements_lost, "{what}");
                assert!(opening.index_broke == right.index_broke || broken_since(&opening), "{what}: {opening:?}");
                assert_eq!(opening.counts, right.counts, "{what}");
                assert_eq!(opening.cut, right.cut, "{what}");
                told_of_a_cut += u32::from(right.cut > 0);
            };
            // an open that is refused, so that none of these had told anything
            let files = SimFiles::from_disk(disk.clone(), true);
            files.set_free(Some(0));
            if open(&files).is_err() {
                let opening = files.record();
                for at in 0..=opening.len() {
                    let disk = cuts.disk(&opening, at, at as u64 % 4, &mut seeded(at as u64));
                    compare(&SimFiles::from_disk(disk, false), format!("the power goes at {at} of {}", opening.len()));
                    killed += 1;
                }
            }
            for at in 0.. {
                let files = SimFiles::from_disk(disk.clone(), false);
                files.fail_at(at, Fault::Sync);
                match open(&files).map(drop) {
                    Err(_) => {
                        files.heal();
                        compare(&files, format!("a sync fails at {at}"));
                        failed += 1;
                    }
                    Ok(()) if files.operations() < at => break,
                    Ok(()) => {}
                }
            }
        }
    }
    println!("{killed} opens killed, {failed} with an error; {told_of_a_cut} times it was told how much was cut off");
    assert!(killed > 500 && failed > 100, "{killed}, {failed}");
    assert!(told_of_a_cut > 100, "{told_of_a_cut}");
}

/// The end of the log is lost and only the index knows it. What is left of the last commit is not cut off, for the index has it: so an open
/// that is killed leaves the same end to the next one. It is one loss and told once; `counts` may count it for two.
#[test]
fn a_lost_end_is_one_whichever_open_tells_of_it() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    (0..5).for_each(|n| put(&s, n).unwrap());
    s.flush().unwrap();
    let older = files.disk().0["confirmed"].clone();
    (5..8).for_each(|n| put(&s, n).unwrap());
    s.close().unwrap();
    let mut disk = files.disk();
    disk.0.insert("confirmed".into(), older);
    let last = disk.0.keys().rfind(|n| n.starts_with("log-0")).unwrap().clone();
    let log = std::sync::Arc::make_mut(disk.0.get_mut(&last).unwrap());
    log.truncate(log.len() - 100);
    let files = SimFiles::from_disk(disk, true);
    let at_once = open(&files).unwrap().1;
    let ends = |o: &Opening| o.damage.iter().filter(|d| d.kind == log::Harm::End).cloned().collect::<Vec<_>>();
    assert!(ends(&at_once).len() == 1 && at_once.cut == 0, "{at_once:?}");
    let (record, mut in_the_middle) = (files.record(), 0);
    for at in 0..record.len() {
        let killed = record.killed(at);
        if killed.disk().0.get("not-told").is_none_or(|b| b.is_empty()) {
            continue;
        }
        in_the_middle += u32::from(killed.disk() != record.killed(record.len()).disk());
        assert_eq!(killed.disk().0[&last].len(), files.disk().0[&last].len(), "killed at {at}");
        let then = open(&killed).unwrap().1;
        assert_eq!((ends(&then), then.cut), (ends(&at_once), at_once.cut), "killed at {at}");
        assert!(then.statements_lost && then.counts.statements >= at_once.counts.statements, "killed at {at}");
    }
    println!("{in_the_middle} killed before the open was through");
    assert!(in_the_middle > 5, "{in_the_middle}");
}

/// A host's rule can have the version 0, as an index has that covers nothing. It is refused and opened like any other, and no reason is
/// made up for an index that was not there.
#[test]
fn a_rule_of_version_0() {
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 0, settings()).unwrap();
    fill(&s, 30);
    s.close().unwrap();
    let mut disk = files.disk();
    disk.0.remove("index");
    let files = SimFiles::from_disk(disk, false);
    files.set_free(Some(0));
    let refused = open_as(&files, 0, settings()).map(drop);
    assert!(matches!(refused, Err(Error::NoRoomForIndex { .. })), "{refused:?}");
    files.set_free(None);
    let (s, opening) = open_as(&files, 0, settings()).unwrap();
    assert_eq!((opening.index_broke, opening.index_made_again), (None, true));
    all_there(&s, 30, "version 0");
}

/// The disk of a host that promises nothing of its syncs, if `1` is false.
#[derive(Clone)]
struct Keeps(SimFiles, bool);
impl Files for Keeps {
    type File = <SimFiles as Files>::File;
    fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>> {
        self.0.open(name, create)
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> ceg_store::files::Durability {
        match self.1 {
            true => ceg_store::files::Durability::Synced,
            false => ceg_store::files::Durability::BestEffort,
        }
    }
}

/// The end of a segment is lost and only the index knew it; the open leaves what is torn before it, and goes on in a new segment. (It cut
/// that off once, and the loss began at an earlier place then.) Killed anywhere in that, the next open tells one loss and counts one, and so do all behind it: while the note is there; when the
/// host has changed something and it is gone, and the index too; and an index that is made again while the store runs.
fn a_loss_whose_place_has_moved(of_facts: bool, keeps_syncs: bool) {
    let set = Settings { flush_every: 1000, index_cache: Some(0), ..settings() };
    let open = |files: &SimFiles| {
        let files = Keeps(files.clone(), keeps_syncs);
        ceg_store::store::Store::open(std::sync::Arc::new(files.clone()), || set.open_index(files), ByBytes(1), set)
    };
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let row_now = |n: u64| {
        let b = row(n);
        s.put(&[Put { statement: id(n), row: id(9000 + n), first_held: 1, bytes: &b }]).unwrap();
    };
    let change = |n: u8| s.change(&[Change { space: 1, key: &[n], value: Some(&[n; 300]) }]).unwrap();
    (0..5).for_each(row_now);
    (0..4).for_each(change);
    let older = files.disk().0["confirmed"].clone();
    (5..8).for_each(row_now);
    (4..8).for_each(change);
    s.close().unwrap();
    let mut disk = files.disk();
    disk.0.insert("confirmed".into(), older);
    let last = disk.0.keys().rfind(|n| n.starts_with(if of_facts { "own-0" } else { "log-0" })).unwrap().clone();
    let log = std::sync::Arc::make_mut(disk.0.get_mut(&last).unwrap());
    log.truncate(log.len() - 100);
    let length = log.len();
    // what each open tells and what is counted, one after the other
    let is_end = |d: &&log::Damage| d.kind == log::Harm::End;
    let made_again = std::cell::Cell::new(0);
    let all = |files: &SimFiles| {
        let mut said = vec![];
        for time in 0..3 {
            let (s, then) = open(files).unwrap();
            said.push(("open", then.damage.iter().filter(is_end).count(), then.counts));
            if time < 2 {
                continue;
            }
            // the note is there, and the index breaks while the store runs
            s.flush().unwrap();
            for block in 0..files.disk().0["index"].len() as u64 / 4096 {
                files.damage("index", block * 4096 + 100, 1);
            }
            assert!(s.statement(&id(1)).unwrap().is_some() && s.fact(1, &[1]).unwrap().is_some());
            made_again.set(made_again.get() + s.index_news().iter().filter(|n| n.made_again == Some(true)).count());
            said.push(("made again", 0, s.losses().unwrap().counts));
            // the host goes on, and the note goes
            let b = row(100);
            s.put(&[Put { statement: id(100), row: id(9100), first_held: 1, bytes: &b }]).unwrap();
            assert!(!files.disk().0.contains_key("not-told"));
            s.close().unwrap();
        }
        files.delete("index").unwrap();
        for _ in 0..2 {
            let (s, then) = open(files).unwrap();
            said.push(("no note and no index", 0, then.counts));
            s.close().unwrap();
        }
        said
    };
    let files = SimFiles::from_disk(disk.clone(), true);
    let (s, at_once) = open(&files).unwrap();
    let record = files.record();
    drop(s);
    assert!(at_once.cut == 0 && at_once.damage.iter().filter(is_end).count() == 1, "{at_once:?}");
    let right = all(&SimFiles::from_disk(disk, false));
    let lost = right[0].2;
    assert!((if of_facts { lost.facts } else { lost.statements }) > 0, "{right:?}");
    assert_eq!(right.last(), right.get(right.len() - 2), "the last open counts something new");
    let mut in_the_middle = 0;
    for at in 0..=record.len() {
        let files = record.killed(at);
        let noted = files.disk().0.get("not-told").is_some_and(|b| !b.is_empty());
        assert_eq!(files.disk().0[&last].len(), length, "killed at {at}");
        in_the_middle += u32::from(noted && files.disk() != record.killed(record.len()).disk());
        assert_eq!(all(&files), right, "facts {of_facts}, syncs {keeps_syncs}, killed at {at} of {}", record.len());
    }
    let made_again = made_again.get();
    println!(
        "facts {of_facts}, syncs {keeps_syncs}: {} kills, {in_the_middle} before the open was through; made again {made_again}; {right:?}",
        record.len()
    );
    assert!(in_the_middle > 5 && made_again > record.len(), "{in_the_middle}, {made_again}");
}

#[test]
fn a_statement_whose_place_has_moved_counts_once() {
    a_loss_whose_place_has_moved(false, true);
}

#[test]
fn a_fact_whose_place_has_moved_counts_once() {
    a_loss_whose_place_has_moved(true, true);
}

#[test]
fn whose_place_has_moved_where_syncs_are_not_kept() {
    a_loss_whose_place_has_moved(false, false);
    a_loss_whose_place_has_moved(true, false);
}

/// A store that was closed in order where syncs are not kept, and the end of one of its logs is lost: the word of the close is all that
/// says so, for `confirmed` is an older one. The length that the lost file has now, too.
fn only_the_close_knows(of_facts: bool, index: bool) -> (ceg_store::sim::Disk, Settings) {
    let set = Settings { flush_every: 1000, ..settings() };
    let files = SimFiles::new();
    let poor = Keeps(files.clone(), false);
    let (s, _) =
        ceg_store::store::Store::open(std::sync::Arc::new(poor.clone()), || set.open_index(poor), ByBytes(1), set)
            .unwrap();
    let mut older = None;
    for n in 0..8 {
        let b = row(n);
        s.put(&[Put { statement: id(n), row: id(9000 + n), first_held: 1, bytes: &b }]).unwrap();
        s.change(&[Change { space: 1, key: &[n as u8], value: Some(&[n as u8; 300]) }]).unwrap();
        if n == 4 {
            older = Some(files.disk().0["confirmed"].clone());
        }
    }
    s.set_proof(1, 1, b"proof").unwrap();
    s.close().unwrap();
    let mut disk = files.disk();
    assert!(!disk.0["closed"].is_empty());
    disk.0.insert("confirmed".into(), older.unwrap());
    let last = disk.0.keys().rfind(|n| n.starts_with(if of_facts { "own-0" } else { "log-0" })).unwrap().clone();
    let log = std::sync::Arc::make_mut(disk.0.get_mut(&last).unwrap());
    log.truncate(log.len() - 500);
    if !index {
        disk.0.remove("index");
    }
    (disk, set)
}

type OnKeeps = ceg_store::store::Store<Keeps, ceg_store::index::RedbIndex<Keeps>, ByBytes>;

fn open_where(files: &SimFiles, keeps_syncs: bool, set: Settings) -> Result<(OnKeeps, Opening)> {
    let files = Keeps(files.clone(), keeps_syncs);
    ceg_store::store::Store::open(std::sync::Arc::new(files.clone()), || set.open_index(files), ByBytes(1), set)
}

/// Any error of an open that looks after the word of a close leaves that word and the index as they are: no room, not even in the reserve; a
/// write and a sync that fail, at every place. The open after that tells the loss and counts it.
#[test]
fn an_error_leaves_the_word_of_a_close() {
    for (of_facts, index) in [(false, true), (true, true), (false, false), (true, false)] {
        let (mut disk, set) = only_the_close_knows(of_facts, index);
        let told = |o: &Opening| {
            let mut all: Vec<_> = o.damage.iter().map(|d| format!("{d:?}")).collect();
            all.sort();
            (all, o.counts, o.cut)
        };
        let whole = SimFiles::from_disk(disk.clone(), false);
        let right = told(&open_where(&whole, false, set).unwrap().1);
        let operations = whole.operations();
        assert!(right.0.iter().any(|d| d.contains("End")), "{right:?}");
        // of each fault, and for want of room
        let mut failed = [0; 4];
        let mut ask = |of: usize, disk: &ceg_store::sim::Disk, break_it: &dyn Fn(&SimFiles), what: String| {
            let files = SimFiles::from_disk(disk.clone(), false);
            break_it(&files);
            let first = open_where(&files, false, set).map(|(_, o)| told(&o));
            files.heal();
            failed[of] += u32::from(first.is_err());
            let then = told(&open_where(&files, false, set).unwrap().1);
            assert_eq!(then, right, "facts {of_facts}, index {index}, {what}: first {first:?}");
        };
        for at in 0..operations {
            for (of, fault) in [Fault::Full, Fault::Sync, Fault::ShortWrite].into_iter().enumerate() {
                ask(of, &disk, &|f| f.fail_at(at, fault), format!("{fault:?} at {at}"));
            }
        }
        disk.0.get_mut("reserve").map(std::sync::Arc::make_mut).unwrap().clear();
        for free in [0, 1, 40, 200, 700] {
            ask(3, &disk, &|f| f.set_free(Some(free)), format!("{free} bytes free and no reserve"));
        }
        println!("facts {of_facts}, index {index}: {failed:?} opens failed: a write for want of room, a sync, a short write, no room");
        assert!(failed[..3].iter().all(|n| *n > 10) && failed[3] == 5, "{failed:?}");
    }
}

/// A folder that comes from a volume without syncs to one that keeps them: the word of its close is there and is asked all the same.
#[test]
fn the_word_of_a_close_is_asked_on_any_volume() {
    for (of_facts, index) in [(false, true), (true, true), (false, false), (true, false)] {
        let (disk, set) = only_the_close_knows(of_facts, index);
        let mut told = vec![];
        for keeps_syncs in [false, true] {
            let files = SimFiles::from_disk(disk.clone(), false);
            let (s, opening) = open_where(&files, keeps_syncs, set).unwrap();
            assert!(
                opening.damage.iter().any(|d| d.kind == log::Harm::End),
                "{of_facts} {index} {keeps_syncs}: {opening:?}"
            );
            told.push((opening.damage, opening.counts, opening.facts_lost, opening.statements_lost));
            drop(s);
            assert!(!files.disk().0.contains_key("closed"), "it counts once");
        }
        assert_eq!(told[0], told[1], "{of_facts} {index}");
    }
}

/// One failing sync in an open after a close in order, where nothing is lost: the index stays, with its proofs, as long as the word of that
/// close is there. Part C asks the same with failing reads and writes.
#[test]
fn a_failing_sync_does_not_cost_a_sound_index() {
    let (_, set) = only_the_close_knows(false, true);
    let files = SimFiles::new();
    let (s, _) = open_where(&files, false, set).unwrap();
    for n in 0..8 {
        let b = row(n);
        s.put(&[Put { statement: id(n), row: id(9000 + n), first_held: 1, bytes: &b }]).unwrap();
    }
    s.set_proof(1, 1, b"proof").unwrap();
    s.close().unwrap();
    let disk = files.disk();
    let whole = SimFiles::from_disk(disk.clone(), false);
    drop(open_where(&whole, false, set).unwrap());
    let (mut failed, mut word_is_there) = (0, 0);
    for at in 0..whole.operations() {
        let files = SimFiles::from_disk(disk.clone(), false);
        files.fail_at(at, Fault::Sync);
        failed += u32::from(open_where(&files, false, set).is_err());
        files.heal();
        let word = files.disk().0.get("closed").is_some_and(|b| !b.is_empty());
        word_is_there += u32::from(word);
        let (s, opening) = open_where(&files, false, set).unwrap();
        assert!(opening.damage.is_empty() && opening.counts == Default::default(), "{at}: {opening:?}");
        // once the word has gone the index is not trusted: an open that failed behind that costs it
        assert!(!word || !opening.index_made_again, "{at}: a sound index was deleted");
        if !opening.index_made_again {
            assert_eq!(s.proof(1).unwrap().unwrap().1, b"proof", "{at}");
        }
    }
    println!("{failed} opens failed, {word_is_there} with the word still there");
    assert!(failed > 5 && word_is_there > 3, "{failed}, {word_is_there}");
}

/// A disk of a host that promises nothing of its syncs, where one thing that is asked fails: to open a file, its size, a read of it, a list of names. The one with this number.
#[derive(Clone)]
struct Unread {
    files: SimFiles,
    fails: u64,
    /// How many so far, and the file of the one that failed.
    seen: std::sync::Arc<std::sync::Mutex<(u64, Option<String>)>>,
}
struct UnreadFile(<SimFiles as Files>::File, String, Unread);

impl Unread {
    /// One more is asked, of this file.
    fn asked(&self, of: &str) -> Result<()> {
        let mut seen = self.seen.lock().unwrap();
        seen.0 += 1;
        if seen.0 == self.fails {
            seen.1 = Some(of.into());
            return Err(Error::Io(std::io::Error::other("it cannot be read")));
        }
        Ok(())
    }
}

impl Files for Unread {
    type File = UnreadFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<UnreadFile>> {
        // told apart: what cannot be opened to write in it is not taken for a file that is not there
        if create {
            self.asked(&format!("{name}, to write"))?;
        } else {
            self.asked(name)?;
        }
        Ok(self.files.open(name, create)?.map(|f| UnreadFile(f, name.into(), self.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.files.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.asked("a list")?;
        self.files.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.files.free_space()
    }
    fn durability(&self) -> ceg_store::files::Durability {
        ceg_store::files::Durability::BestEffort
    }
}

impl ceg_store::files::File for UnreadFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.2.asked(&self.1)?;
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.2.asked(&self.1)?;
        self.0.size()
    }
}

/// Each time an open opens a file, asks its size or reads it, that fails once: of the word of a close, of the note of what was found, of the notes of losses, of the logs and of the index.
/// None is taken for "there is nothing": the open ends with the error or tells all of it, and the next one tells the same.
#[test]
fn a_read_that_fails_is_not_taken_for_nothing() {
    let told = |o: &Opening| {
        let mut all: Vec<_> = o.damage.iter().map(|d| format!("{d:?}")).collect();
        all.sort();
        (all, o.counts, o.cut, o.facts_lost, o.statements_lost)
    };
    let mut hit = std::collections::BTreeMap::<String, (u32, u32)>::new();
    for of_facts in [false, true] {
        let (closed, set) = only_the_close_knows(of_facts, true);
        // the same after an open that was killed when all notes were written
        let files = SimFiles::from_disk(closed.clone(), true);
        drop(open_where(&files, false, set).unwrap());
        let of = if of_facts { "facts-lost" } else { "statements-lost" };
        let record = files.record();
        let noted = (0..record.len()).map(|at| record.killed(at).disk()).find(|d| {
            let there = |n: &str| d.0.get(n).is_some_and(|b| !b.is_empty());
            there("not-told") && there(of) && !there("closed")
        });
        // names that only the index had, and it is gone
        let mut named = closed.clone();
        named
            .0
            .insert("facts-indexed".into(), [&b"records are lost; where:"[..], &77u64.to_le_bytes()].concat().into());
        named.0.remove("index");
        for disk in [closed, noted.unwrap(), named] {
            let open = |files: &SimFiles, fails: u64| {
                let files = Unread { files: files.clone(), fails, seen: Default::default() };
                let index = || set.open_index(files.clone());
                let opened = ceg_store::store::Store::open(std::sync::Arc::new(files.clone()), index, ByBytes(1), set);
                let opened = opened.map(|(_, o)| told(&o));
                let seen = files.seen.lock().unwrap().clone();
                (opened, seen)
            };
            let (right, (reads, _)) = open(&SimFiles::from_disk(disk.clone(), false), 0);
            let right = right.unwrap();
            assert!(!right.0.is_empty(), "{right:?}");
            for fails in 1..=reads {
                let files = SimFiles::from_disk(disk.clone(), false);
                let (first, (_, name)) = open(&files, fails);
                let Some(name) = name else { continue };
                let name =
                    if name.starts_with("log-0") || name.starts_with("own-0") { name[..4].to_owned() } else { name };
                let all = hit.entry(name.clone()).or_default();
                (all.0, all.1) = (all.0 + 1, all.1 + u32::from(first.is_err()));
                let what = format!("facts {of_facts}, read {fails} of {reads}, of {name}");
                if let Ok(first) = &first {
                    assert_eq!(*first, right, "{what}: the open itself");
                }
                assert_eq!(open(&files, 0).0.unwrap(), right, "{what}: the next one, after {first:?}");
            }
        }
    }
    println!("reads that failed, and how often the open then did: {hit:?}");
    for name in ["closed", "not-told", "facts-lost", "facts-indexed", "statements-lost"] {
        let of = hit.get(name).copied().unwrap_or_default();
        assert!(of.0 > 0 && of.0 == of.1, "{name}: {of:?}");
    }
    assert!(hit.values().map(|h| h.0).sum::<u32>() > 200, "{hit:?}");
}

/// A host goes by the number of losses: a higher one than it saw means that more was lost. So the number must not rise by itself. The end of a log is lost, only the
/// word of the close knows it, and an open was killed at any place, met an error, or had so little room that a part of a header got into the file: then the
/// end is at another place than before. The first open that succeeds says the number that an undisturbed one says, and those after it the same: closed or not, with
/// the index and without.
#[test]
fn the_number_of_losses_does_not_rise_by_itself() {
    for (of_facts, index) in [(true, true), (false, true), (true, false)] {
        let (disk, set) = only_the_close_knows(of_facts, index);
        let whole = SimFiles::from_disk(disk.clone(), true);
        let right = open_where(&whole, false, set).unwrap().1.counts;
        let right = (right.facts, right.statements);
        let (record, operations) = (whole.record(), whole.operations());
        let mut stopped: Vec<_> = (0..=record.len()).step_by(3).map(|n| record.killed(n).disk()).collect();
        for n in (0..operations * 3).step_by(7) {
            let files = SimFiles::from_disk(disk.clone(), false);
            files.fail_at(n / 3, [Fault::Full, Fault::Sync, Fault::ShortWrite][n as usize % 3]);
            _ = open_where(&files, false, set).map(drop);
            files.heal();
            stopped.push(files.disk());
        }
        let mut bare = disk.clone();
        std::sync::Arc::make_mut(bare.0.get_mut("reserve").unwrap()).clear();
        for free in (0..400).step_by(9) {
            let files = SimFiles::from_disk(bare.clone(), false);
            files.set_free(Some(free));
            _ = open_where(&files, false, set).map(drop);
            stopped.push(files.disk());
        }
        let mut firsts = std::collections::BTreeMap::new();
        for (n, disk) in stopped.iter().enumerate() {
            for (close, keeps_syncs, no_index) in [(false, true, true), (true, false, true), (true, true, false)] {
                let files = SimFiles::from_disk(disk.clone(), false);
                let mut first = None;
                for time in 0..4 {
                    let (s, opening) = open_where(&files, keeps_syncs, set).unwrap();
                    let now = (opening.counts.facts, opening.counts.statements);
                    let first = *first.get_or_insert(now);
                    assert!(
                        now <= first,
                        "stop {n}, open {time}, {close} {keeps_syncs} {no_index}: {first:?} and then {opening:?}"
                    );
                    if time == 0 {
                        *firsts.entry(now).or_insert(0) += 1;
                    }
                    if close {
                        s.change(&[Change { space: 1, key: &[77], value: Some(&[1; 9]) }]).unwrap();
                        s.close().unwrap();
                    }
                    if no_index {
                        _ = files.delete("index");
                    }
                }
            }
        }
        println!("facts {of_facts}, index {index}: {} stops, first numbers {firsts:?}", stopped.len());
        assert!(
            stopped.len() > 80 && right.0 + right.1 > 0 && firsts.keys().all(|n| *n == right),
            "{firsts:?}, and not {right:?}"
        );
    }
}
