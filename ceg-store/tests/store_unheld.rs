//! What no test held: found when all plants of `store_breakages.py` ran again after an open began to write down what it finds. Each was seen to fail
//! with the plant that it names.
#![cfg(feature = "redb")]
use ceg_store::{
    files::{File, Files},
    log::Change,
    sim::SimFiles,
    store::Settings,
    types::Put,
    Error,
};
use std::sync::Arc;

mod store_common;
use store_common::*;

fn put(s: &Sim, rows: std::ops::Range<u64>, names: u8) {
    let named: Vec<u8> = (0..names).collect();
    for n in rows {
        let b = statement(&named, &[2], 1, 1, &n.to_le_bytes());
        s.put(&[Put { statement: id(n), row: id(9000 + n), first_held: 1, bytes: &b }]).unwrap();
    }
}

/// Somebody empties the index of a store that is open and keeps none of it in memory: the next read finds it broken, and what it took is not free
/// for the one that is made then.
fn breaks(files: &SimFiles) {
    files.open("index", false).unwrap().unwrap().truncate(0).unwrap();
    files.set_free(Some(0));
}

/// The index of an open store breaks on a full disk, and room comes little by little: ten times too little for it. Each refusal is "the disk is full" and
/// not "there is no index": what failed for want of room does not count as a making that failed, of which there are two. With room it is back.
///
/// Plant "a full disk uses up the tries".
#[test]
fn room_that_comes_slowly_does_not_use_up_the_tries() {
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, Settings { index_cache: Some(0), ..settings() }).unwrap();
    put(&s, 0..3000, 4);
    s.flush().unwrap();
    breaks(&files);
    let (mut free, mut refused) = (0, 0);
    loop {
        match s.feed(0, 9999) {
            Ok(all) => break assert_eq!(all.len(), 3000),
            Err(Error::Full) => refused += 1,
            Err(e) => panic!("with {free} bytes free, after {refused} refusals: {e}"),
        }
        assert!(s.trouble().room_at_least > free, "{:?} with {free}", s.trouble());
        // more than the store waits for before it tries again
        free += 100_000;
        files.set_free(Some(free));
    }
    let tried = s.index_news().len();
    println!("{refused} refusals, {tried} makings");
    assert!(refused > 5 && tried > 5, "{refused}, {tried}");
    assert_eq!((s.trouble().no_index, s.is_stopped()), (None, false));
}

/// The index of an open store breaks on a full disk when it is much smaller than what the log asks for, and the host frees what it is told. Each time it is told
/// more than what was free and did not do, so that it comes to an end.
///
/// Plant "so does a store that is open".
#[test]
fn an_open_store_asks_for_more_than_what_did_not_do() {
    let mut most = 0;
    for (rows, names) in [(1000, 0), (1000, 8), (1000, 16), (3000, 16)] {
        let files = SimFiles::new();
        let set = Settings { index_cache: Some(0), flush_every: 1_000_000, ..settings() };
        let (s, _) = open_as(&files, 1, set).unwrap();
        put(&s, 0..10, names);
        s.flush().unwrap();
        put(&s, 10..rows, names);
        breaks(&files);
        let (mut free, mut rounds) = (0, 0);
        while let Err(e) = s.feed(0, 9999) {
            let asked = s.trouble().room_at_least;
            rounds += 1;
            assert!(
                matches!(e, Error::Full) && asked > free && rounds <= 5,
                "{rows} rows of {names} names, {rounds}: {e}, {asked} asked after {free}"
            );
            free = asked;
            files.set_free(Some(free));
        }
        println!("{rows} rows of {names} names: {rounds} rounds, {free} bytes");
        most = most.max(rounds);
        assert_eq!(s.feed(0, 9999).unwrap().len() as u64, rows);
    }
    assert!(most > 2, "{most}");
}

/// One segment of the facts is gone, with more names than the note has room for, and only the old index has them. An open that is killed while it makes the index again leaves the
/// note without some, and nothing else is lost: so the next open can only say that facts are lost if the note says that it has not all names.
///
/// Plant "that not all names had room is not said".
#[test]
fn a_note_without_room_for_all_names_says_so() {
    let set = || {
        let mut set = settings();
        set.log.facts = 200 << 10;
        set
    };
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, set()).unwrap();
    let keys: Vec<Vec<u8>> = (0..600u16).map(|n| [&n.to_be_bytes()[..], &[7; 100]].concat()).collect();
    let change = |keys: &[Vec<u8>], value: &[u8]| {
        for part in keys.chunks(50) {
            let all: Vec<_> = part.iter().map(|k| Change { space: 1, key: k, value: Some(value) }).collect();
            s.change(&all).unwrap();
        }
    };
    let segments = || files.disk().0.keys().filter(|n| n.starts_with("own-0")).cloned().collect::<Vec<_>>();
    // the first segment has something else, the second the keys, the third what comes after
    let mut n = 0u16;
    let mut fill = |until: usize| {
        while segments().len() < until {
            n += 1;
            change(&[[&b"other"[..], &n.to_be_bytes()].concat()], &[1; 3000]);
        }
    };
    fill(2);
    change(&keys, b"value");
    assert_eq!(segments().len(), 2);
    fill(3);
    s.close().unwrap();
    let mut disk = files.disk();
    let gone = segments()[1].clone();
    disk.0.remove(&gone).unwrap();
    let files = SimFiles::from_disk(disk, true);
    let (s, opening) = open_as(&files, 2, set()).unwrap();
    let named = |s: &Sim| keys.iter().filter(|k| matches!(s.fact(1, k), Err(Error::Damaged { .. }))).count();
    assert!(named(&s) == keys.len() && !opening.facts_lost, "all of it has a name: {}, {opening:?}", named(&s));
    let record = files.record();
    std::mem::forget(s);
    let (mut fewer, mut silent) = (0, 0);
    for at in 0..=record.len() {
        let (s, opening) = open_as(&record.killed(at), 2, set()).unwrap();
        let there = named(&s);
        fewer += u32::from(there < keys.len());
        silent += u32::from(there < keys.len() && !opening.facts_lost);
    }
    println!("{} operations, {fewer} times not all names were there, {silent} times without a word", record.len());
    assert_eq!(silent, 0);
    assert!(fewer > 10, "{fewer}");
}

/// A store without its index and on a disk without room, once with what is kept for erasures and once without. The log takes that first, so the open that has none of it
/// names just so many bytes more: a host that frees what it is told is not told the same again for that.
///
/// Plant "the bytes for the reserve are not named".
#[test]
fn the_bytes_that_are_kept_for_erasures_are_named_too() {
    for rows in [10, 300, 2000] {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        put(&s, 0..rows, 2);
        s.close().unwrap();
        let named = |reserve: usize| {
            let mut disk = files.disk();
            disk.0.remove("index");
            let all = disk.0["reserve"].clone();
            disk.0.insert("reserve".into(), all[..reserve].to_vec().into());
            let files = SimFiles::from_disk(disk, false);
            files.set_free(Some(0));
            match open(&files).map(drop) {
                Err(Error::NoRoomForIndex { at_least }) => at_least,
                other => panic!("{rows} rows: {other:?}"),
            }
        };
        let whole = files.disk().0["reserve"].len();
        assert_eq!(whole as u64, ceg_store::log::RESERVE_WHOLE);
        let least = named(whole);
        for reserve in [0, whole / 4, whole / 2] {
            assert_eq!(named(reserve), least + (whole - reserve) as u64, "{rows} rows, {reserve} of {whole} there");
        }
    }
}

/// Both copies of the header of a segment of statements are damaged, and the end that it spoke of is missing: of the segment before it, or of its own if it was
/// tidied. What is left ends with a whole commit, so nothing else can tell it. The open says that statements are lost.
///
/// Plant "a damaged header hides nothing".
#[test]
fn a_header_that_is_damaged_hides_an_end() {
    let mut met = 0;
    for tidied in [false, true] {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        put(&s, 0..300, 2);
        if tidied {
            (0..300).step_by(3).for_each(|n| _ = s.erase_voice(&id(n)).unwrap());
            (1..s.segments()).for_each(|n| _ = s.tidy(n).unwrap());
        }
        let at: Vec<_> = s.feed(0, 9999).unwrap().iter().map(|h| (h.at.segment, h.at.offset)).collect();
        s.close().unwrap();
        let mut disk = files.disk();
        disk.0.remove("index");
        let names: Vec<_> = disk.0.keys().filter(|n| n.starts_with("log-0")).cloned().collect();
        let of = |n: u32| names.iter().find(|name| name.starts_with(&format!("log-{n:08}"))).unwrap().clone();
        // the last ten statements of segment 2 go with their commits
        let cut = at.iter().filter(|(n, _)| *n == 2).rev().nth(9).unwrap().1 as usize;
        Arc::make_mut(disk.0.get_mut(&of(2)).unwrap()).truncate(cut);
        // that end alone is told of by the header
        let (_, whole) = open(&SimFiles::from_disk(disk.clone(), false)).unwrap();
        assert!(whole.statements_lost, "tidied {tidied}: {whole:?}");
        Arc::make_mut(disk.0.get_mut(&of(if tidied { 2 } else { 3 })).unwrap())[..1024].fill(0);
        let (s, opening) = open(&SimFiles::from_disk(disk, false)).unwrap();
        let there = s.feed(0, 9999).unwrap().len();
        println!("tidied {tidied}: {there} of 300 are there; {:?}", opening.damage);
        assert!(
            there < 300 && opening.statements_lost && opening.counts.statements > 0,
            "tidied {tidied}: {opening:?}"
        );
        met += 1;
    }
    assert_eq!(met, 2);
}

/// Facts and statements, closed in order.
fn closed() -> SimFiles {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    for n in 0..60u8 {
        s.change(&[Change { space: 1, key: &[n], value: Some(&[n; 150]) }]).unwrap();
    }
    put(&s, 0..60, 2);
    s.close().unwrap();
    files
}

/// The first file of the facts is gone, and the note that says where they begin. An open wrote down what it found and was killed before it had written that the
/// index alone has the names. Now the disk is full: there is what is kept for erasures, and the store opens.
///
/// Plant "nor what is lost and about to be written over".
#[test]
fn a_note_that_is_still_to_be_written_finds_room_after_a_kill() {
    let mut disk = closed().disk();
    disk.0.retain(|n, _| !n.starts_with("own-00000001") && n != "own-first");
    let files = SimFiles::from_disk(disk, true);
    drop(open(&files).unwrap());
    let (record, mut between) = (files.record(), 0);
    for at in 0..=record.len() {
        let files = SimFiles::from_disk(record.killed(at).disk(), false);
        let there = |n: &str| files.disk().0.contains_key(n);
        between += usize::from(there("not-told") && !there("facts-indexed"));
        files.set_free(Some(0));
        let (s, opening) = open(&files).unwrap_or_else(|e| panic!("killed at {at}, and no room: {e}"));
        assert!(matches!(s.fact(1, &[0]), Err(Error::Damaged { .. })), "killed at {at}: {opening:?}");
    }
    println!("{between} of {} between the two notes", record.len() + 1);
    assert!(between > 0);
}

/// The last statement is gone with its whole commit, and `confirmed`, which knew it, is damaged. The open writes `confirmed` anew, so nothing in the log says
/// afterwards that something may be lost: `statements-lost` has to be written before that. Killed at each operation, and opened twice more.
///
/// Plant "nor said by the log's own word".
#[test]
fn what_only_a_damaged_word_can_say_is_written_before_it_is_mended() {
    let files = closed();
    let (s, _) = open(&files).unwrap();
    let at = s.newest().unwrap().unwrap().at;
    s.close().unwrap();
    let mut disk = files.disk();
    disk.0.remove("index");
    let last = disk.0.keys().rfind(|n| n.starts_with(&format!("log-{:08}", at.segment))).unwrap().clone();
    Arc::make_mut(disk.0.get_mut(&last).unwrap()).truncate(at.offset as usize);
    Arc::make_mut(disk.0.get_mut("confirmed").unwrap()).fill(0);
    let files = SimFiles::from_disk(disk, true);
    drop(open(&files).unwrap());
    let record = files.record();
    for at in 0..=record.len() {
        let files = SimFiles::from_disk(record.killed(at).disk(), false);
        for time in 1..3 {
            let (s, opening) = open(&files).unwrap();
            assert_eq!(s.feed(0, 9999).unwrap().len(), 59);
            assert!(
                opening.statements_lost && opening.counts.statements > 0,
                "killed at {at}, open {time}: {opening:?}"
            );
            s.close().unwrap();
        }
    }
    println!("{} kills", record.len());
    assert!(record.len() > 20);
}
