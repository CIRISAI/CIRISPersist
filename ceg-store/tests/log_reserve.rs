//! The file `reserve`: erasing on a disk without a free byte.
mod log_common;
use ceg_store::{
    log::{Change, Damage, Log, Settings, PIECES, RESERVE_WHOLE},
    sim::{Disk, Fault as SimFault, SimFiles},
    types::Put,
    Error,
};
use log_common::*;
use std::collections::BTreeMap;

const WHOLE: u64 = RESERVE_WHOLE;

/// 1,000 rows of two voices, 1,000 facts and small pieces, and their index; then not a byte is free.
fn full() -> (SimFiles, Log<SimFiles>, Model) {
    let files = SimFiles::from_disk(Default::default(), false);
    let ((mut log, mut m), _) = open(&files, Default::default(), Model::default()).unwrap();
    for i in 0..1000u32 {
        let puts =
            [1, 2].map(|voice| Put { statement: name(i, voice), row: name(i, 0), first_held: 1, bytes: b"\0\0\0TEXT" });
        m.add(&log.put(&puts, &TestRule).unwrap());
        m.add(
            &log.change(&[Change { space: 1, key: &name(i, 3), value: Some(b"a value") }], &|_, _| Ok(None)).unwrap(),
        );
    }
    for i in 0..100 {
        m.add(&log.put_whole(&name(i, 4), 9, &mut &b"the piece"[..], &|s, k| m.fact(s, k)).unwrap());
    }
    assert_eq!(log.reserve(), WHOLE);
    files.set_free(Some(0));
    (files, log, m)
}

fn name(i: u32, of: u8) -> [u8; 32] {
    let mut b = [of; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    b
}

const KINDS: [&str; 4] = ["a row", "a voice", "a fact", "a small piece"];

/// Erase the `i`th of a kind.
fn erase(log: &mut Log<SimFiles>, m: &Model, kind: usize, i: u32) -> Result<ceg_store::index::Commit, Error> {
    match KINDS[kind] {
        "a row" => log.erase(&name(i, 0), &m.voices(&name(i, 0)), &TestRule),
        "a voice" => {
            let (number, e) = m.rows.iter().find(|r| r.1.statement == name(i, 1)).unwrap();
            log.erase_voice(&e.row, *number, e.at, &TestRule)
        }
        "a fact" => log.change(&[Change { space: 1, key: &name(i, 3), value: None }], &|s, k| m.fact(s, k)),
        _ => log.remove_piece(&name(i, 4), &|s, k| m.fact(s, k)),
    }
}

/// What a full disk does not take, and it leaves the reserve as it is.
fn a_put_is_refused((log, m): &mut Store<SimFiles>, what: &str) {
    let had = log.reserve();
    let put = Put { statement: [9; 32], row: [9; 32], first_held: 1, bytes: &[0; 300] };
    let fact = Change { space: 1, key: b"new", value: Some(&[1; 300]) };
    let gone = Change { space: 1, key: &name(999, 3), value: None };
    assert!(matches!(log.put(&[put], &TestRule), Err(Error::Full)), "{what}");
    assert!(matches!(log.change(&[fact], &|s, k| m.fact(s, k)), Err(Error::Full)), "{what}");
    assert!(matches!(log.change(&[gone, fact], &|s, k| m.fact(s, k)), Err(Error::Full)), "{what}");
    assert!(matches!(log.put_piece(&[8; 32], 9, &mut &[8; 9][..], &|s, k| m.fact(s, k)), Err(Error::Full)), "{what}");
    assert!(!log.is_stopped() && log.reserve() == had, "{what}: a put has used the reserve");
}

/// Without a free byte each kind of erasure is taken, and a put is refused and leaves the reserve as it is. When the reserve is
/// used up an erasure is refused whole. With room again it is filled, and the same log goes on.
#[test]
fn erasing_on_a_disk_without_a_free_byte() {
    for (kind, what) in KINDS.iter().enumerate() {
        let (files, log, m) = full();
        let mut s = (log, m);
        a_put_is_refused(&mut s, what);
        let (mut erased, mut left) = (0, vec![WHOLE]);
        while erased < 100 || kind < 3 {
            match erase(&mut s.0, &s.1, kind, erased) {
                Ok(c) => s.1.add(&c),
                Err(Error::Full) => break,
                Err(e) => panic!("{what}, the {erased}th: {e}"),
            }
            erased += 1;
            if left.last() != Some(&s.0.reserve()) {
                left.push(s.0.reserve());
            }
        }
        println!("{what}: {erased} erased, then the reserve has {}", s.0.reserve());
        // each has given back what it did not need: no more is gone than a record, and at times the header of a segment
        assert!(left.windows(2).all(|w| w[0] - w[1] < 1500), "{left:?}");
        if kind < 3 {
            // the last part of it was given up, and one more does not fit
            assert!((200..700).contains(&erased) && s.0.reserve() < 8192, "{what}: {erased}");
            let before = content(&s).unwrap();
            for _ in 0..2 {
                assert!(matches!(erase(&mut s.0, &s.1, kind, erased), Err(Error::Full)));
            }
            assert!(!s.0.is_stopped());
            assert!(content(&s).unwrap() == before, "{what}");
        }
        files.set_free(Some(0));
        a_put_is_refused(&mut s, what);
        same(&made_again(&s.0).unwrap(), &s.1);
        // there is no room to fill it, and that is no error
        s.0.note_the_end().unwrap();
        assert!(s.0.reserve() < WHOLE);
        let had = s.0.reserve();
        assert_eq!(files.disk().0["reserve"].len() as u64, had);
        // the next open says as much; that of `log_common` wants room for the names of pieces that are gone
        if kind < 3 {
            s = open(&files, Default::default(), s.1).unwrap().0;
            assert_eq!(s.0.reserve(), had);
        }
        files.set_free(None);
        s.0.note_the_end().unwrap();
        assert_eq!((s.0.reserve(), files.disk().0["reserve"].len() as u64), (WHOLE, WHOLE));
        let c = erase(&mut s.0, &s.1, kind, 99.min(erased)).or_else(|_| erase(&mut s.0, &s.1, kind, erased + 1));
        assert!(c.is_ok() || kind == 3, "{what}");
    }
}

/// An erasure that needs more than the reserve has does not take it.
#[test]
fn a_reserve_that_is_too_small_is_kept() {
    let (files, mut log, m) = full();
    let keys: Vec<_> = (0..1000).map(|i| name(i, 3)).collect();
    let all: Vec<_> = keys.iter().map(|k| Change { space: 1, key: k, value: None }).collect();
    let done = log.change(&all, &|s, k| m.fact(s, k)).map(drop);
    assert!(matches!(done, Err(Error::Full)), "{done:?}");
    assert_eq!((log.reserve(), log.is_stopped()), (WHOLE, false));
    // and some hundreds in one commit take several parts of it
    // also so many that what is left meanwhile is less than all of it needs
    log.change(&all[..550], &|s, k| m.fact(s, k)).unwrap();
    assert!(log.reserve() < WHOLE / 3, "{}", log.reserve());
    assert_eq!(files.disk().0["reserve"].len() as u64, log.reserve());
}

/// Its bytes take room on a file system that keeps none for zeros, or for blocks that are alike.
#[test]
fn it_is_not_empty_to_a_file_system() {
    let (files, ..) = full();
    let bytes = &files.disk().0["reserve"];
    assert_eq!(bytes.len() as u64, WHOLE);
    let blocks: std::collections::BTreeSet<_> = bytes.chunks(4096).collect();
    assert_eq!(blocks.len(), 16);
    assert!(blocks.iter().all(|b| b.iter().filter(|x| **x == 0).count() < 60));
}

/// The power goes at each step of an erasure that takes from the reserve, and of filling it. Whatever is left of that file, the
/// store opens without a word, the erasure is done whole or not at all, and the reserve is whole again where there is room.
#[test]
fn a_power_cut_at_each_step_of_it() {
    let (mut disks, mut sizes) = (0, std::collections::BTreeSet::new());
    for (kind, what) in KINDS.iter().enumerate() {
        let files = SimFiles::new();
        let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
        for voice in [1, 2] {
            let text = text(&mut Rng(voice), 700);
            let put = Put {
                statement: name(0, voice as u8),
                row: name(0, 0),
                first_held: 1,
                bytes: &[&[0, 0, 0], &text[..]].concat(),
            };
            m.add(&log.put(&[put], &TestRule).unwrap());
        }
        m.add(
            &log.change(&[Change { space: 1, key: &name(0, 3), value: Some(b"a value") }], &|_, _| Ok(None)).unwrap(),
        );
        m.add(&log.put_whole(&name(0, 4), 9, &mut &b"the piece"[..], &|s, k| m.fact(s, k)).unwrap());
        let mut s = (log, m.clone());
        let before = content(&s).unwrap();
        files.set_free(Some(0));
        let from = files.record().len();
        let c = erase(&mut s.0, &s.1, kind, 0).unwrap();
        s.1.add(&c);
        // it was cut, and what was not needed is there again
        assert!((WHOLE - 1500..WHOLE).contains(&s.0.reserve()), "{what}: {}", s.0.reserve());
        let done = files.record().len();
        files.set_free(None);
        s.0.note_the_end().unwrap();
        assert_eq!(s.0.reserve(), WHOLE);
        let after = content(&s).unwrap();
        let (record, mut others) = (files.record(), Others::than(files.disk()));
        for cut in from..=record.len() {
            for variant in 0..8 {
                let disk = record.disk(cut, variant, &mut ceg_store::sim::Rng(cut as u64 * 31 + variant));
                sizes.insert(disk.0["reserve"].len());
                others.see(&disk);
                let files = SimFiles::from_disk(disk, false);
                let (store, damage) = open(&files, SETTINGS, m.clone()).unwrap();
                assert_eq!(damage, [], "{what}, cut after {}", cut - from);
                let now = content(&store).unwrap();
                assert!(now == after || cut < done && now == before, "{what}, cut after {}", cut - from);
                assert_eq!(store.0.reserve(), WHOLE);
                disks += 1;
            }
        }
        assert!(others.n > 20, "{what}: {}", others.n);
    }
    println!("{disks} disks, the reserve had these sizes: {sizes:?}");
    assert!(disks > 200 && sizes.len() >= 2);
}

/// The first open of all makes it, and the power goes at each step. Then a store of an older build, without the file: it opens as
/// before and gets one. And where there is no room, or a sync of that file fails, the store opens all the same.
#[test]
fn an_open_makes_it() {
    let files = SimFiles::new();
    drop(open(&files, SETTINGS, Model::default()).unwrap());
    let record = files.record();
    for cut in 0..=record.len() {
        for variant in 0..8 {
            let disk = record.disk(cut, variant, &mut ceg_store::sim::Rng(cut as u64 * 31 + variant));
            let ((log, _), damage) = open(&SimFiles::from_disk(disk, false), SETTINGS, Model::default()).unwrap();
            assert_eq!((log.reserve(), damage), (WHOLE, vec![]), "cut after {cut}");
        }
    }
    let (files, log, m) = full();
    drop(log);
    for length in [None, Some(0), Some(5000), Some(1 << 20)] {
        let mut disk = files.disk();
        match length {
            None => _ = disk.0.remove("reserve"),
            Some(n) => _ = disk.0.insert("reserve".into(), vec![0; n].into()),
        }
        for room in [None, Some(0), Some(100)] {
            let files = SimFiles::from_disk(disk.clone(), false);
            files.set_free(room);
            let (store, damage) = open(&files, Default::default(), m.clone()).unwrap();
            assert_eq!(damage, []);
            assert!(content(&store).unwrap().facts.len() == 1000);
            let had = length.unwrap_or(0).min(WHOLE as usize) as u64;
            let wanted = room.map_or(WHOLE, |room| WHOLE.min(had + room));
            assert_eq!(store.0.reserve(), wanted, "{length:?} {room:?}");
        }
    }
    // the sync of that file alone fails
    let mut disk = files.disk();
    disk.0.remove("reserve");
    let mut opened = 0;
    for at in 0..12 {
        let files = SimFiles::from_disk(disk.clone(), false);
        files.fail_at(at, SimFault::Sync);
        if let Ok((mut store, _)) = open(&files, Default::default(), m.clone()) {
            opened += usize::from(store.0.reserve() == 0);
            store.0.note_the_end().unwrap();
            assert_eq!(store.0.reserve(), WHOLE);
        }
    }
    assert!(opened > 0, "no open met the sync of the reserve");
}

/// Part of the reserve is used, and then there is room. A put comes: the reserve is whole before its record is written. The power
/// goes at each step: any length of the reserve, and a sound log without the put or with it. If it is there, the reserve was whole.
#[test]
fn a_put_makes_it_whole_first() {
    let files = SimFiles::new();
    let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
    for i in 0..4u32 {
        let put = Put { statement: name(i, 1), row: name(i, 0), first_held: 1, bytes: b"\0\0\0TEXT" };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    files.set_free(Some(0));
    let c = log.erase(&name(0, 0), &m.voices(&name(0, 0)), &TestRule).unwrap();
    m.add(&c);
    let had = log.reserve();
    assert!((WHOLE - 1500..WHOLE).contains(&had), "it has given back what it did not need: {had}");
    let put = |log: &mut Log<SimFiles>| {
        log.put(&[Put { statement: [9; 32], row: [9; 32], first_held: 1, bytes: &[0; 30] }], &TestRule)
    };
    // enough for the put and not for the reserve
    files.set_free(Some(WHOLE - had - 1));
    assert!(matches!(put(&mut log), Err(Error::Full)));
    assert_eq!((log.is_stopped(), log.reserve()), (false, WHOLE - 1), "what fits is kept");
    // as if a file of 3 MB was removed
    files.set_free(Some(3 << 20));
    let before = content(&(log, m.clone())).unwrap();
    let ((mut log, mut m), from) = {
        // the open would fill it: so there is no room for that yet
        files.set_free(Some(0));
        let s = open(&files, SETTINGS, m).unwrap().0;
        files.set_free(Some(3 << 20));
        (s, files.record().len())
    };
    let was = m.clone();
    m.add(&put(&mut log).unwrap());
    assert_eq!(log.reserve(), WHOLE);
    let after = content(&(log, m)).unwrap();
    let (record, mut lengths) = (files.record(), std::collections::BTreeSet::new());
    let (mut without, mut with) = (0, 0);
    for cut in from..=record.len() {
        for variant in 0..12 {
            let disk = record.disk(cut, variant, &mut ceg_store::sim::Rng(cut as u64 * 31 + variant));
            let length = disk.0["reserve"].len() as u64;
            lengths.insert(length);
            let (store, damage) = open(&SimFiles::from_disk(disk, false), SETTINGS, was.clone()).unwrap();
            assert_eq!(damage, []);
            let now = content(&store).unwrap();
            assert!(now == before || now == after, "cut after {}", cut - from);
            assert!(now == before || length == WHOLE, "the put is there and the reserve was not whole");
            *(if now == before { &mut without } else { &mut with }) += 1;
        }
    }
    println!("{without} disks without the put, {with} with it, lengths {lengths:?}");
    assert!(without > 10 && with > 5);
}

/// What gives room back makes the reserve whole at the end of the same call: both tidyings, and a piece that is removed. And a tidying
/// that is refused leaves the reserve at its length.
#[test]
fn what_gives_room_back_makes_it_whole() {
    for what in ["tidy", "tidy facts", "remove a piece"] {
        let files = SimFiles::new();
        let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
        let big = vec![7; 1200];
        for i in 0..40u32 {
            let bytes = [&[0, 0, 0][..], &big].concat();
            let put = Put { statement: name(i, 1), row: name(i, 0), first_held: 1, bytes: &bytes };
            m.add(&log.put(&[put], &TestRule).unwrap());
            m.add(&log.change(&[Change { space: 1, key: b"k", value: Some(&big) }], &|s, k| m.fact(s, k)).unwrap());
        }
        m.add(&log.put_whole(&[5; 32], 9000, &mut &vec![3; 9000][..], &|s, k| m.fact(s, k)).unwrap());
        files.set_free(Some(0));
        for i in 0..30u32 {
            m.add(&log.erase(&name(i, 0), &m.voices(&name(i, 0)), &TestRule).unwrap());
        }
        let had = log.reserve();
        assert!(had < WHOLE - 5000 && had > WHOLE / 2, "{had}");
        match what {
            "tidy" => {
                assert!(matches!(log.tidy(1, m.covers.0), Err(Error::Full)));
                assert_eq!((log.reserve(), log.is_stopped()), (had, false));
                // room for the new file, which goes when it has taken the place of the old one
                files.set_free(Some(9000));
                m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
            }
            "tidy facts" => {
                let tidy = |log: &mut Log<SimFiles>, m: &Model| log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false);
                // the first one of all has to make the note of where the facts begin, and there is not a free byte
                assert!(!files.disk().0.contains_key("own-first"));
                match tidy(&mut log, &m) {
                    Ok(c) => c.iter().for_each(|c| m.add(c)),
                    Err(e) => panic!("{e}"),
                }
            }
            _ => m.add(&log.remove_piece(&[5; 32], &|s, k| m.fact(s, k)).unwrap()),
        }
        assert_eq!(log.reserve(), WHOLE, "{what}");
        assert_eq!(files.disk().0["reserve"].len() as u64, WHOLE, "{what}");
        same(&made_again(&log).unwrap(), &m);
    }
}

/// Pieces that were begun before the disk was full write on between erasures. They are refused while the reserve is not whole, and
/// stay as they are: as many erasures as with none, and not a byte of a piece taken. With room they go on and are finished.
#[test]
fn a_piece_that_was_begun_takes_nothing_from_erasures() {
    let count = |pieces: bool| {
        let (files, log, m) = full();
        let mut s = (log, m);
        files.set_free(None);
        let mut writers = vec![];
        for i in 0..3u8 {
            let (mut w, c) = s.0.begin(&[100 + i; 32], 30_000, &|k, key| s.1.fact(k, key)).unwrap();
            s.1.add(&c);
            w.write(&[i; 100]).unwrap();
            writers.push(w);
        }
        files.set_free(Some(0));
        let mut erased = 0;
        while let Ok(c) = erase(&mut s.0, &s.1, 0, erased) {
            s.1.add(&c);
            erased += 1;
            assert!(erased < 1000, "nothing runs out: is the disk full?");
            for (i, w) in writers.iter_mut().enumerate().filter(|_| pieces) {
                for len in [1, 60, 5000] {
                    assert!(matches!(w.write(&vec![i as u8; len]), Err(Error::Full)), "{erased} erased, {len} bytes");
                }
                assert_eq!(w.missing(), 29_900);
            }
        }
        assert!(!s.0.is_stopped());
        files.set_free(None);
        s.0.note_the_end().unwrap();
        for (i, mut w) in writers.into_iter().enumerate() {
            w.write(&vec![i as u8; 29_900]).unwrap();
            let c = s.0.finish_piece(&mut w, &|k, key| s.1.fact(k, key)).unwrap();
            s.1.add(&c);
            let at = s.1.fact(PIECES, &[100 + i as u8; 32]).unwrap().unwrap();
            assert_eq!(s.0.read_piece(at, &[100 + i as u8; 32], 0, 30_000).unwrap(), vec![i as u8; 30_000]);
        }
        erased
    };
    let (alone, beside) = (count(false), count(true));
    println!("{alone} erasures, and {beside} while pieces are written");
    assert!(alone == beside && alone > 300, "{alone} {beside}");
}

/// A store that was never tidied, with whole segments of facts that nobody needs or with none, and not a free byte.
fn never_tidied(some_can_go: bool) -> (SimFiles, Log<SimFiles>, Model) {
    let files = SimFiles::new();
    let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
    for i in 0..12u32 {
        let key = if some_can_go { name(i % 2, 3) } else { name(i, 3) };
        let value = [&b"TEXT"[..], &[i as u8; 1000]].concat();
        m.add(&log.change(&[Change { space: 1, key: &key, value: Some(&value) }], &|s, k| m.fact(s, k)).unwrap());
    }
    assert!(m.covers.1.segment > 2);
    files.set_free(Some(0));
    (files, log, m)
}

/// The reserve is spent on a tidying of facts only where whole segments go in the same call. Where none can go it is refused, and
/// the reserve is as long as it was.
#[test]
fn a_tidying_that_lets_nothing_go_takes_nothing() {
    let (files, mut log, m) = never_tidied(false);
    let before = files.disk();
    for _ in 0..2 {
        assert!(matches!(log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false), Err(Error::Full)));
    }
    assert_eq!((log.is_stopped(), log.reserve()), (false, WHOLE));
    assert!(files.disk() == before);
}

/// The first tidying of all without a free byte, and the power goes at each step: the cut of the reserve, the note, each segment that
/// goes, the filling. The log opens and is sound with all that is needed, with the index and without, on a disk that is still full. There
/// the next tidying finishes the work.
#[test]
fn a_power_cut_while_a_tidying_uses_it() {
    let (files, log, m) = never_tidied(true);
    let mut s = (log, m.clone());
    let wanted = content(&s).unwrap();
    let from = files.record().len();
    let c = s.0.tidy_facts(m.covers.1, &|k, key| m.fact(k, key), false).unwrap();
    c.iter().for_each(|c| s.1.add(c));
    assert_eq!(s.0.reserve(), WHOLE);
    assert!(content(&s).unwrap() == wanted);
    let segments =
        |disk: &ceg_store::sim::Disk| disk.0.iter().filter(|(n, f)| n.starts_with("own-0") && !f.is_empty()).count();
    let (record, mut lengths) = (files.record(), std::collections::BTreeSet::new());
    let (mut disks, mut steps) = (0, 0);
    for cut in from..=record.len() {
        for variant in 0..12 {
            let disk = record.disk(cut, variant, &mut ceg_store::sim::Rng(cut as u64 * 31 + variant));
            lengths.insert(disk.0["reserve"].len());
            for index in [m.clone(), Model::default()] {
                let files = SimFiles::from_disk(disk.clone(), false);
                files.set_free(Some(0));
                let (mut store, damage) = open(&files, SETTINGS, index).unwrap();
                assert_eq!(damage, [], "cut after {}", cut - from);
                assert!(content(&store).unwrap() == wanted, "cut after {}", cut - from);
                // what is needed is in the last segments: so in the end no more than these are left
                for _ in 0..4 {
                    let (log, m) = &mut store;
                    match log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false) {
                        Ok(c) => c.iter().for_each(|c| m.add(c)),
                        Err(e) => panic!("cut after {}, with {} left: {e}", cut - from, log.reserve()),
                    }
                    steps += 1;
                }
                assert!(segments(&files.disk()) <= 2, "cut after {}: {:?}", cut - from, files.disk().0.keys());
                assert!(content(&store).unwrap() == wanted);
                files.set_free(None);
                store.0.note_the_end().unwrap();
                assert_eq!(store.0.reserve(), WHOLE, "cut after {}", cut - from);
                same(&made_again(&store.0).unwrap(), &store.1);
                disks += 1;
            }
        }
    }
    println!("{disks} disks, {steps} tidyings, the reserve had these lengths: {lengths:?}");
    assert!(disks > 500 && lengths.len() > 1);
}

type Told = (bool, bool, u64, Vec<Damage>, Vec<Vec<Damage>>, (ceg_store::types::Position, ceg_store::types::Position));

/// What an open with so many bytes free says, before and after; whether it took from the reserve; and how many bytes are missing there
/// after it. If it took, the next open on the same disk takes nothing.
fn opened(disk: &Disk, free: Option<u64>, settings: Settings, m: &Model) -> Result<(Told, bool, u64), Error> {
    let files = SimFiles::from_disk(disk.clone(), true);
    files.set_free(free);
    let mut said = vec![];
    let (log, o) = Log::open_saying(std::sync::Arc::new(files.clone()), settings, m.covers, &TestRule, &mut |d| {
        said.push(d.to_vec());
        Ok(())
    })?;
    let touched = files.touched(0..files.operations()).iter().filter(|t| t.1 == "reserve").count();
    // one cut with its sync, and one filling with its sync
    assert!(touched <= if o.used_reserve { 4 } else { 2 }, "{touched} operations on the reserve");
    let from = if o.index_fits { m.covers } else { Default::default() };
    let damage = log.walk(from, &TestRule, &mut |_| Ok(()))?;
    let told = (o.index_fits, o.index_is_older, o.cut, damage, said, log.covers());
    let missing = WHOLE - log.reserve();
    if o.used_reserve {
        drop(log);
        let (log, again) = Log::open(std::sync::Arc::new(files), settings, told.5)?;
        assert!(!again.used_reserve && WHOLE - log.reserve() <= missing);
    }
    Ok((told, o.used_reserve, missing))
}

/// One file of the log is lost, or empty, or only its beginning is there, and there is not a free byte. The open does the same as with
/// room, and tells the same: also where it has to write a note again, begin a segment behind a lost one, or begin a lost log anew.
#[test]
fn a_lost_file_and_a_full_disk() {
    let (mut disks, mut most, mut took, mut other) = (0, 0, BTreeMap::<String, usize>::new(), vec![]);
    for seed in 0..6 {
        let files = SimFiles::new();
        let mut w = Work::new(files.clone(), SETTINGS, seed);
        while w.marks.len() < 70 {
            w.step().unwrap();
        }
        let record = files.record();
        for mark in w.marks.iter().skip(4) {
            let disk = record.disk(mark.op, 0, &mut ceg_store::sim::Rng(1));
            let ours = |n: &&String| !n.starts_with("bytes") && *n != "reserve";
            for name in disk.0.keys().filter(ours) {
                for length in
                    [None, Some(0), Some(20), Some(300), Some(1024), Some(disk.0[name].len().saturating_sub(9))]
                {
                    let mut hurt = disk.clone();
                    match length {
                        None => _ = hurt.0.remove(name),
                        Some(n) if n < disk.0[name].len() => {
                            std::sync::Arc::make_mut(hurt.0.get_mut(name).unwrap()).truncate(n);
                        }
                        _ => continue,
                    }
                    for (m, word) in [(&mark.model, false), (&Model::default(), false), (&Model::default(), true)] {
                        let settings = Settings { begin_lost_anew: word, ..SETTINGS };
                        let what = format!(
                            "seed {seed}, after {}, {name} {length:?}, index {:?}, {word}",
                            mark.what, m.covers
                        );
                        disks += 1;
                        let [full, room] =
                            [Some(0), None].map(|free| opened(&hurt, free, settings, m).map_err(|e| e.to_string()));
                        if let Ok((_, true, missing)) = full {
                            most = most.max(missing);
                            *took.entry(name.trim_end_matches(char::is_numeric).to_owned()).or_default() += 1;
                        }
                        if full.as_ref().map(|f| &f.0) != room.as_ref().map(|r| &r.0) {
                            other.push(format!("{what}:\n   full {full:?}\n   room {room:?}"));
                        }
                    }
                }
            }
        }
    }
    println!("{disks} disks; what was lost where an open took from the reserve: {took:?}");
    println!(
        "{} are not as with room; an open took {most} bytes for good at the most, and never cut the reserve twice",
        other.len()
    );
    other.iter().take(4).for_each(|o| println!("{}", &o[..o.len().min(900)]));
    assert!(other.is_empty() && disks > 10_000 && took.len() > 4 && (1..5000).contains(&most), "{most}");
}

/// There is a torn end, `confirmed` is shorter than it was, and not a free byte. Before the end is cut off the word is written in all three
/// places, and the file gets longer by that: the room is the reserve's. Without a reserve the open says "full", and nothing is cut off.
#[test]
fn the_word_before_a_cut_takes_its_room_from_the_reserve() {
    let files = SimFiles::new();
    let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
    for i in 0..5 {
        let put = Put { statement: name(i, 1), row: name(i, 0), first_held: 1, bytes: b"\0\0\0TEXT" };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    log.note_the_end().unwrap();
    drop(log);
    for length in [32, 512 + 32, 1024] {
        let mut disk = files.disk();
        std::sync::Arc::make_mut(disk.0.get_mut("log-00000001").unwrap()).extend([7; 40]);
        std::sync::Arc::make_mut(disk.0.get_mut("confirmed").unwrap()).truncate(length);
        let [full, room] = [Some(0), None].map(|free| opened(&disk, free, SETTINGS, &Model::default()).unwrap());
        assert!(full.0 == room.0 && full.0 .2 == 40, "{length}: {full:?} {room:?}");
        assert!(full.1 && !room.1, "{length}: {full:?}");
        disk.0.remove("reserve");
        let files = SimFiles::from_disk(disk.clone(), false);
        files.set_free(Some(0));
        assert!(matches!(open(&files, SETTINGS, Model::default()).map(drop), Err(Error::Full)), "{length}");
        assert!(files.disk().0["log-00000001"] == disk.0["log-00000001"], "{length}: it was cut off");
    }
}

/// A mixed workload is cut at each step, and then there is not a free byte: **the log opens all the same**, with its index and
/// without, wherever the power went. **It tells of the same as an open with room:** the same damage, as much cut off, the same said before
/// anything is written over. So also where the disk is damaged besides, in one log, and the other needs the room.
#[test]
fn every_cut_opens_on_a_full_disk() {
    let (mut disks, mut took, mut both) = (0, 0, 0);
    let (mut refused, mut other) = (BTreeMap::new(), vec![]);
    for seed in 0..6 {
        let files = SimFiles::new();
        let mut w = Work::new(files.clone(), SETTINGS, seed);
        while w.marks.len() < 60 {
            w.step().unwrap();
        }
        let record = files.record();
        let made = w.marks[2].op;
        for cut in made..=record.len() {
            let mark = w.marks.iter().rev().find(|m| m.op <= cut).unwrap();
            for variant in 0..4 {
                let disk = record.disk(cut, variant, &mut ceg_store::sim::Rng(cut as u64 * 31 + variant));
                let last = |log: &str| disk.0.keys().rfind(|n| n.starts_with(log)).unwrap().clone();
                let mut all = vec![("whole", disk.clone())];
                for (what, name) in [
                    ("a rest behind the statements", last("log-0")),
                    ("a rest behind the facts", last("own-0")),
                    ("a note's copy", "newest-log".into()),
                    ("a note", "newest-own".into()),
                    ("the note of the first", "own-first".into()),
                    ("the last statement", last("log-0")),
                ] {
                    let mut hurt = disk.clone();
                    let Some(f) = hurt.0.get_mut(&name) else { continue };
                    let f = std::sync::Arc::make_mut(f);
                    match what {
                        "a rest behind the statements" | "a rest behind the facts" if f.len() > 1024 => {
                            f.extend([7; 40])
                        }
                        "a note's copy" if f.len() > 20 => f[3] ^= 1,
                        "a note" | "the note of the first" if f.len() > 515 => [3, 515].iter().for_each(|i| f[*i] ^= 1),
                        "the last statement" if f.len() > 1200 => {
                            let at = f.len() - 100;
                            f[at] ^= 1
                        }
                        _ => continue,
                    }
                    all.push((what, hurt));
                }
                // one log has something to mend and to tell, and the other a segment that is only half begun
                for (what, rest, half) in [
                    ("a rest, and facts half begun", "log-0", "own-"),
                    ("a rest, and statements half begun", "own-0", "log-"),
                ] {
                    let mut hurt = disk.clone();
                    let name = last(rest);
                    let newest = last(half);
                    let f = std::sync::Arc::make_mut(hurt.0.get_mut(&name).unwrap());
                    // it is noted, and its header arrived in part; nothing is in it yet
                    if f.len() <= 1024 || disk.0[&newest].len() != 1024 {
                        continue;
                    }
                    f.extend([7; 40]);
                    std::sync::Arc::make_mut(hurt.0.get_mut(&newest).unwrap()).truncate(300 + 100 * variant as usize);
                    all.push((what, hurt));
                }
                for (hurt, disk) in all {
                    for (index, m) in [("the index", mark.model.clone()), ("no index", Model::default())] {
                        let look = |free| opened(&disk, free, SETTINGS, &m);
                        let what = format!(
                            "seed {seed}, cut after {cut} of {}, disk {variant}, {hurt}, {index}",
                            record.len()
                        );
                        disks += 1;
                        match (look(Some(0)), look(None)) {
                            (Ok((full, used, _)), Ok((room, not, _))) => {
                                assert!(!not, "{what}: there was room");
                                took += usize::from(used);
                                both += usize::from(used && (room.2 > 0 || !room.3.is_empty() || !room.4.is_empty()));
                                assert!(hurt != "whole" || room.3.is_empty(), "{what}: {:?}", room.3);
                                if full != room {
                                    other.push(format!("{what}:\n   full {full:?}\n   room {room:?}"));
                                }
                            }
                            (Err(e), Ok(_)) => refused.entry(e.to_string()).or_insert((0, what)).0 += 1,
                            (full, room) => {
                                assert_eq!(format!("{:?}", full.err()), format!("{:?}", room.err()), "{what}")
                            }
                        }
                    }
                }
            }
        }
    }
    println!("{disks} disks; {took} opens took from the reserve, {both} of them with something to tell");
    println!("{} tell of something else than with room; do not open {refused:?}", other.len());
    other.iter().take(3).for_each(|o| println!("{o}"));
    assert!(refused.is_empty() && other.is_empty() && disks > 50_000);
    assert!(took > 100 && both > 20, "{took} {both}");
}

/// The header of a new segment is half on the disk, and there is not a free byte. The first open takes what it needs from the reserve and
/// finishes the segment: then the cause is gone, and the next 99 take nothing. An open that can finish without it never touches it.
#[test]
fn an_open_takes_from_it_once() {
    let mut taken = 0;
    for length in (0..=1024).step_by(64) {
        let files = SimFiles::new();
        let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
        let mut whole = files.disk();
        while !whole.0.contains_key("own-00000002") {
            whole = files.disk();
            let i = m.facts.len() as u32;
            m.add(
                &log.change(&[Change { space: 1, key: &name(i, 3), value: Some(&[7; 500]) }], &|s, k| m.fact(s, k))
                    .unwrap(),
            );
            if files.disk().0.contains_key("own-00000002") {
                // the commit that began the segment has not arrived, and its header only in part
                let mut header = files.disk().0["own-00000002"].to_vec();
                header.truncate(length);
                whole.0.insert("own-00000002".into(), header.into());
            }
        }
        let files = SimFiles::from_disk(whole, true);
        files.set_free(Some(0));
        let mut left = vec![];
        for n in 0..100 {
            let from = files.operations();
            let (store, damage) = open(&files, SETTINGS, Model::default()).unwrap();
            assert_eq!(damage, []);
            assert_eq!(store.1.facts.len(), m.facts.len() - 1, "{length}");
            left.push(store.0.reserve());
            assert_eq!(files.disk().0["reserve"].len() as u64, store.0.reserve());
            // one that is short is synced once, for the open tries to fill it; to take from it is a cut, and the filling after that
            let touched = files.touched(from..files.operations()).iter().filter(|t| t.1 == "reserve").count();
            let may = if store.0.reserve() < WHOLE { 1 } else { 0 };
            assert!(touched <= may || n == 0 && length < 1024, "{length} bytes of the header, open {n}: {touched}");
        }
        assert!(WHOLE - left[0] <= 1024 && left.iter().all(|n| *n == left[0]), "{length}: {left:?}");
        taken += usize::from(left[0] < WHOLE);
    }
    println!("{taken} of 17 opens took from the reserve");
    assert!(taken > 10);
}
