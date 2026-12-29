//! The file `reserve`: erasing on a disk without a free byte.
mod log_common;
use ceg_store::{
    log::{Change, Log},
    sim::{Fault as SimFault, SimFiles},
    types::Put,
    Error,
};
use log_common::*;

const WHOLE: u64 = 65536;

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
        println!("{what}: {erased} erased, the reserve {left:?}");
        assert!(left.windows(2).all(|w| w[0] - w[1] == 8192), "{left:?}");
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
        assert_eq!(s.0.reserve(), WHOLE - 8192, "{what}");
        let done = files.record().len();
        files.set_free(None);
        s.0.note_the_end().unwrap();
        assert_eq!(s.0.reserve(), WHOLE);
        let after = content(&s).unwrap();
        let record = files.record();
        for cut in from..=record.len() {
            for variant in 0..8 {
                let disk = record.disk(cut, variant, &mut ceg_store::sim::Rng(cut as u64 * 31 + variant));
                sizes.insert(disk.0["reserve"].len());
                let files = SimFiles::from_disk(disk, false);
                let (store, damage) = open(&files, SETTINGS, m.clone()).unwrap();
                assert_eq!(damage, [], "{what}, cut after {}", cut - from);
                let now = content(&store).unwrap();
                assert!(now == after || cut < done && now == before, "{what}, cut after {}", cut - from);
                assert_eq!(store.0.reserve(), WHOLE);
                disks += 1;
            }
        }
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
            let wanted = if room.is_none() || had == WHOLE { WHOLE } else { had };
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
    assert!(opened > 0);
}
