//! A new version of the rule on a full disk: the index is made again in the room that the old one gives back.
//! Version 3 of the tests' rule reads as version 1 does.
#![cfg(feature = "redb")]
mod index_common;
mod store_common;
use ceg_store::{
    index::{RedbIndex, CACHE},
    sim::{Disk, SimFiles},
    store::{Broke, Settings, Store},
    types::Put,
    Error,
};
use std::sync::{Arc, Mutex};
use store_common::*;

fn fill(store: &Sim, from: u64, to: u64, per: usize) {
    let mut rng = seeded(from);
    for first in (from..to).step_by(per) {
        let bytes: Vec<_> = (0..per).map(|_| random_statement(&mut rng)).collect();
        let put = |(n, b)| Put { statement: id(1_000_000 + n), row: id(n), first_held: 7, bytes: b };
        store.put(&(first..).zip(bytes.iter().map(|b| &b[..])).map(put).collect::<Vec<_>>()).unwrap();
    }
}

fn full(disk: &Disk) -> SimFiles {
    let files = SimFiles::from_disk(disk.clone(), false);
    files.set_free(Some(0));
    files
}

/// Usually the room is enough. A close cuts the end off the old file, so it can also be shorter than the new one while that is
/// made: as with 21 of 128 stores, 20 of them by 4 to 16 KB and one by 344 KB. Then the open says so, and what is missing between the two is enough.
#[test]
fn a_new_rule_on_a_full_disk() {
    let (mut starts, mut short) = (0, 0);
    for (rows, per) in [(3, 1), (100, 1), (300, 1), (1000, 1), (3000, 1), (3000, 100), (10_000, 1), (10_000, 100)] {
        let settings = Settings { flush_every: 64, ..settings() };
        let files = SimFiles::from_disk(Disk::default(), false);
        let (s, _) = open_as(&files, 1, settings).unwrap();
        fill(&s, 0, rows, per);
        let said = lists(&s).unwrap();
        s.close().unwrap();
        let disk = files.disk();
        let opened = match open_as(&full(&disk), 3, settings) {
            Err(Error::NoRoomForIndex { .. }) => {
                // it is said only where it is so: made with room, the new one is longer than the old one
                let len = |disk: Disk| disk.0["index"].len() as u64;
                let files = SimFiles::from_disk(disk.clone(), false);
                let made = open_as(&files, 3, settings).unwrap();
                let (old, new) = (len(disk.clone()), len(files.disk()));
                drop(made);
                assert!(new > old, "{rows} by {per}: no room for {new} bytes, and the old one gives {old} back");
                println!("{rows} by {per}: {} bytes too few", new - old);
                short += 1;
                // and the notes of an open
                let files = SimFiles::from_disk(disk.clone(), false);
                files.set_free(Some(new - old + (4 << 10)));
                open_as(&files, 3, settings)
            }
            opened => {
                starts += 1;
                opened
            }
        };
        let (s, opening) = opened.unwrap_or_else(|e| panic!("{rows} by {per}: {e}"));
        assert!(opening.index_made_again);
        assert_eq!(lists(&s).unwrap(), said);
        drop(s);

        // no index: it needs what the index takes. The log is as it was, and with room the store opens
        let mut gone = disk.clone();
        gone.0.remove("index");
        let files = full(&gone);
        assert!(matches!(open_as(&files, 3, settings), Err(Error::NoRoomForIndex { .. })));
        files.set_free(None);
        assert_eq!(lists(&open_as(&files, 3, settings).unwrap().0).unwrap(), said);
    }
    println!("{starts} of 8 started without a free byte, {short} were told that it is not enough");
    // 5 to 8 under sixteen shifts. Each of the others was shown to be short of room
    assert!(starts > 0 && starts + short == 8);
}

/// The old index was made before most of the rows came, so the new one needs more room than it gives back.
#[test]
fn a_new_rule_that_needs_more_room() {
    let files = SimFiles::from_disk(Disk::default(), false);
    let (s, _) = open(&files).unwrap();
    fill(&s, 0, 100, 1);
    s.flush().unwrap();
    let small = files.disk().0["index"].clone();
    fill(&s, 100, 3000, 100);
    let said = lists(&s).unwrap();
    s.close().unwrap();
    let mut disk = files.disk();
    disk.0.insert("index".into(), small);
    let files = full(&disk);
    assert!(matches!(open_as(&files, 3, settings()), Err(Error::NoRoomForIndex { .. })));
    files.set_free(None);
    assert_eq!(lists(&open_as(&files, 3, settings()).unwrap().0).unwrap(), said);
}

/// The index is sound, and its head cannot be written when it is opened: a file system without room to write over what is there, or a sync
/// that fails. The store opens, says why, and has made the index again; what it tells of its rows is the same.
#[test]
fn a_head_that_cannot_be_written_is_told() {
    let files = SimFiles::from_disk(Disk::default(), false);
    let (s, _) = open(&files).unwrap();
    fill(&s, 0, 200, 10);
    let said = lists(&s).unwrap();
    // killed, so that the open has something to write
    let disk = files.disk();
    drop(s);
    let full: fn() -> Error = || Error::Full;
    let fails: fn() -> Error = || Error::Io(std::io::Error::other("a sync that fails"));
    let mut hit = 0;
    for (sync, n, error) in [(false, 0, full), (false, 1, full), (true, 1, fails), (true, 2, fails)] {
        let files = SimFiles::from_disk(disk.clone(), false);
        // not a byte free, but for what the old index gives back
        files.set_free(Some(if sync { 1 << 30 } else { 64 << 10 }));
        let refuses = index_common::Refuses(files, Arc::new(Mutex::new(Some((sync, n, error)))));
        let index = || RedbIndex::look(refuses.clone(), CACHE);
        let (s, opening) = Store::open(Arc::new(refuses.clone()), index, ByBytes(1), settings()).unwrap();
        assert_eq!(lists(&s).unwrap(), said);
        if refuses.1.lock().unwrap().is_some() {
            continue;
        }
        println!("sync {sync}, number {n}: {:?}, made again: {}", opening.index_broke, opening.index_made_again);
        match (sync, &opening.index_broke) {
            (false, Some(Broke::Full)) | (true, Some(Broke::Io)) => hit += 1,
            (_, other) => panic!("sync {sync}, number {n}: {other:?}"),
        }
        assert!(opening.index_made_again);
    }
    assert!(hit >= 2, "{hit}");
}
