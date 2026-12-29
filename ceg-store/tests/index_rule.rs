//! A new version of the rule on a full disk: the index is made again in the room that the old one gives back.
//! Version 3 of the tests' rule reads as version 1 does.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    sim::{Disk, SimFiles},
    store::Settings,
    types::Put,
    Error,
};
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

/// Usually the room is enough. A close cuts the end off the old file, so it can also be some KB too little, as with 17 of 216 stores
/// (4 to 20 KB): then the open says so, and a little more is enough.
#[test]
fn a_new_rule_on_a_full_disk() {
    let mut starts = 0;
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
                let files = SimFiles::from_disk(disk.clone(), false);
                files.set_free(Some(64 << 10));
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
    println!("{starts} of 8 started without a free byte");
    assert!(starts >= 4);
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
