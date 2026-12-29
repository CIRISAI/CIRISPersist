//! `Index::leave_file`: while it is set, nothing changes the index's file, whatever is read and whatever is found.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    index::{Index, RedbIndex},
    sim::SimFiles,
    Error,
};
use index_common::{everything, lines, same, Maker, Rng};

const IDS: u64 = 3000;
/// Small, so that a read has to make room.
const CACHE: usize = 64 << 10;

/// An index with a flush, and then changes that are not flushed.
fn an_index(files: &SimFiles, cache: usize, after: u64) -> RedbIndex<SimFiles> {
    let mut index = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
    let mut m = Maker::new(7, IDS);
    (0..600).for_each(|_| index.add(&m.commit()).unwrap());
    index.flush().unwrap();
    (0..after).for_each(|_| index.add(&m.commit()).unwrap());
    index
}

fn is_as(files: &SimFiles, before: &ceg_store::sim::Disk, what: &str) {
    assert!(files.disk().0 == before.0, "the file has changed: {what}");
}

#[test]
fn reading_writes_nothing_and_loses_nothing() {
    let files = SimFiles::new();
    let index = an_index(&files, CACHE, 12);
    let before = files.disk();
    index.leave_file(true);
    let (all, table_by_table) = (everything(&index, IDS).unwrap(), lines(&index).unwrap());
    is_as(&files, &before, "by reads");
    assert!(matches!(index.flush(), Err(Error::Invalid(_))));
    is_as(&files, &before, "by a flush that was refused");
    index.leave_file(false);
    // it goes on: without the setting the same reads do write, and what was added is all there
    assert_eq!(lines(&index).unwrap(), table_by_table);
    assert!(files.disk().0 != before.0, "the reads never wanted room, so this test shows nothing");
    index.flush().unwrap();
    drop(index);
    let index = RedbIndex::open_with_cache(files, CACHE).unwrap();
    same(&everything(&index, IDS).unwrap(), &all, "after a flush and an open");
}

#[test]
fn damage_is_found_and_left() {
    let mut r = Rng(3);
    let (mut found, mut emptied) = (0, 0);
    for round in 0..60 {
        let files = SimFiles::new();
        // with changes that are not safe, and without
        let index = an_index(&files, CACHE, round % 2 * 12);
        let len = files.disk().0["index"].len() as u64;
        // behind the two heads, which an open index does not read
        files.damage("index", 8192 + r.to(len - 8192), 1 << r.to(8));
        let before = files.disk();
        index.leave_file(true);
        if let Err(e) = lines(&index) {
            found += 1;
            assert!(matches!(e, Error::Damaged { .. }), "{e:?}");
            assert!(matches!(index.newest(), Err(Error::Stopped)));
        }
        is_as(&files, &before, "by a read that found damage, or not");
        // as the store does it: taken back only where the index still answers
        let stopped = index.newest().is_err();
        if stopped {
            drop(index);
            is_as(&files, &before, "when the index was closed");
            // what is on the disk is of use still: an index as ever, or none
            let again = RedbIndex::open_with_cache(files.clone(), CACHE).unwrap();
            let _ = lines(&again);
            drop(again);
            emptied += u32::from(files.disk().0["index"].len() < len as usize);
        }
    }
    println!("{found} of 60 found, {emptied} of them emptied by the next open and its reads");
    assert!(found > 10 && emptied > 0);
}

/// A panic, or an error that is not the file's: the index is closed with the setting on.
#[test]
fn closing_writes_nothing() {
    let files = SimFiles::new();
    let index = an_index(&files, 8 << 20, 12);
    let before = files.disk();
    index.leave_file(true);
    drop(index);
    is_as(&files, &before, "when the index was closed");
    lines(&RedbIndex::open(files).unwrap()).unwrap();
}
