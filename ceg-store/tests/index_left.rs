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
    an_index_and_more(files, cache, after).0
}

/// And who makes the changes that come next.
fn an_index_and_more(files: &SimFiles, cache: usize, after: u64) -> (RedbIndex<SimFiles>, Maker) {
    let mut index = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
    let mut m = Maker::new(7, IDS);
    (0..600).for_each(|_| index.add(&m.commit()).unwrap());
    index.flush().unwrap();
    (0..after).for_each(|_| index.add(&m.commit()).unwrap());
    (index, m)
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

/// Two indexes with the same changes, not all of them flushed. One is told to leave its file, both are read, and both go
/// on. They must be the same then, and on the disk too.
#[test]
fn afterwards_it_is_as_if_never_set() {
    let the_same_reads = |leave: bool, cache: usize, more: u64| {
        let files = SimFiles::new();
        let (mut index, mut m) = an_index_and_more(&files, cache, 40);
        let before = files.disk();
        index.leave_file(leave);
        lines(&index).unwrap();
        // the reads want to write, and only the one that leaves its file does not
        assert_eq!(files.disk().0 == before.0, leave);
        index.leave_file(false);
        (0..more).for_each(|_| index.add(&m.commit()).unwrap());
        index.flush().unwrap();
        let disk = files.disk();
        drop(index);
        // as after a power cut behind the flush, and as after a close
        [SimFiles::from_disk(disk, false), files].map(|files| {
            let index = RedbIndex::open_with_cache(files, CACHE).unwrap();
            assert_ne!(index.covers(), Default::default(), "the index was made anew");
            (everything(&index, IDS).unwrap(), lines(&index).unwrap())
        })
    };
    // with more cache more is kept in memory that is not in the file yet
    for (cache, more) in [(CACHE, 0), (256 << 10, 0), (1 << 20, 0), (1 << 20, 40)] {
        let (left, not) = (the_same_reads(true, cache, more), the_same_reads(false, cache, more));
        for ((a, all), (b, of_it)) in left.iter().zip(&not) {
            same(a, b, cache);
            assert!(all == of_it, "table by table, cache {cache}, {more} more");
        }
    }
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
