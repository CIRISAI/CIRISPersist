//! `Index::tie`: which log an index was made from. An index of another store that was copied in says so.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    index::{Index, MemoryIndex, RedbIndex},
    sim::{Rng, SimFiles},
};
use index_common::{shifted, Maker};

const LOG: u64 = 0xF00D_0000_0000_0001;

#[test]
fn it_is_told_and_forgotten() {
    let files = SimFiles::new();
    let mut safe_ones = vec![];
    for index in [&mut MemoryIndex::new() as &mut dyn Index, &mut RedbIndex::open(files.clone()).unwrap()] {
        let mut m = Maker::new(1, 50);
        assert_eq!(index.tied_to(), 0, "nobody has said it");
        index.add(&m.commit()).unwrap();
        assert_eq!(index.tied_to(), 0, "nor does a commit");
        let covers = index.covers();
        index.tie(LOG).unwrap();
        assert_eq!((index.tied_to(), index.covers()), (LOG, covers));
        index.add(&m.commit()).unwrap();
        assert_eq!(index.tied_to(), LOG, "a commit leaves it");
        index.reset(5).unwrap();
        assert_eq!((index.tied_to(), index.covers().2), (0, 5));
        index.tie(LOG + 1).unwrap();
        index.flush().unwrap();
        // and a flush with nothing else to do is one
        index.tie(LOG + 2).unwrap();
        index.flush().unwrap();
        let record = files.record();
        let safe = SimFiles::from_disk(record.disk(record.len(), 0, &mut Rng(shifted(1))), false);
        safe_ones.push(RedbIndex::open(safe).unwrap().tied_to());
    }
    assert_eq!(safe_ones.last(), Some(&(LOG + 2)), "with only what is safe on the disk, and the index not closed");
    assert_eq!(RedbIndex::open(files).unwrap().tied_to(), LOG + 2);
}

/// It is there after a flush, and after a power cut there is no index that has something and does not say of which log.
#[test]
fn a_power_cut_leaves_nothing_untied() {
    let files = SimFiles::new();
    let mut m = Maker::new(2, 50);
    let mut index = RedbIndex::open(files.clone()).unwrap();
    index.tie(LOG).unwrap();
    for n in 0..20 {
        index.add(&m.commit()).unwrap();
        if n % 4 == 3 {
            index.flush().unwrap();
        }
    }
    drop(index);
    let (record, mut tied, mut empty, mut lost) = (files.record(), 0, 0, 0);
    for after in 0..=record.len() {
        for variant in 0..4 {
            let disk = record.disk(after, variant, &mut Rng(shifted(variant + 9)));
            lost += u32::from(disk.0 != record.disk(after, 1, &mut Rng(1)).0);
            let index = RedbIndex::open(SimFiles::from_disk(disk, false)).unwrap();
            match index.covers() == Default::default() {
                true => empty += 1,
                false => {
                    assert_eq!(index.tied_to(), LOG, "cut after {after}, variant {variant}");
                    tied += 1;
                }
            }
        }
    }
    println!("{tied} tied, {empty} with nothing in them; {lost} cuts lost something");
    assert!(tied > 100 && empty > 5 && lost > 100, "{tied}, {empty}, {lost}");
}
