//! The log has lost a deletion, or a newer value, and the index is made again. The index cannot name what was lost, for
//! a deletion takes the key out of its table. The older value must not come back all the same: the log has written over
//! it before the change was confirmed, and an open does that once more for the last commit.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change,
    sim::{Disk, Rng, SimFiles},
};
use std::sync::Arc;
use store_common::*;

const KEY: &[u8] = b"the key";
const OLD: &[u8] = b"the old value of it";
const NEW: &[u8] = b"the new value";
const LOG: &str = "own-00000001";

fn change(files: &SimFiles, key: &[u8], value: Option<&[u8]>) {
    open(files).unwrap().0.change(&[Change { space: 1, key, value }]).unwrap();
}

#[derive(Debug, PartialEq)]
enum Said {
    Old,
    New,
    None,
    Damaged,
}

/// What a store says of the key when it has made its index again, and whether it says that facts are lost.
fn asked(disk: Disk) -> (Said, bool) {
    let (s, opening) = open(&without_index(disk)).unwrap();
    let said = match s.fact(1, KEY) {
        Ok(None) => Said::None,
        Ok(Some(v)) if v == OLD => Said::Old,
        Ok(Some(v)) if v == NEW => Said::New,
        Err(ceg_store::Error::Damaged { .. }) => Said::Damaged,
        other => panic!("{other:?}"),
    };
    (said, opening.facts_lost)
}

fn log(disk: &mut Disk) -> &mut Vec<u8> {
    Arc::make_mut(disk.0.get_mut(LOG).unwrap())
}

/// This disk with the bytes from `from` to `to` hurt, once in each way: one bit in every third byte, and all of them zeros.
fn hurt(disk: &Disk, from: usize, to: usize) -> impl Iterator<Item = Disk> + '_ {
    let bits = (from..to).step_by(3).map(move |at| {
        let mut d = disk.clone();
        log(&mut d)[at] ^= 1 << (at % 8);
        d
    });
    bits.chain(std::iter::once_with(move || {
        let mut d = disk.clone();
        log(&mut d)[from..to].fill(0);
        d
    }))
}

/// A disk with the old value, and how long the log was then.
fn with_the_old_value() -> (Disk, usize) {
    let files = SimFiles::new();
    change(&files, KEY, Some(OLD));
    let disk = files.disk();
    let len = disk.0[LOG].len();
    (disk, len)
}

#[test]
fn a_lost_deletion_does_not_bring_the_old_value_back() {
    let (before, from) = with_the_old_value();
    for value in [None, Some(NEW)] {
        let files = SimFiles::from_disk(before.clone(), false);
        change(&files, KEY, value);
        let last = files.disk();
        let to = last.0[LOG].len();
        change(&files, b"another", Some(b"behind it"));
        let with_one_behind = files.disk();
        let right = value.map_or(Said::None, |_| Said::New);

        let mut lost = 0;
        for disk in hurt(&last, from, to) {
            assert_ne!(asked(disk).0, Said::Old, "{value:?}, it was the last commit");
        }
        for disk in hurt(&with_one_behind, from, to) {
            let (said, facts_lost) = asked(disk);
            assert_ne!(said, Said::Old, "{value:?}, with a commit behind it");
            assert!(said == right || said == Said::Damaged || facts_lost, "{value:?}: {said:?} without a word");
            lost += u32::from(facts_lost);
        }
        assert!(lost > 10, "{lost}: nothing was lost, so this test shows nothing");
    }
}

/// The power goes while it is deleted. The next open finds the deletion and finishes it, and then the deletion is lost.
#[test]
fn nor_after_a_power_cut_and_an_open() {
    let (before, from) = with_the_old_value();
    let files = SimFiles::from_disk(before, true);
    change(&files, KEY, None);
    let record = files.record();
    let mut finished = 0;
    for after in 0..=record.len() {
        for variant in 0..4 {
            let files = SimFiles::from_disk(record.disk(after, variant, &mut Rng(variant)), false);
            let was_there = files.disk().0[LOG].windows(OLD.len()).any(|w| w == OLD);
            if open(&files).unwrap().0.fact(1, KEY).unwrap().is_some() {
                // the deletion was never confirmed, and is not there
                continue;
            }
            finished += u32::from(was_there);
            let disk = files.disk();
            for disk in hurt(&disk, from, disk.0[LOG].len()) {
                assert_ne!(asked(disk).0, Said::Old, "cut after {after} operations, variant {variant}");
            }
        }
    }
    assert!(finished > 0, "no open had anything to finish, so this test shows nothing");
}

/// It takes two faults: the disk gives back what was there before the old value was written over, AND the deletion is lost.
/// Then the old value is back. The store says that facts are lost, if there is a commit behind.
#[test]
fn two_faults_bring_it_back_and_the_store_says_that_facts_are_lost() {
    let (before, from) = with_the_old_value();
    let files = SimFiles::from_disk(before.clone(), false);
    change(&files, KEY, None);
    let to = files.disk().0[LOG].len();
    change(&files, b"another", Some(b"behind it"));
    let mut disk = files.disk();
    log(&mut disk)[..from].copy_from_slice(&before.0[LOG]);
    assert_eq!(asked(disk.clone()), (Said::None, false), "the deletion is there");
    log(&mut disk)[from..to].fill(0);
    assert_eq!(asked(disk), (Said::Old, true));
}
