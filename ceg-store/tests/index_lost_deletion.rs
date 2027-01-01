//! The log has lost a deletion, or a newer value, and the index is made again. The index cannot name what was lost, for
//! a deletion takes the key out of its table. The older value must not come back all the same: the log has written over
//! it before the change was confirmed, and an open does that once more for the last commit.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change,
    sim::{Disk, SimFiles},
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
    let confirmed = {
        let (store, _) = open(&files).unwrap();
        store.change(&[Change { space: 1, key: KEY, value: None }]).unwrap();
        files.operations() as usize
    };
    let record = files.record();
    let (mut finished, mut asks, mut lost) = (0, 0, 0);
    for after in 0..=record.len() {
        for variant in 0..4 {
            let files = SimFiles::from_disk(record.disk(after, variant, &mut seeded(variant)), false);
            lost += u32::from(files.disk().0 != record.disk(after, 1, &mut seeded(1)).0);
            let was_there = files.disk().0[LOG].windows(OLD.len()).any(|w| w == OLD);
            if open(&files).unwrap().0.fact(1, KEY).unwrap().is_some() {
                // the deletion was never confirmed, and is not there
                assert!(after < confirmed, "cut after {after} operations, variant {variant}: it was confirmed");
                continue;
            }
            finished += u32::from(was_there);
            let disk = files.disk();
            for disk in hurt(&disk, from, disk.0[LOG].len()) {
                assert_ne!(asked(disk).0, Said::Old, "cut after {after} operations, variant {variant}");
                asks += 1;
            }
        }
    }
    println!("{finished} opens had something to finish, {asks} disks asked, {lost} cuts lost something");
    assert!(
        lost > 5 && finished > 5 && asks > 2000,
        "too few opens had anything to finish, so this test shows nothing"
    );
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

/// Where the records of a segment begin, and where the last one ends.
fn borders(file: &[u8]) -> Vec<usize> {
    let mut at = vec![1024];
    while let Some(&[0xCE, _, _, _, a, b, c, d]) = file.get(at[at.len() - 1]..at[at.len() - 1] + 8) {
        at.push(at[at.len() - 1] + u32::from_le_bytes([a, b, c, d]) as usize);
    }
    at
}

/// A tidying writes the old value again at the end, and only then is it deleted. The power goes at each operation of both, a
/// store opens, and then any one record is lost, and the index too. Also with the first segment there again, which the
/// tidying has removed: a delete is not promised to be safe.
#[test]
fn nor_after_a_tidying_has_moved_it() {
    // deleted when the segment it was in is still there, and when it is gone
    moved_then_deleted(false);
    moved_then_deleted(true);
}

fn moved_then_deleted(removed: bool) {
    let files = SimFiles::new();
    change(&files, KEY, Some(OLD));
    let first = files.disk().0[LOG].clone();
    // until its segment is behind
    (0..40u8).for_each(|n| change(&files, &[n % 4], Some(&[n; 200])));
    let files = SimFiles::from_disk(files.disk(), true);
    let begun = files.operations();
    let s = open(&files).unwrap().0;
    // the first moves it, and the next ones remove the segment that it was in
    let mut last_with_it = String::new();
    while last_with_it.is_empty() || removed && files.disk().0.contains_key(LOG) {
        s.tidy_facts(false).unwrap();
        let disk = files.disk();
        let with_it = disk.0.iter().rfind(|(n, b)| n.starts_with("own-0") && b.windows(OLD.len()).any(|w| w == OLD));
        last_with_it = with_it.unwrap().0.clone();
    }
    assert_ne!(last_with_it, LOG, "it was not moved, so this test shows nothing");
    assert_eq!(files.disk().0.contains_key(LOG), !removed);
    assert_eq!(s.fact(1, KEY).unwrap().as_deref(), Some(OLD));
    s.change(&[Change { space: 1, key: KEY, value: None }]).unwrap();
    let confirmed = files.operations() as usize;
    s.change(&[Change { space: 1, key: b"another", value: Some(b"behind it") }]).unwrap();
    drop(s);

    let record = files.record();
    let (mut disks, mut lost, mut damaged, mut cuts) = (0, 0, 0, 0);
    // the first of the two has six times the disks
    for after in (begun as usize..=record.len()).step_by(if removed { 1 } else { 3 }) {
        for variant in 0..3 {
            let files = SimFiles::from_disk(record.disk(after, variant, &mut seeded(variant)), false);
            cuts += u32::from(files.disk().0 != record.disk(after, 1, &mut seeded(1)).0);
            let is_deleted = open(&files).unwrap().0.fact(1, KEY).unwrap().is_none();
            if !is_deleted {
                assert!(after < confirmed, "cut after {after}, variant {variant}: it was confirmed");
                continue;
            }
            for back in [false, true] {
                let mut disk = files.disk();
                if back {
                    disk.0.entry(LOG.into()).or_insert_with(|| first.clone());
                }
                let segments: Vec<_> = disk.0.keys().filter(|n| n.starts_with("own-0")).cloned().collect();
                for name in segments {
                    for record in borders(&disk.0[&name]).windows(2) {
                        let mut hurt = disk.clone();
                        Arc::make_mut(hurt.0.get_mut(&name).unwrap())[record[0]..record[1]].fill(0);
                        let (said, facts_lost) = asked(hurt);
                        let what =
                            format!("cut after {after}, variant {variant}, {name} at {}, back: {back}", record[0]);
                        assert_ne!(said, Said::Old, "{what}");
                        disks += 1;
                        lost += u32::from(facts_lost);
                        damaged += u32::from(said == Said::Damaged);
                    }
                }
            }
        }
    }
    println!(
        "{disks} disks, {lost} say that facts are lost, {damaged} that this one is damaged; {cuts} cuts lost something"
    );
    assert!(disks > 100 && lost > 100 && cuts > 10, "{disks}, {lost}, {cuts}");
}

/// One record is lost, and then a tidying is told to give up what is damaged, which is what a store that has lost records
/// is asked to do. The power goes at any operation of it. A deleted value does not come back, nor one that was
/// replaced, with the index or without; and where a fact is missing after it the store says that facts are lost.
#[test]
fn nor_after_a_tidying_that_gives_up_what_is_damaged() {
    let (mut disks, mut gave_up, mut lost, mut cuts) = (0, 0, 0, 0);
    for value in [None, Some(NEW)] {
        let files = SimFiles::new();
        change(&files, KEY, Some(OLD));
        (0..14u8).for_each(|n| change(&files, &[n % 4], Some(&[n; 200])));
        change(&files, KEY, value);
        (0..14u8).for_each(|n| change(&files, &[n % 4], Some(&[n; 200])));
        let whole = files.disk();
        let segments: Vec<_> = whole.0.keys().filter(|n| n.starts_with("own-0")).cloned().collect();
        assert!(segments.len() > 2);
        let hurts = segments.iter().flat_map(|name| {
            let at = borders(&whole.0[name]);
            at.windows(2).map(|r| (name.clone(), r[0], r[1])).collect::<Vec<_>>()
        });
        for ((name, from, to), index_is_kept) in hurts.flat_map(|h| [(h.clone(), true), (h, false)]) {
            let mut disk = whole.clone();
            Arc::make_mut(disk.0.get_mut(&name).unwrap())[from..to].fill(0);
            if !index_is_kept {
                disk.0.remove("index");
            }
            let files = SimFiles::from_disk(disk, true);
            let what = format!("{value:?}, {name} at {from}, index kept: {index_is_kept}");
            let s = open(&files).unwrap().0;
            let begun = files.operations() as usize;
            let first = files.disk().0.keys().find(|n| n.starts_with("own-0")).cloned();
            let refused = matches!(s.tidy_facts(false), Err(ceg_store::Error::Damaged { .. }));
            gave_up += u32::from(refused);
            for _ in 0..12 {
                s.tidy_facts(true).unwrap_or_else(|e| panic!("{what}: {e}"));
            }
            assert_ne!(files.disk().0.keys().find(|n| n.starts_with("own-0")).cloned(), first, "nothing was tidied");
            drop(s);
            let record = files.record();
            // each operation of a few of them, and the end of all
            let step = if disks % 7 == 0 { 3 } else { record.len() };
            for after in (begun..record.len()).step_by(step).chain([record.len()]) {
                let disk = record.disk(after, after as u64 % 3, &mut seeded(1));
                cuts += u32::from(disk.0 != record.disk(after, 1, &mut seeded(1)).0);
                for with_index in [true, false] {
                    let mut disk = disk.clone();
                    if !with_index {
                        disk.0.remove("index");
                    }
                    let (s, opening) = open(&SimFiles::from_disk(disk, false)).unwrap();
                    let said = s.fact(1, KEY);
                    let what = format!("{what}, cut after {after} of {}, with the index: {with_index}", record.len());
                    match (&said, value) {
                        (Ok(None), None) | (Err(ceg_store::Error::Damaged { .. }), _) => {}
                        (Ok(Some(v)), Some(new)) if v == new => {}
                        (Ok(None), Some(_)) => assert!(opening.facts_lost, "{what}: gone without a word"),
                        _ => panic!("{what}: {said:?}"),
                    }
                    lost += u32::from(opening.facts_lost);
                    disks += 1;
                }
            }
        }
    }
    println!("{disks} disks, {gave_up} tidyings had something to give up, {lost} disks say that facts are lost, {cuts} cuts lost something");
    assert!(gave_up > 10 && lost > 10 && cuts > 10, "{gave_up}, {lost}, {cuts}");
}
