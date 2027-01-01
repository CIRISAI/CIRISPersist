//! A fact that was deleted or replaced does not come back, whatever is lost of the log later: above all not when the record
//! that deleted it is lost and the index is made again. Its old value is overwritten before the deletion is confirmed.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change,
    sim::{Disk, Rng, SimFiles},
    types::Put,
    Error,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

/// What a key may be from now on: `None` is deleted. Every value that it had before is not among them.
type Truth = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// Twenty keys: some deleted once, some replaced again and again, some deleted and put anew, with a tidying in between.
fn work(s: &Sim, rng: &mut Rng, truth: &mut Truth, steps: u8, mut confirmed: impl FnMut(&Truth)) {
    for n in 0..steps {
        let key = vec![n % 20; 4];
        let value = (n % 3 != 1).then(|| text(rng, 120 + rng_len(n)));
        s.change(&[Change { space: 1, key: &key, value: value.as_deref() }]).unwrap();
        truth.insert(key, value);
        if n % 16 == 15 {
            _ = s.tidy_facts(false).unwrap();
        }
        confirmed(truth);
    }
}
fn rng_len(n: u8) -> u64 {
    u64::from(n) * 37 % 400
}

/// Each key is as it was left, or lost. What it was before is nowhere: how many are lost, and how many read "damaged".
fn look(disk: Disk, truth: &Truth, what: &str) -> Option<(usize, usize)> {
    let files = SimFiles::from_disk(disk, false);
    let mut counts = (0, 0);
    let mut again = settings();
    again.log.begin_lost_anew = true;
    for _ in 0..2 {
        let Ok((s, _)) = open_as(&files, 1, again) else { return None };
        counts = (0, 0);
        for (key, value) in truth {
            match s.fact(1, key) {
                Ok(is) if is == *value => {}
                Ok(None) => counts.0 += 1,
                Err(Error::Damaged { .. }) => counts.1 += 1,
                other => panic!("{what}: {key:?} is what it was before: {:?}", other.map(|v| v.map(|v| v.len()))),
            }
        }
    }
    Some(counts)
}

/// Where the records of a segment begin, and where the last one ends.
fn borders(file: &[u8]) -> Vec<usize> {
    let mut at = vec![1024];
    while let Some(&[0xCE, _, _, _, a, b, c, d]) = file.get(at[at.len() - 1]..at[at.len() - 1] + 8) {
        let next = at[at.len() - 1] + u32::from_le_bytes([a, b, c, d]) as usize;
        // a power cut may leave the head of a record and not all of it
        if next > file.len() {
            break;
        }
        at.push(next);
    }
    at
}

#[test]
fn what_was_deleted_does_not_come_back() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: &[0; 9] }]).unwrap();
    let mut truth = Truth::new();
    work(&s, &mut seeded(3), &mut truth, 90, |_| {});
    s.close().unwrap();
    let whole = files.disk();
    assert_eq!(look(whole.clone(), &truth, "sound"), Some((0, 0)));
    let own: Vec<_> = whole.0.keys().filter(|n| n.starts_with("own-0")).cloned().collect();
    assert!(own.len() > 3, "{own:?}");
    let (mut disks, mut lost, mut damaged) = (0, 0, 0);
    let mut one = |disk: &Disk, what: &str| {
        for index in [true, false] {
            let mut disk = disk.clone();
            if !index {
                disk.0.remove("index");
            }
            disks += 1;
            if let Some((l, d)) = look(disk, &truth, what) {
                (lost, damaged) = (lost + l, damaged + d);
            }
        }
    };
    for name in &own {
        let file = whole.0[name].clone();
        let mut gone = whole.clone();
        gone.0.remove(name);
        one(&gone, name);
        let at = borders(&file);
        for i in 0..at.len() - 1 {
            for (what, range) in
                [("one record", at[i]..at[i + 1]), ("from here on", at[i]..file.len()), ("up to here", 1024..at[i + 1])]
            {
                let mut disk = whole.clone();
                Arc::make_mut(disk.0.get_mut(name).unwrap())[range].fill(0);
                one(&disk, &format!("{name}, record {i}, zeros: {what}"));
            }
            // a bit in the head, in the mark and behind them
            for byte in [2, 9, 21, 26, 30, 38, 41, 50] {
                let mut disk = whole.clone();
                let b = Arc::make_mut(disk.0.get_mut(name).unwrap());
                if at[i] + byte < at[i + 1] {
                    b[at[i] + byte] ^= 4;
                    one(&disk, &format!("{name}, record {i}, a bit in byte {byte}"));
                }
            }
        }
    }
    println!("{disks} disks: {lost} keys lost, {damaged} read damaged, none is what it was before");
    assert!(lost > 100 && damaged > 100);
}

/// The power goes at every operation, and then the record that was written last, or any other one, is lost too. What was
/// confirmed as deleted does not come back.
#[test]
fn nor_after_a_power_cut() {
    let mut cuts = Cuts::default();
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: &[0; 9] }]).unwrap();
    let begun = files.operations() as usize;
    let mut after = vec![(begun, Truth::new())];
    let mut truth = Truth::new();
    work(&s, &mut seeded(5), &mut truth, 40, |t| after.push((files.operations() as usize, t.clone())));
    std::mem::forget(s);
    let (record, mut rng, mut disks) = (files.record(), seeded(1), 0);
    for cut in (begun..=record.len()).step_by(3) {
        // what is confirmed at the cut; the change under way may be done or not
        let i = after.iter().rposition(|a| a.0 <= cut).unwrap();
        let (mut confirmed, next) = (after[i].1.clone(), after.get(i + 1).map(|a| &a.1));
        if let Some(next) = next {
            confirmed.retain(|k, v| next.get(k) == Some(v));
        }
        let mut disk = cuts.disk(&record, cut, cut as u64, &mut rng);
        disk.0.remove("index");
        let Some(name) = disk.0.keys().rfind(|n| n.starts_with("own-0")).cloned() else { continue };
        let at = borders(&disk.0[&name]);
        for i in at.len().saturating_sub(6)..at.len() - 1 {
            let mut disk = disk.clone();
            let b = Arc::make_mut(disk.0.get_mut(&name).unwrap());
            b[at[i]..at[i + 1]].fill(0);
            look(disk, &confirmed, &format!("cut after {cut}, record {i} of {name} lost"));
            disks += 1;
        }
    }
    println!("{disks} disks");
    assert!(disks > 200);
}
