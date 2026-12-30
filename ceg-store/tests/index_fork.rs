//! Two stores that began as copies of one, and the index of one beside the log of the other: what somebody has who puts a folder back
//! from a backup, works on, and then puts one file of the other back. The salt is the same, and the index's place can lie anywhere in the log.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    sim::{Disk, SimFiles},
    types::Put,
};
use store_common::*;

/// Some statements more, of any length; the disk behind each. Killed, not closed.
fn go_on(disk: &Disk, seed: u64, from: u64, many: u64) -> Vec<Disk> {
    let files = SimFiles::from_disk(disk.clone(), false);
    let (s, _) = open(&files).unwrap();
    let mut rng = seeded(seed);
    (0..many)
        .map(|n| {
            let n = seed << 20 | from + n;
            let bytes = statement(&[], &[1], 1, 1, &vec![n as u8; 20 + rng.below(500) as usize]);
            s.put(&[Put { statement: id(n), row: id(n), first_held: n, bytes: &bytes }]).unwrap();
            s.flush().unwrap();
            files.disk()
        })
        .collect()
}

/// A scene, not a test yet: `cargo test --test index_fork -- --ignored --nocapture`; `SEEDS=20` for more. Whether the place is believed is
/// the log's rule (`is_place` in `src/log/chain.rs`), and that rule is being changed.
#[test]
#[ignore = "a count, until the log's rule for an index's place is settled"]
fn an_index_of_a_copy_that_went_its_own_way() {
    let (mut all, mut anew, mut same_end, mut within) = (0, 0, 0, vec![]);
    for seed in 1..=env("SEEDS", 6) {
        let common = go_on(&SimFiles::new().disk(), seed, 0, 1 + seed % 5).pop().unwrap();
        let (a, b) = (go_on(&common, 100 + seed, 100, 12), go_on(&common, 200 + seed, 200, 12));
        for (l, log) in a.iter().enumerate() {
            for (i, index) in b.iter().enumerate() {
                let mut disk = log.clone();
                disk.0.insert("index".into(), index.0["index"].clone());
                let files = SimFiles::from_disk(disk, false);
                let (s, opening) = open(&files).unwrap();
                all += 1;
                anew += u32::from(opening.index_made_again);
                if index_is_right(&s, files.disk(), settings()).unwrap() {
                    continue;
                }
                assert!(!opening.index_made_again, "made again, and wrong");
                // where the index's own log ends, a commit of this log may end by chance: no place can tell the two apart
                let name = index.0.keys().filter(|n| n.starts_with("log-0")).max().unwrap();
                let place = *ends(&index.0[name]).last().unwrap();
                match log.0.get(name).is_some_and(|b| ends(b).contains(&place)) {
                    true => same_end += 1,
                    false => within.push(format!("seed {seed}, log {l}, index {i}: {place} in {name}")),
                }
            }
        }
    }
    println!(
        "{all} indexes of the other store, {anew} made again; believed and wrong: {same_end} where a commit ends just there, \
         {} where none does: {:#?}",
        within.len(),
        &within[..within.len().min(4)]
    );
}

/// Where the commits of a segment end: behind each record of kind 7.
fn ends(file: &[u8]) -> Vec<usize> {
    let (mut at, mut ends) = (1024, vec![1024]);
    while let Some(&[0xCE, kind, _, _, a, b, c, d]) = file.get(at..at + 8) {
        at += u32::from_le_bytes([a, b, c, d]) as usize;
        if kind == 7 {
            ends.push(at);
        }
    }
    ends
}
