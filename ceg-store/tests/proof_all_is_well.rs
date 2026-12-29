//! On a volume that keeps its syncs, a store that has lost something confirmed never opens as if all was well.
//!
//! The end of a log is where that is hard: what cannot be read there may be a commit that a power cut tore, and that nobody was
//! told of. So here everything from some record on is damaged, up to the end of the log, for every record of it.
//!
//! `FULL=1 cargo test --release --test proof_all_is_well -- --include-ignored --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change,
    sim::{Disk, Rng, SimFiles},
    store::{Settings, Text},
    types::Put,
    Error,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

struct Whole {
    disk: Disk,
    statements: Vec<(u64, Vec<u8>)>,
    facts: BTreeMap<Vec<u8>, Vec<u8>>,
}

fn set(small: bool) -> Settings {
    let mut s = settings();
    if small {
        (s.log.statements, s.log.facts) = (64 << 20, 4 << 20);
    }
    s
}

/// A store that was closed: with one file for each log, as a small node has, or with several.
fn filled(small: bool) -> Whole {
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, set(small)).unwrap();
    let (mut rng, mut statements, mut facts) = (Rng(3), vec![], BTreeMap::new());
    for n in 0..14u64 {
        let bytes = statement(&[1], &[2], 1, 1, &text(&mut rng, 500));
        s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
        statements.push((n, bytes));
        let (key, value) = (vec![b'k', n as u8], text(&mut rng, 500));
        s.change(&[Change { space: 1, key: &key, value: Some(&value) }]).unwrap();
        facts.insert(key, value);
    }
    s.close().unwrap();
    Whole { disk: files.disk(), statements, facts }
}

/// What became of each length of damage: by the log, the hurt and whether the index is there: how many disks; of these with
/// something missing that nothing tells of, by how many whole commits the damage took.
fn all(log: &str) -> BTreeMap<String, (u64, BTreeMap<usize, u64>, String)> {
    let mut counts = BTreeMap::<_, (u64, BTreeMap<usize, u64>, String)>::new();
    let mut rng = Rng(1);
    for small in [true, false] {
        let whole = filled(small);
        let name = whole.disk.0.keys().rfind(|n| n.starts_with(log)).unwrap();
        let bytes = &whole.disk.0[name];
        let records = raw_records(name, bytes);
        for (n, r) in records.iter().enumerate() {
            // from the first byte of the record, or from one inside it
            for from in [r.from, r.from + 9, r.from + 48] {
                let commits = records[n..].iter().filter(|r| r.kind == 7).count();
                for how in ["zeros", "noise", "cut off", "one bit in each record"] {
                    let mut disk = whole.disk.clone();
                    let b = Arc::make_mut(disk.0.get_mut(name).unwrap());
                    match how {
                        "zeros" => b[from..].fill(0),
                        "noise" => b[from..].iter_mut().for_each(|b| *b = rng.next() as u8),
                        "cut off" => b.truncate(from),
                        _ => records[n..].iter().for_each(|r| b[r.from + 9] ^= 1),
                    }
                    for index in ["kept", "gone"] {
                        let disk = if index == "kept" { disk.clone() } else { without_index(disk.clone()).disk() };
                        let files = SimFiles::from_disk(disk, false);
                        let place = format!("small {small}, {how} from {from} of {name} ({} bytes)", bytes.len());
                        let (s, opening) = open_as(&files, 1, set(small)).unwrap_or_else(|e| panic!("{place}: {e}"));
                        let mut missing = 0;
                        for (n, bytes) in &whole.statements {
                            match s.statement(&id(*n)).unwrap().map(|v| v.text) {
                                Some(Text::Whole(b)) if b == *bytes => {}
                                Some(Text::Damaged) => {}
                                None => missing += 1,
                                other => panic!("{place}: {other:?}"),
                            }
                        }
                        let statements = missing;
                        for (key, value) in &whole.facts {
                            match s.fact(1, key) {
                                Ok(Some(v)) if v == *value => {}
                                Err(Error::Damaged { .. }) => {}
                                Ok(None) => missing += 1,
                                other => panic!("{place}: {other:?}"),
                            }
                        }
                        let facts = missing - statements;
                        let told =
                            (statements == 0 || !opening.damage.is_empty()) && (facts == 0 || opening.facts_lost);
                        let c = counts.entry(format!("{log} {how}, index {index}, one file {small}")).or_default();
                        c.0 += 1;
                        if !told {
                            *c.1.entry(commits).or_default() += 1;
                            c.2 = format!("{place}: {statements} statements and {facts} facts gone; {opening:?}");
                        }
                    }
                }
            }
        }
    }
    for (what, (disks, silent, last)) in &counts {
        println!(
            "{what}: {disks} disks; silent, by the commits lost: {silent:?} {}",
            last.chars().take(260).collect::<String>()
        );
    }
    counts
}

#[test]
#[ignore = "fails on ca99dc40: with the index gone what is damaged up to the end of a log is cut off as never confirmed"]
fn facts_that_are_lost_at_the_end_of_the_log_are_told_of() {
    assert!(all("own-0").values().all(|c| c.1.is_empty()));
}

#[test]
#[ignore = "fails on ca99dc40: with the index gone what is damaged up to the end of a log is cut off as never confirmed"]
fn statements_that_are_lost_at_the_end_of_the_log_are_told_of() {
    assert!(all("log-0").values().all(|c| c.1.is_empty()));
}
