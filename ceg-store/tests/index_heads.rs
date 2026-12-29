//! One of the two heads of the index's file is damaged. A head that is damaged looks like one that a power cut tore, and
//! the open takes the other. It must be of a state whose blocks nobody has written over: the index is at the last flush or
//! behind it, and all of it can be read.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    index::{Index, Line, MemoryIndex, RedbIndex},
    sim::{Disk, Rng, SimFiles},
    types::Position,
};
use index_common::{env, lines, Maker};
use std::{
    collections::BTreeMap,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::Arc,
};

const IDS: u64 = 60;

/// Hurt one head: a bit in one of its parts, all of it zeros, or its end from another time.
fn hurt(disk: &Disk, head: usize, how: usize) -> SimFiles {
    let mut disk = disk.clone();
    let b = &mut Arc::make_mut(disk.0.get_mut("index").unwrap())[head * 4096..][..512];
    match how {
        0 => b[9] ^= 2,
        1 => b[17] ^= 1,
        2 => b[76] ^= 8,
        3 => b.fill(0),
        _ => b[256..].fill(7),
    }
    SimFiles::from_disk(disk, false)
}

/// What the index has to say at each position, and the number of the commit.
type States = BTreeMap<(Position, Position, u64), (usize, Vec<Line>)>;

/// Open it with one head hurt and read all of it. What is wrong, or the commit that it is at.
fn look(disk: &Disk, head: usize, how: usize, cache: usize, states: &States, safe: usize) -> Result<usize, String> {
    let files = hurt(disk, head, how);
    let ask = || {
        let index = RedbIndex::open_with_cache(files, cache)?;
        lines(&index).map(|l| (index.covers(), l))
    };
    match catch_unwind(AssertUnwindSafe(ask)) {
        Err(_) => Err("a panic".into()),
        Ok(Err(e)) => Err(format!("{e}")),
        Ok(Ok((covers, said))) => match states.get(&covers) {
            Some((n, is)) if *is != said => Err(format!("wrong at {n}")),
            Some((n, _)) if *n < safe => Err(format!("at {n}, and {safe} was flushed")),
            Some((n, _)) => Ok(*n),
            None => Err("a state that never was".into()),
        },
    }
}

#[test]
fn a_damaged_head_does_not_give_a_state_that_is_written_over() {
    let (mut opens, mut newest, mut wrong) = (0, 0, vec![]);
    for (seed, cache) in (1..=env("SEEDS", 3)).flat_map(|s| [(s, 0), (s, 8 << 20)]) {
        let files = SimFiles::new();
        let mut index = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
        let (mut model, mut m, mut rng) = (MemoryIndex::default(), Maker::new(seed, IDS), Rng(seed));
        // what the index says at each position, and from which operation on it has to be there
        let mut states = States::new();
        states.insert(model.covers(), (0, vec![]));
        let begun = files.operations() as usize;
        let mut flushed = vec![(begun, 0)];
        for n in 1..=70 {
            let mut commit = m.commit();
            commit.covers = Position { segment: 1, offset: n as u32 };
            index.add(&commit).unwrap();
            model.add(&commit).unwrap();
            states.insert(model.covers(), (n, lines(&model).unwrap()));
            if n % 5 == 0 {
                index.flush().unwrap();
                flushed.push((files.operations() as usize, n));
            }
            if n == 40 {
                // the first change after an open is before any flush
                drop(index);
                index = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
            }
        }
        drop(index);
        let record = files.record();
        for cut in (begun..=record.len()).step_by(env("STEP", 3) as usize) {
            let safe = flushed.iter().rfind(|f| f.0 <= cut).unwrap().1;
            // nothing that was not safe, all of it as after a kill, and a mix
            for variant in 0..3 {
                let disk = record.disk(cut, variant, &mut rng);
                for (head, how) in [(0, cut % 5), (1, (cut + 2) % 5)] {
                    opens += 1;
                    match look(&disk, head, how, cache, &states, safe) {
                        Ok(n) => newest += u32::from(n > safe),
                        Err(e) => wrong.push(format!(
                            "seed {seed}, cache {cache}, cut {cut}, variant {variant}, head {head}/{how}: {e}"
                        )),
                    }
                }
            }
        }
    }
    println!("{opens} opens, {newest} of them at a state newer than the last flush that had returned");
    assert!(wrong.is_empty(), "{} wrong: {:#?}", wrong.len(), &wrong[..wrong.len().min(12)]);
    assert!(opens > 1000 && newest > 0);
}

/// The power goes between a sync and the second copy of its head, or anywhere else in a flush. The next process finds two
/// heads that differ, goes on, and is killed in its first flush. Then a head is damaged.
#[test]
fn nor_when_the_last_process_left_two_different_heads() {
    let (mut differ, mut opens, mut wrong) = (0, 0, vec![]);
    for seed in 1..=env("SEEDS", 6) {
        let (files, mut m, mut states) = (SimFiles::new(), Maker::new(seed, IDS), States::new());
        let mut model = MemoryIndex::default();
        let mut index = RedbIndex::open(files.clone()).unwrap();
        states.insert(model.covers(), (0, vec![]));
        let mut commits = vec![];
        for n in 1..=36 {
            let mut commit = m.commit();
            commit.covers = Position { segment: 1, offset: n as u32 };
            model.add(&commit).unwrap();
            states.insert(model.covers(), (n, lines(&model).unwrap()));
            commits.push(commit);
        }
        for commit in &commits[..20] {
            index.add(commit).unwrap();
        }
        index.flush().unwrap();
        commits[20..25].iter().for_each(|c| index.add(c).unwrap());
        let from = files.operations() as usize;
        index.flush().unwrap();
        let record = files.record();
        for first in from..=record.len() {
            let disk = record.disk(first, 1, &mut Rng(seed));
            let b = &disk.0["index"];
            if b[..512] == b[4096..][..512] {
                continue;
            }
            differ += 1;
            // the next process
            let files = SimFiles::from_disk(disk, true);
            let mut index = RedbIndex::open(files.clone()).unwrap();
            let at = states[&index.covers()].0;
            commits[at..at + 10].iter().for_each(|c| index.add(c).unwrap());
            index.flush().unwrap();
            let record = files.record();
            for cut in 0..=record.len() {
                let disk = record.disk(cut, 1, &mut Rng(seed));
                // the flush that was cut had not returned: only the one before it must be there
                for head in 0..2 {
                    opens += 1;
                    if let Err(e) = look(&disk, head, cut % 5, 8 << 20, &states, 20) {
                        wrong.push(format!("seed {seed}, killed after {first}, then after {cut}, head {head}: {e}"));
                    }
                }
            }
        }
    }
    println!("{differ} disks with two different heads, {opens} opens");
    assert!(wrong.is_empty(), "{} wrong: {:#?}", wrong.len(), &wrong[..wrong.len().min(12)]);
    assert!(differ > 5 && opens > 500);
}
