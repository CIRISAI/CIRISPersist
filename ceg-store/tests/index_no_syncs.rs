//! A volume that keeps no sync, which is not what the index is built for (`src/index/blocks.rs`): what a power cut leaves
//! there is any mix of what was written. How often is redb given a mix, how often does it panic, and does the process end?
//!
//! `cargo test --release --test index_no_syncs -- --ignored --nocapture`; `SEEDS=120` for more, `COMPARE=0` for a volume
//! that lies: it keeps few syncs and says `Synced`. Each part of the work is done
//! in a process of its own, for one that aborts takes the count with it.
#![cfg(all(feature = "redb", unix))]
mod index_common;
use ceg_store::{
    files::{Durability, File, Files},
    index::{Commit, Index, Line, MemoryIndex, RedbIndex},
    sim::{Disk, Record, Rng, SimFile, SimFiles},
    types::Position,
    Result,
};
use index_common::{env, lines, shifted, Maker};
use std::{
    collections::BTreeMap,
    io::Write,
    panic::{catch_unwind, AssertUnwindSafe},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

/// Of so many syncs the disk does one, and says of all that it did them. So it is what was written lately that a cut mixes.
#[derive(Clone)]
struct NoSyncs(SimFiles, u64, Arc<AtomicU64>);
struct NoSync(SimFile, u64, Arc<AtomicU64>);

impl Files for NoSyncs {
    type File = NoSync;
    fn open(&self, name: &str, create: bool) -> Result<Option<NoSync>> {
        Ok(self.0.open(name, create)?.map(|f| NoSync(f, self.1, self.2.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::BestEffort
    }
}
impl File for NoSync {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        match self.2.fetch_add(1, Ordering::SeqCst) % self.1 {
            0 => self.0.sync(),
            _ => Ok(()),
        }
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

type States = BTreeMap<(Position, Position, u64), Vec<Line>>;

/// What was found, in one word. On a volume that says of itself that it promises nothing, or not.
fn look(disk: Disk, states: &States, promises_nothing: bool) -> &'static str {
    let files = SimFiles::from_disk(disk, false);
    let open = || match promises_nothing {
        true => RedbIndex::open(NoSyncs(files.clone(), 1, Arc::default())).map(|i| Box::new(i) as Box<dyn Index>),
        false => RedbIndex::open(files.clone()).map(|i| Box::new(i) as Box<dyn Index>),
    };
    let Ok(opened) = catch_unwind(AssertUnwindSafe(open)) else {
        return "a panic out of the open";
    };
    let Ok(index) = opened else { return "does not open" };
    if index.covers() == Default::default() {
        return "begun anew";
    }
    let read = catch_unwind(AssertUnwindSafe(|| lines(&*index).map(|l| states.get(&index.covers()) == Some(&l))));
    let closed = catch_unwind(AssertUnwindSafe(|| drop(index)));
    match (read, closed) {
        (Err(_), _) => "a panic in a read",
        (_, Err(_)) => "a panic in closing",
        (Ok(Err(_)), _) => "damage found when read",
        (Ok(Ok(true)), _) => "a state that was",
        (Ok(Ok(false)), _) => "WRONG",
    }
}

/// What an index did on such a disk, and what it had to say after each commit.
fn work(seed: u64, one_of: u64) -> (Record, States) {
    let files = SimFiles::new();
    let mut index = RedbIndex::open(NoSyncs(files.clone(), one_of, Arc::default())).unwrap();
    let (mut model, mut m, mut states) = (MemoryIndex::default(), Maker::exactly(seed, 60), States::new());
    for n in 1..=60 {
        let mut commit = m.commit();
        commit.covers = Position { segment: 1, offset: n };
        index.add(&commit).unwrap();
        model.add(&commit).unwrap();
        states.insert(model.covers(), lines(&model).unwrap());
        if n % 5 == 0 {
            index.flush().unwrap();
        }
    }
    drop(index);
    (files.record(), states)
}

/// Disk `n` that a cut can leave of it, with one wrong bit in a head or not. `None`: there is no index on it.
fn a_disk(record: &Record, seed: u64, n: u64, damaged: bool) -> Option<Disk> {
    let mut rng = Rng(n.wrapping_mul(0x9E37_79B9) + seed);
    let mut disk = record.disk(n as usize / 4, 2 + n % 4, &mut rng);
    let b = disk.0.get_mut("index").map(Arc::make_mut).filter(|b| b.len() > 8192)?;
    if damaged {
        b[4096 * (n as usize % 2) + 76] ^= 8;
    }
    Some(disk)
}

/// A known disk, by its number: `SHIFT` does not change it.
/// The one disk of 16,806 on which the index was wrong and said nothing, before the head had a sum of all the sums.
#[test]
fn a_mix_of_two_times_is_seen() {
    let (record, states) = work(6, 7);
    let disk = a_disk(&record, 6, 453, true).unwrap();
    // on a volume that keeps syncs nobody compares, and it is as it was: this is still that disk
    assert_eq!(look(disk.clone(), &states, false), "WRONG");
    assert_eq!(look(disk, &states, true), "begun anew");
}

/// One seed, from a cut on. A line for each disk before it is looked at, and one after.
#[test]
#[ignore = "started by the one below"]
fn a_part() {
    let Ok(damaged) = std::env::var("DAMAGED") else { return };
    let (seed, from) = (shifted(env("SEED", 1)), env("FROM", 0));
    let (record, states) = work(seed, env("ONE_OF", 7));
    std::panic::set_hook(Box::new(|_| ()));
    let mut out = std::fs::OpenOptions::new().append(true).open(std::env::var("OUT").unwrap()).unwrap();
    for n in from..(record.len() * 4) as u64 {
        let Some(disk) = a_disk(&record, seed, n, damaged == "1") else { continue };
        writeln!(out, "at {n}").unwrap();
        // what the disk would be if nothing that was written were lost
        let mut kept = record.disk(n as usize / 4, 1, &mut Rng(1)).0.remove("index").unwrap().to_vec();
        if damaged == "1" {
            kept[4096 * (n as usize % 2) + 76] ^= 8;
        }
        if *disk.0["index"] != kept {
            writeln!(out, "CUTS THAT LOST SOMETHING").unwrap();
        }
        let said = look(disk, &states, env("COMPARE", 1) == 1);
        if said == "WRONG" {
            eprintln!("WRONG: seed {seed}, disk {n}");
        }
        writeln!(out, "{said}").unwrap();
    }
}

#[test]
#[ignore = "a count"]
fn what_a_volume_without_syncs_gives() {
    let out = std::env::temp_dir().join(format!("ceg-no-syncs-{}", std::process::id()));
    for (one_of, damaged) in [2, 3, 5, 9].into_iter().flat_map(|n| [(n, "0"), (n, "1")]) {
        let mut count = BTreeMap::<String, u64>::new();
        for seed in 1..=env("SEEDS", 10) {
            let mut from = 0;
            loop {
                std::fs::write(&out, "").unwrap();
                let mut c = Command::new(std::env::current_exe().unwrap());
                c.args(["--ignored", "--exact", "a_part"])
                    .env("ONE_OF", one_of.to_string())
                    .env("DAMAGED", damaged)
                    .env("OUT", &out);
                let ended = c.env("SEED", seed.to_string()).env("FROM", from.to_string()).output().unwrap();
                let said = std::fs::read_to_string(&out).unwrap();
                said.lines().filter(|l| !l.starts_with("at ")).for_each(|l| *count.entry(l.into()).or_default() += 1);
                if ended.status.success() {
                    break;
                }
                let at = said.lines().last().and_then(|l| l.strip_prefix("at ")).expect("it ended at no disk");
                *count.entry("THE PROCESS ENDS".into()).or_default() += 1;
                from = at.parse::<u64>().unwrap() + 1;
            }
        }
        println!(
            "one sync of {one_of} done, a head damaged: {}: {} disks: {count:?}",
            damaged == "1",
            count.values().sum::<u64>() - count.get("CUTS THAT LOST SOMETHING").unwrap_or(&0)
        );
        assert!(count.values().sum::<u64>() > 1000 * env("SEEDS", 10), "too few disks: {count:?}");
        if env("COMPARE", 1) == 1 {
            let bad =
                ["WRONG", "THE PROCESS ENDS", "a panic out of the open", "a panic in a read", "a panic in closing"];
            assert!(bad.iter().all(|k| !count.contains_key(*k)), "{count:?}");
        }
        // and that syncs are not kept has to show
        assert!(
            ["a state that was", "CUTS THAT LOST SOMETHING"].iter().all(|k| count.get(*k).is_some_and(|n| *n > 100)),
            "{count:?}"
        );
    }
    let _ = std::fs::remove_file(out);
}

/// The sum of all the sums is kept up as the file grows over several groups of 4 MB, is changed here and there, and gets
/// shorter. After every flush, and after every close, an open that compares takes the index as it is.
#[test]
fn a_sound_index_is_taken_on_a_volume_that_promises_nothing() {
    let files = SimFiles::new();
    let open = |files: &SimFiles| RedbIndex::open(NoSyncs(files.clone(), 1, Arc::default())).unwrap();
    let mut index = open(&files);
    let mut m = Maker::new(5, 60);
    let len = || files.disk().0["index"].len();
    let is_taken = |index: &RedbIndex<NoSyncs>, what: &str| {
        let copy = open(&SimFiles::from_disk(files.disk(), false));
        assert!(copy.thrown_away().is_none(), "{what}: {:?}", copy.thrown_away());
        assert_eq!(copy.covers(), index.covers(), "{what}");
    };
    let mut rows = vec![];
    let mut last = 0;
    for n in 1..=30 {
        let mut commit = m.commit();
        commit.covers = Position { segment: 1, offset: n };
        index.add(&commit).unwrap();
        rows.extend(commit.entries.iter().map(|e| e.row));
        last = commit.entries.last().map_or(last, |e| e.number);
        // proofs are what is large in it
        if last > 0 {
            index.set_proof(last, 1, &vec![n as u8; 700_000]).unwrap();
        }
        index.flush().unwrap();
        is_taken(&index, &format!("flush {n}"));
        if n % 10 == 0 {
            drop(index);
            index = open(&files);
            assert!(index.thrown_away().is_none(), "a close at {n}");
        }
    }
    let longest = len();
    assert!(longest > 12 << 20, "{longest}: too few groups");
    let commit = Commit { erased: rows, covers: Position { segment: 1, offset: 31 }, ..Commit::default() };
    index.add(&commit).unwrap();
    for n in 32..50 {
        index.flush().unwrap();
        is_taken(&index, "after all is erased");
        drop(index);
        index = open(&files);
        assert!(index.thrown_away().is_none(), "a close after all is erased");
        index.add(&Commit { covers: Position { segment: 1, offset: n }, ..Commit::default() }).unwrap();
    }
    println!("{longest} bytes, and {} in the end", len());
    assert!(len() < longest / 2, "it did not get shorter by a group");
    // and it grows again over the groups that were cut off
    for n in 50..60 {
        index.add(&Commit { covers: Position { segment: 1, offset: n }, ..m.commit() }).unwrap();
        index.flush().unwrap();
        is_taken(&index, "after it grew again");
    }
}
