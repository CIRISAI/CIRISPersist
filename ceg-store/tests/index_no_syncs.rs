//! A volume that keeps no sync, which is not what the index is built for (`src/index/blocks.rs`): what a power cut leaves
//! there is any mix of what was written. How often is redb given a mix, how often does it panic, and does the process end?
//!
//! `cargo test --release --test index_no_syncs -- --ignored --nocapture`; `SEEDS=120` for more. Each part of the work is done
//! in a process of its own, for one that aborts takes the count with it.
#![cfg(all(feature = "redb", unix))]
mod index_common;
use ceg_store::{
    files::{Durability, File, Files},
    index::{Index, Line, MemoryIndex, RedbIndex},
    sim::{Disk, Rng, SimFile, SimFiles},
    types::Position,
    Result,
};
use index_common::{env, lines, Maker};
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

/// What was found, in one word.
fn look(disk: Disk, states: &States) -> &'static str {
    let files = SimFiles::from_disk(disk, false);
    let Ok(opened) = catch_unwind(AssertUnwindSafe(|| RedbIndex::open(files))) else {
        return "a panic out of the open";
    };
    let Ok(index) = opened else { return "does not open" };
    if index.covers() == Default::default() {
        return "begun anew";
    }
    let read = catch_unwind(AssertUnwindSafe(|| lines(&index).map(|l| states.get(&index.covers()) == Some(&l))));
    let closed = catch_unwind(AssertUnwindSafe(|| drop(index)));
    match (read, closed) {
        (Err(_), _) => "a panic in a read",
        (_, Err(_)) => "a panic in closing",
        (Ok(Err(_)), _) => "damage found when read",
        (Ok(Ok(true)), _) => "a state that was",
        (Ok(Ok(false)), _) => "WRONG",
    }
}

/// One seed, from a cut on. A line for each disk before it is looked at, and one after.
#[test]
#[ignore = "started by the one below"]
fn a_part() {
    let Ok(damaged) = std::env::var("DAMAGED") else { return };
    let (seed, from) = (env("SEED", 1), env("FROM", 0));
    let files = SimFiles::new();
    let mut index = RedbIndex::open(NoSyncs(files.clone(), env("ONE_OF", 7), Arc::default())).unwrap();
    let (mut model, mut m, mut states) = (MemoryIndex::default(), Maker::new(seed, 60), States::new());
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
    let record = files.record();
    std::panic::set_hook(Box::new(|_| ()));
    let mut out = std::fs::OpenOptions::new().append(true).open(std::env::var("OUT").unwrap()).unwrap();
    for n in from..(record.len() * 4) as u64 {
        let mut rng = Rng(n.wrapping_mul(0x9E37_79B9) + seed);
        let mut disk = record.disk(n as usize / 4, 2 + n % 4, &mut rng);
        let Some(b) = disk.0.get_mut("index").map(Arc::make_mut).filter(|b| b.len() > 8192) else { continue };
        if damaged == "1" {
            b[4096 * (n as usize % 2) + 76] ^= 8;
        }
        writeln!(out, "at {n}").unwrap();
        writeln!(out, "{}", look(disk, &states)).unwrap();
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
            count.values().sum::<u64>()
        );
    }
    let _ = std::fs::remove_file(out);
}
