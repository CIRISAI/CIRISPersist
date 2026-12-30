//! The index's file gets shorter after the last sync of redb's commit. Wherever a process ends or the power goes from there on, the
//! index is as it was, also for an open that compares all sums (`src/index/blocks.rs`), and it grows again.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    files::{Durability, Files},
    index::{Index, RedbIndex},
    sim::{Disk, Rng, SimFile, SimFiles},
    types::Position,
    Result,
};
use index_common::{env, everything, last_number, shifted, Maker};

/// It says of itself that it promises nothing, and keeps all: an open compares.
#[derive(Clone)]
struct Compares(SimFiles);
impl Files for Compares {
    type File = SimFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<SimFile>> {
        self.0.open(name, create)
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
type I = RedbIndex<Compares>;

const BLOCK: u64 = 4096;
const GROUP: u64 = 4 << 20;
const IDS: u64 = 60;

fn open(disk: Disk) -> (I, SimFiles) {
    let files = SimFiles::from_disk(disk, false);
    (RedbIndex::open(Compares(files.clone())).unwrap(), files)
}

fn size(files: &SimFiles) -> u64 {
    files.disk().0.get("index").map_or(0, |b| b.len() as u64)
}

/// How long the newest whole head says that the file is.
fn said(disk: &Disk) -> u64 {
    let b = &disk.0["index"];
    let n = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let sum = |at: usize| {
        let mut h = crc32fast::Hasher::new();
        h.update(&b[at..at + 24]);
        h.update(&b[at + 28..at + 512]);
        h.finalize() == n(at + 24) as u32
    };
    let newest = [0, 4096].into_iter().filter(|at| sum(*at)).max_by_key(|at| n(at + 8)).unwrap();
    // each 1024 blocks have one before them with their sums, and block 0 is in the heads
    let blocks = n(newest + 16) / BLOCK - 1;
    BLOCK * (2 + blocks + blocks.div_ceil(1024))
}

/// An index that grows over some groups of 4 MB and then loses nearly all, again and again.
struct Work {
    m: Maker,
    rows: Vec<[u8; 32]>,
    at: u32,
}

impl Work {
    fn new(seed: u64) -> Self {
        Work { m: Maker::new(seed, IDS), rows: vec![], at: 0 }
    }
    /// One commit without its flush. `grow`: with a large proof, else what there is is erased.
    fn step(&mut self, i: &mut I, grow: bool) {
        self.at += 1;
        let mut commit = self.m.commit();
        commit.covers = Position { segment: 1, offset: self.at };
        if grow {
            commit.entries.push(self.m.entry());
            self.rows.extend(commit.entries.iter().map(|e| e.row));
        } else {
            commit.entries.clear();
            commit.erased = std::mem::take(&mut self.rows);
        }
        i.add(&commit).unwrap();
        if grow {
            let len = 300_000 + self.m.rng.to(1_500_000) as usize;
            i.set_proof(self.m.last, 1, &vec![self.at as u8; len]).unwrap();
        }
    }
    /// In turns: a stretch that grows, and one in which all goes and the file follows, by half of what is free each time.
    fn grows(n: u64) -> bool {
        n % 20 < 10
    }
}

/// The index is taken by an open that compares, says all it said, grows again, and is taken again.
fn holds(disk: Disk, now: &str, covers: (Position, Position, u64), what: &str) {
    let (mut i, files) = open(disk);
    assert!(i.thrown_away().is_none(), "{what}: {:?}", i.thrown_away());
    assert_eq!(i.covers(), covers, "{what}");
    assert!(everything(&i, IDS).unwrap() == now, "{what}: it says something else");
    let mut again = Work { at: 1 << 20, ..Work::new(99) };
    again.m.last = last_number(&i).unwrap();
    for _ in 0..5 {
        again.step(&mut i, true);
    }
    i.flush().unwrap();
    let now = everything(&i, IDS).unwrap();
    // killed there
    let (again, _) = open(files.disk());
    assert!(again.thrown_away().is_none(), "{what}, after it grew again: {:?}", again.thrown_away());
    assert_eq!(again.covers(), i.covers(), "{what}, after it grew again");
    assert!(everything(&again, IDS).unwrap() == now, "{what}, after it grew again");
}

/// A flush has returned and the process is killed: nothing is lost, whatever the flush did last.
#[test]
fn a_kill_behind_any_flush_costs_nothing() {
    let (mut flushes, mut shorter, mut groups) = (0, 0, 0);
    for seed in 1..=env("SEEDS", 6) {
        let (mut i, files) = open(Disk::default());
        let mut work = Work::new(seed);
        for n in 0..60 {
            let before = size(&files);
            work.step(&mut i, Work::grows(n));
            i.flush().unwrap();
            flushes += 1;
            shorter += u64::from(size(&files) < before);
            groups += u64::from(size(&files) / GROUP < before / GROUP);
            let (copy, _) = open(files.disk());
            assert!(copy.thrown_away().is_none(), "seed {seed}, flush {n}: {:?}", copy.thrown_away());
            assert_eq!(copy.covers(), i.covers(), "seed {seed}, flush {n}");
        }
    }
    println!("{flushes} flushes, {shorter} made the file shorter, {groups} by a group of 4 MB");
    // 16 to 38 under 16 shifts, and 0 if what goes stays
    assert!(groups >= 8, "too few got shorter by a group");
}

/// The three orders in which head and file can be found, and never the fourth, a file shorter than its head says. Each cut from
/// the last sync of redb's commit on: the head that says the new length is written, it is synced, the file is cut.
#[test]
fn a_cut_around_a_shorter_file_costs_nothing() {
    let (mut cuts, mut lost, mut openings, mut orders) = (0, 0, 0, [0; 4]);
    // as many workloads as it takes, whatever `SHIFT` is
    let (times, mut shorter, mut seed) = (env("TIMES", 8), 0, 0);
    while shorter < times {
        seed += 1;
        assert!(seed <= 4 * times, "{seed} workloads, and the file got shorter {shorter} times");
        let files = SimFiles::new();
        let mut i = RedbIndex::open(Compares(files.clone())).unwrap();
        let mut work = Work::new(seed);
        for n in 0..40 {
            let (before, from) = (size(&files), files.operations() as usize);
            work.step(&mut i, Work::grows(n));
            i.flush().unwrap();
            if size(&files) >= before || shorter == times {
                continue;
            }
            shorter += 1;
            let (record, now) = (files.record(), everything(&i, IDS).unwrap());
            let long = |done: usize| size(&record.killed(done));
            // the operation that made it shorter
            let cut = (from..record.len()).find(|n| long(n + 1) < long(*n)).unwrap();
            for done in cut - 2..=record.len() {
                for variant in 0..4 {
                    let disk = record.disk(done, variant, &mut Rng(shifted(variant)));
                    let what = format!("seed {seed}, flush {n}, {done} operations (the cut is {cut}), disk {variant}");
                    let (head, file) = (said(&disk), disk.0["index"].len() as u64);
                    let end = size(&files);
                    cuts += 1;
                    lost += u64::from(disk != record.disk(done, 1, &mut Rng(1)));
                    orders[usize::from(head == end) + 2 * usize::from(file == end)] += 1;
                    assert!(head == end || file > end, "{what}: the file is shorter than its head says");
                    // the next open cuts it, and may be killed over that too
                    if variant == 1 && head < file {
                        let opening = SimFiles::from_disk(disk.clone(), true);
                        // without its closing, which is a flush like another
                        let opened = RedbIndex::open(Compares(opening.clone())).unwrap();
                        let record = opening.record();
                        drop(opened);
                        for done in 0..=record.len() {
                            openings += 1;
                            let what = format!("{what}, {done} operations of the next open");
                            holds(record.killed(done).disk(), &now, i.covers(), &what);
                        }
                    }
                    holds(disk, &now, i.covers(), &what);
                }
            }
        }
    }
    let [old, not_cut, _, new] = orders;
    println!(
        "{cuts} cuts around {shorter} shorter files, {lost} lost something: before its head {old}, before the cut {not_cut}, \
         behind both {new}; {openings} kills in the next open"
    );
    // 16 to 48 under 16 shifts, and 0 if a cut loses nothing
    assert!(lost >= times, "{lost} of {cuts} lost something");
    // each has at least the disk that lost nothing
    assert!([old, not_cut, new].iter().all(|n| *n >= times), "an order that was not met");
}
