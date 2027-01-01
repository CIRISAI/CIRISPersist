//! The log ends inside a segment that was tidied: the last one is gone, and the two notes that knew of it, `newest-log` and `confirmed`. Then
//! an index that was made for just that end is taken for one from a backup, and every open makes it again and gives a reason that is not so
//! ([`Broke::Older`]), until the log goes on into a new segment. Nothing is lost by that, and what is read is right.
//!
//! How a store gets there: which notes have to be gone, and whether a power cut alone does it, on hosts that keep what they promise and on
//! hosts that do not.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    index::RedbIndex,
    sim::{Disk, Rng, SimFile, SimFiles},
    store::{Broke, Opening, Settings, Store},
    Result,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use store_common::*;

/// The simulated disk, and what it says of itself. `keeps`: what is synced stays.
#[derive(Clone)]
struct Host {
    files: SimFiles,
    keeps: bool,
    says: Durability,
}
struct HostFile(SimFile, bool);

impl Files for Host {
    type File = HostFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<HostFile>> {
        Ok(self.files.open(name, create)?.map(|f| HostFile(f, self.keeps)))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.files.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.files.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.files.free_space()
    }
    fn durability(&self) -> Durability {
        self.says
    }
}

impl File for HostFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        if self.1 {
            self.0.sync()?;
        }
        Ok(())
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

type HostStore = Store<Host, RedbIndex<Host>, ByBytes>;

fn open_on(host: &Host, version: u64, mut set: Settings) -> Result<(HostStore, Opening)> {
    set.log.begin_lost_anew = true;
    Store::open(Arc::new(host.clone()), || set.open_index(host.clone()), ByBytes(version), set)
}

impl Place for Host {
    type Files = Host;
    type Index = RedbIndex<Host>;
    fn open_store(&self, version: u64, set: Settings) -> Result<(On<Self>, Opening)> {
        open_on(self, version, set)
    }
    fn delete_index(&self) -> Result<()> {
        self.files.delete("index")
    }
    fn operations(&self) -> u64 {
        self.files.operations()
    }
}

/// The reasons of three opens, one after another, each closed in order. Nothing: it does not open.
fn reasons(disk: &Disk, says: Durability) -> Option<[Option<Broke>; 3]> {
    let host = Host { files: SimFiles::from_disk(disk.clone(), false), keeps: true, says };
    let mut all = [None, None, None];
    let mut said = vec![];
    for reason in &mut all {
        let (s, opening) = open_on(&host, 1, settings()).ok()?;
        said.push((content(&s).unwrap(), lists(&s).unwrap()));
        s.close().unwrap();
        *reason = opening.index_broke;
    }
    // Whatever the reason: the same answers. (The first may still have had an index that knows what the log has lost.)
    assert!(!stuck(&all) || said[1] == said[2]);
    Some(all)
}

/// It is in that state: the second open and the third say it.
fn stuck(r: &[Option<Broke>; 3]) -> bool {
    r[1] == Some(Broke::Older) && r[2] == Some(Broke::Older)
}

const HOSTS: [&str; 5] = [
    "keeps what it says",
    "a new file's name is not kept, and it says that it is",
    "a name is kept with its file, a deletion may come back (Windows)",
    "keeps nothing for sure, and says so",
    "a new file's name is not kept, and it says so",
];

fn says(which: usize) -> Durability {
    if which > 2 {
        Durability::BestEffort
    } else {
        Durability::Synced
    }
}

fn host(which: usize) -> Host {
    let files = SimFiles::new();
    let files = match which {
        1 | 4 => files.entries_are_not_safe(),
        2 => files.names_by_file(),
        _ => files,
    };
    Host { files, keeps: which != 3, says: says(which) }
}

/// Opened, did not open, got there, and the first that did.
type Part = (u64, u64, u64, Option<String>);

/// `CUTS`: how many workloads for each host, `STEP`: a cut at every so manyth operation. The numbers in PROOF.md are of `CUTS=6 STEP=7`.
#[test]
fn how_often_a_power_cut_gets_there() {
    let seeds = env("CUTS", 1);
    for (which, name) in HOSTS.iter().enumerate() {
        let next = AtomicUsize::new(0);
        let records: Vec<_> = (1..=seeds)
            .map(|seed| {
                let host = host(which);
                let mut run = Run::new(&host, seed, settings(), None).unwrap();
                (0..120).for_each(|_| run.step().unwrap());
                std::mem::forget(run);
                (seed, host.files.record())
            })
            .collect();
        let work: Vec<_> = records
            .iter()
            .flat_map(|(seed, r)| {
                (0..=r.len())
                    .step_by(env("STEP", 61) as usize)
                    .flat_map(move |at| (0..4).map(move |v| (*seed, r, at, v)))
            })
            .collect();
        let part = || {
            let (mut opened, mut refused, mut there, mut first) = (0u64, 0u64, 0u64, None);
            while let Some((seed, r, at, v)) = work.get(next.fetch_add(1, Ordering::Relaxed)) {
                let disk = r.disk(*at, *v, &mut Rng(seed * 1_000_003 + *at as u64 * 7 + v));
                match reasons(&disk, says(which)) {
                    None => refused += 1,
                    Some(why) => {
                        opened += 1;
                        if stuck(&why) {
                            there += 1;
                            first.get_or_insert_with(|| {
                                let logs = disk.0.iter().filter(|(n, _)| !n.contains("bytes/"));
                                let logs: Vec<_> = logs.map(|(n, b)| format!("{n}:{}", b.len())).collect();
                                format!("seed {seed}, after {at} of {}, variant {v}: {}", r.len(), logs.join(" "))
                            });
                        }
                    }
                }
            }
            (opened, refused, there, first)
        };
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let all: Vec<_> = std::thread::scope(|s| {
            let threads: Vec<_> = (0..cores).map(|_| s.spawn(part)).collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let sum = |f: fn(&Part) -> u64| all.iter().map(f).sum::<u64>();
        println!("{name}: {} power cuts opened, {} did not, {} get there", sum(|a| a.0), sum(|a| a.1), sum(|a| a.2));
        all.iter().find_map(|a| a.3.as_ref()).iter().for_each(|f| println!("    first: {f}"));
        assert!(sum(|a| a.0) > 100);
        // a host that keeps what it says does not get there
        assert!(which % 2 == 1 || which == 4 || sum(|a| a.2) == 0, "{name}");
    }
}

/// The scene: segment 1 was tidied, segment 2 was begun and is gone. The two notes are each of the versions that they ever had, or gone.
#[test]
fn which_notes_have_to_be_gone() {
    // whether a segment that was tidied is the last but one is drawn, so several works are tried
    let there: Vec<_> = (1..=6).flat_map(pairs_that_get_there).collect();
    println!("{} pairs in all", there.len());
    // until it is mended; then this test goes, and the exception in `proof_full` with it
    assert!(there.contains(&(0, None, 0, None)) && there.len() > 20, "{}", there.len());
}

/// With which versions of the two notes, since when and how long, an index is called an older one after this work.
fn pairs_that_get_there(seed: u64) -> Vec<(usize, Option<usize>, usize, Option<usize>)> {
    let host = host(0);
    let mut run = Run::new(&host, seed, settings(), None).unwrap();
    (0..120).for_each(|_| run.step().unwrap());
    std::mem::forget(run);
    let record = host.files.record();
    let all: Vec<_> = (0..=record.len()).map(|at| record.killed(at).disk()).collect();
    let has = |d: &Disk, n: &str| d.0.get(n).is_some_and(|b| b.len() > 1024);
    let at = all.iter().position(|d| has(d, "log-00000001-b") && has(d, "log-00000002") && !has(d, "log-00000001"));
    let Some(at) = at else { return vec![] };
    let versions = |note: &str| {
        let mut v: Vec<(usize, Option<Arc<Vec<u8>>>)> = vec![];
        for (when, d) in all[..=at].iter().enumerate() {
            let is = d.0.get(note).cloned();
            if v.iter().all(|(_, had)| *had != is) {
                v.push((when, is));
            }
        }
        v
    };
    let (newest, confirmed) = (versions("newest-log"), versions("confirmed"));
    let mut there = vec![];
    for (i, n) in &newest {
        for (j, c) in &confirmed {
            let mut disk = all[at].clone();
            disk.0.remove("log-00000002");
            for (name, is) in [("newest-log", n), ("confirmed", c)] {
                match is {
                    Some(b) => _ = disk.0.insert(name.to_owned(), b.clone()),
                    None => _ = disk.0.remove(name),
                }
            }
            if stuck(&reasons(&disk, Durability::Synced).unwrap()) {
                let size = |b: &Option<Arc<Vec<u8>>>| b.as_ref().map(|b| b.len());
                there.push((*i, size(n), *j, size(c)));
            }
        }
    }
    println!(
        "work {seed}, after operation {at}: {} versions of newest-log, {} of confirmed; it gets there with {} of the pairs (since when, how long): {there:?}",
        newest.len(), confirmed.len(), there.len()
    );
    there
}
