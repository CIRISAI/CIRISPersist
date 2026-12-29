//! The file of the index is damaged on the disk, again and again, while the store works. The store makes the index again and goes
//! on: each change is there once or not at all, what was confirmed is there after a power cut or an error of the disk at
//! any operation, and nothing is kept twice.
//!
//! `CUTS=100000 FAULTS=1 cargo test --release --test proof_broken -- --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    sim::{
        harness::{faults, power_cuts, Ledger, Plan, Report, Seen, Subject},
        Rng, SimFiles,
    },
    store::{Settings, Text},
    types::Put,
    Error, Result,
};
use std::{
    collections::HashSet,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};
use store_common::*;

/// The common work, with no part of the index in memory, so that the damage is met.
struct Broken {
    work: Work,
    /// How often the store made its index again while it ran, in all runs.
    again: AtomicU64,
    may_fail: bool,
}

impl Broken {
    fn new(seed: u64, may_fail: bool) -> Self {
        let mut work = Work::strict(seed, 0);
        work.settings = Settings { index_cache: Some(0), ..settings() };
        Broken { work, again: AtomicU64::new(0), may_fail }
    }
}

impl Subject for Broken {
    type Store = Sim;
    fn open(&self, files: &SimFiles) -> Result<Sim> {
        self.work.open(files)
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let mut rng = Rng(self.work.seed);
        let mut run = Run::new(files, self.work.seed, self.work.settings, Some(ledger))?;
        let mut told = 0;
        // a plain run is short
        let long = ["CUTS", "FAULTS"].iter().any(|v| std::env::var(v).is_ok());
        for step in 0..if long { 2 * KINDS.len() } else { 9 } {
            // every third time some blocks of the index are hurt, in its middle or at its beginning
            if step % 3 == 2 {
                // the host has read the news, and says that the index may be made again as often as before
                run.store().index_try_again();
                let len = files.disk().0.get("index").map_or(0, |i| i.len() as u64);
                for _ in 0..if len > 8192 { 12 } else { 0 } {
                    files.damage("index", 8192 + rng.below(len - 8192), rng.next() as u8);
                }
            }
            match run.step() {
                // the step that failed may have closed the store
                Err(_) if self.may_fail => return Ok(()),
                done => done?,
            }
            // a step may close the store, and the news go with it
            let news = run.store().index_news();
            if news.len() > told {
                self.again.fetch_add(
                    news.iter().filter(|n| n.made_again == Some(true)).count() as u64 - told as u64,
                    Relaxed,
                );
            }
            told = news.len();
        }
        Ok(())
    }
    fn look(&self, store: Sim, files: &SimFiles, begun: &[Vec<u8>]) -> Result<Seen> {
        // a statement is put once in this work: it is in the feed once, and in the log once
        let held = store.feed(0, usize::MAX)?;
        let mut seen = HashSet::new();
        if !held.iter().all(|h| seen.insert(h.statement)) {
            return Err(Error::Invalid("a statement is in the feed twice"));
        }
        let disk = files.disk();
        let logs = disk.0.iter().filter(|f| f.0.starts_with("log-0") && f.1.len() > 1024);
        let mut records = HashSet::new();
        for (name, bytes) in logs.filter(|f| !(f.0.ends_with("-b") && disk.0.contains_key(f.0.trim_end_matches("-b"))))
        {
            for r in raw_records(name, bytes).into_iter().filter(|r| r.kind == 1) {
                if !records.insert(r.fields[16..48].to_vec()) {
                    return Err(Error::Invalid("a statement is in the log twice"));
                }
            }
        }
        self.work.look(store, files, begun)
    }
}

#[test]
fn a_cut_while_the_index_breaks_and_is_made_again() {
    let cuts = env("CUTS", 1500);
    let (mut all, mut again) = (Report::default(), 0);
    let mut seed = 0;
    while all.disks < cuts {
        let t = std::time::Instant::now();
        seed += 1;
        let work = Broken::new(seed, false);
        let r = power_cuts(&work, Plan { seed, ..Plan::disks(1500) }).unwrap();
        assert!(r.clean(), "seed {seed}: {r}");
        println!("seed {seed}: {r}, {:.0?}", t.elapsed());
        again += work.again.into_inner();
        (all.disks, all.second_cuts, all.operations) =
            (all.disks + r.disks, all.second_cuts + r.second_cuts, all.operations + r.operations);
    }
    println!("{} disks, {} of a second cut, {} operations of {seed} workloads; the index was made again {again} times while the store ran: nothing wrong", all.disks, all.second_cuts, all.operations);
    assert!(again > 0);
}

/// And the disk gives an error, or is full, at every operation.
#[test]
fn a_fault_while_the_index_breaks_and_is_made_again() {
    for seed in 1..=env("FAULTS", 1) {
        let work = Broken::new(seed, true);
        let r = faults(&work, 2).unwrap();
        println!("seed {seed}: {r}; the index was made again {} times", work.again.load(Relaxed));
        assert!(r.clean(), "seed {seed}: {r}");
    }
}

/// The index breaks again and again, or the disk is full, so it is given up. A caller has places from before a tidying and reads them. The
/// statements are whole: the store may say that it cannot look them up without its index, but not that they are damaged.
#[test]
#[ignore = "fails on f78a9b2f, as the words of `Store::read` say: without an index a place from before a tidying reads \"damaged\""]
fn a_whole_statement_is_not_called_damaged_because_the_index_is_gone() {
    let set = Settings { index_cache: Some(0), ..settings() };
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, set).unwrap();
    let mut rng = Rng(1);
    for n in 0..12 {
        let bytes = statement(&[1], &[2], 1, 1, &text(&mut rng, 600));
        s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
    }
    s.erase(&id(100)).unwrap();
    let held = s.feed(0, 99).unwrap();
    assert!(s.tidy(1).unwrap());
    // every block of the index is hurt, each time that it was made again, until the store gives it up
    let mut broken = Ok(None);
    for _ in 0..5 {
        let len = files.disk().0["index"].len() as u64;
        (0..len / 4096).for_each(|block| _ = files.damage("index", block * 4096 + 100, 1));
        broken = s.statement(&id(1)).map(|v| v.map(drop));
        if broken.is_err() {
            break;
        }
    }
    println!("a statement by its id: {broken:?}; {} times made again", s.index_news().len());
    assert!(matches!(broken, Err(Error::IndexBroken)));
    let mut said = std::collections::BTreeMap::<String, u32>::new();
    for h in &held {
        let read = s.read(h).map(|v| match v.text {
            Text::Whole(_) => "whole",
            Text::Erased => "erased",
            Text::Damaged => "damaged",
        });
        *said.entry(format!("{read:?}")).or_default() += 1;
    }
    println!("read by the places from before: {said:?}");
    assert!(!said.contains_key("Ok(\"damaged\")"), "{said:?}");
}
