//! Box 1 of step 1 where several threads are at work: one changes the store, one tidies all the time, one reads
//! all the time, and the power goes.
//!
//! The work is another one each time, for the threads take turns as they like. So nothing here can be run again
//! by its seed; a wrong disk is told of with its operation, and the record is what it was cut from.
//!
//! `CUTS=100000 cargo test --release --test proof_beside -- --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change as Fact,
    sim::{
        harness::{faults, power_cuts, power_cuts_in, Change, Ledger, Plan, Report, Seen, Subject},
        SimFiles,
    },
    store::{Broke, Text},
    types::{Id, Put},
    Error, Result,
};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::SeqCst},
        Mutex,
    },
    time::{Duration, Instant},
};
use store_common::*;

const BOTH: &str = "an erasure in both files";

/// A statement as the reader must find it: its text, the commit that put it, the row, the commit that erased it.
struct Voice {
    text: Vec<u8>,
    put: usize,
    row: Id,
    erased: Option<usize>,
}

struct Beside {
    seed: u64,
    changes: usize,
    /// Segments tidied, erasures that wrote into both files of a segment, reads, and commits that the reader saw
    /// before the writer had the word.
    tidied: AtomicUsize,
    both: AtomicUsize,
    reads: AtomicUsize,
    early: AtomicUsize,
}

/// The files of statements in which one of these is, of those whose name begins so. The last sixteen bytes of each are drawn at random, and are in no other.
fn files_with(files: &SimFiles, begins: &str, texts: &[Vec<u8>]) -> Vec<String> {
    let has = |b: &[u8]| texts.iter().any(|t| b.windows(16).any(|w| w == &t[t.len() - 16..]));
    let logs = files.disk().0.into_iter().filter(|(name, b)| name.starts_with(begins) && has(b));
    logs.map(|(name, _)| name).collect()
}

/// Is one of these a segment and another its copy?
fn are_twins(files: &[String]) -> bool {
    files.iter().filter_map(|n| n.strip_suffix("-b")).any(|of| files.iter().any(|n| n == of))
}

impl Beside {
    fn new(seed: u64, changes: usize) -> Self {
        let (tidied, both, reads, early) = Default::default();
        Beside { seed, changes, tidied, both, reads, early }
    }

    fn change(
        &self,
        s: &Sim,
        files: &SimFiles,
        ledger: &Ledger,
        all: &Mutex<BTreeMap<Id, Voice>>,
        at: &AtomicU32,
    ) -> Result<()> {
        let mut rng = seeded(self.seed);
        let mut erased_in = None;
        for commit in 1..=self.changes {
            let from = files.operations();
            // Enough for some segments first; then two of three changes erase. The first makes a segment worth a tidying, and the second is of the same
            // segment while that is copied: left to themselves the threads met once in up to 2,550 workloads, and on one machine not in 10,000.
            if commit > 20 && commit % 3 != 2 {
                let live: Vec<_> = s.feed(0, usize::MAX)?.into_iter().filter(|h| !h.erased).collect();
                let again: Option<u32> = erased_in.take().filter(|_| commit % 3 == 1);
                let now = again.unwrap_or_else(|| at.load(SeqCst));
                let of_it: Vec<_> = live.iter().filter(|h| h.at.segment == now).collect();
                let chosen = of_it.first().copied().or(live.first()).map(|h| (h.row, h.statement, h.at.segment));
                let Some((row, one, segment)) = chosen else {
                    ledger.begin(vec![]);
                    ledger.shown(commit);
                    continue;
                };
                erased_in = Some(segment);
                // every second time one statement alone
                let alone = commit % 6 == 0 || again.is_some();
                let (mut gone, mut texts) = (vec![], vec![]);
                let goes = |s: &Id, v: &Voice| v.row == row && v.erased.is_none() && (!alone || *s == one);
                for (statement, v) in all.lock().unwrap().iter_mut().filter(|(s, v)| goes(s, v)) {
                    v.erased = Some(commit);
                    gone.push(Change::Erase(voice_name(statement)));
                    texts.push(v.text.clone());
                }
                ledger.begin(gone);
                // the second is made when its text is in both files, if that comes about in a while; on one processor nothing does while this waits
                let waits = again == Some(segment) && std::thread::available_parallelism().is_ok_and(|n| n.get() > 1);
                let until = Instant::now() + Duration::from_millis(5 * u64::from(waits));
                let had = loop {
                    let had = files_with(files, &format!("log-{segment:08}"), &texts);
                    if are_twins(&had) || Instant::now() >= until {
                        break had;
                    }
                    std::thread::yield_now();
                };
                match alone {
                    true => _ = s.erase_voice(&one)?,
                    false => _ = s.erase(&row)?,
                }
                let to = files.operations();
                let left = files_with(files, "log-", &texts);
                assert!(left.is_empty(), "what was erased is still in {left:?}; before that it was in {had:?}");
                // the segment and its copy had it, and both are there yet: it was overwritten in both
                let there = files.disk().0;
                let both = |name: &str| had.iter().any(|n| n == name) && there.contains_key(name);
                if had.iter().any(|n| there.contains_key(n) && n.strip_suffix("-b").is_some_and(both)) {
                    ledger.part(BOTH, from..to);
                    self.both.fetch_add(1, SeqCst);
                }
            } else if commit % 7 == 5 {
                let (key, len) = ([b'k', rng.below(3) as u8], 1 + rng.below(700));
                let value = text(&mut rng, len);
                ledger.begin(vec![Change::Put(fact_name(1, &key), value.clone())]);
                s.change(&[Fact { space: 1, key: &key, value: Some(&value) }])?;
            } else {
                let puts: Vec<_> = (0..1 + rng.below(3))
                    .map(|i| (id((commit as u64) << 8 | i), id(1 << 40 | rng.below(60)), random_statement(&mut rng)))
                    .collect();
                for (statement, row, text) in &puts {
                    let voice = Voice { text: text.clone(), put: commit, row: *row, erased: None };
                    all.lock().unwrap().insert(*statement, voice);
                }
                ledger.begin(puts.iter().map(|p| Change::Put(voice_name(&p.0), p.2.clone())).collect());
                let puts: Vec<_> =
                    puts.iter().map(|p| Put { statement: p.0, row: p.1, first_held: 1, bytes: &p.2 }).collect();
                s.put(&puts)?;
            }
            ledger.shown(commit);
            if commit % 4 == 0 {
                // no part of the ledger: proofs may be lost
                let mut held = s.feed(0, usize::MAX)?;
                held.retain(|h| !h.erased);
                set_some_proofs(s, &held.split_off(held.len().saturating_sub(4)), commit as u64)?;
            }
        }
        Ok(())
    }

    /// What is seen must be right, and must be there after a cut from now on.
    fn read(&self, s: &Sim, ledger: &Ledger, all: &Mutex<BTreeMap<Id, Voice>>, seen: &mut usize) -> Result<()> {
        for held in s.feed(0, usize::MAX)? {
            let read = s.read(&held)?.text;
            self.reads.fetch_add(1, SeqCst);
            let all = all.lock().unwrap();
            let v = &all[&held.statement];
            let commit = match read {
                Text::Whole(b) => {
                    assert!(b == v.text, "another text");
                    v.put
                }
                // Not told of: a reader may see it while the text is still being overwritten. That it stays erased is
                // in `store_threads.rs`; that the text is gone is promised to whoever erased it.
                Text::Erased => {
                    assert!(v.erased.is_some(), "erased by nobody");
                    continue;
                }
                // an erasure that failed half way stops the store, and nothing else can do this to a statement
                Text::Damaged => {
                    let reason = s.is_stopped() && v.erased.is_some();
                    assert!(reason, "a statement is damaged that nobody erases: {:?}, {:?}", held.at, s.index_news());
                    return Err(Error::Stopped);
                }
            };
            drop(all);
            if commit > *seen {
                *seen = commit;
                self.early.fetch_add(ledger.shown(commit).into(), SeqCst);
            }
        }
        Ok(())
    }
}

impl Subject for Beside {
    type Store = Sim;
    fn open(&self, files: &SimFiles) -> Result<Sim> {
        Work::strict(1, 1).open(files)
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let s = open(files)?.0;
        let (all, done, at) = (Mutex::default(), AtomicBool::new(false), AtomicU32::new(0));
        // an error of a thread beside is only right in a store with a fault
        let ends = |e: Error| match (e, s.is_stopped()) {
            (_, true) | (Error::Io(_) | Error::Full, _) => {}
            // the index is given up only where the disk stays full: any other fault comes once, and it is made again
            (Error::IndexBroken, _) if s.index_news().iter().any(|n| n.why == Broke::Full) => {}
            (e, false) => panic!("an error with no reason: {e}"),
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(SeqCst) && !s.is_stopped() {
                    for n in 1..s.segments() {
                        at.store(n, SeqCst);
                        match s.tidy(n) {
                            Ok(tidied) => _ = self.tidied.fetch_add(tidied.into(), SeqCst),
                            Err(e) => ends(e),
                        }
                    }
                    s.tidy_facts(false).map_or_else(ends, drop);
                }
            });
            scope.spawn(|| {
                let mut seen = 0;
                while !done.load(SeqCst) && !s.is_stopped() {
                    self.read(&s, ledger, &all, &mut seen).unwrap_or_else(ends);
                }
            });
            // also after a panic the others must end
            struct Done<'a>(&'a AtomicBool);
            impl Drop for Done<'_> {
                fn drop(&mut self) {
                    self.0.store(true, SeqCst);
                }
            }
            let _done = Done(&done);
            self.change(&s, files, ledger, &all, &at)
        })
    }
    fn look(&self, store: Sim, files: &SimFiles, names: &[Vec<u8>]) -> Result<Seen> {
        Work::strict(1, 1).look(store, files, names)
    }
}

/// So many disks, of as many workloads as it takes; `part` where there is one.
fn cut(part: Option<&str>, disks: u64) {
    // four disks or more for each operation, for the opening is cut after every fourth
    let (changes, each) = match part {
        Some(_) if disks < 5000 => (45, 1100),
        None if disks < 5000 => (40, 4000),
        Some(_) => (80, (disks / 60).max(3000)),
        None => (80, (disks / 60).max(9000)),
    };
    let (mut all, mut seed) = (Report::default(), 0);
    let (mut tidied, mut both, mut reads, mut early) = (0, 0, 0, 0);
    // until the threads have met
    while all.disks < disks || tidied == 0 || reads == 0 || all.second_cuts == 0 || part.is_some() && both == 0 {
        seed += 1;
        assert!(seed < 10_000, "too few");
        let (b, plan) = (Beside::new(seed, changes), Plan { seed, ..Plan::disks(each) });
        let disk = || any_disk(seed);
        let r = match part {
            Some(part) => power_cuts_in(&b, plan, part, &disk),
            None => power_cuts(&b, plan),
        };
        let r = match r {
            // the threads did not meet this time
            Err(Error::Invalid("the work has no such part")) => continue,
            r => r.unwrap(),
        };
        assert!(r.clean(), "{part:?}, seed {seed}: {r}");
        all.disks += r.disks;
        all.second_cuts += r.second_cuts;
        all.operations += r.operations;
        tidied += b.tidied.load(SeqCst);
        both += b.both.load(SeqCst);
        reads += b.reads.load(SeqCst);
        early += b.early.load(SeqCst);
    }
    println!(
        "{}: {} disks, {} of a second cut, from {} operations of {seed} workloads: nothing wrong; {tidied} segments \
         tidied, {both} erasures in both files, {reads} statements read, {early} commits seen before they were confirmed",
        part.unwrap_or("all of it"),
        all.disks,
        all.second_cuts,
        all.operations
    );
}

#[test]
fn a_cut_while_three_threads_work() {
    cut(None, env("CUTS", 1000));
}

/// What is erased while its segment is written anew: gone from both files, whenever the power goes.
#[test]
fn a_cut_in_an_erasure_beside_a_tidying() {
    cut(Some(BOTH), env("CUTS", 1000));
}

/// Whichever of the three meets the fault.
#[test]
fn a_fault_while_three_threads_work() {
    for seed in 1..=env("FAULTS", 1) {
        let b = Beside::new(seed, env("FAULTS", 0).min(1) as usize * 25 + 25);
        let r = faults(&b, 1).unwrap();
        println!("a fault, seed {seed}: {r}; {b}", b = b.tidied.load(SeqCst));
        assert!(r.clean(), "{r}");
    }
}
