//! The index in redb on the simulated disk of `sim`, tried by its harness.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    index::{Commit, Fact, Index, MemoryIndex, RedbIndex, Walk},
    sim::{
        harness::{faults, flipped_bits, power_cuts, power_cuts_in, Change, Found, Ledger, Plan, Seen, Subject},
        SimFiles,
    },
    types::Position,
    Error, Result,
};
use index_common::{env, everything, last_number, shifted, Maker};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

const IDS: u64 = 12;
const MOST_STEPS: u64 = 300;
/// What the ledger calls a step in which the file got shorter.
const SHORTER: &str = "the file gets shorter";

type Names = BTreeMap<Vec<u8>, Found>;

enum Step {
    Add(Commit),
    Reset(u64),
    /// Close and open.
    Reopen,
}

/// Random commits, large ones among them, with a flush after some, closes, and one reset.
struct Work {
    /// Each step, what it changes, and whether a flush follows.
    steps: Vec<(Step, Vec<Change>, bool)>,
    /// All that the index says at each commit, by the position it covers and the rule's version.
    said: BTreeMap<(Position, u64), String>,
    cache: usize,
    /// In how many steps the file got shorter.
    shorter: AtomicU64,
}

/// What the harness is told: rows by number and facts by key, each with where it is. The index is not what
/// erases text, so the values are shorter than what the harness looks for in files.
fn names(i: &dyn Index) -> Result<Names> {
    let mut names = Names::new();
    i.feed(0, &mut |h| {
        let found = if h.erased { Found::Erased } else { Found::Value(h.at.offset.to_be_bytes().into()) };
        names.insert([b"r", &h.number.to_be_bytes()[..]].concat(), found);
        Walk::On
    })?;
    for space in [0, 1, 255, 256, u16::MAX] {
        i.facts(space, &[], &mut |key, at| {
            let name = [b"f", &space.to_be_bytes()[..], key].concat();
            names.insert(name, Found::Value(at.offset.to_be_bytes().into()));
            Walk::On
        })?;
    }
    Ok(names)
}

fn changes(before: &Names, after: &Names) -> Vec<Change> {
    let gone = before.keys().filter(|n| !after.contains_key(*n)).map(|n| Change::Delete(n.clone()));
    let new = after.iter().filter(|(n, f)| before.get(*n) != Some(f)).map(|(n, f)| match f {
        Found::Value(v) => Change::Put(n.clone(), v.clone()),
        Found::Erased => Change::Erase(n.clone()),
    });
    gone.chain(new).collect()
}

impl Work {
    fn new(seed: u64, steps: u64, cache: usize) -> Self {
        let mut m = Maker::new(seed, IDS);
        let mut model = MemoryIndex::new();
        let mut w = Work { steps: vec![], said: BTreeMap::new(), cache, shorter: AtomicU64::new(0) };
        w.said.insert(Default::default(), everything(&model, IDS).unwrap());
        for n in 0..steps {
            let before = names(&model).unwrap();
            let step = if n == steps * 2 / 3 {
                m.empty();
                model.reset(1).unwrap();
                Step::Reset(1)
            } else if n % 13 == 12 {
                Step::Reopen
            } else {
                let mut commit = m.commit();
                if n % 9 == 5 {
                    (0..60).for_each(|_| commit.entries.push(m.entry()));
                }
                model.add(&commit).unwrap();
                Step::Add(commit)
            };
            let (at, _, version) = model.covers();
            w.said.insert((at, version), everything(&model, IDS).unwrap());
            w.steps.push((step, changes(&before, &names(&model).unwrap()), m.rng.one_in(3)));
        }
        w
    }

    /// Work that goes on until the file has got shorter in `times` of its steps, whatever the seed is.
    fn until_shorter(seed: u64, cache: usize, times: u64) -> Self {
        for steps in (45..=MOST_STEPS).step_by(15) {
            let work = Work::new(seed, steps, cache);
            let files = SimFiles::new();
            work.work(&files, &Ledger::of(&files)).unwrap();
            if work.shorter.swap(0, Ordering::Relaxed) >= times {
                return work;
            }
        }
        panic!("in {MOST_STEPS} steps the file did not get shorter {times} times");
    }

    /// Does it say what the model said at the commit it says it is at? All of it, not only the names.
    fn right(&self, i: &dyn Index) -> Result<bool> {
        let (at, _, version) = i.covers();
        Ok(self.said.get(&(at, version)) == Some(&everything(i, IDS)?))
    }
}

impl Subject for Work {
    type Store = RedbIndex<SimFiles>;

    fn open(&self, files: &SimFiles) -> Result<Self::Store> {
        RedbIndex::open_with_cache(files.clone(), self.cache)
    }

    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let mut i = self.open(files)?;
        let (mut waiting, mut size) = (0, 0);
        for (step, changes, flush) in &self.steps {
            let mut safe = *flush;
            let from = files.operations();
            match step {
                Step::Add(commit) => {
                    ledger.begin(changes.clone());
                    waiting += 1;
                    i.add(commit)?;
                }
                Step::Reset(version) => {
                    // what was not flushed before it need not be safe
                    ledger.begin(changes.clone());
                    waiting += 1;
                    i.reset(*version)?;
                    safe = true;
                }
                Step::Reopen => {
                    // closing says nothing of an error
                    i.flush()?;
                    let covers = i.covers();
                    drop(i);
                    i = self.open(files)?;
                    // a sync that failed in closing: the index began anew, and a store would read the log again
                    if i.covers() != covers {
                        return Err(Error::Stopped);
                    }
                    safe = true;
                }
            }
            if safe {
                i.flush()?;
                (0..std::mem::take(&mut waiting)).for_each(|_| ledger.confirm());
            }
            let now = files.disk().0.get("index").map_or(0, |f| f.len());
            if now < size && !matches!(step, Step::Reset(_)) {
                self.shorter.fetch_add(1, Ordering::Relaxed);
                ledger.part(SHORTER, from..files.operations());
            }
            size = now;
        }
        Ok(())
    }

    fn look(&self, mut i: Self::Store, files: &SimFiles, _: &[Vec<u8>]) -> Result<Seen> {
        let (found, index_right) = (names(&i)?, self.right(&i)?);
        let mut m = Maker::new(1, IDS);
        m.last = last_number(&i)?;
        let new = Commit {
            entries: vec![m.entry()],
            facts: vec![Fact::Put(3, vec![], m.at())],
            covers: Position { segment: 9999, offset: 1 },
            ..Commit::default()
        };
        i.add(&new)?;
        i.flush()?;
        let after = everything(&i, IDS)?;
        drop(i);
        let takes_a_new_row = everything(&self.open(files)?, IDS)? == after;
        Ok(Seen { found, index_right, takes_a_new_row })
    }
}

/// `CUTS` disks in all; 100,000 take some minutes.
#[test]
fn a_power_cut_leaves_an_earlier_commit_whole() {
    let disks = env("CUTS", 8000);
    for (seed, cache) in [(1, 8 << 20), (2, 0)] {
        let work = Work::until_shorter(seed, cache, 1);
        let report = power_cuts(&work, Plan { seed: shifted(seed), ..Plan::disks(disks / 2) }).unwrap();
        println!("cache {cache}, {} steps: {report}", work.steps.len());
        assert!(report.clean(), "{report}");
        assert!(
            report.disks > disks / 3 && report.different > disks / 8 && report.second_cuts > disks / 40,
            "{report}"
        );
        // a cut that loses nothing leaves one disk for each operation
        assert!(report.different > 2 * report.operations, "too few cuts lost something: {report}");
        let around = Plan { seed: shifted(seed + 9), ..Plan::disks(disks / 8) };
        let report = power_cuts_in(&work, around, SHORTER, &SimFiles::new).unwrap();
        println!("around a file getting shorter {} times: {report}", work.shorter.load(Ordering::Relaxed));
        assert!(report.clean(), "{report}");
        // 3.6 to 16 for each operation under sixteen shifts, and one at the most if no cut loses anything
        assert!(report.different > 2 * report.operations, "too few cuts there lost something: {report}");
    }
}

/// After a failed sync the index begins anew, and that alone may cost what was safe.
#[test]
fn a_fault_leaves_an_earlier_commit_whole() {
    let report = faults(&Work::new(3, 14, 8 << 20), 1).unwrap();
    println!("{report}");
    let asked = [report.does_not_open, report.panics, report.wrong_bytes, report.missing_before_a_later_one];
    assert_eq!(asked, [0; 4], "{report}");
    assert_eq!([report.half_a_commit, report.index_wrong, report.takes_no_new_row], [0; 3], "{report}");
    assert_eq!(report.a_call_fails, 0, "{report}");
    assert!(report.disks > 400 && report.confirmed_lost > 10, "too few syncs failed: {report}");
}

/// What is damaged is an error, a new index or, for its newest head, the commit before: never another answer.
/// The harness calls that commit before "something erased is back"; the log says the rest of it.
#[test]
fn a_flipped_bit_is_found_out() {
    let report = flipped_bits(&Work::new(4, 30, 0), env("FLIPS", 2000), 7).unwrap();
    println!("{report}");
    assert!(report.does_not_open + report.a_call_fails > report.disks / 5, "{report}");
    assert_eq!([report.panics, report.wrong_bytes], [0; 2], "{report}");
    assert_eq!([report.half_a_commit, report.index_wrong, report.missing_before_a_later_one], [0; 3], "{report}");
}
