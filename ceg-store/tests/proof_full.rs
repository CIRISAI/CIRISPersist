//! A full disk refuses what does not fit, and no more: the same store takes the next change when there is room, nobody opens it
//! again. Everything confirmed is there all the time, and nothing of what was refused, also if the power goes while the store
//! takes back what it had written of it.
//!
//! `FULL=1 cargo test --release --test proof_full -- --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    sim::{
        harness::{power_cuts_in, Ledger, Plan, Seen, Subject},
        Fault, SimFiles,
    },
    types::Put,
    Error, Result,
};
use std::{collections::BTreeMap, sync::Mutex};
use store_common::*;

const STEPS: usize = 2 * KINDS.len() + 6;
/// From before the change that was refused until some changes after it are done.
const PART: &str = "a full disk";

/// The work of [`Work`], on a disk that is full from some operation on. When a change is refused there is room again soon, and
/// the work goes on with the same store.
struct GoesOn {
    work: Work,
    seen: Mutex<Counts>,
}

#[derive(Default, Debug)]
struct Counts {
    /// By what was refused.
    refused: BTreeMap<String, u64>,
    /// A change after it, on the disk that is still full, said something else than that it is full.
    another_error: BTreeMap<String, u64>,
    /// The store has stopped, and the first such.
    stopped: BTreeMap<String, u64>,
    /// Something is not as it was before the change that was refused.
    other: BTreeMap<String, u64>,
    /// The close or the open was refused, and an open with room again was needed: there was no store that could go on.
    opened: u64,
}

impl GoesOn {
    fn new(seed: u64) -> Self {
        GoesOn { work: Work::strict(seed, STEPS), seen: Default::default() }
    }
    fn count(&self, of: impl FnOnce(&mut Counts) -> &mut BTreeMap<String, u64>, what: String) {
        *of(&mut self.seen.lock().unwrap()).entry(what).or_default() += 1;
    }
}

impl Subject for GoesOn {
    type Store = Sim;
    fn open(&self, files: &SimFiles) -> Result<Sim> {
        self.work.open(files)
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let mut run = Run::new(files, self.work.seed, self.work.settings, Some(ledger))?;
        run.goes_on = true;
        let mut until = None;
        for step in 0..self.work.steps {
            let from = files.operations();
            let what = if step % 2 == 0 { "put".to_owned() } else { format!("{:?}", KINDS[step / 2 % KINDS.len()]) };
            match run.step() {
                Ok(()) => {}
                Err(Error::Full) => {
                    self.count(|c| &mut c.refused, what.clone());
                    until = until.or(Some((from, step + 3)));
                    if !run.is_open() {
                        files.heal();
                        self.seen.lock().unwrap().opened += 1;
                        run.open_again()?;
                        continue;
                    }
                    self.while_it_is_full(&run, &what)?;
                    files.heal();
                    if run.store().is_stopped() {
                        // counted, and the rest is another store's
                        run.open_again()?;
                    }
                }
                // the index did not fit either, and it was given up: there is room again
                Err(Error::IndexBroken) => {
                    files.heal();
                    run.store().index_try_again();
                }
                Err(e) => return Err(e),
            }
            if let Some((from, _)) = until.filter(|u| u.1 == step) {
                ledger.part(PART, from..files.operations());
                until = None;
            }
        }
        if let Some((from, _)) = until {
            ledger.part(PART, from..files.operations());
        }
        files.heal();
        run.store().index_try_again();
        match content(run.store())? == run.truth.names() && index_is_right(run.store(), files.disk(), run.settings)? {
            true => {}
            false => self.count(|c| &mut c.other, "at the end of the work".to_owned()),
        }
        Ok(())
    }
    fn look(&self, store: Sim, files: &SimFiles, names: &[Vec<u8>]) -> Result<Seen> {
        self.work.look(store, files, names)
    }
}

impl GoesOn {
    fn while_it_is_full(&self, run: &Run, what: &str) -> Result<()> {
        let s = run.store();
        let right = |when: &str| match content(s) {
            Ok(is) if is == run.truth.names() => {}
            Ok(_) => self.count(|c| &mut c.other, format!("{what}, {when}")),
            // made again when there is room
            Err(Error::IndexBroken) => {}
            Err(e) => self.count(|c| &mut c.other, format!("{what}, {when}: {e}")),
        };
        right("after it");
        if s.is_stopped() {
            self.count(|c| &mut c.stopped, what.to_owned());
        }
        // what does not fit is refused as often as it is tried, always for the same reason
        let bytes = vec![0; 40 << 10];
        for _ in 0..2 {
            let new = Put { statement: id(1 << 55), row: id(1 << 55), first_held: 1, bytes: &bytes };
            match s.put(&[new]) {
                Err(Error::Full) => {}
                other => self.count(|c| &mut c.another_error, format!("after {what}: {:?}", other.map(|_| ()))),
            }
        }
        right("after two more");
        Ok(())
    }
}

/// The disk gets full at an operation of the work, at each of them or some; and the power goes at every operation from the
/// change that was refused until three more steps are done.
#[test]
#[ignore = "7fd41462: any error of a change stops the store, a full disk too, until it is opened again"]
fn a_full_disk_refuses_and_the_store_goes_on() {
    let full = std::env::var("FULL").is_ok();
    let (mut all, mut never, mut disks) = (Counts::default(), 0, 0);
    let mut wrong: Vec<String> = vec![];
    for seed in 1..=if full { 3 } else { 1 } {
        let operations = {
            let files = SimFiles::new();
            let mut run = Run::new(&files, seed, settings(), None).unwrap();
            (0..STEPS).for_each(|_| run.step().unwrap());
            files.operations()
        };
        let begins = {
            let files = SimFiles::new();
            open(&files).unwrap();
            files.operations()
        };
        for at in (begins..operations).step_by(if full { 3 } else { 97 }) {
            let subject = GoesOn::new(seed);
            let disk = || {
                let files = SimFiles::new();
                files.fail_at(at, Fault::Full);
                files
            };
            let plan = Plan { seed: at, disks: 1, cut_the_opening: full };
            let r = match power_cuts_in(&subject, plan, PART, &disk) {
                // nothing was refused: it was no write, or only the index did not fit
                Err(Error::Invalid("the work has no such part")) => {
                    never += 1;
                    continue;
                }
                r => r.unwrap_or_else(|e| panic!("seed {seed}, full at {at}: {e}")),
            };
            disks += r.disks;
            if !r.clean() {
                wrong.push(format!("seed {seed}, full at {at}: {r}"));
            }
            let c = subject.seen.into_inner().unwrap();
            for (all, one) in [
                (&mut all.refused, c.refused),
                (&mut all.another_error, c.another_error),
                (&mut all.stopped, c.stopped),
                (&mut all.other, c.other),
            ] {
                one.into_iter().for_each(|(k, n)| *all.entry(k).or_default() += n);
            }
            all.opened += c.opened;
        }
    }
    println!("{disks} disks of a cut; {never} times nothing was refused; {all:#?}");
    wrong.iter().take(3).for_each(|w| println!("{w}"));
    assert!(wrong.is_empty(), "{} of them not clean", wrong.len());
    assert!(all.other.is_empty() && all.refused.len() > 5, "{all:?}");
    assert!(all.stopped.is_empty() && all.another_error.is_empty(), "a full disk stopped the store: {:?}", all.stopped);
}

/// The same at every operation, without a power cut: no store stops, every refusal says that the disk is full, everything is as it
/// was before what was refused, and the rest of the work goes well with that store.
#[test]
#[ignore = "7fd41462: any error of a change stops the store, a full disk too, until it is opened again"]
fn at_every_operation_a_full_disk_refuses_and_no_more() {
    let mut all = BTreeMap::<String, (u64, String)>::new();
    let (mut tried, mut refused) = (0, 0);
    for seed in 1..=if std::env::var("FULL").is_ok() { 12 } else { 2 } {
        let count = |at: Option<u64>| {
            let (subject, files) = (GoesOn::new(seed), SimFiles::new());
            files.fail_at(at.unwrap_or(u64::MAX), Fault::Full);
            let ledger = Ledger::of(&files);
            let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| subject.work(&files, &ledger)));
            (done, subject.seen.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner), files.operations())
        };
        let (first, last) = {
            let files = SimFiles::new();
            open(&files).unwrap();
            (files.operations(), count(None).2)
        };
        for at in first..last {
            let (done, c, _) = count(Some(at));
            let mut say =
                |what: String, n: u64| all.entry(what).or_insert((0, format!("seed {seed}, full at {at}"))).0 += n;
            match done {
                Err(_) => say("a panic".to_owned(), 1),
                Ok(Err(e)) => say(format!("the work goes on until: {e}"), 1),
                Ok(Ok(())) => {}
            }
            c.stopped.into_iter().for_each(|(what, n)| say(format!("stopped by {what}"), n));
            c.another_error.into_iter().for_each(|(what, n)| say(what, n));
            c.other.into_iter().for_each(|(what, n)| say(format!("not as before: {what}"), n));
            refused += c.refused.values().sum::<u64>();
            tried += 1;
        }
    }
    println!("{tried} operations, {refused} refusals");
    all.iter().for_each(|(what, (n, first))| println!("{n:6} {what} | first: {first}"));
    assert!(refused > 1000 && all.is_empty());
}
