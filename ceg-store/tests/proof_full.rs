//! A full disk refuses what does not fit, and no more: the same store takes the next change when there is room, nobody opens it
//! again. Everything confirmed is there all the time, and nothing of what was refused, also if the power goes while the store
//! takes back what it had written of it.
//!
//! `FULL=1 cargo test --release --test proof_full -- --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, Files},
    log::{Damage, Harm},
    sim::{
        harness::{power_cuts, power_cuts_in, Ledger, Plan, Seen, Subject},
        Fault, SimFile, SimFiles,
    },
    store::{Broke, Opening, Store, Text},
    types::{Held, Put},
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
    /// The index waited for room: what needs it said that the disk is full, and nothing wrong.
    waits: BTreeMap<String, u64>,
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
                Err(Error::Full | Error::NoRoomForIndex { .. }) => {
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
            // it waits for room, and is said to
            Err(Error::Full) if s.trouble().no_index.is_some_and(|i| i.why == Broke::Full) => {
                self.count(|c| &mut c.waits, what.to_owned());
            }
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
    // 5 to 9 kinds of change were refused under SHIFT 0 to 15, and none where the disk is never full
    assert!(all.other.is_empty() && all.refused.len() >= 3, "{all:?}");
    assert!(all.stopped.is_empty() && all.another_error.is_empty(), "a full disk stopped the store: {:?}", all.stopped);
}

/// The same at every operation, without a power cut: no store stops, every refusal says that the disk is full, everything is as it
/// was before what was refused, and the rest of the work goes well with that store.
#[test]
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

/// The power goes, and there is not one byte free when the store is opened again. It opens and has everything, or it says that
/// there is no room for its index, which has to be made then; nothing else. With room it opens in any case.
struct OpenedFull {
    work: Work,
    /// What the open on the full disk gave, and what a read did there.
    gave: Mutex<BTreeMap<String, (u64, String)>>,
    /// The index is gone too, on every other disk.
    without_index: bool,
}

impl OpenedFull {
    fn say(&self, what: &str, files: &SimFiles) {
        let mut gave = self.gave.lock().unwrap();
        let of = gave.entry(what.to_owned()).or_insert_with(|| {
            let files = files.disk().0.iter().map(|f| format!("{} {}", f.0, f.1.len())).collect::<Vec<_>>();
            (0, files.join(", "))
        });
        of.0 += 1;
    }
    fn on_the_full_disk(&self, store: &Sim) -> Result<&'static str> {
        let was = (content(store)?, lists(store)?);
        // what is refused there changes nothing
        let new = Put { statement: id(1 << 55), row: id(1 << 55), first_held: 1, bytes: &[0; 60] };
        let said = match store.put(&[new]) {
            Err(Error::Full) if !store.is_stopped() => "opens",
            Err(Error::Full) => "opens, and a put stops it",
            Err(e) => return Err(e),
            Ok(_) => "opens, and takes a put",
        };
        match said != "opens" || was == (content(store)?, lists(store)?) {
            true => Ok(said),
            false => Err(Error::Invalid("a refused put has changed something")),
        }
    }
}

impl Subject for OpenedFull {
    type Store = Sim;
    fn open(&self, files: &SimFiles) -> Result<Sim> {
        if self.without_index {
            ceg_store::files::Files::delete(files, "index")?;
        }
        let was = SimFiles::from_disk(files.disk(), false);
        files.set_free(Some(0));
        match self.work.open(files) {
            Ok(store) => {
                // what the open has cut off gave some room
                files.set_free(Some(0));
                match self.on_the_full_disk(&store) {
                    Ok(said) => self.say(said, &was),
                    Err(e) => self.say(&format!("opens, and then: {e}"), &was),
                }
                files.set_free(None);
                Ok(store)
            }
            Err(e) => {
                let kind = format!("{e:?}");
                // more than the header of a segment: something was put
                let of_a_log = |n: &str| n.starts_with("log-0") || n.starts_with("own-0");
                let begun = was.disk().0.iter().any(|f| of_a_log(f.0) && f.1.len() > 1024);
                let what = match kind.as_str() {
                    k if k.starts_with("NoRoomForIndex") => "no room for the index",
                    "Full" if !begun => "a new store has no room to begin",
                    k => k,
                };
                self.say(what, &was);
                files.set_free(None);
                self.work.open(files)
            }
        }
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        self.work.work(files, ledger)
    }
    fn look(&self, store: Sim, files: &SimFiles, names: &[Vec<u8>]) -> Result<Seen> {
        self.work.look(store, files, names)
    }
}

#[test]
fn after_every_cut_it_opens_on_a_full_disk() {
    let full = std::env::var("FULL").is_ok();
    for seed in 1..=if full { 12 } else { 1 } {
        for without_index in [false, true] {
            let subject = OpenedFull { work: Work::strict(seed, STEPS), gave: Default::default(), without_index };
            let r = power_cuts(&subject, Plan { seed, disks: 1, cut_the_opening: full }).unwrap();
            let gave = subject.gave.into_inner().unwrap();
            println!("seed {seed}, the index gone {without_index}: {r}");
            gave.iter().for_each(|(what, (n, first))| println!("{n:6} {what} | first: {first}"));
            assert!(r.clean(), "seed {seed}, the index gone {without_index}: {r}");
            let known = |what: &String| {
                ["opens", "no room for the index", "a new store has no room to begin"].contains(&what.as_str())
            };
            assert!(gave.keys().all(known), "{:?}", gave.keys());
        }
    }
}

/// So many bytes `NoRoomForIndex` names, at the least: how many does the store take to open if its index is gone? On 1b6cf9e1 never exactly
/// those, but up to 24 KB more, and with those that it named free it names the same again. Printed, for it is an estimate. And a hundred opens on a disk that stays full take nothing
/// more of the reserve than the first one did, and change nothing else.
#[test]
fn the_bytes_it_names_and_a_hundred_opens() {
    let full = std::env::var("FULL").is_ok();
    let (mut tries, mut shorter, mut hundred) = (BTreeMap::<String, u64>::new(), BTreeMap::<String, u64>::new(), 0);
    for seed in 1..=if full { 4 } else { 1 } {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..STEPS).for_each(|_| run.step().unwrap());
        drop(run);
        let (record, mut rng) = (files.record(), seeded(seed));
        for after in (0..=record.len()).step_by(if full { 1 } else { 3 }) {
            for variant in 0..2 {
                let disk = record.disk(after, variant, &mut rng);
                // with the index gone, each time: how many tries
                let files = without_index(disk.clone());
                let begun = files.disk().0.iter().any(|f| f.0.starts_with("log-0") && f.1.len() > 1024);
                let (mut free, mut n, mut named) = (0, 0, 0);
                loop {
                    files.set_free(Some(free));
                    match open(&files) {
                        Ok(_) => break,
                        Err(e) => {
                            let said = format!("{e:?}");
                            let bytes =
                                said.strip_prefix("NoRoomForIndex { at_least: ").and_then(|s| s.strip_suffix(" }"));
                            let Some(bytes) = bytes.and_then(|b| b.parse().ok()) else {
                                panic!("after {after}: {said}")
                            };
                            named = if named == 0 { bytes } else { named };
                            // where it names no more than there were, somebody makes a little more room each time
                            free = if bytes > free { bytes } else { free + 4096 };
                        }
                    }
                    n += 1;
                }
                // what is promised: so many at the least, and up to six times as much
                assert!(free <= 6 * named, "after {after}, {variant}: it named {named} and took {free}");
                let kind = if begun { "a used store" } else { "a new store" };
                let much = u64::div_ceil(free - named, 4096) * 4;
                *tries
                    .entry(format!("{kind}: opens after {n} tries, {much} KB more than it named first"))
                    .or_default() += 1;

                if !after.is_multiple_of(9) {
                    continue;
                }
                let files = SimFiles::from_disk(disk, false);
                let reserve = || files.disk().0.get("reserve").map_or(0, |b| b.len());
                files.set_free(Some(0));
                let before = reserve();
                let Ok((s, _)) = open(&files) else { continue };
                let (first, was) = (reserve(), (content(&s).unwrap(), lists(&s).unwrap()));
                drop(s);
                for _ in 1..100 {
                    files.set_free(Some(0));
                    let (s, opening) = open(&files).unwrap();
                    assert!(opening.damage.is_empty() && opening.cut == 0, "after {after}, {variant}: {opening:?}");
                    drop(s);
                }
                let (s, _) = open(&files).unwrap();
                assert!(was == (content(&s).unwrap(), lists(&s).unwrap()), "after {after}, {variant}: another content");
                *shorter
                    .entry(format!("first open {}, the 99 after it {}", before - first.min(before), first - reserve()))
                    .or_default() += 1;
                hundred += 1;
            }
        }
    }
    tries.iter().for_each(|(what, n)| println!("{n:6} {what}"));
    println!("{hundred} disks opened a hundred times; the reserve got shorter by: {shorter:?}");
    assert!(hundred > 50 && shorter.keys().all(|k| k.ends_with("after it 0")));
}

/// The log is damaged after the cut, so that the open has a loss to tell and to write down, and there is not one byte free. It tells
/// the same and shows the same as an open with room: nothing is lost for that the disk is full, and nothing is hidden.
#[test]
fn a_damaged_log_is_told_of_on_a_full_disk_as_with_room() {
    let full = std::env::var("FULL").is_ok();
    let mut counts = BTreeMap::<String, (u64, String)>::new();
    let mut opened = 0;
    for seed in 1..=if full { 4 } else { 1 } {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..STEPS).for_each(|_| run.step().unwrap());
        drop(run);
        let (record, mut rng) = (files.record(), seeded(seed));
        for after in (0..=record.len()).step_by(if full { 3 } else { 17 }) {
            let cut = record.disk(after, after as u64 % 4, &mut rng);
            for hurt in ["log-0", "own-0", "newest-own", "own-first", "newest-log"] {
                let mut disk = cut.clone();
                let Some(name) = disk.0.keys().rfind(|n| n.starts_with(hurt)).cloned() else { continue };
                let b = std::sync::Arc::make_mut(disk.0.get_mut(&name).unwrap());
                match hurt {
                    "log-0" | "own-0" => {
                        (60..b.len())
                            .step_by(700)
                            .for_each(|at| b.iter_mut().skip(at).take(40).for_each(|b| *b ^= 0x5A));
                    }
                    _ => b.fill(0),
                }
                for (index, cache) in [("kept", None), ("kept", Some(0)), ("gone", None)] {
                    let disk = if index == "gone" { without_index(disk.clone()).disk() } else { disk.clone() };
                    let set = ceg_store::store::Settings { index_cache: cache, ..settings() };
                    let place = format!("seed {seed}, after {after}, {name} hurt, index {index}, cache {cache:?}");
                    let mut say = |what: String| counts.entry(what).or_insert((0, place.clone())).0 += 1;
                    let look = |free: Option<u64>| {
                        let files = SimFiles::from_disk(disk.clone(), false);
                        files.set_free(free);
                        open_as(&files, 1, set).map(|(s, o)| {
                            files.set_free(free);
                            let first = (content(&s).map_err(|e| e.to_string()), lists(&s).map_err(|e| e.to_string()));
                            // and with room it is all there in any case
                            files.set_free(None);
                            let then = (content(&s).map_err(|e| e.to_string()), lists(&s).map_err(|e| e.to_string()));
                            drop(s);
                            let again = open_as(&files, 1, set).map(|(s, o)| (content(&s).unwrap(), o.facts_lost));
                            (o, first, then, again.map_err(|e| e.to_string()))
                        })
                    };
                    let (with, without) = (look(None), look(Some(0)));
                    let (with, without) = match (with, without) {
                        (Err(a), Err(b)) if a.to_string() == b.to_string() => {
                            say(format!("both do not open: {}", a.to_string().chars().take(40).collect::<String>()));
                            continue;
                        }
                        (Ok(_), Err(e)) => {
                            let kind = format!("{e:?}");
                            say(format!("only with room: {}", kind.split(' ').next().unwrap_or_default()));
                            continue;
                        }
                        (Err(a), b) => {
                            say(format!("WRONG: with room {a}, without {:?}", b.map(drop).map_err(|e| e.to_string())));
                            continue;
                        }
                        (Ok(a), Ok(b)) => (a, b),
                    };
                    opened += 1;
                    let flags = |o: &ceg_store::store::Opening| {
                        let text = format!("{o:?}");
                        (o.facts_lost, text.contains("statements_lost: true"))
                    };
                    let twice = |o: &Opening| {
                        let mut all: Vec<_> =
                            o.damage.iter().map(|d| format!("{:?} {} {}", d.kind, d.file, d.at)).collect();
                        let n = all.len();
                        all.sort();
                        all.dedup();
                        all.len() < n
                    };
                    // in no order: an index that waits for room is told of it from the note, where the open's own finds come first
                    let told = |o: &Opening| {
                        let mut all: Vec<_> = o.damage.iter().map(|d| format!("{d:?}")).collect();
                        all.sort();
                        all
                    };
                    if twice(&with.0) || twice(&without.0) {
                        say("WRONG: the same damage is told twice".to_owned());
                    } else if told(&with.0) != told(&without.0) {
                        say("WRONG: other damage is told".to_owned());
                    } else if flags(&with.0) != flags(&without.0) {
                        say(format!("WRONG: lost {:?} with room and {:?} without", flags(&with.0), flags(&without.0)));
                    } else if with.2 != without.2 {
                        say("WRONG: with room again the content is another".to_owned());
                    } else if with.3 != without.3 {
                        say("WRONG: the next open has something else".to_owned());
                    } else if without.1 .0.is_err() || without.1 .1.is_err() {
                        say(format!(
                            "opens, and a read says {:?}",
                            without.1 .1.as_ref().err().or(without.1 .0.as_ref().err())
                        ));
                    } else if with.1 != without.1 {
                        say("WRONG: the content is another".to_owned());
                    } else {
                        say("the same as with room".to_owned());
                    }
                }
            }
        }
    }
    counts.iter().for_each(|(what, (n, first))| println!("{n:6} {what} | first: {first}"));
    assert!(opened > 300 && counts.keys().all(|k| !k.starts_with("WRONG")));
}

/// The simulator's files, that say of themselves what is asked for.
#[derive(Clone)]
struct Says(SimFiles, Durability);
impl Files for Says {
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
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        self.1
    }
}

/// A way in which an open does not succeed. The next one, with room and no fault, has to tell what this one found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    /// There is no room, so many times in a row, and the process goes on.
    Refused(usize),
    /// There is no room, and the process is killed behind the refusal, before anybody has read it.
    RefusedAndKilled,
    /// There is no room, and the process is killed in the open that would be refused.
    KilledWithoutRoom,
    /// The same, and the power goes.
    CutWithoutRoom,
    /// There is room, and the process is killed in the open.
    Killed,
    /// There is room, and the power goes in the open.
    Cut,
    /// There is room, and a sync or a write in the open gives an error.
    Fails(Fault),
}
use Way::*;
const WAYS: [Way; 9] = [
    Refused(1),
    Refused(2),
    RefusedAndKilled,
    KilledWithoutRoom,
    CutWithoutRoom,
    Killed,
    Cut,
    Fails(Fault::Sync),
    Fails(Fault::ShortWrite),
];

type ToldStore = Store<Says, ceg_store::index::RedbIndex<SimFiles>, ByBytes>;

/// A disk, the rule and what the volume says of its syncs.
struct Scene {
    disk: ceg_store::sim::Disk,
    version: u64,
    says: Durability,
}

impl Scene {
    fn open(&self, files: &SimFiles) -> Result<(ToldStore, Opening)> {
        let mut set = settings();
        set.log.begin_lost_anew = true;
        let store_files = std::sync::Arc::new(Says(files.clone(), self.says));
        Store::open(store_files, || set.open_index(files.clone()), ByBytes(self.version), set)
    }

    /// The disk after an open that ended in this way, and how it ended: at one place of the open, or at `every` one. Nothing: it cannot
    /// end so.
    fn not_opened(&self, way: Way, rng: &mut ceg_store::sim::Rng, every: bool) -> Vec<(SimFiles, String)> {
        let files = SimFiles::from_disk(self.disk.clone(), true);
        let kind = |e: Error| format!("{e:?}").split([' ', '(']).next().unwrap().to_owned();
        let mut places = |end: u64| match every {
            true => 0..end,
            false => {
                (0..end).nth(rng.below(end.max(1)) as usize).map_or(0..0, |at| at..(at + env("PLACES", 1)).min(end))
            }
        };
        match way {
            Refused(times) => {
                let mut kinds = vec![];
                for _ in 0..times {
                    files.set_free(Some(0));
                    kinds.extend(self.open(&files).err().map(kind));
                }
                files.heal();
                if kinds.len() < times {
                    return vec![];
                }
                vec![(files, kinds.join(", "))]
            }
            RefusedAndKilled => {
                files.set_free(Some(0));
                let refused = self.open(&files).err();
                refused.map(|e| (SimFiles::from_disk(files.disk(), true), kind(e))).into_iter().collect()
            }
            KilledWithoutRoom | CutWithoutRoom | Killed | Cut => {
                let no_room = matches!(way, KilledWithoutRoom | CutWithoutRoom);
                if no_room {
                    files.set_free(Some(0));
                }
                let opened = self.open(&files);
                if no_room && opened.is_ok() {
                    return vec![];
                }
                // Every operation of it, the last ones too: until it has returned nobody was told.
                let all = files.record();
                let at = places(all.len() as u64);
                let left = |at: u64| match way {
                    KilledWithoutRoom | Killed => all.killed(at as usize),
                    _ => SimFiles::from_disk(all.disk(at as usize, at % 6, &mut seeded(at)), true),
                };
                at.map(|at| (left(at), String::new())).collect()
            }
            Fails(fault) => {
                if self.open(&files).is_err() {
                    return vec![];
                }
                let failed = |at| {
                    let files = SimFiles::from_disk(self.disk.clone(), true);
                    files.fail_at(at, fault);
                    let e = self.open(&files).err()?;
                    files.heal();
                    Some((files, kind(e)))
                };
                places(files.operations()).filter_map(failed).collect()
            }
        }
    }
}

/// What the later open tells otherwise than the open at once. It is not asked whether the index was made again, how many files of
/// pieces were taken away and whether room was taken from the reserve: that is what this open did, and no evidence.
fn told_otherwise(at_once: &Opening, then: &Opening) -> Vec<&'static str> {
    let mut other = vec![];
    let mut field = |is: bool, name| other.extend(is.then_some(name));
    let same = |a: &Damage, b: &Damage| (a.kind, &a.file, a.at, a.len) == (b.kind, &b.file, b.at, b.len);
    let without = |a: &Opening, b: &Opening| a.damage.iter().any(|d| !b.damage.iter().any(|e| same(d, e)));
    field(without(at_once, then), "damage missing");
    field(without(then, at_once), "damage that was not there");
    let pairs = || at_once.damage.iter().flat_map(|a| then.damage.iter().map(move |b| (a, b)));
    // what was told of it at once is there again: whose it is, and what is sound next to it
    let lacks = |a: &Damage, b: &Damage| {
        let (x, y) = (&a.between, &b.between);
        a.statement.is_some() && a.statement != b.statement
            || a.fact.is_some() && a.fact != b.fact
            || x.before.is_some() && x.before != y.before
            || x.after.is_some() && x.after != y.after
    };
    field(pairs().any(|(a, b)| same(a, b) && lacks(a, b)), "damage without its neighbours or whose it is");
    field(pairs().any(|(a, b)| same(a, b) && a != b && !lacks(a, b)), "a neighbour that was not there");
    field(then.damage.len() > at_once.damage.len() && !without(then, at_once), "damage told twice");
    field(then.cut < at_once.cut, "fewer bytes cut");
    field(then.cut > at_once.cut, "more bytes cut");
    field(at_once.index_broke.is_some() && then.index_broke.is_none(), "not why the index was given up");
    field(
        at_once.index_broke != then.index_broke && then.index_broke.is_some(),
        "another reason why the index was given up",
    );
    let (a, b) = (at_once.counts, then.counts);
    field(b.facts < a.facts || b.statements < a.statements, "fewer losses counted");
    field(b.facts > a.facts || b.statements > a.statements, "more losses counted");
    field(then.facts_named < at_once.facts_named, "fewer names given to the index");
    field(at_once.facts_lost != then.facts_lost, "facts_lost");
    field(at_once.statements_lost != then.statements_lost, "statements_lost");
    field(at_once.aside.iter().any(|a| !then.aside.contains(a)), "a file set aside is not told of");
    field(then.aside.iter().any(|a| !at_once.aside.contains(a)), "a file more set aside");
    other
}

/// What is told beyond the open that nothing disturbed. The open that was stopped may have written something whole, as behind a hole that had
/// nothing sound behind it; and after a power cut or a write that failed its writes can be torn. To tell of that is right, if it is so.
const MORE: [&str; 8] = [
    "a file more set aside",
    "damage that was not there",
    "a neighbour that was not there",
    "more bytes cut",
    "another reason why the index was given up",
    "more losses counted",
    "facts_lost",
    "statements_lost",
];

/// Whether what is told beyond is true of the disk that the later open found: this asks the bytes, and no open of a store. What is on the disk is
/// torn where it is like no moment of an open that nothing disturbed.
fn is_true(scene: &Scene, no_room: bool, left: &ceg_store::sim::Disk, at_once: &Opening, then: &Opening) -> bool {
    let files = SimFiles::from_disk(scene.disk.clone(), true);
    if no_room {
        files.set_free(Some(0));
    }
    let opened = scene.open(&files);
    let all = files.record();
    drop(opened);
    let moments: Vec<_> = (0..=all.len()).map(|at| all.killed(at).disk()).collect();
    let part = |disk: &ceg_store::sim::Disk, name: &str, at: usize, len: usize| {
        let b = disk.0.get(name)?;
        let to = if len == 0 { b.len() } else { b.len().min(at + len) };
        Some(b[at.min(to)..to].to_vec())
    };
    let is_torn = |name: &str, at: u64, len: u64| {
        let is = part(left, name, at as usize, len as usize);
        moments.iter().all(|m| part(m, name, at as usize, len as usize) != is)
    };
    let any = |of: &[&str]| {
        let names = left.0.keys().chain(moments.iter().flat_map(|m| m.0.keys()));
        let names: std::collections::BTreeSet<_> = names.filter(|n| of.iter().any(|o| n.starts_with(o))).collect();
        names.into_iter().any(|n| is_torn(n, 0, 0))
    };
    let new = then.damage.iter().filter(|d| !at_once.damage.contains(d));
    told_otherwise(at_once, then).iter().filter(|w| MORE.contains(w)).all(|what| match *what {
        "damage that was not there" => new
            .clone()
            .filter(|d| {
                !at_once.damage.iter().any(|a| (a.kind, &a.file, a.at, a.len) == (d.kind, &d.file, d.at, d.len))
            })
            .all(|d| is_torn(&d.file, d.at, d.len)),
        // It has written there since: on the disk that both began with those bytes are not. Behind it in the same file, or, if nothing is there, in
        // a later segment, for the log goes on in a new one where the last is gone.
        "a neighbour that was not there" => new
            .clone()
            .filter(|d| at_once.damage.iter().any(|a| (a.kind, &a.file, a.at, a.len) == (d.kind, &d.file, d.at, d.len)))
            .all(|d| {
                let behind = (d.at + d.len) as usize;
                let of = |disk: &ceg_store::sim::Disk| disk.0.get(&d.file).map(|b| b[behind.min(b.len())..].to_vec());
                let here = of(left).is_some_and(|b| !b.is_empty());
                let later = || {
                    let mut all = left.0.iter().filter(|(n, _)| n[..4] == d.file[..4] && n.as_str() > d.file.as_str());
                    all.any(|(n, b)| b.len() > 1024 && scene.disk.0.get(n) != Some(b))
                };
                d.between.after.is_some() && if here { of(left) != of(&scene.disk) } else { later() }
            }),
        // The first segment of the log that is begun anew, and the power went before it was synced: it is there with its length and all of it
        // is zeros. The next open cannot tell it from a file of the lost log, and leaves it there. Nothing is in it.
        "a file more set aside" => then
            .aside
            .iter()
            .filter(|a| !at_once.aside.contains(a))
            .all(|a| is_torn(&a.file, 0, 0) && left.0.get(&a.file).is_some_and(|b| b.iter().all(|b| *b == 0))),
        "more bytes cut" => any(&["log-0", "own-0"]),
        "another reason why the index was given up" => any(&["index"]),
        "facts_lost" => then.facts_lost && any(&["own-", "newest-own", "confirmed", "facts-"]),
        "statements_lost" => then.statements_lost && any(&["log-", "newest-log", "confirmed", "statements-"]),
        _ => any(&["log-", "own-", "newest-", "confirmed", "tidying", "facts-", "statements-"]),
    })
}

/// These bytes destroyed in what is on the disk, in the last file of that name.
fn hurt(cut: &ceg_store::sim::Disk, hurt: &str) -> Option<ceg_store::sim::Disk> {
    let mut disk = cut.clone();
    let last = |of: &str| cut.0.keys().rfind(|n| n.starts_with(of)).cloned();
    let (what, of) = hurt.split_once(' ').unwrap_or(("", ""));
    match what {
        "" => {}
        "holes" => {
            let b = std::sync::Arc::make_mut(disk.0.get_mut(&last(of)?).unwrap());
            (60..b.len()).step_by(700).for_each(|at| b.iter_mut().skip(at).take(40).for_each(|b| *b ^= 0x5A));
        }
        "nothing-in" => std::sync::Arc::make_mut(disk.0.get_mut(&last(of)?).unwrap()).fill(0),
        // it ends in a sound place or in the middle of a record: where the index has seen more, only the index knows
        "end-of" => {
            let b = std::sync::Arc::make_mut(disk.0.get_mut(&last(of)?).unwrap());
            b.truncate(b.len() * 2 / 3);
        }
        "without" => _ = disk.0.remove(&last(of)?),
        // the index covers a segment behind the last one, and no note says that it was there
        "without-and-notes" => {
            disk.0.remove(&last(of)?);
            for note in ["newest-log", "newest-own", "own-first", "confirmed", "tidying"] {
                disk.0.remove(note);
            }
        }
        // there is a log that both have
        "parted" if cut.0.values().zip(cut.0.keys()).any(|(b, n)| n.starts_with("log-0") && b.len() > 1024) => {
            // both go on: the copy with three commits, this one with two larger ones, so that a record goes over where the copy ended
            let went_on = |sizes: &[usize], name: u8| {
                let files = SimFiles::from_disk(cut.clone(), false);
                let (s, _) = open(&files).ok()?;
                for (n, size) in sizes.iter().enumerate() {
                    let id = [name, n as u8].repeat(16).try_into().unwrap();
                    s.put(&[Put { statement: id, row: id, first_held: 1, bytes: &vec![name & 1; *size] }]).ok()?;
                    let change =
                        ceg_store::log::Change { space: 1, key: &[b'p', n as u8], value: Some(&vec![name; *size]) };
                    s.change(&[change]).ok()?;
                }
                s.flush().ok()?;
                std::mem::forget(s);
                Some(files.disk())
            };
            let copy = went_on(&[90, 260, 77], 240)?;
            disk = went_on(&[1000, 1000], 241)?;
            disk.0.insert("index".to_owned(), copy.0.get("index")?.clone());
        }
        "parted" => return None,
        _ => unreachable!("{hurt}"),
    }
    Some(disk)
}

const HURTS: [&str; 16] = [
    "",
    "holes log-0",
    "holes own-0",
    "nothing-in newest-own",
    "nothing-in own-first",
    "nothing-in newest-log",
    "nothing-in confirmed",
    "nothing-in tidying",
    "end-of log-0",
    "end-of own-0",
    "without log-0",
    "without own-0",
    "without-and-notes log-0",
    "without-and-notes own-0",
    "without log-00000001",
    PARTED,
];

/// The index is the one of a copy of this store: both went on, each by itself.
const PARTED: &str = "parted index";

const OLD_FILE: &str = "the old file is back";

/// A segment is tidied, its new file is lost and the old one is back, as it can be where syncs are not kept.
fn the_old_file_is_back() -> ceg_store::sim::Disk {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let put = |n: u64| {
        let bytes = [n as u8; 300];
        s.put(&[Put { statement: [n as u8 + 1; 32], row: [n as u8 + 1; 32], first_held: 1, bytes: &bytes }]).unwrap();
    };
    (0..60).for_each(put);
    (0..5).for_each(|n| _ = s.erase(&[n + 1; 32]).unwrap());
    s.flush().unwrap();
    let before = files.disk();
    assert!(s.tidy(1).unwrap());
    (60..64).for_each(put);
    s.flush().unwrap();
    let mut disk = files.disk();
    let of_first = |d: &ceg_store::sim::Disk| d.0.keys().find(|n| n.starts_with("log-00000001")).cloned().unwrap();
    let (old, new) = (of_first(&before), of_first(&disk));
    assert_ne!(old, new);
    disk.0.remove(&new);
    disk.0.insert(old.clone(), before.0[&old].clone());
    disk
}

type Tally = BTreeMap<String, (u64, String)>;

/// What [`what_a_refused_open_found_is_told_by_the_next`] counts.
#[derive(Default)]
struct Told {
    /// Does not open with room either, and nothing is asked.
    never: u64,
    /// How the open ended that did not succeed.
    ends: Tally,
    /// The names of lost facts and pieces that the open at once had are not all there: never.
    names: u64,
    /// One more is named, and it is one that the damage names.
    more_names: u64,
    /// More was told than at once, and of these where it is true.
    more: (u64, u64),
    /// Those that are true, by how the open ended and what they are.
    true_ones: Tally,
    /// What is told otherwise and of a known kind, [`known`]: how often each.
    kinds: Tally,
    /// Something is missing or reads otherwise, and nothing says so, where the open that nothing disturbed did say it or had it.
    silent: Tally,
    /// A statement was cut off as never confirmed, and the index that was on this very disk had it, or the note `confirmed` knew of it.
    known_and_cut: Tally,
    /// By how it ended: how many, and after how many of them the next one told the same.
    ways: BTreeMap<String, (u64, u64)>,
    other: Tally,
    /// The same by what is told otherwise alone, so one open can be in several.
    fields: Tally,
}

/// The marks of what is lost, in the two files that hold them: what kind of loss, by its number in `src/store/lost.rs`, and where.
fn marks(disk: &ceg_store::sim::Disk) -> Vec<(&'static str, u64)> {
    let mut all = vec![];
    for name in ["facts-lost", "statements-lost"] {
        let marks = disk.0.get(name).and_then(|b| b.get(24..)).unwrap_or_default().chunks_exact(8);
        // zeros are none: a write whose length arrived and whose bytes did not
        all.extend(marks.map(|m| (name, u64::from_le_bytes(m.try_into().unwrap()))).filter(|m| m.1 != 0));
    }
    all
}

/// An open and the marks that are there after it.
struct Marked(Opening, Vec<(&'static str, u64)>);

const ONE_LOSS: &str = "one loss of all facts, counted 1, 2 or 3 times";
const ALARM: &str = "a false alarm: facts are called lost, and none is";
const NO_INDEX: &str = "what the index knew nobody knows any more, so more may be lost";
const SAID_AGAIN: &str =
    "the end of the log was mended before the note, so the index fits again and what it covers is not read";
const UNTRUSTED: &str = "an undisturbed open cut off a statement of which only an index knew that nobody may trust";
const LISTS: &str = "a list, and no value";
const TRUE_OF_THE_BYTES: &str = "more damage or more bytes cut, and the bytes say that it is so";
const OLDER: &str = "an index is called an older one that is none";
const WORD_TOO: &str = "a damaged last word that both opens tell, and the later one alone marks";

/// What is told otherwise than at once and is known, each kind as narrow as its case; [`Told::silent`] asks besides that nothing is lost by it. `cut`: the
/// disk before it was hurt, `left`: as the stopped open left it, `after`: after the next one.
fn known(
    scene: &Scene,
    [cut, left, after]: [&ceg_store::sim::Disk; 3],
    other: &[&str],
    (once, then): (&Marked, &Marked),
    gone: &Option<Marked>,
) -> Option<&'static str> {
    let only = |these: &[&str]| other.iter().all(|o| these.contains(o));
    let same = |a: &Damage, b: &Damage| (a.kind, &a.file, a.at) == (b.kind, &b.file, b.at);
    let new: Vec<_> = then.0.damage.iter().filter(|d| !once.0.damage.iter().any(|e| same(d, e))).collect();
    let missing: Vec<_> = once.0.damage.iter().filter(|d| !then.0.damage.iter().any(|e| same(d, e))).collect();
    let less: Vec<_> = once.1.iter().filter(|m| !then.1.contains(m)).collect();
    let more: Vec<_> = then.1.iter().filter(|m| !once.1.contains(m)).collect();
    let anew = |of: &str| {
        let is = |o: &Opening| o.damage.iter().any(|d| d.kind == Harm::BegunAnew && d.file.starts_with(of));
        is(&once.0) && is(&then.0)
    };
    // The whole log of the facts is gone and is begun anew. That is one mark; that the log ends before what the index has seen is another, and that the
    // segment which was just begun is shorter than that a third. Whichever are there, it is said that the facts are lost.
    if only(&["fewer losses counted", "more losses counted", "damage that was not there"])
        && anew("own-")
        && once.0.facts_lost
        && then.0.facts_lost
        && missing.is_empty()
        && new.iter().all(|d| d.kind == Harm::End && d.file.starts_with("own-"))
        && less.iter().all(|m| m.0 == "facts-lost" && m.1 >> 60 == 8)
        && more.iter().all(|m| m.0 == "facts-lost" && [2, 8].contains(&(m.1 >> 60)))
    {
        return Some(ONE_LOSS);
    }
    // A store that has hardly begun: the log of the statements is begun anew, and the open was stopped before the words of the facts were in `confirmed`.
    // Their place is called damaged. Nobody knows better then; but no fact was lost, and it stays said.
    if only(&["damage that was not there", "more losses counted", "facts_lost"])
        && anew("log-")
        && missing.is_empty()
        && less.is_empty()
        && !once.0.facts_lost
        && new.iter().all(|d| d.kind == Harm::Note && d.file == "confirmed" && d.at == 1536)
        && more.iter().all(|m| m.0 == "facts-lost" && (m.1 == 1 || m.1 >> 60 == 7))
    {
        return Some(ALARM);
    }
    // The word of how far the facts went is damaged and both tell it; of the marks of a loss the later open writes one for it too.
    if let (["more losses counted"], [("facts-lost", word)]) = (other, &more[..]) {
        let of = format!("own-{:08}", word >> 32 & 0xFFF_FFFF);
        let told =
            |o: &Opening| o.damage.iter().any(|d| (d.kind, &d.file, d.at) == (Harm::LastWord, &of, word & 0xffff_ffff));
        if (new.len(), missing.len(), less.len()) == (0, 0, 0)
            && word >> 60 == 6
            && told(&once.0)
            && told(&then.0)
            && once.0.facts_lost
        {
            return Some(WORD_TOO);
        }
    }
    if other == ["another reason why the index was given up"]
        && then.0.index_broke == Some(Broke::Older)
        && ends_in_a_tidied(&scene.disk)
    {
        return Some(OLDER);
    }
    // The stopped open had deleted the index and not made the new one. What is more is what an open tells that has no index.
    if only(&["damage that was not there", "more losses counted", "facts_lost", "statements_lost"])
        && scene.disk.0.contains_key("index")
        && then.0.index_made_again
        && missing.is_empty()
        && less.is_empty()
        && gone.as_ref().is_some_and(|g| {
            more.iter().all(|m| g.1.contains(m)) && new.iter().all(|d| g.0.damage.iter().any(|e| same(d, e)))
        })
    {
        return Some(NO_INDEX);
    }
    // Damage that the open which nothing disturbed had mended before it looked, or bytes that the stopped one left half written.
    let len = |disk: &ceg_store::sim::Disk, n: &str| disk.0.get(n).map_or(0, |b| b.len()) as u64;
    let cut_more = then.0.cut.saturating_sub(once.0.cut);
    let logs = || left.0.keys().filter(|n| n.starts_with("log-") || n.starts_with("own-"));
    let is_cut = |n: &String| {
        let (left, before) = (len(left, n), len(&scene.disk, n));
        left.saturating_sub(len(after, n)) == cut_more || left.saturating_sub(before) == cut_more
    };
    let is_hurt = |d: &Damage| {
        let part = |disk: &ceg_store::sim::Disk| {
            disk.0.get(&d.file).and_then(|b| b.get(d.at as usize..(d.at + d.len) as usize)).map(|b| b.to_vec())
        };
        d.len > 0 && part(left).is_some() && part(left) != part(cut)
    };
    if only(&["damage that was not there", "more bytes cut"])
        && missing.is_empty()
        && less.is_empty()
        && more.is_empty()
        && new.iter().all(|d| is_hurt(d))
        && (cut_more == 0 || logs().any(is_cut))
    {
        return Some(TRUE_OF_THE_BYTES);
    }
    // The stopped open has mended the end of a log and was stopped before it wrote down what it had found: the index fits again, and nobody
    // reads what it covers. It has the names of what is damaged there, lists them, and reading them says it.
    if only(&["damage missing", "fewer losses counted", "statements_lost", "facts_lost", LISTS])
        && once.0.index_made_again
        && !then.0.index_made_again
        && new.is_empty()
        && more.is_empty()
        && logs().any(|n| left.0.get(n) != scene.disk.0.get(n))
    {
        return Some(SAID_AGAIN);
    }
    None
}

/// The name of a fact, with its space; a piece is one too.
type Name = (ceg_store::types::Space, Vec<u8>);

/// Every fact and piece that the lists name, whether it can be read or not.
fn names_of(s: &ToldStore) -> std::collections::BTreeSet<Name> {
    let facts = SPACES.iter().flat_map(|n| s.facts(*n, &[], usize::MAX).unwrap().into_iter().map(move |k| (*n, k)));
    let pieces =
        s.pieces(&[0; 32], usize::MAX).unwrap().into_iter().map(|hash| (ceg_store::log::PIECES, hash.to_vec()));
    facts.chain(pieces).collect()
}

/// The lists as [`lists`] writes them, but for `at: At { .. }`.
fn without_places(lists: &str) -> String {
    let mut parts = lists.split("at: At {");
    let first = parts.next().unwrap_or_default().to_owned();
    parts.fold(first, |all, p| all + "at" + p.split_once('}').map_or(p, |p| p.1))
}

/// What the store had before it was hurt: each statement, where it was, and its text; each fact and its value.
struct Had(Vec<(Held, Text)>, Vec<(ceg_store::types::Space, Vec<u8>, Option<Vec<u8>>)>);

/// How far the statements were confirmed, by what is on this disk: the words in `confirmed` and, if `index`, that one's own place.
fn seen_up_to(disk: &ceg_store::sim::Disk, index: bool) -> (u32, u32) {
    let index = (index && disk.0.contains_key("index"))
        .then(|| settings().open_index(SimFiles::from_disk(disk.clone(), false)));
    let index = index.and_then(|i| i.ok()).map(|i| ceg_store::index::Index::covers(&i).0);
    let words = disk.0.get("confirmed").into_iter().flat_map(|b| {
        (0..3).filter_map(|p| b.get(p * 512..p * 512 + 32)).filter_map(|w| {
            let word = |at: usize| u32::from_le_bytes(w[at..at + 4].try_into().unwrap());
            (w[..8] == *b"cegsures" && word(28) == crc32fast::hash(&w[..28])).then(|| (word(12), word(16)))
        })
    });
    words.chain(index.map(|p| (p.segment, p.offset))).max().unwrap_or_default()
}

impl Had {
    /// Statements that are not there, though something on the disk that was opened knew that they were confirmed, and no loss is told.
    fn known_and_cut(&self, s: &ToldStore, o: &Opening, up_to: (u32, u32)) -> usize {
        let known = self.0.iter().filter(|(h, _)| (h.at.segment, h.at.offset + h.at.len) <= up_to);
        if o.statements_lost {
            return 0;
        }
        known.filter(|(h, _)| s.statement(&h.statement).unwrap().is_none()).count()
    }

    fn of(cut: &ceg_store::sim::Disk) -> Option<Had> {
        let (s, _) = open(&SimFiles::from_disk(cut.clone(), false)).ok()?;
        let held = s.feed(0, usize::MAX).unwrap();
        let texts = held.iter().map(|h| (*h, s.statement(&h.statement).unwrap().unwrap().text)).collect();
        let keys = SPACES.iter().flat_map(|n| s.facts(*n, &[], usize::MAX).unwrap().into_iter().map(|k| (*n, k)));
        let facts = keys.map(|(space, key)| {
            let value = s.fact(space, &key).ok().flatten();
            (space, key, value)
        });
        let facts = facts.collect();
        Some(Had(texts, facts))
    }

    /// What is missing without a word, or reads otherwise. `kept`: up to where the open that nothing disturbed left the last segment of the statements
    /// as it was. What stood behind that it has cut off too, as never confirmed, and that is told as [`Opening::cut`].
    fn silent(&self, s: &ToldStore, o: &Opening, kept: (u32, usize)) -> std::collections::BTreeSet<String> {
        let mut all = std::collections::BTreeSet::new();
        for (held, was) in &self.0 {
            let is = s.statement(&held.statement).unwrap().map(|v| v.text);
            let is_cut = o.cut > 0 && (held.at.segment, held.at.offset as usize) >= kept;
            match (was, &is) {
                (_, None) if is_cut => {}
                (_, None) if o.statements_lost => {}
                (_, Some(Text::Damaged)) => {}
                (was, Some(is)) if was == is => {}
                _ => _ = all.insert(format!("statement {}", held.number)),
            }
        }
        for (space, key, was) in &self.1 {
            match s.fact(*space, key) {
                Err(Error::Damaged { .. }) => {}
                Ok(None) if o.facts_lost => {}
                Ok(is) if is == *was || was.is_none() => {}
                _ => _ = all.insert(format!("fact {space} {key:?}")),
            }
        }
        all
    }
}

impl Told {
    fn add(
        &mut self,
        of: &str,
        cut: &ceg_store::sim::Disk,
        hurts: &[&str],
        rng: &mut ceg_store::sim::Rng,
        every: bool,
    ) {
        let count = |to: &mut Tally, what: String, place: &str| to.entry(what).or_insert((0, place.to_owned())).0 += 1;
        let had = Had::of(cut);
        let had_before = had;
        for (hurt, disk) in hurts.iter().filter_map(|h| Some((h, hurt(cut, h)?))) {
            // there both went on, and what this one put since is asked too
            let went_on = (*hurt == PARTED).then(|| Had::of(&without_index(disk.clone()).disk())).flatten();
            let had = went_on.as_ref().or(had_before.as_ref());
            for (index, version) in [("gone", 1), ("kept", 1), ("kept", 2)] {
                for says in [Durability::Synced, Durability::BestEffort] {
                    if of == OLD_FILE && (says == Durability::Synced || *hurt == PARTED) {
                        // There it cannot be; and what is asked of an index of another store is asked where the log is sound.
                        continue;
                    }
                    let disk = if index == "gone" { without_index(disk.clone()).disk() } else { disk.clone() };
                    let scene = Scene { disk, version, says };
                    let place = format!("{of}, hurt: {hurt}, index {index}, rule {version}, {says:?}");
                    let sound = SimFiles::from_disk(scene.disk.clone(), false);
                    let Ok((s, at_once)) = scene.open(&sound) else {
                        self.never += 1;
                        continue;
                    };
                    let was = (content(&s).unwrap(), without_places(&lists(&s).unwrap()));
                    let names_at_once = names_of(&s);
                    let now = sound.disk();
                    let last = scene.disk.0.iter().rfind(|(n, _)| n.starts_with("log-"));
                    let kept = last.map_or((0, 0), |(name, b)| {
                        let now = now.0.get(name).map_or(&[][..], |b| &b[..]);
                        let same = b.iter().zip(now).take_while(|(a, b)| a == b).count();
                        (name[4..12].parse().unwrap(), same)
                    });
                    let silent_at_once = had.map(|h| h.silent(&s, &at_once, kept)).unwrap_or_default();
                    // nothing of the log is hurt here: whatever is missing the index has hidden
                    if hurt == &PARTED && index == "kept" {
                        for what in &silent_at_once {
                            count(&mut self.silent, format!("at once: {}", what.split(' ').next().unwrap()), &place);
                        }
                    }
                    let once = Marked(at_once.clone(), marks(&now));
                    // Where syncs are not kept and the store was not closed nobody trusts the index, and it goes unread. That it knew more is a limit of
                    // such a volume, and is counted by itself.
                    let is_trusted = says == Durability::Synced || scene.disk.0.contains_key("closed");
                    let up_to = seen_up_to(&scene.disk, is_trusted);
                    let cut_off =
                        |s: &ToldStore, o: &Opening, up_to| had.is_some_and(|h| h.known_and_cut(s, o, up_to) > 0);
                    if cut_off(&s, &at_once, up_to) {
                        count(&mut self.known_and_cut, "by an open that nothing disturbed".to_owned(), &place);
                    } else if !is_trusted && cut_off(&s, &at_once, seen_up_to(&scene.disk, true)) {
                        count(&mut self.kinds, UNTRUSTED.to_owned(), &place);
                    }
                    drop(s);
                    let mut gone = None;
                    // The word of a close is written only where syncs are not kept. On a volume that keeps them the folder was moved, and the
                    // index is not trusted: it is deleted. A power cut can bring it back, and then the next open knows more, the names
                    // of what is lost, than the one that nothing disturbed. That is no loss, and is not asked here.
                    let moved = says == Durability::Synced && scene.disk.0.contains_key("closed");
                    for way in WAYS.into_iter().filter(|w| !(moved && matches!(w, Cut | CutWithoutRoom))) {
                        for (files, end) in scene.not_opened(way, rng, every) {
                            count(&mut self.ends, format!("{way:?} {end}"), &place);
                            let left = files.disk();
                            let (s, then) = match scene.open(&files) {
                                Ok(is) => is,
                                Err(e) => {
                                    self.ways.entry(format!("{way:?}")).or_default().0 += 1;
                                    count(&mut self.other, format!("{way:?}: DOES NOT OPEN: {e}"), &place);
                                    continue;
                                }
                            };
                            let mut other = told_otherwise(&at_once, &then);
                            let refused = matches!(way, Refused(_) | RefusedAndKilled);
                            let more = self.more;
                            if !refused && other.iter().any(|w| MORE.contains(w)) {
                                self.more.0 += 1;
                                if is_true(
                                    &scene,
                                    matches!(way, CutWithoutRoom | KilledWithoutRoom),
                                    &left,
                                    &at_once,
                                    &then,
                                ) {
                                    self.more.1 += 1;
                                    let what = other.iter().copied().filter(|w| MORE.contains(w)).collect::<Vec<_>>();
                                    count(&mut self.true_ones, format!("{way:?}: {}", what.join(", ")), &place);
                                    other.retain(|w| !MORE.contains(w));
                                }
                            }
                            // Lists without the places in them: where a tidying was cut off one open keeps the old file of the segment and the other the
                            // new one, and both are right.
                            let is = (content(&s).unwrap(), without_places(&lists(&s).unwrap()));
                            if is != was {
                                let names = names_of(&s);
                                // the lists of facts and pieces are the last lines
                                let but_facts = |l: &str| {
                                    let lines: Vec<_> = l.lines().map(str::to_owned).collect();
                                    lines[..lines.len() - SPACES.len() - 1].to_vec()
                                };
                                let only_names = is.0 == was.0 && but_facts(&is.1) == but_facts(&was.1);
                                let told = |n: &&Name| then.damage.iter().any(|d| d.fact.as_ref() == Some(n));
                                if !names_at_once.is_subset(&names) {
                                    self.names += 1;
                                    other.push("NAMES GONE");
                                } else if only_names && names.difference(&names_at_once).all(|n| told(&n)) {
                                    // the damage names it, and now the list has it too
                                    self.more_names += 1;
                                } else if is.0 == was.0 {
                                    other.push(LISTS);
                                } else {
                                    other.push("WHAT IS READ");
                                }
                            }
                            let silent = had.map(|h| h.silent(&s, &then, kept)).unwrap_or_default();
                            if cut_off(&s, &then, up_to) {
                                count(&mut self.known_and_cut, format!("{way:?}"), &place);
                            }
                            for what in silent.difference(&silent_at_once) {
                                count(
                                    &mut self.silent,
                                    format!("{way:?}: {}", what.split(' ').next().unwrap()),
                                    &place,
                                );
                            }
                            if !other.is_empty() {
                                let gone = gone.get_or_insert_with(|| {
                                    let files = without_index(scene.disk.clone());
                                    let (_s, opening) = scene.open(&files).ok()?;
                                    Some(Marked(opening, marks(&files.disk())))
                                });
                                let then = Marked(then.clone(), marks(&files.disk()));
                                if let Some(kind) =
                                    known(&scene, [cut, &left, &files.disk()], &other, (&once, &then), gone)
                                {
                                    count(&mut self.kinds, kind.to_owned(), &format!("{place}, {way:?}"));
                                    // it is counted there, and is none of those that nobody can explain
                                    self.more = more;
                                    self.ways.entry(format!("{way:?}")).or_default().0 += 1;
                                    continue;
                                }
                            }
                            let all = self.ways.entry(format!("{way:?}")).or_default();
                            all.0 += 1;
                            all.1 += u64::from(other.is_empty());
                            other.iter().for_each(|o| count(&mut self.fields, (*o).to_owned(), &place));
                            if !other.is_empty() {
                                count(&mut self.other, format!("{way:?}: {}", other.join(", ")), &place);
                            }
                        }
                    }
                }
            }
        }
    }

    fn print(&self, disks: usize) {
        let told = self;
        println!("{disks} disks; {} do not open with room either; how the first open ended:", told.never);
        told.ends.iter().for_each(|(end, (n, _))| println!("{n:8} {end}"));
        println!(
            "{:8} times names of lost facts or pieces were gone; {} times one more is listed, which the damage names",
            told.names, told.more_names
        );
        println!("{:8} told more, {} of them true", told.more.0, told.more.1);
        told.true_ones.iter().for_each(|(what, (n, first))| println!("{n:8} TRUE {what} | first: {first}"));
        told.other.iter().for_each(|(what, (n, first))| println!("{n:8} OTHER {what} | first: {first}"));
        told.kinds.iter().for_each(|(what, (n, first))| println!("{n:8} KNOWN {what} | first: {first}"));
        told.known_and_cut
            .iter()
            .for_each(|(what, (n, first))| println!("{n:8} KNOWN AND CUT {what} | first: {first}"));
        told.silent.iter().for_each(|(what, (n, first))| println!("{n:8} SILENT {what} | first: {first}"));
        told.fields.iter().for_each(|(what, (n, first))| println!("{n:8} IN ALL {what} | first: {first}"));
        told.ways.iter().for_each(|(way, (n, all))| println!("{way}: the same after {all} of {n}"));
        let (n, all) = told.ways.values().fold((0, 0), |t, w| (t.0 + w.0, t.1 + w.1));
        println!(
            "AN OPEN THAT DID NOT SUCCEED: the next one told the same after {all} of {n}, in {} ways",
            told.ways.len()
        );
    }

    fn and(mut self, more: Told) -> Self {
        (self.never, self.names, self.more_names) =
            (self.never + more.never, self.names + more.names, self.more_names + more.more_names);
        self.more = (self.more.0 + more.more.0, self.more.1 + more.more.1);
        for (to, from) in [
            (&mut self.ends, more.ends),
            (&mut self.other, more.other),
            (&mut self.fields, more.fields),
            (&mut self.true_ones, more.true_ones),
            (&mut self.kinds, more.kinds),
            (&mut self.silent, more.silent),
            (&mut self.known_and_cut, more.known_and_cut),
        ] {
            from.into_iter().for_each(|(what, (n, place))| to.entry(what).or_insert((0, place)).0 += n);
        }
        for (way, (n, all)) in more.ways {
            let to = self.ways.entry(way).or_default();
            *to = (to.0 + n, to.1 + all);
        }
        self
    }
}

/// An open that does not succeed has opened the log already, and mended what it could. The next open that does succeed tells the same
/// as an open of the same disk that nothing disturbed, and shows the same.
///
/// `EVERY=1`: ended at every operation of the open, on fewer disks. Else at one, chosen anew for each disk. `FULL=1`: on more disks.
#[test]
fn what_a_refused_open_found_is_told_by_the_next() {
    let (full, every) = (std::env::var("FULL").is_ok(), std::env::var("EVERY").is_ok());
    let step = match (every, full) {
        (true, _) => 155,
        (_, true) => env("EACH", 13) as usize,
        _ => 115,
    };
    let mut disks = vec![(OLD_FILE.to_owned(), the_old_file_is_back())];
    for seed in 1..=if full { 4 } else { 1 } {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..STEPS).for_each(|_| run.step().unwrap());
        drop(run);
        let (record, mut rng) = (files.record(), seeded(seed));
        for after in (0..=record.len()).step_by(step) {
            let cut = record.disk(after, after as u64 % 4, &mut rng);
            disks.push((format!("seed {seed}, after {after}"), cut));
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let one = || {
        let mut told = Told::default();
        loop {
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some((of, cut)) = disks.get(i) else { return told };
            told.add(of, cut, &HURTS, &mut seeded(99 + i as u64), every);
        }
    };
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let told = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..cores).map(|_| scope.spawn(one)).collect();
        threads.into_iter().map(|t| t.join().unwrap()).fold(Told::default(), Told::and)
    });
    told.print(disks.len());
    assert!(WAYS.iter().all(|w| told.ways.get(&format!("{w:?}")).is_some_and(|n| n.0 > 100)), "{:?}", told.ways);
    assert!(told.other.is_empty() && told.more.0 == told.more.1);
    // That kind apart, so that it cannot grow unseen: 2 of 78,974 power cuts were measured with `EVERY`. With `FULL` each open is ended at one
    // operation, drawn by chance, and only the one between the write and the sync of the new log's first segment gives it: 2 of 62,754 on
    // dd783455d and 6 of as many on dfe2d8e5, where an open has some operations more, so that all of the draws fall otherwise.
    let aside: u64 = told.true_ones.iter().filter(|(what, _)| what.contains("set aside")).map(|(_, n)| n.0).sum();
    let most = match (every, full) {
        (true, _) => 10,
        (_, true) => 15,
        _ => 1,
    };
    assert!(aside <= most, "{aside} times a file more was set aside");
    // Else the look at what is told beyond has looked at nothing. Measured on dd783455d, by how the open ended: a plain run 9 (7 more bytes cut:
    // 6 after a short write and 1 after a power cut; 2 a neighbour behind a hole: a kill and a power cut), `EVERY` on 11 disks 378 more
    // bytes cut (372 after a short write, 6 after a power cut), and 2 a file set aside after a power cut. None after a failed sync.
    // On the 13 disks of a plain run there can be none: 0 to 47 under SHIFT 0 to 7. What it must have met are the opens that did not succeed, asked above.
    if every || full {
        assert!(told.more.1 >= if every { 200 } else { 10 }, "{:?}", told.more);
    }
}

/// The store was closed in order, and where syncs are not kept the end of a log can be lost all the same. Then the word of the close may be all that
/// says how far it went: `confirmed` is an older one here, as it can be there. The open is ended at every operation, and the next one tells no less. Also without room, and
/// with nothing in the reserve.
#[test]
fn closed_in_order_and_an_end_lost_is_told_however_the_open_ends() {
    let files = SimFiles::new();
    let mut run = Run::new(&files, 1, settings(), None).unwrap();
    (0..STEPS).for_each(|_| run.step().unwrap());
    drop(run);
    let keeps_none = Scene { disk: files.disk(), version: 1, says: Durability::BestEffort };
    let files = SimFiles::from_disk(files.disk(), true);
    let (s, _) = keeps_none.open(&files).unwrap();
    let older = files.disk().0["confirmed"].clone();
    for n in 0..5u8 {
        s.put(&[Put { statement: [n + 200; 32], row: [n + 200; 32], first_held: 1, bytes: &[n; 300] }]).unwrap();
        s.change(&[ceg_store::log::Change { space: 1, key: &[b'c', n], value: Some(&[n; 200]) }]).unwrap();
    }
    s.close().unwrap();
    let closed = files.disk();
    let mut disks = vec![("closed in order", closed.clone())];
    let mut with_older = closed.clone();
    with_older.0.insert("confirmed".to_owned(), older);
    disks.push(("closed in order, an older word of what is confirmed", with_older.clone()));
    with_older.0.remove("reserve");
    disks.push(("closed in order, an older word of what is confirmed, no reserve", with_older));
    let mut told = Told::default();
    let hurts = ["", "end-of log-0", "end-of own-0", "without log-0", "without own-0", "nothing-in confirmed"];
    for (i, (of, disk)) in disks.iter().enumerate() {
        told.add(of, disk, &hurts, &mut seeded(i as u64), true);
    }
    told.print(disks.len());
    // the scene is there: with syncs not kept and an end lost an open that nothing disturbed tells of it
    for (of, disk) in &disks {
        for end in ["end-of log-0", "end-of own-0"] {
            let scene = Scene { disk: hurt(disk, end).unwrap(), version: 1, says: Durability::BestEffort };
            let (_s, once) = scene.open(&SimFiles::from_disk(scene.disk.clone(), false)).unwrap();
            assert!(!once.damage.is_empty() && (once.facts_lost || once.statements_lost), "{of}, {end}: {once:?}");
        }
    }
    let n: u64 = told.ways.values().map(|w| w.0).sum();
    // `Refused`: the case with nothing in the reserve needs no kill
    assert!(WAYS.iter().all(|w| told.ways.get(&format!("{w:?}")).is_some_and(|n| n.0 > 20)), "{:?}", told.ways);
    assert!(n > 20_000 && told.other.is_empty() && told.more.0 == told.more.1, "{n}");
}

/// Bytes are destroyed in the middle of the log, and the index is gone. The open that makes it again finds that on its way. Killed once
/// the index is safe, nobody was told; and the next one begins to read where the index ends.
#[test]
fn a_kill_behind_the_flush_of_the_index_takes_no_damage_along() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    for n in 1..=6u8 {
        s.put(&[Put { statement: [n; 32], row: [n; 32], first_held: 1, bytes: &[n; 300] }]).unwrap();
    }
    s.close().unwrap();
    let mut disk = without_index(files.disk()).disk();
    let log = std::sync::Arc::make_mut(disk.0.get_mut("log-00000001").unwrap());
    let at = log.windows(300).position(|w| w == [3; 300]).unwrap();
    log[at - 40..at + 20].fill(0x5A);
    let files = SimFiles::from_disk(disk, true);
    // the record ends with the open: a store that is dropped closes its index, and then all was told
    let (s, at_once) = open(&files).unwrap();
    let all = files.record();
    drop(s);
    assert!(!at_once.damage.is_empty());
    let end = all.len();
    let silent: Vec<_> =
        (0..end).filter(|at| open(&all.killed(*at)).unwrap().1.damage.is_empty()).map(|at| (at, end)).collect();
    println!("killed at each of {end} operations: {} times the next open tells of no damage: {silent:?}", silent.len());
    // what is left of it: that something is lost, and is it said of the statement itself?
    let left = |at: usize| {
        let (s, then) = open(&all.killed(at)).unwrap();
        format!(
            "statements_lost {}, the statement {:?}",
            then.statements_lost,
            s.statement(&[3; 32]).map(|h| h.is_some())
        )
    };
    println!("at once: {}; after such a kill: {:?}", left(0), silent.first().map(|s| left(s.0)));
    assert!(silent.is_empty());
}

/// An open has succeeded, and nobody can know whether the host got what it told: it may die right then, for the very reason that the
/// disk is hurt. So the next open tells the same again, and the one after it, until the host has made a change that is safe, or has closed the store.
///
/// **One known fault is counted here and not hidden:** where the log ends in a segment that was tidied, for the last one and both notes that knew of it
/// are gone, the later open says that the index was an older one, and it was not (`proof_ends_in_tidied`). With `FULL=1` it must be met: when that is mended
/// this test fails, and the exception goes.
#[test]
fn what_an_open_told_is_told_again_until_the_host_goes_on() {
    let files = SimFiles::new();
    let mut run = Run::new(&files, 1, settings(), None).unwrap();
    (0..STEPS).for_each(|_| run.step().unwrap());
    drop(run);
    let (record, mut rng) = (files.record(), seeded(1));
    let (mut again, mut with_news, mut opens) = (BTreeMap::<&str, u64>::new(), 0, 0);
    let (mut wrong, mut not_older, mut true_neighbour) = (Tally::new(), 0, 0);
    let full = std::env::var("FULL").is_ok();
    let step = if full { 7 } else { 61 };
    for after in (0..=record.len()).step_by(step) {
        let cut = record.disk(after, after as u64 % 4, &mut rng);
        for (hurt, disk) in HURTS.iter().filter_map(|h| Some((h, hurt(&cut, h)?))) {
            for index in ["gone", "kept"] {
                let disk = if index == "gone" { without_index(disk.clone()).disk() } else { disk.clone() };
                let scene = Scene { disk, version: 1, says: Durability::Synced };
                let files = SimFiles::from_disk(scene.disk.clone(), true);
                // one that does not open tells nothing: what is asked of those is elsewhere
                let Ok((s, first)) = scene.open(&files) else { continue };
                // what a kept index covers is told by nobody later, so what counts is that there was something to tell
                if first.damage.is_empty() && first.cut == 0 && first.index_broke.is_none() {
                    continue;
                }
                with_news += 1;
                let mut look = |what: &'static str, files: &SimFiles, told: bool| {
                    let left = files.disk();
                    let (now, then) = scene.open(files).unwrap();
                    opens += 1;
                    let other = told_otherwise(&first, &then);
                    if told && other == ["another reason why the index was given up"] && ends_in_a_tidied(&scene.disk) {
                        // that one word and nothing else: what is read is the same
                        assert_eq!(then.index_broke, Some(Broke::Older));
                        assert_eq!(content(&now).unwrap(), content(&s).unwrap());
                        assert_eq!(lists(&now).unwrap(), lists(&s).unwrap());
                        not_older += 1;
                        return;
                    }
                    // the open that told it has written behind it since
                    if told
                        && other == ["a neighbour that was not there"]
                        && is_true(&scene, false, &left, &first, &then)
                    {
                        true_neighbour += 1;
                        return;
                    }
                    // What a walk finds is told as long as it is read, note or no note. A mended note and what was cut are not there any more.
                    let from_note = |o: &Opening| {
                        o.cut > 0 || o.damage.iter().any(|d| d.kind == Harm::Note && first.damage.contains(d))
                    };
                    match told {
                        true if other.is_empty() => *again.entry(what).or_default() += 1,
                        true => {
                            wrong
                                .entry(format!("{what}: {}", other.join(", ")))
                                .or_insert((0, format!("after {after}, hurt: {hurt}, index {index}")))
                                .0 += 1
                        }
                        false if !from_note(&then) => *again.entry(what).or_default() += 1,
                        false => {
                            wrong
                                .entry(format!("{what}: told again"))
                                .or_insert((0, format!("after {after}, hurt: {hurt}, index {index}")))
                                .0 += 1
                        }
                    }
                };
                let returned = files.record().len();
                let killed = files.record().killed(returned);
                look("killed when the open has returned", &killed, true);
                look("and killed once more", &SimFiles::from_disk(killed.disk(), true), true);
                let gone = files.record().disk(returned, after as u64 % 6, &mut rng);
                look("the power goes when the open has returned", &SimFiles::from_disk(gone, true), true);
                s.change(&[ceg_store::log::Change { space: 1, key: b"the host goes on", value: Some(b"1") }]).unwrap();
                let went_on = files.record();
                look("killed after the first safe change", &went_on.killed(went_on.len()), false);
                let closed = SimFiles::from_disk(scene.disk.clone(), true);
                scene.open(&closed).unwrap().0.close().unwrap();
                look("closed", &SimFiles::from_disk(closed.disk(), true), false);
            }
        }
    }
    println!("{with_news} opens had something to tell; {opens} opens after them; as it should be: {again:?}");
    println!("{not_older} times an index is called an older one that is none (known); {true_neighbour} times a neighbour more, and it is there");
    wrong.iter().for_each(|(what, (n, first))| println!("{n:6} {what} | first: {first}"));
    assert!(with_news > 100 && wrong.is_empty());
    assert!(true_neighbour * 100 < opens, "{true_neighbour}");
    assert!(if full { (1..=130).contains(&not_older) } else { not_older <= OLDER_PLAIN }, "{not_older}");
}

/// So often in a plain run at the most; each is proved from the disk by [`ends_in_a_tidied`]. Measured under SHIFT 0 to 15.
const OLDER_PLAIN: u64 = 36;

/// The last segment of the statements was tidied, and neither note says that there was one behind it.
fn ends_in_a_tidied(disk: &ceg_store::sim::Disk) -> bool {
    let last = disk.0.iter().rfind(|(n, b)| n.starts_with("log-") && b.len() > 1024);
    last.is_some_and(|(n, _)| n.ends_with("-b")) && ["newest-log", "confirmed"].iter().all(|n| !disk.0.contains_key(*n))
}

/// Two statements are confirmed, and three more in one commit. The power goes in the next one, some bytes of the first of the three are
/// destroyed, and the process is killed in the open that cuts off the torn end. That end is the only witness that the commit before it
/// was confirmed, as long as the log's own word waits for its sync. The first open listens to it and keeps the other two,
/// which are whole: the next open keeps them too, or says that something is lost.
#[test]
fn a_kill_in_the_open_that_cuts_the_end_takes_nothing_confirmed() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let texts: Vec<[u8; 300]> = (0..8).map(|n| [n; 300]).collect();
    let put = |ns: &[u8]| {
        let one = |n: &u8| Put { statement: [*n; 32], row: [*n; 32], first_held: 1, bytes: &texts[*n as usize] };
        _ = s.put(&ns.iter().map(one).collect::<Vec<_>>()).unwrap();
    };
    [&[1][..], &[2], &[3, 4, 5]].into_iter().for_each(put);
    let from = files.record().len();
    put(&[6]);
    let to = files.record().len();
    std::mem::forget(s);
    let (record, mut rng) = (files.record(), seeded(1));
    let sound = |s: &Sim| {
        let whole = |n: u8| matches!(s.statement(&[n; 32]), Ok(Some(h)) if h.text == Text::Whole(vec![n; 300]));
        [1, 2, 4, 5].into_iter().filter(|n| whole(*n)).count()
    };
    let (mut witnessed, mut opens, mut told) = (0, 0, 0);
    let mut silent = BTreeMap::<String, u64>::new();
    for (after, index) in (from..to).flat_map(|a| [(a, "gone"), (a, "kept")]) {
        for variant in (0..256).map(|v| v.min(2)) {
            let mut disk = record.disk(after, variant, &mut rng);
            if index == "gone" {
                disk = without_index(disk).disk();
            }
            let log = std::sync::Arc::make_mut(disk.0.get_mut("log-00000001").unwrap());
            let at = log.windows(300).position(|w| w == [3; 300]).unwrap();
            log[at - 40..at + 20].fill(0x5A);
            let files = SimFiles::from_disk(disk, true);
            let (s, at_once) = open(&files).unwrap();
            // without the witness the commit that was hurt looks like the torn one: the limit that is known
            if sound(&s) < 4 || at_once.cut == 0 {
                continue;
            }
            witnessed += 1;
            let open_at_once = files.record();
            for killed in 0..open_at_once.len() {
                let (s, then) = open(&open_at_once.killed(killed)).unwrap();
                opens += 1;
                match (sound(&s), then.statements_lost || !then.damage.is_empty()) {
                    (4, _) => {}
                    (_, true) => told += 1,
                    (n, false) => *silent.entry(format!("{} of 4 gone, index {index}", 4 - n)).or_default() += 1,
                }
            }
        }
    }
    println!("{witnessed} disks, {opens} opens after a kill; something whole gone and told: {told}; and not told: {silent:?}");
    assert!(witnessed > 20 && told == 0 && silent.is_empty());
}
