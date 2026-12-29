//! A full disk refuses what does not fit, and no more: the same store takes the next change when there is room, nobody opens it
//! again. Everything confirmed is there all the time, and nothing of what was refused, also if the power goes while the store
//! takes back what it had written of it.
//!
//! `FULL=1 cargo test --release --test proof_full -- --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, Files},
    sim::{
        harness::{power_cuts, power_cuts_in, Ledger, Plan, Seen, Subject},
        Fault, SimFile, SimFiles,
    },
    store::{Broke, Store},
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
    assert!(all.other.is_empty() && all.refused.len() > 5, "{all:?}");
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
                    if with.0.damage != without.0.damage {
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

/// An open that is refused for want of room has already opened the log, and mended what it could. The open that comes after it, with
/// room, tells everything that an open with room at once tells of the same disk, and shows the same; also after two refused ones.
#[test]
#[ignore = "red: a refused open mends the log and tells nobody what it found (src/store/mod.rs, NoRoomForIndex)"]
fn what_a_refused_open_found_is_told_by_the_next() {
    let full = std::env::var("FULL").is_ok();
    let mut counts = BTreeMap::<String, (u64, String)>::new();
    let mut refused = BTreeMap::<String, u64>::new();
    for seed in 1..=if full { 4 } else { 1 } {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..STEPS).for_each(|_| run.step().unwrap());
        drop(run);
        let (record, mut rng) = (files.record(), seeded(seed));
        for after in (0..=record.len()).step_by(if full { 3 } else { 23 }) {
            let cut = record.disk(after, after as u64 % 4, &mut rng);
            for hurt in
                ["", "log-0", "own-0", "newest-own", "own-first", "newest-log", "confirmed", "tidying", "a segment"]
            {
                let mut disk = cut.clone();
                let of = if hurt == "a segment" { "log-0" } else { hurt };
                let name = disk.0.keys().rfind(|n| n.starts_with(of)).cloned();
                match (hurt, name) {
                    ("", _) => {}
                    (_, None) => continue,
                    ("a segment", Some(name)) => _ = disk.0.remove(&name),
                    (_, Some(name)) => {
                        let b = std::sync::Arc::make_mut(disk.0.get_mut(&name).unwrap());
                        match hurt {
                            "log-0" | "own-0" => (60..b.len())
                                .step_by(700)
                                .for_each(|at| b.iter_mut().skip(at).take(40).for_each(|b| *b ^= 0x5A)),
                            _ => b.fill(0),
                        }
                    }
                }
                for (index, version, says) in [
                    ("gone", 1, Durability::Synced),
                    ("gone", 1, Durability::BestEffort),
                    ("kept", 1, Durability::Synced),
                    ("kept", 1, Durability::BestEffort),
                    // the index is there, and has to be made again
                    ("kept", 2, Durability::Synced),
                    ("kept", 2, Durability::BestEffort),
                ] {
                    let disk = if index == "gone" { without_index(disk.clone()).disk() } else { disk.clone() };
                    let mut set = settings();
                    set.log.begin_lost_anew = true;
                    let open = |files: &SimFiles| {
                        let files = Says(files.clone(), says);
                        Store::open(
                            std::sync::Arc::new(files.clone()),
                            || set.open_index(files.clone()),
                            ByBytes(version),
                            set,
                        )
                    };
                    let place =
                        format!("seed {seed}, after {after}, hurt: {hurt}, index {index}, rule {version}, {says:?}");
                    let mut say = |what: String| counts.entry(what).or_insert((0, place.clone())).0 += 1;
                    // the room at once
                    let Ok((s, at_once)) = open(&SimFiles::from_disk(disk.clone(), false)) else {
                        say("does not open with room either".to_owned());
                        continue;
                    };
                    let was = (content(&s), lists(&s));
                    for times in 1..=2 {
                        let files = SimFiles::from_disk(disk.clone(), false);
                        let mut kinds = vec![];
                        for _ in 0..times {
                            files.set_free(Some(0));
                            match open(&files) {
                                Ok(_) => break,
                                Err(e) => kinds.push(format!("{e:?}").split(' ').next().unwrap().to_owned()),
                            }
                        }
                        if kinds.len() < times {
                            continue;
                        }
                        *refused.entry(format!("{} times {}", times, kinds.join(", "))).or_default() += 1;
                        files.set_free(None);
                        let (s, then) = match open(&files) {
                            Ok(is) => is,
                            Err(e) => {
                                say(format!("DOES NOT OPEN after {times}: {e}"));
                                continue;
                            }
                        };
                        let is = (content(&s), lists(&s));
                        let same =
                            |a: &(Result<Names>, Result<String>), b: &(Result<Names>, Result<String>)| match (a, b) {
                                ((Ok(a), Ok(x)), (Ok(b), Ok(y))) => a == b && x == y,
                                _ => false,
                            };
                        let mut other = vec![];
                        let mut field = |name: &str, a: String, b: String| {
                            if a != b {
                                other.push(name.to_owned());
                            }
                        };
                        field("damage", format!("{:?}", at_once.damage), format!("{:?}", then.damage));
                        field("cut", format!("{:?}", at_once.cut), format!("{:?}", then.cut));
                        field("loose", format!("{:?}", at_once.loose), format!("{:?}", then.loose));
                        field("aside", format!("{:?}", at_once.aside), format!("{:?}", then.aside));
                        field("facts_lost", at_once.facts_lost.to_string(), then.facts_lost.to_string());
                        field("statements_lost", at_once.statements_lost.to_string(), then.statements_lost.to_string());
                        field("counts", format!("{:?}", at_once.counts), format!("{:?}", then.counts));
                        field("unrecorded", format!("{:?}", at_once.unrecorded), format!("{:?}", then.unrecorded));
                        field("index_broke", format!("{:?}", at_once.index_broke), format!("{:?}", then.index_broke));
                        field(
                            "index_made_again",
                            at_once.index_made_again.to_string(),
                            then.index_made_again.to_string(),
                        );
                        if !same(&was, &is) {
                            other.push("WHAT IS READ".to_owned());
                        }
                        match other.is_empty() {
                            true => say(format!("the same after {times}")),
                            false => say(format!("OTHER after {times}, {says:?}: {}", other.join(", "))),
                        }
                    }
                }
            }
        }
    }
    println!("refused: {refused:?}");
    counts.iter().for_each(|(what, (n, first))| println!("{n:6} {what} | first: {first}"));
    assert!(refused.values().sum::<u64>() > 500);
    assert!(counts.keys().all(|k| k.starts_with("the same") || k.starts_with("does not open with room either")));
}
