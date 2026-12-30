//! Two losses, one after the other, and an open between them that was stopped: hurt, stopped, hurt, stopped, and then an open that succeeds.
//!
//! What an open wrote down before it was stopped says what was true then. The next one took "the old index was asked for the names of lost facts" for an
//! answer about facts that were lost since: they read as if they had never been there, and nothing said that facts are lost. In every other search all damage is there
//! before the first open.
#![cfg(feature = "redb")]
use ceg_store::{
    files::{Durability, Files},
    log::Change,
    sim::{Disk, Fault, SimFiles},
    store::{Opening, Settings, Store, Text},
    types::Put,
    Error, Result,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

mod store_common;
use store_common::{env, seeded, settings, statement, ByBytes};

/// A host that promises this of its syncs.
#[derive(Clone)]
struct Host(SimFiles, Durability);
impl Files for Host {
    type File = <SimFiles as Files>::File;
    fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>> {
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
type OnHost = Store<Host, ceg_store::index::RedbIndex<Host>, ByBytes>;

fn open(files: &SimFiles, promise: Durability, rule: u64) -> Result<(OnHost, Opening)> {
    let (files, set) = (Host(files.clone(), promise), Settings { flush_every: 1000, ..settings() });
    Store::open(Arc::new(files.clone()), || set.open_index(files), ByBytes(rule), set)
}

const FACTS: u8 = 40;
const STATEMENTS: u8 = 40;
const FAULTS: [Fault; 3] = [Fault::Full, Fault::Sync, Fault::ShortWrite];

fn text(n: u8) -> Vec<u8> {
    statement(&[n % 5], &[n % 3], 1, 1, &[n; 400])
}

/// Facts and statements in several segments each, closed in order. One fact was deleted.
fn filled(promise: Durability) -> Disk {
    let files = SimFiles::new();
    let (s, _) = open(&files, promise, 1).unwrap();
    for n in 0..FACTS {
        s.change(&[Change { space: 1, key: &[n], value: Some(&[n; 200]) }]).unwrap();
        if n < STATEMENTS {
            s.put(&[Put { statement: [100 + n; 32], row: [n; 32], first_held: 1, bytes: &text(n) }]).unwrap();
        }
    }
    s.change(&[Change { space: 1, key: &[FACTS], value: Some(&[1; 9]) }]).unwrap();
    s.change(&[Change { space: 1, key: &[FACTS], value: None }]).unwrap();
    s.close().unwrap();
    files.disk()
}

fn segments(disk: &Disk, of: &str) -> Vec<String> {
    disk.0.keys().filter(|n| n.starts_with(of)).cloned().collect()
}

#[derive(Clone, Copy, Debug)]
enum How {
    Gone,
    Zeros,
    /// Behind its last commit is the beginning of one more, as the power left it: the next open cuts that off and says so, and it is no loss.
    Begun,
}
use How::*;

fn hurt(disk: &mut Disk, (name, how): (&str, How)) {
    match (disk.0.get_mut(name), how) {
        (Some(b), Zeros) => Arc::make_mut(b).fill(0),
        (Some(b), Begun) => Arc::make_mut(b).extend([0x55; 90]),
        _ => _ = disk.0.remove(name),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Is {
    There,
    Damaged,
    Nothing,
}

/// What a store has of every fact and every statement that it was given, and what the open said.
struct Seen {
    facts: Vec<Is>,
    statements: Vec<Is>,
    opening: Opening,
}

fn look(files: &SimFiles, promise: Durability, rule: u64) -> Seen {
    let (s, opening) = open(files, promise, rule).unwrap();
    let fact = |n: u8| match s.fact(1, &[n]) {
        Ok(Some(v)) => {
            assert_eq!(v, [n; 200], "the value of fact {n}");
            Is::There
        }
        Ok(None) => Is::Nothing,
        Err(Error::Damaged { .. }) => Is::Damaged,
        Err(e) => panic!("fact {n}: {e}"),
    };
    let statement = |n: u8| match s.statement(&[100 + n; 32]).unwrap().map(|v| v.text) {
        Some(Text::Whole(b)) => {
            assert_eq!(b, text(n), "the text of {n}");
            Is::There
        }
        Some(Text::Damaged) => Is::Damaged,
        Some(Text::Erased) => panic!("{n} was never erased"),
        None => Is::Nothing,
    };
    Seen { facts: (0..FACTS).map(fact).collect(), statements: (0..STATEMENTS).map(statement).collect(), opening }
}

/// Whether the note has names of lost facts for an index that is still to be made. An item is its length, a checksum, its kind and more; 64 is a name, and
/// 65 says that the index has them.
fn has_names(mut note: &[u8]) -> bool {
    let mut has = false;
    while let Some([a, b, c, d, _, _, _, _, kind]) = note.first_chunk::<9>() {
        has = *kind == 64 || has && *kind != 65;
        note = note.get(8 + u32::from_le_bytes([*a, *b, *c, *d]) as usize..).unwrap_or_default();
    }
    has
}

/// The disk that an open found behind one that was stopped.
struct Before(Durability, Disk);
impl Before {
    /// Syncs are not kept, the word of the last close is gone, and the note has no names yet: the index is there and nobody may believe it.
    fn nobody_may_ask(&self) -> bool {
        let there = |n: &str| self.1 .0.get(n).is_some_and(|b| !b.is_empty());
        let named = self.1 .0.get("not-told").is_some_and(|b| has_names(b));
        self.0 == Durability::BestEffort && !there("closed") && !named
    }
}

#[derive(Default, Debug)]
struct Count {
    /// Opens that succeeded behind one or two that were stopped.
    opens: usize,
    /// Of these, those that lack something, by name or not.
    lack: usize,
    /// Where a fact is damaged by name.
    named: usize,
    /// Something reads as if it had never been there, and the open does not say that such are lost.
    silent: Vec<String>,
    /// An open that was stopped before took a name along: the one that nothing stopped has it.
    fewer: Vec<String>,
    /// The same where syncs are not kept, and it is said that facts are lost: the word of the close went with the open that was stopped, so nobody
    /// may believe the old index any more, and it is not asked.
    unbelieved: usize,
}

impl Count {
    fn add(&mut self, seen: &Seen, right: Option<(&Before, &Seen)>, what: &dyn Fn() -> String) {
        let Seen { facts, statements, opening } = seen;
        self.opens += 1;
        let nothing = |all: &[Is]| all.iter().filter(|i| **i == Is::Nothing).count();
        self.lack += usize::from(facts.iter().chain(statements).any(|i| *i != Is::There));
        self.named += usize::from(facts.contains(&Is::Damaged));
        if nothing(facts) > 0 && !opening.facts_lost || nothing(statements) > 0 && !opening.statements_lost {
            let (f, s) = (nothing(facts), nothing(statements));
            self.silent.push(format!("{}: {f} facts and {s} statements are nothing: {opening:?}", what()));
        }
        let Some((before, right)) = right else { return };
        if right.facts.iter().zip(facts).any(|(r, now)| *r != Is::Nothing && *now == Is::Nothing) {
            match before.nobody_may_ask() && opening.facts_lost {
                false => self.fewer.push(format!("{}: {facts:?} and not {:?}", what(), right.facts)),
                true => self.unbelieved += 1,
            }
        }
    }
}

/// How an open is stopped.
#[derive(Clone, Copy, Debug)]
enum Stop {
    Killed(usize),
    Fails(u64, Fault),
}

/// The disk behind an open that was stopped so. None: the error did not come, or did not stop it.
fn stopped(disk: &Disk, promise: Durability, rule: u64, stop: Stop) -> Option<Disk> {
    let files = SimFiles::from_disk(disk.clone(), true);
    if let Stop::Fails(at, fault) = stop {
        files.fail_at(at, fault);
    }
    let opened = open(&files, promise, rule).map(drop);
    match stop {
        Stop::Killed(at) => {
            let record = files.record();
            (at <= record.len()).then(|| record.killed(at).disk())
        }
        Stop::Fails(..) => opened.is_err().then(|| files.disk()),
    }
}

/// `step`: only each so many of the places at which the first open is stopped. `behind`: so many of the second for each of them.
fn search(step: usize, behind: usize) -> Count {
    let hosts = [Durability::Synced, Durability::BestEffort];
    let wholes = hosts.map(filled);
    let (own, log) = (segments(&wholes[0], "own-0"), segments(&wholes[0], "log-0"));
    assert!(own.len() > 3 && log.len() > 2, "{own:?} {log:?}");
    let last = &own[own.len() - 1];
    let first: [&[(&str, How)]; 8] = [
        &[],
        &[(&own[1], Gone)],
        &[(&own[1], Zeros)],
        &[(&own[2], Gone)],
        &[(&log[1], Gone)],
        // what is cut off stands in the note too, before the names
        &[(last, Begun), (&log[log.len() - 1], Begun), (&own[1], Gone)],
        &[("newest-own", Zeros)],
        &[("index", Zeros)],
    ];
    let second = [
        (&*own[2], Gone),
        (&own[1], Gone),
        (&own[0], Gone),
        (&own[2], Zeros),
        (&log[0], Gone),
        (&log[1], Zeros),
        ("index", Zeros),
        ("newest-own", Gone),
        ("confirmed", Gone),
    ];
    let mut cases = vec![];
    for (promise, whole) in hosts.iter().zip(&wholes) {
        for one in first {
            for rules in [[2, 1, 1], [2, 2, 2], [1, 2, 2], [1, 1, 1]] {
                let mut disk = whole.clone();
                one.iter().for_each(|one| hurt(&mut disk, *one));
                cases.push((*promise, one, rules, disk));
            }
        }
    }
    let (next, all) = (AtomicUsize::new(0), Mutex::new(Count::default()));
    let work = |n: usize, (promise, one, rules, disk): &(Durability, &[(&str, How)], [u64; 3], Disk)| {
        let mut count = Count::default();
        let mut rng = seeded(n as u64);
        let (promise, whole) = (*promise, SimFiles::from_disk(disk.clone(), true));
        drop(open(&whole, promise, rules[0]).unwrap());
        let (kills, operations) = (whole.record().len(), whole.operations());
        let stops = (0..=kills).map(Stop::Killed);
        let stops = stops.chain((0..operations * 3).map(|n| Stop::Fails(n / 3, FAULTS[n as usize % 3])));
        for (m, stop) in stops.enumerate().filter(|(m, _)| m % step == n % step) {
            let Some(disk) = stopped(disk, promise, rules[0], stop) else { continue };
            for two in second.iter().skip(m % 2).step_by(if step > 1 { 2 } else { 1 }) {
                let mut disk = disk.clone();
                hurt(&mut disk, *two);
                let what = || format!("{promise:?}, {one:?}, {stop:?}, then {two:?}, rules {rules:?}");
                let files = SimFiles::from_disk(disk.clone(), true);
                // what is lost with the logs' first word is not opened unless the caller says so
                match open(&files, promise, rules[1]).map(drop) {
                    Err(Error::Lost { .. }) => continue,
                    opened => opened.unwrap_or_else(|e| panic!("{}: {e}", what())),
                }
                let (kills, operations) = (files.record().len() as u64 + 1, files.operations());
                let right = look(&SimFiles::from_disk(disk.clone(), false), promise, rules[1]);
                count.add(&right, None, &what);
                for _ in 0..behind {
                    let stop = match rng.below(3) {
                        0 => Stop::Fails(rng.below(operations), FAULTS[rng.below(3) as usize]),
                        _ => Stop::Killed(rng.below(kills) as usize),
                    };
                    let Some(disk) = stopped(&disk, promise, rules[1], stop) else { continue };
                    let seen = look(&SimFiles::from_disk(disk.clone(), false), promise, rules[2]);
                    count.add(&seen, Some((&Before(promise, disk), &right)), &|| format!("{}, {stop:?}", what()));
                }
            }
        }
        count
    };
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| loop {
                let n = next.fetch_add(1, Ordering::Relaxed);
                let Some(case) = cases.get(n) else { break };
                let one = work(n, case);
                let mut all = all.lock().unwrap();
                all.opens += one.opens;
                all.lack += one.lack;
                all.named += one.named;
                all.unbelieved += one.unbelieved;
                all.silent.extend(one.silent);
                all.fewer.extend(one.fewer);
            });
        }
    });
    all.into_inner().unwrap()
}

fn say(all: &Count) {
    println!(
        "{} opens; {} lack something, {} have facts that are damaged by name, {} without the names of an index that is not believed; {} SILENT, {} FEWER NAMES",
        all.opens,
        all.lack,
        all.named,
        all.unbelieved,
        all.silent.len(),
        all.fewer.len()
    );
    assert!(all.silent.is_empty(), "{:#?}", &all.silent[..all.silent.len().min(6)]);
    assert!(all.fewer.is_empty(), "{:#?}", &all.fewer[..all.fewer.len().min(6)]);
}

/// Every fact and every statement is there, or damaged by name, or the store says that such are lost.
#[test]
fn what_is_lost_between_two_opens_is_told() {
    let all = search(29, 2);
    say(&all);
    assert!(all.opens > 1000 && all.lack > 500 && all.named > 300, "{} {} {}", all.opens, all.lack, all.named);
}

/// All of it: `FULL=1 cargo test --release --test store_two_losses -- --ignored --nocapture`.
#[test]
#[ignore = "with FULL=1: some minutes"]
fn all_of_them() {
    if std::env::var("FULL").is_err() {
        return println!("nothing is asked without FULL=1");
    }
    let step = env("STEP", 1) as usize;
    let all = search(step, 3);
    say(&all);
    assert!(
        all.opens * step > 200_000 && all.lack * step > 100_000 && all.named * step > 40_000,
        "{} {} {}",
        all.opens,
        all.lack,
        all.named
    );
}
