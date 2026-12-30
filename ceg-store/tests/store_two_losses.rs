//! Two losses, one after the other, and an open between them that was stopped: hurt, stopped, hurt, stopped, and then an open that succeeds.
//!
//! What an open wrote down before it was stopped says what was true then. The next one took "the old index was asked for the names of lost facts" for an
//! answer about facts that were lost since: they read as if they had never been there, and nothing said that facts are lost. In every other search all damage is there
//! before the first open.
#![cfg(feature = "redb")]
use ceg_store::{
    files::{Durability, Files},
    index::{Index, Walk},
    log::Change,
    sim::{Disk, Fault, SimFiles},
    store::{Opening, Settings, Store, Text},
    types::{At, Put},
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
    let (files, mut set) = (Host(files.clone(), promise), Settings { flush_every: 1000, ..settings() });
    // the host goes on without a log that is lost, and is told so
    set.log.begin_lost_anew = true;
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
    all.silent.iter().chain(&all.fewer).for_each(|s| println!("XX {}", s.split(", rules").next().unwrap()));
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

/// A second loss that the log tells in the words of the first, each of one log.
#[derive(Clone, Copy, Debug)]
enum Again {
    /// The last file is shorter, and shorter still: a file has one end to lose.
    Shorter,
    /// The same of a file in the middle.
    ShorterInside,
    /// The last file is gone, and then the one before it, which is the last now.
    OneMoreGone,
    /// All files of the log are gone, and then the new one too: it is begun anew twice.
    AllGone,
    /// The first file is gone with the note that says where the log begins, and then the next one is, with that note once more.
    FirstNote,
    /// A file in the middle is gone, and then the last commits of the one before it: how long that was the lost one said.
    GoneThenTheEndBefore,
    /// The same with a header that is damaged. The log says the same of both losses.
    HeaderThenTheEndBefore,
}
use Again::*;

fn lose(disk: &mut Disk, of: &str, how: Again, whole: &Disk, second: bool) {
    let all = segments(whole, of);
    let (last, inside) = (&all[all.len() - 1], &all[1]);
    let mut shorter = |name: &String| {
        let len = whole.0[name].len() * if second { 1 } else { 2 } / 3;
        if let Some(b) = disk.0.get_mut(name) {
            Arc::make_mut(b).truncate(len);
        }
    };
    match how {
        Shorter => shorter(last),
        ShorterInside => shorter(inside),
        OneMoreGone => _ = disk.0.remove(&all[all.len() - 1 - usize::from(second)]),
        FirstNote => {
            hurt(disk, (&format!("{}-first", &of[..3]), Zeros));
            disk.0.remove(&all[usize::from(second)]);
        }
        GoneThenTheEndBefore | HeaderThenTheEndBefore if second => {
            // whole commits go, so nothing in that file says so
            let index = settings().open_index(SimFiles::from_disk(whole.clone(), false)).unwrap();
            let mut places = vec![];
            let mut add = |at: At| places.extend(inside.contains(&format!("-{:08}", at.segment)).then_some(at.offset));
            match of {
                "own-0" => index.all_facts(&mut |_, _, at| {
                    add(at);
                    Walk::On
                }),
                _ => index.feed(0, &mut |held| {
                    add(held.at);
                    Walk::On
                }),
            }
            .unwrap();
            places.sort_unstable();
            Arc::make_mut(disk.0.get_mut(inside).unwrap()).truncate(places[places.len() - 2] as usize);
        }
        GoneThenTheEndBefore => _ = disk.0.remove(&all[2]),
        HeaderThenTheEndBefore => Arc::make_mut(disk.0.get_mut(&all[2]).unwrap())[..1024].fill(0),
        AllGone => segments(disk, of).iter().for_each(|n| _ = disk.0.remove(n)),
    }
}

/// What an open wrote down of the first loss is the same as what is to be said of the second. So "that is known" must not be the answer to the second one.
#[test]
fn a_second_loss_in_the_words_of_the_first_is_told() {
    let mut all = Count::default();
    // of each scene: opens behind both losses where the old index was still as it was closed, and what was lost in them
    let mut asked = vec![];
    let scenes =
        [Shorter, ShorterInside, OneMoreGone, AllGone, FirstNote, GoneThenTheEndBefore, HeaderThenTheEndBefore]
            .into_iter()
            .flat_map(|how| [("own-0", how), ("log-0", how)]);
    for (n, (of, how)) in scenes.enumerate() {
        let (mut old, mut lost) = (0, 0);
        for promise in [Durability::Synced, Durability::BestEffort] {
            let whole = filled(promise);
            for rules in [[1, 1, 1], [2, 2, 2], [2, 1, 1]] {
                let mut rng = seeded(n as u64);
                let mut once = whole.clone();
                lose(&mut once, of, how, &whole, false);
                let files = SimFiles::from_disk(once.clone(), true);
                drop(open(&files, promise, rules[0]).unwrap());
                let (kills, operations) = (files.record().len(), files.operations());
                let stops = (0..=kills).map(Stop::Killed);
                let stops = stops.chain((0..operations * 3).map(|n| Stop::Fails(n / 3, FAULTS[n as usize % 3])));
                for stop in stops.skip(n % 3).step_by(3) {
                    let Some(mut disk) = stopped(&once, promise, rules[0], stop) else { continue };
                    lose(&mut disk, of, how, &whole, true);
                    let what = format!("{promise:?}, {of} {how:?}, {stop:?}, rules {rules:?}");
                    let right = look(&SimFiles::from_disk(disk.clone(), false), promise, rules[1]);
                    all.add(&right, None, &|| what.clone());
                    // where syncs are kept an index that nobody has touched since the close still knows every fact, so each is there or damaged by name
                    if promise == Durability::Synced && disk.0.get("index") == whole.0.get("index") {
                        assert!(!right.facts.contains(&Is::Nothing), "{what}: {:?} {:?}", right.facts, right.opening);
                        old += 1;
                        let gone = |all: &[Is]| all.iter().filter(|i| **i != Is::There).count();
                        lost += gone(&right.facts) + gone(&right.statements);
                    }
                    let files = SimFiles::from_disk(disk.clone(), true);
                    drop(open(&files, promise, rules[1]).unwrap());
                    let (kills, operations) = (files.record().len() as u64 + 1, files.operations());
                    for _ in 0..3 {
                        let stop = match rng.below(3) {
                            0 => Stop::Fails(rng.below(operations), FAULTS[rng.below(3) as usize]),
                            _ => Stop::Killed(rng.below(kills) as usize),
                        };
                        let Some(disk) = stopped(&disk, promise, rules[1], stop) else { continue };
                        let seen = look(&SimFiles::from_disk(disk.clone(), false), promise, rules[2]);
                        all.add(&seen, Some((&Before(promise, disk), &right)), &|| format!("{what}, {stop:?}"));
                    }
                }
            }
        }
        asked.push((of, how, old, lost));
    }
    println!("{asked:?}");
    say(&all);
    // all of the first loss's opens lack something, so these count the scenes; without the losses the last two are 0
    assert!(all.opens > 8000 && all.lack == all.opens && all.named > 2000, "{} {} {}", all.opens, all.lack, all.named);
    let (old, lost) = asked.iter().fold((0, 0), |(o, l), a| (o + a.2, l + a.3));
    assert!(old > 15 && lost > 200, "{asked:?}");
}
