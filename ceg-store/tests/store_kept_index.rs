//! An open that ends with an error where syncs are not kept, and the open after it: it has to tell what an open tells that nothing disturbed, and to
//! answer everything as that one does.
//!
//! The loss is in `not-told` then, and the word of the last close is still there. That open once took the loss for no news and kept the index, which a first open
//! deletes. So it told less, and when the host closed the store in order after that, no open ever said that statements are lost.
#![cfg(feature = "redb")]
use ceg_store::{
    files::{Durability, Files},
    log::Change,
    sim::{Disk, Fault, SimFiles},
    store::{Broke, Opening, Settings, Store, Text},
    types::{Held, Put},
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

mod store_common;
use store_common::{env, id, key, settings, statement, ByBytes, FAMILIES};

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

const POOR: Durability = Durability::BestEffort;
const KEEPS: Durability = Durability::Synced;
fn open(files: &SimFiles, promise: Durability) -> Result<(OnHost, Opening)> {
    let (files, set) = (Host(files.clone(), promise), Settings { flush_every: 1000, ..settings() });
    Store::open(Arc::new(files.clone()), || set.open_index(files), ByBytes(1), set)
}

const FAULTS: [Fault; 3] = [Fault::Full, Fault::Sync, Fault::ShortWrite];

// what was put: statement `n` of row `n / 2`, and fact `n`, with one value and later with another
fn of(n: u8) -> [u8; 32] {
    [100 + n; 32]
}
fn row(n: u8) -> [u8; 32] {
    [n / 2; 32]
}
fn bytes(n: u8) -> Vec<u8> {
    statement(&[n % 5], &[n % 3], 1, 1, &vec![n; 200 + 100 * usize::from(n % 6)])
}
fn put(s: &OnHost, n: u8) {
    s.put(&[Put { statement: of(n), row: row(n), first_held: 1, bytes: &bytes(n) }]).unwrap();
}
fn change(s: &OnHost, n: u8, value: Option<u8>) {
    let value = value.map(|v| [v; 150]);
    s.change(&[Change { space: 1, key: &[n], value: value.as_ref().map(|v| &v[..]) }]).unwrap();
}

/// A store with some of everything, closed in order; and as it was closed the time before.
fn stores(promise: Durability) -> [Disk; 2] {
    let files = SimFiles::new();
    let (s, _) = open(&files, promise).unwrap();
    for n in 0..14 {
        put(&s, n);
        change(&s, n, Some(n));
    }
    [3, 6, 9, 12].iter().for_each(|n| s.set_proof(*n, 1, &[*n as u8; 9]).unwrap());
    assert!(s.erase_voice(&of(3)).unwrap());
    s.close().unwrap();
    let before = files.disk();
    let (s, _) = open(&files, promise).unwrap();
    (14..22).for_each(|n| put(&s, n));
    (0..14).step_by(2).for_each(|n| change(&s, n, Some(100 + n)));
    change(&s, 5, None);
    s.set_proof(16, 1, &[16; 9]).unwrap();
    assert_eq!(s.erase(&row(8)).unwrap(), 2);
    (1..s.segments()).for_each(|n| _ = s.tidy(n).unwrap());
    (0..3).for_each(|_| _ = s.tidy_facts(false).unwrap());
    s.close().unwrap();
    let now = files.disk();
    let gone = before.0.keys().filter(|n| !now.0.contains_key(*n)).count();
    assert!(gone > 2 && now.0.keys().filter(|n| n.starts_with("log-0")).count() > 2, "{:?}", now.0.keys());
    [now, before]
}

const HURTS: u64 = 14;
/// The file is gone, empty, all zeros, too short, wrong everywhere, as it was at the close before, or has one wrong bit.
fn hurt([disk, before]: [&Disk; 2], name: &str, how: u64) -> Disk {
    let mut disk = disk.clone();
    if let (6, Some(b)) = (how, before.0.get(name)) {
        disk.0.insert(name.into(), b.clone());
        return disk;
    }
    let Some(b) = disk.0.get_mut(name) else { return disk };
    let b = Arc::make_mut(b);
    let len = b.len();
    match how {
        0 | 6 => _ = disk.0.remove(name),
        1 => b.clear(),
        2 => b.fill(0),
        3 => b.truncate(len / 2),
        4 => b.truncate(len.saturating_sub(100)),
        5 => b.iter_mut().step_by(16).for_each(|b| *b ^= 8),
        n => _ = b.get_mut(n as usize * 7919 % len.max(1)).map(|b| *b ^= 1),
    }
    disk
}

/// What a store says of one statement or fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    Nothing,
    Damaged,
    Erased,
    /// The byte that its text or value is made of.
    Whole(u8),
}

/// Every answer of a store. `wrong`: what was never put, whatever happened to the disk.
#[derive(Default)]
struct Answers {
    statements: Vec<Said>,
    facts: Vec<Said>,
    /// Of each list the statements, rows or keys in it.
    lists: BTreeMap<String, Vec<u8>>,
    proofs: Vec<u64>,
    wrong: Vec<String>,
}

const ASKED: u8 = 26;
fn ask(s: &OnHost) -> Answers {
    let mut a = Answers::default();
    let text = |t: &Text| match t {
        Text::Whole(b) => Said::Whole(b[b.len() - 1]),
        Text::Erased => Said::Erased,
        Text::Damaged => Said::Damaged,
    };
    let number = |h: &Held| h.statement[0] - 100;
    for n in 0..ASKED {
        let voice = s.statement(&of(n)).unwrap();
        a.statements.push(voice.as_ref().map_or(Said::Nothing, |v| text(&v.text)));
        let in_row = s.row(&row(n)).unwrap();
        for v in in_row.iter().chain(&voice) {
            let is = number(&v.held);
            if matches!(&v.text, Text::Whole(b) if *b != bytes(is)) || v.held.row != row(is) || row(is) != row(n) {
                a.wrong.push(format!("the text or the row of {is}: {:?}", v.held));
            }
        }
        if voice.as_ref().is_some_and(|v| v.held.statement != of(n)) {
            a.wrong.push(format!("another statement for {n}"));
        }
        if s.held(&of(n)).unwrap().is_some() != voice.is_some() {
            a.wrong.push(format!("held and statement disagree on {n}"));
        }
        a.lists.insert(format!("row {n}"), in_row.iter().map(|v| number(&v.held)).collect());
        a.lists.insert(format!("voices {n}"), s.voices(&row(n)).unwrap().iter().map(number).collect());
        a.facts.push(match s.fact(1, &[n]) {
            Ok(None) => Said::Nothing,
            Ok(Some(v)) => {
                if v != [n; 150] && v != [100 + n; 150] {
                    a.wrong.push(format!("the value of fact {n}"));
                }
                Said::Whole(v[0])
            }
            Err(Error::Damaged { .. }) => Said::Damaged,
            Err(e) => panic!("fact {n}: {e}"),
        });
    }
    let feed = s.feed(0, 99).unwrap();
    if feed.windows(2).any(|w| w[0].number >= w[1].number) {
        a.wrong.push("two of one number".into());
    }
    // A proof is bytes to the store, kept under a number. Here each is made of the number that its statement had when it was put, so it is known by
    // itself which statement it is for. One that is erased has none, and none is under a number that nobody has.
    for n in 0..99 {
        let Some((rules, proof)) = s.proof(n).unwrap() else { continue };
        let of = feed.iter().find(|h| h.number == n);
        if of.is_none_or(|h| {
            rules != 1 || proof != [number(h) + 1; 9] || a.statements[usize::from(number(h))] == Said::Erased
        }) {
            a.wrong.push(format!("the proof {n}: {rules} {proof:?} of {of:?}"));
        }
        a.proofs.push(n);
    }
    let listed: Vec<_> = s.proofs(1, 0, 99).unwrap().iter().map(|h| h.number).collect();
    if listed != a.proofs {
        a.wrong.push(format!("proofs are listed for {listed:?} and given for {:?}", a.proofs));
    }
    let mut list = |name: String, held: Vec<Held>| _ = a.lists.insert(name, held.iter().map(number).collect());
    (0..3).for_each(|k| list(format!("under {k}"), s.under(&key(k), 99).unwrap()));
    (0..5).for_each(|n| list(format!("namers {n}"), s.namers(&id(n), 99).unwrap()));
    list("room".into(), s.room(&key(1), &FAMILIES).unwrap());
    list("feed".into(), feed);
    a.lists.insert(
        "statements_from".into(),
        s.statements_from(&[0; 32], 99).unwrap().iter().map(|i| i[0] - 100).collect(),
    );
    a.lists.insert("facts".into(), s.facts(1, &[], 99).unwrap().iter().map(|k| k[0]).collect());
    a
}

/// The damages an open tells of, and whether facts and statements are lost.
type Told = (BTreeSet<String>, bool, bool);
fn told(o: &Opening) -> Told {
    let damage = o.damage.iter().map(|d| format!("{:?} of {} at {}", d.kind, d.file, d.at)).collect();
    (damage, o.facts_lost, o.statements_lost)
}
/// `now` leaves out something that `right` says.
fn is_less(right: &Told, now: &Told) -> bool {
    !right.0.is_subset(&now.0) || right.1 && !now.1 || right.2 && !now.2
}

/// How the answers of the open after an error differ from those of an undisturbed one: in ways that are known, counted; and in others, which are wrong.
#[derive(Default, Debug)]
struct Sorted {
    /// Opens that failed, each asked by the next one.
    failed: usize,
    /// Of these the next one had to look at a loss that was written down already, with the index and the word of the close still there.
    noted: usize,
    same: usize,
    /// A statement whose text is gone is there as damaged or erased in one of the two, and not in the other.
    listed: usize,
    /// Only the undisturbed one has its proofs, or only the other.
    proofs: usize,
    /// Proofs that were given by the open after an error, each compared with its statement.
    given: usize,
    /// A fact that was deleted is named as damaged: an old index had it.
    named: usize,
    /// The undisturbed one kept an index that names a file which went, and says damaged; the other reads it.
    better: usize,
    /// One of the two was made again over a damaged record: what is damaged or erased in both is not under its keys there.
    keyless: usize,
    less: Vec<String>,
    /// The host has closed the store in order since, and still no open says that something is lost.
    never: Vec<String>,
    wrong: Vec<String>,
}

fn sort(right: &Answers, now: Answers, case: &str, all: &mut Sorted) {
    all.wrong.extend(now.wrong.iter().map(|w| format!("{case}: {w}")));
    let (mut listed, mut named, mut better, mut keyless) = (false, false, false, false);
    let mut other = vec![];
    let mut differ = BTreeSet::new();
    for (n, (was, is)) in right.statements.iter().zip(&now.statements).enumerate().filter(|(_, (a, b))| a != b) {
        differ.insert(n as u8);
        match (was, is) {
            (Said::Nothing, Said::Damaged | Said::Erased) | (Said::Damaged | Said::Erased, Said::Nothing) => {
                listed = true
            }
            (Said::Damaged, Said::Whole(_)) => better = true,
            _ => other.push(format!("{case}: statement {n} is {is:?} and was {was:?}")),
        }
    }
    let mut facts = BTreeSet::new();
    for (n, (was, is)) in right.facts.iter().zip(&now.facts).enumerate().filter(|(_, (a, b))| a != b) {
        facts.insert(n as u8);
        match (was, is) {
            (Said::Nothing, Said::Damaged) | (Said::Damaged, Said::Nothing) if n == 5 => named = true,
            (Said::Damaged, Said::Whole(_)) => better = true,
            _ => other.push(format!("{case}: fact {n} is {is:?} and was {was:?}")),
        }
    }
    // a list differs only in what is sorted already
    for (name, was) in &right.lists {
        let (is, differ) = (&now.lists[name], if name == "facts" { &facts } else { &differ });
        let rest = |l: &[u8]| l.iter().filter(|n| !differ.contains(n)).copied().collect::<Vec<_>>();
        // what has no text in either has no keys and names in an index that is made again
        let textless = |n: &u8| {
            let said = [&right.statements, &now.statements].map(|s| s[usize::from(*n)]);
            name != "facts" && said.iter().all(|s| matches!(s, Said::Erased | Said::Damaged))
        };
        let (was_rest, is_rest) = (rest(was), rest(is));
        let without = |l: Vec<u8>| l.into_iter().filter(|n| !textless(n)).collect::<Vec<_>>();
        let by_key = ["under", "namers", "room"].iter().any(|of| name.starts_with(of));
        if was_rest != is_rest && by_key && without(was_rest.clone()) == without(is_rest.clone()) {
            keyless = true;
        } else if was_rest != is_rest {
            other.push(format!("{case}: {name} has {is:?} and had {was:?}"));
        }
    }
    let proofs = right.proofs != now.proofs;
    all.same += usize::from(!(listed || named || better || keyless || proofs) && other.is_empty());
    all.listed += usize::from(listed);
    all.named += usize::from(named);
    all.better += usize::from(better);
    all.keyless += usize::from(keyless);
    all.proofs += usize::from(proofs);
    all.given += now.proofs.len();
    all.wrong.extend(other);
}

/// One disk, and each `step`th of the errors that an open can meet on it.
fn after_errors(what: &str, disk: &Disk, promise: Durability, first: u64, step: u64, all: &mut Sorted) {
    let whole = SimFiles::from_disk(disk.clone(), false);
    // the logs are lost and the store says so and does not open
    let Ok((s, opening)) = open(&whole, promise) else { return };
    let (operations, right_told, right) = (whole.operations(), told(&opening), ask(&s));
    drop(s);
    all.wrong.extend(right.wrong.iter().map(|w| format!("{what}, undisturbed: {w}")));
    for at in (first..operations * 3).step_by(step as usize) {
        let (fault, at) = (FAULTS[at as usize % 3], at / 3);
        let case = format!("{what}, {fault:?} at {at}");
        let files = SimFiles::from_disk(disk.clone(), false);
        files.fail_at(at, fault);
        if open(&files, promise).is_ok() {
            continue;
        }
        files.heal();
        all.failed += 1;
        let there = |n: &str| files.disk().0.get(n).is_some_and(|b| !b.is_empty());
        all.noted += usize::from(there("not-told") && there("index") && there("closed"));
        let (s, opening) = open(&files, promise).unwrap();
        let now = told(&opening);
        if is_less(&right_told, &now) {
            all.less.push(format!("{case}: {now:?} instead of {right_told:?}"));
        }
        let answers = ask(&s);
        // Whatever kind of difference it is: nothing that was put reads as if it had never been there unless the open says that such is lost.
        for (told, answers, of) in [(&right_told, &right, "undisturbed"), (&now, &answers, "after the error")] {
            let gone = |all: &[Said], put: std::ops::Range<usize>, but| {
                put.into_iter().any(|n| n != but && all[n] == Said::Nothing)
            };
            if gone(&answers.facts, 0..14, 5) && !told.1 || gone(&answers.statements, 0..22, 99) && !told.2 {
                all.less.push(format!("{case}, {of}: something is not there, and only this is told: {told:?}"));
            }
        }
        // the one fact that was deleted is named only by an index of before that
        if [&answers, &right].iter().any(|a| a.facts[5] == Said::Damaged) && !what.contains("index hurt 6") {
            all.wrong.push(format!("{case}: the deleted fact is named, and no old index was there"));
        }
        sort(&right, answers, &case, all);
        // the host closes it in order and goes on, and what was said to be lost stays so
        s.close().unwrap();
        for time in 1..3 {
            let (s, opening) = open(&files, promise).unwrap();
            if right_told.1 && !opening.facts_lost || right_told.2 && !opening.statements_lost {
                all.never.push(format!("{case}: open {time} after a close says that nothing is lost"));
            }
            if time == 1 {
                put(&s, ASKED - 1);
                change(&s, ASKED - 1, Some(ASKED - 1));
            }
            all.wrong.extend(ask(&s).wrong.iter().map(|w| format!("{case}, open {time} after a close: {w}")));
            s.close().unwrap();
        }
    }
}

fn say(all: &Sorted) {
    println!(
        "{} opens failed; in {} the loss was noted, and the index and the word of the close there. The next one: {} times all the same; {} other proofs, {} given and each the right one unless it says WRONG; \
         {} times something without its text is listed in one of the two; {} times a deleted fact is named; {} times it reads what the other calls damaged; {} times something without its text in both is not under its keys in one; \
         {} LESS TOLD, {} NEVER, {} WRONG",
        all.failed, all.noted, all.same, all.proofs, all.given, all.listed, all.named, all.better, all.keyless, all.less.len(), all.never.len(), all.wrong.len()
    );
    assert!(all.never.is_empty(), "{:#?}", &all.never[..all.never.len().min(9)]);
    assert!(all.less.is_empty(), "{:#?}", &all.less[..all.less.len().min(9)]);
    assert!(all.wrong.is_empty(), "{:#?}", &all.wrong[..all.wrong.len().min(9)]);
}

/// The newest segment of the statements is hurt from its head on. Or one before it is wrong all over or too short, which only shows when the log is read from
/// its beginning, and beside it the note `newest-own` is gone, which every open sees: once the host had closed the store, no open ever said more than that.
#[test]
fn a_loss_that_is_noted_takes_the_index_with_it() {
    let [disk, before] = stores(POOR);
    let disks = [&disk, &before];
    let logs: Vec<_> = disk.0.keys().filter(|n| n.starts_with("log-0")).collect();
    let (last, middle) = (logs[logs.len() - 1], logs[logs.len() - 2]);
    let beside = hurt(disks, "newest-own", 0);
    for (what, hurt) in [
        (format!("{middle} is wrong and newest-own gone"), hurt([&beside, &before], middle, 5)),
        (format!("{middle} is short and newest-own gone"), hurt([&beside, &before], middle, 4)),
        (format!("{last} is zeros"), hurt(disks, last, 2)),
        (format!("{last} is wrong"), hurt(disks, last, 5)),
    ] {
        let whole = open(&SimFiles::from_disk(hurt.clone(), false), POOR).unwrap().1;
        assert!(whole.statements_lost && whole.index_made_again, "{what}: {whole:?}");
        let mut all = Sorted::default();
        after_errors(&what, &hurt, POOR, 0, 1, &mut all);
        println!("{what}:");
        say(&all);
        assert!(all.failed > 60 && all.noted > 3, "{what}: {all:?}");
    }
}

/// `closed`: what the host promised when the store was closed. `promise`: and what it does now, on every open after that.
fn search(closed: Durability, promise: Durability, alone: u64, pairs: u64) -> Sorted {
    let [disk, before] = stores(closed);
    let disks = [&disk, &before];
    let names: BTreeSet<&String> = disk.0.keys().chain(before.0.keys()).filter(|n| *n != "reserve").collect();
    let mut cases = vec![];
    for a in &names {
        cases.extend((0..HURTS).map(|how| (format!("{a} hurt {how}"), hurt(disks, a, how), alone)));
        for b in names.iter().filter(|b| *b > a) {
            cases.extend((0..49).map(|how| {
                let both = hurt([&hurt(disks, a, how / 7), &before], b, how % 7);
                (format!("{a} hurt {} and {b} hurt {}", how / 7, how % 7), both, pairs)
            }));
        }
    }
    let (next, all) = (AtomicUsize::new(0), Mutex::new(Sorted::default()));
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| loop {
                let n = next.fetch_add(1, Ordering::Relaxed);
                let Some((what, disk, step)) = cases.get(n) else { break };
                let mut one = Sorted::default();
                after_errors(what, disk, promise, (n as u64 + env("SHIFT", 0)) % step, *step, &mut one);
                let mut all = all.lock().unwrap();
                all.failed += one.failed;
                all.noted += one.noted;
                all.same += one.same;
                all.listed += one.listed;
                all.proofs += one.proofs;
                all.given += one.given;
                all.named += one.named;
                all.better += one.better;
                all.keyless += one.keyless;
                all.less.extend(one.less);
                all.never.extend(one.never);
                all.wrong.extend(one.wrong);
            });
        }
    });
    all.into_inner().unwrap()
}

/// Where the store was closed and where it is opened: syncs are not kept; they are kept now, as in a folder that was moved; they always were.
const HOSTS: [(&str, Durability, Durability); 3] =
    [("not kept", POOR, POOR), ("closed where they are not kept", POOR, KEEPS), ("kept", KEEPS, KEEPS)];

/// Any file hurt, and any two: a small cut of the next one.
#[test]
fn after_an_error_an_open_tells_and_answers_as_an_undisturbed_one() {
    for (what, closed, promise) in HOSTS {
        let all = search(closed, promise, 23, 211);
        println!("syncs: {what}");
        say(&all);
        // where syncs are kept no close writes its word
        assert!(
            all.failed > 1000 && (all.noted > 50 || closed == KEEPS) && all.same > 200 && all.given > 500,
            "{all:?}"
        );
    }
}

/// All of it: `FULL=1 cargo test --release --test store_kept_index -- --ignored --nocapture`.
#[test]
#[ignore = "with FULL=1: some minutes"]
fn all_of_them() {
    if std::env::var("FULL").is_err() {
        return println!("nothing is asked without FULL=1");
    }
    for (what, closed, promise) in HOSTS {
        let all = search(closed, promise, 1, 7);
        println!("syncs: {what}");
        say(&all);
        assert!(
            all.failed > 30_000 && (all.noted > 2000 || closed == KEEPS) && all.same > 10_000 && all.given > 20_000,
            "{all:?}"
        );
    }
}

/// The index is broken, and one or two opens that find it so end with an error. The one that succeeds says why it made the index, if one that nothing disturbed
/// says so: the broken file may be gone by then.
///
/// Plant "an open that gives an error writes nothing down".
#[test]
fn why_the_index_broke_is_told_after_opens_that_failed() {
    let (mut failed, mut gone, mut not_read, mut silent) = (0, 0, 0, vec![]);
    for (closed, promise) in [(POOR, POOR), (POOR, KEEPS), (KEEPS, KEEPS)] {
        let [disk, before] = stores(closed);
        for (how, confirmed) in [(1, true), (1, false), (2, true), (2, false), (5, true), (5, false)] {
            let mut disk = hurt([&disk, &before], "index", how);
            // without it the log has something to write before the open notes anything
            if !confirmed {
                disk.0.remove("confirmed");
            }
            let whole = SimFiles::from_disk(disk.clone(), false);
            if open(&whole, promise).unwrap().1.index_broke.is_none() {
                continue;
            }
            for n in 0..whole.operations() * 3 {
                let (at, fault) = (n / 3, FAULTS[n as usize % 3]);
                let files = SimFiles::from_disk(disk.clone(), false);
                files.fail_at(at, fault);
                if open(&files, promise).is_ok() {
                    continue;
                }
                // Nobody has read the index yet, and the word of the close has gone. Where syncs are not kept the next open deletes it unread.
                let unread = |disk: Disk, index: Option<&Arc<Vec<u8>>>| {
                    let there = |n: &str| disk.0.get(n).is_some_and(|b| !b.is_empty());
                    promise == POOR && disk.0.get("index") == index && !there("not-told") && !there("closed")
                };
                let once = unread(files.disk(), disk.0.get("index"));
                for second in [None, Some(at / 2), Some(at)] {
                    let files = SimFiles::from_disk(files.disk(), false);
                    second.into_iter().for_each(|at| files.fail_at(at, fault));
                    if second.is_some() && open(&files, promise).is_ok() {
                        continue;
                    }
                    files.heal();
                    failed += 1;
                    gone += usize::from(files.disk().0.get("index") != disk.0.get("index"));
                    let unread = once || unread(files.disk(), disk.0.get("index"));
                    let broke = open(&files, promise).unwrap().1.index_broke;
                    not_read += usize::from(broke.is_none() && unread);
                    if broke.is_none() && !unread {
                        silent.push(format!("{promise:?} {how} {confirmed} {fault:?} at {at}, {second:?}"));
                    }
                }
            }
        }
    }
    println!(
        "{failed} opens failed, {gone} of them after the broken file was touched; not told why after {}, and after {not_read} where nobody had read it: {silent:?}",
        silent.len()
    );
    assert!(not_read < 100, "{not_read}");
    assert!(failed > 1000 && gone > 500 && silent.is_empty(), "{failed} {gone} {silent:?}");
}

/// Part E's case (`proof_full`): the last segment of the statements that there is was tidied. The log ends in it, and goes on in no such one.
fn ends_in_a_tidied(disk: &Disk) -> bool {
    disk.0.iter().rfind(|(n, b)| n.starts_with("log-") && b.len() > 1024).is_some_and(|(n, _)| n.ends_with("-b"))
}

/// Whatever is hurt, one open puts it right: the next ones keep the index that it made. One file is hurt or two are, and then come three more opens,
/// with a close behind each where syncs are not kept: without it no index is believed there.
///
/// Two cases are known and stated in PROOF.md. [`ends_in_a_tidied`]: every open says `Older`, until the log goes on in a new segment. And where syncs are
/// not kept a loss that stays in the log takes the index at each open, for nobody knows whether that has the places of the files that were kept.
#[test]
fn an_index_is_not_made_at_every_open() {
    let (mut opens, mut older, mut lossy, mut wrong) = (0, 0, 0, vec![]);
    for promise in [POOR, KEEPS] {
        let leave = |s: OnHost| {
            if promise == POOR {
                s.close().unwrap()
            }
        };
        let [disk, before] = stores(promise);
        let names: Vec<_> = disk.0.keys().cloned().collect();
        let mut cases = vec![];
        for (n, name) in names.iter().enumerate() {
            for how in 0..HURTS {
                let one = hurt([&disk, &before], name, how);
                let two = &names[(n + 1 + how as usize) % names.len()];
                cases.push((format!("{name} {how}, {two} 0"), hurt([&one, &before], two, 0)));
                cases.push((format!("{name} {how}"), one));
            }
        }
        // the last tidied segment is the last one, and no note is left that knows better
        let mut tidied = disk.clone();
        let last = disk.0.keys().rfind(|n| n.starts_with("log-") && n.ends_with("-b")).unwrap();
        tidied.0.retain(|n, _| !(n.starts_with("log-") && n > last || n == "newest-log" || n == "confirmed"));
        assert!(ends_in_a_tidied(&tidied));
        cases.push(("ends in a tidied segment".into(), tidied));
        for (what, disk) in cases {
            let files = SimFiles::from_disk(disk, false);
            // a log that is lost whole
            let Ok((s, _)) = open(&files, promise) else { continue };
            leave(s);
            for time in 2..5 {
                let is_known = ends_in_a_tidied(&files.disk());
                let (s, opening) = open(&files, promise).unwrap();
                opens += 1;
                if opening.index_made_again {
                    match opening.index_broke {
                        Some(Broke::Older) if is_known => older += 1,
                        None if promise == POOR && !opening.damage.is_empty() => lossy += 1,
                        _ => wrong.push(format!("{promise:?} {what}, open {time}: {opening:?}")),
                    }
                }
                leave(s);
            }
        }
    }
    println!("{opens} opens behind one that put it right; made again: {older} behind a tidied segment, {lossy} for a loss that stays, {} WRONG", wrong.len());
    assert!(wrong.is_empty(), "{} {:#?}", wrong.len(), &wrong[..wrong.len().min(5)]);
    // the known cases are there, and are a few
    assert!(opens > 1000 && older > 0 && older < 30 && lossy > 0 && lossy < 300, "{opens} {older} {lossy}");
}
