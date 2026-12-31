//! A disk that loses one file loses another: something is hurt, an open is stopped, **something else is hurt**, and then the store is opened. What it had before
//! the first of these is there, or reads as damaged, or is covered by what the open says: that facts or statements are lost.
//!
//! The store was closed in order, so everything was confirmed and the index had seen it all: nothing may be missing for the reason that it was
//! never confirmed. No other open is asked what is right; the values that were put are.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, Files},
    index::RedbIndex,
    log::{Change, Harm},
    sim::{Disk, Fault, SimFiles},
    store::{Opening, Store, Text},
    types::Put,
    Error, Result,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

/// The simulated disk, and what it says of its syncs.
#[derive(Clone)]
struct Says(SimFiles, Durability);

impl Files for Says {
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

type SaidStore = Store<Says, RedbIndex<SimFiles>, ByBytes>;

/// The volume, and the version of the rule: with another one the index is made again.
#[derive(Clone, Copy)]
struct Host {
    says: Durability,
    version: u64,
}

impl Host {
    fn open(self, files: &SimFiles) -> Result<(SaidStore, Opening)> {
        let mut set = settings();
        set.log.begin_lost_anew = true;
        let index = || set.open_index(files.clone());
        Store::open(Arc::new(Says(files.clone(), self.says)), index, ByBytes(self.version), set)
    }
}

const STATEMENTS: u8 = 36;
const FACTS: u8 = 40;

fn text_of(n: u8) -> Vec<u8> {
    [&[1, n, 1, n, 0, 0xC3][..], &[n; 500]].concat()
}
fn value_of(n: u8) -> Vec<u8> {
    vec![n; 300]
}

/// Closed in order, with several segments of each log, some of them tidied; some statements erased and some facts deleted.
fn closed(says: Durability) -> Disk {
    let files = SimFiles::new();
    let (s, _) = Host { says, version: 1 }.open(&files).unwrap();
    for n in 0..STATEMENTS.max(FACTS) {
        if n < STATEMENTS {
            let bytes = text_of(n);
            s.put(&[Put { statement: [n + 1; 32], row: [n + 1; 32], first_held: 1, bytes: &bytes }]).unwrap();
        }
        if n < FACTS {
            s.change(&[Change { space: 1, key: &[n], value: Some(&value_of(n)) }]).unwrap();
        }
    }
    (0..4u8).for_each(|n| _ = s.erase(&[n + 1; 32]).unwrap());
    (0..4u8).for_each(|n| s.change(&[Change { space: 1, key: &[n * 9], value: None }]).unwrap());
    s.flush().unwrap();
    assert!(s.tidy(1).unwrap());
    s.close().unwrap();
    let disk = files.disk();
    for of in ["log-0", "own-0"] {
        let n = disk.0.keys().filter(|n| n.starts_with(of)).count();
        assert!(n > 4, "{n} segments of {of}");
    }
    disk
}

/// What is missing without a word, or reads otherwise than it was put.
fn silent(s: &SaidStore, o: &Opening) -> Vec<String> {
    let mut all = vec![];
    for n in 0..STATEMENTS {
        let is = s.statement(&[n + 1; 32]).unwrap().map(|v| v.text);
        match is {
            None if o.statements_lost => {}
            Some(Text::Damaged) => {}
            Some(Text::Erased) if n < 4 => {}
            Some(Text::Whole(b)) if n >= 4 && b == text_of(n) => {}
            None => all.push("a statement is not there".to_owned()),
            Some(_) if n < 4 => all.push("an erased statement is whole".to_owned()),
            Some(_) => all.push("a statement reads otherwise".to_owned()),
        }
    }
    for n in 0..FACTS {
        let deleted = n % 9 == 0 && n < 36;
        match s.fact(1, &[n]) {
            Err(Error::Damaged { .. }) => {}
            Ok(None) if deleted || o.facts_lost => {}
            Ok(Some(v)) if !deleted && v == value_of(n) => {}
            Ok(None) => all.push("a fact is not there".to_owned()),
            // the word of the deletion is what was lost, and it is told that facts, and what is said of them, are lost
            Ok(Some(_)) if deleted && o.facts_lost => {}
            Ok(Some(_)) if deleted => all.push("a deleted fact is there".to_owned()),
            Ok(Some(_)) => all.push("a fact reads otherwise".to_owned()),
            Err(e) => all.push(format!("a fact cannot be read: {e}")),
        }
    }
    all.sort();
    all.dedup();
    all
}

const HOWS: [&str; 5] = ["gone", "holes", "its middle", "its end", "nothing in it"];

fn hurt(disk: &Disk, file: &str, how: &str) -> Disk {
    let mut disk = disk.clone();
    if how == "gone" {
        disk.0.remove(file);
        return disk;
    }
    let b = Arc::make_mut(disk.0.get_mut(file).unwrap());
    let len = b.len();
    let mut spoil = |from: usize| b.iter_mut().skip(from).take(40).for_each(|b| *b ^= 0x5A);
    match how {
        "holes" => (60..len).step_by(700).for_each(spoil),
        "its middle" => spoil(len / 2),
        "its end" => b.truncate(len * 2 / 3),
        _ => b.fill(0),
    }
    disk
}

/// Everything of the log that can be hurt, one way each: each segment and each note.
fn all_hurts(disk: &Disk) -> Vec<(String, &'static str)> {
    let files = disk.0.keys().filter(|n| *n != "index" && *n != "reserve" && !n.contains('/'));
    files.flat_map(|n| HOWS.map(|how| (n.clone(), how))).collect()
}

/// The same file, or a segment of the same log with a number next to it.
fn is_near(a: &str, b: &str) -> bool {
    let number = |n: &str| n.get(4..12).and_then(|n| n.parse::<i64>().ok());
    a == b || a[..4] == b[..4] && matches!((number(a), number(b)), (Some(a), Some(b)) if (a - b).abs() <= 1)
}

#[derive(Default)]
struct Tally {
    /// Opens after the second hurt; of these, where something is lost or damaged; and those that did not open.
    opens: u64,
    told: u64,
    closed: u64,
    red: BTreeMap<String, (u64, String)>,
    /// Silent for the one reason that is known: [`is_the_lost_note`].
    known: u64,
}

/// **The one limit that is known** (`OPEN.md`, "The first mend behind the hash"): a loss was written down and told, the index was made without what is
/// lost, and then the file with that note is gone too. Nothing else may be silent, so the same disk that still has its note has to say the loss.
fn is_the_lost_note(host: Host, left: &Disk, (file, how): (&str, &str), missing: &str) -> bool {
    let of = match missing {
        "a statement is not there" => "statements-lost",
        "a fact is not there" => "facts-lost",
        _ => return false,
    };
    if (file, how) != (of, "gone") {
        return false;
    }
    let Ok((s, o)) = host.open(&SimFiles::from_disk(left.clone(), true)) else { return false };
    let said = if of == "statements-lost" { o.statements_lost } else { o.facts_lost };
    said && silent(&s, &o).is_empty()
}

/// `FULL=1`: the first open is stopped in more places, and more second hurts are tried after each.
#[test]
fn nothing_is_missing_without_a_word_after_a_second_hurt() {
    let (stops, seconds) = if std::env::var("FULL").is_ok() { (40, 60) } else { (8, 8) };
    let mut work = vec![];
    for says in [Durability::Synced, Durability::BestEffort] {
        let disk = closed(says);
        for (file, how) in all_hurts(&disk) {
            for version in [1, 2] {
                work.push((Host { says, version }, disk.clone(), file.clone(), how));
            }
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let part = || {
        let mut t = Tally::default();
        loop {
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some((host, sound, file, how)) = work.get(i) else { return t };
            one(*host, sound, (file, how), (stops, seconds), &mut seeded(i as u64), &mut t);
        }
    };
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let all = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..cores).map(|_| scope.spawn(part)).collect();
        threads.into_iter().map(|t| t.join().unwrap()).fold(Tally::default(), |mut a, t| {
            (a.opens, a.told, a.closed) = (a.opens + t.opens, a.told + t.told, a.closed + t.closed);
            a.known += t.known;
            t.red.into_iter().for_each(|(k, (n, first))| a.red.entry(k).or_insert((0, first)).0 += n);
            a
        })
    });
    println!(
        "{} first hurts, {} opens after a second one, on {} of them something is told; {} did not open",
        work.len(),
        all.opens,
        all.told,
        all.closed
    );
    println!("{:7} KNOWN: silent, for the note of the loss is lost itself", all.known);
    all.red.iter().for_each(|(what, (n, first))| println!("{n:7} SILENT {what} | first: {first}"));
    assert!(all.known * 500 < all.opens, "{} of {}: more than one note in so many", all.known, all.opens);
    assert!(all.opens > 5000 && all.told * 2 > all.opens, "{} {}", all.opens, all.told);
    assert!(all.red.is_empty());
}

fn one(
    host: Host,
    sound: &Disk,
    (file, how): (&str, &str),
    (stops, seconds): (usize, usize),
    rng: &mut ceg_store::sim::Rng,
    t: &mut Tally,
) {
    let place = format!("{:?}, rule {}, {file} {how}", host.says, host.version);
    let disk = hurt(sound, file, how);
    let files = SimFiles::from_disk(disk.clone(), true);
    let Ok((s, opening)) = host.open(&files) else {
        t.closed += 1;
        return;
    };
    // what one hurt alone gives is asked too
    for what in silent(&s, &opening) {
        t.red.entry(format!("after one hurt: {what}")).or_insert((0, place.clone())).0 += 1;
    }
    let record = files.record();
    drop(s);
    let step = record.len().div_ceil(stops).max(1);
    for at in (rng.below(step as u64) as usize..=record.len()).step_by(step) {
        let (left, stop) = match rng.below(3) {
            0 => {
                let files = SimFiles::from_disk(disk.clone(), true);
                files.fail_at(at as u64, Fault::Sync);
                if host.open(&files).is_ok() {
                    continue;
                }
                (files.disk(), "a sync fails")
            }
            _ => (record.killed(at).disk(), "killed"),
        };
        let hurts = all_hurts(&left);
        // every second one is in the file that was hurt first, or in the one before it or behind it: what was written down of the first loss may speak
        // for the second then, and it must not
        let near: Vec<_> = hurts.iter().filter(|h| is_near(&h.0, file)).collect();
        for n in 0..seconds {
            let (file2, how2) = match n % 2 == 0 && !near.is_empty() {
                true => near[rng.below(near.len() as u64) as usize],
                false => &hurts[rng.below(hurts.len() as u64) as usize],
            };
            let twice = SimFiles::from_disk(hurt(&left, file2, how2), true);
            let what = format!("{place}, {stop} at {at} of {}, then {file2} {how2}", record.len());
            let (s, opening) = match host.open(&twice) {
                Ok(is) => is,
                Err(e) => panic!("{what}: {e}"),
            };
            t.opens += 1;
            t.told += u64::from(!opening.damage.is_empty() || opening.facts_lost || opening.statements_lost);
            for missing in silent(&s, &opening) {
                if is_the_lost_note(host, &left, (file2, how2), &missing) {
                    t.known += 1;
                    continue;
                }
                t.red.entry(format!("after two: {missing}")).or_insert((0, what.clone())).0 += 1;
            }
        }
    }
}

/// The scene of [`is_the_lost_note`], for the statements and for the facts, as it is today: what is missing is told as long as the note is there. Without the
/// note it is told no more, but that the segment is gone still is; and it is told again once the index is made anew. **When this is red, the mend is in, and
/// the exception above has to go.**
#[test]
fn the_note_of_a_loss_is_lost_itself() {
    let host = Host { says: Durability::Synced, version: 2 };
    let sound = closed(host.says);
    for (log, note, missing) in
        [("log-0", "statements-lost", "a statement is not there"), ("own-0", "facts-lost", "a fact is not there")]
    {
        // one in the middle: the first of the facts is not named either, for a tidying had moved their beginning
        let of: Vec<_> = sound.0.keys().filter(|n| n.starts_with(log)).cloned().collect();
        // the index goes too: an old one would still name the facts that are lost
        let hurt_once = hurt(&hurt(&sound, &of[of.len() / 2], "gone"), "index", "gone");
        let files = SimFiles::from_disk(hurt_once, true);
        let (s, o) = host.open(&files).unwrap();
        assert!(silent(&s, &o).is_empty(), "{note}: told");
        s.close().unwrap();
        let left = files.disk();
        assert!(left.0.contains_key(note));
        assert!(is_the_lost_note(host, &left, (note, "gone"), missing));

        let without = hurt(&left, note, "gone");
        let (s, o) = host.open(&SimFiles::from_disk(without.clone(), true)).unwrap();
        assert_eq!(silent(&s, &o), [missing], "{note}: silent");
        assert!(o.damage.iter().any(|d| d.kind == Harm::Segment), "{note}: the segment is named");
        drop(s);
        let (s, o) = host.open(&SimFiles::from_disk(hurt(&without, "index", "gone"), true)).unwrap();
        assert!(silent(&s, &o).is_empty(), "{note}: told again with a new index");
    }
}
