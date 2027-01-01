//! A store that was closed in order on a volume where syncs are not kept, and then **any** of its files is damaged and not only the last: its head,
//! its middle, both, holes all over, its end; or it is gone, or an older one of it is there. The log ends where the word of the close says, so that word speaks for the index. The
//! open is stopped at each of its operations: killed, or an error. The next one tells no less than one that nothing disturbed, and so does
//! the one after a close in order: a loss that is not told then is told by nobody any more.
//!
//! `proof_full` did not reach this. Its wide test has such damage, but never the word of a close; and its test of a closed store damages the
//! last segment alone, where that word does not fit any more and the index is deleted for that.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, Files},
    index::RedbIndex,
    sim::{Disk, Fault, SimFiles},
    store::{Opening, Store},
    Result,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

/// The simulated disk that says of itself that it may lose what was synced.
#[derive(Clone)]
struct Poor(SimFiles);

impl Files for Poor {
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
        Durability::BestEffort
    }
}

type PoorStore = Store<Poor, RedbIndex<SimFiles>, ByBytes>;

fn open_poor(files: &SimFiles) -> Result<(PoorStore, Opening)> {
    let mut set = settings();
    set.log.begin_lost_anew = true;
    Store::open(Arc::new(Poor(files.clone())), || set.open_index(files.clone()), ByBytes(1), set)
}

/// The store closed in order, and an older disk of the same.
fn closed(seed: u64) -> (Disk, Disk) {
    let files = SimFiles::new();
    let mut run = Run::new(&files, seed, settings(), None).unwrap();
    (0..120).for_each(|_| run.step().unwrap());
    let older = files.disk();
    (0..60).for_each(|_| run.step().unwrap());
    drop(run);
    let (s, _) = open_poor(&files).unwrap();
    s.close().unwrap();
    (files.disk(), older)
}

const WAYS: [&str; 8] = [
    "the head",
    "the first record",
    "the middle",
    "the head and the middle",
    "holes",
    "the end",
    "gone",
    "an older one",
];

fn hurt(disk: &Disk, older: &Disk, file: &str, way: &str) -> Option<Disk> {
    let mut disk = disk.clone();
    if way == "gone" {
        disk.0.remove(file);
        return Some(disk);
    }
    if way == "an older one" {
        let old = older.0.get(file).filter(|b| **b != disk.0[file])?.clone();
        disk.0.insert(file.to_owned(), old);
        return Some(disk);
    }
    let b = Arc::make_mut(disk.0.get_mut(file).unwrap());
    let (len, middle) = (b.len(), 1024 + b.len().saturating_sub(1024) / 2);
    let mut spoil = |from: usize| b.iter_mut().skip(from).take(40).for_each(|b| *b ^= 0x5A);
    match way {
        "the head" => spoil(0),
        "the first record" => spoil(1024),
        "the middle" => spoil(middle),
        "the head and the middle" => [0, middle].into_iter().for_each(spoil),
        "holes" => (60..len).step_by(700).for_each(spoil),
        _ => b.truncate(len * 2 / 3),
    }
    Some(disk)
}

/// What an open says of losses, and what the store says then.
struct Seen {
    opening: Opening,
    content: Names,
    lists: String,
}

fn see(files: &SimFiles, close: bool) -> Result<Seen> {
    let (s, opening) = open_poor(files)?;
    let seen = Seen { opening, content: content(&s)?, lists: lists(&s)? };
    if close {
        s.close()?;
    }
    Ok(seen)
}

/// `gone` is what an open says where the index is gone. An open that was stopped may have used up the word of the close, and then nobody
/// trusts the index: it is made again, and of what is damaged in the log it says what the log can say. That is told as damage.
fn less(once: &Seen, gone: &Seen, then: &Seen) -> Option<String> {
    let (a, b) = (&once.opening, &then.opening);
    if a.facts_lost && !b.facts_lost || a.statements_lost && !b.statements_lost {
        return Some("that something is lost is not told".into());
    }
    if b.counts.facts < a.counts.facts || b.counts.statements < a.counts.statements {
        return Some("fewer are counted".into());
    }
    let same =
        |x: &ceg_store::log::Damage, y: &ceg_store::log::Damage| (x.kind, &x.file, x.at) == (y.kind, &y.file, y.at);
    if let Some(d) = a.damage.iter().find(|d| !b.damage.iter().any(|e| same(d, e))) {
        return Some(format!("a {:?} is not told", d.kind));
    }
    let says = |s: &Seen| s.content == then.content && s.lists == then.lists;
    if says(once) {
        return None;
    }
    if !says(gone) {
        return Some("neither what it says with the index nor without it".into());
    }
    None
}

#[derive(Default)]
struct Tally {
    stopped: u64,
    /// Of these, so many where the undisturbed open says that facts or statements are lost.
    lossy: u64,
    red: BTreeMap<String, (u64, String)>,
}

fn one(name: &str, disk: &Disk, t: &mut Tally) {
    let Ok(once) = see(&SimFiles::from_disk(disk.clone(), false), true) else { return };
    // and what is told after a close in order, where nothing disturbed either
    let calm = SimFiles::from_disk(disk.clone(), false);
    see(&calm, true).unwrap();
    let once_later = see(&calm, true).unwrap();
    let mut without = disk.clone();
    without.0.remove("index");
    let without = SimFiles::from_disk(without, false);
    let (gone, gone_later) = (see(&without, true).unwrap(), see(&without, true).unwrap());
    let files = SimFiles::from_disk(disk.clone(), true);
    let opened = open_poor(&files).unwrap();
    let record = files.record();
    drop(opened);
    let full = std::env::var("FULL").is_ok();
    for at in (0..record.len()).filter(|at| full || *at < 26 && at % 4 == 0 || at % 31 == 0) {
        for how in ["killed", "no room", "a short write", "a sync fails"] {
            let left = if how == "killed" {
                record.killed(at)
            } else {
                let files = SimFiles::from_disk(disk.clone(), true);
                let fault = match how {
                    "no room" => Fault::Full,
                    "a short write" => Fault::ShortWrite,
                    _ => Fault::Sync,
                };
                files.fail_at(at as u64, fault);
                if open_poor(&files).is_ok() || files.struck() == 0 {
                    continue;
                }
                files.heal();
                files
            };
            t.stopped += 1;
            t.lossy += u64::from(once.opening.facts_lost || once.opening.statements_lost);
            let what = format!("{name}, {how} at {at} of {}", record.len());
            let then = see(&left, true).unwrap_or_else(|e| panic!("{what}: {e}"));
            let later = see(&left, true).unwrap_or_else(|e| panic!("{what}: {e}"));
            for (when, why) in [
                ("the next open", less(&once, &gone, &then)),
                ("after a close", less(&once_later, &gone_later, &later)),
            ] {
                if let Some(why) = why {
                    t.red.entry(format!("{when}: {why}")).or_insert((0, what.clone())).0 += 1;
                }
            }
        }
    }
}

/// `FULL=1`: every operation, and more seeds.
#[test]
fn damage_within_a_file_of_a_closed_store_is_told_however_the_open_ends() {
    let mut work = vec![];
    for seed in 1..=if std::env::var("FULL").is_ok() { 4 } else { 1 } {
        let (disk, older) = closed(seed);
        for file in disk.0.keys().filter(|n| !["index", "reserve", "closed"].contains(&n.as_str())) {
            for way in WAYS {
                let hurt = hurt(&disk, &older, file, way);
                work.extend(hurt.map(|d| (format!("seed {seed}, {file}: {way}"), d)));
            }
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let part = || {
        let mut t = Tally::default();
        while let Some((name, disk)) = work.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
            one(name, disk, &mut t);
        }
        t
    };
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let all = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..cores).map(|_| scope.spawn(part)).collect();
        threads.into_iter().map(|t| t.join().unwrap()).fold(Tally::default(), |mut a, t| {
            (a.stopped, a.lossy) = (a.stopped + t.stopped, a.lossy + t.lossy);
            t.red.into_iter().for_each(|(k, (n, first))| a.red.entry(k).or_insert((0, first)).0 += n);
            a
        })
    });
    println!("{} disks; {} opens that were stopped, {} where something is lost", work.len(), all.stopped, all.lossy);
    all.red.iter().for_each(|(what, (n, first))| println!("{n:6} RED {what} | first: {first}"));
    assert!(all.stopped > 6000 && all.lossy > 1500, "{} {}", all.stopped, all.lossy);
    assert!(all.red.is_empty());
}
