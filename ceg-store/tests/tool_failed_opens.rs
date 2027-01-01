//! A store that was closed where syncs are not kept is damaged, one or two opens of it fail, and the next one succeeds. The host changes
//! something and closes in order. What do a later open, and the tool, say of the loss? Each operation of each open fails, in two ways, and the
//! volume keeps its syncs now or does not. Every folder that comes out of it is shown to the tool.
//!
//! The plain run has some of the damages and one failed open, and the lost files with two. All of it, half a minute on four cores:
//! `FULL=1 cargo test --test tool_failed_opens -- --include-ignored --nocapture`
#![cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod store_common;
mod tool_common;
use ceg_store::{
    files::{Durability, Files},
    index::RedbIndex,
    log::Change,
    sim::{Disk, Fault, SimFiles},
    store::{not_told, Opening, Settings, Store, Text},
    types::Put,
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
};
use store_common::{settings, statement, ByBytes};
use tool_common::*;

/// A disk that promises this of its syncs.
#[derive(Clone)]
struct Volume(SimFiles, Durability);
impl Files for Volume {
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
type OnVolume = Store<Volume, RedbIndex<Volume>, ByBytes>;

fn open(files: &SimFiles, durability: Durability) -> Result<(OnVolume, Opening)> {
    let (files, set) = (Volume(files.clone(), durability), Settings { flush_every: 1000, ..settings() });
    Store::open(Arc::new(files.clone()), || set.open_index(files), ByBytes(1), set)
}

const ALL: u8 = 12;

/// Each statement and each fact is a commit of its own, in more than one segment; closed in order, and the word of that is there.
fn closed() -> Disk {
    let files = SimFiles::new();
    let (s, _) = open(&files, Durability::BestEffort).unwrap();
    for n in 0..ALL {
        let bytes = statement(&[9], &[4], 1, 1, &[n; 700]);
        s.put(&[Put { statement: [100 + n; 32], row: [n; 32], first_held: 1, bytes: &bytes }]).unwrap();
        s.change(&[Change { space: 1, key: &[n], value: Some(&[n; 300]) }]).unwrap();
    }
    s.close().unwrap();
    let disk = files.disk();
    assert!(disk.0.contains_key("closed"));
    disk
}

/// A segment is gone; the head of a record is damaged; a copy of a header; any of the last four records of a log and of the ends of their
/// commits; its end is cut off there, or is zeros.
fn damages(whole: &Disk) -> Vec<(String, Disk)> {
    let mut all = vec![];
    for of in ["log-0", "own-0"] {
        let files: Vec<_> = whole.0.iter().filter(|(n, _)| n.starts_with(of)).collect();
        assert!(files.len() > 1, "{of}");
        let mut last = vec![];
        for (name, b) in files {
            let mut add = |what: String, change: &dyn Fn(&mut Disk)| {
                let mut disk = whole.clone();
                change(&mut disk);
                all.push((format!("{name} {what}"), disk));
            };
            let bytes = |disk: &mut Disk, f: &dyn Fn(&mut Vec<u8>)| f(Arc::make_mut(disk.0.get_mut(name).unwrap()));
            add("is gone".into(), &|d| _ = d.0.remove(name));
            add("has one sound header".into(), &|d| bytes(d, &|b| b[10] ^= 2));
            let heads = |kinds: &[u8]| -> Vec<usize> {
                (1024..b.len()).step_by(8).filter(|i| b[*i] == 0xCE && kinds.contains(&b[*i + 1])).collect()
            };
            for at in heads(&[1, 2]) {
                add(format!("has a damaged head at {at}"), &|d| bytes(d, &|b| b[at + 9] ^= 2));
            }
            last = heads(&[1, 2, 7]).split_off(heads(&[1, 2, 7]).len() - 4);
            if Some(name) != whole.0.keys().rfind(|n| n.starts_with(of)) {
                continue;
            }
            for set in 1..16 {
                let hurt = |b: &mut Vec<u8>| {
                    last.iter().enumerate().filter(|(i, _)| set >> i & 1 == 1).for_each(|(_, at)| b[at + 9] ^= 2)
                };
                add(format!("has these of its last four damaged: {set:04b}"), &|d| bytes(d, &hurt));
            }
            for at in &last {
                add(format!("is cut at {at}"), &|d| bytes(d, &|b| b.truncate(*at)));
                add(format!("is zeros from {at}"), &|d| bytes(d, &|b| b[*at..].fill(0)));
            }
        }
        assert_eq!(last.len(), 4);
    }
    all
}

/// Whether this open told of a loss.
fn says(o: &Opening) -> bool {
    !o.damage.is_empty() || o.statements_lost || o.facts_lost
}

/// Of what the store had: how many read "damaged", and how many as if they had never been there.
fn missing(s: &OnVolume) -> (usize, usize) {
    let (mut damaged, mut gone) = (0, 0);
    for n in 0..ALL {
        match s.statement(&[100 + n; 32]).unwrap().map(|v| v.text) {
            Some(Text::Whole(b)) => assert_eq!(b, statement(&[9], &[4], 1, 1, &[n; 700])),
            Some(Text::Damaged) => damaged += 1,
            other => gone += usize::from(other.is_none()),
        }
        match s.fact(1, &[n]) {
            Ok(Some(b)) => assert_eq!(b, [n; 300]),
            Ok(None) => gone += 1,
            Err(Error::Damaged { .. }) => damaged += 1,
            Err(e) => panic!("{e}"),
        }
    }
    (damaged, gone)
}

#[derive(Default)]
struct Seen {
    /// Folders that an open that failed left, and stores that were opened after that.
    failed: usize,
    opened: usize,
    /// What the tool was shown, by its exit code; and of those the ones in which the later open says nothing.
    shown: [usize; 2],
    silent: [usize; 2],
    /// Exit 0, and it says that something was lost before.
    past: usize,
    wrong: BTreeSet<String>,
}

fn one(what: &str, disk: &Disk, now: Durability, opens: usize, seen: &Mutex<Seen>) {
    let mut states: BTreeMap<_, Disk> = BTreeMap::new();
    let mut begin = vec![disk.clone()];
    for _ in 0..opens {
        let mut next = vec![];
        for disk in &begin {
            let sound = SimFiles::from_disk(disk.clone(), false);
            _ = open(&sound, now);
            for at in 0..sound.operations() {
                for fault in [Fault::Full, Fault::ShortWrite] {
                    let files = SimFiles::from_disk(disk.clone(), false);
                    files.fail_at(at, fault);
                    if open(&files, now).is_err() {
                        files.heal();
                        let left = files.disk();
                        if states.insert(left.0.clone(), left.clone()).is_none() {
                            next.push(left);
                        }
                    }
                }
            }
        }
        begin = next;
    }
    let (mut shown, mut opened) = (BTreeSet::new(), 0);
    for left in states.values() {
        let files = SimFiles::from_disk(left.clone(), false);
        let noted = !not_told(&files).unwrap().damage.is_empty();
        // a log whose newest file is gone does not open at all
        let Ok((store, opening)) = open(&files, now) else { panic!("{what}: it does not open") };
        opened += 1;
        let was_known = noted || says(&opening);
        let bytes = statement(&[], &[], 0, 0, &[1]);
        store.put(&[Put { statement: [200; 32], row: [200; 32], first_held: 1, bytes: &bytes }]).unwrap();
        store.close().unwrap();
        let (store, later) = open(&files, now).unwrap();
        let (damaged, gone) = missing(&store);
        let unreadable = store.losses().unwrap().damage.len();
        store.close().unwrap();
        if !shown.insert((files.disk().0.clone(), was_known, says(&later))) {
            continue;
        }
        let folder = Folder::new();
        files.disk().0.iter().for_each(|(name, b)| folder.write(name, b));
        let check = folder.run("check", &[]);
        let before = check.code == 0 && check.out.contains("what was checked is sound. But ");
        let scene = format!(
            "{what}, {now:?}: {damaged} read damaged, {gone} are gone, {unreadable} places; a loss was known: {was_known}, a later open says \
             it: {}; check gives {}{}",
            says(&later),
            check.code,
            if before { " and a loss before" } else { "" }
        );
        let mut seen = seen.lock().unwrap();
        seen.shown[check.code as usize] += 1;
        seen.silent[check.code as usize] += usize::from(!says(&later));
        seen.past += usize::from(before);
        let mut wrong = |why: &str| _ = seen.wrong.insert(format!("{why}: {scene}"));
        if check.code == 1 && unreadable == 0 {
            // all can be read, for the other copy is there: that is what was done to it
            let told = format!("DAMAGED {} at 0, 1024 bytes: one of the two copies of its header", &what[..12]);
            if !what.ends_with("has one sound header") || !check.out.contains(&told) {
                wrong("A FALSE ALARM OF THE TOOL");
            }
        }
        if check.code == 0 && !before && damaged + gone + unreadable > 0 {
            wrong("THE TOOL IS SILENT");
        }
        if check.code == 0 && unreadable > 0 {
            wrong("THE TOOL TAKES DAMAGE FOR SOUND");
        }
        if gone > 0 && !says(&later) {
            wrong("THE STORE IS SILENT, and something reads as if it had never been there");
        }
        if was_known && damaged + gone > 0 && !says(&later) {
            wrong("THE STORE KNEW IT, and says it no more");
        }
    }
    let mut seen = seen.lock().unwrap();
    (seen.failed, seen.opened) = (seen.failed + states.len(), seen.opened + opened);
}

fn search(opens: usize, pick: impl Fn(usize, &str) -> bool) -> Seen {
    let whole = closed();
    let damages = damages(&whole);
    let all: Vec<_> = damages
        .iter()
        .enumerate()
        .filter(|(i, d)| pick(*i, &d.0))
        .flat_map(|(_, d)| [Durability::Synced, Durability::BestEffort].map(|now| (d, now)))
        .collect();
    let (next, seen) = (AtomicUsize::new(0), Mutex::new(Seen::default()));
    thread::scope(|s| {
        for _ in 0..thread::available_parallelism().map_or(2, |n| n.get()) {
            s.spawn(|| {
                while let Some(((what, disk), now)) = all.get(next.fetch_add(1, Ordering::Relaxed)) {
                    one(what, disk, *now, opens, &seen);
                }
            });
        }
    });
    let seen = seen.into_inner().unwrap();
    println!(
        "{} damages, {} folders left by an open that failed, {} opened after that; of the tool's answers {} with exit 1 and {} with \
         exit 0, {} of these with a loss before; where no later open says anything {} with exit 1 and {} with exit 0",
        all.len() / 2,
        seen.failed,
        seen.opened,
        seen.shown[1],
        seen.shown[0],
        seen.past,
        seen.silent[1],
        seen.silent[0]
    );
    let wrong: Vec<_> = seen.wrong.iter().map(String::as_str).collect();
    assert!(wrong.is_empty(), "{} scenes:\n{}", wrong.len(), wrong.join("\n"));
    seen
}

/// So many of each at least, or this saw less than it did when it was written.
fn at_least(seen: &Seen, opened: usize, exit_1: usize, before: usize, silent: usize) {
    let now = [seen.opened, seen.shown[1], seen.past, seen.silent[1]];
    let floor = [opened, exit_1, before, silent];
    assert!(now.iter().zip(floor).all(|(now, floor)| *now >= floor), "{now:?}, and at least {floor:?}");
}

#[test]
fn a_loss_is_told_after_an_open_that_failed() {
    at_least(&search(1, |i, _| i % 6 == 0), 100, 60, 0, 20);
    // the second one that fails can come after the first has taken the word of the close away
    at_least(&search(2, |_, what| what.ends_with("is gone")), 350, 100, 30, 0);
}

#[test]
#[ignore = "all of it, with FULL=1"]
fn a_loss_is_told_after_two_opens_that_failed() {
    if std::env::var("FULL").is_ok() {
        at_least(&search(2, |_, _| true), 1500, 800, 20, 200);
    }
}
