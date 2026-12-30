//! **An open destroys no witness before its word is safe.** The process is killed after each operation of an open, or the power goes
//! there, and the next open shows and tells what one that was not killed does. What an open has told to `say` counts as written down.
mod log_common;
use ceg_store::{
    files::{Durability, Files},
    log::{Damage, Log},
    sim::{Disk, Rng as SimRng, SimFile, SimFiles},
    types::Put,
    Error, Result,
};
use log_common::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// What can be known of a store: each statement and fact, whole, erased or damaged.
#[derive(Clone, Debug, Default, PartialEq)]
struct Shown(BTreeMap<String, String>);

/// What two tellings of the same have in common.
type Item = (String, String, u64);

fn item(d: &Damage) -> Item {
    (format!("{:?}", d.kind), d.file.clone(), d.at)
}

struct Looked {
    shown: Shown,
    /// After how many operations it was told to `say`.
    said: Vec<(usize, Item)>,
    told: BTreeSet<Item>,
    /// The index could be gone on with.
    fits: bool,
}

/// Files that promise a sync or do not.
#[derive(Clone)]
struct With(SimFiles, Durability);

impl Files for With {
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

fn look(files: &SimFiles, index: &Model, durability: Durability) -> Result<Looked> {
    let mut said = vec![];
    let (log, o) =
        Log::open_saying(Arc::new(With(files.clone(), durability)), SETTINGS, index.covers, &mut |damage| {
            said.extend(damage.iter().map(|d| (files.record().len(), item(d))));
            Ok(())
        })?;
    let mut m = if o.index_fits { index.clone() } else { Model::default() };
    // only looked at: what the walk would write is not the open's
    let damage = log.look_through(m.covers, &TestRule, &mut |c| {
        m.add(&c);
        Ok(())
    })?;
    let mut shown = Shown::default();
    for (n, e) in &m.rows {
        let what = match log.statement(e.at, &e.statement) {
            _ if m.erased.contains(n) => "erased".into(),
            Ok(s) => format!("{:?}", s.bytes.map(|b| b.len())),
            Err(Error::Damaged { .. }) => "damaged".into(),
            Err(e) => return Err(e),
        };
        shown.0.insert(format!("statement {n}"), what);
    }
    for ((space, key), at) in &m.facts {
        let what = match log.fact(*at, *space, key) {
            Ok(v) => format!("{} bytes", v.len()),
            Err(Error::Damaged { .. }) => "damaged".into(),
            Err(e) => return Err(e),
        };
        shown.0.insert(format!("fact {space} {key:?}"), what);
    }
    Ok(Looked { shown, said, told: damage.iter().map(item).collect(), fits: o.index_fits })
}

/// Disks with a torn end, damage in the last commits, lost notes and words, and several of these at once.
fn hurt(disk: &Disk, rng: &mut SimRng) -> (Disk, String) {
    let mut disk = disk.clone();
    let mut what = String::new();
    for _ in 0..1 + rng.below(3) {
        let names: Vec<_> = disk.0.keys().filter(|n| !n.starts_with("bytes") && *n != "reserve").cloned().collect();
        let last = |log: &str| names.iter().rfind(|n| n.starts_with(log)).cloned();
        let name = match rng.below(8) {
            0..=2 => last("log-0"),
            3 | 4 => last("own-0"),
            _ => Some(names[rng.below(names.len() as u64) as usize].clone()),
        };
        let Some(name) = name else { continue };
        let f = Arc::make_mut(disk.0.get_mut(&name).unwrap());
        let len = f.len() as u64;
        match rng.below(8) {
            // near the end: the last commits
            0..=4 if len > 1100 => {
                let at = len - 1 - rng.below((len - 1024).min(1500));
                let bytes = 1 + rng.below(60);
                (at..(at + bytes).min(len)).for_each(|i| f[i as usize] ^= 0x55);
                what += &format!("{bytes} bytes of {name} at {at} of {len}; ");
            }
            5 => {
                let n = rng.below(len.min(300) + 1);
                f.truncate((len - n) as usize);
                what += &format!("{name} is {n} bytes shorter; ");
            }
            6 => {
                let n = 1 + rng.below(200);
                f.extend((0..n).map(|_| rng.next() as u8));
                what += &format!("{n} bytes behind {name}; ");
            }
            7 if !name.ends_with("-b") && !name.contains("-0") => {
                disk.0.remove(&name);
                what += &format!("{name} is gone; ");
            }
            // the last segment, and the note that it was there: then only the index knows
            7 if !name.ends_with("-b") && names.iter().filter(|n| n[..4] == name[..4]).count() > 1 => {
                disk.0.remove(&name);
                disk.0.remove(if name.starts_with("log") { "newest-log" } else { "newest-own" });
                what += &format!("{name} is gone, and its note; ");
            }
            _ => {}
        }
    }
    (disk, what)
}

#[test]
fn a_kill_in_an_open_takes_no_witness_along() {
    let (mut met, mut between, mut short) = (BTreeMap::<String, u32>::new(), 0, 0);
    let (mut opens, mut kills, mut better, mut wrong) = (0, 0, 0, BTreeMap::<String, (usize, String)>::new());
    let seeds = std::env::var("KILLS").map_or(5, |n| n.parse().unwrap());
    for seed in 0..seeds {
        let files = SimFiles::new();
        let mut w = Work::new(files.clone(), SETTINGS, seed);
        while w.marks.len() < 50 {
            w.step().unwrap();
        }
        let record = files.record();
        let made = w.marks[3].op;
        let mut rng = SimRng(seed);
        for cut in (made..=record.len()).step_by(3) {
            let mark = w.marks.iter().rev().find(|m| m.op <= cut).unwrap();
            let disk = record.disk(cut, rng.below(5), &mut SimRng(cut as u64));
            let (disk, hurt) = hurt(&disk, &mut rng);
            for (n, durability, free) in [
                (0, Durability::Synced, None),
                (1, Durability::Synced, None),
                (rng.below(2), Durability::BestEffort, None),
                (rng.below(2), Durability::Synced, Some(0)),
            ] {
                let (with, index) =
                    [("no index", Model::default()), ("an index", mark.model.clone())][n as usize].clone();
                let with = format!("{with}, {durability:?}, {free:?} free");
                let files = SimFiles::from_disk(disk.clone(), true);
                files.set_free(free);
                let Ok(first) = look(&files, &index, durability) else { continue };
                opens += 1;
                short += usize::from(free == Some(0) && files.disk().0.get("reserve").is_some_and(|b| b.len() < 65536));
                *met.entry(with.clone()).or_default() += 1;
                for d in &first.said {
                    *met.entry(d.1 .0.clone()).or_default() += 1;
                }
                let all: BTreeSet<Item> =
                    first.told.iter().cloned().chain(first.said.iter().map(|s| s.1.clone())).collect();
                let (open, mut others) = (files.record(), Others::than(files.disk()));
                for after in 0..=open.len() {
                    for power in [None, Some(1), Some(2), Some(3)] {
                        let killed = match power {
                            None => open.killed(after),
                            Some(v) => {
                                SimFiles::from_disk(open.disk(after, v, &mut SimRng(after as u64 * 7 + v)), false)
                            }
                        };
                        if power.is_some() && durability == Durability::BestEffort {
                            // there the power takes whatever it likes
                            continue;
                        }
                        kills += 1;
                        others.see(&killed.disk());
                        killed.set_free(free);
                        let what = format!(
                            "seed {seed}, cut {cut}, {hurt}{with}, after {after} of {}, power {power:?}",
                            open.len()
                        );
                        let mut fail = |kind: String| {
                            let e = wrong.entry(kind).or_insert((0, what.clone()));
                            e.0 += 1;
                        };
                        let second = match look(&killed, &index, durability) {
                            Ok(second) => second,
                            Err(e) => {
                                fail(format!("does not open: {e}"));
                                continue;
                            }
                        };
                        // An index that an open could not go on with, for a place in it lay in what was cut off, may fit the next: then it
                        // knows more, and what is damaged behind it is told by whoever reads it.
                        if second.fits && !first.fits {
                            let less = first.shown.0.iter().find(|t| second.shown.0.get(t.0) != Some(t.1));
                            if let Some(t) = less {
                                fail(format!(
                                    "with an index that fits again: {} {} is {:?}",
                                    t.0.split(' ').next().unwrap(),
                                    t.1,
                                    second.shown.0.get(t.0)
                                ));
                            }
                            better += 1;
                            continue;
                        }
                        if second.shown != first.shown {
                            let gone = first.shown.0.iter().find(|t| second.shown.0.get(t.0) != Some(t.1));
                            let new = second.shown.0.iter().find(|t| !first.shown.0.contains_key(t.0));
                            let kind = |t: Option<(&String, &String)>| {
                                t.map(|t| {
                                    format!(
                                        "{} {}",
                                        t.0.split(' ').next().unwrap(),
                                        t.1.split(' ').next_back().unwrap()
                                    )
                                })
                            };
                            fail(format!("shows other things: was {:?}, new {:?}", kind(gone), kind(new)));
                        }
                        let now: BTreeSet<Item> =
                            second.told.iter().cloned().chain(second.said.iter().map(|s| s.1.clone())).collect();
                        let written: BTreeSet<Item> =
                            first.said.iter().filter(|s| s.0 <= after).map(|s| s.1.clone()).collect();
                        for d in all.iter().filter(|d| !now.contains(d) && !written.contains(d)) {
                            fail(format!(
                                "{} of {} is not told",
                                d.0,
                                d.1.trim_end_matches("-b").trim_end_matches(char::is_numeric)
                            ));
                        }
                    }
                }
                between += others.n;
            }
        }
    }
    println!("{opens} opens, killed at {kills} places; {better} times the index fits again; opened how, and told of what before it was mended: {met:?}");
    wrong.iter().for_each(|(k, v)| println!("{} times: {k}\n      {}", v.0, v.1));
    assert!(wrong.is_empty() && opens > 500 && kills > 30 * opens && between > kills / 2, "{between} of {kills}");
    println!("{between} of these disks were not as after the whole open; {short} opens took from the reserve");
    assert!(short > 2 * seeds as usize, "{short}");
    assert!(met.len() == 10 && met.values().all(|n| *n >= seeds as u32), "{met:?}");
}

/// The word that a segment was tidied is the last commit, and it is damaged. Or it never arrived, both files are there, and damage before
/// that leaves it open whether there was one. An index with the old places has to hear of the tidying, so the word is said once more, and
/// only then the damaged one goes, or the old file.
#[test]
fn a_damaged_word_of_a_tidying_is_said_again_first() {
    let files = SimFiles::new();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    let put = |log: &mut Log<SimFiles>, i: u8| {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &[&[0, 0, 0][..], &[i; 500]].concat() };
        log.put(&[put], &TestRule).unwrap()
    };
    for i in 0..12 {
        m.add(&put(&mut log, i));
    }
    m.add(&log.erase(&[0; 32], &m.voices(&[0; 32]), &TestRule).unwrap());
    let end = m.covers.0;
    assert!(m.rows[&3].at.segment == 1 && end.segment > 1);
    let before = files.disk().0;
    let moved = log.tidy(1, end).unwrap().unwrap();
    assert!(!moved.moved.is_empty());
    drop(log);
    let mut kills = 0;
    let last = format!("log-{:08}", end.segment);
    for what in ["the record", "the end of its commit", "not there"] {
        let mut disk = files.disk();
        // the log's own word waits for its sync, up to 32 commits
        disk.0.insert("confirmed".into(), before["confirmed"].clone());
        let log = Arc::make_mut(disk.0.get_mut(&last).unwrap());
        match what {
            "the record" => log[end.offset as usize + 45] ^= 1,
            "the end of its commit" => log[end.offset as usize + 60] ^= 1,
            _ => {
                log.truncate(end.offset as usize);
                log[m.rows.values().find(|e| e.at.segment == 2).unwrap().at.offset as usize + 9] ^= 1;
                disk.0.insert("log-00000001".into(), before["log-00000001"].clone());
            }
        }
        let files = SimFiles::from_disk(disk, true);
        let read = |s: &Store<SimFiles>| {
            let rows = s.1.rows.values().filter(|e| e.at.segment == 1);
            rows.map(|e| s.0.statement(e.at, &e.statement).map(|t| t.bytes).ok()).collect::<Vec<_>>()
        };
        let whole = read(&open(&files, SETTINGS, m.clone()).unwrap().0);
        assert!(whole.len() > 5 && whole.iter().all(|b| b.is_some()));
        let (record, mut others) = (files.record(), Others::than(files.disk()));
        for after in 0..=record.len() {
            let killed = record.killed(after);
            others.see(&killed.disk());
            let (store, _) = open(&killed, SETTINGS, m.clone()).unwrap();
            assert!(read(&store) == whole, "{what}, killed after {after}: an old place is gone on with");
        }
        kills += others.n;
    }
    assert!(kills > 10, "{kills}");
}
