//! **What an open wrote down says what was true then.** The disk is hurt, an open is killed somewhere in it, the disk is hurt again, and the
//! next open believes no word that the second hurt has made false. What it shows is compared with what had been confirmed, and not with
//! another open: whatever is not there any more is named "damaged", or a loss in that log is told.
mod log_common;
use ceg_store::{
    log::{Damage, Log},
    sim::{Disk, Rng as SimRng, SimFiles},
    types::{Position, Space},
    Error, Result,
};
use log_common::*;
use std::{collections::BTreeMap, sync::Arc};

/// What an open told: the kind, the file, the place and the length.
type Told = Vec<(String, String, u64, u64)>;

/// `Err`: it is damaged.
type Read<T> = std::result::Result<T, ()>;

struct Looked {
    /// `None`: erased.
    rows: BTreeMap<u64, Read<Option<Vec<u8>>>>,
    facts: BTreeMap<(Space, Vec<u8>), Read<Vec<u8>>>,
    told: Told,
    /// The index was gone on with.
    fits: bool,
}

impl Looked {
    /// The segments of what this has whole and the other does not name at all. An erased voice in a segment that is lost is known to the
    /// index alone: when that is made again it is not named, and the loss is the old one.
    fn rows_gone(&self, now: &Looked, m: &Model) -> Vec<u32> {
        let gone = self.rows.iter().filter(|(n, is)| matches!(is, Ok(Some(_))) && !now.rows.contains_key(n));
        gone.map(|(n, _)| m.rows.get(n).map_or(0, |e| e.at.segment)).collect()
    }
    fn facts_gone(&self, now: &Looked, m: &Model) -> Vec<u32> {
        let gone = self.facts.iter().filter(|(k, is)| k.0 < 2 && is.is_ok() && !now.facts.contains_key(*k));
        gone.map(|(k, _)| m.facts.get(k).map_or(0, |at| at.segment)).collect()
    }
}

fn told(damage: &[Damage]) -> Told {
    damage.iter().map(|d| (format!("{:?}", d.kind), d.file.clone(), d.at, d.len)).collect()
}

/// `said`: after how many operations it was told to `say`.
fn look(files: &SimFiles, index: &Model, said: &mut Vec<(usize, Told)>) -> Result<Looked> {
    let (log, o) = Log::open_saying(Arc::new(files.clone()), SETTINGS, index.covers, &TestRule, &mut |damage| {
        said.push((files.record().len(), told(damage)));
        Ok(())
    })?;
    let mut m = if o.index_fits { index.clone() } else { Model::default() };
    let damage = log.look_through(m.covers, &TestRule, &mut |c| {
        m.add(&c);
        Ok(())
    })?;
    let mut looked = Looked { rows: BTreeMap::new(), facts: BTreeMap::new(), told: told(&damage), fits: o.index_fits };
    looked.told.extend(said.iter().flat_map(|s| s.1.iter().cloned()));
    for (n, e) in &m.rows {
        let is = match log.statement(e.at, &e.statement) {
            _ if m.erased.contains(n) => Ok(None),
            Ok(s) => Ok(s.bytes),
            Err(Error::Damaged { .. }) => Err(()),
            Err(e) => return Err(e),
        };
        looked.rows.insert(*n, is);
    }
    for ((space, key), at) in &m.facts {
        let is = match log.fact(*at, *space, key) {
            Ok(v) => Ok(v),
            Err(Error::Damaged { .. }) => Err(()),
            Err(e) => return Err(e),
        };
        looked.facts.insert((*space, key.clone()), is);
    }
    Ok(looked)
}

/// Whether a loss in this log is told.
fn is_told(told: &Told, facts: bool) -> bool {
    told.iter().any(|(kind, file, ..)| {
        let of = if facts { "own" } else { "log" };
        kind != "Cut" && (file.contains(of) || file == "confirmed")
    })
}

/// How far this log was confirmed by the best of its three words that is still sound.
fn word(disk: &Disk, facts: bool) -> Position {
    let empty = Arc::new(vec![]);
    let all = disk.0.get("confirmed").unwrap_or(&empty);
    let number = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    let places = (0..3).filter_map(|i| all.get((usize::from(facts) * 3 + i) * 512..)?.get(..32));
    let sound = places.filter(|b| b[..8] == *b"cegsures" && number(&b[28..]) == crc32fast::hash(&b[..28]));
    let word = sound.map(|b| Position { segment: number(&b[12..16]), offset: number(&b[16..20]) });
    word.max().unwrap_or_default()
}

/// Whether the end of the commit before this place is not as it was, nor what stands at the place itself: so nothing that can be read says
/// that a commit ends there, and the file goes on behind it. An index with this place was not believed once.
fn is_in_ruins(sound: &Disk, disk: &Disk, log: &str, p: Position) -> bool {
    // a segment that is being tidied has two files, and which of them counts is not asked here
    let mut names = [sound, disk].map(|d| {
        let files = d.0.iter().filter(|f| f.0.starts_with(&format!("{log}-{:08}", p.segment)) && !f.1.is_empty());
        files.map(|f| f.0.clone()).collect::<Vec<_>>()
    });
    let [Some(name), Some(now)] = [names[0].pop(), names[1].pop()] else { return false };
    if name != now || !names[0].is_empty() || !names[1].is_empty() {
        return false;
    }
    let bytes = |d: &Disk, from: usize, to: usize| d.0[&name].get(from..to.min(d.0[&name].len())).map(<[u8]>::to_vec);
    let p = p.offset as usize;
    // the end record but for its mark, and the head at the place
    let is_other = |from, to| bytes(disk, from, to) != bytes(sound, from, to);
    p > 1080
        && (is_other(p - 56, p - 32) || is_other(p - 16, p))
        && bytes(disk, p, p + 1).is_some_and(|b| !b.is_empty())
        && (is_other(p, p + 24) || bytes(sound, p, p + 1).is_none_or(|b| b.is_empty()))
}

/// What was confirmed, is not there, and nobody says so.
fn silent(content: &Content, now: &Looked, told: &Told) -> Option<String> {
    for (n, row) in &content.rows {
        let len = |b: &Option<Vec<u8>>| b.as_ref().map(Vec::len);
        match now.rows.get(n) {
            Some(Err(())) => {}
            Some(Ok(is)) if *is == row.4 => {}
            // whatever is told: never another text, and none that was erased
            Some(Ok(Some(is))) => {
                return Some(format!("a statement: {:?} is another one of {}", len(&row.4), is.len()))
            }
            _ if is_told(told, false) => {}
            is => return Some(format!("a statement: {:?} is {:?}", len(&row.4), is.map(|r| r.as_ref().map(len)))),
        }
    }
    let known = |k: &&(Space, Vec<u8>)| k.0 < 2;
    for key in content.facts.keys().chain(now.facts.keys()).filter(known) {
        match (content.facts.get(key), now.facts.get(key)) {
            (_, Some(Err(()))) => {}
            (was, is) if was == is.and_then(|v| v.as_ref().ok()) => {}
            _ if is_told(told, true) => {}
            (was, is) => {
                let len = |v: Option<&Vec<u8>>| v.map(|v| v.len());
                let is = is.map(|v| v.as_ref().map(Vec::len));
                return Some(format!("a fact: {:?} is {is:?}", len(was)));
            }
        }
    }
    None
}

/// A torn end, damage in the last commits or anywhere in a file, lost notes and words; up to three of these.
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
fn a_word_of_a_stopped_open_is_not_believed_over_a_later_loss() {
    let seeds = std::env::var("KILLS").map_or(12, |n| n.parse().unwrap());
    let (mut wrong, mut n) = (BTreeMap::<String, (usize, String)>::new(), [0; 3]);
    let (mut refused, mut others, mut gone, mut limit, mut in_a_row, mut ruins) = (0, 0, 0, 0, 0, 0);
    for seed in 0..seeds {
        let files = SimFiles::new();
        let mut w = Work::new(files.clone(), SETTINGS, seed);
        while w.marks.len() < 50 {
            w.step().unwrap();
        }
        let (record, mut rng) = (files.record(), SimRng(seed ^ 0x2BAD));
        for mark in 4..w.marks.len() {
            let content = &w.marks[mark].content;
            let sound = record.killed(w.marks[mark].op).disk();
            let index = match rng.below(3) {
                0 => Model::default(),
                1 => w.marks[mark].model.clone(),
                _ => w.marks[3 + rng.below(mark as u64 - 3) as usize].model.clone(),
            };
            let (first, one) = hurt(&sound, &mut rng);
            let files = SimFiles::from_disk(first, true);
            let mut said = vec![];
            let Ok(at_once) = look(&files, &index, &mut said) else {
                refused += 1;
                continue;
            };
            let open = files.record();
            // stopped nowhere, then somewhere; not hurt again, then hurt again
            for (at, again) in [(0, false), (0, true), (1, false), (1, true), (1, true), (1, true), (2, true)] {
                let after = [0, rng.below(open.len() as u64 + 1) as usize, open.len()][at];
                let (disk, two) = match again {
                    true => hurt(&open.killed(after).disk(), &mut rng),
                    false => (open.killed(after).disk(), String::new()),
                };
                let mut now = vec![];
                let Ok(looked) = look(&SimFiles::from_disk(disk.clone(), false), &index, &mut now) else {
                    refused += 1;
                    continue;
                };
                // what the stopped open was told to write down is told too
                let mut told = looked.told.clone();
                told.extend(said.iter().filter(|s| s.0 <= after).flat_map(|s| s.1.iter().cloned()));
                n[at] += 1;
                let covers = index.covers;
                ruins += usize::from(
                    looked.fits
                        && (is_in_ruins(&sound, &disk, "log", covers.0) || is_in_ruins(&sound, &disk, "own", covers.1)),
                );
                others += usize::from(is_told(&told, true) || is_told(&told, false));
                let mut fail = |what: String| {
                    let place =
                        format!(
                        "seed {seed}, mark {mark}, index at {:?} of {:?}, {one}| stopped after {after} of {} | {two}",
                        index.covers, w.marks[mark].model.covers, open.len()
                    );
                    wrong.entry(format!("[{at} {again}] {what}")).or_insert((0, place)).0 += 1;
                };
                // The stated limit: the last commit is damaged, and so is the newest word of how far the log was confirmed. After a kill one
                // place alone has that. No index has it either. Then it looks like a commit that was never finished.
                let end = w.marks[mark].model.covers;
                let has_word = |facts| {
                    let (end, seen) = if facts { (end.1, index.covers.1) } else { (end.0, index.covers.0) };
                    word(&disk, facts) >= end || seen >= end
                };
                if let Some(what) = silent(content, &looked, &told) {
                    match has_word(what.starts_with("a fact")) {
                        true => fail(what),
                        false => limit += 1,
                    }
                }
                // What the first open still had and this one has not: the second hurt took it, and this open says so itself.
                let m = &w.marks[mark].model;
                for (facts, from) in [(false, at_once.rows_gone(&looked, m)), (true, at_once.facts_gone(&looked, m))] {
                    gone += usize::from(!from.is_empty());
                    if from.is_empty() || !has_word(facts) {
                        continue;
                    }
                    let of_it = || looked.told.iter().filter(|t| is_told(&vec![(*t).clone()], facts));
                    if of_it().next().is_none() {
                        fail(format!("facts: {facts}, gone since the first open, and only that one told of a loss"));
                    }
                    // Whole segments that are gone in a row, at the end or at the beginning: only that the log lost its end or its beginning
                    // is told, and that was so before.
                    let is_there = |n: u32| {
                        disk.0.keys().any(|f| f.starts_with(&format!("{}-{n:08}", ["log", "own"][usize::from(facts)])))
                    };
                    let whole = from.iter().all(|n| !is_there(*n));
                    let of_segments = of_it().any(|t| t.0 == "Segment" || t.1 == "own-first");
                    let is_new = of_it().any(|t| !at_once.told.contains(t));
                    in_a_row += usize::from(!is_new && whole && of_segments);
                    if !is_new && !(whole && of_segments) {
                        fail(format!("facts: {facts}, gone since the first open, and nothing new is told"));
                    }
                }
            }
        }
    }
    println!("{n:?} opens behind one that was stopped at once, somewhere, at its end; {refused} refused; {others} told a loss; {gone} times the second hurt took something; {limit} times the word was hurt with the last commit; {in_a_row} times more segments in a row; {ruins} times an index was believed whose place is in ruins");
    wrong.iter().for_each(|(k, v)| println!("{} times: {k}\n      {}", v.0, v.1));
    assert!(wrong.is_empty());
    // 17 to 47 in a plain run with SHIFT 0 to 15; none if nothing is hurt, and none (SHIFT 0 to 5) if such an index is not believed
    assert!(ruins * 12 > 10 * seeds as usize, "{ruins}");
    assert!(n.iter().all(|n| *n > 30 * seeds as usize) && others > n[1] / 2, "{n:?} {others}");
}
