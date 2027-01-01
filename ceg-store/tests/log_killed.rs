//! **An open destroys no witness before its word is safe.** The process is killed after each operation of an open, or the power goes
//! there, or one of its calls gives an error; and the next open shows and tells what one that was not killed does. What an open has told
//! to `say` counts as written down.
mod log_common;
use ceg_store::{
    files::{Durability, File, Files},
    log::{Damage, Log},
    sim::{Disk, Rng as SimRng, SimFile, SimFiles},
    types::Put,
    Error, Result,
};
use log_common::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc, OnceLock,
    },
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

/// What gives an error, in one open of the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Call {
    Say,
    Open,
    Read,
    Size,
    /// Nothing of it arrives.
    Write,
    /// Half of it does.
    HalfAWrite,
    /// What was written can be read, and the power takes it.
    Sync,
    Truncate,
    Delete,
}
const CALLS: [Call; 9] = [
    Call::Say,
    Call::Open,
    Call::Read,
    Call::Size,
    Call::Write,
    Call::HalfAWrite,
    Call::Sync,
    Call::Truncate,
    Call::Delete,
];

/// The call of this kind with this number fails, once. How many there were, and of which file it was.
struct Breaks(Call, usize, AtomicUsize, OnceLock<String>);

/// For `said`: here `say` gave the error.
const FAILED: &str = "say failed";

impl Breaks {
    fn new(call: Call, at: usize) -> Arc<Breaks> {
        Arc::new(Breaks(call, at, AtomicUsize::new(0), OnceLock::new()))
    }
    fn now(&self, call: Call, file: &str) -> bool {
        let now = self.0 == call && self.2.fetch_add(1, Relaxed) == self.1;
        now && self.3.set(file.into()).is_ok()
    }
    fn is_met(&self) -> bool {
        self.2.load(Relaxed) > self.1
    }
}

/// Files that promise a sync or do not, and whose calls may fail.
#[derive(Clone)]
struct With(SimFiles, Durability, Arc<Breaks>);

struct WithFile(SimFile, Arc<Breaks>, String);

fn unless<T>(breaks: &Breaks, call: Call, file: &str, it: impl FnOnce() -> Result<T>) -> Result<T> {
    match breaks.now(call, file) {
        true => Err(Error::Io(std::io::Error::other("a call that fails"))),
        false => it(),
    }
}

impl File for WithFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        unless(&self.1, Call::Read, &self.2, || self.0.read_at(buf, at))
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        unless(&self.1, Call::HalfAWrite, &self.2, || Ok(())).or_else(|e| {
            self.0.write_at(&buf[..buf.len() / 2], at)?;
            Err(e)
        })?;
        unless(&self.1, Call::Write, &self.2, || self.0.write_at(buf, at))
    }
    fn sync(&self) -> Result<()> {
        unless(&self.1, Call::Sync, &self.2, || self.0.sync())
    }
    fn truncate(&self, len: u64) -> Result<()> {
        unless(&self.1, Call::Truncate, &self.2, || self.0.truncate(len))
    }
    fn size(&self) -> Result<u64> {
        unless(&self.1, Call::Size, &self.2, || self.0.size())
    }
}

impl Files for With {
    type File = WithFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<WithFile>> {
        let file = unless(&self.2, Call::Open, name, || self.0.open(name, create))?;
        Ok(file.map(|f| WithFile(f, self.2.clone(), name.to_owned())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        unless(&self.2, Call::Delete, name, || self.0.delete(name))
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
    look_with(files, index, durability, &Breaks::new(Call::Say, usize::MAX), &mut vec![])
}

/// `said`: also if it ends with an error.
fn look_with(
    files: &SimFiles,
    index: &Model,
    durability: Durability,
    breaks: &Arc<Breaks>,
    said: &mut Vec<(usize, Item)>,
) -> Result<Looked> {
    let with = Arc::new(With(files.clone(), durability, breaks.clone()));
    let (log, o) = Log::open_saying(with, SETTINGS, index.covers, &TestRule, &mut |damage| {
        unless(breaks, Call::Say, "", || Ok(())).inspect_err(|_| {
            said.push((files.record().len(), (FAILED.into(), String::new(), 0)));
        })?;
        said.extend(damage.iter().map(|d| (files.record().len(), item(d))));
        Ok(())
    })?;
    let said = said.clone();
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

/// What the second open shows and tells otherwise than the first of the same disk, but for what is `written` down already.
fn judge(first: &Looked, second: &Looked, written: &BTreeSet<Item>, fail: &mut dyn FnMut(String)) {
    // An open that goes on with its index tells nothing of what is damaged before the place that this covers. So if it fits only after the
    // first open has cut something off, nobody was told.
    if second.fits && !first.fits {
        fail("the index did not fit and fits now".into());
    }
    if second.shown != first.shown {
        let gone = first.shown.0.iter().find(|t| second.shown.0.get(t.0) != Some(t.1));
        let new = second.shown.0.iter().find(|t| !first.shown.0.contains_key(t.0));
        let kind = |t: Option<(&String, &String)>| {
            t.map(|t| format!("{} {}", t.0.split(' ').next().unwrap(), t.1.split(' ').next_back().unwrap()))
        };
        fail(format!("shows other things: was {:?}, new {:?}", kind(gone), kind(new)));
    }
    let all =
        |l: &Looked| -> BTreeSet<Item> { l.told.iter().cloned().chain(l.said.iter().map(|s| s.1.clone())).collect() };
    let now = all(second);
    for d in all(first).iter().filter(|d| !now.contains(d) && !written.contains(d)) {
        fail(format!("{} of {} is not told", d.0, d.1.trim_end_matches("-b").trim_end_matches(char::is_numeric)));
    }
}

#[test]
fn a_kill_in_an_open_takes_no_witness_along() {
    let (mut met, mut between, mut short) = (BTreeMap::<String, u32>::new(), 0, 0);
    let (mut opens, mut kills, mut wrong) = (0, 0, BTreeMap::<String, (usize, String)>::new());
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
                        let written = first.said.iter().filter(|s| s.0 <= after).map(|s| s.1.clone()).collect();
                        judge(&first, &second, &written, &mut fail);
                    }
                }
                between += others.n;
            }
        }
    }
    println!("{opens} opens, killed at {kills} places; opened how, and told of what before it was mended: {met:?}");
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

/// Whether an open wrote an erasure or the word of a tidying to the log of the statements: behind what is the same as before, or where it had
/// cut something off, for the same word again is the same bytes.
fn says_again(first: &Looked, before: &Disk, after: &Disk) -> bool {
    // the kinds of these three records
    let is = |b: &[u8]| b[0] == 0xCE && (4..=6).contains(&b[1]);
    after.0.iter().filter(|f| f.0.starts_with("log-0")).any(|(name, now)| {
        let was = before.0.get(name).map_or(&[][..], |f| &f[..]);
        let same = was.iter().zip(now.iter()).take_while(|(a, b)| a == b).count();
        let cut = first.said.iter().map(|s| &s.1).filter(|d| d.0 == "Cut" && d.1 == *name);
        now.chunks(8).skip(same / 8).any(is) || cut.filter_map(|d| now.get(d.2 as usize..)?.get(..2)).any(is)
    })
}

/// How far this log was confirmed by the best of its words that is sound: the segment and the place.
fn word(disk: &Disk, facts: bool) -> Option<(u32, u32)> {
    let number = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    let all = disk.0.get("confirmed")?;
    let places = (0..3).filter_map(|i| all.get((usize::from(facts) * 3 + i) * 512..)?.get(..32));
    let sound = places.filter(|b| b[..8] == *b"cegsures" && number(&b[28..]) == crc32fast::hash(&b[..28]));
    sound.map(|b| (number(&b[12..16]), number(&b[16..20]))).max()
}

/// The newest word was hurt in its first half, and just that half was written again before the write failed: so it is sound once more, and goes
/// further than the place where an undisturbed open, which could not read it, had cut something off. Then the next one keeps that, and shows it
/// or says what is damaged in it. All that the undisturbed one had shown is there.
fn a_word_is_sound_again(first: &Looked, second: &Looked, before: &Disk, left: &Disk) -> bool {
    let mut cut = first.said.iter().map(|s| &s.1).filter(|d| d.0 == "Cut");
    let further = |disk: &Disk, d: &Item| {
        let segment = d.1.split('-').nth(1).and_then(|n| n.parse().ok()).unwrap_or(0);
        word(disk, d.1.starts_with("own-")) > Some((segment, d.2 as u32))
    };
    cut.any(|d| !further(before, d) && further(left, d) && !second.said.iter().any(|s| s.1 == *d))
        && first.shown.0.iter().all(|(k, v)| second.shown.0.get(k) == Some(v))
}

/// One call in an open gives an error that is not "the disk is full": `say`, or any call of the files. The open ends there, and after that
/// the next one shows and tells the same as if there had been no error; also if the power went meanwhile. Where `say` failed nothing was
/// done after it.
#[test]
fn an_error_in_an_open_takes_no_witness_along() {
    let (mut met, mut wrong) = (BTreeMap::<Call, [usize; 2]>::new(), BTreeMap::<String, (usize, String)>::new());
    let (mut went_on, mut healed) = (BTreeMap::<String, usize>::new(), 0);
    let seeds = std::env::var("KILLS").map_or(3, |n| n.parse().unwrap());
    for seed in 0..seeds {
        let files = SimFiles::new();
        let mut w = Work::new(files.clone(), SETTINGS, seed);
        while w.marks.len() < 50 {
            w.step().unwrap();
        }
        let (record, made, mut rng) = (files.record(), w.marks[3].op, SimRng(seed ^ 0xE44));
        for cut in (made..=record.len()).step_by(7) {
            let mark = w.marks.iter().rev().find(|m| m.op <= cut).unwrap();
            let (disk, hurt) = hurt(&record.disk(cut, rng.below(5), &mut SimRng(cut as u64)), &mut rng);
            for durability in [Durability::Synced, Durability::BestEffort] {
                let index = if rng.below(2) == 0 { Model::default() } else { mark.model.clone() };
                let Ok(first) = look(&SimFiles::from_disk(disk.clone(), false), &index, durability) else { continue };
                for call in CALLS {
                    // each one that writes, and some of the many that read
                    let reads = [Call::Open, Call::Read, Call::Size].contains(&call);
                    let mut at = 0;
                    // where the facts begin is looked for under 65,536 names: not each of these
                    for _ in 0..if reads { 8 } else { usize::MAX } {
                        at += if reads { 1 + rng.below(20) as usize } else { 1 };
                        let (breaks, mut said) = (Breaks::new(call, at - 1), vec![]);
                        let files = SimFiles::from_disk(disk.clone(), true);
                        let what = format!("seed {seed}, cut {cut}, {hurt}{durability:?}, {call:?} no. {at} fails");
                        let ended = look_with(&files, &index, durability, &breaks, &mut said);
                        if !breaks.is_met() {
                            break;
                        }
                        let mut fail = |kind: String| {
                            wrong.entry(format!("{call:?}: {kind}")).or_insert((0, what.clone())).0 += 1;
                        };
                        let all = files.record();
                        let count = met.entry(call).or_default();
                        count[usize::from(ended.is_ok())] += 1;
                        // an open that could do without that call is killed at each of its operations too
                        let mut from = all.len();
                        if let Ok(ended) = &ended {
                            from = 0;
                            let file = breaks.3.get().unwrap();
                            // Only the reserve may stay as it is: that is told by its length. A file that could not be read or opened is
                            // asked for again, or it is `confirmed`, and then the word finds no place.
                            // The word that a commit is followed by may be missing, as while the log is open. The one commit of an open is an
                            // erasure or a tidying that it says again.
                            let is_word = file == "confirmed" && [Call::Write, Call::HalfAWrite].contains(&call);
                            if is_word && !says_again(&first, &disk, &files.disk()) {
                                fail("the open goes on without its word, and said nothing again".into());
                            }
                            if !reads && file != "reserve" && !is_word {
                                fail(format!("the open goes on, of {file}"));
                            }
                            *went_on
                                .entry(format!(
                                    "{call:?} of {}",
                                    file.trim_end_matches("-b").trim_end_matches(char::is_numeric)
                                ))
                                .or_insert(0) += 1;
                            if ended.shown != first.shown {
                                fail("the open goes on and shows other things".into());
                            }
                        }
                        if let Some(at) = said.iter().find(|s| s.1 .0 == FAILED) {
                            assert!(at.0 == all.len() || ended.is_ok(), "{what}: something was done after that");
                        }
                        for (after, power) in
                            (from..=all.len()).flat_map(|n| [None, Some(0), Some(2), Some(3)].map(|p| (n, p)))
                        {
                            let mut written: BTreeSet<Item> =
                                said.iter().filter(|s| s.0 <= after).map(|s| s.1.clone()).collect();
                            if let (Ok(ended), true) = (&ended, after == all.len()) {
                                written.extend(ended.told.iter().cloned());
                            }
                            let left = match power {
                                None => all.killed(after),
                                Some(_) if durability == Durability::BestEffort => continue,
                                Some(v) => {
                                    SimFiles::from_disk(all.disk(after, v, &mut SimRng(at as u64 * 7 + v)), false)
                                }
                            };
                            let as_left = left.disk();
                            match look(&left, &index, durability) {
                                Ok(second) => {
                                    let mut other = vec![];
                                    judge(&first, &second, &written, &mut |kind| other.push(kind));
                                    if !other.is_empty() && a_word_is_sound_again(&first, &second, &disk, &as_left) {
                                        (healed, other) = (healed + 1, vec![]);
                                    }
                                    other.into_iter().for_each(&mut fail);
                                }
                                Err(e) => fail(format!("the next does not open: {e}")),
                            }
                        }
                    }
                }
            }
        }
    }
    println!("ended with the error, and went on without: {met:?}; of these: {went_on:?}; {healed} times a word was sound again");
    wrong.iter().for_each(|(k, v)| println!("{} times: {k}\n      {}", v.0, v.1));
    assert!(wrong.is_empty());
    assert!(met.len() == CALLS.len() && met.values().all(|n| n[0] > 20), "{met:?}");
}

/// A log of statements in some segments, its files after each operation, and its index.
fn some_segments() -> (ceg_store::sim::Record, Model) {
    let files = SimFiles::new();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 0..30 {
        let bytes = [&[0, 0, 0][..], &[i; 500]].concat();
        m.add(&log.put(&[Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &bytes }], &TestRule).unwrap());
    }
    assert!(m.covers.0.segment > 3);
    (files.record(), m)
}

/// Each call that looks at a segment of the statements fails once: how the open and the walk behind it ended, by the file.
fn looks_that_fail(disk: &Disk, index: &Model, mut end: impl FnMut(Call, &str, Result<Vec<Damage>>)) {
    for call in [Call::Open, Call::Read, Call::Size] {
        for at in 0.. {
            let (files, breaks) = (SimFiles::from_disk(disk.clone(), false), Breaks::new(call, at));
            let with = Arc::new(With(files, Durability::Synced, breaks.clone()));
            let opened = Log::open(with, SETTINGS, index.covers);
            let ended = opened.and_then(|(log, _)| log.walk(index.covers, &TestRule, &mut |_| Ok(())));
            match breaks.3.get() {
                None => break,
                Some(file) if file.starts_with("log-0") => end(call, file, ended),
                Some(_) => {}
            }
        }
    }
}

/// The first segment is lost, and the index has seen all of it. An open looks whether it is there. If the look itself fails that is no
/// answer: the open or its walk ends with the error, and does not go on and say nothing.
#[test]
fn a_look_for_a_lost_segment_that_fails_is_an_error() {
    let (record, m) = some_segments();
    let mut disk = record.killed(record.len()).disk();
    disk.0.remove("log-00000001").unwrap();
    let (mut errors, mut wrong) = (0, vec![]);
    looks_that_fail(&disk, &m, |call, file, ended| match ended {
        Err(Error::Io(_)) => errors += usize::from(file.starts_with("log-00000001")),
        Err(e) => panic!("{call:?} of {file}: {e}"),
        Ok(damage) if damage.iter().any(|d| d.file == "log-00000001") => {}
        Ok(damage) => wrong.push(format!("{call:?} of {file}: {damage:?}")),
    });
    assert!(wrong.is_empty(), "it went on and told of nothing lost: {wrong:?}");
    assert!(errors > 1, "{errors}");
}

/// The last segment was just begun and is empty, so the last commit is in the one before. If that one cannot be opened or read just then the
/// open ends with the error, and does not take it for one that is not there.
#[test]
fn a_look_at_the_segment_before_an_empty_one_that_fails_is_an_error() {
    let (record, _) = some_segments();
    let is_begun = |disk: &Disk| disk.0.get("log-00000004").is_some_and(|f| f.len() == 1024);
    let disk = (0..=record.len()).map(|n| record.killed(n).disk()).find(is_begun).unwrap();
    let (mut errors, mut wrong) = (BTreeMap::<Call, usize>::new(), vec![]);
    looks_that_fail(&disk, &Model::default(), |call, file, ended| match ended {
        Err(Error::Io(_)) => *errors.entry(call).or_default() += usize::from(file == "log-00000003"),
        Err(e) => panic!("{call:?} of {file}: {e}"),
        Ok(_) => wrong.push(format!("{call:?} of {file}")),
    });
    assert!(wrong.is_empty(), "it went on: {wrong:?}");
    assert!(errors.len() == 3 && errors.values().all(|n| *n > 1), "{errors:?}");
}

/// The last commit is an erasure, something in it is damaged, and an open says it once more in the same place. That write is torn. Whatever is there
/// after it, an index that was kept and is behind hears of the erasure from the next open.
#[test]
fn an_erasure_that_is_half_said_again_is_said_again() {
    // kinds of what is left, how many of each, and how many of these lose it
    let mut kinds = BTreeMap::<&str, (usize, Vec<String>)>::new();
    for voices in [1u8, 3] {
        // so the edge of a sector comes to lie in each place of the commit
        for first in (0..512).step_by(8) {
            let files = SimFiles::new();
            let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
            for (i, len) in [(100, first), (0, 200), (1, 200), (2, 200)] {
                if i < 100 && i >= voices {
                    continue;
                }
                let row = if i == 100 { [100; 32] } else { [1; 32] };
                let bytes = [&[0, 0, 0][..], &vec![i; len]].concat();
                m.add(&log.put(&[Put { statement: [i; 32], row, first_held: 1, bytes: &bytes }], &TestRule).unwrap());
            }
            log.note_the_end().unwrap();
            // the log's own word waits for its sync, up to 32 commits
            let (before, at) = (files.disk().0["confirmed"].clone(), m.covers.0.offset as usize);
            log.erase(&[1; 32], &m.voices(&[1; 32]), &TestRule).unwrap();
            drop(log);
            let is_erased = |disk: &Disk| {
                let ((log, now), _) = open(&SimFiles::from_disk(disk.clone(), false), SETTINGS, m.clone()).unwrap();
                let mut all = now.rows.values().filter(|e| e.row == [1; 32]);
                all.all(|e| {
                    assert_eq!(log.statement(e.at, &e.statement).unwrap().bytes, None);
                    now.erased.contains(&e.number)
                })
            };
            let mut whole = files.disk();
            whole.0.insert("confirmed".into(), before);
            let end = whole.0["log-00000001"].len();
            for (hurt, bad) in [("first byte", at), ("second byte", at + 1), ("record", at + 60), ("end", end - 10)] {
                let mut disk = whole.clone();
                Arc::make_mut(disk.0.get_mut("log-00000001").unwrap())[bad] ^= 0x55;
                assert!(is_erased(&disk));
                let old = disk.0["log-00000001"][at..].to_vec();
                let files = SimFiles::from_disk(disk.clone(), false);
                drop(open(&files, SETTINGS, m.clone()).unwrap());
                let new = files.disk().0["log-00000001"][at..].to_vec();
                assert!(new.len() > 100);
                let mut left = |kind: &'static str, what: String, bytes: Vec<u8>| {
                    let mut disk = disk.clone();
                    let log = Arc::make_mut(disk.0.get_mut("log-00000001").unwrap());
                    log.truncate(at);
                    log.extend(bytes);
                    let k = kinds.entry(kind).or_default();
                    k.0 += 1;
                    if !is_erased(&disk) {
                        k.1.push(format!("{voices} voices, {hurt}, at {at}, {what}"));
                    }
                };
                let most = old.len().max(new.len());
                let full = |b: &[u8]| [b, &vec![0; most - b.len()]].concat();
                let (o, n) = (full(&old), full(&new));
                if first % 64 == 0 {
                    for p in 0..=new.len() {
                        left(
                            "a first part arrived, the rest is the old one",
                            format!("{p}"),
                            [&new[..p], old.get(p..).unwrap_or_default()].concat(),
                        );
                        left(
                            "a first part arrived, and the file grew to its end",
                            format!("{p}"),
                            [&new[..p], &o[p..]].concat(),
                        );
                    }
                }
                // sectors by themselves: where the edges are
                let edges: Vec<_> = (0..=most).filter(|i| *i == 0 || *i == most || (at + i) % 512 == 0).collect();
                let zeros = vec![0; most];
                let trash: Vec<u8> = (0..most).map(|i| (i * 31 + 7) as u8 | 1).collect();
                let of = [("old", &o), ("new", &n), ("zeros", &zeros), ("trash", &trash)];
                let parts = edges.len() - 1;
                for mix in 0..4usize.pow(parts as u32) {
                    let pick: Vec<_> = (0..parts).map(|i| of[mix / 4usize.pow(i as u32) % 4]).collect();
                    let bytes =
                        pick.iter().enumerate().flat_map(|(i, p)| p.1[edges[i]..edges[i + 1]].to_vec()).collect();
                    let names: Vec<_> = pick.iter().map(|p| p.0).collect();
                    let kind = match (names.contains(&"zeros"), names.contains(&"trash")) {
                        (false, false) => "sectors, old and new",
                        (true, false) => "sectors, some zeros",
                        (false, true) => "sectors, some trash",
                        _ => "sectors, zeros and trash",
                    };
                    left(kind, format!("{names:?} at {edges:?}"), bytes);
                }
            }
        }
    }
    for (kind, (n, lost)) in &kinds {
        println!("{kind}: {n}, {} of them lose it", lost.len());
        // Zeros where something else was written before: that no file system should do, and nothing tells it from a commit of which nothing arrived.
        // Every mix that begins with something else is found.
        let known = |l: &&String| !l.contains("[\"zeros\"");
        assert_eq!(lost.iter().find(known), None, "{kind}");
        assert!(*n > 400, "{kind}: {n}");
    }
    assert_eq!(kinds.len(), 6);
}

/// The end of an erasure's commit did not arrive, and the disk is full. To say it again needs more room than its remains take: that comes out of the
/// reserve, at the second try. Whatever an open is killed at, its remains or the new ones are there, and the next one hears of the erasure.
#[test]
fn an_erasure_is_said_again_on_a_full_disk() {
    let (mut kills, mut before) = (0, 0);
    for missing in [8, 40, 56, 80] {
        let files = SimFiles::new();
        let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
        for i in 0..3 {
            let bytes = [&[0, 0, 0][..], &[i; 200]].concat();
            let put = Put { statement: [i; 32], row: [1; 32], first_held: 1, bytes: &bytes };
            m.add(&log.put(&[put], &TestRule).unwrap());
        }
        log.note_the_end().unwrap();
        // the log's own word waits for its sync, and the index is behind
        let word = files.disk().0["confirmed"].clone();
        log.erase(&[1; 32], &m.voices(&[1; 32]), &TestRule).unwrap();
        drop(log);
        let mut disk = files.disk();
        disk.0.insert("confirmed".into(), word);
        let f = Arc::make_mut(disk.0.get_mut("log-00000001").unwrap());
        f.truncate(f.len() - missing);
        let is_erased = |files: &SimFiles| {
            files.set_free(Some(0));
            let ((_, now), _) = open(files, SETTINGS, m.clone()).unwrap();
            now.rows.values().all(|e| now.erased.contains(&e.number))
        };
        let files = SimFiles::from_disk(disk.clone(), true);
        assert!(is_erased(&files), "{missing}");
        let taken = files.disk().0["reserve"].len() < disk.0["reserve"].len();
        let all = files.record();
        for after in 0..=all.len() {
            let killed = all.killed(after);
            before += usize::from(killed.disk().0["log-00000001"].len() <= disk.0["log-00000001"].len());
            assert!(is_erased(&killed), "{missing} bytes were missing, killed after {after} of {}", all.len());
            kills += 1;
        }
        println!("{missing}: from the reserve {taken}, {} operations", all.len());
    }
    println!("{kills} opens killed, {before} before it was said again");
    assert!(kills > 60 && before > 10 && before < kills, "{kills} {before}");
}
