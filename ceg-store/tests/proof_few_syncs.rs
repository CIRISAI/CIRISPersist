//! A volume that does one sync of some and says of all that it did them. There the store uses an index only if the store was
//! closed with it. The power goes, half of the time one bit in a head of the index is wrong too, and the disk is opened with its
//! index and without. Where the two differ the index may know more: that something was erased or replaced of which the log lost
//! the record. So what really happened is the judge.
//!
//! `FULL=1 cargo test --release --test proof_few_syncs -- --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    log::Change,
    sim::{harness::Found, Disk, SimFile, SimFiles},
    store::{Store, Text},
    types::{Held, Id, Put},
    Error, Result,
};
use std::{
    collections::BTreeMap,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
};
use store_common::*;

#[derive(Clone)]
struct Few {
    files: SimFiles,
    /// One sync of so many is done.
    one_of: u64,
    syncs: Arc<AtomicU64>,
    /// What it says of itself.
    says: Durability,
}
struct FewFile(SimFile, u64, Arc<AtomicU64>);

impl Files for Few {
    type File = FewFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<FewFile>> {
        Ok(self.files.open(name, create)?.map(|f| FewFile(f, self.one_of, self.syncs.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.files.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.files.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        self.says
    }
}
impl File for FewFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        match self.2.fetch_add(1, Relaxed) % self.1 {
            0 => self.0.sync(),
            _ => Ok(()),
        }
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

type OnFew = Store<Few, EngineOn<Few>, ByBytes>;

fn open_few(files: &SimFiles, one_of: u64, says: Durability) -> Result<(OnFew, ceg_store::store::Opening)> {
    let few = Few { files: files.clone(), one_of, syncs: Arc::default(), says };
    Store::open(Arc::new(few.clone()), || settings().open_index(few.clone()), ByBytes(1), settings())
}

#[derive(Default, Debug)]
struct Count {
    disks: u64,
    /// The index was there, trusted, and used.
    used: u64,
    /// A value that never was, or that is older than what the log shows by itself.
    wrong: u64,
    /// The log shows what was last under a name, and with the index there is no such thing.
    less: u64,
    /// The same, but it reads "damaged": the place that the index has is, and the log has the same once more elsewhere.
    damaged: u64,
    /// Another list, or something else, and neither open tells of any loss.
    untold: u64,
    /// The stated limit, [`closed_again`]: not among the untold ones.
    closed_again: u64,
    /// A whole statement that both show is missing from a list with the index, or is there too much; untold.
    not_listed: u64,
    listed_too_much: u64,
    /// Of the untold ones: `Store::check` finds that the index is not the log's.
    check_finds: u64,
    check_does_not: u64,
    /// The index knew more, and that was right.
    more: u64,
    panics: u64,
    errors: BTreeMap<String, u64>,
    first: String,
}

#[test]
fn a_few_syncs_give_no_wrong_answer() {
    assert_eq!(count(Durability::BestEffort), 0);
}

/// The volume says that it keeps syncs, and lies: the store believes it, and nobody promises anything then. Only counted.
#[test]
fn what_a_volume_that_lies_costs() {
    println!("{} disks with a wrong answer or a loss that nobody tells of", count(Durability::Synced));
}

fn count(says: Durability) -> u64 {
    let full = std::env::var("FULL").is_ok();
    let (mut counts, mut lost) = (BTreeMap::<(u64, &str), Count>::new(), 0);
    // Ten, for both. With an index that is trusted without a close, on 04f8c975, the first wrong disk is in the fifth workload, and ten
    // have three. A panic of redb comes 0.7 times in one, so two had none in one run of four (`S1` and `L2` in proof_breakages.py).
    for seed in 1..=env("SEEDS", if full { 40 } else { 10 }) {
        for one_of in [2, 3, 5, 9] {
            let (files, mut rng) = (SimFiles::new(), seeded(seed * 100 + one_of));
            let (mut closed, mut history) = (vec![], History::new());
            for round in 0..4u64 {
                let (s, _) = open_few(&files, one_of, says).unwrap();
                for n in 0..12u64 {
                    let live: Vec<_> = s.feed(0, usize::MAX).unwrap().into_iter().filter(|h| !h.erased).collect();
                    match rng.below(8) {
                        0 if !live.is_empty() => {
                            let gone = live[rng.below(live.len() as u64) as usize];
                            s.erase(&gone.row).unwrap();
                            history.entry(voice_name(&gone.statement)).or_default().push(Found::Erased);
                        }
                        1 if s.segments() > 1 => _ = s.tidy(1 + rng.below(s.segments() as u64 - 1) as u32).unwrap(),
                        2 => _ = s.tidy_facts(false).unwrap(),
                        3 | 4 => {
                            let value = text(&mut rng, 600);
                            s.change(&[Change { space: 1, key: &[n as u8 % 5], value: Some(&value) }]).unwrap();
                            history.entry(fact_name(1, &[n as u8 % 5])).or_default().push(Found::Value(value));
                        }
                        _ => {
                            let (new, bytes) = (id(1 << 40 | round << 20 | n), random_statement(&mut rng));
                            s.put(&[Put { statement: new, row: new, first_held: 1, bytes: &bytes }]).unwrap();
                            history.entry(voice_name(&new)).or_default().push(Found::Value(bytes));
                        }
                    }
                }
                s.close().unwrap();
                closed.push(files.operations() as usize);
            }
            let record = files.record();
            // at the end of each close and just before and after it, and some moments between
            let mut points: Vec<usize> =
                closed.iter().flat_map(|c| (c.saturating_sub(6)..=c + 3).filter(|p| *p <= record.len())).collect();
            points.extend((0..=record.len()).step_by(if full { 5 } else { 40 }));
            for after in points {
                for variant in 0..if full { 8 } else { 4 } {
                    let mut disk = record.disk(after, variant, &mut rng);
                    lost += u64::from(disk != record.disk(after, 1, &mut ceg_store::sim::Rng(0)));
                    let bit = rng.below(2) == 0 && disk.0.get("index").is_some_and(|i| i.len() >= 8192);
                    if bit {
                        let at = 76 + 4096 * rng.below(2) as usize;
                        Arc::make_mut(disk.0.get_mut("index").unwrap())[at] ^= 1 << rng.below(8);
                    }
                    let c = counts.entry((one_of, if bit { "and a bit in a head" } else { "cut" })).or_default();
                    let place = format!("seed {seed}, after {after}, disk {variant}");
                    look(c, disk, (one_of, says), &history, &place);
                }
            }
        }
    }
    let mut bad = 0;
    for ((one_of, how), c) in &counts {
        println!("one sync of {one_of}, {how}: {c:?}");
        bad += c.wrong + c.less + c.untold + c.panics;
    }
    let disks: u64 = counts.values().map(|c| c.disks).sum();
    println!("on {lost} of {disks} disks the cut lost something");
    assert!(lost > 2000, "{lost} of {disks}");
    assert!(counts.values().map(|c| c.used).sum::<u64>() > 20, "no index was used");
    // redb panics on some of these files: the store catches that, also where the volume lies
    assert_eq!(counts.values().map(|c| c.panics).sum::<u64>(), 0, "panics that came through");
    bad
}

/// What is shown, its lists, whether the index was made again, whether a loss was told, and what reads "damaged".
type Answer = (Names, String, bool, bool, Vec<Vec<u8>>, Lists, Option<bool>, Texts);
/// The statements of which any door gives the text: by the statement, by its row, by the place that a list has.
type Texts = std::collections::BTreeSet<Id>;
/// Each list by its question: the statements or rows in it. A statement has the id of its row here.
type Lists = BTreeMap<String, std::collections::BTreeSet<Id>>;
/// All that was ever under a name, in order.
type History = BTreeMap<Vec<u8>, Vec<Found>>;

/// **A stated limit of a volume that does not keep syncs.** The store was closed, opened again, and something was changed in place in an older file; then the
/// power went, and what had been taken away or added at the end is as it was at the close: the word of that close is back, and the log ends where it says. So the
/// index of that close is believed, and it does not know of the change. No order of writes helps where none of them is kept.
///
/// This says from the disk that it is that case: the word is there, and it, the index and the ends of both logs name the same places; and all that is told
/// otherwise is of statements whose text the log says is overwritten, or of what reads as damaged.
fn closed_again(disk: &Disk, with: &Answer, without: &Answer) -> bool {
    let Some(word) = disk.0.get("closed").filter(|b| b.len() >= 24) else { return false };
    let number = |at: usize| u32::from_le_bytes(word[at..at + 4].try_into().unwrap());
    let closed = [(number(8), number(12)), (number(16), number(20))];
    let ends = ["log-0", "own-0"].map(|of| {
        let last = disk.0.iter().rfind(|(n, _)| n.starts_with(of));
        last.map_or((0, 0), |(n, b)| (n[4..12].parse().unwrap(), b.len() as u32))
    });
    let index = settings().open_index(SimFiles::from_disk(disk.clone(), false)).ok();
    let index =
        index.map(|i| ceg_store::index::Index::covers(&i)).map(|(a, b, _)| [a, b].map(|p| (p.segment, p.offset)));
    let erased = |id: &Id| without.0.get(&voice_name(id)) == Some(&Found::Erased);
    let lists = with.5.iter().all(|(question, ids)| ids.symmetric_difference(&without.5[question]).all(erased));
    let names: std::collections::BTreeSet<&Vec<u8>> = with.0.keys().chain(without.0.keys()).collect();
    let values = names.into_iter().all(|n| with.0.get(n) == without.0.get(n) || with.4.contains(n));
    closed == ends && index == Some(closed) && lists && values && !with.2
}

fn look(c: &mut Count, disk: Disk, (one_of, says): (u64, Durability), history: &History, place: &str) {
    c.disks += 1;
    let ask = |disk: Disk| {
        let files = SimFiles::from_disk(disk, false);
        let (s, opening) = open_few(&files, one_of, says)?;
        let told = !opening.damage.is_empty() || opening.facts_lost || opening.cut > 0;
        let damaged = history.keys().filter(|name| match name[0] {
            b'f' => matches!(s.fact(1, &name[3..]), Err(Error::Damaged { .. })),
            _ => matches!(s.statement(&name[1..33].try_into().unwrap()), Ok(Some(v)) if v.text == Text::Damaged),
        });
        let damaged: Vec<Vec<u8>> = damaged.cloned().collect();
        let mut all = Lists::new();
        let mut add =
            |name: String, held: Vec<Held>| _ = all.insert(name, held.into_iter().map(|h| h.statement).collect());
        for n in 0..IDS {
            add(format!("names {n}"), s.namers(&id(n), usize::MAX)?);
            add(format!("under {n}"), s.under(&key(n), usize::MAX)?);
            add(format!("room {n}"), s.room(&key(n), &[0, 1, 2, 3])?);
        }
        add("feed".to_owned(), s.feed(0, usize::MAX)?);
        all.insert(
            "rows".to_owned(),
            s.rows_under(&(0..IDS).map(key).collect::<Vec<_>>(), None, usize::MAX)?.into_iter().collect(),
        );
        let (shown, said) = (content(&s)?, lists(&s)?);
        let sound = s.check().ok().map(|c| c.found_nothing());
        let mut texts = Texts::new();
        for held in s.feed(0, usize::MAX)? {
            let by_row = s.row(&held.row)?.into_iter().filter(|v| matches!(v.text, Text::Whole(_)));
            texts.extend(by_row.map(|v| v.held.statement));
            let by_id = s.statement(&held.statement)?.is_some_and(|v| matches!(v.text, Text::Whole(_)));
            if by_id || matches!(s.read(&held)?.text, Text::Whole(_)) {
                texts.insert(held.statement);
            }
        }
        let answer = (shown, said, opening.index_made_again, told, damaged, all, sound, texts);
        // closing writes too
        s.close()?;
        Ok::<_, Error>(answer)
    };
    let without = ask(without_index(disk.clone()).disk());
    let as_it_was = disk.clone();
    let with = match catch_unwind(AssertUnwindSafe(|| ask(disk))) {
        Ok(with) => with,
        Err(_) => {
            c.panics += 1;
            c.first = format!("{place}: a panic");
            return;
        }
    };
    let (with, without) = match (with, without) {
        (Ok(a), Ok(b)) => (a, b),
        (a, b) => {
            let said =
                |r: Result<_>| r.map(|_: Answer| ()).map_err(|e| e.to_string().chars().take(40).collect::<String>());
            *c.errors.entry(format!("with {:?}, without {:?}", said(a), said(b))).or_default() += 1;
            return;
        }
    };
    c.used += u64::from(!with.2);
    // how late something came under this name; nothing at all is before everything
    let age = |name: &Vec<u8>, v: Option<&Found>| -> Option<usize> {
        v.map_or(Some(0), |v| history.get(name)?.iter().rposition(|h| h == v).map(|n| n + 1))
    };
    let names: std::collections::BTreeSet<&Vec<u8>> = with.0.keys().chain(without.0.keys()).collect();
    let (mut wrong, mut less, mut more, mut damaged) = (false, false, false, false);
    for name in names {
        let (a, b) = (with.0.get(name), without.0.get(name));
        if a == b {
            continue;
        }
        match (age(name, a), age(name, b)) {
            (None, _) => wrong = true,
            // not shown with the index: right only if what the log shows was not the last
            (Some(0), Some(b)) if b == history[name].len() => match with.4.contains(name) {
                true => damaged = true,
                false => less = true,
            },
            (Some(a), Some(b)) if a > 0 && a < b => wrong = true,
            _ => more = true,
        }
    }
    let untold = !with.3 && !without.3 && (with.0 != without.0 || with.1 != without.1);
    // no door gives a text that the log does not give, whatever the index says of it
    assert!(with.7.is_subset(&without.7) || with.3 || without.3, "{place}: a text that the log does not have");
    let is_limit =
        untold && !wrong && !less && says == Durability::BestEffort && closed_again(&as_it_was, &with, &without);
    c.closed_again += u64::from(is_limit);
    let untold = untold && !is_limit;
    c.wrong += u64::from(wrong);
    c.less += u64::from(less);
    c.more += u64::from(more);
    c.damaged += u64::from(damaged);
    c.untold += u64::from(untold);
    if untold {
        let whole = |id: &Id| {
            let name = voice_name(id);
            matches!(with.0.get(&name), Some(Found::Value(_))) && with.0.get(&name) == without.0.get(&name)
        };
        let lack = |a: &Lists, b: &Lists| b.iter().any(|(q, ids)| ids.iter().any(|id| whole(id) && !a[q].contains(id)));
        c.not_listed += u64::from(lack(&with.5, &without.5));
        let more = with.5.iter().any(|(q, ids)| ids.iter().any(|id| !without.5[q].contains(id)));
        c.listed_too_much += u64::from(more);
        c.check_finds += u64::from(with.6 == Some(false));
        c.check_does_not += u64::from(with.6 != Some(false));
    }
    if c.first.is_empty() && (wrong || less || untold) {
        c.first = format!("{place}: wrong {wrong}, less {less}, untold {untold}");
    }
}

/// What became of the things that were on the disk long before, on so many disks.
#[derive(Default)]
struct Old {
    disks: u64,
    refused: u64,
    /// Some are not there; and of these, where the open does not say it by the word for its kind.
    gone: u64,
    silent: u64,
    /// There, and another value or text than was put.
    wrong: u64,
    first: String,
}

/// 40 facts and 40 statements that were on the disk long before: the store was made on a sound volume and closed. Then it is on one that loses syncs or the
/// names of new files. Some facts are changed and some statements erased, all is tidied or nothing is, and the power goes at any operation of that. What becomes
/// of what nobody touched.
#[test]
fn what_was_there_long_before_where_syncs_are_lost() {
    let full = std::env::var("FULL").is_ok();
    let mut counts = BTreeMap::<(String, &str, bool), Old>::new();
    let fact = |n: u8, by: u8| vec![n ^ by; 300 + usize::from(n)];
    let text = |n: u8| statement(&[1], &[2], 1, 1, &vec![n; 300 + usize::from(n)]);
    let whole = {
        let files = SimFiles::new();
        let (s, _) = open_few(&files, 1, Durability::Synced).unwrap();
        for n in 0..40u8 {
            s.change(&[Change { space: 1, key: &[n], value: Some(&fact(n, 0)) }]).unwrap();
            let bytes = text(n);
            s.put(&[Put { statement: [n + 1; 32], row: [n + 1; 32], first_held: 1, bytes: &bytes }]).unwrap();
        }
        s.close().unwrap();
        files.disk()
    };
    let hosts = [
        ("every sync kept, names too", 1, true, Durability::Synced),
        ("every sync of a file kept, the names of new files not, and it says so", 1, false, Durability::BestEffort),
        (
            "every sync of a file kept, the names of new files not, and it says that it keeps them",
            1,
            false,
            Durability::Synced,
        ),
        ("one sync of 2, and it says so", 2, true, Durability::BestEffort),
        ("one sync of 3, and it says so", 3, true, Durability::BestEffort),
        ("one sync of 9, and it says so", 9, true, Durability::BestEffort),
        ("one sync of 3, and it says that it keeps them", 3, true, Durability::Synced),
    ];
    for (name, one_of, names, says) in hosts {
        for (tidies, seed) in [true, false].into_iter().flat_map(|t| (0..if full { 8 } else { 2 }).map(move |s| (t, s)))
        {
            let files = SimFiles::from_disk(whole.clone(), true);
            let files = if names { files } else { files.entries_are_not_safe() };
            let mut rng = seeded(seed * 10 + one_of);
            let (s, _) = open_few(&files, one_of, says).unwrap();
            // how many syncs came before is another number each time
            let first = 1 + rng.below(6) as u8;
            let touched: Vec<u8> = (0..first).chain((first..40).filter(|_| rng.below(4) == 0)).collect();
            for n in &touched {
                s.change(&[Change { space: 1, key: &[*n], value: Some(&fact(*n, 0x80)) }]).unwrap();
                s.erase(&[*n + 1; 32]).unwrap();
            }
            if tidies {
                (0..8).for_each(|_| _ = s.tidy_facts(false).unwrap());
                s.flush().unwrap();
                (1..s.segments()).for_each(|n| _ = s.tidy(n).unwrap());
            }
            if seed % 2 == 0 {
                s.close().unwrap();
            } else {
                std::mem::forget(s);
            }
            let record = files.record();
            for after in (0..=record.len()).step_by(if full { 2 } else { 7 }) {
                for variant in 0..if full { 8 } else { 4 } {
                    let disk = record.disk(after, variant, &mut rng);
                    for (index, disk) in [("kept", disk.clone()), ("gone", without_index(disk).disk())] {
                        let opened = open_few(&SimFiles::from_disk(disk, false), 1, says);
                        let old = || (0..40u8).filter(|n| !touched.contains(n));
                        for kind in ["facts", "statements"] {
                            let c = counts.entry((name.to_owned(), kind, tidies)).or_default();
                            c.disks += 1;
                            let Ok((s, o)) = &opened else {
                                c.refused += 1;
                                continue;
                            };
                            let (mut gone, mut wrong) = (0, 0);
                            for n in old() {
                                if kind == "facts" {
                                    match s.fact(1, &[n]) {
                                        Ok(Some(v)) if v == fact(n, 0) => {}
                                        Ok(Some(_)) => wrong += 1,
                                        Ok(None) => gone += 1,
                                        Err(_) => {}
                                    }
                                } else {
                                    match s.statement(&[n + 1; 32]).unwrap().map(|v| v.text) {
                                        Some(Text::Whole(b)) if b == text(n) => {}
                                        Some(Text::Damaged) => {}
                                        Some(_) => wrong += 1,
                                        None => gone += 1,
                                    }
                                }
                            }
                            let says_it = if kind == "facts" { o.facts_lost } else { o.statements_lost };
                            c.wrong += u64::from(wrong > 0);
                            c.gone += u64::from(gone > 0);
                            if gone > 0 && !says_it {
                                c.silent += 1;
                                let told: Vec<_> =
                                    o.damage.iter().map(|d| format!("{:?} {}", d.kind, d.file)).collect();
                                if c.first.is_empty() {
                                    c.first = format!("seed {seed}, after {after} of {}, disk {variant}, index {index}: {gone} gone; told {told:?}, cut {}", record.len(), o.cut);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    for ((name, kind, tidies), c) in &counts {
        println!(
            "{name} | {kind} | tidied {tidies} | {} disks | {} do not open | {} with old ones gone | {} of them without the word | {} wrong | {}",
            c.disks, c.refused, c.gone, c.silent, c.wrong, c.first
        );
        assert_eq!(c.wrong, 0, "{name}, {kind}");
        assert!(c.disks > 100 || !tidies);
    }
}
