//! The last commit asks for something beside itself: an erasure of a row or of one voice, a fact that is replaced or deleted, a tidying. One bit in
//! it is wrong, anywhere; the index is there, or behind, or gone; and the note `confirmed` knows of that commit or not yet. The open is stopped at each of its operations: killed, the power cut, or
//! a write that stops half way. The next open tells no less than one that nothing disturbed, and above all it says **erased** of what
//! that one says it of. "Damaged" in its place would be wrong: what is damaged is asked of others again.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::{Change, Harm},
    sim::{Disk, Fault, Rng, SimFiles},
    store::{Opening, Text},
    types::Put,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

const PART: &str = "a write arrives in part";
const LAST: [&str; 6] =
    ["a row erased", "a voice erased", "a fact replaced", "a fact deleted", "a segment tidied", "a put"];

/// Read as the tests read a text: it names one row and has one key.
fn bytes_of(n: u8) -> Vec<u8> {
    [&[1, n, 1, n, 0, 0xC3][..], &[n; 300]].concat()
}

/// The disk after this was the last thing done, what the index was before it and at the last flush, and where that commit is.
struct Scene {
    disk: Disk,
    /// Of the last flush, some commits before the last one.
    behind: Arc<Vec<u8>>,
    /// The note `confirmed` as it was before the last commit. It waits for its sync, so after a power cut it can be this one.
    waits: Arc<Vec<u8>>,
    file: String,
    at: std::ops::Range<usize>,
}

fn scene(last: &str) -> Scene {
    let files = SimFiles::new();
    let mut set = settings();
    // no flush but those that are asked for
    set.flush_every = 1000;
    let (s, _) = open_as(&files, 1, set).unwrap();
    let put = |n: u8, row: u8| {
        _ = s.put(&[Put { statement: [n; 32], row: [row; 32], first_held: 1, bytes: &bytes_of(n) }]).unwrap();
    };
    for n in 1..30 {
        put(n, n);
        if n % 5 == 0 {
            s.flush().unwrap();
        }
    }
    (0..4u8).for_each(|n| s.change(&[Change { space: 1, key: &[n], value: Some(&[n + 60; 90]) }]).unwrap());
    if last == "a segment tidied" {
        (1..7).for_each(|n| _ = s.erase(&[n; 32]).unwrap());
    }
    s.flush().unwrap();
    let behind = files.disk().0["index"].clone();
    // two that the index does not know, and one of them has two voices
    put(30, 30);
    put(31, 30);
    let before = files.disk();
    match last {
        "a row erased" => _ = s.erase(&[30; 32]).unwrap(),
        "a voice erased" => assert!(s.erase_voice(&[30; 32]).unwrap()),
        "a fact replaced" => s.change(&[Change { space: 1, key: &[2], value: Some(&[99; 90]) }]).unwrap(),
        "a fact deleted" => s.change(&[Change { space: 1, key: &[2], value: None }]).unwrap(),
        "a segment tidied" => assert!(s.tidy(1).unwrap()),
        _ => put(32, 32),
    }
    let mut disk = files.disk();
    // the index that has seen it, and else nothing of what a flush writes
    s.flush().unwrap();
    disk.0.insert("index".to_owned(), files.disk().0["index"].clone());
    std::mem::forget(s);
    let log = if last.contains("fact") { "own-0" } else { "log-0" };
    let file = disk.0.keys().rfind(|n| n.starts_with(log)).unwrap().clone();
    let from = before.0.get(&file).map_or(1024, |b| b.len());
    let at = from..disk.0[&file].len();
    assert!(!at.is_empty(), "{last}: nothing was added to {file}");
    Scene { disk, behind, waits: before.0["confirmed"].clone(), file, at }
}

/// What an open tells and what the store says then.
struct Seen {
    opening: Opening,
    /// Of each statement: whole, erased, damaged or not there; and the same of each fact.
    says: BTreeMap<String, &'static str>,
    lists: String,
    content: Names,
}

fn see(files: &SimFiles, place: &str) -> Seen {
    let mut set = settings();
    set.flush_every = 1000;
    set.log.begin_lost_anew = true;
    let (s, opening) = open_as(files, 1, set).unwrap_or_else(|e| panic!("{place}: {e}"));
    let mut says = BTreeMap::new();
    for n in 1..33u8 {
        let is = match s.statement(&[n; 32]).unwrap() {
            Some(v) => {
                // the list and the reading say the same of it
                let held = v.held.erased;
                match v.text {
                    Text::Whole(b) if b == bytes_of(n) && !held => "whole",
                    Text::Erased if held => "erased",
                    Text::Erased => "erased, and the list says it is not",
                    Text::Damaged if held => "damaged, and the list says it is erased",
                    Text::Damaged => "damaged",
                    Text::Whole(_) => "WRONG",
                }
            }
            None => "not there",
        };
        says.insert(format!("statement {n}"), is);
    }
    for n in 0..4u8 {
        let is = match s.fact(1, &[n]) {
            Ok(Some(v)) if v == [n + 60; 90] => "whole",
            Ok(Some(v)) if n == 2 && v == [99; 90] => "whole, the new one",
            Ok(None) => "not there",
            Err(ceg_store::Error::Damaged { .. }) => "damaged",
            other => panic!("{place}: fact {n} reads {other:?}"),
        };
        says.insert(format!("fact {n}"), is);
    }
    let (content, lists) = (content(&s).unwrap(), lists(&s).unwrap());
    Seen { opening, says, lists, content }
}

fn less(once: &Seen, then: &Seen, more_is_true: bool) -> Option<String> {
    for (name, was) in &once.says {
        let is = then.says[name];
        if *was != is {
            return Some(format!("{} said to be {was}, and then {is}", name.split(' ').next().unwrap()));
        }
    }
    if once.lists != then.lists || once.content != then.content {
        return Some("a list or a value".to_owned());
    }
    let (a, b) = (&once.opening, &then.opening);
    let same =
        |x: &&ceg_store::log::Damage, y: &ceg_store::log::Damage| (x.kind, &x.file, x.at) == (y.kind, &y.file, y.at);
    if let Some(d) = a.damage.iter().find(|d| !b.damage.iter().any(|e| same(d, e))) {
        return Some(format!("a {:?} is not told", d.kind));
    }
    if let Some(d) = b.damage.iter().find(|d| !a.damage.iter().any(|e| same(d, e)) && d.kind != Harm::Note) {
        return Some(format!("a {:?} more", d.kind));
    }
    if b.cut < a.cut || b.cut > a.cut && !more_is_true {
        return Some(format!("bytes cut: {} and then {}", a.cut, b.cut));
    }
    let of = |o: &Opening| (o.facts_lost, o.statements_lost, o.counts, o.index_broke.clone());
    (of(a) != of(b)).then(|| "losses, or why the index was given up".to_owned())
}

/// Whether anything of this text is in a file. The first 24 bytes are its own.
fn text_is_there(disk: &Disk, n: u8) -> bool {
    let of = bytes_of(n);
    disk.0.iter().any(|(_, b)| b.windows(24).any(|w| w == &of[..24]))
}

/// Which statements the store calls erased, by its lists.
fn erased_ones(seen: &Seen) -> Vec<&String> {
    seen.says.iter().filter(|(_, is)| is.contains("erased")).map(|(n, _)| n).collect()
}

#[derive(Default)]
struct Tally {
    with_bit: u64,
    /// By how the open was stopped.
    opens: BTreeMap<&'static str, u64>,
    /// So many times something that is asked for is erased.
    erased: u64,
    /// So many opens cut more than one that nothing disturbed, and that is true.
    cut_more: u64,
    /// So many times the part of a write that arrived put the wrong bit right.
    right_again: u64,
    red: BTreeMap<String, (u64, String)>,
}

fn one(last: &str, s: &Scene, place: Option<usize>, index: &str, waits: bool, torn: bool, t: &mut Tally) {
    let mut set = settings();
    set.flush_every = 1000;
    set.log.begin_lost_anew = true;
    let mut disk = s.disk.clone();
    if let Some(at) = place {
        Arc::make_mut(disk.0.get_mut(&s.file).unwrap())[at] ^= 1 << (at % 8);
        t.with_bit += 1;
    }
    match index {
        "behind" => _ = disk.0.insert("index".to_owned(), s.behind.clone()),
        "gone" => _ = disk.0.remove("index"),
        _ => {}
    }
    if waits {
        disk.0.insert("confirmed".to_owned(), s.waits.clone());
    }
    // the first part of a commit behind it, which nobody confirmed
    if torn {
        let log = Arc::make_mut(disk.0.get_mut(&s.file).unwrap());
        let part = log[s.at.start..s.at.start + 60].to_vec();
        log.extend(part);
    }
    let word = if waits { "waits" } else { "is there" };
    let name =
        format!("{last}, bit {place:?} of {:?} in {}, index {index}, the word {word}, torn {torn}", s.at, s.file);
    let files = SimFiles::from_disk(disk.clone(), true);
    let once = see(&SimFiles::from_disk(disk.clone(), false), &name);
    // An index that has seen a statement knows that it was confirmed. It is there, or damaged, or it is said that statements are lost.
    let has_all = index == "kept";
    let gone = |seen: &Seen| {
        let put = 1..if last == "a put" { 33 } else { 32u8 };
        has_all
            && !seen.opening.statements_lost
            && put.into_iter().any(|n| seen.says[&format!("statement {n}")] == "not there")
    };
    if gone(&once) {
        let what = "a statement that the index has is cut off, and no loss is told";
        t.red.entry(format!("{last}: {what}, at once")).or_insert((0, name.clone())).0 += 1;
    }
    let opened = open_as(&files, 1, set).unwrap();
    let record = files.record();
    drop(opened);
    // every operation on the log and the notes, and some of those on the index
    let touched: BTreeMap<u64, String> = files.touched(0..record.len() as u64).into_iter().collect();
    for at in (0..record.len()).filter(|at| at % 7 == 0 || touched.get(&(*at as u64)).is_some_and(|f| f != "index")) {
        // A write to the log that arrives in part, wherever it stops: what is behind that is as it was.
        let (was, new) = (record.killed(at).disk(), record.killed(at + 1).disk());
        let parts: Vec<Disk> = match (was.0.get(&s.file), new.0.get(&s.file)) {
            (Some(a), Some(b)) if a != b && b.len() >= a.len() => {
                let differ = (0..b.len()).filter(|i| a.get(*i) != Some(&b[*i]));
                let ends = differ.skip(1).step_by(9);
                let part = |to: usize| {
                    let mut disk = was.clone();
                    let rest = a.get(to..).unwrap_or_default();
                    disk.0.insert(s.file.clone(), Arc::new([&b[..to], rest].concat()));
                    disk
                };
                ends.map(part).collect()
            }
            _ => vec![],
        };
        let hows = ["killed", "the power goes", "a short write", "a sync fails"];
        for (i, how) in hows.into_iter().chain(parts.iter().map(|_| PART)).enumerate() {
            let left = match how {
                PART => SimFiles::from_disk(parts[i - hows.len()].clone(), true),
                "killed" => record.killed(at),
                "the power goes" => SimFiles::from_disk(record.disk(at, at as u64 % 6, &mut Rng(at as u64)), true),
                _ => {
                    let files = SimFiles::from_disk(disk.clone(), true);
                    files.fail_at(at as u64, if how == "a short write" { Fault::ShortWrite } else { Fault::Sync });
                    if open_as(&files, 1, set).is_ok() || files.struck() == 0 {
                        continue;
                    }
                    files.heal();
                    files
                }
            };
            let what = format!("{name}, {how} at {at} of {}", record.len());
            // the one byte that arrived was the one with the wrong bit: nothing is wrong any more, and nothing may be told
            if how == PART && left.disk().0.get(&s.file) == s.disk.0.get(&s.file) {
                let then = see(&left, &what);
                assert!(then.says.values().all(|is| !is.contains("damaged")), "{what}: {:?}", then.says);
                t.right_again += 1;
                continue;
            }
            let long = |f: &SimFiles| f.disk().0.get(&s.file).map_or(0, |b| b.len()) as u64;
            let (before, then) = (long(&left), see(&left, &what));
            *t.opens.entry(how).or_default() += 1;
            // What the stopped open cut is written down. It may have written the erasure anew, and shorter, and been stopped before it cut the
            // rest off: then the next one cuts that, and adds it. The file's length says that this is true.
            let more = then.opening.cut.saturating_sub(once.opening.cut);
            let is_true = more > 0 && once.opening.cut > 0 && more == before.saturating_sub(long(&left));
            t.cut_more += u64::from(is_true);
            let mut why = less(&once, &then, is_true);
            // the index's lists and the log agree on what is erased
            if index != "gone" {
                let log = see(&without_index(left.disk()), &what);
                if erased_ones(&then) != erased_ones(&log) {
                    why = Some("the index and the log do not agree on what is erased".to_owned());
                }
            }
            if gone(&then) {
                why = Some("a statement that the index has is cut off, and no loss is told".to_owned());
            }
            for n in [30, 31] {
                let is_erased = once.says[&format!("statement {n}")] == "erased";
                t.erased += u64::from(is_erased);
                if is_erased && text_is_there(&left.disk(), n) {
                    why = Some("the text of what is erased is in a file".to_owned());
                }
            }
            if let Some(why) = why {
                t.red.entry(format!("{last}, index {index}, the word {word}, {how}: {why}")).or_insert((0, what)).0 +=
                    1;
            }
        }
    }
}

/// `FULL=1`: a bit in each byte of that commit, else in one of eleven.
#[test]
fn a_wrong_bit_in_the_last_commit_and_the_open_is_stopped() {
    let step = if std::env::var("FULL").is_ok() { 1 } else { 11 };
    let scenes = LAST.map(|last| (last, scene(last)));
    let mut work = vec![];
    for (last, s) in &scenes {
        // `None`: no bit is wrong
        for place in std::iter::once(None).chain(s.at.clone().step_by(step).map(Some)) {
            for waits in [false, true] {
                work.extend(["kept", "behind", "gone"].map(|index| (*last, s, place, index, waits, false)));
                work.push((*last, s, place, "kept", waits, true));
            }
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let part = || {
        let mut t = Tally::default();
        while let Some((last, s, place, index, waits, torn)) =
            work.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
        {
            one(last, s, *place, index, *waits, *torn, &mut t);
        }
        t
    };
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let all = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..cores).map(|_| scope.spawn(part)).collect();
        threads.into_iter().map(|t| t.join().unwrap()).fold(Tally::default(), |mut a, t| {
            (a.with_bit, a.erased) = (a.with_bit + t.with_bit, a.erased + t.erased);
            (a.cut_more, a.right_again) = (a.cut_more + t.cut_more, a.right_again + t.right_again);
            t.opens.into_iter().for_each(|(k, n)| *a.opens.entry(k).or_default() += n);
            t.red.into_iter().for_each(|(k, (n, first))| a.red.entry(k).or_insert((0, first)).0 += n);
            a
        })
    });
    println!(
        "{} disks with a wrong bit; opens after one that was stopped: {:?}; {} times something is erased; {} cut more, and it is true; {} times a write put the bit right",
        all.with_bit, all.opens, all.erased, all.cut_more, all.right_again
    );
    all.red.iter().for_each(|(what, (n, first))| println!("{n:6} RED {what} | first: {first}"));
    assert!(all.with_bit > 700 && all.erased > 30_000, "{} {}", all.with_bit, all.erased);
    assert!(all.opens.len() == 5 && all.opens.values().all(|n| *n > 1500), "{:?}", all.opens);
    // more is rare, and never without its reason
    let opens: u64 = all.opens.values().sum();
    assert!(all.cut_more * 20 < opens && all.right_again * 1000 < opens, "{} {}", all.cut_more, all.right_again);
    assert!(all.red.is_empty());
}
