//! One hurt to a store that was whole: a wrong bit, a wrong sector, a header, a file. With the index kept and with it
//! gone, does it open, and does every call still work?
//!
//! `FULL=1 cargo test --release --test proof_hurt -- --nocapture --include-ignored` tries many more places.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change as Fact,
    sim::{harness::Found, Disk, Rng, SimFiles},
    store::{Text, Unrecorded},
    types::{Id, Put, Space},
    Error, Result,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Hurt {
    Bit,
    /// 512 bytes that became zeros, or anything.
    Zeros,
    Noise,
    /// Both copies of a header, which lie in the first 1,024 bytes.
    Header,
    AllZeros,
    Gone,
}
const HURTS: [Hurt; 6] = [Hurt::Bit, Hurt::Zeros, Hurt::Noise, Hurt::Header, Hurt::AllZeros, Hurt::Gone];

fn hurt(disk: &Disk, name: &str, hurt: Hurt, at: usize, rng: &mut Rng) -> Disk {
    let mut disk = disk.clone();
    if hurt == Hurt::Gone {
        disk.0.remove(name);
        return disk;
    }
    let b = Arc::make_mut(disk.0.get_mut(name).unwrap());
    let sector = at / 512 * 512;
    let end = b.len().min(sector + 512);
    match hurt {
        Hurt::Bit => b[at] ^= 1 << rng.below(8),
        Hurt::Zeros => b[sector..end].fill(0),
        Hurt::Noise => b[sector..end].iter_mut().for_each(|b| *b = rng.next() as u8),
        Hurt::Header => b.iter_mut().take(1024).for_each(|b| *b = 0),
        Hurt::AllZeros | Hurt::Gone => b.fill(0),
    }
    disk
}

/// A store of one kind: many small segments, or one file for each log as a small node has.
struct Store {
    disk: Disk,
    truth: Truth,
}

fn stores() -> Vec<(&'static str, Store)> {
    let make = |small: bool, unfinished: bool| {
        let files = SimFiles::new();
        let mut set = settings();
        if small {
            (set.log.statements, set.log.facts) = (64 << 20, 4 << 20);
        }
        let mut run = Run::new(&files, 3, set, None).unwrap();
        for step in 0..34 {
            // no tidying of facts in the small one: a new segment would begin
            run.step().unwrap_or_else(|e| panic!("step {step}: {e}"));
        }
        // each key more than once, so that there are old places; and with small segments until there are enough of them, whatever was drawn
        let facts = || files.disk().0.keys().filter(|n| n.starts_with("own-0")).count();
        for n in (0..60u8).take_while(|n| *n < 6 || !small && facts() < 6) {
            let change = Fact { space: 1, key: &[b'z', n % 3], value: Some(&[n; 300]) };
            run.store().change(&[change]).unwrap();
            run.truth.facts.insert((1, vec![b'z', n % 3]), vec![n; 300]);
        }
        if unfinished {
            let mut w = run.store().begin_piece(&id(77 << 40), 3000).unwrap();
            w.write(&[7; 1000]).unwrap();
        }
        let truth = run.truth.clone();
        run.store().flush().unwrap();
        drop(run);
        Store { disk: files.disk(), truth }
    };
    vec![
        ("many segments", make(false, false)),
        ("one file for each log", make(true, false)),
        ("one file, and a piece begun", make(true, true)),
    ]
}

fn open_any(disk: &Disk, small: bool) -> Result<(Sim, ceg_store::store::Opening, SimFiles)> {
    let mut set = settings();
    if small {
        (set.log.statements, set.log.facts) = (64 << 20, 4 << 20);
    }
    let files = SimFiles::from_disk(disk.clone(), false);
    let (s, o) = open_as(&files, 1, set)?;
    Ok((s, o, files))
}

/// An answer, or that the one thing asked for is damaged. Anything else is the store's fault.
fn fine<T>(what: &str, answer: Result<T>) -> std::result::Result<(), String> {
    match answer {
        Ok(_) | Err(Error::Damaged { .. }) => Ok(()),
        Err(e) => Err(format!("{what}: {e}")),
    }
}

/// Read everything that was there, change it, take it away, and put something new.
fn every_call(s: &Sim, truth: &Truth) -> std::result::Result<Id, String> {
    for (statement, (row, _)) in &truth.voices {
        fine("reading a statement", s.statement(statement))?;
        fine("reading a row", s.row(row))?;
    }
    let keys: Vec<(Space, Vec<u8>)> = truth.facts.keys().cloned().collect();
    for (n, (space, key)) in keys.iter().enumerate() {
        fine("reading a fact", s.fact(*space, key))?;
        s.change(&[Fact { space: *space, key, value: Some(b"another") }])
            .map_err(|e| format!("changing a fact: {e}"))?;
        match s.fact(*space, key) {
            Ok(Some(v)) if v == b"another" => {}
            other => return Err(format!("a fact that was changed reads {other:?}")),
        }
        if n % 2 == 0 {
            s.change(&[Fact { space: *space, key, value: None }]).map_err(|e| format!("deleting a fact: {e}"))?;
        }
    }
    for hash in truth.pieces.keys() {
        fine("reading a piece", s.read_piece(hash, 0, usize::MAX))?;
        s.remove_piece(hash).map_err(|e| format!("removing a piece: {e}"))?;
    }
    let mut rows: Vec<Id> = truth.voices.values().map(|v| v.0).collect();
    rows.sort_unstable();
    rows.dedup();
    for row in &rows {
        s.erase(row).map_err(|e| format!("erasing a row: {e}"))?;
        match s.row(row) {
            Ok(v) if v.iter().all(|v| v.text == Text::Erased) => {}
            other => return Err(format!("a row that was erased reads {other:?}").chars().take(120).collect()),
        }
    }
    let bytes = statement(&[1], &[1], 1, 1, b"new");
    let new = id(1 << 55);
    s.put(&[Put { statement: new, row: new, first_held: 1, bytes: &bytes }]).map_err(|e| format!("a put: {e}"))?;
    s.flush().map_err(|e| format!("a flush: {e}"))?;
    Ok(new)
}

fn is_segment(name: &str) -> bool {
    name.strip_prefix("own-").is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()))
}

fn is_last(disk: &Disk, name: &str) -> bool {
    let number = |n: &str| n.strip_prefix("own-").and_then(|n| n.parse::<u32>().ok());
    number(name).is_some() && number(name) == disk.0.keys().filter_map(|n| number(n)).max()
}

/// Does the store say of something that it never was? A damaged fact says so.
fn says_none(s: &Sim, truth: &Truth) -> bool {
    truth.facts.keys().any(|(space, key)| matches!(s.fact(*space, key), Ok(None)))
        || truth.pieces.keys().any(|hash| matches!(s.has_piece(hash), Ok(false)))
}

/// All of [`every_call`], then the store opens again, with its index and without, and has what was put.
fn and_again(s: Sim, files: &SimFiles, small: bool, truth: &Truth) -> std::result::Result<(), String> {
    let new = every_call(&s, truth)?;
    drop(s);
    for (how, disk) in [("kept", files.disk()), ("gone", without_index(files.disk()).disk())] {
        let (s, opening, files) =
            open_any(&disk, small).map_err(|e| format!("does not open again, index {how}: {e}"))?;
        unrecorded_is_right(&s, &files.disk(), &opening).map_err(|e| format!("the second open, index {how}: {e}"))?;
        match s.statement(&new) {
            Ok(Some(v)) if v.text != Text::Damaged => {}
            other => return Err(format!("the new row, index {how}: {other:?}").chars().take(120).collect()),
        }
    }
    Ok(())
}

/// Is something of these texts in any file, that of the index among them? All of the rows are erased by now.
fn left(disk: &Disk, truth: &Truth) -> bool {
    let texts = truth.voices.values().filter_map(|v| v.1.as_deref());
    let pieces: std::collections::HashSet<&[u8]> = texts.flat_map(|t| t.windows(16).step_by(16)).collect();
    disk.0.values().any(|b| b.windows(16).any(|w| pieces.contains(w)))
}

#[derive(Default)]
struct Count {
    disks: u64,
    refuses_kept: u64,
    refuses_gone: u64,
    /// One of the two opens and the other does not.
    differ: u64,
    /// Things damaged with the index kept that are sound without it.
    better_without: u64,
    /// Every row was erased, and something of a text is in a file: with the index kept, and gone.
    text_kept: u64,
    text_gone: u64,
    /// Stores that say of a fact or a piece that there is none, though there was, and do not say `facts_lost`: with the
    /// index kept, and gone.
    silent_kept: u64,
    silent_gone: u64,
    /// Of these, where it was not at the end of the last segment.
    no_reason: u64,
    /// And stores that say it where every fact and piece is there, or says that it is damaged.
    lost_too_much: u64,
    /// Opens that told of a file of bytes that no fact names.
    unrecorded: u64,
    worse: BTreeMap<String, (u64, String)>,
}

/// Try them all: by file and hurt, what became of it.
fn all() -> BTreeMap<(String, String, Hurt), Count> {
    let full = std::env::var("FULL").is_ok();
    let mut counts: BTreeMap<_, Count> = BTreeMap::new();
    let mut rng = seeded(8);
    for (kind, store) in stores() {
        let small = kind != "many segments";
        // the piece is noted in the facts
        let chosen = |name: &str| name.starts_with("own") || kind != "one file, and a piece begun";
        let named = |n: &str| n != "index" && !n.starts_with("bytes") && chosen(n);
        for (name, content) in store.disk.0.iter().filter(|f| named(f.0)) {
            let group = name.trim_end_matches("-b").trim_end_matches(char::is_numeric).trim_end_matches('-').to_owned();
            for h in HURTS.into_iter().filter(|h| full || *h != Hurt::Noise) {
                let places: Vec<usize> = match h {
                    Hurt::Bit => (0..content.len()).step_by(if full { 5 } else { 301 }).collect(),
                    Hurt::Zeros | Hurt::Noise => (0..content.len()).step_by(512).collect(),
                    _ => vec![0],
                };
                for at in places {
                    let kept = hurt(&store.disk, name, h, at, &mut rng);
                    let c = counts.entry((kind.to_owned(), group.clone(), h)).or_default();
                    c.disks += 1;
                    let place = format!("{kind}, {h:?} in {name} at {at}");
                    let gone = without_index(kept.clone()).disk();
                    let (a, b) = (open_any(&kept, small), open_any(&gone, small));
                    c.refuses_kept += u64::from(a.is_err());
                    c.refuses_gone += u64::from(b.is_err());
                    c.differ += u64::from(a.is_err() != b.is_err());
                    if let (Ok((a, ..)), Ok((b, ..))) = (&a, &b) {
                        let (a, b) = (content_of(a), content_of(b));
                        c.better_without +=
                            b.iter().filter(|(n, v)| **v != Found::Erased && !a.contains_key(*n)).count() as u64;
                    }
                    for (how, opened) in [("kept", a), ("gone", b)] {
                        let Ok((s, opening, files)) = opened else { continue };
                        if let Err(e) = unrecorded_is_right(&s, &files.disk(), &opening) {
                            c.worse.entry(format!("index {how}: {e}")).or_insert((0, place.clone())).0 += 1;
                        }
                        c.unrecorded += u64::from(matches!(&opening.unrecorded, Unrecorded::Files(f) if !f.is_empty()));
                        match (says_none(&s, &store.truth), opening.facts_lost, how) {
                            (true, false, "kept") => c.silent_kept += 1,
                            (true, false, _) => {
                                c.silent_gone += 1;
                                // the last commits look like one that was never confirmed, and are cut off as that
                                let end = content.len().saturating_sub(opening.cut as usize + 512);
                                c.no_reason += u64::from(opening.cut == 0 || at < end || !is_last(&store.disk, name));
                            }
                            (false, true, _) => c.lost_too_much += 1,
                            _ => {}
                        }
                        let done = and_again(s, &files, small, &store.truth);
                        // a call that fails is told of by itself
                        if done.is_ok() && left(&files.disk(), &store.truth) {
                            match how {
                                "kept" => c.text_kept += 1,
                                _ => c.text_gone += 1,
                            }
                        }
                        if let Err(e) = done {
                            let w = c.worse.entry(format!("index {how}: {e}")).or_insert((0, place.clone()));
                            w.0 += 1;
                        }
                    }
                }
            }
        }
    }
    counts
}

fn content_of(s: &Sim) -> Names {
    content(s).unwrap_or_default()
}

fn print(counts: &BTreeMap<(String, String, Hurt), Count>) {
    println!(
        "store | file | hurt | disks | refuses, index kept | gone | they differ | things sound only without the index \
         | text left after erasing all, index kept | gone | facts gone without a word, index kept | gone | \
         `facts_lost` and all there | files told of that no fact names"
    );
    for ((kind, file, h), c) in counts {
        let refuses = format!("{} | {} | {}", c.refuses_kept, c.refuses_gone, c.differ);
        let left = format!("{} | {} | {}", c.better_without, c.text_kept, c.text_gone);
        let lost = format!("{} | {} | {} | {}", c.silent_kept, c.silent_gone, c.lost_too_much, c.unrecorded);
        println!("{kind} | {file} | {h:?} | {} | {refuses} | {left} | {lost}", c.disks);
        for (what, (n, first)) in &c.worse {
            println!("    {n} times {what}; first: {first}");
        }
    }
}

/// A bit or a sector: the store opens, with the index and without, and every call works or says that the one thing it
/// was asked for is damaged.
#[test]
fn after_a_small_hurt_the_store_opens_and_every_call_works() {
    let (mut wrong, counts) = (0, all());
    print(&counts);
    // the index gives no place that is wrong: nothing is damaged with it and sound without
    assert_eq!(counts.values().map(|c| c.better_without).sum::<u64>(), 0);
    for (what, c) in counts.iter().filter(|c| matches!(c.0 .2, Hurt::Bit | Hurt::Zeros | Hurt::Noise)) {
        // the only header of a log is no small hurt, and is asked for below
        wrong += c.refuses_kept + c.refuses_gone + c.worse.values().map(|w| w.0).sum::<u64>();
        if c.refuses_kept + c.refuses_gone > 0 || !c.worse.is_empty() {
            println!("{what:?}: refuses {} and {} of {}; {:?}", c.refuses_kept, c.refuses_gone, c.disks, c.worse);
        }
    }
    assert_eq!(wrong, 0);
    // With the index gone nobody knows whose a record without a sound head was. That is printed, and not asked.
    assert_eq!(counts.values().map(|c| c.text_kept).sum::<u64>(), 0, "something of an erased text is in a file");
    // nor is a fact or a piece gone without a word, but at the end of the log with the index gone
    assert_eq!(counts.values().map(|c| c.silent_kept + c.no_reason).sum::<u64>(), 0, "gone without a word");
}

/// The open that finds facts lost says so, and mends what told it. The power goes at every moment of that open: the next
/// one says it too. After every large hurt to one file of the facts, to a note together with each segment, with the index
/// kept and gone.
#[test]
fn a_cut_in_the_open_that_finds_facts_lost_does_not_hide_it() {
    let variants = if std::env::var("FULL").is_ok() { 12 } else { 1 };
    let (mut rng, mut hurts, mut cuts, mut torn, mut silent) = (seeded(5), 0, 0, 0, BTreeMap::<String, u64>::new());
    for (kind, store) in stores() {
        let small = kind != "many segments";
        let of_facts: Vec<&String> = store.disk.0.keys().filter(|n| n.contains("own")).collect();
        let notes = of_facts.iter().filter(|n| !is_segment(n));
        assert!(notes.clone().count() > 0 && of_facts.iter().any(|n| is_segment(n)), "{of_facts:?}");
        let mut cases: Vec<Vec<&String>> = of_facts.iter().map(|n| vec![*n]).collect();
        cases.extend(notes.flat_map(|n| of_facts.iter().filter(|s| is_segment(s)).map(|s| vec![*n, *s])));
        for (names, how) in cases.iter().flat_map(|c| [Hurt::Header, Hurt::AllZeros, Hurt::Gone].map(|h| (c, h))) {
            let kept = names.iter().fold(store.disk.clone(), |d, n| hurt(&d, n, how, 0, &mut rng));
            for (index, disk) in [("kept", kept.clone()), ("gone", without_index(kept).disk())] {
                let files = SimFiles::from_disk(disk, true);
                let mut set = settings();
                if small {
                    (set.log.statements, set.log.facts) = (64 << 20, 4 << 20);
                }
                let Ok((s, opening)) = open_as(&files, 1, set) else { continue };
                if !opening.facts_lost {
                    continue;
                }
                hurts += 1;
                let record = files.record();
                drop(s);
                for after in 0..=record.len() {
                    for variant in 0..variants {
                        let cut = record.disk(after, variant, &mut rng);
                        cuts += 1;
                        torn += u64::from(cut != record.disk(after, 1, &mut Rng(0)));
                        let place = || format!("{kind}, {how:?} in {names:?}, index {index}, cut after {after}");
                        let (s, opening, files) = open_any(&cut, small).unwrap_or_else(|e| panic!("{}: {e}", place()));
                        unrecorded_is_right(&s, &files.disk(), &opening).unwrap_or_else(|e| panic!("{}: {e}", place()));
                        if !opening.facts_lost {
                            *silent.entry(format!("{kind}, {how:?} in {names:?}, index {index}")).or_default() += 1;
                        }
                    }
                }
            }
        }
    }
    println!("{hurts} hurts that lose facts, {cuts} cuts in the open that finds them, {torn} of them lost something; silent: {silent:?}");
    assert!(hurts > 60 && torn > 2000, "{hurts} hurts, {cuts} cuts, {torn} lost something");
    assert!(silent.is_empty(), "{silent:?}");
}

/// An index is a cache: whether a store opens is not for it to say.
#[test]
fn the_index_does_not_decide_whether_a_store_opens() {
    let counts = all();
    let differ: Vec<_> = counts.iter().filter(|c| c.1.differ > 0).map(|c| (c.0, c.1.differ, c.1.disks)).collect();
    differ.iter().for_each(|d| println!("{d:?}"));
    assert!(differ.is_empty());
}

/// Both copies of the header of the only file of a log are zeros, and its records are whole: everything is there, the
/// damage is told, and the next open says the same.
#[test]
fn a_log_without_its_header_opens() {
    let (_, store) = stores().into_iter().nth(1).unwrap();
    for name in ["log-00000001", "own-00000001"] {
        for gone in [false, true] {
            let mut disk = hurt(&store.disk, name, Hurt::Header, 0, &mut seeded(1));
            if gone {
                disk = without_index(disk).disk();
            }
            for time in ["first", "second"] {
                let place = format!("{name}, the index gone: {gone}, the {time} open");
                let (s, opening, files) = open_any(&disk, true).unwrap_or_else(|e| panic!("{place}: {e}"));
                assert!(content(&s).unwrap() == store.truth.names(), "{place}");
                assert!(!gone || opening.damage.iter().any(|d| d.file == name), "{place}: {opening:?}");
                drop(s);
                disk = files.disk();
                if gone {
                    disk = without_index(disk).disk();
                }
            }
        }
    }
}

/// The first 4 KB of the last segment are zeros: its header, and the beginning of its only commit. What is left of the
/// commit are sound statements without a whole commit around them. The store opens and shows them, and begins a new
/// segment. The number it gives next is one that they have: so a put is refused, and the store does not open again,
/// with its index or without.
#[test]
fn a_store_goes_on_after_the_beginning_of_its_last_segment_is_lost() {
    let mut wrong = vec![];
    for gone in [true, false] {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        let bytes = statement(&[], &[], 0, 0, &[7; 1500]);
        let put = |n: u64| Put { statement: id(100 + n), row: id(n), first_held: 1, bytes: &bytes };
        s.put(&[put(1), put(2)]).unwrap();
        s.put(&[put(3), put(4), put(5)]).unwrap();
        assert_eq!(s.segments(), 2);
        drop(s);
        let mut disk = files.disk();
        Arc::make_mut(disk.0.get_mut("log-00000002").unwrap()).iter_mut().take(4096).for_each(|b| *b = 0);
        if gone {
            disk = without_index(disk).disk();
        }
        let files = SimFiles::from_disk(disk, false);
        let (s, opening) = open(&files).unwrap();
        let numbers: Vec<_> = s.feed(0, 99).unwrap().iter().map(|h| h.number).collect();
        println!("index gone {gone}: rows {numbers:?}, damage {:?}", opening.damage);
        let done = s.put(&[put(9)]);
        drop(s);
        let again = open(&files).map(drop);
        let anew = open(&without_index(files.disk())).map(drop);
        println!("  a put: {done:?}; opened again: {again:?}; and without its index: {anew:?}");
        if done.is_err() || again.is_err() || anew.is_err() {
            wrong.push(gone);
        }
    }
    assert!(wrong.is_empty(), "index gone: {wrong:?}");
}

/// All files of a log are gone or zeros. The store does not open by itself, with its index or without; and when the
/// caller says so, it begins that log anew, tells what is lost, and every call works. After that it needs no word.
#[test]
fn a_lost_log_is_begun_anew_when_the_caller_says_so() {
    let (_, store) = stores().into_iter().nth(1).unwrap();
    let mut anew = settings();
    (anew.log.statements, anew.log.facts, anew.log.begin_lost_anew) = (64 << 20, 4 << 20, true);
    anew.log.salt = Some(8);
    for (name, h) in ["log-00000001", "own-00000001"].into_iter().flat_map(|n| [(n, Hurt::Gone), (n, Hurt::AllZeros)]) {
        for gone in [false, true] {
            let place = format!("{h:?} {name}, the index gone: {gone}");
            let mut disk = hurt(&store.disk, name, h, 0, &mut seeded(1));
            if gone {
                disk = without_index(disk).disk();
            }
            assert!(open_any(&disk, true).is_err(), "{place}: it opened by itself");
            let files = SimFiles::from_disk(disk, false);
            let (s, opening) = open_as(&files, 1, anew).unwrap_or_else(|e| panic!("{place}: {e}"));
            assert!(opening.damage.iter().any(|d| d.file == name), "{place}: {opening:?}");
            // what is in the other log is all there
            let found = content(&s).unwrap();
            let want = store.truth.names();
            assert!(found.iter().all(|(n, v)| want.get(n) == Some(v)), "{place}");
            let lost = |n: &[u8]| (n[0] == b'r') == name.starts_with("log");
            assert!(want.keys().all(|n| found.contains_key(n) != lost(n)), "{place}");
            and_again(s, &files, true, &store.truth).unwrap_or_else(|e| panic!("{place}: {e}"));
        }
    }
}

/// The index is gone and a record's head is damaged, so nobody can name its text and no erasure would reach it. The open writes over it:
/// the text is in no file then, before anything is erased; and after every row is erased no text is left at all.
#[test]
fn a_text_that_nobody_can_name_is_in_no_file() {
    let (mut disks, mut met, mut stays, mut after) = (0, 0, vec![], 0);
    let (_, store) = stores().into_iter().next().unwrap();
    let mut rng = seeded(8);
    // a long enough piece of the text, for a hurt may take a part of it
    let is_in = |disk: &Disk, text: &[u8]| {
        let parts: std::collections::HashSet<&[u8]> = text.chunks_exact(16).collect();
        disk.0.values().any(|f| f.windows(16).any(|w| parts.contains(w)))
    };
    for (name, content) in store.disk.0.iter().filter(|f| f.0.starts_with("log-")) {
        for (h, step) in [(Hurt::Bit, 11), (Hurt::Zeros, 512)] {
            for at in (0..content.len()).step_by(step) {
                let disk = without_index(hurt(&store.disk, name, h, at, &mut rng)).disk();
                let (s, _, files) = open_any(&disk, false).unwrap();
                disks += 1;
                for (statement, (_, text)) in &store.truth.voices {
                    let Some(text) = text.as_ref().filter(|t| t.len() >= 64) else { continue };
                    if s.statement(statement).unwrap().is_none() && is_in(&disk, text) {
                        met += 1;
                        if is_in(&files.disk(), text) {
                            stays.push(format!("{name}, {h:?} at {at}"));
                        }
                    }
                }
                every_call(&s, &store.truth).unwrap();
                after += u64::from(left(&files.disk(), &store.truth));
            }
        }
    }
    println!("{disks} disks; {met} times a text that nobody can name was in a file before the open; after it {}, {:?}; after erasing every row {after} disks with a text", stays.len(), stays.first());
    assert!(met > 200 && stays.is_empty() && after == 0);
}

/// Whole files of a log that is long enough: `from` and as many after it.
fn lose(disk: &mut Disk, log: &str, from: u32, many: u32) {
    let number = |n: &str| n.strip_prefix(log).and_then(|n| n.trim_end_matches("-b").parse::<u32>().ok());
    disk.0.retain(|n, _| number(n).is_none_or(|n| !(from..from + many).contains(&n)));
}

/// What is wrong after these files are lost: nothing but what was in them may be missing, the open tells of it, no
/// number is given twice, every call works, and the store opens again.
fn after_the_loss(whole: &Disk, truth: &Truth, statements: bool, from: u32, many: u32, gone: bool) -> Vec<String> {
    let mut wrong = vec![];
    let (all, _, _) = open_any(whole, false).unwrap();
    let (before, numbers) = (content(&all).unwrap(), all.feed(0, usize::MAX).unwrap());
    let last = numbers.iter().map(|h| h.number).max().unwrap();
    drop(all);
    let mut disk = whole.clone();
    lose(&mut disk, if statements { "log-" } else { "own-" }, from, many);
    if gone {
        disk = without_index(disk).disk();
    }
    let (s, opening, files) = match open_any(&disk, false) {
        Ok(it) => it,
        Err(e) => return vec![format!("does not open: {e}")],
    };
    if opening.damage.is_empty() {
        wrong.push("nothing is told".to_owned());
    }
    // what was in the files that are gone: the rest must be shown, whole
    let gone_files: Vec<&Arc<Vec<u8>>> = whole.0.iter().filter(|f| !disk.0.contains_key(f.0)).map(|f| f.1).collect();
    let was_there = |v: &Found| match v {
        Found::Value(b) => gone_files.iter().any(|f| f.windows(16).any(|w| *w == b[b.len() - 16..])),
        Found::Erased => false,
    };
    let found = content(&s).unwrap_or_default();
    let missing = before.iter().filter(|(n, v)| found.get(*n) != Some(v) && !was_there(v)).count();
    if missing > 0 {
        wrong.push(format!("{missing} sound things are not shown"));
    }
    if found.iter().any(|(n, v)| before.get(n) != Some(v)) {
        wrong.push("something else than was there".to_owned());
    }
    let new = Put { statement: id(3 << 55), row: id(3 << 55), first_held: 1, bytes: &statement(&[], &[], 0, 0, b"n") };
    match s.put(&[new]) {
        Ok(n) if n[0].number <= last => wrong.push("a number is given twice".to_owned()),
        Ok(_) => {}
        Err(e) => wrong.push(format!("a put: {e}")),
    }
    if let Err(e) = and_again(s, &files, false, truth) {
        wrong.push(e);
    }
    wrong
}

/// A store of 40 segments of statements and as many of facts as they become.
fn long_store() -> (Disk, Truth) {
    let (files, mut truth, mut rng) = (SimFiles::new(), Truth::default(), seeded(4));
    let (s, _) = open(&files).unwrap();
    let mut n = 0;
    while s.segments() < 40 {
        n += 1;
        let bytes = statement(&[], &[], 0, 0, &text(&mut rng, 1200));
        s.put(&[Put { statement: id(1 << 32 | n), row: id(1000 + n), first_held: 1, bytes: &bytes }]).unwrap();
        truth.voices.insert(id(1 << 32 | n), (id(1000 + n), Some(bytes)));
        let (key, value) = (n.to_be_bytes().to_vec(), text(&mut rng, 1000));
        s.change(&[Fact { space: 1, key: &key, value: Some(&value) }]).unwrap();
        truth.facts.insert((1, key), value);
    }
    s.flush().unwrap();
    drop(s);
    (files.disk(), truth)
}

/// Files gone at the end of a log, and many in a row gone in its middle: with the index gone, and at the end also with
/// the index kept. How many of the cases are not right.
fn lost_files(in_question: impl Fn(bool, bool) -> bool) -> usize {
    let (disk, truth) = long_store();
    let mut failed = 0;
    for (log, statements) in [("log-", true), ("own-", false)] {
        let last = disk.0.keys().filter_map(|n| n.strip_prefix(log)?.parse::<u32>().ok()).max().unwrap();
        let end = [1, 2, 12].map(|many| (last + 1 - many, many));
        let middle = [1, 7, 8, 9, 20].map(|many| (4, many));
        for (from, many) in end.into_iter().chain(middle) {
            for gone in [false, true] {
                let at_the_end = from + many > last;
                if !in_question(at_the_end, gone) {
                    continue;
                }
                let wrong = after_the_loss(&disk, &truth, statements, from, many, gone);
                let how = if wrong.is_empty() { "right".to_owned() } else { wrong.join("; ") };
                println!("{log}{from} and {many} in all, of {last}, the index gone: {gone}: {how}");
                failed += usize::from(!wrong.is_empty());
            }
        }
    }
    failed
}

#[test]
fn lost_files_are_told_of_and_what_is_behind_them_is_shown() {
    assert_eq!(lost_files(|at_the_end, gone| at_the_end || gone), 0);
}

/// The index has seen what was in them, so the open has no need of them, and says nothing.
#[test]
fn files_lost_in_the_middle_are_told_of_with_the_index_kept() {
    assert_eq!(lost_files(|at_the_end, gone| !at_the_end && !gone), 0);
}

/// A log begun anew sets the files of the lost one aside: here the header of its only file is there no more, and the other
/// log and the words are gone, so nobody has the salt, and the records are sound for nobody. Its texts are where the open says, and in no
/// other file; and once that is removed they are nowhere.
#[test]
fn a_log_begun_anew_sets_the_old_one_aside() {
    let (_, store) = stores().into_iter().nth(1).unwrap();
    let mut anew = settings();
    (anew.log.statements, anew.log.facts, anew.log.begin_lost_anew) = (64 << 20, 4 << 20, true);
    anew.log.salt = Some(8);
    let mut disk = hurt(&store.disk, "log-00000001", Hurt::Header, 0, &mut seeded(1));
    disk.0.retain(|n, _| !n.starts_with("own-") && n != "index");
    assert!(open_any(&disk, true).is_err(), "the facts are lost, and it opened by itself");
    // the words of how far a log is confirmed have its salt too
    disk.0.remove("confirmed");
    assert!(left(&disk, &store.truth));
    assert!(open_any(&disk, true).is_err(), "it opened by itself");
    let before = disk.0.get("log-00000001").cloned();
    let files = SimFiles::from_disk(disk, false);
    let (s, opening) = open_as(&files, 1, anew).unwrap();
    println!("{opening:?}");
    assert!(!opening.damage.is_empty());
    let named: Vec<_> = opening.aside.iter().map(|a| a.file.clone()).collect();
    assert_eq!(named, ["log-00000001"]);
    let mut others = files.disk();
    assert_eq!(others.0.remove("log-00000001"), before);
    assert!(!left(&others, &store.truth), "a text of the lost log is in another file");
    s.remove_aside(ceg_store::log::Which::Statements).unwrap();
    assert!(!left(&files.disk(), &store.truth), "a text of the lost log is in a file");
}

/// The search for what an erasure left looks into the index's file too: a text that is put there is found.
#[test]
fn a_text_in_the_index_would_be_found() {
    let (_, store) = stores().into_iter().nth(1).unwrap();
    let (s, _, files) = open_any(&store.disk, true).unwrap();
    every_call(&s, &store.truth).unwrap();
    drop(s);
    let mut disk = files.disk();
    assert!(!left(&disk, &store.truth));
    let text = store.truth.voices.values().find_map(|v| v.1.as_deref().filter(|t| t.len() > 99)).unwrap();
    let index = Arc::make_mut(disk.0.get_mut("index").unwrap());
    let middle = index.len() / 2;
    index[middle..middle + 48].copy_from_slice(&text[..48]);
    assert!(left(&disk, &store.truth));
}

/// A large piece, and then the log of facts is lost, where it was noted. The log is begun anew by the caller's word: the
/// store does not know the piece any more, and its bytes are in their file. Removing the piece must reach them all the
/// same, or the open must, for nobody else can.
#[test]
fn a_piece_whose_note_is_lost_can_be_removed() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let (hash, bytes) = (id(5 << 40), text(&mut seeded(1), 3000));
    s.put(&[Put { statement: id(100), row: id(1), first_held: 1, bytes: b"\0\0\0\0a statement" }]).unwrap();
    s.put_piece(&hash, bytes.len() as u64, &mut &bytes[..]).unwrap();
    s.close().unwrap();
    let is_in = |disk: &Disk| -> Vec<String> {
        let there = |f: &[u8]| bytes.chunks_exact(16).any(|c| f.windows(16).any(|w| w == c));
        disk.0.iter().filter(|f| there(f.1)).map(|f| f.0.clone()).collect()
    };
    assert_eq!(is_in(&files.disk()).len(), 1);
    let mut disk = without_index(files.disk()).disk();
    disk.0.retain(|n, _| !n.starts_with("own-"));
    let files = SimFiles::from_disk(disk, false);
    let mut anew = settings();
    (anew.log.begin_lost_anew, anew.log.salt) = (true, Some(8));
    let (s, opening) = open_as(&files, 1, anew).unwrap();
    assert!(!opening.damage.is_empty());
    let (has, removed) = (s.has_piece(&hash).unwrap(), s.remove_piece(&hash).unwrap());
    println!("has it: {has}; removed: {removed}; its bytes are in {:?}", is_in(&files.disk()));
    assert!(is_in(&files.disk()).is_empty(), "the bytes of a piece are left and nobody can remove them");
}

/// A store that a newer program has written, as the number in its newest header says: it is refused, with its index and
/// without, whether or not a lost log may be begun anew, and no byte of any file has changed.
#[test]
fn a_store_of_a_newer_program_is_refused_and_left_as_it_is() {
    for (kind, store) in stores() {
        for log in ["log-0", "own-0"] {
            let name = store.disk.0.keys().rfind(|n| n.starts_with(log)).unwrap().clone();
            let mut newer = store.disk.clone();
            let file = Arc::make_mut(newer.0.get_mut(&name).unwrap());
            for header in file[..1024].chunks_exact_mut(512) {
                header[7] += 1;
                let sum = crc32fast::hash(&header[..44]);
                header[44..48].copy_from_slice(&sum.to_le_bytes());
            }
            for (gone, anew) in [(false, false), (true, false), (false, true), (true, true)] {
                let disk = if gone { without_index(newer.clone()).disk() } else { newer.clone() };
                let mut set = settings();
                (set.log.begin_lost_anew, set.log.salt) = (anew, None);
                let files = SimFiles::from_disk(disk.clone(), true);
                let opened = open_as(&files, 1, set).map(drop);
                let place = format!("{kind}, {name}, the index gone: {gone}, anew: {anew}");
                assert!(matches!(opened, Err(Error::Newer)), "{place}: {opened:?}");
                assert!(files.operations() == 0 && files.disk() == disk, "{place}: something was written");
            }
        }
    }
}

/// Segments of facts that are gone, or of which nothing can be read, are given up by a tidying. With the index kept each
/// lost fact reads "damaged", all else as before, and [`Checked::given_up`](ceg_store::store::Checked) counts them; with
/// the index gone they are missing and the open says so. Then they are written anew. So after a cut at any moment of all
/// that, and the word that something was given up is never taken back.
#[test]
fn facts_that_a_tidying_gives_up_are_never_missing_without_a_word() {
    given_up(&[(2, 1, Hurt::Gone), (3, 3, Hurt::Gone), (3, 2, Hurt::Header), (4, 1, Hurt::AllZeros)]);
}

fn given_up(cases: &[(u32, u32, Hurt)]) {
    let step = if std::env::var("FULL").is_ok() { 1 } else { 5 };
    let (whole, truth) = long_store();
    let number = |n: &String| n.strip_prefix("own-")?.parse::<u32>().ok();
    let last = whole.0.keys().filter_map(number).max().unwrap();
    let (mut rng, mut cuts, mut with_gap) = (seeded(6), 0, 0);
    for &(from, many, how) in cases {
        let case = format!("{how:?}, {many} from {from} of {last}");
        let names: Vec<&String> =
            whole.0.keys().filter(|n| number(n).is_some_and(|n| (from..from + many).contains(&n))).collect();
        let was_in = |v: &[u8]| names.iter().any(|n| whole.0[*n].windows(v.len()).any(|w| w == v));
        let lost: Vec<&(Space, Vec<u8>)> = truth.facts.iter().filter(|f| was_in(f.1)).map(|f| f.0).collect();
        // without the header each record can still be read
        let lost = if how == Hurt::Header { vec![] } else { lost };
        assert!(
            names.len() == many as usize && lost.is_empty() == (how == Hurt::Header) && lost.len() < truth.facts.len(),
            "{case}"
        );
        let disk = names.iter().fold(whole.clone(), |d, n| hurt(&d, n, how, 0, &mut rng));
        let files = SimFiles::from_disk(disk, true);
        let (s, opening) = open(&files).unwrap();
        assert!(!opening.facts_lost, "{case}: the index has them");

        // what a look must find: how many of the lost ones are not there, each for the one reason that is right
        let look = |s: &Sim, opening: &ceg_store::store::Opening, index: bool, place: &dyn Fn() -> String| -> usize {
            let mut not_there = 0;
            for (at, value) in &truth.facts {
                match s.fact(at.0, &at.1) {
                    Ok(Some(v)) if v == *value => {}
                    Err(Error::Damaged { .. }) if index && lost.contains(&at) => not_there += 1,
                    Ok(None) if !index && lost.contains(&at) => not_there += 1,
                    other => panic!("{}: fact {:?} of {} lost: {other:?}", place(), at.1, lost.len()),
                }
            }
            assert!(not_there == 0 || opening.facts_lost != index, "{}: {not_there}, {opening:?}", place());
            let listed = s.facts(1, &[], usize::MAX).unwrap().len();
            assert_eq!(listed, truth.facts.len() - if index { 0 } else { not_there }, "{}", place());
            let checked = s.check().unwrap();
            assert!(checked.given_up <= not_there, "{}: {checked:?}", place());
            // before it is given up the index has what the log misses, and the check says of what
            assert!(checked.found_nothing() || !checked.damage.is_empty(), "{}: {checked:?}", place());
            if index && checked.damage.is_empty() {
                assert_eq!(checked.given_up, not_there, "{}: {checked:?}", place());
            }
            not_there
        };
        let first = || files.disk().0.keys().filter_map(number).min().unwrap();
        for _ in 0..200 {
            if first() >= from + many {
                break;
            }
            if !s.tidy_facts(true).unwrap() {
                s.flush().unwrap();
            }
        }
        assert!(first() >= from + many, "{case}: the tidying stays before the gap at {}", first());
        assert_eq!(look(&s, &opening, true, &|| case.clone()), lost.len());
        let checked = s.check().unwrap();
        assert!(checked.found_nothing() && checked.given_up == lost.len(), "{case}: {checked:?}");
        for at in &lost {
            s.change(&[Fact { space: at.0, key: &at.1, value: Some(&truth.facts[*at]) }]).unwrap();
        }
        s.flush().unwrap();
        assert_eq!(look(&s, &opening, true, &|| case.clone()), 0);
        assert_eq!(s.check().unwrap().given_up, 0);
        s.close().unwrap();
        assert!(lost.is_empty() || files.disk().0.contains_key("facts-indexed"), "{case}: the word is taken back");

        let record = files.record();
        for after in (0..=record.len()).step_by(step) {
            let cut = record.disk(after, after as u64 % 4, &mut rng);
            let given_up = cut.0.keys().filter_map(number).min().unwrap() >= from + many;
            for index in [true, false] {
                let files =
                    SimFiles::from_disk(if index { cut.clone() } else { without_index(cut.clone()).disk() }, false);
                let place = || format!("{case}, cut after {after}, the index kept: {index}");
                // the second open knows it too
                let found = [1, 2].map(|_| {
                    let (s, opening) = open(&files).unwrap_or_else(|e| panic!("{}: {e}", place()));
                    unrecorded_is_right(&s, &files.disk(), &opening).unwrap_or_else(|e| panic!("{}: {e}", place()));
                    look(&s, &opening, index, &place)
                });
                assert_eq!(found[0], found[1], "{}", place());
                with_gap += u64::from(given_up && found[0] > 0);
            }
            cuts += 1;
        }
        println!("{case}: {} facts lost, {} operations", lost.len(), record.len());
    }
    println!("{cuts} cuts; facts were given up and not there at {with_gap} looks");
    assert!(cuts > 20 && with_gap > 20, "{cuts} cuts, {with_gap} looks");
}

/// Ten facts in as many segments, and the records of the second are zeros. Without leave to give anything up a tidying
/// must stop there, for the fact is needed; and once the index is made again the open must say that facts are lost.
#[test]
fn a_tidying_does_not_pass_over_a_segment_of_zeros() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    for key in 0..10u8 {
        s.change(&[Fact { space: 1, key: &[key], value: Some(&[key; 1500]) }]).unwrap();
    }
    s.close().unwrap();
    let mut disk = files.disk();
    Arc::make_mut(disk.0.get_mut("own-00000002").unwrap())[1024..].fill(0);
    let files = SimFiles::from_disk(disk, false);
    let (s, _) = open(&files).unwrap();
    assert!(matches!(s.fact(1, &[1]), Err(Error::Damaged { .. })));
    let tidied: Vec<_> = (0..4).map(|_| s.tidy_facts(false).map_err(|e| e.to_string())).collect();
    drop(s);
    let (s, opening) = open(&without_index(files.disk())).unwrap();
    let fact = s.fact(1, &[1]);
    println!("tidied: {tidied:?}; the index made again: {fact:?}, {opening:?}");
    assert!(!matches!(fact, Ok(None)) || opening.facts_lost, "gone without a word");
    assert!(tidied.iter().any(|t| t.is_err()), "the tidying did not stop");
}

/// The same for statements: what a tidying does with a segment whose records are zeros, and what is known afterwards.
#[test]
fn a_tidying_of_statements_does_not_pass_over_zeros_without_a_word() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let bytes = statement(&[], &[], 0, 0, &[7; 1200]);
    let row = |n| Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes };
    (1..=20).for_each(|n| _ = s.put(&[row(n)]).unwrap());
    s.close().unwrap();
    let mut disk = files.disk();
    Arc::make_mut(disk.0.get_mut("log-00000002").unwrap())[1024..].fill(0);
    let files = SimFiles::from_disk(disk, false);
    let (s, _) = open(&files).unwrap();
    let damaged = |s: &Sim| -> Vec<u64> {
        (1..=20).filter(|n| !matches!(s.statement(&id(*n)), Ok(Some(v)) if matches!(v.text, Text::Whole(_)))).collect()
    };
    let before = damaged(&s);
    assert!(!before.is_empty());
    let tidied: Vec<_> = (1..s.segments()).map(|n| s.tidy(n).map_err(|e| e.to_string())).collect();
    assert_eq!(damaged(&s), before);
    drop(s);
    let (s, opening) = open(&without_index(files.disk())).unwrap();
    println!("tidied: {tidied:?}; the index made again: {opening:?}; not there {before:?}");
    assert_eq!(damaged(&s), before);
    assert!(!opening.damage.is_empty(), "gone without a word");
    // "a segment with damage in it is left as it is"
    assert!(tidied[1].is_err(), "the tidying did not stop: {tidied:?}");
}

/// Where the records of a segment begin, and where the last one ends.
fn borders(file: &[u8]) -> Vec<usize> {
    let mut at = vec![1024];
    while let Some(&[0xCE, _, _, _, a, b, c, d]) = file.get(at[at.len() - 1]..at[at.len() - 1] + 8) {
        at.push(at[at.len() - 1] + u32::from_le_bytes([a, b, c, d]) as usize);
    }
    assert_eq!(at.last(), Some(&file.len()), "the test reads a segment wrongly");
    at
}

/// What happens after whole records became zeros, before somebody asks whether they ever were.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Then {
    /// It is opened with its index.
    Kept,
    /// The index is made again.
    Gone,
    /// With the index, every second row is erased; then the index is made again.
    Erasing,
    /// With the index, all segments are tidied, without leave to give anything up; then the index is made again.
    Tidying,
    /// The index is made again, all is tidied, with leave, and the index is made again once more.
    GoneTidying,
}

#[derive(Default)]
struct Zeros {
    disks: u64,
    /// Something that was there is not there.
    missing: u64,
    /// And the last open says nothing, but something before it did: never, for the host may have looked only at the last.
    told_before: u64,
    /// And nothing said so, ever.
    silent: u64,
    first: String,
}

/// Every run of whole records that begins at the header, or goes to the end, or is one record, in every segment but the
/// last of each log.
fn zeros_over_records(then: &[Then]) -> BTreeMap<(String, &'static str, Then), Zeros> {
    let (_, store) = stores().into_iter().next().unwrap();
    let mut counts = BTreeMap::<_, Zeros>::new();
    let tidy_all = |s: &Sim, leave: bool| {
        let mut told = false;
        for n in 1..s.segments() {
            match s.tidy(n) {
                Err(Error::Damaged { .. }) => told = true,
                other => _ = other.unwrap(),
            }
        }
        for _ in 0..12 {
            match s.tidy_facts(leave) {
                Err(Error::Damaged { .. }) => told = true,
                other => _ = other.unwrap(),
            }
        }
        told
    };
    for log in ["log-", "own-"] {
        let mut names: Vec<_> = store.disk.0.keys().filter(|n| n.starts_with(log) && !n.ends_with("first")).collect();
        let last = names.pop().unwrap();
        names.retain(|n| n.trim_end_matches("-b") != last.trim_end_matches("-b"));
        assert!(names.len() > 3, "{names:?}");
        for name in names {
            let at = borders(&store.disk.0[name]);
            let end = at.len() - 1;
            let mut runs: Vec<_> = (0..end).map(|n| ("to the end", n, end)).collect();
            runs.extend((1..end).map(|n| ("from the header", 0, n)));
            runs.extend((1..end.max(1) - 1).map(|n| ("one record", n, n + 1)));
            for ((run, from, to), then) in runs.into_iter().flat_map(|r| then.iter().map(move |t| (r, *t))) {
                let mut disk = store.disk.clone();
                Arc::make_mut(disk.0.get_mut(name).unwrap())[at[from]..at[to]].fill(0);
                let c = counts.entry((log.to_owned(), run, then)).or_default();
                c.disks += 1;
                let mut told = false;
                // by its own word: a loss in the other log says nothing of this one
                let facts = log == "own-";
                let tells = |o: &ceg_store::store::Opening| if facts { o.facts_lost } else { o.statements_lost };
                if matches!(then, Then::Gone | Then::GoneTidying) {
                    disk = without_index(disk).disk();
                }
                let (mut s, mut opening, mut files) = open_any(&disk, false).unwrap();
                if !matches!(then, Then::Kept | Then::Gone) {
                    told |= tells(&opening);
                    match then {
                        Then::Erasing => {
                            let rows: std::collections::BTreeSet<Id> =
                                store.truth.voices.values().map(|v| v.0).collect();
                            rows.iter().step_by(2).for_each(|row| _ = s.erase(row).unwrap());
                        }
                        _ => told |= tidy_all(&s, then == Then::GoneTidying),
                    }
                    s.flush().unwrap();
                    drop(s);
                    (s, opening, files) = open_any(&without_index(files.disk()).disk(), false).unwrap();
                }
                let place = format!("{run}: records {from} to {to} of {end} in {name}, {then:?}");
                unrecorded_is_right(&s, &files.disk(), &opening).unwrap_or_else(|e| panic!("{place}: {e}"));
                for ((space, key), value) in &store.truth.facts {
                    let is = s.fact(*space, key);
                    assert!(!matches!(&is, Ok(Some(v)) if v != value), "{place}: another value: {is:?}");
                    fine("a fact", is).unwrap();
                }
                let voices = &store.truth.voices;
                let missing = says_none(&s, &store.truth) || voices.keys().any(|v| s.statement(v).unwrap().is_none());
                // and only what was in the records that became zeros
                let hit = &store.disk.0[name][at[from]..at[to]];
                let was_in = |b: &[u8]| hit.windows(b.len()).any(|w| w == b);
                for v in voices.keys().filter(|v| !was_in(&v[..])) {
                    let is = s.statement(v).unwrap().map(|v| v.text);
                    assert!(!matches!(is, None | Some(Text::Damaged)), "{place}: {:?} was not in it: {is:?}", &v[..8]);
                }
                for ((space, key), value) in &store.truth.facts {
                    let is = s.fact(*space, key);
                    let right = matches!(&is, Ok(Some(v)) if v == value);
                    assert!(right || was_in(&value[value.len().saturating_sub(16)..]), "{place}: fact {key:?}: {is:?}");
                }
                if missing {
                    c.missing += 1;
                    match (tells(&opening), told) {
                        (true, _) => {}
                        (false, true) => c.told_before += 1,
                        (false, false) => {
                            c.silent += 1;
                            c.first = if c.first.is_empty() { place } else { std::mem::take(&mut c.first) };
                        }
                    }
                }
            }
        }
    }
    println!("log | zeros | then | disks | something missing | told only before | never told | first");
    for ((log, run, then), c) in &counts {
        let first = &c.first;
        println!("{log} | {run} | {then:?} | {} | {} | {} | {} | {first}", c.disks, c.missing, c.told_before, c.silent);
    }
    counts
}

#[test]
fn records_that_became_zeros_are_told_of() {
    let counts = zeros_over_records(&[Then::Kept, Then::Gone, Then::Erasing]);
    assert!(counts.values().all(|c| c.disks > 5) && counts.values().any(|c| c.missing > 5));
    // the index that is kept knows them all
    assert!(counts.iter().all(|c| c.0 .2 != Then::Kept || c.1.missing == 0));
    assert!(counts.values().all(|c| c.silent == 0 && c.told_before == 0));
}

#[test]
fn records_that_became_zeros_are_told_of_also_after_a_tidying() {
    let counts = zeros_over_records(&[Then::Tidying, Then::GoneTidying]);
    assert!(counts.values().all(|c| c.disks > 5) && counts.values().any(|c| c.missing > 5));
    assert!(counts.values().all(|c| c.silent == 0 && c.told_before == 0));
}

/// The search of an erasure in a segment that was tidied, where the index has the place from before: the word of the
/// tidying became zeros, and so did one record of the segment's new file. The open tells of it, every erasure
/// works, no text is left, and what was erased is still told of when the index is made again.
#[test]
fn an_erasure_that_searches_meets_zeros() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let mut rng = seeded(3);
    let mut truth = Truth::default();
    let mut put = |s: &Sim, n: u64| {
        let bytes = statement(&[], &[], 0, 0, &text(&mut rng, 1200));
        s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
        truth.voices.insert(id(n), (id(100 + n), Some(bytes)));
    };
    (1..=12).for_each(|n| put(&s, n));
    // so that the tidying has something to gain, and places move
    s.erase(&id(104)).unwrap();
    s.flush().unwrap();
    let index = files.disk().0["index"].clone();
    let last = |d: &Disk| d.0.keys().rfind(|n| n.starts_with("log-")).unwrap().clone();
    let (log, before) = (last(&files.disk()), files.disk());
    assert!(s.tidy(2).unwrap());
    let tidied = files.disk();
    assert!(tidied.0.contains_key("log-00000002-b") && log == last(&tidied), "{:?}", tidied.0.keys());
    (13..=16).for_each(|n| put(&s, n));
    s.flush().unwrap();
    drop(s);
    let whole = files.disk();
    let moved = borders(&whole.0["log-00000002-b"]);
    let (mut searched, mut told) = (0, 0);
    for one in 0..moved.len() - 1 {
        let mut disk = whole.clone();
        disk.0.insert("index".to_owned(), index.clone());
        // the word of the tidying
        Arc::make_mut(disk.0.get_mut(&log).unwrap())[before.0[&log].len()..tidied.0[&log].len()].fill(0);
        Arc::make_mut(disk.0.get_mut("log-00000002-b").unwrap())[moved[one]..moved[one + 1]].fill(0);
        let (s, opening, files) = open_any(&disk, false).unwrap();
        told += u64::from(!opening.damage.is_empty());
        for n in 1..=16 {
            let erased = s.erase(&id(100 + n)).unwrap_or_else(|e| panic!("record {one}, row {n}: {e}"));
            searched += erased;
        }
        assert!(!left(&files.disk(), &truth), "record {one}: a text is left");
        drop(s);
        let (s, opening, _) = open_any(&without_index(files.disk()).disk(), false).unwrap();
        let missing = (1..=16).filter(|n| s.statement(&id(*n)).unwrap().is_none()).count();
        println!("record {one}: {} damaged places told of, {missing} statements not there", opening.damage.len());
        assert!(!opening.damage.is_empty(), "record {one}: gone without a word");
    }
    assert!(searched > 0 && told == moved.len() as u64 - 1, "{searched} erased, told {told} times");
}

/// Two hurts: of an erased statement what was kept of it (its keys, names and room) is not whole in its record, as a cut
/// in the erasure can leave it, and the end of the commit before the word of that erasure has one wrong bit. The erasure's record has
/// all that was kept. The open writes it once more, so it must also show it, and not only the next one.
#[test]
fn an_erased_row_has_its_keys_at_the_first_open_and_the_second() {
    let mut wrong = vec![];
    let put = |s: &Sim, n: u64, size: usize| {
        let bytes = statement(&[1, 2], &[3], 1, 1, &vec![n as u8; size]);
        s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
    };
    let hurts = [(false, false), (true, false), (false, true), (true, true)];
    // what follows the erasure is behind it in the same segment, or in the next one, or was to be in that and is not there
    for ((size, cut, torn), (kept, other)) in [(200, false, 0), (5500, false, 0), (5500, true, 0), (5500, true, 24)]
        .into_iter()
        .flat_map(|a| hurts.map(|h| (a, h)))
    {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        (1..=3).for_each(|n| put(&s, n, 200));
        let [erased, last] = [101, 103].map(|n| s.voices(&id(n)).unwrap()[0].at);
        let (erased, end) = (erased.offset as usize, (last.offset + last.len) as usize);
        s.erase(&id(101)).unwrap();
        // what the last commit asks for is done before anything is shown
        put(&s, 4, size);
        assert_eq!(s.segments(), if size == 200 { 1 } else { 2 });
        s.close().unwrap();
        let mut disk = without_index(files.disk()).disk();
        if cut {
            // the power went when the segment had its name and nothing else
            Arc::make_mut(disk.0.get_mut("log-00000002").unwrap()).clear();
        }
        let file = Arc::make_mut(disk.0.get_mut("log-00000001").unwrap());
        // and the end of the erasure's commit may not be there whole
        file.truncate(file.len() - torn);
        let head = u32::from_le_bytes(file[erased + 8..erased + 12].try_into().unwrap()) as usize;
        file[erased + head + 2] ^= u8::from(kept);
        file[end + 5] ^= u8::from(other);
        let under = [1, 2, 3].map(|_| {
            let files = SimFiles::from_disk(disk.clone(), false);
            let (s, _) = open(&files).unwrap();
            let under: Vec<_> = s.under(&key(3), 99).unwrap().iter().map(|h| h.number).collect();
            drop(s);
            disk = without_index(files.disk()).disk();
            under
        });
        println!(
            "then {size} bytes, not there: {cut}, and {torn} before it; what was kept is hurt: {kept}, an end is hurt: {other}: {under:?}"
        );
        if under[0] != under[1] || under[1] != under[2] {
            wrong.push((size, cut, torn, kept, other));
        }
    }
    assert!(wrong.is_empty(), "one open shows its keys and another does not: {wrong:?}");
}

/// One wrong bit in each record, and the sector it begins in as zeros and as noise, of a store that has seen erasures, tidyings and changed facts: in its head, its mark and
/// its body. Whatever is not in that record reads as before, with the index kept and gone, at the first open and the
/// second. But for the last commit of each log, which may be cut off.
#[test]
fn a_hurt_takes_nothing_but_what_it_is_in() {
    let (mut hurts, mut kinds, mut wrong) = (0, BTreeMap::<u8, u64>::new(), BTreeMap::<String, (u64, String)>::new());
    let (mut unknown, mut still_gone) = (0u64, 0u64);
    // The fault of an old erasure done again needs places that meet, which about one workload in thirty has, and another one after
    // each change of what the log writes (`Z4` in proof_breakages.py). So after the first two there are many, with that hurt alone:
    // a wrong bit in the head of a commit's end, and the index gone.
    let (many, aimed) = (env("SEEDS", 2), env("AIMED", 60));
    for seed in 0..many + aimed {
        let all_hurts = seed < many;
        let (files, mut rng) = (SimFiles::new(), seeded(seed));
        let (s, _) = open(&files).unwrap();
        let (mut truth, mut deleted) = (Truth::default(), std::collections::BTreeSet::<Vec<u8>>::new());
        for n in 0..60u64 {
            // Few lengths, so that in a tidied file the old place of an erased row often ends where a record begins. Then
            // nothing but that old place says that it is not to be written over any more. 112 bytes are what is kept of one.
            let size = 106 + 48 * rng.below(if seed % 2 == 0 { 6 } else { 14 });
            let bytes = statement(&[1], &[2], 1, 1, &text(&mut rng, size));
            s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
            truth.voices.insert(id(n), (id(100 + n), Some(bytes)));
            if n % 3 == 1 {
                let gone = rng.below(n);
                s.erase(&id(100 + gone)).unwrap();
                truth.voices.get_mut(&id(gone)).unwrap().1 = None;
            }
            if n % 5 == 4 && s.segments() > 1 {
                s.tidy(1 + rng.below(u64::from(s.segments()) - 1) as u32).unwrap();
            }
            let (key, value) = (vec![rng.below(12) as u8], text(&mut rng, 300));
            s.change(&[Fact { space: 1, key: &key, value: Some(&value) }]).unwrap();
            deleted.remove(&key);
            truth.facts.insert((1, key), value);
            // the word that it is gone is all that says so, once the index is made again
            if n % 4 == 3 {
                let key = truth.facts.keys().nth(rng.below(truth.facts.len() as u64) as usize).unwrap().1.clone();
                s.change(&[Fact { space: 1, key: &key, value: None }]).unwrap();
                truth.facts.remove(&(1, key.clone()));
                deleted.insert(key);
            }
        }
        s.flush().unwrap();
        // where each thing is, by its file and the place in it
        let whole = files.disk();
        let log = |at: ceg_store::types::At| {
            let name = format!("log-{:08}", at.segment);
            if whole.0.contains_key(&name) {
                name
            } else {
                name + "-b"
            }
        };
        let voices: BTreeMap<Id, (String, usize)> =
            s.feed(0, usize::MAX).unwrap().iter().map(|h| (h.statement, (log(h.at), h.at.offset as usize))).collect();
        drop(s);
        let last = |prefix: &str| whole.0.keys().rfind(|n| n.starts_with(prefix)).unwrap().clone();
        for (name, content) in whole.0.iter().filter(|f| f.0.starts_with("log-0") || f.0.starts_with("own-0")) {
            let all = borders(content);
            // each word in an own segment that a fact is deleted, and of which key
            let deletions: Vec<(usize, usize, Vec<u8>)> = match name.starts_with("own-0") {
                true => raw_records(name, content).into_iter().filter(|r| r.kind == 3).collect::<Vec<_>>(),
                false => vec![],
            }
            .into_iter()
            .map(|r| (r.from, r.to, r.fields[16..16 + usize::from(r.fields[2])].to_vec()))
            .collect();
            // the last commit, of a statement or a fact and its end, may be taken for one that was never confirmed
            let ends = if [last("log-"), last("own-0")].contains(name) { all.len() - 3 } else { all.len() - 1 };
            for r in 0..ends {
                let (from, to) = (all[r], all[r + 1]);
                let head = u32::from_le_bytes(content[from + 8..from + 12].try_into().unwrap()) as usize;
                let sector = from / 512 * 512;
                for (part, at) in [
                    ("head", from + 9),
                    ("mark", from + 25),
                    ("fields", from + 41),
                    ("body", from + head),
                    ("zeros", sector),
                    ("noise", sector),
                ] {
                    let bit = !matches!(part, "zeros" | "noise");
                    // what is hurt, and not in the last commit
                    let hit = if bit { from..to } else { sector..sector + 512 };
                    if bit && at >= to || !bit && hit.end > all[ends] {
                        continue;
                    }
                    if !all_hurts && !(part == "head" && content[from + 1] == 7 && name.starts_with("log-0")) {
                        continue;
                    }
                    hurts += 1;
                    let kind = content[from + 1];
                    *kinds.entry(kind).or_default() += 1;
                    let mut disk = whole.clone();
                    disk = match part {
                        "zeros" => hurt(&disk, name, Hurt::Zeros, at, &mut rng),
                        "noise" => hurt(&disk, name, Hurt::Noise, at, &mut rng),
                        _ => {
                            Arc::make_mut(disk.0.get_mut(name).unwrap())[at] ^= 1;
                            disk
                        }
                    };
                    for index in ["kept", "gone"] {
                        if !all_hurts && index == "kept" {
                            continue;
                        }
                        let mut disk = if index == "kept" { disk.clone() } else { without_index(disk.clone()).disk() };
                        for time in 1..=2 {
                            let (s, _, files) = open_any(&disk, false).unwrap();
                            let mut say = |what: &str| {
                                let what = format!("{part} of a record of kind {kind}, index {index}: {what}");
                                let place = format!("seed {seed}, {name} at {from}, open {time}");
                                wrong.entry(what).or_insert((0, place)).0 += 1;
                            };
                            for (v, (_, bytes)) in &truth.voices {
                                let (file, at) = &voices[v];
                                let long = |at: usize| {
                                    u32::from_le_bytes(content[at + 4..at + 8].try_into().unwrap()) as usize
                                };
                                let is_hurt = file == name && *at < hit.end && at + long(*at) > hit.start;
                                match (s.statement(v).unwrap().map(|v| v.text), bytes) {
                                    (Some(Text::Whole(b)), Some(t)) if b == *t => {}
                                    (Some(Text::Erased), None) => {}
                                    // it may be the one that was hurt, or have no name any more
                                    _ if is_hurt => {}
                                    (None, _) => say("another statement is not there"),
                                    (Some(Text::Damaged), _) => say("another statement is damaged"),
                                    (Some(Text::Erased), _) => say("another statement is erased"),
                                    (Some(Text::Whole(_)), _) => say("another statement has another text, or is back"),
                                }
                            }
                            // the hurt took the word that this very fact was deleted, and no index knows it: it may have been a value
                            let no_word = |key: &[u8]| {
                                let is_it =
                                    |r: &&(usize, usize, Vec<u8>)| r.2 == key && r.0 < hit.end && r.1 > hit.start;
                                index == "gone" && deletions.iter().any(|r| is_it(&r))
                            };
                            for key in &deleted {
                                match s.fact(1, key) {
                                    Ok(None) => still_gone += u64::from(no_word(key)),
                                    Err(Error::Damaged { .. }) if no_word(key) => unknown += 1,
                                    Ok(Some(_)) => say("a fact that was deleted is back"),
                                    Err(_) => say("a fact that was deleted is damaged"),
                                }
                            }
                            for ((space, key), value) in &truth.facts {
                                let is = s.fact(*space, key);
                                // a sector can take the head of a record and not its value
                                let there = content.windows(value.len()).position(|w| w == value);
                                let in_it = there
                                    .is_some_and(|p| p.saturating_sub(100) < hit.end && p + value.len() > hit.start);
                                match is {
                                    Ok(Some(v)) if v == *value => {}
                                    Ok(Some(_)) => say("a fact has another value"),
                                    _ if in_it => {}
                                    Ok(None) => say("another fact is not there"),
                                    Err(_) => say("another fact is damaged"),
                                }
                            }
                            drop(s);
                            disk = files.disk();
                            if index == "gone" {
                                disk = without_index(disk).disk();
                            }
                        }
                    }
                }
            }
        }
    }
    println!("{hurts} hurts, by kind of record {kinds:?}");
    println!("  the word that a fact is deleted was hit: {unknown} times it reads damaged then, {still_gone} times not there");
    wrong.iter().for_each(|(what, (n, first))| println!("{n} times: {what}; first: {first}"));
    // statement, fact, its deletion, erasure, the word of a tidying, end
    assert!([1, 2, 3, 4, 6, 7].iter().all(|k| kinds.contains_key(k)), "{kinds:?}");
    assert!(wrong.is_empty());
}

/// One record of a segment became zeros, and rows beside it are erased, so that a tidying has something to gain. The
/// index is made again, the segment is tidied, twice, and the power goes at any moment of all that. Whatever is not there
/// is told of by every open that makes the index again; and nothing else is missing.
#[test]
fn a_cut_in_a_tidying_beside_zeros_hides_nothing() {
    let step = if std::env::var("FULL").is_ok() { 1 } else { 2 };
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let mut rng = seeded(9);
    let mut truth = BTreeMap::new();
    for n in 1..=20 {
        let bytes = statement(&[1], &[2], 1, 1, &text(&mut rng, 600));
        s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
        truth.insert(id(n), Text::Whole(bytes));
    }
    let second: Vec<_> = s.feed(0, 99).unwrap().into_iter().filter(|h| h.at.segment == 2).collect();
    assert!(second.len() > 3);
    for h in [&second[0], &second[2]] {
        s.erase(&h.row).unwrap();
        truth.insert(h.statement, Text::Erased);
    }
    s.close().unwrap();
    // it is erased on the way, so it is not looked for
    truth.remove(&second[3].statement);
    let (lost, at) = (second[1].statement, second[1].at);
    let mut disk = without_index(files.disk()).disk();
    let place = at.offset as usize..(at.offset + at.len) as usize;
    Arc::make_mut(disk.0.get_mut("log-00000002").unwrap())[place].fill(0);
    let look = |disk: Disk, place: &str| -> bool {
        let (s, opening, _) = open_any(&disk, false).unwrap_or_else(|e| panic!("{place}: {e}"));
        let mut there = true;
        for (v, text) in &truth {
            match s.statement(v).unwrap().map(|v| v.text) {
                Some(t) if t == *text => {}
                None | Some(Text::Damaged) if *v == lost => there = false,
                other => panic!("{place}: {:?} is {other:?}", &v[..8]),
            }
        }
        assert!(there || !opening.damage.is_empty() || disk.0.contains_key("index"), "{place}: gone without a word");
        there
    };
    let files = SimFiles::from_disk(disk, true);
    let (s, opening) = open(&files).unwrap();
    assert!(!opening.damage.is_empty());
    let begun = files.operations();
    let first = s.tidy(2);
    s.erase(&second[3].row).unwrap();
    let again = s.tidy(2);
    drop(s);
    println!("tidied: {first:?}, and once more {again:?}");
    assert!(files.disk().0.contains_key("log-00000002") || first.is_ok(), "{first:?}");
    let record = files.record();
    let (mut cuts, mut torn) = (0, 0);
    for after in (0..=record.len()).step_by(step) {
        for variant in 0..4 {
            let cut = record.disk(after, variant, &mut rng);
            cuts += 1;
            torn += u64::from(cut != record.disk(after, 1, &mut Rng(0)));
            assert!(!look(without_index(cut.clone()).disk(), &format!("cut after {after}, {variant}, the index gone")));
            assert!(!look(cut, &format!("cut after {after}, {variant}")));
        }
    }
    println!("{cuts} cuts in {} operations, {begun} of them in the first open; {torn} lost something", record.len());
    assert!(torn > 100);
}

/// Every hurt there is, with leave to begin a lost log anew, as a node may give it: the store opens, whatever is gone, and
/// tells of what is not there. Files gone alone, both logs, and all of the files too.
#[test]
fn with_leave_to_begin_anew_every_hurt_store_opens_and_says_what_it_lost() {
    let (mut disks, mut only_so, mut silent, mut rng) = (0, BTreeMap::<String, u64>::new(), vec![], seeded(2));
    for (kind, store) in stores() {
        let small = kind != "many segments";
        let mut set = settings();
        if small {
            (set.log.statements, set.log.facts) = (64 << 20, 4 << 20);
        }
        let mut anew = set;
        (anew.log.begin_lost_anew, anew.log.salt) = (true, Some(8));
        let names: Vec<&String> = store.disk.0.keys().filter(|n| *n != "index").collect();
        let of = |log: &str| names.iter().copied().filter(|n| n.contains(log)).collect::<Vec<_>>();
        let mut cases: Vec<Vec<&String>> = names.iter().map(|n| vec![*n]).collect();
        cases.extend([of("log"), of("own"), of("new"), of("0000"), names.clone()]);
        for (files, how) in cases.iter().flat_map(|c| [Hurt::Header, Hurt::AllZeros, Hurt::Gone].map(|h| (c, h))) {
            let kept = files.iter().fold(store.disk.clone(), |d, n| hurt(&d, n, how, 0, &mut rng));
            for (index, disk) in [("kept", kept.clone()), ("gone", without_index(kept).disk())] {
                // an empty folder is a new store, for nothing says that it was another
                if disk.0.is_empty() {
                    continue;
                }
                disks += 1;
                let place = format!("{kind}, {how:?} in {files:?}, index {index}");
                if let Err(e) = open_as(&SimFiles::from_disk(disk.clone(), false), 1, set) {
                    let mut e = e.to_string();
                    e.truncate(e.find("-0").unwrap_or(e.len()));
                    *only_so.entry(e).or_default() += 1;
                }
                let files = SimFiles::from_disk(disk, false);
                let (s, opening) = open_as(&files, 1, anew).unwrap_or_else(|e| panic!("{place}: {e}"));
                let rows = store.truth.voices.keys().any(|v| s.statement(v).unwrap().is_none());
                if says_none(&s, &store.truth) && !opening.facts_lost || rows && !opening.statements_lost {
                    silent.push(format!("{place}: {opening:?}").chars().take(260).collect::<String>());
                }
                every_call(&s, &Truth::default()).unwrap_or_else(|e| panic!("{place}: {e}"));
            }
        }
    }
    println!("{disks} disks; not opened without leave: {only_so:?}; something gone without a word: {}", silent.len());
    silent.iter().for_each(|s| println!("  {s}"));
    assert!(!only_so.is_empty() && silent.is_empty());
}

/// A fact is deleted, or replaced, and the record that says so is lost with the index: nobody knows of the change any more.
/// The old value must not come back. Before the change the power went at any moment of a history of puts, changes and
/// tidyings, so that an old record may have been left somewhere that nobody overwrote; the change itself is confirmed.
#[test]
fn an_older_value_does_not_come_back_when_the_word_of_its_end_is_lost() {
    let variants = if std::env::var("FULL").is_ok() { 12 } else { 3 };
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let (mut rng, mut old) = (seeded(4), vec![]);
    for n in 0..24u8 {
        // an empty value too, and one of zeros, which look like what was overwritten
        let value = match n % 8 {
            6 => vec![],
            7 => vec![0; 40],
            _ => text(&mut rng, 500),
        };
        s.change(&[Fact { space: 1, key: &[n % 9], value: Some(&value) }]).unwrap();
        old.push(value);
        if n % 6 == 5 {
            // whether it may is asked elsewhere; here an old record that is left is to be found by what comes back
            _ = s.tidy_facts(false);
        }
        if n % 10 == 9 {
            s.change(&[Fact { space: 1, key: &[n % 9], value: None }]).unwrap();
        }
    }
    drop(s);
    let record = files.record();
    // over every record of these kinds that was not there before
    let lose = |disk: &mut Disk, before: &Disk, how: Hurt| {
        let mut lost = 0;
        for (name, file) in disk.0.iter_mut().filter(|f| f.0.starts_with("own-0") && f.1.len() > 1024) {
            let known = before.0.get(name).map_or(1024, |f| f.len());
            let at = borders(file);
            for r in at.windows(2).filter(|r| r[0] >= known) {
                if matches!(file[r[0] + 1], 2 | 3) {
                    lost += 1;
                    match how {
                        Hurt::Bit => Arc::make_mut(file)[r[0] + 9] ^= 1,
                        _ => Arc::make_mut(file)[r[0]..r[1]].fill(0),
                    }
                }
            }
        }
        lost
    };
    let (mut disks, mut lost, mut back) = (0, 0, BTreeMap::<String, (u64, String)>::new());
    for after in 0..=record.len() {
        for variant in 0..variants {
            let cut = record.disk(after, variant, &mut rng);
            for (delete, tidy) in [(true, false), (false, false), (true, true)] {
                let files = SimFiles::from_disk(cut.clone(), false);
                let (s, _) = open(&files).unwrap();
                let keys = s.facts(1, &[], 99).unwrap();
                let before = files.disk();
                let new = (!delete).then_some(&b"a value that is new"[..]);
                for key in &keys {
                    s.change(&[Fact { space: 1, key, value: new }]).unwrap();
                }
                if tidy {
                    _ = s.tidy_facts(false);
                }
                // so that the last commit, which may be cut off, is another
                s.change(&[Fact { space: 2, key: b"the last", value: Some(b"one") }]).unwrap();
                drop(s);
                for how in [Hurt::Bit, Hurt::Zeros] {
                    let mut disk = without_index(files.disk()).disk();
                    lost += lose(&mut disk, &before, how);
                    disks += 1;
                    let (s, _, _) = open_any(&disk, false).unwrap();
                    for key in &keys {
                        if let Ok(Some(v)) = s.fact(1, key) {
                            if Some(&v[..]) != new {
                                let what = format!("deleted {delete}, tidied {tidy}, {how:?}, {} bytes", v.len());
                                let place =
                                    format!("key {key:?} after {after}, {variant}; a real one: {}", old.contains(&v));
                                back.entry(what).or_insert((0, place)).0 += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    println!("{disks} disks, {lost} records lost; old values that are back: {back:?}");
    assert!(lost > 1000 && back.is_empty());
}

/// Where syncs are not kept a cut can leave of an overwritten record: a mark that is half the old one and half the new, and the old
/// text as it was; and of what was written after it nothing. The mark says all the same that something was done to it: the old
/// text is not served, as a value nor as a statement. Every way to tear the mark is made, none waited for.
#[test]
fn a_text_whose_mark_is_torn_is_not_served() {
    let mut set = settings();
    (set.log.statements, set.log.facts) = (1 << 20, 1 << 20);
    let (mut torn, mut served) = (0, vec![]);
    for what in
        ["a fact that is replaced", "a fact that is deleted", "a row that is erased", "a statement that is erased"]
    {
        let files = SimFiles::new();
        let (s, _) = open_as(&files, 1, set).unwrap();
        let (old, mut rng) = (b"the old text, which is long enough to be seen in a file".to_vec(), seeded(1));
        let bytes = statement(&[1], &[2], 1, 1, &old);
        for n in 0..4u64 {
            let b = if n == 2 { bytes.clone() } else { statement(&[1], &[2], 1, 1, &text(&mut rng, 80)) };
            s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &b }]).unwrap();
            let value = if n == 2 { old.clone() } else { text(&mut rng, 80) };
            s.change(&[Fact { space: 1, key: &[n as u8], value: Some(&value) }]).unwrap();
        }
        let before = files.disk();
        match what {
            "a fact that is replaced" => s.change(&[Fact { space: 1, key: &[2], value: Some(b"new") }]).unwrap(),
            "a fact that is deleted" => s.change(&[Fact { space: 1, key: &[2], value: None }]).unwrap(),
            "a row that is erased" => _ = s.erase(&id(102)).unwrap(),
            _ => _ = s.erase_voice(&id(2)).unwrap(),
        }
        drop(s);
        let after = files.disk();
        let name = if what.starts_with("a fact") { "own-00000001" } else { "log-00000001" };
        let (was, is) = (&before.0[name], &after.0[name]);
        let r =
            raw_records(name, was).into_iter().find(|r| r.body.as_ref().is_some_and(|b| b.ends_with(&old))).unwrap();
        let mark = r.from + 24..r.from + 40;
        assert!(was[mark.clone()] != is[mark.clone()], "{what}: it was marked");
        for k in 0..=16 {
            for new_first in [true, false] {
                // the file as it was before, but for the mark
                let mut b = was.to_vec();
                let part = if new_first { mark.start..mark.start + k } else { mark.start + k..mark.end };
                b[part.clone()].copy_from_slice(&is[part]);
                if b[mark.clone()] == was[mark.clone()] {
                    // nothing of the new mark has arrived: then nobody can know
                    continue;
                }
                torn += 1;
                let mut disk = before.clone();
                disk.0.insert(name.to_owned(), Arc::new(b));
                let (s, _) = open_as(&without_index(disk), 1, set).unwrap();
                let shown = match what.starts_with("a fact") {
                    true => matches!(s.fact(1, &[2]), Ok(Some(v)) if v == old),
                    false => s.statement(&id(2)).unwrap().is_some_and(|v| v.text == Text::Whole(bytes.clone())),
                };
                if shown {
                    served.push(format!("{what}, {k} bytes, the new ones first: {new_first}"));
                }
            }
        }
    }
    println!("{torn} torn marks; the old text is served: {} {:?}", served.len(), served.first());
    assert!(torn > 100 && served.is_empty());
}
