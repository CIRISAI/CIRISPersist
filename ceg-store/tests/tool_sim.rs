//! The tool on what a power cut or a wrong bit leaves of a store with everything in it. The store itself says
//! what is right.
#![cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod store_common;
mod tool_common;
use ceg_store::{
    files::{Durability, Files},
    index::{Index, RedbIndex},
    log::Change,
    sim::{Disk, Rng, SimFile, SimFiles},
    store::{Store, Text},
    types::{Id, Put},
    Result,
};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
};
use store_common::{env, id, open_as, seeded, settings, ByBytes, Run, Sim, KINDS};
use tool_common::*;

/// All cores, for each number below `n`.
fn each(n: usize, f: impl Fn(usize) + Sync) {
    let next = AtomicUsize::new(0);
    thread::scope(|s| {
        for _ in 0..thread::available_parallelism().map_or(2, |n| n.get()) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    break;
                }
                f(i);
            });
        }
    });
}

fn folder(disk: &Disk) -> Folder {
    let folder = Folder::new();
    disk.0.iter().for_each(|(name, bytes)| folder.write(name, bytes));
    folder
}

/// A store in which every kind of step was done.
fn worked(files: &SimFiles, seed: u64) {
    let mut run = Run::new(files, seed, settings(), None).unwrap();
    (0..2 * KINDS.len()).for_each(|_| run.step().unwrap());
}

/// What the store itself serves of a disk.
fn served(disk: &Disk) -> Vec<Line> {
    let (store, opening) = open_as(&SimFiles::from_disk(disk.clone(), false), 1, settings()).unwrap();
    assert!(opening.damage.is_empty());
    lines(&store)
}

fn lines(store: &Sim) -> Vec<Line> {
    let all = store.feed(0, usize::MAX).unwrap().into_iter().map(|held| Line {
        number: held.number,
        row: held.row.to_vec(),
        statement: held.statement.to_vec(),
        first_held: held.first_held,
        state: match store.read(&held).unwrap().text {
            Text::Whole(b) => State::Held(b),
            Text::Erased => State::Erased,
            Text::Damaged => State::Damaged,
        },
    });
    all.collect()
}

/// Whatever a power cut leaves is no damage, and the tool exports what the store would serve. `TOOL_CUTS`: how
/// many disks.
#[test]
fn a_power_cut_is_no_damage() {
    let files = SimFiles::new();
    worked(&files, 11);
    let record = files.record();
    let n = env("TOOL_CUTS", 400) as usize;
    // a disk that a cut left was opened, more was done, and the power went again
    let again: Vec<_> = (1..5)
        .map(|part| {
            let disk = record.disk(record.len() * part / 5, part as u64, &mut seeded(part as u64));
            let files = SimFiles::from_disk(disk, true);
            let (store, _) = open_as(&files, 1, settings()).unwrap();
            for i in 0..24u8 {
                store.change(&[Change { space: 9, key: &[i % 5], value: Some(&[i; 80]) }]).unwrap();
                let (statement, bytes) = (id(1 << 50 | u64::from(i)), [i; 300]);
                store.put(&[Put { statement, row: id(u64::from(i) % 7), first_held: 1, bytes: &bytes }]).unwrap();
                match i % 6 {
                    1 => _ = store.erase(&id(u64::from(i) % 7)).unwrap(),
                    3 => _ = store.put_piece(&id(3 << 50 | u64::from(i)), 9, &mut &[i; 9][..]).unwrap(),
                    5 => _ = store.remove_piece(&id(3 << 50 | u64::from(i - 2))).unwrap(),
                    _ => {}
                }
            }
            store.close().unwrap();
            files.record()
        })
        .collect();
    let [recovery, none, erased, no_index, with_text] = [(); 5].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let record = if i % 3 == 2 { &again[i / 3 % again.len()] } else { &record };
        // spread over the whole of the work
        let after = 1 + i * record.len() / n;
        let disk = record.disk(after, i as u64 * 7 + 1, &mut seeded(i as u64));
        let folder = folder(&disk);
        let check = folder.run("check", &[]);
        // the power went in the first open of all: nothing was written yet but an index, and there is nothing in that
        let is_there = |(name, b): (&String, &std::sync::Arc<Vec<u8>>)| name != "index" && !b.is_empty();
        if !disk.0.iter().any(is_there) {
            assert_eq!(check.code, 2, "{check:?}");
            assert!(served(&disk).is_empty());
            none.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // a power cut in the first syncs of an index leaves one that does not open, and looks like damage
        let begun = check.out.contains("power went when it was begun\nNOT SOUND: 1 faults");
        no_index.fetch_add(usize::from(begun), Ordering::Relaxed);
        if begun {
            // it is so: there is nothing in it, and it takes no commit for its own
            let index = RedbIndex::open(SimFiles::from_disk(disk.clone(), false)).unwrap();
            assert_eq!(index.covers(), Default::default(), "after {after}: an index with something in it");
        }
        assert_eq!(check.code, i32::from(begun), "after {after}: {}{}", check.out, check.err);
        assert!(begun || check.out.ends_with("what was checked is sound\n"));
        // nor is it without the index, which else knows what was confirmed
        let mut without = disk.clone();
        without.0.remove("index");
        let check = self::folder(&without).run("check", &[]);
        assert!(check.code == 0 && check.out.ends_with("what was checked is sound\n"), "after {after}: {check:?}");
        let export = folder.run_only("export", &[]);
        assert_eq!(export.code, 0, "after {after}: {}", export.err);
        let served = served(&disk);
        assert!(read_export(&export.out).unwrap().lines == served, "after {after}");
        let has_text = served.iter().any(|l| matches!(l.state, State::Held(_)));
        with_text.fetch_add(usize::from(has_text), Ordering::Relaxed);
        let list = folder.run("list", &["--limit", "1000"]);
        assert_eq!(list.code, 0);
        recovery.fetch_add(usize::from(list.out.contains("needs recovery")), Ordering::Relaxed);
        erased.fetch_add(usize::from(list.out.contains("its text is still in the file")), Ordering::Relaxed);
    });
    println!("{n} disks: {recovery:?} need recovery, {erased:?} have a text that is still to go, {none:?} no store");
    println!("{no_index:?} have an index that was just begun, {with_text:?} have a statement with its text");
    assert!((n / 100..n / 10).contains(&no_index.into_inner()));
    assert!(recovery.into_inner() > n / 8 && erased.into_inner() > n / 200 && none.into_inner() > 0);
    assert!(with_text.into_inner() > n / 2);
}

/// Whether a byte of a file says something, by the format as the head of `src/log/mod.rs` has it: it is in one of the copies of a header or
/// a note, in the head of a record, or in its body as far as it is there. All of any other file does.
fn says_something(name: &str, file: &[u8], at: usize) -> bool {
    let is_log = name.starts_with("log-0") || name.starts_with("own-0");
    match name {
        "confirmed" => return at % 512 < 32,
        "newest-log" | "newest-own" | "log-first" | "own-first" | "tidying" => return at % 512 < file.len() % 512,
        _ if !is_log => return true,
        _ if at < 1024 => return at % 512 < 48,
        _ => {}
    }
    let mut record = 1024;
    loop {
        assert_eq!(file[record], 0xCE, "{name}: no record at {record}");
        let (len, head, body) = (number(file, record + 4), number(file, record + 8), number(file, record + 12));
        if at < record + len {
            // overwritten: the mark says how much of it is kept
            let is_there = if number(file, record + 24) == 1 { number(file, record + 28) } else { body };
            return at < record + head + is_there;
        }
        record += len;
    }
}

/// What `check` blames without a reason: a file that none of these begins with. A file of bytes also if the log of facts lost its record. The index is blamed with reason where it has something that
/// the log lost, and nothing else is said of it: then a file of that log is among these.
fn not_guilty<'a>(check: &'a Said, named: &[String]) -> Vec<&'a str> {
    let is_named = |name: &str| named.iter().any(|n| n.split([' ', ':']).next() == Some(name));
    let is_right = |line: &&str| match line.strip_prefix("index: ") {
        // the record that names a file of bytes is a fact
        None if line.starts_with("bytes/") && line.contains(": no record names it, ") => {
            named.iter().any(|n| n.starts_with("own-"))
        }
        None => is_named(line.split([' ', ':']).next().unwrap()),
        Some(what) => {
            let log = if what.starts_with("own facts: ") { "own-" } else { "log-" };
            let lost = ["is not in the log: it was lost there, or the index is wrong", "and the log does not say so"];
            lost.iter().any(|l| what.ends_with(l)) && named.iter().any(|n| n.starts_with(log))
        }
    };
    check.out.lines().filter_map(|l| l.strip_prefix("DAMAGED ")).filter(|l| !is_right(l)).collect()
}

/// One wrong bit anywhere: either check says so, or it changes nothing that anybody reads. And there is no panic.
/// One file is an exception, by its name and counted: what is in `reserve` says nothing, so `check` has to say what it says of the whole store.
#[test]
fn a_wrong_bit_is_found() {
    let files = SimFiles::new();
    worked(&files, 12);
    let disk = files.disk();
    let right = folder(&disk).run("export", &[]).out;
    let sound = folder(&disk).run("check", &[]);
    assert_eq!(sound.code, 0);
    let names: Vec<_> = disk.0.iter().filter(|(n, b)| *n != "index" && !b.is_empty()).map(|(n, _)| n).collect();
    let (n, found, excepted) = (env("TOOL_FLIPS", 500) as usize, AtomicUsize::new(0), AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = seeded(i as u64 * 31 + 5);
        let name = names[i % names.len()];
        let mut disk = disk.clone();
        let bytes = std::sync::Arc::make_mut(disk.0.get_mut(name).unwrap());
        let at = rng.below(bytes.len() as u64) as usize;
        bytes[at] ^= 1 << rng.below(8);
        let folder = folder(&disk);
        let check = folder.run("check", &[]);
        if check.code == 1 {
            assert!(check.out.contains("DAMAGED") || check.err.contains("damaged"), "{check:?}");
            found.fetch_add(1, Ordering::Relaxed);
        } else {
            assert_eq!(check.code, 0, "{name} at {at}: {check:?}");
            assert!(folder.run("export", &[]).out == right, "{name} at {at} is wrong, and check does not say it");
            // zeros between records and behind them, and what was overwritten
            let is_live = says_something(name, &files.disk().0[name], at);
            // a power cut may leave one of the two copies, so that is a note
            let noted = check.out.contains(&format!("{name} has not two sound copies"))
                || name == "confirmed" && check.out.contains("note: confirmed has 1 torn words of the log of ");
            if is_live && !noted {
                assert!(name == "reserve", "{name} at {at}: check does not see it");
            }
        }
        if name == "reserve" {
            assert_eq!((check.code, &check.out), (0, &sound.out), "reserve at {at}");
            excepted.fetch_add(1, Ordering::Relaxed);
        }
    });
    let excepted = excepted.into_inner();
    // each file has its turn, so this is what one file has, and no second one is under the exception
    assert!(excepted > 0 && [n / names.len(), n.div_ceil(names.len())].contains(&excepted), "{excepted} exceptions");
    println!("{n} wrong bits, {found:?} found by check, {excepted} in the reserve");
    assert!(found.into_inner() > (n - excepted) / 2);
}

/// Has the file something in it that is the log's? What is in `reserve` says nothing: that nobody takes it for a fault, whatever
/// it is, is in `tests/tool_commands.rs`.
fn can_be_hurt(name: &str, bytes: &[u8]) -> bool {
    !["index", "reserve"].contains(&name) && !bytes.is_empty()
}

/// Hurt a file that is not the index: gone, cut, a sector, its first 4 KB or all of it zeros, or one bit.
fn hurt(disk: &mut Disk, rng: &mut Rng) -> String {
    // half the time a segment of a log, or a store with many pieces would have few hurts that count
    let a_segment = rng.below(2) == 0;
    let is_one = |n: &str| n.starts_with("log-0") || n.starts_with("own-0");
    let there = disk.0.iter().filter(|(n, b)| can_be_hurt(n, b));
    let mut names: Vec<_> = there.map(|(n, _)| n.clone()).collect();
    if a_segment && names.iter().any(|n| is_one(n)) {
        names.retain(|n| is_one(n));
    }
    let name = names[rng.below(names.len() as u64) as usize].clone();
    let b = std::sync::Arc::make_mut(disk.0.get_mut(&name).unwrap());
    let at = rng.below(b.len() as u64) as usize;
    let len = b.len();
    let what = ["gone", "cut", "a sector", "4 KB", "zeros", "a bit"][rng.below(6) as usize];
    match what {
        "cut" => b.truncate(at),
        "a sector" => b[at / 512 * 512..len.min(at / 512 * 512 + 512)].fill(0),
        "4 KB" => b[..len.min(4096)].fill(0),
        "zeros" => b.fill(0),
        "a bit" => b[at] ^= 1 << rng.below(8),
        _ => _ = disk.0.remove(&name),
    }
    format!("{name} at {at}: {what}")
}

/// Disks with one, two or three hurts, with the index and without. Told to go on without what is lost, the store
/// opens: the tool then exports what the store serves, tells of damage where the store does, and says that a log is lost
/// where the store refuses to open without that word.
#[test]
fn a_hurt_store_is_shown_as_the_store_shows_it() {
    let mut one_file = settings();
    (one_file.log.statements, one_file.log.facts) = (1 << 20, 1 << 20);
    // a small node has one file for each log, so that one hurt can be the whole log's
    let stores = [(settings(), false), (one_file, false), (settings(), true)].map(|(settings, was_damaged)| {
        let files = SimFiles::new();
        let mut run = Run::new(&files, 14, settings, None).unwrap();
        (0..2 * KINDS.len()).for_each(|_| run.step().unwrap());
        drop(run);
        let mut disk = files.disk();
        if was_damaged {
            // a store wrote over what it could not read, and said so by the record of kind 8
            disk.0.remove("index");
            damage_first_records(disk.0.iter_mut().map(|(n, b)| (n, std::sync::Arc::make_mut(b))), 3);
            let files = SimFiles::from_disk(disk, false);
            open_as(&files, 1, settings).unwrap().0.close().unwrap();
            disk = files.disk();
            assert!(written_over(disk.0.iter().map(|(n, b)| (n, &**b)), "") > 1);
        }
        (disk, settings)
    });
    let n = env("TOOL_HURTS", 400) as usize;
    let [refused, damaged, only_tool, with_text] = [(); 4].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = seeded(i as u64 * 13 + 3);
        let (mut disk, settings) = stores[i / 2 % 3].clone();
        let hurts: Vec<_> = (0..1 + rng.below(3)).map(|_| hurt(&mut disk, &mut rng)).collect();
        if i % 2 == 0 {
            disk.0.remove("index");
        }
        let why = format!("{i}, index {}: {hurts:?}", i % 2 == 1);
        let mut word = settings;
        // a log that is begun anew has a salt of its own, as if it was drawn
        (word.log.begin_lost_anew, word.log.salt) = (true, Some(99));
        let open = |s| open_as(&SimFiles::from_disk(disk.clone(), false), 1, s);
        let refuses = open(settings).is_err();
        let folder = folder(&disk);
        // nothing is left but pieces and what is kept for a full disk, and for the store that is a new one
        if disk.0.keys().all(|name| name.starts_with("bytes/") || name == "reserve") {
            assert!(!refuses && folder.run("check", &[]).code == 2, "{why}");
            return;
        }
        let (check, export) = (folder.run("check", &[]), folder.run("export", &[]));
        let (store, opening) = open(word).unwrap_or_else(|e| panic!("{why}: {e:?}, though told to go on"));
        let lost = export.err.contains(" is lost (");
        assert_eq!(lost, refuses, "{why}: {export:?}");
        assert_eq!(check.out.contains("is lost whole"), refuses, "{why}: {check:?}");
        let expected = lines(&store);
        let has_text = expected.iter().any(|l| matches!(l.state, State::Held(_)));
        with_text.fetch_add(usize::from(has_text), Ordering::Relaxed);
        let got = read_export(&export.out).unwrap_or_else(|| panic!("{why}: {export:?}"));
        if i % 2 == 0 {
            assert!(got.lines == expected, "{why}: {} lines and {}", got.lines.len(), expected.len());
        } else {
            // the index may know of a statement whose record cannot be found any more; it has no text
            let missing: Vec<_> = expected.iter().filter(|l| !got.lines.contains(l)).collect();
            assert!(!missing.iter().any(|l| matches!(l.state, State::Held(_))), "{why}: {missing:?}");
            // or that one was erased, where the log lost its word of that: here it is damaged, there erased
            let erased =
                |l: &Line| l.state == State::Damaged && expected.contains(&Line { state: State::Erased, ..l.clone() });
            let more: Vec<_> = got.lines.iter().filter(|l| !expected.contains(l) && !erased(l)).collect();
            assert!(more.is_empty(), "{why}: {more:?}");
        }
        // no false alarm: each file that is blamed was hurt, or the store names it too
        let losses = store.losses().unwrap().damage;
        let named: Vec<_> = opening.damage.iter().chain(&losses).map(|d| d.file.clone()).chain(hurts.clone()).collect();
        assert_eq!(not_guilty(&check, &named), Vec::<&str>::new(), "{why}: {check:?}");
        if !opening.damage.is_empty() {
            damaged.fetch_add(1, Ordering::Relaxed);
            assert_eq!(check.code, 1, "{why}: {:?} {check:?}", opening.damage);
        } else if check.code == 1 {
            only_tool.fetch_add(1, Ordering::Relaxed);
        } else {
            // nor is a loss passed over by both: there is none
            let sound = open_as(&SimFiles::from_disk(stores[i / 2 % 3].0.clone(), false), 1, settings).unwrap().0;
            assert!(lines(&sound) == got.lines, "{why}: something is lost, and nobody says it");
            assert_eq!(store.losses().unwrap(), Default::default(), "{why}");
        }
        refused.fetch_add(usize::from(refuses), Ordering::Relaxed);
    });
    println!("{n} hurt disks: {refused:?} refused, {damaged:?} damaged by the store's word, {only_tool:?} by the tool's alone, {with_text:?} still have a statement with its text");
    assert!(refused.into_inner() > n / 20 && damaged.into_inner() > n / 2);
    assert!(only_tool.into_inner() > n / 10 && with_text.into_inner() > n / 2);
}

/// An open of a hurt store is killed somewhere in it, or the power goes there, or it ends and the program does nothing. Wherever the next
/// open tells of damage, `check` ends with 1, also if nothing of that is left in the files but the word of the first open.
#[test]
fn what_an_open_found_and_mended_is_told() {
    let files = SimFiles::new();
    worked(&files, 16);
    let whole = files.disk();
    let sound = served(&whole);
    let mut word = settings();
    (word.log.begin_lost_anew, word.log.salt) = (true, Some(99));
    let n = env("TOOL_OPENS", 400) as usize;
    let [told, by_the_word, killed, silent] = [(); 4].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = seeded(i as u64 * 5 + 4);
        let mut disk = whole.clone();
        let mut hurts = vec![hurt(&mut disk, &mut rng)];
        if i % 2 == 0 {
            if i % 8 == 0 {
                // nothing but the note, or what else is hurt mostly says it too
                (disk, hurts) = (whole.clone(), vec![]);
            }
            // the notes are mended by the open, so that nothing else says it afterwards
            let name = ["newest-log", "newest-own"][i / 4 % 2];
            if let Some(note) = disk.0.get_mut(name) {
                std::sync::Arc::make_mut(note).fill(0);
            }
            hurts.push(format!("{name}: zeros"));
        }
        let files = SimFiles::from_disk(disk, true);
        let opening = open_as(&files, 1, word).map(|o| o.1);
        let record = files.record();
        let is_whole = i % 4 < 2;
        let after = if is_whole { record.len() } else { rng.below(record.len() as u64 + 1) as usize };
        let disk = record.disk(after, 1 + i as u64 % 2 * 6, &mut rng);
        let why = format!("{i}: {hurts:?}, {after} of {}: {opening:?}", record.len());
        let next = open_as(&SimFiles::from_disk(disk.clone(), false), 1, word);
        let Ok((store, next)) = next else { panic!("{why}: it does not open") };
        let check = folder(&disk).run("check", &[]);
        let begun = |d: &ceg_store::log::Damage| d.kind == ceg_store::log::Harm::BegunAnew;
        if next.damage.iter().all(begun) {
            silent.fetch_add(1, Ordering::Relaxed);
            let losses = store.losses().unwrap();
            if check.code == 0 {
                // there is nothing to tell
                assert!(lines(&store) == sound && losses == Default::default(), "{why}: nobody says it: {losses:?}");
            } else {
                // the store kept its index and did not come across it, and it is there
                let named: Vec<_> = losses.damage.iter().map(|d| d.file.clone()).chain(hurts.clone()).collect();
                assert_eq!(not_guilty(&check, &named), Vec::<&str>::new(), "{why}: {check:?}");
            }
            return;
        }
        assert_eq!(check.code, 1, "{why}, then {next:?}: {check:?}");
        told.fetch_add(1, Ordering::Relaxed);
        killed.fetch_add(usize::from(!is_whole), Ordering::Relaxed);
        let mut without = disk.clone();
        without.0.remove("not-told");
        by_the_word.fetch_add(usize::from(folder(&without).run("check", &[]).code == 0), Ordering::Relaxed);
    });
    println!(
        "{n} opens of a hurt store: the next one tells of {told:?}, {killed:?} of them after a kill, and so does check. In \
         {by_the_word:?} nothing else says it. {silent:?} tell of nothing"
    );
    // under SHIFT 0 to 15 the last one is 65 to 88 of 400, and 5 to 17 if the notes stay whole
    assert!(told.into_inner() > n / 3 && killed.into_inner() > n / 6 && by_the_word.into_inner() > n / 10);
}

/// Files on a volume that keeps no syncs, by its own word.
#[derive(Clone)]
struct Loose(SimFiles);

impl Files for Loose {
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
        Durability::BestEffort
    }
}

/// On a volume that keeps no syncs a power cut after a close can bring back any file as it was before. Where the log is older the
/// open tells of the lost end, for the index, `confirmed` or the word of that close still knows it: each alone is enough. `check` says the same
/// in every one of these cases, and the loss once.
#[test]
fn a_log_that_is_older_than_the_close() {
    type Best = Store<Loose, RedbIndex<Loose>, ByBytes>;
    let open = |disk: &Disk| -> (Best, ceg_store::store::Opening) {
        let files = Loose(SimFiles::from_disk(disk.clone(), false));
        Store::open(Arc::new(files.clone()), || RedbIndex::open(files), ByBytes(1), one_file()).unwrap()
    };
    let put = |store: &Best, i: u8| {
        store.put(&[Put { statement: id(i.into()), row: id(i.into()), first_held: 1, bytes: &[i; 20] }]).unwrap();
        store.change(&[Change { space: 1, key: &[i], value: Some(&[i; 90]) }]).unwrap();
    };
    let files = Loose(SimFiles::new());
    let store: Best =
        Store::open(Arc::new(files.clone()), || RedbIndex::open(files.clone()), ByBytes(1), one_file()).unwrap().0;
    (0..4).for_each(|i| put(&store, i));
    store.flush().unwrap();
    let earlier = files.0.disk();
    (4..8).for_each(|i| put(&store, i));
    store.flush().unwrap();
    let before = files.0.disk();
    (8..10).for_each(|i| put(&store, i));
    store.close().unwrap();
    let whole = files.0.disk();
    // it was opened again, went on, and the word of the close is back
    let (store, opening) = open(&whole);
    assert!(opening.damage.is_empty(), "{opening:?}");
    drop(store);

    let logs = ["log-00000001", "own-00000001"];
    let mut only_the_word = 0;
    // which of the files are older, and which are gone
    for case in 0..64 {
        let is = |bit: u32| case >> bit & 1 == 1;
        let mut disk = whole.clone();
        for (name, _) in [(logs[0], is(0)), (logs[1], is(1)), ("confirmed", is(2))].into_iter().filter(|f| f.1) {
            disk.0.insert(name.into(), before.0[name].clone());
        }
        match case >> 3 & 3 {
            0 => {}
            1 => _ = disk.0.insert("index".into(), before.0["index"].clone()),
            2 => _ = disk.0.remove("index"),
            _ => continue,
        }
        if is(5) {
            disk.0.remove("closed");
        }
        let is_only_the_word = (is(0) || is(1)) && is(2) && case >> 3 & 3 > 0 && !is(5);
        let opening = open(&disk).1;
        let check = folder(&disk).run("check", &[]);
        let why = format!("logs {} {}, confirmed {}, index {}, closed {}", is(0), is(1), is(2), case >> 3 & 3, !is(5));
        // a store on a volume that keeps syncs, as after the folder was copied, says just what the tool says
        let copied = open_as(&SimFiles::from_disk(disk.clone(), false), 1, one_file()).unwrap().1;
        assert_eq!(check.code == 1, !copied.damage.is_empty(), "{why}: {copied:?} {check:?}");
        // Without the word of a close the store does not believe the index, for after a power cut that may be ahead of the log. The
        // tool cannot know what the disk promises, and tells what the index says
        let index_alone = is(5) && case >> 3 & 3 == 0;
        assert!(check.code == 1 || opening.damage.is_empty(), "{why}: {opening:?} {check:?}");
        assert!(check.code == 0 || !opening.damage.is_empty() || index_alone, "{why}: {opening:?} {check:?}");
        for (log, name) in logs.into_iter().enumerate() {
            let is_told = opening.damage.iter().any(|d| d.file == name);
            let faults = check.out.lines().filter(|l| l.starts_with(&format!("DAMAGED {name} at "))).count();
            assert!(
                faults == usize::from(is_told) || index_alone && is(log as u32) && faults == 1,
                "{why}, {name}: {opening:?} {check:?}"
            );
            // with the word of the close no loss is silent
            assert!(is_told || !is(log as u32) || is(5), "{why}: {opening:?}");
            let note = format!(
                "note: when the store was closed {} went on up to",
                ["the log of statements", "the log of own facts"][log]
            );
            let has_note = check.out.contains(&note);
            assert!(!has_note || is(log as u32) && !is(5), "{why}: {check:?}");
            // where nothing else knows it the note says why it is a loss
            assert!(has_note || !(is(log as u32) && is_only_the_word), "{why}: {check:?}");
        }
        only_the_word += usize::from(is_only_the_word);
    }
    assert_eq!(only_the_word, 6);

    // An open wrote down that the end is lost and was killed before it took the word away; and then more of it was lost. That is one
    // loss still, though its place is another one
    let mut disk = whole.clone();
    disk.0.insert(logs[0].into(), before.0[logs[0]].clone());
    let files = SimFiles::from_disk(disk, false);
    drop(Store::open(Arc::new(files.clone()), || RedbIndex::open(files.clone()), ByBytes(1), one_file()).unwrap());
    let not_told = files.disk().0["not-told"].clone();
    let mut disk = whole.clone();
    for name in [logs[0], "confirmed", "index"] {
        disk.0.insert(name.into(), earlier.0[name].clone());
    }
    let faults = |disk: &Disk| {
        let check = folder(disk).run("check", &[]);
        check.out.lines().filter(|l| l.starts_with("DAMAGED")).map(str::to_owned).collect::<Vec<_>>()
    };
    let without = faults(&disk);
    disk.0.insert("not-told".into(), not_told);
    assert_eq!(without.len(), 1, "{without:?}");
    assert_eq!(faults(&disk), without);

    // The store went on after that close, and the word of it is back: that is no loss
    let files = Loose(SimFiles::from_disk(whole.clone(), false));
    let store: Best =
        Store::open(Arc::new(files.clone()), || RedbIndex::open(files.clone()), ByBytes(1), one_file()).unwrap().0;
    put(&store, 11);
    store.flush().unwrap();
    drop(store);
    let mut disk = files.0.disk();
    disk.0.insert("closed".into(), whole.0["closed"].clone());
    let check = folder(&disk).run("check", &[]);
    assert!(check.code == 0 && !check.out.contains("when the store was closed"), "{check:?}");
}

fn sum(block: u64, bytes: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&block.to_le_bytes());
    h.update(bytes);
    match h.finalize() {
        c if c.count_ones() < 2 => !c,
        c => c,
    }
}

/// A block of the index that is wrong under a checksum that is right: what redb was never meant to see. The
/// tool ends in order, and says what the log says.
#[test]
fn an_index_with_wrong_blocks_stops_nothing() {
    const BLOCK: usize = 4096;
    let files = SimFiles::new();
    worked(&files, 13);
    let disk = files.disk();
    let right = folder(&disk).run("export", &[]).out;
    let blocks = disk.0["index"].len() / BLOCK - 3;
    let n = env("TOOL_BLOCKS", 200) as usize;
    let [unsound, gave_up] = [(); 2].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = seeded(i as u64 + 77);
        let mut disk = disk.clone();
        let index = std::sync::Arc::make_mut(disk.0.get_mut("index").unwrap());
        // this small index has one group: two heads, the sums, then the blocks from number 1 on
        let block = i % blocks;
        let start = (3 + block) * BLOCK;
        for _ in 0..1 + rng.below(4) {
            // most of what steers redb is at the beginning of a page
            let within = if rng.below(2) == 0 { 64 } else { BLOCK as u64 };
            index[start + rng.below(within) as usize] = rng.next() as u8;
        }
        let crc = sum(block as u64 + 1, &index[start..start + BLOCK]);
        index[2 * BLOCK + block * 4..][..4].copy_from_slice(&crc.to_le_bytes());
        let folder = folder(&disk);
        let check = folder.run("check", &[]);
        assert!(check.code < 2, "block {block}: {check:?}");
        // what the engine says of a file can have the file's bytes in it
        assert!(!check.out.contains(|c: char| c.is_control() && c != '\n'), "block {block}: {:?}", check.out);
        unsound.fetch_add(check.code as usize, Ordering::Relaxed);
        gave_up
            .fetch_add(usize::from(check.out.contains("(the index's engine panicked on its file)")), Ordering::Relaxed);
        let export = folder.run_only("export", &[]);
        assert!((export.code, &export.out) == (0, &right), "block {block}: {}", export.err);
        let row: Id = store_common::id(1);
        assert!(
            folder.run_only("show", &[&store_common::key(1).map(|b| format!("{b:02x}")).concat(), "--key"]).code < 3
        );
        assert!(folder.run_only("show", &[&row.map(|b| format!("{b:02x}")).concat()]).code < 2);
    });
    println!(
        "{n} wrong blocks of {blocks}, {unsound:?} seen by check, {gave_up:?} of them stop the engine when it opens"
    );
    assert!(unsound.into_inner() > n / 5 && gave_up.into_inner() > n / 100);
}

/// The same on one made disk, where it has to happen: nothing in it is drawn. In each block in turn one byte is wrong, where a page
/// of redb has numbers of other pages. Some of these stop the engine, and then `check` says it and the rest of it goes on.
#[test]
fn a_wrong_block_that_stops_the_engine() {
    const BLOCK: usize = 4096;
    let files = SimFiles::new();
    let store = open_as(&files, 1, settings()).unwrap().0;
    for i in 0..40u8 {
        let (statement, row) = (id(u64::from(i)), id(u64::from(i) % 7));
        store.put(&[Put { statement, row, first_held: 1, bytes: &[i; 90] }]).unwrap();
        store.change(&[Change { space: 1, key: &[b'k', i], value: Some(&[i; 90]) }]).unwrap();
    }
    store.close().unwrap();
    let disk = files.disk();
    let right = folder(&disk).run("export", &[]).out;
    let mut stopped = vec![];
    for block in 0..disk.0["index"].len() / BLOCK - 3 {
        let mut disk = disk.clone();
        let index = std::sync::Arc::make_mut(disk.0.get_mut("index").unwrap());
        let start = (3 + block) * BLOCK;
        index[start + 59] ^= 0xB0;
        let crc = sum(block as u64 + 1, &index[start..start + BLOCK]);
        index[2 * BLOCK + block * 4..][..4].copy_from_slice(&crc.to_le_bytes());
        let folder = folder(&disk);
        let check = folder.run("check", &[]);
        if check.out.contains("(the index's engine panicked on its file)") {
            assert!(check.code == 1 && check.out.contains("log of own facts: "), "block {block}: {check:?}");
            stopped.push(block);
        }
        let export = folder.run_only("export", &[]);
        assert!((export.code, &export.out) == (0, &right), "block {block}: {}", export.err);
    }
    println!("the engine stops where one of the blocks {stopped:?} is wrong");
    assert!(!stopped.is_empty());
}

/// What comes to the file `confirmed`, in which each commit is noted in one of three places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Words {
    Whole,
    /// One or two of the three words of the log cannot be read.
    OneTorn,
    TwoTorn,
    AllTorn,
    Gone,
    /// They are of another log.
    Foreign,
}
const WORDS: [Words; 6] = [Words::Whole, Words::OneTorn, Words::TwoTorn, Words::AllTorn, Words::Gone, Words::Foreign];

/// How a store ended whose log is damaged after that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    Closed,
    /// The power went right after [`Store::note_the_end`](ceg_store::store::Store::note_the_end).
    Noted,
    /// The power went some commits after it was opened: a word that waits for a sync may not have arrived.
    Cut,
    /// The same, and nothing arrived of what was waiting: the words are as they were at their last sync.
    CutAtWorst,
}

/// A store with one file for each log and many commits, as it lies after it ended so, without its index.
fn ended(how: Ended, commits: u8, variant: u64) -> Disk {
    let files = SimFiles::new();
    let mut run = Run::new(&files, 21, one_file(), None).unwrap();
    (0..2 * KINDS.len()).for_each(|_| run.step().unwrap());
    let words = |half: usize| {
        let mut b = files.disk().0["confirmed"].to_vec();
        b.resize(3072, 0);
        b[half * 1536..][..1536].to_vec()
    };
    // for each log the words as they are now, and as they were at the last sync: that one writes two of the three places
    let mut now = [words(0), words(1)];
    let mut synced = now.clone();
    for i in 0..commits {
        // the keys are new, or a value from before would tell that a newer one is lost. The last takes the place of one
        let key = if i + 1 == commits { i - 4 } else { i };
        run.store().change(&[Change { space: 1, key: &[b'k', key], value: Some(&[i; 90]) }]).unwrap();
        let put = Put { statement: id(1 << 40 | u64::from(i)), row: id(1 << 41), first_held: 1, bytes: &[i; 90] };
        run.store().put(&[put]).unwrap();
        for half in 0..2 {
            let new = words(half);
            if new.chunks(512).zip(now[half].chunks(512)).filter(|(a, b)| a != b).count() > 1 {
                synced[half].clone_from(&new);
            }
            now[half] = new;
        }
    }
    if how == Ended::Noted {
        run.store().note_the_end().unwrap();
    }
    drop(run);
    if how == Ended::Closed {
        open_as(&files, 1, one_file()).unwrap().0.close().unwrap();
    }
    let record = files.record();
    let mut disk = record.disk(record.len(), variant, &mut seeded(variant));
    disk.0.remove("index");
    if how == Ended::CutAtWorst {
        *std::sync::Arc::make_mut(disk.0.get_mut("confirmed").unwrap()) = synced.concat();
    }
    disk
}

fn one_file() -> ceg_store::store::Settings {
    let mut set = settings();
    (set.log.statements, set.log.facts) = (1 << 20, 1 << 20);
    set
}

fn number(b: &[u8], at: usize) -> usize {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize
}

/// Up to where the words say it.
fn up_to(words: &[u8], kind: usize) -> Option<usize> {
    let words = words[kind * 1536..].chunks(512).take(3).filter(|w| w.len() >= 32 && w.starts_with(b"cegsures"));
    let sound = words.filter(|w| crc32fast::hash(&w[..28]).to_le_bytes() == w[28..32]);
    sound.map(|w| number(w, 16)).max()
}

/// How many commits end behind this place.
fn commits_behind(file: &[u8], mut at: usize) -> usize {
    let mut n = 0;
    while at < file.len() {
        n += usize::from(file[at + 1] == 7);
        at += number(file, at + 4);
    }
    n
}

/// The space, the key and the value. `None`: it is damaged.
type Fact = (u16, Vec<u8>, Option<Vec<u8>>);

/// All that a store serves: its statements and its facts, and "damaged" where it says that.
fn content(store: &Sim) -> (Vec<Line>, Vec<Fact>) {
    let mut facts = vec![];
    for space in 0..12 {
        for key in store.facts(space, &[], usize::MAX).unwrap() {
            let value = store.fact(space, &key).map(Option::unwrap).ok();
            facts.push((space, key, value));
        }
    }
    (lines(store), facts)
}

/// Damage from somewhere in a log up to its end, with the index gone, looks like a commit that was never confirmed. The log
/// notes how far it is confirmed, and what can still be read of the last commits says it too. So whatever is lost, the store
/// tells of it, and then so does the tool. There is one exception, and this test says exactly which: the power went, only
/// commits behind the last word that is left are hurt, and nothing that can be read says that there was more than one. They
/// are 31 at most, or 63 if two of the words are gone too. After a close there is none.
#[test]
fn damage_up_to_the_end_of_a_log_is_told() {
    let mut ends = vec![(Ended::Closed, 70, 1), (Ended::Noted, 75, 2), (Ended::Noted, 83, 3)];
    // at every distance from the last sync of the words
    for (how, first) in [(Ended::Cut, 1), (Ended::CutAtWorst, 2)] {
        ends.extend((0..32).map(|i| (how, 70 + i as u8, i * 5 + first)));
    }
    let stores: Vec<_> = ends
        .into_iter()
        .map(|(how, commits, variant)| {
            let disk = ended(how, commits, variant);
            let store = open_as(&SimFiles::from_disk(disk.clone(), false), 1, one_file()).unwrap().0;
            (how, disk, content(&store))
        })
        .collect();
    // as they are, nothing is wrong with them, and how well the end is vouched for is told
    for (how, disk, _) in &stores {
        let check = folder(disk).run("check", &[]);
        assert_eq!(check.code, 0, "{how:?}: {check:?}");
        for (kind, log) in ["the log of statements", "the log of own facts"].into_iter().enumerate() {
            let (words, size) = (&disk.0["confirmed"], disk.0[["log-00000001", "own-00000001"][kind]].len());
            let at = up_to(words, kind).unwrap();
            let all = words[kind * 1536..].chunks(512).take(3).filter(|w| w.len() >= 32);
            let places = all.filter(|w| number(w, 16) == at).count();
            let on = format!(". It goes on up to {size} in segment 1, as after a power cut");
            let on = if at == size { "" } else { &on };
            let told = format!("{log} is confirmed up to {at} in segment 1, as noted in {places} of 3 places{on}\n");
            assert!(check.out.contains(&told), "{how:?}: {told:?} is not in {check:?}");
            assert!(![Ended::Closed, Ended::Noted].contains(how) || (at, places) == (size, 3), "{how:?}: {check:?}");
        }
    }
    // how many commits the best of the words is behind, and each of them if it is the only one left
    let (mut most, mut most_of_one) = (0, 0);
    for ((_, disk, _), kind) in stores.iter().flat_map(|s| [(s, 0), (s, 1)]) {
        let (words, file) = (&disk.0["confirmed"], &disk.0[["log-00000001", "own-00000001"][kind]]);
        most = most.max(commits_behind(file, up_to(words, kind).unwrap()));
        for one in 0..3 {
            let mut words = words.to_vec();
            (0..3).filter(|i| *i != one).for_each(|i| words[kind * 1536 + 512 * i..][..32].fill(0));
            most_of_one = most_of_one.max(commits_behind(file, up_to(&words, kind).unwrap()));
        }
    }
    assert_eq!((most, most_of_one), (31, 63), "the bounds are reached");

    let n = env("TOOL_ENDS", 600) as usize;
    let [lost, silent, told, by_what_is_read] = [(); 4].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = seeded(i as u64 * 3 + 8);
        let (how, whole, right) = &stores[rng.below(stores.len() as u64) as usize];
        let (kind, what, words) = (i % 2, i / 2 % 4, WORDS[i / 8 % WORDS.len()]);
        let name = ["log-00000001", "own-00000001"][kind];
        let file = &whole.0[name];
        // the end of a commit has 56 bytes, and says where that began
        let end = file.len() - 56;
        assert_eq!(file[end..end + 2], [0xCE, 7]);
        let last = number(file, end + 40);

        let mut disk = whole.clone();
        let w = std::sync::Arc::make_mut(disk.0.get_mut("confirmed").unwrap());
        let mine = kind * 1536..(kind * 1536 + 1536).min(w.len());
        let one = rng.below(3) as usize;
        match words {
            Words::Whole => {}
            Words::OneTorn => w[mine.start + 512 * one + 20] ^= 1,
            Words::TwoTorn => (1..3).for_each(|i| w[mine.start + 512 * ((one + i) % 3) + 20] ^= 1),
            Words::AllTorn => w[mine].chunks_mut(512).for_each(|w| w[20] ^= 1),
            Words::Gone => _ = disk.0.remove("confirmed"),
            Words::Foreign => w[mine].chunks_mut(512).for_each(|w| {
                w[20] ^= 1;
                let crc = crc32fast::hash(&w[..28]).to_le_bytes();
                w[28..32].copy_from_slice(&crc);
            }),
        }
        let noted = disk.0.get("confirmed").filter(|_| words != Words::Foreign).and_then(|w| up_to(w, kind));
        // half of it begins behind what is noted: there only what can be read of the last commits says more
        let least = noted.filter(|n| *n < last && rng.below(2) == 0).unwrap_or(1024);
        let from = least + rng.below((last - least) as u64) as usize;
        let (from, to) = match what {
            // into the last commit, whose end is whole
            0 => (from, last + 1 + rng.below((end - last) as u64) as usize),
            // all of it
            1 => (from, file.len()),
            // up to the last commit, and its end too: what is left of that is one record
            2 => (from, last),
            // only the last commit, with its end or without
            _ => (last + rng.below((end - last) as u64) as usize, if rng.below(2) == 0 { end } else { file.len() }),
        };
        let b = std::sync::Arc::make_mut(disk.0.get_mut(name).unwrap());
        let zeros = rng.below(2) == 0;
        b[from..to].iter_mut().for_each(|b| *b = if zeros { 0 } else { rng.next() as u8 });
        if what == 2 {
            b[end..].fill(0);
        }
        let why = format!(
            "{i}: {how:?}, {name}, {from} to {to} of {}, kind {what}, the last commit is at {last}, zeros {zeros}, words \
             {words:?} up to {noted:?}",
            file.len()
        );

        let behind = noted.map(|n| commits_behind(file, n));
        let bound = match (*how, words) {
            (Ended::Closed | Ended::Noted, _) => 0,
            (_, Words::TwoTorn) => 63,
            _ => 31,
        };
        assert!(behind.is_none_or(|n| n <= bound), "{why}: the word is {behind:?} commits behind");

        let (store, opening) = open_as(&SimFiles::from_disk(disk.clone(), false), 1, one_file()).unwrap();
        let store_tells = !opening.damage.is_empty() || opening.facts_lost;
        let is_lost = content(&store) != *right;
        lost.fetch_add(usize::from(is_lost), Ordering::Relaxed);
        if is_lost && !store_tells {
            // the end of the last commit, or in the facts a record that took the place of an older one, would have said more
            assert!(bound > 0 && noted.is_some_and(|n| from >= n), "{why}: the store says nothing of a loss");
            let could_be_read = match what {
                0 => true,
                // The last record names the place of its older value. If that is whole it says nothing of what is between
                2 if kind == 1 => {
                    let older = number(file, last + 48);
                    from < older + number(file, older + 4) + 56
                }
                2 => false,
                // nothing is left behind it
                1 => false,
                // The last commit alone, and that one may never have been confirmed: nothing says that there were more
                _ => {
                    assert_eq!((what, commits_behind(file, last)), (3, 1), "{why}");
                    false
                }
            };
            assert!(!could_be_read, "{why}: something could still be read");
            silent.fetch_add(1, Ordering::Relaxed);
        }
        let only_that = is_lost && store_tells && noted.is_some_and(|n| from >= n);
        by_what_is_read.fetch_add(usize::from(only_that), Ordering::Relaxed);

        let check = folder(&disk).run("check", &[]);
        assert_eq!(check.code == 1, store_tells, "{why}: the store and the tool do not say the same: {check:?}");
        told.fetch_add(usize::from(store_tells), Ordering::Relaxed);
        let log = ["the log of statements", "the log of own facts"][kind];
        let up_to_there = noted.map(|n| format!("{log} is confirmed up to {n} in segment 1, as noted in "));
        let said = match words {
            Words::Whole => vec![],
            Words::OneTorn => vec![format!("note: confirmed has 1 torn words of {log}")],
            Words::TwoTorn => vec![format!("note: confirmed has 2 torn words of {log}")],
            Words::AllTorn => {
                vec![format!("DAMAGED confirmed at {}, 1536 bytes: every word of how far {log}", kind * 1536)]
            }
            Words::Foreign => vec![format!("note: 3 words in confirmed are of another log than {log}")],
            Words::Gone => {
                vec![format!("{log}: no word of how far it is confirmed. So an open cuts nothing off its end")]
            }
        };
        for said in said.into_iter().chain(up_to_there) {
            assert!(check.out.contains(&said), "{why}: {said:?} is not in {check:?}");
        }
        if noted.is_none() {
            assert!(!check.out.contains(&format!(" bytes off {name} at ")), "{why}: something is cut off: {check:?}");
        }
    });
    println!(
        "{n} logs damaged up to the end, in {lost:?} of them something is lost. The store tells of {told:?}, and the tool of \
         the same; {by_what_is_read:?} times it was what can be read behind the last word. {silent:?} times nothing can say \
         it. The best word was {most} commits behind at most, and one alone {most_of_one}"
    );
    assert!(lost.into_inner() > n / 2 && told.into_inner() > n / 2 && by_what_is_read.into_inner() > n / 20);
    // what this test says of the one exception it says only if there are such
    assert!((n / 30..n / 5).contains(&silent.into_inner()));
}

/// The power goes after each step of a wipe. What is left is told as what it is: a store of which something is missing, as
/// soon as the wipe has touched a part of a log, or no store once nothing is left. Never one that is sound.
#[test]
fn a_wipe_that_was_cut_short() {
    let files = SimFiles::new();
    worked(&files, 15);
    let whole = files.disk();
    let wiping = SimFiles::from_disk(whole.clone(), true);
    ceg_store::files::mover::wipe(&wiping).unwrap();
    let record = wiping.record();
    let [sound, damaged, none] = [(); 3].map(|()| AtomicUsize::new(0));
    let variants = env("TOOL_WIPES", 2) as usize;
    each((record.len() + 1) * variants, |i| {
        let (after, variant) = (i / variants, (i % variants) as u64);
        let disk = record.disk(after, variant, &mut seeded(i as u64 + 9));
        let check = folder(&disk).run("check", &[]);
        let why = format!("after {after} of {}, variant {variant}: {check:?}", record.len());
        let is_log = |name: &str| name.starts_with("log-0") || name.starts_with("own-0");
        let is_touched = whole.0.iter().any(|(name, b)| is_log(name) && disk.0.get(name) != Some(b));
        let is_left = disk.0.iter().any(|(name, b)| name != "lock" && !name.starts_with("bytes/") && !b.is_empty());
        match check.code {
            0 => assert!(!is_touched, "{why}"),
            1 => assert!(is_left, "{why}"),
            _ => assert!(!is_left && check.err.contains("there is no store in this folder"), "{why}"),
        }
        [&sound, &damaged, &none][check.code as usize].fetch_add(1, Ordering::Relaxed);
    });
    println!(
        "wipes cut short: {sound:?} had touched no log yet, {damaged:?} are damaged, {none:?} have no store any more"
    );
    let least = [variants, 50 * variants, variants];
    assert!([sound, damaged, none].into_iter().zip(least).all(|(n, least)| n.into_inner() >= least));
}
