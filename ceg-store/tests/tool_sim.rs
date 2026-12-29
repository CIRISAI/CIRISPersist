//! The tool on what a power cut or a wrong bit leaves of a store with everything in it. The store itself says
//! what is right.
#![cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod store_common;
mod tool_common;
use ceg_store::{
    sim::{Disk, Rng, SimFiles},
    store::Text,
    types::Id,
};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};
use store_common::{env, open_as, settings, Run, Sim, KINDS};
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
    let [recovery, none, erased, no_index] = [(); 4].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        // spread over the whole of the work
        let after = 1 + i * record.len() / n;
        let disk = record.disk(after, i as u64 * 7 + 1, &mut Rng(i as u64));
        let folder = folder(&disk);
        let check = folder.run("check", &[]);
        if !disk.0.keys().any(|k| k.starts_with("log-")) {
            assert_eq!(check.code, 2, "{check:?}");
            none.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // a power cut in the first syncs of an index leaves one that does not open, and looks like damage
        let begun = check.out.contains("power went when it was begun\nNOT SOUND: 1 faults");
        no_index.fetch_add(usize::from(begun), Ordering::Relaxed);
        assert_eq!(check.code, i32::from(begun), "after {after}: {}{}", check.out, check.err);
        assert!(begun || check.out.ends_with("what was checked is sound\n"));
        let export = folder.run_only("export", &[]);
        assert_eq!(export.code, 0, "after {after}: {}", export.err);
        assert!(read_export(&export.out).unwrap().lines == served(&disk), "after {after}");
        let list = folder.run("list", &["--limit", "1000"]);
        assert_eq!(list.code, 0);
        recovery.fetch_add(usize::from(list.out.contains("needs recovery")), Ordering::Relaxed);
        erased.fetch_add(usize::from(list.out.contains("its text is still in the file")), Ordering::Relaxed);
    });
    println!("{n} disks: {recovery:?} need recovery, {erased:?} have a text that is still to go, {none:?} no store");
    println!("{no_index:?} have an index that was just begun");
    assert!(no_index.into_inner() < n / 10);
    assert!(recovery.into_inner() > n / 20 && erased.into_inner() > 0);
}

/// One wrong bit anywhere: either check says so, or it changes nothing that anybody reads. And there is no panic.
#[test]
fn a_wrong_bit_is_found() {
    let files = SimFiles::new();
    worked(&files, 12);
    let disk = files.disk();
    let right = folder(&disk).run("export", &[]).out;
    assert_eq!(folder(&disk).run("check", &[]).code, 0);
    let names: Vec<_> = disk.0.iter().filter(|(n, b)| *n != "index" && !b.is_empty()).map(|(n, _)| n).collect();
    let (n, found) = (env("TOOL_FLIPS", 500) as usize, AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = Rng(i as u64 * 31 + 5);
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
            // zeros between records and behind them, what was overwritten, and files that count no more
            let original = &files.disk().0[name];
            let area = original[at.saturating_sub(3)..original.len().min(at + 4)].contains(&0);
            // a power cut may leave one of the two copies, so that is a note
            let noted = check.out.contains(&format!("{name} has not two sound copies"));
            assert!(area || noted, "{name} at {at}: check does not see it");
        }
    });
    println!("{n} wrong bits, {found:?} found by check");
    assert!(found.into_inner() > n / 2);
}

/// Hurt a file that is not the index: gone, cut, a sector, its first 4 KB or all of it zeros, or one bit.
fn hurt(disk: &mut Disk, rng: &mut Rng) -> String {
    let names: Vec<_> = disk.0.iter().filter(|(n, b)| *n != "index" && !b.is_empty()).map(|(n, _)| n.clone()).collect();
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
    let [refused, damaged, only_tool, unopened] = [(); 4].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = Rng(i as u64 * 13 + 3);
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
        // nothing is left but pieces, and for the store that is a new one
        if disk.0.keys().all(|name| name.starts_with("bytes/")) {
            assert!(!refuses && folder.run("check", &[]).code == 2, "{why}");
            return;
        }
        let (check, export) = (folder.run("check", &[]), folder.run("export", &[]));
        let Ok((store, opening)) = open(word) else {
            unopened.fetch_add(1, Ordering::Relaxed);
            assert_eq!(check.code, 1, "{why}: {check:?}");
            return;
        };
        let lost = export.err.contains(" is lost (");
        assert_eq!(lost, refuses, "{why}: {export:?}");
        assert_eq!(check.out.contains("is lost whole"), refuses, "{why}: {check:?}");
        let expected = lines(&store);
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
        if !opening.damage.is_empty() {
            damaged.fetch_add(1, Ordering::Relaxed);
            assert_eq!(check.code, 1, "{why}: {:?} {check:?}", opening.damage);
        } else if check.code == 1 {
            only_tool.fetch_add(1, Ordering::Relaxed);
        }
        refused.fetch_add(usize::from(refuses), Ordering::Relaxed);
    });
    println!("{n} hurt disks: {refused:?} refused, {damaged:?} damaged by the store's word, {only_tool:?} by the tool's alone, {unopened:?} do not open at all");
    assert!(refused.into_inner() > n / 20 && damaged.into_inner() > n / 4);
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
        let mut rng = Rng(i as u64 + 77);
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
    assert!(unsound.into_inner() > 0 && gave_up.into_inner() > 0);
}
