//! The tool on what a power cut or a wrong bit leaves of a store with everything in it. The store itself says
//! what is right.
#![cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod store_common;
mod tool_common;
use ceg_store::{
    log::Change,
    sim::{Disk, Rng, SimFiles},
    store::Text,
    types::{Id, Put},
};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};
use store_common::{env, id, open_as, settings, Run, Sim, KINDS};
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
            let disk = record.disk(record.len() * part / 5, part as u64, &mut Rng(part as u64));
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
    let [recovery, none, erased, no_index] = [(); 4].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let record = if i % 3 == 2 { &again[i / 3 % again.len()] } else { &record };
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
        // nor is it without the index, which else knows what was confirmed
        let mut without = disk.clone();
        without.0.remove("index");
        let check = self::folder(&without).run("check", &[]);
        assert!(check.code == 0 && check.out.ends_with("what was checked is sound\n"), "after {after}: {check:?}");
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

/// Damage from somewhere in a log up to its end, with the index gone: an open takes all of it for a commit that was never
/// confirmed. If the end of the last commit can still be read, it says where that began, so what was before it was
/// confirmed, and the tool says so. Where nothing can be read any more it says only that it does not know.
#[test]
#[ignore = "the store keeps and tells now what the tool warns of here; part G turns it round"]
fn damage_up_to_the_end_of_a_log_is_no_power_cut() {
    let files = SimFiles::new();
    let mut one_file = settings();
    (one_file.log.statements, one_file.log.facts) = (1 << 20, 1 << 20);
    let mut run = Run::new(&files, 21, one_file, None).unwrap();
    (0..2 * KINDS.len()).for_each(|_| run.step().unwrap());
    // without pieces nothing but the log says that there was something
    for i in 0..12u8 {
        run.store().change(&[Change { space: 1, key: &[b'k', i % 4], value: Some(&[i; 90]) }]).unwrap();
    }
    drop(run);
    let mut whole = files.disk();
    whole.0.retain(|name, _| name != "index" && !name.starts_with("bytes/"));
    let pieces = files.disk().0.keys().any(|n| n.starts_with("bytes/"));
    let n = env("TOOL_ENDS", 300) as usize;
    let [silent, told, by_an_older, only_last, unreadable, by_a_file] = [(); 6].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = Rng(i as u64 * 3 + 8);
        let name = ["own-00000001", "log-00000001"][i % 2];
        let file = &whole.0[name];
        // the end of a commit has 56 bytes, and says where that began
        let end = file.len() - 56;
        assert_eq!(file[end..end + 2], [0xCE, 7]);
        let last = u32::from_le_bytes(file[end + 40..end + 44].try_into().unwrap()) as usize;
        // an older value that is lost is named by the record that took its place: the facts have that
        let what = if i % 12 == 0 { 3 } else { i / 2 % 3 };
        let (from, to) = match what {
            // into the last commit, whose end is whole
            0 => (1024 + rng.below((last - 1024) as u64) as usize, last + 1 + rng.below((end - last) as u64) as usize),
            // all of it
            1 => (1024 + rng.below((last - 1024) as u64) as usize, file.len()),
            // Up to the last commit, and its end too: what is left of it is a record that took the place of an older one.
            // That was four commits before, and these are all of one length
            3 => (1024 + rng.below((last - 1024 - 4 * (file.len() - last)) as u64) as usize, last),
            // only the last commit, with its end or without: that is what a power cut does too
            _ => (last + rng.below((end - last) as u64) as usize, if rng.below(2) == 0 { end } else { file.len() }),
        };
        let mut disk = whole.clone();
        let b = std::sync::Arc::make_mut(disk.0.get_mut(name).unwrap());
        let zeros = rng.below(2) == 0;
        b[from..to].iter_mut().for_each(|b| *b = if zeros { 0 } else { rng.next() as u8 });
        if what == 3 {
            b[end..].fill(0);
        }
        let why = format!("{i}: {name}, {from} to {to} of {}, the last commit is at {last}, zeros {zeros}", file.len());
        let folder = folder(&disk);
        let (check, list) = (folder.run("check", &[]), folder.run("list", &[]));
        let said = check.out.contains("the next open cuts this off as never confirmed, and a part of it was: ");
        assert_eq!(said, list.out.contains("AND A PART OF THEM WAS CONFIRMED"), "{why}: {list:?}");
        let (_, opening) = open_as(&SimFiles::from_disk(disk.clone(), false), 1, one_file).unwrap();
        silent.fetch_add(usize::from(what != 2 && opening.damage.is_empty() && !opening.facts_lost), Ordering::Relaxed);
        match what {
            3 => {
                assert!(
                    said && check.code == 1 && check.out.contains(" takes the place of an older value at "),
                    "{why}: {check:?}"
                );
                by_an_older.fetch_add(1, Ordering::Relaxed);
            }
            0 => {
                assert!(said && check.code == 1, "{why}: {check:?}");
                told.fetch_add(1, Ordering::Relaxed);
            }
            1 => {
                assert!(
                    !said && check.out.contains("damage that reaches to its end looks the same"),
                    "{why}: {check:?}"
                );
                unreadable.fetch_add(1, Ordering::Relaxed);
                // the pieces: their files are there and their records are not
                let mut with = disk.clone();
                with.0.extend(files.disk().0.into_iter().filter(|(n, _)| n.starts_with("bytes/")));
                let check = self::folder(&with).run("check", &[]);
                let by_file = check.out.contains("so records of facts are lost, unless somebody put it here");
                assert!(!by_file || check.code == 1, "{why}: {check:?}");
                by_a_file.fetch_add(usize::from(by_file), Ordering::Relaxed);
            }
            _ => {
                assert!(!said, "{why}: {check:?}");
                only_last.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    println!(
        "{n} logs damaged up to the end: the store says nothing of {silent:?}. The tool tells {told:?} by the end of the \
         last commit, {by_an_older:?} by a record that took the place of an older one. {unreadable:?} have nothing left to read; {by_a_file:?} of those it tells by a file of bytes. \
         {only_last:?} times only the last commit was hurt, and it says nothing"
    );
    assert!(pieces && silent.into_inner() > n / 3 && by_a_file.into_inner() > 0);
}
