//! The tool on what a power cut or a wrong bit leaves of a store with everything in it. The store itself says
//! what is right.
#![cfg(all(feature = "redb", any(unix, windows)))]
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
use store_common::{env, open_as, settings, Run, KINDS};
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
        assert!(begun || check.out.ends_with("all is sound\n"));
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
    let (n, unsound) = (env("TOOL_BLOCKS", 200) as usize, AtomicUsize::new(0));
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
        unsound.fetch_add(check.code as usize, Ordering::Relaxed);
        let export = folder.run_only("export", &[]);
        assert!((export.code, &export.out) == (0, &right), "block {block}: {}", export.err);
        let row: Id = store_common::id(1);
        assert!(
            folder.run_only("show", &[&store_common::key(1).map(|b| format!("{b:02x}")).concat(), "--key"]).code < 3
        );
        assert!(folder.run_only("show", &[&row.map(|b| format!("{b:02x}")).concat()]).code < 2);
    });
    println!("{n} wrong blocks of {blocks}, {unsound:?} seen by check");
    assert!(unsound.into_inner() > 0);
}
