//! What the index costs. Not a test that runs by itself:
//!
//! ```text
//! cargo test --release --test index_measure -- --ignored --nocapture
//! ```
//!
//! BY_ROW (2 by default: keys in order of row id), ENTRIES (1,000,000 by default) and DIR (a folder on the disk to measure) can be given.
#![cfg(all(feature = "redb", target_os = "linux"))]
mod index_common;
use ceg_store::{
    index::{Commit, Index, RedbIndex, Walk},
    types::{At, Entry, Id, Position, Reading},
};
use index_common::*;
use std::time::Instant;

thread_local! {
    /// How many keys of each row are in order of row id: 2 for a usual message (`design/ceg-store/step2/ROWS.md`).
    static BY_ROW: u64 = env("BY_ROW", 2);
}

/// The rows of the design's measurements (`design/ceg-store/bench/src/rows.rs`): 1 to 3 names, most of them
/// recent; four keys and a room, a few of which make most of the rows.
fn entry(n: u64) -> Entry {
    let id = |n: u64| -> Id {
        let mut r = Rng(n);
        let mut id = [0; 32];
        id.chunks_mut(8).for_each(|c| c.copy_from_slice(&r.next().to_be_bytes()));
        id
    };
    let key = |kind: u8, n: u64| {
        let mut k = [kind; 16];
        k[8..].copy_from_slice(&Rng(n).next().to_be_bytes());
        k
    };
    let mut r = Rng(n ^ 0xABCD);
    let skewed = |r: &mut Rng, n: f64| (n.powf((r.next() >> 11) as f64 / (1u64 << 53) as f64) - 1.0) as u64;
    let names = (0..1 + r.to(3)).map(|_| match r.to(10) {
        0..=5 => n.saturating_sub(1 + r.to(50)),
        6..=7 => n.saturating_sub(1) / 500 * 500,
        _ => r.to(n + 1),
    });
    let names = names.map(|n| id(2 * n)).collect();
    let family = skewed(&mut r, 60.0);
    let (signer, subject, room) = (skewed(&mut r, 300.0), skewed(&mut r, 800.0), skewed(&mut r, 120.0));
    Entry {
        number: n + 1,
        statement: id(2 * n + 1),
        row: id(2 * n),
        first_held: 1_800_000_000_000 + n,
        at: At { segment: (n / 14_000) as u32 + 1, offset: (n % 14_000 * 4500) as u32, len: 4500 },
        reading: Reading {
            names,
            keys: vec![key(1, family), key(2, signer), key(3, subject), key(4, room << 8 | family)],
            room: Some((key(5, room), family as u16)),
            by_row: BY_ROW.with(|n| (0..*n).map(|kind| key(6 + kind as u8, signer)).collect()),
        },
    }
}

fn commit(from: u64, n: u64) -> Commit {
    let covers = Position { segment: 1, offset: (from + n) as u32 };
    Commit { entries: (from..from + n).map(entry).collect(), covers, ..Commit::default() }
}

/// (resident now, the most so far), in KB.
fn memory() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let kb = |name: &str| {
        s.lines().find_map(|l| l.strip_prefix(name)).unwrap().split_whitespace().next().unwrap().parse().unwrap()
    };
    (kb("VmRSS:"), kb("VmHWM:"))
}

/// In a process of its own: open, and say what it took.
#[test]
#[ignore = "started by the one below"]
fn open_in_a_process_of_its_own() {
    let Ok(dir) = std::env::var("OPEN") else { return };
    let files = StdFiles::at(dir.into());
    let before = memory();
    let t = Instant::now();
    let i = RedbIndex::open(files.clone()).unwrap();
    let opened = t.elapsed();
    let [read, wrote, syncs] = files.io();
    let after = memory();
    let last = i.covers().0.offset;
    println!(
        "    {opened:.1?}, read {} KB, wrote {} KB, {syncs} syncs; memory {} KB before, {} KB after; covers {last}",
        read >> 10,
        wrote >> 10,
        before.0,
        after.1
    );
    let mut r = Rng(1);
    let t = Instant::now();
    for _ in 0..20_000 {
        assert!(i.statement(&entry(r.to(last.into())).statement).unwrap().is_some());
    }
    println!("    20,000 statements by id: {:.1?} each; memory at most {} KB", t.elapsed() / 20_000, memory().1);
    // for keys and rooms of random rows, so that the large ones come most often
    let (mut n, t) = (0, Instant::now());
    for x in 0..2000 {
        let (key, mut left) = (entry(r.to(last.into())).reading.keys[x % 4], 50);
        let newest = i.under(&key, &mut |_| {
            (n, left) = (n + 1, left - 1);
            [Walk::Stop, Walk::On][usize::from(left > 0)]
        });
        newest.unwrap();
    }
    println!("    the newest 50 under a key, 2,000 times ({n} rows): {:.1?} each", t.elapsed() / 2000);
    let (mut n, t) = (0, Instant::now());
    for _ in 0..20 {
        let room = entry(r.to(last.into())).reading.room.unwrap().0;
        i.room(&room, &[0, 1, 2], &mut |_| {
            n += 1;
            Walk::On
        })
        .unwrap();
    }
    println!("    a room in 3 families, 20 times ({n} rows): {:.1?} for 1,000 rows", t.elapsed() * 1000 / n.max(1));
    // a person's rows, all of them in pages of 256, for the signer who has the most of the first ones
    let mut most = std::collections::BTreeMap::new();
    (0..1000).for_each(|n| *most.entry(entry(n).reading.by_row).or_insert(0) += 1);
    let keys = most.iter().max_by_key(|(_, n)| **n).unwrap().0;
    let (mut n, mut pages, mut after, t) = (0, 0, None, Instant::now());
    loop {
        let (mut left, from) = (256, after);
        i.rows_under(keys, from.as_ref(), &mut |row| {
            (n, left, after) = (n + 1, left - 1, Some(*row));
            [Walk::Stop, Walk::On][usize::from(left > 0)]
        })
        .unwrap();
        pages += 1;
        if left > 0 || pages == 400 {
            break;
        }
    }
    println!(
        "    rows under {} keys in order of id: {pages} pages, {n} rows, {:.1?} a page",
        keys.len(),
        t.elapsed() / pages
    );
    let (mut n, t) = (0, Instant::now());
    i.statements_from(&[0x55; 32], &mut |_| {
        n += 1;
        [Walk::Stop, Walk::On][usize::from(n < 1000)]
    })
    .unwrap();
    println!("    {n} statement ids in order: {:.1?}", t.elapsed());
    println!("    memory at most {} KB", memory().1);
    if std::env::var("DIE").is_ok() {
        // as after a power cut: not closed
        std::process::exit(0);
    }
}

fn open(dir: &std::path::Path, what: &str, die: bool) {
    println!("{what}");
    // the system's own cache of the file is dropped, where that is allowed
    let dropped = std::fs::write("/proc/sys/vm/drop_caches", "1").is_ok();
    println!("    the system's cache was {}dropped", if dropped { "" } else { "not " });
    let mut c = std::process::Command::new(std::env::current_exe().unwrap());
    c.args(["--ignored", "--nocapture", "--exact", "open_in_a_process_of_its_own"]).env("OPEN", dir);
    if die {
        c.env("DIE", "1");
    }
    let out = String::from_utf8(c.output().unwrap().stdout).unwrap();
    out.lines().filter(|l| l.starts_with("    ")).for_each(|l| println!("{l}"));
}

#[test]
#[ignore = "a measurement"]
fn what_it_costs() {
    let entries = env("ENTRIES", 1_000_000);
    let files = std::env::var("DIR").map_or_else(|_| StdFiles::new("measure"), |d| StdFiles::at(d.into()));
    let t = Instant::now();
    // made with a large cache, since only the open is measured with the small one
    let mut i = RedbIndex::open_with_cache(files.clone(), 2 << 30).unwrap();
    for from in (0..entries).step_by(1000) {
        i.add(&commit(from, 1000.min(entries - from))).unwrap();
        if from % 100_000 == 0 {
            i.flush().unwrap();
        }
    }
    drop(i);
    let size = std::fs::metadata(files.dir.join("index")).unwrap().len();
    println!("{entries} entries in {:.1?}, {size} bytes, {} each", t.elapsed(), size / entries);

    open(&files.dir, "opened after a close:", true);
    open(&files.dir, "opened after a process that did not close:", false);

    let mut i = RedbIndex::open(files.clone()).unwrap();
    let mut next = entries;
    for (many, flush_after) in [(1, 1), (1, 16), (1, 64), (64, 64), (1, 256), (1, 1000)] {
        let (before, t, count) = (files.io(), Instant::now(), (10 * flush_after).max(640));
        for n in 0..count / many {
            i.add(&commit(next, many)).unwrap();
            next += many;
            if (n + 1) * many % flush_after == 0 {
                i.flush().unwrap();
            }
        }
        i.flush().unwrap();
        let (now, count) = (files.io(), count / many * many);
        println!(
            "{many} in a commit, a flush after {flush_after}: {:.1} KB written, {} KB read, {:.1} syncs, {:.1?} for one entry",
            (now[1] - before[1]) as f64 / count as f64 / 1024.0,
            (now[0] - before[0]) / count / 1024,
            (now[2] - before[2]) as f64 / count as f64,
            t.elapsed() / count as u32
        );
    }
    drop(i);
    std::fs::remove_dir_all(files.dir).unwrap();
}

/// A flush that finds no room, and the index opened again on the full disk: what that takes, and how many rows it can be told
/// there before its cache is full. `ENTRIES`, `DIR` as above.
#[test]
#[ignore = "a measurement"]
fn what_a_full_disk_costs() {
    let entries = env("ENTRIES", 1_000_000);
    let files = std::env::var("DIR").map_or_else(|_| StdFiles::new("full"), |d| StdFiles::at(d.into()));
    let mut i = RedbIndex::open_with_cache(files.clone(), 2 << 30).unwrap();
    for from in (0..entries).step_by(1000) {
        i.add(&commit(from, 1000.min(entries - from))).unwrap();
        if from % 100_000 == 0 {
            i.flush().unwrap();
        }
    }
    drop(i);
    let bytes = || std::fs::metadata(files.dir.join("index")).unwrap().len();
    for cache in [8 << 20, 1 << 20, 64 << 10] {
        for many in [1, 100] {
            files.full.store(u64::MAX, std::sync::atomic::Ordering::SeqCst);
            let mut i = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
            let at = i.covers();
            files.full.store(bytes(), std::sync::atomic::Ordering::SeqCst);
            // until it is refused, for the file has free places in it: they are filled first
            let mut next = u64::from(at.0.offset);
            let refused = loop {
                let told = (0..4).try_for_each(|_| {
                    next += 1000;
                    i.add(&commit(next - 1000, 1000))
                });
                if let Err(e) = told.and_then(|()| i.flush()) {
                    break e;
                }
            };
            for dropped in [false, true] {
                let dropped = dropped && std::fs::write("/proc/sys/vm/drop_caches", "1").is_ok();
                let (before, t) = (files.io(), Instant::now());
                i.open_again().unwrap();
                let (took, now) = (t.elapsed(), files.io());
                println!(
                    "{entries} rows, {} MB, cache {} KB: {refused}; opened again in {took:.1?} (system's cache dropped: {dropped}), {} KB read, {} written",
                    bytes() >> 20,
                    cache >> 10,
                    (now[0] - before[0]) >> 10,
                    (now[1] - before[1]) >> 10
                );
            }
            // the worst: no free place in the file either, so that all of it has to fit in the cache
            for (what, up_to) in [("free places in the file", bytes()), ("no free place", 2 * 4096)] {
                i.open_again().unwrap();
                files.full.store(up_to, std::sync::atomic::Ordering::SeqCst);
                let from = u64::from(i.covers().0.offset);
                let (mut next, t, mut first) = (from, Instant::now(), None);
                while next - from < 20_000 && i.add(&commit(next, many)).is_ok() {
                    next += many;
                    if next - from >= 64 {
                        first.get_or_insert_with(|| t.elapsed());
                    }
                }
                let told = next - from;
                println!("    {what}: told {told} rows, {many} in a commit, before there was no room; the first 64 in {first:.1?}");
            }
        }
    }
    std::fs::remove_dir_all(files.dir).unwrap();
}
