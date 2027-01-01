//! How the index's file grows: in one long run of puts in batches, as a store is moved over, and in single puts over many
//! opens, as a node grows. What it has on the disk at each size, its largest step, and what reads cost afterwards.
//!
//! `cargo test --release --test index_grown -- --ignored --nocapture`; `ROWS=1000000` for more, `CACHE_KB`, `BATCH`.
#![cfg(all(feature = "redb", target_os = "linux"))]
mod index_common;
use ceg_store::{
    files::SystemFiles,
    index::RedbIndex,
    store::{Settings, Store},
    types::{Id, Key, Put, Reading, Rule},
};
use index_common::{env, shifted, Rng, StdFiles};
use std::{os::unix::fs::MetadataExt, path::Path, sync::Arc, time::Instant};

fn id(n: u64) -> Id {
    let mut r = Rng(n);
    let mut id = [0; 32];
    id.chunks_mut(8).for_each(|c| c.copy_from_slice(&r.next().to_be_bytes()));
    id
}

/// As in `index_cache.rs`: four keys, one of them in order of row id too, a room, one to three names of newer rows.
struct Shape;
impl Rule for Shape {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, b: &[u8]) -> Reading {
        let n = b.first_chunk().map_or(0, |b| u64::from_be_bytes(*b));
        let mut r = Rng(!n);
        let mut key = |kind: u8, of: u64| -> Key {
            let mut k = [kind; 16];
            k[8..].copy_from_slice(&(r.to(of) * r.to(of) / of).to_be_bytes());
            k
        };
        let (signer, room) = (key(1, 300), key(2, 120));
        let keys = vec![signer, room, key(3, 60), key(4, 800)];
        let mut r = Rng(n ^ 7);
        let names = (0..1 + r.to(3)).map(|_| n.saturating_sub(1 + r.to(60))).map(|n| id(2 * n)).collect();
        Reading { names, keys, by_row: vec![signer], room: Some((room, (n % 40) as u16)) }
    }
}

type On = Store<SystemFiles, RedbIndex<SystemFiles>, Shape>;

fn open(dir: &Path, cache: usize, flush_every: u32) -> On {
    let index = || RedbIndex::open_with_cache(SystemFiles::new(dir)?, cache);
    let settings = Settings { flush_every, ..Settings::default() };
    Store::open(Arc::new(SystemFiles::new(dir).unwrap()), index, Shape, settings).unwrap().0
}

fn put(s: &On, from: u64, many: u64) {
    let text = |n: u64| [&n.to_be_bytes()[..], &[7; 92]].concat();
    let texts: Vec<_> = (from..from + many).map(text).collect();
    let puts: Vec<_> = (from..)
        .zip(&texts)
        .map(|(n, bytes)| Put { statement: id(2 * n + 1), row: id(2 * n), first_held: n, bytes })
        .collect();
    s.put(&puts).unwrap();
}

/// What the index's file has on the disk, and its length, in bytes. It can have holes.
fn size(dir: &Path) -> (u64, u64) {
    let m = std::fs::metadata(dir.join("index")).unwrap();
    (m.blocks() * 512, m.len())
}

fn io() -> (f64, f64) {
    let s = std::fs::read_to_string("/proc/self/io").unwrap();
    let of = |name| s.lines().find_map(|l| l.strip_prefix(name)).unwrap().trim().parse().unwrap();
    (of("syscr:"), of("wchar:"))
}

/// What a size is for each row at some counts, the worst of all, and the largest step from one batch to the next.
fn grow(name: &str, rows: u64, batch: u64, cache: usize, flush_every: u32, opens: u64) -> std::path::PathBuf {
    let dir = StdFiles::new(&format!("grown-{name}")).dir;
    let mut s = open(&dir, cache, flush_every);
    let (t, before) = (Instant::now(), io());
    let (mut last, mut step, mut worst, mut say) = ((0, 0), [(0, 0); 2], [(0, 0); 2], 1000);
    println!("{name}: {batch} in a put, a flush every {flush_every}, a cache of {} KB", cache >> 10);
    for from in (0..rows).step_by(batch as usize) {
        put(&s, from, batch);
        let n = from + batch;
        let (on_disk, len) = size(&dir);
        for (i, (now, last)) in [(on_disk, last.0), (len, last.1)].into_iter().enumerate() {
            step[i] = step[i].max((now.saturating_sub(last), n));
            if n >= 2000 {
                worst[i] = worst[i].max((now / n, n));
            }
        }
        last = (on_disk, len);
        if n >= say {
            println!(
                "  {n:>8} rows: {:>7} KB on the disk, {:>5} a row; its length {:>7} KB",
                on_disk >> 10,
                on_disk / n,
                len >> 10
            );
            say = say * 3 / 2;
        }
        if opens > 0 && n.is_multiple_of((rows / opens).max(1)) {
            s.close().unwrap();
            s = open(&dir, cache, flush_every);
        }
    }
    let after = io();
    for (i, what) in ["on the disk", "in length"].iter().enumerate() {
        println!(
            "  {what}: the most for a row {} bytes, at {} rows; the largest step {} KB, at {} rows",
            worst[i].0,
            worst[i].1,
            step[i].0 >> 10,
            step[i].1
        );
    }
    println!("  {:.1} KB written for a row, {:.1?}", (after.1 - before.1) / rows as f64 / 1024.0, t.elapsed());
    s.close().unwrap();
    println!("  closed: {} KB on the disk, its length {} KB", size(&dir).0 >> 10, size(&dir).1 >> 10);
    dir
}

/// Reads by an index of a small cache, in calls to the system for each.
fn reads(name: &str, dir: &Path, rows: u64) {
    let s = open(dir, 1 << 20, 64);
    let mut r = Rng(shifted(3));
    let mut each = |what: &str, times: u64, f: &mut dyn FnMut(u64)| {
        (0..times).for_each(|_| f(r.to(rows)));
        let (t, before) = (Instant::now(), io());
        (0..times).for_each(|_| f(r.to(rows)));
        let (t, after) = (t.elapsed().as_secs_f64(), io());
        print!("; {what} {:.2} reads, {:.0} us", (after.0 - before.0) / times as f64, t / times as f64 * 1e6);
    };
    print!("{name}, read with a cache of 1 MB");
    each("held", 10_000, &mut |n| assert!(s.held(&id(2 * n + 1)).unwrap().is_some()));
    each("row", 5_000, &mut |n| assert!(!s.row(&id(2 * n)).unwrap().is_empty()));
    each("newest 50 of a key", 500, &mut |n| {
        assert!(!s.under(&Shape.read(&n.to_be_bytes()).keys[1], 50).unwrap().is_empty());
    });
    let mut next = rows;
    each("put of one", 640, &mut |_| {
        put(&s, next, 1);
        next += 1;
    });
    println!();
}

#[test]
#[ignore = "a measurement"]
fn one_long_run_and_grown() {
    let rows = env("ROWS", 200_000) / 256 * 256;
    let cache = env("CACHE_KB", 8192) as usize * 1024;
    let moved = grow("moved", rows, env("BATCH", 256), cache, 64, 0);
    let grown = grow("grown", rows, 1, cache, 64, 100);
    reads("moved", &moved, rows);
    reads("grown", &grown, rows);
    for dir in [moved, grown] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// The long run alone, with other flushes and caches.
#[test]
#[ignore = "a measurement"]
fn a_long_run() {
    let rows = env("ROWS", 200_000) / 256 * 256;
    for (cache, flush_every) in
        [(8192, 64), (8192, 16), (8192, 4), (8192, 1), (1024, 64), (1024, 4), (1024, 1), (65536, 4)]
    {
        let only = env("ONLY", 0);
        if only == 0 || only == cache * 1000 + u64::from(flush_every) {
            let dir = grow("moved", rows, env("BATCH", 256), cache as usize * 1024, flush_every, 0);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}

/// A copy that is killed is gone on with: what the next open reads again, by how often the index was flushed.
#[test]
#[ignore = "a measurement"]
fn a_copy_that_was_killed() {
    let rows = env("ROWS", 100_000) / 256 * 256;
    for flush_every in [64, 8, 4, 1] {
        let dir = StdFiles::new("killed").dir;
        let t = Instant::now();
        let s = open(&dir, 1 << 20, flush_every);
        (0..rows).step_by(256).for_each(|n| put(&s, n, 256));
        s.flush().unwrap();
        // one put short of the next flush: the most that can be behind
        (0..u64::from(flush_every) - 1).for_each(|n| put(&s, rows + n * 256, 256));
        let made = t.elapsed();
        let copy = StdFiles::new("killed-copy").dir;
        for f in std::fs::read_dir(&dir).unwrap() {
            let f = f.unwrap();
            if f.metadata().unwrap().is_file() {
                std::fs::copy(f.path(), copy.join(f.file_name())).unwrap();
            }
        }
        let t = Instant::now();
        drop(open(&copy, 1 << 20, flush_every));
        println!(
            "a flush every {flush_every} puts of 256: {rows} rows in {made:.1?}; killed with {} rows behind, the open takes {:.0?}",
            (flush_every - 1) * 256,
            t.elapsed()
        );
        drop(s);
        for dir in [dir, copy] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}
