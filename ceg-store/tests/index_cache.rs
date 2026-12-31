//! What the size of the index's cache does: that it is used, and what it costs.
//!
//! The measurement, on a store of `ROWS` (100,000) rows in a real folder, each size in a process of its own:
//!
//! ```text
//! cargo test --release --test index_cache -- --ignored --nocapture
//! ```
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    files::Files,
    index::{Commit, Index, RedbIndex, CACHE},
    sim::SimFiles,
    types::{At, Entry, Id, Position, Reading},
};
use index_common::Rng;

fn id(n: u64) -> Id {
    let mut r = Rng(n);
    let mut id = [0; 32];
    id.chunks_mut(8).for_each(|c| c.copy_from_slice(&r.next().to_be_bytes()));
    id
}

/// An index of this many rows, some 600 bytes in redb's pages for each.
fn fill<F: Files>(index: &mut RedbIndex<F>, rows: u64) {
    for from in (0..rows).step_by(500) {
        let entry = |n: u64| Entry {
            number: n + 1,
            statement: id(2 * n + 1),
            row: id(2 * n),
            first_held: n,
            at: At { segment: 1, offset: n as u32, len: 100 },
            reading: Reading {
                names: vec![id(2 * n.saturating_sub(7))],
                keys: (0..3).map(|k| [(k * 50 + n % 50) as u8; 16]).collect(),
                ..Reading::default()
            },
        };
        let covers = Position { segment: 1, offset: (from + 500) as u32 };
        index.add(&Commit { entries: (from..from + 500).map(entry).collect(), covers, ..Commit::default() }).unwrap();
    }
    index.flush().unwrap();
}

/// Every row by the id of its statement.
fn read_all<F: Files>(index: &RedbIndex<F>, rows: u64) {
    (0..rows).for_each(|n| assert_eq!(index.statement(&id(2 * n + 1)).unwrap().unwrap().number, n + 1));
}

/// What is in the cache is not read from the file again. All of this index fits into the default.
#[test]
fn a_small_cache_reads_again_and_the_default_does_not() {
    const ROWS: u64 = 4000;
    let files = SimFiles::new();
    fill(&mut RedbIndex::open(files.clone()).unwrap(), ROWS);
    assert!((1 << 20..CACHE).contains(&files.disk().0["index"].len()));
    let reads_again = |index: RedbIndex<SimFiles>| {
        read_all(&index, ROWS);
        let before = files.reads();
        read_all(&index, ROWS);
        files.reads() - before
    };
    let same = [reads_again(RedbIndex::open(files.clone()).unwrap()), {
        reads_again(RedbIndex::open_with_cache(files.clone(), CACHE).unwrap())
    }];
    assert_eq!(same, [0, 0], "with the default nothing is read twice");
    assert_eq!(reads_again(RedbIndex::open_with_cache(files.clone(), usize::MAX).unwrap()), 0);
    let mut before = u64::MAX;
    for cache in [0, 64 << 10] {
        let again = reads_again(RedbIndex::open_with_cache(files.clone(), cache).unwrap());
        println!("cache {cache}: {again} blocks read again for {ROWS} rows");
        assert!(again > 0 && again < before, "a larger cache reads less again");
        before = again;
    }
}

/// The memory a process has of its own, not of files, in KB.
#[cfg(target_os = "linux")]
fn own_memory() -> i64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = s.lines().find_map(|l| l.strip_prefix("RssAnon:")).unwrap();
    line.split_whitespace().next().unwrap().parse().unwrap()
}

#[cfg(target_os = "linux")]
mod in_a_process_of_its_own {
    use super::*;
    use ceg_store::{
        files::SystemFiles,
        store::{Settings, Store},
        types::{Key, Put, Rule},
        Result,
    };
    use index_common::{env, StdFiles};
    use std::{path::Path, process::Command, sync::Arc, time::Instant};

    /// How often this process has read from a file, and the bytes that it has written.
    fn io() -> (f64, f64) {
        let s = std::fs::read_to_string("/proc/self/io").unwrap();
        let of = |name| s.lines().find_map(|l| l.strip_prefix(name)).unwrap().trim().parse().unwrap();
        (of("syscr:"), of("wchar:"))
    }

    /// Run a test of this file by itself, with these variables. What it said.
    fn run(test: &str, vars: &[(&str, String)]) -> String {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--ignored", "--nocapture", "--exact", &format!("in_a_process_of_its_own::{test}")]);
        let out = c.envs(vars.iter().cloned()).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    const ROWS: u64 = 40_000;

    /// The memory after many reads is bounded by the cache.
    #[test]
    fn a_small_cache_holds_little_memory() {
        let dir = StdFiles::new("cache").dir;
        fill(&mut RedbIndex::open(SystemFiles::new(&dir).unwrap()).unwrap(), ROWS);
        let grew = |cache: usize| -> i64 {
            let vars = [("CACHE_IS", cache.to_string()), ("CACHE_DIR", dir.to_string_lossy().into())];
            let said = run("the_reader", &vars);
            said.lines().find_map(|l| l.strip_prefix("grew ")).unwrap().parse().unwrap()
        };
        let (small, default) = (grew(64 << 10), grew(CACHE));
        println!("after {ROWS} reads: {small} KB more with a cache of 64 KB, {default} KB with the default");
        const BOUND: i64 = 2 << 10;
        assert!(small < BOUND, "{small} KB");
        assert!(default > BOUND, "the bound says nothing: {default} KB");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[ignore = "started by the one above"]
    fn the_reader() {
        let Ok(dir) = std::env::var("CACHE_DIR") else { return };
        let files = SystemFiles::new(dir).unwrap();
        let index = RedbIndex::open_with_cache(files, env("CACHE_IS", 0) as usize).unwrap();
        let before = own_memory();
        read_all(&index, ROWS);
        println!("\ngrew {}", own_memory() - before);
    }

    // ---- the measurement

    /// Four keys, two of them in order of row id too, one to three names, most of them of new rows.
    struct Measured;

    impl Rule for Measured {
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
            let mut r = Rng(n ^ 7);
            let names = (0..1 + r.to(3)).map(|_| n.saturating_sub(1 + r.to(60))).map(|n| id(2 * n)).collect();
            Reading {
                names,
                keys: vec![signer, room, key(3, 60), key(4, 800)],
                by_row: vec![signer],
                room: Some((room, (n % 40) as u16)),
            }
        }
    }

    fn text(n: u64) -> Vec<u8> {
        let mut r = Rng(n);
        let mut b = n.to_be_bytes().to_vec();
        b.extend((0..560).flat_map(|_| r.next().to_be_bytes()));
        b
    }

    type OnDisk = Store<SystemFiles, RedbIndex<SystemFiles>, Measured>;

    fn open(dir: &Path, cache: usize) -> Result<OnDisk> {
        let index = || RedbIndex::open_with_cache(SystemFiles::new(dir)?, cache);
        Ok(Store::open(Arc::new(SystemFiles::new(dir)?), index, Measured, Settings::default())?.0)
    }

    fn put(s: &OnDisk, from: u64, many: u64) {
        let texts: Vec<_> = (from..from + many).map(text).collect();
        let puts: Vec<_> = (from..)
            .zip(&texts)
            .map(|(n, bytes)| Put { statement: id(2 * n + 1), row: id(2 * n), first_held: n, bytes })
            .collect();
        s.put(&puts).unwrap();
    }

    #[test]
    #[ignore = "a measurement"]
    fn what_each_size_gives() {
        let rows = env("ROWS", 100_000);
        let dir = StdFiles::new("sizes").dir;
        let s = open(&dir, 1 << 30).unwrap();
        (0..rows).step_by(100).for_each(|n| put(&s, n, 100));
        s.close().unwrap();
        println!("{rows} rows; the index's file has {} KB", std::fs::metadata(dir.join("index")).unwrap().len() >> 10);
        let mut next = rows;
        for cache in [0, 16 << 10, 64 << 10, 256 << 10, 1 << 20, 8 << 20, 32 << 20] {
            let vars = [("CACHE_IS", cache), ("CACHE_NEXT", next as usize), ("CACHE_ROWS", rows as usize)];
            let mut vars: Vec<_> = vars.map(|(k, v)| (k, v.to_string())).into();
            vars.push(("CACHE_DIR", dir.to_string_lossy().into()));
            let said = run("one_size", &vars);
            print!(
                "{}",
                said.lines().filter(|l| l.starts_with("cache ")).map(|l| format!("{l}\n")).collect::<String>()
            );
            next += 2 * PUTS;
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// What the index alone writes for a put of one row, how much of it at the flush, and for what.
    #[test]
    #[ignore = "a measurement"]
    fn what_a_put_writes_to_the_index() {
        let rows = env("ROWS", 100_000);
        type Change = fn(&mut Reading);
        let readings: [(&str, Change); 5] = [
            ("all", |_| ()),
            ("without the names", |r| r.names.clear()),
            ("without the four keys", |r| r.keys.clear()),
            ("without the key by row", |r| r.by_row.clear()),
            ("with nothing read of it", |r| *r = Reading::default()),
        ];
        let sizes = [(8 << 20, 1), (8 << 20, 64), (8 << 20, 1024), (32 << 20, 1024), (64 << 10, 64)];
        let runs = sizes.iter().map(|&(cache, every)| (cache, every, 0));
        for (cache, every, change) in runs.chain((1..5).map(|c| (8 << 20, 64, c))) {
            let files = StdFiles::new("put");
            let mut index = RedbIndex::open_with_cache(files.clone(), 1 << 30).unwrap();
            let commit = |from: u64, many: u64, change: Change| Commit {
                entries: (from..from + many)
                    .map(|n| {
                        let mut reading = Measured.read(&n.to_be_bytes());
                        change(&mut reading);
                        let at = At { segment: 1, offset: n as u32, len: 100 };
                        Entry { number: n + 1, statement: id(2 * n + 1), row: id(2 * n), first_held: n, at, reading }
                    })
                    .collect(),
                covers: Position { segment: 1, offset: (from + many) as u32 },
                ..Commit::default()
            };
            for n in (0..rows).step_by(100) {
                index.add(&commit(n, 100, readings[0].1)).unwrap();
                if n % 6400 == 0 {
                    index.flush().unwrap();
                }
            }
            index.flush().unwrap();
            drop(index);
            let mut index = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
            let (puts, mut in_add, mut in_flush) = (every.max(64) * 4, 0, 0);
            for n in 0..puts {
                let before = files.io()[1];
                index.add(&commit(rows + n, 1, readings[change].1)).unwrap();
                let added = files.io()[1];
                if (n + 1) % every == 0 {
                    index.flush().unwrap();
                }
                in_add += added - before;
                in_flush += files.io()[1] - added;
            }
            let kb = |b: u64| b as f64 / 1024.0 / puts as f64;
            println!(
                "cache {} KB, a flush every {every} puts, {}: {:.1} KB for a put, {:.1} of them at the flush",
                cache >> 10,
                readings[change].0,
                kb(in_add + in_flush),
                kb(in_flush)
            );
            drop(index);
            std::fs::remove_dir_all(&files.dir).unwrap();
        }
    }

    const PUTS: u64 = 1000;

    #[test]
    #[ignore = "started by the one above"]
    fn one_size() {
        let Ok(dir) = std::env::var("CACHE_DIR") else { return };
        let (cache, rows, next) = (env("CACHE_IS", 0), env("CACHE_ROWS", 0), env("CACHE_NEXT", 0));
        let before = own_memory();
        let s = open(Path::new(&dir), cache as usize).unwrap();
        let mut r = Rng(index_common::shifted(cache));
        // the first of each is to warm it
        let mut each = |what: &str, times: u64, f: &mut dyn FnMut(u64)| {
            (0..times).for_each(|_| f(r.to(rows)));
            let (t, before) = (Instant::now(), io());
            (0..times).for_each(|_| f(r.to(rows)));
            let (t, after, times) = (t.elapsed().as_secs_f64(), io(), times as f64);
            let (read, wrote) = ((after.0 - before.0) / times, (after.1 - before.1) / times / 1024.0);
            print!("; {what}: {:.0} a second, {read:.2} reads", times / t);
            if wrote > 0.1 {
                print!(" and {wrote:.0} KB written");
            }
        };
        print!("\ncache {} KB", cache >> 10);
        each("held", 10_000, &mut |n| assert!(s.held(&id(2 * n + 1)).unwrap().is_some()));
        each("held, of the newest 500", 5_000, &mut |n| {
            assert!(s.held(&id(2 * (rows - 1 - n % 500) + 1)).unwrap().is_some());
        });
        each("a row with its text", 5_000, &mut |n| assert!(!s.row(&id(2 * n)).unwrap().is_empty()));
        each("the newest 50 of a key", 500, &mut |n| {
            assert!(!s.under(&Measured.read(&text(n)).keys[1], 50).unwrap().is_empty());
        });
        let read = own_memory() - before;
        let mut n = next;
        each("put", PUTS, &mut |_| {
            put(&s, n, 1);
            n += 1;
        });
        println!("; memory: {read} KB after the reads, {} KB after the puts", own_memory() - before);
    }
}
