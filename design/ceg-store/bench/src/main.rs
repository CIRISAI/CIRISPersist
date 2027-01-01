//! `bench.sh` and `powercut.sh` run this. Phases: load, open, read, erase; workload and powercut (`powercut.rs`).
mod ceg;
#[allow(dead_code)]
mod engines;
mod powercut;
mod rows;

use rows::*;
use std::{
    collections::BTreeSet,
    fs,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::Instant,
};

pub trait Store {
    /// All of `rows`, or none; safe when it returns (as far as the store promises that).
    fn put(&mut self, rows: &[Row]);
    /// A statement's bytes. Empty where they are erased.
    fn get(&mut self, id: &Id) -> Option<Vec<u8>>;
    /// Reads the bytes of the newest rows under a key; how many bytes.
    fn newest(&mut self, k: &Key, limit: usize) -> usize;
    fn namers(&mut self, id: &Id) -> usize;
    /// Every row under a key with what it names, no statement read: (rows, names).
    fn graph(&mut self, k: &Key) -> (usize, usize);
    fn erase(&mut self, id: &Id);
    fn close(self: Box<Self>) {}
}

pub fn open(kind: &str, d: &Path) -> Box<dyn Store> {
    let every = std::env::var("INDEX_EVERY").ok().and_then(|x| x.parse().ok()).unwrap_or(1000);
    match kind {
        "ceg+memory" => Box::new(ceg::Ceg::open(d, ceg::Memory::default(), every)),
        #[cfg(feature = "redb")]
        "ceg+redb" => Box::new(ceg::Ceg::open(d, ceg::in_redb::InRedb::open(d), every)),
        #[cfg(feature = "sqlite")]
        "ceg+sqlite" => Box::new(ceg::Ceg::open(d, ceg::in_sqlite::InSqlite::open(d), every)),
        #[cfg(feature = "sqlite")]
        "sqlite-today" => Box::new(engines::sqlite::Today::open(d)),
        #[cfg(feature = "sqlite")]
        "sqlite-slim-normal" => Box::new(engines::sqlite::Slim::open(d, "NORMAL")),
        #[cfg(feature = "sqlite")]
        "sqlite-slim-full" => Box::new(engines::sqlite::Slim::open(d, "FULL")),
        #[cfg(feature = "redb")]
        "redb" => Box::new(engines::in_redb::Redb::open(d)),
        #[cfg(feature = "lmdb")]
        "lmdb" => Box::new(engines::lmdb::Lmdb::open(d)),
        #[cfg(feature = "fjall")]
        "fjall" => Box::new(engines::in_fjall::Fjall::open(d)),
        _ => panic!("no store {kind} in this build"),
    }
}

/// Bytes handed to `write`, and bytes sent to the disk.
fn io() -> (u64, u64) {
    let s = fs::read_to_string("/proc/self/io").unwrap();
    let get = |k: &str| s.lines().find(|l| l.starts_with(k)).unwrap().split(' ').next_back().unwrap().parse().unwrap();
    (get("wchar"), get("write_bytes"))
}
/// This process's own memory, in MB (file pages the system caches are not in it).
fn memory() -> f64 {
    let s = fs::read_to_string("/proc/self/status").unwrap();
    let l = s.lines().find(|l| l.starts_with("RssAnon")).unwrap();
    l.split_whitespace().nth(1).unwrap().parse::<f64>().unwrap() / 1024.0
}
pub fn files(d: &Path) -> Vec<PathBuf> {
    let mut v = vec![];
    for e in fs::read_dir(d).unwrap().flatten() {
        match e.path() {
            p if p.is_dir() => v.extend(files(&p)),
            p => v.push(p),
        }
    }
    v
}
/// Which of the rows `of` still have their text in `file`.
pub fn text_left(file: &Path, of: &[u64]) -> BTreeSet<u64> {
    let (b, tag) = (fs::read(file).unwrap(), b"MARK-");
    let at = (0..b.len().saturating_sub(17)).filter(|i| b[*i] == b'M' && b[*i..].starts_with(tag));
    at.filter_map(|i| std::str::from_utf8(&b[i + 5..i + 17]).ok()?.parse().ok()).filter(|n| of.contains(n)).collect()
}
/// Drop the system's cached pages of the store, as after a restart.
fn forget_pages(d: &Path) {
    for f in files(d) {
        let f = fs::File::open(f).unwrap();
        f.sync_all().unwrap();
        // SAFETY: advice about an open file
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }
}

/// Store the rows `from..to`, `batch` to a commit.
fn load(kind: &str, d: &Path, from: u64, to: u64, batch: u64) {
    fs::create_dir_all(d).unwrap();
    let mut s = open(kind, d);
    let (mut us, mut body, before) = (vec![], 0, io());
    let mut i = from;
    while i < to {
        let rows: Vec<Row> = (i..(i + batch).min(to)).map(row).collect();
        body += rows.iter().map(|r| r.bytes.len()).sum::<usize>();
        let t = Instant::now();
        s.put(&rows);
        us.push(t.elapsed().as_secs_f64() * 1e6 / rows.len() as f64);
        i += batch;
    }
    s.close();
    let (after, rows) = (io(), (to - from) as f64);
    us.sort_by(f64::total_cmp);
    let size: u64 = files(d).iter().map(|f| fs::metadata(f).unwrap().len()).sum();
    println!(
        "{kind:18} {} rows, {batch:2} to a commit: {:6.0} us a row (half under {:5.0}, 99% under {:6.0}) | writes {:6.1} KB a row, {:4.1} times its {:.1} KB; to disk {:6.1} KB | size {:.0} MB",
        to - from,
        us.iter().sum::<f64>() / us.len() as f64,
        us[us.len() / 2],
        us[us.len() * 99 / 100],
        (after.0 - before.0) as f64 / rows / 1024.0,
        (after.0 - before.0) as f64 / body as f64,
        body as f64 / rows / 1024.0,
        (after.1 - before.1) as f64 / rows / 1024.0,
        size as f64 / 1e6
    );
}

fn open_cold(kind: &str, d: &Path, n: u64) {
    forget_pages(d);
    let (m, t) = (memory(), Instant::now());
    let mut s = open(kind, d);
    let opened = t.elapsed().as_secs_f64() * 1e3;
    assert!(s.get(&id_of(n / 2)).is_some());
    let first = t.elapsed().as_secs_f64() * 1e3;
    println!(
        "{kind:18} opens {n} rows in {opened:.1} ms, first row after {first:.1} ms, memory {:.1} MB",
        memory() - m
    );
}

fn read(kind: &str, d: &Path, n: u64) {
    let mut s = open(kind, d);
    let mut r = Rng(7);
    let mut time = |times: u64, f: &mut dyn FnMut(&mut dyn Store, &mut Rng) -> usize| {
        (0..times / 10).for_each(|_| _ = f(s.as_mut(), &mut r));
        let t = Instant::now();
        let read: usize = (0..times).map(|_| f(s.as_mut(), &mut r)).sum();
        assert!(read > 0);
        t.elapsed().as_secs_f64() * 1e6 / times as f64
    };
    let by_id = time(20_000, &mut |s, r| s.get(&id_of(r.next() % n)).unwrap().len());
    let newest = time(2_000, &mut |s, r| s.newest(&key(ROOM, r.skewed(ROOMS)), 50));
    let namers = time(20_000, &mut |s, r| 1 + s.namers(&id_of(r.next() % n)));
    let graph = time(20, &mut |s, _| s.graph(&key(ROOM, 0)).0);
    let rows = s.graph(&key(ROOM, 0)).0;
    println!(
        "{kind:18} by id {by_id:.1} us | newest 50 of a room {newest:.0} us | who names it {namers:.1} us | graph of the largest room ({rows} rows) {:.2} ms | memory {:.1} MB",
        graph / 1e3,
        memory()
    );
}

/// Erase fifty rows, close, and look for their text in every file.
fn erase(kind: &str, d: &Path, n: u64) {
    let of: Vec<u64> = (1..=50).map(|x| x * (n / 51)).collect();
    let t = Instant::now();
    let mut s = open(kind, d);
    of.iter().for_each(|i| s.erase(&id_of(*i)));
    s.close();
    let each = t.elapsed().as_secs_f64() * 1e3 / 50.0;
    let left: BTreeSet<u64> = files(d).iter().flat_map(|f| text_left(f, &of)).collect();
    println!("{kind:18} the text of {} of 50 erased rows is still in the files | {each:.1} ms each", left.len());
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (phase, kind, at) = (&a[0][..], &a[1][..], Path::new(&a[2]));
    let n = |i: usize| a[i].parse::<u64>().unwrap();
    match phase {
        "load" => load(kind, at, n(3), n(4), n(5)),
        "open" => open_cold(kind, at, n(3)),
        "read" => read(kind, at, n(3)),
        "erase" => erase(kind, at, n(3)),
        "workload" => powercut::workload(kind, at),
        "powercut" => powercut::powercut(kind, at, n(3)),
        _ => panic!("no phase {phase}"),
    }
}
