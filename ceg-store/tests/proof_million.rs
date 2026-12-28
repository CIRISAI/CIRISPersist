//! Box 5 of step 1: a store of 1,000,000 rows opens in under 50 ms and under 16 MB of memory, at the index's own
//! cache of 8 MB. On Linux, on real files, in a process of its own for each open.
//!
//! ```text
//! DIR=<a new folder with room for 7 GB> cargo test --release --test proof_million -- \
//!     --ignored --nocapture --test-threads 1
//! ```
//!
//! `ROWS` and `SIZE` (of a statement, 4500) can be given. The store is made once
//! and used by the three tests; the last one takes it away.
//!
//! **Memory** is what the system says of the whole process: `VmHWM` in `/proc/self/status`, the most that was
//! resident, with the binary's own pages; it is set back (`/proc/self/clear_refs`) before the store is opened.
//! `RssAnon` is what the process allocated. The system's cache of the files is in neither, and is dropped before
//! each open where that is allowed.
#![cfg(all(feature = "redb", target_os = "linux"))]
use ceg_store::{
    files::SystemFiles,
    index::RedbIndex,
    sim::Rng,
    store::{Settings, Store, Text},
    types::{Id, Key, Put, Reading, Rule},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Instant,
};

fn env(name: &str, or: u64) -> u64 {
    std::env::var(name).map_or(or, |v| v.parse().unwrap())
}

fn id(n: u64) -> Id {
    let mut r = Rng(n);
    let mut id = [0; 32];
    id.chunks_mut(8).for_each(|c| c.copy_from_slice(&r.next().to_be_bytes()));
    id
}
fn key(kind: u8, n: u64) -> Key {
    let mut k = [kind; 16];
    k[8..].copy_from_slice(&Rng(n).next().to_be_bytes());
    k
}

/// The rows of the design's measurements, as in `index_measure.rs`: 1 to 3 names, most of them recent; four keys
/// and a room, a few of which make most of the rows. A statement begins with its number.
struct Shape;

impl Rule for Shape {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, b: &[u8]) -> Reading {
        let n = b.get(..8).and_then(|b| b.try_into().ok()).map_or(0, u64::from_be_bytes);
        let mut r = Rng(n ^ 0xABCD);
        let skewed = |r: &mut Rng, n: f64| (n.powf((r.next() >> 11) as f64 / (1u64 << 53) as f64) - 1.0) as u64;
        let names = (0..1 + r.below(3)).map(|_| match r.below(10) {
            0..=5 => n.saturating_sub(1 + r.below(50)),
            6..=7 => n.saturating_sub(1) / 500 * 500,
            _ => r.below(n + 1),
        });
        let names = names.map(|n| id(2 * n)).collect();
        let family = skewed(&mut r, 60.0);
        let (signer, subject, room) = (skewed(&mut r, 300.0), skewed(&mut r, 800.0), skewed(&mut r, 120.0));
        Reading {
            names,
            keys: vec![key(1, family), key(2, signer), key(3, subject), key(4, room << 8 | family)],
            room: Some((key(5, room), family as u16)),
        }
    }
}

fn statement(n: u64, size: u64) -> Vec<u8> {
    let mut r = Rng(!n);
    let mut b = n.to_be_bytes().to_vec();
    while (b.len() as u64) < size {
        b.extend(r.next().to_be_bytes());
    }
    b.truncate(size.max(8) as usize);
    b
}

fn put<'a>(n: u64, bytes: &'a [u8]) -> Put<'a> {
    Put { statement: id(2 * n + 1), row: id(2 * n), first_held: 1_800_000_000_000 + n, bytes }
}

fn make(folder: &Path, rows: u64, size: u64) {
    let t = Instant::now();
    // made with a large cache, since only what follows is measured
    let index = || RedbIndex::open_with_cache(SystemFiles::new(folder)?, 2 << 30);
    let files = Arc::new(SystemFiles::new(folder).unwrap());
    let (s, _) = Store::open(files, index, Shape, Settings::default()).unwrap();
    for from in (0..rows).step_by(1000) {
        let all: Vec<_> = (from..rows.min(from + 1000)).map(|n| (n, statement(n, size))).collect();
        s.put(&all.iter().map(|(n, b)| put(*n, b)).collect::<Vec<_>>()).unwrap();
    }
    s.close().unwrap();
    let mb = |name: &str| fs::metadata(folder.join(name)).map_or(0, |m| m.len() >> 20);
    let log: u64 = (1..1000).map(|n| mb(&format!("log-{n:08}"))).sum();
    println!("{rows} rows of {size} bytes in {:.0?}: the log {log} MB, the index {} MB", t.elapsed(), mb("index"));
}

/// KB: the most that was resident, and what is allocated now.
fn memory() -> [u64; 2] {
    let s = fs::read_to_string("/proc/self/status").unwrap();
    let kb = |name: &str| {
        s.lines().find_map(|l| l.strip_prefix(name)).unwrap().split_whitespace().next().unwrap().parse().unwrap()
    };
    [kb("VmHWM:"), kb("RssAnon:")]
}

/// Not a test of its own: the process that opens the store. It says `name number` for each thing it measures.
#[test]
fn the_process_that_opens() {
    let Ok(folder) = std::env::var("CEG_OPEN_THIS") else { return };
    let (rows, size, behind) = (env("ROWS", 0), env("SIZE", 0), env("BEHIND", 0));
    let _ = fs::write("/proc/self/clear_refs", "5");
    let before = memory();
    let t = Instant::now();
    let (s, opening) = Store::open_folder(&folder, Shape, Settings::default()).unwrap();
    let took = t.elapsed();
    let opened = memory();
    let say = |what: &str, n: u128| println!("\nsaid {what} {n}");
    say("made_again", opening.index_made_again.into());
    say("open_us", took.as_micros());
    say("before_kb", before[0].into());
    say("opened_kb", opened[0].into());
    say("opened_anon_kb", opened[1].into());

    let mut r = Rng(behind + 1);
    let t = Instant::now();
    for _ in 0..20_000 {
        let n = r.below(rows);
        let voices = s.row(&id(2 * n)).unwrap();
        assert!(voices.len() == 1 && voices[0].text == Text::Whole(statement(n, size)), "row {n}");
    }
    say("row_us", t.elapsed().as_micros() / 20_000);
    say("reads_kb", memory()[0].into());
    let t = Instant::now();
    let newest = s.under(&key(4, 1 << 8 | 1), 50).unwrap();
    assert!(!newest.is_empty());
    say("newest_us", t.elapsed().as_micros());
    if behind > 0 {
        s.flush().unwrap();
        // rows one by one, none of them in the index's file when the process dies
        let t = Instant::now();
        for n in rows..rows + behind {
            s.put(&[put(n, &statement(n, size))]).unwrap();
        }
        say("put_us", t.elapsed().as_micros() / u128::from(behind));
        say("puts_kb", memory()[0].into());
    }
    // as a killed process: nothing is closed
    std::process::exit(0);
}

/// Open it in a process of its own; what that says.
fn open(folder: &Path, rows: u64, size: u64, behind: u64) -> impl Fn(&str) -> u64 {
    let dropped = fs::write("/proc/sys/vm/drop_caches", "1").is_ok();
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_process_that_opens", "--nocapture"])
        .env("CEG_OPEN_THIS", folder)
        .envs([("ROWS", rows), ("SIZE", size), ("BEHIND", behind)].map(|(n, v)| (n, v.to_string())))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = String::from_utf8(out.stdout).unwrap();
    let said: Vec<_> = out.lines().filter_map(|l| l.strip_prefix("said ")).collect();
    println!("  {}{}", said.join(", "), if dropped { "" } else { " (the system's cache was not dropped)" });
    let said: Vec<(String, u64)> = said
        .iter()
        .map(|l| l.split_once(' ').map(|(name, n)| (name.to_owned(), n.parse().unwrap())).unwrap())
        .collect();
    move |name| said.iter().find(|s| s.0 == name).unwrap_or_else(|| panic!("nothing said of {name}")).1
}

/// Under 50 ms, and under 16 MB also after 20,000 reads, each time a little differently: `leave` rows are put one by one by the process
/// before, and are not in the index's file when it dies.
fn opens(what: &str, folder: &Path, held: &mut u64, size: u64, leave: u64) {
    // the first one only leaves them
    if leave > 0 {
        open(folder, *held, size, leave)("open_us");
        *held += leave;
    }
    println!("{what}:");
    let mut all = vec![];
    for _ in 0..5 {
        all.push(open(folder, *held, size, leave));
        *held += leave;
    }
    let most = |name: &str| all.iter().map(|o| o(name)).max().unwrap();
    let mut took: Vec<u64> = all.iter().map(|o| o("open_us")).collect();
    took.sort_unstable();
    println!("  opened in {took:?} us; at most {} KB, and {} KB after reads", most("opened_kb"), most("reads_kb"));
    assert_eq!(most("made_again"), 0);
    let memory = most("opened_kb").max(most("reads_kb"));
    assert!(memory < 16 << 10, "{memory} KB");
    // the middle one: other work on this machine makes one of them slow
    assert!(took[2] < 50_000, "{what}: {} us", took[2]);
}

/// The store of `ROWS` rows, made once for all the tests that want it, and how many rows it has.
fn big() -> (PathBuf, u64, u64) {
    let folder = std::env::var("DIR").map_or_else(|_| std::env::temp_dir().join("ceg-million"), PathBuf::from);
    let (rows, size) = (env("ROWS", 1_000_000), env("SIZE", 4500));
    let says = folder.with_extension("made");
    if let Ok(held) = fs::read_to_string(&says) {
        return (folder, held.trim().parse().unwrap(), size);
    }
    let _ = fs::remove_dir_all(&folder);
    make(&folder, rows, size);
    fs::write(says, rows.to_string()).unwrap();
    (folder, rows, size)
}

#[test]
fn a_small_one_opens_quickly() {
    let folder = std::env::temp_dir().join(format!("ceg-million-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    make(&folder, 20_000, 300);
    let mut held = 20_000;
    opens("after a close", &folder, &mut held, 300, 0);
    opens("killed with 10 rows not in the index", &folder, &mut held, 300, 10);
    fs::remove_dir_all(&folder).unwrap();
}

#[test]
#[ignore = "takes 7 GB and minutes: see the top"]
fn a_million_rows() {
    let (folder, mut held, size) = big();
    opens("after a close", &folder, &mut held, size, 0);
}

/// 255 is the most that `flush_every` lets the index be behind.
#[test]
#[ignore = "takes 7 GB and minutes, and fails: the rows not in the index are read into it page by page"]
fn a_million_rows_after_a_kill() {
    let (folder, mut held, size) = big();
    for behind in [16, 64, 255] {
        let what = format!("killed with {behind} rows not in the index");
        let done = std::panic::catch_unwind(|| {
            let mut held = held;
            opens(&what, &folder, &mut held, size, behind);
        });
        held += 6 * behind;
        fs::write(folder.with_extension("made"), held.to_string()).unwrap();
        println!("  {}", if done.is_ok() { "that is within the target" } else { "that is NOT within the target" });
        if behind == 255 {
            assert!(done.is_ok());
        }
    }
}

/// What an index that is gone costs, once. Run it last: `DIR` is gone after it.
#[test]
#[ignore = "takes 7 GB and minutes"]
fn a_million_rows_without_the_index() {
    let (folder, held, size) = big();
    fs::remove_file(folder.join("index")).unwrap();
    println!("the index deleted:");
    assert_eq!(open(&folder, held, size, 0)("made_again"), 1);
    fs::remove_dir_all(&folder).unwrap();
    fs::remove_file(folder.with_extension("made")).unwrap();
}
