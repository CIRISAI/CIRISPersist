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
    files::{Durability, File, Files, SystemFiles},
    index::RedbIndex,
    sim::Rng,
    store::{Settings, Store, Text},
    types::{Id, Key, Put, Reading, Rule},
    Result,
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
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
            ..Reading::default()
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

/// What was done to the index's file or to the others, and how long it took.
#[derive(Default)]
struct Done {
    reads: u128,
    read_bytes: u128,
    reading: Duration,
    writes: u128,
    written: u128,
    writing: Duration,
    syncs: u128,
    syncing: Duration,
    /// Where the reads began.
    places: BTreeSet<u64>,
}

/// The system's files, counted: the index first, then the log.
#[derive(Clone)]
struct Counted(Arc<SystemFiles>, Arc<[Mutex<Done>; 2]>);
struct CountedFile(<SystemFiles as Files>::File, usize, Arc<[Mutex<Done>; 2]>);

impl Files for Counted {
    type File = CountedFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<CountedFile>> {
        Ok(self.0.open(name, create)?.map(|f| CountedFile(f, usize::from(name != "index"), self.1.clone())))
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
        self.0.durability()
    }
}

impl CountedFile {
    fn count<T>(&self, f: impl FnOnce() -> Result<T>, note: impl FnOnce(&mut Done, Duration)) -> Result<T> {
        let t = Instant::now();
        let done = f();
        note(&mut self.2[self.1].lock().unwrap(), t.elapsed());
        done
    }
}

impl File for CountedFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        let len = buf.len() as u128;
        self.count(
            || self.0.read_at(buf, at),
            |d, t| {
                (d.reads, d.read_bytes, d.reading) = (d.reads + 1, d.read_bytes + len, d.reading + t);
                d.places.insert(at);
            },
        )
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.count(
            || self.0.write_at(buf, at),
            |d, t| (d.writes, d.written, d.writing) = (d.writes + 1, d.written + buf.len() as u128, d.writing + t),
        )
    }
    fn sync(&self) -> Result<()> {
        self.count(|| self.0.sync(), |d, t| (d.syncs, d.syncing) = (d.syncs + 1, d.syncing + t))
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// Not a test of its own: a process that opens the store and says where the time went, then puts `BEHIND` rows with
/// the index flushed after every `FLUSH` of them, and says what that wrote.
#[test]
fn the_process_that_counts() {
    let Ok(folder) = std::env::var("CEG_COUNT_THIS") else { return };
    let (rows, size, behind) = (env("ROWS", 0), env("SIZE", 0), env("BEHIND", 0));
    let files = Counted(Arc::new(SystemFiles::new(&folder).unwrap()), Arc::default());
    let settings = Settings { flush_every: env("FLUSH", 256) as u32, ..Settings::default() };
    let say = |what: &str| {
        for (d, name) in files.1.iter().zip(["index", "log"]) {
            let d = std::mem::take(&mut *d.lock().unwrap());
            if let (Ok(file), "index") = (std::env::var("PLACES"), name) {
                let mut all = fs::read_to_string(&file).unwrap_or_default();
                d.places.iter().for_each(|p| all += &format!("{p}\n"));
                fs::write(file, all).unwrap();
            }
            println!(
                "\nsaid {what} {name}: {} reads ({} places, {} KB) {:.1} ms; {} writes ({} KB) {:.1} ms; {} syncs {:.1} ms",
                d.reads, d.places.len(), d.read_bytes >> 10, d.reading.as_secs_f64() * 1e3,
                d.writes, d.written >> 10, d.writing.as_secs_f64() * 1e3, d.syncs, d.syncing.as_secs_f64() * 1e3
            );
        }
    };
    let t = Instant::now();
    let index = RedbIndex::open(files.clone()).unwrap();
    println!("\nsaid the index alone {:.1} ms", t.elapsed().as_secs_f64() * 1e3);
    say("the index alone,");
    let (s, _) = Store::open(Arc::new(files.clone()), || Ok(index), Shape, settings).unwrap();
    println!("\nsaid all of the open {:.1} ms", t.elapsed().as_secs_f64() * 1e3);
    say("then the rest,");
    if behind > 0 {
        s.flush().unwrap();
        say("a flush,");
        let t = Instant::now();
        for n in rows..rows + behind {
            s.put(&[put(n, &statement(n, size))]).unwrap();
        }
        println!(
            "\nsaid {behind} puts, a flush after {}: {:.0} us each",
            settings.flush_every,
            t.elapsed().as_secs_f64() * 1e6 / behind as f64
        );
        say("they");
    }
    std::process::exit(0);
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
    say("damages", opening.damage.len() as u128);
    say("cut", opening.cut.into());
    if std::env::var("CLOSE_IT").is_ok() {
        s.close().unwrap();
        std::process::exit(0);
    }
    if std::env::var("ERASE_THE_LAST").is_ok() {
        assert_eq!(s.erase(&id(2 * (rows - 1))).unwrap(), 1);
        std::process::exit(0);
    }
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

/// As after a start of the machine. What is not on the disk yet cannot be dropped, so that goes first.
fn drop_the_cache() -> bool {
    let _ = Command::new("sync").status();
    fs::write("/proc/sys/vm/drop_caches", "1").is_ok()
}

/// A process that opens it and closes it, whatever the one before has left.
fn close(folder: &Path) {
    let done = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_process_that_opens", "--nocapture"])
        .env("CEG_OPEN_THIS", folder)
        .env("CLOSE_IT", "1")
        .output()
        .unwrap();
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
}

/// Open it in a process of its own; what that says.
fn open(folder: &Path, rows: u64, size: u64, behind: u64, cold: bool) -> impl Fn(&str) -> u64 {
    let dropped = cold && drop_the_cache();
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

/// Microseconds, for an open after a kill with nothing of the index in the system's memory: about 105 ms was measured
/// and taken as good enough. More than this is a change for the worse.
const AFTER_A_RESTART: u64 = 150_000;

/// Under 50 ms, and under 16 MB also after 20,000 reads, each time a little differently: `leave` rows are put one by one by the process
/// before, and are not in the index's file when it dies.
fn opens(what: &str, folder: &Path, held: &mut u64, size: u64, leave: u64, cold: bool) {
    // the first one only leaves them
    if leave > 0 {
        open(folder, *held, size, leave, cold)("open_us");
        *held += leave;
    }
    if leave == 0 {
        // another test may have killed the last one
        close(folder);
    }
    println!("{what}:");
    let mut all = vec![];
    for _ in 0..5 {
        all.push(open(folder, *held, size, leave, cold));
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
    let most = if cold && leave > 0 { AFTER_A_RESTART } else { 50_000 };
    assert!(took[2] < most, "{what}: {} us", took[2]);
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
    opens("after a close", &folder, &mut held, 300, 0, true);
    opens("killed with 10 rows not in the index", &folder, &mut held, 300, 10, true);
    fs::remove_dir_all(&folder).unwrap();
}

#[test]
#[ignore = "takes 7 GB and minutes: see the top"]
fn a_million_rows() {
    let (folder, mut held, size) = big();
    opens("after a close", &folder, &mut held, size, 0, true);
}

/// 63 is the most that `flush_every` lets the index be behind. A killed program on a machine that stays up has to be
/// within the target. After a power cut or a restart nothing of the index is in memory: see [`AFTER_A_RESTART`].
#[test]
#[ignore = "takes 7 GB and minutes"]
fn a_million_rows_after_a_kill() {
    let (folder, mut held, size) = big();
    let most = u64::from(Settings::default().flush_every) - 1;
    for (cold, behind) in [true, false].into_iter().flat_map(|c| [16, most].map(|b| (c, b))) {
        let machine = if cold { "the machine started again (150 ms are allowed)" } else { "the machine stayed up" };
        let what = format!("killed with {behind} rows not in the index, {machine}");
        opens(&what, &folder, &mut held, size, behind, cold);
        fs::write(folder.with_extension("made"), held.to_string()).unwrap();
    }
}

/// The last segment of the statements, and how long it is.
fn last_segment(folder: &Path) -> (PathBuf, u64) {
    let names = fs::read_dir(folder).unwrap().map(|f| f.unwrap().path());
    let last = names.filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("log-")).max().unwrap();
    let len = fs::metadata(&last).unwrap().len();
    assert!(len > 10_000, "a segment that has only begun");
    (last, len)
}

/// As a kill in the middle of a write leaves it: the first 3,000 bytes of a commit that was never confirmed, here those of the one before it.
///
/// They have to be the first. An end that does not begin as a statement does could be an erasure that was hurt, so the open reads every
/// statement to say it again (`a_million_rows_killed_in_an_erasure`); no kill in the middle of a statement leaves one.
fn tear(folder: &Path) {
    let (last, len) = last_segment(folder);
    let b = fs::read(&last).unwrap();
    let begins = |at: &usize| at.is_multiple_of(8) && b[*at..].starts_with(&[0xCE, 1]);
    let at = (0..=len as usize - 3000).rev().find(begins).expect("a statement");
    let f = fs::OpenOptions::new().append(true).open(&last).unwrap();
    std::io::Write::write_all(&mut &f, &b[at..at + 3000]).unwrap();
}

/// The last 1,000 bytes of a commit that was confirmed are gone. No kill does that: it is damage, and the open tells of it.
fn lose_the_end(folder: &Path) {
    let (last, len) = last_segment(folder);
    fs::OpenOptions::new().write(true).open(&last).unwrap().set_len(len - 1000).unwrap();
}

/// What each open does to the files, and how long it takes: after a close, after a kill, after a kill in the middle of a write, with the end of what was confirmed lost, and
/// after that once more, with the note of what the one before it found. For an end that is cut off the open writes what it found, the last commit
/// once more, the word that it was confirmed, and the cut, each with a sync.
///
/// Each line is one open, in a process of its own; `ROUNDS` of each, in turn. The one that counts is another than the one that is timed.
#[test]
#[ignore = "takes 7 GB and minutes"]
fn a_million_rows_with_a_torn_end() {
    let (folder, mut held, size) = big();
    let most = u64::from(Settings::default().flush_every) - 1;
    let mut all = std::collections::BTreeMap::<(&str, bool), Vec<[u64; 3]>>::new();
    // leaves so many rows that are not in the index, and dies
    let leave = |held: &mut u64| {
        open(&folder, *held, size, most, false)("open_us");
        *held += most;
    };
    let count = |rows: u64| {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_process_that_counts", "--nocapture"])
            .env("CEG_COUNT_THIS", &folder)
            .envs([("ROWS", rows), ("SIZE", size), ("BEHIND", 0)].map(|(n, v)| (n, v.to_string())))
            .output()
            .unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        let syncs =
            |l: &str| l.split("; ").find_map(|p| p.split_once(" syncs")).map_or(0, |n| n.0.parse::<u64>().unwrap());
        out.lines().filter(|l| l.starts_with("said ")).for_each(|l| println!("    {l}"));
        out.lines().filter(|l| l.starts_with("said ")).map(syncs).sum::<u64>()
    };
    for _ in 0..env("ROUNDS", 5) {
        for cold in [false, true] {
            for how in
                ["closed", "killed", "torn", "torn, and opened before", "an end lost", "an end lost, and opened before"]
            {
                let mut counted = 0;
                for counts in [true, false] {
                    match how {
                        "closed" => close(&folder),
                        _ => leave(&mut held),
                    }
                    if how.starts_with("torn") {
                        tear(&folder);
                    }
                    if how.starts_with("an end") {
                        lose_the_end(&folder);
                        held -= 1;
                    }
                    if how.ends_with("before") {
                        open(&folder, held, size, 0, false)("open_us");
                    }
                    if counts {
                        counted = count(held);
                    } else {
                        println!("{how}, cold {cold}, {counted} syncs:");
                        let said = open(&folder, held, size, 0, cold);
                        assert_eq!(said("made_again"), 0);
                        // each is what it is called: a torn end is cut off and is no damage, and a lost one is told
                        assert_eq!(said("damages") > 0, how.starts_with("an end"), "{how}");
                        assert_eq!(said("cut") > 0, how.starts_with("torn"), "{how}");
                        all.entry((how, cold)).or_default().push([
                            said("open_us"),
                            counted,
                            said("opened_kb").max(said("reads_kb")),
                        ]);
                    }
                }
                fs::write(folder.with_extension("made"), held.to_string()).unwrap();
            }
        }
    }
    let mut slow = vec![];
    for ((how, cold), mut opens) in all {
        opens.sort_unstable();
        let (middle, memory) = (opens[opens.len() / 2][0], opens.iter().map(|o| o[2]).max().unwrap());
        let us: Vec<u64> = opens.iter().map(|o| o[0]).collect();
        let syncs: BTreeSet<u64> = opens.iter().map(|o| o[1]).collect();
        println!("IN ALL {how}, cold {cold}: {us:?} us, the middle {middle}; syncs {syncs:?}; at most {memory} KB");
        if middle >= if cold && how != "closed" { AFTER_A_RESTART } else { 50_000 } || memory >= 16 << 10 {
            slow.push(format!("{how}, cold {cold}: {middle} us, {memory} KB"));
        }
    }
    assert!(slow.is_empty(), "{slow:?}");
}

/// A kill in the middle of writing an erasure: a first part of its commit is there, and nothing was overwritten yet. The next open then reads
/// every statement once, to say the erasure again if it was confirmed and damaged. So "under 50 ms after a kill" does not hold here, and this
/// says by how much; it asks only for the memory, and that the open after this one is quick again.
#[test]
#[ignore = "takes 7 GB and minutes"]
fn a_million_rows_killed_in_an_erasure() {
    let (folder, mut held, size) = big();
    let most = u64::from(Settings::default().flush_every) - 1;
    let mut all = std::collections::BTreeMap::<(&str, bool), Vec<(u64, u64, u64)>>::new();
    for _ in 0..env("ROUNDS", 3) {
        for cold in [false, true] {
            for how in ["the first 60 bytes of an erasure", "all but the end of an erasure"] {
                // so many rows are not in the index, and the last of them is erased
                close(&folder);
                open(&folder, held, size, most, false)("open_us");
                held += most;
                fs::write(folder.with_extension("made"), held.to_string()).unwrap();
                let small = |p: &Path| fs::metadata(p).unwrap().len() < 1 << 20;
                let notes = fs::read_dir(&folder).unwrap().map(|f| f.unwrap().path());
                let notes: Vec<_> = notes.filter(|p| small(p)).map(|p| (fs::read(&p).unwrap(), p)).collect();
                let (last, before) = (last_segment(&folder), fs::read(last_segment(&folder).0).unwrap());
                let erased = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "the_process_that_opens", "--nocapture"])
                    .env("CEG_OPEN_THIS", &folder)
                    .env("ERASE_THE_LAST", "1")
                    .env("ROWS", held.to_string())
                    .output()
                    .unwrap();
                assert!(erased.status.success(), "{}", String::from_utf8_lossy(&erased.stderr));
                let after = fs::read(&last.0).unwrap();
                assert!(after.len() > before.len() + 100 && last_segment(&folder).0 == last.0, "in another segment");
                // what was there before the erasure, and the part of it that arrived
                let part = if how.contains("60") { 60 } else { after.len() - before.len() - 20 };
                fs::write(&last.0, [&before[..], &after[before.len()..][..part]].concat()).unwrap();
                notes.iter().filter(|(_, p)| *p != last.0).for_each(|(b, p)| fs::write(p, b).unwrap());
                println!("{how}, cold {cold}:");
                let said = open(&folder, held, size, 0, cold);
                assert_eq!((said("made_again"), said("damages"), said("cut")), (0, 0, part as u64), "{how}");
                let again = open(&folder, held, size, 0, cold);
                // nobody went on since, so it is told once more, from the note; nothing is read for it
                assert_eq!(again("cut"), part as u64);
                let memory = [&said("opened_kb"), &said("reads_kb"), &again("opened_kb")].into_iter().max().copied();
                all.entry((how, cold)).or_default().push((said("open_us"), again("open_us"), memory.unwrap()));
            }
        }
    }
    let mut wrong = vec![];
    for ((how, cold), mut opens) in all {
        opens.sort_unstable();
        let us: Vec<u64> = opens.iter().map(|o| o.0).collect();
        let mut next: Vec<u64> = opens.iter().map(|o| o.1).collect();
        next.sort_unstable();
        let memory = opens.iter().map(|o| o.2).max().unwrap();
        println!("IN ALL {how}, cold {cold}: {us:?} us; the open after it {next:?} us; at most {memory} KB");
        if next[next.len() / 2] >= if cold { AFTER_A_RESTART } else { 50_000 } || memory >= 16 << 10 {
            wrong.push(format!("{how}, cold {cold}: then {next:?} us, {memory} KB"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Where the time of an open after a kill goes; what reading ahead could give; what flushing more often costs.
#[test]
#[ignore = "takes 7 GB and minutes; it prints and asks nothing"]
fn where_the_time_goes() {
    let (folder, mut held, size) = big();
    let run = |test: &str, var: &str, held: u64, behind: u64, more: &[(&str, String)]| {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(var, &folder)
            .envs([("ROWS", held), ("SIZE", size), ("BEHIND", behind)].map(|(n, v)| (n, v.to_string())))
            .envs(more.iter().map(|(n, v)| (n, v)))
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let out = String::from_utf8(out.stdout).unwrap();
        out.lines().filter_map(|l| l.strip_prefix("said ")).for_each(|l| println!("    {l}"));
    };
    let count =
        |held, behind, more: &[(&str, String)]| run("the_process_that_counts", "CEG_COUNT_THIS", held, behind, more);
    let places = folder.with_extension("places");
    for behind in [0, 16, 64, 255] {
        count(held, behind, &[]);
        held += behind;
        fs::write(folder.with_extension("made"), held.to_string()).unwrap();
        // an open of so few rows flushes nothing, so the next one has the same to do
        for (cold, n) in [(true, 0), (true, 1), (true, 2), (false, 0), (false, 1), (false, 2)] {
            if cold {
                drop_the_cache();
            }
            let _ = fs::remove_file(&places);
            println!("  {behind} rows not in the index, {}, {n}:", if cold { "cold" } else { "warm" });
            count(held, 0, &[("PLACES", places.display().to_string())]);
        }
        for threads in [1, 4, 16, 64] {
            drop_the_cache();
            let all: Vec<u64> = fs::read_to_string(&places).unwrap().lines().map(|l| l.parse().unwrap()).collect();
            let file = fs::File::open(folder.join("index")).unwrap();
            let t = Instant::now();
            std::thread::scope(|s| {
                for n in 0..threads {
                    let (all, file) = (&all, &file);
                    s.spawn(move || {
                        for at in all.iter().skip(n).step_by(threads) {
                            let _ = std::os::unix::fs::FileExt::read_at(file, &mut [0; 4096], *at).unwrap();
                        }
                    });
                }
            });
            println!("  the same {} blocks, cold, by {threads} threads: {:.1?}", all.len(), t.elapsed());
        }
    }
    for flush in [256, 128, 64, 32, 16, 8] {
        count(held, 512, &[("FLUSH", flush.to_string())]);
        held += 512;
        fs::write(folder.with_extension("made"), held.to_string()).unwrap();
    }
}

/// What an index that is gone costs, once. Run it last: `DIR` is gone after it.
#[test]
#[ignore = "takes 7 GB and minutes"]
fn a_million_rows_without_the_index() {
    let (folder, held, size) = big();
    fs::remove_file(folder.join("index")).unwrap();
    println!("the index deleted:");
    assert_eq!(open(&folder, held, size, 0, true)("made_again"), 1);
    fs::remove_dir_all(&folder).unwrap();
    fs::remove_file(folder.with_extension("made")).unwrap();
}
