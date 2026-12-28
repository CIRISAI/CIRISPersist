//! The rows both stores are measured with, and what both programs say of themselves.
use ceg_store::sim::Rng;
use std::{
    fs,
    os::unix::fs::FileExt,
    path::Path,
    time::{Duration, Instant},
};

pub fn env(name: &str, or: u64) -> u64 {
    std::env::var(name).map_or(or, |v| v.parse().unwrap())
}

/// A row's place in the design's shape, as `proof_million.rs` has it: 1 to 3 names, most of them recent, and a
/// family, a signer, a subject and a room, a few of which make most of the rows.
pub struct Shape {
    pub names: Vec<u64>,
    pub family: u64,
    pub signer: u64,
    pub subject: u64,
    pub room: u64,
}

pub fn shape(n: u64) -> Shape {
    let mut r = Rng(n ^ 0xABCD);
    let skewed = |r: &mut Rng, n: f64| (n.powf((r.next() >> 11) as f64 / (1u64 << 53) as f64) - 1.0) as u64;
    let mut names: Vec<u64> = (0..1 + r.below(3))
        .map(|_| match r.below(10) {
            0..=5 => n.saturating_sub(1 + r.below(50)),
            6..=7 => n.saturating_sub(1) / 500 * 500,
            _ => r.below(n + 1),
        })
        .filter(|m| *m < n)
        .collect();
    names.sort_unstable();
    names.dedup();
    Shape {
        names,
        family: skewed(&mut r, 60.0),
        signer: skewed(&mut r, 300.0),
        subject: skewed(&mut r, 800.0),
        room: skewed(&mut r, 120.0),
    }
}

/// KB: the most that was resident, and of what is resident now what was allocated and what is pages of files.
pub fn memory() -> [u64; 3] {
    let s = fs::read_to_string("/proc/self/status").unwrap();
    let kb = |name: &str| {
        s.lines().find_map(|l| l.strip_prefix(name)).unwrap().split_whitespace().next().unwrap().parse().unwrap()
    };
    [kb("VmHWM:"), kb("RssAnon:"), kb("RssFile:")]
}

/// The most that was resident is counted from here.
pub fn forget_the_most() {
    let _ = fs::write("/proc/self/clear_refs", "5");
}

pub fn say(what: &str, n: impl std::fmt::Display) {
    println!("said {what} {n}");
}

pub fn say_memory(when: &str) {
    let [most, anon, file] = memory();
    say(&format!("{when}_most_kb"), most);
    say(&format!("{when}_anon_kb"), anon);
    say(&format!("{when}_file_kb"), file);
}

/// Row ids by number, in a file beside the store, read one by one: held in memory they would count as the store's.
pub struct Ids(fs::File);

impl Ids {
    pub fn open(folder: &Path) -> Ids {
        Ids(fs::File::open(folder.join("ids")).unwrap())
    }
    pub fn len(&self) -> u64 {
        self.0.metadata().unwrap().len() / 32
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn get(&self, n: u64) -> [u8; 32] {
        let mut id = [0; 32];
        self.0.read_exact_at(&mut id, n * 32).unwrap();
        id
    }
}

/// A number no earlier run used, so that what is put is always new.
pub fn unused() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64 | 1 << 60
}

/// The middle, 99 in 100 and the longest of the waits, in microseconds.
pub fn say_waits(what: &str, threads: u64, all: Duration, mut waits: Vec<Duration>) {
    waits.sort_unstable();
    let at = |part: usize| waits[(waits.len() * part / 100).min(waits.len() - 1)].as_micros();
    println!(
        "said {what}, {threads} threads: {} in {:.2?}: {:.0} a second; half within {} us, 99% within {} us, the longest {} us",
        waits.len(),
        all,
        waits.len() as f64 / all.as_secs_f64(),
        at(50),
        at(99),
        at(100)
    );
}

/// `each` times `f` by each of `threads` threads.
pub fn threads(what: &str, threads: u64, each: u64, f: impl Fn(u64, u64) + Sync) {
    let t = Instant::now();
    let waits = std::thread::scope(|s| {
        let all: Vec<_> = (0..threads)
            .map(|thread| {
                let f = &f;
                s.spawn(move || {
                    (0..each)
                        .map(|n| {
                            let t = Instant::now();
                            f(thread, n);
                            t.elapsed()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        all.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    say_waits(what, threads, t.elapsed(), waits);
}

/// What this process has done until now: how long its threads ran, how many bytes it asked files for and in how many
/// calls, and how many of the bytes came from the disk. The rest of the time it waited.
pub struct Used([u64; 4]);

pub fn used() -> Used {
    let ran = fs::read_dir("/proc/self/task").unwrap().filter_map(|t| {
        let s = fs::read_to_string(t.ok()?.path().join("schedstat")).ok()?;
        s.split_whitespace().next()?.parse::<u64>().ok()
    });
    let ran = ran.sum();
    let s = fs::read_to_string("/proc/self/io").unwrap();
    let of = |name: &str| s.lines().find_map(|l| l.strip_prefix(name)).unwrap().trim().parse().unwrap();
    Used([ran, of("rchar:"), of("syscr:"), of("read_bytes:")])
}

pub fn say_used(what: &str, a: &Used, b: &Used) {
    let d = |n: usize| b.0[n] - a.0[n];
    // what `used` reads itself is in it: a few small files
    say(&format!("{what}_ran_us"), d(0) / 1000);
    say(&format!("{what}_asked_bytes"), d(1));
    say(&format!("{what}_reads"), d(2));
    say(&format!("{what}_disk_bytes"), d(3));
}
