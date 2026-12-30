//! Reads go on while the index is flushed, and say what they should.
// there are no threads there, nor files of a system
#![cfg(all(feature = "redb", not(target_family = "wasm")))]
mod index_common;
use ceg_store::{
    files::{Durability, File, Files, SystemFiles},
    index::{Commit, Index, MemoryIndex, RedbIndex},
    sim::{Fault, SimFile, SimFiles},
    types::Position,
    Error, Result,
};
use index_common::*;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard,
    },
    time::{Duration, Instant},
};

const IDS: u64 = 20;
const LONG: Duration = Duration::from_secs(20);

type Hook = Arc<dyn Fn() + Send + Sync>;

/// A disk that does something of the test's at the beginning of each sync.
#[derive(Clone)]
struct AtSync {
    files: SimFiles,
    hook: Hook,
}

struct AtSyncFile(SimFile, Hook);

impl Files for AtSync {
    type File = AtSyncFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<AtSyncFile>> {
        Ok(self.files.open(name, create)?.map(|f| AtSyncFile(f, self.hook.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.files.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.files.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.files.free_space()
    }
    fn durability(&self) -> Durability {
        self.files.durability()
    }
}

impl File for AtSyncFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        (self.1)();
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// An index with some commits in it that are not flushed, whose syncs wait to be let go: it says when one has
/// begun, and goes on when it is told to. No cache, so that every read needs the file.
struct Held {
    files: SimFiles,
    index: RedbIndex<AtSync>,
    model: MemoryIndex,
    begun: mpsc::Receiver<()>,
    go_on: mpsc::Sender<()>,
    /// Off: syncs that begin from now on are not held.
    armed: Arc<AtomicBool>,
}

fn held() -> Held {
    held_with(1)
}

fn held_with(seed: u64) -> Held {
    let files = SimFiles::new();
    let (say, begun) = mpsc::channel();
    let (go_on, wait) = mpsc::channel();
    let (say, wait) = (Mutex::new(say), Mutex::new(wait));
    let armed = Arc::new(AtomicBool::new(false));
    let on = armed.clone();
    let hook: Hook = Arc::new(move || {
        if on.load(Ordering::SeqCst) {
            let _ = say.lock().unwrap().send(());
            // the test has ended, or tells it to go on
            let _ = wait.lock().unwrap().recv();
        }
    });
    let mut index = RedbIndex::open_with_cache(AtSync { files: files.clone(), hook }, 0).unwrap();
    let (mut model, mut m) = (MemoryIndex::new(), Maker::new(seed, IDS));
    for n in 0..30 {
        let c = m.commit();
        index.add(&c).unwrap();
        model.add(&c).unwrap();
        if n == 20 {
            index.flush().unwrap();
        }
    }
    armed.store(true, Ordering::SeqCst);
    Held { files, index, model, begun, go_on, armed }
}

/// How long redb's file is by the newest head of ours: the length that a sync made safe.
fn length(files: &SimFiles) -> u64 {
    let disk = files.disk();
    let n = |at: usize| u64::from_le_bytes(disk.0["index"][at..at + 8].try_into().unwrap());
    [0, 4096].map(|head| (n(head + 8), n(head + 16))).into_iter().max().unwrap().1
}

/// One flush. While each of its syncs hangs everything is read. How many syncs there were, and the length before and behind it. An error:
/// a read did not come back until the sync did.
fn reads_beside_a_flush(held: &Held) -> (std::result::Result<u64, String>, u64, u64) {
    let Held { files, index, model, begun, go_on, armed } = held;
    let want = everything(model, IDS).unwrap();
    let (before, mut syncs, mut bad) = (length(files), 0, None);
    armed.store(true, Ordering::SeqCst);
    std::thread::scope(|s| {
        let flush = s.spawn(|| index.flush());
        while !flush.is_finished() {
            if begun.recv_timeout(Duration::from_millis(50)).is_err() {
                continue;
            }
            syncs += 1;
            let (say, said) = mpsc::channel();
            s.spawn(move || {
                let mut m = Maker::new(syncs, IDS);
                let some = some_reads(index, &mut m.clone()).unwrap() == some_reads(model, &mut m).unwrap();
                let _ = say.send((everything(index, IDS).unwrap(), some));
            });
            let answer = said.recv_timeout(BESIDE);
            // whatever comes now, no sync is held for good
            let right = answer.as_ref().is_ok_and(|(all, some)| *some && *all == want);
            if !right && bad.is_none() {
                bad = Some(match answer {
                    Ok(_) => format!("another answer during sync {syncs}"),
                    Err(_) => format!("a read waits for sync {syncs}"),
                });
                armed.store(false, Ordering::SeqCst);
            }
            go_on.send(()).unwrap();
        }
        flush.join().unwrap().unwrap();
    });
    // closing it is a sync too, and what comes before the next flush
    armed.store(false, Ordering::SeqCst);
    (bad.map_or(Ok(syncs), Err), before, length(files))
}

/// Long enough for reads that take milliseconds.
const BESIDE: Duration = Duration::from_secs(3);

/// Everything is read while a sync hangs, for each sync of a flush.
///
/// **There is one that reads do wait for: where redb's file gets longer within the flush.** redb syncs the new length while it holds the
/// lock that a read needs to begin. It was in 5 of 4,000 workloads like this. The answer is right, and as late as that sync.
#[test]
fn reads_do_not_wait_for_a_sync() {
    let (mut same, mut longer) = (0, 0);
    for seed in 1..=env("SEEDS", 20) {
        let held = held_with(seed);
        let (syncs, before, after) = reads_beside_a_flush(&held);
        match syncs {
            Err(why) => {
                assert!(
                    why == "a read waits for sync 1" && after > before,
                    "seed {seed}: {why}, {before} to {after} bytes"
                );
                longer += 1;
            }
            Ok(syncs) => {
                same += 1;
                let more = u64::from(after < before);
                assert_eq!(
                    syncs,
                    3 + more,
                    "seed {seed}: two of redb's and one for the second copy of the head; {before} to {after}"
                );
            }
        }
    }
    println!("{same} flushes beside which all was read, {longer} in which the file got longer");
    assert!(longer <= 1 + env("SEEDS", 20) / 20, "{longer}");
}

/// Nor for the one that says that the file is shorter, before it is cut.
#[test]
fn nor_for_the_sync_of_a_shorter_length() {
    let mut held = held_with(1);
    held.armed.store(false, Ordering::SeqCst);
    let mut shorter = 0;
    // until three did, whatever `SHIFT` is
    for round in 0..40u8 {
        if shorter >= 3 {
            break;
        }
        let mut m = Maker::new(50 + u64::from(round), IDS);
        m.last = last_number(&held.index).unwrap();
        for _ in 0..3 {
            let entry = m.entry();
            let c = Commit {
                entries: vec![entry],
                covers: Position { segment: 100 + 2 * u32::from(round), offset: m.at().offset },
                ..Commit::default()
            };
            held.index.add(&c).unwrap();
            held.model.add(&c).unwrap();
            for i in [&mut held.index as &mut dyn Index, &mut held.model] {
                i.set_proof(m.last, 1, &vec![round; 1_500_000]).unwrap();
            }
        }
        held.index.flush().unwrap();
        for i in [&mut held.index as &mut dyn Index, &mut held.model] {
            for number in m.last - 2..=m.last {
                if i.proof(number).unwrap().is_some() {
                    i.set_proof(number, 1, b"small").unwrap();
                }
            }
        }
        // what is free goes by halves, a flush later or two
        for _ in 0..6 {
            let (syncs, before, after) = reads_beside_a_flush(&held);
            let syncs = syncs.unwrap_or_else(|why| panic!("{why}, {before} to {after} bytes"));
            if after < before {
                assert_eq!(syncs, 4, "{before} to {after} bytes");
                shorter += 1;
            }
            // so that the next flush has something to do
            let c = Commit {
                covers: Position { segment: 101 + 2 * u32::from(round), offset: m.at().offset },
                ..Commit::default()
            };
            held.index.add(&c).unwrap();
            held.model.add(&c).unwrap();
        }
    }
    println!("{shorter} flushes made it shorter");
    assert!(shorter >= 3, "{shorter}");
}

/// A flush that finds another one under way must not say that all is safe before it is.
#[test]
fn a_second_flush_waits_for_the_first() {
    let Held { files, index, model, begun, go_on, .. } = held();
    std::thread::scope(|s| {
        let first = s.spawn(|| index.flush());
        begun.recv_timeout(LONG).unwrap();
        let second = s.spawn(|| {
            index.flush().unwrap();
            files.disk()
        });
        std::thread::sleep(Duration::from_millis(200));
        let early = second.is_finished();
        drop(go_on);
        first.join().unwrap().unwrap();
        let left = second.join().unwrap();
        assert!(!early, "the second is done and the first is not");
        let i = RedbIndex::open(SimFiles::from_disk(left, false)).unwrap();
        same(&everything(&i, IDS).unwrap(), &everything(&model, IDS).unwrap(), "after the second");
    });
}

/// A reader finds damage and empties the file while the flush waits for its sync: that flush made nothing safe.
#[test]
fn damage_found_during_a_sync_fails_the_flush() {
    for which in 1..=3 {
        let Held { files, index, begun, go_on, armed, .. } = held();
        std::thread::scope(|s| {
            let flush = s.spawn(|| index.flush());
            for n in 1..=which {
                begun.recv_timeout(LONG).unwrap();
                if n < which {
                    go_on.send(()).unwrap();
                }
            }
            // emptying the file is a sync too
            armed.store(false, Ordering::SeqCst);
            // a byte in every block behind the heads
            let len = files.disk().0["index"].len() as u64;
            (2..len / 4096).for_each(|b| assert!(files.damage("index", b * 4096 + 1000, 2)));
            let read = everything(&index, IDS);
            drop(go_on);
            assert!(matches!(read, Err(Error::Damaged { .. })), "{read:?}");
            assert!(flush.join().unwrap().is_err(), "sync {which}: the flush says that all is safe");
        });
        assert!(matches!(index.flush(), Err(Error::Stopped)));
        drop(index);
        let i = RedbIndex::open(files).unwrap();
        same(&everything(&i, IDS).unwrap(), &everything(&MemoryIndex::new(), IDS).unwrap(), "it begins anew");
    }
}

/// A writer that waits longer than this for one thing is kept out: far above what it takes on a slow system.
const TOO_LONG: Duration = Duration::from_secs(5);

/// How often something was done and what it took.
#[derive(Clone, Copy, Default)]
struct Spent {
    times: u32,
    all: Duration,
    longest: Duration,
}

impl std::fmt::Display for Spent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let each = self.all / self.times.max(1);
        write!(f, "{} times, {each:.0?} each, the longest {:.0?}, {:.1?} in all", self.times, self.longest, self.all)
    }
}

/// What a thread spent its time on, by name.
#[derive(Default)]
struct Times(BTreeMap<&'static str, Spent>);

impl Times {
    fn of<T>(&mut self, what: &'static str, f: impl FnOnce() -> T) -> T {
        let t = Instant::now();
        let done = f();
        let t = t.elapsed();
        let s = self.0.entry(what).or_default();
        *s = Spent { times: s.times + 1, all: s.all + t, longest: s.longest.max(t) };
        done
    }
    fn say(&self) {
        self.0.iter().for_each(|(what, s)| println!("    {what}: {s}"));
    }
    /// What took too long.
    fn too_long(&self) -> Vec<&str> {
        self.0.iter().filter(|(_, s)| s.longest > TOO_LONG).map(|(what, _)| *what).collect()
    }
}

/// std's `RwLock` with a gate before it. Without one a reader that comes back at once is in again before a writer
/// that waited has woken: `what_waiting_costs_here` shows how long that can go on. The tests here are of the
/// index, not of that.
struct Gated<T> {
    turn: Mutex<()>,
    lock: RwLock<T>,
}

impl<T> Gated<T> {
    fn new(x: T) -> Self {
        Gated { turn: Mutex::new(()), lock: RwLock::new(x) }
    }
    fn read(&self) -> RwLockReadGuard<'_, T> {
        let _turn = self.turn.lock().unwrap();
        self.lock.read().unwrap()
    }
    /// Nobody new comes in while this waits.
    fn write(&self) -> RwLockWriteGuard<'_, T> {
        let _turn = self.turn.lock().unwrap();
        self.lock.write().unwrap()
    }
}

/// Three readers that never stop, two threads that flush, and one that adds between: every answer is the
/// model's, and the readers do not keep a writer out.
///
/// It goes on until enough is done or the time is up. Where each lock has to go to the system (macOS) it does
/// less in that time, and that is no failure. A writer that waits for one thing for `TOO_LONG` is one, and so
/// is one that has hardly done anything at the end.
#[test]
fn readers_that_never_stop_get_the_models_answers() {
    const TIME: Duration = Duration::from_secs(25);
    let (enough, too_few) = (env("FLUSHES", 400), 10);
    for (seed, cache) in [(1, 0), (2, 8 << 20)] {
        let slow: Hook = Arc::new(|| std::thread::sleep(Duration::from_micros(500)));
        let files = AtSync { files: SimFiles::new(), hook: slow };
        let both = Gated::new((RedbIndex::open_with_cache(files.clone(), cache).unwrap(), MemoryIndex::new()));
        let (flushing, during) = (AtomicU64::new(0), AtomicU64::new(0));
        let done = AtomicBool::new(false);
        let mut m = Maker::new(seed, IDS);
        let asked = RwLock::new(m.clone());
        let (begun, mut writer, mut steps) = (Instant::now(), Times::default(), 0);
        // they stop in the end, so that a writer that is kept out is told of
        let stop = || done.load(Ordering::Relaxed) || begun.elapsed() > TIME + 2 * TOO_LONG;
        let readers: Vec<Times> = std::thread::scope(|s| {
            let readers: Vec<_> = (0..3)
                .map(|reader| {
                    let (both, asked, flushing, during, stop) = (&both, &asked, &flushing, &during, &stop);
                    s.spawn(move || {
                        let mut rng = Rng(shifted(seed << 8 | reader));
                        let mut times = Times::default();
                        while !stop() {
                            let lock = times.of("waited for its turn", || both.read());
                            let mut ask = Maker::asking(rng.next(), &asked.read().unwrap());
                            let before = flushing.load(Ordering::SeqCst);
                            let (a, b) = match rng.one_in(20) {
                                true => {
                                    (times.of("read everything", || everything(&lock.0, IDS)), everything(&lock.1, IDS))
                                }
                                false => (
                                    times.of("a round of reads", || some_reads(&lock.0, &mut ask.clone())),
                                    some_reads(&lock.1, &mut ask),
                                ),
                            };
                            // odd: a flush was under way, and the same one still is
                            let within = before % 2 == 1 && flushing.load(Ordering::SeqCst) == before;
                            same(&a.unwrap(), &b.unwrap(), format!("cache {cache}, reader {reader}"));
                            during.fetch_add(within.into(), Ordering::Relaxed);
                        }
                        times
                    })
                })
                .collect();
            while steps < enough && begun.elapsed() < TIME {
                let mut lock = writer.of("add: waited until the readers were out", || both.write());
                for _ in 0..1 + steps % 3 {
                    let mut c = m.commit();
                    if steps % 40 == 7 {
                        (0..50).for_each(|_| c.entries.push(m.entry()));
                    }
                    writer.of("add: alone in the index", || lock.0.add(&c)).unwrap();
                    lock.1.add(&c).unwrap();
                }
                *asked.write().unwrap() = m.clone();
                drop(lock);
                let lock = writer.of("flush: waited to begin", || both.read());
                flushing.fetch_add(1, Ordering::SeqCst);
                std::thread::scope(|s| {
                    let other = s.spawn(|| lock.0.flush());
                    writer.of("flush: beside readers", || lock.0.flush()).unwrap();
                    other.join().unwrap().unwrap();
                });
                flushing.fetch_add(1, Ordering::SeqCst);
                if steps % 50 == 49 {
                    // it is safe now: what a dead process leaves says the same
                    let i = RedbIndex::open(SimFiles::from_disk(files.files.disk(), false)).unwrap();
                    same(&everything(&i, IDS).unwrap(), &everything(&lock.1, IDS).unwrap(), "after a flush");
                }
                steps += 1;
            }
            done.store(true, Ordering::Relaxed);
            readers.into_iter().map(|r| r.join().unwrap()).collect()
        });
        let during = during.into_inner();
        println!(
            "cache {cache}: {steps} of {enough} steps in {:.1?}, {} rows, {during} rounds of reads within one flush",
            begun.elapsed(),
            m.last
        );
        println!("  the writer");
        writer.say();
        for (n, times) in readers.iter().enumerate() {
            println!("  reader {n}");
            times.say();
        }
        assert_eq!(writer.too_long(), [""; 0], "readers keep the writer out");
        assert!(steps >= too_few.min(enough) && during >= 10, "{steps} steps, {during} rounds within a flush");
    }
}

/// What waiting costs on this system, for whoever reads the output: one lock that four threads want, and an
/// add and a flush of the index with and without readers beside them, on the simulated disk (which has a lock
/// of its own for everything) and on the system's files (which have none).
#[test]
fn what_waiting_costs_here() {
    let cpus = std::thread::available_parallelism().map_or(0, |n| n.get());
    println!("{} {}, {cpus} processors", std::env::consts::OS, std::env::consts::ARCH);
    for threads in [1, 4] {
        // a short time in the lock and as short a one outside, as reading a block is
        let (lock, times) = (Mutex::new(0u64), 20_000);
        let work = |n: u64| (0..500).fold(n, |n, x| std::hint::black_box(n ^ x));
        let t = Instant::now();
        let waited: u32 = std::thread::scope(|s| {
            let all: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(|| {
                        let mut waited = 0;
                        for n in 0..times {
                            let mut held = lock.try_lock().unwrap_or_else(|_| {
                                waited += 1;
                                lock.lock().unwrap()
                            });
                            *held = work(*held);
                            drop(held);
                            work(n);
                        }
                        waited
                    })
                })
                .collect();
            all.into_iter().map(|t| t.join().unwrap()).sum()
        });
        let each = t.elapsed() / (threads * times as u32);
        println!("a lock that {threads} want: {each:.2?} for each time, {waited} of {} waited", threads * times as u32);
    }
    for readers in [1, 3] {
        for gate in [false, true] {
            shared_lock(readers, gate);
        }
    }
    let dir = StdFiles::new("waiting").dir;
    for cache in [0, 8 << 20] {
        for readers in [0, 3] {
            costs(&format!("simulated disk, cache {cache}, {readers} readers"), SimFiles::new(), cache, readers);
            let system = SystemFiles::new(&dir).unwrap();
            system.delete("index").unwrap();
            costs(&format!("system's files, cache {cache}, {readers} readers"), system, cache, readers);
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// How long a writer waits for std's `RwLock` alone, as it is or `Gated`, where each reader has it for 1 ms and
/// comes back at once. As it is, that is only told: how it goes is std's and the system's matter.
fn shared_lock(readers: usize, gate: bool) {
    let (lock, done) = (Gated::new(()), AtomicBool::new(false));
    let (mut writer, rounds) = (Times::default(), AtomicU64::new(0));
    let begun = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..readers {
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) && begun.elapsed() < Duration::from_secs(3) {
                    let _held = if gate { lock.read() } else { lock.lock.read().unwrap() };
                    let t = Instant::now();
                    while t.elapsed() < Duration::from_millis(1) {
                        std::hint::spin_loop();
                    }
                    rounds.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        while begun.elapsed() < Duration::from_secs(1) {
            std::thread::sleep(Duration::from_millis(1));
            drop(writer.of("the writer waited", || if gate { lock.write() } else { lock.lock.write().unwrap() }));
        }
        done.store(true, Ordering::Relaxed);
    });
    let how = if gate { "with a gate" } else { "as it is" };
    println!("  a shared lock {how}, {readers} that read for 1 ms each time: {} rounds", rounds.into_inner());
    writer.say();
}

fn costs<F: Files>(what: &str, files: F, cache: usize, readers: u64) {
    let mut m = Maker::new(3, IDS);
    let index = Gated::new(RedbIndex::open_with_cache(files, cache).unwrap());
    for _ in 0..200 {
        index.write().add(&m.commit()).unwrap();
    }
    let (ask, mut writer, rounds) = (m.clone(), Times::default(), AtomicU64::new(0));
    let begun = Instant::now();
    let stop = || begun.elapsed() > Duration::from_secs(1);
    std::thread::scope(|s| {
        for reader in 0..readers {
            let (index, ask, rounds, stop) = (&index, &ask, &rounds, &stop);
            s.spawn(move || {
                let mut ask = Maker::asking(reader, ask);
                while !stop() {
                    some_reads(&*index.read(), &mut ask).unwrap();
                    rounds.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        while !stop() {
            let mut lock = writer.of("add: waited until the readers were out", || index.write());
            writer.of("add: alone in the index", || lock.add(&m.commit())).unwrap();
            drop(lock);
            let lock = writer.of("flush: waited to begin", || index.read());
            writer.of("flush", || lock.flush()).unwrap();
        }
    });
    println!("  {what}: {} rounds of reads", rounds.into_inner());
    writer.say();
    assert_eq!(writer.too_long(), [""; 0], "{what}: readers keep the writer out");
}

/// A sync fails while others read: each answer is right or `Stopped`, and then the index has stopped. The sync waits until there were
/// answers beside it, and only then fails.
#[test]
fn a_sync_that_fails_under_readers() {
    let (right, stopped) = (Arc::new(AtomicU64::new(0)), AtomicU64::new(0));
    let (armed, answered) = (Arc::new(AtomicBool::new(false)), right.clone());
    let on = armed.clone();
    let hook: Hook = Arc::new(move || {
        // the first sync only: emptying the file is one too
        if on.swap(false, Ordering::SeqCst) {
            let (from, began) = (answered.load(Ordering::SeqCst), Instant::now());
            while answered.load(Ordering::SeqCst) < from + 6 && began.elapsed() < LONG {
                std::thread::yield_now();
            }
        }
    });
    for seed in 0..20 {
        let files = SimFiles::new();
        let mut index = RedbIndex::open_with_cache(AtSync { files: files.clone(), hook: hook.clone() }, 0).unwrap();
        let (mut model, mut m) = (MemoryIndex::new(), Maker::new(seed, IDS));
        for n in 0..10 {
            let c: Commit = m.commit();
            index.add(&c).unwrap();
            model.add(&c).unwrap();
            if n == 5 {
                index.flush().unwrap();
            }
        }
        files.fail_at(files.operations(), Fault::Sync);
        let want = everything(&model, IDS).unwrap();
        armed.store(true, Ordering::SeqCst);
        let failed = AtomicBool::new(true);
        std::thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| loop {
                    match everything(&index, IDS) {
                        _ if !failed.load(Ordering::SeqCst) => break,
                        Ok(all) => {
                            same(&all, &want, "while a sync fails");
                            right.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(Error::Stopped) => {
                            stopped.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        Err(e) => panic!("{e}"),
                    }
                });
            }
            let flushed = index.flush();
            // else the readers would never end
            failed.store(flushed.is_err(), Ordering::SeqCst);
            assert!(matches!(flushed, Err(Error::Io(_))), "{flushed:?}");
        });
        drop(index);
        // not where it was flushed: the file is not used again
        assert_eq!(RedbIndex::open(files).unwrap().covers(), MemoryIndex::new().covers());
    }
    println!("{right:?} right answers beside a sync that fails, {stopped:?} readers were stopped");
    assert!(right.load(Ordering::SeqCst) >= 6 * 20 && stopped.into_inner() == 3 * 20);
}
