//! Reads go on while the index is flushed, and say what they should.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    files::{Durability, File, Files},
    index::{Commit, Index, MemoryIndex, RedbIndex},
    sim::{Fault, SimFile, SimFiles},
    Error, Result,
};
use index_common::*;
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, RwLock,
    },
    time::Duration,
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
    let files = SimFiles::new();
    let (say, begun) = mpsc::channel();
    let (go_on, wait) = mpsc::channel();
    let (say, wait) = (std::sync::Mutex::new(say), std::sync::Mutex::new(wait));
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
    let (mut model, mut m) = (MemoryIndex::new(), Maker::new(1, IDS));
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

/// Everything is read while a sync hangs, for each sync of a flush.
#[test]
fn reads_do_not_wait_for_a_sync() {
    let Held { index, model, begun, go_on, .. } = held();
    let want = everything(&model, IDS).unwrap();
    let mut syncs = 0;
    std::thread::scope(|s| {
        // whatever happens, the flush is let go in the end
        let go_on = go_on;
        let flush = s.spawn(|| index.flush());
        while !flush.is_finished() {
            if begun.recv_timeout(Duration::from_millis(50)).is_err() {
                continue;
            }
            syncs += 1;
            let (say, said) = mpsc::channel();
            let (index, model) = (&index, &model);
            s.spawn(move || {
                let mut m = Maker::new(syncs, IDS);
                let some = some_reads(index, &mut m.clone()).unwrap() == some_reads(model, &mut m).unwrap();
                let _ = say.send((everything(index, IDS).unwrap(), some));
            });
            let answer = said.recv_timeout(LONG);
            go_on.send(()).unwrap();
            let (all, some) = answer.expect("a read waits for the sync");
            same(&all, &want, format!("during sync {syncs}"));
            assert!(some);
        }
        flush.join().unwrap().unwrap();
    });
    assert_eq!(syncs, 2, "a flush is two syncs");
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
    for which in 1..=2 {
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

/// Three readers that never stop, two threads that flush, and one that adds between: every answer is the
/// model's.
#[test]
fn readers_that_never_stop_get_the_models_answers() {
    for (seed, cache) in [(1, 0), (2, 8 << 20)] {
        let slow: Hook = Arc::new(|| std::thread::sleep(Duration::from_micros(500)));
        let files = AtSync { files: SimFiles::new(), hook: slow };
        let both = RwLock::new((RedbIndex::open_with_cache(files.clone(), cache).unwrap(), MemoryIndex::new()));
        let (flushing, during, reads) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
        let done = AtomicBool::new(false);
        let mut m = Maker::new(seed, IDS);
        let asked = RwLock::new(m.clone());
        std::thread::scope(|s| {
            for reader in 0..3 {
                let (both, asked, flushing, during, reads, done) = (&both, &asked, &flushing, &during, &reads, &done);
                s.spawn(move || {
                    let mut rng = Rng(seed << 8 | reader);
                    while !done.load(Ordering::Relaxed) {
                        let lock = both.read().unwrap();
                        let mut ask = Maker::asking(rng.next(), &asked.read().unwrap());
                        let before = flushing.load(Ordering::SeqCst);
                        let (a, b) = match rng.one_in(20) {
                            true => (everything(&lock.0, IDS), everything(&lock.1, IDS)),
                            false => (some_reads(&lock.0, &mut ask.clone()), some_reads(&lock.1, &mut ask)),
                        };
                        // odd: a flush was under way, and the same one still is
                        let within = before % 2 == 1 && flushing.load(Ordering::SeqCst) == before;
                        same(&a.unwrap(), &b.unwrap(), format!("cache {cache}, reader {reader}"));
                        during.fetch_add(within.into(), Ordering::Relaxed);
                        reads.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
            for step in 0..env("FLUSHES", 400) {
                let mut lock = both.write().unwrap();
                for _ in 0..1 + step % 3 {
                    let mut c = m.commit();
                    if step % 40 == 7 {
                        (0..50).for_each(|_| c.entries.push(m.entry()));
                    }
                    lock.0.add(&c).unwrap();
                    lock.1.add(&c).unwrap();
                }
                *asked.write().unwrap() = m.clone();
                drop(lock);
                let lock = both.read().unwrap();
                flushing.fetch_add(1, Ordering::SeqCst);
                std::thread::scope(|s| {
                    let other = s.spawn(|| lock.0.flush());
                    lock.0.flush().unwrap();
                    other.join().unwrap().unwrap();
                });
                flushing.fetch_add(1, Ordering::SeqCst);
                if step % 50 == 49 {
                    // it is safe now: what a dead process leaves says the same
                    let i = RedbIndex::open(SimFiles::from_disk(files.files.disk(), false)).unwrap();
                    same(&everything(&i, IDS).unwrap(), &everything(&lock.1, IDS).unwrap(), "after a flush");
                }
            }
            done.store(true, Ordering::Relaxed);
        });
        let (reads, during) = (reads.into_inner(), during.into_inner());
        println!("cache {cache}: {reads} rounds of reads, {during} of them within one flush");
        assert!(during > 100);
    }
}

/// A sync fails while others read: each answer is right or `Stopped`, and then the index has stopped.
#[test]
fn a_sync_that_fails_under_readers() {
    for seed in 0..20 {
        let files = SimFiles::new();
        let mut index = RedbIndex::open_with_cache(files.clone(), 0).unwrap();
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
        std::thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| loop {
                    match everything(&index, IDS) {
                        Ok(all) => same(&all, &want, "while a sync fails"),
                        Err(Error::Stopped) => break,
                        Err(e) => panic!("{e}"),
                    }
                });
            }
            let failed = index.flush();
            assert!(matches!(failed, Err(Error::Io(_))), "{failed:?}");
        });
        drop(index);
        // not where it was flushed: the file is not used again
        assert_eq!(RedbIndex::open(files).unwrap().covers(), MemoryIndex::new().covers());
    }
}
