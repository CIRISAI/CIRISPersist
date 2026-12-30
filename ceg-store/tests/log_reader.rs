//! Reading while somebody writes: at every moment of a workload, and from many threads.
mod log_common;
#[cfg(any(unix, windows))]
use ceg_store::files::SystemFiles;
use ceg_store::{
    files::{Durability, File, Files},
    log::{Change, Log, Reader, LOOSE, PIECES},
    sim::{Rng as SimRng, SimFiles},
    types::{At, Id, Number, Position, Put},
    Error, Result,
};
use log_common::*;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex, MutexGuard, PoisonError, RwLock,
    },
    time::{Duration, Instant},
};

// ---- at every moment ----

/// What is done to the disk, told before it is done and after.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Now {
    /// A write behind the end of a file.
    Append,
    /// A write over what is there.
    Overwrite,
    Sync,
    Other,
}

type Watch = Arc<Mutex<Option<Box<dyn FnMut(Now) + Send>>>>;

/// The simulated disk, with somebody who looks at every moment.
#[derive(Clone)]
struct Watched(SimFiles, Watch);
struct WatchedFile(<SimFiles as Files>::File, Watch);

fn watched() -> Watched {
    Watched(SimFiles::new(), Watch::default())
}

fn tell(w: &Watch, now: Now) {
    if let Some(f) = &mut *w.lock().unwrap() {
        f(now);
    }
}

impl Files for Watched {
    type File = WatchedFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<WatchedFile>> {
        let f = self.0.open(name, create)?;
        if create {
            tell(&self.1, Now::Other);
        }
        Ok(f.map(|f| WatchedFile(f, self.1.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)?;
        tell(&self.1, Now::Other);
        Ok(())
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::Synced
    }
}

impl File for WatchedFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let now = if at < self.0.size()? { Now::Overwrite } else { Now::Append };
        // half of it is there, then all of it
        self.0.write_at(&buf[..buf.len() / 2], at)?;
        tell(&self.1, now.clone());
        self.0.write_at(&buf[buf.len() / 2..], at + buf.len() as u64 / 2)?;
        tell(&self.1, now);
        Ok(())
    }
    fn sync(&self) -> Result<()> {
        tell(&self.1, Now::Sync);
        self.0.sync()?;
        tell(&self.1, Now::Sync);
        Ok(())
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)?;
        tell(&self.1, Now::Other);
        Ok(())
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

impl TestDisk for Watched {
    fn operations_so_far(&self) -> usize {
        self.0.operations_so_far()
    }
    fn now(&self) -> Image {
        self.0.now()
    }
}

/// Every place anything ever has in a workload, known from an earlier run of the same one.
#[derive(Default)]
struct Places {
    statements: BTreeMap<(At, Id), (Number, Vec<u8>)>,
    facts: BTreeMap<(At, u16, Vec<u8>), Vec<u8>>,
}

/// What a reader got: for each place the bytes, or `None` for an erased one. What it did not get is not here.
#[derive(Clone, Default, PartialEq)]
struct Got {
    statements: BTreeMap<(At, Id), Option<Vec<u8>>>,
    facts: BTreeMap<(At, u16, Vec<u8>), Vec<u8>>,
}

fn look(r: &Reader<Watched>, places: &Places) -> Got {
    let mut got = Got::default();
    for (at, id) in places.statements.keys() {
        match r.statement(*at, id) {
            Ok(s) => _ = got.statements.insert((*at, *id), s.bytes),
            Err(Error::Damaged { .. }) => {}
            Err(e) => panic!("{e}"),
        }
    }
    for (at, space, key) in places.facts.keys() {
        match r.fact(*at, *space, key) {
            Ok(v) => _ = got.facts.insert((*at, *space, key.clone()), v),
            Err(Error::Damaged { .. }) => {}
            Err(e) => panic!("{e}"),
        }
    }
    got
}

const STEPS: usize = 60;

fn workload(files: Watched, seed: u64) -> Work<'static, Watched> {
    let mut w = Work::new(files, SETTINGS, seed);
    w.stay_open = true;
    w.step().unwrap();
    w
}

/// At every moment a reader gets what was written or nothing. What it gets for the first time is confirmed:
/// it is there after a power cut at that very moment. What it sees as erased is erased then too. And only the
/// overwriting of a record keeps it waiting, never a sync.
#[test]
fn a_reader_at_every_moment() {
    let (mut moments, mut news, mut taken, mut waited) = (0, 0, 0, BTreeSet::new());
    for seed in 0..12 {
        let mut places = Places::default();
        let mut w = workload(watched(), seed);
        for _ in 0..STEPS {
            w.step().unwrap();
            let (log, m) = w.store.as_ref().unwrap();
            for e in m.rows.values() {
                if let Some(b) = &w.wanted().rows[&e.number].4 {
                    places.statements.insert((e.at, e.statement), (e.number, b.clone()));
                }
            }
            for ((space, key), at) in m.facts.iter().filter(|f| f.0 .0 < LOOSE) {
                places.facts.insert((*at, *space, key.clone()), log.fact(*at, *space, key).unwrap());
            }
        }
        let places = Arc::new(places);

        // the same once more, and somebody looks
        let files = watched();
        let mut w = workload(files.clone(), seed);
        let reader = w.store.as_ref().unwrap().0.reader();
        let (ask, asked) = mpsc::channel::<()>();
        let (answer, answered) = mpsc::channel::<Got>();
        let known = places.clone();
        let looking = std::thread::spawn(move || {
            while asked.recv().is_ok() {
                if answer.send(look(&reader, &known)).is_err() {
                    break;
                }
            }
        });
        let log = Arc::new(Mutex::new((vec![], BTreeSet::new(), 0u64)));
        let (seen, mem) = (log.clone(), files.0.clone());
        let (mut owed, mut failed) = (false, false);
        *files.1.lock().unwrap() = Some(Box::new(move |now| {
            if failed {
                return;
            }
            if owed {
                // it still waits, or has just got through
                match answered.recv_timeout(Duration::from_millis(5)) {
                    Ok(_) => owed = false,
                    Err(_) => return,
                }
            }
            ask.send(()).unwrap();
            let patience = if now == Now::Overwrite { 25 } else { 10_000 };
            let mut seen = seen.lock().unwrap();
            seen.2 += 1;
            match answered.recv_timeout(Duration::from_millis(patience)) {
                Ok(got) => seen.0.push((mem.operations_so_far(), got)),
                Err(_) => {
                    // it says enough that it waited for something else once
                    failed = now != Now::Overwrite;
                    owed = true;
                    seen.1.insert(now);
                }
            }
        }));
        for _ in 0..STEPS {
            w.step().unwrap();
        }
        *files.1.lock().unwrap() = None;
        looking.join().unwrap();
        let (got, waits, n) = &*log.lock().unwrap();
        moments += n;
        waited.extend(waits.iter().cloned());
        assert!(!waited.iter().any(|w| *w != Now::Overwrite), "readers wait for {waited:?}");

        // what each look gave, against a power cut at that moment that takes all it can
        let record = files.0.record();
        let (mut replay, mut before) = (record.replay(seed), Got::default());
        for (ops, got) in got {
            for (k, b) in &got.statements {
                assert!(b.as_ref().is_none_or(|b| *b == places.statements[k].1), "other bytes");
            }
            for (k, v) in &got.facts {
                assert!(*v == places.facts[k], "another value");
            }
            while replay.done() < *ops && replay.step() {}
            let new: Vec<_> = got.statements.iter().filter(|(k, v)| before.statements.get(*k) != Some(v)).collect();
            let facts: Vec<_> = got.facts.keys().filter(|k| !before.facts.contains_key(*k)).collect();
            if !new.is_empty() || !facts.is_empty() {
                news += 1;
                for variant in 0..5 {
                    let disk = replay.disk(variant, &mut SimRng(variant));
                    taken += usize::from(disk != replay.disk(1, &mut SimRng(variant)));
                    let files = SimFiles::from_disk(disk, false);
                    let (store, _) = open(&files, SETTINGS, Model::default()).unwrap();
                    let c = content(&store).unwrap();
                    for ((_, id), bytes) in &new {
                        let row = c.rows.values().find(|r| r.0 == *id).expect("a reader saw what was not confirmed");
                        // an erasure may have been confirmed and not have come to its overwriting
                        assert!(row.4 == **bytes || row.4.is_none(), "a reader saw an erasure that was not confirmed");
                    }
                    for (_, space, key) in &facts {
                        // or its next value
                        let k = (*space, key.clone());
                        assert!(
                            c.facts.contains_key(&k) || deleted_later(&places, &k),
                            "a fact that was not confirmed"
                        );
                    }
                }
            }
            before = got.clone();
        }
    }
    println!(
        "{moments} moments, {news} of them with something new, {taken} cuts took something; waited for {waited:?}"
    );
    assert!(moments > 3000 && news > 250 && taken > 250, "{moments} {news} {taken}");
    assert_eq!(waited, [Now::Overwrite].into(), "nobody was kept out of a record while it was overwritten");
}

/// A key the workload has at more than one place: it may be deleted already.
fn deleted_later(places: &Places, key: &(u16, Vec<u8>)) -> bool {
    places.facts.keys().filter(|(_, s, k)| (*s, k) == (key.0, &key.1)).count() > 1
}

/// A statement from which the rule reads nothing.
fn plain(rng: &mut Rng, len: usize) -> Vec<u8> {
    [vec![0; 11], text(rng, len)].concat()
}

/// The tests with many threads take turns, so that each has the disk and the processors for itself and the time
/// it says is its own.
/// The usual numbers of rounds on real files: a sync can take 20 ms and more on a slow disk.
/// These are about 1,000 syncs of files, and twice 390.
const REAL: u32 = 600;
const PIECE: u32 = 45;

static TURN: Mutex<()> = Mutex::new(());

fn my_turn() -> MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Threads that only spin take the processors from the one that works: each time that one waits or yields, it
/// waits for their whole turns. So whoever does nothing but look sleeps after some looks, and nobody yields.
fn rest(looks: &mut u32) {
    *looks += 1;
    if (*looks).is_multiple_of(64) {
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// So long a test may look for what it is there to show, however slow the disk is.
const LIMIT: Duration = Duration::from_secs(120);

/// Whether a test goes on in round `round`: until its rounds are done and it has met everything often enough. Each is
/// what it is, how often it was met, and how often it has to be. The first is the work's own doing: without it this
/// fails. The others need two threads to meet, which on some systems they hardly do: after ten times the rounds, or
/// after [`LIMIT`], that is said, and the test ends without it.
fn go_on(what: &str, begun: Instant, round: u64, rounds: u64, met: &[(&str, u64, u64)]) -> bool {
    let missing: Vec<_> = met.iter().filter(|m| m.1 < m.2).collect();
    if missing.is_empty() || round < rounds.saturating_mul(10) && begun.elapsed() <= LIMIT {
        return round < rounds || !missing.is_empty();
    }
    let said: Vec<_> = missing.iter().map(|m| format!("{} {} of {} times", m.0, m.1, m.2)).collect();
    let said = format!("{what}: {round} rounds in {:?} and {}", begun.elapsed(), said.join(", "));
    assert!(met[0].1 >= met[0].2, "it met too little to show anything: {said}");
    println!("NOT SEEN on this system: {said}");
    false
}

/// How many rounds a test on real files does at least: `ROUNDS=n` for another number.
fn rounds(usual: u32) -> u32 {
    std::env::var("ROUNDS").map_or(usual, |n| n.parse().unwrap())
}

/// Files that count what is written, synced and deleted. The syncs of folders are the system's own and are not
/// in it: one for a new file and one for a deleted one, where the system has them.
///
/// `SLOW_SYNC=n` makes each sync take n milliseconds longer: whoever waits for a sync is seen by that.
struct Counts {
    done: [AtomicU64; 3],
    syncing: Mutex<Duration>,
    slower: Duration,
    /// The longest that one read by a reader took, without the log.
    longest: Mutex<Duration>,
}

impl Default for Counts {
    fn default() -> Self {
        let slower = std::env::var("SLOW_SYNC").map_or(0, |n| n.parse().unwrap());
        let slower = Duration::from_millis(slower);
        Counts { done: Default::default(), syncing: Mutex::default(), slower, longest: Mutex::default() }
    }
}

impl Counts {
    fn read<T>(&self, read: impl FnOnce() -> T) -> T {
        let t = Instant::now();
        let got = read();
        let t = t.elapsed();
        let mut longest = self.longest.lock().unwrap();
        *longest = t.max(*longest);
        got
    }
}

struct Counted<F: Files>(F, Arc<Counts>);
struct CountedFile<F: Files>(F::File, Arc<Counts>);

impl std::fmt::Display for Counts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [writes, syncs, deletes] = [0, 1, 2].map(|i| self.done[i].load(Ordering::Relaxed));
        let each = self.syncing.lock().unwrap().checked_div(syncs.max(1) as u32).unwrap_or_default();
        let longest = *self.longest.lock().unwrap();
        write!(
            f,
            "the longest read without the log {longest:?}; {writes} writes, {syncs} syncs of files ({each:?} each), \
             {deletes} deletes"
        )
    }
}

impl<F: Files> Files for Counted<F> {
    type File = CountedFile<F>;
    fn open(&self, name: &str, create: bool) -> Result<Option<CountedFile<F>>> {
        Ok(self.0.open(name, create)?.map(|f| CountedFile(f, self.1.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.1.done[2].fetch_add(1, Ordering::Relaxed);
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

impl<F: Files> File for CountedFile<F> {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.1.done[0].fetch_add(1, Ordering::Relaxed);
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.1.done[1].fetch_add(1, Ordering::Relaxed);
        let t = Instant::now();
        std::thread::sleep(self.1.slower);
        let done = self.0.sync();
        *self.1.syncing.lock().unwrap() += t.elapsed();
        done
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

// ---- many threads ----

/// What the threads share, as the store will: the log for one at a time, the index for all.
struct Both<F: Files> {
    log: Mutex<Log<F>>,
    index: RwLock<Model>,
    /// Every statement's bytes, by its id, before it is put.
    bytes: RwLock<HashMap<Id, Vec<u8>>>,
    /// Rows of which the erasure has begun, and has returned.
    begun: RwLock<BTreeSet<Id>>,
    erased: RwLock<BTreeSet<Id>>,
    /// The number in a fact's value only rises; this one is confirmed.
    value: [AtomicU64; 3],
    stop: AtomicBool,
    tidied: AtomicU64,
    /// The segment that is being tidied.
    segment: AtomicU64,
    /// Statements read again with the log held: only a tidying gives them another place.
    moved: AtomicU64,
}

const ROWS: usize = 200;

/// A row is erased once and gets nothing after that, so there are new ones as the rounds go on.
fn some_row(rng: &mut Rng, round: u64) -> Id {
    let mut row = [rng.below(ROWS) as u8; 32];
    row[..8].copy_from_slice(&(round / 2000).to_le_bytes());
    row
}

fn reading<F: Files>(b: &Both<F>, reader: &Reader<F>, seed: u64, counts: &Counts) -> (u64, u64) {
    let (mut rng, mut reads, mut again, mut looks) = (Rng(seed), 0, 0, 0);
    while !b.stop.load(Ordering::Acquire) {
        rest(&mut looks);
        reads += 1;
        if rng.below(3) == 0 {
            let k = rng.below(3);
            let least = b.value[k].load(Ordering::Acquire);
            let at = b.index.read().unwrap().fact(1, &[k as u8]).unwrap();
            let Some(at) = at else { continue };
            let v = counts.read(|| reader.fact(at, 1, &[k as u8])).or_else(|_| {
                again += 1;
                let log = b.log.lock().unwrap();
                let at = b.index.read().unwrap().fact(1, &[k as u8]).unwrap().unwrap();
                log.fact(at, 1, &[k as u8])
            });
            let v = v.expect("a fact that is there");
            let n = u64::from_le_bytes(v[..8].try_into().unwrap());
            assert!(v.chunks(8).all(|c| c == n.to_le_bytes()), "half a value");
            assert!(n >= least, "an old value: {n} after {least}");
            continue;
        }
        let e = {
            let m = b.index.read().unwrap();
            if m.rows.is_empty() {
                continue;
            }
            let mut one = || &m.rows[&(1 + rng.below(m.rows.len()) as u64)];
            // half of the looks go to the segment that is being tidied, if they find a row of it
            let segment = b.segment.load(Ordering::Relaxed);
            let first = one();
            let there = (reads % 2 == 0).then(|| (0..20).map(|_| one()).find(|e| u64::from(e.at.segment) == segment));
            there.flatten().unwrap_or(first).clone()
        };
        let gone = b.erased.read().unwrap().contains(&e.row);
        let s = counts.read(|| reader.statement(e.at, &e.statement)).or_else(|_| {
            again += 1;
            b.moved.fetch_add(1, Ordering::Relaxed);
            let log = b.log.lock().unwrap();
            let at = b.index.read().unwrap().rows[&e.number].at;
            log.statement(at, &e.statement)
        });
        let s = s.expect("a statement that is there");
        match s.bytes {
            Some(bytes) => {
                assert!(!gone, "erased, and read after that");
                assert!(bytes == b.bytes.read().unwrap()[&e.statement], "other bytes");
            }
            None => assert!(b.begun.read().unwrap().contains(&e.row), "erased by nobody"),
        }
    }
    (reads, again)
}

/// Tidies segments one after the other in its own thread. How many it finished.
fn tidying<F: Files>(b: &Both<F>) -> u64 {
    let (mut segment, mut done) = (1, 0);
    while !b.stop.load(Ordering::Acquire) {
        let begun = {
            let mut log = b.log.lock().unwrap();
            // no index is flushed here: the test does not cut the power
            let covers = log.covers().0;
            segment = if segment >= covers.segment { 1 } else { segment };
            (covers.segment > 1).then(|| log.begin_tidy(segment, covers).unwrap())
        };
        // others get the log between two tidyings
        std::thread::sleep(Duration::from_micros(100));
        let Some(mut t) = begun else { continue };
        b.segment.store(segment.into(), Ordering::Relaxed);
        while t.step().unwrap() {}
        let mut log = b.log.lock().unwrap();
        if let Some(c) = log.finish_tidy(&mut t).unwrap() {
            b.index.write().unwrap().add(&c);
            done += 1;
            b.tidied.store(done, Ordering::Release);
        }
        segment += 1;
    }
    done
}

fn many_threads<F: Files>(what: &str, files: F, rounds: u64) {
    let _turn = my_turn();
    let (begun, counts) = (Instant::now(), Arc::new(Counts::default()));
    let files = Arc::new(Counted(files, counts.clone()));
    let [mut puts, mut changes, mut erasures, mut done] = [0; 4];
    let log = Log::open(files.clone(), SETTINGS, Default::default()).unwrap().0;
    let reader = log.reader();
    let b = Both {
        log: Mutex::new(log),
        index: RwLock::default(),
        bytes: RwLock::default(),
        begun: RwLock::default(),
        erased: RwLock::default(),
        value: Default::default(),
        stop: AtomicBool::new(false),
        tidied: AtomicU64::new(0),
        segment: AtomicU64::new(0),
        moved: AtomicU64::new(0),
    };
    let (mut reads, mut again, mut tidied) = (0, 0, 0);
    std::thread::scope(|s| {
        let readers: Vec<_> = (0..3)
            .map(|i| {
                let (b, reader, counts) = (&b, reader.clone(), &counts);
                s.spawn(move || reading(b, &reader, i, counts))
            })
            .collect();
        let tidier = s.spawn(|| tidying(&b));
        let mut rng = Rng(9);
        // also when it panics, so that the others end
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let stop = Stop(&b.stop);
        let mut looks = 0;
        let met = || {
            let [tidied, moved] = [&b.tidied, &b.moved].map(|n| n.load(Ordering::Acquire));
            [("segments tidied", tidied, 10), ("statements read while their segment was tidied", moved, 10)]
        };
        for round in (1..).take_while(|n| go_on(what, begun, n - 1, rounds, &met())) {
            done = round;
            let mut log = b.log.lock().unwrap();
            match rng.below(4) {
                0 | 1 => {
                    let (id, row) = (rng.id(), some_row(&mut rng, round));
                    if b.begun.read().unwrap().contains(&row) {
                        continue;
                    }
                    let len = 20 * (5 + rng.below(45));
                    let bytes = plain(&mut rng, len);
                    b.bytes.write().unwrap().insert(id, bytes.clone());
                    puts += 1;
                    let put = Put { statement: id, row, first_held: round, bytes: &bytes };
                    let c = log.put(&[put], &TestRule).unwrap();
                    b.index.write().unwrap().add(&c);
                }
                2 => {
                    let k = rng.below(3);
                    let value = round.to_le_bytes().repeat(60);
                    let change = Change { space: 1, key: &[k as u8], value: Some(&value) };
                    let current = |s: u16, key: &[u8]| b.index.read().unwrap().fact(s, key);
                    changes += 1;
                    let c = log.change(&[change], &current).unwrap();
                    b.index.write().unwrap().add(&c);
                    b.value[k].store(round, Ordering::Release);
                    let safe: Position = log.covers().1;
                    if let Some(c) = log.tidy_facts(safe, &current, false).unwrap() {
                        b.index.write().unwrap().add(&c);
                    }
                }
                _ => {
                    let row = some_row(&mut rng, round);
                    let places = b.index.read().unwrap().voices(&row);
                    if places.is_empty() || rng.below(3) > 0 {
                        continue;
                    }
                    erasures += 1;
                    b.begun.write().unwrap().insert(row);
                    let c = log.erase(&row, &places, &TestRule).unwrap();
                    b.index.write().unwrap().add(&c);
                    b.erased.write().unwrap().insert(row);
                }
            }
            drop(log);
            // a lock that is taken again at once is not given to who waits for it
            rest(&mut looks);
        }
        drop(stop);
        for r in readers {
            let (n, a) = r.join().unwrap();
            (reads, again) = (reads + n, again + a);
        }
        tidied = tidier.join().unwrap();
    });
    println!(
        "{what}: {:?} for {done} rounds: {puts} puts, {changes} facts changed, {erasures} erasures, {tidied} segments \
         tidied; {reads} reads, {again} of them done again with the log held, {} for a tidying; {counts}",
        begun.elapsed(),
        b.moved.load(Ordering::Relaxed)
    );
    assert!(reads > 1000);
    let (log, m) = (b.log.into_inner().unwrap(), b.index.into_inner().unwrap());
    same(&made_again(&log).unwrap(), &m);
    let mut c = Content::default();
    for e in m.rows.values() {
        let s = log.statement(e.at, &e.statement).unwrap();
        c.rows.insert(e.number, (e.statement, e.row, 0, e.reading.clone(), s.bytes));
    }
    // of what was erased while a segment was copied nothing is left in any file
    let mut image = Image::new();
    for n in 1..=log.segments() {
        for name in [format!("log-{n:08}"), format!("log-{n:08}-b")] {
            if let Some(f) = files.open(&name, false).unwrap() {
                let mut b = vec![0; f.size().unwrap() as usize];
                f.read_at(&mut b, 0).unwrap();
                image.insert(name, b);
            }
        }
    }
    assert_eq!(left_over(&image, &c), None);
}

#[test]
fn many_threads_in_memory() {
    many_threads("in memory", Mem::default(), 4000);
}

#[test]
#[cfg(any(unix, windows))]
fn many_threads_on_real_files() {
    let dir = std::env::temp_dir().join(format!("ceg-reader-{}", std::process::id()));
    many_threads("on real files", SystemFiles::new(&dir).unwrap(), rounds(REAL).into());
    std::fs::remove_dir_all(dir).unwrap();
}

/// What is erased while its segment is copied is in neither file when the erasure returns, wherever the
/// copying is just then.
#[test]
fn erasing_while_a_segment_is_copied() {
    let mut in_the_copy = 0;
    for steps in 0..30 {
        let files = Mem::default();
        let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
        for i in 0..14u8 {
            let bytes = plain(&mut Rng(i.into()), 700);
            let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &bytes };
            m.add(&log.put(&[put], &TestRule).unwrap());
        }
        m.add(&log.erase(&[0; 32], &m.voices(&[0; 32]), &TestRule).unwrap());
        let mut t = log.begin_tidy(1, m.covers.0).unwrap();
        assert!(matches!(log.begin_tidy(1, m.covers.0).map(drop), Err(Error::Invalid(_))), "two at a time");
        for _ in 0..steps {
            if !t.step().unwrap() {
                break;
            }
        }
        for i in [1, 3, 5u8] {
            let tag = &plain(&mut Rng(i.into()), 700)[11..31];
            let there = |files: &Mem| files.image().into_iter().filter(|(_, f)| tags(f).any(|t| t == tag)).count();
            in_the_copy += usize::from(there(&files) == 2);
            m.add(&log.erase(&[i; 32], &m.voices(&[i; 32]), &TestRule).unwrap());
            assert_eq!(there(&files), 0, "after {steps} steps the text is left");
        }
        while t.step().unwrap() {}
        m.add(&log.finish_tidy(&mut t).unwrap().unwrap());
        assert!(matches!(log.finish_tidy(&mut t).map(drop), Err(Error::Invalid(_))));
        let c = content(&(log, m.clone())).unwrap();
        let erased: Vec<u64> = c.rows.iter().filter(|r| r.1 .4.is_none()).map(|r| *r.0).collect();
        assert_eq!(erased, [1, 2, 4, 6]);
        let ((log, _), _) = open(&files, SETTINGS, m.clone()).unwrap();
        same(&made_again(&log).unwrap(), &m);
    }
    assert!(in_the_copy > 10, "{in_the_copy}");
}

/// The steps outlive neither their log nor a tidying that was given up, and leave nothing behind.
#[test]
fn a_tidying_without_its_log() {
    let files = Mem::default();
    let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
    for i in 0..14u8 {
        let bytes = plain(&mut Rng(i.into()), 700);
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &bytes };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    m.add(&log.erase(&[0; 32], &m.voices(&[0; 32]), &TestRule).unwrap());
    let empty = |files: &Mem| files.image().get("log-00000001-b").is_none_or(Vec::is_empty);
    for steps in 0..14 {
        let mut t = log.begin_tidy(1, m.covers.0).unwrap();
        for _ in 0..steps {
            t.step().unwrap();
        }
        if steps % 2 == 0 {
            log.give_up_tidy(t).unwrap();
        } else {
            drop(log);
            log = open(&files, SETTINGS, m.clone()).unwrap().0 .0;
            assert!(matches!(t.step(), Err(Error::Stopped)), "{steps}");
            assert!(matches!(log.finish_tidy(&mut t).map(drop), Err(Error::Invalid(_))));
        }
        assert!(empty(&files), "{steps}");
        assert!(content(&(log, m.clone())).is_ok());
        log = open(&files, SETTINGS, m.clone()).unwrap().0 .0;
    }
    m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
    assert!(!empty(&files) && !files.image().contains_key("log-00000001"));
}

/// Fourteen rows of 700 bytes; row 0 is erased.
fn fourteen<F: TestDisk>(files: &F) -> Store<F> {
    let ((mut log, mut m), _) = open(files, SETTINGS, Model::default()).unwrap();
    for i in 0..14u8 {
        let bytes = plain(&mut Rng(i.into()), 700);
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &bytes };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    m.add(&log.erase(&[0; 32], &m.voices(&[0; 32]), &TestRule).unwrap());
    (log, m)
}

/// A step that comes while a record of its segment is half overwritten waits for that, and does not take the
/// record for a damaged one.
#[test]
fn a_step_in_the_middle_of_an_erasure() {
    let mut met = 0;
    for steps in 0..14 {
        let files = watched();
        let (mut log, mut m) = fourteen(&files);
        let mut t = log.begin_tidy(1, m.covers.0).unwrap();
        for _ in 0..steps {
            t.step().unwrap();
        }
        let t = Arc::new(Mutex::new(t));
        let (stepping, looks) = (t.clone(), Arc::new(Mutex::new(vec![])));
        let started = looks.clone();
        *files.1.lock().unwrap() = Some(Box::new(move |now| {
            if now == Now::Overwrite && started.lock().unwrap().is_empty() {
                let t = stepping.clone();
                started.lock().unwrap().push(std::thread::spawn(move || t.lock().unwrap().step()));
                std::thread::sleep(Duration::from_millis(15));
            }
        }));
        // nobody looks at what the step itself writes, for it would wait for itself
        let places: Vec<_> = (1..6u8).flat_map(|i| m.voices(&[i; 32])).filter(|at| at.segment == 1).collect();
        for (i, at) in places.iter().enumerate() {
            m.add(&log.erase(&[i as u8 + 1; 32], &[*at], &TestRule).unwrap());
        }
        *files.1.lock().unwrap() = None;
        for step in looks.lock().unwrap().drain(..) {
            met += 1;
            step.join().unwrap().unwrap();
        }
        while t.lock().unwrap().step().unwrap() {}
        m.add(&log.finish_tidy(&mut t.lock().unwrap()).unwrap().unwrap());
        content(&(log, m)).unwrap();
    }
    assert!(met > 10);
}

/// The word which file is being made is lost, and the power goes at any moment of making it: a new file that
/// is not whole is never taken for the segment.
#[test]
fn a_copy_nobody_knows_of() {
    let files = SimFiles::new();
    let (mut log, mut m) = fourteen(&files);
    let before = content(&(log, m.clone())).unwrap();
    log = open(&files, SETTINGS, m.clone()).unwrap().0 .0;
    let from = files.record().len();
    m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
    let record = files.record();
    let (mut both, mut others) = (0, Others::than(files.disk()));
    for after in from..=record.len() {
        for variant in 0..40 {
            let mut disk = record.disk(after, variant, &mut SimRng(after as u64 * 100 + variant));
            others.see(&disk);
            disk.0.remove("tidying");
            let there = |b: &&str| disk.0.get(&format!("log-00000001{b}")).is_some_and(|f| !f.is_empty());
            let two = ["", "-b"].iter().all(there);
            both += usize::from(two);
            let (store, damage) = open(&SimFiles::from_disk(disk, false), SETTINGS, Model::default()).unwrap();
            // the note cannot be missing by a power cut alone
            assert_eq!(damage.len(), usize::from(two), "after {after}, disk {variant}: {damage:?}");
            assert_eq!(content(&store).unwrap(), before, "after {after}, disk {variant}");
        }
    }
    assert!(both > 100 && others.n > 100, "{both} {}", others.n);
}

// ---- a file that is open while it is deleted ----

/// Files of which none can be deleted while somebody has it open, as on a Windows without POSIX deletes: there
/// the name would stay, and could not be used again. Here the delete says so.
struct Strict<F: Files>(F, Arc<Mutex<HashMap<String, usize>>>);
struct StrictFile<F: Files>(Option<F::File>, String, Arc<Mutex<HashMap<String, usize>>>);

impl<F: Files> Strict<F> {
    fn new(files: F) -> Self {
        Strict(files, Arc::default())
    }
}

impl<F: Files> Files for Strict<F> {
    type File = StrictFile<F>;
    fn open(&self, name: &str, create: bool) -> Result<Option<StrictFile<F>>> {
        let f = self.0.open(name, create)?;
        Ok(f.map(|f| {
            *self.1.lock().unwrap().entry(name.into()).or_default() += 1;
            StrictFile(Some(f), name.into(), self.1.clone())
        }))
    }
    fn delete(&self, name: &str) -> Result<()> {
        let closed = || match self.1.lock().unwrap().get(name) {
            Some(n) if *n > 0 => Err(Error::Io(std::io::Error::other(format!("{name} is open {n} times")))),
            _ => Ok(()),
        };
        // before and after, and not held meanwhile: whoever opens it just then is to be found, not to wait
        closed()?;
        self.0.delete(name)?;
        closed()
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

impl<F: Files> File for StrictFile<F> {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.as_ref().unwrap().read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.as_ref().unwrap().write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.0.as_ref().unwrap().sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.as_ref().unwrap().truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.as_ref().unwrap().size()
    }
}

impl<F: Files> Drop for StrictFile<F> {
    fn drop(&mut self) {
        let mut open = self.2.lock().unwrap_or_else(|e| e.into_inner());
        self.0 = None;
        *open.get_mut(&self.1).unwrap() -= 1;
    }
}

/// Three threads read one piece all the time while it is removed and put again, whole and in steps, and
/// given up in between. `room` says how much the disk has left: with none, the file goes before the log can
/// say so.
fn one_piece<F: Files>(what: &str, files: F, rounds: u32, room: &dyn Fn(Option<u64>)) {
    let _turn = my_turn();
    let (begun, counts) = (Instant::now(), Arc::new(Counts::default()));
    let files = Arc::new(Counted(files, counts.clone()));
    let [mut puts, mut given_up, mut done] = [0; 3];
    let hash = [0xcd; 32];
    let bytes: Vec<u8> = (0..150_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let log = Log::open(files, SETTINGS, Default::default()).unwrap().0;
    let (reader, log) = (log.reader(), Mutex::new(log));
    let (index, stop) = (RwLock::new(Model::default()), AtomicBool::new(false));
    let (whole, again, none) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    let at = || index.read().unwrap().fact(PIECES, &hash).unwrap();
    std::thread::scope(|s| {
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        for _ in 0..3 {
            s.spawn(|| {
                let mut looks = 0;
                while !stop.load(Ordering::Acquire) {
                    rest(&mut looks);
                    let Some(place) = at() else {
                        none.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let b = counts.read(|| reader.read_piece(place, &hash, 0, bytes.len())).ok().or_else(|| {
                        again.fetch_add(1, Ordering::Relaxed);
                        let log = log.lock().unwrap();
                        at().map(|place| log.read_piece(place, &hash, 0, bytes.len()).unwrap())
                    });
                    if let Some(b) = b {
                        assert!(b == bytes, "other bytes");
                        whole.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
        let _stop = Stop(&stop);
        let current = |space: u16, key: &[u8]| index.read().unwrap().fact(space, key);
        let tell = |c| index.write().unwrap().add(&c);
        let met = || {
            let [whole, again] = [&whole, &again].map(|n| n.load(Ordering::Acquire));
            [("whole reads", whole, 50), ("reads while the piece was going", again, 20)]
        };
        for round in (0u32..).take_while(|n| go_on(what, begun, u64::from(*n), rounds.into(), &met())) {
            done = round + 1;
            let mut writer = {
                let mut log = log.lock().unwrap();
                if round % 3 == 0 {
                    tell(log.put_whole(&hash, bytes.len() as u64, &mut &bytes[..], &current).unwrap());
                    None
                } else {
                    let (w, c) = log.begin(&hash, bytes.len() as u64, &current).unwrap();
                    tell(c);
                    Some(w)
                }
            };
            if let Some(w) = &mut writer {
                w.write(&bytes[..70_000]).unwrap();
                w.write(&bytes[70_000..]).unwrap();
            }
            if round % 3 == 2 {
                given_up += 1;
                tell(log.lock().unwrap().give_up_piece(writer.unwrap(), &current).unwrap());
                continue;
            }
            if let Some(w) = &mut writer {
                tell(log.lock().unwrap().finish_piece(w, &current).unwrap());
            }
            std::thread::sleep(Duration::from_micros(300));
            puts += 1;
            // the writer is still there, and done
            let mut log = log.lock().unwrap();
            room(Some(0));
            tell(log.remove_piece(&hash, &current).unwrap());
            room(None);
        }
    });
    let [whole, again, none] = [whole, again, none].map(AtomicU64::into_inner);
    println!(
        "{what}: {:?} for {done} rounds: {puts} puts and removes, {given_up} given up; {whole} reads, {again} of them \
         done again with the log held, {none} times there was no piece; {counts}",
        begun.elapsed()
    );
}

#[test]
fn a_piece_removed_while_it_is_read() {
    one_piece("a piece in memory", Strict::new(Mem::default()), 600, &|_| {});
}

#[test]
#[cfg(any(unix, windows))]
fn a_piece_removed_while_it_is_read_on_real_files() {
    let dir = std::env::temp_dir().join(format!("ceg-piece-{}", std::process::id()));
    // as the system does it, and then so that every file open at a delete is found
    one_piece("a piece on real files", SystemFiles::new(dir.join("a")).unwrap(), rounds(PIECE), &|_| {});
    one_piece(
        "the same, files that must be closed",
        Strict::new(SystemFiles::new(dir.join("b")).unwrap()),
        rounds(PIECE),
        &|_| {},
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// The same where nothing fits on the disk any more when the piece is to go.
#[test]
fn a_piece_removed_from_a_full_disk_while_it_is_read() {
    let files = SimFiles::from_disk(Default::default(), false);
    one_piece("a piece on a full disk", Strict::new(files.clone()), 600, &|free| files.set_free(free));
}

/// Neither has a reader a segment's old file open when that goes.
#[test]
fn a_segment_removed_while_it_is_read() {
    many_threads("files that must be closed", Strict::new(Mem::default()), 20_000);
}

/// A reader with a place in a segment of facts that is given up, at every moment of giving it up: it may not
/// leave the file open.
#[test]
fn an_old_place_of_a_fact_while_its_segment_goes() {
    let files = Strict::new(watched());
    let watch = files.0 .1.clone();
    let log = Log::open(Arc::new(files), SETTINGS, Default::default()).unwrap().0;
    let (mut log, mut m) = (log, Model::default());
    let reader = log.reader();
    let old = Arc::new(Mutex::new(vec![]));
    let asked = old.clone();
    let looks = Arc::new(AtomicU64::new(0));
    let counted = looks.clone();
    *watch.lock().unwrap() = Some(Box::new(move |now| {
        // while a record is overwritten a reader has to wait, and here that would be for itself
        if now != Now::Overwrite {
            for at in asked.lock().unwrap().iter() {
                counted.fetch_add(1, Ordering::Relaxed);
                assert!(matches!(reader.fact(*at, 1, b"k"), Err(Error::Damaged { .. })));
                assert!(reader.piece_len(*at, &[1; 32]).is_err());
            }
        }
    }));
    for i in 0..60u8 {
        let was = m.fact(1, b"k").unwrap();
        let c = [Change { space: 1, key: b"k", value: Some(&[i; 700]) }];
        m.add(&log.change(&c, &|s, k| m.fact(s, k)).unwrap());
        old.lock().unwrap().extend(was);
        if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap() {
            // written again at the end: this place is an old one too
            old.lock().unwrap().clear();
            m.add(&c);
        }
    }
    assert!(looks.load(Ordering::Relaxed) > 100);
}

/// A log is closed and opened again while somebody still has a reader, a tidying or a writer of a piece of it.
/// Nothing of the old one keeps a file open that the new one deletes.
#[test]
fn what_is_left_of_a_closed_log_has_no_file_open() {
    let files = Arc::new(Strict::new(Mem::default()));
    let mut m = Model::default();
    let mut log = Log::open(files.clone(), SETTINGS, Default::default()).unwrap().0;
    for i in 0..14u8 {
        let bytes = plain(&mut Rng(i.into()), 700);
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &bytes };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    m.add(&log.erase(&[0; 32], &m.voices(&[0; 32]), &TestRule).unwrap());
    let (mut w, c) = log.begin(&[5; 32], 100, &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
    w.write(&[1; 50]).unwrap();
    let reader = log.reader();
    let place = m.rows[&2].at;
    assert!(reader.statement(place, &[1; 32]).is_ok());
    let mut t = log.begin_tidy(1, m.covers.0).unwrap();
    for _ in 0..4 {
        t.step().unwrap();
    }
    drop(log);

    let mut log = Log::open(files.clone(), SETTINGS, m.covers).unwrap().0;
    m.add(&log.remove_piece(&[5; 32], &|s, k| m.fact(s, k)).unwrap());
    assert!(matches!(t.step(), Err(Error::Stopped)));
    assert!(matches!(w.write(&[1; 50]), Err(Error::Invalid(_))));
    assert!(matches!(w.sync(), Err(Error::Invalid(_))));
    assert!(reader.statement(place, &[1; 32]).is_err(), "it is not of this log");
    m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
    // and in the same log: a piece is removed though its writer is there
    let (mut w, c) = log.begin(&[6; 32], 100, &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
    w.write(&[1; 50]).unwrap();
    m.add(&log.remove_piece(&[6; 32], &|s, k| m.fact(s, k)).unwrap());
    assert!(matches!(w.write(&[1; 50]), Err(Error::Invalid(_))));
}
