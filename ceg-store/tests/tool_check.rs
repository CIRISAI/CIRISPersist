//! `ceg_store::check` with the rule, on indexes that stores made: what a power cut leaves of them, and what is left
//! after hurts in the log. An index that was kept says what one made again says, and where it is wrong it is found.
#![cfg(all(feature = "redb", feature = "check"))]
mod store_common;
#[cfg(any(unix, windows))]
mod tool_common;
use ceg_store::{
    check::{Anew, Answer, How, Part},
    files::{Durability, File, Files},
    index::{Commit, Fact, Index, Line, RedbIndex, Table, Walk},
    log::{Change, Log},
    sim::{Disk, SimFiles},
    store::Store,
    types::{At, Put, Reading, Rule},
    Error, Result,
};
use std::{
    collections::BTreeSet,
    mem::ManuallyDrop,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use store_common::{env, id, random_statement, seeded, settings, statement, ByBytes, Run, KINDS};

/// `ByBytes`, with the rows in order of their id under every key too.
struct Rules;

impl Rule for Rules {
    fn version(&self) -> u64 {
        9
    }
    fn read(&self, statement: &[u8]) -> Reading {
        let reading = ByBytes(1).read(statement);
        Reading { by_row: reading.keys.clone(), ..reading }
    }
}

type Sim = Store<SimFiles, RedbIndex<SimFiles>, Rules>;

fn open(files: &SimFiles) -> Result<Sim> {
    Ok(Store::open(Arc::new(files.clone()), || RedbIndex::open(files.clone()), Rules, settings())?.0)
}

/// What a store is after everything was done to it under another rule, and then some more under this one: puts, a
/// row in several voices, erasures, tidying, facts, proofs. The index is flushed now and then.
fn worked(seed: u64) -> SimFiles {
    let files = SimFiles::new();
    let mut run = Run::new(&files, seed, settings(), None).unwrap();
    (0..2 * KINDS.len()).for_each(|_| run.step().unwrap());
    drop(run);
    let mut rng = seeded(seed + 1000);
    let mut store = open(&files).unwrap();
    for i in 0..40u64 {
        let bytes = random_statement(&mut rng);
        let put = Put { statement: id(1 << 40 | i), row: id(rng.below(20)), first_held: i, bytes: &bytes };
        let number = store.put(&[put]).unwrap()[0].number;
        store.set_proof(number, 1 + i % 2, b"a proof").unwrap();
        match i % 8 {
            2 => _ = store.erase(&id(rng.below(20))).unwrap(),
            4 => store.change(&[Change { space: 1, key: &[i as u8 % 3], value: Some(&bytes) }]).unwrap(),
            6 => _ = store.tidy(1 + rng.below(u64::from(store.segments()) - 1) as u32).unwrap(),
            7 => {
                store.close().unwrap();
                store = open(&files).unwrap();
            }
            _ => {}
        }
    }
    files
}

/// Files that can be taken back from the one who has them.
struct Lent<F: Files>(Arc<Mutex<Given<F>>>);
/// The files, and every one of them that was opened.
type Given<F> = (Option<F>, Vec<Slot<F>>);
type Slot<F> = Arc<Mutex<Option<<F as Files>::File>>>;
struct LentFile<F: Files>(Slot<F>);

fn gone() -> Error {
    Error::Io(std::io::Error::other("taken back"))
}

impl<F: Files> Files for Lent<F> {
    type File = LentFile<F>;
    fn open(&self, name: &str, create: bool) -> Result<Option<LentFile<F>>> {
        let mut lent = self.0.lock().unwrap();
        let Some(file) = lent.0.as_ref().ok_or_else(gone)?.open(name, create)? else { return Ok(None) };
        let slot = Arc::new(Mutex::new(Some(file)));
        lent.1.push(slot.clone());
        Ok(Some(LentFile(slot)))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.lock().unwrap().0.as_ref().ok_or_else(gone)?.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.lock().unwrap().0.as_ref().ok_or_else(gone)?.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.0.lock().unwrap().0.as_ref().ok_or_else(gone)?.free_space()
    }
    fn durability(&self) -> Durability {
        self.0.lock().unwrap().0.as_ref().map_or(Durability::BestEffort, F::durability)
    }
}
impl<F: Files> File for LentFile<F> {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.lock().unwrap().as_ref().ok_or_else(gone)?.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.lock().unwrap().as_ref().ok_or_else(gone)?.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.0.lock().unwrap().as_ref().ok_or_else(gone)?.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.lock().unwrap().as_ref().ok_or_else(gone)?.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.lock().unwrap().as_ref().ok_or_else(gone)?.size()
    }
}

/// An index that may be wrong. It is never dropped: its engine may panic there, even twice, and that ends the process. So
/// it stays in memory until the test ends; it has next to no cache, and the disk under it is taken back.
struct Opened<F: Files>(ManuallyDrop<RedbIndex<Lent<F>>>, Lent<F>);

fn opened<F: Files>(files: F) -> Result<Opened<F>> {
    let lent = Arc::new(Mutex::new((Some(files), vec![])));
    let index = RedbIndex::open_with_cache(Lent(lent.clone()), 0)?;
    Ok(Opened(ManuallyDrop::new(index), Lent(lent)))
}

impl<F: Files> Drop for Opened<F> {
    fn drop(&mut self) {
        let mut lent = self.1 .0.lock().unwrap_or_else(|e| e.into_inner());
        lent.0 = None;
        for slot in lent.1.drain(..) {
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }
}
impl<F: Files> std::ops::Deref for Opened<F> {
    type Target = RedbIndex<Lent<F>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl<F: Files> std::ops::DerefMut for Opened<F> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Bring the index of a disk up to date with its rule, and compare it. `None`: it is not of this log, or there is none.
fn check(disk: &Disk, rule: Option<&dyn Rule>) -> Option<(Anew, Answer)> {
    check_of(disk, &Rules, rule)
}

/// The same for an index that was made under `by`.
fn check_of(disk: &Disk, by: &dyn Rule, rule: Option<&dyn Rule>) -> Option<(Anew, Answer)> {
    let files = SimFiles::from_disk(disk.clone(), false);
    let mut index = opened(files.clone()).ok()?;
    let (a, b, version) = index.covers();
    let (log, opening) = Log::open(Arc::new(files), settings().log, (a, b)).ok()?;
    if !opening.index_fits || version != by.version() {
        return None;
    }
    log.walk((a, b), by, &mut |c| index.add(&c)).ok()?;
    let (anew, mut answer) = (Anew::of(&log, rule), Answer::default());
    anew.compare(&*index, &mut answer);
    Some((anew, answer))
}

fn each(n: usize, f: impl Fn(usize) + Sync) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(2, |n| n.get()) {
            s.spawn(|| loop {
                match next.fetch_add(1, Ordering::Relaxed) {
                    i if i < n => f(i),
                    _ => break,
                }
            });
        }
    });
}

/// `CHECK_CUTS`: how many disks.
#[test]
fn an_index_after_a_power_cut_is_right() {
    let files = worked(21);
    let record = files.record();
    let n = env("CHECK_CUTS", 1500) as usize;
    let [compared, erased, behind] = [(); 3].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        // the second half of the work is under this rule
        let after = record.len() / 2 + i * (record.len() / 2) / n;
        let disk = record.disk(after, i as u64, &mut seeded(i as u64));
        let Some((anew, answer)) = check(&disk, Some(&Rules)) else {
            // the power went while the index was made anew under this rule: there is still the one of the rule before, or one just begun
            let version = opened(SimFiles::from_disk(disk.clone(), false)).unwrap().covers().2;
            assert!(version != Rules.version(), "after {after}: an index of this rule was not compared");
            return;
        };
        assert!(answer.differences.is_empty() && answer.broke_off.is_none(), "after {after}: {answer:?}");
        assert_eq!(answer.parts.iter().filter(|p| p.1 == How::Full).count(), 8);
        compared.fetch_add(1, Ordering::Relaxed);
        // the cut left an index that is behind the log, so it was brought up to date
        let (a, b, _) = opened(SimFiles::from_disk(disk.clone(), false)).unwrap().covers();
        behind.fetch_add(usize::from((a, b) != (anew.index.covers().0, anew.index.covers().1)), Ordering::Relaxed);
        let mut some = 0;
        anew.index
            .feed(0, &mut |h| {
                some += usize::from(h.erased);
                Walk::On
            })
            .unwrap();
        erased.fetch_add(some.min(1), Ordering::Relaxed);
    });
    println!("{n} disks: {compared:?} indexes compared, {erased:?} with erased statements, {behind:?} behind the log");
    assert!(behind.into_inner() > n / 4);
    assert!(compared.into_inner() > n / 2 && erased.into_inner() > n / 4);
}

/// The log is hurt behind the back of an index that was closed with it. The index is right, and nothing is said against it
/// but where the log lost something and nothing in it says so.
#[test]
fn an_index_is_not_blamed_for_the_log() {
    let whole = worked(22).disk();
    let logs: Vec<_> = whole.0.keys().filter(|n| n.starts_with("log-") || n.starts_with("own-0")).cloned().collect();
    let n = env("CHECK_HURTS", 1500) as usize;
    let [compared, left_out] = [(); 2].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = seeded(i as u64 * 7 + 1);
        let mut disk = whole.clone();
        for _ in 0..1 + rng.below(3) {
            let b = Arc::make_mut(disk.0.get_mut(&logs[rng.below(logs.len() as u64) as usize]).unwrap());
            let at = rng.below(b.len() as u64) as usize;
            match rng.below(3) {
                0 => b[at] ^= 1 << rng.below(8),
                1 => (at..b.len().min(at + 512)).for_each(|i| b[i] = 0),
                _ => b[at / 512 * 512] ^= 0xFF,
            }
        }
        for rule in [Some(&Rules as &dyn Rule), None] {
            let (anew, answer) = check(&disk, rule).unwrap();
            assert!(answer.left_out == 0 || !anew.damage.is_empty(), "{i}: left out, and the log is sound: {answer:?}");
            assert!(answer.differences.is_empty() && answer.broke_off.is_none(), "{i}: {answer:?}");
            compared.fetch_add(1, Ordering::Relaxed);
            left_out.fetch_add(answer.left_out.min(1), Ordering::Relaxed);
        }
    });
    println!("{n} hurt logs: {compared:?} comparisons, {left_out:?} with statements left out");
    assert!(compared.into_inner() == 2 * n && left_out.into_inner() > n / 4);
}

fn sum(block: u64, bytes: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&block.to_le_bytes());
    h.update(bytes);
    match h.finalize() {
        c if c.count_ones() < 2 => !c,
        c => c,
    }
}

/// All an index has, but the bytes of proofs. An entry of an erased statement that the log does not keep, or may
/// keep less of, is not there.
fn all(index: &dyn Index) -> Result<Vec<String>> {
    let (mut all, mut erased) = (vec![], vec![]);
    // a wrong index could go round for ever: enough is enough
    let most = 100_000;
    index.feed(0, &mut |h| {
        all.push(format!("{h:?}"));
        erased.extend(h.erased.then_some(h.number));
        if all.len() < most {
            Walk::On
        } else {
            Walk::Stop
        }
    })?;
    for table in Table::ALL {
        index.lines(table, &mut |line| {
            let of_erased = match &line {
                Line::Name(_, n)
                | Line::Key(_, n)
                | Line::ByRow(_, _, n)
                | Line::Room(_, _, n)
                | Line::Waiting(_, n) => erased.contains(n),
                Line::Proof(..) => true,
                _ => false,
            };
            if !of_erased {
                all.push(format!("{line:?}"));
            }
            if all.len() < most {
                Walk::On
            } else {
                Walk::Stop
            }
        })?;
    }
    Ok(all)
}

/// Every line of every table, with what [`all`] and the comparison leave out: the bytes of proofs, and what erased statements have
/// more than the log keeps.
fn everything(disk: &Disk) -> Option<Vec<String>> {
    let index = opened(SimFiles::from_disk(disk.clone(), false)).ok()?;
    let mut all = vec![];
    for table in Table::ALL {
        index
            .lines(table, &mut |line| {
                all.push(format!("{line:?}"));
                if all.len() < 100_000 {
                    Walk::On
                } else {
                    Walk::Stop
                }
            })
            .ok()?;
    }
    Some(all)
}

/// Every line that a table has, for [`looked_up`].
fn lines_of(index: &dyn Index) -> Vec<Line> {
    let mut all = vec![];
    let add = &mut |line| {
        all.push(line);
        Walk::On
    };
    Table::ALL.iter().for_each(|t| index.lines(*t, add).unwrap());
    all
}

/// What the index of a disk answers when it is asked for each of these by its key. A wrong bit in an inner page of a tree leaves every line
/// where it was, and leads whoever looks one up elsewhere.
fn looked_up(disk: &Disk, lines: &[Line]) -> Option<Vec<String>> {
    let index = opened(SimFiles::from_disk(disk.clone(), false)).ok()?;
    let mut answers = vec![];
    for line in lines {
        let mut found = vec![];
        let held = &mut |h: ceg_store::types::Held| {
            found.push(h.number);
            Walk::On
        };
        let done = match line {
            Line::Voice(row, _) => index.voices(row, held),
            Line::Waiting(row, _) => index.waiting(row, held),
            Line::Room(room, family, _) => index.room(room, &[*family], held),
            Line::Name(row, _) => index.namers(row, held),
            Line::Key(key, _) => index.under(key, held),
            Line::Statement(id, _) => index.statement(id).map(|h| found.extend(h.map(|h| h.number))),
            Line::Proof(n, ..) => index.proof(*n).map(|p| found.extend(p.map(|p| p.0))),
            Line::Fact(space, key, _) => index
                .fact(*space, key)
                .map(|at| found.extend(at.map(|at| u64::from(at.segment) << 32 | u64::from(at.offset)))),
            Line::ByRow(key, ..) => index.rows_under(&[*key], None, &mut |row| {
                found.push(u64::from(crc32fast::hash(row)));
                Walk::On
            }),
        };
        answers.push(format!("{found:?} {}", done.is_ok()));
    }
    Some(answers)
}

/// Panics that are not the engine's: of the crate itself, or of a test.
static OTHERS: AtomicUsize = AtomicUsize::new(0);

/// From here on a panic of the index's engine is not printed; any other is, and is counted, for a test that catches panics.
fn quiet() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let others = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !info.location().is_some_and(|l| l.file().contains("redb")) {
                OTHERS.fetch_add(1, Ordering::Relaxed);
                others(info);
            }
        }));
    });
}

fn caught<T>(f: &dyn Fn() -> Option<T>) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(None)
}

/// Where in the file of the index the names stand that held statements have, each with its statement's number behind it, as the
/// table of names has them, also in what the engine left of an older one. Where a voice of the same row looks the same it is left out.
fn names_in_the_file(index: &dyn Index, file: &[u8]) -> Vec<usize> {
    let (mut held, mut names, mut voices) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    index
        .feed(0, &mut |h| {
            held.extend((!h.erased).then_some(h.number));
            Walk::On
        })
        .unwrap();
    for table in [Table::Names, Table::Voices] {
        index
            .lines(table, &mut |line| {
                match line {
                    Line::Name(id, n) if held.contains(&n) => _ = names.insert((id, n)),
                    Line::Voice(id, n) => _ = voices.insert((id, n)),
                    _ => {}
                }
                Walk::On
            })
            .unwrap();
    }
    let mut places = vec![];
    for (id, n) in names.difference(&voices) {
        // how many bytes of the number follow, and those
        let number: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        let entry = [&id[..], &[number.len() as u8], &number].concat();
        places.extend(file.windows(entry.len()).enumerate().filter(|(_, w)| **w == entry).map(|(at, _)| at));
    }
    places
}

/// One bit of the index is wrong, under a right checksum. If the index then has something else than before, the
/// comparison with the rule finds it. Without the rule some of that is passed over: mostly what a held statement names,
/// and few of the bits are there, so more of them are drawn from those places alone.
#[test]
fn a_wrong_bit_in_the_index() {
    const BLOCK: usize = 4096;
    let whole = worked(23).disk();
    let original = all(&RedbIndex::open(SimFiles::from_disk(whole.clone(), false)).unwrap()).unwrap();
    let all_there_is = everything(&whole).unwrap();
    let lines = lines_of(&*opened(SimFiles::from_disk(whole.clone(), false)).unwrap());
    let answers = looked_up(&whole, &lines).unwrap();
    let blocks = (whole.0["index"].len() / BLOCK - 3).min(1024);
    let names = {
        let index = RedbIndex::open(SimFiles::from_disk(whole.clone(), false)).unwrap();
        names_in_the_file(&index, &whole.0["index"])
    };
    let n = env("CHECK_BITS", 6000) as usize;
    let in_names = n / 5;
    let [other, with, without, stopped, rule_alone] = [(); 5].map(|()| AtomicUsize::new(0));
    quiet();
    let missed = Mutex::new(vec![]);
    each(n + in_names, |i| {
        let mut rng = seeded(i as u64 + 5);
        let mut disk = whole.clone();
        let index = Arc::make_mut(disk.0.get_mut("index").unwrap());
        let at = match i.checked_sub(n) {
            None => (3 + i % blocks) * BLOCK + rng.below(BLOCK as u64) as usize,
            Some(i) => names[i % names.len()] + rng.below(32) as usize,
        };
        let block = at / BLOCK - 3;
        let start = (3 + block) * BLOCK;
        index[at] ^= 1 << rng.below(8);
        let crc = sum(block as u64 + 1, &index[start..start + BLOCK]);
        index[2 * BLOCK + block * 4..][..4].copy_from_slice(&crc.to_le_bytes());
        let differs = caught(&|| {
            let index = opened(SimFiles::from_disk(disk.clone(), false)).ok()?;
            Some(all(&*index).ok()? != original)
        });
        let found = |rule: Option<&dyn Rule>| {
            caught(&|| check(&disk, rule).map(|(_, a)| !a.differences.is_empty() || a.broke_off.is_some()))
        };
        let (Some(differs), Some(a), Some(b)) = (differs, found(Some(&Rules)), found(None)) else {
            stopped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if !differs && (a || b) {
            // no false alarm: something that is not compared is another, or an answer is
            let is_other = caught(&|| everything(&disk)).is_none_or(|e| e != all_there_is)
                || caught(&|| looked_up(&disk, &lines)).is_none_or(|a| a != answers);
            assert!(is_other, "{i}: nothing is wrong, and it is told");
        }
        if differs && !a {
            missed.lock().unwrap().push(i);
        }
        other.fetch_add(usize::from(differs), Ordering::Relaxed);
        with.fetch_add(usize::from(differs && a), Ordering::Relaxed);
        without.fetch_add(usize::from(differs && b), Ordering::Relaxed);
        rule_alone.fetch_add(usize::from(i >= n && differs && a && !b), Ordering::Relaxed);
    });
    println!(
        "{n} wrong bits in {blocks} blocks and {in_names} in {} places of names: {other:?} change what the index has, {with:?} found with the rule, \
         {without:?} without, and in names {rule_alone:?} with the rule alone; {stopped:?} do not open, or stop the engine",
        names.len()
    );
    let missed = missed.into_inner().unwrap();
    assert!(missed.is_empty(), "not found with the rule: {missed:?}");
    assert!(without.into_inner() < with.into_inner() && other.into_inner() > n / 50);
    assert!(stopped.into_inner() > n / 200);
    assert_eq!(OTHERS.load(Ordering::Relaxed), 0, "a panic that is not the engine's was caught");
    // under SHIFT 0 to 15 it is 24 to 66, and 1 to 5 if these bits lie anywhere in the file
    assert!(rule_alone.into_inner() > n / 500);
}

/// The same on one made disk, where it has to happen: nothing in it is drawn. The index is of a store that differs in nothing but
/// the name that a held statement has in its text. Only who reads the text can know that, and without the rule nothing is claimed.
#[test]
fn a_wrong_name_is_found_with_the_rule_alone() {
    let made = |name: u8| {
        let files = SimFiles::new();
        let store = open(&files).unwrap();
        for (n, bytes) in [(1, statement(&[name], &[5], 0, 0, b"a text")), (2, statement(&[3], &[], 0, 0, b"the last"))]
        {
            store.put(&[Put { statement: id(100 + n), row: id(n), first_held: n, bytes: &bytes }]).unwrap();
        }
        store.close().unwrap();
        files.disk()
    };
    let (mut disk, other) = (made(8), made(9));
    for rule in [Some(&Rules as &dyn Rule), None] {
        assert!(check(&disk, rule).unwrap().1.differences.is_empty());
    }
    disk.0.insert("index".into(), other.0["index"].clone());
    let (with, without) = (check(&disk, Some(&Rules)).unwrap().1, check(&disk, None).unwrap().1);
    assert!(!with.differences.is_empty() && with.broke_off.is_none(), "{with:?}");
    assert!(with.differences.iter().any(|d| d.part == Part::Table(Table::Names)), "{with:?}");
    assert!(without.differences.is_empty() && without.broke_off.is_none(), "{without:?}");
    let names = without.parts.iter().find(|p| p.0 == Part::Table(Table::Names)).unwrap();
    assert!(matches!(names.1, How::Partly(_)), "{names:?}");
}

/// Files that write down which blocks of the index were read.
#[derive(Clone)]
struct Watched(SimFiles, Arc<Mutex<BTreeSet<u64>>>);
struct WatchedFile(<SimFiles as Files>::File, Option<Arc<Mutex<BTreeSet<u64>>>>);

impl Files for Watched {
    type File = WatchedFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<WatchedFile>> {
        let read = (name == "index").then(|| self.1.clone());
        Ok(self.0.open(name, create)?.map(|f| WatchedFile(f, read)))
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
impl File for WatchedFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        if let Some(read) = &self.1 {
            read.lock().unwrap().extend(at / 4096..(at + buf.len() as u64).div_ceil(4096));
        }
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// The same alterations as `tool_sim::an_index_with_wrong_blocks_stops_nothing` makes: 1 to 4 bytes of a block. How many
/// are seen with the rule, and where those lie that are not. `CHECK_BLOCKS=1500`
#[test]
fn where_unseen_alterations_lie() {
    // the very index of that test, and one with the table of rows in order of their id filled
    let files = SimFiles::new();
    let mut run = Run::new(&files, 13, settings(), None).unwrap();
    (0..2 * KINDS.len()).for_each(|_| run.step().unwrap());
    drop(run);
    alter(&files.disk(), &ByBytes(1));
    alter(&worked(13).disk(), &Rules);
}

fn alter(whole: &Disk, by: &dyn Rule) {
    const BLOCK: usize = 4096;
    // which blocks are read when it is opened and all of it is compared
    let read = Arc::<Mutex<BTreeSet<u64>>>::default();
    {
        let files = SimFiles::from_disk(whole.clone(), false);
        let index = opened(Watched(files.clone(), read.clone())).unwrap();
        let (a, b, _) = index.covers();
        let log = Log::open(Arc::new(files), settings().log, (a, b)).unwrap().0;
        let mut answer = Answer::default();
        Anew::of(&log, Some(by)).compare(&*index, &mut answer);
        assert!(answer.differences.is_empty() && answer.broke_off.is_none());
    }
    let read = read.lock().unwrap().clone();
    let original = everything(whole).unwrap();
    let what_is_compared = all(&*opened(SimFiles::from_disk(whole.clone(), false)).unwrap()).unwrap();
    let blocks = (whole.0["index"].len() / BLOCK - 3).min(1024);
    let n = env("CHECK_BLOCKS", 600) as usize;
    let [with, without, free, left_out, unused] = [(); 5].map(|()| AtomicUsize::new(0));
    quiet();
    each(n, |i| {
        let mut rng = seeded(i as u64 + 77);
        let mut disk = whole.clone();
        let index = Arc::make_mut(disk.0.get_mut("index").unwrap());
        let block = i % blocks;
        let start = (3 + block) * BLOCK;
        for _ in 0..1 + rng.below(4) {
            let within = if rng.below(2) == 0 { 64 } else { BLOCK as u64 };
            index[start + rng.below(within) as usize] = rng.next() as u8;
        }
        let crc = sum(block as u64 + 1, &index[start..start + BLOCK]);
        index[2 * BLOCK + block * 4..][..4].copy_from_slice(&crc.to_le_bytes());
        // an index that does not open, or stops its engine, is seen too
        let seen = |rule: Option<&dyn Rule>| {
            let found =
                caught(&|| check_of(&disk, by, rule).map(|(_, a)| !a.differences.is_empty() || a.broke_off.is_some()));
            found.unwrap_or(true)
        };
        let (a, b) = (seen(Some(by)), seen(None));
        assert!(a || !b, "{i}: seen without the rule and not with it");
        without.fetch_add(usize::from(b), Ordering::Relaxed);
        let at = (3 + block) as u64;
        let count = if a {
            &with
        } else if read.contains(&at) {
            // the block was read, and what the index has is the same, or it is something nobody compares
            let same = caught(&|| everything(&disk)).is_some_and(|all| all == original);
            if same {
                &unused
            } else {
                // proofs and what erased statements have more than the log keeps: that is what `all` passes over
                let compared = caught(&|| all(&*opened(SimFiles::from_disk(disk.clone(), false)).ok()?).ok());
                assert!(compared.is_some_and(|c| c == what_is_compared), "{i}: another entry, and it is not seen");
                &left_out
            }
        } else {
            &free
        };
        count.fetch_add(1, Ordering::Relaxed);
    });
    println!(
        "{n} altered blocks of {blocks}, {} of them read: {with:?} seen with the rule, {without:?} without. Of the \
         others {free:?} lie in blocks nobody read, {unused:?} change nothing an entry has, and {left_out:?} what is not compared",
        read.len()
    );
    let with = with.into_inner();
    assert!(with >= without.into_inner() && with > n / 20 && read.len() > 10);
    // and what this test is about, those that are not seen
    assert!(free.into_inner() > n / 4 && unused.into_inner() > n / 60);
    assert_eq!(OTHERS.load(Ordering::Relaxed), 0, "a panic that is not the engine's was caught");
}

/// The same wrong blocks under the sums they had, so wrong ones: before the index is opened, and under it while it is open.
/// Nothing is caught here and the index is dropped, as in a store: `redb` never sees such a block, so nothing panics.
#[test]
fn a_block_with_a_wrong_sum() {
    let whole = worked(23).disk();
    let len = whole.0["index"].len() as u64;
    let original = all(&RedbIndex::open(SimFiles::from_disk(whole.clone(), false)).unwrap()).unwrap();
    let n = env("CHECK_SUMS", 3000) as usize;
    let [refused, broke] = [(); 2].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = seeded(i as u64 + 41);
        let hurts: Vec<_> = (0..1 + rng.below(3)).map(|_| (rng.below(len), rng.below(8) as u8)).collect();
        let files = SimFiles::from_disk(whole.clone(), false);
        let hurt = || hurts.iter().for_each(|&(at, bit)| assert!(files.damage("index", at, bit)));
        let before = i % 2 == 0;
        if before {
            hurt();
        }
        let mut index = RedbIndex::open_with_cache(files.clone(), [0, 1 << 20][i / 2 % 2]).unwrap();
        if !before {
            hurt();
        }
        let (a, b, version) = index.covers();
        refused.fetch_add(usize::from(version == 0), Ordering::Relaxed);
        let (log, _) = Log::open(Arc::new(files.clone()), settings().log, (a, b)).unwrap();
        let mut answer = Answer::default();
        Anew::of(&log, Some(&Rules)).compare(&index, &mut answer);
        let read = all(&index);
        // no wrong block is taken for a right one: what was not begun anew says what it said, or gives an error
        if version != 0 {
            assert!(answer.broke_off.is_some() || answer.differences.is_empty(), "{i}: {answer:?}");
            assert!(read.as_ref().is_ok_and(|r| *r == original) || read.is_err(), "{i}: it reads as something else");
        }
        let written = log.walk((a, b), &Rules, &mut |c| index.add(&c)).and_then(|_| index.flush());
        broke
            .fetch_add(usize::from(answer.broke_off.is_some() || read.is_err() || written.is_err()), Ordering::Relaxed);
    });
    println!("{n} indexes with wrong sums: {refused:?} begun anew at the open, {broke:?} gave an error later");
    // the larger the index, the fewer of its blocks are read at the open
    assert!(refused.into_inner() > n / 50 && broke.into_inner() > n / 20);
}

/// On a store that has said that only its index still names some facts, a wrong place of a key that never was is told all the
/// same, by the tool and by `Store::check`: wherever it is, but for a place of no length and for a segment that is gone. Those
/// two are what such a name looks like, and nobody can tell it apart. That an index says which log it is of changes nothing
/// here, for this one is of the right log.
#[cfg(any(unix, windows))]
#[test]
fn a_wrong_place_where_facts_were_given_up() {
    let files = worked(31);
    let all_places = |files: &SimFiles| {
        let mut all = vec![];
        let index = RedbIndex::open(files.clone()).unwrap();
        let facts = &mut |line: &Line| {
            if let Line::Fact(space, key, at) = line {
                all.push((*at, *space, key.clone()));
            }
            Walk::On
        };
        index.lines(Table::Facts, &mut |line| facts(&line)).unwrap();
        all.sort();
        all
    };
    // the head of the first record that is needed is damaged, and the store gives it up
    let (at, space, key) = all_places(&files)[0].clone();
    let name = format!("own-{:08}", at.segment);
    assert!(files.damage(&name, u64::from(at.offset) + 9, 0));
    let store = open(&files).unwrap();
    while files.disk().0.contains_key(&name) {
        assert!(store.tidy_facts(true).unwrap());
    }
    store.close().unwrap();
    let disk = files.disk();
    assert!(disk.0.contains_key("facts-indexed") && !disk.0.contains_key("facts-lost"));
    assert!(all_places(&files).contains(&(at, space, key)), "the index still names it");

    let segments: Vec<(u32, u32)> = disk
        .0
        .iter()
        .filter(|f| f.0.starts_with("own-0"))
        .map(|(name, b)| (name[4..].parse().unwrap(), b.len() as u32))
        .collect();
    let real: Vec<At> = all_places(&files).into_iter().map(|f| f.0).filter(|p| p.segment > at.segment).collect();
    let n = env("CHECK_PLACES", 200) as usize;
    let [told, taken] = [(); 2].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        let mut rng = seeded(i as u64 + 3);
        let (segment, size) = segments[rng.below(segments.len() as u64) as usize];
        let offset = rng.below(u64::from(size) / 8) as u32 * 8;
        let place = match i % 5 {
            // where a record of another key is, or a part of one
            0 => real[rng.below(real.len() as u64) as usize],
            1 | 2 => At { segment, offset, len: 8 * (1 + rng.below(40) as u32) },
            // behind the end of the file
            3 => At { segment, offset: size + offset, len: 48 },
            _ if rng.below(2) == 0 => At { segment, offset, len: 0 },
            _ => At { segment: at.segment, offset, len: 48 },
        };
        let is_like_a_lost_one = i % 5 == 4;
        let files = SimFiles::from_disk(disk.clone(), false);
        let mut index = RedbIndex::open(files.clone()).unwrap();
        let (covers, covers_facts, _) = index.covers();
        let facts = vec![Fact::Put(1, b"never was".to_vec(), place)];
        index.add(&Commit { facts, covers, covers_facts, ..Commit::default() }).unwrap();
        index.flush().unwrap();
        drop(index);

        let folder = tool_common::Folder::new();
        files.disk().0.iter().for_each(|(name, bytes)| folder.write(name, bytes));
        let tool = folder.run("check", &[]);
        let line =
            format!("DAMAGED index: own facts: a fact in space 1 at {} of segment {}", place.offset, place.segment);
        let checked = open(&files).unwrap().check().unwrap();
        let known = if is_like_a_lost_one { 2 } else { 1 };
        assert!(
            tool.out.contains(&format!("  {known} facts are lost in the log, and only this index")),
            "{place:?}: {tool:?}"
        );
        assert_eq!(checked.given_up, known, "{place:?}: {checked:?}");
        assert_eq!(
            (tool.code == 1, tool.out.contains(&line)),
            (!is_like_a_lost_one, !is_like_a_lost_one),
            "{place:?}: {tool:?}"
        );
        assert_eq!(checked.found_nothing(), is_like_a_lost_one, "{place:?}: {checked:?}");
        if is_like_a_lost_one { &taken } else { &told }.fetch_add(1, Ordering::Relaxed);
    });
    println!(
        "{n} places of a key that never was: {told:?} told by the tool and the store, {taken:?} look like a lost fact"
    );
    assert!(told.into_inner() > n / 2 && taken.into_inner() > n / 10);
}
