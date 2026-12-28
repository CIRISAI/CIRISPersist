//! `ceg_store::check` with the rule, on indexes that stores made: what a power cut leaves of them, and what is left
//! after hurts in the log. An index that was kept says what one made again says, and where it is wrong it is found.
#![cfg(all(feature = "redb", feature = "check"))]
mod store_common;
use ceg_store::{
    check::{Anew, Answer, How},
    index::{Index, Line, RedbIndex, Table, Walk},
    log::{Change, Log},
    sim::{Disk, Rng, SimFiles},
    store::Store,
    types::{Put, Reading, Rule},
    Result,
};
use std::{
    mem::ManuallyDrop,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use store_common::{env, id, random_statement, settings, ByBytes, Run, KINDS};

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
    let mut rng = Rng(seed + 1000);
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

/// Bring the index of a disk up to date with its rule, and compare it. `None`: it is not of this log, or there is none.
fn check(disk: &Disk, rule: Option<&dyn Rule>) -> Option<(Anew, Answer)> {
    let files = SimFiles::from_disk(disk.clone(), false);
    // never dropped: on a file that is wrong its engine may panic there, in the middle of another panic
    let mut index = ManuallyDrop::new(RedbIndex::open(files.clone()).unwrap());
    let (a, b, version) = index.covers();
    let (log, opening) = Log::open(Arc::new(files), settings().log, (a, b)).ok()?;
    if !opening.index_fits || version != Rules.version() {
        return None;
    }
    log.walk((a, b), &Rules, &mut |c| index.add(&c)).unwrap();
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
    let [compared, erased] = [(); 2].map(|()| AtomicUsize::new(0));
    each(n, |i| {
        // the second half of the work is under this rule
        let after = record.len() / 2 + i * (record.len() / 2) / n;
        let disk = record.disk(after, i as u64, &mut Rng(i as u64));
        let Some((anew, answer)) = check(&disk, Some(&Rules)) else { return };
        assert!(answer.differences.is_empty() && answer.broke_off.is_none(), "after {after}: {answer:?}");
        assert_eq!(answer.parts.iter().filter(|p| p.1 == How::Full).count(), 8);
        compared.fetch_add(1, Ordering::Relaxed);
        let mut some = 0;
        anew.index
            .feed(0, &mut |h| {
                some += usize::from(h.erased);
                Walk::On
            })
            .unwrap();
        erased.fetch_add(some.min(1), Ordering::Relaxed);
    });
    println!("{n} disks: {compared:?} indexes compared, {erased:?} with erased statements");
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
        let mut rng = Rng(i as u64 * 7 + 1);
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
            let Some((_, answer)) = check(&disk, rule) else { continue };
            assert!(answer.differences.is_empty() && answer.broke_off.is_none(), "{i}: {answer:?}");
            compared.fetch_add(1, Ordering::Relaxed);
            left_out.fetch_add(answer.left_out.min(1), Ordering::Relaxed);
        }
    });
    println!("{n} hurt logs: {compared:?} comparisons, {left_out:?} with statements left out");
    assert!(compared.into_inner() > n && left_out.into_inner() > n / 4);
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
    index.feed(0, &mut |h| {
        all.push(format!("{h:?}"));
        erased.extend(h.erased.then_some(h.number));
        Walk::On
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
            Walk::On
        })?;
    }
    Ok(all)
}

/// One bit of the index is wrong, under a right checksum. If the index then has something else than before, the
/// comparison with the rule finds it. Without the rule some of that is passed over.
#[test]
fn a_wrong_bit_in_the_index() {
    const BLOCK: usize = 4096;
    let whole = worked(23).disk();
    let original = all(&RedbIndex::open(SimFiles::from_disk(whole.clone(), false)).unwrap()).unwrap();
    let blocks = (whole.0["index"].len() / BLOCK - 3).min(1024);
    let n = env("CHECK_BITS", 6000) as usize;
    let [other, with, without, stopped] = [(); 4].map(|()| AtomicUsize::new(0));
    // the engine may panic on such a file, and need not say so
    let hook = Arc::new(std::panic::take_hook());
    let others = hook.clone();
    std::panic::set_hook(Box::new(move |info| {
        if !info.location().is_some_and(|l| l.file().contains("redb")) {
            others(info);
        }
    }));
    let missed = std::sync::Mutex::new(vec![]);
    each(n, |i| {
        let mut rng = Rng(i as u64 + 5);
        let mut disk = whole.clone();
        let index = Arc::make_mut(disk.0.get_mut("index").unwrap());
        let block = i % blocks;
        let start = (3 + block) * BLOCK;
        index[start + rng.below(BLOCK as u64) as usize] ^= 1 << rng.below(8);
        let crc = sum(block as u64 + 1, &index[start..start + BLOCK]);
        index[2 * BLOCK + block * 4..][..4].copy_from_slice(&crc.to_le_bytes());
        let caught =
            |f: &dyn Fn() -> Option<bool>| std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(None);
        let differs = caught(&|| {
            let index = ManuallyDrop::new(RedbIndex::open(SimFiles::from_disk(disk.clone(), false)).ok()?);
            Some(all(&*index).ok()? != original)
        });
        let found = |rule: Option<&dyn Rule>| {
            caught(&|| check(&disk, rule).map(|(_, a)| !a.differences.is_empty() || a.broke_off.is_some()))
        };
        let (Some(differs), Some(a), Some(b)) = (differs, found(Some(&Rules)), found(None)) else {
            stopped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if differs && !a {
            missed.lock().unwrap().push(i);
        }
        other.fetch_add(usize::from(differs), Ordering::Relaxed);
        with.fetch_add(usize::from(differs && a), Ordering::Relaxed);
        without.fetch_add(usize::from(differs && b), Ordering::Relaxed);
    });
    std::panic::set_hook(Box::new(move |info| hook(info)));
    println!(
        "{n} wrong bits in {blocks} blocks: {other:?} change what the index has, {with:?} found with the rule, \
              {without:?} without; {stopped:?} do not open, or stop the engine"
    );
    let missed = missed.into_inner().unwrap();
    assert!(missed.is_empty(), "not found with the rule: {missed:?}");
    assert!(without.into_inner() < with.into_inner() && other.into_inner() > n / 50);
}
