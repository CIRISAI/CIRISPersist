//! One of the two heads of the index's file is damaged. A head that is damaged looks like one that a power cut tore, and
//! the open takes the other. It must be of a state whose blocks nobody has written over: the index is at the last flush or
//! behind it, and all of it can be read.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    index::{Index, Line, MemoryIndex, RedbIndex},
    sim::{Disk, Fault, Rng, SimFiles},
    types::Position,
};
use index_common::{env, lines, shifted, Maker};
use std::{
    collections::BTreeMap,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::Arc,
};

const IDS: u64 = 60;

/// Hurt one head: a bit in one of its parts, all of it zeros, or its end from another time.
fn hurt(disk: &Disk, head: usize, how: usize) -> SimFiles {
    let mut disk = disk.clone();
    let b = &mut Arc::make_mut(disk.0.get_mut("index").unwrap())[head * 4096..][..512];
    match how {
        0 => b[9] ^= 2,
        1 => b[17] ^= 1,
        2 => b[76] ^= 8,
        3 => b.fill(0),
        _ => b[256..].fill(7),
    }
    SimFiles::from_disk(disk, false)
}

/// What the index has to say at each position, and the number of the commit.
type States = BTreeMap<(Position, Position, u64), (usize, Vec<Line>)>;

/// Open it with one head hurt and read all of it. What is wrong, or the commit that it is at.
fn look(disk: &Disk, head: usize, how: usize, cache: usize, states: &States, safe: usize) -> Result<usize, String> {
    let files = hurt(disk, head, how);
    let ask = || {
        let index = RedbIndex::open_with_cache(files, cache)?;
        lines(&index).map(|l| (index.covers(), l))
    };
    match catch_unwind(AssertUnwindSafe(ask)) {
        Err(_) => Err("a panic".into()),
        Ok(Err(e)) => Err(format!("{e}")),
        Ok(Ok((covers, said))) => match states.get(&covers) {
            Some((n, is)) if *is != said => Err(format!("wrong at {n}")),
            Some((n, _)) if *n < safe => Err(format!("at {n}, and {safe} was flushed")),
            Some((n, _)) => Ok(*n),
            None => Err("a state that never was".into()),
        },
    }
}

#[test]
fn a_damaged_head_does_not_give_a_state_that_is_written_over() {
    let (mut opens, mut newest, mut wrong) = (0, 0, vec![]);
    for (seed, cache) in (1..=env("SEEDS", 3)).flat_map(|s| [(s, 0), (s, 8 << 20)]) {
        let files = SimFiles::new();
        let mut index = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
        let (mut model, mut m, mut rng) = (MemoryIndex::default(), Maker::new(seed, IDS), Rng(shifted(seed)));
        // what the index says at each position, and from which operation on it has to be there
        let mut states = States::new();
        states.insert(model.covers(), (0, vec![]));
        let begun = files.operations() as usize;
        let mut flushed = vec![(begun, 0)];
        for n in 1..=70 {
            let mut commit = m.commit();
            commit.covers = Position { segment: 1, offset: n as u32 };
            index.add(&commit).unwrap();
            model.add(&commit).unwrap();
            states.insert(model.covers(), (n, lines(&model).unwrap()));
            if n % 5 == 0 {
                index.flush().unwrap();
                flushed.push((files.operations() as usize, n));
            }
            if n == 40 {
                // the first change after an open is before any flush
                drop(index);
                index = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
            }
        }
        drop(index);
        let record = files.record();
        for cut in (begun..=record.len()).step_by(env("STEP", 3) as usize) {
            let safe = flushed.iter().rfind(|f| f.0 <= cut).unwrap().1;
            // nothing that was not safe, all of it as after a kill, and a mix
            for variant in 0..3 {
                let disk = record.disk(cut, variant, &mut rng);
                for (head, how) in [(0, cut % 5), (1, (cut + 2) % 5)] {
                    opens += u32::from(hurt(&disk, head, how).disk().0 != disk.0);
                    match look(&disk, head, how, cache, &states, safe) {
                        Ok(n) => newest += u32::from(n > safe),
                        Err(e) => wrong.push(format!(
                            "seed {seed}, cache {cache}, cut {cut}, variant {variant}, head {head}/{how}: {e}"
                        )),
                    }
                }
            }
        }
    }
    println!("{opens} opens, {newest} of them at a state newer than the last flush that had returned");
    assert!(wrong.is_empty(), "{} wrong: {:#?}", wrong.len(), &wrong[..wrong.len().min(12)]);
    assert!(opens > 1000 && newest > 0);
}

/// The power goes between a sync and the second copy of its head, or anywhere else in a flush. The next process finds two
/// heads that differ, goes on, and is killed in its first flush. Then a head is damaged.
#[test]
fn nor_when_the_last_process_left_two_different_heads() {
    let (mut differ, mut opens, mut wrong) = (0, 0, vec![]);
    for seed in 1..=env("SEEDS", 6) {
        let (files, mut m, mut states) = (SimFiles::new(), Maker::new(seed, IDS), States::new());
        let mut model = MemoryIndex::default();
        let mut index = RedbIndex::open(files.clone()).unwrap();
        states.insert(model.covers(), (0, vec![]));
        let mut commits = vec![];
        for n in 1..=36 {
            let mut commit = m.commit();
            commit.covers = Position { segment: 1, offset: n as u32 };
            model.add(&commit).unwrap();
            states.insert(model.covers(), (n, lines(&model).unwrap()));
            commits.push(commit);
        }
        for commit in &commits[..20] {
            index.add(commit).unwrap();
        }
        index.flush().unwrap();
        commits[20..25].iter().for_each(|c| index.add(c).unwrap());
        let from = files.operations() as usize;
        index.flush().unwrap();
        let record = files.record();
        for first in from..=record.len() {
            let disk = record.disk(first, 1, &mut Rng(shifted(seed)));
            let b = &disk.0["index"];
            if b[..512] == b[4096..][..512] {
                continue;
            }
            differ += 1;
            // the next process
            let files = SimFiles::from_disk(disk, true);
            let mut index = RedbIndex::open(files.clone()).unwrap();
            let at = states[&index.covers()].0;
            commits[at..at + 10].iter().for_each(|c| index.add(c).unwrap());
            index.flush().unwrap();
            let record = files.record();
            for cut in 0..=record.len() {
                let disk = record.disk(cut, 1, &mut Rng(shifted(seed)));
                // the flush that was cut had not returned: only the one before it must be there
                for head in 0..2 {
                    opens += u32::from(hurt(&disk, head, cut % 5).disk().0 != disk.0);
                    if let Err(e) = look(&disk, head, cut % 5, 8 << 20, &states, 20) {
                        wrong.push(format!("seed {seed}, killed after {first}, then after {cut}, head {head}: {e}"));
                    }
                }
            }
        }
    }
    println!("{differ} disks with two different heads, {opens} opens");
    assert!(wrong.is_empty(), "{} wrong: {:#?}", wrong.len(), &wrong[..wrong.len().min(12)]);
    assert!(differ > 10 && opens > 500);
}

/// Held by a test that has the process's panic hook.
static HOOK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One of redb's blocks has some bytes of another, or of nothing, and its sum is right.
fn forge(disk: &mut Disk, rng: &mut Rng) {
    let b = Arc::make_mut(disk.0.get_mut("index").unwrap());
    let blocks = (b.len() / 4096 - 3) as u64;
    let (from, to) = (rng.below(blocks) as usize, rng.below(blocks) as usize);
    let len = [8, 64, 4096][rng.below(3) as usize];
    match rng.below(2) {
        0 => b.copy_within((from + 3) * 4096..(from + 3) * 4096 + len, (to + 3) * 4096),
        _ => b[(to + 3) * 4096..][..len].fill(rng.next() as u8),
    }
    // its sum is over its number and its bytes, and in the first group for all of a small file
    let mut crc = crc32fast::Hasher::new();
    crc.update(&(to as u64 + 1).to_le_bytes());
    crc.update(&b[(to + 3) * 4096..][..4096]);
    b[2 * 4096 + to * 4..][..4].copy_from_slice(&crc.finalize().to_le_bytes());
}

/// Both heads are damaged: there is no state that is known to be the newest, so the index is begun anew and says why.
#[test]
fn both_heads_damaged_begin_a_new_index() {
    let files = SimFiles::new();
    let (mut index, mut m) = (RedbIndex::open(files.clone()).unwrap(), Maker::new(9, IDS));
    let mut anew = 0;
    for n in 0..60 {
        index.add(&m.commit()).unwrap();
        if n % 7 == 6 {
            index.flush().unwrap();
        }
        // as it is while it is open, a flush behind it or not
        for (first, second) in (0..5).flat_map(|a| (0..5).map(move |b| (a, b))) {
            let disk = hurt(&hurt(&files.disk(), 0, first).disk(), 1, second);
            let mut index = RedbIndex::open(disk).unwrap();
            assert_eq!(index.covers(), Default::default());
            assert!(matches!(index.thrown_away(), Some(ceg_store::Error::Damaged { .. })), "{:?}", index.thrown_away());
            assert!(lines(&index).unwrap().is_empty());
            index.add(&Maker::new(n, IDS).commit()).unwrap();
            index.flush().unwrap();
            anew += 1;
        }
    }
    println!("{anew} indexes begun anew");
    assert_eq!(anew, 60 * 25);
}

/// What the store does with an index that breaks while it runs: it catches what comes, resets it and reads the log in again.
/// Here redb is given forged bytes, so that it panics in reads or finds damage.
#[test]
fn a_reset_after_a_panic_or_an_error_works() {
    let files = SimFiles::new();
    let (mut index, mut m) = (RedbIndex::open(files.clone()).unwrap(), Maker::new(4, IDS));
    (0..30).for_each(|_| index.add(&m.commit()).unwrap());
    index.flush().unwrap();
    drop(index);
    let mut model = MemoryIndex::default();
    let mut commits = Maker::new(12, IDS);
    let commits: Vec<_> = (0..12).map(|_| commits.commit()).collect();
    commits.iter().for_each(|c| model.add(c).unwrap());
    let want = lines(&model).unwrap();
    let disk = files.disk();
    let (mut rng, mut panicked, mut gave_errors) = (Rng(shifted(env("SEED", 2))), 0, 0);
    let _hook = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| ()));
    for n in 0..env("FORGED", 400) {
        let files = SimFiles::from_disk(disk.clone(), false);
        let mut forged = files.disk();
        forge(&mut forged, &mut rng);
        // forged before the open, redb is given it; behind it, the index still knows the sum and says that it is damaged
        let opened_first = n % 4 == 0;
        let files = if opened_first { files } else { SimFiles::from_disk(forged.clone(), false) };
        // no cache, so that all of it is read again
        let mut index = RedbIndex::open_with_cache(files.clone(), 0).unwrap();
        if index.thrown_away().is_some() {
            continue;
        }
        let file = ceg_store::files::Files::open(&files, "index", false).unwrap().unwrap();
        if opened_first {
            ceg_store::files::File::write_at(&file, &forged.0["index"], 0).unwrap();
        }
        match catch_unwind(AssertUnwindSafe(|| lines(&index).map(|_| ()))) {
            Ok(Ok(())) => {
                // nobody has seen that it is broken, so closing it would let redb write: see the test of the open
                std::mem::forget(index);
                continue;
            }
            Ok(Err(_)) => gave_errors += 1,
            Err(_) => panicked += 1,
        }
        // it is told to leave its file: then a reset must not take the file away
        let bytes = files.disk();
        index.leave_file(true);
        assert!(matches!(index.reset(3), Err(ceg_store::Error::Invalid(_))));
        assert!(files.disk().0 == bytes.0, "changed by a reset that was refused");
        index.leave_file(false);
        if n % 2 == 0 {
            // the first reset fails, and a second one follows
            files.fail_at(files.operations() + n % 5, Fault::Full);
            assert!(index.reset(3).is_err());
            files.heal();
        }
        index.reset(3).unwrap();
        commits.iter().for_each(|c| index.add(c).unwrap());
        index.flush().unwrap();
        assert!(lines(&index).unwrap() == want);
        drop(index);
        assert!(lines(&RedbIndex::open(files).unwrap()).unwrap() == want);
    }
    std::panic::set_hook(before);
    println!("{panicked} panics and {gave_errors} errors in reads, each followed by a reset that worked");
    // 22 to 49 and 11 to 59 under sixteen shifts, and none if nothing is forged
    assert!(panicked > 5 && gave_errors > 5);
}

/// An index that opens and is broken where nobody has read can make redb panic when it is closed. That does not come out
/// either. **But redb can panic twice there, which ends the process**: over bytes
/// forged like this about once in 750, with this seed behind the disks tried here. So they are known disks, and `SHIFT` does not change them.
#[test]
fn a_panic_in_closing_does_not_come_out() {
    let files = SimFiles::new();
    let (mut index, mut m) = (RedbIndex::open(files.clone()).unwrap(), Maker::exactly(4, IDS));
    (0..30).for_each(|_| index.add(&m.commit()).unwrap());
    index.flush().unwrap();
    drop(index);
    let disk = files.disk();
    let _hook = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    let panics = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (count, before) = (panics.clone(), std::panic::take_hook());
    std::panic::set_hook(Box::new(move |_| _ = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
    let panics = || panics.load(std::sync::atomic::Ordering::SeqCst);
    let (mut rng, mut in_closing, mut out) = (Rng(env("SEED", 4)), 0, 0);
    for n in 0..env("FORGED", 400) {
        let mut disk = disk.clone();
        forge(&mut disk, &mut rng);
        let index = RedbIndex::open(SimFiles::from_disk(disk, false)).unwrap();
        let before = panics();
        out += u32::from(catch_unwind(AssertUnwindSafe(|| drop(index))).is_err());
        in_closing += panics() - before;
        if std::env::var("SEED").is_ok() {
            eprintln!("disk {n}: {in_closing} so far");
        }
    }
    std::panic::set_hook(before);
    println!("{in_closing} panics in closing, {out} came out");
    assert_eq!(out, 0);
    assert!(in_closing > 3);
}

/// Bytes that are not redb's, under sums that are right: no disk makes that, so redb is given it here by hand. It may
/// panic on it. That does not come out of an open, which begins a new index. Only of the open: an index that opened is
/// forgotten here and not closed, for with such bytes redb can panic in closing too, and twice, which ends the process.
/// Nothing can catch that, so what counts is that redb is never given them.
#[test]
fn a_panic_of_the_engine_does_not_come_out_of_an_open() {
    let files = SimFiles::new();
    let (mut index, mut m) = (RedbIndex::open(files.clone()).unwrap(), Maker::new(4, IDS));
    (0..30).for_each(|_| index.add(&m.commit()).unwrap());
    index.flush().unwrap();
    drop(index);
    let disk = files.disk();
    let open_and_forget = |disk| {
        let index = RedbIndex::open(SimFiles::from_disk(disk, false))?;
        let why = index.thrown_away().map(|e| matches!(e, ceg_store::Error::Invalid(_)));
        // one that is begun anew is empty. One that is taken can cover something else, for those bytes were forged too
        assert!(why.is_none() || index.covers() == Default::default());
        std::mem::forget(index);
        Ok::<_, ceg_store::Error>(why)
    };
    let _hook = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    let panics = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (count, before) = (panics.clone(), std::panic::take_hook());
    std::panic::set_hook(Box::new(move |_| _ = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
    let (mut rng, mut anew, mut told, mut out) = (Rng(shifted(1)), 0, 0, 0);
    for _ in 0..env("FORGED", 400) {
        let mut disk = disk.clone();
        forge(&mut disk, &mut rng);
        match catch_unwind(|| open_and_forget(disk)) {
            Err(_) => out += 1,
            Ok(why) => {
                let why = why.unwrap();
                (anew, told) = (anew + u32::from(why.is_some()), told + u32::from(why == Some(true)));
            }
        }
    }
    std::panic::set_hook(before);
    let panics = panics.load(std::sync::atomic::Ordering::SeqCst);
    println!(
        "{panics} panics in redb, {out} of them came out, {anew} indexes begun anew, {told} of them because of a panic"
    );
    assert_eq!(out, 0);
    assert_eq!(told, panics, "each panic is told of");
    assert!(panics > 10 && anew > told, "redb did not panic, so this test shows nothing");
}
