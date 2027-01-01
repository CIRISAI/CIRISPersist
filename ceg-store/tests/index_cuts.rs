//! Power cuts, faults and damaged files: the index is at an earlier commit, whole, or begins anew. It never
//! says something wrong, and never panics.
//!
//! `index_sim.rs` does this on the disk of `src/sim`. The small disk here is kept because it is stricter in one
//! point: it tears a sector in itself, and the index's head is one sector. A head without its checksum, or
//! always in one place, is found here and not there.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::{
    index::{Commit, Index, MemoryIndex, RedbIndex},
    types::Position,
    Error,
};
use index_common::*;
use std::collections::BTreeMap;

const IDS: u64 = 12;
type Files = BTreeMap<String, Vec<u8>>;

/// What the index said at each commit, and what a cut must not lose.
#[derive(Default)]
struct Told {
    /// What it says, by the position it covers (each commit has its own) and the rule's version.
    said: BTreeMap<(Position, u64), String>,
    /// (operations done, commits that are safe from here on, which filling of the index)
    safe: Vec<(usize, u64, u64)>,
    order: BTreeMap<(Position, u64), u64>,
}

/// Some commits, flushes and resets on a recording disk.
fn work(files: &MemFiles, seed: u64, steps: u64, cache: usize) -> Told {
    let mut m = Maker::new(seed, IDS);
    let mut told = Told::default();
    let mut i = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
    let mut model = MemoryIndex::new();
    let note = |model: &MemoryIndex, told: &mut Told| {
        let (at, _, version) = model.covers();
        let n = told.order.len() as u64 + 1;
        told.said.insert((at, version), everything(model, IDS).unwrap());
        told.order.insert((at, version), n);
        n
    };
    let mut last = note(&model, &mut told);
    let mut version = 0;
    for step in 0..steps {
        if step == steps * 2 / 3 {
            version += 1;
            i.reset(version).unwrap();
            model.reset(version).unwrap();
            m.empty();
            last = note(&model, &mut told);
            let ops = files.disk().ops.len();
            told.safe.push((ops, last, version));
        }
        if step % 29 == 28 {
            // closing makes it safe too
            drop(i);
            let ops = files.disk().ops.len();
            told.safe.push((ops, last, version));
            i = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
        }
        let mut commit = m.commit();
        // now and then a large one, so that the file grows and frees much
        if step % 17 == 5 {
            (0..60).for_each(|_| commit.entries.push(m.entry()));
        }
        i.add(&commit).unwrap();
        model.add(&commit).unwrap();
        last = note(&model, &mut told);
        if m.rng.one_in(3) {
            i.flush().unwrap();
            let ops = files.disk().ops.len();
            told.safe.push((ops, last, version));
        }
    }
    told
}

/// The disk after a cut behind operation `cut`: what was not synced is there, missing or torn.
fn disk_after(ops: &[Op], cut: usize, rng: &mut Rng) -> (Files, bool) {
    let (mut d, mut lost) = (Disk::default(), false);
    let synced = |i: usize, name: &str| ops[i..cut].iter().any(|o| matches!(o, Op::Sync(n) if n == name));
    let how = rng.to(4);
    for (i, op) in ops[..cut].iter().enumerate() {
        match op {
            // folder entries are safe at once, as `Files` promises for a new file
            Op::Create(_) | Op::Delete(_) | Op::Sync(_) => d.apply(op),
            Op::Truncate(n, _) => {
                if how == 0 || synced(i, n) || (how != 1 && rng.one_in(2)) {
                    d.apply(op);
                } else {
                    lost = true;
                }
            }
            Op::Write(n, at, b) => {
                if how == 0 || synced(i, n) {
                    d.apply(op);
                    continue;
                }
                let kind = rng.to(4);
                lost |= how == 1 || kind != 1;
                match (how, kind) {
                    (1, _) | (_, 0) => {}
                    (_, 1) => d.apply(op),
                    (_, 2) => d.apply(&Op::Write(n.clone(), *at, b[..rng.to(b.len() as u64 + 1) as usize].to_vec())),
                    _ => {
                        for (s, sector) in b.chunks(512).enumerate() {
                            if rng.one_in(2) {
                                d.apply(&Op::Write(n.clone(), at + s as u64 * 512, sector.to_vec()));
                            }
                        }
                    }
                }
            }
        }
    }
    (d.files, lost)
}

/// Open what is left; it must be a commit there was, whole, and take a new one. Which one it was.
fn look(files: Files, told: &Told, what: &str) -> u64 {
    let files = MemFiles::with(files);
    let mut i = RedbIndex::open(files.clone()).unwrap();
    let (at, _, version) = i.covers();
    let said = told.said.get(&(at, version)).unwrap_or_else(|| panic!("{what}: at no commit there was"));
    same(&everything(&i, IDS).unwrap(), said, what);
    let mut m = Maker::new(at.offset.into(), IDS);
    m.last = last_number(&i).unwrap();
    let new = Commit { entries: vec![m.entry()], covers: Position { segment: 9999, offset: 1 }, ..Commit::default() };
    i.add(&new).unwrap();
    i.flush().unwrap();
    let after = everything(&i, IDS).unwrap();
    drop(i);
    let i = RedbIndex::open(files).unwrap();
    same(&everything(&i, IDS).unwrap(), &after, what);
    told.order[&(at, version)]
}

/// Is there a cut after this operation? After every one if `CUTS` says how many disks for each; a plain run takes
/// every third, and always one after a head was written, the file got shorter, or was synced, deleted or made.
fn cut_after(ops: &[Op], cut: usize) -> bool {
    let plain = |op: &Op| matches!(op, Op::Write(_, at, _) if *at >= 8192);
    env("CUTS", 0) > 0 || cut.is_multiple_of(3) || !plain(&ops[cut - 1])
}

/// Cut after the operations of the workloads, `CUTS` times each.
#[test]
fn a_power_cut_leaves_an_earlier_commit_whole() {
    let each = env("CUTS", 1).max(1);
    let done: Vec<_> = std::thread::scope(|s| {
        let runs: Vec<_> =
            (0..4).map(|part| s.spawn(move || (0..6).map(|w| cuts(w, part, each)).collect::<Vec<_>>())).collect();
        runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
    });
    let (total, shorter) = (done.iter().map(|d| d.0).sum::<u64>(), done.iter().filter(|d| d.1).count() / 4);
    println!("the file got shorter in {shorter} of 6 workloads");
    assert!(shorter > 0, "no cut around a file getting shorter");
    let later: u64 = done.iter().map(|d| d.2).sum();
    let lost: u64 = done.iter().map(|d| d.3).sum();
    println!("{total} power cuts, {lost} lost something, {later} left a commit that was not safe yet");
    assert!(lost > 1500 && later > 300, "{total}, {lost}, {later}");
}

/// Every fourth cut of a workload, from `part` on. How many, whether the file got shorter in it, how many cuts left more
/// than what was safe, and how many lost something that was written.
fn cuts(seed: u64, part: usize, each: u64) -> (u64, bool, u64, u64) {
    let files = MemFiles::recording();
    let told = work(&files, seed, 60, if seed < 2 { 0 } else { 8 << 20 });
    let ops = std::mem::take(&mut files.disk().ops);
    let shorter = ops.iter().any(|o| matches!(o, Op::Truncate(_, len) if *len > 0));
    let mut rng = Rng(shifted(seed << 8 | part as u64));
    let (mut total, mut later, mut cost) = (0, 0, 0);
    let cuts = (0..=ops.len()).filter(|cut| *cut == 0 || cut_after(&ops, *cut));
    for cut in cuts.skip(part).step_by(4) {
        // a reset begins with a delete: from there on it is the index of before, none, or the new one
        let (_, safe, version) = told.safe.iter().rev().find(|s| s.0 <= cut).copied().unwrap_or_default();
        let since = told.safe.iter().rev().find(|s| s.0 <= cut).map_or(0, |s| s.0);
        let resetting = ops[since..cut].iter().any(|o| matches!(o, Op::Delete(_)));
        for _ in 0..each {
            let what = format!("workload {seed}, cut after {cut} of {}", ops.len());
            let (disk, lost) = disk_after(&ops, cut, &mut rng);
            cost += u64::from(lost);
            let at = look(disk, &told, &what);
            let next = told.safe.iter().find(|s| s.0 > cut).map_or(u64::MAX, |s| s.1);
            // a reset that was cut leaves nothing, which is commit 1, or what any other cut leaves
            let none = resetting && at == 1;
            assert!(none || at >= safe, "{what}: at commit {at}, and {safe} was safe (rule {version})");
            assert!(at <= next, "{what}: at commit {at}, later than {next}");
            later += u64::from(at > safe);
            total += 1;
        }
    }
    (total, shorter, later, cost)
}

/// The process dies in the middle, without a power cut, and the next one goes on from what the system holds
/// but has not synced. Then the power goes.
#[test]
fn a_power_cut_after_a_dead_process() {
    let files = MemFiles::recording();
    let told = work(&files, 1, 40, 8 << 20);
    let ops = std::mem::take(&mut files.disk().ops);
    let total: u64 = std::thread::scope(|s| {
        let (told, ops) = (&told, &ops);
        let runs: Vec<_> = (0..4).map(|part| s.spawn(move || died_and_cut(told, ops, part))).collect();
        runs.into_iter().map(|r| r.join().unwrap()).sum()
    });
    println!("{total} power cuts after a dead process lost something");
    assert!(total > 3000, "{total}");
}

/// Every fourth place where the process can die, from `part` on.
fn died_and_cut(told: &Told, ops: &[Op], part: usize) -> u64 {
    let (mut rng, mut total) = (Rng(shifted(4 + part as u64)), 0);
    // up to where the workload empties the index
    let end = ops.iter().rposition(|o| matches!(o, Op::Delete(_))).unwrap();
    // at every third operation, and always between a head and its sync
    let head = |op: &Op| matches!(op, Op::Write(_, at, _) if *at < 8192);
    for died in (1..end).filter(|n| n % 8 == 0 || head(&ops[n - 1])).skip(part).step_by(4) {
        let mut d = Disk { ops: ops[..died].to_vec(), record: true, ..Disk::default() };
        ops[..died].iter().for_each(|op| d.apply(op));
        let files = MemFiles(std::sync::Arc::new(std::sync::Mutex::new(d)));
        let mut i = RedbIndex::open(files.clone()).unwrap();
        let what = format!("died after {died}");
        let mut now = Told { said: told.said.clone(), order: told.order.clone(), safe: vec![] };
        let mut last = look_at(&i, told, &what);
        // what was flushed before it died, and once it is open again all that was found
        let before = told.safe.iter().rev().find(|s| s.0 <= died).map_or(0, |s| s.1);
        now.safe.extend([(died, before, 0), (files.disk().ops.len(), last, 0)]);
        let version = i.covers().2;
        let mut m = Maker::new(died as u64, IDS);
        m.last = last_number(&i).unwrap();
        for n in 1..3 {
            let covers = Position { segment: 9000, offset: n };
            i.add(&Commit { entries: vec![m.entry()], covers, ..Commit::default() }).unwrap();
            i.flush().unwrap();
            last = 1000 + u64::from(n);
            now.said.insert((covers, version), everything(&i, IDS).unwrap());
            now.order.insert((covers, version), last);
            now.safe.push((files.disk().ops.len(), last, 0));
        }
        let ops = std::mem::take(&mut files.disk().ops);
        for cut in (now.safe[0].0..=ops.len()).filter(|cut| cut_after(&ops, *cut)) {
            let what = format!("{what}, cut after {cut} of {}", ops.len());
            let safe = now.safe.iter().rev().find(|s| s.0 <= cut).unwrap().1;
            // the next one's first head goes where the last safe one of the dead one may be: try that more often
            for _ in 0..if head(&ops[cut - 1]) { 16 } else { 1 } {
                let (disk, lost) = disk_after(&ops, cut, &mut rng);
                let at = look(disk, &now, &what);
                assert!(at >= safe, "{what}: at commit {at}, and {safe} was safe");
                total += u64::from(lost);
            }
        }
    }
    total
}

/// A fault at every operation in turn. An error is said, what is read is right or an error, and the index
/// opens again at a commit that was.
#[test]
fn a_fault_is_an_error_and_never_a_wrong_answer() {
    let each = env("FAULTS", 1);
    std::thread::scope(|s| {
        for fault in [Fault::Full, Fault::Short, Fault::Sync, Fault::Read, Fault::Flip(0)] {
            // with a cache large enough nothing is read again, and no read can fail
            let large = if matches!(fault, Fault::Read | Fault::Flip(_)) { 64 << 10 } else { 8 << 20 };
            for cache in [0, large] {
                s.spawn(move || faults(fault, cache, each));
            }
        }
    });
}

fn faults(fault: Fault, cache: usize, each: u64) {
    let (steps, seed) = (24, 5);
    let clean = MemFiles::default();
    assert!(faulty(&clean, seed, steps, cache).is_ok());
    let all = clean.disk().count[fault.kind()];
    let (mut hit, mut unseen, mut anew, mut full_reads, mut rng) = (0, 0, 0, 0, Rng(shifted(cache as u64 + 1)));
    // at every one, or at some 200 of them, spread evenly
    for at in (1..=all).step_by((all / (200 * each)).max(1) as usize) {
        let what = format!("{fault:?} at {at} of {all}");
        let files = MemFiles::default();
        let f = if let Fault::Flip(_) = fault { Fault::Flip(rng.next()) } else { fault };
        files.disk().fault = Some((at, f));
        let r = faulty(&files, seed, steps, cache);
        if !files.disk().hit {
            continue;
        }
        hit += 1;
        let (e, told, safe) = match r {
            Ok((told, safe)) => {
                // All that was read was right. A close says nothing of an error, a read that could not make room goes on, and a
                // wrong bit may be where it does not matter: then the file has all that was flushed, or is not used again
                unseen += 1;
                files.disk().fault = None;
                let at = look_at(&RedbIndex::open(files.clone()).unwrap(), &told, &what);
                let lost = matches!(f, Fault::Sync | Fault::Flip(_)) && at == 1;
                assert!(at >= safe || lost, "{what}, and nobody was told: at {at}, {safe} was safe");
                anew += u64::from(at < safe);
                continue;
            }
            Err(x) => *x,
        };
        match f {
            Fault::Full => assert!(matches!(e, Error::Full), "{what}: {e}"),
            Fault::Flip(_) => assert!(matches!(e, Error::Damaged { .. }), "{what}: {e}"),
            _ => assert!(matches!(e, Error::Io(_)), "{what}: {e}"),
        }
        // on a full disk, a write that needs no more room still works, and so does the index
        if f == Fault::Full {
            let i = RedbIndex::open(files.clone()).unwrap();
            if !matches!(i.newest(), Err(Error::Stopped)) {
                look_at(&i, &told, &what);
                full_reads += 1;
            }
        }
        files.disk().fault = None;
        let i = RedbIndex::open(files.clone()).unwrap();
        let at = look_at(&i, &told, &what);
        // what a disk holds after a failed sync is not known, so it is not looked at
        assert!(f != Fault::Sync || at == 1, "{what}: the file was used again");
        if at < safe {
            // only a damaged file or a failed sync costs what was safe
            assert!(matches!(f, Fault::Sync | Fault::Flip(_)) && at == 1, "{what}: at {at}, {safe} was safe");
            anew += 1;
        }
    }
    println!("{fault:?}, cache {cache}: {hit} hit, {unseen} without an error, {anew} began anew, {full_reads} opened on the full disk");
    assert!(hit > 20, "{fault:?}, cache {cache}: {hit}");
    assert!(fault != Fault::Full || full_reads > hit / 2);
}

fn look_at(i: &dyn Index, told: &Told, what: &str) -> u64 {
    let (at, _, version) = i.covers();
    same(&everything(i, IDS).unwrap(), &told.said[&(at, version)], what);
    told.order[&(at, version)]
}

/// The error, what was said, and the last safe commit.
type Refused = Box<(Error, Told, u64)>;

/// Commits and reads until an error comes out: the error, what was said, and the last safe commit.
fn faulty(files: &MemFiles, seed: u64, steps: u64, cache: usize) -> Result<(Told, u64), Refused> {
    let mut m = Maker::new(seed, IDS);
    let mut told = Told::default();
    let mut model = MemoryIndex::new();
    let mut safe = 0;
    told.said.insert((Position::default(), 0), everything(&model, IDS).unwrap());
    told.order.insert((Position::default(), 0), 1);
    let mut i = match RedbIndex::open_with_cache(files.clone(), cache) {
        Ok(i) => i,
        Err(e) => return Err(Box::new((e, told, 0))),
    };
    if files.disk().hit && matches!(i.newest(), Err(Error::Stopped)) {
        // no room to begin one is no error of opening: it covers nothing, and a reset says why
        assert_eq!(i.covers(), Default::default());
        return Err(Box::new((i.reset(0).unwrap_err(), told, 0)));
    }
    for step in 0..steps {
        let mut commit = m.commit();
        if step % 7 == 3 {
            (0..40).for_each(|_| commit.entries.push(m.entry()));
        }
        model.add(&commit).unwrap();
        let at = (model.covers().0, 0);
        told.said.insert(at, everything(&model, IDS).unwrap());
        told.order.insert(at, step + 2);
        let mut r = i.add(&commit);
        if r.is_ok() {
            let mut ask = Maker::asking(step, &m);
            r = some_reads(&i, &mut ask.clone()).map(|a| same(&a, &some_reads(&model, &mut ask).unwrap(), "a read"));
        }
        if r.is_ok() && step % 3 == 0 {
            r = i.flush();
            if r.is_ok() {
                safe = step + 2;
            }
        }
        if let Err(e) = r {
            // stopped, for every call but a reset
            assert!(matches!(i.flush(), Err(Error::Stopped)));
            assert!(matches!(i.add(&commit), Err(Error::Stopped)));
            assert!(matches!(everything(&i, IDS), Err(Error::Stopped)));
            return Err(Box::new((e, told, safe)));
        }
    }
    Ok((told, safe))
}

/// A stopped index can be emptied and used again.
#[test]
fn a_reset_brings_a_stopped_index_back() {
    let files = MemFiles::default();
    let mut m = Maker::new(1, IDS);
    let mut i = RedbIndex::open(files.clone()).unwrap();
    i.add(&m.commit()).unwrap();
    let next = files.disk().count[1] + 1;
    files.disk().fault = Some((next, Fault::Full));
    let big = Commit { entries: (0..500).map(|_| m.entry()).collect(), ..Commit::default() };
    i.add(&big).unwrap();
    assert!(matches!(i.flush(), Err(Error::Full)));
    assert!(matches!(i.flush(), Err(Error::Stopped)));
    files.disk().fault = None;
    i.reset(3).unwrap();
    let mut model = MemoryIndex::new();
    model.reset(3).unwrap();
    i.add(&big).unwrap();
    model.add(&big).unwrap();
    i.flush().unwrap();
    same(&everything(&i, IDS).unwrap(), &everything(&model, IDS).unwrap(), "after a reset");
}

/// Bits, whole blocks, lengths and rubbish: what a file on a disk can be.
#[test]
fn a_damaged_file_is_found_out() {
    let files = MemFiles::default();
    let mut m = Maker::new(3, IDS);
    let mut model = MemoryIndex::new();
    let mut i = RedbIndex::open(files.clone()).unwrap();
    for _ in 0..40 {
        let c = m.commit();
        i.add(&c).unwrap();
        model.add(&c).unwrap();
        i.flush().unwrap();
    }
    // as it is while it is open, and closed
    let open = files.disk().files["index"].clone();
    drop(i);
    let closed = files.disk().files["index"].clone();
    let said = everything(&model, IDS).unwrap();
    let empty = everything(&MemoryIndex::new(), IDS).unwrap();
    let mut rng = Rng(shifted(8));
    let mut count = [0u64; 3];
    for n in 0..env("DAMAGES", 6000) {
        let mut b = if n / 6 % 2 == 0 { &open } else { &closed }.clone();
        let len = b.len() as u64;
        let at = rng.to(len) as usize;
        match n % 6 {
            // half of all in the head, where most is decided
            0 => b[at] ^= 1 << rng.to(8),
            1 => b[at % 8192] ^= 1 << rng.to(8),
            2 => b[(n as usize / 12) % 512 + 4096 * rng.to(2) as usize] ^= 1 << rng.to(8),
            3 => b.truncate(at),
            4 => {
                let (from, to) = (rng.to(len / 4096) as usize * 4096, rng.to(len / 4096) as usize * 4096);
                b.copy_within(from..from + 4096, to);
            }
            _ => {
                let to = rng.to(9000);
                b.extend((0..to).map(|x| (x % 251) as u8));
                let from = [0, 8192, at][rng.to(3) as usize];
                let end = (from + rng.to(5000) as usize).min(b.len());
                b[from..end].iter_mut().for_each(|x| *x = rng.next() as u8);
            }
        }
        let files = MemFiles::with([("index".to_string(), b)].into());
        let i = RedbIndex::open(files.clone()).unwrap();
        match everything(&i, IDS) {
            Ok(s) if s == said => count[0] += 1,
            // never a commit back: both heads are of the newest one
            Ok(s) => {
                same(&s, &empty, format!("damage {n}"));
                count[1] += 1;
            }
            Err(e) => {
                assert!(matches!(e, Error::Damaged { .. }), "{e}");
                count[2] += 1;
                drop(i);
                let i = RedbIndex::open(files).unwrap();
                same(&everything(&i, IDS).unwrap(), &empty, "opened after damage was found");
            }
        }
    }
    println!("as it was, begun anew, found when read: {count:?}");
    assert!(count.iter().all(|c| *c > env("DAMAGES", 6000) / 20), "{count:?}");
}
