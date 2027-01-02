//! A copy of a store that runs: what is in it, when it is whole, and how it becomes a store again (`src/store/copied.rs`).
//!
//! `SHIFT=1`, `2`, .. gives other workloads, `SEEDS=20` more of them, `DISKS=12` more disks for each cut.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    index::Index,
    log::{Change as Fact, Harm},
    sim::{Disk, Fault, Rng, SimFiles},
    store::{check_copy, CopyChecked, FromACopy, NotRight, Opening, Settings, Store},
    types::Put,
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        Arc, Mutex,
    },
};
use store_common::*;

const STEPS: usize = 48;

fn seeds() -> std::ops::Range<u64> {
    0..env("SEEDS", 3)
}

fn at(now: u64) -> Settings {
    Settings { now, ..settings() }
}

fn worked(seed: u64, steps: usize) -> Run<'static> {
    let files = any_disk(seed);
    let mut run = Run::new(&files, seed, settings(), None).unwrap();
    (0..steps).for_each(|_| run.step().unwrap());
    run
}

/// What a test does before a write to a file of the copy, or before it is deleted, by its name.
type Hears = Arc<dyn Fn(&str, &[u8]) + Send + Sync>;

/// The files of a copy, where a test does something before each write.
#[derive(Clone)]
struct Heard<F> {
    files: F,
    hears: Hears,
}
struct HeardFile<T>(T, String, Hears);

impl<F: Files> Files for Heard<F> {
    type File = HeardFile<F::File>;
    fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>> {
        Ok(self.files.open(name, create)?.map(|f| HeardFile(f, name.into(), self.hears.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        (self.hears)(name, &[]);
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
impl<T: File> File for HeardFile<T> {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        (self.2)(&self.1, buf);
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

/// The checksum of a file of less than 1 MB in the word of a copy.
fn sum(bytes: &[u8]) -> u32 {
    crc32(&bytes.iter().rev().copied().collect::<Vec<_>>())
}

/// A word of a copy with other lines, and sound all the same. The first five say how much there is, the others are the files.
fn reworded(disk: &mut Disk, edit: impl Fn(&mut Vec<String>)) {
    let text = String::from_utf8(disk.0["copied"].to_vec()).unwrap();
    let mut lines: Vec<String> =
        text.lines().skip(1).take_while(|l| !l.starts_with("crc ")).map(str::to_owned).collect();
    edit(&mut lines);
    let body = format!("cegcopy1\n{}\n", lines.join("\n"));
    let one = format!("{body}crc {:08x}\n", crc32(body.as_bytes()));
    disk.0.insert("copied".into(), Arc::new(one.repeat(2).into_bytes()));
}

fn checked(disk: &Disk) -> Result<CopyChecked> {
    let files = Arc::new(SimFiles::from_disk(disk.clone(), false));
    check_copy(&files, || settings().open_index((*files).clone()), ByBytes(1), settings())
}

fn open_disk(disk: Disk, now: u64) -> Result<(Sim, Opening)> {
    open_as(&SimFiles::from_disk(disk, false), 1, at(now))
}

/// Nothing is in it that could be taken for a store.
fn is_empty(disk: &Disk) -> bool {
    disk.0.values().all(|b| b.is_empty())
}

/// After every kind of work a copy has what the store has, its check finds nothing, and it opens with the word where it came from. The store is as before.
#[test]
fn a_copy_has_what_the_store_has() {
    for seed in seeds() {
        let mut run = worked(seed, 0);
        for step in 0..STEPS {
            run.step().unwrap();
            if step % 5 != 4 {
                continue;
            }
            let (to, before) = (any_disk(step as u64), lists(run.store()).unwrap());
            let said = run.store().copy_into(&to, 7).unwrap();
            let disk = to.disk();
            // no `lock` is on this disk: see `on_this_system`
            for name in ["reserve", "closed", "copying", "copy"] {
                assert!(!disk.0.contains_key(name), "{name} is in the copy");
            }
            let of_it: u64 = disk.0.iter().filter(|f| f.0 != "copied").map(|f| f.1.len() as u64).sum();
            assert_eq!((said.made, said.files, said.bytes), (7, disk.0.len() as u64 - 1, of_it));
            let found = checked(&disk).unwrap();
            assert_eq!(found.wrong, [], "seed {seed}, step {step}");
            assert_eq!((found.statements, Some(found.facts)), (said.statements.unwrap(), said.facts));
            assert_eq!(found.pieces, run.truth.pieces.len() as u64);
            assert_eq!(found.facts, run.truth.facts.len() as u64 + found.pieces);
            let (s, opening) = open_disk(disk, 9).unwrap();
            assert_eq!(opening.from_a_copy, Some(FromACopy { made: 7, put_back: 9, judged: false }));
            assert!(!opening.index_made_again && opening.damage.is_empty() && opening.cut == 0, "{opening:?}");
            assert_eq!(content(&s).unwrap(), run.truth.names(), "seed {seed}, step {step}");
            assert_eq!(lists(&s).unwrap(), before);
            assert_eq!(lists(run.store()).unwrap(), before);
            assert_eq!(content(run.store()).unwrap(), run.truth.names());
        }
    }
}

/// What is to be there by its name: a text, or an erased one.
type There = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// What a thread did: what each of its names is to be after so many steps. Only that thread touches them.
struct Journal {
    states: Mutex<Vec<There>>,
    /// So many steps were confirmed.
    done: AtomicUsize,
}

/// Threads put, change, erase, remove and tidy while copies are made one after the other. In each copy each thread is where it was at one moment while the changes were held: it has all that
/// was confirmed before, and nothing that was begun after.
#[test]
fn a_copy_beside_work_is_of_one_moment() {
    const THREADS: u64 = 3;
    let files = SimFiles::from_disk(Disk::default(), false);
    let (store, _) = open(&files).unwrap();
    let journals: Vec<Journal> = (0..THREADS)
        .map(|_| Journal { states: Mutex::new(vec![BTreeMap::new()]), done: AtomicUsize::new(0) })
        .collect();
    let (stop, went, tidied) = (AtomicBool::new(false), AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|scope| {
        let (store, journals, stop, tidied, went) = (&store, &journals, &stop, &tidied, &went);
        for t in 0..THREADS {
            scope.spawn(move || {
                let (mut rng, journal) = (seeded(100 + t), &journals[t as usize]);
                let mut n = 0;
                while !stop.load(SeqCst) {
                    n += 1;
                    let mut now = journal.states.lock().unwrap().last().unwrap().clone();
                    let (statement, key) = (id(t << 40 | n), [b'k', t as u8, rng.below(5) as u8]);
                    let (words, piece) = (text(&mut rng, 300), id(9 << 50 | t << 40 | rng.below(6)));
                    let live: Vec<Vec<u8>> =
                        now.iter().filter(|(k, v)| k[0] == b'r' && v.is_some()).map(|(k, _)| k.clone()).collect();
                    // known before it is done: a copy may have it already
                    let what = rng.below(6);
                    match what {
                        0 | 1 => _ = now.insert(voice_name(&statement), Some(statement_of(&words))),
                        2 => _ = now.insert(fact_name(1, &key), Some(words.clone())),
                        3 => _ = now.remove(&fact_name(1, &key)),
                        4 if !live.is_empty() => _ = now.insert(live[0].clone(), None),
                        5 if now.remove(&piece_name(&piece)).is_none() => {
                            _ = now.insert(piece_name(&piece), Some(words.repeat(9)))
                        }
                        _ => {}
                    }
                    let added = now.contains_key(&piece_name(&piece));
                    journal.states.lock().unwrap().push(now);
                    match what {
                        0 | 1 => {
                            let bytes = statement_of(&words);
                            store.put(&[Put { statement, row: statement, first_held: 1, bytes: &bytes }]).unwrap();
                        }
                        2 => store.change(&[Fact { space: 1, key: &key, value: Some(&words) }]).unwrap(),
                        3 => store.change(&[Fact { space: 1, key: &key, value: None }]).unwrap(),
                        4 if !live.is_empty() => {
                            assert_eq!(store.erase(&live[0][1..].try_into().unwrap()).unwrap(), 1)
                        }
                        5 if added => {
                            let b = words.repeat(9);
                            assert!(store.put_piece(&piece, b.len() as u64, &mut &b[..]).unwrap());
                        }
                        5 => assert!(store.remove_piece(&piece).unwrap()),
                        _ => {}
                    }
                    journal.done.fetch_add(1, SeqCst);
                }
            });
        }
        scope.spawn(move || {
            while !stop.load(SeqCst) {
                for n in 1..store.segments() {
                    tidied.fetch_add(usize::from(store.tidy(n).unwrap()), SeqCst);
                }
                store.tidy_facts(false).unwrap();
            }
        });
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for round in 0..env("ROUNDS", 25) {
                let to = any_disk(round);
                let mut copying = store.begin_copy(&to).unwrap();
                // while it lasts: some of what it has is removed or comes
                std::thread::sleep(std::time::Duration::from_millis(round % 4));
                let before: Vec<usize> = journals.iter().map(|j| j.done.load(SeqCst)).collect();
                copying.take_logs(round).unwrap();
                let begun: Vec<usize> = journals.iter().map(|j| j.states.lock().unwrap().len() - 1).collect();
                copying.finish().unwrap();
                let disk = to.disk().0;
                // nobody tidies while the changes are held, so no segment is there half written anew
                let twice = disk.keys().find(|n| disk.contains_key(&format!("{n}-b")));
                assert_eq!(twice, None, "round {round}: a segment that is being tidied");
                assert_eq!(checked(&to.disk()).unwrap().wrong, [], "round {round}");
                let (s, _) = open_disk(to.disk(), 1).unwrap();
                let there = content(&s).unwrap();
                for (t, journal) in journals.iter().enumerate() {
                    let states = journal.states.lock().unwrap();
                    let of_it: There = there
                        .iter()
                        .filter(|(name, _)| whose(name) == t as u64)
                        .map(|(name, found)| match found {
                            ceg_store::sim::harness::Found::Value(b) => (name.clone(), Some(b.clone())),
                            ceg_store::sim::harness::Found::Erased => (name.clone(), None),
                        })
                        .collect();
                    let moment = (before[t]..=begun[t]).find(|n| states[*n] == of_it);
                    assert!(
                        moment.is_some(),
                        "round {round}, thread {t}: of no moment from {} to {}",
                        before[t],
                        begun[t]
                    );
                    went.fetch_add(before[t], SeqCst);
                }
            }
        }));
        stop.store(true, SeqCst);
        result.unwrap();
    });
    assert!(went.load(SeqCst) > 300 && tidied.load(SeqCst) > 3, "{went:?} steps, {tidied:?} tidied");
}

fn statement_of(words: &[u8]) -> Vec<u8> {
    statement(&[], &[1], 1, 1, words)
}

fn whose(name: &[u8]) -> u64 {
    match name[0] {
        // space, `k`, the thread
        b'f' => name[4].into(),
        _ => u64::from_be_bytes(name[1..9].try_into().unwrap()) >> 40 & 0xff,
    }
}

/// The power goes at each operation on the copy's disk, also in the middle of a write: the copy is whole, or it is refused, or there is nothing.
#[test]
fn a_copy_that_was_cut_is_refused() {
    let (mut refused, mut whole, mut empty) = (0, 0, 0);
    for seed in seeds() {
        let run = worked(seed, STEPS);
        let to = any_disk(seed);
        run.store().copy_into(&to, 7).unwrap();
        let (record, truth) = (to.record(), run.truth.names());
        let mut look = |disk: Disk, what: &str| match open_disk(disk.clone(), 9) {
            Err(Error::CopyNotWhole { .. }) => {
                assert!(matches!(checked(&disk), Err(Error::CopyNotWhole { .. })), "{what}");
                refused += 1;
            }
            Ok(_) if is_empty(&disk) => empty += 1,
            Ok((s, opening)) => {
                assert_eq!(opening.from_a_copy, Some(FromACopy { made: 7, put_back: 9, judged: false }), "{what}");
                assert_eq!(content(&s).unwrap(), truth, "{what}");
                whole += 1;
            }
            Err(e) => panic!("{what}: {e}"),
        };
        for after in 0..=record.len() {
            for variant in 0..env("DISKS", 5) {
                let disk = record.disk(after, variant, &mut seeded(after as u64 * 99 + variant));
                look(disk, &format!("seed {seed}, after {after} of {}, disk {variant}", record.len()));
            }
            look(record.killed(after).disk(), &format!("seed {seed}, killed after {after}"));
        }
    }
    println!("{refused} refused, {whole} whole, {empty} with nothing");
    assert!(refused > 100 && whole > 3 && empty > 0);
}

/// The first open of a copy is cut or killed after each operation, and the next one too: what was in it is there, the time when it was put back is that of one of them and stays, and none
/// forgets that it was a copy.
#[test]
fn a_first_open_that_was_cut() {
    for seed in seeds() {
        let run = worked(seed, STEPS);
        let to = any_disk(seed);
        run.store().copy_into(&to, 7).unwrap();
        let truth = run.truth.names();
        let first = match seed % 3 {
            0 => SimFiles::from_disk(to.disk(), true).deletes_are_safe(),
            1 => SimFiles::from_disk(to.disk(), true),
            _ => SimFiles::from_disk(to.disk(), true).names_by_file(),
        };
        drop(open_as(&first, 1, at(20)).unwrap());
        let record = first.record();
        let mut times = BTreeSet::new();
        for after in 0..=record.len() {
            let cut = (0..env("DISKS", 4)).map(|v| record.disk(after, v, &mut seeded(after as u64 * 7 + v)));
            for (n, disk) in cut.chain([record.killed(after).disk()]).enumerate() {
                let what = format!("seed {seed}, after {after}, disk {n}");
                // one of its two places is whole
                let sound = |b: &[u8]| b.len() >= 32 && crc32(&b[..28]).to_le_bytes() == b[28..32];
                let word = disk.0.get("from-a-copy");
                let is_written = word.is_some_and(|b| sound(b) || b.get(512..).is_some_and(sound));
                let files = SimFiles::from_disk(disk, true);
                let (s, opening) = open_as(&files, 1, at(21)).unwrap_or_else(|e| panic!("{what}: {e}"));
                let from = opening.from_a_copy.unwrap_or_else(|| panic!("{what}: it does not say that it was a copy"));
                assert!(from.made == 7 && [20, 21].contains(&from.put_back), "{what}: {from:?}");
                assert!(!is_written || from.put_back == 20, "{what}: the first open had written when it was");
                assert_eq!(content(&s).unwrap(), truth, "{what}");
                times.insert(from.put_back);
                // and it goes on saying so, when the host has worked and the power goes once more
                s.put(&[Put { statement: id(1 << 60), row: id(1 << 60), first_held: 1, bytes: b"xyz" }]).unwrap();
                drop(s);
                let again = files.record().disk(files.record().len(), n as u64, &mut Rng(after as u64));
                let (_, opening) = open_disk(again, 22).unwrap();
                assert_eq!(opening.from_a_copy, Some(from), "{what}, at the third open");
            }
        }
        assert_eq!(times.len(), 2, "both opens came to write it");
    }
}

/// An error at any operation: a full disk, a short write, a sync that fails. The copy is an error, nothing is left that could be taken for one, the store goes on, and
/// the next copy works.
#[test]
fn an_error_leaves_no_copy() {
    let (mut failed, mut left) = (0, 0);
    for seed in seeds() {
        let mut run = worked(seed, STEPS);
        let to = any_disk(seed);
        run.store().copy_into(&to, 7).unwrap();
        let operations = to.operations();
        for fault in [Fault::Full, Fault::ShortWrite, Fault::Sync] {
            for at in 0..operations {
                let (to, what) = (any_disk(seed), format!("seed {seed}, {fault:?} at {at}"));
                to.fail_at(at, fault);
                let done = run.store().copy_into(&to, 7);
                if to.struck() == 0 {
                    done.unwrap();
                    continue;
                }
                failed += 1;
                match &done {
                    Err(Error::Full) => assert_eq!(fault, Fault::Full, "{what}"),
                    Err(Error::Io(_)) => assert_ne!(fault, Fault::Full, "{what}"),
                    _ => panic!("{what}: {done:?}"),
                }
                let disk = to.disk();
                if !disk.0.is_empty() {
                    left += 1;
                    // the word that it is whole may have come before the error, and all before it is safe
                    match open_disk(disk.clone(), 9) {
                        Err(Error::CopyNotWhole { .. }) => {}
                        Ok((s, _)) => assert!(is_empty(&disk) || content(&s).unwrap() == run.truth.names(), "{what}"),
                        Err(e) => panic!("{what}: {e}"),
                    }
                }
            }
        }
        run.step().unwrap();
        assert!(!run.store().is_stopped());
        let to = any_disk(seed);
        run.store().copy_into(&to, 8).unwrap();
        assert_eq!(content(&open_disk(to.disk(), 9).unwrap().0).unwrap(), run.truth.names());
    }
    println!("{failed} failed, {left} of them left something");
    assert!(failed > 300, "{failed}");
}

/// The store's own disk fails at any moment of the copy: what the copy says to be whole is so, and the store lost nothing.
#[test]
fn an_error_of_the_stores_own_disk() {
    let (mut stopped, mut made) = (0, 0);
    for seed in seeds() {
        for at in 0..40 {
            for fault in [Fault::Full, Fault::ShortWrite, Fault::Sync] {
                let mut run = worked(seed, 23);
                // so that there is something to flush
                run.put_one().unwrap();
                let (from, to) = (run.files.operations(), any_disk(seed));
                run.files.fail_at(from + at, fault);
                let done = run.store().copy_into(&to, 7);
                let struck = run.files.struck() > 0;
                stopped += usize::from(struck);
                if done.is_ok() {
                    made += usize::from(struck);
                    assert_eq!(content(&open_disk(to.disk(), 9).unwrap().0).unwrap(), run.truth.names());
                }
                run.files.heal();
                drop(done);
                run.open_again().unwrap();
                assert_eq!(content(run.store()).unwrap(), run.truth.names(), "seed {seed}, {fault:?} at {at}");
            }
        }
    }
    println!("{stopped} met the fault, {made} copies were whole all the same");
    assert!(stopped > 20 && made > 10, "{stopped} {made}");
}

/// A store that has stopped can be copied: what was confirmed is in the copy, and that one is not stopped.
#[test]
fn a_stopped_store_is_copied() {
    let mut run = worked(1, 23);
    run.files.fail_at(run.files.operations(), Fault::Sync);
    while run.put_one().is_ok() {}
    assert!(run.store().is_stopped());
    let to = SimFiles::new();
    run.store().copy_into(&to, 7).unwrap();
    let (s, _) = open_disk(to.disk(), 9).unwrap();
    let (there, truth) = (content(&s).unwrap(), run.truth.names());
    // what the failed change wrote may be there too, as after a kill
    assert!(truth.iter().all(|(name, found)| there.get(name) == Some(found)));
    assert!(there.len() <= truth.len() + 1);
    s.put(&[Put { statement: id(1 << 60), row: id(1 << 60), first_held: 1, bytes: b"xyz" }]).unwrap();
}

fn has(disk: &Disk, words: &[u8]) -> Vec<String> {
    let has = |b: &[u8]| b.windows(words.len()).any(|w| w == words);
    disk.0.iter().filter(|f| has(f.1)).map(|f| f.0.clone()).collect()
}

/// What was erased, deleted, replaced or removed before the changes are held is in no file of the copy, also what was copied before that.
#[test]
fn what_is_erased_is_in_no_later_copy() {
    let words: Vec<Vec<u8>> = (0..5u8).map(|n| format!("the words number {n}, ").repeat(40).into_bytes()).collect();
    for meanwhile in [false, true] {
        let (files, to) = (SimFiles::new(), SimFiles::new());
        let (s, _) = open(&files).unwrap();
        for (n, w) in (0..2).zip(&words) {
            s.put(&[Put { statement: id(n), row: id(n), first_held: 1, bytes: &statement_of(w) }]).unwrap();
        }
        s.change(&[Fact { space: 1, key: b"a", value: Some(&words[2]) }]).unwrap();
        s.change(&[Fact { space: 1, key: b"b", value: Some(&words[3]) }]).unwrap();
        s.put_piece(&id(7), words[4].len() as u64, &mut &words[4][..]).unwrap();
        s.put_piece(&id(8), 3, &mut &b"abc"[..]).unwrap();
        let gone = || {
            s.erase(&id(0)).unwrap();
            s.erase_voice(&id(1)).unwrap();
            s.change(&[
                Fact { space: 1, key: b"a", value: None },
                Fact { space: 1, key: b"b", value: Some(b"other words") },
            ])
            .unwrap();
            s.remove_piece(&id(7)).unwrap();
        };
        if !meanwhile {
            gone();
        }
        let mut copying = s.begin_copy(&to).unwrap();
        if meanwhile {
            for (n, w) in words.iter().enumerate() {
                assert_eq!(has(&to.disk(), &w[..30]).len(), 1, "words {n} were not copied first");
            }
            gone();
        }
        copying.take_logs(7).unwrap();
        copying.finish().unwrap();
        for (n, w) in words.iter().enumerate() {
            assert_eq!(has(&to.disk(), &w[..30]), [""; 0], "words {n}, meanwhile {meanwhile}");
        }
        if meanwhile {
            // a power cut does not bring them back once the copy is whole
            let record = to.record();
            for variant in 0..20 {
                let disk = record.disk(record.len(), variant, &mut Rng(variant));
                assert_eq!(has(&disk, &words[4][..30]), [""; 0], "disk {variant}");
            }
        }
        let found = checked(&to.disk()).unwrap();
        assert_eq!((found.wrong, found.statements, found.pieces), (vec![], 2, 1));
    }
}

/// A piece that is removed and put again while the copy is made is in the copy as it is now: the first one may have been damaged, which is why somebody puts it again.
#[test]
fn a_piece_that_was_put_again_meanwhile() {
    let (files, to) = (SimFiles::new(), SimFiles::new());
    let (s, _) = open(&files).unwrap();
    s.put_piece(&id(7), 900, &mut &[5; 900][..]).unwrap();
    let name = files.names("bytes/00").unwrap().unwrap().remove(0);
    assert!(files.damage(&format!("bytes/00/{name}"), 400, 1));
    let mut copying = s.begin_copy(&to).unwrap();
    s.remove_piece(&id(7)).unwrap();
    s.put_piece(&id(7), 900, &mut &[5; 900][..]).unwrap();
    copying.take_logs(7).unwrap();
    // it ends after the copy, and is none in it
    let mut unfinished = s.begin_piece(&id(9), 4).unwrap();
    unfinished.write(b"ab").unwrap();
    copying.finish().unwrap();
    assert_eq!(checked(&to.disk()).unwrap().wrong, []);
    assert_eq!(open_disk(to.disk(), 9).unwrap().0.read_piece(&id(7), 0, 999).unwrap(), Some(vec![5; 900]));
    // and one that is being written the whole time
    let to = SimFiles::new();
    s.copy_into(&to, 8).unwrap();
    assert_eq!(to.disk().0.keys().filter(|n| n.starts_with("bytes/")).count(), 1);
    assert_eq!(checked(&to.disk()).unwrap().wrong, []);
    unfinished.write(b"cd").unwrap();
    s.finish_piece(&mut unfinished).unwrap();
    let (c, _) = open_disk(to.disk(), 9).unwrap();
    assert!(!c.has_piece(&id(9)).unwrap());
    c.put_piece(&id(9), 4, &mut &b"abcd"[..]).unwrap();
}

/// Pieces that come while the copy is made are in it: in the rounds, or when the changes are held.
#[test]
fn pieces_that_come_meanwhile() {
    for most in [3, 40, 400] {
        let (files, to) = (SimFiles::new(), SimFiles::new());
        let s = Arc::new(open(&files).unwrap().0);
        let n = Arc::new(AtomicUsize::new(0));
        let put = {
            let (s, n) = (s.clone(), n.clone());
            move || {
                let n = n.fetch_add(1, SeqCst) as u64;
                if n < most {
                    s.put_piece(&id(n.wrapping_mul(0x9e37_79b9_7f4a_7c15)), 3, &mut &b"abc"[..]).unwrap();
                }
            }
        };
        (0..20).for_each(|_| put());
        let hears = Arc::new(move |name: &str, _: &[u8]| {
            if name.starts_with("bytes/") {
                put()
            }
        });
        let target = Heard { files: to.clone(), hears };
        let mut copying = s.begin_copy(&target).unwrap();
        // from here on nothing comes, for the changes are held
        let there = n.swap(1 << 20, SeqCst).min(most as usize) as u64;
        copying.take_logs(1).unwrap();
        copying.finish().unwrap();
        let found = checked(&to.disk()).unwrap();
        assert_eq!((found.wrong, found.pieces), (vec![], there));
        assert!(most == 3 || there > 30, "{there}");
    }
}

/// A piece that was copied is removed, and begun again with other bytes. A round comes in the middle of that and passes it over. It is finished before the changes are held, and the copy has the new one.
#[test]
fn a_piece_that_is_written_across_a_round() {
    let (files, to) = (SimFiles::new(), SimFiles::new());
    let s = Arc::new(open(&files).unwrap().0);
    s.put_piece(&id(1), 9, &mut &b"abcdefghi"[..]).unwrap();
    let writer = Arc::new(Mutex::new(None));
    let hears = {
        let (s, writer) = (s.clone(), writer.clone());
        // the index comes behind the pieces, and one more round behind the first
        Arc::new(move |name: &str, _: &[u8]| {
            let mut writer = writer.lock().unwrap();
            if name == "index" && writer.is_none() {
                s.remove_piece(&id(1)).unwrap();
                let mut w = s.begin_piece(&id(1), 9).unwrap();
                w.write(b"the other").unwrap();
                *writer = Some(w);
            }
        })
    };
    let target = Heard { files: to.clone(), hears };
    let mut copying = s.begin_copy(&target).unwrap();
    s.finish_piece(writer.lock().unwrap().as_mut().unwrap()).unwrap();
    copying.take_logs(1).unwrap();
    copying.finish().unwrap();
    assert_eq!(checked(&to.disk()).unwrap().wrong, []);
    let (c, _) = open_disk(to.disk(), 9).unwrap();
    assert_eq!(c.read_piece(&id(1), 0, 99).unwrap().unwrap(), b"the other");
}

/// The store's files that a copy has.
fn of_the_store(disk: &Disk) -> BTreeMap<String, Arc<Vec<u8>>> {
    let not = ["reserve", "closed", "copying"];
    disk.0.iter().filter(|f| !not.contains(&&f.0[..])).map(|(n, b)| (n.clone(), b.clone())).collect()
}

/// Work of every kind goes on after the files were copied for the first time. When the changes are held the copy has each file of the store byte for byte, and no other one is left at its end. Its index
/// has all that the logs have, though the last changes were not flushed, so the first open reads nothing anew.
#[test]
fn the_files_are_those_of_one_moment() {
    for seed in 0..env("SEEDS", 3) * 4 {
        let files = worked(seed, STEPS).files;
        let s = Arc::new(open(&files).unwrap().0);
        let to = any_disk(seed);
        // all kinds of work at the first write to a log of the copy, and at the first to its index
        let begun = Mutex::new(BTreeSet::new());
        let hears = {
            let s = s.clone();
            Arc::new(move |name: &str, _: &[u8]| {
                let first = |of: &'static str| name.starts_with(of) && begun.lock().unwrap().insert(of);
                if first("log-0") || first("index") {
                    work_on(&s, seed, 40, true);
                }
            })
        };
        let target = Heard { files: to.clone(), hears };
        let mut copying = s.begin_copy(&target).unwrap();
        // and after all rounds; who tidies would wait now
        work_on(&s, 100 + seed, 22, false);
        copying.take_logs(7).unwrap();
        let (is, was) = (to.disk(), of_the_store(&files.disk()));
        for (name, bytes) in &was {
            assert!(is.0.get(name) == Some(bytes), "seed {seed}: {name} is another one");
        }
        copying.finish().unwrap();
        let disk = to.disk();
        let names = |files: &mut dyn Iterator<Item = &String>| files.cloned().collect::<Vec<_>>();
        assert_eq!(names(&mut disk.0.keys().filter(|n| *n != "copied")), names(&mut was.keys()), "seed {seed}");
        assert_eq!(checked(&disk).unwrap().wrong, [], "seed {seed}");
        let index = settings().open_index(SimFiles::from_disk(disk.clone(), false)).unwrap();
        let (a, b, _) = index.covers();
        let end = |of: &str| {
            let mut segments = disk.0.iter().filter(|f| f.0.starts_with(of) && f.0.as_bytes()[4].is_ascii_digit());
            segments.next_back().map(|(n, b)| (n[4..12].parse().unwrap(), b.len() as u32)).unwrap()
        };
        assert_eq!([(a.segment, a.offset), (b.segment, b.offset)], [end("log-"), end("own-")], "seed {seed}");
    }
}

/// Puts, erasures, changes, pieces and tidying.
fn work_on(s: &Sim, seed: u64, steps: u64, tidies: bool) {
    let mut rng = seeded(1000 + seed);
    for n in 0..steps {
        let (words, name) = (text(&mut rng, 400), id(7 << 50 | seed << 20 | n));
        match n % 8 {
            0 | 1 => {
                s.put(&[Put { statement: name, row: name, first_held: 1, bytes: &statement_of(&words) }]).unwrap();
            }
            2 => {
                let rows = s.rows_from(&id(rng.below(1 << 40)), 3).unwrap();
                rows.iter().for_each(|row| _ = s.erase(row).unwrap());
            }
            3 => {
                let all = s.facts(1, &[], 99).unwrap();
                let key = all.get(rng.below(all.len().max(1) as u64) as usize).cloned().unwrap_or(vec![9]);
                s.change(&[Fact { space: 1, key: &key, value: Some(&words) }]).unwrap();
            }
            4 => _ = s.put_piece(&name, words.len() as u64, &mut &words[..]).unwrap(),
            5 => {
                let all = s.pieces(&id(0), 9).unwrap();
                all.first().iter().for_each(|hash| _ = s.remove_piece(hash).unwrap());
            }
            6 if tidies => _ = (s.segments() > 1).then(|| s.tidy(1 + rng.below(u64::from(s.segments()) - 1) as u32)),
            7 if tidies => _ = s.tidy_facts(false).unwrap(),
            _ => s.flush().unwrap(),
        }
    }
}

/// Of a store that stays as it is but for a little the changes are held only for that little, however large it is: the full segments, the end of the last one that was there and the index were copied before.
#[test]
fn little_is_copied_while_the_changes_are_held() {
    let (files, to) = (SimFiles::from_disk(Disk::default(), false), SimFiles::from_disk(Disk::default(), false));
    let settings = Settings::default();
    let (s, _) = open_as(&files, 1, settings).unwrap();
    let put = |from: u64, n: u64| {
        let all: Vec<_> = (from..from + n).map(|n| (id(n), statement_of(&[n as u8; 900]))).collect();
        let puts: Vec<_> =
            all.iter().map(|(id, b)| Put { statement: *id, row: *id, first_held: 1, bytes: b }).collect();
        s.put(&puts).unwrap();
    };
    (0..20).for_each(|n| put(n * 500, 500));
    let bytes = Arc::new(AtomicUsize::new(0));
    let hears = {
        let bytes = bytes.clone();
        Arc::new(move |_: &str, b: &[u8]| _ = bytes.fetch_add(b.len(), SeqCst))
    };
    let target = Heard { files: to.clone(), hears };
    let mut copying = s.begin_copy(&target).unwrap();
    let before = bytes.swap(0, SeqCst);
    put(1 << 30, 3);
    copying.take_logs(1).unwrap();
    let held = bytes.load(SeqCst);
    copying.finish().unwrap();
    println!("{before} bytes before, {held} while the changes were held");
    assert!(before > 9_000_000 && held < 400_000, "{before} and {held}");
    assert_eq!(checked(&to.disk()).unwrap().wrong, []);
}

/// What a store has no more when the changes are held is written over in the copy with zeros before its file is cut and goes, as in the store.
#[test]
fn what_went_is_written_over_in_the_copy() {
    let (files, to) = (SimFiles::new(), SimFiles::new());
    let (s, _) = open(&files).unwrap();
    s.put_piece(&id(7), 900, &mut &[5; 900][..]).unwrap();
    let mut copying = s.begin_copy(&to).unwrap();
    s.remove_piece(&id(7)).unwrap();
    copying.take_logs(7).unwrap();
    copying.finish().unwrap();
    let record = to.record();
    let of_it = |after| {
        let disk = record.killed(after).disk().0;
        disk.into_iter().find(|f| f.0.starts_with("bytes/")).map(|f| f.1)
    };
    let states: Vec<_> = (0..=record.len()).filter_map(of_it).collect();
    // as long as the piece was
    let most = states.iter().map(|b| b.len()).max().unwrap();
    let full: Vec<_> = states.iter().filter(|b| b.len() == most).collect();
    let zeros = |b: &Vec<u8>| b.iter().all(|b| *b == 0);
    assert!(full.iter().any(|b| !zeros(b)) && zeros(full[full.len() - 1]), "it was cut and not written over");
}

/// While a piece is copied everybody else goes on: who removes another one, who removes this one and puts it again, who writes, who reads. The copy has all of it.
#[test]
fn nobody_waits_for_a_piece_that_is_copied() {
    let (files, to) = (SimFiles::from_disk(Disk::default(), false), SimFiles::from_disk(Disk::default(), false));
    let s = Arc::new(open(&files).unwrap().0);
    (1..4).for_each(|n| _ = s.put_piece(&id(n), 9, &mut &b"abcdefghi"[..]).unwrap());
    let target = Heard { files: to.clone(), hears: once_in_a_piece(s.clone()) };
    let mut copying = s.begin_copy(&target).unwrap();
    copying.take_logs(1).unwrap();
    copying.finish().unwrap();
    let found = checked(&to.disk()).unwrap();
    assert_eq!((found.wrong, found.pieces, found.statements), (vec![], 2, 1));
    let (c, _) = open_disk(to.disk(), 9).unwrap();
    assert_eq!(c.read_piece(&id(1), 0, 99).unwrap().unwrap(), b"the other");
    assert!(!c.has_piece(&id(2)).unwrap());
}

/// At the first write to a piece of the copy others do all of this, and this does not go on before they are done. The file of the store's piece is open then.
fn once_in_a_piece<F: Files, I: Index + Sync + 'static>(s: Arc<Store<F, I, ByBytes>>) -> Hears {
    let first = id(1).iter().map(|b| format!("{b:02x}")).collect::<String>();
    let done = AtomicBool::new(false);
    Arc::new(move |name: &str, _: &[u8]| {
        if !name.ends_with(&first) || done.swap(true, SeqCst) {
            return;
        }
        let (tell, told) = std::sync::mpsc::channel();
        let s = s.clone();
        std::thread::spawn(move || {
            assert!(s.remove_piece(&id(2)).unwrap());
            let bytes = statement_of(b"meanwhile");
            s.put(&[Put { statement: id(50), row: id(50), first_held: 1, bytes: &bytes }]).unwrap();
            assert!(s.read_piece(&id(3), 0, 9).unwrap().is_some());
            assert!(s.remove_piece(&id(1)).unwrap());
            assert!(s.put_piece(&id(1), 9, &mut &b"the other"[..]).unwrap());
            tell.send(()).unwrap();
        });
        told.recv_timeout(std::time::Duration::from_secs(60)).expect("somebody waits for the copy of a piece");
    })
}

/// One copy at a time, until the last step of the first one is done: what is written is noted for one alone. What is removed between two is not in the second.
#[test]
fn one_copy_at_a_time() {
    let (files, one, two) = (SimFiles::new(), SimFiles::new(), SimFiles::new());
    let s = Arc::new(open(&files).unwrap().0);
    let words = b"these words are erased ".repeat(40);
    s.put_piece(&id(7), words.len() as u64, &mut &words[..]).unwrap();
    s.put_piece(&id(8), 3, &mut &b"abc"[..]).unwrap();
    let refused = Arc::new(AtomicUsize::new(0));
    let hears = {
        let (s, refused) = (s.clone(), refused.clone());
        // at every write of the first one, the last of them in its last step
        Arc::new(move |_: &str, _: &[u8]| {
            let to = SimFiles::new();
            assert!(matches!(s.begin_copy(&to), Err(Error::Invalid(_))));
            assert!(to.disk().0.is_empty());
            refused.fetch_add(1, SeqCst);
        })
    };
    let target = Heard { files: one.clone(), hears };
    let mut first = s.begin_copy(&target).unwrap();
    first.take_logs(1).unwrap();
    assert!(s.begin_copy(&two).is_err());
    let before = refused.load(SeqCst);
    first.finish().unwrap();
    assert!(refused.load(SeqCst) > before, "the last step was not asked");
    // nor while one is given up that was not finished
    let third = Heard { files: SimFiles::new(), ..target.clone() };
    let given_up = s.begin_copy(&third).unwrap();
    let before = refused.load(SeqCst);
    drop(given_up);
    assert!(refused.load(SeqCst) > before, "what it had was not removed");
    let mut second = s.begin_copy(&two).unwrap();
    s.remove_piece(&id(7)).unwrap();
    second.take_logs(2).unwrap();
    second.finish().unwrap();
    assert_eq!(has(&two.disk(), &words[..40]), [""; 0]);
    assert_eq!(checked(&two.disk()).unwrap().wrong, []);
}

/// A copy with the file of a piece in it that no record names, which the word of the copy has; its hash and its name.
fn with_a_loose_piece() -> (Disk, [u8; 32], String) {
    let to = SimFiles::new();
    let (s, _) = open(&SimFiles::new()).unwrap();
    s.put_piece(&id(7), 900, &mut &[5; 900][..]).unwrap();
    s.copy_into(&to, 7).unwrap();
    let mut disk = to.disk();
    let name = format!("bytes/ab/{}", "ab".repeat(32));
    disk.0.insert(name.clone(), Arc::new(vec![3; 700]));
    reworded(&mut disk, |lines| {
        // the files begin after five lines, in order
        let at = 5 + lines[5..].iter().position(|l| l.rsplit(' ').next().unwrap() > &name[..]).unwrap();
        lines.insert(at, format!("700 {:08x} {name}", sum(&[3; 700])));
    });
    (disk, [0xab; 32], name)
}

/// The first open is not done while it could not remove such a file: the next one does it. After that no open removes one.
#[test]
fn a_piece_without_a_record_goes_once() {
    let (disk, _, name) = with_a_loose_piece();
    let there = |files: &SimFiles| files.disk().0.get(&name).is_some_and(|b| !b.is_empty());
    let mut stayed = 0;
    for fault in [Fault::Full, Fault::ShortWrite, Fault::Sync] {
        for after in 0..60 {
            let files = SimFiles::from_disk(disk.clone(), false);
            files.fail_at(after, fault);
            let opened = open_as(&files, 1, at(9)).is_ok();
            files.heal();
            stayed += usize::from(opened && there(&files));
            drop(open_as(&files, 1, at(10)).unwrap());
            assert!(!there(&files), "{fault:?} at {after}, opened {opened}");
        }
    }
    println!("{stayed} times the store was open and the file still there");
    assert!(stayed > 0);
    let files = SimFiles::from_disk(disk, false);
    drop(open_as(&files, 1, at(9)).unwrap());
    let mut later = files.disk();
    later.0.insert(name.clone(), Arc::new(vec![3; 700]));
    let files = SimFiles::from_disk(later, false);
    drop(open_as(&files, 1, at(20)).unwrap());
    assert!(there(&files), "an open that was not the first removed it");
}

/// A file of a piece that no record names, and that the word of the copy has: the check names it, and the first open removes it, also if it is cut. Where facts are lost it stays.
#[test]
fn a_piece_without_a_record_goes_with_the_first_open() {
    let (disk, hash, name) = with_a_loose_piece();
    assert_eq!(checked(&disk).unwrap().wrong, [NotRight::NoRecord(hash)]);
    let files = SimFiles::from_disk(disk, true);
    drop(open_as(&files, 1, at(9)).unwrap());
    let record = files.record();
    for after in 0..=record.len() {
        let mut found = vec![record.killed(after).disk()];
        found.extend((0..4).map(|v| record.disk(after, v, &mut Rng(v))));
        for disk in found {
            let again = SimFiles::from_disk(disk, false);
            let (s, opening) = open_as(&again, 1, at(10)).unwrap();
            assert_eq!(opening.unrecorded, ceg_store::store::Unrecorded::Nothing);
            assert!(again.disk().0.get(&name).is_none_or(|b| b.is_empty()), "after {after}");
            assert_eq!(s.pieces(&id(0), 9).unwrap(), [id(7)]);
        }
    }
}

/// That it is judged is kept, also if that is cut: then it is judged or not yet, and the times are as they were. A copy of such a store is not judged.
#[test]
fn a_store_from_a_copy_is_judged_once() {
    let run = worked(3, 20);
    assert!(!run.store().copy_was_judged().unwrap(), "no copy");
    let to = SimFiles::new();
    run.store().copy_into(&to, 7).unwrap();
    let files = SimFiles::from_disk(to.disk(), true);
    let (s, opening) = open_as(&files, 1, at(9)).unwrap();
    let from = opening.from_a_copy.unwrap();
    assert!(!from.judged);
    let begun = files.record().len();
    assert!(s.copy_was_judged().unwrap());
    assert!(!s.copy_was_judged().unwrap(), "a second time");
    let record = files.record();
    let mut seen = BTreeSet::new();
    for after in begun..=record.len() {
        for variant in 0..8 {
            let disk = record.disk(after, variant, &mut Rng(variant));
            let now = open_disk(disk, 20).unwrap().1.from_a_copy.unwrap();
            assert_eq!((now.made, now.put_back), (7, 9), "after {after}");
            assert!(after < record.len() || now.judged, "it was said and is not safe");
            seen.insert(now.judged);
        }
    }
    assert_eq!(seen.len(), 2);
    let next = SimFiles::new();
    s.copy_into(&next, 30).unwrap();
    assert!(!open_disk(next.disk(), 40).unwrap().1.from_a_copy.unwrap().judged);
}

/// A copy that is put over the store that came from it, after that one went on, is refused, each time and whatever a tool left that goes by the length of a file. So is that of another moment.
#[test]
fn a_copy_over_the_store_that_came_from_it_is_refused() {
    for seed in 0..6 {
        let run = worked(seed, STEPS);
        let (to, later) = (SimFiles::new(), SimFiles::new());
        run.store().copy_into(&to, 7).unwrap();
        run.store().copy_into(&later, 8).unwrap();
        for steps in [0, 1, 40] {
            let live = SimFiles::from_disk(to.disk(), false);
            let mut again = Run::new(&live, 77 + seed, at(20), None).unwrap();
            again.truth = run.truth.clone();
            (0..steps).for_each(|_| again.step().unwrap());
            drop(again);
            for copy in [&to, &later] {
                for by_length in [false, true] {
                    let mut mixed = live.disk();
                    for (name, bytes) in copy.disk().0 {
                        let same = mixed.0.get(&name).is_some_and(|b| b.len() == bytes.len());
                        if !(by_length && same) {
                            mixed.0.insert(name, bytes);
                        }
                    }
                    let files = SimFiles::from_disk(mixed.clone(), false);
                    let opened = open_as(&files, 1, at(30));
                    let what = format!("seed {seed}, {steps} steps, by length {by_length}");
                    assert!(matches!(opened, Err(Error::CopyNotWhole { file: Some(_) })), "{what}");
                    assert_eq!(files.disk().0, mixed.0, "{what}: it was changed");
                }
            }
        }
    }
}

/// A file of an earlier copy of the same store has the length of the later one's, and a text in it that was erased between the two. An open does not see it, and the check names it.
#[test]
fn a_file_of_another_copy_is_named() {
    let words = b"words that were erased later ".repeat(20);
    let (files, one, two) = (SimFiles::new(), SimFiles::new(), SimFiles::new());
    let (s, _) = open(&files).unwrap();
    for n in 0..40 {
        s.put(&[Put { statement: id(n), row: id(n), first_held: 1, bytes: &statement_of(&words) }]).unwrap();
    }
    s.copy_into(&one, 1).unwrap();
    s.erase(&id(0)).unwrap();
    s.copy_into(&two, 2).unwrap();
    let (one, two) = (one.disk(), two.disk());
    let mut same_length = 0;
    for (name, old) in one.0.iter().filter(|f| f.0 != "copied") {
        let new = &two.0[name];
        if old == new || old.len() != new.len() {
            continue;
        }
        let mut mixed = two.clone();
        mixed.0.insert(name.clone(), old.clone());
        assert!(checked(&mixed).unwrap().wrong.contains(&NotRight::Bytes(name.clone())), "{name}");
        same_length += usize::from(name.starts_with("log-"));
    }
    assert!(same_length > 0);
}

/// What the check says of a whole copy that lacks something: that statements were lost, that the numbers are others, that the index could not be read to its end. And no key is in its words.
#[test]
fn the_check_passes_over_nothing() {
    // other numbers
    let run = worked(2, 30);
    let to = SimFiles::new();
    run.store().copy_into(&to, 7).unwrap();
    for line in [1, 2] {
        let mut disk = to.disk();
        reworded(&mut disk, |lines| {
            let (name, n) = lines[line].split_once(' ').unwrap();
            lines[line] = format!("{name} {}", n.parse::<u64>().unwrap() + 1);
        });
        assert_eq!(checked(&disk).unwrap().wrong, [NotRight::Numbers], "line {line}");
    }
    // statements that are lost without a name: a segment is gone, and the index that knew them too
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    for n in 0..40 {
        let bytes = statement_of(&[n as u8; 600]);
        s.put(&[Put { statement: id(n), row: id(n), first_held: 1, bytes: &bytes }]).unwrap();
    }
    s.change(&[Fact { space: 1, key: b"a secret key", value: Some(&[7; 300]) }]).unwrap();
    drop(s);
    let mut disk = files.disk();
    assert!(disk.0.remove("log-00000002").is_some() && disk.0.remove("index").is_some());
    let files = SimFiles::from_disk(disk, false);
    let (s, opening) = open(&files).unwrap();
    assert!(opening.statements_lost);
    let to = SimFiles::new();
    s.copy_into(&to, 7).unwrap();
    assert!(checked(&to.disk()).unwrap().wrong.contains(&NotRight::StatementsLost));
    // a fact that is damaged
    let mut disk = to.disk();
    let of_it = |f: &(&String, &Arc<Vec<u8>>)| f.0.starts_with("own-") && f.1.windows(300).any(|w| w == [7; 300]);
    let (name, bytes) = disk.0.iter().find(of_it).unwrap();
    let (name, mut bytes) = (name.clone(), bytes.to_vec());
    let at = bytes.windows(300).position(|w| w == [7; 300]).unwrap();
    bytes[at + 50] ^= 1;
    disk.0.insert(name, Arc::new(bytes));
    let wrong = checked(&disk).unwrap().wrong;
    assert!(wrong.iter().any(|w| matches!(w, NotRight::Fact(1, key) if key == b"a secret key")), "{wrong:?}");
    let words = format!("{wrong:?}");
    assert!(!words.contains("secret") && !words.contains(&format!("{:?}", b"a secret key")), "{words}");
    // an index with a block that cannot be read, which the open did not come to
    let run = worked(2, STEPS);
    let to = SimFiles::new();
    run.store().copy_into(&to, 7).unwrap();
    let whole = to.disk();
    let mut met = 0;
    for block in 2..whole.0["index"].len() as u64 / 4096 {
        let files = SimFiles::from_disk(whole.clone(), false);
        assert!(files.damage("index", block * 4096 + 100, 3));
        let wrong = checked(&files.disk()).unwrap().wrong;
        assert!(wrong.contains(&NotRight::Bytes("index".into())), "block {block}");
        met += usize::from(wrong.contains(&NotRight::IndexNotCompared));
    }
    assert!(met > 0, "no block was met after the open");
}

/// A copy of a damaged store is made, and the check names what is damaged: in a statement, a fact, a piece, a header, a whole segment, the index. The same is asked of a whole copy that is hurt later.
#[test]
fn the_check_names_the_damage() {
    let named = |wrong: &[NotRight], what: &dyn Fn(&NotRight) -> bool| wrong.iter().any(what);
    let made = || {
        let files = SimFiles::from_disk(Disk::default(), false);
        let (s, _) = open(&files).unwrap();
        for n in 0..30 {
            let words = format!("statement {n:02} ").repeat(50);
            s.put(&[Put { statement: id(n), row: id(n), first_held: 1, bytes: &statement_of(words.as_bytes()) }])
                .unwrap();
            let value = format!("the fact {n:02} ").repeat(20);
            s.change(&[Fact { space: 1, key: &[n as u8], value: Some(value.as_bytes()) }]).unwrap();
        }
        s.put_piece(&id(7), 900, &mut &[0xEE; 900][..]).unwrap();
        s.flush().unwrap();
        (files, s)
    };
    let place = |disk: &Disk, words: &[u8]| -> (String, u64) {
        let found =
            disk.0.iter().filter(|f| f.0 != "index").find_map(|(name, b)| {
                Some((name.clone(), b.windows(words.len()).position(|w| w == words)? as u64 + 2))
            });
        found.unwrap()
    };
    type Is<'a> = &'a dyn Fn(&NotRight) -> bool;
    let segment =
        |w: &NotRight| matches!(w, NotRight::Damage(d) if d.kind == Harm::Segment && d.file == "log-00000002");
    let words: [(&[u8], Is); 3] = [
        (b"statement 11", &|w| matches!(w, NotRight::Statement(s) if *s == id(11))),
        (b"the fact 12", &|w| matches!(w, NotRight::Fact(1, k) if k[..] == [12])),
        (&[0xEE; 20], &|w| matches!(w, NotRight::Piece(h) if *h == id(7))),
    ];
    for before in [true, false] {
        for (words, is) in &words {
            let (files, s) = made();
            let hurt = |files: &SimFiles| {
                let (name, at) = place(&files.disk(), words);
                assert!(files.damage(&name, at, 3));
            };
            if before {
                hurt(&files);
            }
            let to = SimFiles::from_disk(Disk::default(), false);
            s.copy_into(&to, 7).unwrap();
            if !before {
                hurt(&to);
            }
            let found = checked(&to.disk()).unwrap();
            assert!(named(&found.wrong, is), "before {before}: {:?}", found.wrong);
            assert!(
                !named(&found.wrong, &|w| matches!(w, NotRight::File(_) | NotRight::Index(_))),
                "{:?}",
                found.wrong
            );
            // and the file, if it is another one than was copied
            assert!(found.wrong.len() <= if before { 2 } else { 3 }, "{:?}", found.wrong);
            assert_eq!(named(&found.wrong, &|w| matches!(w, NotRight::Bytes(_))), !before);
            // it is a store all the same
            open_disk(to.disk(), 9).unwrap();
        }
        // a whole segment
        let (files, s) = made();
        let gone = |files: &SimFiles| files.delete("log-00000002").unwrap();
        let to = SimFiles::from_disk(Disk::default(), false);
        if before {
            gone(&files);
        }
        s.copy_into(&to, 7).unwrap();
        if !before {
            gone(&to);
        }
        let found = checked(&to.disk()).unwrap();
        assert!(named(&found.wrong, &segment), "before {before}: {:?}", found.wrong);
        // the index knows which were in it
        assert!(found.wrong.iter().filter(|w| matches!(w, NotRight::Statement(_))).count() > 3);
        assert_eq!(named(&found.wrong, &|w| *w == NotRight::File("log-00000002".into())), !before);
        assert_eq!(open_disk(to.disk(), 9).is_ok(), before, "a copy that lost a file since is refused");
        // the index
        let (files, s) = made();
        let to = SimFiles::from_disk(Disk::default(), false);
        let hurt = |files: &SimFiles| {
            for at in 0..files.disk().0["index"].len() as u64 / 4096 {
                files.damage("index", at * 4096 + 9, 1);
            }
        };
        if before {
            hurt(&files);
        }
        s.copy_into(&to, 7).unwrap();
        if !before {
            hurt(&to);
        }
        let found = checked(&to.disk()).unwrap();
        // the store reads its index from memory, and may have written over the place
        if !before || !found.wrong.is_empty() {
            assert!(named(&found.wrong, &|w| matches!(w, NotRight::NoIndex(Some(_)))), "{:?}", found.wrong);
        }
        assert_eq!(content(&open_disk(to.disk(), 9).unwrap().0).unwrap().len(), 61);
    }
}

/// An index that is sound and says something else than the logs is named: here it is that of an earlier moment, under the word of this copy.
#[test]
fn the_check_compares_the_index() {
    let mut run = worked(2, 30);
    let to = SimFiles::new();
    run.store().copy_into(&to, 7).unwrap();
    let mut disk = to.disk();
    run.step().unwrap();
    // the facts of another store: same place, other keys
    let other = worked(3, 30);
    let second = SimFiles::new();
    other.store().copy_into(&second, 7).unwrap();
    disk.0.insert("index".into(), second.disk().0["index"].clone());
    let found = checked(&disk).unwrap();
    let is = |w: &NotRight| matches!(w, NotRight::NoIndex(_) | NotRight::Index(_) | NotRight::Numbers);
    assert!(found.wrong.iter().any(is), "{:?}", found.wrong);
}

/// A copy whose files are not those of its list is refused, each time by the file's name, and nothing of it is changed. One that is damaged in one place of its word is not.
#[test]
fn a_copy_with_other_files_is_refused() {
    let run = worked(4, STEPS);
    let to = SimFiles::new();
    run.store().copy_into(&to, 7).unwrap();
    let whole = to.disk();
    let refused = |disk: Disk, name: &str| {
        let files = SimFiles::from_disk(disk.clone(), false);
        match open_as(&files, 1, at(9)) {
            Err(Error::CopyNotWhole { file }) => assert_eq!(file.as_deref(), Some(name)),
            other => panic!("{name}: {:?}", other.map(|o| o.1)),
        }
        assert_eq!(files.disk().0, disk.0, "{name}: it was changed");
    };
    for name in whole.0.keys().filter(|n| *n != "copied") {
        let mut disk = whole.clone();
        let file = disk.0.remove(name).unwrap();
        refused(disk.clone(), name);
        disk.0.insert(name.clone(), Arc::new(file[..file.len() - 1].to_vec()));
        refused(disk.clone(), name);
        let wrong = checked(&disk).map(|c| c.wrong);
        assert!(wrong.is_ok_and(|w| w.contains(&NotRight::File(name.clone()))), "{name}");
    }
    // put into a folder with an older store in it
    for name in [
        "log-00000099",
        "own-00000077",
        "facts-lost",
        "bytes/ab/abababababababababababababababababababababababababababababababab",
    ] {
        let mut disk = whole.clone();
        disk.0.insert(name.into(), Arc::new(vec![1; 2000]));
        refused(disk, name);
    }
    // the same where that older store was a copy itself
    let older = SimFiles::new();
    run.store().copy_into(&older, 5).unwrap();
    drop(open_as(&older, 1, at(6)).unwrap());
    let mut disk = whole.clone();
    disk.0.insert("from-a-copy".into(), older.disk().0["from-a-copy"].clone());
    refused(disk, "from-a-copy");
    // the word itself: one place is enough
    let len = whole.0["copied"].len();
    for at in 0..len {
        let files = SimFiles::from_disk(whole.clone(), false);
        assert!(files.damage("copied", at as u64, 2));
        let found = checked(&files.disk()).unwrap();
        assert_eq!(found.wrong, [NotRight::OwnWord], "byte {at}");
        if at % 16 == 0 {
            assert!(open_disk(files.disk(), 9).unwrap().1.from_a_copy.is_some());
            files.damage("copied", ((at + len / 2) % len) as u64, 2);
            refused(files.disk(), "copied");
        }
    }
    // cut anywhere: the first place is whole, or nothing is
    for to in 1..len {
        let mut disk = whole.clone();
        disk.0.insert("copied".into(), Arc::new(whole.0["copied"][..to].to_vec()));
        // its last line ends without the new line too
        match to + 1 >= len / 2 {
            true => _ = checked(&disk).unwrap(),
            false => refused(disk, "copied"),
        }
    }
    // the same by hand, as the words of the module say
    let mut disk = whole;
    disk.0.remove("copied");
    let (s, opening) = open_disk(disk, 9).unwrap();
    assert_eq!((opening.from_a_copy, content(&s).unwrap()), (None, run.truth.names()));
}

/// A copy of a newer format is left to the program that can read it.
#[test]
fn a_newer_copy_is_refused() {
    let run = worked(1, 5);
    let to = SimFiles::new();
    run.store().copy_into(&to, 7).unwrap();
    let mut disk = to.disk();
    let text = String::from_utf8(disk.0["copied"].to_vec()).unwrap();
    let body = text[..text.find("crc ").unwrap()].replace("cegcopy1", "cegcopy2");
    let newer = format!("{body}crc {:08x}\n", crc32(body.as_bytes()));
    disk.0.insert("copied".into(), Arc::new(newer.into_bytes()));
    assert!(matches!(open_disk(disk.clone(), 9), Err(Error::Newer)));
    assert!(matches!(checked(&disk), Err(Error::Newer)));
}

fn crc32(b: &[u8]) -> u32 {
    !b.iter().fold(!0, |crc, b| {
        (0..8).fold(crc ^ u32::from(*b), |crc, _| if crc & 1 == 1 { crc >> 1 ^ 0xedb8_8320 } else { crc >> 1 })
    })
}

/// What went comes back after a power cut, and is empty then. A store that was put back and worked since is not refused for that. Where syncs are not kept `copied` can be back whole: then nobody can tell that from
/// a copy that was put over this store, so it is refused, and nothing is changed. Who takes the file away by hand has the store again.
#[test]
fn a_word_that_is_back_does_no_harm() {
    let run = worked(5, STEPS);
    let to = SimFiles::new();
    run.store().copy_into(&to, 7).unwrap();
    let word = to.disk().0["copied"].clone();
    let mut again = Run::new(&to, 77, at(20), None).unwrap();
    again.truth = run.truth.clone();
    for _ in 0..30 {
        again.step().unwrap();
    }
    let truth = content(again.store()).unwrap();
    drop(again);
    for name in ["copied", "copying"] {
        let mut disk = to.disk();
        disk.0.insert(name.into(), Arc::default());
        let files = SimFiles::from_disk(disk, false);
        let (s, opening) = open_as(&files, 1, at(30)).unwrap();
        assert_eq!(opening.from_a_copy, Some(FromACopy { made: 7, put_back: 20, judged: false }), "{name}");
        assert_eq!(content(&s).unwrap(), truth, "{name}");
        assert!(!files.disk().0.contains_key(name), "{name} stays for good");
    }
    let mut disk = to.disk();
    disk.0.insert("copied".into(), word.clone());
    let files = SimFiles::from_disk(disk.clone(), false);
    let refused = open_as(&files, 1, at(30)).map(drop).unwrap_err();
    assert!(matches!(&refused, Error::CopyNotWhole { file: Some(name) } if name == "from-a-copy"));
    // in words of its own, for it need not be a mixture
    let words = refused.to_string();
    assert!(
        words.contains("put over this store") && words.contains("power cut") && words.contains("COPY.md"),
        "{words}"
    );
    assert_eq!(files.disk().0, disk.0);
    files.delete("copied").unwrap();
    let s = open_as(&files, 1, at(30)).unwrap().0;
    assert_eq!(content(&s).unwrap(), truth);
    // it is the same after the host has judged
    assert!(s.copy_was_judged().unwrap());
    drop(s);
    let mut disk = files.disk();
    disk.0.insert("copied".into(), word);
    let refused = open_disk(disk, 40).map(drop).unwrap_err();
    assert!(matches!(&refused, Error::CopyNotWhole { file: Some(name) } if name == "from-a-copy"), "{refused}");
}

/// A store that was a copy is copied and put back: it says the later one. And the file that says it may be damaged in one place, or in both: then it says that it was one.
#[test]
fn a_copy_of_a_copy() {
    let run = worked(6, 20);
    let (one, two) = (SimFiles::new(), SimFiles::new());
    run.store().copy_into(&one, 7).unwrap();
    let (s, _) = open_as(&one, 1, at(8)).unwrap();
    s.put(&[Put { statement: id(1 << 60), row: id(1 << 60), first_held: 1, bytes: b"xyz" }]).unwrap();
    s.copy_into(&two, 9).unwrap();
    assert!(!two.disk().0.contains_key("from-a-copy"));
    let (c, opening) = open_as(&two, 1, at(10)).unwrap();
    assert_eq!(opening.from_a_copy, Some(FromACopy { made: 9, put_back: 10, judged: false }));
    assert_eq!(content(&c).unwrap(), content(&s).unwrap());
    drop((s, c));
    assert_eq!(
        open_as(&one, 1, at(99)).unwrap().1.from_a_copy,
        Some(FromACopy { made: 7, put_back: 8, judged: false })
    );
    for (places, says) in [(vec![3], (9, 10)), (vec![515], (9, 10)), (vec![3, 515], (0, 0))] {
        let files = SimFiles::from_disk(two.disk(), false);
        places.iter().for_each(|at| assert!(files.damage("from-a-copy", *at, 1)));
        let from = open_as(&files, 1, at(99)).unwrap().1.from_a_copy.unwrap();
        assert_eq!((from.made, from.put_back), says);
    }
}

/// Not into a place with something in it, and not two at once. What was there stays.
#[test]
fn where_a_copy_can_go() {
    let run = worked(7, 12);
    for name in ["log-00000001", "copied", "index", "somebodys"] {
        let to = SimFiles::new();
        to.open(name, true).unwrap().unwrap().write_at(b"x", 0).unwrap();
        let before = to.disk();
        assert!(matches!(run.store().copy_into(&to, 7), Err(Error::Invalid(_))), "{name}");
        assert_eq!(to.disk().0, before.0);
    }
    let (one, two) = (SimFiles::new(), SimFiles::new());
    let (a, b) = (&one, &two);
    let mut first = run.store().begin_copy(a).unwrap();
    assert!(matches!(run.store().begin_copy(b), Err(Error::Invalid(_))));
    first.take_logs(1).unwrap();
    assert!(first.take_logs(1).is_err());
    first.finish().unwrap();
    // one that is given up is gone, and keeps nobody
    drop(run.store().begin_copy(b).unwrap());
    assert!(two.disk().0.is_empty());
    assert!(run.store().begin_copy(b).unwrap().finish().is_err(), "without the logs");
    run.store().copy_into(&two, 2).unwrap();
    // what is none of the store's is left out, and told of; the word of a close, which is back after a power cut, is the store's and is not told of
    run.files.open("notes-of-mine", true).unwrap();
    run.files.open("closed", true).unwrap().unwrap().write_at(&[1; 28], 0).unwrap();
    let to = SimFiles::new();
    assert_eq!(run.store().copy_into(&to, 2).unwrap().left_out, ["notes-of-mine"]);
    assert!(!to.disk().0.contains_key("notes-of-mine") && !to.disk().0.contains_key("closed"));
}

/// Where there is not room for all of it with something to spare nothing is begun, for the volume may be the store's own.
#[test]
fn a_copy_leaves_room() {
    let run = worked(8, 12);
    for free in [0, 1 << 20, 16 << 20] {
        let to = SimFiles::new();
        to.set_free(Some(free));
        assert!(matches!(run.store().copy_into(&to, 7), Err(Error::Full)));
        assert!(to.disk().0.is_empty());
    }
    let to = SimFiles::new();
    to.set_free(Some(17 << 20));
    run.store().copy_into(&to, 7).unwrap();
    // there is room for the logs and not for the pieces: that is known before the first of them
    let (files, to) = (SimFiles::from_disk(Disk::default(), false), SimFiles::new());
    let (s, _) = open(&files).unwrap();
    (0..8).for_each(|n| _ = s.put_piece(&id(n), 2 << 20, &mut &vec![1; 2 << 20][..]).unwrap());
    to.set_free(Some(26 << 20));
    let hears = Arc::new(|name: &str, _: &[u8]| panic!("{name} was begun"));
    assert!(matches!(s.copy_into(&Heard { files: to.clone(), hears }, 7), Err(Error::Full)));
    assert!(to.disk().0.is_empty());
}

/// A store that lost facts has files of bytes that nothing names, maybe the only copy. They are in the copy.
#[test]
fn bytes_without_a_record_are_copied() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: b"abc" }]).unwrap();
    s.put_piece(&id(7), 900, &mut &[5; 900][..]).unwrap();
    drop(s);
    let mut disk = files.disk();
    disk.0.retain(|name, _| !name.starts_with("own-") && name != "index");
    let files = SimFiles::from_disk(disk, true);
    let mut settings = settings();
    settings.log.begin_lost_anew = true;
    let (s, opening) = open_as(&files, 1, settings).unwrap();
    assert!(opening.facts_lost);
    let to = SimFiles::new();
    s.copy_into(&to, 7).unwrap();
    assert!(to.disk().0.keys().any(|n| n.starts_with("bytes/")));
    assert!(checked(&to.disk()).unwrap().wrong.contains(&NotRight::FactsLost));
    // and the first open of it lets them be, for it may have the only ones; so does the second
    let files = SimFiles::from_disk(to.disk(), false);
    for now in [9, 10] {
        let (s, opening) = open_as(&files, 1, at(now)).unwrap();
        assert!(opening.facts_lost && opening.from_a_copy.is_some());
        assert!(
            matches!(opening.unrecorded, ceg_store::store::Unrecorded::Files(f) if f.len() == 1 && f[0].0 == id(7))
        );
        drop(s);
        let disk = files.disk();
        assert_eq!(has(&disk, &[5; 400]).len(), 1);
    }
}

/// A file goes between the moment when the store's files are listed and when its turn comes, in a round after the one that copied it. The copy has nothing of it.
#[test]
fn a_piece_that_goes_before_its_turn() {
    let (files, to) = (SimFiles::new(), SimFiles::new());
    let s = Arc::new(open(&files).unwrap().0);
    let words = b"these words are erased ".repeat(40);
    let put = |s: &Sim, n| _ = s.put_piece(&id(n), words.len() as u64, &mut &words[..]).unwrap();
    s.put_piece(&id(1), 9, &mut &b"the first"[..]).unwrap();
    put(&s, 2);
    let first = id(1).iter().map(|b| format!("{b:02x}")).collect::<String>();
    let times = Arc::new(AtomicUsize::new(0));
    let hears = {
        let (s, times, words) = (s.clone(), times.clone(), words.clone());
        Arc::new(move |name: &str, b: &[u8]| {
            if !name.ends_with(&first) || b.is_empty() {
                return;
            }
            match times.fetch_add(1, SeqCst) {
                // both are written again, so that the next round has them on its list
                0 => {
                    for (n, bytes) in [(1, &b"the other"[..]), (2, &words[..])] {
                        assert!(s.remove_piece(&id(n)).unwrap());
                        s.put_piece(&id(n), bytes.len() as u64, &mut &bytes[..]).unwrap();
                    }
                }
                1 => assert!(s.remove_piece(&id(2)).unwrap()),
                _ => {}
            }
        })
    };
    let target = Heard { files: to.clone(), hears };
    let mut copying = s.begin_copy(&target).unwrap();
    assert!(times.load(SeqCst) > 1, "there was no second round");
    copying.take_logs(7).unwrap();
    copying.finish().unwrap();
    assert_eq!(has(&to.disk(), &words[..40]), [""; 0]);
    assert_eq!(checked(&to.disk()).unwrap().wrong, []);
    assert_eq!(open_disk(to.disk(), 9).unwrap().0.pieces(&id(0), 9).unwrap(), [id(1)]);
}

/// The step under the hold fails on a full disk, and the caller goes on to the last one all the same: nothing says that this copy is whole.
#[test]
fn the_last_step_after_a_failed_one() {
    let mut failed = 0;
    for after in 0..60 {
        let files = SimFiles::from_disk(worked(1, 30).files.disk(), false);
        let s = open(&files).unwrap().0;
        let to = SimFiles::new();
        let mut copying = s.begin_copy(&to).unwrap();
        work_on(&s, 9, 16, false);
        to.fail_at(to.operations() + after, Fault::Full);
        if copying.take_logs(7).is_ok() {
            break;
        }
        failed += 1;
        to.heal();
        assert!(copying.take_logs(8).is_err(), "at {after}: a second time");
        assert!(copying.finish().is_err(), "at {after}");
        assert!(is_empty(&to.disk()), "at {after}");
    }
    assert!(failed > 20, "{failed}");
}

/// One byte in any MiB of a large file is another one.
#[test]
fn a_large_file_is_checked_to_its_end() {
    let (files, to) = (SimFiles::new(), SimFiles::new());
    let s = open(&files).unwrap().0;
    let len = (3 << 20) + 77usize;
    s.put_piece(&id(1), len as u64, &mut &vec![5; len][..]).unwrap();
    s.copy_into(&to, 7).unwrap();
    assert_eq!(checked(&to.disk()).unwrap().wrong, []);
    let name = to.disk().0.keys().find(|n| n.starts_with("bytes/")).unwrap().clone();
    for place in [0, (1 << 20) - 1, 1 << 20, (2 << 20) + 5, 3 << 20, len - 1] {
        let hurt = SimFiles::from_disk(to.disk(), false);
        assert!(hurt.damage(&name, place as u64, 1));
        assert!(checked(&hurt.disk()).unwrap().wrong.contains(&NotRight::Bytes(name.clone())), "{place}");
    }
}

/// Two files of one length change places: the check names both. A file is cut by one byte: the check and the open refuse it.
#[test]
fn files_in_each_others_place() {
    let (files, to) = (SimFiles::new(), SimFiles::new());
    let s = open(&files).unwrap().0;
    for n in 1..5 {
        s.put_piece(&id(n), 300, &mut &vec![n as u8; 300][..]).unwrap();
    }
    s.copy_into(&to, 7).unwrap();
    let whole = to.disk();
    let pieces: Vec<_> = whole.0.keys().filter(|n| n.starts_with("bytes/")).cloned().collect();
    let (a, b) = (whole.0[&pieces[0]].clone(), whole.0[&pieces[1]].clone());
    assert!(a != b && a.len() == b.len());
    let mut swapped = whole.clone();
    swapped.0.insert(pieces[0].clone(), b);
    swapped.0.insert(pieces[1].clone(), a);
    let wrong = checked(&swapped).unwrap().wrong;
    for name in &pieces[..2] {
        assert!(wrong.contains(&NotRight::Bytes(name.clone())), "{wrong:?}");
    }
    for (name, bytes) in whole.0.iter().filter(|f| f.0 != "copied" && !f.1.is_empty()) {
        let mut cut = whole.clone();
        cut.0.insert(name.clone(), Arc::new(bytes[..bytes.len() - 1].to_vec()));
        assert!(open_disk(cut.clone(), 9).is_err(), "{name}");
        assert!(checked(&cut).map_or(true, |c| !c.wrong.is_empty()), "{name}");
    }
}

/// Three threads write, erase and tidy while the rounds go on. Each copy is sound, and one of the store that is quiet then has its files byte for byte.
#[test]
fn threads_beside_the_rounds() {
    let mut beside = 0;
    for round in 0..env("RACES", 60) {
        let files = SimFiles::from_disk(worked(round, 30).files.disk(), false);
        let s = open(&files).unwrap().0;
        let to = SimFiles::from_disk(Disk::default(), false);
        let (stop, done) = (AtomicBool::new(false), AtomicUsize::new(0));
        let puts = |k: u64| {
            let name = id(5 << 50 | k);
            let bytes = statement_of(&vec![k as u8; 300 + (k % 700) as usize]);
            s.put(&[Put { statement: name, row: name, first_held: 1, bytes: &bytes }]).unwrap();
            if k.is_multiple_of(3) {
                s.erase(&name).unwrap();
            }
        };
        let pieces = |k: u64| {
            let (name, words) = (id(6 << 50 | (k % 4)), vec![k as u8; 300 + (k % 700) as usize]);
            if k % 5 > 2 {
                return s.change(&[Fact { space: 1, key: &[k as u8 % 5], value: Some(&words) }]).unwrap();
            }
            s.remove_piece(&name).unwrap();
            let mut w = s.begin_piece(&name, words.len() as u64).unwrap();
            w.write(&words[..100]).unwrap();
            std::thread::yield_now();
            w.write(&words[100..]).unwrap();
            match k % 7 {
                0 => s.give_up_piece(w).unwrap(),
                _ => s.finish_piece(&mut w).unwrap(),
            }
        };
        let tidies = |_: u64| {
            for segment in 1..s.segments() {
                s.tidy(segment).unwrap();
                if stop.load(SeqCst) {
                    break;
                }
            }
            s.tidy_facts(false).unwrap();
            s.flush().unwrap();
        };
        std::thread::scope(|scope| {
            for work in [&puts as &(dyn Fn(u64) + Sync), &pieces, &tidies] {
                let (stop, done) = (&stop, &done);
                scope.spawn(move || {
                    for k in 1.. {
                        if stop.load(SeqCst) {
                            break;
                        }
                        work(k);
                        done.fetch_add(1, SeqCst);
                    }
                });
            }
            while done.load(SeqCst) < 5 {
                std::thread::yield_now();
            }
            let before = done.load(SeqCst);
            let mut copying = s.begin_copy(&to).unwrap();
            beside += done.load(SeqCst) - before;
            stop.store(true, SeqCst);
            copying.take_logs(7).unwrap();
            copying.finish().unwrap();
        });
        assert_eq!(checked(&to.disk()).unwrap().wrong, [], "round {round}");
        open_disk(to.disk(), 9).unwrap();
        let quiet = SimFiles::from_disk(Disk::default(), false);
        s.copy_into(&quiet, 8).unwrap();
        let is = quiet.disk();
        for (name, bytes) in of_the_store(&files.disk()) {
            // one of a piece that was not finished is in no copy
            if !name.starts_with("bytes/") || is.0.contains_key(&name) {
                assert!(is.0.get(&name) == Some(&bytes), "round {round}: {name}");
            }
        }
    }
    println!("{beside} steps were done beside the rounds");
    assert!(beside > 50);
}

/// The index is damaged while it is copied, and the store may make it again. The copy is sound, and its files are the store's but for the damage.
#[test]
fn the_index_breaks_while_it_is_copied() {
    for seed in 0..12 {
        let files = SimFiles::from_disk(worked(seed, 60).files.disk(), false);
        let s = Arc::new(open(&files).unwrap().0);
        let to = SimFiles::from_disk(Disk::default(), false);
        let done = AtomicBool::new(false);
        let hears = {
            let (s, files) = (s.clone(), files.clone());
            Arc::new(move |name: &str, _: &[u8]| {
                if name == "index" && !done.swap(true, SeqCst) {
                    for place in (4096..files.disk().0["index"].len() as u64).step_by(512) {
                        files.damage("index", place, 3);
                    }
                    work_on(&s, seed, 24, false);
                }
            })
        };
        let target = Heard { files: to.clone(), hears };
        let mut copying = s.begin_copy(&target).unwrap();
        work_on(&s, 50 + seed, 16, false);
        copying.take_logs(7).unwrap();
        let is = to.disk();
        for (name, was) in of_the_store(&files.disk()) {
            let now = &is.0[&name];
            let only_damage = || (0..was.len()).all(|at| was[at] == now[at] || at % 512 < 3);
            assert!(was == *now || name == "index" && was.len() == now.len() && only_damage(), "seed {seed}: {name}");
        }
        copying.finish().unwrap();
        assert_eq!(checked(&to.disk()).unwrap().wrong, [], "seed {seed}");
    }
}

/// Facts were lost, the host has judged it, and the store went on. The first open of a copy of it leaves the only bytes of a lost piece where they are.
#[test]
fn a_loss_that_was_judged_before_the_copy() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    s.put_piece(&id(7), 900, &mut &[5; 900][..]).unwrap();
    drop(s);
    let mut disk = files.disk();
    disk.0.retain(|name, _| !name.starts_with("own-") && name != "index");
    let files = SimFiles::from_disk(disk, true);
    let mut anew = settings();
    anew.log.begin_lost_anew = true;
    let (s, opening) = open_as(&files, 1, anew).unwrap();
    assert!(opening.facts_lost);
    s.remove_aside(ceg_store::log::Which::Facts).unwrap();
    s.put_piece(&id(8), 9, &mut &[6; 9][..]).unwrap();
    drop(s);
    let (s, _) = open_as(&files, 1, at(1)).unwrap();
    let to = SimFiles::new();
    s.copy_into(&to, 7).unwrap();
    drop(open_as(&to, 1, at(9)).unwrap());
    assert_eq!(has(&to.disk(), &[5; 400]).len(), 1, "the only bytes went");
}

/// Two damaged places of a copy whose index is empty: the end of the facts' log, and the note of how far it went. The first open removes no piece that was held.
#[test]
fn damage_lets_the_first_open_remove_nothing() {
    let (files, to) = (SimFiles::new(), SimFiles::new());
    let (s, _) = open(&files).unwrap();
    for n in 1..4 {
        s.put_piece(&id(n), 300, &mut &vec![n as u8; 300][..]).unwrap();
        s.change(&[Fact { space: 1, key: &[n as u8], value: Some(&[9; 90]) }]).unwrap();
    }
    s.copy_into(&to, 7).unwrap();
    let mut whole = to.disk();
    // its length stays, or the copy is refused
    let index = whole.0["index"].len();
    whole.0.insert("index".into(), Arc::new(vec![0; index]));
    let (own, confirmed) = (whole.0["own-00000001"].len() as u64, whole.0["confirmed"].len() as u64);
    let mut opened = 0;
    for back in 1..120 {
        for place in [None].into_iter().chain((0..confirmed).step_by(16).map(Some)) {
            let hurt = SimFiles::from_disk(whole.clone(), false);
            hurt.damage("own-00000001", own - back, 1);
            if place.is_some_and(|place| !hurt.damage("confirmed", place, 1)) {
                continue;
            }
            if open_as(&hurt, 1, at(9)).is_ok() {
                opened += 1;
                let left = hurt.disk().0.iter().filter(|f| f.0.starts_with("bytes/") && !f.1.is_empty()).count();
                assert_eq!(left, 3, "{back} bytes before the end, confirmed {place:?}");
            }
        }
    }
    println!("{opened} were opened");
    assert!(opened > 1000);
}

/// A panic in a write of the copy gives the place back: the next copy is whole. Under the hold it stops the store for writes, until it is opened again.
#[test]
fn a_panic_gives_the_place_back() {
    let files = SimFiles::from_disk(worked(1, 30).files.disk(), false);
    let mut s = open(&files).unwrap().0;
    for after in 0..30 {
        let n = AtomicUsize::new(0);
        let hears = Arc::new(move |_: &str, b: &[u8]| {
            if !b.is_empty() && n.fetch_add(1, SeqCst) == after {
                panic!("on purpose");
            }
        });
        let target = Heard { files: SimFiles::from_disk(Disk::default(), false), hears };
        _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.copy_into(&target, 1).map(drop)));
        let change = |s: &Sim| s.change(&[Fact { space: 1, key: b"after", value: Some(&[after as u8]) }]);
        if change(&s).is_err() {
            drop(s);
            s = open(&files).unwrap().0;
            change(&s).unwrap();
        }
        (1..s.segments()).for_each(|segment| _ = s.tidy(segment).unwrap());
        let next = SimFiles::from_disk(Disk::default(), false);
        s.copy_into(&next, 2).unwrap();
        assert_eq!(checked(&next.disk()).unwrap().wrong, [], "{after}");
    }
}

/// On files of this system.
#[cfg(any(unix, windows))]
mod on_this_system {
    use super::*;
    use ceg_store::store::{check_copy_in, place_for_a_copy};
    use std::{fs, path::Path};

    fn all(folder: &Path, of: &mut BTreeMap<String, (Vec<u8>, std::time::SystemTime)>) {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                all(&path, of);
            } else {
                let changed = fs::metadata(&path).unwrap().modified().unwrap();
                of.insert(path.to_str().unwrap().into(), (fs::read(&path).unwrap(), changed));
            }
        }
    }

    #[test]
    fn a_folder_is_copied_checked_and_put_back() {
        let home = std::env::temp_dir().join(format!("ceg-copied-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let (a, b) = (home.join("store"), home.join("copies/one"));
        let mut run = Run::new(&Folder(a.clone()), 1, settings(), None).unwrap();
        for _ in 0..STEPS {
            run.step().unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&a, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let target = place_for_a_copy(&a, &b).unwrap();
        assert!(place_for_a_copy(&a, &b).is_err(), "a second one into the same folder");
        let said = run.store().copy_into(&target, 7).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&b).unwrap().permissions().mode() & 0o777, 0o700);
        }
        assert!(place_for_a_copy(&a, &b).is_err(), "over a copy");
        // an empty folder, so that only its place speaks against it
        fs::create_dir(a.join("mine")).unwrap();
        for inside in [a.clone(), a.join("bytes"), a.join("new/one"), a.join("mine")] {
            assert!(place_for_a_copy(&a, &inside).is_err(), "{inside:?}");
            assert!(!a.join("new").exists() && !a.join("copying").exists());
        }
        fs::remove_dir(a.join("mine")).unwrap();
        let (mut before, mut after) = (BTreeMap::new(), BTreeMap::new());
        all(&b, &mut before);
        let found = check_copy_in(&b, ByBytes(1), settings()).unwrap();
        all(&b, &mut after);
        assert!(before == after, "the check changed the folder");
        assert_eq!((found.wrong, found.said), (vec![], said));
        // the node is stopped, and the folder takes the place of its store's
        let truth = run.truth.names();
        drop(run);
        fs::remove_dir_all(&a).unwrap();
        fs::rename(&b, &a).unwrap();
        for now in [20, 30] {
            let (s, opening) = Store::open_folder(&a, ByBytes(1), at(now)).unwrap();
            assert_eq!(opening.from_a_copy, Some(FromACopy { made: 7, put_back: 20, judged: false }));
            assert_eq!(content(&s).unwrap(), truth);
        }
        assert!(matches!(check_copy_in(&a, ByBytes(1), settings()), Err(Error::CopyNotWhole { .. })));
        // one that is given up leaves a folder that can be used
        let (s, _) = Store::open_folder(&a, ByBytes(1), at(40)).unwrap();
        drop(s.begin_copy(&place_for_a_copy(&a, &b).unwrap()).unwrap());
        s.copy_into(&place_for_a_copy(&a, &b).unwrap(), 41).unwrap();
        fs::remove_dir_all(&home).unwrap();
    }

    /// With the lock and the reserve that only a real folder has: neither is in the copy, and neither is told of as left out.
    #[test]
    fn neither_the_lock_nor_the_reserve_is_copied() {
        let home = std::env::temp_dir().join(format!("ceg-copied-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let (a, b) = (home.join("store"), home.join("copy"));
        let (s, _) = Store::open_folder(&a, ByBytes(1), Settings::default()).unwrap();
        s.put_piece(&id(7), 9, &mut &[6; 9][..]).unwrap();
        let said = s.copy_into(&place_for_a_copy(&a, &b).unwrap(), 1).unwrap();
        for name in ["lock", "reserve"] {
            assert!(a.join(name).exists() && !b.join(name).exists(), "{name}");
        }
        assert_eq!(said.left_out, [""; 0]);
        drop(s);
        fs::remove_dir_all(&home).unwrap();
    }

    /// While a file of the store is read for the copy it is open, and not every system lets a file go then. Here a piece is removed and put again just then, and segments of both logs go, for they are tidied.
    #[test]
    fn a_file_goes_while_it_is_copied() {
        let home = std::env::temp_dir().join(format!("ceg-copied-going-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let (a, b) = (home.join("store"), home.join("copy"));
        let (s, _) = Store::open_folder(&a, ByBytes(1), settings()).unwrap();
        let s = Arc::new(s);
        (1..4).for_each(|n| _ = s.put_piece(&id(n), 9, &mut &b"abcdefghi"[..]).unwrap());
        for n in 100..140 {
            let bytes = statement_of(&[n as u8; 600]);
            s.put(&[Put { statement: id(n), row: id(n), first_held: 1, bytes: &bytes }]).unwrap();
            s.change(&[Fact { space: 1, key: &[n as u8 % 3], value: Some(&[n as u8; 600]) }]).unwrap();
        }
        (100..104).for_each(|n| _ = s.erase(&id(n)).unwrap());
        let piece = once_in_a_piece(s.clone());
        let tidied = Arc::new(Mutex::new(BTreeSet::new()));
        let hears = {
            let (s, tidied) = (s.clone(), tidied.clone());
            Arc::new(move |name: &str, b: &[u8]| {
                piece(name, b);
                let first = |of: &str| name.starts_with(of) && tidied.lock().unwrap().insert(of.to_owned());
                if first("log-00000001") {
                    assert!(s.tidy(1).unwrap());
                } else if first("own-0") {
                    while s.tidy_facts(false).unwrap() && s.usage_facts().unwrap().whole > 9000 {}
                }
            })
        };
        let target = Heard { files: place_for_a_copy(&a, &b).unwrap(), hears };
        s.copy_into(&target, 7).unwrap();
        assert_eq!(tidied.lock().unwrap().len(), 2);
        assert!(!b.join("log-00000001").exists() && !b.join("own-00000001").exists());
        let found = check_copy_in(&b, ByBytes(1), settings()).unwrap();
        assert_eq!((found.wrong, found.pieces, found.statements), (vec![], 2, 41));
        drop(target);
        drop(s);
        fs::remove_dir_all(&home).unwrap();
    }
}

/// How long a copy takes, how long a change waits for it, and how much memory it needs. `ROWS=200000 PIECES=200 TO=/mnt/other cargo test --release --test store_copied -- --ignored --nocapture`
#[cfg(target_os = "linux")]
#[test]
#[ignore = "a measurement"]
fn how_long_a_copy_takes() {
    use ceg_store::store::{check_copy_in, place_for_a_copy};
    use std::time::{Duration, Instant};
    let memory = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let of = |name: &str| {
            let line = status.lines().find(|l| l.starts_with(name)).unwrap();
            line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
        };
        (of("RssAnon"), of("VmHWM"))
    };
    let (rows, pieces) = (env("ROWS", 200_000), env("PIECES", 100));
    let home = std::env::temp_dir().join(format!("ceg-copy-measure-{}", std::process::id()));
    let to = std::env::var("TO").map_or(home.join("copy"), std::path::PathBuf::from).join("one");
    let settings = Settings::default();
    let (s, _) = Store::open_folder(home.join("store"), ByBytes(1), settings).unwrap();
    let mut rng = Rng(1);
    let mut words = |n: u64| {
        let more = text(&mut rng, env("LENGTH", 1100));
        statement(&[n as u8], &[n as u8 % 50, 60], 1 + n as u8 % 20, n as u8, &more)
    };
    for from in (0..rows).step_by(256) {
        let all: Vec<_> = (from..rows.min(from + 256)).map(|n| (n, words(n))).collect();
        let puts: Vec<_> =
            all.iter().map(|(n, b)| Put { statement: id(1 << 40 | n), row: id(*n), first_held: 1, bytes: b }).collect();
        s.put(&puts).unwrap();
        let keys: Vec<_> = (from..rows.min(from + 256)).step_by(8).map(|n| n.to_be_bytes()).collect();
        let facts: Vec<_> = keys.iter().map(|k| Fact { space: 1, key: k, value: Some(&[7; 200]) }).collect();
        s.change(&facts).unwrap();
    }
    for n in 0..pieces {
        let b = vec![n as u8; 1 << 20];
        s.put_piece(&id(n << 50 | n), b.len() as u64, &mut &b[..]).unwrap();
    }
    std::process::Command::new("sync").status().unwrap();
    println!("made; memory {:?}", memory());
    for round in 0..env("ROUNDS", 3) {
        _ = std::fs::remove_dir_all(&to);
        let (stop, most, n) =
            (AtomicBool::new(false), Mutex::new((Duration::ZERO, Duration::ZERO)), AtomicUsize::new(0));
        std::thread::scope(|scope| {
            for writes in [true, false] {
                let (s, stop, most, n) = (&s, &stop, &most, &n);
                scope.spawn(move || {
                    while !stop.load(SeqCst) {
                        let k = n.fetch_add(1, SeqCst) as u64 | (round + 1) << 32;
                        let begun = Instant::now();
                        if writes {
                            s.put(&[Put {
                                statement: id(1 << 50 | k),
                                row: id(1 << 50 | k),
                                first_held: 1,
                                bytes: &[0; 600],
                            }])
                            .unwrap();
                        } else {
                            s.statement(&id(1 << 40 | (k % rows))).unwrap().unwrap();
                        }
                        let mut most = most.lock().unwrap();
                        let most = if writes { &mut most.0 } else { &mut most.1 };
                        *most = begun.elapsed().max(*most);
                        std::thread::sleep(Duration::from_micros(200));
                    }
                });
            }
            std::thread::sleep(Duration::from_millis(300));
            let calm = std::mem::take(&mut *most.lock().unwrap());
            if env("COLD", 0) == 1 {
                // the store's files go out of the system's memory, as in a node that has run for long
                let script = "sync; for f in $(find . -type f); do dd if=$f iflag=nocache count=0 2>/dev/null; done";
                let mut sh = std::process::Command::new("sh");
                assert!(sh.args(["-c", script]).current_dir(home.join("store")).status().unwrap().success());
            }
            let t = Instant::now();
            let target = place_for_a_copy(&home.join("store"), &to).unwrap();
            let mut copying = s.begin_copy(&target).unwrap();
            let pieces = t.elapsed();
            let u = Instant::now();
            copying.take_logs(1).unwrap();
            let held = u.elapsed();
            let said = copying.finish().unwrap();
            let all = t.elapsed();
            stop.store(true, SeqCst);
            let most = *most.lock().unwrap();
            println!(
                "{} files, {} MB, {} statements: all {all:.2?}; the pieces {pieces:.2?}; the changes were held {held:.2?}; the longest wait of a change {:.2?} and of a read {:.2?} (before it {:.2?} and {:.2?}); memory {:?}",
                said.files, said.bytes >> 20, said.statements.unwrap(), most.0, most.1, calm.0, calm.1, memory()
            );
        });
        let t = Instant::now();
        let found = check_copy_in(&to, ByBytes(1), settings).unwrap();
        assert_eq!(found.wrong, []);
        println!("checked in {:.2?}; memory {:?}", t.elapsed(), memory());
        let t = Instant::now();
        let (c, _) = Store::open_folder(&to, ByBytes(1), settings).unwrap();
        println!("opened in {:.2?}", t.elapsed());
        drop(c);
    }
    drop(s);
    std::fs::remove_dir_all(&home).unwrap();
    _ = std::fs::remove_dir_all(&to);
}
