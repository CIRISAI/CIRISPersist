//! The word that something is lost for good is in two files: one that goes missing, or that says less than the other, takes nothing along.
//!
//! An index that was made without the lost records does not know that there were any, and the log has mended what said it. From then on that word is all there is.
#![cfg(feature = "redb")]
use ceg_store::{
    log::Change,
    sim::{Disk, Fault, SimFiles},
    store::{Counts, Opening, Settings, Text},
    types::Put,
    Error, Result,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

mod store_common;
use store_common::{id, open_as, seeded, settings, statement, Sim};

const WORDS: [[&str; 2]; 3] =
    [["statements-lost", "statements-lost-2"], ["facts-lost", "facts-lost-2"], ["facts-indexed", "facts-indexed-2"]];
const ALL: u8 = 60;

/// The second rule: the index that the store was filled with is made again, without what is lost.
fn open(files: &SimFiles, rule: u64) -> Result<(Sim, Opening)> {
    let mut set = Settings { flush_every: 1000, ..settings() };
    set.log.begin_lost_anew = true;
    open_as(files, rule, set)
}

fn filled() -> Disk {
    let files = SimFiles::new();
    let (s, _) = open(&files, 1).unwrap();
    for n in 0..ALL {
        let bytes = statement(&[n % 5], &[n % 3], 1, 1, &[n; 400]);
        s.put(&[Put { statement: id(n.into()), row: id(1000 + u64::from(n)), first_held: 1, bytes: &bytes }]).unwrap();
        s.change(&[Change { space: 1, key: &[n], value: Some(&[n; 200]) }]).unwrap();
    }
    s.close().unwrap();
    files.disk()
}

#[derive(Clone, Copy, Debug)]
enum How {
    Gone,
    Hole,
    Header,
}

fn segments(disk: &Disk, log: &str) -> Vec<String> {
    disk.0.keys().filter(|n| n.starts_with(log)).cloned().collect()
}

fn hurt(disk: &mut Disk, name: &str, how: How) {
    let Some(b) = disk.0.get_mut(name).map(Arc::make_mut) else { panic!("{name} is not there") };
    let len = b.len();
    match how {
        How::Gone => _ = disk.0.remove(name),
        How::Hole => b[1024.max(len / 3)..len * 2 / 3].fill(0),
        How::Header => b[..48].iter_mut().for_each(|b| *b ^= 0x55),
    }
}

/// Every loss of this search: in the first, a middle and the last segment of each log.
fn losses() -> Vec<(String, Disk)> {
    let (whole, mut all) = (filled(), vec![]);
    for log in ["log-0", "own-0"] {
        let names = segments(&whole, log);
        assert!(names.len() > 3, "{names:?}");
        for name in [&names[0], &names[names.len() / 2], &names[names.len() - 1]] {
            for how in [How::Gone, How::Hole, How::Header] {
                let mut disk = whole.clone();
                hurt(&mut disk, name, how);
                all.push((format!("{name} {how:?}"), disk));
            }
        }
    }
    all
}

/// What an open says is lost for good, and how much of what was put reads as if it had never been there: of the statements, of the facts.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Said {
    lost: [bool; 2],
    counts: Counts,
    nothing: [usize; 2],
}

impl Said {
    fn is_silent(&self) -> bool {
        (0..2).any(|n| self.nothing[n] > 0 && !self.lost[n])
    }
}

/// Open it, read all, and close it in order: then what the open found is told, and no other says it again.
fn look(files: &SimFiles) -> Said {
    let (s, o) = open(files, 2).unwrap();
    let mut nothing = [0; 2];
    for n in 0..ALL {
        match s.statement(&id(n.into())).unwrap().map(|v| v.text) {
            Some(Text::Whole(_) | Text::Damaged) => {}
            Some(Text::Erased) => panic!("{n} was never erased"),
            None => nothing[0] += 1,
        }
        match s.fact(1, &[n]) {
            Ok(Some(v)) => assert_eq!(v, [n; 200]),
            Ok(None) => nothing[1] += 1,
            Err(Error::Damaged { .. }) => {}
            Err(e) => panic!("fact {n}: {e}"),
        }
    }
    s.close().unwrap();
    Said { lost: [o.statements_lost, o.facts_lost], counts: o.counts, nothing }
}

/// How many of the three words are in one of their files, or whole in one, and not in both.
fn are_uneven(disk: &Disk) -> usize {
    let uneven = |[one, two]: &[&str; 2]| disk.0.get(*one).map(|b| b.len()) != disk.0.get(*two).map(|b| b.len());
    WORDS.iter().filter(|w| uneven(w)).count()
}

/// Do this with each of them, in four threads.
fn with_each<T: Sync>(all: &[T], work: impl Fn(usize, &T) + Sync) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| loop {
                let n = next.fetch_add(1, Ordering::Relaxed);
                let Some(one) = all.get(n) else { break };
                work(n, one);
            });
        }
    });
}

/// A loss is told, the index is made without it, and the store is closed. Then one of the two files goes missing, or loses its end: the next open says all that the
/// word said, and writes it again. Without both it would say nothing of some of these losses, though records read as if they had never been there: that is
/// what the word is for, and it stays so where both go.
#[test]
fn one_of_the_two_files_goes_missing() {
    let (mut asked, mut silent) = (0, 0);
    for (what, disk) in losses() {
        let files = SimFiles::from_disk(disk, false);
        look(&files);
        let after = files.disk();
        let right = look(&files);
        assert!(!right.is_silent(), "{what}: {right:?}");
        assert_eq!(are_uneven(&after), 0, "{what}");
        for word in WORDS {
            let Some(len) = after.0.get(word[0]).map(|b| b.len()) else { continue };
            for name in word {
                for left in (0..len).step_by(5).map(Some).chain([None]) {
                    let mut disk = after.clone();
                    match left {
                        Some(left) => Arc::make_mut(disk.0.get_mut(name).unwrap()).truncate(left),
                        None => _ = disk.0.remove(name),
                    }
                    let files = SimFiles::from_disk(disk, false);
                    assert_eq!(look(&files), right, "{what}, {left:?} bytes of {name} are left");
                    for name in word {
                        assert_eq!(files.disk().0.get(name), after.0.get(name), "{what}: {name} is whole again");
                    }
                    asked += 1;
                }
            }
            let mut disk = after.clone();
            word.iter().for_each(|name| _ = disk.0.remove(*name));
            silent += usize::from(look(&SimFiles::from_disk(disk, false)).is_silent());
        }
    }
    println!("{asked} times one was not whole; {silent} losses that nothing says without the word");
    assert!(asked > 200 && silent > 5, "{asked} {silent}");
}

/// Two losses, one after the other, and one of the two files comes back as it was before the second: the one that says more counts.
#[test]
fn the_one_that_says_more_counts() {
    let (whole, mut asked) = (filled(), 0);
    for (log, word) in [("log-0", WORDS[0]), ("own-0", WORDS[1])] {
        let names = segments(&whole, log);
        for (one, two) in [(1, 2), (2, 1), (1, names.len() - 1)] {
            for how in [How::Gone, How::Hole, How::Header] {
                let mut disk = whole.clone();
                hurt(&mut disk, &names[one], how);
                let files = SimFiles::from_disk(disk, false);
                look(&files);
                let first = files.disk();
                let mut disk = first.clone();
                hurt(&mut disk, &names[two], How::Gone);
                // it is lost to the index too, so that this one is made without it
                disk.0.remove("index");
                let files = SimFiles::from_disk(disk, false);
                look(&files);
                let second = files.disk();
                let right = look(&files);
                if first.0.get(word[0]) == second.0.get(word[0]) {
                    continue;
                }
                for older in word {
                    let mut disk = second.clone();
                    match first.0.get(older) {
                        Some(b) => _ = disk.0.insert(older.into(), b.clone()),
                        None => _ = disk.0.remove(older),
                    }
                    let files = SimFiles::from_disk(disk, false);
                    assert_eq!(
                        look(&files),
                        right,
                        "{} {how:?}, then {}: {older} is an older one",
                        names[one],
                        names[two]
                    );
                    for name in word {
                        assert_eq!(files.disk().0.get(name), second.0.get(name), "{name} is as it was");
                    }
                    asked += 1;
                }
            }
        }
    }
    println!("{asked} times the two said a different number");
    assert!(asked > 20, "{asked}");
}

/// The first open after a loss is killed at each of its operations, or the power goes there, or one of them fails: the next says the same of what is lost, with
/// the same number, and leaves both files whole. Among these are the places between the two.
///
/// Without an index, for that has the names of facts, and an open that fails can cost it.
#[test]
fn a_cut_between_the_two() {
    let mut all = losses();
    all.iter_mut().for_each(|(_, disk)| _ = disk.0.remove("index"));
    let seen = Mutex::new((0, 0));
    with_each(&all, |n, (what, disk)| {
        let mut rng = seeded(n as u64);
        let whole = SimFiles::from_disk(disk.clone(), true);
        let right = look(&whole);
        let (record, operations) = (whole.record(), whole.operations());
        let mut left: Vec<(String, Disk)> = vec![];
        for at in 0..=record.len() {
            left.push((format!("killed at {at}"), record.killed(at).disk()));
            left.extend((0..3).map(|v| (format!("cut at {at}, {v}"), record.disk(at, v, &mut rng))));
        }
        for at in 0..operations {
            let fault = [Fault::Full, Fault::Sync, Fault::ShortWrite][rng.below(3) as usize];
            let files = SimFiles::from_disk(disk.clone(), false);
            files.fail_at(at, fault);
            _ = open(&files, 2).map(drop);
            left.push((format!("{fault:?} at {at}"), files.disk()));
        }
        let uneven = left.iter().map(|(_, disk)| are_uneven(disk)).sum::<usize>();
        let asked = left.len();
        for (how, disk) in left {
            let files = SimFiles::from_disk(disk, false);
            assert_eq!(look(&files), right, "{what}, {how}");
            assert_eq!(are_uneven(&files.disk()), 0, "{what}, {how}");
        }
        let mut seen = seen.lock().unwrap();
        *seen = (seen.0 + asked, seen.1 + uneven);
    });
    let (asked, uneven) = seen.into_inner().unwrap();
    println!("{asked} disks; {uneven} times only one of the two was whole");
    assert!(asked > 5000 && uneven > 100, "{asked} {uneven}");
}

/// The disk is full, and there is room for one of the two: that is enough for the open, it is one loss, and the other comes when there is room.
#[test]
fn there_is_room_for_one() {
    let mut all = losses();
    let bare = all.iter().map(|(what, disk)| (format!("{what}, no index"), disk.clone())).collect::<Vec<_>>();
    all.extend(bare.into_iter().map(|(what, mut disk)| {
        disk.0.remove("index");
        (what, disk)
    }));
    let seen = Mutex::new((0, 0));
    with_each(&all, |_, (what, disk)| {
        let right = look(&SimFiles::from_disk(disk.clone(), false));
        let mut disk = disk.clone();
        disk.0.get_mut("reserve").map(Arc::make_mut).unwrap().clear();
        for free in (0..900).step_by(9) {
            let files = SimFiles::from_disk(disk.clone(), false);
            files.set_free(Some(free));
            let first = open(&files, 2).map(drop);
            let uneven = are_uneven(&files.disk());
            files.set_free(None);
            assert_eq!(look(&files), right, "{what}, {free} bytes free, first {first:?}");
            assert_eq!(are_uneven(&files.disk()), 0, "{what}, {free} bytes free");
            let mut seen = seen.lock().unwrap();
            *seen = (seen.0 + 1, seen.1 + uneven);
        }
    });
    let (asked, uneven) = seen.into_inner().unwrap();
    println!("{asked} full disks; {uneven} times only one of the two was whole");
    assert!(asked > 1000 && uneven > 20, "{asked} {uneven}");
}

/// One of the two files is gone, and there is not a free byte for it, nor anything in what is kept for erasures: the open goes on, and says what the other one says.
/// Asked where it goes on with both of them: an open that finds damage anew needs room for that.
#[test]
fn without_a_free_byte_one_is_enough() {
    let (mut asked, mut neither) = (0, 0);
    let full = |mut disk: Disk, gone: Option<&str>| {
        gone.map(|name| disk.0.remove(name));
        disk.0.get_mut("reserve").map(Arc::make_mut).unwrap().clear();
        let files = SimFiles::from_disk(disk, false);
        files.set_free(Some(0));
        files
    };
    for (what, disk) in losses() {
        let files = SimFiles::from_disk(disk, false);
        look(&files);
        let after = files.disk();
        let right = look(&files);
        if open(&full(after.clone(), None), 2).is_err() {
            neither += 1;
            continue;
        }
        for name in WORDS.iter().flatten().filter(|name| after.0.contains_key(**name)) {
            let files = full(after.clone(), Some(name));
            let (s, o) = open(&files, 2).unwrap_or_else(|e| panic!("{what}, without {name}: {e}"));
            assert_eq!(
                ([o.statements_lost, o.facts_lost], o.counts),
                (right.lost, right.counts),
                "{what}, without {name}"
            );
            drop(s);
            assert_eq!(are_uneven(&files.disk()), 1, "{what}: there was no room for {name}");
            files.set_free(None);
            assert_eq!(look(&files), right, "{what}, and then there is room");
            assert_eq!(files.disk().0.get(*name), after.0.get(*name), "{what}");
            asked += 1;
        }
    }
    println!("{asked} times one was gone and there was no room; {neither} losses need room at every open");
    assert!(asked > 10, "{asked}, {neither}");
}
