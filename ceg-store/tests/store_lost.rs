//! `Opening::facts_lost`: whether "there is no such fact" is an answer. Whatever single thing is hurt in the log of
//! facts, each fact is there, or says that it is damaged, or the open says that records are lost, and so does every
//! open after it, with its index or without.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change,
    sim::{Disk, Rng, SimFiles},
    store::{Opening, Settings},
    types::Put,
    Error, Result,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

/// What the store has to have. `None`: a piece, under its hash.
type Truth = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

fn change<'a>(key: &'a [u8], value: Option<&'a [u8]>) -> Change<'a> {
    Change { space: 1, key, value }
}

/// Facts in several segments, the first ones tidied away, one fact deleted, one piece. And how long the last segment
/// was before the last commit.
fn filled(settings: Settings, close: bool) -> (Disk, Truth, String, u64) {
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, settings).unwrap();
    let mut truth = Truth::new();
    s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: &[0; 9] }]).unwrap();
    s.put_piece(&id(7), 5, &mut &b"piece"[..]).unwrap();
    truth.insert(id(7).to_vec(), None);
    let mut rng = Rng(5);
    let mut put = |n: u8, len: u64| {
        let (key, value) = (vec![n % 14; 5], text(&mut rng, len));
        s.change(&[change(&key, Some(&value))]).unwrap();
        truth.insert(key, Some(value));
    };
    (0..40).for_each(|n| put(n, 200));
    while !files.disk().0.contains_key("own-first") {
        assert!(s.tidy_facts(false).unwrap());
    }
    (40..56).for_each(|n| put(n, 150));
    s.change(&[change(&[3; 5], None)]).unwrap();
    s.flush().unwrap();
    let last = files.disk().0.keys().rfind(|n| n.starts_with("own-0")).unwrap().clone();
    let before = files.disk().0[&last].len() as u64;
    put(5, 150);
    truth.remove(&[3; 5][..]);
    assert!(files.disk().0[&last].len() as u64 > before, "the last commit has begun a segment");
    let disk = files.disk();
    if close {
        s.close().unwrap();
        return (files.disk(), truth, last, before);
    }
    (disk, truth, last, before)
}

/// Open it. What is missing without a word, and how many facts say that they are damaged.
fn look(files: &SimFiles, truth: &Truth) -> Result<(Opening, Vec<Vec<u8>>, usize)> {
    let (s, opening) = open(files)?;
    let (mut missing, mut damaged) = (vec![], 0);
    for (key, value) in truth {
        let found = match value {
            Some(_) => s.fact(1, key),
            None => s.read_piece(&id(7), 0, 9),
        };
        match found {
            Ok(Some(b)) => assert_eq!(&b, value.as_deref().unwrap_or(b"piece")),
            Ok(None) => missing.push(key.clone()),
            Err(Error::Damaged { .. }) => damaged += 1,
            Err(e) => panic!("{e}"),
        }
    }
    Ok((opening, missing, damaged))
}

#[derive(Clone, Debug)]
enum Hurt {
    Gone,
    Cut(u64),
    /// One bit.
    Bit(u64, u8),
    /// A block of 512 bytes, zeros now.
    Block(u64),
}

fn hurt(disk: &Disk, file: &str, how: &Hurt) -> Disk {
    let mut disk = disk.clone();
    let b = Arc::make_mut(disk.0.get_mut(file).unwrap());
    match *how {
        Hurt::Gone => _ = disk.0.remove(file),
        Hurt::Cut(to) => b.truncate(to as usize),
        Hurt::Bit(at, bit) => b[at as usize] ^= 1 << bit,
        Hurt::Block(at) => b.iter_mut().skip(at as usize).take(512).for_each(|b| *b = 0),
    }
    disk
}

/// How often each thing was seen.
#[derive(Debug, Default)]
struct Count {
    disks: usize,
    refused: usize,
    lost: usize,
    damaged_and_not_lost: usize,
    untold: usize,
}

/// Each single hurt, on a store that was closed or was not, with its index and without it; then opened a second time,
/// and a third time without its index.
#[test]
fn no_fact_is_missing_without_a_word() {
    let cases: Vec<(bool, bool)> = vec![(true, true), (true, false), (false, true), (false, false)];
    std::thread::scope(|scope| {
        for (close, index) in cases {
            scope.spawn(move || {
                let mut seldom = settings();
                seldom.flush_every = 1000;
                let (mut disk, truth, last, before) = filled(seldom, close);
                if !index {
                    disk.0.remove("index");
                }
                let (sound, missing, damaged) = look(&SimFiles::from_disk(disk.clone(), false), &truth).unwrap();
                assert!(!sound.facts_lost && missing.is_empty() && damaged == 0, "{sound:?}");

                let of_facts = |n: &&String| n.starts_with("own-") || *n == "newest-own";
                let files: Vec<String> = disk.0.keys().filter(of_facts).cloned().collect();
                assert!(files.len() >= 5, "{files:?}");
                let mut n = Count::default();
                for file in files {
                    let len = disk.0[&file].len() as u64;
                    let mut all = vec![Hurt::Gone];
                    all.extend((0..len).step_by(96).map(Hurt::Cut));
                    all.extend((0..len).step_by(13).map(|at| Hurt::Bit(at, (at % 8) as u8)));
                    all.extend((0..len).step_by(512).map(Hurt::Block));
                    for how in all {
                        // the last commit alone, or all that a file without its end had, if no index has seen it
                        let last_commit = match how {
                            Hurt::Gone => false,
                            Hurt::Cut(at) => !index || at >= before,
                            Hurt::Bit(at, _) => at >= before,
                            Hurt::Block(at) => at + 512 > before,
                        };
                        let cannot = file == last && last_commit && !(close && index);
                        one(
                            &hurt(&disk, &file, &how),
                            &truth,
                            cannot,
                            &format!("{file} {how:?} {close} {index}"),
                            &mut n,
                        );
                    }
                }
                println!("closed {close}, with its index {index}: {n:?}");
                assert!(n.lost > 30 && n.damaged_and_not_lost > if index { 50 } else { 5 }, "{n:?}");
                // what the words of `facts_lost` say that it cannot tell of is so
                assert_eq!(n.untold > 0, !(close && index), "{n:?}");
            });
        }
    });
}

fn one(disk: &Disk, truth: &Truth, cannot: bool, what: &str, n: &mut Count) {
    n.disks += 1;
    let files = SimFiles::from_disk(disk.clone(), false);
    let (first, missing, damaged) = match look(&files, truth) {
        Err(Error::Damaged { .. }) => return n.refused += 1,
        other => other.unwrap(),
    };
    n.lost += usize::from(first.facts_lost);
    n.damaged_and_not_lost += usize::from(damaged > 0 && !first.facts_lost);
    let mut untold = !missing.is_empty() && !first.facts_lost;
    for index in [true, false] {
        if !index {
            files.disk().0.contains_key("index").then(|| ceg_store::files::Files::delete(&files, "index").unwrap());
        }
        let (again, missing, _) = look(&files, truth).unwrap();
        assert!(again.facts_lost >= first.facts_lost, "{what}: forgotten");
        untold |= !missing.is_empty() && !again.facts_lost;
    }
    assert!(!untold || cannot, "{what}: {first:?}");
    n.untold += usize::from(untold);
}

/// Where the head of a fact's record is, in a segment that is not the last one.
fn head_of(s: &Sim, key: &[u8], disk: &Disk) -> (String, u64) {
    let value = s.fact(1, key).unwrap().unwrap();
    let find = |b: &[u8]| b.windows(value.len()).position(|w| w == value);
    let (file, at) =
        disk.0.iter().filter(|(n, _)| n.starts_with("own-0")).find_map(|(n, b)| Some((n, find(b)?))).unwrap();
    (file.clone(), at as u64 - 8)
}

/// The index knows the key, so nothing is lost. A tidying that gives the record up takes that away: from then on it is
/// said, although nothing in the log is damaged any more.
#[test]
fn what_a_tidying_gives_up_is_said() {
    let (disk, ..) = filled(settings(), true);
    let files = SimFiles::from_disk(disk, false);
    let (s, _) = open(&files).unwrap();
    let first = |disk: &Disk| disk.0.keys().find(|n| n.starts_with("own-0")).unwrap().clone();
    let keys = s.facts(1, &[], 99).unwrap();
    let (file, at) = keys.iter().map(|k| head_of(&s, k, &files.disk())).min().unwrap();
    s.close().unwrap();
    assert!(files.damage(&file, at, 1));

    let (s, opening) = open(&files).unwrap();
    assert!(!opening.facts_lost, "{opening:?}");
    // until it meets the damage
    while let Ok(more) = s.tidy_facts(false) {
        assert!(more && first(&files.disk()) <= file, "the damage was not met");
    }
    s.close().unwrap();
    let (s, opening) = open(&files).unwrap();
    assert!(!opening.facts_lost, "nothing was given up yet");
    while first(&files.disk()) <= file {
        assert!(s.tidy_facts(true).unwrap());
    }
    s.close().unwrap();
    for index in [true, false] {
        if !index {
            ceg_store::files::Files::delete(&files, "index").unwrap();
        }
        let (s, opening) = open(&files).unwrap();
        assert!(opening.facts_lost && opening.damage.is_empty(), "{index} {opening:?}");
        assert_eq!(s.facts(1, &[], 99).unwrap().len(), keys.len() - usize::from(!index));
    }
}

/// The power goes at every moment of an open that makes the index again over a record that cannot be read, or that
/// begins the facts anew. The next one says that records are lost.
#[test]
fn a_power_cut_does_not_make_it_forget() {
    let (disk, truth, ..) = filled(settings(), true);
    let mut hurt_head = disk.clone();
    let (s, _) = open(&SimFiles::from_disk(disk.clone(), false)).unwrap();
    let (file, at) = head_of(&s, &[9; 5], &disk);
    Arc::make_mut(hurt_head.0.get_mut(&file).unwrap())[at as usize] ^= 2;
    hurt_head.0.remove("index");
    let mut gone = disk;
    // and no index that says how far they went
    gone.0.retain(|n, _| !n.starts_with("own-0") && n != "index");

    let (mut rng, mut anew) = (Rng(8), settings());
    anew.log.begin_lost_anew = true;
    for (disk, first, what) in [(hurt_head, settings(), "a head"), (gone, anew, "all of it")] {
        let files = SimFiles::from_disk(disk, true);
        let (s, opening) = open_as(&files, 1, first).unwrap();
        assert!(opening.facts_lost, "{what}");
        std::mem::forget(s);
        let record = files.record();
        let (mut told, mut refused) = (0, 0);
        for after in 0..=record.len() {
            for variant in 0..6 {
                let files = SimFiles::from_disk(record.disk(after, variant, &mut rng), false);
                match look(&files, &truth) {
                    Ok((opening, ..)) => {
                        assert!(opening.facts_lost, "{what}, cut after {after}, {variant}: {opening:?}");
                        told += 1;
                    }
                    Err(Error::Damaged { .. }) if what == "all of it" => refused += 1,
                    Err(e) => panic!("{what}, cut after {after}: {e}"),
                }
            }
        }
        println!("{what}: {told} told, {refused} refused, {} operations", record.len());
        assert!(told > 20);
    }
}

/// A note is lost, and with it the word that segments are gone which it named. The note is written again, so only this
/// open can know.
#[test]
fn a_note_lost_with_what_it_named() {
    let (disk, truth, last, _) = filled(settings(), true);
    let first = disk.0.keys().find(|n| n.starts_with("own-0")).unwrap().clone();
    for (note, segment) in [("newest-own", &last), ("own-first", &first)] {
        let mut disk = disk.clone();
        disk.0.retain(|n, _| n != note && n != segment && n != "index");
        let files = SimFiles::from_disk(disk, false);
        for n in 0..3 {
            let (opening, missing, _) = look(&files, &truth).unwrap();
            assert!(
                opening.facts_lost && (note == "own-first" || !missing.is_empty()),
                "{note}, open {n}: {opening:?}"
            );
        }
    }
}

/// On a full disk an empty file says it. Where there is no room for that either the store stays shut: opened, it would
/// forget.
#[test]
fn on_a_full_disk() {
    let (disk, truth, ..) = filled(settings(), true);
    let first = disk.0.keys().find(|n| n.starts_with("own-0")).unwrap().clone();
    for (free, opens) in [(0, false), (1, true)] {
        let files = SimFiles::from_disk(hurt(&disk, &first, &Hurt::Gone), false);
        files.set_free(Some(free));
        match look(&files, &truth) {
            Ok((opening, ..)) => assert!(opens && opening.facts_lost),
            Err(e) => assert!(!opens && matches!(e, Error::Full), "{e}"),
        }
        files.heal();
        assert!(look(&files, &truth).unwrap().0.facts_lost);
    }
}
