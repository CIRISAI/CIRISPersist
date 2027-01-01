//! Names of lost facts are not lost where two opens are stopped, one after the other.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change,
    sim::{Disk, SimFiles},
    store::Settings,
    types::Put,
    Error,
};
use store_common::*;

const FACTS: u8 = 40;

fn key(n: u8) -> [u8; 5] {
    [n; 5]
}

/// Forty facts in some segments, and one statement. The index has all of it.
fn filled() -> Disk {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: &[0; 9] }]).unwrap();
    for n in 0..FACTS {
        s.change(&[Change { space: 1, key: &key(n), value: Some(&[n; 300]) }]).unwrap();
    }
    s.flush().unwrap();
    files.disk()
}

fn segments(disk: &Disk) -> Vec<String> {
    disk.0.keys().filter(|n| n.starts_with("own-0")).cloned().collect()
}

fn anew() -> Settings {
    let mut s = settings();
    s.log.begin_lost_anew = true;
    s
}

/// The files after an open with this rule that was killed at each of its operations, and those of the whole open last.
fn killed(disk: &Disk, rule: u64) -> Vec<SimFiles> {
    let files = SimFiles::from_disk(disk.clone(), true);
    drop(open_as(&files, rule, anew()).unwrap());
    let all = files.record();
    (0..=all.len()).map(|at| all.killed(at)).collect()
}

/// An open made the index again and was killed at its very end: the index is whole, and what was not told says still that it is being made.
/// Then a segment of the facts is lost, and the index has to be made again. It alone has the names of what is lost: if that open is killed
/// too, the next one still has them.
#[test]
fn names_are_kept_where_the_open_before_was_killed_too() {
    let whole = filled();
    let own = segments(&whole);
    let lost = |s: &Sim| (0..FACTS).filter(|n| matches!(s.fact(1, &key(*n)), Err(Error::Damaged { .. }))).count();
    let there = |s: &Sim| (0..FACTS).filter(|n| matches!(s.fact(1, &key(*n)), Ok(Some(_)))).count();
    // the last moments of the first of the two opens in which the file is still there
    let says = |f: &SimFiles| f.disk().0.get("not-told").is_some_and(|b| !b.is_empty());
    let first: Vec<_> = killed(&whole, 2).into_iter().filter(says).collect();
    let mut opens = 0;
    for first in first.iter().rev().take(3) {
        let mut disk = first.disk();
        disk.0.remove(&own[1]);
        let (s, at_once) = open_as(&SimFiles::from_disk(disk.clone(), false), 1, anew()).unwrap();
        let named = lost(&s);
        assert!(!at_once.facts_lost && named > 3 && named + there(&s) == FACTS.into(), "{named}");
        drop(s);
        for files in killed(&disk, 1) {
            let (s, then) = open_as(&files, 1, anew()).unwrap();
            assert_eq!((lost(&s), there(&s)), (named, FACTS as usize - named), "open {opens}: {then:?}");
            assert_eq!(then.counts, at_once.counts, "open {opens}: {then:?}");
            opens += 1;
        }
    }
    println!("{} times the first open was killed with the file there, {opens} opens behind some of them", first.len());
    assert!(opens > 100, "{opens}");
}
