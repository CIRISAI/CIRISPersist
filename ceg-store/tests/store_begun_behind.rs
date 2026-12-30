//! A log of which only the index still knows is begun anew behind all that the index has seen.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::{Change, Harm},
    sim::{Disk, SimFiles},
    store::{Opening, Settings},
    types::Put,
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

/// All of the facts' log is gone with every note, and only the index knows that there was one. What is begun anew lies behind all that the
/// index has seen: else the next open takes it for that, with its end lost.
#[test]
fn a_log_begun_anew_is_not_taken_for_the_one_that_the_index_knew() {
    let mut disk = filled();
    let own = segments(&disk);
    assert!(own.len() > 2);
    let notes = ["newest-log", "newest-own", "own-first", "confirmed", "tidying"];
    own.iter().map(|n| &n[..]).chain(notes).for_each(|n| _ = disk.0.remove(n));
    let told = |o: &Opening| {
        let mut all: Vec<_> = o.damage.iter().map(|d| (format!("{:?}", d.kind), d.file.clone(), d.at, d.len)).collect();
        all.sort();
        (all, o.counts, o.facts_lost, o.statements_lost)
    };
    let files = SimFiles::from_disk(disk.clone(), false);
    let (s, at_once) = open_as(&files, 1, anew()).unwrap();
    assert!(at_once.damage.iter().any(|d| d.kind == Harm::BegunAnew && Some(&d.file) == own.last()), "{at_once:?}");
    drop(s);
    let new = segments(&files.disk());
    assert!(new.len() == 1 && new[0] > own[own.len() - 1], "{new:?} behind {own:?}");
    let (mut opens, mut begun) = (0, 0);
    for files in killed(&disk, 1) {
        begun += usize::from(!segments(&files.disk()).is_empty());
        let (_, then) = open_as(&files, 1, anew()).unwrap();
        assert_eq!(told(&then), told(&at_once), "killed at {opens}");
        opens += 1;
    }
    println!("{opens} opens killed, {begun} of them with the new log begun");
    assert!(opens > 30 && begun > 10, "{opens} {begun}");
}
