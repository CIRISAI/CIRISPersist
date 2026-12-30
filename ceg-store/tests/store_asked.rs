//! An index that is given up is asked for the facts that the log no longer has, whatever the reason, also if nobody knows of a loss. The files of the log can agree with
//! each other and lack facts all the same: files of two moments, as a copy leaves them that was made while the store worked, or a volume that loses syncs.
#![cfg(feature = "redb")]
use ceg_store::{
    log::{Change, Harm},
    sim::{Disk, SimFiles},
    store::Store,
    types::Put,
    Error,
};
use std::sync::Arc;

mod store_common;
use store_common::*;

const FACTS: u8 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Is {
    There,
    Damaged,
    Nothing,
}

fn change(s: &Sim, n: u8, value: u8) {
    s.change(&[Change { space: 1, key: &[n], value: Some(&[value; 250]) }]).unwrap();
}

fn look<F: ceg_store::files::Files, I: ceg_store::index::Index>(s: &Store<F, I, ByBytes>) -> Vec<Is> {
    let one = |n: u8| match s.fact(1, &[n]) {
        Ok(Some(v)) => {
            assert!(v == [n; 250] || v == [100 + n; 250], "the value of {n}");
            Is::There
        }
        Ok(None) => Is::Nothing,
        Err(Error::Damaged { .. }) => Is::Damaged,
        Err(e) => panic!("{n}: {e}"),
    };
    (0..FACTS).map(one).collect()
}

fn own(disk: &Disk) -> Vec<String> {
    disk.0.keys().filter(|n| n.starts_with("own-0")).cloned().collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Between {
    /// A segment was tidied away, and what it had was moved. Nothing in the log is overwritten.
    Moved,
    /// Facts of it were replaced first.
    ReplacedAndMoved,
    Replaced,
}
use Between::*;

/// Facts and statements in several segments: as it was, and after this.
fn two_moments(between: Between) -> [Disk; 2] {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    for n in 0..FACTS {
        change(&s, n, n);
        let b = statement(&[1], &[2], 1, 1, &[n; 400]);
        s.put(&[Put { statement: id(100 + u64::from(n)), row: id(n.into()), first_held: 1, bytes: &b }]).unwrap();
    }
    if between == Moved {
        (0..4).for_each(|n| change(&s, n, 100 + n));
    }
    s.flush().unwrap();
    let before = files.disk();
    if between == ReplacedAndMoved {
        (0..4).for_each(|n| change(&s, n, 100 + n));
    }
    if between != Replaced {
        while own(&files.disk())[0] == own(&before)[0] {
            s.tidy_facts(false).unwrap();
        }
    } else {
        (10..FACTS).for_each(|n| change(&s, n, 100 + n));
    }
    s.flush().unwrap();
    [before, files.disk()]
}

/// The log of the later moment, but for the segments that were begun since: the notes `newest-own` and `confirmed` are the old ones and know of none.
fn without_the_new(before: &Disk, after: &Disk) -> Disk {
    let mut disk = after.clone();
    for name in own(after).iter().filter(|n| !before.0.contains_key(*n)) {
        disk.0.remove(name);
    }
    for note in ["newest-own", "confirmed"] {
        disk.0.insert(note.into(), before.0[note].clone());
    }
    disk
}

/// For each reason that an index is given up for: the disk, and the rule that it is opened with.
fn reasons(disk: &Disk) -> Vec<(&'static str, Disk, u64)> {
    let mut shorter = disk.clone();
    let last = shorter.0.keys().rfind(|n| n.starts_with("log-0")).unwrap().clone();
    shorter.0.remove(&last);
    let mut torn = disk.clone();
    let log = Arc::make_mut(torn.0.get_mut(&last).unwrap());
    log.truncate(log.len() - 200);
    vec![
        ("a new rule", disk.clone(), 2),
        ("the last statements gone", shorter, 1),
        ("the end of the statements torn off", torn, 1),
    ]
}

#[test]
fn an_index_that_goes_is_asked_whatever_the_reason() {
    let mut told = vec![];
    for between in [Moved, ReplacedAndMoved, Replaced] {
        let [before, after] = two_moments(between);
        for (whose, index) in [("before", &before), ("after", &after)] {
            let mut disk = without_the_new(&before, &after);
            disk.0.insert("index".into(), index.0["index"].clone());
            for (why, disk, rule) in reasons(&disk) {
                let what = format!("{between:?}, the index from {whose}, {why}");
                let mut first: Option<(Vec<Is>, bool)> = None;
                for _ in 0..3 {
                    let files = SimFiles::from_disk(disk.clone(), false);
                    let (s, opening) = open_as(&files, rule, settings()).unwrap();
                    let is = look(&s);
                    let count = |k: Is| is.iter().filter(|i| **i == k).count();
                    assert!(opening.index_made_again, "{what}: {opening:?}");
                    assert!(count(Is::Nothing) == 0, "{what}: {} facts are not there: {opening:?}", count(Is::Nothing));
                    told.push((what.clone(), count(Is::Damaged), opening.facts_lost));
                    assert_eq!(opening.facts_named, count(Is::Damaged), "{what}: {opening:?}");
                    // every open says it, until the host has closed the store in order
                    drop(s);
                    for time in 0..2 {
                        let (s, again) = open_as(&files, rule, settings()).unwrap();
                        assert!(!again.index_made_again && look(&s) == is, "{what}, once more: {again:?}");
                        assert_eq!(again.facts_named, count(Is::Damaged), "{what}, once more: {again:?}");
                        if time == 1 {
                            s.close().unwrap();
                        }
                    }
                    let (s, again) = open_as(&files, rule, settings()).unwrap();
                    assert_eq!(look(&s), is, "{what}, once more: {again:?}");
                    assert_eq!(again.facts_named, 0, "{what}, told already: {again:?}");
                    // what is put again, or deleted, is named no more, also by the next index
                    let named: Vec<u8> = (0..FACTS).filter(|n| is[usize::from(*n)] == Is::Damaged).collect();
                    change(&s, named[0], named[0]);
                    s.change(&[Change { space: 1, key: &[named[1]], value: None }]).unwrap();
                    s.close().unwrap();
                    let last = open_as(&files, 3 - rule, settings()).unwrap().1;
                    assert_eq!(last.facts_named, named.len() - 2, "{what}, two set right: {last:?}");
                    let now = (is, opening.facts_lost);
                    assert_eq!(*first.get_or_insert(now.clone()), now, "{what}");
                }
            }
        }
    }
    told.dedup();
    told.iter().for_each(|t| println!("{t:?}"));
    assert!(told.iter().filter(|t| t.1 > 5).count() > 6);
}

/// The open that gives the names is killed at each of its operations, and the next one too: whichever open succeeds says how many names there are.
#[test]
fn the_number_of_names_is_told_after_a_kill_too() {
    let [before, after] = two_moments(Moved);
    let mut disk = without_the_new(&before, &after);
    disk.0.insert("index".into(), before.0["index"].clone());
    let named = |files: &SimFiles, rule, what: &dyn Fn() -> String| {
        let (s, opening) = open_as(files, rule, settings()).unwrap();
        let named = look(&s).iter().filter(|i| **i == Is::Damaged).count();
        assert!(named > 5 && opening.facts_named == named, "{}: {named} are named: {opening:?}", what());
    };
    let mut opens = 0;
    for rules in [[2, 2, 2], [2, 3, 3], [2, 3, 2]] {
        let files = SimFiles::from_disk(disk.clone(), true);
        named(&files, rules[0], &|| "not killed".into());
        let record = files.record();
        for at in 0..=record.len() {
            named(&record.killed(at), rules[1], &|| format!("killed at {at} of {}, rules {rules:?}", record.len()));
            let files = SimFiles::from_disk(record.killed(at).disk(), true);
            drop(open_as(&files, rules[1], settings()).unwrap());
            let second = files.record();
            for then in (at % 5..=second.len()).step_by(5) {
                let what = || {
                    format!("killed at {at} of {}, then at {then} of {}, rules {rules:?}", record.len(), second.len())
                };
                named(&second.killed(then), rules[2], &what);
                opens += 1;
            }
        }
    }
    println!("{opens} opens behind two that were killed");
    assert!(opens > 500, "{opens}");
}

/// A fact that the log names itself, for it has an older value of it, is in the damage. It does not count in `facts_named`, for the open after one that was killed
/// behind its new index could not say that number any more. Part E found it. With the index gone, and with one of before that gives names of its own beside.
#[test]
fn what_the_log_names_itself_is_in_the_damage_and_not_in_the_number() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    (0..FACTS).for_each(|n| change(&s, n, n));
    (0..5).for_each(|n| change(&s, n, 100 + n));
    s.close().unwrap();
    let mut whole = files.disk();
    let last = own(&whole).pop().unwrap();
    // some records in the last segment are wrong, its header and its end are not
    let bytes = Arc::make_mut(whole.0.get_mut(&last).unwrap());
    let to = bytes.len() - 200;
    bytes[1100..to].iter_mut().step_by(300).for_each(|b| *b ^= 0x5a);
    let mut met = 0;
    for with_index in [false, true] {
        let mut disk = whole.clone();
        if !with_index {
            disk.0.remove("index");
        }
        let files = SimFiles::from_disk(disk, true);
        let (_, right) = open_as(&files, 2, settings()).unwrap();
        let by_log = right.damage.iter().filter(|d| d.kind == Harm::LastWord).count();
        assert!(with_index || by_log > 0 && right.facts_named == 0, "{right:?}");
        met += by_log;
        let record = files.record();
        for at in 0..=record.len() {
            let (_, now) = open_as(&record.killed(at), 2, settings()).unwrap();
            assert_eq!(
                now.facts_named, right.facts_named,
                "index {with_index}, killed at {at}: {now:?} and not {right:?}"
            );
            assert_eq!(now.damage.iter().filter(|d| d.kind == Harm::LastWord).count(), by_log, "{at}: {now:?}");
        }
        println!(
            "index {with_index}: {by_log} named by the log, {} by the index, {} kills",
            right.facts_named,
            record.len()
        );
    }
    assert!(met > 0);
}

/// The limit: where the index is gone too nobody can say it, if the whole of the old segments has gone from the log. After each of some steps of a tidying: with an index
/// of before every fact has its name, and without one there are steps after which facts are not there and nothing says so.
#[test]
fn without_the_index_nobody_knows() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    (0..FACTS).for_each(|n| change(&s, n, n));
    (0..FACTS).filter(|n| n % 5 == 0).for_each(|n| change(&s, n, 100 + n));
    s.flush().unwrap();
    let before = files.disk();
    let (mut silent, mut steps) = (0, 0);
    while steps < 40 && s.tidy_facts(false).unwrap() {
        steps += 1;
        s.flush().unwrap();
        let mut disk = without_the_new(&before, &files.disk());
        // what was moved to the end of the segment that was the last is not there either
        let last = own(&before).pop().unwrap();
        disk.0.insert(last.clone(), before.0[&last].clone());
        disk.0.insert("index".into(), before.0["index"].clone());
        let asked = match open_as(&SimFiles::from_disk(disk.clone(), false), 2, settings()) {
            Ok((asked, _)) => asked,
            // no segment of before is left, and that is said
            Err(Error::Lost { .. }) => break,
            Err(e) => panic!("step {steps}: {e}"),
        };
        assert!(!look(&asked).contains(&Is::Nothing), "step {steps}: the index was not asked");
        disk.0.remove("index");
        let (s, opening) = open(&SimFiles::from_disk(disk, false)).unwrap();
        silent += u32::from(look(&s).contains(&Is::Nothing) && !opening.facts_lost);
    }
    println!("{steps} steps, after {silent} of them facts are gone without a word where no index is there");
    assert!(silent > 0, "this limit is none any more: PROOF.md says it is");
}

/// An index of another store has facts that this log never had: it is not asked for them.
#[test]
fn an_index_of_another_store_is_not_asked() {
    let [_, after] = two_moments(Moved);
    let files = SimFiles::new();
    let set = {
        let mut set = settings();
        set.log.salt = Some(8);
        set
    };
    let (s, _) = open_as(&files, 1, set).unwrap();
    (0..FACTS).for_each(|n| s.change(&[Change { space: 3, key: &[n], value: Some(&[n; 9]) }]).unwrap());
    s.close().unwrap();
    let mut other = after.clone();
    other.0.insert("index".into(), files.disk().0["index"].clone());
    let (s, opening) = open(&SimFiles::from_disk(other, false)).unwrap();
    assert!(s.facts(3, &[], 99).unwrap().is_empty() && !opening.facts_lost, "names of another store: {opening:?}");
    assert!(look(&s).iter().all(|i| *i == Is::There));
}

/// The other side: nothing is lost, and the index that goes is behind the log. Since its last flush facts were changed, deleted and moved by a tidying, so it has
/// places at which the log has nothing any more. None of them is lost: each reads as it was put, and no open says that something is lost, also not when the index is gone later.
#[test]
fn where_nothing_is_lost_no_fact_is_named() {
    let (mut opens, mut behind) = (0, 0);
    for tidyings in [0, 1, 3] {
        for changed in [0u8, 1, 5, 20] {
            let files = SimFiles::new();
            let set = ceg_store::store::Settings { flush_every: 100_000, ..settings() };
            let (s, _) = open_as(&files, 1, set).unwrap();
            for n in 0..FACTS {
                change(&s, n, n);
                let b = statement(&[1], &[2], 1, 1, &[n; 300]);
                s.put(&[Put { statement: id(100 + u64::from(n)), row: id(n.into()), first_held: 1, bytes: &b }])
                    .unwrap();
            }
            s.flush().unwrap();
            let index = files.disk().0["index"].clone();
            (0..changed).for_each(|n| change(&s, n, 100 + n));
            (0..changed / 5).for_each(|n| s.change(&[Change { space: 1, key: &[29 - n], value: None }]).unwrap());
            (0..tidyings).for_each(|_| _ = s.tidy_facts(false).unwrap());
            let right = look(&s);
            // an index that is behind the log: of the last flush, or of before a tidying
            for flushed in [false, true] {
                let mut disk = files.disk();
                if !flushed {
                    disk.0.insert("index".into(), index.clone());
                }
                behind += u32::from(!flushed && changed > 0);
                let mut damaged = disk.clone();
                let b = Arc::make_mut(damaged.0.get_mut("index").unwrap());
                (0..b.len() / 4096).for_each(|n| b[n * 4096 + 100] ^= 1);
                for (why, disk, rule) in [("a new rule", disk, 2), ("damaged", damaged, 1)] {
                    let what = format!("{changed} changed, {tidyings} tidyings, flushed {flushed}, {why}");
                    let files = SimFiles::from_disk(disk, false);
                    for time in 0..4 {
                        let (s, opening) = open_as(&files, rule, set).unwrap();
                        assert_eq!(look(&s), right, "{what}, open {time}: {opening:?}");
                        let all = (opening.facts_lost, opening.facts_named, opening.counts.facts);
                        assert_eq!(all, (false, 0, 0), "{what}, open {time}: {opening:?}");
                        let marks =
                            files.disk().0.keys().filter(|n| n.starts_with("facts-")).cloned().collect::<Vec<_>>();
                        assert!(marks.is_empty(), "{what}, open {time}: {marks:?}");
                        opens += 1;
                        s.close().unwrap();
                        if time == 2 {
                            ceg_store::files::Files::delete(&files, "index").unwrap();
                        }
                    }
                }
            }
        }
    }
    println!("{opens} opens, {behind} indexes behind the log");
    assert!(opens > 100 && behind > 5);
}
