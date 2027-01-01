//! The seldom side of conditions in the store: what no other test made happen. `BRANCHES.md` has the list.
#![cfg(feature = "redb")]
mod other_common;
mod store_common;
use ceg_store::{
    files::{mover, Files},
    log::{Change, Harm},
    sim::{Disk, SimFiles},
    store::{Broke, Opening, Settings, Store, Text},
    types::{Held, Id, Put},
    Error, Result,
};
use other_common::*;
use std::sync::{Arc, Mutex};
use store_common::{content, id, open, settings, statement, ByBytes, Sim};

type Strange = Store<Hooked, Odd, ByBytes>;

fn odd(files: &Hooked, rule: u64) -> Result<(Strange, Opening, Arc<Mutex<Odds>>)> {
    let (index, odds) = Odd::new();
    let (s, opening) = Store::open(Arc::new(files.clone()), || Ok(index), ByBytes(rule), settings())?;
    Ok((s, opening, odds))
}

/// A text that names nothing and is under no key.
fn say(n: u64, len: usize) -> Vec<u8> {
    statement(&[], &[], 0, 0, &format!("text {n:03} ").bytes().cycle().take(len).collect::<Vec<_>>())
}

fn put<F: Files, I: ceg_store::index::Index>(s: &Store<F, I, ByBytes>, n: u64, len: usize) -> Held {
    s.put(&[Put { statement: id(n), row: id(n), first_held: 1, bytes: &say(n, len) }]).unwrap();
    s.held(&id(n)).unwrap().unwrap()
}

fn change<F: Files, I: ceg_store::index::Index>(s: &Store<F, I, ByBytes>, key: &[u8], value: &[u8]) {
    s.change(&[Change { space: 1, key, value: Some(value) }]).unwrap();
}

fn without_index(mut disk: Disk) -> SimFiles {
    disk.0.remove("index");
    SimFiles::from_disk(disk, false)
}

/// Each statement of these has its text.
fn all_read<F: Files, I: ceg_store::index::Index>(s: &Store<F, I, ByBytes>, which: std::ops::Range<u64>, len: usize) {
    for n in which {
        assert_eq!(s.statement(&id(n)).unwrap().unwrap().text, Text::Whole(say(n, len)), "statement {n}");
    }
}

// ---- a store that has stopped ----

/// A store that has stopped, as a sync of the log failed.
fn stopped() -> (Hooked, Strange, Arc<Mutex<Odds>>, Held) {
    let files = Hooked::new(SimFiles::new());
    let (s, _, odds) = odd(&files, 1).unwrap();
    let held = put(&s, 1, 100);
    files.set(|name, act| match act {
        Act::Sync if name.starts_with("log-") => Err(Error::Io(std::io::Error::other("a sync that fails"))),
        _ => Ok(()),
    });
    let b = say(2, 100);
    let refused = s.put(&[Put { statement: id(2), row: id(2), first_held: 1, bytes: &b }]);
    assert!(matches!(refused, Err(Error::Io(_))) && s.is_stopped());
    files.heal();
    (files, s, odds, held)
}

/// The index breaks after that. What the log has is not known, so no index is made from it; and nothing is compared with it.
#[test]
fn a_store_that_has_stopped_makes_no_index() {
    let (files, s, odds, _) = stopped();
    all_read(&s, 1..2, 100);
    assert!(matches!(s.check(), Err(Error::Stopped)));
    odds.lock().unwrap().fails = Some(Box::new(|_| Err(Error::Io(std::io::Error::other("a read that fails")))));
    for _ in 0..2 {
        assert!(matches!(s.statement(&id(1)), Err(Error::Stopped)));
    }
    assert!(s.index_news().is_empty() && s.trouble().no_index.is_some_and(|h| h.why == Broke::Io));
    drop(s);
    all_read(&odd(&files, 1).unwrap().0, 1..2, 100);
}

/// "Without an index it is read from the place that `held` says", and a store that has stopped still answers reads.
#[test]
#[ignore = "red: it says `Error::Stopped`, and the text is there (store/read.rs, `Store::read`)"]
fn a_store_that_has_stopped_reads_a_place_without_an_index() {
    let (_, s, odds, held) = stopped();
    assert_eq!(s.read(&held).unwrap().text, Text::Whole(say(1, 100)));
    odds.lock().unwrap().fails = Some(Box::new(|_| Err(Error::Io(std::io::Error::other("a read that fails")))));
    assert_eq!(s.read(&held).unwrap().text, Text::Whole(say(1, 100)));
}

// ---- comparing ----

/// The log cannot be read to its end: that is the error, no answer is given, and the store goes on.
#[test]
fn a_check_of_a_log_that_cannot_be_read_is_an_error() {
    let files = Hooked::new(SimFiles::new());
    let (s, ..) = odd(&files, 1).unwrap();
    put(&s, 1, 100);
    files.set(|name, act| match act {
        Act::Read(..) if name.starts_with("log-") => Err(Error::Io(std::io::Error::other("a read that fails"))),
        _ => Ok(()),
    });
    assert!(matches!(s.check(), Err(Error::Io(_))));
    files.heal();
    assert!(!s.is_stopped() && s.check().unwrap().found_nothing());
    put(&s, 2, 100);
    all_read(&s, 1..3, 100);
}

/// Before the first fact of all the log of statements gets an empty commit. There is room for that and not for the fact: the log
/// goes further than the index was told, and nothing is between. That is no difference.
#[test]
fn a_first_fact_that_found_no_room_is_no_difference() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let size = |name| bytes(&files, name).len();
    let before = (size("log-00000001"), size("own-00000001"));
    // 56 bytes are the empty commit
    files.set_free(Some(100));
    let fact = [Change { space: 1, key: b"k", value: Some(&[1; 300]) }];
    assert!(matches!(s.change(&fact), Err(Error::Full)));
    assert_eq!((size("log-00000001"), size("own-00000001")), (before.0 + 56, before.1));
    let checked = s.check().unwrap();
    assert!(checked.found_nothing(), "{checked:?}");
    files.set_free(None);
    s.change(&fact).unwrap();
    assert!(s.check().unwrap().found_nothing() && s.fact(1, b"k").unwrap() == Some(vec![1; 300]));
}

// ---- an index that goes wrong ----

/// The index finds no room for a flush and is opened again. If it is then the one it was it is gone on with, also if it has nothing but
/// the number of its log. If it is of another log or another rule it is made again.
#[test]
fn an_index_that_is_another_one_when_it_is_opened_again() {
    for (after, forgets, made_again) in [
        (None, false, false),
        (None, true, false),
        (Some((7, 1)), false, false),
        (Some((8, 1)), false, true),
        (Some((7, 2)), false, true),
    ] {
        let files = Hooked::new(SimFiles::new());
        let (s, _, odds) = odd(&files, 1).unwrap();
        (1..4).for_each(|n| _ = put(&s, n, 100));
        let (asked, mut full) = (Arc::new(Mutex::new(vec![])), true);
        {
            let mut odds = odds.lock().unwrap();
            (odds.after_open_again, odds.forgets) = (after, forgets);
            let asked = asked.clone();
            odds.fails = Some(Box::new(move |what| {
                asked.lock().unwrap().push(what);
                match what == Ask::Flush && std::mem::take(&mut full) {
                    true => Err(Error::Full),
                    false => Ok(()),
                }
            }));
        }
        s.flush().unwrap();
        let news = s.index_news();
        assert_eq!(news.len(), usize::from(made_again), "{after:?}");
        assert!(news.iter().all(|n| n.made_again == Some(true)));
        assert_eq!(s.trouble().no_room, u32::from(!made_again));
        let asked = asked.lock().unwrap().clone();
        assert!(asked.contains(&Ask::OpenAgain) && asked.contains(&Ask::Reset) == made_again);
        // one that is tied already is not tied once more
        assert_eq!(asked.contains(&Ask::Tie), made_again);
        all_read(&s, 1..4, 100);
        assert!(s.check().unwrap().found_nothing());
    }
}

/// The index breaks when it is told where the statements of a tidied segment are now. The tidying is done all the same, and the new index has
/// every statement at its new place.
#[test]
fn an_index_that_breaks_while_it_is_told_of_a_tidying() {
    for fails_at in 0..2 {
        let files = Hooked::new(SimFiles::new());
        let (s, _, odds) = odd(&files, 1).unwrap();
        let held: Vec<Held> = (1..16).map(|n| put(&s, n, 900)).collect();
        s.erase(&id(1)).unwrap();
        s.flush().unwrap();
        let mut adds = 0;
        odds.lock().unwrap().fails = Some(Box::new(move |what| {
            adds += u32::from(what == Ask::Add);
            match what == Ask::Add && adds == fails_at + 1 {
                true => Err(Error::Io(std::io::Error::other("a write that fails"))),
                false => Ok(()),
            }
        }));
        assert!(s.tidy(1).unwrap());
        let news = s.index_news();
        assert!(matches!(&news[..], [n] if n.made_again == Some(true) && n.why == Broke::Io), "{news:?}");
        assert!(s.held(&id(2)).unwrap().unwrap().at != held[1].at, "nothing was moved");
        all_read(&s, 2..16, 900);
        assert!(s.check().unwrap().found_nothing());
    }
}

/// An index that takes all it is told and says that it covers nothing: the store does not open with it, and nothing is lost.
#[test]
fn an_index_that_does_not_follow_the_log_is_refused() {
    let files = Hooked::new(SimFiles::new());
    let (s, ..) = odd(&files, 1).unwrap();
    (1..4).for_each(|n| _ = put(&s, n, 100));
    drop(s);
    let (index, odds) = Odd::new();
    odds.lock().unwrap().covers = Some(Default::default());
    let opened = Store::open(Arc::new(files.clone()), || Ok(index), ByBytes(1), settings()).map(drop);
    assert!(matches!(opened, Err(Error::Invalid("an index that does not follow the log"))), "{opened:?}");
    all_read(&odd(&files, 1).unwrap().0, 1..4, 100);
}

/// A rule whose version is 0, which is also that of an index that was never made. There is no room to write down what was found damaged:
/// then it is the index that is missing, and the error says how much it takes.
#[test]
fn a_rule_of_version_0_on_a_full_disk() {
    for version in [0, 1] {
        let files = SimFiles::new();
        let open = |files: &SimFiles| store_common::open_as(files, version, settings());
        let (s, _) = open(&files).unwrap();
        let held: Vec<Held> = (1..4).map(|n| put(&s, n, 100)).collect();
        drop(s);
        let files = without_index(files.disk());
        files.delete("reserve").unwrap();
        assert!(files.damage("log-00000001", u64::from(held[1].at.offset) + 50, 1));
        files.set_free(Some(0));
        let refused = open(&files).map(drop);
        assert!(matches!(refused, Err(Error::NoRoomForIndex { at_least }) if at_least > 60_000), "{refused:?}");
        files.set_free(None);
        let (s, opening) = open(&files).unwrap();
        assert!(opening.statements_lost && opening.damage.iter().any(|d| d.kind == Harm::Hole), "{opening:?}");
        all_read(&s, 1..2, 100);
        all_read(&s, 3..4, 100);
    }
}

/// A folder was copied, and both stores went on. Then the index of one is put into the other, and by chance its place is the end of a commit there.
/// It has the same statement at the same place under another number. That is another record, and its text is not served as this one's.
#[test]
fn a_record_with_another_number_is_not_served() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    put(&s, 1, 100);
    s.close().unwrap();
    let go_on = |puts: &[(u64, usize)]| {
        let files = SimFiles::from_disk(files.disk(), false);
        let (s, _) = open(&files).unwrap();
        let bytes: Vec<_> = puts.iter().map(|(n, len)| (*n, say(*n, *len))).collect();
        let puts: Vec<_> =
            bytes.iter().map(|(n, b)| Put { statement: id(*n), row: id(*n), first_held: 1, bytes: b }).collect();
        s.put(&puts).unwrap();
        let held = put(&s, 9, 50);
        s.close().unwrap();
        (files, held)
    };
    // as long as the two together
    let ((one, a), (two, b)) = (go_on(&[(2, 76), (3, 76)]), go_on(&[(4, 276)]));
    assert!(a.at == b.at && a.number == b.number + 1);
    replace(&two, "index", &bytes(&one, "index"));
    let (s, opening) = open(&two).unwrap();
    assert!(!opening.index_made_again, "{opening:?}");
    assert_eq!(s.held(&id(9)).unwrap().unwrap().number, a.number);
    assert_eq!(s.statement(&id(9)).unwrap().unwrap().text, Text::Damaged);
    all_read(&s, 1..2, 100);
    drop(s);
    // as the limit says: delete it
    let (s, _) = open(&without_index(two.disk())).unwrap();
    all_read(&s, 9..10, 50);
}

/// What a list of another store gave, with a number that is here too.
#[test]
fn a_statement_of_another_store_is_not_read() {
    let (s, _) = open(&SimFiles::new()).unwrap();
    let held = put(&s, 1, 100);
    assert_eq!(s.read(&held).unwrap().text, Text::Whole(say(1, 100)));
    assert!(matches!(s.read(&Held { statement: id(2), ..held }), Err(Error::Invalid(_))));
    assert!(matches!(s.read(&Held { number: 2, ..held }), Err(Error::Invalid(_))));
}

// ---- what is lost ----

/// Two values of one fact: the record of the newer is destroyed, and the store names the fact by the older one. Then that one is hurt
/// too. The fact is lost once and not twice.
#[test]
fn a_fact_of_which_both_records_are_hurt_is_lost_once() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let from = bytes(&files, "own-00000001").len() as u64;
    change(&s, b"k", &[1; 100]);
    let second = bytes(&files, "own-00000001").len() as u64;
    change(&s, b"k", &[2; 100]);
    change(&s, b"other", b"value");
    drop(s);
    let files = without_index(files.disk());
    assert!(files.damage("own-00000001", second + 41, 1));
    let (s, opening) = open(&files).unwrap();
    assert!(opening.damage.iter().any(|d| d.kind == Harm::LastWord), "{opening:?}");
    let lost = |s: &Sim| s.losses().unwrap().facts;
    assert_eq!(lost(&s), [(1, b"k".to_vec())]);
    // the mark of the first one
    assert!(files.damage("own-00000001", from + 30, 1));
    let losses = s.losses().unwrap();
    assert!(losses.damage.iter().any(|d| d.kind == Harm::Record && d.at == from), "{losses:?}");
    assert_eq!(losses.facts, [(1, b"k".to_vec())]);
    assert_eq!(s.fact(1, b"other").unwrap().unwrap(), b"value");
}

/// An item of the file `not-told`, as `src/store/found.rs` says it: a damage of which nothing stands next to it.
fn not_told(kind: u8, file: &str, at: u64, len: u64) -> Vec<u8> {
    let mut b = vec![kind, 0, file.len() as u8];
    [at, len, 0, 0, 0, 0].iter().for_each(|n: &u64| b.extend(n.to_le_bytes()));
    b.extend(file.as_bytes());
    [&(b.len() as u32).to_le_bytes()[..], &crc32fast::hash(&b).to_le_bytes(), &b].concat()
}

/// An open before this one wrote down that a segment lost its end, and how much, and this one finds another length. It is one end, and it is told
/// once, as it was written down.
#[test]
fn an_end_that_was_told_with_another_length_is_told_once() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    (0..9).for_each(|i| change(&s, &[i], &[i; 900]));
    drop(s);
    let size = bytes(&files, "own-00000001").len() as u64;
    cut(&files, "own-00000001", size - 200);
    let files = without_index(files.disk());
    let ends = |opening: &Opening| {
        let ends = opening.damage.iter().filter(|d| d.kind == Harm::End);
        ends.map(|d| (d.file.clone(), d.at, d.len)).collect::<Vec<_>>()
    };
    let end = |len| vec![("own-00000001".to_owned(), size - 200, len)];
    let (_, opening) = open(&SimFiles::from_disk(files.disk(), false)).unwrap();
    assert_eq!(ends(&opening), end(200));
    replace(&files, "not-told", &not_told(2, "own-00000001", size - 200, 240));
    let (_, opening) = open(&files).unwrap();
    assert_eq!(ends(&opening), end(240));
}

/// More than a thousand holes. What is written down for the next open has a bound, for it has to find room in what is kept for erasures; the open
/// that finds them tells of all.
#[test]
fn a_thousand_holes_are_told_and_some_hundred_are_written_down() {
    const ALL: u64 = 2400;
    let files = SimFiles::from_disk(Disk::default(), false);
    let mut settings = settings();
    (settings.log.statements, settings.flush_every) = (1 << 20, 64);
    let open = |files: &SimFiles| store_common::open_as(files, 1, settings).unwrap();
    let (s, _) = open(&files);
    let texts: Vec<_> = (0..ALL).map(|n| say(n, 20)).collect();
    let puts: Vec<_> =
        (0..).zip(&texts).map(|(n, b)| Put { statement: id(n), row: id(n), first_held: 1, bytes: b }).collect();
    puts.chunks(100).for_each(|p| _ = s.put(p).unwrap());
    let held = s.feed(0, usize::MAX).unwrap();
    drop(s);
    let files = without_index(files.disk());
    let hurt: Vec<u64> = held.iter().skip(1).step_by(2).map(|h| h.at.offset.into()).collect();
    hurt.iter().for_each(|at| assert!(files.damage("log-00000001", at + 44, 1)));
    let (s, opening) = open(&files);
    let holes = |o: &Opening| o.damage.iter().filter(|d| d.kind == Harm::Hole).map(|d| d.at).collect::<Vec<_>>();
    assert_eq!(holes(&opening), hurt);
    assert!(opening.statements_lost && s.feed(0, usize::MAX).unwrap().len() as u64 == ALL / 2);
    drop(s);
    // 48 KB, and the one that went over that
    let written = bytes(&files, "not-told").len();
    assert!((48 << 10..49 << 10).contains(&written), "{written}");
    // the host has done nothing since: the first ones are told once more, and that something is lost
    let (s, opening) = open(&files);
    let again = holes(&opening);
    assert!(again.len() > 300 && hurt.starts_with(&again), "{}", again.len());
    assert!(opening.statements_lost && !opening.index_made_again);
    put(&s, ALL, 20);
}

/// A host whose files make no file where one is to be made, against what is promised of them. The word that facts are lost cannot be written: so the
/// open is refused, and the next one finds the same.
#[test]
fn a_word_that_the_host_does_not_make_refuses_the_open() {
    let files = Hooked::new(SimFiles::new());
    let (s, ..) = odd(&files, 1).unwrap();
    let from = bytes(&files.disk, "own-00000001").len() as u64;
    (0..3).for_each(|i| change(&s, &[i], &[i; 100]));
    drop(s);
    assert!(files.disk.damage("own-00000001", from + 41, 1));
    files.set(|name, act| {
        if let (Act::Open(there), true) = (act, name.starts_with("facts-lost")) {
            *there = false;
        }
        Ok(())
    });
    assert!(matches!(odd(&files, 1).map(drop), Err(Error::Invalid("a file layer that makes no file"))));
    files.heal();
    for name in ["facts-lost", "facts-lost-2"] {
        files.disk.delete(name).unwrap();
    }
    let (s, opening, _) = odd(&files, 1).unwrap();
    assert!(opening.facts_lost && s.fact(1, &[1]).unwrap().is_some(), "{opening:?}");
}

/// A row is erased whose record has a damaged head, and then the record of the erasure is hurt as well. An index from before has the row still.
/// Erasing it again is done: nothing of the text is there. `cut_off`: and its segment has lost so much of its end.
fn erased_again_after(cut_off: u64) -> Result<usize> {
    let files = SimFiles::new();
    let settings = Settings { flush_every: 1000, ..settings() };
    let (s, _) = store_common::open_as(&files, 1, settings).unwrap();
    let held: Vec<Held> = (1..9).map(|n| put(&s, n, 900)).collect();
    s.flush().unwrap();
    let early = bytes(&files, "confirmed");
    let last = held.iter().rfind(|h| h.at.segment == 1).unwrap();
    assert!(files.damage("log-00000001", u64::from(last.at.offset) + 50, 1));
    assert_eq!(s.erase(&last.row).unwrap(), 1);
    // killed: an index that is dropped writes once more
    let files = SimFiles::from_disk(files.disk(), false);
    replace(&files, "confirmed", &early);
    let newest = files.disk().0.into_keys().rfind(|n| n.starts_with("log-")).unwrap();
    assert!(files.damage(&newest, bytes(&files, &newest).len() as u64 - 10, 1));
    let size = bytes(&files, "log-00000001").len() as u64;
    cut(&files, "log-00000001", size - cut_off);
    let (s, opening) = store_common::open_as(&files, 1, settings).unwrap();
    assert!(!opening.index_made_again && opening.cut > 0, "{opening:?}");
    let gone: Id = last.row;
    assert_eq!(s.statement(&gone).unwrap().unwrap().text, Text::Damaged);
    assert!(!is_in_a_file(&files, &say(last.number, 900)[4..]));
    assert!(content(&s).unwrap().len() >= 7);
    s.erase(&gone)
}

#[test]
fn a_row_can_be_erased_whose_erasure_was_lost() {
    assert_eq!(erased_again_after(0).unwrap(), 1);
}

#[test]
#[ignore = "red: `Error::Invalid`, so this row can never be erased, and its text is gone already (chain.rs, `Chain::look`)"]
fn a_row_can_be_erased_whose_erasure_was_lost_and_the_end_of_its_segment() {
    assert_eq!(erased_again_after(200).unwrap(), 1);
}

// ---- wiping ----

/// The list of a folder may have names of files that are not there, as [`Files::names`] says. What is there is wiped all the same.
#[test]
fn a_name_in_the_list_and_no_file_does_not_stop_a_wipe() {
    let files = Hooked::new(SimFiles::new());
    put(&odd(&files, 1).unwrap().0, 1, 100);
    files.set(|folder, act| {
        if let (Act::Names(Some(names)), "") = (act, folder) {
            names.insert(0, "log-00000009".into());
            names.push("own-00000009".into());
        }
        Ok(())
    });
    let wiped = mover::wipe(&files).unwrap();
    assert!(wiped.safe && wiped.others.is_empty() && wiped.not_written_over == 0);
    assert!(files.disk.disk().0.is_empty(), "{:?}", files.disk.disk().0.keys());
}
