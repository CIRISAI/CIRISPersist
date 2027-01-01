//! An erasure is the last commit, its end is damaged, an open says it once more, and that write stops half way. What the
//! tool says of a store whose index was behind and never heard of the erasure, and that no open leaves one like that.
//! And of what no open tells: a loss of which the index alone knows, and a damaged end of the last commit; and that nothing is cut off that the index has seen.
#![cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod store_common;
mod tool_common;
use ceg_store::{
    files::SystemFiles,
    index::RedbIndex,
    log::{self, Change},
    store::{Opening, Settings, Store, Text},
    types::Put,
};
use std::collections::BTreeMap;
use store_common::{id, ByBytes};
use tool_common::*;

const LOG: &str = "log-00000001";
const TOLD: &str = "DAMAGED index: number 2 has another word on whether it is erased than in the log\n";

type Real = Store<SystemFiles, RedbIndex<SystemFiles>, ByBytes>;
type Disk = BTreeMap<String, Vec<u8>>;

// the settings have one field more with the feature "mistakes"
#[allow(clippy::field_reassign_with_default)]
fn open_saying(folder: &Folder) -> (Real, Opening) {
    let mut settings = Settings::default();
    settings.log = log::Settings { statements: 1 << 20, facts: 1 << 20, salt: Some(7), begin_lost_anew: false };
    Store::open_folder(&folder.0, ByBytes(1), settings).unwrap()
}

fn open(folder: &Folder) -> Real {
    open_saying(folder).0
}

/// A store in which statement 2 was erased and whose index and notes have not heard of it, and where the erasure begins.
fn erased_and_not_noted() -> (Disk, usize) {
    let folder = Folder::new();
    let store = open(&folder);
    for i in 0..4 {
        let bytes = [&[0, 0, 0][..], &[b'a' + i as u8; 300]].concat();
        store.put(&[Put { statement: id(100 + i), row: id(i), first_held: 1, bytes: &bytes }]).unwrap();
    }
    store.flush().unwrap();
    let mut disk = folder.files();
    let at = disk[LOG].len();
    store.erase(&id(1)).unwrap();
    let log = folder.read(LOG);
    assert!(log.len() > at + 100);
    disk.insert(LOG.into(), log);
    (disk, at)
}

/// The log says the statement is erased by its text alone, for the record of it is gone, and the index has it as held.
/// `check` tells that, and nobody is given a text that is not there.
#[test]
fn an_index_that_never_heard_of_an_erasure() {
    let (mut disk, at) = erased_and_not_noted();
    disk.get_mut(LOG).unwrap().truncate(at);
    let folder = Folder::of(&disk);
    let check = folder.run("check", &[]);
    assert!(check.code == 1 && check.out.contains(TOLD) && check.out.ends_with("NOT SOUND: 1 faults\n"), "{check:?}");
    assert!(folder.run("show", &["2"]).out.contains("  state        erased"));
    let list = folder.run("list", &[]);
    let line = list.out.lines().find(|l| l.starts_with("       2 ")).unwrap();
    assert!(list.code == 0 && line.contains("  erased  "), "{list:?}");
    let lines = read_export(&folder.run("export", &[]).out).unwrap().lines;
    assert!(lines.len() == 4 && lines.iter().all(|l| (l.state == State::Erased) == (l.number == 2)), "{lines:?}");
}

#[test]
fn an_erasure_that_was_half_said_again() {
    let (whole, at) = erased_and_not_noted();
    let (mut stops, mut wrong) = (0, vec![]);
    // in the record of the erasure, and in the end of its commit
    for hurt in [at + 60, whole[LOG].len() - 10] {
        let mut disk = whole.clone();
        disk.get_mut(LOG).unwrap()[hurt] ^= 0x55;
        let folder = Folder::of(&disk);
        let store = open(&folder);
        let said = folder.read(LOG)[at..].to_vec();
        drop(store);
        assert!(said.len() > 100 && said != disk[LOG][at..]);
        for arrived in 0..=said.len() {
            let mut half = disk.clone();
            let log = half.get_mut(LOG).unwrap();
            log.resize(log.len().max(at + arrived), 0);
            log[at..at + arrived].copy_from_slice(&said[..arrived]);
            let folder = Folder::of(&half);
            open(&folder).close().unwrap();
            let check = Folder::of(&folder.files()).run("check", &[]);
            assert!(check.code == 0 || check.out.contains(TOLD), "something else is wrong: {check:?}");
            stops += 1;
            if check.code != 0 {
                wrong.push((hurt - at, arrived));
            }
        }
    }
    assert!(stops > 200, "{stops}");
    assert!(wrong.is_empty(), "{} of {stops}: {wrong:?}", wrong.len());
}

/// The store has written over a record that it cannot read, the index that names it was kept, and no note and no open says
/// anything of it any more. `check` tells the place all the same. The id it does not name: that only the index has.
#[test]
fn a_loss_of_which_only_the_index_knows() {
    let folder = Folder::new();
    let store = open(&folder);
    for i in 0..4 {
        let bytes = [&[0, 0, 0][..], &[b'a' + i as u8; 300]].concat();
        store.put(&[Put { statement: id(100 + i), row: id(i), first_held: 1, bytes: &bytes }]).unwrap();
        store.change(&[Change { space: 3, key: &[i as u8], value: Some(&[1; 50]) }]).unwrap();
    }
    store.close().unwrap();
    let sound = folder.files();
    let check = Folder::of(&sound).run("check", &[]);
    assert!(check.code == 0 && check.out.ends_with("what was checked is sound\n"), "{check:?}");
    let words = [["statements-lost", "statements-lost-2"], ["facts-lost", "facts-lost-2"]];
    for (log, kind, word) in [(LOG, 1, words[0]), ("own-00000001", 2, words[1])] {
        let mut disk = sound.clone();
        let index = disk.remove("index").unwrap();
        let b = disk.get_mut(log).unwrap();
        let at = (1024..b.len()).step_by(8).filter(|i| b[*i] == 0xCE && b[*i + 1] == kind).nth(1).unwrap();
        b[at + 9] ^= 1;
        let folder = Folder::of(&disk);
        open(&folder).close().unwrap();
        let mut disk = folder.files();
        assert_eq!(disk[log][at..at + 2], [0xCE, 8], "{log}: not written over");
        assert!(word.iter().all(|name| disk.remove(*name).is_some()) && !disk.contains_key("not-told"));
        disk.insert("index".into(), index);
        let folder = Folder::of(&disk);
        let check = folder.run("check", &[]);
        assert!(check.code == 1 && check.out.contains(&format!("DAMAGED {log} at {at}, ")), "{check:?}");
        assert!(check.out.ends_with("NOT SOUND: 1 faults\n"), "{check:?}");
        let list = folder.run("list", &[]);
        assert!(list.code == 0 && list.out.contains("1 places in which nothing can be read"), "{list:?}");
        // the store itself says nothing when it opens, and has the name when it is asked for all losses
        let (store, opening) = open_saying(&folder);
        assert!(opening.damage.is_empty() && !opening.statements_lost && !opening.facts_lost, "{opening:?}");
        let losses = store.losses().unwrap();
        assert_eq!((losses.statements.len(), losses.facts.len()), if kind == 1 { (1, 0) } else { (0, 1) });
    }
}

/// Any byte of the end of the last commit is damaged, and the index covers all of it: no open tells that. `check` names the place, and
/// everything there was is served still.
#[test]
fn a_damaged_end_that_no_open_tells() {
    let folder = Folder::new();
    let store = open(&folder);
    for i in 0..4 {
        let bytes = [&[0, 0, 0][..], &[b'a' + i as u8; 300]].concat();
        store.put(&[Put { statement: id(100 + i), row: id(i), first_held: 1, bytes: &bytes }]).unwrap();
        store.change(&[Change { space: 3, key: &[i as u8], value: Some(&[1; 50]) }]).unwrap();
    }
    store.close().unwrap();
    let sound = folder.files();
    let whole = read_export(&Folder::of(&sound).run("export", &[]).out).unwrap().lines;
    for log in [LOG, "own-00000001"] {
        let end = sound[log].len() - 56;
        assert_eq!(sound[log][end..end + 2], [0xCE, 7]);
        for at in end..end + 56 {
            let mut disk = sound.clone();
            disk.get_mut(log).unwrap()[at] ^= 4;
            let folder = Folder::of(&disk);
            let check = folder.run("check", &[]);
            assert!(check.out.contains(&format!("DAMAGED {log} at {end}, 56 bytes: ")), "{at}: {check:?}");
            assert!(check.code == 1 && check.out.ends_with("NOT SOUND: 1 faults\n"), "{at}: {check:?}");
            assert_eq!(read_export(&folder.run("export", &[]).out).unwrap().lines, whole, "{at}");
            let (store, opening) = open_saying(&folder);
            assert!(opening.damage.is_empty() && !opening.index_made_again, "{at}: an open tells it: {opening:?}");
            (0..4).for_each(|i| assert_eq!(store.fact(3, &[i]).unwrap().unwrap(), [1; 50]));
        }
    }
}

/// The index has seen four commits, and the end record of the fourth has a wrong bit. Whatever is left of a fifth behind it, and whatever the
/// words in `confirmed` say, nothing of the four is left out or cut off, and `check` names that end record and not the index. The store
/// opens the log by the same function.
#[test]
fn what_the_index_has_seen_is_not_cut_off() {
    let folder = Folder::new();
    let store = open(&folder);
    let commit = |i: u64| {
        let bytes = [&[0, 0, 0][..], &[b'a' + i as u8; 300]].concat();
        store.put(&[Put { statement: id(100 + i), row: id(i), first_held: 1, bytes: &bytes }]).unwrap();
        store.change(&[Change { space: 3, key: &[i as u8], value: Some(&[1; 50]) }]).unwrap();
    };
    (0..3).for_each(commit);
    store.note_the_end().unwrap();
    let behind = folder.read("confirmed");
    commit(3);
    store.flush().unwrap();
    store.note_the_end().unwrap();
    let four = folder.files();
    commit(4);
    let five = folder.files();
    assert_ne!(behind, four["confirmed"]);
    let mut cut = 0;
    for log in [LOG, "own-00000001"] {
        let (end, whole) = (four[log].len(), five[log].len());
        for (word, tail, at) in (0..32).map(|i| (i % 4, i / 4 % 4, [9, 30][i / 16])) {
            let mut disk = four.clone();
            let b = disk.get_mut(log).unwrap();
            b.extend(&five[log][end..[end, end + 60, whole - 56, whole][tail]]);
            b[end - 56 + at] ^= 4;
            match word {
                0 => _ = disk.insert("confirmed".into(), behind.clone()),
                1 => disk.get_mut("confirmed").unwrap().chunks_mut(512).for_each(|w| w[20] ^= 1),
                2 => _ = disk.remove("confirmed"),
                _ => {}
            }
            let folder = Folder::of(&disk);
            let (check, export) = (folder.run("check", &[]), folder.run("export", &[]));
            let why = format!("{log}, word {word}, tail {tail}, byte {at}: {check:?}");
            let held = |l: &&Line| matches!(l.state, State::Held(_)) && l.number <= 4;
            assert_eq!(read_export(&export.out).unwrap().lines.iter().filter(held).count(), 4, "{why}");
            let facts = folder.run("list", &["--facts", "3"]).out;
            assert!((0..4).all(|i| facts.contains(&format!("50 bytes  0{i}\n"))), "{why}: {facts}");
            assert!(check.code == 1 && check.out.contains(&format!("DAMAGED {log} at {}, ", end - 56)), "{why}");
            assert!(!check.out.contains("DAMAGED index"), "{why}");
            // the bytes of the fifth, and no other
            let cuts: Vec<_> = check.out.lines().filter(|l| l.contains(" bytes off ")).collect();
            assert!(cuts.iter().all(|l| l.contains(&format!(" bytes off {log} at {end}: "))), "{why}");
            cut += cuts.len();
            let (store, opening) = open_saying(&folder);
            assert!(!opening.index_made_again && (opening.cut > 0) == !cuts.is_empty(), "{why}: {opening:?}");
            for i in 0..4 {
                let text = store.statement(&id(100 + i)).unwrap().unwrap().text;
                assert!(matches!(text, Text::Whole(_)), "{why}: {i} {text:?}");
                assert_eq!(store.fact(3, &[i as u8]).unwrap().unwrap(), [1; 50], "{why}: {i}");
            }
        }
    }
    // half a commit and one without its end, where a word is there that can be read
    assert_eq!(cut, 16);
}

/// A store that was copied, and each copy went on by itself: the log of one with the index of the other. Its place in the log is inside
/// one of the records there, or between the last of them and the end of its commit, or by chance at the end of a commit, or behind the end of the log. `check` never takes it for a right one,
/// and all that the log has is exported.
#[test]
fn an_index_of_another_time() {
    for facts in [false, true] {
        let go_on = |store: &Real, n: u8, len: usize| {
            let bytes = [&[0, 0, 0][..], &vec![n; len]].concat();
            if facts {
                return store.change(&[Change { space: 3, key: &[n], value: Some(&bytes) }]).unwrap();
            }
            let put = Put { statement: id(100 + u64::from(n)), row: id(n.into()), first_held: 1, bytes: &bytes };
            store.put(&[put]).unwrap();
        };
        let folder = Folder::new();
        let store = open(&folder);
        (0..3).for_each(|n| go_on(&store, n, 100));
        store.close().unwrap();
        // a commit has 56 bytes at its end, so the second place is right before that
        for (len, others) in [(700, 20), (356, 300), (300, 300), (20, 700)] {
            let with = |numbers: &[u8], len: usize| {
                let folder = Folder::of(&folder.files());
                let store = open(&folder);
                numbers.iter().for_each(|n| go_on(&store, *n, len));
                store.close().unwrap();
                folder
            };
            let (ours, other) = (with(&[10, 11], len), with(&[20], others));
            let log = if facts { "own-00000001" } else { LOG };
            let place = other.read(log).len();
            if len == 356 {
                assert_eq!(ours.read(log)[place..place + 2], [0xCE, 7], "no end of a commit begins there");
            }
            let right = ours.run("export", &[]).out;
            assert_eq!(ours.run("check", &[]).code, 0);
            let mut disk = ours.files();
            disk.insert("index".into(), other.read("index"));
            let folder = Folder::of(&disk);
            let check = folder.run("check", &[]);
            let why = format!("facts {facts}, {len} and {others}: {check:?}");
            assert_eq!(check.code, 1, "{why}");
            assert_eq!(folder.run("export", &[]).out, right, "{why}");
            let has = |what: &str| check.out.contains(what);
            let opening = open_saying(&folder).1;
            match len {
                700 | 356 => {
                    assert!(has("index: it does not fit the log, so nothing was compared\n"), "{why}");
                    assert!(has("DAMAGED index: ") && opening.index_made_again, "{why}: {opening:?}");
                }
                // The place says nothing here, and a store takes this index for its own. What is in it says it
                300 => assert!(has("DAMAGED index: ") && has(", and the log does not say so\n"), "{why}"),
                _ => {
                    assert!(has("index: it covers more than is left of the log, so nothing was compared\n"), "{why}");
                    // the end that the log never had, once
                    assert!(opening.index_made_again && opening.damage.len() == 1, "{why}: {opening:?}");
                }
            }
        }
    }
}

/// The third of these by itself, the place at the end of a commit by chance: the store takes that index for its own, and says nothing. What it
/// then serves is never another's: its own text or value, "damaged", "erased", or nothing. `check` tells each such index that has something else
/// than the log, and once the index is made again from the log everything is there and right.
#[test]
fn what_is_served_with_an_index_of_another_time() {
    type Go = fn(&Real);
    fn text(n: u8) -> Vec<u8> {
        [&[0, 0, 0][..], &[n; 300]].concat()
    }
    fn put(s: &Real, n: u8) {
        let (statement, row) = (id(100 + u64::from(n)), id(n.into()));
        s.put(&[Put { statement, row, first_held: 1, bytes: &text(n) }]).unwrap();
    }
    fn fact(s: &Real, key: u8, value: Option<u8>) {
        let value = value.map(|v| [v; 50]);
        s.change(&[Change { space: 3, key: &[key], value: value.as_ref().map(|v| &v[..]) }]).unwrap();
    }
    const NAMES: [u8; 5] = [0, 1, 2, 10, 20];
    // for each number its statement, its row, its fact. Nothing is ever another's
    let look = |s: &Real| {
        let read = |n: u8, t: Text| match t {
            Text::Whole(b) => {
                assert_eq!(b, text(n), "the text of another under {n}");
                "whole".to_owned()
            }
            other => format!("{other:?}"),
        };
        let one = |n: u8| {
            let statement = s.statement(&id(100 + u64::from(n))).unwrap().map(|v| read(n, v.text));
            let row: Vec<_> = s.row(&id(n.into())).unwrap().into_iter().map(|v| read(n, v.text)).collect();
            let fact = s.fact(3, &[n]).map(|v| v.map(|v| v[0])).map_err(|_| "damaged");
            format!("{n}: {statement:?} {row:?} {fact:?}")
        };
        for held in s.feed(0, 99).unwrap() {
            let n = (0..=20).find(|n| id((*n).into()) == held.row).unwrap();
            read(n, s.read(&held).unwrap().text);
        }
        NAMES.map(one)
    };
    let mut others = 0;
    let cases: [(Go, Go); 7] = [
        (|s| put(s, 10), |s| put(s, 20)),
        (|s| _ = s.erase(&id(1)).unwrap(), |s| _ = s.erase(&id(2)).unwrap()),
        // the value by the one, that of the other must not come
        (|s| fact(s, 10, Some(10)), |s| fact(s, 20, Some(20))),
        (|s| fact(s, 10, Some(10)), |s| fact(s, 10, Some(20))),
        (|s| fact(s, 1, Some(10)), |s| fact(s, 1, Some(20))),
        (|s| fact(s, 1, Some(10)), |s| fact(s, 2, Some(20))),
        (|s| fact(s, 1, None), |s| fact(s, 2, None)),
    ];
    for (i, (ours, theirs)) in cases.into_iter().enumerate() {
        let folder = Folder::new();
        let store = open(&folder);
        (0..3).for_each(|n| put(&store, n));
        (0..3).for_each(|n| fact(&store, n, Some(n)));
        store.close().unwrap();
        let with = |go: Go| {
            let folder = Folder::of(&folder.files());
            let store = open(&folder);
            go(&store);
            store.close().unwrap();
            folder
        };
        let (ours, theirs) = (with(ours), with(theirs));
        let right = look(&open(&ours));
        let mut disk = ours.files();
        disk.insert("index".into(), theirs.read("index"));
        let folder = Folder::of(&disk);
        let check = folder.run("check", &[]);
        let (store, opening) = open_saying(&folder);
        // this is the limit: if it is ever told, say so here and in PROOF.md
        assert!(!opening.index_made_again && opening.damage.is_empty(), "{i}: {opening:?}");
        let now = look(&store);
        store.close().unwrap();
        assert_eq!(check.code, i32::from(now != right), "{i}: {now:?} {right:?} {check:?}");
        assert!(now == right || check.out.contains("DAMAGED index: "), "{i}: {check:?}");
        others += usize::from(now != right);
        // The limit, as it is: "Until that index is deleted, what only this log has reads as if it were not there, and an erasure of it erases
        // nothing and says so only by its count 0"
        let copy = Folder::of(&disk);
        let store = open(&copy);
        let is_in_the_file = |n: u8| copy.read(LOG).windows(300).any(|w| *w == [n; 300]);
        match i {
            0 => {
                assert_eq!(store.erase(&id(10)).unwrap(), 0);
                assert!(is_in_the_file(10), "the text of what only this log has is erased: the limit is gone");
                // the row that only the other has: no place of this log is written over for it, not even once it is put here
                for _ in 0..2 {
                    let said = store.erase(&id(20)).unwrap_err().to_string();
                    assert!(said.contains("an erasure of a place where the row is not"), "{said}");
                    put(&store, 20);
                    assert!(is_in_the_file(10) && is_in_the_file(20));
                }
            }
            1 => {
                assert_eq!(store.erase(&id(2)).unwrap(), 0);
                assert!(is_in_the_file(2), "the text of what reads erased is gone: the limit is gone");
                assert!(!is_in_the_file(1));
            }
            _ => {}
        }
        // and a row that both have is erased
        assert_eq!(store.erase(&id(0)).unwrap(), 1);
        let text = store.statement(&id(100)).unwrap().unwrap().text;
        assert!(text == Text::Erased && !store.is_stopped(), "{text:?}");
        store.close().unwrap();
        std::fs::remove_file(folder.0.join("index")).unwrap();
        assert_eq!(look(&open(&folder)), right, "{i}");
    }
    assert_eq!(others, 5);
}

/// The last commit has lost its end, `confirmed` is behind, and only the index knows how far the log went. Nothing is cut off: what is left of
/// that commit is told as a place that cannot be read, and what is missing behind it as the lost end, each once, before an open and after it.
#[test]
fn a_lost_end_that_only_the_index_knows() {
    let folder = Folder::new();
    let store = open(&folder);
    let commit = |i: u64| {
        let bytes = [&[0, 0, 0][..], &[b'a' + i as u8; 300]].concat();
        store.put(&[Put { statement: id(100 + i), row: id(i), first_held: 1, bytes: &bytes }]).unwrap();
        store.change(&[Change { space: 3, key: &[i as u8], value: Some(&[1; 50]) }]).unwrap();
    };
    (0..3).for_each(commit);
    store.note_the_end().unwrap();
    let three = folder.files();
    commit(3);
    store.flush().unwrap();
    let four = folder.files();
    for log in [LOG, "own-00000001"] {
        let (start, end) = (three[log].len(), four[log].len());
        // so much is left, and from where on no record can be read
        for (left, hole) in [(start, None), (start + 60, Some(start)), (end - 56, None), (end - 20, Some(end - 56))] {
            let mut disk = four.clone();
            disk.insert("confirmed".into(), three["confirmed"].clone());
            disk.get_mut(log).unwrap().truncate(left);
            let folder = Folder::of(&disk);
            let hole = hole.map(|at| format!("DAMAGED {log} at {at}, {} bytes: no record", left - at));
            let lost = format!("DAMAGED {log} at {left}, {} bytes: bytes that are missing", end - left);
            let right: Vec<_> = hole.into_iter().chain([lost]).collect();
            for time in ["before", "after"] {
                let check = Folder::of(&folder.files()).run("check", &[]);
                let told: Vec<_> = check.out.lines().filter(|l| l.starts_with("DAMAGED ")).collect();
                let is_right = told.len() == right.len() && told.iter().zip(&right).all(|(t, r)| t.starts_with(r));
                assert!(check.code == 1 && is_right, "{log}, {left} left, {time}: {right:?} {check:?}");
                assert!(!check.out.contains(" bytes off "), "{log}, {left} left, {time}: {check:?}");
                let (store, opening) = open_saying(&folder);
                let is_facts = log != LOG;
                assert_eq!((opening.statements_lost, opening.facts_lost), (!is_facts, is_facts), "{opening:?}");
                assert_eq!((opening.cut, opening.damage.len()), (0, if time == "before" { right.len() } else { 0 }));
                store.close().unwrap();
            }
        }
    }
}
