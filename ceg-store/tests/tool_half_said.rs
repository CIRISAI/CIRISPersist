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
    for (log, kind, note) in [(LOG, 1, "statements-lost"), ("own-00000001", 2, "facts-lost")] {
        let mut disk = sound.clone();
        let index = disk.remove("index").unwrap();
        let b = disk.get_mut(log).unwrap();
        let at = (1024..b.len()).step_by(8).filter(|i| b[*i] == 0xCE && b[*i + 1] == kind).nth(1).unwrap();
        b[at + 9] ^= 1;
        let folder = Folder::of(&disk);
        open(&folder).close().unwrap();
        let mut disk = folder.files();
        assert_eq!(disk[log][at..at + 2], [0xCE, 8], "{log}: not written over");
        assert!(disk.remove(note).is_some() && !disk.contains_key("not-told"));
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
