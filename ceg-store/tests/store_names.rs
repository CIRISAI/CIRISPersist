//! An index that is made again takes along the names of the facts that the log has lost, as far as it can still be read:
//! each reads "damaged" by its key, in every list, and is not just gone.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::Files,
    log::Change,
    sim::{Disk, SimFiles},
    store::{Opening, Settings},
    types::Put,
    Error,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

type Truth = BTreeMap<Vec<u8>, Vec<u8>>;

fn change<'a>(key: &'a [u8], value: Option<&'a [u8]>) -> Change<'a> {
    Change { space: 1, key, value }
}

/// Fourteen facts in several segments, some deleted, and a piece. Closed, so that the index has all of it.
fn filled() -> (Disk, Truth) {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: &[0; 9] }]).unwrap();
    s.put_piece(&id(7), 5, &mut &b"piece"[..]).unwrap();
    let (mut truth, mut rng) = (Truth::new(), seeded(5));
    for n in 0..56u8 {
        let (key, value) = (vec![n % 14; 5], text(&mut rng, 180));
        s.change(&[change(&key, Some(&value))]).unwrap();
        truth.insert(key, value);
    }
    for n in [2u8, 9] {
        s.change(&[change(&[n; 5], None)]).unwrap();
        truth.remove(&[n; 5][..]);
    }
    // more commits than an index that is made again takes before it is flushed for the first time
    for n in 0..140u8 {
        s.change(&[Change { space: 2, key: &[n], value: Some(b"v") }]).unwrap();
    }
    s.change(&[change(b"last", Some(b"v"))]).unwrap();
    truth.insert(b"last".to_vec(), b"v".to_vec());
    s.close().unwrap();
    (files.disk(), truth)
}

fn segments(disk: &Disk) -> Vec<String> {
    disk.0.keys().filter(|n| n.starts_with("own-0")).cloned().collect()
}

/// The keys whose newest value is in this file.
fn keys_in(disk: &Disk, file: &str, truth: &Truth) -> Vec<Vec<u8>> {
    let is_in = |v: &[u8]| disk.0[file].windows(v.len()).any(|w| w == v);
    truth.iter().filter(|(_, v)| v.len() > 9 && is_in(v)).map(|(k, _)| k.clone()).collect()
}

/// Every fact is right, or is one of `lost` and reads "damaged" (`Ok`), or is not there (`Err`): these are given back.
fn look(s: &Sim, truth: &Truth, lost: &[Vec<u8>], what: &str) -> Vec<Vec<u8>> {
    let listed = s.facts(1, &[], 99).unwrap();
    let mut not_there = vec![];
    for (key, value) in truth {
        match s.fact(1, key) {
            Ok(Some(v)) if v == *value => assert!(listed.contains(key), "{what}: {key:?} is in no list"),
            Err(Error::Damaged { .. }) if lost.contains(key) && listed.contains(key) => {}
            Ok(None) if lost.contains(key) && !listed.contains(key) => not_there.push(key.clone()),
            other => panic!("{what}: {key:?} of {} lost: {:?}", lost.len(), other.map(|v| v.map(|v| v.len()))),
        }
    }
    assert!(listed.iter().all(|k| truth.contains_key(k)), "{what}: a name that is none: {listed:?}");
    let mut damaged = listed;
    damaged.retain(|k| s.fact(1, k).is_err());
    let mut named: Vec<_> = s.losses().unwrap().facts.into_iter().filter(|f| f.0 == 1).map(|f| f.1).collect();
    named.sort();
    assert_eq!(damaged, named, "{what}: what the door for losses names");
    not_there
}

fn anew() -> Settings {
    let mut s = settings();
    s.log.begin_lost_anew = true;
    s
}

#[derive(Clone, Debug)]
enum Hole {
    /// A segment is gone, or all of its records are zeros.
    Gone(usize),
    Zeros(usize),
}

fn with_hole(whole: &Disk, truth: &Truth, hole: &Hole) -> (Disk, Vec<Vec<u8>>) {
    let own = segments(whole);
    let mut disk = whole.clone();
    let (Hole::Gone(n) | Hole::Zeros(n)) = hole;
    match hole {
        Hole::Gone(_) => _ = disk.0.remove(&own[*n]),
        Hole::Zeros(_) => Arc::make_mut(disk.0.get_mut(&own[*n]).unwrap())[1024..].fill(0),
    }
    (disk, keys_in(whole, &own[*n], truth))
}

/// The rule is new, so the index is made again. What was lost is lost by name, at every open, whatever the next rule is;
/// the store does not say that nobody knows; a new value makes it good, and a deletion takes the name away.
#[test]
fn a_new_rule_takes_the_names_along() {
    let (whole, truth) = filled();
    let last = segments(&whole).len() - 1;
    assert!(last > 2);
    let mut all = 0;
    for hole in (0..last).flat_map(|n| [Hole::Gone(n), Hole::Zeros(n)]) {
        let (disk, lost) = with_hole(&whole, &truth, &hole);
        let files = SimFiles::from_disk(disk, false);
        for rule in [2, 2, 1, 2] {
            let (s, opening) = open_as(&files, rule, settings()).unwrap();
            let what = format!("{hole:?}, rule {rule}");
            assert!(!opening.facts_lost, "{what}: {opening:?}");
            assert_eq!(look(&s, &truth, &lost, &what).len(), 0, "{what}");
            assert!(s.has_piece(&id(7)).unwrap());
            assert!(s.check().unwrap().found_nothing(), "{what}: {:?}", s.check().unwrap().answer.differences);
        }
        all += lost.len();
        let (s, _) = open_as(&files, 2, settings()).unwrap();
        let mut now = truth.clone();
        for (n, key) in lost.iter().enumerate() {
            let value = (n % 2 == 0).then_some(&b"anew"[..]);
            s.change(&[change(key, value)]).unwrap();
            match value {
                Some(v) => _ = now.insert(key.clone(), v.to_vec()),
                None => _ = now.remove(key),
            }
        }
        look(&s, &now, &[], "written anew");
        s.close().unwrap();
        // the names do not come back
        let (s, opening) = open_as(&files, 1, settings()).unwrap();
        assert!(!opening.facts_lost);
        look(&s, &now, &[], "written anew, and the index made again");
    }
    assert!(all > 5, "{all}");
}

/// The last segment is gone or shorter, or all of them are and the facts are begun anew. The index does not fit any more, but
/// it can be read: its names stay. There may have been more behind what it has seen, and the store says that.
#[test]
fn an_index_that_does_not_fit_gives_its_names() {
    let (whole, truth) = filled();
    let own = segments(&whole);
    let last = own.last().unwrap();
    for how in ["the last one gone", "the last one shorter", "all gone"] {
        let mut disk = whole.clone();
        let mut lost: Vec<_> = keys_in(&whole, last, &truth);
        lost.push(b"last".to_vec());
        match how {
            "the last one gone" => _ = disk.0.remove(last),
            "the last one shorter" => Arc::make_mut(disk.0.get_mut(last).unwrap()).truncate(1024),
            _ => {
                own.iter().for_each(|n| _ = disk.0.remove(n));
                lost = truth.keys().cloned().collect();
            }
        }
        let files = SimFiles::from_disk(disk, false);
        for n in 0..3 {
            let (s, opening) = open_as(&files, 1, anew()).unwrap();
            // the log has noted where its end was, and the index has all up to there: these are all the names
            let of_one = |n: usize| (&opening.damage[n].file, opening.damage[n].at, opening.damage[n].kind);
            let twice = (1..opening.damage.len()).find(|n| (0..*n).any(|o| of_one(o) == of_one(*n)));
            assert_eq!(twice, None, "{how}: told twice: {opening:?}");
            assert_eq!(opening.facts_lost, how != "the last one shorter", "{how}: {opening:?}");
            assert_eq!(look(&s, &truth, &lost, how).len(), 0, "{how}, open {n}");
            // the piece's record as well: it is held, and damaged or right
            assert!(s.has_piece(&id(7)).unwrap(), "{how}");
            assert!(s.check().unwrap().found_nothing(), "{how}: {:?}", s.check().unwrap().answer.differences);
        }
        // the log grows over the places that the names had
        let (mut s, _) = open_as(&files, 1, anew()).unwrap();
        for n in 0..30u8 {
            s.change(&[change(&[200 + n % 3], Some(&[n; 200]))]).unwrap();
        }
        let mut now = truth.clone();
        (27..30u8).for_each(|n| _ = now.insert(vec![200 + n % 3], vec![n; 200]));
        assert_eq!(look(&s, &now, &lost, how).len(), 0, "{how}, and the log goes on");
        // whatever lies in those places now, a name can be written anew and deleted, and so can the piece
        for (n, key) in lost.iter().enumerate() {
            let value = (n % 2 == 0).then_some(&b"anew"[..]);
            s.change(&[change(key, value)]).unwrap_or_else(|e| panic!("{how}: {key:?}: {e}"));
            match value {
                Some(v) => _ = now.insert(key.clone(), v.to_vec()),
                None => _ = now.remove(key),
            }
        }
        assert!(s.remove_piece(&id(7)).unwrap() && !s.has_piece(&id(7)).unwrap(), "{how}");
        assert!(s.put_piece(&id(7), 3, &mut &b"new"[..]).unwrap());
        for rule in [1, 2] {
            look(&s, &now, &[], how);
            assert_eq!(s.read_piece(&id(7), 0, 9).unwrap().unwrap(), b"new");
            drop(s);
            s = open_as(&files, rule, anew()).unwrap().0;
        }
    }
}

/// An index that is older than the log. What was changed after it is no loss: neither a value that was replaced nor a key that
/// was deleted since.
#[test]
fn what_was_changed_since_is_not_named() {
    let (whole, mut truth) = filled();
    let files = SimFiles::from_disk(whole.clone(), false);
    let mut seldom = settings();
    seldom.flush_every = u32::MAX;
    let (s, _) = open_as(&files, 1, seldom).unwrap();
    for n in [1u8, 4, 5] {
        s.change(&[change(&[n; 5], None)]).unwrap();
        truth.remove(&[n; 5][..]);
    }
    s.change(&[change(&[6; 5], Some(&[1; 40]))]).unwrap();
    truth.insert(vec![6; 5], vec![1; 40]);
    let mut disk = files.disk();
    std::mem::forget(s);
    disk.0.insert("index".into(), whole.0["index"].clone());
    let own = segments(&whole);
    let (hole, lost) = own[..own.len() - 1]
        .iter()
        .map(|n| (n, keys_in(&whole, n, &truth)))
        .find(|(n, lost)| !lost.is_empty() && disk.0.contains_key(*n))
        .unwrap();
    disk.0.remove(hole);
    let files = SimFiles::from_disk(disk, false);
    let (s, opening) = open_as(&files, 2, settings()).unwrap();
    assert!(opening.index_made_again && !opening.facts_lost, "{opening:?}");
    assert_eq!(look(&s, &truth, &lost, "an older index").len(), 0);
}

/// What the index has not seen it cannot name: then the store says that facts are lost.
#[test]
fn what_no_index_has_seen_is_lost_without_a_name() {
    let (whole, truth) = filled();
    let files = SimFiles::from_disk(whole.clone(), false);
    let mut seldom = settings();
    seldom.flush_every = u32::MAX;
    let (s, _) = open_as(&files, 1, seldom).unwrap();
    for n in 0..40u8 {
        s.change(&[change(&[100 + n], Some(&[n; 200]))]).unwrap();
    }
    let mut disk = files.disk();
    std::mem::forget(s);
    disk.0.insert("index".into(), whole.0["index"].clone());
    let new: Vec<_> = segments(&disk).into_iter().filter(|n| !whole.0.contains_key(n)).collect();
    assert!(new.len() > 1);
    disk.0.remove(&new[0]);
    for rule in [1, 2] {
        let (s, opening): (Sim, Opening) =
            open_as(&SimFiles::from_disk(disk.clone(), false), rule, settings()).unwrap();
        assert!(opening.facts_lost, "rule {rule}: {opening:?}");
        assert!(truth.iter().all(|(k, v)| s.fact(1, k).unwrap().as_ref() == Some(v)));
    }
}

/// The power goes at every operation of an open that takes names along, and the next open is of the old rule or of the
/// new one. Each lost fact reads "damaged", or the store says that facts are lost: never neither.
#[test]
fn no_name_is_lost_without_a_word_when_the_power_goes() {
    let mut cuts = Cuts::default();
    let (whole, truth) = filled();
    let own = segments(&whole);
    let (gone, lost) = (0..own.len() - 1)
        .map(|n| with_hole(&whole, &truth, &Hole::Gone(n)))
        .find(|(_, lost)| !lost.is_empty())
        .unwrap();
    let mut all_gone = whole.clone();
    own.iter().for_each(|n| _ = all_gone.0.remove(n));
    let all = || truth.keys().cloned().collect::<Vec<_>>();
    // where a deleted file is gone at once, and where it may be back
    let cases = [
        (gone.clone(), lost.clone(), 2, settings(), true),
        (all_gone.clone(), all(), 1, anew(), true),
        (gone, lost, 2, settings(), false),
        (all_gone, all(), 1, anew(), false),
    ];
    for (disk, lost, rule, first, at_once) in cases {
        let files = SimFiles::from_disk(disk, true);
        let files = if at_once { files.deletes_are_safe() } else { files };
        let (s, _) = open_as(&files, rule, first).unwrap();
        assert_eq!(look(&s, &truth, &lost, "uncut").len(), 0);
        std::mem::forget(s);
        let (record, mut rng, mut named, mut said) = (files.record(), seeded(3), 0, 0);
        let mut only_there = 0;
        for after in 0..=record.len() {
            // Only a cut that loses the index and keeps the note meets what is asked here, and that is a matter of chance at a few operations: where one of
            // eight does, forty more are tried.
            let (mut variant, mut last, before) = (0, 8, only_there);
            while variant < last {
                for next in [1, 2] {
                    let files = SimFiles::from_disk(cuts.disk(&record, after, variant, &mut rng), false);
                    // the old index is gone and the new one has them not yet
                    let note = files.disk().0.get("not-told").is_some_and(|b| b.len() > 100);
                    only_there += usize::from(note && !files.disk().0.contains_key("index"));
                    for time in 0..2 {
                        let what = format!("rule {rule}, cut after {after}, {variant}, then rule {next}, open {time}");
                        let (s, opening) = open_as(&files, next, anew()).unwrap_or_else(|e| panic!("{what}: {e}"));
                        let not_there = look(&s, &truth, &lost, &what);
                        assert!(not_there.is_empty() || opening.facts_lost, "{what}: {} gone", not_there.len());
                        named += usize::from(not_there.is_empty());
                        said += usize::from(!not_there.is_empty());
                    }
                    let (s, _) = open_as(&files, next, settings()).unwrap();
                    s.close().unwrap();
                    assert!(files.open("not-told", false).unwrap().is_none());
                }
                variant += 1;
                last = if only_there > before { 48 } else { 8 };
            }
        }
        println!("{} operations: {named} opens with all names, {said} without some that say so", record.len());
        println!("{only_there} times nothing had them but the note");
        // with SHIFT 0 to 7 it is 184 at the least where a deleted file is gone at once, and 58 where it may be back
        assert!(named > 100 && only_there > 30 && said == 0, "{named} {said} {only_there}");
    }
}

/// A piece was being written when the store went, and the record that says so is lost. Its name is taken along too, so its
/// file is removed as ever.
#[test]
fn the_file_of_an_unfinished_piece_goes_as_ever() {
    let (whole, truth) = filled();
    let files = SimFiles::from_disk(whole, true);
    let (s, _) = open(&files).unwrap();
    let mut w = s.begin_piece(&id(8), 3000).unwrap();
    w.write(&[8; 1000]).unwrap();
    let with_it = segments(&files.disk()).pop().unwrap();
    for n in 0..40u8 {
        s.change(&[change(b"last", Some(&[n; 90]))]).unwrap();
    }
    s.flush().unwrap();
    let mut disk = files.disk();
    std::mem::forget((s, w));
    let is_there = |d: &Disk| d.0.values().any(|b| b.windows(500).any(|w| w == [8; 500]));
    assert!(is_there(&disk) && segments(&disk).pop().unwrap() != with_it);
    disk.0.remove(&with_it);
    let lost: Vec<_> = truth.keys().cloned().collect();
    let files = SimFiles::from_disk(disk, false);
    let (s, opening) = open_as(&files, 2, settings()).unwrap();
    assert!(opening.loose == 1 && !opening.facts_lost && !is_there(&files.disk()), "{opening:?}");
    assert!(s.fact(1, b"last").unwrap().is_some());
    drop(s);
    let (s, opening) = open_as(&files, 2, settings()).unwrap();
    assert_eq!(opening.loose, 0);
    assert!(!s.has_piece(&id(8)).unwrap() && lost.iter().all(|k| s.facts(1, k, 1).unwrap() == [k.clone()]));
}

/// More names than the note has room for. Killed while the index is made again, the next open does not have all of them, and says
/// that facts are lost; the open itself tells all.
#[test]
fn too_many_names_are_lost_with_a_word() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let keys: Vec<Vec<u8>> = (0..600u16).map(|n| [&n.to_be_bytes()[..], &[7; 100]].concat()).collect();
    for part in keys.chunks(50) {
        let all: Vec<_> = part.iter().map(|k| change(k, Some(b"value"))).collect();
        s.change(&all).unwrap();
    }
    s.close().unwrap();
    let mut disk = files.disk();
    for name in segments(&disk) {
        disk.0.remove(&name);
    }
    let files = SimFiles::from_disk(disk, true);
    let (s, _) = open_as(&files, 2, anew()).unwrap();
    let named = |s: &Sim| keys.iter().filter(|k| matches!(s.fact(1, k), Err(Error::Damaged { .. }))).count();
    assert_eq!(named(&s), keys.len());
    let record = files.record();
    std::mem::forget(s);
    let mut fewer = 0;
    for at in 0..=record.len() {
        let (s, opening) = open_as(&record.killed(at), 2, anew()).unwrap();
        let there = named(&s);
        assert!(there == keys.len() || opening.facts_lost, "killed at {at}: {there} names");
        fewer += u32::from(there < keys.len());
    }
    println!("{} operations, {fewer} times not all names were there", record.len());
    assert!(fewer > 10, "{fewer}");
}
