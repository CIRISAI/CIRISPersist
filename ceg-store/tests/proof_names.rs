//! Facts that the log has lost and an index still names. The names are taken along when the index is made again
//! (`store/found.rs`, the file `not-told`): here the power goes in that, and again in the open after it. And what
//! `Store::check` says of an index that names something wrong in a store that has lost facts.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    index::{Commit, Fact as Line, Index, MemoryIndex},
    log::{Change, Log},
    sim::{Disk, SimFiles},
    store::Store,
    types::At,
    Error,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

type Facts = BTreeMap<Vec<u8>, Vec<u8>>;

/// Facts in several segments, some replaced, one deleted; closed. `small`: so many commits more of small facts.
fn filled(seed: u64, small: u8) -> (Disk, Facts) {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let (mut truth, mut rng) = (Facts::new(), seeded(seed));
    for n in 0..18u8 {
        let (key, value) = (vec![b'k', n % 13], text(&mut rng, 700));
        s.change(&[Change { space: 1, key: &key, value: Some(&value) }]).unwrap();
        truth.insert(key, value);
    }
    s.change(&[Change { space: 1, key: &DELETED, value: None }]).unwrap();
    truth.remove(&DELETED[..]);
    for n in 0..small {
        s.change(&[Change { space: 2, key: &[n], value: Some(b"v") }]).unwrap();
    }
    s.change(&[Change { space: 1, key: b"last", value: Some(b"one") }]).unwrap();
    truth.insert(b"last".to_vec(), b"one".to_vec());
    s.close().unwrap();
    (files.disk(), truth)
}

/// The fact that is deleted in [`filled`].
const DELETED: [u8; 2] = [b'k', 9];

/// The file with the last record of the fact that was deleted: the one that says so.
fn says_deleted(whole: &Disk) -> &String {
    let has_it = |f: &(&String, &Arc<Vec<u8>>)| {
        f.0.starts_with("own-0") && raw_records(f.0, f.1).iter().any(|r| r.fields.windows(2).any(|w| w == DELETED))
    };
    whole.0.iter().rfind(has_it).unwrap().0
}

/// How many facts are not there. A sound one is always right; a lost one reads "damaged" or is not there. `nobody_knows`: the record of the
/// deletion is lost, and so is the note. Then what was deleted may read "damaged", for an older record of it is there. Its value never comes back.
fn look_where(s: &Sim, truth: &Facts, lost: &dyn Fn(&[u8]) -> bool, nobody_knows: bool, place: &str) -> usize {
    let mut missing = 0;
    for (key, value) in truth {
        match s.fact(1, key) {
            Ok(Some(v)) if v == *value => {}
            Err(Error::Damaged { .. }) if lost(key) => {}
            Ok(None) if lost(key) => missing += 1,
            other => panic!("{place}: {key:?}, lost {}: {:?}", lost(key), other.map(|v| v.map(|v| v.len()))),
        }
    }
    match s.fact(1, &DELETED) {
        Ok(None) => {}
        Err(Error::Damaged { .. }) if nobody_knows => {}
        other => panic!("{place}: what was deleted is back: {other:?}"),
    }
    missing
}

fn look(s: &Sim, truth: &Facts, lost: &dyn Fn(&[u8]) -> bool, place: &str) -> usize {
    look_where(s, truth, lost, false, place)
}

#[test]
fn a_cut_after_a_cut_while_names_are_moving_hides_no_loss() {
    let full = std::env::var("FULL").is_ok();
    let (mut rng, mut disks, mut moving) = (seeded(1), 0, 0);
    for seed in 0..if full { 6 } else { 1 } {
        // more commits than an index that is made takes before its first flush: then a cut can leave one that covers a part
        // of the log and has no names yet, and only the note has them
        let (whole, truth) = filled(seed, 140);
        let own: Vec<&String> = whole.0.keys().filter(|n| n.starts_with("own-0")).collect();
        assert!(own.len() > 4, "{own:?}");
        // one segment gone, zeros, or with a wrong bit in the head of one record; and two of them gone
        let mut cases = vec![];
        for n in 0..own.len() - 1 {
            cases.push((n, 1, "gone"));
            cases.push((n, 1, "zeros"));
            cases.push((n, 1, "a bit"));
            cases.push((n, 1, "given up"));
        }
        cases.push((1, 2, "gone"));
        for (n, many, how) in cases.into_iter().step_by(if full { 1 } else { 5 }).chain([(0, own.len(), "gone")]) {
            // the whole log is begun anew: then only the index, and the note while it is made again, know of the facts
            let mut set = settings();
            set.log.begin_lost_anew = many == own.len();
            let mut disk = whole.clone();
            let hurt = &own[n..n + many];
            for name in hurt {
                match how {
                    "gone" | "given up" => _ = disk.0.remove(*name),
                    "zeros" => Arc::make_mut(disk.0.get_mut(*name).unwrap())[1024..].fill(0),
                    _ => Arc::make_mut(disk.0.get_mut(*name).unwrap())[1024 + 9] ^= 1,
                }
            }
            let was_in = |v: &[u8]| hurt.iter().any(|n| whole.0[*n].windows(v.len()).any(|w| w == v));
            let lost = |key: &[u8]| was_in(&truth[key]);
            if how == "given up" {
                // the log has no trace of it any more, and only the index and a file of the store say that it was
                let files = SimFiles::from_disk(disk, false);
                let (s, _) = open(&files).unwrap();
                while files.disk().0.keys().find(|n| n.starts_with("own-0")).unwrap() <= hurt[0] {
                    if !s.tidy_facts(true).unwrap() {
                        s.flush().unwrap();
                    }
                }
                s.close().unwrap();
                disk = files.disk();
            }
            // a new rule, so the index is made again
            let files = SimFiles::from_disk(disk, true);
            let (s, _) = open_as(&files, 2, set).unwrap();
            assert_eq!(look(&s, &truth, &lost, "uncut"), 0, "the names are taken along");
            drop(s);
            let record = files.record();
            for after in (0..=record.len()).step_by(if full { 1 } else { 2 }) {
                for variant in 0..if full { 4 } else { 3 } {
                    let cut = record.disk(after, variant, &mut rng);
                    // the names were on their way, if they are gone without the note of the open that was cut
                    let mut without = cut.clone();
                    if without.0.remove("not-told").is_some_and(|f| !f.is_empty()) {
                        let (s, _) = open_as(&SimFiles::from_disk(without, false), 2, set).unwrap();
                        let nobody_knows = hurt.contains(&says_deleted(&whole));
                        moving += u64::from(look_where(&s, &truth, &lost, nobody_knows, "without the note") > 0);
                    }
                    for rule in [1, 2, 3] {
                        // the next open is cut too
                        let files = SimFiles::from_disk(cut.clone(), true);
                        drop(open_as(&files, rule, set).unwrap_or_else(|e| panic!("after {after}: {e}")));
                        let second = files.record();
                        for _ in 0..if full { 4 } else { 1 } {
                            let then = rng.below(second.len() as u64 + 1) as usize;
                            let kind = rng.below(4);
                            let mut disk = second.disk(then, kind, &mut rng);
                            for last in [rule, 1] {
                                let files = SimFiles::from_disk(disk.clone(), false);
                                let place = format!(
                                    "seed {seed}, {how} {hurt:?}, cut after {after} ({variant}), rule {rule}, cut after {then} ({kind}), rule {last}"
                                );
                                let (s, opening) =
                                    open_as(&files, last, set).unwrap_or_else(|e| panic!("{place}: {e}"));
                                let missing = look(&s, &truth, &lost, &place);
                                assert!(
                                    missing == 0,
                                    "{place}: {missing} without a name, facts_lost {}",
                                    opening.facts_lost
                                );
                                disks += 1;
                                drop(s);
                                disk = files.disk();
                            }
                        }
                    }
                }
            }
        }
    }
    println!("{disks} opens after two cuts; {moving} first cuts while the names were on their way; all have all names");
    assert!(moving > 20 && disks > 500);
}

/// A store that has lost facts and says so. Its index names one thing too many, which is no lost fact: a key that the log
/// says was deleted, or a key that never was, at a place where the log has a sound record of another. The check has to
/// tell that from the lost facts, for it is the index that is wrong.
#[test]
fn check_tells_a_wrong_index_from_a_lost_fact() {
    let (mut disk, truth) = filled(0, 0);
    let own: Vec<String> = disk.0.keys().filter(|n| n.starts_with("own-0")).cloned().collect();
    let gap = disk.0.remove(&own[1]).unwrap();
    let lost: Vec<_> = truth.iter().filter(|f| gap.windows(f.1.len()).any(|w| w == f.1)).map(|f| f.0.clone()).collect();
    assert!(!lost.is_empty());
    // the segment that is gone is given up, so that the store has said what the check looks for
    let files = SimFiles::from_disk(disk, false);
    let (s, _) = open(&files).unwrap();
    for _ in 0..20 {
        if files.disk().0.keys().find(|n| n.starts_with("own-0")).unwrap() > &own[1] {
            break;
        }
        if !s.tidy_facts(true).unwrap() {
            s.flush().unwrap();
        }
    }
    let right = s.check().unwrap();
    assert!(right.found_nothing() && right.given_up == lost.len(), "{right:?}");
    s.close().unwrap();
    let disk = files.disk();
    assert!(disk.0.contains_key("facts-indexed"));

    // a sound record of a fact, and the place inside it
    let name = disk.0.keys().rfind(|n| n.starts_with("own-0")).unwrap();
    let segment = name[4..].parse().unwrap();
    let sound = raw_records(name, &disk.0[name]).into_iter().find(|r| r.kind == 2 && r.body.is_some()).unwrap();
    let there = At { segment, offset: sound.from as u32, len: (sound.to - sound.from) as u32 };
    let inside = At { offset: there.offset + 8, len: 64, ..there };
    let mut wrong = vec![];
    for (what, planted) in [
        ("nothing", None),
        ("a key that was deleted, at the place of another record", Some((vec![b'k', 9], there))),
        ("a key that never was, at the place of another record", Some((b"never".to_vec(), there))),
        ("a key that never was, inside another record", Some((b"never".to_vec(), inside))),
    ] {
        let files = Arc::new(SimFiles::from_disk(disk.clone(), false));
        // the index of this log, the names of the lost facts, and one line more
        let mut index = MemoryIndex::new();
        index.reset(1).unwrap();
        let (log, _) = Log::open(files.clone(), settings().log, Default::default()).unwrap();
        index.tie(log.salts().0).unwrap();
        log.walk(Default::default(), &ByBytes(1), &mut |c| index.add(&c)).unwrap();
        let (covers, covers_facts, _) = index.covers();
        let mut facts: Vec<_> =
            lost.iter().map(|k| Line::Put(1, k.clone(), At { segment: 2, offset: 1024, len: 0 })).collect();
        facts.extend(planted.iter().map(|(key, at)| Line::Put(1, key.clone(), *at)));
        index.add(&Commit { facts, covers, covers_facts, ..Commit::default() }).unwrap();
        drop(log);
        let (s, opening) = Store::open(files, || Ok(index), ByBytes(1), settings()).unwrap();
        assert!(!opening.index_made_again);
        let checked = s.check().unwrap();
        let told = !checked.found_nothing();
        println!("{what}: told {told}, given up {} of {} lost", checked.given_up, lost.len());
        if told != planted.is_some() || checked.given_up != lost.len() {
            wrong.push(what);
        }
    }
    assert!(wrong.is_empty(), "taken for a lost fact: {wrong:?}");
}
