//! A segment of facts that is gone is given up by a tidying, and the power goes at any moment of that. Afterwards the log
//! has no trace of the segment, so the store must have written it down before.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Change,
    sim::{Disk, SimFiles},
    store::Opening,
    types::Put,
    Error,
};
use std::collections::BTreeMap;
use store_common::*;

type Truth = BTreeMap<Vec<u8>, Vec<u8>>;

/// Ten facts in more than four segments, closed.
fn filled() -> (Disk, Truth) {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let (mut truth, mut rng) = (Truth::new(), seeded(3));
    s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: &[0; 9] }]).unwrap();
    for key in 0..10 {
        let value = text(&mut rng, 1500);
        s.change(&[Change { space: 1, key: &[key], value: Some(&value) }]).unwrap();
        truth.insert(vec![key], value);
    }
    s.close().unwrap();
    (files.disk(), truth)
}

/// Each fact is right or "damaged" or missing: how many of the two last. Each `may` be so.
fn look(files: &SimFiles, truth: &Truth, may: &[Vec<u8>], what: &str) -> (Opening, usize, usize) {
    let (s, opening) = open(files).unwrap_or_else(|e| panic!("{what}: {e}"));
    let (mut damaged, mut missing) = (0, 0);
    for (key, value) in truth {
        let bad = match s.fact(1, key) {
            Ok(Some(v)) => {
                assert!(v == *value, "{what}: {key:?} is another one");
                continue;
            }
            Ok(None) => &mut missing,
            Err(Error::Damaged { .. }) => &mut damaged,
            Err(e) => panic!("{what}: {e}"),
        };
        *bad += 1;
        assert!(may.contains(key), "{what}: {key:?} was not in the gap");
    }
    (opening, damaged, missing)
}

#[test]
fn a_segment_given_up_is_written_down_first() {
    let mut cuts = Cuts::default();
    let (disk, truth) = filled();
    let segments: Vec<_> = disk.0.keys().filter(|n| n.starts_with("own-0")).cloned().collect();
    assert!(segments.len() > 4, "{segments:?}");
    let (mut rng, mut given_up) = (seeded(1), 0);
    // without the first one the open takes `own-first` for lost: that is in `store_lost.rs`
    for gap in &segments[1..segments.len() - 1] {
        let had = |key: &&Vec<u8>| disk.0[gap].windows(1500).any(|w| w == truth[*key]);
        let lost: Vec<_> = truth.keys().filter(had).cloned().collect();
        assert!(!lost.is_empty());
        let mut hole = disk.clone();
        hole.0.remove(gap);
        let files = SimFiles::from_disk(hole, true);
        let (s, opening) = open(&files).unwrap();
        assert!(!opening.facts_lost && s.usage_facts().unwrap().live > 0);
        // as far as it goes without giving anything up
        let stopped = (0..20).find_map(|_| s.tidy_facts(false).err());
        assert!(matches!(stopped, Some(Error::Damaged { file, at: 0 }) if file == *gap));
        assert!(!files.disk().0.contains_key("facts-indexed"), "nothing was given up yet");
        let begun = files.operations() as usize;
        while files.disk().0.keys().find(|n| n.starts_with("own-0")).unwrap() <= gap {
            assert!(s.tidy_facts(true).unwrap());
        }
        assert!(s.tidy_facts(true).unwrap());
        std::mem::forget(s);
        let record = files.record();
        for after in begun..=record.len() {
            for variant in 0..12 {
                let what = format!("{gap}, after {after}, disk {variant}");
                let mut disk = cuts.disk(&record, after, variant, &mut rng);
                let files = SimFiles::from_disk(disk.clone(), false);
                let (opening, damaged, missing) = look(&files, &truth, &lost, &what);
                assert!(!opening.index_made_again && !opening.facts_lost, "{what}: {opening:?}");
                assert_eq!((damaged, missing), (lost.len(), 0), "{what}");
                // the index goes, and with it the only word of the keys
                disk.0.remove("index");
                let trace =
                    disk.0.keys().any(|n| n.starts_with("own-0") && n < gap) || !disk.0.contains_key("own-first");
                given_up += usize::from(!trace);
                let files = SimFiles::from_disk(disk, false);
                for time in 0..2 {
                    let (opening, damaged, missing) = look(&files, &truth, &lost, &what);
                    assert_eq!((damaged, missing), (0, lost.len()), "{what}");
                    assert!(opening.facts_lost, "{what}, open {time}: forgotten");
                }
            }
        }
        // at the end: nothing new to tell, and the lost keys can be written anew
        let files = SimFiles::from_disk(files.disk(), false);
        let (opening, damaged, _) = look(&files, &truth, &lost, "at the end");
        assert!(opening == Opening::default() && damaged == lost.len(), "{opening:?}");
        let (s, _) = open(&files).unwrap();
        for key in &lost {
            s.change(&[Change { space: 1, key, value: Some(&truth[key]) }]).unwrap();
        }
        s.close().unwrap();
        assert_eq!(look(&files, &truth, &[], "written anew").0, Opening::default());
    }
    assert!(given_up > 100, "{given_up}");
}
