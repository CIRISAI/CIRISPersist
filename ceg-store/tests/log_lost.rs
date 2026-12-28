//! Files, or parts of them, that are gone: whoever opens the log is told, whatever the index knows.
mod log_common;
use ceg_store::{
    log::{Change, Damage},
    sim::{Rng as SimRng, SimFiles},
    types::Put,
    Error,
};
use log_common::*;

fn plain(i: u8, len: usize) -> Vec<u8> {
    [vec![0; 11], text(&mut Rng(i.into()), len)].concat()
}

fn put<F: TestDisk>((log, m): &mut Store<F>, statement: u8, row: u8) {
    let bytes = plain(statement, 700);
    let put = Put { statement: [statement; 32], row: [row; 32], first_held: 1, bytes: &bytes };
    m.add(&log.put(&[put], &TestRule).unwrap());
}

fn erase((log, m): &mut Store, row: u8) {
    m.add(&log.erase(&[row; 32], &m.voices(&[row; 32]), &TestRule).unwrap());
}

/// Fourteen rows in more than two segments, 0 erased; and so many changes of facts that the first segments
/// of facts are gone.
fn full() -> (Mem, Store) {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    (0..14).for_each(|i| put(&mut s, i, i));
    erase(&mut s, 0);
    let (log, m) = &mut s;
    for i in 0..60u8 {
        let c = [Change { space: 1, key: &[i % 3], value: Some(&[i; 500]) }];
        m.add(&log.change(&c, &|s, k| m.fact(s, k)).unwrap());
        if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap() {
            m.add(&c);
        }
    }
    (files, s)
}

fn told(image: Image, index: Model, what: &str) -> (Store, Vec<Damage>) {
    let (s, damage) = open(&Mem::from(image), SETTINGS, index).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(!damage.is_empty(), "{what}: nothing is told");
    (s, damage)
}

/// Whole commits are gone from the end of a segment that was tidied, and what it says is sound.
#[test]
fn a_tidied_segment_lost_its_end() {
    let (files, mut s) = full();
    let c = s.0.tidy(1, s.1.covers.0).unwrap().unwrap();
    s.1.add(&c);
    let (rows, whole) = (s.1.rows.clone(), files.image());
    drop(s);
    let name = "log-00000001-b";
    let ends: Vec<_> = rows.values().filter(|e| e.at.segment == 1).map(|e| e.at.offset as usize).collect();
    for cut in ends {
        let mut image = whole.clone();
        let len = image[name].len();
        image.get_mut(name).unwrap().truncate(cut);
        let ((_, m), damage) = told(image, Model::default(), "tidied");
        assert_eq!(damage, [Damage { file: name.into(), at: cut as u64, len: (len - cut) as u64, statement: None }]);
        assert!(m.rows.len() < 14 && m.rows.contains_key(&14));
    }
    assert_eq!(open(&Mem::from(whole), SETTINGS, Model::default()).unwrap().1, []);
}

/// The log ends before the place the index has seen.
#[test]
fn the_index_knows_more_than_the_log_has() {
    let (files, s) = full();
    let (m, whole) = (s.1.clone(), files.image());
    drop(s);
    for (chain, end) in [("log", m.covers.0), ("own", m.covers.1)] {
        let last = format!("{chain}-{:08}", end.segment);
        // its last commit, all but its header, and the file
        for left in [Some(end.offset as usize - 56), Some(1024), None] {
            let mut image = whole.clone();
            match left {
                Some(n) => image.get_mut(&last).unwrap().truncate(n),
                None => _ = image.remove(&last),
            }
            // where nothing is left of one of the logs, and the index had seen it, it does not even open
            let only = left.is_none() && chain == "own";
            if only {
                let r = open(&Mem::from(image), SETTINGS, m.clone());
                assert!(matches!(r.map(drop), Err(Error::Damaged { file, .. }) if file == last));
                continue;
            }
            let (_, damage) = told(image, m.clone(), &format!("{last} at {left:?}"));
            assert!(damage.iter().any(|d| d.file == last), "{damage:?}");
        }
    }
}

/// All files of one of the two logs are gone and those of the other are there. That is not a new log.
#[test]
fn one_of_the_two_logs_is_gone() {
    let (files, s) = full();
    drop(s);
    for gone in ["log-", "own-"] {
        let mut image = files.image();
        image.retain(|n, _| !n.starts_with(gone));
        let (_, damage) = told(image, Model::default(), gone);
        assert!(damage.iter().any(|d| d.file == format!("{gone}00000001")), "{damage:?}");
    }
    // but where there was nothing yet, nothing is lost
    let files = SimFiles::new();
    open(&files, SETTINGS, Model::default()).unwrap();
    let record = files.record();
    for after in 0..=record.len() {
        for variant in 0..6 {
            let disk = record.disk(after, variant, &mut SimRng(variant));
            let (_, damage) = open(&SimFiles::from_disk(disk, false), SETTINGS, Model::default()).unwrap();
            assert_eq!(damage, [], "after {after}, disk {variant}");
        }
    }
}

/// The file that says which segment of facts is the first one is gone, or cut short, or damaged. The facts are
/// found all the same; a new log of facts beside the old one would lose every key of this device.
#[test]
fn the_first_segment_of_facts_is_not_known() {
    let (files, s) = full();
    let (m, whole) = (s.1.clone(), files.image());
    let facts = content(&s).unwrap().facts;
    drop(s);
    assert!(!whole.contains_key("own-00000001") && facts.len() == 3);
    for kind in ["gone", "empty", "half", "damaged"] {
        for index in [m.clone(), Model::default()] {
            let mut image = whole.clone();
            let f = image.get_mut("own-first").unwrap();
            match kind {
                "empty" => f.clear(),
                "half" => f.truncate(10),
                "damaged" => [2, 514].iter().for_each(|i| f[*i] ^= 1),
                _ => _ = image.remove("own-first"),
            }
            let files = Mem::from(image);
            let (mut s, damage) = open(&files, SETTINGS, index).unwrap();
            assert_eq!(content(&s).unwrap().facts, facts, "{kind}");
            assert!(damage.iter().any(|d| d.file == "own-first"), "{kind}: {damage:?}");
            // it is written again: tidying goes on, and the next open has nothing to tell
            let (log, m) = &mut s;
            if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap() {
                m.add(&c);
            }
            drop(s);
            assert_eq!(open(&files, SETTINGS, Model::default()).unwrap().1, [], "{kind}");
        }
    }
}

/// The record of an erasure is lost with the end of its segment, a newer voice of the row is damaged, and more
/// damage comes after that. The erasure was of the older voice: the newer one is damaged and not erased.
#[test]
fn a_damaged_voice_after_a_lost_erasure() {
    for tidied in [false, true] {
        let files = Mem::default();
        let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
        put(&mut s, 1, 1);
        put(&mut s, 2, 2);
        erase(&mut s, 2);
        let end = s.1.covers.0.offset as usize;
        erase(&mut s, 1);
        (3..11).for_each(|i| put(&mut s, i, i));
        put(&mut s, 12, 1);
        put(&mut s, 13, 13);
        // the index lags behind all of this, or is gone
        let lagging = s.1.clone();
        put(&mut s, 14, 14);
        put(&mut s, 15, 15);
        let mut name = "log-00000001";
        let mut cut = end;
        if tidied {
            let c = s.0.tidy(1, s.1.covers.0).unwrap().unwrap();
            s.1.add(&c);
            name = "log-00000001-b";
            // the record of the second erasure, behind that of the first and its end
            cut = s.1.rows[&2].at.offset as usize + s.1.rows[&2].at.len as usize + 56 + 80 + 56;
        }
        let (newer, hurt) = (s.1.rows[&11].at, s.1.rows[&13].at);
        assert_eq!(s.1.rows[&11].statement, [12; 32]);
        assert!(newer.segment > 1 && hurt >= newer);
        drop(s);
        let mut image = files.image();
        image.get_mut(name).unwrap().truncate(cut);
        image.get_mut(&format!("log-{:08}", newer.segment)).unwrap()[newer.offset as usize + 300] ^= 1;
        // a head behind the place the lagging index is at
        image.get_mut(&format!("log-{:08}", hurt.segment)).unwrap()[hurt.offset as usize + 5] ^= 1;
        for (kind, index) in [("lagging", lagging.clone()), ("none", Model::default())] {
            if tidied && kind == "lagging" {
                continue; // it was flushed before the segment was tidied, so its places are the old ones
            }
            let mut index = index;
            // it had no erasure of a voice that came later: the model remembers rows, so it is asked anew
            let had = std::mem::take(&mut index.erased);
            let (log, _) =
                ceg_store::log::Log::open(std::sync::Arc::new(Mem::from(image.clone())), SETTINGS, index.covers)
                    .unwrap();
            let (mut seen_newer, mut wrong) = (index.rows.contains_key(&11), false);
            let mut older = had.contains(&[1; 32]);
            log.walk(index.covers, &TestRule, &mut |c| {
                older |= !seen_newer && c.erased.contains(&[1; 32]);
                seen_newer |= c.entries.iter().any(|e| e.number == 11);
                wrong |= seen_newer && c.erased.contains(&[1; 32]);
                Ok(())
            })
            .unwrap();
            assert!(!wrong, "tidied {tidied}, {kind}: the newer voice is called erased");
            assert!(seen_newer && older, "tidied {tidied}, {kind}: the older voice is not called erased");
            assert!(matches!(log.statement(newer, &[12; 32]), Err(Error::Damaged { .. })));
        }
    }
}

/// The header of a new segment is synced before the first commit behind it is written. So whatever a power cut
/// leaves of that commit, the segment is not taken for a damaged one, and the first one of all does open.
#[test]
fn a_new_segment_cut_short() {
    let files = SimFiles::new();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    let mut begun = vec![(0, 0)];
    for i in 0..20 {
        let (from, segment) = (files.record().len(), s.1.covers.0.segment);
        put(&mut s, i, i);
        if i == 0 || s.1.covers.0.segment > segment {
            begun.push((from, i));
        }
    }
    assert!(begun.len() > 3);
    let record = files.record();
    for (from, i) in begun {
        for after in from..(from + 8).min(record.len()) {
            for variant in 0..40 {
                let disk = record.disk(after, variant, &mut SimRng(variant * 1000 + after as u64));
                let what = format!("row {i}, after {after}, disk {variant}");
                let (s, damage) = open(&SimFiles::from_disk(disk, false), SETTINGS, Model::default())
                    .unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(damage, [], "{what}");
                assert!(s.1.rows.len() >= i.into(), "{what}");
            }
        }
    }
}
