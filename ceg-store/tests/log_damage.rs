//! Damage of one kind each, where it is known what must come of it.
mod log_common;
use ceg_store::{
    log::{Change, Damage, Log},
    types::Put,
    Error,
};
use log_common::*;
use std::sync::Arc;

fn text_of(i: u8, len: usize) -> Vec<u8> {
    let mut b = vec![0, 2, 1, i, 0, 0, 0, 0, 0, 0, 0];
    b.extend(text(&mut Rng(i.into()), len));
    b
}

/// `n` rows of one statement each, and one fact.
fn rows(n: u8, len: usize) -> (Mem, Store) {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 1..=n {
        let b = text_of(i, len);
        m.add(&log.put(&[Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &b }], &TestRule).unwrap());
    }
    m.add(&log.change(&[Change { space: 1, key: b"k", value: Some(b"v") }], &|_, _| Ok(None)).unwrap());
    (files, (log, m))
}

fn numbers(m: &Model) -> Vec<u64> {
    m.rows.keys().copied().collect()
}

/// The last commit's end is damaged. Only the index knows that it was confirmed, and it says so once: then
/// the log knows it too.
#[test]
fn the_index_keeps_a_commit_whose_end_is_damaged() {
    let (files, (log, m)) = rows(3, 100);
    drop(log);
    let mut image = files.image();
    let end = image["log-00000001"].len();
    image.get_mut("log-00000001").unwrap()[end - 10] ^= 1;
    let files = Mem::from(image);
    let ((log, with), _) = open(&files, SETTINGS, m).unwrap();
    assert_eq!((numbers(&with), log.next_number()), (vec![1, 2, 3], 4));
    drop(log);
    let ((mut log, mut again), damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert_eq!((numbers(&again), log.next_number(), damage.len()), (vec![1, 2, 3], 4, 1));
    again.add(&log.put(&[Put { statement: [4; 32], row: [4; 32], first_held: 1, bytes: b"" }], &TestRule).unwrap());
    assert_eq!(numbers(&again), [1, 2, 3, 4]);
}

/// Whole commits are gone from the end of a segment that is not the last: nothing in it is damaged, and
/// the next one knows.
#[test]
fn a_segment_that_lost_its_end_is_reported() {
    let (files, (log, m)) = rows(8, 1500);
    drop(log);
    let mut image = files.image();
    let cut = m.rows[&2].at.offset;
    image.get_mut("log-00000001").unwrap().truncate(cut as usize);
    let ((_, again), damage) = open(&Mem::from(image), SETTINGS, Model::default()).unwrap();
    assert_eq!(again.rows[&1].at.segment, 1);
    assert!(!again.rows.contains_key(&2) && again.rows.contains_key(&8));
    assert!(matches!(&damage[..], [Damage { at, .. }] if *at == u64::from(cut)), "{damage:?}");
}

#[test]
fn a_segment_that_is_gone_is_reported() {
    let (files, (log, m)) = rows(20, 1500);
    drop(log);
    for gone in 1..=m.covers.0.segment {
        let mut image = files.image();
        image.remove(&format!("log-{gone:08}")).unwrap();
        for with_index in [true, false] {
            let index = if with_index { m.clone() } else { Model::default() };
            let ((log, again), damage) = open(&Mem::from(image.clone()), SETTINGS, index).unwrap();
            if !with_index {
                let there: Vec<u64> = m.rows.values().filter(|e| e.at.segment != gone).map(|e| e.number).collect();
                assert_eq!(numbers(&again), there);
                assert!(damage.len() == 1 && damage[0].file == format!("log-{gone:08}"), "{damage:?}");
            }
            for e in again.rows.values() {
                let r = log.statement(e.at, &e.statement);
                assert_eq!(r.is_ok(), e.at.segment != gone, "{r:?}");
            }
        }
        if gone == m.covers.0.segment {
            let covers = m.covers;
            let found = Log::open(Arc::new(Mem::from(image)), SETTINGS, covers).unwrap().1;
            assert!(!found.index_fits, "the log lost its end, and the index says so");
        }
    }
}

/// Both copies of a header, one after the other and together.
#[test]
fn a_damaged_header() {
    let (files, (log, m)) = rows(8, 1500);
    drop(log);
    for segment in ["log-00000001", "log-00000002"] {
        for copies in [&[3][..], &[515], &[3, 515]] {
            let mut image = files.image();
            copies.iter().for_each(|at: &usize| image.get_mut(segment).unwrap()[*at] ^= 1);
            let ((_, again), damage) = open(&Mem::from(image), SETTINGS, Model::default()).unwrap();
            same(&again, &m);
            assert_eq!(damage.len(), copies.len() / 2);
        }
    }
}

/// An erasure is a duty also where the record is damaged: its text goes, and nothing beside it.
#[test]
fn erasing_a_damaged_record() {
    for at in [5, 45, 300] {
        let (files, (log, m)) = rows(4, 800);
        drop(log);
        let mut image = files.image();
        let place = m.rows[&2].at;
        image.get_mut("log-00000001").unwrap()[place.offset as usize + at] ^= 1;
        let files = Mem::from(image);
        let ((mut log, mut m), _) = open(&files, SETTINGS, m).unwrap();
        assert!(matches!(log.statement(place, &[2; 32]), Err(Error::Damaged { .. })));
        m.add(&log.erase(&[2; 32], &[place], &TestRule).unwrap());
        let tag = &text_of(2, 800)[11..31];
        assert!(files.image().values().all(|f| tags(f).all(|t| t != tag)), "the text is left");
        for n in [1, 3, 4u8] {
            assert_eq!(log.statement(m.rows[&n.into()].at, &[n; 32]).unwrap().bytes.unwrap(), text_of(n, 800));
        }
        drop(log);
        let ((log, _), _) = open(&files, SETTINGS, Model::default()).unwrap();
        assert_eq!(log.next_number(), 5);
    }
}

/// `own-first` damaged in both copies: the segments that are there say it.
#[test]
fn the_first_segment_is_found_again() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 0..60u8 {
        let c = [Change { space: 1, key: &[i % 3], value: Some(&[i; 500]) }];
        m.add(&log.change(&c, &|s, k| m.fact(s, k)).unwrap());
        if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap() {
            m.add(&c);
        }
    }
    drop(log);
    let mut image = files.image();
    assert!(!image.contains_key("own-00000001"));
    for at in [2, 514] {
        image.get_mut("own-first").unwrap()[at] ^= 1;
        for index in [m.clone(), Model::default()] {
            let ((log, again), damage) = open(&Mem::from(image.clone()), SETTINGS, index).unwrap();
            // one copy is enough; without both it is found by what is there, and that is told
            assert_eq!(damage.len(), usize::from(at == 514));
            same(&again, &m);
            assert_eq!(content(&(log, again)).unwrap().facts[&(1, vec![2])], [59; 500]);
        }
    }
}

/// A damaged fact is reported and not lost by tidying, until the caller gives it up.
#[test]
fn tidying_stops_at_a_damaged_fact() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 0..10u8 {
        m.add(&log.change(&[Change { space: 1, key: &[i], value: Some(&[i; 900]) }], &|_, _| Ok(None)).unwrap());
    }
    drop(log);
    let at = m.fact(1, &[1]).unwrap().unwrap();
    let mut image = files.image();
    image.get_mut("own-00000001").unwrap()[at.offset as usize + 200] ^= 1;
    for index in [m.clone(), Model::default()] {
        let files = Mem::from(image.clone());
        let ((mut log, mut m), _) = open(&files, SETTINGS, index).unwrap();
        assert!(matches!(log.fact(at, 1, &[1]), Err(Error::Damaged { .. })), "damaged, not missing");
        let r = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false);
        assert!(matches!(r, Err(Error::Damaged { .. })), "{r:?}");
        assert!(!log.is_stopped());
        let c = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), true).unwrap().unwrap();
        m.add(&c);
        for i in (0..10u8).filter(|i| *i != 1) {
            assert_eq!(log.fact(m.fact(1, &[i]).unwrap().unwrap(), 1, &[i]).unwrap(), [i; 900]);
        }
        // a new value for it makes all well
        m.add(&log.change(&[Change { space: 1, key: &[1], value: Some(b"new") }], &|s, k| m.fact(s, k)).unwrap());
        assert_eq!(log.fact(m.fact(1, &[1]).unwrap().unwrap(), 1, &[1]).unwrap(), b"new");
    }
}

/// A segment with damage in it is not tidied, for a record nobody can read may be needed.
#[test]
fn a_damaged_segment_is_not_tidied() {
    let (files, (mut log, mut m)) = rows(8, 1500);
    m.add(&log.erase(&[1; 32], &[m.rows[&1].at], &TestRule).unwrap());
    drop(log);
    let mut image = files.image();
    image.get_mut("log-00000001").unwrap()[m.rows[&2].at.offset as usize + 4] ^= 1;
    let files = Mem::from(image);
    let ((mut log, m), _) = open(&files, SETTINGS, m).unwrap();
    let image = files.image();
    assert!(matches!(log.tidy(1, m.covers.0), Err(Error::Damaged { .. })));
    assert!(!log.is_stopped());
    assert_eq!(files.image(), image);
}

/// The record that says a segment was tidied is damaged, and the index has not seen it. One bit must not
/// take every row of that segment.
#[test]
fn a_damaged_word_of_a_tidying() {
    let (files, (mut log, mut m)) = rows(12, 900);
    m.add(&log.erase(&[1; 32], &[m.rows[&1].at], &TestRule).unwrap());
    let before = m.clone();
    m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
    let done = m.covers.0;
    m.add(&log.put(&[Put { statement: [99; 32], row: [99; 32], first_held: 1, bytes: b"after" }], &TestRule).unwrap());
    drop(log);
    // the end record is 56 bytes, and the record before it 48
    let at = done.offset as usize - 56 - 48;
    for bit in [at + 1, at + 41] {
        let mut image = files.image();
        image.get_mut(&format!("log-{:08}", done.segment)).unwrap()[bit] ^= 1;
        let (store, damage) = open(&Mem::from(image), SETTINGS, before.clone()).unwrap();
        assert_eq!(damage.len(), 1);
        same(&store.1, &m);
        content(&store).unwrap();
    }
}

/// The body of a statement is damaged and the index is made again: the index still has the statement, with
/// its place, and erasing its row takes what is left of the text.
#[test]
fn a_damaged_statement_is_told_of_and_erased() {
    let (files, (log, m)) = rows(4, 800);
    drop(log);
    let mut image = files.image();
    let place = m.rows[&2].at;
    image.get_mut("log-00000001").unwrap()[place.offset as usize + 700] ^= 1;
    let files = Mem::from(image);
    let ((mut log, mut again), damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert!(matches!(&damage[..], [Damage { statement: Some(s), .. }] if *s == [2; 32]), "{damage:?}");
    assert_eq!(numbers(&again), [1, 2, 3, 4]);
    let (e, was) = (&again.rows[&2], &m.rows[&2]);
    assert_eq!((e.at, e.row, e.first_held), (was.at, was.row, was.first_held));
    assert_eq!(e.reading, Default::default());
    assert!(matches!(log.statement(place, &[2; 32]), Err(Error::Damaged { .. })));
    let places = again.voices(&[2; 32]);
    again.add(&log.erase(&[2; 32], &places, &TestRule).unwrap());
    let tag = &text_of(2, 800)[11..31];
    assert!(files.image().values().all(|f| tags(f).all(|t| t != tag)), "the text is left");
    assert_eq!(log.statement(place, &[2; 32]).unwrap().bytes, None);
    same(&made_again(&log).unwrap(), &again);
}

/// The mark that says "overwritten" is damaged and the body is whole. Half of a mark can arrive before the zeros over the
/// body do, where syncs are not kept, and look like one wrong bit. So the text and the value are not served; they are told
/// of by their names, and stay in the file, also in the last commit. A record that is never overwritten loses nothing by it.
#[test]
fn a_damaged_mark_over_a_whole_body() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    let texts = [1, 2, 3].map(|i| [&[0; 11][..], format!("the text {i}").as_bytes(), &[i; 90]].concat());
    for (i, b) in texts.iter().enumerate() {
        let id = [i as u8 + 1; 32];
        m.add(&log.put(&[Put { statement: id, row: id, first_held: 1, bytes: b }], &TestRule).unwrap());
    }
    for key in [b"k", b"l"] {
        let c = ceg_store::log::Change { space: 1, key, value: Some(b"a value") };
        m.add(&log.change(&[c], &|s, k| m.fact(s, k)).unwrap());
    }
    drop(log);
    let whole = files.image();
    let all = content(&open(&files, SETTINGS, Model::default()).unwrap().0).unwrap();
    let half: [&[u8]; 3] = [&[1, 0, 0, 0], &[0, 0, 0, 0, 7], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9, 9]];
    let mut places: Vec<_> = m.rows.values().map(|e| ("log-00000001", e.at)).collect();
    places.extend(m.facts.values().map(|at| ("own-00000001", *at)));
    for (file, at) in places {
        for (index, mark) in [m.clone(), Model::default()].into_iter().flat_map(|m| half.map(|h| (m.clone(), h))) {
            let mut image = whole.clone();
            image.get_mut(file).unwrap()[at.offset as usize + 24..][..mark.len()].copy_from_slice(mark);
            let files = Mem::from(image.clone());
            let kept = !index.rows.is_empty();
            for _ in 0..2 {
                let ((log, now), damage) = open(&files, SETTINGS, index.clone()).unwrap();
                assert_eq!((now.rows.len(), now.facts.len()), (3, 2), "{file} {at:?}");
                let mut bad = 0;
                for e in now.rows.values() {
                    let is_it = file.starts_with("log") && e.at == at;
                    bad += usize::from(log.statement(e.at, &e.statement).is_err());
                    assert_eq!(log.statement(e.at, &e.statement).is_err(), is_it);
                }
                for ((space, key), a) in &now.facts {
                    let is_it = file.starts_with("own") && *a == at;
                    bad += usize::from(log.fact(*a, *space, key).is_err());
                    assert_eq!(log.fact(*a, *space, key).is_err(), is_it);
                }
                assert_eq!((bad, damage.len()), (1, usize::from(!kept)));
                assert!(damage.iter().all(|d| d.statement.is_some() != d.fact.is_some()), "{damage:?}");
                assert_eq!(files.image()[file], image[file], "nothing is deleted");
            }
        }
    }
    // the end of each commit
    for (file, at) in
        m.rows.values().map(|e| ("log-00000001", e.at)).chain(m.facts.values().map(|a| ("own-00000001", *a)))
    {
        let mut image = whole.clone();
        image.get_mut(file).unwrap()[(at.offset + at.len) as usize + 24] = 1;
        let (s, damage) = open(&Mem::from(image), SETTINGS, Model::default()).unwrap();
        assert!(content(&s).unwrap() == all && damage.is_empty(), "{damage:?}");
    }
    // the record of an erasure, of which nothing but its mark is damaged
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    let at = s.1.covers.0;
    s.1.add(&s.0.erase(&[1; 32], &s.1.voices(&[1; 32]), &TestRule).unwrap());
    let all = content(&s).unwrap();
    drop(s);
    let mut image = files.image();
    // and it was not carried out: the text is as it was
    image.get_mut("log-00000001").unwrap()[..at.offset as usize]
        .copy_from_slice(&whole["log-00000001"][..at.offset as usize]);
    image.get_mut("log-00000001").unwrap()[at.offset as usize + 24] = 1;
    let files = Mem::from(image);
    let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert!(content(&s).unwrap() == all && damage.is_empty(), "{damage:?}");
    assert!(!files.image()["log-00000001"].windows(10).any(|w| w == b"the text 1"), "the erasure is not finished");
}
