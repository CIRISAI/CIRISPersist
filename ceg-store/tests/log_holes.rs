//! A hole in the log where the index, which is kept, says that something is: it can be replaced and erased all the
//! same, and what is left of it goes. A place where something else is sound is never written to.
mod log_common;
use ceg_store::{
    log::{Change, LOOSE},
    types::{At, Put},
    Error,
};
use log_common::*;

type Hurt = Box<dyn Fn(&mut Image)>;

/// Each bit, each sector gone or full of something else, the file cut short at each sector, the file gone.
fn hurts(name: &'static str, len: usize) -> Vec<(String, Hurt)> {
    let mut all: Vec<(String, Hurt)> = vec![];
    for at in 0..len {
        let flip = move |i: &mut Image| i.get_mut(name).unwrap()[at] ^= 1 << (at % 8);
        all.push((format!("bit {} of {at}", at % 8), Box::new(flip)));
    }
    for at in (0..len).step_by(512) {
        for with in [0u8, 0xCE] {
            let fill = move |i: &mut Image| i.get_mut(name).unwrap()[at..len.min(at + 512)].fill(with);
            all.push((format!("sector at {at}, {with}"), Box::new(fill)));
        }
        // on the edge of a sector, and in a record
        for at in [at, (at + 40).min(len), (at + 100).min(len)] {
            all.push((format!("cut at {at}"), Box::new(move |i| i.get_mut(name).unwrap().truncate(at))));
        }
    }
    all.push(("gone".into(), Box::new(move |i| _ = i.remove(name))));
    all
}

/// What the facts are after a change that is confirmed, also from nothing.
fn assert_facts(files: &Mem, s: Store, keys: u8, what: &str) {
    assert_eq!(content(&s).unwrap().facts.len(), usize::from(keys), "{what}");
    drop(s);
    let (s, _) = open(files, SETTINGS, Model::default()).unwrap();
    let facts = content(&s).unwrap().facts;
    assert!(facts.len() == usize::from(keys) && facts.values().all(|v| v == b"new"), "{what}: {facts:?}");
}

/// Every fact can be changed, whatever happened to the segment it is in.
#[test]
fn a_fact_in_a_hole_can_be_changed() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    let keys = 40u8;
    for i in 0..keys {
        let c = [Change { space: 1, key: &[i], value: Some(&[b'o', b'l', b'd', b'!', i, i, i, i]) }];
        m.add(&log.change(&c, &|s, k| m.fact(s, k)).unwrap());
    }
    // so that the first segment is not the last one
    assert!(m.covers.1.segment > 1);
    let one = files.image()["own-00000001"].len();
    drop(log);
    let whole = files.image();
    let mut others = Others::than(whole.clone());
    for (what, hurt) in hurts("own-00000001", one) {
        let mut image = whole.clone();
        hurt(&mut image);
        others.see(&image);
        let left = image.get("own-00000001").map(Vec::len);
        let files = Mem::from(image);
        let (mut log, mut m) = open(&files, SETTINGS, m.clone()).unwrap().0;
        for i in 0..keys {
            let c = [Change { space: 1, key: &[i], value: Some(b"new") }];
            let done = log.change(&c, &|s, k| m.fact(s, k)).unwrap_or_else(|e| panic!("{what}: fact {i}: {e}"));
            m.add(&done);
        }
        // what is gone is not written to
        assert_eq!(files.image().get("own-00000001").map(Vec::len), left, "{what}");
        // nothing is left of what was replaced
        for (name, f) in files.image() {
            let old = f.windows(8).any(|w| w.starts_with(b"old!") && w[4] == w[5] && w[5] == w[6] && w[6] == w[7]);
            assert!(!old, "{what}: an old value is left in {name}");
        }
        assert_facts(&files, (log, m), keys, &what);
    }
    assert!(others.n > 1000, "{}", others.n);
}

/// A file that is no piece yet goes, though what the log noted of it is in a hole.
#[test]
fn an_unfinished_piece_in_a_hole_is_removed() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    let fact = |log: &mut ceg_store::log::Log<Mem>, m: &mut Model, i: u8| {
        let c = log.change(&[Change { space: 1, key: &[i], value: Some(&[i; 30]) }], &|s, k| m.fact(s, k)).unwrap();
        m.add(&c);
    };
    fact(&mut log, &mut m, 1);
    let (w, c) = log.begin(&[9; 32], 5000, &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
    (2..6).for_each(|i| fact(&mut log, &mut m, i));
    drop((w, log));
    assert!(m.facts.keys().any(|k| k.0 == LOOSE));
    let whole = files.image();
    for (what, hurt) in hurts("own-00000001", whole["own-00000001"].len()) {
        if !what.starts_with("sector") {
            continue;
        }
        let mut image = whole.clone();
        hurt(&mut image);
        let files = Mem::from(image);
        // this removes it
        open(&files, SETTINGS, m.clone()).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(!files.image().keys().any(|n| n.starts_with("bytes")), "{what}: its file is left");
    }
}

/// The same for the statements of a row, in a segment that was never tidied and in one that was.
#[test]
fn a_row_in_a_hole_can_be_erased() {
    for tidied in [false, true] {
        let files = Mem::default();
        let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
        let text = |i: u8| [&[0; 11][..], b"old!", &[i; 90]].concat();
        for i in 0..40u8 {
            let put = Put { statement: [i; 32], row: [i % 20; 32], first_held: 1, bytes: &text(i) };
            m.add(&log.put(&[put], &TestRule).unwrap());
        }
        let mut name = "log-00000001";
        if tidied {
            m.add(&log.erase(&[3; 32], &m.voices(&[3; 32]), &TestRule).unwrap());
            m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
            name = "log-00000001-b";
        }
        assert!(m.covers.0.segment > 1);
        drop(log);
        let whole = files.image();
        for (what, hurt) in hurts(name, whole[name].len()) {
            // of the bits every seventh: this one is slow
            if what.starts_with("bit") && what.len() % 3 > 0 {
                continue;
            }
            let what = format!("tidied {tidied}, {what}");
            let mut image = whole.clone();
            hurt(&mut image);
            let files = Mem::from(image);
            let (mut log, mut m) = open(&files, SETTINGS, m.clone()).unwrap().0;
            for i in 0..20u8 {
                let done = log.erase(&[i; 32], &m.voices(&[i; 32]), &TestRule);
                m.add(&done.unwrap_or_else(|e| panic!("{what}: row {i}: {e}")));
            }
            for (name, f) in files.image() {
                assert!(!f.windows(4).any(|w| w == b"old!"), "{what}: text is left in {name}");
            }
        }
    }
}

/// An index that is wrong about a place writes over nothing: a sound record is there, or a part of one.
#[test]
fn a_wrong_place_is_refused() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 0..6u8 {
        let c = [Change { space: 1, key: &[i], value: Some(&[i; 600]) }];
        m.add(&log.change(&c, &|s, k| m.fact(s, k)).unwrap());
    }
    let at = m.facts[&(1, vec![1])];
    let wrong = [
        At { offset: at.offset + 8, ..at },
        At { offset: at.offset - 8, ..at },
        At { len: at.len + 8, offset: at.offset + 64, ..at },
        At { segment: 99, ..at },
        At { offset: 0, ..at },
        At { offset: at.offset + 1, ..at },
    ];
    drop(log);
    // an open notes how far the log is confirmed
    drop(open(&files, SETTINGS, m.clone()).unwrap());
    let whole = files.image();
    for w in wrong {
        let (mut log, _) = open(&files, SETTINGS, m.clone()).unwrap().0;
        let r = log.change(&[Change { space: 1, key: &[1], value: Some(b"new") }], &|_, _| Ok(Some(w)));
        assert!(matches!(r, Err(Error::Invalid(_))), "{w:?}: {:?}", r.map(drop));
        drop(log);
        assert!(files.image() == whole, "{w:?}: something was written");
    }
}
