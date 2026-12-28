//! A log that a newer program wrote is refused, and nothing in it is touched.
mod log_common;
use ceg_store::{
    index::MemoryIndex,
    log::{Log, Settings},
    store::Store as TheStore,
    types::{Position, Put},
    Error,
};
use log_common::*;
use std::sync::Arc;

/// Three segments of statements and one of facts.
fn full() -> (Image, Model) {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 0..14 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &[i; 800] };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    m.add(&log.change(&[ceg_store::log::Change { space: 1, key: b"a", value: Some(b"b") }], &|_, _| Ok(None)).unwrap());
    assert_eq!((m.covers.0.segment, m.covers.1.segment), (3, 1));
    (files.image(), m)
}

/// Another number in one copy of a header, whose checksum is right.
fn number(image: &mut Image, name: &str, copy: usize, number: u8) {
    let h = &mut image.get_mut(name).unwrap()[copy * 512..][..48];
    h[7] = number;
    let crc = crc32fast::hash(&h[..44]);
    h[44..].copy_from_slice(&crc.to_le_bytes());
}

/// Refused with the index and without it, and also by whoever wants a lost log begun anew. No file has changed.
fn is_refused(image: &Image, m: &Model, what: &str) {
    for begin_lost_anew in [false, true] {
        let settings = Settings { begin_lost_anew, ..SETTINGS };
        for covers in [m.covers, <(Position, Position)>::default()] {
            let files = Mem::from(image.clone());
            let opened = Log::open(Arc::new(files.clone()), settings, covers).map(drop);
            assert!(matches!(opened, Err(Error::Newer)), "{what}: {opened:?}");
            assert!(files.ops() == 0 && files.image() == *image, "{what}: {:?}", files.trace());
        }
        let files = Mem::from(image.clone());
        let settings = ceg_store::store::Settings { log: settings, ..Default::default() };
        let index = || -> ceg_store::Result<MemoryIndex> { panic!("the index is not touched") };
        let opened = TheStore::open(Arc::new(files.clone()), index, TestRule, settings).map(drop);
        assert!(matches!(opened, Err(Error::Newer)) && files.ops() == 0, "{what}: {opened:?}");
    }
}

#[test]
fn a_newer_log_is_refused() {
    let (whole, m) = full();
    for name in ["log-00000003", "own-00000001"] {
        for copies in [&[0, 1][..], &[0], &[1]] {
            for note in ["both", "own-first", "newest-log", "newest-own"] {
                let mut image = whole.clone();
                for copy in [0, 1] {
                    match copies.contains(&copy) {
                        true => number(&mut image, name, copy, b'2'),
                        // the other one cannot be read
                        false => image.get_mut(name).unwrap()[copy * 512 + 20] ^= 1,
                    }
                }
                // with the note lost the open looks at what is there, and may write only after that
                let lost = image.remove(note).is_some();
                if !lost || name.starts_with("own") == note.ends_with("own") {
                    is_refused(&image, &m, &format!("{name}, copies {copies:?}, without {note}"));
                }
            }
        }
    }
    // begun by the newer program, which ended before it noted that
    let mut image = whole.clone();
    let mut header = image["log-00000003"][..1024].to_vec();
    header[12] = 4;
    header[512 + 12] = 4;
    image.insert("log-00000004".into(), header);
    (0..2).for_each(|copy| number(&mut image, "log-00000004", copy, b'9'));
    is_refused(&image, &m, "begun");
}

/// One wrong bit in the number is damage, and does not lock anybody out.
#[test]
fn a_wrong_bit_is_not_a_newer_log() {
    let (whole, m) = full();
    for bit in 0..8 {
        for copies in [&[0, 1][..], &[0], &[1]] {
            let mut image = whole.clone();
            copies.iter().for_each(|copy| image.get_mut("log-00000003").unwrap()[copy * 512 + 7] ^= 1 << bit);
            let (s, _) = open(&Mem::from(image), SETTINGS, m.clone()).unwrap();
            assert_eq!(content(&s).unwrap().rows.len(), 14, "bit {bit}, copies {copies:?}");
        }
    }
}

/// The newest segment is damaged so that it does not say that it is newer, and one before it does. The open cannot
/// know that before it has begun, but the walk refuses, and nothing that was there is gone.
#[test]
fn a_newer_segment_before_a_damaged_one() {
    let (whole, _) = full();
    let mut image = whole.clone();
    (0..2).for_each(|copy| number(&mut image, "log-00000002", copy, b'2'));
    image.get_mut("log-00000003").unwrap()[..1024].fill(0);
    let files = Mem::from(image.clone());
    let opened = open(&files, SETTINGS, Model::default()).map(drop);
    assert!(matches!(opened, Err(Error::Newer)), "{opened:?}");
    let now = files.image();
    assert!(image.iter().filter(|f| f.0.starts_with("log-")).all(|(name, f)| now[name] == *f));
}
