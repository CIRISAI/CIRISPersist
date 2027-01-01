//! One voice of a row is erased and the others stay, whatever happens to the record that says so.
mod log_common;
use ceg_store::{
    index::MemoryIndex,
    log::Settings,
    store::{Store as TheStore, Text},
    types::{Id, Put},
    Error,
};
use log_common::*;
use std::sync::Arc;

const ROW: Id = [1; 32];

fn text(i: u8) -> Vec<u8> {
    [&[0; 11][..], format!("the text of voice {i:03}").as_bytes(), &[i; 300]].concat()
}

/// Voices 1 to 3 of one row, another row between them, and `after` more of that one behind.
fn four(after: u8) -> (Mem, Store) {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    for (i, row) in [(1, ROW), (2, ROW), (9, [9; 32]), (3, ROW)] {
        put(&mut s, i, row);
    }
    let e = s.1.rows[&2].clone();
    s.1.add(&s.0.erase_voice(&ROW, 2, e.at, &TestRule).unwrap());
    (0..after).for_each(|i| put(&mut s, 10 + i, [9; 32]));
    (files, s)
}

fn put((log, m): &mut Store, i: u8, row: Id) {
    let put = Put { statement: [i; 32], row, first_held: 1, bytes: &text(i) };
    m.add(&log.put(&[put], &TestRule).unwrap());
}

fn is_there(files: &Image, i: u8) -> bool {
    let tag = format!("the text of voice {i:03}");
    files.values().any(|f| f.windows(tag.len()).any(|w| w == tag.as_bytes()))
}

/// Voice 2 is erased and is in no file, and 1 and 3 are whole, in the log and by the index.
fn only_the_second(files: &Mem, (log, m): &Store, what: &str) {
    assert!(m.erased.iter().eq([&2]), "{what}: {:?}", m.erased);
    for (n, i) in [(1, 1), (2, 2), (4, 3)] {
        let read = log.statement(m.rows[&n].at, &[i; 32]).unwrap().bytes;
        assert_eq!(read, (i != 2).then(|| text(i)), "{what}: voice {i}");
    }
    assert!(!is_there(&files.image(), 2) && is_there(&files.image(), 3), "{what}");
}

#[test]
fn the_others_stay() {
    let (files, mut s) = four(20);
    only_the_second(&files, &s, "at once");
    let reading = s.1.rows[&2].reading.clone();
    let kept = s.1.clone();
    drop(s);
    s = open(&files, SETTINGS, kept).unwrap().0;
    only_the_second(&files, &s, "opened again");
    drop(s);
    s = open(&files, SETTINGS, Model::default()).unwrap().0;
    only_the_second(&files, &s, "from nothing");
    assert_eq!(s.1.rows[&2].reading, reading);
    // twice is once, and it goes with a tidying
    let at = s.1.rows[&2].at;
    s.1.add(&s.0.erase_voice(&ROW, 2, at, &TestRule).unwrap());
    let c = s.0.tidy(1, s.1.covers.0).unwrap().unwrap();
    s.1.add(&c);
    only_the_second(&files, &s, "tidied");
    drop(s);
    s = open(&files, SETTINGS, Model::default()).unwrap().0;
    only_the_second(&files, &s, "tidied, from nothing");
    // the row takes the rest with it
    s.1.add(&s.0.erase(&ROW, &s.1.voices(&ROW), &TestRule).unwrap());
    assert_eq!(s.1.erased.iter().copied().collect::<Vec<_>>(), [1, 2, 4]);
    assert!(!is_there(&files.image(), 1) && !is_there(&files.image(), 3));
}

/// The same statement is there twice, and one of the two is erased.
#[test]
fn one_of_two_copies() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    (0..2).for_each(|_| put(&mut s, 5, ROW));
    let at = s.1.rows[&2].at;
    s.1.add(&s.0.erase_voice(&ROW, 2, at, &TestRule).unwrap());
    for index in [s.1.clone(), Model::default()] {
        let (log, m) = open(&Mem::from(files.image()), SETTINGS, index).unwrap().0;
        assert_eq!(log.statement(m.rows[&1].at, &[5; 32]).unwrap().bytes, Some(text(5)));
        assert_eq!(log.statement(m.rows[&2].at, &[5; 32]).unwrap().bytes, None);
    }
    // a number that is not at that place
    let wrong = s.0.erase_voice(&ROW, 1, at, &TestRule);
    assert!(matches!(wrong, Err(Error::Invalid(_))), "{:?}", wrong.map(drop));
}

/// The record of the erasure is damaged, in the middle of the log or as its last commit: every bit of it. The voice
/// says itself that it is erased, and nothing makes the others erased.
#[test]
fn the_record_is_damaged() {
    for after in [0, 3] {
        let (files, (log, m)) = four(after);
        drop(log);
        let whole = files.image();
        // behind the third voice, and the end of its commit
        let from = (m.rows[&4].at.offset + m.rows[&4].at.len) as usize + 56;
        let segment = format!("log-{:08}", m.rows[&4].at.segment);
        for at in from..from + 160 {
            let mut image = whole.clone();
            image.get_mut(&segment).unwrap()[at] ^= 1 << (at % 8);
            let files = Mem::from(image);
            let (s, _) = open(&files, SETTINGS, Model::default()).unwrap();
            only_the_second(&files, &s, &format!("{after} after it, byte {at}"));
            drop(s);
            let (s, _) = open(&files, SETTINGS, Model::default()).unwrap();
            only_the_second(&files, &s, &format!("{after} after it, byte {at}, once more"));
        }
    }
}

/// How many records of an erased voice there are.
fn records(files: &Image) -> usize {
    files.values().map(|f| f.chunks(8).filter(|b| b.starts_with(&[0xce, 5, 0, 0])).count()).sum()
}

/// The record of the last erasure is damaged and is written once more; that of the one before it is there and is not.
#[test]
fn only_what_is_lost_is_said_again() {
    let (files, mut s) = four(1);
    let e = s.1.rows[&4].clone();
    let at = s.1.covers.0;
    let before = files.image()["confirmed"].clone();
    s.1.add(&s.0.erase_voice(&ROW, 4, e.at, &TestRule).unwrap());
    drop(s);
    let mut image = files.image();
    assert_eq!(records(&image), 2);
    image.get_mut(&format!("log-{:08}", at.segment)).unwrap()[at.offset as usize + 50] ^= 1;
    // The log has noted that it was confirmed: it stays as it is. Without that word the voices say it, too.
    for (words, records_then) in [(true, 1), (false, 2)] {
        let mut image = image.clone();
        if !words {
            image.insert("confirmed".into(), before.clone());
        }
        let files = Mem::from(image);
        for _ in 0..2 {
            let (s, _) = open(&files, SETTINGS, Model::default()).unwrap();
            assert!(s.1.erased.iter().eq([&2, &4]));
            assert_eq!(records(&files.image()), records_then);
        }
    }
}

/// A row is erased, the record of that is damaged, and so is one of its voices with its mark. Nobody can say of that
/// one whether it was erased; as another one of its row was, it is.
#[test]
fn a_damaged_mark_beside_an_erased_voice() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    [1, 2].into_iter().for_each(|i| put(&mut s, i, ROW));
    let from = s.1.covers.0;
    s.1.add(&s.0.erase(&ROW, &s.1.voices(&ROW), &TestRule).unwrap());
    put(&mut s, 9, [9; 32]);
    drop(s.0);
    let mut image = files.image();
    let f = image.get_mut("log-00000001").unwrap();
    f[from.offset as usize + 50] ^= 1;
    f[s.1.rows[&2].at.offset as usize + 25] ^= 1;
    let (_, m) = open(&Mem::from(image), SETTINGS, Model::default()).unwrap().0;
    assert!(m.erased.iter().eq([&1, &2]), "{:?}", m.erased);
}

/// A store that reads its log again into its index joins commits: an erased voice is not dropped.
#[test]
fn a_store_that_reads_its_log_again() {
    let (files, s) = four(3);
    drop(s);
    let settings = ceg_store::store::Settings { log: Settings { ..SETTINGS }, ..Default::default() };
    let (s, _) = TheStore::open(Arc::new(files), || Ok(MemoryIndex::new()), TestRule, settings).unwrap();
    let index = s.voices(&ROW).unwrap();
    // the text says it by itself; the index has it from the walk alone
    assert_eq!(index.iter().map(|held| held.erased).collect::<Vec<_>>(), [false, true, false]);
    let texts: Vec<_> = s.row(&ROW).unwrap().into_iter().map(|v| v.text).collect();
    assert_eq!(texts, [Text::Whole(text(1)), Text::Erased, Text::Whole(text(3))]);
}
