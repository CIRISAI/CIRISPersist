//! What no index can name is in no file: nobody could erase it.
mod log_common;
use ceg_store::{
    log::{Change, Settings},
    types::{Id, Position, Put},
    Error,
};
use log_common::*;

fn text(i: u8) -> Vec<u8> {
    [&[0; 11][..], format!("the text of row {i:03}").as_bytes(), &[i; 700]].concat()
}

fn is_there(files: &Image, i: u8) -> bool {
    let tag = format!("the text of row {i:03}");
    files.values().any(|f| f.windows(tag.len()).any(|w| w == tag.as_bytes()))
}

/// Rows 0 to 13 in three segments, and a fact.
fn full() -> (Mem, Model) {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 0..14 {
        m.add(
            &log.put(&[Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &text(i) }], &TestRule).unwrap(),
        );
    }
    m.add(&log.change(&[Change { space: 1, key: b"a", value: Some(b"b") }], &|_, _| Ok(None)).unwrap());
    assert_eq!(m.covers.0.segment, 3);
    (files, m)
}

fn file(p: ceg_store::types::At) -> String {
    format!("log-{:08}", p.segment)
}

/// A head has one wrong bit and the index is gone. The open tells of it and the text is in no file, in the first
/// segment and in the last. With the index the row can still be erased, and is not touched before that.
#[test]
fn a_damaged_head_takes_its_text_with_it() {
    let (files, m) = full();
    let last = *m.rows.keys().max().unwrap();
    for n in [2, last - 1] {
        let (at, i) = (m.rows[&n].at, n as u8 - 1);
        let mut image = files.image();
        image.get_mut(&file(at)).unwrap()[at.offset as usize + 60] ^= 1;
        let kept = Mem::from(image.clone());
        let mut s = open(&kept, SETTINGS, m.clone()).unwrap().0;
        assert!(is_there(&kept.image(), i));
        s.1.add(&s.0.erase(&[i; 32], &[at], &TestRule).unwrap());
        assert!(!is_there(&kept.image(), i));
        let files = Mem::from(image);
        for time in 0..2 {
            let ((log, now), damage) = open(&files, SETTINGS, Model::default()).unwrap();
            assert!(damage.iter().any(|d| d.file == file(at) && d.at == at.offset.into()), "{time}: {damage:?}");
            assert_eq!(now.rows.len(), 13, "{time}");
            assert!(now.rows.values().all(|e| log.statement(e.at, &e.statement).is_ok()));
            assert!(!is_there(&files.image(), i) && is_there(&files.image(), i - 1), "{time}");
        }
    }
}

/// The checksum of a head, as this program makes it. It is said here once more, so that a record of another kind can
/// be made.
fn seal(f: &mut [u8], at: usize, segment: u32, kind: u8) {
    let head = u32::from_le_bytes(f[at + 8..at + 12].try_into().unwrap()) as usize;
    let salt = f[24..32].to_vec();
    f[at + 1] = kind;
    let h = &f[at..at + head];
    let parts = [&salt[..], &segment.to_le_bytes(), &(at as u32).to_le_bytes(), &h[..20], &h[40..]].concat();
    let crc = crc32fast::hash(&parts);
    f[at + 20..at + 24].copy_from_slice(&crc.to_le_bytes());
}

/// A record of a kind that this program does not know was written by a newer one. It is told of, and stays as it is.
#[test]
fn a_record_of_a_newer_kind_stays() {
    let (files, m) = full();
    let mut image = files.image();
    let at = m.rows[&2].at;
    let f = image.get_mut(&file(at)).unwrap();
    let same = f.clone();
    seal(f, at.offset as usize, at.segment, 1);
    assert_eq!(*f, same, "the checksum is made as the log makes it");
    seal(f, at.offset as usize, at.segment, 200);
    let files = Mem::from(image.clone());
    for _ in 0..2 {
        let ((mut log, now), damage) = open(&files, SETTINGS, Model::default()).unwrap();
        assert!(damage.iter().any(|d| d.at == at.offset.into()), "{damage:?}");
        assert_eq!(now.rows.len(), 13);
        assert_eq!(files.image()[&file(at)], image[&file(at)]);
        // nor is it left out by a tidying
        let c = log.erase(&[2; 32], &now.voices(&[2; 32]), &TestRule).unwrap();
        assert!(matches!(log.tidy(1, c.covers), Err(Error::Damaged { .. })));
        image = files.image();
    }
}

/// The last file is one of another log. Its salt is taken for that of all, so nothing else can be read; but the files
/// say themselves that they have another one, and are left as they are.
#[test]
fn a_file_of_another_log_costs_no_text() {
    let (files, m) = full();
    let other = Mem::default();
    let settings = Settings { salt: Some(99), ..SETTINGS };
    let (mut log, _) = open(&other, settings, Model::default()).unwrap().0;
    for i in 100..114 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &text(i) };
        log.put(&[put], &TestRule).unwrap();
    }
    drop(log);
    let mut image = files.image();
    image.insert("log-00000003".into(), other.image()["log-00000003"].clone());
    let files = Mem::from(image);
    let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert!(s.1.rows.values().all(|e| e.row[0] >= 100) && !damage.is_empty());
    let early = m.rows.values().filter(|e| e.at.segment < 3).map(|e| e.row);
    assert!(early.map(|row: Id| row[0]).all(|i| is_there(&files.image(), i)));
}

/// A log is lost and begun anew: all of its files go, sound or not, and what comes back later goes again.
#[test]
fn nothing_stays_of_a_lost_log() {
    let (files, _) = full();
    let mut image = files.image();
    for n in 1..=3 {
        image.get_mut(&format!("log-{n:08}")).unwrap()[..1024].fill(0);
    }
    image.get_mut("own-00000001").unwrap()[..1024].fill(0);
    let (old, files) = (image.clone(), Mem::from(image));
    let refused = open(&files, SETTINGS, Model::default()).map(drop);
    assert!(refused.is_err() && files.image() == old, "a refusal changes nothing");
    let word = Settings { begin_lost_anew: true, ..SETTINGS };
    let (mut s, damage) = open(&files, word, Model::default()).unwrap();
    assert!(damage.iter().any(|d| d.file.starts_with("log-")) && damage.iter().any(|d| d.file.starts_with("own-")));
    assert!((0..14).all(|i| !is_there(&files.image(), i)));
    s.1.add(
        &s.0.put(&[Put { statement: [77; 32], row: [77; 32], first_held: 1, bytes: &text(77) }], &TestRule).unwrap(),
    );
    drop(s);
    // a power cut brings the deleted files back
    let mut image = files.image();
    for (name, f) in old.iter().filter(|f| f.0.starts_with("log-") || f.0.starts_with("own-0")) {
        assert!(image.insert(name.clone(), f.clone()).is_none(), "{name}");
    }
    let files = Mem::from(image);
    let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert_eq!((s.1.rows.len(), &damage[..]), (1, &[][..]));
    assert!((0..14).all(|i| !is_there(&files.image(), i)) && is_there(&files.image(), 77));
}

/// With the index kept nothing before its place is read, but each file has to be there.
#[test]
fn a_lost_file_is_told_of_with_the_index_kept() {
    let (files, m) = full();
    for n in 1..=2 {
        let mut image = files.image();
        image.remove(&format!("log-{n:08}")).unwrap();
        let (s, damage) = open(&Mem::from(image), SETTINGS, m.clone()).unwrap();
        assert_eq!(s.1.rows.len(), 14);
        assert_eq!(damage.iter().map(|d| &d.file[..]).collect::<Vec<_>>(), [format!("log-{n:08}")]);
    }
    assert!(m.covers > (Position::default(), Position::default()));
}
