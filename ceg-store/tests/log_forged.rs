//! Records, notes and words that the log did not write, each with a checksum that is right. No damage of a disk makes one, for it would have to
//! hit 32 bits by chance: a program that is wrong or somebody who knows the salt can. The log takes nothing from them that it would not say itself, and no
//! number in them makes it panic or read past a file.
mod log_common;
mod other_common;
use ceg_store::{
    log::{Change, Harm, Log, Opening, Settings, PIECES},
    sim::SimFiles,
    types::{At, Position, Put},
    Error,
};
use log_common::{made_again, open, Model, TestRule, SETTINGS};
use other_common::*;
use std::sync::Arc;

const SALT: u64 = 0x5a17;
const LARGE: Settings = Settings { statements: 1 << 20, facts: 1 << 20, ..SETTINGS };
const ONE: &str = "log-00000001";

/// 100 bytes from which the rule reads nothing.
fn text(i: u8) -> Vec<u8> {
    [vec![0; 11], vec![i; 89]].concat()
}

/// A store of three statements and two facts, closed.
fn store() -> (SimFiles, Model) {
    let files = SimFiles::new();
    let (mut log, mut m) = open(&files, LARGE, Model::default()).unwrap().0;
    for i in 1..4 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &text(i) };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    for key in [b"a", b"b"] {
        m.add(&log.change(&[Change { space: 1, key, value: Some(b"value") }], &|s, k| m.fact(s, k)).unwrap());
    }
    (files, m)
}

/// The store with this behind its statements, opened without an index.
fn with_behind(behind: &dyn Fn(u32) -> Vec<u8>) -> (SimFiles, Log<SimFiles>, Opening, usize) {
    let (files, m) = store();
    let b = behind(m.covers.0.offset);
    replace(&files, ONE, &[bytes(&files, ONE), b.clone()].concat());
    let (log, opening) = Log::open(Arc::new(files.clone()), LARGE, Default::default()).unwrap();
    assert_eq!(made_again(&log).unwrap().rows.len(), 3);
    assert_eq!(log.covers().0, m.covers.0);
    (files, log, opening, b.len())
}

/// Behind the last commit stands the end of one that says that it began behind the end of the file.
#[test]
fn an_end_that_names_a_place_behind_the_file_is_cut_off() {
    let (.., opening, len) = with_behind(&|at| end(SALT, 1, at, at + 4000, 1, 9));
    assert_eq!(opening.cut, len as u64);
}

/// The end of a commit says another number of records than there are. So something of it is not there, and it does not count.
#[test]
fn a_commit_with_another_number_of_records_does_not_count() {
    for (says, counts) in [(0, false), (2, false), (1, true)] {
        let (files, m) = store();
        let at = m.covers.0.offset;
        let fields = [&4u64.to_le_bytes()[..], &1u64.to_le_bytes(), &[4; 32], &[4; 32]].concat();
        let statement = Forged { kind: 1, fields: &fields, body: &[4; 100], says: None }.bytes(SALT, 1, at);
        let behind = end(SALT, 1, at + statement.len() as u32, at, says, 5);
        let all = [bytes(&files, ONE), statement, behind].concat();
        replace(&files, ONE, &all);
        let (log, opening) = Log::open(Arc::new(files.clone()), LARGE, Default::default()).unwrap();
        // the sound one shows that it is made as the log makes it
        assert_eq!(opening.cut == 0, counts, "{says} records");
        assert_eq!(made_again(&log).unwrap().rows.len(), if counts { 4 } else { 3 });
    }
}

/// Where the end of the word of a tidying would be stands the end of a commit that began elsewhere. So it was no such word: nothing is
/// said again.
#[test]
fn an_end_of_another_commit_is_no_word_of_a_tidying() {
    for (start, said) in [(8, false), (0, true)] {
        let (files, m) = {
            let files = SimFiles::new();
            let settings = Settings { statements: 2048, ..LARGE };
            let (mut log, mut m) = open(&files, settings, Model::default()).unwrap().0;
            for i in 1..4 {
                let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &[i; 700] };
                m.add(&log.put(&[put], &TestRule).unwrap());
            }
            m.add(&log.erase(&[1; 32], &m.voices(&[1; 32]), &TestRule).unwrap());
            m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
            let put = Put { statement: [9; 32], row: [9; 32], first_held: 1, bytes: &[9; 20] };
            m.add(&log.put(&[put], &TestRule).unwrap());
            (files, m)
        };
        let Position { segment, offset } = m.covers.0;
        let name = format!("log-{segment:08}");
        // 48 bytes of which nothing can be read, as long as that word is
        let behind = [vec![0xFF; 48], end(SALT, segment, offset + 48, offset - start, 1, 9)].concat();
        replace(&files, &name, &[bytes(&files, &name), behind].concat());
        let (log, opening) = Log::open(Arc::new(files.clone()), LARGE, Default::default()).unwrap();
        assert_eq!(opening.cut, 104);
        let end = Position { segment, offset: if said { offset + 104 } else { offset } };
        assert_eq!(log.covers().0, end, "it began {start} before");
        assert_eq!(made_again(&log).unwrap().rows.len(), 4);
    }
}

/// A head that says that its body is longer than the record: there is no record, and the walk says that something cannot be read.
#[test]
fn a_record_whose_body_is_longer_than_itself_is_none() {
    let (files, m) = store();
    let at = m.rows[&2].at;
    let fields = [&2u64.to_le_bytes()[..], &1u64.to_le_bytes(), &[2; 32], &[2; 32]].concat();
    for (says, sound) in [(Some(at.len), false), (Some(u32::MAX), false), (None, true)] {
        let files = SimFiles::from_disk(files.disk(), false);
        let forged = Forged { kind: 1, fields: &fields, body: &text(2), says }.bytes(SALT, 1, at.offset);
        assert_eq!(forged.len(), at.len as usize);
        let mut all = bytes(&files, ONE);
        all[at.offset as usize..][..forged.len()].copy_from_slice(&forged);
        replace(&files, ONE, &all);
        let ((log, m), damage) = open(&files, LARGE, Model::default()).unwrap();
        assert_eq!(m.rows.contains_key(&2), sound);
        let holes: Vec<_> = damage.iter().filter(|d| d.kind == Harm::Hole).map(|d| (d.at, d.len)).collect();
        assert_eq!(holes, if sound { vec![] } else { vec![(at.offset.into(), at.len.into())] });
        assert_eq!(log.statement(at, &[2; 32]).is_ok(), sound);
    }
}

/// The header of a segment with a magic that is not the log's, and a checksum that is right. It is no newer log either: the other copy counts, and
/// without one the header is lost and its records are read all the same.
#[test]
fn a_header_of_something_else_is_no_newer_one() {
    for copies in [&[0][..], &[1], &[0, 1]] {
        let (files, _) = store();
        let mut all = bytes(&files, ONE);
        for copy in copies {
            let h = &mut all[copy * 512..][..48];
            h[..8].copy_from_slice(b"cegzzzz9");
            let crc = crc32fast::hash(&h[..44]);
            h[44..].copy_from_slice(&crc.to_le_bytes());
        }
        replace(&files, ONE, &all);
        let ((_, m), damage) = open(&files, LARGE, Model::default()).unwrap();
        assert_eq!(m.rows.len(), 3);
        assert_eq!(damage.iter().any(|d| d.kind == Harm::Header), copies.len() == 2, "{damage:?}");
    }
}

/// The word of where the facts begin names segment 0 as the lowest. There is none, so it says nothing: no segment is given up for it.
#[test]
fn a_note_that_begins_with_segment_0_removes_nothing() {
    let settings = Settings { facts: 2048, ..LARGE };
    for (lowest, removes) in [(0, false), (1, true)] {
        let files = SimFiles::new();
        let (mut log, mut m) = open(&files, settings, Model::default()).unwrap().0;
        for i in 0..4 {
            m.add(
                &log.change(&[Change { space: 1, key: &[i], value: Some(&[i; 900]) }], &|s, k| m.fact(s, k)).unwrap(),
            );
        }
        drop(log);
        replace(&files, "own-first", &note(b"cegfirst", lowest, 3));
        let ((_, m), damage) = open(&files, settings, Model::default()).unwrap();
        assert_eq!(m.facts.len(), if removes { 2 } else { 4 });
        assert_eq!(files.disk().0.contains_key("own-00000001"), !removes);
        assert!(removes || damage.is_empty(), "{damage:?}");
    }
}

/// Words of how far the log is confirmed that name segment 0: they say nothing, and the open tells that there is none.
#[test]
fn a_word_of_segment_0_is_none() {
    for (segment, lost) in [(0, true), (1, false)] {
        let (files, _) = store();
        let mut all = bytes(&files, "confirmed");
        for place in 0..3 {
            all[place * 512..][..32].copy_from_slice(&word(0, segment, 1024, SALT));
        }
        replace(&files, "confirmed", &all);
        let ((_, m), damage) = open(&files, LARGE, Model::default()).unwrap();
        assert_eq!(m.rows.len(), 3);
        let told = damage.iter().any(|d| d.kind == Harm::Note && d.file == "confirmed" && d.at == 0);
        assert_eq!(told, lost, "{damage:?}");
    }
}

/// What the log knows of a piece says blocks of no length, or of more than there can be.
#[test]
fn a_piece_with_blocks_that_cannot_be_is_damaged() {
    for (block, len, sound) in [(0, 8, false), (0, 0, false), ((1 << 40) + 1, 8, false), (1 << 40, 8, true)] {
        let (files, m) = store();
        let (salt, at) = (SALT.rotate_left(32), m.covers.1.offset);
        let fields = [&PIECES.to_le_bytes()[..], &32u16.to_le_bytes(), &[0; 12], &[5; 32]].concat();
        let crc = crc32fast::hash(b"8 bytes.");
        let value = [&u64::to_le_bytes(len)[..], &u64::to_le_bytes(block), &crc.to_le_bytes()].concat();
        let value = if len == 0 { &value[..16] } else { &value };
        let put = Forged { kind: 2, fields: &fields, body: value, says: None }.bytes(salt, 1, at);
        let end = end(salt, 1, at + put.len() as u32, at, 1, 4);
        let place = At { segment: 1, offset: at, len: put.len() as u32 };
        replace(&files, "own-00000001", &[bytes(&files, "own-00000001"), put, end].concat());
        replace(&files, &format!("bytes/05/{}", "05".repeat(32)), b"8 bytes.");
        let ((log, m), _) = open(&files, LARGE, Model::default()).unwrap();
        assert_eq!(m.fact(PIECES, &[5; 32]).unwrap(), Some(place));
        match sound {
            true => assert_eq!(log.piece_len(place, &[5; 32]).unwrap(), 8),
            false => assert!(matches!(log.piece_len(place, &[5; 32]), Err(Error::Damaged { .. }))),
        }
        if block == 0 {
            assert!(matches!(log.read_piece(place, &[5; 32], 0, 8), Err(Error::Damaged { .. })));
        }
    }
}
