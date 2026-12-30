//! The log without anything going wrong.
mod log_common;
use ceg_store::{
    log::{Change, Log, Settings, Which, PIECES},
    types::{At, Position, Put, Rule},
    Error,
};
use log_common::*;
use std::{collections::BTreeMap, sync::Arc};

/// Every step's answers, the text in the files and an index made again, compared after each step.
#[test]
fn random_steps() {
    let mut seen = BTreeMap::new();
    for seed in 0..60 {
        let mut w = Work::new(Mem::default(), SETTINGS, seed);
        for _ in 0..120 {
            *seen.entry(w.step().unwrap()).or_insert(0) += 1;
            w.check();
        }
    }
    println!("{seen:?}");
    for what in [
        "put",
        "erase",
        "change",
        "put piece",
        "remove piece",
        "begin piece",
        "write piece",
        "finish piece",
        "give up piece",
        "tidy",
        "begin tidying",
        "tidying step",
        "finish tidying",
        "tidy facts",
        "tidy facts",
        "open again",
    ] {
        assert!(seen.get(what).is_some_and(|n| *n > 10), "{what} was hardly tried: {seen:?}");
    }
}

fn put(id: u8, bytes: &[u8]) -> Put<'_> {
    Put { statement: [id; 32], row: [id; 32], first_held: 7, bytes }
}

fn fresh(settings: Settings) -> (Mem, Store) {
    let files = Mem::default();
    let s = open(&files, settings, Model::default()).unwrap().0;
    (files, s)
}

#[test]
fn a_commit_is_one_write_and_one_sync() {
    let (files, (mut log, _)) = fresh(SETTINGS);
    let before = files.ops();
    log.put(&[put(1, b"one"), put(2, b"two"), put(3, b"three")], &TestRule).unwrap();
    let ops = files.trace().split_off(before);
    // and a word of how far it is confirmed, which waits for no sync
    assert!(matches!(&ops[..], [Op::Write(..), Op::Sync(_), Op::Write(word, ..)] if word == "confirmed"), "{ops:?}");
}

#[test]
fn a_commit_never_crosses_a_segment() {
    let (files, (mut log, mut m)) = fresh(SETTINGS);
    for i in 0..40 {
        let from = log.covers().0;
        let c = log.put(&[put(i, &vec![i; 900]), put(i, &vec![i; 400])], &TestRule).unwrap();
        assert_eq!(c.entries[0].at.segment, c.entries[1].at.segment);
        assert_eq!(c.entries[0].at.segment, c.covers.segment);
        assert!(c.covers > from && c.covers.offset <= SETTINGS.statements);
        m.add(&c);
    }
    // one larger than a segment gets its own
    let big = vec![9; 20_000];
    let c = log.put(&[put(99, &big)], &TestRule).unwrap();
    assert_eq!(c.entries[0].at.offset, 1024);
    m.add(&c);
    m.add(&log.put(&[put(100, b"after")], &TestRule).unwrap());
    assert_eq!(m.covers.0.segment, c.covers.segment + 1);
    assert_eq!(log.statement(c.entries[0].at, &[99; 32]).unwrap().bytes.unwrap(), big);
    drop(log);
    let (store, damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert_eq!((store.1, damage), (m, vec![]));
}

/// A statement can have a record's bytes in it. Where the reading must find its way again after damage,
/// it must not take them for a record.
#[test]
fn a_record_inside_a_statement_is_not_one() {
    let (files, (mut log, _)) = fresh(SETTINGS);
    log.put(&[put(1, b"first")], &TestRule).unwrap();
    let image = files.image();
    let copy = &image["log-00000001"][1024..];
    let mut body = vec![0; 16];
    (0..8).for_each(|_| body.extend(copy));
    let c = log.put(&[put(2, &body)], &TestRule).unwrap();
    log.put(&[put(3, b"third")], &TestRule).unwrap();
    drop(log);
    let mut image = files.image();
    image.get_mut("log-00000001").unwrap()[c.entries[0].at.offset as usize + 5] ^= 1;
    let ((log, m), damage) = open(&Mem::from(image), SETTINGS, Model::default()).unwrap();
    assert_eq!(m.rows.keys().copied().collect::<Vec<_>>(), [1, 3]);
    assert_eq!(damage.len(), 1);
    assert_eq!(log.next_number(), 4);
}

#[test]
fn asking_for_what_cannot_be_does_not_stop_the_log() {
    let (_, (mut log, mut m)) = fresh(SETTINGS);
    let c = log.put(&[put(1, b"one"), put(2, b"two")], &TestRule).unwrap();
    m.add(&c);
    let none = |_: u16, _: &[u8]| Ok(None);
    let invalid = |r: ceg_store::Result<_>| assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    invalid(log.erase(&[1; 32], &[c.entries[1].at], &TestRule).map(drop));
    invalid(log.erase(&[1; 32], &[At { segment: 9, offset: 0, len: 9 }], &TestRule).map(drop));
    invalid(log.change(&[Change { space: PIECES, key: b"k", value: None }], &none).map(drop));
    invalid(log.change(&[Change { space: 1, key: &[0; 4097], value: None }], &none).map(drop));
    let wrong = |_: u16, _: &[u8]| Ok(Some(c.entries[0].at));
    invalid(log.change(&[Change { space: 1, key: b"k", value: None }], &wrong).map(drop));
    invalid(log.tidy(1, Position { segment: 1, offset: 1024 }).map(drop));
    invalid(log.tidy(0, Position { segment: 1, offset: 1024 }).map(drop));
    assert!(!log.is_stopped());
    let empty = log.put(&[], &TestRule).unwrap();
    assert_eq!(empty.covers, m.covers.0);
    // a place with another statement in it is not served as this one
    assert!(matches!(log.statement(c.entries[1].at, &[1; 32]), Err(Error::Damaged { .. })));
    m.add(&log.change(&[Change { space: 1, key: &[0; 4096], value: Some(b"v") }], &none).unwrap());
    assert_eq!(content(&(log, m)).unwrap().rows.len(), 2);
}

#[test]
fn a_later_voice_of_an_erased_row_is_kept() {
    let (files, (mut log, mut m)) = fresh(SETTINGS);
    let voice = |n: u8, bytes| Put { statement: [n; 32], row: [7; 32], first_held: 1, bytes };
    m.add(&log.put(&[voice(1, b"one"), voice(2, b"two")], &TestRule).unwrap());
    m.add(&log.erase(&[7; 32], &m.voices(&[7; 32]), &TestRule).unwrap());
    m.add(&log.put(&[voice(3, b"three")], &TestRule).unwrap());
    drop(log);
    let (store, _) = open(&files, SETTINGS, Model::default()).unwrap();
    assert_eq!(store.1, m);
    let c = content(&store).unwrap();
    assert_eq!(c.rows.values().map(|r| r.4.is_some()).collect::<Vec<_>>(), [false, false, true]);
}

#[test]
fn pieces_are_read_in_parts_and_checked() {
    let (files, (mut log, mut m)) = fresh(SETTINGS);
    let mut rng = Rng(1);
    let bytes: Vec<u8> = (0..300_000).map(|_| rng.next() as u8).collect();
    let hash = [0xff; 32];
    m.add(&log.put_whole(&hash, bytes.len() as u64, &mut &bytes[..], &|s, k| m.fact(s, k)).unwrap());
    let at = m.fact(PIECES, &hash).unwrap().unwrap();
    for _ in 0..200 {
        let (from, len) = (rng.below(310_000), rng.below(150_000));
        let want = &bytes[from.min(bytes.len())..(from + len).min(bytes.len())];
        assert!(log.read_piece(at, &hash, from as u64, len).unwrap() == want, "{from} {len}");
    }
    let r = log.put_whole(&hash, 1, &mut &[1u8][..], &|s, k| m.fact(s, k));
    assert!(matches!(r, Err(Error::Invalid(_))));
    // bytes that do not come: nothing is left, and the log goes on
    let r = log.put_whole(&[1; 32], 10, &mut &[1u8][..], &|s, k| m.fact(s, k));
    assert!(matches!(r, Err(Error::Io(_))));
    assert!(!log.is_stopped());
    assert_eq!(files.image().keys().filter(|n| n.starts_with("bytes/")).count(), 1);
    m.add(&log.change(&[Change { space: 1, key: b"k", value: Some(b"v") }], &|_, _| Ok(None)).unwrap());
    drop(log);
    // one wrong bit is found in the block it is in, and only there
    let mut image = files.image();
    image.iter_mut().find(|(n, _)| n.starts_with("bytes/")).unwrap().1[70_000] ^= 4;
    let ((log, _), _) = open(&Mem::from(image), SETTINGS, m).unwrap();
    assert!(log.read_piece(at, &hash, 0, 65_536).unwrap() == bytes[..65_536]);
    let r = log.read_piece(at, &hash, 0, 65_537);
    assert!(matches!(r, Err(Error::Damaged { at: 65_536, .. })), "{r:?}");
}

/// Own facts that change all the time do not fill the disk.
#[test]
fn facts_stay_small() {
    let (files, (mut log, mut m)) = fresh(SETTINGS);
    let latch = vec![7; 500];
    m.add(&log.change(&[Change { space: 1, key: b"latch", value: Some(&latch) }], &|_, _| Ok(None)).unwrap());
    for i in 0..2000u32 {
        let v = i.to_le_bytes().repeat(100);
        let key = [b'k', (i % 3) as u8];
        let c = log.change(&[Change { space: 1, key: &key, value: Some(&v) }], &|s, k| m.fact(s, k)).unwrap();
        m.add(&c);
        let u = log.usage_facts().unwrap();
        if u.whole > 4 * u.live.max(4096) {
            if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap() {
                m.add(&c);
            }
        }
        let size: usize = files.image().iter().filter(|(n, _)| n.starts_with("own")).map(|f| f.1.len()).sum();
        assert!(size < 30_000, "{size} after {i}");
    }
    assert!(!files.image().contains_key("own-00000001"));
    drop(log);
    let (store, damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert_eq!((&store.1, damage), (&m, vec![]));
    assert_eq!(content(&store).unwrap().facts[&(1, b"latch".to_vec())], latch);
}

/// A segment of own facts stays as long as the index would have to read on from it after a power cut.
#[test]
fn a_segment_of_facts_waits_for_the_index() {
    let (files, (mut log, mut m)) = fresh(SETTINGS);
    let mut old = m.clone();
    for i in 0..20u8 {
        let c = [Change { space: 1, key: b"k", value: Some(&[i; 700]) }];
        m.add(&log.change(&c, &|s, k| m.fact(s, k)).unwrap());
        if i == 1 {
            old = m.clone();
        }
    }
    assert!(old.covers.1.segment == 1 && m.covers.1.segment > 3);
    assert!(log.tidy_facts(old.covers.1, &|s, k| m.fact(s, k), false).unwrap().is_none());
    assert!(files.image().contains_key("own-00000001"));
    let (_, found) = Log::open(Arc::new(Mem::from(files.image())), SETTINGS, old.covers).unwrap();
    assert!(found.index_fits);
    _ = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap();
    assert!(!files.image().contains_key("own-00000001"));
}

/// Tidying gives back what erasing left, and every answer stays.
#[test]
fn tidying_gives_room_back() {
    let (files, (mut log, mut m)) = fresh(Settings { statements: 100_000, ..SETTINGS });
    for i in 0..100 {
        m.add(&log.put(&[put(i, &Work::<Mem>::statement(&mut Rng(i.into())).repeat(3))], &TestRule).unwrap());
        if i > 0 && i % 10 != 0 {
            m.add(&log.erase(&[i; 32], &m.voices(&[i; 32]), &TestRule).unwrap());
        }
    }
    assert!(log.segments() > 1);
    let before = log.usage(1).unwrap();
    m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
    let after = log.usage(1).unwrap();
    println!("{before:?} {after:?}");
    assert_eq!((after.whole, after.live), (before.live, before.live));
    assert!(after.whole * 3 < before.whole * 2);
    assert!(log.tidy(1, m.covers.0).unwrap().is_none(), "there is nothing more to gain");
    same(&made_again(&log).unwrap(), &m);
    assert_eq!(files.image().keys().filter(|n| n.starts_with("log-00000001")).count(), 1);
    content(&(log, m)).unwrap();
}

/// One more commit, of two statements: where the second of them begins, and the end record.
fn log_of_two(files: &Mem) -> [Position; 2] {
    let mut log = Log::open(Arc::new(files.clone()), SETTINGS, Default::default()).unwrap().0;
    let c = log.put(&[put(2, &[2; 100]), put(3, &[3; 100])], &TestRule).unwrap();
    let at = c.entries[1].at;
    let end = Position { segment: at.segment, offset: at.offset + at.len };
    assert_eq!(c.covers, Position { offset: end.offset + 56, ..end });
    [Position { offset: at.offset, ..end }, end]
}

/// An index of another log, or one that says more than the log has, is not believed.
#[test]
fn an_index_that_does_not_fit() {
    let (files, (mut log, _)) = fresh(SETTINGS);
    let c = log.put(&[put(1, &[1; 500])], &TestRule).unwrap();
    drop(log);
    // each time the same files: an open that is told of more than there is goes on in a new segment
    let fits = |p: Position| {
        let files = Mem::from(files.image());
        Log::open(Arc::new(files), SETTINGS, (p, Position::default())).unwrap().1.index_fits
    };
    assert!(fits(c.covers) && fits(Position::default()));
    let at = |segment, offset| Position { segment, offset };
    for p in [at(1, 1032), at(1, 1033), at(1, 8), at(1, c.covers.offset + 8), at(2, 1024), at(9, 0)] {
        assert!(!fits(p), "{p:?}");
    }
    // between the two records of one commit, and before its end record
    let two = log_of_two(&files);
    for p in two {
        assert!(!fits(p), "{p:?}");
    }
    // the log is gone and the index says that there was one
    let r = Log::open(Arc::new(Mem::default()), SETTINGS, (c.covers, Position::default()));
    assert!(matches!(r.map(drop), Err(Error::Lost { log: Which::Statements })));
}

/// The rule of the tests, so that a test of the tests is not needed: it reads something.
#[test]
fn the_rule_reads() {
    let r = TestRule.read(&[2, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!((r.names.len(), r.keys.len(), r.room.map(|r| r.1)), (2, 3, Some(1)));
}

/// A piece that is removed is overwritten, then cut to nothing, each synced, and only then deleted.
#[test]
fn a_removed_piece_is_overwritten_first() {
    let (files, (mut log, mut m)) = fresh(SETTINGS);
    let bytes = vec![7; 100_000];
    m.add(&log.put_whole(&[0xab; 32], 100_000, &mut &bytes[..], &|s, k| m.fact(s, k)).unwrap());
    let name = format!("bytes/ab/{}", "ab".repeat(32));
    assert_eq!(files.image()[&name], bytes);
    let before = files.ops();
    m.add(&log.remove_piece(&[0xab; 32], &|s, k| m.fact(s, k)).unwrap());
    let mut covered = 0;
    let ops: Vec<&str> = files.trace()[before..]
        .iter()
        .filter_map(|op| match op {
            Op::Write(n, at, b) if *n == name => {
                assert!(*at == covered && b.iter().all(|b| *b == 0));
                covered += b.len() as u64;
                None
            }
            Op::Sync(n) if *n == name => Some("sync"),
            Op::Truncate(n, 0) if *n == name => Some("cut"),
            Op::Delete(n) if *n == name => Some("delete"),
            _ => None,
        })
        .collect();
    assert_eq!((covered, &ops[..]), (100_000, &["sync", "cut", "sync", "delete"][..]));
}

/// Other commits go on while a piece is written; a piece is one only when it is finished.
#[test]
fn a_piece_in_steps() {
    let (files, (mut log, mut m)) = fresh(SETTINGS);
    let mut rng = Rng(3);
    let bytes: Vec<u8> = (0..200_000).map(|_| rng.next() as u8).collect();
    let hash = [5; 32];
    let invalid = |r: ceg_store::Result<_>| assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    let (mut w, c) = log.begin(&hash, 200_000, &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
    // nobody else may write it
    invalid(log.begin(&hash, 9, &|s, k| m.fact(s, k)).map(drop));
    invalid(log.put_whole(&hash, 1, &mut &[1u8][..], &|s, k| m.fact(s, k)).map(drop));
    let mut at = 0;
    while w.missing() > 0 {
        invalid(log.finish_piece(&mut w, &|s, k| m.fact(s, k)).map(drop));
        assert!(m.fact(PIECES, &hash).unwrap().is_none());
        let n = (1 + rng.below(40_000)).min(w.missing() as usize);
        let before = files.ops();
        w.write(&bytes[at..at + n]).unwrap();
        assert_eq!(files.ops() - before, 1, "only its own file");
        at += n;
        // its fact moves with the others while they are tidied
        m.add(&log.change(&[Change { space: 1, key: b"k", value: Some(&[1; 900]) }], &|s, k| m.fact(s, k)).unwrap());
        if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap() {
            m.add(&c);
        }
    }
    assert!(!files.image().contains_key("own-00000001"), "it was tidied");
    invalid(w.write(&[1]));
    w.sync().unwrap();
    let before = files.ops();
    m.add(&log.finish_piece(&mut w, &|s, k| m.fact(s, k)).unwrap());
    let ops = files.trace().split_off(before);
    assert!(ops.iter().all(|o| !matches!(o, Op::Sync(n) if n.starts_with("bytes"))), "the log does not wait");
    invalid(log.finish_piece(&mut w, &|s, k| m.fact(s, k)).map(drop));
    let at = m.fact(PIECES, &hash).unwrap().unwrap();
    assert!(log.read_piece(at, &hash, 0, 300_000).unwrap() == bytes);

    // a writer whose file was removed, and begun anew by another, finishes nothing
    let (mut old, c) = log.begin(&[6; 32], 0, &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
    m.add(&log.remove_piece(&[6; 32], &|s, k| m.fact(s, k)).unwrap());
    invalid(log.finish_piece(&mut old, &|s, k| m.fact(s, k)).map(drop));
    let (new, c) = log.begin(&[6; 32], 0, &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
    invalid(log.finish_piece(&mut old, &|s, k| m.fact(s, k)).map(drop));
    invalid(log.give_up_piece(old, &|s, k| m.fact(s, k)).map(drop));
    // nor in another log, where the same piece was begun at the same place
    let (mut one, mut two) = (fresh(SETTINGS).1, fresh(SETTINGS).1);
    let (mut w, _) = one.0.begin(&hash, 0, &|_, _| Ok(None)).unwrap();
    two.1.add(&two.0.begin(&hash, 0, &|_, _| Ok(None)).unwrap().1);
    invalid(two.0.finish_piece(&mut w, &|s, k| two.1.fact(s, k)).map(drop));

    drop(log);
    let ((mut log, m), _) = open(&files, SETTINGS, m).unwrap();
    let mut new = new;
    invalid(log.finish_piece(&mut new, &|s, k| m.fact(s, k)).map(drop));
    assert_eq!(files.image().keys().filter(|n| n.starts_with("bytes")).count(), 1);
}

/// A disk that fills up under a writer ends that piece and not the log.
#[test]
fn no_room_for_a_piece() {
    let (files, (mut log, mut m)) = fresh(SETTINGS);
    let (mut w, c) = log.begin(&[5; 32], 100, &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
    w.write(&[1; 50]).unwrap();
    files.fail(Fault::Full, 0);
    assert!(matches!(w.write(&[1; 50]), Err(Error::Full)));
    assert!(files.heal());
    assert!(matches!(w.write(&[1; 50]), Err(Error::Stopped)));
    assert!(matches!(w.sync(), Err(Error::Stopped)));
    assert!(!log.is_stopped());
    m.add(&log.give_up_piece(w, &|s, k| m.fact(s, k)).unwrap());
    assert!(files.image().keys().all(|n| !n.starts_with("bytes")));
    m.add(&log.put_whole(&[5; 32], 1, &mut &[1u8][..], &|s, k| m.fact(s, k)).unwrap());
    assert_eq!(content(&(log, m)).unwrap().pieces.len(), 1);
}

/// A disk that a piece has filled: nothing else fits, not even the record that it goes. Giving it up and
/// removing it work all the same and do not stop the log; and wherever the power is cut meanwhile, nothing
/// that was confirmed before is lost and nothing of the piece is left once it is gone.
#[test]
fn a_disk_the_piece_filled() {
    use ceg_store::sim::{Rng as SimRng, SimFiles};
    let bytes = text(&mut Rng(1), 5000);
    let hash = [5; 32];
    // so much is in the own segment before: with much, the record needs a new segment
    for (fill, kind) in (0..12).flat_map(|n| [(n * 260, "give up"), (n * 260, "remove"), (n * 260, "drop")]) {
        let what = format!("{kind} after {fill}");
        let files = SimFiles::new();
        let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
        let v = vec![b'v'; fill];
        m.add(&log.change(&[Change { space: 1, key: b"k", value: Some(&v) }], &|s, k| m.fact(s, k)).unwrap());
        let (mut w, c) = log.begin(&hash, 5000, &|s, k| m.fact(s, k)).unwrap();
        m.add(&c);
        w.write(&bytes).unwrap();
        if kind == "remove" {
            m.add(&log.finish_piece(&mut w, &|s, k| m.fact(s, k)).unwrap());
        }
        let before = m.clone();
        let from = files.record().len();
        for free in [0, 100] {
            files.set_free(Some(free));
            // others see that it is full
            assert!(!log.is_stopped());
        }
        let gone = match kind {
            "give up" => log.give_up_piece(w, &|s, k| m.fact(s, k)),
            _ => {
                drop(w);
                log.remove_piece(&hash, &|s, k| m.fact(s, k))
            }
        };
        m.add(&gone.unwrap_or_else(|e| panic!("{what}: {e}")));
        assert!(!log.is_stopped());
        let c = content(&(log, m.clone())).unwrap();
        assert!(c.pieces.is_empty() && c.facts[&(1, b"k".to_vec())] == v, "{what}");
        assert_eq!(left_over(&files.now(), &c), None, "{what}");

        let (record, mut others) = (files.record(), Others::than(files.disk()));
        for after in from..=record.len() {
            for variant in 0..6 {
                let disk = record.disk(after, variant, &mut SimRng(after as u64 * 31 + variant));
                others.see(&disk);
                let files = SimFiles::from_disk(disk, false);
                let ((mut log, mut now), _) = open(&files, SETTINGS, before.clone()).unwrap();
                assert_eq!(log.fact(now.fact(1, b"k").unwrap().unwrap(), 1, b"k").unwrap(), v);
                if let Some(at) = now.fact(PIECES, &hash).unwrap() {
                    // whole, or nothing of it and "damaged"; and then it can be removed
                    match log.read_piece(at, &hash, 0, 5000) {
                        Ok(b) => assert_eq!(b, bytes),
                        Err(Error::Damaged { .. }) => assert_eq!(kind, "remove"),
                        Err(e) => panic!("{what}: {e}"),
                    }
                    now.add(&log.remove_piece(&hash, &|s, k| now.fact(s, k)).unwrap());
                }
                let c = content(&(log, now)).unwrap();
                assert_eq!(left_over(&files.now(), &c), None, "{what}, cut after {after}");
            }
        }
        assert!(others.n > 10, "{what}: {}", others.n);
    }
}

/// What did not fit is gone from the files at once: the log goes on behind its last commit, and neither the
/// rest of a record nor the beginning of a new segment is left to be read later.
#[test]
fn nothing_is_left_of_what_did_not_fit() {
    use ceg_store::sim::SimFiles;
    let hash = [5; 32];
    let mut tried_twice = 0;
    for (fill, free) in (0..300).step_by(8).flat_map(|fill| (0..500).step_by(40).map(move |free| (2300 + fill, free))) {
        let files = SimFiles::new();
        let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
        m.add(&log.change(&[Change { space: 1, key: b"k", value: Some(&vec![1; fill]) }], &|_, _| Ok(None)).unwrap());
        m.add(&log.put_whole(&hash, 5000, &mut &[2; 5000][..], &|s, k| m.fact(s, k)).unwrap());
        (log, m) = without_reserve(&files, SETTINGS, (log, m));
        files.set_free(Some(free as u64));
        let c = log.remove_piece(&hash, &|s, k| m.fact(s, k)).unwrap();
        // two facts are told of if there was room, and one if not
        tried_twice += usize::from(c.facts.len() == 1);
        m.add(&c);
        files.set_free(None);
        let end = m.covers.1;
        let now = files.now();
        assert_eq!(now[&format!("own-{:08}", end.segment)].len(), end.offset as usize, "{fill} {free}");
        assert!(now.get(&format!("own-{:08}", end.segment + 1)).is_none_or(Vec::is_empty), "{fill} {free}");
        same(&made_again(&log).unwrap(), &m);
    }
    assert!(tried_twice > 100, "{tried_twice}");
}
