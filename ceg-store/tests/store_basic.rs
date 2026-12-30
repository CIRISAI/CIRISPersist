//! What the store answers, what it does not do, and what several threads may do with it at once.
mod store_common;
use ceg_store::{
    index::MemoryIndex,
    log::{Change, LOOSE, PIECES},
    sim::{harness::Found, SimFiles},
    store::Text,
    types::{Id, Put},
    Error,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use store_common::*;

fn put(statement: u64, row: u64, bytes: &[u8]) -> Put<'_> {
    Put { statement: id(100 + statement), row: id(row), first_held: 7, bytes }
}

fn texts(voices: Vec<ceg_store::store::Voice>) -> Vec<Text> {
    voices.into_iter().map(|v| v.text).collect()
}

fn kept(put: ceg_store::Result<Vec<ceg_store::store::Kept>>) -> Vec<(u64, bool)> {
    put.unwrap().iter().map(|k| (k.number, k.new)).collect()
}

#[test]
fn every_read_of_the_design() {
    let files = SimFiles::new();
    let (s, opening) = open(&files).unwrap();
    assert_eq!(opening, Default::default());
    // row 1 names 2 and 3, under keys 4 and 5, in room 1 with family 256
    let (a, b, c) = (
        statement(&[2, 3], &[4, 5], 1, 2, b"the first"),
        statement(&[1], &[4], 1, 1, b"the second"),
        statement(&[], &[], 2, 2, b"a second voice"),
    );
    assert_eq!(kept(s.put(&[put(1, 1, &a)])), [(1, true)]);
    assert_eq!(kept(s.put(&[put(2, 2, &b), put(3, 1, &c)])), [(2, true), (3, true)]);
    let numbers = |held: Vec<ceg_store::types::Held>| held.iter().map(|h| h.number).collect::<Vec<_>>();
    for reopened in [false, true] {
        let again = reopened.then(|| open(&SimFiles::from_disk(files.disk(), false)).unwrap().0);
        let s = again.as_ref().unwrap_or(&s);
        assert_eq!(texts(s.row(&id(1)).unwrap()), [Text::Whole(a.clone()), Text::Whole(c.clone())]);
        assert!(s.row(&id(9)).unwrap().is_empty());
        let held = s.held(&id(102)).unwrap().unwrap();
        assert_eq!((held.number, held.row, held.first_held, held.erased), (2, id(2), 7, false));
        assert_eq!(s.held(&id(9)).unwrap(), None);
        assert_eq!(s.statement(&id(102)).unwrap().unwrap().text, Text::Whole(b.clone()));
        assert_eq!(numbers(s.namers(&id(1), 9).unwrap()), [2]);
        assert_eq!(numbers(s.under(&key(4), 9).unwrap()), [2, 1]);
        assert_eq!(numbers(s.under(&key(4), 1).unwrap()), [2]);
        assert!(s.under(&key(4), 0).unwrap().is_empty());
        assert_eq!(numbers(s.room(&key(1), &[1, 256]).unwrap()), [1, 2]);
        assert_eq!(numbers(s.room(&key(1), &[256]).unwrap()), [1]);
        assert_eq!(numbers(s.feed(1, 9).unwrap()), [2, 3]);
        assert_eq!(numbers(s.feed(0, 2).unwrap()), [1, 2]);
        assert_eq!(s.rows_from(&[0; 32], 9).unwrap(), [id(1), id(2)]);
        assert_eq!(s.rows_from(&id(2), 9).unwrap(), [id(2)]);
        assert_eq!(numbers(s.waiting(&id(3)).unwrap()), [1]);
        assert!(s.waiting(&id(2)).unwrap().is_empty());
    }
}

/// The lists in order of an id, page by page, and the newest statement.
#[test]
fn pages_in_order_of_an_id() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    assert_eq!((s.newest().unwrap(), s.statements_from(&[0; 32], 9).unwrap()), (None, vec![]));
    let under = |keys: &[u8]| statement(&[], keys, 0, 0, b"text");
    let all =
        [(1, 7, under(&[4])), (2, 3, under(&[4, 5])), (3, 5, under(&[5])), (4, 3, under(&[])), (5, 1, under(&[5]))];
    all.iter().for_each(|(n, row, b)| _ = s.put(&[put(*n, *row, b)]).unwrap());
    let rows = |s: &Sim, keys: &[u64], after: Option<u64>, limit| -> Vec<Id> {
        let keys: Vec<_> = keys.iter().map(|k| key(*k)).collect();
        s.rows_under(&keys, after.map(id).as_ref(), limit).unwrap()
    };
    for reopened in [false, true] {
        let again = reopened.then(|| open(&SimFiles::from_disk(files.disk(), false)).unwrap().0);
        let s = again.as_ref().unwrap_or(&s);
        assert_eq!(rows(s, &[4], None, 9), [id(3), id(7)]);
        // under several keys each row once, and a page goes on after the last id of the one before
        assert_eq!(rows(s, &[4, 5, 4], None, 2), [id(1), id(3)]);
        assert_eq!(rows(s, &[4, 5], Some(3), 2), [id(5), id(7)]);
        assert!(rows(s, &[4, 5], Some(7), 2).is_empty());
        // the id a page goes on after need not be a row's
        assert_eq!(rows(s, &[4, 5], Some(4), 1), [id(5)]);
        assert_eq!((rows(s, &[], None, 9), rows(s, &[6], None, 9), rows(s, &[4], None, 0)), (vec![], vec![], vec![]));
        assert_eq!(s.statements_from(&id(102), 2).unwrap(), [id(102), id(103)]);
        assert_eq!(s.newest().unwrap().unwrap().statement, id(105));
    }
    // row 3 has two voices, of which one is under the keys; erased, the row is in no such list
    s.erase(&id(3)).unwrap();
    s.erase(&id(1)).unwrap();
    assert_eq!(rows(&s, &[4, 5], None, 9), [id(5), id(7)]);
    assert_eq!(s.statements_from(&[0; 32], 9).unwrap(), [id(101), id(103)]);
    let newest = s.newest().unwrap().unwrap();
    assert_eq!((newest.number, newest.erased), (5, true));
    // put again it is back in both
    s.put(&[put(2, 3, &all[1].2)]).unwrap();
    assert_eq!(rows(&s, &[4], None, 9), [id(3), id(7)]);
    assert_eq!(s.statements_from(&[0; 32], 2).unwrap(), [id(101), id(102)]);
}

#[test]
fn proofs_of_several() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = statement(&[], &[], 0, 0, b"text");
    (1..6).for_each(|n| _ = s.put(&[put(n, n, &b)]).unwrap());
    let numbers =
        |rules, after, limit| -> Vec<u64> { s.proofs(rules, after, limit).unwrap().iter().map(|h| h.number).collect() };
    s.set_proofs(&[]).unwrap();
    s.set_proofs(&[(1, 7, b"a"), (2, 7, b"b"), (3, 8, b"c"), (5, 7, b"e")]).unwrap();
    assert_eq!(
        (numbers(7, 0, 9), numbers(7, 1, 1), numbers(8, 0, 9), numbers(9, 0, 9)),
        (vec![1, 2, 5], vec![2], vec![3], vec![])
    );
    // one number that is not there, and none of them is kept
    assert!(matches!(s.set_proofs(&[(4, 7, b"d"), (6, 7, b"x")]), Err(Error::Invalid(_))));
    assert!(!s.is_stopped());
    assert_eq!((s.proof(4).unwrap(), numbers(7, 0, 9)), (None, vec![1, 2, 5]));
    // under new rules a proof is another one
    s.set_proofs(&[(1, 8, b"A"), (2, 8, b"B")]).unwrap();
    assert_eq!((numbers(7, 0, 9), numbers(8, 0, 9)), (vec![5], vec![1, 2, 3]));
    assert_eq!(s.proof(1).unwrap(), Some((8, b"A".to_vec())));
    // an erased statement has none and takes none
    s.erase(&id(2)).unwrap();
    s.set_proofs(&[(2, 8, b"B"), (4, 8, b"D")]).unwrap();
    assert_eq!(numbers(8, 0, 9), [1, 3, 4]);
}

/// Whoever reads while several proofs are set has all of them or none.
#[test]
fn proofs_are_seen_together() {
    const MANY: u64 = 60;
    let (s, _) = open(&SimFiles::new()).unwrap();
    let b = statement(&[], &[], 0, 0, b"text");
    (0..MANY).for_each(|n| _ = s.put(&[put(n, n, &b)]).unwrap());
    let (now, done) = (AtomicUsize::new(1), AtomicBool::new(false));
    std::thread::scope(|scope| {
        let readers: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    let mut seen = 0;
                    while !done.load(Ordering::Acquire) {
                        let n = s.proofs(now.load(Ordering::Acquire) as u64, 0, usize::MAX).unwrap().len();
                        if n > 0 && n < MANY as usize {
                            return Err(n);
                        }
                        seen += n;
                    }
                    Ok(seen)
                })
            })
            .collect();
        for rules in 1..300 {
            now.store(rules, Ordering::Release);
            let proofs: Vec<_> = (1..=MANY).map(|n| (n, rules as u64, &b"proof"[..])).collect();
            s.set_proofs(&proofs).unwrap();
        }
        done.store(true, Ordering::Release);
        for r in readers {
            assert!(r.join().unwrap().expect("some of the proofs") > 0);
        }
    });
}

#[test]
fn a_statement_is_written_once() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let (a, b) = (statement(&[], &[1], 0, 0, b"one text"), statement(&[], &[1], 0, 0, b"another"));
    let all = [put(1, 1, &a), put(1, 1, &a), put(2, 1, &b), put(1, 1, &a)];
    assert_eq!(kept(s.put(&all)), [(1, true), (1, false), (2, true), (1, false)]);
    let before = files.operations();
    assert_eq!(kept(s.put(&[put(2, 1, &b), put(1, 1, &a)])), [(2, false), (1, false)]);
    assert_eq!(kept(s.put(&[])), []);
    assert_eq!(files.operations(), before, "nothing is written for what is held");
    assert_eq!(kept(s.put(&[put(1, 1, &a), put(3, 1, &b)])), [(1, false), (3, true)]);

    // erased, and then put again: that is the caller's to decide, and it can be read
    assert_eq!(s.erase(&id(1)).unwrap(), 3);
    assert_eq!(s.erase(&id(1)).unwrap(), 0);
    assert_eq!(s.erase(&id(9)).unwrap(), 0);
    assert_eq!(s.statement(&id(101)).unwrap().unwrap().text, Text::Erased);
    assert!(s.held(&id(101)).unwrap().unwrap().erased);
    assert_eq!(kept(s.put(&[put(1, 1, &a)])), [(4, true)]);
    assert_eq!(s.held(&id(101)).unwrap().unwrap().number, 4);
    assert_eq!(s.statement(&id(101)).unwrap().unwrap().text, Text::Whole(a.clone()));
    assert_eq!(kept(s.put(&[put(1, 1, &a)])), [(4, false)]);
    assert_eq!(texts(s.row(&id(1)).unwrap()).iter().filter(|t| **t == Text::Erased).count(), 3);
}

/// One voice of a row goes and the others stay, whatever reads it.
#[test]
fn one_voice_is_erased() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let text = |n: u8| statement(&[9], &[4], 1, 1, &[n; 100]);
    s.put(&[put(1, 1, &text(1)), put(2, 1, &text(2)), put(3, 1, &text(3)), put(4, 2, &text(4))]).unwrap();
    s.set_proofs(&[(1, 1, b"a"), (2, 1, b"b")]).unwrap();
    let before = files.operations();
    assert!(!s.erase_voice(&id(9)).unwrap(), "it is not held");
    assert!(s.erase_voice(&id(102)).unwrap());
    let after = files.operations();
    assert!(!s.erase_voice(&id(102)).unwrap(), "it is erased already");
    assert_eq!(files.operations(), after, "nothing is written for that");
    assert!(after > before);

    let in_a_file = |n: u8| files.disk().0.values().any(|f| f.windows(16).any(|w| w == [n; 16]));
    for reopened in [false, true] {
        let again = reopened.then(|| open(&SimFiles::from_disk(files.disk(), false)).unwrap().0);
        let s = again.as_ref().unwrap_or(&s);
        assert_eq!(texts(s.row(&id(1)).unwrap()), [Text::Whole(text(1)), Text::Erased, Text::Whole(text(3))]);
        assert_eq!(s.statement(&id(102)).unwrap().unwrap().text, Text::Erased);
        let held = s.held(&id(102)).unwrap().unwrap();
        assert_eq!((held.number, held.erased), (2, true));
        assert_eq!(s.statements_from(&[0; 32], 9).unwrap(), [id(101), id(103), id(104)]);
        // the row is where it was
        assert_eq!(s.rows_under(&[key(4)], None, 9).unwrap(), [id(1), id(2)]);
        assert_eq!((s.under(&key(4), 9).unwrap().len(), s.feed(0, 9).unwrap().len()), (4, 4));
    }
    assert_eq!((s.proof(1).unwrap(), s.proof(2).unwrap()), (Some((1, b"a".to_vec())), None));
    assert_eq!([1, 2, 3, 4].map(in_a_file), [true, false, true, true]);
    // the rest of the row
    assert_eq!(s.erase(&id(1)).unwrap(), 2);
    assert_eq!([1, 2, 3, 4].map(in_a_file), [false, false, false, true]);
    // put again it is a new one, and can be erased again
    assert_eq!(kept(s.put(&[put(2, 1, &text(2))])), [(5, true)]);
    assert!(s.erase_voice(&id(102)).unwrap());
    assert_eq!(texts(s.row(&id(1)).unwrap()), [Text::Erased, Text::Erased, Text::Erased, Text::Erased]);
}

/// Each voice erased by itself leaves the row as an erasure of the row does, for every read.
#[test]
fn a_row_whose_last_voice_is_erased_is_an_erased_row() {
    let stores = [true, false].map(|as_one| {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        let text = |n: u8| statement(&[9], &[4], 1, 1, &[n; 100]);
        s.put(&[put(1, 1, &text(1)), put(2, 1, &text(2)), put(3, 2, &text(3))]).unwrap();
        if as_one {
            assert_eq!(s.erase(&id(1)).unwrap(), 2);
        } else {
            assert!(s.erase_voice(&id(101)).unwrap() && s.erase_voice(&id(102)).unwrap());
            assert_eq!(s.erase(&id(1)).unwrap(), 0, "nothing is left to erase");
        }
        let now = (lists(&s).unwrap(), content(&s).unwrap());
        let again = open(&SimFiles::from_disk(files.disk(), false)).unwrap().0;
        assert_eq!((lists(&again).unwrap(), content(&again).unwrap()), now);
        // a voice that comes after it is a new one
        s.put(&[put(4, 1, &text(4))]).unwrap();
        (now, texts(s.row(&id(1)).unwrap()), s.rows_under(&[key(4)], None, 9).unwrap())
    });
    assert_eq!(stores[0], stores[1]);
}

/// The place in a list may be an old one: the statement moved, or was erased.
#[test]
fn what_a_list_gave_can_be_read_later() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let mut rng = seeded(1);
    let all: Vec<Vec<u8>> = (0..40).map(|_| random_statement(&mut rng)).collect();
    all.iter().enumerate().for_each(|(i, b)| _ = s.put(&[put(i as u64, i as u64, b)]).unwrap());
    let old = s.feed(0, 100).unwrap();
    s.erase(&id(0)).unwrap();
    assert!(s.tidy(1).unwrap());
    assert!(!s.tidy(1).unwrap(), "nothing more to gain");
    assert!(matches!(s.tidy(s.segments()), Err(Error::Invalid(_))));
    assert!(matches!(s.tidy(0), Err(Error::Invalid(_))));
    let moved = s.feed(0, 100).unwrap().iter().zip(&old).filter(|(a, b)| a.at != b.at).count();
    assert!(moved > 2);
    assert_eq!(s.read(&old[0]).unwrap().text, Text::Erased);
    for (held, b) in old.iter().zip(&all).skip(1) {
        assert_eq!(s.read(held).unwrap().text, Text::Whole(b.clone()));
    }
    let nobody = ceg_store::types::Held { number: 77, ..old[0] };
    assert!(matches!(s.read(&nobody), Err(Error::Invalid(_))));
}

#[test]
fn facts_and_proofs() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let change = |key, value| Change { space: 3, key, value };
    s.change(&[change(b"a", Some(b"one value")), change(b"b", Some(b"two"))]).unwrap();
    s.change(&[change(b"a", Some(b"another")), change(b"b", None)]).unwrap();
    s.change(&[]).unwrap();
    assert_eq!(s.fact(3, b"a").unwrap().unwrap(), b"another");
    assert_eq!(s.fact(3, b"b").unwrap(), None);
    assert_eq!(s.facts(3, b"", 9).unwrap(), [b"a"]);
    assert!(s.facts(4, b"", 9).unwrap().is_empty());
    for space in [PIECES, LOOSE] {
        assert!(matches!(s.fact(space, b"a"), Err(Error::Invalid(_))));
        assert!(matches!(s.facts(space, b"a", 1), Err(Error::Invalid(_))));
        assert!(matches!(s.change(&[Change { space, key: b"a", value: None }]), Err(Error::Invalid(_))));
    }
    let b = statement(&[], &[], 0, 0, b"proven");
    s.put(&[put(1, 1, &b)]).unwrap();
    s.set_proof(1, 5, b"the proof").unwrap();
    assert_eq!(s.proof(1).unwrap(), Some((5, b"the proof".to_vec())));
    assert!(matches!(s.set_proof(2, 5, b"x"), Err(Error::Invalid(_))));
    assert!(!s.is_stopped(), "what is not possible changed nothing");
    s.erase(&id(1)).unwrap();
    assert_eq!(s.proof(1).unwrap(), None);
}

#[test]
fn pieces_whole_and_in_steps() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = text(&mut seeded(5), 200_000);
    let len = b.len() as u64;
    assert!(s.put_piece(&id(1), len, &mut &b[..]).unwrap());
    assert!(!s.put_piece(&id(1), len, &mut &b[..]).unwrap());
    assert_eq!((s.piece_len(&id(1)).unwrap(), s.piece_len(&id(2)).unwrap()), (Some(len), None));
    assert_eq!(s.read_piece(&id(1), 65_000, 2_000).unwrap().unwrap(), b[65_000..67_000]);
    assert_eq!(s.read_piece(&id(1), len - 5, 100).unwrap().unwrap(), b[b.len() - 5..]);
    assert_eq!(s.read_piece(&id(2), 0, 5).unwrap(), None);
    assert!(matches!(s.begin_piece(&id(1), 5), Err(Error::Invalid(_))));

    // two at a time, but not two of the same
    let (mut one, mut two) = (s.begin_piece(&id(2), 6).unwrap(), s.begin_piece(&id(3), 3).unwrap());
    assert!(matches!(s.begin_piece(&id(2), 6), Err(Error::Invalid(_))));
    assert!(matches!(s.remove_piece(&id(2)), Err(Error::Invalid(_))));
    one.write(b"abc").unwrap();
    two.write(b"xyz").unwrap();
    assert!(matches!(s.finish_piece(&mut one), Err(Error::Invalid(_))));
    s.finish_piece(&mut two).unwrap();
    assert!(matches!(s.finish_piece(&mut two), Err(Error::Invalid(_))));
    assert!(matches!(s.give_up_piece(two), Err(Error::Invalid(_))));
    assert_eq!(s.read_piece(&id(3), 0, 9).unwrap().unwrap(), b"xyz");
    assert!(!s.has_piece(&id(2)).unwrap());
    one.write(b"def").unwrap();
    s.finish_piece(&mut one).unwrap();
    assert_eq!(s.pieces(&[0; 32], 9).unwrap(), [id(1), id(2), id(3)]);
    assert!(s.remove_piece(&id(3)).unwrap());
    assert!(!s.remove_piece(&id(3)).unwrap());
    assert_eq!(s.piece_len(&id(3)).unwrap(), None);

    // bytes that do not come
    let mut short = &b"only this"[..];
    assert!(matches!(s.put_piece(&id(4), 100, &mut short), Err(Error::Io(_))));
    assert!(!s.is_stopped() && !s.has_piece(&id(4)).unwrap());

    // a writer that outlives its store does nothing to the next one's piece
    let mut old = s.begin_piece(&id(5), 3).unwrap();
    old.write(b"old").unwrap();
    s.close().unwrap();
    let (s, opening) = open(&files).unwrap();
    assert_eq!(opening.loose, 1);
    s.put_piece(&id(5), 3, &mut &b"new"[..]).unwrap();
    assert!(matches!(s.finish_piece(&mut old), Err(Error::Invalid(_))));
    assert!(matches!(s.give_up_piece(old), Err(Error::Invalid(_))));
    assert_eq!(s.read_piece(&id(5), 0, 9).unwrap().unwrap(), b"new");
}

/// One write and one sync for a commit; the index is written to seldom.
#[test]
fn the_index_is_flushed_seldom() {
    let files = SimFiles::new();
    let mut settings = settings();
    settings.log.statements = 1 << 20;
    settings.flush_every = 50;
    let (s, _) = open_as(&files, 1, settings).unwrap();
    let b = statement(&[1, 2], &[3], 1, 1, b"text");
    let mut more = 0;
    for i in 0..200 {
        let before = files.operations();
        // a commit is a write, a sync and the word of how far the log is confirmed
        s.put(&[put(i, i, &b)]).unwrap();
        more += usize::from(files.operations() - before > 3);
    }
    // six syncs of that word, four flushes, and the index's file grows now and then
    assert!(if cfg!(feature = "redb") { (10..=16).contains(&more) } else { more == 6 }, "{more}");
}

/// A new rule's version reads every statement again, also an old one that reads nothing any more.
#[test]
fn a_new_rule_makes_the_index_again() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = statement(&[2], &[4], 0, 0, b"text");
    s.put(&[put(1, 1, &b)]).unwrap();
    s.close().unwrap();
    let (s, opening) = open_as(&files, 2, settings()).unwrap();
    assert!(opening.index_made_again);
    assert!(s.under(&key(4), 9).unwrap().is_empty());
    assert_eq!(s.under(&key(5), 9).unwrap().len(), 1);
    s.close().unwrap();
    let (_, opening) = open_as(&files, 2, settings()).unwrap();
    assert_eq!(opening.index_made_again, !cfg!(feature = "redb"));
}

// ---- threads ----

/// Three read everything they can find while one works: every answer is one that was true at some moment.
#[test]
fn many_read_while_one_writes() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let mut rng = seeded(8);
    let all: Vec<Vec<u8>> = (0..400).map(|_| random_statement(&mut rng)).collect();
    let done = AtomicBool::new(false);
    let row = |n: usize| (n % 40) as u64;
    let reads: usize = std::thread::scope(|scope| {
        let reader = |seed: u64| {
            let (s, all, done) = (&s, &all, &done);
            move || {
                let (mut rng, mut reads) = (seeded(seed), 0);
                while !done.load(Ordering::Acquire) || reads == 0 {
                    for held in s.feed(rng.below(300), 30).unwrap() {
                        let n = held.number as usize - 1;
                        match s.read(&held).unwrap().text {
                            Text::Whole(b) => assert!(!held.erased && b == all[n], "number {n}"),
                            Text::Erased => {}
                            Text::Damaged => panic!("number {n} is damaged"),
                        }
                        reads += 1;
                    }
                    // a row is erased as one
                    let voices = texts(s.row(&id(rng.below(40))).unwrap());
                    let live = voices.iter().position(|t| *t != Text::Erased).unwrap_or(voices.len());
                    assert!(voices[live..].iter().all(|t| matches!(t, Text::Whole(_))), "half erased: {voices:?}");
                    if let Some(v) = s.fact(1, b"count").unwrap() {
                        assert!(v.iter().all(|b| *b == v[0]));
                    }
                }
                reads
            }
        };
        let readers: Vec<_> = (0..3).map(|seed| scope.spawn(reader(seed))).collect();
        for (n, b) in all.iter().enumerate() {
            s.put(&[put(n as u64, row(n), b)]).unwrap();
            if n % 9 == 8 {
                s.erase(&id(row(n * 7))).unwrap();
                s.change(&[Change { space: 1, key: b"count", value: Some(&[n as u8; 300]) }]).unwrap();
            }
            if n % 40 == 39 {
                (1..s.segments()).for_each(|i| _ = s.tidy(i).unwrap());
                s.tidy_facts(false).unwrap();
            }
        }
        done.store(true, Ordering::Release);
        readers.into_iter().map(|r| r.join().unwrap()).sum()
    });
    println!("{reads} reads");
    assert!(reads > 300);
    assert!(index_is_right(&s, files.disk(), settings()).unwrap());
}

/// Several change it at once: each commit is there whole.
#[test]
fn several_write_at_once() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = statement(&[1], &[1], 1, 1, b"text");
    // whoever writes a statement that several give is told so, and nobody else
    let first = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for t in 0..4u64 {
            let (s, b, first) = (&s, &b, &first);
            scope.spawn(move || {
                for n in 0..50 {
                    let numbers = s.put(&[put(t << 8 | n << 1, t, b), put(t << 8 | n << 1 | 1, t, b)]).unwrap();
                    assert!(numbers.iter().all(|k| k.new) && numbers[1].number == numbers[0].number + 1);
                    // the same statement from all of them is kept once
                    let new = s.put(&[put(1 << 20 | n, 77, b)]).unwrap()[0].new;
                    first.fetch_add(new.into(), Ordering::Relaxed);
                    let hash: Id = id(t << 8 | n);
                    s.put_piece(&hash, 40, &mut &[t as u8; 40][..]).unwrap();
                }
            });
        }
    });
    assert_eq!(s.feed(0, 9999).unwrap().len(), 4 * 100 + 50);
    assert_eq!(first.into_inner(), 50);
    assert_eq!(s.pieces(&[0; 32], 9999).unwrap().len(), 200);
    assert!(index_is_right(&s, files.disk(), settings()).unwrap());
}

/// On the system's files: the lock, and everything there again after closing.
#[test]
#[cfg(all(feature = "redb", any(unix, windows)))]
fn in_a_folder_of_the_system() {
    let folder = std::env::temp_dir().join(format!("ceg-store-{}", std::process::id()));
    let open = || ceg_store::store::Store::open_folder(&folder, ByBytes(1), settings());
    let (s, _) = open().unwrap();
    assert!(matches!(open(), Err(Error::Locked)));
    let mut rng = seeded(3);
    let mut all: Vec<Vec<u8>> = (0..60).map(|_| random_statement(&mut rng)).collect();
    // long enough that a tidying gains something by its erasure
    all[3].resize(900, 7);
    all.iter().enumerate().for_each(|(i, b)| _ = s.put(&[put(i as u64, i as u64, b)]).unwrap());
    s.put_piece(&id(1), 5, &mut &b"bytes"[..]).unwrap();
    s.change(&[Change { space: 1, key: b"k", value: Some(b"v") }]).unwrap();
    // the segment that has it: the first or the second, by how long the statements before it came out
    let segment = s.held(&id(103)).unwrap().unwrap().at.segment;
    s.erase(&id(3)).unwrap();
    assert!(s.tidy(segment).unwrap());
    s.close().unwrap();
    let (s, opening) = open().unwrap();
    assert!(!opening.index_made_again);
    for (i, b) in all.iter().enumerate() {
        let want = if i == 3 { Text::Erased } else { Text::Whole(b.clone()) };
        assert_eq!(texts(s.row(&id(i as u64)).unwrap()), [want]);
    }
    assert_eq!(s.read_piece(&id(1), 0, 9).unwrap().unwrap(), b"bytes");
    assert_eq!(s.fact(1, b"k").unwrap().unwrap(), b"v");
    // it goes without closing: the lock goes with it, and the rest is read from the log
    s.put(&[put(1000, 1000, &all[0])]).unwrap();
    drop(s);
    let (s, _) = open().unwrap();
    assert_eq!(texts(s.row(&id(1000)).unwrap()), [Text::Whole(all[0].clone())]);
    drop(s);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn it_can_be_shared() {
    fn shared<T: Send + Sync>() {}
    shared::<Sim>();
    shared::<Sim<MemoryIndex>>();
    assert_ne!(Found::Erased, Found::Value(vec![]));
}

/// The size of the index's cache reaches the index, by the door for a folder and by that for other files; and the store says
/// the same whatever it is.
#[test]
#[cfg(feature = "redb")]
fn the_cache_of_the_index_is_set() {
    use ceg_store::store::{Settings, Store};
    let asked = |s: &dyn Fn(u64) -> usize| (0..600).map(|n| s(n * 7 % 300)).sum::<usize>();
    let bytes = statement(&[1], &[2], 1, 1, b"text");
    let puts: Vec<_> =
        (0..300).map(|n| Put { statement: id(1000 + n), row: id(n), first_held: 1, bytes: &bytes }).collect();
    let mut reads = vec![];
    for index_cache in [None, Some(0)] {
        let settings = Settings { index_cache, ..settings() };
        let files = SimFiles::new();
        let index = || settings.open_index(files.clone());
        let (s, _) = Store::open(std::sync::Arc::new(files.clone()), index, ByBytes(1), settings).unwrap();
        s.put(&puts).unwrap();
        s.flush().unwrap();
        let before = files.reads();
        assert_eq!(asked(&|n| s.voices(&id(n)).unwrap().len()), 600);
        reads.push(files.reads() - before);
    }
    println!("reads of the index's file, with its own cache and with none: {reads:?}");
    assert!(reads[0] < 100 && reads[1] > 600, "{reads:?}");

    // what this thread has read, as Linux counts it
    #[cfg(target_os = "linux")]
    {
        let so_far = || {
            let io = std::fs::read_to_string("/proc/thread-self/io").unwrap();
            io.lines().next().unwrap().trim_start_matches("rchar: ").parse::<u64>().unwrap()
        };
        let mut read = vec![];
        for index_cache in [None, Some(0)] {
            let folder = std::env::temp_dir().join(format!("ceg-store-cache-{}", std::process::id()));
            let settings = Settings { index_cache, ..settings() };
            let (s, _) = Store::open_folder(&folder, ByBytes(1), settings).unwrap();
            s.put(&puts).unwrap();
            s.flush().unwrap();
            let before = so_far();
            assert_eq!(asked(&|n| s.voices(&id(n)).unwrap().len()), 600);
            read.push(so_far() - before);
            drop(s);
            std::fs::remove_dir_all(&folder).unwrap();
        }
        println!("bytes read in a folder: {read:?}");
        assert!(read[1] > 10 * read[0].max(4096), "{read:?}");
    }
}
