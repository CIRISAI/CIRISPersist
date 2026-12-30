//! Damage, faults, a full disk, an index from another time, and a disk that keeps no sync.
mod store_common;
use ceg_store::{
    files::Files,
    index::MemoryIndex,
    log::Change,
    sim::{Fault, SimFiles},
    store::{Store, Text},
    types::{Held, Id, Put},
    Error,
};
use std::sync::Arc;
use store_common::*;

fn put(statement: u64, row: u64, bytes: &[u8]) -> Put<'_> {
    Put { statement: id(100 + statement), row: id(row), first_held: 7, bytes }
}

fn copy(files: &SimFiles) -> SimFiles {
    SimFiles::from_disk(files.disk(), true)
}

/// Flip a bit so many bytes after a record's first.
fn damage(files: &SimFiles, h: &Held, byte: u64) {
    assert!(files.damage(&format!("log-{:08}", h.at.segment), u64::from(h.at.offset) + byte, 3));
}
/// In a statement's text.
const TEXT: u64 = 125;

/// A damaged statement is missing, is never served, and is taken again. Here the index was told of it before it
/// was damaged; the index in memory is made again at each open and does not have it then.
#[test]
#[cfg(feature = "redb")]
fn damage_is_missing_until_it_is_put_again() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = statement(&[], &[4], 0, 0, &[b'x'; 200]);
    s.put(&[put(1, 1, &b), put(2, 1, &b)]).unwrap();
    s.put_piece(&id(1), 300, &mut &[5; 300][..]).unwrap();
    s.change(&[Change { space: 1, key: b"k", value: Some(&[6; 300]) }]).unwrap();
    s.flush().unwrap();
    damage(&files, &s.held(&id(101)).unwrap().unwrap(), TEXT);
    let piece = files.disk().0.keys().find(|n| n.starts_with("bytes/")).unwrap().clone();
    assert!(files.damage(&piece, 7, 1));
    let own = files.disk().0["own-00000001"].len() as u64;
    assert!(files.damage("own-00000001", own - 100, 1));
    // the last commit of a log would look like one that was never confirmed, were the index gone too
    s.put(&[put(3, 3, b"\0\0\0\0")]).unwrap();
    s.change(&[Change { space: 1, key: b"last", value: Some(b"v") }]).unwrap();

    let is_text = |s: &Sim, n: u64| s.statement(&id(n)).unwrap().unwrap().text;
    for s in [s, open(&files).unwrap().0] {
        assert_eq!(is_text(&s, 101), Text::Damaged);
        assert_eq!(is_text(&s, 102), Text::Whole(b.clone()));
        assert!(matches!(s.read_piece(&id(1), 0, 9), Err(Error::Damaged { .. })));
        assert!(matches!(s.fact(1, b"k"), Err(Error::Damaged { .. })), "damaged, and not: there is none");
        assert!(!s.is_stopped());
    }
    // the index made again has it too, for an erasure of its row to reach it
    let made = copy(&files);
    made.delete("index").unwrap();
    let (s, opening) = open(&made).unwrap();
    assert_eq!(opening.damage.len(), 2);
    assert_eq!(is_text(&s, 101), Text::Damaged);

    let (s, _) = open(&files).unwrap();
    let kept = s.put(&[put(1, 1, &b), put(2, 1, &b)]).unwrap();
    assert_eq!([(kept[0].number, kept[0].new), (kept[1].number, kept[1].new)], [(4, true), (2, false)]);
    assert_eq!(is_text(&s, 101), Text::Whole(b.clone()));
    s.change(&[Change { space: 1, key: b"k", value: Some(b"again") }]).unwrap();
    assert_eq!(s.fact(1, b"k").unwrap().unwrap(), b"again");
    assert!(s.remove_piece(&id(1)).unwrap() && s.put_piece(&id(1), 3, &mut &b"new"[..]).unwrap());
    assert_eq!(s.read_piece(&id(1), 0, 9).unwrap().unwrap(), b"new");
    // erasing takes the damaged one too
    assert_eq!(s.erase(&id(1)).unwrap(), 3);
    assert!(!files.disk().0.values().any(|f| f.windows(20).any(|w| w == [b'x'; 20])));
}

/// What a delete and an erasure leave behind, as the docs of `change` and `set_proof` say it. Should this fail
/// because less is left, the docs can promise more.
#[test]
#[cfg(feature = "redb")]
fn a_deleted_value_is_gone_and_its_key_is_not() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let is_in = |what: &[u8]| -> Vec<String> {
        let there = |f: &[u8]| f.windows(what.len()).any(|w| w == what);
        files.disk().0.iter().filter(|(_, f)| there(f)).map(|(name, _)| name.clone()).collect()
    };
    let (key, value, proof) = (b"the key of a fact", b"the value of a fact", b"the proof of a statement");
    let change = |value| s.change(&[Change { space: 1, key, value }]).unwrap();
    change(Some(value));
    s.put(&[put(1, 1, &statement(&[], &[4], 0, 0, b"the text"))]).unwrap();
    s.set_proof(1, 1, proof).unwrap();
    s.flush().unwrap();
    assert_eq!((is_in(key), is_in(value)), (vec!["index".into(), "own-00000001".into()], vec!["own-00000001".into()]));
    assert_eq!((is_in(proof), is_in(b"the text")), (vec!["index".into()], vec!["log-00000001".into()]));
    change(None);
    s.erase(&id(1)).unwrap();
    s.flush().unwrap();
    assert_eq!((is_in(value), is_in(b"the text")), (vec![], vec![]));
    assert_eq!((is_in(key), is_in(proof)), (vec!["index".into(), "own-00000001".into()], vec!["index".into()]));
    // no read gives them any more
    assert_eq!((s.fact(1, key).unwrap(), s.proof(1).unwrap()), (None, None));
}

/// A statement that was damaged and put again is there twice. Erased by its id both go, and so does what is left
/// of the damaged text; and the other voice of its row stays.
#[test]
fn erasing_a_voice_takes_its_damaged_copy_too() {
    for made_again in [false, true] {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        let (x, y) = (statement(&[], &[4], 0, 0, &[b'x'; 200]), statement(&[], &[4], 0, 0, &[b'y'; 200]));
        s.put(&[put(1, 1, &x), put(2, 1, &y)]).unwrap();
        damage(&files, &s.held(&id(101)).unwrap().unwrap(), TEXT);
        s.put(&[put(1, 1, &x)]).unwrap();
        drop(s);
        if made_again {
            files.delete("index").unwrap();
        }
        let (s, _) = open(&files).unwrap();
        assert!(s.erase_voice(&id(101)).unwrap());
        assert!(!s.erase_voice(&id(101)).unwrap());
        let texts: Vec<Text> = s.row(&id(1)).unwrap().into_iter().map(|v| v.text).collect();
        assert_eq!(texts, [Text::Erased, Text::Whole(y), Text::Erased]);
        let is_in = |c: u8| files.disk().0.values().any(|f| f.windows(20).any(|w| w == [c; 20]));
        assert_eq!((is_in(b'x'), is_in(b'y')), (false, true));
    }
}

/// "Missing, put it again", step by step, as every read shows it: a statement with a name, a key and a room is
/// damaged and then put again, and the same is asked of an index made again.
#[test]
fn what_is_seen_of_a_damaged_statement() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = statement(&[9], &[4], 1, 1, &[b'x'; 200]);
    s.put(&[put(1, 1, &b)]).unwrap();
    s.put(&[put(2, 2, b"\0\0\0\0")]).unwrap();
    damage(&files, &s.held(&id(101)).unwrap().unwrap(), TEXT);

    let numbers = |held: Vec<Held>| held.iter().map(|h| h.number).collect::<Vec<_>>();
    // the statement, held(), the row's voices, the feed; then the lists that what it says puts it in
    type Seen = (Text, u64, Vec<(u64, Text)>, Vec<u64>, [Vec<u64>; 4]);
    let seen = |s: &Sim| -> Seen {
        let lists = [
            s.under(&key(4), 9).unwrap(),
            s.namers(&id(9), 9).unwrap(),
            s.waiting(&id(9)).unwrap(),
            s.room(&key(1), &FAMILIES).unwrap(),
        ];
        (
            s.statement(&id(101)).unwrap().unwrap().text,
            s.held(&id(101)).unwrap().unwrap().number,
            s.row(&id(1)).unwrap().into_iter().map(|v| (v.held.number, v.text)).collect(),
            numbers(s.feed(0, 9).unwrap()),
            lists.map(numbers),
        )
    };
    let again = |files: &SimFiles| {
        let files = copy(files);
        files.delete("index").unwrap();
        seen(&open(&files).unwrap().0)
    };
    let (whole, damaged) = (Text::Whole(b.clone()), Text::Damaged);
    let old = |n: Vec<u64>| [n.clone(), n.clone(), n.clone(), n];

    // before it is put again: every list has it, and no read gives its text
    assert_eq!(seen(&s), (damaged.clone(), 1, vec![(1, damaged.clone())], vec![1, 2], old(vec![1])));
    // made again, the index cannot know what it said
    assert_eq!(again(&files), (damaged.clone(), 1, vec![(1, damaged.clone())], vec![1, 2], old(vec![])));

    let kept = s.put(&[put(1, 1, &b)]).unwrap();
    assert_eq!((kept[0].number, kept[0].new), (3, true));
    // the old number stays, damaged, in every list, beside the new one
    let row = vec![(1, damaged), (3, whole.clone())];
    let twice = [vec![3, 1], vec![3, 1], vec![1, 3], vec![1, 3]];
    assert_eq!(seen(&s), (whole.clone(), 1, row.clone(), vec![1, 2, 3], twice));
    assert_eq!(again(&files), (whole, 1, row, vec![1, 2, 3], old(vec![3])));
    // and it is not written a third time
    assert!(!s.put(&[put(1, 1, &b)]).unwrap()[0].new);
}

/// An index made again knows a statement whose text is damaged, since the log's walk tells of it when its head
/// is sound. So erasing its row reaches what is left of that text.
#[test]
fn erasing_reaches_a_damaged_statement_the_index_never_saw() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = statement(&[], &[4], 0, 0, &[b'x'; 200]);
    s.put(&[put(1, 1, &b), put(2, 1, &b)]).unwrap();
    damage(&files, &s.held(&id(101)).unwrap().unwrap(), TEXT);
    s.put(&[put(3, 3, b"\0\0\0\0")]).unwrap();
    drop(s);
    files.delete("index").unwrap();
    let (s, opening) = open(&files).unwrap();
    assert!(opening.damage.len() == 1 && s.statement(&id(101)).unwrap().unwrap().text == Text::Damaged);
    s.erase(&id(1)).unwrap();
    assert!(!files.disk().0.values().any(|f| f.windows(20).any(|w| w == [b'x'; 20])));
}

/// An erasure whose record is damaged, and an index made again. The log tells the index of it all the same, also where it was the
/// last commit and its end is damaged too: the statement says by its mark that it is erased. And the log has no text for it.
#[test]
fn the_log_is_believed_about_an_erasure() {
    for last in [false, true] {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        let b = statement(&[], &[4], 0, 0, &[b'x'; 200]);
        s.put(&[put(1, 1, &b)]).unwrap();
        let end = files.disk().0["log-00000001"].len() as u64;
        s.erase(&id(1)).unwrap();
        // in the head of the erasure's own record
        assert!(files.damage("log-00000001", end + 45, 3));
        if last {
            let end = files.disk().0["log-00000001"].len() as u64;
            assert!(files.damage("log-00000001", end - 10, 3));
        } else {
            s.put(&[put(2, 2, &b)]).unwrap();
        }
        drop(s);
        files.delete("index").unwrap();
        let (s, opening) = open(&files).unwrap();
        assert!(!opening.damage.is_empty(), "last: {last}");
        assert!(s.held(&id(101)).unwrap().unwrap().erased, "last: {last}");
        let voice = s.statement(&id(101)).unwrap().unwrap();
        assert_eq!((voice.text, voice.held.erased), (Text::Erased, true));
    }
}

/// Tidying changes files the index may have to be read from again: whatever was not flushed is flushed first.
/// The process is killed right after it, and the index is told the rest and not made again.
#[test]
#[cfg(feature = "redb")]
fn tidying_flushes_the_index_first() {
    let files = SimFiles::new();
    let settings = ceg_store::store::Settings { flush_every: 100_000, ..settings() };
    let (s, _) = open_as(&files, 1, settings).unwrap();
    let mut rng = seeded(2);
    let mut all: Vec<Vec<u8>> = (0..30).map(|_| random_statement(&mut rng)).collect();
    // flushed in the middle of the first segment: the first four fit into it, however long they came out
    all.iter_mut().take(4).for_each(|b| b.truncate(700));
    for (n, b) in all.iter().enumerate() {
        s.put(&[put(n as u64, n as u64, b)]).unwrap();
        s.change(&[Change { space: 1, key: &[n as u8 % 5], value: Some(&b[..b.len().min(900)]) }]).unwrap();
        if n == 3 {
            assert_eq!(s.segments(), 1);
            s.flush().unwrap();
        }
    }
    s.erase(&id(0)).unwrap();
    s.erase(&id(5)).unwrap();
    let tidied: Vec<bool> = (1..s.segments()).map(|n| s.tidy(n).unwrap()).collect();
    assert!(tidied[0]);
    // not dropped before: the index makes itself safe when it goes
    let files = copy(&files);
    let (s, opening) = open_as(&files, 1, settings).unwrap();
    assert!(!opening.index_made_again);
    assert!(index_is_right(&s, files.disk(), settings).unwrap());

    // the same for the facts: every segment but the last goes, and the index was flushed in one of them
    s.flush().unwrap();
    (0..30u8).for_each(|n| s.change(&[Change { space: 1, key: b"k", value: Some(&[n; 900]) }]).unwrap());
    let whole = s.usage_facts().unwrap().whole;
    (0..10).for_each(|_| _ = s.tidy_facts(false).unwrap());
    assert!(s.usage_facts().unwrap().whole < whole / 2);
    // not dropped before: the index makes itself safe when it goes
    let files = copy(&files);
    let (s, opening) = open_as(&files, 1, settings).unwrap();
    assert!(!opening.index_made_again);
    assert!(index_is_right(&s, files.disk(), settings).unwrap());
}

/// One wrong bit in what is read while the store opens: whatever file it is in, the store opens and has all.
#[test]
fn a_wrong_bit_while_opening() {
    let files = SimFiles::new();
    let mut run = Run::new(&files, 6, settings(), None).unwrap();
    (0..41).for_each(|_| run.step().unwrap());
    let want = run.truth.names();
    let count = copy(&files);
    let opened = open(&count).unwrap();
    // closing reads too
    let reads = count.reads();
    drop(opened);
    let (mut again, mut refused) = (0, 0);
    for read in 0..reads {
        for bit in 0..4u64 {
            let files = copy(&files);
            files.flip_in_read(read, seeded(read << 8 | bit).next());
            let (s, opening) = match open(&files) {
                Ok(it) => it,
                Err(_) => {
                    // it says so, and the next open has it all
                    refused += 1;
                    open(&files).unwrap()
                }
            };
            again += usize::from(opening.index_made_again);
            assert_eq!(content(&s).unwrap(), want, "read {read}");
        }
    }
    println!("{reads} reads, {again} times the index was made again, {refused} times it did not open at first");
    assert!(again > 0 || !cfg!(feature = "redb"));
    assert_eq!(refused, 0);
}

/// After an error of the disk in the log the store stops, says so, still answers what it is sure of, and has everything
/// confirmed when it is opened again. An error in the index does not stop it: see `store_again.rs`.
#[test]
fn it_stops_after_an_error() {
    let (mut seen, mut in_index, mut in_word) = (0, 0, 0);
    for fault in [Fault::Full, Fault::ShortWrite, Fault::Sync] {
        for at in 0..30 {
            let files = SimFiles::new();
            let (s, _) = open(&files).unwrap();
            let b = statement(&[2], &[4], 1, 1, &[b'x'; 200]);
            s.put(&[put(1, 1, &b), put(2, 2, &b)]).unwrap();
            files.fail_at(files.operations() + at, fault);
            let mut n = 2;
            let mut failed = None;
            while failed.is_none() && s.index_news().is_empty() && n < 99 {
                n += 1;
                failed = s.put(&[put(n, 1, &b)]).err();
            }
            if n == 99 {
                // It was in the word of how far the log is confirmed. The commit was safe already, and the next one writes
                // that word anew: nothing is wrong, and nothing is lost.
                assert!(fault == Fault::ShortWrite && !s.is_stopped());
                files.heal();
                s.close().unwrap();
                let (s, opening) = open(&files).unwrap();
                assert!(opening.damage.is_empty() && s.feed(0, 999).unwrap().len() == 99);
                in_word += 1;
                continue;
            }
            let Some(failed) = failed else {
                assert!(!s.is_stopped());
                in_index += 1;
                continue;
            };
            assert!(matches!((fault, failed), (Fault::Full, Error::Full) | (_, Error::Io(_))));
            files.heal();
            if fault == Fault::Full {
                // nothing is left of what did not fit, and there is room now: the same store takes it
                assert!(!s.is_stopped());
                s.put(&[put(n, 1, &b)]).unwrap();
                assert_eq!(s.feed(0, 999).unwrap().len(), n as usize);
                s.close().unwrap();
                let (s, opening) = open(&files).unwrap();
                assert!(opening.damage.is_empty() && s.feed(0, 999).unwrap().len() == n as usize);
                seen += 1;
                continue;
            }
            assert!(s.is_stopped());
            let before = files.operations();
            assert!(matches!(s.put(&[put(99, 1, &b)]), Err(Error::Stopped)));
            assert!(matches!(s.erase(&id(1)), Err(Error::Stopped)));
            assert!(matches!(s.change(&[Change { space: 1, key: b"k", value: None }]), Err(Error::Stopped)));
            assert!(matches!(s.begin_piece(&id(1), 1), Err(Error::Stopped)));
            assert!(matches!(s.tidy(1), Err(Error::Stopped)));
            assert!(matches!(s.tidy_facts(false), Err(Error::Stopped)));
            assert!(matches!(s.set_proof(1, 1, b"p"), Err(Error::Stopped)));
            assert!(matches!(s.flush(), Err(Error::Stopped)));
            assert_eq!(files.operations(), before, "it writes after it stopped");
            // the index stops too if the error was its own
            match s.statement(&id(101)) {
                Ok(v) => assert_eq!(v.unwrap().text, Text::Whole(b.clone())),
                Err(e) => assert!(matches!(e, Error::Stopped)),
            }
            assert!(matches!(s.close(), Err(Error::Stopped)));
            let (s, _) = open(&files).unwrap();
            (1..n).for_each(|n| assert_eq!(s.statement(&id(100 + n)).unwrap().unwrap().text, Text::Whole(b.clone())));
            s.put(&[put(n, 1, &b)]).unwrap();
            assert_eq!(s.feed(0, 999).unwrap().len(), n as usize);
            seen += 1;
        }
    }
    assert!(
        seen + in_index + in_word == 90 && seen > 20 && in_index > 40 && in_word > 0,
        "{seen}, {in_index}, {in_word}"
    );
}

/// A piece that fills the disk gives its room back, and the store goes on.
#[test]
fn a_piece_that_does_not_fit() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let b = statement(&[], &[], 0, 0, b"text");
    s.put(&[put(1, 1, &b)]).unwrap();
    s.change(&[Change { space: 1, key: b"k", value: Some(b"v") }]).unwrap();
    s.flush().unwrap();
    files.set_free(Some(150_000));
    let big = vec![7; 1 << 20];
    assert!(matches!(s.put_piece(&id(1), 1 << 20, &mut &big[..]), Err(Error::Full)));
    assert!(!s.is_stopped());
    s.put(&[put(2, 2, &b)]).unwrap();
    assert!(s.put_piece(&id(1), 1000, &mut &big[..1000]).unwrap());

    // the process dies while it fills the disk
    let mut w = s.begin_piece(&id(2), 1 << 20).unwrap();
    while w.write(&big[..5000]).is_ok() {}
    drop((w, s));
    let (s, opening) = open(&files).unwrap();
    assert_eq!((opening.loose, s.is_stopped()), (1, false));
    s.put(&[put(3, 3, &b)]).unwrap();

    // no room for anything at all: it opens, answers, and takes nothing
    let mut w = s.begin_piece(&id(3), 10).unwrap();
    w.write(b"01234").unwrap();
    drop((w, s));
    files.set_free(Some(0));
    let (s, _) = open(&files).unwrap();
    assert_eq!(s.statement(&id(103)).unwrap().unwrap().text, Text::Whole(b.clone()));
    assert!(s.put(&[put(4, 4, &b)]).is_err());
    drop(s);
    files.set_free(None);
    open(&files).unwrap().0.put(&[put(4, 4, &b)]).unwrap();
}

/// An index from before, whole: a deletion a power cut took back, or a copy somebody put there. The log tells
/// it what happened since, or it is made again; never is it believed.
///
/// The price of asking an index that is given up: what was removed since it was written, and of whose removal the log has no word any more, is named again
/// and reads as damaged. Each such name is shown to be one, the open says how many there are, and who removes them is rid of them.
#[test]
#[cfg(feature = "redb")]
fn an_old_index_comes_back() {
    let (mut fits, mut again, mut named) = (0, 0, 0);
    for seed in 1..=4 {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        let mut old: Vec<(Arc<Vec<u8>>, Names)> = vec![];
        // all that was ever there: an index on the disk is behind, so it can have what was removed a moment ago
        let mut ever = Names::new();
        for step in 0..2 * KINDS.len() {
            run.step().unwrap();
            ever.extend(run.truth.names());
            if step % 3 == 0 {
                old.push((files.disk().0["index"].clone(), ever.clone()));
            }
        }
        for (index, then) in old {
            let mut disk = files.disk();
            disk.0.insert("index".into(), index);
            let files = SimFiles::from_disk(disk, false);
            let (s, opening) = open(&files).unwrap();
            *(if opening.index_made_again { &mut again } else { &mut fits }) += 1;
            let truth = run.truth.names();
            assert_eq!(content(&s).unwrap(), truth);
            let was_removed = |name: Vec<u8>| then.contains_key(&name) && !truth.contains_key(&name);
            let mut names = 0;
            for space in SPACES {
                for key in s.facts(space, &[], usize::MAX).unwrap() {
                    if s.fact(space, &key).is_err() {
                        assert!(was_removed(fact_name(space, &key)), "{space} {key:?} is named and was not removed");
                        s.change(&[Change { space, key: &key, value: None }]).unwrap();
                        names += 1;
                    }
                }
            }
            for hash in s.pieces(&[0; 32], usize::MAX).unwrap() {
                if s.read_piece(&hash, 0, 1).is_err() {
                    assert!(was_removed(piece_name(&hash)), "a piece is named and was not removed");
                    s.remove_piece(&hash).unwrap();
                    names += 1;
                }
            }
            assert_eq!(opening.facts_named, names, "{opening:?}");
            assert!(names == 0 || opening.index_made_again && !opening.facts_lost, "{opening:?}");
            named += usize::from(names > 0);
            // and then they are gone, also for the next open
            assert_eq!(content(&s).unwrap(), truth);
            assert!(index_is_right(&s, files.disk(), settings()).unwrap());
            s.close().unwrap();
            assert_eq!(open(&files).unwrap().1.facts_named, 0);
        }
    }
    println!("{fits} were told the rest, {again} made again; {named} named what was removed since");
    assert!(fits > 5 && again > 5 && named * 2 < again, "{fits}, {again}, {named}");
}

/// A position alone is what tells it: an index from before a tidying does not look current.
#[test]
#[cfg(feature = "redb")]
fn an_index_from_before_a_tidying_is_not_current() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let mut rng = seeded(2);
    let all: Vec<Vec<u8>> = (0..30).map(|_| random_statement(&mut rng)).collect();
    all.iter().enumerate().for_each(|(i, b)| _ = s.put(&[put(i as u64, i as u64, b)]).unwrap());
    s.erase(&id(0)).unwrap();
    s.flush().unwrap();
    let index = files.disk().0["index"].clone();
    assert!(s.tidy(1).unwrap());
    let moved = s.held(&id(103)).unwrap().unwrap().at;
    s.close().unwrap();
    let mut disk = files.disk();
    disk.0.insert("index".into(), index);
    let (s, opening) = open(&SimFiles::from_disk(disk, false)).unwrap();
    assert!(!opening.index_made_again);
    assert_eq!(s.held(&id(103)).unwrap().unwrap().at, moved);
    assert_eq!(s.statement(&id(103)).unwrap().unwrap().text, Text::Whole(all[3].clone()));
}

/// An index that says nothing the log says is made again, whatever engine it is.
#[test]
fn an_index_of_another_log() {
    let (one, two) = (SimFiles::new(), SimFiles::new());
    let b = statement(&[2], &[4], 1, 1, &[1; 300]);
    let (s, _) = open(&one).unwrap();
    (0..60).for_each(|n| _ = s.put(&[put(n, n, &b)]).unwrap());
    s.close().unwrap();
    let (s, _) = open(&two).unwrap();
    s.put(&[put(1000, 1000, &b)]).unwrap();
    s.close().unwrap();
    let mut disk = two.disk();
    if let Some(index) = one.disk().0.get("index") {
        disk.0.insert("index".into(), index.clone());
    }
    let (s, opening) = open(&SimFiles::from_disk(disk, false)).unwrap();
    assert!(opening.index_made_again);
    assert_eq!(s.feed(0, 99).unwrap().len(), 1);
    let again = Store::open(Arc::new(two), || Ok(MemoryIndex::new()), ByBytes(1), settings()).unwrap().0;
    assert_eq!(lists(&s).unwrap(), lists(&again).unwrap());
}

/// The index of a store with more in it, copied into one with less, or the other way: it is told, and nothing is taken from
/// it, neither names nor how far the log goes, also where this log has lost facts. Then the names are lost, for the right
/// index is gone.
#[cfg(feature = "redb")]
#[test]
fn an_index_that_was_copied_in() {
    use ceg_store::store::Broke;
    let made = |salt: u64, n: u64, hurt: bool| {
        let files = SimFiles::new();
        let mut settings = settings();
        settings.log.salt = Some(salt);
        let (s, _) = Store::open(Arc::new(files.clone()), || engine(&files), ByBytes(1), settings).unwrap();
        for i in 0..n {
            s.put(&[put(i, i, &statement(&[2], &[4], 1, 1, &[salt as u8; 200]))]).unwrap();
            s.change(&[Change { space: 1, key: &[salt as u8, i as u8], value: Some(&[1; 200]) }]).unwrap();
        }
        s.close().unwrap();
        let mut disk = files.disk();
        if hurt {
            let own: Vec<_> = disk.0.keys().filter(|n| n.starts_with("own-0")).cloned().collect();
            disk.0.remove(&own[1]);
        }
        disk
    };
    for (n, other) in [(30, 100), (100, 30), (60, 60), (100, 0)] {
        for hurt in [false, true] {
            let what = format!("{n} and {other}, hurt: {hurt}");
            let mut disk = made(1, n, hurt);
            let right = open(&SimFiles::from_disk(disk.clone(), false)).unwrap();
            assert_eq!((right.1.index_broke, right.1.facts_lost), (None, false), "{what}");
            disk.0.remove("index");
            let without = open(&SimFiles::from_disk(disk.clone(), false)).unwrap();
            disk.0.insert("index".into(), made(2, other, false).0["index"].clone());
            let files = SimFiles::from_disk(disk, false);
            let (s, opening) = open(&files).unwrap();
            assert_eq!(opening.index_broke, Some(Broke::OtherLog), "{what}");
            assert_eq!((opening.index_made_again, opening.facts_lost), (true, hurt), "{what}: {:?}", opening.damage);
            assert_eq!(opening.damage, without.1.damage, "{what}");
            assert_eq!(lists(&s).unwrap(), lists(&without.0).unwrap(), "{what}");
            for i in 0..other {
                assert!(matches!(s.fact(1, &[2, i as u8]), Ok(None)), "{what}: a name of the other store");
            }
            s.close().unwrap();
            let (_, opening) = open(&files).unwrap();
            assert_eq!((opening.index_made_again, opening.index_broke), (false, None), "{what}: the second open");
        }
    }
}

/// Logs that are lost whole and begun anew have other salts. While one of the two still says the old one, or nothing says any,
/// the index is this store's and gives the names of the lost facts.
#[cfg(feature = "redb")]
#[test]
fn an_index_whose_logs_are_lost() {
    use ceg_store::store::Broke;
    let opened = |files: &SimFiles, salt: u64| {
        let mut settings = settings();
        (settings.log.salt, settings.log.begin_lost_anew) = (Some(salt), true);
        Store::open(Arc::new(files.clone()), || engine(files), ByBytes(1), settings).unwrap()
    };
    let without = |files: &SimFiles, log: &str| {
        let mut disk = files.disk();
        disk.0.retain(|name, _| !name.starts_with(log));
        SimFiles::from_disk(disk, false)
    };
    let begun = || {
        let files = SimFiles::new();
        let (s, _) = opened(&files, 1);
        (0..9).for_each(|n| _ = s.put(&[put(n, n, &statement(&[2], &[4], 1, 1, b"text"))]).unwrap());
        (0..9).for_each(|n| s.change(&[Change { space: 1, key: &[n], value: Some(b"v") }]).unwrap());
        s.close().unwrap();
        files
    };
    let named = |s: &Sim| (0..9).filter(|n| matches!(s.fact(1, &[*n]), Err(Error::Damaged { .. }))).count();

    // both at once
    let files = without(&without(&begun(), "log-0"), "own-0");
    let (s, opening) = opened(&files, 2);
    assert_eq!((named(&s), opening.index_broke, opening.facts_lost), (9, None, true));
    s.close().unwrap();
    let (s, opening) = opened(&files, 3);
    assert_eq!((named(&s), opening.index_broke, opening.index_made_again), (9, None, false));

    // the statements, later the facts
    let files = without(&begun(), "log-0");
    let (s, opening) = opened(&files, 2);
    assert_eq!((s.facts(1, b"", 99).unwrap().len(), opening.index_broke, opening.facts_lost), (9, None, false));
    assert!(opening.statements_lost);
    s.close().unwrap();
    let files = without(&files, "own-0");
    let (s, opening) = opened(&files, 3);
    assert_eq!((named(&s), opening.index_broke, opening.facts_lost), (9, None, true));
    assert!(opening.statements_lost, "of the open before: no file of that log is left to say so");

    // the facts, later the statements: the limit that the docs name
    drop(s);
    let files = without(&begun(), "own-0");
    let (s, opening) = opened(&files, 2);
    assert!(!opening.statements_lost);
    assert_eq!((named(&s), opening.index_broke, opening.facts_lost), (9, None, true));
    s.close().unwrap();
    let files = without(&files, "log-0");
    let (s, opening) = opened(&files, 3);
    assert_eq!((named(&s), opening.index_broke, opening.facts_lost), (0, Some(Broke::OtherLog), true));
}

/// An open says why the index that was there was of no use, and nothing if there is nothing to say.
#[cfg(feature = "redb")]
#[test]
fn why_the_index_was_made_again() {
    use ceg_store::store::Broke;
    let files = SimFiles::new();
    let b = statement(&[2], &[4], 1, 1, &[b'x'; 200]);
    let (s, opening) = open(&files).unwrap();
    assert_eq!(opening.index_broke, None);
    (0..60).for_each(|n| _ = s.put(&[put(n, n, &b)]).unwrap());
    s.close().unwrap();
    let whole = files.disk();
    let after = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut disk = whole.clone();
        let mut index = disk.0["index"].to_vec();
        change(&mut index);
        disk.0.insert("index".into(), index.into());
        let (s, opening) = open(&SimFiles::from_disk(disk, false)).unwrap();
        assert_eq!(s.feed(0, 99).unwrap().len(), 60);
        (opening.index_made_again, opening.index_broke)
    };
    assert_eq!(after(&|_| ()), (false, None));
    let (mut damaged, mut other) = (0, 0);
    for at in (0..whole.0["index"].len()).step_by(4096 / 3) {
        match after(&|index| index[at] ^= 1) {
            (true, Some(Broke::Damaged { file, .. })) if file == "index" => damaged += 1,
            (true, Some(_)) => other += 1,
            // not looked at in an open
            (false, None) => {}
            wrong => panic!("a wrong bit at {at}: {wrong:?}"),
        }
    }
    println!("{damaged} damaged, {other} other reasons");
    assert!(damaged > 0);
    assert!(matches!(after(&|index| index.truncate(100)), (true, Some(_))));
    let mut disk = whole.clone();
    disk.0.remove("index");
    let opening = open(&SimFiles::from_disk(disk, false)).unwrap().1;
    assert_eq!((opening.index_made_again, opening.index_broke), (true, None), "it was gone");
    let index = SimFiles::from_disk(whole.clone(), false);
    let of = index.clone();
    let opening = Store::open(Arc::new(index), || engine(&of), ByBytes(2), settings()).unwrap().1;
    assert_eq!((opening.index_made_again, opening.index_broke), (true, None), "another rule");
}

/// A disk that keeps no sync. Only the index in redb has something to lose there.
#[cfg(feature = "redb")]
mod no_sync {
    use super::*;
    use ceg_store::{
        files::{Durability, File},
        sim::{Disk, SimFile},
        Result,
    };
    use std::panic::{catch_unwind, AssertUnwindSafe};

    /// It says so, and what was synced is no safer than what was not.
    #[derive(Clone)]
    struct Loose(SimFiles);
    struct LooseFile(SimFile);

    impl Files for Loose {
        type File = LooseFile;
        fn open(&self, name: &str, create: bool) -> Result<Option<LooseFile>> {
            Ok(self.0.open(name, create)?.map(LooseFile))
        }
        fn delete(&self, name: &str) -> Result<()> {
            self.0.delete(name)
        }
        fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
            self.0.names(folder)
        }
        fn free_space(&self) -> Result<Option<u64>> {
            Ok(None)
        }
        fn durability(&self) -> Durability {
            Durability::BestEffort
        }
    }
    impl File for LooseFile {
        fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
            self.0.read_at(buf, at)
        }
        fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
            self.0.write_at(buf, at)
        }
        fn sync(&self) -> Result<()> {
            Ok(())
        }
        fn truncate(&self, len: u64) -> Result<()> {
            self.0.truncate(len)
        }
        fn size(&self) -> Result<u64> {
            self.0.size()
        }
    }

    type Best = Store<Loose, ceg_store::index::RedbIndex<Loose>, ByBytes>;

    fn open_best(files: &SimFiles) -> Result<(Best, ceg_store::store::Opening)> {
        let files = Loose(files.clone());
        let index = || ceg_store::index::RedbIndex::open(files.clone());
        Store::open(Arc::new(files.clone()), index, ByBytes(1), settings())
    }

    /// A first open that was cut short may leave the note of the statements' first segment alone. That is still a new store.
    #[test]
    fn where_syncs_are_not_kept_the_first_note_alone_says_nothing() {
        let files = SimFiles::new();
        drop(open_best(&files).unwrap());
        let mut disk = files.disk();
        disk.0.retain(|name, _| name == "newest-log");
        assert_eq!(disk.0.len(), 1);
        let (_, opening) = open_best(&SimFiles::from_disk(disk, false)).unwrap();
        assert!(!opening.statements_lost && !opening.facts_lost, "{opening:?}");
    }

    #[test]
    fn where_syncs_are_not_kept_only_a_closed_index_is_believed() {
        let files = SimFiles::new();
        let b = statement(&[2], &[4], 1, 1, b"text");
        let (s, _) = open_best(&files).unwrap();
        assert_eq!(s.durability(), Durability::BestEffort);
        s.put(&[put(8, 8, &b)]).unwrap();
        s.put(&[put(1, 1, &b)]).unwrap();
        s.close().unwrap();
        let closed = files.disk();
        let made = |files: &SimFiles| open_best(files).unwrap().1.index_made_again;
        // a log that was begun anew is told of at every open, and that costs no index
        let mut lost = closed.clone();
        lost.0.retain(|name, _| !name.starts_with("own-"));
        let lost = SimFiles::from_disk(lost, false);
        let (anew, index) = (Loose(lost.clone()), Loose(lost.clone()));
        let mut word = settings();
        word.log.begin_lost_anew = true;
        let index = || ceg_store::index::RedbIndex::open(index);
        Store::open(Arc::new(anew), index, ByBytes(1), word).unwrap().0.close().unwrap();
        for _ in 0..2 {
            let (s, opening) = open_best(&lost).unwrap();
            assert!(!opening.damage.is_empty() && !opening.index_made_again, "{opening:?}");
            s.close().unwrap();
        }
        assert!(!made(&copy(&files)));
        // opened and not closed
        let (s, opening) = open_best(&files).unwrap();
        assert!(!opening.index_made_again);
        s.flush().unwrap();
        drop(s);
        assert!(made(&files));
        // the word of an earlier close, and the log went on since
        let (s, _) = open_best(&files).unwrap();
        s.put(&[put(2, 2, &b)]).unwrap();
        s.flush().unwrap();
        drop(s);
        let mut disk = files.disk();
        disk.0.insert("closed".into(), closed.0["closed"].clone());
        let files = SimFiles::from_disk(disk, false);
        assert!(made(&files));
        // or it lost its end
        let mut disk = closed.clone();
        let log = Arc::make_mut(disk.0.get_mut("log-00000001").unwrap());
        let short = log.len() - 100;
        log.truncate(short);
        assert!(made(&SimFiles::from_disk(disk, false)));
    }

    /// A segment was tidied, the store was closed, and then the power cut brought the old file back whole.
    fn an_old_file_is_back() -> (Disk, Vec<Vec<u8>>) {
        let files = SimFiles::new();
        let (s, _) = open_best(&files).unwrap();
        let mut rng = seeded(2);
        let all: Vec<Vec<u8>> = (0..30).map(|_| random_statement(&mut rng)).collect();
        all.iter().enumerate().for_each(|(i, b)| _ = s.put(&[put(i as u64, i as u64, b)]).unwrap());
        s.erase(&id(0)).unwrap();
        let old = files.disk().0["log-00000001"].clone();
        assert!(s.tidy(1).unwrap());
        s.close().unwrap();
        let mut disk = files.disk();
        disk.0.insert("log-00000001".into(), old);
        (disk, all)
    }

    fn all_there(s: &Best, all: &[Vec<u8>]) -> bool {
        let text = |n: usize| s.statement(&id(100 + n as u64)).unwrap().map(|v| v.text);
        text(0) == Some(Text::Erased) && (1..all.len()).all(|n| text(n) == Some(Text::Whole(all[n].clone())))
    }

    /// The log is opened twice here. What the first time finds and mends is told of like anywhere else: two files
    /// for a segment, and no word left about which of them a tidying was writing. The index goes too, for it may
    /// have the places of the other file.
    #[test]
    fn what_the_first_look_mends_is_told_of() {
        let (mut disk, all) = an_old_file_is_back();
        disk.0.insert("tidying".into(), Arc::new(vec![0; 600]));
        let wanted = open(&SimFiles::from_disk(disk.clone(), false)).unwrap().1.damage;
        assert!(!wanted.is_empty());
        let files = SimFiles::from_disk(disk, false);
        let (s, found) = open_best(&files).unwrap();
        assert_eq!((found.damage, found.index_made_again), (wanted, true));
        assert!(all_there(&s, &all));
        // and once only
        s.close().unwrap();
        let (s, found) = open_best(&files).unwrap();
        assert_eq!(found, Default::default());
        assert!(all_there(&s, &all));
    }

    /// Only the word of the close says how far the log went, and the first of the two opens has it. What is cut off is gone.
    #[test]
    fn a_lost_end_is_told_of_for_good() {
        let files = SimFiles::new();
        let b = statement(&[2], &[4], 1, 1, b"text");
        let (s, _) = open_best(&files).unwrap();
        (0..4).for_each(|n| _ = s.put(&[put(n, n, &b)]).unwrap());
        s.close().unwrap();
        let old_word = files.disk().0["confirmed"].clone();
        let (s, _) = open_best(&files).unwrap();
        s.put(&[put(4, 4, &b)]).unwrap();
        s.close().unwrap();
        let at = open_best(&copy(&files)).unwrap().0.newest().unwrap().unwrap().at;
        let mut disk = files.disk();
        Arc::make_mut(disk.0.get_mut("log-00000001").unwrap()).truncate(at.offset as usize);
        // the log's own word of how far it is confirmed is an older one that came back, and that far it is all there
        disk.0.insert("confirmed".into(), old_word);
        let files = SimFiles::from_disk(disk, false);
        for close in [false, true, false] {
            let (s, opening) = open_best(&files).unwrap();
            assert!(opening.statements_lost && s.feed(0, 9).unwrap().len() == 4, "{opening:?}");
            if close {
                s.close().unwrap();
            }
        }
    }

    /// Of a store that was used only the word of its close is left: it is not opened as a new one, and the word stays.
    #[test]
    fn the_word_of_a_close_is_all_that_is_left() {
        let files = SimFiles::new();
        let close = |put_one: bool| {
            let (s, _) = open_best(&files).unwrap();
            if put_one {
                s.put(&[put(1, 1, &statement(&[2], &[4], 1, 1, b"text"))]).unwrap();
            }
            s.close().unwrap();
            let mut disk = files.disk();
            disk.0.retain(|n, _| n == "closed");
            assert_eq!(disk.0.len(), 1);
            SimFiles::from_disk(disk, false)
        };
        assert!(open_best(&close(false)).unwrap().1.damage.is_empty(), "there was nothing in it");
        let left = close(true);
        for _ in 0..2 {
            assert!(matches!(open_best(&left).map(drop), Err(Error::Lost { .. })));
        }
    }

    /// The gap that is left, for the lead: the same with the word still there. The log then keeps the old file,
    /// deletes the new one and tells nobody, and the index has the places of the new one.
    #[test]
    fn an_old_file_that_comes_back() {
        let (disk, all) = an_old_file_is_back();
        let (s, found) = open_best(&SimFiles::from_disk(disk, false)).unwrap();
        assert!(all_there(&s, &all), "{found:?}");
    }

    /// The power goes and nothing that was synced since the last close is sure. The log may be damaged then, and
    /// nothing can be promised about what is left, but nothing panics and nothing wrong is served.
    #[test]
    fn where_syncs_are_not_kept_nothing_panics() {
        let (mut opened, mut refused, mut tried) = (0, 0, 0);
        for seed in 0..env("LOOSE", 60) {
            let files = SimFiles::new();
            let mut rng = seeded(seed);
            let (mut s, _) = open_best(&files).unwrap();
            let mut texts = vec![];
            for n in 0..60 {
                let b = random_statement(&mut rng);
                s.put(&[put(n, rng.below(IDS), &b)]).unwrap();
                texts.push(b);
                if n % 5 == 4 {
                    s.erase(&id(rng.below(IDS))).unwrap();
                }
                if n % 25 == 24 {
                    s.close().unwrap();
                    s = open_best(&files).unwrap().0;
                }
            }
            let record = files.record();
            for _ in 0..20 {
                tried += 1;
                let after = record.len() - rng.below(record.len() as u64 / 2) as usize;
                let disk = record.disk(after, 2, &mut rng);
                let files = SimFiles::from_disk(disk, false);
                let looked = catch_unwind(AssertUnwindSafe(|| {
                    let (s, _) = open_best(&files)?;
                    for held in s.feed(0, 9999)? {
                        if let Text::Whole(b) = s.read(&held)?.text {
                            assert_eq!(
                                b,
                                texts[u64::from_be_bytes(held.statement[..8].try_into().unwrap()) as usize - 100]
                            );
                        }
                    }
                    s.put(&[put(1 << 30, 1, b"\0\0\0\0")])?;
                    s.close()
                }));
                match looked.expect("a panic") {
                    Ok(()) => opened += 1,
                    Err(Error::Damaged { .. } | Error::Lost { .. }) => refused += 1,
                    Err(e) => panic!("no answer to a damaged disk: {e:?}"),
                }
            }
        }
        println!("{tried} disks: {opened} opened, {refused} did not");
        // with SHIFT 0 to 15: 1165 to 1179 of 1200, and 21 to 35. Without damage none is refused
        assert!(opened > 1000 && refused > 10, "{opened}, {refused}");
    }
}

/// A disk that deletes no file while somebody has it open, as some systems do.
mod no_delete_while_open {
    use super::*;
    use ceg_store::{
        files::{Durability, File},
        sim::SimFile,
        Result,
    };
    use std::{
        collections::HashMap,
        sync::{Mutex, PoisonError},
    };

    type Count = Arc<Mutex<HashMap<String, usize>>>;

    #[derive(Clone)]
    struct Strict(SimFiles, Count);
    /// The file goes before it is counted as closed.
    struct StrictFile(SimFile, String, Count);

    impl Files for Strict {
        type File = StrictFile;
        fn open(&self, name: &str, create: bool) -> Result<Option<StrictFile>> {
            let mut open = self.1.lock().unwrap();
            let file = self.0.open(name, create)?;
            Ok(file.map(|f| {
                *open.entry(name.into()).or_default() += 1;
                StrictFile(f, name.into(), self.1.clone())
            }))
        }
        fn delete(&self, name: &str) -> Result<()> {
            match self.1.lock().unwrap().get(name) {
                Some(n) if *n > 0 => Err(Error::Io(std::io::Error::other(format!("{name} is open")))),
                _ => self.0.delete(name),
            }
        }
        fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
            self.0.names(folder)
        }
        fn free_space(&self) -> Result<Option<u64>> {
            self.0.free_space()
        }
        fn durability(&self) -> Durability {
            self.0.durability()
        }
    }

    impl File for StrictFile {
        fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
            self.0.read_at(buf, at)
        }
        fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
            self.0.write_at(buf, at)
        }
        fn sync(&self) -> Result<()> {
            self.0.sync()
        }
        fn truncate(&self, len: u64) -> Result<()> {
            self.0.truncate(len)
        }
        fn size(&self) -> Result<u64> {
            self.0.size()
        }
    }

    impl Drop for StrictFile {
        fn drop(&mut self) {
            *self.2.lock().unwrap_or_else(PoisonError::into_inner).get_mut(&self.1).unwrap() -= 1;
        }
    }

    fn open_strict(files: &Strict) -> Result<Store<Strict, MemoryIndex, ByBytes>> {
        Ok(Store::open(Arc::new(files.clone()), || Ok(MemoryIndex::new()), ByBytes(1), settings())?.0)
    }

    /// A writer that is still there when its store is opened again is shut out and harms nothing: the open
    /// works, also where an open file cannot be deleted, and the old writer can write no more.
    #[test]
    fn a_writer_that_outlives_its_store() {
        for closed in [true, false] {
            let files = Strict(SimFiles::new(), Count::default());
            let s = open_strict(&files).unwrap();
            let b = statement(&[], &[4], 0, 0, b"text");
            s.put(&[put(1, 1, &b)]).unwrap();
            s.change(&[Change { space: 1, key: b"k", value: Some(b"v") }]).unwrap();
            s.put_piece(&id(1), 5, &mut &b"whole"[..]).unwrap();
            let mut old = s.begin_piece(&id(2), 60).unwrap();
            old.write(&[b'x'; 30]).unwrap();
            if closed {
                s.close().unwrap();
            } else {
                drop(s);
            }
            for _ in 0..2 {
                drop(open_strict(&files).unwrap());
                assert!(matches!(old.write(&[b'x'; 10]), Err(Error::Invalid(_))));
            }
            drop(old);

            let s = open_strict(&files).unwrap();
            assert!(!s.is_stopped());
            assert_eq!(s.statement(&id(101)).unwrap().unwrap().text, Text::Whole(b.clone()));
            assert_eq!(s.fact(1, b"k").unwrap().unwrap(), b"v");
            assert_eq!(s.read_piece(&id(1), 0, 9).unwrap().unwrap(), b"whole");
            assert_eq!(s.pieces(&[0; 32], 9).unwrap(), [id(1)]);
            assert!(!files.0.disk().0.values().any(|f| f.windows(10).any(|w| w == [b'x'; 10])), "the old bytes");
            // the name can be used again
            s.put_piece(&id(2), 3, &mut &b"new"[..]).unwrap();
            assert_eq!(s.read_piece(&id(2), 0, 9).unwrap().unwrap(), b"new");
            s.close().unwrap();
        }
    }
}

/// A piece that is damaged is held: putting it again says so, reads nothing and mends nothing. Removing it first does.
#[test]
fn a_damaged_piece_is_mended_by_removing_it_first() {
    let name = |h: &Id| format!("bytes/{:02x}/{}", h[0], h.iter().map(|b| format!("{b:02x}")).collect::<String>());
    for what in ["its file", "its file is gone", "its record"] {
        for index in [true, false] {
            let (files, hash) = (SimFiles::new(), id(7));
            let (s, _) = open(&files).unwrap();
            assert!(s.put_piece(&hash, 5, &mut &b"piece"[..]).unwrap());
            // the last commit of a log would look like one that was never confirmed
            s.change(&[Change { space: 1, key: b"last", value: Some(b"v") }]).unwrap();
            s.close().unwrap();
            match what {
                "its file" => assert!(files.damage(&name(&hash), 2, 1)),
                "its file is gone" => files.delete(&name(&hash)).unwrap(),
                _ => {
                    // the checksum in the record's value, 4 bytes behind the two lengths
                    let log = files.disk().0["own-00000001"].to_vec();
                    let value = [5u64.to_le_bytes(), (64u64 << 10).to_le_bytes()].concat();
                    let at = log.windows(16).position(|w| w == value).unwrap() as u64;
                    assert!(files.damage("own-00000001", at + 17, 1));
                }
            }
            if !index {
                files.delete("index").unwrap();
            }
            let (s, opening) = open(&files).unwrap();
            assert!(!opening.facts_lost, "{what}: its key is known");
            let damaged = || matches!(s.read_piece(&hash, 0, 9), Err(Error::Damaged { .. }));
            assert!(s.has_piece(&hash).unwrap() && damaged(), "{what}");
            // nothing is asked of whoever has the bytes
            struct Nobody;
            impl std::io::Read for Nobody {
                fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                    panic!("it was read");
                }
            }
            assert!(!s.put_piece(&hash, 5, &mut Nobody).unwrap() && damaged(), "{what}");
            assert!(matches!(s.begin_piece(&hash, 5), Err(Error::Invalid(_))));

            assert!(s.remove_piece(&hash).unwrap() && !s.has_piece(&hash).unwrap());
            assert!(s.put_piece(&hash, 5, &mut &b"piece"[..]).unwrap());
            assert_eq!(s.read_piece(&hash, 0, 9).unwrap().unwrap(), b"piece");
            drop(s);
            let (s, _) = open(&files).unwrap();
            assert_eq!(s.read_piece(&hash, 0, 9).unwrap().unwrap(), b"piece", "{what}");
        }
    }
}
