//! **Nobody is told of an erasure, or that a fact was replaced or deleted, before the text is in no file**: whatever was read wrong, was hurt on the
//! disk or was lost with an end, and wherever a process died. The log's own words say it under "What no erasure would reach". Most of the later half was
//! written by an independent reviewer against the first version of that rule.
mod log_common;
mod other_common;
use ceg_store::{
    files::Files,
    index::{Commit, Fact},
    log::{Change, Damage, Harm, Log, Settings},
    sim::{Disk, Fault, SimFiles},
    types::{At, Position, Put},
    Error, Result,
};
use log_common::{content, made_again, open, Model, Rng, Store, TestRule, SETTINGS};
use other_common::*;
use std::{collections::BTreeMap, sync::Arc};

/// Statements from which the rule reads nothing, each with a text of its own.
fn say(i: u8, len: usize) -> Vec<u8> {
    let mut b = vec![0; 11];
    b.extend(format!("text {i:03} ").bytes().cycle().take(len));
    b
}

/// The same, and the rule reads from it: so many names and as many keys, and a room.
fn say_with_names(names: u8, i: u8, len: usize) -> Vec<u8> {
    let mut b = say(i, len);
    b[..4].copy_from_slice(&[names, names, 1, i]);
    b
}

fn put_bytes<F: Files>((log, m): &mut Store<F>, statement: u8, row: u8, bytes: &[u8]) -> At {
    let put = Put { statement: [statement; 32], row: [row; 32], first_held: 1, bytes };
    let c = log.put(&[put], &TestRule).unwrap();
    m.add(&c);
    c.entries[0].at
}

fn put<F: Files>(s: &mut Store<F>, i: u8, len: usize) -> At {
    put_bytes(s, i, i, &say(i, len))
}

fn erase<F: Files>((log, m): &mut Store<F>, row: u8) {
    let c = log.erase(&[row; 32], &m.voices(&[row; 32]), &TestRule).unwrap();
    m.add(&c);
}

fn change<F: Files>((log, m): &mut Store<F>, key: &[u8], value: Option<&[u8]>) -> Option<At> {
    let c = log.change(&[Change { space: 1, key, value }], &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
    m.fact(1, key).unwrap()
}

/// One large segment of each.
const LARGE: Settings = Settings { statements: 1 << 20, facts: 1 << 20, ..SETTINGS };

fn new(settings: Settings) -> (SimFiles, Store<SimFiles>) {
    let files = SimFiles::new();
    let store = open(&files, settings, Model::default()).unwrap().0;
    (files, store)
}

const ONE: &str = "log-00000001";

/// What a last commit can ask for beside itself: that a text is overwritten.
struct Work {
    file: &'static str,
    begin: fn(&mut Store<SimFiles>),
    work: fn(&mut Store<SimFiles>),
    /// The text that goes.
    text: Vec<u8>,
    /// Whether this tells of it. The commit begins there.
    tells: fn(&Commit, u32) -> bool,
}

fn work() -> Vec<Work> {
    let fact = |s: &mut Store<SimFiles>| _ = change(s, b"a", Some(&[7; 200]));
    vec![
        Work {
            file: ONE,
            begin: |s| (1..4).for_each(|i| _ = put(s, i, 200)),
            work: |s| _ = s.0.erase(&[2; 32], &[s.1.rows[&2].at], &TestRule).unwrap(),
            text: say(2, 200)[11..].to_vec(),
            tells: |c, _| c.erased == [[2; 32]],
        },
        Work {
            file: ONE,
            begin: |s| (1..4).for_each(|i| _ = put(s, i, 200)),
            work: |s| _ = s.0.erase_voice(&[2; 32], 2, s.1.rows[&2].at, &TestRule).unwrap(),
            text: say(2, 200)[11..].to_vec(),
            tells: |c, _| c.erased_voices == [2],
        },
        Work {
            file: "own-00000001",
            begin: fact,
            work: |s| _ = change(s, b"a", Some(&[8; 90])),
            text: vec![7; 200],
            tells: |c, at| c.facts.iter().any(|f| matches!(f, Fact::Put(_, _, new) if new.offset >= at)),
        },
        Work {
            file: "own-00000001",
            begin: fact,
            work: |s| _ = change(s, b"a", None),
            text: vec![7; 200],
            tells: |c, _| c.facts.iter().any(|f| matches!(f, Fact::Deleted(..))),
        },
    ]
}

/// The disks on which that commit is whole and the text is there still, where the process died in between, and the bytes of the
/// commit. `index`: what an index has that was not told of it.
fn died(w: &Work) -> (Vec<(usize, Disk)>, std::ops::Range<u64>, Model) {
    let (files, mut s) = new(LARGE);
    (w.begin)(&mut s);
    let index = s.1.clone();
    let (from, begins) = (files.record().len(), bytes(&files, w.file).len() as u64);
    (w.work)(&mut s);
    let end = bytes(&files, w.file).len() as u64;
    let record = files.record();
    let disks = (from..=record.len())
        .map(|after| (after - from, record.killed(after)))
        .filter(|(_, files)| bytes(files, w.file).len() as u64 == end && is_in_a_file(files, &w.text));
    (disks.map(|(after, files)| (after, files.disk())).collect(), begins..end, index)
}

/// An open and the walk behind it. Whoever is told of the work finds it done: the text is in no file when the index hears of it.
/// Whether it heard, and whether nothing was told that is damaged or cut off.
fn is_done(files: &Hooked, from: (Position, Position), w: &Work, begins: u64, place: &str) -> Result<(bool, bool)> {
    let (log, opening) = Log::open_saying(Arc::new(files.clone()), LARGE, from, &TestRule, &mut |_| Ok(()))?;
    let mut heard = false;
    let damage = log.walk(from, &TestRule, &mut |c| {
        if (w.tells)(&c, begins as u32) {
            heard = true;
            assert!(!is_in_a_file(&files.disk, &w.text), "{place}: told, and the text is there");
        }
        Ok(())
    })?;
    let quiet = opening.cut == 0 && damage.is_empty();
    // an open before this one may have cut it off, and have said so
    assert!(heard || !quiet || place.contains("stopped"), "{place}: nobody hears of it");
    Ok((heard, quiet))
}

/// A commit was synced, and the process died before what it asks for was done. The reads of the next open go wrong at any byte of it, from any
/// of them on and up to eight times in a row. So whoever is told of it finds it done. And an open that fails has lost nothing:
/// the next one does it.
#[test]
fn however_often_a_read_goes_wrong_nobody_hears_of_work_that_is_not_done() {
    for w in work() {
        let (disks, commit, index) = died(&w);
        let (mut quiet, mut failed, mut told) = (0, 0, 0);
        for (after, disk) in &disks {
            for (byte, first, many) in (commit.clone())
                .step_by(8)
                .flat_map(|byte| (0..18).flat_map(move |first| (1..=8).map(move |many| (byte, first, many))))
            {
                // with an index that has all but this commit, and with none
                let from = if many % 2 == 0 { index.covers } else { Default::default() };
                let files = Hooked::new(SimFiles::from_disk(disk.clone(), false));
                files.set(wrong_reads(w.file, byte, move |n| (first..first + many).contains(&n)));
                let place = format!("{}, byte {byte}, {many} from read {first} on, after {after}", w.file);
                let opened = is_done(&files, from, &w, commit.start, &place);
                files.heal();
                match opened {
                    Ok((_, true)) => quiet += 1,
                    Ok((_, false)) => told += 1,
                    Err(Error::Damaged { .. }) => {
                        failed += 1;
                        let next = is_done(&files, from, &w, commit.start, &place).unwrap();
                        assert_eq!(next, (true, true), "{place}: the next one");
                    }
                    Err(e) => panic!("{place}: {e}"),
                }
            }
        }
        assert!(quiet > 1000 && failed > 100 && told > 100, "{}: {quiet} quiet, {failed} failed, {told} told", w.file);
    }
}

/// The same where a bit of that commit is wrong on the disk, and the open that finds it is killed at every step: then the next one does it.
#[test]
fn an_open_that_is_stopped_leaves_the_work_to_the_next() {
    for w in work() {
        let (disks, commit, index) = died(&w);
        let mut opens = 0;
        for (after, disk) in &disks {
            for (byte, from) in commit.clone().flat_map(|byte| [(byte, index.covers), (byte, Default::default())]) {
                let files = SimFiles::from_disk(disk.clone(), false);
                assert!(files.damage(w.file, byte, 1));
                let files = SimFiles::from_disk(files.disk(), true);
                let place = format!("{}, byte {byte}, after {after}", w.file);
                let (_, quiet) = is_done(&Hooked::new(files.clone()), from, &w, commit.start, &place).unwrap();
                let record = files.record();
                for step in 0..record.len() {
                    let place = format!("{place}, stopped at step {step}");
                    let (heard, _) =
                        is_done(&Hooked::new(record.killed(step)), from, &w, commit.start, &place).unwrap();
                    assert!(heard || !quiet, "{place}: nobody hears of it");
                    opens += 1;
                }
            }
        }
        assert!(opens > 1000, "{}: {opens}", w.file);
    }
}

/// The same, and a bit of that commit is wrong on the disk, or two are. Then the text goes before anybody hears of it, or the open says that
/// something is damaged there.
#[test]
fn no_wrong_bit_lets_anybody_hear_of_work_that_is_not_done() {
    for w in work() {
        let (disks, commit, index) = died(&w);
        let (mut quiet, mut told) = (0, 0);
        for (after, disk) in &disks {
            for byte in commit.clone() {
                for second in [None].into_iter().chain((commit.start + byte % 7..commit.end).step_by(7).map(Some)) {
                    for from in [index.covers, Default::default()] {
                        let files = SimFiles::from_disk(disk.clone(), false);
                        assert!(files.damage(w.file, byte, 1));
                        if let Some(second) = second.filter(|second| *second != byte) {
                            assert!(files.damage(w.file, second, 1));
                        }
                        let place = format!("{}, bytes {byte} and {second:?}, after {after}", w.file);
                        match is_done(&Hooked::new(files), from, &w, commit.start, &place).unwrap() {
                            (_, true) => quiet += 1,
                            (_, false) => told += 1,
                        }
                    }
                }
            }
        }
        assert!(quiet > 20 && told > 1000, "{}: {quiet} quiet, {told} told", w.file);
    }
}

/// The list of an erasure cannot be read, and the next open does it all the same. The row keeps its place in every list as if nothing
/// had happened: what the rule reads from it is kept.
#[test]
fn a_row_keeps_its_places_where_the_list_of_its_erasure_is_hurt() {
    let (files, mut s) = new(LARGE);
    // it names two rows, has two keys and is in a room
    let mut text = say(2, 200);
    text[..3].copy_from_slice(&[2, 2, 1]);
    put(&mut s, 1, 200);
    let c = s.0.put(&[Put { statement: [2; 32], row: [2; 32], first_held: 1, bytes: &text }], &TestRule).unwrap();
    s.1.add(&c);
    put(&mut s, 3, 200);
    let (from, begins) = (files.record().len(), u64::from(s.0.covers().0.offset));
    s.0.erase(&[2; 32], &[s.1.rows[&2].at], &TestRule).unwrap();
    let sound = made_again(&s.0).unwrap();
    assert!(sound.rows[&2].reading.keys.len() == 2 && sound.erased.contains(&2));
    let record = files.record();
    let after = (from..=record.len()).rfind(|n| is_in_a_file(&record.killed(*n), &text[11..])).unwrap();
    // its head has the row and is 72 bytes long
    for byte in begins + 72..begins + 72 + 24 {
        let files = record.killed(after);
        assert!(files.damage(ONE, byte, 1));
        let ((log, m), damage) = open(&files, LARGE, Model::default()).unwrap();
        assert!(damage.is_empty() && !is_in_a_file(&files, &text[11..]), "byte {byte}: {damage:?}");
        assert_eq!((&m.erased, &made_again(&log).unwrap().rows), (&sound.erased, &sound.rows), "byte {byte}");
    }
}

/// An erasure is alone in its segment, and the header of that is damaged; the process died before the log's word of it arrived. Its record is
/// read wrong some times, and then it is whole. Whoever hears of it finds it done.
#[test]
fn an_erasure_in_a_segment_without_a_header_is_done_before_it_is_told() {
    let (files, mut s) = new(SETTINGS);
    (1..9).for_each(|i| _ = put(&mut s, i, 300));
    // one that leaves no room for a commit: it is 187 bytes longer than its text
    let room = SETTINGS.statements - s.0.covers().0.offset;
    put(&mut s, 9, room as usize - 187 - 40);
    let (from, before) = (files.record().len(), s.0.covers().0.segment);
    s.0.erase(&[2; 32], &[s.1.rows[&2].at], &TestRule).unwrap();
    let last = format!("log-{:08}", s.0.covers().0.segment);
    assert!(s.0.covers().0.segment > before, "it is alone there");
    drop(s);
    let (record, text) = (files.record(), say(2, 300)[11..].to_vec());
    let mut heard = 0;
    for after in (from..=record.len()).filter(|n| is_in_a_file(&record.killed(*n), &text)) {
        if bytes(&record.killed(after), &last).len() <= 1024 {
            continue;
        }
        // in the head of its record, and in its list
        for (byte, first, many) in
            [45, 80].into_iter().flat_map(|b| (0..18).flat_map(move |f| (1..=8).map(move |many| (b, f, many))))
        {
            let files = record.killed(after);
            // its two copies
            assert!(files.damage(&last, 20, 1) && files.damage(&last, 512 + 20, 1));
            let files = Hooked::new(files);
            files.set(wrong_reads(&last, 1024 + byte, move |n| (first..first + many).contains(&n)));
            let opened = open(&files, SETTINGS, Model::default());
            files.heal();
            let Ok(((_, m), _)) = opened else { continue };
            if m.erased.contains(&2) {
                heard += 1;
                assert!(!is_in_a_file(&files.disk, &text), "after {after}, byte {byte}, {many} from read {first} on");
            }
        }
    }
    assert!(heard > 50, "{heard}");
}

/// A row was erased and then put again. The ends of both commits are damaged, so the open cannot say which one is the last, and the list of the
/// erasure cannot be read either. What was put again stays.
#[test]
fn what_was_put_after_an_erasure_stays_where_both_ends_are_hurt() {
    let (files, mut s) = new(LARGE);
    let first = put(&mut s, 1, 200);
    s.0.erase(&[1; 32], &[first], &TestRule).unwrap();
    let erased = u64::from(s.0.covers().0.offset);
    let again = say(9, 200);
    s.0.put(&[Put { statement: [9; 32], row: [1; 32], first_held: 1, bytes: &again }], &TestRule).unwrap();
    let end = u64::from(s.0.covers().0.offset);
    drop(s);
    for (a, b) in (0..56).step_by(5).flat_map(|a| (0..56).step_by(9).map(move |b| (a, b))) {
        let files = SimFiles::from_disk(files.disk(), false);
        assert!(files.damage(ONE, erased - 56 + a, 1) && files.damage(ONE, end - 56 + b, 1));
        assert!(files.damage(ONE, erased - 56 - 20, 1));
        let ((log, m), _) = open(&files, LARGE, Model::default()).unwrap();
        assert!(m.erased == [1].into() && !is_in_a_file(&files, &say(1, 200)[11..]), "{a} {b}");
        let here = log.statement(m.rows[&2].at, &[9; 32]).unwrap();
        assert_eq!(here.bytes.as_ref(), Some(&again), "{a} {b}");
    }
}

/// The word of a tidying is damaged and its old file is back. So the open writes that word once more, behind the last commit: an erasure
/// which was not done when the process died, and whose places are in the new file, or cannot be read. That something is behind it now does not mean
/// that it was done.
#[test]
fn the_word_of_a_tidying_that_an_open_writes_does_not_say_that_an_erasure_was_done() {
    let (files, mut s) = new(SETTINGS);
    (0..20).for_each(|i| _ = put(&mut s, i, 300));
    assert_eq!((s.1.rows[&1].at.segment, s.1.rows[&3].at.segment), (1, 1));
    let c = s.0.erase(&[0; 32], &[s.1.rows[&1].at], &TestRule).unwrap();
    s.1.add(&c);
    let old = bytes(&files, ONE);
    let c = s.0.tidy(1, s.1.covers.0).unwrap().unwrap();
    s.1.add(&c);
    // its word ends here, and is 104 bytes long with its end
    let word = s.1.covers.0;
    put(&mut s, 30, 300);
    let (index, from, begins) = (s.1.clone(), files.record().len(), s.0.covers().0);
    s.0.erase(&[2; 32], &[s.1.rows[&3].at], &TestRule).unwrap();
    assert_eq!(s.0.covers().0.segment, begins.segment);
    drop(s);
    let (record, text) = (files.record(), say(2, 300)[11..].to_vec());
    let after = (from..=record.len()).rfind(|n| is_in_a_file(&record.killed(*n), &text)).unwrap();
    let [of_word, last] = [word, begins].map(|at| format!("log-{:08}", at.segment));
    let hurt = || {
        let files = record.killed(after);
        replace(&files, ONE, &old);
        assert!(files.damage(&of_word, u64::from(word.offset) - 104 + 20, 1));
        files
    };
    for (covered, index) in [(true, index), (false, Model::default())] {
        for byte in [None].into_iter().chain((72..96).map(Some)) {
            let files = hurt();
            assert!(byte.is_none_or(|byte| files.damage(&last, u64::from(begins.offset) + byte, 1)));
            let end = bytes(&files, &last).len();
            let files = SimFiles::from_disk(files.disk(), true);
            let ((log, m), damage) = open(&files, SETTINGS, index.clone()).unwrap();
            let covers = log.covers().0;
            assert!(covers.segment > begins.segment || covers.offset as usize > end, "no word was written");
            // an index that has the damaged word already does not read it again
            assert!(m.erased.contains(&3) && (covered || !damage.is_empty()), "byte {byte:?}: {damage:?}");
            assert!(!is_in_a_file(&files, &text), "byte {byte:?}: the text is there");
            // and where that open is killed at any step
            let record = files.record();
            for step in 0..record.len() {
                let files = record.killed(step);
                let ((_, m), _) = open(&files, SETTINGS, index.clone()).unwrap();
                assert!(m.erased.contains(&3) && !is_in_a_file(&files, &text), "byte {byte:?}, stopped at step {step}");
            }
        }
        // and where nothing is wrong with it, and it is read wrong until that word is written
        for (byte, first, many) in
            [45, 80].into_iter().flat_map(|b| (0..18).flat_map(move |f| (1..=8).map(move |many| (b, f, many))))
        {
            let files = Hooked::new(hurt());
            let wrong = move |n| (first..first + many).contains(&n);
            files.set(wrong_reads(&last, u64::from(begins.offset) + byte, wrong));
            let opened = open(&files, SETTINGS, index.clone());
            files.heal();
            let Ok(((_, m), _)) = opened else { continue };
            let done = !m.erased.contains(&3) || !is_in_a_file(&files.disk, &text);
            assert!(done, "byte {byte}, {many} from read {first} on");
        }
    }
}

/// An erasure was confirmed by its sync and the process died before the text was overwritten. The next open has to do that. Some
/// of its reads of the record go wrong: `many` in a row, each time another one. How often the text was still there afterwards, without a word.
fn left_by_wrong_reads(many: usize) -> Vec<String> {
    let (files, mut s) = new(LARGE);
    let at = put(&mut s, 1, 200);
    put(&mut s, 2, 200);
    let (from, begins) = (files.record().len(), s.0.covers().0.offset);
    s.0.erase(&[1; 32], &[at], &TestRule).unwrap();
    drop(s);
    let record = files.record();
    let text = say(1, 200)[11..].to_vec();
    let mut left = vec![];
    let mut asked = 0;
    // before the text is overwritten, and after the record arrived
    for after in from + 2..=from + 3 {
        // in the head of the erasure, and in its body
        for byte in [45, 80] {
            for first in 0..16 {
                let files = Hooked::new(record.killed(after));
                assert!(is_in_a_file(&files.disk, &text));
                let wrong = move |n| (first..first + many).contains(&n);
                files.set(wrong_reads(ONE, u64::from(begins) + byte, wrong));
                let opened = open(&files, LARGE, Model::default());
                files.heal();
                let Ok(((_, m), damage)) = opened else { continue };
                asked += 1;
                let quiet = damage.is_empty() && m.erased.contains(&1);
                if quiet && is_in_a_file(&files.disk, &text) {
                    left.push(format!("byte {byte}, read {first}, after {after}"));
                }
            }
        }
    }
    assert!(asked > 20, "{asked}");
    left
}

#[test]
fn one_wrong_read_does_not_cost_an_erasure() {
    assert_eq!(left_by_wrong_reads(1), [""; 0]);
}

#[test]
fn wrong_reads_in_a_row_do_not_cost_an_erasure() {
    for many in 2..=6 {
        assert_eq!(left_by_wrong_reads(many), [""; 0], "{many} in a row");
    }
}

// ---- what a reviewer found ----

/// An open and the walk behind it, over everything. What `tells` means is told: whether the text was still in a file then.
fn told_too_early(files: &Hooked, set: Settings, text: &[u8], tells: &dyn Fn(&Commit) -> bool) -> Result<bool> {
    let nothing = Default::default();
    let (log, _) = Log::open_saying(Arc::new(files.clone()), set, nothing, &TestRule, &mut |_| Ok(()))?;
    let mut early = false;
    log.walk(nothing, &TestRule, &mut |c| {
        early |= tells(&c) && is_in_a_file(&files.disk, text);
        Ok(())
    })?;
    Ok(early)
}

/// The file ends inside the last commit, or the header of its only segment is hurt and a bit of the commit too. The open that finds it goes on in a
/// new segment, and is killed at each step. So the next one finds an empty last segment, and has to look at the one before.
#[test]
fn an_open_that_began_a_segment_and_was_stopped_leaves_the_work_to_the_next() {
    for w in work() {
        let (disks, commit, _) = died(&w);
        let tells = |c: &Commit| (w.tells)(c, commit.start as u32);
        let mut opens = 0;
        for (after, disk) in &disks {
            let lost = (commit.start + 1..commit.end).map(|len| (format!("cut to {len}"), Some(len), vec![]));
            let hurt = commit.clone().step_by(3).map(|byte| (format!("byte {byte}"), None, vec![20, 532, byte]));
            for (how, len, bits) in lost.chain(hurt) {
                let files = SimFiles::from_disk(disk.clone(), false);
                len.into_iter().for_each(|len| cut(&files, w.file, len));
                bits.iter().for_each(|byte| assert!(files.damage(w.file, *byte, 1)));
                let files = SimFiles::from_disk(files.disk(), true);
                let place = format!("{}, after {after}, {how}", w.file);
                // where nothing says which log it is there is none
                let first = told_too_early(&Hooked::new(files.clone()), LARGE, &w.text, &tells);
                let Ok(early) = first else { continue };
                assert!(!early, "{place}: told before it was done");
                let record = files.record();
                for step in 0..record.len() {
                    let (files, place) = (record.killed(step), format!("{place}, stopped at step {step}"));
                    let early = told_too_early(&Hooked::new(files.clone()), LARGE, &w.text, &tells).unwrap();
                    assert!(!early, "{place}: told before it was done");
                    let ((mut log, m), _) = open(&files, LARGE, Model::default()).unwrap();
                    let tidied = log.tidy_facts(log.covers().1, &|x, k| m.fact(x, k), true);
                    assert!(!matches!(tidied, Err(Error::Invalid(_))), "{place}: {tidied:?}");
                    opens += 1;
                }
            }
        }
        assert!(opens > 1000, "{}: {opens}", w.file);
    }
}

const SMALL: Settings = Settings { statements: 4096, ..SETTINGS };

/// Twelve statements, the first of them erased and its segment tidied, if it has to be.
fn twelve(tidied: bool) -> (SimFiles, Store<SimFiles>, String) {
    let (files, mut s) = new(SMALL);
    (0..12).for_each(|i| _ = put(&mut s, i, 400));
    if !tidied {
        return (files, s, ONE.into());
    }
    erase(&mut s, 0);
    let c = s.0.tidy(1, s.0.covers().0).unwrap().unwrap();
    s.1.add(&c);
    put(&mut s, 50, 30);
    (files, s, format!("{ONE}-b"))
}

/// An erasure looks at its place, writes its commit and looks again. The reads of the statement's head go wrong there, from any on and any times
/// in a row. An erasure that says it is done has done it; one that fails stops the log, and the next open does it.
#[test]
fn a_head_that_is_read_wrong_costs_no_erasure() {
    for tidied in [true, false] {
        let mut done = 0;
        for (byte, first, many) in [2, 42, 200]
            .into_iter()
            .flat_map(|byte| (0..8).flat_map(move |first| (1..=6).map(move |many| (byte, first, many))))
        {
            let (files, s, name) = twelve(tidied);
            let files = Hooked::new(SimFiles::from_disk(files.disk(), false));
            let (mut log, m) = open(&files, SMALL, s.1).unwrap().0;
            let (at, text) = (m.rows[&4].at, say(3, 400)[11..].to_vec());
            assert!(at.segment == 1 && is_in_a_file(&files.disk, &text));
            files.set(wrong_reads(&name, u64::from(at.offset) + byte, move |n| (first..first + many).contains(&n)));
            let said = log.erase(&[3; 32], &[at], &TestRule);
            files.heal();
            let place = format!("tidied {tidied}, byte {byte}, {many} from read {first} on: {said:?}");
            if said.is_ok() {
                done += 1;
                assert!(!is_in_a_file(&files.disk, &text), "{place}");
                log.put(&[Put { statement: [77; 32], row: [77; 32], first_held: 1, bytes: b"more" }], &TestRule)
                    .unwrap();
            }
            drop(log);
            let ((_, m), _) = open(&files, SMALL, Model::default()).unwrap();
            assert!(!m.erased.contains(&4) || !is_in_a_file(&files.disk, &text), "{place}: after a new open");
        }
        assert!(done > 100, "tidied {tidied}: {done}");
    }
}

/// The same in the open that has to do it: any byte of the text's own segment, which was tidied.
#[test]
fn a_read_that_goes_wrong_where_the_text_is_costs_no_erasure() {
    let (files, mut s, name) = twelve(true);
    let (text, from) = (say(3, 400)[11..].to_vec(), files.record().len());
    let at = s.1.rows[&4].at;
    s.0.erase(&[3; 32], &[at], &TestRule).unwrap();
    drop(s);
    let (record, mut opens) = (files.record(), 0);
    for disk in (from + 2..record.len()).map(|after| record.killed(after).disk()) {
        let files = SimFiles::from_disk(disk.clone(), false);
        if !is_in_a_file(&files, &text) {
            continue;
        }
        for byte in (0..bytes(&files, &name).len() as u64).step_by(40) {
            for (first, many) in (0..14).flat_map(|first| (1..=6).map(move |many| (first, many))) {
                let files = Hooked::new(SimFiles::from_disk(disk.clone(), false));
                files.set(wrong_reads(&name, byte, move |n| (first..first + many).contains(&n)));
                // an open that fails leaves it to the next one
                let early = told_too_early(&files, SMALL, &text, &|c| c.erased == [[3; 32]]).unwrap_or(false);
                assert!(!early, "byte {byte}, {many} from read {first} on");
                opens += 1;
            }
        }
    }
    assert!(opens > 10_000, "{opens}");
}

/// Two voices of one row, as long as each other, and something before them was erased and tidied away: so the second one's place in the new file is that of the
/// first in the old one. The word of the tidying is hurt, the old file is back, and the process died in an erasure that came after the tidying. Each voice
/// keeps what was read from it.
#[test]
fn each_voice_keeps_its_own_reading_where_the_old_file_is_back() {
    let set = Settings { statements: 8192, ..SETTINGS };
    let mut opens = 0;
    for len in (189..989).step_by(8) {
        let (files, mut s) = new(set);
        put(&mut s, 1, len);
        erase(&mut s, 1);
        let first = put_bytes(&mut s, 21, 9, &say_with_names(1, 21, 300));
        put_bytes(&mut s, 22, 9, &say_with_names(1, 22, 300));
        (30..50).for_each(|i| _ = put(&mut s, i, 900));
        let readings = [2, 3].map(|n| s.1.rows[&n].reading.clone());
        let old = bytes(&files, ONE);
        let c = s.0.tidy(1, s.0.covers().0).unwrap().unwrap();
        s.1.add(&c);
        if s.1.rows[&3].at != first {
            continue;
        }
        let (word, from) = (s.1.covers.0, files.record().len());
        s.0.erase(&[9; 32], &s.1.voices(&[9; 32]), &TestRule).unwrap();
        drop(s);
        let (record, text) = (files.record(), say_with_names(1, 21, 300)[11..].to_vec());
        let of_word = format!("log-{:08}", word.segment);
        for after in from..record.len() {
            let files = SimFiles::from_disk(record.killed(after).disk(), false);
            replace(&files, ONE, &old);
            assert!(files.damage(&of_word, u64::from(word.offset) - 104 + 42, 1));
            let ((_, m), _) = open(&files, set, Model::default()).unwrap();
            let now = [2, 3].map(|n| m.rows[&n].reading.clone());
            assert_eq!(now, readings, "after {after}");
            assert!(!m.erased.contains(&2) || !is_in_a_file(&files, &text), "after {after}");
            opens += 1;
        }
        break;
    }
    assert!(opens > 4, "no such place");
}

/// One voice, and the process died at any step of its erasure, also between the zeros and their mark. With the word of the tidying hurt and the old file
/// back, and without: what was read from it is kept, for the erasure's list has it.
#[test]
fn what_was_read_from_a_text_outlasts_a_kill_between_its_zeros_and_its_mark() {
    let set = Settings { statements: 8192, ..SETTINGS };
    let (files, mut s) = new(set);
    put(&mut s, 1, 300);
    put_bytes(&mut s, 21, 9, &say_with_names(1, 21, 300));
    erase(&mut s, 1);
    (30..45).for_each(|i| _ = put(&mut s, i, 900));
    let old = bytes(&files, ONE);
    let c = s.0.tidy(1, s.0.covers().0).unwrap().unwrap();
    s.1.add(&c);
    let (word, from, reading) = (s.1.covers.0, files.record().len(), s.1.rows[&2].reading.clone());
    let begins = s.0.covers().0;
    s.0.erase(&[9; 32], &s.1.voices(&[9; 32]), &TestRule).unwrap();
    drop(s);
    let record = files.record();
    let [of_word, last] = [word, begins].map(|at| format!("log-{:08}", at.segment));
    for (after, back) in (from..=record.len()).flat_map(|after| [(after, false), (after, true)]) {
        let disk = || {
            let files = SimFiles::from_disk(record.killed(after).disk(), false);
            if back {
                replace(&files, ONE, &old);
                assert!(files.damage(&of_word, u64::from(word.offset) - 104 + 42, 1));
            }
            files
        };
        let ((_, m), _) = open(&disk(), set, Model::default()).unwrap();
        assert_eq!(m.rows[&2].reading, reading, "after {}, the old file is back {back}", after - from);
        // and where its list is hurt, too: then what was read is there, or every open says that it is not
        for byte in 72..130 {
            let files = disk();
            if !files.damage(&last, u64::from(begins.offset) + byte, 1) {
                continue;
            }
            for _ in 0..2 {
                let ((_, m), damage) = open(&files, set, Model::default()).unwrap();
                let is_told = damage.iter().any(|d| d.kind == Harm::Record && d.statement == Some([21; 32]));
                let place = format!("after {}, back {back}, byte {byte}", after - from);
                assert!(m.rows[&2].reading == reading || is_told, "{place}: {damage:?}");
            }
        }
    }
}

/// The last commit is a statement or a fact, all is sound, and the reads of one byte of it go wrong in an open. Afterwards it is there and says what it said.
/// That an open fails for it is no harm. (A byte behind the text, which fills the record up, can be written wrong: nobody reads it.)
#[test]
fn no_open_hurts_the_last_commit() {
    for facts in [false, true] {
        let (files, mut s) = new(LARGE);
        put(&mut s, 1, 60);
        change(&mut s, b"z", Some(b"y"));
        let name = if facts { "own-00000001" } else { ONE };
        let begins = bytes(&files, name).len();
        match facts {
            true => _ = change(&mut s, b"a", Some(&[7; 60])),
            false => _ = put(&mut s, 2, 60),
        }
        drop(s);
        let (disk, end) = (files.disk(), bytes(&files, name).len());
        let (mut quiet, mut told) = (0, BTreeMap::<usize, usize>::new());
        let all = content(&open(&files, LARGE, Model::default()).unwrap().0).unwrap();
        for (byte, first, many) in
            (begins..end).flat_map(|byte| (0..14).flat_map(move |first| (1..=6).map(move |many| (byte, first, many))))
        {
            let files = Hooked::new(SimFiles::from_disk(disk.clone(), false));
            files.set(wrong_reads(name, byte as u64, move |n| (first..first + many).contains(&n)));
            let opened = open(&files, LARGE, Model::default());
            files.heal();
            let is_quiet = matches!(&opened, Ok((_, damage)) if damage.is_empty());
            drop(opened);
            let now = open(&files, LARGE, Model::default());
            let is_there = now.is_ok_and(|(s, damage)| damage.is_empty() && content(&s).is_ok_and(|now| now == all));
            let place = format!("facts {facts}, byte {}, {many} from read {first} on", byte - begins);
            assert!(is_there || !is_quiet, "{place}: hurt without a word");
            quiet += usize::from(is_quiet);
            if !is_there {
                *told.entry(many).or_default() += 1;
            }
        }
        // six wrong reads in a row, and the same wrong bit each time: nobody can tell that from damage
        assert!(
            quiet > 1000 && told.keys().all(|many| *many > 3),
            "facts {facts}: {quiet} quiet, lost and told {told:?}"
        );
    }
}

/// Logs of statements by chance: put, erased, tidied. The process dies in the last change, up to two bits are wrong then, an old file may be back, and reads
/// may go wrong. Whoever hears "erased" finds no text, and no statement is lost without a word that no damage met.
fn random_logs(seeds: std::ops::Range<u64>) {
    let (mut erased, mut failed) = (0, 0);
    for seed in seeds {
        let mut r = Rng(seed * 7919 + 13);
        let (files, mut s) = new(SETTINGS);
        // by number: the statement, its row and its length
        let mut live: BTreeMap<u64, (u8, u8, usize)> = BTreeMap::new();
        let (mut id, mut old, mut kill, mut last) = (0, None, (0, 0), None);
        let steps = 6 + r.below(22);
        for step in 0..steps {
            let (from, before, mut gone) = (files.record().len(), s.1.clone(), vec![]);
            match r.below(10) {
                0..=5 => {
                    let (row, len) = (r.below(5) as u8, [40, 400, 400, 900][r.below(4)]);
                    id += 1;
                    put_bytes(&mut s, id, row, &say(id, len));
                    live.insert(*s.1.rows.keys().next_back().unwrap(), (id, row, len));
                }
                6 | 7 => {
                    let row = r.below(5) as u8;
                    gone = live.iter().filter(|l| l.1 .1 == row).map(|l| (*l.0, *l.1)).collect();
                    if !gone.is_empty() {
                        erase(&mut s, row);
                    }
                }
                8 if !live.is_empty() => {
                    let (number, l) = live.iter().nth(r.below(live.len())).map(|l| (*l.0, *l.1)).unwrap();
                    let c = s.0.erase_voice(&[l.1; 32], number, s.1.rows[&number].at, &TestRule).unwrap();
                    s.1.add(&c);
                    gone.push((number, l));
                }
                _ if s.0.covers().0.segment > 1 => {
                    let n = 1 + r.below(s.0.covers().0.segment as usize - 1) as u32;
                    let names = [format!("log-{n:08}"), format!("log-{n:08}-b")];
                    let was = names.into_iter().map(|name| (bytes(&files, &name), name)).find(|f| !f.0.is_empty());
                    if let Some(c) = s.0.tidy(n, s.0.covers().0).unwrap() {
                        s.1.add(&c);
                        old = was;
                    }
                }
                _ => {}
            }
            gone.iter().for_each(|(number, _)| _ = live.remove(number));
            if step + 1 == steps {
                (kill, last) = ((from, files.record().len()), Some((before, gone)));
            }
        }
        drop(s);
        let (before, gone) = last.unwrap();
        let disk = files.record().killed(kill.0 + r.below(kill.1 - kill.0 + 1));
        let mut hurt = vec![];
        if let (Some((was, name)), true) = (&old, r.below(3) == 0) {
            if bytes(&disk, name).is_empty() {
                replace(&disk, name, was);
            }
        }
        let segments: Vec<_> = disk
            .disk()
            .0
            .iter()
            .filter(|f| f.0.starts_with("log-") && f.1.len() > 1100)
            .map(|f| (f.0.clone(), f.1.len()))
            .collect();
        for _ in 0..if segments.is_empty() { 0 } else { r.below(3) } {
            let (name, len) = segments[if r.coin() { segments.len() - 1 } else { r.below(segments.len()) }].clone();
            let at = if r.coin() { len - 1 - r.below(300.min(len - 1030)) } else { 1024 + r.below(len - 1024) };
            disk.damage(&name, at as u64, r.below(8) as u8);
            hurt.push(name);
        }
        let files = Hooked::new(SimFiles::from_disk(disk.disk(), false));
        let reads_wrong = !segments.is_empty() && r.below(3) == 0;
        if reads_wrong {
            let (name, len) = segments[r.below(segments.len())].clone();
            let (byte, first, many) = (1024 + r.below(len - 1024), r.below(10), 1 + r.below(4));
            files.set(wrong_reads(&name, byte as u64, move |n| (first..first + many).contains(&n)));
        }
        let opened = open(&files, SETTINGS, if r.coin() { Model::default() } else { before.clone() });
        files.heal();
        let place = format!("seed {seed}, hurt {hurt:?}, reads go wrong {reads_wrong}");
        let ((log, m), damage) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                assert!(reads_wrong, "{place}: {e}");
                open(&files, SETTINGS, Model::default())
                    .unwrap_or_else(|e| panic!("{place}: the next one fails too: {e}"));
                failed += 1;
                continue;
            }
        };
        for (number, (id, _, len)) in live.iter().filter(|l| before.rows.contains_key(l.0)) {
            let is_there = m
                .rows
                .get(number)
                .is_some_and(|e| log.statement(e.at, &e.statement).is_ok_and(|s| s.bytes == Some(say(*id, *len))));
            let segment = format!("log-{:08}", before.rows[number].at.segment);
            let is_hurt = hurt.iter().any(|name| name.starts_with(&segment));
            let is_told = damage.iter().any(|d| d.file.starts_with(&segment));
            assert!(is_there || is_hurt || is_told, "{place}: statement {number} is gone without a word");
        }
        for (number, (id, _, len)) in gone.iter().filter(|g| m.erased.contains(&g.0)) {
            erased += 1;
            assert!(
                !is_in_a_file(&files.disk, &say(*id, *len)[11..]),
                "{place}: {number} is called erased, and its text is there: {damage:?}"
            );
        }
    }
    println!("{erased} erased, {failed} opens failed once");
    assert!(erased > 300 && failed > 0);
}

#[test]
fn whoever_hears_erased_finds_no_text_in_logs_by_chance() {
    random_logs(0..6_000);
}

#[test]
#[ignore = "takes minutes"]
fn whoever_hears_erased_finds_no_text_in_logs_by_chance_long() {
    random_logs(0..200_000);
}

/// The list of the last erasure is hurt, so whatever has no sound head is written over: but for a file that says by its own header that it is another log's.
#[test]
fn a_file_of_another_log_is_left_alone() {
    let (other, mut s) = new(Settings { salt: Some(77), ..SETTINGS });
    (100..120).for_each(|i| _ = put(&mut s, i, 400));
    let other = bytes(&other, ONE);
    let (files, mut s) = new(SETTINGS);
    (1..30).for_each(|i| _ = put(&mut s, i, 400));
    let (from, begins) = (files.record().len(), s.0.covers().0);
    erase(&mut s, 29);
    drop(s);
    let files = SimFiles::from_disk(files.record().killed(from + 3).disk(), false);
    replace(&files, ONE, &other);
    assert!(files.damage(&format!("log-{:08}", begins.segment), u64::from(begins.offset) + 74, 1));
    _ = open(&files, SETTINGS, Model::default()).unwrap();
    assert!(bytes(&files, ONE) == other);

    // the same in the new file of a tidying, whose old one is back: that one is the segment then
    let made = |salt| {
        let set = Settings { statements: 8192, salt: Some(salt), ..SETTINGS };
        let (files, mut s) = new(set);
        (1..20).for_each(|i| _ = put(&mut s, i, 700));
        erase(&mut s, 1);
        let old = bytes(&files, ONE);
        let c = s.0.tidy(1, s.0.covers().0).unwrap().unwrap();
        s.1.add(&c);
        let (word, from) = (s.0.covers().0, files.record().len());
        erase(&mut s, 3);
        drop(s);
        (files.record().killed(from + 3).disk(), old, set, word)
    };
    let (disk, old, set, word) = made(0x5a17);
    let files = SimFiles::from_disk(disk, false);
    replace(&files, ONE, &old);
    replace(&files, "log-00000001-b", &made(99).0 .0["log-00000001-b"]);
    assert!(files.damage(&format!("log-{:08}", word.segment), u64::from(word.offset) - 104 + 42, 1));
    let ((_, m), _) = open(&files, set, Model::default()).unwrap();
    assert!(m.rows.contains_key(&5) && is_in_a_file(&files, &say(5, 700)[11..]), "the segment is gone");
}

/// A live statement of another row whose head is read wrong, or has one wrong bit, where the list of the last erasure is hurt. What is written over without anybody knowing
/// what it was is told, each time.
#[test]
fn what_is_written_over_unknown_is_told() {
    for (back, tidied) in [(false, false), (false, true), (true, true)] {
        let set = Settings { statements: 8192, ..SETTINGS };
        let (files, mut s) = new(set);
        (1..20).for_each(|i| _ = put(&mut s, i, 700));
        erase(&mut s, 1);
        let (old, word) = (bytes(&files, ONE), s.0.covers().0);
        if tidied {
            let c = s.0.tidy(1, word).unwrap().unwrap();
            s.1.add(&c);
        }
        let (index, from, begins) = (s.1.clone(), files.record().len(), s.0.covers().0);
        erase(&mut s, 3);
        drop(s);
        let base = SimFiles::from_disk(files.record().killed(from + 3).disk(), false);
        if back {
            replace(&base, ONE, &old);
            assert!(base.damage(&format!("log-{:08}", word.segment), u64::from(word.offset) + 42, 1));
        } else {
            assert!(base.damage(&format!("log-{:08}", begins.segment), u64::from(begins.offset) + 74, 1));
        }
        let (name, at) = (if tidied { "log-00000001-b" } else { ONE }, index.rows[&5].at);
        let head = u64::from(at.offset) + 50;
        let is_told = |files: &Hooked, index: Model, place: &str| {
            let told = open(files, set, index).map(|(_, damage)| damage.iter().any(|d| d.file.starts_with(ONE)));
            files.heal();
            let is_there = is_in_a_file(&files.disk, &say(5, 700)[11..]);
            // an open that failed has told nobody that it is well, and the next one finds what there is
            assert!(is_there || !matches!(told, Ok(false)), "{place}: written over, and nobody is told");
            is_there
        };
        let mut gone = 0;
        for (first, many) in (0..24_usize).flat_map(|first| (1..=8_usize).map(move |many| (first, many))) {
            for index in [index.clone(), Model::default()] {
                let files = Hooked::new(SimFiles::from_disk(base.disk(), false));
                files.set(wrong_reads(name, head, move |n| (first..first + many).contains(&n)));
                let place = format!("back {back}, tidied {tidied}, {many} reads from {first} on");
                let stays = is_told(&files, index, &place);
                // and it is read twice before that, each time two times if need be
                assert!(stays || many > 3, "{place}: written over");
                gone += usize::from(!stays);
            }
        }
        assert!(gone > 0, "no scene writes over it");
        let files = Hooked::new(SimFiles::from_disk(base.disk(), false));
        assert!(files.disk.damage(name, head, 1));
        assert!(!is_told(&files, index, "one wrong bit"));
        // The open tells it, and a walk from the beginning meets what was written over there. It is one damage, with what is next to it.
        let files = SimFiles::from_disk(base.disk(), false);
        assert!(files.damage(name, head, 1));
        let (log, _) = Log::open_saying(Arc::new(files), set, Default::default(), &TestRule, &mut |_| Ok(())).unwrap();
        let damage = log.walk(Default::default(), &TestRule, &mut |_| Ok(())).unwrap();
        let is_here = |d: &&Damage| d.file == name && d.at == u64::from(at.offset);
        let here: Vec<_> = damage.iter().filter(is_here).map(|d| (d.kind, d.between)).collect();
        let [(Harm::Hole, between)] = here[..] else { panic!("back {back}, tidied {tidied}: {here:?}") };
        let numbers = [between.before, between.after].map(|n| n.map(|n| n.number));
        assert_eq!(numbers, [Some(4), Some(6)], "back {back}, tidied {tidied}");
    }
}

/// The head of an erased statement is hurt, so all of it is written over, and a sync fails. The next open writes it once more: what the system threw away with the
/// failed sync would be back after a power cut.
#[test]
fn a_blank_whose_sync_failed_is_written_again() {
    for (sync, list) in (0..14_u64).flat_map(|n| [(n, false), (n, true)]) {
        let (files, mut s) = new(LARGE);
        (1..5).for_each(|i| _ = put(&mut s, i, 300));
        let (index, from, begins) = (s.1.clone(), files.record().len(), s.0.covers().0);
        erase(&mut s, 2);
        drop(s);
        let files = SimFiles::from_disk(files.record().killed(from + 3).disk(), false);
        assert!(files.damage(ONE, u64::from(index.rows[&2].at.offset) + 50, 1));
        if list {
            assert!(files.damage(ONE, u64::from(begins.offset) + 74, 1));
        }
        let files = SimFiles::from_disk(files.disk(), true);
        files.fail_at(files.operations() + sync, Fault::Sync);
        drop(open(&files, LARGE, index.clone()));
        files.heal();
        let Ok(((log, m), _)) = open(&files, LARGE, index) else { continue };
        drop(log);
        let record = files.record();
        for kind in 0..12 {
            let cut = SimFiles::from_disk(record.disk(record.len(), kind, &mut ceg_store::sim::Rng(kind)), false);
            let is_back = m.erased.contains(&2) && is_in_a_file(&cut, &say(2, 300)[11..]);
            assert!(!is_back, "sync {sync}, list hurt {list}, kind {kind}: the text is back");
        }
    }
}

/// The same where a walk writes over something that no index knows, a statement and a fact.
#[test]
fn a_hole_whose_sync_failed_is_written_over_again() {
    let value = |of: u8| format!("fact {of:03} ").bytes().cycle().take(300).collect::<Vec<_>>();
    for sync in 0..16_u64 {
        let (files, mut s) = new(LARGE);
        (1..4).for_each(|i| _ = put(&mut s, i, 300));
        let statement = s.1.rows[&2].at;
        let fact = change(&mut s, &[1], Some(&value(1))).unwrap();
        change(&mut s, &[2], Some(&value(2)));
        drop(s);
        let files = SimFiles::from_disk(files.disk(), false);
        assert!(files.damage(ONE, u64::from(statement.offset) + 50, 1));
        assert!(files.damage("own-00000001", u64::from(fact.offset) + 10, 1));
        let files = SimFiles::from_disk(files.disk(), true);
        files.fail_at(files.operations() + sync, Fault::Sync);
        drop(open(&files, LARGE, Model::default()));
        files.heal();
        let Ok(((log, _), _)) = open(&files, LARGE, Model::default()) else { continue };
        drop(log);
        let record = files.record();
        for kind in 0..12 {
            let cut = SimFiles::from_disk(record.disk(record.len(), kind, &mut ceg_store::sim::Rng(kind)), false);
            for text in [&say(2, 300)[11..], &value(1)] {
                assert!(!is_in_a_file(&cut, text), "sync {sync}, kind {kind}: a text is back that no index knows");
            }
        }
    }
}

/// A walk from the beginning reads the head of a live statement or of a fact wrong, and its second look finds it. Whoever is told of a walk that ended has it: else a later
/// erasure, or a newer value, would leave the text where nobody looks.
#[test]
fn what_a_walk_passed_over_is_in_no_index_for_long() {
    for (first, many) in (0..20_usize).flat_map(|first| (1..=8_usize).map(move |many| (first, many))) {
        let place = format!("{many} reads from {first} on");
        let (files, mut s) = new(LARGE);
        put_bytes(&mut s, 1, 9, &say(1, 300));
        put_bytes(&mut s, 2, 9, &say(2, 300));
        let at = s.1.rows[&1].at;
        drop(s);
        let files = Hooked::new(SimFiles::from_disk(files.disk(), false));
        files.set(wrong_reads(ONE, u64::from(at.offset) + 50, move |n| (first..first + many).contains(&n)));
        let opened = open(&files, LARGE, Model::default());
        files.heal();
        if let Ok((mut s, _)) = opened {
            if s.1.rows.contains_key(&2) {
                erase(&mut s, 9);
            }
            assert!(!is_in_a_file(&files.disk, &say(1, 300)[11..]), "{place}: its row is erased and the text is there");
        }

        let value = |of: u8| format!("fact {of:03} ").bytes().cycle().take(300).collect::<Vec<_>>();
        let (files, mut s) = new(LARGE);
        let at = change(&mut s, &[1], Some(&value(1))).unwrap();
        change(&mut s, &[2], Some(&value(2)));
        drop(s);
        let files = Hooked::new(SimFiles::from_disk(files.disk(), false));
        files.set(wrong_reads("own-00000001", u64::from(at.offset) + 10, move |n| (first..first + many).contains(&n)));
        let opened = open(&files, LARGE, Model::default());
        files.heal();
        if let Ok((mut s, _)) = opened {
            change(&mut s, &[1], Some(b"new"));
            assert!(!is_in_a_file(&files.disk, &value(1)), "{place}: a newer value came and the old one is there");
        }
    }
}
