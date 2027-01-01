//! The seldom side of conditions in the log: what no other test made happen. `BRANCHES.md` has the list.
mod log_common;
mod other_common;
use ceg_store::{
    files::Files,
    index::{Commit, Fact},
    log::{Change, Damage, Harm, Log, Settings, Which, LOOSE, PIECES, RESERVE_WHOLE},
    sim::{Disk, Fault, SimFiles},
    types::{At, Key, Position, Put, Reading, Rule},
    Error, Result,
};
use log_common::{content, made_again, open, Model, Pieces, Store, TestRule, SETTINGS};
use other_common::*;
use std::sync::{mpsc, Arc, Mutex};

/// Statements from which the rule reads nothing, each with a text of its own.
fn say(i: u8, len: usize) -> Vec<u8> {
    let mut b = vec![0; 11];
    b.extend(format!("text {i:03} ").bytes().cycle().take(len));
    b
}

fn put<F: Files>((log, m): &mut Store<F>, i: u8, len: usize) -> At {
    let c =
        log.put(&[Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &say(i, len) }], &TestRule).unwrap();
    m.add(&c);
    c.entries[0].at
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

// ---- calls that are odd and allowed ----

#[test]
fn a_commit_of_more_than_a_gibibyte_is_refused() {
    let (files, mut s) = new(LARGE);
    put(&mut s, 1, 50);
    let (before, disk) = (s.0.covers(), files.disk());
    // one piece of memory, 1025 times
    let value = vec![7; 1 << 20];
    let puts: Vec<_> = (0..1025u32)
        .map(|i| {
            let mut id = [9; 32];
            id[..4].copy_from_slice(&i.to_le_bytes());
            Put { statement: id, row: id, first_held: 1, bytes: &value }
        })
        .collect();
    assert!(matches!(s.0.put(&puts, &TestRule), Err(Error::Invalid(_))));
    let keys: Vec<_> = (0..1025u32).map(|i| i.to_le_bytes()).collect();
    let changes: Vec<_> = keys.iter().map(|key| Change { space: 1, key, value: Some(&value) }).collect();
    assert!(matches!(s.0.change(&changes, &|_, _| Ok(None)), Err(Error::Invalid(_))));
    assert!(!s.0.is_stopped() && s.0.covers() == before && files.disk() == disk, "something was written");
    put(&mut s, 2, 50);
    assert_eq!(content(&s).unwrap().rows.len(), 2);
}

#[test]
fn a_change_of_nothing_writes_nothing() {
    let (files, mut s) = new(SETTINGS);
    change(&mut s, b"a", Some(b"b"));
    let (covers, from) = (s.0.covers(), files.operations());
    let c = s.0.change(&[], &|_, _| panic!("nobody has to be asked")).unwrap();
    assert!(c.facts.is_empty() && (c.covers, c.covers_facts) == covers && files.operations() == from);
}

/// A piece takes no bytes too: nothing is written for that, also when it was synced, and also on a disk that has no room.
#[test]
fn a_write_of_no_bytes_changes_nothing() {
    let (files, mut s) = new(SETTINGS);
    let (mut w, c) = s.0.begin(&[5; 32], 4, &|a, b| s.1.fact(a, b)).unwrap();
    s.1.add(&c);
    w.write(b"1234").unwrap();
    w.sync().unwrap();
    let from = files.operations();
    w.write(&[]).unwrap();
    // it is as safe as it was
    w.sync().unwrap();
    assert_eq!(files.operations(), from);
    let c = s.0.finish_piece(&mut w, &|a, b| s.1.fact(a, b)).unwrap();
    s.1.add(&c);
    w.write(&[]).unwrap();
    assert_eq!(content(&s).unwrap().pieces[&[5; 32]], b"1234");
}

/// A place in segment 0 is none, whoever gives it: nothing is overwritten and the log goes on.
#[test]
fn a_place_in_no_segment_is_refused() {
    let (files, mut s) = new(SETTINGS);
    put(&mut s, 1, 50);
    change(&mut s, b"a", Some(b"b"));
    let (none, disk) = (At { segment: 0, offset: 1024, len: 200 }, files.disk());
    assert!(matches!(s.0.erase(&[1; 32], &[none], &TestRule), Err(Error::Invalid(_))));
    assert!(matches!(s.0.erase_voice(&[1; 32], 1, none, &TestRule), Err(Error::Invalid(_))));
    let change = [Change { space: 1, key: b"a", value: None }];
    assert!(matches!(s.0.change(&change, &|_, _| Ok(Some(none))), Err(Error::Invalid(_))));
    assert!(!s.0.is_stopped() && files.disk() == disk);
}

/// The place of a fact, asked for under another space with the same key.
#[test]
fn a_fact_of_another_space_is_not_served() {
    let (_, mut s) = new(SETTINGS);
    let at = change(&mut s, b"a", Some(b"b")).unwrap();
    assert_eq!(s.0.fact(at, 1, b"a").unwrap(), b"b");
    assert!(matches!(s.0.fact(at, 2, b"a"), Err(Error::Damaged { .. })));
    // and it is not overwritten for the other one
    let change = [Change { space: 2, key: b"a", value: Some(b"c") }];
    assert!(matches!(s.0.change(&change, &|_, _| Ok(Some(at))), Err(Error::Invalid(_))));
    assert_eq!(s.0.fact(at, 1, b"a").unwrap(), b"b");
}

/// Before the first segment that is left, and behind the end.
#[test]
fn a_walk_from_a_place_that_is_not_in_the_log_is_refused() {
    let (_, mut s) = new(SETTINGS);
    for i in 0..12 {
        put(&mut s, i, 900);
        change(&mut s, b"a", Some(&[i; 900]));
    }
    let (a, b) = s.0.covers();
    while s.0.tidy_facts(b, &|x, k| s.1.fact(x, k), false).unwrap().is_some_and(|c| {
        s.1.add(&c);
        false
    }) {}
    let walk = |from| s.0.walk(from, &TestRule, &mut |_| Ok(())).map(drop);
    let (a2, b2) = s.0.covers();
    walk((a2, b2)).unwrap();
    let gone = Position { segment: 1, offset: 1024 };
    for from in [
        (a2, gone),
        (Position { offset: a.offset + 8, ..a2 }, b2),
        (Position { segment: a2.segment + 1, offset: 1024 }, b2),
        (a2, Position { segment: b2.segment + 1, offset: 1024 }),
    ] {
        assert!(matches!(walk(from), Err(Error::Invalid(_))), "{from:?}");
    }
}

/// Whoever makes the index knows nothing of a fact that is whole in the log. So nobody can say that it is not needed.
#[test]
fn a_fact_that_the_index_does_not_know_is_not_tidied_away() {
    let (files, mut s) = new(SETTINGS);
    for i in 0..9 {
        change(&mut s, &[i], Some(&[i; 900]));
    }
    let (disk, end) = (files.disk(), s.0.covers().1);
    for give_up in [false, true] {
        assert!(matches!(s.0.tidy_facts(end, &|_, _| Ok(None), give_up), Err(Error::Invalid(_))));
    }
    assert!(!s.0.is_stopped() && files.disk() == disk);
    assert_eq!(content(&s).unwrap().facts.len(), 9);
}

/// A rule that reads more from a statement than the one it was put with: what is kept of an erased one has to fit into the
/// room that is there.
#[test]
fn what_is_kept_of_an_erased_statement_fits_its_room() {
    struct Greedy;
    impl Rule for Greedy {
        fn version(&self) -> u64 {
            2
        }
        fn read(&self, _: &[u8]) -> Reading {
            let keys: Vec<Key> = (0..4).map(|k| [k; 16]).collect();
            Reading { names: (0..3).map(|n| [n; 32]).collect(), keys, room: Some(([8; 16], 3)), ..Reading::default() }
        }
    }
    // 27 bytes for the room and the two counts, 16 for a key and 32 for a name
    for (len, keys, names) in [(0, 0, 0), (5, 0, 0), (40, 1, 0), (80, 4, 0), (120, 4, 1), (176, 4, 3)] {
        let (files, mut s) = new(SETTINGS);
        put(&mut s, 1, 300);
        let at = put(&mut s, 2, len);
        put(&mut s, 3, 300);
        s.0.erase(&[2; 32], &[at], &Greedy).unwrap();
        let again = made_again(&s.0).unwrap();
        let read = &again.rows[&2].reading;
        let has = read.room.is_some();
        let mut all = Greedy.read(&[]);
        all.keys.truncate(keys);
        all.names.truncate(names);
        all.room = all.room.filter(|_| has);
        assert_eq!(*read, all, "a statement of {len} bytes");
        // 11 bytes are before the text
        assert_eq!(has, len + 11 >= 27);
        assert!(again.erased.contains(&2) && (len < 9 || !is_in_a_file(&files, &say(2, len)[11..])));
        // and nothing was written over what is behind it
        let whole = |i: u8| s.0.statement(again.rows[&u64::from(i)].at, &[i; 32]).unwrap().bytes;
        assert_eq!((whole(1), whole(3)), (Some(say(1, 300)), Some(say(3, 300))));
    }
}

// ---- damage ----

/// What a damage may hide: what each note that is lost is about.
#[test]
fn a_lost_note_says_of_which_log_it_is() {
    let (files, mut s) = new(SETTINGS);
    for i in 0..9 {
        put(&mut s, i, 900);
        change(&mut s, &[i], Some(&[i; 900]));
    }
    // two files of one segment
    let at = s.1.rows[&1].at;
    let c = s.0.erase(&[0; 32], &[at], &TestRule).unwrap();
    s.1.add(&c);
    let mut t = s.0.begin_tidy(1, s.0.covers().0).unwrap();
    while t.step().unwrap() {}
    drop((t, s.0));
    for (note, hides) in
        [("newest-own", Some(Which::Facts)), ("newest-log", Some(Which::Statements)), ("tidying", None)]
    {
        let files = SimFiles::from_disk(files.disk(), false);
        replace(&files, note, &[0; 532]);
        let damage = open(&files, SETTINGS, Model::default()).unwrap().1;
        let of_it: Vec<_> = damage.iter().filter(|d| d.file == note).collect();
        assert!(matches!(of_it[..], [d] if d.kind == Harm::Note && d.may_hide() == hides), "{note}: {damage:?}");
    }
    // the end of a commit that did not arrive is no loss
    let end = bytes(&files, "own-00000003").len() as u64;
    cut(&files, "own-00000003", end - 20);
    let word = bytes(&files, "confirmed");
    let mut told: Vec<Damage> = vec![];
    // the words say of an earlier commit
    let mut early = word.clone();
    let salt = SETTINGS.salt.unwrap().rotate_left(32);
    for place in 0..3 {
        early[1536 + place * 512..][..32].copy_from_slice(&other_common::word(1, 3, 1024, salt));
    }
    replace(&files, "confirmed", &early);
    Log::open_saying(Arc::new(files), SETTINGS, Default::default(), &TestRule, &mut |d| {
        told.extend_from_slice(d);
        Ok(())
    })
    .unwrap();
    assert!(matches!(told.iter().find(|d| d.kind == Harm::Cut), Some(d) if d.may_hide().is_none()), "{told:?}");
}

/// The place of one row's statement, asked for another row, and the end of that record went with the end of its file. It is not
/// the other row's to overwrite.
#[test]
fn an_erasure_leaves_a_record_of_another_row_that_lost_its_end() {
    let (files, mut s) = new(SETTINGS);
    let at: Vec<At> = (0..9).map(|i| put(&mut s, i, 900)).collect();
    let last = at.iter().rposition(|at| at.segment == 1).unwrap();
    let text = &say(last as u8, 900)[11..400];
    cut(&files, ONE, u64::from(at[last].offset + 700));
    let disk = files.disk();
    let other = [(last + 1) as u8; 32];
    assert!(matches!(s.0.erase(&other, &[at[last]], &TestRule), Err(Error::Invalid(_))));
    assert!(!s.0.is_stopped() && files.disk() == disk);
    // its own row is another matter: what is left of it goes
    assert!(is_in_a_file(&files, text));
    s.0.erase(&[last as u8; 32], &[at[last]], &TestRule).unwrap();
    assert!(!is_in_a_file(&files, text));
}

/// A statement whose head was damaged is erased, which writes over all of it, and then the file loses its end in the middle of
/// that. Nothing of the text is anywhere. So erasing it again is done at once, as it is where the end is not lost.
fn erased_again_after(cut_off: u32) -> Result<()> {
    let (files, mut s) = new(SETTINGS);
    let at: Vec<At> = (0..9).map(|i| put(&mut s, i, 900)).collect();
    let last = at.iter().rposition(|at| at.segment == 1).unwrap();
    let row = [last as u8; 32];
    assert!(files.damage(ONE, u64::from(at[last].offset) + 50, 1));
    s.0.erase(&row, &[at[last]], &TestRule).unwrap();
    assert!(!is_in_a_file(&files, &say(last as u8, 900)[11..100]));
    let size = bytes(&files, ONE).len() as u64;
    cut(&files, ONE, size - u64::from(cut_off));
    s.0.erase(&row, &[at[last]], &TestRule).map(drop)
}

#[test]
fn erasing_twice_is_erasing_once() {
    erased_again_after(0).unwrap();
    // the end of its commit goes, and it is whole
    erased_again_after(56).unwrap();
}

#[test]
fn erasing_twice_is_erasing_once_also_where_the_end_is_lost() {
    erased_again_after(200).unwrap();
}

/// The same with a fact: its value is written over as the one before was, and that one is half gone.
#[test]
fn a_fact_can_be_written_anew_where_the_end_of_the_old_one_is_lost() {
    let (files, mut s) = new(SETTINGS);
    let at: Vec<At> = (0..6).map(|i| change(&mut s, &[i], Some(&[i; 900])).unwrap()).collect();
    let last = at.iter().rposition(|at| at.segment == 1).unwrap();
    assert!(files.damage("own-00000001", u64::from(at[last].offset) + 42, 1));
    let write = |s: &mut Store<SimFiles>| {
        let change = [Change { space: 1, key: &[last as u8], value: Some(b"new") }];
        // an index that was not told of the first time
        s.0.change(&change, &|_, _| Ok(Some(at[last]))).map(drop)
    };
    write(&mut s).unwrap();
    write(&mut s).unwrap();
    let size = bytes(&files, "own-00000001").len() as u64;
    cut(&files, "own-00000001", size - 200);
    write(&mut s).unwrap();
}

/// A live log whose file gets shorter: a body that is there without the room behind it is not served.
#[test]
fn a_record_that_is_shorter_than_it_says_is_not_served() {
    let (files, mut s) = new(SETTINGS);
    // 11 + 50 bytes, and 3 to the next multiple of 8
    let at = put(&mut s, 1, 50);
    let end = u64::from(at.offset + at.len);
    cut(&files, ONE, end);
    assert_eq!(s.0.statement(at, &[1; 32]).unwrap().bytes, Some(say(1, 50)));
    cut(&files, ONE, end - 1);
    assert!(matches!(s.0.statement(at, &[1; 32]), Err(Error::Damaged { .. })));
}

/// The older value of a fact was overwritten, and its mark is hurt later: then it reads as damaged. Something newer is
/// known, so that stops no tidying.
#[test]
fn damage_in_an_old_value_does_not_stop_a_tidying() {
    let (files, mut s) = new(SETTINGS);
    let old = change(&mut s, b"a", Some(&[1; 900])).unwrap();
    let now = change(&mut s, b"a", Some(&[2; 900])).unwrap();
    for i in 0..6 {
        change(&mut s, &[i], Some(&[i; 900]));
    }
    assert!(files.damage("own-00000001", u64::from(old.offset) + 30, 1));
    // the value that counts is hurt too: that one stops it
    let hurt = SimFiles::from_disk(files.disk(), false);
    assert!(hurt.damage("own-00000001", u64::from(now.offset) + 100, 1));
    for (files, stops) in [(files, false), (hurt, true)] {
        let (mut log, m) = open(&files, SETTINGS, s.1.clone()).unwrap().0;
        let tidied = log.tidy_facts(log.covers().1, &|x, k| m.fact(x, k), false);
        match tidied {
            Err(Error::Damaged { at, .. }) => assert!(stops && at == u64::from(now.offset), "{at}"),
            done => assert!(!stops && done.unwrap().is_some()),
        }
    }
}

/// A tidying was ready and its process died, and a wrong bit behind the segment hides whether the log has the word of it. So
/// the new file counts, and what the last commit erased is looked for in it. The last commit is a statement with a damaged mark: it erases
/// nothing, and that is all it says.
#[test]
fn a_last_commit_that_cannot_be_read_erases_nothing_in_a_new_file() {
    let settings = Settings { statements: 4096, ..SETTINGS };
    let (files, mut s) = new(settings);
    let at: Vec<At> = (0..12).map(|i| put(&mut s, i, 700)).collect();
    let c = s.0.erase(&[0; 32], &at[..1], &TestRule).unwrap();
    s.1.add(&c);
    let last = put(&mut s, 99, 20);
    let mut t = s.0.begin_tidy(1, s.0.covers().0).unwrap();
    while t.step().unwrap() {}
    drop((t, s.0));
    assert!(at[6].segment > 1 && at[6].segment < last.segment);
    assert!(files.damage(&format!("log-{:08}", at[6].segment), at[6].offset.into(), 1));
    assert!(files.damage(&format!("log-{:08}", last.segment), u64::from(last.offset) + 25, 1));
    let s = open(&files, settings, Model::default()).unwrap().0;
    let there: Vec<_> = files.disk().0.into_keys().filter(|n| n.starts_with(ONE)).collect();
    assert_eq!(there, ["log-00000001-b"]);
    for e in s.1.rows.values() {
        let read = s.0.statement(e.at, &e.statement);
        match e.statement[0] {
            99 => assert!(matches!(read, Err(Error::Damaged { .. }))),
            0 => assert_eq!(read.unwrap().bytes, None),
            i => assert_eq!(read.unwrap().bytes, Some(say(i, 700))),
        }
    }
    // all but the one that was hurt
    assert_eq!(s.1.rows.len(), 12);
}

/// Segment 2 was tidied, and it is the last one now: the third is gone with the note of it. Its own last commit, the word that
/// segment 1 was tidied, is hurt and cut off, and looks like the word of a tidying. That of segment 2 is never written into segment 2.
#[test]
fn the_word_of_a_tidying_is_not_said_in_its_own_segment() {
    let settings = Settings { statements: 4096, ..SETTINGS };
    let (files, mut s) = new(settings);
    let at: Vec<At> = (0..4).map(|i| put(&mut s, i, 700)).collect();
    assert_eq!((at[2].segment, at[3].segment), (1, 2));
    for i in [0, 3] {
        let c = s.0.erase(&[i; 32], &[at[usize::from(i)]], &TestRule).unwrap();
        s.1.add(&c);
    }
    let tidy = |s: &mut Store<SimFiles>, segment| {
        let c = s.0.tidy(segment, s.0.covers().0).unwrap().unwrap();
        s.1.add(&c);
    };
    tidy(&mut s, 1);
    assert_eq!(s.0.covers().0.segment, 2);
    let early = ["newest-log", "confirmed"].map(|n| (n, bytes(&files, n)));
    assert_eq!(put(&mut s, 5, 2400).segment, 3);
    tidy(&mut s, 2);
    drop(s);
    files.delete("log-00000003").unwrap();
    early.iter().for_each(|(name, was)| replace(&files, name, was));
    let size = bytes(&files, "log-00000002-b").len() as u64;
    assert!(files.damage("log-00000002-b", size - 10, 1));
    let (log, opening) = Log::open(Arc::new(files.clone()), settings, Default::default()).unwrap();
    // the word of 48 bytes, and the end of its commit
    assert_eq!((opening.cut, log.covers().0), (104, Position { segment: 2, offset: size as u32 - 104 }));
    let m = made_again(&log).unwrap();
    assert!(m.rows.keys().eq(&[1, 2, 3, 4]) && m.erased.iter().eq(&[1, 4]), "{m:?}");
}

/// The last commit is an erasure of a row of many voices. It is hurt, and what says that it was confirmed is behind. The open says
/// it once more, voice by voice, which takes more room than the one record took: where it does not fit it goes into a new segment. Then the hurt one
/// is cut off where it was.
#[test]
fn an_erasure_that_is_said_again_in_a_new_segment() {
    let (mut moved, mut stayed) = (0, 0);
    for room in (0..1600).step_by(80) {
        let first = Settings { statements: 1 << 20, ..SETTINGS };
        let (files, mut s) = new(first);
        put(&mut s, 200, 500);
        for i in 0..8u8 {
            let p = Put { statement: [i; 32], row: [77; 32], first_held: 1, bytes: &say(i, 60) };
            let c = s.0.put(&[p], &TestRule).unwrap();
            s.1.add(&c);
        }
        let early = bytes(&files, "confirmed");
        let begins = s.0.covers().0.offset;
        let c = s.0.erase(&[77; 32], &s.1.voices(&[77; 32]), &TestRule).unwrap();
        let end = c.covers.offset;
        drop(s);
        replace(&files, "confirmed", &early);
        assert!(files.damage(ONE, u64::from(begins) + 41, 1));
        let settings = Settings { statements: end + room, ..SETTINGS };
        let s = open(&files, settings, Model::default()).unwrap().0;
        assert_eq!(s.1.erased.len(), 8, "room for {room}");
        assert!((0..8).all(|i| !is_in_a_file(&files, &say(i, 60)[11..])));
        let whole = s.0.statement(s.1.rows[&1].at, &[200; 32]).unwrap();
        assert_eq!(whole.bytes, Some(say(200, 500)));
        match s.0.covers().0.segment {
            1 => stayed += 1,
            _ => {
                moved += 1;
                assert_eq!(bytes(&files, ONE).len() as u32, begins, "room for {room}");
            }
        }
        let end = s.0.covers();
        drop(s);
        let (log, opening) = Log::open(Arc::new(files.clone()), settings, Default::default()).unwrap();
        assert!(opening.cut == 0 && log.covers() == end);
        assert_eq!(made_again(&log).unwrap().erased.len(), 8);
    }
    assert!(moved > 3 && stayed > 3, "{moved} in a new segment, {stayed} not");
}

// ---- reads that go wrong and then do not ----

/// The reading of the last commit goes wrong some times and then not. That costs no commit that is there.
#[test]
fn a_last_commit_that_is_read_wrong_twice_stays() {
    let (files, mut s) = new(LARGE);
    put(&mut s, 1, 100);
    put(&mut s, 2, 100);
    // what says how far it is confirmed is behind, as after a power cut
    let early = bytes(&files, "confirmed");
    let at = put(&mut s, 3, 100);
    drop(s);
    replace(&files, "confirmed", &early);
    for wrong in 0..=4 {
        let files = Hooked::new(SimFiles::from_disk(files.disk(), false));
        files.set(wrong_reads(ONE, u64::from(at.offset + at.len) + 45, move |n| n < wrong));
        let (log, opening) = Log::open(Arc::new(files.clone()), LARGE, Default::default()).unwrap();
        files.heal();
        let there = made_again(&log).unwrap().rows.len();
        // the fifth would have been the first good one: then nobody can tell it from a commit that did not arrive
        assert_eq!((opening.cut > 0, there), (wrong == 4, if wrong == 4 { 2 } else { 3 }), "wrong {wrong} times");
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
/// `Ok(false)`: this was told that something is damaged or cut off.
fn is_done(files: &Hooked, from: (Position, Position), w: &Work, begins: u64, place: &str) -> Result<bool> {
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
    Ok(quiet && heard)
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
                    Ok(true) => quiet += 1,
                    Ok(false) => told += 1,
                    Err(Error::Damaged { .. }) => {
                        failed += 1;
                        assert!(is_done(&files, from, &w, commit.start, &place).unwrap(), "{place}: the next one");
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
                let quiet = is_done(&Hooked::new(files.clone()), from, &w, commit.start, &place).unwrap();
                let record = files.record();
                for step in 0..record.len() {
                    let place = format!("{place}, stopped at step {step}");
                    let next = is_done(&Hooked::new(record.killed(step)), from, &w, commit.start, &place).unwrap();
                    assert!(next || !quiet, "{place}: nobody hears of it");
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
                            true => quiet += 1,
                            false => told += 1,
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
        for (first, many) in (0..18).flat_map(|first| (1..=8).map(move |many| (first, many))) {
            let files = record.killed(after);
            // its two copies
            assert!(files.damage(&last, 20, 1) && files.damage(&last, 512 + 20, 1));
            let files = Hooked::new(files);
            files.set(wrong_reads(&last, 1024 + 80, move |n| (first..first + many).contains(&n)));
            let opened = open(&files, SETTINGS, Model::default());
            files.heal();
            let Ok(((_, m), _)) = opened else { continue };
            if m.erased.contains(&2) {
                heard += 1;
                assert!(!is_in_a_file(&files.disk, &text), "after {after}, {many} from read {first} on");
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
        for (first, many) in (0..18).flat_map(|first| (1..=8).map(move |many| (first, many))) {
            let files = Hooked::new(hurt());
            let wrong = move |n| (first..first + many).contains(&n);
            files.set(wrong_reads(&last, u64::from(begins.offset) + 80, wrong));
            let opened = open(&files, SETTINGS, index.clone());
            files.heal();
            let Ok(((_, m), _)) = opened else { continue };
            assert!(!m.erased.contains(&3) || !is_in_a_file(&files.disk, &text), "{many} from read {first} on");
        }
    }
}

/// The last commit is a statement, and an open writes it once more as it reads it. The same wrong bit in two reads in a row: then that bit
/// is written. In how many cases the statement is damaged on the disk afterwards, and was not before.
fn hurt_by_wrong_reads(many: usize) -> Vec<usize> {
    let (files, mut s) = new(LARGE);
    put(&mut s, 1, 200);
    let at = put(&mut s, 2, 200);
    drop(s);
    let is_sound = |files: &SimFiles| {
        let m = open(files, LARGE, Model::default()).unwrap().0;
        m.0.statement(at, &[2; 32]).is_ok_and(|s| s.bytes == Some(say(2, 200)))
    };
    assert!(is_sound(&SimFiles::from_disk(files.disk(), false)));
    let hurt = |first: &usize| {
        let (files, first) = (Hooked::new(SimFiles::from_disk(files.disk(), false)), *first);
        files.set(wrong_reads(ONE, u64::from(at.offset) + 150, move |n| (first..first + many).contains(&n)));
        drop(Log::open(Arc::new(files.clone()), LARGE, Default::default()));
        files.heal();
        !is_sound(&SimFiles::from_disk(files.disk.disk(), false))
    };
    (0..16).filter(hurt).collect()
}

#[test]
fn one_wrong_read_does_not_hurt_the_last_commit() {
    assert_eq!(hurt_by_wrong_reads(1), [0; 0]);
}

#[test]
fn wrong_reads_in_a_row_do_not_hurt_the_last_commit() {
    for many in 2..=6 {
        assert_eq!(hurt_by_wrong_reads(many), [0; 0], "{many} in a row");
    }
}

/// A file that ends earlier each time it is read for the last commit: somebody else cut it in the middle of the open. Nothing is
/// written of what is not there.
#[test]
fn an_open_does_not_write_a_last_commit_that_it_cannot_read_whole() {
    let (files, mut s) = new(LARGE);
    put(&mut s, 1, 100);
    let begins = s.0.covers().0.offset;
    put(&mut s, 2, 100);
    let len = (s.0.covers().0.offset - begins) as usize;
    drop(s);
    let files = Hooked::new(files);
    let before = bytes(&files.disk, ONE);
    files.set(move |name, act| {
        if let Act::Read(at, buf, n) = act {
            if name == ONE && at == u64::from(begins) && buf.len() == len {
                *n -= 20;
            }
        }
        Ok(())
    });
    let opened = Log::open(Arc::new(files.clone()), LARGE, Default::default()).map(drop);
    assert!(
        matches!(opened, Err(Error::Damaged { ref file, at }) if file == ONE && at == u64::from(begins)),
        "{opened:?}"
    );
    assert_eq!(bytes(&files.disk, ONE), before);
    files.heal();
    assert_eq!(content(&open(&files, LARGE, Model::default()).unwrap().0).unwrap().rows.len(), 2);
}

/// The file of a piece is as long as it should be, and a read of it gives less.
#[test]
fn a_piece_that_is_read_short_is_damaged() {
    let files = Hooked::new(SimFiles::new());
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    // it ends with zeros, so that the bytes that were not read look right
    let mut piece = vec![3; 70_000];
    piece[69_900..].fill(0);
    let c = s.0.put_whole(&[5; 32], 70_000, &mut &piece[..], &|a, b| s.1.fact(a, b)).unwrap();
    s.1.add(&c);
    let at = s.1.fact(PIECES, &[5; 32]).unwrap().unwrap();
    for (short, sound) in [(1, true), (2, false)] {
        let mut left = short;
        files.set(move |name, act| {
            if let (true, Act::Read(65_536, _, n)) = (name.starts_with("bytes/"), act) {
                if left > 0 {
                    (*n, left) = (*n - 9, left - 1);
                }
            }
            Ok(())
        });
        let read = s.0.read_piece(at, &[5; 32], 0, 70_000);
        match read {
            Err(Error::Damaged { at: 65_536, .. }) => assert!(!sound),
            read => assert!(sound && read.unwrap() == piece),
        }
    }
}

/// A host that can list the store's folder and not one in it: then nobody knows whether there are such files.
#[test]
fn files_of_bytes_are_not_known_where_their_folder_cannot_be_listed() {
    let files = Hooked::new(SimFiles::new());
    let s = open(&files, SETTINGS, Model::default()).unwrap().0;
    replace(&files.disk, &format!("bytes/05/{}", "05".repeat(32)), b"a piece");
    let ask = || s.0.unrecorded_pieces(&|_, _| Ok(None)).unwrap();
    assert_eq!(ask(), Some(vec![([5; 32], 7)]));
    files.set(|folder, act| {
        if let (Act::Names(names), "bytes/05") = (act, folder) {
            *names = None;
        }
        Ok(())
    });
    assert_eq!(ask(), None);
}

// ---- syncs that fail ----

/// Every 32nd word of how far the log is confirmed is written twice and synced. That sync fails: the commit is safe all the
/// same. The next commit does it again, and does not wait for 32 more: from then on a power cut leaves a word of that commit or a later one.
#[test]
fn a_word_whose_sync_failed_is_made_safe_by_the_next_commit() {
    let syncs = |files: &SimFiles, s: &mut Store<SimFiles>, i| {
        let from = files.operations();
        put(s, i, 20);
        files.touched(from..files.operations()).iter().filter(|t| t.1 == "confirmed").count() == 3
    };
    let (files, mut s) = new(LARGE);
    let which: Vec<u8> = (0..100).filter(|i| syncs(&files, &mut s, *i)).collect();
    assert!(which.len() >= 2, "{which:?}");
    for which in which {
        let (files, mut s) = new(LARGE);
        (0..which).for_each(|i| _ = put(&mut s, i, 20));
        // the write and the sync of the log go before it
        files.fail_at(files.operations() + 2, Fault::Sync);
        put(&mut s, which, 20);
        assert_eq!((files.struck(), s.0.words_missed()), (1, 1));
        let failed = files.record().len();
        put(&mut s, which + 1, 20);
        let (next, end) = (files.record().len(), s.0.covers().0.offset);
        for i in 2..4 {
            put(&mut s, which + i, 20);
        }
        assert_eq!(s.0.words_missed(), 0);
        let record = files.record();
        for after in failed..=record.len() {
            for variant in 0..12 {
                let disk = record.disk(after, variant, &mut ceg_store::sim::Rng(variant));
                let words = &disk.0["confirmed"];
                let says = |place: usize| {
                    let b = &words[place * 512..][..32];
                    let sound = &b[..8] == b"cegsures" && b[28..] == crc32fast::hash(&b[..28]).to_le_bytes();
                    sound.then(|| u32::from_le_bytes(b[16..20].try_into().unwrap()))
                };
                let says = (0..3).filter_map(says).max();
                // before that one is whole all the same
                let least = if after >= next { end } else { 1024 };
                assert!(says >= Some(least), "after {after}, disk {variant}: {says:?}, and {least} was safe");
            }
        }
    }
}

/// On a full disk an erasure takes room from the reserve, and the sync of that fails. The erasure is refused and the log goes
/// on; nobody knows how much is left, so it says that there is nothing, until it was made whole.
#[test]
fn a_reserve_that_cannot_be_cut_refuses_the_erasure() {
    let files = Hooked::new(SimFiles::new());
    let mut s = open(&files, LARGE, Model::default()).unwrap().0;
    let at = put(&mut s, 1, 200);
    assert_eq!(s.0.reserve(), RESERVE_WHOLE);
    files.disk.set_free(Some(0));
    files.set(|name, act| match (name, act) {
        ("reserve", Act::Sync) => Err(Error::Io(std::io::Error::other("a sync that fails"))),
        _ => Ok(()),
    });
    let covers = s.0.covers();
    assert!(matches!(s.0.erase(&[1; 32], &[at], &TestRule), Err(Error::Full)));
    assert!(!s.0.is_stopped() && s.0.reserve() == 0 && s.0.covers() == covers);
    assert_eq!(s.0.statement(at, &[1; 32]).unwrap().bytes, Some(say(1, 200)));
    // the host asks for it, as it should when it has nothing else to do
    files.heal();
    files.disk.set_free(None);
    s.0.note_the_end().unwrap();
    assert_eq!((s.0.reserve(), bytes(&files.disk, "reserve").len() as u64), (RESERVE_WHOLE, RESERVE_WHOLE));
    files.disk.set_free(Some(0));
    s.0.erase(&[1; 32], &[at], &TestRule).unwrap();
    assert!(!is_in_a_file(&files.disk, &say(1, 200)[11..]));
}

/// The log is closed while the new file of a tidying is synced for the last time. The close waits for that, and who tidies is
/// told that there is no log any more.
#[test]
fn a_log_that_is_closed_in_the_last_sync_of_a_tidying() {
    for wait in [300, 1000, 3000] {
        let files = Hooked::new(SimFiles::new());
        let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
        let at: Vec<At> = (0..9).map(|i| put(&mut s, i, 900)).collect();
        s.0.erase(&[0; 32], &at[..1], &TestRule).unwrap();
        let mut t = s.0.begin_tidy(1, s.0.covers().0).unwrap();
        let (now, close) = mpsc::channel();
        let (closed, is_closed) = mpsc::channel();
        let now = Mutex::new(Some(now));
        files.set(move |name, act| {
            if let (Act::Sync, "log-00000001-b") = (act, name) {
                let Some(now) = now.lock().unwrap().take() else { return Ok(()) };
                now.send(()).unwrap();
                // it is being closed, and cannot come to its end
                assert!(is_closed.recv_timeout(std::time::Duration::from_millis(wait)).is_err(), "nobody waited");
            }
            Ok(())
        });
        let log = s.0;
        let done = std::thread::scope(|scope| {
            scope.spawn(move || {
                close.recv().unwrap();
                drop(log);
                _ = closed.send(());
            });
            loop {
                match t.step() {
                    Ok(true) => {}
                    done => break done,
                }
            }
        });
        if matches!(done, Err(Error::Stopped)) {
            files.heal();
            let s = open(&files, SETTINGS, Model::default()).unwrap().0;
            assert_eq!(s.1.rows.len(), 9);
            return;
        }
        // the thread that closes had not come so far
        assert!(matches!(done, Ok(false)), "{done:?}");
    }
    panic!("the log was never closed in time");
}

/// A name in [`LOOSE`] is the log's own.
#[test]
fn the_spaces_of_the_log_are_not_the_callers() {
    let (_, mut s) = new(SETTINGS);
    for space in [LOOSE, PIECES] {
        let change = [Change { space, key: b"a", value: Some(b"b") }];
        assert!(matches!(s.0.change(&change, &|_, _| Ok(None)), Err(Error::Invalid(_))));
    }
    assert!(made_again(&s.0).unwrap().facts.is_empty());
    let c = s.0.change(&[Change { space: 1, key: b"a", value: Some(b"b") }], &|_, _| Ok(None)).unwrap();
    assert!(matches!(c.facts[..], [Fact::Put(1, ..)]));
}
