//! What a damage says of itself: of what kind it is, and what stands sound before and behind it.
mod log_common;
use ceg_store::{
    log::{Change, Damage, Harm, Settings},
    types::{At, Number, Put},
};
use log_common::*;

fn put((log, m): &mut Store, i: u8) {
    let bytes = [&[0; 11][..], &[i; 700]].concat();
    let put = Put { statement: [i; 32], row: [i; 32], first_held: 1000 + u64::from(i), bytes: &bytes };
    m.add(&log.put(&[put], &TestRule).unwrap());
}

fn set((log, m): &mut Store, key: u8) {
    let c = log.change(&[Change { space: 1, key: &[key], value: Some(&[key; 900]) }], &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
}

/// Rows 1 to 20, each with the number that it is, and after every second one a fact of that name.
fn full() -> (Image, Model) {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 1..=20 {
        put(&mut s, i);
        if i % 2 == 0 {
            set(&mut s, i);
        }
    }
    assert!(s.1.covers.0.segment >= 4 && s.1.covers.1.segment >= 3 && s.1.rows[&20].statement == [20; 32]);
    (files.image(), s.1)
}

fn file(log: &str, at: At) -> String {
    format!("{log}-{:08}", at.segment)
}

/// The only damage there is.
fn one(image: &Image, settings: Settings, index: &Model, what: &str) -> Damage {
    let (_, damage) = open(&Mem::from(image.clone()), settings, index.clone()).unwrap();
    assert_eq!(damage.len(), 1, "{what}: {damage:?}");
    damage.into_iter().next().unwrap()
}

type Two = (Option<Number>, Option<Number>);

fn numbers(d: &Damage) -> Two {
    (d.between.before.map(|n| n.number), d.between.after.map(|n| n.number))
}

/// Of statements: the neighbours are the last statement before it and the first one behind, with when they were first held.
#[test]
fn between_two_statements() {
    let (whole, m) = full();
    let none = Model::default();
    let last = *m.rows.keys().max().unwrap();
    for n in 1..last {
        let at = m.rows[&n].at;
        for (byte, kind) in [(60, Harm::Hole), (at.len as usize - 9, Harm::Record)] {
            let mut image = whole.clone();
            image.get_mut(&file("log", at)).unwrap()[at.offset as usize + byte] ^= 1;
            let d = one(&image, SETTINGS, &none, "a bit");
            assert_eq!((d.kind, d.file.clone(), d.at), (kind, file("log", at), at.offset.into()));
            assert_eq!(d.statement, (kind == Harm::Record).then_some([n as u8; 32]));
            assert_eq!(numbers(&d), ((n > 1).then(|| n - 1), Some(n + 1)), "{kind:?} {n}");
            for near in [d.between.before, d.between.after].into_iter().flatten() {
                assert_eq!(near.first_held, Some(1000 + near.number));
            }
        }
    }
    // whole segments, their ends and their headers
    for segment in 1..m.covers.0.segment {
        let of: Vec<_> = m.rows.values().filter(|e| e.at.segment == segment).collect();
        let (first, end) = (of[0].number, of[of.len() - 1]);
        let name = format!("log-{segment:08}");
        let before = (first > 1).then(|| first - 1);
        let mut image = whole.clone();
        image.remove(&name);
        let d = one(&image, SETTINGS, &none, "gone");
        assert_eq!((d.kind, &d.file, numbers(&d)), (Harm::Segment, &name, (before, Some(end.number + 1))));
        // whoever has seen it reads nothing around it
        let d = one(&image, SETTINGS, &m, "gone, with the index");
        assert_eq!((d.kind, &d.file, numbers(&d)), (Harm::Segment, &name, (None, None)));

        let mut image = whole.clone();
        image.get_mut(&name).unwrap().truncate(end.at.offset as usize);
        let d = one(&image, SETTINGS, &none, "an end");
        assert_eq!((d.kind, &d.file, numbers(&d)), (Harm::End, &name, (Some(end.number - 1), Some(end.number + 1))));

        let mut image = whole.clone();
        image.get_mut(&name).unwrap()[..1024].fill(0);
        let d = one(&image, SETTINGS, &none, "a header");
        assert_eq!((d.kind, &d.file, numbers(&d)), (Harm::Header, &name, (before, Some(first))));
    }
    // two in a row have the same neighbours
    let mut image = whole.clone();
    for n in [4, 5] {
        image.get_mut(&file("log", m.rows[&n].at)).unwrap()[m.rows[&n].at.offset as usize + 60] ^= 1;
    }
    let (_, damage) = open(&Mem::from(image), SETTINGS, none).unwrap();
    assert!(damage.iter().all(|d| numbers(d) == (Some(3), Some(6))) && !damage.is_empty(), "{damage:?}");
}

/// Of facts: which number the next statement was to get before it was written, and behind it. A tidying writes a fact anew,
/// and then it is as late as that.
#[test]
fn a_fact_between_two_statements() {
    let (whole, m) = full();
    let last = m.facts.values().max().copied();
    for (key, at) in m.facts.iter().filter(|f| Some(*f.1) != last) {
        // the fact came after the statement of its name
        let n = Number::from(key.1[0]);
        for (byte, kind) in [(60, Harm::Hole), (at.len as usize - 9, Harm::Record)] {
            // a record that cannot be read takes its length with it, and the end of its commit stands
            let mut image = whole.clone();
            image.get_mut(&file("own", *at)).unwrap()[at.offset as usize + byte - 20 * usize::from(byte == 60)] ^= 1;
            let d = one(&image, SETTINGS, &Model::default(), "a bit");
            assert_eq!((d.kind, d.at), (kind, at.offset.into()));
            assert_eq!(numbers(&d), ((n > 2).then(|| n - 1), Some(n + 1)), "{kind:?} {n}");
            assert!([d.between.before, d.between.after].iter().flatten().all(|n| n.first_held.is_none()));
        }
    }
    let name = "own-00000002";
    let of: Vec<Number> = m.facts.iter().filter(|f| f.1.segment == 2).map(|f| f.0 .1[0].into()).collect();
    let mut image = whole.clone();
    image.remove(name);
    let d = one(&image, SETTINGS, &Model::default(), "gone");
    let (first, end) = (of.iter().min().unwrap(), of.iter().max().unwrap());
    assert_eq!((d.kind, &d.file[..], numbers(&d)), (Harm::Segment, name, (Some(first - 1), Some(end + 3))));

    let files = Mem::from(whole);
    let mut s = open(&files, SETTINGS, m).unwrap().0;
    let c = s.0.tidy_facts(s.1.covers.1, &|space, k| s.1.fact(space, k), false).unwrap().unwrap();
    s.1.add(&c);
    set(&mut s, 99);
    let at = s.1.facts[&(1, vec![2])];
    drop(s);
    let mut image = files.image();
    image.get_mut(&file("own", at)).unwrap()[(at.offset + at.len) as usize - 9] ^= 1;
    let d = one(&image, SETTINGS, &Model::default(), "tidied");
    assert_eq!((d.kind, numbers(&d)), (Harm::Record, (Some(21), Some(21))));
}

/// A log of facts from before this was written: the number is 1 in every commit, and nothing is said.
#[test]
fn facts_that_do_not_say_it() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    (1..5).for_each(|key| set(&mut s, key));
    let at = s.1.facts[&(1, vec![2])];
    drop(s);
    let mut image = files.image();
    image.get_mut(&file("own", at)).unwrap()[(at.offset + at.len) as usize - 9] ^= 1;
    let d = one(&image, SETTINGS, &Model::default(), "no statement");
    assert_eq!((d.kind, numbers(&d)), (Harm::Record, (None, None)));
}

/// The notes, a log begun anew, and a record that a newer program wrote.
#[test]
fn the_other_kinds() {
    let (whole, _) = full();
    for note in ["newest-log", "newest-own"] {
        let mut image = whole.clone();
        image.remove(note);
        let d = one(&image, SETTINGS, &Model::default(), note);
        assert_eq!((d.kind, &d.file[..], numbers(&d)), (Harm::Note, note, (None, None)));
    }
    let mut image = whole.clone();
    image.retain(|name, _| !name.starts_with("own-0"));
    let d = one(&image, Settings { begin_lost_anew: true, ..SETTINGS }, &Model::default(), "anew");
    assert_eq!((d.kind, numbers(&d)), (Harm::BegunAnew, (None, None)));
}

/// The last word on a fact is lost: with its head, with the end of the log, with its segment, or because the disk kept no
/// syncs. The record that it took the place of says so, and whose it is; no other fact is named.
#[test]
fn a_lost_last_word_is_told_by_the_one_before() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    put(&mut s, 1);
    set(&mut s, 7);
    put(&mut s, 2);
    set(&mut s, 8);
    let old = s.1.facts[&(1, vec![7])];
    set(&mut s, 8);
    set(&mut s, 9);
    let before = files.image();
    for deleted in [false, true] {
        let files = Mem::from(before.clone());
        let mut s = open(&files, SETTINGS, s.1.clone()).unwrap().0;
        let value = (!deleted).then_some(&b"the last"[..]);
        let c = s.0.change(&[Change { space: 1, key: &[7], value }], &|space, k| s.1.fact(space, k)).unwrap();
        s.1.add(&c);
        assert!(s.1.covers.1.segment > 1);
        let last = file("own", At { segment: s.1.covers.1.segment, offset: 0, len: 0 });
        drop(s);
        let whole = files.image();
        assert_eq!(open(&files, SETTINGS, Model::default()).unwrap().1, []);
        let begin = before.get(&last).map_or(1024, Vec::len);
        for how in ["cut off", "torn", "a head"] {
            let mut image = whole.clone();
            let f = image.get_mut(&last).unwrap();
            match how {
                "cut off" => f.truncate(begin),
                "torn" => f.truncate(begin + 20),
                _ => f[begin + 45] ^= 1,
            }
            for time in 0..2 {
                let (s, damage) = open(&Mem::from(image.clone()), SETTINGS, Model::default()).unwrap();
                let told: Vec<_> = damage.iter().filter(|d| d.kind == Harm::LastWord).collect();
                let [d] = &told[..] else { panic!("deleted {deleted}, {how}, {time}: {damage:?}") };
                assert_eq!(
                    (d.fact.clone(), d.at, d.file.clone()),
                    (Some((1, vec![7])), old.offset.into(), file("own", old))
                );
                assert_eq!(s.1.fact(1, &[7]).unwrap(), None);
                image = whole.clone();
                image.get_mut(&last).unwrap().truncate(begin);
            }
        }
    }
}

/// A value that is damaged while its key can be read is told with that key, also without an index.
#[test]
fn a_damaged_value_is_told_with_its_key() {
    let (whole, m) = full();
    let at = m.facts[&(1, vec![4])];
    let mut image = whole;
    image.get_mut(&file("own", at)).unwrap()[(at.offset + at.len) as usize - 9] ^= 1;
    let d = one(&image, SETTINGS, &Model::default(), "a value");
    assert_eq!((d.kind, d.fact), (Harm::Record, Some((1, vec![4]))));
}

/// Pieces that come and go leave no such word behind, whatever becomes of the notes of their files.
#[test]
fn pieces_leave_no_last_word() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    put(&mut s, 1);
    for i in 0..6 {
        let c = s.0.put_whole(&[i; 32], 5, &mut &b"piece"[..], &|space, k| s.1.fact(space, k)).unwrap();
        s.1.add(&c);
        if i % 2 == 0 {
            let c = s.0.remove_piece(&[i; 32], &|space, k| s.1.fact(space, k)).unwrap();
            s.1.add(&c);
        }
    }
    // the word that its file is no loose one any more is lost, and the record of the piece is there: nothing is lost
    let piece = s.1.facts[&(ceg_store::log::PIECES, vec![5; 32])];
    set(&mut s, 1);
    drop(s);
    assert_eq!(open(&files, SETTINGS, Model::default()).unwrap().1, []);
    let mut image = files.image();
    image.get_mut(&file("own", piece)).unwrap()[(piece.offset + piece.len) as usize + 45] ^= 1;
    let d = one(&image, SETTINGS, &Model::default(), "no loose one");
    assert_eq!((d.kind, d.at), (Harm::Hole, (piece.offset + piece.len).into()));
}

/// Many of them are told in the order of the log.
#[test]
fn many_last_words_in_order() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    let keys: Vec<_> = (0..500u32).map(|i| i.wrapping_mul(2_654_435_761).to_be_bytes()).collect();
    for part in keys.chunks(9) {
        let changes: Vec<_> = part.iter().map(|key| Change { space: 1, key, value: Some(b"old") }).collect();
        let c = s.0.change(&changes, &|space, k| s.1.fact(space, k)).unwrap();
        s.1.add(&c);
    }
    let before = files.image();
    let changes: Vec<_> = keys.iter().map(|key| Change { space: 1, key, value: None }).collect();
    s.1.add(&s.0.change(&changes, &|space, k| s.1.fact(space, k)).unwrap());
    let last = format!("own-{:08}", s.1.covers.1.segment);
    drop(s);
    let mut image = files.image();
    image.get_mut(&last).unwrap().truncate(before.get(&last).map_or(1024, Vec::len));
    let (_, damage) = open(&Mem::from(image), SETTINGS, Model::default()).unwrap();
    let told: Vec<_> = damage.iter().filter(|d| d.kind == Harm::LastWord).collect();
    assert_eq!(told.len(), 500);
    assert!(told.windows(2).all(|w| (&w[0].file, w[0].at) < (&w[1].file, w[1].at)));
    assert!(told.iter().zip(&keys).all(|(d, key)| d.fact == Some((1, key.to_vec()))));
}
