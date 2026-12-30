//! The files of a lost log are set aside: every open names them, nothing touches them, and one call removes them.
mod log_common;
use ceg_store::{
    log::{Aside, Change, Damage, Harm, Settings, Which},
    sim::{Disk as SimDisk, Rng as SimRng, SimFiles},
    types::{Id, Put},
    Error,
};
use log_common::*;
use std::sync::Arc;

const WORD: Settings = Settings { begin_lost_anew: true, ..SETTINGS };

fn text(i: u8) -> Vec<u8> {
    [&[0; 11][..], format!("the text of row {i:03}").as_bytes(), &[i; 700]].concat()
}

fn put<F: TestDisk>((log, m): &mut Store<F>, i: u8) {
    let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &text(i) };
    m.add(&log.put(&[put], &TestRule).unwrap());
}

fn set<F: TestDisk>((log, m): &mut Store<F>, key: u8, value: &[u8]) {
    let c = log.change(&[Change { space: 1, key: &[key], value: Some(value) }], &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
}

trait TestDisk: ceg_store::files::Files + Clone {}
impl TestDisk for Mem {}
impl TestDisk for SimFiles {}

fn sim(image: &Image, record: bool) -> SimFiles {
    SimFiles::from_disk(SimDisk(image.iter().map(|(n, f)| (n.clone(), Arc::new(f.clone()))).collect()), record)
}

fn image(files: &SimFiles) -> Image {
    files.disk().0.into_iter().map(|(n, f)| (n, f.to_vec())).collect()
}

fn is_log(name: &str) -> bool {
    name.starts_with("log-0") || name.starts_with("own-0")
}

/// No header of these logs is sound any more, and no word says their salt. What the first file of each has is what everything depends on.
fn lose(image: &mut Image, logs: &[&str]) {
    for (_, f) in image.iter_mut().filter(|f| is_log(f.0) && logs.iter().any(|l| f.0.starts_with(l))) {
        // what is set aside already is lost as it is
        f.iter_mut().take(1024).for_each(|b| *b = 0);
    }
    if let Some(words) = image.get_mut("confirmed") {
        logs.iter().for_each(|log| no_words(words, log.starts_with("own")));
    }
}

/// Two logs in some segments each, one of them tidied, and lost. Its files.
fn lost() -> Image {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    (0..14).for_each(|i| put(&mut s, i));
    (0..6).for_each(|key| set(&mut s, key, &[key; 1500]));
    s.1.add(&s.0.erase(&[1; 32], &s.1.voices(&[1; 32]), &TestRule).unwrap());
    let before = files.image()["log-00000001"].clone();
    let c = s.0.tidy(1, s.1.covers.0).unwrap().unwrap();
    s.1.add(&c);
    drop(s);
    let mut image = files.image();
    // the file from before that tidying is back
    image.insert("log-00000001".into(), before);
    lose(&mut image, &["log-", "own-"]);
    image
}

/// The files of these logs in an image that are the lost ones: before this number.
fn files_of(image: &Image, before: u32) -> Image {
    let number = |n: &str| n[4..12].parse::<u32>().unwrap();
    image
        .iter()
        .filter(|f| is_log(f.0) && !f.1.is_empty() && number(f.0) < before)
        .map(|(n, f)| (n.clone(), f.clone()))
        .collect()
}

/// What is said to be set aside is just this, by names and lengths, and it is there as it was.
fn is_aside(aside: &[Aside], old: &Image, now: &Image, what: &str) {
    let mut named: Vec<_> = aside.iter().map(|a| (a.file.clone(), a.bytes)).collect();
    named.sort_unstable();
    assert_eq!(named, old.iter().map(|f| (f.0.clone(), f.1.len() as u64)).collect::<Vec<_>>(), "{what}");
    assert!(aside.iter().all(|a| (a.log == Which::Facts) == a.file.starts_with("own-")), "{what}");
    assert!(old.iter().all(|(name, f)| now.get(name) == Some(f)), "{what}: a file set aside has changed");
}

/// The new log is whole: it has these rows and facts and no other.
fn has<F: TestDisk>(s: &Store<F>, rows: &[u8], keys: &[u8], what: &str) {
    let c = content(s).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(c.rows.values().map(|r| r.0[0]).collect::<Vec<_>>(), rows, "{what}");
    assert_eq!(c.facts.keys().map(|k| k.1[0]).collect::<Vec<_>>(), keys, "{what}");
}

/// Nothing is told but that these logs were begun anew.
fn anew(damage: Vec<Damage>, what: &str) -> Vec<Which> {
    assert!(damage.iter().all(|d| d.kind == Harm::BegunAnew && d.may_hide().is_some()), "{what}: {damage:?}");
    damage.iter().filter_map(|d| d.may_hide()).collect()
}

/// A log is lost with all its files, and what says that it was there is the other log or a note. It is begun anew, and every
/// open tells of that, with the index or without, until somebody says that it is judged; also if the note of it is lost.
#[test]
fn no_file_is_left_of_a_log() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    (0..14).for_each(|i| put(&mut s, i));
    (0..6).for_each(|key| set(&mut s, key, &[key; 1500]));
    drop(s);
    let whole = files.image();
    for (log, first, which) in [("log-", "log-first", Which::Statements), ("own-", "own-first", Which::Facts)] {
        for notes in [true, false] {
            let mut image = whole.clone();
            image.retain(|n, _| !n.starts_with(log) && (notes || !n.starts_with("newest") && n != "confirmed"));
            let files = Mem::from(image);
            assert!(
                matches!(open(&files, SETTINGS, Model::default()).map(drop), Err(Error::Lost { log }) if log == which)
            );
            let (mut s, damage) = open(&files, WORD, Model::default()).unwrap();
            assert!(damage.iter().any(|d| d.kind == Harm::BegunAnew && d.may_hide() == Some(which)), "{damage:?}");
            put(&mut s, 60);
            set(&mut s, 7, b"new");
            assert!(s.0.aside().is_empty());
            let index = s.1.clone();
            drop(s);
            let what = format!("{log}, notes {notes}");
            let mut without = files.image();
            without.remove(first).unwrap();
            for (image, told) in [(files.image(), 0), (without, 1)] {
                let files = Mem::from(image);
                for (time, index) in [index.clone(), Model::default(), index.clone()].into_iter().enumerate() {
                    let (s, mut damage) = open(&files, SETTINGS, index).unwrap();
                    let all = damage.len();
                    damage.retain(|d| d.kind != Harm::Note);
                    assert_eq!(all - damage.len(), usize::from(time < told), "{what}");
                    assert_eq!(anew(damage, &what), [which], "{what}");
                    assert!(s.0.aside().is_empty() && content(&s).is_ok());
                    assert!(s.1.rows.values().any(|r| r.row[0] == 60) && s.1.facts.contains_key(&(1, vec![7])));
                }
                let mut s = open(&files, SETTINGS, index.clone()).unwrap().0;
                assert!(s.0.is_begun_anew(which));
                s.0.remove_aside(which).unwrap();
                assert!(!s.0.is_begun_anew(which));
                drop(s);
                let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
                assert!(damage.is_empty() && s.1.rows.values().any(|r| r.row[0] == 60), "{what}: {damage:?}");
            }
        }
    }
}

/// Every kind of work goes on beside the files set aside, and does not touch them. A second loss adds to them, and each
/// log's files go by a word of its own.
#[test]
fn nothing_touches_the_files_of_a_lost_log() {
    let whole = lost();
    let files = Mem::from(whole.clone());
    let e = open(&files, SETTINGS, Model::default()).map(drop);
    assert!(matches!(e, Err(Error::Lost { log: Which::Statements })) && files.image() == whole, "{e:?}");
    let old = files_of(&whole, 99);
    assert!(old.len() > 6 && old.contains_key("log-00000001-b"));
    let (mut s, damage) = open(&files, WORD, Model::default()).unwrap();
    assert!(damage.iter().any(|d| d.file.starts_with("log-")) && damage.iter().any(|d| d.file.starts_with("own-")));
    is_aside(s.0.aside(), &old, &files.image(), "at once");
    let first = s.0.segments();
    for i in 30..50 {
        put(&mut s, i);
        set(&mut s, i % 3, &[i; 1500]);
    }
    let row: Id = [30; 32];
    s.1.add(&s.0.erase(&row, &s.1.voices(&row), &TestRule).unwrap());
    for n in 0..s.0.segments() {
        let usage = s.0.usage(n).unwrap();
        assert_eq!(usage.whole == 0, n < first, "{n}");
        let tidied = s.0.tidy(n, s.1.covers.0);
        match n < first {
            true => assert!(matches!(tidied, Err(Error::Invalid(_)))),
            false => tidied.unwrap().iter().for_each(|c| s.1.add(c)),
        }
    }
    for _ in 0..9 {
        if let Some(c) = s.0.tidy_facts(s.1.covers.1, &|space, k| s.1.fact(space, k), true).unwrap() {
            s.1.add(&c);
        }
    }
    let index = s.1.clone();
    drop(s);
    let rows: Vec<u8> = (30..50).collect();
    for index in [index, Model::default()] {
        let (s, damage) = open(&files, SETTINGS, index).unwrap();
        assert_eq!(anew(damage, "after work"), [Which::Statements, Which::Facts]);
        is_aside(s.0.aside(), &old, &files.image(), "after work");
        has(&s, &rows, &[0, 1, 2], "after work");
        let looked = s.0.look_through(Default::default(), &TestRule, &mut |_| Ok(())).unwrap();
        assert_eq!(anew(looked, "looked through").len(), 2);
    }
    // the statements are lost once more
    let mut image = files.image();
    lose(&mut image, &["log-"]);
    let old: Image = image
        .iter()
        .filter(|f| f.0.starts_with("log-0") || old.contains_key(f.0))
        .map(|(n, f)| (n.clone(), f.clone()))
        .collect();
    let files = Mem::from(image);
    assert!(matches!(open(&files, SETTINGS, Model::default()).map(drop), Err(Error::Lost { log: Which::Statements })));
    let mut s = open(&files, WORD, Model::default()).unwrap().0;
    put(&mut s, 60);
    is_aside(s.0.aside(), &old, &files.image(), "a second loss");
    has(&s, &[60], &[0, 1, 2], "a second loss");
    s.0.remove_aside(Which::Statements).unwrap();
    let facts: Image = old.into_iter().filter(|f| f.0.starts_with("own-")).collect();
    is_aside(s.0.aside(), &facts, &files.image(), "one of the two removed");
    drop(s);
    let (mut s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert_eq!(anew(damage, "opened after that"), [Which::Facts]);
    is_aside(s.0.aside(), &facts, &files.image(), "opened after that");
    s.0.remove_aside(Which::Facts).unwrap();
    drop(s);
    let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert!(s.0.aside().is_empty() && damage.is_empty());
    has(&s, &[60], &[0, 1, 2], "all removed");
    let left = files_of(&files.image(), 99);
    assert!(left.values().all(|f| f[..8] == *b"cegstor1"), "{:?}", left.keys());
}

/// The note that says where the log begins is hurt in every way, with the index and without, also where the facts were
/// tidied since, so that their first segment is not there any more. The new log is read and not set aside, the old one
/// is set aside and not read, and the note is written again.
#[test]
fn the_note_is_hurt() {
    let whole = lost();
    let old = files_of(&whole, 99);
    for (tidied, much) in [(false, false), (false, true), (true, true)] {
        let files = Mem::from(whole.clone());
        let mut s = open(&files, WORD, Model::default()).unwrap().0;
        let rows: Vec<u8> = (30..if much { 45 } else { 32 }).collect();
        for i in &rows {
            put(&mut s, *i);
            set(&mut s, i % 3, &[*i; 1500]);
        }
        if tidied {
            for _ in 0..5 {
                let c = s.0.tidy_facts(s.1.covers.1, &|space, k| s.1.fact(space, k), false).unwrap().unwrap();
                s.1.add(&c);
            }
        }
        let keys: &[u8] = if much { &[0, 1, 2] } else { &[0, 1] };
        let index = s.1.clone();
        drop(s);
        let image = files.image();
        for note in ["log-first", "own-first"] {
            for how in ["gone", "empty", "half", "damaged", "first copy", "second copy", "zeros"] {
                for index in [index.clone(), Model::default()] {
                    let what = format!("{note} {how}, tidied {tidied}, much {much}, index {}", !index.rows.is_empty());
                    let mut image = image.clone();
                    let f = image.get_mut(note).unwrap();
                    match how {
                        "empty" => f.clear(),
                        "half" => f.truncate(10),
                        "damaged" => [2, 514].iter().for_each(|i| f[*i] ^= 1),
                        "first copy" => f[14] ^= 1,
                        "second copy" => f[526] ^= 1,
                        "zeros" => f.fill(0),
                        _ => _ = image.remove(note),
                    }
                    let files = Mem::from(image);
                    for time in 0..2 {
                        let (s, damage) =
                            open(&files, SETTINGS, index.clone()).unwrap_or_else(|e| panic!("{what}: {e}"));
                        let told = time == 0 && !how.ends_with("copy");
                        let (new, damage): (Vec<_>, Vec<_>) =
                            damage.into_iter().partition(|d| d.kind == Harm::BegunAnew);
                        assert_eq!(anew(new, &what), [Which::Statements, Which::Facts]);
                        assert_eq!(
                            damage.iter().map(|d| &d.file[..]).collect::<Vec<_>>(),
                            [note; 1][..usize::from(told)],
                            "{what} {time}"
                        );
                        is_aside(s.0.aside(), &old, &files.image(), &what);
                        has(&s, &rows, keys, &what);
                    }
                }
            }
        }
    }
}

/// The power goes at every operation of beginning anew, of a second loss, and of removing. What is set aside is as it was
/// until it is removed, nothing of it is read, and what was cut short is done by saying it once more.
#[test]
fn a_cut_at_every_moment() {
    let whole = lost();
    let mut cuts = 0;
    let mut start = whole.clone();
    for loss in 1..=2 {
        let old = files_of(&start, 99);
        let files = sim(&start, true);
        let mut s = open(&files, WORD, Model::default()).unwrap().0;
        is_aside(s.0.aside(), &old, &image(&files), "begun");
        put(&mut s, 30 + loss);
        set(&mut s, loss, b"new");
        drop(s);
        let record = files.record();
        let mut others = Others::than(files.disk());
        for after in 0..=record.len() {
            for variant in 0..16 {
                let what = format!("loss {loss}, after {after}, disk {variant}");
                let disk = record.disk(after, variant, &mut SimRng(after as u64 * 100 + variant));
                others.see(&disk);
                let files = SimFiles::from_disk(disk, false);
                // by itself it opens, or says that a log is lost, and changes nothing of the old files
                let first = open(&files, SETTINGS, Model::default()).map(drop);
                assert!(matches!(first, Ok(()) | Err(Error::Lost { .. })), "{what}: {first:?}");
                let (mut s, _) = open(&files, WORD, Model::default()).unwrap_or_else(|e| panic!("{what}: {e}"));
                // a new log that had nothing in it yet may be set aside too, if its header had not arrived whole
                let mut aside = s.0.aside().to_vec();
                aside.retain(|a| old.contains_key(&a.file) || a.bytes > 1024);
                is_aside(&aside, &old, &image(&files), &what);
                put(&mut s, 77);
                assert!(s.1.rows.values().all(|e| [30 + loss, 77].contains(&e.row[0])), "{what}");
                assert!(content(&s).is_ok(), "{what}");
                cuts += 1;
            }
        }
        assert!(others.n > 200, "{}", others.n);
        start = image(&files);
        if loss == 1 {
            lose(&mut start, &["log-", "own-"]);
        }
    }
    let old = files_of(&start, 99);
    let files = sim(&start, true);
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    let begun = files.operations() as usize;
    let all = s.0.aside().len();
    assert!(all > 8 && all < old.len());
    s.0.remove_aside(Which::Statements).unwrap();
    s.0.remove_aside(Which::Facts).unwrap();
    drop(s);
    let record = files.record();
    let mut others = Others::than(files.disk());
    for after in begun..=record.len() {
        for variant in 0..16 {
            let what = format!("removing, after {after}, disk {variant}");
            let disk = record.disk(after, variant, &mut SimRng(variant));
            others.see(&disk);
            let files = SimFiles::from_disk(disk, false);
            let (mut s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
            anew(damage, &what);
            has(&s, &[32], &[2], &what);
            let now = image(&files);
            assert!(s.0.aside().iter().all(|a| now[&a.file] == start[&a.file]), "{what}: each is whole or gone");
            [Which::Statements, Which::Facts].iter().for_each(|w| s.0.remove_aside(*w).unwrap());
            drop(s);
            let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
            assert!(s.0.aside().is_empty() && damage.is_empty(), "{what}");
            has(&s, &[32], &[2], &what);
            assert!(files_of(&image(&files), 99).values().all(|f| f[..8] == *b"cegstor1"), "{what}");
            cuts += 1;
        }
    }
    println!("{cuts} cuts, {} of the last {begun}..{}", others.n, record.len());
    assert!(cuts > 1500 && others.n > 50, "{cuts} {}", others.n);
}

/// Both logs say one number, also if the first open of all was cut short anywhere; a log that is begun anew has another
/// one, and the other keeps its own.
#[test]
fn the_number_of_a_log() {
    let drawn = |s: Settings| Settings { salt: None, ..s };
    let files = sim(&Image::new(), true);
    let s = open(&files, drawn(SETTINGS), Model::default()).unwrap().0;
    let (a, b) = s.0.salts();
    assert!(a == b && a != 0);
    drop(s);
    assert_eq!(open(&files, drawn(SETTINGS), Model::default()).unwrap().0 .0.salts(), (a, a));
    // the statements' log is made first, and this open got no further
    let mut half = image(&files);
    half.retain(|name, _| name == "log-00000001");
    assert_eq!(half.len(), 1);
    let (now, damage) = open(&sim(&half, false), drawn(SETTINGS), Model::default()).unwrap();
    assert!(now.0.salts() == (a, a) && damage.is_empty(), "{damage:?}");

    let files = Mem::default();
    let mut s = open(&files, drawn(SETTINGS), Model::default()).unwrap().0;
    put(&mut s, 1);
    set(&mut s, 1, b"value");
    let old = s.0.salts();
    drop(s);
    for (logs, stays) in
        [(&["log-"][..], [false, true]), (&["own-"], [true, false]), (&["log-", "own-"], [false, false])]
    {
        let mut image = files.image();
        // with a sound record left, the other log would still say the number of this one
        for (_, f) in image.iter_mut().filter(|f| is_log(f.0) && logs.iter().any(|l| f.0.starts_with(l))) {
            f.fill(0);
        }
        let files = Mem::from(image);
        let now = open(&files, drawn(WORD), Model::default()).unwrap().0 .0.salts();
        assert_eq!([now.0 == old.0, now.1 == old.1], stays, "{logs:?}");
        assert!(now.0 != 0 && now.1 != 0);
        assert_eq!(open(&files, drawn(WORD), Model::default()).unwrap().0 .0.salts(), now);
    }
}

/// The open that begins a log anew is killed, and the notes of the new log are not written yet. Nothing was in it, so they are not lost: the next
/// open tells of nothing more than one that was not killed.
#[test]
fn a_note_that_was_not_written_yet_is_not_lost() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    (0..14).for_each(|i| put(&mut s, i));
    (0..6).for_each(|key| set(&mut s, key, &[key; 1500]));
    drop(s);
    for log in ["log-", "own-"] {
        for notes_too in [false, true] {
            let mut image = files.image();
            let note = if log == "log-" { "newest-log" } else { "newest-own" };
            image.retain(|name, _| {
                !name.starts_with(log) && !(notes_too && [note, "confirmed"].contains(&name.as_str()))
            });
            let files = sim(&image, true);
            let of = |damage: &[Damage]| {
                let of = |d: &Damage| (format!("{:?}", d.kind), d.file.clone(), d.at);
                damage.iter().map(of).collect::<std::collections::BTreeSet<_>>()
            };
            let at_once = of(&open(&files, WORD, Model::default()).unwrap().1);
            assert!(at_once.iter().any(|d| d.0 == "BegunAnew"), "{at_once:?}");
            let (record, mut others) = (files.record(), Others::than(files.disk()));
            for after in 0..=record.len() {
                for power in [None, Some(0), Some(2), Some(3)] {
                    let left = match power {
                        None => record.killed(after),
                        Some(v) => SimFiles::from_disk(record.disk(after, v, &mut SimRng(after as u64)), false),
                    };
                    others.see(&left.disk());
                    let now = of(&open(&left, WORD, Model::default()).unwrap().1);
                    let more: Vec<_> = now.difference(&at_once).collect();
                    assert!(more.is_empty(), "{log} {notes_too}, after {after}, {power:?}: {more:?}");
                }
            }
            assert!(others.n > 20, "{}", others.n);
        }
    }
}
