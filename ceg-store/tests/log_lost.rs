//! Files, or parts of them, that are gone: whoever opens the log is told, whatever the index knows.
mod log_common;
use ceg_store::{
    files::{Durability, File, Files},
    index::MemoryIndex,
    log::{Change, Damage, Harm, Log, Neighbour, Settings, Which},
    sim::{Disk as SimDisk, Rng as SimRng, SimFiles},
    types::{At, Put},
    Error,
};
use log_common::*;
use std::sync::Arc;

/// Which log a file is of.
fn which(file: &str) -> Which {
    if file.starts_with("own-") {
        Which::Facts
    } else {
        Which::Statements
    }
}

fn plain(i: u8, len: usize) -> Vec<u8> {
    [vec![0; 11], text(&mut Rng(i.into()), len)].concat()
}

fn put<F: TestDisk>((log, m): &mut Store<F>, statement: u8, row: u8) {
    let bytes = plain(statement, 700);
    let put = Put { statement: [statement; 32], row: [row; 32], first_held: 1, bytes: &bytes };
    m.add(&log.put(&[put], &TestRule).unwrap());
}

fn erase((log, m): &mut Store, row: u8) {
    m.add(&log.erase(&[row; 32], &m.voices(&[row; 32]), &TestRule).unwrap());
}

/// Fourteen rows in more than two segments, 0 erased; and so many changes of facts that the first segments
/// of facts are gone.
fn full() -> (Mem, Store) {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    (0..14).for_each(|i| put(&mut s, i, i));
    erase(&mut s, 0);
    let (log, m) = &mut s;
    for i in 0..60u8 {
        let c = [Change { space: 1, key: &[i % 3], value: Some(&[i; 500]) }];
        m.add(&log.change(&c, &|s, k| m.fact(s, k)).unwrap());
        if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap() {
            m.add(&c);
        }
    }
    (files, s)
}

fn told(image: Image, index: Model, what: &str) -> (Store, Vec<Damage>) {
    let (s, damage) = open(&Mem::from(image), SETTINGS, index).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(!damage.is_empty(), "{what}: nothing is told");
    (s, damage)
}

/// Whole commits are gone from the end of a segment that was tidied, and what it says is sound.
#[test]
fn a_tidied_segment_lost_its_end() {
    let (files, mut s) = full();
    let c = s.0.tidy(1, s.1.covers.0).unwrap().unwrap();
    s.1.add(&c);
    let (rows, whole) = (s.1.rows.clone(), files.image());
    drop(s);
    let name = "log-00000001-b";
    let ends: Vec<_> = rows.values().filter(|e| e.at.segment == 1).map(|e| e.at.offset as usize).collect();
    for cut in ends {
        let mut image = whole.clone();
        let len = image[name].len();
        image.get_mut(name).unwrap().truncate(cut);
        let ((_, m), damage) = told(image, Model::default(), "tidied");
        let [d] = &damage[..] else { panic!("{damage:?}") };
        assert_eq!((d.kind, &d.file[..], d.at, d.len), (Harm::End, name, cut as u64, (len - cut) as u64));
        // the row before the cut, and the first of the next segment
        let number = |n: Option<Neighbour>| n.map(|n| n.number);
        let before = m.rows.keys().rfind(|n| m.rows[*n].at.segment == 1).copied();
        let after = m.rows.keys().find(|n| m.rows[*n].at.segment > 1).copied();
        assert_eq!((number(d.between.before), number(d.between.after)), (before, after));
        assert!(m.rows.len() < 14 && m.rows.contains_key(&14));
    }
    assert_eq!(open(&Mem::from(whole), SETTINGS, Model::default()).unwrap().1, []);
}

/// The log ends before the place the index has seen.
#[test]
fn the_index_knows_more_than_the_log_has() {
    let (files, s) = full();
    let (m, whole) = (s.1.clone(), files.image());
    drop(s);
    for (chain, end) in [("log", m.covers.0), ("own", m.covers.1)] {
        let last = format!("{chain}-{:08}", end.segment);
        // its last commit, all but its header, and the file
        for left in [Some(end.offset as usize - 56), Some(1024), None] {
            let mut image = whole.clone();
            match left {
                Some(n) => image.get_mut(&last).unwrap().truncate(n),
                None => _ = image.remove(&last),
            }
            // where nothing is left of one of the logs, and the index had seen it, it does not even open
            let only = left.is_none() && chain == "own";
            if only {
                let r = open(&Mem::from(image), SETTINGS, m.clone());
                assert!(matches!(r.map(drop), Err(Error::Lost { log: Which::Facts })));
                continue;
            }
            let (_, damage) = told(image, m.clone(), &format!("{last} at {left:?}"));
            assert!(damage.iter().any(|d| d.file == last), "{damage:?}");
        }
    }
}

/// All files of one of the two logs are gone and those of the other are there. That is not a new log.
#[test]
fn one_of_the_two_logs_is_gone() {
    let (files, s) = full();
    let m = s.1.clone();
    drop(s);
    for gone in ["log-", "own-"] {
        let mut image = files.image();
        image.retain(|n, _| !n.starts_with(gone));
        // the facts begin where `own-first` says
        let name = |file: &str| file.starts_with(gone) && file != "own-first";
        for index in [m.clone(), Model::default()] {
            let files = Mem::from(image.clone());
            for _ in 0..2 {
                let r = open(&files, SETTINGS, index.clone()).map(drop);
                assert!(matches!(&r, Err(Error::Lost { log }) if *log == which(gone)), "{gone}: {r:?}");
            }
            // the caller's word: it is begun anew, and that is told
            let word = Settings { begin_lost_anew: true, ..SETTINGS };
            let ((_, now), damage) = open(&files, word, index).unwrap();
            assert!(damage.iter().any(|d| name(&d.file)), "{damage:?}");
            assert_eq!((now.rows.is_empty(), now.facts.is_empty()), (gone == "log-", gone == "own-"));
            // and said once it is enough
            open(&files, SETTINGS, now).unwrap();
        }
    }
    // but where there was nothing yet, nothing is lost
    let files = SimFiles::new();
    open(&files, SETTINGS, Model::default()).unwrap();
    let (record, mut others) = (files.record(), Others::than(files.disk()));
    for after in 0..=record.len() {
        for variant in 0..6 {
            let disk = record.disk(after, variant, &mut SimRng(variant));
            others.see(&disk);
            let (_, damage) = open(&SimFiles::from_disk(disk, false), SETTINGS, Model::default()).unwrap();
            assert_eq!(damage, [], "after {after}, disk {variant}");
        }
    }
    assert!(others.n > 40, "{}", others.n);
}

/// The file that says which segment of facts is the first one is gone, or cut short, or damaged. The facts are
/// found all the same; a new log of facts beside the old one would lose every key of this device.
#[test]
fn the_first_segment_of_facts_is_not_known() {
    let (files, s) = full();
    let (m, whole) = (s.1.clone(), files.image());
    let facts = content(&s).unwrap().facts;
    drop(s);
    assert!(!whole.contains_key("own-00000001") && facts.len() == 3);
    for kind in ["gone", "empty", "half", "damaged"] {
        for index in [m.clone(), Model::default()] {
            let mut image = whole.clone();
            let f = image.get_mut("own-first").unwrap();
            match kind {
                "empty" => f.clear(),
                "half" => f.truncate(10),
                "damaged" => [2, 514].iter().for_each(|i| f[*i] ^= 1),
                _ => _ = image.remove("own-first"),
            }
            let files = Mem::from(image);
            let (mut s, damage) = open(&files, SETTINGS, index).unwrap();
            assert_eq!(content(&s).unwrap().facts, facts, "{kind}");
            assert!(damage.iter().any(|d| d.file == "own-first"), "{kind}: {damage:?}");
            // it is written again: tidying goes on, and the next open has nothing to tell
            let (log, m) = &mut s;
            if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false).unwrap() {
                m.add(&c);
            }
            drop(s);
            assert_eq!(open(&files, SETTINGS, Model::default()).unwrap().1, [], "{kind}");
        }
    }
}

/// The record of an erasure is lost with the end of its segment, a newer voice of the row is damaged, and more
/// damage comes after that. The erasure was of the older voice: the newer one is damaged and not erased.
#[test]
fn a_damaged_voice_after_a_lost_erasure() {
    for tidied in [false, true] {
        let files = Mem::default();
        let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
        put(&mut s, 1, 1);
        put(&mut s, 2, 2);
        erase(&mut s, 2);
        let end = s.1.covers.0.offset as usize;
        erase(&mut s, 1);
        (3..11).for_each(|i| put(&mut s, i, i));
        put(&mut s, 12, 1);
        put(&mut s, 13, 13);
        // the index lags behind all of this, or is gone
        let lagging = s.1.clone();
        put(&mut s, 14, 14);
        put(&mut s, 15, 15);
        let mut name = "log-00000001";
        let mut cut = end;
        if tidied {
            let c = s.0.tidy(1, s.1.covers.0).unwrap().unwrap();
            s.1.add(&c);
            name = "log-00000001-b";
            // the record of the second erasure, behind that of the first and its end
            cut = s.1.rows[&2].at.offset as usize + s.1.rows[&2].at.len as usize + 56 + 80 + 56;
        }
        let (newer, hurt) = (s.1.rows[&11].at, s.1.rows[&13].at);
        assert_eq!(s.1.rows[&11].statement, [12; 32]);
        assert!(newer.segment > 1 && hurt >= newer);
        drop(s);
        let mut image = files.image();
        image.get_mut(name).unwrap().truncate(cut);
        image.get_mut(&format!("log-{:08}", newer.segment)).unwrap()[newer.offset as usize + 300] ^= 1;
        // a head behind the place the lagging index is at
        image.get_mut(&format!("log-{:08}", hurt.segment)).unwrap()[hurt.offset as usize + 5] ^= 1;
        for (kind, index) in [("lagging", lagging.clone()), ("none", Model::default())] {
            if tidied && kind == "lagging" {
                continue; // it was flushed before the segment was tidied, so its places are the old ones
            }
            let mut index = index;
            // it had no erasure of a voice that came later: so it is asked anew
            let had = std::mem::take(&mut index.erased);
            let (log, _) =
                ceg_store::log::Log::open(std::sync::Arc::new(Mem::from(image.clone())), SETTINGS, index.covers)
                    .unwrap();
            let (mut seen_newer, mut wrong) = (index.rows.contains_key(&11), false);
            let mut older = had.contains(&1);
            log.walk(index.covers, &TestRule, &mut |c| {
                older |= !seen_newer && (c.erased.contains(&[1; 32]) || c.erased_voices.contains(&1));
                seen_newer |= c.entries.iter().any(|e| e.number == 11);
                wrong |= seen_newer && c.erased.contains(&[1; 32]) || c.erased_voices.contains(&11);
                Ok(())
            })
            .unwrap();
            assert!(!wrong, "tidied {tidied}, {kind}: the newer voice is called erased");
            assert!(seen_newer && older, "tidied {tidied}, {kind}: the older voice is not called erased");
            assert!(matches!(log.statement(newer, &[12; 32]), Err(Error::Damaged { .. })));
        }
    }
}

/// The header of a new segment is synced before the first commit behind it is written. So whatever a power cut
/// leaves of that commit, the segment is not taken for a damaged one, and the first one of all does open.
#[test]
fn a_new_segment_cut_short() {
    let files = SimFiles::new();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    let mut begun = vec![(0, 0)];
    for i in 0..20 {
        let (from, segment) = (files.record().len(), s.1.covers.0.segment);
        put(&mut s, i, i);
        if i == 0 || s.1.covers.0.segment > segment {
            begun.push((from, i));
        }
    }
    assert!(begun.len() > 3);
    let (record, mut others) = (files.record(), Others::than(files.disk()));
    for (from, i) in begun {
        for after in from..(from + 8).min(record.len()) {
            for variant in 0..40 {
                let disk = record.disk(after, variant, &mut SimRng(variant * 1000 + after as u64));
                others.see(&disk);
                let what = format!("row {i}, after {after}, disk {variant}");
                let (s, damage) = open(&SimFiles::from_disk(disk, false), SETTINGS, Model::default())
                    .unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(damage, [], "{what}");
                assert!(s.1.rows.len() >= i.into(), "{what}");
            }
        }
    }
    assert!(others.n > 1000, "{}", others.n);
}

/// The only segment of a log has no sound header. The other log still says the salt, and all is found.
#[test]
fn the_other_log_knows_the_salt() {
    for name in ["log-00000001", "own-00000001"] {
        let files = Mem::default();
        let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
        (0..4).for_each(|i| put(&mut s, i, i));
        let c = [Change { space: 1, key: b"a", value: Some(b"b") }];
        let c = s.0.change(&c, &|_, _| Ok(None)).unwrap();
        s.1.add(&c);
        let (m, whole) = (s.1.clone(), content(&s).unwrap());
        drop(s);
        let mut image = files.image();
        image.get_mut(name).unwrap()[..1024].fill(0);
        for index in [m, Model::default()] {
            let files = Mem::from(image.clone());
            for _ in 0..2 {
                let (s, _) = open(&files, SETTINGS, index.clone()).unwrap();
                assert_eq!(content(&s).unwrap(), whole, "{name}");
            }
        }
        // nothing sound is left to prove it
        image.get_mut(name).unwrap().fill(0);
        for index in [s_covers(&files), Model::default()] {
            let r = open(&Mem::from(image.clone()), SETTINGS, index).map(drop);
            assert!(matches!(&r, Err(Error::Lost { log }) if *log == which(name)), "{r:?}");
        }
    }
}

/// An index that has seen all of this.
fn s_covers(files: &Mem) -> Model {
    open(&Mem::from(files.image()), SETTINGS, Model::default()).unwrap().0 .1
}

/// A store that has rows and never had a fact, or the other way round: the one of the two that is lost is told of.
#[test]
fn a_log_with_nothing_in_it_is_lost() {
    for (row, gone) in
        [(true, "own-00000001"), (true, "log-00000001"), (false, "log-00000001"), (false, "own-00000001")]
    {
        let files = Mem::default();
        let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
        if row {
            put(&mut s, 1, 1);
        } else {
            let c = [Change { space: 1, key: b"a", value: Some(b"b") }];
            let c = s.0.change(&c, &|_, _| Ok(None)).unwrap();
            s.1.add(&c);
        }
        let m = s.1.clone();
        drop(s);
        let mut image = files.image();
        image.remove(gone);
        for index in [m, Model::default()] {
            let r = open(&Mem::from(image.clone()), SETTINGS, index).map(drop);
            assert!(matches!(&r, Err(Error::Lost { log }) if *log == which(gone)), "{row} {gone}: {r:?}");
        }
    }
}

/// Files that promise nothing of their syncs.
#[derive(Clone)]
struct Loose(Mem);

impl Files for Loose {
    type File = <Mem as Files>::File;
    fn open(&self, name: &str, create: bool) -> ceg_store::Result<Option<Self::File>> {
        self.0.open(name, create)
    }
    fn delete(&self, name: &str) -> ceg_store::Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> ceg_store::Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> ceg_store::Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::BestEffort
    }
}

/// The store says the same, and passes the caller's word on. Where syncs are not kept the index is deleted before
/// it is asked, but what the store wrote at its close still says that there was a log.
#[test]
fn the_store_refuses_too() {
    let open_store = |files: &Loose, word: bool| {
        let log = Settings { begin_lost_anew: word, ..SETTINGS };
        let settings = ceg_store::store::Settings { log, ..Default::default() };
        ceg_store::store::Store::open(Arc::new(files.clone()), || Ok(MemoryIndex::new()), TestRule, settings)
    };
    let files = Loose(Mem::default());
    let (s, _) = open_store(&files, false).unwrap();
    // the index that is used is in memory: this stands for its file
    files.open("index", true).unwrap();
    let bytes = plain(1, 100);
    s.put(&[Put { statement: [1; 32], row: [1; 32], first_held: 1, bytes: &bytes }]).unwrap();
    s.close().unwrap();
    for gone in [&["log-00000001"][..], &["own-00000001"], &["log-00000001", "own-00000001"]] {
        let mut image = files.0.image();
        gone.iter().for_each(|n| _ = image.remove(*n));
        let files = Loose(Mem::from(image));
        for _ in 0..3 {
            let r = open_store(&files, false).map(drop);
            assert!(matches!(&r, Err(Error::Lost { log }) if *log == which(gone[0])), "{gone:?}: {r:?}");
        }
        let (s, opening) = open_store(&files, true).unwrap();
        for name in gone {
            assert!(opening.damage.iter().any(|d| d.file == *name), "{gone:?}: {:?}", opening.damage);
        }
        s.close().unwrap();
        open_store(&files, false).unwrap();
    }
}

/// Both logs and the index are gone. Where one of the two small files is left there was a store; else it is a new one.
#[test]
fn a_small_file_says_that_there_was_a_store() {
    let (files, mut s) = full();
    let c = s.0.tidy(1, s.1.covers.0).unwrap().unwrap();
    s.1.add(&c);
    drop(s);
    for left in ["own-first", "tidying", ""] {
        let mut image = files.image();
        image.retain(|n, _| n == left);
        assert_eq!(image.len(), usize::from(!left.is_empty()), "{left}");
        let r = open(&Mem::from(image), SETTINGS, Model::default()).map(|s| s.1);
        match left {
            "" => assert_eq!(r.unwrap(), []),
            _ => assert!(matches!(&r, Err(Error::Lost { log: Which::Statements })), "{left}: {r:?}"),
        }
    }
}

/// Where syncs are not kept, a cut in the first open of all may leave only its second file. Nothing was ever in that
/// one, so the store opens and tells; where syncs are kept this is no cut.
#[test]
fn only_the_second_file_of_a_first_open() {
    let files = Mem::default();
    drop(open(&files, SETTINGS, Model::default()).unwrap());
    let mut image = files.image();
    image.remove("log-00000001").unwrap();
    let r = open(&Mem::from(image.clone()), SETTINGS, Model::default()).map(drop);
    assert!(matches!(&r, Err(Error::Lost { log: Which::Statements })), "{r:?}");
    let files = Loose(Mem::from(image));
    let ((mut s, mut m), damage) = open(&files, SETTINGS, Model::default()).unwrap();
    assert!(damage.iter().any(|d| d.file == "log-00000001"), "{damage:?}");
    let bytes = plain(1, 100);
    m.add(&s.put(&[Put { statement: [1; 32], row: [1; 32], first_held: 1, bytes: &bytes }], &TestRule).unwrap());
    drop(s);
    assert_eq!(open(&files, SETTINGS, Model::default()).unwrap().1, []);
}

/// Nothing says the next number but a segment from long before: the last one is all zeros, and those between are gone.
/// The index has their rows, and the next number is after them.
#[test]
fn no_number_is_given_twice() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    // small ones, so that a segment has many, and few in the last one
    for i in 1..=250u8 {
        let bytes = plain(i, 1);
        s.1.add(
            &s.0.put(&[Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &bytes }], &TestRule).unwrap(),
        );
        if s.1.covers.0.segment == 5 {
            break;
        }
    }
    let (m, whole) = (s.1.clone(), files.image());
    drop(s);
    let (last, end) = (*m.rows.keys().max().unwrap(), m.covers.0.segment);
    assert_eq!(end, 5);
    for zeros in [false, true] {
        let mut image = whole.clone();
        (2..end).for_each(|n| _ = image.remove(&format!("log-{n:08}")));
        // all of it, or its header alone
        let f = image.get_mut(&format!("log-{end:08}")).unwrap();
        let len = if zeros { f.len() } else { 1024 };
        f[..len].fill(0);
        for index in [m.clone(), Model::default()] {
            let kept = index.covers != Default::default();
            let (mut s, _) = open(&Mem::from(image.clone()), SETTINGS, index).unwrap().0;
            let bytes = plain(77, 100);
            let c = s.put(&[Put { statement: [77; 32], row: [77; 32], first_held: 1, bytes: &bytes }], &TestRule);
            let number = c.unwrap().entries[0].number;
            assert!(number > last, "zeros {zeros}, index {kept}: {number}");
        }
    }
}

/// Both logs cannot be read any more and are begun anew, with the salt that the old ones had. What is in the old files
/// stays what cannot be read, and the numbers of its rows are in nobody's way.
#[test]
fn begun_anew_with_the_same_salt() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    (1..5).for_each(|i| put(&mut s, i, i));
    let c = s.0.change(&[Change { space: 1, key: b"a", value: Some(b"b") }], &|_, _| Ok(None)).unwrap();
    s.1.add(&c);
    drop(s);
    let mut image = files.image();
    for name in ["log-00000001", "own-00000001"] {
        image.get_mut(name).unwrap()[..1024].fill(0);
    }
    [false, true].iter().for_each(|facts| no_words(image.get_mut("confirmed").unwrap(), *facts));
    let files = Mem::from(image);
    assert!(open(&files, SETTINGS, Model::default()).is_err());
    let word = Settings { begin_lost_anew: true, ..SETTINGS };
    let mut s = open(&files, word, Model::default()).unwrap().0;
    assert!(s.1.rows.is_empty() && s.1.facts.is_empty());
    let left: Vec<_> = files.image().into_keys().collect();
    let (one, two) = (["log-00000001", "log-00000002", "log-first", "newest-log"], ["newest-own", "own-00000001"]);
    assert_eq!(left, [&["confirmed"], &one[..], &two, &["own-00000002", "own-first", "reserve"]].concat());
    (11..14).for_each(|i| put(&mut s, i, i));
    drop(s);
    let (s, _) = open(&files, word, Model::default()).unwrap();
    assert_eq!(s.1.rows.values().map(|e| e.statement[0]).collect::<Vec<_>>(), [11, 12, 13]);
    assert!(s.1.facts.is_empty());
}

/// What an open would write over is told first. The power goes at any moment of an open that finds something of the
/// facts lost: either the caller has written that down, or the next open finds it too.
#[test]
fn a_loss_is_told_before_it_is_written_over() {
    let mut unsaid = 0;
    let (files, (mut log, mut m)) = full();
    // so that the facts have some segments
    for key in [b"x", b"y", b"z"] {
        m.add(&log.change(&[Change { space: 1, key, value: Some(&[7; 3000]) }], &|s, k| m.fact(s, k)).unwrap());
    }
    let whole = files.image();
    assert!(whole.keys().filter(|name| name.starts_with("own-0")).count() > 2);
    drop(log);
    assert!(whole.contains_key("own-first") && m.covers.1.segment > 1);
    let last = format!("own-{:08}", m.covers.1.segment);
    let word = Settings { begin_lost_anew: true, ..SETTINGS };
    type Hurt<'a> = (&'a str, Settings, &'a dyn Fn(&mut Image));
    let hurts: [Hurt; 7] = [
        ("own-first gone", SETTINGS, &|i| _ = i.remove("own-first")),
        ("own-first damaged", SETTINGS, &|i| [2, 514].iter().for_each(|at| i.get_mut("own-first").unwrap()[*at] ^= 1)),
        ("newest-own gone", SETTINGS, &|i| _ = i.remove("newest-own")),
        ("both notes", SETTINGS, &|i| i.retain(|name, _| name != "own-first" && name != "newest-own")),
        ("the last segment gone", SETTINGS, &|i| _ = i.remove(&last)),
        ("all segments gone", word, &|i| i.retain(|name, _| !name.starts_with("own-0"))),
        ("no header sound", word, &|i| {
            // with the salt of the other log it could still be read, and with that of the words
            i.iter_mut()
                .filter(|f| f.0.starts_with("own-0") || f.0.starts_with("log-0"))
                .for_each(|f| f.1[..1024].fill(0));
            [false, true].iter().for_each(|facts| no_words(i.get_mut("confirmed").unwrap(), *facts));
        }),
    ];
    let of_facts = |damage: &[Damage]| damage.iter().any(|d| d.file.starts_with("own-") || d.file == "newest-own");
    for (what, settings, hurt) in hurts {
        let mut image = whole.clone();
        hurt(&mut image);
        for index in [m.clone(), Model::default()] {
            let disk = SimDisk(image.iter().map(|(name, f)| (name.clone(), Arc::new(f.clone()))).collect());
            let files = SimFiles::from_disk(disk.clone(), true);
            // the caller cannot write it down: then nothing was written over
            let full =
                Log::open_saying(Arc::new(files.clone()), settings, index.covers, &TestRule, &mut |_| Err(Error::Full));
            match full.map(drop) {
                Err(Error::Full) => assert!(files.disk() == disk, "{what}"),
                // what the walk finds stays as it is
                opened => assert!(opened.is_ok() && what == "the last segment gone", "{what}: {opened:?}"),
            }
            let files = SimFiles::from_disk(disk, true);
            let mut times = 0;
            let mut say = |damage: &[Damage]| {
                times += 1;
                assert!(of_facts(damage), "{what}: {damage:?}");
                let f = files.open("said", true)?.unwrap();
                f.write_at(b"lost", 0)?;
                f.sync()
            };
            let (log, found) =
                Log::open_saying(Arc::new(files.clone()), settings, index.covers, &TestRule, &mut say).unwrap();
            assert!(times == 1 || what == "the last segment gone", "{what}: {times} times");
            let from = |fits| if fits { index.covers } else { Default::default() };
            let damage = log.walk(from(found.index_fits), &TestRule, &mut |_| Ok(())).unwrap();
            assert!(of_facts(&damage), "{what}: the walk tells it too: {damage:?}");
            drop(log);
            let record = files.record();
            for after in 0..=record.len() {
                for variant in 0..12 {
                    let disk = record.disk(after, variant, &mut SimRng(after as u64 * 100 + variant));
                    if disk.0.contains_key("said") {
                        continue;
                    }
                    unsaid += 1;
                    let (mut told, files) = (false, SimFiles::from_disk(disk, false));
                    let mut say = |damage: &[Damage]| {
                        told |= of_facts(damage);
                        Ok(())
                    };
                    let opened = Log::open_saying(Arc::new(files), settings, index.covers, &TestRule, &mut say);
                    let (log, found) = opened.unwrap_or_else(|e| panic!("{what}, after {after}, disk {variant}: {e}"));
                    told |= of_facts(&log.walk(from(found.index_fits), &TestRule, &mut |_| Ok(())).unwrap());
                    assert!(told, "{what}, after {after}, disk {variant}: forgotten");
                }
            }
        }
    }
    assert!(unsaid > 0, "{unsaid}");
}

/// A segment of facts is gone. The facts are tidied up to it, and past it only if it is given up. What was in it still
/// reads "damaged" by an index that knows it, until it is written anew, and the next open has nothing to tell.
#[test]
fn facts_are_tidied_past_a_lost_segment_if_it_is_given_up() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    let set = |log: &mut Log<Mem>, m: &mut Model, key: u8, value: u8| {
        let change = Change { space: 1, key: &[key], value: Some(&[value; 1500]) };
        let c = log.change(&[change], &|s, k| m.fact(s, k)).unwrap();
        m.add(&c);
    };
    (0..10).for_each(|key| set(&mut log, &mut m, key, 100 + key));
    assert!(m.covers.1.segment >= 5);
    drop(log);
    let whole = files.image();
    // without the first one the open takes `own-first` for lost, and the facts begin behind it already
    for gap in 2..m.covers.1.segment {
        let (mut image, mut m, name) = (whole.clone(), m.clone(), format!("own-{gap:08}"));
        image.remove(&name).unwrap();
        let files = Mem::from(image);
        let mut log = open(&files, SETTINGS, m.clone()).unwrap().0 .0;
        assert!(log.usage_facts().unwrap().live > 0);
        let lost: Vec<u8> = m.facts.iter().filter(|f| f.1.segment == gap).map(|f| f.0 .1[0]).collect();
        let reads = |log: &Log<Mem>, m: &Model| {
            for ((space, key), at) in &m.facts {
                match log.fact(*at, *space, key) {
                    Ok(v) => assert!(v == [100 + key[0]; 1500] && !lost.contains(&key[0])),
                    Err(e) => assert!(matches!(e, Error::Damaged { .. }) && lost.contains(&key[0]), "{key:?}: {e}"),
                }
            }
        };
        let mut stopped = 0;
        for _ in 0..12 {
            match log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), false) {
                Ok(c) => m.add(&c.unwrap()),
                Err(Error::Damaged { file, at: 0 }) if file == name => stopped += 1,
                Err(e) => panic!("{e}"),
            }
        }
        assert!(stopped > 2 && !log.is_stopped(), "{stopped}");
        reads(&log, &m);
        for _ in 0..12 {
            if let Some(c) = log.tidy_facts(m.covers.1, &|s, k| m.fact(s, k), true).unwrap() {
                m.add(&c);
            }
        }
        assert!(files.image().keys().filter(|n| n.starts_with("own-0")).all(|n| *n > name), "it is behind the gap");
        reads(&log, &m);
        drop(log);
        let ((mut log, mut m), damage) = open(&files, SETTINGS, m).unwrap();
        assert_eq!(damage, []);
        lost.iter().for_each(|key| set(&mut log, &mut m, *key, 100 + key));
        assert!(!lost.is_empty() && m.facts.len() == 10);
        assert_eq!(content(&(log, m)).unwrap().facts.len(), 10);
    }
}

/// A fact had three values. The last word is lost with the end of the log, the second was overwritten when that came, and
/// the overwriting of the first never reached a disk that keeps no syncs, so it is there whole. It is no value of this
/// fact any more: no open names the fact by it and so none serves it, whether the commit between them is whole or not.
#[test]
fn an_older_value_is_not_served_again() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    let mut set = |changes: &[(&[u8], &[u8])]| {
        let changes: Vec<_> = changes.iter().map(|(key, v)| Change { space: 1, key, value: Some(v) }).collect();
        let c = log.change(&changes, &|s, k| m.fact(s, k)).unwrap();
        m.add(&c);
        files.image()["own-00000001"].clone()
    };
    let first = set(&[(b"k", b"the first value")]);
    set(&[(b"k", b"the second"), (b"l", b"beside it")]);
    let before = set(&[(b"m", b"another")]);
    set(&[(b"k", b"the last word")]);
    let beside = m.facts[&(1, b"l".to_vec())];
    drop(log);
    for whole in [true, false] {
        let mut image = files.image();
        let own = image.get_mut("own-00000001").unwrap();
        own.truncate(before.len());
        own[..first.len()].copy_from_slice(&first);
        own[beside.offset as usize + 41] ^= u8::from(!whole);
        let files = Mem::from(image);
        for time in 0..3 {
            let ((log, now), _) = open(&files, SETTINGS, Model::default()).unwrap();
            let named: Vec<_> = now.facts.keys().map(|k| k.1[0]).collect();
            assert_eq!(named, if whole { &b"lm"[..] } else { b"m" }, "whole {whole}, open {time}");
            assert!(now.facts.iter().all(|((space, key), at)| log.fact(*at, *space, key).is_ok()));
        }
    }
}

/// An index can know the name of a fact whose record is lost, and has a place of no length for it. Something else lies
/// there. The fact reads as damaged, and can be written anew and deleted; what lies there is not touched.
#[test]
fn a_fact_known_by_its_name_alone() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    let there = Change { space: 1, key: b"there", value: Some(b"a value") };
    m.add(&log.change(&[there], &|s, k| m.fact(s, k)).unwrap());
    let there = m.facts[&(1, b"there".to_vec())];
    for (n, at) in [there, At { offset: 9999, ..there }, At { segment: 77, ..there }].into_iter().enumerate() {
        let at = At { len: 0, ..at };
        for value in [Some(&b"new"[..]), None] {
            let key = [b"lost", &[n as u8][..]].concat();
            m.facts.insert((1, key.clone()), at);
            assert!(matches!(log.fact(at, 1, &key), Err(Error::Damaged { .. })));
            let c = log.change(&[Change { space: 1, key: &key, value }], &|s, k| m.fact(s, k)).unwrap();
            m.add(&c);
            let now = m.facts.get(&(1, key.clone())).map(|at| log.fact(*at, 1, &key).unwrap());
            assert_eq!(now.as_deref(), value);
            m.facts.remove(&(1, key));
        }
    }
    assert_eq!(log.fact(there, 1, b"there").unwrap(), b"a value");
}

/// All up to the place of the index is zeros, the header too, and behind it lies a commit whose end did not arrive. The sound record in that is
/// the last thing that proves the salt: it is not cut off, or the next open calls the log lost whole.
#[test]
fn the_last_sound_record_of_a_ruin_stays() {
    for facts in [false, true] {
        let files = Mem::default();
        let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
        let put = |log: &mut Log<Mem>, m: &Model, n: u8| {
            let bytes = [&[0, 0, 0][..], &[n; 300]].concat();
            if facts {
                let c = [Change { space: 1, key: &[n], value: Some(&bytes) }];
                return log.change(&c, &|s, k| m.fact(s, k)).unwrap();
            }
            log.put(&[Put { statement: [n; 32], row: [n; 32], first_held: 1, bytes: &bytes }], &TestRule).unwrap()
        };
        m.add(&put(&mut log, &m, 1));
        log.note_the_end().unwrap();
        let (word, seen) = (files.image()["confirmed"].clone(), m.clone());
        put(&mut log, &m, 2);
        drop(log);
        let (name, at) = match facts {
            true => ("own-00000001", seen.covers.1.offset),
            false => ("log-00000001", seen.covers.0.offset),
        };
        let mut image = files.image();
        image.insert("confirmed".into(), word);
        let f = image.get_mut(name).unwrap();
        f[..at as usize].fill(0);
        f.truncate(f.len() - 56);
        let files = Mem::from(image);
        for time in 0..3 {
            let (_, damage) =
                open(&files, SETTINGS, seen.clone()).unwrap_or_else(|e| panic!("{name}, open {time}: {e}"));
            assert!(damage.iter().any(|d| d.file == name && d.kind == Harm::Header), "{name}, {time}: {damage:?}");
        }
    }
}
