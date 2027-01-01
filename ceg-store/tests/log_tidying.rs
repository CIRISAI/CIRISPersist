//! Two files for one segment, whatever is damaged: after every open there is one, every row is read or told
//! of as damaged, and an erasure leaves its text in no file.
mod log_common;
use ceg_store::{
    files::{Durability, Files},
    log::Damage,
    sim::{Record, Rng as SimRng, SimFiles},
    types::{Id, Put},
    Error,
};
use log_common::*;
use std::collections::BTreeMap;

const OLD: &str = "log-00000001";
const NEW: &str = "log-00000001-b";
const NOTE: &str = "tidying";

fn plain(i: u8) -> Vec<u8> {
    [vec![0; 11], text(&mut Rng(i.into()), 700)].concat()
}

/// A segment tidied in steps, with every operation recorded.
struct Story {
    record: Record,
    /// Operations when the tidying began, when it was ready, and when it was done.
    begun: usize,
    ready: usize,
    done: usize,
    /// The index as it was flushed before, and as it is after.
    before: Model,
    after: Model,
}

/// Rows 0 to 13, of which 0 is erased; the first segment is tidied. `goes_on`: a row comes after that.
fn story(goes_on: bool) -> Story {
    let files = SimFiles::new();
    let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
    for i in 0..14 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &plain(i) };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    m.add(&log.erase(&[0; 32], &m.voices(&[0; 32]), &TestRule).unwrap());
    let (before, begun) = (m.clone(), files.record().len());
    let mut t = log.begin_tidy(1, m.covers.0).unwrap();
    while t.step().unwrap() {}
    let ready = files.record().len();
    m.add(&log.finish_tidy(&mut t).unwrap().unwrap());
    let done = files.record().len();
    if goes_on {
        let put = Put { statement: [14; 32], row: [14; 32], first_held: 1, bytes: &plain(14) };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    Story { record: files.record(), begun, ready, done, before, after: m }
}

fn there(files: &Image, name: &str) -> bool {
    files.get(name).is_some_and(|f| !f.is_empty())
}

/// Open this disk with this index, read every row and erase two of the first segment. `lost`: how many rows
/// may be damaged. Whether the open told of damage.
fn open_and_erase(image: &Image, index: &Model, lost: usize, what: &str) -> Vec<Damage> {
    let files = Mem::from(image.clone());
    let ((mut log, mut m), damage) =
        open(&files, SETTINGS, index.clone()).unwrap_or_else(|e| panic!("{what}: does not open: {e}"));
    let now = files.image();
    assert!(!(there(&now, OLD) && there(&now, NEW)), "{what}: two files are left");
    let mut unread = vec![];
    for i in 0..14u8 {
        let e = m.rows.values().find(|e| e.statement == [i; 32]);
        match e.map(|e| log.statement(e.at, &e.statement)) {
            Some(Ok(s)) => assert_eq!(s.bytes, (i > 0).then(|| plain(i)), "{what}: row {i}"),
            Some(Err(Error::Damaged { .. })) => unread.push(i),
            Some(Err(e)) => panic!("{what}: {e}"),
            // an index made from nothing cannot have a record without a sound head
            None => assert!(!damage.is_empty(), "{what}: row {i} is gone and nothing said"),
        }
    }
    assert!(unread.len() <= lost, "{what}: {unread:?} cannot be read");
    // the two first that are live, and whatever cannot be read
    let mut rows = vec![1, 3];
    rows.extend(unread);
    for i in rows {
        let row: Id = [i; 32];
        let places = m.voices(&row);
        if places.is_empty() {
            continue;
        }
        let c = log.erase(&row, &places, &TestRule).unwrap_or_else(|e| panic!("{what}: row {i} is not erased: {e}"));
        m.add(&c);
        let tag = &plain(i)[11..31];
        let left = files.image().into_iter().find(|(_, f)| f.windows(20).any(|w| w == tag));
        assert_eq!(left.map(|f| f.0), None, "{what}: text of row {i} is left");
    }
    drop(log);
    let ((log, m), _) = open(&files, SETTINGS, m).unwrap_or_else(|e| panic!("{what}: does not open again: {e}"));
    for i in [1, 3u8] {
        for e in m.rows.values().filter(|e| e.statement == [i; 32]) {
            assert!(!matches!(log.statement(e.at, &e.statement), Ok(s) if s.bytes.is_some()), "{what}: {i} is back");
        }
    }
    damage
}

fn image(record: &Record, after: usize, variant: u64) -> Image {
    let disk = record.disk(after, variant, &mut SimRng(after as u64 * 1000 + variant));
    disk.0.into_iter().map(|(n, f)| (n, f.to_vec())).collect()
}

/// Flip a bit if there is such a byte.
fn flip(image: &mut Image, name: &str, at: usize) -> bool {
    image.get_mut(name).and_then(|f| f.get_mut(at)).map(|b| *b ^= 4).is_some()
}

/// What can have happened to the note.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Note {
    Sound,
    FirstDamaged,
    SecondDamaged,
    BothDamaged,
    Missing,
}
const NOTES: [Note; 5] = [Note::Sound, Note::FirstDamaged, Note::SecondDamaged, Note::BothDamaged, Note::Missing];

fn spoil(image: &mut Image, note: Note) {
    match note {
        Note::Sound => {}
        Note::FirstDamaged => _ = flip(image, NOTE, 9),
        Note::SecondDamaged => _ = flip(image, NOTE, 521),
        Note::BothDamaged => _ = (flip(image, NOTE, 9), flip(image, NOTE, 521)),
        Note::Missing => _ = image.remove(NOTE),
    }
}

/// Which files there are at a moment.
fn state(image: &Image) -> &'static str {
    let header = |n: &str| image[n].get(..8) == Some(b"cegstor1");
    match (there(image, OLD), there(image, NEW)) {
        (true, false) => "the old file",
        (false, true) => "the new file",
        (true, true) if header(NEW) => "both, the new one whole",
        (true, true) => "both, the new one without a header",
        (false, false) => "none",
    }
}

/// Part G's two cases, by themselves.
#[test]
fn both_copies_of_the_note_are_damaged() {
    let s = story(false);
    // the new file is ready, and the log has not said so
    let mut whole = image(&s.record, s.ready, 0);
    assert_eq!(state(&whole), "both, the new one whole");
    spoil(&mut whole, Note::BothDamaged);
    assert!(!open_and_erase(&whole, &s.before, 0, "whole").is_empty(), "nothing is told");
    // it has text in it and no header
    let half = (s.begun..s.ready).rev().map(|n| image(&s.record, n, 0));
    let mut half = half.into_iter().find(|i| state(i) == "both, the new one without a header").unwrap();
    assert!(half[NEW].len() > 2000);
    spoil(&mut half, Note::BothDamaged);
    assert!(!open_and_erase(&half, &s.before, 0, "half").is_empty(), "nothing is told");
}

/// Every moment of a tidying, cut in five ways, with the note in every state and both copies of either
/// file's header damaged or not.
#[test]
fn every_state_of_two_files() {
    let mut seen: BTreeMap<(&str, Note), (u32, u32)> = BTreeMap::new();
    for goes_on in [false, true] {
        let s = story(goes_on);
        for after in s.begun..=s.record.len() {
            for variant in 0..5 {
                let cut = image(&s.record, after, variant);
                for note in NOTES {
                    for headers in [&[][..], &[OLD], &[NEW], &[OLD, NEW]] {
                        let mut image = cut.clone();
                        spoil(&mut image, note);
                        let mut damaged = 0;
                        for name in headers {
                            // only a header that is there: zeros say that the file is not finished
                            if there(&image, name) && image[*name].get(..8) == Some(b"cegstor1") {
                                damaged += usize::from(flip(&mut image, name, 20) & flip(&mut image, name, 532));
                            }
                        }
                        if damaged < headers.len() {
                            continue;
                        }
                        let two = state(&image).starts_with("both") || there(&image, OLD) && there(&image, NEW);
                        // before the end the index is as it was flushed; after it, it may know
                        let mut indexes = vec![("lagging", &s.before)];
                        if after == s.record.len() && variant == 0 {
                            indexes.push(("told", &s.after));
                        }
                        for (kind, index) in indexes {
                            let what =
                                format!("{goes_on} after {after}, disk {variant}, {note:?}, {headers:?}, {kind}");
                            let told = open_and_erase(&image, index, 0, &what);
                            let lost = matches!(note, Note::BothDamaged | Note::Missing);
                            assert!(!(two && lost) || !told.is_empty(), "{what}: two files, no note, and nothing told");
                            if headers.is_empty() {
                                let n = seen.entry((state(&cut), note)).or_default();
                                *n = (n.0 + 1, n.1 + u32::from(!told.is_empty()));
                            }
                        }
                        open_and_erase(
                            &image,
                            &Model::default(),
                            0,
                            &format!("{after} {variant} {note:?} from nothing"),
                        );
                    }
                }
            }
        }
    }
    for ((state, note), (n, told)) in &seen {
        println!("{state}, note {note:?}: {n} disks, damage told {told}");
    }
    assert_eq!(seen.len(), 4 * 5, "every state was met");
    assert!(seen.values().all(|(n, _)| *n >= 30), "{seen:?}");
}

/// The log's word that the segment was tidied is the last commit and is damaged, so it is cut off as if it
/// had never been confirmed. The old file is gone already and the index does not know.
#[test]
fn the_last_word_of_a_tidying_is_damaged() {
    let s = story(false);
    let whole = image(&s.record, s.done, 0);
    assert_eq!(state(&whole), "the new file");
    let last = format!("log-{:08}", s.after.covers.0.segment);
    let end = whole[&last].len();
    for at in (end - 104..end).step_by(3) {
        for note in NOTES {
            for torn in [false, true] {
                let mut image = whole.clone();
                assert!(flip(&mut image, &last, at));
                spoil(&mut image, note);
                if torn {
                    // and the beginning of a commit that was never confirmed
                    let next = image[&last][1024..1224].to_vec();
                    image.get_mut(&last).unwrap().extend(next);
                }
                open_and_erase(&image, &s.before, 0, &format!("byte {at}, {note:?}, torn {torn}"));
            }
        }
    }
}

/// One wrong bit anywhere in the note or in either file, at every step.
#[test]
fn a_wrong_bit_at_every_step() {
    let mut rng = Rng(7);
    let (mut lost, mut bits) = (0, 0);
    let s = story(true);
    for after in s.begun..=s.record.len() {
        for variant in 0..3 {
            let cut = image(&s.record, after, variant);
            for name in [NOTE, OLD, NEW] {
                let Some(len) = cut.get(name).map(Vec::len).filter(|n| *n > 0) else { continue };
                for _ in 0..if name == NOTE { 20 } else { 60 } {
                    let at = rng.below(len);
                    // the note is sound but for this bit, or lost altogether
                    for note in [Note::Sound, Note::BothDamaged] {
                        let mut image = cut.clone();
                        spoil(&mut image, note);
                        image.get_mut(name).unwrap()[at] ^= 1 << rng.below(8);
                        let what = format!("after {after}, disk {variant}, byte {at} of {name}, {note:?}");
                        let mut without = cut.clone();
                        spoil(&mut without, note);
                        bits += usize::from(without != image);
                        let told = !open_and_erase(&image, &s.before, 1, &what).is_empty();
                        lost += usize::from(told);
                    }
                }
            }
        }
    }
    println!("{bits} wrong bits, {lost} times damage was told");
    assert!(lost > 100 && bits > 10_000, "{lost} {bits}");
}

/// A damaged note is written again by the open, so that damage to its other copy finds a sound one.
#[test]
fn the_note_is_mended() {
    let s = story(true);
    let whole = image(&s.record, s.record.len(), 0);
    for note in NOTES {
        let mut image = whole.clone();
        spoil(&mut image, note);
        let files = Mem::from(image);
        open(&files, SETTINGS, s.after.clone()).unwrap();
        assert_eq!(files.image()[NOTE], whole[NOTE], "{note:?}");
    }
    // and none is made where nothing was ever tidied
    let files = Mem::default();
    (0..2).for_each(|_| _ = open(&files, SETTINGS, Model::default()).unwrap());
    assert!(!files.image().contains_key(NOTE));
}

/// The tests' disk where syncs are not kept: files that were deleted may come back whole.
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

/// The segment was tidied and more came after that: among it an erasure. Then the old file is back, whole. It
/// has the text of what was erased since, and the index knows the new places.
#[test]
fn an_old_file_comes_back() {
    let s = story(true);
    let old = image(&s.record, s.ready, 0)[OLD].clone();
    // where the log says that the tidying was finished: 104 bytes at what was its end then
    let at_done = image(&s.record, s.done, 0);
    let word = at_done.iter().rfind(|f| f.0.starts_with("log-") && f.0 != NEW).unwrap();
    let (word, at) = (word.0.clone(), word.1.len() - 104 + 5);
    // where syncs are kept this cannot be, and the log takes the right file all the same
    for (loose, hurt) in [(true, false), (false, false), (true, true), (false, true)] {
        for (kind, index) in [("told", &s.after), ("lagging", &s.before), ("none", &Model::default())] {
            for note in NOTES {
                let what = format!("loose {loose}, word damaged {hurt}, index {kind}, note {note:?}");
                let files = Mem::from(image(&s.record, s.record.len(), 0));
                let ((mut log, mut m), _) = open(&files, SETTINGS, s.after.clone()).unwrap();
                m.add(&log.erase(&[2; 32], &m.voices(&[2; 32]), &TestRule).unwrap());
                let four = m.rows.values().find(|e| e.statement == [4; 32]).unwrap().clone();
                m.add(&log.erase_voice(&four.row, four.number, four.at, &TestRule).unwrap());
                drop(log);
                let mut back = files.image();
                back.insert(OLD.into(), old.clone());
                assert!(!hurt || flip(&mut back, &word, at));
                spoil(&mut back, note);
                let files = Mem::from(back);
                let index = if kind == "told" { m.clone() } else { index.clone() };
                let ((mut log, mut m), _) = if loose {
                    let ((log, m), _) = open(&Loose(files.clone()), SETTINGS, index).unwrap();
                    drop(log);
                    open(&files, SETTINGS, m).unwrap()
                } else {
                    open(&files, SETTINGS, index).unwrap()
                };
                assert!(!there(&files.image(), OLD), "{what}: the old file is still there");
                for i in 0..15u8 {
                    let e = m.rows.values().find(|e| e.statement == [i; 32]).unwrap();
                    let bytes =
                        log.statement(e.at, &e.statement).unwrap_or_else(|e| panic!("{what}: row {i}: {e}")).bytes;
                    assert_eq!(bytes, (![0, 2, 4].contains(&i)).then(|| plain(i)), "{what}: row {i}");
                }
                m.add(&log.erase(&[1; 32], &m.voices(&[1; 32]), &TestRule).unwrap());
                for i in [1, 2, 4] {
                    let tag = &plain(i)[11..31];
                    let left = files.image().into_iter().find(|(_, f)| f.windows(20).any(|w| w == tag));
                    assert_eq!(left.map(|f| f.0), None, "{what}: text of row {i} is left");
                }
            }
        }
    }
}

/// The same for a segment that was tidied before another one was: the note is of the later one.
#[test]
fn an_older_file_comes_back() {
    older_file(false);
    older_file(true);
}

fn older_file(left_out: bool) {
    let files = Mem::default();
    let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
    for i in 0..20 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &plain(i) };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    let in_second = m.rows.values().find(|e| e.at.segment == 2).unwrap().statement;
    for row in [[0; 32], in_second] {
        m.add(&log.erase(&row, &m.voices(&row), &TestRule).unwrap());
    }
    let old = files.image()[OLD].clone();
    m.add(&log.tidy(1, m.covers.0).unwrap().unwrap());
    if left_out {
        // the segment that has the word is tidied, and the word is left out there
        let last = m.covers.0.segment;
        for i in 20..30 {
            let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &plain(i) };
            m.add(&log.put(&[put], &TestRule).unwrap());
        }
        let row = m.rows.values().find(|e| e.at.segment == last && e.row != [2; 32]).unwrap().row;
        m.add(&log.erase(&row, &m.voices(&row), &TestRule).unwrap());
        m.add(&log.tidy(last, m.covers.0).unwrap().unwrap());
    } else {
        m.add(&log.tidy(2, m.covers.0).unwrap().unwrap());
    }
    m.add(&log.erase(&[2; 32], &m.voices(&[2; 32]), &TestRule).unwrap());
    let before = content(&(log, m.clone())).unwrap();
    let mut back = files.image();
    back.insert(OLD.into(), old);
    let files = Mem::from(back);
    let (store, _) = open(&Loose(files.clone()), SETTINGS, m).unwrap();
    assert_eq!(content(&store).unwrap(), before);
    assert!(!there(&files.image(), OLD));
}

/// The old file is back and the new one is gone: what was erased since is there again, and the index knows other
/// places. The log cannot mend that, and says so.
#[test]
fn the_new_file_is_lost_and_the_old_one_back() {
    let s = story(true);
    let files = Mem::from(image(&s.record, s.record.len(), 0));
    let ((mut log, mut m), _) = open(&files, SETTINGS, s.after.clone()).unwrap();
    m.add(&log.erase(&[2; 32], &m.voices(&[2; 32]), &TestRule).unwrap());
    let four = m.rows.values().find(|e| e.statement == [4; 32]).unwrap().clone();
    m.add(&log.erase_voice(&four.row, four.number, four.at, &TestRule).unwrap());
    drop(log);
    let mut back = files.image();
    back.insert(OLD.into(), image(&s.record, s.ready, 0)[OLD].clone());
    back.remove(NEW);
    let files = Loose(Mem::from(back));
    let ((log, m), damage) = open(&files, SETTINGS, m).unwrap();
    assert!(!damage.is_empty(), "nothing is told");
    for i in 0..15u8 {
        let e = m.rows.values().find(|e| e.statement == [i; 32]).unwrap();
        assert_eq!(
            log.statement(e.at, &e.statement).unwrap().bytes,
            (![0, 2, 4].contains(&i)).then(|| plain(i)),
            "row {i}"
        );
    }
}

/// The new file is ready, something behind it cannot be read, and the last commit is an erasure that had not come
/// to its overwriting. Whichever file is taken, the erasure is carried out in it.
#[test]
fn an_erasure_cut_short_while_two_files_are_there() {
    let files = SimFiles::new();
    let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
    for i in 0..14 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &plain(i) };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    m.add(&log.erase(&[0; 32], &m.voices(&[0; 32]), &TestRule).unwrap());
    let before = m.clone();
    let mut t = log.begin_tidy(1, m.covers.0).unwrap();
    while t.step().unwrap() {}
    for i in 14..17 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &plain(i) };
        m.add(&log.put(&[put], &TestRule).unwrap());
    }
    let hurt = m.rows[&16].at;
    let from = files.record().len();
    let c = log.erase(&[1; 32], &m.voices(&[1; 32]), &TestRule).unwrap();
    drop((t, log));
    let record = files.record();
    let (mut two, mut others) = (0, Others::than(image(&record, record.len(), 1)));
    for after in from..=record.len() {
        for variant in 0..8 {
            for damaged in [false, true] {
                for (kind, index) in [("told", &m), ("lagging", &before), ("none", &Model::default())] {
                    let what = format!("after {after}, disk {variant}, damaged {damaged}, index {kind}");
                    let mut image = image(&record, after, variant);
                    others.see(&image);
                    two += usize::from(there(&image, OLD) && there(&image, NEW));
                    if damaged {
                        assert!(flip(&mut image, &format!("log-{:08}", hurt.segment), hurt.offset as usize + 5));
                    }
                    let files = Mem::from(image);
                    let ((log, now), _) = open(&files, SETTINGS, index.clone()).unwrap();
                    let e = now.rows.values().find(|e| e.statement == [1; 32]).unwrap();
                    let bytes = log.statement(e.at, &e.statement).unwrap_or_else(|e| panic!("{what}: {e}")).bytes;
                    assert_eq!(bytes.is_none(), now.erased.contains(&e.number), "{what}: log and index differ");
                    assert!(after < from + 2 || bytes.is_none(), "{what}: the erasure was confirmed");
                    let tag = &plain(1)[11..31];
                    let left = files.image().values().any(|f| f.windows(20).any(|w| w == tag));
                    assert_eq!(left, bytes.is_some(), "{what}: its text is left");
                    if bytes.is_none() {
                        // and its place in the lists is kept
                        assert_eq!(made_again(&log).unwrap().rows[&e.number].reading, e.reading, "{what}");
                    }
                }
            }
        }
    }
    assert!(two > 100 && others.n > 50 && !c.erased.is_empty(), "{two} {}", others.n);
}

/// A tidying writes the records of erasures again, without what they erased. So a walk from the beginning tells of each erasure once, by its
/// record, and finds no erased voice that no record speaks of: such a one would be told once more at the end, and held in memory until then.
#[test]
fn a_tidying_leaves_no_erased_voice_without_its_record() {
    let files = Mem::default();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    let (mut rows, mut voices) = (0, vec![]);
    for i in 0..60 {
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &plain(i) };
        m.add(&log.put(&[put], &TestRule).unwrap());
        let old = i.saturating_sub(4);
        match i % 5 {
            _ if i < 5 => {}
            0 => {
                m.add(&log.erase(&[old; 32], &m.voices(&[old; 32]), &TestRule).unwrap());
                rows += 1;
            }
            1 => {
                let e = m.rows.values().find(|e| e.row == [old; 32]).unwrap().clone();
                m.add(&log.erase_voice(&e.row, e.number, e.at, &TestRule).unwrap());
                voices.push(e.number);
            }
            _ => {}
        }
    }
    let tell = |log: &ceg_store::log::Log<Mem>| {
        let (mut said, mut gone) = (vec![], vec![]);
        let damage = log.walk(Default::default(), &TestRule, &mut |c| {
            said.extend(c.erased_voices);
            gone.extend(c.erased);
            Ok(())
        });
        assert_eq!(damage.unwrap(), []);
        (said, gone.len())
    };
    assert_eq!(tell(&log), (voices.clone(), rows));
    // how many records of erasures are in the files from the tidying
    let mut moved = 0;
    for segment in 1..m.covers.0.segment {
        let Some(c) = log.tidy(segment, m.covers.0).unwrap() else { continue };
        m.add(&c);
        let f = &files.image()[&format!("log-{segment:08}-b")];
        // magic and kind, and the place of a record
        moved += (1024..f.len()).step_by(8).filter(|at| f[*at] == 0xCE && [4, 5].contains(&f[at + 1])).count();
    }
    assert!(moved >= 10 && rows > 8 && voices.len() > 8, "{moved} {rows} {voices:?}");
    assert_eq!(tell(&log), (voices, rows));
    same(&made_again(&log).unwrap(), &m);
}

/// A tidying finds no room, and before the log gives it up something is erased of which the new file has nothing or half. Nobody takes that
/// file any more, so the erasure asks no room for it, and the log goes on.
#[test]
fn an_erasure_behind_a_tidying_without_room() {
    let (mut without, mut with) = (0, 0);
    for free in (1100..9000).step_by(110) {
        let files = SimFiles::new();
        let ((mut log, mut m), _) = open(&files, SETTINGS, Model::default()).unwrap();
        for i in 0..14 {
            let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &plain(i) };
            m.add(&log.put(&[put], &TestRule).unwrap());
        }
        m.add(&log.erase(&[0; 32], &m.voices(&[0; 32]), &TestRule).unwrap());
        let mut t = log.begin_tidy(1, m.covers.0).unwrap();
        files.set_free(Some(free));
        let done = loop {
            match t.step() {
                Ok(true) => {}
                done => break done,
            }
        };
        if done.is_ok() {
            with += 1;
            continue;
        }
        without += 1;
        assert!(matches!(done, Err(Error::Full)), "{free}: {done:?}");
        // of the whole segment, the last ones first: they did not arrive
        for i in (1..14u8).rev().filter(|i| m.voices(&[*i; 32])[0].segment == 1).collect::<Vec<_>>() {
            let row = [i; 32];
            let c = log.erase(&row, &m.voices(&row), &TestRule);
            m.add(&c.unwrap_or_else(|e| panic!("{free} free: row {i} is not erased: {e}")));
            let tag = &plain(i)[11..31];
            let left = files.disk().0.into_iter().find(|(_, f)| f.windows(20).any(|w| w == tag));
            assert_eq!(left.map(|f| f.0), None, "{free} free: text of row {i} is left");
        }
        log.give_up_tidy(t).unwrap();
        files.set_free(None);
        let put = Put { statement: [14; 32], row: [14; 32], first_held: 1, bytes: &plain(14) };
        m.add(&log.put(&[put], &TestRule).unwrap());
        let mut t = log.begin_tidy(1, m.covers.0).unwrap();
        while t.step().unwrap() {}
        m.add(&log.finish_tidy(&mut t).unwrap().unwrap());
        drop(log);
        let ((log, m), damage) = open(&files, SETTINGS, m).unwrap();
        assert!(damage.is_empty(), "{free} free: {damage:?}");
        for e in m.rows.values() {
            let s = log.statement(e.at, &e.statement).unwrap();
            assert_eq!(s.bytes.is_some(), e.at.segment > 1, "{free} free: {:?}", e.statement[0]);
        }
    }
    assert!(without > 20 && with > 5, "{without} without room, {with} with");
}
