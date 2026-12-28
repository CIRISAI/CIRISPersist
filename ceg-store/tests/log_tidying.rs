//! Two files for one segment, whatever is damaged: after every open there is one, every row is read or told
//! of as damaged, and an erasure leaves its text in no file.
mod log_common;
use ceg_store::{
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
    let mut lost = 0;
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
                        lost += usize::from(!open_and_erase(&image, &s.before, 1, &what).is_empty());
                    }
                }
            }
        }
    }
    println!("{lost} times damage was told");
    assert!(lost > 100);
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
