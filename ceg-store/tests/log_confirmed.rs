//! How far a log was confirmed is noted beside it. So what is damaged at its end is told of and not cut off as if it had
//! never been confirmed, also without an index; and what a power cut left of a commit is cut off without a word.
mod log_common;
use ceg_store::{
    files::{Durability, Files},
    log::{Change, Damage, Harm, Settings, Which},
    sim::{Disk, Fault, Record, Rng as SimRng, SimFiles},
    types::Put,
    Error,
};
use log_common::*;

const WORD: Settings = Settings { begin_lost_anew: true, ..SETTINGS };

fn text(i: u8) -> Vec<u8> {
    [&[0; 11][..], format!("the text of row {i:03}").as_bytes(), &[i; 200]].concat()
}

fn put((log, m): &mut Store<Mem>, i: u8) {
    let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &text(i) };
    m.add(&log.put(&[put], &TestRule).unwrap());
}

fn change((log, m): &mut Store<Mem>, key: u8, value: Option<&[u8]>) {
    let c = log.change(&[Change { space: 1, key: &[key], value }], &|s, k| m.fact(s, k)).unwrap();
    m.add(&c);
}

/// Statements, one of them erased; and facts: written once, written anew, deleted.
fn made() -> (Mem, Content) {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    for i in 1..6 {
        put(&mut s, i);
        change(&mut s, i, Some(&[i; 90]));
    }
    s.1.add(&s.0.erase(&[2; 32], &s.1.voices(&[2; 32]), &TestRule).unwrap());
    change(&mut s, 1, Some(b"anew"));
    change(&mut s, 2, None);
    change(&mut s, 3, Some(b"anew"));
    put(&mut s, 6);
    change(&mut s, 6, Some(b"the last one"));
    let all = content(&s).unwrap();
    (files, all)
}

/// Everything that was there is read as it was, or it is named, or something is told that does not name all.
fn nothing_is_lost_in_silence(all: &Content, s: &Store<Mem>, damage: &[Damage], what: &str) {
    let hides = |log| damage.iter().any(|d| d.may_hide() == Some(log));
    for ((space, key), value) in &all.facts {
        let is = s.1.facts.get(&(*space, key.clone())).map(|at| s.0.fact(*at, *space, key));
        if !matches!(&is, Some(Ok(v)) if v == value) {
            let named = damage.iter().any(|d| d.fact.as_ref() == Some(&(*space, key.clone())));
            assert!(
                named || hides(Which::Facts),
                "{what}: nobody says that {key:?} is lost, it is {is:?}; {damage:#?}"
            );
            assert!(!matches!(is, Some(Ok(_))), "{what}: another value of {key:?}");
        }
    }
    for e in all.rows.values() {
        let is = s.1.rows.values().find(|now| now.statement == e.0).map(|now| s.0.statement(now.at, &e.0));
        if !matches!(&is, Some(Ok(t)) if t.bytes == e.4) {
            let named = damage.iter().any(|d| d.statement == Some(e.0));
            assert!(named || hides(Which::Statements), "{what}: nobody says that {} is lost; {damage:#?}", e.0[0]);
        }
    }
}

/// One file is damaged in one stretch, from any place to any other, and there is no index. The first open says it and so does
/// the next.
#[test]
fn every_stretch_of_the_last_segment() {
    let (files, all) = made();
    let whole = files.image();
    let (mut cut_off, mut hurt, mut told) = (0, 0, 0);
    for name in ["own-00000001", "log-00000001"] {
        let size = whole[name].len();
        let steps: Vec<_> = (0..size).step_by(48).chain([size]).collect();
        for (i, from) in steps.iter().enumerate() {
            for to in &steps[i + 1..] {
                for how in ["zeros", "bytes", "gone"] {
                    let mut image = whole.clone();
                    let f = image.get_mut(name).unwrap();
                    match how {
                        "gone" if *to < size => continue,
                        "gone" => f.truncate(*from),
                        "zeros" => f[*from..*to].fill(0),
                        _ => f[*from..*to].iter_mut().enumerate().for_each(|(i, b)| *b ^= (i * 31 + 7) as u8 | 1),
                    }
                    hurt += usize::from(image != whole);
                    let files = Mem::from(image);
                    for open_no in 1..3 {
                        let what = format!("{name} {from}..{to} {how}, open {open_no}");
                        let (s, damage) =
                            open(&files, WORD, Model::default()).unwrap_or_else(|e| panic!("{what}: {e}"));
                        nothing_is_lost_in_silence(&all, &s, &damage, &what);
                        cut_off += usize::from(damage.is_empty());
                        told += usize::from(!damage.is_empty());
                        // a log begun anew is told of once: there the store writes it down
                        if damage.iter().any(|d| d.kind == Harm::BegunAnew) {
                            break;
                        }
                    }
                }
            }
        }
    }
    println!("nothing was lost, and nothing told: {cut_off}");
    assert!(cut_off > 1000 && hurt > 5000 && told > 5000, "{cut_off} {hurt} {told}");
}

/// An ordinary power cut leaves a part of a commit behind that word, and with no index that is cut off without a word. If
/// the word itself is gone too, nobody knows: then it stays and is told of. A bit in one of its places says a little less.
#[test]
fn the_word_and_a_half_commit() {
    let (files, all) = made();
    let whole = files.image();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    change(&mut s, 9, Some(&[9; 900]));
    drop(s);
    let name = "own-00000001";
    let (before, after) = (whole[name].len(), files.image()[name].len());
    assert!(after > before + 900);
    let mut half = whole.clone();
    half.insert(name.into(), files.image()[name][..after - 100].to_vec());

    let (s, damage) = open(&Mem::from(half.clone()), SETTINGS, Model::default()).unwrap();
    assert!(damage.is_empty() && content(&s).unwrap() == all, "{damage:?}");
    for at in (0..6).map(|i| i * 512) {
        let mut image = half.clone();
        image.get_mut("confirmed").unwrap()[at + 9] ^= 1;
        let (s, damage) = open(&Mem::from(image), SETTINGS, Model::default()).unwrap();
        assert!(damage.is_empty() && content(&s).unwrap() == all, "{at}: {damage:?}");
    }
    half.remove("confirmed");
    let files = Mem::from(half);
    for _ in 0..2 {
        let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
        assert!(damage.iter().any(|d| d.may_hide().is_some() || d.fact.is_some()), "{damage:?}");
        assert!(all.facts.keys().all(|k| s.1.facts.contains_key(k)));
        assert!(files.image()[name].len() >= after - 100, "it was cut off");
    }
}

/// That word alone says that there was a log, and so does it for one of the two. It counts for the log it was
/// written for, and for no other.
#[test]
fn the_word_of_a_log_that_is_lost() {
    let whole = made().0.image();
    let only = |keep: &dyn Fn(&str) -> bool| -> Image {
        whole.iter().filter(|f| keep(f.0)).map(|(n, f)| (n.clone(), f.clone())).collect()
    };
    let e = open(&Mem::from(only(&|n| n == "confirmed")), SETTINGS, Model::default()).map(drop);
    assert!(matches!(e, Err(Error::Lost { log: Which::Statements })), "{e:?}");
    // of the facts, beside a log of statements that has only its header
    let mut image = only(&|n| ["confirmed", "log-00000001"].contains(&n));
    image.get_mut("log-00000001").unwrap().truncate(1024);
    image.get_mut("confirmed").unwrap()[..1536].fill(0);
    let e = open(&Mem::from(image), SETTINGS, Model::default()).map(drop);
    assert!(matches!(e, Err(Error::Lost { log: Which::Facts })), "{e:?}");

    let files = Mem::from(only(&|n| !n.starts_with("own-") && n != "newest-own"));
    let word = Settings { salt: Some(0x77), ..WORD };
    let mut s = open(&files, word, Model::default()).unwrap().0;
    change(&mut s, 1, Some(b"new"));
    drop(s);
    // one of the old words is still there
    let mut image = files.image();
    let place = [1536, 2048, 2560].into_iter().max_by_key(|at| whole["confirmed"][at + 16..at + 20].to_vec());
    let old = &whole["confirmed"][place.unwrap()..][..32];
    assert!(old[..8] == *b"cegsures" && old[17] > 4, "{old:?}");
    image.get_mut("confirmed").unwrap()[2560..2592].copy_from_slice(old);
    for image in [files.image(), image] {
        let (s, damage) = open(&Mem::from(image), word, Model::default()).unwrap();
        assert!(damage.iter().all(|d| d.kind == Harm::BegunAnew) && s.1.facts.len() == 1, "{damage:?}");
    }
}

/// The words did not arrive before the power went, and the last three commits are damaged. What can still be read of them
/// says that there were several: the end of the last one, or a fact that took the place of one among them. Of one
/// commit alone nothing says so: it looks like one that was not finished.
#[test]
fn the_word_is_older_than_the_damage() {
    let (files, _) = made();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    let old = files.image()["confirmed"].clone();
    // where each of three commits begins and where its end record is; the second replaces the value of the first
    let places = [20, 20, 21].map(|key| {
        let from = s.1.covers.1.offset as usize;
        change(&mut s, key, Some(&[key; 60]));
        (from, s.1.covers.1.offset as usize - 56)
    });
    let (whole, name) = (files.image(), format!("own-{:08}", s.1.covers.1.segment));
    drop(s);
    let told = |hurt: &[usize]| {
        let mut image = whole.clone();
        image.insert("confirmed".into(), old.clone());
        hurt.iter().for_each(|at| image.get_mut(&name).unwrap()[at + 9] ^= 1);
        let files = Mem::from(image);
        let [a, b] = [1, 2].map(|_| open(&files, SETTINGS, Model::default()).unwrap().1);
        assert_eq!(a.is_empty(), b.is_empty(), "{a:?}, then {b:?}");
        a.iter().any(|d| d.may_hide() == Some(Which::Facts))
    };
    let [(a, a_end), (b, b_end), (c, c_end)] = places;
    assert!(a < a_end && a_end < b && b < b_end && b_end < c && c < c_end, "{places:?}");
    assert!(told(&[a, b, c, a_end, b_end]), "the last end can be read");
    assert!(told(&[a, a_end, b_end, c, c_end]), "the second fact names the place of the first");
    assert!(!told(&[c]) && !told(&[c_end]), "one commit is as if it was not finished");
}

/// After a close, and after an open, two of the three places of a log may be hurt: the one that is left says it all. With all
/// three hurt nobody knows, and that is told too.
#[test]
fn the_word_is_hurt_in_two_places() {
    for close in [true, false] {
        let (files, all) = made();
        let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
        let mut from = s.1.covers;
        for i in 10..16 {
            if i == 15 {
                from = s.1.covers;
            }
            put(&mut s, i);
            change(&mut s, i, Some(&[i; 90]));
        }
        assert!(content(&s).unwrap().facts.len() > all.facts.len());
        if close {
            s.0.note_the_end().unwrap();
        } else {
            s = open(&files, SETTINGS, Model::default()).unwrap().0;
        }
        let all = content(&s).unwrap();
        // the last commit of each
        let ends = [(0, from.0, s.1.covers.0, "log"), (1536, from.1, s.1.covers.1, "own")];
        drop(s);
        for (places, from, end, log) in ends {
            assert_eq!(from.segment, end.segment);
            let name = format!("{log}-{:08}", end.segment);
            for left in 0..4 {
                let mut image = files.image();
                let words = image.get_mut("confirmed").unwrap();
                (0..3).filter(|i| *i != left).for_each(|i| words[places + i * 512 + 14] ^= 4);
                let f = image.get_mut(&name).unwrap();
                f[from.offset as usize..].iter_mut().for_each(|b| *b ^= 0x5a);
                let files = Mem::from(image);
                for time in 0..2 {
                    let what = format!("close {close}, {name}, place {left} is left, open {time}");
                    let (s, damage) = open(&files, WORD, Model::default()).unwrap();
                    assert!(!damage.is_empty(), "{what}");
                    nothing_is_lost_in_silence(&all, &s, &damage, &what);
                }
            }
        }
    }
}

/// A word that cannot be written stops nothing, and it is counted until one is.
#[test]
fn a_word_that_is_not_written() {
    let files = SimFiles::new();
    let (mut log, mut m) = open(&files, SETTINGS, Model::default()).unwrap().0;
    let missed = [0, 1, 2].map(|i| {
        if i == 1 {
            // the write and the sync of the commit, and then this
            files.fail_at(files.operations() + 2, Fault::ShortWrite);
        }
        let c = Change { space: 1, key: &[i], value: Some(b"value") };
        m.add(&log.change(&[c], &|space, k| m.fact(space, k)).unwrap());
        log.words_missed()
    });
    assert_eq!(missed, [0, 1, 0]);
}

/// All three places of a log are hurt, and its file ends just behind a commit. It may have ended later, so that the words are
/// lost is told, of that log; not if the index has all of the file, for then nobody doubts.
#[test]
fn no_word_is_left_and_nothing_is_damaged() {
    let (files, _) = made();
    let s = open(&files, SETTINGS, Model::default()).unwrap().0;
    let index = s.1.clone();
    drop(s);
    for (from, which) in [(0, Which::Statements), (1536, Which::Facts)] {
        let mut image = files.image();
        (0..3).for_each(|i| image.get_mut("confirmed").unwrap()[from + i * 512 + 14] ^= 4);
        let (_, damage) = open(&Mem::from(image.clone()), SETTINGS, index.clone()).unwrap();
        assert!(damage.is_empty(), "{damage:?}");
        let files = Mem::from(image);
        let (_, damage) = open(&files, SETTINGS, Model::default()).unwrap();
        assert_eq!(damage.iter().map(|d| (&*d.file, d.may_hide())).collect::<Vec<_>>(), [("confirmed", Some(which))]);
        // they are written again: the store has said it by now
        assert!(open(&files, SETTINGS, Model::default()).unwrap().1.is_empty());
    }
}

/// At the end of an open and after `note_the_end` a power cut takes nothing from the word; between them it may.
#[test]
fn the_word_is_safe_after_a_close_and_an_open() {
    let files = SimFiles::new();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    let is_safe = || {
        let (record, now) = (files.record(), files.disk().0["confirmed"].clone());
        (0..12).all(|v| record.disk(record.len(), v, &mut SimRng(v)).0.get("confirmed") == Some(&now))
    };
    assert!(is_safe());
    for close in [true, false] {
        for key in [1, 2] {
            let c = Change { space: 1, key: &[key], value: Some(b"value") };
            s.1.add(&s.0.change(&[c], &|space, k| s.1.fact(space, k)).unwrap());
        }
        assert!(!is_safe(), "a commit does not wait for it");
        if close {
            s.0.note_the_end().unwrap();
        } else {
            s = open(&files, SETTINGS, Model::default()).unwrap().0;
        }
        assert!(is_safe(), "{close}");
    }
}

/// Where syncs are not kept a word can arrive of a segment that did not, and the note of the newest one neither. That
/// segment is lost: it is told of, at each open, and the log goes on behind it.
#[test]
fn the_word_names_a_segment_that_is_not_there() {
    let (files, all) = made();
    let mut image = files.image();
    let words = image.get_mut("confirmed").unwrap();
    let (from, _) = words.split_at_mut(2592);
    let mut word = from[1536..1568].to_vec();
    word[12] = 30;
    let crc = crc32fast::hash(&word[..28]).to_le_bytes();
    word[28..].copy_from_slice(&crc);
    words[2560..2592].copy_from_slice(&word);
    let files = Mem::from(image);
    for _ in 0..2 {
        let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
        assert!(content(&s).unwrap() == all && s.1.covers.1.segment == 31, "{:?}", s.1.covers);
        assert!(damage.iter().any(|d| d.kind == Harm::Segment && d.file == "own-00000030"), "{damage:?}");
    }
}

/// An erasure that is not the last commit was finished. If what is behind it is damaged, two opens agree on that.
#[test]
fn an_erasure_before_the_damage() {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    (1..4).for_each(|i| put(&mut s, i));
    let text_2 = s.1.rows[&2].at.offset as usize;
    let before = files.image()["log-00000001"].clone();
    s.1.add(&s.0.erase(&[2; 32], &s.1.voices(&[2; 32]), &TestRule).unwrap());
    let from = s.1.covers.0.offset as usize;
    put(&mut s, 5);
    drop(s);
    // where syncs are not kept: the text is there again, and one head is hurt so that it cannot be read
    let mut image = files.image();
    let f = image.get_mut("log-00000001").unwrap();
    f[text_2..text_2 + 400].copy_from_slice(&before[text_2..text_2 + 400]);
    f[text_2 + 130] ^= 1;
    f[..1024].fill(0);
    f[from..].iter_mut().for_each(|b| *b ^= 0x55);
    let files = Mem::from(image);
    let [a, b, c] = [0; 3].map(|_| {
        let ((_, m), damage) = open(&files, SETTINGS, Model::default()).unwrap();
        (m.rows.len(), m.erased, damage)
    });
    assert_eq!(a, b);
    assert_eq!(b, c);
}

/// The words of the facts that no power cut at this moment can touch: those that are the same on every disk. The simulator
/// tears no sector in itself, a real disk may: so what still waits for a sync counts as torn.
fn untouched(record: &Record, after: usize) -> Vec<(u32, u32)> {
    let disks: Vec<_> = (0..24).map(|v| record.disk(after, v, &mut SimRng(after as u64 * 31 + v))).collect();
    let word = |disk: &Disk, i: usize| disk.0["confirmed"].get(1536 + i * 512..).map(|w| w[..32.min(w.len())].to_vec());
    let same = (0..3).filter_map(|i| {
        let w = word(&disks[0], i)?;
        disks.iter().all(|d| word(d, i).as_ref() == Some(&w)).then_some(w)
    });
    same.filter(|w| w.len() == 32 && w[..8] == *b"cegsures" && crc32fast::hash(&w[..28]).to_le_bytes() == w[28..])
        .map(|w| [12, 16].map(|at| u32::from_le_bytes(w[at..at + 4].try_into().unwrap())).into())
        .collect()
}

/// Whenever the power goes, and whatever waits for a sync is torn, two words are left and say what was confirmed 32 commits
/// before or later; one while the next two are synced.
#[test]
fn the_word_is_never_far_behind() {
    let files = SimFiles::new();
    let one_file = Settings { facts: 1 << 20, ..SETTINGS };
    let (mut log, mut m) = open(&files, one_file, Model::default()).unwrap().0;
    // when each commit was confirmed, and where it ends
    let mut commits = vec![(files.operations() as usize, m.covers.1.offset)];
    for i in 0..150u32 {
        let c = [Change { space: 1, key: &i.to_le_bytes(), value: Some(b"value") }];
        m.add(&log.change(&c, &|space, k| m.fact(space, k)).unwrap());
        commits.push((files.operations() as usize, m.covers.1.offset));
    }
    let record = files.record();
    let (mut most, mut one) = (0, 0);
    for after in commits[0].0..=record.len() {
        let begun = commits.iter().rposition(|c| c.0 <= after).unwrap();
        let words = untouched(&record, after);
        let at: Vec<_> =
            words.iter().map(|w| commits.iter().position(|c| c.1 == w.1).expect("a word of no commit")).collect();
        assert!(at.iter().all(|is| *is <= begun + 1 && is + 32 >= begun), "after {after}: {at:?} at {begun}");
        assert!(at.len() >= 2 || at.len() == 1 && begun % 32 == 31, "after {after}: {at:?} at {begun}");
        most = most.max(begun.saturating_sub(*at.iter().max().unwrap()));
        one += usize::from(at.len() == 1);
    }
    println!("behind by {most} commits at most, {one} times one word");
    assert!((24..=32).contains(&most) && one > 0, "{most}");
}

/// Only one of the three places is sound. An open writes the others first: whenever the power goes, one is sound.
#[test]
fn the_only_sound_word_is_not_risked() {
    let files = made().0;
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    s.0.note_the_end().unwrap();
    let words = files.image()["confirmed"].clone();
    // its own word did not arrive
    change(&mut s, 8, Some(b"later"));
    drop(s);
    for left in 0..3 {
        let mut image = files.image();
        let confirmed = image.get_mut("confirmed").unwrap();
        confirmed.copy_from_slice(&words);
        let words = confirmed;
        (0..3).filter(|i| *i != left).for_each(|i| words[1536 + i * 512 + 14] ^= 4);
        let disk = Disk(image.into_iter().map(|(n, f)| (n, std::sync::Arc::new(f))).collect());
        let files = SimFiles::from_disk(disk, true);
        drop(open(&files, SETTINGS, Model::default()).unwrap());
        let record = files.record();
        for after in 0..=record.len() {
            assert!(!untouched(&record, after).is_empty(), "place {left} is left, after {after}");
        }
    }
}

/// The last segment has lost its header, and the end of its only commit is damaged: an erasure that was not carried out. The
/// first open finishes it, and not only the second.
#[test]
fn an_erasure_in_a_segment_without_a_header() {
    let files = Mem::default();
    let small = Settings { statements: 1400, ..SETTINGS };
    let mut s = open(&files, small, Model::default()).unwrap().0;
    (1..4).for_each(|i| put(&mut s, i));
    let (before, index) = (files.image(), s.1.clone());
    s.1.add(&s.0.erase(&[2; 32], &s.1.voices(&[2; 32]), &TestRule).unwrap());
    let at = s.1.covers.0;
    drop(s);
    let last = format!("log-{:08}", at.segment);
    assert!(!before.contains_key(&last), "the erasure is not alone in its segment");
    let mut image = files.image();
    for (name, f) in before.iter().filter(|f| f.0.starts_with("log-0")) {
        image.insert(name.clone(), f.clone());
    }
    image.insert("confirmed".into(), before["confirmed"].clone());
    let f = image.get_mut(&last).unwrap();
    f[..1024].fill(0);
    let end = f.len();
    f[end - 10] ^= 1;
    for index in [index, Model::default()] {
        let files = Mem::from(image.clone());
        for time in 0..2 {
            let (s, _) = open(&files, small, if time == 0 { index.clone() } else { Model::default() }).unwrap();
            assert!(s.1.erased.contains(&2), "open {time}");
            let there = files.image().values().any(|f| f.windows(19).any(|w| w == b"the text of row 002"));
            assert!(!there, "open {time}: the text is there");
        }
    }
}

/// The words could not be written everywhere: there was no room for some, or the last sync failed. The next time they are.
#[test]
fn a_word_that_is_written_the_second_time() {
    let mut met = [0; 2];
    for (n, fault) in [Fault::Full, Fault::Sync].into_iter().enumerate() {
        for at in 0..30 {
            let mut image = made().0.image();
            image.remove("confirmed");
            let files = SimFiles::from_disk(Disk(image.into_iter().map(|(n, f)| (n, f.into())).collect()), true);
            files.fail_at(files.operations() + at, fault);
            let first = open(&files, SETTINGS, Model::default()).and_then(|mut s| {
                let full = s.0 .0.words_missed() > 0;
                s.0 .0.note_the_end().map(|()| (s.0 .0, full))
            });
            files.heal();
            let mut log = match first {
                Ok((log, full)) => {
                    met[n] += usize::from(full);
                    log
                }
                Err(_) => {
                    met[n] += 1;
                    open(&files, SETTINGS, Model::default()).unwrap().0 .0
                }
            };
            log.note_the_end().unwrap();
            drop(log);
            all_say_it(&files, &format!("{fault:?} at {at}"));
        }
        // and in a log that goes on after the error
        for at in 0..8 {
            let files = SimFiles::new();
            let (mut log, m) = open(&files, SETTINGS, Model::default()).unwrap().0;
            log.change(&[Change { space: 1, key: b"k", value: Some(b"value") }], &|s, k| m.fact(s, k)).unwrap();
            files.fail_at(files.operations() + at, fault);
            _ = log.note_the_end();
            files.heal();
            log.note_the_end().unwrap();
            drop(log);
            all_say_it(&files, &format!("{fault:?} at {at} of the note"));
        }
    }
    assert!(met.iter().all(|n| *n > 0), "{met:?}");
}

/// Of each log three words are on the disk whatever a power cut takes, and they are the same.
fn all_say_it(files: &SimFiles, what: &str) {
    let record = files.record();
    for v in 0..12 {
        let disk = record.disk(record.len(), v, &mut SimRng(v));
        let words: Vec<_> = disk.0["confirmed"].chunks(512).map(|w| w[..32.min(w.len())].to_vec()).collect();
        assert_eq!(words.len(), 6, "{what}, disk {v}");
        for of in words.chunks(3) {
            assert!(of[0].starts_with(b"cegsures") && of[0] == of[1] && of[1] == of[2], "{what}, disk {v}: {of:?}");
        }
    }
}

/// The statements' word alone says that there was a log, also if nothing says so of the facts.
#[test]
fn the_word_of_the_statements_alone() {
    let mut words = made().0.image()["confirmed"].clone();
    words[1536..].fill(0);
    let files = Mem::from(Image::from([("confirmed".to_owned(), words)]));
    let e = open(&files, SETTINGS, Model::default()).map(drop);
    assert!(matches!(e, Err(Error::Lost { log: Which::Statements })), "{e:?}");
}

/// The words are those of another store that has just begun. They say nothing of this one, so what is damaged at its end is
/// told of and not cut off.
#[test]
fn the_words_of_another_store() {
    let other = Mem::default();
    drop(open(&other, Settings { salt: Some(0x77), ..SETTINGS }, Model::default()).unwrap());
    let (files, all) = made();
    for name in ["log-00000001", "own-00000001"] {
        let mut image = files.image();
        image.insert("confirmed".into(), other.image()["confirmed"].clone());
        let f = image.get_mut(name).unwrap();
        let end = f.len();
        f[end - 150..].iter_mut().for_each(|b| *b ^= 0x5a);
        let files = Mem::from(image);
        for time in 0..2 {
            let what = format!("{name}, open {time}");
            let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
            assert!(damage.iter().any(|d| d.file == name), "{what}: {damage:?}");
            nothing_is_lost_in_silence(&all, &s, &damage, &what);
        }
    }
}

/// The word of the last commit did not arrive, and the mark of a record in it is damaged. A mark is written only after its commit
/// was confirmed, so that is no torn commit: it stays, with all else that is in it.
#[test]
fn a_damaged_mark_behind_the_word() {
    let (files, _) = made();
    let before = files.image()["confirmed"].clone();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    let two = [21u8, 22].map(|k| [k]);
    let c: Vec<_> = two.iter().map(|k| Change { space: 1, key: k, value: Some(b"value") }).collect();
    s.1.add(&s.0.change(&c, &|space, k| s.1.fact(space, k)).unwrap());
    let at = s.1.facts[&(1, vec![21])];
    drop(s);
    let mut image = files.image();
    image.insert("confirmed".into(), before);
    image.get_mut(&format!("own-{:08}", at.segment)).unwrap()[at.offset as usize + 24] = 1;
    let files = Mem::from(image);
    for time in 0..2 {
        let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap();
        assert_eq!(damage.iter().filter_map(|d| d.fact.clone()).collect::<Vec<_>>(), [(1, vec![21])], "open {time}");
        assert_eq!(s.0.fact(s.1.facts[&(1, vec![22])], 1, &[22]).unwrap(), b"value", "open {time}");
    }
}

/// The header of every segment is lost, of both logs. The number that each checksum needs is in the words of how far they are
/// confirmed too: so the logs are read, all that is there is shown, and the next opens say the same. Without these words both are lost.
#[test]
fn the_words_say_the_salt_when_no_header_does() {
    let mut opened = 0;
    for seed in 0..12 {
        let mut w = Work::new(Mem::default(), SETTINGS, seed);
        while w.marks.len() < 50 {
            w.step().unwrap();
        }
        let whole = content(w.store.as_ref().unwrap()).unwrap();
        let mut image = w.files.image();
        for (_, f) in image.iter_mut().filter(|f| f.0.starts_with("log-0") || f.0.starts_with("own-0")) {
            let n = f.len().min(1024);
            f[..n].fill(0);
        }
        let headers: Vec<_> = image
            .iter()
            .filter(|f| f.1.len() > 1024 && (f.0.starts_with("log-0") || f.0.starts_with("own-0")))
            .map(|f| f.0.clone())
            .collect();
        let mut without = image.clone();
        without.remove("confirmed");
        for index in [w.store.as_ref().unwrap().1.clone(), Model::default()] {
            let e = open(&Mem::from(without.clone()), SETTINGS, index.clone()).map(drop);
            assert!(matches!(e, Err(Error::Lost { .. })), "{e:?}");
            let files = Mem::from(image.clone());
            for n in 0..3 {
                let (store, damage) = open(&files, SETTINGS, index.clone()).unwrap_or_else(|e| panic!("open {n}: {e}"));
                // The host hears of it at every open: of each one where the log is read from its beginning, and else of the last of each
                // log, for what lies behind an index is not read.
                let told: Vec<_> = damage.iter().filter(|d| d.kind == Harm::Header).map(|d| d.file.clone()).collect();
                let from_nothing = index.covers == Model::default().covers;
                let last = |log: &str| headers.iter().rfind(|h| h.starts_with(log)).cloned();
                let must: Vec<_> =
                    if from_nothing { headers.clone() } else { last("log-").into_iter().chain(last("own-")).collect() };
                // a new file of a tidying that was not finished is none of them
                let must: Vec<_> = must.into_iter().filter(|h| files.image().contains_key(h)).collect();
                assert!(must.iter().all(|h| told.contains(h)), "seed {seed}, {must:?}, told {told:?}");
                let now = content(&store).unwrap();
                assert_eq!((now.rows, now.facts), (whole.rows.clone(), whole.facts.clone()), "seed {seed}, open {n}");
                opened += 1;
            }
        }
    }
    assert!(opened == 72);
}

/// Files that promise nothing of a sync.
#[derive(Clone)]
struct Loose(Mem, Durability);

impl Files for Loose {
    type File = MemFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<MemFile>, Error> {
        self.0.open(name, create)
    }
    fn delete(&self, name: &str) -> Result<(), Error> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>, Error> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>, Error> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        self.1
    }
}

fn no_header(image: &mut Image) {
    for (_, f) in image.iter_mut().filter(|f| f.0.starts_with("log-0") || f.0.starts_with("own-0")) {
        let n = f.len().min(1024);
        f[..n].fill(0);
    }
}

/// The rows that are shown whole, by the first byte of their statement: not those that the log says are erased.
fn read_whole<F: Files>(s: &Store<F>) -> Vec<u8> {
    let whole = |e: &&ceg_store::types::Entry| {
        !s.1.erased.contains(&e.number) && s.0.statement(e.at, &e.statement).is_ok_and(|v| v.bytes.is_some())
    };
    s.1.rows.values().filter(whole).map(|e| e.statement[0]).collect()
}

/// A tidied log, with one row erased before that and with `more` one after, and the old file of the segment as it was before.
fn tidied(more: bool) -> (Image, Vec<u8>) {
    let files = Mem::default();
    let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
    (1..60).for_each(|i| put(&mut s, i));
    change(&mut s, 1, Some(b"a fact"));
    let erase = |s: &mut Store<Mem>, i: u8| {
        let c = s.0.erase(&[i; 32], &s.1.voices(&[i; 32]), &TestRule).unwrap();
        s.1.add(&c);
    };
    erase(&mut s, 2);
    let old = files.image()["log-00000001"].clone();
    let c = s.0.tidy(1, s.1.covers.0).unwrap().unwrap();
    s.1.add(&c);
    if more {
        erase(&mut s, 3);
        (60..64).for_each(|i| put(&mut s, i));
    }
    drop(s);
    (files.image(), old)
}

/// **An open does not make the next one impossible.** Where syncs are not kept, the headers of a segment that was tidied, of those behind it
/// and of the facts did not arrive, and the old file of that segment is back, the last one with a header. The open finishes the
/// tidying and deletes it. The next opens still read the log.
#[test]
fn an_open_does_not_take_the_last_header_away() {
    // the word that it was finished is the last commit
    let (mut image, old) = tidied(false);
    no_header(&mut image);
    image.insert("log-00000001".into(), old);
    let files = Loose(Mem::from(image), Durability::BestEffort);
    let mut first = None;
    for n in 0..3 {
        let (s, damage) = open(&files, SETTINGS, Model::default()).unwrap_or_else(|e| panic!("open {n}: {e}"));
        assert!(damage.iter().any(|d| d.kind == Harm::Header), "{damage:?}");
        let rows = read_whole(&s);
        assert!(rows.len() > 40 && !rows.contains(&2), "open {n}: {rows:?}");
        assert_eq!(*first.get_or_insert(rows.clone()), rows, "open {n}");
        assert!(
            files.0.image().values().all(|f| !f.starts_with(b"cegstor1")),
            "a header is left: this is not the case"
        );
    }
}

/// With all headers lost no text that was erased is shown, whichever of the two files of a tidied segment are there. On a disk without syncs,
/// where the old one can be back, the open takes it away, and the next one finds none of these texts in any file. Where syncs are kept it cannot be
/// back: it was cut to nothing before it was deleted.
#[test]
fn no_erased_text_comes_back_with_the_salt_of_the_words() {
    let (whole, old) = tidied(true);
    let has = |image: &Image, i: u8| {
        let text = format!("the text of row {i:03}");
        image.values().any(|f| f.windows(text.len()).any(|w| w == text.as_bytes()))
    };
    let mut wrong = vec![];
    for with_old in [false, true] {
        for durability in [Durability::Synced, Durability::BestEffort] {
            let mut image = whole.clone();
            if with_old {
                image.insert("log-00000001".into(), old.clone());
            }
            no_header(&mut image);
            let files = Loose(Mem::from(image), durability);
            for n in 0..3 {
                let what = format!("the old file there {with_old}, {durability:?}, open {n}");
                let (s, _) = open(&files, SETTINGS, Model::default()).unwrap_or_else(|e| panic!("{what}: {e}"));
                let rows = read_whole(&s);
                for i in [2, 3] {
                    let on_disk = has(&files.0.image(), i);
                    let may = with_old && (durability == Durability::Synced || n == 0);
                    if rows.contains(&i) || on_disk && !may {
                        wrong.push(format!("{what}: row {i}, read {}", rows.contains(&i)));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A log was lost and begun anew, and then the headers of the new one are lost too. Some places of `confirmed` hold a word of the old one: they
/// arrived late, or a cut brought them back. What opens is the new log or nothing, never the old one: also where the note is lost that
/// says where the new one begins, and where the new one has no record yet.
#[test]
fn a_word_of_a_lost_log_does_not_bring_it_back() {
    let (mut read, mut lost) = (0, 0);
    for new_rows in [0u8, 4] {
        let files = Mem::default();
        let mut s = open(&files, SETTINGS, Model::default()).unwrap().0;
        (1..30).for_each(|i| put(&mut s, i));
        (1..9).for_each(|k| change(&mut s, k, Some(&[k; 600])));
        drop(s);
        let words = files.image()["confirmed"].clone();
        let mut image = files.image();
        no_header(&mut image);
        image.remove("confirmed");
        let files = Mem::from(image);
        assert!(open(&files, SETTINGS, Model::default()).is_err());
        let mut s = open(&files, WORD, Model::default()).unwrap().0;
        (100..100 + new_rows).for_each(|i| {
            put(&mut s, i);
            change(&mut s, i, Some(b"new"));
        });
        drop(s);
        let mut anew = files.image();
        no_header(&mut anew);
        for old in 0..1u8 << 3 {
            for gone in 0..1u8 << 3 {
                for note in [true, false] {
                    let mut image = anew.clone();
                    let f = image.get_mut("confirmed").unwrap();
                    for place in (0..6).map(|i| (i, i * 512)) {
                        let at = place.1..(place.1 + 32);
                        if old >> (place.0 % 3) & 1 == 1 {
                            f[at.clone()].copy_from_slice(&words[at.clone()]);
                        }
                        if gone >> (place.0 % 3) & 1 == 1 {
                            f[at].fill(0);
                        }
                    }
                    if !note {
                        image.retain(|n, _| n != "log-first" && n != "own-first");
                    }
                    // more than one old word and none of the new log: then its begin did not arrive at all
                    if (old & !gone).count_ones() > 1 && (old | gone) == 0b111 {
                        continue;
                    }
                    let what = format!("{new_rows} new rows, old words {old:03b}, gone {gone:03b}, note {note}");
                    match open(&Mem::from(image), SETTINGS, Model::default()) {
                        Ok((s, _)) => {
                            let rows = read_whole(&s);
                            assert!(rows.iter().all(|i| *i >= 100), "{what}: {rows:?}");
                            assert!(s.1.facts.keys().all(|k| k.1[0] >= 100), "{what}: facts of the lost log");
                            read += 1;
                        }
                        Err(Error::Lost { .. }) => lost += 1,
                        Err(e) => panic!("{what}: {e}"),
                    }
                }
            }
        }
    }
    println!("{read} read the new log, {lost} are lost");
    assert!(read > 10 && lost > 10);
}

/// A number from `confirmed` is used only if a sound record of this very log proves it: not where the records are lost too, and not
/// where the files are of another store, or the words are.
#[test]
fn a_salt_that_no_record_proves_is_not_used() {
    let made_with = |salt| {
        let files = Mem::default();
        let set = Settings { salt: Some(salt), ..SETTINGS };
        let mut s = open(&files, set, Model::default()).unwrap().0;
        (1..30).for_each(|i| put(&mut s, i));
        (1..9).for_each(|k| change(&mut s, k, Some(&[k; 600])));
        drop(s);
        let mut image = files.image();
        no_header(&mut image);
        image
    };
    let (ours, other) = (made_with(77), made_with(78));
    let is_log = |n: &str| n.starts_with("log-0") || n.starts_with("own-0");
    assert!(open(&Mem::from(ours.clone()), SETTINGS, Model::default()).is_ok());
    let mut no_records = ours.clone();
    no_records.iter_mut().filter(|f| is_log(f.0)).for_each(|f| f.1.fill(0));
    let mut others_files = ours.clone();
    others_files.retain(|n, _| !is_log(n));
    others_files.extend(other.iter().filter(|f| is_log(f.0)).map(|(n, f)| (n.clone(), f.clone())));
    let mut others_words = ours.clone();
    others_words.insert("confirmed".into(), other["confirmed"].clone());
    for (what, image) in
        [("no records", no_records), ("files of another", others_files), ("words of another", others_words)]
    {
        for n in 0..2 {
            let e = open(&Mem::from(image.clone()), SETTINGS, Model::default()).map(drop);
            assert!(matches!(e, Err(Error::Lost { .. })), "{what}, open {n}: {e:?}");
        }
        // and nothing of it is shown to who goes on without it
        let (s, damage) = open(&Mem::from(image), WORD, Model::default()).unwrap();
        assert!(s.1.rows.is_empty() && s.1.facts.is_empty() && !damage.is_empty(), "{what}");
    }
}
