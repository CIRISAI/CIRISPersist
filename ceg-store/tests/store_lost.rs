//! `Opening::facts_lost`: whether "there is no such fact" is an answer. Whatever single thing is hurt in the log of
//! facts, each fact is there, or says that it is damaged, or the open says that records are lost, and so does every
//! open after it, with its index or without.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::{Change, Damage, Harm, Which, PIECES},
    sim::{Disk, Fault, SimFiles},
    store::{Broke, Opening, Settings, Text},
    types::{Id, Put},
    Error, Result,
};
use std::{collections::BTreeMap, sync::Arc};
use store_common::*;

/// What the store has to have. `None`: a piece, under its hash.
type Truth = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

fn change<'a>(key: &'a [u8], value: Option<&'a [u8]>) -> Change<'a> {
    Change { space: 1, key, value }
}

/// Facts in several segments, the first ones tidied away, one fact deleted, one piece. And which segment is the last.
fn filled(settings: Settings, close: bool) -> (Disk, Truth, String) {
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, settings).unwrap();
    let mut truth = Truth::new();
    s.put(&[Put { statement: id(1), row: id(1), first_held: 1, bytes: &[0; 9] }]).unwrap();
    s.put_piece(&id(7), 5, &mut &b"piece"[..]).unwrap();
    truth.insert(id(7).to_vec(), None);
    let mut rng = seeded(5);
    let mut put = |n: u8, len: u64| {
        let (key, value) = (vec![n % 14; 5], text(&mut rng, len));
        s.change(&[change(&key, Some(&value))]).unwrap();
        truth.insert(key, Some(value));
    };
    (0..40).for_each(|n| put(n, 200));
    while !files.disk().0.contains_key("own-first") {
        assert!(s.tidy_facts(false).unwrap());
    }
    (40..56).for_each(|n| put(n, 150));
    s.change(&[change(&[3; 5], None)]).unwrap();
    s.flush().unwrap();
    let last = files.disk().0.keys().rfind(|n| n.starts_with("own-0")).unwrap().clone();
    let before = files.disk().0[&last].len() as u64;
    put(5, 150);
    truth.remove(&[3; 5][..]);
    assert!(files.disk().0[&last].len() as u64 > before, "the last commit has begun a segment");
    let disk = files.disk();
    if close {
        s.close().unwrap();
        return (files.disk(), truth, last);
    }
    (disk, truth, last)
}

/// Open it. What is missing without a word, and how many facts say that they are damaged.
fn look(files: &SimFiles, truth: &Truth) -> Result<(Opening, Vec<Vec<u8>>, usize)> {
    let (s, opening) = open(files)?;
    let (mut missing, mut damaged) = (vec![], 0);
    for (key, value) in truth {
        let found = match value {
            Some(_) => s.fact(1, key),
            None => s.read_piece(&id(7), 0, 9),
        };
        match found {
            Ok(Some(b)) => assert_eq!(&b, value.as_deref().unwrap_or(b"piece")),
            Ok(None) => missing.push(key.clone()),
            Err(Error::Damaged { .. }) => damaged += 1,
            Err(e) => panic!("{e}"),
        }
    }
    all_losses(&s, files, &opening);
    Ok((opening, missing, damaged))
}

/// The door for all losses names what reads "damaged", all of it and nothing else, tells of all damage that the open told
/// of, but for what was mended, and writes nothing.
fn all_losses(s: &Sim, files: &SimFiles, opening: &Opening) {
    let before = files.disk();
    let found = s.losses().unwrap();
    assert!(before == files.disk(), "it writes");
    assert!(!found.no_index && s.index_news().is_empty());
    assert_eq!((found.facts_lost, found.statements_lost), (opening.facts_lost, opening.statements_lost));
    assert_eq!((found.counts.facts > 0, found.counts.statements > 0), (found.facts_lost, found.statements_lost));
    assert_eq!(found.counts, opening.counts);
    for d in &opening.damage {
        let mended = d.kind == Harm::Note;
        // with an index the open has not read what stands next to it
        let is_it = |f: &&Damage| (f.kind, &f.file, f.at, f.len, &f.fact) == (d.kind, &d.file, d.at, d.len, &d.fact);
        assert!(mended || found.damage.iter().any(|f| is_it(&f)), "{d:?} is not in {:?}", found.damage);
    }
    let is_damaged = |id: &Id| s.statement(id).unwrap().unwrap().text == Text::Damaged;
    let mut statements: Vec<Id> = s.feed(0, usize::MAX).unwrap().iter().map(|h| h.statement).collect();
    statements.retain(is_damaged);
    let mut named: Vec<Id> = found.statements.iter().map(|h| h.statement).collect();
    statements.sort();
    named.sort();
    assert_eq!(statements, named, "{found:?}");
    let mut facts: Vec<_> = s.facts(1, &[], usize::MAX).unwrap().into_iter().map(|k| (1, k)).collect();
    facts.retain(|(_, k)| matches!(s.fact(1, k), Err(Error::Damaged { .. })));
    let mut pieces = s.pieces(&[0; 32], usize::MAX).unwrap();
    pieces.retain(|k| matches!(s.piece_len(k), Err(Error::Damaged { .. })));
    facts.extend(pieces.into_iter().map(|k| (PIECES, k.to_vec())));
    let mut named = found.facts.clone();
    facts.sort();
    named.sort();
    assert_eq!(facts, named, "{found:?}");
}

#[derive(Clone, Debug)]
enum Hurt {
    Gone,
    Cut(u64),
    /// One bit.
    Bit(u64, u8),
    /// A block of 512 bytes, zeros now.
    Block(u64),
}

fn hurt(disk: &Disk, file: &str, how: &Hurt) -> Disk {
    let mut disk = disk.clone();
    let b = Arc::make_mut(disk.0.get_mut(file).unwrap());
    match *how {
        Hurt::Gone => _ = disk.0.remove(file),
        Hurt::Cut(to) => b.truncate(to as usize),
        Hurt::Bit(at, bit) => b[at as usize] ^= 1 << bit,
        Hurt::Block(at) => b.iter_mut().skip(at as usize).take(512).for_each(|b| *b = 0),
    }
    disk
}

/// How often each thing was seen.
#[derive(Debug, Default)]
struct Count {
    disks: usize,
    lost: usize,
    /// Of these, with an index that had all of the facts: only this may do that.
    lost_with_the_note: usize,
    damaged_and_not_lost: usize,
    untold: usize,
}

/// Each single hurt, on a store that was closed or was not, with its index and without it; then opened a second time,
/// and a third time without its index.
#[test]
fn no_fact_is_missing_without_a_word() {
    let cases: Vec<(bool, bool)> = vec![(true, true), (true, false), (false, true), (false, false)];
    std::thread::scope(|scope| {
        for (close, index) in cases {
            scope.spawn(move || {
                let mut seldom = settings();
                seldom.flush_every = 1000;
                let (mut disk, truth, _) = filled(seldom, close);
                if !index {
                    disk.0.remove("index");
                }
                let (sound, missing, damaged) = look(&SimFiles::from_disk(disk.clone(), false), &truth).unwrap();
                assert!(!sound.facts_lost && missing.is_empty() && damaged == 0, "{sound:?}");

                let of_facts = |n: &&String| n.starts_with("own-") || *n == "newest-own";
                let files: Vec<String> = disk.0.keys().filter(of_facts).cloned().collect();
                assert!(files.len() >= 5, "{files:?}");
                let mut n = Count::default();
                for file in files {
                    let len = disk.0[&file].len() as u64;
                    let mut all = vec![Hurt::Gone];
                    all.extend((0..len).step_by(96).map(Hurt::Cut));
                    all.extend((0..len).step_by(13).map(|at| Hurt::Bit(at, (at % 8) as u8)));
                    all.extend((0..len).step_by(512).map(Hurt::Block));
                    for how in all {
                        one(
                            &hurt(&disk, &file, &how),
                            &truth,
                            close && index,
                            &format!("{file} {how:?} {close} {index}"),
                            &mut n,
                        );
                    }
                }
                println!("closed {close}, with its index {index}: {n:?}");
                assert!(
                    n.lost > [100, 10, 1][usize::from(index) + usize::from(index && close)]
                        && n.damaged_and_not_lost > if index { 50 } else { 5 },
                    "{n:?}"
                );
                // the whole file, or both of its copies: no more than that
                assert!(n.lost_with_the_note <= 2, "{n:?}");
                // each fact here had an older value, which says that something newer is lost
                assert_eq!(n.untold, 0, "{n:?}");
            });
        }
    });
}

fn one(disk: &Disk, truth: &Truth, kept: bool, what: &str, n: &mut Count) {
    n.disks += 1;
    let files = SimFiles::from_disk(disk.clone(), false);
    let (first, missing, damaged) = look(&files, truth).unwrap();
    n.lost += usize::from(first.facts_lost);
    n.damaged_and_not_lost += usize::from(damaged > 0 && !first.facts_lost);
    // never where an index was kept that had all of it
    let has_all = kept && !first.index_made_again;
    // The note how far the facts go is lost, all of it: the index does not know either what came after it.
    let no_note = first.damage.iter().any(|d| d.kind == Harm::Note && d.file == "newest-own");
    n.lost_with_the_note += usize::from(has_all && first.facts_lost && no_note);
    assert!(!(first.facts_lost && has_all) || no_note, "{what}: {first:?}");
    let mut untold = !missing.is_empty() && !first.facts_lost;
    for index in [true, false] {
        if !index {
            files.disk().0.contains_key("index").then(|| ceg_store::files::Files::delete(&files, "index").unwrap());
        }
        let (again, missing, _) = look(&files, truth).unwrap();
        assert!(again.facts_lost >= first.facts_lost, "{what}: forgotten");
        untold |= !missing.is_empty() && !again.facts_lost;
    }
    assert!(!untold, "{what}: {first:?}");
    n.untold += usize::from(untold);
}

/// The facts, each as it reads: `None` is "damaged". All that is in the lists, and nothing else.
fn facts(s: &Sim) -> BTreeMap<Vec<u8>, Option<Vec<u8>>> {
    let read = |k: Vec<u8>| match s.fact(1, &k) {
        Err(Error::Damaged { .. }) => (k, None),
        other => (k, Some(other.unwrap().expect("a list with something that is not there"))),
    };
    s.facts(1, &[], 99).unwrap().into_iter().map(read).collect()
}

/// These two files say all of it.
fn said(files: &SimFiles) -> [bool; 2] {
    ["facts-lost", "facts-indexed"].map(|n| files.disk().0.contains_key(n))
}

fn without(files: &SimFiles, name: &str) -> SimFiles {
    let mut disk = files.disk();
    disk.0.remove(name).unwrap();
    SimFiles::from_disk(disk, false)
}

/// It is true now and stays true, with an index and without.
fn is_lost_for_good(files: &SimFiles) {
    for _ in 0..2 {
        assert!(open(files).unwrap().1.facts_lost);
    }
    assert!(open(&without(files, "index")).unwrap().1.facts_lost);
}

/// A segment is gone, and the index is kept: every key that was in it is in the list and reads "damaged", every other
/// one is right, at every open; and a new value makes it good. When that index goes too the keys are lost.
#[test]
fn a_kept_index_names_what_a_lost_segment_had() {
    let (disk, truth, last) = filled(settings(), true);
    let segments: Vec<_> = disk.0.keys().filter(|n| n.starts_with("own-0") && **n != last).cloned().collect();
    let mut all = 0;
    for file in &segments {
        let files = SimFiles::from_disk(hurt(&disk, file, &Hurt::Gone), false);
        let was_in = |v: &[u8]| disk.0[file].windows(v.len()).any(|w| w == v);
        for _ in 0..2 {
            let (s, opening) = open(&files).unwrap();
            assert!(!opening.facts_lost && !opening.index_made_again && !opening.damage.is_empty(), "{opening:?}");
            let found = facts(&s);
            for (key, value) in truth.iter().filter_map(|(k, v)| Some((k, v.as_ref()?))) {
                let should = if was_in(value) { &None } else { &Some(value.clone()) };
                assert_eq!(found.get(key), Some(should), "{file} {key:?}");
            }
            assert_eq!(found.len(), truth.len() - 1);
            all += found.values().filter(|v| v.is_none()).count();
            // the piece's record, in the lists of pieces
            assert_eq!(s.pieces(&[0; 32], 9).unwrap(), [id(7)]);
            let c = s.check().unwrap();
            assert!(c.found_nothing() && c.given_up == 0 && !c.damage.is_empty(), "{c:?}");
        }
        assert_eq!(said(&files), [false; 2]);
        is_lost_for_good(&without(&files, "index"));

        // the hole given up: the index has the same keys as before, and the comparison says how many it has alone
        let given_up = SimFiles::from_disk(files.disk(), false);
        let (s, _) = open(&given_up).unwrap();
        let before = facts(&s);
        for step in 0.. {
            if s.check().unwrap().damage.is_empty() {
                break;
            }
            assert!(step < 20, "{file} is not given up");
            s.tidy_facts(true).unwrap();
        }
        let alone = before.values().filter(|v| v.is_none()).count() + usize::from(s.piece_len(&id(7)).is_err());
        let c = s.check().unwrap();
        assert!(c.found_nothing() && c.damage.is_empty() && c.given_up == alone, "{alone} {c:?}");
        assert_eq!(facts(&s), before);
        drop(s);

        let (s, _) = open(&files).unwrap();
        for key in facts(&s).into_iter().filter(|(_, v)| v.is_none()).map(|(k, _)| k) {
            s.change(&[change(&key, Some(b"new"))]).unwrap();
            assert_eq!(s.fact(1, &key).unwrap().unwrap(), b"new");
        }
        s.close().unwrap();
        assert!(!open(&files).unwrap().1.facts_lost);
    }
    assert!(segments.len() > 1 && all > 5, "{segments:?} {all}");
}

/// The same hole, and the index is made again since its file is damaged.
#[test]
fn an_index_made_again_does_not_know_what_a_hole_had() {
    let (disk, _, last) = filled(settings(), true);
    let file = disk.0.keys().rfind(|n| n.starts_with("own-0") && **n != last).unwrap();
    let hole = hurt(&disk, file, &Hurt::Gone);
    let files = SimFiles::from_disk(hurt(&hole, "index", &Hurt::Cut(100)), false);
    is_lost_for_good(&files);

    let files = SimFiles::from_disk(hole, false);
    // a new rule makes it again too, and takes the names along: see `store_names.rs`
    let (s, opening) = open_as(&files, 2, settings()).unwrap();
    assert!(opening.index_made_again && !opening.facts_lost);
    drop(s);
    is_lost_for_good(&without(&files, "index"));
    // and the rule alone loses nothing
    let (s, opening) = open_as(&SimFiles::from_disk(disk, false), 2, settings()).unwrap();
    assert!(opening.index_made_again && !opening.facts_lost && facts(&s).len() == 13);
}

/// The index opens, and only while it is brought up to date it turns out that it cannot be used.
#[test]
fn an_index_that_fails_while_it_is_brought_up_to_date() {
    let (disk, _, last) = filled(settings(), true);
    let file = disk.0.keys().rfind(|n| n.starts_with("own-0") && **n != last).unwrap();
    // something for it to take in
    let files = SimFiles::from_disk(hurt(&disk, file, &Hurt::Gone), false);
    let (s, _) = open(&files).unwrap();
    s.change(&[change(b"more", Some(b"v"))]).unwrap();
    let disk = files.disk();
    drop(s);
    let (mut again, mut kept) = (0, 0);
    for at in (0..disk.0["index"].len() as u64).step_by(101) {
        let files = SimFiles::from_disk(hurt(&disk, "index", &Hurt::Bit(at, 3)), false);
        // a wrong bit in the index never stops an open
        let (s, opening) = open(&files).unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(opening.facts_lost, opening.index_made_again, "{at}: {opening:?}");
        *if opening.index_made_again { &mut again } else { &mut kept } += 1;
        drop(s);
    }
    println!("made again {again}, kept {kept}");
    assert!(again > 10 && kept > 10, "{again} {kept}");
}

/// Facts begun anew.
#[test]
fn facts_begun_anew_are_lost() {
    let (mut disk, ..) = filled(settings(), true);
    disk.0.retain(|n, _| !n.starts_with("own-0"));
    let files = SimFiles::from_disk(disk, false);
    assert!(matches!(open(&files), Err(Error::Lost { log: Which::Facts })));
    assert_eq!(said(&files), [false; 2]);
    let mut anew = settings();
    anew.log.begin_lost_anew = true;
    assert!(open_as(&files, 1, anew).unwrap().1.facts_lost);
    is_lost_for_good(&files);
}

/// The note how far the facts go: whoever has the index does not know either what came after it. The note where they
/// begin: whoever has it does, until it goes, and by then the note was written again.
#[test]
fn the_two_notes() {
    let (disk, ..) = filled(settings(), true);
    let files = SimFiles::from_disk(hurt(&disk, "newest-own", &Hurt::Gone), false);
    is_lost_for_good(&files);

    let first = disk.0.keys().find(|n| n.starts_with("own-0")).unwrap();
    let files = SimFiles::from_disk(hurt(&hurt(&disk, "own-first", &Hurt::Gone), first, &Hurt::Gone), false);
    for _ in 0..2 {
        assert!(!open(&files).unwrap().1.facts_lost);
        assert_eq!(said(&files), [false, true]);
    }
    is_lost_for_good(&without(&files, "index"));
}

/// What a power cut leaves of a commit that was not confirmed is cut off, and that is no loss.
#[test]
fn a_torn_end_is_no_loss() {
    let mut cuts = Cuts::default();
    let (disk, truth, ..) = filled(settings(), true);
    let mut torn = 0;
    for index in [true, false] {
        let mut disk = disk.clone();
        if !index {
            disk.0.remove("index");
        }
        let files = SimFiles::from_disk(disk, true);
        let (s, _) = open(&files).unwrap();
        let begun = files.operations() as usize;
        s.change(&[change(b"new", Some(&[7; 1500]))]).unwrap();
        let (record, mut rng) = (files.record(), seeded(4));
        for after in begun..=files.operations() as usize {
            for variant in 0..40 {
                let files = SimFiles::from_disk(cuts.disk(&record, after, variant, &mut rng), false);
                let (opening, missing, damaged) = look(&files, &truth).unwrap();
                assert!(!opening.facts_lost && missing.is_empty() && damaged == 0, "{opening:?}");
                assert_eq!(said(&files), [false; 2]);
                torn += usize::from(opening.cut > 0);
            }
        }
    }
    assert!(torn > 10, "{torn}");
}

/// Where the head of a fact's record is, in a segment that is not the last one.
fn head_of(s: &Sim, key: &[u8], disk: &Disk) -> (String, u64) {
    let value = s.fact(1, key).unwrap().unwrap();
    let find = |b: &[u8]| b.windows(value.len()).position(|w| w == value);
    let (file, at) =
        disk.0.iter().filter(|(n, _)| n.starts_with("own-0")).find_map(|(n, b)| Some((n, find(b)?))).unwrap();
    (file.clone(), at as u64 - 8)
}

/// The index knows the key, so nothing is lost. Nor when a tidying gives the record up; but then the
/// log has no trace of it, and it is lost with that index.
#[test]
fn what_a_tidying_gives_up_is_said() {
    let (disk, ..) = filled(settings(), true);
    let files = SimFiles::from_disk(disk, false);
    let (s, _) = open(&files).unwrap();
    let first = |disk: &Disk| disk.0.keys().find(|n| n.starts_with("own-0")).unwrap().clone();
    let keys = s.facts(1, &[], 99).unwrap();
    let (file, at) = keys.iter().map(|k| head_of(&s, k, &files.disk())).min().unwrap();
    s.close().unwrap();
    assert!(files.damage(&file, at, 1));

    let (s, opening) = open(&files).unwrap();
    assert!(!opening.facts_lost, "{opening:?}");
    // until it meets the damage
    while let Ok(more) = s.tidy_facts(false) {
        assert!(more && first(&files.disk()) <= file, "the damage was not met");
    }
    s.close().unwrap();
    let (s, opening) = open(&files).unwrap();
    assert!(!opening.facts_lost, "nothing was given up yet");
    while first(&files.disk()) <= file {
        assert!(s.tidy_facts(true).unwrap());
    }
    s.close().unwrap();
    for _ in 0..2 {
        let (s, opening) = open(&files).unwrap();
        assert!(!opening.facts_lost && opening.damage.is_empty(), "{opening:?}");
        let found = facts(&s);
        assert!(found.len() == keys.len() && found.values().filter(|v| v.is_none()).count() == 1);
        // and the comparison does not call that index wrong
        let c = s.check().unwrap();
        assert!(c.found_nothing() && c.given_up == 1, "{c:?}");
    }
    let files = without(&files, "index");
    let (s, opening) = open(&files).unwrap();
    assert!(opening.facts_lost && opening.damage.is_empty() && facts(&s).len() == keys.len() - 1, "{opening:?}");
    drop(s);
    is_lost_for_good(&files);
}

/// The power goes at every moment of an open that makes the index again over a record that cannot be read, or that
/// begins the facts anew, or that writes a lost note again. The next one says that records are lost.
#[test]
fn a_power_cut_does_not_make_it_forget() {
    let mut cuts = Cuts::default();
    let (disk, truth, last) = filled(settings(), true);
    let whole = disk.clone();
    let mut hurt_head = disk.clone();
    let (s, _) = open(&SimFiles::from_disk(disk.clone(), false)).unwrap();
    let (file, at) = head_of(&s, &[9; 5], &disk);
    Arc::make_mut(hurt_head.0.get_mut(&file).unwrap())[at as usize] ^= 2;
    hurt_head.0.remove("index");
    let mut gone = disk;
    // and no index that says how far they went
    gone.0.retain(|n, _| !n.starts_with("own-0") && n != "index");

    let (mut rng, mut anew) = (seeded(8), settings());
    anew.log.begin_lost_anew = true;
    // each note, with the segment that it alone would tell of
    let without = |disk: &Disk, names: [&str; 2]| {
        let mut disk = disk.clone();
        disk.0.retain(|n, _| n != "index" && !names.contains(&&n[..]));
        disk
    };
    let ends = without(&whole, ["newest-own", &last]);
    let begins = without(&whole, ["own-first", whole.0.keys().find(|n| n.starts_with("own-0")).unwrap()]);
    let cases = [
        (hurt_head, settings(), "a head"),
        (gone, anew, "all of it"),
        (ends, settings(), "how far they go"),
        (begins, settings(), "where they begin"),
        // that index does not know either what was behind it
        (hurt(&whole, "newest-own", &Hurt::Gone), settings(), "how far they go, with an index"),
    ];
    for (disk, first, what) in cases {
        let files = SimFiles::from_disk(disk, true);
        let (s, opening) = open_as(&files, 1, first).unwrap();
        assert!(opening.facts_lost, "{what}");
        std::mem::forget(s);
        let record = files.record();
        let (mut told, mut refused) = (0, 0);
        for after in 0..=record.len() {
            for variant in 0..6 {
                let files = SimFiles::from_disk(cuts.disk(&record, after, variant, &mut rng), false);
                match look(&files, &truth) {
                    Ok((opening, ..)) => {
                        assert!(opening.facts_lost, "{what}, cut after {after}, {variant}: {opening:?}");
                        told += 1;
                    }
                    Err(Error::Lost { .. }) if what == "all of it" => refused += 1,
                    Err(e) => panic!("{what}, cut after {after}: {e}"),
                }
            }
        }
        println!("{what}: {told} told, {refused} refused, {} operations", record.len());
        assert!(told > 20);
    }
}

/// A note is lost, and with it the word that segments are gone which it named. The note is written again, so only this
/// open can know.
#[test]
fn a_note_lost_with_what_it_named() {
    let (disk, truth, last) = filled(settings(), true);
    let first = disk.0.keys().find(|n| n.starts_with("own-0")).unwrap().clone();
    for (note, segment) in [("newest-own", &last), ("own-first", &first)] {
        let mut disk = disk.clone();
        disk.0.retain(|n, _| n != note && n != segment && n != "index");
        let files = SimFiles::from_disk(disk, false);
        for n in 0..3 {
            let (opening, missing, damaged) = look(&files, &truth).unwrap();
            assert!(
                opening.facts_lost && (note == "own-first" || missing.len() + damaged > 0),
                "{note}, open {n}: {opening:?}"
            );
        }
    }
}

/// On a full disk the note that says it takes its room from what is kept for erasures. Where nothing is left of that
/// the store stays shut: opened, it would forget.
#[test]
fn on_a_full_disk() {
    let (mut disk, truth, last) = filled(settings(), true);
    // behind what the index covers there are two commits, the first one damaged
    let files = SimFiles::from_disk(disk.clone(), false);
    let (s, _) = open(&files).unwrap();
    let at = disk.0[&last].len() as u64;
    (0..2).for_each(|n| s.change(&[change(&[n; 2], Some(b"v"))]).unwrap());
    let index = disk.0.remove("index").unwrap();
    disk = files.disk();
    disk.0.insert("index".into(), index);
    let disk = hurt(&disk, &last, &Hurt::Bit(at + 8, 0));
    for (free, reserve, opens) in [(0, true, true), (0, false, false), (1, false, false)] {
        let mut disk = disk.clone();
        if !reserve {
            disk.0.remove("reserve").unwrap();
        }
        let files = SimFiles::from_disk(disk, false);
        files.set_free(Some(free));
        match look(&files, &truth) {
            Ok((opening, ..)) => {
                assert!(opens && opening.facts_lost && !opening.index_made_again, "{opening:?}");
                assert!(opening.used_reserve || !reserve, "{opening:?}");
            }
            Err(e) => assert!(!opens && matches!(e, Error::Full), "{e}"),
        }
        assert!(said(&files)[0] || !opens);
        files.heal();
        assert!(look(&files, &truth).unwrap().0.facts_lost);
    }
}

/// A loss was written down before, and now there is a new one on a full disk: the number has it, with room from what is kept for
/// erasures. With nothing left of that the store does not open: it is told when there is room.
/// It is in the list of all losses, now and when there is room again.
#[test]
fn a_new_loss_on_a_full_disk_is_told_all_the_same() {
    let (mut disk, _, last) = filled(settings(), true);
    let files = SimFiles::from_disk(disk.clone(), false);
    let (s, _) = open(&files).unwrap();
    let at = disk.0[&last].len() as u64;
    (0..2).for_each(|n| s.change(&[change(&[n; 2], Some(b"v"))]).unwrap());
    let index = disk.0.remove("index").unwrap();
    disk = files.disk();
    disk.0.insert("index".into(), index);
    disk = hurt(&disk, &last, &Hurt::Bit(at + 8, 0));
    let mut before = b"records are lost; where:".to_vec();
    before.extend(77u64.to_le_bytes());
    disk.0.insert("facts-lost".into(), Arc::new(before));
    let is_new = |d: &Damage| d.file == last && d.kind == Harm::Hole;
    for (free, reserve, counted) in [(Some(0), true, 2), (Some(0), false, 0), (Some(7), false, 0), (None, true, 2)] {
        let mut disk = disk.clone();
        if !reserve {
            disk.0.remove("reserve").unwrap();
        }
        let files = SimFiles::from_disk(disk, false);
        files.set_free(free);
        let opened = open(&files);
        if counted == 0 {
            assert!(matches!(opened, Err(Error::Full)), "{free:?} free");
            files.heal();
            let (_, opening) = open(&files).unwrap();
            assert!(opening.counts.facts == 2 && opening.damage.iter().any(is_new), "{free:?} free: {opening:?}");
            continue;
        }
        let (s, opening) = opened.unwrap();
        let what = format!("{free:?} free: {opening:?}");
        assert!(opening.facts_lost && opening.damage.iter().any(is_new) && !opening.index_made_again, "{what}");
        assert_eq!(opening.counts.facts, counted, "{what}");
        assert!(s.losses().unwrap().damage.iter().any(is_new), "{what}");
        files.heal();
        assert!(s.losses().unwrap().damage.iter().any(is_new), "{what}");
        s.close().unwrap();
        // with the index that was brought past it nobody finds it anew, but the list has it
        let (s, opening) = open(&files).unwrap();
        assert_eq!((opening.facts_lost, opening.counts.facts), (true, counted));
        assert!(s.losses().unwrap().damage.iter().any(is_new));
        s.close().unwrap();
        ceg_store::files::Files::delete(&files, "index").unwrap();
        assert!(open(&files).unwrap().1.counts.facts >= 2, "found again, with room");
    }
}

/// A fact whose head is damaged is written anew, and the log writes over the old record. That is no loss: a tidying
/// without leave goes past it, and nobody says that facts are lost, also when the index is made again.
#[test]
fn a_fact_written_anew_is_no_loss() {
    let (disk, ..) = filled(settings(), true);
    let files = SimFiles::from_disk(disk, false);
    let (s, _) = open(&files).unwrap();
    let keys = s.facts(1, &[], 99).unwrap();
    let ((file, at), key) = keys.iter().map(|k| (head_of(&s, k, &files.disk()), k.clone())).min().unwrap();
    s.close().unwrap();
    assert!(files.damage(&file, at, 1));

    let (s, _) = open(&files).unwrap();
    assert!(matches!(s.fact(1, &key), Err(Error::Damaged { .. })));
    s.change(&[change(&key, Some(b"new"))]).unwrap();
    let right = |s: &Sim| {
        let found = facts(s);
        found.len() == keys.len() && found.values().all(|v| v.is_some()) && found[&key].as_deref() == Some(b"new")
    };
    for _ in 0..20 {
        s.tidy_facts(false).unwrap();
    }
    assert!(right(&s) && !files.disk().0.contains_key(&file));
    s.close().unwrap();
    for files in [without(&files, "index"), files] {
        let (s, opening) = open(&files).unwrap();
        assert!(!opening.facts_lost && right(&s) && s.check().unwrap().given_up == 0, "{opening:?}");
        assert_eq!(said(&files), [false; 2]);
    }
}

/// The comparison leaves a damaged record as it is. If it wrote over it as an open does that tells of it, a tidying
/// would take it afterwards for something that is needed no more, and drop a fact without a word.
#[test]
fn a_comparison_leaves_the_damage_as_it_is() {
    let (disk, ..) = filled(settings(), true);
    let files = SimFiles::from_disk(disk, false);
    let (s, _) = open(&files).unwrap();
    let keys = s.facts(1, &[], 99).unwrap();
    let (file, at) = keys.iter().map(|k| head_of(&s, k, &files.disk())).min().unwrap();
    s.close().unwrap();
    assert!(files.damage(&file, at, 1));
    let (s, _) = open(&files).unwrap();
    let (before, operations) = (files.disk(), files.operations());
    for _ in 0..2 {
        let c = s.check().unwrap();
        assert!(c.found_nothing() && !c.damage.is_empty(), "{c:?}");
    }
    let same = files.disk() == before && files.operations() == operations;
    let stopped = (0..20).any(|_| s.tidy_facts(false).is_err());
    drop(s);
    let (_, opening) = open(&without(&files, "index")).unwrap();
    assert!(same && stopped && opening.facts_lost, "the same: {same}, stopped: {stopped}, {opening:?}");
}

/// The log writes over what it cannot read, and a tidying goes past that without a word. So wherever the power goes in an
/// open, what was written over is written down as lost already.
#[test]
fn a_loss_is_written_down_before_the_log_writes_over_it() {
    let mut cuts = Cuts::default();
    let (whole, ..) = filled(settings(), true);
    let (s, _) = open(&SimFiles::from_disk(whole.clone(), false)).unwrap();
    let (file, at) = head_of(&s, &[9; 5], &whole);
    drop(s);
    let mut disk = hurt(&whole, &file, &Hurt::Bit(at, 1));
    disk.0.remove("index");
    let hurt_file = disk.0[&file].clone();
    let files = SimFiles::from_disk(disk, true);
    let (s, _) = open(&files).unwrap();
    std::mem::forget(s);
    let (record, mut rng) = (files.record(), seeded(2));
    let (mut over, mut before) = (0, 0);
    for after in 0..=record.len() {
        for variant in 0..20 {
            let disk = cuts.disk(&record, after, variant, &mut rng);
            let is_said = disk.0.contains_key("facts-lost");
            if disk.0[&file] == hurt_file {
                before += usize::from(is_said);
                continue;
            }
            assert!(is_said, "cut after {after}, {variant}: written over, and nobody has said so");
            over += 1;
        }
    }
    println!("written over on {over} disks; said and not yet written over on {before}");
    assert!(over > 20 && before > 20);
}

/// 40 statements in several segments, one of them erased.
fn statements(close: bool) -> Disk {
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, Settings { flush_every: 1000, ..settings() }).unwrap();
    for n in 0..39 {
        s.put(&[numbered(n)]).unwrap();
    }
    s.erase(&id(5)).unwrap();
    s.put(&[numbered(39)]).unwrap();
    match close {
        true => s.close().unwrap(),
        false => drop(s),
    }
    files.disk()
}

fn numbered(n: u64) -> Put<'static> {
    Put { statement: id(100 + n), row: id(n), first_held: 1, bytes: Box::leak(vec![n as u8; 500].into_boxed_slice()) }
}

/// Each single hurt of the log of statements, as with the facts above. What is not found is told of, and an index that was
/// kept finds all of it.
#[test]
fn no_statement_is_missing_without_a_word() {
    // `hurt`: only what is in this file may be damaged or gone
    let look = |files: &SimFiles, hurt: &str, places: &BTreeMap<u64, String>| {
        let (s, opening) = open(files)?;
        let mut missing = vec![];
        for n in 0..40 {
            match s.statement(&id(100 + n)).unwrap().map(|v| v.text) {
                Some(Text::Whole(b)) => assert!(n != 5 && b == vec![n as u8; 500]),
                Some(Text::Erased) => assert_eq!(n, 5),
                Some(Text::Damaged) => assert!(places[&n].starts_with(hurt), "{n} is in {}, not in {hurt}", places[&n]),
                None => {
                    assert!(places[&n].starts_with(hurt), "{n} was in {}, not in {hurt}", places[&n]);
                    missing.push(n);
                }
            }
        }
        all_losses(&s, files, &opening);
        let said = files.disk().0.contains_key("statements-lost");
        assert!(said == opening.statements_lost && !opening.facts_lost, "{opening:?}");
        s.close().unwrap();
        Ok::<_, Error>((opening, missing))
    };
    let case = |close: bool, index: bool| {
        let mut disk = statements(close);
        if !index {
            disk.0.remove("index");
        }
        let sound = SimFiles::from_disk(disk.clone(), false);
        let s = open(&sound).unwrap().0;
        let segment = |n: u64| s.held(&id(100 + n)).unwrap().unwrap().at.segment;
        let places: BTreeMap<u64, String> = (0..40).map(|n| (n, format!("log-{:08}", segment(n)))).collect();
        drop(s);
        let (sound, missing) = look(&SimFiles::from_disk(disk.clone(), false), "none", &places).unwrap();
        assert!(!sound.statements_lost && missing.is_empty(), "{sound:?}");
        let files: Vec<String> = disk.0.keys().filter(|n| n.contains("log")).cloned().collect();
        assert!(files.len() > 4, "{files:?}");
        let (mut disks, mut lost, mut whole, mut only_damaged) = (0, 0, 0, 0);
        for file in files {
            let len = disk.0[&file].len() as u64;
            let mut all = vec![Hurt::Gone];
            all.extend((0..len).step_by(96).map(Hurt::Cut));
            all.extend((0..len).step_by(31).map(|at| Hurt::Bit(at, (at % 8) as u8)));
            all.extend((0..len).step_by(512).map(Hurt::Block));
            for how in all {
                let what = format!("{file} {how:?}, closed {close}, index {index}");
                let files = SimFiles::from_disk(hurt(&disk, &file, &how), false);
                let (first, missing) = look(&files, &file, &places).unwrap();
                disks += 1;
                assert!(first.statements_lost || missing.is_empty(), "{what}: {missing:?}, {first:?}");
                if index && !first.index_made_again {
                    assert!(!first.statements_lost && missing.is_empty(), "{what}: {first:?}");
                }
                lost += u32::from(!missing.is_empty());
                whole += u32::from(first.statements_lost && missing.is_empty());
                only_damaged += u32::from(!first.damage.is_empty() && !first.statements_lost);
                for _ in 0..2 {
                    let (again, missing) = look(&files, &file, &places).unwrap();
                    assert!(again.statements_lost >= first.statements_lost, "{what}: forgotten");
                    assert!(again.statements_lost || missing.is_empty(), "{what}: {missing:?}, {again:?}");
                    // the index that knew them goes
                    ceg_store::files::Files::delete(&files, "index").unwrap();
                }
                let (again, missing) = look(&files, &file, &places).unwrap();
                assert!(again.statements_lost || missing.is_empty(), "{what}: {missing:?}, {again:?}");
            }
        }
        println!(
            "closed {close}, index {index}: {disks} disks, {lost} with a statement gone, {whole} that say so and have all, \
             {only_damaged} with damage that takes none"
        );
        assert!(lost > if index { 5 } else { 100 } && only_damaged > if index { 5 } else { 50 });
    };
    std::thread::scope(|scope| {
        for (close, index) in [(true, true), (true, false), (false, false)] {
            scope.spawn(move || case(close, index));
        }
    });
}

/// An index knows the ids of what a lost segment had. One that is made again, here for a new rule, does not.
#[test]
fn a_new_rule_does_not_take_the_lost_statements_along() {
    let mut disk = statements(true);
    disk.0.remove("log-00000002");
    let files = SimFiles::from_disk(disk, false);
    let there = |version, lost| {
        let (s, opening) = open_as(&files, version, settings()).unwrap();
        assert_eq!((opening.statements_lost, opening.facts_lost), (lost, false));
        let n = (0..40).filter(|n| s.statement(&id(100 + n)).unwrap().is_some()).count();
        s.close().unwrap();
        n
    };
    assert_eq!(there(1, false), 40);
    let left = there(2, true);
    assert!(left < 37 && there(2, true) == left && there(1, true) == left);
}

/// A close, a flush and the smaller call each leave the word safe that says how far the logs were confirmed: no power cut after
/// it takes anything of that. A change alone does not.
#[test]
fn a_close_says_how_far_the_logs_go() {
    for how in ["close", "flush", "note_the_end", "nothing"] {
        let files = SimFiles::new();
        let (s, _) = open_as(&files, 1, settings()).unwrap();
        s.change(&[change(b"key", Some(b"value"))]).unwrap();
        let store = match how {
            "close" => {
                s.close().unwrap();
                None
            }
            "flush" => {
                s.flush().unwrap();
                Some(s)
            }
            "note_the_end" => {
                s.note_the_end().unwrap();
                Some(s)
            }
            _ => Some(s),
        };
        let (record, now) = (files.record(), files.disk().0["confirmed"].clone());
        let safe = (0..12).all(|v| {
            let disk = record.disk(record.len(), v, &mut ceg_store::sim::Rng(v));
            disk.0.get("confirmed") == Some(&now)
        });
        // three times the same word for each log
        let all_say_it =
            now.chunks(512).map(|w| &w[..32]).collect::<Vec<_>>().chunks(3).all(|w| w[0] == w[1] && w[1] == w[2]);
        assert_eq!((safe, all_say_it), (how != "nothing", how != "nothing"), "{how}");
        drop(store);
    }
}

/// The last word on a fact is lost, and the index with it. An older value in the log says so, and from then on the fact is in
/// the lists and reads "damaged", at every open: it does not look as if it had never been there. A new value or a
/// deletion makes it good. Of a piece it is not known whether it was finished: its file stays.
#[test]
fn a_fact_that_was_lost_with_the_index_keeps_its_name() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    (0..6).for_each(|n| s.change(&[change(&[n], Some(&[1; 400]))]).unwrap());
    let mut w = s.begin_piece(&id(3), 5).unwrap();
    w.write(b"piece").unwrap();
    let old = segments(&files);
    (6..20).for_each(|n| s.change(&[change(&[n], Some(&[1; 400]))]).unwrap());
    let from = segments(&files);
    (0..6).for_each(|n| s.change(&[change(&[n], Some(&[2; 400]))]).unwrap());
    let _ = s.finish_piece(&mut w);
    drop(w);
    drop(s);
    let mut disk = files.disk();
    let lost: Vec<String> = segments(&files).into_iter().filter(|n| !from.contains(n)).collect();
    assert!(old.len() < from.len() && !lost.is_empty(), "{old:?} {from:?} {lost:?}");
    disk.0.retain(|n, _| n != "index" && !lost.contains(n));
    let bytes = disk.0.keys().filter(|n| n.starts_with("bytes/")).count();
    let files = SimFiles::from_disk(disk, false);
    let look = |rule| {
        let (s, opening) = open_as(&files, rule, settings()).unwrap();
        assert!(opening.facts_lost, "{opening:?}");
        assert_eq!(files.disk().0.keys().filter(|n| n.starts_with("bytes/")).count(), bytes, "a file is gone");
        (facts(&s).iter().filter(|(_, v)| v.is_none()).count(), s)
    };
    let (named, _) = look(1);
    assert!(named > 2, "{named}");
    // with the index that was made, for a new rule, and with none again
    assert_eq!((look(1).0, look(2).0), (named, named));
    ceg_store::files::Files::delete(&files, "index").unwrap();
    let (again, s) = look(1);
    assert_eq!(again, named);
    let keys: Vec<Vec<u8>> = facts(&s).into_iter().filter(|(_, v)| v.is_none()).map(|(k, _)| k).collect();
    s.change(&[change(&keys[0], Some(b"new")), change(&keys[1], None)]).unwrap();
    s.close().unwrap();
    ceg_store::files::Files::delete(&files, "index").unwrap();
    let (left, s) = look(1);
    assert_eq!(left, named - 2);
    assert!(s.fact(1, &keys[0]).unwrap().unwrap() == b"new" && s.fact(1, &keys[1]).unwrap().is_none());
    assert!(s.check().unwrap().found_nothing());
}

fn segments(files: &SimFiles) -> Vec<String> {
    files.disk().0.keys().filter(|n| n.starts_with("own-0")).cloned().collect()
}

/// A statement that is damaged or gone is a loss until it is put again, and one that was erased since is none.
#[test]
fn what_was_put_again_or_erased_is_no_loss() {
    let mut disk = statements(true);
    disk.0.remove("log-00000002");
    let files = SimFiles::from_disk(disk, false);
    let (s, opening) = open(&files).unwrap();
    all_losses(&s, &files, &opening);
    let lost = |s: &Sim| s.losses().unwrap().statements.iter().map(|h| h.statement).collect::<Vec<_>>();
    let before = lost(&s);
    assert!(before.len() > 3);
    let n = (0..40).find(|n| id(100 + n) == before[0]).unwrap();
    s.put(&[numbered(n)]).unwrap();
    assert_eq!(lost(&s), before[1..]);
    s.erase(&id(n + 1)).unwrap();
    assert_eq!(lost(&s), before[2..]);
    assert!(!s.losses().unwrap().damage.is_empty(), "the place is still damaged");
}

/// The same loss is one, however often it is found and whatever becomes of the index. The next one counts more.
#[test]
fn a_second_loss_is_told_apart_from_the_first() {
    let gone = |files: &SimFiles, name: &str| ceg_store::files::Files::delete(files, name).unwrap();
    let (disk, ..) = filled(settings(), true);
    let files = SimFiles::from_disk(disk, false);
    // so that there are statements to lose, too
    let (s, _) = open(&files).unwrap();
    (0..40).for_each(|n| _ = s.put(&[numbered(n + 10)]).unwrap());
    s.close().unwrap();
    let counts = |rule| open_as(&files, rule, settings()).unwrap().1.counts;
    assert_eq!(counts(1), Default::default());
    // as often as it likes: the index goes, there is a new rule, nothing happens
    let stays = || {
        let now = counts(1);
        for rule in [1, 2, 2, 1] {
            assert_eq!(counts(rule), now);
            gone(&files, "index");
            assert_eq!(counts(rule), now);
        }
        now
    };
    let own = segments(&files);
    let mut seen = stays();
    let statements: Vec<String> = files.disk().0.keys().filter(|n| n.starts_with("log-0")).cloned().collect();
    for n in [1, 2] {
        gone(&files, "index");
        gone(&files, &own[n]);
        let now = stays();
        assert!(now.facts > seen.facts && now.statements == seen.statements, "{seen:?} {now:?}");
        gone(&files, &statements[n]);
        gone(&files, "index");
        seen = stays();
        assert!(seen.statements > now.statements && seen.facts == now.facts, "{now:?} {seen:?}");
    }
}

/// What a tidying gave up only the index names. It is lost when that goes, each time once.
#[test]
fn names_that_go_with_the_index_count() {
    let (disk, ..) = filled(settings(), true);
    let files = SimFiles::from_disk(disk, false);
    let mut seen = 0;
    for _ in 0..2 {
        let first = segments(&files)[0].clone();
        ceg_store::files::Files::delete(&files, &first).unwrap();
        let (s, opening) = open(&files).unwrap();
        assert_eq!(opening.counts.facts, seen, "the index has the names");
        while segments(&files)[0] == first || s.losses().unwrap().damage.iter().any(|d| d.file == first) {
            s.tidy_facts(true).unwrap();
        }
        s.close().unwrap();
        assert_eq!(open(&files).unwrap().1.counts.facts, seen);
        ceg_store::files::Files::delete(&files, "index").unwrap();
        let now = open(&files).unwrap().1.counts.facts;
        assert!(now > seen, "{now} after {seen}");
        ceg_store::files::Files::delete(&files, "index").unwrap();
        assert_eq!(open(&files).unwrap().1.counts.facts, now);
        seen = now;
    }
}

/// The last mark that is written, and the first that is not: the number stays, and the loss is still told.
#[test]
fn after_so_many_losses_none_is_counted() {
    const MOST: usize = 131_069;
    for (had, counted) in [(MOST - 1, MOST), (MOST, MOST)] {
        let (mut disk, ..) = filled(settings(), true);
        disk.0.retain(|n, _| n != "index");
        let mut file = b"records are lost; where:".to_vec();
        (0..had as u64).for_each(|n| file.extend((n + 1).to_le_bytes()));
        disk.0.insert("facts-lost".into(), Arc::new(file));
        let files = SimFiles::from_disk(disk, false);
        assert_eq!(open(&files).unwrap().1.counts.facts, had);
        ceg_store::files::Files::delete(&files, "index").unwrap();
        ceg_store::files::Files::delete(&files, &segments(&files)[1]).unwrap();
        for _ in 0..2 {
            let (s, opening) = open(&files).unwrap();
            assert!(opening.facts_lost && opening.counts.facts == counted, "{:?}", opening.counts);
            assert!(s.losses().unwrap().damage.iter().any(|d| d.kind == Harm::Segment));
            assert_eq!(files.disk().0["facts-lost"].len(), 24 + 8 * counted);
        }
    }
}

/// A note that says how far a log goes is written anew when it is lost. Lost again, it takes the word of something else with
/// it, so that is another loss, and the next opens do not count it once more.
#[test]
fn a_note_that_is_lost_twice_counts_twice() {
    let (disk, ..) = filled(settings(), true);
    for note in ["newest-own", "confirmed"] {
        let files = SimFiles::from_disk(disk.clone(), false);
        let counts = || {
            let (s, opening) = open(&files).unwrap();
            s.close().unwrap();
            opening.counts.facts
        };
        let mut seen = counts();
        assert_eq!(seen, 0);
        for _ in 0..3 {
            files.damage(note, 0, 3);
            let len = files.disk().0[note].len();
            (0..len as u64).step_by(16).for_each(|at| _ = files.damage(note, at + 1, 3));
            if note == "confirmed" {
                // one that covers all of the log says it too
                ceg_store::files::Files::delete(&files, "index").unwrap();
            }
            let now = counts();
            assert!(now > seen, "{note}: {now} after {seen}");
            assert_eq!((counts(), counts()), (now, now), "{note}");
            seen = now;
        }
    }
}

/// A log that was lost whole is told of at every open until that is judged, and counts once. The new one lost too is another
/// loss, whether the first was judged or not.
#[test]
fn a_log_that_is_lost_whole_twice_counts_twice() {
    for judged in [false, true] {
        let (disk, ..) = filled(settings(), true);
        let files = SimFiles::from_disk(disk, false);
        let mut anew = settings();
        anew.log.begin_lost_anew = true;
        let mut seen = 0;
        for salt in 21..24 {
            for name in segments(&files) {
                ceg_store::files::Files::delete(&files, &name).unwrap();
            }
            anew.log.salt = Some(salt);
            let mut found = vec![];
            for index in [true, true, false, false] {
                if !index {
                    ceg_store::files::Files::delete(&files, "index").unwrap();
                }
                let (s, opening) = open_as(&files, 1, anew).unwrap();
                assert!(opening.damage.iter().any(|d| d.kind == Harm::BegunAnew), "{opening:?}");
                s.change(&[change(b"after", Some(&[index as u8]))]).unwrap();
                s.close().unwrap();
                found.push(opening.counts.facts);
            }
            assert!(found[0] > seen, "{found:?} after {seen}");
            // the names that went with the index may count more, once
            assert_eq!(found[0], found[1]);
            assert_eq!(found[2], found[3]);
            seen = found[3];
            if judged {
                let (s, _) = open_as(&files, 1, anew).unwrap();
                s.remove_aside(Which::Facts).unwrap();
                s.close().unwrap();
                let (_, opening) = open_as(&files, 1, anew).unwrap();
                assert!(opening.damage.iter().all(|d| d.kind != Harm::BegunAnew) && opening.counts.facts == seen);
            }
        }
    }
}

/// Whoever judges the loss of a log has heard of it: no later open tells it, also if the host wrote nothing and closed nothing.
#[test]
fn a_loss_that_was_judged_is_told_no_more() {
    let told = |o: &Opening| o.damage.iter().any(|d| d.kind == Harm::BegunAnew);
    for (which, begins) in [(Which::Statements, "log-"), (Which::Facts, "own-")] {
        for closed in [false, true] {
            let (disk, ..) = filled(settings(), true);
            let files = SimFiles::from_disk(disk, false);
            let mut anew = settings();
            anew.log.begin_lost_anew = true;
            for name in files.disk().0.keys().filter(|n| n.starts_with(begins)) {
                ceg_store::files::Files::delete(&files, name).unwrap();
            }
            for _ in 0..3 {
                let (_, opening) = open_as(&files, 1, anew).unwrap();
                assert!(told(&opening), "{begins}: {opening:?}");
            }
            let (s, _) = open_as(&files, 1, anew).unwrap();
            s.remove_aside(which).unwrap();
            if closed {
                s.close().unwrap();
            }
            let (_, opening) = open_as(&files, 1, anew).unwrap();
            assert!(!told(&opening), "{begins}, closed: {closed}: {opening:?}");
        }
    }
}

/// A commit that cannot write how far the log is confirmed is safe, and the door for losses says so until it is written.
#[test]
fn a_word_that_was_missed_is_told() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    s.change(&[change(b"a", Some(b"v"))]).unwrap();
    assert_eq!(s.losses().unwrap(), Default::default());
    // the write and the sync of the commit, and then this
    files.fail_at(files.operations() + 2, Fault::ShortWrite);
    s.change(&[change(b"b", Some(b"v"))]).unwrap();
    let found = s.losses().unwrap();
    assert!(found.words_missed == 1 && !found.facts_lost && found.damage.is_empty(), "{found:?}");
    s.note_the_end().unwrap();
    assert_eq!(s.losses().unwrap(), Default::default());
}

/// The store's own index counts as its own whichever of the files are lost that say which log it is of, all of them too. The
/// facts begin far behind their first segment, so without the notes nobody finds them quickly.
#[test]
fn its_own_index_is_never_another_ones() {
    let (disk, ..) = filled(settings(), true);
    let files = SimFiles::from_disk(disk, false);
    let (s, _) = open(&files).unwrap();
    while !segments(&files)[0].ends_with("30") {
        s.change(&[change(&[9; 5], Some(&[1; 300]))]).unwrap();
        s.flush().unwrap();
        s.tidy_facts(false).unwrap();
    }
    s.close().unwrap();
    let disk = files.disk();
    let all = ["log-0", "own-first", "own-0", "confirmed", "newest-own", "newest-log", "index"];
    let mut anew = settings();
    (anew.log.begin_lost_anew, anew.log.salt) = (true, Some(8));
    let mut silent = vec![];
    for set in 0..1u32 << all.len() {
        let gone: Vec<_> = (0..all.len()).filter(|i| set >> i & 1 == 1).map(|i| all[i]).collect();
        let mut disk = disk.clone();
        disk.0.retain(|n, _| !gone.iter().any(|g| n.starts_with(g)));
        let files = SimFiles::from_disk(disk, false);
        let (_, opening) = open_as(&files, 1, anew).unwrap();
        assert_eq!(opening.index_broke, None, "{gone:?}");
        if gone.contains(&"own-0") && !opening.facts_lost {
            silent.push(gone);
        }
    }
    // The folder is empty: known, and no more than this one.
    assert_eq!(silent, [all.to_vec()]);
}

/// The files of the facts are there and begin at the 30th; the statements and all that says where the facts begin are gone. That
/// is no new store: it does not open by itself, and told to go on it has the facts. An index of another store in its folder is
/// known for that.
#[test]
fn whole_facts_and_nothing_that_names_them() {
    let (disk, ..) = filled(settings(), true);
    let files = SimFiles::from_disk(disk, false);
    let (s, _) = open(&files).unwrap();
    while segments_of(&files)[0] < 30 {
        s.change(&[change(&[9; 5], Some(&[1; 300]))]).unwrap();
        s.flush().unwrap();
        s.tidy_facts(false).unwrap();
    }
    s.close().unwrap();
    let whole = files.disk();
    let other = {
        let files = SimFiles::new();
        let mut set = settings();
        set.log.salt = Some(99);
        let (s, _) = open_as(&files, 1, set).unwrap();
        for n in 0..9u8 {
            s.change(&[change(&[b'o', n], Some(&[n; 300]))]).unwrap();
        }
        s.close().unwrap();
        files.disk().0["index"].clone()
    };
    let mut anew = settings();
    (anew.log.begin_lost_anew, anew.log.salt) = (true, Some(8));
    for newest in [true, false] {
        for index in [None, Some(&other)] {
            let what = format!("newest-log there {newest}, an index of another store {}", index.is_some());
            let mut disk = whole.clone();
            let gone = ["log-", "own-first", "confirmed", "newest-own", "index", "closed", "facts-", "statements-"];
            disk.0.retain(|n, _| !gone.iter().any(|g| n.starts_with(g)) && (newest || n != "newest-log"));
            disk.0.extend(index.map(|b| ("index".to_owned(), b.clone())));
            let files = SimFiles::from_disk(disk, false);
            assert!(matches!(open(&files).map(drop), Err(Error::Lost { .. })), "{what}");
            let (s, opening) = open_as(&files, 1, anew).unwrap();
            assert_eq!(opening.index_broke == Some(Broke::OtherLog), index.is_some(), "{what}: {opening:?}");
            assert!(opening.statements_lost && !opening.damage.is_empty(), "{what}: {opening:?}");
            assert_eq!(s.fact(1, &[9; 5]).unwrap().unwrap(), [1; 300], "{what}");
            assert!((0..9u8).all(|n| s.fact(1, &[b'o', n]).unwrap().is_none()), "{what}: a name of the other store");
        }
    }
}

/// All that is left is the note of the statements' newest segment, the first or a later one. There were facts too then, and the
/// loss of both is told.
#[test]
fn the_note_of_the_statements_says_that_the_facts_are_gone() {
    let mut anew = settings();
    (anew.log.begin_lost_anew, anew.log.salt) = (true, Some(8));
    let (one, more) = (filled(settings(), true).0, statements(true));
    assert!(!one.0.contains_key("log-00000002") && more.0.contains_key("log-00000002"));
    for mut disk in [one, more] {
        disk.0.retain(|n, _| n == "newest-log");
        assert_eq!(disk.0.len(), 1);
        let files = SimFiles::from_disk(disk, false);
        assert!(matches!(open(&files).map(drop), Err(Error::Lost { .. })));
        let (_, opening) = open_as(&files, 1, anew).unwrap();
        assert!(opening.statements_lost && opening.facts_lost, "{opening:?}");
    }
}

fn segments_of(files: &SimFiles) -> Vec<u32> {
    files.disk().0.keys().filter_map(|n| n.strip_prefix("own-0")?.parse().ok()).collect()
}

/// Only one file is left of a store that was used, and it says so: the store does not open as a new one. Told to go on, it says
/// that both logs were lost, now and later, and counts that once. An empty one says nothing.
#[test]
fn a_note_is_all_that_is_left() {
    let mut note = b"records are lost; where:".to_vec();
    note.extend(77u64.to_le_bytes());
    for (name, bytes) in [("facts-lost", note.clone()), ("facts-indexed", note.clone()), ("statements-lost", note)] {
        let left = |bytes: Vec<u8>| {
            let mut disk = Disk::default();
            disk.0.insert(name.into(), Arc::new(bytes));
            SimFiles::from_disk(disk, false)
        };
        let files = left(bytes.clone());
        for _ in 0..2 {
            assert!(matches!(open(&files).map(drop), Err(Error::Lost { .. })), "{name}");
        }
        assert!(files.disk().0[name][..] == bytes[..], "{name}: it is as it was");
        let mut anew = settings();
        anew.log.begin_lost_anew = true;
        let mut counts = None;
        for time in 0..3 {
            // it was judged once, so it opens without that word
            let (s, opening) = open_as(&files, 1, if time == 0 { anew } else { settings() }).unwrap();
            let lost = opening.damage.iter().filter(|d| d.kind == Harm::BegunAnew).count();
            assert_eq!(
                (lost, opening.facts_lost, opening.statements_lost),
                (2, true, true),
                "{name}, {time}: {opening:?}"
            );
            assert_eq!(*counts.get_or_insert(opening.counts), opening.counts, "{name}, {time}");
            s.change(&[change(b"new", Some(&[time]))]).unwrap();
            s.close().unwrap();
        }
        assert!(open(&left(vec![])).unwrap().1.damage.is_empty(), "{name}: an empty one");
    }
}
