//! An index of this very store, but of another time: a folder that was copied file by file from a running node, or an index
//! put back from a backup. The log of one step with the index of another.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    sim::{Disk, SimFiles},
    store::{Broke, Text},
    types::Put,
    Error,
};
use std::{collections::BTreeSet, sync::Arc};
use store_common::*;

/// What is wrong with the store on this disk, and whether its open told of anything. Why the index broke. And whether it names
/// something that was removed since the index was written (`removed` says of what that is so): the log can have tidied away the
/// removal, and then such a name reads "damaged".
fn wrong(files: &SimFiles, removed: &dyn Fn(&[u8]) -> bool) -> (Option<(String, bool)>, Option<Broke>, bool) {
    let (s, opening) = match open(files) {
        Ok(it) => it,
        Err(e) => return (Some((format!("does not open: {e}"), false)), None, false),
    };
    let held = s.feed(0, usize::MAX).unwrap();
    let damaged = held.iter().filter(|h| !s.read(h).is_ok_and(|v| v.text != Text::Damaged)).count();
    let right = index_is_right(&s, files.disk(), settings()).unwrap();
    let told = opening.index_made_again || opening.index_broke.is_some() || !opening.damage.is_empty();
    // where the index was newer than the log it knows names of facts that the log has not: these are told of, and read "damaged"
    let more = if right { None } else { all_but_lost_names(&s, files) };
    // the open says how many such names there are, whether each was lost or removed
    let said =
        more.as_ref().map_or(!right, |names| names.len() == opening.facts_named) || opening.facts_named == 0 && right;
    let of_before = !opening.facts_lost && more.as_ref().is_some_and(|names| names.iter().all(|n| removed(n)));
    let right = right || of_before || opening.facts_lost && more.is_some();
    let wrong = (damaged, right, said) != (0, true, true);
    let what = wrong.then(|| {
        (format!("{damaged} of {} read damaged, index right: {right}, {} named", held.len(), opening.facts_named), told)
    });
    assert!(opening.index_made_again || opening.index_broke != Some(Broke::Older), "older, and not made again");
    (what, opening.index_broke, of_before)
}

/// All is as without the index, but that more facts are named, each of which reads "damaged": these.
fn all_but_lost_names(s: &Sim, files: &SimFiles) -> Option<Vec<Vec<u8>>> {
    let (without, _) = open(&without_index(files.disk())).unwrap();
    // the last lines are the facts of each space, and the pieces
    let rest = |s: &Sim| {
        let all = lists(s).unwrap();
        let lines: Vec<String> = all.lines().map(str::to_owned).collect();
        lines[..lines.len() - SPACES.len() - 1].to_vec()
    };
    let named = |s: &Sim| -> BTreeSet<(u16, Vec<u8>)> {
        SPACES.iter().flat_map(|sp| s.facts(*sp, &[], usize::MAX).unwrap().into_iter().map(|k| (*sp, k))).collect()
    };
    let pieces = |s: &Sim| s.pieces(&[0; 32], usize::MAX).unwrap().into_iter().collect::<BTreeSet<_>>();
    let (with, less) = (named(s), named(&without));
    let (more, fewer) = (pieces(s), pieces(&without));
    let is = rest(s) == rest(&without)
        && content(s).unwrap() == content(&without).unwrap()
        && less.is_subset(&with)
        && fewer.is_subset(&more)
        && with.difference(&less).all(|(space, key)| matches!(s.fact(*space, key), Err(Error::Damaged { .. })))
        && more.difference(&fewer).all(|p| matches!(s.read_piece(p, 0, usize::MAX), Err(Error::Damaged { .. })));
    let facts = with.difference(&less).map(|(space, key)| fact_name(*space, key));
    is.then(|| facts.chain(more.difference(&fewer).map(piece_name)).collect())
}

/// The store at work, where much is erased and tidied, so that a segment is tidied more than once.
fn work(files: &SimFiles, seed: u64, steps: u64, mut each: impl FnMut(Names)) {
    let mut run = Run::new(files, seed, settings(), None).unwrap();
    for n in 0..steps {
        run.step().unwrap();
        run.kind(Kind::Erase).unwrap();
        for segment in 1..12 {
            if (n * 7 + segment * 3 + seed).is_multiple_of(2 + seed % 6) && (!seed.is_multiple_of(4) || n % 5 == 4) {
                // one that is in use, or not there
                _ = run.store().tidy(segment as u32);
            }
        }
        each(run.truth.names());
    }
}

#[test]
fn an_index_of_another_time() {
    let (mut older, mut newer, mut told, mut said, mut named) = (0, 0, 0, 0, 0);
    let mut found = vec![];
    // in a plain run those that show both ways in which it was wrong
    let all = 1..=env("SEEDS", 0);
    for seed in all.chain([5, 8].into_iter().filter(|_| std::env::var("SEEDS").is_err())) {
        let files = SimFiles::new();
        // what there is at each step, and what there was until then
        let (mut steps, mut now, mut ever) = (vec![], vec![], vec![Names::new()]);
        work(&files, seed, env("STEPS", 60), |names| {
            steps.push(files.disk());
            let mut all = ever[ever.len() - 1].clone();
            all.extend(names.clone());
            ever.push(all);
            now.push(names);
        });
        for (l, log) in steps.iter().enumerate() {
            // with its own index it is not older
            assert_eq!(
                wrong(&SimFiles::from_disk(log.clone(), false), &|_| false),
                (None, None, false),
                "seed {seed}, step {l}"
            );
            for (i, index) in
                steps.iter().enumerate().filter(|(i, _)| *i != l && (i * 7 + l) % env("EACH", 3) as usize == 0)
            {
                let mut disk = log.clone();
                let Some(b) = index.0.get("index") else {
                    continue;
                };
                disk.0.insert("index".into(), b.clone());
                let files = SimFiles::from_disk(disk, false);
                *if i < l { &mut older } else { &mut newer } += 1;
                let removed = |n: &[u8]| i < l && ever[i + 1].contains_key(n) && !now[l].contains_key(n);
                let (what, broke, of_before) = wrong(&files, &removed);
                named += u64::from(of_before);
                if broke == Some(Broke::Older) {
                    assert!(i < l, "log {l}, index {i}: it is not older");
                    said += 1;
                }
                match what {
                    Some((_, true)) => told += 1,
                    Some((what, false)) => found.push(format!("seed {seed}, log {l}, index {i}: {what}")),
                    None => {}
                }
            }
        }
    }
    println!(
        "{older} with an older index, {newer} with a newer one; {told} not as the log and told of; {} WITHOUT A WORD",
        found.len()
    );
    println!("{named} name something that was removed since");
    println!("{said} were made again, and the open says that they are older");
    assert!(older > 300 && newer > 300 && said > 200, "{older}, {newer}, {said}");
    found.iter().take(40).for_each(|f| println!("  {f}"));
    assert!(found.is_empty());
    // a word is no excuse: whatever index was there, each open tells and is right
    assert_eq!(told, 0, "not as the log");
    // 34 to 176 of 1,180 under sixteen shifts
    assert!(named <= older / 4, "{named}");
}

/// The last record before the end of the last commit of a segment: its kind, and the segment that it is about if it is a word.
fn last_word(file: &[u8]) -> Option<u32> {
    let (mut at, mut all) = (1024, vec![]);
    while let Some(&[0xCE, kind, _, _, a, b, c, d]) = file.get(at..at + 8) {
        all.push((at, kind));
        at += u32::from_le_bytes([a, b, c, d]) as usize;
    }
    let [.., (at, 6), (_, 7)] = all[..] else {
        return None;
    };
    Some(u32::from_le_bytes(file[at + 40..at + 44].try_into().unwrap()))
}

/// The word that a segment was tidied stays when the segment it is in is tidied. So the last commit before an empty segment can
/// be such a word, of an earlier time, while the same segment is being tidied once more: two files of it are there. An
/// open finishes the last commit, and it must take the right one of the two files.
#[test]
fn an_old_word_does_not_choose_the_file() {
    (1..=2).for_each(tidied_once_more);
}

fn tidied_once_more(times: u64) {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let put = |n: u64, len: usize| {
        let bytes = statement(&[], &[1], 1, 1, &vec![n as u8; len]);
        s.put(&[Put { statement: id(n), row: id(n), first_held: n, bytes: &bytes }]).unwrap();
    };
    // the first segment, and one behind it with something to erase
    (1..=5).for_each(|n| put(n, 1200));
    assert_eq!(s.segments(), 2);
    put(6, 700);
    s.erase(&id(1)).unwrap();
    assert!(s.tidy(1).unwrap());
    // the word is the last commit of the second one, for this one does not fit behind it
    put(7, 5000);
    let segment = |n: &str| files.disk().0.iter().find(|(name, _)| name.starts_with(n)).unwrap().1.clone();
    assert_eq!(last_word(&segment("log-00000002")), Some(1));
    s.erase(&id(6)).unwrap();
    assert!(s.tidy(2).unwrap());
    assert_eq!(last_word(&segment("log-00000002")), Some(1), "the word was not kept");
    // The first one once more, or twice: the word is of the first time, and the files of the first and of the third time have
    // the same name.
    for n in 2..=times {
        s.erase(&id(n)).unwrap();
        assert!(s.tidy(1).unwrap());
    }
    s.erase(&id(times + 1)).unwrap();
    let (before, from) = (files.disk(), files.operations() as usize);
    assert!(s.tidy(1).unwrap());
    let record = files.record();

    let empty_behind_the_word = |mut disk: Disk| {
        disk.0.retain(|n, _| n != "index" && n != "confirmed" && !n.starts_with("newest") && n[..] != *"log-00000004");
        Arc::make_mut(disk.0.get_mut("log-00000003").unwrap()).truncate(1024);
        SimFiles::from_disk(disk, false)
    };
    let shown = |files: &SimFiles| content(&open(files).unwrap().0).unwrap();
    let right = shown(&empty_behind_the_word(before));
    assert!(right.len() >= 6);
    let (mut both, mut lost) = (0, 0);
    for after in from..record.len() {
        for variant in 0..4 {
            let disk = record.disk(after, variant, &mut seeded(variant));
            lost += u32::from(disk.0 != record.disk(after, 1, &mut seeded(1)).0);
            let there = |n: &str| disk.0.get(n).is_some_and(|b| !b.is_empty());
            // the word of this tidying is behind, and goes with what is behind: then one file alone may be left
            if there("log-00000001") && there("log-00000001-b") {
                both += 1;
            }
            let files = empty_behind_the_word(disk);
            assert!(shown(&files) == right, "tidied {times} times before, after {after}, variant {variant}");
            assert!(
                shown(&files) == right,
                "tidied {times} times before, after {after}, variant {variant}, the second open"
            );
        }
    }
    println!("tidied {times} times before: {both} disks with two files of the segment, {lost} cuts lost something");
    assert!(both > 20 && lost > 10, "{both}, {lost}");
}
