//! What a backup program makes that copies a folder file by file while the store works on: files of different moments in
//! one folder. The store cannot know what was meant, but it must not be wrong without a word.
//!
//! `SEEDS=24 cargo test --release --test proof_copied -- --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    sim::{Disk, SimFiles},
    store::Text,
    Error,
};
use std::collections::{BTreeMap, BTreeSet};
use store_common::*;

const STEPS: usize = 60;

/// The disk and the truth after each step of a workload.
fn all_moments(seed: u64) -> Vec<(Disk, Names)> {
    let files = SimFiles::new();
    let mut run = Run::new(&files, seed, settings(), None).unwrap();
    let mut all = vec![(files.disk(), run.truth.names())];
    for _ in 0..STEPS {
        run.step().unwrap();
        all.push((files.disk(), run.truth.names()));
    }
    all
}

/// How an open of a folder that is not as it ever was can go.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum How {
    /// Everything is as at one of the moments that the files are of, or the open told of something.
    Fine,
    /// The open told of nothing, and something reads "damaged", or the check finds the index wrong.
    ToldOnlyWhenAsked,
    /// The open told of nothing, and something is not found, or is something that it never was, or is back.
    Silent,
}

/// Every list gives what it gives without the index, wherever the statements lie. It may name more facts and pieces, for the
/// index can know some that the log has no more: each of those reads "damaged".
fn lists_are_right(s: &Sim, copy: Disk, reads_damaged: &dyn Fn(&[u8]) -> bool) -> bool {
    // what opens with an index opens without
    let (without, _) = open(&without_index(copy)).unwrap();
    // the last lines are the facts of each space, and the pieces
    let rest = |s: &Sim| -> Vec<String> {
        let all = lists(s).unwrap();
        let lines: Vec<&str> = all.lines().collect();
        let no_place = |l: &&str| match (l.find("at: At {"), l.find("}, erased")) {
            (Some(a), Some(b)) => format!("{}{}", &l[..a], &l[b..]),
            _ => l.to_string(),
        };
        lines[..lines.len() - SPACES.len() - 1].iter().map(no_place).collect()
    };
    let named = |s: &Sim| -> BTreeSet<Vec<u8>> {
        let facts =
            SPACES.iter().flat_map(|sp| s.facts(*sp, &[], usize::MAX).unwrap().into_iter().map(|k| fact_name(*sp, &k)));
        facts.chain(s.pieces(&[0; 32], usize::MAX).unwrap().iter().map(piece_name)).collect()
    };
    let (with, less) = (named(s), named(&without));
    rest(s) == rest(&without) && less.is_subset(&with) && with.difference(&less).all(|n| reads_damaged(n))
}

/// What an open of this folder makes of it, by the truth of the moments that its files are of.
fn judge(disk: Disk, moments: &[&Names]) -> (String, How) {
    let copy = disk.clone();
    let (s, o) = match open(&SimFiles::from_disk(disk, false)) {
        // it says that a log is lost or damaged, and serves nothing
        Err(e @ (Error::Lost { .. } | Error::Damaged { .. })) => return (format!("does not open: {e}"), How::Fine),
        Err(e) => panic!("does not open: {e}"),
        Ok(is) => is,
    };
    // `Opening::statements_lost`, which part of the branches do not have yet
    let statements = format!("{o:?}").contains("statements_lost: true");
    // that an index was of no use is no word about the log: it is made again, and then all has to be right
    let told = !o.damage.is_empty() || o.facts_lost || statements;
    let (Ok(is), Ok(_)) = (content(&s), lists(&s)) else {
        return (format!("told {told}, asking fails"), if told { How::Fine } else { How::ToldOnlyWhenAsked });
    };
    let reads_damaged = |name: &[u8]| match name[0] {
        b'r' => {
            let voice = s.statement(&name[1..].try_into().unwrap());
            matches!(voice, Ok(Some(v)) if v.text == Text::Damaged)
        }
        b'f' => {
            matches!(s.fact(u16::from_be_bytes([name[1], name[2]]), &name[3..]), Err(Error::Damaged { .. }))
        }
        _ => matches!(s.read_piece(&name[1..].try_into().unwrap(), 0, usize::MAX), Err(Error::Damaged { .. })),
    };
    let names: BTreeSet<_> = moments.iter().flat_map(|m| m.keys()).chain(is.keys()).collect();
    let other = names.into_iter().filter(|n| !moments.iter().any(|m| m.get(*n) == is.get(*n)));
    let (damaged, gone): (Vec<_>, Vec<_>) = other.partition(|n| reads_damaged(n));
    let index_right = s.check().is_ok_and(|c| c.found_nothing());
    let lists_right = told || lists_are_right(&s, copy, &reads_damaged);
    // a word about one log is none about the other
    let silent = gone.iter().filter(|n| !if n[0] == b'r' { statements } else { o.facts_lost }).count();
    // and an index that was made again has no part in it
    assert!(index_right || !o.index_made_again, "made again, and wrong: {o:?}");
    let how = match (told, silent == 0 && lists_right, damaged.is_empty() && index_right) {
        (_, false, _) => How::Silent,
        (false, true, false) => How::ToldOnlyWhenAsked,
        _ => How::Fine,
    };
    let (damaged, gone) = (!damaged.is_empty(), !gone.is_empty());
    let made = o.index_made_again;
    (format!("told {told}, index made again {made}: something reads damaged {damaged}, is gone or other {gone}, index right {index_right}, lists right {lists_right}"), how)
}

/// What came of how many folders, and where it was not fine.
#[derive(Default)]
struct Tally(BTreeMap<String, (u64, String)>, BTreeMap<How, Vec<String>>);

impl Tally {
    fn add(&mut self, (what, how): (String, How), place: impl Fn() -> String) {
        self.1.entry(how).or_default().push(place());
        self.0.entry(what).or_insert_with(|| (0, place())).0 += 1;
    }
    /// How many are told of only when asked, and how many never.
    fn end(self, least: usize) -> (usize, usize) {
        self.0.iter().for_each(|(what, (n, first))| println!("{n:6} {what} | first: {first}"));
        let of = |how| self.1.get(&how).map_or(&[][..], |v| v);
        let (asked, silent) = (of(How::ToldOnlyWhenAsked), of(How::Silent));
        let all = self.1.values().map(Vec::len).sum::<usize>();
        println!("{all} folders; told only when asked: {} {:?}", asked.len(), &asked[..asked.len().min(4)]);
        println!("  never told: {} {:?}", silent.len(), &silent[..silent.len().min(4)]);
        assert!(all >= least);
        (asked.len(), silent.len())
    }
}

/// The index of another moment beside the log. Its salt is right.
#[test]
fn an_index_of_another_moment() {
    let mut tally = Tally::default();
    for seed in 901..901 + env("SEEDS", 1) {
        let all = all_moments(seed);
        for log in (2..=STEPS).step_by(3) {
            for of in (1..=STEPS).step_by(2) {
                let mut disk = all[log].0.clone();
                disk.0.insert("index".into(), all[of].0 .0["index"].clone());
                tally.add(judge(disk, &[&all[log].1]), || format!("seed {seed}, log {log}, index {of}"));
            }
        }
    }
    assert_eq!(tally.end(500), (0, 0), "told only when asked, and never told");
}

/// Every file of another moment: the store does a step after every so many files that are copied. The names are listed when
/// the copy begins, and a file that is gone when its turn comes is not copied.
#[test]
fn a_folder_that_is_copied_while_the_store_works() {
    let mut tally = Tally::default();
    for seed in 901..901 + env("SEEDS", 1) {
        let all = all_moments(seed);
        for from in 1..STEPS {
            for (files, steps) in [(1, 1), (1, 3), (2, 1), (4, 1), (8, 1)] {
                for order in ["by name", "by name, from the end", "the index first", "the index last"] {
                    let mut names: Vec<&String> = all[from].0 .0.keys().collect();
                    match order {
                        "by name" => {}
                        "by name, from the end" => names.reverse(),
                        "the index first" => names.sort_by_key(|n| *n != "index"),
                        _ => names.sort_by_key(|n| *n == "index"),
                    }
                    let moment = |n: usize| (from + n / files * steps).min(STEPS);
                    let copied = names.iter().enumerate();
                    let copied = copied.filter_map(|(n, f)| Some(((*f).clone(), all[moment(n)].0 .0.get(*f)?.clone())));
                    let disk = Disk(copied.collect());
                    let truths: Vec<_> = all[from..=moment(names.len() - 1)].iter().map(|m| &m.1).collect();
                    let place = || format!("seed {seed}, from {from}, {steps} steps for {files} files, {order}");
                    tally.add(judge(disk, &truths), place);
                }
            }
        }
    }
    // Of 28,320 folders (`SEEDS=24`) 64 are told of only when asked, all by something that reads "damaged" or by the check:
    // - 31: the index is right, and a fact or a piece was moved or erased after its file was copied. That is a real loss;
    // - 13: the same, and the index has facts at places that are gone;
    // - 20: a segment was tidied, and the word of it is in no file of the copy, so the index has other places.
    // Nobody closes that: no copy of a running store is a backup.
    assert_eq!(tally.end(1000).1, 0, "never told");
}
