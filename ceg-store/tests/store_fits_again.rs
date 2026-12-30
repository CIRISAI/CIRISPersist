//! The end of the last commit that the index has is damaged, and behind it lies what was never confirmed. Whether the index fits is
//! answered as after the cut. Else an open that is stopped behind that takes along what the next one goes by.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    log::Harm,
    sim::{Disk, SimFiles},
    store::{Opening, Text},
    types::Put,
};
use std::sync::Arc;
use store_common::*;

const LOG: &str = "log-00000001";
/// So long is the record of the end of a commit.
const END: usize = 56;

type Told = (Vec<(Harm, String, u64, u64)>, u64, bool, usize);

fn told(o: &Opening) -> Told {
    let damage = o.damage.iter().map(|d| (d.kind, d.file.clone(), d.at, d.len)).collect();
    (damage, o.cut, o.statements_lost, o.counts.statements)
}

#[test]
fn an_index_fits_before_the_cut_as_after_it() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let bytes = statement(&[1], &[2], 1, 1, &[7; 300]);
    for n in 0..4 {
        s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
    }
    s.flush().unwrap();
    let whole = files.disk();
    drop(s);
    let end = whole.0[LOG].len();
    let mut stopped = 0;
    // the end record alone, and with it the last bytes of the statement before
    for (hurt, is_read) in [(END, true), (END + 40, false)] {
        let mut disk = whole.clone();
        let f = Arc::make_mut(disk.0.get_mut(LOG).unwrap());
        f[end - hurt..].iter_mut().for_each(|b| *b ^= 0x5A);
        f.extend([0x33; 104]);
        let last = |s: &Sim| matches!(s.statement(&id(3)).unwrap().unwrap().text, Text::Whole(_));
        let look = |disk: &Disk| {
            let files = SimFiles::from_disk(disk.clone(), true);
            let (s, opening) = open(&files).unwrap();
            assert!(!opening.index_made_again, "{opening:?}");
            assert_eq!(last(&s), is_read);
            // no open tells of what lies before the place that its index has: this does
            let checked = s.check().unwrap();
            let is_it = |d: &ceg_store::log::Damage| {
                d.file == LOG && d.at as usize >= end - 700 && (d.at + d.len) as usize <= end
            };
            assert!(checked.damage.iter().any(is_it), "{:?}", checked.damage);
            drop(s);
            (told(&opening), files)
        };
        let (at_once, files) = look(&disk);
        assert_eq!(at_once, (vec![], 104, false, 0));
        // an index that asked for a sound end here would be made again at each of these
        for _ in 0..3 {
            assert_eq!(look(&files.disk()).0, at_once, "told until the host goes on");
        }
        let all = {
            let files = SimFiles::from_disk(disk.clone(), true);
            drop(open(&files).unwrap());
            files.record()
        };
        for after in 0..=all.len() {
            assert_eq!(look(&all.killed(after).disk()).0, at_once, "killed after {after} of {}", all.len());
            stopped += 1;
        }
    }
    println!("{stopped} opens stopped");
    assert!(stopped > 20, "{stopped}");
}

/// Each byte of the last end record, wrong by one bit: no open tells of it, and `Store::check` names it. But for the mark, which
/// says nothing in an end record: with that wrong the commit is whole.
#[test]
fn check_names_each_wrong_byte_of_the_last_end() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let bytes = statement(&[1], &[2], 1, 1, &[7; 300]);
    s.put(&[Put { statement: id(3), row: id(103), first_held: 1, bytes: &bytes }]).unwrap();
    s.flush().unwrap();
    let whole = files.disk();
    let mut not_named = vec![];
    for (at, tail) in (0..END).flat_map(|at| [(at, 0), (at, 104)]) {
        let mut disk = whole.clone();
        let f = Arc::make_mut(disk.0.get_mut(LOG).unwrap());
        let end = f.len();
        f[end - END + at] ^= 1;
        f.extend(vec![0x33; tail]);
        let (s, opening) = open(&SimFiles::from_disk(disk, false)).unwrap();
        assert!(opening.damage.is_empty() && !opening.index_made_again, "{at}: {opening:?}");
        if s.check().unwrap().damage.is_empty() {
            not_named.push((at, tail));
        }
    }
    let mark: Vec<_> = (24..40).flat_map(|at| [(at, 0), (at, 104)]).collect();
    assert_eq!(not_named, mark);
}

/// The word of how far the log was confirmed is behind by the last commit, as after a power cut, and the end of that commit is damaged, with
/// a torn write behind it. The index has that commit: so it was confirmed, and it is not cut off as if it had never been.
#[test]
fn what_the_index_has_seen_is_not_cut_off() {
    let bytes = statement(&[1], &[2], 1, 1, &[7; 300]);
    for hurt in [1, END, END + 40] {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        let put = |n| s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
        (0..3).for_each(|n| _ = put(n));
        s.flush().unwrap();
        let behind = files.disk();
        put(3);
        s.flush().unwrap();
        let mut disk = files.disk();
        disk.0.insert("confirmed".into(), behind.0["confirmed"].clone());
        let f = Arc::make_mut(disk.0.get_mut(LOG).unwrap());
        let end = f.len();
        f[end - hurt..].iter_mut().for_each(|b| *b ^= 0x5A);
        f.extend([0x33; 104]);
        let files = SimFiles::from_disk(disk, false);
        // the first open and the next one
        for time in 0..2 {
            let (s, opening) = open(&files).unwrap();
            let voice =
                s.statement(&id(3)).unwrap().unwrap_or_else(|| panic!("{hurt}, {time}: gone, and told {opening:?}"));
            assert_eq!(matches!(voice.text, Text::Whole(_)), hurt <= END, "{hurt}, {time}: {opening:?}");
            assert!(files.disk().0[LOG].len() == end && !opening.index_made_again, "{hurt}, {time}: {opening:?}");
        }
    }
}

/// Only the index knows of the end that the log has lost. What is left of the last commit stays in the file, and is told as a hole: its text
/// does not. A whole statement of it is shown, or its text is gone; and an erasure of its row leaves none.
#[test]
fn no_text_is_left_in_what_a_torn_commit_leaves() {
    let texts = [1u8, 2].map(|n| statement(&[n], &[2], 1, 1, &[0xA0 + n; 300]));
    let (mut served, mut gone) = (0, 0);
    for cut in (1..760).step_by(9) {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        s.put(&[Put { statement: id(9), row: id(109), first_held: 1, bytes: &texts[0][..40] }]).unwrap();
        s.flush().unwrap();
        let behind = files.disk();
        let of = |n: usize| Put { statement: id(n as u64), row: id(100 + n as u64), first_held: 1, bytes: &texts[n] };
        s.put(&[of(0), of(1)]).unwrap();
        s.flush().unwrap();
        let mut disk = files.disk();
        disk.0.insert("confirmed".into(), behind.0["confirmed"].clone());
        let f = Arc::make_mut(disk.0.get_mut(LOG).unwrap());
        f.truncate(f.len() - cut);
        let files = SimFiles::from_disk(disk, false);
        let (s, opening) = open(&files).unwrap();
        assert!(opening.damage.iter().any(|d| d.kind == Harm::End) && opening.cut == 0, "{cut}: {opening:?}");
        let is_there = |n: usize| files.disk().0.iter().any(|f| f.1.windows(64).any(|w| w == [0xA1 + n as u8; 64]));
        for n in [0, 1] {
            let held = s.statement(&id(n as u64)).unwrap();
            let whole = held.is_some_and(|v| matches!(v.text, Text::Whole(b) if b == texts[n]));
            served += usize::from(whole);
            gone += usize::from(!whole);
            assert!(whole || !is_there(n), "{cut}: the text of {n} is in a file, and it is not served");
            s.erase(&id(100 + n as u64)).unwrap();
            assert!(!is_there(n), "{cut}: the text of {n} is there after its erasure");
        }
    }
    println!("{served} served, {gone} gone");
    assert!(served > 10 && gone > 10, "{served} {gone}");
}
