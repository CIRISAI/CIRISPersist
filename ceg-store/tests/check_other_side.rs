//! The seldom side of conditions in the comparison of an index with the log: an index whose lists do not end, and answers
//! that were never made.
mod other_common;
mod store_common;
use ceg_store::{
    check::{Anew, Answer, Part, Wrong},
    log::{Log, Settings},
    sim::SimFiles,
    store::Checked,
    types::Put,
};
use other_common::*;
use std::sync::Arc;
use store_common::{id, statement, ByBytes};

/// No list of the index ends: each goes on with an entry that was there already. The comparison says so of each, and comes to its end.
#[test]
fn a_list_that_does_not_end_is_another_one() {
    let settings = Settings { salt: Some(7), ..Settings::default() };
    let mut log = Log::open(Arc::new(SimFiles::new()), settings, Default::default()).unwrap().0;
    let (mut index, odds) = Odd::new();
    for i in 0..3 {
        let bytes = statement(&[9], &[1], 1, 1, b"text");
        let put = Put { statement: id(i), row: id(5), first_held: 1, bytes: &bytes };
        let commit = log.put(&[put], &ByBytes(1)).unwrap();
        ceg_store::index::Index::add(&mut index, &commit).unwrap();
    }
    let anew = Anew::of(&log, Some(&ByBytes(1)));
    let compare = || {
        let mut answer = Answer::default();
        anew.compare(&index, &mut answer);
        assert!(answer.broke_off.is_none(), "{answer:?}");
        answer
    };
    assert_eq!(compare().differences, []);
    odds.lock().unwrap().twice = true;
    let answer = compare();
    let asked = answer.differences.iter().filter(|d| d.part == Part::Asked && d.wrong == Wrong::Asked).count();
    // the voices of the row, who names, who is under the key, in the room, and who waits
    assert_eq!((asked, answer.differences.len()), (5, 5), "{answer:?}");
}

/// An answer in which not every part was looked at has found nothing out.
#[test]
fn a_check_that_looked_at_nothing_has_not_found_nothing() {
    assert!(!Checked::default().found_nothing());
}
