//! The very first fact of a store has no room. Before it an empty commit goes into the log of the statements, and that stays if it had room.
//! It says nothing, and no open makes anything of it.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{index::Index, log::Change, sim::SimFiles, Error};
use store_common::*;

const LOG: &str = "log-00000001";
/// A header, and then the record of the end of a commit.
const EMPTY: usize = 1024;
const END: usize = 56;

#[test]
fn a_first_fact_without_room_leaves_an_empty_commit_and_nothing_else() {
    let (mut only_that, mut opens) = (0, 0);
    for free in 0..2000 {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        s.flush().unwrap();
        files.set_free(Some(free));
        let done = s.change(&[Change { space: 1, key: b"first", value: Some(&[7; 300]) }]);
        files.set_free(None);
        if done.is_ok() {
            break;
        }
        assert!(matches!(done, Err(Error::Full)), "{done:?}");
        let disk = files.disk();
        let bytes = &disk.0[LOG];
        if bytes.len() == EMPTY {
            continue;
        }
        // the kind of an end, and that it names no record
        assert_eq!(bytes.len(), EMPTY + END, "with room for {free} bytes");
        assert_eq!((&bytes[EMPTY..EMPTY + 2], &bytes[EMPTY + 44..EMPTY + 48]), (&[0xCE, 7][..], &[0; 4][..]));
        assert_eq!(disk.0["own-00000001"].len(), EMPTY);
        only_that += 1;
        // the running store: nothing is there, and it takes the next one
        assert_eq!((s.fact(1, b"first").unwrap(), s.facts(1, &[], 9).unwrap().len()), (None, 0));
        // killed here, closed in order, or it goes on
        for end in ["killed", "closed", "went on"] {
            let files = match end {
                "killed" => SimFiles::from_disk(disk.clone(), false),
                _ => {
                    let files = SimFiles::from_disk(disk.clone(), false);
                    let (s, _) = open(&files).unwrap();
                    if end == "went on" {
                        s.change(&[Change { space: 1, key: b"first", value: Some(b"now") }]).unwrap();
                    }
                    s.close().unwrap();
                    files
                }
            };
            let what = format!("room for {free} bytes, {end}");
            let (again, o) = open(&files).unwrap();
            assert!(o.damage.is_empty() && !o.facts_lost && !o.statements_lost && o.cut == 0, "{what}: {o:?}");
            assert!(!o.index_made_again && o.index_broke.is_none() && o.loose == 0, "{what}: {o:?}");
            let is = (end == "went on").then(|| b"now".to_vec());
            assert_eq!(again.fact(1, b"first").unwrap(), is, "{what}");
            assert!(again.check().unwrap().found_nothing(), "{what}");
            again.close().unwrap();
            assert_eq!(engine(&files).unwrap().covers().0.offset as usize, EMPTY + END, "{what}");
            opens += 1;
        }
        // the one that was refused closes in order, with an index that is one empty commit behind
        s.close().unwrap();
        let (again, o) = open(&files).unwrap();
        assert!(o.damage.is_empty() && !o.facts_lost && !o.index_made_again && o.cut == 0, "closed: {o:?}");
        assert_eq!(again.fact(1, b"first").unwrap(), None);
    }
    println!("{only_that} times only the empty commit had room, {opens} opens behind it");
    assert!(only_that > 100, "{only_that}");
}
