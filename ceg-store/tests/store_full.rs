//! The disk is full for a while, as a phone's is now and then: reads go on, what finds no room is refused whole, and with room
//! again the same open store takes the next change.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    sim::{Rng, SimFiles},
    store::{Settings, Text},
    types::Put,
    Error, Result,
};
use store_common::*;

fn row(n: u64) -> Vec<u8> {
    statement(&[1], &[2], 1, 1, &text(&mut Rng(n), 600))
}

fn put(s: &Sim, n: u64) -> Result<()> {
    s.put(&[Put { statement: id(n), row: id(9000 + n), first_held: 1, bytes: &row(n) }]).map(drop)
}

/// Everything that was kept is there, each way that it is asked.
fn all_there(s: &Sim, rows: u64, what: &str) {
    for n in 0..rows {
        let v = s.statement(&id(n)).unwrap_or_else(|e| panic!("{what}, {n}: {e}"));
        assert!(matches!(v.unwrap().text, Text::Whole(b) if b == row(n)), "{what}, {n}");
    }
    assert_eq!(s.feed(0, 9999).unwrap().len() as u64, rows, "{what}");
    assert!(s.statement(&id(rows)).unwrap().is_none(), "{what}: it was refused, and is there");
}

/// The index finds no room for its flush: it goes on from its file, with the proofs, and is not made again.
#[test]
fn a_flush_without_room_costs_nothing() {
    let files = SimFiles::new();
    let (s, _) = open_as(&files, 1, Settings { flush_every: 5, ..settings() }).unwrap();
    (0..40).for_each(|n| put(&s, n).unwrap());
    s.set_proof(7, 1, b"proof").unwrap();
    s.flush().unwrap();
    let mut seen = 0;
    for round in 0..3 {
        // the flush is due with one of these: the index's file alone finds no room
        files.set_free(Some(0));
        for n in 0..30 {
            s.set_proof(n + 2 + u64::from(n > 4), 2, &[9; 60_000]).unwrap();
        }
        let found = s.trouble();
        assert!(found.no_room > seen && found.stopped.is_none() && found.no_index.is_none(), "{found:?}");
        seen = found.no_room;
        all_there(&s, 40 + round, "full");
        files.set_free(None);
        put(&s, 40 + round).unwrap();
        s.flush().unwrap();
        all_there(&s, 41 + round, "room again");
        assert_eq!(s.proof(7).unwrap().unwrap().1, b"proof");
        assert!(s.index_news().is_empty(), "{:?}", s.index_news());
    }
    assert!(s.check().unwrap().found_nothing());
}
