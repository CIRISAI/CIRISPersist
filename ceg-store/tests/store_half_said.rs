//! An erasure whose record is damaged is said once more by an open, and that write stops half way. **The store says "erased" of the statement
//! and not "damaged"**: a damaged one is what a peer would mend.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    sim::{Disk, SimFiles},
    store::Text,
    types::Put,
};
use std::sync::Arc;
use store_common::*;

#[test]
fn a_statement_is_erased_and_not_damaged() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let bytes = statement(&[1], &[2], 1, 1, &[7; 300]);
    for n in 0..4 {
        s.put(&[Put { statement: id(n), row: id(100 + n), first_held: 1, bytes: &bytes }]).unwrap();
    }
    s.flush().unwrap();
    // the index is kept, and behind; and the log's own word waits for its sync
    let (behind, log) = (files.disk().0, "log-00000001");
    s.erase(&id(101)).unwrap();
    let mut disk = files.disk();
    drop(s);
    for name in ["index", "confirmed"] {
        disk.0.insert(name.into(), behind[name].clone());
    }
    let (at, end) = (behind[log].len(), disk.0[log].len());
    assert!(end > at + 100, "the erasure is not in the first segment");
    Arc::make_mut(disk.0.get_mut(log).unwrap())[end - 10] ^= 1;

    let look = |disk: &Disk| {
        let files = SimFiles::from_disk(disk.clone(), false);
        let (s, opening) = open(&files).unwrap();
        assert!(!opening.index_made_again, "{opening:?}");
        let voice = s.statement(&id(1)).unwrap().unwrap();
        let seen = (voice.text, voice.held.erased, s.held(&id(1)).unwrap().unwrap().erased);
        drop(s);
        (seen, files.disk())
    };
    let erased = (Text::Erased, true, true);
    let (seen, mended) = look(&disk);
    assert_eq!(seen, erased);
    let said = &mended.0[log][at..];
    let mut places = 0;
    for arrived in 1..said.len() {
        let mut half = disk.clone();
        let f = Arc::make_mut(half.0.get_mut(log).unwrap());
        f.resize(end.max(at + arrived), 0);
        f[at..at + arrived].copy_from_slice(&said[..arrived]);
        assert_eq!(look(&half).0, erased, "{arrived} bytes of {} arrived", said.len());
        places += 1;
    }
    assert!(places > 100, "{places}");
}
