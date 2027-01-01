//! Six mistakes planted in the store, each by itself: the harness must find every one, or it proves nothing.
//! `cargo test --features mistakes --test store_mistakes`
#![cfg(feature = "mistakes")]
mod store_common;
use ceg_store::{
    sim::harness::{power_cuts, Plan, Report},
    store::{mistakes::Mistake, Settings},
};
use store_common::*;

/// A short work and many disks for each operation: some mistakes show only where a write is torn in one way.
fn cuts(mistake: Option<Mistake>) -> Report {
    let settings = Settings { mistake, ..settings() };
    let work = Work { settings, may_fail: mistake.is_some(), ..Work::new(1, 16) };
    // a store without checksums gives wrong bytes on 2 or 3 disks of 10,000 only (4 of 15,075 with these): with
    // 4,000 none of them was among the disks drawn once the log's operations had moved (B7)
    let disks = if mistake == Some(Mistake::NoChecksum) { 12_000 } else { 4000 };
    let r = power_cuts(&work, Plan::disks(env("CUTS", disks))).unwrap();
    println!("{mistake:?}: {r}");
    r
}

/// The build that can make mistakes makes none unasked.
#[test]
fn without_a_mistake_nothing_is_found() {
    let r = cuts(None);
    assert!(r.clean(), "{r}");
}

#[test]
fn no_sync() {
    let r = cuts(Some(Mistake::NoSync));
    assert!(r.confirmed_lost > 0, "{r}");
}

#[test]
fn the_index_first() {
    let r = cuts(Some(Mistake::IndexFirst));
    assert!(r.index_wrong > 0, "{r}");
}

#[test]
fn no_checksum() {
    let r = cuts(Some(Mistake::NoChecksum));
    assert!(r.wrong_bytes > 0, "{r}");
}

#[test]
fn half_a_commit() {
    let r = cuts(Some(Mistake::HalfACommit));
    assert!(r.half_a_commit > 0, "{r}");
}

#[test]
fn an_erasure_with_no_record() {
    let r = cuts(Some(Mistake::ErasureWithoutRecord));
    assert!(r.confirmed_lost > 0, "{r}");
}

#[test]
fn the_index_past_an_unfinished_erasure() {
    let r = cuts(Some(Mistake::IndexPastErasure));
    assert!(r.erased_text_in_a_file > 0, "{r}");
}
