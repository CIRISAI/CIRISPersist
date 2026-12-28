//! Box 2 of step 1: the six mistakes are found, each **surely**: from every one of several workloads, and on many
//! disks, at the number of disks a plain run looks at.
//! `cargo test --features mistakes --test proof_mistakes -- --nocapture`
#![cfg(feature = "mistakes")]
mod store_common;
use ceg_store::{
    sim::{
        harness::{power_cuts_in, Plan, Report},
        SimFiles,
    },
    store::{mistakes::Mistake, Settings},
};
use store_common::*;

/// `least`: on so many of 400 disks, for each workload. The cuts are where the mistake can show.
fn found(mistake: Mistake, part: &str, count: impl Fn(&Report) -> u64, least: u64) {
    for seed in 1..=env("SEEDS", 6) {
        let of = |mistake: Option<Mistake>| {
            let mut settings = Settings { mistake, ..settings() };
            // one segment: a put then is one write to the log, and never a new segment first
            settings.log.statements = 256 << 10;
            let work = Work { settings, may_fail: mistake.is_some(), long: true, ..Work::new(seed, 12) };
            power_cuts_in(&work, Plan { seed, ..Plan::disks(400) }, part, &SimFiles::new).unwrap()
        };
        let r = of(Some(mistake));
        println!("{mistake:?} in {part}, seed {seed}: {} of {} disks", count(&r), r.disks);
        assert!(count(&r) >= least, "{mistake:?}, seed {seed}: {r}");
        // the same work, the same cuts, no mistake
        let right = of(None);
        assert!(right.clean(), "seed {seed}: {right}");
    }
}

#[test]
fn no_sync() {
    found(Mistake::NoSync, "a put ends", |r| r.confirmed_lost, 20);
}

#[test]
fn the_index_first() {
    found(Mistake::IndexFirst, "a put ends", |r| r.index_wrong, 20);
}

#[test]
fn no_checksum() {
    found(Mistake::NoChecksum, "a put begins", |r| r.wrong_bytes, 5);
}

#[test]
fn half_a_commit() {
    found(Mistake::HalfACommit, "a batch", |r| r.half_a_commit, 20);
}

#[test]
fn an_erasure_with_no_record() {
    found(Mistake::ErasureWithoutRecord, "Erase", |r| r.confirmed_lost, 5);
}

#[test]
fn the_index_past_an_unfinished_erasure() {
    found(Mistake::IndexPastErasure, "Erase", |r| r.erased_text_in_a_file, 5);
}
