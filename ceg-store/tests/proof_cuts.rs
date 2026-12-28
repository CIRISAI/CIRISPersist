//! Box 1 of step 1 (CIRISPersist#1389): the power goes in each kind of thing the store does, by itself.
//!
//! `CUTS=100000 cargo test --release --test proof_cuts -- --nocapture` looks at so many disks **for each** of
//! [`PARTS`]; `PARTS=Tidy,Erase` takes only some. What is asked of each disk is at the top of `sim/harness.rs`.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::sim::{
    harness::{power_cuts_in, Plan, Report},
    SimFiles,
};
use std::time::Instant;
use store_common::*;

/// Enough for each kind of step, and some twice.
const STEPS: usize = 2 * KINDS.len() + 6;

/// What the workload names. The records of the log: a statement (a put, a batch), a fact put and deleted, an
/// erasure, the two of a tidying, and the end of a commit, which is in each. The index is new in the last three
/// but one: a new rule makes it again twice, `NoIndex` once.
const PARTS: [&str; 24] = [
    "a put",
    "a batch",
    "a new segment",
    "a new fact",
    "a fact replaced",
    "a fact deleted",
    "Erase",
    "several voices erased",
    "EraseVoice",
    "PieceWhole",
    "PieceInSteps",
    "PieceGivenUp",
    "PieceRemoved",
    "Tidy",
    "a tidying's note",
    "a tidying copies",
    "a tidying ends",
    "TidyFacts",
    "Flush",
    "Close",
    "End",
    "NewRule",
    "NoIndex",
    "Proof",
];

/// So many disks of a part, from as many workloads as it takes: `each` disks of one. That is four or more for each
/// operation, for the opening is cut after every fourth.
fn cut(part: &str, disks: u64, each: u64) -> Report {
    let mut all = Report::default();
    let (mut seed, mut operations) = (0, 0);
    while all.disks < disks {
        seed += 1;
        assert!(seed < 100_000, "{part}: too few");
        let plan = Plan { seed, ..Plan::disks(each) };
        // a plain run has one workload of a part, so not every part begins with the same host
        let disk = || any_disk(seed + part.len() as u64);
        let r = match power_cuts_in(&Work::strict(1000 + seed, STEPS), plan, part, &disk) {
            // not every workload deletes a fact
            Err(ceg_store::Error::Invalid("the work has no such part")) => continue,
            r => r.unwrap(),
        };
        assert!(r.clean(), "{part}, seed {seed}: {r}");
        operations += r.operations;
        all.disks += r.disks;
        all.different += r.different;
        all.second_cuts += r.second_cuts;
    }
    all.operations = operations;
    all
}

#[test]
fn a_cut_in_each_kind_of_work_loses_nothing() {
    let cuts = env("CUTS", 150);
    let only = std::env::var("PARTS").unwrap_or_default();
    // a plain run is short: a new segment is begun by a put or a batch, the three parts of a tidying are there by
    // themselves, and `store_cuts.rs` has all of it
    let chosen = |p: &str| match only.as_str() {
        "" => cuts > 150 || !["a put", "a batch", "Tidy", "NewRule"].contains(&p),
        only => only.split(',').any(|o| o == p),
    };
    for part in PARTS.iter().filter(|p| chosen(p)) {
        let t = Instant::now();
        let r = cut(
            part,
            cuts,
            (cuts / 100).max(match *part {
                // four for each operation, or the opening is never cut
                "NewRule" => 700,
                "a put" | "a batch" | "a new segment" | "Erase" | "PieceGivenUp" | "NoIndex" => 520,
                _ if cuts > 150 => 700,
                _ => 170,
            }),
        );
        println!(
            "{part}: {} disks, {} different, {} of a second cut, from {} operations: nothing wrong ({:.0?})",
            r.disks,
            r.different,
            r.second_cuts,
            r.operations,
            t.elapsed()
        );
        assert!(r.disks >= cuts && r.second_cuts > 0);
    }
}

/// Why `Files::open` must make a new file's entry safe: on a disk that never does, confirmed rows are lost. No test
/// can show that Windows does it (`files/system.rs` syncs the new file there and not its folder), and this is what
/// it would cost if it did not.
#[test]
fn a_disk_that_loses_new_files_loses_rows() {
    let disk = || SimFiles::new().entries_are_not_safe();
    let r = power_cuts_in(&Work::new(1, STEPS), Plan::disks(300), "a new segment", &disk).unwrap();
    println!("{r}");
    assert!(r.confirmed_lost > 0, "{r}");
}

/// How much of the index is kept in memory changes no answer: the same work with none, with 64 KB and with what the
/// index takes by itself, and the power goes in all of it.
#[test]
fn a_small_cache_changes_no_answer() {
    let after_each_step = |index_cache| {
        let files = SimFiles::new();
        let set = ceg_store::store::Settings { index_cache, ..settings() };
        let mut run = Run::new(&files, 5, set, None).unwrap();
        let said = |_| {
            run.step().unwrap();
            (lists(run.store()).unwrap(), content(run.store()).unwrap(), proofs_are_right(run.store()).unwrap())
        };
        (0..STEPS).map(said).collect::<Vec<_>>()
    };
    let want = after_each_step(None);
    for bytes in [0, 64 << 10] {
        assert!(after_each_step(Some(bytes)) == want, "a cache of {bytes} bytes");
        let mut work = Work::strict(5, STEPS);
        work.settings.index_cache = Some(bytes);
        let mut parts = 0;
        for part in ["a new segment", "TidyFacts", "Close", "Proof", "EraseVoice", "Flush"] {
            let r = match power_cuts_in(&work, Plan::disks(env("CUTS", 150)), part, &SimFiles::new) {
                // this workload tidies no facts, or the like
                Err(ceg_store::Error::Invalid("the work has no such part")) => continue,
                r => r.unwrap(),
            };
            println!("a cache of {bytes} bytes, {part}: {r}");
            assert!(r.clean(), "a cache of {bytes} bytes, {part}: {r}");
            parts += 1;
        }
        assert!(parts >= 4);
    }
}
