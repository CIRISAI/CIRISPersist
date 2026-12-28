//! The whole store on the simulated disk: the power goes at every operation of a workload, and again while the
//! store is opened. Nothing confirmed is lost, nothing wrong is served, no commit is there by half, and no
//! erased text is in any file.
mod store_common;
use ceg_store::sim::{
    harness::{faults, flipped_bits, power_cuts, power_cuts_on, Plan},
    SimFiles,
};
use store_common::*;

/// Enough for each kind of step, and some twice.
const STEPS: usize = 2 * KINDS.len() + 6;

/// `CUTS` disks in all, or a few more. One workload takes about 4,500: the opening is cut after every fourth disk of
/// an operation, and there are about 1,050 operations.
#[test]
fn a_power_cut_loses_nothing() {
    let cuts = env("CUTS", 8_000);
    let (mut disks, mut seed) = (0, 0);
    while disks < cuts {
        seed += 1;
        let plan = Plan { seed, ..Plan::disks(4200) };
        let r = match seed % 2 {
            0 => power_cuts_on(&Work::new(seed, STEPS), plan, &|| SimFiles::new().deletes_are_safe()),
            _ => power_cuts(&Work::new(seed, STEPS), plan),
        };
        let r = r.unwrap();
        println!("seed {seed}: {r}");
        assert!(r.clean(), "seed {seed}: {r}");
        assert!(r.second_cuts > 0);
        disks += r.disks;
    }
}

/// The workload does what it is there for, and the store has what the workload says after every step.
#[test]
fn the_workload_does_each_thing() {
    for seed in 1..=4 {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        for step in 0..4 * KINDS.len() {
            run.step().unwrap_or_else(|e| panic!("seed {seed}, step {step}: {e}"));
            assert_eq!(content(run.store()).unwrap(), run.truth.names(), "seed {seed}, step {step}");
            assert!(index_is_right(run.store(), files.disk(), settings()).unwrap(), "seed {seed}, step {step}");
        }
        println!("seed {seed}: {:?}", run.did);
        for kind in KINDS {
            assert!(run.did.contains_key(&format!("{kind:?}")), "seed {seed}: no {kind:?}");
        }
        for what in ["a put", "a batch", "a new segment", "several voices erased"] {
            assert!(run.did.contains_key(what), "seed {seed}: not {what}");
        }
    }
}

/// A full disk, a short write, a failed sync, at every operation they can happen to.
#[test]
fn a_fault_loses_nothing() {
    let r = faults(&Work::new(3, STEPS), 1).unwrap();
    println!("{r}");
    assert!(r.clean(), "{r}");
}

/// One wrong bit, in what is read or on the disk: what it hits may be lost, and nothing wrong is served.
#[test]
fn a_flipped_bit_serves_nothing_wrong() {
    let r = flipped_bits(&Work::new(4, STEPS), env("FLIPS", 1000), 9).unwrap();
    println!("{r}");
    assert!(r.served_nothing_wrong(), "{r}");
}
