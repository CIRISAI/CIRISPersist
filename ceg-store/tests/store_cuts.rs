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

/// The power goes while proofs are set, several at a time: all of them are there, or those before, and what was
/// flushed stays.
#[test]
#[cfg(feature = "redb")]
fn a_power_cut_leaves_all_proofs_of_one_call_or_none() {
    use ceg_store::{sim::Rng, types::Put};
    const MANY: u64 = 40;
    let files = SimFiles::new();
    // so seldom that only this test flushes
    let mut seldom = settings();
    seldom.flush_every = 1000;
    let (s, _) = open_as(&files, 1, seldom).unwrap();
    let b = statement(&[], &[], 0, 0, b"text");
    let puts: Vec<_> = (0..MANY).map(|n| Put { statement: id(n), row: id(n), first_held: 1, bytes: &b }).collect();
    s.put(&puts).unwrap();
    s.flush().unwrap();
    // (operations until then, rules that are safe)
    let mut safe = vec![(files.operations(), 0)];
    for rules in 1..=6 {
        // long ones, so that they lie in several blocks
        let proof = vec![rules as u8; 300];
        s.set_proofs(&(1..=MANY).map(|n| (n, rules, &proof[..])).collect::<Vec<_>>()).unwrap();
        if rules % 2 == 0 {
            s.flush().unwrap();
            safe.push((files.operations(), rules));
        }
    }
    let record = files.record();
    let (mut replay, mut seen) = (record.replay(1), std::collections::BTreeSet::new());
    while (replay.done() as u64) < safe[0].0 && replay.step() {}
    loop {
        let least = safe.iter().rfind(|s| s.0 <= replay.done() as u64).map_or(0, |s| s.1);
        for variant in 0..env("VARIANTS", 24) {
            let disk = replay.disk(variant, &mut Rng(variant << 32 | replay.done() as u64));
            let (s, _) = open(&SimFiles::from_disk(disk, false)).unwrap();
            let of: Vec<u64> = (1..=MANY).map(|n| s.proof(n).unwrap().map_or(0, |p| p.0)).collect();
            assert!(of.iter().all(|r| *r == of[0]), "after operation {}: {of:?}", replay.done());
            assert!(of[0] >= least, "after operation {}: {} and {least} was flushed", replay.done(), of[0]);
            assert_eq!(s.proofs(of[0], 0, usize::MAX).unwrap().len() as u64, if of[0] == 0 { 0 } else { MANY });
            seen.insert(of[0]);
        }
        if !replay.step() {
            break;
        }
    }
    println!("the proofs were those of the rules {seen:?}");
    assert!(seen.len() >= 4, "{seen:?}");
}
