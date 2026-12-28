//! Box 3 of step 1: a full disk, a short write, a failed sync at every operation they can happen to, also with an
//! open between the fault and the power cut; a process killed at every operation; and one flipped bit.
//!
//! The full numbers: `FULL=1 cargo test --release --test proof_faults -- --nocapture`
mod store_common;
use ceg_store::{
    files::Files,
    log::Change as Fact,
    sim::{
        harness::{deaths_then_an_opening, faults, faults_then_an_opening, flipped_bits, Found, Report},
        Rng, SimFiles,
    },
    store::Text,
    types::Put,
};
use std::time::Instant;
use store_common::*;

fn full() -> bool {
    std::env::var("FULL").is_ok()
}

/// The whole workload for the full numbers. A plain run takes its first steps: puts, facts, erasures, a piece, a
/// tidying of statements and one of facts.
fn work(seed: u64) -> Work {
    Work::new(seed, if full() { 2 * KINDS.len() + 6 } else { 14 })
}

fn clean(what: &str, run: impl Fn(u64) -> Report) {
    for seed in 1..=if full() { 10 } else { 1 } {
        let t = Instant::now();
        let r = run(seed);
        println!("{what}, seed {seed} ({:.0?}): {r}", t.elapsed());
        assert!(r.clean(), "{what}, seed {seed}: {r}");
    }
}

#[test]
fn a_fault_then_a_cut() {
    clean("a fault, a cut, an open", |seed| faults(&work(seed), if full() { 6 } else { 2 }).unwrap());
}

/// What a failed sync left can be read by the next process, and a later sync does not make it safe.
#[test]
fn a_fault_then_an_open_then_a_cut() {
    let cuts = if full() { 9 } else { 3 };
    clean("a fault, an open, a cut, an open", |seed| faults_then_an_opening(&work(seed), cuts).unwrap());
}

#[test]
fn a_killed_process_then_an_open_then_a_cut() {
    let cuts = if full() { 9 } else { 3 };
    clean("killed, an open, a cut, an open", |seed| deaths_then_an_opening(&work(seed), cuts).unwrap());
}

/// At a moment of the work, in a read or on the disk: nothing wrong is served.
#[test]
fn a_flipped_bit_at_any_moment() {
    for seed in 1..=if full() { 10 } else { 1 } {
        let r = flipped_bits(&Work::new(seed, 46), if full() { 10_000 } else { 1000 }, seed).unwrap();
        println!("a flipped bit, seed {seed}: {r}");
        assert!(r.served_nothing_wrong(), "{r}");
        // a new row is always taken where the store opens
        assert_eq!(r.takes_no_new_row, 0, "{r}");
    }
}

/// One bit of a store that was closed is wrong. What it hits is missing, **at most one thing**, and everything
/// else is there. A bit of the index costs nothing, but the store may have to be opened once more. A damaged row says that it is damaged, or is not there; never is it served.
#[test]
fn a_flipped_bit_costs_one_thing_at_most() {
    let flips = if full() { 20_000 } else { 1500 };
    let (mut nothing, mut one, mut said) = (0, 0, 0);
    for seed in 1..=2 {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..46).for_each(|_| run.step().unwrap());
        // the end of a log that is damaged is taken for a cut, and that is all right: it must not be one of ours
        let last = Put { statement: id(9 << 40), row: id(9 << 40), first_held: 1, bytes: b"\0\0\0\0the last one" };
        run.store().put(&[last]).unwrap();
        run.store().change(&[Fact { space: 1, key: b"the last one", value: Some(b"value") }]).unwrap();
        let want = run.truth.names();
        let last = [voice_name(&last.statement), fact_name(1, b"the last one")];
        drop(run);
        let disk = files.disk();
        let sizes: Vec<_> = disk.0.iter().filter(|f| !f.1.is_empty()).map(|(n, c)| (n, c.len() as u64)).collect();
        let mut rng = Rng(seed);
        for n in 0..flips {
            // each file as often as every other one, or most of the bits hit the index
            let (name, len) = sizes[n % sizes.len()];
            let at = rng.below(len);
            let files = SimFiles::from_disk(disk.clone(), false);
            assert!(files.damage(name, at, rng.next() as u8));
            let place = format!("seed {seed}, {name} at {at}");
            // half the time the index is made again from the damaged log
            if n % 2 == 0 {
                files.delete("index").unwrap();
            }
            let (s, _, mut found, _, twice) = open_and_ask(&files).unwrap_or_else(|e| panic!("{place}: {e}"));
            assert!(!twice || name == "index", "{place}");
            last.iter().for_each(|l| _ = found.remove(l));
            for (name, value) in &found {
                assert_eq!(want.get(name), Some(value), "{place}: something wrong is served");
            }
            match want.len() - found.len() {
                0 => nothing += 1,
                1 => one += 1,
                more => panic!("{place}: {more} things are gone"),
            }
            let damaged = |h| matches!(s.read(&h).unwrap().text, Text::Damaged);
            said += s.feed(0, usize::MAX).unwrap().into_iter().filter(|h| damaged(*h)).count();
            // and what is erased stays so
            assert!(want.iter().all(|(n, v)| *v != Found::Erased || found.get(n).is_none_or(|f| f == v)), "{place}");
        }
    }
    println!("{nothing} times nothing was gone, {one} times one thing; {said} statements said that they are damaged");
    assert!(nothing > 100 && one > 100 && (said > 10 || !cfg!(feature = "redb")));
}
