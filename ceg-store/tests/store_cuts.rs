//! The whole store on the simulated disk: the power goes at every operation of a workload, and again while the
//! store is opened. Nothing confirmed is lost, nothing wrong is served, no commit is there by half, and no
//! erased text is in any file.
mod store_common;
use ceg_store::{
    sim::{
        harness::{faults, flipped_bits, power_cuts, power_cuts_on, Change, Ledger, Plan, Seen, Subject},
        Rng, SimFiles,
    },
    store::Text,
    types::Put,
    Result,
};
use store_common::*;

/// Enough for each kind of step, and some twice.
const STEPS: usize = 2 * KINDS.len() + 6;

/// `CUTS` disks in all, or a few more. One workload takes 6,000: the opening is cut after every fourth disk of
/// an operation, and there are about 1,400 operations.
#[test]
fn a_power_cut_loses_nothing() {
    let cuts = env("CUTS", 8_000);
    let (mut disks, mut seed) = (0, 0);
    while disks < cuts {
        seed += 1;
        let plan = Plan { seed, ..Plan::disks(6000) };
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
    let mut cuts = Cuts::default();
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
            let disk = replay.disk(variant, &mut seeded(variant << 32 | replay.done() as u64));
            let disk = cuts.seen(&record, replay.done(), disk);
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

/// Single voices erased, again and again: rows of several, also after a tidying and an open, also one that was put
/// again. The harness looks for the erased texts in every file, and for all the others in the store.
struct Voices;

impl Subject for Voices {
    type Store = Sim;
    fn open(&self, files: &SimFiles) -> Result<Sim> {
        Ok(open(files)?.0)
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let (mut s, mut rng) = (open(files)?.0, seeded(12));
        let put = |s: &Sim, n: u64, again: u64, rng: &mut Rng| {
            // the ledger knows a statement by its id: the text of one that is put again is another one here
            let b = random_statement(rng);
            ledger.begin(vec![Change::Put(voice_name(&id(100 + n)), b.clone())]);
            s.put(&[Put { statement: id(100 + n), row: id(n % 4), first_held: again, bytes: &b }])?;
            ledger.confirm();
            Ok::<_, ceg_store::Error>(())
        };
        let erase = |s: &Sim, n: u64| {
            ledger.begin(vec![Change::Erase(voice_name(&id(100 + n)))]);
            assert!(s.erase_voice(&id(100 + n))?);
            ledger.confirm();
            Ok::<_, ceg_store::Error>(())
        };
        for n in 0..16 {
            put(&s, n, 0, &mut rng)?;
        }
        erase(&s, 1)?;
        erase(&s, 6)?;
        for segment in 1..s.segments() {
            s.tidy(segment)?;
        }
        erase(&s, 5)?;
        s.close()?;
        s = open(files)?.0;
        put(&s, 5, 1, &mut rng)?;
        erase(&s, 9)?;
        erase(&s, 5)?;
        // the last voice of a row, and another that was erased as one
        erase(&s, 13)?;
        ledger.begin([2, 10, 14].map(|n| Change::Erase(voice_name(&id(100 + n)))).to_vec());
        assert_eq!(s.erase(&id(2))?, 3);
        ledger.confirm();
        s.flush()?;
        put(&s, 16, 0, &mut rng)
    }
    fn look(&self, store: Sim, files: &SimFiles, _: &[Vec<u8>]) -> Result<Seen> {
        let (found, index_right) = (content(&store)?, index_is_right(&store, files.disk(), settings())?);
        let (new, bytes) = (id(u64::MAX), statement(&[1], &[2], 1, 1, b"a new row"));
        store.put(&[Put { statement: new, row: new, first_held: 1, bytes: &bytes }])?;
        store.close()?;
        let voice = self.open(files)?.statement(&new)?;
        Ok(Seen { found, index_right, takes_a_new_row: voice.is_some_and(|v| v.text == Text::Whole(bytes)) })
    }
}

#[test]
fn a_power_cut_while_single_voices_are_erased() {
    let r = power_cuts(&Voices, Plan::disks(env("CUTS", 4000))).unwrap();
    println!("{r}");
    assert!(r.clean() && r.second_cuts > 0, "{r}");
}

#[test]
fn a_fault_while_single_voices_are_erased() {
    let r = faults(&Voices, 1).unwrap();
    println!("{r}");
    assert!(r.clean(), "{r}");
}
