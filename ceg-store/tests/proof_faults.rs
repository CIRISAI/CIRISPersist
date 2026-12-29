//! Box 3 of step 1: a full disk, a short write, a failed sync at every operation they can happen to, also with an
//! open between the fault and the power cut; a process killed at every operation; and one flipped bit.
//!
//! The full numbers: `FULL=1 cargo test --release --test proof_faults -- --nocapture`
mod store_common;
use ceg_store::{
    files::Files,
    log::Change as Fact,
    sim::{
        harness::{
            deaths_then_an_opening, faults, faults_then_an_opening, flipped_bits, Change, Found, Ledger, Report, Seen,
            Subject, FALSE_DAMAGE,
        },
        Rng, SimFiles,
    },
    store::Text,
    types::Put,
    Error, Result,
};
use std::{collections::BTreeMap, sync::Mutex, time::Instant};
use store_common::*;

fn full() -> bool {
    std::env::var("FULL").is_ok()
}

/// The whole workload for the full numbers. A plain run takes its first steps: puts, facts, erasures, a piece, a
/// tidying of statements and one of facts.
fn work(seed: u64) -> Work {
    Work::strict(seed, if full() { 2 * KINDS.len() + 6 } else { 14 })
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

/// The same, and the store that is opened after the kill **confirms something** before the power goes: a row, a fact and
/// a piece. They are there afterwards, whatever the killed process had begun.
#[test]
fn a_killed_process_then_a_change_then_a_cut() {
    let (mut disks, mut lost) = (0, BTreeMap::<String, (u64, String)>::new());
    for seed in 1..=if full() { 6 } else { 2 } {
        let files = any_disk(seed + 1);
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..if full() { 46 } else { 14 }).for_each(|_| run.step().unwrap());
        drop(run);
        let record = files.record();
        for after in 0..=record.len() {
            let files = record.killed(after);
            let (s, _) = open(&files).unwrap();
            let (new, bytes) = (id(1 << 60), statement(&[1], &[1], 1, 1, b"confirmed"));
            s.put(&[Put { statement: new, row: new, first_held: 1, bytes: &bytes }]).unwrap();
            s.change(&[Fact { space: 1, key: b"confirmed", value: Some(b"value") }]).unwrap();
            s.put_piece(&new, 5, &mut &b"bytes"[..]).unwrap();
            drop(s);
            let now = files.record();
            for variant in 0..if full() { 6 } else { 2 } {
                disks += 1;
                let cut = SimFiles::from_disk(now.disk(now.len(), variant, &mut Rng(variant)), false);
                let what = match open(&cut) {
                    Err(e) => Some(format!("does not open: {e}")),
                    Ok((s, _)) => {
                        let voice = s.statement(&new).unwrap().map(|v| v.text);
                        let row = voice == Some(Text::Whole(bytes.clone()));
                        let fact = s.fact(1, b"confirmed").ok().flatten().as_deref() == Some(b"value");
                        let piece = s.read_piece(&new, 0, 9).ok().flatten().as_deref() == Some(b"bytes");
                        (!row || !fact || !piece).then(|| format!("row {row}, fact {fact}, piece {piece}"))
                    }
                };
                if let Some(what) = what {
                    let made = record_name(&files, after);
                    let l = lost
                        .entry(what)
                        .or_insert((0, format!("seed {seed}, killed after {after} ({made}), {variant}")));
                    l.0 += 1;
                }
            }
        }
    }
    println!("{disks} disks; confirmed and not there: {lost:?}");
    assert!(lost.is_empty(), "{lost:?}");
}

/// The file of the last operation before the kill.
fn record_name(files: &SimFiles, after: usize) -> String {
    files.touched(after.saturating_sub(1) as u64..after as u64).pop().map_or("a folder".into(), |t| t.1)
}

/// At a moment of the work, in a read or on the disk: nothing wrong is served.
#[test]
fn a_flipped_bit_at_any_moment() {
    for seed in 1..=if full() { 10 } else { 1 } {
        let work = Asked(Work::new(seed, 46), Mutex::default());
        let r = flipped_bits(&work, if full() { 10_000 } else { 600 }, seed).unwrap();
        println!("a flipped bit, seed {seed}: {r}");
        assert!(r.served_nothing_wrong(), "{r}");
        // a new row is always taken where the store opens
        assert_eq!(r.takes_no_new_row, 0, "{r}");
        // a call fails for a wrong bit in the index alone: then the store has to be opened once more
        let failed = work.1.into_inner().unwrap();
        println!("  a call failed: {failed:?}");
        assert!(failed.keys().all(|why| why.contains("damaged record in index")), "{failed:?}");
    }
}

/// [`Work`], and why its looks failed.
struct Asked(Work, Mutex<BTreeMap<String, u64>>);

impl Subject for Asked {
    type Store = Sim;
    fn open(&self, files: &SimFiles) -> Result<Sim> {
        self.0.open(files)
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        self.0.work(files, ledger)
    }
    fn look(&self, store: Sim, files: &SimFiles, begun: &[Vec<u8>]) -> Result<Seen> {
        let seen = self.0.look(store, files, begun);
        if let Err(e) = &seen {
            let why = e.to_string();
            *self.1.lock().unwrap().entry(why.split(" at ").next().unwrap_or("").to_owned()).or_default() += 1;
        }
        seen
    }
}

/// One bit of a store that was closed is wrong. What it hits is missing, **at most one thing**, and everything
/// else is there. A bit of the index costs nothing, but the store may have to be opened once more. A damaged row says that it is damaged, or is not there; never is it served.
#[test]
fn a_flipped_bit_costs_one_thing_at_most() {
    let flips = if full() { 20_000 } else { 900 };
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
            same_again(&s, &files, n % 2 == 0, &open).unwrap_or_else(|e| panic!("{place}: {e}"));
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

/// The power went when a new segment had its header and nothing else, which any disk can leave. The last commit of the
/// segment before was confirmed, and the new header says so. One wrong bit in it is damage and no torn end: it is told
/// of, and costs nothing else. The index does not cover that commit: it is gone, or was not flushed since.
#[test]
fn a_flipped_bit_before_an_empty_segment() {
    for index_gone in [true, false] {
        let files = SimFiles::new();
        let mut set = settings();
        set.flush_every = 1000;
        let (s, _) = open_as(&files, 1, set).unwrap();
        let bytes = statement(&[], &[], 0, 0, &[7; 700]);
        let put = |n: u64| Put { statement: id(100 + n), row: id(n), first_held: 1, bytes: &bytes };
        s.put(&[put(1)]).unwrap();
        s.flush().unwrap();
        s.put(&[put(2), put(3), put(4)]).unwrap();
        let middle = s.voices(&id(3)).unwrap()[0].at;
        // too large for what is left of the segment
        let before = files.operations();
        s.put(&[put(5), put(6), put(7)]).unwrap();
        assert_eq!(s.segments(), 2);
        let header = files.touched(before..files.operations()).iter().rfind(|t| t.1 == "log-00000002").unwrap().0 - 1;
        drop(s);
        // all but the last write into the new segment and its sync
        let mut disk = files.record().disk(header as usize, 0, &mut Rng(1));
        if index_gone {
            disk.0.remove("index");
        }
        let files = SimFiles::from_disk(disk, false);
        assert_eq!(files.disk().0["log-00000002"].len(), 1024, "only a header");
        let there = |files: &SimFiles| {
            let (s, opening) = open_as(&SimFiles::from_disk(files.disk(), false), 1, set).unwrap();
            (s.feed(0, 99).unwrap().iter().map(|h| h.number).collect::<Vec<_>>(), opening.damage.len(), opening.cut)
        };
        assert_eq!(there(&files), (vec![1, 2, 3, 4], 0, 0));
        assert!(files.damage("log-00000001", u64::from(middle.offset + middle.len) - 100, 3));
        let (rows, damage, cut) = there(&files);
        assert_eq!((rows, damage, cut), (vec![1, 2, 3, 4], 1, 0), "the index gone: {index_gone}");
    }
}

/// Three facts, each replaced until there are some segments, and those tidied away.
struct TidiedFacts;

impl Subject for TidiedFacts {
    type Store = Sim;
    fn open(&self, files: &SimFiles) -> Result<Sim> {
        let (s, opening) = open(files)?;
        match opening.damage.is_empty() {
            true => Ok(s),
            false => Err(Error::Invalid(FALSE_DAMAGE)),
        }
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let (s, mut rng) = (self.open(files)?, Rng(1));
        for n in 0..9u8 {
            let (key, value) = ([n % 3], text(&mut rng, 1000));
            ledger.begin(vec![Change::Put(fact_name(1, &key), value.clone())]);
            s.change(&[Fact { space: 1, key: &key, value: Some(&value) }])?;
            ledger.confirm();
        }
        (0..4).try_for_each(|_| s.tidy_facts(false).map(drop))
    }
    fn look(&self, store: Sim, files: &SimFiles, _: &[Vec<u8>]) -> Result<Seen> {
        look_at(store, files, settings(), || self.open(files))
    }
}

/// The process is killed when `own-first` is written and not synced. The next open reads it, and cuts the segments
/// before it to nothing without syncing it. After a power cut it is empty and they are too: nothing is lost, but the
/// open tells of damage, and nothing was damaged.
#[test]
fn a_process_killed_while_facts_are_tidied() {
    let r = deaths_then_an_opening(&TidiedFacts, 30).unwrap();
    println!("{r}");
    assert!(r.clean(), "{r}");
}

/// The same where the sync of `own-first` **failed** and the process ended. The next open reads the file and syncs it,
/// and that sync succeeds; but what a failed sync has left is not brought to the disk by a later one, as on Linux. It
/// would have to be written once more, as the log does with its last commit.
#[test]
fn a_failed_sync_while_facts_are_tidied() {
    let r = faults_then_an_opening(&TidiedFacts, 30).unwrap();
    println!("{r}");
    assert!(r.clean(), "{r}");
}
