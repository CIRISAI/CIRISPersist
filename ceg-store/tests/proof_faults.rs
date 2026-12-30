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
use std::{
    collections::BTreeMap,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::Mutex,
    time::Instant,
};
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
    let (mut disks, mut torn, mut lost) = (0, 0, BTreeMap::<String, (u64, String)>::new());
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
                let cut = now.disk(now.len(), variant, &mut Rng(variant));
                torn += u64::from(after < record.len() && cut != files.disk());
                let cut = SimFiles::from_disk(cut, false);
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
    println!("{disks} disks, on {torn} the cut lost something; confirmed and not there: {lost:?}");
    assert!(torn > 300 && lost.is_empty(), "{torn}, {lost:?}");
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

/// The same moments: what is not there because of the bit lay in the record that it hit. If the bit was only read wrongly
/// nothing is hurt, and what is missing then is told of. Without that it must be the end of a log, cut off as a commit
/// that was not confirmed.
#[test]
fn what_a_flipped_bit_takes_lay_in_what_it_hit() {
    let (mut disks, mut took, mut told, mut cut_off, mut by_a_read, mut not_read) = (0, 0, 0, 0, 0, 0);
    for seed in 1..=if full() { 20 } else { 2 } {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..46).for_each(|_| run.step().unwrap());
        drop(run);
        let (record, mut rng) = (files.record(), seeded(seed));
        for n in 0..if full() { 4000 } else { 500 } {
            let point = record.len() - if n % 3 == 0 { 0 } else { rng.below(record.len() as u64) as usize };
            let mut disk = record.disk(point, 0, &mut rng);
            if n % 2 == 0 {
                disk.0.remove("index");
            }
            let whole = open(&SimFiles::from_disk(disk.clone(), false)).unwrap();
            let want = content(&whole.0).unwrap();
            let logs: Vec<_> = disk.0.iter().filter(|f| f.0.contains("-0") && f.1.len() > 1024).collect();
            let files = SimFiles::from_disk(disk.clone(), false);
            let mut hit = None;
            let place = if n % 4 < 2 && !logs.is_empty() {
                let (name, bytes) = logs[rng.below(logs.len() as u64) as usize];
                let at = rng.below(bytes.len() as u64) as usize;
                files.damage(name, at as u64, rng.next() as u8);
                let of = raw_records(name, bytes).into_iter().find(|r| (r.from..r.to).contains(&at));
                hit = Some(of.map_or(vec![], |r| bytes[r.from..r.to].to_vec()));
                format!("seed {seed}, {n}, after {point}: byte {at} of {name}")
            } else {
                let reads = {
                    let count = SimFiles::from_disk(disk.clone(), false);
                    let _opened = open(&count).unwrap();
                    count.reads()
                };
                let (read, bit) = (rng.below(reads), rng.next());
                files.flip_in_read(read, bit);
                format!("seed {seed}, {n}, after {point}: read {read}, bit {bit}")
            };
            // a wrong bit in the index may ask for one more open
            let (s, opening) = match open(&files) {
                Err(Error::Damaged { file, .. }) if file == "index" => open(&files).unwrap(),
                opened => opened.unwrap_or_else(|e| panic!("{place}: {e}")),
            };
            let found = match content(&s) {
                Ok(found) => found,
                // a bit of the index is wrong, and only a read met it: the store says so, and there is nothing to compare
                Err(e) => {
                    let of_index = matches!(&e, Error::IndexBroken)
                        || matches!(&e, Error::Damaged { file, .. } if file == "index");
                    assert!(of_index && hit.is_none(), "{place}: {e}");
                    not_read += 1;
                    continue;
                }
            };
            disks += 1;
            // what this open took out of the logs: from the first byte on that is not as it was
            let now = files.disk();
            let ends: Vec<_> = logs
                .iter()
                .map(|(name, was)| {
                    let is = now.0.get(*name).map_or(&[][..], |b| &b[..]);
                    let same = was.iter().zip(is).take_while(|(a, b)| a == b).count();
                    (*name, &was[..], same)
                })
                .filter(|(_, was, same)| *same < was.len())
                .collect();
            for (name, value) in &want {
                match found.get(name) {
                    Some(v) if v == value => continue,
                    Some(v) => {
                        // the change is cut off as one that was not confirmed, and what it was to overwrite is still there
                        let before = opening.cut > whole.1.cut;
                        let to_an_erased = *v == Found::Erased || *value == Found::Erased;
                        assert!(before || to_an_erased, "{place}: something else: {opening:?}, and {:?}", whole.1);
                    }
                    None => {}
                }
                took += 1;
                let is_in = |b: &[u8]| hit.as_ref().is_some_and(|h| h.windows(b.len().max(1)).any(|w| w == b));
                let last = |b: &[u8]| is_in(&b[b.len().saturating_sub(16)..]);
                // a voice's or a piece's id; a fact's space is before its key, and the value may be too short to look for
                let key = &name[if name[0] == b'f' { 3 } else { 1 }..];
                if is_in(key) || matches!(value, Found::Value(b) if b.len() > 3 && last(b)) {
                    continue;
                }
                let was_cut = |b: &[u8]| {
                    !b.is_empty() && ends.iter().any(|(_, was, from)| was[*from..].windows(b.len()).any(|w| w == b))
                };
                let word_was_cut = || match value {
                    Found::Value(b) => was_cut(&b[b.len().saturating_sub(16)..]),
                    // the word of the erasure, of a row or of one voice
                    Found::Erased => ends.iter().any(|(name, was, from)| {
                        raw_records(name, was).iter().any(|r| r.to > *from && [4, 5].contains(&was[r.from + 1]))
                    }),
                };
                if opening.cut > whole.1.cut && (was_cut(key) || word_was_cut()) {
                    cut_off += 1;
                    by_a_read += u64::from(hit.is_none());
                } else if hit.is_none() && (!opening.damage.is_empty() || opening.facts_lost) {
                    told += 1;
                } else {
                    panic!(
                        "{place}: {:?} is gone or changed, and was not in it: {opening:?}",
                        &name[..name.len().min(12)]
                    );
                }
            }
        }
    }
    println!("{disks} disks, {took} things gone: {cut_off} cut off at the end, {by_a_read} of them for a bit that was only read wrongly, {told} told of after a wrong read, all others hit; {not_read} not read for a bit of the index");
    assert!(took > 50 && cut_off > 0 && not_read * 20 < disks, "{took} {cut_off} {not_read} of {disks}");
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
        let mut rng = seeded(seed);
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
        let mut disk = files.record().disk(header as usize, 0, &mut seeded(1));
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
        let (s, mut rng) = (self.open(files)?, seeded(1));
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

/// One wrong bit in a head of the index's file, on the disk, at any moment of the work. There are two heads, and the open takes
/// the older one if the newer is damaged. Whatever it takes, the index says what the log says, or the open makes it again.
#[test]
fn a_wrong_bit_in_a_head_of_the_index_does_not_give_an_older_one() {
    let (mut opens, mut wrong) = (0, BTreeMap::<String, (u64, String)>::new());
    for seed in 1..=if full() { 20 } else { 2 } {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..46).for_each(|_| run.step().unwrap());
        drop(run);
        let (record, mut rng) = (files.record(), seeded(seed));
        for after in (0..=record.len()).step_by(if full() { 1 } else { 5 }) {
            // all that was written is on the disk: a process that was killed, or a cut that lost nothing
            let disk = record.disk(after, 1, &mut rng);
            if disk.0.get("index").is_none_or(|i| i.len() < 8192) {
                continue;
            }
            for (head, at) in [("no", 0), ("the first", 76), ("the second", 4096 + 76)] {
                let files = SimFiles::from_disk(disk.clone(), false);
                if head != "no" {
                    files.damage("index", at, 3);
                }
                opens += 1;
                let ask = || {
                    let (s, opening) = open(&files).or_else(|_| open(&files))?;
                    let held = s.feed(0, usize::MAX)?;
                    let damaged = held.iter().filter(|h| s.read(h).is_ok_and(|v| v.text == Text::Damaged)).count();
                    let right = index_is_right(&s, files.disk(), settings())?;
                    Ok::<_, Error>((right && damaged == 0, damaged, opening.index_made_again, opening.damage.len()))
                };
                let asked = catch_unwind(AssertUnwindSafe(ask)).unwrap_or(Err(Error::Invalid("a panic")));
                let what = match asked {
                    Ok((true, ..)) => continue,
                    Ok((false, 0, again, told)) => format!("the index is wrong (made again: {again}, told of {told})"),
                    Ok((_, _, again, told)) => {
                        format!("whole statements read damaged (made again: {again}, told of {told})")
                    }
                    Err(e) => format!("an error: {e}").split(" at ").next().unwrap().to_owned(),
                };
                wrong
                    .entry(format!("a bit in {head} head: {what}"))
                    .or_insert((0, format!("seed {seed}, after {after}")))
                    .0 += 1;
            }
        }
    }
    println!("{opens} opens");
    wrong.iter().for_each(|w| println!("  {w:?}"));
    assert!(opens > 500 && wrong.is_empty());
}

/// Both heads of the index's file are damaged, or the file is of nothing but zeros or noise. The index is made again, at the
/// open or at the one after it, and the open says so; what the store shows is what the log has.
#[test]
fn with_no_sound_head_the_index_is_made_again() {
    let (mut opens, mut again, mut rng) = (0, 0, seeded(7));
    for seed in 1..=if full() { 10 } else { 2 } {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..46).for_each(|_| run.step().unwrap());
        drop(run);
        let record = files.record();
        for after in (0..=record.len()).step_by(if full() { 5 } else { 25 }) {
            let mut disk = record.disk(after, 1, &mut rng);
            if disk.0.get("index").is_none_or(|i| i.len() < 8192) {
                continue;
            }
            for how in ["a bit in both", "zeros over both", "noise over both", "all zeros", "all noise"] {
                let index = std::sync::Arc::make_mut(disk.0.get_mut("index").unwrap());
                match how {
                    "a bit in both" => [76, 4096 + 76].into_iter().for_each(|at| index[at] ^= 8),
                    "zeros over both" => index[..8192].fill(0),
                    "noise over both" => index[..8192].iter_mut().for_each(|b| *b = rng.next() as u8),
                    "all zeros" => index.fill(0),
                    _ => index.iter_mut().for_each(|b| *b = rng.next() as u8),
                }
                let files = SimFiles::from_disk(disk.clone(), false);
                let place = format!("seed {seed}, after {after}, {how}");
                let opened = open(&files).or_else(|e| {
                    assert!(matches!(&e, Error::Damaged { file, .. } if file == "index"), "{place}: {e}");
                    again += 1;
                    open(&files)
                });
                let (s, opening) = opened.unwrap_or_else(|e| panic!("{place}: {e}"));
                opens += 1;
                assert!(opening.index_made_again || s.feed(0, 1).unwrap().is_empty(), "{place}: {opening:?}");
                assert!(index_is_right(&s, files.disk(), settings()).unwrap(), "{place}");
            }
        }
    }
    println!("{opens} opens without a sound head; {again} had to be asked twice");
    assert!(opens > 100);
}

/// The power goes at any moment, also between the writes of the two heads. The next process opens what is left, goes on with
/// the same kinds of work, and is killed at any moment of it. Then one head has a wrong bit. The index says what the log says,
/// or is made again.
#[test]
fn a_wrong_bit_in_a_head_after_a_cut_and_more_work() {
    let (mut opens, mut wrong) = (0, BTreeMap::<String, (u64, String)>::new());
    for seed in 1..=if full() { 6 } else { 1 } {
        let files = SimFiles::new();
        let mut run = Run::new(&files, seed, settings(), None).unwrap();
        (0..46).for_each(|_| run.step().unwrap());
        drop(run);
        let (record, mut rng) = (files.record(), seeded(seed));
        for cut in 0..if full() { 20 } else { 4 } {
            let after = rng.below(record.len() as u64 + 1) as usize;
            let next = SimFiles::from_disk(record.disk(after, cut % 4, &mut rng), true);
            let (s, _) = open(&next).unwrap();
            for n in 0..40u64 {
                let live: Vec<_> = s.feed(0, usize::MAX).unwrap().into_iter().filter(|h| !h.erased).collect();
                match rng.below(8) {
                    0 if !live.is_empty() => _ = s.erase(&live[rng.below(live.len() as u64) as usize].row).unwrap(),
                    1 | 2 if s.segments() > 1 => _ = s.tidy(1 + rng.below(s.segments() as u64 - 1) as u32).unwrap(),
                    3 => _ = s.tidy_facts(false).unwrap(),
                    4 => {
                        let value = text(&mut rng, 600);
                        s.change(&[Fact { space: 1, key: &[n as u8 % 5], value: Some(&value) }]).unwrap();
                    }
                    _ => {
                        let bytes = random_statement(&mut rng);
                        let new = id(1 << 50 | cut << 20 | n);
                        s.put(&[Put { statement: new, row: new, first_held: 1, bytes: &bytes }]).unwrap();
                    }
                }
            }
            drop(s);
            let second = next.record();
            for then in (0..=second.len()).step_by(if full() { 2 } else { 9 }) {
                let disk = second.disk(then, 1, &mut rng);
                if disk.0.get("index").is_none_or(|i| i.len() < 8192) {
                    continue;
                }
                for (head, at) in [("no", 0), ("the first", 76), ("the second", 4096 + 76)] {
                    let files = SimFiles::from_disk(disk.clone(), false);
                    if head != "no" {
                        files.damage("index", at, 3);
                    }
                    opens += 1;
                    let ask = || {
                        let (s, opening) = open(&files).or_else(|_| open(&files))?;
                        let held = s.feed(0, usize::MAX)?;
                        let whole = !held.iter().any(|h| s.read(h).is_ok_and(|v| v.text == Text::Damaged));
                        Ok::<_, Error>((
                            whole && index_is_right(&s, files.disk(), settings())?,
                            opening.index_made_again,
                        ))
                    };
                    let what = match catch_unwind(AssertUnwindSafe(ask)).unwrap_or(Err(Error::Invalid("a panic"))) {
                        Ok((true, _)) => continue,
                        Ok((false, again)) => format!("not what the log says (made again: {again})"),
                        Err(e) => format!("an error: {e}").split(" at ").next().unwrap().to_owned(),
                    };
                    let place = format!("seed {seed}, cut after {after} ({}), killed after {then}", cut % 4);
                    wrong.entry(format!("a bit in {head} head: {what}")).or_insert((0, place)).0 += 1;
                }
            }
        }
    }
    println!("{opens} opens");
    wrong.iter().for_each(|w| println!("  {w:?}"));
    assert!(opens > 200 && wrong.is_empty());
}
