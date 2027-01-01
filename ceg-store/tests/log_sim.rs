//! The log on part A's simulated disk, judged by its harness: the same workload as on the tests' own disk,
//! but another simulator and another judge.
mod log_common;
use ceg_store::{
    files::{File, Files},
    log::{Log, LOOSE},
    sim::{
        harness::{faults, flipped_bits, power_cuts, Change, Found, Ledger, Plan, Report, Seen, Subject},
        SimFiles,
    },
    types::{Id, Number, Put, Space},
    Error, Result,
};
use log_common::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

/// The workload of one seed. The index is in memory and only its number is on the disk, in a file of its
/// own: the work is the same every time, so a number says which index it was.
struct OnTheLog {
    seed: u64,
    steps: usize,
    indexes: Mutex<BTreeMap<u64, Model>>,
}

fn row_name(id: &Id) -> Vec<u8> {
    [&b"r"[..], id].concat()
}
fn fact_name(space: Space, key: &[u8]) -> Vec<u8> {
    [&b"f"[..], &space.to_le_bytes(), key].concat()
}
fn piece_name(hash: &Id) -> Vec<u8> {
    [&b"p"[..], hash].concat()
}

/// What the harness is told of a content.
fn names(c: &Content) -> BTreeMap<Vec<u8>, Found> {
    let value = |b: &Option<Vec<u8>>| b.clone().map_or(Found::Erased, Found::Value);
    let rows = c.rows.values().map(|r| (row_name(&r.0), value(&r.4)));
    let facts = c.facts.iter().map(|((s, k), v)| (fact_name(*s, k), Found::Value(v.clone())));
    let pieces = c.pieces.iter().map(|(h, b)| (piece_name(h), Found::Value(b.clone())));
    rows.chain(facts).chain(pieces).collect()
}

fn changes(was: &Content, now: &Content) -> Vec<Change> {
    let (was, now) = (names(was), names(now));
    let gone = was.keys().filter(|n| !now.contains_key(*n)).map(|n| Change::Delete(n.clone()));
    let new = now.iter().filter(|(n, v)| was.get(*n) != Some(v)).map(|(n, v)| match v {
        Found::Value(b) => Change::Put(n.clone(), b.clone()),
        Found::Erased => Change::Erase(n.clone()),
    });
    gone.chain(new).collect()
}

/// Two places, written in turn, so that one is whole at any time.
fn write_index(files: &SimFiles, number: u64) -> Result<()> {
    let f = files.open("index", true)?.ok_or(Error::Stopped)?;
    let n = number.to_le_bytes();
    let b = [&n[..], &crc32fast::hash(&n).to_le_bytes()].concat();
    f.write_at(&b, number % 2 * 512)?;
    f.sync()
}

fn read_index(files: &SimFiles) -> Result<u64> {
    let Some(f) = files.open("index", false)? else { return Ok(0) };
    let mut best = 0;
    for at in [0, 512] {
        let mut b = [0; 12];
        if f.read_at(&mut b, at)? == 12 && crc32fast::hash(&b[..8]).to_le_bytes() == b[8..] {
            best = best.max(u64::from_le_bytes(b[..8].try_into().unwrap()));
        }
    }
    Ok(best)
}

/// Everything an index names that can be read.
fn found(log: &Log<SimFiles>, m: &Model) -> BTreeMap<Vec<u8>, Found> {
    let mut found = BTreeMap::new();
    let mut add = |name, value| match value {
        Ok(v) => _ = found.insert(name, v),
        // reported missing
        Err(Error::Damaged { .. }) => {}
        Err(e) => panic!("{e}"),
    };
    for e in m.rows.values() {
        let s = log.statement(e.at, &e.statement);
        add(row_name(&e.statement), s.map(|s| s.bytes.map_or(Found::Erased, Found::Value)));
    }
    for ((space, key), at) in &m.facts {
        assert_ne!(*space, LOOSE);
        match Id::try_from(&key[..]) {
            Ok(hash) => {
                let len = log.piece_len(*at, &hash);
                let b = len.and_then(|n| log.read_piece(*at, &hash, 0, n as usize));
                add(piece_name(&hash), b.map(Found::Value));
            }
            Err(_) => add(fact_name(*space, key), log.fact(*at, *space, key).map(Found::Value)),
        }
    }
    found
}

/// A second open, from nothing, finds all that the first one found and cuts nothing off.
fn the_same_the_second_time(files: &SimFiles, first: &BTreeMap<Vec<u8>, Found>) -> Result<()> {
    let files = SimFiles::from_disk(files.disk(), false);
    let (_, opening) = Log::open(std::sync::Arc::new(files.clone()), SETTINGS, Default::default())?;
    assert_eq!(opening.cut, 0, "a second open cuts something off");
    let (log, m) = open(&files, SETTINGS, Model::default())?.0;
    let second = found(&log, &m);
    assert!(first.iter().all(|(n, v)| second.get(n) == Some(v)), "a second open does not show the same");
    Ok(())
}

impl Subject for OnTheLog {
    type Store = Store<SimFiles>;

    fn open(&self, files: &SimFiles) -> Result<Self::Store> {
        let model = self.indexes.lock().unwrap().get(&read_index(files)?).cloned().unwrap_or_default();
        Ok(open(files, SETTINGS, model)?.0)
    }

    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let begun = Mutex::new(false);
        let mut w = Work::new(files.clone(), SETTINGS, self.seed);
        w.before = Some(Box::new(|was, now| {
            let c = changes(was, now);
            *begun.lock().unwrap() = !c.is_empty();
            if !c.is_empty() {
                ledger.begin(c);
            }
        }));
        w.flush = Some(Box::new(|n| write_index(files, n as u64)));
        for i in 0..self.steps {
            w.step()?;
            if std::mem::take(&mut *begun.lock().unwrap()) {
                ledger.confirm();
            }
            let n = w.marks.len() - 1;
            self.indexes.lock().unwrap().insert(n as u64, w.marks[n].model.clone());
            if i % 7 == 3 {
                write_index(files, n as u64)?;
                w.index_is_flushed();
            }
        }
        Ok(())
    }

    fn look(&self, (mut log, mut m): Self::Store, files: &SimFiles, _: &[Vec<u8>]) -> Result<Seen> {
        let mut seen = Seen { found: found(&log, &m), ..Seen::default() };
        the_same_the_second_time(files, &seen.found)?;
        // the same rows, places and facts as in an index made from nothing
        seen.index_right = made_again(&log).is_ok_and(|again| again == m);
        // an erased row is one the index was told of
        let gone: BTreeSet<Number> =
            m.rows.values().filter(|e| m.erased.contains(&e.number)).map(|e| e.number).collect();
        let erased = seen.found.values().filter(|f| **f == Found::Erased).count();
        seen.index_right &= erased <= gone.len();
        let new = Put { statement: [0xee; 32], row: [0xee; 32], first_held: 1, bytes: b"a new row" };
        m.add(&log.put(&[new], &TestRule)?);
        drop(log);
        let (log, m) = open(files, SETTINGS, m)?.0;
        let last = m.rows.values().next_back().ok_or(Error::Stopped)?;
        seen.takes_a_new_row = log.statement(last.at, &[0xee; 32])?.bytes.as_deref() == Some(b"a new row");
        Ok(seen)
    }
}

fn subject(seed: u64, steps: usize) -> OnTheLog {
    OnTheLog { seed, steps, indexes: Mutex::default() }
}

fn say(what: &str, r: &Report) {
    println!("{what}: {r}");
}

#[test]
fn power_cuts_on_the_simulator() {
    let want: u64 = std::env::var("CUTS").map_or(6_000, |c| c.parse().unwrap());
    let (mut disks, mut seed) = (0, 0);
    while disks < want {
        seed += 1;
        let r = power_cuts(&subject(seed, 50), Plan { seed, ..Plan::disks(1500) }).unwrap();
        assert!(r.clean() && r.different > r.disks / 4, "seed {seed}: {r}");
        disks += r.disks;
        if disks >= want {
            say(&format!("{disks} disks, the last workload"), &r);
        }
    }
}

#[test]
fn faults_on_the_simulator() {
    for seed in 1..=4 {
        let r = faults(&subject(seed, 50), 4).unwrap();
        say("faults", &r);
        assert!(r.disks > 1000 && r.different > 500, "seed {seed}: {r}");
        assert!(r.clean(), "seed {seed}: {r}");
    }
}

#[test]
fn flipped_bits_on_the_simulator() {
    for seed in 1..=4 {
        let r = flipped_bits(&subject(seed, 50), 1500, seed).unwrap();
        say("flipped bits", &r);
        assert!(r.disks > 1000 && r.different > 50 && r.confirmed_lost > 10, "seed {seed}: {r}");
        assert!(r.served_nothing_wrong(), "seed {seed}: {r}");
        assert_eq!(r.does_not_open, 0, "seed {seed}: {r}");
    }
}
