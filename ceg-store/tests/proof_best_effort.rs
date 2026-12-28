//! The store on files that do not promise that a sync keeps anything (`Durability::BestEffort`): there it opens the
//! log twice and believes an index only after a close.
//!
//! `CUTS=100000 cargo test --release --test proof_best_effort -- --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    sim::{
        harness::{power_cuts, power_cuts_in, Ledger, Plan, Seen, Subject},
        SimFile, SimFiles,
    },
    store::{Opening, Settings, Store},
    Result,
};
use std::sync::Arc;
use store_common::*;

/// It says that it promises nothing. `keeps`: and still keeps what is synced.
#[derive(Clone)]
struct Loose {
    files: SimFiles,
    keeps: bool,
}
struct LooseFile(SimFile, bool);

impl Files for Loose {
    type File = LooseFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<LooseFile>> {
        Ok(self.files.open(name, create)?.map(|f| LooseFile(f, self.keeps)))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.files.delete(name)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::BestEffort
    }
}
impl File for LooseFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        match self.1 {
            true => self.0.sync(),
            false => Ok(()),
        }
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

impl Place for Loose {
    type Files = Loose;
    type Index = EngineOn<Loose>;
    fn open_store(&self, version: u64, settings: Settings) -> Result<(On<Self>, Opening)> {
        Store::open(Arc::new(self.clone()), || EngineOn::open(self.clone()), ByBytes(version), settings)
    }
    fn delete_index(&self) -> Result<()> {
        self.files.delete("index")
    }
    fn operations(&self) -> u64 {
        self.files.operations()
    }
    fn touched(&self, operations: std::ops::Range<u64>) -> Vec<(u64, String)> {
        self.files.touched(operations)
    }
}

/// [`Work`] on such files.
struct LooseWork {
    seed: u64,
    keeps: bool,
}

impl LooseWork {
    fn place(&self, files: &SimFiles) -> Loose {
        Loose { files: files.clone(), keeps: self.keeps }
    }
}

impl Subject for LooseWork {
    type Store = On<Loose>;
    fn open(&self, files: &SimFiles) -> Result<Self::Store> {
        Ok(self.place(files).open_store(1, settings())?.0)
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let mut run = Run::new(&self.place(files), self.seed, settings(), Some(ledger))?;
        (0..2 * KINDS.len() + 6).try_for_each(|_| run.step())
    }
    fn look(&self, store: Self::Store, files: &SimFiles, _: &[Vec<u8>]) -> Result<Seen> {
        look_at(store, files, settings(), || self.open(files))
    }
}

/// The disk is better than its word: nothing is lost, although every open looks at the log first, mends it, and
/// throws the index away.
#[test]
fn a_first_look_costs_nothing_where_syncs_are_kept() {
    for part in [None, Some("Tidy"), Some("Close"), Some("End"), Some("Erase")] {
        let cuts = env("CUTS", 2000);
        let (mut disks, mut seconds, mut seed) = (0, 0, 0);
        while disks < cuts {
            seed += 1;
            let (work, plan) = (
                LooseWork { seed, keeps: true },
                Plan { seed, ..Plan::disks((cuts / 20).max(if part.is_some() { 700 } else { 5000 })) },
            );
            let r = match part {
                None => power_cuts(&work, plan),
                Some(part) => power_cuts_in(&work, plan, part, &SimFiles::new),
            }
            .unwrap();
            assert!(r.clean(), "{part:?}, seed {seed}: {r}");
            (disks, seconds) = (disks + r.disks, seconds + r.second_cuts);
        }
        assert!(seconds > 0);
        println!("{}: {disks} disks, {seconds} of a second cut: nothing wrong", part.unwrap_or("all of it"));
    }
}

/// The disk is as bad as its word. Much can be lost, and what is erased can be back. But no text is served that
/// was not put there, and nothing panics.
#[test]
fn where_syncs_are_not_kept_nothing_wrong_is_served() {
    for seed in 1..=env("CUTS", 2000).div_ceil(2000) {
        let r = power_cuts(&LooseWork { seed, keeps: false }, Plan { seed, ..Plan::disks(2000) }).unwrap();
        println!("seed {seed}: {r}");
        assert_eq!((r.panics, r.wrong_bytes), (0, 0), "{r}");
        assert!(r.confirmed_lost > 0, "the disk kept everything: {r}");
    }
}
