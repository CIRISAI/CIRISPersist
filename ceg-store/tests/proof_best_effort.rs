//! The store on files that do not promise that a sync keeps anything (`Durability::BestEffort`): there it opens the
//! log twice and believes an index only after a close.
//!
//! `CUTS=100000 cargo test --release --test proof_best_effort -- --nocapture`
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    sim::{
        harness::{power_cuts, power_cuts_in, Found, Ledger, Plan, Seen, Subject, FALSE_DAMAGE},
        Disk, SimFile, SimFiles,
    },
    store::{Opening, Settings, Store},
    types::Put,
    Error, Result,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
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
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.files.names(folder)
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
        Store::open(Arc::new(self.clone()), || settings.open_index(self.clone()), ByBytes(version), settings)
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
    /// Disks on which a second open was not as the first, and the first such.
    other: Mutex<(u64, String)>,
    index: Mutex<Index>,
    /// Why a store did not open; how often; how often it did when the caller said to begin a lost log anew.
    refused: Mutex<BTreeMap<String, (u64, u64)>>,
    /// Statements that were wholly on a disk, all shown, and facts with their last value or none; and what was not right about that, how often.
    on_disk: Mutex<(u64, BTreeMap<String, u64>)>,
}

/// What the index changes: the same disk opened with it and without.
#[derive(Clone, Copy, Debug, Default)]
struct Index {
    refuses_with: u64,
    refuses_without: u64,
    /// One of the two opens and the other does not.
    differ: u64,
    /// Disks with something that reads as damaged or gone with the index and is sound without it, and how many things.
    better_without: u64,
    things: u64,
}

impl LooseWork {
    fn new(seed: u64, keeps: bool) -> Self {
        LooseWork {
            seed,
            keeps,
            other: Mutex::default(),
            index: Mutex::default(),
            refused: Mutex::default(),
            on_disk: Mutex::default(),
        }
    }
    /// Without an index both times, as it is there after every end that was no close.
    fn open_twice(&self, disk: Disk) {
        let content = |disk: Disk| {
            let store = self.place(&SimFiles::from_disk(disk, false)).open_store(1, settings());
            store.map(|(s, _)| content(&s).unwrap_or_default()).ok()
        };
        let (with, without) = (content(disk.clone()), content(without_index(disk.clone()).disk()));
        {
            let mut i = self.index.lock().unwrap();
            i.refuses_with += u64::from(with.is_none());
            i.refuses_without += u64::from(without.is_none());
            i.differ += u64::from(with.is_none() != without.is_none());
            if let (Some(with), Some(without)) = (with, without) {
                let better = without.iter().filter(|(n, v)| **v != Found::Erased && !with.contains_key(*n)).count();
                i.better_without += u64::from(better > 0);
                i.things += better as u64;
            }
        }
        let files = without_index(disk);
        let open = |files: &SimFiles| self.place(files).open_store(1, settings());
        // one that does not open is counted by the harness
        let Ok((store, _)) = open(&files) else { return };
        let Err(e) = same_again(&store, &files, true, &open) else { return };
        let mut other = self.other.lock().unwrap();
        other.0 += 1;
        if other.0 == 1 {
            other.1 = e.to_string();
        }
    }
    /// It did not open. Said to begin a lost log anew, it must: and tell what is lost, take every change, and open
    /// again without that word.
    fn with_the_word(&self, why: &Error, disk: Disk) {
        let mut why = why.to_string();
        why.truncate(why.find('-').unwrap_or(why.len()));
        let files = SimFiles::from_disk(disk, false);
        let mut anew = settings();
        // A salt of its own, as a real log draws one. With the old one what is left of the lost log could be read
        // again, and its numbers are given a second time.
        (anew.log.begin_lost_anew, anew.log.salt) = (true, Some(8));
        let opened = self.place(&files).open_store(1, anew);
        if let Ok((_, opening)) = &opened {
            assert!(!opening.damage.is_empty(), "a log was begun anew and nobody is told");
            assert!(opening.facts_lost || !why.contains("own"), "the facts were begun anew and nobody is told");
        }
        let done = opened.and_then(|(store, _)| look_at(store, &files, settings(), || self.open(&files)));
        let right = done.is_ok_and(|seen| seen.takes_a_new_row && seen.index_right);
        let mut refused = self.refused.lock().unwrap();
        let count = refused.entry(why).or_default();
        *count = (count.0 + 1, count.1 + u64::from(right));
    }
    fn place(&self, files: &SimFiles) -> Loose {
        Loose { files: files.clone(), keeps: self.keeps }
    }
}

impl Subject for LooseWork {
    type Store = On<Loose>;
    fn open(&self, files: &SimFiles) -> Result<Self::Store> {
        if !self.keeps {
            self.open_twice(files.disk());
        }
        let before = (!self.keeps).then(|| files.disk());
        let opened = self.place(files).open_store(1, settings());
        match (&opened, before) {
            (Err(e), Some(before)) => self.with_the_word(e, before),
            // the disk may lose anything, but what it kept is for the store to show
            (Ok((store, _)), Some(before)) => {
                let found = nothing_on_the_disk_is_passed_over(store, &before, &files.disk())
                    .and_then(|n| Ok(n + no_older_value_is_served(store, &files.disk())?));
                let mut on_disk = self.on_disk.lock().unwrap();
                match found {
                    Ok(n) => on_disk.0 += n,
                    Err(e) => *on_disk.1.entry(e).or_default() += 1,
                }
            }
            _ => {}
        }
        let (store, opening) = opened?;
        unrecorded_is_right(&store, &files.disk(), &opening)?;
        match self.keeps && !opening.damage.is_empty() {
            true => Err(Error::Invalid(FALSE_DAMAGE)),
            false => Ok(store),
        }
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        let mut run = Run::new(&self.place(files), self.seed, settings(), Some(ledger))?;
        (0..2 * KINDS.len() + 6).try_for_each(|_| run.step())
    }
    fn look(&self, store: Self::Store, files: &SimFiles, _: &[Vec<u8>]) -> Result<Seen> {
        if self.keeps {
            same_again(&store, files, true, &|files| self.place(files).open_store(1, settings()))?;
        }
        look_at(store, files, settings(), || self.open(files))
    }
}

/// The disk is better than its word: nothing is lost, although every open looks at the log first, mends it, and
/// throws the index away.
#[test]
fn a_first_look_costs_nothing_where_syncs_are_kept() {
    let cuts = env("CUTS", 700);
    let parts = [Some("Tidy"), Some("Close"), Some("End"), Some("Erase"), None];
    for part in if cuts > 700 { &parts[..] } else { &parts[..2] } {
        let (mut disks, mut seconds, mut seed) = (0, 0, 0);
        while disks < cuts {
            seed += 1;
            let (work, plan) = (
                LooseWork::new(seed, true),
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
/// was not put there, nothing panics, a second open is as the first, and the index does not decide whether it opens.
#[test]
fn where_syncs_are_not_kept_nothing_wrong_is_served() {
    let (others, disks) = without_syncs();
    assert_eq!(others, 0, "of {disks} disks");
}

/// On how many disks a second open was not as the first, and of how many. `FROM`: the first workload.
fn without_syncs() -> (u64, u64) {
    // each workload is looked at before any of them fails
    let (mut all, mut wrong) = ((0, 0), 0);
    let first = env("FROM", 1);
    for seed in first..first + env("CUTS", 700).div_ceil(2000) {
        let work = LooseWork::new(seed, false);
        let r =
            power_cuts(&work, Plan { seed, ..Plan::disks(if env("CUTS", 700) > 700 { 2000 } else { 10 }) }).unwrap();
        println!("seed {seed}: {r}");
        assert_eq!((r.panics, r.wrong_bytes), (0, 0), "{r}");
        assert!(r.confirmed_lost > 0, "the disk kept everything: {r}");
        let index = work.index.into_inner().unwrap();
        println!("  {index:?}");
        assert_eq!((index.differ, index.better_without), (0, 0));
        let refused = work.refused.into_inner().unwrap();
        println!("  why it did not open: how often, and how often it did with the word: {refused:?}");
        assert!(refused.values().all(|r| r.0 == r.1), "{refused:?}");
        let (shown, not) = work.on_disk.into_inner().unwrap();
        println!(
            "  {shown} statements that were wholly on the disk, all shown, and facts of which no older value is served; not right: {} {:?}",
            not.values().sum::<u64>(),
            not.iter().take(6).collect::<Vec<_>>()
        );
        assert!(shown > 100);
        wrong += not.values().sum::<u64>();
        let (others, first) = work.other.into_inner().unwrap();
        println!("  on {others} a second open was not as the first {first}");
        println!(
            "  {} times a later open was silent about the words, and says that something may be lost",
            WORDS_TOLD_ONCE.load(std::sync::atomic::Ordering::Relaxed)
        );
        all = (all.0 + others, all.1 + r.disks);
    }
    assert_eq!(wrong, 0, "disks on which something is passed over, or an older value is served");
    all
}

/// A segment that was tidied has lost its end, at the end of a commit, and the index is gone. Two statements are
/// missing and the opening tells of no damage: of a segment that was not tidied the next one's header knows how long
/// it was (`previous_end`), and of one that was, nobody does.
///
/// What follows from it: if the lost part had the record of an erasure, and the row was put again later, and that is
/// damaged, the row is called erased and not damaged (`unsaid` in `src/log/walk.rs`).
#[test]
fn a_tidied_segment_that_lost_its_end_is_told_of() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let text = statement(&[], &[], 0, 0, &[7; 600]);
    let put = |n: u64| s.put(&[Put { statement: id(100 + n), row: id(n), first_held: 1, bytes: &text }]).unwrap();
    (0..12).for_each(|n| _ = put(n));
    s.erase(&id(0)).unwrap();
    let lost = |tidied: bool, name: &str| {
        let mut disk = files.disk();
        disk.0.remove("index");
        let in_it: Vec<_> = s.feed(0, usize::MAX).unwrap().into_iter().filter(|h| h.at.segment == 1).collect();
        let first_lost = in_it[in_it.len() - 2].at.offset as usize;
        Arc::make_mut(disk.0.get_mut(name).unwrap()).truncate(first_lost);
        let (s, opening) = open(&SimFiles::from_disk(disk, false)).unwrap();
        assert_eq!(s.feed(0, usize::MAX).unwrap().len(), 10, "tidied: {tidied}");
        println!("tidied: {tidied}, damage: {:?}", opening.damage);
        !opening.damage.is_empty()
    };
    assert!(lost(false, "log-00000001"));
    assert!(s.tidy(1).unwrap());
    assert!(lost(true, "log-00000001-b"), "two statements are gone and nobody is told");
}

/// Two opens of one disk do not find the same. The last segment has lost its header and its only commit. The first open
/// tells of that and cuts the file to the length of a header. A file so long and without a header is to the next open
/// one that was never begun: so the segment before is the last, and damage in its last commit is taken for a torn end.
/// The commit is cut off, the sound statements in it too, and nobody is told.
///
/// The index has to be gone at the second open, as it is after each open that was not closed where syncs are not kept.
#[test]
fn a_second_open_finds_what_the_first_one_found() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    let text = statement(&[], &[], 0, 0, &[7; 700]);
    let put = |n: u64| Put { statement: id(100 + n), row: id(n), first_held: 1, bytes: &text };
    s.put(&[put(1)]).unwrap();
    s.put(&[put(2), put(3), put(4)]).unwrap();
    let damaged = s.voices(&id(3)).unwrap()[0].at;
    s.put(&[put(5), put(6), put(7)]).unwrap();
    assert_eq!(s.segments(), 2);
    drop(s);
    let mut disk = files.disk();
    disk.0.remove("index");
    Arc::make_mut(disk.0.get_mut("log-00000001").unwrap())[(damaged.offset + damaged.len) as usize - 100] ^= 1;
    Arc::make_mut(disk.0.get_mut("log-00000002").unwrap()).fill(0);
    let mut found = vec![];
    for _ in 0..2 {
        let files = SimFiles::from_disk(disk.clone(), false);
        let (s, opening) = open(&files).unwrap();
        let numbers: Vec<_> = s.feed(0, 99).unwrap().iter().map(|h| h.number).collect();
        println!("rows {numbers:?}, {} bytes cut, damage {:?}", opening.cut, opening.damage);
        found.push(numbers);
        drop(s);
        disk = files.disk();
        disk.0.remove("index");
    }
    assert_eq!(found[1], found[0], "the second open lost what the first one had shown");
}

/// A key has three records: a value, the value that took its place, and the last word, which is lost. The second was
/// overwritten when the third came, but where syncs are not kept the overwriting of the first may be lost: it is whole.
/// Then the first is never served, for the second says that it is old; and every open lists the key or none does. With the
/// commit of the second whole, and with damage in it.
#[test]
fn a_key_whose_last_word_is_lost_is_listed_by_every_open_or_by_none() {
    let mut wrong = vec![];
    for damaged in [true, false] {
        let files = SimFiles::new();
        let (s, _) = open(&files).unwrap();
        let put = |key, value| ceg_store::log::Change { space: 1, key, value: Some(value) };
        s.change(&[put(b"kk", b"the first value of it")]).unwrap();
        let first = files.disk().0["own-00000001"].clone();
        s.change(&[put(b"kk", b"the second one"), put(b"l", b"in the same commit")]).unwrap();
        // so that this one is not the last, which is seen to before anything is shown
        s.change(&[put(b"m", b"another")]).unwrap();
        let before = files.disk().0["own-00000001"].len();
        s.change(&[put(b"kk", b"the last word")]).unwrap();
        drop(s);
        let mut disk = without_index(files.disk()).disk();
        let own = Arc::make_mut(disk.0.get_mut("own-00000001").unwrap());
        own.truncate(before);
        own[..first.len()].copy_from_slice(&first);
        let beside = own.windows(18).position(|w| w == b"in the same commit").unwrap();
        own[beside] ^= u8::from(damaged);
        let found = [1, 2, 3].map(|_| {
            let files = SimFiles::from_disk(disk.clone(), false);
            let (s, opening) = open(&files).unwrap();
            let read = s.fact(1, b"kk").map_err(|e| e.to_string());
            let listed = s.facts(1, &[], 9).unwrap();
            println!("damage between {damaged}: lists {listed:?}, reads {read:?}; {opening:?}");
            drop(s);
            disk = without_index(files.disk()).disk();
            (listed, matches!(read, Ok(Some(_))))
        });
        if found.iter().any(|f| f.1) {
            wrong.push((damaged, "an old value is served"));
        }
        if found.iter().any(|f| f.0 != found[0].0) {
            wrong.push((damaged, "one open lists the key and another does not"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
