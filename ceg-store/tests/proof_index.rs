//! Box 4 of step 1: the index deleted at any moment, and the same answers. The proofs that a caller keeps in the
//! index (`set_proof`) are the one thing that goes with it, as `Store::set_proof` says.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    index::{Commit, Index, RedbIndex},
    sim::{
        harness::{power_cuts, Ledger, Plan, Seen, Subject, FALSE_DAMAGE},
        Disk, Rng, SimFile, SimFiles,
    },
    store::Broke,
    types::{At, Entry, Position},
    Error, Result,
};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use store_common::*;

/// What can have become of the file.
const FATES: u64 = 5;

fn lose_index(disk: &Disk, fate: u64, rng: &mut Rng) -> SimFiles {
    let mut disk = disk.clone();
    if let Some(index) = disk.0.get_mut("index") {
        let len = index.len() as u64;
        let content = Arc::make_mut(index);
        match fate {
            1 => content.clear(),
            2 => content.truncate(rng.below(len) as usize),
            3 => content[rng.below(len) as usize..].iter_mut().take(9000).for_each(|b| *b = 0x5A),
            4 => content.iter_mut().for_each(|b| *b = rng.next() as u8),
            _ => _ = disk.0.remove("index"),
        }
    }
    SimFiles::from_disk(disk, false)
}

/// The workload; on every disk a cut leaves, the store as it is and the store without its index are asked the
/// same, and the second one is then looked at in every other way. An index that is damaged and not gone may cost
/// one error and one more open; one that is gone costs nothing. How many disks were asked, and how many twice.
struct WithoutIndex(Work, AtomicU64, AtomicU64);

impl Subject for WithoutIndex {
    type Store = (Sim, Sim, SimFiles, bool, bool);

    fn open(&self, files: &SimFiles) -> Result<Self::Store> {
        let disk = files.disk();
        let hash = disk.0.values().map(|c| u64::from(crc32fast::hash(c))).sum();
        let mut rng = Rng(hash);
        // deleted most of the time, or damaged in some way
        let fate = rng.below(2 * FATES);
        let files_without = lose_index(&disk, fate, &mut rng);
        let (with, without) = (open(files)?.0, open_and_ask(&files_without)?);
        self.2.fetch_add(without.4.into(), Ordering::Relaxed);
        let same = lists(&with)? == without.3 && content(&with)? == without.2;
        // gone or empty: made again at once
        let gone = !matches!(fate, 2..=4);
        Ok((with, without.0, files_without, same && !(gone && without.4), gone))
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        self.0.work(files, ledger)
    }
    fn look(&self, (_, without, files, same, gone): Self::Store, _: &SimFiles, names: &[Vec<u8>]) -> Result<Seen> {
        self.1.fetch_add(1, Ordering::Relaxed);
        let before = files.disk();
        let mut seen = match self.0.look(without, &files, names) {
            // the damage was where only a change reads. The row it was putting may be in the log
            Err(Error::Damaged { file, .. }) if !gone && file == "index" => {
                self.2.fetch_add(1, Ordering::Relaxed);
                // the next open is right, with what was changed until then
                drop(self.0.open(&files)?);
                // and from the beginning, with the index that this makes
                let files = without_index(before);
                self.0.look(self.0.open(&files)?, &files, names)?
            }
            seen => seen?,
        };
        seen.index_right &= same;
        Ok(seen)
    }
}

#[test]
fn the_index_is_gone_after_a_power_cut() {
    let cuts = env("CUTS", 1500);
    let mut disks = 0;
    for seed in 1.. {
        let work = WithoutIndex(Work::strict(500 + seed, 46), AtomicU64::new(0), AtomicU64::new(0));
        // two for each operation is the least; the second cut is in proof_cuts.rs
        let plan = Plan { seed, disks: 4000, cut_the_opening: false };
        let r = power_cuts(&work, Plan { disks: plan.disks.min(cuts), ..plan }).unwrap();
        println!("{r}");
        assert!(r.clean(), "{r}");
        println!("  {} had to be opened a second time", work.2.into_inner());
        assert!(work.1.into_inner() >= r.disks);
        disks += r.disks;
        if disks >= cuts {
            break;
        }
    }
}

/// The workload; on every disk a cut leaves, the index of another store lies there instead of its own: one with less in it,
/// or more, with the same ids, rows and keys and other texts. The open says so and takes nothing from it. The power goes in
/// that open too. Then the store runs on, and the ledger judges it as any other.
struct OtherIndex {
    work: Work,
    others: Vec<Arc<Vec<u8>>>,
    /// Opens that told of it; opens after a cut in one of those, that still found it.
    told: [AtomicU64; 2],
    /// Opens that gave `Error::Lost`.
    lost: AtomicU64,
    first: std::sync::Mutex<Option<String>>,
}

impl OtherIndex {
    fn new(seed: u64) -> Self {
        let mut of_another = settings();
        of_another.log.salt = Some(8);
        let index_of = |steps| {
            let files = SimFiles::new();
            let mut run = Run::new(&files, seed + 1000, of_another, None).unwrap();
            (0..steps).for_each(|_| run.step().unwrap());
            run.store().flush().unwrap();
            files.disk().0["index"].clone()
        };
        let others = [3, 20, 46, 90].map(index_of).into();
        OtherIndex {
            work: Work::strict(seed, 46),
            others,
            told: Default::default(),
            lost: AtomicU64::new(0),
            first: Default::default(),
        }
    }

    fn opened(&self, files: &SimFiles, cut: bool) -> Result<Sim> {
        let (s, opening) = open(files)?;
        let other = opening.index_broke == Some(Broke::OtherLog);
        self.told[usize::from(cut)].fetch_add(other.into(), Ordering::Relaxed);
        let quiet = opening.damage.is_empty() && !opening.facts_lost && !opening.statements_lost;
        if !quiet || !(cut || other) {
            self.first.lock().unwrap().get_or_insert_with(|| {
                let files: Vec<_> = files.disk().0.iter().map(|f| (f.0.clone(), f.1.len())).collect();
                format!("after a second cut: {cut}, {opening:?}, {files:?}")
            });
            return Err(Error::Invalid(FALSE_DAMAGE));
        }
        Ok(s)
    }
}

impl Subject for OtherIndex {
    type Store = Option<Sim>;

    fn open(&self, files: &SimFiles) -> Result<Self::Store> {
        let mut disk = files.disk();
        let mut rng = Rng(disk.0.values().map(|c| u64::from(crc32fast::hash(c))).sum());
        let other = &self.others[rng.below(self.others.len() as u64) as usize];
        // into the files that the harness looks at
        files.open("index", true)?.unwrap().truncate(0)?;
        files.open("index", true)?.unwrap().write_at(other, 0)?;
        disk.0.insert("index".into(), other.clone());
        let store = match self.opened(files, false) {
            // With nothing readable in this log, an index with something in it says that the log is lost. The ledger
            // then asks for all that was confirmed, which must be nothing
            Err(Error::Lost { .. }) => {
                self.lost.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            store => store?,
        };
        let copy = SimFiles::from_disk(disk, true);
        drop(self.opened(&copy, false)?);
        let record = copy.record();
        let cut = record.disk(rng.below(record.len() as u64 + 1) as usize, rng.below(4), &mut rng);
        let after = self.opened(&SimFiles::from_disk(cut, false), true)?;
        if content(&store)? != content(&after)? || lists(&store)? != lists(&after)? {
            return Err(Error::Invalid("after a cut in that open the store shows other things"));
        }
        Ok(Some(store))
    }
    fn work(&self, files: &SimFiles, ledger: &Ledger) -> Result<()> {
        self.work.work(files, ledger)
    }
    fn look(&self, store: Self::Store, files: &SimFiles, names: &[Vec<u8>]) -> Result<Seen> {
        match store {
            Some(store) => self.work.look(store, files, names),
            None => Ok(Seen { index_right: true, takes_a_new_row: true, ..Seen::default() }),
        }
    }
}

#[test]
fn the_index_of_another_store_after_a_power_cut() {
    let cuts = env("CUTS", 1500);
    let mut disks = 0;
    for seed in 1.. {
        let work = OtherIndex::new(900 + seed);
        let r = power_cuts(&work, Plan { seed, disks: cuts.min(4000), cut_the_opening: false }).unwrap();
        println!(
            "{r}\n  told of on {:?}, no log yet on {:?}; first: {:?}",
            work.told,
            work.lost,
            work.first.lock().unwrap()
        );
        assert!(r.clean(), "{r}");
        disks += r.disks;
        if disks >= cuts {
            break;
        }
    }
}

/// Between any two steps: the file goes while the store has it open, as Unix allows; the store goes on; and the
/// next open has everything. And the file goes after the process ended.
#[test]
fn the_index_goes_while_the_store_is_open() {
    let mut again = 0;
    for step in 0..2 * KINDS.len() {
        let files = SimFiles::new();
        let mut run = Run::new(&files, 77, settings(), None).unwrap();
        (0..step).for_each(|_| run.step().unwrap());
        files.delete("index").unwrap();
        // three more, some of which open the store themselves
        for _ in 0..3 {
            run.step().unwrap();
            assert_eq!(content(run.store()).unwrap(), run.truth.names(), "after step {step}");
        }
        let (want, said) = (run.truth.names(), lists(run.store()).unwrap());
        drop(run);
        for fate in 0..=FATES {
            let files = match fate {
                FATES => files.clone(),
                _ => lose_index(&files.disk(), fate, &mut Rng(step as u64)),
            };
            let (_, opening, names, lists, twice) = open_and_ask(&files).unwrap();
            again += usize::from(opening.index_made_again);
            assert!(!twice || matches!(fate, 2..=4), "after step {step}, fate {fate}");
            assert_eq!(names, want, "after step {step}, fate {fate}");
            assert_eq!(lists, said, "after step {step}, fate {fate}");
        }
    }
    println!("made again {again} times");
    assert!(again > 4 * 2 * KINDS.len());
}

/// Counts the bytes read.
#[derive(Clone)]
struct Counting(SimFiles, Arc<AtomicU64>);
struct CountingFile(SimFile, Arc<AtomicU64>);

impl Files for Counting {
    type File = CountingFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<CountingFile>> {
        Ok(self.0.open(name, create)?.map(|f| CountingFile(f, self.1.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        self.0.durability()
    }
}
impl File for CountingFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        let n = self.0.read_at(buf, at)?;
        self.1.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// redb's repair reads its whole file, several times. Whenever the power goes, an open needs none: it reads little
/// and has what was flushed last.
#[test]
fn an_open_after_a_cut_never_reads_the_whole_index() {
    let commit = |from: u64, n: u64| {
        let entry = |n: u64| Entry {
            number: n,
            statement: id(Rng(n).next()),
            row: id(Rng(!n).next()),
            first_held: 1,
            at: At { segment: 1, offset: n as u32, len: 1 },
            reading: Default::default(),
        };
        let covers = Position { segment: 1, offset: (from + n) as u32 };
        Commit { entries: (from..from + n).map(entry).collect(), covers, ..Commit::default() }
    };
    let files = SimFiles::new();
    let mut index = RedbIndex::open(files.clone()).unwrap();
    index.add(&commit(1, 20_000)).unwrap();
    index.flush().unwrap();
    drop(index);
    let files = SimFiles::from_disk(files.disk(), true);
    let size = files.disk().0["index"].len() as u64;
    let mut index = RedbIndex::open(files.clone()).unwrap();
    // (operations when the flush began and was done, what it covers)
    let mut flushed = vec![(0, 0, 20_001)];
    for n in 0..6 {
        index.add(&commit(20_001 + n * 50, 50)).unwrap();
        let before = files.operations();
        index.flush().unwrap();
        flushed.push((before, files.operations(), 20_051 + n as u32 * 50));
    }
    let record = files.record();
    let (mut most, mut disks) = (0, 0);
    let step = record.len().div_ceil(150);
    // at the end of each flush, and all along
    let ends = flushed.iter().flat_map(|f| [f.1 as usize - usize::from(f.1 > 0), f.1 as usize]);
    for after in (0..record.len()).step_by(step).chain(ends) {
        for variant in 0..4 {
            let disk = record.disk(after, variant, &mut Rng(after as u64 * 4 + variant));
            let read = Arc::new(AtomicU64::new(0));
            let index = RedbIndex::open(Counting(SimFiles::from_disk(disk, false), read.clone())).unwrap();
            let covers = index.covers().0.offset;
            let safe = flushed.iter().filter(|f| f.1 <= after as u64).map(|f| f.2).max().unwrap();
            let begun = flushed.iter().filter(|f| f.0 <= after as u64).map(|f| f.2).max().unwrap();
            assert!((safe..=begun).contains(&covers), "cut after {after}, disk {variant}: {covers}, not {safe}");
            most = most.max(read.load(Ordering::Relaxed));
            disks += 1;
        }
    }
    println!("{disks} disks: at most {} KB read of {} KB", most >> 10, size >> 10);
    assert!(size > 4 << 20 && most < size / 10, "{most} bytes read of {size}");
}
