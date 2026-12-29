//! Wiping a store that nobody has open: no text is left, a cut in the middle included (`files/mover.rs`).
use ceg_store::{
    files::{
        mover::{free_space_for, wipe, wipe_folder, Wiped, COPY},
        Durability, File, Files, SystemFiles,
    },
    index::RedbIndex,
    log::Change,
    sim::{Disk, Fault, Rng, SimFiles},
    store::{Settings, Store},
    types::{Put, Reading, Rule},
    Error,
};
use std::sync::{
    atomic::{AtomicBool, Ordering::SeqCst},
    Arc,
};

const TEXT: &[u8] = b"somebodys-words";

struct NoRule;
impl Rule for NoRule {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, _: &[u8]) -> Reading {
        Reading::default()
    }
}

/// Statements, a fact, and two pieces, all with the text in them. A segment is small, so there are several.
fn fill<F: Files>(files: F, index: F) {
    let mut settings = Settings::default();
    settings.log.statements = 64 << 10;
    let (store, _) = Store::open(Arc::new(files), || RedbIndex::open(index), NoRule, settings).unwrap();
    for n in 0..60u8 {
        let bytes = TEXT.repeat(200 + usize::from(n));
        store.put(&[Put { statement: [n + 1; 32], row: [n + 1; 32], first_held: 1, bytes: &bytes }]).unwrap();
    }
    store.change(&[Change { space: 9, key: b"k", value: Some(TEXT) }]).unwrap();
    for (n, times) in [(1u8, 10), (2, 100_000)] {
        let bytes = TEXT.repeat(times);
        assert!(store.put_piece(&[n; 32], bytes.len() as u64, &mut &bytes[..]).unwrap());
    }
    store.close().unwrap();
}

fn filled() -> Disk {
    let files = SimFiles::new();
    fill(files.clone(), files.clone());
    // a store in memory makes no such file, and a real folder has one
    files.open("lock", true).unwrap();
    files.open(COPY, true).unwrap();
    let disk = files.disk();
    assert!(disk.0.len() > 6, "too few files: {:?}", disk.0.keys());
    for part in ["log-", "own-", "bytes/"] {
        assert!(with_text(&disk).iter().any(|n| n.starts_with(part)), "no text in {part}");
    }
    disk
}

fn with_text(disk: &Disk) -> Vec<String> {
    let has = |b: &[u8]| b.windows(TEXT.len()).any(|w| w == TEXT);
    disk.0.iter().filter(|(_, b)| has(b)).map(|(n, _)| n.clone()).collect()
}

/// Only the lock is there, or files that a power cut brought back: empty ones.
fn is_wiped(disk: &Disk) {
    let left: Vec<_> = disk.0.iter().filter(|(n, b)| *n != "lock" && !b.is_empty()).map(|(n, _)| n).collect();
    assert!(left.is_empty(), "{left:?} have something in them");
}

#[test]
fn a_cut_anywhere_and_a_second_call_leave_nothing() {
    let disk = filled();
    let files = SimFiles::from_disk(disk.clone(), true);
    let there = disk.0.len() - 1;
    assert_eq!(wipe(&files).unwrap(), Wiped { files: there, safe: true });
    assert_eq!(files.disk().0.keys().collect::<Vec<_>>(), ["lock"]);
    // what says that it is a copy is there as long as anything is
    for after in 0..files.record().len() {
        for variant in 0..3 {
            let cut = files.record().disk(after, variant, &mut Rng(after as u64));
            assert!(cut.0.contains_key(COPY) || with_text(&cut).is_empty(), "after {after} nothing says what this is");
        }
    }
    let record = files.record();
    let mut rng = Rng(7);
    let mut halfway = 0;
    for after in 0..=record.len() {
        // every fifth place, and all near the end, with nothing, all and mixes of what was not safe
        if after % 5 != 0 && after + 8 < record.len() {
            continue;
        }
        for variant in 0..6 {
            let cut = record.disk(after, variant, &mut rng);
            if after == record.len() {
                is_wiped(&cut);
            }
            halfway += usize::from(!with_text(&cut).is_empty());
            let again = SimFiles::from_disk(cut, true);
            wipe(&again).unwrap();
            let done = again.record();
            for variant in 0..3 {
                is_wiped(&done.disk(done.len(), variant, &mut rng));
            }
        }
    }
    assert!(halfway > 10, "no cut fell into the middle");
}

#[test]
fn it_is_never_said_to_be_done_after_an_error() {
    let disk = filled();
    let files = SimFiles::from_disk(disk.clone(), false);
    wipe(&files).unwrap();
    let mut errors = 0;
    for at in 0..files.operations() {
        for fault in [Fault::ShortWrite, Fault::Sync] {
            let files = SimFiles::from_disk(disk.clone(), true);
            files.fail_at(at, fault);
            if wipe(&files).is_err() {
                errors += 1;
                files.heal();
                wipe(&files).unwrap();
            }
            let record = files.record();
            is_wiped(&record.disk(record.len(), 0, &mut Rng(at)));
        }
    }
    assert!(errors > 10, "{errors}");
}

#[test]
fn a_full_disk_does_not_stop_it() {
    let files = SimFiles::from_disk(filled(), false);
    files.set_free(Some(0));
    wipe(&files).unwrap();
    is_wiped(&files.disk());
}

/// The simulated disk, on a host that keeps no syncs or cannot list.
struct Poor(SimFiles, bool);
impl Files for Poor {
    type File = <SimFiles as Files>::File;
    fn open(&self, name: &str, create: bool) -> ceg_store::Result<Option<Self::File>> {
        self.0.open(name, create)
    }
    fn delete(&self, name: &str) -> ceg_store::Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> ceg_store::Result<Option<Vec<String>>> {
        if self.1 {
            self.0.names(folder)
        } else {
            Ok(None)
        }
    }
    fn free_space(&self) -> ceg_store::Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        Durability::BestEffort
    }
}

#[test]
fn a_poor_host_is_told_so() {
    let disk = filled();
    let files = SimFiles::from_disk(disk.clone(), false);
    assert!(matches!(wipe(&Poor(files.clone(), false)), Err(Error::Invalid(_))));
    assert_eq!(files.disk(), disk, "files that cannot be listed were touched");
    assert_eq!(wipe(&Poor(files.clone(), true)).unwrap(), Wiped { files: disk.0.len() - 1, safe: false });
    is_wiped(&files.disk());
}

/// Cutting or deleting a file gives its blocks back as they are on the medium, and the simulated disk does not show that. So this looks at
/// the file at that moment: it has to be zeros, and those synced.
struct Strict(SimFiles);
struct StrictFile(<SimFiles as Files>::File, AtomicBool);
impl StrictFile {
    fn is_zeros(&self) {
        assert!(!self.1.load(SeqCst), "given back before what was written over it was synced");
        let mut b = vec![0; self.0.size().unwrap() as usize];
        self.0.read_at(&mut b, 0).unwrap();
        assert!(b.iter().all(|b| *b == 0), "given back with something in it");
    }
}
impl Files for Strict {
    type File = StrictFile;
    fn open(&self, name: &str, create: bool) -> ceg_store::Result<Option<StrictFile>> {
        Ok(self.0.open(name, create)?.map(|f| StrictFile(f, AtomicBool::new(false))))
    }
    fn delete(&self, name: &str) -> ceg_store::Result<()> {
        if let Some(f) = self.open(name, false)? {
            f.is_zeros();
        }
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> ceg_store::Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> ceg_store::Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        self.0.durability()
    }
}
impl File for StrictFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> ceg_store::Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> ceg_store::Result<()> {
        self.1.store(true, SeqCst);
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> ceg_store::Result<()> {
        self.0.sync()?;
        self.1.store(false, SeqCst);
        Ok(())
    }
    fn truncate(&self, len: u64) -> ceg_store::Result<()> {
        self.is_zeros();
        self.0.truncate(len)
    }
    fn size(&self) -> ceg_store::Result<u64> {
        self.0.size()
    }
}

#[test]
fn no_block_is_given_back_with_a_text_in_it() {
    let disk = filled();
    let files = SimFiles::from_disk(disk.clone(), false);
    wipe(&Strict(files.clone())).unwrap();
    for at in 0..files.operations() {
        let files = SimFiles::from_disk(disk.clone(), false);
        files.fail_at(at, Fault::Sync);
        let _ = wipe(&Strict(files));
    }
}

#[test]
fn a_real_folder_with_its_lock() {
    let above = std::env::temp_dir().join(format!("ceg-mover-{}", std::process::id()));
    let folder = above.join("a").join("store");
    assert_eq!(wipe_folder(&folder).unwrap().files, 0);
    assert!(free_space_for(&folder).unwrap() > 0);
    assert!(!above.exists(), "a folder was made");

    let files = || SystemFiles::new(&folder).unwrap();
    let lock = files().lock().unwrap();
    fill(files(), files());
    let bytes = || {
        let (mut all, mut folders) = (vec![], vec![folder.clone()]);
        while let Some(f) = folders.pop() {
            for e in std::fs::read_dir(f).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    folders.push(p);
                } else if !p.ends_with("lock") {
                    all.push(std::fs::read(p).unwrap());
                }
            }
        }
        all
    };
    let before = bytes();
    assert!(before.len() > 6);
    assert!(matches!(wipe_folder(&folder), Err(Error::Locked)));
    assert_eq!(bytes(), before, "somebody has it, and it was touched");
    drop(lock);
    assert_eq!(wipe_folder(&folder).unwrap().files, before.len());
    assert!(bytes().is_empty());
    assert!(folder.join("lock").exists());
    // and it is a new store
    fill(files(), files());
    assert!(!bytes().is_empty());
    std::fs::remove_dir_all(&above).unwrap();
}
