//! Wiping a store that nobody has open: no text is left, a cut in the middle included (`files/mover.rs`).
use ceg_store::{
    files::{
        mover::{free_space_for, is_the_stores, wipe, wipe_folder, wipe_to_begin, Wiped, COPY},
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
    worked(files, index).close().unwrap();
}

fn worked<F: Files>(files: F, index: F) -> Store<F, RedbIndex<F>, NoRule> {
    let mut settings = Settings::default();
    settings.log.statements = 64 << 10;
    settings.log.begin_lost_anew = true;
    let (store, _) = Store::open(Arc::new(files), || RedbIndex::open(index), NoRule, settings).unwrap();
    for n in 0..60u8 {
        let bytes = TEXT.repeat(200 + usize::from(n));
        store.put(&[Put { statement: [n + 1; 32], row: [n + 1; 32], first_held: 1, bytes: &bytes }]).unwrap();
    }
    store.change(&[Change { space: 9, key: b"k", value: Some(TEXT) }]).unwrap();
    for (n, times) in [(1u8, 10), (2, 100_000)] {
        let bytes = TEXT.repeat(times);
        store.put_piece(&[n; 32], bytes.len() as u64, &mut &bytes[..]).unwrap();
    }
    store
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

fn wiped(files: usize, safe: bool) -> Wiped {
    Wiped { files, safe, not_written_over: 0, others: vec![] }
}

/// A store that lost these logs (`log-`, `own-`) and began them anew: the files of the lost ones are set aside, with texts in them, and the notes
/// about it are there.
fn with_lost_files(lost: &[&str]) -> Disk {
    let files = SimFiles::from_disk(damaged(lost), false);
    fill(files.clone(), files.clone());
    let disk = files.disk();
    let texts = with_text(&disk);
    assert!(lost.iter().all(|l| texts.iter().any(|n| n.starts_with(l))), "{texts:?}");
    assert!(disk.0.contains_key("facts-lost"), "{:?}", disk.0.keys());
    disk
}

/// The first bytes of each file of these logs are gone, and the word of how far they go, and the index is as it was.
fn damaged(lost: &[&str]) -> Disk {
    let files = SimFiles::from_disk(filled(), false);
    let logs: Vec<_> =
        files.disk().0.into_keys().filter(|n| lost.iter().any(|l| n.starts_with(&format!("{l}0")))).collect();
    assert!(logs.len() >= lost.len());
    for name in &logs {
        files.open(name, false).unwrap().unwrap().write_at(&[0; 1024], 0).unwrap();
    }
    files.delete("confirmed").unwrap();
    files.disk()
}

#[test]
fn a_cut_anywhere_and_a_second_call_leave_nothing() {
    cuts(filled());
}

#[test]
fn nor_of_a_store_that_lost_files() {
    cuts(with_lost_files(&["log-", "own-"]));
}

fn cuts(disk: Disk) {
    let files = SimFiles::from_disk(disk.clone(), true);
    let there = disk.0.len() - 1;
    assert_eq!(wipe(&files).unwrap(), wiped(there, true));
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
    let (mut halfway, mut took, mut disks) = (0, 0, 0);
    for after in 0..=record.len() {
        // every fifth place, and all near the end, with nothing, all and mixes of what was not safe
        if after % 5 != 0 && after + 8 < record.len() {
            continue;
        }
        for variant in 0..6 {
            let cut = record.disk(after, variant, &mut rng);
            // a cut that takes nothing says nothing
            disks += 1;
            took += usize::from(cut != record.killed(after).disk());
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
    assert!(took * 10 >= disks, "{took} of {disks} cuts took something");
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
    let more = files.open("reserve", false).unwrap().unwrap();
    assert!(more.write_at(b"x", 1 << 20).is_err(), "there is room");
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
    assert_eq!(wipe(&Poor(files.clone(), true)).unwrap(), wiped(disk.0.len() - 1, false));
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
    let mut failed = 0;
    for at in 0..files.operations() {
        let files = SimFiles::from_disk(disk.clone(), false);
        files.fail_at(at, Fault::Sync);
        failed += u32::from(wipe(&Strict(files)).is_err());
    }
    assert!(failed > 10, "{failed}");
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

/// A host's own files in the folder, and folders where the store has files, stay as they are, and are told.
/// A copy that is to be made once more: everything goes but the file that says what the folder is, and that one is not touched. At no cut does the folder say nothing of itself.
#[test]
fn a_wipe_that_is_to_begin_again_leaves_the_word() {
    let mut disk = filled();
    disk.0.insert(COPY.into(), Arc::new(b"a copy".to_vec()));
    let files = SimFiles::from_disk(disk.clone(), true);
    let all = wipe_to_begin(&files).unwrap();
    assert_eq!(all, wiped(disk.0.len() - 2, true));
    let left = files.disk();
    assert_eq!(left.0.keys().map(|n| &n[..]).collect::<Vec<_>>(), [COPY, "lock"]);
    let record = files.record();
    for n in 0..=record.len() {
        let after = record.disk(n, n as u64 % 5, &mut Rng(n as u64));
        assert_eq!(after.0.get(COPY).map(|f| &f[..]), Some(&b"a copy"[..]), "after {n}");
    }
}

#[test]
fn what_is_not_the_stores_stays() {
    let folder = std::env::temp_dir().join(format!("ceg-mover-others-{}", std::process::id()));
    let files = || SystemFiles::new(&folder).unwrap();
    fill(files(), files());
    let long = "ab".repeat(32);
    let others = [
        "notes.txt",
        "persist.db",
        "persist.db-wal",
        "log-1",
        "log-00000001-c",
        "own-first-b",
        "a-folder/index",
        "a-folder/log-00000001",
        "bytes/readme",
        "bytes/other/x",
        "bytes/01/short",
        &format!("bytes/01/{long}"),
    ];
    for name in others {
        let path = folder.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, name).unwrap();
    }
    for call in 0..2 {
        let mut done = wipe_folder(&folder).unwrap();
        done.others.sort();
        let mut told = others
            .map(|n| {
                if n.starts_with("a-folder") {
                    "a-folder"
                } else if n.starts_with("bytes/other") {
                    "bytes/other"
                } else {
                    n
                }
            })
            .to_vec();
        told.sort_unstable();
        told.dedup();
        assert_eq!(done.others, told);
        assert_eq!(done.files > 6, call == 0);
        for name in others {
            assert_eq!(std::fs::read(folder.join(name)).unwrap(), name.as_bytes());
        }
        assert!(!folder.join("index").exists() && !folder.join("log-00000001").exists());
    }
    std::fs::remove_dir_all(&folder).unwrap();
    // a file where the folder should be is no wiped store
    std::fs::write(&folder, "x").unwrap();
    assert!(wipe_folder(&folder).is_err());
    std::fs::remove_file(&folder).unwrap();
}

#[test]
fn the_names_of_a_store() {
    for name in [
        "log-00000001",
        "log-00000002-b",
        "own-12345678",
        "log-4294967295",
        "confirmed",
        "tidying",
        "statements-lost",
        "facts-moving",
        "not-told",
        "log-first",
        COPY,
    ] {
        assert!(is_the_stores(name), "{name}");
    }
    for name in ["log-0000001", "log-0123456789", "log-+0000001", "log-", "index-", "lock", "bytes", "facts", "logs"] {
        assert!(!is_the_stores(name), "{name}");
    }
}

/// All kinds of work that make files: erasing, tidying of both logs, a close.
fn work<F: Files>(files: &SimFiles, layer: impl Fn(SimFiles) -> F) {
    let store = worked(layer(files.clone()), layer(files.clone()));
    for n in 0..50u8 {
        store.erase(&[n + 1; 32]).unwrap();
    }
    for n in 0..store.segments() {
        // one of a lost log is refused
        let _ = store.tidy(n);
    }
    for _ in 0..40 {
        store.change(&[Change { space: 9, key: b"k", value: Some(&TEXT.repeat(4000)) }]).unwrap();
    }
    while store.tidy_facts(true).unwrap() {}
    store.close().unwrap();
}

/// **Every file that this work makes is in the list**, also one that is there only for a moment. It fails for whoever adds a file and not its name: then
/// a wipe would leave it.
#[test]
fn no_file_of_a_store_is_forgotten() {
    let mut names = std::collections::BTreeSet::new();
    let mut look = |files: SimFiles| {
        names.extend(files.touched(0..files.operations()).into_iter().map(|(_, n)| n));
        names.extend(files.disk().0.into_keys());
    };
    for start in [Disk::default(), damaged(&["log-"]), damaged(&["own-"]), damaged(&["log-", "own-"])] {
        let files = SimFiles::from_disk(start, true);
        work(&files, |files| files);
        look(files);
    }
    // one note is written only where syncs are not kept
    let files = SimFiles::new();
    work(&files, |files| Poor(files, true));
    look(files);
    for name in
        ["confirmed", "tidying", "closed", "index", "facts-lost", "not-told", "statements-lost", "log-00000001-b"]
    {
        assert!(names.contains(name), "the work never makes {name}: {names:?}");
    }
    let forgotten: Vec<_> =
        names.iter().filter(|n| !n.starts_with("bytes/") && *n != "lock" && !is_the_stores(n)).collect();
    assert!(forgotten.is_empty(), "{forgotten:?}");
}

/// A volume that writes anew elsewhere, and is full: nothing can be written over. The files go all the same, and it is told.
struct NoRoom(SimFiles);
struct NoRoomFile(<SimFiles as Files>::File);
impl Files for NoRoom {
    type File = NoRoomFile;
    fn open(&self, name: &str, create: bool) -> ceg_store::Result<Option<NoRoomFile>> {
        Ok(self.0.open(name, create)?.map(NoRoomFile))
    }
    fn delete(&self, name: &str) -> ceg_store::Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> ceg_store::Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> ceg_store::Result<Option<u64>> {
        Ok(Some(0))
    }
    fn durability(&self) -> Durability {
        self.0.durability()
    }
}
impl File for NoRoomFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> ceg_store::Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, _: &[u8], _: u64) -> ceg_store::Result<()> {
        Err(Error::Full)
    }
    fn sync(&self) -> ceg_store::Result<()> {
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> ceg_store::Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> ceg_store::Result<u64> {
        self.0.size()
    }
}

#[test]
fn where_nothing_can_be_written_over_the_files_go_all_the_same() {
    let disk = filled();
    let files = SimFiles::from_disk(disk.clone(), false);
    let done = wipe(&NoRoom(files.clone())).unwrap();
    // `copy` is empty
    let empty = disk.0.iter().filter(|(n, b)| *n != "lock" && b.is_empty()).count();
    assert_eq!((done.files, done.not_written_over), (disk.0.len() - 1, disk.0.len() - 1 - empty));
    is_wiped(&files.disk());
}
