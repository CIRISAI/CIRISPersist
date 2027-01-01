//! The system's files: Linux, macOS, Windows, Android and iOS.
//!
//! # What a sync does
//!
//! `std`'s `File::sync_all` is `fsync` on Linux and Android, `fcntl(F_FULLFSYNC)` on macOS and iOS (read in
//! the standard library's source, `sys/fs/unix.rs`, 1.97.0: a plain `fsync` there leaves the bytes in the
//! drive's cache) and `FlushFileBuffers` on Windows. So a sync reaches the medium on each, as far as the drive
//! tells the truth. Where a volume does not know `F_FULLFSYNC` (some network drives) the sync fails, and says so.
//!
//! # When a name is safe
//!
//! [`Files::open`] says what is owed: a file's name, and those of the folders it is in, are safe before `open`
//! gives the file, whoever made it. Here:
//!
//! - **On Unix** a name is in its folder, and syncing the file does not promise to keep it. So a folder is
//!   synced after a file or a folder is made in it. A process that was killed in between leaves names nobody has
//!   made safe: the first file that a process opens in a folder syncs that folder and every one above it up to
//!   the store's. A volume that cannot sync a folder makes this `BestEffort`.
//! - **On Windows** `std` has no way to sync a folder, and Microsoft documents none. The file itself is synced
//!   instead: when it is made, and when a process opens one that was there with `create`, the first time. One
//!   that is opened without `create` is given as it is, as the contract allows such a host: reading a piece costs
//!   no sync. **Known:** the documentation says that metadata is cached and that `FlushFileBuffers` on the file
//!   writes it. **Assumed:** that this holds for its name and for the folders above it. It says nothing of
//!   names. No test here cuts the power of a Windows machine, so [`SystemFiles::durability`] says `Synced`
//!   there on that assumption.
//!
//! Nothing waits for a sync but who needs it: a name that is being made is marked, and only who finds that very
//! name waits until it is safe. The syncs themselves, those of the first open in a folder too, hold no lock; two
//! threads that both come first to a folder both sync it.
//!
//! A delete is made safe on Unix, and may come back on Windows. The contract does not promise it.
use super::{can_be_in, check_folder, check_name, Durability, File, Files};
use crate::{lock::Lock, Error, Result};
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Condvar, Mutex, MutexGuard, PoisonError,
    },
};

/// A folder of the system's files.
pub struct SystemFiles {
    root: PathBuf,
    names: Mutex<Names>,
    /// A name is no longer being made.
    made: Condvar,
    /// Folders cannot be synced, so each file is: Windows.
    #[cfg(test)]
    by_file: bool,
    /// A folder could not be synced here.
    unsynced: AtomicBool,
}

/// What is known of names. Never held during a sync.
#[derive(Default)]
struct Names {
    /// The folders in which every name is safe that is not in `making`, and their own names too. With `by_file`
    /// the files that were found and synced.
    safe: HashSet<PathBuf>,
    /// Names that are being made, each by one thread. This and `failed` have few names if any, and lists: a tree
    /// of paths is 8 KB of code.
    making: Vec<PathBuf>,
    /// With `by_file`: files that this process made and could not sync.
    failed: Vec<PathBuf>,
    /// How many syncs of a folder failed. Who began before the last of them cannot say that a folder is safe.
    failures: u64,
}

/// One of the system's files.
pub struct SystemFile(fs::File);

/// A full disk has an error of its own; every other one is the system's.
pub(crate) fn error(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Error::Full,
        _ => Error::Io(e),
    }
}

// What was done to folders and entries, in order, for the test that no entry is left unsafe.
#[cfg(test)]
thread_local!(static STEPS: std::cell::RefCell<Vec<(&'static str, PathBuf)>> = Default::default());

fn step(_what: &'static str, _path: &Path) {
    #[cfg(test)]
    STEPS.with(|s| s.borrow_mut().push((_what, _path.to_owned())));
}

/// Sync a folder. False: this volume cannot.
#[cfg(unix)]
fn sync_folder(folder: &Path) -> io::Result<bool> {
    step("sync", folder);
    #[cfg(test)]
    tests::slow(folder);
    #[cfg(test)]
    tests::fail()?;
    match fs::File::open(folder)?.sync_all() {
        Err(e) if matches!(e.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported) => Ok(false),
        done => done.map(|()| true),
    }
}
#[cfg(windows)]
fn sync_folder(folder: &Path) -> io::Result<bool> {
    step("sync", folder);
    Ok(true)
}

impl SystemFiles {
    /// The files of this folder, which is made if it is not there. It takes no lock: see [`crate::lock`].
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = std::path::absolute(root.into()).map_err(error)?;
        let s = SystemFiles {
            root,
            names: Default::default(),
            made: Condvar::new(),
            #[cfg(test)]
            by_file: cfg!(windows),
            unsynced: AtomicBool::new(false),
        };
        s.make_folder(&s.root)?;
        // a process that died after making the folder may have left its entry unsafe; one we may not
        // sync (on a phone the folder above can be closed to us) is not ours, and was there before
        if let Some(above) = s.root.parent() {
            let _ = sync_folder(above);
        }
        Ok(s)
    }

    /// The store's lock, `<store>/lock`. `Error::Locked`: another process, or another part of this one, has it.
    pub fn lock(&self) -> Result<Lock> {
        Lock::take(&self.root)
    }

    /// Copy a file of another folder here, with the system's own copy. It is not safe, and neither is its name: see [`SystemFiles::settle`]. False: there is none.
    pub(crate) fn take_from(&self, folder: &Path, name: &str) -> Result<bool> {
        check_name(name)?;
        let (from, to) = (folder.join(name), self.root.join(name));
        fs::create_dir_all(to.parent().unwrap_or(&self.root)).map_err(error)?;
        // macOS shares blocks only with a file that is not there
        match fs::remove_file(&to) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(error(e)),
            _ => {}
        }
        step("file", &to);
        match fs::copy(from, to) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            done => done.map(|_| true).map_err(error),
        }
    }

    /// Make files that [`SystemFiles::take_from`] made safe, each with its name.
    pub(crate) fn settle<'n>(&self, names: impl IntoIterator<Item = &'n String>) -> Result<()> {
        let mut folders = std::collections::BTreeSet::from([self.root.clone()]);
        for name in names {
            let path = self.root.join(name);
            step("sync", &path);
            // Windows syncs only what is open for writing
            fs::OpenOptions::new().write(true).open(&path).and_then(|f| f.sync_all()).map_err(error)?;
            folders.extend(path.ancestors().skip(1).take_while(|f| f.starts_with(&self.root)).map(Path::to_owned));
        }
        // those in others first
        folders.iter().rev().try_for_each(|f| self.sync_folder(f))
    }

    /// Known when it is built, so that no system has the other's code; the tests try both.
    fn by_file(&self) -> bool {
        #[cfg(test)]
        return self.by_file;
        #[cfg(not(test))]
        cfg!(windows)
    }

    fn names(&self) -> MutexGuard<'_, Names> {
        self.names.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is known, once nobody is making this name.
    fn not_making(&self, path: &Path) -> MutexGuard<'_, Names> {
        let wait = |n: &mut Names| n.making.iter().any(|p| p == path);
        self.made.wait_while(self.names(), wait).unwrap_or_else(PoisonError::into_inner)
    }

    /// Sync a folder's entries. After a failure no folder is known to be safe, and the next use tries again.
    fn sync_folder(&self, folder: &Path) -> Result<()> {
        match sync_folder(folder) {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.unsynced.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                let mut names = self.names();
                names.failures += 1;
                if !self.by_file() {
                    names.safe.clear();
                }
                Err(error(e))
            }
        }
    }

    /// Make a folder and those above it that are not there, each one's entry safe.
    fn make_folder(&self, folder: &Path) -> Result<()> {
        if folder.is_dir() {
            return Ok(());
        }
        let Some(above) = folder.parent() else { return Err(Error::Invalid("a store in no folder")) };
        self.make_folder(above)?;
        step("folder", folder);
        match fs::create_dir(folder) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(error(e)),
            _ => {}
        }
        self.sync_folder(above)
    }

    /// Make safe every name in this folder that is there now, and those of the folders above it. An earlier
    /// process may have been killed before it did.
    fn make_folder_safe(&self, folder: &Path) -> Result<()> {
        let failures = {
            let names = self.names();
            if names.safe.contains(folder) {
                return Ok(());
            }
            names.failures
        };
        for f in folder.ancestors().take_while(|f| f.starts_with(&self.root)) {
            self.sync_folder(f)?;
        }
        let mut names = self.names();
        // a file made meanwhile whose sync failed is one that these syncs may not have seen
        if names.failures == failures {
            names.safe.insert(folder.to_owned());
        }
        Ok(())
    }

    fn sync_file(&self, file: &fs::File, path: &Path) -> Result<()> {
        step("sync", path);
        let done = file.sync_all();
        #[cfg(test)]
        let done = done.and(tests::fail());
        let done = done.map_err(error);
        let mut names = self.names();
        names.failed.retain(|p| p != path);
        if done.is_err() {
            names.failed.push(path.to_owned());
        }
        done
    }

    /// A file that was there: its name is safe when this returns, or as [`Files`] allows where folders cannot be
    /// synced.
    fn found(&self, file: &fs::File, path: &Path, folder: &Path, create: bool) -> Result<()> {
        let names = self.not_making(path);
        if !self.by_file() {
            let safe = names.safe.contains(folder);
            drop(names);
            return if safe { Ok(()) } else { self.make_folder_safe(folder) };
        }
        let to_do = names.failed.iter().any(|p| p == path) || create && !names.safe.contains(path);
        drop(names);
        if to_do {
            self.sync_file(file, path)?;
            if create {
                self.names().safe.insert(path.to_owned());
            }
        }
        Ok(())
    }

    /// A file that was not there. The name is marked before there is a file, so nobody finds it unmarked.
    fn make(&self, path: &Path, folder: &Path) -> Result<fs::File> {
        self.not_making(path).making.push(path.to_owned());
        let _mark = Mark { files: self, path };
        self.make_folder(folder)?;
        step("file", path);
        let how = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path);
        let file = how.map_err(error)?;
        if self.by_file() {
            self.sync_file(&file, path)?;
        } else if self.names().safe.contains(folder) {
            // those above are safe already
            self.sync_folder(folder)?;
        } else {
            self.make_folder_safe(folder)?;
        }
        Ok(file)
    }
}

/// A name is being made as long as this is there.
struct Mark<'a> {
    files: &'a SystemFiles,
    path: &'a Path,
}

impl Drop for Mark<'_> {
    fn drop(&mut self) {
        self.files.names().making.retain(|p| p != self.path);
        self.files.made.notify_all();
    }
}

impl Files for SystemFiles {
    type File = SystemFile;

    fn open(&self, name: &str, create: bool) -> Result<Option<SystemFile>> {
        check_name(name)?;
        let path = self.root.join(name);
        let folder = path.parent().unwrap_or(&self.root);
        match fs::OpenOptions::new().read(true).write(true).open(&path) {
            Ok(f) => {
                self.found(&f, &path, folder, create)?;
                Ok(Some(SystemFile(f)))
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(error(e)),
            Err(_) if !create => Ok(None),
            Err(_) => Ok(Some(SystemFile(self.make(&path, folder)?))),
        }
    }

    /// The delete is safe when this returns, except on Windows. The contract does not promise that, so
    /// nothing in the store may need it.
    fn delete(&self, name: &str) -> Result<()> {
        check_name(name)?;
        let path = self.root.join(name);
        match fs::remove_file(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            done => done.map_err(error)?,
        }
        step("delete", &path);
        if self.by_file() {
            // A later file of this name is another one. What is in `failed` stays: it may be of that one already.
            self.names().safe.remove(&path);
        }
        self.sync_folder(path.parent().unwrap_or(&self.root))
    }

    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        check_folder(folder)?;
        let entries = match fs::read_dir(self.root.join(folder)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Some(vec![])),
            entries => entries.map_err(error)?,
        };
        let mut names = vec![];
        for entry in entries {
            // one that is no UTF-8 is none of the store's
            if let Ok(name) = entry.map_err(error)?.file_name().into_string() {
                if can_be_in(folder, &name) {
                    names.push(name);
                }
            }
        }
        Ok(Some(names))
    }

    fn free_space(&self) -> Result<Option<u64>> {
        fs4::available_space(&self.root).map(Some).map_err(error)
    }

    /// `BestEffort` once a folder could not be synced; every store syncs one when it opens its first file.
    fn durability(&self) -> Durability {
        match self.unsynced.load(Ordering::Relaxed) {
            true => Durability::BestEffort,
            false => Durability::Synced,
        }
    }
}

impl SystemFile {
    #[cfg(unix)]
    fn read_some(&self, buf: &mut [u8], at: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(&self.0, buf, at)
    }
    #[cfg(unix)]
    fn write_some(&self, buf: &[u8], at: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::write_at(&self.0, buf, at)
    }
    #[cfg(windows)]
    fn read_some(&self, buf: &mut [u8], at: u64) -> io::Result<usize> {
        std::os::windows::fs::FileExt::seek_read(&self.0, buf, at)
    }
    #[cfg(windows)]
    fn write_some(&self, buf: &[u8], at: u64) -> io::Result<usize> {
        std::os::windows::fs::FileExt::seek_write(&self.0, buf, at)
    }
}

impl File for SystemFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        let mut n = 0;
        while n < buf.len() {
            match self.read_some(&mut buf[n..], at + n as u64) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(error(e)),
            }
        }
        Ok(n)
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let mut n = 0;
        while n < buf.len() {
            match self.write_some(&buf[n..], at + n as u64) {
                Ok(0) => return Err(Error::Io(io::ErrorKind::WriteZero.into())),
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(error(e)),
            }
        }
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        self.0.sync_all().map_err(error)
    }

    fn truncate(&self, len: u64) -> Result<()> {
        self.0.set_len(len).map_err(error)
    }

    fn size(&self) -> Result<u64> {
        self.0.metadata().map(|m| m.len()).map_err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The steps since the last call. Whatever was made or deleted is followed by a sync of the folder that lists
    /// it before the call returns; with `by_file` a file that was made is followed by its own, and no more is owed.
    fn all_safe(by_file: bool) -> Vec<(&'static str, PathBuf)> {
        let steps = STEPS.with(|s| s.take());
        for (i, (what, path)) in steps.iter().enumerate().filter(|(_, s)| s.0 != "sync") {
            let owed = match (by_file, *what) {
                (false, _) => path.parent().unwrap(),
                (true, "file") => path,
                (true, _) => continue,
            };
            assert!(steps[i..].contains(&("sync", owed.to_owned())), "{what} {path:?} is not safe: {steps:?}");
        }
        steps
    }

    /// Both kinds of host, on every system: the steps are the same everywhere, whatever a sync does there.
    #[test]
    fn no_entry_is_left_unsafe() {
        for by_file in [false, true] {
            let dir = std::env::temp_dir().join(format!("ceg-entries-{by_file}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let root = dir.join("a/b");
            let count = |steps: &[(&str, PathBuf)], what| steps.iter().filter(|s| s.0 == what).count();
            let synced = |f: &SystemFiles, create| {
                f.open("bytes/ab/cd", create).unwrap().unwrap();
                let steps = all_safe(by_file);
                assert_eq!(count(&steps, "sync"), steps.len(), "something was made: {steps:?}");
                steps.into_iter().map(|s| s.1).collect::<Vec<_>>()
            };
            let new = || SystemFiles { by_file, ..SystemFiles::new(&root).unwrap() };
            let (none, file): ([PathBuf; 0], _) = ([], root.join("bytes/ab/cd"));
            let files = new();
            assert_eq!(count(&all_safe(by_file), "folder"), 3);
            new();
            assert_eq!(all_safe(by_file), [("sync", dir.join("a"))]);
            files.open("bytes/ab/cd", true).unwrap().unwrap();
            let steps = all_safe(by_file);
            assert_eq!((count(&steps, "folder"), count(&steps, "file")), (2, 1));
            assert_eq!(steps.last().unwrap().1 == file, by_file, "{steps:?}");
            // Known. By file: what this process made is not remembered, for that would grow with the pieces. So the
            // first time that it is opened with `create` once more costs one sync, and no later one does.
            assert_eq!(synced(&files, false), none);
            assert_eq!(synced(&files, true), if by_file { vec![file.clone()] } else { vec![] });
            assert_eq!(synced(&files, true), none);
            files.delete("bytes/ab/cd").unwrap();
            assert_eq!(count(&all_safe(by_file), "delete"), 1);
            // another process finds the file and cannot know whether its entry is safe
            files.open("bytes/ab/cd", true).unwrap().unwrap();
            for create in [false, true] {
                let again = new();
                all_safe(by_file);
                let owed = match (by_file, create) {
                    (false, _) => vec![root.join("bytes/ab"), root.join("bytes"), root.clone()],
                    (true, true) => vec![file.clone()],
                    // only read: it costs nothing
                    (true, false) => vec![],
                };
                assert_eq!(synced(&again, create), owed, "by file {by_file}, create {create}");
                assert_eq!(synced(&again, create), none);
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    thread_local!(static FAILS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });

    /// So many syncs fail.
    pub(super) fn fail() -> io::Result<()> {
        let left = FAILS.get();
        FAILS.set(left.saturating_sub(1));
        if left > 0 {
            return Err(io::Error::other("a sync that fails"));
        }
        Ok(())
    }

    /// A name whose folder could not be synced is not taken for safe: the next open syncs it again.
    #[cfg(unix)]
    #[test]
    fn a_folder_whose_sync_failed_is_synced_again() {
        let dir = std::env::temp_dir().join(format!("ceg-failed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let files = SystemFiles::new(&dir).unwrap();
        files.open("d/a", true).unwrap().unwrap();
        FAILS.set(2);
        assert!(files.open("d/b", true).is_err() && files.open("d/b", false).is_err());
        STEPS.with(|s| s.take());
        files.open("d/b", false).unwrap().unwrap();
        assert!(STEPS.with(|s| s.take()).contains(&("sync", files.root.join("d"))));
        files.open("d/b", false).unwrap().unwrap();
        assert!(STEPS.with(|s| s.take()).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Folders whose sync takes long, and whether it is done.
    #[cfg(unix)]
    static SLOW: Mutex<Option<(PathBuf, bool)>> = Mutex::new(None);

    #[cfg(unix)]
    thread_local! {
        /// What happens in the middle of this thread's next sync of a folder, once.
        static MEANWHILE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    }

    #[cfg(unix)]
    pub(super) fn slow(folder: &Path) {
        if let Some(happens) = MEANWHILE.with(|m| m.take()) {
            happens();
        }
        let is = |s: &Option<(PathBuf, bool)>| s.as_ref().is_some_and(|s| s.0 == folder);
        if is(&SLOW.lock().unwrap()) {
            std::thread::sleep(std::time::Duration::from_millis(500));
            SLOW.lock().unwrap().as_mut().unwrap().1 = true;
        }
    }

    /// One thread makes a file; another finds it at once, and must not have it before its name is safe.
    #[cfg(unix)]
    #[test]
    fn who_finds_a_file_waits_until_its_name_is_safe() {
        let dir = std::env::temp_dir().join(format!("ceg-waits-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let files = SystemFiles::new(&dir).unwrap();
        // the folder is known to be safe
        files.open("d/a", true).unwrap().unwrap();
        files.open("e", true).unwrap().unwrap();
        *SLOW.lock().unwrap() = Some((files.root.join("d"), false));
        std::thread::scope(|s| {
            s.spawn(|| files.open("d/b", true).unwrap().unwrap());
            while !files.root.join("d/b").exists() {}
            // another file of the folder is nobody's to wait for, nor is a delete
            files.open("d/a", false).unwrap().unwrap();
            files.delete("e").unwrap();
            assert!(!SLOW.lock().unwrap().as_ref().unwrap().1, "who opens another file waited");
            files.open("d/b", false).unwrap().unwrap();
            assert!(SLOW.lock().unwrap().as_ref().unwrap().1, "given before its folder was synced");
        });
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Two threads come first to a folder, and the second finds it safe when its turn comes: it syncs nothing.
    #[test]
    fn a_folder_that_was_made_safe_meanwhile_is_not_synced_again() {
        let dir = std::env::temp_dir().join(format!("ceg-twice-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        drop(SystemFiles::new(&dir).unwrap().open("d/a", true).unwrap().unwrap());
        let files = SystemFiles::new(&dir).unwrap();
        for synced in [vec![files.root.join("d"), files.root.clone()], vec![]] {
            STEPS.with(|s| s.take());
            files.make_folder_safe(&files.root.join("d")).unwrap();
            assert_eq!(STEPS.with(|s| s.take()), synced.into_iter().map(|f| ("sync", f)).collect::<Vec<_>>());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// While a folder is made safe, the sync of a file that another thread makes fails. These syncs may not have seen that one, so the
    /// folder is not taken for safe: the next open syncs it again.
    #[cfg(unix)]
    #[test]
    fn a_folder_is_not_safe_if_a_sync_failed_meanwhile() {
        let dir = std::env::temp_dir().join(format!("ceg-meanwhile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        drop(SystemFiles::new(&dir).unwrap().open("d/a", true).unwrap().unwrap());
        let files = std::sync::Arc::new(SystemFiles::new(&dir).unwrap());
        let other = files.clone();
        let fails = move || {
            let other = std::thread::spawn(move || {
                FAILS.set(1);
                assert!(other.open("d/b", true).is_err());
            });
            other.join().unwrap();
        };
        MEANWHILE.with(|m| *m.borrow_mut() = Some(Box::new(fails)));
        for synced in [true, true, false] {
            STEPS.with(|s| s.take());
            files.open("d/a", false).unwrap().unwrap();
            assert_eq!(STEPS.with(|s| s.take()).contains(&("sync", files.root.join("d"))), synced);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Where each file is synced by itself a folder says nothing of them: if its sync fails the files that were safe are so still. No host does
    /// this, for where folders are not synced no such sync fails.
    #[cfg(unix)]
    #[test]
    fn where_each_file_is_synced_a_folder_that_fails_takes_nothing_back() {
        let dir = std::env::temp_dir().join(format!("ceg-stays-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let files = SystemFiles { by_file: true, ..SystemFiles::new(&dir).unwrap() };
        for name in ["d/a", "d/b"] {
            files.open(name, true).unwrap().unwrap();
            files.open(name, true).unwrap().unwrap();
        }
        FAILS.set(1);
        assert!(files.delete("d/b").is_err());
        STEPS.with(|s| s.take());
        files.open("d/a", true).unwrap().unwrap();
        assert!(STEPS.with(|s| s.take()).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// What Windows does, on any system: each file is synced when it is made, and when a process that means to
    /// rely on it first finds it. Reading costs no sync and is not remembered.
    #[test]
    fn where_folders_cannot_be_synced_each_file_is() {
        let dir = std::env::temp_dir().join(format!("ceg-by-file-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let new = || SystemFiles { by_file: true, ..SystemFiles::new(&dir).unwrap() };
        let (files, path) = (new(), std::path::absolute(&dir).unwrap().join("d").join("a"));
        let synced = || STEPS.with(|s| s.take()).into_iter().filter(|s| *s == ("sync", path.clone())).count();
        let open = |f: &SystemFiles, create| f.open("d/a", create).unwrap().map(drop).is_some();
        assert!(open(&files, true) && synced() == 1, "made");
        assert!(open(&files, false) && synced() == 0, "only found");
        assert!(files.names().safe.is_empty(), "a file made here is remembered");
        files.delete("d/a").unwrap();
        assert!(!open(&files, false) && open(&files, true) && synced() == 1, "made again");
        let other = new();
        STEPS.with(|s| s.take());
        assert!(open(&other, false) && open(&other, false) && synced() == 0, "found by another process and read");
        assert!(other.names().safe.is_empty(), "a file that is only read is remembered");
        assert!(open(&other, true) && synced() == 1, "found by another process and relied on");
        assert!(open(&other, true) && open(&other, false) && synced() == 0, "known");
        // one this process made and could not sync is nobody's to rely on until it is
        other.delete("d/a").unwrap();
        FAILS.set(2);
        assert!(other.open("d/a", true).is_err() && other.open("d/a", false).is_err());
        synced();
        assert!(open(&other, false) && synced() == 1, "the sync had failed");
        assert!(open(&other, false) && synced() == 0 && other.names().failed.is_empty(), "and then it worked");
        fs::remove_dir_all(&dir).unwrap();
    }
}
