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
//!   instead: when it is made, and when a process first opens one that was there. **Known:** the documentation
//!   says that metadata is cached and that `FlushFileBuffers` on the file writes it. **Assumed:** that this holds
//!   for its name and for the folders above it. It says nothing of names; on NTFS one journal has both, on
//!   other file systems (exFAT, ReFS, a network drive) we know of no reason. No test here cuts the power of a
//!   Windows machine, so [`SystemFiles::durability`] says `Synced` there on that assumption.
//!
//! While one thread makes a name safe, another that finds the file waits: it is not given it before.
//!
//! A delete is made safe on Unix, and may come back on Windows. The contract does not promise it.
use super::{check_name, Durability, File, Files};
use crate::{lock::Lock, Error, Result};
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, MutexGuard, PoisonError,
    },
};

/// A folder of the system's files.
pub struct SystemFiles {
    root: PathBuf,
    /// The folders whose entries, and those of every folder above them, are safe; with `by_file` the files
    /// whose own names are. Held while something is made, so that nobody takes it for safe before it is.
    safe: Mutex<HashSet<PathBuf>>,
    /// Folders cannot be synced, so each file is: Windows.
    by_file: bool,
    /// A folder could not be synced here.
    unsynced: AtomicBool,
}

/// One of the system's files.
pub struct SystemFile(fs::File);

/// A full disk has an error of its own; every other one is the system's.
fn error(e: io::Error) -> Error {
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
        let s =
            SystemFiles { root, safe: Default::default(), by_file: cfg!(windows), unsynced: AtomicBool::new(false) };
        s.make_folder(&s.root, &mut s.safe())?;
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

    fn safe(&self) -> MutexGuard<'_, HashSet<PathBuf>> {
        self.safe.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sync a folder's entries. After a failure they are not known to be safe, and the next use tries again.
    fn sync_folder(&self, folder: &Path, safe: &mut HashSet<PathBuf>) -> Result<()> {
        match sync_folder(folder) {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.unsynced.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                safe.clear();
                Err(error(e))
            }
        }
    }

    /// Make a folder and those above it that are not there, each one's entry safe.
    fn make_folder(&self, folder: &Path, safe: &mut HashSet<PathBuf>) -> Result<()> {
        if folder.is_dir() {
            return Ok(());
        }
        let Some(above) = folder.parent() else { return Err(Error::Invalid("a store in no folder")) };
        self.make_folder(above, safe)?;
        step("folder", folder);
        match fs::create_dir(folder) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(error(e)),
            _ => {}
        }
        self.sync_folder(above, safe)
    }

    /// Make safe the names of what is there: of this file and of the folders above it. An earlier process may
    /// have been killed before it did.
    fn make_safe(&self, file: &fs::File, path: &Path, safe: &mut HashSet<PathBuf>) -> Result<()> {
        let folder = path.parent().unwrap_or(&self.root);
        let known = if self.by_file { path } else { folder };
        if safe.contains(known) {
            return Ok(());
        }
        if self.by_file {
            step("sync", path);
            file.sync_all().map_err(error)?;
        } else {
            for f in folder.ancestors().take_while(|f| f.starts_with(&self.root)) {
                self.sync_folder(f, safe)?;
            }
        }
        safe.insert(known.to_owned());
        Ok(())
    }
}

impl Files for SystemFiles {
    type File = SystemFile;

    fn open(&self, name: &str, create: bool) -> Result<Option<SystemFile>> {
        check_name(name)?;
        let path = self.root.join(name);
        let folder = path.parent().unwrap_or(&self.root);
        let how = || {
            let mut o = fs::OpenOptions::new();
            o.read(true).write(true);
            o
        };
        match how().open(&path) {
            Ok(f) => {
                self.make_safe(&f, &path, &mut self.safe())?;
                return Ok(Some(SystemFile(f)));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(error(e)),
            Err(_) if !create => return Ok(None),
            Err(_) => {}
        }
        // held until the name is safe: who finds the file in the meantime waits for it in `make_safe`
        let mut safe = self.safe();
        self.make_folder(folder, &mut safe)?;
        step("file", &path);
        let f = how().create(true).truncate(false).open(&path).map_err(error)?;
        // an earlier file of this name was another one
        safe.remove(&path);
        match safe.contains(folder) {
            // the folders above are safe already
            true => self.sync_folder(folder, &mut safe)?,
            false => self.make_safe(&f, &path, &mut safe)?,
        }
        Ok(Some(SystemFile(f)))
    }

    /// The delete is safe when this returns, except on Windows. The contract does not promise that, so
    /// nothing in the store may need it.
    fn delete(&self, name: &str) -> Result<()> {
        check_name(name)?;
        let path = self.root.join(name);
        let mut safe = self.safe();
        match fs::remove_file(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            done => done.map_err(error)?,
        }
        step("delete", &path);
        safe.remove(&path);
        self.sync_folder(path.parent().unwrap_or(&self.root), &mut safe)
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

    /// Every folder and file that was made or deleted is followed by a sync of the folder that lists it,
    /// before the call returns.
    fn all_safe() -> Vec<(&'static str, PathBuf)> {
        let steps = STEPS.with(|s| s.take());
        for (i, (what, path)) in steps.iter().enumerate().filter(|(_, s)| s.0 != "sync") {
            let above = path.parent().unwrap();
            assert!(steps[i..].contains(&("sync", above.to_owned())), "{what} {path:?} is not safe: {steps:?}");
        }
        steps
    }

    #[test]
    fn no_entry_is_left_unsafe() {
        let dir = std::env::temp_dir().join(format!("ceg-entries-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("a/b");
        let files = SystemFiles::new(&root).unwrap();
        assert_eq!(all_safe().iter().filter(|s| s.0 == "folder").count(), 3);
        SystemFiles::new(&root).unwrap();
        assert_eq!(all_safe(), [("sync", dir.join("a"))]);
        files.open("bytes/ab/cd", true).unwrap().unwrap();
        let steps = all_safe();
        assert_eq!(steps.iter().filter(|s| s.0 == "folder").count(), 2);
        assert_eq!(steps.iter().filter(|s| s.0 == "file").count(), 1);
        // nothing new, nothing to do
        files.open("bytes/ab/cd", true).unwrap().unwrap();
        assert!(all_safe().is_empty());
        files.delete("bytes/ab/cd").unwrap();
        assert_eq!(all_safe().len(), 2);
        // another process finds the file and cannot know whether its entry is safe
        files.open("bytes/ab/cd", true).unwrap().unwrap();
        STEPS.with(|s| s.take());
        let again = SystemFiles::new(&root).unwrap();
        STEPS.with(|s| s.take());
        again.open("bytes/ab/cd", false).unwrap().unwrap();
        let synced: Vec<_> = all_safe().into_iter().map(|s| s.1).collect();
        assert_eq!(synced, [root.join("bytes/ab"), root.join("bytes"), root]);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Folders whose sync takes long, and whether it is done.
    #[cfg(unix)]
    static SLOW: Mutex<Option<(PathBuf, bool)>> = Mutex::new(None);

    #[cfg(unix)]
    pub(super) fn slow(folder: &Path) {
        let is = |s: &Option<(PathBuf, bool)>| s.as_ref().is_some_and(|s| s.0 == folder);
        if is(&SLOW.lock().unwrap()) {
            std::thread::sleep(std::time::Duration::from_millis(200));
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
        *SLOW.lock().unwrap() = Some((files.root.join("d"), false));
        std::thread::scope(|s| {
            s.spawn(|| files.open("d/b", true).unwrap().unwrap());
            while files.open("d/b", false).unwrap().is_none() {}
            assert!(SLOW.lock().unwrap().as_ref().unwrap().1, "given before its folder was synced");
        });
        fs::remove_dir_all(&dir).unwrap();
    }

    /// What Windows does, on any system: each file is synced when it is made, and when a process first finds it.
    #[test]
    fn where_folders_cannot_be_synced_each_file_is() {
        let dir = std::env::temp_dir().join(format!("ceg-by-file-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let new = || SystemFiles { by_file: true, ..SystemFiles::new(&dir).unwrap() };
        let (files, path) = (new(), std::path::absolute(&dir).unwrap().join("d").join("a"));
        let synced = || STEPS.with(|s| s.take()).into_iter().filter(|s| *s == ("sync", path.clone())).count();
        let open = |f: &SystemFiles, create| f.open("d/a", create).unwrap().map(drop).is_some();
        assert!(open(&files, true) && synced() == 1, "made");
        assert!(open(&files, true) && open(&files, false) && synced() == 0, "known");
        files.delete("d/a").unwrap();
        assert!(!open(&files, false) && open(&files, true) && synced() == 1, "made again");
        for create in [true, false] {
            assert!(open(&new(), create) && synced() == 1, "found by another process");
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
