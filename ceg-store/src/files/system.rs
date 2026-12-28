//! The system's files: Linux, macOS, Windows, Android and iOS.
//!
//! # What a sync does
//!
//! `std`'s `File::sync_all` is `fsync` on Linux and Android, `fcntl(F_FULLFSYNC)` on macOS and iOS (read in
//! the standard library's source, `sys/fs/unix.rs`, 1.97.0: a plain `fsync` there leaves the bytes in the
//! drive's cache) and `FlushFileBuffers` on Windows. So a sync reaches the medium on each, as far as the drive
//! tells the truth. Where a volume does not know `F_FULLFSYNC` (some network drives) the sync fails, and says so.
//!
//! # Folder entries
//!
//! On Unix a new file can be lost although its content was synced, when the folder that lists it was not.
//! So a folder is synced after a file is made or deleted in it, and a new folder's own folder too. A process
//! that died in between leaves files nobody has made safe: the first use of a folder therefore syncs it and
//! every folder above it up to the store's. A volume that cannot sync a folder makes this `BestEffort`.
//!
//! On Windows a folder cannot be synced this way. The new file itself is synced, which on NTFS writes the
//! journal with the entry in it; a delete may come back after a power cut.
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
    /// The folders whose entries, and those of every folder above them, are safe.
    safe: Mutex<HashSet<PathBuf>>,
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
        let s = SystemFiles { root, safe: Default::default(), unsynced: AtomicBool::new(false) };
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

    fn safe(&self) -> MutexGuard<'_, HashSet<PathBuf>> {
        self.safe.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sync a folder's entries. After a failure they are not known to be safe, and the next use tries again.
    fn sync_folder(&self, folder: &Path) -> Result<()> {
        match sync_folder(folder) {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.unsynced.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.safe().clear();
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

    /// Make safe what an earlier process may have left: the entries of this folder and of those above it.
    fn make_safe(&self, folder: &Path) -> Result<()> {
        if self.safe().contains(folder) {
            return Ok(());
        }
        for f in folder.ancestors().take_while(|f| f.starts_with(&self.root)) {
            self.sync_folder(f)?;
        }
        self.safe().insert(folder.to_owned());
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
                self.make_safe(folder)?;
                return Ok(Some(SystemFile(f)));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(error(e)),
            Err(_) if !create => return Ok(None),
            Err(_) => {}
        }
        self.make_folder(folder)?;
        self.make_safe(folder)?;
        step("file", &path);
        let f = how().create(true).truncate(false).open(&path).map_err(error)?;
        if cfg!(windows) {
            f.sync_all().map_err(error)?;
        }
        self.sync_folder(folder)?;
        Ok(Some(SystemFile(f)))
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
        self.sync_folder(path.parent().unwrap_or(&self.root))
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
}
