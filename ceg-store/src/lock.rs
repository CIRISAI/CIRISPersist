//! One process at a time: `<store>/lock`.
//!
//! The lock is the system's (`flock`, on Windows `LockFileEx`), on the open file and not on its being there:
//! when its process ends in any way the system lets it go. The file itself stays; deleting it would let two
//! processes each hold a lock on a file of the same name.
//!
//! It is let go by saying so, not only by closing the file. On Unix a child that is being started has a copy of
//! every open file until its own program begins, and the lock is held as long as there is a copy: a store that was
//! closed would be `Locked` for a moment more, though nobody has it. An explicit unlock counts for all copies at
//! once. On Windows a child gets no copy (`std` opens files that are not inherited), but how soon the system lets
//! go of the lock of a closed file "depends upon available system resources", and Microsoft recommends the same.
//!
//! What stays: if the process is killed while it starts a child, the lock is held until that child's program
//! begins.
//!
//! A process made by `fork` that starts no program of its own shares the lock. It is let go when the process that
//! took it says so, or when both have ended. The child cannot let it go by dropping its copy of this.
use crate::{Error, Result};
use std::{fs, io, path::Path};

/// The store's lock. It is let go when this is dropped, or when the process ends.
#[derive(Debug)]
pub struct Lock {
    file: fs::File,
    /// The process that took it. A copy in a forked child is not the child's to let go.
    process: u32,
}

impl Drop for Lock {
    fn drop(&mut self) {
        if self.process == std::process::id() {
            // if this fails, closing the file does it
            let _ = fs4::fs_std::FileExt::unlock(&self.file);
        }
    }
}

impl Lock {
    /// Take the lock of the store in this folder, without waiting. `Error::Locked`: somebody has it, in
    /// another process or in this one.
    pub fn take(folder: &Path) -> Result<Lock> {
        let file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(folder.join("lock"));
        let file = file.map_err(|e| match e.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Error::Full,
            _ => Error::Io(e),
        })?;
        match fs4::fs_std::FileExt::try_lock_exclusive(&file)? {
            true => Ok(Lock { file, process: std::process::id() }),
            false => Err(Error::Locked),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A copy of the open file is what a child has after `fork`.
    #[test]
    fn only_who_took_it_lets_it_go() {
        let dir = std::env::temp_dir().join(format!("ceg-lock-copy-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let lock = Lock::take(&dir).unwrap();
        let copy = |process| Lock { file: lock.file.try_clone().unwrap(), process };
        drop(copy(lock.process + 1));
        assert!(matches!(Lock::take(&dir), Err(Error::Locked)), "a child let go of its parent's lock");
        let child = copy(lock.process + 1);
        drop(lock);
        Lock::take(&dir).expect("a child keeps the lock that its parent let go");
        drop(child);
        fs::remove_dir_all(&dir).unwrap();
    }
}
