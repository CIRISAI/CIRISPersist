//! One process at a time: `<store>/lock`.
//!
//! The lock is the system's (`flock`, on Windows `LockFileEx`), on the open file and not on its being there:
//! when its process ends in any way the system lets it go. The file itself stays; deleting it would let two
//! processes each hold a lock on a file of the same name.
//!
//! A process made by `fork` without `exec` shares the open file, and with it the lock, until it ends too.
use crate::{Error, Result};
use std::{fs, io, path::Path};

/// The store's lock. It is let go when this is dropped, or when the process ends.
#[derive(Debug)]
pub struct Lock {
    _file: fs::File,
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
            true => Ok(Lock { _file: file }),
            false => Err(Error::Locked),
        }
    }
}
