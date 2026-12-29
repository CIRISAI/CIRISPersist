//! For moving an older store into a new one (CIRISPersist#1389, step 4), behind the feature `mover`. It goes when nothing is moved any more.
//!
//! A move that is given up leaves a copy with texts in it, and the older store goes on. What is erased there must not stay in the copy: so
//! the copy is wiped before the older store is used again.
use super::{Durability, File, Files};
use crate::{Error, Result};

/// The name of the file by which a store says that it is a copy. [`wipe`] takes it last, so that a folder which was wiped in part still says it.
pub const COPY: &str = "copy";

/// So much is written over at once.
const CHUNK: usize = 1 << 20;

/// What was wiped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wiped {
    /// How many files there were.
    pub files: usize,
    /// Whether a power cut can bring nothing back. False on a volume that does not keep syncs.
    pub safe: bool,
}

/// Wipe every file of a store that nobody has open: written over with zeros, synced, cut to nothing, synced, deleted.
/// The file `lock` stays: two processes could each hold a lock on a file of that name. So do files that are none of the store's
/// ([`Files::names`] leaves out what the store could not have named).
///
/// **What was in the files is in none when this returns**, and where [`Wiped::safe`] says so no power cut brings it back: a deleted file that is there again is empty. After
/// a cut or an error in the middle some files are whole and some are gone, and calling this again does the rest. Until then the folder is no
/// store, and whoever finds it has to know that. It needs no free room.
///
/// `Error::Invalid`: this host cannot list its files, and nothing was done.
///
/// Whoever calls this sees to it that nobody has the store open; [`wipe_folder`] does that with the store's lock.
pub fn wipe<F: Files>(files: &F) -> Result<Wiped> {
    let mut names = vec![];
    for name in list(files, "")? {
        match &name[..] {
            "lock" => {}
            "bytes" => {
                for part in list(files, "bytes")? {
                    let folder = format!("bytes/{part}");
                    names.extend(list(files, &folder)?.into_iter().map(|n| format!("{folder}/{n}")));
                }
            }
            _ => names.push(name),
        }
    }
    names.sort_by_key(|n| n == COPY);
    let zeros = vec![0; CHUNK];
    for name in &names {
        let Some(f) = files.open(name, false)? else { continue };
        let (mut at, size) = (0, f.size()?);
        while at < size {
            let n = (size - at).min(CHUNK as u64);
            f.write_at(&zeros[..n as usize], at)?;
            at += n;
        }
        f.sync()?;
        f.truncate(0)?;
        f.sync()?;
        drop(f);
        files.delete(name)?;
    }
    // asked at the end: a volume shows at a sync what it can
    Ok(Wiped { files: names.len(), safe: files.durability() == Durability::Synced })
}

fn list<F: Files>(files: &F, folder: &str) -> Result<Vec<String>> {
    files.names(folder)?.ok_or(Error::Invalid("wiping where files cannot be listed"))
}

/// [`wipe`] the store in a folder of this system, with its lock held. `Error::Locked`: somebody has it open, and nothing was done. A folder that is
/// not there stays so.
#[cfg(any(unix, windows))]
pub fn wipe_folder(folder: &std::path::Path) -> Result<Wiped> {
    if !folder.is_dir() {
        return Ok(Wiped { files: 0, safe: true });
    }
    let files = super::SystemFiles::new(folder)?;
    let _lock = files.lock()?;
    wipe(&files)
}

/// How much is free on the volume where this folder is, or would be if it were made. Nothing is made.
#[cfg(any(unix, windows))]
pub fn free_space_for(folder: &std::path::Path) -> Result<u64> {
    let folder = std::path::absolute(folder)?;
    let there = folder.ancestors().find(|f| f.is_dir()).ok_or(Error::Invalid("a store in no folder"))?;
    Ok(fs4::available_space(there)?)
}
