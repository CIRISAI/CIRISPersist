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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wiped {
    /// How many files there were.
    pub files: usize,
    /// Whether a power cut can bring back none of the files of this call. False on a volume that does not keep syncs.
    pub safe: bool,
    /// How many of them were cut and deleted without zeros over them, for the volume was full: one that writes anew elsewhere needs room for that.
    pub not_written_over: usize,
    /// What is there and none of the store's. It was not touched. Names that no store could have ([`Files`]) are not in it, and stay too.
    pub others: Vec<String>,
}

/// Is this the name of a file that a store makes in its folder? But for `lock`, and the pieces, which are under `bytes`.
pub fn is_the_stores(name: &str) -> bool {
    let segment = |digits: &str| digits.parse::<u32>().is_ok_and(|n| format!("{n:08}") == digits);
    if let Some(rest) = name.strip_prefix("log-").or(name.strip_prefix("own-")) {
        if segment(rest.strip_suffix("-b").unwrap_or(rest)) {
            return true;
        }
    }
    matches!(
        name,
        "log-first"
            | "own-first"
            | "newest-log"
            | "newest-own"
            | "tidying"
            | "confirmed"
            | "reserve"
            | "closed"
            | "index"
            | COPY
    ) || matches!(name, "facts-moving" | "not-told")
        || crate::store::NOTES.as_flattened().contains(&name)
}

fn is_hex(name: &str, len: usize) -> bool {
    name.len() == len && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Wipe every file of a store that nobody has open: written over with zeros, synced, cut to nothing, synced, deleted.
/// The file `lock` stays: two processes could each hold a lock on a file of that name. So does everything that is none of the store's
/// ([`Wiped::others`]), and the empty folders `bytes/xx`, whose names are the first bytes of hashes that were there.
///
/// **What was in the files is in none when this returns**, and where [`Wiped::safe`] says so no power cut brings it back: a deleted file that is there again is empty.
/// This is true of files as the system shows them, and says nothing of the medium: on flash, and on a file system that writes anew elsewhere (copy-on-write or
/// log-structured), the zeros need not reach the blocks that a file had. Only an encrypted volume answers that.
///
/// After a cut or an error in the middle some files are whole and some are gone, and calling this again does the rest. Until then the folder is no
/// store, and whoever finds it has to know that.
///
/// `Error::Invalid`: this host cannot list its files, and nothing was done.
///
/// Whoever calls this sees to it that nobody has the store open; [`wipe_folder`] does that with the store's lock.
pub fn wipe<F: Files>(files: &F) -> Result<Wiped> {
    wipe_but(files, None)
}

/// The same, and the file [`COPY`] stays as it is. For a copy that is to be made once more: at no moment does the folder say nothing of itself.
pub fn wipe_to_begin<F: Files>(files: &F) -> Result<Wiped> {
    wipe_but(files, Some(COPY))
}

fn wipe_but<F: Files>(files: &F, stays: Option<&str>) -> Result<Wiped> {
    let (mut names, mut others) = (vec![], vec![]);
    for name in list(files, "")? {
        match &name[..] {
            "lock" => {}
            "bytes" => {
                for part in list(files, "bytes")? {
                    let folder = format!("bytes/{part}");
                    if !is_hex(&part, 2) {
                        others.push(folder);
                        continue;
                    }
                    for piece in list(files, &folder)? {
                        let is_one = is_hex(&piece, 64) && piece.starts_with(&part);
                        if is_one { &mut names } else { &mut others }.push(format!("{folder}/{piece}"));
                    }
                }
            }
            _ if Some(&name[..]) == stays => {}
            _ if is_the_stores(&name) => names.push(name),
            _ => others.push(name),
        }
    }
    names.sort_by_key(|n| n == COPY);
    let mut not_written_over = 0;
    for name in &names {
        let Some(f) = files.open(name, false)? else { continue };
        match with_zeros(&f) {
            // the file goes all the same, which can make room
            Err(Error::Full) => not_written_over += 1,
            done => done?,
        }
        f.truncate(0)?;
        f.sync()?;
        drop(f);
        files.delete(name)?;
    }
    // asked at the end: a volume shows at a sync what it can
    let safe = files.durability() == Durability::Synced;
    Ok(Wiped { files: names.len(), safe, not_written_over, others })
}

fn with_zeros<F: File>(f: &F) -> Result<()> {
    let zeros = vec![0; CHUNK];
    let (mut at, size) = (0, f.size()?);
    while at < size {
        let n = (size - at).min(CHUNK as u64);
        f.write_at(&zeros[..n as usize], at)?;
        at += n;
    }
    f.sync()
}

fn list<F: Files>(files: &F, folder: &str) -> Result<Vec<String>> {
    files.names(folder)?.ok_or(Error::Invalid("wiping where files cannot be listed"))
}

/// [`wipe`] the store in a folder of this system, with its lock held. `Error::Locked`: somebody has it open, and nothing was done. A folder that is
/// not there stays so.
#[cfg(any(unix, windows))]
pub fn wipe_folder(folder: &std::path::Path) -> Result<Wiped> {
    match std::fs::metadata(folder) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(Error::Invalid("a store in a file")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Wiped { files: 0, safe: true, not_written_over: 0, others: vec![] });
        }
        // it may be there, with texts in it
        Err(e) => return Err(e.into()),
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
