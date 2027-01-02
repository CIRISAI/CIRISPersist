//! The file layer: exactly what `ciris:node/storage` has, and nothing more.
//!
//! Open, read, write, sync, truncate, size, delete, free space, durability. **No rename and no
//! listing**, so nothing in the store may depend on either: segments are numbered, and pieces of
//! bytes are known from the log.
//!
//! Two versions are here: the system's files ([`SystemFiles`]) and a simulated disk for the power-cut
//! tests ([`crate::sim::SimFiles`]). A host adapter for `ciris:node/storage` is a third, written where
//! that interface is bound.
use crate::{Error, Result};

#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
pub mod look;
#[cfg(feature = "mover")]
pub mod mover;
pub(crate) mod noted;
#[cfg(any(unix, windows))]
mod system;
#[cfg(any(unix, windows))]
pub(crate) use system::error as as_ours;
#[cfg(any(unix, windows))]
pub use system::{SystemFile, SystemFiles};

/// What a sync promises on this disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Durability {
    /// A sync returns after the bytes are on the medium, and an open after the name is, as [`Files`] says.
    Synced,
    /// The host cannot promise it (some browsers). The store works, and says so to its caller.
    BestEffort,
}

/// A folder of files, named by a relative path with `/` between its parts.
/// A name is at most 96 bytes of `[a-z0-9./-]`: room for `bytes/`, two folders and a hash in hex.
///
/// **A file that [`Files::open`] gives has a safe name.** "Safe" is: after a power cut the file is there under
/// this name, with at least what was synced in it. That holds for its own name and for each folder it is in, up
/// to the store's. The layer makes it so before `open` returns, and the store never asks for it. Two cases:
///
/// - *It was not there, and this `open` made it:* the layer makes the names safe that it made.
/// - *It was there:* the layer may take the name for safe only if it made it so itself, since this process
///   opened the store. Otherwise a process that was killed may have made the file and not come to the second
///   step. Nothing shows this: the file is found and can be read, and is gone after a power cut, with all that
///   was synced in it since. So the layer makes the name safe again, whether `create` was given or not.
///
/// Where several threads share a layer, one that finds a file which another is making is not given it before its
/// name is safe. If the name cannot be made safe, `open` fails, and the next one tries again. A host that can
/// never do it says [`Durability::BestEffort`]. On a host with no folders the same is owed for its list of names.
///
/// One kind of host may owe less in the second case, and only this: **where a folder cannot be synced, and a name
/// is made safe by syncing its file** (Windows). There a file that was there and is opened **without** `create` is
/// given with its name as whoever last synced the file left it, unless this process made it and could not sync
/// it. So such a layer needs no sync for what is only read. Nothing is lost by it: what was confirmed in the file
/// was synced, and the name with it, and what this process writes and syncs makes the name safe too. For the store
/// it means what it means for the bytes of a killed process on every host: it acts on nothing it found before it
/// synced it. A layer that can sync its folders owes all of the above.
///
/// `None` promises nothing: a file that was deleted may be back after a power cut.
///
/// **A delete is not safe when it returns.** Not every system can make it so (Windows cannot sync a
/// folder), so after a power cut a deleted file may be there again, whole. Two rules follow for the store:
/// what must be gone is overwritten and synced before it is deleted, and a file that comes back must be
/// known for what it is from the log (an old segment after tidying, a piece of bytes after its erasure).
pub trait Files: Send + Sync + 'static {
    /// An open file.
    type File: File;
    /// Open a file; with `create`, make it and its folders if it is not there. Its name is safe when this
    /// returns, **also when the file was there already and when `create` is false** (see above, and there the one
    /// exception for a host that cannot sync a folder).
    /// `None`: it is not there and `create` was false.
    fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>>;
    /// Delete a file. Deleting one that is not there is not an error. A power cut may bring it back.
    fn delete(&self, name: &str) -> Result<()>;
    /// The names of what is directly in this folder, files and folders alike, each without the folder's name and in
    /// no order. `""` is the store's own folder. One that is not there has nothing in it. `None`: this host cannot
    /// list. There is no default for it, so that a layer that wraps another cannot forget to pass it on: the news of
    /// files that no record names would be lost without a word.
    ///
    /// It promises one thing: a file that is there with a safe name is in the list, if nobody makes or deletes
    /// anything in the folder meanwhile. The list may have more: names that are not safe, files that were deleted and
    /// are back after a power cut, folders with nothing in them, and names that are none of the store's. So nothing
    /// follows from a name before [`Files::open`] gave the file. Names that `open` would refuse are left out.
    ///
    /// Nothing in the store may need it to work: it is for telling of files that no record names.
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>>;
    /// Free bytes on the volume, if the host says.
    fn free_space(&self) -> Result<Option<u64>>;
    /// What a sync promises here.
    fn durability(&self) -> Durability;
}

/// One open file. Positions are given with each call; there is no cursor.
pub trait File: Send + Sync + 'static {
    /// Read at `at` until `buf` is full or the file ends. How many bytes were read.
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize>;
    /// Write all of `buf` at `at`, growing the file if needed. A short write is an error
    /// (`Error::Full` when the disk is full), and what arrived of it is not known.
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()>;
    /// Make every earlier write and truncate of this file safe against a power cut, also those of an earlier
    /// process that was killed: they can be read before they are safe.
    fn sync(&self) -> Result<()>;
    /// Cut the file to `len` bytes, or grow it with zeros.
    fn truncate(&self, len: u64) -> Result<()>;
    /// The file's length.
    fn size(&self) -> Result<u64>;
}

/// Is this a folder that [`Files::names`] can be asked for?
pub(crate) fn check_folder(folder: &str) -> Result<()> {
    if folder.is_empty() {
        return Ok(());
    }
    check_name(folder)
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
            | "copy"
            | "facts-moving"
            | "not-told"
    ) || crate::store::NOTES.as_flattened().contains(&name)
        || crate::store::COPY_NOTES.contains(&name)
}

fn is_hex(name: &str, len: usize) -> bool {
    name.len() == len && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The files of the store that is in this folder, those of its pieces among them and without `lock`; and what is there and none of the store's.
/// `Error::Invalid`: this host cannot list its files.
pub(crate) fn of_a_store<F: Files>(files: &F) -> Result<(Vec<String>, Vec<String>)> {
    let list = |folder: &str| files.names(folder)?.ok_or(Error::Invalid("this where files cannot be listed"));
    let (mut names, mut others) = (vec![], vec![]);
    for name in list("")? {
        match &name[..] {
            "lock" => {}
            "bytes" => {
                for part in list("bytes")? {
                    let folder = format!("bytes/{part}");
                    if !is_hex(&part, 2) {
                        others.push(folder);
                        continue;
                    }
                    for piece in list(&folder)? {
                        let is_one = is_hex(&piece, 64) && piece.starts_with(&part);
                        if is_one { &mut names } else { &mut others }.push(format!("{folder}/{piece}"));
                    }
                }
            }
            _ if is_the_stores(&name) => names.push(name),
            _ => others.push(name),
        }
    }
    Ok((names, others))
}

/// Would [`Files::open`] take this name in this folder?
pub(crate) fn can_be_in(folder: &str, name: &str) -> bool {
    match folder {
        "" => check_name(name).is_ok(),
        _ => check_name(&format!("{folder}/{name}")).is_ok(),
    }
}

/// Names Windows keeps for devices, whatever follows a dot.
const DEVICES: [&str; 4] = ["con", "prn", "aux", "nul"];

/// Is this a name every system can have? The rule of [`Files`], and nothing that leaves the folder
/// (`..`, a leading `/`) or that Windows reads as something else (a part that ends in a dot, `nul`, `com1`).
pub fn check_name(name: &str) -> Result<()> {
    let device = |part: &str| {
        let stem = part.split('.').next().unwrap_or(part);
        let port = stem.strip_prefix("com").or(stem.strip_prefix("lpt"));
        DEVICES.contains(&stem) || port.is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
    };
    if name.len() > 96 {
        return Err(Error::Invalid("a file name of more than 96 bytes"));
    }
    if !name.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'/' | b'-')) {
        return Err(Error::Invalid("a file name with other bytes than a-z 0-9 . / -"));
    }
    if name.split('/').any(|part| part.is_empty() || part.ends_with('.') || device(part)) {
        return Err(Error::Invalid("a file name with a part that not every system can have"));
    }
    Ok(())
}
