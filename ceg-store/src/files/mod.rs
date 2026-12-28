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

#[cfg(any(unix, windows))]
mod system;
#[cfg(any(unix, windows))]
pub use system::{SystemFile, SystemFiles};

/// What a sync promises on this disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Durability {
    /// A sync returns after the bytes are on the medium.
    Synced,
    /// The host cannot promise it (some browsers). The store works, and says so to its caller.
    BestEffort,
}

/// A folder of files, named by a relative path with `/` between its parts.
/// A name is at most 96 bytes of `[a-z0-9./-]`: room for `bytes/`, two folders and a hash in hex.
///
/// **A delete is not safe when it returns.** Not every system can make it so (Windows cannot sync a
/// folder), so after a power cut a deleted file may be there again, whole. Two rules follow for the store:
/// what must be gone is overwritten and synced before it is deleted, and a file that comes back must be
/// known for what it is from the log (an old segment after tidying, a piece of bytes after its erasure).
pub trait Files: Send + Sync + 'static {
    /// An open file.
    type File: File;
    /// Open a file; with `create`, make it and its folders if it is not there, and make its folder
    /// entry safe before returning. `None`: it is not there and `create` was false.
    fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>>;
    /// Delete a file. Deleting one that is not there is not an error. A power cut may bring it back.
    fn delete(&self, name: &str) -> Result<()>;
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
    /// Make every earlier write and truncate of this file safe against a power cut.
    fn sync(&self) -> Result<()>;
    /// Cut the file to `len` bytes, or grow it with zeros.
    fn truncate(&self, len: u64) -> Result<()>;
    /// The file's length.
    fn size(&self) -> Result<u64>;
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
