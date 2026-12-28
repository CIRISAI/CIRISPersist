//! The file layer: exactly what `ciris:node/storage` has, and nothing more.
//!
//! Open, read, write, sync, truncate, size, delete, free space, durability. **No rename and no
//! listing**, so nothing in the store may depend on either: segments are numbered, and pieces of
//! bytes are known from the log.
//!
//! Two versions are planned (PLAN.md, part A): the system's files (here, plain; part A hardens it)
//! and a simulated disk for the power-cut tests. A host adapter for `ciris:node/storage` is a third,
//! written where that interface is bound.
use crate::Result;

/// What a sync promises on this disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Durability {
    /// A sync returns after the bytes are on the medium.
    Synced,
    /// The host cannot promise it (some browsers). The store works, and says so to its caller.
    BestEffort,
}

/// A folder of files, named by a relative path with `/` between its parts.
/// A name is at most 64 bytes of `[a-z0-9./-]`.
pub trait Files: Send + Sync + 'static {
    /// An open file.
    type File: File;
    /// Open a file; with `create`, make it and its folders if it is not there, and make its folder
    /// entry safe before returning. `None`: it is not there and `create` was false.
    fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>>;
    /// Delete a file. Deleting one that is not there is not an error.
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
