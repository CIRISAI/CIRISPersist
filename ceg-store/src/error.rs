//! Errors, not panics. Nothing in this crate may panic on what it reads from a disk.
use std::fmt;

/// What can go wrong.
#[derive(Debug)]
pub enum Error {
    /// The file layer failed. After a failed write or sync the store stops, reads the log again and
    /// only then goes on: what the disk holds after a failed sync is not known.
    Io(std::io::Error),
    /// The disk is full. Nothing was confirmed, and the store still answers reads.
    Full,
    /// Another process holds the store.
    Locked,
    /// A record that is there but does not match its checksum. It is reported missing and never served.
    Damaged {
        /// The file, as the file layer names it.
        file: String,
        /// The record's first byte.
        at: u64,
    },
    /// The store was written by a newer program, which wrote something that this one would not understand. Nothing is
    /// damaged and nothing was changed: open it with that program, or a later one.
    Newer,
    /// The store was stopped by an earlier error and must be opened again.
    Stopped,
    /// The index is broken and could not be made again from the log, twice. What does not need it goes on, and nothing that was
    /// confirmed is lost. See `Store::index_try_again`.
    IndexBroken,
    /// The caller asked for something that cannot be: a record too large, a key too long.
    Invalid(&'static str),
}

/// This crate's result.
pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "the file layer: {e}"),
            Error::Full => f.write_str("the disk is full"),
            Error::Locked => f.write_str("another process holds the store"),
            Error::Damaged { file, at } => write!(f, "a damaged record in {file} at {at}"),
            Error::Newer => f.write_str("the store was written by a newer program"),
            Error::Stopped => f.write_str("the store was stopped by an earlier error"),
            Error::IndexBroken => f.write_str("the index is broken and could not be made again"),
            Error::Invalid(what) => write!(f, "not possible: {what}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
