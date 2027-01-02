//! Errors, not panics. Nothing in this crate may panic on what it reads from a disk.
use crate::log::Which;
use std::fmt;

/// What can go wrong.
#[derive(Debug)]
pub enum Error {
    /// The file layer failed. After a failed write or sync the store stops, reads the log again and
    /// only then goes on: what the disk holds after a failed sync is not known.
    Io(std::io::Error),
    /// The disk is full. Nothing was confirmed, and the store still answers reads.
    Full,
    /// The disk is full, and the store cannot be opened: its index has to be made from the log, for it is gone or of no use, and
    /// there is no room for it. Nothing is lost and nothing was changed. Open it again when there is more room.
    NoRoomForIndex {
        /// So many bytes should be free at the least: as many as the index had, or what so many statements take that name
        /// nothing. Usual ones took up to six times as much. **It is always more than was free**, if the host says how much that is: free so
        /// much and open again, and after three times at the most there was enough, for statements that name up to eight others.
        at_least: u64,
    },
    /// Another process holds the store.
    Locked,
    /// A record that is there but does not match its checksum. It is reported missing and never served.
    Damaged {
        /// The file, as the file layer names it.
        file: String,
        /// The record's first byte.
        at: u64,
    },
    /// One of the two logs is lost whole: no file is left of it, or nothing in its files can be read, and something else
    /// says that it was there. Nothing was changed. The way on is to open with
    /// [`begin_lost_anew`](crate::log::Settings::begin_lost_anew), which sets its files aside, or to bring them back.
    Lost {
        /// Which one.
        log: Which,
    },
    /// The store was written by a newer program, which wrote something that this one would not understand. Nothing is
    /// damaged and nothing was changed: open it with that program, or a later one.
    Newer,
    /// This folder is a copy of a store ([`Store::begin_copy`](crate::store::Store::begin_copy)), and not a whole one. Nothing was changed. Take
    /// another copy, or bring here what is missing.
    CopyNotWhole {
        /// The first file that is not as the copy's own word says: it is missing, it has another length, or it is none of this copy. `None`: the copy
        /// was never finished.
        file: Option<String>,
    },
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
            Error::NoRoomForIndex { at_least } => {
                write!(f, "the disk is full, and the index has to be made: that takes {at_least} bytes at least")
            }
            Error::Locked => f.write_str("another process holds the store"),
            Error::Damaged { file, at } => write!(f, "a damaged record in {file} at {at}"),
            Error::Lost { log } => {
                let log = if *log == Which::Statements { "statements" } else { "this device's own facts" };
                write!(f, "the log of {log} is lost whole. It can be begun anew (`begin_lost_anew`), and its files are set aside")
            }
            Error::Newer => f.write_str("the store was written by a newer program"),
            Error::CopyNotWhole { file: None } => {
                f.write_str("this folder is a copy of a store that was never finished, and no store")
            }
            Error::CopyNotWhole { file: Some(file) } if file == crate::store::FROM_A_COPY => f.write_str(
                "this folder came from a copy, and the word of a copy (`copied`) is in it again: either a copy was put over this store, or the disk \
                 brought `copied` back after a power cut. Nothing was changed. COPY.md says what to do",
            ),
            Error::CopyNotWhole { file: Some(file) } => {
                write!(
                    f,
                    "this folder is a copy of a store and not whole: `{file}` is not as it was when the copy was made"
                )
            }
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
