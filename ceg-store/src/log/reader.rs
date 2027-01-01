//! Reading bytes while somebody writes.
use super::{
    is_fact,
    pieces::{self, Piece},
    record::{Body, What},
    shared::Shared,
    Log, Statement, PIECES,
};
use crate::{
    files::{File, Files},
    turns::Turns,
    types::{At, Id, Space},
    Error, Result,
};
use std::sync::Arc;

/// Reads what is confirmed, from any thread, also while the log is written. A clone reads the same log.
///
/// It finds a record from the moment its commit is synced, never before, and a record that is being
/// overwritten as it was before or as it is after. It never waits for a sync; it waits for the writes that
/// overwrite one record, and for the moment in which a tidied segment changes its file. A removal of a piece waits for
/// the reads of pieces that are under way.
///
/// # When a place is an old one
///
/// A place comes from the index, and the log may have gone on since: the fact was replaced, the statement's
/// segment was tidied, the piece was removed. Then this says `Error::Damaged`, for it cannot tell the one
/// from the other. So **after any error of a reader, do it once more with the changes kept out**: take
/// what a change holds, ask the index again, read again. What is said then is so.
///
/// It is of the log that gave it. Once that log is closed it finds nothing any more.
pub struct Reader<F: Files> {
    pub(super) files: Arc<F>,
    pub(super) statements: Arc<Shared<F>>,
    pub(super) own: Arc<Shared<F>>,
    /// Held to read by everyone who has a piece's file open. In it the piece whose file is going.
    pub(super) pieces: Arc<Turns<Option<Id>>>,
}

impl<F: Files> Clone for Reader<F> {
    fn clone(&self) -> Self {
        let (files, statements) = (self.files.clone(), self.statements.clone());
        Reader { files, statements, own: self.own.clone(), pieces: self.pieces.clone() }
    }
}

impl<F: Files> Reader<F> {
    /// The file of no piece goes while this is held. `None`: that of this piece is going just now.
    pub(crate) fn keep_piece(&self, hash: &Id) -> Option<std::sync::RwLockReadGuard<'_, Option<Id>>> {
        let pieces = self.pieces.read();
        (*pieces != Some(*hash)).then_some(pieces)
    }

    /// Read a statement. `Error::Damaged` if it does not match its checksum or is another one.
    pub fn statement(&self, at: At, id: &Id) -> Result<Statement> {
        let (h, body) = self.statements.read(at)?;
        match h.what {
            What::Statement { number, first_held, statement, row } if statement == *id => {
                let bytes = match body {
                    Body::Whole(b) => Some(b),
                    _ => None,
                };
                Ok(Statement { number, statement, row, first_held, bytes })
            }
            _ => Err(self.statements.damaged(at)),
        }
    }

    /// Read a fact's value. `Error::Damaged` if it does not match its checksum or is another one.
    pub fn fact(&self, at: At, space: Space, key: &[u8]) -> Result<Vec<u8>> {
        match self.own.read(at)? {
            (h, Body::Whole(b)) if is_fact(&h.what, space, key) => Ok(b),
            _ => Err(self.own.damaged(at)),
        }
    }
    /// How long a piece is. `at` is what the index has for it: `index.fact(PIECES, hash)`.
    pub fn piece_len(&self, at: At, hash: &Id) -> Result<u64> {
        Ok(self.piece(at, hash)?.len)
    }

    fn piece(&self, at: At, hash: &Id) -> Result<Piece> {
        let value = self.fact(at, PIECES, hash)?;
        Piece::decode(&value).ok_or_else(|| Error::Damaged { file: pieces::name(hash), at: 0 })
    }

    /// Up to `len` bytes of a piece from `from` on, checked block by block. A removal of any piece waits
    /// until this is done, so read a large one in parts.
    pub fn read_piece(&self, at: At, hash: &Id, from: u64, len: usize) -> Result<Vec<u8>> {
        // Not every system deletes a file that somebody has open, or lets its name be used again. So a file
        // is open only while this is held, and none that is going.
        let going = self.pieces.read();
        if *going == Some(*hash) {
            return Err(Error::Damaged { file: pieces::name(hash), at: 0 });
        }
        let piece = self.piece(at, hash)?;
        let end = from.saturating_add(len as u64).min(piece.len);
        let mut out = vec![];
        if from >= end {
            return Ok(out);
        }
        let damaged = |at| Error::Damaged { file: pieces::name(hash), at };
        let file = self.files.open(&pieces::name(hash), false)?.ok_or_else(|| damaged(0))?;
        if file.size()? < piece.len {
            return Err(damaged(file.size()?));
        }
        for i in from / piece.block..end.div_ceil(piece.block) {
            let start = i * piece.block;
            let mut b = vec![0; piece.block.min(piece.len - start) as usize];
            let mut sound = false;
            for _ in 0..2 {
                let n = file.read_at(&mut b, start)?;
                sound = n == b.len() && piece.crcs.get(i as usize) == Some(&crc32fast::hash(&b));
                if sound {
                    break;
                }
            }
            if !sound {
                return Err(damaged(start));
            }
            let part = from.saturating_sub(start) as usize..(end - start).min(b.len() as u64) as usize;
            out.extend(b.get(part).unwrap_or_default());
        }
        Ok(out)
    }
}

/// What this log's own reads are: the same, with nobody writing.
impl<F: Files> Log<F> {
    /// A reader that goes on while the log is changed.
    pub fn reader(&self) -> Reader<F> {
        self.reader.clone()
    }

    /// See [`Reader::statement`].
    pub fn statement(&self, at: At, id: &Id) -> Result<Statement> {
        self.reader.statement(at, id)
    }

    /// See [`Reader::fact`].
    pub fn fact(&self, at: At, space: Space, key: &[u8]) -> Result<Vec<u8>> {
        self.reader.fact(at, space, key)
    }

    /// See [`Reader::piece_len`].
    pub fn piece_len(&self, at: At, hash: &Id) -> Result<u64> {
        self.reader.piece_len(at, hash)
    }

    /// See [`Reader::read_piece`].
    pub fn read_piece(&self, at: At, hash: &Id, from: u64, len: usize) -> Result<Vec<u8>> {
        self.reader.read_piece(at, hash, from, len)
    }
}
