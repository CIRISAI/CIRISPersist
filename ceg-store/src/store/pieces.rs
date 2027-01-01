//! Large pieces of bytes, one file each.
use super::{LogFiles, Store, Writer};
use crate::{
    files::Files,
    index::Index,
    log::{self, PIECES},
    types::{At, Id, Rule},
    Error, Result,
};
use std::{
    collections::HashSet,
    io::Read,
    sync::{Arc, Mutex, PoisonError},
};

const PART: usize = 64 << 10;

/// Nobody else writes or removes this piece while this is there.
struct Claim {
    hash: Id,
    writing: Arc<Mutex<HashSet<Id>>>,
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.writing.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.hash);
    }
}

/// A piece that is being written, to a file of its own: the store goes on meanwhile.
///
/// It is a piece only after [`Store::finish_piece`]. If this is dropped before, what was written stays in a
/// loose file until the piece is begun again or the store is opened again; [`Store::give_up_piece`] removes
/// it at once.
///
/// It belongs to the open store that gave it. When that store is closed or dropped the log shuts the writer
/// out: its file is closed, every call of it gives `Error::Invalid`, and the next open removes what it wrote.
pub struct PieceWriter<F: Files> {
    writer: log::PieceWriter<LogFiles<F>>,
    claim: Option<Claim>,
}

impl<F: Files> PieceWriter<F> {
    /// The hash it was begun with.
    pub fn hash(&self) -> &Id {
        self.writer.hash()
    }

    /// How many bytes are still to come.
    pub fn missing(&self) -> u64 {
        self.writer.missing()
    }

    /// Write the next bytes, not more than are missing. After an error of the file nothing more can be
    /// written: give the piece up. The store itself goes on.
    ///
    /// `Error::Full` with nothing written, and the piece as it was: what is kept for erasures is not whole
    /// ([`super::Trouble::reserve_missing`]), and what room there is belongs to that. It can go on once that is whole again. [`Store::flush`],
    /// [`Store::note_the_end`] and any change that adds something see to it, if there is room. [`Self::missing`] says where it stands.
    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer.write(bytes)
    }
}

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    fn claim(&self, hash: &Id) -> Result<Claim> {
        match self.writing.lock().unwrap_or_else(PoisonError::into_inner).insert(*hash) {
            true => Ok(Claim { hash: *hash, writing: self.writing.clone() }),
            false => Err(Error::Invalid("a piece that is being written")),
        }
    }

    /// Is this piece held?
    pub fn has_piece(&self, hash: &Id) -> Result<bool> {
        self.asking(|| Ok(self.at(PIECES, hash)?.is_some()))
    }

    /// Keep a piece of `len` bytes under its hash, which is not checked. It is safe when this returns.
    /// False: it is held already, and nothing was read. The store goes on while the bytes come.
    ///
    /// One that is damaged is held too, so this does not mend it: [`Store::remove_piece`] first, then this. Between
    /// the two it is not there.
    pub fn put_piece(&self, hash: &Id, len: u64, from: &mut dyn Read) -> Result<bool> {
        if self.has_piece(hash)? {
            return Ok(false);
        }
        let mut w = self.begin_piece(hash, len)?;
        let mut buf = vec![0; w.missing().min(PART as u64) as usize];
        let mut copy = || {
            while w.missing() > 0 {
                let n = w.missing().min(PART as u64) as usize;
                let part = buf.get_mut(..n).unwrap_or_default();
                from.read_exact(part)?;
                w.write(part)?;
            }
            self.finish_piece(&mut w)
        };
        if let Err(e) = copy() {
            // if this fails too the store has stopped, and the first error says why
            _ = self.give_up_piece(w);
            return Err(e);
        }
        Ok(true)
    }

    /// Begin a piece of `len` bytes. `Error::Invalid`: it is held, or somebody is writing it.
    pub fn begin_piece(&self, hash: &Id, len: u64) -> Result<PieceWriter<F>> {
        let claim = self.claim(hash)?;
        let writer = self.changing(|w| {
            if self.at(log::LOOSE, hash)?.is_some() {
                // left over from a writer that was dropped
                self.remove_file(w, hash)?;
            }
            let begun = w.log.begin_piece(hash, len, &|space, key| self.at(space, key));
            // the log has this commit also if the file could not be made
            let (writer, commit) = self.done(w, begun)?;
            self.tell(w, &commit)?;
            writer
        })?;
        Ok(PieceWriter { writer, claim: Some(claim) })
    }

    /// Make a piece of what was written. It is safe when this returns. All of its bytes must be there. After an
    /// error that did not stop the store the writer is as it was, to go on with or to give up.
    pub fn finish_piece(&self, piece: &mut PieceWriter<F>) -> Result<()> {
        if piece.missing() == 0 {
            // nobody waits for this one
            piece.writer.sync()?;
        }
        self.changing(|w| {
            let done = w.log.finish_piece(&mut piece.writer, &|space, key| self.at(space, key));
            let commit = self.done(w, done)?;
            self.tell(w, &commit)
        })?;
        piece.claim = None;
        Ok(())
    }

    /// Give up a piece that is being written: nothing of it is left when this returns.
    pub fn give_up_piece(&self, piece: PieceWriter<F>) -> Result<()> {
        // nobody begins it again before it is gone
        let hash = *piece.hash();
        let PieceWriter { writer, claim: _claim } = piece;
        let mut writer = Some(writer);
        self.changing(|w| {
            self.at(log::LOOSE, &hash)?;
            let Some(writer) = writer.take() else {
                // the index broke when the writer had gone already, and its file had not
                return self.remove_file(w, &hash);
            };
            let given_up = w.log.give_up_piece(writer, &|space, key| self.at(space, key));
            let commit = self.done(w, given_up)?;
            self.tell(w, &commit)
        })
    }

    /// Remove a piece. It is in no file when this returns. False: nothing of it was there. `Error::Invalid`: somebody
    /// is writing it.
    ///
    /// A file of this hash goes also if the store does not hold the piece, and the answer is true: its record may have
    /// been lost, or its writer was dropped.
    pub fn remove_piece(&self, hash: &Id) -> Result<bool> {
        let _claim = self.claim(hash)?;
        self.changing(|w| {
            if self.at(PIECES, hash)?.is_none() && !w.log.has_piece_file(hash)? {
                return Ok(false);
            }
            self.remove_file(w, hash)?;
            Ok(true)
        })
    }

    /// Remove a piece, or a file that is none.
    pub(super) fn remove_file(&self, w: &mut Writer<F>, hash: &Id) -> Result<()> {
        // whoever makes a copy may have it already
        if let Some(gone) = &mut *self.gone() {
            gone.insert(*hash);
        }
        let removed = w.log.remove_piece(hash, &|space, key| self.at(space, key));
        let commit = self.done(w, removed)?;
        self.tell(w, &commit)
    }

    /// How long a piece is. `None`: it is not held.
    pub fn piece_len(&self, hash: &Id) -> Result<Option<u64>> {
        self.piece(hash, |at| self.reader.piece_len(at, hash))
    }

    /// Up to `len` bytes of a piece from `from` on, checked block by block. `None`: it is not held.
    pub fn read_piece(&self, hash: &Id, from: u64, len: usize) -> Result<Option<Vec<u8>>> {
        self.piece(hash, |at| self.reader.read_piece(at, hash, from, len))
    }

    fn piece<T>(&self, hash: &Id, read: impl Fn(At) -> Result<T>) -> Result<Option<T>> {
        self.together(|during| {
            let Some(at) = self.at(PIECES, hash)? else { return Ok(Some(None)) };
            Ok(self.told(during, read(at))?.map(Some))
        })
    }

    /// The hashes of the pieces held, in order from `from` on, itself among them.
    pub fn pieces(&self, from: &Id, limit: usize) -> Result<Vec<Id>> {
        let keys = self.keys(PIECES, from, limit)?;
        Ok(keys.into_iter().filter_map(|key| Id::try_from(key).ok()).collect())
    }
}
