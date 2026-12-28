//! Large pieces of bytes, one file each.
use super::{LogFiles, Store, Writer};
use crate::{
    files::{File, Files},
    index::Index,
    log::{self, PIECES},
    types::{Id, Rule},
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
    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer.write(bytes)
    }
}

/// The name of a piece's file, as the contract has it.
fn name(hash: &Id) -> String {
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("bytes/{:02x}/{hex}", hash[0])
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
        Ok(self.at(PIECES, hash)?.is_some())
    }

    /// Keep a piece of `len` bytes under its hash, which is not checked. It is safe when this returns.
    /// False: it is held already, and nothing was read. The store goes on while the bytes come.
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
        let mut w = self.writer()?;
        if self.at(log::LOOSE, hash)?.is_some() {
            // left over from a writer that was dropped
            self.remove_file(&mut w, hash)?;
        }
        let begun = w.log.begin_piece(hash, len, &|space, key| self.at(space, key));
        let (writer, commit) = self.done(&w, begun)?;
        self.tell(&mut w, &commit)?;
        Ok(PieceWriter { writer, claim: Some(claim) })
    }

    /// Make a piece of what was written. It is safe when this returns. All of its bytes must be there. After an
    /// error that did not stop the store the writer is as it was, to go on with or to give up.
    pub fn finish_piece(&self, piece: &mut PieceWriter<F>) -> Result<()> {
        if piece.missing() == 0 {
            // nobody waits for this one
            piece.writer.sync()?;
        }
        let mut w = self.writer()?;
        let done = w.log.finish_piece(&mut piece.writer, &|space, key| self.at(space, key));
        let commit = self.done(&w, done)?;
        self.tell(&mut w, &commit)?;
        piece.claim = None;
        Ok(())
    }

    /// Give up a piece that is being written: nothing of it is left when this returns.
    pub fn give_up_piece(&self, piece: PieceWriter<F>) -> Result<()> {
        let PieceWriter { writer, claim } = piece;
        let mut w = self.writer()?;
        // another store, or this one before it was closed and opened again: its file is somebody else's now
        if !claim.as_ref().is_some_and(|c| Arc::ptr_eq(&c.writing, &self.writing)) {
            return Err(Error::Invalid("a writer whose piece was finished, or of another store"));
        }
        self.empty(writer.hash())?;
        let given_up = w.log.give_up_piece(writer, &|space, key| self.at(space, key));
        let commit = self.done(&w, given_up)?;
        self.tell(&mut w, &commit)
    }

    /// Remove a piece. It is in no file when this returns. False: it was not held. `Error::Invalid`: somebody
    /// is writing it.
    pub fn remove_piece(&self, hash: &Id) -> Result<bool> {
        let _claim = self.claim(hash)?;
        let mut w = self.writer()?;
        if !self.has_piece(hash)? {
            return Ok(false);
        }
        let removed = w.log.remove_piece(hash, &|space, key| self.at(space, key));
        let commit = self.done(&w, removed)?;
        self.tell(&mut w, &commit)?;
        Ok(true)
    }

    /// Remove a file that is no piece.
    pub(super) fn remove_file(&self, w: &mut Writer<F>, hash: &Id) -> Result<()> {
        self.empty(hash)?;
        let removed = w.log.remove_piece(hash, &|space, key| self.at(space, key));
        let commit = self.done(w, removed)?;
        self.tell(w, &commit)
    }

    /// Overwrite and cut to nothing the file of a piece the log knows for a loose one. The log does it too, but
    /// writes a record first, and for that there may be no room until this file has given its own back.
    fn empty(&self, hash: &Id) -> Result<()> {
        let Some(file) = self.files.open(&name(hash), false)? else { return Ok(()) };
        let (size, zeros) = (file.size()?, vec![0; PART]);
        if size == 0 {
            return Ok(());
        }
        let mut at = 0;
        while at < size {
            let n = (size - at).min(PART as u64);
            file.write_at(zeros.get(..n as usize).unwrap_or_default(), at)?;
            at += n;
        }
        file.sync()?;
        file.truncate(0)?;
        file.sync()
    }

    /// How long a piece is. `None`: it is not held.
    pub fn piece_len(&self, hash: &Id) -> Result<Option<u64>> {
        let w = self.reader();
        let Some(at) = self.at(PIECES, hash)? else { return Ok(None) };
        w.log.piece_len(at, hash).map(Some).map_err(|e| self.damage(e))
    }

    /// Up to `len` bytes of a piece from `from` on, checked block by block. `None`: it is not held.
    pub fn read_piece(&self, hash: &Id, from: u64, len: usize) -> Result<Option<Vec<u8>>> {
        let w = self.reader();
        let Some(at) = self.at(PIECES, hash)? else { return Ok(None) };
        w.log.read_piece(at, hash, from, len).map(Some).map_err(|e| self.damage(e))
    }

    /// The hashes of the pieces held, in order from `from` on, itself among them.
    pub fn pieces(&self, from: &Id, limit: usize) -> Result<Vec<Id>> {
        let keys = self.keys(PIECES, from, limit)?;
        Ok(keys.into_iter().filter_map(|key| Id::try_from(key).ok()).collect())
    }
}
