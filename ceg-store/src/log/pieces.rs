//! Large pieces of bytes, one file each. The log knows of them by a fact in [`PIECES`]: their length and a
//! checksum of each block. A file that must go is a fact in [`LOOSE`] first, since no file can be listed.
use super::{
    chain,
    record::Bytes,
    reserve::{Mark, Use},
    Change, Current, Log, LOOSE, PIECES,
};
use crate::{
    files::{File, Files},
    index::{Commit, Fact},
    types::{At, Id},
    Error, Result,
};
use std::{
    io::Read,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// The smallest block with a checksum of its own. There are at most 2048 of them.
const BLOCK: u64 = 64 << 10;

/// Where the pieces' files are.
const FOLDER: &str = "bytes";

/// The hash that this name says, if it is that of a piece's file.
pub(crate) fn hash_of(path: &str) -> Option<Id> {
    let hex = path.rsplit('/').next()?;
    let mut hash = [0; 32];
    for (i, b) in hash.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    (name(&hash) == path).then_some(hash)
}

/// The name of a piece's file: `bytes/`, a folder by the first byte of its hash, and the hash in hex.
pub(crate) fn name(hash: &Id) -> String {
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("{FOLDER}/{:02x}/{hex}", hash[0])
}

/// What the log knows of a piece.
pub(super) struct Piece {
    pub len: u64,
    pub block: u64,
    pub crcs: Vec<u32>,
}

impl Piece {
    fn encode(&self) -> Vec<u8> {
        let mut b = self.len.to_le_bytes().to_vec();
        b.extend(self.block.to_le_bytes());
        self.crcs.iter().for_each(|c| b.extend(c.to_le_bytes()));
        b
    }

    pub fn decode(b: &[u8]) -> Option<Piece> {
        let mut b = Bytes(b);
        let (len, block) = (b.u64()?, b.u64()?);
        let crcs: Vec<u32> = std::iter::from_fn(|| b.u32()).collect();
        let sane = block > 0 && block <= 1 << 40 && len.div_ceil(block) == crcs.len() as u64;
        sane.then_some(Piece { len, block, crcs })
    }
}

/// A writer's file. The log has it too, to close it when the piece is removed or the log is closed.
pub(super) type OpenFile<F> = Mutex<Option<<F as Files>::File>>;

/// Its file was closed: the piece is done or was removed, or its log is closed.
const NOT_OURS: Error = Error::Invalid("a writer whose file was removed, or of another log");

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A piece that is being written. Its bytes go to a file of its own, so writing them needs nothing of the
/// log, which takes other commits meanwhile.
///
/// It is a piece only after [`Log::finish_piece`]. If this is dropped before, or the power goes, the file
/// is a loose one: [`Log::remove_piece`] removes it, which the store does at open for all of them.
pub struct PieceWriter<F: Files> {
    /// `None` once it is a piece: then it may be removed, and nobody may have it open.
    file: Arc<OpenFile<F>>,
    hash: Id,
    piece: Piece,
    /// The checksum of the block that is not full yet.
    crc: crc32fast::Hasher,
    at: u64,
    state: State,
    /// Which log it is of, and which fact in [`LOOSE`].
    log: Arc<Mark>,
    token: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Written,
    Synced,
    /// A write or a sync failed: what is in the file is not known.
    Broken,
}

impl<F: Files> PieceWriter<F> {
    /// The hash it was begun with.
    pub fn hash(&self) -> &Id {
        &self.hash
    }

    /// How many bytes are still to come.
    pub fn missing(&self) -> u64 {
        self.piece.len - self.at
    }

    /// Write the next bytes, not more than are missing. After an error of the file nothing more can be
    /// written: give the piece up. The log itself goes on.
    ///
    /// While the log's reserve is not whole this writes nothing and gives `Error::Full`: what room there is belongs to erasures. The
    /// piece stays as it is, and [`PieceWriter::missing`] too. It goes on once the reserve is whole, which [`Log::note_the_end`] sees to if there is room.
    pub fn write(&mut self, mut bytes: &[u8]) -> Result<()> {
        if self.state == State::Broken {
            return Err(Error::Stopped);
        }
        if bytes.len() as u64 > self.missing() {
            return Err(Error::Invalid("more bytes than the piece was to have"));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        if self.log.is_short() {
            return Err(Error::Full);
        }
        let file = lock(&self.file);
        let open = file.as_ref().ok_or(NOT_OURS)?;
        self.state = State::Broken;
        open.write_at(bytes, self.at)?;
        drop(file);
        self.state = State::Written;
        while !bytes.is_empty() {
            let room = self.piece.block - self.at % self.piece.block;
            let (part, rest) = bytes.split_at(room.min(bytes.len() as u64) as usize);
            self.crc.update(part);
            self.at += part.len() as u64;
            if self.at.is_multiple_of(self.piece.block) || self.missing() == 0 {
                self.piece.crcs.push(std::mem::take(&mut self.crc).finalize());
            }
            bytes = rest;
        }
        Ok(())
    }

    /// Make what was written safe. [`Log::finish_piece`] does it if it was not done, but there the log
    /// waits for it.
    pub fn sync(&mut self) -> Result<()> {
        match self.state {
            State::Broken => return Err(Error::Stopped),
            State::Synced => return Ok(()),
            State::Written => {}
        }
        let file = lock(&self.file);
        let open = file.as_ref().ok_or(NOT_OURS)?;
        self.state = State::Broken;
        open.sync()?;
        drop(file);
        self.state = State::Synced;
        Ok(())
    }
}

impl<F: Files> Log<F> {
    /// Begin a piece of `len` bytes under its hash, which is not checked. It must not be there, and nobody
    /// may be writing it: a file left over from a writer that was dropped goes with [`Log::remove_piece`]
    /// first.
    ///
    /// **The commit is what the log has now, also if the file could not be made** (the inner error): tell the index of it in
    /// either case. Then nothing is left but, if there was no room for the word that takes it back, the name in [`LOOSE`]. That is
    /// removed like a file left over.
    pub fn begin_piece(&mut self, hash: &Id, len: u64, current: Current) -> Result<(Result<PieceWriter<F>>, Commit)> {
        self.ready()?;
        if current(PIECES, hash)?.is_some() {
            return Err(Error::Invalid("a piece that is there already"));
        }
        if current(LOOSE, hash)?.is_some() {
            return Err(Error::Invalid("a piece that is being written, or a file left over from one"));
        }
        // no two facts begin at one place
        let end = self.own.end();
        let token = [end.segment.to_le_bytes(), end.offset.to_le_bytes()].concat();
        let begun = self.change_any(&[Change { space: LOOSE, key: hash, value: Some(&token) }], current, Use::Adds)?;
        let block = BLOCK.max(len.div_ceil(2048).next_multiple_of(BLOCK));
        let piece = Piece { len, block, crcs: vec![] };
        let (log, state) = (self.instance.clone(), State::Written);
        match self.make_file(hash) {
            Ok(file) => {
                let crc = crc32fast::Hasher::new();
                let file = Arc::new(Mutex::new(Some(file)));
                self.writers.retain(|w| w.1.strong_count() > 0);
                self.writers.push((*hash, Arc::downgrade(&file)));
                Ok((Ok(PieceWriter { file, hash: *hash, piece, crc, at: 0, state, log, token }), begun))
            }
            Err(e) => Ok((Err(e), self.take_back(hash, begun)?)),
        }
    }

    fn make_file(&self, hash: &Id) -> Result<F::File> {
        let file = chain::make(&*self.files, &name(hash))?;
        file.truncate(0)?;
        Ok(file)
    }

    /// Remove what `begun` announced, of which the index has not been told. What it has to be told of now: the name is left if
    /// there is no room for the word that it goes.
    fn take_back(&mut self, hash: &Id, begun: Commit) -> Result<Commit> {
        let removed = chain::remove(&*self.files, &name(hash));
        self.or_stop(removed)?;
        self.forget(hash, begun)
    }

    /// The file under this name in [`LOOSE`], which `begun` put there, is gone: so the name goes, if there is room to say so.
    fn forget(&mut self, hash: &Id, begun: Commit) -> Result<Commit> {
        let loose = loose_at(&begun);
        match self.change_any(&[Change { space: LOOSE, key: hash, value: None }], &|_, _| Ok(loose), Use::Neither) {
            Err(Error::Full) if !self.stopped => Ok(begun),
            done => done.map(|done| Commit { facts: begun.facts.into_iter().chain(done.facts).collect(), ..done }),
        }
    }

    /// Make a piece of what was written. It is safe when this returns. All of its bytes must be there;
    /// after an error that does not stop the log the writer is as it was, to go on with or to give up.
    pub fn finish_piece(&mut self, w: &mut PieceWriter<F>, current: Current) -> Result<Commit> {
        self.ready()?;
        self.owns(w, current)?;
        if w.missing() > 0 {
            return Err(Error::Invalid("a piece of which bytes are missing"));
        }
        w.sync()?;
        let value = w.piece.encode();
        let done = [
            Change { space: PIECES, key: &w.hash, value: Some(&value) },
            Change { space: LOOSE, key: &w.hash, value: None },
        ];
        let done = self.change_any(&done, current, Use::Adds)?;
        *lock(&w.file) = None;
        Ok(done)
    }

    /// Whether this writer's file is still the one the log knows under its hash.
    fn owns(&self, w: &PieceWriter<F>, current: Current) -> Result<()> {
        let token = match current(LOOSE, &w.hash)? {
            Some(at) if Arc::ptr_eq(&self.instance, &w.log) => self.fact(at, LOOSE, &w.hash)?,
            _ => vec![],
        };
        if token != w.token {
            return Err(NOT_OURS);
        }
        Ok(())
    }

    /// Give up a piece that is being written: nothing of it is left when this returns.
    pub fn give_up_piece(&mut self, w: PieceWriter<F>, current: Current) -> Result<Commit> {
        self.ready()?;
        self.owns(&w, current)?;
        let hash = w.hash;
        // some systems delete no file that is open
        drop(w);
        self.remove_piece(&hash, current)
    }

    /// Keep a piece in one call: begin, write, finish. The log takes nothing else meanwhile, so this is for
    /// bytes that are there already.
    ///
    /// If the bytes do not come, or there is no room for them, what was written is removed and the log goes
    /// on: the inner error, and the commit that the index has to be told of all the same, as in [`Log::begin_piece`].
    pub fn put_piece(
        &mut self,
        hash: &Id,
        len: u64,
        from: &mut dyn Read,
        current: Current,
    ) -> Result<(Result<()>, Commit)> {
        let (mut w, begun) = match self.begin_piece(hash, len, current)? {
            (Ok(w), begun) => (w, begun),
            (Err(e), begun) => return Ok((Err(e), begun)),
        };
        let mut buf = vec![0; BLOCK.min(len) as usize];
        let mut copy = || {
            while w.missing() > 0 {
                let n = w.missing().min(BLOCK) as usize;
                let part = buf.get_mut(..n).unwrap_or_default();
                from.read_exact(part)?;
                w.write(part)?;
            }
            w.sync()
        };
        let copied = copy();
        // the index does not know of it yet
        let loose = loose_at(&begun);
        let now = |space, key: &[u8]| if space == LOOSE && key == hash { Ok(loose) } else { current(space, key) };
        let e = match copied.and_then(|()| self.finish_piece(&mut w, &now)) {
            Ok(done) => {
                return Ok((Ok(()), Commit { facts: begun.facts.into_iter().chain(done.facts).collect(), ..done }))
            }
            // the file is there and only the last commit could say so
            Err(e) if self.stopped => return Err(e),
            Err(e) => e,
        };
        drop(w);
        Ok((Err(e), self.take_back(hash, begun)?))
    }

    /// Zeros over all of a piece's file, before it is cut to nothing: a file system that keeps its blocks in
    /// place has the bytes nowhere then.
    fn overwrite(&self, hash: &Id) -> Result<()> {
        let Some(file) = self.files.open(&name(hash), false)? else { return Ok(()) };
        let (size, zeros) = (file.size()?, vec![0; BLOCK as usize]);
        let mut at = 0;
        while at < size {
            let n = (size - at).min(BLOCK);
            file.write_at(zeros.get(..n as usize).unwrap_or_default(), at)?;
            at += n;
        }
        file.sync()
    }

    /// Close the file of whoever still writes this piece, or any piece. The writer can do nothing more.
    pub(super) fn close_writers(&self, hash: Option<&Id>) {
        for (_, file) in self.writers.iter().filter(|w| hash.is_none_or(|h| *h == w.0)) {
            file.upgrade().iter().for_each(|f| *lock(f) = None);
        }
    }

    /// Overwrite a piece's file and delete it.
    fn free(&mut self, hash: &Id) -> Result<()> {
        self.close_writers(Some(hash));
        // whoever reads it is done after this, and nobody begins to
        let going = |hash| *self.reader.pieces.write().unwrap_or_else(PoisonError::into_inner) = hash;
        going(Some(*hash));
        let freed = self.overwrite(hash).and_then(|()| chain::remove(&*self.files, &name(hash)));
        going(None);
        self.or_stop(freed)
    }

    /// The files of bytes that no fact names, by hash, each with its length and in no order. `None`: this host cannot list its files.
    ///
    /// There are none unless facts were lost: see [`Settings::begin_lost_anew`](super::Settings). Such a file may be a
    /// whole piece or one that was never finished: the bytes alone tell, by their hash.
    pub fn unrecorded_pieces(&self, current: Current) -> Result<Option<Vec<(Id, u64)>>> {
        let mut found = vec![];
        let Some(folders) = self.files.names(FOLDER)? else { return Ok(None) };
        for folder in folders.iter().filter(|f| f.len() == 2) {
            let folder = format!("{FOLDER}/{folder}");
            let Some(names) = self.files.names(&folder)? else { return Ok(None) };
            for hash in names.iter().filter_map(|n| hash_of(&format!("{folder}/{n}"))) {
                if current(PIECES, &hash)?.is_some() || current(LOOSE, &hash)?.is_some() {
                    continue;
                }
                // a name says nothing: a file that was removed may be back after a power cut, and is empty then
                let len = match self.files.open(&name(&hash), false)? {
                    Some(file) => file.size()?,
                    None => 0,
                };
                if len > 0 {
                    found.push((hash, len));
                }
            }
        }
        Ok(Some(found))
    }

    /// Whether there is a file for this hash, of a piece or of nothing the log knows.
    pub fn has_piece_file(&self, hash: &Id) -> Result<bool> {
        Ok(self.files.open(&name(hash), false)?.is_some())
    }

    /// Remove a piece, or a file left over from one ([`LOOSE`]). It is in no file when this returns. Not
    /// for one somebody is still writing: that is [`Log::give_up_piece`].
    ///
    /// A file left over is freed first and the record is written after that, so there is room for the record
    /// on a disk which that file has filled. For a piece the record comes first: after a power cut the piece
    /// is there whole or it is gone. Only if there is no room for that record is the piece freed before it.
    /// If the power goes just then, nothing of the piece is left but the word that it is there, and reading
    /// it says `Error::Damaged` until it is removed again. That is so only if the reserve does not hold the record either. A piece too small to make room for the record is not freed:
    /// `Error::Full`, and it is there as before.
    pub fn remove_piece(&mut self, hash: &Id, current: Current) -> Result<Commit> {
        self.ready()?;
        let done = self.remove_piece_now(hash, current)?;
        self.fill_reserve();
        Ok(done)
    }

    fn remove_piece_now(&mut self, hash: &Id, current: Current) -> Result<Commit> {
        let gone = |space| Change { space, key: hash, value: None };
        if current(PIECES, hash)?.is_none() {
            self.free(hash)?;
            return match current(LOOSE, hash)? {
                Some(_) => self.change_any(&[gone(LOOSE)], current, Use::Neither),
                None => Ok(self.commit()),
            };
        }
        let loose = Change { space: LOOSE, key: hash, value: Some(&[]) };
        let begun = match self.change_any(&[gone(PIECES), loose], current, Use::Erases) {
            Err(Error::Full) if !self.stopped && self.makes_room(hash)? => {
                self.free(hash)?;
                return self.change_any(&[gone(PIECES)], current, Use::Erases);
            }
            begun => begun?,
        };
        self.free(hash)?;
        // The piece is gone. If its name stays in `LOOSE`, the next open removes that, or whoever begins this piece again.
        self.forget(hash, begun)
    }

    /// Whether there is room for one more record once this file is gone, with a new segment for it. Or there is no file: it was
    /// freed before, and only the record is missing.
    fn makes_room(&self, hash: &Id) -> Result<bool> {
        self.files.open(&name(hash), false)?.map_or(Ok(true), |f| Ok(f.size()? >= 2 * u64::from(chain::HEADER)))
    }
}

/// Where the fact in [`LOOSE`] is that a commit put.
fn loose_at(c: &Commit) -> Option<At> {
    c.facts.iter().find_map(|f| match f {
        Fact::Put(LOOSE, _, at) => Some(*at),
        _ => None,
    })
}
