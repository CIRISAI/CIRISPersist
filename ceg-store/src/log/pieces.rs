//! Large pieces of bytes, one file each. The log knows of them by a fact in [`PIECES`]: their length and a
//! checksum of each block. A file that must go is a fact in [`LOOSE`] first, since no file can be listed.
use super::{chain, record::Bytes, Change, Current, Log, LOOSE, PIECES};
use crate::{
    files::{File, Files},
    index::Commit,
    types::{At, Id},
    Error, Result,
};
use std::io::Read;

/// The smallest block with a checksum of its own. There are at most 2048 of them.
const BLOCK: u64 = 64 << 10;

/// The name of a piece's file: `bytes/`, a folder by the first byte of its hash, and the hash in hex.
fn name(hash: &Id) -> String {
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("bytes/{:02x}/{hex}", hash[0])
}

/// What the log knows of a piece.
struct Piece {
    len: u64,
    block: u64,
    crcs: Vec<u32>,
}

impl Piece {
    fn encode(&self) -> Vec<u8> {
        let mut b = self.len.to_le_bytes().to_vec();
        b.extend(self.block.to_le_bytes());
        self.crcs.iter().for_each(|c| b.extend(c.to_le_bytes()));
        b
    }

    fn decode(b: &[u8]) -> Option<Piece> {
        let mut b = Bytes(b);
        let (len, block) = (b.u64()?, b.u64()?);
        let crcs: Vec<u32> = std::iter::from_fn(|| b.u32()).collect();
        let sane = block > 0 && block <= 1 << 40 && len.div_ceil(block) == crcs.len() as u64;
        sane.then_some(Piece { len, block, crcs })
    }
}

impl<F: Files> Log<F> {
    /// Keep a piece of `len` bytes under its hash, which is not checked. It is safe when this returns.
    /// It must not be there yet.
    ///
    /// If the bytes do not come, or there is no room for them, what was written is removed and the log goes
    /// on. The index may miss that: nothing is left of it.
    pub fn put_piece(&mut self, hash: &Id, len: u64, from: &mut dyn Read, current: Current) -> Result<Commit> {
        self.ready()?;
        if current(PIECES, hash)?.is_some() {
            return Err(Error::Invalid("a piece that is there already"));
        }
        let begun = self.change_any(&[Change { space: LOOSE, key: hash, value: Some(&[]) }], current)?;
        // the index does not know of it yet
        let loose = begun.facts.iter().find_map(|f| match f {
            crate::index::Fact::Put(LOOSE, _, at) => Some(*at),
            _ => None,
        });
        let current = |space, key: &[u8]| if space == LOOSE && key == hash { Ok(loose) } else { current(space, key) };
        let piece = match self.write_piece(hash, len, from) {
            Ok(piece) => piece.encode(),
            Err(e) => {
                let gone = chain::remove(&*self.files, &name(hash));
                self.or_stop(gone)?;
                self.change_any(&[Change { space: LOOSE, key: hash, value: None }], &current)?;
                return Err(e);
            }
        };
        let done =
            [Change { space: PIECES, key: hash, value: Some(&piece) }, Change { space: LOOSE, key: hash, value: None }];
        let done = self.change_any(&done, &current);
        // the file is there and only the last commit can say so
        let done = self.or_stop(done)?;
        Ok(Commit { facts: begun.facts.into_iter().chain(done.facts).collect(), ..done })
    }

    fn write_piece(&self, hash: &Id, len: u64, from: &mut dyn Read) -> Result<Piece> {
        let file = self.files.open(&name(hash), true)?.ok_or(Error::Invalid("a file layer that makes no file"))?;
        file.truncate(0)?;
        let block = BLOCK.max(len.div_ceil(2048).next_multiple_of(BLOCK));
        let mut piece = Piece { len, block, crcs: vec![] };
        let (mut at, mut buf) = (0, vec![0; BLOCK as usize]);
        while at < len {
            let mut crc = crc32fast::Hasher::new();
            let end = (at + block).min(len);
            while at < end {
                let n = (end - at).min(BLOCK) as usize;
                let part = buf.get_mut(..n).unwrap_or_default();
                from.read_exact(part)?;
                file.write_at(part, at)?;
                crc.update(part);
                at += n as u64;
            }
            piece.crcs.push(crc.finalize());
        }
        file.sync()?;
        Ok(piece)
    }

    /// How long a piece is. `at` is what the index has for it: `index.fact(PIECES, hash)`.
    pub fn piece_len(&self, at: At, hash: &Id) -> Result<u64> {
        Ok(self.piece(at, hash)?.len)
    }

    fn piece(&self, at: At, hash: &Id) -> Result<Piece> {
        let value = self.fact(at, PIECES, hash)?;
        Piece::decode(&value).ok_or_else(|| Error::Damaged { file: name(hash), at: 0 })
    }

    /// Up to `len` bytes of a piece from `from` on, checked block by block.
    pub fn read_piece(&self, at: At, hash: &Id, from: u64, len: usize) -> Result<Vec<u8>> {
        let piece = self.piece(at, hash)?;
        let end = from.saturating_add(len as u64).min(piece.len);
        let mut out = vec![];
        if from >= end {
            return Ok(out);
        }
        let damaged = |at| Error::Damaged { file: name(hash), at };
        let file = self.files.open(&name(hash), false)?.ok_or_else(|| damaged(0))?;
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

    /// Remove a piece, or a file left over from one ([`LOOSE`]). It is in no file when this returns.
    pub fn remove_piece(&mut self, hash: &Id, current: Current) -> Result<Commit> {
        self.ready()?;
        let gone =
            [Change { space: PIECES, key: hash, value: None }, Change { space: LOOSE, key: hash, value: Some(&[]) }];
        let begun = self.change_any(&gone, current)?;
        let loose = begun.facts.iter().find_map(|f| match f {
            crate::index::Fact::Put(LOOSE, _, at) => Some(*at),
            _ => None,
        });
        let removed = self.overwrite(hash).and_then(|()| chain::remove(&*self.files, &name(hash)));
        self.or_stop(removed)?;
        let done = self.change_any(&[Change { space: LOOSE, key: hash, value: None }], &|_, _| Ok(loose));
        let done = self.or_stop(done)?;
        Ok(Commit { facts: begun.facts.into_iter().chain(done.facts).collect(), ..done })
    }
}
