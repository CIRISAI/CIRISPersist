//! CIRISPersist#1389 (step 2) — **bytes in steps**: the Engine's doors that
//! take a chunk of a file, or a small file's bytes, as they arrive, and that
//! serve a part of a chunk.
//!
//! They stand beside [`Engine::put_file_chunk`], [`Engine::put_file_bytes`]
//! and [`Engine::file_chunk`] and add no rule of their own: every answer is
//! one those doors give.
//!
//! RECEIVE. `begin` (the row, the chunk's number, the declared length) gives
//! a receiver; [`ChunkReceiver::write`] takes the next bytes, in order;
//! [`ChunkReceiver::finish`] gives the verdict; [`ChunkReceiver::abort`]
//! gives up, and so does dropping the receiver.
//!
//! SERVE. [`Engine::file_chunk_range`] gives a part of a chunk.
//!
//! WHAT IS INSIDE TODAY. A receiver gathers the bytes in memory, at most the
//! declared length, which is at most the store's inline cap, and `finish`
//! hands them whole to the door that takes them whole. So nothing is held,
//! and nothing is on the disk, before every check has passed. In step 3 the
//! inside becomes a writer into a file of the new store. The shape is made
//! for that day: `write`, `finish` and `abort` are async and can fail.
//!
//! TWO RECEIVERS FOR ONE CHUNK are allowed, as two calls of
//! `put_file_chunk` are. Each is checked by itself; the first good one is
//! `Stored`, the next `AlreadyHeld`. A refusal would let one slow or hostile
//! sender keep a chunk from everybody else by beginning it and stalling. The
//! caller bounds how many receivers it opens: each may hold up to the
//! declared length.
//!
//! A receiver keeps the Engine's store open for as long as it lives.

use super::{BackendDispatch, Engine};
use crate::ask::blobs::{self, BlobPlaneError, FileAddress, PutOutcome};
use crate::ask::chunks::{self, ChunkError, ChunkOutcome};
use crate::federation::at_rest_cascade::sealed_plaintext_len;
use crate::federation::edition2::names::RowId;
use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobError, BlobRange, BlobStorage as _};

/// Run `$e` with `$b` bound to the Engine's backend, as `chunk_doors` does.
macro_rules! on_backend {
    ($s:expr, $b:ident => $e:expr) => {
        match &$s.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                let $b = arc.as_ref();
                $e
            }
        }
    };
}

/// What [`Engine::begin_file_chunk`] and [`Engine::begin_file_bytes`] did:
/// `R` is the receiver, `O` the outcome of the door that takes the bytes
/// whole.
#[derive(Debug)]
#[must_use]
pub enum Begun<R, O> {
    /// Send the bytes to this receiver.
    Receiver(R),
    /// No bytes of the declared length can be kept now, whatever they are:
    /// what the door that takes them whole answers. Do not ask for them.
    Refused(O),
}

/// What `write` did with the next bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Wrote {
    /// Taken. `missing` bytes are still to come; at 0, call `finish`.
    Taken {
        /// The declared length less what has come.
        missing: u64,
    },
    /// More bytes than declared: none of these were taken, and what was
    /// gathered is gone. No later call mends it: `finish` refuses.
    TooMany,
}

/// A part of a chunk ([`Engine::file_chunk_range`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkPart {
    /// The bytes, as stored and forwarded (sealed in a private room).
    pub bytes: Vec<u8>,
    /// The stored length of the whole chunk.
    pub chunk_len: u64,
}

/// The bytes of one receiver, in order.
struct Gathered {
    declared: u64,
    bytes: Vec<u8>,
    too_many: bool,
}

impl Gathered {
    fn new(declared: u64) -> Self {
        Self {
            declared,
            bytes: Vec::new(),
            too_many: false,
        }
    }

    fn missing(&self) -> u64 {
        self.declared - self.bytes.len() as u64
    }

    /// Memory grows with what has come, never past the declared length: a
    /// sender that declares much and sends nothing costs nothing.
    fn write(&mut self, next: &[u8]) -> Result<Wrote, BlobError> {
        if self.too_many || next.len() as u64 > self.missing() {
            self.too_many = true;
            self.bytes = Vec::new();
            return Ok(Wrote::TooMany);
        }
        let need = self.bytes.len() + next.len();
        if need > self.bytes.capacity() {
            let most = usize::try_from(self.declared).unwrap_or(usize::MAX);
            let room = self.bytes.capacity().saturating_mul(2).clamp(need, most);
            self.bytes
                .try_reserve_exact(room - self.bytes.len())
                .map_err(|e| BlobError::Backend(format!("a receiver's memory: {e}")))?;
        }
        self.bytes.extend_from_slice(next);
        Ok(Wrote::Taken {
            missing: self.missing(),
        })
    }

    /// The bytes, when exactly the declared length came.
    fn whole(&self) -> Option<&[u8]> {
        (!self.too_many && self.missing() == 0).then_some(&self.bytes)
    }
}

impl std::fmt::Debug for Gathered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} of {} bytes", self.bytes.len(), self.declared)
    }
}

/// A chunk of a file that is arriving ([`Engine::begin_file_chunk`]).
/// Dropping it is [`Self::abort`].
#[must_use]
pub struct ChunkReceiver {
    engine: Box<Engine>,
    row: RowId,
    seq: u64,
    got: Gathered,
}

impl std::fmt::Debug for ChunkReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkReceiver")
            .field("row", &self.row)
            .field("seq", &self.seq)
            .field("got", &self.got)
            .finish_non_exhaustive()
    }
}

impl ChunkReceiver {
    /// **Take the next bytes**, in order, in steps of any size. Checked here:
    /// that no more come than were declared ([`Wrote::TooMany`]). Nothing
    /// else: a wrong byte is found at [`Self::finish`].
    ///
    /// # Errors
    /// [`ChunkError`] when the bytes cannot be put aside. Abort this receiver
    /// and begin again later; it says nothing about the sender.
    pub async fn write(&mut self, next: &[u8]) -> Result<Wrote, ChunkError> {
        Ok(self.got.write(next)?)
    }

    /// **The verdict**: what [`Engine::put_file_chunk`] answers for the bytes
    /// that came. Every check is made here, those of `begin` again (the row
    /// may have been withdrawn since): the SHA-256 and the length against the
    /// verified manifest, the takedowns, the store's own. Only
    /// [`ChunkOutcome::Stored`] and [`ChunkOutcome::AlreadyHeld`] mean the
    /// chunk is held.
    ///
    /// Fewer or more bytes than declared are [`ChunkOutcome::NotTheChunk`]
    /// (or what `begin` would refuse with now), and the store is not asked
    /// to keep them.
    ///
    /// # Errors
    /// [`ChunkError`] for a read or store failure. The receiver is gone:
    /// begin again.
    pub async fn finish(self) -> Result<ChunkOutcome, ChunkError> {
        match self.got.whole() {
            Some(bytes) => self.engine.put_file_chunk(&self.row, self.seq, bytes).await,
            None => Ok(self
                .engine
                .chunk_refused(&self.row, self.seq, self.got.declared)
                .await?
                .unwrap_or(ChunkOutcome::NotTheChunk)),
        }
    }

    /// **Give up**: nothing of the bytes is left when this returns. Dropping
    /// the receiver gives up too, and cannot say that it failed.
    ///
    /// # Errors
    /// [`ChunkError`] when what was put aside could not be removed (not
    /// today: it is in memory).
    pub async fn abort(self) -> Result<(), ChunkError> {
        Ok(())
    }

    /// How many bytes are still to come. After [`Wrote::TooMany`] it means
    /// nothing.
    #[must_use]
    pub fn missing(&self) -> u64 {
        self.got.missing()
    }
}

/// A small file's bytes that are arriving ([`Engine::begin_file_bytes`]).
/// Dropping it is [`Self::abort`].
#[must_use]
pub struct FileReceiver {
    engine: Box<Engine>,
    row: RowId,
    got: Gathered,
}

impl std::fmt::Debug for FileReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileReceiver")
            .field("row", &self.row)
            .field("got", &self.got)
            .finish_non_exhaustive()
    }
}

impl FileReceiver {
    /// **Take the next bytes**, as [`ChunkReceiver::write`].
    ///
    /// # Errors
    /// [`BlobPlaneError`] when the bytes cannot be put aside.
    pub async fn write(&mut self, next: &[u8]) -> Result<Wrote, BlobPlaneError> {
        Ok(self.got.write(next)?)
    }

    /// **The verdict**: what [`Engine::put_file_bytes`] answers for the bytes
    /// that came, its errors included (`row_withdrawn`, a takedown). Fewer or
    /// more bytes than declared are [`PutOutcome::NotTheAddress`] (or what
    /// `begin` would refuse with now).
    ///
    /// # Errors
    /// [`BlobPlaneError`], as [`Engine::put_file_bytes`].
    pub async fn finish(self) -> Result<PutOutcome, BlobPlaneError> {
        match self.got.whole() {
            Some(bytes) => self.engine.put_file_bytes(&self.row, bytes).await,
            None => Ok(self
                .engine
                .file_bytes_refused(&self.row)
                .await?
                .unwrap_or(PutOutcome::NotTheAddress)),
        }
    }

    /// **Give up**, as [`ChunkReceiver::abort`].
    ///
    /// # Errors
    /// [`BlobPlaneError`] when what was put aside could not be removed (not
    /// today).
    pub async fn abort(self) -> Result<(), BlobPlaneError> {
        Ok(())
    }

    /// How many bytes are still to come, as [`ChunkReceiver::missing`].
    #[must_use]
    pub fn missing(&self) -> u64 {
        self.got.missing()
    }
}

/// `declared` against the store's cap, by the store's own refusal.
fn within(cap: usize, declared: u64) -> Result<(), BlobError> {
    if declared > cap as u64 {
        return Err(BlobError::InlineSizeExceeded {
            size: usize::try_from(declared).unwrap_or(usize::MAX),
            cap,
        });
    }
    Ok(())
}

impl Engine {
    /// **Begin chunk `seq` of the chunked file `row`, of `declared` bytes**
    /// as stored and forwarded.
    ///
    /// Refused here, before a byte is sent, is what [`Engine::put_file_chunk`]
    /// refuses for any bytes of that length, with the same answer: no file
    /// row, not a chunked file, withdrawn, no verified manifest yet (a wait),
    /// no such position, and a length that is not the manifest's
    /// ([`ChunkOutcome::NotTheChunk`]). A length over the store's cap is the
    /// store's error.
    ///
    /// NOT said here, because it hangs on the bytes: that the chunk is held
    /// already (`file_holdings` says it), a takedown, and the store's other
    /// refusals. [`ChunkReceiver::finish`] says them.
    ///
    /// # Errors
    /// [`ChunkError`] for a read failure, and
    /// `ChunkError::Store(BlobError::InlineSizeExceeded)` for a length over
    /// the cap. That one also for a chunk held since before the cap was
    /// lowered, where `put_file_chunk` still says `AlreadyHeld`: a receiver
    /// never gathers more than the cap.
    pub async fn begin_file_chunk(
        &self,
        row: &RowId,
        seq: u64,
        declared: u64,
    ) -> Result<Begun<ChunkReceiver, ChunkOutcome>, ChunkError> {
        if let Some(no) = self.chunk_refused(row, seq, declared).await? {
            return Ok(Begun::Refused(no));
        }
        within(on_backend!(self, b => b.inline_bytes_cap()), declared)?;
        Ok(Begun::Receiver(ChunkReceiver {
            engine: Box::new(self.clone()),
            row: *row,
            seq,
            got: Gathered::new(declared),
        }))
    }

    /// What `ask::chunks::put_chunk` answers, whatever the bytes, for a chunk
    /// of `declared` bytes: its checks before the hash and its two checks of
    /// the length, in its order. `None` when it hangs on the bytes.
    async fn chunk_refused(
        &self,
        row: &RowId,
        seq: u64,
        declared: u64,
    ) -> Result<Option<ChunkOutcome>, ChunkError> {
        on_backend!(self, b => {
            let Some(f) = blobs::file_row_of(b, row).await? else {
                return Ok(Some(ChunkOutcome::NoFileRow));
            };
            let FileAddress::Stream(sid) = &f.address else {
                return Ok(Some(ChunkOutcome::NotChunked));
            };
            if blobs::withdrawn(b, row).await? {
                return Ok(Some(ChunkOutcome::Withdrawn));
            }
            let Some(m) = chunks::manifest_of_stream(b, sid).await? else {
                return Ok(Some(ChunkOutcome::NoManifest));
            };
            let Some((_, entry)) = m.positions().into_iter().find(|(s, _)| *s == seq) else {
                return Ok(Some(ChunkOutcome::NotInManifest));
            };
            let fits = declared == u64::from(entry.size)
                && (!f.sealed || sealed_plaintext_len(declared).is_some());
            Ok((!fits).then_some(ChunkOutcome::NotTheChunk))
        })
    }

    /// **Begin the bytes of the small file `row`** (one blob, not chunks), of
    /// `declared` bytes: [`Engine::put_file_bytes`] in steps, for every row
    /// that door takes.
    ///
    /// Refused here: no file row, and a chunked file. A length over the
    /// store's cap is the store's error. NOT said here: a length that is not
    /// the row's `size`, because `put_file_bytes` does not look at it (it
    /// goes by the digest alone), a withdrawn row, a takedown, and that the
    /// bytes are held already. [`FileReceiver::finish`] says what it says.
    ///
    /// # Errors
    /// [`BlobPlaneError`] for a read failure, and
    /// `BlobPlaneError::Store(BlobError::InlineSizeExceeded)` for a length
    /// over the cap, also where `put_file_bytes` has another refusal for a
    /// tree or build manifest that long, or holds the bytes already.
    pub async fn begin_file_bytes(
        &self,
        row: &RowId,
        declared: u64,
    ) -> Result<Begun<FileReceiver, PutOutcome>, BlobPlaneError> {
        if let Some(no) = self.file_bytes_refused(row).await? {
            return Ok(Begun::Refused(no));
        }
        within(on_backend!(self, b => b.inline_bytes_cap()), declared)?;
        Ok(Begun::Receiver(FileReceiver {
            engine: Box::new(self.clone()),
            row: *row,
            got: Gathered::new(declared),
        }))
    }

    /// What `ask::blobs::put_for_row` answers before it looks at the bytes.
    async fn file_bytes_refused(&self, row: &RowId) -> Result<Option<PutOutcome>, BlobPlaneError> {
        Ok(
            match on_backend!(self, b => blobs::file_row_of(b, row).await?) {
                None => Some(PutOutcome::NoFileRow),
                Some(f) if matches!(f.address, FileAddress::Stream(_)) => {
                    Some(PutOutcome::ChunkedNotServed)
                }
                Some(_) => None,
            },
        )
    }

    /// **At most `len` bytes of chunk `seq` of the chunked file `row`, from
    /// byte `from` on**: that part of what [`Engine::file_chunk`] gives, and
    /// `None` exactly where it gives `None`. Whether a peer may have it is
    /// asked first, as for the whole chunk
    /// ([`Engine::may_offer_file_blob`]); this door does not ask.
    ///
    /// - A part that runs over the end stops at the end.
    /// - A part that begins at the end or beyond is no bytes.
    /// - `len` 0 is no bytes.
    ///
    /// None of the three is an error, and each still says the chunk's length
    /// ([`ChunkPart::chunk_len`]). The chunk is not hashed, as `file_chunk`
    /// does not hash it. Two parts are two reads: a chunk that is cut between
    /// them is `None` at the second.
    ///
    /// # Errors
    /// [`ChunkError`] for a read failure.
    pub async fn file_chunk_range(
        &self,
        row: &RowId,
        seq: u64,
        from: u64,
        len: u64,
    ) -> Result<Option<ChunkPart>, ChunkError> {
        on_backend!(self, b => {
            let Some(f) = blobs::file_row_of(b, row).await? else {
                return Ok(None);
            };
            let FileAddress::Stream(sid) = &f.address else {
                return Ok(None);
            };
            let Some(at) = b.stream_chunk_at(sid, seq).await? else {
                return Ok(None);
            };
            // `file_chunk` serves inline bytes only. A chunk whose bytes are
            // another file's clear manifest is held as that manifest, and
            // there `get_blob_range` would give the other file's bytes. So
            // the kind is asked first, as `get_blob` tells it.
            let Some(head) = b.blob_head(&at.chunk_sha).await? else {
                return Ok(None);
            };
            let inline = head.storage_kind == "inline"
                || (head.storage_kind == "chunk_dag"
                    && head.crypto_tier != CryptoTier::Plaintext);
            if !inline {
                return Ok(None);
            }
            let chunk_len = head.size_bytes;
            if len == 0 || from >= chunk_len {
                return Ok(Some(ChunkPart { bytes: Vec::new(), chunk_len }));
            }
            let last = from.saturating_add(len - 1);
            Ok(match b.get_blob_range(&at.chunk_sha, from, last).await? {
                Some(BlobRange::Inline(bytes)) => Some(ChunkPart { bytes, chunk_len }),
                _ => None,
            })
        })
    }
}
