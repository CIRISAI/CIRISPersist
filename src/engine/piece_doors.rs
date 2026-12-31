//! CIRISPersist#1389 (step 2) — **a blob's bytes in steps**: the Engine's
//! doors that take a blob of a file as it arrives and that serve a part of a
//! blob, and four small doors, so that no caller has to look at the backend.
//!
//! They stand beside [`Engine::put_file_bytes`], [`Engine::put_file_chunk`]
//! and [`crate::ask::blobs::get`] and add no rule of their own about who may
//! hold or read what.
//!
//! RECEIVE. [`Engine::begin_blob`] (the file row, the blob's id, the declared
//! length) gives a receiver; [`BlobReceiver::write`] takes the next bytes, in
//! order; [`BlobReceiver::finish`] finds the blob's place, the row's one blob
//! or each position of a chunk, and gives the verdict; and
//! [`BlobReceiver::abort`] gives up, as dropping the receiver does.
//!
//! SERVE. [`Engine::blob_range`] gives a part of a blob by its id.
//!
//! WHAT IS INSIDE TODAY. A receiver hashes the bytes as they pass and gathers
//! them in memory, at most the declared length, which is at most the store's
//! inline cap; `finish` hands them whole to the door that takes them whole. So
//! nothing is held, and nothing is on the disk, before every check has passed.
//! In step 3 the inside becomes a writer into a file of the new store. The
//! shape is made for that day: `write`, `finish` and `abort` are async and can
//! fail. The part that gathers ([`Gathered`]) knows nothing of the place.
//!
//! TWO RECEIVERS FOR ONE BLOB are allowed, as two calls of `put_file_chunk`
//! are. Each is checked by itself; the first good one is `Stored`, the next
//! `AlreadyHeld`. A refusal would let one slow or hostile sender keep a blob
//! from everybody else by beginning it and stalling. The caller bounds how
//! many receivers it opens and for how long: each may hold up to the declared
//! length, and it has no clock, so a pull may go on after a gap.
//!
//! WHAT `finish` TRUSTS FROM `begin_blob`, and what it asks again. Between the
//! two lie seconds or a minute.
//!
//! - Trusted: at which positions the chunk list names the id. That cannot
//!   change. A stream has one list for good (a list can stand in several
//!   streams, each with its own positions): one head seals it, and
//!   `put_file_manifest` refuses a second manifest (`Conflict`), also after the
//!   first was deleted, since the store remembers which one it was.
//! - Asked again: everything else, by the door that takes the bytes whole and
//!   at each position: is the row held, is it withdrawn, is the manifest still
//!   held and bound to its head, does it name these bytes at this position, is
//!   the chunk here already, and does a takedown name it or the file. A mark
//!   on the chunk is looked for in the store's write itself, so none can slip
//!   in between.
//!
//! So a stale answer of `begin_blob` can make `finish` ask at a position in
//! vain. It can never make it keep a blob.
//!
//! A receiver keeps the Engine's store open for as long as it lives.

use super::{BackendDispatch, Engine};
use crate::ask::blobs::{self, BlobPlaneError, FileAddress, PutOutcome};
use crate::ask::chunks::{ChunkError, ChunkOutcome};
use crate::ask::{rows, takedown};
use crate::federation::edition2::names::RowId;
use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobError, BlobRange, BlobStorage as _, Error};
use sha2::{Digest as _, Sha256};

/// Run `$e` with `$b` bound to the Engine's backend, as `chunk_doors` does.
macro_rules! on_backend {
    ($s:expr, $b:ident => $e:expr) => {
        match &$s.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(arc) => {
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

/// What [`Engine::begin_blob`] did.
#[derive(Debug)]
#[must_use]
pub enum Begun {
    /// Send the bytes to this receiver.
    Receiver(BlobReceiver),
    /// The blob is here already, at every place that names it: the verdict of
    /// the door that takes it whole, as [`BlobReceiver::finish`] gives it.
    /// Nothing has to be sent.
    Here(Received),
    /// No bytes of this id and length can be kept now. Do not ask for them.
    Refused(NotKept),
}

/// Why a blob is not kept, where no door that takes bytes whole was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotKept {
    /// The row is not a held file row (yet).
    NoFileRow,
    /// The id is the address of the row's stream, not the digest of bytes:
    /// what goes with it is the manifest and its head
    /// ([`Engine::put_file_manifest`]).
    StreamAddress,
    /// A held withdrawal retracts the file's row. Final.
    Withdrawn,
    /// The file, or this blob of it, is taken down here (CC 4.5.3; the refusal
    /// `purge_tombstoned` of the doors that take it whole). Final: do not ask
    /// for its bytes until [`Engine::owed_files`] lists the row again, which it
    /// does where the takedown is reversed.
    TakenDown,
    /// No manifest bound to its head is held for the chunked file yet: a
    /// wait. Keep the manifest, then begin again. It carries no time, as
    /// `put_file_chunk`'s wait carries none: the caller sets it.
    NoManifest,
    /// The file does not name this id: it is not the row's digest, or not in
    /// the verified manifest.
    NotNamed,
    /// The verified manifest names this id with another length, or the blob
    /// is here and has another length.
    OtherLength,
    /// The bytes that came do not hash to the id, or fewer or more came than
    /// declared.
    NotTheBlob,
}

/// The verdict on a blob that came ([`BlobReceiver::finish`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub enum Received {
    /// The row names one blob: what [`Engine::put_file_bytes`] answered.
    File(PutOutcome),
    /// The file is chunked: what [`Engine::put_file_chunk`] answered at each
    /// position that names the id, in order. Never empty.
    Chunk(Vec<(u64, ChunkOutcome)>),
    /// Neither was asked.
    NotKept(NotKept),
}

impl Received {
    /// Is the blob held now, at every place that names it?
    #[must_use]
    pub fn held(&self) -> bool {
        match self {
            Self::File(o) => matches!(o, PutOutcome::Stored(_) | PutOutcome::AlreadyHeld(_)),
            Self::Chunk(at) => at
                .iter()
                .all(|(_, o)| matches!(o, ChunkOutcome::Stored(_) | ChunkOutcome::AlreadyHeld(_))),
            Self::NotKept(_) => false,
        }
    }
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

/// A part of a blob ([`Engine::blob_range`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobPart {
    /// The bytes, as stored and forwarded (sealed in a private room).
    pub bytes: Vec<u8>,
    /// The stored length of the whole blob.
    pub blob_len: u64,
}

/// The bytes of one receiver, in order, hashed as they pass.
struct Gathered {
    declared: u64,
    hash: Sha256,
    bytes: Vec<u8>,
    too_many: bool,
}

impl Gathered {
    fn new(declared: u64) -> Self {
        Self {
            declared,
            hash: Sha256::new(),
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
        self.hash.update(next);
        Ok(Wrote::Taken {
            missing: self.missing(),
        })
    }

    /// The bytes, when exactly the declared length came and it is the blob
    /// `id`.
    fn blob(self, id: &[u8; 32]) -> Option<Vec<u8>> {
        let whole = !self.too_many && self.missing() == 0;
        (whole && self.hash.finalize().as_slice() == id).then_some(self.bytes)
    }
}

impl std::fmt::Debug for Gathered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} of {} bytes", self.bytes.len(), self.declared)
    }
}

/// Where a blob goes.
enum Place {
    /// It is the row's one blob.
    File,
    /// It is the chunk of this stream at each of these positions.
    Chunk(String, Vec<u64>),
}

/// A blob of a file that is arriving ([`Engine::begin_blob`]). Dropping it is
/// [`Self::abort`].
#[must_use]
pub struct BlobReceiver {
    engine: Box<Engine>,
    row: RowId,
    id: [u8; 32],
    place: Place,
    got: Box<Gathered>,
}

impl std::fmt::Debug for BlobReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobReceiver")
            .field("row", &self.row)
            .field("id", &hex::encode(self.id))
            .field("got", &self.got)
            .finish_non_exhaustive()
    }
}

impl BlobReceiver {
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

    /// **The verdict.** First, before anything is read: that the declared
    /// length came and that the bytes hash to the id
    /// ([`NotKept::NotTheBlob`]). Then the bytes go to the door that takes
    /// them whole, which makes all of its own checks, for the row or the
    /// manifest may have changed since [`Engine::begin_blob`]:
    /// [`Engine::put_file_bytes`], or [`Engine::put_file_chunk`] at every
    /// position the chunk list names the id at. The list is not read again
    /// for that (the module's head says why it need not be).
    ///
    /// # Errors
    /// [`ChunkError`]: a read or store failure. A takedown, and the withdrawn
    /// row of a small file, which those doors give as errors, are reasons here
    /// ([`NotKept::TakenDown`], [`NotKept::Withdrawn`]). One refusal stays an
    /// error: that of the store's own write (`BlobError::Purged`), where a
    /// mark that does not bind this row, a takedown of another room, landed on
    /// the bytes in that moment. The file may have them, so it is no answer for
    /// good, and the next attempt passes over it. Where the id
    /// has several positions, those before the one that failed are kept;
    /// asked again they are `AlreadyHeld`.
    pub async fn finish(self) -> Result<Received, ChunkError> {
        let Self {
            engine,
            row,
            id,
            place,
            got,
        } = self;
        let Some(bytes) = got.blob(&id) else {
            return Ok(Received::NotKept(NotKept::NotTheBlob));
        };
        let positions = match place {
            Place::File => {
                return Ok(match engine.put_file_bytes(&row, &bytes).await {
                    Ok(PutOutcome::NoFileRow) => Received::NotKept(NotKept::NoFileRow),
                    Ok(o) => Received::File(o),
                    Err(e) => Received::NotKept(engine.final_no(&row, &id, e.into()).await?),
                })
            }
            Place::Chunk(_, at) => at,
        };
        let mut out = Vec::with_capacity(positions.len());
        for seq in positions {
            let o = match engine.put_file_chunk(&row, seq, &bytes).await {
                Ok(o) => o,
                Err(e) => return Ok(Received::NotKept(engine.final_no(&row, &id, e).await?)),
            };
            // What changed for the whole file since `begin_blob`, heard at the
            // first position.
            if out.is_empty() {
                let gone = match &o {
                    ChunkOutcome::NoFileRow | ChunkOutcome::NotChunked => Some(NotKept::NoFileRow),
                    ChunkOutcome::Withdrawn => Some(NotKept::Withdrawn),
                    ChunkOutcome::NoManifest => Some(NotKept::NoManifest),
                    _ => None,
                };
                if let Some(no) = gone {
                    return Ok(Received::NotKept(no));
                }
            }
            out.push((seq, o));
        }
        Ok(Received::Chunk(out))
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

impl Engine {
    /// **Begin the blob `id` of the file `row`, of `declared` bytes** as
    /// stored and forwarded: the bytes of a file kept as one blob, or a chunk.
    /// `id` is the SHA-256 of the bytes. Whether this node may take it from
    /// the peer is asked first, as today; this door does not ask.
    ///
    /// Refused here, before a byte is sent, is what is sure for any bytes of
    /// that id and length: [`NotKept`], all but `NotTheBlob`. No manifest yet
    /// is refused too, and not gathered: without the manifest nothing says
    /// that the id is the file's, and a manifest that comes too late would
    /// have the bytes pulled twice.
    ///
    /// Then a blob that is here already is answered ([`Begun::Here`]). A file
    /// kept as one blob is asked of [`Engine::put_file_bytes`] itself, with
    /// the bytes this node holds: that door also records the row the bytes
    /// came under, and has its own refusals (a takedown, `row_withdrawn`),
    /// which are reasons here. A chunk is here when it is held at
    /// every position; held elsewhere only (another file's, or the same file's
    /// under another stream), it is received as any other. Where the file is
    /// taken down here, a chunk that is here, and a manifest that is not, are
    /// [`NotKept::TakenDown`]: `put_file_chunk` refuses them.
    ///
    /// NOT said here: for a blob that is not here, a takedown, and for a file
    /// kept as one blob that its row is withdrawn (the signer's own node keeps
    /// such bytes) or states another `size` (`put_file_bytes` goes by the
    /// digest alone). [`BlobReceiver::finish`] says what is refused.
    ///
    /// # Errors
    /// [`ChunkError`] for a read failure, and
    /// `ChunkError::Store(BlobError::InlineSizeExceeded)` for a length over
    /// the store's cap.
    pub async fn begin_blob(
        &self,
        row: &RowId,
        id: &[u8; 32],
        declared: u64,
    ) -> Result<Begun, ChunkError> {
        // Reads alone, so it may run over the kept rows: the file row is asked
        // for four times here, and a row that has not changed is not read and
        // proven again. What `finish` asks is not, since it writes.
        let place = on_backend!(self, b => {
            rows::held(b, Box::pin(self.place_of(row, id, declared))).await?
        });
        let place = match place {
            Err(no) => return Ok(Begun::Refused(no)),
            Ok(place) => place,
        };
        let here = match &place {
            Place::File => match self.blob(id).await? {
                None => None,
                Some(b) if b.len() as u64 != declared => {
                    return Ok(Begun::Refused(NotKept::OtherLength))
                }
                Some(b) => match self.put_file_bytes(row, &b).await {
                    Ok(o) => Some(Received::File(o)),
                    Err(e) => return Ok(Begun::Refused(self.final_no(row, id, e.into()).await?)),
                },
            },
            Place::Chunk(sid, at) => {
                let here = self.chunk_here(sid, at, id).await?;
                // The bytes of a file that was taken down can still be held,
                // for as long as that may be reversed, or for another file.
                if here.is_some() && self.is_down(row).await? {
                    return Ok(Begun::Refused(NotKept::TakenDown));
                }
                here
            }
        };
        if let Some(verdict) = here {
            return Ok(Begun::Here(verdict));
        }
        let cap = self.inline_bytes_cap();
        if declared > cap as u64 {
            return Err(ChunkError::Store(BlobError::InlineSizeExceeded {
                size: usize::try_from(declared).unwrap_or(usize::MAX),
                cap,
            }));
        }
        Ok(Begun::Receiver(BlobReceiver {
            engine: Box::new(self.clone()),
            row: *row,
            id: *id,
            place,
            got: Box::new(Gathered::new(declared)),
        }))
    }

    /// Is the chunked file `row` taken down here (CC 4.5.3), as
    /// [`Engine::put_file_chunk`] asks it? Asked only where the answer would
    /// else be given without that door.
    async fn is_down(&self, row: &RowId) -> Result<bool, ChunkError> {
        Ok(on_backend!(self, b => takedown::is_down(b, row).await)
            .map_err(BlobPlaneError::Directory)?
            .is_some())
    }

    /// The reason in an error of a door that takes a blob whole, where that
    /// error is a refusal for good; else the error, which says only that the
    /// store could not answer now.
    async fn final_no(
        &self,
        row: &RowId,
        id: &[u8; 32],
        e: ChunkError,
    ) -> Result<NotKept, ChunkError> {
        let at_write = match &e {
            ChunkError::Store(e) => matches!(e, BlobError::Purged { .. }),
            ChunkError::Plane(p) => match &**p {
                BlobPlaneError::Store(e) => matches!(e, BlobError::Purged { .. }),
                BlobPlaneError::Directory(Error::PurgeRefused { token, .. }) => match *token {
                    takedown::token::TOMBSTONED => return Ok(NotKept::TakenDown),
                    "row_withdrawn" => return Ok(NotKept::Withdrawn),
                    _ => false,
                },
                _ => false,
            },
            _ => false,
        };
        // The store's write refuses every mark on these bytes that landed since
        // the door read them, and does not know the row. A mark of another
        // room's takedown does not bind this row: the file may have the bytes,
        // so to say for good that it may not would be wrong. That stays an
        // error, and the next attempt passes over the mark.
        if at_write
            && on_backend!(self, b => takedown::withheld_from(b, row, id).await)
                .map_err(BlobPlaneError::Directory)?
                .is_some()
        {
            return Ok(NotKept::TakenDown);
        }
        Err(e)
    }

    /// What [`Engine::put_file_chunk`] answers for the chunk `id` when it is
    /// held at each position of `at`: `ask::chunks::put_chunk`'s own two
    /// reads. `None` when it is missing at one.
    async fn chunk_here(
        &self,
        sid: &str,
        at: &[u64],
        id: &[u8; 32],
    ) -> Result<Option<Received>, ChunkError> {
        on_backend!(self, b => {
            for seq in at {
                let held = b.stream_chunk_at(sid, *seq).await?;
                if !held.is_some_and(|c| c.chunk_sha == *id) {
                    return Ok(None);
                }
            }
            if !b.has_blob(id).await? {
                return Ok(None);
            }
            Ok(Some(Received::Chunk(
                at.iter().map(|seq| (*seq, ChunkOutcome::AlreadyHeld(*id))).collect(),
            )))
        })
    }

    /// Where the blob `id` of `declared` bytes goes in the file `row`, or why
    /// nowhere.
    async fn place_of(
        &self,
        row: &RowId,
        id: &[u8; 32],
        declared: u64,
    ) -> Result<Result<Place, NotKept>, ChunkError> {
        let Some(f) = on_backend!(self, b => blobs::file_row_of(b, row).await?) else {
            return Ok(Err(NotKept::NoFileRow));
        };
        let sid = match f.address {
            FileAddress::Digest(d) if d == *id => return Ok(Ok(Place::File)),
            FileAddress::Digest(_) => return Ok(Err(NotKept::NotNamed)),
            FileAddress::Stream(sid) => sid,
        };
        if sid.strip_prefix("file-") == Some(hex::encode(id).as_str()) {
            return Ok(Err(NotKept::StreamAddress));
        }
        // Asked before the manifest, as `put_file_chunk` asks: a withdrawal
        // cuts the manifest, and then the wait for it would have no end.
        if on_backend!(self, b => blobs::withdrawn(b, row).await?) {
            return Ok(Err(NotKept::Withdrawn));
        }
        let Some(mut at) = self.file_chunks(row, 0, usize::MAX).await? else {
            // A takedown that was carried out took the manifest too: then the
            // wait for it would have no end.
            return Ok(Err(if self.is_down(row).await? {
                NotKept::TakenDown
            } else {
                NotKept::NoManifest
            }));
        };
        at.retain(|c| c.sha256 == *id);
        Ok(if at.is_empty() {
            Err(NotKept::NotNamed)
        } else if at.iter().all(|c| u64::from(c.stored_len) != declared) {
            Err(NotKept::OtherLength)
        } else {
            Ok(Place::Chunk(sid, at.iter().map(|c| c.seq).collect()))
        })
    }

    /// **At most `len` bytes of the blob `id`, from byte `from` on**: that
    /// part of what [`Engine::blob`] gives, and `None` exactly where it gives
    /// `None` (not held, or a file's clear manifest, which is not inline
    /// bytes). Whether a peer may have it is asked first, as for the whole
    /// blob; this door does not ask.
    ///
    /// - A part that runs over the end stops at the end.
    /// - A part that begins at the end or beyond is no bytes.
    /// - `len` 0 is no bytes.
    ///
    /// None of the three is an error, and each still says the blob's length
    /// ([`BlobPart::blob_len`]). The bytes are not hashed, as `blob` does not
    /// hash them. Two parts are two reads: a blob that is cut between them is
    /// `None` at the second.
    ///
    /// # Errors
    /// [`BlobPlaneError`] for a read failure.
    pub async fn blob_range(
        &self,
        id: &[u8; 32],
        from: u64,
        len: u64,
    ) -> Result<Option<BlobPart>, BlobPlaneError> {
        on_backend!(self, b => {
            // `get_blob_range` gives a clear manifest's FILE where `get` gives
            // nothing. So the kind is asked first, as `get_blob` tells it.
            let Some(head) = b.blob_head(id).await? else {
                return Ok(None);
            };
            let inline = head.storage_kind == "inline"
                || (head.storage_kind == "chunk_dag"
                    && head.crypto_tier != CryptoTier::Plaintext);
            if !inline {
                return Ok(None);
            }
            let blob_len = head.size_bytes;
            if len == 0 || from >= blob_len {
                return Ok(Some(BlobPart { bytes: Vec::new(), blob_len }));
            }
            let last = from.saturating_add(len - 1);
            Ok(match b.get_blob_range(id, from, last).await? {
                Some(BlobRange::Inline(bytes)) => Some(BlobPart { bytes, blob_len }),
                _ => None,
            })
        })
    }

    /// The most bytes the store keeps as one blob
    /// ([`inline_bytes_cap`](crate::federation::BlobStorage::inline_bytes_cap)).
    #[must_use]
    pub fn inline_bytes_cap(&self) -> usize {
        on_backend!(self, b => b.inline_bytes_cap())
    }

    /// **The blob `id`, whole**, when this node holds it inline
    /// ([`blobs::get`]). [`Engine::file_bytes`] also finds a small file's
    /// bytes in its row; this does not.
    ///
    /// # Errors
    /// [`BlobPlaneError::Store`].
    pub async fn blob(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, BlobPlaneError> {
        on_backend!(self, b => blobs::get(b, id).await)
    }

    /// **Which of `ids` this node holds**, in order ([`blobs::has`]).
    ///
    /// # Errors
    /// [`BlobPlaneError::Store`].
    pub async fn has_blobs(&self, ids: &[[u8; 32]]) -> Result<Vec<bool>, BlobPlaneError> {
        on_backend!(self, b => blobs::has(b, ids).await)
    }

    /// **Cut what the withdrawn file `row` left behind on `node`**
    /// ([`blobs::cut_if_withdrawn`], its answer unchanged; a chunked file is
    /// [`Engine::cut_withdrawn_file_chunks`]'s). It knows the device's keys
    /// only where the caller runs in their scope
    /// ([`crate::ask::own_copy::with_device_keys`]), as the function itself
    /// does: outside it the author's withdrawal waits and nothing is cut.
    ///
    /// # Errors
    /// [`BlobPlaneError`].
    pub async fn cut_withdrawn_file_blob(
        &self,
        row: &RowId,
        node: &str,
    ) -> Result<bool, BlobPlaneError> {
        let cut = async { on_backend!(self, b => blobs::cut_if_withdrawn(b, row, node).await) };
        Box::pin(self.cutting(&[*row], cut)).await
    }
}
