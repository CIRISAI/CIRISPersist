//! v62.0.3 (CIRISPersist#1283) — **a large file's bytes**: the Engine's verbs
//! over [`crate::ask::chunks`] (a `file:v1` row that names a `stream_id`).
//! Each runs on the Engine's one backend; the pure halves
//! ([`crate::ask::chunks::plan_file`], [`crate::ask::chunks::open_chunk`]) need
//! no Engine.
//!
//! These are NEW verbs. The inline file's verbs Edge already calls
//! (`put_file_bytes`, `park_file_bytes`, `ask::blobs::*`) keep their answers;
//! a chunked file stays `ChunkedNotServed` / `Undecided` there.

use super::{BackendDispatch, Engine};
use crate::ask::chunks::{
    self, ChunkAt, ChunkError, ChunkOutcome, FileBlobAt, FileManifest, FilePlan, Holders, Holdings,
    ManifestOutcome, OwedFile, StreamKey,
};
use crate::federation::edition2::names::RowId;
use crate::present::k5::blob::Verdict;
use crate::present::k5::copy::LinkFacts;
use crate::present::{Id, Key};

/// Run `$e` with `$b` bound to the Engine's backend (`&SqliteBackend` or
/// `&PostgresBackend`).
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

impl Engine {
    /// **Keep the manifest of the chunked file `row`, with the head that
    /// seals its stream** ([`chunks::plan_file`] makes the manifest; the
    /// producer signs the head with [`Engine::sign_stream_sth`] over
    /// [`chunks::PlannedFile::leaves`]; a receiving node takes both from a
    /// peer, [`Engine::file_manifest`] and [`Engine::file_head`]). Checked
    /// against the row: canonical, `total_size` the row's `size` (stored
    /// bytes), the row's stream (a sealed manifest names it), sealed exactly
    /// when the row is a private room's, one per stream; the head signed by
    /// the file row's signer, and the manifest bound to it
    /// ([`chunks::binds_to_head`], [`chunks::MANIFEST_NOT_BOUND`]).
    ///
    /// # Errors
    /// [`ChunkError`] for a read or store failure.
    pub async fn put_file_manifest(
        &self,
        row: &RowId,
        manifest: &[u8],
        head: &ciris_verify_core::transparency::SignedTreeHead,
    ) -> Result<ManifestOutcome, ChunkError> {
        on_backend!(self, b => chunks::put_manifest(b, row, manifest, head).await)
    }

    /// **The head that seals the chunked file `row`'s stream**, when a
    /// manifest bound to it is held: what a node forwards with the manifest.
    ///
    /// # Errors
    /// [`ChunkError`] for a read failure.
    pub async fn file_head(
        &self,
        row: &RowId,
    ) -> Result<Option<ciris_verify_core::transparency::SignedTreeHead>, ChunkError> {
        let read = async { on_backend!(self, b => chunks::head(b, row).await) };
        Self::own_reading(read).await
    }

    /// **Keep chunk `seq` of the chunked file `row`**, only when it is the
    /// chunk the verified manifest names at `seq` (a wait,
    /// [`ChunkOutcome::NoManifest`], before the manifest is held).
    ///
    /// # Errors
    /// [`ChunkError`] for a read or store failure.
    pub async fn put_file_chunk(
        &self,
        row: &RowId,
        seq: u64,
        bytes: &[u8],
    ) -> Result<ChunkOutcome, ChunkError> {
        on_backend!(self, b => chunks::put_chunk(b, row, seq, bytes).await)
    }

    /// **The held manifest of the chunked file `row`**, when it binds to the
    /// held head of its stream (an unverified manifest is never returned).
    ///
    /// # Errors
    /// [`ChunkError`] for a read failure.
    pub async fn file_manifest(&self, row: &RowId) -> Result<Option<FileManifest>, ChunkError> {
        let read = async { on_backend!(self, b => chunks::manifest(b, row).await) };
        Self::own_reading(read).await
    }

    /// **Chunk `seq` of the chunked file `row`**, as stored and forwarded
    /// (sealed in a private room), if held.
    ///
    /// # Errors
    /// [`ChunkError`] for a read failure.
    pub async fn file_chunk(&self, row: &RowId, seq: u64) -> Result<Option<Vec<u8>>, ChunkError> {
        let read = async { on_backend!(self, b => chunks::chunk(b, row, seq).await) };
        Self::own_reading(read).await
    }

    /// **What this node holds of the chunked file `row`**: the manifest and
    /// each chunk (`has`; [`Holdings::missing`] is what is still owed).
    ///
    /// # Errors
    /// [`ChunkError`] for a read failure.
    pub async fn file_holdings(&self, row: &RowId) -> Result<Option<Holdings>, ChunkError> {
        on_backend!(self, b => chunks::holdings(b, row).await)
    }

    /// v62.2.0 (CIRISPersist#1283) — **what the chunked file `row` is**: its
    /// manifest's address and length, its chunk count, and the stored and
    /// the plaintext size of the whole file ([`chunks::file_plan`]). `None`
    /// without a held manifest bound to its head.
    ///
    /// # Errors
    /// [`ChunkError`].
    pub async fn file_plan(&self, row: &RowId) -> Result<Option<FilePlan>, ChunkError> {
        on_backend!(self, b => chunks::file_plan(b, row).await)
    }

    /// v62.2.0 (CIRISPersist#1283) — **the chunk list of the chunked file
    /// `row`** from `from_seq`, at most `limit`, each chunk with its stored
    /// and its plaintext length ([`chunks::file_chunks`]).
    ///
    /// # Errors
    /// [`ChunkError`].
    pub async fn file_chunks(
        &self,
        row: &RowId,
        from_seq: u64,
        limit: usize,
    ) -> Result<Option<Vec<ChunkAt>>, ChunkError> {
        on_backend!(self, b => chunks::file_chunks(b, row, from_seq, limit).await)
    }

    /// v62.2.0 (CIRISPersist#1283) — **the nodes that have received the
    /// whole file `row`**, as node keys, this node included: a `here` in
    /// force for every stored object of it ([`chunks::received_by`]).
    ///
    /// # Errors
    /// [`ChunkError`].
    pub async fn file_received_by(&self, row: &RowId) -> Result<Holders, ChunkError> {
        on_backend!(self, b => chunks::received_by(b, row).await)
    }

    /// v62.2.0 (CIRISPersist#1283) — **the files this node holds the row of
    /// and not the whole bytes**, after `after` in row-id order, at most
    /// `limit`, none larger than `max_size`, none this node (`me`) dropped
    /// on purpose ([`chunks::owed_files`]). A work list: each pull is still
    /// asked of the receive gate.
    ///
    /// # Errors
    /// [`ChunkError`].
    pub async fn owed_files(
        &self,
        me: &Key,
        after: Option<RowId>,
        limit: usize,
        max_size: Option<u64>,
    ) -> Result<Vec<OwedFile>, ChunkError> {
        on_backend!(self, b => chunks::owed_files(b, me, after, limit, max_size).await)
    }

    /// v62.2.0 (CIRISPersist#1283) — **the nodes that hold the file `row`**
    /// (inline or chunked), by the receipts in force this node holds, `me`
    /// left out ([`chunks::holders_of`], [`Holders`]).
    ///
    /// # Errors
    /// [`ChunkError`] for a read failure or a wait of the blob plane.
    pub async fn file_holders(&self, me: &Key, row: &RowId) -> Result<Holders, ChunkError> {
        on_backend!(self, b => chunks::holders_of(b, me, row).await)
    }

    /// v62.2.0 (CIRISPersist#1283) — **from a blob digest to the held chunked
    /// file rows that name it**: the manifest, or the chunk at a position
    /// ([`chunks::file_blobs_of`]). Read from the store, so the answer is the
    /// same after a restart; the chunk itself need not be held.
    ///
    /// # Errors
    /// [`ChunkError`] for a read failure.
    pub async fn file_blobs_of(&self, sha256: &[u8; 32]) -> Result<Vec<FileBlobAt>, ChunkError> {
        on_backend!(self, b => chunks::file_blobs_of(b, sha256).await)
    }

    /// v62.2.0 (Edge's wiring) — **the held file rows that name the stream
    /// `stream_id`**, ascending by row id ([`chunks::file_rows_of_stream`]),
    /// read by address (V306): Edge kept a memo from stream to row. Several
    /// rows may name one stream; each is a held `file:{version}` row whose
    /// body names it. Says nothing of the manifest or the chunks.
    ///
    /// # Errors
    /// [`ChunkError`] for a read failure.
    pub async fn file_rows_of_stream(&self, stream_id: &str) -> Result<Vec<RowId>, ChunkError> {
        on_backend!(self, b => chunks::file_rows_of_stream(b, stream_id).await)
    }

    /// **The whole chunked file `row`**, every chunk checked against its
    /// digest and, in a private room, opened under the key of its stream
    /// epoch in `keys`. `None` while the manifest or a chunk is missing.
    ///
    /// # Errors
    /// [`ChunkError`] (a chunk that does not open in its place included).
    pub async fn read_file(
        &self,
        row: &RowId,
        keys: &[StreamKey],
    ) -> Result<Option<Vec<u8>>, ChunkError> {
        let read = async { on_backend!(self, b => chunks::read_file(b, row, keys).await) };
        Self::own_reading(read).await
    }

    /// **May this node (`me`) offer or serve blob `sha256` (the manifest or a
    /// chunk) of stream `stream_id` to `peer`?** The Kernel's
    /// `blob::may_offer`, unchanged (`Verdict::word()` is its token). `link`
    /// is Edge's, its `whole_size` the file row's `size`.
    ///
    /// # Errors
    /// [`ChunkError`] (a wait on a room's rows included).
    #[allow(clippy::too_many_arguments)]
    pub async fn may_offer_file_blob(
        &self,
        me: &Key,
        peer: &Key,
        stream_id: &str,
        sha256: &[u8; 32],
        link: &LinkFacts<Key>,
        bytes_held: bool,
    ) -> Result<Verdict<Id>, ChunkError> {
        on_backend!(self, b => chunks::may_offer(b, me, peer, stream_id, sha256, link, bytes_held).await)
    }

    /// **May this node (`me`) take blob `sha256` of stream `stream_id`
    /// offered by `from`?** The Kernel's `blob::may_receive`, unchanged.
    ///
    /// # Errors
    /// [`ChunkError`] (a wait on a room's rows included).
    pub async fn may_receive_file_blob(
        &self,
        me: &Key,
        from: &Key,
        stream_id: &str,
        sha256: &[u8; 32],
        link: &LinkFacts<Key>,
    ) -> Result<Verdict<Id>, ChunkError> {
        on_backend!(self, b => chunks::may_receive(b, me, from, stream_id, sha256, link).await)
    }

    /// **This node's own receipt for blob `sha256` of the chunked file
    /// `row`**: a `custody:ack:v1` draft for the holding key to sign (`here`
    /// once the bytes are kept, `none` when it keeps no copy).
    ///
    /// # Errors
    /// [`ChunkError`] (a `here` for bytes not held here included).
    pub async fn own_file_blob_receipt(
        &self,
        pen: &crate::ask::produce::Pen,
        row: &RowId,
        sha256: &[u8; 32],
        state: crate::federation::custody_ack::CustodyState,
        voice: crate::ask::produce::RoomVoice<'_>,
        asserted_at_ms: u64,
    ) -> Result<crate::federation::edition2::emit::Draft, ChunkError> {
        on_backend!(self, b => chunks::own_receipt(b, pen, row, sha256, state, voice, asserted_at_ms).await)
    }

    /// **Cut the chunked file `row`'s manifest and chunks** once a held
    /// withdrawal retracts the row (the Kernel's answer). The door calls it
    /// on every admitted `withdraws` / `recants`; a host may call it again.
    ///
    /// # Errors
    /// [`ChunkError`] for a read or store failure.
    pub async fn cut_withdrawn_file_chunks(&self, row: &RowId) -> Result<bool, ChunkError> {
        let node = self.local_derived_key_id().await.unwrap_or_default();
        let cut = self.with_own_copy_keys(async {
            on_backend!(self, b => chunks::cut_if_withdrawn(b, row, &node).await)
        });
        Box::pin(self.cutting(&[*row], cut)).await
    }
}
