# The doors for Edge: a blob in steps, and a part of a blob

For the session that builds CIRISEdge. The task is CIRISPersist#1389, step 2. The code is
`src/engine/piece_doors.rs`, its tests are `tests/piece_doors.rs`. `put_file_bytes`, `put_file_chunk`,
`put_file_manifest` and `file_chunk` stay as they are.

The doors run on today's SQLite store. **Edge changes once**: step 3 changes the inside, not the shape. With
them no caller outside Persist has to look at the backend.

## The signatures

All on `Engine`. The types are in `ciris_persist::engine::piece_doors`.

```rust
// Receive.
async fn begin_blob(&self, row: &RowId, id: &[u8; 32], declared: u64) -> Result<Begun, ChunkError>;

impl BlobReceiver {                      // Send, 'static, holds no borrow
    async fn write(&mut self, next: &[u8]) -> Result<Wrote, ChunkError>;
    async fn finish(self) -> Result<Received, ChunkError>;
    async fn abort(self) -> Result<(), ChunkError>;
    fn missing(&self) -> u64;            // bytes still to come
}

enum Begun    { Receiver(BlobReceiver), Here(Received), Refused(NotKept) }
enum Wrote    { Taken { missing: u64 }, TooMany }
enum Received { File(PutOutcome), Chunk(Vec<(u64, ChunkOutcome)>), NotKept(NotKept) }
enum NotKept  { NoFileRow, StreamAddress, Withdrawn, TakenDown, NoManifest, NotNamed, OtherLength, NotTheBlob }
impl Received { fn held(&self) -> bool; }

// Serve.
async fn blob_range(&self, id: &[u8; 32], from: u64, len: u64)
    -> Result<Option<BlobPart>, BlobPlaneError>;
struct BlobPart { bytes: Vec<u8>, blob_len: u64 }

// In place of what Edge asks of the backend itself.
fn       inline_bytes_cap(&self) -> usize;                                              // the backend's
async fn blob(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, BlobPlaneError>;         // ask::blobs::get
async fn has_blobs(&self, ids: &[[u8; 32]]) -> Result<Vec<bool>, BlobPlaneError>;       // ask::blobs::has
async fn cut_withdrawn_file_blob(&self, row: &RowId, node: &str)                        // ask::blobs::
    -> Result<bool, BlobPlaneError>;                                                    //   cut_if_withdrawn
```

`ChunkOutcome`, `ChunkError`, `PutOutcome` and `BlobPlaneError` are today's types with today's meaning.
`id` is the SHA-256 of the blob's bytes. `declared` is their length as they are sent, sealed in a private room.

## Receiving a blob

One door takes the bytes of a file kept as one blob, and a chunk. Persist finds which it is, and where it goes.
Whether this node may take the blob is asked first, as today; this door does not ask it.

**The manifest does not go through this door.** It stays on `put_file_manifest`.

### `begin_blob`

It refuses what is sure for **any** bytes of that id and length, and it says when the blob is here already.

| answer | what Edge does |
|---|---|
| `Receiver(r)` | Send the bytes to `r`. |
| `Here(v)` | The blob is held at every place that names it. Send nothing. `v` is the verdict, as from `finish`: `held()` is true, and the receipt is as today. |
| `Refused(NoFileRow)` | The file row is not held here. Get the row first. |
| `Refused(StreamAddress)` | The id is the address of the row's stream. Take the bundle to `put_file_manifest`. |
| `Refused(Withdrawn)` | The file is withdrawn. Final: do not ask for it again. |
| `Refused(TakenDown)` | The file, or this blob of it, is taken down here. Final: do not ask for its bytes until `owed_files` lists the row again. |
| `Refused(NoManifest)` | Deferred: a wait, not a refusal. Ask the plan again after a time that Edge sets. |
| `Refused(NotNamed)` | The file does not name this id. Drop it from this row's pull. |
| `Refused(OtherLength)` | This id has another length, by the manifest or by the blob that is here. Whoever declared this one is wrong. |
| `Err(Store(InlineSizeExceeded))` | Longer than this store keeps (`inline_bytes_cap`). Do not try again. |
| any other `Err` | The store could not answer now. It says nothing about the sender. Ask again later. |

- **Without a manifest nothing is gathered.** Until it is held, nothing says that the id is the file's, so
  anybody could fill this node's memory. And gathering would save a pull only if the manifest came while the
  bytes were on their way; if it came later the bytes would be thrown away and pulled twice. So pull the
  manifest first.
- **The deferral carries no time.** `put_file_chunk` says only `NoManifest`, so Edge sets `retry_after_ms`.
- **There is no answer about storage pressure.** None of the doors that take bytes whole looks at it today; the
  one limit they have is the cap on one blob. A host reads the pressure itself.
- For `Here` with a file kept as one blob, `put_file_bytes` is asked with the bytes that are held. So this row
  is recorded as one the bytes came under, as if they had been sent.
- A chunk that is held for another file, or at one of its two positions, is not `Here`. It is received. That is so
  too when the same public file is posted twice: the two files share one manifest, and each has its own stream and
  its own places.
- **A file that is taken down** (CC 4.5.3) is `TakenDown`, and never `Here` or `NoManifest`: not while its bytes are
  still held, and not after the takedown took its manifest. For a blob that is not here, `finish` says it. It is a
  reason and no error, so that a pull ends. `owed_files` leaves such a file out from the moment the notice is held
  and in force, carried out here or not; it asks anew each time, so a file whose takedown is reversed is listed again.
- For a file kept as one blob it does not compare `declared` with the row's `size`, because `put_file_bytes`
  goes by the digest alone. Edge may leave a blob alone whose declared length is not the row's `size`.
- For such a file it does not say that the row is withdrawn when the bytes are not here: the author's own node
  keeps them. `finish` says it.

### `write`

The next bytes, in order, in steps of any size. An empty step is allowed. What comes after a hole waits in Edge.

| answer | what Edge does |
|---|---|
| `Taken { missing }` | Go on. At 0, call `finish`. |
| `TooMany` | The sender sent more than it declared. Drop the receiver. Nothing mends it: every later `write` says `TooMany`, and `finish` says `NotTheBlob`. |
| `Err` | The bytes could not be put aside. Abort, and begin again later. It says nothing about the sender. |

A wrong byte is not seen here. The bytes are hashed as they pass, so Edge does not have to hash them.

A receiver has no clock and belongs to no stream. When a stream is cut, keep the receiver and go on writing
from the byte it is at (`declared - missing()`).

### `finish`

In this order: the length and the SHA-256 against the id; then `put_file_bytes`, or `put_file_chunk` at every
position the manifest names the id at, with all their checks. Those are asked anew: the row, a withdrawal, the
manifest, a takedown, and whether the blob is here already.

**The chunk list is not read a second time to find the positions.** They are kept from `begin_blob`. They cannot
change: a stream has one manifest for good, and another is a `Conflict`, also after the first was deleted. So a
chunk in steps costs what it cost before: one read of the list, one `put_file_chunk`.

**`begin_blob` reads over the rows that Persist keeps in memory** (`ask::rows::held`), so the file row is not read
and proven four times.

- Persist keeps the two newest states of a store for the whole process, and for a while a third, if the newest are
  not read through yet. Each change makes a new state, and several open stores share these places.
- Pushed out means slower, never wrong: the rows are read again. A state is asked for by the store's own token,
  which moves in the same write as any change of a statement.
- Nothing kept from before a takedown is trusted after it. `finish` asks again without the kept rows, and a mark on
  the chunk is looked for in the store's own write.

| answer | meaning |
|---|---|
| `File(o)` | The file is one blob. `o` is what `put_file_bytes` answered: `Stored` or `AlreadyHeld`; anything else is not held. |
| `Chunk(list)` | The file is chunked. For each position, in order, what `put_file_chunk` answered. Never empty, and nearly always one entry. |
| `NotKept(NotTheBlob)` | Wrong bytes, or fewer or more than declared. Strike the sender. |
| `NotKept(` the others `)` | As at `begin_blob`: something changed while the bytes came. `NoManifest` is a deferral here too. |
| `Err` | The store could not answer now. A takedown and a withdrawn row, which the two doors give as errors, are `NotKept(TakenDown)` and `NotKept(Withdrawn)` here. One refusal stays an error: a takedown of **another room** that landed on the same bytes in the moment they were written. It does not bind this file, and the next attempt passes over it. |

**`held()` is true when the blob is held at every place that names it.** Then give the receipt, as today. If the
caller takes the first entry of a list for the whole, it does what it did before.

After an `Err` with several positions, the ones before it are kept. Begin again: they are then `AlreadyHeld`.
The receiver is used up, whatever the answer.

### `abort`, and dropping

Both give up, and nothing is held. Today both only free memory. Use `abort` where you can: later it waits for
the clearing up and can say that it failed. A drop is for a task that is cancelled. After a power cut nothing
of a blob on its way is held, and it starts again at byte 0.

### Two receivers for one blob

**Allowed.** Each is checked by itself. The first good one is `Stored`, the next is `AlreadyHeld`. If the
second were refused, one sender could keep a blob from everybody by beginning it and then sending nothing.
Persist does not limit how many are open or for how long. **Edge sets both**: a receiver may hold up to its
declared length in memory. The memory grows with the bytes that came.

A receiver keeps the store open. Drop all of them before the engine is to be closed.

### What is different from Edge's own way today

- A withdrawn chunked file is `Withdrawn`. The old way finds no manifest there, because the withdrawal cut it,
  and defers without end.
- A length over the cap is refused at `begin_blob`, before the bytes come. A blob held since before the cap was
  lowered is `Here`, as the old way says `AlreadyHeld`.
- An id that a one-blob file does not name is `NotNamed` at `begin_blob`; the old way hears `NotTheAddress`
  after the bytes came.

## Serving a part

`blob_range(id, from, len)` gives at most `len` bytes from byte `from` on. They are that part of what `blob(id)`
gives, and it is `None` where `blob(id)` is `None`. Whether the peer may have it is asked first, as today; this
door does not ask.

| asked | answer |
|---|---|
| runs over the end | the bytes up to the end |
| begins at the end or beyond | no bytes, not an error |
| `len` 0 | no bytes, not an error |
| the blob is not held | `None`, also for the two rows above |
| the id of a file's clear manifest | `None`, as `blob` |

`blob_len` is the length of the whole blob, in every answer. So the first read says what to declare to the peer.

- `None` in the middle of a blob: it was cut since the last read. Stop sending.
- **It does not know of a takedown.** While the bytes are held it gives them, as `blob` does, also for a file that is
  taken down and whose bytes `file_chunk` and `file_bytes` no longer give. For a chunk of a large file the question
  that knows it is `may_offer_file_blob`, with the stream: `wait_row` while the bytes are held, `no_file_row` when they
  were destroyed. `audience::may_receive` of the row says `Yes` all the while, and `ask::blobs::may_offer_blob`, which
  is not told the stream, says `no_file_row` for a chunk always (`answers_for_a_large_file` in `tests/piece_doors.rs`).
- The bytes are not hashed on the way out, as `blob` does not hash them.
- **Ask `may_offer_file_blob` also where `file_plan` is `None`.** After a takedown that destroyed a file its plan is gone,
  the audience of its row still says `Yes`, and a chunk that a file of another room has too is still held
  (`answers_for_a_shared_chunk`). Ask for the row the peer named, and not for the first row that has the chunk.
- On SQLite each call writes a counter. Edge may read larger parts and cut them into records itself.

## The four small doors

Each gives the answer of the function it stands for. `blob` does not look into a file row for a small file's
bytes; `file_bytes` does.

A chunked file is cut by `cut_withdrawn_file_chunks`, not by `cut_withdrawn_file_blob`.

## The cut and the keys of this device

`cut_withdrawn_file_blob` gives the answer of today's call of `ask::blobs::cut_if_withdrawn`: it knows the keys of
this device only where the caller runs in their scope (`ask::own_copy::with_device_keys`), and outside it the
author's withdrawal waits and nothing is cut. `cut_withdrawn_file_chunks` sets that scope itself.

## What changes inside in step 3

- The receiver writes into a file of the new store. The memory it holds is then small, and `write` can fail
  because the disk is full. Today it can fail only for want of memory.
- `NotTheBlob` leaves nothing in any file.
- `abort` removes the file, so it waits for the disk and can fail. What a drop or a power cut leaves behind is
  no piece: it is never served, and the store removes it when the piece is begun again or at the next open.
- Two receivers stay allowed. The new store lets one writer at a time write one piece, so a second receiver
  gathers in memory, as today.
- A range is read from the piece and checked block by block. It writes no counter.

Nothing in the signatures or in the tables above changes with it.
