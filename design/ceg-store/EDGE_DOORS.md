# The doors for Edge: bytes in steps, and a part of a chunk

For the session that builds CIRISEdge. The task is CIRISPersist#1389, step 2. The code is
`src/engine/piece_doors.rs`, its tests are `tests/piece_doors.rs`. The doors stand beside
`put_file_chunk`, `put_file_bytes` and `file_chunk`, which stay as they are.

They run on today's SQLite store. **Edge changes once**: step 3 changes the inside, not the shape.

## The signatures

All on `Engine`. The types are in `ciris_persist::engine::piece_doors`.

```rust
// Receive a chunk of a file.
async fn begin_file_chunk(&self, row: &RowId, seq: u64, declared: u64)
    -> Result<Begun<ChunkReceiver, ChunkOutcome>, ChunkError>;

impl ChunkReceiver {                     // Send, 'static, holds no borrow
    async fn write(&mut self, next: &[u8]) -> Result<Wrote, ChunkError>;
    async fn finish(self) -> Result<ChunkOutcome, ChunkError>;
    async fn abort(self) -> Result<(), ChunkError>;
    fn missing(&self) -> u64;            // bytes still to come
}

// Receive the bytes of a small file (one blob). The same four calls.
async fn begin_file_bytes(&self, row: &RowId, declared: u64)
    -> Result<Begun<FileReceiver, PutOutcome>, BlobPlaneError>;

// Serve a part of a chunk.
async fn file_chunk_range(&self, row: &RowId, seq: u64, from: u64, len: u64)
    -> Result<Option<ChunkPart>, ChunkError>;

enum Begun<R, O> { Receiver(R), Refused(O) }
enum Wrote       { Taken { missing: u64 }, TooMany }
struct ChunkPart { bytes: Vec<u8>, chunk_len: u64 }
```

`ChunkOutcome`, `ChunkError`, `PutOutcome` and `BlobPlaneError` are today's types with today's meaning.
`declared` is the stored length: the bytes as they are sent, sealed in a private room.

## Receiving a chunk

`may_receive_file_blob` is asked first, as today. These doors do not ask it.

### `begin_file_chunk`

It answers `Refused` with what `put_file_chunk` would answer for **any** bytes of that length:

| answer | what Edge does |
|---|---|
| `Receiver(r)` | Send the bytes to `r`. |
| `Refused(NoFileRow)` | The file row is not held here. Get the row first. |
| `Refused(NotChunked)` | The row names one blob. Use `begin_file_bytes`. |
| `Refused(Withdrawn)` | Stop. Do not ask for this file again. |
| `Refused(NoManifest)` | A wait, not a refusal. Keep the manifest and its head, then begin again. |
| `Refused(NotInManifest)` | The file has no chunk with this number. The sender is wrong. |
| `Refused(NotTheChunk)` | The declared length is not the manifest's. The sender is wrong. |
| `Err(Store(InlineSizeExceeded))` | Longer than this store keeps (1 MiB unless set otherwise). Do not try again. |
| any other `Err` | A read failed here. It says nothing about the sender. Try later. |

**It does not say that the chunk is held already**: that would not be true for wrong bytes. Ask
`file_holdings` (or `missing()` on its answer) before asking a peer for a chunk.

### `write`

The next bytes, in order, in steps of any size. An empty step is allowed.

| answer | what Edge does |
|---|---|
| `Taken { missing }` | Go on. At 0, call `finish`. |
| `TooMany` | The sender sent more than it declared. Drop the receiver. Nothing mends it: every later `write` says `TooMany`, and `finish` refuses. |
| `Err` | The bytes could not be put aside. Abort, and begin again later. It says nothing about the sender. |

A wrong byte is not seen here. Edge no longer needs to hash the chunk: `finish` does.

### `finish`

It gives the verdict of `put_file_chunk`. Everything is checked here, the checks of `begin` a second time:
the row may have been withdrawn while the bytes came. Only here are checked: the SHA-256 against the
verified manifest, a takedown of these bytes, and the store's own refusals.

| answer | what Edge does |
|---|---|
| `Stored(sha)` | Held. Give the receipt, as today. |
| `AlreadyHeld(sha)` | Held before, or another receiver was first. Also good. |
| `NotTheChunk` | The bytes are not the manifest's, or fewer or more came than declared. The sender is wrong. |
| the others | As at `begin`. |
| `Err` | Not held. A failure of the store here, or a refusal of it such as a takedown. As `put_file_chunk`. |

The receiver is used up, whatever the answer. To try again, begin again.

### `abort`, and dropping

Both give up, and nothing is held. Use `abort` where you can: it can wait for the clearing up and can say
that it failed. A drop is for a task that is cancelled.

### Two receivers for one chunk

**Allowed.** Each is checked by itself. The first good one is `Stored`, the next is `AlreadyHeld`. If the
second were refused, one sender could keep a chunk from everybody by beginning it and then sending nothing.
Persist has no clock on a receiver and no limit on how many are open. **Edge sets both**: a receiver may
hold up to its declared length in memory. The memory grows with the bytes that came.

A receiver keeps the store open. Drop all of them before the engine is to be closed.

## Receiving a small file

`begin_file_bytes` and `FileReceiver` are the same over `put_file_bytes`. What differs:

- `Refused` is `NoFileRow` or `ChunkedNotServed` (then use `begin_file_chunk`). There is no more to refuse
  early: `put_file_bytes` goes by the digest and does not compare the length with the row's `size`. If the
  declared length is not the row's `size`, Edge may leave it alone.
- A withdrawn row is refused at `finish`, as `Err` with the token `row_withdrawn`, as `put_file_bytes` does.
- Fewer or more bytes than declared are `NotTheAddress`.
- A tree manifest or a build manifest longer than the cap is `Err(InlineSizeExceeded)` at `begin`, where
  `put_file_bytes` can say `NotTheAddress`.

## Serving a part

`file_chunk_range(row, seq, from, len)` gives at most `len` bytes from byte `from` on. They are that part of
what `file_chunk` gives. It is `None` where `file_chunk` gives `None`. `may_offer_file_blob` is asked first,
as today; this door does not ask.

| asked | answer |
|---|---|
| runs over the end | the bytes up to the end |
| begins at the end or beyond | no bytes, not an error |
| `len` 0 | no bytes, not an error |
| the chunk is not held | `None`, also for the two rows above |

`chunk_len` is the length of the whole chunk, in every answer. So the first read says what to declare to the
receiver.

- `None` in the middle of a chunk: it was cut since the last read. Stop sending.
- The chunk is not hashed on the way out, as `file_chunk` does not hash it. The receiver finds a wrong byte.
- On SQLite each call reads the file row again and writes a counter. Reading 512 KiB in parts of 16 KiB is 32
  of each. Edge may read larger parts and cut them into records itself.

## What changes inside in step 3

- The receiver writes into a file of the new store and hashes as the bytes come. The memory it holds is then
  small, and `write` can fail because the disk is full. Today it can fail only for want of memory.
- `finish` compares, asks the checks again and makes the piece. `NotTheChunk` leaves nothing in any file.
- `abort` removes the file, so it waits for the disk and can fail. What a drop or a power cut leaves behind
  is no piece: it is never served, and the store removes it when the piece is begun again or at the next open.
- Two receivers stay allowed. The new store lets one writer at a time write one piece, so a second receiver
  gathers in memory, as today.
- A range is read from the piece and checked block by block. It writes no counter.

Nothing in the signatures or in the tables above changes with it.
