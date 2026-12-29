# A file's bytes in steps, and in parts (#1389)

A host can take the bytes of a file as they arrive, and serve a file in parts. Until now it had to gather a whole
blob, hash it and hand it over, and to read a whole blob to send a piece of it. CIRISEdge is the first to use this,
for the chunks of files that go from node to node.

**What is new**, all on `Engine`:

- **Take a blob in steps.** `begin_blob` gets the file row, the blob's SHA-256 and its length. It says at once what is
  sure: here already, not named by the file, another length, withdrawn, the manifest is not here yet. Else it gives a
  receiver: `write` takes the next bytes, and `finish` gives the verdict. A receiver that is dropped leaves nothing.
- **Serve a part.** `blob_range` gives some bytes of a blob, by its id.
- **Four small calls** in place of what a host asked of the backend itself: `inline_bytes_cap`, `blob`, `has_blobs`,
  `cut_withdrawn_file_blob`.

**No new rule.** `finish` hands the bytes to `put_file_bytes` or `put_file_chunk`, and their answer is the answer.
Whether a peer may have a file is asked at the gate first, as today; these calls do not ask it.

**Nothing changes for a host that calls none of this.** No migration, and no call that exists is changed. Two lines of
a file that existed are touched, in `src/engine.rs`, to name the module.

**What it does not do yet.** A receiver still gathers its one blob in memory, at most the cap for one blob (1 MiB
unless set). No side holds a whole large file. Writing straight to the disk comes with the new store, behind the same
calls.

## Please look at

- **A file that is taken down** (new in 63.9.0). `begin_blob` gives the refusal of `put_file_chunk`, and never "here"
  or "wait". `blob_range` and `blob` read by the id alone and still give bytes that are held, as `ask::blobs::get`
  does; the host's gate has to say no, and does.
- **Two receivers for one blob are allowed.** A refusal would let one stalled sender keep a file from everybody. The
  host limits how many are open, and for how long.
- **`cut_withdrawn_file_blob` sets no key scope**, so that it answers as the call it stands for. The one for chunks,
  `cut_withdrawn_file_chunks`, sets it.

## Tested

DRAFT: the numbers of the whole suite follow when it has run.

## Only read

- PostgreSQL: the calls compile for it and go through the same functions, but no test of them ran on it.
- Manifests of builds and of file trees, which also go through `begin_blob`.
- A failure of the store in the middle of `finish`.

## In CIRISEdge

In a paired debug test with twelve nodes in one process the new path was level with the old one on files delivered in
time; from one part to the next it took about 4 to 8% longer, and it has no step more.

What Edge calls and does on each answer: `design/ceg-store/EDGE_DOORS.md`.
