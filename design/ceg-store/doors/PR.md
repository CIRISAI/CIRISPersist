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

## What a caller must know

- **A file that is taken down is a reason, not an error**: `NotKept::TakenDown`, from `begin_blob` and from `finish`.
  63.9.0 taught `put_file_chunk` that refusal. It is final: never "here already" while the bytes are still held, and
  never a wait for a manifest that the takedown destroyed. The caller does not ask for the bytes again until
  `owed_files` lists the row again. A withdrawn row is `Withdrawn` in the same way. An error means only that the store
  could not answer now.
- **For a part of a large file, the one question that knows of a takedown is `may_offer_file_blob`.** While the bytes
  are held it answers `wait_row`, and `no_file_row` when they were destroyed. `may_serve` is `Undecided` for every
  chunked row. `audience::may_receive` of the row says `Yes` all the while. `blob_range` and `blob` give what is held.
  The test `answers_for_a_large_file` pins these answers.

## Please look at

- **A known cost, not changed here.** `finish` asks the store again for everything about the part's place, and not the
  rows kept in memory, because it writes: the file's row is loaded several times for one part (about eight, by reading
  the code on 63.8.0) and the manifest is bound to its head twice, once at `begin_blob` and once at `finish`. No
  signature of a statement that was proven is checked again. It can be made once, later.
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
