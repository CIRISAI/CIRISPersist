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
a file that existed are touched, in `src/engine.rs`, to name the module. The version and the changelog are left to the
maintainer; lines for the changelog are at the end.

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

On `v63.9.0`, on one Linux machine, with `CIRIS_PERSIST_CHECK_KEPT_SETS=1` as in the CI, in a build folder no other tree
used. None failed.

| set | with Postgres | passed | skipped |
|---|---|---|---|
| `sqlite` | | 2533 | 18 |
| `test-anchor` | | 2624 | 18 |
| `test-anchor`, its files on Postgres | yes | 412 | 0 |
| `rest` | yes | 4020 | 22 |
| `core` | yes | 3485 | 22 |
| `secrets` | yes | 3535 | 22 |
| `cirisaudit` | yes | 3522 | 22 |
| `cirisgraph` | yes | 3582 | 22 |
| `telemetry` | yes | 3616 | 22 |
| `sqlite`, on `v63.9.0` itself without this change | | 2494 | 18 |

- The 39 tests more than on `v63.9.0` are in `tests/piece_doors.rs`. They run on SQLite, in memory and in a file, and
  compare each answer with the way a whole blob is taken or read without these calls.
- 42 faults were planted in the new code, one at a time. The tests found each of them.
- Also clean: `cargo fmt`; clippy with `-D warnings` on all targets for `sqlite`, the CI's lint set and all features;
  the two checks of `pyo3-sqlite`; the fixture suite; the doc test of the storage floor.
- The first two sets ran whole on a commit that differs from the others only in `tests/piece_doors.rs`; that file ran
  again after it.
- Not run here: macOS, Windows, iOS and Android, the wheels, the benches, the release-mode tests of the macOS job.

## Only read

- PostgreSQL: the calls compile for it and go through the same functions, but `tests/piece_doors.rs` runs on SQLite
  alone.
- Manifests of builds and of file trees, which also go through `begin_blob`.
- A failure of the store in the middle of `finish`.

## In CIRISEdge

In a paired debug test with twelve nodes in one process the new path was level with the old one on files delivered in
time; from one part to the next it took about 4 to 8% longer, and it has no step more.

What Edge calls and does on each answer: `design/ceg-store/EDGE_DOORS.md`.

## Lines for the changelog

**Summary.** A host can take a file's bytes as they arrive and serve them in parts.
Nothing changes for a host that calls none of this. There is no migration.

What a host acts on:
- **Offer the bytes of a file in steps**: `Engine::begin_blob` with the file row, the
  SHA-256 of the blob and its length, then `write`, then `finish`. It takes a file kept
  as one blob, and each chunk of a large one; a large file's manifest stays with
  `put_file_manifest`. What it answers, and what to do then, is in
  `design/ceg-store/EDGE_DOORS.md`.
- **Bound the receivers yourself**: how many are open, and for how long. Each keeps in
  memory what has come of its blob, at most the store's cap for one blob
  (`inline_bytes_cap`, 1 MiB unless set). Drop them all before the store is to close.
- **Ask the gate before you serve by `blob_range`** (`may_offer_file_blob` for a large
  file, as for a whole blob). It reads by the blob's id alone and does not know whom it
  is for, nor that a file is taken down.
- **Ask no more for a file that is `TakenDown` or `Withdrawn`** (`NotKept`): both are
  final. `owed_files` lists the row again where a takedown is reversed.

**Added**

- **A blob in steps** (`engine::piece_doors`; #1389): `Engine::begin_blob` and
  `BlobReceiver`. It says before a byte is sent what is sure: that the blob is here
  already, that the file does not name it, that it has another length, that the file is
  withdrawn or taken down, or that its manifest is not here yet. Nothing is kept before every check has
  passed, and those are the checks of `put_file_bytes` and `put_file_chunk`.
- **A part of a blob**: `Engine::blob_range`, by the blob's id.
- **Three reads and a cut that a host had to ask of the backend itself**:
  `Engine::inline_bytes_cap`, `blob`, `has_blobs` and `cut_withdrawn_file_blob`.
