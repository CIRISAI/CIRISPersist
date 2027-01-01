# Part "blobs": bytes, streams and chunks, and what seals them

This is the map before the code. It says what SQLite does in Persist 63.6.2 and what each function becomes in the
new store. It covers `src/store/ceg/blobs.rs` and `src/store/ceg/sealed.rs` (step 2 of `ceg-store/PLAN.md`).

**How to read a claim.** "Read" means read in the code and not run. "Ran" means that a program or a test showed it. A
claim without a mark is read. Line numbers are of commit 13ada93c. `sqlite.rs` is `src/store/sqlite.rs`.

## Where this stands (30 December 2026)

The head of this part's branch, `ceg-store/s2-blobs`, before this page was aa78e28f9, on `v63.9.0`.

**In `ceg-store/s2-shell`** (looked at bdf180276): all code and all tests of this part. By commit there: the mends for damaged heads, places and
lost records of bytes (3b1a92360), the name of a stream from any fact (fe40465b7), an open on a full disk (033f9152a), the floors of the tests
that count (115ced13f), and the tests that fail without their damage (6bb141950). `s2-shell` goes on from there in
the same files: what a refused delete notes for the purge, and the shifted seeds of the random tests, are other parts' work and are not, or not in
their last form, in this part's branch.
**Not in `s2-shell`:** this section.

**The planted mistakes** (`plants_blobs.py`), each run on the sound code first:

| commit | planted | found |
|---|---|---|
| 35674644d, the candidate for the first commit on the tag | 43 | 43 |
| 77fbeceb1 | 50 | 50 |
| aa78e28f9, the two new ones alone | 2 | 2 |
| the second commit on the tag, not named yet | 52 | **not run** |

**Run:** the whole suite last at 2b0476070: 2,908 of 2,932 tests pass, and the 24 others are the known ones that ask for SQLite itself. At aa78e28f9 the
77 tests of blobs, `footprint`, `ceg_bytes_left` and `same_file_two_rooms`, and clippy in the two feature sets with `ceg`. **Not run at aa78e28f9:** the whole
suite, clippy without `ceg`. Section 11 says what was run before, on v63.8.0 and older.

**Only read, no test:**

- After a full disk **and** a loss of facts before the next open, the open keeps bytes without a row. `has_blob` says "yes" for them while a takedown
  names them, and they are in `bytes_left()`. Each step has a test, the chain has none.
- The look of `discard_trace_blob` beside a put, and what the host's doors say of a damaged piece.

**Left:**

- The 52 plants on the second commit on the tag.
- CIRISPersist#1407 takes `blob_associations` and `dag_chunks_of_manifest` out of the traits. Tests here call them: `all`, the table of reads that find none,
  `a_long_manifest` and `one_manifest_of_two_streams` in `blobs/tests.rs`, and the reads in `cuts/sequences.rs`. When it is merged each is named: it gets
  another way, or it goes.
- Step 3's note of changed facts (`ROOMS.md` 4.4 on `ceg-store/s3-kernel`): its form is agreed, nothing is built.
- The list in section 9.

## In short

- **There are no counters of blob reads.** Nobody reads them, Edge neither (section 2).
- **Only this part removes a piece.** No function of the part "erase" deletes bytes. The callers in `src/ask` write
  the tombstone first and then call `delete_blob`.
- **The cleaning at an open can delete good bytes after damage.** If the record of a blob's row is damaged and the
  index is made again, the good piece looks like one without a row. So a delete leaves a note, and only a piece with a
  note is removed always (section 4). The lead has decided it so.
- **A writer of tombstones for bytes must hold this part's lock.** Without it a blob can stay after its takedown
  (section 3). That is for the part "erase".
- **`discard_trace_blob` has a safe order**, and nothing is needed from the store for it (section 5).
- **The guard of `delete_blob_unless_claimed` never finds a claim today.** No code writes the row it looks for.
- **`Store::change` was slow for many facts at once.** The store has repaired it (section 7).

## 1. The facts

One blob is one row, and its bytes are one piece. The row is the truth: a blob is held if its row is there.

`H(x)` is the SHA-256 of a text. Every key below is made of hashes and numbers only, so no text is in a key. Numbers are
8 bytes, the high byte first, so the order of keys is the order of numbers. The texts themselves are in the values.

| space (proposed name) | key | value | SQLite's table |
|---|---|---|---|
| `BLOB` | sha | kind, outside address, size, media type, first seen, scope, tier, author, group, grant mark | `federation_blobs` without its bytes and counters |
| `BLOB_GOING` | sha | nothing. "This piece must go" (section 4) | none |
| `BLOB_ROOM` | sha, H(scope, group) | scope, group | `federation_blob_associations` |
| `BLOB_EPOCH` | sha | community, minter, epoch, made at, evicted at | `federation_community_blob_epoch` |
| `DAG_CHUNK` | manifest, H(stream), seq | chunk, stream | `federation_dag_chunks` |
| `DAG_OF_CHUNK` | chunk, manifest, H(stream), seq | nothing | its index by chunk |
| `DAG_OF_STREAM` | H(stream), manifest | nothing | none: SQLite walks the table |
| `STREAM` | H(stream) | stream, scope, community, owner, made at, abandoned at | `federation_streams` |
| `STREAM_CHUNK` | H(stream), seq | chunk, epoch, size, plain size, made at, sealed at | `federation_stream_chunks` |
| `STREAM_OF_CHUNK` | chunk, H(stream), seq | stream | its index by chunk |
| `STREAM_COUNT` | H(stream), epoch | count | `federation_stream_epoch_counts` |
| `STREAM_HEAD` | H(stream), largest number less tree size | root, signed at, producer, signature, witnesses | `federation_stream_sth` |
| `ROOT_CHILD` | root, index | child | `federation_manifest_children` |
| `CHILD_ROOT` | child, root, index | nothing | its index by child |
| `BLOB_GRANT` | sha, H(recipient) | recipient, algorithm, wrapped key, scope, grant row, made at | `federation_blob_key_grants` |
| `CONTENT_MASTER` | one zero byte | kind, key, descriptor, made at | `federation_content_master` |
| `CONTENT_KEM` | one zero byte | the public halves of the key pair, its private halves sealed, made at | `federation_content_kem_identity` |
| `SEAL` | digest | sealed address, row, made at | `disclosure_seals` |
| `SEAL_AT` | sealed address, digest | row | its index by address |
| `TREE_CACHE` | sha | row, own, size, last served | `file_tree_cache` |

- **No key of these 21 holds anything but hashes, numbers, or one zero byte.** What a producer or a person typed is hashed.
- `STREAM_HEAD` counts down, so the newest head is the first key and one step finds it. The store reads keys upward only.
- A stream id is a text that its producer chooses. That is why it is hashed in a key.
- A list that SQLite gives in order of a text (stream id, row id) is sorted here after it is read.
- `local_blob_received` belongs to the part "rows". A delete of a blob takes its entries away here, in the same `change`.

**What lies in plain in the store's files:**

| thing | in SQLite's file | here |
|---|---|---|
| the key that seals content on this device, software kind | **in plain**, base64 (`master_key_b64`) | the same bytes, **in plain**, in a fact's value |
| the same, hardware kind | not there. Only the word "hardware" and a description | the same |
| the private halves of the key pair for grants | sealed under the content key | the same |
| the key of one blob, for this device or for a recipient | wrapped (`wrapped_dek`) | the same text, wrapped |
| sealed bytes | sealed | the same, in a piece |
| bytes of a public file | in plain | in plain, in a piece |
| ids of rooms, people and streams; media type; outside address | in plain | in plain, in values only |
| hashes of blobs and of private words | in plain | in plain, **also in keys, so they stay after a delete** |

Neither SQLite nor the store narrows the rights on its files. The host does that, or nobody.
SQLite never deletes a grant or a seal when a blob is deleted (`sqlite.rs:12779`), so they stay here too. The hash of a
small public file can be guessed, so a key that stays can show that this device once held it. SQLite's tombstone of that
file says the same.

## 2. The counters of reads

SQLite writes `access_count` and `last_accessed_at` at each hit of `has_blob`, `get_blob` and `get_blob_range`.

- The one reader is `SqliteBackend::sweep_candidates` (`sqlite.rs:12657`). It has no caller in `src/` or `tests/`. The
  other places that name the two columns write them, or are comments, or belong to another table.
- The shell has no `sweep_candidates`, so on the new backend nobody could ask for the numbers at all.
- `sweep_candidates` is a public function of the SQLite type. Edge does not call it (the lead asked its session).
- The eviction that runs (`ask::tree_cache::evict`) uses `last_served_min` of `file_tree_cache`. That is another number,
  written by `tree_cache_touch`. I keep it exactly.
- `evict_scope_blobs` does decide by an exact time of reading, but in a third table, `federation_scope_blobs`. No test with
  an address reaches the four functions of that table. **Whoever writes them must keep that time exactly.**

**Decided:** no counter, in memory or in a fact. `has_blob` is one look into the index.

## 3. The one lock

SQLite has one writer at a time, and each of these functions looks and then writes in one transaction. Here the backend has
**one writer's lock**, in `held.rs` (the lead's decision; I had proposed a second one for bytes). Every function that
changes a fact of section 1 or a piece holds it from its first look to its last step. Reads do not take it, but for
`stream_chunks` (section 6). It cannot be taken twice by one thread.

- **Why it covers the pieces too.** Without that: A finds the piece there; B deletes the row and the piece; A writes the
  row. Now a row has no piece. (Ran: without the lock in the delete the test `writes_beside_deletes` fails.)
- **A tombstone.** A write of bytes looks for a tombstone under the lock. If the tombstone's own write did not take it, this
  could happen: the look finds none; the tombstone is written; the takedown asks `has_blob` and hears "no"; the row is written.
  **The bytes would stay for good.** The part "erase" writes its tombstones under the same lock.
- **A read of bytes** looks at the row and then reads the piece. If the piece is gone it takes the lock and looks once
  more. Then the row is gone too, and the answer is "not held"; or it is there, and the answer is an error.
- A put of statements waits while a blob is written and synced. Part S measures that.

## 4. Which order, and what a cut leaves

**A write:** the looks, then the pieces, then one `change` with every fact. All refusals come before the first piece, so
a refused write leaves nothing. This is better than the table in `STEP2.md`, where a refused chunk leaves a piece.
If the `change` fails and the store goes on, the pieces of this call that no row has are removed before the error is given.

**A delete:** one `change`, then the pieces. The `change` takes the rows away and puts one note in `BLOB_GOING` for each
piece. The note costs no sync more, since it is in the same commit. The next `change` of this part takes finished notes
away.

| the cut falls | what is there | what mends it |
|---|---|---|
| in a write, before its `change` is safe | pieces without a row and without a note. Nobody is served them | the same call finds the pieces and writes the facts; or the open removes them |
| in a delete, before its `change` is safe | the blob, whole | the caller was told nothing. It asks again |
| in a delete, after that | no row, a note, the piece | **the open**, before the store answers anything. In a process that goes on (a panic, or a removal that failed): the same `delete_blob`, `has_blob`, or any write of bytes |
| while a piece is removed | the store's own case | the store's open finishes it |

**A panic does not close the lock**, so the next call finds the work half done and no open comes. Between a write's pieces and
its facts: the same write takes the pieces that are there. Between a delete's facts and its piece: the table above. Most callers
ask `has_blob` before they delete, so `has_blob` finishes such a delete itself and then says "no". Ran, with a panic at both
places: `a_write_that_panicked`, `a_delete_that_panicked`.

**What the open does:**

1. For each note: if the blob has no row, remove the piece. If it has one again, it stays. Then delete the note.
2. For each piece without a row and without a note: remove it, **unless the store has lost facts** (`STEP2.md`, "Records lost").

Its log line says how many loose pieces it removed, how many noted ones, and how many it kept because of that.

**Why the note.** By the plan's rule an open removes every piece without a row. Suppose that the record of a row is
damaged and the index is made again. The key is then gone and the piece is good. The rule would delete the only copy of
somebody's file for one damaged block. With the note the promise of an erasure does not hang on that guess.
The lead has decided this, and the lasting fact with it: a
later open reads less of the log and may tell of no damage any more.

Without a power cut a removal can fail too. Then the store has stopped, or nothing was done. The note is there in both
cases, and each later change of this part tries the noted pieces again. SQLite does the same with its WAL
(`write_erasing`).

**Every piece is a blob's.** No other part may keep a piece without a row in `BLOB`, or the open removes it.

**How long the open takes** (ran; optimised, the index in the system's cache): 1.2 ms for 5,040 pieces, so about 25 ms for 100,000 if
it grows evenly. It reads keys only.

## 4a. When facts are lost: which bytes stay after a takedown or a withdrawal

What a piece is known by are two records in the log of facts: the blob's row (`BLOB`, ours) and the store's own record of
the piece. Three losses:

- **L1:** the row's record is damaged and its key is still in the index.
- **L2:** the row is gone from the index. The store still knows the piece.
- **L3:** the store's record of the piece is gone too. The file is on the disk and nothing names it.

`src/ask` decides what is deleted, and nearly everywhere it asks `has_blob` first. "No" means that `delete_blob` is never
called. So "a delete always removes the piece" does not help alone.

| route | digests come from | L1 | L2 | L3 |
|---|---|---|---|---|
| private words (`disclosures.rs`) | the statement, and `SEAL` for the sealed bytes | gone | gone, for `delete_blob` is called without a question. But if the `SEAL` is lost, the sealed bytes **stay** | **stay** |
| takedown, members' removal, steward's purge | the notice | gone | **stay**; gone with the rule below | **stay** |
| withdrawal of a file kept as one blob | the statement | gone | **stay** | **stay** |
| withdrawal of a chunked file | facts: `STREAM_CHUNK`, `DAG_CHUNK`, `DAG_OF_STREAM` | gone | each chunk or manifest whose row is lost **stays** | **stay** |

And for a chunked file, more:

- **No takedown takes away any byte of a chunked file, also with every fact there, and also on SQLite today** (ran:
  `tests/takedown_chunked.rs`, in a public and in a private room). A notice cites one digest, and the row has to name it. A
  chunked file's row names a stream and one hidden member. So a notice that cites the manifest or a chunk is refused as
  `takedown_unauthorised`: no tombstone, nothing deleted, nothing withheld. **That is Persist's lookup and not the Kernel's rule**
  (`takedown_of`, `src/ask/seats.rs:2140`): ran, given the row the Kernel reads the same notice as in force. A repair also needs
  `execute` to name more than the one digest, or the chunks stay (read). One
  that cites the hidden member is carried out and reaches that only. A steward's purge names blobs by their digests, and it
  takes away exactly those, after its 72 hours. A withdrawal of the row takes them all. I give the same answers. An earlier
  form of this text said that a takedown takes the manifest. That was read, and it was wrong.
- **The links are lost and the rows are there.** A chunk's digest is in two facts, `STREAM_CHUNK` and `DAG_CHUNK`, so both must
  be lost before a withdrawal misses it. The manifest's own digest is in `DAG_OF_STREAM` alone. If that is lost, the
  manifest stays, and with it every chunk that has no `STREAM_CHUNK`.
- **The other way round:** a chunk that two files share is kept because `STREAM_OF_CHUNK` names the other one. If that fact is
  lost, a withdrawal of the first file deletes bytes of the second.

**The rule, without a change in `src/ask`.** Nothing is deleted because a record **may** be lost. So `has_blob`, where it finds no row, does this:

| | a takedown names the blob, nothing was lost | a takedown names it, **and facts were lost** | a delete of it was cut |
|---|---|---|---|
| what is known | there is no row, so no blob: a file is left over | the row may only be lost, and the takedown's window may be open | the delete was decided and written down |
| what it does | takes the lock, looks again, removes the file | **takes nothing** | takes the lock, looks again, removes the file |
| what it says | no | yes while there are bytes in a file, then no | no |
| if the disk takes no write | no; the next upkeep or the next open removes the file, and the news tell of it until then | the same as with room | as in the first column |

**A full disk at the open** also leaves bytes without a row in their files. The news tell of it (`News::unfinished`), and the next upkeep or the next
open takes them away. With the store as it is now that is the next open: a write that finds the disk full stops the store until then.

- **Why "yes" in the middle.** Whoever carries a takedown to its end asks `has_blob` first and calls the delete only after a "yes". That comes after the
  window, and only if the takedown stands. The delete then removes the bytes, and counts them (`blobs_evicted`). The store may
  have no record of the file, so the file itself is looked for.
- **What that costs:** the store says "yes" for bytes that no read gives. If the takedown is reversed, whoever puts the blob again hears "it is
  held already" and does not mend the row.
- **This has changed twice.** First it said "yes" in this state also after the bytes had gone, so that nothing had an end. Then the question itself
  removed the file, also inside the window. The owner's word of 2026-12-29 ("a node keeps serving and says so") made that wrong:
  it was a delete on a doubt.
- **A blob with a row is never touched by a question** (ran: `a_takedown_that_waits`).
- **It is a read that can write, and one that takes the one lock.** It takes it only where the row is missing and a tombstone
  names the blob or a cut delete left its piece; then it waits for a writer under way. Nobody can call it with the
  lock in hand: work under the lock is given to `CegBackend::statements` and is not async, `has_blob` is, and nothing in
  `src/store/ceg` waits for a future inside such work (read: no `block_on`; inside `src/store/ceg` only `trace_blob_held`
  calls it, before any work begins). Code under the lock asks `is_held`, which takes no lock.
- **An open deletes nothing on a doubt either:** where facts were lost it keeps every loose piece. It removes the pieces that have a note, for a note says
  that a delete was carried out.
- **A withdrawal, and a second file with the same chunk** (decided by the lead). A withdrawal asks whether another file has the chunk, and a lost link would
  say "no". So where facts were lost, `stream_positions_of_chunk`, `dag_manifests_of_chunk` and `dag_streams_naming` also read every manifest that is held and
  look for the chunk in its list (`blobs/from_manifests.rs`). It costs a read of every manifest for each chunk, in this state only. A place that
  is read so has the manifest's epoch, or 0. Where the manifest is held and nothing says of which stream it is, the delete waits (below). Where the
  manifest is lost too the chunk goes: nobody can know, and only the read's own count tells.

### Which deletes wait

**A delete that would rest on "nothing else needs these bytes" waits where this store knows of something that may** (decided by the lead;
`blobs/left.rs`). `delete_blob` then deletes nothing and answers `false`, and the host is told (`Signal::DeletionWaits`, `News::waiting`, by these names):

| what may need the bytes | where | counted as |
|---|---|---|
| a held row that cannot be read, and that names them or had them (`damaged_row_that_needs`, part "rows") | always, no record has to be lost | "bytes left: a damaged row may still need them", or "withdrawn words left: a damaged row may still need them" where a withdrawal's tombstone names them |
| a held manifest that lists the chunk, and nothing says of which stream it is. It is a public file's, for a sealed one names its stream | where facts were lost | "a chunk left that a held file may still need" |
| a held row that has the digest in it, and no record that it had the words | where facts were lost and nobody knows which | "words left: another row states their digest, and its record may be lost" |
| a held row of a public file of the same size, where nothing says which list of chunks its stream has. The list may be the same: it does not name a stream | where facts were lost and nobody knows which | "bytes of a file left: another file of the same size may have them" |
| the stream that the chunk or the manifest is of, where no head of it is held. The head says whose the stream is. Without it the withdrawal of anybody's file row that names the stream would take the file | where facts were lost; where the head is damaged, always | "bytes of a stream left: whose it is may be lost" |
| nobody can say: a damaged record stops the judgement itself | always | "bytes left: a damaged record hides whether they are needed" |

- **A takedown or a purge that names the bytes takes them all the same.** It is told from a withdrawal by the `legal_basis` in the header of the notice. A
  header that is lost or damaged says nothing, and then the bytes wait.
- **`CegBackend::bytes_left()` is the one list**: hash, length, notices, why, remedy. It also has the bytes that a tombstone names and no record does.
  It says a wait after a new open where a tombstone names the bytes, and for the others when the next `Engine::withdrawal_sweep` has asked again.
- **What ends the wait:** the damaged statement comes again from a peer and reads whole, and the next sweep decides as ever; or somebody judges it gone
  and says `Engine::delete_bytes_left(hash)`, which takes only what is in the list.
- **The rule: where a damaged record stops the judgement of a delete, the bytes wait by address instead of an error.** An error names no bytes, so nobody could end it. It is applied in one
  place, `why` in `blobs/left.rs`, which every such judgement goes through: `delete_blob` (so the sweep, and whoever makes room in the cache), `bytes_left`, `delete_bytes_left`, and
  `tree_cache_entries` when it leaves out a list that waits. **Not covered: an error in a read that the caller asks before `delete_blob`.** The delete is not asked for then, and
  the host hears only that the sweep is unfinished. It was so for `stream_producer`, `stream_chunks` and `stream_positions_of_chunk`, which now go on (the next two points).
  It is still so for the reads that 4b names as an error on a damaged entry.
- **A damaged head counts as a lost one** (found by part "beside"). The sweep asks whose the stream is and which chunks it has. When the damaged head was an error there, the sweep
  ended before it asked for a delete, at each run, and `bytes_left()` could name nothing. Now it goes on, and each of the bytes waits by its address. The reads are
  counted by name: `stream_producer`, `latest_stream_sth`, `stream_chunks`. A head that is offered again takes the place of a damaged one.
- **A withdrawal takes the chunks that `stream_chunks` gives, and no others.** Where a place is damaged or facts were lost, the way back from the chunk (`STREAM_OF_CHUNK`, its
  key says stream and number) gives the entry, with epoch 0. It costs a walk over the ways back of every chunk, in that state only. Not from the manifest, which is text of
  its producer. If both are lost whole, the chunk stays in its file and only the read's own count tells.
- **A lost head does not come back with the manifest while the manifest is held:** `put_manifest` in `src/ask/chunks.rs` answers "already held" before it looks at
  the head (ran). So the manifest's bytes have to go first.
- While the bytes wait, a withdrawn row gives them to nobody. They stay in the store's file, and what was sealed stays sealed.
- **One public file in two streams.** The two have one list of chunks and the same chunks. If every fact that names the second stream is lost, its file row is still held, and it
  states the stream and the size. So a row of the same size counts, unless its stream has another list. **A file whose row is held and whose bytes never came
  looks the same**, and holds up the withdrawal of a file of just that size. Since 63.9.0 the second stream has links of its own, and while
  one fact of them is left the bytes stay without a wait. What is judged goes in the order of `bytes_left()`, the chunks before their list, or the list alone and then the sweep.
- **A list of files in the cache** (found by "keys and fold"): whoever makes room signs `none` for the list, asks for its delete, and signs `here` again after a "no". So
  `tree_cache_entries` leaves out a list whose delete was asked for since the open and still waits. It is asked for once in an open, and its bytes are not counted
  in the budget meanwhile. A list whose own row is whole does not wait: only a digest among hidden words counts.
- `discard_trace_blob` does not wait. It looks at the index, which a damaged row is still in.
- **Two rows had the same words, both are whole, and only the record of that is lost** (decided by the lead). What the store knows of its loss decides:

  | the record that the second row had them | the withdrawal of the first row |
  |---|---|
  | is damaged, and the index still has its key | leaves them, and nothing waits: the key says it all (`blob_received_under` reads keys) |
  | is not there, and no lost record is without a name (others may be damaged) | takes them: it is not in doubt |
  | is not there, and the store lost records that nobody can name | waits, if a held row has the digest among its hidden words and no record |

  A row whose words are withdrawn does not count: the header of its notice names it. In the third case **a row that only quotes the digest looks the same** as one that
  had the words, so it holds the delete up too. Its count has a name of its own. Only rows that were there at the first such question after an open count:
  nothing more is lost before the next open, so a row that comes later and has no record had no words.
  To know them every held statement is read once, before the lock is taken, and the digests are kept in memory. **Measured** once on 2026-12-29, a release
  build in a cloud machine (`how_long_a_delete_takes_after_a_loss`): the first such delete after an open took 115 ms with 10,000 held statements and 1.7 s with 100,000, each
  later one 1 ms. In the test each statement hides one word.
- **Where this rests on the store's own word.** It cannot tell that the very last commits of its log were lost, if the index is gone too (`../STEP2.md`, "What it
  cannot tell of"; seen in a test here). And there is a state in which it loses its whole log of facts and says nothing (found by part S; parts B and D mend it). In
  both it says "nothing is lost", and then the words go. Nothing above the store is built around that. The second one is ended by 9335ceb1e in `ceg-store`, in this branch since e55ad7fa1
  (read in `ceg-store/PLAN.md`, not run by this part).

Ran, through the engine: `tests/ceg_bytes_left.rs` (words with one row, with two, with a damaged one, or one whose record is lost or damaged, and each end of the wait; a file whose head is lost or damaged; a chunk whose place is damaged; a file that was posted twice),
`tests/ceg_damaged_row.rs` (part "rows"), `a_withdrawal_beside_a_file_whose_links_are_lost`. On the store alone: `a_delete_waits_for_a_damaged_row`,
`a_delete_waits_where_the_header_is_damaged_and_for_a_child`, `a_lost_link_is_read_from_the_manifest`.

**L3 needed the store.** `remove_piece` did not free a file it had no record of. The store's part B has repaired it (B15), and a
delete and the question above ask it for every blob, known or not. Ran: `bytes_that_no_record_names`, in the state and outside
it, with the steps of a purge (`has_blob`, then `delete_blob`). And through the real door, in the state: `a_stewards_purge_of_lost_bytes` in
`tests/takedown_chunked.rs` carries a steward's purge of a chunk, whose row and piece record are lost, to its end with
`Engine::purge_finalize`: marked done, bytes in no file, and a second call says "already".

**The two lines of withdrawals stay open in step 2.** No tombstone is written there, so `has_blob` has nothing to go by. The
withdrawal itself is a statement and stays held. So a repair that makes the facts again can ask for the cut again.

**The bytes of a held blob, and their record is lost** (found by "beside" and by "keys and fold"). The blob's row is there, and the store finds no piece. The file is not deleted, and
`News::bytes_without_record` has it by its address. A read says "records lost: the bytes of ... are not found" and is counted by its name; before, it said that they were gone. The same bytes put
again mend it. `has_blob` says yes meanwhile, so no peer is asked for them by itself. Ran: `bytes_whose_record_is_lost`.

**A lost log whole** does not make every piece look loose: the store then knows no piece at all. An open removes nothing, and no
file is found by anybody. It is the loss of a part of the log that makes good pieces look loose.

## 4b. Where "there is none" would harm

A damaged value is another thing: its key is known, and a read of that key is an error, never "none". **A list serves the rest** where a missing entry
only holds something back: `stream_chunks`, `dag_chunks_of_manifest`, `blob_associations`, `list_disclosure_seals`, `list_at_rest_grant_recipients`,
`tree_cache_entries`. The damaged entry is counted by its kind. Where a missing entry would let something through the list is an error:
`dag_manifests_of_chunk`, `dag_streams_naming`, `disclosure_seal_rows_at`. `stream_positions_of_chunk` gives such a place from its key, and is an error only where no
fact has the stream's name any more. Ran, for each space of this
part, with the index kept: `a_damaged_fact_is_never_none`. An open then deletes nothing and does not refuse the store.
One space has no read there: `STREAM_COUNT`, which only `store_planned_chunk_batch` reads today, to count on. `stream_key_state`,
`stream_dek_list` and the other lists of a stream's keys will read it. Whoever writes one adds it to `all` in
`blobs/tests.rs`, and the test covers it. Until then only the store's own error is shown for this space.

In the state "records lost" a read that finds no fact cannot tell "never there" from "lost". **Every read of this part says it then**, a list each time, any other
when it finds none. The direction, the reason and the remedy of each are in the table `READS` in `lost.rs`, and only there. Ran: `each_read_that_finds_none_says_so`, and for
the writes `what_records_lost_counts`.

**Does its "none" make a caller delete?** (read, in the callers in `src`)

| read | on a wrong "none" |
|---|---|
| `dag_manifests_of_chunk`, `stream_positions_of_chunk`, `dag_streams_naming` | yes: a chunk that another file needs. The manifests are read, and what they cannot say waits |
| `stream_producer` | yes: somebody else's withdrawal takes the stream. The delete waits |
| `disclosure_seal_rows_at`, `blob_received_under` | yes: words that another row had too. The delete waits |
| the children of a root in `delete_blob` | none is written yet. Whoever writes `store_planned_seal` looks at it |
| all others | no. They hold back; some leave bytes of a withdrawn row in a file: `has_blob`, `stream_chunks`, `stream_manifests`, `disclosure_seal_of`, and for words from before the record `blob_first_seen_ms` and `held_blob_is_a_disclosure` |

**A missing content key or pair** is `own_keys.rs` now, and the rule is in `../STEP2.md`, "The two keys a device makes for itself": nothing is made until
the host decides. What belongs to this part:

- While the content key is missing the node opens and serves what is not sealed. A read of sealed words and `local_identity_aggregate` give the
  error. A private note that is put meanwhile is kept as a row without its words, and `Engine::put_edition2_statement` answers as for any row:
  `after_admission_disclosures` in `src/engine.rs` writes the failure to seal into the log. The words are kept when the note is put again later. SQLite does the
  same: `tests/private_note_not_sealed.rs`.
- After new keys were ordered, what a peer still seals for the old pair does not open. It is counted as "content sealed for the lost key pair", at the
  engine's door `put_sealed_disclosures`. An agent's records are opened elsewhere (`src/ask/agent_records.rs`), which passes over what does not
  open and tells nobody: those are not counted.

Ran, through the engine's doors: `tests/ceg_lost_key.rs`, both ways; `tests/ceg_lost_keys.rs`.

## 5. Bytes and a statement

**`discard_trace_blob`** deletes the bytes only while no held statement states their address. Custody receipts do not
count. The order that is safe:

1. Take the lock for bytes, then the lock of statements.
2. Look for a statement with the address `sha256:<hex>`, of any family but custody.
3. If there is none: the `change` of the delete. Let the lock of statements go.
4. Remove the piece. Let the lock for bytes go.

A statement that is admitted meanwhile:

| it is put | what happens |
|---|---|
| before step 2 | the look finds it, for a put is told to the index before its lock goes. The bytes stay |
| between 2 and 3 | it cannot be. It waits for the lock of statements |
| after step 3 | the trace door asks `trace_blob_held` after each put (`src/ingest.rs`), hears "no" and stores the bytes again. That store waits for the lock for bytes, so it comes after step 4 |

SQLite gives the same three answers. A cut leaves what section 4 says. **Nothing is needed from the store.** The part "rows"
has to give the look. An address is a key only together with its family, so the look asks once for each family that can
state a digest: file, trace, build manifest, file-tree manifest.

**`delete_blob_unless_claimed`** looks for a row in `federation_attestations` with the dimension `custody:ack:v1` and the
state `here`. Custody receipts of today are statements, and it does not look at those. The rows of that table come from
the occurrences, from the hard cases, and from `store_planned_local_attestation`, which has no caller. **So the guard always
says "no claim", and the function does what `delete_blob` does.** I give the same answer without a look and say so in the
code. If the part "keys" ever writes such rows, the look has to come back.

## 6. Each function that a test reaches

"Facts" names the spaces of section 1. "One" means one `change`. A cut leaves what section 4 says unless another word is
here. Every write is under the lock of section 3.

### Writes of bytes

| function | SQLite, in one transaction | here |
|---|---|---|
| `store_planned_blob` | looks for a tombstone; row, if there is none; room, if asked; epoch, if given and none is there | the look; the piece, for a body kept here; one: `BLOB`, `BLOB_ROOM`, `BLOB_EPOCH`. A blob that is held still gets its room and its epoch |
| `store_planned_dag` | for each row the look for a tombstone and the row; the links, those that are there stay | all looks; the pieces; one: `BLOB`, `DAG_CHUNK`, `DAG_OF_CHUNK`, `DAG_OF_STREAM` |
| `store_planned_chunk_batch` | the stream's row if there is none; the verdict on the stream; for each item: is its place taken, tombstone, blob, count, place, epoch. An item that is refused is taken back alone. If none passes nothing is written | every item is decided in memory over the facts, in order, so that two items of one call see each other; the pieces of those that passed; one: `STREAM`, `BLOB`, `STREAM_CHUNK`, `STREAM_OF_CHUNK`, `STREAM_COUNT`, `BLOB_EPOCH` |
| `delete_blob` | the children no other held root has; their epochs and rows; the rooms, the epoch and the row | one: the same, and the notes; then the pieces. The links, the places and the grants stay, as in SQLite |
| `tree_cache_delete_blob` | `delete_blob_unless_claimed` | section 5 |

- **The same `(place, chunk, epoch)` again is a repair**: the bytes come back and the count does not move. Another chunk at that
  place is refused.
- `store_planned_chunk_batch` also has a case with a stream key and a case with an epoch that must be the present one. Both read
  facts that no written function writes. **They answer "not yet"**, since "closed" or "moved" would be a wrong
  answer that looks right.
- `store_planned_seal` and `seal_stream`, which make children, are reached by no test. `delete_blob` and
  `dag_manifests_of_chunk` read the two spaces for children all the same, so that a later writer cannot forget it.

### Reads of bytes

None of them writes here (section 2).

| function | SQLite | here |
|---|---|---|
| `has_blob` | the row, and the counter | `BLOB`, the key only |
| `blob_head` | kind, tier, scope, size | `BLOB` |
| `get_blob` | row, bytes, and the counter. A clear manifest is parsed, a sealed one is given as bytes | `BLOB`, then the piece. No piece is read for a body that is kept elsewhere |
| `manifest_blob` | `get_blob`, and only a body that is bytes | the same |

- `size_bytes` of a manifest is the size of the **file**. The length of its own bytes is `piece_len`.
- `get_blob_range` is not in the count, but `blob_range` of the doors for Edge needs it. I write it. For a clear manifest it
  gives bytes of the **file**, as SQLite does; the door asks the kind first.
- **A piece that is damaged or gone while its row is there** has no like in SQLite. Decided: the blob is held, a read of its bytes
  is an error, and the same bytes put again mend nothing, for the doors ask `has_blob` first, hear "yes" and never put. **So
  such a blob cannot be taken again.** A later repair does `remove_piece` and then a put. Ran, for a damaged and for a missing
  file (`bytes_that_cannot_be_read`):

| asked | answer |
|---|---|
| `get_blob`, `get_blob_range`, `manifest_blob`, `held_blob_is_a_disclosure` | `Backend`, and the text names the file: "a damaged record in bytes/<2 hex>/<the blob's hash> at <byte>" |
| `has_blob`, `blob_head`, `blob_first_seen_ms`, the lists of streams and links | as for every held blob: they read no bytes |
| `delete_blob` | deletes |

  By that (read) a host sees: `blob`, `file_bytes`, `file_chunk` and `blob_range` give an error of the store; `begin_blob` gives that error for
  a file kept as one blob, and says `Here` for a chunk; `has_blobs` and `file_holdings` say that it is held. A damaged clear
  manifest makes every door of its file an error.

### Streams and links

| function | SQLite | here |
|---|---|---|
| `stream_chunks` | in one view: the stream's row, its places whose blob is held, the largest tree size | `STREAM`; `STREAM_CHUNK` under the stream; `BLOB` for each; the first key of `STREAM_HEAD` |
| `stream_chunk_at` | one place, only if its blob is held | one `STREAM_CHUNK`, one `BLOB` |
| `stream_positions_of_chunk` | places of the chunk if its blob is held, by stream id and number | `BLOB`, then `STREAM_OF_CHUNK` under the chunk; sorted here |
| `dag_chunks_of_manifest` | number and chunk, by number, each once | `DAG_CHUNK` under the manifest |
| `dag_manifests_of_chunk` | manifests that name it, and roots that have it as a child, each once | `DAG_OF_CHUNK` and `CHILD_ROOT` under the chunk; sorted |
| `dag_streams_naming` | the streams of the links that name it as a chunk or as the manifest | `DAG_OF_CHUNK`, then the `DAG_CHUNK` of each; and `DAG_CHUNK` under it as a manifest |
| `stream_manifests` | manifests with a link of the stream, held or not, ascending | `DAG_OF_STREAM` under the stream |
| `streams_of_manifest` (v63.9.0) | the streams that have links of the manifest, ascending. Where the first link is damaged its key has the stream's hash, and another fact the name; else it is an error | the first `DAG_CHUNK` of each stream under the manifest |
| `latest_stream_sth` | the head with the largest tree size | the first `STREAM_HEAD` under the stream |
| `store_stream_sth` | writes if there is none for (stream, tree size); else gives the root that is there | the same: one, or no write |

- A place whose blob was deleted stays, and no read shows it. This is how SQLite's join works.
- **`stream_chunks` and `stream_positions_of_chunk` are several reads here, and one view in SQLite.** A change between them can
  show a list that was never there at one moment. Their callers in `src/ask` ask several such questions one after
  another already today. I take the lock for bytes in `stream_chunks`, since SQLite promises one view there by name.

### The file-tree cache

| function | SQLite | here |
|---|---|---|
| `tree_cache_note` | writes or replaces the line | one: `TREE_CACHE` |
| `tree_cache_touch` | sets the minute if the line is there and has an earlier one | the look; one, or no write |
| `tree_cache_entries` | the lines whose blob is held. No order is asked for, and the caller sorts | `TREE_CACHE`, `BLOB` for each |
| `tree_cache_forget` | deletes the line unless the blob is held | the look; one, or no write |

`tree_cache_touch` is a sync here, at most once a minute for each blob, because its caller sees to that.

### What is sealed

| function | SQLite, in one transaction | here |
|---|---|---|
| `load_or_init_content_master` | through `load_or_init_content_master_row`: reads the row; if there is none makes one, writes it "if there is none", and reads again | the same, with `CONTENT_MASTER`. The key is made outside the lock. The look and the write are under it, and the row that is there wins |
| `load_or_init_content_kem_identity` | makes a pair at **every** call, writes it "if there is none", and reads again | looks first; the pair is made only if there is none, outside the lock, and the one that is there wins. **No caller can see the difference**: SQLite throws the new pair away and answers with the first |
| `load_content_kem_private_halves` | the pair, its private halves opened with the content key | the same |
| `put_at_rest_grant` | the grant, if there is none | one, or no write |
| `stamp_at_rest_grant` | names the row of a grant that has this wrapped key and no row yet | the look; one, or no write |
| `put_disclosure_seal` | the grant for this device, if there is none; the seal, if there is none **or its sealed bytes are not held any more** (new in v63.8.0) | one: `BLOB_GRANT`, `SEAL`, `SEAL_AT`, and the old `SEAL_AT` goes |
| `disclosure_seal_of` | the sealed address of a digest | `SEAL` |
| `disclosure_seal_rows_at` | the rows at a sealed address, by row id, not each once | `SEAL_AT` under the address; sorted |
| `list_disclosure_seals` | all, by row id and digest | `SEAL`, all; sorted |
| `get_at_rest_grant`, `get_at_rest_grant_row` | one grant | `BLOB_GRANT` |
| `list_at_rest_grant_recipients` | who has a grant, but for this device, in order | `BLOB_GRANT` under the blob; sorted |
| `blob_provenance` | author, scope and group of the row, and the community of its epoch | `BLOB`, `BLOB_EPOCH` |
| `blob_associations` | the rooms of a blob, in order | `BLOB_ROOM` under the blob; sorted |
| `replace_at_rest_grant` | writes or replaces the grant. The time of the first stays | one, the same |

- None of these has bytes. A cut leaves each done or not done, and the same call mends it. One case is as in SQLite: the bytes of
  sealed private words are written before their seal, by two calls. A cut between them leaves a blob that nothing opens.
  The next call seals the words again under another key.
- A value with the content key is held in memory that is wiped. No error quotes a value.
- `list_disclosure_seals` reads all seals at each call, as SQLite does. One fact is read in 1.3 us (ran).

### New in v63.8.0

| function | SQLite | here |
|---|---|---|
| `held_blob_is_a_disclosure` | the bytes of a blob kept inline that begins as a disclosure does | two bytes of the piece, and all of it only if they fit. Its body is in `blobs.rs`, called from `rest.rs` |
| `blob_first_seen_ms` | when the blob was first held, by the **system's** clock | the same by the **host's** clock, as every other time here. They differ only where a host or a test moves its clock |
| `stream_producer` | the producer of the head with the largest tree size | the first `STREAM_HEAD` |

### Written beside these

`load_or_init_content_master_row`, `get_blob_range`, `delete_blob_unless_claimed`, `trace_blob_held`, `store_trace_blob` and
`discard_trace_blob`: the functions above, the doors for Edge or the trace door need them. **The others stay "not yet".**

## 7. The doors for Edge

- Read: nothing in `piece_doors.rs` has to change, but the third arm that is there already.
- Ran: its 20 tests pass on SQLite in this checkout, built with `sqlite test-anchor ceg`.
- **Finding a digest's place.** `begin_blob`, `finish` and `put_file_chunk` each read the whole manifest, parse it and check
  it against the stream's head, by `manifest_of_stream` in `src/ask/chunks.rs`. The rule behind it is the Kernel's
  K43: a list that is not checked is not shown. `DAG_OF_CHUNK` with (chunk, manifest) gives the places in one step.
  But the door may use it only if it knows that this manifest was checked against this head. That is a change in `src/ask`, so
  it belongs to step 3. **The facts are ready for it from now on.**
- **Two files of the same bytes** have one manifest and two streams. Up to v63.8.0 the second stream got no link. Since v63.9.0
  (V320) the stream is part of the key, there and here. The test `here_already` holds it.

**A measurement for the store's owners** (ran; optimised). All facts are new:

| facts in one `change` | time |
|---|---|
| 5,000 | 31 ms |
| 10,000 | 125 ms |
| 20,000 | 417 ms |
| 40,000 | 2,644 ms |
| 40,000, in changes of 4,000 | 272 ms |

The cause: `change_or_make_room` compares each key with all later ones to find a key that is there twice
(`ceg-store/src/log/mod.rs:548`). `wipe_facts` looks through all replaced facts in the same way (read). A manifest writes
two facts for each chunk, so 2,048 chunks (1 GiB) take 17 ms (ran). A manifest is at most 1 MiB by default, so I
estimate that 10,000 chunks and some hundred ms are the most today. 

**The store has repaired it** (B14). A manifest's facts are one `change`, all or nothing, and there is no marker.

## 7a. What a store takes on disk

`Engine::store_space` (CIRISPersist#1319) answers a `StoreFootprint`. Here it is the sum of the lengths of the store's files. The body
is in `src/store/ceg/footprint.rs`.

| field | SQLite | here |
|---|---|---|
| `database_bytes` | the database file | **all files of the store**: the segments of both logs, the index, the pieces of bytes, the lock and small notes |
| `wal_bytes`, `shm_bytes` | the `-wal` and `-shm` files | 0. There are none: the log is the store itself |
| `temp_bytes` | 0 in this reading | 0. The store has no temporary files |
| `total_bytes` | their sum | the same as `database_bytes` |
| `free_inside_bytes` | pages that deletes freed; the next writes use them | **0, and it means "not known", not "none"** |

- **Why "free inside" is not known.** An erased text and a replaced fact leave their room in the log until the segment is tidied. The next
  writes do not use it. `Store::usage` and `usage_facts` know how much it is, but they read whole segments and changes wait for
  them. The room free in the index's file is not known either. And no function of the backend tidies yet
  (`vacuum_substrate` and `maintain` say "not yet"). The bytes of a blob that is deleted are not in this: their file goes at once.
- **How soon a put shows.** When it returns: the log or the piece is written before. A piece that is under way counts with what is written
  of it. Nothing waits for a sync or for a flush of the index.
- **The index grows in steps** (ran, 200,000 facts put by thousands): mostly by some 100 KB, and now and then by a third or more of itself at once: 2.4 to
  4.5 MB, 5.1 to 8.5, 10.5 to 17, 20.9 to 33.6, and hardly at all from 35.7 MB on until the end. A step can come at any put, not only at a flush. So a host that holds the growth
  against what it put sees at least the bytes it put, and sometimes one step more. It should compare over many rows and not over one.
- **What it costs** (ran, a build that is not optimised): the first call after an open asks for the length of every piece's file, 0.12 s for
  100,000 pieces with the system's cache warm. Every later call asks for the few files beside them, 0.05 to 0.09 ms with 70 of them. That is
  as many segments as about 1,000,000 rows of 4 KB fill (reckoned from 64 MB for each). No log is read.
- **How the pieces are counted.** The layer of files says each write, cut and delete under `bytes/`, and the count of that folder follows. The
  first count of a folder takes no lock while it walks. If somebody changed the folder meanwhile, the number is given and
  not kept, and the next call counts that folder again. No lock of the store or of the backend is taken.
- **A store "in memory"** is a folder among the system's temporary files, and says what that takes. SQLite says 0.
- **Rows that are taken away:** the bytes of a withdrawn file are gone from the number at once. SQLite's file stays as large, and its "free inside"
  rises by as much. Ran on both: `tests/store_space.rs`.

**What the store would have to give for "free inside":** `Store::reclaimable() -> Result<u64>`, the bytes that tidying would give back, kept
as a running sum with the index and answered without a look into a segment. Each commit knows what it adds: the length of a body that it
erases, of a fact's record that it replaces or deletes. A tidying takes off what it gave back.

**What rows take: `Engine::storage_summary`, `total_disk_bytes`.** Edge holds its limit for strangers against this number. On the new store
it is the same as `store_space().total_bytes`, for the log is the content itself. On SQLite the two differ: `store_space` has the `-wal` too, which
holds a page once for each commit that touched it. `storage_summary_with_table_bytes` says the same here.

| field | here |
|---|---|
| `total_disk_bytes` | the lengths of all files of the store. In it are two things that are no content: the free pages of the index, and a piece that was begun and is not finished. The store cannot tell the first cheaply, and the second is seldom there |
| `footprint` | as `store_space` |
| `tables` | empty: this store has no tables |
| `trace_events`, `trace_llm_calls`, `detection_events`, `audit_log`, `edge_outbound_queue`, `federation_keys` | as a table that is not there: 0 rows, 0 bytes, no times. **It says nothing of what is held**: the store has keys, and `federation_keys` says 0 |
| `bytes_measurable` | false: nothing is told for each table |
| `dark_bytes` | the whole, as from SQLite's cheap summary, which says itself that it means nothing where the field above is false |

In this repository only the tests of `src/retention` call the two, and Python has no door for them (read).

**How much 160 rows of 80 new keys take** (ran: a key's record and its own occurrence, 789,760 bytes, through `put_edition2_statement`):

| store | grew by |
|---|---|
| SQLite, new | 1,630,208 |
| the new store, new, ten times in another order each | 1,576,064 to 1,596,544 |
| the new store with 5 to 1,200 rows in it already, 15 sizes | 1,109,120 to 1,584,256 |

The rows with their facts take about 1.31 to 1.4 times their bytes in the logs, and the rest is the index, whose file grows in steps. In a store of up to 12,000 rows,
75 times 160 chat rows of 643 KB were put (ran). 71 times it grew by 1.3 to 2.2 times the bytes put. The four others were steps of the index:

| at about | the index | grew by, times the bytes put |
|---|---|---|
| 500 rows | 1.2 to 2.2 MB | 2.9 |
| 1,800 rows | 2.6 to 4.3 MB | 4.0 |
| 4,700 rows | 5.2 to 8.5 MB | 6.5 |
| 10,800 rows | 10.5 to 16.9 MB | 11.4 |

So the number is about right over a new store or over many rows, and can be far too large over a few rows in a large store.

## 7b. The slot of a blob, and the symbols that a host seals

**May the bytes be served: `fold_slot_rows`, `fold_slot_held`.**

- **The way:** `Engine::check_bytes_concluded` (`src/engine.rs:4556`, private) asks `fold::bytes_servable`, and that asks the two.
- **No door leads here in v63.8.0** (read). `check_bytes_concluded` has no caller, and `hold_bytes`, `release_bytes` and `fold_plane_of`, which could
  write a record in a slot `blob:<hash>`, have none either. `bytes_servable` is public. The test writes its records with `hold_bytes` and
  `release_bytes`: it shows that the two reads answer as SQLite's do, and nothing about what a node does.
- **Here:** both walk over the records in `FOLD` and compare the slot in the value. There is no second space: only genesis bundles and the
  accord's rows have a record.

| read | a wrong "none" | so |
|---|---|---|
| `fold_slot_held` | "no row is held": **the bytes are served** | it lets through, and is counted so |
| `fold_slot_rows` | "none is concluded": the next question is `fold_slot_held`, and at worst the bytes are kept back | it holds back. This rests on that one caller |
| a damaged record, in either | it cannot be told whose slot it is of | an error, for every blob |

**The symbols: `put_scope_blob`, `get_scope_blob`** (`federation_scope_blobs`), two doors of `Engine`. A host seals a piece of a record itself and
keeps it here by the record's id and a number. Nothing in this repository calls the doors (read), and no test did.

| space | key | value |
|---|---|---|
| `SCOPE_BLOB` | the record's id, the symbol's number in 2 bytes | nonce, tag, epoch, when it came, then the sealed bytes |

- It is one fact and not a piece: an open removes every piece without a row in `BLOB`. A symbol is a part of a file and small. A host that puts very
  large ones makes the log of facts large.
- The first one stays. An epoch beyond `i64` is refused with SQLite's words. The room is not kept, as in SQLite.
- **A decided difference:** SQLite writes the time of every read (`last_accessed_at`), and here a read writes nothing. Nothing can see it, for no
  door leads to `evict_scope_blobs` in v63.8.0. **Whoever writes that function needs the time of the last read and has to know that it is not
  there.** Only the time when the symbol came is kept.
- Where facts were lost, "none" is counted as a hint: the host fetches it again.

Ran, on both stores: `tests/slots_and_symbols.rs`; the symbols also in the 1,000 steps. For the new store: a damaged record, lost facts.

**Fountain content** is refused by name on this store (decided by the lead). In v63.8.0 its functions are called only by doors that a host calls, in
Rust and in Python (read).

## 8. Where SQLite's answer looks odd

I give the same answer in each case.

1. Two public files with the same bytes: section 7.
2. `delete_blob_unless_claimed` never finds a claim: section 5.
3. `store_planned_dag` writes its rows with the scope `federation` and the tier `plaintext`, the table's defaults, whatever
   the file's room is. A chunk that comes later as a row of its own has the room's scope.
4. The first write of a blob decides its scope, tier, author and group. A later one with others changes nothing and says
   nothing.
5. Links, places, grants and seals stay when a blob is deleted. (`local_blob_received` goes, by `ON DELETE CASCADE` in V316. An
   earlier form of this text said that it stays. The part "rows" found that.)
6. `delete_blob` of a root removes the rooms of the root only, and not those of its children.

## 9. What is left for later

- **Withdrawals under lost facts**, three (section 4a): a file kept as one blob whose row is lost; a chunk or manifest whose row or
  whose links are lost; sealed words whose `SEAL` is lost. The withdrawal is held, so a repair of the facts can ask for the
  cut again.
- **A lost head of a stream while its manifest is held** (section 4a): `put_manifest` in `src/ask/chunks.rs` would have to take the head in too. Step 3.
- **A damaged piece:** it is held and every read of it is an error. The repair is to fetch it again and put it.
- **A digest's place without the whole manifest** (section 7): step 3, in `src/ask`. The facts `DAG_OF_CHUNK` are written.
- `discard_trace_blob` beside a statement that is put, at each step of section 5: read, no test.
- **"Free inside"** of section 7a: it needs a call of the store.
- **An eviction of sealed symbols** (section 7b), if a door for it ever comes.

## 11. What is run and what is read

**Written:** the 41 functions of section 6 and the six beside them. The others say "not yet". `store_planned_chunk_batch` says it for
a stream key and for an epoch that must be the present one.

**Ran** (Linux, one machine, on v63.8.0 and the store at 7b1f6606):

- 1,000 random steps beside SQLite in four runs, the store closed and opened every 40 steps. After each step every read of
  section 6 and the rows of eight tables are compared, but for the times. **On the tag it failed first**: it found the change of
  `put_disclosure_seal`. Before, it had found a mistake of mine and one of the part "rows".
- What a cut leaves of a write and of a delete, made by hand: the piece alone, and the note with the piece. **No power
  cut was simulated**: the backend's files are the system's, and the store's own tests cut the store.
- Damage in the key and in the value of a row's record; a damaged and a missing piece; a file without a record; a takedown of
  each; writes beside deletes from six threads; eight callers for the first content key; no text in any key.
- About 40 breaks of the code, each caught by the test that is for it. (31 of them on 63.6.2.)
- **On the real backend, with part S's f0667811 merged:** the library and 48 test files that touch bytes, takedowns or seals: 1,616
  tests pass and 27 failed. 19 ask for SQLite by name, test SQLite itself, or read its tables; 3 compare `Past` in "rows"; one is
  `ask_room_rows::walk`; two stop at `first_row_stating` ("rows"), one at `insert_trace_events_batch`. The last one asked for
  `stamp_at_rest_grant`, which is written since.
- **Before that, at ac485074:** the library and the 33 test files of this group. 1,422 tests pass, `piece_doors` and
  `takedown_chunked` whole. 23 fail: 19 ask for SQLite by name, test SQLite itself, or stop at a function that is not written;
  three compare `Past` in "rows" with the tag; one is `ask_room_rows::walk`, which passes on SQLite and reads no blob.
- A damaged value of each space; a panic in a write and in a delete; eight callers for the first key pair, and that no private half lies in
  a file in plain. 13 breaks more, each caught.
- Clippy with warnings as errors, tests included.

**Not run then:** the whole suite. **Only read:** the look of `discard_trace_blob` beside a put, and what the host's doors say of a damaged
piece.
