# Part "blobs": bytes, streams and chunks, and what seals them

This is the map before the code. It says what SQLite does in Persist 63.6.2 and what each function becomes in the
new store. It covers `src/store/ceg/blobs.rs` and `src/store/ceg/sealed.rs` (step 2 of `ceg-store/PLAN.md`).

**How to read a claim.** "Read" means read in the code and not run. "Ran" means that a program or a test showed it. A
claim without a mark is read. Line numbers are of commit 13ada93c. `sqlite.rs` is `src/store/sqlite.rs`.

## In short

- **Nobody reads the counters of blob reads.** One function reads them, `sweep_candidates`, and nothing in this
  repository calls it. No eviction and no limit hangs on them. The lead has decided: no such counter, if Edge does not call it (section 2).
- **Only this part removes a piece.** No function of the part "erase" deletes bytes. The callers in `src/ask` write
  the tombstone first and then call `delete_blob`.
- **The cleaning at an open can delete good bytes after damage.** If the record of a blob's row is damaged and the
  index is made again, the good piece looks like one without a row. So a delete leaves a note, and only a piece with a
  note is removed always (section 4). The lead has decided it so.
- **A writer of tombstones for bytes must hold this part's lock.** Without it a blob can stay after its takedown
  (section 3). That is for the part "erase".
- **`discard_trace_blob` has a safe order**, and nothing is needed from the store for it (section 5).
- **The guard of `delete_blob_unless_claimed` never finds a claim today.** No code writes the row it looks for.
- **`Store::change` is slow for many facts at once.** Its time grows with the square of their number (ran, section 7).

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
| `DAG_CHUNK` | manifest, seq | chunk, stream | `federation_dag_chunks` |
| `DAG_OF_CHUNK` | chunk, manifest, seq | nothing | its index by chunk |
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
| `SEAL` | digest | sealed address, row, made at | `disclosure_seals` |
| `SEAL_AT` | sealed address, digest | row | its index by address |
| `TREE_CACHE` | sha | row, own, size, last served | `file_tree_cache` |
| `RECORDS_LOST` | one zero byte | what an open told of loss in the facts. No open removes a piece without a note then (section 4). Other parts read it too | none |

- **No key of these 20 holds anything but hashes, numbers, or one zero byte.** What a producer or a person typed is hashed.
- `STREAM_HEAD` counts down, so the newest head is the first key and one step finds it. The store reads keys upward only.
- A stream id is a text that its producer chooses. That is why it is hashed in a key.
- A list that SQLite gives in order of a text (stream id, row id) is sorted here after it is read.
- `local_blob_received` belongs to the part "rows". A delete of a blob takes its entries away here, in the same `change`.

**What lies in plain in the store's files:**

| thing | in SQLite's file | here |
|---|---|---|
| the key that seals content on this device, software kind | **in plain**, base64 (`master_key_b64`) | the same bytes, **in plain**, in a fact's value |
| the same, hardware kind | not there. Only the word "hardware" and a description | the same |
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
- `sweep_candidates` is a public function of the SQLite type. **I cannot see whether CIRISEdge or the host calls it.**
- The eviction that runs (`ask::tree_cache::evict`) uses `last_served_min` of `file_tree_cache`. That is another number,
  written by `tree_cache_touch`. I keep it exactly.
- `evict_scope_blobs` does decide by an exact time of reading, but in a third table, `federation_scope_blobs`. No test with
  an address reaches the four functions of that table. **Whoever writes them must keep that time exactly.**

**Proposal:** no counter, in memory or in a fact. The plan had them in memory and written now and then. That would be code
that nothing reads and no test can check. `has_blob` is then one look into the index.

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
| in a delete, after that | no row, a note, the piece | **the open**, before the store answers anything. The callers ask `has_blob` first, hear "no" and never call `delete_blob` again, so no later call mends it |
| while a piece is removed | the store's own case | the store's open finishes it |

**What the open does:**

1. For each note: if the blob has no row, remove the piece. If it has one again, it stays. Then delete the note.
2. For each piece without a row and without a note: remove it, **unless the fact "records lost" is there**
   (space `RECORDS_LOST`, key one zero byte, value what the open told). An open that tells of any damage or loss in the facts writes that fact before it
   does anything else. Nothing clears it in step 2. A later repair does.

Its log line says how many loose pieces it removed, how many noted ones, and how many it kept because of that fact.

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
  `takedown_unauthorised`: no tombstone, nothing deleted, nothing withheld (`takedown_of`, `src/ask/seats.rs:2106`). One
  that cites the hidden member is carried out and reaches that only. A steward's purge names blobs by their digests, and it
  takes away exactly those, after its 72 hours. A withdrawal of the row takes them all. I give the same answers. An earlier
  form of this text said that a takedown takes the manifest. That was read, and it was wrong.
- **The links are lost and the rows are there.** A chunk's digest is in two facts, `STREAM_CHUNK` and `DAG_CHUNK`, so both must
  be lost before a withdrawal misses it. The manifest's own digest is in `DAG_OF_STREAM` alone. If that is lost, the
  manifest stays, and with it every chunk that has no `STREAM_CHUNK`.
- **The other way round:** a chunk that two files share is kept because `STREAM_OF_CHUNK` names the other one. If that fact is
  lost, a withdrawal of the first file deletes bytes of the second.

**The rule I propose, without a change in `src/ask`.** `has_blob` says yes also where the row is missing, if the store knows
the piece **and** a tombstone for bytes names it. Then the takedown's own steps go on: it hears "yes", waits its window, asks
again and calls `delete_blob`, which removes the piece. Nobody is served such a blob, for `get_blob` still gives nothing and the
tombstone withholds it. It costs one look more, and only where the row is missing. This closes L2 for the second line.

**L3 needed the store.** Ran, before the repair: a store with one piece, its log of facts deleted, opened with
`begin_lost_anew`. `has_piece` said no, `remove_piece` said "it was not held", and **the bytes were still in the file**. The
store's part B has repaired `remove_piece` (B15): it frees the file of that hash also without a record. My delete asks it
only for a piece that the store knows, and changes when that commit is here.

**The two lines of withdrawals stay open in step 2.** No tombstone is written there, so `has_blob` has nothing to go by. The
withdrawal itself is a statement and stays held. So a repair that makes the facts again can ask for the cut again.

**A lost log whole** does not make every piece look loose: the store then knows no piece at all. An open removes nothing, and no
file is found by anybody. It is the loss of a part of the log that makes good pieces look loose.

## 4b. Where "there is none" would harm

In the state "records lost" a read that finds no fact cannot tell "never there" from "lost". For this part (all read):

| place | what a lost fact says | the harm | what it is to do |
|---|---|---|---|
| the look for a takedown before a write | not taken down | **bytes that were taken down are kept and served** | the error that names the loss |
| `has_blob` for want of a row | not held | **a withdrawal or a takedown leaves the bytes** (section 4a). To a puller it only means that it fetches again | the error |
| loose pieces at an open | nobody's | **the owner's files are deleted** | nothing is removed |
| `blob_received_under` (part "rows") | read over every row | the blob is offered wider than it came | the part "rows" calls the helper |
| `load_or_init_content_master_row` | no key yet | **a new key is made over the lost one, and all that was sealed under the old one is lost for good** | the error, and never a new key |
| `stream_positions_of_chunk`, `dag_manifests_of_chunk` before a cut | no other file has this chunk | bytes of a second file are deleted | the error |
| the children of a root in `delete_blob` | no other root has the child | the same | the error |
| `get_at_rest_grant`, `disclosure_seal_of` | not sealed for you | the words are sealed a second time; nothing leaks | "none" is right |
| links and heads of streams, the file-tree cache | not here | it is fetched again | "none" is right |

**Built** with part S's helper, `Stop` everywhere, each call seen to fail when it is taken out: the look before the three writes,
`has_blob`, `dag_manifests_of_chunk`, `stream_positions_of_chunk`, and the content key. The children of a root have no call yet:
nothing writes a child, so a delete finds none. Whoever writes `store_planned_seal` adds it.

What `Stop` costs here: **a store in this state takes no new bytes and fetches none**, and a blob that it has just deleted answers
with the error and not with "no". What `GoOn` would risk: at the look before a write, that bytes come back that were taken
down; at `has_blob`, that a withdrawal leaves bytes; at the content key, that all sealed content is lost for good.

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
- **A piece that is damaged or gone while its row is there** has no like in SQLite. (In the store such a piece is held:
  `put_piece` answers "held already" and mends nothing. `remove_piece` and then `put_piece` mends it.) The read gives an error and `has_blob`
  says "yes". **So such a blob cannot be taken again, because the node says it has it.** See "For the lead", no. 3.

### Streams and links

| function | SQLite | here |
|---|---|---|
| `stream_chunks` | in one view: the stream's row, its places whose blob is held, the largest tree size | `STREAM`; `STREAM_CHUNK` under the stream; `BLOB` for each; the first key of `STREAM_HEAD` |
| `stream_chunk_at` | one place, only if its blob is held | one `STREAM_CHUNK`, one `BLOB` |
| `stream_positions_of_chunk` | places of the chunk if its blob is held, by stream id and number | `BLOB`, then `STREAM_OF_CHUNK` under the chunk; sorted here |
| `dag_chunks_of_manifest` | number and chunk, by number | `DAG_CHUNK` under the manifest |
| `dag_manifests_of_chunk` | manifests that name it, and roots that have it as a child, each once | `DAG_OF_CHUNK` and `CHILD_ROOT` under the chunk; sorted |
| `dag_streams_naming` | the streams of the links that name it as a chunk or as the manifest | `DAG_OF_CHUNK`, then the `DAG_CHUNK` of each; and `DAG_CHUNK` under it as a manifest |
| `stream_manifests` | manifests with a link of the stream, held or not, ascending | `DAG_OF_STREAM` under the stream |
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
| `put_disclosure_seal` | the grant for this device, if there is none; the seal, if there is none | one: `BLOB_GRANT`, `SEAL`, `SEAL_AT` |
| `disclosure_seal_of` | the sealed address of a digest | `SEAL` |
| `disclosure_seal_rows_at` | the rows at a sealed address, by row id, not each once | `SEAL_AT` under the address; sorted |
| `list_disclosure_seals` | all, by row id and digest | `SEAL`, all; sorted |
| `get_at_rest_grant`, `get_at_rest_grant_row` | one grant | `BLOB_GRANT` |
| `replace_at_rest_grant` | writes or replaces the grant. The time of the first stays | one, the same |

- None of these has bytes. A cut leaves each done or not done, and the same call mends it. One case is as in SQLite: the bytes of
  sealed private words are written before their seal, by two calls. A cut between them leaves a blob that nothing opens.
  The next call seals the words again under another key.
- A value with the content key is held in memory that is wiped. No error quotes a value.
- `list_disclosure_seals` reads all seals at each call, as SQLite does. One fact is read in 1.3 us (ran).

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
- **The fault with two files of the same bytes** comes out the same: the link (manifest, number) that is there stays, so the
  second stream gets no link and no `DAG_OF_STREAM`. I mark the place in the code. The test `here_already` holds it.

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

**Until that is mended a `change` has at most 4,000 facts** (the lead; one constant in the code). "All or nothing" is kept in
this way: the last part has the rows of the blobs and `DAG_OF_STREAM`. **A link counts only if its `DAG_OF_STREAM` is
there**, in every read and also where "a link that is there stays" is asked. So the links of a write that was cut are as if they
were not there, and the next write goes over them.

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

## 9. What I need

**From the lead, to decide** (1, 2 and 3 are decided as proposed; new ones are in section 4a: the rule for `has_blob`, and
`remove_piece` for a file the store does not know):

1. No counters of reads at all (section 2). Edge or the host may call `sweep_candidates`; Edge's session can say.
2. The note, and what the open does after damage (section 4).
3. A damaged piece. Proposal: the read gives an error in step 2, and we list it. The other way is as with statements: it
   counts as not held, and the next put writes it again. For that `put_piece` would have to replace a damaged
   piece, while today it answers "held already".
4. `change` with many facts (section 7): a set of keys in place of the comparison. It is not urgent.

**From part S:** the 20 spaces of section 1; a field in `CegBackend` for this part's lock; one call in `open_now`, after the
store is open and before anybody has it, with the damage the open told of.

**From the part "rows":** the look "does a held statement other than a custody receipt state this address", to be called with
the lock of statements held; and the order of locks in section 3. For its `note_blob_received` I give `blob_is_held(store, sha)`.

**From the part "erase":** `put_erasure_execution` and `store_purge_execution` hold the lock for bytes around their `change`;
and a function that gives the notices of a tombstone (plane, address), in order, each once. It never calls `remove_piece`: the
order "tombstone, then `delete_blob`" is already in `src/ask`.

## 10. Tests to come

- For each function of section 6, both backends side by side: the first call, the same call again, the call after a delete.
- A batch of chunks with a repair, a conflict, a tombstone and one chunk twice, in one call.
- A cut before and after each step of a write and of a delete, then an open. The bytes are searched in every file.
- Damage in a row's record, the index made again, an open: the piece is still there. Without the check for damage this has to
  fail.
- A tombstone written between the look and the row: it has to wait. Without the lock this has to fail.
- `discard_trace_blob` with a statement put at each step of section 5.
- No text and no secret is in a key: every key of every space of this part is a whole number of hashes and numbers.
- The 20 tests of `piece_doors`, with the twins of part S.

## 11. What is run and what is read

**Written:** the 30 functions of section 6 and the six beside them. The others say "not yet". `store_planned_chunk_batch` says it for
a stream key and for an epoch that must be the present one.

**Ran** (Linux, one machine, on Persist 63.6.2):

- 1,000 random steps beside SQLite in four runs, the store closed and opened every 40 steps. After each step every read of
  section 6 and the rows of nine tables are compared, but for the times. It found two mistakes: entries of
  `local_blob_received` that stayed after a delete, and one of the part "rows".
- What a cut leaves of a write and of a delete, made by hand: the piece alone, and the note with the piece. **No power
  cut was simulated**: the backend's files are the system's, and the store's own tests cut the store.
- Damage in the key and in the value of a row's record, with the index made again; a takedown of a lost row; writes beside
  deletes from six threads; eight callers for the first content key; no text in any key.
- 31 breaks of the code, each caught by the test that is for it. One line that no test missed was taken out.
- On a mirror ("keys", "fold", "rest" and "audit" on SQLite, the others real): `piece_doors` 20 of 20, and 6 of them fail when a
  receiver does not compare the hash; `own_copy`, `takedown_v62`, `takedown_chunked` whole. The 32 test files of this group were
  run once on an earlier state. All that failed there was looked at: tests that ask for SQLite by name, places of the
  mirror itself, and **six tests that open one address twice**, as two nodes over one file. The new store refuses the second.
  With a mirror that shares the open store these six pass.
- The library's own tests with `sqlite test-anchor ceg`: 1,164 pass, 4 are ignored. **The whole suite was not run.**

**Only read:** the look of `discard_trace_blob` beside a put; the costs named "about"; that nobody outside this repository calls
`sweep_candidates`.
