A question that only asks whether bytes are held counts no use (#1389, step 3)

**For the reviewer, first**

- *What changes for a node:* the gates for a chunk of a file, the listings of files and of manifests, and three smaller questions write nothing any more. So they wait for no writer, and no writer waits for them. The answers are the same.
- *What could go wrong:* the new reads say something else than the old ones. So a test asks both of the same blob: never held, held, being written, gone with the row left, cut by a withdrawal.
- *What nobody loses:* the count (`access_count`, `last_accessed_at`) moves less. It was read for one thing, the order in which blobs are thrown out (`sweep_candidates`), and that function has no caller in this repository.
- *Tested:* on SQLite and Postgres, with planted mistakes. *Only read:* that nobody decides by the count, and which questions still count.

This pull request stands on #1412 (part A) and shows its own four commits. When that is merged, its base becomes `main`.

**What was wrong**

A store counts each use of a blob in the blob's row. `get_blob` and `has_blob` do it: on SQLite in a transaction on the one connection that writes, on Postgres with an UPDATE. A gate for a chunk reads the file's manifest, and read it with `get_blob`. So each gate was a write: it waited for every chunk being stored, and one gate waited for another. `owed_files` and `file_holdings` asked `has_blob` of every chunk of a file, one write for each.

**What changes**

- `BlobStorage::chunk_manifest(sha)`: the chunk list held there, and nothing is counted. The gates use it (through the file's manifest), and `blob_len`.
- `BlobStorage::holds_blob(sha)`: what `has_blob` says, and nothing is counted. `owed_files`, `file_holdings`, `build_blobs_missing`, `build_blobs_held`, `ask::blobs::has` and `own_copy_after_withdrawal` use it.
- Where the bytes go to the host, a use is counted as before: `file_manifest`, `read_file`, `file_bytes`.
- Both new reads are facts beside the rows by part A's rule: a kept reading of who sits in a room that asked one is not kept.

**Who gains**

A node that keeps its store in a file, and one on Postgres. A store in memory has one connection for reads and writes: there a gate writes less and still waits its turn. The time this saves was not measured here.

**What still counts, and why it is left**

Each of these asks `has_blob` and then acts on the answer: it stores, records, signs or cuts. Whether such an act may stand on a read beside the writer is a question of its own.

| where | what follows |
|---|---|
| `ask/blobs.rs` 486, `ask/chunks.rs` 823 and 991, `ask/disclosures.rs` 296 and 329, `ask/content_grants.rs` 841 and 875, `federation/trace_blob_floor.rs` 129, `ingest.rs` 1180 and 1198 (`trace_blob_held`) | bytes are stored, or it is recorded that they came again |
| `ask/blobs.rs` 1141 and 2340, `ask/chunks.rs` 2024 and 2032, `ask/disclosures.rs` 1507, `ask/steward.rs` 579 | bytes are cut |
| `ask/takedown.rs` 1629 | the end of a takedown says whom the bytes were kept for |
| `ask/blobs.rs` 2800 (`own_manifest_here`) and 2871 (`manifest_blob_not_held`) | the node signs its `here` or its `none` |

**What a caller must know**

- `BlobStorage` has two new methods. Both have a default (`get_blob`, `has_blob`), so a store of one's own still builds, and still counts until it writes its own.
- A host that reads `access_count` itself sees it move less: a gate and a listing leave it as it was.
- No new table and no migration.

**What was run**

@@RUN@@

**Planted mistakes.** 13, one at a time, on SQLite and Postgres 16. @@LINE@@ `gate`, `length`, `holdings`, `owed`, `listing`, `has`, `own_copy`: the question counts again. `given`, `read`: the use by the host is not counted. `says_sqlite`, `says_postgres`: `holds_blob` always says yes. `fact_holds`, `fact_manifest`: the read is not noted as a fact. One spot has no plant: in the listing of manifests, the second look, for a row whose reading names another digest than its payload.

**Not run:** macOS, Windows, iOS, the wheels.
