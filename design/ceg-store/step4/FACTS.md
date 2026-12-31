# Step 4: what becomes of the lines of the old store

For each table of the old store that becomes facts of the new one: the spaces, and what was looked at. The code is `src/store/ceg/moved/`, one file for each part of step 2,
because there the encoders are: a second encoding of one thing would one day be another one. The mover (`src/store/moving/over.rs`) loops over all of it.

## The form

- **`src/store/moving/facts.rs`.** One `Table` for each table: its name, its `SELECT`, the columns that name a line to the host, one function from a line to its facts, and one for the bytes that it
  carries, where it has some.
- **What a line does not say by itself is a column of the `SELECT`:** a count of the lines before it is a `row_number()`, a look into another table an `EXISTS`. A fact for the whole table (the newest place, for
  example) is a `Table` of its own whose `SELECT` gives one line, or none.
- A line gives all its facts or none. So of one that the host leaves out nothing is written.
- A line that does not read is an error that names the column, never a default, and it quotes nothing.
- A column that no fact has is in the part's list `LEFT_OUT` with its reason. A test changes each column of each table alone and compares with that list, so a column that a later migration brings
  turns it red.
- **The names of the lines hold no text:** they are hashes, row numbers and counts, for the host writes them into its log.
- The mover looks whether bytes are those of their hash. A part only hands them over.

## The tests

For each part: SQLite's own doors write lines into every table of it, with each column that can be empty once set and once empty. Then

1. every read of the part gives the same answer on both stores;
2. the facts are, byte for byte, those that the new store's own doors write for the same calls, but for what the clock gives;
3. each column counts or is in the list, and a value of another kind is an error in every column that counts;
4. each text that has a form (a time, JSON, hex, one word of several) is an error where it is wrong;
5. no text of a person is in a key or in the name of a line;
6. the edges of the list below.

For all of them together (`src/store/moving/tests.rs`), on one store with something in every table:

- **in every space there is, one fact is taken out of the copy, one is changed, and one is there too many: the comparison stops at each.** It loops over `spaces.rs`, so a new space without a fact in this test
  turns it red;
- the same with the bytes of a blob;
- every table of the class `Facts` has its part, and no other table has one;
- **every read that the new store answers is asked of both stores before the change, or is in a list with its reason** (`answers.rs`; MOVE.md, section 3).

## The list

| table | spaces | what was looked at |
|---|---|---|
| `federation_blobs` | `BLOB`, and the bytes | a blob kept elsewhere has none; first held keeps its time. Not carried over: the two counters of reads, and two columns that nothing writes |
| `federation_blob_associations` | `BLOB_ROOM` | no group. No read is left on either store |
| `federation_community_blob_epoch` | `BLOB_EPOCH` | the mark of an eviction has no place in the new store and is not carried over: without it a key can only be kept for too long |
| `federation_dag_chunks` | `DAG_CHUNK`, `DAG_OF_CHUNK`, `DAG_OF_STREAM` | one manifest under two streams (V320) |
| `federation_manifest_children` | `ROOT_CHILD`, `CHILD_ROOT` | no door of the new store writes them yet; its delete takes them along |
| `federation_streams` | `STREAM` | an abandoned one stays so |
| `federation_stream_chunks` | `STREAM_CHUNK`, `STREAM_OF_CHUNK` | a place whose blob is gone stays |
| `federation_stream_epoch_counts` | `STREAM_COUNT` | |
| `federation_stream_sth` | `STREAM_HEAD` | the newest comes first |
| `federation_blob_key_grants` | `BLOB_GRANT` | with and without a grant row; the blob is gone |
| `federation_content_master` | `CONTENT_MASTER` | both kinds; its value is wiped from memory. **None is made by the move** |
| `federation_content_kem_identity` | `CONTENT_KEM` | the private halves are copied sealed and not opened |
| `disclosure_seals` | `SEAL`, `SEAL_AT` | two seals at one address |
| `file_tree_cache` | `TREE_CACHE` | |
| `ceg_fold_state` with `ceg_fold_reads` | `FOLD` | what the row read is in the row's fact. A line of `ceg_fold_reads` without its row is an error |
| `federation_keys` | `KEYS`, the newest place | edition 2 only; a key of an earlier one stops the move. The columns that the door of edition 2 never sets are not carried over |
| `federation_revocations` | `REVOCATIONS`, both keys, the newest place | two of one instant keep their order; a time after the year 9999 moves with its text |
| `accord_active_halt` | `HALTS`, two copies with a number that says which is newer | the text of the latch as it is, in the form of any release; a line with an empty halt and a latch moves too, or a halt that lapsed would stand again; `set_at` is carried over |
| `local_removal_acks` | `REMOVAL_ACKS` | |
| `announced_peers` | `PEERS`, the number of the last note | two of one time keep their order |
| `transport_destinations` | `ROUTES`, both numbers | retired ones; a signed one stops the move |
| `ceg_accord_rescan` | **`ACCORD_RESCAN`, new** | with its three functions, which were "not yet": the first skip of a feed stays, 4,096 feeds at the most, as on SQLite |
| `ceg_roster_proposals` | **`ROSTER_PROPOSALS`, new** | with its three functions; no door of the new store makes one |
| `purge_executions` | `PURGE_NOTICES`, `PURGE_ORDER` | finished or not; two of one microsecond; the word `last`; the word `cut` for a withdrawal whose bytes can lie there still. **That a host asked for the end of a purge has no record in SQLite, and none is made up:** with it a sweep deletes |
| `purge_tombstones` | `TOMBSTONES`, `TOMBSTONED` | two with one ordinal keep their order; a tombstone under another notice |
| `purge_row_stubs` | `ROW_STUBS` | for a row that was never held |
| `federation_attestations` | `ATTESTATIONS` | hard cases only; any other line stops the move. The same case by another key |
| `ceg_dial_hints` | `DIAL_HINTS` | a line whose body names another node, or another time, is an error |
| `blackhole_rules` | `BLACKHOLE` | without an end; the hits |
| `local_agent_records` | `AGENT_NOTES`, `AGENT_NOTES_NAMED`, `AGENT_NOTES_GIVEN` | given to nobody yet. The name's key is SQLite's own column, so no master is needed |
| `local_agent_record_views` | `AGENT_VIEWS`, `AGENT_BESIDE` | version -1, "another agent forgot it" |
| `local_agent_record_origins`, `local_agent_record_feed` | `AGENT_ORIGIN`, `AGENT_FEED` | the cursor finds the same place |
| `cirisgraph_nodes`, `cirisgraph_edges` | `GRAPH_NODES`, `GRAPH_EDGES`, `GRAPH_EDGES_AT` | their keys are made with the content master: with rows and without a master the move says so and does not begin. `consolidation_level`, which only telemetry's own SQL read, is not carried over |
| `local_blob_received` | `BLOBS_RECEIVED` | |
| `local_root_edges_carried` | `ROOT_EDGES` | nothing else writes this space |
| `local_voice_proofs` | `VOICE_PROOF` | under whatever rules: who asks names today's |
| receipts merged into `ceg_statements` | `RECEIPTS` | not a table: the mover puts them with the statement, where `admitted_us` is not `first_held_us` |

These are all tables of the class `Facts` (`src/store/moving/tables.rs`). Two that were there went into the class "of an earlier form" with 63.10.0, which reads neither any more: `federation_scope_blobs` (a
host's own sealed pieces; the host says whether they are deleted or kept) and `federation_community_dek_epoch` (numbers only).
