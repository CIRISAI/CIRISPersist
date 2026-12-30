# Step 4: the facts, a list to hand out

For each table of the old store that becomes facts: the space, the part of step 2 that owns it, and the tests wanted. The part writes **one function for each table, "a line of SQLite, as facts"**, beside its own encoder, so that there is one encoding.
It begins when step 2 stands on 63.9.0. The owner of a space is read from the headings of `src/store/ceg/spaces.rs`.

## The form

- **It is in code: `src/store/moving/facts.rs`.** One `Table` for each table: its name, its `SELECT`, the columns that name a line to the host, and one function from a line to its facts (`column(line, "name")?` reads a column). All go into one list, over which the mover and its tests loop.
- **What a line does not say by itself is a column of the `SELECT`:** a count of the lines before it is a `row_number()`, a look into another table an `EXISTS`. A fact for the whole table (the newest place, for example) is a `Table` of its own whose `SELECT` gives one line, or none.
- A line gives all its facts or none. So of one that the host leaves out nothing is written, no order and no way back to it either.
- It gives an error that names the table and the column where a line does not read, and never a default. It never quotes a value.
- It writes nothing. The mover puts the facts of many lines into one `change`.
- A column that is left out is in a list with its reason.

## The tests for each table

1. **Line by line:** rows made by SQLite's own doors, moved, and every read of the part gives the same answer on both stores.
2. **The columns:** a line with every column set, and one with every column that may be `NULL` empty. Each column changed alone changes the facts, or the column is in the list of those left out. This is what finds a column that a later migration brings.
3. **The edges** named below.
4. **A line that does not read** is an error. The plant: a default in its place.
5. No text of a person in a key: the search that the part has already, over the moved facts.
6. **Written by the mover, for every space, by a loop over all of them and not from a list:** a moved store with at least one fact in each space; one fact taken out of the copy, and then one with one byte of its value changed (of its key, where it has no value). The move has to stop at each and name the space. A space without a fact in the test's store fails the test. So it does not matter which reads there still are.

## The list

| table | spaces | part | what to look at |
|---|---|---|---|
| `federation_blobs` | `BLOB` | blobs | the bytes are the mover's; a blob kept elsewhere has none; first held keeps its time |
| `federation_blob_associations` | `BLOB_ROOM` | blobs | no group |
| `federation_community_blob_epoch` | `BLOB_EPOCH` | blobs | evicted or not |
| `federation_dag_chunks` | `DAG_CHUNK`, `DAG_OF_CHUNK`, `DAG_OF_STREAM` | blobs | one manifest under two streams (V320) |
| `federation_manifest_children` | `ROOT_CHILD`, `CHILD_ROOT` | blobs | nothing writes them on the new store yet |
| `federation_streams` | `STREAM` | blobs | abandoned |
| `federation_stream_chunks` | `STREAM_CHUNK`, `STREAM_OF_CHUNK` | blobs | a place whose blob is gone stays |
| `federation_stream_epoch_counts` | `STREAM_COUNT` | blobs | |
| `federation_stream_sth` | `STREAM_HEAD` | blobs | the newest comes first |
| `federation_blob_key_grants` | `BLOB_GRANT` | blobs | with and without a grant row; the blob is gone |
| `federation_content_master` | `CONTENT_MASTER` | blobs | both kinds. The value is wiped from memory. No line: none is made |
| `federation_content_kem_identity` | `CONTENT_KEM` | blobs | the private halves are copied sealed and not opened |
| `disclosure_seals` | `SEAL`, `SEAL_AT` | blobs | two seals at one address |
| `file_tree_cache` | `TREE_CACHE` | blobs | |
| `federation_scope_blobs` | `SCOPE_BLOB` | blobs | the time of the last read is left out |
| `local_blob_received` | `BLOBS_RECEIVED` | rows | |
| `local_root_edges_carried` | `ROOT_EDGES` | rows | nothing else writes this space |
| receipts merged into `ceg_statements` | `RECEIPTS` | rows | the encoder made callable. The mover asks it where `admitted_us` is not `first_held_us` |
| `local_voice_proofs` | the index's proofs | rows | of rules that are not today's |
| `ceg_accord_rescan` | **a new space** | rows | with its three functions, which are "not yet" |
| `ceg_fold_state` with `ceg_fold_reads` | `FOLD` | keys and fold | takes the row's lines of `ceg_fold_reads` too; held since when |
| `federation_keys` | `KEYS`, the last place | keys and fold | edition 2 only; the place in the order of serving |
| `federation_revocations` | `REVOCATIONS`, both keys, the last place | keys and fold | two with one instant keep their order; a time after 9999 |
| `accord_active_halt` | `HALTS`, **two copies** with a number that says which is newer | keys and fold | the text of the latch as it is, in the form of any release, not written anew; a line with an empty halt id and a latch is valid and moves, or a halt that lapsed stands again; no latch; `set_at` is carried over, so not through `set_active_halt`, which takes the time of the call; the number is the same at every run, so not the clock but the microseconds of `set_at`, or 0 where that is no time. A latch that is no JSON does not come here: SQLite's check of the file stops the move before (`Refused::FileDamaged`) |
| `local_removal_acks` | `REMOVAL_ACKS` | keys and fold | |
| `announced_peers` | `PEERS`, the number of the last note | keys and fold | two of one time keep their order |
| `transport_destinations` | `ROUTES`, both numbers | keys and fold | retired ones; a signed one stops the move |
| `ceg_roster_proposals` | **a new space** | keys and fold | with `list_settled_edition2_roster_proposals`, which answers "none" today |
| `purge_executions` | `PURGE_NOTICES`, `last`, `PURGE_ORDER` | erase | finalized or not; two of one microsecond; **worked out in `FACTS-ERASE.md` on `ceg-store/s2-erase`** |
| `purge_tombstones` | `TOMBSTONES`, `TOMBSTONED` | erase | two with one ordinal keep their order of arrival; a tombstone under another notice; **worked out in `FACTS-ERASE.md` on `ceg-store/s2-erase`** |
| `purge_row_stubs` | `ROW_STUBS` | erase | for a row that was never held; **worked out in `FACTS-ERASE.md` on `ceg-store/s2-erase`** |
| `federation_attestations` | `ATTESTATIONS` | agent | hard cases only; the same case by another key |
| `ceg_dial_hints` | `DIAL_HINTS` | agent | |
| `blackhole_rules` | `BLACKHOLE` | agent | without an end; the hits |
| `federation_community_dek_epoch` | `KEEP_EPOCHS` | agent | a line without a number gives no fact |
| `local_agent_records` | `AGENT_NOTES`, `AGENT_NOTES_NAMED`, `AGENT_NOTES_GIVEN` | agent | given to nobody yet |
| `local_agent_record_views` | `AGENT_VIEWS`, `AGENT_BESIDE` | agent | version -1 |
| `local_agent_record_origins`, `local_agent_record_feed` | `AGENT_ORIGIN`, `AGENT_FEED` | agent | the cursor finds the same place after the move |
| `cirisgraph_nodes`, `cirisgraph_edges` | `GRAPH_NODES`, `GRAPH_EDGES`, `GRAPH_EDGES_AT` | agent | needs the content master, given by the mover. Columns of a signature that are not kept: said by name |

All 41 tables of `Class::Facts` and `Class::WithoutPlace` (`src/store/moving/tables.rs`) are above.
