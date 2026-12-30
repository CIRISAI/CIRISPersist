# Part "agent": the notes about an agent's records, and its graph

This began as the map before the code. It says what SQLite does in Persist 63.8.0 with what an agent keeps, and what of it the new
store does in step 2. Sections 1 to 4 and 8 to 10 are the map; 5 to 7 say what is built; 11 to 17 say what was decided and tested. It covers `src/store/ceg/agent_records.rs` and `src/store/ceg/graph.rs`.

## Where this stands (2026-12-30, 5efad9eb on `ceg-store/s2-agent`, in `ceg-store/s2-shell` as a whole)

**Built** in the new store, all of this part's:
- the 16 functions of the notes about an agent's records, and of the graph the 6 that a door asks (sections 5 to 7);
- the 4 functions of the dial hints (`DIAL.md`), and of `DOORS-2.md` the functions that something really reached;
- what a damaged fact does (13), what becomes of a forgetting whose row is gone (14), and the names made anew when the host orders new content keys or brings the old master back, with the fact `NAMES_UNDER_WAY` for an order that was cut (15).

**Tested:**

| what | at | count |
|---|---|---|
| the whole suite on the new store, without `key_walk_needed` | ae7ed425 | 3,256 run, 3,230 passed; the 26 that failed are the 26 of `tests/take-an-address-and-fail.tsv` |
| the planted mistakes, `plants_agent.py` | 7a13f949 | 149 of 149 found in the new store, 13 of 13 in SQLite |
| the test programs that share the agent's scenes, and `ceg_doors_2` | 52f4126e | new store: 96 passed, 2 ignored; SQLite: 86 passed |
| the tests of this part's own files on the new store; those that count or are about a damage were seen to fail without it (17) | 5efad9eb | 51 of 51 |

The whole suite and the planted mistakes have **not** run on 5efad9eb. After 7a13f949 this part changed only tests and this map. Code of the other parts came in by merges, `own_keys.rs` among it.

**Only read, not run:** Postgres; the Python surface; the end of the key that wrote a forgetting; which places swallow an error (`SWALLOWED-DOORS.md`, all of it); a content master of the hardware kind under these functions; and every claim below that has no "ran".

**Left, still "not yet":** of the graph `query_nodes`, `count_nodes`, `count_edges`, `count_nodes_by_type`, `traverse_k_hop` and the soft form of `delete_node`: the Python surface calls them or nobody does (section 2). Of `DOORS-2.md` `get_attestation` and `key_edition`, whose tests are
marked `ignore` on the new store, `list_attestations_referencing`, and `execute_attestation_query` for the tier `local`. Of `ROOM-TRACES.md` the reads that nothing reaches. All others of the store: `NOT-YET-DOORS.md`.

**Open, for the owner:** the three questions at the end of section 11, today's faults in section 10, the forgetting that is withdrawn or purged (14), and what `DOORS-2.md` and `ROOM-TRACES.md` call a fault. **Next:** the planted mistakes on the hash of the second commit, and what of this does not fit v63.9.0.

**How to read a claim.** "Ran" means that a test showed it on SQLite: `tests/ceg_agent_probe.rs` if no other is named.
"Counted" means noted on the mirror (section 3). A claim without a mark is read in the code and not run. The code is that of
the tag `v63.8.0`, as it stands in `ceg-store/s2-shell` at 0139b02. `doors` is `src/engine/agent_doors.rs`, `records` is
`src/ask/agent_records.rs`, `notes` is `src/ask/agent_record_notes.rs`.

## In short

- There are **27** functions, not 28: 16 for the notes, 11 for the graph.
- **22 of them are reached**, all by the same 35 tests. The other 5 are called by the Python surface or by nobody.
- **The notes are not only a read model.** The versions can be worked out again from statements and one key. What this place
  *went by* (the views) and *since when it knows* (the origin) can not. The words "the records that the graph is shown from are
  statements" are true, but the graph also has nodes without a record.
- All 35 tests ask two functions of the group `sealed` too: `load_or_init_content_kem_identity` and
  `load_content_kem_private_halves`. The part "blobs" has written them.
- **Written: the 16 functions of the notes and the 6 of the graph that the doors ask.** The other 5 and the soft delete stay "not yet".
- **Whether the graph is a table that step 5 takes out is not said anywhere I looked.** Section 8 has the line I would draw,
  and what is left if you draw it before the graph.
- The key of a node must be a hash **with a secret of this device**, not a plain hash (section 5).
- Today's Persist: five things that look like faults or gaps, all tried on SQLite (section 10).

## 1. What there is

### The notes, four tables (migration V319)

| table | key | columns |
|---|---|---|
| `local_agent_records` | `row_id`; an index on (`agent`, `name_key`) | `name`, `signer`, `store`, `seen`, `origin`, `granted_to` |
| `local_agent_record_views` | `agent`, `name_key` | `shown`, `graph_version` |
| `local_agent_record_origins` | `agent` | `origin`, `heard_us` |
| `local_agent_record_feed` | `agent` | `admitted_us`, `statement_id` |

### The graph, two tables (V300)

| table | key | columns |
|---|---|---|
| `cirisgraph_nodes` | `node_id`, `scope` | type, attributes (JSON text), version, by, two times, signature, its key, verified; and two nobody of this group reads: `original_content_hash`, `consolidation_level` |
| `cirisgraph_edges` | `edge_id` alone, **without the scope** | two ends, scope, relationship, weight, attributes, time |

`src/telemetry/sqlite.rs` writes and deletes in both tables with SQL of its own (summaries of metrics). It never calls
`GraphService`, and the engine never calls it. So it is no caller here, and it stays with SQLite.

## 2. The functions

All of SQLite's writes are one statement each, but for the two marked. Every function of the notes is called by `records` or by
`doors`, and by nobody else. The Python surface reaches them only through the engine's verbs.

### The notes

| function | SQLite | who calls it | tests |
|---|---|---|---|
| `agent_record_note` | inserts a note; a row that has one keeps it | `records::learn`; `doors` after a version is written | 35 |
| `agent_record_noted` | the note of a row | `records::learn` | 35 |
| `agent_record_versions` | the notes under (agent, name), by row id | `records::read`; `doors` | 35 |
| `agent_records_noted` | all notes of an agent, by row id | `records::all_records`; `doors` (another owner; its own former records) | 35 |
| `agent_record_gone` | **two deletes in one transaction**: the key of the bytes in `federation_blob_key_grants`, and the note. An erasing write | `records::settle`; `doors` | 22 |
| `agent_record_writers` | the distinct (signer, store) of an agent, sorted | `records::is_at_work`; `doors::give_owed` | 35 |
| `agent_records_to_grant` | the notes of a writer whose `granted_to` is not this set, by row id, up to a limit | `doors::give_owed` | 34 |
| `agent_record_granted` | sets `granted_to`; nothing where there is no note | `doors::give` | 35 |
| `agent_record_view` | one view | `doors` | 35 |
| `set_agent_record_view` | writes or deletes a view | `doors` | 35 |
| `agent_records_forgotten_beside` | the names whose view has `graph_version` -1, sorted | `doors::changes` | 35 |
| `agent_record_origin` | the origin and since when it is known | `records::Hand` | 35 |
| `set_agent_record_origin` | writes both | `records::Hand::hear` | 34 |
| `agent_record_feed` | how far this agent has read the statements | `doors::changes` | 35 |
| `set_agent_record_feed` | writes it, also backwards | `doors::sync` | 35 |
| `agent_record_readers` | every agent that has a feed, sorted | `doors::others_here` | 20 |

### The graph

"FFI" is `src/ffi/pyo3.rs`; "the old mover" is `src/legacy_migration/`, which takes a SQLite connection and no backend.

| function | SQLite | who calls it | tests |
|---|---|---|---|
| `drop_edge` | deletes an edge by its id | `doors` | 9 |
| `upsert_node` | inserts, or replaces where the version is the expected one, else `Conflict` | `doors`, FFI, the old mover | 34 |
| `upsert_edge` | inserts; an id that is there keeps its edge | `doors`, FFI, the old mover | 9 |
| `delete_node`, hard | **two deletes, and no transaction around them**: the edges of the node in that scope, then the node | `doors`, FFI | 25 |
| `delete_node`, soft | marks `_deleted` in the attributes | FFI | 0 |
| `get_node` | one node | `doors`, FFI | 34 |
| `get_edges_for_node` | the edges at a node, the newest first | `doors`, FFI | 25 |
| `query_nodes` | a page by type, time, JSON attributes, `LIKE` | FFI | 0 |
| `count_nodes`, `count_edges`, `count_nodes_by_type` | counts | FFI | 0 |
| `traverse_k_hop` | a recursive query | nobody but its own test | 0 |

"0" is of tests that take an address. The 20 tests in `src/graph/sqlite.rs` open SQLite directly; so
do the 8 of the old mover and the 17 of telemetry for their own SQL. They follow no address and are on no list of step 2. FFI is
never built together with `ceg`.

## 3. How it was counted

- `shell.py mirror` in a second worktree at 0139b02. The mirror leaves these traits out, so I made the 27 functions by a small script
  of the same kind: note the call, then hand it to SQLite.
- Features: `sqlite test-anchor encrypted-kv scrub secrets cirisgraph cirisaudit telemetry host host-abi`, all of `cirisincident`,
  `cirislens_{tasks,thoughts,correlations,tickets,deferral_reports,maintenance_locks,legacy_migration}`, `ceg ceg-under-test`.
  The tests of this group need only `sqlite`, `cirisgraph`, `test-anchor`.
- The whole suite ran once on the mirror, without `key_walk_needed`: 3,004 tests, 1,088 of them take an address, and **35 reach this group**, all in the two files below. A search through the sources by name finds no other caller. All 35
  passed. A test asks for 15 to 22 of the 22 functions.
- 72 other tests failed there. 39 take no address: they test the new store's own code, which the mirror goes around. The 33 others I did not sort; none of them reaches this group.
- On the mirror 14 of the 35 first failed: 13 ask `has(..)`, which looks into SQLite's tables, and one plants a trigger. Part S's arms say so
  with a panic. In the throwaway copy I let both reach the mirror's SQLite, or their calls after that point would be missing.
- **`shell.py mirror` did not build**: it hands over `digest`, and `first_row_stating` in `rows.rs` calls its argument `_digest`. I changed the copy
  only. It is part S's.

**The 35 tests.** `tests/agent_records.rs`: 33 in `in_memory`, and `on_one_database::two_agents_on_one_sqlite_file`. `tests/agent_records_time.rs`:
`as_time_goes_by`. Both files need `sqlite` and `cirisgraph`.

**On the new store 21 of them can pass as they are written. 14 cannot**, whatever I write (from the failures on the mirror; nothing ran on the new store):

| why | tests |
|---|---|
| `has(..)` lists the SQL tables that hold a text (13) | `as_time_goes_by`, `a_place_that_was_an_agent_of_its_own_joins`, `a_record_of_the_hosts_own`, `a_version_that_comes_after_the_forgetting_is_not_kept`, `an_edit_that_did_not_know_of_it_is_forgotten_too`, `edges_come_and_go_with_their_nodes`, `edges_of_a_node_without_a_record_go_with_it`, `everything_offered_again_changes_nothing`, `the_owner_takes_a_record_away_for_good`, `the_owners_device_reads_what_the_agent_keeps`, `what_one_place_forgets_goes_from_both`, `what_the_owner_takes_away_goes_from_both`, `what_was_forgotten_elsewhere_is_not_put_again` |
| `fails_at(..)` plants an SQL trigger (1) | `a_sync_that_fails_names_what_it_changed` |

For the 13 an arm in `has` is enough. They ask for "nothing" or "something", and `what_one_place_forgets_goes_from_both` once asks that the table `local_agent_records` is among the places. So the arm would
search the store's folder (`found_on_disk`) and say the names of the spaces whose values have the text, the notes under the table's name. For the one, `for_tests()` would need "the next change of this space fails". Both are part S's.

**How many tests have all they reach**, if the two functions of `sealed` are there and those arms too:

| written | tests |
|---|---|
| the notes alone | 1 (`a_record_of_the_hosts_own`) |
| the notes and the 6 of the graph | 35 |

## 4. Can it be worked out again from held statements?

| what | from what | again? | what is lost with it |
|---|---|---|---|
| **a version's note** (`agent`, `name_key`, `name`, `signer`, `store`, `seen`, `origin`) | the sealed bytes of the held row, opened with the version's key; `records::learn` does it | **yes, while the row is held and its key is there.** Ran: notes and feed deleted, the next sync has the same notes and the same versions | the note of a version that is dropped already and not settled. It says that a version is still to come |
| the version's key, which that needs | for a version of another place: the grant that is a held statement. **For one this place wrote: nothing.** No place gives a key to the writer itself | not for its own. Ran: without it this place cannot read its own word (`sealed: 1`) | it is a fact of the part "blobs" (`BLOB_GRANT`). A place that writes the record again mends it |
| `granted_to` | the held grants | yes. `give` looks at the grants before it signs one | only work: every version is looked at again |
| **`shown`**, what this place went by | | **no.** It decides whether a version counts whose key has ended (`OnlyHere`) | such records are lost here. The others are left as they are and follow their record no more (ran) |
| **`graph_version`** | | **no.** It is the only sign that a node was not changed here since | the same (ran). With -1: that this agent still has to forget something |
| **`origin`** | the earliest that the counting versions name | partly. Ran: after its loss the first home notes a new, later one with its next new record; a full look puts the old one back | what is written in between says a later beginning, and may count for nothing against others |
| **`heard_us`** | | **no.** This device's clock | whether this place is still "new" |
| the feed | | it need not be: without one the next sync looks at everything | nothing (ran). But it is also the list of the agents of this store, below |
| **a node of the graph that has a record** | the versions that count: `merge` gives type, attributes, by, times | yes, all but `version`, which is this node's own count, and the three columns of a signature, which are empty then | nothing. The next full sync writes it |
| **a node or edge without a record** | | **no.** Such are: all of an agent without an owner; what is too large; what telemetry and the plain `cirisgraph_*` calls write; what was there before 63.8.0 and was not put again | all of it |

So: `granted_to`, the feed and the notes are work saved. The views and `heard_us` are facts of this device. The graph is both, row by row, and the row
itself does not say which: only the view does.

**The plan's rule "worked out up to N, and an open does the rest" is there already, one level up**: the feed's cursor is that N, and `agent_graph_sync` does the
rest. It needs the engine's signer, so no open of the backend can do it. I would add nothing.

## 5. The spaces and the keys

`H` is SHA-256. An agent's name is the hash of its public key, so `H(agent)` tells nothing new.

**A node's id is a text such as `user/<somebody's number>`.** The store says of keys: they stay readable after a delete, for nobody can say how long, so "a hash with a secret of this
device in it" (`Store::change`). The tag does the same for a record's name: `name_key` is keyed with the content master. So `K(x)` below is that same construction over
the scope and the id. Limit: with a master of the software kind, the secret lies in the same store in plain, as it does in SQLite. Its price: the master is read at each call of the graph, as `name_key` does at each look at a record.

| space | key | value | for |
|---|---|---|---|
| `AGENT_NOTES` | row id | the note, its agent, `granted_to` | `noted` |
| `AGENT_NOTES_NAMED` | H(agent), name key, row id | | `versions`, `records_noted` |
| `AGENT_NOTES_GIVEN` | H(agent), H(signer, store), `granted_to` or 32 zeros, row id | | `writers`, `to_grant` |
| `AGENT_VIEWS` | H(agent), name key | `shown`, `graph_version` | `view` |
| `AGENT_BESIDE` | H(agent), name key | | `forgotten_beside` |
| `AGENT_ORIGIN` | H(agent) | origin, `heard_us` | |
| `AGENT_FEED` | H(agent) | the agent, the cursor | `feed`, `readers` |
| `GRAPH_NODES` | K(scope, node id) | the node | |
| `GRAPH_EDGES` | K(edge id) | the edge | |
| `GRAPH_EDGES_AT` | K(scope, node id), K(edge id) | | `get_edges_for_node`, `delete_node` |

- `AGENT_NOTES_GIVEN` and `AGENT_BESIDE` are there because every sync asks for them, "every few seconds". SQLite walks over all notes of the agent each time. Here that would be one read of
  the log for each note; with these keys it is a look into the index, for what is owed only.
- All lists are sorted after the read, by what SQLite sorts by (row id; signer and store as text; time). **Two edges with the same time have no order in SQLite's
  words**; here the lower id comes first. A caller that relied on SQLite's order there would see a difference. None that I read does, and the
  test beside SQLite gives each edge a time of its own.
- **Without the content master there is no key**, and every function of the graph is an error, never a plain hash in its place (tested).

### When a text goes from the files

**When the call has returned.** `Store::change` writes over a replaced or deleted value before it returns; no tidying is needed for that. Tested by a search through all files of the store, with
the store open and nothing tidied, and again after a close and an open (`what_is_replaced_or_deleted_is_in_no_file_when_the_call_returns`):

| the call | what is in no file afterwards |
|---|---|
| `upsert_node` over a node | the words it had before |
| `drop_edge` | the edge's words |
| `delete_node`, hard | the node's words and those of its edges |
| `agent_record_gone` | the record's name |

- After a cut between the commit and the writing over, the next open does the rest. That is the store's own proof (`log/mod.rs`, "What makes it safe"); here it is only read.
- A value that was damaged goes too, by the same calls (tested).
- **What stays is keys**, until `tidy_facts` takes their segment, and in the index perhaps longer. They are hashes: of rows, of agents, of writers and of sets of keys, and for nodes and edges the ones with the
  master in them. A test looks at the files: the id of a node is in none after its delete, its key still is, and two devices have two keys for one id.
- With a master of the software kind, whoever has the whole store can still ask "was there a node of this id", for the master is in the same files.

## 6. One step, and what a cut leaves

**Inside one function.** Each is one `change` under the one lock.

| function | SQLite | here |
|---|---|---|
| `agent_record_gone` | one transaction: key and note | one `change`: `BLOB_GRANT`, and the three facts of the note. The key of that grant is made by the part "blobs" |
| `delete_node`, hard | the edges, then the node, **two commits**. Ran: where the second fails the node is there without its edges | one `change`. A caller can see the difference only after a cut |
| `upsert_node`, `agent_record_granted`, `set_agent_record_view` | a look and a write in one statement | the look and the `change` under the lock |

No function of this group writes a statement, and none writes a piece. So there is no pair "statement and fact" inside one of them.
**Nor is there a sequence of several changes under the lock**: a panic there leaves all or nothing, and the next writer finds nothing half done.

**Between functions.** A door is many commits, in SQLite as here. One put of a node is, in this order:

| step | after a cut behind it | what mends it |
|---|---|---|
| 1. the version's key (`keep_key`) | a key of bytes that never came | nothing. A few bytes stay |
| 2. the version, a statement | held, not noted | the next sync reads it, for the feed stands before it |
| 3. its note | noted, not given, not shown | the next sync |
| 4. the grants, then `granted_to` | some given twice looked at | the next sync |
| 5. the graph's node | **the node is there and its view is not**: it counts as "changed here without a record", and follows its record no more | **only the host, by putting it again.** The next sync finds a node without its view and leaves it (`unrecorded: 1`), also a full one. Ran on both stores |
| 6. the view | whole | |

The feed is noted last, after all changes are dealt with, so nothing before it can be missed. The order 5, 6 is `doors`' and I cannot change it. **The new store makes that window no
wider and no narrower**, but each step costs a sync, where SQLite in WAL may lose the last ones.

## 7. Records lost: where "there is none" would harm

**Decided by the owner: no read stops.** Each of the 13 answers, and each answer that may be wrong is counted by the read's name and signalled before it goes out (`lost.rs`). What a wrong "none"
means here (the last column is what was proposed before that decision):

| read | "none" would mean | harm | my proposal |
|---|---|---|---|
| `versions`, `records_noted` | the agent never wrote of it | **yes.** Ran: with the notes gone and the feed kept, `forget` answers "yes", withdraws nothing, and the next full sync brings the node back. After a change of owner the former owner's nodes would stay | Stop |
| `view` | this place never showed it | **yes** (ran, section 4) | Stop |
| `forgotten_beside` | no other agent forgot anything here | **yes**: what a person had forgotten comes back | Stop |
| `readers` | no other agent has records here | **yes**, the same: the other is not told (ran, section 10) | Stop |
| `origin` | this place is the beginning | **yes**: it says so in what it signs | Stop |
| `writers` | nobody wrote here | a new key of the agent is given nothing. (`is_at_work` asks the stated content keys too, so it mostly still knows) | Stop |
| `get_node`, `get_edges_for_node` | the agent knows nothing of it | the store cannot know: it can be a consent or its end | Stop |
| `noted` | not opened yet | no: it is opened again | GoOn |
| `feed` | nothing was read yet | no: everything is looked at | GoOn |
| `to_grant` | nothing is owed | little: `writers` before it stops already | GoOn |

**What a repair can do is more than elsewhere**: notes, feed and the nodes with a record come back by one full sync. The
views do not.

## 8. The line to step 5

What the issue says: step 5 takes out "the agent's and lens's tables (12,000 [lines] beside their database files)", and it waits for CIRISServer#1148 and CIRISAgent#1513 "in use". Neither the issue nor
the plan lists the tables. I could not read the two other issues: this session has no access to those repositories.

What the tag says (`doors`, head): "The nodes and edges the agent keeps are records, and the graph tables show them: the agent reads its graph as before."

| | kind | step 5 |
|---|---|---|
| the records: `file:v1` rows at the agent's `self`, `agent_record_put`, `_read`, `_forget`, the owner's reading | **the tag's new way.** Statements | stays |
| the four tables of notes | what the new way needs to find its versions. They came with it | stays |
| `get_node`, `upsert_node`, `upsert_edge`, `get_edges_for_node`, hard `delete_node`, `drop_edge` | the old tables, used by the new way as the place where records are shown | **open** |
| `query_nodes`, the counts, `traverse_k_hop`, the soft delete | the old way of asking: SQL over JSON | goes with the Python surface, its only caller |
| telemetry's own SQL, `consolidation_level`, the old mover | the old kind | goes |

**Decided by the lead: this line, before the last two rows.** What becomes of the graph at step 5 the owner is asked. The six functions are point reads and point writes. Without them `agent_graph_put_node`, `_put_edge`, `_forget_node` do not work at all, and these are the
doors that the tag tells a host to use. The query functions would mean a search language over JSON written a second time, for no caller that can be built with `ceg`.

**What this leaves open, and it is for the owner:** an agent asks its graph by `query_nodes` (by type, by time). On the new store there would be nodes, and nobody could list them. Either the agent
keeps its own search over what `agent_graph_sync` names in `nodes`, or a listing has to come. I would not guess that now.

**If you draw the line before the graph:** the notes alone, 1 of the 35 tests, and a host keeps its records by name with `agent_record_put`. `agent_graph_sync` then counts each node and edge as `failed`, at every call.
I think that is too little for "every test that takes an address passes".

## 9. What an agent in several places is promised

| the tag's promise | what it rests on | on the new store |
|---|---|---|
| "In what order the rows come makes no difference" (`records`, head) | each version carries how far its writer had read (`seen`) | the same: it is in the statements |
| nothing is read past: "Nothing is lost by one: the next call reads from the same place" | `edition2_statements_since`; `LATE_US` = 0, for writes are one after the other | **the same.** One lock gives the times, always rising, and a statement is seen only after its commit. A merge of receipts moves a statement to the end, as in SQLite |
| that place is good after a restart | the cursor is a time and an id | the same: the times are in the store. The **generation** begins anew at an open, but nothing here keeps one |
| a place sees its own write at once | one store, and `ONE_AT_A_TIME`, a lock of the process in `doors` | the same. The store's reads never wait for a write, so a sync beside a put can see a version that is held and not noted. SQLite allows that too |
| what one place sees of another's writes: nothing, until the rows cross and both sync. Then of two that did not know of each other both count | the statements | the same |
| **"Two processes on one database" are two agents on one graph** (`doors`, head; the changelog) | SQLite lets two processes open one file | **not possible.** The folder's lock refuses the second process. In one process two engines work, since 0139b02 |

The last row is a promise of the release that the new store does not keep. The test for it, `on_one_database::two_agents_on_one_sqlite_file` in `tests/agent_records.rs`, opens both engines in one process: **it
passes, and does not show what its name says on the new store.** The lead takes this to the owner.

## 10. What an erasure has to take away, and what looks like a fault

**The text of a record is in three places of this group**: the name in a note, the name's node with all its attributes, and its edges. Its content under seal is in the statement.

- **No erasure of a statement takes any of the three away**, in SQLite. The next `agent_graph_sync` does: the node, then the note and the key of the bytes. I would do the same, and no function of "erase" needs to know of these spaces.
- `Store::change` takes a replaced or deleted value out of the files before it returns. So after a door has returned, no text is left that SQLite would not have either. A search through the files belongs into my tests.
- The keys that stay are hashes: of rows, of the agent, and the keyed ones.

**Tried on SQLite. The new store gives the same answer to 1, 2, 3 and 5, and its tests say so (`tests/ceg_agent_probe.rs` runs those on both). They are not mended here:**

1. **What was taken away stays readable in the graph where the place cannot sign for the agent.** The owner withdraws a record and ends the binding; `agent_graph_sync` answers `agent_without_owner` and does nothing. The words are
   still in `cirisgraph_nodes`. It ends when somebody owns the agent again. The same is read for `key_record_ended`.
2. **An agent that never synced is not told what another agent on its store forgot.** Agent one puts a node, and has not called `agent_graph_sync` yet. Agent two forgets it. One's first sync brings it back. The list of agents is the feed's
   table, which only a sync writes. After one sync it works. The changelog promises: "what one forgets the other forgets with its next sync".
3. **A node whose view was not noted follows its record no more** (section 6). The call says `failed: 1`, and later ones `unrecorded: 1`. The edit it had missed was there after the host had put the node again as it was.
4. **A replaced attribute stays in SQLite's `-wal`** until something erases or the file is cut for another reason: `upsert_node` and `drop_edge` do not ask for that cut, and `delete_node` does. The new store has no such rest (tested, section 5).
   So both a replaced word and the text of an edge that was deleted by itself were still there after the next write (ran), and gone after a node was forgotten (ran).
5. **`upsert_node` writes a node that is not there whatever version is expected.** The words at the trait say "mismatch → `Conflict`". `doors` looks at the version first, but not where the place writes no records (`put_here`): there a put over a node that
   was forgotten meanwhile brings it back, and `agent_graph_put_node` answers version 2 (ran).

**Only read:** `load_or_init_content_kem_identity` makes a new pair of keys and takes a write transaction at **every** call, and throws both away where there is one already (`sqlite.rs:10786`). `Hand::of` asks it at each verb: 903 calls in the 35 tests. It is
no fault in the answer, only work. On the new store it should look first.

## 11. What was decided (the lead, 2026-12-28)

1. The line of section 8: the 16 and the 6.
2. The key of a node has the content master in it.
3. No read stops in a store that lost facts (the owner's decision; first it was: every read stops).
4. The faults of today's Persist are for the owner and are not mended in the backend.

**Open, for the owner:** two processes on one database (section 9); whether the graph stays at step 5, and who lists an agent's nodes then (section 8); the table of section 7.

## 12. The tests

| what | where | what it is |
|---|---|---|
| the same answers as SQLite | `src/store/ceg/agent_tests.rs` | 1,500 random calls of the 22 functions to both, every read compared at each 25th step and at five closes and opens; and the answers by name |
| the files, the keys, the master | the same | section 5 |
| a damaged fact | the same, and `tests/ceg_agent_damage.rs` through the doors | section 13 |
| a store that lost facts | the same | section 7 |
| four writers at once expect one version | the same | one is taken |
| today's faults | `tests/ceg_agent_probe.rs` | four on both stores, eight on SQLite alone |
| the doors | `tests/agent_records.rs`, `tests/agent_records_time.rs` | all 35 pass on the new store, on the merged code with the functions of `sealed` |

**47 mistakes were planted in the new code, one at a time, and each was caught.** The first run missed two: a damaged note, and a damaged edge, that go and leave the keys they are found by. No read shows
that, so the test counts the keys now. The random run found no mistake in the code; the one difference it showed was a mistake of the test.

**The whole suite, once, on the new store** (92e7e72, the features of section 3, without `key_walk_needed`): 3,040 tests, 3,009 passed. Of the 1,094 that take an address **1,064 pass**. Of the 30 that do not, two ask for a
function that is not written (`insert_trace_events_batch`, `record_entry`), and none asks for one of this group. One test that takes no address failed, `host_seams_gate`: it reads test files under `src` too. My line there is gone; two
lines in `rows_tests.rs` are left.

**Not tested:** a master of the hardware kind; how long a sync takes with many records. A power cut on these functions and on the doors that call them: `tests/ceg_agent_cuts.rs` (`CUTS.md`), and section 15.

## 13. One fact is damaged

Its key is known and its value is not. The store tells the host of each by kind and key, whoever meets it (`noted.rs`). **What is served then was tried through the doors** (`tests/ceg_agent_damage.rs`),
because the rule "a read of a known key says damaged" would here often keep the very call from running that writes the fact anew.

| what is damaged | the read, and what it says | why not "damaged" | what the agent sees | what mends it |
|---|---|---|---|---|
| a note | `agent_record_noted`: none | the full sync that writes it anew asks this first | - | `agent_graph_sync(true)` |
| | `agent_records_noted`, `_writers`, `_to_grant`: the rest | the same sync asks them; the others are owed theirs | - | the same |
| | **`agent_record_versions`: an error** | it is: a forgetting may be missing | no verb touches that record, neither a put nor a forget | the same |
| the note of a row that is **gone from the store** | the same | | that record stays an error, `failed` counts it at each full sync; all else goes on | **nothing** |
| how far the agent has read | `agent_record_feed`: none; `agent_record_readers`: the rest | every sync asks it first and writes it last | everything is looked at once more | the next full sync |
| where its records began | `agent_record_origin`: none | every verb and every sync asks it | what it writes meanwhile may name a later beginning | the next full sync |
| what the graph shows of a record | `agent_record_view`: none; or "forgotten beside", if that is noted, for that stands in a key | nothing writes a view without reading it, so the node could be neither put nor forgotten | its node counts as changed here without a record (`unrecorded`) | the agent puts the node again |
| a node | `get_node`: an error | it is: a missing node may have been an objection | the node can be forgotten and not put; `failed` | the host deletes it from the graph alone (`GraphService::delete_node`), then `agent_graph_sync(true)`. Its edges are not shown again |
| an edge | `get_edges_for_node`: the rest | with an error its node could not be forgotten | the edge is missing. No sync and no `agent_graph_put_edge` brings it, for its record is as it was | the graph's own `upsert_edge` with its id. Before, it wrote nothing where the key was there |

**Not silent** (ran for each). Every answer that lacks a damaged fact is counted by the read's name, each time, and signalled before it goes out (`Absence::left_out`); the news names the fact by its key, with what mends it. After the
mending the fact is whole, the news does not name it any more, and the count stands still. That holds for the note, the feed, the origin, the view and an edge.

**A forgetting.** While its note is damaged no older version counts, at no step up to the mending (ran). That is why the versions are an error and not "the rest".

**A forgetting whose row is gone.** The proposal was to leave out a damaged note whose row the store does not hold any more, if no older version comes back by it. One can come back, also with a whole note
(section 14). A damaged note does not say whether it was a forgetting. So nothing is left out, and the record stays an error.
To end that needs a door that drops one damaged record by its key, for whoever has judged it. There is none, and none is designed yet.

**After a change of owner** (ran). A full sync takes the former owner's nodes out by their notes, and only by those it can read. A damaged one is not written anew either, for the rows of the former owner's time are not
opened any more. So **the node stays in the graph, and the sync counts nothing as failed**. The agent can neither put nor forget it: both are errors. The host can delete it from the graph alone, and it stays away. The news says that beside the damaged note.
**For step 3:** the sync could take out what it shows and cannot read the note of; the store cannot know whose it was.

**What rests on "there is none" and deletes for good:** none of this part's reads (read: the callers in `ask::agent_records` and `engine::agent_doors`, and for the hints and the group of `DOORS-2.md` the doors themselves). A version
that is missing lets another stay that would have been withdrawn, not the other way round.

**The tests:** `tests/ceg_agent_damage.rs`, 7 through the doors; two in `src/store/ceg/agent_tests.rs`; those of the hints and of `DOORS-2.md`. 18 mistakes were planted, one at a time, and each was caught.

## 14. When the row of a forgetting is gone

`tests/agent_forgetting.rs` and `tests/agent_forgetting_purged.rs`, all ran **on SQLite and on the new store with the same answers**. `src/ask` is as in v63.8.0, and so is SQLite's backend. The agent forgets `user/1` at its first place.
Then the forgetting's row goes there, and after that all that can cross crosses. What is shown in the end, at the first and the second place:

| by what the row goes | the second place had heard of it | had not, and wrote nothing | had not, and wrote of the record |
|---|---|---|---|
| nothing: it is held | - | none, none | none, none |
| **the agent's owner withdraws the row** by its id | none, none | none, **as before** | **its version, at both** |
| **the holders purge it** (two of three, deleted after 72 hours) | none, none | none, **as before** | **its version, at both** |
| the disk damages the statement (the new store alone; the news names it) | none, none | none, **as before** | **its version, at both**. Offered again, the forgetting counts again: none, none |

**A place that heard of the forgetting has its row, and may offer it again** (ran). A row that the disk damaged is whole again by that, without anybody's doing. A row that was purged is refused (`purge_tombstoned`) and does not come back.

**And one way without the row going:** the agent has another owner and then the first one again. The key of the forgetting went with the change, so the first place cannot open it. It shows the second place's version and writes it
again. Where that crosses before the second place has synced, the record is there again for good, at both; else for one round.

What does not drop it (ran): `Engine::owner_agent_record_withdraw` and the agent's own forgetting leave a forgetting out. (Read:) no retention, no expiry and no room's takedown reaches it: it is a file row at the agent's `self`, without an end and in
no room; `drop_held_row` is asked by the fold of held rows alone. That the owner withdraws just this row, no door of the engine does; software with the owner's key can.

Not run: the end of the key that wrote the forgetting, where the row stays and may not count.

## 15. The key of the content is lost, and the host orders a new one

A node, an edge and a record are found here by a hash with the content master in it (section 5; the record's name key is made so in `src/ask`, on both stores).

- **While the master is missing** every read and every verb of the agent is an error that says so, and nothing is written (ran). None reads it as "none".
- **When the host orders new keys, every name is made anew** (`rename_all` in `graph.rs` and in `agent_records.rs`, called by `make_new_content_keys` and by `bring_back_content_master` under their lock, before the master is kept). Without that no node was found, forgetting
  one said that there was none, and its words stayed in clear (ran, before it was written). SQLite never had this: ids stand in clear there (ran, `a_new_content_master_hides_no_node`).

- **No old key is needed**: nodes and edges have their scope and id in the value, and a note has the agent and the record's name.
- **It is many commits, and a cut between any two harms nothing** (ran: `all_names_are_made_anew` in `tests/ceg_agent_cuts.rs`, the disk cut behind every operation, 9 states between on about 450 to 500 disks: some operations differ from run to run). 256 nodes or edges are one commit, and each record of an agent is one. The new master is kept last. Every way out makes all names again from the values, whatever name a fact has: the host orders new
  keys again, or brings the old master back.
- **That it is under way is a fact, `NAMES_UNDER_WAY`.** It is the first commit, before the first name, and it is taken away in the write that keeps the master. It is there for the one case in which a master counts and some names are not its own: the order was
  cut, and then the old master's record reads whole again by itself. While it stands:
  - an open says `Signal::Unfinished` with the work "the names under a content key", and `News::unfinished` names it with the two calls that end it, `make_new_content_keys` and `bring_back_content_master`;
  - every read by a name is an error that says the same, and never "none" (`get_node`, the edges, a record's versions and view, the full sync), and no verb of the graph writes;
  - either call makes the names under the master that counts, and takes the fact away. `make_new_content_keys` then makes no key, and answers with an empty list. (All ran: the same test, and `an_open_tells_of_names_that_are_half_made` in `tests/ceg_agent_damage.rs`.)
  - Mistakes planted in this: 14, all found. Two were found by no test at first: `agent_record_versions` that does not ask for the fact, and `agent_record_view` that does not. The read of a node's record asks both, so either one alone still gave the error, and
    each covered for the other. So `while_the_names_are_half_made_no_name_is_told` in `agent_tests.rs` asks each door alone.
- **A forgetting does not say its record's name.** It is renamed with the versions that do. If none is left, which is the usual case after a forgetting, its note goes. The row is opened again by a sync, once another place of the agent has given its
  key for the new pair; until then `AgentSync::sealed` counts it, and a version that had not heard of it counts. `rename_all` says how many (`nameless`).
- The versions' own keys were sealed under the old master. So the node is shown as it was, its versions wait for their keys, and the agent can put it and forget it (ran).
- **What `agent_graph_sync(true)` finds after new keys, and the old master is not back:** the records and what is shown of them. It opens no version, neither its own nor another place's, until their keys are given for the new pair.
  **With the old master back** beside the new one it opens all again, the forgettings without a name too (ran, `with_the_old_master_back_the_versions_are_open`).
- **How long:** 100,000 nodes of 300 bytes and 10,000 edges in 6.5 to 6.9 seconds with optimisation (three runs), 14.5 without, on this machine. The files grew from 97 to 171 MB until a tidying. Writers wait for that time, readers do not.
  **The host orders the new keys, and so chooses the moment.** Where all names are right already, only `NAMES_UNDER_WAY` is written and taken away.
- A damaged node or edge keeps its old name: no call finds it, and the news names it. A damaged note is tried again by each full sync.

## 16. The planted mistakes, in one file

`design/ceg-store/step2/plants_agent.py FEATURES` plants all mistakes of this part at once and runs each: 149 in the new store, and 13 in SQLite where `ceg-under-test` is not in the features. It runs on any checkout. `plants_agent.py places` builds nothing, and says at once which of them have lost their place in the code: for after every change.

The first run of all of them together found two that no test caught any more or yet:
- **A damaged edge that goes with its node and leaves the keys at its ends.** It was found when it was first planted. Then the test began to write the damaged edge anew before it deletes the node, and no test deleted a damaged one. `a_damaged_edge_goes_with_its_node` does.
- **A damaged view that stops the making of all names.** No test had one that says nothing of another agent. `under_another_master_the_records_are_found` has it now.

## 17. What the tests have to meet

A test that counts, or that lets a random run decide, has a number in it below which it fails. Where each is:

| test | what has to happen |
|---|---|
| `agent_tests.rs`, `the_same_answers_as_sqlite` (1,500 steps) | 35 things, each with its floor: 25 of the steps (a key goes with its note, a conflict, edges that go without their node), 10 of the reads (a page of more, two versions of one record) |
| the same file, `under_another_master_the_graph_is_the_same` | 9 of them |
| `doors_tests.rs`, `the_same_answers_as_sqlite` (600 steps) | 22 things: hits on a rule said again, a rule that ends at the very instant, a case beside another key's, a filter that leaves some out |
| `ceg_dial.rs`, `the_same_answers_as_sqlite` (600 steps) | removed, none to remove, replaced by another word, and how many there are at one time |
| `ceg_agent_cuts.rs`, `all_names_are_made_anew` | the states in which no master is there; in which the names are half made, for each of the host's two calls; in which all are right |
| `agent_forgetting.rs`, `agent_forgetting_purged.rs` | how many statements cross after the row went |
| `ceg_agent_damage.rs`, `after_new_content_keys_the_agent_has_its_graph` | in how many facts the word stands before it is forgotten |

**One was thin.** Where the second place had heard of the forgetting, and the row was damaged or purged at the first, no statement crossed afterwards: each place had told the other all, and nothing was offered again. So "none, none" said nothing of the row that the
second place still has. Now it is offered again there (section 14). No fault was found by it.

**Each of these was run with its damage taken out**, one kind at a time: nothing damaged, no facts lost, no cut, no renaming, no row gone, no two writers at once, and of the random runs each kind of step left out. All fail then, at the floor or at a check inside the case. Three did not at first,
and are mended:
- `a_damaged_edge_goes_with_its_node` and `a_damaged_beginning_does_not_stop_the_agent` passed with nothing damaged. They ask now that the damage is there.
- `of_two_writers_of_one_version_one_is_refused` would have passed with one writer after the other. It counts now how often two were at work at one time (more than 40 rounds of 60).
