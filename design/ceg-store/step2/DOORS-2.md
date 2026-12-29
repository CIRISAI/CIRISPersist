# Twelve functions that a door reaches: what is really asked, and what SQLite answers

The rule: before anybody writes a function, something is sent through its door on SQLite, and the function is written only if that reaches it.
"Ran" means that `tests/ceg_doors_2.rs` shows it, on SQLite and, for what is written, on the new store. All else is read. What was reached is in
`src/store/ceg/rest/doors.rs`.

## In short

| function | reached by | what SQLite answers (ran) | on the new store |
|---|---|---|---|
| `blackhole_upsert`, `_record_hit`, `_list`, `_prune_expired`, `_remove` | `Engine`, a door of the same name each | they work | written |
| `record_hard_case` | `Engine::record_equivocations`, when a key contradicts itself | the case is kept, once | written |
| `list_hard_case_events` (was not in the list) | a host, through `Engine::federation_directory()` | the case | written: it is the only way to see it |
| `community_dek_set_retain_past_epochs` | `Engine`, same name | the number is kept | written, with its reader. See fault 2 |
| `execute_attestation_query` | `Engine::delegations_to`; `Engine::nodes_stewarded_by`, which then fails on both stores | **always none** | "none" for the tier `federation`; "not yet" for `local`, which no one in the crate asks. See fault 1 |
| `list_canonical_withdrawals` | `Engine`, same name; Python | **always none** | "none" |
| `get_attestation` | only `edition2::store::lookup_by_id`, which no one in the crate calls | none for a row that is held | not written |
| `list_attestations_referencing` | only `head_rule::delegation_row`, after a delegation was found, and none ever is. No one in the crate calls it | not reached | not written |
| `key_edition` | only `refuse_edition2_signer` and `refuse_edition2_row_signer`. They are called from `verify_federation_tier_ingest`, which no one in the crate calls | a held key is refused as one of edition 2, another is not | not written |

A host can call the directory itself and so reach what is not written: it gets "not yet". Edge's adapter names none of them.

## The table behind three of them

`federation_attestations` is the table of rows of the time before v62. Statements are not written to it. What still writes it on SQLite:

| writer | which rows | who calls it |
|---|---|---|
| `store_planned_hard_case` | the hard cases, tier `local` | `record_hard_case` |
| `sqlite_sync_occurrence_row` | occurrences | only the write of an occurrence, which nobody calls (`ROOM-TRACES.md`) |
| `store_planned_local_attestation` | any, tier `local` | nobody |

So:

- `execute_attestation_query` finds nothing in the tier `federation`, which is the one every caller in the crate asks. In the tier `local` it finds the hard cases (ran).
- `list_attestations_referencing` asks only the tier `federation`: nothing.
- `get_attestation` gives a hard case by its row's id, and nothing else (ran).

`canonical_role_withdrawal` is written by nothing. The doc of `Engine::withdraw_canonical_role` says that the table is retired: a later genesis bundle takes the seat away.

## What SQLite does

**Blackhole** (ran, but for the last line):

- An id has 16 bytes, else an error, before anything is asked (`validate_identity_hash_len`).
- Said again, a rule takes the new end and the new reason, and keeps `added_at` and `hits`.
- `persist_row_hash` is `compute_blackhole_row_hash` of id, end, reason and `added_at`. The first words give the first hash again. Hits are not in it.
- `prune_expired(now)` takes what ended **before** `now`, not at `now`, and never a rule without an end. It answers how many.
- To remove or to count a hit for an id without a rule is no error and does nothing.
- The list is by `added_at`, oldest first. For two of one instant SQLite promises no order; the new store takes the lower id first.

**Hard cases**: `record_hard_case_planned` plans the row, and the store gives it two things.

- `attesting_identity_type`: the type of the node's own key (from `federation_keys`).
- `store_planned_hard_case`: the row and its event in one write. If the row's id is held and this node signed it: nothing. If **another key** signed it: the
  same under `emitter_bound`, counted by `record_foreign_occupant_fallback` (ran). The list then tells the event once, as this node's.
- `list_hard_case_events`: by kind, since an instant, by emitter; newest first, then by event id, downwards.
- Its other callers in the crate are functions of the trait (`run_consent_sla_watch` and three like it) that nobody calls.

**The number of past epochs**: one number for a room and a minter, `None` takes it back. The table's row also holds the epoch; set first, the number makes a row with epoch 0.

## On the new store

| space | key | value |
|---|---|---|
| `BLACKHOLE` | the identity: 16 bytes of a hash | the rule as `blackhole_list` gives it |
| `ATTESTATIONS` | the row's id: a UUID made of a hash | the row of the hard case |
| `KEEP_EPOCHS` | SHA-256 of the room's id, SHA-256 of the minter's | the two ids and the number |

- Each write is one `change` of one fact under the one lock, so nothing can be half done.
- **The table of events is not kept.** The events are read out of the rows each time, by the function with which SQLite fills its table
  (`project_hard_case_row`), and where two rows tell of one event `projection_outranks` says which counts. The list reads every row there is, also with a filter.
- `None` for the number of epochs deletes the fact. SQLite keeps a line without a number, and `community_dek_communities`, which is not written, would name its room.
- `execute_attestation_query` is counted under SQLite's name by `src/observe`, which knows no third backend.
- `Engine::nodes_stewarded_by` now comes one step further, to `list_identity_occurrences_for`, which is not written. On both stores the door is an error.

**A damaged fact** (ran; key known, value not):

| | |
|---|---|
| a rule | `blackhole_list` is an error that names the identity of each damaged rule, and a hit on it is one. To say it again begins it anew, with no hits; it can be removed; a prune leaves it and takes the others |
| a hard case | the list is an error, until the same case is seen again and written over it |
| the number | an error for that room and minter, until it is set again or taken back |

The entry of a damaged rule among the news, for part S: space `BLACKHOLE`, the key is the identity, 16 bytes, shown as hex; remedy: "say the rule again, or remove it"
(`Engine::blackhole_upsert`, `Engine::blackhole_remove`, both with that identity). That is why the key is the identity and no hash of it: from a hash nobody could give either call its argument.
The price: when a rule has gone, its identity stays in the store's files until a tidying. The lead accepted this limit: to remove a rule is no erasure.

**What does a host do with the error of the list?** Not known. Nothing in this repository calls `blackhole_list`, `Engine::blackhole_rules` or a hit: a node of
Persist alone denies nobody. The text of the trait names CIRISEdge as the caller, and its code was not read for this. The lead has asked there; the error stays until the answer.

**In a store that lost facts** all of these stop today (ran). What a wrong "none" does, for part S's table:

| read | a wrong "none" | what makes it again |
|---|---|---|
| `blackhole_list` | **lets through**: an identity is missing that the operator denied | nothing in the store. The operator says the rule again |
| `list_hard_case_events` | a list to show lacks a case | a contradiction: `Engine::record_equivocations`, while its rows are held |
| `community_dek_retain_past_epochs` | holds back: "keep all" | the host sets it again |
| `attesting_identity_type` | holds back: no case is recorded, and the call is an error. It asks as `lookup_public_key` | as there |

## Faults of today's Persist

Not mended here.

1. **`Engine::delegations_to` answers "none" for a key to which a delegation is held (ran).** The test gives the node its owner's binding, with both voices held, and asks. The door reads the old table.
2. **`Engine::community_dek_set_retain_past_epochs`: the number is kept (ran), and nothing in the crate reads it (read).** Its text calls it "the retention policy the sweep enforces". The crate's
   way to evict, `stream_dek_evict_room_chunks`, takes its bound from its caller.
3. **`lookup_by_id` serves nothing, for any id** (ran for the owner's binding and for the node's own key record, by the row's and by the statement's id). What stands behind it, `served_anonymously`, is one line: none. Its text
   promises the commons, the key plane and signed objects. `served_statement_ids_since` uses the same (read).

## The tests

- `tests/ceg_doors_2.rs`: eight, through the engine's doors or the directory. All run on SQLite, and six on the new store; the two others need what is not written there.
- `src/store/ceg/rest/doors_tests.rs`: 600 steps by a fixed row of numbers, beside SQLite, with all reads asked at every tenth and three opens between; another key that has the id of a
  hard case, with the rows counted in both stores; damage; a store that lost facts.
- 33 mistakes were planted and caught: 31 in the new store's code, among them one for each of the two "none", and two in SQLite's for the two tests that run only there.
- Before that, twelve in SQLite's `blackhole_*`, `record_hard_case`, `list_hard_case_events` and the number of epochs: caught too.
- Not run: a power cut in one of these writes.
