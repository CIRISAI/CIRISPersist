# Twelve functions that a door reaches: what is really asked, and what SQLite answers

The rule: before anybody writes a function, something is sent through its door on SQLite, and the function is written only if that reaches it.
"Ran" means that `tests/ceg_doors_2.rs` shows it on SQLite. All else is read. On the new store each of the twelve answers "not yet", and the
tests are marked `ignore` there. **Whoever writes a function takes the mark of its test away.**

## In short

| function | reached by | what SQLite answers (ran) | proposal |
|---|---|---|---|
| `blackhole_upsert`, `_record_hit`, `_list`, `_prune_expired`, `_remove` | `Engine`, a door of the same name each | they work | **write** |
| `record_hard_case` | `Engine::record_equivocations`, when a key contradicts itself | the case is kept, once | **write** |
| `list_hard_case_events` (was not in the list) | a host, through `Engine::federation_directory()` | the case | **write, with the one above**: it is the only way to see it |
| `community_dek_set_retain_past_epochs` | `Engine`, same name | the number is kept | **write**, two lines. But see fault 2 |
| `execute_attestation_query` | `Engine::delegations_to`; `Engine::nodes_stewarded_by`, which then fails on both stores | **always none** | answer "none", with the reason. See fault 1 |
| `list_canonical_withdrawals` | `Engine`, same name; Python | **always none** | answer "none", with the reason |
| `get_attestation` | only `edition2::store::lookup_by_id`, which no one in the crate calls | none for a row that is held | leave it |
| `list_attestations_referencing` | only `head_rule::delegation_row`, after a delegation was found, and none ever is. No one in the crate calls it | not reached | leave it |
| `key_edition` | only `refuse_edition2_signer` and `refuse_edition2_row_signer`. They are called from `verify_federation_tier_ingest`, which no one in the crate calls | a held key is refused as one of edition 2, another is not | leave it |

"Leave it" and "none" differ in one thing: a host can call the directory itself. Edge's adapter does not name any of these.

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

## What the writer needs to know

**Blackhole** (ran, but for the last line):

- An id has 16 bytes, else an error, before anything is asked (`validate_identity_hash_len`).
- Said again, a rule takes the new end and the new reason, and keeps `added_at` and `hits`.
- `persist_row_hash` is `compute_blackhole_row_hash` of id, end, reason and `added_at`. The first words give the first hash again. Hits are not in it.
- `prune_expired(now)` takes what ended **before** `now`, not at `now`, and never a rule without an end. It answers how many.
- To remove or to count a hit for an id without a rule is no error and does nothing.
- The list is by `added_at`, oldest first. For two of one instant SQLite promises no order.

**Hard cases**: `record_hard_case_planned` plans the row, and the store gives it two things.

- `attesting_identity_type`: the type of the node's own key (read: from `federation_keys`).
- `store_planned_hard_case`: the row and its event in one write. If the row's id is held and this node signed it: nothing. If **another key** signed it: the
  same under `emitter_bound`, counted by `record_foreign_occupant_fallback`. No test here makes that second case.
- `list_hard_case_events`: by kind, since an instant, by emitter; newest first, then by event id, downwards.
- Its other callers in the crate are functions of the trait (`run_consent_sla_watch` and three like it) that nobody calls.

**The number of past epochs**: one number for a room and a minter, `None` takes it back. The table's row also holds the epoch; set first, the number makes a row with epoch 0.

## Faults of today's Persist

Not mended here.

1. **`Engine::delegations_to` answers "none" for a key to which a delegation is held (ran).** The test gives the node its owner's binding, with both voices held, and asks. The door reads the old table.
   Whoever trusts this answer believes that nobody has delegated anything.
2. **`Engine::community_dek_set_retain_past_epochs` promises what does not happen.** Its text calls it "the retention policy the sweep enforces". The number is kept (ran), and nothing in the crate reads it (read). Only a host could: by asking for
   it on the backend and calling `stream_dek_evict_room_chunks` itself with the bound it works out.
   A host that sets it believes that old keys of a room are destroyed.
3. **`lookup_by_id` serves nothing, for any id** (ran for the owner's binding and for the node's own key record, by the row's and by the statement's id). What stands behind it, `served_anonymously`, is one line: none. Its text
   promises the commons, the key plane and signed objects. `served_statement_ids_since` uses the same (read).

## The tests

Seven, all on SQLite. Twelve mistakes were planted in SQLite's `blackhole_*`, `record_hard_case`, `list_hard_case_events` and the number of epochs: all twelve were caught. The four tests that hold a "none" or a
refusal have only been seen to fail on the new store, by its "not yet".
