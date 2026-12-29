# The nine reads on the way of `Engine::receive_and_persist`

`NOT-YET-DOORS.md` says that nine functions which answered "not yet" can be reached from this door, by the compiler's list of calls. This is what a
statement really meets there. "Ran" means that `tests/ceg_room_traces.rs` shows it, on SQLite and on the new store. All else is read.

## In short

- The door takes **traces of agents** and nothing else. Messages, files and key records of a node go by `put_edition2_statement`.
- **Only one of the nine is ever asked**: `list_identity_occurrences_by_occurrence_key`, by a readable trace that is placed in a room (`community` or
  `affiliations`). Its table is filled by nothing a node does any more, so it answers "none". Written.
- The other eight lie behind a call that always fails, or behind a case that is refused before. They stay "not yet".
- **A fault of today's Persist (ran): no trace in a room is ever taken.** The sender gets an error of the store each time, though the trace's statement is held.

## 1. The way of a trace

| the trace is for | what happens | the nine |
|---|---|---|
| `federation`, the commons | taken | none is asked (ran) |
| `self`, `family`, readable | refused before anything is written: such a trace has to be sealed. Persist's own sealing refuses to make one (ran) | none. So `resolve_identity_for_occurrence` and `lookup_family` are never asked |
| `self`, `family`, sealed | its statement and bytes are kept, and it is taken out of the batch before the question of a room | none |
| **`community`, `affiliations`, readable** | the statement and the bytes are kept; then `writer_admission` asks for whom the writer writes | the first one, and then it ends |

`writer_admission` asks, in this order:

1. `active_identity_for_occurrence`, which asks **`list_identity_occurrences_by_occurrence_key`**. For each occurrence it would go on to `list_signed_identity_occurrences_for`,
   `list_identity_occurrences_for` and `list_identity_occurrence_revocations_for`. There is none, so these are not asked.
2. `admission::owner_of`. **Its body is one line: an error, "not carried by this directory"** ("v62: re-sourced on ask::* (was deleted code)"). On every backend. Here it ends.
3. `admission_family_key_ids`, `admission_community_key_ids`, and after them `lookup_community`: never reached.

## 2. The tables, and who fills them

| function | table of SQLite | who writes it |
|---|---|---|
| `list_identity_occurrences_by_occurrence_key`, `list_identity_occurrences_for`, `list_signed_identity_occurrences_for`, and through them `resolve_identity_for_occurrence` | `federation_identity_occurrences` | `store_edition2_occurrence` (through `put_identity_occurrence_edition2`, which nobody calls), `store_planned_local_occurrence` (a door for tests only), `store_planned_occurrence` (no caller), and a genesis, whose list of them is always empty |
| `list_identity_occurrence_revocations_for` | `federation_identity_occurrence_revocations` | `put_identity_occurrence_revocation_edition2`, which nobody calls |
| `lookup_family`, `admission_family_key_ids` | `federation_families` and its widenings | `store_planned_family` and the others beside it: no caller |
| `lookup_community`, `admission_community_key_ids` | `federation_communities` and its widenings | `store_planned_community` and the others beside it: no caller |

None of these writers is written on the new store. The **statements** that say the same are held: occurrences, rooms and their members. They are read by `src/ask` straight from the statements, on both stores.
To answer the nine from them would give answers that SQLite does not give.

**An older SQLite store can have such rows**, from before v62. For step 4: the mover carries them, and then these reads are written with it, or says that it does not.

The five that SQLite's versions call inside: `list_families_for_member` and `list_communities_for_member` are asked only behind `owner_of`; `attesting_identity_type` and the two `store_planned_` functions are not on this way. None is needed.

## 3. The other ways to the nine

| | from | why no function is needed |
|---|---|---|
| `list_identity_occurrences_for` | `Engine::nodes_stewarded_by` | the door is an error on SQLite too: `steward_bindings_of` is one line like `owner_of` (ran). It asks for the person itself, so it fails with every answer |
| `lookup_community` | `fold::hold_window_secs`, `fold::lapse_short_counted_rows` | nothing in the crate calls the second, and only it calls the first |
| the four of occurrences | `delivered_to_requester` and `proposal_withdrawn` (`edition2`), `session_claim::handler_for` | nothing in the crate calls them. They are `pub`, so a host could; Edge's adapter names none of them (`NOT-YET-DOORS.md`) |

## 4. What is written

`list_identity_occurrences_by_occurrence_key` answers the empty list and reads nothing, as `list_settled_edition2_roster_proposals` does (KEYS.md, section 5). There is no fact that could be damaged or lost, so it is in no table for lost facts. **With it
the new store says of a trace in a room what SQLite says, word for word.**

The other eight stay "not yet". If somebody puts `owner_of` back, they name themselves at the first trace, and the test here fails on both stores.

## 5. The fault of today's Persist, for the owner

Ran on SQLite and on the new store:

- **A trace in a room gets the error `writer principal: ... owner_of is not carried by this directory`, always.** It is a store error, which tells a sender to try again later. It can try for ever.
- **Its statement is held all the same**, and by the code its bytes too: they are written before the question is asked. SQLite has no row of its events.
- **One such trace takes its whole batch with it.** The public traces beside it are held as statements, and their events are not written. Sent again without it they are taken.

On the new store the question decides nothing: it is asked for the rows of a trace, and this store keeps none. A repair is in `owner_of` or in `ingest.rs`, not in a backend.

## 6. Why no test took this way

`tests/ceg_traces.rs` sends a public trace through the engine. The tests in `tests/qa_harness.rs` build the pipeline on a backend of their own and take no address. None sends one that is placed in a room.

## 7. The tests

`tests/ceg_room_traces.rs`, four tests on both stores: a trace in a room of either kind, sent twice; a batch with a public one; the two scopes that have to be sealed; `nodes_stewarded_by`. Before the read was written two of them failed on the new store, at "not yet".

**Not tested:** a sealed trace at this door, since nothing here can make one; a store from before v62.
