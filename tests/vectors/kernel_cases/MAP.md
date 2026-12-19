# How persist answers the Kernel's case questions

The model-world harness (`tests/model_worlds.rs`, `tests/world_*.rs`) and
`tests/ask_seats.rs` ask each question of a Kernel case through the persist read a
consumer calls. Both use one map, `tests/common/kernel_cases.rs`. This file
describes that map for the Kernel to check. The Kernel reviewed the first version
on 2026-12-18, and its corrections are applied here.

- **Pin.** Persist pins kernel-v0.7.16. The minted files here
  (`seats_minted.json`, `persons_074_minted.json`, `voices_minted.json`) carry
  answers from older Kernel tags. When persist next moves its pin, it will read the
  Kernel's own `tests/vectors` at that tag, `keyview.json` included.
- **Unmapped questions.** A question whose function has no row here is reported as
  `UNMAPPED` and fails the run. It is never skipped silently.
- **Expected answers** are the case's own, computed by the Kernel's models. Persist
  never types one in.

## Functions

| Kernel function | persist read | compared as | status |
|---|---|---|---|
| `seat::person_keys` | `ask::seats::person_keys(dir, key)` | key names, as a set | mapped |
| `seat::person_at` | `ask::seats::person_at(dir, key, at)` | the person's key name, or null | mapped. `at` is read for its past alone: an `act:ack` over several acts is read as a row of no kind that names each act, as the Kernel's vectors present the row asked at (since 63.3.0). Where a receipt is itself counted (`final_by_ack`), persist still refuses it |
| `seat::conclude`, `layers::conclude` | `ask::seats::row_concluded(dir, row)` | true or false | mapped, with a limit: `row_concluded` answers `seat::stands`, not membership of the concluded set (see the answer words). The two differ on a counted change of a device list, so a question of this kind about a list change (`identity:occurrence`, `identity:occurrence_revocation`) fails as unmapped and is never answered |
| `seat::Seats::roster` | `ask::seats::concluded_room(dir, group)`, then `roster()` | key names, as a set | mapped. Persist finds a room by its group id; the case names its founding row |
| `seat::Seats::stands` | `concluded_room`, then `stands(key, scope, obj, None)` | true or false | mapped, asked with no anchor reader (root `None`). A duty seat under an authored `self:delegates_to` is not asked. The three `seat.root.*` cases, asked with an anchor reader, are UNMAPPED |
| `seat::Seats::holders` | `concluded_room`, then `holders(scope, obj, None)` | key names, as a set | mapped, as for `stands` |
| `seat::Seats::dissolved` | `concluded_room`, then `dissolved(obj)` | true or false | mapped |
| `seat::Seats::owner` | `ask::seats::owner_reading(dir, node, bindings, Reader::Everyone).owner`, over `rows::rows_about_in_family(dir, ownership, node)` | a key name, or null | mapped. This is the live owner (revocations read, as `live_owner` reads it), where the case names the plain `Seats::owner`; the two agree on every question, none of which holds a revocation. The product read also leaves out in-room bindings (the crate-private `not_by_room_keys`); no case holds one |
| `seat::nodes_of` | `ask::audience::owned_nodes(dir, person)`, each `.node` | key names, as a set | mapped. It is the union over the person's keys, where the case asks with one key; every case is a one-key person |
| receives (world #1) | `ask::audience::may_receive(dir, row, peer)` | Yes or No | mapped (`tests/world_in_room_node_binding.rs`). `may_receive` is persist's `PeerStanding` stand-in, not `audience::receives`, so this row tests the stand-in against the model |
| `seat::device_list_owed` | `Engine::list_owed(person, peer)` | row ids, as a set | no case yet (the reference is `check_device_list.py`). Until 63.3.0 the Engine passed `NoRule`, which owes nothing. 63.3.0 runs the Kernel's function over every row of the person, each with its instant, with `received` the person's device rows the peer may receive (each also in the concluded set). `not_giveable` is persist's own list and has no Kernel word |
| `seat::next_change_names` | the draft of a removal's ask: `head` plus `further_heads` against heads, `refs.also.cites` (minus persist's own `key:record` and occurrence rows) against cites, in a world with no held request | the pair (heads, cites), each a set | no case yet (the reference is `check_next_names.py`). Not `voice_landing_cites`, which is a filtered subset |
| `key_end::conclude_rule`, `key_end::successor`, `seat::final_by_ack`, `seat::voices_with` | | | UNMAPPED in the harness. The keyview cases are read by `tests/door_admit.rs`, `tests/ask_rows.rs` and `tests/ask_scoring.rs` |
| keyview's reader-qualified questions (`key.view.reader_took_up` for F, `key.view.reader_never_took_up` for G) | | | UNMAPPED until a persist read goes through `seat::for_reader`. `row_concluded` takes no reader |

## Answer words

| the model | persist |
|---|---|
| concludes and stands | `row_concluded` → `Ok(true)` |
| concludes but does not stand (count open, refused, no change, group void) | `row_concluded` → `Ok(false)` |
| does not conclude | `row_concluded` → `Ok(false)` |
| a named row is not held (the Kernel's conclude folds this into false) | `Err(AskError::Waiting { lacks, not_presentable })`, or a room read that leaves out a stalled membership row. These are one state and never `Ok(false)` |
| several founding rows held under one group id (`group_of`) | `Err(AskError::Rivals(..))` |
| no founding row held under the group id | `Err(AskError::NoRoom)` |
| two tips | no word of its own: `Seats::stands` and `holders` return the guarded fold |
| the door refuses a statement (malformed, a bad signature, a future instant) | `Engine::put_edition2_statement` → `Err`, and nothing is held |
| voices short of a counted row's protocol (the count not yet met) | `StatementOutcome::Pending`. The Kernel's `ProposalState::Pending` is a different meaning |
| owed | `list_owed`'s `owed` |
| receives / does not receive | `MayReceive::Yes` / `MayReceive::No`. A takedown-withheld No is persist's alone |

**Undecided.** No case expects an undecided answer. Persist's `Undecided` and
`UndecidedAt` are mostly its own lane's refusals (the `WHAT_*` reasons), not the
Kernel's `Undecided(names)`. So an `Undecided` against a true/false or a set
expectation counts as a failure. One known gap: `WHAT_OWN_KEY_END` in
`ConcludedRoom::build` refuses `roster`, `stands`, `holders` and `dissolved` for a
room with a seated node or agent whose key has a revocation, where the Kernel
answers them. No case reaches it yet.

**May receive.** `Placed::WaitBundle` should read as a wait, not `Undecided`.
`Placed::Refused(reason)` and the Kernel's `Undecided` both land on
`Undecided { ONLY_COMMONS }`, so the harness cannot tell them apart.

## Conventions

- Keys and rows are named by the case's labels. Sets are compared sorted.
- A refusal is compared by its kind alone (`Waiting`, `Undecided`, ...), never by
  the ids it carries.
- Rows arrive through the statement door (`Engine::put_edition2_statement`), in
  each of the case's orders, on sqlite and postgres. A case's own `delivery_order`
  is used where it has one.
- A difference that a CC ruling makes intended is recorded in the Kernel's
  `data/divergences.tsv`, never as a skip here.
