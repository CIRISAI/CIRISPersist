# How persist answers the Kernel's case questions

The model-world harness (`tests/model_worlds.rs`, `tests/world_*.rs`) and
`tests/ask_seats.rs` ask each question of a Kernel case through the persist read a
consumer calls. This file maps the two, for the Kernel to check.

A question whose function has no row here is reported as `UNMAPPED` in the
harness output; it is never skipped silently. The expected answers are the case's
own, computed by the Kernel's models; persist never types one in.

## Functions

| Kernel function | persist read | compared as | status |
|---|---|---|---|
| `seat::person_keys` | `ask::seats::person_keys(dir, key)` | key names, as a set | mapped |
| `seat::person_at` | `ask::seats::person_at(dir, key, at)` | the person's key name, or null | mapped. At an `act:ack` that names two acts, persist answers `UndecidedAt`: 6 questions, open with the Kernel |
| `seat::conclude`, `layers::conclude` | `ask::seats::row_concluded(dir, row)` | true or false | mapped |
| `seat::Seats::roster` | `ask::seats::concluded_room(dir, group)`, then `roster()` | key names, as a set | mapped |
| `seat::Seats::stands` | `concluded_room`, then `stands(key, scope, obj, None)` | true or false | mapped. A duty seat under an authored `self:delegates_to` is not asked |
| `seat::Seats::holders` | `concluded_room`, then `holders(scope, obj, None)` | key names, as a set | mapped, as above |
| `seat::Seats::dissolved` | `concluded_room`, then `dissolved(obj)` | true or false | mapped |
| receives (world #1) | `ask::audience::may_receive(dir, row, peer)` | Yes or No | mapped (`tests/world_in_room_node_binding.rs`) |
| `seat::device_list_owed` | `Engine::list_owed(person, peer)` | row ids, as a set | **not connected**: `Engine::list_owed` passes `NoRule`, which owes nothing. 63.3 connects the Kernel's function |
| `seat::next_change_names` | the cites of Server's list-change calls (`device_removal_next_citing`) | row ids, as a set | to be mapped with check_device_list and Server's flows |
| `seat::Seats::owner`, `seat::nodes_of` | candidates: `ask::seats::owner_reading`, `ask::audience::owned_nodes` | | UNMAPPED. The `persons.nodes_*` cases are not answered by the seat lane |
| `key_end::conclude_rule`, `key_end::successor`, `seat::final_by_ack`, `seat::voices_with` | | | UNMAPPED in the harness. The keyview cases are read by `tests/door_admit.rs`, `tests/ask_rows.rs` and `tests/ask_scoring.rs` |

## Answer words

| the model | persist |
|---|---|
| a row stands (concludes) | `row_concluded` → `Ok(true)` |
| a row does not stand (refused by a rule, contested, undone) | `row_concluded` → `Ok(false)` |
| waits: a row the reading needs is not held | `Err(AskError::Waiting { lacks, not_presentable })` |
| undecided | `Err(AskError::Undecided { .. })`, or `UndecidedAt { .. }` at a stated row |
| two tips | `Err(AskError::Rivals(..))` |
| the door refuses the statement (malformed, a bad signature, a future instant) | `Engine::put_edition2_statement` → `Err`; nothing is held |
| held, waiting on rows it names | `StatementOutcome::Pending` |
| owed | `list_owed`'s `owed` |
| never to be given | `list_owed`'s `not_giveable` |
| receives / does not receive | `MayReceive::Yes` / `MayReceive::No`. `MayReceive::Undecided { why }` where the crate refuses the row or leaves it undecided |

## Conventions

- Keys and rows are named by the case's labels. Sets are compared sorted.
- A refusal is compared by its kind alone (`Waiting`, `Undecided`, ...), never by
  the ids it carries.
- Rows arrive through the statement door (`Engine::put_edition2_statement`), in
  each of the case's orders. A case's own `delivery_order` and `orders` are used
  where it has them.
- Instants: `$ms` values are read as given. A question's `now` is resolved against
  the case's epoch.
- A difference that a CC ruling makes intended is recorded in the Kernel's
  `data/divergences.tsv`, never as a skip here.
