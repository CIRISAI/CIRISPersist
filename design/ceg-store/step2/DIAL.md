# The dial hints: how a node can be reached, from a code this device was shown

Four functions of `src/store/ceg/rest.rs`: `put_dial_hints`, `dial_hints_for`, `list_dial_hints`, `remove_dial_hints`. Edge's own suite
found that they were missing; no test of Persist with an address reached them. "Ran" means that `tests/ceg_dial.rs` shows it. All else is read.

## What SQLite does

The table `ceg_dial_hints`: `node` (the key), `body` (the whole record as JSON), `recorded_at_ms`. Each function is one statement of SQL.

| | the answer |
|---|---|
| `put` of a node that is there | the whole record is replaced, nothing is merged (ran) |
| `dial_hints_for` | the record, or none |
| `list_dial_hints` | all, by the node's id as text (ran) |
| `remove` | whether one was there (ran) |
| what removes one | only a call of `Engine::remove_dial_hints`. In this repository only the Python surface calls that. **No erasure, no purge and no removal of a contact does it by itself**: "a removed contact keeps none" is the host's to do |

**Before the put**, in `edition2::contact::record_dial_hints`, above the backend: the node and the identity have to be ids; the bounds of a code; the transport key must not be the
federation key of the node, of the code's identity, or of the owner whom the Kernel names. Then `recorded_at_ms` is set to this device's clock, whatever the caller gave. A refusal writes nothing (ran).

The record is this device's own: never signed, never served, and in no statement. **So it cannot be worked out again.** The code, shown again, brings it back.

## On the new store

| space | key | value |
|---|---|---|
| `DIAL_HINTS` | SHA-256 of the node's id | the record, as SQLite's `body` has it |

- Each write is one `change` under the one lock, so nothing can be half done.
- The list is sorted after it is read, since the keys are hashes.
- What a code said is in no file when the call that replaced or removed it has returned (ran). **The key stays** until a tidying. It is a plain hash of the node's id, as with `KEYS`, `PEERS` and `ROUTES`: whoever has the
  store's files and knows a node's id can see that there once was a hint for it.
- A damaged record is an error for who asks for its node. The list serves the rest, and the host is told of it by its key. A new code mends it, and it can be removed (ran).

**In a store that lost facts** all three answer, and the answer is counted (the owner's decision). What was proposed before it:

| read | what a wrong "none" costs | what `Stop` costs | proposal |
|---|---|---|---|
| `dial_hints_for` | the node is not dialled by its code. The code, shown again, mends it | **any node that never had a hint cannot be asked about either**, and that may be most: the dialler gets an error in place of "none" | GoOn |
| `list_dial_hints` | a contact is missing in the list and the list looks whole | nobody can be dialled from the list, for ever | GoOn |
| `remove_dial_hints` | "none was held" though its text may still be in a damaged record. A person thinks the contact is gone | the call says that it cannot be sure | Stop |

A hint decides nothing: every row that comes over the dialled way goes through the door like any other.

## The tests

`tests/ceg_dial.rs`. The first three go through the engine's doors and run on both stores:

- what is kept, replaced, listed and removed; the device's own time;
- what the door refuses, by the bounds, by the node's key and by its owner's, changes nothing;
- the same after a close and an open.

For the new store alone: 600 random calls beside SQLite, with every read compared after each call and four closes and opens; damage; a store that lost facts; the files.

**11 mistakes were planted, one at a time, and each was caught.** Not tested: a power cut on these functions; Edge's five tests, which Edge runs.
