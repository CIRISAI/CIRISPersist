# Where the doors of the dial, of a trace and of group 2 swallow an error

`tests/beside/SWALLOWED.md` (branch `ceg-store/s2-beside`, 920021bb) lists 89 places that turn an error into an answer without a word, and 23 that log it. This says which of them lie on
the way of the doors of `DIAL.md`, `ROOM-TRACES.md` and `DOORS-2.md`, and which way the answer then errs. **All of it is read, nothing was run.** Which place a door reaches was worked out
from the compiler's calls (MIR), as `callers.py` does it; "reached" means that there is a way through the code.

## In short

- **No place of the 112 lies on a read of my part.** The errors of `dial_hints_for`, `list_dial_hints`, `remove_dial_hints`, the `blackhole_*`, `delegations_to`, `nodes_stewarded_by`,
  `list_canonical_withdrawals`, `lookup_by_id` and `refuse_edition2_signer` reach the caller of the door.
- Ten places lie on the way of `receive_and_persist`, `record_dial_hints`, `record_equivocations` and `community_dek_set_retain_past_epochs`. Six change no answer but a name or a log line, one holds back. **Three can let through: `project_key_revocations`, for a time and not by an error of the store, and the two of `counting_at`.**

## The table

| place | doors | whose error | the answer then | errs |
|---|---|---|---|---|
| `ask/rows.rs:1240` `held` | trace, dial, equivocations | `Scan::kept`: `edition2_generation` and what brings the kept state up to date | the read runs without the kept state | not: the same reads, slower |
| `ask/rows.rs:816` `proof_state` | the same three | `Scan::kept`, as above | a proof is run again | not |
| `ask/admit.rs:922` `judge` | trace | `Scan::kept`, as above | that this voice is proven is not remembered | not: it is proven again at the next read |
| `ask/rows.rs:864` `proofs_write` (logged) | the same three | `note_voice_proofs`, a write | proofs are not kept over a start | not |
| `ask/seats.rs:951` `log_live_signers_rows` | the same three | `edition2_rows_where` | a line is missing in the log of verdicts | not |
| `engine.rs:3828` `receive_and_persist_with` | trace | `local_derived_key_id`, which asks the signer and no store | the signer's alias stands as the scrubbing key | a wrong name; nothing about the store |
| `engine.rs:4157` `resolve_minter_sentinels_at_boot` | the number of epochs | the same | the backend counts what is left and refuses | holds back. Not reached on the new store: `minter_sentinel_resolved` is always true there |
| `federation/edition2/projection.rs:383` `project_key_revocations` | trace: only by the general door for statements, and only for a key record or a revocation | `key_ends_of`. **An error of the store is passed on.** Swallowed is only "not all held yet" | the table of revocations gets no line now; the next row of the key does it | lets through, for that long, for those who read the table. Its text says that no gate for statements does |
| **`ask/moderation.rs:882` and `:914` `counting_at`** | trace, if its bytes have a tombstone of a members' action | `concluded_room`, `person_keys`: any error, the store's too | who counts at a head is "not readable". A flag or an answer whose past is not all held is then left out, with a line for debugging at most | **both ways.** Without a moderator's flag a report can read as "kept", and its tombstone is passed over: the bytes are taken. Without a vote to keep, the tombstone stands |

To the last one: the same function reads the room again (`concluded_room_with`) and passes that error on. So an error that lasts reaches the caller. One that comes once does not.

## Beside the list

The script does not see `matches!(x.await, Ok(..))`. One such pair lies on the way of a trace's bytes: `ask/takedown.rs:396` and `:402`, `notice_stands`. Any error there reads as "the takedown stands". It holds back, and its
text says that this is meant.
