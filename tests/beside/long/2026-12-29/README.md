# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- State at 2026-12-29 01:06 UTC: **102,950 steps in 99 worlds, 4,591,003 reads of each side, no difference but the allowed ones below.**

The files `part-*.jsonl.gz` are the keep file (`BESIDE_KEEP`), one line for each world that ended. The worlds are made
from seeds: nothing in them is of a real node. To go on elsewhere: build the two commits above, unpack the parts in order
into one file, put the first 8 bytes of the new test program's SHA-256 in place of the old ones in `program`
(another machine can build other bytes from the same source), and run `the_long_run` with `BESIDE_KEEP` and the settings
above.

Two reads that say little in this run: `mls_welcome_counts` never had a Welcome that counts (mended in the test after the run
began), and `held_rows` is always empty.

## Allowed differences, and what was left out

| how often | what |
|---|---|
| 7,293 | after an open the new store cannot say what changed before it |
| 4 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 42,214 | a statement through Ask |
| 33,760 | a statement through Put |
| 12,542 | a statement through Engine |
| 4,147 | Receive |
| 2,869 | Chunk |
| 2,101 | Manifest |
| 1,119 | KeepBytes |
| 978 | Mark |
| 972 | Finalize |
| 868 | Takedown |
| 655 | Cut |
| 376 | Purge |
| 266 | TakedownSweep |
| 40 | WithdrawalSweep |
| 22 | Reopen |
| 21 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 133,168 | 127,507 |
| addressed_to | 26,131 | 9,428 |
| at_address | 29,946 | 29,022 |
| authored_in_family | 114,253 | 109,929 |
| blob | 76,412 | 26,568 |
| blob_associations | 16,730 | 1,080 |
| blob_first_seen | 16,732 | 8,942 |
| blob_head | 70,229 | 35,809 |
| blob_is_a_disclosure | 6,467 | 3,293 |
| blob_len | 8,785 | 4,550 |
| blob_provenance | 16,718 | 8,945 |
| blob_range | 11,407 | 4,214 |
| blob_received_under | 70,194 | 4,970 |
| changed_since | 113,975 | 113,144 |
| changed_since_foreign | 10,118 | 1,107 |
| chunk_positions | 18,447 | 5,144 |
| contacts | 9,054 | 9,054 |
| dag_chunks | 18,426 | 3,331 |
| device_grants_by | 12,238 | 2,716 |
| device_grants_to | 15,078 | 1,350 |
| devices | 11,659 | 2,270 |
| duty_holders | 2,336 | 1,740 |
| erased_row | 84,990 | 2,200 |
| family | 99,755 | 97,883 |
| file_blobs_of | 72,483 | 38,986 |
| file_bytes | 8,861 | 3,574 |
| file_chunk | 2,681 | 633 |
| file_chunks | 5,007 | 2,310 |
| file_head | 3,165 | 1,350 |
| file_holders | 11,675 | 9,289 |
| file_holdings | 15,953 | 10,706 |
| file_manifest | 14,048 | 6,669 |
| file_plan | 14,116 | 6,689 |
| file_received_by | 2,077 | 1,589 |
| file_rows_of_stream | 3,076 | 2,950 |
| first_held | 163,100 | 153,389 |
| first_held_each | 173,028 | 162,724 |
| generation | 102,950 | 102,950 |
| grant_reading | 3,056 | 2,200 |
| grantable | 1,241 | 913 |
| grants_to | 2,186 | 2,186 |
| has_blob | 8,653 | 5,473 |
| heads | 108,848 | 105,022 |
| held_reason | 23,287 | 23,287 |
| held_rows | 1,870 | 0 |
| key_ends | 9,285 | 408 |
| key_lane | 10,354 | 10,194 |
| lacks | 78,283 | 2,564 |
| linked_keys | 9,060 | 2,502 |
| list_waiting | 11,512 | 11,462 |
| live_config | 519 | 329 |
| load_row | 172,362 | 172,362 |
| may_offer_blob | 1,472 | 1,238 |
| may_offer_file_blob | 1,362 | 1,115 |
| may_receive | 4,288 | 4,282 |
| may_receive_blob | 1,418 | 1,188 |
| may_receive_file_blob | 1,399 | 1,176 |
| may_serve | 7,441 | 7,438 |
| mint_is_open | 1,237 | 229 |
| mls_branch_standing | 897 | 280 |
| mls_commit_head | 255 | 252 |
| mls_package_servable | 1,154 | 1,100 |
| mls_package_spent_by | 2,645 | 713 |
| mls_signer_voice | 581 | 364 |
| mls_welcome_counts | 365 | 0 |
| mls_welcome_starts | 293 | 83 |
| naming | 172,770 | 161,395 |
| objects | 10,194 | 5,374 |
| occurrence_concluded | 1,676 | 332 |
| of_key | 200,077 | 193,781 |
| open_of_key | 116,212 | 109,678 |
| over_key | 1,797 | 1,794 |
| owed_files | 2,758 | 1,112 |
| pending_of | 2,299 | 920 |
| person_directory | 9,086 | 8,969 |
| person_keys | 11,559 | 10,573 |
| person_of_key | 11,176 | 9,981 |
| person_rows | 1,725 | 1,712 |
| placement | 78,243 | 19,424 |
| public_key | 18,627 | 7,471 |
| purge_execution | 12,145 | 3,497 |
| purge_executions_since | 12,309 | 11,541 |
| read_file | 15,799 | 1,258 |
| refused_peers | 883 | 688 |
| revocations_for | 18,832 | 219 |
| room | 3,921 | 2,888 |
| rooms_of | 9,092 | 8,974 |
| roster_heads | 3,957 | 2,947 |
| row_reading | 2,488 | 1,865 |
| row_stub | 93,425 | 2,314 |
| rows_about_in_family | 1,715 | 1,618 |
| seal_recipients | 1,484 | 862 |
| seals | 3,993 | 2,358 |
| statement | 183,178 | 172,793 |
| statement_for_peer | 4,313 | 3,860 |
| statement_ids_since | 10,111 | 10,087 |
| statements_since | 20,087 | 19,842 |
| stored_range | 5,547 | 772 |
| stream_chunks | 13,775 | 13,775 |
| stream_head | 13,734 | 10,861 |
| subs_of_family | 22,363 | 19,273 |
| tombstone_notices | 54,269 | 711 |
| tombstoned | 214,937 | 2,908 |
| tombstones_of | 12,100 | 12,100 |
| voice_readings | 2,560 | 2,410 |
| voice_status | 2,576 | 2,576 |
| voices | 180,850 | 169,160 |
| waiting_on | 163,096 | 38,335 |
| where_lane | 21,259 | 20,799 |
| where_naming | 195,477 | 147,183 |
| where_occurrence_key | 21,273 | 8,416 |
| where_over | 23,872 | 23,455 |
| where_over_in | 10,234 | 981 |
| where_past | 23,603 | 23,588 |
| where_signer | 106,114 | 106,081 |
| where_sub | 106,100 | 106,054 |
| where_targeted_by_record | 85,855 | 587 |
| where_targeting | 2,539 | 2,496 |
| withdrawals | 77,440 | 6,172 |
| withheld_bytes | 22,856 | 288 |
| withheld_row | 121,852 | 2,048 |
