# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- State at 2026-12-29 02:28 UTC: **206,751 steps in 198 worlds, 9,236,274 reads of each side, no difference but the allowed ones below.**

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
| 14,276 | after an open the new store cannot say what changed before it |
| 6 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 84,866 | a statement through Ask |
| 67,669 | a statement through Put |
| 25,072 | a statement through Engine |
| 8,309 | Receive |
| 5,807 | Chunk |
| 4,180 | Manifest |
| 2,379 | KeepBytes |
| 1,966 | Finalize |
| 1,961 | Mark |
| 1,729 | Takedown |
| 1,318 | Cut |
| 785 | Purge |
| 548 | TakedownSweep |
| 66 | WithdrawalSweep |
| 52 | Reopen |
| 44 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 267,613 | 256,280 |
| addressed_to | 52,640 | 19,562 |
| at_address | 60,276 | 58,259 |
| authored_in_family | 230,042 | 221,372 |
| blob | 153,821 | 51,325 |
| blob_associations | 33,745 | 2,155 |
| blob_first_seen | 33,768 | 17,298 |
| blob_head | 141,236 | 69,068 |
| blob_is_a_disclosure | 12,998 | 6,268 |
| blob_len | 17,613 | 8,680 |
| blob_provenance | 33,703 | 17,283 |
| blob_range | 22,832 | 8,103 |
| blob_received_under | 141,195 | 10,368 |
| changed_since | 228,983 | 227,257 |
| changed_since_foreign | 20,301 | 2,163 |
| chunk_positions | 36,985 | 9,640 |
| contacts | 18,279 | 18,279 |
| dag_chunks | 36,949 | 6,551 |
| device_grants_by | 24,525 | 5,488 |
| device_grants_to | 30,225 | 2,720 |
| devices | 23,366 | 4,478 |
| duty_holders | 4,643 | 3,442 |
| erased_row | 171,544 | 4,382 |
| family | 200,127 | 196,550 |
| file_blobs_of | 145,734 | 74,831 |
| file_bytes | 17,703 | 6,776 |
| file_chunk | 5,235 | 1,139 |
| file_chunks | 10,059 | 4,394 |
| file_head | 6,370 | 2,573 |
| file_holders | 23,422 | 19,028 |
| file_holdings | 32,155 | 21,565 |
| file_manifest | 28,451 | 12,918 |
| file_plan | 28,465 | 12,885 |
| file_received_by | 4,145 | 3,265 |
| file_rows_of_stream | 6,133 | 5,869 |
| first_held | 328,200 | 308,639 |
| first_held_each | 348,221 | 327,461 |
| generation | 206,751 | 206,751 |
| grant_reading | 6,135 | 4,460 |
| grantable | 2,465 | 1,797 |
| grants_to | 4,427 | 4,427 |
| has_blob | 17,498 | 10,736 |
| heads | 218,106 | 210,382 |
| held_reason | 46,983 | 46,983 |
| held_rows | 3,727 | 0 |
| key_ends | 18,703 | 830 |
| key_lane | 20,757 | 20,427 |
| lacks | 157,998 | 5,140 |
| linked_keys | 18,253 | 5,058 |
| list_waiting | 23,300 | 23,203 |
| live_config | 1,026 | 641 |
| load_row | 346,779 | 346,779 |
| may_offer_blob | 2,877 | 2,400 |
| may_offer_file_blob | 2,759 | 2,256 |
| may_receive | 8,616 | 8,601 |
| may_receive_blob | 2,852 | 2,378 |
| may_receive_file_blob | 2,784 | 2,314 |
| may_serve | 14,948 | 14,939 |
| mint_is_open | 2,424 | 451 |
| mls_branch_standing | 1,803 | 528 |
| mls_commit_head | 541 | 521 |
| mls_package_servable | 2,277 | 2,136 |
| mls_package_spent_by | 5,384 | 1,409 |
| mls_signer_voice | 1,116 | 677 |
| mls_welcome_counts | 666 | 0 |
| mls_welcome_starts | 591 | 164 |
| naming | 347,916 | 325,031 |
| objects | 20,463 | 10,833 |
| occurrence_concluded | 3,284 | 634 |
| of_key | 401,331 | 388,690 |
| open_of_key | 232,968 | 219,747 |
| over_key | 3,550 | 3,543 |
| owed_files | 5,516 | 2,337 |
| pending_of | 4,644 | 1,881 |
| person_directory | 18,297 | 18,029 |
| person_keys | 23,270 | 21,263 |
| person_of_key | 22,470 | 20,017 |
| person_rows | 3,471 | 3,446 |
| placement | 158,072 | 38,913 |
| public_key | 37,399 | 14,946 |
| purge_execution | 24,505 | 7,031 |
| purge_executions_since | 24,932 | 23,424 |
| read_file | 31,952 | 2,321 |
| refused_peers | 1,725 | 1,332 |
| revocations_for | 37,872 | 448 |
| room | 7,875 | 5,814 |
| rooms_of | 18,242 | 17,969 |
| roster_heads | 8,010 | 5,963 |
| row_reading | 5,003 | 3,777 |
| row_stub | 188,223 | 4,645 |
| rows_about_in_family | 3,434 | 3,233 |
| seal_recipients | 2,910 | 1,740 |
| seals | 8,064 | 4,754 |
| statement | 368,266 | 347,357 |
| statement_for_peer | 8,453 | 7,530 |
| statement_ids_since | 20,439 | 20,386 |
| statements_since | 40,476 | 40,017 |
| stored_range | 10,864 | 1,464 |
| stream_chunks | 27,633 | 27,633 |
| stream_head | 27,659 | 21,559 |
| subs_of_family | 45,178 | 39,059 |
| tombstone_notices | 109,982 | 1,437 |
| tombstoned | 432,830 | 5,715 |
| tombstones_of | 24,606 | 24,606 |
| voice_readings | 5,103 | 4,818 |
| voice_status | 5,123 | 5,123 |
| voices | 363,557 | 340,067 |
| waiting_on | 328,194 | 77,472 |
| where_lane | 42,638 | 41,672 |
| where_naming | 393,764 | 296,401 |
| where_occurrence_key | 42,699 | 16,754 |
| where_over | 48,061 | 47,231 |
| where_over_in | 20,224 | 1,907 |
| where_past | 47,737 | 47,714 |
| where_signer | 212,906 | 212,837 |
| where_sub | 213,012 | 212,886 |
| where_targeted_by_record | 173,262 | 1,187 |
| where_targeting | 5,219 | 5,141 |
| withdrawals | 156,402 | 12,325 |
| withheld_bytes | 46,226 | 601 |
| withheld_row | 246,115 | 4,064 |
