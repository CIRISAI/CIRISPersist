# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- State at 2026-12-29 04:15 UTC: **405,621 steps in 390 worlds, 18,023,854 reads of each side, no difference but the allowed ones below.**

The files `part-*.jsonl.gz` are the keep file (`BESIDE_KEEP`), one line for each world that ended. The worlds are made
from seeds: nothing in them is of a real node. To go on elsewhere: build the two commits above, unpack the parts in order
into one file, put the first 8 bytes of the new test program's SHA-256 in place of the old ones in `program`
(another machine can build other bytes from the same source), and run `the_long_run` with `BESIDE_KEEP` and the settings
above.

What the run stands for: the code of 08360190, and no later commit. Both sides are built from that one commit, so the run
cannot see a change that alters both sides alike. The last commit gets a run of its own: first the case files, the planted
differences and the lost-facts group, then new seeds from 1,001. Counted apart from it: the test as at 99d46883 on the last
commit, over about 50 seeds of this run picked for their rare steps. The report on that run says which other evidence
covers the code that both sides share.

Two reads that say little in this run: `mls_welcome_counts` never had a Welcome that counts (mended in the test after the run
began), and `held_rows` is always empty.

## Allowed differences, and what was left out

| how often | what |
|---|---|
| 28,361 | after an open the new store cannot say what changed before it |
| 10 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 166,881 | a statement through Ask |
| 133,310 | a statement through Put |
| 49,047 | a statement through Engine |
| 15,917 | Receive |
| 11,084 | Chunk |
| 7,974 | Manifest |
| 4,768 | KeepBytes |
| 3,918 | Finalize |
| 3,836 | Mark |
| 3,432 | Takedown |
| 2,546 | Cut |
| 1,496 | Purge |
| 1,082 | TakedownSweep |
| 127 | WithdrawalSweep |
| 105 | Reopen |
| 98 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 523,683 | 501,354 |
| addressed_to | 102,886 | 38,827 |
| at_address | 117,053 | 113,114 |
| authored_in_family | 450,025 | 432,983 |
| blob | 297,173 | 97,407 |
| blob_associations | 64,478 | 4,295 |
| blob_first_seen | 64,557 | 32,675 |
| blob_head | 272,667 | 131,222 |
| blob_is_a_disclosure | 24,713 | 11,711 |
| blob_len | 33,744 | 16,375 |
| blob_provenance | 64,493 | 32,684 |
| blob_range | 43,999 | 15,238 |
| blob_received_under | 272,643 | 20,671 |
| changed_since | 449,379 | 445,823 |
| changed_since_foreign | 39,669 | 4,482 |
| chunk_positions | 71,042 | 17,789 |
| contacts | 35,446 | 35,446 |
| dag_chunks | 71,060 | 12,473 |
| device_grants_by | 47,585 | 10,689 |
| device_grants_to | 59,188 | 5,238 |
| devices | 45,424 | 8,740 |
| duty_holders | 9,043 | 6,644 |
| erased_row | 332,431 | 8,566 |
| family | 393,751 | 386,743 |
| file_blobs_of | 281,575 | 142,131 |
| file_bytes | 33,655 | 12,623 |
| file_chunk | 10,426 | 2,144 |
| file_chunks | 19,424 | 8,341 |
| file_head | 12,321 | 4,934 |
| file_holders | 45,199 | 36,768 |
| file_holdings | 61,837 | 41,199 |
| file_manifest | 54,683 | 24,398 |
| file_plan | 54,778 | 24,406 |
| file_received_by | 7,951 | 6,278 |
| file_rows_of_stream | 11,948 | 11,465 |
| first_held | 640,645 | 602,019 |
| first_held_each | 680,176 | 639,191 |
| generation | 405,621 | 405,621 |
| grant_reading | 11,856 | 8,500 |
| grantable | 4,878 | 3,529 |
| grants_to | 8,584 | 8,584 |
| has_blob | 33,487 | 20,462 |
| heads | 428,312 | 412,980 |
| held_reason | 91,043 | 91,043 |
| held_rows | 7,235 | 0 |
| key_ends | 36,283 | 1,571 |
| key_lane | 40,574 | 39,930 |
| lacks | 305,964 | 9,897 |
| linked_keys | 35,489 | 10,066 |
| list_waiting | 45,425 | 45,223 |
| live_config | 2,076 | 1,251 |
| load_row | 677,134 | 677,134 |
| may_offer_blob | 5,583 | 4,635 |
| may_offer_file_blob | 5,516 | 4,504 |
| may_receive | 16,866 | 16,833 |
| may_receive_blob | 5,499 | 4,550 |
| may_receive_file_blob | 5,437 | 4,462 |
| may_serve | 28,546 | 28,532 |
| mint_is_open | 4,808 | 861 |
| mls_branch_standing | 3,514 | 984 |
| mls_commit_head | 1,057 | 1,023 |
| mls_package_servable | 4,493 | 4,264 |
| mls_package_spent_by | 10,416 | 2,709 |
| mls_signer_voice | 2,176 | 1,294 |
| mls_welcome_counts | 1,362 | 0 |
| mls_welcome_starts | 1,133 | 315 |
| naming | 682,159 | 637,213 |
| objects | 39,836 | 20,857 |
| occurrence_concluded | 6,518 | 1,276 |
| of_key | 788,386 | 763,574 |
| open_of_key | 457,700 | 431,933 |
| over_key | 6,882 | 6,875 |
| owed_files | 10,686 | 4,462 |
| pending_of | 8,978 | 3,608 |
| person_directory | 35,509 | 34,977 |
| person_keys | 45,499 | 41,526 |
| person_of_key | 43,845 | 39,191 |
| person_rows | 6,782 | 6,725 |
| placement | 306,077 | 75,469 |
| public_key | 73,312 | 29,290 |
| purge_execution | 48,333 | 13,588 |
| purge_executions_since | 48,826 | 45,830 |
| read_file | 61,688 | 4,289 |
| refused_peers | 3,443 | 2,602 |
| revocations_for | 74,273 | 878 |
| room | 15,356 | 11,257 |
| rooms_of | 35,474 | 34,938 |
| roster_heads | 15,587 | 11,465 |
| row_reading | 9,857 | 7,456 |
| row_stub | 365,322 | 9,064 |
| rows_about_in_family | 6,754 | 6,340 |
| seal_recipients | 5,640 | 3,356 |
| seals | 15,918 | 9,349 |
| statement | 719,057 | 677,739 |
| statement_for_peer | 16,786 | 14,976 |
| statement_ids_since | 40,352 | 40,239 |
| statements_since | 79,260 | 78,333 |
| stored_range | 21,284 | 2,908 |
| stream_chunks | 53,237 | 53,237 |
| stream_head | 53,309 | 40,980 |
| subs_of_family | 88,524 | 76,611 |
| tombstone_notices | 216,619 | 2,773 |
| tombstoned | 847,105 | 11,069 |
| tombstones_of | 48,109 | 48,109 |
| voice_readings | 10,022 | 9,493 |
| voice_status | 10,026 | 10,026 |
| voices | 710,083 | 663,845 |
| waiting_on | 640,635 | 149,916 |
| where_lane | 83,511 | 81,594 |
| where_naming | 770,694 | 582,036 |
| where_occurrence_key | 83,453 | 32,818 |
| where_over | 93,987 | 92,359 |
| where_over_in | 39,666 | 3,734 |
| where_past | 93,221 | 93,173 |
| where_signer | 417,995 | 417,856 |
| where_sub | 418,396 | 418,131 |
| where_targeted_by_record | 335,610 | 2,310 |
| where_targeting | 10,187 | 10,032 |
| withdrawals | 302,791 | 23,826 |
| withheld_bytes | 90,290 | 1,148 |
| withheld_row | 479,888 | 7,768 |
