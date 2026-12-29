# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- State at 2026-12-29 03:39 UTC: **302,682 steps in 292 worlds, 13,414,340 reads of each side, no difference but the allowed ones below.**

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
| 21,062 | after an open the new store cannot say what changed before it |
| 8 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 124,507 | a statement through Ask |
| 99,438 | a statement through Put |
| 36,630 | a statement through Engine |
| 12,028 | Receive |
| 8,270 | Chunk |
| 6,004 | Manifest |
| 3,485 | KeepBytes |
| 2,862 | Mark |
| 2,860 | Finalize |
| 2,554 | Takedown |
| 1,876 | Cut |
| 1,130 | Purge |
| 794 | TakedownSweep |
| 95 | WithdrawalSweep |
| 77 | Reopen |
| 72 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 390,166 | 373,538 |
| addressed_to | 76,444 | 28,938 |
| at_address | 87,563 | 84,645 |
| authored_in_family | 335,354 | 322,656 |
| blob | 221,702 | 74,059 |
| blob_associations | 48,214 | 3,240 |
| blob_first_seen | 48,226 | 24,729 |
| blob_head | 203,371 | 99,435 |
| blob_is_a_disclosure | 18,367 | 8,839 |
| blob_len | 25,070 | 12,374 |
| blob_provenance | 48,158 | 24,719 |
| blob_range | 32,711 | 11,532 |
| blob_received_under | 203,355 | 15,428 |
| changed_since | 335,333 | 332,635 |
| changed_since_foreign | 29,681 | 3,282 |
| chunk_positions | 53,096 | 13,667 |
| contacts | 26,360 | 26,360 |
| dag_chunks | 53,106 | 9,415 |
| device_grants_by | 35,435 | 8,010 |
| device_grants_to | 43,965 | 3,971 |
| devices | 33,757 | 6,465 |
| duty_holders | 6,703 | 4,953 |
| erased_row | 246,559 | 6,283 |
| family | 293,772 | 288,496 |
| file_blobs_of | 210,105 | 107,283 |
| file_bytes | 25,094 | 9,618 |
| file_chunk | 7,713 | 1,646 |
| file_chunks | 14,493 | 6,312 |
| file_head | 9,158 | 3,693 |
| file_holders | 33,925 | 27,619 |
| file_holdings | 46,244 | 30,941 |
| file_manifest | 40,886 | 18,507 |
| file_plan | 40,969 | 18,497 |
| file_received_by | 5,972 | 4,719 |
| file_rows_of_stream | 8,926 | 8,557 |
| first_held | 476,492 | 447,898 |
| first_held_each | 505,841 | 475,482 |
| generation | 302,682 | 302,682 |
| grant_reading | 8,799 | 6,347 |
| grantable | 3,656 | 2,639 |
| grants_to | 6,367 | 6,367 |
| has_blob | 24,947 | 15,362 |
| heads | 319,674 | 308,236 |
| held_reason | 67,562 | 67,562 |
| held_rows | 5,443 | 0 |
| key_ends | 26,929 | 1,181 |
| key_lane | 30,131 | 29,654 |
| lacks | 226,766 | 7,278 |
| linked_keys | 26,348 | 7,408 |
| list_waiting | 33,809 | 33,663 |
| live_config | 1,553 | 925 |
| load_row | 503,714 | 503,714 |
| may_offer_blob | 4,139 | 3,419 |
| may_offer_file_blob | 4,135 | 3,376 |
| may_receive | 12,577 | 12,553 |
| may_receive_blob | 4,157 | 3,455 |
| may_receive_file_blob | 4,001 | 3,279 |
| may_serve | 21,223 | 21,210 |
| mint_is_open | 3,616 | 658 |
| mls_branch_standing | 2,576 | 743 |
| mls_commit_head | 788 | 762 |
| mls_package_servable | 3,344 | 3,164 |
| mls_package_spent_by | 7,705 | 1,967 |
| mls_signer_voice | 1,635 | 973 |
| mls_welcome_counts | 1,017 | 0 |
| mls_welcome_starts | 851 | 238 |
| naming | 506,867 | 473,368 |
| objects | 29,736 | 15,590 |
| occurrence_concluded | 4,852 | 933 |
| of_key | 587,987 | 569,454 |
| open_of_key | 341,361 | 322,072 |
| over_key | 5,203 | 5,196 |
| owed_files | 8,014 | 3,365 |
| pending_of | 6,695 | 2,702 |
| person_directory | 26,376 | 25,983 |
| person_keys | 33,807 | 30,856 |
| person_of_key | 32,608 | 29,136 |
| person_rows | 5,003 | 4,955 |
| placement | 226,875 | 56,016 |
| public_key | 54,500 | 21,883 |
| purge_execution | 35,906 | 10,109 |
| purge_executions_since | 36,443 | 34,132 |
| read_file | 46,085 | 3,441 |
| refused_peers | 2,589 | 1,952 |
| revocations_for | 55,076 | 657 |
| room | 11,476 | 8,450 |
| rooms_of | 26,330 | 25,934 |
| roster_heads | 11,615 | 8,607 |
| row_reading | 7,293 | 5,478 |
| row_stub | 271,048 | 6,658 |
| rows_about_in_family | 5,014 | 4,710 |
| seal_recipients | 4,216 | 2,528 |
| seals | 11,834 | 7,036 |
| statement | 534,751 | 504,148 |
| statement_for_peer | 12,467 | 11,119 |
| statement_ids_since | 29,964 | 29,884 |
| statements_since | 59,317 | 58,610 |
| stored_range | 15,829 | 2,168 |
| stream_chunks | 39,761 | 39,761 |
| stream_head | 39,839 | 30,766 |
| subs_of_family | 66,003 | 57,107 |
| tombstone_notices | 160,676 | 2,058 |
| tombstoned | 629,415 | 8,133 |
| tombstones_of | 36,012 | 36,012 |
| voice_readings | 7,486 | 7,068 |
| voice_status | 7,473 | 7,473 |
| voices | 528,273 | 493,986 |
| waiting_on | 476,484 | 111,230 |
| where_lane | 62,160 | 60,741 |
| where_naming | 572,410 | 432,391 |
| where_occurrence_key | 62,111 | 24,409 |
| where_over | 70,196 | 68,998 |
| where_over_in | 29,718 | 2,778 |
| where_past | 69,602 | 69,566 |
| where_signer | 311,727 | 311,621 |
| where_sub | 311,940 | 311,749 |
| where_targeted_by_record | 249,059 | 1,747 |
| where_targeting | 7,604 | 7,494 |
| withdrawals | 224,439 | 17,662 |
| withheld_bytes | 66,938 | 841 |
| withheld_row | 355,447 | 5,715 |
