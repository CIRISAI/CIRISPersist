# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- State at 2026-12-29 04:14 UTC: **400,621 steps in 385 worlds, 17,804,879 reads of each side, no difference but the allowed ones below.**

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
| 28,093 | after an open the new store cannot say what changed before it |
| 10 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 164,842 | a statement through Ask |
| 131,611 | a statement through Put |
| 48,466 | a statement through Engine |
| 15,728 | Receive |
| 10,943 | Chunk |
| 7,880 | Manifest |
| 4,722 | KeepBytes |
| 3,869 | Finalize |
| 3,784 | Mark |
| 3,400 | Takedown |
| 2,509 | Cut |
| 1,472 | Purge |
| 1,069 | TakedownSweep |
| 127 | WithdrawalSweep |
| 102 | Reopen |
| 97 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 517,268 | 495,209 |
| addressed_to | 101,609 | 38,430 |
| at_address | 115,573 | 111,688 |
| authored_in_family | 444,551 | 427,713 |
| blob | 293,508 | 96,344 |
| blob_associations | 63,703 | 4,236 |
| blob_first_seen | 63,786 | 32,333 |
| blob_head | 269,306 | 129,793 |
| blob_is_a_disclosure | 24,406 | 11,593 |
| blob_len | 33,312 | 16,208 |
| blob_provenance | 63,716 | 32,340 |
| blob_range | 43,449 | 15,090 |
| blob_received_under | 269,274 | 20,423 |
| changed_since | 443,871 | 440,351 |
| changed_since_foreign | 39,173 | 4,401 |
| chunk_positions | 70,182 | 17,619 |
| contacts | 35,030 | 35,030 |
| dag_chunks | 70,193 | 12,353 |
| device_grants_by | 47,014 | 10,557 |
| device_grants_to | 58,463 | 5,173 |
| devices | 44,873 | 8,639 |
| duty_holders | 8,922 | 6,550 |
| erased_row | 328,490 | 8,471 |
| family | 388,849 | 381,935 |
| file_blobs_of | 278,119 | 140,699 |
| file_bytes | 33,244 | 12,499 |
| file_chunk | 10,290 | 2,124 |
| file_chunks | 19,173 | 8,273 |
| file_head | 12,160 | 4,890 |
| file_holders | 44,637 | 36,277 |
| file_holdings | 61,084 | 40,687 |
| file_manifest | 54,021 | 24,156 |
| file_plan | 54,113 | 24,153 |
| file_received_by | 7,856 | 6,198 |
| file_rows_of_stream | 11,797 | 11,318 |
| first_held | 632,888 | 594,730 |
| first_held_each | 671,903 | 631,419 |
| generation | 400,621 | 400,621 |
| grant_reading | 11,708 | 8,385 |
| grantable | 4,821 | 3,486 |
| grants_to | 8,466 | 8,466 |
| has_blob | 33,084 | 20,237 |
| heads | 423,036 | 407,877 |
| held_reason | 89,934 | 89,934 |
| held_rows | 7,152 | 0 |
| key_ends | 35,860 | 1,560 |
| key_lane | 40,090 | 39,453 |
| lacks | 302,354 | 9,783 |
| linked_keys | 35,061 | 9,971 |
| list_waiting | 44,897 | 44,697 |
| live_config | 2,056 | 1,240 |
| load_row | 668,935 | 668,935 |
| may_offer_blob | 5,521 | 4,578 |
| may_offer_file_blob | 5,449 | 4,442 |
| may_receive | 16,680 | 16,647 |
| may_receive_blob | 5,430 | 4,493 |
| may_receive_file_blob | 5,358 | 4,392 |
| may_serve | 28,195 | 28,181 |
| mint_is_open | 4,759 | 846 |
| mls_branch_standing | 3,464 | 972 |
| mls_commit_head | 1,046 | 1,012 |
| mls_package_servable | 4,432 | 4,207 |
| mls_package_spent_by | 10,285 | 2,674 |
| mls_signer_voice | 2,146 | 1,282 |
| mls_welcome_counts | 1,339 | 0 |
| mls_welcome_starts | 1,115 | 311 |
| naming | 673,872 | 629,475 |
| objects | 39,367 | 20,573 |
| occurrence_concluded | 6,428 | 1,263 |
| of_key | 778,758 | 754,260 |
| open_of_key | 452,097 | 426,643 |
| over_key | 6,790 | 6,783 |
| owed_files | 10,549 | 4,386 |
| pending_of | 8,874 | 3,568 |
| person_directory | 35,089 | 34,566 |
| person_keys | 44,932 | 40,999 |
| person_of_key | 43,331 | 38,747 |
| person_rows | 6,686 | 6,629 |
| placement | 302,450 | 74,530 |
| public_key | 72,449 | 28,936 |
| purge_execution | 47,714 | 13,428 |
| purge_executions_since | 48,259 | 45,294 |
| read_file | 60,930 | 4,244 |
| refused_peers | 3,402 | 2,571 |
| revocations_for | 73,373 | 875 |
| room | 15,182 | 11,127 |
| rooms_of | 35,053 | 34,526 |
| roster_heads | 15,411 | 11,332 |
| row_reading | 9,726 | 7,352 |
| row_stub | 360,959 | 8,964 |
| rows_about_in_family | 6,663 | 6,256 |
| seal_recipients | 5,563 | 3,335 |
| seals | 15,716 | 9,281 |
| statement | 710,333 | 669,513 |
| statement_for_peer | 16,576 | 14,792 |
| statement_ids_since | 39,840 | 39,730 |
| statements_since | 78,291 | 77,375 |
| stored_range | 21,041 | 2,883 |
| stream_chunks | 52,582 | 52,582 |
| stream_head | 52,659 | 40,575 |
| subs_of_family | 87,389 | 75,635 |
| tombstone_notices | 214,042 | 2,746 |
| tombstoned | 836,890 | 10,944 |
| tombstones_of | 47,514 | 47,514 |
| voice_readings | 9,896 | 9,375 |
| voice_status | 9,899 | 9,899 |
| voices | 701,481 | 655,794 |
| waiting_on | 632,878 | 148,185 |
| where_lane | 82,549 | 80,656 |
| where_naming | 761,347 | 574,992 |
| where_occurrence_key | 82,426 | 32,413 |
| where_over | 92,838 | 91,229 |
| where_over_in | 39,173 | 3,677 |
| where_past | 92,074 | 92,026 |
| where_signer | 412,872 | 412,733 |
| where_sub | 413,273 | 413,008 |
| where_targeted_by_record | 331,625 | 2,292 |
| where_targeting | 10,066 | 9,912 |
| withdrawals | 299,223 | 23,549 |
| withheld_bytes | 89,192 | 1,130 |
| withheld_row | 474,187 | 7,674 |
