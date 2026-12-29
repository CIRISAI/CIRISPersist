# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- State at 2026-12-29 04:48 UTC: **501,013 steps in 480 worlds, 22,301,904 reads of each side, no difference but the allowed ones below.**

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
| 34,516 | after an open the new store cannot say what changed before it |
| 11 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 206,114 | a statement through Ask |
| 164,974 | a statement through Put |
| 60,681 | a statement through Engine |
| 19,431 | Receive |
| 13,663 | Chunk |
| 9,791 | Manifest |
| 5,860 | KeepBytes |
| 4,774 | Finalize |
| 4,757 | Mark |
| 4,233 | Takedown |
| 3,156 | Cut |
| 1,832 | Purge |
| 1,341 | TakedownSweep |
| 159 | WithdrawalSweep |
| 132 | Reopen |
| 115 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 648,556 | 620,930 |
| addressed_to | 126,709 | 46,673 |
| at_address | 144,605 | 139,685 |
| authored_in_family | 557,224 | 536,151 |
| blob | 365,082 | 120,255 |
| blob_associations | 79,294 | 5,313 |
| blob_first_seen | 79,335 | 40,238 |
| blob_head | 334,827 | 161,555 |
| blob_is_a_disclosure | 30,500 | 14,479 |
| blob_len | 41,532 | 20,151 |
| blob_provenance | 79,262 | 40,234 |
| blob_range | 54,269 | 18,787 |
| blob_received_under | 334,816 | 25,380 |
| changed_since | 555,211 | 550,870 |
| changed_since_foreign | 48,829 | 5,471 |
| chunk_positions | 87,114 | 22,037 |
| contacts | 44,101 | 44,101 |
| dag_chunks | 87,300 | 15,238 |
| device_grants_by | 59,060 | 13,201 |
| device_grants_to | 73,363 | 6,442 |
| devices | 56,461 | 10,847 |
| duty_holders | 11,260 | 8,258 |
| erased_row | 413,248 | 10,666 |
| family | 486,813 | 478,083 |
| file_blobs_of | 345,782 | 173,949 |
| file_bytes | 41,570 | 15,693 |
| file_chunk | 12,899 | 2,676 |
| file_chunks | 23,900 | 10,223 |
| file_head | 15,182 | 6,008 |
| file_holders | 55,345 | 44,868 |
| file_holdings | 76,000 | 50,616 |
| file_manifest | 67,145 | 29,870 |
| file_plan | 67,320 | 29,894 |
| file_received_by | 9,837 | 7,720 |
| file_rows_of_stream | 14,798 | 14,154 |
| first_held | 794,295 | 746,337 |
| first_held_each | 843,052 | 792,161 |
| generation | 501,013 | 501,013 |
| grant_reading | 14,707 | 10,451 |
| grantable | 6,033 | 4,360 |
| grants_to | 10,616 | 10,616 |
| has_blob | 41,342 | 25,320 |
| heads | 529,356 | 510,411 |
| held_reason | 113,052 | 113,052 |
| held_rows | 8,863 | 0 |
| key_ends | 45,157 | 1,920 |
| key_lane | 50,475 | 49,687 |
| lacks | 380,465 | 12,342 |
| linked_keys | 44,168 | 12,474 |
| list_waiting | 56,494 | 56,203 |
| live_config | 2,555 | 1,519 |
| load_row | 839,473 | 839,473 |
| may_offer_blob | 6,894 | 5,695 |
| may_offer_file_blob | 6,763 | 5,520 |
| may_receive | 20,875 | 20,835 |
| may_receive_blob | 6,811 | 5,616 |
| may_receive_file_blob | 6,627 | 5,415 |
| may_serve | 35,191 | 35,174 |
| mint_is_open | 5,901 | 1,071 |
| mls_branch_standing | 4,372 | 1,195 |
| mls_commit_head | 1,295 | 1,255 |
| mls_package_servable | 5,559 | 5,274 |
| mls_package_spent_by | 12,867 | 3,415 |
| mls_signer_voice | 2,699 | 1,619 |
| mls_welcome_counts | 1,718 | 0 |
| mls_welcome_starts | 1,388 | 391 |
| naming | 844,969 | 789,354 |
| objects | 49,375 | 25,938 |
| occurrence_concluded | 8,087 | 1,586 |
| of_key | 974,457 | 943,788 |
| open_of_key | 566,131 | 534,191 |
| over_key | 8,465 | 8,455 |
| owed_files | 13,131 | 5,431 |
| pending_of | 11,185 | 4,476 |
| person_directory | 44,181 | 43,484 |
| person_keys | 56,473 | 51,504 |
| person_of_key | 54,467 | 48,677 |
| person_rows | 8,401 | 8,324 |
| placement | 380,569 | 93,813 |
| public_key | 90,874 | 36,408 |
| purge_execution | 59,530 | 16,745 |
| purge_executions_since | 60,268 | 56,604 |
| read_file | 75,800 | 5,300 |
| refused_peers | 4,233 | 3,175 |
| revocations_for | 92,068 | 1,097 |
| room | 19,128 | 13,951 |
| rooms_of | 44,145 | 43,446 |
| roster_heads | 19,288 | 14,076 |
| row_reading | 12,248 | 9,266 |
| row_stub | 453,987 | 11,292 |
| rows_about_in_family | 8,410 | 7,895 |
| seal_recipients | 7,043 | 4,130 |
| seals | 19,557 | 11,368 |
| statement | 891,699 | 840,381 |
| statement_for_peer | 20,757 | 18,496 |
| statement_ids_since | 49,958 | 49,814 |
| statements_since | 97,859 | 96,715 |
| stored_range | 26,342 | 3,572 |
| stream_chunks | 65,431 | 65,431 |
| stream_head | 65,576 | 50,315 |
| subs_of_family | 109,596 | 94,893 |
| tombstone_notices | 265,811 | 3,371 |
| tombstoned | 1,047,644 | 13,579 |
| tombstones_of | 59,374 | 59,374 |
| voice_readings | 12,383 | 11,740 |
| voice_status | 12,402 | 12,402 |
| voices | 880,141 | 822,723 |
| waiting_on | 794,284 | 186,604 |
| where_lane | 103,278 | 100,919 |
| where_naming | 955,366 | 721,041 |
| where_occurrence_key | 103,371 | 40,518 |
| where_over | 116,045 | 114,054 |
| where_over_in | 48,810 | 4,633 |
| where_past | 115,435 | 115,370 |
| where_signer | 517,073 | 516,903 |
| where_sub | 517,320 | 517,008 |
| where_targeted_by_record | 417,076 | 2,843 |
| where_targeting | 12,585 | 12,389 |
| withdrawals | 376,558 | 29,636 |
| withheld_bytes | 111,117 | 1,430 |
| withheld_row | 593,518 | 9,499 |
