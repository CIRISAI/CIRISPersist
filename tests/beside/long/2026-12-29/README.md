# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- State at 2026-12-29 06:34 UTC: **800,527 steps in 763 worlds, 35,716,146 reads of each side, no difference but the allowed ones below.**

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
| 50,298 | after an open the new store cannot say what changed before it |
| 15 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 329,771 | a statement through Ask |
| 263,291 | a statement through Put |
| 97,222 | a statement through Engine |
| 30,800 | Receive |
| 21,718 | Chunk |
| 15,589 | Manifest |
| 9,368 | KeepBytes |
| 7,691 | Finalize |
| 7,630 | Mark |
| 6,872 | Takedown |
| 4,941 | Cut |
| 2,862 | Purge |
| 2,117 | TakedownSweep |
| 275 | WithdrawalSweep |
| 205 | Reopen |
| 175 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 1,038,401 | 993,617 |
| addressed_to | 204,436 | 75,267 |
| at_address | 231,612 | 223,545 |
| authored_in_family | 891,916 | 857,617 |
| blob | 582,060 | 194,463 |
| blob_associations | 126,230 | 8,707 |
| blob_first_seen | 126,202 | 64,757 |
| blob_head | 533,356 | 260,602 |
| blob_is_a_disclosure | 48,634 | 23,353 |
| blob_len | 66,295 | 32,585 |
| blob_provenance | 126,201 | 64,785 |
| blob_range | 86,902 | 30,464 |
| blob_received_under | 533,360 | 41,566 |
| changed_since | 886,947 | 880,079 |
| changed_since_foreign | 77,936 | 8,228 |
| chunk_positions | 138,830 | 35,312 |
| contacts | 70,805 | 70,805 |
| dag_chunks | 139,025 | 24,528 |
| device_grants_by | 94,845 | 21,222 |
| device_grants_to | 117,476 | 10,321 |
| devices | 90,577 | 17,306 |
| duty_holders | 18,084 | 13,208 |
| erased_row | 664,804 | 17,296 |
| family | 778,156 | 763,870 |
| file_blobs_of | 550,801 | 279,125 |
| file_bytes | 66,243 | 25,302 |
| file_chunk | 20,688 | 4,452 |
| file_chunks | 38,184 | 16,568 |
| file_head | 24,459 | 9,807 |
| file_holders | 88,185 | 71,008 |
| file_holdings | 120,860 | 80,665 |
| file_manifest | 106,926 | 48,090 |
| file_plan | 107,022 | 48,023 |
| file_received_by | 15,710 | 12,239 |
| file_rows_of_stream | 23,755 | 22,767 |
| first_held | 1,273,712 | 1,195,779 |
| first_held_each | 1,351,457 | 1,268,754 |
| generation | 800,527 | 800,527 |
| grant_reading | 23,858 | 17,148 |
| grantable | 9,699 | 7,114 |
| grants_to | 17,021 | 17,021 |
| has_blob | 66,057 | 40,811 |
| heads | 846,096 | 815,425 |
| held_reason | 181,557 | 181,557 |
| held_rows | 14,187 | 0 |
| key_ends | 72,507 | 3,174 |
| key_lane | 81,027 | 79,830 |
| lacks | 612,287 | 20,108 |
| linked_keys | 70,908 | 19,880 |
| list_waiting | 90,540 | 90,053 |
| live_config | 4,079 | 2,396 |
| load_row | 1,346,098 | 1,346,098 |
| may_offer_blob | 11,018 | 9,118 |
| may_offer_file_blob | 10,647 | 8,687 |
| may_receive | 33,249 | 33,182 |
| may_receive_blob | 10,999 | 9,092 |
| may_receive_file_blob | 10,620 | 8,684 |
| may_serve | 56,166 | 56,144 |
| mint_is_open | 9,471 | 1,734 |
| mls_branch_standing | 7,007 | 1,924 |
| mls_commit_head | 2,092 | 2,033 |
| mls_package_servable | 9,059 | 8,620 |
| mls_package_spent_by | 20,458 | 5,527 |
| mls_signer_voice | 4,319 | 2,617 |
| mls_welcome_counts | 2,813 | 0 |
| mls_welcome_starts | 2,134 | 586 |
| naming | 1,351,997 | 1,261,560 |
| objects | 78,991 | 41,558 |
| occurrence_concluded | 12,928 | 2,504 |
| of_key | 1,556,941 | 1,508,182 |
| open_of_key | 905,187 | 854,242 |
| over_key | 13,626 | 13,607 |
| owed_files | 21,162 | 8,659 |
| pending_of | 17,850 | 7,041 |
| person_directory | 70,855 | 69,667 |
| person_keys | 90,485 | 82,419 |
| person_of_key | 87,245 | 77,839 |
| person_rows | 13,502 | 13,386 |
| placement | 612,471 | 151,490 |
| public_key | 145,647 | 58,702 |
| purge_execution | 95,558 | 26,690 |
| purge_executions_since | 96,550 | 90,282 |
| read_file | 120,674 | 8,707 |
| refused_peers | 6,769 | 5,049 |
| revocations_for | 147,597 | 1,773 |
| room | 30,740 | 22,332 |
| rooms_of | 70,844 | 69,658 |
| roster_heads | 30,668 | 22,290 |
| row_reading | 19,461 | 14,697 |
| row_stub | 729,538 | 18,337 |
| rows_about_in_family | 13,512 | 12,718 |
| seal_recipients | 11,185 | 6,492 |
| seals | 31,426 | 18,145 |
| statement | 1,430,252 | 1,346,854 |
| statement_for_peer | 33,161 | 29,566 |
| statement_ids_since | 79,470 | 79,246 |
| statements_since | 156,511 | 154,676 |
| stored_range | 42,195 | 5,851 |
| stream_chunks | 104,169 | 104,169 |
| stream_head | 104,334 | 80,587 |
| subs_of_family | 175,762 | 151,999 |
| tombstone_notices | 426,774 | 5,144 |
| tombstoned | 1,680,865 | 21,592 |
| tombstones_of | 95,219 | 95,219 |
| voice_readings | 19,697 | 18,663 |
| voice_status | 19,633 | 19,633 |
| voices | 1,410,762 | 1,317,670 |
| waiting_on | 1,273,697 | 299,033 |
| where_lane | 165,392 | 161,775 |
| where_naming | 1,530,484 | 1,152,167 |
| where_occurrence_key | 165,248 | 64,813 |
| where_over | 185,821 | 182,562 |
| where_over_in | 77,916 | 7,357 |
| where_past | 184,723 | 184,625 |
| where_signer | 826,484 | 826,216 |
| where_sub | 827,106 | 826,581 |
| where_targeted_by_record | 670,666 | 4,510 |
| where_targeting | 20,199 | 19,877 |
| withdrawals | 605,907 | 47,858 |
| withheld_bytes | 177,980 | 2,359 |
| withheld_row | 954,718 | 15,028 |
