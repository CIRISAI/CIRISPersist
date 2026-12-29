# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- State at 2026-12-29 05:23 UTC: **601,186 steps in 575 worlds, 26,762,880 reads of each side, no difference but the allowed ones below.**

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
| 39,301 | after an open the new store cannot say what changed before it |
| 14 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 247,570 | a statement through Ask |
| 197,890 | a statement through Put |
| 72,881 | a statement through Engine |
| 23,216 | Receive |
| 16,249 | Chunk |
| 11,724 | Manifest |
| 7,106 | KeepBytes |
| 5,722 | Finalize |
| 5,707 | Mark |
| 5,099 | Takedown |
| 3,748 | Cut |
| 2,192 | Purge |
| 1,596 | TakedownSweep |
| 201 | WithdrawalSweep |
| 153 | Reopen |
| 132 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 778,541 | 745,357 |
| addressed_to | 153,018 | 56,609 |
| at_address | 173,474 | 167,500 |
| authored_in_family | 668,778 | 643,434 |
| blob | 436,769 | 144,385 |
| blob_associations | 94,845 | 6,529 |
| blob_first_seen | 94,859 | 48,275 |
| blob_head | 400,304 | 194,051 |
| blob_is_a_disclosure | 36,474 | 17,365 |
| blob_len | 49,624 | 24,147 |
| blob_provenance | 94,770 | 48,268 |
| blob_range | 65,026 | 22,574 |
| blob_received_under | 400,298 | 30,896 |
| changed_since | 666,084 | 660,782 |
| changed_since_foreign | 58,631 | 6,312 |
| chunk_positions | 104,222 | 26,206 |
| contacts | 52,912 | 52,912 |
| dag_chunks | 104,466 | 18,415 |
| device_grants_by | 70,876 | 15,874 |
| device_grants_to | 87,880 | 7,731 |
| devices | 67,738 | 12,949 |
| duty_holders | 13,541 | 9,936 |
| erased_row | 496,419 | 12,935 |
| family | 584,228 | 573,704 |
| file_blobs_of | 413,416 | 208,995 |
| file_bytes | 49,729 | 18,876 |
| file_chunk | 15,530 | 3,271 |
| file_chunks | 28,639 | 12,320 |
| file_head | 18,289 | 7,289 |
| file_holders | 66,263 | 53,726 |
| file_holdings | 90,927 | 60,529 |
| file_manifest | 80,381 | 35,917 |
| file_plan | 80,506 | 35,903 |
| file_received_by | 11,754 | 9,193 |
| file_rows_of_stream | 17,725 | 16,979 |
| first_held | 953,904 | 896,242 |
| first_held_each | 1,012,434 | 951,248 |
| generation | 601,186 | 601,186 |
| grant_reading | 17,847 | 12,762 |
| grantable | 7,297 | 5,331 |
| grants_to | 12,701 | 12,701 |
| has_blob | 49,491 | 30,389 |
| heads | 635,641 | 612,930 |
| held_reason | 135,740 | 135,740 |
| held_rows | 10,611 | 0 |
| key_ends | 54,165 | 2,309 |
| key_lane | 60,605 | 59,670 |
| lacks | 457,154 | 14,959 |
| linked_keys | 53,012 | 14,896 |
| list_waiting | 67,829 | 67,443 |
| live_config | 3,069 | 1,823 |
| load_row | 1,008,044 | 1,008,044 |
| may_offer_blob | 8,298 | 6,833 |
| may_offer_file_blob | 7,972 | 6,512 |
| may_receive | 25,027 | 24,975 |
| may_receive_blob | 8,186 | 6,751 |
| may_receive_file_blob | 7,921 | 6,464 |
| may_serve | 42,075 | 42,055 |
| mint_is_open | 7,113 | 1,286 |
| mls_branch_standing | 5,224 | 1,417 |
| mls_commit_head | 1,545 | 1,503 |
| mls_package_servable | 6,711 | 6,376 |
| mls_package_spent_by | 15,395 | 4,113 |
| mls_signer_voice | 3,216 | 1,934 |
| mls_welcome_counts | 2,118 | 0 |
| mls_welcome_starts | 1,630 | 453 |
| naming | 1,013,738 | 946,637 |
| objects | 59,386 | 31,169 |
| occurrence_concluded | 9,702 | 1,878 |
| of_key | 1,169,272 | 1,132,616 |
| open_of_key | 679,785 | 641,337 |
| over_key | 10,200 | 10,189 |
| owed_files | 15,825 | 6,530 |
| pending_of | 13,367 | 5,321 |
| person_directory | 52,973 | 52,095 |
| person_keys | 67,774 | 61,773 |
| person_of_key | 65,287 | 58,344 |
| person_rows | 10,120 | 10,024 |
| placement | 457,343 | 113,026 |
| public_key | 109,051 | 43,840 |
| purge_execution | 71,481 | 20,161 |
| purge_executions_since | 72,435 | 67,938 |
| read_file | 90,688 | 6,525 |
| refused_peers | 5,071 | 3,800 |
| revocations_for | 110,374 | 1,286 |
| room | 23,080 | 16,824 |
| rooms_of | 52,958 | 52,077 |
| roster_heads | 23,056 | 16,808 |
| row_reading | 14,639 | 11,089 |
| row_stub | 545,098 | 13,708 |
| rows_about_in_family | 10,113 | 9,520 |
| seal_recipients | 8,437 | 4,980 |
| seals | 23,493 | 13,802 |
| statement | 1,070,989 | 1,009,322 |
| statement_for_peer | 24,951 | 22,286 |
| statement_ids_since | 59,825 | 59,656 |
| statements_since | 117,276 | 115,876 |
| stored_range | 31,701 | 4,318 |
| stream_chunks | 78,245 | 78,245 |
| stream_head | 78,356 | 60,333 |
| subs_of_family | 131,639 | 113,907 |
| tombstone_notices | 318,967 | 3,950 |
| tombstoned | 1,257,980 | 16,228 |
| tombstones_of | 71,249 | 71,249 |
| voice_readings | 14,779 | 14,035 |
| voice_status | 14,862 | 14,862 |
| voices | 1,056,838 | 987,789 |
| waiting_on | 953,890 | 223,956 |
| where_lane | 123,867 | 121,057 |
| where_naming | 1,146,310 | 864,684 |
| where_occurrence_key | 123,900 | 48,601 |
| where_over | 139,267 | 136,870 |
| where_over_in | 58,522 | 5,574 |
| where_past | 138,702 | 138,619 |
| where_signer | 620,569 | 620,371 |
| where_sub | 620,865 | 620,499 |
| where_targeted_by_record | 500,867 | 3,426 |
| where_targeting | 15,103 | 14,864 |
| withdrawals | 452,421 | 35,607 |
| withheld_bytes | 133,231 | 1,680 |
| withheld_row | 712,866 | 11,371 |
