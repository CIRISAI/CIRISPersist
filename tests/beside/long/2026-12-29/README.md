# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- State at 2026-12-29 07:09 UTC: **901,846 steps in 860 worlds, 40,231,654 reads of each side, no difference but the allowed ones below.**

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
| 57,292 | after an open the new store cannot say what changed before it |
| 18 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 371,466 | a statement through Ask |
| 296,337 | a statement through Put |
| 109,670 | a statement through Engine |
| 34,781 | Receive |
| 24,477 | Chunk |
| 17,611 | Manifest |
| 10,588 | KeepBytes |
| 8,651 | Finalize |
| 8,640 | Mark |
| 7,721 | Takedown |
| 5,552 | Cut |
| 3,225 | Purge |
| 2,389 | TakedownSweep |
| 307 | WithdrawalSweep |
| 240 | Reopen |
| 191 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 1,169,777 | 1,119,478 |
| addressed_to | 230,421 | 85,291 |
| at_address | 260,970 | 251,970 |
| authored_in_family | 1,004,592 | 966,072 |
| blob | 655,075 | 217,535 |
| blob_associations | 142,469 | 9,792 |
| blob_first_seen | 142,474 | 72,785 |
| blob_head | 600,194 | 292,124 |
| blob_is_a_disclosure | 54,877 | 26,236 |
| blob_len | 74,874 | 36,603 |
| blob_provenance | 142,428 | 72,824 |
| blob_range | 98,047 | 34,076 |
| blob_received_under | 600,217 | 46,647 |
| changed_since | 998,986 | 991,076 |
| changed_since_foreign | 87,838 | 9,309 |
| chunk_positions | 156,430 | 39,562 |
| contacts | 79,750 | 79,750 |
| dag_chunks | 156,652 | 27,657 |
| device_grants_by | 106,690 | 23,891 |
| device_grants_to | 132,188 | 11,582 |
| devices | 102,035 | 19,529 |
| duty_holders | 20,387 | 14,943 |
| erased_row | 749,141 | 19,364 |
| family | 876,513 | 860,541 |
| file_blobs_of | 619,910 | 313,363 |
| file_bytes | 74,692 | 28,417 |
| file_chunk | 23,398 | 4,990 |
| file_chunks | 43,172 | 18,763 |
| file_head | 27,620 | 11,061 |
| file_holders | 99,300 | 80,175 |
| file_holdings | 136,400 | 90,961 |
| file_manifest | 120,659 | 54,066 |
| file_plan | 120,799 | 54,014 |
| file_received_by | 17,692 | 13,840 |
| file_rows_of_stream | 26,721 | 25,614 |
| first_held | 1,434,967 | 1,347,770 |
| first_held_each | 1,522,644 | 1,430,075 |
| generation | 901,846 | 901,846 |
| grant_reading | 26,822 | 19,284 |
| grantable | 10,937 | 8,007 |
| grants_to | 19,162 | 19,162 |
| has_blob | 74,487 | 45,869 |
| heads | 953,007 | 918,628 |
| held_reason | 204,630 | 204,630 |
| held_rows | 15,962 | 0 |
| key_ends | 81,678 | 3,606 |
| key_lane | 91,246 | 89,890 |
| lacks | 689,949 | 22,519 |
| linked_keys | 79,802 | 22,418 |
| list_waiting | 101,896 | 101,365 |
| live_config | 4,569 | 2,683 |
| load_row | 1,516,461 | 1,516,461 |
| may_offer_blob | 12,377 | 10,233 |
| may_offer_file_blob | 12,000 | 9,785 |
| may_receive | 37,466 | 37,395 |
| may_receive_blob | 12,416 | 10,277 |
| may_receive_file_blob | 11,970 | 9,770 |
| may_serve | 63,362 | 63,332 |
| mint_is_open | 10,675 | 1,961 |
| mls_branch_standing | 7,853 | 2,141 |
| mls_commit_head | 2,356 | 2,296 |
| mls_package_servable | 10,172 | 9,671 |
| mls_package_spent_by | 23,099 | 6,174 |
| mls_signer_voice | 4,843 | 2,916 |
| mls_welcome_counts | 3,147 | 0 |
| mls_welcome_starts | 2,405 | 658 |
| naming | 1,522,331 | 1,420,660 |
| objects | 89,133 | 47,108 |
| occurrence_concluded | 14,603 | 2,838 |
| of_key | 1,753,572 | 1,698,642 |
| open_of_key | 1,019,434 | 961,941 |
| over_key | 15,414 | 15,393 |
| owed_files | 23,875 | 9,786 |
| pending_of | 20,124 | 8,013 |
| person_directory | 79,794 | 78,470 |
| person_keys | 101,867 | 92,762 |
| person_of_key | 98,225 | 87,631 |
| person_rows | 15,238 | 15,110 |
| placement | 690,090 | 170,639 |
| public_key | 164,000 | 66,173 |
| purge_execution | 107,614 | 29,938 |
| purge_executions_since | 108,640 | 101,602 |
| read_file | 136,206 | 9,701 |
| refused_peers | 7,609 | 5,678 |
| revocations_for | 166,097 | 2,018 |
| room | 34,575 | 25,187 |
| rooms_of | 79,735 | 78,415 |
| roster_heads | 34,550 | 25,165 |
| row_reading | 21,930 | 16,593 |
| row_stub | 822,183 | 20,521 |
| rows_about_in_family | 15,194 | 14,305 |
| seal_recipients | 12,587 | 7,403 |
| seals | 35,420 | 20,714 |
| statement | 1,611,576 | 1,518,306 |
| statement_for_peer | 37,349 | 33,294 |
| statement_ids_since | 89,445 | 89,190 |
| statements_since | 176,173 | 174,048 |
| stored_range | 47,479 | 6,483 |
| stream_chunks | 117,584 | 117,584 |
| stream_head | 117,707 | 90,893 |
| subs_of_family | 197,794 | 171,041 |
| tombstone_notices | 480,020 | 5,766 |
| tombstoned | 1,892,959 | 24,212 |
| tombstones_of | 107,056 | 107,056 |
| voice_readings | 22,192 | 21,039 |
| voice_status | 22,074 | 22,074 |
| voices | 1,589,205 | 1,485,004 |
| waiting_on | 1,434,949 | 337,210 |
| where_lane | 186,366 | 182,261 |
| where_naming | 1,723,201 | 1,297,222 |
| where_occurrence_key | 185,977 | 73,032 |
| where_over | 209,094 | 205,454 |
| where_over_in | 87,858 | 8,277 |
| where_past | 208,234 | 208,124 |
| where_signer | 930,981 | 930,663 |
| where_sub | 931,745 | 931,159 |
| where_targeted_by_record | 755,984 | 5,106 |
| where_targeting | 22,751 | 22,385 |
| withdrawals | 682,787 | 53,946 |
| withheld_bytes | 200,466 | 2,659 |
| withheld_row | 1,075,014 | 16,845 |
