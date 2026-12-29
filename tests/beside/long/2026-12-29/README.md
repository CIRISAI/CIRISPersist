# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- State at 2026-12-29 05:57 UTC: **700,186 steps in 668 worlds, 31,212,704 reads of each side, no difference but the allowed ones below.**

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
| 43,501 | after an open the new store cannot say what changed before it |
| 14 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 288,393 | a statement through Ask |
| 230,216 | a statement through Put |
| 85,215 | a statement through Engine |
| 26,936 | Receive |
| 18,884 | Chunk |
| 13,646 | Manifest |
| 8,225 | KeepBytes |
| 6,705 | Finalize |
| 6,680 | Mark |
| 5,982 | Takedown |
| 4,350 | Cut |
| 2,528 | Purge |
| 1,869 | TakedownSweep |
| 237 | WithdrawalSweep |
| 174 | Reopen |
| 146 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 907,615 | 868,964 |
| addressed_to | 178,688 | 65,970 |
| at_address | 202,323 | 195,378 |
| authored_in_family | 779,483 | 749,905 |
| blob | 508,454 | 169,256 |
| blob_associations | 110,248 | 7,615 |
| blob_first_seen | 110,234 | 56,358 |
| blob_head | 465,900 | 227,022 |
| blob_is_a_disclosure | 42,436 | 20,296 |
| blob_len | 57,845 | 28,270 |
| blob_provenance | 110,185 | 56,373 |
| blob_range | 75,852 | 26,439 |
| blob_received_under | 465,922 | 36,107 |
| changed_since | 775,763 | 769,698 |
| changed_since_foreign | 68,277 | 7,062 |
| chunk_positions | 121,316 | 30,789 |
| contacts | 61,726 | 61,726 |
| dag_chunks | 121,536 | 21,376 |
| device_grants_by | 82,646 | 18,453 |
| device_grants_to | 102,628 | 8,961 |
| devices | 78,958 | 15,100 |
| duty_holders | 15,803 | 11,566 |
| erased_row | 580,517 | 15,146 |
| family | 680,522 | 668,206 |
| file_blobs_of | 481,194 | 243,343 |
| file_bytes | 57,852 | 22,053 |
| file_chunk | 18,044 | 3,832 |
| file_chunks | 33,323 | 14,349 |
| file_head | 21,331 | 8,510 |
| file_holders | 77,058 | 62,116 |
| file_holdings | 105,698 | 70,405 |
| file_manifest | 93,441 | 41,875 |
| file_plan | 93,533 | 41,817 |
| file_received_by | 13,673 | 10,659 |
| file_rows_of_stream | 20,721 | 19,830 |
| first_held | 1,113,231 | 1,045,822 |
| first_held_each | 1,181,283 | 1,109,736 |
| generation | 700,186 | 700,186 |
| grant_reading | 20,906 | 14,971 |
| grantable | 8,499 | 6,211 |
| grants_to | 14,901 | 14,901 |
| has_blob | 57,683 | 35,547 |
| heads | 740,234 | 713,716 |
| held_reason | 158,553 | 158,553 |
| held_rows | 12,375 | 0 |
| key_ends | 63,186 | 2,728 |
| key_lane | 70,751 | 69,675 |
| lacks | 534,568 | 17,587 |
| linked_keys | 61,823 | 17,379 |
| list_waiting | 79,044 | 78,599 |
| live_config | 3,578 | 2,103 |
| load_row | 1,176,580 | 1,176,580 |
| may_offer_blob | 9,619 | 7,942 |
| may_offer_file_blob | 9,315 | 7,595 |
| may_receive | 29,089 | 29,031 |
| may_receive_blob | 9,599 | 7,902 |
| may_receive_file_blob | 9,238 | 7,552 |
| may_serve | 49,031 | 49,010 |
| mint_is_open | 8,316 | 1,520 |
| mls_branch_standing | 6,139 | 1,689 |
| mls_commit_head | 1,839 | 1,785 |
| mls_package_servable | 7,836 | 7,454 |
| mls_package_spent_by | 17,882 | 4,840 |
| mls_signer_voice | 3,737 | 2,260 |
| mls_welcome_counts | 2,473 | 0 |
| mls_welcome_starts | 1,878 | 512 |
| naming | 1,181,832 | 1,103,402 |
| objects | 69,241 | 36,457 |
| occurrence_concluded | 11,324 | 2,201 |
| of_key | 1,361,756 | 1,319,327 |
| open_of_key | 791,766 | 747,245 |
| over_key | 11,887 | 11,873 |
| owed_files | 18,436 | 7,593 |
| pending_of | 15,599 | 6,189 |
| person_directory | 61,783 | 60,744 |
| person_keys | 79,015 | 71,980 |
| person_of_key | 76,131 | 68,006 |
| person_rows | 11,801 | 11,692 |
| placement | 534,751 | 132,089 |
| public_key | 127,013 | 51,183 |
| purge_execution | 83,386 | 23,419 |
| purge_executions_since | 84,459 | 79,117 |
| read_file | 105,488 | 7,635 |
| refused_peers | 5,943 | 4,438 |
| revocations_for | 128,822 | 1,528 |
| room | 26,908 | 19,606 |
| rooms_of | 61,782 | 60,743 |
| roster_heads | 26,898 | 19,560 |
| row_reading | 17,073 | 12,912 |
| row_stub | 637,114 | 16,052 |
| rows_about_in_family | 11,820 | 11,133 |
| seal_recipients | 9,807 | 5,736 |
| seals | 27,447 | 16,008 |
| statement | 1,249,855 | 1,177,751 |
| statement_for_peer | 28,945 | 25,864 |
| statement_ids_since | 69,540 | 69,346 |
| statements_since | 136,680 | 135,067 |
| stored_range | 36,950 | 5,064 |
| stream_chunks | 91,015 | 91,015 |
| stream_head | 91,135 | 70,172 |
| subs_of_family | 153,511 | 132,771 |
| tombstone_notices | 372,671 | 4,542 |
| tombstoned | 1,468,802 | 18,890 |
| tombstones_of | 83,399 | 83,399 |
| voice_readings | 17,175 | 16,294 |
| voice_status | 17,236 | 17,236 |
| voices | 1,233,191 | 1,152,505 |
| waiting_on | 1,113,217 | 261,552 |
| where_lane | 144,285 | 141,063 |
| where_naming | 1,337,347 | 1,007,785 |
| where_occurrence_key | 144,445 | 56,742 |
| where_over | 162,555 | 159,786 |
| where_over_in | 68,112 | 6,494 |
| where_past | 161,530 | 161,436 |
| where_signer | 722,846 | 722,620 |
| where_sub | 723,452 | 723,032 |
| where_targeted_by_record | 585,662 | 3,936 |
| where_targeting | 17,620 | 17,334 |
| withdrawals | 529,016 | 41,794 |
| withheld_bytes | 155,517 | 2,030 |
| withheld_row | 833,596 | 13,183 |
