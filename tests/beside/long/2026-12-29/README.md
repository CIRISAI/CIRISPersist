# The long run: SQLite beside the new store

- Side A: `sqlite::memory:`. Side B: `ceg://<a new folder>`, the backend of `ceg-store/step2` at **08360190**, nothing changed in it.
- The test: `ceg-store/s2-beside` at **99d46883**. Built with the features `sqlite,test-anchor,ceg`, optimised.
- Begun 2026-12-29 00:09 UTC, two worlds at a time, seeds from 1 upward. `BESIDE_STEPS=1000000`, nothing left out.
- ENDED 2026-12-29 07:44 UTC after 7 h 35 min (27,303 s, 37 steps a second), `test result: ok`: **1,001,414 steps in 955 worlds, 44,687,524 reads of each side, no difference but the allowed ones below.**
- Of the steps 78,038 were refused by both sides in the same words; the other steps were taken, held already, or are not statements.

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
| 66,010 | after an open the new store cannot say what changed before it |
| 20 | SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there |

Nothing was left out.

## Steps done, by kind

| steps | kind |
|---|---|
| 412,492 | a statement through Ask |
| 328,976 | a statement through Put |
| 121,748 | a statement through Engine |
| 38,832 | Receive |
| 27,171 | Chunk |
| 19,526 | Manifest |
| 11,713 | KeepBytes |
| 9,591 | Finalize |
| 9,556 | Mark |
| 8,511 | Takedown |
| 6,244 | Cut |
| 3,565 | Purge |
| 2,658 | TakedownSweep |
| 337 | WithdrawalSweep |
| 273 | Reopen |
| 221 | Kill |

## Reads of each side

| read | asked | not empty |
|---|---|---|
| about | 1,299,214 | 1,243,410 |
| addressed_to | 255,724 | 93,719 |
| at_address | 290,015 | 280,101 |
| authored_in_family | 1,115,438 | 1,072,692 |
| blob | 727,621 | 241,778 |
| blob_associations | 158,594 | 11,026 |
| blob_first_seen | 158,596 | 81,146 |
| blob_head | 666,652 | 325,046 |
| blob_is_a_disclosure | 61,207 | 29,285 |
| blob_len | 83,416 | 40,838 |
| blob_provenance | 158,538 | 81,176 |
| blob_range | 109,246 | 37,964 |
| blob_received_under | 666,654 | 52,021 |
| changed_since | 1,109,189 | 1,100,183 |
| changed_since_foreign | 97,480 | 10,800 |
| chunk_positions | 173,974 | 43,980 |
| contacts | 88,635 | 88,635 |
| dag_chunks | 174,143 | 30,862 |
| device_grants_by | 118,530 | 26,452 |
| device_grants_to | 146,938 | 12,805 |
| devices | 113,329 | 21,630 |
| duty_holders | 22,646 | 16,560 |
| erased_row | 832,654 | 21,426 |
| family | 973,204 | 955,496 |
| file_blobs_of | 688,523 | 349,277 |
| file_bytes | 83,206 | 31,642 |
| file_chunk | 26,026 | 5,509 |
| file_chunks | 48,136 | 21,012 |
| file_head | 30,756 | 12,380 |
| file_holders | 110,370 | 88,975 |
| file_holdings | 151,836 | 101,243 |
| file_manifest | 134,330 | 60,343 |
| file_plan | 134,464 | 60,248 |
| file_received_by | 19,733 | 15,431 |
| file_rows_of_stream | 29,641 | 28,424 |
| first_held | 1,594,090 | 1,497,264 |
| first_held_each | 1,691,493 | 1,588,723 |
| generation | 1,001,414 | 1,001,414 |
| grant_reading | 29,774 | 21,403 |
| grantable | 12,118 | 8,853 |
| grants_to | 21,216 | 21,216 |
| has_blob | 82,980 | 51,077 |
| heads | 1,058,519 | 1,020,370 |
| held_reason | 227,321 | 227,321 |
| held_rows | 17,732 | 0 |
| key_ends | 90,858 | 4,021 |
| key_lane | 101,392 | 99,877 |
| lacks | 766,879 | 24,909 |
| linked_keys | 88,694 | 24,800 |
| list_waiting | 113,122 | 112,520 |
| live_config | 5,030 | 2,943 |
| load_row | 1,684,497 | 1,684,497 |
| may_offer_blob | 13,722 | 11,378 |
| may_offer_file_blob | 13,350 | 10,892 |
| may_receive | 41,649 | 41,572 |
| may_receive_blob | 13,768 | 11,403 |
| may_receive_file_blob | 13,261 | 10,821 |
| may_serve | 70,666 | 70,635 |
| mint_is_open | 11,788 | 2,154 |
| mls_branch_standing | 8,663 | 2,378 |
| mls_commit_head | 2,600 | 2,535 |
| mls_package_servable | 11,221 | 10,679 |
| mls_package_spent_by | 25,716 | 6,918 |
| mls_signer_voice | 5,386 | 3,236 |
| mls_welcome_counts | 3,555 | 0 |
| mls_welcome_starts | 2,675 | 725 |
| naming | 1,691,043 | 1,578,176 |
| objects | 98,995 | 52,368 |
| occurrence_concluded | 16,281 | 3,177 |
| of_key | 1,947,134 | 1,886,371 |
| open_of_key | 1,131,936 | 1,068,208 |
| over_key | 17,067 | 17,046 |
| owed_files | 26,538 | 10,733 |
| pending_of | 22,404 | 8,930 |
| person_directory | 88,701 | 87,219 |
| person_keys | 113,196 | 103,119 |
| person_of_key | 109,153 | 97,339 |
| person_rows | 16,889 | 16,745 |
| placement | 767,093 | 189,484 |
| public_key | 182,225 | 73,457 |
| purge_execution | 119,406 | 33,063 |
| purge_executions_since | 120,488 | 112,778 |
| read_file | 151,614 | 10,747 |
| refused_peers | 8,388 | 6,251 |
| revocations_for | 184,549 | 2,274 |
| room | 38,370 | 27,935 |
| rooms_of | 88,655 | 87,180 |
| roster_heads | 38,404 | 27,936 |
| row_reading | 24,516 | 18,540 |
| row_stub | 913,777 | 22,717 |
| rows_about_in_family | 16,862 | 15,872 |
| seal_recipients | 13,988 | 8,246 |
| seals | 39,229 | 22,937 |
| statement | 1,790,398 | 1,686,809 |
| statement_for_peer | 41,526 | 36,994 |
| statement_ids_since | 99,297 | 99,008 |
| statements_since | 195,667 | 193,280 |
| stored_range | 52,563 | 7,161 |
| stream_chunks | 130,865 | 130,865 |
| stream_head | 130,945 | 101,532 |
| subs_of_family | 219,672 | 189,904 |
| tombstone_notices | 531,067 | 6,399 |
| tombstoned | 2,100,743 | 26,838 |
| tombstones_of | 118,679 | 118,679 |
| voice_readings | 24,586 | 23,289 |
| voice_status | 24,541 | 24,541 |
| voices | 1,765,187 | 1,649,574 |
| waiting_on | 1,594,070 | 374,593 |
| where_lane | 206,983 | 202,382 |
| where_naming | 1,914,875 | 1,441,376 |
| where_occurrence_key | 206,552 | 81,134 |
| where_over | 232,056 | 228,014 |
| where_over_in | 97,510 | 9,163 |
| where_past | 231,297 | 231,175 |
| where_signer | 1,033,828 | 1,033,477 |
| where_sub | 1,034,497 | 1,033,868 |
| where_targeted_by_record | 840,204 | 5,671 |
| where_targeting | 25,305 | 24,900 |
| withdrawals | 759,046 | 59,978 |
| withheld_bytes | 222,277 | 2,962 |
| withheld_row | 1,192,580 | 18,643 |
