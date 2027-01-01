# The conditions that came out only one way

**In short:** 90 conditions of the library came out one way only in the whole suite. 74 come out the other way now, two of them since what they showed was mended.
16 are not reached: 14 cannot be by what the code says, and two can on other hosts than the one here.

## What was measured

On be2d416b8, with the nightly rustc and `cargo llvm-cov --branch`, the whole suite: **10,621 of 10,950 lines (97.0 %) and 2,542 of 2,796 branches (90.9 %)**. Test code inside `src` is in these numbers. 152 conditions came
out one way only. 19 of them are in `src/sim` and `src/bin`, and 43 in `#[cfg(test)]` code; the other 90 are in the table.

What is reached now was measured in the same way, over the new tests and the library's own unit tests alone. **The whole suite was not measured again**, so there is no new percentage here.

Each test was seen red: in a copy of the crate the condition was taken out or turned, and the test that the table names failed. For two conditions nothing can fail, and the table says so. Where no public door leads the tests are unit tests, in the `mod tests` of `files/system.rs` and `index/blocks.rs`.

## What was wrong, and is mended

Six tests were red when this page was first written. What they showed is mended, and they are green. A property was asked behind them for each kind of last commit, each byte of it and any number of wrong reads in a row, and that showed two things more (5 and 6).

1. **An erasure could be passed over without a word, and the text stayed.** An erasure was synced and the process died before the text was overwritten. The next open found that commit sound, and read it once more to do its work. If this second reading went wrong twice in a row, the open skipped the record: the index said "erased", no damage was told, and the text was in the file.
   What is read there is taken only by its checksums now (`Chain::commit`), and if it cannot be read the open is an error and the next one does it. `wrong_reads_in_a_row_do_not_cost_an_erasure`
2. **An open could write a wrong bit over a sound last commit.** It writes the last commit once more, and took its bytes for right if two reads in a row gave the same. The same function compares the checksums now. `wrong_reads_in_a_row_do_not_hurt_the_last_commit`
3. **A row or a fact could be refused for ever as "not there"**, where three damages met: the head of a record was hurt, so its erasure wrote over all of it; the record of that erasure was lost; and the file lost its end within that place.
   `erasing_twice_is_erasing_once_also_where_the_end_is_lost`, `a_fact_can_be_written_anew_where_the_end_of_the_old_one_is_lost`, `a_row_can_be_erased_whose_erasure_was_lost_and_the_end_of_its_segment`
4. **A store that has stopped and whose index is broken read nothing by its place**, though its words say it does. `a_store_that_has_stopped_reads_a_place_without_an_index`
5. **One wrong bit in the list of an erasure, and the process died before the overwriting:** the index heard "erased", no damage was told, and the text stayed for good. The head of the record says the row, and the texts are found by that now. `no_wrong_bit_lets_anybody_hear_of_work_that_is_not_done`, `an_open_that_is_stopped_leaves_the_work_to_the_next`, `a_row_keeps_its_places_where_the_list_of_its_erasure_is_hurt`
6. **The word of a tidying is damaged and its old file is back, and the last commit is an erasure that came after that tidying and was not done:** it was not carried out in the new file. `the_word_of_a_tidying_that_an_open_writes_does_not_say_that_an_erasure_was_done`

An independent reviewer looked at these mends twice. The first time six points came of it, and all are mended; the second time six more, of which the first five are mended here. Each needs several faults at
once: a read that goes wrong some times in a row, a hurt list, a file of another store.

7. **A head that a walk read wrong, and right a moment later, was left alone and told as damage, and no index had it.** A later erasure of its row left its text. Such a walk is an error now, and the next one
   reads it. `what_a_walk_passed_over_is_in_no_index_for_long`
8. **Where the list of an erasure is hurt, a file of another log was written over**, and the new file of a tidying counted as the segment though it was of another log. `a_file_of_another_log_is_left_alone`
9. **What goes there because it has no sound head was not told.** It can be a live statement of another row with one wrong bit. `what_is_written_over_unknown_is_told`
10. **What was written over, and its sync failed, was not written again**, so a power cut could bring the text back. `a_blank_whose_sync_failed_is_written_again`, `a_hole_whose_sync_failed_is_written_over_again`

The rule behind 1, 5, 6, 7 and 10, as the tests ask it: **nobody is told of an erasure, or that a fact was replaced or deleted, before the text is in no file.** The log's own words have it under "What no erasure would reach".

**What stays, and is known:** a live voice of a row is taken for erased where its mark is hurt and another voice of the same row was erased and has a hurt head. The damage is told, and its text stays in the
file. That is two wrong bits in two records of one row; it was so before these mends.

Smaller, with no test: `Wiped::files` also counts names that were in the list and had no file, and its words say "how many files there were".

## The table

"Missing" is the way that no test had seen. Lines are those of be2d416b8. Tests without a folder are in `tests/`.

| Where | Condition | Missing | Reached by, or why not |
|---|---|---|---|
| `check/mod.rs`:288 | `seen.insert(held.number)` | false | `check_other_side`: `a_list_that_does_not_end_is_another_one` |
| `check/mod.rs`:625 | `let Line::Fact(space, key, at) = line` | false | **none:** the lines are one chunk, and `list` puts a line to a fact only if it is a fact of the same space. |
| `files/mover.rs`:94 | `Some(f) = files.open(name, false)?` | false | `store_other_side`: `a_name_in_the_list_and_no_file_does_not_stop_a_wipe` |
| `files/mover.rs`:132 | `e.kind() == std::io::ErrorKind::NotFound` | false | `sim_folder_refuses`: `wiping_where_nobody_can_look_is_an_error` |
| `files/system.rs`:126 | `let Some(above) = s.root.parent()` | false | `sim_folder_refuses`: `the_topmost_folder_can_be_looked_at` |
| `files/system.rs`:166 | `!self.by_file()` | false | ``files/system.rs`, unit test`: `where_each_file_is_synced_a_folder_that_fails_takes_nothing_back`. No host comes here: on Unix `by_file` is false, and on Windows the sync of a folder does nothing and cannot fail |
| `files/system.rs`:179 | `Some(above) = folder.parent()` | false | **none:** **not reached here, it can happen on Windows.** The path is absolute, and on Unix its topmost folder is always there. On Windows it is a drive that is not there: then the open gives `Error::Invalid`. |
| `files/system.rs`:194 | `names.safe.contains(folder)` | true | ``files/system.rs`, unit test`: `a_folder_that_was_made_safe_meanwhile_is_not_synced_again`. By itself it is a race of two threads that come first to one folder |
| `files/system.rs`:204 | `names.failures == failures` | false | ``files/system.rs`, unit test`: `a_folder_is_not_safe_if_a_sync_failed_meanwhile` |
| `files/system.rs`:289 | `e.kind() != io::ErrorKind::NotFound` | true | `sim_folder_refuses`: `a_folder_is_no_file_and_a_file_is_no_folder` |
| `files/system.rs`:301 | `e.kind() == io::ErrorKind::NotFound` | false | `sim_folder_refuses`: `a_folder_is_no_file_and_a_file_is_no_folder` |
| `files/system.rs`:315 | `e.kind() == io::ErrorKind::NotFound` | false | `sim_folder_refuses`: `a_folder_is_no_file_and_a_file_is_no_folder` |
| `files/system.rs`:382 | `e.kind() == io::ErrorKind::Interrupted` | true | **none:** **not reached here, it can happen.** A write to a file on a local disk is not interrupted by a signal; on a network or FUSE volume it can be, and then the write is done again. No test here has such a volume. |
| `index/blocks.rs`:101 | `c.count_ones() < 2` | true | ``index/blocks.rs`, unit test`: `no_block_has_a_sum_that_says_never_written`. By chance: 33 blocks in 4 billion |
| `index/blocks.rs`:345 | `n == BLOCK` | false | ``index/blocks.rs`, unit test`: `a_part_of_a_block_is_checked_too`. redb 4.6.0 never asks for it |
| `index/blocks.rs`:360 | `offset.checked_add(data.len() as u64).is_none_or(\|end\| end > s.len)` | true | ``index/blocks.rs`, unit test`: `what_an_engine_must_not_ask_is_refused`. redb 4.6.0 never asks for it |
| `index/blocks.rs`:365 | `Some(head) = s.head.get_mut(from..from + data.len())` | false | ``index/blocks.rs`, unit test`: `what_an_engine_must_not_ask_is_refused`. redb 4.6.0 never asks for it |
| `index/blocks.rs`:373 | `!offset.is_multiple_of(BLOCK as u64)` | true | ``index/blocks.rs`, unit test`: `what_an_engine_must_not_ask_is_refused`. redb 4.6.0 never asks for it |
| `index/blocks.rs`:373 | `!data.len().is_multiple_of(BLOCK)` | true | ``index/blocks.rs`, unit test`: `what_an_engine_must_not_ask_is_refused`. redb 4.6.0 never asks for it |
| `index/blocks.rs`:399 | `len == s.len` | true | ``index/blocks.rs`, unit test`: `what_an_engine_must_not_ask_is_refused`. redb 4.6.0 never asks for it |
| `index/blocks.rs`:402 | `self.is_looking()` | true | ``index/blocks.rs`, unit test`: `what_an_engine_must_not_ask_is_refused`. redb 4.6.0 never asks for it |
| `index/blocks.rs`:405 | `!len.is_multiple_of(BLOCK as u64)` | true | ``index/blocks.rs`, unit test`: `what_an_engine_must_not_ask_is_refused`. redb 4.6.0 never asks for it |
| `log/chain.rs`:254 | `magic.starts_with(b"cegstor")` | false | `log_forged`: `a_header_of_something_else_is_no_newer_one` |
| `log/chain.rs`:368 | `len > MAX_COMMIT.into()` | true | `log_other_side`: `a_commit_of_more_than_a_gibibyte_is_refused` |
| `log/chain.rs`:530 | `again.end > t.end` | true | `log_other_side`: `a_last_commit_that_is_read_wrong_twice_stays` |
| `log/chain.rs`:535 | `t.sure <= s.size` | false | `log_forged`: `an_end_that_names_a_place_behind_the_file_is_cut_off` |
| `log/chain.rs`:630 | `let Item::Record(h, b) = i` | false | `log_other_side`: `wrong_reads_in_a_row_do_not_cost_an_erasure`. The condition is gone with the mend: "What was wrong", 1 |
| `log/chain.rs`:712 | `start == at` | false | `log_forged`: `an_end_of_another_commit_is_no_word_of_a_tidying` |
| `log/chain.rs`:743 | `b.len() == (to - from) as usize` | false | `log_other_side`: `an_open_does_not_write_a_last_commit_that_it_cannot_read_whole` |
| `log/chain.rs`:753 | `Some(at) = offset.checked_sub(END as u32)` | false | **none:** both callers ask only for places behind the header, so at 1024 or more, and an end record has 56 bytes. |
| `log/chain.rs`:875 | `let Some(next) = next` | false | **none:** the last segment would have the number 4,294,967,295. |
| `log/chain.rs`:931 | `done.is_ok()` | false | `log_other_side`: `a_word_whose_sync_failed_is_made_safe_by_the_next_commit` |
| `log/chain.rs`:1019 | `end.segment == self.last` | false | `log_other_side`: `an_erasure_that_is_said_again_in_a_new_segment` |
| `log/chain.rs`:1027 | `at.segment == 0` | true | `log_other_side`: `a_place_in_no_segment_is_refused` |
| `log/chain.rs`:1053 | `is(&h.what)` | false | `log_other_side`: `an_erasure_leaves_a_record_of_another_row_that_lost_its_end` |
| `log/chain.rs`:1056 | `h.at.offset.saturating_add(h.at.len) <= last` | false | `log_other_side`: `erasing_twice_is_erasing_once_also_where_the_end_is_lost`. The condition is gone with the mend: "What was wrong", 3 |
| `log/chain.rs`:1158 | `self.lowest.is_some()` | false | **none:** the only caller asks `is_begun_anew` first, and that is this very question. |
| `log/chain.rs`:1158 | `self.first > 1` | false | **none:** a log that was begun anew begins behind the lost one, so at segment 2 or later; a note that says otherwise is not taken (`read_note` wants the lowest below the first). |
| `log/chain.rs`:1200 | `lowest > 0` | false | `log_forged`: `a_note_that_begins_with_segment_0_removes_nothing` |
| `log/chain.rs`:1304 | `segment > 0` | false | `log_forged`: `a_word_of_segment_0_is_none` |
| `log/mod.rs`:489 | `self.file == tidy::NOTE` | true | `log_other_side`: `a_lost_note_says_of_which_log_it_is` |
| `log/mod.rs`:489 | `self.kind == Harm::Cut` | true | `log_other_side`: `a_lost_note_says_of_which_log_it_is` |
| `log/mod.rs`:493 | `self.file == "newest-own"` | true | `log_other_side`: `a_lost_note_says_of_which_log_it_is` |
| `log/mod.rs`:991 | `changes.is_empty()` | true | `log_other_side`: `a_change_of_nothing_writes_nothing` |
| `log/mod.rs`:1042 | `*s == space` | false | `log_other_side`: `a_fact_of_another_space_is_not_served` |
| `log/pieces.rs`:61 | `block > 0` | false | `log_forged`: `a_piece_with_blocks_that_cannot_be_is_damaged`. Without it: a division by 0 |
| `log/pieces.rs`:61 | `block <= 1 << 40` | false | `log_forged`: `a_piece_with_blocks_that_cannot_be_is_damaged` |
| `log/pieces.rs`:126 | `bytes.is_empty()` | true | `log_other_side`: `a_write_of_no_bytes_changes_nothing` |
| `log/pieces.rs`:297 | `key == hash` | false | **none:** this function is given to `finish_piece` alone, which asks in the space `LOOSE` for nothing but the hash of its own writer. |
| `log/pieces.rs`:351 | `Some(names) = self.files.names(&folder)?` | false | `log_other_side`: `files_of_bytes_are_not_known_where_their_folder_cannot_be_listed` |
| `log/reader.rs`:106 | `n == b.len()` | false | `log_other_side`: `a_piece_that_is_read_short_is_damaged` |
| `log/record.rs`:346 | `body_len > len.checked_sub(head)?` | true | `log_forged`: `a_record_whose_body_is_longer_than_itself_is_none` |
| `log/record.rs`:363 | `Mark::Erased { len, .. } = self.mark` | false | **none:** both callers come here only with a body that is `Erased`, and `Head::body` gives that for this mark alone. |
| `log/record.rs`:380 | `area.len() == self.area()` | false | `log_other_side`: `a_record_that_is_shorter_than_it_says_is_not_served` |
| `log/record.rs`:408 | `whole.len() <= room` | false | `log_other_side`: `what_is_kept_of_an_erased_statement_fits_its_room` |
| `log/reserve.rs`:110 | `cut.is_err()` | true | `log_other_side`: `a_reserve_that_cannot_be_cut_refuses_the_erasure` |
| `log/scan.rs`:180 | `count == records as usize` | false | `log_forged`: `a_commit_with_another_number_of_records_does_not_count` |
| `log/tidy.rs`:210 | `held.state.stage == Stage::Gone` | true | `log_other_side`: `a_log_that_is_closed_in_the_last_sync_of_a_tidying` |
| `log/tidy.rs`:561 | `Body::Whole(b) = body` | false | `log_other_side`: `a_last_commit_that_cannot_be_read_erases_nothing_in_a_new_file` |
| `log/tidy.rs`:623 | `segment == 0` | true | **none:** `Last::only_from` has dropped a note of a segment before the first one by then, and the first one is 1 or more. |
| `log/tidy.rs`:623 | `segment >= self.statements.last` | true | `log_other_side`: `the_word_of_a_tidying_is_not_said_in_its_own_segment` |
| `log/tidy.rs`:642 | `segment == 0` | true | `log_other_side`: `a_place_in_no_segment_is_refused`. Taking it out changes nothing: segment 0 has no file, and the next lines give the same answer |
| `log/tidy.rs`:818 | `let Some(f) = self.files.open(&name(Kind::Statements, segment, generation), false)?` | false | **none:** the same call has just opened this file to see whether it is there. Only somebody who deletes files of an open store comes between. |
| `log/tidy.rs`:923 | `let What::Put { old, .. } = &mut what` | false | **none:** `live` gives nothing but `What::Put`. |
| `log/tidy.rs`:967 | `now != Some(h.at)` | true | `log_other_side`: `damage_in_an_old_value_does_not_stop_a_tidying` |
| `log/tidy.rs`:969 | `now != Some(h.at)` | true | `log_other_side`: `a_fact_that_the_index_does_not_know_is_not_tidied_away` |
| `log/walk.rs`:85 | `from.segment < chain.first` | true | `log_other_side`: `a_walk_from_a_place_that_is_not_in_the_log_is_refused` |
| `log/walk.rs`:85 | `from > chain.end()` | true | `log_other_side`: `a_walk_from_a_place_that_is_not_in_the_log_is_refused` |
| `store/again.rs`:158 | `let Some(f) = f.take()` | false | **none:** `caught_once` calls it once. |
| `store/again.rs`:268 | `self.is_stopped()` | true | `store_other_side`: `a_store_that_has_stopped_makes_no_index` |
| `store/again.rs`:321 | `let Some(news) = state.news.last_mut()` | false | **none:** the same call put a news in the list a few lines before, and nothing takes one out. |
| `store/again.rs`:356 | `index.tied_to() != salt` | false | `store_other_side`: `an_index_that_is_another_one_when_it_is_opened_again` |
| `store/again.rs`:360 | `version != self.rule.version()` | true | `store_other_side`: `an_index_that_is_another_one_when_it_is_opened_again` |
| `store/again.rs`:360 | `index.tied_to() != salt` | true | `store_other_side`: `an_index_that_is_another_one_when_it_is_opened_again` |
| `store/change.rs`:209 | `self.add(&Commit { moved: moved.to_vec(), covers, covers_facts, ..Commit::default() }).is_err()` | true | `store_other_side`: `an_index_that_breaks_while_it_is_told_of_a_tidying` |
| `store/check.rs`:34 | `self.answer.parts.len() == Table::ALL.len() + 2` | false | `check_other_side`: `a_check_that_looked_at_nothing_has_not_found_nothing` |
| `store/check.rs`:61 | `self.is_stopped()` | true | `store_other_side`: `a_store_that_has_stopped_makes_no_index` |
| `store/check.rs`:68 | `let Some(e) = anew.broke_off` | true | `store_other_side`: `a_check_of_a_log_that_cannot_be_read_is_an_error` |
| `store/check.rs`:88 | `!told_all` | true | `store_other_side`: `a_first_fact_that_found_no_room_is_no_difference` |
| `store/found.rs`:85 | `t.len == d.len` | false | `store_other_side`: `an_end_that_was_told_with_another_length_is_told_once` |
| `store/found.rs`:252 | `self.written.2 + b.len() as u64 > ENOUGH` | true | `store_other_side`: `a_thousand_holes_are_told_and_some_hundred_are_written_down` |
| `store/found.rs`:268 | `Fact::Put(space, key, at) = name` | false | **none:** names come from `lost::names` and from the file `not-told`, and both make `Fact::Put` alone. |
| `store/found.rs`:300 | `self.damage.len() < 1000` | false | `store_other_side`: `a_thousand_holes_are_told_and_some_hundred_are_written_down`. Taking it out is seen by no test: it bounds memory and time, and the file is full long before |
| `store/losses.rs`:87 | `now.len > 0` | false | `store_other_side`: `a_fact_of_which_both_records_are_hurt_is_lost_once` |
| `store/lost.rs`:105 | `Some(f) = files.open(name, true)?` | false | `store_other_side`: `a_word_that_the_host_does_not_make_refuses_the_open`. Only a host that breaks the contract of `Files::open` |
| `store/mod.rs`:496 | `(a, b) == nothing` | true | `store_other_side`: `a_rule_of_version_0_on_a_full_disk` |
| `store/mod.rs`:900 | `Fact::Put(space, key, _) = name` | false | **none:** the names are those of `found.rs`:268 and those of `News::named`, which are `Fact::Put` alone. |
| `store/mod.rs`:1096 | `(a, b) != log.covers()` | true | `store_other_side`: `an_index_that_does_not_follow_the_log_is_refused` |
| `store/read.rs`:110 | `(s.number, s.row) != (held.number, held.row)` | true | `store_other_side`: `a_record_with_another_number_is_not_served` |
| `store/read.rs`:192 | `(now.number, now.statement) == (held.number, held.statement)` | false | `store_other_side`: `a_statement_of_another_store_is_not_read` |

## The lines that never ran

The list has 517, of which 487 are outside `src/sim` and `src/bin`. They were sorted by reading and not one by one, and no test was written for a line alone.

- **Some 350 have a `?`**, and nearly all of these ran: what never ran is the exit with an error. They are of three kinds. *An error of a file* (open, read, write, sync, size): the error goes up as it is, and `proof_faults`, `log_faults` and `store_trouble` make such errors at each operation of a workload, but not at each place in
  the code. *An error of redb*: all of them go through one function that stops the index, and it is made again. *A number that is not there in bytes that are too short*: the whole is then taken for no record.
- **The other side of a condition in the table**: it is reached now where the condition is.
- **Words**: the texts of errors and of differences (`error.rs`, `check/mod.rs`), and the rules in tests and in `lost.rs` that read nothing.
- **Lines that a test seldom needs**, such as `more_than` or `callers`, where the list names the head of a function of which the body ran. That was not followed up.
