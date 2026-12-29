# Where an error becomes an answer, above the store

Made by `python3 tests/beside/swallowed.py`. It lists and judges nothing: what the script takes, and what it misses, is in
its first lines.

## Without a word: 100 places in 33 files

| place | in | the call whose error is swallowed | how |
|---|---|---|---|
| src/federation/admission.rs:5026 | `has_accord_conferred_role_over_roster` | `claims_role` | `.is_err()` |
| src/federation/edition2/genesis.rs:2853 | `import_bundles_at_boot` | `foreign_genesis_against` | `if let Ok(..)` |
| src/federation/edition2/halt.rs:916 | `read_latch` | `edition2_first_held_us` | `.ok()` |
| src/federation/edition2/index_reads.rs:1451 | `guard_postgres` | `query_opt` | `.ok()` |
| src/federation/edition2/projection.rs:383 | `project_key_revocations` | `key_ends_of` | `Err(_) => return Ok(Vec::new()),` |
| src/federation/edition2/verdict.rs:153 | `row_state` | `crate::ask::seats::row_reading` | `Err(_) => return Ok(RowState::KeptUnconcluded),` |
| src/federation/edition2/verdict.rs:247 | `key_wait_of` | `crate::ask::admit::recheck` | `let Ok(..) else` |
| src/federation/lineage_witness.rs:142 | `principals_of` | `crate::federation::admission::writer_principal` | `.unwrap_or_else(..)` |
| src/engine.rs:876 | `with_signer_on_host` | `local_derived_key_id` | `if let Ok(..)` |
| src/engine.rs:950 | `with_signer_pre_genesis` | `local_derived_key_id` | `if let Ok(..)` |
| src/engine.rs:1237 | `with_hardware_signer` | `local_derived_key_id` | `if let Ok(..)` |
| src/engine.rs:1330 | `with_hardware_signer_hybrid` | `local_derived_key_id` | `if let Ok(..)` |
| src/engine.rs:2592 | `refuse_own_voice_on_a_minors_binding` | `local_derived_key_id` | `.ok()` |
| src/engine.rs:3218 | `submit_owner_binding` | `is_seated` | `.ok()` |
| src/engine.rs:3828 | `receive_and_persist_with` | `local_derived_key_id` | `.unwrap_or_else(..)` |
| src/engine.rs:4157 | `resolve_minter_sentinels_at_boot` | `local_derived_key_id` | `.ok()` |
| src/engine.rs:4898 | `refuse_withdrawn_bytes` | `local_derived_key_id` | `.unwrap_or_default()` |
| src/engine.rs:5191 | `before_tree_blob_is_taken` | `local_derived_key_id` | `.unwrap_or_default()` |
| src/engine.rs:7405 | `after_admission` | `Self::voice_proven` | `matches!(.., Ok(..))` |
| src/engine.rs:7414 | `after_admission` | `crate::ask::admit::voice_is_proven` | `matches!(.., Ok(..))` |
| src/engine.rs:7483 | `drain_awaiting` | `Self::voice_proven` | `matches!(.., Ok(..))` |
| src/engine.rs:7642 | `after_admission_content_grants` | `crate::ask::rows::load_row` | `let Ok(..) else` |
| src/engine.rs:7743 | `after_late_list` | `local_derived_key_id` | `.unwrap_or_default()` |
| src/engine.rs:7747 | `after_late_list` | `crate::ask::rows::load_row` | `let Ok(..) else` |
| src/engine.rs:7756 | `after_late_list` | `edition2_voices` | `.ok()` |
| src/engine.rs:7987 | `emit_content_grants` | `cg::heads_with_answers` | `.unwrap_or(..)` |
| src/engine.rs:7991 | `emit_content_grants` | `cg::heads_with_answers` | `.unwrap_or_else(..)` |
| src/engine.rs:7998 | `emit_content_grants` | `crate::ask::seats::roster_heads` | `.ok()` |
| src/engine.rs:8221 | `cut_disclosures_of_withdrawn_inner` | `local_derived_key_id` | `.unwrap_or_default()` |
| src/engine.rs:8567 | `adopt_parked_file_bytes` | `crate::ask::blobs::file_row_of` | `let Ok(..) else` |
| src/engine.rs:8631 | `cut_retracted_file_bytes_inner` | `local_derived_key_id` | `.unwrap_or_default()` |
| src/engine.rs:10171 | `build_backend` | `SqliteBackend::open_in_memory` | `.unwrap_or(..)` |
| src/engine/chunk_doors.rs:284 | `cut_withdrawn_file_chunks` | `local_derived_key_id` | `.unwrap_or_default()` |
| src/engine/list_doors.rs:37 | `own_node_key` | `crate::federation::edition2::produce::signer_identity` | `.ok()` |
| src/engine/list_doors.rs:121 | `lists_missing_here` | `federation_directory` | `.ok()` |
| src/engine/own_copy_doors.rs:238 | `own_copy_scan_inner` | `local_derived_key_id` | `.unwrap_or_default()` |
| src/engine/own_copy_doors.rs:247 | `own_copy_scan_inner` | `crate::ask::rows::load_row` | `let Ok(..) else` |
| src/engine/own_copy_doors.rs:271 | `own_copy_scan_inner` | `crate::ask::rows::load_row` | `let Ok(..) else` |
| src/engine/own_copy_doors.rs:291 | `own_copy_scan_inner` | `crate::federation::FederationDirectory::edition2_first_held_us` | `.ok()` |
| src/engine/own_copy_doors.rs:337 | `own_copy_answer` | `local_derived_key_id` | `.unwrap_or_default()` |
| src/engine/own_copy_doors.rs:374 | `own_copy_after_withdrawal_many` | `local_derived_key_id` | `.unwrap_or_default()` |
| src/engine/own_copy_doors.rs:384 | `own_copy_after_withdrawal_many` | `crate::ask::rows::load_row` | `let Ok(..) else` |
| src/engine/own_copy_doors.rs:436 | `cut_withdrawn_row` | `local_derived_key_id` | `.unwrap_or_default()` |
| src/engine/own_copy_doors.rs:448 | `cut_withdrawn_row` | `cut_withdrawn_file_chunks` | `.unwrap_or(..)` |
| src/engine/own_copy_doors.rs:461 | `stays` | `crate::ask::blobs::file_row_of` | `.ok()` |
| src/engine/own_copy_doors.rs:469 | `stays` | `has_blob` | `.unwrap_or(..)` |
| src/engine/silence_doors.rs:112 | `asks` | `removal_acks_among` | `Err(_) => {` |
| src/engine/silence_doors.rs:213 | `may_sign_by_itself` | `local_derived_key_id` | `.ok()` |
| src/engine/silence_doors.rs:291 | `acknowledge_removal_request` | `local_derived_key_id` | `if let Ok(..)` |
| src/engine/silence_doors.rs:332 | `emit_held_back_grants` | `local_derived_key_id` | `let Ok(..) else` |
| src/ask/admit.rs:922 | `judge` | `crate::ask::rows::Scan::kept` | `if let Ok(..)` |
| src/ask/admit.rs:2211 | `is_concluded` | `crate::ask::seats::occurrence_concluded` | `matches!(.., Ok(..))` |
| src/ask/admit.rs:2470 | `held_for_identity` | `judge` | `if let Ok(..)` |
| src/ask/arriving.rs:100 | `settled` | `holds` | `.is_ok()` |
| src/ask/audience.rs:1077 | `may_receive_read` | `room_in` | `Err(_) => {` |
| src/ask/audience.rs:1190 | `seated_at_row` | `crate::ask::seats::concluded_room_with` | `Err(_) => {}` |
| src/ask/audience.rs:1596 | `in_room_bindings` | `crate::ask::seats::concluded_room` | `Err(_) => return Ok(Vec::new()),` |
| src/ask/audience.rs:1639 | `in_room_bindings` | `crate::ask::seats::owner_reading_leaving_out` | `Err(_) => return Ok(Vec::new()),` |
| src/ask/concluded.rs:40 | `is_concluded` | `crate::ask::seats::occurrence_concluded` | `matches!(.., Ok(..))` |
| src/ask/content_grants.rs:986 | `project_grant_row` | `crate::ask::key_grants::grant_reading_of` | `matches!(.., Ok(..))` |
| src/ask/content_grants.rs:1048 | `late_list_of_target` | `rows::load_row` | `if let Ok(..)` |
| src/ask/hello.rs:334 | `owner_binding_set` | `crate::ask::audience::not_by_room_keys` | `Err(_) => Vec::new(),` |
| src/ask/key_grants/whole_room.rs:209 | `grantable_all` | `seats::presented_for_grant` | `Err(_) => (None, None),` |
| src/ask/key_grants/whole_room.rs:405 | `is_spent` | `reading` | `Err(_) => return Ok(false),` |
| src/ask/key_grants/whole_room.rs:414 | `is_spent` | `is_open` | `Err(_) => Ok(false),` |
| src/ask/list_owed.rs:436 | `list_waiting_read` | `admit::recheck` | `let Ok(..) else` |
| src/ask/moderation.rs:882 | `counting_at` | `seats::concluded_room` | `.ok()` |
| src/ask/moderation.rs:914 | `counting_at` | `seats::person_keys` | `.ok()` |
| src/ask/moderation.rs:1581 | `open_reports` | `open_report` | `Err(_) => out.waiting.push((report, Vec::new())),` |
| src/ask/moderation.rs:2524 | `items_view` | `page_item` | `Err(_) => PageItem::Undecided { rows: vec![*item] ` |
| src/ask/owed.rs:803 | `invitation_seals` | `crate::ask::replies::proposal_reading` | `Err(_) => continue,` |
| src/ask/pending.rs:347 | `of_grant` | `root::grant_in_force` | `let Ok(..) else` |
| src/ask/quarantine.rs:124 | `withheld_read` | `super::moderation::lone_act_in_force` | `Err(_) => {}` |
| src/ask/quarantine.rs:136 | `withheld_read` | `seats::concluded_room_with` | `Err(_) => return Ok(Withheld::Waits(*row)),` |
| src/ask/reads.rs:1105 | `reexamine_lane` | `rows::key_lane_of` | `Err(_) => {` |
| src/ask/replies.rs:174 | `invitee_signed` | `seats::key_of_voice_at_row` | `matches!(.., Ok(..))` |
| src/ask/replies.rs:179 | `invitee_signed` | `seats::devices_of_read` | `Err(_) => Vec::new(),` |
| src/ask/replies.rs:197 | `invitee_signed` | `rows::load_row` | `if let Ok(..)` |
| src/ask/replies.rs:218 | `invitee_signed` | `seats::key_ends_of` | `Err(_) => {}` |
| src/ask/replies.rs:265 | `evicted_by` | `rows::rows_about_in_family` | `Err(_) => return Ok(false),` |
| src/ask/replies.rs:272 | `evicted_by` | `rows::load_row` | `let Ok(..) else` |
| src/ask/replies.rs:292 | `evicted_by` | `seats::row_concluded` | `Err(_) => {}` |
| src/ask/replies.rs:311 | `widened_on` | `rows::load_row` | `if let Ok(..)` |
| src/ask/rows.rs:816 | `proof_state` | `try_with` | `.ok()` |
| src/ask/rows.rs:1240 | `held` | `Scan::kept` | `Err(_) => f.await,` |
| src/ask/seats/refused.rs:84 | `host_facts` | `find_room` | `Err(_) => {}` |
| src/ask/seats/removal_asks.rs:57 | `landing_held` | `rows::load_row` | `let Ok(..) else` |
| src/ask/seats/removal_asks.rs:102 | `removal_requests_against` | `rows::load_row` | `Err(_) => {` |
| src/ask/seats/removal_asks.rs:128 | `removal_requests_against` | `crate::ask::disclosures::withdrawal_reading` | `Err(_) => {` |
| src/ask/seats/removal_asks.rs:149 | `removal_requests_against` | `devices_of` | `Err(_) => {` |
| src/ask/seats/removal_asks.rs:185 | `removal_requests_against` | `iter` | `.is_ok_and(..)` |
| src/ask/seats.rs:951 | `log_live_signers_rows` | `rows::select` | `let Ok(..) else` |
| src/ask/seats.rs:4217 | `room_for_removal` | `person_keys` | `if let Ok(..)` |
| src/ask/seats.rs:6473 | `occurrence_voice_is_keys` | `rows::load_row` | `if let Ok(..)` |
| src/ask/seats.rs:6989 | `answers_for` | `crate::ask::accord_root::owner_of` | `Err(_) => {` |
| src/ask/steward.rs:342 | `execute` | `rows::load_row` | `.unwrap_or(..)` |
| src/ask/takedown.rs:397 | `notice_stands` | `members_report_state` | `matches!(.., Ok(..))` |
| src/ask/takedown.rs:403 | `notice_stands` | `seats::takedown_reading` | `matches!(.., Ok(..))` |
| src/ask/takedown.rs:1202 | `sweep` | `notice_facts` | `matches!(.., Ok(..))` |
| src/ask/withdrawals.rs:259 | `held_proof_of_iss` | `crate::ask::admit::recheck` | `matches!(.., Ok(..))` |

## Logged, and the caller goes on: 23 places in 5 files

| place | in | the call |
|---|---|---|
| src/federation/edition2/genesis.rs:2842 | `import_bundles_at_boot` | `import_genesis_bundles` |
| src/federation/edition2/ingest.rs:957 | `rewrap_for_a_received_owner_binding` | `get_attestation` |
| src/engine.rs:5598 | `manifest_receipt_at_the_door` | `manifest_receipt` |
| src/engine.rs:7444 | `keys_settled_by` | `crate::ask::agent_keys::keys_settled_by` |
| src/engine.rs:7721 | `after_late_list` | `cg::late_rows_of` |
| src/engine.rs:7860 | `emit_content_grants` | `own_pen_if_composite` |
| src/engine.rs:7880 | `emit_content_grants` | `may_sign_by_itself` |
| src/engine.rs:7907 | `emit_content_grants` | `crate::ask::seats::person_of_key` |
| src/engine.rs:7915 | `emit_content_grants` | `crate::ask::seats::devices_of_read` |
| src/engine.rs:7942 | `emit_content_grants` | `crate::ask::seats::gap_adding` |
| src/engine.rs:7972 | `emit_content_grants` | `seating_cites` |
| src/engine.rs:8045 | `emit_content_grants` | `sign_draft` |
| src/engine.rs:8058 | `emit_content_grants` | `crate::federation::edition2::ingest::put_statement` |
| src/engine.rs:8281 | `withdrawal_sweep` | `crate::ask::rows::load_row` |
| src/engine.rs:8296 | `withdrawal_sweep` | `withdrawal_waits_for_signer` |
| src/engine.rs:8332 | `withdrawal_sweep` | `edition2_voices` |
| src/engine.rs:8347 | `withdrawal_sweep` | `withdraws_an_unheld_row` |
| src/engine.rs:8377 | `withdrawal_sweep` | `own_copy_scan` |
| src/engine.rs:8652 | `cut_retracted_file_bytes_inner` | `end_receipt_of_cut_manifest` |
| src/engine.rs:8676 | `cut_retracted_file_bytes_inner` | `cut_withdrawn_file_chunks` |
| src/engine.rs:10463 | `before_take` | `with_own_copy_keys` |
| src/engine/agent_doors.rs:1503 | `sync` | `bring` |
| src/ask/rows.rs:864 | `proofs_write` | `note_voice_proofs` |
