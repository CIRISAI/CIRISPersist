# Doors of 63.9.0 that read rows outside a read door

CIRISPersist#1389, step 3. Asked by the lead after #1408. **READ, by a script over the tag `v63.9.0`; nothing run.**

A read door (`rows::held`) keeps a row that was read, for the next question. Outside of one a row is read, decoded and looked up at each question.
Of 244 public async doors of `Engine`, **127** can come to a row (`rows::load_row`) or to the proof of a voice on some way that no read door covers.

## First on the list: the file path

Edge timed its file path against Persist's doors (one run, four tests on four cores, SQLite, one machine; Edge's figures, not checked here). Its reading: about 750 of 1,000 gate calls in a run repeat an answer that cannot have changed.

| Edge's name | calls | mean time |
|---|---|---|
| `may_receive_blob` | 406, of them 331 the same `sender_no_receipt` | 1.6 s |
| `may_serve_blob` | 412 repeats of `blob_not_held` | not given |
| `owed_blobs` | 188 | 1.4 s |

Edge timed its own functions; each asks several of Persist's doors in turn (told by Edge, read in its adapter):

| Edge's name | for a chunk of a file | for a file of one blob |
|---|---|---|
| `may_receive_blob` | `file_row_of`, `may_receive_file_blob` (and `file_plan` where the stream's address is asked) | `file_row_of`, `may_receive_blob` |
| `may_serve_blob` | `file_row_of`, `file_rows_of_stream`, `file_blobs_of`, `may_receive`, `blob_len`; for the manifest `file_manifest` and `file_head` | `file_row_of`, `may_serve`, `blob_len` |
| `owed_blobs` | `owed_files` | `owed_files` |

`blob_not_held` is Edge's word: the row may be given, and then `blob_len` finds nothing.

**The 1.6 s are the gate for a chunk**, in this setting: four rooms of three nodes, twelve stores in one process on four cores; each store in memory; a development build in which the signature and hash crates alone are optimised; private rooms; a file of 6 chunks of 512 KiB; one receipt of the poster for each of 7 stored objects. Up to six gates of one file now start together.
So the figure cannot be read as the time on a node, where the store is a file and the build is optimised.

**All of this section is READ in `v63.9.0`. Nothing was run.** Whether the time is work or waiting is not known before it is measured.

### What a gate call does

1. No read door covers a gate for blobs. Each call reads its rows from the store again.
2. For a **chunk**, the call first reads the whole manifest of the file, parses it and works out its tree again over every chunk (`chunks::manifest_of_stream`). So one call costs more in a file of more chunks, though it asks for one.
3. **On SQLite that read is a write.** The manifest is read with `get_blob`, which counts each read in the row (`access_count`) in a transaction on the one writing connection (`sqlite.rs`, `get_blob`). So the gate for a chunk waits for every write, the chunks that are being stored among them, and other gate calls wait for it. The readers do not help there.
4. Then the file rows at the digest or the stream, every receipt for the digest, for each receipt its withdrawals, the takedowns of each file row, the owners and keys of both sides.

A store in memory has no readers at all: there every call waits for one connection, whether it writes or not. So in Edge's test, point 3 can save the write and not the waiting.

### What can change the answer

| | `may_receive_blob`, `may_receive_file_blob` | `may_offer_file_blob`, `may_serve` | `owed_files` |
|---|---|---|---|
| a receipt for this digest, or a withdrawal of one | yes: this is what ends `sender_no_receipt` | `may_offer_file_blob` | a `none` of this node's own, or a later `here` |
| a file row that names the digest or the stream | yes | yes | any new file row |
| a withdrawal of the file row | yes | yes | yes |
| a takedown, a purge, a mark on the bytes | yes | yes | yes |
| a quarantine | no | `may_offer_file_blob` | no |
| the room's members and keys; the node's owner; the person's keys | of the sender and of this node | of the peer and of this node | of this node, for its own `none` |
| **facts that are no row**: the manifest, the head of the stream | for a chunk | for a chunk | yes |
| the bytes themselves, and under which row they came | no | yes | yes |
| the clock | a withdrawal is checked again as of now | the same | the same |
| what the caller says of the link | part of the question | part of the question | `limit`, `max_size`, `after` |

### Is "dropped when that room gets a row" enough?

**No. It misses changes, and it drops too much.**

- **It misses.** The manifest, the head and the bytes are no rows. A root's purge, a binding of the node to its owner, or a new key of a person need not be a row of that room. A file outside any room has no room to wait for.
- **It drops too much, and most during a pull.** A receipt for a file of a room stands in that room, and there is one for each stored object. So a node that signs one for each chunk puts one row into the room for each chunk, and each would end every kept answer of the file.

So a file's own changes count. Part A's rule already gives that for rows: the gate asks for the receipts **at this digest**, and only a receipt at that digest answers it. The same is wanted for facts: a change of the bytes or the manifest of **this** digest or stream, not "some fact changed", for in a pull some fact changes with every chunk.

One thing stands in the way on SQLite: a write ends a reading that is being kept (part A). A gate that reads the manifest with `get_blob` writes, so its answer could never be kept. Point 3 above comes before any keeping.

### To be measured before anything is built

On `v63.9.0`, SQLite in a file, with a room and files of the sizes in Edge's tests: one call alone and the same call with three others at once, in turn. The time of each call is split into waiting for the writing connection, waiting for a reader, and the rest. The same for a small file and for a chunk of a large one, and once with a store in memory.

## Is this file owed, and can its pull start: the plan

**Agreed with the lead; nothing is built.** Each line is a small pull request of its own, in this order, after part A.

1. **The uncounted read.** The gate for a chunk and the listings write nothing (`chunk_manifest`, `holds_blob`).
2. **The scan leaves out what is held.** `owed_files` loads every file row and asks for its bytes. One query can leave out the rows whose blob is held before any row is loaded, with no index of states to keep right.
   *Measured before it is built:* 100, 1,000 and 10,000 file rows with 0 %, 50 % and 99 % held whole, on SQLite and on Postgres. If the scan takes under a few milliseconds where most is held, it is not built.
3. **`Engine::owed_file(me, row, max_size)`**: the scan's own answer for one row. The body of the scan's loop is one function that the scan calls, so the two cannot differ.
4. **`file_marks_since(generation)`**: which file rows to ask again, since a state of the store that the caller was given before. It answers the state now, and `All` or a list of file rows, each with what may have changed. One door for a node, which asks after a store mark, and for a seat, which asks when it wakes. It rests on `edition2_changed_since`; nothing new is stored, and nothing is kept for the caller. `All` is the way out for whatever is not named: a forgotten kind costs a scan and not a file.

| the changed row | the file rows | the mark |
|---|---|---|
| a file row | itself | owed, plan, holders |
| a withdrawal or a takedown | the one it names | owed |
| a receipt of any node, or a withdrawal of one | those at its digest, and of a stream whose manifest is at it | holders; owed too where the receipt is this node's own |
| a key record, a binding, a roster row; more rows than are looked at; a state that is too old | `All` | |

*What makes a file owed later than its row:* the key record that proves the row's voice, and nothing else the first time. Not the manifest: a chunked file of which nothing is held is owed. *The plan* moves with the manifest and the head, which are facts; the host brings them itself and asks again after its own put. A content grant changes none of the three.

*Tests:* over random worlds, at every step, each file row whose `owed_file`, `file_plan` or `file_holders` answer differs is in the list with that mark, or the answer was `All`; a planted mistake for each line. *Measured:* the door beside `edition2_changed_since` alone in a room of 3,000, for it is asked after every store mark.

All of it is only read and none of it kept, for the answers rest on facts. The fourth is the small half of "something that tells when an answer changes"; part D (`ROOMS.md` 4.4) is the whole and replaces it.

## The other doors

**How to read the list.** The script goes by names, so it is a list to look at and not a finding for each line. A door can be on it for one small row beside a large reading that is covered.
A door that writes is on it as well: what it stores must not be read back from kept rows, so a read door round the whole of it would be wrong. Calls through a trait or a macro can be missed.

**The proofs.** Outside a read door a proof is written to the store only 256 at a time. What is left over stays in memory and **the end of the next read door over that store writes it** (`Kept::proofs_write`, READ).
So a node loses it only if it stops before any read door has ended. #1408 measured a question that was asked alone.

**The doors that walk over many rows there**, seen in their source, so that a read door would tell:

| door | what it walks over |
|---|---|
| `room_tips_of`, `room_tips_before` | the member's rows; mended by #1408 |
| `owed_files` | every file row, and for each its withdrawals and takedowns |
| `build_blobs_missing`, `build_blobs_held`, `builds_of`, `file_trees_of` | every manifest row of a family |
| `rooms_content_out` | every membership row, then each room with an end. The answer is kept until a row comes that can move it |
| `removals_to_object` | every request for a removal, and every objection |
| `node_root_reader`, `list_canonical_servers`, `canonical_bootstrap_hints`, `relay_candidates`, `seats_in_force_for_node` | the node's own trust edges |
| `pending_for`, `owner_bindings_pending_for` | the owner bindings about and by the keys |
| `voice_draft`, `owner_binding_draft` | every statement of an age (`minors_on_record`); kept by nobody there, but in the audience context |
| `record_equivocations` | every two rows of one key, subject and family |

**The whole list**, each with the first way to a row that the script found:

| door | in | by way of |
|---|---|---|
| `accept_root` | `engine.rs:6800` | engine::put_and_status > engine::after_admission > engine::voice_proven |
| `accord_history` | `engine.rs:8430` | accord::accord_history_for > rows::load_row |
| `accord_holders` | `engine.rs:8708` | accord_root::holders_in_force > root::in_force > rows::load_row |
| `accord_roster` | `engine.rs:8568` | engine::accord_threshold > engine::accord_holders > accord_root::holders_in_force |
| `accord_threshold` | `engine.rs:8535` | engine::accord_holders > accord_root::holders_in_force > root::in_force |
| `add_canonical` | `engine.rs:8810` | root::in_force > rows::load_row |
| `apply_replicated_statement` | `engine.rs:6706` | engine::after_admission > engine::voice_proven > voice_gate::is_proven |
| `apply_replicated_statement_at_feed` | `engine.rs:6467` | engine::after_admission > engine::voice_proven > voice_gate::is_proven |
| `apply_replicated_statement_from` | `engine.rs:6513` | engine::after_admission > engine::voice_proven > voice_gate::is_proven |
| `approval_standing` | `engine.rs:5582` | file_trees::approval_standing > builds::decided_in > manifest_standing::ask |
| `build_blobs_held` | `engine.rs:5729` | blobs::manifest_blobs_held > blobs::manifest_blob_rows > rows::load_row |
| `build_blobs_missing` | `engine.rs:5702` | blobs::manifest_blobs_missing > blobs::manifest_blob_rows > rows::load_row |
| `build_standing` | `engine.rs:5651` | builds::build_standing > builds::decided_in > manifest_standing::ask |
| `builds_of` | `engine.rs:5672` | builds::builds_of > builds::manifest_rows_of > rows::load_row |
| `canonical_bootstrap_hints` | `engine.rs:8620` | engine::node_root_reader > accord_root::node_reader > accord_root::edges_of |
| `capacity_consent` | `engine.rs:5992` | consent::capacity_consent > rows::load_row |
| `community_trust_refs` | `engine.rs:6386` | consent::community_trust_refs > consent::refs_of > rows::load_row |
| `consent_peers_by_principals` | `engine.rs:5953` | claims::consent_peers_by_principals > claims::consent_rows > rows::drop_unproven |
| `consent_refs` | `engine.rs:6364` | consent::consent_refs > consent::refs_of > rows::load_row |
| `device_removal_next` | `engine.rs:6298` | party::trusted_through_of > rows::load_row |
| `disclosures_wanted_since` | `engine.rs:6669` | disclosures::disclosures_wanted_since > disclosures::wanted > rows::load_row |
| `distinct_requesters` | `engine.rs:6069` | scoring::people_count > scoring::owner_refusal > rows::load_row |
| `fetch_disclosures` | `engine.rs:8113` | engine::set_settled > engine::drain_awaiting > engine::voice_proven |
| `file_bytes` | `engine.rs:4898` | blobs::bytes_of > blobs::file_row_of > rows::load_row |
| `file_tree_standing` | `engine.rs:5604` | file_trees::file_tree_standing > builds::decided_in > manifest_standing::ask |
| `file_trees_of` | `engine.rs:5627` | file_trees::file_trees_of > builds::manifest_rows_of > rows::load_row |
| `grant_acceptance_draft` | `engine.rs:9124` | rows::load_row |
| `is_canonical` | `engine.rs:8509` | root::in_force > rows::load_row |
| `key_confers` | `engine.rs:9201` | accord_root::key_confers > accord_root::grant_confers_accepted > root::grant_in_force |
| `list_canonical_servers` | `engine.rs:8594` | engine::node_root_reader > accord_root::node_reader > accord_root::edges_of |
| `minor_announcements` | `engine.rs:3172` | age_guard::announcements_of > age_guard::live_bindings_of > rows::load_row |
| `node_root_reader` | `engine.rs:8652` | accord_root::node_reader > accord_root::edges_of > accord_root::edges_scan |
| `object_to_removal` | `engine.rs:9052` | moderation::object_to_removal > rows::load_row |
| `owner_binding_draft` | `engine.rs:2953` | engine::no_public_binding_of_a_minor > age_guard::refuse_payload > age_guard::minors_on_record |
| `owner_bindings_pending_for` | `engine.rs:8477` | pending::owner_bindings_pending_for > pending::half_binding > rows::load_row |
| `owner_change_in` | `engine.rs:6021` | scoring::owner_change_in > scoring::owner_refusal > rows::load_row |
| `pending_for` | `engine.rs:8454` | pending::pending_for_at > pending::of_grant > root::grant_in_force |
| `pipeline_grant_draft` | `engine.rs:8975` | root::in_force > rows::load_row |
| `purge_finalize` | `engine.rs:4837` | engine::purge_finalize_at > takedown::finalize > rows::load_row |
| `purge_finalize_at` | `engine.rs:4848` | takedown::finalize > rows::load_row |
| `purge_withheld` | `engine.rs:4883` | takedown::withheld > blobs::rows_at > rows::load_row |
| `put_build_manifest_bytes` | `engine.rs:5272` | engine::refuse_withdrawn_bytes > blobs::cut_if_withdrawn > blobs::withdrawn |
| `put_disclosures` | `engine.rs:8204` | disclosures::keep_set > rows::load_row |
| `put_edition2_statement` | `engine.rs:7033` | engine::after_admission > engine::voice_proven > voice_gate::is_proven |
| `put_file_bytes` | `engine.rs:4654` | blobs::put_for_row > blobs::manifest_row_kind > rows::load_row |
| `put_file_tree_bytes` | `engine.rs:5315` | engine::refuse_withdrawn_bytes > blobs::cut_if_withdrawn > blobs::withdrawn |
| `put_sealed_disclosures` | `engine.rs:7793` | content_grants::keep_sealed > rows::load_row |
| `record_equivocations` | `engine.rs:3339` | scoring::equivocations > rows::load_row |
| `regrant_content` | `engine.rs:7518` | engine::emit_content_grants > engine::seating_cites > party::seating_cites |
| `regrant_content_to` | `engine.rs:7544` | engine::emit_content_grants > engine::seating_cites > party::seating_cites |
| `rekey_self_occurrence_add` | `engine.rs:4166` | engine::regrant_content > engine::emit_content_grants > engine::seating_cites |
| `relay_candidates` | `engine.rs:1113` | engine::node_root_reader > accord_root::node_reader > accord_root::edges_of |
| `removals_to_object` | `engine.rs:9025` | moderation::removals_to_object > moderation::objected_by > rows::load_row |
| `room_key_removal_next` | `engine.rs:6332` | party::trusted_through_of > rows::load_row |
| `room_tips_before` | `engine.rs:6264` | party::room_tips_before > rows::load_row |
| `room_tips_of` | `engine.rs:6162` | party::room_tips_of > party::room_tips > rows::load_row |
| `rooms_content_out` | `engine.rs:6242` | room_content::rooms_out > room_content::read_all > rows::load_row |
| `root_grant_confers` | `engine.rs:9228` | accord_root::grant_confers > accord_root::grant_confers_accepted > root::grant_in_force |
| `row_payload_opened` | `engine.rs:8178` | disclosures::payload_opened > rows::load_row |
| `seats_in_force_for_node` | `engine.rs:8686` | engine::node_root_reader > accord_root::node_reader > accord_root::edges_of |
| `self_at_login` | `engine.rs:4228` | engine::agent_is_owned > hello::owner_binding_set > audience::not_by_room_keys |
| `sign_manifest_receipt` | `engine.rs:5378` | engine::manifest_receipt > blobs::own_manifest_here > blobs::manifest_row_kind |
| `state_capacity_score` | `engine.rs:3311` | engine::put_and_status > engine::after_admission > engine::voice_proven |
| `state_community_founding` | `engine.rs:2830` | engine::put_and_status > engine::after_admission > engine::voice_proven |
| `statement_draft` | `engine.rs:3193` | replies::duty_over_cites > replies::proposal_of_acceptance > rows::load_row |
| `statement_for_peer` | `engine.rs:6557` | engine::set_settled > engine::drain_awaiting > engine::voice_proven |
| `statement_for_peer_by_statement` | `engine.rs:6606` | engine::set_settled > engine::drain_awaiting > engine::voice_proven |
| `steward_purge_counted` | `engine.rs:5799` | steward::steward_purge_counted > steward::count_inputs > rows::load_row |
| `steward_purge_execute` | `engine.rs:5777` | steward::execute > rows::load_row |
| `submit_owner_binding` | `engine.rs:3047` | engine::put_and_status > engine::after_admission > engine::voice_proven |
| `submit_voice` | `engine.rs:3291` | engine::put_and_status > engine::after_admission > engine::voice_proven |
| `supersede_canonical` | `engine.rs:8788` | engine::canonical_seat_change > accord_root::seat_change > root::in_force |
| `takedown_sweep` | `engine.rs:4807` | takedown::sweep > takedown::notice_facts > rows::load_row |
| `takedown_tombstone` | `engine.rs:4760` | takedown::execute > seats::takedown_reading > rows::load_row |
| `trace_owner_heads` | `engine.rs:6047` | seats::owner_heads > seats::live_heads > rows::load_row |
| `trusted_through_of` | `engine.rs:6143` | party::trusted_through_of > rows::load_row |
| `verify_accord_holder_signature` | `engine.rs:8731` | accord_root::verify_holder_signature > root::in_force > rows::load_row |
| `voice_draft` | `engine.rs:3509` | age_guard::refuse_statement > age_guard::refuse_payload > age_guard::minors_on_record |
| `voice_held_row` | `engine.rs:3361` | engine::pen_for_held_row > rows::past_of > rows::load_row |
| `voice_readings` | `engine.rs:3559` | voice_gate::why > admit::voice_reading > admit::signed_as_an_agent |
| `withdraw_canonical_role` | `engine.rs:8770` | engine::canonical_seat_change > accord_root::seat_change > root::in_force |
| `withdrawal_sweep` | `engine.rs:7969` | rows::load_row |
| `owner_agent_record_withdraw` | `engine/agent_doors.rs:1786` | engine::put_edition2_statement > engine::after_admission > engine::voice_proven |
| `cut_withdrawn_file_chunks` | `engine/chunk_doors.rs:278` | chunks::cut_if_withdrawn > blobs::withdrawn > rows::load_row |
| `file_blobs_of` | `engine/chunk_doors.rs:188` | chunks::file_blobs_of > chunks::signer_of > rows::load_row |
| `file_chunk` | `engine/chunk_doors.rs:104` | chunks::chunk > chunks::signer_of > rows::load_row |
| `file_chunks` | `engine/chunk_doors.rs:134` | chunks::file_chunks > chunks::manifest_of > chunks::signer_of |
| `file_head` | `engine/chunk_doors.rs:68` | chunks::head > chunks::manifest_of > chunks::signer_of |
| `file_holders` | `engine/chunk_doors.rs:177` | chunks::holders_of > chunks::holders_of_unlogged > blobs::file_row_of |
| `file_holdings` | `engine/chunk_doors.rs:113` | chunks::holdings > chunks::manifest_of > chunks::signer_of |
| `file_manifest` | `engine/chunk_doors.rs:95` | chunks::manifest > chunks::manifest_of > chunks::signer_of |
| `file_plan` | `engine/chunk_doors.rs:124` | chunks::file_plan > chunks::manifest_of > chunks::signer_of |
| `file_received_by` | `engine/chunk_doors.rs:149` | chunks::received_by > blobs::file_row_of > rows::load_row |
| `file_rows_of_stream` | `engine/chunk_doors.rs:200` | chunks::file_rows_of_stream > chunks::signer_of > rows::load_row |
| `may_offer_file_blob` | `engine/chunk_doors.rs:226` | chunks::may_offer > blobs::may_offer_named > blobs::gather |
| `may_receive_file_blob` | `engine/chunk_doors.rs:243` | chunks::may_receive > blobs::may_receive_named > blobs::gather |
| `owed_files` | `engine/chunk_doors.rs:161` | chunks::owed_files > blobs::withdrawn > rows::load_row |
| `own_file_blob_receipt` | `engine/chunk_doors.rs:260` | chunks::own_receipt > chunks::manifest_of > chunks::signer_of |
| `put_file_chunk` | `engine/chunk_doors.rs:81` | chunks::put_chunk > blobs::withdrawn > rows::load_row |
| `put_file_manifest` | `engine/chunk_doors.rs:54` | chunks::put_manifest > chunks::signer_of > rows::load_row |
| `read_file` | `engine/chunk_doors.rs:210` | chunks::read_file > chunks::manifest_of > chunks::signer_of |
| `build_of_claim` | `engine/claim_doors.rs:17` | claim_build::build_of_claim > rows::load_row |
| `read_from_claim` | `engine/claim_doors.rs:31` | claim_build::read_from_claim > builds::build_standing > builds::decided_in |
| `mls_branch_standing` | `engine/mls_doors.rs:106` | mls::branch_standing > mls::gather_with_withdrawn_vouches > mls::gather_with_vouches |
| `mls_commit_delta` | `engine/mls_doors.rs:122` | mls::commit_delta > mls::gather_with_withdrawn_vouches > mls::gather_with_vouches |
| `mls_commit_head` | `engine/mls_doors.rs:90` | mls::commit_head > mls::gather_with_withdrawn_vouches > mls::gather_with_vouches |
| `mls_is_welcome_start` | `engine/mls_doors.rs:348` | mls::is_welcome_start > mls::gather_with_withdrawn_vouches > mls::gather_with_vouches |
| `mls_key_package_servable` | `engine/mls_doors.rs:170` | mls::withheld_package > rows::load_row |
| `mls_key_package_spent` | `engine/mls_doors.rs:151` | mls::key_package_spent > mls::key_package_spent_by > mls::gather_with_withdrawn_vouches |
| `mls_key_package_spent_by` | `engine/mls_doors.rs:138` | mls::key_package_spent_by > mls::gather_with_withdrawn_vouches > mls::gather_with_vouches |
| `mls_leaf_vouch_withdrawal` | `engine/mls_doors.rs:322` | mls::unanswered_withdrawals > mls::gather_with_withdrawn_vouches > mls::gather_with_vouches |
| `mls_leaf_vouches` | `engine/mls_doors.rs:235` | mls::leaf_vouches_at > mls::prepare > mls::read_presented |
| `mls_signer_voice` | `engine/mls_doors.rs:211` | consent::consent_refs > consent::refs_of > rows::load_row |
| `mls_uncited_key_endings` | `engine/mls_doors.rs:304` | mls::uncited_key_endings > mls::gather_with_withdrawn_vouches > mls::gather_with_vouches |
| `mls_uncited_withdrawals` | `engine/mls_doors.rs:286` | mls::uncited_withdrawals > mls::gather_with_withdrawn_vouches > mls::gather_with_vouches |
| `mls_vouch_ends` | `engine/mls_doors.rs:252` | mls::mls_vouch_ends > mls::vouch_ends_over > mls::prepare |
| `mls_vouch_ends_draft` | `engine/mls_doors.rs:268` | mls::mls_vouch_ends_draft > mls::vouch_ends_over > mls::prepare |
| `mls_welcome_counts` | `engine/mls_doors.rs:185` | mls::welcome_counts > rows::load_row |
| `mls_welcome_starts` | `engine/mls_doors.rs:363` | mls::welcome_starts > mls::gather_with_withdrawn_vouches > mls::gather_with_vouches |
| `own_copies_waiting` | `engine/own_copy_doors.rs:315` | own_copy_doors::own_copy_scan > own_copy_doors::own_copy_scan_inner > rows::load_row |
| `own_copy_after_withdrawal` | `engine/own_copy_doors.rs:362` | own_copy_doors::own_copy_after_withdrawal_many > rows::load_row |
| `own_copy_after_withdrawal_many` | `engine/own_copy_doors.rs:376` | rows::load_row |
| `own_copy_answer` | `engine/own_copy_doors.rs:337` | own_copy_doors::cut_withdrawn_row > disclosures::cut_if_withdrawn > rows::load_row |
| `set_local_device_keys` | `engine/own_copy_doors.rs:109` | engine::withdrawal_sweep > rows::load_row |
| `widening_cosign` | `engine/person_doors.rs:134` | replies::cosign_widening > replies::cosign_duty > replies::duty_over_cites |
| `widening_draft` | `engine/person_doors.rs:116` | replies::draft_widening > replies::duty_over_cites > replies::proposal_of_acceptance |
| `acknowledge_removal_request` | `engine/silence_doors.rs:280` | silence_doors::emit_held_back_grants > engine::emit_content_grants > engine::seating_cites |
