# Functions that stay in step 5's list, and that the new store does not answer

**Read by a script, not judged.** The script took step 5's list ("The functions of the two store traits that nothing calls", counted on
Persist 63.9.0) and looked up each function that the list says stays (it is named by a document, or has a caller) in the source of the new
store, on this branch as of 30 December 2026. It looked for the function's name in a "not yet" and in the lists of `not_kept.rs`. Nobody
has looked at whether a node on the new store ever comes to the call, or whether what the caller asks for is answered by another function
there. Each line wants a person's eye before step 5 takes it as true. The script knows a function by its name alone, so two of one name in two traits
are one here: `execute_attestation_query` stands in both tables.

## They answer "not yet": 79

| function | trait | callers, by step 5's list |
|---|---|---|
| `accord_skips` | directory | Persist `src/federation/edition2/accord_rescan.rs:123` |
| `apply_replicated_key_record` | directory | Server main `tests/owner_key_record_rebind.rs:135`; Server 0.7.10 `tests/owner_key_record_rebind.rs:135` |
| `attestations_binding_content` | directory | Server main `tests/drive_crud.rs:2150`; Server 0.7.10 `tests/drive_crud.rs:2150` |
| `blob_cohort_scope` | blobs | the store's own code `src/store/postgres.rs:13153`, `src/store/sqlite.rs:8569`; Server 0.7.10 `src/rooms.rs:2788` |
| `clear_accord_skip` | directory | Persist `src/federation/edition2/accord_rescan.rs:141` |
| `community_dek_blob_epoch` | blobs | Persist `src/federation/holding_claim.rs:219`; Server main `src/backend.rs:467`, `src/backend.rs:470` |
| `community_dek_bump_epoch` | blobs | none |
| `community_dek_epoch_object_count` | blobs | none, but `community_dek_set_key_state`, which has none itself |
| `community_dek_has_member_grant` | blobs | none |
| `community_dek_member_grant_epochs` | blobs | none |
| `community_dek_minters_granting` | blobs | Persist `src/federation/epoch_minter.rs:68` |
| `community_dek_put_member_grant` | blobs | none |
| `community_dek_put_member_grants` | blobs | none |
| `community_dek_set_key_state` | blobs | none |
| `cosign_alias` | directory | Persist `src/federation/cosign.rs:455` |
| `evict_actor` | blobs | Server main `src/admin_ops.rs:1843`, `src/auth/erasure.rs:96` and 1 more |
| `execute_attestation_query` | directory | Persist `src/federation/attestation_query.rs:601` |
| `family_roster_signers` | directory | none |
| `fold_dependents` | directory | Persist `src/federation/edition2/fold.rs:2308` |
| `fold_slot_all_rows` | directory | Persist `src/federation/edition2/group.rs:1123` |
| `freshness_floor` | directory | Persist `src/federation/namespace/supersets.rs:177` |
| `get_attestation` | directory | Persist `src/federation/cosign.rs:452`, `src/federation/cosign.rs:456` and 10 more; Server main `src/admin_ops.rs:1002`, `src/admin_ops.rs:3486` and 49 more; Server 0.7.10 `tests/a_second_device_joins.rs:570`, `tests/contact_flow.rs:576` and 9 more; Agent main `tests/ciris_engine/logic/adapters/api/routes/test_wa_resolve_rows.py:123` |
| `heartbeat_shared_instance` | directory | none |
| `held_blob_claim_window` | blobs | none; tests `src/federation/trace_blob_floor.rs:198` |
| `key_edition` | directory | Persist `src/federation/edition2/projection.rs:512` |
| `last_witness_epoch_for_peer` | directory | none; tests `tests/wholeness_witness.rs:214` |
| `list_attestations_citing_by_dimension` | directory | Server main `src/agent_deferral.rs:615`; Server 0.7.10 `src/communities.rs:2435` |
| `list_attestations_for` | directory | Persist `src/ffi/pyo3.rs:6096`, `src/ffi/pyo3.rs:6116`; Server main `src/admin_ops.rs:3547`, `src/compose_policy.rs:622` and 4 more; Server 0.7.10 `src/compose_policy.rs:622`, `src/self_devices.rs:727` and 1 more |
| `list_attestations_for_migration` | directory | Persist `src/federation/instant_form.rs:90` |
| `list_attestations_referencing` | directory | Persist `src/federation/edition2/head_rule.rs:758`, `src/federation/group_plane.rs:713` and 1 more; Server main `src/contacts_chat.rs:2457`, `src/contacts_chat.rs:2459` and 5 more |
| `list_attestations_since` | directory | Persist `src/federation/key_plane.rs:1131`; Server main `src/membership_invites.rs:348`, `src/membership_invites.rs:350` and 2 more; Server 0.7.10 `tests/support/owned_node.rs:443` |
| `list_communities_for_member` | directory | Server main `src/communities.rs:1659`, `src/communities.rs:1661` and 8 more |
| `list_composers_referencing_any` | directory | Persist `src/federation/age.rs:435`, `src/federation/cosign.rs:556` and 1 more |
| `list_consent_peers` | directory | Persist `src/ffi/pyo3.rs:5002`, `src/ffi/pyo3.rs:5016`; Server main `harness/mesh-repro/chat_drive.py:83`, `src/federation_peers.rs:1399` and 7 more |
| `list_consent_revocations` | directory | none, but `list_consent_revocation_promotion_overdue`, `list_consent_revocation_promotion_overdue_readonly`, `run_consent_sla_watch`, which has none itself |
| `list_cosign_aliases` | directory | Persist `src/federation/cosign.rs:544` |
| `list_delivery_receipts_for` | blobs | none |
| `list_families_for_member` | directory | only through `active_family_key_ids_for` |
| `list_identity_occurrence_history_by_occurrence` | directory | none |
| `list_identity_occurrence_revocations_for` | directory | only through `resolve_encryption_keys` |
| `list_identity_occurrences_for` | directory | Persist `src/federation/admission.rs:4616`; Server main `src/auth/bootstrap.rs:1751`, `src/auth/occurrence.rs:645` and 16 more; Server 0.7.10 `src/auth/bootstrap.rs:1754`, `src/auth/occurrence.rs:291` and 12 more |
| `list_key_plane_wire_hashes_since` | directory | none |
| `list_keys_by_identity_type` | directory | Server main `src/accord.rs:352`, `src/accord.rs:670` and 7 more; Server 0.7.10 `src/compose_policy.rs:311`, `src/federation_peers.rs:453` and 2 more |
| `list_live_consent_grants_by` | directory | Server main `src/federation_delivery.rs:781`, `src/node_key.rs:1367` and 22 more; Server 0.7.10 `src/node_key.rs:1325`, `src/node_key.rs:1350` and 18 more |
| `list_open_edition2_roster_proposals` | directory | Persist `src/federation/edition2/occurrence.rs:1060` |
| `list_signed_community_membership_revocations_since` | directory | Persist `src/federation/roster_head.rs:145` |
| `list_signed_community_membership_widenings_since` | directory | Persist `src/federation/roster_head.rs:136` |
| `list_signed_families_since` | directory | Server main `src/family_api.rs:541`, `tests/family_crud.rs:100` and 3 more; Server 0.7.10 `tests/support/owned_node.rs:386`, `tests/support/owned_node.rs:481` |
| `list_signed_family_membership_revocations_since` | directory | Persist `src/federation/roster_head.rs:119`; Server main `tests/support/owned_node.rs:422`; Server 0.7.10 `tests/support/owned_node.rs:422` |
| `list_signed_family_membership_widenings_since` | directory | Persist `src/federation/roster_head.rs:110`; Server main `tests/support/owned_node.rs:415`; Server 0.7.10 `tests/support/owned_node.rs:415` |
| `list_signed_identity_occurrences_for` | directory | Server main `src/announced_relay.rs:524`, `src/announced_relay.rs:526` and 12 more; Server 0.7.10 `src/claim_remote.rs:242`, `src/self_devices.rs:298` and 5 more |
| `list_signed_location_proofs_since` | directory | Persist `src/ffi/pyo3.rs:5091` |
| `list_stored_delivery_receipts_for` | blobs | none, but `list_delivery_receipts_for`, which has none itself |
| `list_targeted_by_dimension_prefix` | directory | Persist `src/federation/cosign.rs:573`; Server main `src/call_routes.rs:478`, `src/call_routes.rs:1172` and 1 more |
| `list_widening_candidates` | directory | Server main `src/replication_reconcile.rs:72` |
| `lookup_community` | directory | Persist `src/federation/edition2/fold.rs:1903`, `src/federation/tier_ingest.rs:882` and 1 more; Server main `crates/ciris-lens-core/src/canonical/mod.rs:138`, `src/communities.rs:499` and 28 more |
| `lookup_family` | directory | Persist `src/federation/tier_ingest.rs:867`, `src/ingest.rs:802`; Server main `src/family.rs:69`, `src/family.rs:168` and 9 more; Server 0.7.10 `tests/support/owned_node.rs:391` |
| `lookup_identity_for_occurrence` | directory | Server main `harness/mesh-repro/agent_boot.py:836`, `tests/canonical_relays_announced.rs:226`; Server 0.7.10 `tests/canonical_relays_announced.rs:226` |
| `lookup_role_withdrawal` | directory | Persist `src/federation/admission.rs:5032` |
| `lookup_signed_community` | directory | none |
| `minter_of_blob` | blobs | none |
| `note_accord_skip` | directory | Persist `src/federation/edition2/accord_rescan.rs:106` |
| `promote_adopted_manifest_to_dag` | blobs | none |
| `purge_scan_attestations` | directory | Persist `src/federation/steward_purge.rs:884` |
| `purge_trace_ids_for_llm_model` | directory | Persist `src/federation/steward_purge.rs:1079` |
| `purge_trace_ids_signed_by` | directory | Persist `src/federation/steward_purge.rs:1067` |
| `put_delivery_receipt` | blobs | none |
| `put_delivery_receipt_edition2` | directory | Persist `src/federation/edition2/typed.rs:1090` |
| `put_public_key` | directory | Persist `src/federation/operational.rs:488`, `src/federation/operational.rs:596` and 1 more; Server main `benches/chat_throughput.rs:294`, `benches/chat_throughput.rs:399` and 71 more; Server 0.7.10 `benches/chat_throughput.rs:294`, `benches/chat_throughput.rs:399` and 30 more |
| `put_revocation` | directory | Persist `src/federation/edition2/typed.rs:1029`; Server main `src/admin_ops.rs:2188`, `src/communities.rs:1109` and 6 more |
| `put_wholeness_witness` | directory | none; tests `tests/wholeness_witness.rs:87`, `tests/wholeness_witness.rs:121` and 2 more |
| `rebind_stranded_blob_epochs` | blobs | none |
| `remove_peer_record` | directory | Persist `src/ffi/pyo3.rs:5194`, `src/ffi/pyo3.rs:5205`; Server main `tests/genesis_bundle_validate.rs:304` |
| `seal_stream` | blobs | none |
| `seal_stream_with_scope` | blobs | none |
| `settle_edition2_roster_proposal` | directory | Persist `src/federation/edition2/occurrence.rs:1085`, `src/federation/self_roster.rs:587` |
| `settle_self_roster_proposal` | directory | Persist `src/federation/self_roster.rs:590` |
| `try_acquire_shared_instance` | directory | none; tests `src/store/sqlite_conn_model.rs:1993`, `src/store/sqlite_conn_model.rs:2177` |
| `withdraws_admission_depth` | directory | none |

## They are refused, or say nothing, because the new store does not keep what they are about: 10

| function | trait | callers, by step 5's list |
|---|---|---|
| `evict_fountain_content_hard_delete` | directory | Persist `src/engine.rs:2112`, `src/engine.rs:2117` and 2 more; Server main `tests/noise_floor.rs:437`, `tests/noise_floor.rs:566` and 1 more |
| `evict_fountain_content_to_tier` | directory | Persist `src/engine.rs:2082`, `src/engine.rs:2087` |
| `execute_attestation_query` | directory | Persist `src/federation/attestation_query.rs:601` |
| `list_canonical_withdrawals` | directory | Persist `src/engine.rs:8640`, `src/ffi/pyo3.rs:4657` and 1 more; Server main `src/accord_provision.rs:2861`, `src/accord_provision.rs:2862` and 2 more; Server 0.7.10 `src/accord_provision.rs:500`, `src/accord_provision.rs:501` and 2 more |
| `list_held_fountain_content` | directory | Persist `src/engine.rs:2059`, `src/engine.rs:2061` and 2 more; Server main `examples/mesh_propagation/main.rs:215`, `src/benchmarks/mesh.rs:173`; Server 0.7.10 `examples/mesh_propagation/main.rs:215` |
| `list_identity_occurrences_by_occurrence_key` | directory | Persist `src/federation/edition2/verdict.rs:225`, `src/federation/occurrence_admit.rs:228`; Server main `src/agent_deferral.rs:721`, `tests/split_home_pair_room.rs:302` |
| `list_settled_edition2_roster_proposals` | directory | Persist `src/federation/edition2/occurrence.rs:1067`, `src/federation/edition2/occurrence.rs:1125` |
| `list_signed_transport_destinations_for` | directory | Persist `src/federation/load_bearing.rs:609`; Server main `examples/probe_td_read.rs:28`, `examples/probe_td_read.rs:31` and 5 more; Server 0.7.10 `examples/probe_td_read.rs:28`, `examples/probe_td_read.rs:31` and 2 more |
| `purge_delete_tombstoned_trace` | directory | Persist `src/ask/steward.rs:607` |
| `put_signed_transport_destination` | directory | Server main `src/federation_admin.rs:414`; Server 0.7.10 `src/federation_admin.rs:452` |
