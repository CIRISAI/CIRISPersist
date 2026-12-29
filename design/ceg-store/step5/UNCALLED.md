# The functions of the two store traits that nothing calls

Step 5 of CIRISPersist#1389, first line. Counted on Persist 63.9.0 (tag `v63.9.0`, 240124d0).

| | functions |
|---|---|
| in the two traits (`FederationDirectory` 249, `BlobStorage` 102) | 351 |
| **go** | **153** |
| **stay** | **198** |

Of the 198 that stay:

- 169 have a caller in Persist outside the store, in Edge, in the Server in use or in the agent.
- 10 have a caller only in CIRISServer `main`, which is an old line (below).
- 7 are called only by the store itself, inside something that stays.
- 4 are used by tests that are not the store's own. The tests set a scene with them: `put_edition2_object`,
  `put_at_rest_grant`, `clear_active_halt`, `held_blob_claim_window`.
- 7 wait for a decision, because `evidence/cc_impl.tsv` rests on them (below).
- 1 has no caller on 63.9.0 and gets one with the doors for Edge: `get_blob_range`, in `src/engine/piece_doors.rs` on the
  branch `ceg-store/doors-a-on-639`.

## Why not 177

The README of `design/ceg-store` counted 177 of 348. With the same places to look in (Persist, Edge 47.10.1, Server 0.7.10) this
counter finds 179 of 351, on 63.8.0 and on 63.9.0 alike. So the code did not change, the question did:

- 10 of the 179 have a caller in CIRISServer `main` only. They stay. That branch is version 0.5.255 and builds on Persist 61.4.4;
  the Server in use is on the branch `next/0.7.10`, where none of the ten has a caller:
  `evict_actor`, `list_communities_for_member`, `list_community_membership_revocations_for`,
  `list_community_membership_widenings_for`, `list_cosign_signatures`, `list_hard_case_events`, `list_local_tier_attestations`,
  `list_open_cosign_receipts`, `list_widening_candidates`, `peer_quota_observation`.
- 7 are called by the store itself, inside something that stays.
- 12 stay for the last three reasons above: tests, evidence, tag A.
- 3 more go: their only caller was a helper that itself lost its last caller (`list_stranded_blob_epochs`,
  `rebind_blob_epoch_minter_cas`, `stream_key_state`).

## Where I looked

| | checkout |
|---|---|
| Persist | tag `v63.9.0`: `src` (with `src/ffi`, `src/ask`, `src/present`, `src/engine*`), `tests`, `benches`, `examples` |
| CIRISEdge | `main` ed2aef84, tag `v47.10.1`, `release/47.11.0` f701290 (it builds on Persist 82beaad3, which has the files of the tag) |
| CIRISServer | `main` 65defb9c, `next/0.7.10` 1c4d8b28 |
| CIRISAgent | `main` f8699a22 |

CIRISEdge has no branch `store-doors` any more. `release/47.11.0` took its place here.

The command, with each checkout in a folder of its own:

    python3 -I design/ceg-store/step5/uncalled.py PERSIST "Edge main"=.. "Edge 47.10.1"=.. "Edge 47.11.0"=.. \
        "Server main"=.. "Server 0.7.10"=.. "Agent main"=.. > table.md

## What a search by name can miss, and what was done about it

- **A call through `dyn` or a generic** names the function all the same, so the search finds it. `CIRISEdge` calls most of the
  store that way.
- **A macro** is read like all other text. Only a macro that puts a name together from pieces could hide one. No macro of Persist
  does (searched for `paste!` and `concat_idents`; `stringify!` is used on test names and on labels of `src/observe`).
- **Python** reaches Persist through `src/ffi`, and a door there counts as a caller in Persist. So no function was called uncalled
  that has a door. The other way round: some functions stay only because of a door that nothing calls (below).
- **The other way of failing** is a function of the same name somewhere else, which counts as a caller here. So the number that
  stays can be too high, and the number that goes cannot be too high for that reason.
- **The compiler has the last word.** After the removal the library, the tests, the benches and the examples build
  (the numbers are in `PR-uncalled.md`). A caller in Persist would be an error, under any name.
- What no build has shown: Server and Agent. They were searched, not built.

## The seven that wait

`evidence/cc_impl.tsv` is made from `namespace_supersets.json` and signed for the conformance attestation. It names functions
that nothing calls as the proof that a claim is implemented:

| claim | proof | other proofs of the claim there |
|---|---|---|
| CC 3.3.1, CLM-nsproc-deletion-sla-consent | `run_consent_sla_watch` | none |
| CC 3.3.1, CLM-nsproc-tier-consent | `list_consent_revocation_promotion_overdue`, `consent_revocations_planned` | none |
| CC 5.3.3.11, CLM-delivery | `put_delivery_receipt` | none |
| CC 3.1.3, CLM-planes-as-rows | `list_key_plane_wire_hashes_planned` | two |

To take these out means to withdraw or re-point claims. That is not a question of the store. They stay, with what only makes
sense beside them: `list_consent_revocations`, `list_delivery_receipts_for`, `list_stored_delivery_receipts_for`,
`list_key_plane_wire_hashes_since`.

## What went with them

- The code that only the 153 used: the plans in `src/federation/*_admit.rs`, `read_plan.rs`, `sweep_plan.rs`, row mappers, SQL.
  The compiler named it: the library was built with `dead_code` told (the crate allows it) before and after, and what was dead
  only after was taken out, unless something that stays names it. Public helpers are not told by the compiler; those were found
  by counting their names. Three files are gone: `evidence_admit.rs`, `read_plan.rs`, `sweep_plan.rs`.
- Rows about the 153 in the store's lists of names (`parity.rs`, `sqlite_conn_model.rs`, `bounded_reads_table.rs`,
  `scripts/earlier_form_doors.tsv`). Rows in those lists that were already out of date before were left.
- `directory_double.rs` was made anew by its script.
- Two labels of the read counters (`src/observe`, the telemetry registry), since a check wants a recorder for each label:
  `attestations_binding_content_with_placements` and `list_live_consent_grants_for`.

## What was left, on purpose

- **Every table and every migration.** These tables have no statement left in either backend, apart from the lists of
  `src/store/edition_upgrade.rs`: `consent_peer_set_for`, `dag_link_backfill_cursor`, `federation_key_grant_pending`,
  `federation_key_registration_history`, `federation_lineage_head_cosigns`, `federation_stream_dek_grants`,
  `federation_trust_direction_held` (a test backend still reads it), `federation_vote_windows`, `goals`,
  `shared_instance_leases`, `wholeness_witness_corpus`. (Found by a search for table names after `FROM`, `INTO`, `UPDATE`,
  `JOIN`, `TABLE`; a name put together at run time would be missed.)
- **Public types that nothing uses now**, since another repository could name them. None does. Among them:
  `SharedInstanceLease`, `EdgeDetectionSink`, `TouchApplyOutcome`, `AttestationTypeCount`, `KeyRegistrationHistoryRow`,
  `KnownWireHash`, `KnownHashEviction`, `TrustFilter`, `GoalsFilter`, `OccurrenceBind`, `DoorToken`, `SignedReplicatedRecord`,
  `WitnessEquivocationRecord`, `AbandonFloorReport`, `BlobEpochBinding`, `CommunityRosterSigners`.
- **`check_identity_set_exclusion`** (`src/federation/edition2/occurrence.rs`): the rule that an occurrence never binds a machine
  to a person. Its only caller was the write behind a test's seam that no test used. It is a rule and not the store, so it is
  left to be looked at.
- **Words in documents.** `docs/THREAT_MODEL.md` names functions that are gone as the protection in AV-60 and AV-62
  (`reconcile_peer_witnesses`, `last_witness_epoch_for_peer`, `put_wholeness_witness`) and AV-70 (`community_dek_bump_epoch`).
  Nothing called them on 63.9.0 either, so no protection was lost by this change, but those lines need their owner. Comments that
  tell the history keep the old names; links to them became plain words.
- **Functions whose only caller is a door nobody uses.** Counted by name they have a caller, so they stay. No name of the door was
  found in Edge, Server or the agent: `voice_status`, `rebuild_signed_wire_index`, `evict_fountain_content_to_tier`,
  `community_dek_set_retain_past_epochs`, `put_scope_blob`, `get_scope_blob`; and `list_signed_location_proofs_since`, which only a
  comment of Server `main` names.

## The table

"directory" is `FederationDirectory`, "blobs" is `BlobStorage`. At most two places are named for each repository.

| | function | trait | callers |
|---|---|---|---|
| goes | `abandon_stream_floor` | blobs | none |
| goes | `announce_held_blob` | blobs | none |
| goes | `blob_associations` | blobs | none |
| goes | `blob_crypto_tier` | blobs | none |
| goes | `blob_key_grant_dirty` | blobs | none |
| goes | `blob_key_grant_watermark` | blobs | none |
| goes | `blob_list_key_grant_dirty` | blobs | none |
| goes | `blob_mark_key_grant_emitted` | blobs | none |
| goes | `community_dek_bind_blob_epoch` | blobs | none |
| goes | `community_dek_blob_binding` | blobs | none |
| goes | `community_dek_bump_epoch` | blobs | none |
| goes | `community_dek_communities` | blobs | none |
| goes | `community_dek_current_epoch` | blobs | none, but `community_dek_set_key_state`, which has none itself |
| goes | `community_dek_epoch_object_count` | blobs | none, but `community_dek_set_key_state`, which has none itself |
| goes | `community_dek_epochs` | blobs | none |
| goes | `community_dek_get_self_retention` | blobs | none |
| goes | `community_dek_has_member_grant` | blobs | none |
| goes | `community_dek_key_grant_dirty` | blobs | none |
| goes | `community_dek_key_grant_watermark` | blobs | none |
| goes | `community_dek_key_state` | blobs | none, but `community_dek_set_key_state`, which has none itself |
| goes | `community_dek_list_key_grant_dirty` | blobs | none |
| goes | `community_dek_mark_key_grant_emitted` | blobs | none |
| goes | `community_dek_member_grant_epochs` | blobs | none |
| goes | `community_dek_member_grant_recipients` | blobs | none |
| goes | `community_dek_member_grant_wrap` | blobs | none |
| goes | `community_dek_member_grants_for_epoch` | blobs | none |
| goes | `community_dek_minted_at` | blobs | none |
| goes | `community_dek_put_member_grant` | blobs | none |
| goes | `community_dek_put_member_grants` | blobs | none |
| goes | `community_dek_put_self_retention` | blobs | none |
| goes | `community_dek_retain_past_epochs` | blobs | none |
| goes | `community_dek_set_key_state` | blobs | none |
| goes | `dag_chunks_of_manifest` | blobs | none |
| goes | `dag_link_backfill_cursor` | blobs | none |
| goes | `evict_scope_blobs` | blobs | none |
| goes | `key_grant_pending_delete` | blobs | none |
| goes | `key_grant_pending_list` | blobs | none |
| goes | `key_grant_pending_put` | blobs | none |
| goes | `link_dag_chunks_if_exact` | blobs | none |
| goes | `list_at_rest_blobs_for_recipients` | blobs | none |
| goes | `list_at_rest_grants` | blobs | none |
| goes | `list_scope_blob_symbols` | blobs | none |
| goes | `list_stranded_blob_epochs` | blobs | Persist `src/federation/epoch_minter.rs:149`; only `rebind_stranded_for_authors`, whose only caller goes |
| goes | `list_unlinked_chunk_dags` | blobs | none |
| goes | `manifest_children` | blobs | none |
| goes | `minter_of_blob` | blobs | none |
| goes | `promote_adopted_manifest_to_dag` | blobs | none |
| goes | `rebind_blob_epoch_minter_cas` | blobs | Persist `src/federation/epoch_minter.rs:160`; only `rebind_stranded_for_authors`, whose only caller goes |
| goes | `rebind_stranded_blob_epochs` | blobs | none |
| goes | `record_manifest_child` | blobs | none |
| goes | `screen_inline_body` | blobs | none |
| goes | `seal_stream` | blobs | none |
| goes | `seal_stream_with_scope` | blobs | none |
| goes | `set_dag_link_backfill_cursor` | blobs | none |
| goes | `stream_consistency_proof` | blobs | none |
| goes | `stream_dek_close` | blobs | none |
| goes | `stream_dek_evict_room_chunks` | blobs | none |
| goes | `stream_dek_grants` | blobs | none |
| goes | `stream_dek_grants_for_recipient` | blobs | none |
| goes | `stream_dek_insert` | blobs | none |
| goes | `stream_dek_key_grant_watermark` | blobs | none |
| goes | `stream_dek_list` | blobs | none |
| goes | `stream_dek_list_for_recipients` | blobs | none |
| goes | `stream_dek_list_key_grant_dirty` | blobs | none |
| goes | `stream_dek_mark_key_grant_emitted` | blobs | none |
| goes | `stream_dek_put_grants` | blobs | none |
| goes | `stream_inclusion_proof` | blobs | none |
| goes | `stream_key_state` | blobs | Persist `src/federation/key_grant.rs:950`; only `held_owner`, whose only caller goes |
| goes | `add_peer_record` | directory | none |
| goes | `attestation_type_census` | directory | none |
| goes | `attestations_binding_content_with_placements` | directory | none |
| goes | `blackhole_rules_surface` | directory | none |
| goes | `clear_occurrence_projection` | directory | none |
| goes | `communities_containing` | directory | none |
| goes | `community_roster_signers` | directory | none |
| goes | `compare_stored_witnesses` | directory | none |
| goes | `cosign_receipt` | directory | none |
| goes | `edge_detection_surface` | directory | none |
| goes | `edition2_roster_proposal` | directory | none |
| goes | `evict_known_wire_hashes` | directory | none |
| goes | `family_roster_signers` | directory | none |
| goes | `fold_any_refolding` | directory | none |
| goes | `get_goal` | directory | none |
| goes | `heartbeat_shared_instance` | directory | none |
| goes | `key_grant_held_owner` | directory | none |
| goes | `known_wire_hash_contains` | directory | none |
| goes | `last_witness_epoch_for_peer` | directory | none; tests `tests/wholeness_witness.rs:214` |
| goes | `list_all_transport_destinations_unfolded` | directory | none |
| goes | `list_attestations_by_dimension_citing` | directory | none |
| goes | `list_consent_peers_for` | directory | none |
| goes | `list_consent_revocation_promotion_overdue_readonly` | directory | none |
| goes | `list_derived_hex` | directory | none |
| goes | `list_expired_attestation_ids` | directory | none |
| goes | `list_family_membership_revocations_for` | directory | none |
| goes | `list_family_membership_widenings_for` | directory | none |
| goes | `list_goals` | directory | none |
| goes | `list_identity_occurrence_history_by_occurrence` | directory | none |
| goes | `list_key_registration_history` | directory | none |
| goes | `list_known_wire_hashes_since` | directory | none |
| goes | `list_lineage_head_cosigns_for` | directory | none |
| goes | `list_live_consent_grants_for` | directory | none |
| goes | `list_location_proofs_for` | directory | none |
| goes | `list_open_self_roster_proposals` | directory | none |
| goes | `list_settled_self_roster_proposals` | directory | none |
| goes | `list_signed_communities_since` | directory | none |
| goes | `list_signed_records` | directory | none |
| goes | `list_signed_transport_destinations_since` | directory | none |
| goes | `list_transport_destinations_by_destination_unfolded` | directory | none |
| goes | `list_transport_destinations_for_unfolded` | directory | none |
| goes | `list_trusted_keys` | directory | none |
| goes | `list_wholeness_witnesses_for_peer` | directory | none, but `compare_stored_witnesses`, `list_witness_equivocations`, `reconcile_peer_witnesses`, which has none itself; tests `tests/wholeness_witness.rs:98`, `tests/wholeness_witness.rs:138` |
| goes | `list_withdrawals_since` | directory | none |
| goes | `list_witness_equivocations` | directory | none |
| goes | `list_witness_peer_ids` | directory | none, but `compare_stored_witnesses`, which has none itself |
| goes | `lookup_freshness_floor` | directory | none |
| goes | `lookup_keys_for_identity` | directory | none |
| goes | `lookup_shared_instance_lease` | directory | none |
| goes | `lookup_signed_community` | directory | none |
| goes | `lookup_signed_record_by_content_hash` | directory | none |
| goes | `lookup_trust` | directory | none |
| goes | `note_cosign_alias` | directory | none |
| goes | `note_edition2_roster_proposal` | directory | none |
| goes | `note_self_roster_proposal` | directory | none |
| goes | `peer_metadata_for` | directory | none |
| goes | `purge_delete_tombstoned_attestation` | directory | none |
| goes | `purge_delete_tombstoned_statements` | directory | none |
| goes | `purge_trace_row_counts` | directory | none |
| goes | `put_fold_reason` | directory | none |
| goes | `put_identity_occurrence_edition2` | directory | none |
| goes | `put_identity_occurrence_revocation_edition2` | directory | none |
| goes | `put_touch_claim` | directory | none |
| goes | `put_touch_claim_local` | directory | none |
| goes | `put_wholeness_witness` | directory | none; tests `tests/wholeness_witness.rs:87`, `tests/wholeness_witness.rs:121` and 2 more |
| goes | `read_group_plane_object` | directory | none |
| goes | `reconcile_peer_witnesses` | directory | none |
| goes | `record_role_withdrawal` | directory | none |
| goes | `release_shared_instance_lease` | directory | none |
| goes | `remove_transport_destination` | directory | none |
| goes | `retract_projected_trust` | directory | none |
| goes | `settle_cosign_receipt` | directory | none |
| goes | `store_projected_trust` | directory | none |
| goes | `test_seam_put_identity_occurrence` | directory | none; tests `src/federation/directory_double.rs:2009` |
| goes | `trust_direction_held_among` | directory | none |
| goes | `try_acquire_shared_instance` | directory | none; tests `src/store/sqlite_conn_model.rs:1993`, `src/store/sqlite_conn_model.rs:2177` |
| goes | `unconclude_attestation` | directory | none |
| goes | `update_peer_alias` | directory | none |
| goes | `update_peer_notes` | directory | none |
| goes | `update_peer_policy` | directory | none |
| goes | `update_peer_trust` | directory | none |
| goes | `vote_window_first_held` | directory | none |
| goes | `withdraw_location_proof` | directory | none |
| goes | `withdrawn_bytes_evictor` | directory | none |
| goes | `withdraws_admission_depth` | directory | none |
| waits: evidence | `list_delivery_receipts_for` | blobs | none |
| waits: evidence | `list_stored_delivery_receipts_for` | blobs | none, but `list_delivery_receipts_for`, which has none itself |
| waits: evidence | `put_delivery_receipt` | blobs | none |
| waits: evidence | `list_consent_revocation_promotion_overdue` | directory | none |
| waits: evidence | `list_consent_revocations` | directory | none, but `list_consent_revocation_promotion_overdue`, `list_consent_revocation_promotion_overdue_readonly`, `run_consent_sla_watch`, which has none itself |
| waits: evidence | `list_key_plane_wire_hashes_since` | directory | none |
| waits: evidence | `run_consent_sla_watch` | directory | none |
| stays: tests | `held_blob_claim_window` | blobs | none; tests `src/federation/trace_blob_floor.rs:198` |
| stays: tests | `put_at_rest_grant` | blobs | none; tests `tests/grant_sealer.rs:128`, `tests/grant_sealer.rs:136` |
| stays: tests | `clear_active_halt` | directory | none; tests `src/federation/edition2/halt_lifecycle_invariants.rs:1743`, `src/federation/edition2/halt_lifecycle_invariants.rs:1771` |
| stays: tests | `put_edition2_object` | directory | none; tests `tests/ask_root.rs:238`, `tests/ask_route_read.rs:595` and 1 more |
| stays: tag A | `get_blob_range` | blobs | none |
| stays | `blob_cohort_scope` | blobs | the store's own code `src/store/postgres.rs:13153`, `src/store/sqlite.rs:8569`; Server 0.7.10 `src/rooms.rs:2788` |
| stays | `blob_first_seen_ms` | blobs | Persist `src/ask/blobs.rs:2140`, `src/ask/blobs.rs:2179` |
| stays | `blob_head` | blobs | Persist `src/ask/blobs.rs:721`, `src/ask/blobs.rs:1154` and 2 more |
| stays | `blob_provenance` | blobs | Persist `src/engine.rs:3767`, `src/engine.rs:3769` and 2 more |
| stays | `community_dek_blob_epoch` | blobs | Persist `src/federation/holding_claim.rs:219`; Server main `src/backend.rs:467`, `src/backend.rs:470` |
| stays | `community_dek_minters_granting` | blobs | Persist `src/federation/epoch_minter.rs:68` |
| stays | `community_dek_set_retain_past_epochs` | blobs | Persist `src/engine.rs:4050`, `src/engine.rs:4059` |
| stays | `delete_blob` | blobs | Persist `src/ask/blobs.rs:1163`, `src/ask/blobs.rs:2340` and 6 more |
| stays | `evict_actor` | blobs | Server main `src/admin_ops.rs:1843`, `src/auth/erasure.rs:96` and 1 more |
| stays | `get_at_rest_grant` | blobs | Persist `src/ask/agent_records.rs:396`, `src/ask/content_grants.rs:312` and 3 more |
| stays | `get_at_rest_grant_row` | blobs | Persist `src/ask/content_grants.rs:414`, `src/ask/content_grants.rs:961` and 1 more |
| stays | `get_blob` | blobs | Persist `src/ask/blobs.rs:666`, `src/ask/blobs.rs:728` and 13 more; the store's own code `src/store/manifest_blobs.rs:10`; Edge main `src/mesh/driver.rs:2921`, `src/mesh/driver.rs:2925` and 35 more; Edge 47.10.1 `src/mesh/driver.rs:2921`, `src/mesh/driver.rs:2925` and 35 more; Edge 47.11.0 `src/mesh/driver.rs:3196`, `src/mesh/driver.rs:3200` and 35 more; Server 0.7.10 `src/traces/store.rs:186`, `src/traces/store.rs:187` |
| stays | `get_scope_blob` | blobs | Persist `src/engine.rs:4609`, `src/engine.rs:4611` |
| stays | `has_blob` | blobs | Persist `src/ask/blobs.rs:486`, `src/ask/blobs.rs:746` and 21 more; the store's own code `src/store/postgres.rs:5369`, `src/store/sqlite.rs:1089`; Server 0.7.10 `tests/builds_on_all_seats.rs:537`, `tests/builds_on_all_seats.rs:583` and 7 more |
| stays | `inline_bytes_cap` | blobs | Persist `src/federation/blob_admit.rs:367`, `src/federation/blob_admit.rs:484` and 11 more; the store's own code `src/store/postgres.rs:4009`, `src/store/postgres.rs:4766` and 6 more; Edge main `src/store_port/persist/blobs.rs:497`; Edge 47.10.1 `src/store_port/persist/blobs.rs:497`; Edge 47.11.0 `src/store_port/persist/blobs.rs:497` |
| stays | `latest_stream_sth` | blobs | Persist `src/ask/chunks.rs:592`, `src/ask/chunks.rs:786` and 1 more |
| stays | `list_at_rest_grant_recipients` | blobs | Server main `tests/a_second_device_joins.rs:367`, `tests/one_device_handles_each_exchange.rs:477` and 2 more; Server 0.7.10 `tests/a_second_device_joins.rs:367`, `tests/one_device_handles_each_exchange.rs:477` and 2 more |
| stays | `load_content_kem_private_halves` | blobs | Persist `src/ask/agent_records.rs:439`, `src/ask/content_grants.rs:804` |
| stays | `load_or_init_content_kem_identity` | blobs | Persist `src/ask/agent_records.rs:1334`, `src/engine.rs:4489` and 3 more; Edge 47.11.0 `src/store_port/persist/live_agent.rs:159`; Server main `src/backend.rs:290`, `src/backend.rs:355` and 2 more; Server 0.7.10 `src/backend.rs:272`, `src/backend.rs:284` |
| stays | `load_or_init_content_master` | blobs | Persist `src/ask/agent_records.rs:295`, `src/ask/agent_records.rs:375` and 6 more |
| stays | `load_or_init_content_master_row` | blobs | Persist `src/engine.rs:1914`, `src/engine.rs:1915` |
| stays | `perceptual_hash_matcher` | blobs | the store's own code `src/store/postgres.rs:4056`, `src/store/postgres.rs:4783` and 5 more |
| stays | `put_scope_blob` | blobs | Persist `src/engine.rs:4570`, `src/engine.rs:4582` |
| stays | `replace_at_rest_grant` | blobs | Persist `src/ask/agent_records.rs:378`, `src/ask/content_grants.rs:491` and 2 more |
| stays | `stamp_at_rest_grant` | blobs | Persist `src/ask/content_grants.rs:436` |
| stays | `stream_chunk_at` | blobs | Persist `src/ask/chunks.rs:993`, `src/ask/chunks.rs:1069` and 1 more |
| stays | `stream_chunks` | blobs | Persist `src/ask/chunks.rs:1964`, `src/ask/chunks.rs:1993` and 2 more |
| stays | `stream_positions_of_chunk` | blobs | Persist `src/ask/chunks.rs:1902` |
| stays | `accord_skips` | directory | Persist `src/federation/edition2/accord_rescan.rs:123` |
| stays | `active_community_key_ids_for` | directory | the store's own code `src/store/postgres.rs:5443`, `src/store/sqlite.rs:1163` |
| stays | `active_community_members` | directory | Persist `src/engine.rs:5883`, `src/federation/membership_acceptance.rs:361` and 2 more; Server main `src/communities.rs:2607`, `src/contacts_chat.rs:1298` and 18 more |
| stays | `active_family_key_ids_for` | directory | the store's own code `src/store/postgres.rs:5430`, `src/store/sqlite.rs:1150` |
| stays | `active_family_members` | directory | Persist `src/engine.rs:5895`, `src/federation/key_grant.rs:763` and 1 more; Server main `tests/family_crud.rs:1007`, `tests/safety.rs:1577` and 1 more |
| stays | `active_identities_for_occurrence` | directory | Persist `src/federation/identity_amendment.rs:302`, `src/federation/self_collective.rs:39`; Server main `src/agent_deferral.rs:226`, `src/agent_deferral.rs:706` and 2 more; Server 0.7.10 `src/auth/occurrence.rs:284` |
| stays | `active_identity_for_occurrence` | directory | Persist `src/federation/admission.rs:4712`, `src/federation/admission.rs:4758` and 2 more; Server main `src/agent_deferral.rs:746`, `tests/agent_deferral.rs:548` and 1 more |
| stays | `apply_replicated_key_record` | directory | Server main `tests/owner_key_record_rebind.rs:135`; Server 0.7.10 `tests/owner_key_record_rebind.rs:135` |
| stays | `as_dyn_directory` | directory | Persist `src/ask/age_guard.rs:109`, `src/ask/list_owed.rs:425` and 5 more |
| stays | `attestations_binding_content` | directory | Server main `tests/drive_crud.rs:2150`; Server 0.7.10 `tests/drive_crud.rs:2150` |
| stays | `blob_received_under` | directory | Persist `src/ask/blobs.rs:2038`, `src/ask/takedown.rs:1747` and 1 more |
| stays | `clear_accord_skip` | directory | Persist `src/federation/edition2/accord_rescan.rs:141` |
| stays | `cosign_alias` | directory | Persist `src/federation/cosign.rs:455` |
| stays | `dag_manifests_of_chunk` | directory | Persist `src/ask/blobs.rs:1152`, `src/ask/chunks.rs:1612` |
| stays | `dag_streams_naming` | directory | Persist `src/ask/blobs.rs:2246`, `src/ask/rows.rs:2766` |
| stays | `delegations_to` | directory | Persist `src/engine.rs:6407`, `src/federation/edition2/head_rule.rs:746` |
| stays | `dial_hints_for` | directory | Persist `src/engine.rs:6918`, `src/federation/edition2/contact.rs:394` and 1 more; Edge main `src/store_port/persist/live_call.rs:1588`; Edge 47.10.1 `src/store_port/persist/live_call.rs:1588`; Edge 47.11.0 `src/store_port/persist/live_call.rs:1589` |
| stays | `disclosure_seal_of` | directory | Persist `src/ask/content_grants.rs:874`, `src/ask/disclosures.rs:328` and 4 more |
| stays | `disclosure_seal_rows_at` | directory | Persist `src/ask/blobs.rs:2065`, `src/ask/key_grants.rs:236` |
| stays | `drop_erased_row` | directory | Persist `src/ask/blobs.rs:1041` |
| stays | `drop_held_row` | directory | Persist `src/federation/edition2/fold.rs:1836` |
| stays | `edition2_changed_since` | directory | Persist `src/ask/rows.rs:1815`, `src/ask/rows.rs:1920` and 1 more |
| stays | `edition2_first_held_each` | directory | Persist `src/ask/rows.rs:261` |
| stays | `edition2_first_held_us` | directory | Persist `src/ask/agent_records.rs:1435`, `src/ask/blobs.rs:2135` and 5 more; Edge main `src/store_port/persist/cuts.rs:400`; Edge 47.10.1 `src/store_port/persist/cuts.rs:400`; Edge 47.11.0 `src/store_port/persist/cuts.rs:400` |
| stays | `edition2_generation` | directory | Persist `src/ask/audience.rs:299`, `src/ask/root.rs:384` and 7 more; Server 0.7.10 `src/rooms/pair.rs:1084`, `src/shared_read.rs:73` |
| stays | `edition2_objects` | directory | Persist `src/ask/accord.rs:340`, `src/ask/root.rs:428` and 3 more |
| stays | `edition2_row_heads` | directory | Persist `src/ask/rows.rs:1835`, `src/ask/rows.rs:2200` |
| stays | `edition2_rows_addressed_to` | directory | Persist `src/ask/person.rs:660`; Server 0.7.10 `src/rooms.rs:2318` |
| stays | `edition2_rows_at_address` | directory | Persist `src/ask/rows.rs:2745` |
| stays | `edition2_rows_authored_in_family` | directory | Persist `src/ask/audience.rs:1962`, `src/ask/elections.rs:399` and 9 more; Server 0.7.10 `src/room_binding.rs:368`, `src/room_binding.rs:506` |
| stays | `edition2_rows_naming` | directory | Persist `src/ask/admit.rs:467`, `src/ask/admit.rs:1778` and 10 more; Edge main `src/store_port/persist/cuts.rs:335`; Edge 47.10.1 `src/store_port/persist/cuts.rs:335`; Edge 47.11.0 `src/store_port/persist/cuts.rs:335`; Server 0.7.10 `src/rooms/flags.rs:375`, `src/rooms/flags.rs:385` and 2 more |
| stays | `edition2_rows_of_family` | directory | Persist `src/ask/builds.rs:966`, `src/ask/quarantine.rs:63` and 2 more; Server 0.7.10 `src/rooms/flags.rs:162` |
| stays | `edition2_rows_of_key` | directory | Persist `src/ask/person.rs:568` |
| stays | `edition2_rows_open_of_key` | directory | Persist `src/ask/person.rs:606`, `src/ask/person.rs:647` |
| stays | `edition2_rows_where` | directory | Persist `src/ask/rows.rs:447`, `src/ask/rows.rs:2237` |
| stays | `edition2_statement` | directory | Persist `src/ask/accord_root.rs:189`, `src/ask/admit.rs:2413` and 11 more; Edge main `src/store_port/persist.rs:1843`, `src/store_port/persist.rs:2000` and 4 more; Edge 47.10.1 `src/store_port/persist.rs:1843`, `src/store_port/persist.rs:2000` and 4 more; Edge 47.11.0 `src/store_port/persist.rs:1843`, `src/store_port/persist.rs:2000` and 4 more; Server 0.7.10 `src/stall_probe.rs:119`, `tests/claim_keeps_one_first_key_record.rs:322` and 2 more |
| stays | `edition2_statement_ids_since` | directory | Persist `src/ask/disclosures.rs:801`, `src/federation/edition2/store.rs:1863`; Server 0.7.10 `tests/claim_keeps_one_first_key_record.rs:318`, `tests/claim_v62.rs:404` and 2 more |
| stays | `edition2_statements_about` | directory | Persist `src/ask/admit.rs:1458`, `src/ask/admit.rs:1752` and 28 more; Edge main `src/store_port/persist/live_blobs.rs:1220`, `src/store_port/persist/live_person.rs:733` and 6 more; Edge 47.10.1 `src/store_port/persist/live_blobs.rs:1220`, `src/store_port/persist/live_person.rs:733` and 6 more; Edge 47.11.0 `src/store_port/persist/live_blobs.rs:1243`, `src/store_port/persist/live_person.rs:740` and 7 more; Server 0.7.10 `src/add_device.rs:2889`, `src/auth/ownership.rs:550` and 43 more |
| stays | `edition2_statements_since` | directory | Persist `src/ask/admit.rs:2467`, `src/ask/agent_records.rs:1852` and 4 more; Edge main `src/store_port/persist.rs:2149`; Edge 47.10.1 `src/store_port/persist.rs:2149`; Edge 47.11.0 `src/store_port/persist.rs:2149`; Server 0.7.10 `src/rooms/group_seats.rs:302`, `src/rooms/strangers.rs:169` and 1 more; Agent main `ciris_engine/logic/persistence/stores/carried_accounts.py:65`, `tests/logic/persistence/stores/test_carried_accounts.py:34` |
| stays | `edition2_subs_of_family` | directory | Persist `src/ask/relay.rs:382` |
| stays | `edition2_voices` | directory | Persist `src/ask/accord.rs:426`, `src/ask/accord.rs:475` and 107 more; Edge main `src/store_port/persist/cuts.rs:148`, `src/store_port/persist/cuts.rs:175` and 7 more; Edge 47.10.1 `src/store_port/persist/cuts.rs:148`, `src/store_port/persist/cuts.rs:175` and 7 more; Edge 47.11.0 `src/store_port/persist/cuts.rs:148`, `src/store_port/persist/cuts.rs:175` and 7 more; Server 0.7.10 `src/agent_deferral.rs:200`, `src/agent_deferral.rs:202` and 59 more |
| stays | `evict_fountain_content_hard_delete` | directory | Persist `src/engine.rs:2112`, `src/engine.rs:2117` and 2 more; Server main `tests/noise_floor.rs:437`, `tests/noise_floor.rs:566` and 1 more |
| stays | `evict_fountain_content_to_tier` | directory | Persist `src/engine.rs:2082`, `src/engine.rs:2087` |
| stays | `execute_attestation_query` | directory | Persist `src/federation/attestation_query.rs:601` |
| stays | `first_row_stating` | directory | Persist `src/ask/blobs.rs:2146`, `src/ask/blobs.rs:2252` |
| stays | `fold_dependents` | directory | Persist `src/federation/edition2/fold.rs:2308` |
| stays | `fold_held` | directory | Persist `src/ask/halts.rs:372`, `src/federation/edition2/fold.rs:1539` and 3 more |
| stays | `fold_held_page` | directory | Persist `src/federation/edition2/fold.rs:1749`, `src/federation/edition2/fold.rs:1814` and 1 more |
| stays | `fold_slot_all_rows` | directory | Persist `src/federation/edition2/group.rs:1123` |
| stays | `fold_slot_held` | directory | Persist `src/federation/edition2/fold.rs:1650` |
| stays | `fold_slot_rows` | directory | Persist `src/federation/edition2/fold.rs:1647` |
| stays | `fold_state` | directory | Persist `src/ask/halts.rs:370`, `src/ask/halts.rs:449` and 4 more |
| stays | `freshness_floor` | directory | Persist `src/federation/namespace/supersets.rs:177` |
| stays | `get_active_halt` | directory | Persist `src/federation/edition2/halt.rs:950`, `src/federation/edition2/halt.rs:1007` |
| stays | `get_attestation` | directory | Persist `src/federation/cosign.rs:452`, `src/federation/cosign.rs:456` and 10 more; Server main `src/admin_ops.rs:1002`, `src/admin_ops.rs:3486` and 49 more; Server 0.7.10 `tests/a_second_device_joins.rs:570`, `tests/contact_flow.rs:576` and 9 more; Agent main `tests/ciris_engine/logic/adapters/api/routes/test_wa_resolve_rows.py:123` |
| stays | `get_halt_latch` | directory | Persist `src/ask/halts.rs:404`, `src/federation/edition2/halt.rs:1016` |
| stays | `held_blob_is_a_disclosure` | directory | Persist `src/ask/blobs.rs:2078`, `src/ask/blobs.rs:2091` |
| stays | `key_edition` | directory | Persist `src/federation/edition2/projection.rs:512` |
| stays | `list_announced_peers` | directory | Server main `src/federation_peers.rs:461`; Server 0.7.10 `src/federation_peers.rs:482` |
| stays | `list_attestations_by` | directory | Server main `src/contacts_chat.rs:5958`, `src/equivocation.rs:1404` and 11 more; Server 0.7.10 `src/graph_config.rs:1303`, `src/graph_config.rs:1304` and 5 more |
| stays | `list_attestations_citing_by_dimension` | directory | Server main `src/agent_deferral.rs:615`; Server 0.7.10 `src/communities.rs:2435` |
| stays | `list_attestations_for` | directory | Persist `src/ffi/pyo3.rs:6096`, `src/ffi/pyo3.rs:6116`; Server main `src/admin_ops.rs:3547`, `src/compose_policy.rs:622` and 4 more; Server 0.7.10 `src/compose_policy.rs:622`, `src/self_devices.rs:727` and 1 more |
| stays | `list_attestations_for_migration` | directory | Persist `src/federation/instant_form.rs:90` |
| stays | `list_attestations_referencing` | directory | Persist `src/federation/edition2/head_rule.rs:758`, `src/federation/group_plane.rs:713` and 1 more; Server main `src/contacts_chat.rs:2457`, `src/contacts_chat.rs:2459` and 5 more |
| stays | `list_attestations_since` | directory | Persist `src/federation/key_plane.rs:1131`; Server main `src/membership_invites.rs:348`, `src/membership_invites.rs:350` and 2 more; Server 0.7.10 `tests/support/owned_node.rs:443` |
| stays | `list_canonical_withdrawals` | directory | Persist `src/engine.rs:8640`, `src/ffi/pyo3.rs:4657` and 1 more; Server main `src/accord_provision.rs:2861`, `src/accord_provision.rs:2862` and 2 more; Server 0.7.10 `src/accord_provision.rs:500`, `src/accord_provision.rs:501` and 2 more |
| stays | `list_communities_for_member` | directory | Server main `src/communities.rs:1659`, `src/communities.rs:1661` and 8 more |
| stays | `list_community_membership_revocations_for` | directory | Server main `src/communities.rs:545`, `src/communities.rs:1618` and 1 more |
| stays | `list_community_membership_widenings_for` | directory | Server main `src/communities.rs:541`, `src/communities.rs:1613` and 3 more |
| stays | `list_composers_referencing_any` | directory | Persist `src/federation/age.rs:435`, `src/federation/cosign.rs:556` and 1 more |
| stays | `list_consent_peers` | directory | Persist `src/ffi/pyo3.rs:5002`, `src/ffi/pyo3.rs:5016`; Server main `harness/mesh-repro/chat_drive.py:83`, `src/federation_peers.rs:1399` and 7 more |
| stays | `list_cosign_aliases` | directory | Persist `src/federation/cosign.rs:544` |
| stays | `list_cosign_signatures` | directory | Server main `src/communities.rs:2662`, `src/communities.rs:2664` and 2 more |
| stays | `list_dial_hints` | directory | Persist `src/engine.rs:6934`, `src/federation/edition2/contact.rs:406` and 1 more; Server 0.7.10 `src/add_device.rs:1516`, `src/add_device.rs:1625` and 15 more |
| stays | `list_disclosure_seals` | directory | Persist `src/ask/content_grants.rs:519`, `src/ask/content_grants.rs:701` |
| stays | `list_families_for_member` | directory | only through `active_family_key_ids_for` |
| stays | `list_hard_case_events` | directory | Server main `src/admin_ops.rs:3324`, `src/admin_ops.rs:3990` and 3 more |
| stays | `list_held_fountain_content` | directory | Persist `src/engine.rs:2059`, `src/engine.rs:2061` and 2 more; Server main `examples/mesh_propagation/main.rs:215`, `src/benchmarks/mesh.rs:173`; Server 0.7.10 `examples/mesh_propagation/main.rs:215` |
| stays | `list_identity_occurrence_revocations_for` | directory | only through `resolve_encryption_keys` |
| stays | `list_identity_occurrences_active` | directory | Persist `src/federation/self_roster.rs:274`; Server main `src/auth/occurrence.rs:612`, `src/auth/occurrence.rs:622` and 18 more; Server 0.7.10 `src/auth/occurrence.rs:258`, `src/auth/occurrence.rs:268` and 12 more |
| stays | `list_identity_occurrences_by_occurrence_key` | directory | Persist `src/federation/edition2/verdict.rs:225`, `src/federation/occurrence_admit.rs:228`; Server main `src/agent_deferral.rs:721`, `tests/split_home_pair_room.rs:302` |
| stays | `list_identity_occurrences_for` | directory | Persist `src/federation/admission.rs:4616`; Server main `src/auth/bootstrap.rs:1751`, `src/auth/occurrence.rs:645` and 16 more; Server 0.7.10 `src/auth/bootstrap.rs:1754`, `src/auth/occurrence.rs:291` and 12 more |
| stays | `list_keys_by_identity_type` | directory | Server main `src/accord.rs:352`, `src/accord.rs:670` and 7 more; Server 0.7.10 `src/compose_policy.rs:311`, `src/federation_peers.rs:453` and 2 more |
| stays | `list_live_consent_grants_by` | directory | Server main `src/federation_delivery.rs:781`, `src/node_key.rs:1367` and 22 more; Server 0.7.10 `src/node_key.rs:1325`, `src/node_key.rs:1350` and 18 more |
| stays | `list_local_tier_attestations` | directory | Server main `tests/safety.rs:1150` |
| stays | `list_open_cosign_receipts` | directory | Server main `src/communities.rs:2562`, `src/communities.rs:2564` |
| stays | `list_open_edition2_roster_proposals` | directory | Persist `src/federation/edition2/occurrence.rs:1060` |
| stays | `list_purge_executions_since` | directory | Persist `src/federation/steward_purge.rs:1676` |
| stays | `list_settled_edition2_roster_proposals` | directory | Persist `src/federation/edition2/occurrence.rs:1067`, `src/federation/edition2/occurrence.rs:1125` |
| stays | `list_signed_community_membership_revocations_since` | directory | Persist `src/federation/roster_head.rs:145` |
| stays | `list_signed_community_membership_widenings_since` | directory | Persist `src/federation/roster_head.rs:136` |
| stays | `list_signed_families_since` | directory | Server main `src/family_api.rs:541`, `tests/family_crud.rs:100` and 3 more; Server 0.7.10 `tests/support/owned_node.rs:386`, `tests/support/owned_node.rs:481` |
| stays | `list_signed_family_membership_revocations_since` | directory | Persist `src/federation/roster_head.rs:119`; Server main `tests/support/owned_node.rs:422`; Server 0.7.10 `tests/support/owned_node.rs:422` |
| stays | `list_signed_family_membership_widenings_since` | directory | Persist `src/federation/roster_head.rs:110`; Server main `tests/support/owned_node.rs:415`; Server 0.7.10 `tests/support/owned_node.rs:415` |
| stays | `list_signed_identity_occurrences_for` | directory | Server main `src/announced_relay.rs:524`, `src/announced_relay.rs:526` and 12 more; Server 0.7.10 `src/claim_remote.rs:242`, `src/self_devices.rs:298` and 5 more |
| stays | `list_signed_location_proofs_since` | directory | Persist `src/ffi/pyo3.rs:5091` |
| stays | `list_signed_transport_destinations_for` | directory | Persist `src/federation/load_bearing.rs:609`; Server main `examples/probe_td_read.rs:28`, `examples/probe_td_read.rs:31` and 5 more; Server 0.7.10 `examples/probe_td_read.rs:28`, `examples/probe_td_read.rs:31` and 2 more |
| stays | `list_targeted_by_dimension_prefix` | directory | Persist `src/federation/cosign.rs:573`; Server main `src/call_routes.rs:478`, `src/call_routes.rs:1172` and 1 more |
| stays | `list_transport_destinations_for` | directory | Persist `src/federation/load_bearing.rs:589`; Server main `src/add_device.rs:1415`, `src/compose.rs:3561` and 4 more |
| stays | `list_widening_candidates` | directory | Server main `src/replication_reconcile.rs:72` |
| stays | `lookup_canonical_withdrawal` | directory | Server main `src/federation_peers.rs:387`; Server 0.7.10 `src/federation_peers.rs:393` |
| stays | `lookup_community` | directory | Persist `src/federation/edition2/fold.rs:1903`, `src/federation/tier_ingest.rs:882` and 1 more; Server main `crates/ciris-lens-core/src/canonical/mod.rs:138`, `src/communities.rs:499` and 28 more |
| stays | `lookup_family` | directory | Persist `src/federation/tier_ingest.rs:867`, `src/ingest.rs:802`; Server main `src/family.rs:69`, `src/family.rs:168` and 9 more; Server 0.7.10 `tests/support/owned_node.rs:391` |
| stays | `lookup_identity_for_occurrence` | directory | Server main `harness/mesh-repro/agent_boot.py:836`, `tests/canonical_relays_announced.rs:226`; Server 0.7.10 `tests/canonical_relays_announced.rs:226` |
| stays | `lookup_public_key` | directory | Persist `src/ask/chunks.rs:881`, `src/ceg/list/agent_identity.rs:46` and 21 more; Server main `crates/ciris-lens-core/python/ciris_lens_core/__init__.py:96`, `harness/mesh-repro/agent_boot.py:639` and 116 more; Server 0.7.10 `src/auth/ownership.rs:2169`, `src/auth/ownership.rs:2175` and 57 more; Agent main `ciris_engine/logic/adapters/api/routes/emergency.py:128`, `tests/fixtures/composite_engine.py:4` and 1 more |
| stays | `lookup_role_withdrawal` | directory | Persist `src/federation/admission.rs:5032` |
| stays | `manifest_blobs_surface` | directory | Persist `src/ask/claim_build.rs:706` |
| stays | `node_key_id` | directory | Persist `src/ask/accord_root.rs:399`, `src/ask/addressed.rs:130` and 44 more; the store's own code `src/store/backend_plan.rs:151`, `src/store/backend_plan.rs:169` and 23 more; Edge main `src/store_port/persist.rs:1822`, `src/store_port/persist.rs:2101`; Edge 47.10.1 `src/store_port/persist.rs:1822`, `src/store_port/persist.rs:2101`; Edge 47.11.0 `src/store_port/persist.rs:1822`, `src/store_port/persist.rs:2101`; Server main `app/fabric-client/src/commonMain/kotlin/ai/ciris/fabric/model/identity/LocalIdentityAggregate.kt:82`, `app/fabric-client/src/commonTest/kotlin/ai/ciris/fabric/IdentitySliceTest.kt:104` and 1214 more; Server 0.7.10 `app/fabric-client/src/commonMain/kotlin/ai/ciris/fabric/model/identity/LocalIdentityAggregate.kt:82`, `app/fabric-client/src/commonTest/kotlin/ai/ciris/fabric/IdentitySliceTest.kt:104` and 651 more; Agent main `ciris_engine/logic/utils/node_ownership.py:109`, `ciris_engine/logic/utils/node_ownership.py:110` and 22 more |
| stays | `note_accord_skip` | directory | Persist `src/federation/edition2/accord_rescan.rs:106` |
| stays | `note_blob_received` | directory | Persist `src/ask/blobs.rs:502`, `src/ask/blobs.rs:2152` and 6 more |
| stays | `note_voice_proofs` | directory | Persist `src/ask/rows.rs:1014` |
| stays | `peer_quota_observation` | directory | Server main `tests/abuse_surface.rs:1110`, `tests/contacts_chat.rs:3519` and 1 more |
| stays | `purge_attestation_projections` | directory | Persist `src/federation/instant_form.rs:121` |
| stays | `purge_delete_tombstoned_trace` | directory | Persist `src/ask/steward.rs:607` |
| stays | `purge_drop_tombstoned_row` | directory | Persist `src/ask/takedown.rs:1342`, `src/ask/takedown.rs:1778` |
| stays | `purge_execution` | directory | Persist `src/ask/admit.rs:508`, `src/ask/own_copy.rs:139` and 11 more |
| stays | `purge_mark_finalized` | directory | Persist `src/ask/steward.rs:533`, `src/ask/steward.rs:611` and 2 more |
| stays | `purge_put_execution` | directory | Persist `src/ask/moderation.rs:2199`, `src/ask/steward.rs:388` and 1 more |
| stays | `purge_row_stub` | directory | Persist `src/ask/takedown.rs:1443`, `src/ask/withdrawals.rs:291` and 1 more |
| stays | `purge_scan_attestations` | directory | Persist `src/federation/steward_purge.rs:884` |
| stays | `purge_tombstone_notices` | directory | Persist `src/ask/takedown.rs:665` |
| stays | `purge_tombstoned` | directory | Persist `src/ask/admit.rs:500`, `src/ask/withdrawals.rs:284`; Edge main `src/mesh/replicate.rs:9140`, `src/store_port.rs:160`; Edge 47.10.1 `src/mesh/replicate.rs:9140`, `src/store_port.rs:160`; Edge 47.11.0 `src/mesh/replicate.rs:9443`, `src/store_port.rs:160`; Server 0.7.10 `src/rooms/opened.rs:176` |
| stays | `purge_tombstones_of` | directory | Persist `src/ask/steward.rs:553`, `src/ask/takedown.rs:671` and 2 more |
| stays | `purge_trace_ids_for_llm_model` | directory | Persist `src/federation/steward_purge.rs:1079` |
| stays | `purge_trace_ids_signed_by` | directory | Persist `src/federation/steward_purge.rs:1067` |
| stays | `put_attestation` | directory | Persist `src/federation/edition2/typed.rs:802`; Server main `benches/chat_throughput.rs:522`, `src/communities.rs:2697` and 30 more; Server 0.7.10 `benches/chat_throughput.rs:522`, `tests/a_second_device_joins.rs:580` and 14 more |
| stays | `put_delivery_receipt_edition2` | directory | Persist `src/federation/edition2/typed.rs:1090` |
| stays | `put_dial_hints` | directory | Persist `src/federation/edition2/contact.rs:383`; Server 0.7.10 `src/contacts_chat.rs:973`, `src/contacts_chat.rs:1438` |
| stays | `put_disclosure_seal` | directory | Persist `src/ask/content_grants.rs:894`, `src/ask/disclosures.rs:367` |
| stays | `put_edition2_genesis` | directory | Persist `src/federation/edition2/genesis.rs:3439` |
| stays | `put_edition2_statement` | directory | Persist `src/ask/admit.rs:906`, `src/engine/agent_doors.rs:480` and 14 more; Edge main `src/store_port/persist/live_blobs.rs:470`, `src/store_port/persist/live_holders.rs:132` and 12 more; Edge 47.10.1 `src/store_port/persist/live_blobs.rs:470`, `src/store_port/persist/live_holders.rs:132` and 12 more; Edge 47.11.0 `src/store_port/persist/live_agent.rs:462`, `src/store_port/persist/live_blobs.rs:484` and 13 more; Server 0.7.10 `src/agent_deferral.rs:181`, `src/attest.rs:537` and 67 more; Agent main `tools/release/strangers_store.rs:75` |
| stays | `put_erasure_execution` | directory | Persist `src/ask/disclosures.rs:1691`, `src/ask/own_copy.rs:160` |
| stays | `put_fold_record` | directory | Persist `src/federation/edition2/fold.rs:1493`, `src/federation/edition2/fold.rs:1717` |
| stays | `put_public_key` | directory | Persist `src/federation/operational.rs:488`, `src/federation/operational.rs:596` and 1 more; Server main `benches/chat_throughput.rs:294`, `benches/chat_throughput.rs:399` and 71 more; Server 0.7.10 `benches/chat_throughput.rs:294`, `benches/chat_throughput.rs:399` and 30 more |
| stays | `put_revocation` | directory | Persist `src/federation/edition2/typed.rs:1029`; Server main `src/admin_ops.rs:2188`, `src/communities.rs:1109` and 6 more |
| stays | `put_signed_transport_destination` | directory | Server main `src/federation_admin.rs:414`; Server 0.7.10 `src/federation_admin.rs:452` |
| stays | `put_transport_destination` | directory | Persist `src/federation/transport_routes.rs:85`; Server main `examples/seed_synthetic_seat.rs:163`, `src/accord.rs:2801` and 4 more; Server 0.7.10 `examples/seed_synthetic_seat.rs:163`, `tests/contact_flow.rs:78` |
| stays | `rebuild_signed_wire_index` | directory | Persist `src/ffi/pyo3.rs:5128` |
| stays | `recheck_attestation` | directory | Persist `src/federation/edition2/fold.rs:2172` |
| stays | `record_announced_peer` | directory | Server main `tests/federation_peers_announced.rs:54`, `tests/federation_peers_announced.rs:62`; Server 0.7.10 `tests/federation_peers_announced.rs:54`, `tests/federation_peers_announced.rs:62` |
| stays | `record_hard_case` | directory | Persist `src/engine.rs:3348`; Server main `src/admin_ops.rs:1248`, `src/equivocation.rs:1009` and 2 more |
| stays | `remove_dial_hints` | directory | Persist `src/engine.rs:6945`, `src/federation/edition2/contact.rs:418` and 1 more; Server 0.7.10 `src/contacts_chat.rs:1949`, `src/rooms.rs:5951` and 1 more |
| stays | `remove_peer_record` | directory | Persist `src/ffi/pyo3.rs:5194`, `src/ffi/pyo3.rs:5205`; Server main `tests/genesis_bundle_validate.rs:304` |
| stays | `resolve_encryption_keys` | directory | Server main `tests/occurrence_kex_e2e.rs:338`, `tests/occurrence_kex_e2e.rs:382` and 1 more; Server 0.7.10 `tests/occurrence_kex_e2e.rs:338`, `tests/occurrence_kex_e2e.rs:382` and 1 more |
| stays | `revocations_for` | directory | Persist `src/ffi/pyo3.rs:5041`, `src/ffi/pyo3.rs:5055`; Server main `src/capacity_read.rs:213`, `src/graph_config.rs:839` and 5 more; Server 0.7.10 `src/graph_config.rs:1079`, `src/key_standing.rs:216` and 3 more |
| stays | `revocations_for_subject` | directory | only through `revocations_for` |
| stays | `rewrap_own_epochs_for_device` | directory | Persist `src/federation/mod.rs:935` |
| stays | `root_edges_carried` | directory | Persist `src/ask/accord_root.rs:240` |
| stays | `set_active_halt` | directory | Persist `src/federation/edition2/halt.rs:1019`, `src/ffi/pyo3.rs:5257`; Server 0.7.10 `tests/accord_halt_status_v62.rs:130` |
| stays | `settle_edition2_roster_proposal` | directory | Persist `src/federation/edition2/occurrence.rs:1085`, `src/federation/self_roster.rs:587` |
| stays | `settle_self_roster_proposal` | directory | Persist `src/federation/self_roster.rs:590` |
| stays | `stream_named_digests` | directory | Persist `src/ask/audience.rs:636` |
| stays | `trace_id_of_blob` | directory | Persist `src/ask/blobs.rs:2397` |
| stays | `upsert_edition2_key_projection` | directory | Persist `src/federation/edition2/projection.rs:344`, `src/federation/edition2/projection.rs:447` |
| stays | `voice_proofs` | directory | Persist `src/ask/rows.rs:1875`; Server 0.7.10 `src/add_device.rs:1331`, `src/add_device.rs:2660` and 2 more |
| stays | `voice_status` | directory | Persist `src/engine.rs:3495`, `src/ffi/pyo3.rs:4828` |
| stays | `widen_audience` | directory | Persist `src/federation/tier_ingest.rs:785`; Server main `benches/chat_throughput.rs:746`, `src/attestation_crossing.rs:144` and 2 more; Server 0.7.10 `benches/chat_throughput.rs:746` |
| stays | `withdraws_delegation_depth` | directory | the store's own code `src/store/postgres.rs:4024`, `src/store/postgres.rs:4773` and 5 more |
