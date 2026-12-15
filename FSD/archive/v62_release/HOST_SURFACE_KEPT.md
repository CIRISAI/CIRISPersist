# v62 host surface: what persist keeps, what the hosts call, and what can go

Tree read: `/home/emoore/CIRISPersist-v62p` at HEAD `d9d58218` (release/v62). Nothing there was edited; no cargo ran; no git state changed (`git show`, `git grep`, `git log` only). The working copy has STAGED changes to `src/ask/produce.rs` and `tests/produce_drafts.rs` and an untracked `src/ask/seats.rs`; I used HEAD for `produce.rs` (its list of producers is the same as the staged copy's) and `/home/emoore/CIRISPersist-d-ask/src/ask/seats.rs` (uncommitted, not at HEAD) for the seat reads, and I say so wherever I cite it.
Host inputs: `/tmp/server-0.6-persist-calls.md` (made against persist `76ec0c57`, which is an ancestor of HEAD, 60 commits back) and `/tmp/v62-edge47-persist-surface.md` (made against `d9d58218`, same as HEAD). I also scanned the Server tree myself in one place (A2, A3), at the commit its file names, `c7ca1de4` of `/home/emoore/CIRISServer-06`, read-only.
Marks: READ = I read the lines; BELIEVED = inferred from names, docs or the script trace.

## E. WHAT I COULD NOT DETERMINE, AND WHAT WOULD SETTLE IT

1. **The Server's directory-trait calls are not in its file.** Its file lists `Engine::federation_directory` in 42 files and one trait method (`list_consent_peers`); everything it does through that handle is invisible. I filled the gap with a name-based `git grep` of the Server tree (A2): it calls 48 trait methods in production (55 in tests), and most are DERIVED-table methods (`lookup_public_key` 16 files, `list_identity_occurrences_for`, `put_family`, `put_attestation`, `put_public_key`, `put_identity_occurrence`, `add_member`, `supersede_family` and so on). Those writes and reads are NOT in the Server's own "droppable" list. Settles it: the Server regenerates its list with trait method names, or confirms mine.
2. **Server items that do not exist at HEAD or at `76ec0c57`** (A1, 'NOT FOUND'): `federation::genesis::{accord_holder_genesis_records, authorization_digest, install_test_ceremony_outputs_json, test_anchor_mldsa_seed, mint_test_*, test_ceremony_*, bundle_delegation_plane_v31_shaped, test_serve_transport_destination}`. Only some are marked PLACEHOLDER by the Server. BELIEVED: they come from the Server's own `src/gone/` shim, not from persist. Also two path rows (`E`, `Eng`) are artifacts of the Server script cutting a path. Settles it: the Server says which names are its stubs.
3. **Agent list is for today's code only** (CIRISAgent v2.24.1-stable, wheel 0.5.254); Agent 3.0 has not started and the list must be re-scanned before it. Its call sites on `receiver.method` were found by the Agent's own AST scan; I did not re-check them. Capsule surfaces (`src/ffi/directory_capsule.rs` etc.) are not in its list.
4. **Reachability (section D) is name-based, not a call graph.** 'NOT REACHED' means no traced root reached it within six name-hops; it does not prove the module is dead (trait-object calls stop at `dyn FederationDirectory`; backend bodies in `src/store/` are reached only through direct names; macros are not expanded; PyO3, capsule and `server` module callers inside persist are not counted). Settles it: a rust-analyzer call hierarchy (the LSP tool) from each kept root, or deleting a module on a scratch branch and compiling (needs cargo; I was told not to).
5. **Bodies I did not read.** The backend implementations (`src/store/sqlite.rs`, `postgres.rs`) of the kept directory methods and of `self_key_id`, `storage_summary_*`, `list_canonical_servers`, `ceg::ReadEngine::list_attestations`, `evict_actor`; `statement_draft`/`second_signer_voice::*`; `acceptance_edge_envelope`; `self_roster::standing` internals; `evict_actor_of`; the boot hooks `settle_instant_forms_at_boot`, `sweep_agent_routes_at_boot`, `checkpoint_halt_latch_at_open`, `descend_withdrawn_content_at_open`; `open_mls_state_with`; `with_own_bytes`. Each is marked BELIEVED in B.
6. **Every replacement named NEW in B is a one-line guess at a spec**, not checked against the Kernel's API. The one place I looked: persist already runs the Kernel's owner rule in `kernel::owner`, but over attestation rows (`admission.rs` `kernel_owner_selves`), so `owner_of`'s INPUT is the derived table, not its rule. Whether the Kernel's `seat::Seats::holders` can be fed straight from held statements through `ask::rows` is for the Kernel or `ask-seats` owner to say.
7. **`ask::seats` is not committed** (read in `/home/emoore/CIRISPersist-d-ask`). Every replacement I name from it (`person_keys`, `person_at`, `occurrence_concluded`, `wrap_set`, `room_member`, `roster_change`) depends on that lane merging.
8. **The Server's "stated need" is thin.** Its file states needs only as the day-one flow lines in its header (matched by name in A1); per-item reasons are not given. Edge's file states a need per row (used verbatim).
9. **Directory-method classes are name-based** (rule in `classify.py`): S is an explicit list of eleven names; U is a name pattern; everything else is called DERIVED without my reading it. I read the doc comments of the ambiguous ones (`admission_unit_rows` is a default composition over `edition2_statements_about`: kept as S; `node_key_id` and `hardware_attestation_policy` are injected config: U).
11. **The tree under me was changing.** `git status` in `/home/emoore/CIRISPersist-v62p` now also shows modified `Cargo.toml`, `Cargo.lock`, `src/ask/accord.rs`, `src/ask/audience.rs`, `src/present/audience.rs` and new files, none of them mine (I wrote nothing there). My filesystem scans (Engine method list, line counts, reach, existence checks) read the WORKING COPY at the time I ran them; the `ask::produce` list is from `git show HEAD:`. Settles it: re-run the scripts against a clean checkout of `d9d58218`.
10. **`Engine::put_edition2_statement` and the old door.** I did not re-read the switch map's claims about what the old door writes (`/tmp/v62-switch-map.md` B1-B17); I cite them as BELIEVED.

## SUMMARY OF FINDINGS

- Production Engine methods the hosts call: 45 (Server 39 in section A, the 2 restored in section B (both also in A), the two constructors it uses, and Edge's four others: `apply_replicated_statement`, `put_genesis_bundle`, `edition2_held_reason`, `open_mls_state`). Server marks 19 of its 39 as droppable. Test-only (host tests only): 20 more. Not named by either host: 235 of the 300 `Engine` methods (C).
- B1 classifies 45 production rows plus `genesis_in_force` (Edge test only, but it is the core of three kept reads). By class, counting methods: RETIRE 12 (all marked droppable by the Server), UNRELATED 12 (incl. the constructors, `signer`, backends, `local_identity_aggregate`), READ-NEEDS-REPLACEMENT 9 (`genesis_in_force`, `canonical_bootstrap_hints`, `genesis_posture`, `is_canonical`, `edition2_held_reason`, `owner_of`, `node_owner_binding`, `nodes_stewarded_by`, `self_roster_standing`), PRODUCER 7 (`register_self_federation_key`, `owner_binding_draft`, `emit_attestation_self`, the three `rekey_*`/`seat_*`, plus `evict_actor` as producer + unrelated), DOOR 4 (`put_edition2_statement`, `apply_replicated_statement`, `put_genesis_bundle`, and `submit_owner_binding` as door + producer), ALREADY-NEW 1 (`federation_directory`, the handle `ask::*` takes).
- The READ-NEEDS-REPLACEMENT group is the real remaining work for the new design, and it collapses to FIVE new reads: (1) the genesis in force (seats, holders, `is_canonical`) from the Kernel's `root::Root::in_force`; (2) `owner_of` and its reverse, fed from held statements; (3) the self roster per device with windows (`self_roster_standing`, `roster_now`, `self_of_at`; partly `ask::seats::person_keys/person_at`); (4) a held row's reason token (`edition2_held_reason`); (5) the caller's rooms / admission scope (`build_caller_admission`). The retraction/precedence and trust-root predicates (`precedence_winner`, `retired_ids`, `trust_root_valid`, `trusted_roots_of`, `has_accord_conferred_role`) also take derived rows as input and need Kernel-fed forms.
- **Key-record, owner-binding and occurrence/route producers have NO `ask::produce` function** (`register_self_federation_key`, `owner_binding_draft`, `key_record_draft`, `publish_bind`). They still put through the old door.
- **`genesis_in_force` reads the fold state** (`held_voices` calls `fold::why_held` to split concluded from short voices), so a bundle admitted by the new door and read by `canonical_bootstrap_hints`, `genesis_posture`, `is_canonical` will read as short.

- **Agent (Python):** 98 production methods; 75 are UNRELATED storage (tasks, thoughts, tickets, correlations, deferrals, graph, telemetry, audit, secrets, wa_cert, token revocation, incidents, maintenance, local signing), confirmed from the backend each body builds. 15 reach derived tables or the old door: READS DERIVED 9 (`lookup_public_key`, `list_attestations`, `list_scores`, `list_consent_peers`, `consent_peers_by_principals`, `resolve_scoped_consent_by_principals`, `community_trust_consent_json`, `describe_crossing`, `list_canonical_servers`), WRITES DERIVED 3 (`attestation_upsert_local`, `attestation_insert_local`, `register_public_key`), WRITES DERIVED + OLD PRODUCER 2 (`enter_mesh`, `widen_audience`), PRODUCER 1 (`register_self_federation_key`), READ-NEEDS-REPLACEMENT 2 (`canonical_bootstrap_hints`, `owner_of_json`). **6 of the 98 do not exist at HEAD** (`local_sign`, `local_pqc_sign`, `local_sign_hybrid`, `verify_hybrid`, `audit_canonicalize_for_signing`, `resolve_scoped_consent`): v62 removed the lone-half signing verbs, so the Agent's signing path (`substrate_signing.py`) needs `sign_composite` and `verify_composite_via_directory`. 512 of 605 pymethods and 14 of 15 pyfunctions are not called by the Agent.

## A1. THE KEPT SET (production): everything Server (sections A and B) or Edge (production) names

Row source: `Server` rows are one per path or Engine method in the Server file (sections A and B); `Edge` rows are one per row of Edge's tables 2 to 4, verbatim. `At v62 HEAD` is a mechanical name search of the tree at HEAD (`found` = a definition with that name exists somewhere; a same-named item elsewhere would also match, so `found` is weak and `NOT FOUND` is strong). `Marked` is from the host's own file only: `DROPPABLE` (Server header list, or Edge section 6), `PLACEHOLDER` (Server marks it already gone from v62).

| Item | Kind | At v62 HEAD | Who | Callers | Host's stated need | Marked |
|---|---|---|---|---|---|---|
| `Engine::canonical_bootstrap_hints` | Engine method | found | Server | 2 file(s): src/canonical_reads.rs, src/compose.rs | `put_genesis_bundle / genesis_in_force (to adopt), canonical_bootstrap_hints` | - |
| `Engine::community_trust_consent_for` | Engine method | found | Server | 3 file(s): src/compose.rs, src/node_key.rs, src/peer.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::composite_signer` | Engine method | found | Server | 1 file(s): src/compose.rs | `put_edition2_statement, self_key_id/set_self_key_id, local_derived_key_id, composite_signer/sign_composite` | - |
| `Engine::consent_peers_by_principals` | Engine method | found | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::delete_traces_for_agent_id_hash` | Engine method | found | Server | 1 file(s): src/federation_admin.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::emit_attestation_self` | Engine method | found | Server | 2 file(s): src/mesh_genesis.rs, src/test_bless.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::evict_actor` | Engine method | found | Server | 1 file(s): src/auth/erasure.rs | `erasure route: evict_actor` | - |
| `Engine::execute_self_roster_due` | Engine method | found | Server | 1 file(s): src/compose.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::federation_directory` | Engine method | found | Server + Edge | 42 file(s): src/accord.rs, src/accord_duty.rs, src/add_device.rs ... | none stated (file gives callers only) | DROPPABLE |
| `Engine::genesis_posture` | Engine method | found | Server | 2 file(s): src/compose.rs, src/trust_root_api.rs | `trust (genesis, root, halt): genesis_posture, is_canonical, (accept_root draft: to adopt from ask::produce),` | - |
| `Engine::is_canonical` | Engine method | found | Server | 4 file(s): src/accord_provision.rs, src/contacts_chat.rs, src/node_key.rs ... | `trust (genesis, root, halt): genesis_posture, is_canonical, (accept_root draft: to adopt from ask::produce),` | - |
| `Engine::list_attestations` | Engine method | found | Server | 1 file(s): src/graph_config.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::list_canonical_servers` | Engine method | found | Server | 1 file(s): src/accord_provision.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::list_canonical_withdrawals` | Engine method | found | Server | 1 file(s): src/accord_provision.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::local_derived_key_id` | Engine method | found | Server | 26 file(s): src/attest.rs, src/auth/bootstrap.rs, src/auth/occurrence.rs ... | `put_edition2_statement, self_key_id/set_self_key_id, local_derived_key_id, composite_signer/sign_composite` | - |
| `Engine::local_identity_aggregate` | Engine method | found | Server | 1 file(s): src/compose.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::node_owner_binding` | Engine method | found | Server | 1 file(s): src/auth/ownership.rs | `own (owner binding): owner_binding_draft, submit_owner_binding, node_owner_binding, check_owner_binding_statement,` | - |
| `Engine::nodes_stewarded_by` | Engine method | found | Server | 2 file(s): src/auth/ownership.rs, src/peer.rs | `nodes_stewarded_by, owner_of` | - |
| `Engine::owner_binding_draft` | Engine method | found | Server | 1 file(s): src/auth/ownership.rs | `own (owner binding): owner_binding_draft, submit_owner_binding, node_owner_binding, check_owner_binding_statement,` | - |
| `Engine::owner_of` | Engine method | found | Server | 1 file(s): src/compose.rs | `nodes_stewarded_by, owner_of` | - |
| `Engine::postgres_backend` | Engine method | found | Server | 3 file(s): src/auth/store.rs, src/backend.rs, src/compose.rs | `storage, status: storage_summary, sqlite_backend/postgres_backend` | - |
| `Engine::put_edition2_statement` | Engine method | found | Server + Edge | 1 file(s): src/auth/ownership.rs | `put_edition2_statement, self_key_id/set_self_key_id, local_derived_key_id, composite_signer/sign_composite` | - |
| `Engine::reachable_under_scope` | Engine method | found | Server | 2 file(s): src/auth/device_grant.rs, src/auth/session.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::register_federation_key` | Engine method | found | Server | 6 file(s): src/attest.rs, src/auth/portable_occurrence.rs, src/claim_remote.rs ... | none stated (file gives callers only) | DROPPABLE |
| `Engine::register_self_federation_key` | Engine method | found | Server | 1 file(s): src/compose.rs | `claim (key record, person roster): register_self_federation_key, key_record_draft (federation::edition2 / ceremony),` | - |
| `Engine::rekey_family_member_add` | Engine method | found | Server | 1 file(s): src/family_api.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::rekey_self_occurrence_add` | Engine method | found | Server | 2 file(s): src/auth/occurrence.rs, src/self_rewrap.rs | `add / evict device: self_roster_standing, rekey_self_occurrence_add (v39: to be REPLACED by ask::produce evict/add)` | DROPPABLE |
| `Engine::seat_community_member` | Engine method | found | Server | 1 file(s): src/room_seat.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::self_at_login` | Engine method | found | Server | 1 file(s): src/auth/self_login.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::self_key_id` | Engine method | found | Server | 1 file(s): src/compose.rs | `put_edition2_statement, self_key_id/set_self_key_id, local_derived_key_id, composite_signer/sign_composite` | - |
| `Engine::self_roster_standing` | Engine method | found | Server | 3 file(s): src/add_device.rs, src/auth/portable_occurrence.rs, src/self_devices.rs | `add / evict device: self_roster_standing, rekey_self_occurrence_add (v39: to be REPLACED by ask::produce evict/add)` | - |
| `Engine::set_self_key_id` | Engine method | found | Server | 1 file(s): src/compose.rs | `put_edition2_statement, self_key_id/set_self_key_id, local_derived_key_id, composite_signer/sign_composite` | - |
| `Engine::sign_composite` | Engine method | found | Server | 1 file(s): src/auth/ownership.rs | `put_edition2_statement, self_key_id/set_self_key_id, local_derived_key_id, composite_signer/sign_composite` | - |
| `Engine::signer` | Engine method | found | Server | 2 file(s): src/federation_peers.rs, src/session_claims.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::sqlite_backend` | Engine method | found | Server | 3 file(s): src/auth/store.rs, src/backend.rs, src/compose.rs | `storage, status: storage_summary, sqlite_backend/postgres_backend` | - |
| `Engine::steward_bindings_of` | Engine method | found | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::storage_summary` | Engine method | found | Server | 1 file(s): src/mesh_status.rs | `storage, status: storage_summary, sqlite_backend/postgres_backend` | - |
| `Engine::submit_owner_binding` | Engine method | found | Server | 1 file(s): src/auth/ownership.rs | `own (owner binding): owner_binding_draft, submit_owner_binding, node_owner_binding, check_owner_binding_statement,` | - |
| `Engine::trust_acceptance_envelope` | Engine method | found | Server | 1 file(s): src/mesh_genesis.rs | none stated (file gives callers only) | DROPPABLE |
| `E` | const | NOT FOUND | Server | 1 file(s): src/attest.rs | none stated (file gives callers only) | - |
| `Eng` | type/variant | NOT FOUND | Server | 1 file(s): src/sign_object.rs | none stated (file gives callers only) | - |
| `Engine` | type/variant | found | Server + Edge | 6 file(s): src/accord_provision.rs, src/attest.rs, src/federation_admin.rs ... | none stated (file gives callers only) | - |
| `Engine::with_signer` | Engine method | found | Server | 1 file(s): src/mls_state.rs | none stated (file gives callers only) | - |
| `ceg` | fn or module | found (module) | Server | 1 file(s): src/backend.rs | none stated (file gives callers only) | - |
| `ceg::AttestationCursor` | type/variant | found | Server | 1 file(s): src/drive.rs | none stated (file gives callers only) | - |
| `ceg::ReadEngine` | type/variant | found | Server | 1 file(s): src/backend.rs | none stated (file gives callers only) | - |
| `ceg::list::federation::AttestationFilter` | type/variant | found | Server | 1 file(s): src/graph_config.rs | none stated (file gives callers only) | - |
| `ceremony::key_record_draft` | fn or module | found | Server | 1 file(s): src/auth/ownership.rs | `claim (key record, person roster): register_self_federation_key, key_record_draft (federation::edition2 / ceremony),` | - |
| `encrypted_kv::XChaChaKvStore::open` | fn or module | found | Server | 1 file(s): src/mls_state.rs | none stated (file gives callers only) | - |
| `encrypted_kv::XChaChaKvStore::open_in_memory` | fn or module | found | Server | 1 file(s): src/contacts_chat.rs | none stated (file gives callers only) | - |
| `engine` | fn or module | found | Server | 1 file(s): src/auth/self_login.rs | none stated (file gives callers only) | - |
| `federation` | fn or module | found | Server | 13 file(s): src/add_device.rs, src/attest.rs, src/attestation_reads.rs ... | `claim (key record, person roster): register_self_federation_key, key_record_draft (federation::edition2 / ceremony),` | - |
| `federation::AttestationOutcome` | type/variant | found | Server | 1 file(s): src/mesh_genesis.rs | none stated (file gives callers only) | - |
| `federation::EmitAttestationInput` | type/variant | found | Server | 3 file(s): src/accord.rs, src/graph_config.rs, src/mesh_genesis.rs | none stated (file gives callers only) | - |
| `federation::EmitAttestationInput::with_envelope` | fn or module | found | Server | 1 file(s): src/test_bless.rs | none stated (file gives callers only) | - |
| `federation::EncryptionPubkeys` | type/variant | found | Server | 3 file(s): src/auth/self_login.rs, src/backend.rs, src/identity.rs | none stated (file gives callers only) | - |
| `federation::Error` | type/variant | found | Server + Edge | 7 file(s): src/accord_provision.rs, src/attest.rs, src/family.rs ... | none stated (file gives callers only) | - |
| `federation::Error::AmbiguousNodeOwner` | type/variant | found (variant/field) | Server | 1 file(s): src/self_devices.rs | none stated (file gives callers only) | - |
| `federation::Error::Conflict` | type/variant | found (variant/field) | Server | 1 file(s): src/federation_peers.rs | none stated (file gives callers only) | - |
| `federation::Error::WithdrawsNotAdmitted` | type/variant | found (variant/field) | Server | 1 file(s): src/drive.rs | none stated (file gives callers only) | - |
| `federation::FederationDirectory` | type/variant | found | Server + Edge | 10 file(s): src/backend.rs, src/communities.rs, src/contacts_chat.rs ... | none stated (file gives callers only) | DROPPABLE |
| `federation::FederationDirectory::list_consent_peers` | fn or module | found | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | - |
| `federation::KeyStatementStanding` | type/variant | found | Server | 2 file(s): src/compose_policy.rs, src/key_standing.rs | none stated (file gives callers only) | - |
| `federation::KeyStatementStanding::Stands` | type/variant | found (variant/field) | Server | 1 file(s): src/key_standing.rs | none stated (file gives callers only) | - |
| `federation::SignedAttestation` | type/variant | found | Server | 2 file(s): src/accord_duty.rs, src/mesh_genesis.rs | none stated (file gives callers only) | - |
| `federation::SignedKeyRecord` | type/variant | found | Server | 10 file(s): src/accord_provision.rs, src/auth/device_grant.rs, src/auth/portable_occurrence.rs ... | none stated (file gives callers only) | DROPPABLE |
| `federation::TransportDestination` | type/variant | found | Server | 3 file(s): src/accord.rs, src/auth/occurrence.rs, src/federation_delivery.rs | none stated (file gives callers only) | - |
| `federation::accord_test_support::Identity` | type/variant | found | Server | 1 file(s): src/final_genesis.rs | none stated (file gives callers only) | - |
| `federation::admission` | fn or module | found | Server | 4 file(s): src/accord_duty.rs, src/communities.rs, src/self_devices.rs ... | none stated (file gives callers only) | - |
| `federation::admission::ANALYZE_CONSENT_SCOPE` | const | found | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | - |
| `federation::admission::DELEGATED_DUTY_SCOPES` | const | found | Server | 1 file(s): src/accord_duty.rs | none stated (file gives callers only) | - |
| `federation::admission::MEMBER_ROLE_FOUNDER` | const | found | Server | 1 file(s): src/contacts_chat.rs | none stated (file gives callers only) | - |
| `federation::admission::SESSION_LEASE_MAX_SECS` | const | found | Server | 1 file(s): src/session_claims.rs | none stated (file gives callers only) | - |
| `federation::admission::bind_subject_into_envelope` | fn or module | found | Server | 1 file(s): src/attest.rs | none stated (file gives callers only) | - |
| `federation::admission::check_session_lease_bound` | fn or module | found | Server | 1 file(s): src/session_claims.rs | none stated (file gives callers only) | - |
| `federation::admission::check_withdraws_admission_as_admitted` | fn or module | found | Server | 1 file(s): src/drive.rs | none stated (file gives callers only) | - |
| `federation::admission::envelope_dimension` | fn or module | found | Server | 2 file(s): src/drive.rs, src/peer.rs | none stated (file gives callers only) | - |
| `federation::admission::has_accord_conferred_role` | fn or module | found | Server | 1 file(s): src/compose_policy.rs | none stated (file gives callers only) | - |
| `federation::admission::is_owner_binding_envelope` | fn or module | found | Server | 1 file(s): src/auth/ownership.rs | none stated (file gives callers only) | - |
| `federation::admission::nodes_owned_by` | fn or module | found | Server | 3 file(s): src/auth/ownership.rs, src/file_custody.rs, src/self_rewrap.rs | none stated (file gives callers only) | - |
| `federation::admission::owner_of` | fn or module | found | Server | 12 file(s): src/auth/occurrence.rs, src/auth/ownership.rs, src/auth/session.rs ... | `nodes_stewarded_by, owner_of` | - |
| `federation::admission::scopes_are_infra_only` | fn or module | found | Server | 1 file(s): src/auth/ownership.rs | none stated (file gives callers only) | - |
| `federation::admission::truncate_to_substrate_resolution` | fn or module | found | Server | 1 file(s): src/family_api.rs | none stated (file gives callers only) | - |
| `federation::attestation_query` | fn or module | found (module) | Server | 2 file(s): src/attestation_reads.rs, src/contacts_chat.rs | none stated (file gives callers only) | - |
| `federation::attestation_query::AttestationQuery` | type/variant | found | Server | 2 file(s): src/attestation_reads.rs, src/contacts_chat.rs | none stated (file gives callers only) | - |
| `federation::attestation_query::FOLD_PAGE` | const | found | Server | 1 file(s): src/attestation_reads.rs | none stated (file gives callers only) | - |
| `federation::blob_custody::BlobCustody` | type/variant | found | Server | 1 file(s): src/file_custody.rs | none stated (file gives callers only) | - |
| `federation::blobs::BlobStorage` | type/variant | found | Server | 1 file(s): src/backend.rs | none stated (file gives callers only) | - |
| `federation::chunk_dag_cascade::DAG_WHOLE_READ_CAP_BYTES` | const | found | Server | 1 file(s): src/drive.rs | none stated (file gives callers only) | - |
| `federation::cohort` | fn or module | found | Server | 2 file(s): src/family.rs, src/family_api.rs | none stated (file gives callers only) | - |
| `federation::cohort::Cohort` | type/variant | found | Server | 3 file(s): src/accord.rs, src/accord_reactivate.rs, src/communities.rs | none stated (file gives callers only) | - |
| `federation::community_trust_consent::COMMUNITY_TRUST_DIMENSION` | const | found | Server | 2 file(s): src/federation_delivery.rs, src/owner_requests.rs | none stated (file gives callers only) | - |
| `federation::community_trust_consent::community_trust_consent_for` | fn or module | found | Server | 3 file(s): src/auth/bootstrap.rs, src/federation_delivery.rs, src/owner_requests.rs | none stated (file gives callers only) | DROPPABLE |
| `federation::consent::consent_dimension` | fn or module | found (module) | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | - |
| `federation::consent_by_humans::for_key_id_of` | fn or module | found | Server | 2 file(s): src/node_key.rs, src/peer.rs | none stated (file gives callers only) | - |
| `federation::consent_grammar::CONSENT_GRAMMAR_HASH` | const | found | Server | 1 file(s): src/conformance.rs | none stated (file gives callers only) | - |
| `federation::consent_grammar::ConsentTransferPolicy` | type/variant | found | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | - |
| `federation::consent_grammar::RestrictionOp` | type/variant | found | Server | 2 file(s): src/federation_admin.rs, src/peer.rs | none stated (file gives callers only) | - |
| `federation::consent_grammar::consent_grammar_sha256` | fn or module | found | Server | 1 file(s): src/conformance.rs | none stated (file gives callers only) | - |
| `federation::consent_grammar::covers` | fn or module | found | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | - |
| `federation::consent_grammar::parse_grant_payload` | fn or module | found | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | - |
| `federation::delegates_to_envelope` | fn or module | found | Server | 2 file(s): src/auth/device_grant.rs, src/test_bless.rs | none stated (file gives callers only) | - |
| `federation::edition2::produce::composite_public_key` | fn or module | found | Server | 1 file(s): src/auth/ownership.rs | none stated (file gives callers only) | - |
| `federation::edition2::second_signer_voice::VoiceOutcome` | type/variant | found | Server | 1 file(s): src/graph_config.rs | none stated (file gives callers only) | - |
| `federation::effective_roster` | fn or module | found | Server | 1 file(s): src/contacts_chat.rs | none stated (file gives callers only) | - |
| `federation::envelope::ENVELOPE_VOCABULARY_SHA256` | const | found | Server | 1 file(s): src/conformance.rs | none stated (file gives callers only) | - |
| `federation::envelope::EnvelopeCore` | type/variant | found | Server | 1 file(s): src/attest.rs | none stated (file gives callers only) | - |
| `federation::envelope::EnvelopeCore::from_value` | fn or module | found | Server | 1 file(s): src/auth/attestation.rs | none stated (file gives callers only) | - |
| `federation::envelope::RowMirror` | type/variant | found | Server | 1 file(s): src/attest.rs | none stated (file gives callers only) | - |
| `federation::envelope::envelope_vocabulary_sha256` | fn or module | found | Server | 1 file(s): src/conformance.rs | none stated (file gives callers only) | - |
| `federation::envelope::paths` | fn or module | found (module) | Server | 10 file(s): src/accord_duty.rs, src/auth/consent.rs, src/auth/ownership.rs ... | none stated (file gives callers only) | - |
| `federation::envelope::paths::ASSERTED_AT` | const | found | Server | 1 file(s): src/attest.rs | none stated (file gives callers only) | - |
| `federation::envelope::paths::DIFFERS_IN` | const | found | Server | 1 file(s): src/attest.rs | none stated (file gives callers only) | - |
| `federation::envelope::paths::DIMENSION` | const | found | Server | 7 file(s): src/attest.rs, src/contacts_chat.rs, src/drive.rs ... | none stated (file gives callers only) | - |
| `federation::envelope::paths::EXPIRES_AT` | const | found | Server | 1 file(s): src/attest.rs | none stated (file gives callers only) | - |
| `federation::envelope::paths::REFERENCES_ATTESTATION_ID` | const | found | Server | 2 file(s): src/attest.rs, src/contacts_chat.rs | none stated (file gives callers only) | - |
| `federation::envelope::paths::ROW` | const | found | Server | 1 file(s): src/attest.rs | none stated (file gives callers only) | - |
| `federation::envelope::paths::SCOPE` | const | found | Server | 1 file(s): src/test_bless.rs | none stated (file gives callers only) | - |
| `federation::envelope::paths::WIDENED_AT` | const | found | Server | 1 file(s): src/attest.rs | none stated (file gives callers only) | - |
| `federation::genesis` | fn or module | found (module) | Server | 1 file(s): src/mesh_genesis.rs | `trust (genesis, root, halt): genesis_posture, is_canonical, (accept_root draft: to adopt from ask::produce),` | - |
| `federation::genesis::GenesisAuthorization` | type/variant | NOT FOUND | Server | 1 file(s): src/final_genesis.rs | none stated (file gives callers only) | PLACEHOLDER |
| `federation::genesis::accord_holder_genesis_records` | fn or module | NOT FOUND | Server | 1 file(s): src/accord_release.rs | none stated (file gives callers only) | - |
| `federation::genesis::amend::AmendRefused` | type/variant | NOT FOUND | Server | 1 file(s): src/final_genesis.rs | none stated (file gives callers only) | PLACEHOLDER |
| `federation::genesis::amend::AmendState` | type/variant | NOT FOUND | Server | 1 file(s): src/final_genesis.rs | none stated (file gives callers only) | PLACEHOLDER |
| `federation::genesis::bundle::authorization_digest` | fn or module | NOT FOUND | Server | 1 file(s): src/mesh_genesis.rs | none stated (file gives callers only) | - |
| `federation::genesis::canonical_genesis_bundle` | fn or module | NOT FOUND | Server | 1 file(s): src/mesh_genesis.rs | none stated (file gives callers only) | PLACEHOLDER |
| `federation::genesis::ceremony` | fn or module | found (module) | Server | 1 file(s): src/final_genesis.rs | `claim (key record, person roster): register_self_federation_key, key_record_draft (federation::edition2 / ceremony),` | - |
| `federation::genesis::ceremony::Partial` | type/variant | found (variant/field) | Server | 1 file(s): src/final_genesis.rs | none stated (file gives callers only) | PLACEHOLDER |
| `federation::genesis::effective_accord_holder_records` | fn or module | NOT FOUND | Server | 1 file(s): src/mesh_genesis.rs | none stated (file gives callers only) | PLACEHOLDER |
| `federation::genesis::install_test_ceremony_outputs_json` | fn or module | NOT FOUND | Server | 1 file(s): src/compose.rs | none stated (file gives callers only) | - |
| `federation::genesis::test_anchor_mldsa_seed` | fn or module | NOT FOUND | Server | 2 file(s): src/accord.rs, src/final_genesis.rs | none stated (file gives callers only) | - |
| `federation::group_plane::GroupSigned` | type/variant | found | Server | 1 file(s): src/communities.rs | none stated (file gives callers only) | - |
| `federation::hard_case::admin_op` | fn or module | found (module) | Server | 1 file(s): src/operations_catalogue.rs | none stated (file gives callers only) | - |
| `federation::hardware_attestation` | fn or module | found (module) | Server | 1 file(s): src/hardware_attestation.rs | none stated (file gives callers only) | - |
| `federation::hardware_attestation::HardwareAttestationPolicy::check` | fn or module | found | Server | 1 file(s): src/hardware_attestation.rs | none stated (file gives callers only) | - |
| `federation::key_plane::occurrence_row` | fn or module | found | Server | 1 file(s): src/self_devices.rs | none stated (file gives callers only) | - |
| `federation::location::MAX_LOCATION_PROOF_RESOLUTION` | const | found | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | - |
| `federation::namespace::Projection` | type/variant | found | Server | 1 file(s): src/federation_delivery.rs | none stated (file gives callers only) | - |
| `federation::operational::test_support::Identity` | type/variant | found | Server | 1 file(s): src/accord_duty.rs | none stated (file gives callers only) | - |
| `federation::precedence` | fn or module | found (module) | Server | 1 file(s): src/contacts_chat.rs | none stated (file gives callers only) | - |
| `federation::precedence::precedence_winner` | fn or module | found | Server | 1 file(s): src/compose_policy.rs | none stated (file gives callers only) | - |
| `federation::precedence::retired_ids` | fn or module | found | Server | 1 file(s): src/mesh_genesis.rs | none stated (file gives callers only) | - |
| `federation::register::fold_key_statement_standing` | fn or module | found | Server | 1 file(s): src/key_standing.rs | none stated (file gives callers only) | - |
| `federation::replication_policy::REPLICATION_POLICY_HASH` | const | found | Server | 1 file(s): src/conformance.rs | none stated (file gives callers only) | - |
| `federation::reverse_quorum` | fn or module | found (module) | Server | 1 file(s): src/lib.rs | none stated (file gives callers only) | - |
| `federation::self_at_login::BindingProvenance::Rooted` | type/variant | found (variant/field) | Server | 4 file(s): src/accord.rs, src/auth/occurrence.rs, src/compose.rs ... | none stated (file gives callers only) | - |
| `federation::self_at_login::DIMENSION_DELEGATES_TO` | const | found | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | - |
| `federation::self_at_login::SignedTransportDestination` | type/variant | found | Server | 2 file(s): src/federation_admin.rs, src/final_genesis.rs | none stated (file gives callers only) | - |
| `federation::self_at_login::check_owner_binding_statement` | fn or module | found | Server | 1 file(s): src/auth/ownership.rs | `own (owner binding): owner_binding_draft, submit_owner_binding, node_owner_binding, check_owner_binding_statement,` | - |
| `federation::self_roster` | fn or module | found | Server | 1 file(s): src/self_devices.rs | none stated (file gives callers only) | - |
| `federation::self_roster::Standing` | type/variant | found | Server | 1 file(s): src/self_devices.rs | none stated (file gives callers only) | - |
| `federation::self_roster::W_SELF_SECS` | const | found | Server | 2 file(s): src/add_device.rs, src/self_devices.rs | none stated (file gives callers only) | - |
| `federation::self_roster::roster_now` | fn or module | found | Server | 2 file(s): src/add_device.rs, src/self_devices.rs | none stated (file gives callers only) | - |
| `federation::self_roster::self_of_at` | fn or module | found | Server | 4 file(s): src/auth/verify.rs, src/claim_remote.rs, src/device_release.rs ... | none stated (file gives callers only) | - |
| `federation::session_claim` | fn or module | found (module) | Server | 1 file(s): src/session_claims.rs | none stated (file gives callers only) | - |
| `federation::takedown_tombstone::NOTICE_DIMENSION_PREFIX` | const | found | Server | 1 file(s): src/peer.rs | none stated (file gives callers only) | - |
| `federation::transform::TRANSFORM_ALGEBRA_HASH` | const | found | Server | 1 file(s): src/conformance.rs | none stated (file gives callers only) | - |
| `federation::transform::transform_algebra_sha256` | fn or module | found | Server | 1 file(s): src/conformance.rs | none stated (file gives callers only) | - |
| `federation::trust_root` | fn or module | found | Server | 2 file(s): src/mesh_genesis.rs, src/test_bless.rs | none stated (file gives callers only) | - |
| `federation::trust_root::ACCORD_HEARTBEAT_DIMENSION` | const | found | Server | 1 file(s): src/test_bless.rs | none stated (file gives callers only) | - |
| `federation::trust_root::CommittedKey` | type/variant | found | Server | 3 file(s): src/final_genesis.rs, src/mesh_genesis.rs, src/test_bless.rs | none stated (file gives callers only) | - |
| `federation::trust_root::INFRA_SERVE_SCOPE` | const | found | Server | 1 file(s): src/test_bless.rs | none stated (file gives callers only) | - |
| `federation::trust_root::TRUST_ACCEPTS_DIMENSION` | const | found | Server | 2 file(s): src/mesh_genesis.rs, src/owner_requests.rs | none stated (file gives callers only) | - |
| `federation::trust_root::TRUST_CHARTER_DIMENSION` | const | found | Server | 2 file(s): src/mesh_genesis.rs, src/test_bless.rs | none stated (file gives callers only) | - |
| `federation::trust_root::TRUST_CONFERS_DIMENSION` | const | found | Server | 3 file(s): src/accord_duty.rs, src/mesh_genesis.rs, src/test_bless.rs | none stated (file gives callers only) | - |
| `federation::trust_root::trust_root_valid` | fn or module | found | Server | 1 file(s): src/test_bless.rs | none stated (file gives callers only) | - |
| `federation::trust_root::trusted_roots_of` | fn or module | found | Server | 2 file(s): src/mesh_genesis.rs, src/owner_requests.rs | none stated (file gives callers only) | - |
| `federation::types` | fn or module | found | Server | 23 file(s): src/accord.rs, src/accord_duty.rs, src/attest.rs ... | none stated (file gives callers only) | - |
| `federation::types::Attestation` | type/variant | found | Server | 8 file(s): src/attest.rs, src/contacts_chat.rs, src/device_release.rs ... | none stated (file gives callers only) | - |
| `federation::types::Community` | type/variant | found | Server | 1 file(s): src/contacts_chat.rs | none stated (file gives callers only) | - |
| `federation::types::CommunityMember` | type/variant | found | Server | 1 file(s): src/contacts_chat.rs | none stated (file gives callers only) | - |
| `federation::types::Family` | type/variant | found | Server | 1 file(s): src/family.rs | none stated (file gives callers only) | - |
| `federation::types::FamilyMembershipWidening` | type/variant | found | Server | 1 file(s): src/family_api.rs | none stated (file gives callers only) | - |
| `federation::types::IdentityOccurrence` | type/variant | found | Server | 1 file(s): src/auth/occurrence.rs | none stated (file gives callers only) | - |
| `federation::types::KeyRecord` | type/variant | found | Server | 1 file(s): src/federation_peers.rs | none stated (file gives callers only) | - |
| `federation::types::LocalAttestationInput` | type/variant | found | Server | 1 file(s): src/contacts_chat.rs | none stated (file gives callers only) | - |
| `federation::types::RosterCosignature` | type/variant | found | Server | 3 file(s): src/communities.rs, src/family_api.rs, src/roster_rows.rs | none stated (file gives callers only) | - |
| `federation::types::SignedAttestation` | type/variant | found | Server | 1 file(s): src/federation_peers.rs | none stated (file gives callers only) | - |
| `federation::types::SignedIdentityOccurrence` | type/variant | found | Server | 1 file(s): src/claim_remote.rs | none stated (file gives callers only) | - |
| `federation::types::SignedKeyRecord` | type/variant | found | Server | 5 file(s): src/auth/bootstrap.rs, src/claim_remote.rs, src/compose.rs ... | none stated (file gives callers only) | DROPPABLE |
| `federation::types::TransportHint` | type/variant | found | Server | 2 file(s): src/compose.rs, src/federation_delivery.rs | none stated (file gives callers only) | - |
| `federation::types::attestation_tier` | fn or module | found (module) | Server | 1 file(s): src/mesh_genesis.rs | none stated (file gives callers only) | - |
| `federation::types::attestation_type` | fn or module | found (module) | Server | 6 file(s): src/auth/device_grant.rs, src/auth/ownership.rs, src/drive.rs ... | none stated (file gives callers only) | - |
| `federation::types::attestation_type::DELEGATES_TO` | const | found | Server | 2 file(s): src/device_release.rs, src/mesh_genesis.rs | none stated (file gives callers only) | - |
| `federation::types::attestation_type::RECANTS` | const | found | Server | 1 file(s): src/attest.rs | none stated (file gives callers only) | - |
| `federation::types::attestation_type::SCORES` | const | found | Server | 1 file(s): src/auth/consent.rs | none stated (file gives callers only) | - |
| `federation::types::attestation_type::WITHDRAWS` | const | found | Server | 3 file(s): src/attest.rs, src/contacts_chat.rs, src/drive.rs | none stated (file gives callers only) | - |
| `federation::types::cohort_scope` | fn or module | found | Server | 4 file(s): src/claim_remote.rs, src/federation_admin.rs, src/mesh_genesis.rs ... | none stated (file gives callers only) | - |
| `federation::types::cohort_scope::ALL` | const | found | Server | 1 file(s): src/claim_remote.rs | none stated (file gives callers only) | - |
| `federation::types::cohort_scope::FAMILY` | const | found | Server | 1 file(s): src/family_api.rs | none stated (file gives callers only) | - |
| `federation::types::cohort_scope::FEDERATION` | const | found | Server | 3 file(s): src/claim_remote.rs, src/federation_admin.rs, src/federation_peers.rs | none stated (file gives callers only) | - |
| `federation::types::cohort_scope::SELF` | const | found | Server | 1 file(s): src/claim_remote.rs | none stated (file gives callers only) | - |
| `federation::types::cohort_scope::is_valid` | fn or module | found | Server | 1 file(s): src/federation_admin.rs | none stated (file gives callers only) | - |
| `federation::types::delegation_scope` | fn or module | found (module) | Server | 1 file(s): src/operations_catalogue.rs | none stated (file gives callers only) | - |
| `federation::types::delegation_scope::AGENCY_PREFIX` | const | found | Server | 1 file(s): src/auth/ownership.rs | none stated (file gives callers only) | - |
| `federation::types::delegation_scope::INFRA_ATTEST` | const | found | Server | 1 file(s): src/accord_provision.rs | none stated (file gives callers only) | - |
| `federation::types::delegation_scope::INFRA_HOLD_COMMUNITY_MEMBERSHIP` | const | found | Server | 1 file(s): src/auth/ownership.rs | none stated (file gives callers only) | - |
| `federation::types::delegation_scope::INFRA_HOLD_FAMILY_MEMBERSHIP` | const | found | Server | 1 file(s): src/auth/ownership.rs | none stated (file gives callers only) | - |
| `federation::types::delegation_scope::INFRA_NETWORK_PRESENCE` | const | found | Server | 1 file(s): src/auth/ownership.rs | none stated (file gives callers only) | - |
| `federation::types::delegation_scope::INFRA_SERVE` | const | found | Server | 2 file(s): src/auth/ownership.rs, src/mesh_genesis.rs | none stated (file gives callers only) | - |
| `federation::types::delegation_scope::INFRA_STORE` | const | found | Server | 1 file(s): src/mesh_genesis.rs | none stated (file gives callers only) | - |
| `federation::types::delegation_scope::INFRA_TRANSPORT` | const | found | Server | 1 file(s): src/mesh_genesis.rs | none stated (file gives callers only) | - |
| `federation::types::device_class` | fn or module | found (module) | Server | 2 file(s): src/backend.rs, src/drive.rs | none stated (file gives callers only) | - |
| `federation::types::device_class::SERVER` | const | found | Server | 1 file(s): src/local_shutdown.rs | none stated (file gives callers only) | - |
| `federation::types::identity_type` | fn or module | found (module) | Server | 8 file(s): src/accord_provision.rs, src/auth/device_grant.rs, src/claim_remote.rs ... | none stated (file gives callers only) | - |
| `federation::types::identity_type::NODE` | const | found | Server | 2 file(s): src/accord_provision.rs, src/peer.rs | none stated (file gives callers only) | - |
| `federation::types::identity_type::USER` | const | found | Server | 4 file(s): src/auth/portable_occurrence.rs, src/claim_remote.rs, src/identity.rs ... | none stated (file gives callers only) | - |
| `federation::types::identity_type::parse_set` | fn or module | found | Server | 2 file(s): src/peer.rs, src/self_devices.rs | none stated (file gives callers only) | - |
| `federation::types::identity_type::set_contains` | fn or module | found | Server | 1 file(s): src/auth/ownership.rs | none stated (file gives callers only) | - |
| `federation::types::owner_binding::DIMENSION` | const | found | Server | 2 file(s): src/auth/ownership.rs, src/peer.rs | none stated (file gives callers only) | - |
| `federation::types::owner_binding::PURPOSE` | const | found | Server | 1 file(s): src/auth/ownership.rs | none stated (file gives callers only) | - |
| `federation::withdraws_attestation_envelope` | fn or module | found | Server | 4 file(s): src/auth/device_grant.rs, src/contacts_chat.rs, src/mesh_genesis.rs ... | none stated (file gives callers only) | - |
| `observe` | fn or module | found | Server | 1 file(s): src/workload.rs | none stated (file gives callers only) | - |
| `observe::TelemetrySnapshot` | type/variant | found | Server | 1 file(s): src/diag.rs | none stated (file gives callers only) | - |
| `observe::caller_scope` | fn or module | found | Server | 1 file(s): src/workload.rs | none stated (file gives callers only) | - |
| `observe::snapshot` | fn or module | found | Server | 1 file(s): src/diag.rs | none stated (file gives callers only) | - |
| `observe::validate_caller_label` | fn or module | found | Server | 1 file(s): src/workload.rs | none stated (file gives callers only) | - |
| `pipeline::scrub` | fn or module | found (module) | Server | 1 file(s): src/scrub.rs | none stated (file gives callers only) | - |
| `pipeline::scrub::scrub_trace` | fn or module | found | Server | 1 file(s): src/scrub.rs | none stated (file gives callers only) | - |
| `prelude` | fn or module | found (module) | Server | 17 file(s): src/add_device.rs, src/attest.rs, src/auth/attestation.rs ... | none stated (file gives callers only) | - |
| `prelude::Engine` | type/variant | found | Server + Edge | 54 file(s): src/accord.rs, src/accord_duty.rs, src/accord_provision.rs ... | none stated (file gives callers only) | - |
| `prelude::Engine::register_federation_key` | Engine method | found | Server | 1 file(s): src/claim_remote.rs | none stated (file gives callers only) | DROPPABLE |
| `prelude::Engine::with_signer` | Engine method | found | Server | 1 file(s): src/attestation_reads.rs | none stated (file gives callers only) | - |
| `prelude::Engine::with_signer_pre_genesis` | Engine method | found | Server | 1 file(s): src/main.rs | none stated (file gives callers only) | - |
| `prelude::HybridPolicy::default` | fn or module | found | Server | 1 file(s): src/compose.rs | none stated (file gives callers only) | - |
| `prelude::LocalSigner` | type/variant | found | Server | 11 file(s): src/accord_provision.rs, src/auth/device_grant.rs, src/auth/portable_occurrence.rs ... | none stated (file gives callers only) | - |
| `prelude::LocalSigner::from_hardware_parts` | fn or module | found | Server | 3 file(s): src/compose.rs, src/identity.rs, src/node_key.rs | none stated (file gives callers only) | - |
| `prelude::LocalSigner::from_parts` | fn or module | found | Server | 3 file(s): src/attestation_reads.rs, src/auth/portable_occurrence.rs, src/mls_state.rs | none stated (file gives callers only) | - |
| `prelude::ReadEngine` | type/variant | found | Server | 1 file(s): src/backend.rs | none stated (file gives callers only) | - |
| `prelude::TraceSummary` | type/variant | found | Server | 1 file(s): src/backend.rs | none stated (file gives callers only) | - |
| `schema` | fn or module | found | Server | 1 file(s): src/scrub.rs | none stated (file gives callers only) | - |
| `scope::build_caller_admission` | fn or module | found | Server | 2 file(s): src/contacts_chat.rs, src/graph_config.rs | none stated (file gives callers only) | - |
| `scrub` | fn or module | found (module) | Server | 1 file(s): src/scrub.rs | none stated (file gives callers only) | - |
| `scrub::NullScrubber` | type/variant | found | Server | 1 file(s): src/scrub.rs | none stated (file gives callers only) | - |
| `service_token_revocation` | fn or module | found (module) | Server | 1 file(s): src/auth/api_keys.rs | none stated (file gives callers only) | - |
| `service_token_revocation::Error` | type/variant | found | Server + Edge | 1 file(s): src/auth/store.rs | none stated (file gives callers only) | - |
| `service_token_revocation::RevokedServiceToken` | type/variant | found | Server | 1 file(s): src/auth/store.rs | none stated (file gives callers only) | - |
| `service_token_revocation::ServiceTokenRevocationService` | type/variant | found | Server | 1 file(s): src/auth/store.rs | none stated (file gives callers only) | - |
| `service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend` | type/variant | found | Server | 1 file(s): src/auth/store.rs | none stated (file gives callers only) | - |
| `store::PostgresBackend` | type/variant | found | Server | 1 file(s): src/auth/store.rs | none stated (file gives callers only) | - |
| `store::SqliteBackend` | type/variant | found | Server | 1 file(s): src/final_genesis.rs | none stated (file gives callers only) | - |
| `store::SqliteBackend::open_in_memory` | fn or module | found | Server | 1 file(s): src/final_genesis.rs | none stated (file gives callers only) | - |
| `trace_summary_contract::TRACE_SUMMARY_EXTRACTION_SHA256` | const | found | Server | 1 file(s): src/conformance.rs | none stated (file gives callers only) | - |
| `trace_summary_contract::extraction_manifest_sha256` | fn or module | found | Server | 1 file(s): src/conformance.rs | none stated (file gives callers only) | - |
| `verify::canonical::ceg_produce_canonicalize` | fn or module | found | Server | 6 file(s): src/accord_duty.rs, src/add_device.rs, src/attest.rs ... | none stated (file gives callers only) | - |
| `wa_cert` | fn or module | found (module) | Server | 4 file(s): src/auth/api_keys.rs, src/auth/bootstrap.rs, src/auth/oauth.rs ... | none stated (file gives callers only) | - |
| `wa_cert::Error` | type/variant | found | Server + Edge | 1 file(s): src/auth/store.rs | none stated (file gives callers only) | - |
| `wa_cert::WaCert` | type/variant | found | Server | 1 file(s): src/auth/bootstrap.rs | none stated (file gives callers only) | - |
| `wa_cert::WaRole` | type/variant | found | Server | 2 file(s): src/auth/roles.rs, src/auth/session.rs | none stated (file gives callers only) | - |
| `wa_cert::WaRole::Root` | type/variant | found (variant/field) | Server | 1 file(s): src/auth/oauth_link.rs | none stated (file gives callers only) | - |
| `wa_cert::sqlite::SqliteWaCertBackend` | type/variant | found | Server | 1 file(s): src/auth/store.rs | none stated (file gives callers only) | - |
| `Engine::federation_directory` | Engine method | found | Server + Edge (restored call, section B) | 1 file(s): main:src/call_routes.rs | none stated (file gives callers only) | DROPPABLE |
| `Engine::is_canonical` | Engine method | found | Server (restored call, section B) | 1 file(s): main:src/call_routes.rs | `trust (genesis, root, halt): genesis_posture, is_canonical, (accept_root draft: to adopt from ask::produce),` | - |
| `federation::Attestation` | type/variant | found | Server (restored call, section B) | 1 file(s): main:src/call_routes.rs | none stated (file gives callers only) | - |
| `federation::admission::owner_of` | fn or module | found | Server (restored call, section B) | 1 file(s): main:src/call_routes.rs | `nodes_stewarded_by, owner_of` | - |
| `federation::types::cohort_scope::COMMUNITY` | const | found | Server (restored call, section B) | 1 file(s): main:src/call_routes.rs | none stated (file gives callers only) | - |
| `prelude::Engine` | type/variant | found | Server + Edge (restored call, section B) | 2 file(s): main:src/call_ring.rs, main:src/call_routes.rs | none stated (file gives callers only) | - |

Edge rows (production). Items that also appear above are marked `+ Server` by key match on the backticked name.

| Edge item (verbatim) | Who | Host's stated need | Marked |
|---|---|---|---|
| `ciris_persist::engine::Engine` (type, held in an `Arc`) | Edge + Server | the handle the host gives Edge | - |
| `Engine::federation_directory()` | Edge + Server | the directory handle passed to every `ask::*` read | - |
| `Engine::put_edition2_statement(..)` | Edge + Server | admit a statement this node's host offers (`StorePort::put`) | DROPPABLE (Edge section 6) |
| `Engine::apply_replicated_statement(..)` | Edge | admit a statement a peer sent (`StorePort::apply`) | DROPPABLE (Edge section 6) |
| `Engine::put_genesis_bundle(statements, anchor)` | Edge | admit a bundle whole (`StorePort::apply_object`) | DROPPABLE (Edge section 6) |
| `Engine::edition2_held_reason(..)` | Edge | why a held row waits (`StorePort::held_reason`) | DROPPABLE (Edge section 6) |
| `Engine::open_mls_state(..)` | Edge | open the sealed key-value store for room keys | DROPPABLE (Edge section 6) |
| `FederationDirectory` (trait, as `dyn`) | Edge + Server | type of the directory handle | DROPPABLE (Edge section 6) |
| `FederationDirectory::edition2_statement(id)` | Edge | bytes of one statement by id (`get`, `has`, `id_of` checks) | DROPPABLE (Edge section 6) |
| `FederationDirectory::edition2_voices(row)` | Edge | every statement of a row (`statements_of`) | - |
| `FederationDirectory::edition2_statements_since(cursor, limit)` | Edge | the single feed (`since`) | - |
| `FederationDirectory::node_key_id()` | Edge | is this route the node's own (own hello set) | DROPPABLE (Edge section 6) |
| `ask::route_read::route_of_node(dir, node_key, at_ms, reader)` | Edge | a node's route in force | - |
| `ask::route_read::nodes_at(dir, destination, at_ms, reader)` | Edge | nodes at a destination | - |
| `ask::route_read::RouteReadError` `{Read, Undecided, Waiting}` | Edge | waits carried as waits | - |
| `ask::reads::RouteAnswer` `{None, InForce, Pinned, Contested, Undecided}` | Edge | route answer mapping | - |
| `ask::reads::NodesAt`, `ask::reads::NodeAtHit` (unit test) | Edge | `nodes_at` answer | - |
| `ask::reads::node_routes_changed_since(dir, cursor, limit)` | Edge | route change feed | - |
| `ask::reads::feed_item(bytes)` | Edge | statement id, row id, class of a served statement | - |
| `ask::reads::ReadError` `{Directory, NotARowStatement}` | Edge | error mapping | - |
| `ask::route::NodeRoute` (fields `node_key`, `row_id`, `statements`, `destination_hash`, `reticulum_ed25519_pubkey`, `reticulum_x25519_pubkey`, `transit_xwing_pubkey`, `app_name`, `aspects`) | Edge | the route Edge dials and seals to | - |
| `ask::route::RouteChange` `{Published, Superseded, Withdrawn}` | Edge | route change feed items | - |
| `ask::hello::route_admission_set(dir, node_key, at_ms, reader, assume_held)` | Edge | the hello's ordered set | - |
| `ask::hello::AdmissionSet` (fields `statements`, `lacks`, `route`, `objects_named`), `AdmissionItem` | Edge | same | - |
| `ask::hello::HelloError` `{NoRoute, Contested, Undecided, TooLarge, Route, Directory}` | Edge | start errors | - |
| `ask::accord::accord_set(dir, max_statements, max_bytes)` | Edge | the stranger's set | - |
| `ask::accord::AccordSet` (fields `items`, `truncated`, `not_included_count`, `lacks`, `cited_other`, `uncounted`, and `not_included`), `AccordItem` (statement id, row id, object id, bytes, rank, kind) | Edge | same | - |
| `ask::accord::AccordKind` `{Bundle, CitedRecord, CitedBinding, AccordRow}` | Edge | a telemetry label only | - |
| `ask::accord::AccordError` `{Directory}` | Edge | error mapping | - |
| `ask::audience::may_receive(dir, row, peer)` | Edge | who may have a row | - |
| `ask::audience::MayReceive` `{Yes, Undecided, Waiting}` | Edge | yes or a wait | - |
| `ask::audience::AudienceError` `{Gather}` | Edge | error mapping | - |
| `ask::rows::Error::Directory` | Edge | error mapping at one site | - |
| `federation::edition2::genesis::Anchor` (`ObjectId`, `Thumbprints` not used) | Edge | the host's anchor for a first bundle | - |
| `federation::edition2::genesis::GenesisAdmission` (fields `placed`, `not_placed`, `unreadable`) | Edge | did the bundle count | - |
| `federation::edition2::ingest::StatementOutcome` `{KeyPlane{new}, Voice{new}, Row{new}, Pending{row_id,new}}` | Edge | put outcome | - |
| `federation::edition2::ingest::ReplicatedStatementOutcome` `{Admitted, Unchanged, Refused}` | Edge | apply outcome | - |
| `federation::edition2::names::RowId` | Edge | row id newtype | - |
| `federation::edition2::receipts::statement_id_of(bytes)` | Edge | a statement's id without a verify (hash) | - |
| `federation::edition2::store::ServedStatement` (fields `bytes`, `cursor`) | Edge | feed item | - |
| `federation::edition2::store::StatementCursor` | Edge | feed cursor, carried opaque | - |
| `federation::Error` variants matched: `Backend`, `PoolExhausted`, `Unsupported`, `MalformedRow`; in unit tests also `AttesterKeyUnknown`, `Conflict` | Edge + Server | wait vs refusal mapping; the refusal TOKEN text is passed through as telemetry (`federation_attester_key_unknown`, `edition2_not_a_row`, `genesis_bundle_*`, `community_no_moderator`) | DROPPABLE (Edge section 6) |
| `federation::attestation_apply::AttestationRefusalReason` (unit test only) | Edge | refusal mapping test | - |
| `encrypted_kv::EncryptedKVStore` (trait: `get`, `put`, `delete`, `scan`) | Edge | room key store | - |
| `encrypted_kv::XChaChaKvStore` | Edge | the store type `open_mls_state` returns | - |
| `encrypted_kv::KVError` `{AuthFailure, WrongPassphrase, …}` | Edge | error mapping | - |

## A2. Directory trait methods (`FederationDirectory`) the hosts call

Edge names four (its table 2). The Server file names only `FederationDirectory::list_consent_peers` and otherwise reaches the trait through `Engine::federation_directory()` in 42 files without listing the methods. So I scanned the Server tree myself: `git grep` of `.<method>(` for every trait method name at commit `c7ca1de4` of `/home/emoore/CIRISServer-06` (the commit the Server file says it was made from), comments skipped, name-based (a same-named method on another type counts). Class: S = STATEMENT-STORE, D = DERIVED-TABLE, U = UNRELATED STORAGE (name-based rule in `classify.py`: S is an explicit list; U is a name pattern for purge, peers, shared instance, dial hints, witnesses, wire hashes and similar; everything else is D, which is BELIEVED, not read).

| Trait method | Class | Edge | Server prod files | Server test files | Server prod files (names) |
|---|---|---|---|---|---|
| `active_community_members` | D | - | 0 | 3 |  |
| `active_family_members` | D | - | 0 | 2 |  |
| `active_identities_for_occurrence` | D | - | 1 | 1 | src/auth/occurrence.rs |
| `active_identity_for_occurrence` | D | - | 0 | 1 |  |
| `active_member_keys` | D | - | 1 | 0 | src/family.rs |
| `active_members` | D | - | 2 | 0 | src/family.rs;src/family_api.rs |
| `add_member` | D | - | 4 | 1 | src/contacts_chat.rs;src/family.rs;src/family_api.rs;src/mls_state.rs |
| `apply_replicated_attestation` | D | - | 0 | 2 |  |
| `apply_replicated_key_record` | D | - | 0 | 1 |  |
| `attestation_insert_local` | D | - | 1 | 1 | src/contacts_chat.rs |
| `attestation_upsert_local` | D | - | 2 | 5 | src/auth/attestation.rs;src/auth/consent.rs |
| `attestations_binding_content` | D | - | 0 | 1 |  |
| `build_membership_change_envelope` | D | - | 3 | 1 | src/accord.rs;src/communities.rs;src/family_api.rs |
| `edition2_statement` | S | yes | 0 | 0 |  |
| `edition2_statements_about` | S | - | 1 | 2 | src/auth/ownership.rs |
| `edition2_statements_since` | S | yes | 0 | 0 |  |
| `edition2_voices` | S | yes | 0 | 1 |  |
| `evict_fountain_content_hard_delete` | U | - | 0 | 1 |  |
| `get_attestation` | D | - | 1 | 12 | src/communities.rs |
| `group_history` | D | - | 1 | 0 | src/accord.rs |
| `list_announced_peers` | U | - | 1 | 0 | src/federation_peers.rs |
| `list_attestations_by` | D | - | 0 | 1 |  |
| `list_attestations_referencing` | D | - | 2 | 0 | src/drive.rs;src/membership_invites.rs |
| `list_attestations_since` | D | - | 0 | 1 |  |
| `list_canonical_withdrawals` | D | - | 1 | 0 | src/accord_provision.rs |
| `list_communities_for_member` | D | - | 2 | 0 | src/communities.rs;src/room_seat.rs |
| `list_communities_for_member_active` | D | - | 0 | 1 |  |
| `list_community_membership_revocations_for` | D | - | 1 | 1 | src/communities.rs |
| `list_community_membership_widenings_for` | D | - | 1 | 1 | src/communities.rs |
| `list_consent_peers` | D | - | 1 | 2 | src/federation_peers.rs |
| `list_cosign_signatures` | D | - | 1 | 0 | src/communities.rs |
| `list_families_for_member_active` | D | - | 1 | 0 | src/family_api.rs |
| `list_hard_case_events` | D | - | 0 | 3 |  |
| `list_identity_occurrences_active` | D | - | 6 | 3 | src/auth/occurrence.rs;src/auth/verify.rs;src/device_release.rs;src/file_custody.rs;src/self_devices.rs;src/self_rewrap.rs |
| `list_identity_occurrences_by_occurrence_key` | D | - | 0 | 1 |  |
| `list_identity_occurrences_for` | D | - | 7 | 1 | src/auth/bootstrap.rs;src/auth/occurrence.rs;src/auth/ownership.rs;src/device_release.rs;src/file_custody.rs;src/room_seat.rs;src/self_devices.rs |
| `list_keys_by_identity_type` | D | - | 3 | 0 | src/accord.rs;src/compose_policy.rs;src/federation_peers.rs |
| `list_live_consent_grants_by` | D | - | 2 | 8 | src/node_key.rs;src/peer.rs |
| `list_local_tier_attestations` | D | - | 0 | 1 |  |
| `list_open_cosign_receipts` | D | - | 1 | 0 | src/communities.rs |
| `list_signed_families_since` | D | - | 1 | 2 | src/family_api.rs |
| `list_signed_family_membership_revocations_since` | D | - | 0 | 1 |  |
| `list_signed_family_membership_widenings_since` | D | - | 0 | 1 |  |
| `list_signed_identity_occurrences_for` | D | - | 2 | 5 | src/claim_remote.rs;src/self_devices.rs |
| `list_signed_transport_destinations_for` | D | - | 1 | 1 | src/federation_admin.rs |
| `list_transport_destinations_for` | D | - | 2 | 1 | src/add_device.rs;src/self_devices.rs |
| `lookup_canonical_withdrawal` | D | - | 1 | 0 | src/federation_peers.rs |
| `lookup_community` | D | - | 3 | 2 | src/communities.rs;src/contacts_chat.rs;src/room_seat.rs |
| `lookup_family` | D | - | 2 | 2 | src/family.rs;src/family_api.rs |
| `lookup_identity_for_occurrence` | D | - | 0 | 1 |  |
| `lookup_public_key` | D | - | 16 | 19 | src/add_device.rs;src/auth/device_grant.rs;src/auth/occurrence.rs;src/auth/ownership.rs;src/auth/portable_occurrence.rs;src/claim_remote.rs;src/confor |
| `node_key_id` | U | yes | 1 | 1 | src/compose.rs |
| `peer_quota_observation` | U | - | 0 | 2 |  |
| `put_attestation` | D | - | 1 | 17 | src/mesh_genesis.rs |
| `put_attestation_authored` | D | - | 2 | 1 | src/accord_duty.rs;src/attest.rs |
| `put_community` | D | - | 0 | 6 |  |
| `put_edition2_statement` | S | - | 1 | 0 | src/auth/ownership.rs |
| `put_family` | D | - | 1 | 2 | src/family_api.rs |
| `put_family_local` | D | - | 1 | 0 | src/family.rs |
| `put_family_membership_revocation` | D | - | 1 | 1 | src/family_api.rs |
| `put_family_membership_widening` | D | - | 0 | 1 |  |
| `put_identity_occurrence` | D | - | 3 | 9 | src/add_device.rs;src/claim_remote.rs;src/owner_requests.rs |
| `put_identity_occurrence_local` | D | - | 1 | 7 | src/auth/occurrence.rs |
| `put_identity_occurrence_revocation_local` | D | - | 0 | 2 |  |
| `put_public_key` | D | - | 1 | 45 | src/mesh_genesis.rs |
| `put_revocation` | D | - | 0 | 1 |  |
| `put_signed_transport_destination` | D | - | 1 | 0 | src/federation_admin.rs |
| `put_transport_destination` | D | - | 2 | 2 | src/accord.rs;src/auth/occurrence.rs |
| `record_announced_peer` | U | - | 0 | 1 |  |
| `remove_peer_record` | U | - | 0 | 1 |  |
| `resolve_encryption_keys` | D | - | 0 | 1 |  |
| `resolve_scoped_consent` | D | - | 0 | 1 |  |
| `revocations_for` | D | - | 2 | 0 | src/graph_config.rs;src/key_standing.rs |
| `revoke_member` | D | - | 1 | 0 | src/family.rs |
| `supersede_family` | D | - | 1 | 0 | src/family_api.rs |
| `swap_member` | D | - | 1 | 0 | src/family.rs |

Of the 48 trait methods the Server calls in production by this scan: S 2, U 2, D 44. Edge: all four are S or config (`node_key_id` is U: an injected config value).

## A3. Feature flags

| Feature | Who | Source | Present in v62 `Cargo.toml` |
|---|---|---|---|
| `sqlite` | Edge | Edge file section 1 | yes |
| `encrypted-kv` | Edge | Edge file section 1 | yes |
| `host` | Edge | Edge file section 1 | yes |
| `test-anchor` | Edge | Edge file section 1 | yes |
| `cirisnode` | Edge | Edge file section 1 (dev-dep only; droppable per Edge section 6) | yes |
| `classify` | Edge | Edge file section 1 (dev-dep only; droppable per Edge section 6) | yes |
| `scrub` | Edge | Edge file section 1 (dev-dep only; droppable per Edge section 6) | yes |
| `sqlite` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `postgres` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `scrub` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirisgraph` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirislens_wa_cert` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirislens_service_token_revocation` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirisaudit` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirislens_tasks` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirislens_thoughts` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirislens_tickets` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirislens_correlations` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirislens_deferral_reports` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirislens_maintenance_locks` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirislens_creation_ceremonies` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirislens_legacy_migration` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `cirisincident` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `telemetry` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `secrets` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `scrub-ner` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |
| `test-anchor` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | yes |

## A4. TEST-ONLY items (the hosts' tests need them to exist)

Server section C (tests/, benches/, examples/) and Edge section 5, minus anything already in A1 by key. Server paths that are only vocabulary constants or helper modules are kept in the table because a test names them.

| Item | Kind | At v62 HEAD | Who | Callers | Marked |
|---|---|---|---|---|---|
| `Engine::active_community_members` | Engine method | found | Server tests | 3 file(s): tests/community_crud.rs, tests/contacts_chat.rs, tests/safety.rs | - |
| `Engine::active_family_members` | Engine method | found | Server tests | 2 file(s): tests/family_crud.rs, tests/safety.rs | - |
| `Engine::apply_replicated_attestation` | Engine method | found | Server tests | 2 file(s): tests/canonical_relays_announced.rs, tests/owner_key_record_rebind.rs | - |
| `Engine::apply_replicated_key_record` | Engine method | found | Server tests | 1 file(s): tests/owner_key_record_rebind.rs | - |
| `Engine::audit_service` | Engine method | found | Server tests | 1 file(s): tests/audit_chain.rs | - |
| `Engine::backend` | Engine method | found | Server tests | 1 file(s): tests/split_home_pair_room.rs | - |
| `Engine::evict_fountain_content_hard_delete` | Engine method | found | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `Engine::get_fountain_content` | Engine method | found | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `Engine::promote_consented_backlog` | Engine method | found | Server tests | 1 file(s): tests/trace_round_e2e.rs | - |
| `Engine::put_aggregated_tier` | Engine method | found | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `Engine::put_blob_scoped` | Engine method | found | Server tests | 1 file(s): tests/self_node_release.rs | - |
| `Engine::put_fountain_content` | Engine method | found | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `Engine::receive_and_persist` | Engine method | found | Server tests | 8 file(s): benches/replication_ingest.rs, tests/capacity_scorer.rs, tests/capacity_self_revocation_pin.rs ... | - |
| `Engine::record_mesh_config_row` | Engine method | found | Server tests | 1 file(s): tests/mesh_config_surface.rs | - |
| `Engine::resolve_quarantine` | Engine method | found | Server tests | 1 file(s): tests/admin_ops.rs | - |
| `Engine::resolve_scoped_consent_by_principals` | Engine method | found | Server tests | 1 file(s): tests/split_node_authors_consent_as_itself.rs | - |
| `Engine::steward_binding_chain` | Engine method | found | Server tests | 1 file(s): tests/safety.rs | - |
| `AuditDispatch::Sqlite` | type/variant | found (variant/field) | Server tests | 1 file(s): tests/audit_chain.rs | - |
| `audit` | fn or module | found (module) | Server tests | 1 file(s): tests/audit_chain.rs | - |
| `audit::sqlite::SqliteAuditBackend` | type/variant | found | Server tests | 1 file(s): tests/audit_chain.rs | - |
| `audit::types::ChainBreakReason` | type/variant | found | Server tests | 1 file(s): tests/audit_chain.rs | - |
| `audit::verify` | fn or module | found | Server tests | 1 file(s): tests/audit_chain.rs | - |
| `engine::BackendDispatch` | type/variant | found | Server tests | 1 file(s): tests/split_home_pair_room.rs | - |
| `federation::Error::MalformedRow` | type/variant | found (variant/field) | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `federation::HardCaseEvent` | type/variant | found | Server tests | 1 file(s): tests/admin_ops.rs | - |
| `federation::MeshConfigKey` | type/variant | found | Server tests | 1 file(s): tests/mesh_config_consumers.rs | - |
| `federation::admission::DELEGATION_SCOPE_SLASH` | const | found | Server tests | 3 file(s): tests/accord_duty_grant.rs, tests/first_run_to_moderation_e2e.rs, tests/support/revocation.rs | - |
| `federation::admission::PEER_DEADMISSION_DIMENSION` | const | found | Server tests | 1 file(s): tests/admin_ops.rs | - |
| `federation::admission::duty_holders_for_federation` | fn or module | found | Server tests | 1 file(s): tests/admin_ops.rs | - |
| `federation::admission::envelope_cohort_target` | fn or module | found | Server tests | 1 file(s): tests/self_room_key_package_is_found.rs | - |
| `federation::admission::resolve_withdraws_admission_rule` | fn or module | found | Server tests | 1 file(s): tests/capacity_self_revocation_pin.rs | - |
| `federation::admission::verify_envelope_binds_subject` | fn or module | found | Server tests | 1 file(s): tests/owner_key_record_rebind.rs | - |
| `federation::attestation_apply::ReplicatedAttestationOutcome::Inserted` | type/variant | found (variant/field) | Server tests | 1 file(s): tests/owner_key_record_rebind.rs | - |
| `federation::cohort::Cohort::Family` | type/variant | found | Server tests | 1 file(s): tests/family_crud.rs | - |
| `federation::consent_grammar` | fn or module | found (module) | Server tests | 1 file(s): tests/substrate_contract_gate.rs | - |
| `federation::edition2::names::RowId` | type/variant | found | Server tests + Edge tests | 1 file(s): tests/claim_v62.rs | - |
| `federation::envelope` | fn or module | found | Server tests | 3 file(s): tests/a_consent_rides_scores.rs, tests/release_gates/substrate.rs, tests/substrate_contract_gate.rs | - |
| `federation::genesis::accord_family_genesis_record` | fn or module | NOT FOUND | Server tests | 1 file(s): tests/trust_root_qa.rs | PLACEHOLDER |
| `federation::genesis::bundle_delegation_plane_v31_shaped` | fn or module | NOT FOUND | Server tests | 1 file(s): tests/genesis_bundle_validate.rs | - |
| `federation::genesis::mint_test_anchor_block` | fn or module | NOT FOUND | Server tests | 1 file(s): examples/test_ceremony_anchor.rs | - |
| `federation::genesis::mint_test_ceremony_versioned` | fn or module | NOT FOUND | Server tests | 1 file(s): tests/final_genesis_dry_run.rs | - |
| `federation::genesis::test_ceremony_holders` | fn or module | NOT FOUND | Server tests | 1 file(s): tests/final_genesis_dry_run.rs | - |
| `federation::genesis::test_ceremony_inputs` | fn or module | NOT FOUND | Server tests | 1 file(s): tests/final_genesis_dry_run.rs | - |
| `federation::genesis::test_ceremony_recovery_key` | fn or module | NOT FOUND | Server tests | 1 file(s): examples/test_ceremony_anchor.rs | - |
| `federation::genesis::test_serve_transport_destination` | fn or module | NOT FOUND | Server tests | 1 file(s): tests/final_genesis_dry_run.rs | - |
| `federation::hard_case::ConsentState` | type/variant | found | Server tests | 1 file(s): tests/consent_is_authored_by_the_owner.rs | - |
| `federation::hard_case::ConsentState::Granted` | type/variant | found (variant/field) | Server tests | 1 file(s): tests/split_node_authors_consent_as_itself.rs | - |
| `federation::hard_case::HardCaseEvent` | type/variant | found | Server tests | 1 file(s): tests/equivocation.rs | - |
| `federation::hard_case::HardCaseFilter` | type/variant | found | Server tests | 3 file(s): tests/admin_ops.rs, tests/equivocation.rs, tests/operator_surface.rs | - |
| `federation::hardware_attestation::HardwareAttestationPolicy` | type/variant | found | Server tests | 1 file(s): tests/release_gates/trust_root.rs | - |
| `federation::key_digest::Sha256Ed25519Raw::from_pubkey_base64` | fn or module | found | Server tests | 1 file(s): tests/support/revocation.rs | - |
| `federation::key_grant::is_active_member_at` | fn or module | found | Server tests | 1 file(s): tests/split_home_pair_room.rs | - |
| `federation::key_grant::publish_self_occurrence_with_local_signer` | fn or module | found | Server tests | 1 file(s): tests/split_home_pair_room.rs | - |
| `federation::key_plane::KEY_RECORD_DIMENSION` | const | found | Server tests | 3 file(s): tests/canonical_relays_announced.rs, tests/peer_replication.rs, tests/withdraws_arbitrage.rs | - |
| `federation::key_plane::key_record_of_row` | fn or module | found | Server tests | 2 file(s): tests/canonical_relays_announced.rs, tests/owner_key_record_rebind.rs | - |
| `federation::key_plane::occurrence_of_row` | fn or module | found | Server tests | 1 file(s): tests/canonical_relays_announced.rs | - |
| `federation::malformed_row::AGGREGATE_SOURCE_DUPLICATE` | const | found | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `federation::mesh_config` | fn or module | found (module) | Server tests | 2 file(s): tests/ingest_http.rs, tests/mesh_config_surface.rs | - |
| `federation::namespace` | fn or module | found (module) | Server tests | 1 file(s): tests/trace_round_e2e.rs | - |
| `federation::namespace::matcher::match_family` | fn or module | found | Server tests | 1 file(s): tests/emitted_dimensions_are_registered.rs | - |
| `federation::namespace::supersets` | fn or module | found (module) | Server tests | 1 file(s): tests/substrate_contract_gate.rs | - |
| `federation::namespace::supersets::VENDORED_MANIFEST_VERSION` | const | found | Server tests | 1 file(s): tests/substrate_contract_gate.rs | - |
| `federation::namespace::supersets::field_processor_matrix` | fn or module | found | Server tests | 1 file(s): tests/field_conformance.rs | - |
| `federation::node_state` | fn or module | found (module) | Server tests | 1 file(s): tests/operator_surface.rs | - |
| `federation::node_state::NodeStateOptions::new` | fn or module | found | Server tests | 1 file(s): tests/abuse_surface.rs | - |
| `federation::node_state::StateBand::Green` | type/variant | found (variant/field) | Server tests | 1 file(s): tests/abuse_surface.rs | - |
| `federation::node_state::resolve_node_state` | fn or module | found | Server tests | 1 file(s): tests/abuse_surface.rs | - |
| `federation::operational::test_support::establish_trust_root_side` | fn or module | found | Server tests | 3 file(s): tests/canonical_relays_announced.rs, tests/contact_key_pull_e2e.rs, tests/trace_round_e2e.rs | - |
| `federation::operational::test_support::signed_canonical_record_with_roles` | fn or module | found | Server tests | 1 file(s): tests/trace_round_e2e.rs | - |
| `federation::operational::test_support::version_family_naming_charter` | fn or module | found | Server tests | 1 file(s): tests/support/accord_trust.rs | - |
| `federation::register::AdoptScrubOutcome` | type/variant | NOT FOUND | Server tests | 1 file(s): tests/accord_admit_node.rs | PLACEHOLDER |
| `federation::register::ReplicatedKeyOutcome::Inserted` | type/variant | found (variant/field) | Server tests | 1 file(s): tests/owner_key_record_rebind.rs | - |
| `federation::register::key_id_fingerprint` | fn or module | found | Server tests | 1 file(s): tests/node_crash.rs | - |
| `federation::replication::admission::PER_PEER_ATTESTATION_WRITES_PER_WINDOW` | const | found | Server tests | 1 file(s): tests/abuse_surface.rs | - |
| `federation::replication::admission::QuotaBudget` | type/variant | found | Server tests | 1 file(s): tests/contacts_chat.rs | - |
| `federation::replication_audience::may_receive` | fn or module | found | Server tests | 1 file(s): tests/split_home_pair_room.rs | - |
| `federation::replication_audience::may_receive_group_plane` | fn or module | found | Server tests | 1 file(s): tests/split_home_pair_room.rs | - |
| `federation::replication_policy` | fn or module | found (module) | Server tests | 1 file(s): tests/replication_policy_gate.rs | - |
| `federation::rooting` | fn or module | found (module) | Server tests | 4 file(s): tests/accord_admit_node.rs, tests/anchor_block_verifies.rs, tests/federation_admin.rs ... | - |
| `federation::self_at_login` | fn or module | found | Server tests | 1 file(s): examples/seed_synthetic_seat.rs | - |
| `federation::self_collective::principals_of` | fn or module | found | Server tests | 1 file(s): tests/split_home_pair_room.rs | - |
| `federation::session_claim::SESSION_CLAIM_DIMENSION` | const | found | Server tests | 1 file(s): tests/one_device_handles_each_exchange.rs | - |
| `federation::stream_sth` | fn or module | found (module) | Server tests | 1 file(s): tests/stream_sth_consistency.rs | - |
| `federation::tier_ingest::verify_row_hybrid_signature` | fn or module | found | Server tests | 1 file(s): tests/contacts_chat.rs | - |
| `federation::transform` | fn or module | found (module) | Server tests | 1 file(s): tests/substrate_contract_gate.rs | - |
| `federation::trust_root::ConferralPlane::FamilyQuorum` | type/variant | found (variant/field) | Server tests | 1 file(s): tests/genesis_bundle_validate.rs | - |
| `federation::trust_root::RootKind::Family` | type/variant | found | Server tests | 1 file(s): tests/genesis_bundle_validate.rs | - |
| `federation::trust_root::capability_roots_to_trusted_root` | fn or module | found | Server tests | 2 file(s): tests/genesis_bundle_validate.rs, tests/trace_round_e2e.rs | - |
| `federation::trust_root::capability_roots_to_trusted_root_over_roster` | fn or module | found | Server tests | 2 file(s): tests/accord_duty_grant.rs, tests/first_run_to_moderation_e2e.rs | - |
| `federation::trust_root::pre_rotation_commitment` | fn or module | found | Server tests | 1 file(s): tests/support/revocation.rs | - |
| `federation::trust_root::test_accord_recovery_commitments` | fn or module | found | Server tests | 1 file(s): tests/support/accord_trust.rs | - |
| `federation::types::ScrubSig` | type/variant | found | Server tests | 1 file(s): tests/support/accord_trust.rs | - |
| `federation::types::ServedAttestation::resume_pair` | fn or module | found | Server tests | 1 file(s): tests/support/owned_node.rs | - |
| `federation::types::SignedCommunity` | type/variant | found | Server tests | 2 file(s): tests/contacts_chat.rs, tests/support/drive_fixture.rs | - |
| `federation::types::algorithm` | fn or module | found | Server tests | 3 file(s): tests/federation_peers_announced.rs, tests/genesis_bundle_validate.rs, tests/support/fixture_actor.rs | - |
| `federation::types::attestation_type::SUPERSEDES` | const | found | Server tests | 1 file(s): tests/split_node_authors_consent_as_itself.rs | - |
| `federation::types::identity_type::SUBSTRATE_PERSIST` | const | found | Server tests | 1 file(s): tests/safety.rs | - |
| `federation::verify_coord::region` | fn or module | found (module) | Server tests | 1 file(s): tests/support/revocation.rs | - |
| `fountain` | fn or module | found | Server tests | 2 file(s): tests/noise_floor.rs, tests/noise_floor_verdicts.rs | - |
| `fountain::FountainReadClass::EnvelopeOnly` | type/variant | found (variant/field) | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `fountain::aggregation` | fn or module | found (module) | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `fountain::descend_aggregated_sources_on_backend` | fn or module | found | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `graph::GraphService` | type/variant | found | Server tests | 2 file(s): tests/ceg_graph_projection.rs, tests/self_identity_fold.rs | - |
| `graph::sqlite::SqliteGraphBackend` | type/variant | found | Server tests | 2 file(s): tests/ceg_graph_projection.rs, tests/self_identity_fold.rs | - |
| `graph::types` | fn or module | found | Server tests | 1 file(s): tests/ceg_graph_projection.rs | - |
| `graph::types::GraphScope` | type/variant | found | Server tests | 1 file(s): tests/self_identity_fold.rs | - |
| `ingest::IngestError` | type/variant | found | Server tests | 1 file(s): tests/trace_plane_release_gate.rs | - |
| `ingest::trace_attestation_id` | fn or module | found | Server tests | 1 file(s): tests/egress_scrub_is_not_at_rest.rs | - |
| `pipeline::scrub::ner::is_configured` | fn or module | found | Server tests | 2 file(s): tests/egress_scrub.rs, tests/egress_scrub_python_door.rs | - |
| `prelude::HybridPolicy::Strict` | type/variant | found (variant/field) | Server tests | 4 file(s): tests/contact_key_pull_e2e.rs, tests/mesh_seed_e2e.rs, tests/node_key_is_not_the_actor_key.rs ... | - |
| `prelude::ceg_produce_canonicalize` | fn or module | found | Server tests | 1 file(s): tests/drive_crud.rs | - |
| `prelude::verify_hybrid` | fn or module | NOT FOUND | Server tests | 2 file(s): tests/claim_remote.rs, tests/ownership.rs | PLACEHOLDER |
| `schema::CompleteTrace` | type/variant | found | Server tests | 1 file(s): tests/mesh_seed_e2e.rs | - |
| `schema::TraceLevel` | type/variant | found | Server tests | 1 file(s): benches/n_eff_scoring.rs | - |
| `schema::WireDateTime` | type/variant | found | Server tests | 1 file(s): tests/support/accord_batch.rs | - |
| `schema::WireDateTime::from_wire` | fn or module | found | Server tests | 1 file(s): tests/support/accord_batch.rs | - |
| `scrub::Scrubber` | type/variant | found | Server tests | 1 file(s): tests/egress_scrub.rs | - |
| `signing::LocalSelfSigner::new` | fn or module | found | Server tests | 4 file(s): examples/seed_person_store.rs, tests/identity_ttl.rs, tests/occurrence.rs ... | - |
| `signing::LocalSignerHardwareAdapter::new` | fn or module | found | Server tests | 1 file(s): tests/split_home_pair_room.rs | - |
| `store` | fn or module | found | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `store::Backend` | type/variant | found | Server tests + Edge tests | 1 file(s): examples/seed_synthetic_seat.rs | - |
| `store::Backend::run_migrations` | fn or module | found | Server tests | 1 file(s): tests/trust_root_qa.rs | - |
| `store::Error::MalformedRow` | type/variant | found (variant/field) | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `store::sqlite::SqliteBackend::open` | fn or module | found | Server tests | 2 file(s): examples/probe_td_read.rs, examples/seed_synthetic_seat.rs | - |
| `trace_summary_contract` | fn or module | found (module) | Server tests | 1 file(s): tests/substrate_contract_gate.rs | - |
| `verify` | fn or module | found | Server tests | 9 file(s): benches/replication_ingest.rs, tests/capacity_scorer.rs, tests/capacity_self_revocation_pin.rs ... | - |
| `verify::HybridPolicy::Strict` | type/variant | found (variant/field) | Server tests | 1 file(s): tests/seed_digest_probe.rs | - |
| `verify::PythonJsonDumpsCanonicalizer` | type/variant | found | Server tests | 1 file(s): tests/noise_floor.rs | - |
| `verify::canonical` | fn or module | found | Server tests | 1 file(s): tests/mesh_seed_e2e.rs | - |
| `verify::canonical::Canonicalizer` | type/variant | found | Server tests | 8 file(s): benches/replication_ingest.rs, tests/capacity_scorer.rs, tests/capacity_self_revocation_pin.rs ... | - |
| `verify::verify_hybrid` | fn or module | NOT FOUND | Server tests | 1 file(s): tests/seed_digest_probe.rs | PLACEHOLDER |

Edge test-only rows (verbatim):

| Edge item | Edge needs |
|---|---|
| `Engine::with_signer(signer, dsn)` | open a test engine |
| `Engine::with_signer_pre_genesis(signer, dsn)` | a store that holds no bundle |
| `Engine::register_self_federation_key(..)` | the node's own key record |
| `Engine::genesis_in_force()` | is this node rooted |
| `Engine::state_community_founding(..)` | a class 1 row |
| `Engine::sign_draft(..)` | sign a drafted class 2 row |
| `FederationDirectory::edition2_statements_about(family, key)` | read the key record back |
| `signing::LocalSigner`, `signing::LocalSignerConfig`, `LocalSigner::from_config` | composite test signer |
| `federation::edition2::occurrence::{publish_bind, BindTerms, BindTransport}` | the node's own route row |
| `federation::edition2::fixture_occurrence::{put_bind, BindOptions}` | route fixtures (expiry, two nodes at one destination) |
| `federation::edition2::fixture_switch::{key_record, kid}` | key record fixture |
| `federation::edition2::group::CommunityFounding` | room founding input |
| `federation::types::{CommunityMember, identity_type}` | room founding input |
| `federation::admission::MEMBER_ROLE_FOUNDER` | room founding input |
| `ask::produce::{content_row, ContentFacts, GroupKind, Pen, RoomVoice}` | a class 2 row draft |
| `federation::edition2::produce::signer_identity` | the drafting signer's identity |

## AGENT (Python surface): the Agent's items

Source: `/home/emoore/agent-persist-surface/AGENT_PERSIST_SURFACE.txt` (generated by script; scripts beside it). CIRISAgent `origin/main` `baeca7ae46c3` (v2.24.1-stable), probed against the `ciris-server` 0.5.254 wheel. **This is the list for the code that ships today; Agent 3.0 has not started and the list will be re-scanned before it.** The Agent imports persist only through the `ciris_server` wheel (`_substrate.py`), never the standalone `ciris_persist` module (one legacy tool aside). Caller below = `Agent (Python)`. Stated need = the one-word need from that file. `Marked` = the Agent's own droppable list (DROPPABLE) or 'ALREADY GONE'.

| Python name | Need | Agent prod call sites | Marked by the Agent | Also named by | Wheel 0.5.254 | pyo3.rs at HEAD |
|---|---|---|---|---|---|---|
| `attestation_insert_local` | consent | 1 | - | Server (directory) | yes | present (line 8483) |
| `attestation_upsert_local` | consent | 4 | - | Server (directory) | yes | present (line 8474) |
| `audit_canonicalize_for_hash` | audit | 1 | DROPPABLE: droppable if verify jcs_canonicalize is the named replacement | - | yes | present (line 22909) |
| `audit_canonicalize_for_signing` | audit | 1 | DROPPABLE: same as audit_canonicalize_for_hash | - | yes | GONE |
| `audit_list_entries` | audit | 4 | - | - | yes | present (line 23038) |
| `audit_record_entry` | audit | 1 | - | - | yes | present (line 23002) |
| `audit_verify_all_chains` | audit | 1 | - | - | yes | present (line 23144) |
| `audit_verify_chain` | audit | 1 | - | - | yes | present (line 23094) |
| `canonical_bootstrap_hints` | federation | 1 | - | Server | yes | present (line 8145) |
| `ceremony_record` | identity | 1 | - | - | yes | present (line 28056) |
| `cirisgraph_count_edges` | graph | 1 | - | - | yes | present (line 22807) |
| `cirisgraph_count_nodes` | graph | 3 | - | - | yes | present (line 22771) |
| `cirisgraph_count_nodes_by_type` | graph | 1 | - | - | yes | present (line 22844) |
| `cirisgraph_delete_node` | graph | 1 | - | - | yes | present (line 22506) |
| `cirisgraph_get_edges_for_node` | graph | 1 | - | - | yes | present (line 22605) |
| `cirisgraph_get_node` | graph | 2 | - | - | yes | present (line 22549) |
| `cirisgraph_query_nodes` | graph | 5 | - | - | yes | present (line 22715) |
| `cirisgraph_upsert_edge` | graph | 1 | - | - | yes | present (line 22465) |
| `cirisgraph_upsert_node` | graph | 1 | - | - | yes | present (line 22419) |
| `close` | teardown | 1 | - | - | yes | present (line 2755) |
| `community_trust_consent_json` | consent | 1 | - | Server (as `community_trust_consent_for`) | yes | present (line 15242) |
| `consent_peers_by_principals` | consent | 1 | - | Server | yes | present (line 24498) |
| `correlation_get` | correlations | 4 | - | - | yes | present (line 26960) |
| `correlation_query` | correlations | 2 | - | - | yes | present (line 27072) |
| `correlation_record` | correlations | 2 | - | - | yes | present (line 26916) |
| `correlation_update_status` | correlations | 1 | - | - | yes | present (line 27014) |
| `deferral_get` | deferrals | 1 | - | - | yes | present (line 27698) |
| `deferral_record` | deferrals | 1 | - | - | yes | present (line 27653) |
| `describe_crossing` | audience | 2 | - | - | yes | present (line 8589) |
| `enter_mesh` | audience | 1 | - | - | yes | present (line 8518) |
| `incident_list` | incidents | 1 | - | - | yes | present (line 26215) |
| `incident_record` | incidents | 1 | - | - | yes | present (line 26142) |
| `list_attestations` | consent | 1 | - | Server | yes | present (line 19855) |
| `list_canonical_servers` | federation | 3 | - | Server | yes | present (line 8107) |
| `list_consent_peers` | consent | 1 | DROPPABLE: fallback only; drop once consent_peers_by_principals is guaranteed | Server (directory) | yes | present (line 9391) |
| `list_scores` | scores | 1 | - | - | yes | present (line 19928) |
| `local_derived_key_id` | signing | 18 | - | Server | yes | present (line 4888) |
| `local_identity_aggregate` | signing | 1 | - | Server | yes | present (line 5230) |
| `local_key_id` | signing | 1 | DROPPABLE: droppable if local_derived_key_id covers it | - | yes | present (line 4849) |
| `local_pqc_public_key_b64` | signing | 2 | - | - | yes | present (line 5162) |
| `local_pqc_sign` | signing | 2 | - | - | yes | GONE |
| `local_public_key_b64` | signing | 7 | - | - | yes | present (line 4813) |
| `local_sign` | signing | 1 | DROPPABLE: Ed25519-only; droppable if local_sign_hybrid is the only path (100% PQC) | - | yes | GONE |
| `local_sign_hybrid` | signing | 2 | - | - | yes | GONE |
| `lookup_public_key` | directory | 4 | - | Server (directory) | yes | present (line 8288) |
| `maintain` | maintenance | 1 | - | - | yes | present (line 30515) |
| `maintenance_prune_audit_chain` | retention | 1 | - | - | yes | present (line 30396) |
| `owner_of_json` | ownership | 2 | - | Server (as `owner_of`) | yes | present (line 24840) |
| `register_public_key` | directory | 1 | - | - | yes | present (line 5600) |
| `register_self_federation_key` | federation | 1 | - | Server | yes | present (line 8243) |
| `resolve_scoped_consent` | consent | 1 | DROPPABLE: fallback only, probed by getattr; NOT on the current wheel already | - | NO | GONE |
| `resolve_scoped_consent_by_principals` | consent | 1 | - | Server tests | yes | present (line 24595) |
| `run_legacy_graph_migration` | migration | 2 | DROPPABLE: one-time SQLite->persist migration; drop in 3.0 (fresh mesh) | - | yes | present (line 30239) |
| `secrets_decapsulate` | secrets | 1 | - | - | yes | present (line 21344) |
| `secrets_decrypt` | secrets | 2 | - | - | yes | present (line 21431) |
| `secrets_encrypt` | secrets | 2 | - | - | yes | present (line 21396) |
| `secrets_forget_secret` | secrets | 1 | - | - | yes | present (line 21124) |
| `secrets_get_filter_config` | secrets | 2 | - | - | yes | present (line 21467) |
| `secrets_get_service_stats` | secrets | 2 | - | - | yes | present (line 21557) |
| `secrets_list_stored` | secrets | 2 | - | - | yes | present (line 21075) |
| `secrets_migrate_to_hardware_key` | secrets | 1 | - | - | yes | present (line 21822) |
| `secrets_process_incoming_text` | secrets | 1 | - | - | yes | present (line 21196) |
| `secrets_recall_secret` | secrets | 2 | - | - | yes | present (line 21018) |
| `secrets_reencrypt_all` | secrets | 1 | - | - | yes | present (line 21679) |
| `secrets_rotate_master_key` | secrets | 3 | - | - | yes | present (line 21730) |
| `secrets_store_detected_secret` | secrets | 1 | - | - | yes | present (line 21289) |
| `secrets_test_encryption` | secrets | 2 | - | - | yes | present (line 21786) |
| `secrets_update_filter_config` | secrets | 1 | - | - | yes | present (line 21508) |
| `service_token_revocation_check` | revocation | 1 | - | - | yes | present (line 29858) |
| `service_token_revocation_list` | revocation | 1 | - | - | yes | present (line 29809) |
| `service_token_revocation_record` | revocation | 1 | - | - | yes | present (line 29761) |
| `task_delete` | tasks | 1 | - | - | yes | present (line 26578) |
| `task_get` | tasks | 19 | - | - | yes | present (line 26374) |
| `task_list` | tasks | 6 | - | - | yes | present (line 26421) |
| `task_try_claim_shared` | tasks | 1 | - | - | yes | present (line 26531) |
| `task_update_status` | tasks | 1 | - | - | yes | present (line 26479) |
| `task_upsert` | tasks | 16 | - | - | yes | present (line 26331) |
| `thought_delete` | thoughts | 1 | - | - | yes | present (line 26824) |
| `thought_get` | thoughts | 4 | - | - | yes | present (line 26660) |
| `thought_get_descendants` | thoughts | 1 | - | - | yes | present (line 26862) |
| `thought_list` | thoughts | 3 | - | - | yes | present (line 26708) |
| `thought_update_status` | thoughts | 1 | - | - | yes | present (line 26767) |
| `thought_upsert` | thoughts | 3 | - | - | yes | present (line 26623) |
| `ticket_get` | tickets | 4 | - | - | yes | present (line 27383) |
| `ticket_list` | tickets | 1 | - | - | yes | present (line 27435) |
| `ticket_update_status` | tickets | 2 | - | - | yes | present (line 27562) |
| `ticket_upsert` | tickets | 3 | - | - | yes | present (line 27348) |
| `tsdb_prune_summaries` | telemetry | 2 | - | - | yes | present (line 25765) |
| `tsdb_query_summary_nodes` | telemetry | 1 | - | - | yes | present (line 26017) |
| `verify_hybrid` | verification | 2 | - | - | yes | GONE |
| `wa_cert_get` | auth | 4 | - | - | yes | present (line 29455) |
| `wa_cert_get_by_kid` | auth | 1 | - | - | yes | present (line 29504) |
| `wa_cert_get_by_oauth` | auth | 1 | - | - | yes | present (line 29554) |
| `wa_cert_list_by_role` | auth | 2 | - | - | yes | present (line 29611) |
| `wa_cert_set_active` | auth | 1 | - | - | yes | present (line 29658) |
| `wa_cert_update_last_login` | auth | 1 | - | - | yes | present (line 29695) |
| `wa_cert_upsert` | auth | 2 | - | - | yes | present (line 29418) |
| `widen_audience` | audience | 1 | - | - | yes | present (line 8552) |
| `register_federation_key` (TEST ONLY) | federation | 1 test site | - | Server tests | yes | present |

Constructor forms: `Engine(dsn, signing_key_id, scrubber=, identity_dir=, keystore_alias=, create_identity_if_missing=)` and the two-positional form (core.py:643, :735).

Module-level names the Agent uses from the wheel that are persist's: `Engine`, `NotFound`, `reset_engine` (a persist `#[pyfunction]`, present), `init_tracing`, `consent_disclosure`, `egress_scrub`, `verify_ffi_path` (the last four are not persist `#[pyfunction]`s at HEAD; BELIEVED they are the Server wheel's own). Test-only: `analyze_consent_stance`, `author_federation_consent`. Exceptions: `NotFound` is caught; no other persist exception class or constant is matched by name. The non-persist names it lists (`cli`, `desktop_launcher`, `upgrade`, `LensClient`, `resolve_bearer`, ...) are not persist and are not counted.

## B. FOR EACH KEPT ENGINE METHOD AND FREE FUNCTION (production only): what it reaches and what it needs

How I traced: I READ each Engine method body in src/engine.rs (lines in the table), then the helper it delegates to (usually in src/federation/), one or two levels down, as the basis column says. The script trace (appendix B3) is a name-based cross-check, not the source of the table. 'Old door' means `ingest::put_statement*`, `put_statement_with_origin`, `attestation_emit::*`, `emit_*`, `state_*`, the plane doors, `fold::*`. Directory-method classes S / D / U as in A2.

### B1. Engine methods

Legend. Basis: READ = I read the Engine body (and the helper bodies named); BELIEVED = from the name-based trace or the doc comment only.
Directory-method classes: S = STATEMENT-STORE, D = DERIVED-TABLE, U = UNRELATED STORAGE. A bare `(none)` means no directory method is reached.
Classes used: ALREADY-NEW, PRODUCER, READ-NEEDS-REPLACEMENT, UNRELATED, RETIRE (as asked); plus DOOR (the old statement door itself, which the switch replaces with `ask::admit::admit`; not one of your five, added because it fits none of them).
`ask::produce` function names are from HEAD `d9d58218` (`git show HEAD:src/ask/produce.rs`): found_room, accept_invitation, counted_removal, resign, counted_widening, further_voice, content_row, content_edit, content_withdraw, content_recant, key_grant, key_grants, evict_device, accept_root. (The staged working copy of that file adds nothing to this list.)

| Engine method (engine.rs line) | Host: Server / Edge; marks | What it does for the host | Directory methods reached | Old door / old producers | Class | Replacement or note | Basis |
|---|---|---|---|---|---|---|---|
| `with_signer` (585) and `with_signer_pre_genesis` (673) | Server prod; Edge test only | Open an Engine on a DSN with a composite `LocalSigner` | (none) in the body. Boot hooks it runs: `resolve_minter_sentinels_at_boot` (backend repair, U), `sweep_dag_chunk_links_at_boot` (blobs, U), `settle_at_open` (settle_instant_forms, sweep_agent_routes, checkpoint_halt_latch, descend_withdrawn_content: D, bodies not read), `sweep_pending_key_grants_at_boot` (D: lookup_community, resolve_encryption_keys), `report_genesis_at_boot` (S: edition2_objects, edition2_voices; D: fold state via `fold::why_held`); `with_signer` (not `_pre_genesis`) also runs `import_baked_genesis_at_boot` (S: put_edition2_genesis) | `sweep_pending_key_grants_at_boot` calls `key_grant::emit_dirty_with_local_signer` (old producer, old door) | UNRELATED (constructor) | The constructor itself is storage plumbing. Its boot hooks reach derived tables and the old door, so cutting those tables means cutting those hooks. `with_signer_pre_genesis` skips only the baked import. | READ for 597-651 and 673-713 and `settle_at_open`, `resolve_minter_sentinels_at_boot`, `import_baked_genesis_at_boot`, `sweep_dag_chunk_links_at_boot`; BELIEVED for the rest |
| `signer` (1197) | Server prod (federation_peers.rs, session_claims.rs); Server marks DROPPABLE | Hand back the `Arc<dyn HardwareSigner>` | (none) | none | UNRELATED | Droppable on the Server's list; no replacement named. | READ |
| `composite_signer` (3230) | Server prod; Edge test | Return the `LocalSigner` if it has an ML-DSA-65 half, else a producer error | (none) | none | UNRELATED | Pen for every producer. | READ |
| `sign_composite` (3111) | Server prod (auth/ownership.rs) | Sign bytes with the composite signer | (none) | none | UNRELATED | | READ |
| `local_derived_key_id` (3206) | Server prod; Server tests | The node's federation key id | (none) | none | UNRELATED | | READ |
| `self_key_id` (1494), `set_self_key_id` (1481) | Server prod | Get/set the node key id held in the backend | (none; backend field) | none | UNRELATED | Backend field body not read. | READ for the Engine bodies; BELIEVED for the backend |
| `federation_directory` (10911) | Server prod (42 files); Server marks DROPPABLE (with the `FederationDirectory` type); Edge prod (the handle every `ask::*` read takes) | Return `Arc<dyn FederationDirectory>` over the backend | (it is the handle) | none | ALREADY-NEW (the handle `ask::*` takes) | Conflict to settle: Server says droppable if replaced; Edge needs the handle for `ask::*` until `ask::*` takes an Engine. The Server file does not list which directory methods it calls through it; see the Server directory-call table in A2. | READ |
| `sqlite_backend` (5952), `postgres_backend` (5971) | Server prod (auth/store.rs, backend.rs, compose.rs); Server tests | Give the concrete backend so the Server can build its own wa_cert / token stores on it | (none) | none | UNRELATED | | READ |
| `storage_summary` (12868) | Server prod (mesh_status.rs) | Retention table sizes | (none; `retention::storage_summary_{pg,sqlite}` read the backend) | none | UNRELATED | Helper bodies not read. | READ for the dispatch; BELIEVED below |
| `open_mls_state` (2284) | Edge prod | Open the sealed key-value store for room keys (`open_mls_state_with(path, hardware_mls_state_key)`) | (none) | none | UNRELATED | Edge says the name is from the retired MLS design and any truthful sealed-KV door would do. | READ for 2284-2296; BELIEVED for `open_mls_state_with` |
| `put_edition2_statement` (12251) | Server prod (auth/ownership.rs); Edge prod | Offer one statement to the store | At depth 3 by trace: the old door writes D (fold state `ceg_fold_state`, attestation rows, keys projection `federation_keys`, occurrence model, typed group tables); S (edition2 store) | `ingest::put_statement(.., INGEST_TIER)` under `with_own_bytes` (READ 12251-12267) then `put_statement_with_origin` -> `put_admitted_row` -> `fold::after_statement`, `typed::family_context` (the switch map B1-B17, READ by that map's author, not re-read by me) | DOOR | The switch replaces the body with `ask::admit::admit` (HEAD admit.rs:336) plus `statement_outcome` mapping. Edge wants one call returning kept / held{what it waits on} / refused{token}. | READ the Engine body; BELIEVED the old-door fan-out (from /tmp/v62-switch-map.md) |
| `apply_replicated_statement` (11575) | Edge prod; Server not named (Server uses `apply_replicated_*` only in tests) | Admit a statement a peer sent | D via `replicated_statement_door` -> `put_statement_with_origin` (same as above); S | `ingest::apply_replicated_statement` (READ 11575-11592) | DOOR | Same switch; Edge wants a separate "peer sent" call on the new door. | READ the Engine body |
| `put_genesis_bundle` (852) | Edge prod; Server stubs it (PLACEHOLDER `canonical_genesis_bundle`) | Admit a genesis bundle whole | S: put_edition2_genesis, edition2_objects, edition2_voices; D at depth 3: fold_held, list_identity_occurrences_by_occurrence_key; the object door also writes the key projection in one transaction (switch map B17) | `genesis::put_genesis_bundle` -> `admit_named` -> `door::admit_row` (old row door over named rows) -> `fold::refold_touched_excluding` | DOOR (object) | `ask::admit::admit_object` (HEAD admit.rs:924) already exists for the object door. Edge notes `Ok` with `placed = 0` reads as success; wants Counted / NotCounted / AlreadyHeld. | READ the Engine body; BELIEVED the rest |
| `genesis_in_force` (870) | Edge test only (also the core of three kept Server reads below) | The bundle in force: seats, holders, canonical key set | S: edition2_objects, edition2_voices; D: `held_voices` calls `fold::why_held` (fold state) to split concluded from short voices | persist-side `read_lineage` / `in_force_of` (a rule over rows computed inside persist, federation/edition2/genesis.rs:289, :697) | READ-NEEDS-REPLACEMENT | No public `ask::*` read returns "the bundle in force". `ask::route_read` computes it internally with the crate (`root::Root::heads, counted, in_force`, route_read.rs:14) but exposes only routes. NEW: an `ask::` read `genesis_in_force(dir)` returning seats, holders and `is_canonical(key)` from the crate's `root::Root::in_force`, no fold state. | READ `genesis_in_force`, `held_voices`, `is_canonical_by_bundle`; BELIEVED that nothing else public offers it |
| `canonical_bootstrap_hints` (12431) | Server prod (canonical_reads.rs, compose.rs) | Dial hints of the genesis seats | same as `genesis_in_force` | none beyond it | READ-NEEDS-REPLACEMENT | Same NEW read: seats' `dial_hints`. | READ |
| `genesis_posture` (10945) | Server prod (compose.rs, trust_root_api.rs) | Is the genesis in force entrenched, absent, unreadable | same as `genesis_in_force` (`bundle_in_force` -> `genesis_in_force`; then `roster_leg`, seats non-empty) | none | READ-NEEDS-REPLACEMENT | Same NEW read, plus the posture word computed from it. | READ posture.rs 482-501 |
| `is_canonical` (12376) | Server prod (4 files); Server restored call `call_routes.rs` (section B) | Is a key id a canonical serve node | S + D as `genesis_in_force`, via `is_canonical_effective` -> `is_canonical_over_roster` -> `is_canonical_by_bundle` | none | READ-NEEDS-REPLACEMENT | Same NEW read (`is_canonical(key)` on the in-force result). Only identity refs can be canonical (READ admission.rs:18393). | READ |
| `edition2_held_reason` (12275) | Edge prod | Why a held row waits (token, since when) | D: fold_held, fold_state (`ceg_fold_state`); S: edition2_voices | `fold::why_held_listed` (reads the fold) | READ-NEEDS-REPLACEMENT | A row admitted by the new door has no fold state, so this answers None. `ask::admit::lacks` (admit.rs:864) and `waiting_on` (:901) give what a row waits on; the reason TOKEN comes from the `Held` outcome of `admit`. Edge wants "the door outcome plus one ask read of a held row's reason": NEW: `ask::admit::held_reason(dir, row)` (BELIEVED that `lacks` does not return a token). | READ the body and `why_held_listed` |
| `register_self_federation_key` (3272) | Server prod (compose.rs); Edge test | Build, sign and put the node's own `key:record` statement (idempotent: skips if a valid record with the same roles and evidence stands) | S: edition2_rows_naming, edition2_statements_about, edition2_voices (via `held_keys_for_kid`); D at depth 3 through the old door | `held_keys_for_kid`, then `ingest::put_statement_with_origin(.., FEDERATION, Authored)` (READ 3272-3373) | PRODUCER | `ask::produce` has NONE for a key record. The draft builder is `federation::edition2::emit::key_record_statement_draft` and `self_key_record_payload` (old module). Only the put must move to the new door. | READ |
| `owner_binding_draft` (4946) | Server prod (auth/ownership.rs) | Draft (unsigned) an owner binding: a `delegates_to` of the ownership family | S: edition2_voices (inside `statement_draft` -> `second_signer_voice::held_statement`) | `statement_draft` reads `state_head`/`state_end_head` (the head rule inputs) | PRODUCER | `ask::produce` has NONE for an owner binding. | READ the body; BELIEVED `statement_draft` internals |
| `submit_owner_binding` (5075) | Server prod (auth/ownership.rs) | Put a second signer's owner-binding voice; if it did not seat and the node is the bound key, voice its own held row | D: lookup_public_key (`check_owner_binding_held`); `submit_voice` (a trait default over the old door); S: edition2_voices | `directory.submit_voice` -> `second_signer_voice::submit_voice` -> `put_statement` (old door); `voice_held_row` -> `put_statement_with_origin` | DOOR + PRODUCER | New: `ask::admit::admit` for the put; the held-check read of the key record is NEW: a key-state read (`ask::route_read::key_state_of`, route_read.rs:202, exists for routes; BELIEVED reusable). `VoiceOutcome` (Seated/Waiting) has no new source: `second_signer_voice::outcome_of` reads old state. | READ the body; BELIEVED the outcome source |
| `emit_attestation_self` (4538) | Server prod (mesh_genesis.rs, test_bless.rs); Server marks DROPPABLE; Server tests | Sign a JSON-shaped attestation input with the node's key and emit it as a statement | D: get_attestation (via `attestation_emit::produce_row`) | `emit_attestation` -> `attestation_emit::emit_statement` -> `admit_produced` -> `put_statement_with_origin` (old door) -> `second_signer_voice::outcome_of` | PRODUCER | Covered only for the trust-acceptance use: `ask::produce::accept_root` (HEAD produce.rs:1308); the Server header says it will adopt that. The generic JSON-envelope emit has NO new producer. | READ for 4538-4550; BELIEVED the chain |
| `trust_acceptance_envelope` (6566) | Server prod (mesh_genesis.rs); Server marks DROPPABLE | Build the acceptance-edge envelope (JSON) for a root | D: list_lineage_head_cosigns_for, lookup_family (`acceptance_edge_envelope`, trace only) | none | RETIRE | Replaced by `ask::produce::accept_root`, which takes the head as an argument from the crate. | READ the Engine body; BELIEVED `acceptance_edge_envelope` |
| `register_federation_key` (11444) | Server prod (6 files); Server tests (24 files); Server marks DROPPABLE | Verify and store a JSON-era `SignedKeyRecord` | D: lookup_public_key, key_edition, lookup_family; D write: `put_public_key` (keys projection) | `verify_key_registration` -> `refuse_edition2_signer`; `fold::hold` | RETIRE | The key record is now a statement: `register_self_federation_key` + the door. Server's 24 test files use it as a fixture, so tests need a statement-based fixture first. | READ |
| `owner_of` (11115) | Server prod (compose.rs, via admission::owner_of in 12 files); Server restored (call_routes.rs); Server tests | The owner identity of a node key | D: attestation rows (`AttestationQuery` -> `execute_attestation_query`, `list_composers_referencing_any`), `lookup_public_key`; then persist's kernel adapter `kernel::owner` (the rule is already the crate's) | `fold::hold(OWNER_AMBIGUOUS)` on ambiguity | READ-NEEDS-REPLACEMENT | The rule is already the Kernel's (admission.rs:15533 `kernel_owner_selves`, 15533-15625); only its INPUT is derived: it feeds the Kernel attestation rows, not held statements. `ask::hello::owner_binding_set` (hello.rs:321) returns every held owner binding and says it does not decide which stands. NEW: `ask::reads::owner_of(dir, node_key)` = gather the node's ownership-family rows (`ask::rows::rows_about_in_family`) + present + the crate's owner-seat holders. | READ admission.rs owner_of, owner_of_unmarked, kernel_owner_selves |
| `node_owner_binding` (4998) | Server prod (auth/ownership.rs); Server tests | The owner plus which binding row and its scopes | as `owner_of`, plus `active_identity_for_occurrence` (occurrence read model, D) and attestation rows for scopes | none | READ-NEEDS-REPLACEMENT | Same NEW read, returning the standing binding row id and its scope tokens (today picked by federation tier then newest `asserted_at`, admission.rs:15340). | READ |
| `nodes_stewarded_by` (11090) | Server prod (auth/ownership.rs, peer.rs); Server marks nothing (not on droppable list) | Nodes whose steward is a given person key | D: attestation rows (delegates_to by the steward), `list_identity_occurrences_for` (occurrence model), then `steward_bindings_of` per candidate (lookup_public_key, attestation rows, age band rows) | `fold::reads` | READ-NEEDS-REPLACEMENT | NEW: reverse owner read `ask::reads::nodes_owned_by(dir, person_key)`: candidates from the ownership family rows signed by the person's keys (`ask::seats::person_keys`, uncommitted seats.rs:1544; `ask::rows::rows_by_signer`) then `owner_of` each. The Server's `steward_bindings_of` is separately droppable, but this reaches it. | READ admission.rs 15243-15284; BELIEVED below |
| `steward_bindings_of` (11070) | Server prod (peer.rs); Server marks DROPPABLE | The steward anchors of a key | D: lookup_public_key, attestation rows, age rows, `user_identity_anchors_of`, `agent_owner_anchor` | `fold::reads` | RETIRE | Host waits for nothing named. Note `nodes_stewarded_by` (kept) calls it. | READ admission.rs:15137 |
| `reachable_under_scope` (11312) | Server prod (auth/device_grant.rs, auth/session.rs); Server marks DROPPABLE | Does an issuer reach a target by scoped delegation (depth-bounded walk) | D: attestation rows (delegates_to walk, `DelegationWalkPolicy::MODERATION_DUTY`) | none | RETIRE | Replacement the Server needs for device grant / session is not named in its file. | READ the wrapper; BELIEVED the walk |
| `community_trust_consent_for` (6591) | Server prod (compose.rs, node_key.rs, peer.rs; and the free fn in 3 files); Server marks DROPPABLE | The node's community-trust consent attestation | D: list_composers_referencing_any (attestation rows) | none | RETIRE | | READ the wrapper; BELIEVED the free fn |
| `consent_peers_by_principals` (11126) | Server prod (peer.rs); Server tests; Server marks DROPPABLE | Consent peers of a key, including grants authored by its stewards | D: list_consent_peers, list_live_consent_grants_for (consent tables), `steward_bindings_of`, lookup_public_key | `fold::reads` | RETIRE | | READ consent_by_humans.rs 99-113 |
| `list_attestations` (13167) | Server prod (graph_config.rs); Server marks DROPPABLE | Page through attestation rows with a filter | not a directory method: `ceg::ReadEngine::list_attestations` on the backend reads the attestation table (D) | none | RETIRE | | READ the Engine body; BELIEVED the backend |
| `list_canonical_servers` (12406) | Server prod (accord_provision.rs); Server tests; Server marks DROPPABLE | Key records of canonical serve nodes | backend `canonical_servers_among` -> D: lookup_public_key (keys projection) | none | RETIRE | The seats' dial hints (`canonical_bootstrap_hints`) are the live source for the same question; the Server does not say. | READ the Engine body; BELIEVED the backend |
| `list_canonical_withdrawals` (12443) | Server prod (accord_provision.rs); Server marks DROPPABLE | Canonical-withdrawal records | D: list_canonical_withdrawals | none | RETIRE | | READ |
| `execute_self_roster_due` (11158) | Server prod (compose.rs); Server marks DROPPABLE | Sweep: land roster proposals whose window is due; lapse short counted rows | D: list_open_self_roster_proposals, list_open_edition2_roster_proposals, list_open_cosign_receipts, cosign/settle tables, get_attestation, put_attestation, put_identity_occurrence (writes derived); S: edition2_first_held_us | `occurrence::land_held_bind`, `land_held_eviction`, `fold::lapse_short_counted_rows` | RETIRE | Server header: replaced by `ask::produce` evict/add plus the concluded-roster-change signal (`ask::seats::roster_change`, `occurrence_concluded`; uncommitted seats.rs) and `ask::admit::recheck` (admit.rs:946). | READ self_roster.rs 2133-2155; BELIEVED the rest by trace |
| `self_roster_standing` (11142) | Server prod (add_device.rs, auth/portable_occurrence.rs, self_devices.rs); not droppable | Which devices of an identity stand on its roster, with windows | D: get_attestation, list_composers_referencing_any, list_open_self_roster_proposals, list_open_edition2_roster_proposals, list_settled_edition2_roster_proposals, list_identity_occurrences_active, list_identity_occurrences_by_occurrence_key; S: edition2_rows_naming, edition2_voices | `occurrence::author_voice_keys`, `carried_of_bind`, `proposal_withdrawn`, `proposer_on_roster`, `current_roster_heads` | READ-NEEDS-REPLACEMENT | Partly covered: `ask::seats::person_keys(dir, person)` (seats.rs:1544) gives the person's live keys; `occurrence_concluded` (:1612) gives whether an add counted. The per-device `Standing` record (with `W_SELF_SECS`, `roster_now`) has no equivalent: NEW (BELIEVED). | READ the wrapper; BELIEVED `standing` internals (trace) |
| `rekey_self_occurrence_add` (9341), `rekey_family_member_add` (8992), `seat_community_member` (9164) | Server prod (auth/occurrence.rs, self_rewrap.rs; family_api.rs; room_seat.rs); Server marks all three DROPPABLE; Server test uses `rekey_self_occurrence_add` | When a device or member joins, wrap every existing key of that scope to it (key grants), and report who was excluded | D: active_family_members, lookup_family, lookup_community (to find the members and keys) | `emit_key_grant` -> `key_grant::emit_key_grant_axis_with_local_signer` -> `state_key_grant_row` -> `put_statement_with_origin` (old producer, old door) | PRODUCER | `ask::produce::key_grant` / `key_grants` (HEAD :1050, :1161) build the rows; the member set comes from `ask::seats::wrap_set` (seats.rs:1494). Server header: "REPLACED by ask::produce evict/add". | READ for the wrappers' trace and the engine.rs:9380-9400 tail; BELIEVED the loops |
| `self_at_login` (9439) | Server prod (auth/self_login.rs); Server tests; Server marks DROPPABLE | Compose: bind app and agent occurrences of a user, cascade the Self DEK, partner, delegate, promote, register routes | D writes: attestation_upsert_local, put_transport_destination, list_transport_destinations_for; D reads: get_attestation, lookup_public_key, list_settled_edition2_roster_proposals; S: edition2_statements_about | `state_local_row`, `attestation_emit::produce_row`, `put_statement_with_origin`, `occurrence::state_agent_owner_binding[_by_owner]`, `occurrence::publish_bind`, `current_roster_heads` | RETIRE | 539-line composite of old producers; Server marks droppable. Its pieces map to `ask::produce::key_grant`, owner binding (NONE), route row `publish_bind` (old module; Edge test uses it). | READ the doc and the call lines; BELIEVED the flow |
| `evict_actor` (10447) | Server prod (auth/erasure.rs); not droppable | Erasure of an actor: evict the blobs it holds and emit federation-tier `withdraws` for them | U: BlobStorage (holdings, blob eviction); D: get_attestation; | `evict_actor_of` -> `emit_withdraws_attestation_helper` -> `attestation_emit::emit_statement` (old producer, old door) | PRODUCER + UNRELATED | The withdraws row maps to `ask::produce::content_withdraw` / `content_recant` (HEAD :954, :962); the blob eviction stays as is. | READ the Engine body; BELIEVED `evict_actor_of` |
| `local_identity_aggregate` (10263) | Server prod (compose.rs); Server marks DROPPABLE | Assemble this node's identity aggregate: signer public keys (Ed25519, ML-DSA-65), the backend's content KEM identity, validated transport keys | none (U: `load_or_init_content_kem_identity` on the backend) | none | UNRELATED | Droppable on the Server's list; no replacement named. | READ the Engine body; BELIEVED the backend call |
| `delete_traces_for_agent_id_hash` (2375) | Server prod (federation_admin.rs); Server marks DROPPABLE | DSAR erasure: emit erasure withdraws, then delete the agent's traces | U: backend trace delete; D: get_attestation, list_attestations_referencing (inside `state_erasure_withdraws`) | `state_erasure_withdraws` -> `subject_erasure.rs` `ingest::put_statement` | RETIRE | The trace delete half is UNRELATED storage and stays if any host keeps DSAR; the withdraws half is the old producer. | READ |

### B2. Free functions

Free functions named by the hosts in production (Server section A, Server section B, Edge production). Resolved by `freefns.py` (the definition site is mechanical). The directory reach is the script's (`trace2.py`, depth 3, name-based) cross-checked by my reading where marked READ. "PURE" = the signature takes no directory and reads no store (READ the signature and body head). The Server file lists many more path names than these; those that are types, consts or modules are in table A1, not here.

| Function (definition) | Host | What it does | Directory methods reached | Class | Note | Basis |
|---|---|---|---|---|---|---|
| `ask::route_read::route_of_node`, `nodes_at` (route_read.rs:552, :585) | Edge | A node's route in force; nodes at a destination | S (held rows through `ask::rows`) | ALREADY-NEW | | BELIEVED (new tree; not re-read: another agent owns it) |
| `ask::reads::node_routes_changed_since`, `feed_item` (reads.rs:512, :643) | Edge | Route-change feed; name and class one statement | S | ALREADY-NEW | | BELIEVED |
| `ask::hello::route_admission_set` (hello.rs:200) | Edge | The ordered set a stranger needs to admit a route | S | ALREADY-NEW | | BELIEVED |
| `ask::accord::accord_set` (accord.rs:259) | Edge | The statements a stranger must be handed | S | ALREADY-NEW | | BELIEVED |
| `ask::audience::may_receive` (audience.rs:155) | Edge | May a peer be served a row; `peer` is accepted and unused in this version (doc) | S | ALREADY-NEW | Edge: "who may have a row" | READ the doc line |
| `federation::edition2::receipts::statement_id_of` (receipts.rs:259) | Edge | Statement id from bytes, no verify | none (PURE) | ALREADY-NEW | | READ |
| `ceremony::key_record_draft` (ceremony.rs:165) | Server | A key's own `key:record`, drafted (CC 2.4.1.1) | none found by trace | PRODUCER | `ask::produce` has NONE for a key record; this and `edition2::emit::key_record_statement_draft` are the builders. | READ the doc line; BELIEVED no store read |
| `federation::edition2::produce::composite_public_key` (produce.rs:61) | Server, Server tests, Edge test | The signer's composite public key | none (PURE) | UNRELATED | | READ |
| `federation::self_at_login::check_owner_binding_statement` (self_at_login.rs:243) | Server | Pure self-check of a signed owner binding before submit | none (PURE, doc says "pure: no store") | ALREADY-NEW (pure) | | READ the doc |
| `federation::delegates_to_envelope` (self_at_login.rs:117), `withdraws_attestation_envelope` (replication/mod.rs:160), `EmitAttestationInput::with_envelope` (types.rs:2232) | Server (drive.rs, device_grant.rs, test_bless.rs and others) | Build JSON-era attestation envelopes | none (PURE) | PRODUCER (old shape: JSON envelope, not a statement) | These feed `emit_attestation_self`; replaced with `ask::produce::*` rows, none of which takes a JSON envelope. | READ the docs; BELIEVED pure |
| `federation::admission::bind_subject_into_envelope` (admission.rs:17153), `envelope_dimension` (:2302), `is_owner_binding_envelope` (:2420), `scopes_are_infra_only` (:10924), `check_session_lease_bound` (:4621), `truncate_to_substrate_resolution` (:9376) | Server | Envelope helpers (stamp subject, read dimension, classify, scope check, lease bound, instant rounding) | none (PURE; `bind_subject_into_envelope` is the producing half of the subject binding) | UNRELATED (envelope helpers) | These exist for the JSON envelope shape; if the Server stops emitting JSON envelopes they go. | READ the docs and signatures |
| `federation::admission::owner_of` (admission.rs:15969) | Server (12 files), Server B | Owner of a node | D: attestation rows, `lookup_public_key`; then Kernel owner rule over those rows | READ-NEEDS-REPLACEMENT | Same NEW read as `Engine::owner_of`. | READ |
| `federation::admission::nodes_owned_by` (admission.rs:16115) | Server (file_custody.rs, self_rewrap.rs, auth/ownership.rs) | Reverse owner walk: nodes a person owns (for Edge's send-set, #764) | D: `list_identity_occurrences_for`, `list_composers_referencing_any`, `lookup_public_key` | READ-NEEDS-REPLACEMENT | Same NEW reverse owner read as `Engine::nodes_stewarded_by`. | READ the doc; BELIEVED the reach by trace |
| `federation::admission::has_accord_conferred_role` (admission.rs:18056) | Server (compose_policy.rs) | Self-authenticating effective-role read | D: `lookup_public_key`, `lookup_role_withdrawal` | READ-NEEDS-REPLACEMENT | The role comes from the keys projection plus role-withdrawal rows. NEW: a role read over held rows (accord conferral rows; `present::standing`). | READ the doc; BELIEVED the reach |
| `federation::admission::check_withdraws_admission_as_admitted` (admission.rs:13337) | Server (drive.rs) | Read-time re-derivation of a stored `withdraws` | D: `withdraws_admission_depth`, `get_attestation`, `lookup_community`, `cosign_alias`; S: `edition2_voices` | READ-NEEDS-REPLACEMENT | Reads a STORED attestation row. NEW: `ask::reads::withdraws_admitted(dir, row)` over held rows. Server error `WithdrawsNotAdmitted` pairs with it. | READ the doc; BELIEVED the reach |
| `federation::community_trust_consent::community_trust_consent_for` (community_trust_consent.rs:286) | Server (3 files) | Standing capture grant for a node | D: `list_composers_referencing_any` | RETIRE (Server droppable via the Engine method) | | READ the doc |
| `federation::consent_by_humans::for_key_id_of` (consent_by_humans.rs:34) | Server (node_key.rs, peer.rs) | Read `for_key_id` out of a consent envelope | none (PURE) | UNRELATED | | READ |
| `federation::consent_grammar::{parse_grant_payload, covers, consent_grammar_sha256}` (consent_grammar.rs:455, :594, :737) | Server (peer.rs, conformance.rs) | Strict parse of a `consent:replication:v1` grant, prefix cover, grammar hash | none (PURE) | UNRELATED | The hash is a conformance pin (`CONSENT_GRAMMAR_HASH`). | READ |
| `federation::envelope::envelope_vocabulary_sha256`, `transform::transform_algebra_sha256`, `trace_summary_contract::extraction_manifest_sha256` | Server (conformance.rs) | Contract hashes | none (PURE) | UNRELATED | Conformance pins; whether they survive the cut is the Server's call. | READ |
| `federation::envelope::EnvelopeCore::from_value`, `envelope::paths::*` | Server (attest.rs, auth/attestation.rs) | Parse a JSON envelope; path constants | none (PURE) | UNRELATED (JSON envelope vocabulary) | | READ |
| `federation::effective_roster` (federation/mod.rs:3437) | Server (contacts_chat.rs) | The roster a read-time gate judges: the fold when the room is stored, else the record's members | D: `active_community_members` | READ-NEEDS-REPLACEMENT | `ask::seats::wrap_set` / `concluded_room` (uncommitted seats.rs:1378, :1494) give the room's roster from held rows. | READ the doc; BELIEVED the reach |
| `federation::precedence::{precedence_winner, retired_ids}` (precedence.rs:127, :345) | Server (compose_policy.rs, mesh_genesis.rs) | The §6.1 precedence winner; the consolidated retraction fold over a slice of attestation rows | none (take rows as arguments) | READ-NEEDS-REPLACEMENT (the input rows are derived attestation rows) | NEW: retraction and precedence answers from the crate over held rows, not persist's own fold (#686 folded five folds into this one). | READ the docs |
| `federation::register::fold_key_statement_standing` (register.rs:2137) | Server (key_standing.rs) | Fold a key's standing from a revocations slice | none (takes `Revocation` rows) | READ-NEEDS-REPLACEMENT (the input is the `federation_revocations` projection) | NEW: key standing at an instant via `ask::route_read::key_state_of` (route_read.rs:202; exists, route-scoped) or the crate's `key_end`. | READ the signature |
| `federation::self_roster::{roster_now, self_of_at}` (self_roster.rs:297, :649) | Server (add_device.rs, self_devices.rs, auth/verify.rs, claim_remote.rs, device_release.rs, owner_requests.rs) | The live roster of an identity now; the self a key signs as at an instant | D: `list_identity_occurrences_active`, `list_identity_occurrence_history_by_occurrence`, `list_identity_occurrences_by_occurrence_key`, `list_identity_occurrence_revocations_for`, `lookup_public_key`, `get_attestation` | READ-NEEDS-REPLACEMENT | `ask::seats::person_keys` (seats.rs:1544) and `person_at` (:1562) are the crate's answers for "the person's keys" and "the person key X is at row R". `self_of_at` maps to `person_at`. `roster_now` (with the activity window) has no equivalent: NEW (BELIEVED). | READ the docs; BELIEVED the reach |
| `federation::trust_root::{trust_root_valid, trusted_roots_of}` (trust_root.rs:1505, :1113) | Server (mesh_genesis.rs, owner_requests.rs, test_bless.rs) | Trust-root graph predicate; the roots a node has a live edge to | D: `list_composers_referencing_any`, `list_attestations_referencing`, `lookup_community`, `lookup_family`, `active_family_members`, `lookup_public_key`, `get_active_halt`, `trust_direction_held_among`; U: `hardware_attestation_policy` | READ-NEEDS-REPLACEMENT | Root standing is the crate's (`present::root`, `ask::route_read` reads the bundle in force); NEW: public read for "roots a node accepted" and "is this root valid" over held acceptance edges (`present::standing`). | READ the docs; BELIEVED the reach |
| `federation::key_plane::occurrence_row` (key_plane.rs:1788) | Server (self_devices.rs) | The `identity:occurrence:v1` row of a signed occurrence (pure, no gate) | none (PURE) | PRODUCER (old shape) | Route/occurrence statements: `publish_bind` (Edge test; old module). | READ the doc |
| `federation::types::{attestation_tier, attestation_type, cohort_scope, delegation_scope, identity_type, device_class, owner_binding}` constants and `identity_type::parse_set`, `set_contains`, `cohort_scope::is_valid` | Server | Vocabulary constants and set helpers | none (PURE) | UNRELATED (vocabulary) | Used for JSON-era rows. | READ the signatures |
| `scope::build_caller_admission` (scope/admission.rs:132) | Server (contacts_chat.rs, graph_config.rs) | A caller's admission scope from its membership | D: `list_communities_for_member_active`, `list_families_for_member_active`, `list_identity_occurrence_revocations_for`, `lookup_identity_for_occurrence` | READ-NEEDS-REPLACEMENT | NEW: the caller's rooms from held rows (`ask::seats::concluded_room` per room, or a person-to-rooms read; BELIEVED none exists). | READ the signature; BELIEVED the reach |
| `observe::{snapshot, caller_scope, validate_caller_label}`, `TelemetrySnapshot` | Server (diag.rs, workload.rs) | Telemetry counters; credit reads to a caller | none | UNRELATED | | READ the docs |
| `pipeline::scrub::scrub_trace`, `scrub::{NullScrubber}` | Server (scrub.rs) | Scrub a trace | none | UNRELATED | | READ the doc |
| `verify::canonical::ceg_produce_canonicalize` | Server (6 files) | Canonicalize a payload to sign/emit | none | UNRELATED | | READ the doc |
| `signing::LocalSigner::{from_parts, from_hardware_parts}` | Server | Build the composite signer | none | UNRELATED | | READ the doc |
| `encrypted_kv::XChaChaKvStore::{open, open_in_memory}`, `store::SqliteBackend::open_in_memory`, `store::{PostgresBackend, SqliteBackend}` | Server, Edge | Open the sealed key-value store; open backends | U | UNRELATED | | READ the docs |
| `service_token_revocation::*`, `wa_cert::*` | Server (auth/store.rs, api_keys.rs, bootstrap.rs, oauth.rs, session.rs, roles.rs) | The Server's own wa_cert and token-revocation stores, built on the persist backend | U (own tables) | UNRELATED | Cargo features `cirislens_wa_cert`, `cirislens_service_token_revocation`. | READ the paths; BELIEVED the tables are not rows |

### B3. Appendix: the script trace (name-based, bodies scanned up to 3 hops from the root), for cross-checking B1 and B2

Class `OLD` = old-door or old-producer names seen on the way (`ingest::`, `attestation_emit::`, `fold::`, `typed::`, `occurrence::`, `put_statement*`, `put_admitted_row*`, `state_*`). Empty = nothing found, which does NOT mean the method reads nothing (see the limit in D).

| Root | S | D | U | OLD |
|---|---|---|---|---|
| `accord_set@src/ask/accord.rs` | edition2_first_held_us, edition2_objects, edition2_voices | - | - | - |
| `apply_replicated_statement` | - | replicated_statement_door | - | ingest::apply_replicated_statement |
| `build_caller_admission@src/scope/admission.rs` | - | list_communities_for_member_active, list_families_for_member_active, list_identity_occurrence_revocations_for, lookup_identity_for_occurrence | - | fold::hold |
| `canonical_bootstrap_hints` | edition2_objects, edition2_voices | - | - | fold::why_held, ingest::is_key_record, ingest::statement_kid |
| `check_withdraws_admission_as_admitted@src/federation/admission.rs` | edition2_voices | active_community_members, active_family_members, cosign_alias, get_attestation, lookup_community, lookup_family, lookup_public_key, withdraws_admission_depth | as_dyn_directory | fold::hold, fold::hold_refusal, fold::in_attempt, fold::reads, key_grant::is_key_grant_row, key_grant::is_retired_key_grant_set_type |
| `community_trust_consent_for@src/federation/community_trust_consent.rs` | - | list_composers_referencing_any | - | - |
| `consent_peers_by_principals` | - | list_consent_peers, list_live_consent_grants_for, lookup_public_key | - | fold::reads |
| `delete_traces_for_agent_id_hash` | - | - | - | state_erasure_withdraws |
| `edition2_held_reason` | edition2_voices | fold_held, fold_state | - | fold::why_held_listed |
| `effective_roster@src/federation/mod.rs` | - | active_community_members | - | - |
| `emit_attestation_self` | - | get_attestation | - | attestation_emit::emit_statement, ingest::put_statement_with_origin, second_signer_voice::outcome_of, state_end_head, state_head |
| `execute_self_roster_due` | - | get_attestation, list_composers_referencing_any, list_identity_occurrence_revocations_for, list_open_edition2_roster_proposals, list_open_self_roster_proposals, put_attestation, put_identity_occurrence, put_identity_occurrence_edition2, put_identity_occurrence_revocation_edition2, settle_edition2_roster_proposal, settle_self_roster_proposal | - | fold::why_held, occurrence::author_voice_keys, occurrence::carried_of_bind, occurrence::land_held_bind, occurrence::land_held_eviction, occurrence::proposal_withdrawn, occurrence::proposer_on_roster, typed::occurrence_revocation_of |
| `has_accord_conferred_role@src/federation/admission.rs` | edition2_objects, edition2_voices | lookup_public_key, lookup_role_withdrawal | - | fold::why_held, ingest::is_key_record, ingest::statement_kid |
| `list_canonical_withdrawals` | - | list_canonical_withdrawals | - | - |
| `may_receive@src/ask/audience.rs` | edition2_first_held_us, edition2_voices | - | - | - |
| `node_owner_binding` | - | active_identity_for_occurrence, list_composers_referencing_any, lookup_public_key | - | fold::hold |
| `node_routes_changed_since@src/ask/reads.rs` | edition2_first_held_us, edition2_statements_since, edition2_voices | - | - | - |
| `nodes_at@src/ask/route_read.rs` | edition2_first_held_us, edition2_objects, edition2_rows_naming, edition2_statements_about, edition2_voices | - | - | - |
| `nodes_owned_by@src/federation/admission.rs` | - | list_composers_referencing_any, list_identity_occurrence_history_by_occurrence, list_identity_occurrences_by_occurrence_key, list_identity_occurrences_for, lookup_public_key | - | fold::reads |
| `nodes_stewarded_by` | - | list_identity_occurrences_for, lookup_public_key | - | fold::reads |
| `owner_binding_draft` | edition2_voices | - | - | second_signer_voice::held_statement, state_end_head, state_head, typed::is_floor_family, typed::is_trust_family |
| `owner_of` | - | list_composers_referencing_any, lookup_public_key | - | fold::hold, fold::reads |
| `owner_of@src/federation/admission.rs` | - | list_composers_referencing_any, list_identity_occurrence_history_by_occurrence, list_identity_occurrences_by_occurrence_key, lookup_public_key | - | fold::hold, fold::reads |
| `put_edition2_statement` | edition2_statements_about | lookup_public_key | - | fold::after_statement, group::group_plane_of, group::refuse_accord_group_statement, ingest::put_statement, occurrence::occurrence_seats_for, occurrence::statement_iss, put_admitted_row, put_admitted_row_body, put_statement_with_origin, typed::family_context, typed::never_replaced |
| `put_genesis_bundle` | edition2_objects, edition2_voices, put_edition2_genesis | fold_held, list_identity_occurrences_by_occurrence_key | - | fold::arriving, fold::record, fold::refold_touched_excluding, fold::touches, fold::why_held, ingest::held_keys_for_kid, ingest::is_key_record, ingest::statement_kid, occurrence::read_payload, projection::projection_set |
| `register_federation_key` | - | key_edition, lookup_family, lookup_public_key, put_public_key | - | fold::hold, fold::reads, projection::refuse_edition2_signer |
| `register_self_federation_key` | edition2_objects, edition2_rows_naming, edition2_statements_about, edition2_voices, put_edition2_statement | drop_held_row, fold_held, fold_state, get_attestation, list_composers_referencing_any, lookup_public_key, put_fold_reason | node_key_id, withdrawn_bytes_evictor | fold::after_statement, fold::arriving, fold::attempt, fold::enforce_final_plane, fold::hold, fold::is_held_back, fold::isolated, fold::never_retracts, fold::plane_for, fold::reads, fold::record, fold::record_pending, group::group_plane_of, group::refuse_accord_group_statement, ingest::held_keys_for_ |
| `rekey_family_member_add` | - | - | - | fold::after_statement, ingest::put_statement_with_origin, put_admitted_row, state_head, state_key_grant_row, typed::family_context, typed::key_grant_payload |
| `rekey_self_occurrence_add` | - | - | - | fold::after_statement, ingest::put_statement_with_origin, put_admitted_row, state_head, state_key_grant_row, typed::family_context, typed::key_grant_payload |
| `roster_now@src/federation/self_roster.rs` | edition2_statements_about | edition2_roster_proposal, get_attestation, list_identity_occurrences_active, list_settled_self_roster_proposals, lookup_public_key | - | occurrence::carried_of_bind |
| `route_admission_set@src/ask/hello.rs` | edition2_first_held_us, edition2_objects, edition2_rows_naming, edition2_statements_about, edition2_voices | - | - | - |
| `route_of_node@src/ask/route_read.rs` | edition2_first_held_us, edition2_objects, edition2_rows_naming, edition2_statements_about, edition2_voices | - | - | - |
| `seat_community_member` | - | - | - | fold::after_statement, ingest::put_statement_with_origin, put_admitted_row, state_head, state_key_grant_row, typed::family_context, typed::key_grant_payload |
| `self_at_login` | edition2_objects, edition2_rows_naming, edition2_statements_about, edition2_voices, put_edition2_statement | attestation_upsert_local, drop_held_row, fold_state, get_attestation, list_composers_referencing_any, list_settled_edition2_roster_proposals, list_transport_destinations_for, lookup_community, lookup_family, lookup_public_key, put_fold_reason, put_transport_destination | node_key_id, withdrawn_bytes_evictor | attestation_emit::emit_statement, attestation_emit::produce_row, fold::after_statement, fold::arriving, fold::attempt, fold::enforce_final_plane, fold::hold, fold::is_held_back, fold::isolated, fold::never_retracts, fold::plane_for, fold::reads, fold::record, fold::record_pending, fold::why_held_lis |
| `self_of_at@src/federation/self_roster.rs` | - | list_identity_occurrence_history_by_occurrence, list_identity_occurrence_revocations_for, list_identity_occurrences_by_occurrence_key, lookup_public_key | - | - |
| `self_roster_standing` | edition2_rows_naming, edition2_voices | get_attestation, list_composers_referencing_any, list_identity_occurrences_active, list_identity_occurrences_by_occurrence_key, list_open_edition2_roster_proposals, list_open_self_roster_proposals, list_settled_edition2_roster_proposals | - | fold::reads, ingest::kid_of_identity_ref, occurrence::author_voice_keys, occurrence::carried_of_bind, occurrence::current_roster_heads, occurrence::proposal_withdrawn, occurrence::proposer_on_roster |
| `steward_bindings_of` | - | list_identity_occurrences_active, list_identity_occurrences_by_occurrence_key, lookup_public_key | - | fold::reads |
| `submit_owner_binding` | edition2_rows_naming, edition2_statements_about, edition2_voices | lookup_public_key, submit_voice | - | fold::is_held_back, ingest::held_keys_for, ingest::put_statement, occurrence::occurrence_seats_for, put_statement, put_statement_with_origin, second_signer_voice::voice_held_row |
| `trust_acceptance_envelope` | - | list_lineage_head_cosigns_for, lookup_family | - | - |
| `trust_root_valid@src/federation/trust_root.rs` | - | active_family_members, get_active_halt, get_attestation, list_attestations_referencing, list_composers_referencing_any, lookup_community, lookup_family, lookup_public_key, trust_direction_held_among, trust_root_standing_cache | hardware_attestation_policy | fold::reads |
| `trusted_roots_of@src/federation/trust_root.rs` | - | get_attestation, list_attestations_referencing, list_composers_referencing_any, trust_direction_held_among | - | - |

### B4. The Agent's 98 production Python methods, classified (same scheme as B1)

How: each name is looked up in the `#[pymethods]` blocks of `src/ffi/pyo3.rs` (`agent_py.py`, line numbers in the table in A) and its body read by script for crate paths and directory calls; the UNRELATED ones I confirmed from the backend type each body constructs (every one builds its own `<Thing>Backend::new(..)` on the shared pool and calls it: that is the one-line confirmation). Two Engine-method classes beyond B1's: WRITES DERIVED / READS DERIVED (a Python verb that reads or writes a derived table and has no Engine method of its own) and GONE AT HEAD (no such `fn` in pyo3.rs at HEAD; the Agent will fail or fall back).

| Python method (pyo3.rs line) | Class | What it reaches (body) | Note | Basis |
|---|---|---|---|---|
| `attestation_insert_local` (8483) | WRITES DERIVED | same, insert form (`attestation_insert_local`) | same | READ body |
| `attestation_upsert_local` (8474) | WRITES DERIVED | `local_attestation_write` -> backend `attestation_upsert_local` (the attestation row table, local tier); no statement is made | RETIRE-class: writes a derived row the new design does not store | READ body |
| `audit_canonicalize_for_hash` (22909) | UNRELATED | pure canonicalization (`audit::verify::canonical_bytes_for_entry`) | - | READ body |
| `audit_canonicalize_for_signing` (-) | GONE AT HEAD | no such method; `audit_signing_preimage` exists (BELIEVED the replacement; Agent's own droppable list says use Verify's `jcs_canonicalize`) | - | READ (grep of the file) |
| `audit_list_entries` (23038) | UNRELATED | the hash-chained audit log (`audit::sqlite` / `audit::verify`) | - | READ body |
| `audit_record_entry` (23002) | UNRELATED | the hash-chained audit log (`audit::sqlite` / `audit::verify`) | - | READ body |
| `audit_verify_all_chains` (23144) | UNRELATED | the hash-chained audit log (`audit::sqlite` / `audit::verify`) | - | READ body |
| `audit_verify_chain` (23094) | UNRELATED | the hash-chained audit log (`audit::sqlite` / `audit::verify`) | - | READ body |
| `canonical_bootstrap_hints` (8145) | READ-NEEDS-REPLACEMENT | `edition2::genesis::genesis_in_force` -> `bootstrap_hints` (statement store + fold state) | same NEW genesis-in-force read as B1 | READ body |
| `ceremony_record` (28056) | UNRELATED | the creation-ceremonies table (`creation_ceremonies::sqlite`) | - | READ body |
| `cirisgraph_count_edges` (22807) | UNRELATED | the graph tables (`graph::sqlite::SqliteGraphBackend`) | - | READ body |
| `cirisgraph_count_nodes` (22771) | UNRELATED | the graph tables (`graph::sqlite::SqliteGraphBackend`) | - | READ body |
| `cirisgraph_count_nodes_by_type` (22844) | UNRELATED | the graph tables (`graph::sqlite::SqliteGraphBackend`) | - | READ body |
| `cirisgraph_delete_node` (22506) | UNRELATED | the graph tables (`graph::sqlite::SqliteGraphBackend`) | - | READ body |
| `cirisgraph_get_edges_for_node` (22605) | UNRELATED | the graph tables (`graph::sqlite::SqliteGraphBackend`) | - | READ body |
| `cirisgraph_get_node` (22549) | UNRELATED | the graph tables (`graph::sqlite::SqliteGraphBackend`) | - | READ body |
| `cirisgraph_query_nodes` (22715) | UNRELATED | the graph tables (`graph::sqlite::SqliteGraphBackend`) | - | READ body |
| `cirisgraph_upsert_edge` (22465) | UNRELATED | the graph tables (`graph::sqlite::SqliteGraphBackend`) | - | READ body |
| `cirisgraph_upsert_node` (22419) | UNRELATED | the graph tables (`graph::sqlite::SqliteGraphBackend`) | - | READ body |
| `close` (2755) | UNRELATED | engine teardown (`ffi::teardown::retire_payload`) | - | READ body |
| `community_trust_consent_json` (15242) | READS DERIVED | `community_trust_consent_for` (attestation rows via `list_composers_referencing_any`) | Server marks droppable | READ body |
| `consent_peers_by_principals` (24498) | READS DERIVED | `Engine::consent_peers_by_principals` (consent tables, attestation rows, steward bindings) | Server marks droppable | READ body |
| `correlation_get` (26960) | UNRELATED | the correlations table (`correlations::sqlite`) | - | READ body |
| `correlation_query` (27072) | UNRELATED | the correlations table (`correlations::sqlite`) | - | READ body |
| `correlation_record` (26916) | UNRELATED | the correlations table (`correlations::sqlite`) | - | READ body |
| `correlation_update_status` (27014) | UNRELATED | the correlations table (`correlations::sqlite`) | - | READ body |
| `deferral_get` (27698) | UNRELATED | the deferral reports table (`deferral_reports::sqlite`) | - | READ body |
| `deferral_record` (27653) | UNRELATED | the deferral reports table (`deferral_reports::sqlite`) | - | READ body |
| `describe_crossing` (8589) | READS DERIVED | `federation::crossing::describe` + directory `get_attestation` | audience change preview | READ the head of the body; BELIEVED the callee |
| `enter_mesh` (8518) | WRITES DERIVED + OLD PRODUCER | directory `enter_mesh`: crosses a local attestation row to the federation tier and signs it (crossing.rs; the switch map lists `crossing.rs:1784` among callers of the old door) | BELIEVED: the old door | READ the head of the body; BELIEVED the callee |
| `incident_list` (26215) | UNRELATED | the incidents table (`incident::sqlite`) | - | READ body |
| `incident_record` (26142) | UNRELATED | the incidents table (`incident::sqlite`) | - | READ body |
| `list_attestations` (19855) | READS DERIVED | `ceg::ReadEngine::list_attestations` over the attestation table | Server also marks droppable | READ body |
| `list_canonical_servers` (8107) | READS DERIVED | backend `list_canonical_servers` (keys projection filtered) | Server marks droppable | READ body |
| `list_consent_peers` (9391) | READS DERIVED | directory `list_consent_peers` (consent tables) | Agent: fallback only; droppable | READ body |
| `list_scores` (19928) | READS DERIVED | directory `list_scores` (attestation rows of type `scores`) | feeds my_data export | READ body |
| `local_derived_key_id` (4888) | UNRELATED | the local signer's key material (`self.local_signer`; no store read) | - | READ body |
| `local_identity_aggregate` (5230) | UNRELATED | signer public keys plus the backend's content KEM identity (same as `Engine::local_identity_aggregate`); no directory read | Server also marks droppable | READ body |
| `local_key_id` (4849) | UNRELATED | the local signer's key material (`self.local_signer`; no store read) | - | READ body |
| `local_pqc_public_key_b64` (5162) | UNRELATED | the local signer's key material (`self.local_signer`; no store read) | - | READ body |
| `local_pqc_sign` (-) | GONE AT HEAD | removed in v62 (pyo3.rs:833: 'the lone-half verbs `sign`, `local_sign` and `local_pqc_sign` are removed'); replaced by `sign_composite(domain, message)` | Agent calls it at substrate_signing.py:67-68 | READ (grep of the file) |
| `local_public_key_b64` (4813) | UNRELATED | the local signer's key material (`self.local_signer`; no store read) | - | READ body |
| `local_sign` (-) | GONE AT HEAD | removed in v62 (pyo3.rs:833: 'the lone-half verbs `sign`, `local_sign` and `local_pqc_sign` are removed'); replaced by `sign_composite(domain, message)` | Agent calls it at substrate_signing.py:67-68 | READ (grep of the file) |
| `local_sign_hybrid` (-) | GONE AT HEAD | no such method; `sign_composite` is the v62 verb (BELIEVED the replacement) | Agent calls it at substrate_signing.py:57-58 (getattr) | READ (grep of the file) |
| `lookup_public_key` (8288) | READS DERIVED | directory `lookup_public_key` (the keys projection `federation_keys`) | 122 call sites inside persist; the projection is not written by the new door | READ body |
| `maintain` (30515) | UNRELATED | the maintenance tables (`maintenance::{sqlite,postgres}`) | - | READ body |
| `maintenance_prune_audit_chain` (30396) | UNRELATED | the maintenance tables (`maintenance::{sqlite,postgres}`) | - | READ body |
| `owner_of_json` (24840) | READ-NEEDS-REPLACEMENT | `federation::admission::owner_of` (attestation rows into the Kernel owner rule) | same NEW owner read as B1 | READ body |
| `register_public_key` (5600) | WRITES DERIVED | `register_accord_public_key` (verifies, then writes the keys projection) | BELIEVED from the first lines; same projection as `Engine::register_federation_key`, which the Server marks droppable | READ the head of the body; BELIEVED the callee |
| `register_self_federation_key` (8243) | PRODUCER | `Engine::register_self_federation_key` via `shared_view` (builds, signs and puts the node's `key:record` through `put_statement_with_origin`) | no `ask::produce` equivalent | READ body |
| `resolve_scoped_consent` (-) | GONE AT HEAD | no such method (also absent from the 0.5.254 wheel; the Agent probes it with getattr and falls back) | - | READ (grep of the file) |
| `resolve_scoped_consent_by_principals` (24595) | READS DERIVED | `resolve_scoped_consent_by_principals` (consent fold over attestation rows) | not in the Server's list | READ body |
| `run_legacy_graph_migration` (30239) | UNRELATED | the legacy SQLite-to-persist graph migration (`legacy_migration::sqlite`) | - | READ body |
| `secrets_decapsulate` (21344) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_decrypt` (21431) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_encrypt` (21396) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_forget_secret` (21124) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_get_filter_config` (21467) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_get_service_stats` (21557) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_list_stored` (21075) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_migrate_to_hardware_key` (21822) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_process_incoming_text` (21196) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_recall_secret` (21018) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_reencrypt_all` (21679) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_rotate_master_key` (21730) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_store_detected_secret` (21289) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_test_encryption` (21786) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `secrets_update_filter_config` (21508) | UNRELATED | the secrets table (`secrets::sqlite::SqliteSecretsBackend`) | - | READ body |
| `service_token_revocation_check` (29858) | UNRELATED | the token revocation table (`service_token_revocation::sqlite`) | - | READ body |
| `service_token_revocation_list` (29809) | UNRELATED | the token revocation table (`service_token_revocation::sqlite`) | - | READ body |
| `service_token_revocation_record` (29761) | UNRELATED | the token revocation table (`service_token_revocation::sqlite`) | - | READ body |
| `task_delete` (26578) | UNRELATED | the tasks table (`tasks::sqlite`) | - | READ body |
| `task_get` (26374) | UNRELATED | the tasks table (`tasks::sqlite`) | - | READ body |
| `task_list` (26421) | UNRELATED | the tasks table (`tasks::sqlite`) | - | READ body |
| `task_try_claim_shared` (26531) | UNRELATED | the tasks table (`tasks::sqlite`) | - | READ body |
| `task_update_status` (26479) | UNRELATED | the tasks table (`tasks::sqlite`) | - | READ body |
| `task_upsert` (26331) | UNRELATED | the tasks table (`tasks::sqlite`) | - | READ body |
| `thought_delete` (26824) | UNRELATED | the thoughts table (`thoughts::sqlite`) | - | READ body |
| `thought_get` (26660) | UNRELATED | the thoughts table (`thoughts::sqlite`) | - | READ body |
| `thought_get_descendants` (26862) | UNRELATED | the thoughts table (`thoughts::sqlite`) | - | READ body |
| `thought_list` (26708) | UNRELATED | the thoughts table (`thoughts::sqlite`) | - | READ body |
| `thought_update_status` (26767) | UNRELATED | the thoughts table (`thoughts::sqlite`) | - | READ body |
| `thought_upsert` (26623) | UNRELATED | the thoughts table (`thoughts::sqlite`) | - | READ body |
| `ticket_get` (27383) | UNRELATED | the tickets table (`tickets::sqlite`) | - | READ body |
| `ticket_list` (27435) | UNRELATED | the tickets table (`tickets::sqlite`) | - | READ body |
| `ticket_update_status` (27562) | UNRELATED | the tickets table (`tickets::sqlite`) | - | READ body |
| `ticket_upsert` (27348) | UNRELATED | the tickets table (`tickets::sqlite`) | - | READ body |
| `tsdb_prune_summaries` (25765) | UNRELATED | the telemetry summaries (`telemetry::sqlite`) | - | READ body |
| `tsdb_query_summary_nodes` (26017) | UNRELATED | the telemetry summaries (`telemetry::sqlite`) | - | READ body |
| `verify_hybrid` (-) | GONE AT HEAD | no such method in pyo3.rs (Server's file also lists `verify_hybrid` as PLACEHOLDER); `verify_composite_via_directory` exists (BELIEVED the replacement) | Agent: substrate_signing.py:120-123 | READ (grep of the file) |
| `wa_cert_get` (29455) | UNRELATED | the Agent's wa_cert table (`wa_cert::sqlite`) | - | READ body |
| `wa_cert_get_by_kid` (29504) | UNRELATED | the Agent's wa_cert table (`wa_cert::sqlite`) | - | READ body |
| `wa_cert_get_by_oauth` (29554) | UNRELATED | the Agent's wa_cert table (`wa_cert::sqlite`) | - | READ body |
| `wa_cert_list_by_role` (29611) | UNRELATED | the Agent's wa_cert table (`wa_cert::sqlite`) | - | READ body |
| `wa_cert_set_active` (29658) | UNRELATED | the Agent's wa_cert table (`wa_cert::sqlite`) | - | READ body |
| `wa_cert_update_last_login` (29695) | UNRELATED | the Agent's wa_cert table (`wa_cert::sqlite`) | - | READ body |
| `wa_cert_upsert` (29418) | UNRELATED | the Agent's wa_cert table (`wa_cert::sqlite`) | - | READ body |
| `widen_audience` (8552) | WRITES DERIVED + OLD PRODUCER | directory `widen_audience`: re-states a row with a wider audience (`widen_by_restatement` -> `put_statement_with_origin`) | BELIEVED: the old door | READ the head of the body; BELIEVED the callee |

Totals by class: UNRELATED 75, READS DERIVED 9, GONE AT HEAD 6, WRITES DERIVED 3, READ-NEEDS-REPLACEMENT 2, WRITES DERIVED + OLD PRODUCER 2, PRODUCER 1 (of 98).

**Flagged (reach a DERIVED TABLE, the OLD door or old producers, or are gone):** `attestation_insert_local`, `attestation_upsert_local`, `audit_canonicalize_for_signing`, `canonical_bootstrap_hints`, `community_trust_consent_json`, `consent_peers_by_principals`, `describe_crossing`, `enter_mesh`, `list_attestations`, `list_canonical_servers`, `list_consent_peers`, `list_scores`, `local_pqc_sign`, `local_sign`, `local_sign_hybrid`, `lookup_public_key`, `owner_of_json`, `register_public_key`, `register_self_federation_key`, `resolve_scoped_consent`, `resolve_scoped_consent_by_principals`, `verify_hybrid`, `widen_audience`.

## C. DELETE CANDIDATES

`Engine` has 300 `pub`/`pub(crate)` methods across the three `impl Engine` blocks (src/engine.rs: 286, src/federation/goal.rs: 4, src/cirisnode/rows.rs: 10). Kept by the hosts in production: 45. Kept only by host tests: 20. NOT named by either host: 235. Grouping below is a guess from the NAME alone (first matching rule wins; rules are in `build_doc2.py`); it is not a classification of what the method does.

Caveat that matters: 'not named by a host' is not 'safe to delete'. Several kept methods call these internally (for example `emit_attestation` is called by the kept `emit_attestation_self`; `state_erasure_withdraws` by the kept `delete_traces_for_agent_id_hash`; `emit_key_grant` by the three kept `rekey_*`/`seat_*`). Those become deletable only when their kept callers are replaced. `pub` is also reached by persist's own tests, the PyO3 and capsule surfaces, and the in-tree `server` module; I did not count those.

| Area (guess from name) | Count | Names |
|---|---|---|
| blobs, streams, chunks, DAG, custody, sealed manifests | 45 | `abandon_stream`, `adopt_sealed_blob`, `adopt_sealed_chunk`, `adopt_sealed_chunks`, `adopt_sealed_manifest_child`, `backfill_dag_chunk_links`, `blob_custody`, `chunks_of_manifest`, `custody_view`, `dag_contains_chunk`, `durability_deficit`, `evict_blob`, `federation_blob_bytes`, `finalize_blob_chunks_signing`, `get_blob_for_viewer`, `get_scope_blob`, `list_held_by`, `open_descriptor_for_blob`, `open_encrypted_kv`, `open_mls_state_with`, `open_sealed_manifest_as`, `open_sealed_manifest_page_as`, `promote_adopted_manifest_to_dag`, `purge_evict_blob`, `put_blob_chunk_scoped`, `put_blob_chunks_signing`, `put_blob_encrypted_community`, `put_blob_encrypted_self_family`, `put_blob_signing`, `put_custody_ack`, `put_plaintext_dag_chunk`, `put_scope_blob`, `read_blob_as`, `read_blob_for_community_viewer`, `read_blob_range_as`, `read_stream_chunk_as`, `register_stream_epoch_dek`, `seal_descriptor_for_blob`, `seal_stream_scoped`, `sealed_dag_readiness`, `serve_blob_range_to_peer`, `serve_blob_to_peer`, `sign_stream_sth`, `store_plaintext_local`, `stream_chunks` |
| goals, cirisnode, blackhole, detection, audit, quarantine, dial hints | 27 | `amend_goal`, `blackhole_list`, `blackhole_record_hit`, `blackhole_remove`, `blackhole_rules`, `blackhole_upsert`, `cirisnode_cast_vote`, `cirisnode_put_contribution`, `cirisnode_put_moderation_event`, `cirisnode_put_reconsideration_attestation`, `cirisnode_put_reconsideration_request`, `cirisnode_put_slashing_attestation`, `cirisnode_rehome_ledgers`, `cirisnode_update_credits_ledger`, `cirisnode_update_expertise_ledger`, `dial_hints_for`, `get_detection_events`, `get_edge_detection_events`, `list_dial_hints`, `put_goal`, `recant_goal`, `record_dial_hints`, `record_quarantine_marker`, `remove_dial_hints`, `resolve_mesh_config`, `retire_goal`, `subscribe_detection_events` |
| constructors, config, telemetry, caches | 25 | `admission_cache_stats`, `cache_stats`, `current_disk_pressure`, `disk_pressure_config`, `emit_telemetry_metrics`, `from_shared`, `import_baked_genesis`, `import_baked_genesis_at_boot`, `install_test_genesis_at_boot`, `replication_config`, `set_admission_gate`, `telemetry_snapshot`, `trace_signer_for`, `try_from_shared_with_local`, `with_cache_mode`, `with_disk_pressure_config_shared`, `with_disk_pressure_state_shared`, `with_hardware_signer`, `with_hardware_signer_hybrid`, `with_replication_config`, `with_replication_config_shared`, `with_signer_arcs`, `with_signer_on_host`, `with_signer_test_genesis`, `with_trace_signer` |
| attestation/voice/statement producers and the old emit path | 25 | `accept_root`, `accept_root_draft`, `assemble_attestation_self`, `check_owner_binding`, `deregister_federation_key`, `emit_attestation`, `enter_mesh`, `grant_delegation`, `rebind_key_record`, `record_hard_case`, `revoke_delegation`, `self_enc_pubkeys`, `serve_seat_owner_announced`, `sign_domain`, `signer_standing`, `state_detection`, `state_family_founding`, `statement_draft`, `steward_bind`, `steward_bind_incapacity`, `submit_voice`, `voice_draft`, `voice_held_row`, `voice_status`, `widen_audience` |
| purge, takedown, erasure, withdrawn-content descent | 24 | `apply_replicated_purge`, `archive_audit_range`, `blackhole_prune_expired`, `cirisnode_process_takedown_admission`, `delete_traces_older_than`, `descend_withdrawn_content`, `descend_withdrawn_content_pending`, `list_purge_bundles_since`, `lookup_audit_archive`, `prune_announced_peers_not_seen_since`, `prune_transport_destinations_not_seen_since`, `purge_dry_run`, `purge_finalize`, `purge_ledger_tsv`, `purge_rows`, `purge_status`, `reap_expired_attestations`, `rematerialize_role_withdrawals`, `state_erasure_withdraws`, `sweep_withdrawn_content_once`, `takedown_tombstone`, `withdraw_statement`, `withdraw_statement_draft`, `withdrawn_content_sweep_state` |
| fountain content, aggregation, storage budget, eviction sweeps | 23 | `descend_aggregated_sources`, `evict_aggregated_tier`, `evict_fountain_content_by_consent`, `evict_fountain_content_for_disk_pressure`, `evict_fountain_content_to_tier`, `get_aggregation`, `get_installed_storage_budget`, `get_installed_storage_budget_json`, `install_storage_budget_v1`, `is_load_bearing`, `list_aggregations_at_level`, `list_held_fountain_content`, `may_release_copy`, `reack_holding_claims_once`, `resolve_transit_eligibility`, `run_consent_expiry_sweep`, `run_deletion_window_watch`, `spawn_reack_sweeper`, `spawn_reack_sweeper_with`, `spawn_sweeper`, `sweep_consent_decay_once`, `sweep_evictions_once`, `sweep_evictions_once_force_proxy` |
| held rows, fold, admission-unit, replication reads | 19 | `admission_unit_rows`, `admission_unit_runnable`, `apply_replicated_statement_at_feed`, `check_silo_projection`, `edition2_held_rows`, `edition2_statements_served_to`, `execute_cosign_due`, `held_row_state`, `held_rows_for`, `hold_breadth`, `lineage_head`, `maintenance`, `node_core_service`, `rebind_held_for`, `send_set_for`, `settle_at_open`, `settle_instant_forms`, `tighten_vocabulary`, `would_hold` |
| community keys, rekey, key grants, membership, moderation | 18 | `add_community_member`, `add_moderator`, `apply_replicated_key_grant`, `community_dek_set_key_state`, `community_dek_set_retain_past_epochs`, `emit_key_grant`, `emit_pending_key_grants`, `file_moderation`, `moderators_of`, `propose_membership`, `publish_self_occurrence`, `rekey_community_member_device_add`, `rekey_community_member_revoke`, `remove_moderator`, `reply_to_membership_proposal`, `rewrap_own_epochs_to_member_devices`, `sweep_all_communities`, `sweep_community_epochs` |
| accord, halt, roots, trust standing | 12 | `accord_rescan_needed`, `accord_threshold`, `ack_accord_rescan`, `apply_replicated_accord_quorum_evidence`, `licences_issued_under`, `licensure_status_set`, `list_signed_accord_quorum_evidence_since`, `peer_rooting`, `root_grants_for`, `root_standing`, `serve_standing`, `trust_scoring` |
| consent, capacity, age, delegation reads | 9 | `age_band`, `capacity_consent_stance`, `capacity_consent_stance_with_basis`, `delegations_to`, `may_publish_federation_rendezvous`, `reachable_under_scope_with_reasons`, `resolve_key_statement_standing`, `resolve_scoped_stance_by_principals`, `row_type_report` |
| traces | 5 | `backfill_trace_attestations`, `receive_and_persist_pre_verified`, `receive_and_persist_with`, `seal_trace`, `seal_trace_as` |
| other (unclassified by name) | 3 | `admit_contact_owner_rows`, `admit_pre_seal_answer`, `storage_summary_with_table_bytes` |

Total: 235.

Engine methods kept ONLY by host tests (the hosts' tests need them to exist; listed so they are not mistaken for delete candidates): `active_community_members`, `active_family_members`, `apply_replicated_attestation`, `apply_replicated_key_record`, `audit_service`, `backend`, `evict_fountain_content_hard_delete`, `genesis_in_force`, `get_fountain_content`, `promote_consented_backlog`, `put_aggregated_tier`, `put_blob_scoped`, `put_fountain_content`, `receive_and_persist`, `record_mesh_config_row`, `resolve_quarantine`, `resolve_scoped_consent_by_principals`, `sign_draft`, `state_community_founding`, `steward_binding_chain`.

### C2. `src/ffi/pyo3.rs`

Output of `pyo3_count.py` (counts `#[pyfunction]` fns and the `fn`s directly inside each `#[pymethods]` impl; READ by script, brace-matched):

    src/ffi/pyo3.rs: #[pymethods] block at line 1731: 599 methods
    src/ffi/pyo3.rs: #[pymethods] block at line 37863: 6 methods
    src/ffi/pyo3.rs: #[pyfunction] 15
    src/ffi/pyo3/capsule_names_1242_tests.rs: #[pyfunction] 0
    src/ffi/pyo3/wait_taxonomy_tests.rs: #[pyfunction] 0
    TOTAL pyfunction 15 pymethods methods 605

Of the 605 pymethods names, 131 share a name with an `Engine` method (a wrapper by name; name-based). Of those, 22 are names of kept production Engine methods and 11 of test-only ones; the rest are wrappers of methods in the delete list above.

None of the pyo3 surface is called by Server or Edge (only by the Agent, C3): the Server file says the Server has no Python surface (its pyo3 feature and module were deleted in rev 2); Edge's persist use is two Rust files (`src/store_port/persist.rs` and `.../live_tests.rs`) and its feature list (A3) has no `pyo3`. The Agent's list is in (C3 below): it calls 93 of the 605 pymethods. The other FFI files under `src/ffi/` (directory_capsule.rs 16389 lines, executor_capsule.rs, signer_capsule.rs, outbound_queue_capsule.rs, wheel_*.rs, native_host.rs, teardown.rs) are not counted here and not traced: neither host names them.

### C3. The Python side, counted against the Agent's list

`#[pymethods]` methods in `src/ffi/pyo3.rs`: 605 (599 + 6). The Agent's production list names 98 methods; 6 of those have no `fn` of that name at HEAD (`audit_canonicalize_for_signing`, `local_pqc_sign`, `local_sign`, `local_sign_hybrid`, `resolve_scoped_consent`, `verify_hybrid`); 92 resolve. Counting the one test-only method (`register_federation_key`, present) the Agent uses 93 distinct pymethods. So **512 of 605 pymethods are not called by the Agent** (and not by Server or Edge): the Python-side delete candidates, before the Agent 3.0 re-scan.

`#[pyfunction]`s: 15 at HEAD; the Agent uses `reset_engine` (1); 14 are not called by it (`_test_inject_panic`, `engine_teardown_wait`, `set_caller_scope`, `engine_teardowns_in_flight`, `persist_field_conformance`, `namespace_manifest_version`, `transform_algebra_hash`, `accord_threshold_for`, `earlier_form_doors_shut`, `key_grant_refusal_is_retryable`, `dimension_rejection_is_retryable`, `attestation_wire_hash`, `panic_count`, `install_panic_logger`). The Agent's `consent_disclosure`, `egress_scrub`, `init_tracing`, `verify_ffi_path` are not among persist's 15 (BELIEVED the Server wheel's).

Among the pymethods the Agent does not call, the ones that wrap kept production Engine methods are only those the Server or Edge keep; the rest are the 235 Engine delete candidates' wrappers plus Python-only verbs. The other FFI files (`directory_capsule.rs` and the rest of `src/ffi/`) are not part of the Agent's list.
## D. MODULES

HOW THIS WAS MEASURED, and its limit. Roots: the 93 kept items I traced (the kept production Engine methods of section B and the production free functions of section B2 that resolved to one definition). From each root `trace2.py` follows calls by NAME: a call `a::b::f(` or `.m(` resolves as below, then repeats from those bodies. `<=3` scans the bodies of functions up to three hops from the root (`trace2.py ... 4`); `<=6` up to six hops (`trace2.py ... 7`). Resolution rules (precision over recall): a path-qualified call resolves only to a definition in a file or directory named by its module segment; `self.X` only to the Engine impl files; a `Type::f` call or a bare call only to the same file (or, for a bare call, to at most two definitions in the same directory subtree). This is a name-based over-approximation in one way (a same-named function in the matched module is followed) and an under-approximation in others (many) (trait-object calls through `dyn FederationDirectory` stop at the trait; the backends' bodies in src/store/ are reached only when a call names a backend function directly; ambiguous names are dropped; macros are not expanded). It is NOT a full call graph. 'NOT REACHED' means: not reached within six name-hops by these roots; a delete candidate only after a real call-graph check (`cargo`-based, which I was told not to run). Lines are `wc -l` of the files (a directory is the sum of its `.rs` files). TEST CODE = file or dir name contains `invariants`, ends `_tests`, or is a test gate file.

### D1. top-level src/ (files and directories)

| Entry | Lines | Mark | Kept items reaching it, <=3 hops (count) | <=6 hops (count) | Which (<=3 hops; up to 8) | Host-named items defined here (A1 names; up to 6) |
|---|---|---|---|---|---|---|
| `src/federation/` | 470906 | REACHED BY KEPT SURFACE | 75 | 75 | apply_replicated_statement, bind_subject_into_envelope, build_caller_admission, canonical_bootstrap_hints, check_owner_binding_statement, check_session_lease_bound, check_withdraws_admission_as_admitted, community_trust_consent_for ... | ACCORD_HEARTBEAT_DIMENSION, ANALYZE_CONSENT_SCOPE, Attestation, AttestationOutcome, AttestationQuery, AttestationRefusalReason ... |
| `src/store/` | 123214 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | PostgresBackend, SqliteBackend |
| `src/ffi/` | 59615 | NOT REACHED | 0 | 0 |  |  |
| `src/engine.rs` | 25128 | REACHED BY KEPT SURFACE | 46 | 46 | apply_replicated_statement, build_caller_admission, canonical_bootstrap_hints, community_trust_consent_for, composite_signer, consent_peers_by_principals, delete_traces_for_agent_id_hash, edition2_held_reason ... | Engine |
| `src/secrets/` | 8220 | NOT REACHED | 0 | 0 |  |  |
| `src/ask/` | 8124 | NEW DESIGN (the K/S side) | 8 | 8 | accord_set, feed_item, may_receive, node_routes_changed_since, nodes_at, route_admission_set, route_of_node, self_at_login | AccordError, AccordKind, AccordSet, AdmissionSet, AudienceError, HelloError ... |
| `src/audit/` | 7405 | NOT REACHED | 0 | 0 |  |  |
| `src/pipeline/` | 6100 | REACHED BY KEPT SURFACE | 1 | 1 | scrub_trace | scrub, scrub_trace |
| `src/cirisnode/` | 5710 | NOT REACHED | 0 | 0 |  |  |
| `src/server/` | 5574 | NOT REACHED | 0 | 0 |  |  |
| `src/telemetry/` | 5398 | NOT REACHED | 0 | 0 |  |  |
| `src/present/` | 4880 | NEW DESIGN (the K/S side) | 0 | 0 |  |  |
| `src/ceg/` | 4706 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | AttestationFilter, ReadEngine |
| `src/kernel/` | 4116 | NEW DESIGN (the K/S side) | 5 | 14 | nodes_owned_by, owner_of, roster_now, self_at_login, trust_root_valid |  |
| `src/ledgers/` | 3964 | NOT REACHED | 0 | 0 |  |  |
| `src/graph/` | 3801 | NOT REACHED | 0 | 0 |  |  |
| `src/ingest.rs` | 3784 | NOT REACHED | 0 | 0 |  |  |
| `src/schema/` | 3407 | NOT REACHED | 0 | 0 |  |  |
| `src/fountain/` | 3267 | NOT REACHED | 0 | 0 |  |  |
| `src/verify/` | 3161 | REACHED BY KEPT SURFACE | 5 | 9 | ceg_produce_canonicalize, consent_grammar_sha256, envelope_vocabulary_sha256, extraction_manifest_sha256, transform_algebra_sha256 | ceg_produce_canonicalize |
| `src/maintenance/` | 3127 | NOT REACHED | 0 | 0 |  |  |
| `src/retention/` | 3066 | REACHED BY KEPT SURFACE | 1 | 1 | storage_summary |  |
| `src/tasks/` | 2965 | NOT REACHED | 0 | 0 |  |  |
| `src/ingest/` | 2910 | NOT REACHED | 0 | 0 |  |  |
| `src/observe/` | 2747 | REACHED BY KEPT SURFACE | 5 | 5 | caller_scope, snapshot, trust_root_valid, trusted_roots_of, validate_caller_label | TelemetrySnapshot, caller_scope, snapshot, validate_caller_label |
| `src/incident/` | 2687 | NOT REACHED | 0 | 0 |  |  |
| `src/thoughts/` | 2589 | NOT REACHED | 0 | 0 |  |  |
| `src/tickets/` | 2571 | NOT REACHED | 0 | 0 |  |  |
| `src/legacy_migration/` | 2541 | NOT REACHED | 0 | 0 |  |  |
| `src/correlations/` | 2417 | NOT REACHED | 0 | 0 |  |  |
| `src/wa_cert/` | 2300 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | Error, SqliteWaCertBackend, WaCert, WaRole |
| `src/cache/` | 1946 | REACHED BY KEPT SURFACE | 42 | 42 | apply_replicated_statement, build_caller_admission, canonical_bootstrap_hints, community_trust_consent_for, consent_peers_by_principals, delete_traces_for_agent_id_hash, edition2_held_reason, emit_attestation_self ... |  |
| `src/encrypted_kv.rs` | 1882 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | EncryptedKVStore, KVError, XChaChaKvStore |
| `src/scheduled_tasks/` | 1846 | NOT REACHED | 0 | 0 |  |  |
| `src/creation_ceremonies/` | 1691 | NOT REACHED | 0 | 0 |  |  |
| `src/scope/` | 1643 | REACHED BY KEPT SURFACE | 1 | 1 | build_caller_admission | build_caller_admission |
| `src/continuity_awareness/` | 1531 | NOT REACHED | 0 | 0 |  |  |
| `src/deferral_reports/` | 1522 | NOT REACHED | 0 | 0 |  |  |
| `src/derived/` | 1436 | NOT REACHED | 0 | 0 |  |  |
| `src/feedback_mappings/` | 1415 | NOT REACHED | 0 | 0 |  |  |
| `src/host/` | 1392 | REACHED BY KEPT SURFACE | 12 | 23 | build_caller_admission, local_identity_aggregate, nodes_owned_by, open_mls_state, owner_of, register_self_federation_key, rekey_family_member_add, rekey_self_occurrence_add ... |  |
| `src/maintenance_locks/` | 1320 | NOT REACHED | 0 | 0 |  |  |
| `src/occurrence/` | 1115 | NOT REACHED | 0 | 0 |  |  |
| `src/signing/` | 1111 | REACHED BY KEPT SURFACE | 8 | 8 | local_derived_key_id, rekey_family_member_add, rekey_self_occurrence_add, seat_community_member, self_at_login, submit_owner_binding, with_signer, with_signer_pre_genesis |  |
| `src/ceremony.rs` | 1007 | REACHED BY KEPT SURFACE | 1 | 1 | key_record_draft | key_record_draft |
| `src/registry_key_escrows/` | 986 | NOT REACHED | 0 | 0 |  |  |
| `src/witness/` | 960 | NOT REACHED | 0 | 0 |  |  |
| `src/service_token_revocation/` | 853 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | Error, RevokedServiceToken, ServiceTokenRevocationService, SqliteServiceTokenRevocationBackend |
| `src/test_pg.rs` | 829 | TEST CODE | 0 | 0 |  |  |
| `src/outbound/` | 796 | NOT REACHED | 0 | 0 |  |  |
| `src/sequence/` | 739 | NOT REACHED | 0 | 0 |  |  |
| `src/trace_summary_contract.rs` | 582 | REACHED BY KEPT SURFACE | 1 | 1 | extraction_manifest_sha256 | TRACE_SUMMARY_EXTRACTION_SHA256, extraction_manifest_sha256 |
| `src/queue.rs` | 513 | NOT REACHED | 0 | 0 |  |  |
| `src/bin/` | 473 | NOT REACHED | 0 | 0 |  |  |
| `src/scrub/` | 469 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | NullScrubber |
| `src/lib.rs` | 364 | NOT REACHED | 0 | 0 |  |  |
| `src/ast_gate_parity.rs` | 326 | TEST CODE | 0 | 0 |  |  |
| `src/journal.rs` | 287 | NOT REACHED | 0 | 0 |  |  |
| `src/debug/` | 243 | NOT REACHED | 0 | 0 |  |  |
| `src/manifest/` | 193 | NOT REACHED | 0 | 0 |  |  |
| `src/future_size_gate.rs` | 168 | TEST CODE | 0 | 0 |  |  |
| `src/prelude.rs` | 161 | NOT REACHED | 0 | 0 |  |  |
| `src/wire_vocabulary.rs` | 160 | NOT REACHED | 0 | 0 |  |  |
| `src/test_cfg.rs` | 76 | TEST CODE | 0 | 0 |  |  |
| `src/read/` | 18 | NOT REACHED | 0 | 0 |  |  |

### D2. src/federation/ (files and directories)

| Entry | Lines | Mark | Kept items reaching it, <=3 hops (count) | <=6 hops (count) | Which (<=3 hops; up to 8) | Host-named items defined here (A1 names; up to 6) |
|---|---|---|---|---|---|---|
| `src/federation/edition2/` | 100391 | REACHED BY KEPT SURFACE | 32 | 40 | apply_replicated_statement, build_caller_admission, canonical_bootstrap_hints, check_owner_binding_statement, check_withdraws_admission_as_admitted, composite_public_key, composite_signer, delete_traces_for_agent_id_hash ... | GenesisAdmission, ReplicatedStatementOutcome, RowId, ServedStatement, StatementCursor, StatementOutcome ... |
| `src/federation/admission.rs` | 31926 | REACHED BY KEPT SURFACE | 23 | 36 | bind_subject_into_envelope, build_caller_admission, check_session_lease_bound, check_withdraws_admission_as_admitted, community_trust_consent_for, consent_peers_by_principals, envelope_dimension, has_accord_conferred_role ... | ANALYZE_CONSENT_SCOPE, DELEGATED_DUTY_SCOPES, MEMBER_ROLE_FOUNDER, SESSION_LEASE_MAX_SECS, bind_subject_into_envelope, check_session_lease_bound ... |
| `src/federation/mod.rs` | 15405 | REACHED BY KEPT SURFACE | 2 | 11 | effective_roster, self_at_login | AttestationOutcome, Error, FederationDirectory, admission, attestation_query, cohort ... |
| `src/federation/namespace/` | 13233 | REACHED BY KEPT SURFACE | 2 | 10 | covers, self_at_login | Projection |
| `src/federation/at_rest_cascade.rs` | 7837 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/replication/` | 7507 | REACHED BY KEPT SURFACE | 46 | 47 | apply_replicated_statement, build_caller_admission, canonical_bootstrap_hints, community_trust_consent_for, consent_peers_by_principals, delete_traces_for_agent_id_hash, edition2_held_reason, emit_attestation_self ... |  |
| `src/federation/trust_root.rs` | 6615 | REACHED BY KEPT SURFACE | 2 | 2 | trust_root_valid, trusted_roots_of | ACCORD_HEARTBEAT_DIMENSION, CommittedKey, INFRA_SERVE_SCOPE, TRUST_ACCEPTS_DIMENSION, TRUST_CHARTER_DIMENSION, TRUST_CONFERS_DIMENSION ... |
| `src/federation/blobs.rs` | 6609 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | BlobStorage |
| `src/federation/chunk_dag_cascade.rs` | 6558 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | DAG_WHOLE_READ_CAP_BYTES |
| `src/federation/types.rs` | 6434 | REACHED BY KEPT SURFACE | 2 | 12 | parse_set, set_contains | Attestation, Community, CommunityMember, EmitAttestationInput, EncryptionPubkeys, Family ... |
| `src/federation/steward_purge_invariants.rs` | 5403 | TEST CODE | 0 | 0 |  |  |
| `src/federation/key_grant_invariants.rs` | 5329 | TEST CODE | 0 | 0 |  |  |
| `src/federation/tier_ingest.rs` | 5293 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/mesh_config.rs` | 4653 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/quarantine.rs` | 4507 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/steward_purge.rs` | 4334 | REACHED BY KEPT SURFACE | 2 | 7 | roster_now, self_roster_standing |  |
| `src/federation/canonical_community.rs` | 4234 | REACHED BY KEPT SURFACE | 2 | 2 | trust_acceptance_envelope, trust_root_valid |  |
| `src/federation/substrate_machine.rs` | 3780 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/operational.rs` | 3773 | reached only at hops 4-6 | 0 | 3 |  |  |
| `src/federation/self_at_login.rs` | 3772 | REACHED BY KEPT SURFACE | 5 | 5 | check_owner_binding_statement, delegates_to_envelope, owner_binding_draft, self_at_login, submit_owner_binding | DIMENSION_DELEGATES_TO, SignedTransportDestination, TransportDestination, check_owner_binding_statement, delegates_to_envelope |
| `src/federation/reverse_quorum.rs` | 3634 | REACHED BY KEPT SURFACE | 1 | 2 | check_withdraws_admission_as_admitted |  |
| `src/federation/doors_takedown_invariants.rs` | 3364 | TEST CODE | 0 | 0 |  |  |
| `src/federation/bootstrap_admission.rs` | 3353 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/key_grant.rs` | 3225 | REACHED BY KEPT SURFACE | 5 | 5 | check_withdraws_admission_as_admitted, rekey_family_member_add, rekey_self_occurrence_add, seat_community_member, self_at_login |  |
| `src/federation/v62_coverage_invariants.rs` | 3154 | TEST CODE | 0 | 0 |  |  |
| `src/federation/community_dek.rs` | 3053 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/register.rs` | 2938 | REACHED BY KEPT SURFACE | 2 | 2 | fold_key_statement_standing, register_federation_key | KeyStatementStanding, fold_key_statement_standing |
| `src/federation/custody_ack_invariants.rs` | 2843 | TEST CODE | 0 | 0 |  |  |
| `src/federation/ownership_reclaim.rs` | 2689 | reached only at hops 4-6 | 0 | 1 |  |  |
| `src/federation/attestation_admit.rs` | 2570 | REACHED BY KEPT SURFACE | 1 | 1 | execute_self_roster_due |  |
| `src/federation/withdrawn_content_invariants.rs` | 2502 | TEST CODE | 0 | 0 |  |  |
| `src/federation/membership_acceptance.rs` | 2408 | reached only at hops 4-6 | 0 | 3 |  |  |
| `src/federation/stream_key_invariants.rs` | 2392 | TEST CODE | 0 | 0 |  |  |
| `src/federation/replication_audience_invariants.rs` | 2389 | TEST CODE | 0 | 0 |  |  |
| `src/federation/load_bearing.rs` | 2359 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/affiliation_licence_invariants.rs` | 2347 | TEST CODE | 0 | 0 |  |  |
| `src/federation/epoch_minter_invariants.rs` | 2221 | TEST CODE | 0 | 0 |  |  |
| `src/federation/holding_claim_invariants.rs` | 2220 | TEST CODE | 0 | 0 |  |  |
| `src/federation/self_roster.rs` | 2204 | REACHED BY KEPT SURFACE | 8 | 15 | consent_peers_by_principals, execute_self_roster_due, nodes_owned_by, owner_of, roster_now, self_at_login, self_of_at, self_roster_standing | Standing, W_SELF_SECS, roster_now, self_of_at |
| `src/federation/key_plane.rs` | 2202 | REACHED BY KEPT SURFACE | 3 | 9 | check_withdraws_admission_as_admitted, node_owner_binding, occurrence_row | occurrence_row |
| `src/federation/hardware_attestation.rs` | 2186 | reached only at hops 4-6 | 0 | 1 |  |  |
| `src/federation/stream_epoch_dek_invariants.rs` | 2128 | TEST CODE | 0 | 0 |  |  |
| `src/federation/directory_double.rs` | 2118 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/device_readd_invariants.rs` | 2006 | TEST CODE | 0 | 0 |  |  |
| `src/federation/migration.rs` | 1957 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/group_plane.rs` | 1934 | REACHED BY KEPT SURFACE | 1 | 3 | check_withdraws_admission_as_admitted | GroupSigned |
| `src/federation/two_path.rs` | 1872 | REACHED BY KEPT SURFACE | 1 | 2 | self_roster_standing |  |
| `src/federation/audience_scan_invariants.rs` | 1861 | TEST CODE | 0 | 0 |  |  |
| `src/federation/scores_read_audit.rs` | 1840 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/bounded_reads_invariants.rs` | 1833 | TEST CODE | 0 | 0 |  |  |
| `src/federation/licensure_chain_invariants.rs` | 1831 | TEST CODE | 0 | 0 |  |  |
| `src/federation/crossing.rs` | 1808 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/self_roster_invariants.rs` | 1777 | TEST CODE | 0 | 0 |  |  |
| `src/federation/transform.rs` | 1765 | REACHED BY KEPT SURFACE | 1 | 1 | transform_algebra_sha256 | TRANSFORM_ALGEBRA_HASH, transform_algebra_sha256 |
| `src/federation/age.rs` | 1739 | REACHED BY KEPT SURFACE | 3 | 11 | nodes_owned_by, owner_of, steward_bindings_of |  |
| `src/federation/hard_case.rs` | 1697 | reached only at hops 4-6 | 0 | 2 |  | admin_op |
| `src/federation/dag_link_invariants.rs` | 1677 | TEST CODE | 0 | 0 |  |  |
| `src/federation/blob_admit.rs` | 1596 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/family_rules.rs` | 1574 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/serve_feeds_1163_1190_invariants.rs` | 1517 | TEST CODE | 0 | 1 |  |  |
| `src/federation/cosign.rs` | 1486 | REACHED BY KEPT SURFACE | 1 | 1 | check_withdraws_admission_as_admitted |  |
| `src/federation/node_state.rs` | 1469 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/media_source.rs` | 1466 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/takedown_tombstone.rs` | 1464 | reached only at hops 4-6 | 0 | 4 |  | NOTICE_DIMENSION_PREFIX |
| `src/federation/withdraws_order_roster_receipt_invariants.rs` | 1448 | TEST CODE | 0 | 0 |  |  |
| `src/federation/membership_acceptance_invariants.rs` | 1443 | TEST CODE | 0 | 0 |  |  |
| `src/federation/holding_claim.rs` | 1425 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/consent_grammar.rs` | 1412 | REACHED BY KEPT SURFACE | 3 | 3 | consent_grammar_sha256, covers, parse_grant_payload | CONSENT_GRAMMAR_HASH, ConsentTransferPolicy, RestrictionOp, consent_grammar_sha256, covers, parse_grant_payload |
| `src/federation/envelope.rs` | 1410 | REACHED BY KEPT SURFACE | 1 | 1 | envelope_vocabulary_sha256 | ENVELOPE_VOCABULARY_SHA256, EnvelopeCore, RowMirror, envelope_vocabulary_sha256, paths |
| `src/federation/erasable.rs` | 1409 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/blob_surface_gates.rs` | 1398 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/attestation_query.rs` | 1345 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | AttestationQuery, FOLD_PAGE, types |
| `src/federation/consensus.rs` | 1339 | REACHED BY KEPT SURFACE | 1 | 2 | trust_root_valid |  |
| `src/federation/consent.rs` | 1329 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | consent_dimension |
| `src/federation/replication_audience.rs` | 1323 | REACHED BY KEPT SURFACE | 1 | 5 | build_caller_admission |  |
| `src/federation/consent_scope_invariants.rs` | 1315 | TEST CODE | 0 | 0 |  |  |
| `src/federation/subject_erasure_invariants.rs` | 1298 | TEST CODE | 0 | 0 |  |  |
| `src/federation/withdraw_statement_invariants.rs` | 1268 | TEST CODE | 0 | 0 |  |  |
| `src/federation/open_admission_invariants.rs` | 1240 | TEST CODE | 0 | 1 |  |  |
| `src/federation/rc5_adopts_invariants.rs` | 1226 | TEST CODE | 0 | 0 |  |  |
| `src/federation/grant_scope_invariants.rs` | 1204 | TEST CODE | 0 | 0 |  |  |
| `src/federation/genesis/` | 1203 | REACHED BY KEPT SURFACE | 1 | 4 | genesis_posture |  |
| `src/federation/attestation_apply.rs` | 1193 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | AttestationRefusalReason |
| `src/federation/room_roster_authority_invariants.rs` | 1146 | TEST CODE | 0 | 0 |  |  |
| `src/federation/attestation_query_invariants.rs` | 1143 | TEST CODE | 0 | 0 |  |  |
| `src/federation/deletion_window.rs` | 1105 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/custody_ack.rs` | 1103 | REACHED BY KEPT SURFACE | 2 | 5 | check_withdraws_admission_as_admitted, retired_ids |  |
| `src/federation/goal.rs` | 1091 | REACHED BY KEPT SURFACE | 3 | 4 | check_withdraws_admission_as_admitted, owner_binding_draft, self_at_login | Error |
| `src/federation/affiliation_config.rs` | 1085 | REACHED BY KEPT SURFACE | 3 | 10 | check_withdraws_admission_as_admitted, register_self_federation_key, self_at_login |  |
| `src/federation/row_type_invariants.rs` | 1083 | TEST CODE | 0 | 0 |  |  |
| `src/federation/bounded_reads_table.rs` | 1075 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | FederationDirectory |
| `src/federation/roster_head_invariants.rs` | 1063 | TEST CODE | 0 | 0 |  |  |
| `src/federation/group_amendment.rs` | 1035 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/delegation_term_invariants.rs` | 1020 | TEST CODE | 0 | 0 |  |  |
| `src/federation/silo_projection_invariants.rs` | 1019 | TEST CODE | 0 | 0 |  |  |
| `src/federation/owner_binding_draft_invariants.rs` | 1001 | TEST CODE | 0 | 0 |  |  |
| `src/federation/media_source_invariants.rs` | 998 | TEST CODE | 0 | 0 |  |  |
| `src/federation/v51_invariants.rs` | 991 | TEST CODE | 0 | 0 |  |  |
| `src/federation/claim_signing_invariants.rs` | 982 | TEST CODE | 0 | 0 |  |  |
| `src/federation/consent_by_humans_invariants.rs` | 970 | TEST CODE | 0 | 0 |  |  |
| `src/federation/affiliation_invariants.rs` | 970 | TEST CODE | 0 | 0 |  |  |
| `src/federation/read_plan.rs` | 959 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/topology.rs` | 950 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/regime.rs` | 928 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/sweep_placement_invariants.rs` | 922 | TEST CODE | 0 | 0 |  |  |
| `src/federation/precedence.rs` | 913 | REACHED BY KEPT SURFACE | 7 | 23 | check_withdraws_admission_as_admitted, community_trust_consent_for, precedence_winner, retired_ids, self_roster_standing, trust_root_valid, trusted_roots_of | precedence_winner, retired_ids |
| `src/federation/subject_erasure.rs` | 907 | reached only at hops 4-6 | 0 | 3 |  |  |
| `src/federation/cohort.rs` | 879 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | Cohort |
| `src/federation/accord_carriage.rs` | 877 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/family_roster_invariants.rs` | 868 | TEST CODE | 0 | 0 |  |  |
| `src/federation/takedown_reversal_invariants.rs` | 860 | TEST CODE | 0 | 0 |  |  |
| `src/federation/durability_invariants.rs` | 856 | TEST CODE | 0 | 0 |  |  |
| `src/federation/withdrawn_content.rs` | 854 | REACHED BY KEPT SURFACE | 2 | 8 | register_self_federation_key, self_at_login |  |
| `src/federation/replication_policy.rs` | 854 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | REPLICATION_POLICY_HASH |
| `src/federation/nested_manifest_invariants.rs` | 854 | TEST CODE | 0 | 0 |  |  |
| `src/federation/goal_invariants.rs` | 838 | TEST CODE | 0 | 0 |  |  |
| `src/federation/consent_sweep_plan_invariants.rs` | 813 | TEST CODE | 0 | 0 |  |  |
| `src/federation/v601_asks_invariants.rs` | 807 | TEST CODE | 0 | 0 |  |  |
| `src/federation/governance_policy.rs` | 806 | REACHED BY KEPT SURFACE | 1 | 2 | self_roster_standing | self_roster |
| `src/federation/renditions.rs` | 805 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/scores.rs` | 800 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/moderation_walk_asof_invariants.rs` | 784 | TEST CODE | 0 | 0 |  |  |
| `src/federation/owner_audience_invariants.rs` | 780 | TEST CODE | 0 | 0 |  |  |
| `src/federation/room_roster_invariants.rs` | 775 | TEST CODE | 0 | 0 |  |  |
| `src/federation/sth_form_invariants.rs` | 768 | TEST CODE | 0 | 0 |  |  |
| `src/federation/self_collective_invariants.rs` | 760 | TEST CODE | 0 | 0 |  |  |
| `src/federation/invariant.rs` | 753 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/delegation_cycle_invariants.rs` | 750 | TEST CODE | 0 | 0 |  |  |
| `src/federation/room_takedown_invariants.rs` | 747 | TEST CODE | 0 | 0 |  |  |
| `src/federation/adopt_batch_invariants.rs` | 733 | TEST CODE | 0 | 0 |  |  |
| `src/federation/wire_index.rs` | 728 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/rc8_vendor_invariants.rs` | 726 | TEST CODE | 0 | 0 |  |  |
| `src/federation/put_audience_invariants.rs` | 726 | TEST CODE | 0 | 0 |  |  |
| `src/federation/held_settle_invariants.rs` | 725 | TEST CODE | 0 | 0 |  |  |
| `src/federation/row_type.rs` | 721 | REACHED BY KEPT SURFACE | 1 | 7 | retired_ids |  |
| `src/federation/bytes_plane_tombstone_invariants.rs` | 715 | TEST CODE | 0 | 0 |  |  |
| `src/federation/kernel_adapter_invariants.rs` | 703 | TEST CODE | 0 | 0 |  |  |
| `src/federation/seat_door_invariants.rs` | 692 | TEST CODE | 0 | 0 |  |  |
| `src/federation/attestation_emit.rs` | 683 | REACHED BY KEPT SURFACE | 2 | 2 | emit_attestation_self, self_at_login |  |
| `src/federation/key_grant_fold_invariants.rs` | 681 | TEST CODE | 0 | 0 |  |  |
| `src/federation/community_admit.rs` | 672 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/capacity_consent_invariants.rs` | 653 | TEST CODE | 0 | 0 |  |  |
| `src/federation/rc20_rules_invariants.rs` | 651 | TEST CODE | 0 | 0 |  |  |
| `src/federation/stream_sth_producer_invariants.rs` | 642 | TEST CODE | 0 | 0 |  |  |
| `src/federation/adopt_cascade.rs` | 638 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/licensure.rs` | 637 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/key_grant_rows_invariants.rs` | 634 | TEST CODE | 0 | 0 |  |  |
| `src/federation/canonical_at_rest.rs` | 633 | reached only at hops 4-6 | 0 | 1 |  |  |
| `src/federation/consent_by_humans.rs` | 624 | REACHED BY KEPT SURFACE | 2 | 2 | consent_peers_by_principals, for_key_id_of | for_key_id_of |
| `src/federation/identity_amendment.rs` | 610 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/content_class.rs` | 606 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/family_dissolution_invariants.rs` | 599 | TEST CODE | 0 | 0 |  |  |
| `src/federation/scores_form_family_1174_invariants.rs` | 591 | TEST CODE | 0 | 0 |  |  |
| `src/federation/sealed_dag_adopt_invariants.rs` | 586 | TEST CODE | 0 | 0 |  |  |
| `src/federation/stream_sth.rs` | 558 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/consent_sweep_principals_invariants.rs` | 554 | TEST CODE | 0 | 0 |  |  |
| `src/federation/vote_by_person_invariants.rs` | 549 | TEST CODE | 0 | 1 |  |  |
| `src/federation/schema_resolver.rs` | 547 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/roster_head.rs` | 542 | reached only at hops 4-6 | 0 | 1 |  |  |
| `src/federation/holder_claim_index_invariants.rs` | 541 | TEST CODE | 0 | 0 |  |  |
| `src/federation/composer_rank_invariants.rs` | 533 | TEST CODE | 0 | 0 |  |  |
| `src/federation/restatement_supersede_invariants.rs` | 531 | TEST CODE | 0 | 0 |  |  |
| `src/federation/affiliation_floor_invariants.rs` | 527 | TEST CODE | 0 | 0 |  |  |
| `src/federation/room_moderation_invariants.rs` | 525 | TEST CODE | 0 | 0 |  |  |
| `src/federation/public_room.rs` | 514 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/countersign_two_node_invariants.rs` | 513 | TEST CODE | 0 | 0 |  |  |
| `src/federation/capacity.rs` | 512 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/rooting.rs` | 502 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/group_membership_change.rs` | 496 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/transport_routes_invariants.rs` | 490 | TEST CODE | 0 | 0 |  |  |
| `src/federation/revoke_countersign_1226_invariants.rs` | 484 | TEST CODE | 0 | 0 |  |  |
| `src/federation/serve_seat_owner_invariants.rs` | 480 | TEST CODE | 0 | 0 |  |  |
| `src/federation/key_person.rs` | 473 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/identity_aggregate.rs` | 473 | REACHED BY KEPT SURFACE | 1 | 1 | local_identity_aggregate |  |
| `src/federation/bounded_planes_invariants.rs` | 469 | TEST CODE | 0 | 0 |  |  |
| `src/federation/hard_case_edition2_invariants.rs` | 464 | TEST CODE | 0 | 0 |  |  |
| `src/federation/ledger_projection.rs` | 457 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/goal_projection.rs` | 452 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | Attestation |
| `src/federation/lineage_witness.rs` | 451 | REACHED BY KEPT SURFACE | 1 | 2 | trust_acceptance_envelope |  |
| `src/federation/ledger_projection/` | 446 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/retain_by_principals_invariants.rs` | 443 | TEST CODE | 0 | 0 |  |  |
| `src/federation/session_claim.rs` | 442 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/occurrence_revocation_carrier.rs` | 442 | REACHED BY KEPT SURFACE | 1 | 1 | check_withdraws_admission_as_admitted |  |
| `src/federation/consent_admit.rs` | 441 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/group_amendment_invariants.rs` | 436 | TEST CODE | 0 | 0 |  | cohort |
| `src/federation/attestation_fold_invariants.rs` | 432 | TEST CODE | 0 | 0 |  |  |
| `src/federation/content_grant_owner_invariants.rs` | 428 | TEST CODE | 0 | 0 |  |  |
| `src/federation/location.rs` | 425 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | MAX_LOCATION_PROOF_RESOLUTION |
| `src/federation/grant_supersede_invariants.rs` | 423 | TEST CODE | 0 | 0 |  |  |
| `src/federation/consent_basis_invariants.rs` | 423 | TEST CODE | 0 | 0 |  |  |
| `src/federation/durability.rs` | 415 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/mls_state_root_invariants.rs` | 411 | TEST CODE | 0 | 0 |  |  |
| `src/federation/occurrence_admit.rs` | 409 | REACHED BY KEPT SURFACE | 1 | 1 | put_genesis_bundle |  |
| `src/federation/node_gives_no_consent_invariants.rs` | 409 | TEST CODE | 0 | 0 |  |  |
| `src/federation/ledger_projection_invariants.rs` | 407 | TEST CODE | 0 | 0 |  |  |
| `src/federation/subject_read_1225_invariants.rs` | 405 | TEST CODE | 0 | 0 |  |  |
| `src/federation/scope_classifier_invariants.rs` | 388 | TEST CODE | 0 | 0 |  |  |
| `src/federation/consent_peer_set.rs` | 386 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/repair_invariants.rs` | 382 | TEST CODE | 0 | 0 |  |  |
| `src/federation/sth_form.rs` | 379 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/signer_cells_invariants.rs` | 378 | TEST CODE | 0 | 0 |  |  |
| `src/federation/community_trust_consent_invariants.rs` | 378 | TEST CODE | 0 | 0 |  |  |
| `src/federation/membership_fold_invariants.rs` | 377 | TEST CODE | 0 | 0 |  |  |
| `src/federation/slashing_duty_invariants.rs` | 376 | TEST CODE | 0 | 0 |  |  |
| `src/federation/instant_form.rs` | 375 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/countersign_actor_invariants.rs` | 374 | TEST CODE | 0 | 0 |  |  |
| `src/federation/blob_pointer.rs` | 374 | reached only at hops 4-6 | 0 | 2 |  |  |
| `src/federation/consent_scope.rs` | 373 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/stream_receipt.rs` | 372 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/verify_coord.rs` | 371 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/kg_burst_measure.rs` | 369 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/stream_seal.rs` | 363 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/amendment_digest_invariants.rs` | 363 | TEST CODE | 0 | 0 |  |  |
| `src/federation/instant_form_invariants.rs` | 362 | TEST CODE | 0 | 0 |  |  |
| `src/federation/accord_quorum.rs` | 343 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/takedown_countersign_invariants.rs` | 329 | TEST CODE | 0 | 0 |  |  |
| `src/federation/rc7_accord_invariants.rs` | 329 | TEST CODE | 0 | 0 |  |  |
| `src/federation/community_trust_consent.rs` | 329 | REACHED BY KEPT SURFACE | 1 | 1 | community_trust_consent_for | COMMUNITY_TRUST_DIMENSION, community_trust_consent_for |
| `src/federation/backdated_withdrawal_invariants.rs` | 327 | TEST CODE | 0 | 0 |  |  |
| `src/federation/seal_author_paths_invariants.rs` | 322 | TEST CODE | 0 | 0 |  |  |
| `src/federation/retraction_invariants.rs` | 319 | TEST CODE | 0 | 0 |  |  |
| `src/federation/group_supersede_admit.rs` | 316 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/blackhole.rs` | 314 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/occurrence_history_invariants.rs` | 313 | TEST CODE | 0 | 0 |  |  |
| `src/federation/seal_author_wrap_invariants.rs` | 306 | TEST CODE | 0 | 0 |  |  |
| `src/federation/sweep_plan.rs` | 302 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/rc7_vendor_invariants.rs` | 301 | TEST CODE | 0 | 0 |  |  |
| `src/federation/countersign_withdrawal_invariants.rs` | 301 | TEST CODE | 0 | 0 |  |  |
| `src/federation/slash_countersign_invariants.rs` | 295 | TEST CODE | 0 | 0 |  |  |
| `src/federation/owner_binding_audience_invariants.rs` | 291 | TEST CODE | 0 | 0 |  |  |
| `src/federation/perceptual_hash.rs` | 288 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/attestation_apply_invariants.rs` | 287 | TEST CODE | 0 | 0 |  |  |
| `src/federation/key_segment_invariants.rs` | 284 | TEST CODE | 0 | 0 |  |  |
| `src/federation/transport_routes.rs` | 281 | REACHED BY KEPT SURFACE | 1 | 2 | self_at_login |  |
| `src/federation/moderation_instant_invariants.rs` | 273 | TEST CODE | 0 | 0 |  |  |
| `src/federation/android_custody_invariants.rs` | 271 | TEST CODE | 0 | 0 |  |  |
| `src/federation/touch_local_invariants.rs` | 270 | TEST CODE | 0 | 0 |  |  |
| `src/federation/occurrence_consent_invariants.rs` | 270 | TEST CODE | 0 | 0 |  |  |
| `src/federation/blob_custody.rs` | 269 | NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here | 0 | 0 |  | BlobCustody |
| `src/federation/self_registration_restart_invariants.rs` | 265 | TEST CODE | 0 | 0 |  |  |
| `src/federation/evidence_admit.rs` | 264 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/rc14_vendor_invariants.rs` | 259 | TEST CODE | 0 | 0 |  |  |
| `src/federation/attestation_admit_invariants.rs` | 254 | TEST CODE | 0 | 0 |  |  |
| `src/federation/canonical_community_invariants.rs` | 249 | TEST CODE | 0 | 0 |  |  |
| `src/federation/self_collective.rs` | 245 | reached only at hops 4-6 | 0 | 2 |  |  |
| `src/federation/consent_expiry.rs` | 242 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/group_plane_invariants.rs` | 228 | TEST CODE | 0 | 0 |  |  |
| `src/federation/bundle_only_invariants.rs` | 228 | TEST CODE | 0 | 0 |  |  |
| `src/federation/freshness.rs` | 227 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/family_admit.rs` | 227 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/family_dissolution.rs` | 226 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/key_plane_invariants.rs` | 220 | TEST CODE | 0 | 0 |  |  |
| `src/federation/directory_admit.rs` | 220 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/gc7_fold_invariants.rs` | 219 | TEST CODE | 0 | 0 |  |  |
| `src/federation/transport_admit.rs` | 218 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/composer_gate_invariants.rs` | 216 | TEST CODE | 0 | 0 |  |  |
| `src/federation/mutation_survivors_1188_invariants.rs` | 215 | TEST CODE | 0 | 0 |  |  |
| `src/federation/directory_double_1232_invariants.rs` | 211 | TEST CODE | 0 | 0 |  |  |
| `src/federation/signed_object_1098_invariants.rs` | 205 | TEST CODE | 1 | 1 | trust_root_valid |  |
| `src/federation/epoch_minter.rs` | 204 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/verify_v23_vectors.rs` | 191 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/local_door_divergence_invariants.rs` | 191 | TEST CODE | 0 | 0 |  |  |
| `src/federation/trust_root_hardware_invariants.rs` | 180 | TEST CODE | 0 | 0 |  |  |
| `src/federation/blob_tombstone.rs` | 180 | reached only at hops 4-6 | 0 | 3 |  |  |
| `src/federation/cross_room_invariants.rs` | 179 | TEST CODE | 0 | 0 |  |  |
| `src/federation/silo_projection.rs` | 177 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/floor_party_invariants.rs` | 169 | TEST CODE | 0 | 0 |  |  |
| `src/federation/key_digest.rs` | 166 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/key_record_plan_invariants.rs` | 164 | TEST CODE | 0 | 0 |  |  |
| `src/federation/read_probe.rs` | 151 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/attester_key_unknown_invariants.rs` | 151 | TEST CODE | 0 | 0 |  |  |
| `src/federation/node_seat_invariants.rs` | 136 | TEST CODE | 0 | 0 |  |  |
| `src/federation/hard_case_occupant_invariants.rs` | 130 | TEST CODE | 0 | 0 |  |  |
| `src/federation/cosign_invariants.rs` | 125 | TEST CODE | 0 | 0 |  |  |
| `src/federation/key_plane_retired_invariants.rs` | 120 | TEST CODE | 0 | 0 |  |  |
| `src/federation/kernel_pass2_invariants.rs` | 115 | TEST CODE | 0 | 0 |  |  |
| `src/federation/weighted_rubric_invariants.rs` | 113 | TEST CODE | 0 | 0 |  |  |
| `src/federation/lineage_head_invariants.rs` | 93 | TEST CODE | 0 | 0 |  |  |
| `src/federation/malformed_reasons_1114_invariants.rs` | 82 | TEST CODE | 0 | 0 |  |  |
| `src/federation/transport_rebind.rs` | 79 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/purge_digest_v2_invariants.rs` | 77 | TEST CODE | 0 | 0 |  |  |
| `src/federation/shared_instance.rs` | 75 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/trace_blob_floor.rs` | 74 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/occurrence_principal_invariants.rs` | 69 | TEST CODE | 0 | 0 |  |  |
| `src/federation/sqlite_open.rs` | 68 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/envelope_bytes.rs` | 63 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/optional_capability.rs` | 62 | reached only at hops 4-6 | 0 | 1 |  |  |
| `src/federation/accord_roster_invariants.rs` | 37 | TEST CODE | 0 | 0 |  |  |
| `src/federation/synced_door_invariants.rs` | 20 | TEST CODE | 0 | 0 |  |  |
| `src/federation/occurrence_revocation_carrier_invariants.rs` | 11 | TEST CODE | 0 | 0 |  |  |
| `src/federation/invalid_replace_invariants.rs` | 11 | TEST CODE | 0 | 0 |  |  |
| `src/federation/key_id_fingerprint_invariants.rs` | 9 | TEST CODE | 0 | 0 |  |  |
| `src/federation/reseal_race_invariants.rs` | 7 | TEST CODE | 0 | 0 |  |  |

### D3. src/federation/edition2/ (files and directories)

| Entry | Lines | Mark | Kept items reaching it, <=3 hops (count) | <=6 hops (count) | Which (<=3 hops; up to 8) | Host-named items defined here (A1 names; up to 6) |
|---|---|---|---|---|---|---|
| `src/federation/edition2/root_grant_invariants.rs` | 4178 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/fixture_switch.rs` | 4134 | REACHED BY KEPT SURFACE | 2 | 7 | self_at_login, submit_owner_binding |  |
| `src/federation/edition2/fold.rs` | 3602 | REACHED BY KEPT SURFACE | 12 | 27 | build_caller_admission, check_withdraws_admission_as_admitted, edition2_held_reason, node_owner_binding, nodes_owned_by, owner_of, put_edition2_statement, put_genesis_bundle ... |  |
| `src/federation/edition2/payloads_invariants.rs` | 2971 | TEST CODE | 2 | 5 | owner_binding_draft, submit_owner_binding |  |
| `src/federation/edition2/genesis.rs` | 2923 | REACHED BY KEPT SURFACE | 9 | 19 | canonical_bootstrap_hints, edition2_held_reason, genesis_posture, has_accord_conferred_role, put_genesis_bundle, register_self_federation_key, self_at_login, trust_root_valid ... | GenesisAdmission |
| `src/federation/edition2/group.rs` | 2505 | REACHED BY KEPT SURFACE | 2 | 12 | register_self_federation_key, self_at_login |  |
| `src/federation/edition2/occurrence.rs` | 2390 | REACHED BY KEPT SURFACE | 6 | 14 | execute_self_roster_due, put_genesis_bundle, register_self_federation_key, self_at_login, self_roster_standing, submit_owner_binding |  |
| `src/federation/edition2/typed_invariants.rs` | 2357 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/payloads.rs` | 2219 | REACHED BY KEPT SURFACE | 4 | 11 | owner_binding_draft, register_self_federation_key, self_at_login, submit_owner_binding |  |
| `src/federation/edition2/typed.rs` | 2166 | REACHED BY KEPT SURFACE | 7 | 11 | check_withdraws_admission_as_admitted, put_edition2_statement, register_self_federation_key, rekey_family_member_add, rekey_self_occurrence_add, seat_community_member, self_at_login |  |
| `src/federation/edition2/ceremony_invariants.rs` | 1809 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/genesis_store_invariants.rs` | 1748 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/ingest.rs` | 1715 | REACHED BY KEPT SURFACE | 8 | 20 | apply_replicated_statement, put_edition2_statement, register_self_federation_key, rekey_family_member_add, rekey_self_occurrence_add, seat_community_member, self_at_login, submit_owner_binding | ReplicatedStatementOutcome, StatementOutcome |
| `src/federation/edition2/head_rule.rs` | 1680 | REACHED BY KEPT SURFACE | 5 | 9 | owner_binding_draft, rekey_family_member_add, rekey_self_occurrence_add, seat_community_member, self_at_login |  |
| `src/federation/edition2/occurrence_roster_invariants.rs` | 1656 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/fold_invariants.rs` | 1635 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/fixture_genesis.rs` | 1514 | REACHED BY KEPT SURFACE | 1 | 1 | with_signer |  |
| `src/federation/edition2/receipts_invariants.rs` | 1464 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/emit.rs` | 1330 | REACHED BY KEPT SURFACE | 14 | 19 | check_owner_binding_statement, check_withdraws_admission_as_admitted, composite_signer, delete_traces_for_agent_id_hash, edition2_held_reason, emit_attestation_self, key_record_draft, owner_binding_draft ... |  |
| `src/federation/edition2/door.rs` | 1319 | REACHED BY KEPT SURFACE | 7 | 15 | put_edition2_statement, put_genesis_bundle, register_federation_key, register_self_federation_key, self_at_login, submit_owner_binding, trust_root_valid |  |
| `src/federation/edition2/admission_unit_invariants.rs` | 1293 | TEST CODE | 0 | 6 |  |  |
| `src/federation/edition2/group_invariants.rs` | 1289 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/voices_invariants.rs` | 1272 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/halt.rs` | 1232 | REACHED BY KEPT SURFACE | 3 | 9 | put_edition2_statement, register_self_federation_key, self_at_login |  |
| `src/federation/edition2/liveness.rs` | 1187 | REACHED BY KEPT SURFACE | 7 | 24 | check_owner_binding_statement, check_withdraws_admission_as_admitted, edition2_held_reason, owner_binding_draft, register_self_federation_key, self_at_login, submit_owner_binding |  |
| `src/federation/edition2/receipts.rs` | 1177 | REACHED BY KEPT SURFACE | 5 | 15 | key_record_draft, put_genesis_bundle, register_self_federation_key, self_at_login, statement_id_of | statement_id_of |
| `src/federation/edition2/crossing_producer_invariants.rs` | 1144 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/peer_rooting.rs` | 1084 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/verdict_invariants.rs` | 1075 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/verify_vectors_replay.rs` | 1044 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/halt_lifecycle_invariants.rs` | 1027 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/store.rs` | 1025 | REACHED BY KEPT SURFACE | 2 | 2 | owner_binding_draft, submit_owner_binding | ServedStatement, StatementCursor |
| `src/federation/edition2/root_grant_production_charter_invariants.rs` | 1012 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/rootless_mesh_invariants.rs` | 1008 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/occurrence_invariants.rs` | 982 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/occurrence_route_invariants.rs` | 969 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/producer_invariants.rs` | 965 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/baked_genesis_invariants.rs` | 936 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/projection_invariants.rs` | 916 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/serve.rs` | 890 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/gc5_fold_invariants.rs` | 818 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/fixture_genesis_custody.rs` | 818 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/second_signer_invariants.rs` | 797 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/admission_unit.rs` | 759 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/fixture_genesis_invariants.rs` | 745 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/scope_resolution_invariants.rs` | 711 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/contact.rs` | 709 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/group_serve_invariants.rs` | 686 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/genesis_invariants.rs` | 679 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/signing_domain.rs` | 668 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/group_serve.rs` | 632 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/fold_gc8_invariants.rs` | 629 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/peer_rooting_invariants.rs` | 621 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/detection_producer_invariants.rs` | 608 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/group_fixtures.rs` | 604 | REACHED BY KEPT SURFACE | 1 | 1 | self_at_login |  |
| `src/federation/edition2/second_signer_voice.rs` | 599 | REACHED BY KEPT SURFACE | 3 | 4 | owner_binding_draft, self_at_login, submit_owner_binding | VoiceOutcome |
| `src/federation/edition2/produce_invariants.rs` | 585 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/halt_invariants.rs` | 572 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/key_chain_invariants.rs` | 570 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/pure_gates_invariants.rs` | 560 | TEST CODE | 0 | 6 |  |  |
| `src/federation/edition2/composite_verify_invariants.rs` | 550 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/voices.rs` | 544 | REACHED BY KEPT SURFACE | 3 | 10 | nodes_owned_by, owner_of, trust_root_valid |  |
| `src/federation/edition2/head_rule_invariants.rs` | 533 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/second_signer_voice_invariants.rs` | 531 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/typed_fixtures.rs` | 530 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/weight_column_invariants.rs` | 512 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/standing_invariants.rs` | 485 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/contact_invariants.rs` | 485 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/typed_codec_invariants.rs` | 480 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/hard_case_producer_invariants.rs` | 472 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/fixture_trust_root.rs` | 472 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/transport_rebind.rs` | 470 | REACHED BY KEPT SURFACE | 1 | 7 | edition2_held_reason |  |
| `src/federation/edition2/admission_fold_invariants.rs` | 470 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/projection.rs` | 466 | REACHED BY KEPT SURFACE | 1 | 8 | register_federation_key |  |
| `src/federation/edition2/conferral_act_instant_invariants.rs` | 461 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/bundle_root_acceptance_invariants.rs` | 461 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/composer_invariants.rs` | 452 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/content_door_invariants.rs` | 441 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/gc3_fold_invariants.rs` | 407 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/produce.rs` | 390 | REACHED BY KEPT SURFACE | 7 | 10 | composite_public_key, register_self_federation_key, rekey_family_member_add, rekey_self_occurrence_add, seat_community_member, self_at_login, submit_owner_binding | composite_public_key |
| `src/federation/edition2/relay_eligibility_invariants.rs` | 385 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/door_invariants.rs` | 384 | TEST CODE | 0 | 3 |  |  |
| `src/federation/edition2/fixture_occurrence.rs` | 367 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/liveness_invariants.rs` | 366 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/mod.rs` | 360 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/root_is_the_bundle_invariants.rs` | 348 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/emit_digest_invariants.rs` | 337 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/trust_root_group.rs` | 332 | REACHED BY KEPT SURFACE | 3 | 6 | genesis_posture, has_accord_conferred_role, trust_root_valid |  |
| `src/federation/edition2/owner_binding_rule_invariants.rs` | 326 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/serve_wait_invariants.rs` | 323 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/group_id.rs` | 316 | REACHED BY KEPT SURFACE | 2 | 9 | register_self_federation_key, self_at_login |  |
| `src/federation/edition2/accord_rescan.rs` | 305 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/typed_purge_rooted_invariants.rs` | 302 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/doors_shut_invariants.rs` | 293 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/fold_gc4_invariants.rs` | 283 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/wait_invariants.rs` | 282 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/accord_bundle_only_invariants.rs` | 280 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/rebind_held_invariants.rs` | 271 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/signing_domain_invariants.rs` | 267 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/fixture_genesis_real_custody.rs` | 265 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/group_tips_invariants.rs` | 256 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/group_codec_invariants.rs` | 246 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/composite_verify.rs` | 231 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/ingest_invariants.rs` | 226 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/recovery_signer.rs` | 224 | REACHED BY KEPT SURFACE | 3 | 8 | put_edition2_statement, register_self_federation_key, self_at_login |  |
| `src/federation/edition2/recovery_halt_invariants.rs` | 210 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/names.rs` | 210 | REACHED BY KEPT SURFACE | 3 | 21 | register_self_federation_key, self_at_login, submit_owner_binding | RowId |
| `src/federation/edition2/room_content.rs` | 209 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/verdict.rs` | 199 | REACHED BY KEPT SURFACE | 1 | 12 | self_at_login |  |
| `src/federation/edition2/accord_rescan_invariants.rs` | 198 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/pair_verify_removed_invariants.rs` | 188 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/erasure_producer_invariants.rs` | 184 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/recovery_signer_invariants.rs` | 170 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/occurrence_node_bearing_invariants.rs` | 161 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/occurrence_tx_invariants.rs` | 157 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/window_invariants.rs` | 150 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/self_check.rs` | 147 | NOT REACHED | 0 | 0 |  |  |
| `src/federation/edition2/identity_template_invariants.rs` | 139 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/earlier_form_refusal_invariants.rs` | 137 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/open_legacy_invariants.rs` | 131 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/external_claim_invariants.rs` | 109 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/rootless_parties_invariants.rs` | 108 | TEST CODE | 0 | 0 |  |  |
| `src/federation/edition2/composite.rs` | 106 | reached only at hops 4-6 | 0 | 1 |  |  |
| `src/federation/edition2/standing.rs` | 79 | NOT REACHED | 0 | 0 |  |  |

## SCRIPTS (everything above that is not hand-read can be regenerated)

Order: `engine_methods.py ROOT > engine_methods.tsv`; `dirtrait.py ROOT > dirtrait.txt`; `hostcalls.py` (imported by the others; reads the two host files); `server_dir_calls.py /home/emoore/CIRISServer-06 c7ca1de4 dirtrait.txt > server_dir_calls.tsv`; `trace2.py ROOT roots.txt 4 reach3.tsv > trace_h3.tsv` and `trace2.py ROOT roots.txt 7 reach6.tsv`; `freefns.py ROOT > freefns.tsv`; `pyo3_count.py ROOT`; `agent_py.py ROOT > agent_py.tsv`; `agent_section.py`; `build_doc.py ROOT part_A.md`; `build_doc2.py ROOT part_CD.md`; `assemble.py OUT`. `roots.txt` = the 45 production Engine method names plus `name@path` for each free function in `freefns.tsv` whose sections include A or E and whose resolution is exact (48 of them). `show.py ROOT NAME [path] [maxlines]` prints a function body with comments dropped (used for reading). Hand-read inputs: `b_engine.md`, `b_free.md`, `head.md`. Run everything with `python3 -I` (no cargo, nothing written under the persist tree).

### `engine_methods.py`

```python
#!/usr/bin/env python3 -I
"""List every `pub fn` / `pub async fn` in an `impl Engine`/`impl crate::Engine` block
(src/engine.rs, src/federation/goal.rs, src/cirisnode/rows.rs): name, file, start/end line,
preceding #[cfg(...)] attrs. Output TSV. Brace matching skips strings, chars, comments (approximate)."""
import re, sys, json
ROOT = sys.argv[1]
FILES = ["src/engine.rs", "src/federation/goal.rs", "src/cirisnode/rows.rs"]

def strip_mask(src):
    """Return src with comments/strings/char literals blanked (same length) so braces count right."""
    out = list(src); i = 0; n = len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i); j = n if j < 0 else j
            for k in range(i, j): out[k] = " "
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2); j = n if j < 0 else j + 2
            for k in range(i, j):
                if src[k] != "\n": out[k] = " "
            i = j
        elif c == 'r' and re.match(r'r#*"', src[i:i+4]):
            m = re.match(r'r(#*)"', src[i:]); h = m.group(1)
            end = '"' + h; j = src.find(end, i + len(m.group(0))); j = n if j < 0 else j + len(end)
            for k in range(i, j):
                if src[k] != "\n": out[k] = " "
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            j += 1
            for k in range(i, min(j, n)):
                if src[k] != "\n": out[k] = " "
            i = j
        elif c == "'":
            m = re.match(r"'(\\.[^']*|[^\\'])'", src[i:i+12])
            if m:
                for k in range(i, i + len(m.group(0))): out[k] = " "
                i += len(m.group(0))
            else:
                i += 1
        else:
            i += 1
    return "".join(out)

def match_brace(m, start):
    d = 0; i = start
    while i < len(m):
        if m[i] == "{": d += 1
        elif m[i] == "}":
            d -= 1
            if d == 0: return i
        i += 1
    return len(m) - 1

rows = []
for f in FILES:
    src = open(f"{ROOT}/{f}").read(); m = strip_mask(src)
    line_of = lambda pos: src.count("\n", 0, pos) + 1
    for im in re.finditer(r'^impl(?:<[^>]*>)?\s+(?:crate::)?Engine\b[^{]*\{', m, re.M):
        ib = im.end() - 1; ie = match_brace(m, ib)
        for fm in re.finditer(r'^    pub(?:\(crate\))?\s+(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)', m[ib:ie], re.M):
            pos = ib + fm.start()
            vis = "pub(crate)" if "pub(crate)" in fm.group(0) else "pub"
            bs = m.find("{", ib + fm.end()); sc = m.find(";", ib + fm.end())
            if bs < 0: continue  # impl methods always have bodies (a `;` may sit inside `[u8; 32]`)
            be = match_brace(m, bs)
            # preceding attrs
            pre = src[:pos].rstrip().split("\n"); attrs = []
            k = len(pre) - 1
            while k >= 0 and (pre[k].strip().startswith("#[") or pre[k].strip().startswith("///") or pre[k].strip() == "" ):
                if pre[k].strip().startswith("#["): attrs.append(pre[k].strip())
                k -= 1
            cfg = ";".join(a for a in attrs if "cfg" in a)
            rows.append((fm.group(1), vis, f, line_of(pos), line_of(be), cfg))
print("name\tvis\tfile\tstart\tend\tcfg")
for r in rows: print("\t".join(map(str, r)))
```

### `_em.py`

```python
import re
def strip_mask(src):
    """Return src with comments/strings/char literals blanked (same length) so braces count right."""
    out = list(src); i = 0; n = len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i); j = n if j < 0 else j
            for k in range(i, j): out[k] = " "
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2); j = n if j < 0 else j + 2
            for k in range(i, j):
                if src[k] != "\n": out[k] = " "
            i = j
        elif c == 'r' and re.match(r'r#*"', src[i:i+4]):
            m = re.match(r'r(#*)"', src[i:]); h = m.group(1)
            end = '"' + h; j = src.find(end, i + len(m.group(0))); j = n if j < 0 else j + len(end)
            for k in range(i, j):
                if src[k] != "\n": out[k] = " "
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            j += 1
            for k in range(i, min(j, n)):
                if src[k] != "\n": out[k] = " "
            i = j
        elif c == "'":
            m = re.match(r"'(\\.[^']*|[^\\'])'", src[i:i+12])
            if m:
                for k in range(i, i + len(m.group(0))): out[k] = " "
                i += len(m.group(0))
            else:
                i += 1
        else:
            i += 1
    return "".join(out)

def match_brace(m, start):
    d = 0; i = start
    while i < len(m):
        if m[i] == "{": d += 1
        elif m[i] == "}":
            d -= 1
            if d == 0: return i
        i += 1
    return len(m) - 1
```

### `dirtrait.py`

```python
#!/usr/bin/env python3 -I
"""Names of every method of `pub trait FederationDirectory` (src/federation/mod.rs). Prints one per line."""
import re, sys
src = open(sys.argv[1] + "/src/federation/mod.rs").read()
i = src.index("pub trait FederationDirectory"); j = src.index("\n}\n", i)
print("\n".join(re.findall(r'^    (?:async\s+)?fn\s+(\w+)', src[i:j], re.M)))
```

### `hostcalls.py`

```python
#!/usr/bin/env python3 -I
"""Parse the host call files into name sets. Server: lines `Engine::x\tfiles` per section (A prod, B restored, C test).
Edge: hand-transcribed from /tmp/v62-edge47-persist-surface.md sections 2 and 5 (production/test)."""
import re, sys
srv = open("/tmp/server-0.6-persist-calls.md").read().split("\n")
sec = None; out = {"A": {}, "B": {}, "C": {}}
for l in srv:
    m = re.match(r'## ([ABC])\. ', l)
    if m: sec = m.group(1); continue
    m = re.match(r'(Engine::\w+)\t(.*)', l)
    if m and sec: out[sec][m.group(1)[8:]] = m.group(2)
EDGE_PROD = ["federation_directory","put_edition2_statement","apply_replicated_statement","put_genesis_bundle","edition2_held_reason","open_mls_state"]
EDGE_TEST = ["with_signer","with_signer_pre_genesis","register_self_federation_key","genesis_in_force","state_community_founding","sign_draft"]
if __name__ == "__main__":
    for k in "ABC": print(k, len(out[k]), sorted(out[k]))
```

### `classify.py`

```python
import re
STATEMENT = set("""edition2_statements_about edition2_voices edition2_first_held_us edition2_rows_naming edition2_objects put_edition2_object
put_edition2_genesis put_edition2_statement edition2_statements_since edition2_statement edition2_statement_ids_since admission_unit_rows""".split())
UNRELATED_RE = re.compile(r'^(purge_|withdrawn_bytes_evictor|add_peer_record|remove_peer_record|update_peer_|peer_metadata_for|try_acquire_shared|heartbeat_shared|lookup_shared_instance|release_shared|put_dial_hints|dial_hints_for|list_dial_hints|remove_dial_hints|blackhole_rules_surface|edge_detection_surface|record_announced_peer|list_announced_peers|node_key_id|hardware_attestation_policy|as_dyn_directory|get_goal|list_goals|put_wholeness_witness|list_wholeness|last_witness|reconcile_peer_witnesses|list_witness_peer_ids|compare_stored_witnesses|list_witness_equivocations|peer_quota_observation|insert_known_wire_hash|known_wire_hash_contains|list_known_wire_hashes_since|evict_known_wire_hashes|list_wire_hashes_since|list_key_plane_wire_hashes_since|rebuild_signed_wire_index|list_held_fountain_content|evict_fountain_content)')
def classify(name):
    if name in STATEMENT: return "S"
    if UNRELATED_RE.match(name): return "U"
    return "D"
```

### `server_dir_calls.py`

```python
#!/usr/bin/env python3 -I
"""Directory-trait method call sites in the Server tree at a commit (git grep, read-only): `.name(` for every FederationDirectory
trait method name. NAME-BASED: a same-named method on another type is counted. Usage: server_dir_calls.py SERVER_REPO COMMIT TRAITFILE"""
import subprocess, sys, re, collections
repo, commit, tf = sys.argv[1:4]
names = open(tf).read().split()
out = subprocess.run(["git", "-C", repo, "grep", "-n", "-E", r"\.(" + "|".join(names) + r")\s*\(", commit, "--", "src", "tools", "tests", "benches", "examples"],
                     capture_output=True, text=True).stdout
prod = collections.defaultdict(set); test = collections.defaultdict(set)
for l in out.splitlines():
    m = re.match(r'[0-9a-f]+:([^:]+):\d+:(.*)', l)
    if not m: continue
    f, text = m.groups()
    if text.lstrip().startswith("//"): continue
    for n in set(re.findall(r'\.(' + "|".join(names) + r')\s*\(', text)):
        (test if f.split("/")[0] in ("tests", "benches", "examples") or "/tests/" in f else prod)[n].add(f)
print("method\tprod_files\ttest_files\tprod_file_list")
for n in sorted(set(prod) | set(test)):
    print(f"{n}\t{len(prod[n])}\t{len(test[n])}\t{';'.join(sorted(prod[n]))[:200]}")
```

### `agent_py.py`

```python
#!/usr/bin/env python3 -I
"""For each Agent-called Python method (names from AGENT_PERSIST_SURFACE.txt, production section), find the fn in the pymethods
blocks of src/ffi/pyo3.rs and list: line, body lines, crate paths called (`crate::a::b::f(`), FederationDirectory trait methods
called (`.name(`), other backend methods (`.name(` that is a backend/trait method name in src/store), and Engine fns."""
import re, sys, os
D = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, D)
from _em import strip_mask, match_brace
from classify import classify
ROOT = sys.argv[1]; AG = "/home/emoore/agent-persist-surface/AGENT_PERSIST_SURFACE.txt"
names = []; sec = None
for l in open(AG):
    if l.startswith("## "): sec = l; continue
    if sec and "ENGINE METHODS - production" in sec and "|" in l and not l.startswith("#"): names.append(l.split("|")[0].strip())
TRAIT = set(open(D + "/dirtrait.txt").read().split())
s = open(ROOT + "/src/ffi/pyo3.rs").read(); m = strip_mask(s)
blocks = []
for pm in re.finditer(r'#\[pymethods\]', m):
    ib = m.find("{", pm.end()); blocks.append((ib, match_brace(m, ib)))
print("name\tline\tbody\tcrate_paths\tdirectory_methods(class)\tother")
for n in names:
    found = False
    for ib, ie in blocks:
        for fm in re.finditer(r'^    (?:pub\s+)?fn\s+' + re.escape(n) + r'\b', m[ib:ie], re.M):
            st = ib + fm.start(); bs = m.find("{", st)
            # skip signature braces: first '{' after the ')' ... fine for these
            be = match_brace(m, bs); body = m[bs:be]
            paths = sorted({p for p in re.findall(r'crate::((?:\w+::)+\w+)\s*\(', body)})
            dm = sorted({x for x in re.findall(r'\.(\w+)\s*\(', body) if x in TRAIT})
            eng = sorted({x for x in re.findall(r'(?:engine|inner)\.(\w+)\s*\(', body)})
            print(f"{n}\t{s.count(chr(10),0,st)+1}\t{s.count(chr(10),bs,be)+1}\t{';'.join(paths)[:230]}\t{';'.join(x+'('+classify(x)+')' for x in dm)}\t{';'.join(eng)}")
            found = True; break
        if found: break
    if not found: print(f"{n}\tNOT IN pymethods\t\t\t\t")
```

### `agent_section.py`

```python
#!/usr/bin/env python3 -I
"""agent_section.py: reads /home/emoore/agent-persist-surface/AGENT_PERSIST_SURFACE.txt and agent_py.tsv (agent_py.py output);
writes agent_A.md (table A5: the Agent's items) and agent_B.md (B4: each of the 98 classified) and agent_C.md (C3: Python items not called)."""
import re, os, collections
D = os.path.dirname(os.path.abspath(__file__))
AG = "/home/emoore/agent-persist-surface/AGENT_PERSIST_SURFACE.txt"
prod = []; test = []; sec = ""; mod = []; modt = []; drop = {}
for l in open(AG):
    l = l.rstrip("\n")
    if l.startswith("## "): sec = l; continue
    if not l or l.startswith("#") or l.startswith("("): continue
    if "ENGINE METHODS - production" in sec: prod.append([x.strip() for x in l.split("|")])
    elif "ENGINE METHODS - test-only" in sec: test.append([x.strip() for x in l.split("|")])
    elif "MODULE-LEVEL (ciris_server" in sec: mod.append([x.strip() for x in l.split("|")])
    elif "MODULE-LEVEL - test-only" in sec: modt.append([x.strip() for x in l.split("|")])
    elif "DROPPABLE" in sec: drop[l.split("|")[0].strip()] = l.split("|", 1)[1].strip()
py = {}
for i, l in enumerate(open(D + "/agent_py.tsv")):
    if i == 0: continue
    c = l.rstrip("\n").split("\t"); py[c[0]] = c
GONE = {"audit_canonicalize_for_signing", "local_pqc_sign", "local_sign", "local_sign_hybrid", "verify_hybrid", "resolve_scoped_consent"}
U = "UNRELATED"; RN = "READ-NEEDS-REPLACEMENT"; PR = "PRODUCER"
cls = {}
def own(prefix_desc, names, c=U, note=""):
    for n in names: cls[n] = (c, prefix_desc, note)
for n in py:
    for pre, d in [("secrets_", "the secrets table (`secrets::sqlite::SqliteSecretsBackend`)"), ("task_", "the tasks table (`tasks::sqlite`)"), ("thought_", "the thoughts table (`thoughts::sqlite`)"),
                   ("ticket_", "the tickets table (`tickets::sqlite`)"), ("correlation_", "the correlations table (`correlations::sqlite`)"), ("deferral_", "the deferral reports table (`deferral_reports::sqlite`)"),
                   ("incident_", "the incidents table (`incident::sqlite`)"), ("cirisgraph_", "the graph tables (`graph::sqlite::SqliteGraphBackend`)"), ("tsdb_", "the telemetry summaries (`telemetry::sqlite`)"),
                   ("wa_cert_", "the Agent's wa_cert table (`wa_cert::sqlite`)"), ("service_token_revocation_", "the token revocation table (`service_token_revocation::sqlite`)"),
                   ("audit_", "the hash-chained audit log (`audit::sqlite` / `audit::verify`)")]:
        if n.startswith(pre): cls[n] = (U, d, "")
cls["audit_signing_preimage"] = None
own("pure canonicalization (`audit::verify::canonical_bytes_for_entry`)", ["audit_canonicalize_for_hash"])
own("the maintenance tables (`maintenance::{sqlite,postgres}`)", ["maintain", "maintenance_prune_audit_chain"])
own("the legacy SQLite-to-persist graph migration (`legacy_migration::sqlite`)", ["run_legacy_graph_migration"])
own("the creation-ceremonies table (`creation_ceremonies::sqlite`)", ["ceremony_record"])
own("engine teardown (`ffi::teardown::retire_payload`)", ["close"])
own("the local signer's key material (`self.local_signer`; no store read)", ["local_key_id", "local_public_key_b64", "local_pqc_public_key_b64", "local_derived_key_id"])
own("signer public keys plus the backend's content KEM identity (same as `Engine::local_identity_aggregate`); no directory read", ["local_identity_aggregate"], U, "Server also marks droppable")
cls["attestation_upsert_local"] = ("WRITES DERIVED", "`local_attestation_write` -> backend `attestation_upsert_local` (the attestation row table, local tier); no statement is made", "RETIRE-class: writes a derived row the new design does not store")
cls["attestation_insert_local"] = ("WRITES DERIVED", "same, insert form (`attestation_insert_local`)", "same")
cls["list_attestations"] = ("READS DERIVED", "`ceg::ReadEngine::list_attestations` over the attestation table", "Server also marks droppable")
cls["list_scores"] = ("READS DERIVED", "directory `list_scores` (attestation rows of type `scores`)", "feeds my_data export")
cls["list_consent_peers"] = ("READS DERIVED", "directory `list_consent_peers` (consent tables)", "Agent: fallback only; droppable")
cls["consent_peers_by_principals"] = ("READS DERIVED", "`Engine::consent_peers_by_principals` (consent tables, attestation rows, steward bindings)", "Server marks droppable")
cls["resolve_scoped_consent_by_principals"] = ("READS DERIVED", "`resolve_scoped_consent_by_principals` (consent fold over attestation rows)", "not in the Server's list")
cls["community_trust_consent_json"] = ("READS DERIVED", "`community_trust_consent_for` (attestation rows via `list_composers_referencing_any`)", "Server marks droppable")
cls["describe_crossing"] = ("READS DERIVED", "`federation::crossing::describe` + directory `get_attestation`", "audience change preview")
cls["enter_mesh"] = ("WRITES DERIVED + OLD PRODUCER", "directory `enter_mesh`: crosses a local attestation row to the federation tier and signs it (crossing.rs; the switch map lists `crossing.rs:1784` among callers of the old door)", "BELIEVED: the old door")
cls["widen_audience"] = ("WRITES DERIVED + OLD PRODUCER", "directory `widen_audience`: re-states a row with a wider audience (`widen_by_restatement` -> `put_statement_with_origin`)", "BELIEVED: the old door")
cls["lookup_public_key"] = ("READS DERIVED", "directory `lookup_public_key` (the keys projection `federation_keys`)", "122 call sites inside persist; the projection is not written by the new door")
cls["register_public_key"] = ("WRITES DERIVED", "`register_accord_public_key` (verifies, then writes the keys projection)", "BELIEVED from the first lines; same projection as `Engine::register_federation_key`, which the Server marks droppable")
cls["register_self_federation_key"] = (PR, "`Engine::register_self_federation_key` via `shared_view` (builds, signs and puts the node's `key:record` through `put_statement_with_origin`)", "no `ask::produce` equivalent")
cls["list_canonical_servers"] = ("READS DERIVED", "backend `list_canonical_servers` (keys projection filtered)", "Server marks droppable")
cls["canonical_bootstrap_hints"] = (RN, "`edition2::genesis::genesis_in_force` -> `bootstrap_hints` (statement store + fold state)", "same NEW genesis-in-force read as B1")
cls["owner_of_json"] = (RN, "`federation::admission::owner_of` (attestation rows into the Kernel owner rule)", "same NEW owner read as B1")
for n in GONE: cls[n] = ("GONE AT HEAD", "no `fn` of that name in `src/ffi/pyo3.rs`", "")
cls["local_sign"] = cls["local_pqc_sign"] = ("GONE AT HEAD", "removed in v62 (pyo3.rs:833: 'the lone-half verbs `sign`, `local_sign` and `local_pqc_sign` are removed'); replaced by `sign_composite(domain, message)`", "Agent calls it at substrate_signing.py:67-68")
cls["local_sign_hybrid"] = ("GONE AT HEAD", "no such method; `sign_composite` is the v62 verb (BELIEVED the replacement)", "Agent calls it at substrate_signing.py:57-58 (getattr)")
cls["verify_hybrid"] = ("GONE AT HEAD", "no such method in pyo3.rs (Server's file also lists `verify_hybrid` as PLACEHOLDER); `verify_composite_via_directory` exists (BELIEVED the replacement)", "Agent: substrate_signing.py:120-123")
cls["audit_canonicalize_for_signing"] = ("GONE AT HEAD", "no such method; `audit_signing_preimage` exists (BELIEVED the replacement; Agent's own droppable list says use Verify's `jcs_canonicalize`)", "")
cls["resolve_scoped_consent"] = ("GONE AT HEAD", "no such method (also absent from the 0.5.254 wheel; the Agent probes it with getattr and falls back)", "")
w = []; P = w.append
# A5
A = []; a = A.append
a("## AGENT (Python surface): the Agent's items\n")
a("Source: `/home/emoore/agent-persist-surface/AGENT_PERSIST_SURFACE.txt` (generated by script; scripts beside it). CIRISAgent `origin/main` `baeca7ae46c3` (v2.24.1-stable), probed against the `ciris-server` 0.5.254 wheel. **This is the list for the code that ships today; Agent 3.0 has not started and the list will be re-scanned before it.** The Agent imports persist only through the `ciris_server` wheel (`_substrate.py`), never the standalone `ciris_persist` module (one legacy tool aside). Caller below = `Agent (Python)`. Stated need = the one-word need from that file. `Marked` = the Agent's own droppable list (DROPPABLE) or 'ALREADY GONE'.\n")
a("| Python name | Need | Agent prod call sites | Marked by the Agent | Also named by | Wheel 0.5.254 | pyo3.rs at HEAD |"); a("|---|---|---|---|---|---|---|")
srv_drop = {"canonical_bootstrap_hints": "Server", "list_canonical_servers": "Server", "consent_peers_by_principals": "Server", "list_attestations": "Server", "local_derived_key_id": "Server", "local_identity_aggregate": "Server", "register_self_federation_key": "Server", "register_federation_key": "Server", "owner_of_json": "Server (as `owner_of`)", "community_trust_consent_json": "Server (as `community_trust_consent_for`)", "lookup_public_key": "Server (directory)", "list_consent_peers": "Server (directory)", "attestation_upsert_local": "Server (directory)", "attestation_insert_local": "Server (directory)", "resolve_scoped_consent_by_principals": "Server tests"}
for r in prod:
    n = r[0]; sites = r[3] if len(r) > 3 else ""
    mk = ("DROPPABLE: " + drop[n]) if n in drop else ("ALREADY GONE" if n == "resolve_scoped_consent" else "-")
    a(f"| `{n}` | {r[1]} | {sites} | {mk} | {srv_drop.get(n, '-')} | {r[2]} | {'GONE' if n in GONE else 'present (line ' + py[n][1] + ')'} |")
for r in test: a(f"| `{r[0]}` (TEST ONLY) | {r[1]} | {r[3]} test site | - | Server tests | {r[2]} | present |")
a("")
a("Constructor forms: `Engine(dsn, signing_key_id, scrubber=, identity_dir=, keystore_alias=, create_identity_if_missing=)` and the two-positional form (core.py:643, :735).")
a("")
a("Module-level names the Agent uses from the wheel that are persist's: `Engine`, `NotFound`, `reset_engine` (a persist `#[pyfunction]`, present), `init_tracing`, `consent_disclosure`, `egress_scrub`, `verify_ffi_path` (the last four are not persist `#[pyfunction]`s at HEAD; BELIEVED they are the Server wheel's own). Test-only: `analyze_consent_stance`, `author_federation_consent`. Exceptions: `NotFound` is caught; no other persist exception class or constant is matched by name. The non-persist names it lists (`cli`, `desktop_launcher`, `upgrade`, `LensClient`, `resolve_bearer`, ...) are not persist and are not counted.")
a("")
open(D + "/agent_A.md", "w").write("\n".join(A) + "\n")
# B4
B = []; b = B.append
b("### B4. The Agent's 98 production Python methods, classified (same scheme as B1)\n")
b("How: each name is looked up in the `#[pymethods]` blocks of `src/ffi/pyo3.rs` (`agent_py.py`, line numbers in the table in A) and its body read by script for crate paths and directory calls; the UNRELATED ones I confirmed from the backend type each body constructs (every one builds its own `<Thing>Backend::new(..)` on the shared pool and calls it: that is the one-line confirmation). Two Engine-method classes beyond B1's: WRITES DERIVED / READS DERIVED (a Python verb that reads or writes a derived table and has no Engine method of its own) and GONE AT HEAD (no such `fn` in pyo3.rs at HEAD; the Agent will fail or fall back).\n")
b("| Python method (pyo3.rs line) | Class | What it reaches (body) | Note | Basis |"); b("|---|---|---|---|---|")
counts = collections.Counter()
for r in prod:
    n = r[0]; c = cls.get(n)
    if c is None: c = (U, "(unclassified)", "")
    counts[c[0]] += 1
    line = py[n][1] if n in py and py[n][1].isdigit() else "-"
    basis = "READ body" if c[0] not in ("GONE AT HEAD",) else "READ (grep of the file)"
    if n in ("register_public_key", "enter_mesh", "widen_audience", "describe_crossing"): basis = "READ the head of the body; BELIEVED the callee"
    b(f"| `{n}` ({line}) | {c[0]} | {c[1]} | {c[2] or '-'} | {basis} |")
b("")
b("Totals by class: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items(), key=lambda x: -x[1])) + f" (of {len(prod)}).")
b("")
fl = [n for n, c in cls.items() if c and c[0] not in (U,) and n in {r[0] for r in prod}]
b("**Flagged (reach a DERIVED TABLE, the OLD door or old producers, or are gone):** " + ", ".join(f"`{n}`" for n in sorted(fl)) + ".")
b("")
open(D + "/agent_B.md", "w").write("\n".join(B) + "\n")
# C3
tot = 605
found = sum(1 for r in prod if r[0] not in GONE) + sum(1 for r in test if r[0] not in GONE)
C = []; c_ = C.append
c_("### C3. The Python side, counted against the Agent's list\n")
c_(f"`#[pymethods]` methods in `src/ffi/pyo3.rs`: {tot} (599 + 6). The Agent's production list names {len(prod)} methods; {len(GONE & {r[0] for r in prod})} of those have no `fn` of that name at HEAD (`{'`, `'.join(sorted(GONE))}`); {len(prod) - len(GONE & {r[0] for r in prod})} resolve. Counting the one test-only method (`register_federation_key`, present) the Agent uses {found} distinct pymethods. So **{tot - found} of {tot} pymethods are not called by the Agent** (and not by Server or Edge): the Python-side delete candidates, before the Agent 3.0 re-scan.")
c_("")
c_("`#[pyfunction]`s: 15 at HEAD; the Agent uses `reset_engine` (1); 14 are not called by it (`_test_inject_panic`, `engine_teardown_wait`, `set_caller_scope`, `engine_teardowns_in_flight`, `persist_field_conformance`, `namespace_manifest_version`, `transform_algebra_hash`, `accord_threshold_for`, `earlier_form_doors_shut`, `key_grant_refusal_is_retryable`, `dimension_rejection_is_retryable`, `attestation_wire_hash`, `panic_count`, `install_panic_logger`). The Agent's `consent_disclosure`, `egress_scrub`, `init_tracing`, `verify_ffi_path` are not among persist's 15 (BELIEVED the Server wheel's).")
c_("")
c_("Among the pymethods the Agent does not call, the ones that wrap kept production Engine methods are only those the Server or Edge keep; the rest are the 235 Engine delete candidates' wrappers plus Python-only verbs. The other FFI files (`directory_capsule.rs` and the rest of `src/ffi/`) are not part of the Agent's list.")
c_("")
open(D + "/agent_C.md", "w").write("\n".join(C) + "\n")
print(counts, found)
```

### `trace2.py`

```python
#!/usr/bin/env python3 -I
"""trace2.py ROOT methods.txt MAXDEPTH -> TSV: method, depth, class, dirmethod, via (first path).
Closure over name-resolved calls (skip names with >6 defs; self.<EngineMethod> followed). Name-based, NOT a call graph."""
import re, sys, os, glob, csv, json
D = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, D)
from _em import strip_mask, match_brace
from classify import classify
ROOT = sys.argv[1]; MAXD = int(sys.argv[3])
TRAIT = set(open(D + "/dirtrait.txt").read().split())
files = glob.glob(ROOT + "/src/**/*.rs", recursive=True)
SRC = {f: open(f).read() for f in files}; MASK = {f: strip_mask(SRC[f]) for f in files}
IDX = {}
for f in files:
    m = MASK[f]
    for fm in re.finditer(r'\bfn\s+(\w+)', m):
        i = fm.end(); j = i
        while j < len(m) and m[j] not in "{;": j += 1
        # skip generics / where / paren content containing ';' is rare except [u8; 32]: handle by depth scan
        depth = 0; j = i
        while j < len(m):
            c = m[j]
            if c in "([<": depth += 1 if c != "<" else 0
            if c in ")]": depth -= 1
            if c == "{" and depth <= 0: break
            if c == ";" and depth <= 0: break
            j += 1
        if j < len(m) and m[j] == "{":
            IDX.setdefault(fm.group(1), []).append((f, j, match_brace(m, j), m.count("\n", 0, fm.start()) + 1))
EM = {r["name"] for r in csv.DictReader(open(D + "/engine_methods.tsv"), delimiter="\t")}
SKIP = set("if match while for loop Some Ok Err None Box Vec Arc String format vec matches assert assert_eq new default clone from into map unwrap iter collect".split())
def scan(f, bs, be):
    b = MASK[f][bs:be + 1]
    meth = {m.group(1) for m in re.finditer(r'\.(\w+)\s*\(', b)}
    calls = {m.group(1) for m in re.finditer(r'(?<![\w.])((?:\w+::)*\w+)\s*(?:::<[^>]*>)?\(', b)}
    return meth, calls
res = {}
for name in open(sys.argv[2]).read().split():
    if "@" in name:   # free fn: name@path-substring
        nm, sub = name.split("@"); ed = [d for d in IDX.get(nm, []) if sub in d[0]]; name = nm + "@" + sub
    else:
        ed = [d for d in IDX.get(name, []) if d[0].endswith("src/engine.rs") or d[0].endswith("goal.rs") or d[0].endswith("cirisnode/rows.rs")]
    if not ed: continue
    out = {}   # dirmethod -> (depth, via)
    old = {}
    frontier = [(name, ed, 0, name)]
    seen_defs = {(d[0], d[1]) for d in ed}
    reach = {}
    for d in ed: reach[d[0]] = 0
    def resolve(c, from_file):
        """Precision rules (the first version fell back to every same-named fn when a qualified call's module did not match,
        which let `clock::now()` reach any `now` in the tree): a qualified call resolves only to a def whose file or directory
        is the named module; `self::X` only to the Engine impl files; `Type::f` or a bare call only to the same file, or, for a
        bare call with at most 2 defs, to a def under the same two-level directory (src/<top>/<sub>)."""
        parts = c.split("::"); last = parts[-1]
        ds = IDX.get(last, [])
        if not ds: return []
        if parts[0] == "self" and len(parts) == 2:
            return [d for d in ds if d[0].endswith(("src/engine.rs", "goal.rs", "cirisnode/rows.rs"))]
        if len(parts) >= 2:
            mod = parts[-2]
            if mod[:1].isupper() or mod in ("Self",):
                return [d for d in ds if d[0] == from_file]
            if mod in ("super", "crate", "self"):
                return [d for d in ds if os.path.dirname(d[0]) == os.path.dirname(from_file)][:3]
            q = [d for d in ds if os.path.basename(d[0]) == mod + ".rs" or os.path.basename(os.path.dirname(d[0])) == mod]
            return q[:4]
        same = [d for d in ds if d[0] == from_file]
        if same: return same
        top = os.sep.join(from_file.split(os.sep)[:-1])
        near = [d for d in ds if os.path.dirname(d[0]) == top or os.path.dirname(d[0]).startswith(top)]
        return near if 0 < len(near) <= 2 else []
    while frontier:
        nxt = []
        for fn, defs, depth, via in frontier:
            for (f, bs, be, ln) in defs:
                meth, calls = scan(f, bs, be)
                for m in meth:
                    if m in TRAIT and (m not in out or out[m][0] > depth + 1):
                        out[m] = (depth + 1, via)
                body = MASK[f][bs:be + 1]
                for mo in re.finditer(r'\b((?:ingest|attestation_emit|second_signer_voice|group|occurrence|typed|key_grant|fold|projection)::\w+|put_statement\w*|put_admitted_row\w*|emit_statement|state_\w+)\s*\(', body):
                    old.setdefault(mo.group(1), (depth + 1, via))
                if depth + 1 >= MAXD: continue
                cand = {c for c in calls if c.split("::")[-1] not in SKIP} | {"self::" + m for m in meth if m in EM}
                for c in cand:
                    if c.split("::")[-1] in TRAIT: continue
                    ds = [d for d in resolve(c, f) if (d[0], d[1]) not in seen_defs]
                    if ds:
                        for d in ds:
                            seen_defs.add((d[0], d[1])); reach.setdefault(d[0], depth + 1)
                        nxt.append((c, ds, depth + 1, via + ">" + c.split("::")[-1]))
        frontier = nxt
    res[name] = {"dir": out, "old": old, "reach": reach}
if len(sys.argv) > 4:
    rw = csv.writer(open(sys.argv[4], "w"), delimiter="\t"); rw.writerow(["root", "depth", "file"])
    for k in sorted(res):
        for f, dp in sorted(res[k]["reach"].items()): rw.writerow([k, dp, os.path.relpath(f, ROOT)])
w = csv.writer(sys.stdout, delimiter="\t")
w.writerow(["method", "depth", "class", "dir_method", "via"])
for k in sorted(res):
    for d, (dp, via) in sorted(res[k]["dir"].items(), key=lambda x: (x[1][0], x[0])):
        w.writerow([k, dp, classify(d), d, via])
    for o, (dp, via) in sorted(res[k]["old"].items()):
        w.writerow([k, dp, "OLD", o, via])
```

### `freefns.py`

```python
#!/usr/bin/env python3 -I
"""Resolve the host-named free functions (paths in the Server and Edge files) to their definitions.
Output TSV: path | callers | def file:line | async | size lines | resolution (exact-module / by-name / NOT FOUND) | sections (A prod, B restored, C test; E Edge)."""
import re, sys, os, glob
D = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, D)
from _em import strip_mask, match_brace
ROOT = sys.argv[1]
defs = {}
for f in glob.glob(ROOT + "/src/**/*.rs", recursive=True):
    s = open(f).read(); m = strip_mask(s)
    for fm in re.finditer(r'^\s*pub(?:\(crate\))?\s+(async\s+)?fn\s+(\w+)', m, re.M):
        j = fm.end(); depth = 0
        while j < len(m):
            c = m[j]
            if c in "([": depth += 1
            if c in ")]": depth -= 1
            if c in "{;" and depth <= 0: break
            j += 1
        size = s.count("\n", fm.start(), match_brace(m, j)) + 1 if j < len(m) and m[j] == "{" else 0
        defs.setdefault(fm.group(2), []).append((os.path.relpath(f, ROOT), s.count("\n", 0, fm.start()) + 1, bool(fm.group(1)), size))
srv = open("/tmp/server-0.6-persist-calls.md").read().split("\n")
sec = None; paths = {}
for l in srv:
    mm = re.match(r'## ([ABC])\. ', l)
    if mm: sec = mm.group(1); continue
    mm = re.match(r'(ciris_persist::\S+?)( PLACEHOLDER)?\t(.*)', l)
    if mm and sec: paths.setdefault(mm.group(1), {})[sec] = (mm.group(3), bool(mm.group(2)))
edge = ["ask::route_read::route_of_node","ask::route_read::nodes_at","ask::reads::node_routes_changed_since","ask::reads::feed_item","ask::hello::route_admission_set","ask::accord::accord_set","ask::audience::may_receive","federation::edition2::receipts::statement_id_of"]
for e in edge: paths.setdefault("ciris_persist::" + e, {})["E"] = ("Edge store_port/persist.rs", False)
print("path\tsections\tdef\tasync\tsize\tresolution\tplaceholder\tcallers")
for p in sorted(paths):
    segs = p.split("::")[1:]
    last = segs[-1]
    if not re.match(r'^[a-z_][a-z0-9_]*$', last) or last in ("prelude",): continue
    cands = defs.get(last, [])
    if not cands: continue
    mod = segs[-2] if len(segs) > 1 else ""
    is_module = bool(glob.glob(ROOT + "/src/**/" + last + ".rs", recursive=True) or glob.glob(ROOT + "/src/**/" + last + "/mod.rs", recursive=True))
    assoc = len(segs) > 1 and segs[-2][:1].isupper()
    ex = [c for c in cands if os.path.basename(c[0]) == mod + ".rs" or os.path.basename(os.path.dirname(c[0])) == mod]
    res = "exact-module" if ex else "by-name(%d defs)" % len(cands)
    if is_module and not ex: continue            # the path names a module, not a function
    if assoc: res = "associated fn of " + segs[-2] + ("; by-name(%d defs)" % len(cands)); 
    if not ex and not assoc and len(cands) > 1: res = "AMBIGUOUS(%d defs)" % len(cands)
    use = ex or cands
    if assoc and len(cands) > 3: use = []
    secs = "".join(sorted(paths[p])); ph = any(v[1] for v in paths[p].values())
    callers = "; ".join(f"{k}:{v[0]}" for k, v in sorted(paths[p].items()))[:160]
    for c in use[:3]:
        print(f"{p[len('ciris_persist::'):]}\t{secs}\t{c[0]}:{c[1]}\t{'async' if c[2] else 'sync'}\t{c[3]}\t{res}\t{'PLACEHOLDER' if ph else ''}\t{callers}")
```

### `pyo3_count.py`

```python
#!/usr/bin/env python3 -I
"""Count #[pyfunction] fns and #[pymethods] methods in src/ffi/pyo3.rs (+ src/ffi/pyo3/*.rs). Prints per-block counts and the names."""
import re, sys, os, glob
D = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, D)
from _em import strip_mask, match_brace
ROOT = sys.argv[1]
tot_m = 0; tot_f = 0; names = []
for f in [ROOT + "/src/ffi/pyo3.rs"] + sorted(glob.glob(ROOT + "/src/ffi/pyo3/**/*.rs", recursive=True)):
    s = open(f).read(); m = strip_mask(s)
    nf = len(re.findall(r'#\[pyfunction\]', m))
    tot_f += nf
    for pm in re.finditer(r'#\[pymethods\]', m):
        ib = m.find("{", pm.end()); ie = match_brace(m, ib)
        blk = m[ib:ie]
        fns = re.findall(r'^    (?:pub\s+)?(?:async\s+)?fn\s+(\w+)', blk, re.M)
        tot_m += len(fns); names += fns
        print(f"{os.path.relpath(f, ROOT)}: #[pymethods] block at line {s.count(chr(10), 0, pm.start()) + 1}: {len(fns)} methods")
    print(f"{os.path.relpath(f, ROOT)}: #[pyfunction] {nf}")
print("TOTAL pyfunction", tot_f, "pymethods methods", tot_m)
open(os.path.join(D, "pymethod_names.txt"), "w").write("\n".join(sorted(names)))
```

### `show.py`

```python
#!/usr/bin/env python3 -I
"""show.py ROOT NAME [path-substring]: print each fn NAME body (comments dropped), with file:line, truncated to 80 lines."""
import sys,re,glob,os
sys.path.insert(0,os.path.dirname(__file__))
from _em import strip_mask, match_brace
root,name=sys.argv[1],sys.argv[2]; sub=sys.argv[3] if len(sys.argv)>3 else ""
mx=int(sys.argv[4]) if len(sys.argv)>4 else 70
for f in sorted(glob.glob(root+"/src/**/*.rs",recursive=True)):
    if sub not in f: continue
    s=open(f).read()
    if "fn "+name not in s: continue
    m=strip_mask(s)
    for fm in re.finditer(r'\bfn\s+'+re.escape(name)+r'\b',m):
        i=fm.end(); j=i
        while j<len(m) and m[j] not in "{;": j+=1
        if m[j]!="{": continue
        e=match_brace(m,j); a=s.count("\n",0,fm.start())+1
        print("#####",os.path.relpath(f,root),a,"-",s.count("\n",0,e)+1)
        lines=[l for l in s[fm.start():e+1].split("\n") if not l.strip().startswith("//")]
        print("\n".join(lines[:mx]))
        if len(lines)>mx: print("... (%d more lines)"%(len(lines)-mx))
```

### `build_doc.py`

```python
#!/usr/bin/env python3 -I
"""build_doc.py ROOT OUT: generate the tables of /tmp/v62-host-surface-kept.md that can be generated.
Inputs: the two host files, the persist tree at ROOT, and the scripts' TSV outputs beside this file. Re-run order:
  engine_methods.py ROOT > engine_methods.tsv ; (dirtrait.txt from the trait extraction) ; trace2.py (several runs) ; freefns.py ;
  pyo3_count.py ; server_dir_calls.py ; then this script. The hand-read sections are b_engine.md and b_free.md (inserted verbatim)."""
import re, sys, os, csv, glob, collections
D = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, D)
from classify import classify
ROOT, OUT = sys.argv[1], sys.argv[2]
SRVF, EDGEF = "/tmp/server-0.6-persist-calls.md", "/tmp/v62-edge47-persist-surface.md"
srv = open(SRVF).read().split("\n"); edge = open(EDGEF).read().split("\n")

# ---------------- Server parse
droppable = set(); flows = []
mode = None
for l in srv[:34]:
    if l.startswith("# DROPPABLE"): mode = "drop"; continue
    if l.startswith("# PYTHON"): mode = None
    if l.startswith("# DAY-ONE"): mode = "flow"; continue
    if mode == "drop" and l.startswith("#"):
        for t in re.split(r',\s*', re.sub(r'\([^)]*\)', '', l.lstrip("# ").replace(" and ", ", "))):
            t = t.strip().rstrip(".")
            if re.match(r'^\w+$', t) and t not in ("persist", "slated"): droppable.add(t)
    if mode == "flow" and l.startswith("#"): flows.append(l.lstrip("# ").rstrip())
droppable |= {"FederationDirectory", "SignedKeyRecord"}
sec = None; spaths = {"A": {}, "B": {}, "C": {}}; smeth = {"A": {}, "B": {}, "C": {}}
for l in srv:
    m = re.match(r'## ([ABC])\. ', l)
    if m: sec = m.group(1); continue
    m = re.match(r'(ciris_persist::\S+?)( PLACEHOLDER)?\t(.*)', l)
    if m and sec: spaths[sec][m.group(1)] = (m.group(3), bool(m.group(2)))
    m = re.match(r'Engine::(\w+)\t(.*)', l)
    if m and sec: smeth[sec][m.group(1)] = m.group(2)
# ---------------- Edge parse
esec = None; erows = {"prod": [], "test": [], "drop": [], "cargo": []}
for l in edge:
    m = re.match(r'## (\d)\.', l)
    if m: esec = int(m.group(1)); continue
    if l.startswith("|") and not l.startswith("|---") and not l.startswith("| Item") and not l.startswith("| Persist item") and not l.startswith("| Today"):
        cells = [c.strip() for c in l.strip().strip("|").split("|")]
        if len(cells) < 2: continue
        k = {1: "cargo", 2: "prod", 3: "prod", 4: "prod", 5: "test", 6: "drop"}.get(esec)
        if k: erows[k].append(cells)
# ---------------- existence at ROOT
ALL = {}
for f in glob.glob(ROOT + "/src/**/*.rs", recursive=True): ALL[f] = open(f).read()
BIG = "\n".join(ALL.values())
EM = {r["name"] for r in csv.DictReader(open(D + "/engine_methods.tsv"), delimiter="\t")}
DEFS = collections.defaultdict(set)   # identifier -> set of defining keywords, one pass over the tree
for _m in re.finditer(r'\b(fn|struct|enum|trait|type|union|const|static|mod)\s+(\w+)', BIG): DEFS[_m.group(2)].add(_m.group(1))
VARS = set(m.group(1) for m in re.finditer(r'(?m)^\s{4,12}([A-Z]\w*)\s*(?:[,({=]|$)', BIG))   # enum variants / fields, shallow
MODFILES = {os.path.splitext(os.path.basename(f))[0] for f in ALL}
def exists(p):
    segs = p.replace("ciris_persist::", "").split("::")
    last = segs[-1]
    if segs[0] == "Engine" or (len(segs) > 1 and segs[-2] == "Engine"): return "found" if last in EM or last == "Engine" else "NOT FOUND"
    d = DEFS.get(last, set())
    if last[:1].isupper() and not last.isupper():
        if d & {"struct", "enum", "trait", "type", "union"}: return "found"
        if last in VARS: return "found (variant/field)"
        return "NOT FOUND"
    if last.isupper() or last.replace("_", "").isupper():
        return "found" if d & {"const", "static"} else "NOT FOUND"
    if "fn" in d: return "found"
    if "mod" in d or last in MODFILES: return "found (module)"
    if d & {"const", "static"}: return "found"
    return "NOT FOUND"
def kind(p):
    last = p.split("::")[-1]
    if p.startswith("Engine::") or "::Engine::" in p: return "Engine method"
    if last.isupper() or last.replace("_", "").isupper(): return "const"
    if last[:1].isupper(): return "type/variant"
    return "fn or module"
def key(p):
    segs = [s for s in re.sub(r'\(.*|\{.*|<.*', '', p).replace("ciris_persist::", "").split("::") if s]
    if not segs: return ""
    if len(segs) >= 2 and segs[-2] == "Engine": return "Engine::" + segs[-1]
    if segs[0] == "Engine" and len(segs) == 2: return "Engine::" + segs[1]
    last = segs[-1]
    if last[:1].isupper(): return last if len(segs) < 2 or not segs[-2][:1].isupper() else segs[-2] + "::" + last
    return "::".join(segs[-2:])
def need_for(p):
    last = p.split("::")[-1]
    hits = [f for f in flows if re.search(r'\b' + re.escape(last) + r'\b', f)]
    return ("`" + "; ".join(hits)[:230] + "`") if hits else "none stated (file gives callers only)"
def files(s, n=3):
    fs = [x.strip() for x in s.split(",") if x.strip()]
    return f"{len(fs)} file(s): " + ", ".join(fs[:n]) + (" ..." if len(fs) > n else "")
edge_keys = collections.defaultdict(list)
for k in ("prod", "test"):
    for cells in erows[k]:
        for t in re.findall(r'`([^`]+)`', cells[0]):
            kk = key(t)
            if kk: edge_keys[kk].append((k, cells[0][:60]))
drop_edge_txt = " ".join(c[0] for c in erows["drop"])
def edge_droppable(cells):
    toks = [re.sub(r'\(.*|\{.*', '', t) for t in re.findall(r'`([^`]+)`', cells[0])]
    return any(t and t in drop_edge_txt for t in toks if "::" in t or t[:1].isupper())
w = []
def P(s=""): w.append(s)
# ---- A1
srv_prod_keys = set()
P("## A1. THE KEPT SET (production): everything Server (sections A and B) or Edge (production) names")
P()
P("Row source: `Server` rows are one per path or Engine method in the Server file (sections A and B); `Edge` rows are one per row of Edge's tables 2 to 4, verbatim. `At v62 HEAD` is a mechanical name search of the tree at HEAD (`found` = a definition with that name exists somewhere; a same-named item elsewhere would also match, so `found` is weak and `NOT FOUND` is strong). `Marked` is from the host's own file only: `DROPPABLE` (Server header list, or Edge section 6), `PLACEHOLDER` (Server marks it already gone from v62).")
P()
P("| Item | Kind | At v62 HEAD | Who | Callers | Host's stated need | Marked |")
P("|---|---|---|---|---|---|---|")
rows_s = []
for secname in ("A", "B"):
    for m_, files_ in sorted(smeth[secname].items()):
        rows_s.append((secname, "Engine::" + m_, files_, False))
    for p, (files_, ph) in sorted(spaths[secname].items()):
        rows_s.append((secname, p, files_, ph))
seen_keys = set()
for secname, p, files_, ph in rows_s:
    disp = p.replace("ciris_persist::", "")
    k = key(p)
    both = k in edge_keys and any(x[0] == "prod" for x in edge_keys[k])
    who = "Server" + (" + Edge" if both else "") + (" (restored call, section B)" if secname == "B" else "")
    last = disp.split("::")[-1]
    marks = []
    if ph: marks.append("PLACEHOLDER")
    if last in droppable or (p.startswith("Engine::") and last in droppable): marks.append("DROPPABLE")
    ex = exists(p if not p.startswith("Engine::") else p)
    P(f"| `{disp}` | {kind(p)} | {ex} | {who} | {files(files_)} | {need_for(p)} | {', '.join(marks) or '-'} |")
    srv_prod_keys.add(k)
P()
P("Edge rows (production). Items that also appear above are marked `+ Server` by key match on the backticked name.")
P()
P("| Edge item (verbatim) | Who | Host's stated need | Marked |")
P("|---|---|---|---|")
for cells in erows["prod"]:
    toks = re.findall(r'`([^`]+)`', cells[0])
    both = any(key(t) in srv_prod_keys for t in toks if key(t))
    mk = "DROPPABLE (Edge section 6)" if edge_droppable(cells) else "-"
    P(f"| {cells[0]} | Edge{' + Server' if both else ''} | {cells[1]} | {mk} |")
P()
# ---- A2 directory trait
P("## A2. Directory trait methods (`FederationDirectory`) the hosts call")
P()
P("Edge names four (its table 2). The Server file names only `FederationDirectory::list_consent_peers` and otherwise reaches the trait through `Engine::federation_directory()` in 42 files without listing the methods. So I scanned the Server tree myself: `git grep` of `.<method>(` for every trait method name at commit `c7ca1de4` of `/home/emoore/CIRISServer-06` (the commit the Server file says it was made from), comments skipped, name-based (a same-named method on another type counts). Class: S = STATEMENT-STORE, D = DERIVED-TABLE, U = UNRELATED STORAGE (name-based rule in `classify.py`: S is an explicit list; U is a name pattern for purge, peers, shared instance, dial hints, witnesses, wire hashes and similar; everything else is D, which is BELIEVED, not read).")
P()
P("| Trait method | Class | Edge | Server prod files | Server test files | Server prod files (names) |")
P("|---|---|---|---|---|---|")
edge_dir = {"edition2_statement", "edition2_voices", "edition2_statements_since", "node_key_id"}
sdc = {}
for r in csv.DictReader(open(D + "/server_dir_calls.tsv"), delimiter="\t"): sdc[r["method"]] = r
names = sorted(set(sdc) | edge_dir | {"list_consent_peers"})
for n in names:
    r = sdc.get(n, {"prod_files": "0", "test_files": "0", "prod_file_list": ""})
    P(f"| `{n}` | {classify(n)} | {'yes' if n in edge_dir else '-'} | {r['prod_files']} | {r['test_files']} | {r['prod_file_list'][:150]} |")
P()
cl = collections.Counter(classify(n) for n in names if int(sdc.get(n, {'prod_files': 0})['prod_files']) > 0)
P(f"Of the {sum(1 for n in names if int(sdc.get(n, {'prod_files': 0})['prod_files']) > 0)} trait methods the Server calls in production by this scan: S {cl['S']}, U {cl['U']}, D {cl['D']}. Edge: all four are S or config (`node_key_id` is U: an injected config value).")
P()
# ---- A3 features
P("## A3. Feature flags")
P()
P("| Feature | Who | Source | Present in v62 `Cargo.toml` |")
P("|---|---|---|---|")
cargo = open(ROOT + "/Cargo.toml").read()
def has_feat(f): return "yes" if re.search(r'(?m)^' + re.escape(f) + r'\s*=', cargo) else "NO"
for f in ["sqlite", "encrypted-kv", "host", "test-anchor", "cirisnode", "classify", "scrub"]:
    P(f"| `{f}` | Edge | Edge file section 1{' (dev-dep only; droppable per Edge section 6)' if f in ('cirisnode','classify','scrub') else ''} | {has_feat(f)} |")
for f in ["sqlite", "postgres", "scrub", "cirisgraph", "cirislens_wa_cert", "cirislens_service_token_revocation", "cirisaudit", "cirislens_tasks", "cirislens_thoughts", "cirislens_tickets", "cirislens_correlations", "cirislens_deferral_reports", "cirislens_maintenance_locks", "cirislens_creation_ceremonies", "cirislens_legacy_migration", "cirisincident", "telemetry", "secrets", "scrub-ner", "test-anchor"]:
    P(f"| `{f}` | Server | the Server's `Cargo.toml` at `c7ca1de4` (my read; NOT in the Server's persist-calls file; pinned there to persist `76ec0c57`) | {has_feat(f)} |")
P()
# ---- A4 test only
P("## A4. TEST-ONLY items (the hosts' tests need them to exist)")
P()
P("Server section C (tests/, benches/, examples/) and Edge section 5, minus anything already in A1 by key. Server paths that are only vocabulary constants or helper modules are kept in the table because a test names them.")
P()
P("| Item | Kind | At v62 HEAD | Who | Callers | Marked |")
P("|---|---|---|---|---|---|")
for m_, files_ in sorted(smeth["C"].items()):
    k = "Engine::" + m_
    if k in srv_prod_keys: continue
    P(f"| `Engine::{m_}` | Engine method | {exists('Engine::' + m_)} | Server tests | {files(files_)} | {'DROPPABLE' if m_ in droppable else '-'} |")
for p, (files_, ph) in sorted(spaths["C"].items()):
    k = key(p)
    if k in srv_prod_keys: continue
    disp = p.replace("ciris_persist::", "")
    P(f"| `{disp}` | {kind(p)} | {exists(p)} | Server tests{' + Edge tests' if k in edge_keys else ''} | {files(files_)} | {'PLACEHOLDER' if ph else '-'} |")
P()
P("Edge test-only rows (verbatim):")
P()
P("| Edge item | Edge needs |")
P("|---|---|")
for cells in erows["test"]: P(f"| {cells[0]} | {cells[1]} |")
P()
P("## AGENT: pending")
P()
P("The Agent's Python call list is not in. Nothing in this file counts Python calls. Section C counts the Python surface and says only that Server and Edge call none of it.")
P()
open(OUT, "w").write("\n".join(w) + "\n")
```

### `build_doc2.py`

```python
#!/usr/bin/env python3 -I
"""build_doc2.py ROOT OUT: sections C (delete candidates) and D (modules)."""
import re, sys, os, csv, glob, collections
D = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, D)
from hostcalls import out as H, EDGE_PROD, EDGE_TEST
ROOT, OUT = sys.argv[1], sys.argv[2]
w = []
def P(s=""): w.append(s)
prod = set(H["A"]) | set(H["B"]) | set(EDGE_PROD) | {"with_signer", "with_signer_pre_genesis"}
test = (set(H["C"]) | set(EDGE_TEST)) - prod
rows = list(csv.DictReader(open(D + "/engine_methods.tsv"), delimiter="\t"))
rest = [r for r in rows if r["name"] not in prod and r["name"] not in test]
GROUPS = [  # ordered first-match-wins; a guess from the NAME only
 ("constructors, config, telemetry, caches", r'^(with_|from_shared|try_from_shared|import_baked|install_test|replication_config|disk_pressure_config|with_disk|current_disk|set_admission|cache_stats|admission_cache_stats|telemetry_snapshot|emit_telemetry|with_cache|with_trace|with_hardware|with_replication|trace_signer_for)'),
 ("blobs, streams, chunks, DAG, custody, sealed manifests", r'blob|stream|dag_|_dag|chunk|manifest|sealed|descriptor|custody|durability|store_plaintext|scope_blob|list_held_by|open_encrypted_kv|open_mls_state_with'),
 ("fountain content, aggregation, storage budget, eviction sweeps", r'fountain|aggregat|storage_budget|evict_|sweep_evictions|spawn_sweeper|reack|spawn_reack|consent_decay|consent_expiry|deletion_window|is_load_bearing|may_release|resolve_transit'),
 ("purge, takedown, erasure, withdrawn-content descent", r'purge|takedown|erasure|withdraw|descend_|delete_traces|prune_|reap_|archive_audit|audit_archive'),
 ("community keys, rekey, key grants, membership, moderation", r'community_dek|community_epoch|sweep_community|sweep_all_communities|rekey_|rewrap|key_grant|publish_self_occurrence|add_community_member|propose_membership|reply_to_membership|moderator|file_moderation|stream_epoch'),
 ("attestation/voice/statement producers and the old emit path", r'voice|statement_draft|emit_attestation|assemble_attestation|grant_delegation|revoke_delegation|steward_bind|accept_root|check_owner_binding|serve_seat|sign_domain|enter_mesh|widen_audience|record_hard_case|state_|signer_standing|rebind_key_record|self_enc_pubkeys|deregister_federation_key'),
 ("accord, halt, roots, trust standing", r'accord|root_|serve_standing|peer_rooting|licen|trust_scoring'),
 ("consent, capacity, age, delegation reads", r'consent|capacity|stance|age_band|delegations_to|reachable|resolve_key_statement|row_type|may_publish'),
 ("goals, cirisnode, blackhole, detection, audit, quarantine, dial hints", r'goal|cirisnode|blackhole|detection|audit|quarantine|dial_hints|mesh_config'),
 ("traces", r'trace|receive_and_persist'),
 ("held rows, fold, admission-unit, replication reads", r'held_|would_hold|hold_breadth|admission_unit|edition2_|apply_replicated|rebind_|rematerialize|settle_|silo|maintenance|tighten|root_grants|lineage_head|send_set|node_core|execute_cosign|capacity|report'),
]
def group(n):
    for g, rx in GROUPS:
        if re.search(rx, n): return g
    return "other (unclassified by name)"
grp = collections.defaultdict(list)
for r in rest: grp[group(r["name"])].append(r["name"])
P("## C. DELETE CANDIDATES")
P()
P(f"`Engine` has {len(rows)} `pub`/`pub(crate)` methods across the three `impl Engine` blocks (src/engine.rs: {sum(1 for r in rows if r['file']=='src/engine.rs')}, src/federation/goal.rs: {sum(1 for r in rows if r['file'].endswith('goal.rs'))}, src/cirisnode/rows.rs: {sum(1 for r in rows if r['file'].endswith('rows.rs'))}). Kept by the hosts in production: {len(prod)}. Kept only by host tests: {len(test)}. NOT named by either host: {len(rest)}. Grouping below is a guess from the NAME alone (first matching rule wins; rules are in `build_doc2.py`); it is not a classification of what the method does.")
P()
P("Caveat that matters: 'not named by a host' is not 'safe to delete'. Several kept methods call these internally (for example `emit_attestation` is called by the kept `emit_attestation_self`; `state_erasure_withdraws` by the kept `delete_traces_for_agent_id_hash`; `emit_key_grant` by the three kept `rekey_*`/`seat_*`). Those become deletable only when their kept callers are replaced. `pub` is also reached by persist's own tests, the PyO3 and capsule surfaces, and the in-tree `server` module; I did not count those.")
P()
P("| Area (guess from name) | Count | Names |")
P("|---|---|---|")
for g in sorted(grp, key=lambda g: -len(grp[g])):
    P(f"| {g} | {len(grp[g])} | {', '.join(f'`{n}`' for n in sorted(grp[g]))} |")
P()
P(f"Total: {sum(len(v) for v in grp.values())}.")
P()
P("Engine methods kept ONLY by host tests (the hosts' tests need them to exist; listed so they are not mistaken for delete candidates): " + ", ".join(f"`{n}`" for n in sorted(test)) + ".")
P()
P("### C2. `src/ffi/pyo3.rs`")
P()
import subprocess
o = subprocess.run(["python3", "-I", D + "/pyo3_count.py", ROOT], capture_output=True, text=True).stdout.strip().split("\n")
P("Output of `pyo3_count.py` (counts `#[pyfunction]` fns and the `fn`s directly inside each `#[pymethods]` impl; READ by script, brace-matched):")
P()
for l in o: P("    " + l)
P()
pym = set(open(D + "/pymethod_names.txt").read().split())
eng_names = {r["name"] for r in rows}
both = sorted(pym & eng_names)
P(f"Of the 605 pymethods names, {len(both)} share a name with an `Engine` method (a wrapper by name; name-based). Of those, {len([n for n in both if n in prod])} are names of kept production Engine methods and {len([n for n in both if n in test])} of test-only ones; the rest are wrappers of methods in the delete list above.")
P()
P("None of the pyo3 surface is called by Server or Edge (only by the Agent, C3): the Server file says the Server has no Python surface (its pyo3 feature and module were deleted in rev 2); Edge's persist use is two Rust files (`src/store_port/persist.rs` and `.../live_tests.rs`) and its feature list (A3) has no `pyo3`. The Agent's list is in (C3 below): it calls 93 of the 605 pymethods. The other FFI files under `src/ffi/` (directory_capsule.rs 16389 lines, executor_capsule.rs, signer_capsule.rs, outbound_queue_capsule.rs, wheel_*.rs, native_host.rs, teardown.rs) are not counted here and not traced: neither host names them.")
P()
# ---------------- D
reach3 = collections.defaultdict(set); reach6 = collections.defaultdict(set)
for fn, dst in (("reach3.tsv", reach3), ("reach6.tsv", reach6)):
    for r in csv.DictReader(open(D + "/" + fn), delimiter="\t"): dst[r["file"]].add(r["root"].split("@")[0])

# ---- host-named items (types, consts, fns, modules named in the hosts' production lists) -> the file that defines them
srv = open("/tmp/server-0.6-persist-calls.md").read().split("\n")
edge = open("/tmp/v62-edge47-persist-surface.md").read().split("\n")
named = set(); sec = None
for l in srv:
    m = re.match(r'## ([ABC])\. ', l)
    if m: sec = m.group(1); continue
    m = re.match(r'(ciris_persist::\S+?)( PLACEHOLDER)?\t', l)
    if m and sec in ("A", "B"): named.add(m.group(1).replace("ciris_persist::", ""))
esec = None
for l in edge:
    m = re.match(r'## (\d)\.', l)
    if m: esec = int(m.group(1)); continue
    if l.startswith("|") and esec in (2, 3, 4):
        cell = l.strip().strip("|").split("|")[0]
        for t in re.findall(r'`([^`]+)`', cell): named.add(re.sub(r'\(.*|\{.*', '', t).strip())
wanted = collections.defaultdict(set)   # last segment -> {module segment}
for n in named:
    segs = [x for x in n.split("::") if x]
    if len(segs) >= 2: wanted[segs[-1]].add(segs[-2])
hostdef = collections.defaultdict(set)   # entry file (relative) -> {item}
for f in glob.glob(ROOT + "/src/**/*.rs", recursive=True):
    rel = os.path.relpath(f, ROOT); base = os.path.splitext(os.path.basename(f))[0]; parent = os.path.basename(os.path.dirname(f))
    txt = open(f, errors="replace").read()
    for m in re.finditer(r'\b(?:fn|struct|enum|trait|type|const|static|mod)\s+(\w+)', txt):
        nm = m.group(1)
        if nm in wanted and (base in wanted[nm] or parent in wanted[nm] or (base == "mod" and parent in wanted[nm])):
            hostdef[rel].add(nm)
def hostnamed(rel):
    out = set()
    for f, items in hostdef.items():
        if f == rel or f.startswith(rel + "/"): out |= items
    return out

def lines(p):
    if os.path.isfile(p): return sum(1 for _ in open(p, errors="replace"))
    return sum(sum(1 for _ in open(f, errors="replace")) for f in glob.glob(p + "/**/*.rs", recursive=True))
def is_test(name): return ("invariants" in name) or name.endswith("_tests.rs") or name in ("tests", "test_cfg.rs", "test_pg.rs", "ast_gate_parity.rs", "future_size_gate.rs") or name.endswith("_tests") or "tests" == name
def reached(rel, tbl):
    ks = set()
    for f, roots in tbl.items():
        if f == rel or f.startswith(rel + "/"): ks |= roots
    return ks
def mark(rel, name):
    if is_test(name): return "TEST CODE"
    if rel in ("src/ask", "src/present", "src/kernel"): return "NEW DESIGN (the K/S side)"
    r3 = reached(rel, reach3)
    if r3: return "REACHED BY KEPT SURFACE"
    r6 = reached(rel, reach6)
    if r6: return "reached only at hops 4-6"
    if hostnamed(rel): return "NO TRACED FN REACHES IT, but a host-named type/const/fn is defined here"
    return "NOT REACHED"
def table(base, title, include_dirs=True):
    P(f"### {title}")
    P()
    P("| Entry | Lines | Mark | Kept items reaching it, <=3 hops (count) | <=6 hops (count) | Which (<=3 hops; up to 8) | Host-named items defined here (A1 names; up to 6) |")
    P("|---|---|---|---|---|---|---|")
    ents = []
    for e in sorted(os.listdir(ROOT + "/" + base)):
        p = f"{ROOT}/{base}/{e}"
        rel = f"{base}/{e}"
        if os.path.isdir(p):
            if not glob.glob(p + "/**/*.rs", recursive=True): continue
        elif not e.endswith(".rs"): continue
        ents.append((lines(p), rel, e))
    for ln, rel, e in sorted(ents, reverse=True):
        r3 = sorted(reached(rel, reach3)); r6 = reached(rel, reach6)
        m = mark(rel, e)
        P(f"| `{rel}{'/' if os.path.isdir(ROOT+'/'+rel) else ''}` | {ln} | {m} | {len(r3)} | {len(r6)} | {', '.join(r3[:8])}{' ...' if len(r3) > 8 else ''} | {', '.join(sorted(hostnamed(rel))[:6])}{' ...' if len(hostnamed(rel)) > 6 else ''} |")
    P()
P("## D. MODULES")
P()
n_roots = len({r['root'] for r in csv.DictReader(open(D + '/reach3.tsv'), delimiter='\t')})
P(f"HOW THIS WAS MEASURED, and its limit. Roots: the {n_roots} kept items I traced (the kept production Engine methods of section B and the production free functions of section B2 that resolved to one definition). From each root `trace2.py` follows calls by NAME: a call `a::b::f(` or `.m(` resolves as below, then repeats from those bodies. `<=3` scans the bodies of functions up to three hops from the root (`trace2.py ... 4`); `<=6` up to six hops (`trace2.py ... 7`). Resolution rules (precision over recall): a path-qualified call resolves only to a definition in a file or directory named by its module segment; `self.X` only to the Engine impl files; a `Type::f` call or a bare call only to the same file (or, for a bare call, to at most two definitions in the same directory subtree). This is a name-based over-approximation in one way (a same-named function in the matched module is followed) and an under-approximation in others (many) (trait-object calls through `dyn FederationDirectory` stop at the trait; the backends' bodies in src/store/ are reached only when a call names a backend function directly; ambiguous names are dropped; macros are not expanded). It is NOT a full call graph. 'NOT REACHED' means: not reached within six name-hops by these roots; a delete candidate only after a real call-graph check (`cargo`-based, which I was told not to run). Lines are `wc -l` of the files (a directory is the sum of its `.rs` files). TEST CODE = file or dir name contains `invariants`, ends `_tests`, or is a test gate file.")
P()
table("src", "D1. top-level src/ (files and directories)")
table("src/federation", "D2. src/federation/ (files and directories)")
table("src/federation/edition2", "D3. src/federation/edition2/ (files and directories)")
open(OUT, "w").write("\n".join(w) + "\n")
```

### `assemble.py`

```python
#!/usr/bin/env python3 -I
"""assemble.py: build /tmp/v62-host-surface-kept.md from the generated parts and the hand-read B tables, then append the scripts."""
import os, csv, collections, sys
D = os.path.dirname(os.path.abspath(__file__)); OUT = sys.argv[1]
def rd(f): return open(os.path.join(D, f)).read().rstrip("\n") + "\n"
w = []
w.append(rd("head.md"))
pa = rd("part_A.md")
i = pa.index("## AGENT: pending")
w.append(pa[:i] + rd("agent_A.md"))
w.append("## B. FOR EACH KEPT ENGINE METHOD AND FREE FUNCTION (production only): what it reaches and what it needs\n\nHow I traced: I READ each Engine method body in src/engine.rs (lines in the table), then the helper it delegates to (usually in src/federation/), one or two levels down, as the basis column says. The script trace (appendix B3) is a name-based cross-check, not the source of the table. 'Old door' means `ingest::put_statement*`, `put_statement_with_origin`, `attestation_emit::*`, `emit_*`, `state_*`, the plane doors, `fold::*`. Directory-method classes S / D / U as in A2.\n")
w.append("### B1. Engine methods\n")
w.append(rd("b_engine.md"))
w.append("### B2. Free functions\n")
w.append(rd("b_free.md"))
# B3 appendix
rows = list(csv.DictReader(open(os.path.join(D, "trace_h3.tsv")), delimiter="\t"))
d = collections.defaultdict(lambda: collections.defaultdict(set))
for r in rows: d[r["method"]][r["class"]].add(r["dir_method"])
t = ["### B3. Appendix: the script trace (name-based, bodies scanned up to 3 hops from the root), for cross-checking B1 and B2\n",
     "Class `OLD` = old-door or old-producer names seen on the way (`ingest::`, `attestation_emit::`, `fold::`, `typed::`, `occurrence::`, `put_statement*`, `put_admitted_row*`, `state_*`). Empty = nothing found, which does NOT mean the method reads nothing (see the limit in D).\n",
     "| Root | S | D | U | OLD |", "|---|---|---|---|---|"]
for m in sorted(d):
    c = d[m]
    t.append(f"| `{m}` | {', '.join(sorted(c['S'])) or '-'} | {', '.join(sorted(c['D'])) or '-'} | {', '.join(sorted(c['U'])) or '-'} | {', '.join(sorted(c['OLD']))[:300] or '-'} |")
w.append("\n".join(t) + "\n")
pc = rd("part_CD.md")
j = pc.index("## D. MODULES")
w.append("### B4 (Python surface)\n\nSee B4 below the scripts' note is not needed; the Agent table follows.\n" if False else rd("agent_B.md"))
w.append(pc[:j] + rd("agent_C.md") + pc[j:])
# scripts
w.append("## SCRIPTS (everything above that is not hand-read can be regenerated)\n")
w.append("Order: `engine_methods.py ROOT > engine_methods.tsv`; `dirtrait.py ROOT > dirtrait.txt`; `hostcalls.py` (imported by the others; reads the two host files); `server_dir_calls.py /home/emoore/CIRISServer-06 c7ca1de4 dirtrait.txt > server_dir_calls.tsv`; `trace2.py ROOT roots.txt 4 reach3.tsv > trace_h3.tsv` and `trace2.py ROOT roots.txt 7 reach6.tsv`; `freefns.py ROOT > freefns.tsv`; `pyo3_count.py ROOT`; `agent_py.py ROOT > agent_py.tsv`; `agent_section.py`; `build_doc.py ROOT part_A.md`; `build_doc2.py ROOT part_CD.md`; `assemble.py OUT`. `roots.txt` = the 45 production Engine method names plus `name@path` for each free function in `freefns.tsv` whose sections include A or E and whose resolution is exact (48 of them). `show.py ROOT NAME [path] [maxlines]` prints a function body with comments dropped (used for reading). Hand-read inputs: `b_engine.md`, `b_free.md`, `head.md`. Run everything with `python3 -I` (no cargo, nothing written under the persist tree).\n")
for f in ["engine_methods.py", "_em.py", "dirtrait.py", "hostcalls.py", "classify.py", "server_dir_calls.py", "agent_py.py", "agent_section.py", "trace2.py", "freefns.py", "pyo3_count.py", "show.py", "build_doc.py", "build_doc2.py", "assemble.py"]:
    w.append(f"### `{f}`\n\n```python\n{open(os.path.join(D, f)).read().rstrip()}\n```\n")
open(OUT, "w").write("\n".join(w))
```
