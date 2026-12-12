# v62 switch plan, revision 2: store statements only; re-source every read

Objective (the owner's, relayed by the lead 2026-11-30): after the switch persist stores statements (bytes,
names, receipts, instants) and NOTHING derived that encodes a verdict. Every read is (S) a plain store read of
held statements, or a pure one-row projection computed at READ time; (K) the rule crate's answer through
`src/ask/` / `src/present/`; or (X) deleted with its callers. A pure index (fields of the row, no judgement) is S.

Tree: /home/emoore/CIRISPersist-v62p @ d9d58218. READ = I read it. BELIEVED = inferred. UNKNOWN = not determined.
Revision 1 (keep the read models) is superseded; its findings that still matter are in section 7.

---------------------------------------------------------------------
## 0. The mechanical inventory (regenerate it; do not trust my counts after edits)

Script: `/tmp/v62-readsites.sh <src-root> <fn>...` (one line per read function: counts per group, then the
host files and the surviving files with counts); `-v` prints every site as `fn<TAB>file:line:text`.
Groups, by path (edit the regexes at the top of the script if a module's fate changes):
- T test code (`*_invariants.rs`, fixtures, `tests/`, and any site inside a brace-counted
  `#[cfg(test)] mod x { }` block, so `engine.rs`'s inline test module counts as T);
- I backend implementations of the trait (store/sqlite.rs, store/postgres.rs, directory_double.rs, ffi native host);
- A goes with the old door / planes / folds / gates: `federation/{admission, attestation_admit, family_admit,
  community_admit, group_amendment, group_plane, group_supersede_admit, directory_admit, consent_admit,
  evidence_admit, occurrence_admit, transport_admit, bootstrap_admission, self_roster, cosign, tier_ingest,
  attestation_apply, key_plane, membership_acceptance, precedence}.rs`, `edition2/{fold, ingest, group, occurrence,
  typed, voices, transport_rebind, head_rule, verdict, second_signer_voice, projection, door, admission_unit,
  self_check, standing, composite_verify, liveness, recovery_signer, attestation_emit}.rs` (my classification;
  BELIEVED right for the gates, the builder confirms per file);
- B host surface: `engine.rs`, `ffi/pyo3*`, `ffi/directory_capsule.rs`, `server/`;
- C everything else.
Outputs saved: `/tmp/v62-readsites-counts.tsv` (per function), `/tmp/v62-readsites-all.tsv` (2612 sites),
`/tmp/v62-readsites-by-module.txt` (C by file), `/tmp/v62-host-read-methods.txt` (B sites -> enclosing method).
Regenerate everything:
```
cd /home/emoore/CIRISPersist-v62p
FNS=$(grep -v '^==' /tmp/v62-readsites-counts.tsv | cut -f1)
/tmp/v62-readsites.sh src $FNS > counts.tsv
/tmp/v62-readsites.sh src -v $FNS > all.tsv
# enclosing method of every host site:
grep -P "\tsrc/(engine\.rs|ffi/pyo3\.rs|server/[a-z0-9_]+\.rs):" all.tsv | while IFS=$'\t' read m loc; do
  f=${loc%%:*}; n=$(echo $loc | cut -d: -f2)
  fn=$(awk -v n=$n 'NR<=n && /^[[:space:]]*(pub(\([a-z]+\))? )?(async )?fn [a-z0-9_]+/ {match($0,/fn [a-z0-9_]+/); l=substr($0,RSTART+3,RLENGTH-3)} NR==n{print l; exit}' $f)
  echo "$f $fn $m"; done | sort -u
```
Limits (READ in my own output): a call through a trait object spelled without `.`/`::` before the name, or a
call through a wrapper (e.g. `federation::effective_roster` calls `active_community_members`), counts at the
wrapper only; wrappers are listed in section 2. The capsule counts both the proxy impl and the host dispatch of
each op. Three pyo3 test functions outside `cfg(test)` blocks are counted as B (named in the methods file:
`current_rust_engine_write_is_visible_through_view`, `enter_mesh_via_cohab_reconstruction_signs_as_the_actor`,
`i4409_through_the_pyo3_feed`).

Totals over the 128 read functions below (non-T): A 375, B 298, C 433, I 79; T 1427 (READ, script output).
The C 433 sit in 78 files; 92 of them in `federation/mod.rs` (the trait's own default methods and helpers).

---------------------------------------------------------------------
## 1. The read models, their read functions, and caller groups

Format: `fn  A/B/C` (non-test caller counts), then the host methods (B) and the main surviving files (C).
Full per-file lists: `/tmp/v62-readsites-counts.tsv`. Capsule op = the CamelCase name of the fn.

### 1.1 Keys: `federation_keys`, `federation_revocations` (written by `projection::project_key`)
- `lookup_public_key` 55/11/53. B: pyo3 `lookup_public_key` (8288), `build_audit_chain_proof`; capsule
  `LookupPublicKey`. C: mod.rs 8, trust_root 5, register 5, steward_purge 3, self_at_login 3,
  replication_audience 3, canonical_community 3, quarantine 2, key_grant 2, and 22 files with 1 each.
- `lookup_keys_for_identity` 0/6/0 (pyo3 `lookup_keys_for_identity`, capsule op).
- `list_keys_by_identity_type` 0/4/1; `list_key_registration_history` 0/2/0 (pyo3 method of that name);
  `key_edition` 1/0/0; `revocations_for` 0/3/2 (pyo3 `revocations_for`); `revocations_for_subject` 2/1/2;
  `list_signed_records` 0/1/1; `lookup_signed_record_by_content_hash` 0/2/1 (pyo3 method);
  `list_key_plane_wire_hashes_since` 0/2/0.

### 1.2 Attestation rows: `federation_attestations` (+ trace/detection/hard_case/ledger/goal projections, vote
windows, self-roster receipts, cosign receipts/signatures, the signed wire index)
- `get_attestation` 91/21/74. B: engine `descend_withdrawn_content`, `enter_mesh`, `reply_to_membership_proposal`,
  `restate_local_row`, `sweep_evictions_once_inner`, `widen_audience`, `withdrawal_target`; pyo3
  `describe_crossing`, `reverse_quorum_by_action_id`, `build_audit_chain_proof`; capsule `GetAttestation`.
  C: steward_purge 9, substrate_machine 8, ownership_reclaim 6, withdrawn_content 4, subject_erasure 4,
  mod.rs 4, blobs 4, cirisnode/rows 4, wire_index 2, trust_root 2, load_bearing 2, holding_claim 2, crossing 2,
  and 17 files with 1.
- listings: `list_attestations_by` 0/0/13, `list_attestations_for` 0/2/7 (pyo3 `list_attestations_for`),
  `list_attestations_referencing` 6/5/9, `list_attestations_since` 9/2/5 (pyo3), `_since_by_prefixes` 0/3/0
  (pyo3), `_by_dimension_citing` 0/2/1, `_citing_by_dimension` 0/0/1, `_naming_by_dimension` 0/2/0,
  `list_composers_referencing_any` 10/1/12, `list_targeted_by_dimension_prefix` 3/2/3,
  `execute_attestation_query` 0/3/1, `list_attestation_log` 0/1/1, `list_withdrawals_since` 0/0/1,
  `list_expired_attestation_ids` 0/0/1, `list_local_tier_attestations` 0/1/1 (engine
  `promote_consented_backlog`), `list_attestations_for_migration` 0/0/1, `attestation_type_census` 0/2/1.
- derived: `list_scores` 1/3/2 and `resolve_scores` 0/3/2 (pyo3 of the same names); `list_owner_bindings_since`
  0/3/0 (pyo3); `delegations_to` 1/3/1 (engine + pyo3 `delegations_to_json`); `list_canonical_withdrawals`
  0/6/0, `lookup_canonical_withdrawal` 0/4/1, `lookup_role_withdrawal` 4/5/3; `attestations_binding_content`
  1/2/2, `_with_placements` 0/2/1; consent: `list_live_consent_grants_by` 0/2/4, `_for` 0/0/2,
  `resolve_scoped_consent` 14/0/0, `resolve_consent_state` 1/0/1, `resolve_scoped_stance` 0/0/1.

### 1.3 Groups: `federation_families`, `federation_communities`, `federation_group_versions`,
`federation_group_tips`, membership revocation / widening tables, location proofs
- `lookup_family` 20/5/26, `lookup_community` 51/6/42 (pyo3 `lookup_family_json`, `lookup_community_json`;
  capsule ops); `lookup_group` 0/1/1 (pyo3 `cohort_lookup_group_json`); `lookup_signed_community` 1/3/2.
- roster now: `active_community_members` 5/3/9, `active_family_members` 5/3/20, `active_members` 0/1/4,
  `active_member_keys` 0/1/0 (engine + pyo3 `active_*_members_json`, `cohort_active_members_json`,
  `cohort_active_member_keys_json`).
- per member: `list_communities_for_member` 0/6/2, `_active` 0/2/6, `list_families_for_member` 0/5/4, `_active`
  0/2/6 (pyo3 `list_*_for_member[_active]_json`).
- changes: `list_{community,family}_membership_{revocations,widenings}_for` 0-1/2-7/2-5 (pyo3
  `list_*_membership_revocations_for_json`); `list_signed_*_since` (6 fns) C 1-2 each (replication serve).
- versions: `list_group_tips` 1/2/0, `list_group_versions` 4/4/2, `group_prior_envelope` 0/0/2,
  `communities_containing` 0/2/0, `community_roster_signers` 0/3/4, `family_roster_signers` 0/3/3,
  `build_membership_change_envelope` 1/1/1 (pyo3 `cohort_build_membership_change_envelope`),
  `verify_membership_quorum` 1/0/3, `list_widening_candidates` 0/1/0 (engine `promote_consented_backlog`),
  `list_location_proofs_for` 2/2/1, `list_signed_location_proofs_since` 0/2/2 (pyo3).
- wrappers that hide more callers (READ): `federation::effective_roster` (mod.rs:3441),
  `federation::is_active_community_member` (mod.rs:~3530); grep them with the same script.

### 1.4 Occurrences and routes: `federation_identity_occurrences`, `..._revocations`, transport destinations,
dial hints
- `list_identity_occurrences_for` 2/7/3 (pyo3 `list_identity_occurrences_for_json`), `_active` 2/0/5,
  `_by_occurrence_key` 10/1/6, `_history_by_occurrence` 3/1/3, `list_signed_identity_occurrences_for` 4/3/3,
  `lookup_identity_for_occurrence` 0/5/3 (pyo3 `lookup_identity_for_occurrence_json`),
  `active_identity_for_occurrence` 14/0/4, `active_identities_for_occurrence` 0/0/5,
  `list_identity_occurrence_revocations_for` 5/4/9.
- routes: `list_transport_destinations_for` 0/5/2 (engine `self_at_login`), `_unfolded` 0/0/1,
  `list_all_transport_destinations[_unfolded]` 0/2-3/0-2, `..._by_destination[_unfolded]` 0/1-3/0-2,
  `list_signed_transport_destinations_for` 0/1/6, `_since` 0/2/1 (pyo3), `dial_hints_for` 0/3/1 and
  `list_dial_hints` 0/3/1 (engine + pyo3 `*_json`).

### 1.5 Fold state, held reasons, roster proposals, cosign receipts, trust plane, misc
- fold: `fold_state` 10/4/1, `fold_held` 4/4/0, `fold_held_page` 4/4/0, `fold_slot_held` 1/4/0, `fold_slot_rows`
  2/4/0, `fold_dependents` 2/4/0, `fold_any_refolding` 1/4/0 (B = capsule ops only); `held_rows_for` 1/4/1
  (engine + pyo3 `held_rows_for`); `voice_status` 0/6/0 (engine + pyo3 `voice_status`).
- self roster: `edition2_roster_proposal` 3/2/0, `list_open_edition2_roster_proposals` 2/0/0,
  `list_settled_edition2_roster_proposals` 3/2/0, `list_settled_self_roster_proposals` 1/5/0,
  `vote_window_first_held` 0/2/1.
- cosign: `cosign_receipt` 3/0/0, `cosign_alias` 1/4/0, `list_cosign_aliases` 1/4/0, `list_open_cosign_receipts` 2/1/0.
- trust: `lookup_trust` 1/2/0 (pyo3 `federation_lookup_trust`), `list_trusted_keys` 0/2/0 (pyo3
  `federation_list_trusted_keys`), `trust_direction_held_among` 0/1/1.
- `key_grant_held_owner` 0/2/1; `withdraws_admission_depth` 1/1/0.
- delivery receipts: the receipt door's tables are read through `custody_ack::signed_receipt_at` (READ in
  typed.rs:21); its read fns were not in my list: UNKNOWN count (add them to FNS).
- tables with a stored verdict and NO Rust reader (READ by grep: only `store/edition_baseline.rs`):
  `ceg_content_ends` (`counted`), `ceg_content_end_tips`, `ceg_content_answers` (a cache of kernel answers,
  V300 sqlite :2925-2990). X. `ceg_room_content` is an index (row facts only): S, keep only if a reader appears.

---------------------------------------------------------------------
## 2. Replacements (S / K / X) for groups B and C

### 2.1 New store indexes (S) needed first
`ceg_statements` has the columns `row_id, family, row_type, kid, iss, sub, author, asserted_at_ms, admitted_us`
but indexes only `(row_id)` and `(admitted_us, statement_id)` (READ, V300 sqlite :2774-2800, postgres
:3528-3529); `ceg_row_names (named_row_id, role, row_id)` exists. `ask::rows::{rows_about, rows_naming,
rows_by_signer, rows_by_family, key_lane_of}` all run `Scan::of` = read EVERY statement, failing at
`SCAN_LIMIT` 2,000,000 (READ rows.rs:17, :480-510). Every S read below must be a point or range read. Add:
1. `ceg_statements (family, sub, row_id)`: rows about a subject in a family (`edition2_statements_about`
   already queries this pair, BELIEVED by table scan today).
2. `ceg_statements (iss, family, row_id)` and `(kid, row_id)`: rows by signer / by key.
3. `ceg_statements (family, row_type, admitted_us)`: listings by family since a cursor.
4. NEW table `ceg_row_keys (key_ref TEXT, member TEXT, row_id BLOB, PRIMARY KEY (key_ref, member, row_id))`,
   written by `put_edition2_statement` from the payload's identity-ref members (the same walk as
   `admit.rs keys_named_by`): "rows whose payload names key K as `occurrence_key_id` / `identity_key_id` /
   `subject_key_ids` / `for_key_id`". Needed for: device -> person, rows about a key named in a payload.
Migration: in V300 if the lead's rule allows editing it before the v62 tag (memory note says V300 is edited in
place pre-ship: BELIEVED), else a new V file; both backends; `store::schema_parity` must pass.

### 2.2 New small functions (specify; one module each)
`src/ask/held.rs` (S, pure, no crate call):
- `public_key(dir, key_ref) -> Result<Option<PublicKey{ed25519: [u8;32], ml_dsa_65: Vec<u8>}>, Error>`: any held
  `key:record` whose recorded key's thumbprint equals `key_ref` (the thumbprint fixes the bytes, so the pick does
  not change the answer); `None` when none is held. NOT an answer to "is it live".
- `key_records(dir, key_ref) -> Vec<HeldRecord{row_id, iss, asserted_at, valid_until, identity_types}>`: every held
  record of the key, in row-id order, no pick. (`identity_type` of "the key" is K: CALLER_DUTIES "several live
  records disagreeing on identity_type -> no node".)
- `attestation_view(dir, row_id, tier) -> Result<Option<Attestation>, Error>`: the old `Attestation` shape computed
  at read time = `ingest::attestation_of(primary, tier)` (ingest.rs:434-600, pure) over the row's primary
  statement (KERNEL_ANSWERS_SEAT 22: counted row = least statement id; authored = the author's statement),
  `withdraws_admission_rule = None`. Honest for every field EXCEPT the meaning of `Some`: on the old path a stored
  row meant "passed the gates" (and, since revision 1, "concluded"); here it means "held". See 2.3 rule A1.
- `rows_by(dir, Query{family?, row_type?, iss?, sub?, named?, since?, limit})` over the 2.1 indexes, returning
  row ids or `attestation_view`s: the one replacement for the 20 `list_attestations_*` / `execute_attestation_query`
  listings (their filters are all row columns or names; "live"/"not retired" filters are verdicts -> 2.3 A2).
- `key_grants_to(dir, recipient)`: `key_grant:*` rows by `sub` (authored by the sealer, one statement: S).
`src/ask/seats.rs` additions (K):
- `rooms_of(dir, key) -> Result<Vec<GroupId32>, AskError>`: candidate rooms from roster/membership rows naming the
  key (2.1 index 4 / names), each confirmed by `room_member`; `Waiting` rooms omitted and reported.
- `devices_of(dir, person) -> Result<Vec<Device{row_id, occurrence_key, payload facts}>, AskError>`: held
  `identity:occurrence` rows of the person whose `occurrence_concluded` is true; payload facts are a read-time
  projection of that row (route members, device_class).
- `person_of_key(dir, key) -> Result<Option<Key>, AskError>`: candidates from `ceg_row_keys(key,
  "occurrence_key_id")` and the key's own record; answer = the one person whose `person_keys` contains `key`;
  two -> `None` (KERNEL_ANSWERS_SEAT 8 / CALLER_DUTIES person_at None (c)).
- `group_view(dir, room) -> Result<Option<GroupView{room, kind, members: Vec<Key>, consensus_protocol, head:
  RowId, voices}>, AskError>`: `concluded_room` for members/head; protocol and kind read from the HEAD row's own
  payload (S of the row K picked).
`src/ask/route_read.rs` already: `key_state_of(key, at) -> Live | Revoked | Lapsed` (route_read.rs:202),
`route_of_node`, `nodes_at`, `pinned_binding_of`; `src/ask/reads.rs`: `node_routes`, `node_route`, `node_at`,
`node_routes_changed_since`; `src/ask/audience.rs`: `may_receive`, `placement_of`; `src/ask/admit.rs`: `lacks`,
`waiting_on`, `recheck`, `held_for_identity` (READ: public fn lists).

### 2.3 Rules for every rewrite (the honesty rules)
- A1. A caller that branches on the EXISTENCE of a row of a seat family (roster, membership, delegates, ownership,
  key record/revocation, occurrence, occurrence revocation, window, ack, ballot*, quarantine, slashing, takedown,
  reconsideration: `seats.rs` seat_families) as "it counts" must ask K (`row_concluded`, `room_member`,
  `person_keys`, ...). `attestation_view` for a seat-family row answers `Some` only when `row_concluded` is true
  (a read-time K call, no stored verdict), so the ~70 C and 21 B `get_attestation` sites stay safe by default; a
  caller that wants the raw held row calls `ask::rows::load_row`.
- A2. Every "live / retired / withdrawn / honoured / active" filter is K or is removed; never re-implemented.
- A3. A K error (`Waiting`, `Undecided`, `Rivals`, `NoRoom`) maps to the answer that GRANTS NOTHING: not a member,
  not live, not authorised, no route. It never maps to "not revoked" / "not removed". Write each adapter's mapping
  in its doc and test it.
- A4. A host method whose answer has no S or K source in v62 answers empty or `Undecided` under the SHUT DOORS
  ruling ("a query with no rule answers empty", CALLER_DUTIES) and is listed for Eric (HOST_VERBS.md: removals
  need him); it is not re-implemented.

### 2.4 Per read function (B and C callers)
| read fn(s) | replacement | adapter? / verdict fields |
|---|---|---|
| `lookup_public_key` | S `held::public_key` for signature checks of a statement the door already admitted; K `key_state_of` wherever the old answer was used as "the key is valid" | adapter returning `KeyRecord` is NOT honest: `identity_type`, `valid_from/until` of "the key" are picks over several records. Keep the old shape only for pyo3 `lookup_public_key` (it returns a JSON string, BELIEVED pubkey + type); fill `identity_type` from K (node set) or "" |
| `lookup_keys_for_identity`, `list_keys_by_identity_type` | K `person_keys(identity)` / node set (`nodes_of`, CALLER_DUTIES) | pyo3 JSON shape kept; list from K |
| `list_key_registration_history`, `list_signed_records`, `lookup_signed_record_by_content_hash`, `list_key_plane_wire_hashes_since` | S `held::key_records` / `rows_by(family=key:record)` / `edition2_statements_since` | honest |
| `revocations_for[_subject]`, `key_edition` | K `key_state_of` (Revoked); the list of revocation ROWS is S `rows_by(family=key:revocation, sub)`; `key_edition` X (edition 1 is gone) | "honoured" was a verdict: removed |
| `get_attestation` | S `held::attestation_view` under A1 | `withdraws_admission_rule` removed (field deleted from the struct in the delete step) |
| `list_attestations_*`, `execute_attestation_query`, `list_composers_referencing_any`, `list_targeted_by_dimension_prefix`, `list_attestation_log`, `list_withdrawals_since`, `attestation_type_census`, `list_attestations_for_migration` | S `held::rows_by` (+ `attestation_view`) | "live" filters -> A2; `list_expired_attestation_ids`, `list_local_tier_attestations` X (expiry reaping and local tier are old-model maintenance, BELIEVED) |
| `list_scores`, `resolve_scores` | X (scores/consent stance: no crate answer in 0.5.x, KERNEL_ANSWERS_SEAT 10) | pyo3 methods answer empty (A4) |
| `delegations_to` | K: seats (`Seats::holders` via a new seats call) for duties; owner binding: `pinned_binding_of` | pyo3 `delegations_to_json` keeps shape only if rows come from K |
| `list_owner_bindings_since` | S `rows_by(family=ownership, since)` | honest (rows, not verdicts) |
| `list_canonical_withdrawals`, `lookup_canonical_withdrawal`, `lookup_role_withdrawal` | S composers by names (`edition2_rows_naming(target,"target")`) + K for "retracted" (`content::answers`; no ask fn committed: UNKNOWN owner) | the "canonical" pick was a verdict: K or removed |
| `attestations_binding_content[_with_placements]` | S rows naming the blob digest (a `ceg_row_keys`-style index on digest members, or names) | honest |
| consent reads (`list_live_consent_grants_*`, `resolve_scoped_consent`, `resolve_consent_state`, `resolve_scoped_stance`) | K generic part (`consent::` lane, KERNEL_ANSWERS_SEAT 10) where wired; else X/shut | "live" is K; stance: none in 0.5.x |
| `lookup_family`, `lookup_community`, `lookup_group`, `lookup_signed_community` | K `seats::group_view` | adapter to `Community`/`Family` is honest for members (K), protocol (head row payload), `persist_row_hash` = head row id; drop `lineage`, `supersede_proof`, version counters (X) |
| `active_*_members`, `active_members`, `active_member_keys`, `effective_roster`, `is_active_community_member` | K `concluded_room` roster / `room_member` | honest |
| `list_*_for_member[_active]`, `communities_containing` | K `seats::rooms_of` | honest; non-"active" variants: same answer (an ended seat is not a membership) |
| `list_*_membership_{revocations,widenings}_for`, `list_signed_*_since` | S `rows_by(family=membership:*, group)`; "counted" is K `roster_change` | honest as rows |
| `list_group_tips`, `list_group_versions`, `group_prior_envelope`, `community_roster_signers`, `family_roster_signers` | S roster rows of the group by names chain; heads K; signers = statement kids of the row (S) | honest |
| `build_membership_change_envelope`, `verify_membership_quorum`, `list_widening_candidates`, location proofs | X (earlier-form supersede, consent backlog, geographic class: not day one) | pyo3 `cohort_build_membership_change_envelope` -> A4 |
| `list_identity_occurrences_for[_active]`, `list_signed_identity_occurrences_for`, `..._by_occurrence_key`, `..._history_by_occurrence` | K `seats::devices_of` (concluded) ; history = S `rows_by(family=identity:occurrence, sub)` | adapter to the occurrence struct honest if built from `devices_of`; the "active" flag is K |
| `lookup_identity_for_occurrence`, `active_identit{y,ies}_for_occurrence` | K `seats::person_of_key` | honest |
| `list_identity_occurrence_revocations_for` | S rows; "landed" is K | |
| transport destinations, `dial_hints_for`, `list_dial_hints` | K `ask::reads::node_routes` / `node_route` / `node_routes_changed_since`, `route_read::route_of_node` | the `_unfolded` variants: S rows of the route family |
| `fold_*`, `held_rows_for`, `voice_status` | S `ask::admit::lacks` / `waiting_on` / `held_for_identity` (computed); concluded = K `row_concluded`; fold slots X | `voice_status` keeps its JSON: `Seated` iff `row_concluded`, else `Waiting{reason: "link_unheld"|"key_not_yet_of_iss"|"", detail}` from `recheck` |
| self-roster proposals, `vote_window_first_held`, cosign receipts/aliases | X (windows and holds are the crate's; the receipt instant a window needs is `edition2_first_held_us`, S) | `execute_self_roster_due`, `self_roster_standing` -> A4 |
| `lookup_trust`, `list_trusted_keys`, `trust_direction_held_among`, `trust_root_standing_cache` | X: the v1.3 trust plane is an earlier-form projection; root standing is K (`present::root`, `ask::accord`) | pyo3 `federation_lookup_trust` -> A4 |
| `key_grant_held_owner` | S `held::key_grants_to` | |
| `withdraws_admission_depth` | X | |
| `current_roster_head(s)` (occurrence.rs:1752; reads settled `lands_*` receipts) | K heads of the self roster (the crate's `seat::self_roster` heads; no ask fn committed: NEW `seats::roster_heads(person)`) | every producer names `refs.head` through it (17 sites): MUST move before the receipts table goes |

---------------------------------------------------------------------
## 3. Port or rebuild, per surviving module (C), blunt

| module | lines | read sites | what it does for a host | call |
|---|---|---|---|---|
| federation/mod.rs | 15405 | 92 | the `FederationDirectory` trait, its default methods and helpers (`effective_roster`, `owner_binding_of`, `consent_list_change_of`, `rewrap_after_admission`) | PORT the helpers onto K; the trait's read methods are DELETED last (step D), not ported |
| canonical_community.rs | 4234 | 26 | the trust-root community's founders link and lineage (#926) | DELETE: v62's root is the genesis bundle (present::root); DELETE_LIST section 3 |
| trust_root.rs | 6615 | 24 | the charter/trust-root graph walk, `trust_root_verdict_json` | DELETE; the few host answers become K (`ask::accord`, `present::root`). Porting a 6.6k-line walk onto a crate that already answers it is waste |
| bounded_reads_table.rs | 1075 | 20 | a gate listing each production read and its bound (#1001) | REGENERATE after the port (it lists functions that will not exist) |
| replication_audience.rs | 1323 | 15 | who is sent which rows (#963) | REBUILD on `ask::audience::{may_receive, placement_of}` (DELETE_LIST 13/14); its logic IS the old model |
| steward_purge.rs | 4334 | 13 | the steward purge door + `purge_finalize` (also the descent executor) | SPLIT: keep `purge_finalize`/execution records (deletion executor, S); delete the counted purge (shut in v62) |
| at_rest_cascade.rs | 7837 | 12 | self/family at-rest encryption cascade | PORT: crypto logic independent; recipients from K (`person_keys`, `wrap_set`) |
| key_grant.rs | 3225 | 11 | key grants and wraps (#848) | PORT: grant rows S, recipients K (`wrap_set`, sections 20-29: persist mints nothing) |
| wire_index.rs | 728 | 10 | signed-wire hash index over the old tables | DELETE (serve from `ceg_statements`) |
| substrate_machine.rs | 3780 | 9 | substrate self-report state machine (#541) | DELETE/shut: no day-one family; it folds attestation rows |
| ownership_reclaim.rs | 2689 | 9 | the reclaim ceremony | DELETE (not day one, CALLER_DUTIES "THE WAVE") |
| withdrawn_content.rs | 854 | 8 | content descent | PORT onto K `content::answers` (CALLER_DUTIES) BUT KERNEL_ANSWERS_SEAT 9 says "descent: hold shut": the lead must rule which wins |
| public_room.rs | 514 | 8 | public room listing (founder / moderate holder) | REBUILD small on `Seats::holders("moderate")` |
| cohort.rs | 879 | 8 | Server's rostered-group surface | REBUILD on `seats::group_view`/`room_member` (HOST_VERBS: cohort_* tied to rules) |
| register.rs | 2938 | 7 | earlier-form key registration gate | DELETE (edition-2 keys enter through the door) |
| quarantine.rs | 4507 | 7 | withhold-from-serving (floor family) | REBUILD small: standing is the crate's (KERNEL_ANSWERS_SEAT 24), the effect persist's; or shut for v62 |
| subject_erasure.rs, deletion_window.rs, erasable.rs | 907, 1105, ~ | 6, 1 | erasure | SHUT for v62 (KERNEL_ANSWERS_SEAT 9: "erasure and the deletion window: hold shut") |
| self_at_login.rs | 3772 | 6 | the login read (routes, self) | PORT onto `ask::reads` / `seats::person_keys` |
| community_dek.rs | 3053 | 6 | per-community DEK epochs | DELETE most: epochs are device-minted (KERNEL_ANSWERS_SEAT 27, 29); keep only what Edge's sealed key root needs (UNKNOWN) |
| blobs.rs | 6609 | 6 | content-addressed bytes | PORT (6 sites; independent) |
| operational.rs | 3773 | 5 | licence payload + skew bound | PORT: licence is the crate's per licence (KERNEL_ANSWERS_SEAT 9) |
| load_bearing.rs | 2359 | 5 | `is_load_bearing(X)` | UNKNOWN use on day one; PORT the 5 reads to S if a host calls it, else delete |
| transport_routes.rs | 281 | 4 | one route read | REBUILD on `ask::reads` (tiny) |
| reverse_quorum.rs | 3634 | 4 | objection fold | DELETE (DELETE_LIST 5) |
| replication/admission.rs | 4824 | 4 | trust-scoring admission gate | DELETE the scoring gate (old model); keep plumbing if replication needs it (BELIEVED) |
| identity_amendment.rs, takedown_tombstone.rs, affiliation_config.rs, custody_ack.rs, holding_claim.rs, scores_read_audit.rs, key_person.rs, roster_head.rs | 610-1840 | 3-4 each | shut or crate-owned areas | identity amendment, takedown in force, affiliation: SHUT/K; holding claims: PORT (a causal fold per (signer,target) is allowed, KERNEL_ANSWERS_SEAT 9; drop the 72-hour host-clock lapse); key_person -> K `person_at`; roster_head -> K heads |
| edition2/{contact, group_serve, serve, store, receipts, signing_domain, halt}.rs | 600-1200 | 1-3 | serve/contact | PORT (S reads) |
| cirisnode/rows.rs, cirisnode/takedown_handler.rs | 1463, 55 | 4, 1 | cirisnode rows | PORT to `attestation_view` (BELIEVED) |
| consent*.rs (consent, consent_by_humans, consent_peer_set, consent_expiry, community_trust_consent) | 242-1329 | 2-3 each | consent | PORT the generic part to K; stance shut |
| the rest (row_type, rooting, topology, location, goal*, hard_case, genesis/posture, namespace, age, ...) | | 1 each | | PORT, one line each |

Blunt summary: of the ~78 C files, about 15 are cheaper to DELETE or rebuild small than to port
(canonical_community, trust_root, replication_audience, wire_index, substrate_machine, ownership_reclaim,
register, reverse_quorum, community_dek, cohort, public_room, quarantine, erasure trio, trust scoring); together
about 45k lines leave. The rest are 1-6 mechanical call-site changes each.

---------------------------------------------------------------------
## 4. Ordered plan

Rule: callers move first, the old tables and trait methods go last, so every step compiles. Lanes that touch
disjoint files run in parallel. `federation/mod.rs`, `store/sqlite.rs`, `store/postgres.rs`,
`ffi/directory_capsule.rs`, `engine.rs`, `ffi/pyo3.rs` are SHARED files: one lane owns each at a time.

- **Step 0 (alone): the witness.** `tests/switch_reads.rs`: engine A produces with the real producers (node key
  + route; person + device; owner binding; room founded + member admitted + member resigns; chat row + the
  author's withdrawal); every statement is carried to a fresh engine B by `Engine::put_edition2_statement`, in
  A's order and reversed. B's answers through the PUBLIC host calls (pyo3-equivalent Engine methods and the
  capsule ops the hosts use) are compared to the expected answers written in the test, plus NEGATIVE cases
  (binding with one statement; community with one of two founders; device record without its occurrence; a rival
  founding; a removed member) that must answer "no". Runs today on the old path (most pass: record any that do
  not); it is the acceptance test of every later step.
- **Step 1 (alone, store files): the indexes** of 2.1 (both backends, schema parity) and `ask::rows` moved off
  `Scan::of` onto them. Test: `tests/ask_rows.rs` unchanged + a scale test that `rows_about` reads no more than
  the matching rows.
- **Step 2a (parallel): `src/ask/held.rs`** (2.2 S functions). Test: per function, held rows written by the
  current door read back field-equal to the old read model on the same engine (possible only while the old models
  exist: do it now).
- **Step 2b (parallel): `src/ask/seats.rs` additions** (`rooms_of`, `devices_of`, `person_of_key`, `group_view`,
  `roster_heads`). Test: against step 0's B, compare to the old `lookup_community` / `list_identity_occurrences_for`
  / `current_roster_head` answers on the positive cases, and "no" on the negatives.
- **Step 3: THE DOOR SWITCH (one lane: ingest.rs, edition2 planes).** `put_statement_with_origin` -> `ask::admit`
  + `statement_outcome` (map F1/C2); NO post-admission writes at all; the planes stay compiled but unreachable from
  the door. The old read models stop receiving new rows HERE, so every read not yet moved answers stale for new
  statements: steps 3 and 4x must land in one release window (BELIEVED acceptable on a branch; do NOT tag between).
  Actions that were triggered by a landing and are not read models (the #916 re-wrap; the concluded-change signal
  to the host, KERNEL_ANSWERS_SEAT 23; content descent if ruled) move to a small `ask::settle::after_kept`
  (revision 1 section 5, without any projection). Test: step 0 on the new door with reads still old -> expected
  RED for the read-model cases, GREEN for door outcomes; that red list is the to-do of step 4.
- **Steps 4a-4f (parallel, disjoint files; each re-points callers, deletes nothing shared):**
  - 4a keys: register, self_at_login, key_grant, transport_routes, rooting, topology, signing_domain, contact,
    receipts, and every 1-site file reading `lookup_public_key` / `revocations_*`.
  - 4b groups: cohort (rebuild), public_room (rebuild), community_dek (cut), at_rest_cascade, family_dissolution,
    roster_head, key_person.
  - 4c routes/occurrences: transport, `occurrence_revocation_carrier`, `self_collective`, `lineage_witness`,
    `edition2/group_serve`, `edition2/serve`.
  - 4d attestations: steward_purge (split), withdrawn_content, blobs, holding_claim, custody_ack, cirisnode/*,
    goal*, hard_case, crossing, load_bearing, operational, consent*.
  - 4e deletions of whole modules with no surviving caller: canonical_community, trust_root, wire_index,
    substrate_machine, ownership_reclaim, reverse_quorum, register (if 4a empties it), replication/admission's
    scoring, quarantine (or rebuild), the erasure trio (shut). Each deletion's callers are found with the script.
  - 4f replication_audience rebuild on `ask::audience`.
  Each lane's test: the step-0 cases its reads serve go GREEN; `/tmp/v62-readsites.sh` shows C = 0 for its files.
- **Step 5 (alone: engine.rs, pyo3.rs, directory_capsule.rs, server/): the host surface.** Re-point the 16 engine
  methods and ~45 pyo3 methods in `/tmp/v62-host-read-methods.txt` and the 83 capsule read ops to 2.4; methods
  with no source answer empty/`Undecided` and are listed for Eric (A4; HOST_VERBS.md already lists most). Test:
  step 0 fully GREEN; the Python lane (`tests/python`) for the methods whose shape changed.
- **Step 6 (alone: mod.rs, sqlite.rs, postgres.rs, capsule, double, migrations): delete.** Precondition: the script
  reports A+B+C = 0 for every read function of section 1 (A is zero because the A modules are deleted here too).
  Delete: the 128 read trait methods and their impls; the write methods (`put_family`, `put_attestation*`,
  `upsert_edition2_key_projection`, `put_identity_occurrence_edition2`, ...); the tables (federation_keys,
  federation_revocations, federation_attestations + projections, families/communities/versions/tips/membership,
  occurrences/revocations/transport destinations, delivery receipts, trust, key-grant tables if 4a moved them to S,
  `ceg_fold_state`, `ceg_fold_reads`, `ceg_roster_proposals`, `ceg_content_ends`, `ceg_content_end_tips`,
  `ceg_content_answers`); the A modules; their invariant tests (the T column: 1427 sites, mostly in files that go
  whole). Test: step 0 GREEN; the backend suite; `store::schema_parity`; certify's no-backend axes.

Parallelism: 2a || 2b; 4a..4f in parallel (disjoint files as listed; any lane that finds it must edit a shared
file hands that edit to step 5 or 6). Per memory: at most two heavy cargo jobs at once on this box (grace sched).

---------------------------------------------------------------------
## 5. Risks, ranked (where a wrong "yes" could reach a host)

1. **Existence read as a verdict.** ~91 `get_attestation` sites (21 host) and the group/occurrence lookups
   treated "a row is stored" as "it counted". With statements stored before any conclusion, a mechanical rewrite
   to a plain held read says yes for a one-voice owner binding, a one-founder community, a device whose add did
   not conclude. Guard: rule A1 inside `attestation_view` (seat families answer `Some` only when `row_concluded`),
   K-only adapters for groups/devices; step-0 negative cases.
2. **`public_key` used as "valid key".** 53 C + 11 B sites. A pubkey from a held record of a revoked or unproven
   key verifies a signature fine. Guard: `public_key` returns bytes only; each site that decides authority calls
   `key_state_of` (A3: `Waiting` = not live). Lane 4a test: a revoked key's statement is refused by the reader.
3. **K errors mapped to "no objection".** A `Waiting`/`Undecided` mapped to `false` in a "is revoked / is removed
   / is evicted" question is a yes. Guard: rule A3 in each adapter's doc + a test per adapter with an incomplete set.
4. **Stale old tables between step 3 and step 6.** New statements reach no old table; any read not yet moved
   answers from data written before the switch (an old roster, an old route). Guard: no tag between 3 and 6;
   step 6 drops the tables; fresh mesh (BELIEVED: the v62 seed is new, no old rows).
5. **Scans.** `ask::rows` reads every statement (SCAN_LIMIT 2M); an error a caller swallows as "none found" in a
   revocation/removal read is a yes. Guard: step 1 indexes; A3.
6. **Retraction / descent conflict.** CALLER_DUTIES (content withdrawal, 2026-11-29) says carry descent across;
   KERNEL_ANSWERS_SEAT 9 says "descent: hold shut". Not a wrong yes in reads (retracted is K at read), but a
   deletion duty may be missed or run early. Lead ruling needed.
7. **Producers naming the wrong head.** `current_roster_heads` reads receipts that stop being written at step 3;
   producers then cite the genesis record. Not a yes, but rows land on a wrong head. Guard: `roster_heads` in 2b,
   re-pointed in 4c before step 3 lands? It must land WITH step 3.
8. **Host methods kept by name with a new meaning** (e.g. `list_communities_for_member` vs `_active` now answer
   the same; `voice_status` reasons change). Guard: release notes + Python lane tests; HOST_VERBS for Eric.
9. **Cost.** Every membership/device/route read now runs gather + present + conclude (seats.rs `present_for`)
   per call; host loops over members (pyo3 `*_json`) multiply it. Not a wrong yes; measure on step 0 before tagging.

---------------------------------------------------------------------
## 6. What I could not determine

- Which of the C call sites are actually reached by a day-one host path (I grouped by file, not by reachability).
- The delivery-receipt and key-grant table read functions (not in the trait list I extracted; add to FNS).
- Whether `rewrap_own_epochs_for_device`, `at_rest_cascade` and `community_dek` survive sections 27/29 at all.
- Whether an `ask` function for `content::answers` ("retracted") exists on another lane (none in v62p `src/ask`).
- Whether V300 may still be edited in place for the indexes (memory says it has been pre-ship; the lead decides).
- The JSON shape the pyo3 `lookup_public_key` returns (BELIEVED pubkey + identity_type; not read).
- My A/C split is by file; files like `admission.rs` hold helpers that surviving modules call
  (`agent_owner_of`, `check_signer_acts_for`): they count as A here and must be replaced by K where a C caller uses
  them (grep the helper names with the same script).

---------------------------------------------------------------------
## 7. Kept from revision 1 (still true, still needed)

- The JSON doors re-enter the statement door (`route_into_statement_door`, attestation_admit.rs:389-399); after
  step 3 nothing may call `put_attestation`/`put_family`/... on a statement-carrying row. Step 6 deletes them;
  until then a test asserts the door path never calls them.
- `verdict::row_state` / `second_signer_voice::outcome_of` (verdict.rs; second_signer_voice.rs:173-208) read fold
  state and the attestation table: replace with K `row_concluded` + S `lacks` (part of step 5's `voice_status`).
- The #916 re-wrap (ingest.rs:1600-1627) is an ACTION on conclusion, not a read model: it moves to
  `ask::settle::after_kept` on an owner binding that `row_concluded` (step 3), recipients from K.
