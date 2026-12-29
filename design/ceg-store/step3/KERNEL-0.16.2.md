# What Kernel 0.16.2 asks a store for

Part "kernel" of CIRISPersist#1389, before step 3 ("rooms kept ready"). This page says WHAT the Kernel asks for. It changes no
code and it designs nothing.

**What was read.** Persist at 2bf8ca38 (branch `ceg-store/step2`, the tag `v63.8.0` with step 2 on it). The Kernel at
`kernel-v0.12.3` (ae00a7c6), which Persist pins, and at `kernel-v0.16.2` (84c40ac7).

**How to read a claim. Nearly all of this page is READ**, that is: from source and not run. RUN stands where a build shows it. There
are three RUN things:

- **RUN 1.** Persist's library was built with the features `sqlite test-anchor ceg host cirisaudit`, and the compiler wrote out
  each call that it makes (its MIR). Which Persist function calls which Kernel function comes from there. Not in it: code behind the
  features `postgres` and `pyo3`. Two hits of the script were words in a text and are taken out by hand.
- **RUN 2.** The Kernel was built at both tags in the same way. Which methods of the row traits a Kernel function can reach comes
  from there. It is an upper bound: a method is named if there is any way through the code to it.
- **RUN 3.** The lists of public functions and trait methods at both tags were made by a script over the source and compared.

No answer of the Kernel or of the store was run for this page, and nothing was timed.

**Paths.** A Persist path is under `src/`. A Kernel path is under `crates/ciris-kernel/src/` at 0.16.2, unless it says 0.12.3.
`WIRE_MAP.md` and `ADOPTING.md` are the Kernel's, under `crates/ciris-kernel/` at 0.16.2.

**The Kernel has a table of its own for this**: `WIRE_MAP.md`, section 8, "Rows to present, per function". Question 2 starts from it.
Two things to know about it: its lines for the moderator election are out of date (it says so itself, `WIRE_MAP.md:3`), and what came
with 0.13 to 0.16 is mostly not in it but in `ADOPTING.md`.

## 1. Where Persist hands rows to the Kernel today (v63.8.0, Kernel 0.12.3)

Which function calls which is RUN 1. What the functions fetch is READ.

### 1.1 The gathers

Nearly every ask goes through one of a few gathers in `src/ask`. The tables after this one name them by their letter.

| | the gather | what it fetches | reads of the store's traits |
|---|---|---|---|
| **ROW** | `load_row` (`ask/rows.rs:290`) | one row: all its voices, when each was first held, and whether each voice is proven | `edition2_voices`, `edition2_first_held_each`. For a voice whose proof is not kept: `edition2_statements_about` and `edition2_voices` of its signer's key rows, `edition2_objects` (the genesis). `voice_proofs` once after a start, `note_voice_proofs` |
| **PAST** | `past` (`ask/rows.rs:2109`), `past_of` (`ask/rows.rs:551`) | a row and all that it names, and so on. `past_of` loads each row, up to a limit | `edition2_rows_where(Past)`; `past_of`: ROW for each |
| **HEADS** | `heads` (`ask/rows.rs:2003`) | family, `sub`, author, names and signers of given rows | `edition2_row_heads` |
| **LANE** | `key_lane` (`ask/rows.rs:2132`) | for given keys: their `key:record`, `key:revocation`, `identity:occurrence` and `identity:occurrence_revocation` rows, then those of each key found in them, until nothing is new | `edition2_rows_where(LaneRows)` for each key, `edition2_rows_where(TargetedByRecord)` for each row, HEADS |
| **FIND** | `find_room` (`ask/seats.rs:3720`) | the founding row of a room by its group id | `edition2_rows_of_family("group:roster")`: **every roster row of every room**, each by ROW |
| **SEAT** | `gather_read` (`ask/seats.rs:631`) | what one seat answer needs: see 1.2 | see 1.2 |
| **ROOM** | `concluded_room` (`ask/seats.rs:4149`), `concluded_room_with` (`ask/seats.rs:4173`) | FIND, then SEAT from the founding row, with more rows if the caller names them | those of FIND and SEAT |
| **SCAN** | `shared` (`ask/rows.rs:1572`) | a summary of **every held row**, kept in memory and brought up to date from the changes | the first time and after a gap: `edition2_statements_since` from the beginning; then `edition2_generation`, `edition2_changed_since` and `edition2_voices` of what changed |
| **ROOT** | `lineage` (`ask/root.rs:332`), `presented_bundles` (`ask/root.rs:711`), `holder_revocations` (`ask/root.rs:646`) | every genesis bundle, the rows they name, the revocations of the holders' keys | `edition2_objects`, `edition2_voices`, `edition2_statements_about("key:revocation", holder)`, `fold_held` for a bundle |

What is kept between two asks: loaded rows, heads and proofs, until the row changes; the whole answer to a question, until the store
changes; and what a room or a person concluded, for as long as exactly the same rows are presented (`ask/seats/kept_reading.rs`).
So the reads above are those of an ask that finds nothing kept.

### 1.2 What SEAT fetches

One ask about a room fetches, in this order (READ, `ask/seats.rs:631` to `890`):

1. The rows over the founding row, that is all that name it or name a row over it, kept to 18 families
   (`seat_families`): `edition2_rows_where(OverIn)`.
2. **Every held row of the three families `self:delegates_to`, `membership:{stage}` and `objection:{state}`, of every room**, each by
   ROW, to find those that state this room in the payload only: three times `edition2_rows_of_family` (`selected_over_room` (`ask/seats.rs:582`)).
3. The PAST of all these, each row loaded.
4. The LANE of every key that signed one of them or stands anywhere in its payload.
5. Of all this, the `window:{state}` and `objection:{state}` rows over any of it: `edition2_rows_where(OverIn)` again, now also from
   key records.
6. The PAST of the whole, loaded.
7. If a one-day removal of a device landed: all that this device signed, `edition2_rows_where(Signer)`, and the rows over the request and
   over each landing, `edition2_rows_where(Over)` (`add` (`ask/seats/life_signs.rs:90`)).
8. For an ask about an owner: the owner bindings of the node, `edition2_statements_about`.

An ask about a person or a node has no founding row: it begins at step 3 with the rows and keys the caller gives.
`purge_row_stub` and `purge_tombstoned` are asked for a row that is not held.

### 1.3 The seven steps over those rows

`conclude_in_steps_at` (`ask/seats.rs:2909`) with `key_steps` (`ask/seats.rs:3181`) and `lane_conclude` (`ask/seats.rs:2831`) hand **the same rows of one SEAT** to the Kernel
several times. Nothing more is fetched between the steps.

| step | Kernel functions |
|---|---|
| the key lane | `layers::conclude` with `key_end::conclude_rule_with_seat` |
| the seat rows with no key view | `layers::conclude` with `window::rule`, then `seat::seat_rule`; `seat::Links::{of, rule}` |
| the ends of the device lists | `seat::self_roster_ends` |
| the counts that are final | `seat::final_by_ack` |
| the seat rows with the key view, twice | as the second step |
| before them, to present the rows | `seat::group_of`, `seat::act_of`, `seat::policy_for`, `seat::protocol_of`, `seat::Seats::recs`, `seat::quorum_standing`, `window::bound_family`, `location::admits_member` |
| while they run, asked back by the Kernel | `window::self_roster_stands`, `window::is_parent_of` |

### 1.4 Rooms and members

| Persist function | Kernel function | gather, and what is fetched beside it |
|---|---|---|
| `build` (`ask/seats.rs:3900`), behind every room answer | `seat::for_reader`, `seat::Seats::{new, for_reader, roster}`, `seat::person_keys` for each member, `seat::kind_of`, `seat::live_holders` | ROOM |
| `removals` (`ask/seats.rs:4103`), `room_removals` (`ask/seats.rs:4394`) | `seat::room_removals` | ROOM |
| `roster_change` (`ask/seats.rs:4377`) | `seat::roster_change` | ROOM |
| `heads_of` (`ask/seats.rs:5527`), `voice_roster_heads` (`ask/seats.rs:3842`) | `seat::Seats::tips`, `seat::roster_changes` | ROOM |
| `heads_with_members` (`ask/seats.rs:4040`) | `seat::Seats::tips`, `seat::members_in_scopes` | ROOM |
| `duty_holders` (`ask/in_force.rs:438`) | `seat::Seats::holders` | ROOM |
| `counted_cites` (`ask/seats/counted_cites.rs:73`), `next_list_change` (`ask/seats/removal_steps.rs:643`), `voice_landing_cites` (`ask/seats.rs:3583`) | `seat::next_change_names`, `seat::quorum_standing`, `seat::person_keys` | ROOM, or SEAT from the person's keys |
| `seated_at_row` (`ask/audience.rs:1163`) | `seat::members_at_row` | ROOM with the row asked at |
| `rooms_of` (`ask/seats.rs:5388`) | as `build`, for each room | every roster row (`edition2_rows_of_family`), the membership rows about each key of the person (`edition2_statements_about`), then ROOM for each room found |
| `one_member` (`ask/seats/room_content.rs:445`) | `content::answers`; `seat::members_in_scopes` in `versions` (`ask/seats/room_content.rs:303`) | the room's records, `edition2_rows_where(RoomRoster)`; ROOM; for each member with an end, **all that member wrote in each content family, in every room** (`edition2_rows_authored_in_family`), kept to this room by the text; PAST and HEADS of what is kept |
| `rooms_out` (`ask/seats/room_content.rs:113`) | the same, for every room | `edition2_rows_of_family("membership:{stage}")` to find the rooms with an end |

### 1.5 Persons, devices, owners

| Persist function | Kernel function | gather, and what is fetched beside it |
|---|---|---|
| `person_keys` (`ask/seats.rs:4410`), `person_keys_read` (`ask/seats.rs:4448`), `devices_of` (`ask/seats.rs:5097`), `occurrence_concluded` (`ask/seats.rs:4988`) | `seat::person_keys`, `seat::stands` | SEAT from one key. `person_keys_read` also `edition2_rows_where` with `OccurrenceKey` and `LaneRows` |
| `person_of_key` (`ask/seats.rs:5321`), `person_at` (`ask/seats.rs:4722`) | `seat::person_keys`, `seat::person_at` | SEAT from the key, and the row asked at |
| `key_ends_of` (`ask/seats.rs:4663`), `key_revoked_at` (`ask/seats.rs:4701`) | `key_end::key_ends`, `key_end::revoked_at` | SEAT from the key |
| `device_list_owed` (`ask/seats.rs:4759`) | `seat::device_list_owed` | SEAT from the person's key; the caller names the rows the peer has |
| `statement_voice_at` (`ask/party.rs:221`), `statement_voice_over_past_leaving_out` (`ask/party.rs:285`), `key_of_voice_at` (`ask/seats.rs:3868`), `voice_at` (`ask/authority.rs:439`) | `seat::statement_voice_at`, `seat::Persons::{over, voice, statement_voice}`, `seat::author_person_at`, `seat::author_revoker_at`, `seat::person_at` | SEAT from the row and its two keys |
| `speaks_for` (`ask/authority.rs:84`) and its `Held` | `seat::person_keys`, `seat::linked_keys`, `seat::key_evicted`, `key_end::revoked_at` | SEAT from the row, its key and its author |
| `linked_keys_of` (`ask/seats.rs:4589`) | `seat::linked_keys` | SEAT from the owner bindings about the key and those it signed: `edition2_statements_about`, **all that the key signed** (`edition2_rows_where(Signer)`) with HEADS |
| `owner_reading_seeded` (`ask/seats.rs:5829`) | `seat::live_binding`, `seat::live_binding_in`, `seat::nodes_of` | SEAT from the node's owner bindings (`edition2_statements_about`, `edition2_voices`) |
| `live_binding_at_head` (`ask/seats.rs:5722`) | `seat::live_binding`, `seat::live_binding_at` | SEAT from the head and the node's key |
| `one_owner_of_rows` (`ask/seats.rs:6384`) | `seat::one_owner`, `seat::owner_at_rows` | SEAT from the rows and the agent's key, twice |
| `deferral_seat_at` (`ask/seats.rs:4898`) | `seat::deferral_seat_at` | SEAT from the head, the agent and the key |
| `read` (`ask/agent_profile.rs:128`) | `amendment::profile` | the agent's `identity_amendment` rows (`edition2_statements_about`), the responses they cite by ROW, and `deferral_seat_at` for each |

### 1.6 What a row means, and who may have it

| Persist function | Kernel function | gather, and what is fetched beside it |
|---|---|---|
| `placement_at` (`ask/audience.rs:417`) with `place_row` of `present/audience.rs` | `audience::place`, `audience::audiences`, `audience::bundle_placed`, `audience::key_room_of_records`, `audience::family_of` | ROW; ROOM for the room it names; for a revocation the key's records (`edition2_statements_about`); for a custody report the file rows of its blob (`edition2_rows_at_address`, `stream_named_digests`) |
| `read_over_unlogged` (`ask/withdrawals.rs:598`) | `copy::withdrawn_by` | the rows that name the row as `target` (`edition2_rows_naming`), each by ROW; SEAT for each signer and each named party |
| `withdrawal_reading` (`ask/disclosures.rs:934`) | `withdraws::admits`, `erasure::may_erase`, `erasure::descent_of` | the same, and PAST of the row |
| `withheld_read` (`ask/quarantine.rs:95`) | `quarantine::Reader::{new, withheld}`, `seat::act_in_force` | **every quarantine row held** (`edition2_rows_of_family`); for those about the row's issuer in its room, ROOM with them |
| `taken` (`ask/seats/refused.rs:117`), `known_part` (`ask/seats/refused.rs:226`) | `refused_peer_gather::{step, known}`, `Got::{new, give, give_named, give_past}` | what the Kernel asks for, question by question: `edition2_statements_about`, `edition2_rows_naming`, `edition2_rows_authored_in_family`, `edition2_rows_where` with `OccurrenceKey`, `RoomRoster`, `TargetedByRecord`, `Naming`, `Past`; for the rooms of the known set **every roster row** (`edition2_rows_of_family`). No door calls it yet (`ask/seats.rs`, at `mod refused`) |
| `one_row_checks` (`ask/admit.rs:298`), `blind_body` (`ask/produce.rs:1739`) | `blind::{admits, read, blinds}` | nothing: the one row |

### 1.7 Moderation

All of these but `lone_act_in_force`, `takedown_reading` and `counting_at` read SCAN first, which gives the rows that name a row and their families
(so do `open_reports` and `items_view`, which list and call the lines below).

| Persist function | Kernel function | gather, and what is fetched beside it |
|---|---|---|
| `content_class_flags` (`ask/moderation.rs:1827`), `acts_on_item` (`ask/moderation.rs:1340`) | `seat::members_at`, `moderation::item_state` | the `content_class` rows naming the item; for each its heads, and ROOM at those heads; then ROOM with the flags and their withdrawals |
| `counting_at` (`ask/moderation.rs:870`) | `seat::members_in` | ROOM, and SEAT for each member's keys |
| `vote_of` (`ask/moderation.rs:1164`) | `window::outcome` twice, `moderation::Vote::read` | the ballots and window rows naming the report, the withdrawals of those ballots, ROOM with them; when the report was first held (`edition2_first_held_us`) |
| `state_with` (`ask/moderation.rs:1456`), `lifted_item_view` (`ask/moderation.rs:2383`) | `moderation::report_state` | no rows: what the lines above found |
| `act_standing` (`ask/moderation.rs:2182`) | `seat::act_in_force`, `seat::members_at`, `seat::liftable_basis`, `moderation::lift_standing`, `moderation::objections_missing` | the objections naming the act, ROOM with them; when the act and each objection were first held (`edition2_first_held_us`) |
| `lone_act_in_force` (`ask/moderation.rs:1753`), `takedown_reading` (`ask/seats.rs:6108`) | `seat::act_in_force` | ROOM with the act (no SCAN) |
| `page_item` (`ask/moderation.rs:2547`), `view_of` (`ask/moderation.rs:2661`) | `moderation::item_state`, `moderation::item_held_for`, `moderation::held_for` | the lines above; the rows naming the item that the viewer signed, with SEAT for the viewer's devices; ROOM with them |
| `members_window_step` (`ask/moderation.rs:3016`) | `window::unwithdrawn`, `window::ballot_words` | as `vote_of` |

### 1.8 Room keys and MLS

| Persist function | Kernel function | gather, and what is fetched beside it |
|---|---|---|
| `reading_with` (`ask/key_grants.rs:183`) | `key_grant::concludes` | the grants it cites, by ROW; for a file's key the rows sealed at its address (`disclosure_seal_rows_at`); ROOM with them |
| `mint_is_open` (`ask/key_grants.rs:659`) | `epoch::mint_covers`, `seat::room_removals` | every grant the minter wrote, in every room (`edition2_rows_authored_in_family`); the grants of this mint (`edition2_rows_at_address`); the line above for each; ROOM |
| `grantable_all` (`ask/key_grants/whole_room.rs:148`) | the same in one reading, `seat::Seats::new` | the same for each mint, ROOM once |
| `commit_head` (`ask/mls.rs:746`), `branch_standing` (`ask/mls.rs:773`), `commit_delta` (`ask/mls.rs:798`), `key_package_served` (`ask/mls.rs:913`), `key_package_spent_by` (`ask/mls.rs:823`), `welcome_counts` (`ask/mls.rs:943`), `welcome_starts` (`ask/mls.rs:2012`), `is_welcome_start` (`ask/mls.rs:2034`), `uncited_withdrawals` (`ask/mls.rs:1727`) | the function of the same name in `mls` (`.._from` for the first three) | SCAN for **every** `mls` Commit, KeyPackage, leaf vouch and Welcome held; each by ROW, and kept if it is of this room; for a vouch the private words that say its room (`disclosure_seal_of`, `get_blob`); then ROOM with those kept |
| `leaf_vouches_at` (`ask/mls.rs:1288`), `vouch_ends_over` (`ask/mls.rs:1471`), `uncited_key_endings` (`ask/mls.rs:1874`) | `mls::leaf_vouch_live`, `mls::vouches_for_commit`, `seat::key_evicted_at`, `key_end::key_ends`, `key_end::revoked_at` | the first two: ROOM with the vouches the caller presents; the third as the line above |

### 1.9 Files and blobs

| Persist function | Kernel function | gather, and what is fetched beside it |
|---|---|---|
| `may_offer_named` (`ask/blobs.rs:2268`) | `blob::may_offer_unwithheld` | `gather_rows` (`ask/blobs.rs:1483`): the file, manifest and custody rows at the blob's address (`edition2_rows_at_address`), each by ROW; ROOM for each room they name; their withdrawals; the owners and the persons of both parties and of each signer (SEAT for each). And `blob_received_under`, and `withheld_read` for each file row |
| `may_receive_named` (`ask/blobs.rs:2354`), `custody_of` (`ask/blobs.rs:848`), `holding_keys_in_force` (`ask/blobs.rs:1632`), `holding_keys_for_every` (`ask/blobs.rs:1679`), `own_none_in_force` (`ask/blobs.rs:1764`) | `blob::may_receive`, `blob::custody_for`, `blob::held_here` | the same `gather_rows`; `custody_of` also `blob_received_under` |
| `file_heads` (`ask/claims.rs:1059`) | `derived::claims` | SCAN for **every** `file:v1` row held, in every room, each by ROW; SEAT for the signer of each one of this room |
| `ask` (`ask/manifest_standing.rs:605`) | `manifest::Held::new`, `manifest::stands_held` | the manifest rows it cites and the rows naming them (`edition2_rows_naming`, `edition2_rows_where(Naming)`, `edition2_statements_about`); ROOT with the grants; PAST of each row; `get_blob` |

### 1.10 The root and the accord

| Persist function | Kernel function | gather, and what is fetched beside it |
|---|---|---|
| `in_force_inner` (`ask/root.rs:979`), `bundle_lines` (`ask/root.rs:560`) | `root::Root::{new, in_force, heads, counted, past, waits_on, suites_in_force, halt_in_force}`, `suites::Suites::default_set` | ROOT; for the halts `edition2_rows_of_family` of their family; the rows the bundle in force cites, by ROW |
| `grant_in_force` (`ask/root.rs:777`) | `root::Root::{grant_in_force, grant_voices, grant_waits}` | ROOT and the grant by ROW |
| `grant_confers_accepted` (`ask/accord_root.rs:719`) | `seat::covers` | the line above, and the owner's acceptance: the rows naming the grant |
| `steward_purge_counted` (`ask/steward.rs:143`) | `erasure::purge_counted` | ROOT and the notice by ROW |

### 1.11 Consent, settings, routes, scores

| Persist function | Kernel function | gather, and what is fetched beside it |
|---|---|---|
| `consent_may_send` (`ask/claims.rs:1499`), `consent_peers_by_principals` (`ask/claims.rs:1530`) | `consent::{conclude_rule, may_send, send_grants, replication_set}` | SCAN for every `consent:replication:v1` row held, whoever wrote it, and for whether each has its past; the owner bindings of everybody in them; SEAT with all of these |
| `capacity_consent` (`ask/consent.rs:717`), `community_trust_consent` (`ask/consent.rs:967`), `party_at` (`ask/party.rs:31`) | `consent_state::{party_of, consent_read_why}`, `seat::live_owner` | the consent rows about the subject and about each key of its owner (`edition2_statements_about`), their withdrawals, PAST of each; SEAT |
| `config_value` (`ask/claims.rs:894`), `live_config` (`ask/claims.rs:418`) | `config::config_value`, `derived::claims` | the `config` rows about the node (`edition2_statements_about`), the rows they name, the owner reading; SEAT for each signer |
| `answer_of` (`ask/reads.rs:777`), behind `node_route` and `node_at` | `route::in_force` | the node's `identity:occurrence` rows (`edition2_statements_about`), the rows naming each as `target` (`edition2_rows_naming`), PAST of each. **With SCAN** in front: `route_of_node` walks all rows for a re-binding or an end of the node, `nodes_at` for the nodes at an address |
| `key_state_of` (`ask/route_read.rs:220`) | `key_end::{conclude_rule_with_seat, live, revoked_in}` | LANE of the key and the PAST of what it signed |
| `ever_bound_read` (`ask/reads.rs:246`), `linked_bound_read` (`ask/reads.rs:271`) | `route::ever_bound`, `route::linked_bound` | the bindings about the key, and about each key `linked_keys_of` reaches |
| `equivocations` (`ask/scoring.rs:1454`) | `derived::claims`, `key_end::{conclude_rule_with_seat, counts}` | SCAN, then PAST of each row that shares signer, subject and family with another; LANE of each signer |
| `retraction_ledger` (`ask/scoring.rs:1119`) | `derived::fold_default` | SCAN for what the key signed and names a target, PAST of each |

### 1.12 Which of these begin with a walk over more than one room, person or key

Read from the tables above. This is what an ask walks when nothing is kept.

| the walk | who makes it |
|---|---|
| every held statement (SCAN) | moderation (all but `lone_act_in_force` and `takedown_reading`), MLS, file heads, consent to send, routes at an address and of a node, equivocations, the retraction ledger. RUN 1 gives the callers |
| every `group:roster` row held (FIND) | **every ask about a room** |
| every `self:delegates_to`, `membership` and `objection` row held (SEAT, step 2) | **every ask about a room** |
| every quarantine row held | every ask whether a row may be received or a blob offered |
| all that a member wrote in a family, in every room | what a member who left still has in a room; whether a mint is open |
| all that a key signed | `linked_keys_of`, the one-day removal of a device |

Persist's own source marks 14 places in `src/ask` with `SLOW(lead)`, and most of them say which indexed read is missing. Among them are `find_room` and
`selected_over_room`, which every ask about a room goes through.

Beside the asks, these read SCAN and hand nothing to the Kernel: `ask/accord.rs` (the accord's rows to serve), `trace_holding_by_hash` and
`capacity_rows_by` in `ask/scoring.rs`.
