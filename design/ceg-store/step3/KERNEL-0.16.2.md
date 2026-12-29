# What Kernel 0.16.2 asks a store for

Part "kernel" of CIRISPersist#1389, before step 3 ("rooms kept ready"). This page says WHAT the Kernel asks for. It changes no
code and it designs nothing.

**What was read.** Persist at 2bf8ca38 (branch `ceg-store/step2`, the tag `v63.8.0` with step 2 on it). The Kernel at
`kernel-v0.12.3` (ae00a7c6), which Persist pins, and at `kernel-v0.16.2` (84c40ac7).

**How to read a claim. Nearly all of this page is READ**, that is: from source and not run. RUN stands where a build shows it. There
are four RUN things:

- **RUN 1.** Persist's library was built with the features `sqlite test-anchor ceg host cirisaudit`, and the compiler wrote out
  each call that it makes (its MIR). Which Persist function calls which Kernel function comes from there. Not in it: code behind the
  features `postgres` and `pyo3`. Two hits of the script were words in a text and are taken out by hand.
- **RUN 2.** The Kernel was built at both tags in the same way. Which methods of the row traits a Kernel function can reach comes
  from there. It is an upper bound: a method is named if there is any way through the code to it.
- **RUN 3.** The lists of public functions and trait methods at both tags were made by a script over the source and compared.
- **RUN 4.** A copy of Persist outside the repository was checked by the compiler against Kernel 0.16.2, with the same features and nothing else changed. What stops it, and what does not, is in 3.5.

No answer of the Kernel or of the store was run for this page, and nothing was timed.

**Paths.** In section 1 a path is Persist's, under `src/`. In sections 2 and 3 a path beside a function (`seat.rs:9185`) is the Kernel's at 0.16.2, under
`crates/ciris-kernel/src/`; one beside a quoted sentence (`src/seat.rs:386`, `WIRE_MAP.md:951`) is under `crates/ciris-kernel/`, and with a `/` in front from the
top of the Kernel's repository. Section 5 says its own. Each quoted sentence was looked up at its line by a script.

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

## 2. What each Kernel function of 0.16.2 asks for

Which rows, how much of them, the order and what a missing row does: READ. Which members of a row it can read: RUN 2, an upper bound.

### 2.1 What holds for every ask

**Where each line comes from** is in the last column of the tables 2.4 to 2.11 and 2.13. It speaks of the rows. **map** and a number: that line of
`WIRE_MAP.md`, section 8. **adopting** and a number: that line of `ADOPTING.md`. **source**: the function and its own doc, for no table has it. Where two stand, the second
says more than the first. How much, and what a missing row does, are from the source, or from the sentence quoted there. The members read are RUN 2. Where the map is behind 0.16.2: 2.14.

**The whole set, and no bound by time or number.** The Kernel takes a slice or a concluded set and reads what is there. No function has a
page, a "since" or a limit. The only bounds it knows are **a causal past** (the rows behind a head or behind the row asked at) and **a
room, a person or a key**.

> "A row left out of the set is not an error the crate can see: the answer is then the answer over fewer rows." (`WIRE_MAP.md:951`)

> "The smallest correct set is **not** the judged row's causal past." (`WIRE_MAP.md:937`)

**When it can say "not known yet", and when it cannot.** The Kernel waits only for a row that a row it was given names, or that the question
names. Then it gives the missing id, and

> "An answer that is `Err(Wait(x))` concludes nothing yet and will not change until `x` arrives; hold the row and ask again when `x` is held." (`src/lib.rs:146`)

A row that nothing given names (a removal beside the one judged, an objection, a revocation of a signer's key, a second binding) is missed
without a sign. So in the tables below:

- **waits**: a missing row that is named makes the function wait, and it names the row.
- **silent**: a missing row gives an answer over fewer rows. It is wrong and nothing says so.

Every function that takes rows is **silent** about a row that nothing names. The tables say **silent** where that is the usual way to go wrong, and what
goes wrong.

**What counts as named.** `Row::names` holds the ids; `Row::is_parent` says which of them are waited for. Left out of `names()`, so nobody waits for
them, are a content row's `refs.prev`, `refs.further_prev` and `refs.answers`, and `refs.trusted_through` of a removal, a resignation, a `keeps` row and a key's end
(`ADOPTING.md`, "What `names()` of a content row leaves out"). Persist's selector `Past` follows that rule already (`is_past_name`, ROWS.md section 12).

**Order does not matter.** Each answer is a function of the set.

> "Two nodes holding the same rows give the same answers, whatever order the rows arrived in." (`/CHARACTERISTICS.md:10`)

So a list may be handed over in any order. Four facts of this device are not in the set and come beside it: they are in 2.12.

### 2.2 The members of a row, named once

| name here | the methods |
|---|---|
| **R** | `Row`: `id`, `names`, `is_parent`, `signer` |
| **S** | 64 methods of `SeatRow`: `adds`, `admission_quorum_basis`, `agent_registration`, `answers`, `author`, `bundle`, `cites`, `cohort_subkind`, `conf`, `consensus_protocol`, `content`, `content_flag`, `cosigners`, `counted`, `declared_cohort`, `dissolves`, `duties`, `duty_holders`, `edge_body`, `election_id`, `evicts`, `family_param`, `group_kind`, `head`, `held_first`, `key_revocation`, `landing`, `lifts`, `merge`, `merge_members`, `need`, `node_registration`, `obj`, `of`, `official`, `on_behalf_of`, `over`, `overseen_by`, `policy`, `private_room`, `protocol_entrenched`, `regime`, `regime_entrenched`, `regime_membership`, `regime_policy`, `resigns`, `revocation_bounded`, `revocation_spares`, `role`, `room`, `rotates`, `says`, `scope`, `seat_kind`, `set`, `sub`, `target`, `target_kind`, `to`, `trusted_through`, `under`, `user_registration`, `weights`, `word` |
| **K** | `KeyEndRow`: `record`, `revocation`, `roster_end` |
| **W** | `WindowRow`: `at`, `cited`, `proposes`, `receipt`, `self_revocation`, `target_key`, `win_kind`, `window` |
| **D** | `WithdrawRow`: `agent`, `cosigned`, `family`, `head`, `id`, `owner_binding`, `quorum`, `selectors`, `signer`, `subjects` |
| **A** | `AudienceRow`: `cited_by_bundle`, `family`, `genesis`, `id`, `key_room`, `named`, `names`, `obj`, `owned_key`, `recipient`, `room`, `scope`, `seat_act`, `signer`, `stated_scope`, `to` |
| **B** | `RootBundle`: `charter`, `family`, `holders`, `iat`, `id`, `names`, `prev`, `recovers`, `recovery`, `rotates`, `seats`, `settles`, `statements`, `suites`, `version` |

**Every function that reads a seat reads R and S**, for they all build the same reading of the seats. A store can therefore not keep less of a seat row for one
of them than for another. While they run they also ask the caller back (`CutSpec`): the key view, the links between keys and persons, the held key
records, whether a landing stands, and since 0.13 whether a room is locked and whether an election's acceptance counts and stands.

### 2.3 The set of a room, and the set of a person

Nearly all of 2.4 to 2.8 ask for one of two sets, or for both. The words are the Kernel's (`WIRE_MAP.md`, 8 and 8.2); the families are those of its section 6.

| set | which rows | bounded by |
|---|---|---|
| **ROOM(r)** | "every held row whose object, `group`, `community_id` or `family_id`" is the room: all versions of its record, widenings, removals, resignations, `keeps` rows, proposals and the answers to them, conferrals and their acceptances, withdrawals of any of these, receipts (`act:ack`), the election's ballots, declines, acceptances and windows, the moderators' acts and the lifts, "and every row they name, concurrent rows included" | the room. Not its content |
| **KEYS(k..)** | for each key that signed or cosigned a row of the set: all its `key:record` rows, all its `key:revocation` rows, and its person's or voice's list: `identity:occurrence`, `identity:occurrence_revocation`, the first record of the genesis key, the answers and one-day windows over them | the keys, but it grows: a person's list names more keys, and those have records too |
| **OWN(rd)** | "every row `rd` signed or cosigned over" the room, for an answer read for one reader | the reader and the room |

**A missing row of ROOM or KEYS is silent** when nothing names it: somebody removed is still seated, a revoked key still votes, an objection is not counted.

### 2.4 Rooms and members

| function | rows | how much | reads | a row missing | the rows are from |
|---|---|---|---|---|---|
| `seat::for_reader` `seat.rs:11826`, `Seats::new`, `Seats::for_reader`, `roster`, `holders`, `recs` | ROOM, KEYS; for a reader also OWN | all | R, S; `for_reader` also `asserted`, `duty_holders_carried`, `expires`, `outcome`, `subjects`, `target_key` | silent. A reader without OWN is read as a stranger to the room | map 983, 1016 |
| `seat::seat_rule`, `seat_rule_why` `seat.rs:13542`, `window::rule`, `rule_why` `window.rs:973` | the past of the row judged, taken from the set above | the row's causal past | R, S and the six above; for windows W, K, `lone_admit_window` | waits for a row that the judged row names. `seat_rule_why` also for the root's grant, the reader's anchor or a bundle | map 983, 987, 1015 |
| `seat::live_holders` `seat.rs:10778`, `kind_of` `seat.rs:1202`, `group_of` `seat.rs:13571` | ROOM, KEYS; the last two only founding rows | all. `group_of`: **every founding row held that states this group id**, for two of them make the answer "rivals" | R, S, K; `kind_of` six of S; `group_of` `obj`, `group_id` | silent. With one of two rivals missing, `group_of` names the other | source |
| `Seats::tips` `seat.rs:6842`, `next_change_names` `seat.rs:10377`, `roster_changes` `seat.rs:16710` | ROOM, KEYS | all | R, S (`tips` itself: `conf`, `obj`, `seat_kind`) | silent: a head that is no longer the newest | map 1017, 1019; `next_change_names`: source |
| `seat::roster_change` `seat.rs:16624` | ROOM, KEYS | the past of the row asked about, and what is void in the whole | R, S | `None` if the row is not held | map 1019 |
| `seat::room_removals` `seat.rs:16749` | ROOM, and the list of each member | all | R, S | silent. "Present each member's self or voice roster rows among the rows" (`src/seat.rs:16742`) | map 1019; source |
| `members_at` `seat.rs:11293`, `members_in`, `members_in_scopes` | ROOM, KEYS | **the past of the heads named**, nothing after them | R, S | silent in `members_in`: a head that is not among the rows gives fewer members | map 1018; `members_in`, `members_in_scopes`: source |
| `members_at_row` `seat.rs:10872` | the same, and the row asked at (of any family) | the past of the row | R, S, K | waits for the row and for each head it names | source |
| **new:** `seat::room_answer` `seat/vote.rs:481`, `room_locked_in` `seat/vote.rs:706` | ROOM, KEYS | the past of the heads named, or all | R, S, K | waits for a head: "A head that is not held or not concluded is a wait that names it, never an answer over the heads that are." (`src/seat/vote.rs:479`). Otherwise silent: a missing seating reads as locked | adopting 396, 398; source |
| **new:** `seat::keeps_counts` `seat.rs:2125` | one `membership:keeps` row and its past | the past | R, S | the row is not concluded until its past is held | source |
| `seat::proposal_state` `seat.rs:13960`, `infra_live` `seat.rs:14514` (not called by Persist) | ROOM, KEYS | all; `infra_live` the past of a row | R, S, `asserted`, `expires` | `ProposalState::Waits` for the proposal itself; else silent | source |

### 2.5 The election and the lone admission (all new since 0.12.3)

| function | rows | how much | reads | a row missing | the rows are from |
|---|---|---|---|---|---|
| `seat::election_counts` `seat/vote.rs:575` | the acceptance and its past | the past of the acceptance | R, S, K, `asserted`, `election_grace_secs`, `ranking`, `window_cand`, `window_held` | "A set that is not exactly the rows of the election in its causal past concludes nothing" (`ADOPTING.md:393`) | adopting 393; source |
| `seat::election_stands` `seat/vote.rs:590`, `election_now` `seat/vote.rs:662` | ROOM with **every** ballot, decline, withdrawal of these, acceptance, `window:held` and `window:landed` of the election; KEYS of every member | all of the room, not only what lies behind its heads: "every concluded row you pass, not the heads alone (a ballot is in no head's past)" (`ADOPTING.md:401`) | the same | silent: another winner. `election_now` says `NotLocked` or `NoCommunity` where there is no election to read | adopting 396, 400; source |
| `window::lone_admission` `window.rs:2072`, `family_lone_stands` `window.rs:1847` | the family's ROOM, KEYS; the proposal, its acceptance, held row, landings, objections | all | R, S, W, K, `asserted`, `expires`, `lone_admit_window` | the caller hands in **the rows offered and not held, each with the ids it lacks**, and the answer is `Waits` with the least of them. A missing objection that is not among them is silent | adopting 1634; source |
| `poll::{tally, count}` `poll.rs:63`, `poll.rs:90` | no rows: ballots as (person, choice) | all of one poll | none | silent. No poll opens in this release | source |

### 2.6 Persons, devices, owners, keys

| function | rows | how much | reads | a row missing | the rows are from |
|---|---|---|---|---|---|
| `key_end::conclude_rule_with_seat` `key_end.rs:162`, `counts` `key_end.rs:227`, `key_ends` `key_end.rs:368`, `revoked_at` `key_end.rs:394`, `revoked_in`, `live` `key_end.rs:204` | KEYS of the key, and the rows whose signatures are judged | all records and revocations of the key; `live` at an instant | K, `statement`, `instant`; `names`, `signer`; `conf`, `obj`, `scope`, `seat_kind`, `to` | silent: a missing revocation leaves the key live | map 962, 984, 1023; `key_ends`, `revoked_at`, `revoked_in`: source |
| `person_at` `seat.rs:9185`, `statement_voice_at` `seat.rs:9158`, `author_revoker_at` `seat.rs:9532` | KEYS of the key | **the past of the row asked at** | R, S; the last also K | `None` if the row did not conclude | map 985, 1022; the other two: source |
| `author_person_at` `seat.rs:9268` | KEYS of the key | the past of the row, **and every end of the key that is held**, wherever it is | R, S, K | silent: a missing end leaves the row standing | source |
| `person_keys` `seat.rs:10001`, `Persons::over` `seat.rs:522`, `key_evicted` `seat.rs:9770`, `key_evicted_at` `seat.rs:9782`, `quorum_standing` `seat.rs:12375`, `stands`, `self_roster_ends` `seat.rs:13097` | the person's list: KEYS of the genesis key and of every key on it | all | R, S; `person_keys` also K | silent | map 1022; the rest: source |
| `device_list_owed` `seat.rs:10236` | the same, and the ids the peer already has | all, "every row of the person with its instant" | R, S, K, `win_kind` | silent. "The caller MUST present every row of the person with its instant" (`src/seat.rs:10230`) | source |
| `final_by_ack` `seat.rs:13030` | ROOM or list of the counted act, its receipts, KEYS of all voices | all | R, S, K, `instant`, `statement` | a missing receipt: not final yet. A missing end of a voice's key is silent | map 963; source |
| `live_owner` `seat.rs:10465`, `live_binding` `seat.rs:10520`, `live_binding_at`, `live_binding_in`, `nodes_of` `seat.rs:10026`, `one_owner` `seat.rs:10700`, `owner_at_rows` | **every owner binding of the node**, live or ended, with both statements, its withdrawals, KEYS of the node and of each owner; for a binding on behalf of a group its founding row. `nodes_of`: every binding **by** the owner | all; `owner_at_rows` the past of each row, but the owner's registration from the whole set | R, S, K; `live_binding_at` also `asserted_at`, `valid_until` | silent: one of two owners reads as the owner. No owner where the founding row of a named group is not held | map 986; source |
| `linked_keys` `seat.rs:10140` | the bindings about the key and by it, ended ones too, and KEYS | one step from the key | R, S, K | silent | map 1036, 1037 |
| **new:** `is_machine_key` `seat.rs:8799`, `is_machine_person` | the records of the key and the bindings it signed for itself, **whether or not they concluded** (`CutSpec::held_records`) | all | `id`, `signer`, ten of S | silent: a machine is read as a person | adopting 2851; source |
| `deferral_seat_at` `seat.rs:7359` | the agent's owner binding, every `resolve_deferral` seat row over it, KEYS | the past of the head | R, S | `None`: "the reading waits on it" (`src/seat.rs:7358`) | map 1039 |
| `amendment::profile` `amendment.rs:274` | every `identity_amendment` row about the agent, and the `deferral:response` rows they cite | all | `AmendmentRow`: `approved`, `authorized_by`, `digest`, `domain`, `head`, `id`, `kind`, `prev`, `signer`, `subject`, `unlicensed` | waits for a cited response, its head, a predecessor | map 1038 |

### 2.7 Acts, reports, windows

| function | rows | how much | reads | a row missing | the rows are from |
|---|---|---|---|---|---|
| `seat::act_in_force` `seat.rs:2717`, `quarantine::Reader::withheld` `quarantine.rs:198` | the act, its signer's seat and every end of it, the receipts of the act, its lifts, releases and reconsiderations, with ROOM and KEYS. `withheld`: **every** quarantine marker held, each in its group | all of the act's room | R, S, `outcome`; `withheld` also `issuer`, `family_name`, `record` | silent: a lift or an end not held leaves the act in force. `withheld` waits for what the row's own placement waits for | map 995, 1031; `withheld`: adopting 1514 |
| `window::outcome` `window.rs:1164`, `self_roster_stands` `window.rs:1369` | the opener, every answer naming it, every withdrawal of an answer, every held row and landing and what they cite, the rows at the opener's head; on a device list **every row the target signed**, after the opener | all | R, S, W, K; the second also `spans_window` | silent: another count | map 987, 1030; `self_roster_stands`: source |
| `window::unwithdrawn` `window.rs:885` | the answers, and the withdrawals of them | all | `id`, `signer`, `seat_kind`, `target` | silent | map 987, 1030 |
| `moderation::item_state` `moderation.rs:788`, **new:** `item_answer` `moderation.rs:817`, `report_word` `moderation.rs:760` | every `content_class:{class}` row about the item; their withdrawals; the item's **every report** with its landing and keep row; every end of each flagger's `moderate` seat; the lifts; the rows of the reader and of their devices; ROOM, KEYS | all about one item | R, S, `outcome`; `flag_class`, `flag_item`, `flag_withdraws`, `landing_of` | silent, but the caller can say that it cannot tell: "the host cannot say (a reading waits or a fact is not given): [`ReportWord::CannotSay`], gated, never removed" (`src/moderation.rs:758`) | adopting 1433, 1454, 1462; source |
| **new:** `moderation::keep_counts` `moderation.rs:690` | the keep row, the seat of its signer and the ends of it | all of the room | R, S | silent | adopting 1470; source |
| `moderation::report_state` `moderation.rs:178`, `lift_standing` `moderation.rs:447`, `objections_missing` | no rows but what was read from them: "every `objection:raised` row naming the act the node holds" (`src/moderation.rs:440`) with the instant it states and **the instant this node first held it**; when the node first held the act or the report | all | none | silent: a lift not seen | adopting 2600, 2630; source |
| `moderation::item_held_for` `moderation.rs:945`, `held_for` `moderation.rs:336` | the viewer's own `view_consent:{class}` rows naming the item, and the withdrawals of them | all of one viewer for one item | `id`, `signer`, D, `is_view_consent`, `view_cites`, `view_class`, `view_placed`, `view_sub`, `view_withdraws`, `flag_withdraws` | a missing consent hides the item. A missing withdrawal is silent | source |

### 2.8 Room keys and MLS

| function | rows | how much | reads | a row missing | the rows are from |
|---|---|---|---|---|---|
| `key_grant::concludes` `key_grant.rs:382` | the grant, every grant its chain cites, the row that sealed the digest, ROOM and KEYS | the past of the grant, or of the row `at` | R, S, K, `cosigned_by`, `instant`, `statement`; `grant`, `seals` | waits for a cited grant, a head, a sealing row; `complete` = false makes it wait | adopting 1383; source |
| **new:** `epoch::seal_under_entitled` `epoch.rs:210`, `rotation_due` `epoch.rs:201` | **"Present every held row that names the mint, whoever signed it, concluded or not"** (`src/epoch.rs:30`): the `key_grant:epoch:v1` rows of one room and one minter; and, by a function, the keys entitled now | all of (room, minter) | `EpochGrant`: `community`, `concluded`, `epoch`, `id`, `minter`, `recipient`, `signer` | silent: a grant to somebody who left, not presented, and the old key goes on being used. A minter with no row mints anew | source; map 1020 |
| `epoch::mint_covers` `epoch.rs:145`, `next_epoch` `epoch.rs:129`, `current`, `mints` `epoch.rs:103`, `seal_under` | the epoch grants of the room, "every row of each mint", and the room's removals | all of the room | the same without `recipient` | silent: `next_epoch` counts too few | map 1020 |
| `mls::branch_standing_from` `mls.rs:1679`, `commit_head_from` `mls.rs:1699`, `commit_delta_from` `mls.rs:1719`, `welcome_starts` `mls.rs:1647` | ROOM, KEYS; **every leaf vouch for the room and every withdrawal of one**; the Commits of the group asked about, the KeyPackages they cite, the Welcomes that cite them; what the reader's devices signed | all of one group, with one exception: section "Which MLS rows of a room's OTHER calls a store may leave out" (`ADOPTING.md:2423`) | R, S, K, D, `asserted_at`; `LeafVouchRow` (6), `CommitRow` (12), `WelcomeRow` (3) | waits for a head, a `prev`, a cited row of a Commit. A Commit that lacks one does not stand and holds nobody up. An unknown vouch or newer Commit is silent | adopting 2423; source |
| `mls::key_package_spent_by` `mls.rs:942`, `key_package_served` `mls.rs:983` | the KeyPackage, the Commits that cite it; for one of last resort every KeyPackage of the device and the Commits citing each; ROOM, KEYS | all about one device | R, S, K, D, `asserted_at`, `LeafVouchRow` (6), `CommitRow` (11) | "A Commit that is not held, or waits on a name, does not spend." (`src/mls.rs:940`): silent, a package given twice | adopting 2426; source |
| `mls::welcome_counts` `mls.rs:1048` | the Welcome, the Commit it cites, the KeyPackages of that Commit, ROOM, KEYS, the vouches | the past of the Commit | the same and `WelcomeRow` | waits for the Welcome and for the Commit | adopting 2426; source |
| `mls::leaf_vouch_live` `mls.rs:353`, `vouches_for_commit` `mls.rs:431` | every vouch of the device (of every device) for the room, their withdrawals, ROOM, KEYS | all now; or as held at the Commit's instant with the ends in its past | R, S, K, D, `LeafVouchRow` (6), `asserted_at` | the second waits for the Commit and its head; the first is silent | adopting 2331; `vouches_for_commit`: source |

### 2.9 Placement, files, blobs, withdrawals, content

| function | rows | how much | reads | a row missing | the rows are from |
|---|---|---|---|---|---|
| `audience::place` `audience.rs:683` | one row; by functions the roster of its room, the keys of its signer's person, the members at the row's own head | one row | A | waits for a head: "Never a verdict: no refusal, and no audience, is concluded from a row not held" (`src/audience.rs:327`). `WaitBundle` where only a genesis bundle can place it | map 988, 1027 |
| `audience::audiences` `audience.rs:1209` | **every concluded row of the room that names the row**, and so on (the copy rule), and the row it follows | all namers in the room | A, `cites`, `concluded`, `evidence`, `is_withdrawal`, `removal_target`, `stream` | silent: too small an audience | map 988, 1027 |
| `audience::key_room_of_records` `audience.rs:128` | the room stated by each held record of a key | all records of the key | none | `RecordNotHeld` for none | source |
| `content::answers` `content.rs:633` | one member in one room: the roster versions with their parents, **all content of the member there**, the ends of their seats, the `keeps` rows, the ends of their keys, the reader's own rows | all of (member, room) | `ContentRow`: `concludes`, `extends`, `head`, `id`, `kind`, `parents`, `prev`, `removes`, `retracts`, `room`, `seat`, `signer`, `tips`; D; and whether one row is in the past of another | `Undecided` with the row to fetch where the past cannot tell. "Nothing waits on content." (`src/content.rs:14`) A missing end is silent | map 989, 1028 |
| `copy::withdrawn_by` `copy.rs:317`, `withdraws::admits` `withdraws.rs:345`, `erasure::may_erase` `erasure.rs:210` | the row, every withdrawal whose target it is; by functions who each signer is, the owner at a head, delegations | all withdrawals of one row | D, and the past | waits for the least row the past cannot place. A withdrawal not held is silent | source |
| `blob::may_offer_unwithheld` `blob.rs:824`, `may_receive` `blob.rs:870`, `custody_for` `blob.rs:523` | **every held row that names the digest** (files, manifests, evidence), every `custody:{kind}` row for it, and by functions placement, audience, owner, withdrawal and quarantine of each | all of one digest | A, `cites_blob`; `digest`, `digest_kind`, `names_digest`, `carries_bytes`, `installer_bytes_of`; `CustodyRow` (8) | waits where a file row's placement waits or no file row is held. Another row naming the digest and not presented is silent. **It can make the answer too permissive**: for a blob whose record says nothing (`HeldUnder::PreRecord`) every held row that names the digest has to have the audience | adopting 1339, 1532; source |
| `blob::held_here` `blob.rs:196` | the custody rows of the digest by the holders | all of (digest, holder) | `CustodyRow`: `digest`, `here`, `holder`, `id`, `instant`, `room`, `scope`, `withdrawn` | a missing `none` is silent | source |
| `manifest::stands_held` `manifest.rs:1664` | the manifest, every manifest it cites and so on, the acceptances and bindings they stand on, the withdrawals and `supersedes` of each, ROOT | the walk over what it cites | `ManifestRow`: `cites`, `evidence_refs`, `id`, `kind`, `manifest_hash`, `manifest_size`, `project`, `target`, `version`; D; B | waits, with the part and the id. The caller says for each part whether it gave all of it, and the answer waits on a part that was cut short (`src/manifest.rs:95`) | adopting 1474; source |
| `location::admits_member` `location.rs:222` | a roster version and the location proofs it cites, with their withdrawals | the past of the version | `LocationRow` (8), D | waits for the version and for a cited proof | adopting 2579; source |

### 2.10 The root, the halt, the refused peer

| function | rows | how much | reads | a row missing | the rows are from |
|---|---|---|---|---|---|
| `Root::{heads, in_force, counted, past, suites_in_force}` `root.rs:1350`, `root.rs:1605` | **every held bundle of the lineage**, "every tip and join" (`WIRE_MAP.md:992`), and every revocation of a holder's key | all | B | `counted` says `waiting` for a predecessor that is not held and `waits_on` names it. A newer bundle or a revocation not held is silent | map 992, 1024 |
| `Root::{grant_in_force, grant_voices, grant_waits}` `root.rs:1878`, `erasure::purge_counted` `erasure.rs:282` | the same, the grant, the cosignatures of it, its withdrawals | all about the grant | B, `duties`; `attached_head`, `bundles`, `cosigns`, `duty`, `is_grant`, `signers` | `grant_waits` names it | map 992, 1024; `grant_voices`, `grant_waits`, `purge_counted`: source |
| `Root::halt_in_force` `root.rs:1957` | the same and the halt | all | B, `halts`, `signer` | as `heads` | map 992, 1024 |
| **new:** `accord_halt::Halts::new` with `paused`, `state`, `count`, `record` `accord_halt.rs:206` | **every** `accord:invoke:constitutional` row held, each `accord:lifecycle:confirmed` and `accord:lifecycle:active` row held; the bundles. And what this node wrote down: whether it held an edge to the root when the halt came, the latch, the count | all | B, `halt_fuse_secs`; the halts and lifecycle rows as plain facts | `Waits` for a bundle. "A fact a host leaves out reads so that the agents stay paused." (`src/accord_halt.rs:11`) A halt not held is silent | adopting 2824; source |
| `refused_peer_gather::step` `refused_peer_gather.rs:930`, `known` `refused_peer_gather.rs:1017` | **the only function that asks by question**: 11 kinds of lookup, each "one index lookup" (`src/refused_peer_gather.rs`, the table at its head), and `in_past(b, [a, ..])` between rows given | only what it asks for | R, S, K, D, `subjects`, `target_key`, `for_key`; `RefusedPeerRow` (7) | asks for it, or waits. "Store contract: a given row's past is complete." (`src/refused_peer_gather.rs:61`) | adopting 2739; source |

### 2.11 Consent, settings, routes, claims

| function | rows | how much | reads | a row missing | the rows are from |
|---|---|---|---|---|---|
| `consent::may_send` `consent.rs:579`, `send_grants` `consent.rs:595`, `replication_set` `consent.rs:652` | the grants, withdrawals and announcements of the node's principals and of any steward that names the node; the node's owner binding | all of these principals | R; `ConsentRow`: `announces`, `at`, `cites`, `classes`, `federation`, `for_key`, `kind`, `peer`, `until`, `withdraws`; D | a grant waits for a binding it cites. A withdrawal not held is silent | map 991; `send_grants`: source |
| `consent_state::consent_read_why` `consent_state.rs:305`, `party_of` | the grants and revocations of each party about one target | all of (party, target) | `id`, `signer`; the rest through functions | silent: a revocation not held | source |
| `config::config_value` `config.rs:87` | the `config` rows about the node, their withdrawals, the owner's bindings | all about one node | `id`, `names`, `signer`, D | silent | source |
| `route::in_force` `route.rs:341` | every binding of the node key, every withdrawal and eviction of one, "and the rows between them the past walks" (`WIRE_MAP.md`, 8.3) | all about one node | `RouteRow`: `concludes`, `expired`, `genesis_pair`, `id`, `identity`, `kind`, `names`, `of`, `signer`, `voices`, `waits`; D; and the past | `Undecided` with the row to fetch where the past cannot tell. A newer binding not held is silent | map 1035 |
| `route::ever_bound` `route.rs:299`, `linked_bound` `route.rs:315` | every binding of the key; of every key linked to it | all | `kind`, `of`, `self_scoped`, `signer`, `voices` | silent | map 1036 |
| `derived::claims` `derived.rs:259`, `fold_default` `derived.rs:196` | the rows of one signer under one name (a file, a setting, an instant), or that name one target; and what lies between them | all of (signer, name) | `id`, `signer`, and the past | silent: two heads where a row between them is missing | source |

### 2.12 What the Kernel asks for that is in no row

These are facts of this one device. The Kernel's docs say so for each.

| fact | who asks | where |
|---|---|---|
| when this node first held a row, or a statement of it by one key | `SeatRow::held_first`, `Objection::first_held`, `Readings::opened`, `lift_standing` | "This is one reader's fact: two readers that received the rows in another order may answer differently, and stay so." (`src/seat.rs:386`) |
| under which rows a blob was received | `blob::HeldUnder` | `blob.rs:523` |
| the latch and the counts of a halt, and the elapsed time | `accord_halt::HeldHalt`, `LifecycleRow` | `src/accord_halt.rs` |
| the present time | `key_end::live`, `report_state`, `lift_standing`, `may_send`, `proposal_state` | an argument each |

### 2.13 The functions of 0.16.2 that Persist does not call and that take rows

Their asks are sums of the ones above.

| function | rows | the rows are from |
|---|---|---|
| `agent_consent::acts_under`, `may_act` | a row in its own past; or **every row held**: the agent's bindings, the `consent:community_trust` rows, the room's roster, KEYS | adopting 2721 |
| `contact_end::contact` `contact_end.rs:235` | every binding by person A addressed to C, their ends, KEYS of both and of each node | adopting 1614 |
| `one_chat::chat` `one_chat.rs:135` | the ROOM of every room of two in which both are or were | adopting 2696 |
| `trust_rows::{edges_of, standing, read_licence}`, `charter::declared` | the licence, its authority's record and seats, every acceptance edge on the walk from the reader, to depth 5, with their ends | map 993, 1025 |
| `standing::answers`, `conferral::answers` | the rows about one node under one grant; about one standing | map 990, 1033, 1034 |
| `location::{in_force, rooms_containing}` | one proof and its withdrawals; the record of every geographic room | source |
| `study::read` | every row of the four `study` families | adopting 1369 |
| `refused_peer::Reader` | every row held; `refused_peer_gather` takes its place for a store | source |
| `head::{purge, drops, may_drop}`, `head::View` | "the whole store as `head::Entry` rows (stubs included)" (`WIRE_MAP.md`, 8.3) | map 1040 |
| `held::Held`, `held_view::HeldView` | a set that lives between calls and is told of one row at a time (`HELD.md`); it can be kept as a checkpoint and resumed | source |

### 2.14 Where the Kernel's own table is behind 0.16.2

`WIRE_MAP.md`, section 8, is the only table "rows to present, per function". READ, and the names compared by a script. **From 0.12.3 to 0.16.2 one line of section 8 was changed: the one of
the epoch grants (1020).** All else that came in between is not in it.

**It says something that is not so any more:**

| line | what it says | at 0.16.2 |
|---|---|---|
| 994, 1032 | `seat::election_closed`, with an opening row and receipts | the function is gone, and so are the opening and the receipts. The map says so itself: "this map's older entries for it are superseded" (`WIRE_MAP.md:3`) |
| 983 | "election rows" among the rows of a room, without their names | they are ballots, declines, withdrawals of these, acceptances and the election's window rows (`ADOPTING.md:393`) |
| 1020 | `current`, `next_epoch`, `mints` beside the new two, with one row set for all | the row set still holds. For `seal_under_entitled` and `rotation_due` the removals of the room are not asked for; the keys entitled now are, by a function |
| 983 to 995 | a source line beside each function | of these 30 line numbers one still leads to its function, `conferral.rs` 472 |

**It has no line for these functions of 0.16.2**, though they take rows or are what a store has to gather for:

- **new since 0.12.3:** `seat::room_answer`, `room_locked_in`, `election_counts`, `election_stands`, `election_now`, `keeps_counts`, `is_machine_key`, `is_machine_person`; `window::lone_admission`, `family_lone_stands`;
  `moderation::item_answer`, `report_word`, `keep_counts`; `accord_halt::Halts`;
- **there before, and never in it:** `seat::live_holders`, `kind_of`, `group_of`, `members_in`, `members_at_row`, `next_change_names`, `proposal_state`, `infra_live`, `statement_voice_at`, `author_revoker_at`,
  `author_person_at`, `key_evicted`, `key_evicted_at`, `quorum_standing`, `self_roster_ends`, `device_list_owed`, `one_owner`, `owner_at_rows`; `window::self_roster_stands`; `quarantine::Reader`;
  `moderation::item_state`, `report_state`, `lift_standing`, `item_held_for`, `held_for`; `key_grant::concludes`; all of `mls`; `audience::key_room_of_records`; `copy::withdrawn_by`, `withdraws::admits`,
  `erasure::may_erase`; all of `blob`; `manifest::stands_held`; `location::admits_member`; `refused_peer_gather`; `consent_state`, `consent::send_grants`; `config::config_value`; `derived`;
  `Root::grant_voices`, `grant_waits`; `erasure::purge_counted`; and of those that Persist does not call `agent_consent`, `contact_end`, `one_chat`, `study`, `location::rooms_containing`, `refused_peer::Reader`, `held`.

Most of these have a chapter in `ADOPTING.md`, as the last column of the tables shows. For the rest there is only the source.

**Families.** Section 8 takes "every held row whose object, `group`, `community_id` or `family_id`" is the room, so the new family `duty_seat:end` is in its set by those words. But neither it nor
`ballot:moderator_decline` is named anywhere in `WIRE_MAP.md`; the first is described at `ADOPTING.md:304`; the second is in neither file by its name, only in tables like `src/audience_table.rs:50`. Whoever writes the list of a room's families from the map misses both.

## 3. What changed in the asks from 0.12.3 to 0.16.2

Only the asks, not the rules. The functions and methods that came and went are RUN 3; what they mean for the rows is READ, from the Kernel's
`CHANGELOG.md`, `ADOPTING.md` and the difference of the source.

**In one sentence:** hardly any ask of today got smaller, several got wider, and the new asks are about a room (is it locked, who won, what is a
report now), about who got a room's key, and about the halt.

### 3.1 New asks

| ask | since | what a store has to find for it that no ask of 0.12.3 needed |
|---|---|---|
| is the room locked, and since when: `seat::room_answer`, `room_locked_in`; asked back by the seat rule itself through `CutSpec::room_locked` | 0.13.0 | the rows of ROOM as before. But now **every counted act, every proposal of an admission and every acceptance of one in a community asks it over its own past** |
| the moderator election: `election_counts`, `election_stands` (asked back through `CutSpec`), `election_now` (0.16.2) | 0.13.0, 0.16.2 | every ballot, **decline**, withdrawal of these, acceptance and election window of the room, also those no head names. New family `ballot:moderator_decline` |
| a family's lone admission: `window::lone_admission`, `family_lone_stands` | 0.13.0 | the objections and window rows over a proposal. And **the rows offered and not held, with what each lacks** |
| does a `membership:keeps` row count: `seat::keeps_counts` | 0.14.0 | the row and its past, among them the end it cites |
| what a report is after a withhold: `moderation::report_word`, `keep_counts`, `item_answer` (0.16.2) | 0.15.0, 0.16.2 | the reports of an item **together**, with the landing and the keep row of each; the ends of the flagger's seat; the reader's own rows, of all their devices |
| is this a machine's key: `seat::is_machine_key`, `is_machine_person` | 0.15.0 | every held record of the key and the owner bindings it signed, **concluded or not** |
| who got the room's key: `epoch::seal_under_entitled`, `rotation_due` | 0.16.1 | every grant row of (room, minter), **whoever signed it, concluded or not** |
| the life of a halt: `accord_halt::Halts` | 0.16.0 | every constitutional halt and every lifecycle row held, and three facts this node wrote down when they came |
| the count of a poll: `poll::{tally, count}` | 0.13.0 | nothing yet: no poll opens |

### 3.2 Asks that are gone

| gone | in its place |
|---|---|
| `seat::election_closed` (0.12.3, `seat/election.rs`), `SeatKind::ElectionOpen` and with it the family `ballot:moderator_opening`; receipts of a seating (`act:ack`) are no longer read for an election | 3.1, the election. Persist never called it |
| `ModerationRow::view_withdraws` for an item's withholds, and `same_author` and `vote` as arguments of `item_state` | the reports themselves are handed over |
| "every removal of the room" as the test for a new key: `epoch::seal_under` stays, but `ADOPTING.md` says "Do not use it for" that any more (`ADOPTING.md:575`) | `seal_under_entitled` |

### 3.3 Asks whose rows, bound or members changed

| ask | what changed | rows, bound or members |
|---|---|---|
| all that read a seat | `SeatRow` got `election_id`, `set`, `election_grace_secs`, `window_cand`, `window_held`, `lone_admit_window`, `target_kind`, `regime_entrenched`, `regime_policy`, `regime_membership` | members. Six of them can be read by every seat function (RUN 2). All have a default |
| all that read a room | the end of one duty seat is a row of its own, the new family `duty_seat:end` (0.13.0). It names no row that seated the holder | **rows: one more family of ROOM.** Persist's `seat_families` has neither it nor `ballot:moderator_decline` (`src/ask/seats.rs:391`) |
| the spec that Persist gives (`CutSpec`) | five new questions: `room_locked`, `election_counts`, `election_stands`, `family_lone_stands`, `landing_stands_in` | asked back while a seat is read. The first four **close** when they are not answered: "The defaults fail closed" (`ADOPTING.md:396`). **Persist's `PersistCut` answers none of them today (`src/present/seat.rs:1399`), and the compiler does not say so**: 3.5 |
| `moderation::item_state` | takes every report of the item, the window's table and the present time | rows: wider. A bound by time came in |
| `moderation::report_state` | `Readings::keep` comes from `keep_counts`, not from `act_in_force`; `Vote::read` wants to know whether any vote was counted | rows: the keep row with its signer's seat and the ends of it |
| `epoch::{mints, current, next_epoch}` | a row by another key than the minter counts only if it concluded | members: `signer`, `concluded` |
| `key_grant::concludes` | a device may mint under its own key | rows: KEYS of the minter, where it is not on the roster itself |
| `seat::room_removals` | also the list of a member whose first key is off it, and the answer that completes a removal | rows: the same set; the objections over a device list matter for it now |
| `mls` readings | the end of a device's key counts only for a Commit that has it in its past | bound: the past of the Commit |
| `Root::halt_in_force` | a holder of any bundle in force, not only of all | none |
| `route::in_force` | does not ask any more for a row older than two that are held | bound: **fewer rows are waited for** |
| `refused_peer_gather::step`, `known` | a gap behind `prev` of a content row makes nobody wait (`is_content`, `prev_names`); a refusal that names nobody must be given beside every `Refusals(node)` answer | rows: one more kind, which an index by subject does not find |
| `standing::answers`, `manifest::stands_held` | the code is the same. The Kernel's words are new: a room key's owner binding must not be handed over (`ADOPTING.md:1074`) | rows: fewer |
| `names()` of a content row | `refs.prev`, `further_prev` and `answers` stay out, and `trusted_through` of an end (0.14.0, `ADOPTING.md`) | bound: the past of a content row is short now. Persist's `Past` has this since v63.7.0 |

### 3.4 What did not change

The rows, the bound and the members of these are the same at both tags (RUN 2 for the members, READ for the rest): `audience::place` and
`audiences`, `content::answers`, `copy::withdrawn_by`, `withdraws::admits`, `erasure`, all of `blob`, `consent`, `consent_state`, `derived`, `config`,
`amendment`, `location`, `quarantine`, and of `root` all but the halt and its fuse. The files of these modules are the same byte for byte, but
for `audience.rs` and `content.rs`, where only comments differ, and `root.rs`.

### 3.5 Asks of 0.16.2 that compile unanswered

A trait method with a default is an ask that the compiler does not mention. **How the list was made:** a script took every method of the 34 Kernel traits that Persist implements, and kept those that have a default at 0.16.2 and
had none, or did not exist, at 0.12.3. **There are 22. All 22 are new; no older method got a default; and no new method is without one.** Persist answers none of them (READ, by the script over `src/`).

**RUN 4 shows the silence.** Against 0.16.2 the compiler stops with 12 errors, and none is about a trait. As a test of that, two methods without a default (`CutSpec::says`, `EpochGrant::epoch`) were taken
out of the copy: then the compiler names both ("not all trait items implemented"). So it would have said so.

**What unanswered means:** *closes* = the answer is a no or a wait where it could be a yes. *Opens* = something passes, or counts, that should not.

**The spec: `CutSpec`, implemented by `PersistCut` (`src/present/seat.rs:1399`)**

| where | the Kernel's sentence | the ask | unanswered |
|---|---|---|---|
| `src/cut.rs:121` | "**Default `true`**: a spec that does not answer it stops what the lock stops, because a fact not given never unlocks a room." | `room_locked` | closes: **every community reads as locked**, also one with moderators. No counted act, no proposal and no acceptance of an admission goes through |
| `src/cut.rs:146` | "**Default `false`**: a spec that does not answer it concludes no election acceptance, because a fact not given never seats anybody." | `election_counts` | closes: no acceptance concludes |
| `src/cut.rs:134` | "`None` (the default): none stands, so no election seats anybody." | `election_stands` | closes: with the two above, a room that lost its moderators can never get one: "gets rooms that can never elect, with no word" (`ADOPTING.md:389`) |
| `src/cut.rs:161` | "**Default `false`**: a spec that does not answer it seats nobody by a lone admission, because a fact not given never permits" | `family_lone_stands` | closes: no lone admission seats anybody |
| `src/cut.rs:108` | "Default: `landing_stands`, the same answer" | `landing_stands_in` | the same answer. Persist answers `landing_stands` |

The first three have a check of the Kernel's own: `seat::election_wiring` (`src/seat/vote.rs:844`) gives the names of the answers that a spec does not give as the Kernel does. A test that calls it would fail today, and that is the
test to write first.

**The seat row: `SeatRow`, implemented by `PRow` (`src/present/seat.rs:1455`)**

| where | the Kernel's sentence | the ask | unanswered |
|---|---|---|---|
| `src/seat.rs:622` | "Default `None`: a row that names none concludes nothing as an election's row." | `election_id` | closes: no ballot, decline or acceptance counts, also when the spec is answered |
| `src/seat.rs:627` | "An acceptance's set: the ids of the ballots, withdrawals, declines, resignations and the rows showing a person has no key that stands, which it was counted over" | `set` (empty) | closes: a set that is not the exact one concludes nothing |
| `src/seat.rs:632` | "Default `None`: the record states none, and the grace is [`vote::GRACE_SECS_DEFAULT`] (86,400)." | `election_grace_secs` | **another answer:** a room that states a grace of its own is read with one day |
| `src/seat.rs:637` | "A grace's held row names its candidate here; the ballot window's names none. Default `None`." | `window_cand` | **another reading:** the held row of a candidate's grace is read as one of the ballot window |
| `src/seat.rs:641` | "Default `None`: a landing naming none closes nothing." | `window_held` | closes: no window of an election ever closes |
| `src/seat.rs:665` | "the default: no window ever elapses, because a fact the caller did not give must never give a shorter window" | `lone_admit_window` | closes: no lone admission lands |
| `src/seat.rs:690` | "A binding that states none, or a guardian's (`person`), types nobody. Default `None`." | `target_kind` | **opens:** a machine whose kind only its owner binding says is read as a person, in a count and in an election |
| `src/seat.rs:747` | "Default [`Fact::Unread`]: two tips under different record versions then wait at their common members." | `regime_entrenched` | closes: after a change of the record beside another change, the room waits |
| `src/seat.rs:754` | "[`Fact::Unstated`]: the record carries no `policy`, which equals only another absent one" | `regime_policy` (`Unread`) | the same |
| `src/seat.rs:762` | "Not [`SeatRow::private_room`] (a plain bool read on the founding row, which cannot say it is unread). Default [`Fact::Unread`]." | `regime_membership` | the same |

**The other views**

| where | the Kernel's sentence | the ask, and who implements it | unanswered |
|---|---|---|---|
| `src/epoch.rs:63` | "Default `None`, not known: a rotation is due, so a caller that does not answer it mints at every write" | `EpochGrant::recipient`, by `MintRow` (`src/ask/key_grants.rs:792`) | closes, dearly: a new key for every sealed write. Read by `rotation_due` and `seal_under_entitled`, which Persist does not call yet |
| `src/epoch.rs:68` | "Default `None`, not known: read as the minter's own row, which can only make a rotation due." | `EpochGrant::signer`, by the same | for a rotation as the sentence says. **But `mints`, `next_epoch` and `current` read it too** (`of_mint`, `src/epoch.rs:87`): there it opens. A row that somebody else signed counts among the minter's mints. Of `epoch` Persist calls only `mint_covers` today, which does not read it; it matters with the first call of another |
| `src/epoch.rs:73` | "Asked of a row the minter did not sign: one that concluded nothing is a row of no mint. Default `true`." | `EpochGrant::concluded`, by the same | opens, if `signer` is answered and this is not: a row that concluded nothing counts |
| `src/moderation.rs:254` | "On the row where a report's ballots landed (the window's landing): the report it landed. Default: none." | `ModerationRow::landing_of`, by `PRow` (`src/present/moderation.rs:17`) | **another answer:** a withhold made after the report's own window had landed still answers that report |
| `src/refused_peer.rs:119` | "`false` by default: an adapter that has not said so is never read as content, so no gap behind its `prev` is passed over." | `RefusedPeerRow::is_content`, by `PRow` (`src/present/refused.rs:119`) | closes: somebody let into a room waits for messages from before their time |
| `src/refused_peer.rs:112` | "Empty by default: a row then names no predecessor this way, and the gather lets no gap pass (the answer of 0.13)." | `RefusedPeerRow::prev_names`, by the same | the same. Both have to be answered |
| `src/root.rs:124` | "Default: absent, which means [`HALT_FUSE_SECS`] (CC 4.2.1.1)." | `RootBundle::halt_fuse_secs`, by `PBundle` (`src/present/root.rs:523`) | **another answer:** a charter that states a longer or shorter fuse is read with 86400 seconds. Read by `accord_halt::Halts`, which Persist does not call yet |

**So the danger is not the same for all.** Those that close show themselves as something that does not work. The ones to look at first are those that give a wrong answer without a word: `target_kind`, `EpochGrant::signer`,
`landing_of`, `election_grace_secs`, `window_cand`, `halt_fuse_secs`.

**`LineSpec::draws_none`** (`src/line.rs:58`) is new with a default as well, but Persist implements no `LineSpec`; the Kernel's own does.

**What does NOT compile, so nobody can miss it** (RUN 4, all 12 errors):

| the ask | where in Persist | errors |
|---|---|---|
| `moderation::item_state` takes 10 arguments, not 8 | `src/ask/moderation.rs:1370`, `2604` | 4 |
| `moderation::Vote::read` takes 3 arguments, not 2 | `src/ask/moderation.rs:1206` | 1 |
| `moderation::Readings` has no `withhold` and no `lifted` any more, and is made by its constructor | `src/ask/moderation.rs:1463`, `2401` | 6 |
| `SeatKind::ElectionOpen` is gone | `src/present/seat.rs:903` | 1 |

The compiler checks the types first. Whether something more comes up behind these 12 was not looked at.

## 4. What the new store would need to keep ready

**This whole section is a reading and a proposal.** Nothing in it was run. "Today" is the backend `src/store/ceg/` at 2bf8ca38 with the lists of
`src/store/ceg/rule.rs`. The arena is not designed here.

### 4.1 The lists there are today

One list is all entries under one key (`Keys` in `rule.rs`; ROWS.md, section 3).

| list | the rows under one key | order |
|---|---|---|
| `typ` | the signed objects of a type (the genesis bundles) | arrival |
| `family` | the rows of a family | arrival |
| `signer` | the rows with a statement signed by a key | arrival |
| `occurrence` | the two occurrence families, by the person or the device in them | arrival |
| `address` | a family at an address: files, traces, builds and custody by digest, files by stream, **epoch grants by (room, minter, epoch)** | arrival |
| `target`, `targets` | the rows that name a row, or any row, as `target` | arrival |
| `recipient` | the rows addressed to a key | row id |
| **`roster`** | **the `group:roster` and `membership:*` rows that state a group id** | arrival |
| `in_family` | a family by `sub`, by author, or by both | arrival |
| `person` | all by or about a key | row id |
| names (`namers`) | the rows that name a row in any role. The role and the family are only in the text | newest first |
| waiting (`waiting`) | the rows that name a row that is not held | arrival |
| **room and family (`Store::room`)** | **empty: the rule gives `room: None`** (`rule.rs`, `read_row`) | arrival |

### 4.2 Each ask against the lists

**yes**: the rows come from one list under one key, or from a few such lists that hold nothing else. **walks more**: what is walked beside the rows handed over.
**not held**: nothing in the store has it. "Persist asks wider" means that the list is there and `src/ask` does not use it yet.

| the ask (question 2) | today | the walk, or the gap | proposal |
|---|---|---|---|
| **the founding row of a room**, by group id (`group_of`) | **yes: `roster`**, and the row with that id | Persist asks wider: every `group:roster` row held, each read (`find_room`) | use the list that is there |
| **ROOM**: roster and membership rows | **yes: `roster`** | Persist asks wider: `OverIn` and three whole families | the same |
| **ROOM**: the rest: delegations, receipts, ballots, declines, windows, `duty_seat:end`, the moderators' acts, objections, lifts | **walks more** | `OverIn` from the founding row. It reads all entries of the 18 families, of every room and person. If they are more than 256 it steps along the namers through **all that lies over the founding row, all content of the room included** (`rows.rs`, `over_in`), and cuts the result down | fill the room key for these families where the row states its room (`community_id`, `family_id`, `group`, `room`). One read gives ROOM then |
| ROOM: withdrawals and answers that state no room or lie on another row | walks more | the namers of each row of ROOM, each text read for its role | a list by (named row, family), see "about one row" |
| **KEYS**: records, revocations, occurrences of one key | **yes**: `in_family` for four families and `occurrence`, 9 lists; `target` for renewals (texts read to keep `key:record`) | | |
| **KEYS**: a person's whole list, with the answers and windows over it | **walks more** | the fixpoint, key by key. Then `OverIn` for windows and objections **from the key records**: over a key record lies all that this person ever wrote | keep the list of a person ready: the closure of keys and rows, told of one row at a time |
| **OWN**: the reader's rows over a room | walks more | `signer` gives all that the reader signed anywhere. Persist does not gather it at all today (`ask/seats.rs`, "Item 3") | the room key and the signer together |
| **the past** of a row or of heads | walks no more than it gives, but reads one text for each row of the past | | the names of each row kept with the room, so that a past needs no text |
| the owner of a node; the nodes of an owner; machine's key | **yes**: `in_family` of the ownership family by `sub` or by author, `key:record` by `sub`. Rows that did not conclude are in the lists too | then KEYS for each owner | |
| `linked_keys` | walks more | `signer`: all that the key signed, for its bindings of others | `in_family` of the ownership family by author has nearly all of them; whether every binding a key signed has it as author is not looked at |
| **about one item or act** (`item_answer`, `report_word`, `lift_standing`, `outcome`, `unwithdrawn`, `held_for`) | **walks more**, in `src/ask` | Persist asks SCAN: a summary of every held row. The backend's namers of the item are the rows wanted and all replies and reactions to it; the family is in the text | a list by (named row, family). All reports of an item come in one read then, which 0.15.0 asks for |
| when a row, or a voice of it, was first held | **yes**: with each entry (`Held::first_held`) | | |
| `quarantine::Reader` | **yes: `in_family`** of the quarantine family by `sub`, for the markers about one issuer | Persist asks wider: every marker held | use the list that is there; then the room |
| the election, the lock (new) | as ROOM. The new families `ballot:moderator_decline` and `duty_seat:end` are in no gather yet | | the room key covers them, if its families are taken from the Kernel's map and not written by hand |
| the lone admission (new): rows offered and not held, with what they lack | walks more | Persist holds such rows. The namers of the proposal give them, and what each lacks is a walk of its past. `waiting` goes the other way: from a missing row to who waits | keep with a room which of its rows wait, and for what |
| **who got a room's key** (new): all grants of (room, minter) | **yes for one epoch: `address`**, whoever signed the grant | the epochs of a minter are not listed: `in_family` by author gives every grant of the minter in every room, and misses those another key signed | a list by (room, minter) |
| `key_grant::concludes` | **yes** for the sealing rows: the facts `SEAL_AT`; the cited grants by id | then ROOM | |
| MLS: Commits, KeyPackages, Welcomes of a room | **walks more** | SCAN, then the text of every Commit, KeyPackage, vouch and Welcome held | the room key for Commits and KeyPackages. Welcomes: `namers` of a Commit |
| MLS: **the leaf vouches of a room** | **not held** | a vouch is placed at `self` and says its room only in blind words, so each vouch's words are opened to find out (`vouch_names_room`) | a fact of this device, written when the words are read: this vouch is for this room |
| `content::answers`: one member's content in one room | **walks more** | `in_family` by author: all content of the member **in every room**, each text read | a list by (room, author) for content families |
| who may read a row (`place`) | yes: the row, and ROOM | | the roster of a room, kept |
| the copy rule (`audiences`) | walks more | the namers of the row in any room, texts read. Persist asks it for custody rows only | |
| withdrawals of a row | **yes: `target`** | | |
| a blob: file, manifest and custody rows of a digest | **yes: `address`**, and `DAG_OF_CHUNK` for a chunk | then ROOM for each room named, and the owner and person of each signer | the kept answers of rooms and persons |
| files of a room (`claims`) | **walks more** | SCAN, then the text of every file row held, in every room | the room key for the file family |
| genesis bundles, holders' revocations, grants | **yes**: `typ`; `in_family` of `key:revocation` by `sub` | | |
| **the halt** (new) | rows: **yes**, `family` or `in_family`. Facts: `HALTS` keeps the latch of an accord, and the latch keeps each halt by row id | whether the node held an edge to the root when a halt came (`HeldHalt::edge`) I found in no space (`spaces.rs`). That lifecycle rows and their elapsed time are in the latch was not looked at | one more fact for each halt, written when it is admitted |
| routes of one node | **yes**: `in_family` by `sub`, `target` for the ends | Persist walks SCAN in front, for re-bindings and ends of the node; both have `sub` or `occurrence` lists | use the lists that are there |
| the nodes at an address of the network | **not held** as a list | SCAN | not an ask of the Kernel; a key by destination would do |
| consent to send (`may_send`, `replication_set`) | **yes**: `in_family` of `consent:replication` by author, for each principal; `recipient` for a steward's grant | Persist asks SCAN and takes every grant of everybody, and looks for each held row whether its past is whole | use the lists that are there |
| consent of a subject, settings, amendments, deferrals | **yes**: `in_family` by `sub` | then KEYS of each signer | |
| the refused peer, 11 questions | **yes** for `Refusals`, `Row`, `Ends`, `Owners`, `RoomRoster`, `KeyRows`, `Contacts`; `Seats` and `Roster` from `occurrence` | `NamersIn` and `IsNamed` read the namers' texts. `Refusals` must also give a refusal that names nobody, which no list by `sub` finds (0.14.0) | the list by (named row, family) for `NamersIn` |
| `head::purge` | walks all, and has to | | |

### 4.3 How much is walked for one ask about a room today

When nothing is kept. READ from `find_room`, `gather_read` and the backend's `over_in`; the letters are counts of rows.

| step | walked | handed over |
|---|---|---|
| the founding row | every roster row of every room, each with its text | 1 |
| the rows over it | the entries of 18 families in the whole store; and, above 256 of them, a step for **every row over the founding row**, which is the whole life of the room | the seat rows of the room |
| those that name it only in the payload | every delegation, membership and objection row of every room, each with its text | a few |
| their past | a text for each | all |
| the keys | 9 lists for each key, a head (all voices read) for each row found, until nothing is new | the key rows of everybody who signed or is named |
| windows and objections over all this | the entries of two families in the whole store; above 256 of them, a step for **every row over any key record found**, which is all that these people wrote in every room | a few |

So, as soon as a store holds more than 256 windows and objections, one ask about a room of ten people walks what these ten wrote anywhere, and in any case the membership of all
rooms. The counts of a real node were not looked at. ROWS.md, section 3,
has measured what one entry, one step and one text take in this backend.

### 4.4 The asks for which step 3 must keep something ready

In the order of how much is walked today. A proposal, from reading.

1. **The room**: founding row, roster, the seat families with the new ones, windows, votes and answers. Every other ask about a room, a file, a message or a key begins with it. Walked today: 4.3.
2. **The person**: the keys on somebody's list and the rows of it, with the answers and windows over it. It is the second half of every room, and the ask by itself for whose voice a row is.
3. **What names one row, by family**: the reports, votes, objections, withdrawals and consents about an item, an act or a proposal. Walked today: a summary of every held row. 0.15.0 and 0.16.2 ask for all of an item at once.
4. **The MLS rows of a room, with the vouches.** Walked today: the same, and the words of every vouch opened. For the vouches a new fact is needed: nothing in the store says their room.
5. **The files of a room.** Walked today: the same, and the text of every file row held.
6. **What one member wrote in one room.** Walked today: all that this member wrote in those families in every room.
7. **The grants of one minter in one room.** New in 0.16.1, asked before every sealed write. Walked today: every grant of the minter in every room, and those another key signed are missed.
8. **What waits in a room, and for what.** New in 0.13.0 for the lone admission. Nothing gives it in one read.
9. **The facts beside the halt.** Few rows. But a fact that was not written when a halt came cannot be found later.

**Not in the list, for a list of today gives the rows already and only the caller asks wider:** the founding row by group id, markers about one issuer, routes of a node, consent to send. These can be
won in `src/ask` alone, without anything kept ready.

**One thing the Kernel does not give:** a question by question gather, like that of the refused peer, for any other ask. For all others the store decides by the map which rows to hand over, and a row it leaves out
is not noticed (2.1).

### 4.5 If the room stood in front: which list would give each ask without a walk

The question: take a list of today (4.1) and put the room before its key. Does one read of it then give the ask, and nothing else? A reading and a proposal; nothing was built.

**What a row says of its room.** The first version of this section said: I found no sentence that a withdrawal must say its room. There is one, in the door that every row passes (CIRISVerify 27.4.0, which Persist pins, `edition2/mod.rs:1254`):

> "Every row and every composer states its placement (CC 2.1: no wire default): `cohort_scope` one of the seven, with the group id it asks."

"Composer" is `withdraws`, `recants` and `supersedes`. The group id is `community_id` at `community` and `affiliations`, `family_id` at `family`, **and at any other scope it must be absent** (`check_cohort_placement`, `edition2/family_shapes.rs:685`). A row
without all that is refused, but for the accord's rows, and for a key record or a seat's binding that a genesis bundle names. So:

- **Every row says where IT is placed. A withdrawal does too**, and so does a row that follows another (custody, stream head, duty, view consent). ROWS.md, section 3, says that a following row "names no room": by this door it does.
- **But that is not always the room the row is ABOUT.** The door reads one row alone and cannot compare. **The Constitution's text does say it for many families** (`v1.0-rc24` and `rc25`, CC 2.6.1.4 and 2.7.5; quoted below as "the text"). An earlier form of this page had not looked there.
  For a withdrawal in general, and for an objection to an act of a room, I found no such sentence. The Kernel says that a signer MAY keep a row and its `withdraws` at `self` (`src/withdraws.rs:58`).
  Persist's door checks only that the two are of one family (`check_composer_target`). Such a row still counts in the room: the Kernel finds it by the row it names.

**The families whose rows name another row.** READ: the door's shape rules (`edition2/family_shapes.rs`), Persist's `payloads.rs`, the Kernel's placement table (`src/audience_table.rs`) and `src/audience.rs`.
*own*: the row's own bytes give the room, always; where the Kernel's table is named as the reason, a row placed elsewhere passes the door and has no placement at all. *placement*: they give the row's own placement, which can be another place than the room it is about; the row it names decides. *no*: they cannot say it.

| family | names | the room | why, and what would have to be kept |
|---|---|---|---|
| `group:roster`; `membership` widening, removal, keeps, resignation | the head; what they cite | **own** | the door asks that `group` and the placement's group id are equal (`check_group_row_placement`) |
| `membership` proposal | the head | **own** | by its placement: the Kernel's table has a family or a room for it, and refuses this leaf at the commons (`src/audience.rs`, `leaf_refused`). It also states `group`, but no rule of the door that I found asks for it, or compares the two |
| `duty_seat:end` | the head | **own** | the door asks for `community` and `community_id` |
| `ballot:moderator`, `:moderator_decline`, `:moderator_acceptance`, `:moderation_action` | the election's rows; the report | **own** | the Kernel's table places them only in a room |
| `mls:commit`, `mls:key_package` | the head, the Commit before, KeyPackages; a Commit | **own** | the table allows a room or a family only |
| `key_grant`, epoch | the head; the grant it passes on | **own** | by `community`, wherever it is placed. In a community the door asks that both are equal |
| `key:record` of a room key | the record before it | **own** | by `room` |
| content: `chat`, `file`, and the other nine of a room's content | the row before, the message answered, the file revised | **own** | the row's placement is the room of its content |
| `self:delegates_to` over a room; `quarantine`, `slashing`, `takedown_notice`, `reconsideration` | the seat or act they stand on or are about | **own** | a room's act by its `community_id` or `family_id` alone: Persist takes the act's room from there (`present/seat.rs`). One placed at `self` or at the commons is no act of a room |
| `content_class` (reports, withholds) | the item, a release | **placement** | the row says where the report is; the item it names can be in another place, and I found no rule that compares them |
| `membership` acceptance and decline | what they answer | **placement** | The text: "as the row it answers". The door's doc says that it does not check it (`check_reply_placement`). `group` is optional for it in the Kernel's copy of the family model |
| `act:ack` | the acts | **own**, by the text | "the scope of the acts it names". And CC 2.7.5: "A receipt placed elsewhere than the scope of an act it names is kept, and is no receipt of that act." Whether the Kernel leaves such a receipt out I did not look for |
| `window` held, landed, refused | the opener, the held row, what was counted | **placement** | `self`, a family or a room. The text: "as the opener it holds or lands". The door does not check it |
| `objection` | what it answers | **placement** | any of four places. The text speaks of the self roster only ("a self-roster vote states self"). A vote in a person's own list is about the person (`cohort_key_id`), not a room |
| `identity:occurrence`, `identity:occurrence_revocation` of a room key | the roster of the voice | **placement** | the map puts them in the room (`WIRE_MAP.md:409`). The voice's roster decides, and its founding record says `room` |
| `custody` | nothing by id: a digest | **placement** | "The follower's own placement must equal the followed row's" (`src/audience.rs:90`): the kind of placement is compared, not the room's id. The text: "the scope of the content it reports". A blob can be in several rooms, and a report is for the one it states |
| `stream:head`, `view_consent` | the stream by `sub`; the item | **placement** | the same rule. The text for a view consent: "where the item is placed" |
| `duty` | the permission it cites | **placement** | the same or narrower, so it may be in a room while the permission is not |
| `deferral:request`, `deferral:response` | what they answer | **placement** | the request at `self`, a family or a room; the response also at the commons |
| **`withdraws` and `recants` of ANY family** | the row they take back | **placement** | the target decides. The text has a place for four of them only: the end of a grant ("as the grant it ends"), a duty laid down (the room), a vouch's withdrawal ("the room whose scope it is placed at, read from the row alone", CC 5.1) and the self-kept copy. The payload has the common members only: of the family's own (`group`, `community`, `room`) it carries none |
| `supersedes` of any family | the row it replaces | as its family | it carries its family's full payload |
| `key:revocation` of a room key | the owner's binding, where an owner signs | **placement** | the Kernel reads its room over all held records of the key in `sub`, and takes the narrower (`key_room_of_records`). To keep: key to room, from the records |
| **`mls:welcome`** | one Commit | **no** | the door asks for `self`, so a group id is refused. To keep: this Welcome is for this room, taken from the Commit, when the Commit is held |
| **`mls:leaf_vouch` at `self`** | the voice's roster head, or nothing | **no** | it names no row that would say it either. Its 1, 8 or 32 blinded entries are for one room each. To keep, when a disclosure is held and opened: this vouch is for these rooms. A vouch placed in a room says that room |

Not in the table: the families that are about no room (consent, ownership, config, trust, amendments, manifests, the accord). Families with no shape rule at the door may name rows under any role; for them the same holds: they say their own placement.

**What follows for the room key of step 3.**

1. The key can be read from one statement: `community_id`, or else `family_id`; for `key_grant` epoch `community`, for a room key's record `room`. That puts each row where it says it is, and no row of the *own* lines is missed.
2. For the *placement* lines it is not enough, as long as nobody can say that such a row is always placed with the row it names. **One fact makes it whole: (row, room), taken over from the row it names, written when both are held and the two rooms differ.** For a withdrawal both
   are held when it is admitted, for the door makes it wait for its target. The other families can come first; `waiting` gives them when the named row comes.
3. For the two *no* lines a fact is needed in every case: for a Welcome from its Commit, for a vouch from its opened words.

**A question for whoever keeps the text (CC 2.1, CC 2.4.1.1):** must a withdrawal or a recant, and an objection to an act of a room, be placed where the row they name is? And does a row that breaks such a sentence count? For a receipt the text says that it does not; for the others it is
silent. If the answer is yes to both, point 2 falls away. How many held rows differ today was not looked at.
Rows admitted by a release from before this rule of the door may state no placement; whether a store holds such rows was not looked at either.

**Each ask, and its list:**

| the ask | the list that would serve it with the room in front | what is left over |
|---|---|---|
| the founding row of a room | **`roster`: it has the room in front today**, and the row with the group id among them | nothing |
| **ROOM**, all of it: the roster, delegations, receipts, ballots, declines, windows, `duty_seat:end`, moderators' acts, objections, lifts; with it `room_answer`, the election, `act_in_force`, `live_holders`, `room_removals`, `keep_counts` | **`family`**: (room, family). This is `Store::room(room, families)`, which is there and empty | the *placement* rows whose own placement is another one (above). The keys: next line |
| **KEYS** and a person's list | **none.** A person's list is in no room; the room is the wrong prefix. `in_family` and `occurrence` give the rows of one key today; the fixpoint over the keys stays | needs the person in front, not the room |
| **OWN**: the reader's rows over a room | **`signer`**: (room, key) | nothing |
| the past of heads | none needed: a past lies within what `family` gave, and the owner's and key rows beside it | the names of each row, now in its text |
| the roster at a head, `members_at`, who may read a row (`place`) | **`family`**, only the seat families; and KEYS | |
| the copy rule (`audiences`) | **names (`namers`)**: (room, named row). The Kernel asks for just this: the rows of the room that name the row | rows that name it from another placement: the Kernel does not ask for them here |
| **about one item or act** (`item_answer`, `report_word`, `lift_standing`, `outcome`) | **`family`** gives them with all other reports, votes and windows of the room: a walk over the room's cases, no more over the store. **names** with the room in front does not cut out the replies | to give one item alone the FAMILY has to be in front of the named row, not the room: (named row, family) |
| quarantine markers | **`family`** for those placed in the room | markers placed at the commons are in no room; `in_family` by `sub` has them |
| the lone admission: rows offered and not held | **`waiting`**: (room, missing row), read for the whole room | what each row lacks deeper in its past |
| **who got a room's key** | **`address`**: (room, minter, epoch) as parts of a key and not as one hash. Then (room, minter) is one read over all epochs, whoever signed. `in_family` by author with the room in front still misses the rows that another key signed | nothing |
| `key_grant::concludes` | as today by id and `SEAL_AT`; then ROOM | |
| MLS: Commits, KeyPackages, withdrawals of vouches | **`family`** | nothing. The map places a vouch's withdrawal at the room's scope (`WIRE_MAP.md`, 6.5) |
| MLS: Welcomes | none from their bytes; `family`, once the room is taken over from the Commit. Today the namers of a Commit give them | a few other namers |
| MLS: leaf vouches | none from their bytes; `family`, once the fact is written | a fact of this device |
| one member's content in one room (`content::answers`) | **`in_family` by author**: (room, family, author) | one read for each content family |
| the files of a room (`claims`) | **`family`** | nothing |
| a blob, by digest | **none**: the ask goes over all rooms. `address` gives it today | the room in front would make it worse |
| withdrawals of one row | none needed: `target` gives them today | |
| owners, machine's key, the root, the halt, routes, consent, settings, amendments | **none**: they are in no room | the lists of today give them |
| the refused peer | `RoomRoster` from `roster` today; `Seats` and `Ends` over a room from `family` | the other questions are about a key or a row |

**The sentence for step 3.** With the room in front of `family`, every ask about a room is one read of that room's own rows; `signer`, names, `waiting`, `address` (epoch grants) and `in_family` by author with the room in front serve five
more asks, each alone. **Three things no room prefix gives:** the persons behind the keys (they need the person in front), the rows about one item alone (the named row and the family), and the rows whose own bytes give no room or another one:
Welcomes, vouches at `self`, and the *placement* lines above (one fact each, taken over from the row they name or from opened words).

## 5. What the Kernel says a store must guarantee

Every sentence in `OBJECT.md`, `CHARACTERISTICS.md`, `README.md`, `ROADMAP.md` and `docs/index.html` at 0.16.2 that I read as a demand on whoever keeps the rows. READ.
Most of these files say what the Kernel does with the rows; few say what the keeper owes.

| where | the sentence | the demand |
|---|---|---|
| `OBJECT.md:60` | "A row waits for what it names and is never refused because of another row; a check that reads another row moves to the concluded or derived layer, where it is a function of the kept set." | keep a row whose names are missing; do not refuse it for what another row says |
| `OBJECT.md:183` | "A view of the store is safe to keep in place of the rows exactly when its next value is a function of its value under every added row" | what is kept ready has to be brought up to date from itself and the new row alone |
| `OBJECT.md:185` | "A settled act's count at its head never changes, so its receipts can go; an unsettled one has a witness pair, so its rows stay." | do not drop the rows of an act that is not settled |
| `OBJECT.md:189` | "Push on: rows whose bytes a duty keeps (CC 2.7.10's list", and "anything read against `now`, which a purge must never freeze" | keep what a duty keeps; keep no answer that a clock was read for |
| `CHARACTERISTICS.md:30` | "A new row reaches only itself, its descendants and rows in concurrent conflict with those" | which kept answers a new row can change |
| `CHARACTERISTICS.md:164` | "A node lacking the receipts an act needs either waits or declines; it never assumes." | say that a row is missing; never fill the gap |
| `CHARACTERISTICS.md:174` | "A checkpoint keeps, for each row whose bytes it drops, a **stub**: the row's digest, the digests it names, the fields a rule reads, and its conclusion." | what must stay of a dropped row |
| `CHARACTERISTICS.md:175` | "A settled act keeps its answer and its receipts' digests; any other act keeps its receipts and cuts whole (CC 2.7.10)." | the same |
| `CHARACTERISTICS.md:179` | "A node that keeps every row conforms; checkpoint and purge are permissions." | dropping is never owed to the Kernel |
| `README.md:41` | "Persist decides which rows a node admits, and stores them." | whose job it is |
| `README.md:170` | "A node may cache, checkpoint and purge accordingly, and dropping an unsettled act's rows is proved unsafe by an exhibited witness pair." | as `OBJECT.md:185` |
| `ROADMAP.md:128` | "Whether a node held it when a halt arrived is a fact the host records." | write down at the halt whether the edge to the root was held |
| `docs/index.html:224` | "The caller checks signatures, decodes bytes, and passes in the clock and the tables." | only proven and decoded rows are handed over |
| `docs/index.html:303` | "A dropped row keeps its digest, the digests it names, the fields the rules read, and its conclusion." | as `CHARACTERISTICS.md:174` |
| `docs/index.html:315` | "The other components carry the rows, verify signatures and store state." | whose job it is |

**The demands that bind a store most are not in these five files** but in the Kernel's `WIRE_MAP.md`, `ADOPTING.md` and the source. The ones that step 3 has to keep:

| where | the sentence | what it means for something kept ready |
|---|---|---|
| `WIRE_MAP.md:1042` | "The key is the exact set of presented row ids (and, for the root and the walk, object ids), the reader, the key view's inputs (the key-lane rows and the final counts), `now` where the function reads one, and the table pins" | what a kept answer is kept under |
| `WIRE_MAP.md:1045` | "The entry is dropped when any new row is held that would enter that set" | when it goes: also for a key row of a signer, which is in no room |
| `WIRE_MAP.md:1046` | "A cached answer is never written back as a row field or a stored verdict, and never read as one" | nothing kept ready may be handed to the Kernel as a fact |
| `src/refused_peer_gather.rs:61` | "Store contract: a given row's past is complete." | for this gather: a row with a gap behind it is listed apart |
| `src/lib.rs:129` | "On the wire `names` carries every id a row names under any role, flattened" | a list of names needs the role too, to tell a parent from a mention |
| `ADOPTING.md:438` | "on a new voice, drop the row's cached answer, present it again" | a new voice of a held row counts as a change |
| `ADOPTING.md:645` | "Presenting rows: what the functions assume" | the whole section |
