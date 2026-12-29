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

## 2. What each Kernel function of 0.16.2 asks for

Which rows, how much of them, the order and what a missing row does: READ. Which members of a row it can read: RUN 2, an upper bound.

### 2.1 What holds for every ask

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

| function | rows | how much | reads | a row missing |
|---|---|---|---|---|
| `seat::for_reader` `seat.rs:11826`, `Seats::new`, `Seats::for_reader`, `roster`, `holders`, `recs` | ROOM, KEYS; for a reader also OWN | all | R, S; `for_reader` also `asserted`, `duty_holders_carried`, `expires`, `outcome`, `subjects`, `target_key` | silent. A reader without OWN is read as a stranger to the room |
| `seat::seat_rule`, `seat_rule_why` `seat.rs:13542`, `window::rule`, `rule_why` `window.rs:973` | the past of the row judged, taken from the set above | the row's causal past | R, S and the six above; for windows W, K, `lone_admit_window` | waits for a row that the judged row names. `seat_rule_why` also for the root's grant, the reader's anchor or a bundle |
| `seat::live_holders` `seat.rs:10778`, `kind_of` `seat.rs:1202`, `group_of` `seat.rs:13571` | ROOM, KEYS; the last two only founding rows | all. `group_of`: **every founding row held that states this group id**, for two of them make the answer "rivals" | R, S, K; `kind_of` six of S; `group_of` `obj`, `group_id` | silent. With one of two rivals missing, `group_of` names the other |
| `Seats::tips` `seat.rs:6842`, `next_change_names` `seat.rs:10377`, `roster_changes` `seat.rs:16710` | ROOM, KEYS | all | R, S (`tips` itself: `conf`, `obj`, `seat_kind`) | silent: a head that is no longer the newest |
| `seat::roster_change` `seat.rs:16624` | ROOM, KEYS | the past of the row asked about, and what is void in the whole | R, S | `None` if the row is not held |
| `seat::room_removals` `seat.rs:16749` | ROOM, and the list of each member | all | R, S | silent. "Present each member's self or voice roster rows among the rows" (`src/seat.rs:16742`) |
| `members_at` `seat.rs:11293`, `members_in`, `members_in_scopes` | ROOM, KEYS | **the past of the heads named**, nothing after them | R, S | silent in `members_in`: a head that is not among the rows gives fewer members |
| `members_at_row` `seat.rs:10872` | the same, and the row asked at (of any family) | the past of the row | R, S, K | waits for the row and for each head it names |
| **new:** `seat::room_answer` `seat/vote.rs:481`, `room_locked_in` `seat/vote.rs:706` | ROOM, KEYS | the past of the heads named, or all | R, S, K | waits for a head: "A head that is not held or not concluded is a wait that names it, never an answer over the heads that are." (`src/seat/vote.rs:479`). Otherwise silent: a missing seating reads as locked |
| **new:** `seat::keeps_counts` `seat.rs:2125` | one `membership:keeps` row and its past | the past | R, S | the row is not concluded until its past is held |
| `seat::proposal_state` `seat.rs:13960`, `infra_live` `seat.rs:14514` (not called by Persist) | ROOM, KEYS | all; `infra_live` the past of a row | R, S, `asserted`, `expires` | `ProposalState::Waits` for the proposal itself; else silent |

### 2.5 The election and the lone admission (all new since 0.12.3)

| function | rows | how much | reads | a row missing |
|---|---|---|---|---|
| `seat::election_counts` `seat/vote.rs:575` | the acceptance and its past | the past of the acceptance | R, S, K, `asserted`, `election_grace_secs`, `ranking`, `window_cand`, `window_held` | "A set that is not exactly the rows of the election in its causal past concludes nothing" (`ADOPTING.md:393`) |
| `seat::election_stands` `seat/vote.rs:590`, `election_now` `seat/vote.rs:662` | ROOM with **every** ballot, decline, withdrawal of these, acceptance, `window:held` and `window:landed` of the election; KEYS of every member | all of the room, not only what lies behind its heads: "every concluded row you pass, not the heads alone (a ballot is in no head's past)" (`ADOPTING.md:401`) | the same | silent: another winner. `election_now` says `NotLocked` or `NoCommunity` where there is no election to read |
| `window::lone_admission` `window.rs:2072`, `family_lone_stands` `window.rs:1847` | the family's ROOM, KEYS; the proposal, its acceptance, held row, landings, objections | all | R, S, W, K, `asserted`, `expires`, `lone_admit_window` | the caller hands in **the rows offered and not held, each with the ids it lacks**, and the answer is `Waits` with the least of them. A missing objection that is not among them is silent |
| `poll::{tally, count}` `poll.rs:63`, `poll.rs:90` | no rows: ballots as (person, choice) | all of one poll | none | silent. No poll opens in this release |

### 2.6 Persons, devices, owners, keys

| function | rows | how much | reads | a row missing |
|---|---|---|---|---|
| `key_end::conclude_rule_with_seat` `key_end.rs:162`, `counts` `key_end.rs:227`, `key_ends` `key_end.rs:368`, `revoked_at` `key_end.rs:394`, `revoked_in`, `live` `key_end.rs:204` | KEYS of the key, and the rows whose signatures are judged | all records and revocations of the key; `live` at an instant | K, `statement`, `instant`; `names`, `signer`; `conf`, `obj`, `scope`, `seat_kind`, `to` | silent: a missing revocation leaves the key live |
| `person_at` `seat.rs:9185`, `statement_voice_at` `seat.rs:9158`, `author_revoker_at` `seat.rs:9532` | KEYS of the key | **the past of the row asked at** | R, S; the last also K | `None` if the row did not conclude |
| `author_person_at` `seat.rs:9268` | KEYS of the key | the past of the row, **and every end of the key that is held**, wherever it is | R, S, K | silent: a missing end leaves the row standing |
| `person_keys` `seat.rs:10001`, `Persons::over` `seat.rs:522`, `key_evicted` `seat.rs:9770`, `key_evicted_at` `seat.rs:9782`, `quorum_standing` `seat.rs:12375`, `stands`, `self_roster_ends` `seat.rs:13097` | the person's list: KEYS of the genesis key and of every key on it | all | R, S; `person_keys` also K | silent |
| `device_list_owed` `seat.rs:10236` | the same, and the ids the peer already has | all, "every row of the person with its instant" | R, S, K, `win_kind` | silent. "The caller MUST present every row of the person with its instant" (`src/seat.rs:10230`) |
| `final_by_ack` `seat.rs:13030` | ROOM or list of the counted act, its receipts, KEYS of all voices | all | R, S, K, `instant`, `statement` | a missing receipt: not final yet. A missing end of a voice's key is silent |
| `live_owner` `seat.rs:10465`, `live_binding` `seat.rs:10520`, `live_binding_at`, `live_binding_in`, `nodes_of` `seat.rs:10026`, `one_owner` `seat.rs:10700`, `owner_at_rows` | **every owner binding of the node**, live or ended, with both statements, its withdrawals, KEYS of the node and of each owner; for a binding on behalf of a group its founding row. `nodes_of`: every binding **by** the owner | all; `owner_at_rows` the past of each row, but the owner's registration from the whole set | R, S, K; `live_binding_at` also `asserted_at`, `valid_until` | silent: one of two owners reads as the owner. No owner where the founding row of a named group is not held |
| `linked_keys` `seat.rs:10140` | the bindings about the key and by it, ended ones too, and KEYS | one step from the key | R, S, K | silent |
| **new:** `is_machine_key` `seat.rs:8799`, `is_machine_person` | the records of the key and the bindings it signed for itself, **whether or not they concluded** (`CutSpec::held_records`) | all | `id`, `signer`, ten of S | silent: a machine is read as a person |
| `deferral_seat_at` `seat.rs:7359` | the agent's owner binding, every `resolve_deferral` seat row over it, KEYS | the past of the head | R, S | `None`: "the reading waits on it" (`src/seat.rs:7358`) |
| `amendment::profile` `amendment.rs:274` | every `identity_amendment` row about the agent, and the `deferral:response` rows they cite | all | `AmendmentRow`: `approved`, `authorized_by`, `digest`, `domain`, `head`, `id`, `kind`, `prev`, `signer`, `subject`, `unlicensed` | waits for a cited response, its head, a predecessor |

### 2.7 Acts, reports, windows

| function | rows | how much | reads | a row missing |
|---|---|---|---|---|
| `seat::act_in_force` `seat.rs:2717`, `quarantine::Reader::withheld` `quarantine.rs:198` | the act, its signer's seat and every end of it, the receipts of the act, its lifts, releases and reconsiderations, with ROOM and KEYS. `withheld`: **every** quarantine marker held, each in its group | all of the act's room | R, S, `outcome`; `withheld` also `issuer`, `family_name`, `record` | silent: a lift or an end not held leaves the act in force. `withheld` waits for what the row's own placement waits for |
| `window::outcome` `window.rs:1164`, `self_roster_stands` `window.rs:1369` | the opener, every answer naming it, every withdrawal of an answer, every held row and landing and what they cite, the rows at the opener's head; on a device list **every row the target signed**, after the opener | all | R, S, W, K; the second also `spans_window` | silent: another count |
| `window::unwithdrawn` `window.rs:885` | the answers, and the withdrawals of them | all | `id`, `signer`, `seat_kind`, `target` | silent |
| `moderation::item_state` `moderation.rs:788`, **new:** `item_answer` `moderation.rs:817`, `report_word` `moderation.rs:760` | every `content_class:{class}` row about the item; their withdrawals; the item's **every report** with its landing and keep row; every end of each flagger's `moderate` seat; the lifts; the rows of the reader and of their devices; ROOM, KEYS | all about one item | R, S, `outcome`; `flag_class`, `flag_item`, `flag_withdraws`, `landing_of` | silent, but the caller can say that it cannot tell: "the host cannot say (a reading waits or a fact is not given): [`ReportWord::CannotSay`], gated, never removed" (`src/moderation.rs:758`) |
| **new:** `moderation::keep_counts` `moderation.rs:690` | the keep row, the seat of its signer and the ends of it | all of the room | R, S | silent |
| `moderation::report_state` `moderation.rs:178`, `lift_standing` `moderation.rs:447`, `objections_missing` | no rows but what was read from them: "every `objection:raised` row naming the act the node holds" (`src/moderation.rs:440`) with the instant it states and **the instant this node first held it**; when the node first held the act or the report | all | none | silent: a lift not seen |
| `moderation::item_held_for` `moderation.rs:945`, `held_for` `moderation.rs:336` | the viewer's own `view_consent:{class}` rows naming the item, and the withdrawals of them | all of one viewer for one item | `id`, `signer`, D, `is_view_consent`, `view_cites`, `view_class`, `view_placed`, `view_sub`, `view_withdraws`, `flag_withdraws` | a missing consent hides the item. A missing withdrawal is silent |

### 2.8 Room keys and MLS

| function | rows | how much | reads | a row missing |
|---|---|---|---|---|
| `key_grant::concludes` `key_grant.rs:382` | the grant, every grant its chain cites, the row that sealed the digest, ROOM and KEYS | the past of the grant, or of the row `at` | R, S, K, `cosigned_by`, `instant`, `statement`; `grant`, `seals` | waits for a cited grant, a head, a sealing row; `complete` = false makes it wait |
| **new:** `epoch::seal_under_entitled` `epoch.rs:210`, `rotation_due` `epoch.rs:201` | **"Present every held row that names the mint, whoever signed it, concluded or not"** (`src/epoch.rs:30`): the `key_grant:epoch:v1` rows of one room and one minter; and, by a function, the keys entitled now | all of (room, minter) | `EpochGrant`: `community`, `concluded`, `epoch`, `id`, `minter`, `recipient`, `signer` | silent: a grant to somebody who left, not presented, and the old key goes on being used. A minter with no row mints anew |
| `epoch::mint_covers` `epoch.rs:145`, `next_epoch` `epoch.rs:129`, `current`, `mints` `epoch.rs:103`, `seal_under` | the epoch grants of the room, "every row of each mint", and the room's removals | all of the room | the same without `recipient` | silent: `next_epoch` counts too few |
| `mls::branch_standing_from` `mls.rs:1679`, `commit_head_from` `mls.rs:1699`, `commit_delta_from` `mls.rs:1719`, `welcome_starts` `mls.rs:1647` | ROOM, KEYS; **every leaf vouch for the room and every withdrawal of one**; the Commits of the group asked about, the KeyPackages they cite, the Welcomes that cite them; what the reader's devices signed | all of one group, with one exception: section "Which MLS rows of a room's OTHER calls a store may leave out" (`ADOPTING.md:2423`) | R, S, K, D, `asserted_at`; `LeafVouchRow` (6), `CommitRow` (12), `WelcomeRow` (3) | waits for a head, a `prev`, a cited row of a Commit. A Commit that lacks one does not stand and holds nobody up. An unknown vouch or newer Commit is silent |
| `mls::key_package_spent_by` `mls.rs:942`, `key_package_served` `mls.rs:983` | the KeyPackage, the Commits that cite it; for one of last resort every KeyPackage of the device and the Commits citing each; ROOM, KEYS | all about one device | R, S, K, D, `asserted_at`, `LeafVouchRow` (6), `CommitRow` (11) | "A Commit that is not held, or waits on a name, does not spend." (`src/mls.rs:940`): silent, a package given twice |
| `mls::welcome_counts` `mls.rs:1048` | the Welcome, the Commit it cites, the KeyPackages of that Commit, ROOM, KEYS, the vouches | the past of the Commit | the same and `WelcomeRow` | waits for the Welcome and for the Commit |
| `mls::leaf_vouch_live` `mls.rs:353`, `vouches_for_commit` `mls.rs:431` | every vouch of the device (of every device) for the room, their withdrawals, ROOM, KEYS | all now; or as held at the Commit's instant with the ends in its past | R, S, K, D, `LeafVouchRow` (6), `asserted_at` | the second waits for the Commit and its head; the first is silent |

### 2.9 Placement, files, blobs, withdrawals, content

| function | rows | how much | reads | a row missing |
|---|---|---|---|---|
| `audience::place` `audience.rs:683` | one row; by functions the roster of its room, the keys of its signer's person, the members at the row's own head | one row | A | waits for a head: "Never a verdict: no refusal, and no audience, is concluded from a row not held" (`src/audience.rs:327`). `WaitBundle` where only a genesis bundle can place it |
| `audience::audiences` `audience.rs:1209` | **every concluded row of the room that names the row**, and so on (the copy rule), and the row it follows | all namers in the room | A, `cites`, `concluded`, `evidence`, `is_withdrawal`, `removal_target`, `stream` | silent: too small an audience |
| `audience::key_room_of_records` `audience.rs:128` | the room stated by each held record of a key | all records of the key | none | `RecordNotHeld` for none |
| `content::answers` `content.rs:633` | one member in one room: the roster versions with their parents, **all content of the member there**, the ends of their seats, the `keeps` rows, the ends of their keys, the reader's own rows | all of (member, room) | `ContentRow`: `concludes`, `extends`, `head`, `id`, `kind`, `parents`, `prev`, `removes`, `retracts`, `room`, `seat`, `signer`, `tips`; D; and whether one row is in the past of another | `Undecided` with the row to fetch where the past cannot tell. "Nothing waits on content." (`src/content.rs:14`) A missing end is silent |
| `copy::withdrawn_by` `copy.rs:317`, `withdraws::admits` `withdraws.rs:345`, `erasure::may_erase` `erasure.rs:210` | the row, every withdrawal whose target it is; by functions who each signer is, the owner at a head, delegations | all withdrawals of one row | D, and the past | waits for the least row the past cannot place. A withdrawal not held is silent |
| `blob::may_offer_unwithheld` `blob.rs:824`, `may_receive` `blob.rs:870`, `custody_for` `blob.rs:523` | **every held row that names the digest** (files, manifests, evidence), every `custody:{kind}` row for it, and by functions placement, audience, owner, withdrawal and quarantine of each | all of one digest | A, `cites_blob`; `digest`, `digest_kind`, `names_digest`, `carries_bytes`, `installer_bytes_of`; `CustodyRow` (8) | waits where a file row's placement waits or no file row is held. Another row naming the digest and not presented is silent. **It can make the answer too permissive**: for a blob whose record says nothing (`HeldUnder::PreRecord`) every held row that names the digest has to have the audience |
| `blob::held_here` `blob.rs:196` | the custody rows of the digest by the holders | all of (digest, holder) | `CustodyRow`: `digest`, `here`, `holder`, `id`, `instant`, `room`, `scope`, `withdrawn` | a missing `none` is silent |
| `manifest::stands_held` `manifest.rs:1664` | the manifest, every manifest it cites and so on, the acceptances and bindings they stand on, the withdrawals and `supersedes` of each, ROOT | the walk over what it cites | `ManifestRow`: `cites`, `evidence_refs`, `id`, `kind`, `manifest_hash`, `manifest_size`, `project`, `target`, `version`; D; B | waits, with the part and the id. The caller says for each part whether it gave all of it, and the answer waits on a part that was cut short (`src/manifest.rs:95`) |
| `location::admits_member` `location.rs:222` | a roster version and the location proofs it cites, with their withdrawals | the past of the version | `LocationRow` (8), D | waits for the version and for a cited proof |

### 2.10 The root, the halt, the refused peer

| function | rows | how much | reads | a row missing |
|---|---|---|---|---|
| `Root::{heads, in_force, counted, past, suites_in_force}` `root.rs:1350`, `root.rs:1605` | **every held bundle of the lineage**, "every tip and join" (`WIRE_MAP.md:992`), and every revocation of a holder's key | all | B | `counted` says `waiting` for a predecessor that is not held and `waits_on` names it. A newer bundle or a revocation not held is silent |
| `Root::{grant_in_force, grant_voices, grant_waits}` `root.rs:1878`, `erasure::purge_counted` `erasure.rs:282` | the same, the grant, the cosignatures of it, its withdrawals | all about the grant | B, `duties`; `attached_head`, `bundles`, `cosigns`, `duty`, `is_grant`, `signers` | `grant_waits` names it |
| `Root::halt_in_force` `root.rs:1957` | the same and the halt | all | B, `halts`, `signer` | as `heads` |
| **new:** `accord_halt::Halts::new` with `paused`, `state`, `count`, `record` `accord_halt.rs:206` | **every** `accord:invoke:constitutional` row held, each `accord:lifecycle:confirmed` and `accord:lifecycle:active` row held; the bundles. And what this node wrote down: whether it held an edge to the root when the halt came, the latch, the count | all | B, `halt_fuse_secs`; the halts and lifecycle rows as plain facts | `Waits` for a bundle. "A fact a host leaves out reads so that the agents stay paused." (`src/accord_halt.rs:11`) A halt not held is silent |
| `refused_peer_gather::step` `refused_peer_gather.rs:930`, `known` `refused_peer_gather.rs:1017` | **the only function that asks by question**: 11 kinds of lookup, each "one index lookup" (`src/refused_peer_gather.rs`, the table at its head), and `in_past(b, [a, ..])` between rows given | only what it asks for | R, S, K, D, `subjects`, `target_key`, `for_key`; `RefusedPeerRow` (7) | asks for it, or waits. "Store contract: a given row's past is complete." (`src/refused_peer_gather.rs:61`) |

### 2.11 Consent, settings, routes, claims

| function | rows | how much | reads | a row missing |
|---|---|---|---|---|
| `consent::may_send` `consent.rs:579`, `send_grants` `consent.rs:595`, `replication_set` `consent.rs:652` | the grants, withdrawals and announcements of the node's principals and of any steward that names the node; the node's owner binding | all of these principals | R; `ConsentRow`: `announces`, `at`, `cites`, `classes`, `federation`, `for_key`, `kind`, `peer`, `until`, `withdraws`; D | a grant waits for a binding it cites. A withdrawal not held is silent |
| `consent_state::consent_read_why` `consent_state.rs:305`, `party_of` | the grants and revocations of each party about one target | all of (party, target) | `id`, `signer`; the rest through functions | silent: a revocation not held |
| `config::config_value` `config.rs:87` | the `config` rows about the node, their withdrawals, the owner's bindings | all about one node | `id`, `names`, `signer`, D | silent |
| `route::in_force` `route.rs:341` | every binding of the node key, every withdrawal and eviction of one, "and the rows between them the past walks" (`WIRE_MAP.md`, 8.3) | all about one node | `RouteRow`: `concludes`, `expired`, `genesis_pair`, `id`, `identity`, `kind`, `names`, `of`, `signer`, `voices`, `waits`; D; and the past | `Undecided` with the row to fetch where the past cannot tell. A newer binding not held is silent |
| `route::ever_bound` `route.rs:299`, `linked_bound` `route.rs:315` | every binding of the key; of every key linked to it | all | `kind`, `of`, `self_scoped`, `signer`, `voices` | silent |
| `derived::claims` `derived.rs:259`, `fold_default` `derived.rs:196` | the rows of one signer under one name (a file, a setting, an instant), or that name one target; and what lies between them | all of (signer, name) | `id`, `signer`, and the past | silent: two heads where a row between them is missing |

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

| function | rows |
|---|---|
| `agent_consent::acts_under`, `may_act` | a row in its own past; or **every row held**: the agent's bindings, the `consent:community_trust` rows, the room's roster, KEYS |
| `contact_end::contact` `contact_end.rs:235` | every binding by person A addressed to C, their ends, KEYS of both and of each node |
| `one_chat::chat` `one_chat.rs:135` | the ROOM of every room of two in which both are or were |
| `trust_rows::{edges_of, standing, read_licence}`, `charter::declared` | the licence, its authority's record and seats, every acceptance edge on the walk from the reader, to depth 5, with their ends |
| `standing::answers`, `conferral::answers` | the rows about one node under one grant; about one standing |
| `location::{in_force, rooms_containing}` | one proof and its withdrawals; the record of every geographic room |
| `study::read` | every row of the four `study` families |
| `refused_peer::Reader` | every row held; `refused_peer_gather` takes its place for a store |
| `head::{purge, drops, may_drop}`, `head::View` | "the whole store as `head::Entry` rows (stubs included)" (`WIRE_MAP.md`, 8.3) |
| `held::Held`, `held_view::HeldView` | a set that lives between calls and is told of one row at a time (`HELD.md`); it can be kept as a checkpoint and resumed |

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
| the spec that Persist gives (`CutSpec`) | six new questions: `room_locked`, `election_counts`, `election_stands`, `family_lone_stands`, `landing_stands_in`, and in `LineSpec` `draws_none` | asked back while a seat is read. The first four **close** when they are not answered: "The defaults fail closed" (`ADOPTING.md:396`). **Persist's `PersistCut` answers none of them today, and it compiles without** (`src/present/seat.rs:1399`): then every community reads as locked |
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
