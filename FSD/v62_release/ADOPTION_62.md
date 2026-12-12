# Adopting 62.0.0

62.0.0 is the kernel swap. Persist stores signed statements and asks
`ciris-kernel` every question over more than one row. The earlier model's
code is deleted. A v62 mesh is a fresh mesh; no v61 data is migrated.

Pins: CIRISVerify `v23.9.0`, `ciris-kernel` 0.6.1, Constitution `v1.0-rc23-pre7`.

## What a host calls now

| Need | Call |
|---|---|
| Store one statement (local or delivered) | `Engine::put_edition2_statement`, `Engine::apply_replicated_statement` |
| Admit a genesis bundle; read the root | `Engine::put_genesis_bundle`, `Engine::genesis_in_force`, `ask::root::in_force` |
| Make a row | an `ask::produce::*` draft, signed (`Engine::sign_draft`), then the put |
| Owner binding | `Engine::owner_binding_draft`, `Engine::submit_owner_binding` |
| Accept the root | `Engine::accept_root` |
| Found a room | `Engine::state_community_founding` |
| Seats, rooms, devices, persons | `ask::seats::*` |
| Routes and key state | `ask::route_read::*`, `ask::reads::*` |
| May a peer receive a row | `ask::audience::may_receive`, `may_receive_many`, `AudienceContext` |
| What a stranger needs first | `ask::hello::route_admission_set`, `ask::accord::accord_set` |
| A feed item and its class | `ask::reads::feed_item` (Identity, Accord, Membership, Chat, Rest, File) |
| A file's bytes | `Engine::put_file_bytes`, `ask::blobs::{may_serve, get, has, cut_if_withdrawn, file_row_of}` |
| Invite, accept, decline | `ask::produce::{propose_member, accept_invitation, decline_invitation}` |
| A file row | `ask::produce::file_row` |

`Pending` from a put means the statement is kept and waits on something not
yet held. It reads kept when that arrives. Do not re-offer it.

A statement dated before its signer's key record (or before the record's
`valid_until` ends, or under a key not yet proven of its issuer) waits on a
covering record and stays `Pending`: `Engine::edition2_held_reason(row)`
answers reason `waits_on_key` (detail names `CoveringRecord` or `Proof`).
Never backdate a statement before its signer's key record.

`may_receive` answers `Yes`, `No`, `Waiting` or `Undecided`. A peer node
receives a row placed for a set of keys when the node key is in the set, or
its one live owner is, or one of that owner's live keys is. A room's rows
are placed over the room's concluded wrap set.

A public room admits by invitation (CC 3.1.3.2, 3.2): there is no open
door and no standing proposal.

## Retired: these return `Unsupported`

| Call | Why | Use |
|---|---|---|
| `Engine::emit_attestation_self` | the JSON producer; every row is a statement | `ask::produce::*` |
| `Engine::apply_replicated_attestation` | the JSON replicated door | `Engine::apply_replicated_statement` |
| `Engine::trust_acceptance_envelope` | a JSON envelope for an acceptance | `Engine::accept_root` |
| `Engine::enter_mesh`, `widen_audience`, `promote_consented_backlog` | no consent rows or consent reads in 62.0 | none |
| `Engine::execute_self_roster_due` | the earlier window sweep; the kernel counts the rows | `ask::seats::pending_of` |
| `Engine::resolve_quarantine` | no quarantine rows | none |
| Python `put_public_key`, `register_federation_key` | the JSON key-record door | `put_edition2_statement` with an `ask::produce::key_record` draft |
| `FederationDirectory::put_public_key`, `put_community`; `Engine::register_federation_key` (62.0.4) | answered `Ok` on both backends and stored nothing | `put_edition2_statement` with an `ask::produce` draft |

## Not built in 62.0: these return `Unsupported` or a neutral value

- The at-rest encryption cascade over blobs (`federation::at_rest_cascade`):
  sealing a blob to a room's key epochs and re-keying on a roster change. A
  device mints its own epochs in v62; the cascade over them is not wired.
- `admission::owner_of`, `nodes_owned_by`, `node_owner_binding`,
  `steward_bindings_of`, `steward_binding_chain`, `reachable_under_scope`.
  Use `ask::seats::owner_reading` and `ask::hello::owner_binding_set`.
- `self_roster::standing`, `self_of_at`. Use `ask::seats::person_at`,
  `person_keys`, `devices_of`.
- `Engine::self_at_login` does the bind step only. Its partnership,
  delegation, key-epoch and transport-destination fields are empty.
- `Engine::seat_community_member` emits nothing and reports
  `skipped: "not_a_minter"`.
- `Engine::state_community_founding` carries no `policy_blob` or
  `charter_digest`.
- Reads of the earlier keys table, attestation rows, family and community
  tables and the occurrence read model return nothing for statements admitted
  by this release. The directory trait still names them; their default
  answers `Unsupported`.

## Named limits

- Statements waiting on a key record not yet held are kept without a cap.
- No per-class feed and no store watch; a host polls
  `ask::reads::node_routes_changed_since` and the statement-id feed.
- No consent rows, no contact-ignored row, no detection producer.
- `put_genesis_bundle` returns the earlier admission type. A four-outcome
  return (counted, held, refused, already held) is planned.
- `ask::audience::may_receive` loads its context on each call. For a batch
  use `may_receive_many`, or load one `AudienceContext` and call
  `may_receive_in`. A context is valid until the next statement is stored.
- Chunked files (`stream_id`) are named but not served: the blob plane keeps
  and serves inline files (`digest`) only. No holder listing, no owed list,
  no delivery receipts.
- No standing read for who may be shown a node's address.
- No referral read (CC 5.4.6): persist does not list the announced nodes
  whose owners offer relay, with their routes, for a full node to hand to a
  peer it refuses. A host's referral list is empty in 62.0. The read is
  planned for 62.1.
- The secrets server refuses every capability request
  (`conferrer_unresolved`): the owner's conferral is not read in 62.0.
- `Engine::seal_trace_as` (the `scrub` feature) refuses with
  `trace_sealing_unsupported`.
- `publish_bind` takes no `room_binding_xwing_pubkey`; a device add made
  with `ask::produce::occurrence` does.
- One minted seat vector is known to be wrong (`persons.keys_device_revoked`:
  its revocation carries no `revoked_after`, which the wire reads as
  revoke-all). Persist's answer is right for the row as minted; the test
  names it until Verify re-mints.
- A file's bytes are cut only by a withdraw or recant signed by the key
  that signed the file row. A withdrawal the author signs from another of its
  devices, one by a party the file names, or a moderator's removal does NOT
  cut the file: it stays served until the crate's `content::answers_named`
  is read (next rev).
- A room row's audience at its head reads the room's current wrap set, not
  `seat::members_at` at the row's head: a row naming a since-removed member
  is refused, never widened.
- `Engine::evict_actor` returns `Unsupported`: it withdrew an actor's
  earlier holding claims, which v62 does not keep.
- Trace erasure (`delete_traces_for_agent_id_hash`) deletes every trace
  event and LLM call of the agent, its orphaned thought signatures and its
  rollup groups, in one transaction (CC 2.4.1.1 rule 5). It no longer
  tombstones detections: v62 keeps no pre-v57 detection rows.
- Identity amendments: none is authorised in 62.0 (the agent runs its
  template alone, `profile_unanchored`). The drafts and `ask::reads::
  deferrals_of` are in; the verdict is the crate's, in a later Kernel release.
- In-library tests that named deleted code were removed with it. Some of
  those modules also held witnesses of surviving code; they are rebuilt in
  62.1.

## Routes after an eviction

`ask::route_read` answers `Undecided`, naming the row, whenever an
`identity:occurrence_revocation` naming the node key is held, whatever its
state. That row is already held: asking again does not change the answer.
Treat this `Undecided` as NO ROUTE, never as a fetch to retry. In 62.0 this
also covers a key re-added as a device under another identity after an
eviction; a later release reads the crate's eviction for it.

## Python

The Python surface is the plain-storage methods: tasks, thoughts, tickets,
correlations, deferrals, graph, telemetry, audit, secrets, certificates,
token revocation, incidents, maintenance, signing. Their names and
signatures are unchanged.

Findings from hosts after this tag go into 62.1.

## 62.0.4 (blind drafts and the host's own read)

Pins: CIRISVerify moves to `v23.13.0` (wheel floor
`ciris-verify>=23.13.0,<24`); Constitution `v1.0-rc23-pre12` and
`ciris-kernel` `kernel-v0.6.13` are unchanged. A host that pins Verify
directly moves with it.

**A producer puts the statement that PRESENTS its disclosures.** The members
of a body that the row's family blinds (a message's text, a sealed body's
`minter`, `epoch` and `sealed`, a note) are blind members (CC 2.6.1.10): the
signed payload carries each one's digest in the body, and the value travels
beside the statement as a disclosure. Which members is the family's, read
through the Kernel. `content_row`, `content_edit`, `file_row`, `file_revise` and
`leaf_vouch` return a `BlindDraft { draft, disclosures }`.

| Step | Call |
| --- | --- |
| sign with the engine's key | `Engine::sign_blind_draft(&blind)` (new) |
| sign with another key | sign `blind.sig_structure()`, then `blind.assemble(signature)` |
| put | `Engine::put_edition2_statement(&statement, None)`: the door keeps the set (at `self` / `family`, sealed, with the content grants) and stores the statement bare |

A `BlindDraft` no longer derefs to its `Draft`: `sign_draft(&blind)` and
`blind.payload` stop compiling. Where that compiled before, the bare statement
was put and the blind members were lost. The bare statement is now written
`blind.draft.assemble(signature)`; nothing a host does needs it.

**A host reads its own rows through `Engine::row_payload_opened(row)`**
(`Result<Option<cde::Value>, DisclosureError>`): the payload with every blind
member this node holds put back, at every scope. A member not held or erased
stays blind and reads as absent. What a PEER is given is unchanged:
`statement_for_peer` and `fetch_disclosures` ask the audience, and a
`self` / `family` row's disclosures leave only sealed to a granted key.

**A dropped row's kind: `Engine::erased_row(row)`**
(`Result<Option<ErasedRow { family, row_type, dimension, asserted_at_ms }>, Error>`),
for a row dropped whole under a takedown or a purge. `family` is the
family's registry pattern (`file:.version` for `file:v1`), not the id
with its version. A small file dropped
under its author's withdrawal keeps no record of its own: the held
`withdraws` row is written under the target's family and `sub`, and its
`refs.target` is the erased id.

## 62.0.3 (the pre12 roll)

Pins: Constitution `v1.0-rc23-pre12`, `ciris-kernel` `kernel-v0.6.13`,
CIRISVerify `v23.12.0` (wheel floor `ciris-verify>=23.12.0,<24`). The
CHANGELOG section lists every change; this is what a caller must change.

**Every row states `cohort_scope`** (except rows a valid genesis bundle places
and accord rows). A row with none is refused with Verify's token. An addressed
row is `cohort_scope: self` with a signed `for_key_id`; a node that is neither
side refuses it.

**A route row states its scope.** `BindTerms.cohort_scope` is required for
every bind except a seat binding the first genesis bundle names. A bind with
`None` is not landed. State `federation` for an announced node, `self` for a
person's own nodes only, or a room. `ask::occurrence_plan::own_route_scope`
answers which of the two a node's own route takes. This replaces 62.0's "a
route row states no scope" (CALLER_DUTIES.md).

**Signatures that changed or are new** (Rust, on `Engine` unless a path is given):

| Call | 62.0.3 |
| --- | --- |
| `owner_binding_draft` | gains `at: &BindingScope<'_>` and `for_key_id: Option<&str>` before `asserted_at_ms` |
| `person_rows(identity, peer, limit, cursor)` | returns `PersonPage { rows: Vec<PersonRow { row, statements, class }>, next, work: PersonWork { store_reads, candidates } }`; `limit` counts statement ids, cut on row boundaries (a lone row larger than the limit is returned alone); `statements` ascending |
| `person_directory(identity)` | new |
| `mls_commit_head(room, group, trees)` | gains `group: MlsGroup<'_>` (`MlsGroup::Chat`, or `MlsGroup::Of(&[u8; 32])`) |
| `mls_branch_standing`, `mls_commit_delta` | unchanged; read in the Commit's own group |
| `mls_key_package_spent_by` | unchanged; joins every group of the room |
| `CommitFacts.group: Option<&[u8; 32]>` | new; absent is the chat group |
| `KeyPackageFacts.kem_xwing_pubkey: Option<&[u8]>` | new; exactly 1216 bytes |
| `statement_for_peer_by_statement(peer, statement_id)` | new; serves key records and genesis bundle voices too |
| `fetch_disclosures(peer, row)` / `put_disclosures(presenter, row, set)` | large disclosure sets |
| `ask::blobs::cut_if_withdrawn(dir, row, node_key)` | gains `node_key`: the signer keeps their own file bytes |
| `ask::moderation::members_count` | returns `MembersCount { vote, contested }` |
| `accord_holders()` | new; `Vec<PlacedHolder>` (identity reference, key thumbprint `kid`, composite key) |
| `verify_accord_holder_signature(message, identity_ref, composite_sig)` | new; `message` is the raw bytes signed, the signature is the 3373-byte composite |

**Accord holders.** `lookup_public_key` with a legacy holder id ("A1")
answers nothing: a holder's key is the key record the genesis bundle places.
Pin the holders' identity references from the bundle. The two calls above are
not on persist's Python class in this cut.

**Named limits in 62.0.3.**

- A receipt (`act:ack`) naming several acts is not read by the seat lane: a
  roster question whose gathered rows hold one answers Undecided. The Kernel
  reads it in its next cut.
- A contested members' vote changes nothing and reads as open;
  `MembersCount.contested` says so.
- Elections and recall are not in this cut. Agent re-seating is not in this cut.
- A node with no MLS state (`Trees::Unstated`) spends no KeyPackage: it may
  serve a used one.
