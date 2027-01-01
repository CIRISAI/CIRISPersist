# Changelog

All notable changes to ciris-persist, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). A rule persist
enforces cites the CIRIS Constitution section it implements, as "(CC 4.2.6)".

## [63.12.0] - unreleased

**Summary.** A sealed master key of the secrets store is no longer replaced without a word when
its seed is gone, and a host can tell a key that is lost from one that it cannot reach just now.
The owner binding of an agent can be written with its own leaf. Behind the feature `ceg` there is
a store of our own in the place of SQLite, to try and not yet to use. There is no migration.

What a host acts on:
- **The feature `ceg` is new, and off** (CIRISPersist#1389). With it an engine opens the new store
  at `ceg:///<folder>`. A build without it has none of it, and SQLite stays what every host uses.
  What the new store does not do answers "not yet" by name. What a host is told when something
  is wrong with it, and what it can do then, is in `design/ceg-store/STEP2.md`. With the
  feature on, a `match` over `BackendDispatch`, `AuditDispatch` or `EngineMaintenance` has one arm
  more.
- **A host can name no backend any more, and can change over while it is still on SQLite**
  (CIRISPersist#1389). New doors of the Engine take the place of `sqlite_backend()`,
  `postgres_backend()` and a `match` over `backend()`: `certificates()`,
  `service_token_revocations()` and `graph()` give a `WaCertService`, a
  `ServiceTokenRevocationService` and a `GraphService` of their own type; `EngineMaintenance` is a
  `MaintenanceService` and `AuditDispatch` an `AuditService`; `list_trace_summaries`,
  `count_traces`, `get_trace_summary` and `trace_events_page` read the traces;
  `content_encryption_pubkeys()` gives the public halves of the node's content keys; and
  `set_node_key_id` tells the backend which key is the node's. `has_blobs` looks at a blob and
  marks none as used, on every backend, and `blob` and `cut_withdrawn_file_blob` are as before.
  The new store keeps the certificates and the revoked service tokens as SQLite does, and its
  `list_keys_by_identity_type` and `blob_cohort_scope` answer. Where each place of CIRISServer
  0.7.13 goes is in `design/ceg-store/HOSTS.md`. With the feature `ceg` a host may also meet
  `BlobError::ContentKeyMissing`, `KVError::ContentKeyMissing` and
  `KVError::ContentMasterMadeAnew`.
- **`secrets_get_service_stats` has a new member, `master_key`**: `usable`,
  `sealed_not_reachable`, `sealed_seed_missing`, `gone_with_the_process`, `none` or `unknown`.
  Where it is `sealed_not_reachable`, the key is sealed by the TPM, the Keystore or the Secure
  Enclave and this process has no access to it: wait, and change nothing. It opens at the next
  start that has access. A host that empties the store then, or rotates the master key, loses
  what it could have had back. Only `gone_with_the_process` says that nothing brings it back.
- **Never move or empty the folder `keyring` below `CIRIS_DATA_DIR`.** The seed of every sealed
  key is there. Every release until now made a new seed where it was gone: the store then had
  another master key, all that was stored did not open any more, and what came after did. From
  this release on the key does not open then (`sealed_seed_missing`), and with the folder all is
  back. A store that got a second seed that way keeps it.
- **A host that gives such a store up** forgets what is in it, then calls
  `secrets_rotate_master_key` and `secrets_reencrypt_all`. A migration to a sealed key makes a new
  seed after that, and not before. Where the node's content master is sealed by the same seed it
  makes none then either: the files that are kept under it need the old one.
- **`ask::produce::owner_binding_of_agent` is new** (CC 2.6.1.4): the owner's statement that an
  agent is theirs, with the leaf `ownership:responsible_party:agent:v1` and no `scope`. Every
  reader here reads both leaves, and an agent that was bound with the node's leaf stays bound. Do
  not write it while a host that has to take it runs a release before this one: its
  `submit_owner_binding` refuses it, and its other reads are right.

- **`ResultObservation::response` is optional** (CC 2.6.1.4, CIRISConstitution#334). Give `None`
  for a call from which nothing came back, with no `further_evidence`: the row then states no
  response and cites nothing. Until now it stated the digest of no bytes there. An `answered` row
  needs one. An `endpoint` with a query, or of more than 2048 bytes, is refused. `evidence_refs`
  is a sequence: the response first, then the further evidence as it was given.

- **A member's node gives another member the list of devices that a row is read through**
  (CC 3.3.6.4). `Engine::list_owed(person, peer)` answers on a node of anybody who is in a family,
  a room or a community with that person and with the peer, for the rows that the person signed
  there. Until now only the person's own nodes gave it, so what a member's second device had
  written stayed unread for good at whoever had not got the list before those nodes were gone. A
  host that asks for what `lists_missing_here` names can ask the nodes of the other members too.
- **`ask::produce::accept_invitation`: pass the records of who accepts.** `own_records` is what
  `ask::seats::own_first_records` answers for the key that the room will seat (`pen.iss`). The
  text of 63.11.0 said "for the key that signs". That is the same but for an agent that accepts
  with a further key: only the records of its first key say that the place is an agent's.
- **`ask::seats::restart_pending` answers a `Restarted`**: the draft in `draft`, and in `counted`
  what `counted_cites` answers for the room. Who is in `left_out` is not named by the new row, and
  until now nothing said so.

### Fixed
- **One ended key no longer stops the whole upkeep.** Keys that ended 180 days ago are deleted.
  Where another line still named one of them, its foreign key refused that, for this one and for
  all the others, at every call from then on. Such a key is kept now, and the others go.
- **An agent's key that was ended twice.** Whether what it signed afterwards counts was answered by
  the end with the lesser id. Where that one waited for a row the answer waited too, though the
  other end said no for good. One end that says no is enough now.
- **A halt stands though the disk takes no record of it.** Since 63.11.0 the rows that count are
  written down before the latch. Where the disk gave an error for such a record, the latch was not
  written either. An error of the record holds nothing up now.
- **What an end of a key or of a seat holds good, where the newest row is a file** (CC 2.7.3,
  CC 3.1.3.2). `trusted_through_of` and `room_tips_of` name what stands behind such a row beside
  it: a file goes whole when it is withdrawn, and whoever comes later could not read on through
  it. What they held good was then not the same at everyone. A file in the middle of somebody's
  messages is passed as before.
- **What a key signs under a person's name in a room that has seated it as an agent's is kept, and
  it is nobody's** (CC 4.5.4, CC 2.7.3). 63.11.0 refused it where the row that seats the key was
  held, and kept it where that came later. So two nodes held different rows, and a row that names
  such a one waited at the node that had refused it. It is read as before: as no word of that
  person.
- After a restart the first `recall_secret` or `retrieve_secret` could not read what is stored
  under a sealed key, unless another call had opened that key before. `reencrypt_all` and
  `migrate_to_hardware_key` told every such row as failed for the same reason, and changed nothing.
- The content master and the master of the secrets come from one seed. Neither is made from a
  new one any more where the other is in use.

- The line "signer initialised" says where the key that was opened is. It said
  `hardware_backed = true` on every machine that has a TPM, also for a key in a file.

### Added
- `engine::host_doors`: `Engine::certificates`, `service_token_revocations`, `graph`,
  `list_trace_summaries`, `count_traces`, `get_trace_summary`, `trace_events_page`,
  `content_encryption_pubkeys` and `set_node_key_id`; the types `EngineCertificates`,
  `EngineServiceTokenRevocations` and `EngineGraph`; `MaintenanceService for EngineMaintenance`
  and `AuditService for AuditDispatch`.
- `SecretsServiceStats::master_key` and `MasterKeyState`.
- `types::owner_binding::DIMENSION_OF_AGENT`. `submit_owner_binding` and
  `check_owner_binding_statement` take a binding with it, and refuse a `scope` on it.
  `group_serve::delivered_keys` names the bound key of either binding.

## [63.11.0] - 2027-01-01

**Summary.** What a key says of itself takes back nothing that was decided before it said so.
A member whose key later signs a record that calls it an agent's or a node's keeps their seat,
the votes they gave stand, and the room's count still removes them (CIRISConstitution#335,
CIRISKernel 0.18.0). A report by somebody who was removed from a room, or left it, no longer
removes an item for want of an answer. There is no migration. The pins are CIRISVerify 27.4.1
and CIRISKernel 0.18.0; the rules are CIRISConstitution `v1.0-rc24`.

What a host acts on:
- **Update.** In every release before this one, a member with a changed app could sign one
  record of their own key and by that undo the votes they had given: whoever they had let in
  dropped out of the room, and whoever they had put out was back and got the next key. Nor did
  a removal by the room's count end their seat any more. A room where that was done reads as
  its rows were meant from the first start of this release on. Nothing has to be repaired or
  sent again.
- **`ask::produce::accept_invitation` takes `own_records`.** Pass what
  `ask::seats::own_first_records` answers for the key that signs. The place that the key is
  given is then read as what it says of itself there. It is an error where an agent's every first
  record names another row: have the key sign one that names none.
- **`ask::produce::ResignRefs` has changed.** In an open room the head of the signer's device
  list is optional now: pass what `ask::seats::voice_to_name` answers. An agent's key is on no
  list, and could not leave such a room. A person's list is placed at `self`, and the others
  get it afterwards, from a node of that person. A resignation that named it waited until then,
  and they went on counting whoever had left. Let the person's first key sign it where you have
  it: one that another device signs needs the list all the same. `voice_cites` is `cites`, and a
  private room's has it too.
- **Name the open reports of somebody who goes, where they are to go on**: in the removal
  (`Change::voice_entries`, beside what `counted_cites` gives) or in the resignation (`cites`).
  `ask::moderation::reports_to_name` gives them. A report that the row does not name asks
  nobody any more. **Name none that it has in `left_out`**, and report the item anew. That is a
  report of a small file above all: its row goes whole when it is withdrawn or taken down, and
  whoever is let in after that could never read the room.
- **`CountedCites` says more, and `counted_cites` can leave out a resignation.** One that stands on
  a row the others never get, or on one that goes whole when it is withdrawn, is in `left_out`:
  whoever left by it is counted on, and a removal by the room's count ends that. One in
  `on_a_list` is named in `cites` all the same. It names the list of devices of whoever left, or
  another device of theirs signed it, and the others get that list from that person's own nodes
  alone. A member who never got it waits for the change that names it: where none of those nodes
  comes back, make the change without it.
- **`ask::moderation::new_report_names` answers a `CountedCites`.** What the report names is in
  `cites`. In `left_out` is what it cannot name: a decision there answers the new report as well,
  and whoever left by a resignation there has a vote on it.
- **An agent that an earlier release let into an open room** or a household has a place whose
  rows do not name its record. It is told from the records of its key that are held, and only
  while each of them calls it an agent's or a node's. Whoever runs the agent can change that by
  signing another: it is a member then, also where one moderator had put it out alone. Where
  you do not trust them with it, remove the agent by the room's full count and let it in again.
  (A removal by one moderator alone ends with that moderator's duty as well, unless another
  moderator has signed a receipt of it: CC 4.5.13.)
- **Take an agent's or a node's key off a person's list of devices before you update**, and put
  none on. Up to 63.10.1 such a key was none of the person's, whatever the list said. It is
  their device from now on where the row that added it does not name the key's own record. In a
  room that has seated it as an agent it speaks for itself alone: a row that it signs there
  under the person's name is refused, also after its seat has ended.
- **Found a room without an agent, and admit the agent then.** A founding record that lists an
  agent's key and does not name its record seats it as a person, with a vote, and up to 63.10.1
  it had none. `Engine::state_community_founding` names the record. Where you call
  `ask::produce::found_room` yourself, put what `ask::seats::a_machines_first_records` gives into
  `Founding::cites`.
- **Ask for `WrapTo::roster_heads` anew** where you keep them: they name the yes of another
  device as well, where it came in a row of its own.
- **`present::seat::PersistCut` has no `held_records` any more**, and
  `present::seat::is_key_record` is gone. Only a host that asks the Kernel itself used them.
- **The first reads after the update take longer**: every held statement is proven once more.

### Fixed
- **What a key is, is read where it is given a place** (CC 2.4.1.1, CC 2.6.1.7, CC 8.3.4): an
  agent's or a node's by its own word in the past of the row that gives the place, and by no
  word that came later. The same for a key on a person's list and for the first key of a list.
- **What a device signed for its person stays proven** when that device was taken off the list
  and says afterwards that it is an agent's.
- **A key that a room has seated as an agent's or a node's is that machine's there** (CC 4.5.4):
  its votes, its answers and what it writes are not taken for those of a person whose list
  has the key. When it resigns, its own seat ends and nobody else's, also where the room had
  removed it before.
- **A withdrawal stands** when the key that signed it, or the agent whose row its owner took
  back, says later that it is a person's, an agent's or a node's. (A key that calls itself an
  affiliation's still has no say over rows about it, also over those it withdrew before.)
- **The next change of a list names every first record of it that is held.**
- **A row that one node alone can read stalls no room** (CC 2.6.1.8). A counted row names the
  resignations that are held, and a report what was decided before it. One that stands on a row
  that the other members are never given is left out now. Whoever left could have given such a
  row to one member alone, and the next change that this member signed waited at every other
  node for good. (With the list of their devices they still can, see `on_a_list` above.)
- **A person's own binding that names a private room changes nothing there** (CC 3.1.3.2). Since
  63.10.1 `ask::seats::node_member` could answer `Waiting` for it.
- **A report by somebody whose seat has ended** (CC 3.3.4, CC 4.5.13; CIRISPersist#1404) opens no
  window where neither the row that ended the seat nor the report names the other. Votes that
  members gave on it are counted as before, and nothing is removed on it. What had gone before
  their leaving counted here stays gone.
- **A vote on a report counts on when its voter leaves the room** (CC 4.5.13). Where they
  resigned it was dropped, since 63.1.0, and an item that they had voted to keep went when
  the window closed. The same for a report of theirs that the resignation names. Whoever had
  left before a report was made has no vote on it: a new report names the resignations that are
  held (CC 3.3.4), and `new_report_names` gives them with the rest.
- **A device let in by a yes in a row of its own reads the rooms it is in**
  (CIRISPersist#1395). It was told to need a new key with every write.
- **A halt of the accord stands though this node's note of it is lost or cannot be read**
  (CC 4.2.1.1), also where the holder who signed it has no seat any more. That was so for a halt
  that a host handed in; one that came from another node was forgotten in that case. The same for
  a confirmation or a resumption that was counted.
- A Postgres test of the quarantine runs twice on one database (CIRISPersist#1405).

## [63.10.1] - 2026-12-31

**Summary.** A node stands in an open room again through the member that bound it there.
63.10.0 answered `NotMember` for each such node, so a call in an open room or a household
reached nobody. There is no migration, and the pins are those of 63.10.0.

What a host acts on:
- **Take this release where you ask `ask::seats::node_member` about a room whose members are
  persons.** Private rooms answer as in 63.10.0.
- **`Through` rests on the node's one owner there.** A node that two people have bound is
  nobody's, as in every other reading of an owner; up to 63.9.0 the first binding found was
  the answer. The owner's binding has to be placed in that room: a general one gives the node
  no place in it, and does no harm beside it.

### Fixed
- **How a node stands in an open room** (CC 3.1.3.2): by the live binding that a member placed
  in the room with a key of their own, the first one or another on their list. 63.10.0 read
  the bindings of room keys alone, and an open room has none. A binding that was taken back,
  one signed by a key that is off its person's list, and one by somebody who is no member give
  a node no place, as in a private room.

## [63.10.0] - 2026-12-31

**Summary.** A row that names something nobody has no longer stops a room, a person's
device list, a room's encrypted groups or what is asked about a node for everybody, nor
holds a takedown or a quarantine back. A host can take a file's bytes as they arrive and
serve them in parts. A node that is asked who sits in a room works it out again only when a
row came that can change the answer. The store's functions that nothing called are gone,
and with them two settings that have done nothing since 62.0.0. There is no migration. The
pins are CIRISVerify 27.4.1 and CIRISKernel 0.17.0; the rules are CIRISConstitution
`v1.0-rc24`.

What a host acts on:
- **Go on with a room while a change in it waits.** `concluded_room`, and everything read
  over it, answers `Waiting` for the founding row and for a row you asked for by id, and for
  no other. What a member signed and cannot be read yet is in `ask::seats::rows_left_out`
  (new), with the rows it waits for; a change of the members is in `pending_of` as before.
  Fetch what they name. Until then a removal has done nothing: that member still gets the
  room's next key. You may put off a mint while the end of a member is among them. An entry
  that waits for no row is one the rules have no reading for yet; there is nothing to fetch.
- **Read `undecided` of `rooms_out` by room as well.** A room that cannot be told is listed
  with its own id there. Before, one such room answered for all of them with an error.
- **Offer the bytes of a file in steps**: `Engine::begin_blob` with the file row, the
  SHA-256 of the blob and its length, then `write`, then `finish`. It takes a file kept
  as one blob, and each chunk of a large one; a large file's manifest stays with
  `put_file_manifest`. What it answers, and what to do then, is in
  `design/ceg-store/EDGE_DOORS.md`. Nothing changes for a host that calls none of this.
- **Bound the receivers yourself**: how many are open, and for how long. Each keeps in
  memory what has come of its blob, at most the store's cap for one blob
  (`inline_bytes_cap`, 1 MiB unless set). Drop them all before the store is to close.
- **Ask the gate before you serve by `blob_range`** (`may_offer_file_blob` for a large
  file, as for a whole blob). It reads by the blob's id alone and does not know whom it
  is for, nor that a file is taken down.
- **Ask no more for a file that is `TakenDown` or `Withdrawn`** (`NotKept`): both are
  final. `owed_files` lists the row again where a takedown is reversed.
- **Take the arm `BlobError::HashMatchedKnownBad` out of a match.** Persist screens no
  bytes, and has screened none since 62.0.0. A check of pictures belongs in the app of
  the person who posts, before a file is cut into pieces and sealed.
- **Move your own pin of CIRISVerify to 27.4.1 with this release**, if you use its crates:
  two versions of them in one build do not share their types.
- **Every held statement is proved once more, when it is first read** after the update,
  since the reader of the proofs is a new one; then the proof is kept.
- **A store of your own** drops its versions of the functions that are gone. The three new
  ones (`edition2_rows_behind`, `chunk_manifest`, `holds_blob`) have a default. Write a
  stub (`purge_drop_tombstoned_row`) only of a row that goes, in the same transaction,
  and never delete one: the kept readings rest on it.
- `Counters` has three new fields, `seat_ends_gone`, `seat_ends_many` and `seat_ends_far`,
  and `TakedownReading` has `lift_waits`: what a takedown's end waits for.

### Added
- **A blob in steps** (`engine::piece_doors`; CIRISPersist#1389): `Engine::begin_blob` and
  `BlobReceiver`. It says before a byte is sent what is sure: that the blob is here
  already, that the file does not name it, that it has another length, that the file is
  withdrawn or taken down, or that its manifest is not here yet. Nothing is kept before
  every check has passed, and those are the checks of `put_file_bytes` and
  `put_file_chunk`.
- **A part of a blob**: `Engine::blob_range`, by the blob's id.
- **Three reads and a cut that a host had to ask of the backend itself**:
  `Engine::inline_bytes_cap`, `blob`, `has_blobs` and `cut_withdrawn_file_blob`.
- **`ask::produce::result_observation` drafts the record of what a node's adapter was
  answered** (`observation:result:{kind}:v1`, `kind` being `llm`, `search` or `http`;
  CC 3.1.9.4, CIRISPersist#1362). Give it the call's fingerprint, the adapter's digest,
  the endpoint's label, the `{digest, size}` of what was sent and received, and
  `answered`, `refused` or `failed`. Sign the draft with the node's key and land it with
  `put_edition2_statement`. Three things are the caller's:
  - **Compute the digests over a form in which each secret stands as its reference.**
    Persist sees digests alone and cannot tell.
  - For a node that has an owner, pass the binding that `Engine::trace_owner_heads`
    answers as `head`.
  - Place it wider than `self` only where the node's owner chose so.
  The bytes themselves need not be held here, and persist does not hold them under the row.

### Changed
- **What a node has worked out about its rooms and people stands until a row comes that can
  change it** (CIRISPersist#1389). Before, any row that a seat can rest on ended all of it:
  a room founded elsewhere had every other room worked out again. The answers are the same.
- **A member's newest rows in a room** (`room_tips_of`, `room_tips_before`) are read over
  the rows that are kept in memory. Asked again, no row is read from the store.
- **A question that only asks whether bytes are held writes nothing**: the gates for a chunk,
  `owed_files`, `file_holdings`, `has_blobs`, `build_blobs_missing` and `build_blobs_held`.
  They wait for no writer, and no writer waits for them. `access_count` and
  `last_accessed_at` move only where bytes are given out, stored or cut.

### Removed
- **126 functions of the two store traits that nothing called**, with their SQL
  (`design/ceg-store/step5/UNCALLED.md` names each). No table and no migration is touched.
- **Two settings without an effect** (CIRISPersist#1411): the matcher for known-abuse
  pictures (`set_perceptual_hash_matcher`, `PerceptualHashMatcher`), which nothing asked
  since 62.0.0, and `Engine::community_dek_set_retain_past_epochs`, whose number nothing
  read since then. Nothing deletes a room's old content today.
- **The store for sealed symbols** (`put_scope_blob`, `get_scope_blob`), which nothing
  called: what kept it from growing went with the 126. Its table stays.

### Fixed
- **One row stopped a reading for everybody, for good.** The door keeps every row with a
  valid signature, and a row waits for the rows it names. In every release so far a room, a
  person's device list or a room's MLS state could wait with such a row, or fail on one that
  the rules cannot express. So a stranger, somebody who had been put out, or a member could
  stop them with one or two rows. Now only the row waits. The reading goes on over the rows
  whose past is whole and that can be read, whoever signed the others, and says what a member
  signed that is missing in it (the Kernel's ruling for a room's members in 62.0.3, now for
  every row). One thing is still waited for: a member's own row in an encrypted group, since
  whoever goes on beside it splits the group.
- **A takedown that the members lifted went on** (CC 4.5.13): the item stayed withheld, and
  its bytes were destroyed at the end of the window. It is given again now, and a quarantine
  ends in the same way.
- **An objection that names a missing row stops no takedown and no quarantine.** The act
  stands at once, as CC 4.5.13 has it. While a member's objection cannot be read, nothing is
  destroyed; one of somebody who has left is not waited for, and a basis that destroys on
  receipt waits for none.
- **A report or a vote by somebody without a seat no longer keeps an item `Undecided`.**
- **Nor does anybody stop what is asked about a node**: who owns it, which keys it is linked
  to, whom it refuses, what it and its owner consent to, and what it may send. One row about
  somebody else's node could do that, half a binding among them. A device that was put off
  its owner's list cannot do it either.
- **A grant moves nothing while whoever may take it back has done so in a row that waits.**
  `consent_may_send` names both rows in `waiting`.
- **Somebody who leaves a room is given nothing more in it, also when they had been taken in
  twice at once.** Their resignation says of neither seat that it is given up, so it had left
  the whole room unread.
- **A key has one list in one reading**: in a private room the list that it began there,
  everywhere else the list of a person's devices. Before, all lists of a key were read
  together, so a key that had been taken off one list was back with another that it began
  itself, for any room. What the first key of a voice signs of other rooms changes nothing
  for the voice's other keys.
- **A key's later first record changes nothing for the list it is off** (Kernel 0.16.4),
  whichever of the two has the lesser id. A first room key that calls itself an agent's
  after it was taken off stays off as well.
- **What a person's other devices write stays proven when their first one says that it is a
  machine's** (CIRISVerify 27.4.1), also one that was taken off their list. In 63.8.0 and
  63.9.0 a node that held such a word could no longer prove what the others wrote, and
  nobody read it there. A statement that is answered with `machine_key_under_person` is held
  now, like one whose key is not known to be its issuer's yet: a row that comes later can
  settle it. Before, it was refused and lost.
- **A member keeps their place in a room when their first key, taken off their list, says of
  itself that it is a machine's** (CC 8.3.4; Kernel 0.17.0). A person is named by their first
  key, in a private room by their first key there. Such a record took the member's seat and
  their duties, and they were in no count; a room that they had founded alone was left with
  nobody. Now the record takes none of this from them, in every room and in a room's
  encrypted groups.
- **What a removed key signs afterwards is not made good by a record of its own that names
  it.** As it read them, Persist put the records of an owner's key into the past of the
  owner's bindings, a later one and all that it names included. Where a removal holds such a
  binding good, it then held the later act good as well. A record is put there now only if it
  names nothing but earlier records.
- **A room key that founded a person's voice and then says that it is an agent's stops
  nobody.** It left the whole room unread. Now it is in no count, by its own word, and the
  room is read on. That is an interim; the rule for the voice's other keys is asked of the
  Constitution.
- **Whose word a withdrawal is, is asked in the room of the row it takes back**, and not
  where its signer placed it. One that waits for a row is waited for only where a key signed
  it that is, now, a key of somebody who may take that row back.
- **`node_member` asks whose a node is in a room by the one reading of that** (CC 3.1.3.2),
  which what a node is given rests on too. It took the word of any binding placed there.
- **The steps of a device's removal say who objected**, also where the objection names a row
  that is not here yet: `device_removal_next` answers `Objected` where it could only wait.
- **A node's key that a person's list names is no device of theirs** (CC 2.6.1.7; Kernel
  0.16.3): nothing that goes to the person's keys goes to it, and it is in no count.
- **A node that cannot write still says that the accord is halted.** On a full disk
  `halt_in_force` answered with an error, because it could not note the time it had counted.
- **A stub is written only of a row that goes** (`purge_drop_tombstoned_row`). One was
  written also for a row that was not held, and no count of changes told of it.

## [63.9.0] - 2026-12-29

**Back the store up before the first open: the upgrade is one-way.** Migration V320
runs at the first open.

**Summary.** The members of a community choose their moderator, and can take the duty
back. A community that has none is locked until they have chosen. What a report, a
moderator and a vote do to an item is one reading now, the same on every node. Two
devices are enough to go on when a person's first one is lost, and a room's next key is
due exactly when somebody who may no longer read got the last one. The pins are
CIRISVerify 27.4.0 and CIRISKernel 0.16.2; the rules are CIRISConstitution
`v1.0-rc24`.

What a host acts on:
- **A community with no moderator is locked** (CC 4.5.4, CC 4.5.13): nobody is taken in
  or removed, and nothing else is counted, until somebody holds `moderate` again.
  Everything held stays readable. A room its founder founded alone has a moderator, its
  founder. One founded by several that names nobody is locked from its founding, whenever
  that was, **so name a holder of `moderate` when you found one, a chat of two included**.
  `ask::elections::room_election` says whether a room is locked, since which rows, and
  which election its members can hold. Families are never locked.
- **A post into a locked room is still taken**, though CC 4.5.13 has a holder's door refuse
  it: the chats of two that exist without a moderator would fall silent until both people
  have an app that can elect. That comes with a later release. Offer no post there yourself.
- **Offer the election while the room is locked** (`ask::elections`): each member ranks
  up to three (`ballot`) or declines (`decline`), and the winner accepts (`acceptance`).
  `election_now` says who has voted, who has won so far and what the acceptance names.
  Offer the acceptance to nobody whose own band is minor. **For now an election ends when
  every member has voted.** The rows that close it after a day, and that pass over a
  winner who does not answer (`window_held`, `window_landed`), are written here, but
  CIRISVerify 27.4.0 refuses them at the door.
- **A moderator leaves the duty and stays a member with `lay_down`; the members take it
  from one with `duty_seat_end`** (more than two thirds of them, or the majority of the
  other duty holders).
  Both rows name in `stands` what the moderator kept and withheld and what of it is to go
  on (`acts_of_holder`). What the row does not name falls with the duty (CC 4.5.13), and
  so with a resignation from the room, or a removal. A reported item they had kept or
  withheld then goes behind the consent gate until another moderator decides on it, and is
  not removed. One that nobody reported is shown again.
- **A moderator keeps a reported item with `ask::moderation::moderator_keep`.** Any other
  ballot of theirs is a member's vote.
- **`withholds_ended` is `new_report_names`.** A new report of an item names all it
  answers, so that it is a new matter: the withholds that ended, where the ballots of
  the earlier reports landed, and a moderator's keep.
- **Mint a room key under `RoomGrants::mint_as`**, not under the voice's name. It is the
  voice's name while that key is live in the room, and else this device's own. A room
  can so hold several keys of one name and epoch: keep each, and try each to open.
  **Grant a new mint to every key `grantable_all` names, the minter's own among them**:
  that row shows who made it.
- **`put_accord_row`, `halt_in_force` and `checkpoint_fuse` are called as before.** What
  `HaltInForce::latch` holds is persist's own record now (`HaltNotes`); one that an
  earlier release stored carries over with its times. A host that called
  `halt::put_invocation` itself passes no roster any more. A host need not call
  `checkpoint_fuse`: `halt_in_force` counts the fuse and writes it down every ten seconds.
- **A takedown counts for the rows of its own room** (CC 4.5.3). A notice takes down
  a message as well as a file: it names the row and any digest the row commits to
  (the digest of a file, or of a message's words; for a large file the digest of its
  name). From the moment the notice is held and in force, the row gives nobody
  anything it commits to, the node's own screen included, and nothing is taken in for
  it (`purge_tombstoned`). `TakedownReport::kept_for` and
  `TakedownFinalized::kept_for` name the rows of other rooms this node still keeps the
  same bytes for: tell the owner of the node.
- **`ask::moderation::members_action_tombstone` takes no digest any more**: what an
  undefended report takes down is read off the reported row, and is that row's alone.
  The same file in another row of the room stays there; a notice takes down both. The
  answer names the `item` and the `records` marked.
- **`takedown_sweep` finishes what was stopped**: a takedown that destroys on receipt and
  was marked, but not carried out, goes on with the next sweep. One notice that fails
  stops no other; it is in `skipped` with the word `takedown_failed`.
- **The gates for a file's bytes have two more answers**: `taken_down`, and `wait_row`
  while the takedown can still be reversed.
- **End an owner binding kept at `self` with `claim_withdraw`.**
  `revoke_owner_binding` refuses `GrantPlacement::SelfScope`: a key revocation goes to
  everybody who holds the key's record, so it told them whose node it was.
- `ask::takedown::execute`, `finalize` and `sweep` are called through `Engine`
  (`takedown_tombstone`, `purge_finalize`, `takedown_sweep`).

### Added

- **The election of a moderator, the recall and the lay-down** (CC 4.5.13, CC 3.1.4):
  `ask::elections`. An election is named by what every node holds, the room and its
  latest seating rows; nothing opens or closes one.
- **`BundleTerms::further_prev`**: a trust-root bundle that joins two others.

### Changed

- **What becomes of a reported item** (CC 4.5.4, CC 8.3.4; Kernel 0.15) is one reading
  over all its reports: a keep, a count or a withhold that answers one answers the others
  too, except one made after it was seen. An item leaves for good only on a report nobody
  answered and nobody voted on. Votes that were cast and carried nothing hide it, and
  never remove it. What the members lifted stays behind the consent gate, whatever
  becomes of the withhold later. A report its reporter took back asks nobody any more; a
  keep or a vote given on it stands. And a withhold over a change of the room this node
  does not hold yet makes the item wait: it is neither shown nor removed meanwhile.
- **`FlagReading::by_member`** is new: whether the signer held a member's seat at the head
  the flag names.
- **A room's next key is due where somebody got the last one who may not have it now**
  (CC 4.4.3.10, CC 4.4.3.22), read from who got it, and from nothing else.
- **The trust root and its halts are the Kernel's to read** (CC 2.6.1.11, CC 4.2.1.1;
  #1398). At a join that names a void bundle the holders are those the join states. While
  two bundles stand side by side, a holder only one of them seats stops the agents too,
  and a row that confirms or ends a halt counts where a majority at each signed it.
  A holder whose key a later bundle moves is the same holder. Gone are
  `halt::roster_in_force`, `GenesisInForce::halt_roster` and
  `ask::root::in_force_with_halts`, which nobody called.
- **An agent's or a node's key can become no owner, founder or voter** by a later record
  of its own (Kernel 0.15).
- **A device that was taken off a list and comes back under its old key** may not count in a
  room's encrypted group where another device had to agree to its return (Kernel 0.16). It
  counted at the nodes that held that agreement, and felled the group's change at the
  others. What such a device has to name is not settled yet; under a new key it is a new
  device.
- **A peer is offered the rows of a room's encrypted group before the chat**
  (`FEED_CLASSES`: `mls:*` in the class of membership; #1400). They came last, so a call
  waited behind every message a device had missed.

### Fixed

- **What is done to an item of a room is done in that room, by its members** (CC 4.5.13,
  CC 2.7.5). Anybody can found a room and moderate it. A withhold signed there on another
  room's message hid the message from everybody, and nobody could lift it. And a report
  by somebody who was never a member opened a window: two days later the message read as
  removed, unless a member had voted. The first is in every release since 63.4.0, the
  second since 62.0.3.
- **What stops the agents waits for no row of the node's own owner** (CC 4.2.1.1). While
  two trust-root bundles were held and a row about the node's owner was not there yet, a
  halt was not taken in. A confirmation of a halt counts on the time it came at, also
  where nobody had asked since the halt: one that came after its fuse had run could make
  a lapsed halt stand again. And a halt has latched before a later bundle replaces its
  holder, or the holder revokes their key, asked for or not.
- **One holder's halt ends with its fuse on every host** (CC 4.2.1.1). After a restart the
  time was counted only once a host asked `checkpoint_fuse`, and two processes that share
  one store and took turns never counted any. Each counts on its own clock now, and the
  longer count stands. Neither loses what the other wrote.
- **A vote, a report or a keep signed on a device counts after the device is gone** (CC
  2.7.5). The only vote on a reported item could so be passed over, and the item was removed.
- **A room's key ends with the device that made it** (CC 4.4.3.22). A device makes one in
  the name of its voice, and no row says that it has the key itself. Once it was off, a
  grant of that key to somebody's new device made it read as good again. And what such a
  device writes afterwards uses up no numbers: `RoomGrants::newest_by_rows` passes over one
  that is a million above the others.
- **A room can be read after somebody who was given a duty has left it** (CC 3.3.4). Once a
  member whom a moderator had named, or the members had elected, resigned from the room, no
  node could read it any more. No released app names a second moderator.
- **A message costs a node no new reading of who is who.** For every row that arrived,
  the room, each peer's person, that person's keys and devices and the owner of each of
  their nodes were gathered from the store again: some sixty times for one message in a
  chat of two, and more in a store with many strangers' rows. A phone that came back
  after a few days was busy with that for minutes, and a call did not come up meanwhile.
  Such a reading is kept now until a row comes that can change it. A message, a key grant
  or a report cannot. `Counters::seat_sets_shared` counts the readings answered so, beside
  `seat_gathers`.
- **A trust-root bundle that joins several is taken in** (CC 2.6.1.11; #1398). A node
  waited for ever for the further ones it names, held or not. No such bundle exists yet.
- **A key list goes on after a one-day change** (CC 3.3.6.4). No change that names the
  landing of an earlier one was read, so after one device had been taken off alone no
  further one came off and none could join.
- **A takedown misses nothing of its row and reaches no other room** (CC 4.5.3, CC
  4.5.13; #1393). A notice on a chat message did not count at all. A file's name
  stayed on disk after its bytes were destroyed. And the mark was kept by the file's
  digest alone, so somebody could post another room's file in a room of their own,
  take it down there, and have it destroyed in both. All of this holds for an
  undefended report and for the root's purge of a row as well. The bytes go once no
  row this node keeps has them. The node's own screen no longer
  shows the bytes of a small file that is taken down. No released app offered takedowns.
- **A person goes on when their first device is taken off** (CC 3.3.6.4, CC 5.2;
  #1396). A person is named by their first key, and a private room's voice by its
  first room key, also when that key is off the list. Until now a node in a private
  room received for that name alone: once the first key was off, the nodes of the
  person's other devices were given nothing more that others wrote there. A vote or an
  objection of theirs reached nobody, in any room. And a node that presented the
  removed key as its own was still given the rows that name the person; it could open
  none of them.
- **An owner binding that only its author signed, and that the author then ended,
  makes no reading wait** (CC 3.2; #1303). The node has no owner by it, and the
  author's other nodes are theirs.
- **A device that was started over can be handed to another one again**
  (`Engine::owner_binding_set`): where its earlier owner binding had been ended, the rows
  to hand over were found in no order for about every second device, and none were given.
- **The same large public file can be posted twice** (#1394): its list of pieces is
  kept for each posting.
- **A node's own screen shows a row with that row's own words**
  (`Engine::row_payload_opened`), as a peer is given them since 63.8.0. A row that
  states the digest of somebody else's was shown with theirs.

### Corrected

- 63.8.0's notes say that the others in a private room are not told when a device takes
  back its request to remove a key. They are. Only once that key was taken off by a
  later request is the old withdrawal no longer passed on to somebody who did not have
  it.

## [63.8.0] - 2026-12-28

**Back the store up before the first open: the upgrade is one-way.** Migrations
V318 and V319 run at the first open, and a store that 63.8.0 has opened does not
open in an earlier version.

**Summary.** An agent can run in several places, each with its own store and its
own key, and keep one memory (CIRISAgent#840). The agent's owner adds a key for
each further place, and what that key signs counts as the agent's. The nodes and
edges the agent keeps, and records of the host's own, are sealed rows at the
agent's `self`: they come to every place it runs in as what a person keeps at
`self` comes to their devices, and the owner reads them on their own devices. An
agent in one place works as before.

**It also closes holes. Since 62.0.3 somebody with a changed app could read or
delete words and files that were not theirs, or stop others from reading a room
at all. And a device that was taken off its person's list could go on reading what
was written in their rooms. See Security below, and update every node.**

Each constitutional halt pauses a node by itself: none is lost behind another, and
no later row takes one back. This release also carries all of 63.7.0, which was
not published by itself; its section is below. The pins are CIRISVerify 27.4.0 and
CIRISKernel 0.12.3.

What a host acts on:
- **The update can pause agents once, for up to the halt fuse (24 hours unless the
  charter states another).** Each constitutional halt latches by itself now (CC
  4.2.1.1). A node that holds a row of an earlier halt pauses for it once after the
  update, also where that halt is long over: earlier versions kept no record that
  tells. It does not where it holds a counted resumption that names that halt, so
  the holders can sign one before nodes update. A node that never held a halt row
  notices nothing. Drills and notices pause nobody.
- **The owner adds a key of the agent's with `ask::agent_keys::add`**: the owner
  signs the draft, the added key its own statement of it (`further_voice`). Once,
  the same call with the agent's first key states that key's content keys. A key
  without them reads nothing another place writes; `AgentSync::keyless` counts
  those.
- **Write what the agent keeps with `Engine::agent_graph_put_node`,
  `agent_graph_put_edge` and `agent_graph_forget_node`.** What the `cirisgraph_*`
  methods write stays on its node. On `Conflict` the node has changed, here or in
  another place: read it and put it again.
- **Call `agent_graph_sync`**: with `full` at start, without it when rows came in
  or every few seconds, and again at once while it says `more`. `nodes` are those
  it wrote or deleted, also where it counts something as `failed`: read again
  what you keep of them, for no later call names them. `agent` says whose
  records these are: the first time there is one, and when it is another than
  before, put every node and edge the agent keeps again. That is the move of an
  existing graph. In a place whose key was added later, nothing it wrote before
  stands against what the agent says; what the agent has nothing of is added.
  Nor does what a place did between the end of its key and the day it was added
  again, when it was an agent of its own.
- **A home may start again with an empty store and its key**: after a factory
  reset, or to leave PostgreSQL. Put its nodes as ever. Once the owner has stated
  the content keys of the new store (`agent_keys::add`), it reads again what it
  wrote before.
- **Another owner is handed none of what the agent kept** (CC 6.1.5.3). The next
  `agent_graph_sync` takes it out of the graph and drops its keys and names;
  `of_another_owner` says how much, and `nodes` which. Drop what you keep of it
  elsewhere. Nothing is withdrawn: the former owner's nodes keep
  what they have, and this one sends them no more of it. The sealed rows stay in
  this store and are not opened.
  Where the same person binds the agent anew it keeps everything. **The agent's
  profile goes with it** (CC 3.3.6): a record whose content is an amendment that a
  counted link of its `identity_amendment` chain names by digest. So keep each
  applied amendment as a record of its own (`agent_record_put`), with exactly the
  bytes that were approved.
- **The owner reads what their agent keeps, on their own devices**:
  `Engine::owner_agent_records`, `owner_agent_record_read` and
  `owner_agent_record_withdraw`. They need the device's content keys stated on its
  `identity:occurrence` row, as for the person's own files. `sealed` counts the
  versions held that have no key here yet: the agent gives it with its next sync.
- **An agent needs its owner on record** before it writes records or gets a second
  key: an owner binding of the AGENT's key, not only of its node's. Without one
  `not_ready` says `agent_without_owner` and the graph works as before.
- **Moving an existing graph takes time**: each node and edge is a signed row of its
  own. Do it in the background, in small portions, with the second key added first.
  Two processes that each moved the graph before that come right too, and the
  second withdraws what it wrote.
- **Two processes on one database** have a key each, so they are two agents on one
  graph until the owner adds one key to the other. Neither undoes what the other
  did, and what one forgets the other forgets with its next sync. Only as one
  agent do they have one set of records.
- **Wake the mesh on `agent_rows_written()`** (a `watch` receiver) if you run one:
  a row written straight to the store waits for the mesh's next pass.
- **Say what an ended key's rows are worth** (`agent_keys::end`): `None` holds
  good all of them this node holds, as far as an end can name them, for a key
  that is only given up. A list holds good those alone, and an empty one none:
  what a stolen key wrote then goes from every place.
- **Renew the key record of every place in time.** An agent's record ends after
  at most 365 days, and what its key signs without one waits (`key_record_ended`).
- **Take a removed device's key off in each private room too**
  (`Engine::room_key_removal_next`). A private room keeps a list of its own, and
  the removal from the person's list ends nothing there (CC 3.1.3.2).
- **Do not offer a change of the device list by one device alone yet.** After one
  that landed so, by its day and nobody's yes, the list takes no further change: no
  other device comes off, and no new one joins. That comes with 63.9.0, which needs
  a newer Kernel for it. Where another device agrees, all is well: the change lands
  at once and the list goes on.

### Security

- **A row gives, and its withdrawal takes away, only what came to a node as that
  row's own content** (CC 3.1.3.3, CC 2.6.1.10, CC 5.3.3.8). A row names bytes by
  the digests of its hidden words, by the digest of its file, or by the id of a
  large file's stream, whose list names every chunk. All of these are text that
  somebody typed, and whoever holds a signed row reads them off it. Until now a
  node took them at their word. Somebody with a changed app, who shared a room or a
  contact with a node, could state those of another person's row in a message, a
  file or a list of their own, and then
  - be given the other person's words by that node, also those of a room they are
    not in. The words of a private room are sealed for its members: those came
    sealed, and nobody else can open them;
  - take their own row back, and so delete the other person's words or file on
    that node for good, or keep words from arriving there at all;
  - have bytes of their own shown as the other person's large file, or keep that
    file from being given to anybody.

  A node now goes by its own record of which row bytes came with. That record is
  kept since 63.5.0. Words kept before belong to the row that was held no later
  than they were, or that stated them first. In a household, where words are kept
  sealed, every row they came under is on record and not the first alone. The end
  of one row marks nothing for another. A large file is its producer's, whose head
  seals the stream: their rows alone show it, and their withdrawal takes what was
  placed in it, not what its list merely names. `ask::blobs::may_serve` asks the
  Kernel's custody rule as well, as the gates of Edge do.

  **Limit:** where somebody else sealed a stream's id first on a node, the real
  file does not come in there.

  Every version since 62.0.3 is affected. **Update every node**: a node no longer
  does this once it is updated, and what the members of a room share is safe once
  all their nodes are. A host has nothing to change.

- **A room's key is not used again once somebody has it who may not** (CC
  4.4.3.22). `ask::key_grants::mint_is_open` and `grantable_all` went by the
  removals the Kernel names for a room, and those leave out a device that one
  other device took off alone, one whose removal was approved in rows of their
  own, and every device of a person whose first one was removed. The others went
  on writing under a key the removed device holds. A key is closed by where it went
  now: where one of its grants names a key that has no place in the room, or was
  signed by one, whatever the reason, a device that ended its own key among them,
  `mint_next` asks for the next one. What a device signs after it was taken off
  makes no later mint of its person's. A host that follows `grantable_all` has
  nothing to change.

- **A stranger's row no longer stops a room, or the removal of a lost device** (CC
  2.6.1.7, CC 3.3.6.4). Anybody can sign a revocation of a key that is not theirs,
  and it revokes nothing. But where it named an agent seated in a room, that room
  could not be read any more: nobody was given its key, and nobody could be taken
  out. And a row by which somebody changes their own list of devices could name
  another person: the steps against that person's lost device then read the wrong
  list, and never got past the request. Both are passed over now.

### Added

- **`ask::agent_keys`**: the further keys of an agent (CC 3.3.6, CC 2.6.1.7).
  `add` and `end` draft the owner's rows from what is held; `keys_of_agent` lists
  them, live or ended, and where the rows that add each are placed (`scopes_owed`
  says where they have to be); `agent_of_key` says which agent a key signs as, and
  `content_keys_of_agent` who its content is wrapped to. The row
  that adds a key has to name the owner's binding of the agent, of either kind
  (CC 2.6.1.7). `add` refuses a key with live further keys of its own, a key
  another owner of the agent added before (make a new one), a key that is a live
  one of another agent, and an agent that is itself a further key.
  **Limits:** where the owner ends the agent's first key, or it ends itself, every
  further one ends with it; one that only is not there any more, or whose record
  ran out, stops no other. After a change of owner what the earlier further keys
  signed counts for nothing. A key two
  agents have added signs as neither. CIRISVerify and the Kernel do not state
  these rules yet: persist composes them from their answers.
- **`ask::agent_records`** (CC 3.3.13, CC 4.4.3.4, CC 4.4.3.16, CC 2.7.10): one
  `file:v1` row for each version of a record, sealed under a key of its own that
  the agent's live keys and its owner's devices are given. The owner reads and
  takes away, and writes none. What they take away every place forgets, with what
  one that had not heard of it wrote meanwhile. A device keeps nothing of the
  reading, and opens every version it holds each time. Two places that write without knowing of each other leave
  two versions. Of a node each attribute's later value stands, and the next write
  leaves one.
  What the agent forgets goes from every place, with whatever was written of it
  without knowing, and no place keeps a copy. What a place kept as an agent of its
  own, before its key was added to this one, is withdrawn by the next sync.
  A writer is a key in one store, and a version says where the agent's records
  began. So a home that starts again with the agent's own key replaces nothing: what
  it sets up as a new agent stands against nothing the agent says in a node.
  **Limits:** a record is at most 16,348 bytes, as sealed: a larger node stays on
  its node (`too_large`). A write costs one row, one key grant for each other key
  of the agent and each device of its owner's, and later a withdrawal of what it replaced. An agent nobody owns
  writes no records. Where a key was ended with 64 rows named, what no other place
  had shown of its later ones is lost. A home restored from an older copy of its
  store is not given what it wrote after that copy was made, and its next write of
  such a record replaces it. On PostgreSQL a write asks about 150 statements, one
  after the other, and about 290 with a second place: at one millisecond to the
  database that is a third of a second or more.
- **On `Engine`, and by the same names from Python**: `agent_graph_put_node`,
  `agent_graph_put_edge`, `agent_graph_forget_node`, `agent_graph_sync`, and for
  what is no node or edge `agent_record_put`, `agent_record_read` and
  `agent_record_forget`.
- **`ask::seats::room_key_removal_next`**, and on `Engine`: the steps by which a
  person's other device takes a device's key off in one private room (CC 3.1.3.2),
  as `device_removal_next` does for the person's list. Another of their devices
  agrees by signing the held request too (`further_voice`). A device that is given
  away can ask for its own removal: `evict_device` with what `next_list_change`
  names and `Engine::trusted_through_of`, and the other one's signature on it.
  **Limit:** the asking device can take its request back (`claim_withdraw_voiced`),
  but in a private room the others are not told of it yet.
- **`ask::seats::next_list_change`**: the heads and the rows a change of a person's
  or a voice's list names, for the device that signs it. Use it to add a device.
  `current_roster_heads` answers the first key's record however long the list is,
  so an addition by any device but the first never took effect. **From the second
  device on an addition needs another device's yes**, best as a further signature
  on the same row (`further_voice`): a yes in a row of its own (`roster_vote`) stays
  at the person's own `self`, where the members of a private room never see it. One
  device alone, after a day, has the limit of the removal above: not before 63.9.0.
- **`ask::produce`**: `self_file`, a small file at its author's own `self`;
  `OccurrenceKind::KeyOfAgent`; `config_set_citing` and `deferral_request_citing`.
  **`ask::party::seating_cites`**: the rows a key that signs as another identity
  has to name. **`ask::party::speaker_of`**: whose word a held row is, the person's
  or the agent's its key speaks for; `None` where the key was ended and the end
  does not hold the row good.

### Fixed

- **Taking an old, busy device off a person's list no longer stops their rooms'
  groups.** The removal names the newest of what the device signed, at most 64
  rows, and could leave out the vouches it made for its place in each room. Then
  every change of a group that held the device stops standing, those of other
  members among them. The vouches are named before all else but the key's own
  record.
- **A removal that trusts nothing of the device no longer silences its rooms.**
  With an empty `trusted` every change of a group made while the device was in it
  stopped standing, for everybody. The request names the device's vouches for its
  places itself, but none that has another act of the device behind it.
- **The members of a private room hear that a key of one of them came or went**
  (CC 3.1.3.2, CC 5.2). A row that puts a further room key on somebody's list, or
  takes one off, was served to nobody while that key was not on it: an open
  request to add one, and every such row once the key had been taken off. The
  others never learned that it was out.
- **A device's no counts in a private room too** (CC 3.3.6.4):
  `ask::moderation::object_to_removal` wrote it as a vote of the room, which no
  reading takes for an answer, so the day could go on and land over it.
- **A second halt is no longer lost behind a first** (CC 4.2.1.1, CC 4.2.1.3;
  CIRISVerify 27.4.0). One that arrived while another stood was kept and never
  applied, so it paused nobody once the first was resumed or had lapsed, and its
  confirmation was lost with it. Nor is one taken back by a later row that repeats
  its `invocation_id` or nonce, a drill's among them: that cleared it, or kept it
  from pausing anybody. `HaltInForce::standing` names every halt that
  stands. `FederationDirectory::get_halt_latch` is new: the latch is kept while no
  halt stands too.

### Changed

- **A room's row is refused where it names one room and is placed in another**
  (CC 2.1; CIRISVerify 27.4.0): a roster, a change of membership, and a key grant
  for a room's epoch. Such a grant was held before and concluded nothing. The rows
  Persist drafts name the same room in both.
- **A `membership:keeps` row can cite the ends of other members too** (CC 3.1.3.2;
  CIRISVerify 27.4.0). Pass what `ask::seats::keeps_cites` gives.
- **A row signed as an agent by a key its owner added is the agent's** (CC
  3.3.6) wherever that is asked: at the door, for who is served it, and for
  whether it counts. It was refused (`kid_not_of_iss`). An occurrence the agent
  authored for a key of its own proves none: its owner authors it.
- **An engine whose key is an agent's further key signs as the agent**, and its
  rows name the row that added the key.
- **The owner of an agent takes back what it signed from any of their devices** (CC
  2.4.1.1 rule 5). Such a withdrawal counted only where the owner's first key had
  signed it.
- **A store of your own answers three more questions**:
  `BlobStorage::blob_first_seen_ms` has to say when it first held a blob, and
  `FederationDirectory::held_blob_is_a_disclosure` and `first_row_stating` whose
  words from before the record are. The last two have a default that says so.
- **`Engine::file_rows_of_stream` and `file_blobs_of` leave out a row that names
  somebody else's stream.** `file_holdings` answers for such a row as for one whose
  manifest has not come yet. `FileManifest` and `NamedDigests` have a new member,
  `producer`. `ask::chunks::chunk` is no longer public: ask `Engine::file_chunk`.
- **Every held statement is proved once more, when it is first read** after the
  update, since the reader of the proofs is a new one; then the proof is kept.
- **An edge the agent puts has one id in every store.** On PostgreSQL the graph
  takes only a UUID, and `cirisgraph_upsert_edge` refuses the ids the agent
  gives. `agent_graph_put_edge` maps them as the migration of an older graph does
  (CIRISPersist#73), on SQLite too.

## [63.7.0] - not published by itself, part of 63.8.0

**Summary.** The pin moves to Kernel 0.12.3. One migration, V318.

### Added

- **Correlations can be deleted**: `CorrelationService::delete_correlation` and
  `delete_correlations`, from Python `correlation_delete(id) -> bool` and
  `correlation_delete_many(ids) -> int`. The ids go in one transaction; one that
  names no row is no error. There is no delete by a filter. What was derived from
  a row, a telemetry rollup among it, stays.
- **`Engine::room_tips_of`** (CIRISPersist#1381; CC 3.1.3.2): the newest content
  rows of one member in one room, for the removal or the resignation that ends
  their stay to name in `trusted_through`: 64 to a row (`RoomTips::to_name`), the
  rest as further lists. An end that names none holds none of their rows good.
  `Engine::room_tips_before` is the same over what this node held before the end,
  for a stay that ended earlier: a later row at the old head is left out.
  Nothing hides a row by this yet.
- **`Engine::set_refusal_facts`, `add_room_key`, `add_voice`** (CC 3.4): the host
  says whose room keys are and which voices are its own person's, so that a
  refused peer can be told in a private room. Kept in memory alone. Nothing asks
  it yet; the door judges a refused peer's rows as before.
- **`Engine::rooms_content_out`** (CIRISPersist#1381; CC 3.1.3.2): the held content
  rows that are not in their room's content, by room, each with why (`no_seat`,
  `after_end`, `not_held_good`, `retracted`) and whether this node came to hold it
  only after the author's stay ended. A member who was removed can go on signing
  rows at the old head; until now nothing said they are not in the room. A host
  MUST NOT hide rows by it yet: an end that names no tip holds none of the
  member's rows good, and `membership:keeps` rows are not read before the Kernel
  counts them.
- **`ask::produce::membership_keeps`** (CIRISPersist#1381; CC 3.1.3.2): the draft
  of a `membership:keeps` row, which keeps content of a member whose stay already
  ended: one end, 1 to 64 tips; several add up. `ask::seats::keeps_cites` gives
  what it cites beside that end. Counted as a removal of that
  member; the member is no voice. Nothing reads it yet.
- **`RowSelector::RoomRoster`** and migration V318: a room's membership records
  are found by the group id they state, through a small table of their own. The
  open fills it for the rows held before; no held row is rewritten.

### Changed

- **`deferral_request`, `deferral_response` and `identity_amendment` take a
  `DeferralCell` in place of `room`** (CC 3.1.9, CC 4.3). `Steward` places the row
  at `self`, the usual case; `SharedWithWiseAuthority` names the family or the
  room of two that the steward shares with a Wise Authority who is another
  person. The room a matter arose in is not on the row.
- **`moderation::Flag` has `after`** (CC 4.5.13): the withdrawals by which
  withholds of the item ended, from `withholds_ended`. A withhold answers every
  report that does not have its end in its past, so a report of an item that was
  withheld once and is shown again opens a window only where it names them.
- **`draft_detection` and Python's `detection_draft` take the row's placement**
  (CC 2.1), with no default: `cohort_scope`, and the group id where it asks one.

### Fixed

- **On SQLite a deleted task, thought, graph node or secret leaves the write-ahead
  log too.** The row was gone and zeroed in the database file, but its old bytes
  stayed in the `-wal` file until something else reset it. The log is now
  truncated with the store's next write, as for withdrawn content since 62.0.5.
- **A device whose branch of a room's keys lost is started again** once another
  person of the room followed the other branch (Kernel 0.12.2); a join row counts
  as that person's word (Kernel 0.12.3).
- **Nothing waits for a message somebody never got** (CC 3.1.3.2;
  CIRISServer#1134). A row naming its author's previous message
  (`refs.prev`, `further_prev`) made every reading over it wait where that message
  was not held: a member's report of it was not read, and a moderator's report
  made the whole reading of the item wait. A removal or a resignation naming a
  message it holds good (`trusted_through`) waited for it in the same way. Such
  a name is no longer part of a row's past, nor is the message a reply answers
  (CC 2.7.3); it stays in the row's `refs`.
- **A gap behind a reported message is no gap of the report** (CC 2.7.3). A flag,
  a takedown or a withdrawal of content waits for the content row, and no longer
  for anything that row names.
- **A founder's own offer over a room reads the same on every node.** Whether it
  counted as the founder's rested on which founders' statements a node held: a
  lone duty holder's authored conferral could seat on one node and not on
  another. It is now read from the founders the record lists. No call of Persist
  writes such an offer; `duty_conferral` was not affected.
- **A deputy holds no duty seat** (CC 4.5.5). A `self:delegates_to` over a room
  for a duty (`moderate`, `review`, `slash`, `takedown`, or one the first
  version of the room's record declares) that names a seat in `refs.also.under`
  made a member who accepted it a full holder of the duty. It now seats nobody.
  A conferral (`produce::duty_conferral`), which names none, seats as before. No
  call of Persist writes such an edge.
- **Every row a producer drafts states where it is placed** (CC 2.1). A deferral
  that named a room said `self` beside it, and a detection and the older typed
  group records said nothing; Verify refuses all three, so such a row was never
  stored. Found by the Constitution's check of its placement rule.
- **A report on an item a duty holder already acted on is read with that act**
  (CC 4.5.13). `report_state` did not look at a moderator's withhold or at a
  takedown notice, so a report nobody voted on read `Removed` after 48 hours
  though a moderator had chosen to hide the item and keep it: the page said it
  was gone, and a host's call wrote the tombstone that deletes its bytes after 30
  days. It reads `Gated` while a withhold stands or after the members lifted one,
  and `TakenDown` under a notice in force. A withhold answers the report for good:
  once the moderator takes it back the report reads `Keep` and the item is shown
  again, never removed for want of votes. `open_reports` leaves such reports out.
- **A flag that cites more than its item is read by its item.** The reading took
  the first row a flag cites. A flag signed by a device that cites the answers
  its place rests on could be read as one on another row, or on none.
- **Two people let into a room at the same moment read each other**
  (CIRISServer#1124; CC 2.6.1.3, CC 2.6.1.4). Two admissions counted over one head
  leave the room with two, and no one head seats both newcomers: no key grant
  between them concluded, and nothing said how to join the heads. A grant names
  further heads now and is read at the roster they give together
  (`GrantAt::{Room, PrivateRoom}::further_heads`; `GrantRecipient::further_heads`
  says which), and the next admission or removal names them too
  (`Change::further_heads`) and is the one head after it. 63.4.2 and 63.6.0 read
  such rows rightly already.
- **A quarantined member's rows go to no peer again** (CIRISPersist#1369;
  CC 3.1.9.2). Since 62.0.0 no serve door asked whether a quarantine stands. While
  one does, `may_receive` answers `No` for every row the member issued in that
  room, and `may_offer_blob` finds no file row for a blob only such rows name. The
  node keeps what it holds; the member's key record, membership rows and every
  quarantine row still go, so a release always arrives; other rooms are untouched.

## [63.6.2] - 2026-12-26

**Summary.** What a moderator decides about somebody who has left a room reaches
everybody in it. No migration, no call changed.

### Fixed

- **A row about somebody who has left the room still goes to its members**
  (CC 5.2). `may_receive` held the people a row names to the members of today, so
  once somebody left or was removed, a report of their message, a moderator's hold
  on it and a quarantine's release were served to nobody: a node that did not have
  the row yet went on showing the message. They are held to the members at the
  head the row names, as the Kernel reads it.

## [63.6.1] - 2026-12-26

**Summary.** A call no longer starts slower and slower as a chat gathers calls
(CIRISServer#1143). No migration, no call changed; one added. Between two nodes,
with CIRISEdge's half, 200 calls in one chat all came about: 0.7 seconds to join at
the start, 2.9 at the end. The 40th took 25 before.

### Fixed

- **Every call in a chat made the next one slower** (CIRISServer#1143). Every call
  is an MLS group of its own, and its rows stay. Each question of an admission
  read every MLS row of the node from the store again, `mls_key_package_spent`
  concluded the room once for every call ever made in it, and the reader's start
  was read over all of them. Now a row once loaded is kept, the room is concluded
  once until the store changes, a package is asked about in one question, and
  `mls_branch_standing`, `mls_commit_head`, `mls_commit_delta` and
  `mls_welcome_counts` read the rows of the one group they are about. A reader who
  is added again to a call it was already in is read over the whole room, as
  before: there an earlier call can matter.
- **The key a kept conclusion is found by costs less.** It wrote each member of
  each row into the hash by itself.

### Added

- **`Engine::mls_is_welcome_start`**: whether one Commit is a start of the reader.
  The same answer as `mls_welcome_starts` for that Commit, which reads every call
  the device was ever in.

## [63.6.0] - 2026-12-25

**Summary.** A room of five or more is answered in a fraction of the time
(CIRISServer#1121), and one call says which epoch keys a device may give to whom.
The members of a private room can vote on a report, end to end. The confirmation
or the end of a halt can be drafted. The pin moves to Kernel 0.12.1; CIRISVerify
stays at 27.0.0. No migration.

What a host acts on:
- **Ask `ask::key_grants::grantable_all` once per room and pass**, instead of
  `unreached` or `grantable` mint by mint.
- **A key grant names a head at which its recipient AND its minter are members**
  (`GrantRecipient::head`). A cite seats nobody: where two people were let in at
  once the room has two heads, and a grant naming the other one concludes
  nothing (`key_grant_recipient_not_seat`). `head: None`: send none yet.
- **An invitation states an end after its `asserted_at` and at most 30 days
  later.** `propose_member` refuses another (`membership_proposal_expiry_invalid`),
  and one already held seats nobody: `ProposalState::Invalid`, a new variant.
- **A community is founded with every declared duty held** by a founder who
  signs: `found_room` refuses `founding_duty_unheld`.

### Added

- **`ask::key_grants::grantable_all`** (CIRISServer#1121; CC 4.4.3.16): for every
  mint a device holds, the keys it may be granted to now, by the rule of
  `grantable`, each with its `kem_xwing_pubkey`, the head to name and the rows to
  cite; for another voice's mint the grant a forward cites. The signer's own new
  mint, of which it has written no grant yet, goes to everybody in the room. A mint
  that cannot be decided is marked and does not fail the others.
  `RoomGrants::mint_next` says when to make the next mint before sealing anything:
  the newest one does not cover a removal, or its grants are written and none
  concludes. `RoomGrants::newest_by_rows` is the highest epoch the voice's own
  rows name: the next mint's number lies above it.
- **`ask::moderation::open_reports`** (CC 4.5.13; CIRISServer#1035): the reports
  the members of a room can still answer, with the instant each closes on this
  node. With `moderation_ballot`, `members_window_step` and `members_vote` the
  vote runs from the report to the item's withholding, the same on every member's
  store whatever order the rows came in.
- **`federation::edition2::halt::lifecycle_draft`** (CIRISPersist#1377; CC
  4.2.1.3): the confirmation or the end of a halt for one holder to sign; the
  others sign `further_voice` over the first one's statement.
- **Counters** `sets_concluded` and `sets_concluded_shared`: how often a set of
  rows was concluded in full, and how often a kept conclusion answered.

### Changed

- **Readings of a room cost what its rows cost** (CIRISServer#1121). Every
  question about a room concluded its rows again, seven times for one question,
  and worked out its whole list of removals, which hardly anybody reads. A
  conclusion, and the answers read from it, are now kept for exactly the rows they
  were made over: any row, voice or presented fact that changes gives another
  set, so nothing goes stale. Kept in memory only, and bounded. The Kernel no
  longer reads the persons behind the same keys again for every counted change.
  In a room of six, in a debug build, `where does this node stand` falls from
  1,610 ms to about 30, and asking for every mint whom it may go to from 36 s to
  1 to 2 s after a change, and to 50 ms where nothing changed (sqlite; about 200
  on postgres). Measured by CIRISServer with its own code unchanged, on two
  machines, three calls each: in a room of six two people in a call hear each
  other after 2.2 to 7.8 s (37 to 102 s before), and a seventh member is seated
  in about 40 s (about 200 before).
- **Pin:** Kernel 0.12.1. From the Kernel:
  - a person's binding of a key and a room key's in-room binding of it are read
    apart: neither replaces the other;
  - an invitation without a valid end is invalid for good;
  - a community whose founding record leaves a declared duty unheld seats nobody;
  - removing a person from a family takes two voices besides theirs;
  - a members' lift of a takedown on an immediate basis concludes nothing;
  - a contested members' vote leaves the report as it is;
  - bytes are held for a file only where they came under a file row.
  **Limits:** an agent in a family (CC 4.5.13: any member removes its key alone)
  needs the Constitution's act table of rc24, which comes with the next release;
  until then such an act concludes nothing, as before. A private group that loses
  its last moderator cannot elect another yet.

### Fixed

- **A granted key that a room key also binds keeps its grant**: tested now, for
  its builds signed before and after.

## [63.5.0] - 2026-12-24

**Summary.** A person who has stated an age under 18 is not announced to the
network (CIRISPersist#1368). A stolen key's acts after the stated moment fall wherever
they were received first. A chat message no longer travels without its text
because it was asked for too early. A shared trace carries no plain digest of
what a person or the agent wrote, and its body is served to nobody as a file. The
pins move to CIRISVerify 27.0.0 and Kernel 0.11.2.

What a host acts on:
- **Expect `minor_owner_binding_at_federation`** (`MalformedRow`) from
  `Engine::owner_binding_draft`, `submit_owner_binding`, `statement_draft`,
  `voice_held_row`, `voice_draft`, `submit_voice` and `put_edition2_statement`. It tells a person's age: show
  it in the owner's own session only, and log it nowhere another person reads.
- **Ask `Engine::minor_announcements`** at start-up and after the owner states
  an age, and have the owner's key withdraw each `ToWithdraw`.
- **Treat `DisclosureError::Arriving` as "ask again"** (a new variant), never
  as "not held".
- **A score names its consent**: a `capacity:*` row without a grant in
  `refs.also.cites` is refused at the door.
- **Expect `trace_plain_digest_of_written_text`** from the seal for sharing, for
  a trace of an agent older than 3.1.2. The trace stays local; do not retry it.
- **Move CIRISVerify to 27.0.0 in the same step**: one build holds one Verify.
  A statement by a key that no held row links to its `iss` now WAITS for the
  row that links them, where it was refused as `kid_not_of_iss`.
- **Every held statement is proved once more, when it is first read** after the
  update, since the reader of the proofs is a new one; then the proof is kept.
  It costs time once, on a large store.

### Added

- **Trace format 4.1.0** (CC 3.1.5, 3.1.8.1). The agent states where each model
  ran (`LLM_CALL.model_location`), and below `full_traces` what names written
  words is keyed and says so (`hmac:`): digests, call ids, a room's name. A node
  refuses a trace of a format it does not know, whole, so every node that receives
  traces runs this release before an agent writes 4.1.0. 3.2.0 and 4.0.0 are taken
  as before.
- **`Engine::minor_announcements`** (CIRISPersist#1368; CC 5.4.6): the public
  owner bindings of this node that its owner has to take back. Only the owner
  withdraws an owner binding, so the host has the owner's key sign
  `ask::produce::claim_withdraw` of it. Where the public binding is the only one
  the answer is `NeedsPrivateBinding`: the owner signs one at `self` first, so
  nobody loses their node.

### Changed

- **Pins:** CIRISVerify 27.0.0, Kernel 0.11.2 (CC 2.4.1.1, CC 2.7.8). From the
  Kernel: a voice of a key that revoked itself counts, beside the revocation,
  only in an act the reader acknowledged before it held the revocation; a
  revocation that states no moment no longer unmakes what a count had settled;
  and a row a key signed alone stands beside that key's rotation where this node
  held it first.
- **A minor's node is not announced** (`ask::age_guard`; CIRISPersist#1368;
  CC 5.4.6, CC 3.4.13 Q5). A node that holds a standing `age_self_declared` row
  placing a person in a minor band drafts and voices no owner binding of that
  person at `federation`, `species` or `biosphere`, whoever signed the other
  half. One it holds is kept and served to the person's own nodes alone. 61.x
  refused it; the check was lost at 62.0.0. No age stated is no refusal. Any
  standing minor statement counts, whatever was stated after it. The refusal
  tells an age, so the doors that take a statement (`submit_owner_binding`,
  `submit_voice`, `put_edition2_statement`) give it only over one whose signer
  is proven and that this node does not hold yet.
  **Limits:** a node that holds no such row counts the binding as any other, for
  the age stays at `self`. An age stated by a device this node cannot place with
  its person yet, or whose withdrawal it cannot read yet, does not count until
  it can. A witness's `age_assurance` row is not read yet. The
  owner keeps the node: the rule that such a binding counts for nothing (CC 3.2)
  is not applied yet.

- **A trace body whose signature does not verify is not stored first**
  (CIRISPersist#1302). A body of up to 64 MiB was stored before the row's
  signature was checked. The bytes now go in first only where the signature
  verifies under a key of its issuer; any other row is judged first. A refused
  row takes back the bytes it brought, never bytes this node held before it nor
  those another held row states. **Limit:** a row whose signer's key this node
  does not hold yet is not refused: it waits, and its body is stored with it, so
  a sender nobody knows can still make a node write one. #1302 stays open for it.
- **A score of another signer is asked for its consent** (CIRISPersist#1373;
  CC 3.4.5). A `capacity:*` row that names no grant in `refs.also.cites`, or
  whose signer is its subject, is refused at the door (`MalformedRow`,
  `edition2_payload_invalid`), whoever signed it. Since 62.0.0 only this node's
  own producer asked. **Limits:** a row stored before this release stays, and the
  door does not ask whether the grant named is held and live: that is a reading,
  and it is still owed.
- **Whoever holds a revoked key can no longer date an act back** (Kernel
  0.10.1; CC 2.4.1.1 "An end is a cut"). Where a key revokes itself and states
  `revoked_after`, a takedown, a resignation or an owner binding it signed was
  taken on its own date alone. Now such an act stands where it is dated before
  the moment AND the revocation has it in its past or this node held it before
  the revocation. An act dated later falls, whoever received it first. A
  producer of such a revocation names in `KeyRevocation::cites` the acts that
  are to stand: for one it does not name, two nodes may answer differently for
  good. No producer in Persist signs such a revocation by itself.
  A voice in a count follows the Kernel's rule of 0.11.1 (CIRISKernel#160; see
  the pins above).
- **A trace carries no plain digest of written text when it is shared** (CC
  3.1.5; found by CIRISAgent). At `detailed` a trace of format 4.0.0 or earlier
  could carry the plain SHA-256 of a person's message, of the agent's reply or of
  the whole call. A short text is found from its digest by guessing. Below
  `full_traces` the seal for sharing now refuses such a trace
  (`trace_plain_digest_of_written_text`, naming the member) and it stays local. A
  digest of a published text (an instruction, a schema, the accord, the agent's
  template, an amendment) stays. CIRISAgent 3.1.2 writes none of the refused ones.
  In format 4.1.0 a value without the `hmac:` mark is refused the same way, a call
  id and a room's name included, and so is the key (`digest_key`).
  **Limit:** `audit_entry_hash` is a digest of an entry of the agent's log, which
  can hold words. From CIRISAgent 3.1.2 each entry holds a random value no trace
  states, so its hash tells nothing; for a trace of an older agent it can confirm
  a guess.
- **A withdrawal of a founding record ends no seat** (CC 4.5.13; found with
  CIRISKernel). In a room one person founded, a counted `withdraws` over the
  founding record, signed by a majority, removed the founder from the room, though
  a removal says what it is and this row does not. It is no end of a seat now, over
  a room's record and over the first record of a person's or a room voice's key
  list. A room with several founders was never emptied by one. The way back from a
  conferred duty is unchanged.
- **Objections do not lift a takedown on an immediate basis** (CC 4.5.3, CC
  4.5.13): `ask::moderation::act_standing` could answer `Lifted` for one. It
  answers the new `Standing::NoLift`; the objections are still listed. The bytes
  were refused before, too: only the answer was wrong.
- **A trace's body and a message's words are no file** (CC 3.1.3; found by
  CIRISServer). They stand on the blob plane at digests that other rows state in
  public. A member of a common room who posted a file row naming one was served
  the bytes by the node that held them. `ask::blobs::may_offer_blob` and `may_serve` now
  refuse bytes that came for no file, a trace's body held before this release
  included. What came for a file is served as before. **Limit:** the words of a
  message in a public room, held before this release, are not covered.
  Nor does the withdrawal of such a file row delete a message's words any more
  (for words kept from this release on; a trace's body was safe before).
- **Erasing an agent's traces takes their bodies too**
  (`Engine::delete_traces_for_agent_id_hash`). It cleared the tables and left the
  body of each shared trace in the store. The signed rows stay, and a trace that
  is handed in again is stored again.
- **A node in a private room keeps its owner** (CC 3.2; found by CIRISServer).
  A member's room key owns the node inside one room, by a second owner binding of
  the same node. Several readings took it for a rival of the person's own binding,
  found two owners, and so none, as soon as the node was in one private room: a
  refusal or a setting signed by the owner did not count, a row of a refused
  person's node waited in place of being refused, and a consent or a trace could
  name no binding. The room's binding is set aside now in all of them, as it was
  in the reading of who may receive a row. A refusal the node signs itself was
  not affected. `ask::hello::owner_binding_set` hands out no room's binding.
- **A disclosure set that is being kept is waited for** (CC 2.6.1.10; found by
  Edge). A statement is held first and its set (a message's text) kept after it.
  A peer that asked in between was sent the statement bare, or with part of its
  set, and passed it on so: the text then came minutes later, with the late
  reader. `Engine::statement_for_peer`, `statement_for_peer_by_statement` and
  `fetch_disclosures` now wait for a set this node is keeping, at most ten
  seconds beside the steps of that row they may run themselves, then answer `DisclosureError::Arriving`; `disclosures_wanted_since`
  leaves such a row out of the page. A row whose signer this node cannot prove
  yet is still carried without its set. A statement that waits for its signer's
  key and came without its set first no longer keeps out the copy that brings
  it. This holds between the views of one `Engine`, not between two opened on
  one store. **Limits:** a `self` or `family` row's sealed set that is being kept
  can still answer `NotHeld`, and (CIRISPersist#1374) a node that stops
  between the two holds the row without its set, and gets it from a peer that
  has it; an author whose message no peer has yet loses the text.
- The row loader knows when each voice of a row was first held
  (`FederationDirectory::edition2_first_held_each`). It knew it only for a row
  of one voice.

### Tests

- **CI runs every test file it compiles** (CIRISPersist#1322). Three files and
  the postgres half of many more needed `postgres` and `test-anchor` together,
  which no job enabled: 85 places were compiled and never run. The `test-anchor`
  job has a second step for them, and `scripts/ci_feature_matrix.py check` fails
  on a `cfg` in `tests/` that no job satisfies.

## [63.4.2] - 2026-12-23

**Summary.** A message sent after a restart arrives sooner in a long chat
(found and measured by CIRISServer). No store migration and no change to the
API: a host changes the pin and nothing else.

### Fixed

- **A walk over a chat reads the room once, not once for each message.** After
  a restart two nodes ask, for each row they hold, whether the other may have
  it (`ask::audience`, `may_receive_in`). For a row that names a room, the
  room's members were read again each time. In a chat of 500 messages that
  delayed a new message by 15 to 20 seconds, and the delay grew with the chat.
  A room is now read once for each `AudienceContext`, which lasts until the
  next change to the held statements. A room read with rows left out, because
  their past is not all held, is still read for each row: a removal among them
  can come to count with no such change.

## [63.4.1] - 2026-12-23

**Summary.** Two fixes. On a system with no writable folder for temporary
files, such as a container with a read-only root, a full store did not open
after the update to 63.4.0 (found by CIRISServer). And one very large number in
a trace made Persist panic (CIRISPersist#1363).

**Upgrade.** From 63.3 and earlier, take this release and not 63.4.0. No
migration of its own: the store ends at V317, as with 63.4.0, and a store that
63.4.0 has opened stays as it is. No change to the API: a host changes the pin
and nothing else.

### Fixed

- **A full store opens on a system with no folder for temporary files.** SQLite
  writes a temporary file for a large statement, to build an index and for a
  VACUUM. Where none of the folders it looks in can be written, and `TMPDIR`
  names none, migration V316 ended with `disk I/O error`, the process stopped, and so
  did every start after it. Where the system has no such folder, SQLite now
  uses the store's own.
- **The upgrade goes on where it was stopped.** V316 marked every row without
  an address in one transaction, so an app closed during the update began
  again from nothing. The addresses are now written before V316 runs, 100 rows
  to a transaction, and V316 finds almost none to mark. V316 itself is
  unchanged. A kill loses at most one batch. The first open of a store of
  17,100 rows (166 MB) writes about 450 MB, where it wrote 2.4 GB.
- **An integer too large for a 64-bit float is answered, not a panic**
  (CIRISPersist#1363). A trace that declares a vendored format is checked
  against that format's schema while its batch is parsed, before any signature
  is checked. The schema library was built without its `arbitrary-precision`
  feature while `serde_json` keeps every number as written, so an integer of
  more than 309 digits in a member typed as an integer ended the task that
  parsed it. Anyone who could send a node a batch could do that, with no key.
  By reading, every version with the format gate (56.0.0 on) is affected. The library now
  reads such a number, and the trace is judged as any other.
- The doc of `ask::seats::owner_reading` said that a binding held in one voice
  waits. Since 63.4.0 it is left out, and a node with nothing else has no
  owner.
- A test that counts loaded rows counted those of other tests where one
  process runs them side by side (the macOS leg). It has its own file.

## [63.4.0] - 2026-12-22

**Summary.** A build's manifest blob now travels with its row
(CIRISServer#1074; CC 3.1.2.1, CC 3.1.3.3). A build manifest row names its
blob to the blob gates, the two manifest doors sign the node's own custody
receipt, and a receipt for a manifest's blob is served to the peers its row
reaches. Two listings say which held manifest rows have their blob here and
which do not. The accord set hands on the voices of a later trust-root bundle
held short of its count (CC 3.3.4). An owner binding waiting on a voice is
listed for the key it waits on. Rules about blobs, receipts and build verdicts
are tightened. The tag run registers no release until it is ported to the
nodes' edition-2 rows. The pins move to CIRISVerify 26.1.0 and Kernel 0.9.0,
and the Kernel now decides whether a manifest stands.

A node that refuses a peer shows it no address and takes no request from it
(CC 3.4, CC 5.4.6). Ending a contact reaches the contact: the withdrawal of
an addressed row carries its addressee, and `Engine::contact_ends` lists the
contacts a person ended (CC 2.4.1.1, CC 2.6.8). A counted room row names the
resignations held for the room (CC 3.3.4).

Security fixes, each described under "Changed":
- a row signed by a stranger could make a node's key, or who owns it, wait for
  good, and with it every route to the node;
- a member of one room could draw a file of another room from a node in both;
- a key that had revoked itself could still grant access to content;
- one holder's withdrawal, or one from an outdated trust root, is no longer
  read as ending a grant, and a majority's ends every build under it;
- a new room member could be listed for an epoch key a removal had closed.

A moderator's flag hides an item at once, and removing a phone no longer cuts
off the people it had granted access to.

A node with many strangers' records, or many messages, answers its lists
sooner and does not prove every stored row again after each start (see "Reads
that grew with the store" under "Changed").

**Upgrade.** Two store migrations on both stores. V316 is a small table, and
one read of every stored row that has no address, at the first open. V317 is
an index and a small table. The first run after the upgrade still proves each
stored row once, as it is first read; later starts do not. An older
Persist does not open the store afterwards. Breaking for struct literals:
`AccordSet` has `pending` and `pending_not_included`, `BuildEntry`,
`TreeEntry` and `ApprovalEntry` have `verdict`, and `PRow` has `grant`. `Engine::pending_for` and
`Engine::accord_history` answer `AskError::UndecidedAt` naming a row, where
they answered `Undecided`, when the node's root reader waits on that row. A
host that stored manifest blobs
before 63.4.0 walks `Engine::build_blobs_held()` once and calls
`Engine::sign_manifest_receipt(row)` for each, so those blobs get the
receipt a peer needs before it takes them. A release made from this version
on is verified with `VERIFY_NOT_REGISTERED=1 scripts/verify_release.sh`
(see "The tag run registers nothing" below).

What a host acts on:
- **Ask again for a node when the second voice of its owner binding arrives.**
  Until then what depends on its owner is "no", not "wait".
- **Grant an epoch key from `ask::key_grants::grantable`**, never from
  `unreached`, and mint the next epoch after a removal with that removal in
  each grant's past (`ask::seats::room_removals`).
- **Pass `put_file_bytes` the row the bytes were pulled for.** A blob is
  offered for that row's audience. Expect `custody_not_for_audience` (a wait),
  and the refusal `row_withdrawn` for bytes that arrive after a withdrawal.
- **Show a page through `ask::moderation::items_view`**, with the reader's
  room key as the viewer in a private room; treat `Undecided` as hidden.
- **Ask `ask::seats::counted_cites` for every room**, before each counted
  widening, removal or roster version, and pass its answer as
  `VoiceEntries::Cite`. It answered nothing for a room that lists persons
  directly; it now names the room's resignations there too. A row drafted
  with `VoiceEntries::NoneCited` while a resignation is held still counts
  the member who resigned.
- **End a contact with `ask::produce::claim_withdraw`** of each live binding
  addressed to it. The withdrawal now reaches the contact's nodes.
  `Engine::contact_ends` lists the ends for the host's own contact list.
- **`ask::produce::revoke_owner_binding` takes no `revoked_after`**: pass
  `None`. A `Some` is refused with `InvalidArgument`.

**Withdrawing a build row deletes its blob** at every node but the
signer's (CC 3.1.2.1: a build manifest's bytes go with its words). A node
deletes the blob when it admits the withdrawal, and its withdrawal sweep (at
start-up and daily) deletes bytes that reach a byte door afterwards. A node
that had signed `here` for the blob signs its `none` once the blob is gone
(CC 3.1.3.3). The receive gate answers `withdrawn` for the blob from then
on, which is final, so a host that asks the gate before a pull takes none.
For a build that is outdated and not bad, sign a `supersedes`, not a
withdrawal.

### Added

- **A build manifest row names its blob** (`ask::blobs::file_row_of`;
  CC 3.1.2.1). A held `provenance:build_manifest:{target}` row at
  `federation` goes to the blob gates at the digest of its `manifest_hash`,
  as a file-tree manifest row already did, and both now go under their own
  family (see "What serves a blob" below). So `may_receive_blob`, `may_offer` and the
  custody reads answer for a build's manifest. Whether the manifest STANDS is not read there: a row that reads
  names its blob. A manifest row is stored under its blob's digest, so the
  gates find the rows naming a digest in one read; a row stored before
  63.4.0 is given its address at the first open.
- **The manifest doors sign the node's own receipt** (CC 3.1.3.3).
  `Engine::put_build_manifest_bytes` and `Engine::put_file_tree_bytes` sign
  this node's `here` for the manifest row once the bytes are kept, and keep
  it through the statement door. A peer takes a blob from a node only on
  that node's `here`, and the receipt replicates as a row does. The general
  byte door (`Engine::put_file_bytes`) signs nothing, as before.
- **`Engine::sign_manifest_receipt(row)`** signs that receipt for one
  manifest row, or says why it did not: `ManifestReceipt::Signed(id)`,
  `InForce` (a `here` of this node already stands), `BytesNotHeld` (no blob
  at the row's digest, or the bytes held there are not this row's manifest),
  `NoManifestRow`, `NoSigner`. The draft is
  `ask::produce::manifest_custody_ack`.
- **A receipt for a manifest's blob reaches its row's audience**
  (`ask::audience`). A custody receipt follows a held row that names its
  digest. A build manifest row and a file-tree manifest row now count as
  such a row, for a receipt placed at `federation`.
- **Two listings of held manifest rows** (`Engine::build_blobs_missing`,
  `Engine::build_blobs_held`; `ask::blobs::manifest_blobs_missing`,
  `manifest_blobs_held`). Each `ManifestBlobRow` gives the row, its family
  and kind, the digest and size it states, and its project, version and
  target. They are listings only. Neither says a manifest stands, that a
  node owes a blob, or that a pull would be allowed: the blob gates answer
  each pull.
- **The longest tree blob the store keeps has a name**
  (`ask::file_trees::FILE_MANIFEST_STORE_MAX_BYTES`, 1 MiB today). It is the
  store's capacity, not a rule about the blob. `Engine::put_file_tree_bytes`
  refuses a longer blob with `BlobError::InlineSizeExceeded`; a host reads
  the constant to refuse it at its own door with a capacity reason.
- **Pending trust-root bundles in the accord set** (`ask::accord::accord_set`;
  CC 3.3.4, CC 2.6.1.11). `AccordSet.pending` holds each later bundle this
  node keeps short of its count, in the order `held_successors` lists them,
  as a `PendingBundle { object, statements, cites_beyond_items }`:
  every voice kept for it, by statement id, and the rows it cites that the
  set does not carry. Pending bundles come after everything that counts and
  share the caller's bounds with it. A bundle goes whole or not at all; one
  that does not fit is named in `pending_not_included` and the next is
  tried. Where the counted set was cut short, nothing is pending.
  **Limit:** the read serves no row because a pending bundle cites it, and
  the door keeps no named row of a bundle it holds short. So a pending
  bundle that cites a row no counted bundle cites (a new holder's or seat's
  record, a new binding) is kept by a receiver only where the offer carries
  that row or the receiver already holds it.
- **An owner binding waiting on a voice is listed** (`Engine::pending_for`,
  `Engine::owner_bindings_pending_for`; `ask::pending`). 63.3.0 had the kind
  `PendingKind::OwnerBinding` and no read that reached it. A held owner
  binding that lacks the proven voice of its node or of its owner is now
  listed for the key whose voice it waits on: the bound node where the owner
  has signed, the owner where the node has, both where neither has.
  `voices_held` are the parties whose proven voice is held, so a statement
  in a party's name that its key did not sign is no voice, and neither is a
  voice of any other key (a member of the affiliation the binding names).
  `owner_bindings_pending_for` is that part alone: it reads no bundle and no
  holder, so it needs no reader. A row listed for a key says a binding
  naming it is held, never that the key agreed to it.
- **A node that refuses a peer shows it no address**
  (`ask::reads::may_show_address`; CC 5.4.6: "A yes also ends when its
  giver's node refuses the peer (CC 3.4), and the link returns to its
  forwarder"). The refusal is read ahead of every ground: where the node
  refuses the peer (the peer, a device of theirs or a node they own) the
  answer is `No`, whatever the node's person addressed. Where the refusal
  cannot be told yet the answer is `Waiting` naming its rows, never `Yes`.
  Lifting the refusal gives the grounds their answer back.
- **A refused peer's request is not taken** (`ask::refusal_door`; CC 3.4).
  From a refused peer, a row that names the node's person in `for_key_id`
  (the node's key, its one live owner, or a key of that owner's person) is
  taken only where it ends something the node holds, or is the peer's key
  record or device-list row. Every other such row is a request, and it is
  not taken, whatever a held row names. A row of a room both are in is still
  taken. A row that ends something held is read first, so an ending is
  taken whatever key it is addressed to.
- **The withdrawal of an addressed row carries its addressee**
  (`ask::produce::claim_withdraw`; CC 2.1, CC 2.4.1.1, CC 2.6.8: "The
  withdrawal carries the binding's `for_key_id`, since a withdrawal reaches
  its target's audience"). A withdrawal copies its target's `for_key_id`
  beside its `cohort_scope` where the target is addressed: it states `self`,
  names one recipient, and its family's placement admits `addressed` (an
  owner binding, an occurrence or its revocation, a census share). The
  withdrawal is then placed as its target was, at the signer's own `self`
  and at that recipient, and any other node refuses it
  `federation_addressed_not_recipient`. So a contact's node learns that the
  binding addressed to it was withdrawn, and reads the contact as ended.
  The withdrawal of any other row carries no `for_key_id`, as before.
- **`Engine::contact_ends(person)`** (`ask::person::contact_ends`; CC 2.6.8,
  CC 2.4.1.1). The contacts a person ended, and when: each binding of a node
  the person owns that was addressed to a contact and that its owner ended,
  by a withdrawal or by the owner's revocation, as a
  `ContactEnd { contact, node, binding, ended_by, how, at_ms }`.
  `ContactEnds::latest()` gives the latest end per contact, which a host
  compares with the instant it accepted the contact. Rows a reading waits on
  are in `waiting`: a missing row is never "no end". Ends are read at the
  instant each states, until the Kernel carries the reading by the rows'
  past itself.
- **A counted room row names the room's resignations**
  (`ask::seats::counted_cites`; CC 3.3.4: "A counted widening, removal or
  roster version names in `refs.also.cites` every resignation its signers
  hold. From that row on, the resigner is out of the members that are
  counted"). `CountedCites.cites` now also holds each resignation of the
  room that concluded and that the row's heads do not have in their past,
  in every room; `left_out` also holds a resignation that is held and
  cannot be read yet. A resignation is therefore named by the first counted
  row drafted after it, and by no later one. A resignation that ends no
  stay is not named. `ask::seats::restart_pending` names them as well.
- **Evidence** (`evidence/cc_impl.tsv`): fifteen rows for seven of the
  Constitution's claims, at its decimals: CLM-refused-peer (3.4),
  CLM-charter-suites (2.6.1.13), CLM-study-rows (3.1.12),
  CLM-federation-short-served (3.3.4), CLM-moderator-withhold (4.5.13),
  CLM-attach-gate (3.2), CLM-attach-unlabelled (3.2).

### Changed

- **Reads that grew with the store.** The answers are the same; what they
  read is less.
  - A statement proven to be a voice of its issuer is written down
    (`local_voice_proofs`, V317) and is not proven again after a start. A
    proof is kept under the rules it was run by (`ask::voice_gate::PROOF_RULES`,
    which names the CIRISVerify release), so another release proves each row
    once more. A statement that is not proven is never written down. A proof
    was already kept for as long as a process ran, whatever became of the row
    that proved the key; it now also stands after a start. The table is local
    to the node and is not replicated.
  - The trust-root bundles are found by an index, and they and the rows they
    name are not read again while no statement of the store has changed. Before,
    each proof walked every stored row to find them.
  - Whether a row is a withheld small file is answered from its family. Every
    other row was loaded and proven for that question.
  - The votes and window rows of a room are found from those rows up, where the
    store holds few of them. Before, everything a member had ever written, in
    every room, was walked for each room.
  - `Engine::disclosures_wanted_since` loads only a row that commits to a
    blind digest. Before, it loaded and proved every row it passed.
  - `Engine::lists_missing_here` loads no stranger's row to find that the
    stranger gave this node nothing. It still looks once at each key that
    names itself a person's device.
- **The Kernel decides whether a manifest row stands**
  (`ask::manifest_standing`; `Engine::build_standing`, `builds_of`,
  `file_tree_standing`, `file_trees_of`, `approval_standing`; CC 3.1.2.1,
  CC 4.2.1). Persist presents the held rows and each blob's raw facts to
  `manifest::stands_held`; Verify reads the rows and decodes the blobs. Each
  entry has a new `verdict` (`ManifestVerdict`: `Stands`,
  `Refused { row, token, other }`, `Waits`, `Undecided`), and
  `standing.stands` is that verdict with the blob compared, so a row whose
  blob is not held here is still not reported as standing. What reads
  differently:
  - the grant judged is the one the row's own acceptance answers; no other
    grant of the signer is tried;
  - a withdrawal of the grant that acts from a bundle older than the grant's
    ends nothing. Before, it was counted at whatever bundle it named;
  - a grant whose count is not met at the node's root reads as waiting.

  A reading as of a registration (`build_standing_in` with a past) is still
  Verify's, and its `verdict` is `None`. A struct literal of an entry needs
  the new field.
- **An owner binding held in one voice is no binding in force**
  (`ask::seats`, every owner reading; CC 3.2: it "counts toward ownership only
  when the node's own key cosigned it"). A node with nothing else reads as
  having no owner, and nothing waits. Since 62.6.1 (CIRISPersist#1327) such a
  binding made the reading wait where no other binding of the node concluded,
  so one signed row by a stranger could stall a node's own root reader and
  everything behind it. `Engine::owner_bindings_pending_for` still lists it.
  **A host asks again for a node when the second voice of its binding
  arrives**: until then answers that depend on its owner are "no", not "wait".
- **A key that ended itself signs no key grant** (`ask::key_grants`, now the
  Kernel's `key_grant::concludes`; CC 2.4.1.1, CC 3.3.2). Before, a device
  that had revoked its own key could still sign a `key_grant:*` row that
  concluded, by naming its roster heads from before the revocation. Now a
  grant concludes only where a key that signed it still counts on the row by
  the Kernel's end rule; otherwise it is held and concludes nothing
  (`key_grant_signer_not_sealer`). What this does to earlier grants:
  - a revocation with no `revoked_after` voids every grant the key signed;
  - one that states `revoked_after` keeps the grants it names under its cites
    that are dated before it. State both when a device retires honestly;
  - removing a device from a person's list is not the key's own end: what the
    device granted while it was listed stands. Before, such a grant stopped
    concluding unless the removal had it in its past, so removing a lost phone
    could cut off the people it had granted to.
- **Only a key's own rows say how it stands** (`ask::route_read::key_state_of`,
  the route reads and the composite check behind it; CC 2.4.1.1: a revocation
  by any other key "revokes nothing: it concludes nothing"). The key's state
  was read over every `key:revocation` about it, whoever signed it, and over
  every row those name. One such row naming a digest nobody holds made the
  key's state wait for good, and with it every route to that node. Found by
  CIRISServer.
- **A removal closes the newest epoch key** (`Engine::owed_by`,
  `ask::key_grants::{mint_is_open, grantable}`; CC 4.4.3.16, CC 4.4.3.22). The
  owed list took a minter's highest epoch as current, also after a removal and
  before the next mint, so it could list a closed epoch to a new member. It now
  asks the Kernel whether the mint covers the room's removals. `grantable` is
  the list to grant an epoch from; `unreached` says only who lacks it.
- **A moderator's flag hides the item** (`ask::moderation::items_view`;
  CC 4.5.13, "A moderator's withhold"; CIRISServer#911). For a page of items
  and one reader it answers, per item, `Shown`, `ShownByChoice`,
  `Held { flags, classes }` or `Undecided { rows }`. A `content_class:{class}`
  flag whose signer holds `moderate` at the head it names hides the item from
  everyone until its signer withdraws it. The members may lift it; the item
  then stays behind the interstitial, and a reader's own `view_consent` opens
  it for that reader alone. `act_standing` answers for such a flag too.
- **A blob is offered for the audience it was received for**
  (`ask::blobs::may_offer_blob`, `Engine::put_file_bytes` and the two manifest
  doors; migration V316; CC 3.1.3.3). Before, a row naming a digest was enough:
  a member of one room could post a row naming a file of another room and draw
  the bytes from any node in both. Now each byte door records the row the
  bytes came under (`local_blob_received`, local to the node, gone with the
  blob), and the Kernel offers a blob for a row only where a recorded row's
  audience contains it, or the same person signed both. The new wait is
  `custody_not_for_audience`. A blob held before the upgrade has no record and
  is offered only where every held row naming it allows the peer; putting its
  bytes again under a row records it.
- **A file row that cannot be read yet keeps no bytes** (CC 3.1.3.3). It kept
  a blob another row's withdrawal cut. The bytes are fetched again once the
  row reads.
- **An address read is its own answer** (V316). Rows with no address were
  read again for every digest asked in their family, with their signatures.
  At the first open after the upgrade each such row is read once and given its
  address, or `none`.
- **A recovery key signs no row in any reading that hands Verify the keys**
  (CC 2.6.1.7): the commitments of the counted trust-root bundles are held in
  Verify's key directory. The statement door refused such a signer already.
- **Pins:** CIRISVerify 26.1.0, Kernel 0.9.0.
- **What serves a blob** (CC 2.6.1.4, CC 3.1.2.1): the bytes of a blob are served
  under the own family and audience of the row that cites it, for a row of
  `file:{version}`, `provenance:build_manifest:{target}`,
  `provenance:file_manifest:{target}` or `agent_files:build:{target}`. A
  `custody:{kind}` row is never a route to bytes. At 0.8.3 only a file
  row's bytes were served, and Persist presented a manifest row to the blob
  gates as a file row; that presentation is gone. Persist presents no
  `agent_files:build:{target}` row to the blob gates.
- **A read through the node's root reader names the row it waits on**
  (`ask::root::RootError::waited_row`). `Engine::pending_for` and
  `Engine::accord_history` answer `UndecidedAt` with the least row the
  reader waits on, and `Undecided` where it names none.
- **Cited rows can only lower a build verdict** (`ask::builds`; CC 3.1.2.1).
  A build row that does not stand before the rows it cites are read does not
  stand after.
- **A held manifest row keeps the blob at its digest** where the bytes held
  there are that row's manifest (`ask::blobs`; CC 3.1.3.4). The check is the
  one both manifest doors keep bytes by: length, SHA-256, decoding, and the
  project, version and target the row names.
- **The file-tree cache ends the node's receipt before it takes a blob**
  (`Engine::evict_file_tree_cache`; CC 3.1.3.3). Where this node's own
  `here` for the blob is in force, the node first signs its `none` for the
  same row and keeps it through the statement door. A blob whose receipt
  cannot be ended stays. The cache also takes no bytes that a held file row
  or a trace row names: those are not only a cached manifest. And it
  unlists a blob only where the store no longer holds it, so a blob kept
  again while a pass was taking it stays in the cache's reach.
- **A node ends its own receipt for a manifest blob it has cut** (the
  statement door, `Engine::withdrawal_sweep`; CC 3.1.3.3). Where a
  withdrawal's cut has taken a manifest's blob and this node's own `here`
  for it is in force, the node signs its `none` for the same row and keeps
  it through the statement door. A holder ends its own report; another
  key's withdrawal of the row does not end it. A node that keeps the bytes
  (the signer's own copy, or bytes another kept row names) signs nothing. A
  `none` that could not be signed is logged and counted under `failed` by
  `Engine::withdrawal_sweep`, and every sweep asks again.
- **The byte doors keep nothing for a withdrawn row**
  (`Engine::put_file_bytes`, `put_build_manifest_bytes`,
  `put_file_tree_bytes`; CC 2.4.1.1). Bytes that arrive after the row's
  withdrawal were kept until the next withdrawal sweep, and a manifest door
  signed a `here` for them. Now the withdrawal's cut is asked again once the
  bytes are stored: where it takes them, the door refuses with
  `PurgeRefused` and the token `row_withdrawn`. The signer's own copy, and
  bytes another kept row names, stay.
- **A node stamps its receipts for a manifest's blob in order**
  (`Engine::sign_manifest_receipt`, `Engine::evict_file_tree_cache`;
  CC 3.1.3.3). A receipt the node signs is stamped at the host clock, or one
  millisecond after its latest receipt for that blob where that is later. A
  key's receipts for a blob are read in the order of their stamps, so the
  node's `none` ends its `here`, and a later `here` is in force, also where
  the node's clock has gone back in between. The statement door refuses a
  stamp more than its tolerance ahead of the clock (300 s; CC 2.6.7). Across
  a longer step back the node signs no receipt until its clock has caught
  up: an eviction pass leaves the blob, and `sign_manifest_receipt` answers
  the door's refusal.
- **A manifest row's kind is read from its family** (`ask::blobs`). A row is
  a build manifest row or a file-tree manifest row by its family, and
  carries that family's descriptor (`build`, `tree`). A member named for the
  other family does not move it.
- **A custody receipt follows the row at its own placement**
  (`ask::audience`). Where several held rows name a receipt's digest, the
  row read is one that states the receipt's own placement and concludes;
  failing that one that states its placement, then one that concludes.
  Among equals a file row is read before a manifest row, then the lowest
  row id. The choice is the same on both backends.
- **The tag run registers nothing.** The registry's names now reach the
  federation's nodes, which hold a build as a signed edition-2 row with its
  manifest blob. The tag job's register, round-trip and after-publish steps
  spoke the earlier routes, so no run performs them, and the job summary
  says the release was not registered. `scripts/bits_changed.sh` check 3 no
  longer reports `ok` where the previous release has no registered row: it
  prints `warn  3 ... NOTHING COMPARED` and its last line reads
  `BITS NOT COMPARED`. `scripts/verify_release.sh` takes
  `VERIFY_NOT_REGISTERED=1`, which leaves the registered-row check out and
  says so in its last line; without it a release with no registered row
  fails that check, as before. `reregister-manifests.yml` speaks the same
  earlier routes: its `repost` mode stops at its first step and signs
  nothing, and its `check` mode reads only. `docs/RELEASE.md` has the
  procedure.
- **A contact ends with its binding, for the whole person**
  (`ask::owed::owed_by`, `Engine::owed_by`; CC 2.6.8: "Withdrawing the
  binding ends the contact on every node of the signer's self"). A
  withdrawal of a binding addressed to a contact ends the contact as the
  owner's revocation does. The end is the person's: a contact whose latest
  end, on any node the person owns, is after the instant the caller
  accepted it is owed no binding on any of the person's nodes. A contact
  accepted at or after its latest end is a fresh contact and is owed as
  before. Other contacts are not touched.
- **An owner's revocation of a binding carries no `revoked_after`**
  (`ask::produce::revoke_owner_binding`; CC 2.4.1.1: "Only the key's own
  revocation ends its liveness, and only it carries `revoked_after`"). A
  `Some` is refused with `InvalidArgument`.
- **A composer may state `for_key_id`** where it withdraws or recants an
  addressed row (`federation::edition2::payloads`). The payload check every
  producer runs before it signs admits the member on a `withdraws` or
  `recants` of a family whose placement admits `addressed`, at
  `cohort_scope: self`, as an identity reference; on a composer of any other
  family, or at another placement, it is refused as before. The families
  are `payloads::ADDRESSED_FAMILIES`, held equal to the Kernel's placement
  table by a test; an `mls:welcome` names its recipient in `sub` and is not
  among them.
- **One test has a longer time limit** (`.config/nextest.toml`): the
  four-worlds case of `tests/grant_standing.rs` on postgres, which passes
  alone and ran past the default limit beside the full suite.
- **Documentation.** `Engine::register_self_federation_key`: the record
  covers instants from the host clock at the call, so a row the key signs
  for an earlier instant is held (`waits_on_key`) until a record covers it.
  `ask::seats::node_member`: `Through` reads only an owner binding placed in
  the room (CC 3.1.3.2), and the read is a listing, not the owner reading.

### Tests

On sqlite and postgres: `tests/build_blob_flow.rs` (the gates read a build
row; a build blob moves across three stores; a node that cut a withdrawn
build's blob signs its `none`, and a peer holding that `none` takes from it
no more; the listings; a blob a held manifest row names is kept),
`tests/tree_cache_evict.rs` (an eviction ends
the node's own receipt; the node's receipts stay in order across a clock
that went back, and none is signed that the door would refuse; a blob a
file row names is not evicted),
`tests/custody_receipts.rs` (a receipt follows the row at its own
placement), `tests/held_successors.rs` (pending bundles, their bounds, the
four-voices-per-key limit, voices that cannot count; a short bundle is
listed for the holders who may still voice it), `tests/ask_pending.rs` (an
owner binding is listed for the key whose voice it waits on, with either
voice held first; a statement another key signed in a party's name is no
voice), `tests/accord_history.rs` (a confirmation with one voice is listed
for the other holders), `tests/root_edge_gate.rs` (an acceptance edge that
names no head is kept and attaches no root),
`tests/room_of_registered_persons.rs`, and the cited-row case in
`tests/grant_standing.rs`. In the library's own tests, on both stores: the
cache unlists only a blob the store no longer holds
(`tree_cache_listing_tests`). And as pure checks: the stamp of a node's next
receipt, a manifest row's kind by its family, and the parties an owner
binding waits on. `tests/takedown_v62.rs` runs its scenario on a
thread it sizes, as the other scenario files do. CI's `test-anchor` leg runs
sqlite only, so the postgres legs of the files gated on that feature
(`build_blob_flow`, `tree_cache_evict`, `held_successors`, `ask_pending`,
`accord_history`, `root_edge_gate`, `grant_standing`) run on the release
machine.

Also on sqlite and postgres: `tests/contact_removal.rs` (a withdrawal
reaches the contact and its node and no other node; the withdrawal states
the addressee and no other member of the binding; an owner's revocation is
placed as a key row; a listed device's end is the person's; a node that has
not seen the end; an end on one node ends the contact for the person, with
the boundary at the end's own instant), `tests/ask_addressed_occurrence.rs`
(a refusal ends the address yes; a refused peer's request is not taken),
`tests/counted_voice_entries.rs` (a resignation is named by the next counted
row and by no later one, in a room that lists persons and in a private room
where the member comes back under a new room key; without it the resigner
is still counted; a resignation that ends no stay is not named), and
`tests/grant_standing.rs` (a file-tree row under a grant that names a later
bundle stands on a node that accepted nothing and on one that accepted the
first bundle; a grant heard before the bundle it names waits and then
stands; a manifest naming the first bundle stands with a later bundle held
and accepted). As pure checks: the composer rule for `for_key_id` over every
addressed family, and the addressed families against the Kernel's table.

## [63.3.0] - 2026-12-21

**Summary.** Pins move to Kernel 0.8.3 and CIRISVerify v25.2.0. A counted
later trust-root bundle is in force as soon as it is held, and an acceptance
edge attaches only the node's anchored head (CC 3.2 T4a; migration V315
carries the edges a node already holds). The root reading answers the
charter's `suites` in force (CIRISPersist#1353). A node refuses rows from a
peer it refuses, with the Constitution's two exceptions (CC 3.4). Study
records are checked (CC 3.1.12). For Server's accord and moderation work:
what a reader is shown of a reported item, the rows waiting on a voice a
person may give, successor bundles held short of their count, and the accord
history; a root grant or successor bundle short of its count goes to
everyone as pending (CC 3.3.4). A person's contacts are owed the person's
device list by the Kernel's rule, and the model-world harness replays the
Kernel's cases through the door.

**Upgrade.** One store migration, V315 (node-local; it records the
acceptance edges held at upgrade so each keeps the head it names). Breaking
for struct literals and exhaustive patterns: `BundleTerms` has `suites`;
`RootInForce` has `suites`; `GrantReading` has `voices`;
`AudienceContext` has `pending`. A successor bundle carries its
predecessor's suites (`CharterSuites::of_charter(&head.charter.suites)`, or
`None` where the head names none); leaving them out changes the charter.
**Server:** `ceremony_seat::seat_bundle_terms` builds `BundleTerms` field by
field. A room whose founders are all `node` keys is admitted and concludes
nothing, so nobody is seated in it; a fixture founds such a room with a
person's key instead. A refusal of a peer is written as one
`config:refused_peer` row per peer (`ask::moderation::refuse_peer`); the
legacy `refused_peers` set is read and no longer written.

### Added

- **Pending trust-root rows go to everyone** (CC 3.3.4 and 2.6.1.11 at
  rc24 c31dc103). A later trust-root bundle held short of its count is
  placed at the commons as pending, so `may_receive` answers Yes for it to
  any peer, and any holder on any node can add a voice. It places and
  counts nothing until its count is met. A root grant short of its count
  already answered Yes; the tests now witness both.

- **The rows waiting on a voice a person may give** (`ask::pending::pending_for`,
  `Engine::pending_for`; CIRISServer#1050): every held row short of its count
  where one of the keys asked about may still voice it. Each names the row,
  what it is (a root grant with its scope and projects, an accord lifecycle
  row with the halt it names, an owner binding, or a successor trust-root
  bundle with its version), the voices held, how many its count asks for, and
  everyone who may still voice it. A root grant's voices are the Kernel's
  (`Root::grant_voices`): `GrantReading` has a new field, `voices`. The count
  for a grant or a successor bundle is the one the door counts a later bundle
  against (`genesis::root_count_needed`).
- **The successor trust-root bundles held short of their count**
  (`genesis::held_successors`, `Engine::held_successors`; CIRISServer#1052):
  each later bundle whose valid voices the door keeps while it waits for more,
  with its object, version, predecessor, the payload every voice signs, the
  signers held and the number of voices the count asks for (a strict majority
  of the predecessor's live holders, with the floor of two; CC 2.6.1.11).
- **The accord's invocations and lifecycle rows since an instant**
  (`ask::accord::accord_history`, `Engine::accord_history`; CIRISServer#1050):
  every held halt, drill, notify, `confirmed` and `active` row asserted at or
  after the instant, oldest first, each with its kind, signer, the accord root
  it names, whether a held withdrawal of it stands, whether its signer is a
  holder in force, and `in_force_here`: whether it is the halt this node holds
  in force. That last is this node's reading only; a halt's fuse is local to
  the node.
- **What a reader is shown of a reported item** (`ask::moderation::item_view`;
  CIRISServer#911): the report's state, then the Kernel's
  `moderation::held_for` for the reader: shown while the report is open or
  kept, held when it was removed or taken down, and when it is gated, held
  unless the reader's own live `view_consent` names the item (shown by
  choice). Only a gated item reads the reader's consents, so only a gated
  item can wait on the reader's device list. `lifted_item_view` now shares
  the same reading.

- **Study records** (`schema::study`; CIRISStudy's `ciris/study/0`, for
  the four families of the draft entry CC 3.1.12: `study:statement`,
  `study:comparison`, `study:link`, `study:use`).
  - `check_row(dimension, payload)`: the row's own members, which refuse
    the row (CC 3.1.12, `family_payloads_v2.cddl` at CIRISConstitution
    5134916d): a study family's `:v1`, a score of +1 or -1, `spec` and
    `record` (1 to 128 bytes), `evidence_refs` led by a `[-16, digest]`, and
    `refs` naming only `prev`, `further_prev`, `target` and `also.cites`.
    Refusals: `study_row_family`, `study_row_score`, `study_row_record`,
    `study_row_evidence`, `study_row_refs`. The blob is not read, so a study row never waits
    for it.
  - `check_blob(row, blob)` and `check_record(blob)`: a held blob is one
    JSON record that the vendored schema takes
    (`src/schema/study_0.schema.json`: CIRISStudy's schema at 77074cff with
    the six additions of CIRISHolon#513: an owed test, `decided_by`, the
    `replay` ground role, the `sealed_by` form, the `replaces` relation and
    `paper`), that breaks none of its own rules (Study's checker's, by name,
    and the additions'), and that is the blob its row names. A report beside
    the row, never a refusal of it (CC on 3.1.12): `study_record_not_json`,
    `study_record_schema`, `study_record_fails`, `study_blob_not_the_rows`,
    and `study_spec_not_vendored` for a format other than `ciris/study/0`.
  - Every one of 14,801 real records (CIRISStudy's examples and fields,
    CIRISHolon's forward store) is taken. Twenty are vendored in
    `tests/vectors/study`.
  - The door takes study rows once the families are registered: CC publishes
    3.1.12, Verify re-vendors the registry, and the Kernel places the
    families and answers the read of a record's rows.

- **The refusal door** (CC 3.4, "A node's refusal of a peer"). A row whose
  proven signer is a peer the node refuses (the peer, a device of theirs or
  a node they own; never who carried it) is refused at the statement door,
  between the proof and the keep, and nothing of it is kept
  (`refused_peer`; the node's own record, never a verdict on the peer: a
  host does not relay it to the sender). The node still takes every row of
  a room both are in, and the rows it needs to read what it holds: a row a
  held row names; a row that ends something held (a withdrawal, a
  revocation, an eviction, an erasure, a takedown); a key record, a roster
  row or an owner binding of the peer or of a node they own. A row whose
  signer's owner cannot be told yet, while a held binding names the
  refused peer, waits (the retryable unknown-signer answer). A legacy
  `refused_peers` set is read as one refusal of each peer it names while
  its `config:admission` row is in force; where the slot gives no single
  row in force, no set is. No producer writes the set any more:
  `ask::moderation::peer_refusal`, `peer_refusal_update` and
  `peer_readmission` are removed; `refuse_peer` writes one
  `config:refused_peer:v1` row per peer. A file's bytes are kept only for a
  held file row, so bytes every committing row of which is refused are not
  kept.

- **The device list is owed by the Kernel's rule (CC 3.3.6.4).**
  `Engine::list_owed(person, peer)` passed `NoRule` and owed nothing, so a
  contact was handed no device list through persist. It now runs the Kernel's
  `seat::device_list_owed` (`ask::list_owed::list_owed_by_the_kernel`, with
  `ask::seats::device_list_owed`) behind the same gates: the serving node must
  be the person's, the peer must not be the person's own, and the peer must
  be able to receive some row a device signed as the person. The rule is read
  over every row of the person, each with its instant, and every key the list
  ever held. `not_giveable` lists the ids an owed row cites that are not
  owed, such as a private row the peer can never be given.
  `Engine::list_owed_with` still takes another rule.
- **A node's refusal of one peer (CC 3.4).** `ask::moderation::refuse_peer`
  writes a `config:refused_peer:v1` row about the node, signed by the node or
  its live owner, naming one peer. It supersedes nothing: two rows naming one
  peer both stand, and each is lifted only by a withdrawal of that row
  (`claim_withdraw`). The owner may withdraw a row its node signed, and the
  node one its owner signed about it. `refusals_in_force(node)` reads the
  rows that stand, `refused_list(node)` adds the peers of the earlier
  `refused_peers` set while its `config:admission` row is in force, and
  `refused_at(node, signer)` answers whether a signer is refused: it is the
  peer, a device of theirs, or a node they own. It answers `Waiting` where
  that cannot be told yet. `live_config` does not read a refusal row as a
  slot. **No door applies a refusal yet:** this release reads it, and the
  doors follow. The earlier set producers (`peer_refusal`,
  `peer_refusal_update`, `peer_readmission`) still work; a new admission row
  ends every refusal of the earlier set, so write one `refuse_peer` row per
  peer first.
- **The charter's `suites` (CIRISPersist#1353; CC 2.1, CC 2.6.1.13).**
  `BundleTerms::suites: Option<CharterSuites>`, written into `charter`.
  `None` writes no member, so the bundle's bytes are those of a bundle built
  before the member existed. Only `CharterSuites::new` and
  `CharterSuites::of_charter` build one. They refuse an empty set as
  `genesis_bundle_malformed` (led by `genesis_bundle_schema`) and a set that
  names a member twice as `federation_set_semantics_unsorted`. Sets given in
  any order are written in the encoding's set order.
  - `CharterSuites::text_default()` is the suites the text names: the
    composite signature -70100, the key exchanges
    `x25519_mlkem768_aes256_gcm_hkdf_sha256` and
    `xwing_hpke_aes256_gcm_hkdf_sha256`, and SHA-256 -16.
  - The reader returns the member as Verify's `GenesisSuites`, in each
    placement's `charter.suites`; `ceremony` re-exports both types.
  - Verify's reader refuses a recovery that changes `suites` as
    `recovery_changes_other_seat`.
  - `ask::root::RootInForce::suites`: the suites in force, as the Kernel
    reads them (`Root::suites_in_force`): the bundle in force's member, the
    default set where it names none, the suites every tip names where several
    stand. Tested across re-signings (`tests/root_suites.rs`, sqlite and
    postgres): a successor naming no suites, one naming its own, and one
    that leaves the member out again, each taken through the door.
  - Charter members the builder does not carry yet: `transparency_services`,
    `receipt_quorum` and `receipt_cadence_secs` (which stand together or not
    at all), `transparency_members_partial`, and `attach_window_secs`.

### Changed

- **CIRISVerify v25.2.0** (7118d798; all seven CIRISVerify lines move
  together). It re-vendors CC rc24 at 5134916d, which registers the four
  study families (`study:statement`, `study:comparison`, `study:link`,
  `study:use`). No API change Persist uses.

- **Verify v25.1.0** (bfe907d6), all four crates on one tag: the registry
  client cools down per host and never sleeps (every host cooling returns
  `RateLimited` at once). No API change. The persons 0.8.1 mint in
  `tests/vectors/kernel_cases` is byte-identical at this tag.
- **Kernel 0.8.1** (tag `kernel-v0.8.1`, df9998e7). Rule readings; no API
  change.
  - **Every founding record of a key is its genesis head** (CC 2.4.1.1, CC
    3.3.6.4): its first record and each renewal of the same key. A key's
    roster is read at that one head, and none of the records is picked.
    Persist's seat lane now presents every first record of a key as a
    founding, and reads a self and a voice of one key apart; it no longer
    presents one of them and leaves the others undecided. Replayed against
    Verify's mint of the 0.8.1 persons cases (CIRISVerify 1aebd746): every
    `person_at` and `person_keys` answer is the model's.
  - **A key's type is what any held record of it says** (CC 2.6.1.7), in any
    arrival order: a key is a node's where any held record says node, and an
    agent's where any says agent. Persist's own occurrence-revocation door
    reads the type this way: a key with two founding records no longer
    waits there (`genesis_record_rivals` is no longer given).
  - A key that founds a self and is a voice in a room is read as both.
  - The Kernel's answer files are vendored from the tag
    (`tests/vectors/kernel_cases/kernel_persons_0_8_1.json`, 28 cases;
    `tests/vectors/kernel_expected/key_person.json`).
- **Kernel 0.8.0** (tag `kernel-v0.8.0`, de1888aa; from 0.7.14, through
  0.7.16). The rules below are the Kernel's to read, and persist presents
  what they ask for:
  - **A founding stands only where a founder whose signature counts is a
    person** (CC 3.1.3.2 "A node at founding", CC 3.2). Persist tells the
    Kernel which key records are a node's (`SeatRow::node_registration`) and
    hands it every held key record (`CutSpec::held_records`), so a founder's
    type is read from its record wherever that record is held. A person's
    room key is a person founder.
  - **A device added back to a person's list** (CC 3.3.6.4 "A device added
    back"). A row the device signs after its return counts only where it
    names, under `voice`, a head of the list that seats it again. What it
    signed before the removal stays ended. The two vouch readings
    (`Engine::mls_vouch_ends`, `Engine::mls_uncited_key_endings`) ask the
    Kernel per vouch (`seat::key_evicted_at`); `Engine::mls_signer_voice`
    hands a returned device its new place. At a Commit, `mls_vouch_ends` and
    `mls_leaf_vouches` also take the Kernel's own Commit reading
    (`mls::vouches_for_commit`): it reads the return over every held row, so
    a vouch naming the new place counts where the answer that landed the
    return is held but in neither the Commit's past nor the vouch's. A
    Commit not yet placed (`mls_vouch_ends_draft`) and `mls_uncited_key_endings`
    still read the past alone, and wait for a Commit that names that answer.
  - **The suites in force** (CC 2.6.1.13). A genesis bundle's `charter.suites`
    is presented to the Kernel (`RootBundle::suites`). No door asks which
    suites are in force yet.
  - **A counted successor bundle is in force without its own
    acknowledgement** (CC 3.2 T6, CC 2.7.9). A later bundle that is held with
    its predecessor, counted, and extends the node's line is in force for the
    node as soon as it is held: its seats are canonical, a seat it drops is
    not, a seat it re-seats reads at its new placement, and the bootstrap
    hints, the node's own route read and a build's standing follow it. Until
    now a node read the older bundle until it accepted the newer one. An
    acceptance closes what is behind it and admits nothing ahead, so a node
    that accepted the older bundle still reads the newer one. Persist reads
    through the Kernel's reading; the tests that pinned the older reading
    (`bootstrap_hints_follow_acceptance`, `directory_reader_node`,
    `genesis_seat_add_reader`, `route_read_own`, `grant_standing`) now pin
    this one.
- **The anchored-head gate on acceptance edges** (CC 3.2 T4a, T6; V315).
  A `trust:accepts:v1` edge first held on this release attaches only the
  node's anchored head (`reader_anchor`) or a bundle that counts and descends
  from it. An edge naming any other head is held, never refused, and
  concludes nothing; one naming a later bundle not yet held waits and
  attaches once that bundle is held and counted. Edges held when the node is
  upgraded are carried: migration V315 records them in the node-local
  `local_root_edges_carried`, and each keeps attaching the head it names, as
  under the code that admitted it. A store rebuilt from peers holds no such
  record, so its edges are gated. Both the node's own edges and its owner's
  are carried. `Engine::accept_root` now names the anchored bundle, not the
  newest tip, for the anchor's lineage (`BAKED_GENESIS_FAMILY_KEY_ID`), held
  or not: an edge it writes always carries the `attached_head_digest`, and
  waits for the bundle where it is not held. For another lineage it names no
  head. The reader still passes an edge that names no head, written before
  this release.

### Fixed

- **A grant's acceptance and decline reach every peer** (CIRISPersist#1357;
  Kernel 0.8.3, CC 3.1.2.1 at rc24). The owner's acceptance of a root grant
  is placed at the commons, as the grant is, so a serve node is sent it
  (`may_receive` read `Undecided`). Of the `membership` family only an
  acceptance and a decline are placed outside a group; every other stage
  at the commons is refused. The placement reads a row's family by its
  concrete name: a `membership` row's stage is taken from its own
  `dimension`.

- **A pipeline grant of a sub-scope counts** (CIRISPersist#1356; Kernel
  0.8.2). A root grant of `infra:attest:provenance:build_manifest` read
  `grant_count_short` while the bare `infra:attest` conferred: a charter's
  duty now covers its sub-scopes. The grant confers its own scope and never
  its parent or a sibling.

- **A KeyPackage, a Welcome and a leaf vouch name the voice head alone.**
  Since 63.1.0 `Engine::mls_signer_voice` returns the head with the answers
  that place landed through, to pass to the four MLS drafts. Only a Commit's
  shape takes those answers as cites (CC 5.1). A vouch written with them was
  refused at the door (`malformed:refs`); a KeyPackage or a Welcome carried
  more cites than its shape's one, the Commit. This reached a device whose
  place on its person's list landed through another device's answer. The
  three drafts now write the head alone, and a host passes the voice as
  before.

- **`maintain` asks again when a reader blocks the log's truncation
  (CIRISPersist#1319).** After a VACUUM the SQLite log is truncated, and the
  truncation waits only briefly for readers. Under short overlapping reads
  it was sometimes reported `blocked`, leaving the log at the database's
  size until the write door's next retry; on macOS's system SQLite this
  failed the bound's test in 2 of 12 CI runs. `maintain` now asks up to
  four times. A reader that holds a snapshot open still blocks it, and the
  report still says `blocked`.

- **`person_at` at a receipt over several acts.** An `act:ack` that names
  several acts cannot be presented as one crate row, so
  `ask::seats::person_at` at one answered `UndecidedAt`. `person_at` reads
  the asked row for its past alone, so it now reads such a receipt as a row
  of no kind that names each act. This is how the Kernel's vectors present
  the row asked at (the Kernel, 2026-12-18). A reading that counts the
  receipt itself still refuses it.
- **`Engine::list_owed`'s future is `Send`.** `list_owed_with` held a
  `&dyn OwedRule`, which is not `Sync`, across an await, so Edge's
  `#[async_trait]` store port could not await the door (E0277). The door is
  now generic over the rule (`R: OwedRule + ?Sized`), so the future is `Send`
  wherever the rule is `Sync`. `tests/ask_send.rs` names the five
  device-list doors.

### Tests

- **The model-world harness** (`tests/model_worlds.rs`). The Kernel's model
  cases (seats, persons, voices) go through the statement door as a consumer's
  node receives them, in many arrival orders, on sqlite and postgres. Every
  order must give one outcome, and that outcome must be the model's answer.
  `tests/common/kernel_cases.rs` loads the cases and maps each question to the
  persist read a consumer calls. `tests/vectors/kernel_cases/MAP.md` lists that
  map for the Kernel to check. A planted withheld row and a planted wrong answer
  are each reported.
- **World #1** (`tests/world_in_room_node_binding.rs`): a node bound by a
  room's founder, read as Edge reads it. A binding's owner must be a person
  (CC 3.2 "Who owns a key"), so a `node`-typed founder owns nothing, and a
  person's key gives the bound node the room's rows.
- The scenes of `tests/common/unread_world.rs` run on a 256 MiB stack. The
  v63.2.0 tag run's macOS leg overflowed the 2 MiB test thread in
  `ask_trusted_unheld`.
- **The harness, after the Kernel's review of the map.**
  - `seat::Seats::owner` and `seat::nodes_of` are asked (the four
    `persons.nodes_*` cases).
  - A `conclude` question about a change of a device list fails as unmapped,
    because `row_concluded` answers `seat::stands`.
  - `tests/ask_seats.rs` uses the same map, `tests/common/kernel_cases.rs`.
  - The six `person_at` questions it listed as open now give the model's
    answers.
- **The suites in the fixture ceremony.**
  - A later bundle and a recovery carry their predecessor's suites.
  - `suites_v2` changes them alone, and `recover_v2_changing_suites` builds
    the recovery the reader must refuse.
  - A version 3 over a version 2 adds the text's suites with two of three
    holders signing, and Verify's reader reads them back.
- `tests/list_owed_contact.rs`: the Kernel's rule owes the contact every
  landed change of the list, and no row it may receive anyway.

## [63.2.1] - 2026-12-18

**Summary.** A fix for nodes that read no owner. When a key issued itself two first `key:record`s (both typed `user`, no `room`, naming nothing of each other), every node holding both read no owner, and no person or device of that key. This happens when a claim mints a second record of an owner key that already has one. The Constitution ruled (2026-12-18) that such records are one founding. A node recovers once it runs this release: the reading comes from the rows it holds, and nothing new needs signing. No store migration, no breaking signature.

**Upgrade.** Nothing to do: a 63.2.0 store opens as it is.

### Fixed

- **Two records that begin one key's self are one founding** (CC 2.4.1.1, 2.6.1.1, 2.6.1.7). A record begins a self when it is typed `user`, carries no `room`, has its `author` as its `sub`, and names no earlier record of the key. `asserted_at` and `attestation_evidence` may differ between such records. The Kernel takes a self roster's object from its founding row and waits on two foundings by one key, so persist presents the one founding by one record and reads the others as the key lane's, as it reads a renewal. The presenting record is one that every held bind in which the key speaks stands on (a bind on a renewal stands on each record the renewal names), the least row id where several are; where no bind stands on any of them, the least row id. A bind in which the key does not speak (its `author`, or a verified statement by the key) moves nothing. No instant is read. A record typed `agent` or `node` beside `user` begins no self. Two first records of one room key that name the same room are also one founding (CC 3.1.3.2), where they agree on whether the voice is an agent's.
- **A device's first bind after its person's key was renewed** (any key, before 63.2.1). The producer's roster head (`occurrence::current_roster_heads`, which a device's login bind names where no roster row has landed) was the least row id over every held record of the key, renewals included. Under the pinned Kernel (0.7.14) a bind whose head is a renewal concludes nothing, so a device's login could fail whenever a renewal had the least row id. It now names the least FIRST record of the key (one naming no other held record of it), never a renewal.
- **Still undecided**, as the Constitution's ruled interims until the Kernel reads them, each refused in 63.2.0 too: held binds that stand on two of the records apart; a key that founds both a self and a voice, or voices in two rooms (the Kernel counts these as the key's foundings and reads none of them, so persist leaves them undecided rather than let that read as no roster); first records of one room that disagree on whether the voice is an agent's (by the text a voice is an agent's where any of its founding records says so). Records that begin one self and differ only in a further type are one founding. Every case 63.2.1 leaves undecided was undecided in 63.2.0.

### Tests

- `tests/owner_two_first_records.rs` plays the claim's sequence in three arrival orders on sqlite and postgres: with no device, with a device whose bind stands on the record of the greater row id, and with a bind on a renewal naming both records (what the key's own later record names; the records stay decided, and the bind, its head a renewal, concludes nothing under the pinned Kernel, as with one record). Under the earlier rule every case reads no owner. Each case reads again through a second engine on the same store. Three stores (the first record only, the second only, both) give the same owner, devices, person keys and person of the key, each pinned to the owner, and each store's roster heads name a record it holds. A device bound on the record of the greater row id reads the same on the store holding only that record as on the store holding both, where the bind moves the founding onto that record. A content grant that cites one record reads the same on every store, whichever record presents. It is answered without the founding in its past, so it checks that reading and is not a witness of the fix.
- The producer after a renewal whose row id is below every first record of the key, with one first record and with two: the roster head is the least first record, and a device bound on it stands, on sqlite and postgres.
- Unit tests in `first_record_tests`: the one founding; the record the binds stand on; binds on two records apart; a bind on a renewal of one record and of both; another identity's bind; a revocation; a further head; a self and a room record of one key; a record typed beyond a person, with either row id the lesser; records that differ in a further type; one room's two records; two rooms; one room's records disagreeing on agent.
- `tests/key_record_issued_by_another.rs` pinned the old rule (two of a key's own first records never read as a single record does). It now asserts that each reads as the single record does.

## [63.2.0] - 2026-12-18

**Summary.** The Kernel pin moves to 0.7.14 (kernel-v0.7.14, d9463bd3): an owner binding is its node's announcement, and what a withdrawal takes is read from the Kernel's table. The three review findings on the 63.1.0 pull request are closed, and the tests that failed on 63.1.0's CI run are fixed. No store migration, no breaking signature.

**Upgrade.** Nothing to do: a 63.1.0 store opens as it is.

### Added

- **`ask::seats::device_removal_next_citing`**: `device_removal_next` with the
  most rows a waiting row cites given by the caller (at least 1, at most 64).
  A host calls `device_removal_next`; this is the door a test reaches the step
  past that number through.

### Changed

- **Kernel 0.7.14.** The Kernel pin moves from 0.7.9 to tag `kernel-v0.7.14`
  (d9463bd3). 0.7.10 and 0.7.12 change tables only; 0.7.11 adds
  `route::Kind::OwnerBinding`, the keys a key owns to `seat::linked_keys` and
  `seat::withdrawal_by_author`; 0.7.13 changes one counting rule and no API; 0.7.14 reads the assents that
  land a device-list change when it counts a one-day request, and no API.
  The two entries below are what persist reads differently for it.
  `seat::withdrawal_by_author` is not read yet: who a withdrawal is by is
  read as in 63.1.0.

- **An owner binding is its node's announcement (CC 5.4.6).**
  `Engine::key_ever_bound` is true for a node its owner bound at any scope but
  `self`, where the binding carries the node's own statement, whether the
  binding is live or ended. The owner's key is not bound by it, and a binding
  the node did not sign counts for nothing. `Engine::key_linked_bound` follows
  the binding both ways: a node is linked to its owner, and an owner to every
  node it bound, so a node is linked to the other nodes of its owner.
  Witness: `tests/kernel_bound_63.rs`.

- **What a withdrawal takes is read from the Kernel's table.**
  `ask::disclosures::descent_of` reads `erasure::descent_of`, the cell
  `erasure::may_erase` cuts by, so the reading and the cut go by one table.
  Nineteen families keep their signed statement when a row is withdrawn and
  lose only their bytes (CC 2.7.10: a later row is read through the one it
  names); Kernel 0.7.10's table carries them, and persist's own list of them
  is gone. Witness:
  `the_families_a_later_row_reads_through_keep_their_statement`.

- **A removal is asked again where the device it names has signed more rows
  over the request than a waiting row cites** (review of PR #1351). Each such
  row starts the day again unless the waiting row cites that very row, and a
  waiting row cites at most 64. Past that number `device_removal_next` used to
  leave rows out, so the day started again at every reading. It now returns
  `RemovalStep::Ask` with a new request: the older rows do not have the new
  request in their past, the newest one cited covers them, and the next
  reading follows the newest request at the list. Up to 64 the same request
  goes on, as before. Witnesses: `past_the_cited_rows_asks_again`
  (`tests/object_to_removal.rs`), `past_the_cap_no_waiting_row_leaves_a_row_out`.

- **Each SQLite store counts its own writes toward the -wal size read**
  (review of PR #1351; CIRISPersist#1319). The write door reads the -wal's size
  on every 64th write. The count was one for the process, so one of two stores
  writing in turn could land on the other counts every time and never be
  read. Every view over one writer now shares that writer's count. Witness:
  `each_store_counts_its_own_writes_toward_the_wal_size_read`.

- **`maintain` reads free space from the filesystem wherever the `host`
  feature is on.** With `host` and `host-abi` both on, the default source was
  the ABI's, which panics on a native thread where no host is installed. The
  ABI source is now the default only for a build with `host-abi` and without
  `host`.

### Fixed

- **A removal of one key of a voice's key list is a request held against that
  key** (review of PR #1351): the reading was right and its module text said
  it was not read. The text is corrected and the reading has a witness,
  `a_removal_of_one_key_of_a_voices_list_is_a_request_held_against_that_key`
  (`tests/counted_voice_entries.rs`).

- **The test legs that failed on 63.1.0's CI run.**
  `tests/erasure_second_device.rs` compiles without `postgres`.
  `tests/mls_reads.rs` runs its scenes on the suite's large stacks: an ML-DSA
  key under nested debug frames passes the 2 MiB default of a test thread.
  The long scene of `tests/custody_receipts.rs` does the same: in a debug
  build its own frame is half of that default.
  The persons-and-devices table is one test per act and backend, and two
  nextest time limits are measured ones. The two scenes of
  `tests/kernel_bound_63.rs` that 63.1.0 left ignored run again.
  `tests/ask_trusted_unheld.rs`'s removal with an unheld head runs again:
  its fourth device answered before the row that added it, and since 63.1.0
  such a row waits. The device now answers after its addition.

## [63.1.0] - 2026-12-18

**Summary.** The kernel pin moves to 0.7.9 (kernel-v0.7.9, 7a732b79) and Verify to v25.0.0: device removal, the one-day removal and the rooms after a removal read as the Kernel rules them. **Update all your devices.** **Breaking signature:** `federation::edition2::produce::sign_row` takes `iss: &str` as its second argument, `sign_row(signer, iss, sub, row_type, family, payload)`; the `iss` is the identity the row is signed as. Work for 63.1.0 lands below as it is committed.

**Upgrade.** From 62.x the store upgrade is one-way (V311 to V314): back the store up before the first open. A 62.10.0 store opens on 63.1.0.

### Added

- **A device-list change is one row with both readings.** A person's addition
  or removal of a device is presented as the counted change and, on the same
  row, as the opener of its one-day window (`SeatRow::adds` /
  `SeatRow::evicts`), so a standing landing a day later takes effect. The
  window table is read per list (`self` for a person's devices, `key` for a
  voice's room keys); a window step that cannot be read is logged, not
  swallowed. Witnesses: `tests/object_to_removal.rs`, `tests/ask_window_rows.rs`.

- **`produce::KeyRevocation` has a required field `cites`** (`refs.also.cites`).
  **Breaking signature.** A key that revokes itself names here the room
  acceptances and founding records its person keeps: a row it only trusts is a
  reference, not in its past. A removal by the person's other devices needs
  none of them. Pass `&[]` where nothing is kept.

- **A later device signs for its person.** A device's row is the person's when
  it is signed as the person (`iss` the person, `kid` the device). A device
  that signs under its own name speaks for no one, except for its own key
  record, its own revocation and its own consent to being added. On a
  device-list row only the person's statements, and the added or removed
  device's own, are presented as voices. Bindings and in-room bindings made by
  a second device sign as the person (or, in a room, as the voice).

- **A device signs from its addition on.** A statement a device dated before
  the row that added it is not proven, and waits.

- **`Silence::Silent.landed` is true once the device is off the person's list**,
  whether the removal landed by the list's count or by a one-day landing.

- **`produce::claim_withdraw_voiced`: a withdrawal names its signer's voice head.** An owner withdrawing its node's consent passes the owner binding as `head` and its roster head as `voice` (`community_trust_refs`), as a grant does, so the withdrawal has the owner's seat in its own causal past and is read as the owner's, not as a bare key.
- **The SQLite -wal is bounded; `maintain` checks free space and reports the whole footprint** (CIRISPersist#1319). A full VACUUM writes the whole database into the -wal, and under short overlapping reads the log was never reset, so it grew by a database per maintain. Now: `maintain` and `vacuum_substrate` run `PRAGMA wal_checkpoint(TRUNCATE)` after every VACUUM (also when a VACUUM was skipped for want of space); the write door reads the -wal's size on every 64th write and truncates past 128 MiB (`CIRIS_PERSIST_SQLITE_WAL_CEILING_BYTES`), retrying a blocked truncation at most every 5 s; a due VACUUM is skipped while the log is over the ceiling and cannot be truncated, or when the free space (read through `FreeBytesSource`; `SqliteMaintenanceBackend::with_free_bytes_source`) cannot hold the temporary copy plus the log, or cannot be read (the database's volume must hold the temporary copy plus the log, and the temporary directory's volume must hold the copy alone; where the source says through `FreeBytesSource::same_volume` that they are two volumes the database's volume needs only the log). `force_vacuum` overrides none of these. A checkpoint that hits a full disk is reported (`wal_truncation = "full"`), never a panic. **New report fields (all `#[serde(default)]`):** `VacuumReport.{skipped_reason, wal_truncation, wal_bytes_before, wal_bytes_after, space_needed_bytes, space_free_bytes}`; `StoreFootprint {database_bytes, wal_bytes, shm_bytes, temp_bytes, total_bytes, free_inside_bytes}` on `MaintenanceReport`, `RetentionReport` and `StorageSummary`. The retention sweep still compares the database's own size with its pressure trigger, never the footprint. **`Engine::store_space() -> Result<Option<StoreFootprint>>`** (Python `Engine.store_space()`): a cheap read over the reader pool that gives up after 250 ms when every reader is busy; `None` on Postgres. The doc comments that promised disk-pressure eviction and refusal now say what the tiers do today (classify, publish, log).

- **A content grant takes one wrap algorithm.** `produce::key_grant` refuses `GrantAxis::Content` with a `wrap_algorithm` other than `x25519_mlkem768_aes256_gcm_hkdf_sha256` (`InvalidArgument` naming it); the epoch and stream axes take both. A held content grant that could not be projected into the at-rest table, for whatever reason, is counted (`counters().content_grants_unprojected`). A content grant to a device that landed by another device's assent names the assent beside the roster heads (`content_grants::heads_with_answers`).

- **A row of a person's list waits by itself, and the list says so.** A removal
  of a device, an add of one and the end of a key whose past is not all held
  are left out of the person's list reading; the other changes are read as if
  they were not there. Every id such a row names is waited for, except one a
  removal (or a key's end signed by that key) names only under
  `trusted_through`, or a window step over a removal only cites. A removal
  left out has not taken effect: its key stays on the list until the rows it
  waits on are held. `ask::seats::person_keys_read` returns `PersonKeys`: the
  keys and the `left_out` rows with what each waits on. `person_keys` returns
  the keys as before. Witnesses: `tests/ask_trusted_unheld.rs`.

- **`owed_by` lists the owner binding a node still owes to an accepted contact** (CIRISServer#1020; CC 5.4.6). **Breaking signature:** `owed_by` (`ask::owed::owed_by`, `owed_by_with`, `Engine::owed_by`) takes `contacts: &[(Key, u64)]`, the contacts the caller accepted with the instant each was accepted (an acceptance is no signed row, so the caller states it); an empty list owes no binding. New duty `OwedAct::AddressedBinding { node, contact, binding: Option<RowId> }`, signed by the person and voiced by the node: the node has no live binding addressed to the contact. Not owed where the owner ended the node's binding to the contact after it was accepted; a binding held in the owner's name that is not live and not ended is put in `waiting` with its row id, never owed again; a node with a binding that does not read yet is put in `waiting`. **Server:** a `match` over `OwedAct` has to name the new variant, and every `owed_by` call passes the list.

- **`ask::seats::counted_cites` and `produce::VoiceEntries`: a counted room row
  names the places of its voices' room keys.** A second device's vote on a
  widening, a removal or a record change counts only where its place on its
  voice's key list is in the row's own past. For a private room,
  `counted_cites(dir, room, heads)` answers the newest landed entry of every
  member voice's list (several where a list has more than one newest entry),
  less any entry the row's own heads already have in their past, and lists the
  rows it left out because their own past is not all held. A room that lists
  persons directly answers an empty list (a person's device list is placed at
  `self`; the other members are not given it). `Change`, `Proposal`,
  `RecordChange` and `dissolve_room` take a required `VoiceEntries` (`NoneCited`
  or `Cite(&[..])`) that `counted_widening`, `counted_removal`, `propose_member`,
  `roster_version` and `dissolve_room` write under `refs.also.cites`; there is
  no default; `duty_conferral` (`DutyConferral.voice_entries`) and
  `counted_withdraw` take it too. Witness: `tests/counted_voice_entries.rs`, a
  private room of five where removing a member takes three of the four voices
  left and a second device's vote is the third.

- **`ask::seats::restart_pending`: a pending counted change drafted again after
  a voice's room key is removed.** It takes the old row's id, reads its content
  and drafts the same change over the newest head, naming the voices' key list
  entries and every landed removal of a voice's room key the old row's past
  lacks; nobody's old signature is carried over, everyone signs again. It
  answers `NotPending`, `NoRemovedKey` or `SeveralHeads` where it cannot. The
  old row, if it concludes after all, counts as always: the restart changes only
  `pending_of`, which leaves out a held row only when a held row of the same
  change (leaf, member and, for a widening, acceptance) has such a removal in
  its past that the old row lacks.

- **A wait names a held statement that is not proven.** `present::PresentError` has a new variant, `VoiceUnproven`: an owner binding with a statement held but not proven is reported as such, where it was reported as not held in both voices. A match on the enum adds the arm.

- **`Engine::withdrawal_sweep` returns a `WithdrawalSweep`.** A host calls it at
  startup and once a day. The counts are `read`, `settled`, `waiting` (a cut
  waits on a person's record that is not held, or the withdrawn row itself
  never arrived; a small file an earlier version dropped left no trace and is
  counted here too), `failed`, `skipped` (a row that
  names a target and is not presentable, or whose signature is no one's),
  `waiting_for_signer` (a withdrawal whose signer is not known here yet: it is
  undecided, its target stays, and it is read again when a row that links the
  key arrives and by every sweep) and `waiting_for_device_keys`. One row that cannot be read or cut is logged with
  its id and counted, and the sweep goes on with the next. A withdrawal that
  waits in any way is not in `settled`, one that waits for the device's keys
  included.

- **A removal whose past has the withdrawal of a dropped small file takes
  effect** (CC 2.7.10). A withdrawn file that carries its bytes is erased by
  dropping its whole row, and nothing of the row was kept: a removal of a device
  that named that withdrawal waited for the row for good, and the device stayed
  on the person's list. The node that drops the row now keeps the set CC 2.7.10
  names (its id, the rows it names, the fields a rule reads, never the bytes),
  and a reading gathers what that set names. A withdrawal does not wait for the
  file it withdrew, so a node that never held the file, or dropped it under an
  earlier version, reads the removal too. `Engine::erased_row` answers for such
  a file. **Breaking signature:** `FederationDirectory::drop_erased_row` takes
  the withdrawal's id and the kept set.

- **An owner's grant lifts the owner's own withdrawal of its node's consent**
  (CC 3.3.1). The withdrawal was read as an unknown key's block, which no later
  grant lifted. `community_trust_consent` and `capacity_consent` now read it as
  the owner's. The node's own grant does not lift it, and the withdrawn grant is
  never named as the basis again.

- **An agent's owner's withdrawal deletes the agent's row** (CC 2.4.1.1, rule
  5). It counted, and the cut was never made.

- **The author's own copy stays (CC 2.4.1.1).** The host reports the keys the
  node holds with `Engine::set_local_device_keys(keys)`, in Python
  `set_local_device_keys(keys)`; an empty set is an answer ("no person's device
  here") and `local_device_keys()` tells it from `NeverTold`. The call runs
  `withdrawal_sweep` at once and returns its counts. When the author withdraws,
  the copy stays on a node that holds a key of the author's person's device
  list now, or the engine's own key; an owner binding does not count. A row a
  device signed under its own name is its person's, also once the device has
  left the list. While the
  keys were never reported, a copy its author withdrew waits (counted in
  `waiting_for_device_keys`); a withdrawal by the person it is about or by a
  moderator is never delayed. A device list that cannot be read keeps the row.
  A kept copy is decided once and recorded; `own_copies_waiting()` lists the
  rows that wait and `own_copy_answer(rows, Keep | Delete)` (the rows the person saw; an empty list does nothing) is the person's
  answer, and serves a device removed from the list.
  `own_copy_after_withdrawal(row)` and `_many` read, without cutting, whether
  the copy would stay (`Stays`, `Gone`, `NotKnownYet`).
- **Only a node carries a transport binding (CC 3.3.6.2).** An
  `identity:occurrence` that carries `transport_destination`,
  `transit_xwing_pubkey`, `onion_hop_xwing_pubkey`, `onion_relay` or
  `dial_hints` is admitted only where the `identity_type` set of its
  `identity_key_id`, read from that key's held record, contains `node`. Any
  other occurrence carrying one is refused at admission with
  `occurrence_transport_not_node`
  (`malformed_row::OCCURRENCE_TRANSPORT_NOT_NODE`). The door refuses only
  where the identity's record is already held. A row that arrives first waits, as
  for any row whose key is not held; once the record lands it is read again
  without this check and stays a voice, and its address is never used. `ask::produce::occurrence` refuses to draft
  a `DeviceUnderPerson` row that carries a transport or dial hints.
  `tests/occurrence_transport_node.rs` is the witness, on both backends.
  The check is the door's alone: a statement already stored is read again
  without it and stays the voice it was.
  **API change:** `PersonDirectory::routes`, `DeviceRoute` and
  `seats::Device::transit_xwing_pubkey` / `onion_hop_xwing_pubkey` are removed:
  only a node carries an address, so a device row's address is never read.
  A route row of a key whose held record is not a `node` is never read as a
  route (`reads::node_routes`, `node_route`, `node_at`, the route-change
  feed).

- **`ask::list_owed`: a person's device list as a contact is owed it, and what
  of it still waits (CC 3.3.6.4).** `list_owed` gathers, per device of the
  person, the first row it signed as the person that the peer may receive and
  that is not placed for everyone, and passes them to an `OwedRule` (the
  delivery rule lives in the Kernel; `NoRule` owes nothing). `list_waiting`
  lists the person's list rows that still wait and the ids they lack, and
  keeps the ids the rule says can never be given apart from both.

- **A from-disk gate: link material is never record content.** CIRISVerify
  24.1's `link` feature stays off, and nothing under `src/` names a link
  module, `link_slot` or an item of either
  (`store::link_material_gate`). `Cargo.toml` enabling or forwarding `link`
  on a `ciris-*` dependency is red. The matchers have their own test of each
  spelling red.

- **`ceremony::later_seat_key_record_draft` and
  `ceremony::later_seat_binding_draft`.** A seat a later bundle adds states its
  own placement (CC 2.1): `cohort_scope` `federation`. The seat drafts of the
  first bundle state none. The later binding keeps the X-Wing and dial-hint
  checks of `seat_binding_draft`. `tests/genesis_seat_add.rs` is the witness: a
  version 2 bundle, two of three holders signing, adds two seats through the
  node's door.

### Changed

- **A device's act cites the answers that landed its place on the list.**
  A room act of a device (accepting an invitation, leaving a room, a
  withdrawal) has in its own past every yes that put the device on its
  person's list: the substrate computes those answers beside the voice head
  (`next_change_names`) and the act cites them under `refs.also.cites`. A
  reader on Kernel 0.7.9 also reads such a place from the rows held; the cites
  keep the act whole for a reader that reads its past alone. **Breaking signatures:**
  `Engine::mls_signer_voice` returns `Option<ask::produce::SignerVoice>`
  (`head`, `cites`; pass `SignerVoice::room_voice()` to a producer);
  `RoomVoice::Roster` takes the head and the cites,
  `RoomVoice::Roster(&head, &cites)`; `ResignRefs::PublicRoom` has
  `voice_cites`; `claim_withdraw_voiced` takes `voice_cites` after `voice`;
  `ConsentRefs` has `voice_cites`, and a consent row's `cites` already holds
  them. No host in the federation calls these in Rust today.

- **Kernel 0.7.9 and Verify 25.0.0.** The Kernel pin moves from 0.7.4 to
  kernel-v0.7.9 (7a732b79) and the Verify crates from v24.1.0 to v25.0.0
  (3bc350f9), together with Edge. The rules they read:
  - A removal of a person's first key concludes whichever of its counted
    signers presents it.
  - An owner binding signed by a device that is later removed stands where
    the removal names it in `trusted_through` or has it in its past.
  - A device's place on the list that landed through a later yes is read from
    the rows held; an act need not cite that yes (persist's acts still do).
  - A key on two persons' lists is nobody's for an act it authors
    (withdrawal, acceptance); a vote is read in the counted row's own past.
  - An offer of a duty or a role is accepted from any live device of the
    invited person.
  - A moderator's answer in an overturn window counts though the moderator
    laid the seat down afterwards.
  - The receipt of the member being removed does not count towards a
    removal's acknowledgements.
  - A statement by a removed device key verifies (CC 2.6.1.8 step 8); whether
    its row has authority is the Kernel's answer.
  `tests/vectors/kernel_expected/key_person.json` is re-vendored from the
  Kernel tag.
- **A device whose add is not complete signs as its person.**
  `federation::edition2::produce::signer_pen`, and `ask::consent::consent_refs`,
  read a key that is on no list yet as the person that issued its key record
  (`ask::party::record_issuer`). That person's list is then read for the key,
  so the statement waits for the add instead of being signed under the key's
  own name, which counts for nothing once the add lands.
- **A device's take-back of a view consent stays taken back after the device
  ends.** `ask::moderation::lifted_item_view` read "the viewer's device" from
  the room's live keys, so once a device revoked itself, its earlier
  withdrawal of the viewer's consent no longer counted and the item showed
  again. It now asks the Kernel whom the device signed for at that row
  (`seat::author_person_at`), which keeps acts before the device's end or
  removal.
- **The owner of a node is the Kernel's LIVE binding.** `ask::seats::owner_reading`
  asks `seat::live_binding` where it asked the raw `Seats::owner_binding`.
  A binding signed by a device that later revoked its own key no longer keeps
  the node, and the node key's own revocation is read. The keys that signed the
  bindings are now read with them, so such a revocation is in the reading.
- **A node whose only binding waits for the node's signature is waited on.**
  `ask::audience`'s owned-nodes read found a node only through a presentable
  binding. A binding held in the owner's voice alone (the node has not signed
  yet) now names its node too, so "has my person chosen this peer" waits on it
  instead of answering no.
- **`ask::moderation::roster_vote` signs as the person.** A vote on a
  person's device list is signed as `fed_id` whatever `iss` the pen carries:
  under Kernel 0.7.4 a key on the list that signs under its own name is no
  voice, so a device that voted with its own pen voted for nothing. A key that
  is not on the list still counts for nothing.

- The ownership family takes the row types of the verbs the family model gives
  it (`authorize`, `replace`, `withdraw`: `delegates_to`, `supersedes`,
  `withdraws`) at the door, and no other: a `scores` or `recants` row in it is
  refused as `edition2_payload_invalid`. The list is read from the table
  (`family_table::row_types_allowed`, `VERB_ROW_TYPES`), not written by hand.
  The rule runs where a statement arrives (`ingest::put_statement`) and nowhere
  a stored row is read, so a row of another type stored by an earlier version
  is read as it was. A refused row is that row's refusal alone. `replace` is
  not claimed for ownership: the table mirrors the family model, but Verify's
  owner-binding shape rule refuses a `supersedes` (it carries `refs.target`) as
  `malformed:refs`, and no producer of ours writes one.

- A room row signed by a key on a device list names the head of that list.
  The producers that take a `RoomAct` (`quarantine_withhold`,
  `quarantine_release`, `slashing_verdict`, `content_class_flag`,
  `moderation_ballot`, `objection_raised`) write exactly one
  row under `refs.also.voice` for a `RoomVoice::Private` and for a
  `RoomVoice::Roster` voice alike, through `RoomVoice::value`; a
  `RoomVoice::Public` voice names none. **The bytes of these rows change** where
  the caller passes `Roster` (they named none before; `moderation_ballot` named none for `Roster`).
  A `view_consent` row names the item it consents to and no voice.
  **Breaking:** `ResignRefs::PublicRoom` has a new required field,
  `voice`, the head of the signer's own device list, and a resignation in a
  public room always names it.

- A room's founding record is read with its listed members' signatures only (CC
  3.1.3.2). `PresentError::NoMemberStatement` names one held with none of them.

- A `withdraws` or `recants` counts only under its target's own family (CC
  2.4.1.1). One that states another family has no effect in any reading: seats,
  consent, grants, posts, builds, flags and the retraction ledger.
  `federation::edition2::emit::is_of_target_family` is the one definition.
  `ask::withdrawals::withdrawals_naming` returns a held row's own withdrawals.
  A founder leaves a room by a resignation (`produce::resign`).

- A withdrawal counts while its key speaks for the person it signs as: the
  person's list names the key, and a removal of the key reaches the withdrawal
  (it is in the removal's past, or under its `refs.trusted_through`). Two
  withdrawals by one key are read one by one (`ask::withdrawals`). The list is
  read from every row held; the withdrawal need not name it. A device on one
  person's list that signs under its own name is read as that person's, for the
  withdrawal and for the row withdrawn. A key on two persons' lists speaks for
  the person its statement names. A removed key's withdrawal that names no list
  counts where the removal reaches it. A delegation of several scopes is
  withdrawn like one of a single scope.
  Where that cannot be told yet the answer waits, unless another withdrawal
  counts. Rows and file bytes are deleted on the same answer.
  **Breaking:** `ask::disclosures::Cut` has a new variant `Waits`, the rows a
  cut lacks; a `match` over it has to name it.

- **Breaking signatures:** four producers take the earlier row's statement in
  place of its row id, and refuse one of another family with `InvalidArgument`:
  `produce::build_manifest` and `produce::file_manifest` (`supersedes:
  Option<&[u8]>`), `moderation::quarantine_release` (`withhold: &[u8]`),
  `produce::mls::leaf_vouch_withdraw` (`vouch: &[u8]`).
  `present::seat::SeatCtx` has a new field `target_family`.

- **An owner's or a node's withdrawal of its binding ends the binding.** A
  `withdraws` or `recants` in the ownership family is read as a withdrawal and
  no longer as a half-signed owner binding, so a node that ends its own
  binding, or an owner that ends theirs, is answered as unowned and the owner
  reading no longer waits on nothing.
- **A withdrawal whose past is not all held makes the owner reading wait
  only when its signer may withdraw the binding.** The owner's or the node's
  own withdrawal waits and names the missing row; a withdrawal by anyone else
  changes nothing and nothing waits, so a stranger cannot hold up a node. The
  rule is the one `ask::withdrawals` already answers by.
- **A wait names the held rows that do not present, with why.**
  `RootError::Waiting`, `RouteReadError::Waiting` and `ClaimBuild::Waiting`
  carry a new field, `not_presentable: Vec<(RowId, String)>`, and print it.
  API change (breaking): a match on one of these variants names the field or
  ends with `..`.

- **A node's settings are read by the person who signed them.**
  `ask::claims::live_config` and `ask::claims::config_value` group and compare
  a row by its proven `author` and not by the key that signed it, so a
  setting written on one of a person's devices is replaced or withdrawn from
  another, and a row whose author is not proven counts for no one. API
  change: `ConfigClaim.signer` now holds the person (the same value as the
  claim's `author`) and no longer the signing key.

- **A build or file-tree manifest names the bundle in force when it is signed
  (CC 2.6.1.4, CC 3.1.2.1).** For a grant that names one bundle `g` and a
  manifest that names `m`: `m` not held waits; `m` is `g`, or `g` is behind
  `m`, and `m` counts, then it stands as far as the bundle goes, whether or
  not this node has accepted `m`; `m` descends from `g` and does not count, it
  does not stand; `m` does not descend from `g` (an older bundle or a
  sibling), it waits while a bundle behind `m` is not held and otherwise is
  refused `build_row_other_head`. A grant that names several bundles keeps
  waiting. The answer is worked out from the Kernel's `past`, `counted` and
  `waits_on` at each read and is never stored. A manifest also stands only
  while the Kernel's `grant_in_force` holds at the node's own heads; the
  Kernel's reason is the grant's verdict. A grant the Kernel cannot be asked
  about, or a reading it cannot conclude, does not stand. A reading as of a
  registration does not ask the node's heads.

- **A key bound under an identity signs as that identity.** Every row such a
  key signs carries the identity's reference as `iss`, and the key's own
  thumbprint as `kid`. The key's proof of possession on its
  `identity:occurrence` row and its own revocation of itself keep the key's
  own reference. A key bound under no identity signs as itself.
  `produce::signer_pen(dir, signer, own_row)` names the `(kid, iss)` a signer's
  next statement carries, from the directory's own verified state
  (`ask::party::bound_identity`). `produce::sign_row` takes the `iss` it signs
  as. `Engine`'s own pen and `voice_held_row` read the binding. A key record
  keeps its own reference as `iss` and `author` unless a person issues it.
- **A statement's voice is read with the Kernel's answer.**
  `ask::party::statement_voice_at(dir, row, kid, iss, own_row)` is the
  Kernel's `seat::statement_voice_at` over the row's own causal past: one of
  `speaks_for`, `kid_not_of_iss`, `seated_key_signs_as_itself`, `own_row`,
  `no_voice`. Where the row's past is not held it waits. Two readers route
  through it: the identity each withdrawal's statement speaks for
  (`ask::withdrawals`), and whether an occurrence row's statement is the
  key's own (`ask::seats::occurrence_heads`). `speaks_for` counts as that
  party. Where the Kernel answers `kid_not_of_iss`, the rows held decide: a
  withdrawal's `iss` counts where Verify proves its key a key of it over the
  held key records and concluded occurrences (the door's recheck), a target
  counts for the `iss` its stored statement names, and an occurrence voice
  counts where its key is proven a key of its `iss`. Every other answer
  counts as no one: a key signing as an identity it does not speak for, a
  seated key signing as itself on another row, and a key without a voice
  withdraw nothing. Where the row's past is not held
  the reading waits (`withdrawn_over` returns `Wait`), except that a row with
  an erasure record (a purge tombstone or a kept stub), and the target a
  caller holds in hand, stand in by id: a voice never depends on their
  content. A malformed reading (several crate rows under one id) counts as no
  one. An owner's withdrawal is read over its own past, so one naming a head
  this node does not hold waits until the head arrives. Every other reading
  keeps reading `kid`.
- **The wheel no longer declares a `ciris-verify` Python dependency; Verify's
  code is compiled in.** `pyproject.toml` carries `dependencies = []`, and the
  wheel lane no longer installs the Verify Python package.
- **A file-tree manifest's blob goes through the receipt gates and custody
  (CIRISEdge#1128).** `may_offer_blob` and `may_receive_blob` read a held
  tree row as `file_row_of` plans and serves it, a file at its manifest digest
  whose bytes are never in the row, whatever the manifest's size: a manifest
  of at most 16 KiB is no longer `bytes_in_row`, and one over it no longer
  `unsolicited_blob` or `no_file_row`. `own_receipt` drafts the holder's
  `custody:ack:v1` for a tree row (`produce::tree_custody_ack`). Tree rows are
  found by their family, not an address index. A tree row is presented to the
  Kernel with `carries_bytes` false (Kernel 0.7.2, CC 3.1.2.1), at its true
  size: a small manifest moves, on a shaped-only link too, and a small digest
  no row names is still `bytes_in_row`.
- **A further voice on a held row signs as the identity only where the key's
  seating is in that row's past**, and under the key's own reference
  otherwise (`voice_held_row`).
- **A key bound under an identity signs as that identity, except for its own
  key record and proof of possession.** A producer cites the roster row that
  seats the key (`refs.also.cites`) so the seating is in the row's own past;
  a node's own reader reads its acceptances under the identity it signs as,
  and an error reading the store is an error, never "no key".
- **A co-sign by a predecessor key waits for its target.** A
  `predecessor_key` co-sign before the key record it names is held, is not
  proven and writes no proof note; it is read when the target lands.
- **A withdrawal's voice leaves out every erased row in the past**, not only
  one named directly; a row never held still waits. The withdrawal rules read
  the Kernel's party map, never the raw `iss`.
- **The link gate** also reads single-quoted `'link'` and
  `'<dep>/link'` in `Cargo.toml`, a crate alias, and any `::link` path
  segment. `store_root_family` reads `reader_anchor()`.
- **62.10.1 is merged forward.** The reader changes of 62.10.1 stand: a reader
  with no acknowledgements reads at its anchor over several bundles
  (`reader_for`, `reader_anchor`), the node's own directory reads for the
  node's reader (`directory_reader`), and `Engine::seats_in_force_for_node`.
  63.0.0 reads canonical servers from the seats alone, so the reader-aware
  forms of that read are `admission::canonical_servers_by_seats_for(dir,
  reader)` (and `canonical_servers_by_seats(dir)`, which reads for the
  directory's node); `Engine::list_canonical_servers` reads the node's
  reader. 62.10.1's `canonical_servers_among_for` and the backends'
  `list_canonical_servers_for` have no 63 counterpart: 63.0.0 deleted the
  functions they extend.
- **The old key's co-sign of a rotation is stored.** A voice over a
  `key:record` whose `refs.target` names a record of the voice's own key, other
  than the rotation's, fills the family's `predecessor_key` second-signer role
  (CC 3.1.3): the door keeps it, the reader proves it, and `first_key` of the
  new key reads the old one. A co-sign by any other key, or of a record naming
  its own key's record (a renewal), is `iss_not_in_role`. A target not yet held
  is waited for.
- **Kernel 0.7.2.** `ciris-kernel` is pinned at tag `kernel-v0.7.2` (was
  `kernel-v0.7.0`; 0.7.1 and 0.7.2 are one step here). Inside `Seats`, an owner-binding concludes only where its
  `author` is the party its owner statement's key speaks for, in the binding's
  own past; a key record is a self's genesis record only where it is typed
  `user`, has no `room`, and has `author == sub`.

### Fixed

- **A seated node's transport binding is admitted.** The CC 3.3.6.2 check
  (only a node carries a transport binding) reads the node's identity type
  from its key record verified on its own. A node record placed by a genesis
  bundle waits on that placement when read alone, so it never read and the
  node's transport binding was held for good. The check now holds the
  in-force bundles' placed rows, as the door's possession check does.
- **A stranger's row changes no owner reading.** `OwnerReading.nodes_of`
  listed every key the gathered rows named, those owning no node with an
  empty set, so a stranger's key record added an entry. It now lists only
  keys that own a node. Every reader asked it by key and node, so no answer
  changes.

## [63.0.0] - 2026-12-14

62.11.0 and 62.12.0 were not released on their own; their changes are listed here.

**Summary.** The earlier-form code that CIRISVerify 24.0.0 deletes is removed from Persist as a clean break, with no aliases, and a dead-code purge follows it (about 80,000 lines). The Verify pin moves to 24.1.0 and the kernel pin to 0.7.0. The edition-2 trust-root body is served by the host at `GET /v1/trust-root/statements`. `ask::scoring::capacity_rows_all` is new. The 62.11.0 and 62.12.0 changes (file-tree blob cache, Android SQLite defaults, canonical servers, slim edition-2 key rows, family `sub` listing, relay rules) ship here too.

The earlier-form code that CIRISVerify 24.0.0 deletes is removed from Persist:
a clean break, no aliases.

### Added

- **`ask::scoring::capacity_rows_all(dir, valid_at_ms)`.** Every held capacity
  row, any subject and any attester, newest first, from the family index
  (`edition2_rows_of_family`), with an optional expiry cut. The edition-2
  successor of `list_scores` for the public roster read; linear in the held
  capacity rows, unpaged.
- **`ciris_persist::federation::key_id::{derive_key_id, sanitize_label,
  KEY_ID_FINGERPRINT_LEN}`.** The federation `key_id` rule
  (`"<label>-<fingerprint>"`), Persist's own copy of
  `ciris_verify_core::fedcode::derive_key_id`, which Verify 24.0.0 deletes and
  handed over unchanged. Hosts call it from here. Every Persist caller (the
  local signer's `derived_key_id`, `federation_key_id_of`, `key_digest`) uses
  it. `tests/fixtures/derive_key_id_kat.json` pins nine known answers
  (including `Zoë's phone` and `İstanbul`); the test also checks them against
  Verify 23.16.0's function until the re-pin drops it. The doc links into
  Verify's `accord_genesis` are plain text.

- **`ciris_persist.jcs_canonicalize(doc) -> bytes`** (module-level, registered
  in `ffi::pyo3::register`, so the standalone wheel and any host that calls
  `register` expose it). One JSON document, as `str` or UTF-8 `bytes`, to its
  RFC 8785 bytes: serde_json parse, then `serde_jcs::to_vec`. No engine,
  runtime or store; no cfg-gated dependency. `ValueError` for bytes that are
  not UTF-8, text that is not one JSON document (`NaN`, `Infinity`, a BOM,
  trailing text, nesting past 128) and a canonicalization failure; `TypeError`
  for another type. Duplicate keys: the last wins. Numbers render as
  ECMAScript does. The Rust helper is `verify::jcs_canonicalize`; its tests
  pin the edge values against Verify 23.16.0's `jcs::canonicalize` (and as
  literals, which stay after the re-pin) and run a proptest over arbitrary
  values. It replaces the `ciris_verify_jcs_canonicalize` export Verify 24.0.0
  deletes.

### Removed

- **The scores read plane (S-DOORS, ruling 1).** `FederationDirectory::list_scores` / `resolve_scores` (their read always answered `Unsupported`), the `federation::scores_read_audit` module with its log record and feasibility program, the `ReadPlanStore` page executors behind them (`read_scores_page`, `read_score_candidates`, `read_score_composers`, `read_attestation_log_page`) and the SQL builders only they called (`sqlite_list_scores_sql`, `pg_list_scores_sql`, the serve-stream statements, `serve_rule_parts`, the row-type SQL spellings, `scores::classify_for_audit`). The #724 registry/supersets polarity agreement gate moved to `supersets::polarity_agreement_tests`.

- **The earlier-form switch and its machinery (S-DOORS, D6).** `edition2::door::EARLIER_FORM_DOORS_SHUT` and `earlier_form_doors_shut()` (Rust and the `ciris_persist.earlier_form_doors_shut` Python function: the doors are shut, always), `door::refuse_earlier_form_row`, and the earlier arm of the occurrence-agreement fold (`agreed_from_in`). `scripts/earlier_form_doors.py` is shrunk to the from-disk property that no write door takes a `Signed*`/JSON object unverified: the `refuses`, `retired` and `pending` verdicts, the CP2 un-ignore, the `release-check` mode (and `release.sh` stage 2's call to it) and the capsule surface are gone, and the remaining retired stubs carry `exempt` rows naming the caller that keeps them.

- **Retired door stubs, second cut (S-DOORS).** `FederationDirectory` (trait, both backends, the directory double, the parity / conn-model / bounded-read rows, the `observe` catalog): `list_attestations_since_by_prefixes`, `list_owner_bindings_since`, `list_families_for_member_active`, `list_communities_for_member_active`, `put_identity_occurrence_local`, `grant_trust`, `revoke_trust`, `enter_mesh`, `put_attestation_authored`, `apply_replicated_attestation`, `attestation_upsert_local`, `attestation_insert_local`, `attestation_upsert_local_many`, `attestation_insert_local_many`. `PyEngine` retired doors: `apply_replicated_attestation`, `apply_replicated_key_record`, `attestation_insert_local`, `attestation_upsert_local`, `deregister_federation_key`, `emit_attestation_self`, `enter_mesh`, `evict_actor_json`, `execute_self_roster_due`, `federation_grant_trust`, `federation_revoke_trust`, `list_attestations_since`, `list_attestations_since_by_prefixes`, `list_communities_for_member_active_json`, `list_families_for_member_active_json`, `list_owner_bindings_since`, `list_scores`, `node_state_json`, `promote_consented_backlog`, `put_attestation`, `put_blob_scoped`, `put_community_json`, `put_delivery_receipt`, `put_family_json`, `put_identity_occurrence_json`, `put_public_key`, `put_revocation`, `reachable_under_scope`, `register_federation_key`, `resolve_scoped_consent_by_principals`, `resolve_scores`, `steward_binding_chain_json`, `steward_bindings_of_json`, `verify_trace`, `widen_audience`; the `verify_trace` Python test goes with it. `Engine`: `enter_mesh`, `widen_audience`, `promote_consented_backlog`, `trust_acceptance_envelope`, `execute_self_roster_due`, `apply_replicated_attestation`, `owner_of`, `steward_bindings_of`, `node_owner_binding`, `reachable_under_scope`, `steward_binding_chain`, `resolve_scoped_consent_by_principals`, `put_blob_scoped`, `evict_actor`, `register_federation_key`. `federation::admission::{verify_signed_identity_occurrence, reachable_under_scope, resolve_withdraws_admission_rule, node_owner_binding, steward_binding_chain}`. The trace-attestation mint step of `IngestPipeline` (it called the deleted `attestation_insert_local` and was skipped on every trace) with `BatchSummary::trace_attestations_minted` / `trace_attestations_skipped`; `ffi::wheel_skill_import` (and `edition2::door::skill_import_manifest_refusal`, `SKILL_IMPORT_PLANE`); `verify::hybrid` (`VerifyOutcome`); `Error::Relayed`; the `PyRuntime::arc` helper. `Error::Unsupported`'s message no longer names a `DirectoryOp`.

- **Retired `FederationDirectory` doors with no caller (S-DOORS, 28).** Each was a default `Unsupported`/earlier-form stub, or a stub on both backends, that nothing in Persist or a host calls: `store_rebound_key_record`, `store_invalid_replaced_key_record`, `record_canonical_withdrawal`, `project_key_grant_row`, `reseal_attestation_v31`, `list_wire_hashes_since`, `insert_known_wire_hash`, `purge_attestation_v31`, `put_identity_occurrence`, `list_attestation_log`, `list_attestations_naming_by_dimension`, `put_family`, `put_family_local`, `put_community`, `apply_replicated_community`, `put_identity_occurrence_revocation_local`, `drop_cosign_rows`, `put_family_membership_revocation`, `put_family_membership_widening`, `active_members`, `active_member_keys`, `add_member`, `revoke_member`, `swap_member`, `supersede_family`, `group_history`, `build_membership_change_envelope`, `resolve_scoped_consent`. Deleted from the trait, both backends, the generated directory double and the parity, conn-model and bounded-read registries; `seed_test_family` and `seed_test_family_naming` (test-anchor helpers that wrote through the stub `put_family_local`) and the `ListAttestationLog` / `ListAttestationsNamingByDimension` observe doors go with them. The backends' `*_planned` executors for these doors are not touched here.

- **Mutation scopes `scope-s1-retire` and `scope-601-fixes`.** Their targets
  and witnesses went with the earlier-mesh helpers; their `mutants.yml` rows,
  the `allowed_survivors.txt` entry for `community_dissolved_at` and the
  `one_standing.py` rows for `check_proposer_under_founder_only` go too.


- **`edition2::liveness::{RevokerStanding, SelfOnly}`,
  `HeldKeys::with_standing` and `edition2::occurrence::OccurrenceSeats::admits`.**
  `HeldKeys` held the owner / roster revoker answer and never read it; only
  the key itself revokes. `OccurrenceSeats::admits` had no caller.

- **Earlier-mesh helpers under `federation::*` that no host and no kept
  module calls.** Each is deleted with its unit tests, its `store/parity.rs`
  rows and the registry rows that named it. Per module:

  - `adopt_cascade`: `AdoptChunkItem`, `AdoptDisposition`, `adopt_group`,
    `check_envelope_shape`, `refuse_community_epoch_on_a_stream_keyed_chunk`,
    `release_if_held`, `resolve_adopt`, `resolve_provenance`.
  - `affiliation_config`: `designated_official_keys`, `hold_cohort_mismatch`,
    `standing_voices`.
  - `age`: `DutyEdgeStanding`, `RETRACTED_ADULT_PROOF_LIFTS_VOID`,
    `is_duty_edge`, `parse_age_band_token`, `void_over_rows_with`.
  - `at_rest_cascade`: `BodySealState`, `DeviceRekeyResult`, `EpochMiss`,
    `MinterRewrapReport`, `RecipientWrap`, `SEALED_DESCRIPTOR_DOMAIN`,
    `SEALED_DESCRIPTOR_PLAINTEXT_MAX`, `body_is_sealed`,
    `check_body_sealed_for_cohort`, `hardware_content_master_cached`,
    `map_dir_err`, `refuse_aad_at_plaintext`, `sealed_descriptor_aad`.
  - `attestation_admit`: `AttestationPlan`, `LocalIdVerdict`, `LocalPlan`,
    `PlannedAttestation`, `ROW_HELD_NOT_LANDED`, `StoredAttestation`,
    `TRUST_GRAPH_KEY`, `VOICE_KEPT_AWAITING_OTHERS`,
    `composer_gate_dimension`, `first_held_instant`, `kept_waiting`,
    `local_occupied_id_verdict`, `plan_reseal_attestation`, `rechecking`,
    `sealed_over`, `trust_graph_deps`.
  - `attestation_apply`: `envelope_content_hash`, `is_local_decline`,
    `of_self_roster_decision`, `plan_replicated_attestation_apply`.
  - `attestation_emit`: `ProducedRow`.
  - `attestation_query`: `dimension_any_of`, `excluding_dimensions`,
    `fa_columns`, `is_narrowed`, `is_served`, `schema_prefix`.
  - `blob_admit`: `adopt_claim`, `check_claim_size`.
  - `blob_custody`: `BlobCustody`, `CustodyAccess`, `CustodyHolder`,
    `group_by_person`.
  - `blob_pointer`: `pointed_shas`.
  - `blob_tombstone`: `BindingState`.
  - `blobs`: `ChunkSlice`, `EvictBlobReport`,
    `WRITE_AUTHOR_HAS_NO_WRAP_TARGET`, `check_child`,
    `check_external_chunk_size`, `check_plaintext_dag_manifest`,
    `children_for_range`, `is_stream_keyed`, `prepare_chunk_rows`,
    `prepare_dag_chunk_row`, `refuse_positioned_plaintext_chunks`,
    `slices_for_range`, `write_author_has_no_wrap_target_refusal`.
  - `canonical_at_rest`: `check_canonical_at_rest`.
  - `capacity`: `DIGITAL_IDENTITY`, `IncapacityFacts`, `PETITIONER_KEY_ID`,
    `RESIDENCE`, `T1_EMERGENCY_NECESSITY`, `T2_REVIEW_CADENCE_DAYS`,
    `incapacity_facts`.
  - `chunk_dag_cascade`: `ChunkReadMemo`, `DagHolding`,
    `DagLinkBackfillReport`, `DagPromotion`, `LegacyV2Dag`,
    `MANIFEST_CHILD_AAD_DOMAIN`, `MissingChunkKey`, `RegisteredStreamEpoch`,
    `SealedDagReadiness`, `SealedManifestChildRef`, `SealedManifestChunk`,
    `SealedManifestView`, `TERMINATOR_SEQ_BASE`, `manifest_child_aad`,
    `open_stream_keyed_chunk`, `seal_stored_stream_chunk`, `terminator_seq`.
  - `cohort`: `GroupTip`, `SELF_REMOVAL_COSIGNATURES_REFUSED`.
  - `community_admit`: `PlannedCommunity`, `community_insert`.
  - `community_trust_consent`: `ATTESTER_NOT_OWNER`, `COMMUNITY_TRUST_PREFIX`,
    `SUBJECTS_INCOMPLETE`.
  - `consent`: `causal_fold_ordering_key`, `causal_rank`, `covering_token`,
    `envelope_names_scope`, `fold_ordering_key`, `matches_scoped_query`,
    `restriction_rank`, `scoped_fold_rows`,
    `substrate_expiry_bound_to_subject`.
  - `consent_admit`: `no_key_row`, `plan_grant_trust`,
    `plan_set_consent_role`, `validate_trust_grant`.
  - `consent_by_humans`: `RetainBound`, `combine_per_principal`,
    `combine_principal_stances`, `consent_principals_of`.
  - `consent_grammar`: `grant_attestation_prefixes`, `to_transform_ops`.
  - `consent_peer_set`: `is_consent_replication_grant`.
  - `content_class`: `ContentClassFlag`, `FAMILY_STEM`, `WITHDRAWN_FIELD`,
    `is_withdrawal`.
  - `cosign`: `COSIGN_PENDING_SETTLED`, `COSIGN_PENDING_TOO_OLD`,
    `CosignAdmit`, `CosignRowRead`, `EVENT_FAMILY`, `EXECUTING`, `GROUP_KIND`,
    `QUORUM_KEY`, `ReceiptSeed`, `SIGNATURE_FAMILY`, `SIGNATURE_ID_DOMAIN`,
    `SIGNATURE_MEMBER`, `SIGNER_KEY_ID`, `assembled_held`,
    `check_community_record_window`, `event_row_id`, `executing_received_at`,
    `held_equivalent`, `hybrid_of`, `is_cosign_row`, `keep_shortfall`,
    `object_of`, `primary_signature`, `settled_refusal`, `signature_row_id`,
    `subject_of`.
  - `crossing`: `EnterPlan`, `Restatement`, `WIDENING_PROTECTED_MEMBERS`,
    `check_restated_widening`, `crossing_at`, `differs_in_covers`,
    `pointer_segments`, `restate_at_audience`, `restatement_input`,
    `restatement_target_member`, `strip_cbor`.
  - `durability`: `ContentAudience`, `DEFAULT_FEASIBILITY_FLOOR`,
    `DEFAULT_K_REPAIR`, `DEFAULT_N_SOURCE`, `DeficitAudience`,
    `DurabilityDeficit`, `union_audience`.
  - `epoch_minter`: `for_seal`.
  - `family_dissolution`: `DISSOLVED_AT_MEMBER`,
    `check_dissolution_matches_envelope`, `check_dissolve_is_terminal_only`,
    `check_founding_not_dissolved`, `refuse_if_dissolved`,
    `refuse_if_held_family_dissolved`, `self_leave_member`,
    `verify_self_leave_signature`.
  - `family_rules`: `NOT_A_FAMILY_RULE`, `registry_states_a_rule_for`.
  - `freshness`: `NOFM_MIN_COSIGNERS`, `TOUCH_COSIGNATURES_FIELD`.
  - `goal`: `SCALE_FEDERATION`, `SCALE_SELF`, `canonicalize_goal_text`,
    `goal_body_of`, `is_goal_dimension`.
  - `goal_projection`: `MAX_GOAL_CHAIN`, `goal_text_canonical`,
    `is_amendment_of`, `is_goal_declaration`, `to_goal`.
  - `group_amendment`: `CommunityDoor`, `CommunityWrite`, `OccupiedCommunity`,
    `OccupiedRoute`, `check_family_entrenchment`, `check_family_founding`,
    `check_proof_names_prior`, `check_proof_names_versions_prior`,
    `community_insert_lost_to`, `group_reput_refusal`, `lost_race`,
    `replicated_community_outcome`, `stale_proof`, `written_as`.
  - `group_plane`: `CHARTER_DIGEST_MEMBER`, `ConsensusSource`,
    `GroupPlaneApplied`, `GroupRowDoor`, `GroupRowSync`,
    `PREV_HEAD_DIGEST_MEMBER`, `REPLICATED_GROUP_ROW`,
    `applying_replicated_group_row`, `as_replicated_group_row`,
    `check_canonical_group_row`, `check_generic_row_dimension`,
    `community_dissolved_at`, `consensus_source_for`, `cosignature_scrub`,
    `is_group_plane_row`, `of_projection`, `plane_signing_envelope`,
    `refuse_if_community_dissolved`, `same_object_at_substrate`,
    `target_member`, `unknown_group`, `with_cosignatures`.
  - `group_supersede_admit`: `HeadVerdict`, `PlannedSupersede`,
    `SupersedeWritten`, `signed_json`, `unheld_group`.
  - `hard_case`: `COMMUNITY_LIVENESS_RESTORED`, `COMMUNITY_LIVENESS_STALLED`,
    `COMMUNITY_MEMBERSHIP_CHANGE`, `FAMILY_MEMBERSHIP_CHANGE`,
    `FAST_PATH_TAKEDOWN`, `LINEAGE_EQUIVOCATION`, `ONE_KEY`,
    `RECIPIENT_EXCLUDED`, `admin_action_event`, `admin_action_event_id`,
    `foreign_occupant_fallbacks_total`, `hard_case_ids_for`, `held_record_of`,
    `membership_change_event_id`, `membership_removed_event`,
    `membership_removed_event_id`, `recipient_excluded_event_id`,
    `record_observation`, `trace_erasure_names_its_subject`.
  - `holding_claim`: `is_directory`.
  - `identity_amendment`: `ABOUT_ANOTHER_AGENT`, `DIGESTS_DIFFER`,
    `NOT_APPROVED`, `NOT_A_SEATED_WA`, `RESPONSE_DIGEST_ILL_SHAPED`,
    `RESPONSE_NAMES_NO_TEXT`, `RESPONSE_NOT_HELD`, `RESPONSE_WITHDRAWN`,
    `approved_digest_standing`, `is_in_force`, `person_of_occurrence`.
  - `instant_form`: `PAGE_SIZE`, `TAKE_AWAY_DIMENSION_PREFIXES`,
    `changed_anything`, `heal_input`.
  - `invariant`: `ADMISSION_ENFORCEABLE_KEYWORDS`, `FamilyInvariant`,
    `admission_enforceable`, `enforce_admission_invariants`, `invariants_for`.
  - `key_grant`: `DirtyEmissionReport`, `KeyGrantAdmission`,
    `KeyGrantEmissionPlan`, `KeyGrantProjection`, `MISBUILT_AXIS_RETRY`,
    `SignedKeyGrantRow`, `build_content_set`, `build_epoch_set`,
    `build_set_for_axis`, `build_stream_set`, `check_wrap_algorithm`,
    `dirty_axes`, `emission_outcome`, `emit_dirty_axes`, `emit_input`,
    `held_recipients`, `is_active_member_at`, `judged_by_emission_fold`,
    `key_grant_dimension_of`, `key_grant_row_held`, `mark_emitted`,
    `misbuilt_axes`, `misbuilt_axis_key`, `misbuilt_axis_state`,
    `publish_signed_content_only_occurrence`, `stream_grant_row_instants`,
    `throttle_tick`, `watermark_for_axis`.
  - `key_person`: `each_key`, `held_with`, `roster_with_devices`,
    `speaks_for_a_seat`.
  - `key_plane`: `HeldSigner`, `KeyPlaneApplied`, `KeyRecordPlan`,
    `KeyRecordRowStep`, `KeyRecordWrite`, `KeyRecordWritten`,
    `PlannedRevocation`, `admit_consent_role`, `check_key_record_columns`,
    `held_signer_of`, `insert_held`, `is_held_revocation`, `is_key_plane_row`,
    `key_records_on_the_plane`, `rival_key_record`.
  - `ledger_projection`: `decimal_in_unit`.
  - `licensure`: `licensure_stem_of`.
  - `lineage_witness`: `WitnessStanding`, `declared_witness_quorum`,
    `witness_standing_at`.
  - `load_bearing`: `DEFAULT_CLOSURE_BUDGET`, `complement_is_trustworthy`,
    `contains_attestation`, `treated_as_load_bearing`, `visit_key`.
  - `media_source`: `check_media_source`, `cited_digests`.
  - `membership_acceptance`: `COMPOSER_PLACED_APART_FROM_TARGET`,
    `ComposerPlacement`, `MEMBERSHIP_PROPOSAL_MAX_TTL_SECS`,
    `ROOT_GRANT_GROUP`, `RULE_ACCEPTANCE_MISMATCH`, `RULE_DECLINED`,
    `RULE_MINOR_PUBLIC_ROSTER_ENTRY`, `RULE_OPEN_PROPOSAL_NOT_OPEN`,
    `RULE_PROPOSAL_EXPIRED`, `RULE_REPLY_CONFLICT`, `acceptance_withdrawn_by`,
    `answered_proposal_of`, `as_proposal`, `check_membership_row_shape`,
    `check_officer_reply`, `check_proposer_under_founder_only`,
    `composer_placement`, `env_role`, `group_is_held`, `hold_unless_storage`,
    `is_root_grant_reply`, `is_standing_proposal`, `membership_group_of`,
    `officer_accepted_at`, `opposite_reply_stands`, `replies_of`,
    `replies_to`, `reply_matches`, `reply_withdrawn`, `row_dep`,
    `same_membership_plane`, `standing_proposal_input`,
    `withdrawal_envelope_of`.
  - `mesh_config`: `AuthorAuthority`, `EMERGENCY_MAX_TTL_HOURS`, `GROUNDS`,
    `NAMESPACE_FAMILY`, `ParsedRow`, `RATIFIES`, `ROOT_REF`,
    `back_to_back_reliefs`, `clamp_to_consent`, `env_i64`, `env_nonempty`,
    `env_time`, `expands_beyond`, `fold_mesh_config`, `from_dimension`,
    `in_domain`, `is_mesh_config_dimension`, `kept_reason`,
    `mesh_config_envelope`, `more_restrictive_of`, `owner_defaults`,
    `parse_row`.
  - `migration`: `check_reseal_admission`, `classify_authorship`,
    `classify_shape`, `is_purge`, `is_retracted`, `retracted_count`.
  - `node_state`: `CLOCK_DEPENDENT_FIELDS`, `OVERDUE_SAMPLE_CAP`,
    `PEER_QUOTA_NOTE`, `TARGETED_SIGNALS`, `needs_attention`,
    `peer_quota_band`, `resolve_consent_sla_signal`, `resolve_genesis_signal`,
    `resolve_peer_quota_signal`, `targeted_signals`.
  - `occurrence_admit`: `reproject_held_occurrence_routes`.
  - `operational`: `canonicalize_sets`, `check_licence_payload`,
    `partner_record_of`.
  - `optional_capability`: `OPTIONAL_CAPABILITY_SITES`, `unsupported_is_none`.
  - `read_plan`: `MAX_OWNER_FEED_PAGE`, `MAX_SERVE_PAGE`,
    `MAX_SERVE_PREFIXES`, `PG_SERVE_COMMIT_LAG_SECS`, `POSTGRES_SERVE`,
    `SERVE_LIMIT_OUT_OF_RANGE`, `SERVE_PREFIXES_REFUSED`, `SQLITE_SERVE`,
    `ServeNarrowing`, `ServeSpelling`, `ServedRows`, `check_cursor_version`,
    `check_page_limit`, `check_serve_limit`, `check_serve_prefixes`,
    `commit_safe_head`, `cut_one_past`, `cut_serve_page`, `family_prefix_sql`,
    `owner_binding_items`, `serve_settled_before`, `serve_spelling`,
    `serve_stream_head_statement`, `serve_stream_statement`,
    `trailing_cursor`.
  - `regime`: `REGIME_DIMENSIONS`, `REGIME_FAMILY_STEM`.
  - `renditions`: `HolderClaim`, `check_placement_against`,
    `check_rendition_placement`, `derived_from_of`.
  - `replication_policy`: `ALREADY_HELD`, `RETIRED_FRAMED`, `SETTLE_EXEMPT`,
    `already_held_count`, `kind_index`, `refuse_retired_framed`,
    `replication_policy_manifest`, `replication_policy_sha256`.
  - `roster_head`: `RosterLag`, `answered_after`.
  - `row_type`: `admit_row_type`, `claim_token_under`,
    `served_under_enforcement`.
  - `schema_resolver`: `validate_envelope_against_schema`.
  - `scores`: `WITNESS_DIVERSITY_PREFIX`, `classify_for_audit`,
    `resolve_policy`, `value_of`.
  - `scores_read_audit`: `DeclaredRange`,
    `FEDERATION_READ_PREDICATE_REDACTED`, `PINNING_FAMILIES`, `RetainedCell`,
    `SCORES_READ_LOG_TARGET`, `band_token`, `feasible_bands`,
    `log_scores_read`, `odometer`, `range_for_polarity`.
  - `self_at_login`: `DIMENSION_DELEGATES_TO_AGENT`,
    `DIMENSION_PARTNERSHIP_ACCEPT`, `DIMENSION_PARTNERSHIP_GRANT`,
    `ENVELOPE_KEY_MEMBERS`, `XWING_X25519_LEN`, `check_partnership_shape`,
    `check_transit_kex_pair`, `delegates_to_agent_envelope`, `from_xwing`,
    `other_keys_of`, `owner_is_a_person`, `partnership_accept_envelope`,
    `partnership_envelope`, `partnership_grant_envelope`,
    `same_envelope_key_members`.
  - `self_collective`: `speaks_for`.
  - `self_roster`: `CARRIER`, `DEVICE_DERIVED_ROSTER_KEY_PREFIX`,
    `EDITION2_EVICTION`, `EDITION2_OCCURRENCE`, `IDENTITY_KEY_ID`,
    `IDENTITY_OCCURRENCE`, `PROPOSAL_MEMBER`, `REASON_ROSTER_HEAD_SUPERSEDED`,
    `RosterLoad`, `TARGET_KEY_ID`, `VOID_OUTCOME`, `carried_of_row`,
    `current_head`, `genesis_evicted_since_edition2`,
    `is_device_derived_roster_key_id`, `is_proposal_row`, `landed_outcome`,
    `load_roster_graph`, `open_edition2_receipts`,
    `outside_past_freshness_window`, `proposal_of`, `record_landed`,
    `roster_step`, `void_for_reader`, `with_proposer`.
  - `steward_purge`: `ApplyPurgeOutcome`, `AuthorisedNotice`, `HumanSubject`,
    `INDEPENDENT_ATTESTATION_ID_TABLES`, `NoticeTerms`,
    `PURGE_TOMBSTONE_SUBJECT_PLANE`, `PurgeDryRun`, `PurgeReport`,
    `PurgeState`, `PurgeStatus`, `SAMPLE_LEN`, `authorise_at`,
    `blob_binding_subjects`, `bundle_head_of_statement`, `check_counts`,
    `check_notice_window`, `draft_notice`, `edition2_statements_of`,
    `lineage_of_statement`, `mock_llm_traces`, `notice_terms_of_statement`,
    `person_subject_of`, `record_inadmissible`, `trace_attestation_run_kind`.
  - `sth_form`: `sth_from_json`, `witness_quorum_met`.
  - `stream_receipt`: `RECEIPT_SIGNING_DOMAIN`, `length_prefix`,
    `receipt_signing_bytes`, `receipt_signing_bytes_of`,
    `try_receipt_signing_bytes`.
  - `stream_seal`: `COUNTER_LEN`, `FLAG_LEN`, `PREFIX_LEN`.
  - `stream_sth`: `inline_blob_stream_id`, `parse_stream_id`.
  - `takedown_tombstone`: `notice_basis_of_dimension`.
  - `tier_ingest`: `LOCATION_AUTHORITY_RULE_NOT_SUBJECT`,
    `attestation_reput_verdict`, `community_reput_verdict`,
    `verify_revocation_admission`.
  - `topology`: `is_live`.
  - `transform`: `declares_no_transform`, `is_total`,
    `validate_family_transform_rows`.
  - `transport_admit`: `DestinationVerdict`, `HeldDestination`,
    `PlannedSignedDestination`, `held_destination_verdict`.
  - `two_path`: `decide_all`.
  - `withdrawn_content`: `MAX_SWEEP_PAGE`, `accountability_citation`,
    `bound_shas`, `family_descends`, `row_descends`, `rule_descends`,
    `withdrawal_row_id_of_statement`.

- **Eleven features no host enables, with their modules and dependencies.**
  `cirislens_scheduled_tasks`, `cirislens_continuity_awareness`,
  `cirislens_feedback_mappings`, `cirislens_sequence` and
  `cirislens_occurrence` (the agent-local tables), `registry_key_escrows`,
  `cirisnode` (`src/cirisnode`, `Engine::node_core_service`,
  `NodeCoreDispatch`, `PyEngine.node_core_service`, the `cirisnode_*` wheel
  surface and `PerceptualHashMatcher` glue), `extract` (`pipeline::extract`,
  `ExtractStage`, `PipelineState::features`, `PipelineSidecar::features`,
  `read_features` / `write_features` / `update_features_batch`, the post-insert
  extract step of ingest), `scrub-ort` (`ort_loader`, the ORT NER backend),
  `debug-tools` (`ciris_persist::debug`, `panic_count`,
  `install_panic_logger`) and the `ledgers` service (`LedgerService` and its
  backends; `ledgers::standard` stays, because admission uses it). Also the
  empty flags `c-abi`, `peer-replicate`, `default-pipeline-ml` and
  `default-sovereign-light`. `Engine.next_sequence` leaves the wheel. Their
  migrations stay (shipped migrations are immutable). Dependencies dropped:
  `backtrace`, `ort`, `ndarray`. `pyproject.toml`'s maturin feature list, the
  feature matrix, the mobile and iOS feature lists, and the mutation scope
  `scope-s1-cirisnode` follow. Benches `sequence_contention`,
  `occurrence_registry` and `storage_floor` go with the services they measured.
  Two `evidence/cc_impl.tsv` rows are repointed (`CLM-subject_kind` to
  `LEGAL_BASES`; the cirisnode row of `CLM-takedown-notice-row` is dropped,
  its `ask::produce::takedown_notice` row stays).

- **The `server`, `secrets-server`, `secrets-client`, `tls` and `queue`
  features, with their modules and dependencies.** Deleted: `src/server` (the
  axum router, `TrustRootStatements`, `trust_root_router`,
  `TRUST_ROOT_STATEMENTS_PATH`), `secrets::client` (`FederatedSecretsClient`),
  `secrets::wire`, `queue` (`spawn_persister`, `IngestHandle`,
  `PersisterHandle`, `QueueError`, `DEFAULT_QUEUE_DEPTH`) and `journal`
  (`Journal`, `JournalError`, the redb file journal). The Postgres pool connects
  without TLS (`NoTls`); a remote database needs a host-side tunnel. Dependencies
  dropped: `axum`, `tower`, `http-body-util`, `reqwest`, `url`,
  `tokio-postgres-rustls`, `rustls`, `rustls-native-certs`, `redb`. `_pyffi`
  no longer implies `queue`. `tests/trust_root_route.rs`, `benches/queue.rs` and
  the queue scenario of `tests/qa_harness.rs` go with them.

- **Public items with no caller in Persist or any host, deleted** (namespace,
  replication, genesis, store, pipeline, ingest, scope, cache and detection
  modules): `ABSENCE_CLAIM_STATUSES`, `absence_falsifier`,
  `accord_manifest_v2_preimage`, `admits_local_tier`,
  `admits_membership_proposal`, `as_scope`, `assemble_corpus_want_wire`,
  `buckets_for_window`, `check_federation`, `CI_AXES`, `ci_axes_for_field`,
  `CompositeSignatureBlock`, `default_inbound_pipeline`,
  `DEFAULT_LOCK_TIMEOUT_SECONDS`, `default_mmap_bytes`,
  `default_outbound_pipeline`, `default_speak_pipeline`, `DeleteSummary`,
  `detection_envelope`, `distinct_real_processors`, `evict_expired`,
  `FieldConformance`, `founder_key`, `freshness_floor_spec`,
  `gated_uncatalogued_families`, `GENESIS_2_SHA256`,
  `identity_template_preimage`, `ImportedOffer`, `ImportedSeat`,
  `invalidate_members`, `invalidate_occurrence`, `is_family_registered`,
  `is_literal_family_prefix`, `is_noop`, `is_unassigned`,
  `KNOWN_UNASSIGNED_FIELDS`, `LOAD_BEARING_PREDICATE_KINDS`,
  `load_bearing_trigger_families`, `may_advertise`, `MIN_DOMINANCE_RATIO`,
  `minimal_pipeline`, `not_admitted_axis_reading`, `payload_path`,
  `persist_owns`, `persist_placement_fields`, `PipelineEnvelope`,
  `project_detection_row_under`, `projection_plane`, `RecipientVerdict`,
  `refuses_boot`, `refuse_unsigned_trace_crossing`,
  `remember_cohort_affinity`, `RootedTrustRoot`, `SCHEMA_VERSION_V1`,
  `SCRUB_FIELDS`, `scrub_with_ner`, `seed_registry_source`, `set_score`,
  `shares_cohort_with`, `SIG19_EARLIER_FORM`, `sweep_expired`, `total_seen`,
  `TRACE_AGENT_SIGNER_AMBIGUOUS`, `TRACE_AGENT_SIGNER_NOT_HELD`,
  `TRACE_BLOB_NOT_HELD`, `TRACE_DEK_NOT_HELD`, `trace_signer_is_agent`,
  `TRACE_SIGNER_NOT_AGENT`, `TRACE_UNSIGNED_LOCAL_ONLY`,
  `VENDORED_CONSTITUTION_REV`, `VENDORED_SEED_REGISTRY_SHA256`,
  `verify_accord_manifest_v2_with_key`, `version_segment_required`,
  `visibility_for`, `was_stored`, `watermark_bytes`, `with_executor`.   Also
  the `scripts/gen_real_custody_fixture.py` fixture generator and its
  output, the one-off `v62_read_inventory.py`, `v62_readsites.sh` and
  `kernel_diff_counts.py` tools, and the `v62-lane.yml` workflow.
- **The capsule FFI (S-CAPS).** `ffi::directory_capsule` (`DirectoryOp`, `DirectoryOpResult`, `DIRECTORY_ABI_VERSION`), `ffi::executor_capsule`, `ffi::signer_capsule`, `ffi::outbound_queue_capsule` and `ffi::capsule_names` are deleted whole, with the 8 PyEngine capsule methods (`blob_storage_capsule`, `executor_capsule`, `federation_directory_capsule`, `outbound_queue_capsule`, `outbound_queue_ops_capsule`, `runtime_handle_capsule`, `signer_ops_capsule`, `trust_scoring_capsule`), their `.pyi` stubs and taxonomy rows. `verify::hybrid::HybridPolicy` (an alias into the capsule) is deleted. No host named a capsule method or type.

- **Dead pre-v62 `Engine` methods (S-ENG purge, 43 items).** No host, test or other code reaches them: `held_for_a_roster`, `note_if_grammar_stranded`, `local_or_family_predicate`, `import_baked_genesis`, `emit_telemetry_metrics`, `with_replication_config`, `with_cache_mode`, `with_trace_signer`, `current_disk_pressure`, `run_consent_expiry_sweep`, `is_load_bearing`, `may_release_copy`, `sweep_candidates_batch`, `evict_fountain_content_for_disk_pressure`, `install_storage_budget_v1`, `get_installed_storage_budget_json`, `descend_aggregated_sources`, `evict_aggregated_tier`, `federation_blob_bytes`, `sign_domain`, `backfill_trace_attestations`, `actor_composite_signer`, `sweep_enter`, `sweep_widen`, `after_emit`, `held_row_state`, `withdrawn_content_sweep_state`, `withdrawal_target`, `receive_and_persist_pre_verified`, `local_or_family_parts`, `propose_membership`, `abandon_stream`, `sweep_agent_routes_at_boot`, `rekey_family_member_add`, `get_blob_for_viewer`, `chunks_of_manifest`, `dag_contains_chunk`, `row_type_report`, `record_mesh_config_row`, `DETECTION_POLL_INTERVAL`, `subscribe_detection_events`, `FILE_MODERATION_DUTY_UNSUPPORTED`, `plaintext_dag_provenance`. The module functions they wrapped (for example `federation::load_bearing::is_load_bearing`, `federation::row_type::row_type_report`) stay.

- **PyEngine methods no host calls (S-PY purge, 254).** Deleted from the wheel with their `.pyi` stubs and taxonomy rows, no alias (a host that called one gets `AttributeError`): `abandon_stream_json`, `accord_threshold`, `active_community_members_json`, `active_family_members_json`, `add_peer_record_json`, `admission_cache_stats`, `aggregate_audit_chain`, `aggregate_llm_costs`, `aggregate_scoring_factors`, `aggregate_scoring_factors_batch`, `aggregate_scoring_factors_stream`, `aggregate_scrub_stats`, `attestation_insert_local_many`, `attestation_upsert_local_many`, `audit_chain_proof`, `audit_signing_preimage`, `backfill_trace_attestations`, `blackhole_list_json`, `blackhole_prune_expired_iso`, `blackhole_record_hit`, `blackhole_remove`, `blackhole_upsert`, `blob_provenance_from_attestation_json`, `body_sha256`, `build_corpus_want_v1`, `build_storage_budget_v1`, `cache_budget_bytes`, `cache_usage_bytes`, `cancel_outbound`, `canonicalize_envelope`, `capacity_state_json`, `ceremony_get`, `ceremony_list`, `ceremony_update_status`, `chunks_of_manifest_json`, `cirisgraph_traverse_k_hop`, `cirisnode_amend_goal_json`, `cirisnode_cast_vote`, `cirisnode_count_delivery_attestations`, `cirisnode_get_credits_ledger`, `cirisnode_get_expertise_ledger`, `cirisnode_get_goal_json`, `cirisnode_list_contributions`, `cirisnode_list_delivery_attestations`, `cirisnode_list_goals_json`, `cirisnode_list_takedowns_for_filtered_json`, `cirisnode_list_votes`, `cirisnode_put_contribution`, `cirisnode_put_goal_json`, `cirisnode_put_moderation_event`, `cirisnode_put_reconsideration_attestation`, `cirisnode_put_reconsideration_request`, `cirisnode_put_slashing_attestation`, `cirisnode_read_vote_weight`, `cirisnode_recant_goal_json`, `cirisnode_rehome_ledgers`, `cirisnode_retire_goal_json`, `cirisnode_routable_contributors`, `cirisnode_update_credits_ledger`, `cirisnode_update_expertise_ledger`, `claim_pending_outbound`, `clear_active_halt`, `close_blocking`, `cohort_scope_crypto_tier`, `community_dek_set_retain_past_epochs`, `community_trust_consent_json`, `compare_wholeness_witnesses_json`, `conscience_override_rates`, `consent_role_json`, `consumer_count`, `continuity_get_latest`, `continuity_record`, `continuity_record_reactivation`, `corpus_shape`, `corpus_want_admits`, `count_identity_changes`, `count_overrides`, `cross_agent_divergence`, `current_sth`, `dag_contains_chunk`, `debug_canonicalize`, `deferral_list_active`, `deferral_resolve`, `delegates_to_graph`, `delegations_to_json`, `deregister_consumer`, `deregister_occurrence`, `descend_aggregated_sources`, `describe_crossing`, `disk_pressure_state`, `engine_handle`, `enqueue_outbound`, `envelope_vocabulary`, `escrow_create`, `escrow_get`, `escrow_list_for_key`, `escrow_list_for_org`, `escrow_set_status`, `evict_aggregated_tier`, `evict_fountain_content_to_tier`, `federation_directory_query`, `federation_list_trusted_keys`, `federation_lookup_trust`, `feedback_list`, `feedback_list_for_thought`, `feedback_record`, `get_active_halt_json`, `get_aggregation`, `get_blob_for_viewer`, `get_calibration_bundle_by_version`, `get_classifications`, `get_current_calibration_bundle`, `get_detection_events`, `get_edge_detection_events`, `get_features`, `get_fountain_content`, `get_installed_storage_budget_json`, `get_repository_statistics`, `get_retention`, `get_scope_blob`, `has_blob_json`, `hash_chain_gaps`, `heartbeat_occurrence`, `incident_correlate`, `incident_transition`, `initiate_classical_kex_b64`, `initiate_hybrid_kex_b64`, `install_storage_budget_v1`, `is_load_bearing_json`, `keyring_storage_kind`, `latest_stream_sth`, `ledger_advance_head`, `ledger_conservation_fold`, `ledger_derive_id`, `ledger_detect_double_head`, `ledger_get`, `ledger_latest_checkpoint`, `ledger_list_entry_ranges`, `ledger_list_for_owner`, `ledger_list_fork_evidence`, `ledger_put_checkpoint`, `ledger_put_entry_range`, `ledger_record_fork_evidence`, `ledger_register`, `ledger_verify_chain`, `list_aggregations_at_level`, `list_communities_for_member_json`, `list_community_membership_revocations_for_json`, `list_consent_revocation_promotion_overdue_json`, `list_consent_revocation_promotion_overdue_readonly_json`, `list_consumers`, `list_delivery_receipts_for`, `list_derived_json`, `list_families_for_member_json`, `list_family_membership_revocations_for_json`, `list_federation_keys`, `list_identity_occurrences_for_json`, `list_key_registration_history`, `list_live_occurrences`, `list_llm_calls`, `list_outbound`, `list_purge_bundles_since_json`, `list_retention`, `list_signed_identity_occurrences_for_json`, `list_signed_transport_destinations_since`, `list_subscriptions`, `list_witness_equivocations_json`, `lock_get`, `lock_release`, `lock_try_acquire`, `lookup_community_json`, `lookup_family_json`, `lookup_identity_for_occurrence_json`, `lookup_keys_for_identity`, `lookup_signed_record_by_content_hash`, `maintenance_archive_expired`, `maintenance_vacuum`, `mark_ack_received`, `mark_replay_resolved`, `mark_transport_delivered`, `mark_transport_failed`, `match_ack_to_outbound`, `may_release_copy_json`, `minter_of_blob_json`, `nodes_stewarded_by_json`, `outbound_counts`, `outbound_status`, `peek_sequence`, `peer_metadata_for_json`, `peer_quota_observation_json`, `provenance_chain`, `publish_change`, `purge_ledger_tsv`, `put_aggregated_tier`, `put_edge_detection_event`, `put_fountain_content`, `put_scope_blob`, `put_wholeness_witness_json`, `register_occurrence`, `rekey_family_member_add_json`, `rekey_self_occurrence_add_json`, `replay_abandoned`, `respond_classical_kex_b64`, `respond_hybrid_kex_b64`, `row_type_report_json`, `run_consent_expiry_sweep_json`, `run_retention`, `scheduled_task_list_due`, `scheduled_task_update_after_trigger`, `scheduled_task_upsert`, `seal_stream`, `seal_trace_statement`, `seat_community_member_json`, `secrets_get_access_logs`, `secrets_is_healthy`, `secrets_retrieve_secret`, `secrets_store_secret`, `set_classifications`, `set_features`, `set_perceptual_hash_matcher`, `set_retention`, `set_trust_threshold`, `sign_stream_sth_json`, `storage_budget_supersedes`, `stream_chunks_json`, `stream_consistency_proof`, `stream_inclusion_proof`, `subscription_count`, `sweep_ack_timeouts`, `sweep_expired_claims`, `sweep_ttl_expired`, `telemetry_list_metrics`, `telemetry_record_metric`, `telemetry_record_metrics_batch`, `telemetry_snapshot`, `temporal_drift`, `ticket_assign`, `trace_summary_extraction`, `tsdb_count_edges_by_relationship_in_window`, `tsdb_get_summary`, `tsdb_query_summaries`, `unwrap_dek_v2_b64`, `update_peer_alias`, `update_peer_notes`, `update_peer_policy`, `update_peer_trust`, `validate_envelope_canonical_form`, `verify_coord_check_observed_region`, `verify_coord_compare_for_merge`, `verify_coord_constants_json`, `verify_corpus_want_v1`, `verify_storage_budget_v1`, `wholeness_witness_root_hex`, `wrap_dek_for_recipient_v2_b64`. The matching Rust `Engine` methods are not touched by this item; the `python/` and `tests/python` surface that exercised only these (`test_cirisnode_rows_surface.py`, `test_goal_rows_surface.py`, the retention, change-feed and cohabitation cases of `test_sqlite_engine.py`, the `close_blocking` cases of `test_teardown_surface.py`) is deleted with them.

- **`ReconsiderDosGuard` and the locale Merkle surface.** The wheel's
  `ReconsiderDosGuard` class, `Engine.locale_leaf_hash_hex`,
  `Engine.verify_locale_inclusion_json` and `Engine.locale_merkle_root_hex`
  are gone with `src/ffi/wheel_reconsider_dos.rs` and
  `src/ffi/wheel_locale_merkle.rs`, their `.pyi` stubs, the
  `ciris_persist.ReconsiderDosGuard` export and their taxonomy rows. No host
  called them (the Agent deleted its copies in 2.9.7). Neither kept state in a
  table.

- **`subject_binding`, `bind_subject_into_envelope` and
  `verify_envelope_binds_subject`** (`federation::admission`), the earlier
  bound-envelope form of a key record's subject. An edition-2 key record is a
  `key:record` statement and binds its subject in its own bytes. The
  `test_support` conferral fixture no longer binds a subject into its envelope.

- **The retired accord directory-capsule ops** `PutAccordDecision`,
  `PutAccordParticipation` and `PutAccordProposal` (`DirectoryOp`). They have
  refused `Unsupported` and read nothing since v62.0.0. **`DIRECTORY_ABI_VERSION`
  14 to 15**: a consumer built against 14 that still sends one gets a
  deserialize error, which is still a refusal. The `test_support`
  `Identity::member` no longer returns a Verify `ThresholdMember` (it returns a
  local two-key struct) and `founder_member` is gone.

- **The earlier accord quorum.** `federation::accord_carriage` and
  `federation::accord_quorum` (the proposal, participation and decision
  objects, the evidence carriage and its re-tally) are deleted, with:
  - the `FederationDirectory` methods `get_accord_proposal`,
    `list_accord_proposals_by_anchor`, `list_accord_proposals_by_payload`,
    `list_accord_participations`, `get_accord_decision`,
    `list_signed_accord_quorum_evidence_since` and
    `apply_replicated_accord_evidence`, their capsule ops and results, their
    store and directory-double implementations, and their `bounded_reads` and
    connection-class rows (`ActiveHalt` moves to `federation::types`);
  - `Engine::list_signed_accord_quorum_evidence_since`,
    `Engine::apply_replicated_accord_quorum_evidence` and
    `Engine::rematerialize_role_withdrawals`, and the `PyEngine` methods
    `list_signed_accord_quorum_evidence_since`,
    `apply_replicated_accord_evidence`, `rematerialize_role_withdrawals`,
    `get_accord_proposal_json`, `list_accord_proposals_by_anchor_json`,
    `list_accord_participations_json`, `get_accord_decision_json` and
    `purge_notice_signing_payload_json`;
  - `canonical_withdrawal_payload_sha256`, `withdraw_accord_role` and
    `withdraw_infra_attest_role` (and their `_over_roster` forms),
    `op_withdraw_role`, `check_canonical_role_admission*`,
    `check_infra_attest_role_admission*` and the three `OP_*` tokens;
  - `steward_purge::notice_signing_bytes` and `notice_terms` (the edition-2
    path is the `takedown_notice` draft);
  - the `Error` variants `AccordProposalNonceReused`, `AccordEvidenceUnverified`
    and `AccordEvidenceCarrierMalformed`.
  `check_accord_role_admission_over_roster` no longer materializes role
  withdrawals before it consults them. Nothing writes or reads the tables
  `accord_proposal`, `accord_participation`, `accord_decision` and
  `accord_proposal_nonce_claim` any more; they are not dropped in this release.
- **The hardware-attestation policy module** (`federation::hardware_attestation`
  and the I185 Android custody witnesses), with:
  - `HardwareAttestationPolicy`, `AttestationEvidence`, `GenerationCustody*`,
    `HardwareType` helpers, `hardware_class_multiplier` and the rest of the
    module's items, and `tests/accord_holder_real_custody.rs`;
  - the `FederationDirectory::hardware_attestation_policy` method, the sqlite
    and postgres policy fields and their setters, and the capsule op and result
    `HardwareAttestationPolicy` (the same `DIRECTORY_ABI_VERSION` 15 as above);
  - the `Error` variants `AccordHolderRequiresAttestationEvidence`,
    `HardwareTypeNotAccepted`, `AttestationEvidenceIncomplete` and
    `AttestationEvidenceStale`;
  - four CC evidence rows that pointed into the module (`CLM-hardware-custody-vocabulary`,
    `CLM-nsproc-attestation-evidence`) and the `admit_key_record` rows in
    `store/parity.rs`.
  `federation_keys.attestation_evidence` (and its V048 accord-holder trigger)
  stays: it is stored and read, no longer judged. Server needs none of the types.
- **The earlier-form accord family roster read in `duty_holders_for_federation`.**
  It sat behind `earlier_form_doors_shut()`, a constant `true`, and could not
  run: a node holding no genesis bundle is refused as before. The accord-group
  statement refusal now names `"humanity-accord"` as its own constant
  (`edition2::group::HUMANITY_ACCORD`) instead of Verify's
  `HUMANITY_ACCORD_FAMILY_KEY_ID`.

- **The old-mesh admission gates and roster helpers no host calls
  (`federation::admission`, `federation::types`, `federation` root).** Public
  Rust items removed, none re-exported under another name:
  - `admission` gates: `check_trace_dimension_admission`,
    `check_namespace_family_registered`, `check_dimension_case_rule`,
    `check_score_within_declared_polarity`, `check_ledger_binding_admission`,
    `check_private_use_not_federatable`,
    `check_substrate_self_report_attester` and `_at`,
    `check_capacity_never_local`, `check_capacity_not_self_attested`,
    `check_local_tier_eligibility`, `check_consent_record_admission`,
    `verify_consent_record_transit_ingest`, `verify_caller_signed_local_row`,
    `check_owner_binding_signer_kind`, `check_attestation_tier_vocabulary`,
    `check_targeted_cohort_requires_federation_tier`,
    `check_delivery_mode_vocabulary`, `check_content_hash_hex`,
    `check_revocation_scrub_skew`, `check_revocation_anti_rollback`,
    `check_retraction_not_backdated`, `check_withdraws_admission_as_admitted`,
    `check_root_voice_signer`, the `check_*role_admission*` family
    (`check_co_steward_role_admission`, `check_privileged_identity_type_admission`,
    `check_accord_role_admission_over_roster` and their `_over_roster` forms),
    the `check_infrastructure_*` trio and `is_conformant_infrastructure_record`,
    `validate_family_members`, `verify_signed_transport_destination`,
    `local_row_instant`, `local_write_instant_form_violation`,
    `DimensionAdmissionPolicy::check_conferred`.
  - trust-grant preimages: `trust_grant_signing_bytes` (`_v1`),
    `trust_revocation_signing_bytes` (`_v1`), `check_trust_revocation_authority`,
    `TRUST_GRANT_DOMAIN_V1`/`_V2`, `TRUST_REVOCATION_DOMAIN_V1`/`_V2`,
    `TRUST_PLANE_OPS`.
  - the helper surface: `is_infra_attest` and `_effective`,
    `holds_canonical_conferral`, `presents_canonical_conferral`,
    `names_canonical_conferral`, `canonical_conferral_coscrub`,
    `subject_of_content`, `duty_holders_for_federation`,
    `moderation_subject_digest`, `reconsideration_target_subjects`,
    `community_authority_set_for`, `affiliation_of_binding`,
    `owner_binding_on_behalf_of`, `is_term_bearing_edge`,
    `is_strict_majority`, `RootGrantReading`, `RootGrantView`, `MachineOwner`,
    `LicensureIssuance`, and the refusal-reason and family-stem constants
    that only those gates read (`INFRA_RULE_*`, `TRUST_ROOT_RULE_*`,
    `ROOT_GRANT_*`, `OFFICER_APPOINTMENT_*`, `TERM_*`, `*_DIMENSION_PREFIX`,
    `REGISTERED_FAMILIES_HELD_SHUT`, `STAGED_GOVERNED_FAMILIES`,
    `UNREGISTERED_GATED_FAMILIES`, and others).
  - `federation` root: `active_roster_at`, `removed_key_ids_at`,
    `community_subkind`, `is_node_bearing_key`, `is_node_bearing_key_at`,
    `node_bearing_of`, `node_bearing_at_with_next`,
    `community_node_bearing_seats`, `community_key_selves`,
    `family_key_selves`, `family_member_as_roster_member`,
    `roster_member_as_family_member`, `roster_row_signer_set`,
    `first_evidence_ref`, `StandingVerdict`, `RosterAuthority`,
    `RosterRules::of_community` and `with_persons`, `Error::is_duplicate_key`,
    and the `DEVICE_REKEY_RULE_*` and `ROSTER_AUTHORITY_RULE_NOT_ESTABLISHED`
    reason tokens.
  - `types`: `identity_type::{AUTHORITY_CONFERRING_IDENTITY_TYPES, CO_STEWARD_ROLES,
    SELF_REPORT_IDENTITY_TYPES, ConferralMode, conferral_mode}`,
    `delegation_scope::{SCOPE_CONSENT_REVOCATION, SCOPE_TAKEDOWN, SCOPE_LICENSE,
    SCOPE_GRANT, is_legacy_agency_scope}`, `consent_role::NON_MEMBERS`,
    `decision_rule::{UNANIMOUS, MAJORITY, QUORUM_PREFIX, WEIGHTED_PREFIX,
    CUSTOM_PREFIX, REVERSE_QUORUM_PREFIX}`, `is_pqc_complete` on `Attestation`,
    `KeyRecord` and `Revocation`, `KeyRecord::is_pqc_pending`,
    `LocalAttestationInput::{bind_for_signing, into_caller_signed_row}` and
    `PeerPolicyBlob::into_value`.
  The matching `evidence/cc_impl.tsv` rows (24) leave with them; the
  `one_consent`, `one_standing` and `one_threshold` ratchets drop their entries
  for the deleted sites.

- **Second sweep: items left unreached after the purge slices merged.** Public
  Rust items removed: `ACCORD_ROLE_ADMISSION`, `AFFILIATION_COUNTERSIGN_ROLE`, `AbandonReport`, `CANONICAL_ROLE_ADMISSION`, `CANONICAL_WITHDRAW_AUTHORITY`, `COMMUNITY_DECLARED_DUTIES_MEMBER`, `CONSENT_EXPIRY_SCAN_CAP`, `CORE_DUTY_SCOPES`, `ClaimParams`, `ClosureCompleteness`, `ClosureMember`, `CohortCentroid`, `ConsentCausalEdge`, `ConsentDecaySweepReport`, `ConsentExpirySweepReport`, `DEFAULT_SWEEP_BATCH`, `DelegateStanding`, `FederationDirectoryFilter`, `HeldRowState`, `INFRA_ATTEST_ROLE_ADMISSION`, `InstantFormPass`, `KeyringSignerHandle`, `LEDGER_STANDARD_VERSION`, `LEGITIMACY_SOURCE`, `LabelCount`, `LineageCosignOutcome`, `LoadBearingClosure`, `MAX_SCAN_PAGES`, `MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN`, `MIN_SWEEP_INTERVAL`, `MisbuiltAxisState`, `NODE_GIVES_NO_CONSENT`, `OPEN_SELF_ADMIT`, `PipelineSidecar`, `ProjectionMetadata`, `RECONSIDERATION_OUTCOME_MEMBER`, `RETIRED_FAMILIES`, `ROOT_REQUIRING_GATES`, `ReachabilityVerdict`, `RecipientBasis`, `RowTypeReport`, `SCOPE_NETWORK_PRESENCE`, `SELF_AT_LOGIN_DELEGATION_SCOPE`, `SETTLEMENT_DIMENSION_PREFIX`, `SUBJECT_KIND`, `Standardization`, `TRACE_DIMENSION_PREFIX`, `TraceBackfillReport`, `TrustEdge`, `TrustNode`, `TrustTopology`, `UNMATCHED_EXAMPLES`, `UnregisteredRowType`, `VerifyOutcome`, `accord_roster_seated`, `admit_local_row_type`, `aggregation_member_commitment_from_hex`, `amend_goal`, `build_trust_topology`, `capacity_state`, `causal_edge`, `check_revocation_subject`, `check_settlement_admission`, `check_strictly_wider`, `composer_dimension_would_refuse_total`, `consent_role_of`, `consenting_identity`, `constitutional_seat`, `contest_evidence_id`, `contest_evidence_json`, `corpus_want_admits`, `corpus_want_preimage`, `descend_aggregated_sources_on_backend`, `duty_set_in_force`, `envelope_names_cohort_target`, `envelope_subject_kind`, `evict_aggregated_tier_on_backend`, `expiry_record_for`, `fork_kind_str`, `founders_hold_authority`, `grant_chain_instant`, `grant_lapse_instant`, `held_row_state`, `identity_type_is_person`, `is_counted_row`, `is_duty_scope`, `is_never_withdrawn`, `is_origin`, `names_pointer_owner`, `note_unmatched_dimension`, `notice_dimension`, `only_the_key_pattern_refuses`, `project_trace_events_from_attestation`, `put_goal`, `recant_goal`, `require_constitutional_root`, `require_seated_accord_roster`, `resume_after`, `retention_action_with_retain_window`, `retire_goal`, `row_type_report`, `run_consent_expiry_sweep`, `serve_position`, `sign_corpus_want_wire`, `sign_sig19`, `sign_storage_budget_wire`, `sign_wholeness_witness`, `single_thread`, `storage_budget_supersedes`, `substrate_self_report_would_refuse_total`, `sweep_agent_routes`, `unregistered_admitted_total`, `verdict_json`, `verify_corpus_want_wire`. Items still named by a test of live code, by an
  evidence row or by a door stub stay for a later pass.

### Changed (breaking)


- **Third sweep: thirteen items named only by registry rows and prose.**
  `RECOGNIZED`, `AUTHORIZED_REVIEW`, `is_recognized` and `check_admissible`
  (`consent_role`), `check_trust_grant_authority`, `check_reseal_seal_admission`,
  `check_observed_region`, `check_revocation_envelope_binding`, `brief_json`,
  `record_mesh_config_row`, `may_release_copy`, `anti_entropy_satisfied` and
  `VENDORED_FAMILY_PREFIXES`.
- **`ciris-kernel` 0.7.0.** The kernel pin moves from tag `kernel-v0.6.28` /
  `"0.6"` to `kernel-v0.7.0` / `"0.7"` (commit 9d6ca5cc). The release adds one
  export, `key_end::first_key`, and changes no trait or reading.
- **CIRISVerify 24.1.0.** All seven CIRISVerify dependency lines (`ciris-keyring`,
  `ciris-verify-core`, `ciris-host-abi`, `ciris-crypto`, and the three
  target-specific entries) move from tag `v23.16.0` / `"23"` to tag `v24.1.0` (commit
  a9e1ca6) / `"24"`, and `pyproject.toml` requires `ciris-verify>=24.0.0,<25`.
  24.1.0 adds only the `link` feature of `ciris-crypto` and `ciris-keyring`, which
  Persist does not enable. `ecdsa` locks at 0.17.1.
- **The edition-2 trust-root body is served at `GET /v1/trust-root/statements`
  by the host, not by Persist.** The body is
  `{"statements": ["<lowercase hex>", ...]}`, built by
  `Engine.trust_root_statements_response_json` from
  `federation::edition2::genesis::genesis_statements`. Persist serves no HTTP
  route (the `server` feature and `trust_root_router` are deleted, see
  Removed); Server mounts the route. `/v1/trust-root/bundle` and its alias
  `/v1/steward-key` must stay unserved (404): old Verify clients (20.x-23.x)
  parse the v4 body at those paths and must never be answered with edition 2.
  The release pre-flight (`scripts/preflight_trust_root.py`,
  `build_manifest.sh preflight`) reads the new path: a 404 there is "not yet
  served" (until Server 0.7.0) and passes with a notice; 409 and other
  statuses refuse.
- **`Engine.trust_root_bundle_response_json` is renamed
  `trust_root_statements_response_json`** (PyEngine and `.pyi` too), no alias.
  No caller was found in the Server, Edge or Agent checkouts.

### Changed

- **The release pre-flight (`scripts/preflight_trust_root.py`) accepts the
  edition-2 trust-root body** `{"statements":[hex, ...]}` that the host
  serves at `/v1/trust-root/statements`. The gate stays a gate: it refuses an empty
  list, a non-list, and any statement that is not non-empty lowercase hex of
  even length. It checks structure only (the statements are CBOR; Persist's
  `put_genesis_bundle` verifies them). The v3 `bundle` and `stewards` shapes
  are still accepted, so the tag job does not go red in the window before the
  registry changes what it serves.
- **`JcsCanonicalizer` calls `serde_jcs::to_vec` directly.** It called
  CIRISVerify's `jcs::canonicalize`, which Verify 24.0.0 deletes. The byte
  equality against the in-tree RFC 8785 reference is retargeted to
  `serde_jcs`; the same swap is made in the `purge_digest_v2` invariants test.
- **`JcsCanonicalizer` calls `serde_jcs::to_vec` directly.** It called
  CIRISVerify's `jcs::canonicalize`, which Verify 24.0.0 deletes. The byte
  equality against the in-tree RFC 8785 reference is retargeted to
  `serde_jcs`; the same swap is made in the `purge_digest_v2` invariants test.
- **`ciris_verify_core::ceg_outbox::SCHEMA`** is no longer used: the
  generation-custody attestation's schema tag is Persist's own
  `hardware_attestation::CEG_SCHEMA` (`"ciris.ceg.signed-object.v1"`, the same
  bytes). The hardware-attestation module stays (Server imports its types).
  The comment in `android_custody_invariants.rs` that called the Android arm
  "live" is corrected: `check_structure` has no production caller in Persist.

### Carried from 62.11.0 and 62.12.0

**Kernel 0.6.28 (superseded by 0.7.0 below).** `ciris-kernel` re-pinned from `kernel-v0.6.26` to
`kernel-v0.6.28` (0.6.27 changes the adapter traits; 0.6.28 regenerates the
tables from CC `v1.0-rc24-pre2`).

- The adapter states what kernel 0.6.27 requires: `SeatRow::author()` (on an
  owner binding, the payload's `author`; `None` on any other row) and
  `RouteRow::self_scoped()` (a binding's stated `cohort_scope` is `self`; a
  row that states none is read at `federation`, as the door reads it).
- **`Engine::key_ever_bound(key)` and `Engine::key_linked_bound(key)`** over
  the kernel's `route::ever_bound` and `route::linked_bound` (CC 5.4.6 item 1:
  an identity is anonymous "from its first run or never"; a key is announced
  by a binding of its own or by a link to a key that was). The links are
  `seat::linked_keys`: its owners by an owner binding (live or ended), the
  keys of a self roster it is or was seated in, the keys of its person. The
  kernel's rule is to ask both at a key's first entry and only
  `key_ever_bound` after. A key that only cosigned a statement is no link.
  Persist adds no rule. A read that follows more than 1,000 keys is refused
  (`BoundError::TooWide`). Witnessed on both backends
  (`tests/kernel_bound_63.rs`).
- **The Constitution is re-vendored from `v1.0-rc24-pre2`** (`a6405c2c`, from
  `v1.0-rc24-pre1` `ac10449b`): `family_model.json` (the `key:revocation`
  signer rule is a table row, its signers the key itself or the owner of the
  subject; a `session:*` renewal's `held_since`), `csd4_chain.json` (two
  claims added, `CLM-revocation-two-sources` and `CLM-key-grant-sealer-forward`)
  and `namespace_registry.json` (`_meta.source_sha256` only; the grammar is
  unchanged, 195 families). The pins move with them and
  `scripts/check_vendored_cc.sh` passes at the recorded tag.
- The vendored `tests/fixtures/kernel/seat.json` is re-vendored from the tag
  (its rows state their payload `author`).

- **A row waiting on one voice's key names it, the same on every backend.**
  `verdict::row_state` rechecked one statement of a row, whichever voice the
  store listed first, so a row whose waiting voice was not that one answered
  `Waiting` with an EMPTY reason on one backend and `waits_on_key` on the
  other. It now orders a row's voices by statement id and, for a row not yet
  concluded, rechecks every voice for the key it waits on. Witnessed on both
  backends (`tests/pipeline_non_node.rs`).
- **The non-node pipeline, witnessed on this side.** Server's recipe for a build
  pipeline whose key no engine of the reading store holds, on both backends
  (`tests/pipeline_non_node.rs`): its key record as `node` with no
  `valid_until`; `owner_binding_draft` and `submit_owner_binding` answer
  `Waiting(waits_on_node_voice)`; the pipeline's `further_voice` through
  `submit_voice` answers `Seated`; a `pipeline_grant` of `infra:attest` for
  one project voiced by two holders confers nothing until the owner's
  `grant_acceptance_draft`, then reads in force by its row and by the key.
  A witness only; no behaviour changes.
- **`Engine::list_canonical_servers` answers from the serve seats in force.** It
  read every node key record with a `LIKE` scan (over 20 s on canonical-1, on
  postgres) and kept the seated ones; it now reads the seats of the genesis
  bundle in force, each with its stored key record, stable-sorted by key, on
  both backends. The return type is unchanged. Removed: the backends' own
  `list_canonical_servers` and `admission::canonical_servers_among`. No
  behaviour differs: Verify's placement refuses a seat whose record is not
  `identity_type == ["node"]` (`SeatNotNode`).
  Witnessed on both backends (`tests/list_canonical_servers.rs`).
- **`counted_withdraw` with no `head` derives it from the target.** A counted
  withdrawal states the counted head it stands on; with `head` `None` it is now
  the target's own row id (for a duty conferral not yet changed, the newest
  counted change over the object), so a None-head withdrawal of a duty seat
  concludes under the same counts as the explicit head. An explicit `head` is
  written as before. Witnessed on both backends
  (`tests/server_writes_62_10_duty.rs`).
- **`ask::in_force::device_grants_by(dir, owner, at_ms)` (for Server).** The mirror of
  `device_grants_to`: the device grants an owner made (proven author, same
  filters), as `OwnerGrant { client, grant, voiced_by_client }`; a grant its
  client has not voiced yet is listed with `voiced_by_client: false`. Witnessed
  on both backends (`tests/server_writes_62_10.rs`).
- **`Engine::relay_candidates` (CIRISEdge#1108; CC rc24 relay rules).** The
  full sync of the nodes an Edge seat may refer a peer to as a relay, a page
  at a time in node-key order (`ask::relay`: `relay_candidates`, `Page`,
  `Cursor`, `RelayCandidate { node_kid, kind: Home | ServeSeat, device_class,
  routes, facts }`, `NodeFacts { owner, occurrence_live, transport_destination,
  opted_out, device_class, holds_serve_seat }`). Each fact is presented from
  rows (the node's live owner, its occurrence in force and the route on it,
  the bundle in force's serve seats). The one rule applied is
  `eligible_for_relay_referral` (CC 5.4.3): a route in force. Owner, device
  class, opt-out and serve seat are returned as facts and narrow nothing; a
  serve seat is listed as `ServeSeat`. The relay offer and the 600 s free-slot
  report are the caller's live facts and are not read. A page is at most 500 candidates and a call examines at
  most 2,000 nodes (a short page with a cursor is not the end). The delta
  stays on `node_routes_changed_since`; Edge pairs the two.
- **V312, `ceg_statements (family, sub)`** (sqlite and postgres; the postgres
  index and read name the byte-order collation) and
  `FederationDirectory::edition2_subs_of_family`, the indexed page of the node
  keys of a family. Witnessed on both backends (`tests/relay_candidates.rs`).
- **The phone fixes** (measured by an Agent on a Samsung SM-G998U; `tests/maintain_phone.rs`,
  `tests/federation_keys_slim.rs`, both backends).
  - **`maintain()` no longer VACUUMs on every call.** It was a full
    `VACUUM; ANALYZE;` each time: 3.5 s and 300 MB per call. SQLite now runs
    `PRAGMA optimize` on every call and the full VACUUM only when
    `freelist_count / page_count` exceeds 25% or the caller forces it
    (`SqliteMaintenanceBackend::maintain_with(force_vacuum)`; PyO3
    `maintain(force_vacuum=False)`). `VacuumReport` gains `vacuumed` and
    `optimized` (additive; an older payload decodes as vacuumed). Postgres is
    unchanged and reports `vacuumed: true, optimized: false`.
  - **Android defaults.** Under `target_os = "android"` the SQLite mmap
    default is 64 MiB (was 1 GiB) and the reader pool is 4 (was
    `available_parallelism().clamp(2, 8)`): nine mappings held 797 MB
    resident for a 317 MB database file. `CIRIS_PERSIST_SQLITE_MMAP_BYTES` and
    `CIRIS_PERSIST_SQLITE_READERS` still win.
  - **V313, edition-2 `federation_keys` rows slim** (data only, no DDL, both
    backends, idempotent). Each key row doubled its statement, about 16 KB per
    key: `registration_envelope` held the payload hex JSON plus the whole
    statement hex, and `scrub_signature_classical` the composite signature in
    base64. For `edition = 2` rows the envelope is now
    `{"ceg_statement_row": "<record row id, hex>"}` (the `ceg_statements`
    row holds the statement) and `scrub_signature_classical` is `''`; new
    projections are written the same way, and `edition_of_key_record` reads the
    new member. The pubkey base64 columns are kept; `original_content_hash`
    stays the hash of the envelope the statement derives. No Python reads the
    two columns. See "Changed (breaking)" below for the contract change.
    V313 does not VACUUM: the first `maintain()` after the
    upgrade reclaims the space once the freelist passes the 25% threshold
    above (or run it with `force_vacuum`). `PUBLIC_SCHEMA_CONTRACT.md` says so.

**Changed (breaking) -- edition-2 key rows.** this release is a major, and V313 breaks
the documented key-record invariant `original_content_hash =
sha256(JCS(registration_envelope))` for `edition = 2` rows. On those rows
`registration_envelope` is `{"ceg_statement_row": "<row id hex>"}`,
`scrub_signature_classical` is `''`, and `original_content_hash` is the hash of
the derived envelope before slimming: it is not recomputable from the stored
row. The `key:record` bytes (and their composite signature) are read from the
statement row. The surfaces whose edition-2 rows changed shape are
`provenance_chain` (its `ProvenanceLink.registration_envelope` /
`scrub_signature_classical` / `original_content_hash`), `lookup_public_key`
and `list_federation_keys` (the `KeyRecord`s). Edition-1 rows and the pubkey
columns are unchanged. `PUBLIC_SCHEMA_CONTRACT.md` and `rooting.rs` say so.
- `maintain()` now runs `PRAGMA optimize=0x10002` (all tables) rather than plain
  `optimize`, so tables only the reader pool queries are re-analyzed on the
  non-VACUUM path.

**Kernel 0.6.26.** `ciris-kernel` re-pinned to `kernel-v0.6.26` (tables still
`v1.0-rc24-pre1`).

- Kernel 0.6.26: a counted withdrawal of a duty seat is judged under both
  counts, the duty holders' and the members' recall (CC 4.5.13, CC 4.5.4). The
  seat reading presents the row as it is. Witnessed on both backends: the seat
  ends on a strict majority of the other holders, or on the members' recall; the
  holder's own voice does not count.
- The vendored `tests/fixtures/kernel/seat.json` is re-vendored from the tag.

**Eviction of the cached file-tree blobs (CIRISServer ask).** Additive API; V311
adds `file_tree_cache` on both backends.

- **`Engine::evict_file_tree_cache(budget_bytes)`** evicts the manifest blobs
  kept by `put_file_tree_bytes`, least recently served first (last-served at
  minute resolution), until the cached bytes held are within the budget, and
  answers `TreeCacheEviction { evicted, bytes_freed, held_bytes }`. The
  caller passes the budget and tightens it under disk pressure; persist reads
  none. It never evicts a blob whose tree row this node's own key authored, a
  blob being served now (`Engine::file_bytes` holds a guard for its read;
  `Engine::file_tree_serve_guard(sha)` holds one for a caller's stream), or a
  blob a `custody:ack:v1` `here` row cites. Afterwards `file_bytes` answers
  `None` and `put_file_tree_bytes` keeps the blob again. No other blob kind is
  in scope. `Engine::file_tree_cache_held_bytes()` is the gauge. `file_bytes`
  writes the minute only when it has changed. Blobs kept before this release
  are listed the next time `put_file_tree_bytes` sees them (`AlreadyHeld`).

- **A held tree-manifest row is served and planned like a file row.**
  `ask::blobs::file_row_of` presents a held, valid, `federation`-placed
  file-tree row (Verify's reading) as a file row at its `manifest_hash` and
  `manifest_size`, so Edge's `blob_plan` answers for it. `ask::blobs::may_serve`
  answers `Yes` for it, to any peer, when the row is held, not withdrawn and
  no takedown withholds the blob (a different digest is `No`); whether the
  bytes are held is the caller's read, as for a file row: `Yes` is the
  audience answer, and Edge's own contract defines it as "row cites id and
  peer may receive row" (Edge answers `blob_not_held` then). `put_file_bytes` on a tree row lands the blob through
  the tree check (`put_file_tree_bytes`) and lists it for eviction.
  `holders_of(tree_row)` stays `NotAFile`: a tree row has no custody receipt.

- `accord_root::acceptances_signed` / `ever_accepted`: every acceptance edge an
  author signed, live or withdrawn (for CIRISServer's owner root-acceptance
  write). Witnessed on both backends (`tests/accept_root_withdraw.rs`).
- The read proof of a voice proven late runs the same family checks as the
  door: a voice that fails them is not a voice of the row.

## [62.10.1] - 2026-12-15

A patch: additions only.

- **A reader with no acknowledgements reads at its anchor, over several
  bundles.** `ask::root::reader_for(valid, None)` with several valid bundles
  builds a reader with no acknowledgements at the node's anchor
  (`genesis::reader_anchor()`, the baked genesis) where that names a valid
  bundle; otherwise it refuses `genesis_bundle_not_anchored`. A `test-anchor`
  build whose store holds the fixture genesis anchors at its object id.

- **Canonical standing reads for a reader.** New
  `genesis::is_canonical_by_bundle_for(dir, reader, identity_ref)`,
  `admission::canonical_servers_among_for(dir, reader, key_ids)` and the
  backends' `list_canonical_servers_for(reader)`; `Engine::list_canonical_servers`
  reads the seats in force for the node's reader
  (`Engine::node_root_reader`). New `Engine::seats_in_force_for_node()`
  returns those seats as Verify places them. The earlier functions are unchanged in
  signature. Every gate that reads the accord roster or a seat's canonical
  standing on a node's own directory (`accord_holder_roster`,
  `is_canonical_by_bundle`, `list_canonical_servers`, the steward purge's
  count) reads for that node's reader (`ask::accord_root::directory_reader`:
  the node key the host set, its acknowledgements); a directory with no node
  identity reads at the anchor, as `is_canonical_by_bundle_for(dir, None, ..)`
  does. With one valid bundle the node's edges are not read. With several, a
  directory that names no node, or the capsule's "unavailable" sentinel, is
  refused (`node_identity_unknown`) rather than read at the anchor; a node key
  that is not an identity-ref names a node with no composite key, which cannot
  author an acceptance edge, so it reads at its anchor. The Python `Engine`
  constructor tells the backend the identity-ref (the signer's `federation_id`),
  as the Rust constructors do. Known limit: a directory's node key and the
  Engine's `own_pen` can name different identities when a host shares a
  backend between engines (split home). `Engine::seats_in_force_for_node`
  places the seats of the bundles in
  force for that reader alone.

- **`ecdsa` locks at 0.17.1** (RUSTSEC-2026-0675).

## [62.10.0] - 2026-12-13

**Kernel 0.6.25 (CIRISKernel#121, #114).** `ciris-kernel` re-pinned to
`kernel-v0.6.25` (CC pin unchanged, `v1.0-rc24-pre1`).

- **The owner's revocation of an owned key ends its binding (CC 2.4.1.1 "Who
  may revoke a key"; Kernel 0.6.25).** `SeatRow::key_revocation()` is
  presented: on a `key:revocation` row it is the revoked key (the key
  `KeyEndRow::revocation` gives), whoever signed it, and `refs.head` reaches
  `SeatRow::head()`. A `key:revocation` of node key N naming an owner-binding
  of N in `refs.head`, signed by the owner's key or a key of the owner's
  person, ends that binding only: N stays live, `revoked_after` is not read,
  a later first binding stands, and any other signer ends nothing. New
  producer `ask::produce::revoke_owner_binding` (the same row as `revoke_key`
  with `refs.head` naming the binding). Witnessed on both backends
  (`tests/owner_revokes_binding.rs`).
- **Kernel 0.6.24 (CIRISKernel#121): `seat::Refusal::AcceptanceWithdrawn`**
  (`membership_acceptance_withdrawn`, terminal). Persist matches no
  `seat::Refusal` exhaustively, so no arm was needed: a reply its key withdrew
  is not read by the Kernel's admission and `proposal_state`.
- **A widening that names a withdrawn acceptance is refused by the signer's
  duty (Kernel 0.6.24, CC 3.1.3.2).** `ask::replies::duty_over_cites` (the
  draft, the cosign and `voice_held_row`) refuses `membership_acceptance_withdrawn`
  (`replies::MEMBERSHIP_ACCEPTANCE_WITHDRAWN`) where a cited acceptance was
  withdrawn by its key and no decline stands (a standing decline is still
  `membership_declined`). A proposal whose every reply by the invitee is
  withdrawn reads `Open` (unanswered again), as before.
- The Kernel's expected-answer files `audience.json`, `key_person.json` and
  `seat.json`/`seats.json` are byte-identical at 0.6.23 and 0.6.25; the
  vendored copies in `tests/vectors/kernel_expected/` are unchanged.

**Producers for the three rows Server 0.6.10 writes through the retired
`put_attestation_authored` / `emit_attestation_self` (CC rc24).** Additive API;
no rule changes. Each is `ask::produce::<producer>(pen, ...) -> Draft`, signed
with `Engine::sign_draft` and landed with `Engine::put_edition2_statement`.

- **`ask::produce::session_claim`** drafts `session:claim:v1`, a self-report
  `scores` row of family `session:{kind}` (CC 3.1.3.1): `author` = `sub` = the
  occurrence key; members `session_id`, `claimed_at`, `valid_until` (POSIX ms)
  and the room it keys, `community_id` (the room's group id), at
  `cohort_scope` `community`. A placement id is stated only at a `community`
  placement, so a claim "at `self`" has no `community_id` and is no claim; the
  claim is placed in the room it keys. The lease runs forward and is at most
  `SESSION_LEASE_MAX_MS` (one day). A renewal is a `supersedes` naming the
  signer's own claim (`SessionClaimFacts::replaces`); the end is
  `claim_withdraw`. Server's envelope members `score` and `expires_at` are not
  members of the family and are not written.
- **`ask::produce::device_grant`** drafts an owner's delegation to a client key
  as `self:delegates_to` (CC 4.4.3.19, CC 2.6.1.9): authored by the owner,
  `sub` the client key; members `scope` (a set, no `infra:*` token),
  `subject_key_ids` (the client), `delegation_valid_until`, optional
  `delegation_valid_from` and `delegation_purpose` (Server's `goal`). The
  client key's voice is
  `further_voice`. The family has no member for a re-delegation budget, so a
  grant is a leaf. The revocation is `claim_withdraw`.
- **`ask::produce::duty_conferral`** drafts a community's conferral of a duty
  seat (CC 2.7.5, CC 4.5.4 line (iv)): `moderate`, `review`, `slash` or
  `takedown`, one duty to a row, as the counted `self:delegates_to` row placed
  at the community (`cohort_scope` `community`, `community_id` the room,
  `refs.head` a roster head). A strict majority of the duty holders voices it
  (or the lone holder alone), and the new holder's own statement over the
  same payload is its acceptance (`further_voice`). It is not a root grant:
  the accord confers no duty and no federation-wide duty seat exists (CC
  3.1.3: `trust:{job}` labels are not a `self:` family; CC 4.4.3.34: the two
  conferral planes). Its way back is `counted_withdraw`.
- **Fixed: `claim_withdraw` states the placement id of its target.** A
  withdrawal of a row at a `community` or `family` placement now carries the
  target's `community_id` / `family_id` beside `cohort_scope`; without it the
  withdrawal of a room-placed row was malformed (a 62.8 defect). Witnessed on
  a room-placed session claim, which is withdrawn and then holds nothing.
- **The reads that say what is in force, on `ask::in_force`.** The earlier
  `session_claim::handler_for`, `delegations_to` and `reachable_under_scope`
  read the typed attestation table, which an edition-2 row never reaches, so
  a claim, grant or conferral written by the producers above could not be
  read back. Each read takes its rows from their PROVEN statements only
  (`rows::load_row` leaves a statement whose signer is not proven a key of
  its `iss` out of the row), so `author`, `sub` and a voice's `iss` are a
  verified voice's.
  - `session_holder` / `handler_for`: the session claim in force. A renewal
    replaces the claim it names, a withdrawn claim is gone, a lapsed
    `valid_until` holds nothing at the caller's instant, and the lease is
    bounded in milliseconds from each row's OWN `claimed_at`. The session's
    place among competing occurrences is the `claimed_at` of the FIRST row of
    the claim's supersedes chain (ties: the lowest key), so a renewal extends
    the lease and keeps the place; a reader that does not hold the chain's
    first row waits on it. PROVISIONAL pending the Kernel's fold.
  - `device_grants_to`: the grants in force to a client key. A scoped grant is
    read only with the owner's and the client's own statements (CC 2.6.1.9,
    CC 2.7.5); a grant replaced by a later row of its owner is gone; the
    window is honoured; a withdrawal the crate still waits on makes
    the read answer `AskError::Waiting` naming the lacking row (session and
    grant reads), deciding neither way. The grant states its client in `subject_key_ids`, so the client's
    own withdrawal ends it (CC 2.4.1.1 rule 2).
  - `duty_holders` / `holds_duty`: the keys that hold each duty over a
    community, read as the crate's seat law reads the room's rows
    (`Seats::holders`): the founding record's `duty_holders`, seats conferred
    by a strict majority of the duty holders (or the lone holder) with the
    new holder's own statement, seats withdrawn by a strict majority of the
    others, the holder concerned not counted. Persist counts nothing here.
    The new `ask::produce::counted_withdraw` drafts the counted withdrawal.
    A counted withdrawal of a duty seat concludes nothing until the Kernel
    reads its count; the seat reading leaves it out.
- **Fixed: `claim_withdraw` copies a placement id only where the target's
  placement states one** (`community_id` at `community` / `affiliations`,
  `family_id` at `family`).
- Witnessed by `tests/server_writes_62_10.rs` and, over a founded room's
  real duty holders, `tests/server_writes_62_10_duty.rs` (sqlite and
  postgres).

## [62.9.0] - 2026-12-13

**Kernel 0.6.23 and the rc24 build rows (CIRISKernel#122).**
`ciris-kernel` re-pinned to `kernel-v0.6.23` (tables regenerated from
Constitution `v1.0-rc24-pre1`); the vendored CC manifests were already at
that tag (`scripts/check_vendored_cc.sh` passes: 15 files byte-identical).

- **The door admits the file-tree manifest row.** `provenance:file_manifest:{target}`
  was refused `family_unknown` by the Kernel's blind check; at 0.6.23 it is
  admitted. The three `#[ignore]`d file-tree and approval witnesses
  (`tests/grant_standing.rs`) now run, on sqlite and on postgres.
- **Known, not changed here: the door does not apply the Kernel's family
  placement table.** Kernel 0.6.23 places `age_self_declared:band:*` at
  `self_collective` only (CC 3.4.11). Persist's door calls the Kernel's blind
  check and applies the placement table at read time (`audience::place`), so
  an age row placed elsewhere is still kept by the door. A door-side
  placement check is new behaviour across every family, and is left for a
  later release.
- **Rules the Kernel does not carry (CIRISKernel#122), and where each is
  enforced:** `cohort_scope` `federation` on build, file-manifest and
  approval rows is Verify's standing reading
  (`edition2_payload_invalid` naming `cohort_scope`), witnessed for a tree
  row placed at `self`; an occurrence cites the row of its build (CC 3.3.6)
  is `claim_build::occurrence_counts` (an occurrence naming a manifest hash
  and citing no build row concludes nothing, now witnessed); the pipeline's
  second signature is `approval_standing` over the grant's scope reaching
  `infra:attest:agent_files:build`. The trace `refs` rule is not enforced:
  CC's table (2.6.1.4, "A trace") makes `refs` required only where the agent
  has an owner or an occurrence row, which is not the Kernel issue's wording.
- **Removed: the dead seat cut.** `seats::SEAT_CUT`, `cut_built_occurrences`,
  the `CUT_FORCED` seam, `seats::with_seat_cut` and `WHAT_BUILD_UNJUDGED` are
  gone.
- **Fixed: the build an occurrence names never gates its seat (CC 3.3.6).**
  62.8.0's seat reading could refuse (`Undecided`, `WHAT_OBJECT_NAMED`) or
  wait an owner reading where the node's occurrence cited its build. The seat
  gather now reads an `identity:occurrence` as if it cited no build row: a
  cite of a build row (held; or, where no held cite is a build row, the one cite not held of
  an occurrence that names a `build_manifest_hash`; any other unheld cite
  still waits) is dropped
  from its names, and the build row and what only it reaches leave the set
  (`seats::strip_build_cites`). The build is read apart, through
  `claim_build::occurrence_counts` and `build_of_claim`, unchanged.

**A producer for the reachability observation (CIRISPersist#1340; CC 3.1.9.4).**
Additive API; no rule changes.

- **`ask::produce::accept_root_withdraw`** drafts the `withdraws` that
  retracts a held `trust:accepts:v1` acceptance, so a node (or its owner) can
  un-trust a root. Signature: `(pen, acceptance_statement, asserted_at_ms)`.
  `refs.target` is the edge's row id; the family, `sub` (the lineage) and
  placement are the edge's; no `dimension`, no `refs.head`, no voice (an edge
  has neither). Refused unless the target is a `trust:accepts:v1`
  `delegates_to` and the pen is its author. CC 3.2 reads a withdrawn edge as
  `NotRooted`; `ask::accord_root::node_reader` now skips an edge with a
  held withdrawal, so a withdrawn acceptance no longer counts as an
  acknowledged head.
- **`ask::accord_root::live_acceptances(dir, author)`** lists the author's
  held `trust:accepts:v1` edges that carry no held withdrawal, each as
  `LiveAcceptance { row_id, root, statement }`, with the statement bytes ready
  for `accept_root_withdraw`. It shares its scan and its withdrawn filter with
  the reader, so the two cannot disagree. A withdraw forged under the author's
  name by another key is kept as `Pending` and retires nothing.
- **`ask::produce::reachability_observation`** drafts
  `observation:reachability:v1`, a first-person `scores` row: `sub` =
  attesting = attested = the pen's key, `witness_relation: self`, no
  `subject_key_ids`. There is no subject parameter, so a row about another
  key cannot be drafted. Members are CC's: `observed` (a label, never a
  federation key), `endpoint`, `via`, `score` (`operational` / `degraded` /
  `outage` as `+1` / `0` / `-1`; any other word is refused), `latency_ms`,
  `confidence`, `evidence_refs`, `valid_until`. The host signs with
  `Engine::sign_draft` and lands with `Engine::put_edition2_statement`.
- **`ask::produce::reachability_observation_withdraw`** drafts the `withdraws`
  row CC gives the family as its way back, signed by the observation's own
  signer (any other signer is refused). It retires the row from reads; it does
  not delete its bytes. This is the retention pass's replacement for
  `purge_attestation_v31`.
- **A later observation of the same target sits beside the earlier one.**
  `ByPlacement` says which head a row names, not that one row per placement
  is live; the fold is `pick=union`. A row ends only by an explicit
  `withdraws` or `supersedes` naming it, so a host that wants one row per
  target still retires the old one. Witnessed by
  `tests/reachability_observation.rs`.

**Fixed: an occurrence-build verdict is put only by a reader of the newest
generation.** Seat readings judge an `identity:occurrence` that cites its
build once and keep the verdict across generations, clearing it when a row
that can change it lands. The floor that stops a reader of an older
generation from putting a verdict back was raised only by that clear, and
the clear ran only when a verdict was already kept: with none kept, a reader
that began before a key-plane change could store a verdict judged without
it, and it stood for the life of the process. The floor now rises at every
store change (`ask::rows`).

## [62.8.0] - 2026-12-11

**The build a claim's signer ran, and the rows a read from a claim serves
(Constitution rc24, CC 3.3.6 and CC 3.1.2.1).** Persist adds no rule: it
composes reads it already had.

- **`ask::claim_build::build_of_claim`** and **`Engine::build_of_claim`**.
  The build comes from "the signer's occurrence row in the claim's causal
  past ... never from a version string the claim's producer asserts": the
  rows are the `identity:occurrence` rows of the claim's signer that the
  claim cites under `refs.also.cites` (an addressed one left out; a reader
  never searches by key), and no member of the claim is read. Answers: `NoBuild` ("A claim that names no
  occurrence names no build, and is never read as naming a failed one"; an
  occurrence with `build_manifest_hash` and its cited build row both absent
  names none); `Waiting` ("A claim whose cited chain is not yet held waits");
  `HashMismatch` ("counts ... only where that row is Rooted there and its
  manifest hash equals `build_manifest_hash`, and otherwise concludes
  nothing"); `Unnamed` (one of the two build members without the other);
  `Forked` (several cited occurrence rows naming different builds; several naming one build are one answer);
  and `Named`, with two standings never merged: `at_registration` ("whether
  the build's chain held as of the occurrence's registration, which is as far
  as the claim's causal past reaches") and `at_head` (`build_standing`).
  An agent's occurrence, which names an `agent_files:build:{target}` row,
  answers `Waiting` on that row: its standing is not built yet (one seam, in
  `BuildFamily::of`).
- **`build_standing_in(dir, row, ends_from)`** is `build_standing` reading the
  pipeline's ends (withdrawals of the grant, the owner's answers and their
  withdrawals, the owner bindings, and any grant made later) only from the
  given rows. LIMIT: the key records (a key's revocation or lapse), the
  withdrawal of an owner binding and the bundles are read as held in both
  answers, so an end of those kinds issued after the registration also shows
  in `at_registration`: it can be stricter than the registration was, never
  more lenient. RESIDUAL: a key revoked after the registration makes
  `at_registration` say the chain did not hold then; closing it means
  `admit::gather_keys` taking the row set.
- **`read_from_claim` / `Engine::read_from_claim`**: "every row the claim's
  `refs` reach" (the closure, bounded by `CLAIM_PAST_LIMIT`; more is
  `PastLimit`), the signer's occurrence row and what it supersedes (in that
  closure), the signer's key records, and the owner-binding the claim names;
  with the standing of each manifest row among them.
- **HELD (`seats::SEAT_CUT = false`): an occurrence that cites its build no longer makes its key's seat
  reading Undecided (`seats::gather_read`).** In 62.7.0 the gather followed
  `refs.also.cites` into the build manifest row, which names the bundle, and
  `owner_of` / `devices_of` answered `WHAT_OBJECT_NAMED` for every agent or
  node that registered its build. Now the cited row is a condition on the
  occurrence, judged once over the occurrence's own causal past
  (`claim_build::occurrence_counts`): it **counts** (read as if it did not cite
  the row; the row and its bundle stay out of the gathered set) where the
  build stands within that past and its manifest hash equals
  `build_manifest_hash`; it **waits** where the row is not held, its standing
  waits, or its blob is not held; it **concludes nothing** (left out, as a
  stalled row is; no fault against the key) where the row fails within that
  past, the hash differs, the row is withdrawn or superseded within that past,
  or a held slot peer equivocates with it wherever the peer sits. A later
  end never unseats. The verdict is kept in the kept state per occurrence row
  id (`Counts` and `Nothing` only), dropped when a build-family row is
  admitted; `counters().occurrence_verdicts` counts the walks. A set with no
  citing occurrence is untouched. Supporting edits: `key_directory_over_in`
  (a key record that renews an earlier one is not read unless in the given
  rows), `seats::owner_reading_in`, `builds::build_standing_over`, and a
  `FederationDirectory::manifest_blobs_surface` (default `None`; sqlite and
  postgres return themselves). SEAM: Verify's `evaluate_build_standing` takes
  the blob, so a blob not held waits; when Verify makes it optional for a
  build row, the row alone counts. SEAM: an agent's `agent_files:build:{target}`
  approval waits (`BuildFamily::of`). `build_standing` at the head passes no
  slot peers (`composers: None`) and so reads no withdrawal, supersede or
  equivocation: an existing gap, not changed here.
- Registration: persist's door for `identity:occurrence` puts no constraint
  on the family of a row it cites under `refs.also.cites`, so an agent's
  occurrence may name an `agent_files:build:{target}` row. A superseding
  occurrence naming a new build is admitted, and a claim citing the old row
  still answers with the old build. Enforcing "An occurrence whose build
  changes supersedes its row before it signs again" is the host's duty:
  persist does not check it.

**A row is presented from its proven statements (CC 2.6.1.7, 2.6.1.8
step 8).** A held statement is a voice of its `iss` only when its signature
verifies under the key of its `kid` and `kid` is a key of its `iss`. The door
still keeps a statement before it can judge its signer; `ask::rows::load_row`
now presents a row from the statements that are proven and leaves the rest
stored. A row none of whose statements is proven is the new
`ask::rows::Loaded::Unproven` (it carries no names: its references are not
followed); readers treat it as an unheld row where they asked for it by id or
a presented row names it, and skip it where they found it by an index. An
unproven statement counts from the first read after its proof is held. A
key's own `key:record` (signed by the key it records) is read as Verify reads
it: it proves possession of that key and nothing about the issuer it names,
which an occurrence or a rotation proves. The
proofs are remembered per store (`ask::voice_gate`; counters `proofs_run`,
`proof_memo_hits`, `proofs_unproven`): a statement the door itself read Valid
at admission, with no key awaited, is remembered as proven there, so its reads
run no second proof (measured against 62.7.0, `BENCHMARKS-v62-port.md`:
ingest and the owner reading are level, a `may_receive` over a batch of rows
reads at 1.4x to 1.65x); and `Engine::voice_readings(row_id)`
answers why a row does not read: each held statement, proven or what its
proof waits on. **Compile-time change for hosts: `ask::rows::Loaded`
gains the variant `Unproven`, and `ask::rows::RowSet` the field `unproven`.**

What a node holds for a row to read there: the key record of every signer,
covering the instant the statement is stamped at (a key speaks from its
record's `asserted_at`; a `node` or `agent` record ends a year after it); and,
for a device or room key that signs under its person's `iss`, an
`identity:occurrence` of that key in the person's voice dated at or before the
statement (CC 5.4.6: placing occurrences where a person's rows go is the
owner's duty; `ask::occurrence_plan::plan_occurrences` drafts them). A
statement that lacks one of these stays stored and reads from the first read
after it arrives; nothing is refused or dropped for it. A `key:record` that
lands after the occurrence it completes starts the content re-grant for the
identity it speaks for (`content_grants::cohort_touched`), as the occurrence
row does.

The doors that CARRY a held row to a peer load it as stored, as at 62.7.0
(`ask::rows::load_row_as_stored`: `disclosures::statement_for_peer`, the served
row of a disclosure fetch, the placement of a served row, the hello gather): a
relay that cannot prove a signer still serves the row to a peer admitted to it,
and concludes nothing from it itself. Witness: `p_relay_carries` in
`tests/voice_of_issuer.rs`, with the forged-issuer cases a to f, on both
backends.

A row that no statement proves is LEFT OUT, never an error and never a wait,
wherever a reader found it by an index or a scan and did not ask for it by id:
the seat lane (a selector-found row is dropped before its past is gathered,
so a row it names that is not held is not waited on), the consent,
moderation and MLS leaf-vouch readings (`ask::rows::drop_unproven` filters the
rows a scan found before they seed the reading; witnesses in
`tests/unproven_seed.rs`),
`node_routes`, the route gather, the rows naming a route, and the route
answer's refusal scan. The same holds for a row held only as a voice whose
author has stated nothing. A row a caller asks for BY ID still answers "held,
not presentable" or waits by name. `location_proofs_of` and
`location_proofs_since` list a proof from its proven statements only; the feed
passes over an unproven statement (a statement proven later is found by
`location_proofs_of`).

**A location proof is withdrawn in its subject's voice (CC 3.3.3).**
`HeldLocationProof::withdrawn_by` and the feed's `withdrawals` count a
`withdraws` row only when a proven statement of it has the proof's subject as
its `iss`; the feed lists a withdrawal only when its target is held. A
withdrawal in another issuer's voice is not listed.

**A statement that arrives before the row that proves its signer.** Its
after-admission steps (keeping the disclosures presented with it, the content
grant cascade, adopting parked file bytes, cutting withdrawn bytes) read
nothing at that moment. `Engine` now keeps such a statement, as received, in a
bounded in-memory queue (1024 statements, 32 MiB, at most 64 per signing key;
the oldest is dropped and counted in `ask::counters` `awaiting_proof_dropped`).
When a `key:record` or an `identity:occurrence` lands that is itself proven,
the waiting statements SIGNED BY the key it proves (a key record: the key it
records; an occurrence: its `occurrence_key_id`) whose voice is then proven
have the same steps run again (`awaiting_proof_rerun`), and a re-run statement
that is itself a key record or an occurrence is followed in turn. A landing
that is not proven drains nothing, and a statement no landed row names is never
judged again. The queue is memory only: across a restart between a statement
and its proof, a host's boot sweep (`regrant_content(None)`) and a re-fetch of
the row's disclosures recover it. Witnesses on both backends in
`tests/late_proof.rs`.

`node_routes_changed_since` examines the occurrence rows of a key's lane again
when the page meets that key's `key:record`, or presents an occurrence that
binds the key, so a route whose signer is proven later is reported then. A
key's lane is read at most once per page; a lane read that answers a bound is
skipped and counted (`route_feed_lane_skipped`), never an error. **For
Server:** a row id can be reported again on a later page; a repeated row id is
idempotent, as the function documents. Kept build verdicts are also cleared
when a key record, an occurrence or an owner binding is admitted.

`ask::voice_gate::fixture_voices_as_stored` (`#[doc(hidden)]`) is a test
seam: the task run under it reads statements as stored. Persist's own
store-level fixtures that write rows no door admits run under it; a host has
no use for it.

**What a person owes, the remaining kinds (CIRISServer#985).** `owed_by`
(62.7.0) gains the kinds of duty its header named as "not yet here".

- **Compile-time change for Edge and Server: `ask::owed::OwedAct` gains
  variants.** A `match` on it without a wildcard stops compiling. New
  variants (each with a witness on both backends): `EpochGrant`, `RoomSeat`.
- `InvitationSeal` gained its witness: a proposal unanswered, an invitee
  device that goes live after it with a room-binding key is owed the seal,
  signed by the inviter; once the invitee answers, nothing is owed.
- **`OwedAct::EpochGrant { community, minter, epoch, to }`** (CC 4.4.3.22,
  3.3.2; CIRISServer 9310b9f0). Two cases, one list. The minter owes its mint
  to every room key it has not reached (`key_grants::unreached` folded in;
  `signer` the minter). A VOICE of the caller that HOLDS a mint (a concluding
  grant to it) owes it to the keys of that same voice it has not reached,
  never to another member's key (`signer` the voice: any key of the voice
  that holds the grant may discharge it; `cites` the held grant rows to
  LIVE keys, empty where no live key of the voice holds it).
  Mints are found from the grants the caller's keys authored and the
  concluding grants to the caller's voices; **a mint with no grant row at
  all is not visible to persist and is not listed.** CC 4.4.3.16: the
  minter's current (highest) epoch is owed to every unreached key, an earlier
  epoch only to an unreached key whose voice already holds it through another
  key, never to a new member; a key whose grant row waits is not owed, and
  the wait is in `waiting` (`key_grants::unreached_among`,
  `concluded_grants_to_waiting`). The holder's forward duty is one function
  with one call site.
- **`OwedAct::RoomSeat { room, voice, keys, devices }`** (CC 3.1.3.2). For
  each voice passed in `voices`, per room it is seated in: listed when the
  voice's live room keys are fewer than the person's live devices (the
  identity key excluded). A count, one entry per (room, voice); which device
  lacks its key is the host's knowledge, never a row (the binding is never a
  row). With `voices` empty none is listed. `signer` the voice, `cites` its
  roster heads.
- The self content re-wrap is not listed by `owed_by`; the content grant walk
  (`content_grants::regrant`) covers it.
- `OwedReading` gains `failed`: a row or room the Kernel cannot judge (rivals,
  undecided, ...) is recorded as `(subject, reason)` and the read goes on;
  only a storage failure fails `owed_by`.
- "Current epoch" is the highest epoch of the minter's grant rows this node
  HOLDS (current as this node holds it): under a partial sync an older epoch
  may be listed to a new member until the newer one arrives.
- Cost: each grant reading folds its room, and the minter's path loads every
  `key_grant` row the person's keys authored (content grants included).
  Measured (`tests/ask_addressed_occurrence.rs`, `owed_by_costs_linearly_in_the_grants`):
  about 14 directory calls per grant over a fixed ~35, linear in the grants.

### Fixed

- Two nodes first-migrating against one Postgres cluster at the same moment
  could fail on the shared reader role: V300's `CREATE ROLE cirislens_reader`
  guard absorbs `duplicate_object` only, and a concurrent create fails on the
  catalog's unique index (SQLSTATE 23505). The migration advisory lock is per
  database, so it did not serialize two databases. `run_migrations` now
  ensures the role (tolerating both) before the runner, only while V300 is
  unapplied in that database; `insufficient_privilege` is not retried and
  surfaces as the failure V300 would give. No migration file changed.
  Witness: `tests/pg_role_race.rs`, eight connections racing one role.

**One invitation, two opposite replies (CIRISPersist#1331, CIRISKernel#121;
CC 2.7.7 rules 2 and 6).** The probe (run 48899538660) showed persist admits
both an acceptance and a decline by the invitee, and that a widening citing
the acceptance seats. That part stays: the door judges no pair, and a decline
held later re-judges nothing. The Kernel's part is a widening whose own causal
past holds a decline concluding nothing. Persist's part, here, is the signer's
duty and a read that says why.

- **The cosigner's duty.** A member's node does not draft or cosign a
  widening on a proposal while it holds an unwithdrawn decline by the invitee
  to it (`membership_declined`), or both replies (`membership_reply_conflict`).
  A reply its own signer withdrew stops counting: with the decline withdrawn
  the acceptance counts; with the acceptance withdrawn the decline stands.
  `Engine::widening_draft` (over `produce::counted_widening`) and
  `Engine::widening_cosign` (over `produce::further_voice`) refuse with
  `WideningError::Refused { rule, proposal }`, and with
  `WideningError::Waiting` while a row the duty needs is not held. It reads
  what THIS node holds and is a duty on the signer, not a verdict on a row:
  `room_member` and `concluded_room` are untouched. The pure `produce::`
  drafts are unchanged for a caller that holds no store.
- **The doors a host reaches a widening through.** A host's cosign of a
  widening on a declined or contested proposal is now refused with the CC's
  token. `Engine::voice_held_row` cosigns any held row and
  `Engine::statement_draft` drafts any JSON row; both now run the duty
  (`ask::replies::cosign_duty` / `duty_over_cites`) over a
  `membership:widening` before a key signs or a draft is made, refusing with
  `MembershipAcceptanceRefused` carrying the token. A widening whose cited
  acceptance is not held waits on that row (`Waiting`): the node cannot read
  which proposal it answers, and refusing from the member's other proposals
  could refuse a legitimate widening. A widening that cites no
  `membership:acceptance` (a node's seat in an infrastructure community, a
  recovery widening) names no proposal: the duty is `Ok`.
- **`ask::replies::proposal_reading` / `Engine::proposal_reading`**: open,
  accepted, declined, contested, withdrawn (by the proposer) or expired
  (`expires_at`), with the standing acceptances and declines, the replies
  withdrawn by their signer, and the rows it waited on. A reply counts if ANY
  proven voice of its row is the invitee's key, or a key of the invitee AT
  THAT ROW (never at now: a device later revoked leaves its statements
  standing, CC 2.7.7). Contested and declined first; withdrawn and expired
  outrank accepted unless a held widening cites the acceptance. Who may
  withdraw a reply is the Kernel's general withdrawal rule. Indexed reads
  only: `expires_at`, then the answering rows; keys are read only for a row
  that answers.
- **`owed_by`'s `InvitationSeal`** counted any row naming the proposal under
  `answers` as an answer. It now reads the proposal: owed only while the
  proposal is open (no reply by the invitee stands, not withdrawn, not
  expired). A reply withdrawn by its signer reopens it. A reading that
  waits lists its rows in `OwedReading::waiting` and the proposal is skipped;
  only a directory failure fails the list.

**The registry fold, persist's remaining part (CIRISPersist#1325;
CIRISConstitution#273).** The Constitution's rc24 cut (tag `v1.0-rc24-pre1`, commit
`ac10449b`) adds the file-tree manifest, the build manifest's
row with a `tree` member for a `ciris-file-manifest/1` blob. This cut vendors
rc24 and builds persist's side of the family. What Verify decides (the tree
row reader, the tree blob's twelve `file_manifest_*` refusals, tree standing:
CIRISVerify#384, 23.16.0) persist does not decode a second time: it is called
through one private seam (`ask::file_trees::seam`) and `evaluate_file_manifest_standing`.
**Every CIRISVerify line moves to one TAG**, `v23.16.0` (commit `00b686b9`);
`pyproject` floor `ciris-verify>=23.16.0`. Compile-time breaks absorbed from
Verify: `BuildRow.kind`, `BuildStanding.file_manifest`, `PIPELINE_SCOPES` of
four, `StandingRefusal::FileBlob`.

- **CC rc24 vendored** at the tag `v1.0-rc24-pre1` (`ac10449b`; `VENDORED_CC_TAG` is `Recorded`): the namespace registry and match
  vectors (195 families; `provenance:file_manifest:{target}`), `csd4_chain`,
  `family_model`; `namespace_match_binds.json` regenerated (1391 vectors).
  `scripts/check_vendored_cc.sh --commit-only`: all 15 files byte-identical.
- **Reads:** `ask::file_trees::{file_tree_standing, file_trees_of}` and
  `Engine::{file_tree_standing, file_trees_of}`, the answers of
  `build_standing` / `builds_of` for a row with `tree` in place of `build`
  (both families walk `ask::builds::judge_row`, one reading).
- **Bytes:** `Engine::put_file_tree_bytes` keeps a tree blob for a held tree
  row, public, at its `manifest_hash`; the length is checked against
  `file_manifest_max_bytes` (8 MiB) before any read
  (`TreePutOutcome::Refused("file_manifest_oversize")`), then Verify checks the
  blob against the row. Served by digest with `Engine::file_bytes`.
- **Draft:** `produce::file_manifest(pen, &FileManifest)`, the build manifest
  draft with `tree`, plus `refs.also.cites` for the builds a tree bundles (CC
  3.1.2.1, "Builds that compose"). `PIPELINE_GRANT_SCOPES` now also holds
  `infra:attest:provenance:file_manifest` and `infra:attest:agent_files:build`
  (the CC rc24 `trust-confers` rule).
- **Trace sealing names the signer's occurrence row** (CC rc24, 3.1.8.1: "A
  trace also names its signer's occurrence row under the also role `cites`").
  `ingest::with_owner_heads` writes `refs.also.cites`; `OwnerHeads` gains
  `occurrences` (filled by `Engine::trace_owner_heads`, from the new
  `ask::seats::occurrence_heads`: the signer's `identity:occurrence` rows that
  no held row of the key supersedes **and that is addressed to no contact**:
  CC rc24, 3.1.8.1, "the occurrence's row addressed to no contact"; a row
  that carries `for_key_id` is never cited. Where the unaddressed occurrence
  has more than one tip (a fork), the trace names each: a reader never picks
  one). A signer with no occurrence row names none: "a trace of an agent with
  neither names none". Verify's `check_trace_complete` (CIRISVerify v23.16.0) passes a
  `refs` with `head`, a non-empty `also.cites`, or both, so an agent with an
  occurrence row and NO owner is admitted. An occurrence counts as a tip only when a statement of the row is
  the key's own (`iss` is the key and `identity_key_id` names it, signed by its
  genesis key or a key its records prove): a row an unrelated key wrote with
  `sub` = the key is neither a tip nor a replacement of one. A device key that
  only an occurrence binds is not counted.
- **The cited rows of a build or a tree row are folded into its verdict** (CC
  3.1.2.1, "Builds that compose"). `build_standing` and `file_tree_standing`
  read each row in the row's `refs.also.cites` (a build or a tree row, by its
  family; depth bound 8 with a visited set), compute its standing the same
  way, and fold with Verify's `fold_cited`. A cited row not held, not a
  manifest row, past the bound, in a cycle, or among more than 256 cites of one row
  (that row's cites are not walked: it waits, `cites_over_cap:256` in
  `cited_verdicts`) reads as not held. A listing (`builds_of`, `file_trees_of`)
  shares one walk: the held bundles are read once and each cited row once. **Behaviour
  change:** v62.7.0's `build_standing` did not read `also.cites` at all, so a
  build row that cites an unheld row now WAITS where it stood before; one that
  cites a row that fails now fails (`cited_row_refused:{token}`), naming the
  row. `produce::BuildManifest` gains `cites: &[Digest32]` (a compile-time
  change for a struct literal).
- **The agent-files build approval** (CC rc24, 3.1.2.1, CC#279):
  `produce::build_approval(pen, &BuildApproval)` drafts the `scores` row of
  `agent_files:build:{target}` (dimension `...:v1`, `cohort_scope` `federation`,
  the tree blob's digest in `evidence_refs`, `refs.head`, `also.stands_on` the
  owner's acceptance, `also.cites` the build's manifest row; no descriptor, score
  or `subject_key_ids`). `Engine::approval_standing(row)` is Verify's
  `evaluate_approval_standing` over the row, the tree blob its `evidence_refs`
  names (waits until that blob is held) and the cited build row folded in. No
  listing by (project, version, target): the approval names no project. No
  evidence row for the approval.
- **The file-tree family is read and judged but not yet admitted at the
  door** (the Kernel's blind check, kernel-v0.6.22, names no family pattern for
  it; the Kernel release is CIRISKernel#122); the registry fold completes in the
  next release. Until then the admission witnesses are `#[ignore]`d naming that
  issue (so are the approval's); no test path seeds such a row (the store's
  statement door asks the same blind check), so the tree standing, listing and
  approval standing are BELIEVED, not witnessed against a row, until then.
- **Equivocation is seen** (CC 2.7.7 rule 2). `judge_row` presents the signer's
  other rows of the same slot (family, dimension, project, version: the indexed
  read of the signer's rows in the family, then filtered) and the withdrawals
  naming the row or a peer, as Verify's `composers`. Two builds by one signer
  at one slot with different manifests are each refused
  `build_manifest_equivocation`; a `supersedes` of the earlier row is not
  equivocation (the earlier row reads `build_manifest_superseded`). More than 64
  peers: the row waits (`slot_peers_over_cap:64`). A peer is a row whose
  PROVEN author is the judged row's signer: the index is keyed on `sub`,
  which any registered key can write, so a candidate must carry the row's
  `iss` and be signed by the row's own key or by a key the key records prove
  to be of that `iss` (the issuer's keys are read once per judgement, so no number of stranger keys makes a row wait); candidates are filtered before they are counted, and
  the withdrawals are capped the same way (64, else the row waits). A
  stranger's rows reach neither the cap nor Verify's equivocation reading. An
  approval gets no view
  (Verify 23.16.0 models no approval equivocation). **Behaviour change:** a
  build row that stood with a peer at its slot is now refused.
- **Three API items for Server (compile-time changes):**
  - `KeyConfers::Yes(GrantReading)` is now `KeyConfers::Yes(GrantReading,
    RowId)`: the second member is the owner's acceptance row, the `stands_on`
    a `produce::build_manifest` or `produce::file_manifest` draft names.
    (`ask::accord_root::grant_confers_accepted` returns it for one grant.)
  - `produce::Pen::from_identity_ref(&str) -> Option<Pen>`: the pen of a
    never-rotated key from its identity reference (`kid` is the thumbprint it
    carries).
  - `OwnerHeads` has a new pub field `occurrences`; build it with
    `..Default::default()`.
- **Tree blobs: persist holds them up to the inline cap (1 MiB)** until
  chunked blobs (CIRISEdge#1070, CIRISServer#896); the Agent's real tree is
  about 0.2 MiB. The CC bound is 8 MiB (`file_manifest_max_bytes`). A blob over
  8 MiB is refused `file_manifest_oversize` before any read (a verdict about the
  blob). A blob between the cap and 8 MiB is refused as the STORE's capacity,
  `BlobPlaneError::Store(BlobError::InlineSizeExceeded)`, never the CC's token.
  Edge's `MAX_BLOB_LEN` (1 MiB + 4096) bounds what is advertised or
  replicated. No evidence row claims the 8 MiB bound is served.

**A key grant concludes only where its signer is its sealer (CC 3.1.3,
CC 4.4.3.16).** The `key_grant` row is "sealer-only": the signer speaks for
the content's or stream's owner, or is the epoch's minter, an active member
at `asserted_at`; "only the minter grants its own epochs". 62.7.0 read none
of it: `grant_reading_of` checked that `sub` was seated and `recipient_key`
was a key of `sub`, never who signed. A grant row not signed by its sealer,
which 62.7.0 concluded, now concludes nothing.

- **`GrantReading::NotSealer`** (`key_grant_signer_not_sealer`): one leg in
  `grant_reading_of`, so every consumer inherits it (`concluded_grants_to`,
  `unreached`, `project_grant_row`). The row's PROVEN voices are the signer
  (never a payload field); a key of a voice is judged AT THE ROW, so a
  device revoked after the grant leaves the grant standing (CC 2.7.7). On
  `content` the sealer is the blob's WRITER: the author of the row that sealed
  its `at_rest_sha256` (`disclosure_seals`, one indexed read, the new V310
  index `disclosure_seals_by_address`), a proven key of the grant must be a
  key of that identity at the row (any of the writer's devices; another
  family member is not), and the payload's `owner` (a claim, binding
  nothing) must equal the writer or the cohort id the sealing row is
  placed in. Where no sealing row is held the reading WAITS on the content
  (`GrantReading::AwaitsContent`), concludes and projects nothing, and is
  read again when the row lands. On `stream` a proven key must be a key of
  the payload's `owner`; on `epoch` one must be the `minter`, seated at the
  heads the row names. The door still admits the row; the reading concludes nothing. The
  leg reads the fold `grant_reading_of` already runs and adds no second one
  on the room axes (one batched fold at `self`).
- **The holder's forward is IN (`HOLDER_MAY_FORWARD = true`), epoch axis
  only.** An epoch grant concludes where its author is the minter, OR where
  the author's voice holds a CONCLUDED grant of the same mint (community,
  minter, epoch) that the forward names under `refs.also.cites`, and
  `recipient_key` is a key of the author's own voice seated at the head the
  grant names. Concluded means by the minter's arm or by this arm: chains are
  allowed, every chain starts at a row the minter signed to that voice, and
  the rule has no hop bound (the implementation follows 8 hops of cites, then
  the reading waits; it never refuses). A forward is a row of the mint, so
  `unreached` counts a minter's grant and a holder's forward to one key as
  the same reach, and earlier epochs are in for a holder. A forward to another
  voice's key, of a mint the voice holds no concluded grant of, or naming no
  entitling grant, concludes nothing. Forwards CIRISServer wrote before this
  release cite nothing and conclude nothing; the holder writes them again.
  `content` and `stream` have no holder arm.
- **The stream axis is judged for its signer speaking for the `owner` it
  names; the binding of that owner to the stream is not yet readable.**
  Nothing held names a stream's writer, so no reader may treat a concluding
  stream grant as "this key holds stream X" keyed by the stream id alone.
- **A projection never displaces another signer's slot.** A second writer of
  one address (an insider who authored its own row over the same digest)
  concludes, but `project_grant_row` leaves a slot alone whose `grant_row` was
  set by a grant of different signers, and one stamped `walk` or `opened`.
- **The reading says WHICH arm concluded a grant (`ConcludedBy`).**
  `GrantReading::Concludes` gains `by`: `Sealer` (the blob's writer, the
  epoch's minter) or `Holder { entitling }` (the forward arm; `entitling` is
  the sealer-concluded row at the root of the chain). `GrantsHeld.held` is
  `(row, key, ConcludedBy)`. `concluded_grants_to` keeps `(row, key)` and now
  GUARANTEES the order: every sealer-concluded row before any
  holder-concluded row, then by row id. Adopters: prefer the sealer-concluded
  grant when two rows reach one key. Any caller that builds
  `GrantReading::Concludes { voice, key }` adds `by`.
- **A signer that is not its voice's first key (`produce::key_grant_signed`).**
  A grant is read in its own causal past, and `key_grant` cited only the
  RECIPIENT's roster heads, so a grant signed by an added device or a second
  room key did not conclude. `key_grant_signed(pen, signer_roster, ..)` also
  cites the heads of the signer's own voice roster; `key_grant` is
  `key_grant_signed` with none, and `forward_grant` takes the signer roster.
  The node's own content-grant emitter cites its voice's heads where the
  node is a device of a person, and nothing where it is its own identity.
  An epoch grant now concludes only where its `community` is the id of the
  room it is placed at. The two walks (`concluded_grants_to`, `unreached`)
  skip and count (`unreadable_grant_rows`) a row whose reading fails other
  than by waiting, and the holder's forward reads only the rows it cites
  (visited set; past 8 hops the reading waits).
- **A content grant in the table; one nullable column (V310).** The
  projection used to store any concluding row's wrap, first write winning, so
  a stranger's well-formed grant could occupy a recipient's slot with a junk
  wrap ahead of the owner's, and the owner's walk, seeing the slot filled,
  never repaired it. Now only a row that passes the leg is projected, and it
  REPLACES the slot (`BlobStorage::replace_at_rest_grant`, an upsert on both
  backends), recording the row it came from in the new nullable
  `federation_blob_key_grants.grant_row`. V310 adds that one column and an index, and
  rewrites nothing. A slot with no `grant_row` (every slot written before it,
  a wrap a peer served) is confirmed lazily, once, when the walk
  (`grant_envelope`) or `fetch_sealed` next reads it
  (`content_grants::sealed_slot`): a concluding row of the same wrap is looked
  up by the voice's index and stamped, and the slot is filled; where none is
  held the slot is not filled, the walk replaces it and a read serves
  nothing. The `'__persist_self__'` sentinel is always filled, and so is a
  slot the node's own walk wrote (`grant_row` `walk`: it made the wrap from
  the DEK it holds, so it is the sealer, with or without a row to emit) and a
  wrap a peer served that this node opened with its own key and checked
  against the row's digest (`grant_row` `opened`).
- **The holder's forward** (`key_grants::HOLDER_MAY_FORWARD`, `true`; the rule
  is stated above): `produce::forward_grant` drafts one, `key_grant_signed`
  plus the entitling row id under `refs.also.cites`. A grant the node holds
  but the row does not cite entitles nothing.

**A seat reading does not wait on an occurrence row its identity did not sign.**
The key lane admits an `identity:occurrence` row only when the identity it names
authored it. An occurrence that is not in its identity's own voice and whose
references are not all held (or that names a held object that is no row) is
left out of the reading by itself, and the reading answers for every other key;
a reading asked for that row by id still waits on it. An occurrence in the
own voice of an identity the reading was asked about, whose references are not
all held, makes that reading wait, as before, and `owed_by` names what it
lacks; the same row in a reading asked about other keys is left out alone (an
identity that names another's key as its occurrence key does not make the
other's readings wait). A row a selector found that no statement proves, or
that is held only as a voice whose author has stated nothing, is not followed:
a row it names that is not held does not make the reading wait. A key revocation or an eviction
whose signer stands outside the roster read and whose references are not all
held is left out alone; one signed inside the roster still waits. An occurrence
that cites held rows (a room-key placement) is read exactly as before.
Witnesses on both backends in `tests/seat_lane_author.rs`.

**An owner reading leaves out a binding the node never voiced, where another
concludes.** A binding of a node that holds no proven voice of the node is left
out of that node's owner reading when another binding of the node concludes in
the same read (`ask::seats::owner_left_out`; what concludes is decided with the
candidates removed). Where none concludes the reading waits as before
(CIRISPersist#1327): a half-voiced binding of a node with no owner yet still
makes `owner_of` wait. Witnesses on both backends in
`tests/owner_binding_stranger.rs`. The consent readings (the rows behind
`claims::consent_may_send`, `consent::capacity_consent` and
`consent::community_trust_consent`) apply the same rule to the owner bindings
of each party they gather (`ask::seats::owner_bindings_left_out`); witnesses in
`tests/ask_capacity_consent.rs`.

**`person_rows` lists an occurrence only under its identity's own voice.** An
`identity:occurrence` row was listed for a person when one of its members the
writer fills in (`author`, `sub`, `identity_key_id`, `occurrence_key_id`) named
the person or one of its devices. It is now listed only when a statement of it
states the identity as its issuer and its signing key is proven a key of that
issuer by the door's own reading (`admit::recheck`, Verify's key-of-issuer
rule): the identity's own key, or the occurrence key of an occurrence of the
same identity already so proven (a fixpoint over the identity's own held rows,
`ask::person::voiced_rows`, no seat reading). An occurrence whose references
are all held is listed whether or not it has concluded; one in the identity's
own voice that names an unheld row makes the list wait on that row, as the seat
reading does, and is listed once the row is held. The same rule gates an owned node's own route row under
the node's voice. Other families are listed as before. Witnesses on both
backends in `tests/person_rows_voice.rs`.

**`person_rows` lists a row by its proven statements.** `PersonRow.statements`
carries the id of every held statement that is a voice of its `iss`; a held
statement that is not is left out, and a row none of whose statements is
proven is not listed. Witnessed on both backends in
`tests/voice_of_issuer.rs` (`p_listing_proven`).

- Internal: the pre-v62 benchmarks are ported to the v62 line (`ingest_pipeline`,
  `owner_of`, and the new `audience_read`). `bench.yml` gains two dispatch modes:
  `smoke` (each named bench once) and `ab` (a before ref and this one built on one
  runner and run in alternating rounds, read by `scripts/bench_ab.py`). The weekly
  suite enables the `queue` feature its `queue` bench requires. The measured
  before/after tables are in `BENCHMARKS-v62-port.md`.

## [62.7.0] - 2026-12-11

**What a person owes, from the rows held (CIRISServer#985).** A laptop
joined its person by the add-device code and hit three bugs of one kind: a
state existed, and a node or contact that arrived later never got it. Each
was fixed host-side in 0.6.9 by a sweep of its own. In Eric's words, "what
is needed to get a node caught up is a function of the current rows": one
read, so a host runs one sweep and a harness can assert it empties.

- **`ask::owed::owed_by(dir, person, voices)`** and
  **`Engine::owed_by`** list the duties:
  - `OwedAct::AddressedOccurrence { device, contact, binding }`: CC 5.4.6
    ("each contact a binding was addressed to, so each of a person's
    devices is held wherever one of them is placed"). For each contact the
    person addressed a live binding to, an occurrence of each live device
    addressed to that contact; owed where none is held. Signed by the
    person. This is the 0.6.9 field case: a device that joined after a
    contact was added.
  - `OwedAct::InvitationSeal { proposal, invitee, device }`: a held,
    unanswered `membership:proposal` the person or one of the caller's
    `voices` authored, owed sealed to each live device of the invitee that
    holds a room-binding key (CIRISServer#982). The envelope is no row, so
    the host skips devices it already sealed to.
- Each duty names its signer, and in `with` the further voices it needs. An
  occurrence carries the occurrence key's own statement, its proof of
  possession (CC 3.3.6), so an addressed occurrence of a device needs that
  device's voice as well as the person's. A host does only the parts it holds
  the key for, and passes the draft to the other node. A reading that waits lists its rows in `waiting`; it is never an empty
  list while a row is missing.
- **Not yet:** epoch key grants (still `key_grants::unreached`), a later
  device's room seat, and a self file re-wrap to a new occurrence. The rule
  belongs in the Kernel as a law; this read composes persist's reads behind
  one function until then.

Witness: `tests/ask_addressed_occurrence.rs`
(`a_later_device_owes_its_occurrence_to_each_earlier_contact`). P adds
contact C with no device: nothing is owed. D1 joins: its occurrence
addressed to C is owed, signed by P with D1's voice. Once it is held,
nothing is owed. The invitation seal has no witness yet.

**The seat and audience lookups read the store's own indexes and hold no
whole-store index in memory (CIRISPersist#1330, step 2).** Until
v62.6.1 the seat lane read a whole-store scan: one summary per held row and
six reverse indexes, kept in memory (two generations since 62.6.1), with the
maps' spines copied at each change (about 250 bytes per store row per
change, measured). Memory grew with the store. Now:

- **Two directory reads serve every seat lookup**, on both backends, with
  the same answers: `edition2_row_heads(ids)` (a row's family, `sub`, author,
  names, signing keys, targets and payload key members) and
  `edition2_rows_where(selector)` with `RowSelector`: by `sub`, by signer, by
  occurrence key, the rows naming one, the key records targeting one, the
  lane's candidates for a key, and the two reachability closures (the past of
  some rows, and the rows over some rows, optionally kept to some families),
  each closure one recursive query over `ceg_row_names`. The defaults read a
  whole scan (a directory with no index: the capsule proxy), so every
  directory answers the same.
- **V309** stores what no column held: `ceg_statements.identity_key_id` and
  `occurrence_key_id` (written at insert), `index_v` (0 until a statement is
  read for them), indexes on them, on `(kid, row_id)` and on
  `(sub, family, row_id)`, and a row's `attached_head_digest` as one more
  `ceg_row_names` row under the role `~attached_head_digest` (a role no signed
  `refs` member can spell, so "the rows that name X" is one table). Rows held
  before V309 are read for these at the open, before any read, batched and
  idempotent (one empty partial-index probe thereafter), as V094 and V163 do.
- **`ask::rows::Kept` holds no per-row structure.** It is the generation,
  the row cache (64 MiB budget) and a head cache (16 MiB); both are carried
  from one generation to the next over the rows the change log names. The
  record of changed rows is bounded (4,096, the oldest forgotten with a
  floor under which nothing answers: a re-read, never a stale row); it held
  one entry for every row ever changed. A whole scan is built, on the first
  asker that needs one, and freed with its generation.
- **Converted (no scan):** `seats::gather` and everything under it
  (`owner_reading`, `person_keys`, `person_of_key`, `owned_nodes`,
  `node_member`, the key lane), `find_room`, `rooms_of`, the audience path,
  `rows_about`, `rows_naming`, `rows_by_signer`, `over_object`,
  `key_lane_of`, `signed_by_over`, `trusted_through_of`, the root lane's
  holder revocations and halts, the accord edges, `route_read`'s key lane.
  New: `rows::heads`, `rows::select`, `rows::over`, `rows::over_in`,
  `rows::past`, `rows::key_lane`. `Scan::key_lane` is gone (the async
  `rows::key_lane` is the one implementation; its pass semantics and its
  `LaneLimit` count are unchanged).
- **Still read a whole scan, by `Scan::shared`:** scoring (four reads),
  moderation (five), claims (two), MLS, `reads.rs`, `accord_set`, and
  `route_read`'s two route walks. Each iterates every row of a family or of
  the store by its nature, or filters on payload members no column holds.
  Their scan is built when one of them asks and held with its generation.
- **Gauges and a counter:** `head_cache_bytes`, `head_cache_rows`,
  `head_cache_evicted`, and `index_reads` (directory reads made for the seat
  lookups: one call each, whatever the store holds).
- **Witnesses:** `tests/scan_index.rs` (every selector and every head, on
  sqlite and, where `CIRIS_PERSIST_TEST_PG_URL` is set, postgres, equal to
  the scan's own answer; every lookup equal to the 62.5.3 walk; the same rows
  looked at and reads made in stores of 20 and 400 noise rows),
  `tests/kept_memory.rs` (a counting allocator: what an admitted row leaves
  in the kept state does not grow between stores of 200 and 800 rows, and a
  seat reading builds and holds no scan), `tests/scan_columns_backfill.rs`
  (a store of V308 rows gets the same answers after the open).

- **Review fixes (the independent review of the first cut):**
  (1) the postgres backfill writes `index_v` and the attached-head name in
  ONE transaction per batch (a crash between them could leave a row marked
  read without its name for good); (2) a directory that keeps no generation
  (the capsule proxy) answers one read door from ONE whole scan, built on
  the door's first lookup (`held` and `held_in` open the door; `key_lane`
  is a door of its own), never one whole-store read per lookup; (3) a name
  walk (`Over`, `OverIn`, `Naming`, `Past`) follows only rows still held, on
  both backends, as the scan which indexed held rows only did; (4) a
  statement an older persist wrote after the open (`index_v = 0`) is read
  for its columns, in a transaction, before an indexed read is served (one
  partial-index probe per read; the backfill moves the generation, so kept
  heads are read again); (5) a held statement that did not decode
  (`index_v = 2`, found by a second partial index) refuses every indexed read
  with `ask::rows::Error::Undecodable`, as the whole-store scan did, and so
  one such statement refuses the seat lane until it is dealt with; (6) the
  key lane is made from ONE generation: the token its state was made at is
  checked when the run ends, and the run is made again over the newest
  state if it moved, to three runs in all; if it is
  still moving after the third (a write storm) the last run's answer is
  returned and `key_lane_unsettled` is counted: no whole-store read, no
  new outcome; (7) the attached-head role is `~attached_head_digest`, not
  spelled by any `refs` member (V309 is not shipped); (8) witnesses in
  `tests/scan_index_review.rs`: more than 400 seeds, a row voiced by two
  signers, a cycle (written raw: no signed row can name its own
  descendant), a purged row, a late old-writer row, an undecodable row, and
  a no-generation directory (`FaultInjectingDirectory::without_generation`,
  `calls_of`) counted in whole-store reads; and a postgres leg of
  `tests/scan_columns_backfill.rs`.

- **Gate bookkeeping the 62.6.1 tag was already red on** (a probe run of the
  lib gates on the tag showed it), fixed because V309 needs the same rows:
  `evidence/migration_checksums.tsv` pins V307, V308 and V309 (the hasher
  is a SipHash-1-3 port that reproduces every earlier row); `ceg_generation`
  and `ceg_changes` are in `EDITION_TWO_ADDITIONS`; `edition2_generation`,
  `edition2_changed_since` and `backfill_scan_columns` are in
  `SQLITE_CONN_CLASSES`. Two more reds the tag carried on postgres are
  fixed, each rooted before it was changed: (1) I1954..I1957: V307 added a
  function, `cirislens.ceg_generation_bump`, and the witness fixture that
  builds an edition-1 store (run every migration, drop the edition-2 tables)
  left it behind, so the guard counted one function in an edition-1 store.
  The guard was right and is unchanged: a real store upgrading 62.5 to 62.6.x
  has a V300+ history, is found as edition 2 before the guard runs, and is
  never judged by it; a real edition-1 store has no V307. The fixture now
  drops `EDITION_TWO_FUNCTIONS` with the tables, and I1957e witnesses that an
  edition-1 store holding a function (even one of that name) is still refused
  untouched. (2) I1950: its `func` catalog query listed V307's function on
  the baseline side only; it now leaves `EDITION_TWO_FUNCTIONS` out, as the
  table queries leave out the additions. The `cirislens_reader` grants diff
  was the probe workflow's database, not a migration: the frozen catalog
  records grants by the role `ciris`, the real lanes run postgres as
  `ciris`, and the probe ran it as `postgres`.

NOT done: the whole-scan callers listed above; moka-style expiry and
frequency admission for the two caches (they are byte-budgeted and
least-recently-used); `descendants` has no depth bound (a row is visited once,
so cycles end it) and answers the whole closure, however large; a node
writing rows with an older persist against a shared postgres leaves them at
`index_v = 0` until the next open fills them.

## [62.6.1] - 2026-12-10

**The kept state no longer copies the whole store per change, and keeps two
generations, not eight (CIRISPersist#1330).** A read-only walk of the
canonical's heap (server 0.6.7, persist v62.5.3, about 14,300 rows) found
ten copies of the whole store's scan alive: about 1.9 KB per row per copy,
about 19 KB per row in all. Every admitted row made a new generation by a
deep copy of every row's sets and strings, about 27 MB per changed row,
growing with the store.

- **Rows and index sets are shared between generations.** `Scan::rows` holds
  `Arc<ScanRow>`, and each index entry an `Arc` set copied only when that
  set changes. An advance copies the maps' spines and what changed, not
  every row. The spines are still copied per change, so this bounds the
  per-row cost; it does not make memory independent of the store. Serving
  these selectors from the store's own indexes is the next minor.
- **Two generations kept**, scans and audience contexts both: the present
  one and the one just passed (was 8 each). Where both are still being
  built, the newest finished scan is kept too, as the base the next advance
  starts from; without it a burst of changes made the next build read the
  whole store (11 whole reads where 1 had been, on Server's seat run).
- **The row cache has a byte budget (64 MiB, estimated) and evicts the least
  recently used**, where it held 32,768 rows and then dropped them all at
  once.
- **Gauges in `ask::counters()`**: `scan_rows`, `scan_generations_kept`,
  `row_cache_bytes`, `row_cache_rows`, and the count `row_cache_evicted`.
  The server serializes the struct already (`persist_ask`).
- **`Scan::rows` values are `Arc<ScanRow>`** (they were `ScanRow`): code that
  reads them through `.` is unchanged; code that names the value type is not.

**A contact's direct link no longer drops while their room forms
(CIRISPersist#1327).** On agent CI a both-add pair's direct link was
retired 18 seconds after it came up, and the pair was relayed for about a
minute. While the pair's room formed, the contact's node got an in-room
owner binding by the room key, and its statement landed before the node's
own voice. The owner reading kept the half-voiced binding in so it would
wait, never read a node as unowned, and the wait made `may_show_address`
answer `No` until the second voice arrived. `audience::not_by_room_keys`
now reads who signed a binding that is not presentable yet, from its held
statements, and sets it aside when a room key signed it. A half-voiced
binding by any other key still makes the reading wait.

**A build manifest row states its placement.** `produce::build_manifest`
(v62.6.0) left out `cohort_scope`, and the door refused the row
(`PayloadInvalid { member: "cohort_scope" }`): no pipeline could have
registered a build. The family is placed at the commons; the row states
`federation`.

**`node_answers_for`: a node key is answered for by that node alone
(CIRISPersist#1326).** For a node key whose person's nodes the store did
not know, another claiming node read `CannotSay`. A seat honours that
unchecked, so mail addressed to one node's key could be delivered to
another. It now answers `NoNotAmongKnown`. No new variant.

**The at-rest refusal says which step failed and where it looked
(CIRISPersist#1329).** The cached resolver the backends call mapped every
failed derivation to `None`. It now keeps the reason (not hardware-backed;
the seed absent; the seed present and not deriving), and both refusals name
the resolved keyring directory (`$CIRIS_DATA_DIR/keyring`).
`at_rest_cascade::hardware_content_master_cached_or_reason` is the new read.

**`tests/scan_index.rs` counts the rows the engine seeds (CIRISPersist#1328).**
The v62.6.0 lane failed on the fixture's row count before any lookup was
checked: the engine boots with the genesis's five rows. The count now allows
for them, so the index's answers are checked against the walk.

Witnesses:
- `tests/kept_memory.rs`: a counting allocator over one advance at 200 and
  800 rows. What each row of the store adds to an advance stays under 400
  bytes (the deep copy was about 1.9 KB; measured about 250), and at most two
  generations are kept.
- `tests/ask_addressed_occurrence.rs`: an accepted contact's address stays
  shown while their node's in-room binding by a room key is half-voiced, and
  while a new key of their person is half-voiced.
- `tests/grant_standing.rs`: the build row is now admitted, so its
  witness reaches the standing checks.
- `tests/ask_addressed_occurrence.rs`: an unbound node claiming another
  unbound node's key is `NoNotAmongKnown`.
- `tests/scan_index.rs`, now reaching its answer checks.

## [62.6.0] - 2026-12-08

**One reading of "does this node answer for this key".** Edge's adapter
composed it from `person_of_key` and `owned_nodes`, and mapped "no node of
this person known" to `No`. So a seat refused an unannounced person's claim
to their own mail: their owner binding is placed at `self`, and a seat never
holds it (CIRISServer#926). Edge fixed its mapping in 47.2.1. This puts the
rule in one place, with every fact the caller needs to decide.

- **`ask::person::node_answers_for(dir, node, key)`** and
  **`Engine::node_answers_for(node, key)`** answer `NodeAnswersFor`:
  - `Yes`: the node is the key, or a node the key's person owns by a binding
    held here.
  - `NoHeldAsAnothers { owner }`: the store holds the node as another
    person's. Room keys' in-room bindings are set aside, as for the audience.
  - `NoNotAmongKnown`: the store knows nodes of the key's person, and this
    is not one.
  - `CannotSay`: no self-signed record of the key is held, or no node of the
    key's person is.
  - `Waiting { lacks }`: never a `No` while a row is missing.
- `audience::OWNERSHIP_PREFIX` is public.
- **The kept scan is indexed** (`ask::rows::Scan`). Every seat lookup
  (`person_of_key`, `owned_nodes`, `node_member`, the owner readings) walked
  the whole in-memory scan several times: `owner_of` on 62.5.3 took 0.58 ms
  at 1k bindings and 3.2 ms at 4k, against a flat 200 us on v61, and a node
  with no rows paid the growth. A scan now holds reverse indexes derived from
  its rows (by `sub`, by family, by signing key, by named row, by the rows a
  `key:record` targets, by the key an occurrence row carries), built once with
  the scan and kept exact by `Scan::advanced` (a changed row's old entries are
  removed, its new ones added). `naming`, `descendants`, `over`, `of_family`
  (new), `rows_about`, `rows_by_signer`, `scan_rows_of_family` and `key_lane`
  look only at the rows they need; `key_lane` runs the same passes over the
  candidates a new key or lane row makes, so its answer and its pass count are
  unchanged. The seat gather's walk for membership and delegation rows reads
  the family index. Each index set that empties is removed, so an advanced scan
  equals a whole read, indexes included. New counter
  `Counters::scan_rows_visited`. Roughly 150-250 bytes of index per row.
  Callers that walk every row for their own reasons (scoring, MLS, claims,
  moderation, routes) still do.
  Witnesses: `tests/scan_index.rs` (the same cluster among 20 and 400
  unrelated rows: each lookup answers as the old walk over every row did,
  and looks at the same number of rows in both stores, by the counter, not by
  a timing); `tests/scan_advance.rs` now asserts the advanced scan equals the
  whole read as a whole value.

Witness: `tests/ask_addressed_occurrence.rs`
(`a_node_answers_for_a_key_as_the_store_can_say`), both backends: each of
the five answers.

**Build manifests, for CIRISServer 0.7.0 (CIRISPersist#1325).** The
registry folds into the canonicals, and the release pipelines of Verify,
Agent, Edge and Persist register their builds there. On v62 a key record
carries no capability role, so `admission::has_accord_conferred_role`
answers `false` for every key: standing is a counted `trust:confers:v1`
grant the key's owner accepted. These are the reads and the producer that
path needs. Each keeps "none held" and "could not read" apart (CSD-144).

- **`ask::accord_root::key_confers(dir, reader, key, wanted, project)`** and
  **`Engine::key_confers`**: the root grant found by the key. Every grant row
  about the key is asked of `grant_confers`. The answer is
  `KeyConfers::Yes(reading)`, `No` with each grant's refusal, or
  `Waiting { lacks }`. A build pipeline's standing for a project asks
  `"infra:attest:provenance:build_manifest"` with `Some(project)`
  (`builds::BUILD_MANIFEST_SCOPE`).
- **`ask::produce::build_manifest(pen, &BuildManifest)`**: the row of CC
  3.1.2.1 and CC 2.6.1.4. Family `provenance:build_manifest:{target}`,
  dimension `…:{target}:v1`, `scores` (or `supersedes` naming the earlier
  row). Signed by the pipeline, which is its `author` and `sub`. It states
  the closed `build` descriptor, the blob's digest in `evidence_refs`,
  `refs.head` the bundle in force, and `refs.also.stands_on` the acceptance
  it stands on.
- **`Engine::put_build_manifest_bytes(row, bytes)`**: keeps the unsigned
  manifest blob for a held build row, public, at its `manifest_hash`. It is
  kept only once Verify reads the row (`read_build_row`) and checks the blob
  against it (`check_blob`: length before hashing, SHA-256, decode within
  1 MiB, and the row's project, version and target). Served by digest with
  `Engine::file_bytes`. The file door and this one now share one write
  (tombstone check, then store).
- **`ask::builds::build_standing` / `Engine::build_standing(row)`** and
  **`builds_of` / `Engine::builds_of(project, version, target)`**: Verify's
  verdict (`evaluate_build_standing`) over the row, its blob where held, and
  each grant about the pipeline, with every measurement. `BuildEntry::blob_held`
  says whether the blob is here. The grant's statements are gathered by one
  helper (`accord_root::grant_bytes`), which `grant_confers` uses too.

Witness: `tests/grant_standing.rs` (`a_pipelines_build_stands`). A node
holding a grant counted by two of three holders and accepted by its owner:
- `key_confers` is `Yes` for its project, `No` with a refusal for another,
  `No` with none for a key no grant names, and `No` in each world where the
  acceptance concludes nothing.
- It signs a build row for `x86_64-unknown-linux-gnu`, which the door
  admits. Before its blob the row does not stand; other bytes are refused;
  the blob is kept; then the row stands, `builds_of` lists it (and nothing
  for another target or version), and the blob is served by its digest.

## [62.5.3] - 2026-12-08

**A seat reading keeps the rows it loads, whoever asks.** 62.5.1 on the
canonical: 14% of a core for a minute with a full first sync, against 221%
for the comparable minute on 62.5.0. Bridge's counters for that minute also
showed 16,249 row reads with 3 rows changed and 3,670 statements held. The
row cache answered only inside the read doors 62.5.1 named. A seat reading
the host asks directly (`person_of_key`, `owned_nodes`, `node_member`, the
owner readings) loaded every row of its lane from the directory each time
and kept none: 72 seat gathers in the minute, 3 of them inside a door.

- **The seat lane's gather runs over the store's kept state** (`rows::held`),
  as do `owned_nodes`, `person_directory` and `contacts_of`. Each is a pure
  read, and the kept generation is read as it starts, so it sees everything
  committed. A row is then loaded once until it changes, across every seat
  reading and every door.

Witness: `tests/audience_cost.rs`: `owned_nodes` asked again with no write
reads no row from the directory.

## [62.5.2] - 2026-12-08

**A node's address is shown only to whom its own person chose.** On the
62.5.0 candidate a cross-NAT direct link came up about 12 seconds before the
responder accepted the contact. Edge gated a direct link on `may_show_route`,
which answers `Yes` to anyone for an announced node, because its route row
is public. A punch shows the node's public IP and port, and behind NAT that
address is on no row. The ruling (Eric, 2026-10-30 and again 2026-12-08): a
direct link forms only after the contact is accepted; someone holding your
code must not get your IP until you say yes.

- **`ask::reads::may_show_address(dir, &ctx, me, peer)`** and
  **`Engine::may_show_address(me, peer)`**: the gate on a direct link. `Yes`
  where:
  1. `peer` is a node of `me`'s own person;
  2. `me`'s person holds a live owner binding addressed to `peer` (to its
     key, its owner, its person or one of the person's keys): `me`'s person
     added or accepted `peer`'s;
  3. one of `me`'s standing route rows names an audience `peer` is in (a
     room's co-members, an addressed row's contact, `me`'s own self). A route
     row placed for everyone does not count.
- **One direction.** Each end answers for itself, and a punch needs both.
  A, who added B, answers `Yes` for B. B answers `Yes` for A only once B has
  accepted. A binding the other side addressed opens nothing here.
- Removing a contact ends the standing only if its addressed binding is
  withdrawn: a live binding stands.
- **`may_show_route` is unchanged and means what its name says**: may the
  peer receive one of my route rows. It is not the gate on a direct link.
  Its doc said it was, in 62.5.0 and 62.5.1.
- `audience::addressed_bindings` is the one listing of a person's live
  addressed bindings; `contacts_of` and the address read both ask it.

Witness: `tests/ask_addressed_occurrence.rs`
(`an_address_is_shown_only_to_whom_its_person_chose`), both backends. An
announced node's route is `Yes` for a stranger and its address is `No`.
After the stranger's person adds the node's person it is still `No`. After
the node's person accepts it is `Yes`, for the person's other node too, and
`No` for a third person's node. The person's own second node is `Yes` with
no contact row.

## [62.5.1] - 2026-12-08

**The kept state is advanced, not rebuilt, and a row is loaded once.**
62.5.0 on the seat halved the CPU, and Server's harness and Bridge's profile
of the live seat showed what was left:

- Every store change still rebuilt the whole scan, so the cost per arriving
  node stayed linear in the store.
- Nearly all the rest was the per-row path, repeated for every id a peer
  asked about: fetch the row's bytes through the read pool, copy them, hash
  them, decode them (40% malloc, 20% thread switches, 18% SHA-256).
- With no peers at all, the dial path asked every held node (about 1,300)
  for its routes on each of about ten dials a minute: half a core, idle.

CC 2.7.10: "A node MAY keep its folded state and fold only the rows it has
not yet folded."

### Which rows changed (V308)

- **`ceg_generation.seq`** counts the changes, and **`ceg_changes`** keeps,
  for the last 4,096, the token each change set and the row id it touched.
  The V307 triggers write them in the change's own transaction.
- **`FederationDirectory::edition2_changed_since(from)`** answers the row ids
  changed after a generation, with the present one, in one read. It answers
  `None` where the log cannot vouch for the asker's state: the log no longer
  reaches back, or its entry there carries another token (a copy of the store
  that diverged). The caller then reads everything again.
- `store::Generation` is now `{ token, seq }` (it was the token alone).

### Advanced, not rebuilt

- **`Scan::shared` advances the newest kept scan over the changed rows**
  (`Scan::advanced`): each is read again and replaces its entry. Past 64
  changed rows, or a quarter of the scan if that is more, it reads the whole
  store.
- **`ask::rows::held` runs a read door over the store's kept state**
  (`rows::Kept`). Inside it, `load_row` answers a row already loaded since
  that row last changed from memory: no directory read, no hash, no decode.
  The loaded rows carry from one generation to the next; a changed row is
  read again. The audience read (`may_receive_in`, by its context),
  `person_rows`, `may_show_route`, `route_of_node` and `nodes_at` run under
  it. It is for a read door over one directory: a door that writes and
  reads back does not use it.
- Up to eight generations are kept (a harness runs several stores in one
  process). A scan holds each row's names and keys, not its bytes; the row
  cache holds the presented rows asked for, up to 32,768.

### The route lookup by destination

- **`nodes_at` and `reads::node_at` take as candidates only the nodes with a
  held occurrence row stating that `destination_hash`** (or one whose hash
  does not read), from the shared scan (`ScanRow::destination_hash`). A row
  at another destination cannot be in the answer. One consequence: an
  unreadable route row of an unrelated node no longer fails every lookup.

### Smaller

- `load_row` hashed each voice's row id twice; it takes the decode's own.
- `ask::counters()` gains `scans_advanced`, `scan_rows_refolded`,
  `scans_unshared`, `rows_read`, `rows_shared`, and why a whole scan was
  read although one was kept: `scans_reread_unvouched` and
  `scans_reread_many`.
- Memory: a kept row is the presented row (decoded payload and facts, no
  statement bytes or signatures), one per row id asked for. At the cap the
  cache drops every entry and starts over. Its size per row is not measured.

Witnesses: `tests/scan_advance.rs` (after a new row, a further statement of
a held row, a re-put, a removed row, a diverged log, a pruned log and eighty
rows at once, the shared scan equals a whole read; the first four advance,
the last three read whole). `tests/audience_cost.rs` (the scan after writes
is advanced and equals a whole read). V307 and V308 for postgres were run by
hand against a postgres 16; the lane has no postgres.

## [62.5.0] - 2026-12-08

**The hot paths 0.6 lost, restored: one scan per store change, one audience
context per store change, no bundle re-verification per load; and the read
Edge needs for direct links.** Canonical-1 ran 2 to 3.8 cores with two fresh
nodes. Bridge's profile of the seat (3,342 statements, 20.7 MB): a quarter in
software SHA-256, a quarter in BTree inserts, a third in malloc. The cause
was in the code: every seat, owner and person reading asked for its own scan
of the whole store, at least five per audience context, and Edge loads a
context per feed page. 62.4.0 and 62.4.1 were never tagged; they ship here.

### The store's generation (V307)

- **`ceg_generation`**: one random token that changes with every change to
  `ceg_statements`, written by triggers in the change's own transaction. A
  reader sees the new token exactly when it sees the changed rows. It is a
  token, not a counter: two copies of one store share it only while their
  statements are the same. A re-put of a held statement moves nothing.
- **`FederationDirectory::edition2_generation()`** reads it (sqlite and
  postgres). The default is `None`: a directory that keeps none (the capsule
  proxy) has nothing kept for it.
- On postgres the one row serialises concurrent statement writers on its
  row lock until they commit.

### Shared until the store changes

- **`ask::rows::Scan::shared`**: the whole-store scan of the present
  generation, built once and handed to every asker; askers that miss together
  share one build. Every scan inside `ask` now goes through it (seat, owner
  and person readings, the root lane, moderation, scoring, routes). The token
  is read before the scan, so a kept scan is never older than its token.
  `Scan::of` is unchanged and still builds a fresh one.
- **`AudienceContext::load` hands out one context per generation**, with the
  peer standings read so far; loads that miss together share one build, and
  askers of one peer share one standing read. Edge keeps loading per page and changes
  nothing: a peer's standing is now read once per store change, not once per
  page. Nothing in a context reads the clock or anything but the held
  statements.
- At most two generations of each are kept. A scan pins about the store's
  size in memory.

### Cheaper per read

- The sqlite edition2 reads (`voices`, `statement`, `first_held_us`, the row
  listings, the generation) reuse their compiled statements
  (`prepare_cached`). In the seat's profile about three quarters of the
  sqlite time was compiling SQL text, once per read.
- A scan hashed every held statement's row id twice; it now takes the
  decode's own.

### Counted

- **`ask::counters()`** (`ask::Counters`), cumulative per process, for a host
  to export: store generations seen, scans built and shared, lineage reads
  and shared, contexts built and shared, standings read, seat gathers.

### No bundle re-verification per load (was 62.4.1)

**Loading an audience context no longer re-verifies every bundle.** Edge
measured `AudienceContext::load` at 84 ms (debug build, one bundle) against
0.5 ms for one row's audience read, and loads one context per feed page. On
the canonical, every new link walks the whole feed, about 6,900 rows: 110
loads a session at page 64, 860 at page 8. Each load ran Verify's lineage
reader, which re-verifies every bundle signature that admission already
verified.

- **The lineage reading is memoised by a digest of its whole input**: the
  held bundle voices, the rows they name and the test attestation roots.
  Verify's `read_lineage` is pure (no clock, no I/O), so a reading is reused
  only for the same bytes. It has no staleness window: a new or removed voice,
  a changed named row, or a write by another process is another key. An
  anchored read is not memoised. The memo is process-wide, keeps at most 16
  readings, and is cleared when full. Every caller of the lineage benefits:
  the audience context, `root::in_force`, `root_lane`, the grant reads and
  `counted_bundles`.
- `ask::root::lineage_reads()` (test builds) counts the reader's runs.

Witness: `tests/lineage_memo.rs`. A bundle two voices short is held and not
counted. A second load reads nothing new. The third voice makes the next
load read again, and the bundle counts, so no stale reading. Eight further
loads read nothing.

### May a node's address be shown to a peer (was 62.4.0)

**A read for whether a node's address may be shown to a peer**, so Edge can
propose and accept direct links. Edge asks the store before it proposes or
accepts a direct link, and with no such read it answered "unavailable". A
wait is never a yes, so no pair behind NAT ever went direct: every byte
relayed through the canonical.

- **`ask::reads::may_show_route(dir, &ctx, me, peer)`** and
  **`Engine::may_show_route(me, peer)`** (over a fresh context). The address
  a direct dial needs is on the node's own `identity:occurrence` rows, and an
  occurrence is served by its stated `cohort_scope` alone (CC 5.4.6). So the
  answer is `may_receive_in` over `me`'s standing route rows: those that carry
  a `transport_destination` and that no held row withdraws or replaces.
  - `Yes` if `peer` may receive one of them: anyone for an announced node at
    `federation`; co-members for a room; the contact for an addressed row;
    the person's own nodes for `self`.
  - Otherwise: an error from any row; else `Waiting`, naming every row waited
    on; else the first `Undecided`; else `No`. A node with no route row is
    `No`.
  - No audience rule is new. A contact is one-sided: `me`'s rows reach the
    contacts `me`'s owner addressed.
- `ask::reads::ShowError`, the read's error.

Witness: `tests/ask_addressed_occurrence.rs`
(`a_nodes_address_follows_its_route_rows`), both backends:
- an announced node's address is shown to a stranger's node;
- a node bound at `self` only is shown to its person's other node and to no
  stranger;
- once that node's route is addressed to A, A's node sees it and C's does
  not;
- a node with no route row shows nothing.

Witness for the sharing: `tests/audience_cost.rs`, both backends. A peer's
standing is read once over four loads and 81 rows. After one write, four
reads at once build at most one scan, one context and one standing between
them. With no write, 64 more rows build no scan, no
context and no standing. A node P does not own is refused; P binds it, and
the next read serves it, so nothing kept from before the write answers.

## [62.3.2] - 2026-12-07

**A stranger who adds a person by code gets the person's node.** Edge asks
the canonical for a person's rows (`person_rows`) when one person adds
another by code. The canonical held the whole announce: the person's key
record, the owner binding of the person's node at `federation` (both
voices), the node's key record and the node's own route at `federation`.
It paged only the rows of the person's own keys, so the node's key record
and route were left out. Edge serves a requester who cannot already reach
the person a page only if it carries an ownership row AND an occurrence, so
every by-person fetch ended `NotReachableWithoutCode`. The contact crossed
only if bulk replication happened to deliver the node's rows
(CIRISServer#920; minutes in the cross-NAT run, or never).

- **`person_rows` now also pages the key and route rows of the nodes the
  person owns** (`audience::owned_nodes`): rows whose `sub` is the node, in
  `key:record`, `key:revocation`, `identity:occurrence` and
  `identity:occurrence_revocation`. They are candidates like every other
  row: `may_receive_in` decides each, and no audience rule changed. Both
  paths read them. A stranger's path reads them only once the person
  publicly exists for that peer, like the device set, so an unannounced
  identity still costs what a never-held one costs (CC 5.4.6).

Witness: `tests/ask_addressed_occurrence.rs`
(`a_stranger_reaches_the_person_through_its_node`), both backends. A
stranger's node asks for P's rows and gets P's key record, the owner binding
of P's node, the node's key record and its route at `federation`, and no row
of a node P does not own.

## [62.3.1] - 2026-12-07

**The audience read pays for a peer once, not once per row.** Canonical-1
on server 0.6.4 (persist 62.3.0) went from ~14% of 4 cores to all 4, with
Edge's replication unchanged. It asks `may_receive` about 1,600 times per
peer per minute, nearly all for rows at `self`. 62.3.0's same-self check
(CIRISServer#942) walked the live owner of every key in a row's audience,
for every row and every peer.

- **`AudienceContext` now keeps each peer's standing** (its in-room owners,
  its live owner, that owner's person and live keys, and the person's
  nodes). It reads that once, on the first ask about the peer, so
  `may_receive_in` does no owner or seat walk per row. That also drops the
  per-row owner reading 62.1 already paid. The context's contract is
  unchanged: it is valid until the next statement is stored. A failed read
  is not kept.
- **"A node of the same self" has one reading**, `audience::self_nodes_of`,
  which is `owned_nodes` of the owner's person. The addressed door uses it
  too; `node_of_same_owner` is gone.
- **`ConcludedRoom` no longer reads the voice roster heads on every
  construction** (the audience read builds one per room row). `wrap_to`
  reads them when asked.
- **`AudienceContext` gains a private field.** Build it with
  `AudienceContext::load`, as before; a struct literal no longer compiles.
  Nothing else in the API changed.
- `FaultInjectingDirectory::calls()` counts the directory calls made through
  the double, so a witness can count what a read costs.

Witness: `tests/audience_cost.rs`. Over 64 owner bindings at `self`, asked
for a node of the same person (all `Yes`) and for a stranger's node (all
`No`), one more row must cost less than half of the first row, counted in
directory calls.

## [62.3.0] - 2026-12-07

A FLAG DAY with every peer (CIRISPersist#1323; CIRISConstitution#262, CC
v1.0-rc23 3.3.2). A key grant is addressed to a VOICE. A node of this
release refuses a grant without `recipient_key`, and a 62.1 node refuses one
with it. Contacts and chats on a person's later devices stand on it.

This release also carries everything under 62.2.0 below (the file reads by
address, V306), which was never tagged on its own.

### Changed (breaking)
- **`key_grant:{axis}:v1` carries `recipient_key`**, REQUIRED on every axis;
  without it the door refuses, `edition2_payload_invalid`. `sub` is the
  recipient voice: the person where a roster seats identity keys, or the
  seated room voice in a private room. One row per key of the voice.
- **`ask::produce::key_grant(pen, &GrantTo { voice, key, roster }, …)`**.
  `roster: &[RowId]` holds the heads of the voice's key roster, which the
  draft cites under `refs.also.cites`. This is the Constitution's ruling of
  2026-12-07: the key is the voice's only where its seating is in the row's
  causal past. A key that is its own voice and has no roster cites nothing.
  `key_grants` takes `(GrantTo, wrapped_dek)` pairs, and
  `seats::WrapTo::grant_to()` builds a `GrantTo` from the read.
- **Earlier-shape grants are not read.** A held grant with no
  `recipient_key` is not projected into the grant table, and it must be
  re-issued.

### Changed
- **CC vendored at v1.0-rc23** (tag object 84f227eb, commit c9e0360c, was
  rc23-pre17 844d6edd). Four files move: `namespace_registry.json`,
  `namespace_match_vectors.json`, `csd4_chain.json` and `family_model.json`
  (the #262 key-grant rows). The matcher binds are regenerated, and
  `check_vendored_cc.sh` passes on all 15 files.

### Added
- **`ask::key_grants::grant_reading`**: does a held grant conclude? It
  returns `Concludes { voice, key }`, or one of two voids under CC 2.7.3,
  which a reader passes over:
  - `key_grant_recipient_not_seat`: `sub` is not on the room's roster at
    the heads the row names (the Kernel's `seat::members_at_row`), or at
    `self` is not the content's owner.
  - `key_grant_key_not_of_voice`: `recipient_key` is not a live key of the
    voice in the row's past (`seats::key_of_voice_at`: the Kernel's
    `seat::person_at`, then `seat::author_person_at` for a key of no
    roster).

  It also returns `EarlierShape` and `NotAGrant`. `grant_reading_of` reads a
  row already loaded. A content grant is projected only where it concludes:
  a void, an earlier-shape row, or a reading that waits never takes a key's
  slot in the first-write-wins grant table.
- `ask::seats::key_of_voice_at_row(dir, key, voice, row)`.
- **`key_grants::unreached(dir, community, minter, epoch) -> Vec<WrapTo>`**
  (CC 4.4.3.22): the room's wrap set, less every key that a CONCLUDING row of
  the mint names in `recipient_key`. This is the minter's work list, at an
  admission and in the sweep that re-grants earlier-shape mints. Epoch grants
  are indexed by mint (`store::mint_address`, on the V306 `address` column),
  so the read is indexed; rows held before it are read through the NULL arm.
- **`key_grants::concluded_grants_to(dir, voice) -> Vec<(RowId, Key)>`**:
  the grants to a voice that conclude, with their keys, for install. It is
  read by `sub` (indexed).
- **A person's other nodes are served the owner bindings written at `self`**
  (CIRISServer#942). The presenting signer of an owner binding is the bound
  node, so `may_receive` read the row's self as that one node: the contact
  received an addressed binding and the owner's later device never did. At
  `self` (addressed or not) a node of the same owner is now within the
  audience, by `audience::node_of_same_owner`, the one reading the addressed
  door uses too. A third person's node is still answered `No`.
- **The flag day carries no grandfather window.** Earlier-shape grants are
  not read. Keys a node has already installed stay installed; minters
  re-grant their live epochs through `unreached`.
- **`ask::seats::wrap_set_to(dir, room)`** and **`ConcludedRoom::wrap_to()`**
  give the wrap set as grants state it: one `WrapTo { voice, key,
  roster_heads }` per live key of each seated voice. `roster_heads` are the
  heads of the voice's key roster: the Kernel's `Seats::tips` over each
  roster the voice founded (`Obj::Row` of the founding `key:record`). A
  grant cites them. Citing the newest heads, rather than the row that added
  the key, also puts a later roster end of the key in the grant's past.
- **Contacts on every device (CC rc23 2.6.8; CIRISServer#942).**
  - `produce::Addressed { contact, contact_code }` replaces
    `owner_binding_for`'s `for_key_id: Option<&str>`. This is a clean break:
    `Engine::owner_binding_draft` takes `Option<&Addressed>` too.
  - The door refuses `contact_code` on a row without `for_key_id`, or when
    it is not text.
  - `person::contacts_of(dir, identity)` returns `Contact { contact,
    contact_code, node, binding }`: the person's nodes' live owner bindings
    that are addressed to one contact. `PersonDirectory.contacts` carries
    the same list.
- `audience::owned_nodes(dir, person)` is now the one reading of a person's
  nodes. `person_directory`, `contacts_of` and the occurrence planner use it;
  before, two of them each restated it. `OwnedNode` moves there, re-exported
  from `person`.
- `seats::Device::roster_heads` holds the same heads for a person's devices.
  `content_grants::Recipient` and `NewGrant` carry a `seats::WrapTo`. A
  family's recipients come from `ConcludedRoom::wrap_to()`, the same read a
  room minter uses. The content-grant walk emits grants of the new shape.

## [62.2.0] - 2026-12-07

Never tagged on its own: it ships in 62.3.0.

The reads Edge needs to move large files between more than two holders
(CIRISPersist#1283). Persist has kept and served chunked files since 62.0.3;
these are the reads that were missing.

- **From a blob digest to the file rows that name it.**
  `Engine::file_blobs_of(sha256)` answers each held chunked file row whose
  verified manifest names the digest, with its place: the manifest, or the
  chunk at a position (`ask::chunks::{FileBlobAt, FileBlobKind}`). It reads
  the store on every call, so a holder answers the same after a restart;
  Edge kept this mapping in memory and a restarted holder refused chunks of
  files it held. The chunk itself need not be held.

- **Who holds a file.** `Engine::file_holders(me, row)` answers
  `ask::chunks::Holders`: the NODE keys with a receipt (`here`) in force for
  the file's root object (an inline file's blob, a chunked file's manifest),
  the asking node left out, ascending, at most 64. Which receipts are in
  force is the Kernel's reading (`blob::held_here`). In a private room the
  receipt is signed by a room key; the answer is the nodes that key owns in
  that room, which is a key a peer can be linked by. `NoManifest` for a
  chunked file whose manifest is not held yet: a receipt names a digest and
  not the file row, so before the manifest is held no receipt can be read as
  this file's. `BytesInRow` is another answer; a row that is no held file
  row answers `NotHeld` (no statement of it held yet: a wait) or `NotAFile`
  (held, and not a file row), so a caller need not load the row to tell
  them apart (Edge's wiring). `file_received_by` answers the same arms.

- **The plan and the chunk list, with both lengths.**
  `Engine::file_plan(row)` answers `ask::chunks::FilePlan` (the manifest's
  address and its own length, the chunk count, the stored and the plaintext
  size of the whole file); `Engine::file_chunks(row, from_seq, limit)`
  answers `ChunkAt { seq, sha256, stored_len, plain_len }`. A private room's
  chunks are sealed, so the two lengths differ by the envelope's overhead
  per chunk; a caller that had only the manifest's stored sizes reported the
  wrong progress and the wrong size to a shaped link.

- **A held blob's length without its body** (CIRISPersist#1292).
  `ask::blobs::len(dir, sha256)` and `Engine::blob_len(sha256)` answer the
  length of the stored object: the bytes that are sent and that hash to the
  digest. For a chunked file's manifest that is the manifest's own length;
  the manifest row's size column holds the file's size.

- **The files a node is owed.**
  `Engine::owed_files(me, after, limit, max_size)` answers
  `ask::chunks::OwedFile { row, size, chunked }`: the files this node holds
  the row of and not the whole bytes, in row-id order. A file with its bytes
  in its row, a file held whole, a withdrawn file, a file a steward purge
  withholds, a file over `max_size`, and a file this node dropped on purpose
  (its own `none` in force for the root object; its own later `here` lifts
  it) are left out. It is a work list: each pull is still asked of
  `may_receive_blob`.

- **Who has received a file.** `Engine::file_received_by(row)` answers the
  node keys (this node included) with a `here` in force for every stored
  object of the file: the one blob, or the manifest and each chunk. A node
  with the manifest and some chunks has not received it.

- **A withdrawn file cuts only bytes no kept row names**
  (CIRISPersist#1302, the high-severity item). A file row's address is text
  its author types. A member who posted a row naming another file's digest,
  or a trace body's, and then withdrew it had every node that read the
  withdrawal as an erasure delete those bytes. The cut now keeps a blob
  that another held file row (one this node does not itself cut) or a held
  `trace:complete:v1` row names, and never deletes a chunked file's stored
  object through an inline row's address. The chunk cut reads the same.
  Both arms are witnessed in `tests/custody_receipts.rs`: a second member's
  file row at the same digest, and a held trace row's body. The check and
  the delete are not one transaction yet (#1302's other items).

- **The file reads find rows by address, not by reading every row**
  (Edge's wiring). The file reads read the rows of one family by decoding
  every statement held, on every call: `owed_files`, `file_blobs_of`, the
  blob gates (which ran on every chunk served), and the withdrawal cut. A
  migration (V306, both backends) stores the address each row states beside
  its statement: a file row's digest or stream id, a trace row's content
  hash, a custody report's digest. The reads ask the index for the rows at
  one address, plus the rows held before V306 (their address is unknown, so
  they are decoded as before); every row handed back is still decoded and
  checked. `file_blobs_of` reaches a chunked file's row through the stream
  the manifest relation names. A row of one family is read through a
  `(family, row_id)` index on every backend that has one. A directory
  without the index (the capsule proxy) reads every row, as before.
  `file_blobs_of` no longer loads an inline blob's body to learn it is not
  a manifest: it reads the blob's stored kind. `Engine::file_rows_of_stream`
  answers the held file rows that name a stream, so a caller needs no memo
  from stream to row.

## [62.1.1] - 2026-12-06

Two fixes for the 0.6 roll: a node that read itself unowned
(CIRISPersist#1315) and a private room's files (CIRISPersist#1312). No
function an adopter calls changes; the Verify and Kernel pins are those of
62.1.0.

A node no longer reads itself unowned over a half-delivered addressed row
(CIRISPersist#1315; Server 0.6 and Client's add-device run).

What happened on 62.1.0: an addressed device row (`identity:occurrence` at
`self` with a `for_key_id`) reached a node as the device's further voice
before the person's statement. The row is in the key lane of the node's
owner, so the node's owner reading answered `waiting on [] (not presentable:
NoAuthorStatement)`, and with it the stored-config read and the contact and
room readings. The receive door for an addressed row reads this node's owner,
read the wait as "no owner", and refused the person's statement
(`federation_addressed_not_recipient`), the statement that would have made
the row presentable. The node stayed that way.

- **Readings leave out a voice whose row has no author yet.** A held entry
  with no statement by its author is left out of a seat reading where only a
  selector brought it in (the key lane, the rows over a room). Asked for by
  id, or named by a presented row, it still waits. `ask::rows::RowSet`
  gains `leave_out_unauthored`. An owner binding held in one voice is not
  changed by this: it still makes the owner reading wait (#1303).
- **The addressed-row door keeps a statement of a row it already holds a
  voice of.** A voice is held only where the door passed it or the node
  signed it, so the node is already party to the row. The recipient test is
  not asked a second time.
- **A private room's file moves between its members' nodes**
  (CIRISPersist#1312). `ask::blobs::may_offer_blob` and `may_receive_blob`
  answered `not_audience` for every node in a private room: the room's
  audience is its room keys, and the gates read a node's owner as its person,
  which reaches no room key (CC 3.1.3.2). For a private room's file the gates
  now read the room key that owns the node in that room (a concluded in-room
  owner binding by a key of the room's wrap set), the reading the row plane
  already uses. A file over 16,384 stored bytes in a private room opened only
  on the device that posted it; the holder is now asked, and signs its `here`
  with the room key (`ask::blobs::own_receipt`).
- A node stuck on 62.1.0 heals on restart with this version: Edge asks for a
  refused statement again in a new session.
- CI: the bench targets run in a matrix row of their own, under a 20-minute
  bound per case; the test rows no longer run them (#1310).

## [62.1.0] - 2026-12-05

The manifest digests of agent 3.0 (RATCHET crc-v1e §10; CIRISPersist#1308).

- **Five summary rows, appended last** to `TRACE_SUMMARY_EXTRACTION`, in
  this order: `accord_manifest_sha256`, `template_manifest_sha256`,
  `reasoning_manifest_sha256`, `profile_in_force_sha256`,
  `profile_in_force_status`. Each is read from `ACTION_RESULT` (the member
  of the same name), reduction text maximum (a trace has one ACTION_RESULT,
  so it is the value itself), tier `generic`. The four digests are 64
  lowercase hex. `profile_in_force_sha256` is the digest of the identity
  profile in force (the base template plus the amendments counted in
  force) and is absent when none is; `profile_in_force_status` says why
  (`verified`, `contested`, `unanchored`, `mismatch`, `not_loaded`), so an
  absent digest is never read from silence. `TraceSummary` gains the five
  `Option<String>` fields on both backends (a struct literal must name
  them). The earlier rows are untouched.
- **`TRACE_SUMMARY_EXTRACTION_SHA256` moves** from `91e5fa5b…` (v62.0.5) to
  `fbd406ba169b88cade2dc50e4401ca9c0050ea269d1cc50e8ce3ad358e3481f9`. Server's
  `/v1/health` and RATCHET's record assert it.
- **The vendored trace format 4.0.0 is re-pinned** to the agent's re-cut
  file (CIRISAgent@d2b65ab8, sha256 `7de4dfd5…`; it was `c6dd24f7…`). 4.0.0
  had not shipped, so the version does not move. On `ActionResultData` the
  three manifest digests and `profile_in_force_status` are REQUIRED and
  `profile_in_force_sha256` is optional; a call's context manifest gains
  `reasoning_manifest_sha256`. **Both directions refuse:** the format is
  closed, so a v62.0.5 door refuses a 4.0.0 trace that carries the members,
  and a 62.1.0 door refuses a 4.0.0 trace without the four required ones
  (`schema_trace_format_violation`). Sealers and receivers move together.
- The scrubber already leaves any `*_sha256` member untouched.

## [62.0.5] - 2026-12-05

Every classical-only signature persist made or kept moves under the
composite (ML-DSA-65 + Ed25519), or goes (CC P1, ahead of the roll).

- **The trace scrub signature is retired.** `ingest::sign_scrub_envelopes`
  signed a preimage with the plain Ed25519 signer, and nothing verified it.
  The step is gone; the scrub FACTS stay (`original_content_hash`,
  `scrub_key_id`, `scrub_timestamp`, `scrub_ner_ran`,
  `scrub_applied_trace_level`, `scrub_model_digest`: all read by something).
  Removed: `ingest::ScrubEnvelope::scrub_signature`,
  `ingest::scrub_preimage`, `ingest::scrub_preimage_v1`,
  `ingest::SCRUB_PREIMAGE_DOMAIN_V2`, `TraceEventRow::scrub_signature`,
  `TraceEnvelopeRefs::scrub_signature`, and the `IngestPipeline::signer`
  field (the pipeline holds `signer_key_id` and no signer); `spawn_persister`
  loses its `signer` parameter. The `trace_events.scrub_signature` column is
  LEFT in the shipped schema, no longer written (a shipped migration is
  immutable); its partial index `trace_events_scrub_key` (`WHERE
  scrub_signature IS NOT NULL`) therefore indexes no new row.
- **An earlier-form trace is refused under every verify mode.** A trace with
  no `trace:complete:v1` statement was refused `earlier_form_object` under
  `VerifyMode::Full` but stored under `TrustPreVerified` with the agent's
  bare Ed25519 `signature` and `signature_verified: true`. It is now refused
  under both, by the same refusal. `TrustPreVerified` stays: it records
  `verification_source = 'edge'` and nothing else (the statement door
  verifies in either mode). `signature_ml_dsa_65` stays `Option` for rows
  stored before 62.0.5.
- **Only composite signing is exported for the classical key.** No public
  path signs with Ed25519 alone. (`LocalSigner::pqc_signer()` still returns
  the ML-DSA-65 signer for public-key reads; a lone ML-DSA-65 signature is
  not a CIRIS signature.) Removed Rust: `Engine::signer()`,
  `LocalSigner::sign_ed25519`, `PyEngine::keyring_signer()`,
  `signing::LocalSignerHardwareAdapter` (now crate-private: the last public
  route to a bare classical `HardwareSigner::sign`),
  `ffi::signer_capsule::SignerOp::{Sign, PqcSign}` and
  `SignerOpResult::MaybeSignature`; the fields of `KeyringSignerHandle` are
  crate-private. Added: `SignerOp::SignComposite { data }` (answers
  `SignerOpResult::Signature`, 3373 bytes; an engine with no local signer or
  no ML-DSA-65 half answers `Err`, never a classical-only signature).
  Removed Python (`PyEngine`): `keyring_signer_capsule`,
  `local_signer_capsule`; a consumer that read `signer_ops_capsule`'s `Sign`
  or `PqcSign` op by name gets an `Err` result. `RAW_LAYOUT_CAPSULES` is
  five rows, not seven.
- **A stream head's witness cosignatures are checked at store.**
  `ask::chunks::put_manifest` kept a head's `witness_signatures` unchecked
  (its doc named `blobs::verify_stream_sth_witnesses`, which never existed).
  Each is now verified before the head is kept: the witness's key is held,
  its consistency proof chains to the head, and its composite verifies under
  that PINNED key (the read-side `sth_form` check). A bad one refuses the
  head `NotTheHead` led by `stream_sth_witness_cosignature_refused`.
- **A stream head's signed instant is cut to the substrate's resolution.**
  `produce_stream_sth` (so `Engine::sign_stream_sth`) truncates its instant
  (`truncate_to_substrate_resolution`, milliseconds) BEFORE signing. A head
  signed at nanoseconds was served back by Postgres (microseconds) with
  different signing bytes, so its producer signature and every cosignature
  stopped verifying on the served copy. `put_manifest` now refuses a head
  whose instant has sub-microsecond digits, `NotTheHead` led by
  `stream_sth_instant_finer_than_substrate`.
- **The audit STH gets the same fix.** Both Merkle hooks now sign through one
  producer, `audit::merkle_store::sign_audit_head`, which cuts the instant to
  the substrate's resolution before signing. Reproduced first (I1568): a
  head signed at nanoseconds and stored through the real store was served by
  `latest_sth` at another instant (microseconds) on BOTH sqlite and Postgres,
  and its signature no longer verified. `store_sth` (both backends) now
  refuses a head with sub-microsecond digits, led by
  `audit_sth_instant_finer_than_substrate`, before anything is written.
- **A trace body over 1 MiB is stored (Eric 12-04, "one blob, local now").**
  RATCHET measured 7/133 full traces over the 1 MiB inline cap; the door
  refused them with a generic `store_backend` error. `trace_blob_floor` now
  stores a trace body up to `TRACE_BLOB_MAX_BYTES` (64 MiB, the whole-read
  door's bound) as ONE `Inline` row at its SHA-256: the row's `content_hash`,
  `get_blob`/`has_blob`, the floor, I14 and a sealed envelope are unchanged,
  and the deployment `inline_bytes_cap` is unchanged for every other blob
  (`store_blob_local_planned_capped` takes the cap; the old name wraps it).
  Over the bound the door refuses `trace_blob_too_large`
  (`IngestError::TraceRefused`) BEFORE the blob or the row is stored.
  **Held only where ingested:** persist plans and serves no trace body to a
  peer (`file_row_of` is `None`, `may_serve` is `No` and `may_offer_blob` says
  `no_file_row` for a trace row), so a body over Edge's `EDGE_MAX_BLOB_LEN`
  (1 MiB + 4096) never reaches its wire; replication of those bodies is
  post-roll (#1293). `held_blob_claim_window` (the holding-claim backlog) no longer
  lists an inline blob over `EDGE_MAX_BLOB_LEN`, so such a body is never
  advertised as held. A non-file row named to Edge's plan read parks on `file_row_of`
  returning `None`, a general non-file gap on the post-roll list (a
  `file_row_of` sibling answering NotHeld / NotAFile / File, #1291).

Erased content leaves the disk, not only the reads. Found by Server on
62.0.4 (its `erasure_floor_v62` witness).

- **The scrubber leaves a trace's own ids alone.** The members
  `trace_format` 4.0.0 types as ids (`trace_id`, `thought_id`, `task_id`,
  `agent_id_hash`, `follow_up_thought_id`, `parent_thought_id`,
  `task_thought_ids`, `grant_id`, `call_id`, `subject_id`, `requester_id`,
  `authorizer_id`, `attestation_ids`, `audit_entry_id`, `discharge_ids`,
  `veto_id`) pass the scrub untouched, whatever their value. A `grant_id`
  such as `defer_<uuid>_1796371421.07844` holds a year-shaped window every
  time, so every trace with a deferral segment failed its share. Witness
  `trace_id_members_pass_the_detailed_scrub_untouched`.
- **An owner's `consent:community_trust` grant names its head.** Ruling R2
  (a row about another key names the owner binding) and the community-trust
  producer landed on separate branches: together the owner's grant could not
  be produced (`act_names_no_head`). `community_trust_refs` now gives the
  live owner binding as `head` where the signer's person owns the node; the
  node's own grant names none. Hosts pass `refs.head` through.
- **The scrubber no longer eats hex ids (found by the agent on a real 3.0
  run).** The regex pass replaced any word holding a year-shaped digit window
  (1700 to 2023) beside a letter with `[IDENTIFIER]`, skipping only 64-hex
  digests and UUIDs. A 16-hex `subject_id` or `agent_id_hash` and a 32-hex
  `call_id` were replaced about one time in six. Two faults followed on the
  share path: the scrubbed trace failed its own format's `call_id` /
  `subject_id` patterns (`schema_trace_format_violation`, the trace kept
  locally only), and a trace whose `agent_id_hash` was replaced stored its
  shared rows beside the local ones (a different dedup key), so it read back
  with every component twice. A string that is exactly one hex run of 16 or
  more characters with at least one hex letter now passes untouched; a bare
  16-digit number is still read as a card number. Unit witness
  `hex_ids_pass_untouched`. A store that shared traces on the old rule keeps
  its `[IDENTIFIER]` rows; nothing repairs them.
- **A node keeps the addressed rows its owner makes (Server#921).** The
  addressed copy of an owner binding (`for_key_id`) is an ownership row about
  the node; held in the owner's voice alone, it makes the node's live-owner
  read wait, so the node read as unowned and refused its own voice over that
  binding (`federation_addressed_not_recipient`), which left the read
  waiting for good. The recipient gate now passes a voice this node itself
  signed. Until that voice lands, other addressed rows of the owner are
  still refused there (the transport sends again). Witness `senders_node` in
  `tests/ask_addressed_occurrence.rs` (sqlite, postgres).
- **`submit_owner_binding` names the wait for the node's voice.** Submitted
  through an Engine whose key is not the binding's `sub`, a row held with no
  reason of its own answers `Waiting { reason: "waits_on_node_voice",
  detail: <sub> }` (`engine::WAITS_ON_NODE_VOICE`); in a split home the
  voice is due from the node's Engine. `tests/owner_binding_node_voice.rs`.
- **The `agent_identity_ref` filter and `trace_agents` use the one resolver
  the summaries use (rules 1 to 3).** A held named key whose summaries read
  `thumbprint(x)` is found by filtering on `thumbprint(x)`, on both
  backends; `trace_agents` is exactly the set of non-null references.
- **Pins by tag.** The seven Verify deps pin `tag = "v23.15.0"` (commit
  0302027f) and the Kernel `tag = "kernel-v0.6.22"`; the wheel requires
  `ciris-verify>=23.15.0,<24`. A consumer pins Verify by the same tag, or
  its lock holds two copies.
- **The self-declared age band (CC 3.4.11; CC ruling 2026-12-04; #1307).**
  `ask::produce::age_self_declared(pen, band, asserted_at_ms, expires_at_ms)`
  drafts a person's own row about themselves: family
  `age_self_declared:band:{band}:v1`, type `scores`, placed at `self` (no
  placement parameter), one of `minor`, `under_13`, `13_15`, `16_17`,
  `adult`; `level` is refused. `Engine::age_band_fine(caller, subject)`
  answers this node's owner about themselves only
  (`age_band_read_not_subject`, `age_band_read_not_owner`). It reads the
  edition-2 rows held about the subject and signed by the subject
  (`federation::age::self_declared_band_fine`): the newest of that series is
  current; expired or withdrawn it reads `unknown`; a self-declared `adult`
  raises nothing and reads `unknown`. No witness (`age_assurance`) row is
  read by this door. The older `federation::age::age_band_fine` /
  `age_band` are built on the pre-62 attestation query and do not see
  edition-2 rows; no door calls them. Witness `tests/age_self_declared.rs`
  (sqlite, postgres). Not witnessed: a withdrawn declaration.
- **Not in this cut:** `roster_now` / `standing` on the self roster, the
  first-join witness, and reading an agent's owner through its node.
- **A room's content row is served to the node of a member, and to no other
  (CC 5.2, CC 2.1; witness only, no logic change).** `may_receive` already
  answers Yes for a row placed in a room when the asking peer is a node whose
  in-room owner binding (authored by a room key of the concluded roster) or
  whose one live owner's person key is in that roster, and No otherwise; a
  missing row is Waiting. The cut is the CONCLUDED ROSTER NOW: a member who
  joins later is served the earlier rows, a removed member nothing further.
  `statement_for_peer` / `keep_set` go through this one answer. A chat row
  therefore reaches the member's node WITH its disclosures (the body opens
  there) and a stranger's node bare. A node served bare was one whose
  in-room binding was not held and concluded on the sending node.
  `tests/ask_room_rows.rs` (sqlite, postgres): a private pair both ways, the
  binding decides (and a non-member's binding is No), a later joiner.
- **`community_trust_consent_for` is re-sourced on `ask::*` (the capture gate,
  CC 3.3.1).** It was a v62 stub (`Unsupported`), so Server's trace-sharing
  loop read no grant. `ask::consent::community_trust_consent` reads the held
  `consent:community_trust` rows about the node exactly as capacity consent
  reads its rows: the parties are the node and its owner as one identity
  (`devices_of` with history, each row's party at that row), the Kernel
  `consent_state` fold decides, a withdrawn grant is its party's revocation.
  It reads by CAUSAL PAST: the old `asserted_at` boundary (a signer-chosen
  instant) is gone, so a fresh grant stands only where it names the
  withdrawal it follows (`refs.prev`). A row of any other key is never
  counted. `None` is "no grant held here", never "no grant exists". A
  grant counts only where its `subject_key_ids` names BOTH the node and its
  owner (the agent stays optional): the READ fails closed on it, so a grant
  stated through plain `consent_row` (no subjects) is not counted, whatever
  door admitted it. The public signature (`Engine::community_trust_consent_for`, pyo3
  `community_trust_consent_json`) is unchanged. Witness
  `tests/community_trust_consent.rs` (sqlite, postgres).
- **The owner can withdraw the node's capture grant; a fresh grant names the
  withdrawal it follows (CC 3.3.1, CC 2.4.1.1 rule 2).** Withdrawal authority
  for a non-author reads the TARGET's `subject_key_ids`, and `consent_row`
  wrote none for this leaf, so the owner's withdrawal of the node's grant was
  not admitted. New `produce::community_trust_grant(pen, statement, owner,
  agent)` states `subject_key_ids` = the node, its owner and the agent key
  where the host passes one (the producer reads no store: the caller names the
  owner at the draft's instant). `consent_row` is unchanged. New
  `ask::consent::community_trust_refs` / `Engine::community_trust_refs`
  compute `also.voice`, `prev` and `also.cites` over the leaf's held rows
  about the node, so a fresh grant after a withdrawal has it in its causal
  past with no row id threaded by the host (a sibling of `consent_refs`, not a
  flag on it: the two series are told apart only by which leaf is being
  stated). The Kernel's joint rule still holds: a party's standing withdrawal
  blocks until THAT party grants again.
- **An addressed row is served to the peer it addresses (Server#921; CC 2.1,
  CC 5.4.6, CC 6.1.9).** `ask::audience::may_receive` already answered by the
  crate's placement (an addressed row is placed at the signer's self and its
  ONE `for_key_id` recipient) and by the peer's own key or its one live owner's
  keys; only its docs still said commons-only and `peer` unused. They now say
  what it does, and `tests/ask_addressed_occurrence.rs` (sqlite, postgres)
  witnesses it: an occurrence at `self` addressed to A's person is `Yes` for
  A's node and A, `No` for a third node and a third person; addressed to a node
  key, `Yes` for that node only; an unaddressed self row is `No` for a
  stranger; a commons row stays `Yes`; `may_receive_many` agrees. A second
  occurrence of the SAME device addressed to a contact leaves the device
  listed once (`seats::devices_of`): its `refs.head` is a held row of the
  person's roster (the key record or the newest occurrence row), `also.cites`
  of the device's record is optional, and nothing names the addressed binding.
- **The node seat belongs to the node key (Server's split home).**
  `register_self_federation_key` told the backend "this key is the node" on
  EVERY call, so after the split the agent engine registering `agent` again
  silently moved the node seat back to the agent key. The seat is what
  `ingest`'s run_kind=mock refusal asks (`is_canonical_effective(seat)`: a
  seat on the agent key let a signed mock trace through on a canonical node),
  and what fountain admission and the rotation-on-removal bump read. It now
  tells the seat ONLY when the identity set includes `node`; the constructors
  and `ensure_backend_node_key` still tell an engine's own key. No new
  refusal. Witness `tests/node_seat_and_retired_key_door.rs` (sqlite,
  postgres): the seat is the node's after every step of the split home's
  sequence, and the shared constructor still gives `node_key_conflict`.
- **The PyO3 surface no longer refuses every call of the agent Engine in a
  split home (`node_key_conflict`).** Every PyO3 door built its per-call
  `Engine` view through `try_from_shared_with_local`, which claims and
  conflict-checks the node seat; after the node split off and took the seat,
  every later call through the agent's Python `Engine` (Server's 365-day
  `register_self_federation_key("agent")` renewal) was a `RuntimeError`. The
  claim belongs to OPENING an engine. The 24 per-call views (`shared_view`)
  and the consent-sweep view in `receive_and_persist` now use the crate-private
  `Engine::view_of_opened`: the same fields, no conflict, an empty seat may be
  filled, a held seat is never moved or refused. The open paths
  (`try_from_shared_with_local`, the process-singleton `current_rust_engine`)
  keep the conflict; the Rust assertion that the agent key after the split is
  `NodeKeyConflict` stays. Witness `ffi::pyo3::node_seat_view_tests` (sqlite,
  postgres): the agent Engine re-registers `agent` after the split, gets the
  same identity ref, one more ordinary call succeeds, the seat stays the node's,
  and each key has one record with one type.
- **`Engine::register_federation_key` is retired by name.** The JSON key
  door's `put_public_key` has been `Unsupported` since 62.0.4, so the door
  failed with "directory ops proxy: method put_public_key has no DirectoryOp"
  (not a capsule gap). It now answers `Unsupported { method:
  "register_federation_key" }` before the directory is asked, as the Python
  arm does (`RuntimeError`), and writes nothing. Register a key as its
  edition-2 statement (`register_self_federation_key`,
  `put_edition2_statement`). The docs that called it live are corrected.
- **One key, one identity set: `register_self_federation_key` refuses a
  re-type.** Before, a key whose held own record said `agent`, asked to
  register as `node`, signed and admitted a SECOND own record; the two
  disagreed, `ask::admit::identity_types_of` read `None`, and every row the
  key signed was Held (traces included). CIRISServer's split home (the
  folded agent's engine key is `agent`; the node mints its own key) hit this
  when its boot registered `node` first. It now refuses
  `key_record_identity_type_change` (`Error::InvalidArgument`, `ValueError`
  in Python) before anything is signed and before the backend is told the
  key is the node's. A restart with the same set still re-registers nothing
  and succeeds. Witness `tests/register_self_key_type_change.rs` (sqlite,
  postgres); dropping the guard turns both red.
- **The two agent manifests the steward signed are frozen.**
  `tests/agent_manifest_frozen_vectors.rs` pins
  `accord_manifest_v2_message` / `identity_template_v1_message` and both
  domain-preimage hashes for the A1 signatures of 2026-12-04, so a change to
  the message, the canonicalizer or the preimage fails before it invalidates
  a signature already made.
- **Two reads for Edge's MLS door, to compare persons each read at its own
  row.** `Engine::party_at(signer, row)` is the Kernel's `party_of` over the
  seat lane's reading (the one capacity consent uses): `Party::Person(p)`
  where the person the signer speaks for AT THAT ROW (never at the head, so
  an evicted device's earlier rows still name its person) is `p`, else
  `Party::Unresolved(signer)`; an agent key is itself, a voice's first room
  key is the voice; `AskError::Waiting` where the row is not held. The
  gather is the row, its past, the signer's key lane and the lane of each
  identity the signer's occurrence rows name (the evicted rosters
  included). `Party` is the Kernel's, re-exported as `ask::party::Party`.
  `Engine::mls_leaf_vouches(room: &GroupId32, leaf_key: &[u8], at: &RowId, presented: &[PresentedVouch])` returns every PRESENTED
  `mls:leaf_vouch` whose opening names `(leaf_key, room)`, each as a
  `LeafVouchAt { vouch, signer, status, suite }` (`suite` is the entry's:
  77 on the pinned Verify), sorted by row id, none picked:
  `Live` (the Kernel's `leaf_vouch_live` at `at`'s own `asserted_at`),
  `Lapsed` (not live, its `valid_until` is not after `at`, and the Kernel
  reads it live at `valid_until - 1`: ended by its term alone, which CC 5.1
  accepts on exactly an Update that replaces the leaf) or `NotLive`
  (withdrawn, device revoked, not yet valid, member unseated; no replacement: CC pre17, no row names a vouch but its withdrawal).
  A leaf key is 32 bytes (suite 77) or 1984 (suite 61517): any other width
  is `MlsError::LeafKeyWidth(width)`; a 1984-byte key matches nothing until
  Verify's entry carries one. No caller clock; liveness is never re-derived
  in persist.
- **Which vouches ended, in one pass (CC pre17, tag 0cfb94b1, commit
  844d6edd).** `Engine::mls_vouch_ends(room, at, presented)` returns, for
  every presented vouch of the room (all leaf keys), `VouchEnd { vouch,
  leaf_key, signer, how }` with `how` `Withdrawn` (a withdrawal in `at`'s past
  ended it) or `Lapsed` (its term is over); sorted by vouch id; a vouch not
  live for another reason is not reported; there is no `Replaced`.
  `Engine::mls_vouch_ends_draft(room, parents, at_ms, presented)` is the same
  fold over a Commit not yet placed: the union of the parents' pasts plus the
  parents, at `at_ms`; `parents` must include the roster head row (a placed
  Commit names `head`; without it the seat side is empty). The draft answer
  equals the placed answer for the same parents and instant.
  **A vouch's room comes only from the presented tree.** `PresentedVouch {
  statement, opening }` is one leaf credential: the vouch statement bytes and
  the opening of its `[leaf_key, room, 77]` entry; persist checks the opening
  against the vouch's blinded digest and reads the room from it alone. An
  opening this node holds elsewhere gives no room, so two nodes with the same
  rows read alike. A presented vouch persist cannot read is
  `MlsError::PresentedVouch { index, vouch, why }` naming that leaf. A
  withdrawal ends a vouch only for the room whose scope it is placed at (read
  from the withdrawal row's own placement); `produce::mls::leaf_vouch_withdraw`
  writes one. Where `at`, or a row `at`'s past names, is not held, BOTH reads
  return `MlsError::Waiting(row)`, naming it, never a partial answer.
  **A read waits only on rows inside its own causal past.** The room is
  presented over the anchor (or the draft's parents) and the presented
  vouches, each with its past, never over every Commit of the room: a Commit
  whose `prev` nobody holds stalls only the reads whose past holds it (before,
  one such Commit made every later read of the room wait, a room-wide denial
  of service). `seats.rs`' general rule is unchanged. A withdrawal counts only
  from the vouch's author (the Kernel's `withdraws::admits`; a stranger's
  withdrawal of another's vouch ends nothing).
- **Consent rows, CC pre13 rulings R2 and R3 (`produce::consent_row`).**
  R2 (CC 3.3.1): a row names `refs.head` where its signer is the OWNER of the
  key the row is about, whether that key is its `for_key_id` or, with none,
  its attested key (`sub`): an owner's `consent:community_trust` for its node
  needs no `for_key_id` and now carries (and REQUIRES) the owner binding; the
  refusal for no head names `act_names_no_head`. The one decision is "the key
  the row is about is not the signer's own"; a person's row about itself
  still takes no head. R3: a consent-leaf renewal or changed grant
  (`consent:state:*`, `consent:stream:*`, `consent:partnership_grant`,
  `consent:community_trust`, `consent:scope:*`) is row type `scores` naming
  its latest earlier row under `refs.prev`: no `supersedes`, no
  `refs.target`. `ConsentStatement.replaces` is kept: it is the earlier row's
  statement, checked as before (same family, sub, dimension, author) and now
  WRITTEN AS `refs.prev` (where `prev` is also set the two must name one
  row). `consent:replication` (`consent_grant`) is unchanged: `supersedes` +
  `refs.target`. No reader of a consent-leaf row depends on its `supersedes`
  (`ask::consent` folds by the Kernel's `consent_read_why`; its `target_of`
  was never called).
- **`occurrence_revocation_payload` refuses an empty `cites`** with
  `InvalidArgument` (it omitted `refs.also`, which fp:138 requires), as
  `evict_device` does. Doc fixes: `capacity_score` is placed where the caller
  says (it writes `cohort_scope`), and `resign`'s doc no longer says the
  schema has no table for a resignation (pre13 `membership-resignation`,
  fp:86; its `trusted_through` and `reason` are the MLS step).
- **The MLS step (CC 5.1, pre17; Kernel 0.6.22, Verify 23.15).** Pins as
  under "Pins by tag"; the CC vendored files at pre17 (194 families). Producers: `group:roster`
  `mls`; Commit `mls`/`call`/tree digest, no `group`; KeyPackage `suite`,
  `last_resort` and the one joined-at cite (`KeyPackageFacts::joined_at`;
  two cites are Verify's refusal, an unheld cite waits); Welcome `voice`;
  leaf vouch `suite` and variable key; `also.voice` on the four.
  `evict_device` and the resignation take `trusted_through` (at most 64,
  `trusted_through_too_many`); `revoke_key` writes `key:revocation`;
  `Engine::trusted_through_of`.
  **Withdrawals.** `produce::mls::leaf_vouch_withdrawal` writes a vouch
  withdrawal at a room's scope from the vouch's statement and refuses a
  signer that is not its author; `leaf_vouch_withdraw` is the row-id form
  with no author check. The Engine's `mls_leaf_vouch_withdrawal`
  refuses with `MlsError::WithdrawalUnanswered(row)` while the device has an
  uncited withdrawal in the room (at most one unanswered). A Commit's
  `also.cites` carry the withdrawals it answers, oldest first
  (`CommitFacts::follows`; no count bound). `Engine::mls_uncited_withdrawals`
  is the committer's read. Admission adds no scope or signer rule (Verify's tables
  give a `withdraws` none); the reads apply both: a withdrawal ends a vouch
  only where its author signed it and it is placed at that room's scope. The
  limit of one unanswered withdrawal is per room, counting a cite from a
  Commit of any group of the room. Known gap: the withdrawal reads still
  gather the whole room, so a Commit nobody can complete makes them wait.
  **Reads.** The `_from` reads take `me: &[Key]` (0.6.22's "reader's
  start"); the gather includes the room's Welcome rows;
  `Engine::mls_welcome_starts`; `CommitRow::is_acceptance` (a
  `membership:` row whose dimension is `membership:acceptance:v1`);
  `welcome_counts` and the `key_package_served` gate go through the Kernel.
  A non-empty array of tag-60 redacted elements reads as Blind
  (Verify 23.14 `carries_clear`).
  **Trace door (M3, M3b).** A trace row's `run_kind` is derived at seal from
  its components' signed `data.run_kind`: uniform gives that value; on a
  trace that declares no format, one `mock` gives `mock` (a declared-format
  trace whose components disagree, mock included, is refused
  `schema_run_kind_conflict` by the format gate); a mix of two non-mock kinds, a component with none, a
  value outside the six (production, prod-personal, prod-managed, qa,
  battery, mock) or no components is `trace_field_shape_violation`, in
  `seal_trace_row` and `keep_trace_local`. Persist's manifest-`schema` check
  and signer-kind pre-check are gone: Verify's `check_trace_complete` and
  `identity_types_at` judge them (`trace_field_shape_violation`,
  `trace_signer_not_agent`), named by Verify's own tokens. Kept: manifest
  required, the hash/length/count binding, `trace_run_kind_mock`. The blob is
  written first; a row the door then refuses leaves no blob behind (the
  blob is discarded unless it was held before; a store fault keeps it).
  **Wire change:** the row states `run_kind` as a top-level member and the
  manifest states none. A row whose manifest carries `run_kind` (every row
  sealed by 62.0.4) is refused, and a 62.0.4 door refuses a 62.0.5 row whose
  trace has a run kind. Upgrade sealers and receivers together.
  Witnesses: `mls_step`, `mls_rows`, `mls_reads`, `present_mls`,
  `trace_run_kind`, on sqlite and Postgres.
- **The SQLite erasure floor.** On 62.0.4 a withdrawal answered every read
  clean and still left the withdrawn chat text, the small file's bytes and
  the large file's blob in `-wal`; a checkpoint would have moved them into
  the main file's freed pages. Now the writer runs with
  `PRAGMA secure_delete = ON` (a deleted cell and a freed page are zeroed),
  and every SQLite write that erases withdrawn, taken-down or purged content
  runs `PRAGMA wal_checkpoint(TRUNCATE)` once it commits
  (`SqliteBackend::write_erasing`). Those writes: blob deletion (disclosures,
  file blobs, chunks), the erased-row drop, the purge's row drop, trace
  erasure (purge and per-agent), the tombstoned attestation and statement
  deletes, fountain hard eviction, an abandoned stream, and a community DEK's
  destruction (CC 2.6.1.10, CC 6.1.5).
- **A truncation a reader blocks is owed, not passed.** The checkpoint waits
  500 ms for readers rather than the writer's 30 s busy timeout; what a
  reader's snapshot still holds is marked and truncated after the next write
  on the store. `SqliteBackend::erasure_floor_pending()` reads the mark.
- **Not covered: age-based retention** (`retention::sqlite`,
  `maintenance::sqlite`). It deletes on its own connection, outside the
  erasure door, and is not a withdrawal.
- **Postgres: a deployment matter.** `VACUUM` marks dead tuples reusable but
  does not zero them, and the WAL and any archives keep old images for their
  retention. Physical erasure on Postgres needs per-row keys destroyed on
  erasure (crypto-shredding), which is not in this release; size WAL archive
  retention to the erasure SLA.
- **Witness.** `tests/erasure_floor_v62.rs` puts a chat row, a small file
  and a large file at a node that did not sign them, withdraws each, and
  scans every file under the store's directory for each payload's marker
  (found before, none after). Red on 62.0.4.
- **A withdrawn small file leaves no live rows** (found by Server's erasure
  witness). The small-file cut dropped the row BEFORE the disclosure cut
  ran, so that cut found no row and the file's `name` disclosure stayed in
  `federation_blobs`. A copy of the bytes held at the file's digest (a host
  that also offers them through `put_file_bytes`) was never deleted either.
  `blobs::cut_if_withdrawn` now cuts the row's disclosures (tombstoned) while
  the row is held, then drops the row, then deletes the blob at its digest.
  The witness now signs both files blind with marked names and offers the
  small file's bytes too; removing either half of the fix turns it red.

Agent 3 uses trace schema version 4 (CIRISAgent 2.25.0, trace format 4.0.0).

- **Ten summary rows.** `TRACE_SUMMARY_EXTRACTION` appends
  `pdma_plausibility_score`, `pdma_domain_alignment`,
  `pdma_ethical_alignment_score`, `pdma_weight_alignment_score` (DMA_RESULTS,
  mean); `idma_rule_decline`, `idma_rule_none`, `idma_change_stated`
  (IDMA_RESULT, any); `iris_v_failed`, `iris_g_failed`, `iris_f_failed`
  (CONSCIENCE_RESULT, any). The existing rows stay, so v2.24.x agents still
  read. `TraceSummary` gains one `Option` field per row (a struct literal
  must name them); `TRACE_SUMMARY_EXTRACTION_SHA256` moves (to
  `91e5fa5b…` with the eleventh row below), which Server's `/v1/health` and
  the agent's emitter test assert.
- **Three ACTION_RESULT rows.** `benefit_exchanged` (any),
  `requester_kind` (owner | other | none) and `run_kind` (the signed run
  kind the scorer selects production rows by), each a `TraceSummary`
  field. The requester's pseudonym, `requester_id`, is stored with the row
  but is not a summary row and is never listed.
- **Seven version and policy rows.** `agent_version`, `verify_version`
  (SNAPSHOT_AND_CONTEXT); `policy_version` (the max over the thought's
  model calls) and `signed_guidance_in_force`, `amendment_in_force`,
  `id_scoped`, `advisory_rule` (any), flat on ACTION_RESULT: the per-call
  context manifest lives in `trace_llm_calls`, which the summary does not
  read, so the agent folds its calls into ACTION_RESULT.
- **The `"4.0.0"` label.** `SUPPORTED_VERSIONS` admits it on the JCS path,
  as 3.1.0–3.3.0 before it.
- **Trace format 4.0.0 vendored.** `trace_format_v4_0_0.json`, byte-exact
  from CIRISAgent@0b546b038 (blob 3b51b40a, the agent's LOCKED 4.0.0;
  it adds VERB_SECOND_PASS_RESULT `m1_confidence`, a summary row
  (below), and CONSCIENCE_RESULT `iris_f.difference_required`, not one), pinned by
  `TRACE_FORMAT_V4_0_0_PIN`; a trace declaring
  `deployment_profile.trace_format_version` "4.0.0" validates against it.
  Re-pinned to CIRISAgent@f20bbe087 (blob a678e501, sha256 c6dd24f7…, the
  file RATCHET locked in crc-v1e §8) for ACTION_RESULT `manifest_digest_alg`
  and `thought_manifests_digest` (both REQUIRED), `call_manifest_digests`
  and, on a task-ending thought, `task_thought_ids`,
  `task_thought_manifests`, `task_policy_digests`, `task_manifests_digest`;
  CONSCIENCE_RESULT `verdict_read_stages`, `verdict_read_calls`; the
  manifest segment's `output_of`. A call with no manifest is the string
  "none" in `call_manifest_digests` (a null item is refused); `output_of`
  is a 32-hex call id, "engine" or "unknown". None is a
  summary row, so the extraction manifest does not move for them. Found
  by the agent on Server's wheel (pinned at 5aaa2d06, blob 3b51b40a): every
  real 3.0 trace was refused `schema_trace_format_violation`.
  `tests/trace_format_400_section8.rs` checks the agent's own 3.0 detailed
  traces from a 0.6 node (agent 186fdd7f7, mock run, unsigned local
  copies): each passes; each without `manifest_digest_alg` or
  `thought_manifests_digest` is refused; a "none" item passes, a null item,
  an unknown member and a stage outside the four are refused. Against the
  old blob the positive cases go red. RATCHET's six live traces (CI run
  47476053126, qa) pass the same gate when stamped 4.0.0; live traces are
  not committed.
  The agent declares it once its `TRACE_FORMAT_MIN_PERSIST` names this
  release.
- **Witnesses.** `trace_schema_v4_summary` (sqlite + postgres: each fold,
  and a v2.24 trace reads `None` for every new field); `tests/trace_format_400.rs`
  (the agent's own sealed batches: each field reads back what its
  component carried, and the requester's pseudonym never reaches a listing).
  `benefit_exchanged` true is witnessed by the fold test on constructed
  rows: every sealed harness run is mock, qa or battery, which cannot
  exchange a benefit. Those batches come from a 0.5.255
  seal (stamped 3.0.0, no format declared); a whole trace declaring 4.0.0
  comes only from a 0.6 seal.
- **An eleventh summary row, `m1_confidence`** (RATCHET crc-v1e §7).
  VERB_SECOND_PASS_RESULT `m1_confidence` (the agent's confidence in its M1
  verdict, 0..1, generic), mean over the trace's results, appended to
  `TRACE_SUMMARY_EXTRACTION` and read as `TraceSummary::m1_confidence`;
  `TRACE_SUMMARY_EXTRACTION_SHA256` is
  `91e5fa5b…` (it was `33b85a76…` before this row). `iris_f.difference_required`
  stays not a row.

**`Engine::accord_roster` / `Engine.accord_roster_json`** (CSD-067 §2
`accord:holders`, §3 "the holder roster"). One read of who the accord is on
this node: the bundle(s) in force (object id, version, `asserted_at`, `prev`,
halt fuse, scope; each tip of a fork, `forked` true), the holders (identity
reference, `kid`, hardware class, post-quantum custody, recovery commitment,
key-record row id), the serve seats, and the threshold `(m, n)` as
`accord_threshold` answers it. A host no longer decodes
`trust_root_bundle_response_json`. Only what the bundle SIGNS is served: no
holder names (the ceremony's `A1`/`B1`/`C1` ride no wire) and no key bytes
(fetch the record). Nothing held answers `held: false`, empty lists and the
strict majority of no holders, never an error; a directory failure raises.
`genesis::accord_roster_of` is the pure form.

The capacity scorer's reads (CIRISServer#931; Eric: all of it rides this cut).

- **`TraceFilter::completed_window`.** `CompletedWindow { from, to }` keeps
  a trace when `from < completed_at <= to`, `completed_at` being the
  summary's (the latest component timestamp). Decided per trace, so a
  trace is in or out whole; no node clock decides membership (RATCHET
  crc-v1e §5 rule 7), unlike `admitted_window`.
- **`TraceFilter::agent_identity_ref` and `ReadEngine::trace_agents`**
  (`Engine::trace_agents`). The filter keeps the traces whose row `iss` is the
  given identity reference (the admitted row's `signing_key_id`, as
  `distinct_requesters` reads it), AND-composed with every other filter; a
  kept-local trace (signed by a name) and a value that is not a reference
  match nothing. `trace_agents(window, scope)` returns the distinct
  identity references of the trace rows admitted in `window` (the
  `admitted_window` rule), sorted, from one `SELECT DISTINCT` per backend;
  the scope gate (§4.3) applies as on every trace read. Both read rule 1 only:
  an earlier-form named key an upgraded node holds is not matched by name.
- **`TraceSummary::agent_identity_ref`.** The agent's identity reference in
  `iss` form, on every summary read of both backends. An admitted trace's
  `signature_key_id` is already its row's verified `iss`, stable across
  rotation, and is used as is. An earlier-form named key an upgraded node
  holds resolves to its composite key's thumbprint URI. Otherwise `None`
  (a locally kept trace, a key not held, a hybrid-pending key). A scorer
  names the agent by this, never by `agent_key_id`.
- **`Engine::capacity_consent(scorer, subject, at, now_ms)`.** Does
  subject K's consent cover `analyze:capacity`? It returns a stance
  (`Granted`, `Revoked`, `Expired` or `Unspecified`), the rows behind it
  (`principal`, `path`, `row_id`; the grants a capacity row names), and the
  rows still waiting on their past. No consent row names a scorer: the
  scorer argument only refuses a key scoring itself (`SelfScoring`). The
  parties are K and its owner's identity, the latter one party across
  every key its roster ever held. Each row belongs to the person its signer
  spoke for at that row. Any party's standing revoke wins, a withdrawn
  revoke still blocks, and an expired grant neither grants nor blocks. A
  bare `analyze` grant covers the ask. The rule is the Kernel's (0.6.17
  `consent_read_why`; Constitution rulings C1, C1.9). A person subject is
  refused as not yet supported.
- **Consent rows name their context** (Constitution ruling C2).
  `ConsentStatement` gains `head` (the owner-binding, required on an
  owner's row for another key), `voice` (the signer's roster head), `prev`
  (the party's previous consent row for that key) and `cites` (its
  concurrent revocations). `Engine::consent_refs(signer, for_key)` works
  all four out from held rows, so a host never assembles them. A grant
  that omits them is a valid row that undoes nothing. Callers building a
  `ConsentStatement` literal must add the four fields.
- **`capacity_score`: the capacity evidence row** (CC 2.6.1.4 tables).
  Grants travel in `refs.also.cites`. `consent_basis` is
  `[{principal, paths, grant}]`. Sets are sorted by the bytes of each
  element's encoding. The grant set must equal the cites only where a
  basis is present. `score` and `confidence` are both present or both
  absent; both absent is an indeterminate row. An indeterminate factor row
  requires its eleven members (`consent_basis`, `sample_size`,
  `feature_dim`, `n_eff_pr`, `n_eff_h`, `window`, `rows_excluded`,
  `distinct_requesters`, `window_from`, `window_to`, `projection`). An
  indeterminate composite is refused. `capacity:relay_delivery` has no
  indeterminate form and always requires `advertiser_key_id`, `stream_id`
  and `epoch`. The read-back compares sets in any order.
- **A trace names its owner** (Constitution ruling T1, CC 3.1.5).
  `seal_trace_row(signer, trace, level, heads)` takes `&seats::OwnerHeads`,
  from `Engine::trace_owner_heads(agent)`. It writes the newest live
  owner-binding in `refs.head` and the others in `refs.further_heads`; an
  agent with no owner gets no `refs`. This is a clean break: the host is
  the caller and passes the heads.
- **`Engine::distinct_requesters` and `Engine::owner_change_in`: the
  people count** (CIRISServer#931). The count is the distinct non-null
  `requester_id` over the agent's production traces (`run_kind` in
  production, prod-personal or prod-managed) with `benefit_exchanged`
  true and completion in `(from, to]`. Both backends run the same filter,
  `ReadEngine::served_traces`. Each trace's owner is read over its own
  trace row's causal past, with Kernel `seat::one_owner` /
  `owner_at_rows`. A window whose traces read two owners is refused
  `OwnerChangedInWindow { at_ms }`. A trace that reads no owner, including
  one with no held row, is refused `NoOwnerAtCompletion { at_ms }`;
  `NoOwner` takes precedence over `Two`. `owner_change_in(agent, window)`
  returns `Result<Option<u64>, PeopleCountError>`, and `PeopleCountError`
  gains `Row`. The agent is named by its identity reference.
- **Interim, still in this cut:** persist's presentation gives an
  owner-binding offer edges to the held `key:record` rows of its keys
  (`ask::seats::name_owner_records`), so the owner's registration gate is
  read beside a trace's cut. No signed byte changes. It goes once persist
  takes the Kernel's reading of the registration from the concluded set. A
  trace row's `refs.head` and `refs.further_heads` are now edges of its
  causal past.
- The owner reading is the Kernel's `seat::one_owner` / `owner_at_rows`
  (the Kernel pin is under "Pins by tag").

## [62.0.4] - 2026-12-03

A host reads its own rows with their blind members, and a blind draft can no
longer be signed as a bare one by accident. Found by Server on 62.0.3.

- **A host's read of its own rows.** `Engine::row_payload_opened(row)` returns
  a held row's payload with every blind member this node holds put back in
  place, at every scope: a `self` or `family` row's disclosures are opened
  with the node's own at-rest key. A member this node does not hold, or has
  erased, stays blind and reads as absent. `None` when the row is not held.
  The pure half is `federation::erasable::opened(payload, disclosures)`.
  62.0.3 had no public call for this (CC 2.6.1.10).
- **`BlindDraft` no longer derefs to its `Draft` (breaking).** `content_row`,
  `content_edit`, `file_row`, `file_revise` and `leaf_vouch` return a
  `BlindDraft`: the draft and the disclosures of its blind members. Passing
  one where a `Draft` was taken compiled, signed the bare statement and lost
  the set, which nobody then held. It is now a compile error. Sign with
  `Engine::sign_blind_draft(&blind)` (new), or sign
  `blind.sig_structure()` yourself and put `blind.assemble(signature)`; that
  statement presents the set in `sd_claims`, the door keeps it and stores the
  statement bare. The bare statement is spelled `blind.draft.assemble(...)`.
- **Docs.** ADOPTION_62 and CALLER_DUTIES state the duty: the statement a
  producer puts is the one presenting its disclosures.
- **A dropped row is named by its kind.** `Engine::erased_row(row)` returns
  the family (as its registry pattern, `file:.version` for `file:v1`), row
  type, dimension and `asserted_at` of a row this node
  dropped whole under a takedown or a purge, from the kept set written at
  the drop, and nothing of its content. A small file dropped under its
  author's withdrawal keeps no set; the held `withdraws` row is written
  under the target's own family and names it.
- **`put_public_key` and `put_community` refuse (behaviour change).** On
  both backends these trait doors answered `Ok(())` and stored nothing; they
  now return `Unsupported` like the rest of the retired earlier-form doors.
  `Engine::register_federation_key` stores through `put_public_key`, so it
  now returns `Unsupported` too. A key or a community arrives as an
  edition-2 statement.
- **The earlier-form gate is green.** `scripts/earlier_form_doors.py check`
  had been red since v62.0.0 (110 lines): rows for deleted doors, doors
  retired to `Unsupported` still listed as refusing, a capsule dispatch v62
  deleted, and sealed doors whose callers were deleted. The table follows the
  code; the gate learns that persist runs no capsule op and that a sealed
  door may have no callers (both still red on any call), with self-test
  witnesses (94/94).
- **The three ratchet gates are green.** `one_threshold`, `one_consent` and
  `one_standing` had been red since v62.0.0: every allowance whose code v62
  deleted is lowered or removed (the lists only shrink). The receipt
  quorum in `check_roster_duties_and_services` calls the shared
  `strict_majority` (the same `n / 2 + 1`). Two v62.0.3 sites that read a
  genesis bundle's holders (`ask::admit::gather_keys`,
  `ask::root::holder_revocations`) are added to `one_standing`'s ratchet,
  reviewed, until the one `standing::` reader lands. With these and the
  earlier-form gate green, CI's lint job reaches clippy again.
- **Pins:** CIRISVerify `v23.13.0` (wheel floor `ciris-verify>=23.13.0,<24`),
  whose root count is Kernel 0.6.13's. Unchanged: Constitution
  `v1.0-rc23-pre12`, `ciris-kernel` `kernel-v0.6.13`. The vendored
  `kernel_cases` are the same bytes at v23.12.0 and v23.13.0.

## [62.0.3] - 2026-12-02

The pre12 roll, with the features v62.0 removed restored on the statement
layer. The Kernel decides; persist gathers and presents.

- **Pins:** Constitution `v1.0-rc23-pre12`; `ciris-kernel` `kernel-v0.6.13`;
  CIRISVerify `v23.12.0` (wheel floor `ciris-verify>=23.12.0,<24`). Verify's
  minted cases and the Kernel's expected answers are vendored from those
  tags, digests pinned from the files (the Kernel's expected answers are the
  same bytes at 0.6.12 and 0.6.13).
- **A holder key's revocation is presented with who signed it** (Kernel
  0.6.13 `root::Revocation::by`, CC 2.6.1.11). Every held `key:revocation`
  of a seated holder's key is presented, once per voice of the row; the
  Kernel counts a key out of a root only by the key's own. A revocation of a
  holder key that another key signed is still admitted (CC 2.7.3) and takes
  nothing out of a root count. `present::root::RevocationOutcome` gains
  `further` (the row's other voices).
- **Every row states its placement** (`cohort_scope`), except the rows a valid
  genesis bundle places and accord rows. An ADDRESSED row is `cohort_scope:
  self` with a signed `for_key_id`; a node that is neither side refuses it.
  `Engine::owner_binding_draft` takes the scope (`&BindingScope`) and the
  addressed form (`for_key_id`).
- **A holder's placed record signs.** The door tells the verifier which rows
  the genesis bundle places for every statement it reads, so a root grant
  voiced by an accord holder is admitted (it waited on the holder's record).
- **Roster votes.** A self roster's change is voted by the person's keys
  (`ask::moderation::roster_vote`), presented as answers and counted by the Kernel
  (`seat::quorum_standing`). The planner orders a new key's own add first,
  one roster change at a time (CC 3.3.6.4).
- **The members' vote** (moderation window): the recount is the Kernel's, over
  a landing's causal past and the answers concurrent with it. `for` carried
  keeps; `against` carried gates and writes no tombstone; nothing carried
  removes. A CONTESTED count changes nothing (`members_count` returns
  `MembersCount { vote, contested }`).
- **Withdrawals erase.** A message and a file each withdraw in one step; the
  signer keeps their own copy and their own file bytes
  (`ask::blobs::cut_if_withdrawn(dir, row, node_key)`). Large files are back:
  chunks kept, served and cut.
- **MLS rows** (CC 5.1): four producers and the Kernel's reads
  (`mls_commit_head`, `mls_branch_standing`, `mls_commit_delta`,
  `mls_key_package_spent_by`). A room's Commits are gathered BY GROUP:
  `mls_commit_head(room, MlsGroup, trees)` (`MlsGroup::Chat` or
  `MlsGroup::Of(&id)`); a Commit's standing and delta are read in its own
  group; a KeyPackage's spending over every group of its room. The staged
  extension members ride pre12's open tail: `CommitFacts.group` (32 bytes;
  absent is the chat group) and `KeyPackageFacts.kem_xwing_pubkey` (1216
  bytes). A vouched tree stands over the vouches the tree reader presents.
- **A chunked file's receipts reach the room** (Edge J6). A custody receipt
  for a chunk or a manifest follows its file row through the stream's
  verified manifest (`FederationDirectory::stream_named_digests`), so it is
  placed with the file's audience and replicates. Before, it followed no row
  and a receiver refused every chunk (`sender_no_receipt`).
- **`person_rows` does equal work for a stranger** (CC 5.4.6): an unknown
  identity and one holding only self rows cost the same reads. It returns
  `PersonPage { rows: Vec<PersonRow { row, statements, class }>, next, work }`;
  `limit` counts statement ids, cut on row boundaries. Migration V305 adds
  `placement` and `recipient` to `ceg_statements`.
- **A statement is served to a peer by its statement id**
  (`Engine::statement_for_peer_by_statement`), key records and genesis bundle
  voices included; large disclosure sets by `fetch_disclosures` /
  `put_disclosures`.
- **The accord halt doors are restored** (`put_invocation`, `put_lifecycle`,
  `halt_in_force`, `checkpoint_fuse`), and the accord holders are asked of the
  Kernel: `Engine::accord_holders()` and
  `Engine::verify_accord_holder_signature(message, identity_ref, sig)`
  replace the baked-roster reads. `lookup_public_key` by a legacy holder id
  answers nothing.
- **Restored on the statement layer:** moderation flags and the admin ladder,
  the room takedown, capacity scores and the retraction ledger, location
  proofs, custody receipts, config / consent / file-revision producers,
  contact-code first contact, families on the seat lane.
- **Known open, listed in the oracle's exact open set:** two of Verify's
  persons cases place the reader at a receipt over two acts, which the seat
  lane does not read; six `seat::person_at` questions answer Undecided (never
  another answer). The Kernel reads such a receipt in its next cut.
- **Not in this cut:** elections and recall; the Kernel's
  `moderation::vote_of` adoption; agent re-seating.

- **One stalled membership change no longer stalls a room.** A room read
  (`concluded_room`, and every read over it: `group_view`, `wrap_set`,
  `room_member`, `node_member`, `pending_of`, and the room resolution inside
  `ask::audience::may_receive`) waited on the WHOLE room when any gathered
  row's past was not held. Kernel's ruling: present the concluded roster and
  leave the pending change out. A membership change (proposal, acceptance,
  widening, removal...) whose past is not all held is now left out of the
  read; the concluded set is the same, since such a row cannot conclude.
  Any other row with an unheld past, or the founding row, still waits.
  `seats::Pending` gains `waiting_on: Vec<RowId>`: `pending_of` lists such a
  change with the rows it waits on. Witness:
  `ask_seats::a_widening_whose_proposal_is_not_held_does_not_stall_the_room`
  (Server's three-node case, on Kernel's `persons.device_speaks_for_person`).
- **`trace_schema_version` "3.3.0"** is admitted as a JCS-epoch label on
  3.0.0's path (the stamp of the agent's 3.3.0 trace).
- **A pending proposal reaches the room** (Kernel 0.6.3). A
  `membership:proposal:v1` over its own room is presented with
  `SeatAct::Propose`, `obj` its room and `to` its invitee
  (`subject_key_ids`): the crate places it over the room's roster with the
  invitee within its audience, so `may_receive` answers `Yes` to the members
  (who co-sign the widening) and to the invitee (who accepts). Kernel 0.6.2
  refused it (`named_outside_audience`) until the widening concluded, and
  `may_receive` answered `Undecided` (Server's three-node capture). Witness:
  `ask_seats::a_pending_proposal_is_owed_to_the_members_and_the_invitee`.

- **An identity amendment can be authorised.** `produce::deferral_response`
  takes a `head` and writes it as `refs.head`: the row the attester's seat
  is read at. Without it the kernel's `amendment::profile` read every
  approval as unseated, so every amendment was
  `identity_amendment_unauthorized`. New `ask::seats::deferral_seat_at(dir,
  head, agent, attester, domain)` gives the kernel's seat reading at that
  head (Server's P3/P4). The producer's signature gains the argument.
- **A local replay stores no LLM-call rows twice.** `keep_trace_local` stores
  a trace's `trace_llm_calls` rows only when it stored new events: that table
  has no dedup key (Server's P1). The batch door's replay is unchanged.
- **`FeedItem.dimension`**: the row's own `dimension` (`membership:removal:v1`,
  `membership:proposal:v1`, ...). `FeedItem.family` is the family HEADER
  (`membership:.stage`), which several kinds share; its doc said otherwise
  (Server's P2).

## [62.0.2] - 2026-12-01

Persist's half of the release set (persist 62.0.2, Edge 47.0.0, Server 0.6.0).

- **`trace_format` 3.2.0 is vendored; 2.8.0 is withdrawn.**
  `trace_format_v3_2_0.json` (CIRISAgent@9628e806, sha256 `e8fd5e95…`) is
  pinned beside the gate; 2.8.0 came from an agent branch that never merged,
  and no agent emits it. At 3.2.0 `run_kind` is in every component's signed
  `data`: the gate refuses components that disagree, or a top-level
  `run_kind` that disagrees with them, and `CompleteTrace::signed_run_kind`
  reads it there. Signature members are not part of the format: the gate
  validates the trace less them. Witness: `tests/trace_format_320.rs`, over
  Server 0.6's real sealed trace.
- **A local trace is kept as the agent emitted it** (Eric's ruling: "scrub
  only should happen for traces re-stamped to federation level for
  sharing"). `Engine::keep_trace_local` / `ingest::keep_trace_local` stores
  a trace's events with its text unchanged: no scrub and no named-entity
  requirement at any level, no signed row, so it never crosses to a peer.
  Sharing stays `ingest::seal_trace_row` (scrubs at the trace's level, signs
  the federation copy) and the batch door. A `self` / `family` /
  `community` trace is refused `trace_local_scope_unsupported`. Witness: a
  `tests/qa_harness.rs` scenario on both backends.
- **The scrub leaves identifier members alone.** Any `*_sha256` member,
  `runtime_instance_id`, `effect_refs` and `parameter_sources` pass the
  scrub untouched, with everything under them: 3.2.0 types them as
  identifiers, and a bracketed placeholder there makes the shared copy an
  invalid 3.2.0 trace.
- **`FeedItem.family`**: the row's family as signed, so a host tells a key
  grant from a removal within one feed class.

## [62.0.1] - 2026-12-01

- **Kernel `kernel-v0.6.2`** (0.6.1's fix; 0.6.2 changes vectors only): a
  community duty seat conferred by a lone duty holder (`Conf::Seat` or
  `Conf::Own` over the room), once accepted, stands when its conferrer later
  withdraws (CC 2.7.5, 4.5.4 iv). Kernel 0.6.0 ended it. A single key's
  delegation, owner binding or grant still ends on its conferrer's
  withdrawal. No API change. The Kernel `seat.json` fixture is re-vendored
  from the tag, with its digest re-pinned.
- **Row-form traces are stored again.** v62.0.0 refused every trace that
  arrives as its `trace:complete:v1` row plus blob (`store_not_implemented`:
  the sqlite and postgres `store_trace_blob` overrides were deleted with the
  code around them). Both are restored on today's blob door: the floor
  (sealed or plaintext, chosen from the bytes) is checked against the cohort
  before the write, and a held blob isn't rewritten. Behind it, an admitted
  row-form trace skipped its `trace_events` write (the deleted fold used to
  project it); ingest now projects it like every trace. Witness: the
  pre-v62 QA harness, restored (`tests/qa_harness.rs`, 12 scenarios on
  SQLite and Postgres).
- **The detailed scrub keeps hash digests and UUIDs.** A string that is
  exactly a 64-hex digest or a canonical UUID passes the regex scrub
  untouched. The year-identifier pattern read a digest as one word and
  replaced the whole digest with `[IDENTIFIER]` whenever a 4-digit window in
  1700–2023 sat beside a hex letter: Server measured 25.9% of random sha256
  digests and 6.7% of uuid4s, including shipping `context_manifest` digests.
  Text around a digest is still scrubbed. Witness: `tests/scrub_digests.rs`.
- **`trace_schema_version` "3.2.0"** is admitted as a JCS-epoch label on
  3.0.0's path, like 3.1.0 and 3.1.1. The agent's trace enhancements (E1–E5)
  are optional members inside component `data`, stored verbatim. The
  `trace_format` "3.2.0" schema file and its `run_kind` reading follow when
  the agent publishes the file.

## [62.0.0] - 2026-11-30

The kernel swap. Persist stores signed statements and asks; it holds no rule
over rows. One statement's validity is CIRISVerify's. Every rule over more
than one row is `ciris-kernel`'s. Nothing derived that encodes a verdict is
written at admission.

Pins: CIRISVerify `v23.9.0`; `ciris-kernel` 0.6.0; Constitution
`v1.0-rc23-pre7`. A v62 mesh is a fresh mesh: no data is migrated from v61.

### Changed

- **The statement door** (`ask::admit`). A size cap, one-row checks, one call
  to Verify's row and family check, then the statement, its names, receipts
  and instants are stored. `Engine::put_edition2_statement` and
  `Engine::apply_replicated_statement` reach it; their signatures are
  unchanged.
  - A statement that waits on a key record, a covering record, a named row or
    a voice is KEPT and answered `Pending`. It reads kept once what it waits
    on is held; no second offer is needed. (Before: refused
    `federation_attester_key_unknown` and not kept.)
  - A statement dated more than 300 seconds ahead of the receiving node's
    clock is refused, `federation_clock_skew_violation`, every family
    (CC 2.6.7).
  - A device's own key record is held until the kernel concludes its add
    (`ask::concluded`); an error reads "not concluded".
  - The door gives Verify no revocation: whether a row counts after its key
    ended is a read-time answer of the kernel's key view.
  - The earlier door's own holds are gone (`community_no_moderator`,
    `policy_row_unreadable`, `act_names_no_head`, `end_names_old_head`,
    `count_short`). There is no `Voice` outcome.
- **The presentation layer** (`present::*`): persist's held rows presented
  through the kernel's traits (seat, window, key, content, audience, root,
  route). It maps wire members to accessors and decides nothing.
- **The answer layer** (`ask::*`), each read taking the store handle and
  returning the kernel's answer over held rows, or `Waiting` / `Undecided`,
  never an answer over an incomplete set:
  - `ask::seats`: `room_member`, `wrap_set`, `roster_change`,
    `room_removals`, `person_keys`, `person_at`, `devices_of`,
    `person_of_key`, `rooms_of`, `group_view`, `roster_heads`, `pending_of`,
    `row_concluded`, `occurrence_concluded`, `owner_reading`.
  - `ask::root::in_force`: the genesis in force, from Verify's lineage reader
    and the kernel's root.
  - `ask::route_read`: `route_of_node`, `nodes_at`, `key_state_of`;
    `ask::reads`: `node_routes`, `node_routes_changed_since`, `feed_item`
    (row id and serving class).
  - `ask::audience`: `may_receive`, `may_receive_many`, `AudienceContext`.
    `Yes` only where the kernel places the row at commons. A missing scope is
    never read as the widest one.
  - `ask::accord::accord_set`: the bundles that count on this node, the key
    records and seat binding they cite, and the accord rows, in serving
    order, bounded by the caller.
  - `ask::hello`: `route_admission_set` (what a stranger needs to admit this
    node's route), `owner_binding_set`.
  - `ask::held`: a public key from a key record the door reads as kept; a
    held row in the earlier attestation shape, without the fields that were
    verdicts.
- **Row producers** (`ask::produce`), each a draft the host signs: key
  record, owner binding, occurrence (a node's route row; a device add),
  accept root, room founding, acceptance, counted removal, resignation,
  widening, a further voice, key grant, content row with edit, withdraw and
  recant, eviction of a device or room key. A room row states its placement
  from a required input or its target; a private-room row names exactly one
  voice head; a key grant and a content row name the roster head.
- **Room rows reach members' nodes.** `ask::audience::may_receive` places a
  room's rows over the room's concluded wrap set and answers per peer node
  (new `MayReceive::No`); `may_receive_many` and `AudienceContext` batch it.
- **The owner binding seats.** A row's seated / held state is the kernel's
  conclusion (`verdict::row_state` asks `ask::seats::row_concluded`); a held
  row names the rows it lacks.
- **The blob plane for inline files** (`ask::blobs`, CC 3.3.13, 5.3.3.8):
  `Engine::put_file_bytes` keeps bytes only when they hash to the file row's
  `digest`; `may_serve` serves them by the row's audience and never once the
  row is withdrawn or recanted; `cut_if_withdrawn` deletes them.
- **Producers**: `file_row` (`digest` or `stream_id`, `size`, a public or a
  sealed body), `propose_member`, `decline_invitation`, and an occurrence's
  `room_binding_xwing_pubkey` (refused `room_binding_ml_kem_768_reuse` /
  `room_binding_x25519_reuse` when a half repeats another KEM key on the row).
- **The feed's class**: Identity, Accord, Membership, Chat, Rest, File.
- **A root acceptance** carries no scope and names its head as a digest
  (Verify refuses the earlier shape).
- **Indexed reads over held statements**: by family, subject, signer, issuer,
  named row under any role, keys named in a payload, descendants.

### Removed

- Persist's own rule code: the earlier statement door and its plane doors,
  the folds and held reasons, the `ciris-kernel` 0.2.2 adapter and that
  dependency, consensus counting, the retraction fold, the trust-root walk,
  the canonical-community code, the reverse-quorum fold, the earlier key
  registration gate, ownership reclaim, the substrate state machine, the wire
  index, per-community key epochs (a device mints its own), quarantine,
  cohort and public-room surfaces, trust scoring at admission, and the
  in-source tests of all of them.
- The derived tables' writers. Reads of the earlier keys table, attestation
  rows, family and community tables and the occurrence read model have no
  source for statements admitted by this release.
- The Python surface is cut to the storage methods the Agent calls (tasks,
  thoughts, tickets, correlations, deferrals, graph, telemetry, audit,
  secrets, certificates, token revocation, incidents, maintenance, signing).

### Adoption notes

See `FSD/v62_release/ADOPTION_62.md` for the list of host calls that are
retired or return `Unsupported` in 62.0.0, each with its replacement, and for
the named limits of this release.

### Tested

- The minted kernel cases (seats, key view, persons, voices) replay through
  the door and agree with Verify's expected verdict per statement.
- The kernel's own fixtures replay through the presentation: seat law, person
  keys, routes, audience placement.
- The 2026-11-21 genesis replays valid; a first bundle short of any holder's
  valid voice is not in force; with no anchor or a wrong one nothing is
  stored.
- Two-engine carries through the public put: a node's key record and route;
  the hello's admission set.

## [61.4.2] - 2026-11-19

An agent's voice or video call could not join. The directory capsule proxy (`OpsDirectory`) answered `Unsupported` for 35 `FederationDirectory` methods, so persist's folds and doors failed, or read "nothing there", at the first one they touched on an agent install. Call joins refused 503 (`directory ops proxy: method list_community_membership_widenings_for has no DirectoryOp`, then `list_group_versions has no DirectoryOp`). This release routes every one of them across the capsule. The proxy has no `Unsupported` stub of its own left.

### Fixed

- **The capsule proxy routes every `FederationDirectory` method it stubbed** (`src/ffi/directory_capsule.rs`). v61.4.0 (#1244 round 2) routed the family membership pair and left the rest as `Unsupported` stubs on the I1162 allowlist. Each method now has a `DirectoryOp` variant (the method's name in CamelCase), a dispatch arm that calls the host's method inside persist's `.so`, and a proxy body that answers through `run_op`. The methods:
  - room membership reads: `list_community_membership_{widenings,revocations}_for` (Edge's call join reads a room's active roster through these);
  - group-plane writes: `add_community_member`, `add_family_member`, `put_{community,family}_membership_{widening,revocation}`, `supersede_group_row`;
  - group reads: `list_group_versions`, `communities_containing`, `list_communities_for_member`, `lookup_keys_for_identity`;
  - attestation reads: `attestations_binding_content`, `attestations_binding_content_with_placements`, `list_attestations_by_dimension_citing`, `attestation_type_census`, and `list_live_consent_grants_by`. That last one inherited a trait default answering `Unsupported`, so Edge's capability gate (which calls it with `.unwrap_or_default()`) read "no grants" through the capsule;
  - local tier and crossing: `attestation_insert_local`, `attestation_upsert_local`, `enter_mesh`;
  - hybrid completion: `attach_key_pqc_signature`, `attach_attestation_pqc_signature`, `list_hybrid_pending_keys`, `list_hybrid_pending_attestations`;
  - consent: `set_consent_role`;
  - location proofs: `list_location_proofs_for`, `withdraw_location_proof`;
  - accord: `put_accord_proposal`, `get_accord_proposal`, `put_accord_participation`, `list_accord_participations`, `put_accord_decision`, `set_active_halt`, `clear_active_halt`;
  - blobs: `dag_manifests_of_chunk`.
- Every routed method's allowlist row is removed, and so is the `PRE_1162` reason. What stays allowlisted are inherited trait defaults only: the node-local cosign ledgers, the retired group-framed reads, and the purge, migration and v31 doors.
- `TierPromotionCustody`, `AttestationReseal` and `HybridPendingRow` derive `Serialize`/`Deserialize` so they can cross the capsule (additive).
- **ABI stays 13.** All new variants are APPENDED to `DirectoryOp` and `DirectoryOpResult`, and no existing variant moves (growth under the #682 rule, as in v61.4.0). The structural digests are re-pinned. New result variants: `CommunityMembershipRevocations`, `CommunityMembershipWidenings`, `Communities`, `AttestationId`, `AttestationTypeCounts`, `ChunkManifests`, `MeshCrossing`, `AccordProposal`, `AccordParticipations`, `GroupVersions`, `LocationProofs`, `GroupRowVersion`, `HybridPendingRows`.

### Adoption notes (CIRISEdge, CIRISServer)

- `OpsDirectory` is compiled into the consumer. A persist `.so` from this release loads under an Edge built against 61.4.1, because the ABI number does not move, but the refusals only clear once Edge and Server re-pin to 61.4.2 and link the new proxy. No call shapes change.
- A consumer that matches `DirectoryOp` or `DirectoryOpResult` exhaustively needs arms for the variants above.

### Tested

- I1762 extended to 25 rows (sqlite and postgres, over the fault-injecting directory): both community planes carry the host's injected failure by name through the vtable and the proxy, and with no fault the proxy agrees with the direct call, never `Unsupported`.
- I1808 (new, sqlite and postgres): a keyless room (alice founder, bob member), one widening adding carol and one revocation removing bob. The vtable and the proxy each return the direct backend's rows for both planes, and the fold over the proxy's three reads (`active_roster_at`) is `{alice, carol}`, the shape Edge's call join reads.
- I1890 (new, sqlite and postgres): one row per swept method (34). The vtable and the proxy both carry the host's injected failure by name. With no fault, a read through the proxy equals the direct call, and a write never answers `Unsupported` or "has no DirectoryOp".
- I1891 (new, sqlite and postgres): `add_community_member` and `put_community_membership_revocation` through the proxy land exactly as direct writes, and `list_group_versions`, `list_communities_for_member` and `lookup_keys_for_identity` through the proxy equal the direct reads, non-empty.
- I1892 (new, sqlite and postgres): an accord halt set and cleared through the proxy is seen by the direct `get_active_halt`.
- I1893 (new, from disk): none of the 60 trait methods CIRISEdge v45.1.6 calls from production code is allowlisted `Unsupported`, and every pinned name is a trait method, so a rename cannot empty the check. I1162 still requires every remaining `Unsupported` answer to carry an allowlist row and a reason.
- CIRISServer's end-to-end call witness on the agent boot path (fold home, two members, Server 0.5.250 built against this tree): both members now join the call, and none of the six nodes' logs contains "has no DirectoryOp". This witnesses the join only. The call's media path is not part of this fix.

## [61.4.1] - 2026-11-14

A member seated late in a room of three or more could read an earlier message as `seal_mismatch`, permanently (CIRISPersist#1271). This release binds a room message to its author's minter, and heals on read a binding that is already wrong.

### Fixed

- **A late-seated member's node bound an earlier room message to the wrong minter** (CIRISPersist#1271, `FSD/EPOCH_MINTER.md` §2–§3). In a room every member node mints its own epoch. When a blob is adopted with no named minter, `epoch_minter::resolve` derives one from the admitted `key_grant` sets that grant this node a wrap at `(community, epoch)`. With exactly one such set, it took that minter without checking that it acts for the blob's author, so a blob fetched after Bob's grant but before Alice's was bound to Bob, and Alice's later grant never moved it: the #876 repair (`rebind_stranded_blob_epochs`) only rebinds stranded rows, and it rebound them onto whichever minter's set landed next. Three changes:
  - `resolve` applies the acts-for-author filter (`epoch_minter::acts_for_author`: the candidate is the author, or `principals_of` names the author) to a lone candidate as it already did to several. No survivor falls back to the author, as before, which leaves the row stranded for the repair. A peer minter this node cannot resolve to a person never becomes a candidate: its `key_grant` set is refused at admission (`signer_not_active_member`) until the occurrence lands (I1782).
  - The stranded repair rebinds a row only onto a minter that acts for that row's author (`federation_blobs.author_key_id`), one row at a time, compare-and-set on the recorded minter. Both backends run one body, `epoch_minter::rebind_stranded_for_authors`.
  - **Heal on read.** When a `community_dek` read fails AEAD (`SealDidNotOpen`) under the bound minter, `read_for_community_viewer_sealed` tries the viewer's other granted minters at the same `(community, epoch)` that act for the row's author (at most that many; usually one). If exactly one opens the bytes, the binding is moved to it (compare-and-set) and the plaintext returned. Otherwise the read refuses as before and nothing is rebound. A row bound wrongly on a node already in the field heals on its next read, with no re-fetch and no migration. A `NotGranted` refusal is not healed (PR #850's rotated-signer rows still refuse, I66). Chunk-DAG rows are not covered; that and naming the sealer on the signed blob pointer are v62.
- New `BlobStorage` methods `list_stranded_blob_epochs` and `rebind_blob_epoch_minter_cas` (sqlite and postgres), and the alias `StrandedBlobEpoch`. No migration.

### Adoption notes (CIRISEdge, CIRISServer)

- No call shape changes. `read_for_community_viewer_sealed` gains a `FederationDirectory` bound on its backend; every persist backend meets it and no consumer calls it directly. `BlobStorage` gains two methods with no default body; no consumer implements `BlobStorage`.

### Tested

- I1776–I1782 (`epoch_minter_invariants.rs`, three engines on three separate backends, sqlite and postgres): the late-seat ordering opens; a lone non-author candidate is not chosen; a stranded row is not claimed by a non-author's grant; a wrongly bound row heals on read through both read doors, and a stale compare-and-set is refused; `NotGranted` is not healed; a non-author minter whose DEK opens the bytes is not tried; an unresolved lone candidate is unreachable. Each fix and the compare-and-set guard were reverted by hand and the witnesses went red.

## [61.4.0] - 2026-11-13

Room moderation for rooms larger than two: a room moderator can take down a message or a file placed in the room (CIRISPersist#1260), and every room duty door is witnessed asking for an appointment, never for membership (CIRISPersist#1195). Large rooms: a key-grant emission folds the room once (a 150-row emission went from 17.8 s to 0.85 s on sqlite), and a newcomer is seated into the current epoch without waiting for a content write (CC C559).

### Added

- **`FederationDirectory::attestations_binding_content_with_placements(content_sha256)`** (CIRISPersist#1260). The rows that bind a content digest for the duty question: what `attestations_binding_content` returns, plus every federation-tier `supersedes` row at `community` or `affiliations` scope that binds the digest (the same `envelope_binds_content` predicate). One scan, newest first, on sqlite and postgres. The default body answers `Unsupported`, as the 61.1.0 reads do, so a directory implemented outside the crate still compiles; the capsule directory answers `Unsupported`. New read-counter door label `attestations_binding_content_with_placements`.
- **`Error::RosterAuthorityUnauthorized` carries the door's count under `roster_consensus_insufficient`** (CIRISPersist#1250, CC 4.4.3.4.2). A new field `shortfall: Option<consensus::ConsensusShortfall>` with `have` (distinct counted voices, persons per CIRISPersist#1198), `need` (what the protocol needs at this roster) and `eligible_signer_key_ids: Option<Vec<String>>` (one key per eligible person, sorted; the founders under `founder_only`; the named member left out of a removal they may not vote on; those who already signed included). The eligible signers are roster information (CC 5.2): they are told only when the primary signer is, or acts for, an active member of the group (at the retraction door, an issuer seated in the roster); every other caller gets the counts and `None` (`ConsensusShortfall::for_caller`). It is the evaluator's own count: `consensus::Verdict::Insufficient` gains the same `shortfall` field, set by each count arm (`majority`, `unanimous` and its removal rule, `quorum:M/N`, `founder_only`, a `reverse_quorum` addition, the `open:self_admit` floor, a `custom` role node), and `StandingVerdict::ConsensusShort` carries it to the door, as does `StandingVerdict::Refuse` (new `shortfall` field) when the count refused a signer who is no active member. `None` under every other rule, for a weighted rubric (its tally is a weight), for a short event that would also leave no founder, and for a trust root's accord charter quorum. The `kind()` token, the Display text and the Python exception (`ValueError`, message `"<kind>: <rule>"`) are unchanged. `consensus::Verdict::shortfall()` reads it.
- **The seat door: `Engine::seat_community_member(community_key_id, member_key_id)` (pyo3 `seat_community_member_json`) (CC C559, DERIVED, pending text).** A host calls it when its roster fold gains a member. Where this node is a minter in the room, the newcomer gets the current epoch key without waiting for a content write: with nothing due, this node's current epoch DEK is wrapped to the newcomer's live devices (no mint, no epoch bump); with a rotation due (a removal effective after the current epoch was minted, a holder that left the fan-out, or this node's counter already bumped by a removal), the rotation happens at the seat: this node's own counter moves, the new epoch is minted with no content and wrapped to every current member's live devices. Either way the `key_grant:epoch:v1` rows are emitted through the seal's emission path. A keyless device is excluded fail-secure; an epoch another node minted is reported (`minted_elsewhere`), never touched; a second seat mints and writes nothing. A node that has minted nothing in the room, or a key not on the authorized roster, is reported `skipped` (`not_a_minter` / `not_a_member`). `community_dek::orchestrate::seat_community_member` is the backend-generic door (`SeatReport`, `SeatOutcome`).
- **Directory-capsule ops so no consumer runs persist's store code in its own binary** (CIRISPersist#1227, CIRISPersist#1244). CIRISEdge's `.so` and persist's each link their own `parking_lot`, which keeps parked threads in a per-binary table. Edge took the concrete `Arc<SqliteBackend>` out of the raw `outbound_queue_capsule` and called store methods compiled into Edge's binary, so Edge's copy locked persist's writer `Mutex<Connection>` and reader pool: a waiter one binary parked, the other's unlock never woke. These ops run the method bodies inside persist's `.so`. Appended to `DirectoryOp`: `ListKeysByIdentityType { identity_type }` (`list_keys_by_identity_type` for any role; `ListAccordHolders` answered the accord set only), `ListAllTransportDestinationsUnfolded {}`, `ListTransportDestinationsByDestinationUnfolded { destination }`, `BlackholeList {}`, `BlackholeUpsert { identity_hash, until, reason }`, `BlackholeRemove { identity_hash }`, `BlackholeRecordHit { identity_hash }`, `BlackholePruneExpired { now }` and `PutEdgeDetectionEvent { event }`; `DirectoryOpResult` gains `BlackholeRecords`. `identity_hash` crosses as base64. The backend hands out its blackhole and edge-detection surfaces through two defaulted `FederationDirectory` accessors, `blackhole_rules_surface()` and `edge_detection_surface()` (sqlite and postgres return `self`; any other directory answers the ops with `NO_BLACKHOLE_SURFACE` / `NO_EDGE_DETECTION_SURFACE`), so the capsule payload is unchanged. New object-safe `derived::EdgeDetectionSink`, implemented for every `DerivedSchema`. `directory_capsule::OpsDirectory` is now public, with `build_ops_directory_proxy(directory, executor) -> Result<Arc<OpsDirectory>, Error>`: one capsule serves as `FederationDirectory`, `BlackholeRules` and `DerivedSchema` (`put_edge_detection_event` routed; the other derived methods answer `NotImplemented`). The capsule proxy now routes `list_keys_by_identity_type` for every role and the two `*_unfolded` transport reads.
- **The rooting view crosses the directory capsule** (CIRISPersist#1244, round 2). Edge's `RootingDirectory` ran on the concrete backend because these reads answered `Unsupported` through the ops proxy; they are now routed: `ListAttestationsReferencing` (`trust_root::live_conferrals`, behind Edge's `bundle_gate::pipeline_blessing`), `GetAttestation`, `ListSettledSelfRosterProposals` and `ListIdentityOccurrencesFor` (`self_signed_transit_pair_for`, `node_announced`, through `admission::owner_of`, `self_roster::genesis_evicted_since` and `bridge::live_announcing_rows`). `list_identity_occurrence_revocations_for` was already routed (#329). With round 1, an `Arc<OpsDirectory>` serves Edge's verify, rooting, blackhole and detection views, so no view needs the raw `outbound_queue_capsule`.

### Changed

- **`quorum:M/N` below `M` counts the whole roster, and `M` latches once reached** (CIRISPersist#1201, CC 4.4.3.4.2.1). A room founded alone at `quorum:3/4` could not seat its second member: the gate asked three signatures of a room of one. While the roster is below `M` and the group's lineage has never held `M` members, the gate now needs every live member (at least one), the invitee's acceptance being the other consent; from the first act at which the roster reaches `M`, `M` binds absolutely and for good. A room that reached `M` and shrank below it is stalled, and its refusal says so (`roster_consensus_insufficient`, detail "stalled", `have`/`need` per #1250). "Ever reached `M`" is a fold over persisted roster history, never a stored flag: `authorized_roster_high_water_at` (the largest active roster the authorized fold held, the same replay as `authorized_roster_state_at`) and the directory read `community_roster_high_water_at`. No migration: the roster doors already replay the lineage, so the high water costs no extra read. One count for both readers: `consensus::quorum_need`, used by the evaluator and by the new `required_signatures_at` (`required_signatures` stays absolute). `consensus::Ballot` gains `high_water: Option<usize>`; `None`, which every caller that does not fold the lineage passes (the trust-root chain, a retraction of a roster event, a record change, the accord checks), keeps absolute `M`. `roster_event_standing` and `roster_event_verdict` take the high water. An `infrastructure` community never relaxes (CC 3.2 T7). Carrying the high water on the signed `group:roster` head is left to CIRISPersist#1253.
- **A key-grant emission folds the room once, not once per row.** One minter seating a 50-member x 3-device room emitted its 150 `key_grant:epoch:v1` rows in 17.8 s (sqlite) / 36.9 s (postgres) (medians of 3, `kg_burst`, lib test profile with deps at opt-level 3); it now takes 0.85 s / 1.90 s, and the 1-row emission 4.9 ms / 15.2 ms, so the per-row cost no longer grows with the room. A 3-row fill-in into the same epoch went from 504 ms / 944 ms to 86 ms / 157 ms: each row re-folded the roster and listed every member's occurrences, in the planner (`recipient_may_hold_key`) and again at admission (`check_key_grant_row_admission`, `check_sealer` -> `is_active_member_at`, the AV-45 write-scope gate). The emitter now stamps every row of one emission with ONE signed instant, judges the sealer rule once at that instant, reads the audience once (`AudienceSnapshot`), and puts the rows inside that emission's fold (`EmissionFold`, task-scoped): admission answers a row of the emission's own signer, axis and instant from the fold, and every other row (a peer's included, and one past the freshness window) takes the per-row path unchanged. The roster READS are shared across the emission's gates (`with_roster_read_memo`); each gate still folds at its own instant. Refusals, reasons and instants are unchanged. The re-emission's "already held" check is one walk of the signer's rows in the room since the epoch's mint instead of one query per recipient, and `ensure_epoch_dek` writes a mint's member grants in one transaction (`community_dek_put_member_grants`).
- **`outbound_queue_capsule`, `SqliteBackend::conn_handle` and `SqliteBackend::from_conn_handle` document the cross-binary lock hazard**: code compiled into another binary must never lock persist's primitives; use the ops capsules. Doc only, not `#[deprecated]`, so `-D warnings` builds downstream keep compiling. `DIRECTORY_ABI_VERSION` stays 13: the new ops and result are growth (the wire digests are re-pinned as growth).

### Fixed

- **A room moderator could not take down room content** (CIRISPersist#1260, CC 4.5.3, CC 4.5.5 as ruled at CIRISConstitution 7b86bee: "Content is a community's where a live row places it at that community's scope, a `supersedes` that widens it included"). It was reachable in a room of two: a founder could not take down the other member's message. A message or file reaches its room as a `supersedes` widening of the author's `self` row (CC 4.4.3.3.1), and the takedown binding read only `scores` rows. So the only binding row was the author's original at `self` scope, the content bound into no community, and every founder and appointed moderator was refused `takedown_unauthorised` with `"communities": []`. A member's node, which holds only the widening, answered `takedown_content_unbound`. The review-holder read behind a takedown's reversal had the same gap. `takedown_tombstone::content_binding` now reads `FederationDirectory::attestations_binding_content_with_placements`: the `scores` rows as before, and the live federation-tier `supersedes` rows at `community` or `affiliations` scope binding the digest. A placement binds the content into the room it places it in, under the same liveness rule as any binding row (a `withdraws` of the widening takes it out). Its subjects are the original's (the widening door refuses a widening that changes them). The bytes plane and `subject_of_content` keep `attestations_binding_content`, unchanged. The capsule directory answers `Unsupported`, as it does for the read beside it.
- **Trust reads through the directory-capsule proxy failed open** (CIRISPersist#1244, round 2). On a two-wheel host (CIRISEdge reaching persist through `build_ops_directory`) these answered `Unsupported` or the trait's default, and persist's own callers read that as "nothing there": an active halt never latched (`get_active_halt`), a withdrawn role or canonical read as live (`lookup_role_withdrawal`, `lookup_canonical_withdrawal`, `list_canonical_withdrawals`, whose defaults are `Ok(None)` / empty), the replication audience check was skipped (`node_key_id`'s default `None`), a host's tightened hardware policy and withdraws depth were replaced by the defaults, a non-author's key grant passed `check_sealer` (`key_grant_held_owner`), a purged record was not refused at admission (`purge_tombstoned`) nor withheld when served (`purge_tombstone_notices`), founder resignations went unseen (`community_roster_signers`), a retraction under another id of a cosigned act was missed (`cosign_alias`, `list_cosign_aliases`, `list_targeted_by_dimension_prefix`), and the reverse-quorum deadline fell back to the actor's own instant (`vote_window_first_held`). Each is now a `DirectoryOp` dispatched inside persist's `.so`, as are `lookup_family`, `lookup_community`, `list_families_for_member`, `family_roster_signers`, `list_family_membership_{revocations,widenings}_for`, `list_lineage_head_cosigns_for`, `lookup_signed_community`, `get_accord_decision` and `list_accord_proposals_by_anchor`: 29 ops and 21 result variants appended (growth; `DIRECTORY_ABI_VERSION` stays 13). The three sync reads (`node_key_id`, `withdraws_delegation_depth`, `hardware_attestation_policy`) wait on a std channel for the host's answer (up to 30 s; the op runs on persist's runtime) and, if it does not come, answer fail-closed: a node key id no row names (`NODE_KEY_ID_UNAVAILABLE`), depth 0, and a policy that accepts no evidence (`refuse_all_hardware_attestation_policy()`). `HardwareAttestationPolicy` derives `Serialize`/`Deserialize`. Caller semantics are unchanged; the remaining `Unsupported` methods are audited (their callers fail closed, or are listed for v62).

### Adoption notes (CIRISEdge, CIRISServer)

- `consensus::Ballot` gains `high_water` (pass `None` for the pre-#1201 absolute count) and `roster_event_standing` / `roster_event_verdict` take a `high_water: usize` (fold it with `authorized_roster_high_water_at`). A room below its `quorum:M` now admits on its whole roster; a host that pre-checked counts with `required_signatures` should ask `required_signatures_at` with the high water, or read the door's `shortfall`.

- `Error::RosterAuthorityUnauthorized`, `consensus::Verdict::Insufficient` and `StandingVerdict::Refuse` each gain a `shortfall` field: a match written `{ rule, .. }` keeps compiling; one that names every field, or constructs the variant, adds `shortfall`. Edge's `WidenOutcome::NeedsCosign` can read `shortfall` for "have 1 of 2" and who may sign. The primary's own local door holds a short event instead (`RosterChangeNotLanded`, 61.3.0), which does not carry the count.
- A directory wrapper that implements `FederationDirectory` itself (Edge's test-only `CountingDirectory`) delegates `attestations_binding_content_with_placements`; without it, the takedown and reversal doors answer `Unsupported` through the wrapper.
- CIRISServer's `feat/room-takedown` (4d3f50b6) files the shape I1746 witnesses: a founder's or an appointed moderator's takedown of a room message or file, applied on each member's node that holds the placement. Not yet run against that branch.
- **CIRISEdge: drop the raw `outbound_queue_capsule`.** Build the proxy once with `directory_capsule::build_ops_directory_proxy(directory, executor)` and coerce the `Arc<OpsDirectory>` to `Arc<dyn FederationDirectory>`, `Arc<dyn BlackholeRules>` and your `EdgeDetectionAdmission` (its blanket impl over `DerivedSchema` applies). `OpsDirectory` is a concrete `Sized` type, so blanket impls bound on `F: FederationDirectory` (`VerifyDirectory`, `RootingDirectory`) take it in place of the concrete backend. Every call then runs in persist's `.so`. A short `identity_hash` is still `InvalidArgument` (checked on the proxy side); a derived `Conflict` arrives as `derived::Error::Backend` with the far side's message. The new ops need a host at 61.4.0: an older wheel refuses them as an op parse failure. `list_keys_by_identity_type(ACCORD_HOLDER)` still rides `ListAccordHolders`, so that read works against older hosts.
- **CIRISEdge: build `rooting_dir` from the same `Arc<OpsDirectory>`** (its blanket `RootingDirectory for F: FederationDirectory` applies), then `drop(queue_dispatch)` before any view uses it. The proxy's `node_key_id`, `withdraws_delegation_depth` and `hardware_attestation_policy` now block the calling thread for one host round trip; call them off a latency-critical path if that matters.

### Tested

- **I1746** (two nodes; sqlite and postgres; CIRISPersist#1260): room content in CIRISEdge's row shape (a `chat:message:v1` message and a `file:v1` file, authored at `self` and `local` tier with a `community_dek` pointer and `evidence_refs`, entered into the mesh and placed by the author's `supersedes` widening). A is the author's node; B is the founder's and receives only the widenings, through `apply_replicated_attestation`. On B the founder takes the message down and its `takedown` deputy the file (`community_standards`); the same notices apply on A; both are tombstoned and withheld on both nodes. A plain member and another room's founder are refused `takedown_unauthorised` on both nodes. The `review` deputy's `reversed` ruling, placed at the room's scope, lifts the message's withholding; a plain member's is refused. A placement the author withdraws (the room-born `withdraws` delivered to B) binds no room on either node, and the founder is refused.
- **I1750** (two nodes; sqlite and postgres; CIRISPersist#1260, C536 (a)): a room of two, a founder and one member. The founder takes the member's placed message down on the founder's node, and the notice applies on the author's. The member takes down their own placed message on the founder's node, which holds only the placement: the content's signed subject signs the takedown (CC 4.5.5 (a); the takedown door has admitted the subject since v55, I786, and the placement now carries that standing to a member's node). The member cannot take the founder's message down.
- **I1747** (sqlite and postgres; CIRISPersist#1260): `attestations_binding_content_with_placements` returns the author's row and its room placement, and not a widening to `federation` scope; `attestations_binding_content` returns no `supersedes` row.
- **I1751** (sqlite and postgres; CIRISPersist#1201): a room founded alone at `quorum:3/4` seats its second member on the founder's signature, its third on both (one alone is `have 1, need 2`), and at three members `M` binds (two are `have 2, need 3`, three seat the fourth); after two resignations the room of two is stalled (`have 2, need 3`, "stalled"), and the high-water read answers 4. **I1752** (pure): `quorum_need`, `required_signatures_at` and the evaluator agree on every case, `None` and `infrastructure` included.
- **I1748** (sqlite and postgres; CIRISPersist#1250): at a node that does not speak for the primary, a `unanimous` room of three founders refuses one signature with `have 1, need 3` and two with `have 2, need 3`, naming the three founders; the third signature lands it. A `majority` room of four: `have 1, need 3`; a member removed from it who signs alone is told `have 0, need 2` and no eligible signers. A stranger's widening (`roster_authority_not_established`) carries no count. **I1749** (pure): each count arm's `have`, `need` and eligible keys, a no-signer ballot included; a self-signed admission, a weighted rubric and an admit carry none.
- **I1745** (sqlite and postgres; CIRISPersist#1195, CC 4.5.4): in a `majority` room a plain member, who may still sign for the room, is refused at the `moderation:*` act door, the takedown door and the takedown-reversal door; the founder and its `takedown`/`review` deputy pass all three. I1522 (61.0.2) covers the helpers and the community-scoped reconsideration door.
- **I1800** (sqlite, postgres): over a room with a removed member, a keyless member and a device-revoked occurrence, every candidate row's verdict inside the emission fold is the per-row verdict (reason included), the fold answers every row of its own signer and instant and never another signer's or another instant's.
- **I1801** (sqlite, postgres): the folded emission emits exactly the wraps the per-row audience rule admits, withholds the rest, stamps one instant, and re-emits nothing.
- **I1803**–**I1807** (sqlite, postgres): the seat door. Nothing due: the newcomer's devices are wrapped and get rows, nothing is minted, the counter and the content are unchanged, a keyless newcomer is excluded, a re-run writes nothing, a non-member is not seated (I1803). Rotation due: the seat mints one content-free epoch wrapped to every live device and never the removed member's, disables the old one, and a second seat mints nothing (I1804). Only this node's counter: a non-minter writes nothing and a peer's epoch is reported and untouched (I1805). The empty epoch: the next seal binds into it and the newcomer reads it; the sweep destroys an empty rotated-past epoch with nothing blocked or failed, and retention evicts the content epoch as before (I1806). The Engine door emits the newcomer's rows (I1807).
- **I1802** (sqlite, postgres): one roster-read memo folds a before-removal and an after-removal instant to the unmemoized rosters, in either order.
- **I1755**–**I1759** (sqlite and postgres; CIRISPersist#1227, CIRISPersist#1244), each through the C-ABI vtable (`build_op` + the executor capsule) and through the consumer proxy, against the direct call: `ListKeysByIdentityType` returns the `node` keys (I1755); the two unfolded transport reads return both routes of two owner-tied keys on one destination, where the folded read keeps one (I1756, I1757); the five blackhole ops land, count hits, prune an expired rule with its count, keep a permanent one, remove, and refuse a short hash (I1758); `PutEdgeDetectionEvent` lands, is idempotent and refuses a differing row hash, and the proxy as `DerivedSchema` admits a second row (I1759). **I1760**: `build_ops_directory_proxy` refuses a skewed ABI version. **I1761**: a directory with no surface refuses the blackhole and edge-detection ops by name. Each dispatch arm was hand-mutated (an empty result, the folded read in place of the unfolded one, or a no-op) and its witness went red on both backends.
- **I1762**–**I1773** (sqlite and postgres; CIRISPersist#1244 round 2). I1762: each of the 23 routed async reads, over a directory double failing exactly that method, carries the host's failure by name through the vtable and the proxy, and with no fault answers what the direct call does. I1763: an active halt is seen through the proxy. I1764: a withdrawn role is seen as withdrawn. I1765: a withdrawn canonical is seen, by key and in the list. I1766–I1768: the proxy answers the host's node key id, a tightened hardware policy and a non-default withdraws depth. I1769–I1772: seeded `list_attestations_referencing` / `get_attestation`, `list_identity_occurrences_for`, `list_settled_self_roster_proposals`, and `cosign_alias` / `list_cosign_aliases` equal the direct reads through both paths. I1773: a host that cannot answer gives the three sync reads their fail-closed values. Every dispatch arm mutated to return its default without calling the backend turns I1762 and its state witness red on both backends; each fail-closed fallback mutated to the permissive default turns I1773 red.
- **I1774** (sqlite and postgres; CIRISPersist#1268): the equivalence harness. One store holds a key root, a `quorum:2/3` family root and the `ciris-canonical` community root (all three VALID) and a `withdraws` row; `trust_root_valid` over each root, the conferral walk, the halt, role- and canonical-withdrawal reads, `owner_of`, the rooting reads and the sync config reads run on the backend and on `build_ops_directory_proxy` over its capsule, as seeded, with an active halt and the withdrawals, and with the halt lifted. Every answer is identical and no `Unsupported` is reached. Un-routing `get_active_halt`, `lookup_role_withdrawal` or `family_roster_signers` on the proxy turns it red on both backends (the halt un-routed changes every `trust_root_valid` verdict); un-routing `list_composers_referencing_any` does not, because the fixture holds no composer the walks read.


## [61.3.0] - 2026-11-12

A widening or removal of a quorum room or family no longer needs every signature in one offer: the door holds it and collects the rest (CIRISPersist#1252, CC 3.3.4). Until this cut a room of three or more could not widen or remove inside the mesh.

### Added

- **The cosign hold (CIRISPersist#1252, CC 3.3.4 step 2, CC 3.1.3 `cosign:{state}`).** A community or family widening or removal whose ONLY refusal is the consensus shortfall is held instead of refused. The verdict is read structurally: `roster_event_verdict` returns `StandingVerdict::{Admit, ConsensusShort, Refuse}`, and `ConsensusShort` means every signer is an active member at the event's signed instant and the last-founder rule holds as if the event were admitted. Every later check of the door still runs (the invitee's acceptance, the infrastructure founder gates, the steward binding). Only the local door of the node that speaks for the primary signer holds; a replicated under-signed event, and the same event at another node's local door, are refused exactly as before. The door returns the new `Error::RosterChangeNotLanded` (`federation_roster_change_not_landed`, Python `ValueError`).
- **`cosign:pending:v1` and `cosign:signature:v1` rows (CC 3.1.3, CC 2.4).** The pending row carries the event with no cosignature; its id is the quorum key, `sha256("ciris-persist/cosign-pending/v1" ‖ JCS(the event with no signature))`, and its scrub is the primary's own signature. A cosignature travels alone as a signature row: one signer, one `additional_scrubs` entry over the event's signing bytes, id `sha256("ciris-persist/cosign-signature/v1" ‖ quorum key ‖ signer)`. A stranger, the invitee or a removed member cannot fill a hold (`cosign_signer_not_member`), one proposer holds one open hold per group (`cosign_open_pending_exists`), and a self-roster `objection:assent` row is never read as a cosignature. Builders: `cosign::pending_row`, `cosign::signature_row`.
- **The cosign executor.** The admission hook and the sweep `Engine::execute_cosign_due` (pyo3 `execute_cosign_due`) union the held signature rows by signer and offer the merged event through the same typed door; it lands as the ordinary widening or removal row. The hold window is the governance table's `community_invite` / `community_remove` number (259 200 s) unless the community record sets `policy_blob.cosign_window_secs`; a value under 259 200 s is refused as policy (`GovernancePolicyRefused`, `cosign_window_below_floor`, CC 4.5.13). Families take the default. The window counts from THIS node's first receipt; expiry drops only the pending and signature rows, and the typed door never reads the window. An `open:self_admit` removal's receipt window is read against the hold's first receipt.
- **The rc18 bounds on a hold (CC 3.3.4, CC 2.6.7).** No hold BEGINS for a pending row whose event was signed more than one hold window before this node's receipt (`cosign_pending_too_old`, distinct from `cosign_pending_settled`), so no node holds a change later than two windows after its signed instant. A cosign row's signer who is no active member at receipt and signed more than W (259 200 s) before it is refused `asserted_at_stale` (`Error::AssertedAtStale`, plane `cosign`); a member still standing signs at any age. W is not added to the typed widening and removal doors (#1253 is out of this release).
- **Withdrawal.** The proposer's `withdraws` of the pending row ends the hold (`withdrawn`); a settled hold is not held again (`cosign_pending_settled`). A `withdraws` naming a signature row is refused (`cosign_signature_irrevocable`).
- **`wire_index::attestation_wire_hash(&Attestation) -> [u8; 32]`, the one ref rule for every attestation-plane row** (pyo3 `attestation_wire_hash(row_json)`). A cosigned widening or removal row is named by its act: the hash is over the row `plan_group_row` builds from the object with no cosignatures. Every other row keeps `sha256(bytes)`. The write path, both backends' point-read self-checks (`reload_record_hashed`), the rebuild and the subject refs use it. Assembled rows keep their `attestation_id`; their ref moves once, at open.
- **`ReplicatedAttestationOutcome::HeldEquivalent` (`"held_equivalent"`).** An assembled act this node holds under another row (another sufficient subset, other ML-DSA bytes), or the same signer's cosign row, settles held and books no refusal. Its id is recorded as an alias of the act, so a cosigned `withdraws` naming it retracts the row held here (CC 2.4.1.1 rule 0).
- **`Error::WithdrawsTargetUnheld` (`federation_withdraws_target_unheld`, Python `ValueError`).** A cosigned `withdraws` whose target is neither held nor an alias is refused retryably (the #858 ordering gap, beside `federation_attester_key_unknown`), never admitted inert.
- **A cosigned act's retraction holds from stored rows on every node (CC 2.4.1.1 rule 0).** `cosign::act_retracted` asks whether a held `withdraws` names any row of the act this node knows: a held row of any subset, an alias of its quorum key, or the offered id. The projection rebuild gate and the group-plane door ask it, so a rebuild keeps the retraction and no other subset's row lands the act again (it settles `held_equivalent`). The read lifecycle predicate resolves a composer through `federation_cosign_aliases`. V215 indexes the alias table by the held row, so the read seeks.
- **V214** (sqlite and postgres): `federation_cosign_pending` (one open hold per proposer per group, partial UNIQUE), `federation_cosign_signatures`, `federation_cosign_aliases`.

### Changed

- **`DIRECTORY_ABI_VERSION` 12 → 13**: `HeldEquivalent` is a new variant of a payload enum.
- **`may_receive` asks a new first arm for `cosign:*` rows**: served only to a member active at the event's signed instant AND still a member when served, in public rooms too. The invitee of a widening is not served it; the member a removal names is.
- **Every vendored CIRISConstitution file is re-vendored byte for byte from the `v1.0-rc18` tag** (`646df978`, from rc15 `ace6b74`), under the one `VENDORED_CC_COMMIT`: the namespace registry and its vectors (192 families: `cosign:{state}`, `ballot:moderator`, `ballot:moderator_acceptance` added), the governance policy table and its vectors (the rows' thresholds also stated as `enact_rule` / `cancel_rule` / `floor_rule`; a new `moderator_election` row, `ranked`, read as not two-path), `csd4_chain.json`, the topology vocabulary, the signed-object vectors and the six self-roster traces; `WIRE_VOCABULARY.md`'s pinned file hash moves (v1.0.3: `GoalDeclaration`, `GoalRetirement` and `FountainHoldingClaim` retired, none of which persist emits or decodes). `scripts/check_vendored_cc.sh v1.0-rc18` passes. `ballot:moderator*` and `moderator_election` are registered with no door (`RESERVED_AND_NOT_YET_GATED`).

### Adoption notes (CIRISEdge)

- Take every attestation ref from `wire_index::attestation_wire_hash`; never `sha256(wire_bytes)` of your own.
- Handle `ReplicatedAttestationOutcome::HeldEquivalent` (settled, nothing to re-offer).
- Park and re-offer `federation_withdraws_target_unheld` as you do `federation_attester_key_unknown`.
- Re-pin `DIRECTORY_ABI_VERSION` 13.
- The `cosign:*` dimensions are `cosign:pending:v1` and `cosign:signature:v1`; `may_receive` already scopes them.

### Tested

- **I1730–I1744** (sqlite and postgres): the shortfall holds; another refusal still refuses; only the primary's local door holds; one open hold per proposer; a stranger cannot fill a hold; the hold's audience; two nodes with different subsets land alike under one ref and settle each other's rows held; expiry; withdrawal; a pre-upgrade row's ref moves once; one hash derivation (from disk and round trip); the executor through the hook, through the sweep, and the open-room removal window; withdraws by id through the alias and its retryable gap; the window policy; the re-hold bound (I1737); a member removed since the signed instant is served nothing (I1735); freshness W on cosign rows (I1744).

## [61.2.3] - 2026-11-12

A macOS and iOS fix for 61.2.2. Every file-backed `SqliteBackend::open` with readers failed on Apple's system SQLite.

### Fixed

- **A file-backed SQLite store opens on macOS and iOS again (CIRISPersist#1261).** 61.2.2 refused it with `sqlite open readers: unable to open database file`. On Apple's SQLite, a read-only connection cannot create a WAL database's `-wal` and `-shm` files: its first access to the file fails with `SQLITE_CANTOPEN` (errno ENOENT; measured on macos-15 with SQLite 3.43.2, under rusqlite 0.31 and 0.41 alike). `journal_mode = WAL` does not create those files; the first connection to touch the database does. Before 61.2.2 the readers never touched the file while opening, and migrations on the writer created the files first. #1246's per-reader `PRAGMA cache_size` moved that first access into `ReadPool::open`. The writer now runs one read (`materialize_wal`) before any reader opens, so both files exist for as long as the writer is open. Hosts that set `CIRIS_PERSIST_SQLITE_READERS=0` as a stopgap can drop it.
- **The `sqlite open readers` error names the reader, the step that failed, SQLite's extended result code and the path.**

### Changed

- **CI: the darwin test job runs on every tag and opens file-backed SQLite stores.** 61.2.1's tag receipt skipped it on v61.2.2's tag run, but the receipt is a local certify, which runs only on Linux. The job built `--features server` only, which does not include `sqlite`, so no darwin job had ever compiled SQLite. It now also runs the SQLite connection-model witnesses against macOS's system SQLite.
- **`deny.toml` ignores RUSTSEC-2026-0487, 0489, 0490 and 0491 (hickory-proto 0.25.2).** They reach persist only through ciris-verify-core v22.2.0 → hickory-resolver 0.25, and persist calls none of Verify's DNS or HTTP paths. The fix (0.26.2) has to come from Verify (CIRISVerify#335).

### Tested

- **I1723:** the writer creates `-wal` and `-shm` before any reader opens; its first half shows that `journal_mode = WAL` alone does not. A no-op `materialize_wal` turns it red.
- **I1724:** a file-backed open with three readers succeeds, and every reader reads, on a new file and again on restart. This is the reproduction on the darwin job.
- **I1725:** a reader that cannot open reports extended code 14 and the path.

## [61.2.2] - 2026-11-10

61.2.1 was not tagged. Its CI and release-tooling changes ship here, together with #1246. The one change to the shipped crate is the SQLite connection tuning.

### Changed

- **SQLite connections get a 32 MiB page cache and memory-mapped reads (CIRISPersist#1246).** Every file-backed `SqliteBackend` connection now runs `PRAGMA cache_size = -32768` and `PRAGMA mmap_size`: the writer and each reader (`available_parallelism().clamp(2, 8)` of them, so 4 on a 4-vCPU host). Before this, each connection ran with SQLite's default page cache of about 2 MB and no mmap. On canonical-1 (a multi-GB store, 4 vCPU) `sqlite3_step` re-read pages from the OS page cache through `pread`, and `__x64_sys_pread64` took 11–15% of CPU. The mmap default is 1 GiB, or a quarter of the process's cgroup memory limit when that is smaller (512 MiB in canonical-1's 2 GiB container). Mapped pages are the same page cache a `pread` fills, and the container is charged for them either way. The page cache is allocated as it fills, up to `(readers + 1) × 32 MiB`, which is 160 MiB on 4 vCPU. Two knobs override the defaults: `CIRIS_PERSIST_SQLITE_MMAP_BYTES` (bytes, `0` turns mmap off) and `CIRIS_PERSIST_SQLITE_CACHE_KIB` (KiB, at least 1). A value that does not parse refuses the open rather than falling back to a default. In-memory databases are unchanged, and postgres sizes its cache server-side. With mmap on, an I/O error on the database file is a `SIGBUS` rather than `SQLITE_IOERR`; set `CIRIS_PERSIST_SQLITE_MMAP_BYTES=0` on storage where that matters. Measured at the SQLite level (system SQLite 3.45.1, a synthetic 1.7 GB attestation-shaped store, 7 rows per indexed lookup, warm OS cache, three interleaved rounds, a loaded host): read syscalls per query went from 14 to 3 with 1 GiB of mmap and to 5 with 512 MiB, and the median query from 29–36 µs to 22–23 µs (1 GiB) and 25–26 µs (512 MiB). This does not measure persist's row decoding, which does not change. I1720 (defaults, the cgroup scaling, malformed knobs refused), I1721 (a file-backed open tunes the writer and every reader, which still read the writer's commit), I1722 (`apply_tuning` sets exactly what it is given; in-memory is untouched).
- **A tag run takes its PR run as the receipt for its test legs.** The v61.1.0 tag run took 3h19m, and its longest job ran 71 min. The rest was runner queue: on the runner pool the CIRIS repos share, its Linux test legs waited 95–124 min for a runner and stood in front of the wheel (93 min wait), android (118–124 min) and darwin wheel (135 min) builds the release needs, re-testing bytes the PR run had already passed. CI's `tree` job (#1021) now also runs on `v*` tags. When the tagged commit is a merge whose tree equals its PR head's, and that PR run passed, the tag run skips the nine `linux-x86_64` rows other than `core-1`, `darwin-aarch64 (no postgres)` and the sqlite portability leg. The matrix `exclude` is derived from the workflow's own rows by `scripts/ci_tag_receipt.py`, and the PR `lint` job checks that it still derives. The tag run still runs everything a release needs, from its own run: `core-1` (the only Linux CIRISCache save, #895), every wheel, iOS and android build, `lint` and `license-audit` (mobile-release requires them, and an advisory can publish between the PR run and the tag, as RUSTSEC-2026-0459 did before v61.1.0), the manifest sign + register and the attestations. Provenance names the run that built the bytes, so no artifact is taken from the PR run. Any error falls back to the full run. A main push run's whole-run skip is unchanged.
- **`release_finish.sh` waits up to 360 min for the tag run** (`FINISH_TIMEOUT_MIN`, was 180). The v61.1.0 finish exited 12 with nothing wrong.

### Removed

- **Five `deny.toml` advisory ignores that matched no crate** (all features, every target): RUSTSEC-2026-0190 (anyhow 1.0.103 carries the fix), RUSTSEC-2025-0134 (rustls-pemfile), and RUSTSEC-2026-0098 / 0099 / 0104 (rustls-webpki). A stale ignore would silently re-cover its advisory if a dependency change brought an affected version back.

### Tested

- **I71's removal window no longer races a loaded box.** `i71_rotation_keys_on_effective_at` (sqlite, postgres) needs one epoch minted after a removal is recorded and before it takes effect. The window was 400 ms; under certify's co-tenant load the admit, bump and seal outran it and the premise assertion went red on postgres. The window is now 3 s, inside `COMMUNITY_REVOCATION_MAX_FUTURE_SKEW_SECS` (60 s), and the test sleeps until `effective_at` rather than a fixed 500 ms. What it witnesses is unchanged.

## [61.2.0] - 2026-11-09

### Security

- **RUSTSEC-2026-0459 is cleared: rusqlite 0.41.1 / libsqlite3-sys 0.39.1, with CIRISVerify v22.2.0 (CIRISPersist#1241).** Bundled SQLite before 3.54.0 reads uninitialized page-cache memory when a database is opened beside a crafted `-wal` file of another page size. Exploiting it needs local write access next to the database. 61.1.0 shipped with the advisory ignored because the fix could not land alone: `links = "sqlite3"` allows one libsqlite3-sys per graph, and CIRISVerify pinned rusqlite 0.31. CIRISVerify v22.2.0 moves to rusqlite 0.41, so persist's seven CIRISVerify pins move to that tag together. refinery 0.9.2 accepts rusqlite only up to 0.39, so refinery moves to 0.10. The bundled SQLite is now 3.54.1 on Android and Windows; other targets link the platform's SQLite, as before. The `deny.toml` ignore is gone. No persist source changed for rusqlite 0.41; the sqlite and postgres lib suites, encrypted-kv and the pyo3 lane pass unchanged.
- **MSRV 1.83 → 1.92.** refinery 0.10 needs Rust 1.92. The pinned toolchain stays 1.97.0. The higher MSRV in `clippy.toml` turns on `manual_is_multiple_of` and `manual_noop_waker`; their sites are fixed.


### Changed

- **A raw-layout capsule is named for the persist build that laid it out (CIRISPersist#1242).** Seven `PyEngine` capsules hand the consumer a raw Rust value that it reads with its own compiled copy of persist: `outbound_queue_capsule` and `blob_storage_capsule` (an `engine::BackendDispatch`, so `Arc<SqliteBackend>` / `Arc<PostgresBackend>`), `local_signer_capsule` (`Arc<LocalSigner>`), `keyring_signer_capsule` (`KeyringSignerHandle`), `federation_directory_capsule` and `trust_scoring_capsule` (`Arc<dyn FederationDirectory>` / `Arc<dyn TrustScoring>`, whose vtables are persist's build's), and `runtime_handle_capsule` (a `tokio::runtime::Handle`). Between two persist builds a moved private field is undefined behaviour that raises no error, and 61.1.0 moved one (`PostgresBackend`, #1231). Each is now named `ciris_persist::<capsule>@<CARGO_PKG_VERSION>`, for example `ciris_persist::outbound_queue@61.2.0`, from the constants in the new `ffi::capsule_names` (`OUTBOUND_QUEUE`, `BLOB_STORAGE`, `LOCAL_SIGNER`, `KEYRING_SIGNER`, `FEDERATION_DIRECTORY`, `TRUST_SCORING`, `RUNTIME_HANDLE`; `RAW_LAYOUT_CAPSULES` maps each method to its name). `ffi::capsule_names::checked_pointer(&capsule, expected)` is the consumer's unwrap: it returns the payload pointer only for a capsule named exactly `expected`, and otherwise raises a `TypeError` led by `capsule_version_skew` that names the consumer's persist version, the name it asked for and the name the capsule carries, before anything is dereferenced. A consumer that compiled persist 61.2.0 and runs beside a 61.3.0 wheel is refused at the unwrap instead of reading the wrong offsets. The version binds persist's types and, through the one CIRISVerify tag persist pins, `ciris-keyring`'s; it does not bind the consumer's `tokio` or `rustc`. The ABI-versioned capsules (`directory_ops_capsule`, `outbound_queue_ops_capsule`, `signer_ops_capsule`, `executor_capsule`) are unchanged, `_v1` names included. **A consumer that asks for the old unversioned name is refused, and one that passes the capsule's own name back to `pointer_checked` is not protected at all.** I1700 (every name carries the version), I1701 (another version, the unversioned name and a sibling's name are refused before any dereference), I1702 (the exact name is accepted), I1703 (every raw-layout capsule `PyEngine` builds carries its name, on sqlite and postgres), I1704 (no build site spells an unversioned name).

### Tested

- **The self-roster's late-joiner divergence is witnessed, not fixed (CIRISPersist#1159, still open).** On a device that joins later, its own add can arrive before an earlier one. The device then holds the earlier add as a pending proposal, which leaves that add's proposer with an open proposal and refuses a quorum-met eviction (`proposer_has_open_proposal`). CC 3.3.6.3 counts thresholds over the roster at the decision, and `asserted_at` is signer-chosen, so re-judging an add at its signed instant would let a stolen key backdate itself onto the roster. The divergence is bounded: the held add lands by the lone path after `W_self`, and the sweep then lands the eviction. I1710–I1712 (sqlite, postgres): three nodes in the T10 shape; the in-order node lands the eviction, a fresh node fed the whole stream agrees at once, and the late joiner refuses at first and converges after `W_self`. I1713: a backdated add is decided on the roster now. A fold that does not depend on arrival order needs new carried evidence or a CC ruling.

#### Adoption

- **Edge:** a raw-layout capsule unwraps only against the persist version Edge compiled. Build Edge against the same ciris-persist version as the wheel it runs beside, and unwrap with `ciris_persist::ffi::capsule_names::checked_pointer(&cap, ciris_persist::ffi::capsule_names::<CONST>)` (or `pointer_checked(Some(<CONST>))`) in place of passing `cap.name()` back, or move to `outbound_queue_ops_capsule` (CIRISEdge#960), which dispatches inside persist's `.so` and is not version-bound.

## [61.1.0] - 2026-11-09

### Added

- **A since-cursor feed of the announced roster (CIRISPersist#1163, CC 5.4.6).** `FederationDirectory::list_owner_bindings_since(since, limit)` pages the attestation serve stream (a `ServePosition`, `(admitted_at, attestation_id)`, exclusive, as `list_attestations_since`) over the rows that can change an owner binding: every owner-binding `delegates_to`, and every `withdraws` / `recants` / `supersedes` attested to a node an owner binding names. Each node the page touches comes back once, at its last row in the page, with its state folded now by the new `admission::announced_owner_state`: `Announced { owner_key_id }` (a live owner binding carried at `cohort_scope: federation`, and the node's one owner by `owner_of`), `NotAnnounced`, or `AmbiguousOwner`. A node whose fold fails at the read is `Unresolved { reason }`, an item and not a failed page, so one bad node cannot stall the cursor; the consumer keeps what it held for that node and re-asks `announced_owner_state`. The item is a state, not a delta, so a consumer upserts by node. A withdrawn or recanted binding is a row admitted at a new serve position, so the removal arrives through the same cursor as `NotAnnounced`. A page is at most 500 candidate rows, because each node it touches costs one fold; a page size outside [1, 500] is refused with a message led by `serve_limit_out_of_range`. The page is a `ServePage<OwnerBindingChange>` (`items`, `next_cursor`, `high_water`). The canonical's announced-relay pass walked every person each minute; it now applies the rows since its cursor. I1575 to I1578 and I1672 (the failed fold); I1674 holds the feed's owner-binding marker SQL equal to `admission::is_owner_binding_envelope` over a set of envelopes on sqlite and postgres. No migration.
- **`list_attestations_since` narrowed by family (CIRISPersist#1190, Edge v44, CIRISConstitution#198 §5).** `FederationDirectory::list_attestations_since_by_prefixes(since, family_prefixes, limit)` returns the served rows whose family starts with one of `family_prefixes`. The family is `row_type::claim_token`'s, the one every family-keyed gate asks (CC 2.4): a `scores` row's `dimension`, any other row's `attestation_type`, a composer's verb included. So both shapes of a family are selected by one prefix, and a non-`scores` row is never selected by a `dimension` it carries. Same `ServePosition` cursor as `list_attestations_since`, and the same serve rule (federation tier, no unregistered type under enforcement (CC 2.4), no purge-tombstoned row the tombstone is not void for), now spelled once (`read_plan::serve_rule_parts`) and used by `list_attestations_since` on both backends, the #1225 subject read and both new reads. A prefix is a byte prefix, matched as a half-open range, never `LIKE`. Refused, the message led by a stable token: no prefix, an empty prefix, more than 64 prefixes (`serve_prefixes_refused`); a page size outside [1, 10000] (`serve_limit_out_of_range`). The page is a `ServePage<ServedAttestation>`. Its `high_water` (where to resume once nothing remains: the stream's head, so a sparse family does not rescan every other family on each poll; `ServePosition::origin()` for an empty stream) is exact on sqlite, whose one writer assigns the serve position inside its transaction. On postgres the position is assigned before the write transaction, so rows commit out of position order and a high water at the head could skip a row that commits late: there the head is clamped to `read clock − 30 s`, below which every position has committed (a lag window, because in-flight positions are invisible to a reader; the 30 s bound is the write door's, BELIEVED, not enforced). A resume re-reads at most the last 30 s of the stream. Both new reads share one statement builder for both dialects (`read_plan::serve_stream_statement`) and walk V130's `federation_attestations_admitted` index. I1570 to I1579, I1670 (the selection is `claim_token`'s row for row), I1671 (postgres: a high water taken while a lower position is in flight does not pass it). No migration.
- **`high_water` on both pages.** `next_cursor` is present exactly when more remain. When none does, `high_water` is the stream's head at the read (read before the page), so a consumer of a sparse narrowing resumes past the rows it has already ruled out instead of rescanning every other row since its last match on each poll.

- **Read attribution by caller (CIRISPersist#1235, Bridge, Server).** Bridge's 61.0.4 harness recorded 187,251 reads in 45 minutes, 92% with no caller, and `attestation_query` alone moved 58.8 MB per 30 s. A host can now name who a read is for: `observe::Caller::new(label)` validates and interns a short label (1 to 48 bytes of `[a-z][a-z0-9_.:-]*`, not `unattributed`; a malformed label is refused, never counted as absent), and `observe::caller_scope(caller, fut)` credits every door read `fut` makes on its task to `(backend, door, caller)`. Nested scopes: the innermost wins. `observe::ThreadCallerScope` and `observe::set_thread_caller` do the same for a thread that drives persist's futures itself, which is how the PyO3 surface attributes: every Engine method polls its read on the calling thread. A task scope wins over a thread scope. Past 32 distinct labels per process every new label is counted under `other`. The directory capsule carries the caller in force at `build_op` onto the worker that polls the op. With no scope set a read costs one task-local probe and one thread-local read, and no atomic: the `unattributed` share is derived when the snapshot is taken. Witnesses I1580 to I1588 (sqlite and postgres for the door reads, the capsule on sqlite).

- **Split debuginfo for the linux wheels (CIRISPersist#1234, Bridge).** Each release now carries `ciris_persist-<v>-linux-{x86_64,aarch64}.abi3.so.debug`: the full symbol table and persist's line tables for the wheel's stripped `ciris_persist.abi3.so`, with the same GNU build-id, named by the `.so`'s `.gnu_debuglink`. Bridge's 61.0.4 harness put 31% of peak CPU in the native module and could not split it by function. The files are release assets, listed in `SHA256SUMS`, with SLSA build provenance like the wheels and tarballs. `scripts/verify_release.sh`, which `release_finish.sh` runs, verifies their provenance, checks their `SHA256SUMS` lines, and checks that each one's build-id is the build-id of the `.so` in its target's wheel. The linux wheel is built once, unstripped, and `scripts/split_wheel_debuginfo.py` derives the shipped stripped `.so` and the debug file from that one link before the wheel is uploaded, signed or registered, so the registered and attested hash is still the hash of the wheel that ships. Install and use: docs/RELEASE.md "Symbolizing persist frames".

- **An adversarial review checklist for federation trust and admission (CIRISPersist#1229).** `docs/ADVERSARIAL_REVIEW_CHECKLIST.md` takes the five questions an external review asked (can Sybil identities acquire trust, can quorum voting be manipulated, can a compromised steward capture authority, does revocation propagate across disconnected nodes, do SQLite and PostgreSQL enforce the same authorization) and ties each to its constitutional rule (CC 4.4.3.4.3, 4.4.3.8, 5.4.6; 4.5.13, 3.1.3.2, 6.1.9; 1.13.2, 4.2, 4.5.1; 2.4.1.1; the no-backend-only-door rule) and to the witnesses persist holds, by invariant and test name, with their backends. It adds the 61.1.0 rows: #1218 H1 (I1600, I1601, I1603, I1604), #1233 (I1560–I1568), #1174 (I1590–I1596, I1607), H3 (I1605/I1606), #1238 (I1660–I1663) and #1239 (I1569). Fifteen gaps are listed as gaps, not defects, among them no two-node partition-and-remerge test with a late revocation, no mesh story trace replayed on both backends, no witness for leaving or founding a root, and parity counts that are reported but not asserted. A docs row is added to the README.

### Changed

- **Hybrid-required is the only verifier policy a caller can pass (CIRISPersist#1233, CIRISEdge#957, CIRISAgent#1348; CC 5.3.2.4.3.1).** `Engine.verify_hybrid`, `Engine.verify_hybrid_via_directory`, and `verify_signed_key_record` / `verify_signed_attestation` / `verify_signed_revocation` (which route through it) refuse every `policy` except `"strict"` with `ValueError("verify_policy_violation")`, before any decode, directory lookup or crypto. The capsule op `DirectoryOp::VerifyHybridViaDirectory` refuses every `HybridPolicy` except `Strict` inside `HybridVerify`, with a message led by `verify_policy_violation`. The Rust API refuses them too: `verify::hybrid::verify_hybrid`, `verify_hybrid_via_directory` (before the directory lookup) and `verify::ed25519::verify_trace_hybrid` (before the trace is canonicalized) return the new `VerifyError::PolicyViolation { policy }`, whose `kind()` is `verify_policy_violation`. Every one of these paths asks the one check, `verify::hybrid::require_strict_policy`, which now returns that `VerifyError` instead of a `String`. Persist's two pinned classical-only planes (`audit::verify::verify_entry_signature` and `cirisnode::verify::verify_envelope_signed`) call a crate-private policy-taking twin and are unchanged. A Rust caller that matches `VerifyError` exhaustively needs an arm for the new variant. The arguments and the wire field stay until v62 removes them. I1560–I1563 cover the Python doors on sqlite and postgres, the capsule, and the wheel; I1568 covers the Rust API (unit, trace, and `verify_hybrid_via_directory` on sqlite and postgres).
- **The audit plane's hybrid gate is the signed tree head (CIRISPersist#1233; CC 5.3.1).** `merkle_store` refuses a NEW head without its ML-DSA-65 half where it is stored (`store_sth`), on sqlite and postgres. `HybridSignature` already makes a removed half undecodable; the new shape check (`require_hybrid_sth`) refuses an empty or wrong-length half, another PQC algorithm, and `mode: ClassicalOnly`, with `audit_sth_not_hybrid`. New `verify_audit_sth(sth, ed25519_pubkey_b64, ml_dsa_65_pubkey_b64)` verifies a head hybrid-Strict against the signer the verifier pinned, never the keys the head carries. A head already stored is served as itself (CC 2.6.1.8: an earlier form verifies as itself for rows anchored before the cutover): `latest_sth`, and so `AuditService::current_sth`, the trust-grant inclusion proof and `audit_chain_proof`, ask no shape gate, so a tenant whose head an earlier build stored keeps its proofs and can still append, and `verify_audit_sth` refuses that head. A head written after the gate cannot lack its half, since `store_sth` refuses it. I1564–I1566.
- **`audit_chain_proof` no longer serves an unreadable head as no head.** It folded every `current_sth` error to `head_signature: None`, so a stored head that did not decode came back as the chain with no head. That error now propagates. Only `audit::Error::NotImplemented` (an audit backend with no head surface) is still `None`. I1567 on sqlite and postgres: a genuine head is served; a stored head without its ML-DSA-65 half is served as itself and `verify_audit_sth` refuses it; a head that does not decode is an error.
- **The PINNED notes in `audit::verify` and `cirisnode::verify` say where the gate is.** Per-entry Ed25519 on an `AuditEntry` is an inner signature under the hybrid-signed head, not a gap. The cirisnode envelope check is a classical-only accommodation on federation-tier rows and becomes conformant in v62, when a `ContributorId` resolves to a hybrid `federation_keys` record. Neither policy argument changes; both now reach the verify through the crate-private `verify_hybrid_with_policy`, since the public `verify_hybrid` refuses `Ed25519Fallback`.

### Fixed

- **RUSTSEC-2026-0459 is ignored in `deny.toml` until CIRISPersist#1241.** Bundled SQLite before 3.54.0 can return uninitialized page-cache memory when a database is opened beside a crafted `-wal` of another page size. The attacker has to write files beside the database. The fix (rusqlite 0.41 / libsqlite3-sys 0.39) waits on a CIRISVerify tag off rusqlite 0.31, refinery 0.10.1 and Rust 1.92. A consumer's cargo-deny needs the same ignore until then.

- **A room counted keys, not people** (CIRISPersist#1198, CC 4.5.13, CC 3.3.6.3, `CLM-vote-once-per-person`). A tally now counts fedIDs: `federation::key_person` resolves a key to the self whose roster it belongs to, and every room vote reads that. On the reverse-quorum plane this covers ballots, objections, dismissals, recusal, the duty-holders' bench and every threshold's denominator. On the roster plane it covers `consensus::evaluate` in every protocol, for communities and families, `verify_membership_quorum` and the cosigned `withdraws` of a roster event. Two seats held by one self are one voice in the numerator and the denominator, and any key of a seated person votes and signs for them, seated or not. A key of another self counts for nothing, and neither does a key with a held revocation. An evicted device's seat stays its person's, so the person's other keys keep the voice. The trust-root chain and the licence quorum stay per key.

- **A steward tier's deadline is this node's window** (CIRISPersist#1198, as ruled). It ran from the action's signed instant; it now runs from the instant this node first held an objection to the action (V213), written in the objection's own transaction, so it closes once and never reopens, and a later objection cannot move it. A failed write of that instant fails the row, and a re-offer lands both. A held duty-holder's ruling decides at any time, including after the window closed. The tally is the same on every node holding the same rows; the tier is each node's until every window has closed. An objection held before this version keeps the earliest `admitted_at` of its action's objections.

- **A vote's count no longer depends on arrival or on a clock** (CIRISPersist#1198, CC 4.5.13 as ruled on the ticket). A person's agreeing live rows are one voice, and rows that disagree are no voice until a retraction leaves one. This retires the latest-instant fold of `governing_ballots`, including the tied instant that counted as upheld. Only a held revocation ends a key's voice: a revocation at or after the key's latest held assertion, whatever instant it names. Expiry ends nothing at the count, and `now` no longer bounds which ballots are counted, so a row dated ahead that passed the door's signed-instant gate counts at once.

- **Every verifiable vote row is admitted, and the fold voids it** (CIRISPersist#1198, as ruled). A ballot, objection or `withdraws` of one was refused by asking who its signer was, which answered by arrival order. A second device's ballot that arrives before its occurrence row is now held and counts the moment that row is held, on every node. The same holds for a ballot before its objection, an objection before its action, and a dismissal before its objection or its cosigners' standing: each is held and counts once the fold can resolve it, and one naming something never held counts for nothing. A dismissal short of its floor is held with no force, since the read re-counts it. The door still refuses a row filed against the wrong actor, one dated before a held action, and the actor's own key on a ballot, when the target is held. A `withdraws` of a ballot or a cohort objection by another key is admitted with no admission rule, and the fold honours it only from a key of the author's fedID. A `recants` retracts a vote row as a `withdraws` does. A self roster's objections are unchanged.

I1525–I1539 cover both planes on sqlite and postgres through the doors, and 720 orders of six rows fold to one answer.

- **A foreign copy of the Postgres checkout no longer spawns on a raw tokio `Handle` from persist (CIRISPersist#1231, Edge cohabitation SIGSEGV).** `PostgresBackend` kept the runtime it was built on as a raw `tokio::runtime::Handle` for the checkout's timer. Edge links persist as an rlib, so Edge's `.so` compiles its own copy of `checkout_bounded` against its own tokio. On persist's executor worker, where Edge's tokio has no runtime, that copy called `spawn` on a `Handle` laid out by persist's tokio (1.54 vs 1.53) and crashed in `OwnedTasks` (rc=-11 in every postgres conformance script that runs `init_edge_runtime`). The backend now holds an `Arc<dyn PersistRuntimeTimer>` that persist's `.so` builds. The timer's `sleep`, and the `poll` and `drop` of the future it returns, run at the vtable persist wrote, on persist's tokio. This is the shape of the #705 pool connector. A losing timer is aborted, as before. `get_client`'s retry backoff takes the same path when it is polled off a runtime, where `tokio::time::sleep` panicked. Callers on a runtime see no change.

- **A `withdraws` that arrived before its target could retire a row its subject may not withdraw** (CIRISPersist#1218, CC 2.4.1.1, CC rc15 standing rules). The door refuses a subject's `withdraws` of a `capacity:`, `detection:`, `licensure:`, `revocation:`, `moderation:`, `hard_case:`, `slashing:` or `takedown_notice:` row, and of a cosigned act, but it can ask only when the target is held. A `withdraws` that arrived first was admitted with no rule, and once the target landed the retraction fold retired it on the subject's word. The fold now asks the door's own predicate, `precedence::subject_withdraws_carved_out`, so such a target is retired only by its producer, or by a rule the door stamped that is not a subject rule (1, the producer's principal; 5, the CC 3.2 recovery ceremony). A subject's `withdraws` of such a row that an earlier version stamped rule 2, 3 or 4 no longer retires it. A cosigned group-plane row and an `identity:occurrence:v1` row keep their own planes' rules. The predicate classifies the row by `row_type::claim_token`, so a type-slot `capacity:*` row is carved out as its `scores` twin is (and `reverse_quorum::is_vote_row` classifies the same way).

- **A peer could supply a `withdraws` row's admission rule** (CIRISPersist#1218, CC 2.4.1.1). `withdraws_admission_rule` is this node's record of which rule its door admitted a `withdraws` under, and no signature covers it. The door overwrote it when the target was held, but kept the offered value when the target was not, so a `withdraws` replicated ahead of its target with a forged rule 1 or 5 retired a row its signer had no standing over. The door now writes the rule on every row it stores, through `put_attestation` and `apply_replicated_attestation` alike: unset for a `withdraws` whose target is not held, and for every other type.

- **Past its producer, only the door's stamp lets a `withdraws` retire a row** (CIRISPersist#1218 as ruled, CC 2.4.1.1, CC 3.2). A `withdraws` that arrived before its target carries no rule, and the retraction fold used to honour it anyway when its signer was named in the target's `subject_key_ids` (the subject arm). That arm had no door behind it. A node named as the subject of its own owner-binding could send its `withdraws` ahead of the binding and shed its owner once both were held, where in order the door sends that `withdraws` to the CC 3.2 recovery ceremony and refuses it. `precedence::retraction_entitled` now honours an unstamped `withdraws` only from the target's producer, for every target. The rule this node's door stamps at admission, with the target held, is the only other authority. A held row is never rewritten (FSD 5.8), so a deferred `withdraws` stays unstamped when its target arrives. The folds that read it (`retracted_edge_ids`, the owner-binding walk and `owner_of`, `goal_projection`, `community_trust_consent`) follow; `migration::fold_retractions` already asked for a stamp across attesters. **This is fail-closed and order-dependent, and v62 owns it:** an honest non-producer `withdraws` (a subject's of a plain row about them, a proxy's) that arrived before its target retires nothing on that node, while a node that received the two in order stamped it and retires. The bytes plane (`blob_tombstone::retiring_composer`) re-asks the door at read time (I150) and is unchanged. I1600–I1604 on sqlite and postgres; I1604 is the owner-binding case.

- **A self-roster proposal could be held without its window** (CIRISPersist#1220, CC 3.3.6.3, V199). The proposal's receipt, the instant this node first held it and so the start of its lone-path window, was written after the row committed, and a failed write left the proposal held with no window: it never landed and the sweep never found it. The receipt is now written in the row's own transaction on sqlite and postgres, so a failed receipt fails the row and a re-offer lands both. This follows the vote-window fix of CIRISPersist#1198. The after-commit note remains only to heal a proposal an earlier version held without its receipt, when that proposal is offered again.
- **Both receipt windows a row opens start at one instant.** A cohort objection's vote window (V213, CIRISPersist#1198) started at the door's receipt clock and a self-roster proposal's (V199) at a second clock read inside the plan. Both now take `attestation_admit::first_held_instant(received_at)`: the door's one clock read, at microseconds, the precision both backends store. The plan reads no clock of its own (CIRISPersist#934), and `store::parity`'s `PLAN_INSTANTS` pins the row. The sqlite spelling of both is `first_held_instant_text`.

- **A `scores`-form row meets every gate its classic-form twin meets (CIRISPersist#1174, the v62 family census).** Four gates keyed on the `attestation_type` slot or a prefix string, so a row carrying its family in the envelope `dimension` met none of them. Each now asks the one family classifier, `row_type::claim_token` (a `scores` row's `dimension`, any other row's type; `row_type::claim_token_of` over the two parts, `row_type::claim_token_under` for a stem):
  - the `health:liveness:` self-emission ban (CC 3.1.9.4): a service attesting its own liveness is refused `invariant_registry_self_emission_forbidden` in either form;
  - the `hard_case:` emitter rule (CC 3.1.9.4): in either form the signer's `identity_type` contains `substrate_persist` or `node` (`admission::HARD_CASE_EMITTER_IDENTITY_TYPES`; `node` is the key persist's own hard_case door signs with), and a row about another party needs `infra:record_hard_case` conferred. A peer's `scores` row about a third party no longer lands in `hard_case_events`. The classic form now also admits a `node` key's row about itself;
  - the substrate self-report families (`system:`, `audit_chain:`, `corpus_health:`, `identity_continuity:`, `federation_directory:`; CC 3.4.3) describe the substrate that signs them: a row whose `attested_key_id` is not its signer is refused `federation_dimension_rejected` / `substrate_self_report_names_another_party` (`admission::check_substrate_self_report_attester`; the token is appended to `dimension_rejected_reason::ALL`, terminal). **Enforced for a node's own writes** (the local-tier door, `put_attestation_authored`, the promotion that crosses a local row); **reported on replicated and peer-offered rows until v62** (`put_attestation`, `apply_replicated_attestation`, a sync: admitted, logged with the token, counted under `persist_substrate_self_report_would_refuse_total{type_stem}`, served by `row_type_report` as `substrate_self_report_would_refuse`), so a peer that has not upgraded is not cut off. `admission::check_substrate_self_report_attester_at` takes the door (`SelfReportDoor`). I1593 (refused at the node's own door), I1607 (a peer's admitted and reported; the local-tier door refuses);
  - `trace_summary:` (CC 3.1.5, the same CC 3.4.5 reserved rule as `trace:`): the signer must be among `subject_key_ids`, else `federation_trace_dimension_invalid`. The `trace:` gate also reads a row carrying `trace:*` in its type slot (`admission::trace_family_token`).
- The local write door refuses a `hard_case:` family in the type slot as well as in the dimension.

- **The cohort revoke door can carry the one-voice countersign (CIRISPersist#1226, CIRISConformance test_263; CC rc14 4.4.3.2.8, `CLM-affiliation-one-voice-countersign`).** `RevokeSpec` had one authority signature and no co-signature list, so `revoke_member` (PyO3 `cohort_revoke_member`, `cohort_swap_member`'s removal) could not remove a member from an affiliation with one deciding seat: the seat alone is refused `affiliation_countersign_missing`, and the designated official's countersign had nowhere to ride. `RevokeSpec` now takes `cosignatures`, the same `RosterCosignature` list `AdmitSpec` and `put_community_json` take, each over the same revocation `signing_envelope()`. `revoke_member` hands them to the family or community revocation door, which verifies each against its signer's registered keys and counts only verified signers toward the group's standing and the one-voice countersign. A `self` removal carrying a co-signature is refused with the new `federation::Error::RevokeMemberRefused { reason, detail }` (kind `federation_revoke_member_refused`; Python `ValueError("federation_revoke_member_refused: self_removal_cosignatures_refused")`), whose `reason` is the stable token `cohort::SELF_REMOVAL_COSIGNATURES_REFUSED`: that path has no gate to count it. `RevokeSpec::signing_envelope(cohort, group, removed)` is the bytes the authority and every co-signer sign, built by the same `RevokeSpec::family_revocation` / `community_revocation` the door stores, so a signer cannot sign a row the door does not build. The countersign is a second PERSON (CIRISPersist#1198 person counting): an official key that is a device on the seat holder's own self roster is one voice with the seat and is refused `affiliation_countersign_missing` (I1616). A removal the removed member co-signed is their own leave and needs no official (I1617).

- **A hard_case record over an id a peer's row holds was dropped in silence** (61.1 review H3). A hard_case row's id is derived from its event's `event_id`, and the writer inserts it if absent. Two nodes that observe one membership removal derive the same `event_id`, and a peer can pre-claim one, so a peer's replicated row under the id this node's record derives made `record_hard_case` (and every in-transaction emitter: an erasure, a peer removal, a membership change) return `Ok` having written nothing. On sqlite and postgres the writer now reads the held row's signer. When another key signed it, this node's record is written under an emitter-bound id, `hard_case::hard_case_attestation_id_for_emitter(emitter_key_id, event_id)` (a domain-separated preimage, `ciris:hard-case:emitter:v1:`, that the v1 derivation cannot produce and no other key can pre-claim), the write is logged with `hard_case_id_held_by_foreign_row` and counted (`persist_hard_case_foreign_occupant_fallback_total`), and the act commits. The foreign row stays where it is, for an operator to purge. A re-record of an event this node already holds under its own key is still a no-op. Readers ask both ids (`hard_case::hard_case_ids_for`, `hard_case::held_record_of`), the projection accepts a row at either, and `hard_case_events` (one row per `event_id`) keeps an emitter-bound row over the v1 row, then the lower id, in the live write and the rebuild alike (`hard_case::projection_outranks`). The v1 derivation is unchanged (v62 moves every record to an emitter-bound id, CIRISPersist#1237). I1605/I1606 on sqlite and postgres.

- **`FaultInjectingDirectory` reaches the backend's `list_attestations_naming_by_dimension` (CIRISPersist#1232, Edge).** 61.0.5 (#1225) added the read as a defaulted-`Unsupported` method but left it out of `DELEGATED_DEFAULTS` in `scripts/gen_directory_double.py`, so the double inherited the default and answered `Unsupported` with no fault declared. It is now delegated (the double is regenerated), and I1650/I1651 witness on sqlite and postgres that the un-faulted double serves the backend's pages and that a declared fault still answers first. The generator no longer depends on someone listing a new leaf: a defaulted method whose body is exactly `Err(Error::Unsupported { .. })` (after any `let _ = ...;` of its arguments) composes nothing through `self`, so it is found and delegated. `DELEGATED_DEFAULTS` keeps only the leaves whose default is something else (six: a no-op, `None`, "none held", a generic `Backend` error), and a new `NOT_DELEGATED` (empty) names any `Unsupported`-bodied default the double must still not delegate. The double now delegates 135 methods, up from 97: every method delegated before still is, and 38 `Unsupported`-defaulted leaves nobody had listed (the purge, consent-peer, announced-peer, scores, signed-community/family feed and `_v31` reseal reads and writes among them) now reach the backend instead of answering `Unsupported` with no fault declared.

- **A second process writing the same SQLite file no longer fails at once with `SQLITE_BUSY` (CIRISPersist#1238, Edge's darwin×sqlite cohabitation failure).** 65 write transactions in `sqlite.rs`, and one each in the secrets and telemetry stores, began with rusqlite's `Connection::transaction()`, which is `BEGIN DEFERRED`. A body that reads before it writes (`store_planned_key_record` reads `sqlite_next_key_serve_position`, then INSERTs) holds a read snapshot when it reaches its first write, and SQLite does not run the busy handler for that lock upgrade. So when another process held the write lock the upgrade failed within milliseconds, and `busy_timeout = 30000` never applied: with one process holding `BEGIN IMMEDIATE` for 2 s, Edge's `register_self_federation_key` failed `federation_backend` in 1–3 ms, 3 runs of 3, and 4 processes × 15 registrations gave 23 failures. Every write transaction now begins through one helper, `store::sqlite_conn_model::write_tx`, which is `BEGIN IMMEDIATE`: the write lock is taken at `BEGIN`, where the busy handler does run, so a second writer waits up to the busy timeout. That covers the 65 sites in `sqlite.rs`, plus the accord proposal's site, which already began `IMMEDIATE` and now uses the helper, and the secrets master-key rotation and the telemetry summary prune. The other sqlite stores (audit, Merkle, retention, ledgers, tickets, tasks and the rest) already began `IMMEDIATE`. The two read-only transactions, `stream_chunks` and `list_trace_summaries`, stay deferred, on read-only connections. A from-disk gate (I1661) refuses, anywhere in `src/`, a `.transaction()` that is not awaited (rusqlite, not tokio-postgres), an `unchecked_transaction()`, `TransactionBehavior::Deferred`, `transaction_with_behavior` passed anything but `Immediate`/`Exclusive`, and a `"BEGIN"` string that is not `BEGIN IMMEDIATE`/`EXCLUSIVE`. Each permitted site is named with its reason, and the helper is pinned to `Immediate`. The conn-model gate now also refuses a write verb, `write_tx` or a `HelperWrite` call inside a closure handed to the read door (I1663). I1660 (two connections, one file): another connection holds `BEGIN IMMEDIATE` for 1 s, and the key-record door and `put_attestation` each finish after it lets go, and succeed.
- **A backend error now reaches Python with its detail (CIRISPersist#1238).** `federation_err_to_py` raised `RuntimeError("federation_backend")` and sent the detail only to `tracing::warn!`, which has no subscriber on a PyO3 host, so Edge could not tell a locked file from anything else. The message is now `federation_backend: <detail>`, for example `federation_backend: key record write <key_id>: database is locked`. The type is still `RuntimeError`. I1662.
- **`Engine.verify_trace`, the dry-run, gives ingest's verdict (CIRISPersist#1239; CC 5.3.2.4.3.1).** It called `verify_trace_via_directory`, which checks the Ed25519 half only, while `receive_and_persist` verifies both halves under `HybridPolicy::Strict`. So the dry-run accepted a trace with no PQC half, or a bad one, that ingest refuses, although its docstring said the two agreed. Ingest's verify step is now one function, `ingest::verify_trace_for_admission` (signer key by `signature_key_id`, canonicalizer by the signed `trace_schema_version`, ML-DSA-65 key from the directory by `pqc_key_id`, `verify_trace_hybrid` under `Strict`, the #225 hard cut, the error mapping), and both `receive_and_persist` and `Engine.verify_trace` call it. The two Python surfaces raise through one mapping (`ingest_err_to_py`), so the same cause raises the same type and token. The dry-run still stores nothing, releases the GIL for the whole verify, and returns `{"verified": True, "schema_version": ...}`. The FFI's `TraceKeyDirectory` shim and its canonicalizer seam are gone (the rule is `ingest::trace_canonicalizer`), and the #580 GIL gate drops the exception and the clause that paid for the shim. I1569 runs one corpus (genuine hybrid at 2.7.0 and 3.0.0, no PQC half, a corrupted ML-DSA-65 signature, a corrupted Ed25519 signature, an unknown signer) through the dry-run, ingest's verify and `receive_and_persist` on sqlite and postgres, and asserts that the no-PQC trace, which passes the classical check v61.0.5's dry-run ran, is now refused.

- **The v61.0.0 mutation run left 22 survivors, and one kept the nightly job red four nights running (CIRISPersist#1188).** Each now has a witness that turns red under its mutation, or an allow-list entry. I1620 (sqlite, postgres) is the nightly's `check_cosigned_withdraws` `subject` (`!=` to `==`): a retraction names the member its row names and a record's withdrawal names none, so under `unanimous` every other member retracts a widening without the member it seated, and under `open:self_admit` two founders dissolve a public room and one does not (CC 3.1.3.2, CC 4.5.13). I1621 (pure) pins `consensus_protocol::founders_hold_authority` and `is_canonical_form` by truth table (`quorum:0/0`, `quorum:3/2`, an empty `custom:` tail). I1622 (pure): the supersede's held-head verdict reads the head's proof and names its group (CC 3.2 T6). I1623 (sqlite, postgres, two nodes): a stranger's `withdraws` of a room's record, held before the record and so unstamped, dissolves nothing (CIRISPersist#1218 H1, CC rc14 4.4.3.2.8). I1624 (sqlite, postgres): `live_standing_proposal` re-judges at the read: a public room not under `open:self_admit`, an invitation, a resigned founder and a stranger's early `withdraws` serve or retire nothing, and a founder's occurrence key signs a live one (CC 3.2). I1625 (sqlite, postgres): a family's record names its own audience to a node that holds nothing of the family (CC 6.1.5.3); I1521 already witnessed this and is now in the scope's filter. I1626 (sqlite, postgres): a transport route displaces only its own kind (CC 3.4.7.3). The match guard in `community_dissolved_at` is allow-listed as equivalent: a listed row's record is the listed community's, by `check_canonical_group_row`. The scope filters (`scope-s1-retire`, `scope-s2-rooms`, `scope-s3-shapes`, `scope-s4b-plans`) now select these witnesses. No production code changed.

### Adoption

- **A changed answer takes a retraction.** A ballot that disagrees with the same person's earlier ballot used to replace it; now the person has no voice until one row is withdrawn or recanted. A host that lets a member re-vote must retract the old row, from any of the person's keys for a `withdraws`, and show the at-odds state.
- **Rows that used to be refused are now admitted.** A stranger's or an evicted device's ballot or objection, a second objection by one key, a stranger's `withdraws` of a vote row, a vote row naming something not held, and a dismissal short of its floor are held and count for nothing until the fold can resolve them. **Five refusal tokens are removed:** `not_a_cohort_member`, `duplicate_objection`, `target_action_unknown`, `objection_unknown` and `dismissal_quorum_short` (the matching `ObjectionRefusalReason` variants). A host that branched on them must read the fold. `record_objection_dismissal` returning `Admitted` no longer means the dismissal has force: read `DismissalQuorum` or the fold. `ActorRecused` stays for the actor's exact key where the target is held, and the actor's other devices are admitted and voided. Rates and carriage bound what void rows cost (CC 5.3.3.5, 5.4.6).
- **A held dismissal can stop clearing.** One carried by two seats of one self now counts them as one voice at every read, so it may no longer meet its floor, and the objection it dismissed stands again. This is the rule working.
- **`steward_deadline` is this node's.** The field keeps its name and shape, and two nodes can now report different values. A late duty-holder's ruling now decides, where it used to count only as a respondent's ballot.
- **An expired device keeps its voice.** A host that relied on `valid_until` to end a device's vote must revoke the device.
- **`roster_size`, `required`, `distinct_objectors`, `respondents`, `duty_holders` and `DismissalQuorum` count persons.** The fields keep their names and JSON shape; a room with two seats for one self reports fewer. `counted_ballot_ids` and `counted_objection_ids` hold one row per person, the lowest id.
- **Public Rust shapes changed.** `consensus::Ballot`, `ReverseQuorumInputs` and `RosterRules` gained `persons` (`RosterRules::of_community` and `of_family` default to the per-key count; add `.with_persons`). `community_roster_events` and `family_roster_events` take the persons as an argument. New: `community_key_selves`, `family_key_selves`, `reverse_quorum::is_vote_row`.
- **Roster events already held stay in the fold.** One admitted under the per-key count stands, and a new one is judged by persons at the door. A node on 61.0.4 refuses such an event arriving from an older node, so the two can hold different rosters until the room acts under its protocol.
- **Pass `"strict"`.** Any other `policy` now raises `verify_policy_violation`; `soft_freshness_window_seconds` and `row_age_seconds` are ignored. The agent already passes `"strict"` (CIRISAgent#1348). A capsule consumer sending `Ed25519Fallback` or `SoftFreshness` gets `HybridVerify(Err("verify_policy_violation: …"))`. v62 removes the argument.
- **`audit_chain_proof` can now raise** where a tenant's stored head is refused or unreadable; it used to return the chain with no head.
- **New reads: `list_attestations_since_by_prefixes` and `list_owner_bindings_since`, their capsule ops `DirectoryOp::ListAttestationsSinceByPrefixes` and `DirectoryOp::ListOwnerBindingsSince` (results `ServedAttestationPage` and `OwnerBindingPage`), and the same two methods on the Python `Engine` (JSON).** Append-only growth on both enums; `DIRECTORY_ABI_VERSION` is unchanged at 12. A directory that does not override either method answers `Unsupported`.
- **What the owner-binding feed cannot see.** A binding's `expires_at` or `valid_until` passing, and a change to the granter's key record or roster, change the fold's answer with no row. A consumer that needs a clock-correct roster re-asks `admission::announced_owner_state` for the nodes it holds (a handful, not every person).
- **Resume from `high_water`, not from the last item,** when `next_cursor` is absent.
- **New telemetry door labels** `list_attestations_since_by_prefixes` and `list_owner_bindings_since` on the read counters. The owner-binding feed's per-node folds count under their own doors.
- **`observe::snapshot()` gains `callers`**, additive: `reads` and `folds` keep their keys and shapes. Each entry is `{backend, door, caller, reads, rows, bytes}`, listed for each `(backend, door)` per caller that read through it, plus one `unattributed` entry for the reads under no scope; a door's entries sum to its `reads` entry. Server's `/v1/node/diagnostics/reads` serves it as is. Rust code that builds a `TelemetrySnapshot` by struct literal adds `callers`.
- **Wrap each loop's work in `caller_scope`** (Rust) or `with ciris_persist.caller_scope("label"):` (Python; also `set_caller_scope(label) -> previous`). A task you spawn does not inherit the scope: carry it with `observe::current_caller()`. A thread scope set on an async runtime's worker credits every task that worker polls, so use the thread form only where the thread blocks on persist (`block_on`, the Python call).
- **Caller labels are not metric labels.** `emit_metrics` and the telemetry catalogue are unchanged: a host-chosen label is not a closed set.
- **A subject's early `withdraws` of an adverse or cosigned row no longer retires it.** A host that read such a row as withdrawn will now read it as live, which is what the door decides when the rows arrive in order. Its contest path is `reconsideration:{grounds}` (CC 4.5.5).
- **An offered `withdraws_admission_rule` is ignored.** The door writes its own. A host that stamped the field before offering a row should stop; the offered value no longer reaches storage.
- **A `withdraws` that arrived before its target retires nothing unless its signer produced the target.** A subject's or proxy's `withdraws` replicated ahead of its target is held with no rule and stays so; on that node the target stays live in every fold and in the Live listing (the bytes plane re-derives at read time and may still withdraw bytes). A node that received the two in order retires the target. Deliver a target before the retraction where you can; v62's fold derives entitlement for the early row. A held row is never re-stamped, so its `persist_row_hash` does not change.
- **A hard_case record whose v1 id a foreign row holds lands under its emitter-bound id.** The act commits, a warning carries `hard_case_id_held_by_foreign_row`, and the counter moves. Look a record up with `hard_case::held_record_of` (or both of `hard_case_ids_for`), not the v1 id alone. `hard_case_events` lists the emitter-bound record for that `event_id`. An operator may purge the foreign row; nothing depends on it.
- **After a node key rotation, a re-record of an event the old key recorded is foreign by signer**, so it lands under the emitter-bound id of the new key. This is expected: the event then has a record under each key.
- **A `self` removal with co-signatures is refused with `federation::Error::RevokeMemberRefused`**, a new variant: a Rust caller that matches `federation::Error` exhaustively needs an arm for it. Its `reason` is `self_removal_cosignatures_refused`; Python raises `ValueError` with that token after the kind. Match on the token, not the message.
- **`row_type_report` gains `substrate_self_report_would_refuse`**, additive. A peer's `system:*` (and the other four families) row about another key is admitted and counted there; the same row written by this node is refused.
- **A one-voice affiliation's countersign counts persons.** An official key that is the seat holder's own device no longer satisfies it; name an official who is another person.
- **A failed self-roster receipt now fails `put_attestation`, `apply_replicated_attestation` and the roster gate (`put_identity_occurrence`)** for the proposal row, where before it was logged and the row was kept. Retry the offer.
- **A `system:*` (and the other four substrate self-report families) row about another key is refused when this node writes it, and reported when a peer's arrives** (until v62 refuses both). Write it about the signer (`attested_key_id = attesting_key_id`).
- **A `hard_case:*` row is signed by a `substrate_persist` or `node` key in either form.** A node whose own key is registered under another `identity_type` records hard_case rows locally but cannot cross them; register the node key with `node`.
- **A `trace_summary:*` row names its signer in `subject_key_ids`.**
- **`revoke_spec_json` takes `cosignatures`.** A list of `{authority_key_id, scrub_signature_classical, scrub_signature_pqc?}`, each signed over the revocation envelope with `removed_at == effective_at`, as the primary is. Absent means none, so existing payloads decode unchanged. A malformed list now raises `ValueError` (before, the member was an unknown field and was dropped unread).
- **The linux wheel's `.so` bytes are produced differently.** It is now `objcopy --strip-all` of an unstripped link with line tables, plus a `.gnu_debuglink` section, where it was the linker's `-s` output. Its loaded segments are what the link produced; its build-id is the unstripped link's. The macOS and Windows wheels are built as before. `pyproject.toml` no longer sets `[tool.maturin] strip = true`; a source build is still stripped by `[profile.release] strip = "symbols"`.
- **No API change.** Edge's 44.1 defense (polling persist-executor futures inside an Edge tokio context) remains correct, but persist no longer depends on it. Any foreign caller that polls a checkout off a runtime it owns now reaches persist's runtime only through persist's own code.
- **Several processes can write one SQLite file.** A writer that finds the file locked now waits up to the busy timeout (30 s) instead of failing, so Edge can drop the serialized startup that CIRISConformance PR #106 added to work around this. The first migration of a NEW file is outside this fix: refinery runs it in its own transactions. Two processes that both create and migrate the same fresh file at once still race, so let one process migrate first. A long write in one process now delays the others by up to its own length.
- **Match a backend error on its leading kind.** The message is `federation_backend: <detail>`. A host that compared the whole string to `federation_backend` must match on the prefix (`str(e).startswith("federation_backend")`) or on the token before the first `:`. The detail is diagnostic text, not a stable token.
- **`Engine.verify_trace` now refuses what ingest refuses.** A trace with no PQC half raises `ValueError("verify_hybrid_required")`; a bad ML-DSA-65 or Ed25519 signature, or a failed read of the PQC key, raises `ValueError("verify_hybrid_failed")`; a PQC signature without a resolvable `pqc_key_id` raises `ValueError("verify_unknown_key")`. Before, the first two returned `{"verified": True}` if the Ed25519 half verified. `verify_signature_mismatch`, `verify_invalid_signature`, `verify_canonicalization_internal` and `verify_unsupported_schema_version` no longer come from this method (a canonicalization failure is `verify_hybrid_failed`, as in ingest). A failed read of the signer's key now raises `RuntimeError` with the store token (`store_backend`), as `receive_and_persist` does, where it was `ValueError("verify_invalid_signature")`. A caller that ran the dry-run before forwarding classical-only traces must have its producer hybrid-sign them (the fleet is 100% PQC).
- **`verify::verify_trace_via_directory` is removed from the public Rust API** (and from `prelude`). It checked the classical half only. A Rust caller that verified a trace with it should call `Engine::verify_trace` from Python or run ingest (`IngestPipeline::receive_and_persist_with`), which verify hybrid-Strict. `verify::verify_trace` (the Ed25519-half primitive) and `PublicKeyDirectory` stay public. No downstream repo on this machine (Edge, Server, Lens, Node) calls it.

## [61.0.5] - 2026-11-08

### Added

- **A read of the rows naming a key, under one dimension (CIRISPersist#1225, Edge, agent 2.20).** `FederationDirectory::list_attestations_naming_by_dimension(subject_key_id, dimension, cursor, limit)` returns the federation-tier rows whose `subject_key_ids` name the key, newest first by `(asserted_at, attestation_id)`, one page at a time; `next_cursor` is present exactly when another row exists. A relayed `membership:proposal:v1` names its invitee only as a subject, so a waking invitee could not find it except by a paced history read. It serves what `list_attestations_since` serves (federation tier, no unregistered type under enforcement, no purge-tombstoned row the tombstone is not void for), with no caller gate and no lifecycle folding: the caller's serve gate runs after it. It seeks V106's `attestation_subjects_seek`; no migration.

### Adoption

- **New read: `list_attestations_naming_by_dimension`, and its capsule op `DirectoryOp::ListAttestationsNamingByDimension` (result `Scores`).** Append-only op growth; `DIRECTORY_ABI_VERSION` is unchanged at 12. A directory that does not override the method answers `Unsupported`.
- **Order by the signer's instant.** A row dated behind a cursor already passed is found only by a read from the head, so a caller that must see late rows reads from the head each time. Anyone can name a key, so a page can be flooded: page to a budget, and treat one page as incomplete.
- **New telemetry door label** `list_attestations_naming_by_dimension` on the read counters.

## [61.0.4] - 2026-11-06

### Fixed

- **SQLite attestation reads reuse their prepared statement.** `execute_attestation_query` and the referencing read now use the statement cache, and each reader holds 128 statements. Bridge profiled a production-sized copy of the 0.5.245 candidate at 24% of CPU in `sqlite3_prepare_v2`.
- **The one-live-key route fold costs one owner read per key (Edge).** `fold_one_live_key` read `owner_of` for both keys of every pair on a destination, two attestation queries each, so a destination shared by k keys cost about k² read pairs. Production holds one with 3,281 live routes. The fold now keeps each key's owner for the call, and an ownerless row ends after its own read. Verdicts do not change.

## [61.0.3] - 2026-11-05

### Fixed

- **A room's founder could not take down chat content** (CIRISPersist#1199, CC 4.5.5). The takedown binding read a row's room only from `community_id`, and chat rows name it by `community_key_id`, so chat content bound no room and only its subjects held the duty. The binding now reads every cohort-target alias, as does the reconsideration door's read of its target. I1523 covers the founder, a delegate and another room's founder on memory, sqlite and postgres.

- **A moderator's signature alone could remove a member** (CIRISPersist#1200, CC 4.5.13). A removal is a roster change under the room's protocol, in every protocol. In a two-member `unanimous` room a delegate of one founder could remove the other. The roster door now refuses a new removal signed only by a moderator; a moderator can still admit, and can still act on content and standing to speak. Removals already admitted stay in the fold. I1524 covers the door on sqlite and postgres and the fold.

### Adoption

- **A moderator can no longer remove a member.** A host that offered this needs the room's protocol signatures instead. Removals already held stand. A node on 61.0.3 refuses such a removal arriving from an older node, so the two can hold different rosters until the room acts under its protocol. Accepted on #1200.

## [61.0.2] - 2026-11-04

### Fixed

- **A plain member of a room could moderate it** (CIRISPersist#1195, CC 4.5.4, 4.5.13). Outside `founder_only` and `open:self_admit`, `is_named_moderator`, `moderators_of` and the duty-holder reads used the room's signing set, which is its whole roster, as the holders of `moderate`, `takedown` and `review`. One member of a `majority` room could therefore act alone on any message. Holders are now the room's active, steward-bound founders and the keys they delegate each duty to, at every protocol. `community_authority_set_for` still answers who may sign, and the moderator-existence gate still asks whether the room can appoint. Roster changes and families are unchanged. I1522 covers `majority`, `unanimous` and `quorum:M/N` on sqlite and postgres, at the door.

- **Nobody could be removed from a `unanimous` room against their will** (CIRISPersist#1192, CC 3.1.3.2). The tally counted the removed member as a required voice. A removal now needs every other active member, and those voices must be a strict majority of the roster. At two members nobody is removable and resignation is the exit. A membership-change envelope that names no single member, and every admission, still needs every member. Covered at two, three and four members.

- **Evidence manifest corrected for the CC register** (CIRISPersist#1187). Five rows re-filed by decimal or claim, and two dropped rows CC already holds under other ids. No code change.

### Adoption

- **Moderation in a room with more than one member now needs an appointment.** A host that relied on any member holding a duty has its founder delegate it with `delegates_to`. A room with no active founder has no moderator and no way to appoint one yet; tracked on CIRISPersist#1195.

## [61.0.1] - 2026-11-03

### Adoption

- **An invitee's node receives the group's record while its proposal is live (CIRISPersist#1193).** No host change: CIRISEdge's park-and-re-ask of a refused `group:roster:v1` row now completes on the first offer after the proposal lands.
- **`federation::Error::KeyGrantRefused` gains `attestation_reason: Option<AttestationRefusalReason>`** (CIRISPersist#1184). When `reason` is `attestation_refused`, it carries the attestation plane's typed refusal of the carrier row (`NotInAudience`, `ConflictingAttestation`, …); for every other reason it is `None`. Python: the raised `ValueError` carries an `attestation_reason` attribute, the snake_case token or `None`. CIRISEdge branches on it instead of matching `NotInAudience` in the message (the message is unchanged). A consumer that constructs or exhaustively destructures the variant in Rust adds the field.
- **A family's record and membership events project like the retired framed planes** (CIRISPersist#1182). Before, a node could advertise these only when the row's attester was in its own publish set. Now any node holding a family's record advertises the family's record and membership events, each still narrowed per peer by `may_receive_group_plane`. CIRISEdge can drop its `attestation_is_advertised` override for group-plane dimensions and read `namespace::projection_for` instead.

### Fixed

- **An invitee's node could never receive a private family's (or a room's) record** (CIRISPersist#1193; found gating CIRISEdge v44). On 61.0.0 the #1148 receiver gate asked for the group's members from the STORED record, which the invitee's node lacks because it is the row being refused. So a proposal by the group's founder counted for nothing, and the record was `NotInAudience` forever. The record is now self-certifying on the door that judges it. `replication_audience::record_names_its_audience` admits a recipient holding a live, undeclined proposal naming one of its principals, authored by a member the OFFERED record lists (or that member's occurrence). This covers families and communities, including every non-founder joiner. A proposal by anyone the record does not list admits nothing. I1520 (two nodes, sqlite and postgres) covers the family path, its community twin and the negative leg.
- **A key-grant refusal by the attestation plane was a string** (CIRISPersist#1184). `admit_replicated_key_grant` flattened the plane's `ReplicatedAttestationOutcome::Refused { reason }` into `detail`. It now carries the reason typed (above). I1519 runs on sqlite and postgres: a conflicting copy of an admitted grant is refused with `attestation_reason: Some(ConflictingAttestation)`.
- **A family's removal reached only the members whose nodes sync with the remover's** (CIRISPersist#1182). At `cohort_scope: family`, `namespace::projection_for` resolved `group:roster:v1` and `membership:{widening,removal,resignation}:v1` to `SelfOwn`, so only the signer's nodes relayed them. A member syncing with another member's node kept the removed member on its roster. At `family` the record now projects `Cohort` and the three membership events `Global`, each still narrowed per peer by `may_receive_group_plane`. These are the four exact dimensions at `family` only: a room's rows, every other dimension and the tombstone ceiling are unchanged. I1521 covers this with three member nodes on sqlite and postgres: P removes R, Q's node receives the removal from R's node, and Q's fold drops R.
- **A postgres test could fail with `relation "cirislens.*" does not exist` under load.** `av26_concurrent_boot_advisory_lock` dropped every application schema of the shared test database to simulate a cold start, and only tests named `postgres_*` were serialized against it. It now boots in a fresh database of its own. Test harness only; no product change.

## [61.0.0] - 2026-11-02

### Adoption

- CIRISVerify 22 is required: `ciris-keyring`, `ciris-verify-core` and `ciris-crypto` are pinned at tag v22.0.0, and the wheel declares `ciris-verify>=22.0.0,<23`. A host that pins verify itself must move to 22 with persist.
- `ciris_verify_core::holonomic` is `ciris_verify_core::substrate` in verify 22, with no alias. A consumer that names verify's module directly must rename the path; persist's own re-export (`witness::admit::WitnessPreimageBuilder`) keeps its name.
- `federation::genesis::bundle::authorization_digest` returns the same 32 bytes for every bundle; a bundle it cannot project is refused `Error::GenesisBundleInvalid` in every case (a canonicalization failure was `Error::InvalidArgument`).
- New refusals: an optional signed envelope member written as an explicit JSON `null` (top level or inside the `row` mirror) is refused `federation_malformed_row` / `envelope_member_null` (Python `ValueError`); a `witnesses` member out of JCS-string order or carrying a repeat is refused `federation_set_semantics_unsorted`, and one that is not an array `envelope_member_invalid`. Producers omit an optional member instead of writing `null`, and write `witnesses[]` sorted and unique.
- `malformed_row::ALL` gains `envelope_member_null`, appended at the end; existing positions do not move.
- A family's or community's record, a membership widening and a membership revocation are rows on the attestation plane: `group:roster:v1` (attested by the group), `membership:widening:v1`, `membership:removal:v1`, and `membership:resignation:v1` when the leaving member signs the revocation. Persist mints each row from the signed object a `put_*` call stores, so the local `put_family`, `put_community`, `put_*_membership_revocation` and `put_*_membership_widening` calls are unchanged. The row carries the signed object (envelope member `group_record`, `widening` or `revocation`), its base signature is the object's authority signature, its co-signatures ride as `additional_scrubs`, and it is placed at the group: `cohort_scope` `family` or `community`, with `group_kind` and the group id (`family_key_id` / `community_key_id`) in the envelope. A `group:roster:v1` row also carries `prev_head_digest` and `charter_digest` when the record has them. A receiver re-derives the row from the object; a row that differs by one byte, or is missing a co-signature, is refused `federation_malformed_row`.
- The wire kinds `Family`, `Community`, `FamilyMembershipRevocation`, `CommunityMembershipRevocation`, `CommunityMembershipWidening` and `FamilyMembershipWidening` are retired (`RETIRED_FRAMED`). They keep their positions in the hashed vocabulary, so `REPLICATION_POLICY_HASH` does not move. An inbound object or advertisement of one of these kinds is refused `federation_envelope_kind_retired`. Their records replicate as the rows above, through `ApplyReplicatedAttestation` and the attestation cursor; their `signed_wire_index` and `known_wire_hashes` entries are deleted at migration.

  The old kind → new row mapping (also in `FSD/ROOM_ROSTER_PLANES.md` §7):

  | retired kind | row | attester → attested | `cohort_scope` | envelope member |
  |---|---|---|---|---|
  | `Family` | `group:roster:v1` | the record's signer → the family | `family` | `group_record` |
  | `Community` | `group:roster:v1` | the record's signer → the community | `community` | `group_record` |
  | `FamilyMembershipRevocation` | `membership:removal:v1` (`membership:resignation:v1` when the removed member signs) | the signer → the member removed | `family` | `revocation` |
  | `CommunityMembershipRevocation` | `membership:removal:v1` (`membership:resignation:v1` when the removed member signs) | the signer → the member removed | `community` | `revocation` |
  | `CommunityMembershipWidening` | `membership:widening:v1` | the signer → the member added | `community` | `widening` |
  | `FamilyMembershipWidening` | `membership:widening:v1` | the signer → the member added | `family` | `widening` |
- The wire kind `KeyGrant` is retired too (`RETIRED_FRAMED`, at its hashed position; `REPLICATION_POLICY_HASH` does not move). A key grant has been one `key_grant:{content,epoch,stream}:v1` `scores` row per recipient since v55.0.0, and those rows ride the `Attestation` kind. A peer's advertisement of a `KeyGrant` hash is refused `federation_envelope_kind_retired: key_grant`; V208 deletes any `signed_wire_index` or `known_wire_hashes` entry that names it. CIRISEdge matches `EnvelopeKind` exhaustively in `protocol.rs`, `serve_policy.rs`, `retention.rs` and `multimedia.rs`: the `KeyGrant` arms stay (the variant is kept), and they now name a kind that is never served, advertised or fetched framed. Treat it like the other retired kinds.
- The member listing is retired with no successor (the steward's final ruling: there is no outward member listing, and CC removes `listed`). The wire kind `CommunityMembershipListing` joins `RETIRED_FRAMED`, at its hashed position, and an advertisement of it is refused `federation_envelope_kind_retired: community_membership_listing`. These are removed with nothing replacing them: `FederationDirectory::put_community_membership_listing`, `list_community_membership_listings_for`, `listed_members` and `list_signed_community_membership_listings_since`; the capsule op `ListSignedCommunityMembershipListingsSince` and its result `SignedCommunityMembershipListings` (inside the ABI 12 break); the module `federation::listing` (`LISTED_PUBLIC` and the three `envelope_listed_*` rule tokens); the types `CommunityMembershipListing`, `SignedCommunityMembershipListing` and `ServedCommunityMembershipListing`; `verify_community_membership_listing_admission`; and `Error::MembershipListingRefused` (kind `federation_membership_listing_refused`). The listing never had a Python method. A host that served a roster view from `listed_members` serves none. A consumer that matches `federation::Error` exhaustively drops the arm.
- Persist no longer emits `listed`. `EnvelopeCore.listed` and `envelope::paths::LISTED` are removed, and `listed` leaves the envelope vocabulary's `universal_paths`. `ENVELOPE_VOCABULARY_SHA256` is now `4c5a5e8a019bc8c9c895a5b91693438aafe9066237305d07e04dd31d36596eff` (was `8064aafe…`), so CIRISServer and any consumer that asserts it re-pins.
- V209 deletes the listing kind's `signed_wire_index` and `known_wire_hashes` entries and drops `federation_community_membership_listings` (both dialects). Five upgraded local nodes held no rows when counted from disk. The rows of a node that did hold some are deleted, not migrated.
- CIRISEdge: the `CommunityMembershipListing` arms of its exhaustive `EnvelopeKind` matches (`protocol.rs`, `serve_policy.rs`, `retention.rs`, `multimedia.rs`) stay, since the variant is kept, and name a kind that is never served, advertised or fetched.
- `DIRECTORY_ABI_VERSION` is 12. These capsule ops and their results are removed: `ListSignedFamiliesSince`, `ListSignedCommunitiesSince`, `ListSignedFamilyMembershipRevocationsSince`, `ListSignedFamilyMembershipWideningsSince`, `ListSignedCommunityMembershipRevocationsSince`, `ListSignedCommunityMembershipWideningsSince` and `ApplyReplicatedCommunity` (result `ReplicatedCommunityOutcome`).
- These Python methods are removed: `Engine.list_signed_families_since`, `Engine.list_signed_communities_since`, `Engine.list_signed_family_membership_revocations_since`, `Engine.list_signed_community_membership_revocations_since` and `Engine.apply_replicated_community_json`.
- `AttestationRefusalReason` gains `GroupPlaneRefused` (`group_plane_refused`), appended. A group-plane row whose typed door did not apply its object is refused with it.
- The six `FederationDirectory::list_signed_*_since` reads for these kinds stay on the Rust trait as projection reads, now with a default body (`Unsupported`). They are no longer a replication surface. A backend that does not override one answers `Error::Unsupported`. A consumer that read a group's record or roster from these feeds reads it keyed by the group or member instead: `lookup_family` / `lookup_community`, `list_families_for_member` / `list_families_for_member_active`, `list_communities_for_member` / `list_communities_for_member_active`, and `list_family_membership_widenings_for` / `list_community_membership_widenings_for` (the revocations: `list_*_membership_revocations_for`). In Python: `lookup_family_json`, `lookup_community_json`, `list_families_for_member(_active)_json`, `list_communities_for_member(_active)_json` and `list_*_membership_revocations_for_json`. The widening reads have no Python method.
- Withdrawing a widening or removal row takes a cosigned `withdraws` under the group's `consensus_protocol`: the base scrub and `additional_scrubs`, counted over the active roster. One signature short is refused `federation_roster_authority_unauthorized` / `roster_consensus_insufficient`. A resignation can be withdrawn only by its signer. A `withdraws` of a `group:roster:v1` row means the group's dissolution, which v61 does not admit: it is refused `group_record_withdraws_refused` (Python `ValueError`), with any number of roster co-signatures, and stores nothing. Dissolution arrives with CIRISPersist#1143. An admitted retraction removes the roster event from the group's roster.
- A row of any type other than a minted `scores` row (or a `withdraws` / `recants`) that names one of the four group-plane dimensions is refused `federation_dimension_rejected` / `group_plane_row_shape`. `dimension_rejected_reason::ALL` gains the token, appended at the end (terminal, not retryable).
- `observation:access_assumption:v1` is registered at `+1.0` only (CC rc12): a row with any other score is refused `score_outside_declared_polarity`.
- `listed` is no longer a member persist types. CC rc13 removed it from CC 2.1 and the signed object; at admission it is an unknown envelope member like any other `signed:envelope-extra`: carried untyped and kept in the signed bytes, so a non-boolean value is admitted. `"listed": null` is refused `envelope_member_null` like any other explicit null.
- `membership:proposal` and `membership:acceptance` rows omit `role` when no role is offered; they wrote `"role": null` before. No cross-version break: `role: null` on those two families is still admitted and read as no role, the one exception to `envelope_member_null`, until it sunsets per CIRISPersist#1151.
- **A signed instant is `YYYY-MM-DDTHH:MM:SS.sssZ` and nothing else verifies (CC 2.6.2, the steward's strict ruling; `FSD/SIGNED_INSTANT_FORM.md`).** On an attestation, a CC 2.6.1.7 `rfc3339-ms` member (`asserted_at`, `expires_at`, `widened_at`, `valid_until`, `claimed_at`, `delegation_valid_from`, `delegation_valid_until`, `window_from`, `window_to`) or an `additional_scrubs[].cosigned_at` in any other form is refused `federation_malformed_row` / `envelope_member_invalid`, naming the member, at put, replication, the mint, promotion and the local write (the local write still stamps `expires_at` itself). There is no cut-over instant: a `+00:00` row from a v60 peer is refused. CC's `refuse_timestamp_form` vector now agrees.
- The key plane binds its instants `.sssZ`: `revocation_binding` renders `revoked_at`, `effective_at` and `scrub_timestamp` canonically and compares the raw JSON, a revocation column finer than a millisecond is refused `RevocationEnvelopeUnbound` ("sub-millisecond"; it was the microsecond), and a `revoked_after` in another form is `RevocationBoundRefusal::BoundNotRfc3339`. A key record's signed `valid_until` binds as bytes against the canonical render (v38.7.0 compared it as a parsed instant) and a sub-millisecond expiry is refused. `register_self_federation_key` writes the envelope's signed `valid_from` `.sssZ` (the record carries the same instant) and refuses a caller's `valid_from` in any other form `InvalidArgument` (Python `ValueError`); a host that passes its own `valid_from` must pass `YYYY-MM-DDTHH:MM:SS.sssZ`. v61 emits `.sssZ` `valid_from`; verification of the `valid_from` form follows the genesis re-sign in v62 (the compiled-in genesis signs it in offset form; CIRISPersist#1178). The identity occurrence's `asserted_at` / `valid_until`, the signed transport destination's `asserted_at` / `retired_at` and the touch claim's `fresh_as_of` admit only `.sssZ`. A revocation this node already holds is never re-judged and stays in force.
- `TransportDestination.asserted_at` and `retired_at` serialize `.sssZ` (`admission::signed_instant_serde`), so a producer that builds the signed route envelope from `serde_json::to_value(&route)` writes the canonical form; it must still hold the instant at the millisecond. CIRISEdge: a route envelope written with chrono's default digits (0, 3, 6 or 9) or `+00:00` is refused.
- **Key records and revocations that v59 or v60 signed are refused on form until they are re-signed.** A key record whose `registration_envelope` binds `valid_until` in any form other than `.sssZ` is refused at admission, naming the form. A revocation whose bound `revoked_at` / `effective_at` / `scrub_timestamp` is not the canonical millisecond render (v60 wrote six digits) is refused `RevocationEnvelopeUnbound`. Each arriving from a v59/v60 peer is refused until its signer re-signs it under v61. A revocation this node already holds stays in force, and it is not re-judged. A host that signs key records or revocations re-signs them on v61 before it replicates them.
- Persist's producers write `.sssZ`: `mesh_config_envelope`'s `valid_until`, the `hard_case` membership-change `effective_at` (added and removed), the founders' `amended_at`, the touch claim's `fresh_as_of`, the transform algebra's `round` on an instant (it wrote no fractional digits), and `register_self_federation_key`'s `valid_until`, which is now bound into the registration envelope (it was bound as absent while the record carried it).
- New domains for persist's own preimages; the old ones still verify as themselves. `ciris.trust.grant.v2` (`expires_at` `.sssZ`) and `ciris.trust.revocation.v2` (`revoked_at` `.sssZ`, was six digits): `admission::trust_grant_signing_bytes` / `trust_revocation_signing_bytes` return the v2 bytes and refuse a sub-millisecond instant, `trust_grant_signing_bytes_v1` / `trust_revocation_signing_bytes_v1` build the old ones, and the two doors verify v2, else v1. A signer of a trust grant or revocation signs v2. The trace scrub signature (`ingest::scrub_preimage`, #690) carries `domain: "ciris.scrub_envelope.v2"` and `scrub_timestamp` `.sssZ` (the signer truncates it to the millisecond); `ingest::scrub_preimage_v1` rebuilds the pre-v61 bytes. A verifier of trace scrub signatures (CIRISLens) rebuilds v2 for a v61 envelope.
- **Open-time pass (V211).** Every `Engine` constructor that opens a store settles stored attestation rows that fail the form (`federation::instant_form`, `Engine::settle_instant_forms`): this node's own federation-tier `scores` / `delegates_to` / `supersedes` rows are re-stated as a canonical `supersedes` naming each (the claim's own `asserted_at` kept); rows that take something away (composers, delegations, revocations, quarantine, moderation, reconsideration, slashing, objections, the accountability record, membership removal and resignation, a revoked consent) stay in force; any other row another producer signed is removed and recorded in the new ledger `federation_attestations_form_refused` (id, attester, row hash, member, value, instant; no body). Idempotent; never boot-fatal. `admission::signed_instant_form_violation` is the one predicate.
- **The Python `Engine(...)` open runs the pass too.** The first open after upgrading runs it (and the CIRISPersist#1122 agent-route sweep) on every host, through `Engine::settle_at_open`, the one leg the Rust constructors and the Python constructor share; before this the Python open ran the V211 DDL and never the pass. The counts are logged at `tracing::info` when the pass finds anything, and `Engine.settle_instant_forms_json()` (Python) runs the pass on demand and returns `{scanned, violations, healed, already_healed, heal_refused, own_left, kept_in_force, set_aside}`: idempotent, a second call re-states nothing (`healed` 0, earlier re-statements counted `already_healed`).
- **Partnership halves are `consent_record` rows (CIRISPersist#1126, CC 4.4.3.4.3.1).** `self_at_login` writes `consent:partnership_grant:v1` / `consent:partnership_accept:v1` as `{dimension, subject_kind: "consent_record", stance: "granted", subject_key_id: <the partner>, bilateral_pair_id, asserted_at}`; `kind` and `partner_occurrence_key_id` are gone. `self_at_login::partnership_grant_envelope` / `partnership_accept_envelope` take an `asserted_at`, and `partnership_envelope(dimension, partner, pair, stance, asserted_at)` builds either half or a `stance: "revoked"` end. A bare-`scores` half is refused at the federation and local doors: `federation_dimension_rejected` / `partnership_shape_retired` (appended to `dimension_rejected_reason::ALL`, terminal). Persist folds no partnership pair itself. The Python `self_at_login` output is unchanged.
- **A serve seat needs an announced owner (CIRISPersist#1101, CC 5.4.6, `CLM-serve-seat-announced`).** A widening that would seat an accord-scrubbed node in an infrastructure community without acceptance is refused `MembershipAcceptanceRefused` with rule `serve_seat_owner_unannounced` (retryable) unless a live owner binding for the node is carried at `cohort_scope: federation`, directly or by its granter's live widening. Judged at evaluation time: a later announcement satisfies it and a withdrawn one does not. The founding rule is unchanged (a genesis bundle carries no owner binding). `admission::serve_seat_owner_announced(dir, node)` and `Engine.serve_seat_owner_announced(node_key_id)` (Python) are the predicate a serve gate calls.
- **One destination, one live key; an agent announces no route (CIRISPersist#1122).** A route at an `agent`-typed key is refused `transport_destination_agent_key` (`InvalidArgument`, Python `ValueError`) at the signed apply and the unsigned local put; an occurrence write projects no route for an agent; and every route an agent key published before v61 is deleted at open. The three route reads (`list_transport_destinations_for`, `list_transport_destinations_by_destination`, `list_all_transport_destinations`) drop a route that a newer route on the same destination by a key with the same live owner displaces; keys with no owner tie still coexist (AV-42). The signed replication read is unchanged. A `FederationDirectory` implementer overrides the new `list_transport_destinations_for_unfolded`, `list_transport_destinations_by_destination_unfolded` and `list_all_transport_destinations_unfolded` (the stored rows); the public reads are default methods that fold over them. A split home retires its actor key's routes with the signed retirement it always had.
- **`register_self_federation_key` is idempotent on a restart (CIRISPersist#1146).** When the held row for the node's own key states the same Ed25519 and PQC pubkeys, `identity_type`, `identity_ref`, roles (as a set) and expiry, the call returns the `key_id` and writes nothing, so the row hash stays put. Any difference is still `Conflict`; the replicated put keeps its exact-hash rule.
- **The storage summary counts a table persist does not own (CIRISPersist#1156).** The time column is resolved against the table's real columns (`pragma_table_info` on SQLite, `information_schema.columns` with a timestamp type on Postgres), so a host's `audit_log (id, ts)` is counted with no instant and never fails the aggregate. On SQLite the bare PG spellings (`audit_log`, `detection_events`) are not persist's (`retention::ts_column_for_sqlite`). On Postgres a table outside persist's schemas (`retention::postgres::PERSIST_SCHEMAS`) is keyed by its qualified `schema.table` name and carries no instant; persist's own tables keep their bare keys. Table names are quoted, and a table dropped mid-walk is counted empty.
- `founder_only` is refused for a community above the family (CIRISPersist#1123, CC 4.5.13). `put_community` and `supersede_community` refuse a new or changed record that names it, with `federation_community_consensus_protocol_violation` (`Error::CommunityConsensusProtocolViolation`, Python `ValueError`), rule `founder_only_above_family`. This is the infrastructure token; there is no new one. Families keep `founder_only`, and so does a community record that declares `cohort_scope: affiliations` (CC 4.4.3.2.8). A room already stored under `founder_only` stays readable and folds as before, and admits exactly one event, its escape (below). A peer's version that would move a stored room onto `founder_only` is `ReplicatedCommunityOutcome::Refused { reason: DegradesConformance }`. A NEW `founder_only` room received from a peer is still admitted as data, so legacy rooms keep replicating. Counted read-only on 16 local node databases: one `founder_only` community, a CIRISServer chat room (`chat:room:v1:…`, 2026-10-31). CIRISServer creates rooms under `founder_only` and must choose another protocol.
- `open:self_admit` is a canonical `consensus_protocol` (CIRISPersist#1123; CC 4.4.3.2, 4.4.3.4.2). It is admissible only on a `public` community. A private room that names it is refused with rule `open_admission_not_public`, and a family with `federation_consensus_protocol_malformed`. V210 (both dialects) widens the `federation_communities.consensus_protocol` CHECK to admit it; on SQLite this is a staged table rebuild that keeps every row.
- Open admission is the protocol: `public_room::is_open_admission` now reads `consensus_protocol == "open:self_admit"`. The `policy_blob` member `admission` is retired (CC rc14 3.2: "there is no admission field"). A record that carries it is refused with rule `admission_member_retired`, and `public_room::PUBLIC_RULE_ADMISSION_MALFORMED` is removed. A `community:listing:v1` row still states `admission: "open"`, exactly when the room's protocol is `open:self_admit`. Counted on the same 16 databases: no public room and no `admission` member.
- Under `open:self_admit`:
  - A widening that seats one new key is admitted on that key's own signature, after their acceptance of the founder's standing proposal.
  - A founder signing for the joiner does not admit them.
  - A role change of a seated member and a removal each take at least two distinct eligible voices, not counting the member named (`consensus::OPEN_SELF_ADMIT_REMOVAL_FLOOR`).
  - A named moderator's standing does not remove anyone alone.
  - Only founders propose, and only founders sign on the room's behalf (`types::consensus_protocol::founders_hold_authority`).
  - Refusals are `federation_roster_authority_unauthorized` / `roster_consensus_insufficient`.
- Under every other protocol a self-signed admission is refused (`roster_consensus_insufficient`). This is a widening whose only signer is the member it seats or re-roles, including a seated member re-roling themselves.
- `consensus::Ballot` gains `subject: Option<&str>`, the one member a change names. A Rust consumer that builds a `Ballot` literal adds it.
- `public_room::live_standing_proposal(directory, community_key_id)` is new (CIRISPersist#1063; CC 3.2 "replicated on join, visible to everyone on request"). It is the read a member's node answers a non-member's request with. It returns a public `open:self_admit` room's live standing proposal: signed by a founder active now, not expired, not withdrawn or superseded by its proposer, the latest by signed instant. The row is servable to the requester's node, because a public room is a public group to `may_receive`, and that node admits it on its replicated door. A host serves it on request; nothing pushes it.
- Under a `reverse_quorum` protocol a membership WIDENING is reversible, as a removal already was (CIRISPersist#1100 item 2(i)). It uses the same objection fold, action reference, `m`, window and dismissals. An add's reversal must also reach the two-path count minimum of a community (2), so one objector never takes a member off. A roster that held an objected-to widening now folds without that member once enough objections land.
- Structural composers (`supersedes`, `withdraws`, `recants`) are idempotent on the ROW (CIRISPersist#1157 with #1155; CC rc14 3.1.9.4, `CLM-composer-convergent-rank`). Before, any second row with the same `(type, attester, references_attestation_id)` triple was silently dropped as a replay, so the first row a node held won and nodes that held different rows never converged. Now a replay is the same `attestation_id` with the same `original_content_hash`. A DISTINCT same-type row from the same attester on the same target is stored, and the `Live` view ranks it read-time within one audience (cohort scope and cohort target): the later `asserted_at` wins, and a tie goes to the lower `attestation_id`, bytewise. The loser stays stored and hidden, so a late-arriving winner flips every node the same way. A second edit of a placed chat message is no longer swallowed, and the latest edit is the visible head. `AttestationStore::composer_replay_held` (crate-private) now takes `(attestation_id, original_content_hash)`.
- A placement is idempotent per audience (CIRISPersist#1155). `widen_audience` answers `AlreadyWidened` when the same attester has already placed the prior in the SAME audience. Placing one `self` row into two rooms leaves BOTH placements live; before, the second room's placement was swallowed (`AlreadyWidened`, no row written). It was witnessed red on both backends before the fix. `ReplicatedAttestationOutcome::Deduplicated` stays in the enum; an exact replay of a held id resolves `Unchanged`.
- Replicated writes need the audience (CIRISPersist#1148). On a directory that has declared its node key (`FederationDirectory::node_key_id`; an `Engine` always does), the replicated doors refuse a row this node may not receive. They ask the same `may_receive` the serve side asks, for the node's own key, before any door runs:
  - `apply_replicated_attestation` and `put_attestation_synced` answer `ReplicatedAttestationOutcome::Refused { reason: NotInAudience }` (`not_in_audience`, retryable);
  - `apply_replicated_community` answers `ReplicatedCommunityOutcome::Refused { reason: NotInAudience }`.

  Key-plane rows are exempt, and so are `key_grant:{axis}:v1` rows. A key-grant row's audience is the key-grant door's own rule (`recipient_not_in_audience`), which admits it on every node hosting an occurrence of its recipient, so a self-axis grant reaches the person's other devices (I1519). The local doors are unchanged, and a directory with no node key keeps the pre-v61 behaviour.
  A replicated row is verified before its audience verdict. On the refusing branch the signature is checked first, so a forged row is `federation_federation_tier_unverified`, never `not_in_audience` (I1509). An in-audience row is verified once, by admission. On that branch a row whose attester key this node does not hold reports the retryable `AttesterKeyUnknown` instead of `NotInAudience`; a peer backs off on either. `AttestationRefusalReason` and `ReplicatedCommunityRefusal` each gain `NotInAudience`, appended (inside the ABI 12 break); a consumer that matches either exhaustively adds the arm. A group's record now names its own audience in `may_receive`: a public record reaches every peer, and a member it lists is in its audience before any node holds the record (`replication_audience::may_receive_community_record` is new).
- The owner-binding audience (CIRISPersist#1140; CC rc14 3.2, 2.4.1.2):
  - AV-84's `attested_party` arm no longer applies to a `delegates_to` row, whose attested key is the delegate by definition. Its `named_subject` arm is replaced by `subject_outside_audience` (below).
  - An owner may re-sign a node's owner-binding at any group's scope as a second owner-signed row alongside the `self` one, and every scope is an admissible audience. `owner_of` folds every live binding to the one owner.
  - The organisation-on-the-bond gate (CIRISPersist#1062) applies only to a binding of a non-node key. A NODE's binding naming a group is an audience, not an organisation's bond, and `affiliation_of_binding` ignores it.
  - A bounded-scope `delegates_to` whose attested key is a third party was refused `federation_cohort_standing_refused` / `attested_party`; it is now admitted.
- Room moderation in CC's 2026-11-01 shape is admitted at `community` scope as v61 stands (CIRISPersist#1161, I1512). A flag or `moderation:*` act names the flagged row by `references_attestation_id`, its `attested_key_id` is the moderator, and the author is not in `subject_key_ids`. Server and Edge re-shape their flag rows to this shape.
- The one-voice affiliation floor (CIRISPersist#1143; CC rc14 4.4.3.2.8, `CLM-affiliation-one-voice-countersign`). An affiliation with ONE deciding seat (its active founders, or its active members where it names no founder) removes a member only with a countersign from a key outside the seat, a designated official (`affiliation_config.designated_officials`) who is not the seat. Otherwise the removal is refused `federation_roster_authority_unauthorized` / `affiliation_countersign_missing`. A member's own resignation and a body of two or more seats are unchanged. Not built in this cut: the quarantine, slash and takedown planes, the review-holder of an overseeing body, and CC's "stands as a reconsideration proposal" held state (CIRISPersist#1186).
- Dissolution of a community or an affiliation is the `withdraws` of its `group:roster:v1` record row, cosigned under its `consensus_protocol` (judged as a whole-group change; under `open:self_admit`, two voices). It replaces S1's `group_record_withdraws_refused` for communities. From the withdrawal's signed instant the room's seats lapse (`active_community_members` is empty), and no new seat, removal or version is admitted (`federation_group_dissolved`, `Error::GroupDissolved`), so the DEK rotates no more. The record and its custody rows stand. `group_plane::community_dissolved_at` and `refuse_if_community_dissolved` are new. A FAMILY's record withdraws is still refused `group_record_withdraws_refused`, because a family dissolves by its own `dissolved_at` amendment. Not built in this cut: licences reading `lapsed` from the dissolution instant, and a dissolved authority's `trust:accepts:v1` edges ending (CIRISPersist#1186).
- Under `open:self_admit`, a change that names no one member (a dissolution, a whole-roster change) takes the two-voice floor. It was refused outright before.
- **Every Postgres checkout is bounded (CIRISPersist#1166).** `store::postgres::checkout_bounded` is the one pooled checkout; 204 sites that called deadpool's unbounded `get()` (outbound, read, telemetry, cirisnode, the ledgers and lens services, the engine, the Python surface, the audit Merkle store) go through it. A starved pool is now an error after the checkout wait on every family, where it was a hang. No API removed: `PostgresBackend::pool()` stays public, and `PgMerkleStore::from_pool` keeps its signature (it waits `POOL_WAIT_TIMEOUT`). A host that held a pooled client across a second persist call on a small pool now gets the exhaustion error instead of a wedge.
- **`PoolExhausted` is a variant of four exhaustive enums** (from v59.1.2, carried into v61; new to anyone on v60.1.0): `store::Error`, `federation::Error`, `audit::Error` and `secrets::SecretsError`. A consumer that matches any of them exhaustively adds the arm. It reports a starved pool, not a bad row (Python `ciris_persist.PoolExhausted`, a `RuntimeError`): the call may succeed once the pool drains.
- **`NotInAudience` is retryable; a peer should back off per (peer, row), not spin.** A peer whose replicated row or community record is refused `not_in_audience` should drop that row from this receiver's queue and re-offer it only after the receiver's audience changes (a membership or owner-binding row that admits it). The refusal is retryable by `AttestationRefusalReason::is_retryable`; it says nothing about the row's validity.
- **A `founder_only` room admits exactly one event: its escape (CIRISPersist#1123, CC 4.5.13).** A community stored under `founder_only` (above the family, not a declared affiliation) stays readable and replicating. On the local AND the replicated door it admits one thing: a `group:roster:v1` supersede (`supersede_community`, or a peer's version) that meets three conditions:
  - its only change is `consensus_protocol`, moving away from `founder_only`;
  - the members are unchanged;
  - it is signed under the OLD protocol, by at least one active founder of the stored room (counted with `count_distinct_roster_scrubs` over the record's signing envelope).

  Each of these is refused `federation_community_consensus_protocol_violation` / `founder_only_above_family` (on the replicated record door, `ReplicatedCommunityOutcome::Refused { reason: DegradesConformance }`):
  - a version that keeps `founder_only`;
  - an escape that also changes members;
  - an escape no founder signed;
  - a membership proposal, an acceptance, a widening, or a removal (a member's own resignation excepted).

  `admission::check_founder_only_escape` and `refuse_membership_event_under_founder_only` are the two gates (I1518, I1518b; sqlite and postgres). **Adoption (CIRISServer):** migrate every live room to `majority` with one supersede per room. Take the held record, change `consensus_protocol` from `founder_only` to `majority` and nothing else, chain `prev_head_digest` to the held head, and sign it as a founder of the room. Do this before any other membership change; until then the room refuses widenings, removals and proposals. Rename the room or change its members in a LATER version, under `majority`.
- `DirectoryOp` gains `ExecuteAttestationQuery`, `ListComposersReferencingAny`, `ListIdentityOccurrenceHistoryByOccurrence` and `ListIdentityOccurrencesByOccurrenceKey`, and `DirectoryOpResult` gains `AttestationQueryRows`, `AttestationRows`, `OccurrenceHistory` and `IdentityOccurrences` (from v59.1.2, #1162), appended after v61's removals inside the ABI 12 break; both capsule digests moved. A capsule host that matches the op exhaustively adds the four arms.
- **The removal window under `open:self_admit`** (CC 4.5.13). Each counted voice of a removal signs within 259 200 s (`consensus::OPEN_SELF_ADMIT_REMOVAL_WINDOW_SECS`) of the removal's `removed_at`. A `RosterCosignature` carries no signed instant of its own, so the bound falls back to the LOCAL door's receipt. A removal received more than the window from its `removed_at` is refused `federation_roster_authority_unauthorized` / `roster_removal_outside_window` (`ROSTER_REMOVAL_OUTSIDE_WINDOW`). The replicated door does not ask: a peer's clock is no witness to when the voices signed. A resignation is not bounded (I1515). **Adoption:** a host files an `open:self_admit` removal promptly after its voices sign, and does not queue it for days.
- **`subject_outside_audience` replaces AV-84's `named_subject`** (CIRISPersist#1161; CC rc15 2.1, `CLM-subject-within-audience`). A `family`/`community`/`affiliations` row that names a person in `subject_key_ids` is admitted when that person is inside the row's audience:
  - the producer itself;
  - a membership proposal's invitee;
  - a `key_grant` recipient;
  - the producer's own node;
  - a member of the targeted group by its authorized roster fold at the row's `asserted_at`;
  - a canonical id whose rule-3 proxy (a `consent_revocation` `delegates_to` chain) or `identity:canonical_binding` is such a member.

  Anyone else is refused `federation_cohort_standing_refused` with the reason token `subject_outside_audience`. `admission::CohortStandingRefusal::NamedSubject` is replaced by `SubjectOutsideAudience` (clean break; the enum is exhaustive). The Python message carries the new token. The `attested_party` arm is unchanged: it applies to every row type except `delegates_to` (narrowing it to `scores` reopens CIRISPersist#592 through `widen_audience`). The retraction classes change too. A named person still withdraws a peer's row about them (rule 2), but not a `moderation:*`, `hard_case:*`, `slashing:*` or `takedown_notice:*` act, nor a cosigned act. A cosigned act is one carrying an actor's `additional_scrubs` entry; a tier-crossing co-scrub, which is stamped `cosigned_at`, does not count. `SUBJECT_WITHDRAWS_CARVE_OUT` grows from 4 to 8 entries. I1494 (CC rc15's 14 signed-object vectors) now agrees with CC on `scores_subject_and_scope` and `refuse_subject_outside_audience`; I1516 runs on sqlite and postgres.
- **The CC 4.5.5 duty gate asks about the signer's identity** (CIRISPersist#1160). `admission::check_moderation_admission` first resolves the signer to the identity it is an active occurrence of (`active_identity_for_occurrence`). A federation-identity moderator's takedown notice, or `moderation:*` act, signed by one of its live occurrence keys is admitted (I1517). A NODE is never resolved to its owner here: a node holds no duty, so an owner's node key that signs a takedown or moderation act is refused (I1517). **The raw-pubkey `takedown_notice` Contribution is gone** (#803 "remove in v61"). A v59 peer's Contribution is refused `takedown_unauthorised` as retired on the replicated door too (I1171). These pub items are removed: `takedown_tombstone::NoticeOrigin` (so `takedown_terms` takes two arguments), `LEGACY_BASIS_SPELLINGS` and `cc_basis_spelling`.
- The dedup short-circuit's witness now probes the row-keyed replay key (#1157): a corrupt-signature copy of a held composer, under its own id and content hash, is refused on the signature on sqlite and postgres. No behaviour changed; the replay short-circuit still runs after the crypto gate.
- `silo_projection::SiloProjection` gains `Families`, `Communities`, `FamilyMembershipRevocations`, `CommunityMembershipRevocations`, `FamilyMembershipWidenings` and `CommunityMembershipWidenings` (the six group tables as projections, CIRISPersist#991). The enum is exhaustive. `replication_audience::Reason` is unchanged from v60.1.0 (the #1165 relay arm was reverted before release: CC rc15's first contact gives the forwarder no contact grant).
- The list above is checked against `scripts/api_break_report.sh v60.1.0` (cargo-semver-checks over the `postgres server pyo3 sqlite cirisaudit secrets cirisnode cirisgraph telemetry` set): 10 lints, 68 instances: 21 enum variants added and 17 removed, 6 functions, 1 module, 6 consts, 6 structs, 1 struct field and 4 trait methods removed, 4 functions whose arity changed and 1 struct field added (`consensus::Ballot.subject`). (Recounted by hand after the #1165 revert removed `Reason::Relay` and its two moved discriminants; the report was not re-run.) S2's close-out adds more breaks, named above and not in that count: `CohortStandingRefusal::NamedSubject` is replaced by `SubjectOutsideAudience`; `takedown_tombstone::NoticeOrigin`, `LEGACY_BASIS_SPELLINGS` and `cc_basis_spelling` are removed; `takedown_terms` loses an argument. Each is named in an entry here.
- **The CC pins moved (v1.0-rc9 at v60.1.0 → v1.0-rc15).** A consumer that asserts any of these re-pins:

  | constant | v60.1.0 | v61.0.0 |
  |---|---|---|
  | `namespace::registry::VENDORED_CC_VERSION` | `1.0-rc9` | `1.0-rc15` |
  | `VENDORED_CC_COMMIT` | `5d50c6bb…` | `ace6b74217b4496a67e47aef2258461517e4493c` (tag object `6869eb10`) |
  | `VENDORED_N_FAMILIES` | 176 | 189 |
  | `VENDORED_REGISTRY_SHA256` (CC's grammar hash) | `feeb06a0…` | `df79a1dde30a380380da83f0d776737e580705b6305741f037a5a78c2bef9898` |
  | `VENDORED_SOURCE_SHA256` (CC part 3) | — | `a930a011bd6dc0767f21a5589bb5181f6a189158b247a9d374868293af33999b` |
  | `cc_manifests::VENDORED_WIRE_VOCABULARY_FILE_SHA256` (new) | — | `baf75371f6f25c83c7cd2f6cd0774677f47e9fca5c9c555a09e662249e40a3ff` |

  `wire_vocabulary::WIRE_VOCABULARY_HASH` does not move (`c6bd6aa4…`).
- **The first open after the upgrade runs the instant-form pass** (V211, `Engine::settle_instant_forms`, above): it reads every stored attestation row once, so the first boot of an upgraded node with a large attestation table takes longer than later boots. It is idempotent and never boot-fatal.
- No wire or API change for the read-storm fix. V212 builds one index on `federation_attestations` (both backends) at upgrade. The first SQLite open after upgrade runs `ANALYZE` once, sampling at most 1,000 rows per index; measured at about 4 ms on a 2,401-row store of 15 KB envelopes. A Postgres open runs `ANALYZE federation_attestations` once when the table has never been analyzed (a fresh restore before autovacuum's first pass); Postgres samples a bounded number of rows (`default_statistics_target`) whatever the table's size. The pinned statements name their indexes, so a store missing V107, V178, V180, V181 or V212 refuses these reads with `no such index` instead of planning around it.
- The unheld-supersede refusal text is now uniform across backends: `supersede: unknown {cohort} group {key:?} (nothing to supersede)`, with the key and the cohort that was asked (SQLite omitted the key; Postgres said `community` for `affiliations`). Its kind is unchanged (`InvalidArgument`, Python `ValueError`). Match on the error kind, not the text (CIRISPersist#934 S4b).

### Changed

- CIRISConstitution v1.0-rc15 is vendored at its tag (`ace6b74`, which contains rc12, rc13 and rc14): the namespace registry (189 families; rc12 adds the six census families and the ballot tally, `deferral:request`, `deferral:response:{outcome}`, `identity_amendment`, `observation:access_assumption` and `rendezvous:route`; rc14 adds `evidence:{suite}:{kind}:{cell}:{prefix}`), its match vectors (1244), the governance policy table (rc14 appends the `affiliation_member_action` cosign row) and its vectors, the CSD/4 chain and atom vocabulary (v6), the 14 signed-object vectors (rc15 re-mints `scores_subject_and_scope` with its audience and adds its refusal twin `refuse_subject_outside_audience`) and the six self-roster traces, each pinned by SHA-256. `wa_adjudication:{state}` gains `petition`. The goal refusal reasons cite CC 3.1.9.7, where rc12 registers them. `WIRE_VOCABULARY_HASH` does not move; the tag's `WIRE_VOCABULARY.md` file hash is pinned beside the manifests. The CSD/4 catalogue fixtures stay at the CIRISServer v0.5.234 release, whose pin names the rc12 vocabulary, until a tagged Server release carries a catalogue on vocabulary v6.
- A bare `scope` token is read as the one-element set it denotes by every scope reader, and the stored envelope keeps the producer's bytes. CC's 13 signed-object vectors (CC 2.6.1.7) are vendored and replayed through the attestation door on both backends.
- The genesis bundle's authorization digest is CIRISVerify's `genesis_bundle::authorization_digest`; persist's own projection is removed and the threshold policy (`max(carried M, strict majority of the node's own roster)`) stays in persist. A byte-identity test pins the digest against verify's seven genesis-bundle vectors.
- Every write door that both backends spelled identically now runs on one shared plan, and each backend only executes it (CIRISPersist#934, S4a/S4b). This covers the accord evidence, the location / touch / witness doors, the erasure, fountain and byte writes, the chunk floor and stream records, the peer add, the known-hash sighting, the purge write, the trust revocation, the family doors, the group supersede, the transport-destination writes and the identity-occurrence writes. `store::parity::no_backend_door_reads_identical` keeps it that way. There is no wire or API change. The behaviour where the two backends differed now matches on both:
  - Postgres stamps a witness's and a fountain content's `admitted_at` with the door's receipt instant, as SQLite did; before, it took the column's `now()` default.
  - On a repeated family membership revocation, Postgres now runs the group-row sync too, as SQLite did. The sync is idempotent.
  - The local identity-occurrence door projects its route from the binding before the write, and the signed door reads the pair row's pointer before projecting the route.
  - The unheld-supersede refusal text is the same on both backends (Adoption, above).

### Fixed

- The read storm on a canonical-shaped SQLite store: the unpinned attestation listing, the custody reads and the composer fold no longer read pages in proportion to the store or to one key's history.
  - `list_attestations` and `list_scores` under the default `Live` view ran their lifecycle subquery as a full scan of `federation_attestations` for every candidate row. The correlated compare against a bare `attestation_id` column carried TEXT affinity, so V181's `federation_attestations_reference_seek` expression index was ineligible. The compare is now `= +outer.attestation_id`, and the subquery is pinned to `reference_seek` with `INDEXED BY`.
  - `list_attestations` with no attester, subject or dimension pinned (CIRISServer's equivocation detector: valid now, federation tier, keyset cursor) had no index in `(asserted_at, attestation_id)` order. Each page scanned the table and sorted every qualifying row before its `LIMIT`. V212 adds `federation_attestations_asserted_seek (asserted_at DESC, attestation_id DESC)` on both backends, and the sqlite statement is pinned to it. A page of 512 at a cursor 20,000 rows deep in a 42,000-row store costs what page 1 costs.
  - `list_attestations_by_dimension_citing` and every axis form of `list_composers_referencing_any` (attesting, attested, both, none) are pinned with `INDEXED BY` to V180's, V107's, V178's and V181's three-column indexes. Unpinned, SQLite preferred V004's single-column `federation_attestations_attesting` / `_attested` index because it also yields `ORDER BY asserted_at DESC`, with or without statistics, and every call walked the key's history. Against a 2,400-row own-key slice of 15 KB envelopes, `custody_acks_of` for one blob reads 31 pages. Unpinned, it read 10,202 pages against a smaller 2,002-row history.
  - The trigger is any caller of these reads once a key's history, or the store, outgrows the page cache. On the canonical that was the attestation listing and the composer fold, not the durability pass alone.
- A SQLite store is analyzed at open. When `sqlite_stat1` does not exist, the open runs `ANALYZE` once, bounded by `PRAGMA analysis_limit = 1000`, and every open then runs `PRAGMA optimize`. This is planner hygiene, not the storm fix: statistics did not move the statements above, which is why they are pinned. A failure is logged and the open proceeds.
- A Postgres store whose `federation_attestations` has never been analyzed (`pg_stat_user_tables` shows neither `last_analyze` nor `last_autoanalyze`) is analyzed once at open. Postgres has no `INDEXED BY`, and with no statistics it planned the unpinned `Live` listing as a bitmap AND of every visible row plus a sort: 12,319 buffers for one page over a 2,002-row history. Analyzed, the page walks V212's `federation_attestations_asserted_seek` with the `federation_attestations_reference_live` probe per row: 13 buffers. A failure is logged and the open proceeds.
- A node identity whose software-tier key a pre-20.3.0 keyring archived as `*.superseded-pre-v8` (leaving no live key) reopens with the same key instead of failing to boot; verify 22 restores the archived files on open.

### Security

- RUSTSEC-2026-0387 cleared: verify 22 moves k256/p256 to 0.14, the tree carries crypto-bigint 0.7, and the advisory ignore is removed.

## [60.1.0] - 2026-10-27

### Adoption

- No break: no Python method is removed or re-signed, no enum gains or loses a variant, and no wire byte moves. Additive only.
- New members: `RegisteredStreamEpoch.already_registered` (and the same key in `register_stream_epoch_dek`'s Python JSON), `ReackReport.restored`, and `DeploymentProfile`'s optional `calibration_version` and `pipeline_metadata` (`schema::AgentPipelineMetadata`). A Rust caller using an exhaustive struct literal for one of these must name the new member.
- `delegation_scope::INFRA_RELAY = "infra:relay"` is appended to `delegation_scope::ALL` (position 24) and `INFRA` (position 12).
- Narrowed meanings: `stream_epoch_dek_exists` now means exactly a different DEK for the `(stream, epoch)`; custody's `received` is ordered by the subscriber-signed `delivery_receipt:{stream_id}:v1` row's instant, not a stored receipt's storage stamp.
- New refusals under existing tokens: `identity_amendment_unauthorized` (under `federation_invalid_argument`, Python `ValueError`), and a delivery receipt whose `subscriber_key_id` or `stream_id` length does not fit a `u32` (`BlobError::InvalidArgument`).

### Added

- The accord threshold is a function (CC 4.2.6, CC 4.5.1.2): `federation::accord_threshold(n)` is the strict majority `⌊n/2⌋ + 1` that every accord gate counts through; `accord_threshold_over_roster`, `accord_threshold_now` and `Engine::accord_threshold` report `AccordThreshold { m, n }` over the standing roster. Python: `Engine.accord_threshold() -> (m, n)`, `accord_threshold_for(n)`.
- `infra:relay` (CC 5.4.6): a steward-conferred relay standing, conferred on the accord plane under the same co-scrub rule as `infra:serve` and read through `has_accord_conferred_role`.
- Retryability is answered by persist: `KeyGrantRefusalReason::is_retryable` / `from_token`, `admission::dimension_rejected_reason::{ALL, RETRYABLE, is_retryable}`; Python `key_grant_refusal_is_retryable(reason)`, `dimension_rejection_is_retryable(reason)` (`ValueError` on an unknown token).
- `identity_amendment:v1` admission gate (CC 3.1.5): `check_identity_amendment_admission` admits an amendment only when `authorized_by` names an admitted `deferral:response:approved:v1` about the same agent whose signer held a Wise Authority seat (the agent node's owner, or on a split home the `user` the signing key is an occurrence of) at its instant. Replicated amendments were previously admitted ungated.
- A reversed reconsideration reverses a takedown (CC 4.5.3): `takedown_tombstone::{takedown_reversal, is_reversal_of, REVERSED_OUTCOME}`; withheld is computed at read, a reversed takedown's bytes serve again, `purge_finalize` skips them, and `reack_own_claims` re-claims them (`ReackReport::restored`). Reconsideration of a takedown notice is judged by the content's communities (CC 4.5.5).
- `DeploymentProfile` parses the v2.8.0 members `calibration_version` (tri-state) and `pipeline_metadata` (closed); a profile carrying them no longer loses them on parse.
- `chat:call:v1` A/V call records (one self-subject `scores` row per attendee) are supported with no code change.

### Fixed

- `register_stream_epoch_dek`: re-supplying the held DEK is `Ok` with `already_registered: true` and writes nothing; persist compares the DEKs itself in constant time.
- The plaintext DAG doors refuse a version-1 manifest whose chunk carries `seq` or `epoch`, and an `External` chunk whose `size_bytes` mismatches its manifest entry, before storing anything.
- Takedown immediate removal: an Engine with no local signer can purge; a committed takedown whose holder action did not run resumes; every byte write door re-reads the address's tombstone inside its transaction (`steward_purge::standing_notice`, honoring reversals), so bytes can no longer land after their tombstone. A plaintext chunk shared with a live DAG is kept. A byte write below V187 still lands.
- `stream_receipt::try_receipt_signing_bytes` refuses an over-long length prefix instead of clamping it (CC 5.3.3.6); `verify_receipt_signature` uses it. In-range receipts sign the same bytes.
- `CryptoTier` docs now state self/family sealing is mandatory.

## [60.0.0] - 2026-10-26

Signed attestations are the only state: the cirisnode classes and Goals become `scores` rows, the organisation planes become affiliation rows, the key-record, consent and sweep doors decide in one shared plan each, and the in-process memory backend is removed. Migrations V202–V205.

### Changed

- The cirisnode classes are hybrid-signed, replicated `scores` rows: `contribution:{subject_kind}:v1`, `vote:{contribution_id}:v1`, `moderation:{allegation_type}:v1`, `slashing:{outcome}:v1`, `reconsideration:{grounds}:v1`, `credits:…:v1` / `expertise:…:v1`, and `takedown_notice:{basis}:v1` (admitted only from a CC 4.5.5 duty-holder over the content). `credits_ledger` / `expertise_ledger` are projections of this node's balance rows (`federation::ledger_projection`). `LegalBasis` decodes CC's spellings `dmca512` / `dsa_article16` only.
- A Goal is the declarer's `goal:{scale}:v1` row (CC 3.1.9.7): amend is `supersedes`, retire is `withdraws`, disown is `recants`; a declaration without a well-formed `meta_goal_alignment` is refused. `goals` is a rebuildable projection.
- An organisation is an affiliation (CC 3.3.9): a community record at `cohort_scope: affiliations`; a member is a `membership:{stage}` seat plus a `delegates_to`; a partner is a `licensure:{community_key_id}:v1` row carrying the `PartnerRecord` payload. Under a quorum protocol a licence is a cosigned row; it is judged at its signed instant, and a row signed more than 72 h ago must also hold standing at receipt (`asserted_at_stale`, now also on the consent, key_grant and owner_binding planes). Licences have no public default (`affiliation_config.licence_audiences`; re-emission via `reemission_of`). A subject's `withdraws` of a `licensure:*` or `revocation:*` row about itself is refused; the contest is `reconsideration:{grounds}`. An owner-binding naming a community must name a held affiliation and be cosigned under its protocol.
- Delegation terms (CC 4.4.3.2.8): a term-bearing `delegates_to` (`license`, `grant`, `moderate`, `takedown`, `review`, `slash`, `sub_delegation`, or naming an affiliation) must carry `delegation_valid_until` within 365 days and the affiliation's `role_term`, else `federation_delegation_term_required`. Edges signed before 2026-10-23 keep the earlier reading.
- The key-record write doors, the consent writes and reads, and the sweep selections each decide in one shared plan (`key_plane::plan_key_record_write`, `consent_admit`, `sweep_plan`); backend divergences in tie ordering, limits, race outcomes and genesis-seed scrub sets are fixed. The genesis re-anchor and bake anti-rollback compare instants at substrate resolution.
- CC v1.0-rc9 is vendored at its tag (176 families; adds `identity:occurrence_revocation` and `transport:canonical_rebind`). The CC 4.5.13 governance policy table is runtime data (`federation::governance_policy::PolicyTable`) and the self-roster door checks its corridor at admission (`federation_governance_policy_refused`).
- Three refusals move to the terminal `federation_malformed_row` with new reasons (CC 2.6.1.7): `content_hash_mismatch` (was `federation_tier_unverified`), `subject_key_id_malformed` (was `federation_invalid_argument`), `envelope_row_member_unknown`.
- `hard_case:*` rows replicate (CC 2.4.1.1, unpurgeable); `HardCaseEvent::emitter_key_id` and `HardCaseFilter::emitter_key_id` distinguish peers' events (V202).
- `nodes_owned_by` returns nodes announced by a roster key.
- `FederationDirectory::list_key_plane_wire_hashes_since(family, after, limit)` lists key-plane holdings by family (`DirectoryOp::ListKeyPlaneWireHashesSince`).
- Under `feature = "test-anchor"` only, `CIRIS_TEST_W_SELF_SECS` can shorten the self-roster window.

### Security

- RUSTSEC-2026-0386 (tokio) and RUSTSEC-2026-0385 (ctutils) cleared by lockfile bumps; RUSTSEC-2026-0387 (crypto-bigint 0.5, transitive via p256 in ciris-verify) ignored as unreachable.

### Adoption

- Replication: `EnvelopeKind::{Organization, OrgMembership, PartnerRecord}` join `RETIRED_FRAMED` and are refused `federation_envelope_kind_retired`; positions in `EnvelopeKind::ALL` are kept, so the manifest hash does not move. cirisnode classes and Goals cross as `scores` rows. A v59 peer's `takedown_notice` Contribution in a purge bundle is still applied through v60.x.
- Python removed: `cirisnode_list_takedowns_for_json`, the `cirisnode_*key_grant*` methods (use the `key_grant:{axis}:v1` plane), `put_organization`, `put_org_membership`, `put_partner_record` and their `list_*_for` / `list_*_since` / `list_signed_partner_records_since` reads.
- Python re-signed: the cirisnode writes (`cirisnode_put_contribution`, `cirisnode_cast_vote`, ledger updates, moderation, slashing, reconsideration) take a body JSON and return the row id; `cirisnode_list_contributions` / `cirisnode_list_votes` take a required id and return rows; `cirisnode_process_takedown_admission_json(notice_attestation_id)`; the goal methods take a body and use row ids (`scale`, not `scope_kind`); `grant_delegation` and `add_moderator` gain `delegation_valid_from` / `delegation_valid_until`.
- Python added: `cirisnode_rehome_ledgers`, `cirisnode_check_ledger_projection`, `cirisnode_amend_goal_json`, `cirisnode_recant_goal_json`, `cirisnode_rehome_goals`, `cirisnode_check_goal_projection`. Run both rehomes once after upgrading a node that held v59 ledgers or goals.
- Errors: new `Error::GovernancePolicyRefused`, `Error::DelegationTermRequired`, `cirisnode::Error::{Retired, Federation}`, `CeremonyOutputsRefusal::ScratchDirectory`; new `federation_invalid_argument` prefixes `licence_audience_refused:` and `owner_binding_affiliation_refused:`; `AssertedAtStale`'s `steward` field is `standing_for` and gains `plane`. Removed: `Error::{HardCaseReplicationHeld, OperationalAuthority, OperationalEnvelopeUnbound}`.
- Rust: `store::MemoryBackend` is removed; use `store::test_backend::test_backend()` (feature `sqlite`). The organisation and goal methods leave `FederationDirectory`; `get_goal` takes `&str`; `Engine::grant_delegation` / `add_moderator` take a `DelegationTermBounds`; `TwoPathPolicy::self_roster` is removed. `DIRECTORY_ABI_VERSION` is 11; rebuild capsule consumers.
- Genesis doors take a scratch backend (`verify_ceremony_outputs`, `install_genesis_bundle_roster`, `CeremonyState::finish`, `AmendState::{plan, finish}`); on PostgreSQL the configured role needs `CREATEDB`.
- Producers: sign a licence as a cosigned `licensure:{community_key_id}:v1` row, call `PartnerRecord::canonicalize_sets` before signing, and pass a term on every term-bearing `delegates_to`.
- Migrations: V202 (`hard_case_events.emitter_key_id`), V203 (drops eight cirisnode tables; ledgers gain `attestation_id`), V204 (`goals` rebuilt, `scope_kind` → `scale`), V205 (drops the organisation tables).
- Telemetry: the `backend` label set is `{sqlite, postgres}`.
## [59.1.2] - 2026-10-31

### Fixed — a capsule consumer's `AttestationQuery` reads reach the host's backend (#1162)

- **The shape** (field log, every phone and agent-embedded node). Edge gets
  its directory through `directory_ops_capsule` on the pyo3
  `init_edge_runtime` path, so every directory call crosses the capsule proxy.
  v56.0.0 (#1001) moved the attestation folds onto the typed bounded read
  `execute_attestation_query`, but the proxy answered it with
  `Error::Unsupported` ("directory ops proxy: method
  execute_attestation_query has no DirectoryOp"). The owner walk, `owner_of`
  and edge's chat reader all failed.
- **The fix.** `DirectoryOp::ExecuteAttestationQuery { query }` and
  `DirectoryOpResult::AttestationQueryRows` are APPENDED to the wire, and the
  proxy forwards the query. The host runs only the statement. Routing that op
  alone did not fix `owner_of` on a phone: the witness then failed on the
  next three stubs the owner walk reaches. Those are routed too, each an
  appended op with its result: `list_composers_referencing_any` (the
  retraction read, result `AttestationRows`),
  `list_identity_occurrence_history_by_occurrence` (`OccurrenceHistory`) and
  `list_identity_occurrences_by_occurrence_key` (`IdentityOccurrences`). The
  last two are `self_of_at`'s reads. The page cut,
  the cursor and the per-door count stay in the consumer's
  `query_attestations`, so a read is counted once, against the backend that
  ran it. `AttestationQuery` and what it carries, plus `QueryRows` and
  `StoreBackend`, now derive serde. `AttestationQuery`, `ScopeFilter` and
  `QueryRows` refuse unknown fields: a narrowing that an older host dropped
  would run a wider read than the one asked for.
- **Witnesses** (`ffi::directory_capsule`):
  - **`i1162_attestation_query_through_the_proxy_{sqlite,pg}`**: the owner
    walk's two queries (`to(node).types([delegates_to])` and its
    withdraws/recants read) run through the proxy over a real backend. Rows,
    bytes, backend and the served page equal a direct call, a cursor crosses,
    and `owner_of` resolves through the capsule.
  - **`i1162_attestation_query_serde_round_trips_every_field`**: every query
    field survives the capsule JSON. An unknown field and a zero page are
    refused.
  - **I1162, proxy parity**: a from-disk scan of the trait and the proxy
    impl. Every method the proxy answers `Unsupported`, through its own stub
    or an inherited default, must be on an allowlist with a reason, and every
    allowlisted method must still answer `Unsupported`.
    `list_attestations_by_dimension_citing` is allowlisted, not routed: Edge
    confirms no production edge path calls it.

### Fixed — a Postgres pool is never smaller than 16, starvation is a typed error, and no door holds a client across a second checkout

- **The shape** (field, v59.1.1 on 1-vCPU Postgres nodes).
  `PostgresBackend::connect` left deadpool's `PoolConfig` at its default:
  `2 × CPUs`, which is 2 on one vCPU, and no timeouts, so a checkout waited
  forever. Doors that held a pooled client across an await that checked out
  another wedged the node. Both connections sat idle in `ClientRead`, and
  `setup/root`, `setup/status` and agent memory init never returned. The
  likely culprit is the audit write: `record_entry` kept its client past the
  commit, then the Merkle hook (armed whenever a signer is installed) and
  the trust-grant projection each took another.
- **The fix.**
  - `pool_config`: `max_size` is `max(2 × CPUs, 16)` unless the caller sets
    one.
  - `PostgresBackend::checkout` bounds the whole checkout, including a new
    connection's create, at 30 s. deadpool's own wait, create and recycle
    timeouts stay off on purpose. deadpool runs them on a tokio timer on
    the thread that polls `pool.get()`. Edge polls persist's pool from its
    own tokio copy (#705), where that timer panics ("no reactor running"),
    and across two `.so` files a panic is an abort. So the bound runs its
    timer on persist's runtime: inline on a persist thread, otherwise
    spawned on the runtime captured when the backend was built.
  - A starved pool is `PoolExhausted { waited }` on the store, federation,
    audit and secrets error types (kinds `store_pool_exhausted`,
    `federation_pool_exhausted`, `audit_pool_exhausted`,
    `secrets_pool_exhausted`). In Python it is `ciris_persist.PoolExhausted`,
    a `RuntimeError` subclass: the backend arm it was carved from raised
    `RuntimeError`, so `except RuntimeError` still catches it. Exhaustion is
    not retried: one wait, not four.
  - Each nested door now drops its client before the helper that takes its
    own:
    - audit: `record_entry`, `try_claim_event`;
    - store: `store_pqc_completion`, `store_planned_community_widening` and
      `_listing`, `put_family_membership_widening`, `put_identity_occurrence`
      (and its re-wrap) and `_local`, `lookup_signed_record_by_content_hash`,
      `list_signed_accord_quorum_evidence_since`,
      `community_dek_evict_epoch_objects` (which also took a second client
      while holding the first), `put_stream_sth`;
    - secrets: `store_secret`, `retrieve_secret`, `recall_secret`,
      `forget_secret`, `get_service_stats`, `reencrypt_all`,
      `rotate_master_key`, `try_claim_secret`, `store_detected_secret`.
  - The secrets access-log write is `let _ =`. On a starved pool those doors
    returned Ok and lost the audit row without a trace.
- **Witnesses** (postgres):
  - **I1480**: the sizing function at 0, 1, 2, 7, 8 and 12 CPUs, and with
    an explicit size. deadpool's own timers are pinned OFF.
  - **I320c**: a starved pool polled from a thread with no persist runtime
    is `PoolExhausted` within the wait. With deadpool's timers it was a
    panic, and I320 went red.
  - **I1481**: on a held pool of one, a second checkout is `PoolExhausted`
    within one wait. Checked for the store, a federation door, `checkout`,
    and the audit and secrets conversions.
  - **I1482**: the occurrence door, the wire-index point read and the
    secrets doors finish on a one-connection pool with a 3 s wait. The
    secrets witness counts each access-log row.
  - **I1483**: two concurrent `record_entry` writers with a signer, on a
    pool of two, held together after the commit by a test barrier, plus
    `try_claim_event` on one connection.
  - Each of those drop points was removed by hand, and its witness went red.
    The other doors' drops have no witness of their own.
  - Mutation scope `scripts/mutants/scope-5912-pool.txt`: 2 mutants. One is
    caught. The other, `checkout` returning a default `Object`, is unviable.
    0 missed.

### Fixed — the boot audit self-check reads `cirislens.audit_log` on Postgres

- `boot_audit_self_verify` listed tenants from `cirislens_audit_log`, which
  is the SQLite table name. On Postgres the table is `cirislens.audit_log`
  (V014), so every Postgres boot logged "list tenants: db error" and
  verified no chain. Witness: `boot_audit_self_check_reads_the_postgres_table`
  lists the one audited tenant. It was red on the old name.

### Adoption

- A pin bump for Edge. `DIRECTORY_ABI_VERSION` stays 10: four appended ops
  and four appended results are growth, and no existing variant changed. Both enum-body digests
  are re-pinned for that growth. Both sides must be on 59.1.2: Edge's crate
  pin (the proxy) and the persist wheel the host loads (the dispatch). A
  59.1.2 proxy against a 59.1.1 host gets `federation_backend` (the host
  cannot decode the new op), not `Unsupported`. Other methods the proxy still
  answers `Unsupported` (for example `lookup_family`, `lookup_community`,
  `get_attestation`) are listed with their reasons in the I1162 allowlist.
- Pool fix: no API break. Hosts that catch `RuntimeError` keep working. A
  host that wants to tell starvation apart catches `PoolExhausted`, or keys
  on the `*_pool_exhausted` kind. A pool built with `from_pool` keeps the
  caller's configuration.

## [59.1.1] - 2026-10-27

### Fixed

- `self_collective::principals_of` drops a node's owner only when a held identity-occurrence revocation naming `(owner, node)` is effective. An occurrence row the node never agreed to resolves nothing and is not evidence either way, so the live owner binding still lifts the node to its owner; a pair-room invitation now reaches the invitee's node. A revoked occurrence beside a live owner binding still has no principal, and an occurrence agreed again after its revocation keeps the owner. The same fold serves `speaks_for`, the send set, the hold path and the read gate.
- `replication_audience::may_receive_group_plane` reads `principals_of`, so a split-home invitee's node receives the room's record and membership planes.
- `epoch_minter::resolve`: when several minters grant the reader, it keeps those that are the author or whose `principals_of` names the author. One survivor is the minter; with none or several it falls back to the author. A pair-room blob adopted after both members minted the same epoch binds to the author's sealer instead of a key that holds no DEK.

### Security

- RUSTSEC-2026-0386 (tokio 1.54.1), RUSTSEC-2026-0385 (ctutils 0.4.6), RUSTSEC-2026-0382 (rustls-webpki 0.103.16) and RUSTSEC-2026-0381 (webpki-roots 1.0.11) cleared by lockfile bumps; RUSTSEC-2026-0387 (crypto-bigint 0.5, transitive via p256 in ciris-verify) ignored as unreachable.

### Adoption

- No break: no wire, schema or Python change. `epoch_minter::resolve`, `adopt_cascade::resolve_adopt` and `adopt_cascade::resolve_provenance` gain a `FederationDirectory` bound.

## [59.1.0] - 2026-10-20

- The compiled-in production genesis bundle (`canonical_seed.json`) is the version-4 bundle produced by the 2-of-3 amend (CC 5.3.4), sha256 `d17c05c0…`. It carries the v3 contents byte for byte and adds `serve_transport_destinations` with the canonical serve node's transit pair, so a fresh node boots holding a Rooted transit pair for the canonical with no network (required under the all-or-nothing transit seal, CC 5.3.3.5).

## [59.0.0] - 2026-10-19

### Security

- An aggregate's sources must be distinct (CC 6.1.1): a repeated source id is refused `federation_malformed_row` / `aggregate_source_duplicate` at `descend_aggregated_sources` and at `fountain::member_commitment`, which now returns `Result<[u8; 32], federation::Error>`. New `store::Error::MalformedRow`.
- A key id names its own key (CC 2.6.8): at registration and first contact, a key whose `key_id` does not end in its own fingerprint (`-<fp>`) is refused `federation_malformed_row` / `key_id_fingerprint_mismatch`. Genesis holders, serve nodes and family ids are exempt; keys already held are grandfathered.

### Added

- The self-key roster door is two-path (CC 3.3.6.3): on a roster of two or more keys, a device addition or eviction is a proposal that lands by a strict majority of the roster, or alone after a 24 h window with no majority objection (and, for an eviction, target silence). `federation::two_path` is the shared pure decision (`decide`, `TwoPathPolicy`, `check_corridor`); CC's governance policy vectors replay through it. A held change returns `Error::SelfRosterNotLanded` (`federation_self_roster_not_landed`) and is stored as an `objection:proposal:v1` row; answers are `objection:assent:v1` / `objection:raised:v1`. Python: `Engine.self_roster_standing`, `Engine.execute_self_roster_due`, `Engine.self_roster_vote_envelope`. Migrations V199, V201. The genesis key is evictable by another live roster key through the two paths.
- A live roster key acts as its self's steward (`self_roster::acts_as_steward_at`); a row admitted on a roster key's past standing is refused `asserted_at_stale` when signed more than 72 h ago by a key no longer live (CC 2.6.7).
- `consent:community_trust:v1` admits an owner-authored grant (CC 3.3.1); every new grant's `subject_key_ids` must name the node, its owner and the agent key (`community_trust_subjects_incomplete`); other attesters are refused `community_trust_attester_not_owner`. Held v52-shape grants keep counting.
- `identity:occurrence_revocation:v1` carrier rows (CC 3.1.5) replace held framed occurrence revocations; a user self's carrier needs a strict-majority roster cosign (`carrier_without_roster_quorum`). `key_plane::occurrence_revoked_by` recognises both forms.
- Genesis bundle version 4 (CC 5.3.4): `GENESIS_BUNDLE_VERSION` 4 adds `serve_transport_destinations`, seeded at first open as Rooted transit pairs (`genesis_serve_transport_destination_invalid` on a bad row). The amend ceremony (`genesis::amend::AmendState`) re-authorizes a pinned bundle by holder quorum. A serve node's pair rotates by a holder-cosigned `transport:canonical_rebind:v1` row; a unilateral rotation is refused `serve_transit_pair_rotation_before_rebind`. `self_at_login::check_transit_kex_pair` is the exported key-separation rule.

### Changed

- Typed refusals: `AttestationRefusalReason::SelfRosterPending` (retryable) and `is_retryable()`; `Error::AssertedAtStale`; `Error::SignerDoesNotActFor` gains `reason: SignerNotActingReason` (`not_bound` / `genesis_evicted`); `replication_policy::ENVELOPE_KIND_RETIRED`.

### Removed

- The framed key-plane compat reads (every RNS byte is sealed under CC 5.3.3.5, so unsealed pre-v58 peers are unreachable): `list_signed_key_records_since`, `list_signed_revocations_since`, `list_signed_identity_occurrences_since`, `list_signed_identity_occurrence_revocations_since` / `_for`, `put_identity_occurrence_revocation` and their capsule ops and Python methods. Framed key-record replication and inbound advertisements of the four retired kinds are refused with `Error::EnvelopeKindRetired` (`federation_envelope_kind_retired`); a key replicates as its `key:record:v1` row.

### Adoption

- `DIRECTORY_ABI_VERSION` is 10. CIRISEdge adopts this release only in its sealed-transport build.
- At first open every verifiable legacy key record, revocation and occurrence is rehomed to its key-plane row; V200 marks held framed occurrence revocations `legacy_framed` (they stay revoked).
- A Rust match on `Error::SignerDoesNotActFor` naming every field must add `reason` or `..`.

## [58.0.0] - 2026-10-18

### Changed

- **Breaking:** the key plane is rows (CC 3.1.3, 3.3.6, 2.4.1.1). A key record, a key revocation and an identity occurrence are `scores` rows (`key:record:v1`, `key:revocation:v1`, `identity:occurrence:v1`) minted by persist from the signed object it verified, so no producer changes its wire; `federation_keys`, `federation_revocations` and `federation_identity_occurrences` are their projections (`federation::key_plane`). A receiver re-derives each row and refuses a byte difference. Any other row is admitted only once its signer's key is held (retryable `federation_attester_key_unknown`). An occurrence is revoked by a `withdraws` on its row.
- Key revocations: `revoked_after` only lowers (`bound_raised`); an Ed25519-only revocation is refused, and `put_revocation` signs the ML-DSA-65 half itself.
- The framed key-plane listings (`list_signed_key_records_since`, `list_signed_revocations_since`, `list_signed_identity_occurrences_since`, `list_signed_identity_occurrence_revocations_since`) and `put_identity_occurrence_revocation` still serve and accept v57-shaped bytes for pre-v58 peers, and replication offers both shapes.
- The halt latch is no longer a leg of the trust verdict (CC 3.2, 4.2.1.1): `trust_root_valid` ignores `halt_latched`, which stays on `TrustRootVerdict` as a reported signal.
- Art. 17 erasure of an adverse `detection:*` row is executed as its producer's `withdraws` (CC 4.5.3); the erasure tombstone replicates via `list_purge_bundles_since` / `apply_replicated_purge`. A row whose producer key is not held is refused with a reason: `ErasureSummary` / `DeleteSummary` gain `detection_rows_refused` (Python key `"detection_rows_refused"`). `detection:*` rows name their subject's canonical hash; `hard_case:trace_erasure:v1` carries counts only.
- A reconsideration filing is admitted from the subject of its target as well as a review-holder; rulings stay with review-holders (CC 4.5.5).
- CC v1.0-rc8.1 is vendored (174 families). New admission gate: a score outside its family's declared polarity class is refused `score_outside_declared_polarity` (`Error::DimensionRejected`). The six new rc8 families (retirement, preserve, archive release, lawful order, `takedown_notice:{basis}:v1`) are held shut (`registered_family_held_shut`). CC's own closed `prohibited` categories no longer trip the morally-charged-stem deny-list.

### Removed

- `attach_revocation_pqc_signature`, `list_hybrid_pending_revocations` and the revocation leg of `run_pqc_sweep`; `steward_purge::ART17_ERASURE_BASIS`, `art17_erasure_record_ids`, `art17_erasure_execution`, `hard_case::bind_erased_detection_rows`. `ErasureSummary` and `DeleteSummary` are no longer `Copy`.

### Adoption

- `DIRECTORY_ABI_VERSION` is 8 (`AttestationRefusalReason::KeyPlaneRefused`).
- Migrations: V196 deletes v57-shaped erasure hard-case rows and `art17_erasure` headers that named their subject; V198 adds `attestation_id` to the three key-plane tables. Pre-V198 records are rehomed to rows at the first key-plane write.
- Security: RUSTSEC-2026-0367, -0368, -0369 (zip) and RUSTSEC-2026-0370, -0371, -0372 (zbus unmaintained) are transitive and unreachable; ignored.

## [57.0.0] - 2026-10-15

### Changed

- `hard_case:{kind}:v1` rows (CC 3.1.9.4) and `detection:{detector}:v1` rows (CC 3.4.8) are on the attestation plane; `hard_case_events` and `detection_events` are their rebuildable projections (`silo_projection::check_projection_rebuild`, `Engine::check_silo_projection`). Read doors return the same rows. `hard_case:` rows are unpurgeable and do not yet replicate (`Error::HardCaseReplicationHeld`).
- `put_detection_event` refuses a signer whose `identity_type` is not `lenscore_detector` (`ValueError`).
- DSAR erasure hard-deletes a detection's signed row and leaves no `detection_events` remnant; a detection reached by a steward purge follows its trace.
- `federation::community_admit`: the community and roster doors share one plan per door. Gate functions now take an explicit instant (`received_at` / `at`); pass `chrono::Utc::now()` to keep prior behaviour: `reject_future_dated_community_revocation`, `reject_future_dated_community_widening`, `reject_future_dated_community_listing`, `check_community_membership_listing`, `check_infrastructure_record_admission`, `check_replicated_supersede_does_not_degrade`, `check_infrastructure_community_conformance`.

### Adoption

- A host must hold its own node key (`register_self_federation_key`) before any erasure, peer removal or `record_hard_case`; otherwise `Error::HardCaseAttesterUnavailable` (`federation_hard_case_attester_unavailable`), Python `ciris_persist.NodeIdentityRequired`.
- Requires CIRISVerify 20.2.0; the wheel's `Requires-Dist` is `ciris-verify>=20.2.0,<21`.
- Migrations V194 (`hard_case_events.attestation_id`) and V195 (`detection_events.attestation_id`); legacy rows are rehomed lazily at the first emitter, and `check_silo_projection` reads red until then.
- Internal: CI cache repair and build tooling.

## [56.0.0] - 2026-10-14

### Added

- trace_format v2.8.0 traces admit. `DeploymentProfile` gains signed
  `run_kind` and `trace_format_version` members, read by every run-kind gate
  through `CompleteTrace::signed_run_kind`; v2.7.x bytes are unchanged.
  A v2.8.0 trace validates against the vendored schema pinned by
  `schema::trace_format::TRACE_FORMAT_V2_8_0_PIN` (SHA-256
  `8c51028c8983741f0e14c89c32988df6aacc0981db5a173814e31d9f461c9f81`).
- `schema::trace::RUN_KINDS` is `production | prod-personal | prod-managed |
  qa | battery | mock`; only `mock` is refused. The vendored v2.8.0 schema
  still refuses the two new values inside a v2.8.0 profile.
- A signed `transport_destination` envelope may carry `transit_kex_pubkeys
  {x25519_base64, ml_kem_768_base64}` (CC 3.3.6.2). Malformed pairs are
  `Error::MalformedRow` (`transit_kex_half_pair`, `transit_kex_wrong_length`,
  `transit_kex_key_reuse`, `envelope_member_invalid`).
  `self_at_login::transit_kex_pair_for` resolves a relay's hop key from a live
  `Rooted` binding, or `None` on disagreement or key reuse. Content hashes and
  wire bytes are unchanged; no migration.

### Changed

- Attestation reads are one bounded, paged `AttestationQuery` through
  `AttestationReads::query_attestations`, answering
  `ReadOutcome::Served(Page)` or `NotServed(Refused | Fault)`, never a
  shortened page. `limit` is required (at most `MAX_PAGE` = 10,000).
- The attestation write doors decide admission in one shared plan per door,
  with explicit `PlanInstants { fold_at, received_at }`.
- The holding-claim re-ack signs at most 256 claims per pass, oldest first.

### Fixed

- A local upsert over an occupied `attestation_id` behaves the same on every
  backend (`Error::LocalAttestationIdOccupied` across dimensions), and a
  re-seal racing a tier crossing no longer overwrites the crossed row.

### Security

- rustls 0.23.46 (RUSTSEC-2026-0346, RUSTSEC-2026-0347); neither reaches
  persist's surface.

### Adoption

- **Breaking:** `list_attestations_by` / `_for` exist only under `test` or
  `test-anchor` (deleted in v57); the six
  `list_attestations_{by,for}_{dimension_prefix,type,types}` methods are
  removed. Implementers add `execute_attestation_query` and
  `list_attestations_by_dimension_citing`. Loop on `next` (or `.pages()`),
  treat `NotServed` as an error, and fetch retractions with a second
  type-filtered query.
- Python `Engine.list_attestations_by(attesting_key_id, limit, ...)` returns one
  `{"items", "next_cursor"}` page.
- Gate functions take explicit instants: pass `Utc::now()` for `received_at`
  and the row's `asserted_at` for `fold_at`.
- v2.8.0 producers send `trace_format_version: "2.8.0"` with
  `deployment_profile.run_kind` and `trace_schema_version` `"3.0.0"`.

## [55.0.0] - 2026-10-12

### Changed

- Vendors CIRISConstitution v1.0-rc7 (168 families). `ledger:*` rows admit when
  the signer acts for the owner; `settlement:*` rows admit and refuse
  payment-processor identifiers (CC 3.3.10);
  `membership:widening|removal|resignation:v1` are held shut
  (`registered_family_held_shut`).
- The one holding claim is `custody:ack:v1` `here` at the content's own scope
  (CC 3.1.3.3, 2.4); `holds_bytes` is retired. Claims are renewed at 24 h by
  `spawn_reack_sweeper` and lapse at 72 h. Migration `V190`.
- Key grants are one `scores` row per recipient on `key_grant:{content,epoch,
  stream}:v1` (CC 3.3.2), delivered only to the recipient's node and never
  withdrawn; the SET row types are retired. Migration `V192` re-emits held
  wraps as rows on first boot.
- A room stream is keyed per `(stream_id, epoch)` (CC 5.3.3.1, CC 5.1).
- `Error::MalformedRow` (kind `federation_malformed_row`) is the terminal
  refusal for unreadable signed rows. `purge_unauthorised` bodies carry a
  `reason` token and a `retryable` flag.

### Added

- `Engine::put_plaintext_dag_chunk` and `Engine::finalize_blob_chunks_signing`
  for incremental plaintext DAG writes.
- Takedown is one bytes-plane tombstone (`Engine::takedown_tombstone`,
  CC 4.5.3, CC 4.5.5), authorised by a duty-holder over the content's held
  bindings; taken-down or purged bytes are refused at every write
  (`blob_purged`).
- `public` rooms with open admission and the `community:listing:v1` door
  (CC 3.2).
- `register_stream_epoch_dek` accepts a caller-supplied stream epoch DEK
  (CC 5.3.3.2.5). Migration `V193`.
- `DurabilityDeficit` and `BlobCustody` gain `withheld`.

### Fixed

- Self and family content key grants reach the owner's other devices; a
  mis-built axis stays dirty and is reported as `misbuilt`.
- A purged v3 root takes its nested DAG; room retention never evicts an open
  stream epoch or orphans a retained manifest.

### Adoption

- **Breaking:** removed `MultimediaConfig`, the `holds_bytes` helpers,
  `SignedKeyGrantSet` and `process_takedown_admission_with_config`.
  `promote_adopted_manifest_to_dag` takes a required `disposition`;
  `BlobStorage` implementers add `put_dag_manifest_over_held` and
  `stream_dek_evict_room_chunks`. Build stream-keyed room chunk provenance with
  `BlobProvenance::for_stream_keyed_chunk`.
- New exhaustive variants include `Error::MalformedRow`,
  `KeyGrantRefusalReason::{RecipientNotInAudience, SetRetired}` and five
  stream-epoch `BlobError` variants.
- Upgrade the fleet together: v54 and v55 nodes do not read each other's
  holding claims or key grants.

## [54.1.1] - 2026-10-12

- Internal: fixes the Windows wheel CI job so the release carries its signed
  build manifests and attestations. No library change.

## [54.1.0] - 2026-10-10

### Added

- The steward purge door `federation::steward_purge` (CC 2.4.1.1, CC 3.3.2,
  CC 4.5.3): `Engine::{purge_dry_run, purge_rows, purge_status, purge_finalize,
  apply_replicated_purge, ...}`. A purge needs a quorum-cosigned
  `takedown_notice` over the selection digest, tombstones whole or not at all,
  and hard-deletes only after a 72 h dwell. It never touches a key or the
  accountability record, and refuses records whose subject is a person.
  Migration `V187`.
- Mock runs are refused at the federation tier (`trace_run_kind_mock`,
  CC 3.1.5); `run_kind` is a signed trace member.
- `capacity_consent_stance_with_basis` returns the rows that decided consent.
- An invalid stored Key row is replaced by a valid re-signed record
  (`InvalidReplaced`). Migration `V186`.

### Changed

- Unknown signers (`Error::AttesterKeyUnknown`) and missing bindings
  (`Error::SignerDoesNotActFor`) are retryable; `SignatureInvalid` is terminal.
- Accord proposal nonces are proposer-minted (CC 4.2.6); reuse is
  `Error::AccordProposalNonceReused`. Migrations `V188`, `V189`.

### Adoption

- **Breaking:** removed `issue_accord_nonce` and `accord_nonce_issued`. New
  exhaustive variants include `BlobError::Purged`, `Error::PurgeRefused`,
  `Error::AttesterKeyUnknown`, `Error::SignerDoesNotActFor` and
  `Error::LicensureDelegatorNotAuthority`.

## [54.0.0] - 2026-10-09

### Changed

- Requires CIRISVerify 20.1.0; the wheel's `Requires-Dist` is
  `ciris-verify>=20.1.0,<21`.
- `stream_seal::stream_nonce` delegates to verify and returns `[u8; 12]`; new
  `seal_stream_chunk` / `open_stream_chunk` are the stored construction.
- Licences are judged at their signed `asserted_at` and at receipt, the
  `license` and `grant` walks honour delegation terms, and a term over one year
  is not live (CC 4.4.3.2.8). New `Engine::licensure_status_set` and
  `Engine::licences_issued_under`.

### Added

- A `grant`-scoped delegate may issue a grant (CC 2.4.1.2.1).
- A cycle-closing capability `delegates_to` is refused
  (`Error::DelegationCycle`, CC 4.1.1).
- Affiliations declare their cohort and a typed `AffiliationConfig`
  (CC 4.4.3.2.8). Migration `V182`.
- `OutboundQueue::outbound_counts()` and `Engine::backfill_dag_chunk_links`
  (migration `V185`).

### Fixed

- A steward's shorter `retain` window bounds both retention sweeps.
- Plaintext blobs shared by several rooms keep every room (migration `V184`);
  the wire index keeps one hash per record (migration `V183`).
- The postgres outbound queue's `queue_id` doors work.

### Adoption

- **Breaking:** `tls` implies `postgres` and `pyo3-sqlite` implies `sqlite`;
  `seal_chunk` / `open_chunk` are removed. New exhaustive variants include
  `Error::DelegationCycle` and `ReplicatedKeyOutcome::ScrubsRehydrated`.

## [53.2.0] - 2026-10-08

### Added

- Releases are attested through Sigstore: SLSA build provenance over the abi3 desktop wheels and release tarballs, and a `https://ciris.ai/attestation/cc-conformance/v1` attestation over `evidence/cc_impl.tsv` with predicate `{cc_tag, registry_sha256, crate_version, merge_sha}`. `scripts/verify_release.sh v<ver>` checks them (needs gh 2.49+).
- `observe::emit_metrics()` and `Engine::emit_telemetry_metrics()` write every telemetry counter through the `metrics` 0.24 facade as `Counter::absolute(value)`, with its catalogued name, labels and unit; without an installed recorder they are no-ops.
- The telemetry catalogue is an OpenTelemetry Weaver registry under `telemetry/registry/` (`schema_url: https://ciris.ai/schemas/persist/telemetry/1.0.0`), rendered to `telemetry/catalog.json` and held equal to `TELEMETRY_CATALOG`. Attribute ids (`backend`, `door`, `fold`) are unprefixed.
- `scripts/release.sh` runs a release as resumable stages from a written CHANGELOG section to a pushed tag; `scripts/release_finish.sh` completes it after the tag run.

### Fixed

- The tag job signed a stale earlier-release wheel's hash for some targets (`x86_64-pc-windows-msvc` on 53.0.1 and 53.1.0–53.1.8; `aarch64-unknown-linux-gnu` on 53.1.8). `target/wheels/` is now cleared before the build, exactly one `ciris_persist-<v>-*.whl` is signed per target, and `scripts/bits_changed.sh` refuses a wheel whose hash matches the previous release or a known-stale hash. The affected registry rows are reposted through `.github/workflows/reregister-manifests.yml`. CIRISVerify 20.1.0 refuses a `binary_hash` that does not match `binary_version`.

### Adoption

- Hosts: install a recorder that resolves `metrics` 0.24 to receive counters. New dependency `metrics = 0.24`; no wire or ABI change.
- To verify a release before pinning, use predicate type `https://ciris.ai/attestation/cc-conformance/v1` with `--source-ref refs/tags/v<ver>`.
- Internal: release scripts, certify, CI matrix, mutation and feature-powerset tooling.

## [53.1.8] - 2026-10-07

### Fixed

- The capacity score emit gate now folds consent through the subject's principals, so a steward's grant naming the machine (`for_key_id`) admits the emission it already admitted at precheck. One fold, `consent_by_humans::capacity_consent_stance(directory, attester, subject, family, now)`, serves the gate and is exposed as `Engine::capacity_consent_stance` (Python `Engine.capacity_consent_stance(attester_key_id, subject_key_id, family, now_iso=None)`; unknown family token raises `ValueError`).
- The gate asks `analyze:<family>` (e.g. `analyze:capacity`), and its refusal names that scope. New `ConsentGatedFamily::from_token` and `ConsentGatedFamily::analyze_scope`.

### Added

- Always-on read telemetry in `crate::observe`: per-`(backend, door)` counters of reads, rows and decoded envelope bytes across 22 read doors, plus per-fold attribution for the consent, trust-root, audience and admission folds. Catalogued in `observe::catalog::TELEMETRY_CATALOG` (`ciris.persist.read.calls|rows|bytes`, `ciris.persist.fold.calls|reads|rows|bytes`).
- `Engine::telemetry_snapshot()` (`TelemetrySnapshot`), `Engine::cache_stats()` (`EngineCacheStats`) and `Engine::admission_cache_stats()` (currently `None`); Python mirrors return dicts.

### Adoption

- Pin-compatible with 53.1.7: no wire, ABI, migration or verify change. Scorers should use `capacity_consent_stance(canonical, agent, "capacity")` as their consent precheck.

## [53.1.7] - 2026-10-07

- V181 `federation_attestations_reference_seek` indexes `(references_attestation_id, attestation_type)` on both dialects, so `list_attestations_referencing` (called per conferral row by `trust_root::live_conferrals`) seeks instead of scanning the table.
- `list_attestations_for_type` on sqlite now seeks V178's `federation_attestations_attested_composer_ref` instead of walking the subject's slice.
- The trust-root walks (`trusted_roots_of`, `trust_root_valid`, the capability walk, `owner_granted_scope`, `transit_eligibility_walk`, `canonical_community::live_charter_rows`) read only the typed rows and composers they select from, through new `FederationDirectory` reads `list_attestations_for_types` and `list_attestations_by_types` (with dimension exclusion; defaulted bodies). Answers are unchanged.
- No API to call; the index builds at the first boot's migration.

## [53.1.6] - 2026-10-06

- Five hot-path reads no longer load an author's or subject's whole history: `send_set_for` / `owner_node_receives` (owner allow lists read once per owner via `replication_audience::OwnerAllowLists` / `OwnerAudience`), `may_receive_group_plane` / `live_invitees_of`, `live_delegation_granters`, the `config:*` renewal check, `custody_acks_of`, and `nodes_stewarded_by` / `nodes_owned_by`.
- New `FederationDirectory` reads with pin-compatible defaults: `list_targeted_by_dimension_prefix`, `list_attestations_for_type`, `list_attestations_by_type`, `list_attestations_by_dimension_citing`.
- V180 `custody_ack_citation_index` indexes `(attesting_key_id, dimension, evidence_refs[0])` on both dialects.
- Answers are unchanged; nothing to call.

## [53.1.5] - 2026-10-06

- `list_trace_summaries` is a two-phase read (page ids first, then aggregates over only those ids in one snapshot), so it no longer sorts every trace's payload before the `LIMIT`. V179 `trace_events_trace_ts_scope` makes the first phase covering. Pages and `next_cursor` are unchanged.
- `owner_allow_list`, `is_public_group` and the scoped consent fold read only the rows they can select or retire by, through new `FederationDirectory` reads `list_attestations_by_dimension_prefix`, `list_attestations_for_dimension_prefix` and `list_composers_referencing_any` (pin-compatible defaults). V178 `attested_seek_indexes` adds `(attested_key_id, dimension)` and `(attested_key_id, attestation_type, references_attestation_id)`.
- Answers are unchanged; nothing to call. Indexes build at the first boot's migration.

## [53.1.4] - 2026-10-05

- A canonical serve record held at the same signed instant but without the live accord quorum's co-scrub is now replaced by the quorum-signed record (an authority repair, not a rollback). Older records, and equal-instant records already quorum-signed, stay refused. `register::supersede_precheck` names its arm (`Newer | EqualInstant | Refuse`); one decision `decide_canonical_supersede` serves every supersede door.
- Every `federation_keys` UPDATE door (`adopt_scrub_upgrade`, `supersede_canonical_record`, `store_rebound_key_record`, `adopt_genesis_reanchor`) now writes the whole scrub set (`additional_scrubs`), not scrub #1 alone.
- Nodes seeded from the July bake now boot seated in the community leg.

## [53.1.3] - 2026-10-05

- `withdraw_location_proof` re-indexes the withdrawn row under its new content hash on every backend.
- Location-proof withdrawal is a compare-and-set on sqlite and postgres; the first withdrawal's instant and signature stand under concurrency.
- The custody row-target check reads a plaintext room's group (and `affiliations`) from the row's V177 group when there is no DEK binding.
- Plaintext room writes stamp `group_key_id`: `put_blob_with_scope` and `put_blob_signing_at` take a `group_key_id` argument.

## [53.1.2] - 2026-10-05

### Added

- V177 `federation_blobs.group_key_id` records the group a blob was sealed for; `store_blob_local` and `ManifestRowSpec` take `group_key_id`, and `BlobProvenanceRow.group_key_id` resolves a family blob's durability audience. No backfill.
- `FederationDirectory::withdraw_location_proof`: the attester re-signs the held proof with `withdrawn_at` set (CC 3.3.3); a replicated withdrawal offered to `put_location_proof` routes through the same check.

### Fixed

- Family rekeys and stream re-wraps are bounded by the group, so growing one family no longer wraps another family's content to the newcomer; a stream append naming another cohort is refused before any key moves.
- The accord version door bounds recovery exceptions to the charter in force, refuses a withdrawn named charter (`accord_charter_not_held`), and refuses a seat listed twice (`accord_roster_change_uncovered`). `canonical_community::live_charter_rows` is the one live-charter filter.
- Custody reports take the target from the held row, `custody_view` only folds the blob's own streams, `put_custody_ack` resolves the node key first (`custody_ack_here_node_key_unknown`), and `CeremonyState::from_json` validates instead of panicking.
- A subject may `withdraws` but not `recants` a row about them (CC 2.4.1.1; `recants_not_admitted`). A non-holder's rule-stamped `withdraws` of a `holds_bytes` row is refused (`custody_ack_withdraws_not_the_holder`).
- Importing a genesis bundle installs the accord head first, so a later imported ceremony survives a boot of an older compiled bundle.
- The certify clippy leg also runs `--all-features --all-targets`.

## [53.1.1] - 2026-10-05

- The final genesis is baked: `src/federation/genesis/canonical_seed.json` is the real ceremony's version-3 bundle (family `humanity-accord`, `quorum:2/3`, holders A1/B1/C1, serve node `ciris-canonical-1-d7bdeu223k`), `sha256 = db5e8e8391261dca10c7e701e18bcd26bd8f43ab8e5b8c11ede999ca0befe9f2`.
- At boot, an upgraded node's prior-genesis accord head and `ciris-canonical` birth are replaced by the bundle's (prior rows kept as superseded), so upgraded and fresh nodes hold one head. An imported bundle never replaces a rooted row, and a bake never rolls back a version chain (`RosterSource::{Bake, Import}`, `CommunityLegOutcome::Replaced`).
- An upgraded node keeps the earlier serve record for `ciris-canonical-1-d7bdeu223k`, because the final bundle's record carries the same signed `valid_from`; a fresh node holds the final bundle's. Same key and roles.
- `recover_accord_holder` refuses a non-accord family (`accord_recovery_not_an_accord_family`); `is_public_group` honours only the charter the family head names.
- `verify_ceremony_outputs` seeds its scratch node from the bundle under verification.
- A withdrawn DAG answers `BlobError::Withdrawn` from every door that reads it (`stream_chunks`, `serve_blob_to_peer` and the chunk serve door); hosts must handle `Withdrawn` on each path.
- Requires CIRISEdge 40.0.2 or newer; no wire change.

## [53.1.0] - 2026-10-04

### Added

- A chunk of a withdrawn file is judged by its file (CC 2.3). V176 `federation_dag_chunks(manifest_sha256, seq, chunk_sha256, stream_id)` is written by persist at seal and at `promote_adopted_manifest_to_dag`; a chunk is `Withdrawn` only when every manifest holding it is withdrawn.
- `Engine::evict_blob` on a withdrawn manifest also evicts its withdrawn chunks; `EvictBlobReport` gains `dag_chunks_evicted`.
- `Engine::chunks_of_manifest` and `Engine::dag_contains_chunk` (Python `chunks_of_manifest_json`, `dag_contains_chunk`).
- `genesis::install_accord_genesis_head` is the one accord-head installer for boot and import; a stale genesis head of the same accord whose charter is no longer live is replaced by the bundle's.
- `genesis::install_genesis_bundle_roster` (Engine `install_genesis_bundle_roster`, Python `install_genesis_bundle_roster_json`) imports a verified version-3 bundle and returns per-record outcomes (`installed`, `already_held`, `successor`, `refused`).

### Adoption

- New required trait methods: `FederationDirectory::dag_manifests_of_chunk`, `BlobStorage::dag_chunks_of_manifest`.
- DAGs sealed before 53.1.0 get their chunk relation when re-promoted; until then their chunks read `Unbound`.
- Hosts importing a trust root should call `install_genesis_bundle_roster_json` after `verify_bundle` instead of installing rows one by one.

## [53.0.1] - 2026-10-03

- A `custody:` row no longer counts as binding content (`admission::envelope_binds_content`), so a device's custody report cannot keep a withdrawn file live or make the device a subject of the content. Postgres's `attestations_binding_content` filters through the same predicate.

## [53.0.0] - 2026-10-03

### Adoption

- **Breaking:** no cross-version compatibility; v52 and v53 nodes do not interoperate on the changed wire shapes. Upgrade the fleet together.
- Occurrences must carry a real `device_class`: personal (`phone`, `laptop`) receives the owner's self/family content and keys; `server`, `embedded`, `service` and `agent` receive none unless listed. A re-class is admitted (last-signed-wins) and re-keys the device.
- Re-pin `REPLICATION_POLICY_HASH = 1860451cf166879431dadf433422f6fdb43a911b5c889b0f55ca491262393869` and `CONSENT_GRAMMAR_HASH = 4d473eac6f2bfde1a78b01e9a2ac8442fc9adb5207c7adeb51d509215b79e843`; route send/receive through `replication_audience::may_receive` and `may_receive_group_plane`.
- Family and community supersedes must set `prev_head_digest` to the held `persist_row_hash`; a charter is in force only when the head names it (`charter_digest`).
- `put_accord_decision` loses `steward_signatures` (V172 drops the column; Python refuses a non-null value).
- `pre_rotation_commitment` takes `&[CommittedKey]` and binds key material; re-commit before relying on a T3 recovery.
- `check_attach_freshness` takes an `AttachDoor` argument; `GenesisFault::Absent` and `GenesisPosture::PreGenesis` gain `reason: AbsentReason`.
- New required trait methods include `FederationDirectory::attestation_type_census` and `trust_direction_held_among`; the `DirectoryOp` digest moved (`TrustDirectionHeldAmong`).
- Acceptance edges must carry a `trust:accepts:v1` label and `attached_head_digest` (use `Engine::trust_acceptance_envelope`); unlabelled `delegates_to` rows outside the pinned genesis bundle give no acceptance and are no charter (V167 records the rows held at upgrade).
- Vendors CC `v1.0-rc6` (158 families); `file:{name}:v1`, unregistered `self:*`, `device:*` and `observation:*` leaves, and `key_grant:*` as a dimension are now refused.

### Added

- `custody:ack:v1` (CC 3.1.3.3): each device reports `here` or `none` for a blob; `Engine::put_custody_ack` (with `caller_aad`) and `Engine::custody_view` fold reports into `here` / `received` / `none` / `unknown` (72 h liveness). `blob_custody` gains `device_custody`.
- `federation::replication_audience` is the one audience resolver for send, hold and serve, with per-node `cohorts` allow lists on the owner's `consent:replication` grant. Keys follow the same audience (`device_rekey_not_in_audience`).
- Every-tier durability (CC 6.1.5.3): self/family bytes replicate among their audience; `federation::durability` adds `content_audience`, `durability_mode` and `Engine::durability_deficit` (Python `durability_deficit_json`).
- Self/family chunk streams use one DEK per `(stream, epoch)` (CC 5.3.3.1): V168, manifest v4, the `key_grant:stream:v1` plane, a zero-length terminator per epoch, `Engine::sealed_dag_readiness`, and the retryable `blob_chunk_key_not_yet_granted`. v2 DAGs still read. V175 indexes chunks by sha.
- `genesis::ceremony` assembles the version-3 genesis bundle from caller-stamped inputs (`plan`, `next_items`, `add_partial`, `finish`); the bundle carries the accord family record and `ciris-canonical` birth, and the separate community seed asset is removed.
- Accord holder recovery (CC 4.2.6): `draft_accord_recovery` / `recover_accord_holder` rotate one seat under a pre-committed recovery key; the accord charter requires `recovery_commitments`. Recoveries replicate.
- Accord roster changes are admitted as versions bound to authorized, closed `roster_change` decisions with a standing strict majority; seats go only to `accord_holder` keys.
- Lineage heads (CC 3.2 T6): V174 `prev_head_digest` / `charter_digest`; a version must agree with the roster fold (`lineage_version_disagrees_with_roster_fold`), and an uncovered roster row lags the head (`lineage_head_lags_roster`).
- Row types (CC 2.4) are classified against the CC registry in report mode (`ROW_TYPE_ENFORCEMENT = Report`; `Engine::row_type_report`); carrier row shape is enforced (`federation_carrier_row_malformed`).

### Changed

- A superseded grant hands standing to its successor and a withdrawn one has none (CC 3.2 T2); acceptance edges rotate the same way.
- `witness_quorum` absent or `0` means witnessed mode off; `DEFAULT_WITNESS_QUORUM` is removed and a quorum of 1 is refused.
- A peer does not re-judge another node's attach; seated accord holders found infrastructure communities, and accord-scrubbed nodes are seated without an acceptance.
- `Engine::from_shared` and `from_shared_with_local` set the backend's node key.
- The identity re-signing a pair no longer demotes the occurrence's consent.

## [52.0.2] - 2026-10-01

- The postgres pool's connector runs on persist's own tokio runtime (`store::postgres_runtime_connect::PersistRuntimeConnect`), so a thread without persist's runtime (another statically linked wheel's thread) gets a connection instead of aborting the process. A pool supplied through `PostgresBackend::from_pool` is not wrapped.
- No wire, hash, ABI or migration change.

## [52.0.1] - 2026-10-01

- Session liveness reads the signed lease: a `session:*` claim is live while `now < valid_until`, so a renewal that keeps `claimed_at` stays live (`session_claim::row_is_live`).
- A room that never rotated past epoch 0 is enumerated by `BlobStorage::community_dek_communities()` and re-wrapped for a member's late device.
- `persist_row_hash` truncates instant fractions the way postgres reads them back, so a stored row re-offered byte for byte hashes the same.
- No wire, hash or migration change.

## [52.0.0] - 2026-09-30

### Adoption

- **Breaking:** a revocation names its subject by `revoked_key_sha256_ed25519_raw` (SHA-256 of the raw Ed25519 key; `federation::key_digest::Sha256Ed25519Raw`); `revoked_key_id` becomes optional and the revocation binding has 8 members (`REVOCATION_BINDING_MEMBERS`). A digest-only revocation of an unheld key is admitted. V163 migrates; `FederationDirectory` implementors add `revocations_for_subject`; capsule `DIRECTORY_ABI_VERSION` is 7.
- **Breaking:** every roster growth needs the member's own signed acceptance of a live proposal (`membership:proposal:v1`, `membership:acceptance:v1`, `membership:decline:v1`; `Engine::propose_membership`, `reply_to_membership_proposal`). A founding record admits only members who signed it (`SignedFamily.cosignatures`, V162); a supersede never adds a member. Refusals are `federation_membership_acceptance_refused`.
- **Breaking:** manifests above the inline cap are written as a v3 root over v2 children (V160); pre-v52 peers refuse a v3 root. New doors `open_sealed_manifest_page_as`, `adopt_sealed_manifest_child`.
- `BlobStorage` implementors add `adopt_sealed_chunks_at`.
- Renamed: `store::accord_key_fingerprint` → `sha256_of_pubkey_base64_text`; `RotationCollision.existing_key_fingerprint` → `existing_key_sha256_of_pubkey_base64_text` (also the Python dict key).
- A byte-identical re-offer of a held record now settles as idempotent success before verification and quota (`replication_policy::settle_if_held`).

### Added

- A quorum family can dissolve (`Family.dissolved_at`, V166, a terminal amendment via `supersede_family_with_quorum`; later writes refused `federation_group_dissolved`), and a member can leave on their own signature.
- `Engine::abandon_stream` tombstones an unsealed stream (V160 `abandoned_at`).
- `adopt_sealed_chunks` adopts up to 64 chunks / 32 MiB of one stream in one transaction (Python `adopt_sealed_chunks_json`); V165 makes the per-epoch chunk cap O(1).
- `stream_sth::produce_stream_sth`, `Engine::sign_stream_sth` (Python `sign_stream_sth_json`) mint per-stream STHs; an inline blob has a one-leaf log named by `inline_blob_stream_id`.
- `BlobStorage::list_stored_delivery_receipts_for` returns `received_at` beside each receipt.
- The `consent:community_trust` gate and fold (CC 3.3.1; `Engine::community_trust_consent_for`).
- V161 keeps every identity-occurrence assertion in an append-only history, so a node-bearing verdict cannot change after the fact.
- `moderation:*` rows may name `subject_sha256_ed25519_raw`.

### Fixed

- `session:*` rows require `claimed_at` and `valid_until`, at most 86 400 s apart.
- Family seals carry `family_key_id` so family files publish; a family member's node is party to the family's content.
- An unknown `binding_provenance` token is refused instead of read as `Rooted`.
- The JCS signing form no longer deep-clones the envelope; no byte change.

## [51.3.0] - 2026-09-29

- A second device can read a sealed chunk-DAG file it adopted, not just its manifest: `Engine::open_sealed_manifest_as`, `Engine::promote_adopted_manifest_to_dag` (Python `open_sealed_manifest_json`, `promote_adopted_manifest_to_dag_json`).
- `Engine::put_blob_chunks_signing` (Python `put_blob_chunks_signing_json`) stores a plaintext chunk DAG under an author key and announces it.
- No wire, hash or migration change.

## [51.2.0] - 2026-09-29

- The Live listings honour every retraction the write door admitted (owner, subject and delegate `withdraws`), not only the author's own.
- An exact roster re-add is the idempotent no-op regardless of the spec.
- The principal resolver requires the occurrence's own agreement or a trusted-local binding, so a key cannot make itself another occurrence's principal.
- No wire, hash or migration change.

## [51.1.0] - 2026-09-29

- `Engine::blob_custody` (Python `blob_custody_json`) reports who can open a blob and how many copies are known; self/family copies are reported as not observable (`copies_observable: false`). No wire, hash or migration change.

## [51.0.0] - 2026-09-29

### Added

- Witnessed lineage (CC 3.2 T6): `ciris.lineage_head_cosign.v1` cosigns stored in V159 `federation_lineage_head_cosigns` via `FederationDirectory::put_lineage_head_cosign` (Engine and Python `put_lineage_head_cosign_json`). The current head is the latest witnessed version; competing witnessed heads freeze the lineage and emit `hard_case:lineage_equivocation`. `Engine::lineage_head` / `lineage_head_json`.
- Attach freshness (CC 3.2 T4a): charters carry `attach_window_secs`, `witness_cadence_secs`, `witness_quorum`; acceptance edges carry `attached_head_digest`; stale attaches are refused `trust_root_head_stale`.
- Liveness margin (CC 3.2 T7): a trust-root community needs M + 1 active founders to admit; a stalled root stays valid but refuses new members (`liveness_stalled_non_admitting`) and emits `hard_case:community_liveness_stalled` / `_restored`.
- The owner of a node may withdraw rows the node produced while they owned it (CC 3.4.7.3).
- Sealed media descriptors (CC 3.3.13): `MediaSource.sealed_descriptor`; `Engine::seal_descriptor_for_blob`, `open_descriptor_for_blob` (with `caller_aad`).

### Changed

- **Breaking:** `MediaSource.format` is `Option<String>`; `open_descriptor_for_blob` takes `caller_aad`.
- Self/family stream seals wrap the manifest and every chunk to one recipient set; `SealStreamScopedResult.chunk_key_grant_emissions`.
- Postgres attestation projections run inside the write transaction.
- `delegation_purpose` is a widening-protected member.
- Re-vendored CC registry (149 families) adds `capacity:relay_delivery`.

### Adoption

- Requires CIRISVerify 18.0.0 (`ciris-verify>=18.0.0,<19`).
- Re-pin `ENVELOPE_VOCABULARY_SHA256 = c9558c98bf871e97c2e73c428894e2dc642fcffec4de92da06ab5a9fa69ddca2`; directory-capsule digests move (ABI stays 6).
- Do not emit sealed descriptors until every reader runs v51; v50 nodes refuse an owner's withdraws that v51 admits.

## [50.0.0] - 2026-09-26

### Security

- The consent sweep never widens a placed row: a `self`/`family` row whose envelope names a cohort target (top-level alias or a blob pointer's `content.community_key_id`) is no longer republished federation-wide (`admission::envelope_names_cohort_target`). Rows already widened are not repaired.

### Added

- A member's new device receives what the member holds: `Engine::rekey_community_member_device_add` (Python `rekey_community_member_device_add_json`) re-wraps retained community epochs to the device with no epoch bump, and minter nodes do the same on every receive door. Refusals are `federation_device_rekey_refused` (`device_rekey_unbound` is retryable).
- The `ciris-canonical` trust root, born as a post-genesis community contribution under the accord quorum and amended by its founders' quorum: `SignedCommunity.cosignatures` and `lineage` (V158), `StoredStanding::{Rooted, Stalled, NotRooted}`, `RootKind::Community`, `GET /v1/trust-root/bundle`, `pin_trust_from_bundle_response`, `resolve_community`.
- `apply_replicated_community` is the replication entry for community records (`ReplicatedCommunityOutcome`); `put_community` is strict whoever signs.
- Node-bearing keys cannot found or govern `infrastructure` communities, and a `{node,user}` / `{node,agent}` key cannot be minted (`NodeIdentityNotExclusive`, `NodeIdentityImmutable`). Infrastructure communities must declare `quorum:M/N` with N equal to the founder count.
- Delegation walks default to 5 hops (`DEFAULT_DELEGATION_DEPTH`; 16 by opt-in); beyond-cap chains are reported (`ReachabilityVerdict::BeyondDepthCap`). V157 records each withdraws row's admitting depth; re-judge stored rows with `check_withdraws_admission_as_admitted`.

### Changed

- `Engine::open_mls_state(path) -> (XChaChaKvStore, MlsStateCustody)` derives the MLS-state key from the content master's root, hardware or software; `XChaChaKvStore::open_mls_state` is removed.
- `put_attestation_synced` returns `ReplicatedAttestationOutcome` (`Inserted` / `Unchanged` / `Deduplicated` / `Refused`), the same as `apply_replicated_attestation`.
- The dimension grammar is manifest data: one matcher, `namespace::matcher::match_family`, over the vendored CC rc5 registry (148 families); `prefix_match_score` and `registry::case_rule` are removed. Owner bindings by a minor at `federation` scope are refused (`MinorOwnerBindingAtFederation`).

### Adoption

- **Breaking:** `DIRECTORY_ABI_VERSION` 6; both capsule digests moved. `BlobStorage` gains required `load_or_init_content_master_row` and `community_dek_member_grant_epochs`.
- Rc5 grammar refuses shapes v49 admitted, including unversioned open-vocabulary dimensions, unlisted `consent:{kind}` leaves, the old `identity:canonical_binding` spelling, and CIRISVerify 17.1.0's `hardware_custody:{android|ios_secure_enclave|tpm}` entries (do not store them on 50).
- Replication bridges move community apply to `apply_replicated_community`; `RosterRules::of_community` and `community_roster_events` take the node-bearing seat set.

## [49.0.0] - 2026-09-25

### Changed

- **Breaking:** roster standing is the group's `consensus_protocol` (CC 4.4.3.2.3, 4.4.3.4.2): a widening or revocation on a community or family is admitted only when its signers meet the protocol over the authorized roster at `effective_at`. One evaluator, `federation::consensus::evaluate`, covers `founder_only`, `unanimous`, `majority`, `quorum:M/N`, `weighted:`, `custom:` and `reverse_quorum:`. A member may remove themselves; the last founder cannot be removed; the room key and record signer no longer have standing. Refusal: `federation_roster_authority_unauthorized`.
- Roster rows carry `cosignatures: Vec<RosterCosignature>` (V153); `rekey_community_member_revoke` takes co-signatures.
- `list_attestations` honours the lifecycle view (`AttestationFilter::lifecycle`, default `Live`).

### Added

- Family widening plane (`EnvelopeKind::FamilyMembershipWidening`, the 18th kind; V154) with re-admission; `add_family_member` grows a family without rewriting the record.
- Group amendments replicate with a `GroupSupersedeProof` (V155).
- The `listed` membership listing plane (`EnvelopeKind::CommunityMembershipListing`, the 19th kind; V156); `listed_members(room)` is the only roster view a non-member may be served.
- `XChaChaKvStore::open_mls_state(path)` keys the MLS state store from the hardware root (`KVError::HardwareCustodyUnavailable` when absent).
- Android custody attested at key generation: `AttestationEvidence::AndroidGenerationCustody`; `HardwareAttestationPolicy::check` and `check_structure` take the record's Ed25519 key.

### Security

- Federation-row Ed25519 verification uses `verify_strict`; operators holding rows from other producers should re-verify them once.

### Adoption

- Requires CIRISVerify 17.1.0 (`ciris-verify>=17.1.0,<18`).
- Re-pin `ENVELOPE_VOCABULARY_SHA256 = a6a84cc9d5f4d6bd6295cfc78b42bce35145d2bb9ff14391bfe32ab027116a6a`, `REPLICATION_POLICY_HASH = 5501d6b9621e0af400ed89c0c803515b33c084676be5cd5182c3629277d9714a`, `CONSENT_GRAMMAR_HASH = 8230589131945c4b4db3c2e7ca2187e6c02543cd8f084b0f8862eb951d2c82ac`. Append the 18th and 19th kinds; never insert.
- Producers must collect co-signatures per the group's protocol; family revocation resume ids are three-part.

## [48.0.0] - 2026-09-24

- **Breaking:** rooms grow through a community membership widening plane (`federation_community_membership_widenings`, `EnvelopeKind::CommunityMembershipWidening`, the 17th kind, appended). `add_community_member` signs over the widening row and never rewrites the community record; a scrub over the grown record is refused.
- V151 points membership revocations at their group tables, so keyless rooms and families can revoke; the community revocation key gains `effective_at` (re-added members can be removed again).
- One fold, `active_roster_at(record, widenings, revocations, as_of)`, backs every read-time roster gate.
- The promotion sweep and mesh crossing honour a bound steward's consent grant naming a claimed machine (`consent_by_humans::grant_is_authored_for`, `list_live_consent_grants_for`). V152 keys `consent_peer_set` by `(node_key_id, for_key_id, peer_key_id)`.
- New `FederationDirectory::as_dyn_directory()`.
- Re-pin `REPLICATION_POLICY_HASH = 9d62d3a86f7a0ab955969256a10c8160da73a390953ba3c87167a2da96828a19` and `CONSENT_GRAMMAR_HASH = 07a677bbcdff236e2018f0786e8d9b0d0ef6b5b7cc2b871d41459e26ff8864a9`; `DIRECTORY_ABI_VERSION` stays 5.

## [47.4.0] - 2026-09-24

- Persist mints the test-anchor block: `federation::genesis::mint_test_anchor_block` (feature `test-anchor`) and `cargo run --example mint_test_anchor --features test-anchor` print the `CIRIS_TEST_TRUST_ROOT*` block, now with a seventh value `CIRIS_TEST_TRUST_ROOT_MINTED_BY`.
- The seeder logs a warning at boot when a supplied scrub does not verify under the running persist/verify pair, and `root_binding_anchored` logs the full rejection detail.
- Consumers should delete their own minters and re-mint; existing shared-seed values are unchanged.

## [47.3.0] - 2026-09-24

- `trust_root_valid` gains a holder-hardware leg: every charter holder's key record must carry accepted hardware attestation evidence (structural check; YubiKey PIV chains walked against `yubico_root_der`). `TrustRootVerdict` gains `holders_hardware` and `holders_hardware_attested`, folded into `valid`.
- `HardwareAttestationPolicy::check_structure` (no clock) and `admit_key_record`; replicated key records carrying evidence are structurally checked where they land.
- **Breaking in effect:** a key root whose holder record carries no hardware evidence is no longer valid.

## [47.2.0] - 2026-09-24

- A withdrawn reference stops the bytes (CC 2.3): `read_blob_as`, `read_blob_range_as` and `serve_blob_to_peer` refuse a blob with no live binding row, as `BlobError::Withdrawn` (kind `blob_withdrawn`). Retraction authority is re-derived at read time (`blob_tombstone::binding_state`); one live binding keeps the bytes.
- New `FederationDirectory::list_attestations_referencing`; the content resolver matches both `evidence_refs` and typed `BlobPointer` members.
- `Engine::evict_blob(sha)` retracts this node's `holds_bytes` claims before deleting the bytes.

## [47.1.0] - 2026-09-23

- Family and community membership-revocation doors are idempotent on their key on every backend; a community repeat no longer rotates the DEK again, and a family repeat replaces the stored revocation only when it moves the removal earlier.
- `BlobError::SealDidNotOpen` (kind `blob_seal_did_not_open`) separates an authorized read whose seal did not verify from a backend error; Python raises `RuntimeError("blob_seal_did_not_open: <sha>")`.
- `TraceSummary.admitted_at` and `TraceFilter.admitted_window` expose and filter on each trace's admission instant.

## [47.0.0] - 2026-09-23

- **Breaking:** one scope classifier, `cohort_scope::Scope::placement()`, backs every gate, and `affiliations` is a room everywhere (CC 4.4.3.2.1, 4.4.3.2.8). `Audience::Affiliations` carries `community_key_id`; a room-less `affiliations` row is refused and stored ones become read-refused.
- New `ScopeRefusalReason::MembershipUnresolved` (`scope_membership_unresolved`) when the cohort's roster is not held yet; the Python AV-45 message reads `"<kind>: <reason>"`. `ConsentSweepReport` gains `awaiting_roster`.
- Before adopting, count `affiliations` rows with no room: `SELECT count(*) FROM federation_attestations WHERE cohort_scope = 'affiliations' AND cohort_target IS NULL`.

## [46.5.0] - 2026-09-23

- The targeted read gate checks the row's room, not the producer's key, so members can read their own `community` and `family` rows through `list_attestations`. V150 adds a generated `cohort_target` column with a partial index on `(cohort_scope, cohort_target)`; `CallerScope::admits` takes the row's `cohort_target`. A targeted row naming no room is readable by nobody.
- Internal: CI and release tooling.

## [46.4.0] - 2026-09-23

- `AttestationFilter::cohort_scope` filters the attestation plane by the row's cohort (a selection; the visibility gate still applies).
- `adopt_sealed_chunk_json` exposes `Engine::adopt_sealed_chunk` to Python.
- Internal: test provisioning, certify and release tooling.

## [46.3.1] - 2026-09-22

- A claimed node can read its own `self` rows again: the `self` read gate tests the row's target against the caller's self-collective (the caller, its identity, principals, and their active occurrences and owned nodes). Sensitive `config:admission` and `config:transport` leaves stay readable only by the target itself, and `local`-tier rows only by their producer.
- A revoked occurrence no longer inherits its owner through `principals_of`. `CallerScope::admits` takes the row's dimension.
- No wire, migration or vocabulary change.

## [46.3.0] - 2026-09-22

- `send_set_for(k, cohort_scope)` (Python `send_set_for_json`) returns the peers a `self`/`family` record reaches: consent peers plus the nodes owned by `k`'s principals (and, for `family`, by the family's members).
- `rekey_self_occurrence_add_json` and `rekey_family_member_add_json` expose the retroactive re-grant doors to Python.
- `minter_of_blob(sha)` (Python `minter_of_blob_json`) names who sealed a blob.
- A content key-grant set signed by the sealing node is admitted for a person-authored blob when the signer speaks for the author (`self_collective::speaks_for`); `is_audience` / `would_hold` judge `self` rows by principal.

## [46.2.0] - 2026-09-21

- Requires CIRISVerify 16.1.0 (`ciris-verify>=16.1.0,<17`). No persist API, wire, migration or vocabulary change.

## [46.1.0] - 2026-09-21

- `BlobProvenance::from_attestation` reads the key plane (`tier`, `community_key_id`, `epoch`) from a typed `BlobPointer` when the row references the blob that way; the row's placement and authorship still stand. Conflicting or unreadable pointers, and pointers naming another room, are refused.

## [46.0.0] - 2026-09-20

- **Breaking:** `BlobProvenance` gains `minter_key_id: Option<String>`. The minter of a `(community, epoch)` is resolved by `federation::epoch_minter`: the explicit minter, else the minter of the admitted `key_grant` set, else the author. A blob's key identity is `(community, minter, epoch)`.
- Bindings written under the wrong minter rebind when the naming `key_grant` set is admitted (`rebind_stranded_blob_epochs`).
- `BlobProvenance::from_attestation(row, sha256, epoch, minter)` (Python `blob_provenance_from_attestation_json`) builds provenance from the referencing row.

## [45.0.1] - 2026-09-20

- An occurrence resolves deterministically to its principal (the newest active non-singleton binding, then the singleton), so a claimed node is party to its owner's rooms. New `active_identities_for_occurrence` returns every live principal; audience checks union over all of them.

## [45.0.0] - 2026-09-19

- **Breaking:** every `holds_bytes` claim carries a signed `size` (CC 5.3.2.5); claims without a positive size are refused, and blob doors refuse a size that differs from the stored length. `PutBlobAttestation.size` and the FFI `put_blob_json` wire require it.
- **Breaking:** re-pin `ENVELOPE_VOCABULARY_SHA256` (adds `media`).
- The multimedia Source struct (CC 3.3.13): a typed `media` envelope member checked by `check_media_source` at every door, refused by member name (`Error::MediaSourceInvalid`).
- `derived_from` renditions are indexed in V149 `blob_renditions`; `list_derived_hex` (Python `list_derived_json`).
- `list_holders_sized` (Python `list_holders_sized_json`) and `store_plaintext_local`.

## [44.8.1] - 2026-09-19

- **Fixed:** `put_blob_with_scope` and `adopt_sealed_blob_at` index the
  `holds_bytes` claim they write (sqlite and postgres), as `put_attestation`
  does. Previously peers could see the claim advertised but could not fetch it
  until the holder restarted, so blob-backed bodies read `not_fetched`.

## [44.8.0] - 2026-09-18

- The envelope `scope` member carries a consent's scope; a
  `consent:scope:{kind}` companion row confers nothing.
- One scope-token grammar (`federation::consent_scope`, `parse_scope_token`,
  `covers`): `kind[:sub…]` with an open kind set (CC 3.3.1) and closed sub
  forms for `share:cohort:<cohort_scope>`, `analyze:<family>` and
  `retain:<n>d|<n>h`. Consent doors refuse a malformed token with
  `Error::ConsentScopeTokenInvalid`; unknown kinds are admitted.
- `retain:<window>` is honoured: `resolve_scoped_stance` (and
  `resolve_scoped_stance_by_principals`, also in Python) returns
  `ScopedStance { state, retain_until }`, reading `Expired` past the window;
  `resolve_scoped_consent` is now `resolve_scoped_stance(..).state`.
- Only `share` / `publish` grants authorize propagation; others are counted in
  `ConsentSweepReport.declined_by_principle`.
- `run_consent_expiry_sweep` (Python `run_consent_expiry_sweep_json`) emits
  `consent:state:expired` at each grant's lapse.
- `check_capacity_consent_admission` asks `analyze:capacity` (a bare
  `analyze` grant still covers).

## [44.7.0] - 2026-09-18

- A key's holder can re-sign its registration record without it becoming a
  new key: `ReplicatedKeyPlan::Rebind` admits a self-signed bound record over a
  self-signed unbound row with the same key, pubkeys and claim. A changed claim
  is refused with `RebindChangesRecord`.
- `Engine::rebind_key_record` and `Engine::rebind_self_federation_key` (Python
  mirrors of the same names) return
  `RebindOutcome { Rebound | Unchanged | Refused { reason } }`; anti-entropy
  applies rebinds on every backend.
- Migration `V148` adds `federation_key_registration_history`
  (`list_key_registration_history`).

## [44.6.0] - 2026-09-17

- `consent_peers_by_principals(k)` and
  `resolve_scoped_consent_by_principals(target, k, …)` resolve the consent of
  the humans behind any key, combined by `combine_principal_stances` (any
  `Revoked` wins, then `Granted`, then `Expired`).
- A human's consent names one machine: `for_key_id` joins the
  `consent:replication:v1` grammar and the `consent:state:*` envelope.
  Migration `V147` adds the `consent_peer_set_for` projection.
- **Breaking:** `CONSENT_GRAMMAR_HASH` re-pins to
  `ed2b0f2c8b5d3fc54450c180abce14f3d619074c24d5b8669663ff048d8bc482`.
- **Fixed:** steward resolution is deterministic when one occurrence key is
  bound under several identities.

## [44.5.0] - 2026-09-17

- `Engine::serve_blob_range_to_peer`: a ranged serve behind the same
  stop-tier and quarantine gates as `serve_blob_to_peer`.
- `self_at_login` with an `identity_signer` publishes device occurrences
  through the gated door; `SelfAtLoginOutcome` gains `occurrences_published`
  and `occurrences_local_only`.
- **Breaking (Rust):** `Engine::publish_self_occurrence` and
  `publish_self_occurrence_with_local_signer` take
  `valid_until: Option<DateTime<Utc>>` (pass `None`); Python gains a trailing
  `valid_until_iso` keyword.
- Requires CIRISVerify 15.2.0.

## [44.4.0] - 2026-09-15

### Changed
- `KeyGrant` admission asks whether the principal behind the minter is an
  active member: a device occurrence lifts to its identity, a node key to its
  live owner.
- The gated occurrence door admits a content-only signed occurrence, with
  every persisted field bound to the envelope and millisecond-exact instants.
- Subject key ids are validated on emit and ingest (CC 2.3.2.1): empty,
  whitespace, or a malformed `canonical:` id is refused.
- A `withdraws` naming a `key_grant:*` row is refused; rotate instead (CC 3).

### Added
- `Engine::publish_self_occurrence` / `PyEngine.publish_self_occurrence`
  publish the node's own replicable occurrence.

### Removed
- **Breaking:** no classical `holds_bytes` claim. Announcing doors take the
  node's PQC `LocalSigner` and refuse with `AttestationEmissionFailed` before
  storing anything without one; use `with_hardware_signer_hybrid` to announce
  from hardware.
- **Breaking:** a proxy write's holder claim names this node; the row still
  records the author.

## [44.3.0] - 2026-09-15

- `EnvelopeKind::KeyGrant`, the sixteenth kind: replicated epoch- and
  content-axis wrap sets (`key_grant:epoch:v1` / `key_grant:content:v1`), so a
  member's node can open a sealed blob it adopted.
  `Engine::apply_replicated_key_grant` (also Python) admits a set as a union;
  refusals are `Error::KeyGrantRefused`. Encrypted write doors emit;
  `emit_key_grant` and `emit_pending_key_grants` re-emit.
- An epoch belongs to its minter: community-DEK state is keyed
  `(community_key_id, minter_key_id, epoch)`. A minter rotates at its first
  seal after an admitted removal takes effect.
- Migrations `V145` (minter re-key; boot resolves the node key and aborts if it
  cannot) and `V146` (emission ledger, pending content sets).
- **Breaking:** `REPLICATION_POLICY_HASH` →
  `c1082c12db13b6d0f2240b910da2c0008a85b363df4f9b9b73a013ab28cb389d`;
  `CONSENT_GRAMMAR_HASH` →
  `79c74e4d4d04aeb624a7139d705d4882c25f32f6654e5bf017e2f5b99eec38ac`.
  Consumers mirroring `EnvelopeKind` add `KeyGrant`; an encrypted write now
  needs a node that can emit a federated attestation.

## [44.2.1] - 2026-09-14

- **Fixed:** encrypted-at-rest writes failed on SQLite below 3.42 (Debian
  bookworm, Ubuntu 22.04). The live schema's `subsec` defaults are rewritten
  at boot to an equivalent portable form; shipped migrations are unchanged.

## [44.2.0] - 2026-09-14

- `Engine::adopt_sealed_blob` / `adopt_sealed_chunk` (Python
  `adopt_sealed_blob_json`) store a sealed blob received from a peer verbatim,
  optionally announcing a `holds_bytes` claim.
- `Engine::would_hold` is the one accept decision; `Engine::hold_breadth`
  reports `OnDemand` or `ForCohort`. Migration `V144` adds
  `federation_blobs.author_key_id`.
- Cascade results gain `roster: RosterPartition { granted, excluded, absent }`
  and `readable_by_nobody()` (also in the Python JSON).
- **Behaviour change:** a node refuses content it is not party to
  (`BlobError::NotPartyTo`), with no relay exception (CC 4.4.3.2.1).
  `Engine::is_local_or_family_key` is removed.

## [44.1.1] - 2026-09-11

- **Fixed:** nodes that applied `V070` before v43.0.0 failed migration
  validation at boot. `V070` is byte-identical to its original again, and a
  node that recorded the edited checksum is repaired at boot.
- Every shipped migration's checksum is pinned in
  `evidence/migration_checksums.tsv`.

## [44.1.0] - 2026-09-10

- A stream belongs to its first append: migration `V143` adds
  `federation_streams`; a foreign cohort, community or writer is refused.
  `put_blob_chunk_scoped` takes the signer.
- A sealed chunk is bound to its position (`chunk_aad(caller_aad, stream_id,
  seq)`; sealed manifest v2 carries `stream_id` and `seq`).
- **Breaking:** a sealed stream chunk reads through the new
  `read_stream_chunk_as(stream_id, seq, viewer, aad)`, not by sha.

## [44.0.0] - 2026-09-10

- Encrypted chunked content: each chunk is its own sealed envelope and the
  manifest is sealed under the same DEK. Engine and Python gain
  `put_blob_chunk_scoped`, `seal_stream_scoped`, `read_blob_range_as` and
  `stream_chunks`. Migration `V142` adds `plaintext_size_bytes`.
- Caller-supplied associated data binds a seal to its row: `aad` on
  `put_blob_scoped` and `read_blob_as` (Python `aad_b64=None`). It is never
  stored; `aad` at a plaintext tier is refused.
- The transfer path never decrypts; a whole DAG read is capped at 64 MiB.

### Adoption
- **Breaking:** `ChunkManifest` gains schema version 2 for sealed DAGs; v1 is
  unchanged for plaintext DAGs.
- **Breaking (Rust):** `Engine::put_blob_scoped` and `Engine::read_blob_as`
  take a trailing `aad`; pass `None`.
- The JSON `tier` field of the scoped write doors uses the row spelling
  (`invisible_encrypted`, `community_dek`, `plaintext`).
- Requires CIRISVerify 15.1.0.

## [43.1.0] - 2026-09-10

- The sqlite backend runs one writer plus a pool of read-only WAL connections,
  off the async runtime; `CIRIS_PERSIST_SQLITE_READERS` sets the pool size
  (`0` = single connection).
- The retention sweep keeps an evicted blob's epoch binding (migration
  `V140`, `evicted_at`); `read_blob_as` returns `BlobError::Evicted` to an
  authorized viewer.
- `admitted_at` is `NOT NULL` on sqlite, as on postgres (migration `V141`).

## [43.0.0] - 2026-09-09

- Blob storage is encrypted at rest for the `self`, `family`, `community` and
  `affiliations` cohorts, from Rust and Python; commons tiers stay plaintext.
- Migration `V139` adds `federation_blobs.cohort_scope` and `crypto_tier`;
  reads dispatch on the recorded tier, never on bytes.
- One write door, `put_blob_scoped`, resolves the tier from the directory
  (CC 4.4.3.2.1) and seals; one read door, `read_blob_as(sha, viewer)`,
  authorizes first.
- Destroying an epoch deletes its key material atomically and cannot race a
  bind; eviction retracts this node's `holds_bytes` claims first.
- Lifecycle on Engine and Python: `community_dek_set_key_state`,
  `sweep_community_epochs`, `sweep_all_communities`, `retain_past_epochs`.
- **Breaking:** no body-taking write at an encrypted cohort; `BlobStorage`
  floor methods require a crate-private `StorageFloor` token.

## [42.1.0] - 2026-09-08

- **Fixed:** the dimension prefix filter is case-sensitive on every backend
  (CC 3.1.7 R3).
- Dimension reads are index-served (migration `V137`).

## [42.0.0] - 2026-09-06

### Changed
- The steward-binding predicate, admission gate and `steward_bindings_of` key
  on owner-binding edges alone (CC 3.2).
- `scope_covers(held, wanted)` makes scope matching directional at a `:`
  boundary: a parent token covers its child, never the reverse.
- Dimensions are case-sensitive per segment class (CC 3.1.7 R3,
  `check_dimension_case_rule`); the CC registry is re-vendored to `1.0-rc5`.
- Requires CIRISVerify 15.0.0; the wheel requires
  `ciris-verify>=15.0.0,<16`.

### Added
- `duty:{kind}` family, with `check_duty_admission` bounding a duty to the
  permission it attaches to.
- `federation::licensure`: a set-valued status fold (`revoked` absorbing)
  over rows from the authority or its `license` delegates.
- `session:{kind}` rows must be self-reports (CC 3.4.3); `config:` renewals
  must `supersedes`; `distinct_self_reporting_subjects`.
- `license` and `grant` delegated duty scopes.

### Adoption
- **Breaking:** an agent member with only a plain conferral is not
  steward-bound, so its community is refused (`UnstewardedCommunityMember`).
  Re-issue the edge with `delegation_purpose: "owner_binding"` (CC 2.4.1.2).
- **Breaking:** `config:admission` and `config:transport` rows above `self`
  are refused.

## [41.2.0] - 2026-09-05

- `TaskStatus` gains `Rejected`, accepted by every task door (migration
  `V136` widens the CHECK on both backends).

## [41.1.0] - 2026-09-04

- **Fixed:** an owner-binding already published at a discoverable scope is no
  longer a widening candidate, so `promote_consented_backlog` stops reporting
  a phantom `awaiting_actor`.

## [41.0.0] - 2026-09-04

- **Breaking:** `FederationDirectory` gains the required method
  `put_attestation_with_origin` (`WriteOrigin`), with default doors
  `put_attestation_authored` and `put_attestation_synced(row,
  authenticated_peer)`.
- A node's own writes are charged only the node ceiling, never a per-peer
  bucket; syncs from an authenticated cohort-mate share a sync budget
  (`SYNC_BUDGET_MULTIPLE`); strangers keep per-peer metering.
- Requires CIRISVerify 14.2.0.

## [40.0.0] - 2026-09-03

- A widening's `asserted_at` is the claim's instant, carried verbatim; the
  new signed member `widened_at` records when it was placed (CC 2.6.7).
- **Breaking:** `ENVELOPE_VOCABULARY_SHA256` re-pins to
  `e7135559a3d843ecff3ad34ee3b1a10acf92b33f199a327758139969e19f5699`.
- Widenings minted by v39.0.0 carry no `widened_at`.

## [39.0.0] - 2026-09-02

- **Breaking:** promotion no longer re-signs an actor's row with the node key.
  `promote_attestation`, `set_attestation_cohort_scope`,
  `attestation_promote`, `repair_stranded_scope_backlog` and related doors are
  removed; `ConsentSweepReport.rescoped` is replaced by `widened` and
  `awaiting_actor`.
- `enter_mesh` (CC 5.3.2.4.2) crosses a local row to federation over the same
  bytes, actor-signed or with an appended node co-scrub (`cosigned_at`).
- `widen_audience` (CC 4.4.3.3.1) writes an actor-signed `supersedes` at a
  strictly wider `cohort_scope`.
- `ContextualIntegrity` (the nine CC 4.5.1.1 axes) and `MeshCrossingOutcome`
  (`Crossed`, `AlreadyInMesh`, `AlreadyWidened`, `AwaitingActor`).
- Sign at write: `LocalAttestationInput::bind_for_signing`.
- Python: `enter_mesh`, `widen_audience`, `describe_crossing`.

### Adoption
- Signed instants are millisecond resolution (CC 2.6.2); truncate window
  bounds with `admission::truncate_to_substrate_resolution`.
- Type-keyed readers must resolve a widening through
  `references_attestation_id`.

## [38.8.0] - 2026-09-02

### Added

- `known_wire_hashes` (V134): the set of wire hashes a node knows exist in the federation but deliberately does not hold, with `insert_known_wire_hash`, `known_wire_hash_contains`, `list_known_wire_hashes_since` and `evict_known_wire_hashes` on all three backends. It is a separate table with no `record_key` and its own return type (`KnownWireHash`), and never feeds the holdings read: a known-only hash never makes a node think it already holds a record.
- Ageing is on `last_advertised_at`, bumped monotonically on every sighting; paging is by content hash. Eviction takes a caller-supplied cutoff instant; where the size bound and the cutoff conflict the cutoff wins and the overage is reported in `KnownHashEviction::over_bound_by`. Non-canonical (empty or mixed-case) hashes are refused. `advertised_by` is local-only and never replicated.
- The capsule ABI routes `list_wire_hashes_since` and the four new methods through `DirectoryOp`, with distinct `WireHashes` and `KnownWireHashes` result variants. Append-only growth: `DIRECTORY_ABI_VERSION` stays at 3.
- `resolve_serve_tier` (and an `_over_roster` variant) resolves `ServeTier { None, MeshServer, Canonical }`, ordered so consumers gate with `tier >= MeshServer`. `MeshServer` needs both the owner's `infra:serve` grant and the subject's own claim, and the subject must be a node. A read failure is an `Err`, never `ServeTier::None`. An expired key holds no serve tier.
- A build gate requires every column holding crypto material to declare its natural key.

### Changed

- V135 moves trace signatures to `trace_thought_signatures` (keyed by thought) and drops the per-event pubkey and signature columns from `trace_events`; reads rebuild both fields, so `TraceEventRow` is unchanged. Legacy classical-only rows sharing a thought id do not read back as PQC-signed.
- Trace admission resolves the PQC public key from the directory, fail-closed, rather than trusting the payload's key. A classical-only trace still gets `HybridRequired`.
- Requires CIRISVerify 14.1.0 (all Cargo pins together).

### Adoption

- **V135 is irreversible.** The backfill aborts the whole migration (one transaction) if any thought carries two signatures, but the column drop cannot be undone, and the freed space returns only after an operator `VACUUM`. Deploy it deliberately.

## [38.7.0] - 2026-08-30

### Fixed

- The destination prune ages rows on `last_seen_at` alone; quorum-asserted routes have no staleness clock and are kept until superseded. Callers must advance `last_seen_at` on confirming sightings.
- The expiry reaper has an `Engine` facade.
- `storage_summary()` no longer walks database pages; `storage_summary_with_table_bytes()` does so on request, and `bytes_measurable` reports which one you got.
- The subject-binding projection is built by CIRISVerify's own builder, so persist binds `valid_until`; `valid_until` compares as an instant. `bind_subject_into_envelope` omits an absent `valid_until` from the envelope, so no-expiry records keep their pre-14.0 signing bytes.

### Added

- `check_config_self_or_owner_admission`: a `config:{scope}` attestation must be authored by its subject or the subject's live `owner_of` (CC 3.4.5), enforced at `put_attestation` on all backends and at promotion. An ambiguous owner returns `Error::AmbiguousNodeOwner`.
- `list_wire_hashes_since(kind, after_content_hash, limit)` returns a kind's complete hash set from `signed_wire_index` without reading rows.
- The session-claim plane: a `session:*` registry row, `resolve_claim` (earliest `claimed_at`, ties to the lowest occurrence key id) and `handler_for`, keyed by `(community, session)`. An unclaimed exchange is never acted on, even by a single-node self.
- The `load.ceiling` mesh-config key (CC 4.2.1) lets an owner relieve a node; it can only lower load, and the most restrictive value wins across roots.

### Changed

- Requires CIRISVerify 14.0.0 (all Cargo pins and the wheel's `Requires-Dist`).

## [38.6.0] - 2026-08-26

- `check_node_agency_admission` tests membership: any key whose `identity_type` includes `node` cannot receive agency, including a `{node, agent}` hybrid (CC 3.4.7.3 Clause B).
- `may_act_through(agent, node)` (CC 3.4.7.3 Clause D): true when the node's single owner is among the agent's stewards. An unowned or ambiguously owned node is an `Err`, never `false`.
- Citations of CC 1.13.5 for the node-agency rule now point to CC 3.4.7.3, and the `NodeAgencyForbidden` message no longer says "node-only".

## [38.5.0] - 2026-08-26

- `put_attestation` returns `AttestationOutcome { Inserted, AlreadyHeld }`: re-delivering a row already held is a success, not an `Error::Backend`. A different row under an occupied id is a typed `Error::Conflict`.
- **Breaking:** `DIRECTORY_ABI_VERSION` 4 → 5; `DirectoryOpResult` gains `AttestationOutcome`.

## [38.4.0] - 2026-08-22

- `StorageSummary::tables` lists every table from the database catalogue, plus `dark_bytes` for unaccounted space. SQLite reports real per-table bytes (including indexes) via `dbstat`, with `bytes_measurable` saying whether that was possible.
- Bounded observation prunes: `prune_announced_peers_not_seen_since` and `prune_transport_destinations_not_seen_since`, with `Engine` facades. Replicated tombstones are never pruned.
- `reap_expired_attestations` deletes expired attestations in bounded batches through the per-row purge door, so `supersedes`, `withdraws`, `recants`, `delegates_to` and exclusion rows survive expiry. Dependent `signed_wire_index` and `consent_peer_set` rows go with them.
- SQLite sets `journal_size_limit = 64 MiB` so the WAL is truncated after a checkpoint instead of staying at its high-water mark.
- Fixed: the prune cutoff compared `+00:00` and `Z` spellings of the same instant as text, pruning rows that sat exactly on the cutoff.

## [38.3.0] - 2026-08-21

- `admission_identity_for_writer` resolves a writer to its principal: the active occurrence binding first, then the node's live single owner. The community write gate, the AV-84 standing check and trace-ingest `writer_admission` all use it, so a node can write to communities its owner belongs to. An unbound node inherits nothing.
- `nodes_owned_by(owner)` is the reverse owner-binding walk; `n ∈ nodes_owned_by(U)` exactly when `owner_of(n) == U`. Nodes with ambiguous ownership are skipped.

## [38.2.0] - 2026-08-21

### Added

- Community and family writes are signer-explicit: the put doors read the cohort target from the producer's signed envelope (`envelope_cohort_target`), so a member's own signed `cohort_scope: family|community` row is admitted with the author's signature intact. No schema or preimage change.
- A `chat:*` projection-registry row (`AttestationFamily::Chat`), capped at Cohort at every commons tier.

### Fixed

- Targeted cohort rows require federation tier, and the tier vocabulary is a closed set on every backend.
- `set_attestation_cohort_scope` and promotion run the same cohort gates as the put door, and cohort-target aliases must agree.
- Standing and membership use the active occurrence binding (`active_identity_for_occurrence`), so a revoked device loses its owner's write access. They also use active roster membership (`active_family_key_ids_for`, `active_community_key_ids_for`), so a revoked member cannot keep writing.
- The AV-84 cohort-standing check runs at the put door, not only at promotion.
- A replicated, byte-identical community row is an idempotent no-op on all three backends (`community_reput_verdict`); differing content is a `Conflict`. Memory no longer overwrites the stored row.
- Internal: macOS CI lane maintenance.

## [38.0.0] - 2026-08-20

### Added

- The `ledgers` table family (V132; CC 3.3.10.1): `ledger_heads`, `ledger_checkpoints`, `ledger_entry_ranges` and `ledger_fork_evidence`, with `LedgerService` and FFI verbs. Balances are stored as decimal text.
- `ledgers::standard` (always compiled): `derive_ledger_id`, entry hashing and chain validation, an integer conservation fold that reports every violation as a typed flag, and fork detection that records forks and never triggers `slashing:*`.
- `ledger:*` rows are refused at federation tier until the registry row is ratified; `check_ledger_binding_admission` requires a row's `ledger_id` to be the derivation of its triple.
- The `registry_key_escrows` table (V133) with `KeyEscrowService` and FFI verbs: custody metadata only (CC 4.4.3.2.8), never key material. Terminal states are final.

### Fixed

- Refused writes are counted: `refusals_by_budget` and a bounded `refused_keys_in_window`.
- The partner-licence quorum denominator excludes expired and revoked stewards.
- A cross-manifest agreement gate checks the two vendored manifests' `polarity`, and every registry family column must be read or declared inert.
- `resolve_projection_recipients` refuses scope-address ids (`cohort:*`, `av-stream:*`) with `GroupIdNotFederationKeyed`.

### Adoption

- **Breaking:** `ComposedVerdict.witness_diversity` is a band (`"established"` / `"not_established"`), not a float; this changes the directory-capsule op and `resolve_scores` JSON.
- **Breaking:** `grant_trust` takes `SignedTrustGrant` and `revoke_trust` takes `SignedTrustRevocation`, verified inside every backend; only the granter can revoke. `remove_peer_record` requires `reason` and records `acting_under_delegation_id`; both removal paths emit `admin_action:peer_removal`.
- **Breaking:** `purge_genesis_delegation_row_v31` takes a `GenesisPurgeAuthority` (`CompiledIn` | `QuorumVerified`); `verify_bundle_quorum` returns `QuorumVerifiedBundle`.
- **Breaking:** `TrustScoring::trust_score` drops `recursion_depth`; `AdmissionGate` and `ReplicationConfig` drop their depth settings.

## [37.1.0] - 2026-08-19

- `is_accord_family(attestation_type, dimension)` reports whether a row belongs to the `accord:*` family in either namespace (type or dimension), so a relay pre-filter no longer lets `accord:invoke:*` rows bypass the CC 4.2.1 relay gate. `accord_root_claim` uses the same predicate.
- `RelayVerdict::refusal_reason() -> Option<RelayRefusal>` returns the first applicable reason in precedence order, so "cannot judge" is never reported as "signer not seated". `NoEdgeToRoot` is reported last.
- `resolve_projection_recipients` returns `RecipientVerdict { set_resolvable, peer_in_set, basis }` for advertising holdings; `Projection::SelfOwn` is roster-bounded on every plane. `Cohort` at `species`, `biosphere` and `federation` withholds (`NoRosterForScope`) until scope-address tables exist; `Capability` and `Subject` audiences refuse with `NotRosterKeyed`.
- `holdings_authority` derives a holding's authority from persist's own verified state (via `is_trust_root`), never from the row or manifest.
- **Adoption:** adopt `holdings_authority` and `resolve_projection_recipients` together. A trust-root publisher now resolves `AccordCoScrub`, so `projection_for(FountainContent, "federation", …)` is `Global` rather than `Cohort`. Adopting only one of the two either hides canonical corpora at `federation` or advertises them with no recipient bound. Do not use this verb for `peer_has_serve_capability`.
- `is_trust_root` is a disjunction: demoting a canonical publisher requires both the canonical withdrawal and the `infra:attest` role tombstone.
- Requires CIRISVerify 13.6.1.

## [37.0.1] - 2026-08-18

- No projection value changes. The property-sweep corpus (`FAMILY_DIMS`) now includes the `accord:*`, `moderation:*` and `provenance:build_manifest:*` families, and a compile-time exhaustive match forces every future family to be added.
- The `moderation:*` Cohort ceiling is tested across all live dimensions, all authorities and the tombstone path. Its commons tiers are now listed explicitly in `projection_for`.

## [37.0.0] - 2026-08-18

All deferred permissive defaults are removed in this release.

### Added

- `accord_root`, a signed envelope key naming the accord an `accord:*` row belongs to, required at the write door. `accord:lifecycle:v1` rows may instead name the accord in `attested_key_id`; if both are present and disagree, the row is refused. `ENVELOPE_VOCABULARY_SHA256` is re-pinned to `e019ecb873f662399c13515414849a8d055d5ec2f0893e21f74cdccf6f60a111`.
- `may_relay_accord_attestation(&dir, self_key_id, &attestation)` reads the accord root and signer from signed bytes only.
- A field-set gate pins the serialized keys of `Family`, `Community`, both membership revocations and `LocationProof`, in both the fully populated and the minimal shape.
- `compute_persist_row_hash` is pinned to the V1 canonicalizer.

### Changed

- `HybridPolicy::Strict` replaces `Ed25519Fallback` on edge ingest, secrets and both cirisnode backends. `secrets/client.rs` fails locally on `PqcNotConfigured` instead of downgrading.
- `canonicalize_for_edge_signing` uses `ceg_produce_canonicalize` (JCS) instead of the V1 Python canonicalizer. ASCII-only payloads produce the same bytes either way, so a peer that has not upgraded fails only on non-ASCII or non-ES-float input.

### Fixed

- The PyO3 cold-path PQC signer (`cold_path_pqc_sign`) and `canonicalize_envelope_value` use the CEG-produce canonicalizer that every Rust verifier uses.
- `SignedLocationProof.authority_key_id` must be the subject or a live delegate of the subject (`topology::live_delegate_standing`). Refusals are typed: `..._no_delegation_edge` is retryable; `..._retracted` and `..._expired` are final.

### Removed

- The CEG 0.1 attestation-ladder transition: `AttestationLadderTransitionPolicy`, `admits_deprecated_form()` and `DimensionAdmissionPolicy::attestation_ladder_transition`. The old `attestation:l<N>:<mechanism>` form is refused with `federation::Error::DeprecatedAttestationLadderForm` (`federation_deprecated_attestation_ladder_form`, `PyValueError`), which names the canonical form to emit. Stored rows may still carry the old form.

### Adoption

- **Breaking:** upgrade edge and persist in the same window; if you must stagger them, upgrade persist first. Check the peer's canonicalizer by its build: an ASCII-only payload passes on both versions, so working ingest does not prove the peer upgraded.
- **Breaking:** Rust code that builds `DimensionAdmissionPolicy` by struct literal must drop the removed field.
- For `attestation_type`-shaped accord rows that are both unnamed and signed by a non-holder, the reported refusal is now `federation_accord_root_unnamed`.

## [36.3.0] - 2026-08-18

- `may_relay_accord_participation(&dir, self_key_id, &participation)` takes the accord root and signer from the signed `AccordParticipation` (`family_key_id`, `member_id`), so a caller cannot nominate the wrong root. An unheld root yields `roster_resolvable: false`. `may_relay_accord_object` remains as the lower-level form, and its `root_ref` must be the object's own.
- Requires CIRISVerify 13.5.0, which replaces 13.4.0's unusable scope-privacy API and corrects the mobile registry hostname to `eu.registry.ciris-services-1.ai`.

## [36.2.0] - 2026-08-17

- `active_roster_of(dir, root_ref) -> Option<Vec<String>>` returns the active roster of any trust root, from the family that root charters. `None` (cannot judge) is distinct from an empty roster.
- `may_relay_accord_object(dir, self_key, signer_key, root_ref) -> RelayVerdict` relays only when the signer holds a live seat and this node holds a live `delegates_to(self → root)` (CC 4.2.1). `roster_resolvable`, `signer_seated` and `edge_exists` are reported separately. It does not decide whether a halt binds this node.
- The `accord:*` projection row is `Global` at the commons tiers so partial quorum objects can assemble; relay is limited by the predicate above. `moderation:*` is Cohort, tombstones included.

## [36.1.0] - 2026-08-17

- `provenance:build_manifest:*` projects like `KeyRecord`: wide at species, biosphere and federation for trust-root emitters, Cohort otherwise. Other `provenance:*` families keep the conservative default.
- `attestation_family()` and `AttestationFamily` (`#[non_exhaustive]`) are public.
- **Correction to the 36.0.0 adoption notes:** do not replace a capability gate with `matches!(projection, Projection::Capability(_))`, because `trace:*` resolves `SelfOwn` below the commons tiers and the gate would stop applying there. Gate on `matches!(attestation_family(dimension), AttestationFamily::Trace)` instead. The same applies to `Subject`.
- `trace_manifest:*` stays a separate family from `trace:*`.

## [36.0.0] - 2026-08-17

### Changed

- The 15 remaining `list_signed_*_since` cursors take `Option<(DateTime<Utc>, String)>` and compare the pair, so rows sharing a timestamp are no longer skipped. New `Served*` wrappers carry a node-local `admitted_at` that never enters a content hash. V130 backfills it and adds pair indexes.
- V131 adds `federation_keys.mutated_at`; cursors read `GREATEST(admitted_at, mutated_at)`, so five key-mutating doors now move the serve position.
- `precedence::retired_ids` is the single retraction fold (entitlement gate plus §6.1 precedence); `tombstoned_ids` and `retracted_edge_ids` delegate to it. This closes two holes where an unentitled `withdraws` could sever a capability-conferral walk or empty a family charter's candidate set.
- `projection_for(plane: Plane<'_>, cohort_scope, authority, is_tombstone)`: `Plane::Attestation { dimension }` carries the dimension. `Projection` gains `Capability(CapabilityToken)` and `Subject`; `CapabilityToken::InfraServe.as_scope()` equals `delegation_scope::INFRA_SERVE`. Decided rows: `consent:*`, `trace:*`, `scores:*`, `capacity:*`, `content_class:*`, `transport:*` and `system:audit_chain:hash_continuity`. Undecided families cap at Cohort.
- An accord evidence bundle with more participations than roster seats, or duplicate `member_id`s, is refused before any other work with `AccordEvidenceCarrierMalformed`. `participations_admitted` is replaced by `effect: AccordAdmissionEffect` (`Duplicate` | `Supplied { novel_proposal, novel_participations }`).
- `retire_key_grants` returns `#[must_use]` `RetireKeyGrantsOutcome` (`Complete` | `Partial { failed }`); `supersedes_failed` is gone.
- Consent ordering is causal: the new signed envelope key `consent_supersedes` names the grant a revocation supersedes, and the result is the more restrictive of the causal and clock orderings. `withdraws` and `recants` now count in the consent fold. `resolve_consent_state` and `resolve_scoped_consent` share one implementation. `DEFAULT_MAX_TOUCH_SKEW` is unchanged.

### Added

- `apply_replicated_attestation` returns `inserted` | `unchanged` | `deduplicated` | `refused{conflicting_attestation | already_present_identical | store_conflict}`. `put_attestation` is unchanged.
- `log_scores_read` records every scores-plane read to `tracing` (CC 3.4.5) and cannot fail. `FEDERATION_READ_PREDICATE_REDACTED` is reserved.

### Fixed

- Python `apply_replicated_key_record` returns canonical JSON, so refusals are returned instead of raising `ValueError`.
- Postgres `put_accord_participation` handles concurrent duplicates as an idempotent no-op and still refuses a differing vote.
- Twelve `Row::get` calls that could panic on NULL.

### Adoption

- **Breaking:** `DIRECTORY_ABI_VERSION` 2 → 3; re-pin `ENVELOPE_VOCABULARY_SHA256` = `c159bc2ec76176c8573b24b4052c5f0b93e3dae75d615f2d221c1f460a2d7cac` (adds `consent_supersedes`).
- Resume cursors only from `resume_pair()`; callers must be idempotent by id, and `admitted_at` is node-local.
- Consent producers stamp `consent_supersedes` before signing when revoking a specific grant; leave it out for blanket revocations.
- Match on `admission.effect` (JSON `effect.kind`) instead of `participations_admitted`; read `RetireKeyGrantsOutcome.failed` instead of `supersedes_failed`.

## [35.0.0] - 2026-08-17

### Changed

- **Breaking:** `projection_for(plane: ObjectClass, cohort_scope, authority, is_tombstone)` takes the plane (`load_bearing::ObjectClass`, re-exported as `namespace::ObjectClass`), so each plane has its own projection row. `TransportDestination` is Cohort at species and biosphere and wide only at federation for trust roots. `FountainContent` is wide only at federation for trust roots. `HardCaseEvent` never widens past Cohort. `KeyRecord` stays wide at every commons tier for trust roots. `ReplicatedKind::projection_plane()` maps fetch kinds onto planes. The Attestation plane keeps its previous behaviour.
- **Breaking:** tombstones no longer always project Global. They project at `tombstone_ceiling(plane, authority)`, the widest live cell for that plane and authority: `KeyRecord` Global; `TransportDestination` and `FountainContent` Global only for trust roots; `HardCaseEvent` Global only for infra authorities.

### Removed

- **Breaking:** Python `Engine.wrap_dek_for_recipient_b64` and `Engine.unwrap_dek_b64` (the classical v1 wrap). Use `wrap_dek_for_recipient_v2_b64` / `unwrap_dek_v2_b64`. Pre-v34 v1-wrapped material must be unwrapped outside the substrate (with `ciris-crypto` or CIRISVerify).

### Fixed

- `unwrap_dek_v2_b64` requires and validates the envelope's `algorithm` field.
- `extract_key_grant_payload` refuses retired wrap spellings by name: the hyphenated v2 token (respelled; the error gives the current token) and both v1 tokens (removed).
- `canonicalize_envelope_for_signing` uses the same canonicalizer (`ceg_produce_canonicalize`) as the admission gates, so non-ASCII and non-ES-float payloads verify. The audit plane is pinned to the old rule via `canonicalize_envelope_for_signing_v1_pinned` so stored audit chains keep verifying.
- Internal: the CI and release-gate Python wheel is built with the same feature set as the shipped wheel.

## [34.0.0] - 2026-08-16

Scoped transit: peers get a rotating PQC transit passphrase through `key_grant`, with no hand-distributed shared secret.

### Changed

- `key_grant` addressing generalizes from `(stream_id, stream_epoch)` to `(scope_kind, scope_id, epoch)` (V129; columns renamed in place). `KeyGrantScope::TransitMembership` is a second epoch-addressed scope alongside streaming. A grant is addressed by `content_sha256` XOR `epoch`, and `scope_id` is required on every grant.
- `ifac_size` (`Option<u16>`, unwrapped) is required on transit-membership grants, refused on all others, and bounded to `IFAC_SIZE_MIN_BITS..=IFAC_SIZE_MAX_BITS` (8..=512).
- Supersession sentinels carry the prior grant's `ifac_size`.

### Added

- `KeyGrantScope::{ALL, from_wire_str, epoch_addressed_tokens}`.

### Removed

- `WrapAlgorithm::HpkeRfc9180BaseX25519AesGcm` (the classical v1 wrap) and `WrapAlgorithm::is_streaming_pqc_v2()`. A stored v1 grant fails at parse with a message naming the algorithm.

### Adoption

- **Breaking:** `list_key_grants_for_stream_epoch(stream_id, epoch)` → `list_key_grants_for_scope_epoch(scope_kind, scope_id, epoch)`; Python `Engine.cirisnode_list_key_grants_for_stream_epoch_json` → `cirisnode_list_key_grants_for_scope_epoch_json(scope_kind, scope_id, epoch)`. No aliases. An unknown or non-epoch `scope_kind` raises `ValueError`.
- **Breaking:** `KeyGrantPayload` wire fields `stream_id` → `scope_id` and `stream_epoch` → `epoch`. Payloads still using the old keys are refused with an error naming the replacement.

## [33.0.0] - 2026-08-16

- **Breaking:** `receive_and_persist` no longer scrubs what it stores: the stored `trace_events` rows hold the node's own unmodified record, and only the minted attestation (the object that replicates) is scrubbed. The scrub-required refusal now gates publication, not storage. `Engine(scrubber=…)` redacts only the federated copy, and stored rows' `scrub_*` columns report that no treatment was applied.

## [32.3.0] - 2026-08-15

- `ScrubTreatmentMismatch` carries `treated_as`, `ner_ran` and `model_digest`, so the error tells "no model staged" apart from "a model ran and reported no pass".
- Python scrubbers may return a 5-tuple `(scrubbed, modified_count, ner_ran, model_digest, applied_trace_level)`, and persist relabels the envelope to the stated level. Only downgrades are accepted (`TraceLevel::detail_rank`). The 4-tuple and 2-tuple shapes are unchanged.
- `TraceLevel` docs no longer list what each level contains (`detailed` carries no content fields); see the upstream trace wire spec.

## [32.2.0] - 2026-08-15

- `AttestationFilter::validate`, called by `Engine::list_attestations`, refuses window bounds outside years 1000–9999, as well as inverted or empty windows. Previously `DateTime::<Utc>::MAX_UTC` as an upper bound silently matched no rows. Use `OPEN_ENDED_WINDOW_END` for an open-ended window.
- Requires CIRISVerify 13.3.1.
- Internal: CI pulls postgres from a GHCR mirror.

## [32.1.0] - 2026-08-15

- `trace_events.admitted_at` (V128) is stamped by the backend through `monotonic_admission_instant`, once per batch; a caller-supplied value is overwritten and a re-delivery does not refresh it. It is exposed as `TableUsage::newest_admitted_at` beside `newest_ts`, so liveness no longer depends on the producer's clock. The column is nullable with no backfill, node-local, and never replicated or signed.
- Requires CIRISVerify 13.3.1.

## [32.0.0] - 2026-08-14

### Fixed

- **Security:** `list_signed_key_records_since` pages by local admission order (`federation_keys.admitted_at`, V126) rather than the producer's `scrub_timestamp`, so a late-replicated key record is no longer permanently skipped. The cursor compares the `(admitted_at, key_id)` pair. `admitted_at` lives in `ServedKeyRecord`, outside the content hash.

### Added

- `ScrubOutcome` carries `fields_modified`, `ner_ran`, `applied_trace_level` and `scrubber_model_digest`. The last three are signed into the scrub preimage and stored (V127: `scrub_ner_ran`, `scrub_applied_trace_level`, `scrub_model_digest`; nullable, `NULL` meaning no claim was made). A `full_traces` batch whose scrubber reports `ner_ran: false` is refused with `IngestError::ScrubTreatmentMismatch` (`scrub_treatment_mismatch`). Scrubbing at `detailed` and relabelling passes.
- A gate pins the `DirectoryOp` / `DirectoryOpResult` wire contract by digest.

### Adoption

- **Breaking:** `list_signed_key_records_since` takes `Option<(DateTime<Utc>, String)>` and returns `Vec<ServedKeyRecord>`. Python takes `(since_rfc3339, since_key_id, limit)` and refuses half a cursor.
- **Breaking:** `DIRECTORY_ABI_VERSION` 1 → 2.
- **Breaking:** `Scrubber::scrub_batch` returns `Result<ScrubOutcome, ScrubError>`; the count is `ScrubOutcome::fields_modified`.
- Python scrubber callables should return `(scrubbed, modified_count, ner_ran, model_digest)`. The legacy 2-tuple is read as `ner_ran=False`, so `full_traces` batches are refused with `ValueError("scrub_treatment_mismatch", …)`. Any other shape is refused.

## [31.5.0] - 2026-08-15

- **Security:** `namespace::is_trust_root` uses the tombstone-aware `is_canonical_effective` and `is_infra_attest_effective`, so a key whose trust-root role a quorum withdrew no longer projects Global. Both roles must be withdrawn to demote a key that carries both.
- Internal: the generated directory double is checked in CI and the pre-commit hook.

## [31.4.0] - 2026-08-14

- `federation::directory_double::FaultInjectingDirectory` (behind `test-anchor`) wraps a real directory and injects faults per method (e.g. `.unsupported("list_attestations_for")`), so consumers can test the `unreadable_roots` arm of `resolve_mesh_config`. It is generated from the trait by `scripts/gen_directory_double.py`.
- `tier_ingest::test_support` is public behind `test-anchor`, so downstream fixtures can register the keys their signed `AdmitSpec`s verify against (`register_hybrid_key`, `sign_envelope`, `seal_row_in_place`, `seal_revocation`, `stamp_mirror`). These helpers are for fixtures only, never production signing.

## [31.3.0] - 2026-08-14

- A source-level parity gate (`store::parity`) requires every backend door to run the same gates in the same order on memory, sqlite and postgres; allowed differences are declared in `DECLARED_DIVERGENCES`.
- Gate order now matches across backends for `attestation_upsert_local`, `attestation_insert_local`, `put_public_key`, `put_family_membership_revocation` and `reseal_attestation_v31`, so a row that violates several gates gets the same typed refusal on every backend.
- Internal: build checks for each feature axis without a backend and with each backend alone; corrected migration citations.

## [31.2.0] - 2026-08-14

- **Breaking, security:** `authorization_digest` covers each holder's and serve node's whole `KeyRecord` (excluding `persist_row_hash` and `pqc_completed_at`), not just its `key_id`. Fields added to `KeyRecord` later are bound by default. This invalidates existing genesis authorizations; the genesis seed is re-minted.
- **Breaking:** `authorization_digest` returns `SHA-256` of the canonical preimage (32 bytes, signable on hardware tokens) instead of the preimage itself.
- **Breaking:** the scrub set (`scrub_key_id`, scrub signatures, `scrub_timestamp`, `additional_scrubs`) is excluded from the digest, so holders' co-scrubs no longer invalidate earlier authorizations and a 2-of-3 ceremony can complete.
- The re-minted genesis seed is baked into `canonical_seed.json`; `accord_holder_seed.json` is unchanged.

## [31.1.0] - 2026-08-13

### Added

- **Security:** revocations and role withdrawals can be rebuilt on a node that lost them. `list_signed_revocations_since` serves revocations (cursor on the new `admitted_at`, V123; read type `ServedRevocation`), and they join `signed_wire_index` and `wire_refs_for_subject`. Role withdrawals are not replicated as verdicts: `list_signed_accord_quorum_evidence_since` serves the signed accord evidence, `apply_replicated_accord_evidence` re-tallies it against the receiver's own roster (failing with `Error::AccordEvidenceUnverified`), and each node re-derives its own withdrawals (`rematerialize_role_withdrawals`). V124 adds the `accord_proposal(payload_sha256)` index. Existing revocations are indexed automatically at boot.
- `EnvelopeKind::AccordQuorumEvidence` is appended as the 15th kind and is served by cursor only.
- `revocations_for` and evidence admission are routed through the FFI directory capsule.
- A conformance test fails the build when persist's subject binding diverges from CIRISVerify's.
- `Error::is_duplicate_key` recognises duplicate-key errors on every backend.

### Fixed

- V125 relaxes `federation_revocations.revocation_id` (and its quorum-state child) from `UUID` to text on postgres, matching the other backends, and fixes the postgres revocation cursor at timestamp ties.
- **Security:** the genesis delegation leg checks directly, with `family_quorum_over`, that the stored charter's verified holder co-signatures still reach the threshold, so a row with stripped co-signatures no longer reads `Entrenched`.
- **Security:** the compiled-in genesis bundle is a floor. A reserved genesis delegation row can be replaced only by a strictly newer row signed by this node's seated accord holders, from either the boot seed or `bake_assembled_genesis`, through a compare-and-delete. A newer re-ceremony is `Entrenched`; rollbacks, forged holder claims and corrupted signatures still refuse to serve. Equal-`asserted_at` cases are distinguished: identical signed content with damaged unsigned columns is `Repaired`; differing content is ambiguous, never `Entrenched`.
- Upgraded nodes holding a prior ceremony's verified delegation rows replace them at boot through `purge_genesis_delegation_row_v31`, gated by `check_genesis_rebake_purge_admission`. A lost insert race no longer leaves the plane half-seeded.
- **Security:** rows claiming a genesis id are charged as `WriteAdmissionClass::GenesisClaim` against the node budget, never the reserved quota. `check_genesis_attestation_reserved` runs before the quota. The node's own boot seed no longer counts as peer traffic.

### Adoption

- **Breaking:** re-pin `REPLICATION_POLICY_HASH` = `3af30bccf437679ecccba325e2db055824b4721eeac069fc30a38d7a0723bbef` and `CONSENT_GRAMMAR_HASH` = `b66870da9639c8560538a26c566168fea9759139eaa67ad4116ff8a5f290d69f`, and add `AccordQuorumEvidence` at the same position in any mirrored `EnvelopeKind` enum. No data migration or ceremony is needed.

## [31.0.0] - 2026-08-12

This release requires a fresh genesis: the signed envelope now carries every field that decides an outcome, and rows signed under v30 are refused. The previous baked seed does not load.

### Adoption

- **Breaking:** producers must re-mint attestations, organizations, org memberships, partner records, key registrations and revocations under the new preimages. Rows signed under v30 must be re-published by their producer. Envelopes that passed through a postgres JSONB column have already lost their original numeric literals, and only re-publishing recovers them.
- **Breaking:** requires CIRISVerify 13.1.0 (all Cargo pins together).
- **Breaking:** test-anchor harnesses must build `CIRIS_TEST_TRUST_ROOT_SCRUB[_PQC]` preimages with `federation::genesis::test_anchor_registration_envelope(key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64)`; the old `{"key_id", "test_anchor"}` literal no longer roots.
- **Breaking:** `add_family_member`, `add_community_member`, `add_member` and `swap_member` take a `cohort::AdmitSpec` (`authority_key_id`, `scrub_signature_classical`, `scrub_signature_pqc`) over the grown record. In Python, pass `admit_spec_json` to `cohort_add_member`, `cohort_swap_member` and `add_community_member`. The family re-key cascade no longer grows the roster; the caller does, and the cascade refuses newcomers the active roster does not name.
- **Breaking:** transit subject-side revocations must state their own `attestation_id` and bind their row mirror.
- **Breaking:** re-pin `ENVELOPE_VOCABULARY_SHA256` = `1213fd3cf3109df92805cb1f6b0e39ae7637812b4fba23206a7860ba381107b2` (adds `row`, `asserted_at`, `expires_at`, `delivery_mode`, `deletion_window` and the `row_members` list).
- **Breaking:** `check_consent_state_instant_binding` is renamed `check_instant_binding`. `Engine::emit_attestation`, `emit_attestation_self`, `assemble_attestation_self` and `attestation_emit::emit_with_local_signer` take their input by value and stamp the signed instants into it.
- **Breaking:** `promote_attestation` and `set_attestation_cohort_scope` take an `AttestationReseal`; `promote_attestation_transformed` is removed (use `promote_attestation` with a restricted base).
- **Breaking:** `Engine::with_signer_pre_genesis` replaces the `test-genesis-seam` feature, which is removed.
- **Breaking (test-anchor):** `operational::test_support::signed_canonical_record` and `signed_canonical_record_with_roles` take `pubkey_ed25519_base64, pubkey_ml_dsa_65_base64` after `identity_type`. Pass `PLACEHOLDER_SUBJECT_ED25519_BASE64, None` to keep the previous columns, and pass real keys through the helper instead of overwriting them afterwards.
- `persist_row_hash` changes value for rows with sub-microsecond timestamps.

### Security

- The subject binding covers `identity_type` as well as `key_id` and both public keys, matching CIRISVerify 13.1.0, so a relay cannot relabel a record's standing. An envelope that omits `pubkey_ml_dsa_65_base64` is accepted only when the row claims no PQC key (CEG §0.9). Provenance links and transport bindings (`attesting_key_id`) are bound through the shared `bind_subject_into_envelope`.
- `verify_key_registration` checks the subject binding first, on both the authority-signed and self-signed branches: a registration signature can no longer be lifted onto a different `key_id` or different public keys. The binding is required. `Engine::register_self_federation_key` binds its own subject.
- Accord co-scrubs bind their subject, so one co-scrub can no longer confer `canonical` on a different key.
- `revocation_envelope` must bind `revocation_id`, `revoked_key_id`, `revoking_key_id`, `reason` (null if unset), `revoked_at`, `effective_at` and `scrub_timestamp` (`REVOCATION_BINDING_MEMBERS`); otherwise the revocation is refused with `federation_revocation_envelope_unbound`. Producers use `bind_revocation_into_envelope`. The instants must be at microsecond resolution.
- `check_revocation_scrub_skew` refuses a revocation `scrub_timestamp` more than `DEFAULT_MAX_TOUCH_SKEW` in the future, so a key cannot make itself immune to later revocation. `RevocationBoundRefusal` gains `bound_sub_microsecond`.
- `SignedPartnerRecord.threshold` is signature-bound and must form a strict majority (`QuorumPolicy::validate`).
- The baked genesis delegation ids are reserved (`Error::GenesisAttestationReserved`): a row using one must be federation-tier and attested by a seated accord holder, at both the local and federation write doors.
- `attach_key_pqc_signature` verifies the attached ML-DSA-65 public key against the signed registration (`admission::check_key_pqc_attachment`); a row that bound a null PQC key may not attach one.
- `put_stream_sth` verifies every witness co-signature (`blobs::verify_stream_sth_witnesses`) and refuses the whole put on any failure. The audit `merkle_store` refuses non-empty witness sets.
- Doors that skipped gates their siblings run now run them: transit rows' typed columns are checked against the mirror, and promotion refuses to re-stamp a mismatched mirror. `reseal_attestation_v31` verifies the seal and keeps instants fixed (`check_reseal_seal_admission`). `put_blob` bounds `asserted_at` and cross-checks the caller's hash (`check_put_blob_admission`). Postgres `supersede_canonical_record` and `adopt_scrub_upgrade` run the role and hardware gates. `add_peer_record` runs the role-conferral gates and refuses `accord_holder` (`check_peer_record_admission`).
- `retracted_edge_ids` honours a `withdraws` or `recants` only from the target's attester, one of its subjects, or an authority the write door resolved.
- Memory runs the revocation `observed_region` and anti-rollback gates, in the same order as the SQL backends (`check_revocation_anti_rollback`), and all backends validate `original_content_hash` as hex (`check_content_hash_hex`).

### Fixed

- Genesis shape checks call `migration::classify_shape(row, row.asserted_at)`, so a lagging clock can no longer demote an entrenched root to `pre_genesis`.
- `put_blob` names `cohort_scope` explicitly instead of relying on a schema default.
- Attaching an attestation's PQC signature re-indexes `signed_wire_index`.
- `Engine::reseal_for_scope` stores the canonicalized envelope, so promoted and re-scoped rows hash to their `original_content_hash`.
- An envelope is sized after the row mirror and instants are stamped, so a row just under the size cap is no longer admitted locally and then refused by peers.
- **Security:** each organization, org-membership and partner-record envelope is installable at only one `attestation_id`, because the id is signature-bound.
- **Security:** `supersede_family`, `supersede_community` and `supersede_affiliations` verify authorship and store the caller's signature with the new roster.
- **Security:** `check_peer_deadmission` exempts only this node's own rows, so a de-admitted peer can no longer author de-admission rows about others.
- `signed_wire_index` entries for every kind are computed from the row as stored (`wire_index::entry_as_stored`), so a node never advertises a ref it cannot serve after postgres microsecond rounding or `consent_role` normalization. `LocationProof` locators use microsecond instants (`wire_index::locator_instant`). `compute_persist_row_hash` truncates instants to microseconds, so a row hashes the same on every backend.
- V122 (postgres) changes eleven signed-envelope columns from `JSONB` to `TEXT`. Number tokens already lost to JSONB cannot be recovered.

### Changed

- Every `put_attestation`, `put_public_key` and `put_revocation` stores the JCS-canonical envelope (`federation::canonical_at_rest::canonicalize_in_place`), so the stored column's SHA-256 equals `original_content_hash`. JCS converts numbers through IEEE-754 doubles, so integers above 2^53 must be sent as strings. Envelopes whose key order differs between UTF-8 and UTF-16 sorting are refused.
- Attestations carry a signed `envelope.row` mirror of `attestation_id`, `attesting_key_id`, `attestation_type`, `attested_key_id`, `subject_key_ids` (order-sensitive), `cohort_scope` and `weight` (compared numerically). `check_row_column_binding` refuses a row that is missing the mirror or does not match it, at every door including promotion. `attestation_id` is minted before signing.
- Every attestation's signed envelope must carry `asserted_at` equal to the column, and `expires_at` must agree in both directions (`check_instant_binding`), on all dimensions. Instants are bounded by `DEFAULT_MAX_TOUCH_SKEW` and must be at microsecond resolution. The consent fold breaks ties in favour of the restriction (`consent::fold_ordering_key`).
- Promotion and re-scoping re-sign the row with a re-stamped mirror (`RowMirror::restamp_for_scope`), so promoted rows are accepted by peers. The local write door stamps the mirror and instants (`envelope::stamp_signed_instants`); transit rows are checked, never stamped.
- `put_blob` builds the `holds_bytes` row with `holds_bytes_attestation_row`, binds `asserted_at` and writes `tier` explicitly.
- Organizations and org memberships verify their own hybrid signatures (`verify_organization_admission`, `verify_org_membership_admission`). `check_organization_binding`, `check_org_membership_binding` and `check_partner_record_binding` bind every decision-bearing column, including partner `revision`, and refuse with `Error::OperationalEnvelopeUnbound` (`federation_operational_envelope_unbound`).
- `transform::PROTECTED_ROOT_MEMBERS` gains `row`, `asserted_at`, `expires_at`, `deletion_window` and `delivery_mode`.

### Added

- `Engine::with_signer_pre_genesis` boots a node with no trust root, and `Engine::with_signer` no longer fails on an absent seed. `GenesisFault` distinguishes `Absent` and `Unreadable` (boot; root-requiring gates refuse with `Error::NoConstitutionalRootYet`, listed in `genesis::ROOT_REQUIRING_GATES`) from `Divergent` (refuses to boot). `Engine::genesis_posture()` / `NodeState::genesis` report `GenesisPosture` with a `banner()` and include the delegation plane (`GenesisLeg::Delegation`).
- `Error::ConstitutionalFamilyReserved`: the `humanity-accord` family id can be created only by the genesis seeder and the assemble ceremony. `check_family_charter_admission` no longer skips an absent family, and `mesh_config::root_quorum_reached` no longer falls back to a string comparison.
- Boot-time v31 corpus migration (`federation::migration`, run from `Engine::with_signer`): it re-stamps the final folded state, purges retracted rows, keeps tombstones and every exclusion-bearing class (`ExclusionClass`), never re-stamps co-scrubbed rows, and is idempotent and bounded per run. New `FederationDirectory` methods: `list_attestations_for_migration`, `reseal_attestation_v31` and `purge_attestation_v31` (which refuses exclusion-bearing rows). `load_bearing::load_bearing_closure` reports `ClosureCompleteness`.
- `delegation_scope::INFRA_CLASSIFY_CONTENT` (`infra:classify_content`) and `FederationDirectory::resolve_content_class_flag`: anyone may raise a `content_class:*` flag or retract their own, but only a holder of `infra:classify_content` conferred by a root this node trusts may clear someone else's. Refused attempts are listed in `refused_withdrawals`; dimensions match exactly.

## [30.12.0] - 2026-08-12

- `is_subject_retainable(dimension)` answers whether the data subject of a row carrying a dimension may keep a copy on its own node. It is an allowlist: `true` only where the subject is necessarily the author; unclassified, renamed or unknown families read `false`. A build-time test fails when the dimension manifest gains a self-emission family the list does not name.
- `wire_index::wire_refs_for_subject` returns every `(kind_token, content_hash, record_key)` the signed-wire index holds for a subject, hashed exactly as the index write hooks hash it, on all three backends. The kind token is the `EnvelopeKind` name (e.g. `"Key"`), the one `lookup_signed_record_by_content_hash` takes.
- `register_hybrid_key` truncates its timestamp to microseconds so the Key-plane hash matches on Postgres.
- Internal: the bench workflow builds one feature set once and no longer runs on pull requests.

## [30.11.0] - 2026-08-11

- `admission::DELEGATED_DUTY_SCOPES` is the canonical array of conferrable duty scopes; import it rather than hand-picking `DELEGATION_SCOPE_*` constants. `delegation_scope::MODERATION` is that same array and now has five rungs, including `takedown` and `consent_revocation`.
- `delegation_scope::ALL` now includes `consent_revocation` and `owner_binding_recovery`, with new aliases `SCOPE_CONSENT_REVOCATION` and `SCOPE_OWNER_BINDING_RECOVERY`.
- New `delegation_scope::RECOVERY` axis holds `owner_binding_recovery` (CC 3.2 succession standing), which is not a moderation action.
- The scope-classification gate scans the whole crate and classifies by value against `ALL`, so a scope minted in any module must be listed.

## [30.10.0] - 2026-08-10

- Federation-scope moderation has a duty-holder resolver: `duty_holders_for_federation` resolves from the live accord roster via `active_family_members`, so de-admitting a federation directory key is now expressible. A holder removed from the accord stops being a duty-holder immediately.
- Accord holders are not filtered by steward binding; `accord_holder` is hardware-attested at registration, which is stronger.
- An unresolvable accord roster is a typed refusal, never an empty holder set.
- The resolver is selected by scope: a community-less `quarantine:*` (`slash`) act is federation scope; `moderation:*` and `reconsideration:*` without a community stay refused as `DelegatedScopeUnauthorized`.

## [30.9.0] - 2026-08-10

- `AttestationFilter` key predicates are set-valued: new `attesting_key_ids` / `attested_key_ids`, OR-combined and pushed into the query (`IN (…)` / `= ANY(…)`). One moderation preview/commit can address a set of keys under one hash. The singular fields remain and are unioned with the sets; an empty predicate matches everything.
- Internal: CI builds cross-platform wheels on tags only and partitions the slowest test legs across runners.

## [30.8.0] - 2026-08-09

- Conferring a capability on a person is not becoming their steward. The user-target steward-binding gate and `steward_bindings_of` both key only on `delegation_purpose: "owner_binding"` (CC 2.4.1.2), so a quorum can confer a moderation duty on a named adult. An undeclared `delegates_to` to a person is a conferral and establishes no stewardship; `Engine::steward_bind_incapacity` declares custody.
- A duty scope that needs an age or assurance floor declares it on its own CC 4.5.5 row via the CC 3.4.11 ladders; today none does.
- New `sub_delegation_depth` on a `delegates_to` envelope bounds how many further hops the recipient's chain may run (with `sub_delegation: true`). The budget attenuates down the chain. Absent depth keeps the old meaning.
- **Breaking:** `put_revocation` of someone else's key requires `slash` conferred by a root this node trusts; self-revocation is unchanged. Hosts revoking third-party keys must hold that conferral.
- A trust root's charter scope does not bound what it may confer beyond the `[infra:serve, infra:attest]` minimum; an existing accord can confer `slash` without a new genesis ceremony.

## [30.7.0] - 2026-08-09

- The wire vocabularies enumerate, so pickers can read them: `delegation_scope::ALL`, `identity_type::ALL`, `attestation_type::ALL`, `cohort_scope::ALL`, and new `transmission_principle` and `consent_state` modules.
- `delegation_scope` also exports axis subsets `INFRA`, `AGENCY` and `MODERATION`, which partition `ALL` (a `node`-only key may carry `infra:*` and never `agency:*`, CC 4.4.3.4.3). `NON_MEMBERS` lists excluded constants such as `INFRA_PREFIX` with a reason.
- `consent_state::ALL` omits `Unspecified`. The consent grammar hash is unchanged.

## [30.6.0] - 2026-08-09

- Postgres nodes can store the production genesis bundle's symbolic attestation ids (`genesis-charter`, `genesis-grant:…`, `genesis-lifecycle`); genesis previously failed on every Postgres node.
- Migration `V121` relaxes `federation_attestations.attestation_id`, `attestation_subjects.attestation_id` and `identity_canonical_binding.binding_attestation_id` from `UUID` to `TEXT`, keeping FKs and existing values. SQLite already used `TEXT`.
- The Postgres store binds attestation ids as text; `get_attestation` with a non-UUID id no longer returns `None` on Postgres.
- `cirisnode.promotion_attestations` keeps its UUID ids.

## [30.5.0] - 2026-08-08

- There are no classical-only paths: a node identity missing its ML-DSA-65 half (`ml_dsa_65.seed`) is an error naming the path, and there is no opt-in for a classical-only node.
- `create_identity_if_missing=True` mints both halves (32 OS-CSPRNG bytes, mode `0600`) and refuses if it cannot restrict permissions.
- `local_sign` on a hardware-sealed key returns a permanent refusal pointing at `local_sign_hybrid`; new `LocalSigner::is_hardware_backed`.
- `getrandom` is a direct dependency.

## [30.4.1] - 2026-08-07

- Fixed the `pyo3-sqlite` build (`_pyffi` without `pyo3`), broken in 30.4.0 by a misplaced `cfg` on the keystore binding; this is the mobile PyO3 shape.
- CI gains a `cargo check` leg for that feature subset.

## [30.4.0] - 2026-08-07

- Python `Engine(...)` takes `identity_dir` + `keystore_alias` to use this node's own keystore-sealed identity, with no key material crossing the boundary. It opens an existing identity and never mints one unless `create_identity_if_missing=True`. Passing both these and the `local_*` kwargs is refused.
- PyPI publishing removed; consumers build from the git tag. CI still builds the abi3 wheels as artifacts.

## [30.3.1] - 2026-08-06

- Fixed the no-feature build failing on an unused `key_id` in `set_backend_node_key_id` under `-D warnings`.
- Internal: the certification script derives `RUSTFLAGS` from CI.

## [30.3.0] - 2026-08-06

- A `hard_case:` attestation about another party requires a live `trust:confers:v1` grant of the new `infra:record_hard_case` scope from a root this node trusts; a self-attested `hard_case:` row still needs no conferral. A self-asserted `substrate_persist` identity no longer suffices.
- `lookup_trusted_publisher_chain` returns only publishers holding a live `infra:publish_rating` conferral, resolved per read. A node without an identity set returns the typed refusal `NodeIdentityUnset` instead of an empty chain.
- README rewritten; it no longer hard-codes versions.

## [30.2.0] - 2026-08-06

- A self-asserted `witness` or `lenscore_detector` identity type no longer admits reserved-prefix rows (`age_assurance:`, `capacity_assurance:`, `transparency_log:cosigned:`, `detection:*`). `ReservedPrefixRule` gains `required_delegation_scope`; the door also requires a live conferral of `infra:attest_assurance` or `infra:detect` from a root this node trusts. `witness` is now `DelegatedFromTrustRoot` (CC 3.4.11).
- New `set_node_key_id()` on all backends, injected by `Engine` at construction; gated doors refuse when no node identity is present.
- Postgres tests each get an isolated database cloned from a migrated template, so the suite no longer needs `--test-threads=1`.

## [30.1.0] - 2026-08-05

- Fixed `set_attestation_cohort_scope` not updating the signed-wire index on all three backends, which left a re-scoped row advertised but unservable to peers.

## [30.0.1] - 2026-08-05

- No public API change. A build gate refuses any claim whose conferral mode defers enforcement to use from backing an identity-type membership test.
- Internal: test-suite serialization, certification legs derived from the CI matrix, and `cargo-mutants` configuration.

## [30.0.0] - 2026-08-05

### Changed

- **Breaking:** `redundancy.*` mesh-config keys split into four typed keys: `redundancy.k_repair_symbols`, `redundancy.min_viable_symbols` (`Symbols`) and `redundancy.target_holders`, `redundancy.min_viable_holders` (`Holders`). `MeshConfigUnit::Count` no longer covers symbols. The old `k_repair_target` default and the unsatisfiable `min_viable_floor` ceiling are gone.
- **Breaking:** a declared `delegation_id` must name the conferral that authorised the author. `root_authorizes_author` returns `AuthorAuthority::{Inherent, Conferred(ids), None}`; a mismatched id is refused `delegation_id_not_conferring`.
- `resolve_mesh_config` reports roots it could not read in `MeshConfigFold::unreadable_roots` instead of treating them as silent.

### Added

- `Engine::assemble_attestation_self` (`attestation_emit::assemble`) builds a signed attestation without storing it, under the same admission gates as the put path.
- `delegation_scope_set` is public.

### Fixed

- `list_attestations` honours `window`, `tier` and `attester_filter` on both SQL backends; `tier: None` keeps each handle's existing meaning.

## [29.0.0] - 2026-08-04

- **Breaking:** requires ciris-verify 13.0.0; the wheel's `Requires-Dist` is `ciris-verify>=13.0.0,<14`.
- **Breaking:** `ClassificationStanding` gains `Structural { breaks }`, mirroring verify's `Gating::Structural`: a constraint that cannot vary because the machine breaks, bound without a ratifying authority. `Purpose` is classified `Structural`.
- `ffi_taxonomy.tsv` gains a `frame` column from a closed vocabulary (`self_audit`, `log_commitment`, `delivery_event`, `equivocation_evidence`, `erasure_effect`, `upstream_attestation`). A `testimonial` row must declare a frame; the `list_signed_*_since` readers and `verify_trace` are reclassified `epistemic`.
- A durable `mesh_config` row is earned by quorum, not by ratifying a prior emergency, so a fresh mesh can hold durable settings (CC 4.2.1).

## [28.3.0] - 2026-08-04

- The `mesh_config` plane: knobs authored by the trust root on the CC 3.2 delegation plane (CC 4.2.1), never by the accord's ceremony plane. Each key declares which direction means more flow; the fold clamps so a root can only relieve within its ceiling, and the most restrictive root wins across roots.
- `regime:{artifact}:{version}` is a registered family, so the `namespace_family_unregistered` refusal no longer applies to it. Persist enforces no emitter rule on it.
- Removed the `content_rating:` → `trusted_publisher` and `content_class:` / `cw_class:` → `substrate_persist` emitter gates; CC 3.3.12 declares those families open vocabulary, and `content_class:` markings from `agent` identities are admitted (CC 3.4.14). `age_assurance:` stays reserved. The trusted-publisher chain still discriminates at read time.
- `vendored_private_use_prefix()` reads `_meta.private_use_prefix` from the vendored manifest and a gate checks it against `PRIVATE_USE_FAMILY_STEM`.
- The `PeerQuotaRefusal` reason now survives the Python boundary.
- Internal: test database tooling, pre-commit hook fixes and a doc-comment version gate.

## [28.2.0] - 2026-08-03

### Changed

- The consent-revocation proxy walk honours retractions: a `delegates_to` withdrawn by its granter no longer confers proxy authority under CEG 2.4.1.1 rule (3). `skip_withdrawn_edges` is removed; every walk applies the withdrawal gates.

### Adoption

- A proxy whose `consent_revocation` delegation was retracted now refuses. The subject cannot appoint a replacement; the granter must. Retracting one delegation to a recipient retracts every edge to that recipient across scopes. The refusal arrives as `WithdrawsNotAdmitted`.

### Added

- Python node-state bindings: `trust_root_verdict_json`, `resolve_key_statement_standing_json`, `resolve_quarantine_json`, `resolve_reverse_quorum_json`, `peer_quota_observation_json`, and `node_state_json`, a gauge folding all node-scoped signals into `green`/`yellow`/`red`/`unknown` bands with their typed tokens, `unknown[]`, `clock_dependent[]`, `targeted[]` and `as_of`.
- `list_consent_revocation_promotion_overdue_readonly_json` reads overdue consent promotions without writing `hard_case` rows.
- `peer_quota_observation` (defaulted `None` on `FederationDirectory`) reports `slot_denials` with `tracked_peers` and `process_local: true`.
- No migration.

### Fixed

- The crate builds again with no backend feature.

## [28.1.0] - 2026-08-03

- `ObjectClass` (closed, with `ALL`) and `object_class_policy` declare how every object class is reference-counted; `is_load_bearing` covers `transport_destination`, `fountain_content` and `hard_case_event`. Composite-keyed classes take `object_id2` and refuse a missing second key. `ObjectRef::from_parts` is the single parse path.
- New `Engine::may_release_copy` / `may_release_copy_json`: `is_load_bearing == No` and `anti_entropy_satisfied`, both reported. Persist cannot observe peer residence, so it always refuses release today; it releases nothing.
- `is_load_bearing_json` is three-valued; `"unknown"` is not `"no"`.

## [28.0.0] - 2026-08-03

### Changed

- Erasability is decided at mint: an erasable object carries salted disclosures beside the envelope, bound by digests inside it, so erasure drops a disclosure and alters nothing signed; the row still verifies and replicates. Everything minted before this is sealed and cannot be erased.
- **Behaviour change:** a `delegates_to` retracted by its subject, a canonical-bound claimant or a consent-revocation proxy (CEG §3.2.3 rules 2–4) no longer confers `moderate` / `takedown` / `review`. `reachable_under_scope`, `reachable_under_scope_with_reasons` (`RetractedAtRoot` / `SignerUnreached`), `is_named_moderator`, `moderators_of`, `appointed_moderators_of` and `check_moderation_admission` all read one shared walk (`scoped_delegation_reach`, with `retracted_edge_ids`). Read-time only; no migration.

### Added

- The Python type stub covers all 509 exported symbols, each classified in `scripts/ffi_taxonomy.tsv` (including a new `testimonial` class), checked by `scripts/pyi_surface.py`.
- `ReconsiderDosGuard`, `ScoringFactorStream`, `persist_field_conformance`, `namespace_manifest_version` and `transform_algebra_hash` are exported from the `ciris_persist` package.
- `MemoryBackend::attestation_read_counts` / `reset_attestation_read_counts`.

### Fixed

- The `Engine.__init__` stub matches the real constructor.
- The `*_json` adjudicators return a JSON string on both arms, so a refusal is truthy in Python; their stubs now say so, e.g. `is_named_moderator_json`, `resolve_transit_eligibility_json`, `service_token_revocation_check` (non-`None` means revoked).

## [27.0.0] - 2026-08-03

### Changed

- Requires ciris-verify 12.5.0.
- **Breaking:** `admission::MINTED_FAMILY_RULES_NOT_ON_THE_ROW` is removed; use `family_rules::RULES_NOT_ON_THE_ROW`, a superset listing every family persist rules on that the namespace registry does not. `family_rules::persist_ruled_prefixes()` derives that set from source; `admission::HARD_CODED_RESERVED_STEMS`, `admission::ATTESTATION_LADDER_DEPRECATED_PREFIX`, `invariant::NEWLY_ENFORCED_SELF_EMISSION_PREFIXES` and `registry::ACCORD_CO_SCRUB_MATCH_PREFIX` are public.
- **Behaviour change:** promoting or re-scoping a row into `family` / `community` requires that it names no party but its own producer; otherwise `Error::CohortStandingRefused` (`federation_cohort_standing_refused`, `CohortStandingRefusal::{attested_party, named_subject}`). Applies to `check_promotion_admission` (all promote paths) and `set_attestation_cohort_scope`. Broad-tier promotions are unaffected.
- **Behaviour change:** a subject-revoked `delegates_to` no longer confers stewardship. `is_steward_bound`, `steward_bindings_of`, `steward_binding_chain` and the ownership projection share `live_delegation_granters`. A commons whose moderator came only from such an edge loses it, and its federation rows are refused `federation_community_no_moderator` until a new steward binding is issued.
- Private Use range families (`x_private:*`) never admit at federation tier (CC 3.1.7). `regime:*` stays open vocabulary.
- Axis classification is per `(field, op)`, with `op` the row's `attestation_type` (CC 4.5.1.1). `references_attestation_id` confers no subject authority.

### Fixed

- `trace_manifest:v1.content_hash` must be `"sha256:"` plus 64 lowercase hex characters (CC 3.1.5).
- Absence claims in the vendored `namespace_supersets.json` are checked against declared falsifiers.

## [26.0.0] - 2026-08-03

### Changed

- Requires ciris-verify 12.1.0.
- **Breaking:** `FederationDirectory::promote_attestation` and `promote_attestation_transformed` take `cohort_scope`, written atomically with the tier flip; drop any preceding `set_attestation_cohort_scope` call. `(federation, self)` is refused by the primitive.
- A promotion re-runs the tier-4 authority stack (`check_promotion_admission`): CC 3.4.5 consent, no-moderator-federate, peer de-admission, the moderation/review/quarantine duty gate, reserved-prefix, node-agency and user-target steward checks. A row can no longer reach federation tier by entering at the local tier.
- **Breaking:** `put_attestation` refuses a `tier = "local"` row carrying a `capacity:*` dimension or attestation type (`check_capacity_never_local`).
- The namespace registry is re-vendored to CC 1.0-rc3 (109 families). A governed family with no registry row is refused `namespace_family_unregistered` (`Error::NamespaceFamilyUnregistered`, CC 3.1.7 R2). `ownership_reclaim::NAMESPACE_FAMILY` is spelled `wa_adjudication:{state}`; the wire stem is unchanged.
- **Breaking:** `resolve_reverse_quorum` takes `&dyn FederationDirectory`.

### Added

- Reverse-quorum steward tier: a policy may declare `reverse_quorum:{m}/{n}:{window}+escalate:{steward_secs}:{floor}`. If appointed moderators do not rule within `steward_secs`, an objection escalates to a quorum of respondents, floored at 3. New `StewardTierStanding`, `EscalationOutcome`, `fold_reverse_quorum_over`, `escalated_dismissal_required`, `ballot_envelope`, `record_objection_ballot`, `DIMENSION_UPHELD` / `DIMENSION_OVERRULED`, and refusal reasons `steward_tier_not_adopted`, `actor_recused`, `ballot_predates_action`.
- `admission::appointed_moderators_of` returns the appointed duty-holder set.
- Migration `V120` (Postgres) widens the reverse-quorum policy check; SQLite needs no change.
- `ClassificationStanding`, `classification_standing` and `standing_of::<C>()` say whether a verify classification may gate a persist decision; only documents in `PERSIST_RATIFYING_AUTHORITIES` bind.
- The Python package ships a `py.typed` marker and re-exports `engine_teardown_wait` and `engine_teardowns_in_flight`; the `reset_engine` stub returns `str`.

### Fixed

- `Engine.verify_trace` releases the GIL while it looks up keys, so a stalled connection no longer wedges the interpreter.
- The `secrets-server` feature compiles. CI derives its feature legs from `Cargo.toml` and runs clippy with `--all-features`.

## [25.1.0] - 2026-08-02

### Adoption

- Requires ciris-verify 12.0.0; the wheel's `Requires-Dist` now admits the verify major the crate links. `KEY_GRANT_ALGORITHM_V2` is the snake_case `x25519_mlkem768_…` form (CC 5.1).
- **Breaking:** ownerless-node reclaim is authorised by a CC 4.3 Wise-Authority quorum, not the accord roster. `ReclaimPolicy::humanity_accord_default` and `ReclaimQuorum` are removed; `ReclaimPolicy` names a WA body via `CIRIS_PERSIST_WA_ADJUDICATION_FAMILY_KEY_ID` (unset means nothing is reclaimable). The gated `withdraws` must carry a `wa_adjudication_ref`.
- **Breaking:** `admission::capacity_claim_family` → `consent_gated_claim` (returns `ConsentGatedClaim`); `CAPACITY_CONSENT_SCOPE` → `ANALYZE_CONSENT_SCOPE`. Consent refusals are `Error::ConsentGateRefused` (`federation_consent_gate_refused`) instead of `federation_invalid_argument`.

### Added

- `maintenance::vocabulary`: `Engine::tighten_vocabulary` (Python `maintenance_tighten_vocabulary`) retires a non-conformant wire value by superseding each affected row with a re-signed replacement plus a `supersedes` composer, never updating in place. Idempotent, `dry_run`, and reported in `VocabularyTighteningReport`.
- `federation::attestation_emit` holds the backend-generic emit recipe used by `Engine::emit_attestation`.
- Reclaim is a four-step ceremony: petition, WA finding (on `wa_adjudication:{state}`), gated `withdraws` leaving the node unowned, then a fresh owner-binding co-signed by the node. A single act can never transfer incumbent to claimant. New `Error::OwnershipReclaimRefused` (`federation_ownership_reclaim_refused`) with `ReclaimRefusal`. The 90-day abandonment floor is enforced; a seizure finding skips the abandonment window.
- Migration `V117` admits `withdraws_admission_rule` 5 on both SQL backends.
- `hard_case:admin_action` records require `{delegation_id, reason}` in `detail` (`AdminActionRefusal`, `Error::AdminActionUnattributed`).
- `DELEGATION_SCOPE_SLASH` (`SCOPE_SLASH`): the removal duty, walked like the other duty scopes and required for quarantine rows.
- Quarantine markers (`quarantine:withheld:v1` / `quarantine:released:v1`): `fold_quarantine` (restriction wins a timestamp tie), `QuarantineState`, `QuarantineRefusalReason`. `Engine::serve_blob_to_peer` refuses with `BlobError::QuarantineWithheld` and `list_attestation_log` filters withheld rows; markers themselves always replicate.
- `Revocation::revoked_after` (migration `V118`) bounds a revocation in time; it must match a signed `revoked_after` in the revocation envelope (`RevocationBoundRefusal`, `Error::RevocationBoundInvalid`). `resolve_key_statement_standing` returns `Stands` / `SuspectAfterBound` / `SuspectUnbounded`.
- The peer write quota meters bytes as well as rows, with eight new `PeerQuotaRefusal` tokens (`peer_bytes_burst` … `reserved_bytes_sustained`); the tracked-peer table cap is 8192 and `PeerWriteQuota::slot_denials()` reports overflow.

### Changed

- Consent-before-scoring gates `capacity:*` only (CC 3.4.5); artifact-verification families and `rollback_detected:*` are not consent-gated.

## [25.0.0] - 2026-08-02

- **Breaking:** requires ciris-verify 11.0.0 (all pins move together); consumers can now adopt verify past 10.6.3.
- `LocaleLeaf::leaf_hash` is fallible under verify's JCS canonical bytes, and `locale_merkle_root_hex` fails if any leaf fails.
- No behaviour change otherwise.

## [24.3.0] - 2026-08-02

- Engine teardown never blocks while holding the GIL: the last runtime reference is dropped on a dedicated thread, and the runtime winds down before the backend is released. New Python `Engine.close_blocking(timeout_seconds, force)`, `reset_engine(timeout_seconds)`, `engine_teardown_wait(timeout_seconds)` and `engine_teardowns_in_flight()`, returning `drained` / `deferred` / `timed_out` / `no_engine`. Fixture recipe: `reset_engine(); del engine; gc.collect(); engine_teardown_wait()`.
- `PeerWriteQuota` has sustained and node-wide budgets that survive restart; `check_write` takes the row. `Error::RateLimited` carries `reason: PeerQuotaRefusal` (tokens such as `peer_burst`, `peer_sustained`, `untracked_tail_burst`, `node_burst`, `reserved_burst`), re-exported at `federation::`.
- New `reverse_quorum:{m}/{n}:{window_secs}` consensus form for commons actions (`federation::reverse_quorum`): an action stands unless `m` current members object within the window. Raising an objection takes one member; dismissing someone else's needs at least a strict majority; a member may retract their own. Objections are `scores` rows on `objection:raised:v1` / `objection:dismissed:v1`, folded at read time by `resolve_reverse_quorum` into `ReverseQuorumFold`; the objected-to row is never altered. Refusals are `ObjectionRefusalReason`. Forward-threshold readers treat the form as unanimity.
- Migration `V116` admits the new form in `federation_communities.consensus_protocol` on both backends.

## [24.2.0] - 2026-07-31

- **Breaking:** `ReplicatedKeyOutcome::Refused { reason: KeyRefusalReason }` names the branch that refused: `PubkeySwap`, `Downgrade`, `ConflictingVersion`, `ReScrub`, `AlreadyAnchoredIdentical`, `UnverifiableSignature`, `OwnerAbsent`, `OwnerAmbiguous`, `StoreConflict`. `as_str()` equals the serde token and the set is append-only. Over the directory capsule it is `{"refused":{"reason":"<token>"}}`.
- Re-offering the baked canonical seed now reports `AlreadyAnchoredIdentical` instead of a re-scrub.
- New `is_load_bearing` (`Engine::is_load_bearing`, Python `is_load_bearing_json`) returns `LoadBearing::{Yes { because }, No, Unknown { family, reason }}`; `Unknown` is treated as load-bearing. `consent:*` grants count retained peer rows, `trust:*` is always load-bearing, and other families are declared `undeclared` in the manifest axis. It releases nothing.

## [24.1.0] - 2026-07-30

- New `resolve_transit_eligibility` / `resolve_transit_eligibility_over_roster` (`Engine::resolve_transit_eligibility`, Python `resolve_transit_eligibility_json`, capsule op `ResolveTransitEligibility`) returns `TransitEligibility { eligible, valid_until, via_root }`. A peer is a usable relay hop if it is in the directory, is a `node`, offers `infra:transport`, and validly trusts a root the user also trusts, drawn only from the user's own `trust:accepts` edges. `valid_until` is the cache bound; every error resolves `eligible: false`.
- `TrustRootVerdict` gains `bounded_until` (additive).
- Ticket status `proposed` (migration `V115`) marks work not yet authorised; `TicketStatus::is_authorized()` is false only for it. Approval is an ordinary status transition.
- Postgres startup migrations run once per DSN per process, set a 120 s `lock_timeout` unless the session already has one, and wait on the advisory lock with a bounded budget and progress logs; timeout is `Error::MigrationLockTimeout`.
- Fixed: the signed-wire index is updated by `adopt_scrub_upgrade`, `supersede_canonical_record`, `adopt_genesis_reanchor`, `attach_key_pqc_signature` and `set_consent_role` (via `wire_index::key_entry`), so an advertised Key ref is always servable.
- Additive; no stored row, hash or signature changes.

## [24.0.0] - 2026-07-30

### Changed

- A trust root may be a threshold: when `trust_root_valid`'s `root_ref` names a keyless constitutional family, the edge, charter, drill and halt legs are evaluated against the family, and the charter must carry co-signatures reaching the family's `consensus_protocol` threshold, floored at a strict majority of this node's own roster and re-derived at read time. The family halt latch now reaches the root.
- A capability grant acts for a family when its own verified signer set meets the threshold (`ConferralPlane::FamilyQuorum`); there is no field naming the family to forge.
- `check_family_charter_admission` refuses a below-quorum family charter (`CharterInvalid`).
- Single-key roots remain valid and the baked genesis is unchanged.

### Added

- `Attestation.additional_scrubs` (migration `V113`, both SQL backends) carries co-signatures over the same preimage; `Attestation::scrubs()` / `distinct_scrub_count()`. Every co-signature is verified at federation-tier ingest; promotion clears unverified co-signatures. Empty is wire-absent, so existing rows are unchanged.
- `TrustRootVerdict` gains `root_kind: {Key, Family}` and `charter_quorum`.
- Migration `V114` lets `attested_key_id` name a keyless family; the subject rule moves to `check_attested_subject_admission` on all backends.

### Adoption

- **Breaking:** `trust_root_valid`'s third parameter is `root_ref`. Exhaustive matches and struct literals must handle the new `TrustRootVerdict` fields, `ConferralPlane::FamilyQuorum` and `Attestation.additional_scrubs`. Postgres refuses an attestation whose `attested_key_id` is neither a key nor a family.

## [23.1.0] - 2026-07-30

- The production trust root is baked: `canonical_seed.json` (sha256 `5c474b7993d0c148336da47fd7958baa0a0840521faaf0c2d534a2df9e766972`) carries the A1/B1/C1 accord holders with real custody evidence, the canonical serve node, the charter, serve grant and lifecycle rows, and the 2-of-3 authorizations.
- `AttestationEvidence::GenerationCustody` accepts custody attested at key generation (e.g. YubiKey PIV), in CIRISVerify's `accord_custody_attestation` shape. `HardwareAttestationPolicy::check` pins schema and kind, binds the holder key id, allowlists `accepted_custody_tiers` (default `{portable_2fa}`), requires `ExternalSecureElement`, and recomputes the certificate sha256 bindings. Refusals are typed.
- `verify_bundle_quorum` applies the same holder-evidence policy as `put_public_key`, via new `FederationDirectory::hardware_attestation_policy()`, so a bundle that verifies also installs.

## [23.0.0] - 2026-07-30

### Changed

- The genesis seed is a `GenesisBundle`, the same artifact a ceremony emits: `canonical_genesis_records()` → `canonical_genesis_bundle()`, and `parse_genesis_bundle()` is the only parse path. A legacy bare `[{record}]` seed is refused with `Error::GenesisBundleInvalid`.
- The three `delegates_to` jobs have dimensions: `trust:charter:v1` (`R → R`), `trust:confers:v1` (`R → subject, scope`) and `trust:accepts:v1` (`node → R`). A row labelled with another job's dimension is refused by the predicate reading it; unlabelled rows are inferred by direction as before. No migration.
- A trust root's drill is a signal, not a gate: `TrustRootVerdict.lifecycle_active` is replaced by `last_drill_at` and `drill_freshness: DrillFreshness` (`Green` < 90 days, `Yellow` < 180, `Red` otherwise or never). `valid` depends only on edge, charter, recovery and halt, so a stale-drilled root keeps serving.
- The conferral planes are named `ConferralPlane::{AccordCoScrub, Delegation}`.

### Adoption

- **Breaking renames, no aliases:** `has_effective_role` → `has_accord_conferred_role` (also the Python method), `has_effective_role_over_roster` → `has_accord_conferred_role_over_roster`, `has_delegated_capability_role` → `has_root_delegated_role`, `KeyRecord.roles` → `KeyRecord.capability_roles` (wire name stays `roles`), `ACCORD_LIFECYCLE_DIMENSION` → `ACCORD_HEARTBEAT_DIMENSION` (wire stays `accord:lifecycle:v1`), `ACCORD_LIFECYCLE_FRESHNESS_DAYS` → `DRILL_GREEN_MAX_DAYS` + `DRILL_YELLOW_MAX_DAYS`.
- Consumers deserializing `TrustRootVerdict` must adopt the drill fields. No stored row, signed envelope or row hash changes.

## [22.1.0] - 2026-07-30

- The capability walk reads the ceremony plane: a verified accord co-scrub conferring a scope makes the subject a root candidate, so the baked genesis canonical can serve traces. The candidate still needs this node's own trust edge and a valid charter, so withdrawing the one edge still revokes trust.
- New `capability_roots_to_trusted_root_over_roster`; `TrustedGrant.conferral_plane` (additive).

## [22.0.1] - 2026-07-30

- Fixed: `put_public_key` refused the test-anchor genesis synthesizer's own accord holders. `AttestationEvidence` is an enum, `Hardware(Box<HardwareCustodyEvidence>)` (unchanged wire shape) or `SoftwareOnlyTest(SoftwareOnlyTestMarker)`; the test marker admits only under a live test anchor and is otherwise refused with a typed reason.

## [22.0.0] - 2026-07-29

### Adoption

- **Breaking:** `ConfidenceBand::WellEstablished` requires a `witness_diversity:*` attestation, so fewer scores reach the top band.
- **Breaking:** `duty_holders_from_signed_subjects` is removed; duty-holder authority is re-derived from the directory.
- **Breaking:** new put-gates refuse self-attested `capacity:*` (on both wire shapes), self-asserted authority-conferring `identity_type`s, and writes from a de-admitted peer.
- **Breaking:** a federation-tier `capacity:*` claim about a subject is refused unless the subject's live `consent:scope:analyze` covers the attester; `emit_attestation` has no bypass.
- **Breaking:** `delivery_mode` is a closed vocabulary; unknown values are refused at write.
- **Breaking:** `tier` and `promoted_at` are persisted on both SQL backends, so local-tier rows read back as `local`.

### Added

- `AUTHORITY_CONFERRING_IDENTITY_TYPES` with a required `ConferralMode` per claim.
- `revocation:peer_admission:v1`: a signed, scoped, revocable de-admission that refuses a peer's writes. `Engine::set_self_key_id` / `self_key_id` (and Python bindings) enable it.
- `PeerWriteQuota` ahead of the put-gates, which now run cheapest-first with hybrid verification before database-walking authority checks.
- `run_deletion_window_watch` (`Engine::run_deletion_window_watch`, Python binding) emits `hard_case:deletion_window_breach` evidence when a deletion window expires without proof.
- `substrate_machine`: a model-based property test of op sequences across memory, SQLite and Postgres.

### Fixed

- The idempotent-replay dedup no longer skips hybrid verification and the write-scope gate.
- The memory backend enforces `attestation_id` uniqueness, the peer de-admission gate and SCORES envelope-schema validation, matching the SQL backends.
- The hybrid KEM check compares both halves as a pair.
- `adopt_scrub_upgrade` runs the hardware gate and `supersede_canonical_record` runs the role gates.

## [21.17.1] - 2026-07-29

- **Security:** unsigned local writers can no longer desynchronise a signed row from its own envelope. On a signed `transport_destination` an unsigned writer may advance only `last_seen_at`; a signed `identity_occurrence` is never mutated by `put_identity_occurrence_local`.
- **Security:** `verify_signed_identity_occurrence` compares both the X25519 and ML-KEM-768 halves of the content KEM key; it previously accepted a diverged post-quantum half.
- The memory backend refuses a duplicate identity-occurrence revocation, matching the SQL backends.

## [21.17.0] - 2026-07-28

- `establish_trust_root` (test support, `test-anchor`) returns `Err` unless the capability walk it promises actually succeeds; `establish_trust_root_side` checks its root-side postcondition. No wire or schema change.

## [21.16.0] - 2026-07-28

- `establish_trust_root` works for a real engine-backed user: it sets up the root side and only attempts the user→root edge for a synthetic user, never forging it. New `establish_trust_root_side` for callers that emit their own edge. Test support only.

## [21.15.0] - 2026-07-28

- New test-support helpers `establish_trust_root` and `grant_scope` (`test-anchor`) stand up a valid trust root with real signatures on any backend, so the full trace-serve gate can be tested in-process.
- `confer_roles` documents that `infra:serve` conferral requires FIPS custody and only verifies under the test anchor.

## [21.14.0] - 2026-07-28

- The accord-conferral test helpers work on SQLite and Postgres as well as memory: `register_accord_holder` self-scrubs for real, and new `test_support::confer_roles` confers roles through a genuine 2-of-3 accord co-scrub. Test support only.

## [21.13.0] - 2026-07-28

- A build gate refuses any wire field serving more than one CI axis without a classification. `ci_axes_for_field()` derives each field's axes from the vendored manifest; tracked fusions are pinned in `KNOWN_AXIS_FUSIONS`, and persist's own classifications live in `PERSIST_AUTHORED_AXIS_CLASSIFICATIONS`.
- `distinct_real_processors()` reports every processor of a field.

## [21.12.0] - 2026-07-27

- New `Engine::repair_stranded_scope_backlog` (and Python binding) re-scopes federation-tier rows stuck at `self`/`family` that a live consent grant covers, so they are offered again. It only broadens visibility, does not re-sign, and is idempotent. Page source `list_stranded_federation_attestations` on all backends; `ConsentSweepReport` gains `rescoped`.
- Hosts that see `stranded_covered_rows > 0` should run the repair once; `promote_consented_backlog` remains the motion for new rows.

## [21.11.0] - 2026-07-27

- **Breaking:** `EmitAttestationInput::with_envelope` takes `cohort_scope` as a required argument, and an empty `cohort_scope` is refused instead of defaulting to `federation`.
- `reconsideration:*` and `moderation:*` scores rows admit only from the community's named moderators (`duty_holders_for_community`), not from self-named subjects.
- For `capacity:*` and `detection:*`, a subject can no longer withdraw a score about itself; only the attester may.
- SQLite and Postgres compute the capacity factor rollup the same way (trace-weighted means and counts).

## [21.10.0] - 2026-07-27

- `SignerForm::NOfMCosigned` touch claims are a real m-of-n tally: co-signatures ride `freshness::TOUCH_COSIGNATURES_FIELD`, each hybrid-verified, distinct and independent of the target, with at least `NOFM_MIN_COSIGNERS` beyond the primary.
- `evidence/cc_impl.tsv` lists persist's code evidence pointers, checked against source by the build.

## [21.9.0] - 2026-07-27

- `delivery_mode` and `deletion_window` are typed `EnvelopeCore` fields (`paths::DELIVERY_MODE`, `paths::DELETION_WINDOW`); canonical bytes and existing signatures are unchanged.
- New `federation::deletion_window::deletion_window_status` judges a row's erasure deadline as `NoWindow`, `MalformedWindow`, `WithinWindow`, `DeletedInTime` or `BreachedNotDeleted`.

## [21.8.0] - 2026-07-27

- New `federation::ownership_reclaim`: a third-party `withdraws` against a live owner-binding is admitted only when the owner is provably abandoned (a freshness floor that existed and went stale) and a verified m-of-n reclaim quorum signs (CC 3.2). An absent floor is never abandonment.
- Default policy `ReclaimPolicy::humanity_accord_default`: the accord holder quorum with a 180-day window. Admitted reclaims are stamped `withdraws_admission_rule` 5.

## [21.7.0] - 2026-07-27

- `federation::invariant` reads the vendored invariant registry and enforces its persist-owned subset at reserved-prefix admission; `health:liveness:` self-emission is refused.
- **Breaking:** `Engine::promote_attestation_with_strips` → `promote_attestation_with_transforms`, applying the grant's full transform pipeline. Behaviour for strip-only grants and the consent grammar hash are unchanged.
- New Python functions `persist_field_conformance()`, `namespace_manifest_version()` and `transform_algebra_hash()` for conformance harnesses.

## [21.6.0] - 2026-07-27

- New `federation::transform`: a closed, strictly terminating transform algebra (`TransformOp`, exhaustive `apply`). Twelve live opcodes (`truncate`, `prefix`, `suffix`, `bucket`, `round`, `concat`, `redact`, `strip_field`, `salted_hash`, `gte`, `lt`, `in_range`); `commit`, `nullifier` and `bbs_derive` are declared and return `NotYetImplemented`. Pinned `TRANSFORM_ALGEBRA_HASH = b7bd779468f4ad1ab551a5fd2dc0392df01e6f2e0ed393f924a806ed49686b4b`.
- New `federation::freshness`: a signed `fresh_as_of` lower bound. `SignedTouchClaim` (`SignerForm { SelfTouch, WitnessTouch, NOfMCosigned }`), `put_touch_claim` / `lookup_freshness_floor` on all backends (migration `V112`); the floor only advances, and `verify_signed_touch_claim` refuses claims beyond `DEFAULT_MAX_TOUCH_SKEW`. Touch claims are cohort-scoped and consent-gated. `coalesce_touch_ts` buckets producer timestamps.
- `NOfMCosigned` verifies as a single witness touch in this release.

## [21.5.0] - 2026-07-26

- **Breaking:** `Engine::attestation_promote` and the Python `attestation_promote` take a required `cohort_scope`; promotion stamps the placement before flipping the tier and refuses `(federation, self)`. `promote_consented_backlog` passes the grant's audience atomically, and self-at-login delegations promote at `federation` scope.
- `namespace_supersets.json` (manifest v0.3.0) is vendored as Registry-of-Record under `federation::namespace::supersets`, pinned by version, constitution revision and seed-registry hash. A build gate refuses any placement field with no processor beyond `KNOWN_UNASSIGNED_FIELDS`.

## [21.4.0] - 2026-07-26

- A signed route wins the shared `(occurrence_key_id, transport_kind)` key on all backends: an unsigned write never demotes a signed route, a content-changing unsigned write over a signed row is a no-op, a signed write supersedes an unsigned row regardless of clock, and an unsigned put cannot resurrect a signed retirement.
- Requires ciris-verify 10.6.3.
- Test-support custody simulation: `verify_member_fips_custody_against` and `check_canonical_role_admission_over_roster_with_custody_root` (under `test-anchor`) accept an injected mock custody root; production keeps the pinned root.

## [21.3.0] - 2026-07-26

- Minting a new trust root requires at least `max(strict_majority, 3)` distinct co-scrubbers (`CANONICAL_MIN_COSCRUBBERS`), each with a verified FIPS 140-3 YubiKey custody attestation chaining to the pinned `YUBICO_ATTESTATION_ROOT_1_DER`; `verify_member_fips_custody` is public. The baked genesis canonical keeps its existing bar.
- Fixed: `OccurrenceTransportBinding::project_route` stores the route destination as lowercase hex, not base64, and an unsigned put with identical content preserves a signed route's signature.
- `root_binding`, `root_binding_anchored` and `provenance_chain` accept `&dyn FederationDirectory`.

## [21.2.0] - 2026-07-25

- Payloads follow the consent edge: `Engine::promote_consented_backlog()` (Python verb returning `{promoted, skipped}`) promotes local-tier attestations covered by a live self-authored `consent:replication:v1` grant. It runs after a self-authored grant is emitted and after every ingest batch. Third-party grants never trigger it.
- The closed consent grammar: `ConsentTransferPolicy` (`direction`, `kinds`, `attestation_prefixes`, `principle`, `audience`, `purpose`, `valid_until`, `restrictions`), validated at `put_attestation` and fail-closed on anything unknown. `strip_field` restrictions are applied before signing (`promote_attestation_transformed`). Pinned `CONSENT_GRAMMAR_HASH = 2064b567c60062fe9583ea983224d977db7440c8d240d6902a2db50e3e157d05`.
- New directory methods `list_live_consent_grants_by`, `list_local_tier_attestations`, `set_attestation_cohort_scope`.
- Since-cursor bulk reads for the five primary signed planes: `list_signed_key_records_since`, `list_signed_identity_occurrences_since`, `list_signed_transport_destinations_since`, `list_attestations_since` (federation-tier only, cursored on `COALESCE(promoted_at, asserted_at)`), `list_signed_identity_occurrence_revocations_since`.
- `lookup_signed_record_by_content_hash(kind, hash)` point-reads a signed record by its wire hash, backed by migration `V111` (`signed_wire_index`); `rebuild_signed_wire_index()` backfills.

## [21.1.0] - 2026-07-24

- Signed since-cursor bulk reads for the keyless planes: `list_signed_families_since`, `list_signed_communities_since`, `list_signed_location_proofs_since`, `list_signed_family_membership_revocations_since`, `list_signed_community_membership_revocations_since`. They return the signed wrapper byte-exact and only rows carrying an authority signature; available on all backends, the directory capsule and Python.

## [21.0.0] - 2026-07-25

### Changed

- Replication admission is CEG-driven: state changes only through a hybrid-verified claim by a signer resolved from this node's own directory. `federation::replication_policy` gives every `EnvelopeKind` a `KindPolicy` by exhaustive match, with trust roots as `SignerSource` variants; pinned as `REPLICATION_POLICY_MANIFEST` / `REPLICATION_POLICY_HASH`.
- `put_revocation` verifies the scrub signature against the revoking key's registered pubkeys.
- A freshly replicated peer key passes the hybrid proof-of-possession gate.
- Keyless declarations (`Family`, `Community`, membership revocations, `LocationProof`) must carry and verify an authority signature, persisted in migration `V110`. `put_family_json` / `put_community_json` self-sign when no signature is supplied (`Engine::put_{family,community}_self_signed`).
- Trust-root walks ignore non-federation-tier rows.
- `list_consent_peers` folds `withdraws` / `recants`, so a revoked consent peer stops receiving replication.
- A replicated `trace:complete:v1` attestation materialises its `trace_events` rows, so mesh-delivered traces are scorer-readable.

### Adoption

- **Breaking:** the three operational `put_*` trait methods and their Python verbs drop the caller-supplied roster parameters; the steward roster resolves from this node's registered keys.
- Producers must sign `Signed{Family,Community,…}` with `authority_key_id` and a hybrid signature, or persist refuses them.
- Cross-repo pins: `REPLICATION_POLICY_HASH`, `ENVELOPE_VOCABULARY_SHA256`, `TRACE_SUMMARY_EXTRACTION_SHA256`, `WIRE_VOCABULARY_HASH`.

## [20.1.0] - 2026-07-24

- `TraceSummary.agent_key_id` carries the emitter's registered federation `key_id` (the key that signed the trace); it is `None` only for `TrustPreVerified` relay corpora whose producer has not federated. Additive serde field, both backends.
- `Engine::backfill_trace_attestations` (and its Python verb) mints the envelope-native `scores` attestation for every pre-18.0 trace that has projection rows but no attestation, using the same deterministic `trace_attestation_id` as the live mint so backfill and replay converge; unregistered producers are skipped with per-item accounting in `TraceBackfillReport`.
- `get_trace_detail`, `fetch_trace_events_page` and feature/classification enrichment are projection-pinned: they read the projection, and the signed envelope is never mutated.

## [20.0.0] - 2026-07-24

- The two opaque `serde_json::Value` boundary payloads are replaced by typed contracts whose serde names are the projection paths, so cross-boundary field drift is a build or test failure.
- `federation::envelope::EnvelopeCore` types the universal attestation envelope keys (`dimension`, `references_attestation_id`, `scope`, charter fields, `withdrawal_reason`); dimension-specific payload rides a lossless flattened `extra`. Every SQL read and Rust accessor of a universal key reads through one `paths` constant.
- The `consent:*` dimension prefixes are single-sourced (`federation::consent::consent_dimension`) and used by the revocation SQL.
- `ENVELOPE_VOCABULARY_SHA256` is pinned and served by the Python `envelope_vocabulary` verb, for `/v1/health` beside the other contract hashes.
- Typed per-event trace payload structs (`ThoughtStartPayload`, `DmaResultsPayload`, `IdmaResultPayload`, `ConscienceResultPayload`, `ActionResultPayload`) back the extraction manifest; sqlite and postgres are tested to produce equal scoring feature matrices.
- Opaque blobs (`PeerPolicyBlob`, scope blobs, `registration_envelope`, operational `signed_envelope`) stay untyped by design.

### Adoption

- **Breaking:** `EmitAttestationInput.attestation_envelope` and `LocalAttestationInput.attestation_envelope` are now `EnvelopeCore`; Rust producers construct envelopes instead of spelling JSON keys. The wire/FFI JSON shape and stored rows are unchanged.
- Hosts should serve `envelope_vocabulary().sha256` and `trace_summary_extraction().sha256` on `/v1/health`; `TRACE_SUMMARY_EXTRACTION_SHA256` is unchanged by this release.

## [19.2.0] - 2026-07-24

- `Engine::self_enc_pubkeys()` (LocalSigner, Engine and Python verb) returns the node's x25519 + ML-KEM-768 content-tier self-encryption pubkeys, derived from the engine's own signing seed via `ciris_crypto::self_enc`, so the published encryption key always matches the decrypting key. Hardware-custodied identities refuse with `SelfEncRequiresSoftwareSeed`.
- `trace_summary_contract` is the single extraction manifest shared with the emitter; both backends derive their SELECT from it. Exposed as `extraction_manifest_json()`, the pinned `TRACE_SUMMARY_EXTRACTION_SHA256`, and the Python `trace_summary_extraction` verb.
- `task_description` extraction is now gated to the `detailed` trace tier.

## [19.1.1] - 2026-07-23

- Requires ciris-verify 10.6.1, whose `INFRA_SCOPES` matches persist's RC3 delegation-scope vocabulary (the `hold_*_membership` tokens; `infra:join_communities` retired). Python Requires-Dist range unchanged.
- A differential test now fails persist CI if persist's and verify's infra scope vocabularies differ.
- Internal: Android NDK CI provisioning hardening.

## [19.1.0] - 2026-07-23

- `federation::genesis::{GenesisBundle, bake_assembled_genesis, verify_bundle_quorum, GenesisBakeReport}`, `Engine::bake_assembled_genesis` and its Python verb land a genesis ceremony artifact. The holder quorum is verified against this node's own roster and directory (hybrid Ed25519 + ML-DSA-65 over the `authorization_digest`, threshold at least a strict majority of the roster); bundle-carried holder records are never the authority.
- `FederationDirectory::adopt_genesis_reanchor` is the only path that replaces an anchored canonical record; it re-verifies the quorum and requires an identical pubkey and a strictly newer `valid_from`. Re-baking is a no-op, a saved artifact can be imported after the fact, and an unverifiable bundle writes nothing (`Error::GenesisBundleInvalid`, kind `federation_genesis_bundle_invalid`).
- `canonical_seed.json` is the re-blessed 2-of-3 co-scrubbed record carrying `roles:["infra:serve"]`, so a fresh canonical receives traces; existing nodes bake the bundle to re-anchor.

## [19.0.0] - 2026-07-22

- Envelope-attested roles lift into `KeyRecord.roles` at `put_public_key` and `adopt_scrub_upgrade` (union, then gate): a lifted gated role still faces its co-scrub gate, and lifting grants visibility, never conferral.
- A root charter (`delegates_to(root -> root, infra:*)`) must carry a `pre_rotation_commitment` (sha256 of the pre-committed successor key set); a recovery declaration (`recovers` + `successor_keys`) must hash to the predecessor's commitment, and the new root must be a member. Enforced at every attestation write (`check_trust_charter_admission`, kind `federation_charter_invalid`).
- A root must self-declare both `infra:serve` and `infra:attest`, and an expired `delegates_to` edge counts as dead in the trust walk.
- Requires ciris-verify 10.6.0 (`canonical:sha256:<hex>` canonical-hash subject codec, CC 2.3.2.1).

### Adoption

- **Breaking:** `TrustRootVerdict` gains `charter_has_recovery`, and `valid` requires it.
- **Breaking:** `INFRA_JOIN_COMMUNITIES` (`infra:join_communities`) is removed, with no alias; use `INFRA_HOLD_COMMUNITY_MEMBERSHIP` (`infra:hold_community_membership`) or `INFRA_HOLD_FAMILY_MEMBERSHIP` (`infra:hold_family_membership`).

## [18.3.0] - 2026-07-21

- `capability_roots_to_trusted_root` answers whether a subject holds a delegation scope granted by a root the user trusts, returning a `TrustedGrant` (root, grant id, `TrustRootVerdict`); capsule op `CapabilityRootsToTrustedRoot`.
- `federation::accord_test_support` (behind the `test-anchor` feature) exports `Identity`, `signed_canonical_record[_with_roles]` and `register_accord_holder`, so consumers can test the `has_effective_role` allow path.
- A `canonical,node` record that also carries `roles:["infra:serve"]` passes the 2-of-3 canonical admission gate and reads both roles as effective.

## [18.2.0] - 2026-07-20

- `federation::trust_root::trust_root_valid` (capsule op `DirectoryOp::TrustRootValid`) is the shared trust-root predicate: a live `delegates_to(user -> root)` with `root != user`, a root self-declaration carrying `infra:attest`/`infra:serve`, an `accord:lifecycle:v1` attestation within `ACCORD_LIFECYCLE_FRESHNESS_DAYS` (90), and no latched accord halt. It returns a per-check `TrustRootVerdict`; a `withdraws`/`recants` tombstone makes an edge absent.
- Self-root attestations and self-referential root delegations admit; delegation scope tokens are distinct from the co-scrub-gated `infra:attest` key role. No new object kind.

## [18.1.0] - 2026-07-20

- `check_trace_dimension_admission` runs at every attestation write: `trace:*` rows must be self-emitted (`attesting_key_id` in `subject_key_ids`) and carry a non-empty `trace_id` and `agent_id_hash` plus exactly one of an inline `trace` or a `trace_manifest:v1` manifest. Refusal is `Error::TraceDimensionInvalid`, kind `federation_trace_dimension_invalid` (Python `ValueError`).

## [18.0.0] - 2026-07-20

- A trace is a CEG-native object: `receive_and_persist` mints one local-tier `scores` attestation per verified trace (dimension `trace:complete:v1`, self-subject, `cohort_scope = self`) before its `trace_events` projection rows land. Consent promotes it via `attestation_promote`, and replication is pure CEG state.
- The attestation id is deterministic per `trace_id`, and the local-write funnels honour a caller-supplied id with conflict-ignore, so replay creates no duplicates. `LocalAttestationInput` gains an optional `attestation_id`.
- An envelope within `MAX_ATTESTATION_ENVELOPE_BYTES` carries the trace inline; a larger trace gets a manifest envelope (content hash, byte length, component count).
- A relay (`TrustPreVerified`) ingest whose producer key is not yet in the directory skips the mint; `BatchSummary` gains `trace_attestations_minted` and `trace_attestations_skipped`.
- **Breaking:** `IngestPipeline<B>` and the ingest queue require `B: Backend + FederationDirectory`.

## [17.9.0] - 2026-07-16

- `MAX_ATTESTATION_ENVELOPE_BYTES` (1 MiB of canonical JCS bytes) is enforced first at every attestation write by `check_envelope_size_admission`; larger payloads ride a manifest envelope. Refusal is `Error::EnvelopeTooLarge { bytes, cap }`, kind `federation_envelope_too_large` (Python `ValueError`).

## [17.8.0] - 2026-07-16

- `record_announced_peer` / `list_announced_peers` (V108 `announced_peers` table, capsule ops) record LAN announces that do not root as advisory, non-canonical peers. The table is never consulted by admission, quorum or rooting; repeat announces refresh liveness, a pubkey change for the same key id is `Error::Conflict`, and admitted keys drop out of the listing.
- Gating tests pin `resolve_scores`' candidate cap and `list_scores`' page-bounded seek over the V106 index; a criterion bench covers the scores read surface.

## [17.7.0] - 2026-07-16

- `Engine.local_sign_hybrid(message)` (Python) returns `{"classical_sig", "pqc_sig"}` via `LocalSigner::sign_hybrid`, so consumers no longer hand-compose the bound hybrid rule.
- `audit/merkle_store::hash_leaf` delegates to ciris-verify's `transparency::hash_leaf`, and Ed25519 strict verification routes through `ciris_crypto::Ed25519Verifier::verify_strict`.

## [17.6.0] - 2026-07-16

- Requires ciris-verify 10.5.0 (Python floor unchanged at `>=10.0.0,<11`).
- `root_binding` delegates provenance chain cryptography to `ciris_verify_core::provenance::verify_provenance_chain_with_policy_and_terminus`; the forked chain verifier is deleted and error kinds are unchanged.

### Security

- The trust-root binding gate requires hybrid signatures (`RequireHybrid`) and rejects a classical-only provenance link (F-AV-14 / AV-8). Production genesis is already fully hybrid. No public API change.

## [17.5.2] - 2026-07-15

- Requires ciris-verify 10.3.0, whose reentrancy-safe keyring bridge fixes a `block_on` panic during mobile fold boot.
- Fixed: `list_attestations` ignored `dimension_exact`; both backends now apply it, combined with any prefix filter.
- Internal: CI disk reclaim for the wheel build.

## [17.5.1] - 2026-07-15

- No crate change from 17.5.0; 17.5.0 did not reach PyPI, so this is the first published 17.5.x release.
- Internal: CI cache-restore and release-path speedups.

## [17.5.0] - 2026-07-15

- `FederationDirectory::list_attestation_log(subject_key_id, cursor, limit)` (capsule op, ops-proxy route) is the owner-scope replication read: no caller gate, lifecycle-blind (returns superseded, withdrawn and recanted rows), byte-faithful, federation tier only.
- `resolve_scores` folds at most the newest `RESOLVE_CANDIDATE_CAP` (4096) rows and reports `candidates_truncated` in its trace; sqlite work runs on `spawn_blocking`.
- V107 adds an index on `(attesting_key_id, attestation_type, references_attestation_id)` on both backends for composer and retraction lookups.

## [17.4.0] - 2026-07-15

- V106 adds the `attestation_subjects` projection with an ordered seek index `(subject_key_id, dimension, asserted_at DESC, attestation_id)`, a generated `dimension` column, and (postgres) a GIN index on `evidence_refs`; it is backfilled and maintained on every attestation write.
- `AttestationFilter` gains `dimension_exact`, `window`, `tier` (Local/Federation/Any, default Federation), `lifecycle` (default Live) and `attester_filter` (`AttesterSet`).
- `FederationDirectory::list_scores` and `resolve_scores` (Python and capsule) run the caller gate and per-attester latest-wins fold inside persist and return `ScoresPage` / `ComposedVerdict` with a qualitative `ConfidenceBand`, contributor counts and an open `trace`. Both take a mandatory `caller_occurrence_key_id`, and gated rows are excluded from the aggregate.

## [17.3.0] - 2026-07-14

- Fixed: sealed trace delivery failed on the embedded/pyo3 path because `resolve_encryption_keys` hit an unsupported capsule call. New capsule ops `ResolveEncryptionKeys` (the whole revocation-aware lookup, run inside persist) and `ListIdentityOccurrenceRevocationsFor`.

## [17.2.0] - 2026-07-14

- Under the `test-anchor` feature, `CIRIS_TEST_TRUST_ROOT_PQC` makes the seeded test holder PQC-complete, and `CIRIS_TEST_TRUST_ROOT_SCRUB` / `CIRIS_TEST_TRUST_ROOT_SCRUB_PQC` supply verifying self-scrubs, so a node blessed by a software test root is admitted under the strict hybrid gate and roots. Production builds are unchanged.

## [17.1.0] - 2026-07-14

- New cargo feature `test-anchor` (forwards to `ciris-verify-core/test-anchor`): when verify's test-anchor override is live (`CIRIS_TESTING_MODE=true`, outside production), genesis seeds synthesized software test-root accord holders instead of the baked roster and skips the baked canonical. `effective_accord_holder_records()` selects the roster everywhere. Production builds compile the relaxation out.

## [17.0.2] - 2026-07-14

- Requires ciris-verify 10.2.0 (Python `ciris-verify>=10.0.0,<11` unchanged). No persist behaviour change.

## [17.0.1] - 2026-07-13

- Fixed: an accepted identity occurrence's `transport_binding` now projects into `transport_destinations` (`OccurrenceTransportBinding::project_route`) on all three backends, as a local derived row that does not replicate on its own, rides the occurrence's clock (`epoch = 0`), and is retired when the occurrence is revoked. No schema change.
- This is the first published 17.x release.

## [17.0.0] - 2026-07-13

- This version did not reach PyPI; use 17.0.1.
- `transport_destinations` is a superseding route table keyed by `(occurrence_key_id, transport_kind)` (V105 collapses existing duplicates). `TransportDestination` gains `epoch: u64`, and every backend guards writes on `(epoch, asserted_at)`, so an older assertion cannot clobber a newer one.
- `put_signed_transport_destination` / `verify_signed_transport_destination` authenticate replicated routes: the signed envelope is the authority, verified hybrid against the attester's pinned keys, and the signer must act for the occurrence. Retirement is a signed put with `retired_at` at a higher epoch. New capsule ops `PutSignedTransportDestination`, `ListSignedTransportDestinationsFor`.
- `identity_type::REGISTRY` and `identity_type::VERIFY` name the co-stewards of `licensure:{authority_id}` (CC 3.4.9), conferred by accord co-scrub via `check_accord_role_admission_over_roster`; `withdraw_accord_role` tombstones a role (V104); `has_effective_role(key_id, role)` (Rust and Python) re-derives conferral from the stored row. New error kinds `role_not_accord_conferred`, `role_withdrawn`.
- Fixed: postgres `list_federation_keys` returned empty `roles`.

### Adoption

- **Breaking:** the `list_signed_records` TransportDestination arm emits only `SignedTransportDestination` rows, and replication refuses a bare unsigned `TransportDestination`; local rows no longer replicate.
- **Breaking:** a `roles=[...]` claim runs the same accord-conferral gates as the scalar `identity_type` (`KeyRecord::claims_role`), so `canonical`, `infra:*` or `accord_holder` cannot be self-claimed through `roles` (CC 4.5.8.1).

## [16.1.1] - 2026-07-12

- `resolve_scoped_consent`: a non-grant consent row naming no valid scope is a blanket revocation that matches every scoped query; a grant naming no valid scope matches nothing. A newer scoped re-grant re-opens that scope.

## [16.1.0] - 2026-07-12

- `FederationDirectory::resolve_scoped_consent(target, subject, scope, qualifier, now) -> ConsentState` folds only `consent:state:*` rows naming the queried scope (and `content_class` when given), so an unrelated revocation does not close a scoped grant (CC 4.5.13).
- Requires ciris-verify 10.1.1 (no persist behaviour change).

## [16.0.0] - 2026-07-12

- Occurrence revocations are signed: `SignedIdentityOccurrenceRevocation` carries `{attesting_key_id, signed_envelope, signature}` and is hybrid-verified, and the signer must act for the identity (V103). Revocation is not terminal: `IdentityOccurrenceRevocation::revokes(occ, now)` kills occurrences asserted at or before it, and a fresh signed occurrence re-establishes. Adds `put_identity_occurrence_revocation_local`, `list_signed_identity_occurrence_revocations_for` and the routed capsule op `PutIdentityOccurrenceRevocation`.
- `infra:attest` can be withdrawn by accord quorum (`OP_WITHDRAW_INFRA_ATTEST`, `is_infra_attest_effective`) via the generic role-withdrawal table `federation_role_withdrawals` (V104).
- Wholeness witnesses are exposed on the Engine and Python: `wholeness_witness_root_hex`, `put_wholeness_witness_json`, `compare_wholeness_witnesses_json`, `list_witness_equivocations_json` (CC 6.1.1).
- `cirisnode_put_key_grant` (Python `cirisnode_put_key_grant_json`) writes epoch-keyed `(stream_id, epoch)` key grants with mandatory v2 PQC wrap (CC 5.1).
- `Engine::steward_bind_incapacity` (and Python) emits adult-incapacity guardianship bindings (CC 3.4.12).
- `list_consent_revocation_promotion_overdue` (default SLA 86400 s) flags local-tier consent revocations not promoted in time (CC 5.3.2.2).
- Aggregated-tier admission also requires `passes_multiplicity_gate`; new wire fields `max_source_multiplicity` and `mass_commitment_hex`, reject token `aggregation_meta_multiplicity` (CC 6.1.2.1.2).

### Adoption

- **Breaking:** `SignedIdentityOccurrenceRevocation` gains signature fields; unsigned revocations are refused.
- Pre-v3 aggregated tiers fail closed.
- Requires ciris-verify 10.1.0 (Python `ciris-verify>=10.0.0,<11`).

## [15.1.2] - 2026-07-12

- Requires ciris-verify 9.0.2. No API or schema change.

## [15.1.1] - 2026-07-12

- Requires ciris-verify 9.0.1. No API or schema change.

## [15.1.0] - 2026-07-11

- New module `federation::namespace` resolves replication policy from a signed envelope instead of per-object planes: `authority_for(dimension)` (over a vendored, CC-generated `namespace_registry.json`), `projection_for(cohort_scope, authority, is_tombstone)` (any withdraw or revocation projects Global), `lifetime_class`, `visibility_for` and `is_trust_root`.
- `list_signed_records(kind, subject_key_id)` reads every `ReplicatedKind` through one call (capsule op `ListSignedRecords`). No schema change.

## [15.0.0] - 2026-07-11

- `infra:attest` in `roles` is accord-conferred: `check_infra_attest_role_admission` requires a strict majority of the live accord roster to co-scrub the record, at every key write path, refusing with `Error::InfraAttestRoleNotAccordConferred` (kind `infra_attest_role_not_accord_conferred`). `is_infra_attest(key_id)` resolves it; canonical and `infra:attest` share `verify_accord_family_coscrub`.
- **Breaking:** requires ciris-verify 9.0.0 (Python `ciris-verify>=9.0.0,<10`). Consumers that build `ScrubTarget` must supply its new `roles` field.

## [14.1.0] - 2026-07-11

- `FederationDirectory::list_signed_identity_occurrences_for(identity_key_id)` (capsule op, Python `list_signed_identity_occurrences_for_json`) returns signed-put occurrences byte-exact, so a replicator can re-publish them without re-signing; trusted-local rows are omitted.

## [14.0.0] - 2026-07-10

### Security

- `put_identity_occurrence` verifies a hybrid signature over the occurrence's `signed_envelope` (via `verify_transport_binding`) before writing, enforces transport/content key separation and the RNS destination hash, rejects a typed projection that differs from the envelope, and requires the signer to act for the identity. This closes a content-encryption key substitution by a replication peer.
- Occurrences are last-signed-wins on strictly newer `asserted_at`, and `resolve_encryption_keys` excludes revoked occurrences.

### Adoption

- **Breaking:** `SignedIdentityOccurrence` gains `attesting_key_id`, `signed_envelope` and `signature`; `IdentityOccurrence` gains `transport_binding`. The wire path rejects unsigned occurrences; engine-internal writes use `put_identity_occurrence_local`. Migration V102.
- Requires ciris-verify 8.12.0.

## [13.9.1] - 2026-07-10

- Fixed: V101 drops the `transport_destinations` foreign key to `federation_keys`, so advisory bindings for not-yet-rooted keys persist across restarts.

## [13.9.0] - 2026-07-10

- `TransportDestination.binding_provenance` (`BindingProvenance::{Rooted, Advisory}`, V100, default `rooted`) records trust provenance. Competing claims for one destination are stored side by side and listed by `list_transport_destinations_by_destination()`; consumers prefer `Rooted` (CC 3.3.6.2).

## [13.8.0] - 2026-07-10

- `TransportDestination.transport_x25519_pubkey_base64` (V099) persists the transport KEX key, and `list_all_transport_destinations()` (with capsule op) reloads every binding at boot, so replication can seal after a restart.

## [13.7.0] - 2026-07-10

- A canonical record re-scrubbed with a strictly newer signed `valid_from` supersedes the stored one in place (`ReplicatedKeyPlan::Supersede`, `ReplicatedKeyOutcome::Superseded`, `supersede_canonical_record`), so a canonical address can move without re-baking or rotating keys. Admission requires the same key id and pubkey, the `canonical` role, a newer envelope `valid_from`, and the accord quorum re-verified from the node's own state.
- Fixed: the genesis canonical seed no longer fails boot when the node already holds a different anchor-scrubbed record; it supersedes or skips instead.
- Includes the 13.6.2 changes.

## [13.6.2] - 2026-07-10

- Not tagged separately; ships in 13.7.0.
- `verify_coord` derives `N_REGIONS` and `QUORUM_WRITE_THRESHOLD` from `region::ALL`; the write quorum is a replication durability floor, not an authorization vote.

## [13.6.1] - 2026-07-10

- Fixed: the baked `canonical_seed.json` carried the read-API port 4243; it is re-baked with the re-scrubbed 2-of-3 record dialing the Reticulum transport port `108.61.242.236:4242`. Same key.

## [13.6.0] - 2026-07-09

- `PyEngine.canonical_bootstrap_hints()` returns the canonical servers' signed transport hints as JSON (`key_id`, `kind`, `destination`).

## [13.5.0] - 2026-07-09

- `lookup_identity_for_occurrence` is routed through the directory capsule (`DirectoryOp::LookupIdentityForOccurrence`) and logs its outcome.
- `TransportDestination.transport_ed25519_pubkey_base64` (V098) stores the transport-tier Ed25519 key needed to prime a peer that cannot announce.
- Internal: CI deduplicates same-commit runs.

## [13.4.3] - 2026-07-09

- Requires ciris-verify 8.10.1; the Rust toolchain is pinned to exactly 1.97.0.

## [13.4.2] - 2026-07-08

- Fixed: the canonical seed upgrades a node's own self-signed row via `adopt_scrub_upgrade` (now on `FederationDirectory`) instead of aborting boot; the co-scrub gate still applies.
- Requires ciris-verify 8.10.0, which carries the RUSTSEC-2026-0204 fix (crossbeam-epoch 0.9.20).

## [13.4.1] - 2026-07-08

- Fixed: the Python `Engine` constructor now seeds the accord family and canonical server like `Engine::with_signer`, through the shared `genesis::seed_family_and_canonical`.

## [13.4.0] - 2026-07-06

- The genesis seed bakes the 2-of-3 accord-co-scrubbed canonical server record, admitted through `check_canonical_role_admission`, so a fresh install trusts it with no ceremony.

## [13.3.1] - 2026-07-06

- `Engine::with_signer_no_genesis_seed`, behind the test-only `test-genesis-seam` feature, skips the genesis seed for downstream integration tests. Production always seeds.

## [13.3.0] - 2026-07-06

- First boot seeds the entrenched `humanity-accord` family row (quorum 2/3), so `lookup_family("humanity-accord")` resolves on a fresh node.
- A family is keyless: V097 drops the `family_key_id` foreign key, and `put_family` validates that every member is a registered key.
- Fixed: the single-owner admission gate also recognises CC owner bindings marked `delegation_purpose: "owner_binding"` (CC 3.2, CC 2.4.1.2).

## [13.2.0] - 2026-07-05

- `KeyRecord.additional_scrubs: Vec<ScrubSig>` (V096) carries extra accord scrubs, and canonical admission requires a strict majority of the live accord roster, each scrub verified via `verify_quorum_policy`. Canonical withdraw and supersede thresholds derive from the live roster.
- The Engine/FFI exposes single-owner binding: a `delegation_purpose` argument on `grant_delegation`/`steward_bind`, and `owner_of`/`owner_of_json` (CC 3.2).
- `detection:*` is a reserved prefix for `lenscore_detector` keys (CC 3.4.8).
- Requires ciris-verify 8.9.0.

### Adoption

- **Breaking:** the 1-of-N canonical genesis seed is removed; a fresh node starts with no canonical servers. A single-scrub `canonical` record is refused.

## [13.1.0] - 2026-07-05

- The genesis seed bakes an A1-conferred canonical server (`canonical_seed.json`), admitted through `check_canonical_role_admission`.
- Canonical withdraw and supersede: a quorum-verified tombstone (`canonical_role_withdrawal`, V095) that canonical admission consults, so withdrawal defeats re-add over anti-entropy. Authority is re-derived from the node's own verified accord participations. Engine/FFI `withdraw_canonical_role`, `supersede_canonical`, `list_canonical_withdrawals`; errors `CanonicalRoleWithdrawn`, `CanonicalWithdrawalAuthorityInvalid`.
- `TransportHint { kind, destination }`, `KeyRecord::transport_hints()` and `Engine::canonical_bootstrap_hints()` read reachability hints from the signed registration envelope.
- `trace_events` dedup is sharded by an FNV-1a `shard_key` across `TRACE_DEDUP_SHARD_COUNT` (64) subtrees to cut index contention (V094, with backfill); dedup semantics are unchanged.
- `evidence/cc_impl.tsv` publishes the CC implementation-evidence manifest.
- Requires ciris-verify 8.8.0.

## [13.0.1] - 2026-07-04

- `apply_replicated_key_record` is a `FederationDirectory` trait method (default: first-seen insert) and a capsule op `ApplyReplicatedKeyRecord`, so `dyn` and capsule consumers reach the upgrade-aware apply. No wire or schema change.

## [13.0.0] - 2026-07-04

- Subject-side consent revocations are accepted as non-durable transit local-tier rows when their bound-hybrid signature verifies (CC 5.3.2.2); a local-tier signature bypass in `put_attestation` is closed.
- `sweep_consent_decay_once` evicts fountain content on a 14-day/90-day consent-decay clock (CC 4.4.3.5.1).
- `KeyRecord.consent_role` with `set_consent_role` / `consent_role_json`, excluded from the record hash (CC 3.4.7.2, V092).
- `detection:*` dimensions are admitted only from `lenscore_detector` keys (CC 3.4.8); reserved-prefix admission uses set membership on `identity_type` (CC 3.4.7.1).
- An age-assurance witness can graduate another subject's band via `attested_key_id`; self-graduation is rejected (CC 3.4.11-13).
- The no-moderator federate gate covers every community-reference shape, with a `check_no_moderator_federate_json` probe (CC 4.5.4).
- `install_storage_budget_v1` (V093, anti-rollback) and cache-before-pinned capacity eviction (CC 6.1.5.2).
- `apply_replicated_key_record` lets an anchor-scrubbed record upgrade a stale self-signed row over replication.
- The `canonical` identity type is accord-conferred: admitted only on an anchor-scrub-signed record, else `canonical_role_not_accord_conferred`; `is_canonical` and `list_canonical_servers` resolve it (CC 3.4.7.1).

### Adoption

- **Breaking (Rust only):** `KeyRecord` literals must add `consent_role`; `check_local_tier_eligibility` and `check_consent_record_admission` return `LocalTierDisposition`; `LocalAttestationInput` gains optional scrub-signature fields; `federation::Error` gains `CommunityHasNoModerator`, `CanonicalRoleNotAccordConferred`, `AgeAssuranceSelfEmissionRejected`; `StorageContentionError` gains `RevisionRollback`; `EvictionCandidate` gains `media_type`. Wire/JSON unchanged.

## [12.6.0] - 2026-07-04

- A node has exactly one owner (CC 1.13.3.3, CC 3.2): `check_single_node_owner_admission` refuses a second distinct owner binding (`delegates_to` with dimension `ownership:responsible_party:node:v1`) with `Error::NodeAlreadyOwned`; a same-owner refresh is idempotent and ownership transfers after withdrawal or lapse.
- `owner_of(node)` returns the single owner, or `Error::AmbiguousNodeOwner` so consumers fail closed.

## [12.5.0] - 2026-07-04

- Four-band age (`AgeBandFine`, `age_band_fine()`, `Engine.age_band_fine_json`) alongside the binary `AgeBand`.
- Capacity assurance (`capacity_assurance:{level}:{domain}:{band}:v1`, witness-only) with `capacity_state()` and `Engine.capacity_state_json` (CC 3.4.11-13).
- `check_adult_incapacity_binding` admits steward binding of an adult only under a live incapacitated capacity attestation from an independent attester, within attested domains, never over protected domains, with a `binding_legitimacy_source` and a `valid_until` of at most `T2_REVIEW_CADENCE_DAYS` (90). A lapsed binding returns the adult to self-sovereignty.
- `check_no_moderator_federate_admission` / `_apply` refuse to federate a community with no live moderator (`Error::CommunityHasNoModerator`, CC 4.5.4). The memory backend implements `list_consent_revocations`.
- A storage-budget pin never prevents revocation hard-delete (CC 6.1.5.2).

## [12.4.0] - 2026-07-04

- Python `Engine.build_storage_budget_v1`, `build_corpus_want_v1`, `verify_storage_budget_v1`, `verify_corpus_want_v1`, `storage_budget_supersedes` and `corpus_want_admits` wrap ciris-verify's signed storage-contention shapes (CC 6.1.5.2); they are verified at ingest, not stored.
- Fixed: a panic in the executor capsule's C-ABI spawn is contained instead of aborting the host.
- Requires ciris-verify 8.7.0.

## [12.3.0] - 2026-07-03

- Fixed: the Python engine caches its directory, outbound-queue, signer and executor capsules, closing a use-after-free crash in consumers. `CIRIS_PERSIST_TRACE` enables boundary tracing.
- Aggregation tiers carry a signed effective source count `n_eff` (v2 preimage); admission rejects a dominated fold below `MIN_DOMINANCE_RATIO` (0.5) with `aggregation_meta_dominated`, and version-1 tiers fail closed.
- Removed the unused vendored `openssl` and direct `bytes` dependencies.
- Requires ciris-verify 8.6.0.

### Security

- RUSTSEC-2026-0118 (hickory-proto NSEC3) is ignored: persist does not use DNSSEC validation and no patched version exists.

## [12.2.0] - 2026-07-03

- `Engine::adopt_scrub_upgrade(record)` (and Python) upgrades a node's self-signed own-key row in place to an accord-holder-scrubbed record after verifying the scrub. It refuses a pubkey change, a downgrade or re-anchor, and a missing row; `AdoptScrubOutcome::{Upgraded, AlreadyAdopted}`.

## [12.1.0] - 2026-07-03

- `FountainHeldMeta` gains `content_bytes` (bytes actually held) and `cohort_scope` (from the signed envelope; `fountain::cohort_scope_from_envelope`). No migration.

## [12.0.2] - 2026-07-03

- First boot seeds the three signed HUMANITY_ACCORD holder records (A1/B1/C1) as the rooting anchor (`seed_genesis_accord_holders`, `verify_anchor_seeded`); a node that cannot seed fails with `EngineError::GenesisSeed`.

## [12.0.1] - 2026-07-02

- Requires ciris-verify 8.5.0. No persist code change.

## [12.0.0] - 2026-07-02

### Security

- `root_binding` requires the chain terminus to be a pinned HUMANITY_ACCORD holder key, else `RootingRejection::TerminusNotInAnchor` (kind `rooting_terminus_not_in_anchor`); `accord_holder` termini qualify alongside `steward`.
- Fixed: rooting verified scrub signatures over the content hash instead of the canonical `registration_envelope` the producer signs; it now verifies over the canonical envelope and checks its hash.

### Adoption

- **Breaking:** `RootingRejection` gains `TerminusNotInAnchor`; `ProvenanceLink` gains `registration_envelope`; new `root_binding_anchored(dir, key_id, pubkey, anchor)`; `root_binding` enforces the accord anchor.
- Requires ciris-verify 8.4.0.

## [11.9.1] - 2026-07-02

- Fixed: sqlite-only builds (including mobile) no longer pull `openssl` or `tokio-postgres`; each backend feature enables its own refinery backend.

## [11.9.0] - 2026-07-01

- New `wire_vocabulary` module: `TRACE_BATCH_KIND = 0x0005_0001` (payload is canonical `schema::BatchEnvelope` JSON), `trace_batch_payload_bytes`, `PERSIST_KIND_RANGE`, `is_persist_kind()` and the pinned `WIRE_VOCABULARY_HASH`; `WIRE_VOCABULARY_KINDS.md` documents persist's kind range. DSAR stays Tier-1.

## [11.8.2] - 2026-07-01

- `DirectoryOp` gains `AddPeerRecord`, `RemovePeerRecord`, `UpdatePeerAlias`, `UpdatePeerTrust`, `UpdatePeerNotes` and `UpdatePeerPolicy`, so the ops proxy covers every directory method a cohabiting edge calls.

## [11.8.1] - 2026-07-01

- `ffi::directory_capsule::build_ops_directory` wraps a received directory capsule and executor capsule into a `Result<Arc<dyn FederationDirectory>, Error>` proxy; methods without an op return `Error::Unsupported` (kind `federation_ops_proxy_unsupported`), and a skewed ABI version is refused.

## [11.8.0] - 2026-07-01

- New cargo feature `pyo3-sqlite` builds the same Python FFI without postgres (and so without openssl); a `postgresql://` DSN is rejected with `ValueError` in that build. The `pyo3` feature and published wheel are unchanged.

## [11.7.0] - 2026-07-01

- `outbound_queue_ops_capsule` (`ciris_persist::outbound_queue_ops_v1`) and `signer_ops_capsule` (`ciris_persist::signer_ops_v1`) dispatch serialized ops inside persist's library, so a consumer built against another persist version cannot misdispatch a queue call or sign with the wrong key or algorithm. Consumers must check `OUTBOUND_QUEUE_ABI_VERSION` / `SIGNER_ABI_VERSION`.
- The raw `outbound_queue_capsule` and `keyring_signer_capsule` are deprecated.

## [11.6.1] - 2026-07-01

- Composite capsule ops `VerifyHybridViaDirectory` (hybrid verification runs inside persist; result `HybridVerify`) and `BuildDelegationGraph` complete the ABI-stable directory surface. `HybridPolicy` and `VerifyOutcome` are serde types.

## [11.6.0] - 2026-07-01

- `PyEngine::directory_ops_capsule` (`ciris_persist::directory_ops_v1`) exposes the directory as a C-ABI serialized-op dispatcher (`DirectoryOp` / `DirectoryOpResult`, `DIRECTORY_ABI_VERSION = 1`) that runs inside persist's library, fixing cross-library vtable misdispatch.
- `federation_directory_capsule` is deprecated; consumers must move to `directory_ops_capsule`.

## [11.5.0] - 2026-06-27

- Fixed: `age_self_declared:level:*` is refused on the `attestation_type` path too (CC 3.4.11).
- `age_band(directory, key) -> AgeBand { Minor, Adult, Unknown }` (Python `Engine.age_band_json`): witness `age_assurance:*` outranks self-declaration, and a self-declared adult is ignored.
- `check_user_target_steward_binding_admission` admits a `delegates_to` targeting a user only as guardianship of a proven minor by a proven adult, else `Error::UserTargetStewardBindingForbidden` (CC 3.2). A proven minor is steward-bound only through a live adult steward edge.

## [11.4.0] - 2026-06-27

- `affiliations` is the fourth rostered `cohort_scope` (`Cohort::Affiliations`), sharing community storage, membership lifecycle and CommunityDek epochs; adds `supersede_affiliations` / `supersede_affiliations_with_quorum` (CC 4.4.3.2.8).
- Python `cohort_scope_crypto_tier(cohort_scope, cohort_subkind=None)` returns the crypto tier name.

## [11.3.0] - 2026-06-27

- Dimensions `age_self_declared:level` and `age_self_declared:level:*` are refused with `self_declared_level_reserved` (CC 3.4.11).

## [11.2.0] - 2026-06-27

- Occurrences of one identity may share a derived content-encryption pubkey, and `rekey_for_newcomers` wraps the DEK once per distinct pubkey pair.
- Requires ciris-verify 8.3.0.

## [11.1.0] - 2026-06-26

- Accord live-quorum storage (V091, `accord_quorum` module, 12 `FederationDirectory` methods, all backends): `accord_proposal`, `accord_participation` (verified before write, deduplicated by pinned pubkey, server-stamped arrival), immutable `accord_decision`, `accord_active_halt` and `accord_issued_nonce`. Recovery supersede is not supported.
- Requires ciris-verify 8.2.0.

## [11.0.1] - 2026-06-26

- Requires ciris-verify 8.1.0. No API change.

## [11.0.0] - 2026-06-26

- `Engine::nodes_stewarded_by` (Python `nodes_stewarded_by_json`) lists the nodes a user stewards, the inverse of `steward_bindings_of`.
- **Breaking:** "owner" is renamed to "steward" across the steward-binding surface (CC 3.2), with no aliases: `owner_bind` is now `steward_bind`; `owner_bindings_of[_json]` is `steward_bindings_of[_json]`; `owner_binding_chain[_json]` is `steward_binding_chain[_json]`; `is_owner_bound[_json]` is `is_steward_bound[_json]`; `Error::UnownedCommunityMember` (kind `federation_unowned_community_member`) is `UnstewardedCommunityMember` (kind `federation_unstewarded_community_member`). Lease and data-recipient "owner" fields are unchanged.

## [10.7.0] - 2026-06-26

- **Breaking:** requires ciris-verify 8.0.0 (Python `ciris-verify>=8.0.0,<9`). The keyring's `tpm` feature no longer exists (TPM is a runtime plugin by default), and `libtss2-dev` is no longer a build dependency. No persist code change.

## [10.6.0] - 2026-06-26

- Python `Engine.local_derived_key_id()` returns the registered, verifiable federation key id; `local_key_id()` is the bare keystore alias.
- Requires ciris-verify 7.6.0.

## [10.5.0] - 2026-06-25

- Fixed: `emit_attestation` and `emit_attestation_self` reject `subject_key_ids` elements that are empty or contain uppercase (`federation::validate_subject_key_ids`, CC 2.6.3).

## [10.4.0] - 2026-06-25

- Python `Engine.put_community_json(payload_json)` creates a community, symmetric with `put_family_json`.

## [10.3.0] - 2026-06-25

- Fixed: `admission::check_reserved_prefix_admission` enforces reserved `attestation_type` prefixes at `put_attestation` on all backends: `accord:*` only from `accord_holder`, `system:*` and other substrate self-report prefixes per the rule table, `hard_case:*` only from `substrate_persist`, and `capacity:*` never self-emitted (`Error::CapacitySelfEmissionRejected`) (CC 3.4.1, 3.4.3, 3.4.5).

## [10.2.2] - 2026-06-25

- Requires ciris-verify 7.5.0. No persist code change.

## [10.2.1] - 2026-06-25

- Fixed: postgres `audit_log.action_type` accepts `consent_event` and `wisdom_based_deferral` (V090; no-op on sqlite).

## [10.2.0] - 2026-06-25

- Python `Engine.audit_next_chain_position(tenant_id)` (feature `cirisaudit`) returns the next `sequence_number` and `prev_hash` for building a chained audit entry.

## [10.1.2] - 2026-06-24

- Requires ciris-verify 7.4.0. No persist code change.

## [10.1.1] - 2026-06-24

- Fixed: `Engine::register_self_federation_key` stores the ML-DSA-65 pubkey and a hybrid self-signature when a PQC identity is configured, so the node's federation-tier emissions (including eviction `withdraws`) verify.

## [10.1.0] - 2026-06-24

- `federation::register::validate_registration_pubkey` refuses any `pubkey_ed25519_base64` that is not 32 bytes, at every `put_public_key` and in `verify_key_registration`.
- Fixed: `receive_and_persist` stamps the derived federation key id as `scrub_key_id`, and `Engine::local_derived_key_id` errors on a non-Ed25519 signer.

## [10.0.2] - 2026-06-24

- Fixed: the Python engine uses its Ed25519 local signer as the federation identity when the platform signer is not Ed25519, so a P-256 key is never registered as an Ed25519 pubkey.

## [10.0.1] - 2026-06-24

- Fixed: `Engine::register_self_federation_key` registers the engine's composed-signer identity under its derived key id, so `put_blob_signing` and eviction `withdraws` resolve their key reference. Blob emission errors include the underlying cause.
- **Breaking:** `register_self_federation_key` returns the derived key id (`<label>-<fingerprint>`), not the bare alias; use it as `attesting_key_id`.

## [10.0.0] - 2026-06-23

- `list_held_fountain_content`, `evict_fountain_content_to_tier` and `evict_fountain_content_hard_delete` are required `FederationDirectory` methods, so fountain consumers can work against `Arc<dyn FederationDirectory>`.
- Python `put_scope_blob(...)` / `get_scope_blob(record_id, symbol_index)` expose scope blobs.
- `reachable_under_scope_with_reasons` (free function, Engine, FFI) returns a typed `ReachabilityVerdict` (`Reachable`, `RetractedAtRoot`, `MissingScope`, `SignerUnreached`, `SubstrateUnavailable`, `NoTrustRoots`).
- `ceg_produce_canonicalize` is re-exported through `crate::verify` and `crate::prelude`.
- **Breaking:** external `impl FederationDirectory` must add the three fountain methods.

## [9.11.0] - 2026-06-23

- **Breaking:** requires CIRISVerify 7.x (all six verify crates re-pinned to 7.2.0; wheel `Requires-Dist` is `ciris-verify>=7.0.0,<8`).
- The `accord_holder` hardware-attestation gate admits FIPS YubiKey PIV holders: `platform_to_hardware_type` maps `ExternalSecureElement` to `HardwareType::ExternalSecureElement`.

## [9.10.2] - 2026-06-22

- Re-pins CIRISVerify 6.13.0 (real-hardware YubiKey PKCS#11 provisioning fixes); no change to the APIs persist consumes.

## [9.10.1] - 2026-06-22

- Re-pins CIRISVerify 6.12.0 (`ciris-keyring`'s `pkcs11` backend builds on all targets).

## [9.10.0] - 2026-06-21

- `Backend::list_held_fountain_content(publisher_key_id)` / `Engine::list_held_fountain_content` (Python `list_held_fountain_content`) lists the fountain-coded content held for a publisher, with each item's current symbol count, so a publisher can watch its content fade without fetching symbols.

## [9.9.1] - 2026-06-21

- Re-pins CIRISVerify 6.11.0 (the `accord:lifecycle:active` reactivation scope and the pinned HUMANITY_ACCORD genesis recognition root).

## [9.9.0] - 2026-06-21

- `Engine::rekey_community_member_revoke` records a community membership revocation and bumps the community DEK epoch, so later content is sealed to the remaining members only (CC 4.4.3.2.2).
- Cohort `add_member` / `revoke_member` (and so `swap_member`) emit `family_membership_change` / `community_membership_change` hard-case events, idempotent on the event id.

## [9.8.0] - 2026-06-21

- `FederationDirectory::verify_membership_quorum` composes CIRISVerify 6.9.0's `verify_membership_change`: besides the M-of-N count it now refuses a roster that seats one human under two key ids and a change whose `supersedes.prior_member_key_ids` does not match the live roster (anti-replay).
- `FederationDirectory::build_membership_change_envelope` builds the canonical membership-change payload.

## [9.7.1] - 2026-06-21

- Re-pins CIRISVerify 6.9.0 (role-agnostic `build_membership_change` / `verify_membership_change`).

## [9.7.0] - 2026-06-21

- A membership change to a `quorum:M/N` family or community must carry at least M valid hybrid member cosignatures: `FederationDirectory::verify_membership_quorum`, and `supersede_family_with_quorum` / `supersede_community_with_quorum`, which verify against the prior group and record the change envelope and signatures with the superseded version.

## [9.6.0] - 2026-06-21

- Rostered groups can be superseded and versioned: migration `V089` adds a `version` column to `federation_families` / `federation_communities` (outside `persist_row_hash`) and a version-history table; `supersede_family` / `supersede_community` change the threshold or re-baseline the roster in one transaction, and `list_group_versions` reads the history.

## [9.5.0] - 2026-06-21

- New `federation::cohort` module (`Cohort` = `self` / `family` / `community`, `RosterMember`, `GroupRef`, `RevokeSpec`) and seven default `FederationDirectory` methods that treat the three as one rostered-group surface, with parity across Postgres, SQLite and memory.

## [9.4.2] - 2026-06-21

- Re-pins CIRISVerify 6.8.0 (growable M-of-N accord family genesis).

## [9.4.1] - 2026-06-20

- Re-pins CIRISVerify 6.7.1 (accord-holder custody attestation module).

## [9.4.0] - 2026-06-20

- `Engine::emit_attestation_self` (Python `emit_attestation_self`) emits a federation-tier row about the node itself with its configured signer, so hardware-signed engines can emit.
- `emit_attestation` accepts weighted scores.

## [9.3.1] - 2026-06-20

- Re-pins CIRISVerify 6.6.1; no change to the APIs persist consumes.

## [9.3.0] - 2026-06-20

- `Engine::local_derived_key_id()`, `LocalSigner::derived_key_id()` and `LocalSigner::ed25519_public_key_bytes()` resolve a node's derived wire key id (`<label>-<fp>`), fixing writes that referenced the keystore alias instead of the `federation_keys` row.
- `emit_attestation` signs and stores a typed attestation; graph readers and enumerators are exposed over FFI, with typed `delegates_to` and moderation emit helpers.

## [9.2.2] - 2026-06-20

- Re-pins CIRISVerify 6.6.0; no change to the APIs persist consumes.

## [9.2.1] - 2026-06-19

- Re-pins CIRISVerify 6.5.0; no change to the APIs persist consumes.

## [9.2.0] - 2026-06-19

- `EncryptedKVStore` trait and `XChaChaKvStore` (feature `encrypted-kv`): an encrypted local key/value store over the bundled SQLite, with XChaCha20-Poly1305 values and HMAC-SHA3-256-blinded keys and namespaces. It is app-layer AEAD, not SQLCipher.

## [9.1.0] - 2026-06-19

- `BlobStorage::put_scope_blob`, a read path and LRU eviction store anonymous-tier scope-privacy ciphertext (CC 1.13.3); persist stores opaque bytes only, with no trust lookup or admission gate.
- Re-pins CIRISVerify 6.3.0.

## [9.0.3] - 2026-06-19

- Fixes the wheel's `Requires-Dist` to `ciris-verify>=6,<7`, matching the Cargo pin.

## [9.0.2] - 2026-06-18

- Re-pins CIRISVerify 6.2.0.

## [9.0.1] - 2026-06-18

- Re-pins CIRISVerify 6.1.1.

## [9.0.0] - 2026-06-18

- **Breaking:** federation-tier ingest requires a verified hybrid signature (CC 5.3.2.4.3) through `federation::verify_federation_tier_ingest`; requires CIRISVerify 6.0.0.
- Adds `identity_type::NODE` and the `infra:*` / `agency:*` delegation scopes (CC 3.4.7.1), the community DEK cascade with rotation on removal (CC 4.4.3.2.1, 4.4.3.2.2), and an owner-binding precondition on community membership.
- Security fixes from an adversarial review.

## [8.8.0] - 2026-06-17

- `Engine::register_federation_key(SignedKeyRecord)` is the single public admission gate for a peer's key (hybrid-verified before any store), and `Engine::deregister_federation_key(SignedRevocation)` removes it when consent is withdrawn.

## [8.7.2] - 2026-06-17

- The subject half of moderation authority is taken from signed content provenance, `subject_of(content_sha256)`, not from subject ids declared in the takedown payload; a malformed hash binds nothing.

## [8.7.1] - 2026-06-17

- Moderation, takedown and reconsideration rows are admitted only if the signer holds the duty itself or by a delegation chain from an owner-bound duty holder; the `on_behalf_of` field and its absent-means-self admit path are removed.

## [8.7.0] - 2026-06-17

- Admission enforces the `moderate` / `takedown` / `review` delegated-duty scopes through a scope-parameterized delegation walk (`delegation_scope_grants`, `check_delegated_duty_admission`).

## [8.6.0] - 2026-06-16

- Re-pins CIRISVerify 5.11.0 and handles its `EjectAggregatedTierOnly { tier }` verdict as `EjectionAction::EjectAggregatedTierOnly(u32)`, shedding one aggregation tier.

## [8.5.0] - 2026-06-16

- `ffi::pyo3::register(py, m)` registers persist's full Python surface into another crate's module; the standalone `ciris_persist` module uses it too.

## [8.4.0] - 2026-06-16

- `put_aggregated_tier` verifies `aggregation_meta` with the bound-hybrid gate before storing it; requires CIRISVerify 5.10.0.

## [8.3.0] - 2026-06-16

- Migration `V086` adds `content_aggregation`, and `put_aggregated_tier` stores an aggregate of fountain content in one transaction through the existing fountain admission gate.

## [8.2.0] - 2026-06-16

- Migration `V085` adds `wholeness_witness_corpus`, a verify-before-persist WholenessWitness store, and routes witness divergence to quorum handling.
- Fountain retention decisions are wired to the eviction path; requires CIRISVerify 5.9.0.

## [8.1.0] - 2026-06-16

- `evict_fountain_content_hard_delete(content_id, corpus_kind)` deletes every symbol of withdrawn or consent-revoked content, never consulting `retention_priority`; the manifest is kept.
- Re-pins CIRISVerify 5.8.0.

## [8.0.0] - 2026-06-16

- Fountain-coded content primitive: migration `V084` adds `content_manifest` (a signed, always-retained manifest) and its symbol table; persist stores, evicts to a tier and reads symbols, while encoding stays with the consumer. Additive, cut as a major.

## [7.2.0] - 2026-06-15

- **Breaking:** under `VerifyMode::Full`, ingest verifies the per-trace envelope signature as Ed25519 + ML-DSA-65 (`verify_trace_hybrid`, strict); migration `V083` adds nullable `signature_ml_dsa_65`, `pubkey_ml_dsa_65`, `pqc_key_id` to `trace_events`.

## [7.1.0] - 2026-06-15

- `Engine::with_hardware_signer_hybrid` signs hybrid (Ed25519 + ML-DSA-65) while the Ed25519 key stays sealed in the TPM or secure enclave.
- `local_identity_aggregate` works for a hardware-signed engine.

## [7.0.0] - 2026-06-15

- **Breaking:** removed the unimplemented `Backend` stubs `append_audit_entry`, `record_correlation`, `upsert_task`, `try_claim_shared_task`, `add_graph_node`.
- TimescaleDB is removed; the scoring rollup works the same on plain Postgres and SQLite.
- Adds a GDPR Art. 17 trace-erasure primitive.

## [6.8.2] - 2026-06-14

- Re-pins CIRISVerify 5.6.0 (security-audit remediation release).

## [6.8.1] - 2026-06-14

- Fixes the no-backend build under `-D warnings`.

## [6.8.0] - 2026-06-14

- Scoring-factor rollup (migration `V079`) and a streaming aggregate for `aggregate_scoring_factors_batch`.
- Disk pressure: an operator cache-size knob and proactive pressure handling.

## [6.7.2] - 2026-06-14

- Re-pins CIRISVerify 5.4.0.

## [6.7.1] - 2026-06-14

- `build_delegation_graph` reads array-shaped delegation `scope`, so self-at-login delegations appear in the graph.

## [6.7.0] - 2026-06-14

- Membership removal emits the membership-change hard-case event; a `consent_record` admission gate admits consent rows; no migration.
- Re-pins CIRISVerify 5.3.1.

## [6.6.1] - 2026-06-14

- Re-pins CIRISVerify 5.3.0.

## [6.6.0] - 2026-06-14

- `Engine::with_hardware_signer(signer, dsn)` builds an engine whose federation signing key stays in TPM, Secure Enclave or StrongBox.

## [6.5.0] - 2026-06-13

- Self-at-login substrate: one `Engine` flow that partners an app and an agent as two occurrences of one identity sharing a Self DEK, with delegation at login.

## [6.4.0] - 2026-06-13

- The `withdraws` admission gate enforces subject authority, so a subject can withdraw a row about them.

## [6.3.0] - 2026-06-13

- `Engine::list_attestations` and `Engine::list_takedowns_for` (with `TakedownFilter`) expose federation reads for multimedia detectors.

## [6.2.0] - 2026-06-13

- Adding a device or family member re-wraps existing at-rest content keys to the newcomer (`rekey_self_occurrence_add`, `rekey_family_member_add`); `add_family_member` grows a family roster.

## [6.1.0] - 2026-06-13

- Python `Engine.set_retention` / `get_retention` / `list_retention` / `run_retention`, with JSON shapes that keep u64 byte values exact.
- An injection-gate rejection is a permanent error, not retryable.

## [6.0.1] - 2026-06-13

- **Breaking:** pyo3 0.28 to 0.29; MSRV 1.83. Clears RUSTSEC-2026-0176 and RUSTSEC-2026-0177.

## [5.9.0] - 2026-06-13

- Pressure-gated retention: `set_retention` / `get_retention` / `list_retention` / `run_retention` and migration `V076` `retention_policies`; rows younger than `min_keep_secs` are never deleted, and the sweep runs only above the pressure trigger.
- Re-pins CIRISVerify 5.2.0.

## [5.8.0] - 2026-06-13

- `FederationDirectory::run_consent_sla_watch` emits hard-case signals when a producer keeps using content after a subject revoked consent; `list_consent_revocations(since)` lists revocations.

## [5.7.0] - 2026-06-13

- Migration `V075` `hard_case_events` with `record_hard_case` / `list_hard_case_events`, and `FederationDirectory::resolve_consent_state`, which returns a subject's effective consent stance (latest unexpired `consent:state:*`).

## [5.6.0] - 2026-06-12

- `SharedInstanceLease`: cross-process leader election (`try_acquire_shared_instance`, `heartbeat_shared_instance`, `lookup_shared_instance_lease`, `release_shared_instance_lease`) so one worker owns the shared network sockets.

## [5.5.5] - 2026-06-12

- Re-pins CIRISVerify 5.1.3.
- Raises the Postgres stack floors for RUSTSEC-2026-0178, RUSTSEC-2026-0179 and RUSTSEC-2026-0180.

## [5.5.4] - 2026-06-12

- Traces carrying a deferral component no longer fail to seal: adds `ComponentType::DeferralRouted`, and `ComponentType::Unknown` takes unknown variants.
- Adds a Windows wheel.

## [5.5.3] - 2026-06-12

- `PostgresBackend` retries a failed connection acquisition up to four times with short backoff.

## [5.5.2] - 2026-06-11

- cargo-deny ignores RUSTSEC-2026-0177 (pyo3 `new_closure`, an API persist does not use).
- Builds on Windows (`shutdown_signal` and one other Unix-only site are cfg-split).

## [5.5.0] - 2026-06-11

- `Engine::local_identity_aggregate` accepts caller-supplied transport pubkeys (`transport_x25519_b64`, `transport_ed25519_b64`, both or neither) and refuses a transport x25519 equal to the content-KEM key.

## [5.4.0] - 2026-06-11

- `federation::identity_aggregate::LocalIdentityAggregate` (version 1) returns the node's signing, content-KEM and transport keys in one call.

## [5.3.0] - 2026-06-11

- `aggregate_scoring_factors_batch` is cached (LRU + TTL); `ScoringFactorAggregate` gains `evaluated_at_unix_ms` and `cache_hit`.

## [5.2.0] - 2026-06-10

- Migration `V072`: `put_partner_record` keeps the steward signature set and threshold, so a partner record can be re-emitted byte-identically.

## [5.1.1] - 2026-06-10

- CI-only fix; the library is identical to 5.1.0.

## [5.1.0] - 2026-06-10

- Migration `V071` adds organizations, org memberships and partner records with `put_organization` / `put_org_membership` / `put_partner_record`, each checking clock skew, signature and quorum before admission.

## [5.0.0] - 2026-06-10

- The agent-facing local-tier attestation surface is complete: adds Python `attestation_upsert_local_many` / `attestation_insert_local_many` for batched local writes.

## [4.15.0] - 2026-06-09

- **Breaking:** signing canonicalization switches to RFC 8785 JCS; verification uses JCS for signed trace schema version 3.0.0 and later.

## [4.14.0] - 2026-06-09

- At-rest encryption for `self` / `family` content: a per-write AES-256-GCM DEK wrapped to each recipient as a key grant; migration `V070` adds `federation_blob_key_grants` and `federation_content_master`.

## [4.13.0] - 2026-06-10

- Migration `V069` adds nullable `pubkey_x25519_base64` and `pubkey_ml_kem_768_base64` to `federation_identity_occurrences`, so content keys can be wrapped to recipients.

## [4.12.1] - 2026-06-10

- The cdylib embeds `CIRIS_PERSIST_BUILD_VERSION` (`"ciris-persist <version>"`), which survives stripping.

## [4.12.0] - 2026-06-10

- `CryptoTier` classifies `cohort_scope` into `InvisibleEncrypted`, `CommunityDek` or plaintext tiers for at-rest encryption.

## [4.11.0] - 2026-06-09

- Geographic communities: `put_community` checks every member's location proof against the community's H3 cell; adds `communities_containing`.

## [4.10.0] - 2026-06-09

- Migration `V068` adds `federation_location_proofs`; location claims are limited to H3 resolution 7 or coarser.

## [4.9.0] - 2026-06-09

- Python `Engine.attestation_promote(attestation_id)` promotes a local-tier row to federation tier.

## [4.8.0] - 2026-06-09

- Migration `V067` adds append-only revocation tables for identity occurrences, family memberships and community memberships; a revoked member loses read access.

## [4.7.0] - 2026-06-09

- `register_public_key` returns `{status, key_id, existing_key_fingerprint?}` with status `registered`, `already_registered` or `rotation_collision`; a same-key-id, different-pubkey registration is reported instead of silently ignored.

## [4.6.1] - 2026-06-09

- Re-pins CIRISVerify 5.0.0.

## [4.6.0] - 2026-06-09

- `JcsCanonicalizer` (RFC 8785) and a signed-epoch version gate; `Engine::attestation_promote`.
- Fixes a Postgres UUID serialization bug on the deferred-PQC completion path.

## [4.5.0] - 2026-06-09

- `AttestationFilter` gains query fields, including prefix-matched `dimension_prefixes`.

## [4.4.0] - 2026-06-08

- Local-tier attestation writes and a tier-aware read gate on `federation_attestations`; requires CIRISVerify 4.11.0.

## [4.3.0] - 2026-06-07

- Streaming epoch-DEK `key_grant` cascade with `wrap_algorithm: v2` (PQC); v1 grants are refused at ingest. Requires CIRISVerify 4.10.0.

## [4.2.0] - 2026-06-07

- Streaming: `put_delivery_receipt` records hybrid-signed delivery receipts.

## [4.1.0] - 2026-06-06

- Streaming substrate (streams, epochs, chunks); requires CIRISVerify 4.8.1.

## [4.0.1] - 2026-06-06

- Fixes the pyo3 build with no backend feature.

## [4.0.0] - 2026-06-05

- **Breaking:** the Data Access Surface: a scope-aware read/write API where each row carries its `cohort_scope` and target, with write-side admission and migration `V060`. No aliases for the old API.

## [3.14.3] - 2026-06-05

- Internal: Postgres merkle-store test fixture fix.

## [3.14.2] - 2026-06-05

- Internal: SQLite merkle-store test fixture fix.

## [3.14.1] - 2026-06-05

- Internal: clippy fixes after the `parking_lot::Mutex` switch.

## [3.14.0] - 2026-06-04

- The SQLite backend runs synchronously inline (no `spawn_blocking`, `parking_lot::Mutex<Connection>`), fixing failures when persist is driven through the executor capsule.

## [3.13.0] - 2026-06-04

- **Breaking:** `executor_capsule`, an ABI-stable C vtable, replaces `runtime_handle_capsule`.

## [3.12.2] - 2026-06-04

- Adds the `debug-tools` feature (off by default) and a migration-timing log.

## [3.12.1] - 2026-06-04

- Fixes the Postgres `V059` partial index, which used `NOW()` and was rejected.

## [3.12.0] - 2026-06-04

- Migration `V059`: identity occurrence (devices and agents that are the same identity) and family tables.

## [3.11.0] - 2026-06-04

- Migration `V058`: per-revocation propagation observation and a deterministic three-tier quorum-write merge with anti-rollback admission.

## [3.10.0] - 2026-06-03

- Re-pins CIRISVerify 4.8.0; no API change.

## [3.9.3] - 2026-06-01

- `FederationKeyFilter.cohort_scope` filters `list_federation_keys` by peer cohort.

## [3.9.2] - 2026-06-01

- `self` / `family` content never emits a `holds_bytes` attestation (`cohort_scope::suppresses_holds_bytes`).

## [3.9.1] - 2026-06-01

- `admission::check_cohort_scope` refuses a `cohort_scope` outside `{self, family, community, affiliations, species, biosphere, federation}`.

## [3.9.0] - 2026-05-31

- Migration `V056`: `federation_attestations.cohort_scope` (default `federation`) plus consent-record, canonical-binding and SLA-watcher tables.

## [3.8.0] - 2026-05-31

- Re-pins CIRISVerify 4.7.1 and exposes five verify surfaces on the Python `Engine`.

## [3.7.0] - 2026-05-31

- Migration `V055`: `subject_key_ids` and `withdraws_admission_rule` on `federation_attestations`.

## [3.6.9] - 2026-05-30

- Re-pins CIRISVerify 4.4.3 and adds a macOS check that the wheel does not bundle libsqlite3.

## [3.6.8] - 2026-05-30

- Every signing Python method prefers the in-memory local signer, fixing `evict_actor_json` on locked-keychain hosts.

## [3.6.7] - 2026-05-30

- CI-only re-roll of 3.6.6; functionally identical to 3.6.5.

## [3.6.6] - 2026-05-30

- This version did not reach PyPI; use 3.6.7.
- CI-only: restores the build-manifest gate for the M-of-N steward key.

## [3.6.5] - 2026-05-30

- Python `put_blob_signing` uses the in-memory local signer, removing the per-call keyring signing cost.

## [3.6.4] - 2026-05-30

- `list_holders` again returns locally held blobs regardless of TTL.

## [3.6.3] - 2026-05-29

- Ships the 3.6.2 wheel fix; auditwheel picks the manylinux tag itself.

## [3.6.2] - 2026-05-29

- This version did not reach PyPI; use 3.6.3.
- The Linux wheel excludes `libsqlite3.so.0`, fixing a crash when loaded beside another wheel; hosts must provide libsqlite3.

## [3.6.1] - 2026-05-30

- Ships the 3.5.4 and 3.6.0 changes, with the wheel check accepting the bundled libsqlite3 on macOS.

## [3.6.0] - 2026-05-30

- This version did not reach PyPI; use 3.6.1.
- Migration `V054`: two new `subject_kind` values, a `LegalBasis` split, three `NodeCoreService` queries, a perceptual-hash hook at `put_blob_signing`, a takedown handler with `MultimediaConfig`, `retire_key_grants`, `lookup_trusted_publisher_chain`, reserved dimension prefixes and five `external_content` sub-kinds.

## [3.5.4] - 2026-05-30

- Requires CIRISVerify 4.4.2 (`ciris-verify>=4.4.2,<5`); carries the 3.5.3 fixes.

## [3.5.3] - 2026-05-30

- This version did not reach PyPI; use 3.5.4.

## [3.5.2] - 2026-05-29

- Fixes a crash when persist and another wheel each bundled libsqlite3, adds `list_local_holders`, and fixes a schema-wipe race at concurrent boot.

## [3.5.1] - 2026-05-29

- Withdrawn: never reached PyPI; use 3.5.2.

## [3.5.0] - 2026-05-29

- `list_held_by` and `evict_actor` list and evict a given actor's data; opt-in canonical-form rejection validators.

## [3.4.3] - 2026-05-29

- Python type stubs cover the blob, attestation, canonicalize and `verify_hybrid` methods.

## [3.4.2] - 2026-05-29

- Re-pins CIRISVerify 4.2.0.

## [3.4.1] - 2026-05-29

- `FederationDirectory::peer_metadata_for` reads the peer policy row.

## [3.4.0] - 2026-05-29

- Replication policy: a `TrustScoring` trait, an `AdmissionGate` on blob writes, migration `V053` (`last_accessed_at`, `access_count`), an `EvictionSweeper` ranked by popularity times freshness that emits signed `withdraws`, and `ReplicationConfig`.

## [3.3.1] - 2026-05-29

- Internal: benchmark calibration.

## [3.3.0] - 2026-05-29

- `BlobStorage::put_blob_signing` (with `Engine` and Python mirrors) stores a blob and signs its `holds_bytes` envelope in one call, using persist's own canonicalizer so callers cannot sign with a mismatched one.

## [3.2.0] - 2026-05-29

- `BlackholeRules` trait and migration `V052` `blackhole_rules`: a durable per-identity transport deny-list with hit counting (`hits` is excluded from `persist_row_hash`).

## [3.1.1] - 2026-05-28

- Python `put_edge_detection_event` and `local_signer_capsule()`.

## [3.1.0] - 2026-05-28

- Six `FederationDirectory` peer-management methods (`add_peer_record` and others) and migration `V051` `federation_peer_metadata` for operator-local peer metadata, with trust levels and typed errors.

## [3.0.0] - 2026-05-28

- **Breaking:** conformance to the Coherence Epistemic Graph 0.2 spec; requires CIRISVerify 4.0.0.
- Concurrent-write precedence and dedup, reserved-prefix admission rules (accepting both 0.1 and 0.2 shapes), and a 24-hour `holds_bytes` TTL with content-miss feedback.

## [2.13.0] - 2026-05-28

- Three `Engine` methods to read and subscribe to detection events, with Python readers.

## [2.12.0] - 2026-05-28

- `Engine::sign_hybrid(message)` with a typed `SignError`; the local signer now propagates to shared engines.

## [2.11.0] - 2026-05-28

- `blob_storage_capsule` exposes `BlobStorage` to sibling modules; re-pins CIRISVerify 3.9.0.

## [2.10.0] - 2026-05-28

- Typed `Goal` with `MetaGoalAlignment`, stored via migration `V050` and exposed on `FederationDirectory` and Python.

## [2.9.0] - 2026-05-28

- Re-pins CIRISVerify 3.7.0, which renames the attestation ladder (`attestation:l1:self_verify` becomes `attestation:self_verify`).
- Adds per-occurrence mandate fidelity.

## [2.8.0] - 2026-05-28

- `runtime_handle_capsule` fixes cross-cdylib runtime statics.

## [2.7.0] - 2026-05-28

- Three aggregate queries for UIs on the Python `Engine`, and capsule accessors (`federation_directory_capsule`, `outbound_queue_capsule` and one more) for sibling wheels.

## [2.6.0] - 2026-05-28

- `FederationDirectory::list_keys_by_identity_type`, `Engine::federation_directory()`, `persist_row_hash` on federation reads, and engine retention primitives.

## [2.5.0] - 2026-05-27

- An envelope-schema validation hook and hardware-attestation `attestation_evidence` on registry rows.

## [2.4.0] - 2026-05-27

- **Breaking:** the `attestation_type` vocabulary is replaced; `identity_type` is extended, and a wire-enforced admission gate is added.

## [2.3.0] - 2026-05-27

- Content-addressed `federation_blobs` (migration `V047`) with a `BlobStorage` trait; storing a blob emits a `holds_bytes:sha256:*` attestation.

## [2.2.0] - 2026-05-27

- `federation_announcement` subject kind and the `federation_delivery_attestations` table; `list_contributions` gains filters.

## [2.0.2] - 2026-05-22

- Fixes the wheel's `Requires-Dist` to CIRISVerify 3.x.

## [2.0.1] - 2026-05-22

- Rust accessors on the Python `Engine` so a sibling cdylib can share its backend; `lookup_grant_id_by_chain_event` is tenant-aware.

## [2.0.0] - 2026-05-22

- **Breaking:** requires CIRISVerify 3.0.1. The federation surface is stable; adds relay skip-verify and `audit_service()`, with concurrency hardening across substrates.

## [1.13.0] - 2026-05-22

- `current_rust_engine()` returns the process-singleton `Arc<Engine>` for co-resident Rust consumers.
- **Breaking:** `Engine::signer()` changes return type; `extension-module` is its own feature.

## [1.12.0] - 2026-05-22

- `root_binding` roots a cold-start binding, and `provenance_chain` returns it for verification.

## [1.11.1] - 2026-05-22

- Migration `V042` adds covering indexes for scoring analytics.

## [1.11.0] - 2026-05-22

- `Engine::receive_and_persist` and `node_core_service()`.

## [1.10.3] - 2026-05-22

- Re-pins CIRISVerify 2.8.0 (faster secrets-at-rest AEAD).

## [1.10.2] - 2026-05-21

- `reencrypt_all` re-encrypts in bounded chunks; re-pins CIRISVerify 2.7.0.

## [1.10.1] - 2026-05-21

- `ciris_persist.reset_engine()` resets the process singleton without a handle; migration `V041` adds analytics indexes.

## [1.10.0] - 2026-05-21

- `SecretsService::migrate_to_hardware_key` moves secrets-at-rest to a hardware-backed key, auto-detected on every platform, with the crypto in CIRISVerify.

## [1.9.0] - 2026-05-21

- Change-feed subscription methods on `Engine` notify co-resident consumers of writes.

## [1.8.1] - 2026-05-21

- `audit_list_entries` accepts an empty-`last_id` cursor on Postgres.

## [1.8.0] - 2026-05-21

- SQLite implements all of `ReadEngine` and `DerivedSchema` (migration `V040`), matching Postgres.

## [1.7.6] - 2026-05-21

- Internal: test fix for Postgres-only wheels.

## [1.7.5] - 2026-05-20

- Fixes sequence and occurrence errors labelled permanent, a `close()` / `register_consumer` race, an unbounded consumer registry, and a sequence counter decode.

## [1.7.4] - 2026-05-20

- `register_consumer` validates substrate names; `Engine.substrate_owner(substrate)`.

## [1.7.3] - 2026-05-20

- `OccurrenceService`: occurrence registration and liveness heartbeats (migration `V039`).

## [1.7.2] - 2026-05-20

- The engine lifecycle exceptions are exported from the Python package.

## [1.7.1] - 2026-05-20

- An atomic per-identity monotonic sequence (migration `V038`).

## [1.7.0] - 2026-05-20

- `Engine.engine_handle()` and a consumer registry with lifecycle refcounting.

## [1.6.8] - 2026-05-20

- `Engine` is a process singleton: a second construction with a different config raises, `close()` tears it down, and forks are guarded; typed exceptions.

## [1.6.7] - 2026-05-20

- SQLite validates `incident_id` / `metric_id` as UUIDs, as Postgres does.

## [1.6.6] - 2026-05-20

- Legacy graph migration maps a non-UUID `edge_id` to a deterministic UUID.

## [1.6.5] - 2026-05-20

- `run_legacy_graph_migration` handles `timestamp without time zone` columns; `LegacyMigrationStats` gains `first_error_message`.

## [1.6.4] - 2026-05-19

- `run_legacy_graph_migration` imports the agent's legacy graph.

## [1.6.3] - 2026-05-19

- `task_upsert` / `thought_upsert` keep a caller-supplied `created_at` on update.

## [1.6.2] - 2026-05-19

- Task, conversation, trace and audit summary rollups on `TelemetryService`, read through `query_summary_nodes`.

## [1.6.1] - 2026-05-19

- `NodeFilter.attribute_match` filters graph nodes by JSON-path equality or array containment, with an injection guard on the path.

## [1.6.0] - 2026-05-19

- Telemetry period queries, pruning and edge histograms on both backends.

## [1.5.25] - 2026-05-19

- Graph `NodeExcludeRule`, `count_nodes`, `count_edges` and `count_nodes_by_type`.

## [1.5.24] - 2026-05-19

- `secrets_store_detected_secret`.

## [1.5.23] - 2026-05-19

- `ServiceTokenRevocationService` (migration `V037`) stores revoked service tokens, replacing the agent's separate SQLite file.

## [1.5.22] - 2026-05-19

- Migration `V036` adds a partial unique index so a task with the same `correlation_id` is not duplicated.
- **Breaking:** `task_upsert` returns an outcome envelope.

## [1.5.21] - 2026-05-19

- `task_list` / `thought_list` accept `created_before` / `created_after`.

## [1.5.20] - 2026-05-19

- `thought_delete(thought_id)`, and deleting a task deletes its thoughts (migration `V035`).

## [1.5.19] - 2026-05-18

- `WaCertService` (seven methods) stores WA certificates.
- The agent's whole engine database is now held by persist: eleven substrates added from 1.5.9 to 1.5.19.

## [1.5.18] - 2026-05-18

- `FeedbackMappingService` (migration `V033`).

## [1.5.17] - 2026-05-18

- `ContinuityAwarenessService`, keyed to graph nodes by a composite foreign key.

## [1.5.16] - 2026-05-18

- `CreationCeremonyService` (migration `V031`) records identity-creation ceremonies.

## [1.5.15] - 2026-05-18

- `MaintenanceLockService`: generic maintenance locks with expiry that behaves the same on both backends.

## [1.5.14] - 2026-05-18

- `DeferralReportService` (migration `V029`).

## [1.5.13] - 2026-05-18

- `TicketService` (migration `V028`).

## [1.5.12] - 2026-05-18

- `ScheduledTaskService` (migration `V027`).

## [1.5.11] - 2026-05-18

- `CorrelationService` stores service correlations and metrics.

## [1.5.10] - 2026-05-18

- `ThoughtService` (migration `V025`).

## [1.5.9] - 2026-05-18

- `TaskService` and typed `Task`, the first agent table stored by persist so only persist opens the engine database.

## [1.5.8] - 2026-05-18

- SQLite supports `get_classifications` and `get_features` and their write paths (migration `V023`).

## [1.5.7] - 2026-05-18

- `SecretsService::process_incoming_text` runs the full detection pipeline.

## [1.5.6] - 2026-05-18

- A clearer error when graph node attributes fail UTF-8 decoding.

## [1.5.5] - 2026-05-17

- Migration `V022` adds nullable incident fields and extends the incident enums.

## [1.5.4] - 2026-05-17

- Python helpers return the audit chain's canonical bytes, and a bridge entry is permitted in the audit chain.

## [1.5.3] - 2026-05-17

- `register_federation_key` builds and stores a signed key record in one call.

## [1.5.2] - 2026-05-17

- Re-pins CIRISVerify 2.4.0 (`load_steward_seed` renamed `load_local_seed`).

## [1.5.1] - 2026-05-17

- Every Python method works on SQLite; none panics for want of Postgres.

## [1.5.0] - 2026-05-16

- **Breaking:** trust grants are signed contribution events on the audit chain with per-tenant Merkle transparency (migration `V021`); nine new `Engine` methods and a `TrustPurpose` enum. The old API is removed without aliases.

## [1.4.0] - 2026-05-16

- **Breaking:** API rename with no aliases; the federation surface works on SQLite.

## [1.3.3] - 2026-05-16

- Fixes the 1.3.2 wheel build.

## [1.3.2] - 2026-05-16

- `bulk_import` mode for graph writes and a typed `AttributesTooLarge` error.

## [1.3.1] - 2026-05-16

- Documents the audit-chain bridge and preserves caller timestamps on graph import.

## [1.3.0] - 2026-05-15

- Trust hierarchy types (`TrustType`, `TrustRelationship` and others, migration `V020`) with role-tag enforcement.

## [1.2.1] - 2026-05-15

- Fixes the Postgres maintenance operations.

## [1.2.0] - 2026-05-15

- Database maintenance operations (vacuum, archive expired rows) with retention defaults.

## [1.1.2] - 2026-05-15

- `ReasoningEventType::Unknown` accepts unknown event types; re-pins CIRISVerify 2.1.5.

## [1.1.1] - 2026-05-15

- Fixes the build with no features.

## [1.1.0] - 2026-05-14

- A polymorphic `Pipeline`, substrate constructors independent of `Engine`, a `POST /api/v1/pipeline/ingest` route, secrets-server routes and `FederatedSecretsClient`.

## [1.0.3] - 2026-05-14

- Fixes the Python re-export of the typed exceptions.

## [1.0.2] - 2026-05-14

- Internal: Python smoke-test fix.

## [1.0.1] - 2026-05-14

- The first usable 1.x wheel on PyPI; fixes migration `V019`.

## [1.0.0] - 2026-05-14

- Every agent service bound for persist is reachable from the wheel on both backends.

## [0.9.4] - 2026-05-14

- `NodeCoreService` on SQLite.

## [0.9.3] - 2026-05-13

- `SecretsService` on SQLite.

## [0.9.2] - 2026-05-14

- CI registers a build manifest for each of four targets.

## [0.9.1] - 2026-05-14

- Re-pins CIRISVerify 2.0.5.

## [0.9.0] - 2026-05-13

- Six agent services on both SQLite and Postgres, with iOS build hardening.

## [0.8.7] - 2026-05-13

- `IncidentService` on SQLite.

## [0.8.6] - 2026-05-13

- `TelemetryService` on SQLite.

## [0.8.5] - 2026-05-13

- `AuditService` on SQLite, with the same hash-chain rules.

## [0.8.4] - 2026-05-13

- The graph service on SQLite; rusqlite is conditional on iOS.

## [0.8.3] - 2026-05-13

- `IncidentService`: incident records with correlation-keyed dedup.

## [0.8.2] - 2026-05-13

- `TelemetryService`: telemetry and time-series consolidation on Postgres.

## [0.8.1] - 2026-05-13

- `AuditService`: a hash-chained audit log with a per-tenant monotonic `sequence_number` and SHA-256 `prev_hash`.

## [0.8.0] - 2026-05-13

- The graph service (`cirisgraph`): nodes and edges on Postgres with recursive-CTE traversal.

## [0.7.5] - 2026-05-13

- A pipeline orchestrator and `PipelineEnvelope` wire types.

## [0.7.4] - 2026-05-13

- `receive_and_persist` runs feature extraction.

## [0.7.3] - 2026-05-13

- Republishes 0.7.2 to PyPI after a macOS build failure.

## [0.7.2] - 2026-05-13

- A canonical-promotion attestation sets `is_canonical` on contributions and votes.

## [0.7.1] - 2026-05-12

- `verify_envelope_signature` verifies envelope signatures cryptographically.

## [0.7.0] - 2026-05-12

- **Breaking:** stores the six federation-consensus row classes (Contribution, Vote and others).

## [0.6.1] - 2026-05-12

- A federated `SecretsService` behind its own feature flag.

## [0.6.0] - 2026-05-12

- A post-ingest scrub, extract and classify pipeline with per-stage Cargo features.

## [0.5.8] - 2026-05-12

- `put_revocation` and `put_attestation` bind ids as UUIDs, fixing rejected writes on Postgres.

## [0.5.7] - 2026-05-12

- Internal: test fixture fix.

## [0.5.6] - 2026-05-12

- Internal: test fixture fix.

## [0.5.5] - 2026-05-11

- Federation reads: task-grouped trace listing, LLM call reads, corpus shape, scrub observability and bulk federation observability.

## [0.5.4] - 2026-05-11

- Every Postgres row read uses `PgRowExt::safe_get`, and every FFI call catches panics.

## [0.5.3] - 2026-05-11

- Panics unwind instead of aborting and are returned to Python as `LensQueryError`; re-pins CIRISVerify 2.0.2.

## [0.5.2] - 2026-05-11

- Re-pins CIRISVerify 2.0.0.

## [0.5.1] - 2026-05-11

- `aggregate_scoring_factors` no longer panics on an empty baseline window.

## [0.5.0] - 2026-05-10

- Federation read primitives on `ReadEngine` and Python: trace listing, trace detail, coherence ratchet inputs and scoring factor aggregates.

## [0.4.7] - 2026-05-09

- Documentation only: threat model updates.

## [0.4.6] - 2026-05-09

- Legacy traces take `attempt_index` by schema version; ingest separates schema errors from store errors, and `IngestError::detail()` names the field.

## [0.4.5] - 2026-05-09

- Re-pins CIRISVerify 1.13.2.

## [0.4.4] - 2026-05-08

- Internal: CI fixes and git hooks.

## [0.4.3] - 2026-05-08

- `DerivedSchema` trait (migration `V008`) for lens-derived schemas, and restored ingest of 2.7 legacy traces.

## [0.4.2] - 2026-05-03

- `signing::StewardSigner` is public Rust API.

## [0.4.1] - 2026-05-03

- Public Rust `verify::verify_hybrid_via_directory`, `verify::canonicalize_envelope_for_signing`, `verify::body_sha256`, and a `ciris_persist::prelude`.

## [0.4.0] - 2026-05-03

- Edge outbound queue and the full verify surface on `Engine`; the `accord_public_keys` dual-read fallback is removed.

## [0.3.6] - 2026-05-03

- `Engine.verify_hybrid` verifies arbitrary canonical bytes.
- **Breaking:** DSAR deletion is scoped per key.

## [0.3.5] - 2026-05-03

- `Engine.delete_traces_for_agent` (GDPR Art. 17) and `Engine.fetch_trace_events_page` (page-cursor reads).

## [0.3.4] - 2026-05-03

- Trace schema 2.7.9 carries a deployment-profile block, strictly parsed and stored on `trace_events`.

## [0.3.3] - 2026-05-03

- LLM_CALL events link to their parent at schema 2.7.9.

## [0.3.2] - 2026-05-02

- A cold-path PQC sweep, and a read-only database role for analytical consumers.

## [0.3.1] - 2026-05-02

- Persist fills in the ML-DSA-65 signature for pending keys on the cold path.

## [0.3.0] - 2026-05-02

- **Breaking:** trace wire format 2.7.9, dispatched by schema version, with cross-shape field-injection checks.

## [0.2.4] - 2026-05-02

- Installing the wheel installs `ciris-verify>=1.8.6,<2`.

## [0.2.3] - 2026-05-02

- Re-pins CIRISVerify 1.8.5; corrects the ML-DSA-65 signature size docs.

## [0.2.2] - 2026-05-02

- Adds a second signing identity, the lens steward key, separate from the scrub key.

## [0.2.1] - 2026-05-02

- `Engine.sign(message)` and `Engine.canonicalize_envelope(envelope_json)`; `lookup_public_key` reads both the new and old key tables.

## [0.2.0] - 2026-05-02

- The federation directory (`federation_keys` and related tables) with hybrid keys: Ed25519 written immediately and ML-DSA-65 attached later through `attach_key_pqc_signature`.

## [0.1.21] - 2026-05-02

- A SQLite backend with Phase 1 parity, for sovereign and small deployments.

## [0.1.20] - 2026-05-02

- Fixes canonical-byte drift in signature verification by keeping the received bytes rather than reproducing them.

## [0.1.19] - 2026-05-02

- An attempted fix for canonical-byte drift; replaced by 0.1.20.

## [0.1.18] - 2026-05-02

- Signature mismatches log diagnostic detail.

## [0.1.17] - 2026-05-02

- Unknown-key rejections log diagnostic detail.

## [0.1.16] - 2026-05-02

- Signature decoding tries both base64 alphabets.

## [0.1.15] - 2026-05-01

- Signatures are decoded with the URL-safe base64 alphabet, fixing rejected batches.

## [0.1.14] - 2026-05-01

- Persist is the runtime keyring authority on its host; fixes a multi-worker bootstrap race.

## [0.1.13] - 2026-05-01

- Wheels for multiple architectures on PyPI.

## [0.1.12] - 2026-05-01

- Published to PyPI through OIDC trusted publishing.

## [0.1.11] - 2026-05-01

- CI registers each build.

## [0.1.10] - 2026-05-01

- Fixes the wheel platform tag.

## [0.1.9] - 2026-05-01

- Requires CIRISVerify 1.8.0: `storage_descriptor()`, `BuildPrimitive::Persist`, and CI manifest signing with `ciris-build-sign`.

## [0.1.8] - 2026-05-01

- `schema::WireDateTime` keeps timestamps canonical, fixing rejection of zero-microsecond timestamps.

## [0.1.7] - 2026-05-01

- Benchmarks, a warning when the keyring is ephemeral, and `Engine.keyring_path()`.

## [0.1.6] - 2026-05-01

- Internal: stricter CI and an MSRV pin.

## [0.1.5] - 2026-05-01

- Fixes a race when several workers construct `Engine` at once; migration errors include the SQLSTATE.

## [0.1.4] - 2026-05-01

- Internal: a QA stress harness in CI.

## [0.1.3] - 2026-05-01

- **Breaking:** the Python `Engine(...)` constructor requires `signing_key_id`. Scrubbed traces are signed, with one key for signing, identity and addressing.

## [0.1.2] - 2026-05-01

- Fixes a memory leak from unrecognized schema versions and reconciles the schema.

## [0.1.1] - 2026-05-01

- Internal: CI fixes.

## [0.1.0] - 2026-05-01

- Initial release.
