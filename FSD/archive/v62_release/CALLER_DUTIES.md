# Caller duties and rulings for persist's doors and presentation

Every builder and reviewer reads this file first. It is the one record of what
Kernel and the Constitution ruled for a store; the newest entry wins where two
differ. Where Kernel's WIRE_MAP.md and the crate's code disagree, the CODE AT THE
PINNED TAG is the authority. Updated by the lead as answers land.


- Key view to EVERY count, key view first then persons; omit it and there is no key-end cut, silently. Override KeyEndRow::instant on every row. KeyReading::roster MUST be exactly seat::self_roster_ends.
- A revocation is never an admission refusal; the directory Verify reads at the door holds no revocations. Step 8 (kid is a key of iss) stays a door refusal.
- A row whose signing key has no covering record is never presented: held, re-asked when a covering record lands. A cover held but not covering IS presented (concludes false).
- Key records: first record (no target) / renewal (target's key == own key, succ_of None) / rotation (target's key differs). An unresolved target is not presentable.
- Private rooms: the crate does not map a room key to its voice. Door checks each statement's room key is a live key of that voice's key roster (first key included, key-end cut applied) and presents only those, each as its voice.
- Owner binding: ONE row, two statements; signer = statement whose iss == sub; not presented until both held.
- Returning member's acceptance cites the end of its own last stay (refs.also.cites).
- Root: bundle in force from the crate (Root::in_force), Verify only for each bundle's validity. Charter Word excludes recovery_commitments. Commitment key string must never equal a holder/seat/statement key; no_say may return a commitment string: map back.
- Root grant: scope() = room founding row id, duty() = one Word; unresolved room or rivals -> not presented, never a made-up id. For a root seat seat_rule_why gives Ok(false) not Wait: DO NOT CACHE; re-read root seats when the grant is presented or the room's founding row lands.
- 0.5.0 limits: a root grant naming an owned key seats nobody; one naming a person seats only where the person's genesis key signed the acceptance (0.5.1).
- conferral::answers: ONE STANDING PER CALL: that standing's own room's rows and only the Removals counted under that room's roster. The crate cuts by key alone over whatever is presented.
- conferral Kind: removal of the holder = End; of another member = Removal (ruled); receipter's seat end = ReceipterEnd; roster version / counted widening = Head.
- Late voice: same row id re-presented with longer cosigners; drop cached answer, re-conclude row and descendants.
- Group by id alone: resolve with seat::group_of; rivals conclude nothing (no wait).
- Finality only via head::purge; prune nothing.
- Not in 0.5.0 (shut): admission:unit, dismissals, steward purge as counted act, mesh_config, minors/age band, live invitees and declines, community_invite window path, poll, custodian_replace.
- SHUT DOORS (Constitution, 2026-11-29): a row of a REGISTERED family whose act this release has no rule for is ADMITTED AND HELD, concluding nothing. NO refusal token. Refusals only: (1) a family not in the registry at the pin -> `namespace_family_unregistered` (CC 3.1.7); (2) a row a named rule refuses on its own bytes -> that rule's token. No generic "no rule in this release" token exists. A query with no rule answers empty. Release notes say "held in v62" per item.
- Election: opening family `ballot:moderator_opening` unregistered at bd4337d -> door refuses it `namespace_family_unregistered`; a room that loses its moderator stays locked until the Constitution's election text slice lands and is re-vendored (needs Eric's go; changes registry, family model, acts table; not governance_policy.json).
- Workarounds (window unit; root order): each needs a test that FAILS once the crate is fixed; root answers checked against Verify's bundle vectors in wire order, a recovery bundle included.
- Host-method removals: prepare the list; DO NOT CUT until Eric says (Constitution recommends yes to him).
- ROOT, FAIL-OPEN TRAP (RULED 11-29): on EVERY root-lane call present every held OWN key:revocation of a seated holder's key as root::Revocation{key,bound}. bound = the bundle named in refs.trusted_through (none -> revoke all); a named bundle whose asserted_at is at/after the stated revoked_after holds nothing good (drop it); several named: newest if in one line, else no bound AND tell Kernel/Constitution; cannot read trusted_through -> no bound. Omitting revocations is fail-open.
- Root grant voices (RULED interim 11-29): a statement is ISSUANCE (in signers()) only if this node first held it BEFORE it took up any bundle of the lineage newer than the one the grant names; with no newer bundle taken up, every held statement is issuance. A statement first held later is a cosign row (provisional shape). Reader-relative by first-held instants. A grant short when its lineage moves on never exists for that reader; holders re-issue.
- RootBundle::rotates: None in v62 (rotation residual; 0.5.1).
- Second recovery: recovers() = (key the predecessor seats the holder at, new key); recovery() keyed by the seated key, not iss.
- Re-ask triggers where the crate names no row (0.5.0; _why forms in 0.5.1):
  * election_closed: any new row of the room's roster lane (Ack of a seating of that election; ElectionOpen; withdrawal/unseat of `moderate`; any counted change over the room; the reader's own acks; key-lane and self-roster rows of the electorate's keys).
  * act_in_force (one-officer affiliation act): any new voice over the act's own id; an end of an overseer's `review` seat over the overseen_by body; any lift, release or reconsideration naming the act; any end of the signer's duty seat over the room.
  * person_at None: (a) the row did not conclude: ask seat_rule_why on it; (b) no roster has the key live: re-ask on self-roster rows seating the key and its key records; (c) two persons: final until an eviction.
- Kernel stays on 0.5.x until v62 ships; `route` is after. Node set default: audiences ∘ person_keys ∘ nodes_of.
- THIRD 0.5.0 DEFECT (workaround until 0.5.1): `audience::audiences` refuses an `ownership:*` owner binding (follows_not_named). Interim: place an owner binding through audience::place() alone, never pass it to audiences, no stand-in row; one wrapper + a test that fails once fixed.
- AudienceRow::scope order: cohort_scope; else `addressed` if a signed for_key_id; else the family's placement rule. (for_key_id first would refuse every key grant.)
- A follows-family row with no cohort_scope takes the scope of the row followed_of names; any other family with no cohort_scope: not decided, ScopeUnknown.
- Content/audience rows presented only once the room resolves to exactly ONE founding row; none or rivals -> the rows wait. content::answers treats all None-room rows in a call as one room.
- Takedown: audience and content do not read it; a takedown in force changes seat answers only; withholding bytes is the store's deletion DUTY (not a prune). G22 binding: every copy at the scope the duty is over.
- Node set: a key is a node by its LIVE key record (key_end::live); several live records disagreeing on identity_type -> no node.
- history_on_join: full has no effect in v62 (safe: less access, never more).
- Root grant: ONE duty per grant; a root grant with several duty tokens is HELD in 0.5.0 (Root::new keys grants by row id). Ceremony: first grants each name one duty, to persons, accepted under genesis keys.
- Cosign row (later-held statement of a grant): is_grant false, cosigns = grant row id, Row::id = statement id, signer = its key, names may be empty. A grant short on issuance statements stays short for good.
- Recovery bundle: recovery() keys the recovering holder by the NEW key with its NEXT commitment; keys must equal holders(). A later bundle carrying a spent commitment concludes nothing (locks the lineage): ceremony tooling must check.
- NEVER present one row twice under one id in content::answers (id maps: later wins). Reader == member: the member's own content row is Content only (not also Ack); stated cost: it does not extend that reader's line.
- Residual (0.5.0): a grant voice under a holder key revoked WITH a bound still counts.
- Root: where a holder key's OWN revocation is held (bound or not), present NO grant voice by THAT KEY (the revoked key only; a holder's new key after recovery stands). Plus the Revocation on every root call.
- Owner binding: recognised by its FAMILY alone (a delegates_to row whose header family is the ownership family); "either the purpose value or the dimension" is the earlier wire's rule and is gone. DOOR rule (a one-row payload rule, Verify's/persist's): `delegation_purpose = owner_binding` is REQUIRED on a row of the ownership family, and a row carrying it under ANOTHER family is refused: `edition2_payload_invalid`. Persist presents one binding row; no mirror row exists.
- THE WAVE (Eric, relayed first-hand by Edge, Server, Kernel, Constitution, 2026-11-29): "62/47 - minimum viable mesh now"; ship on Kernel 0.5.1 + Constitution v1.0-rc23-pre2; zero JSON/JCS; clean mesh. Door order: key records and the self roster; owner binding; trust-root lane; group roster and membership; private-room rows; content rows and key grants; accord rows (halt). NOT day one: calls, election, polls, purge, admission:unit, geographic class, reclaim, anonymous tier, root grants.
- ROUTE ROW (Constitution): a node's route is an `identity:occurrence` row carrying `transport_destination` {reticulum_x25519_pubkey, reticulum_ed25519_pubkey, app_name, aspects, destination_hash}; top level `transit_xwing_pubkey` (1216 bytes), `onion_hop_xwing_pubkey`, `onion_relay`, `dial_hints`; author = identity_key_id (the node's own key where unowned); occurrence_key_id = the node key = CWT sub, whose own statement is the second voice; refs.head = the self-roster head (the first names the genesis key's own record). Superseded by a `supersedes` by the same signer naming the previous row in refs.target (no epoch compare); retired by `withdraws`. The JSON `put_signed_transport_destination` door GOES.
- FIRST CONTACT order so nothing waits: genesis key record; node key record if different; self-roster rows up to the head named; the occurrence row with BOTH statements.
- Verify v23.8.0 at the door: `key:revocation` reads Valid as an authored row (no shape check until #360 ships); placement is not read by Verify; an ownership-family row without `delegation_purpose = owner_binding` is `malformed:delegation_purpose`; the OTHER half (that purpose under another family) is NOT checked by Verify: PERSIST's door refuses it.
- HALT (Kernel, confirmed): (a) in force: `Root::halt_in_force` over the halt presented in the ROOT lane (a RootGrant with halts()); fires on ONE holder's row, no count; needs revocations presented. (b) confirmed: a SEAT-lane `SeatKind::HaltConfirmed` row citing a `SeatKind::Halt` row over the same accord object; signers a strict majority of the accord room's `holder` seats at its heads; ask seat_rule_why / act_in_force. Present the SAME wire halt in BOTH lanes. The accord's holder seats must be derived from the bundle in force, not a second source. NO crate function clears a halt; persist's latch/fuse is node-local. Edge: a rotated holder halting under its NEW key beside an unjoined tip does not take hold for that reader: halt under the key the reader's heads seat (or under both keys).
- Seat law: `law_from_tables` fills policy, acts, removal_floor only. The other eight cells and the seat CutSpec come as Kernel's SANCTIONED INTERIM (exact values, file, lines, fixture test); copy nothing from test adapters before that message. Crate constructor in 0.5.2.
- THE SEED (Eric, first-hand, 2026-11-29): the genesis of 2026-11-21 is the new mesh's seed: CIRISConstitution `genesis/humanity-accord-v1/` (4c215ef); lineage `humanity-accord`, version 1, object id cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5, three holders, seat canonical-1. "Any amendments can be made 2/3 post genesis."
- Presenting a first bundle (Kernel, from root.rs): the crate checks recovery() keys == holders(); the count is UNANIMOUS for a first bundle (every holder among the voices; a voice's iat must equal the bundle's iat, both in SECONDS); reader anchor == bundle id. Each statement's key must compare equal to a holders() entry (the holder's identity reference). The seed's charter: six scopes (assure:age, infra:serve, infra:attest, infra:detect, assure:capacity, infra:attest_assurance); NO sub_delegation, so no onward hop under a root grant; a grant's duty must be one of the six.
- A 2-of-3 SUCCESSOR over the seed (Kernel, from root.rs; unchanged in 0.5.1): counts with a strict majority of the predecessor's live holders, each under the key the predecessor seats it at, iat equal to the successor's, version = predecessor + 1, same family. Changing a holder's recovery commitment needs THAT holder among the signers. Adding a holder needs the new holder's own statement too (it does not count toward the 2 of 3) and a commitment keyed by its key. Adding a seat needs nothing extra. THE READER MUST ACKNOWLEDGE the successor (an acceptance edge whose attached head is it) or its heads stay at the genesis: every node must acknowledge an amendment for it to hold there. AVOID A SIBLING: two different successors on one predecessor both stand as tips and only what BOTH carry is in force until a bundle names both. One amendment at a time; all three sign the same successor if they can.
- KID-OF-ISS AT THE DOOR (Constitution, CC 2.6.1.7, ruled 2026-11-29): a device's or successor's key record that arrives BEFORE the occurrence or rotation proving the key is that identity's is WAITING: kept, not presented to the kernel, read again when a key record or occurrence of that identity lands. It is Invalid `kid_not_of_iss` only where what the store HOLDS disproves it. No ordering rule on the wire. CIRISVerify v23.8.0 answers `kid_not_of_iss` in both cases (a Verify defect for its next release); the sanctioned interim: persist HOLDS every `kid_not_of_iss`.
- The door runs Verify's ROW check AND FAMILY check (CC 2.6.1.8, 2.6.1.9), with Verify's own `KeyRecordDirectory` built from every held `key:record` (`insert`) and `identity:occurrence` (`insert_occurrence`), never a revocation. Persist's old `HeldKeys` (old-kernel key liveness) is not used.
- A member, a founder included, LEAVES by `membership:resignation` only (an authored `withdraws` of a counted roster row fails the family check). A person's device signs under the PERSON's identity (`iss` the person, `kid` the device key).
- WHO OWNS WHAT ON v62 (Eric, first-hand to Server, relayed 2026-11-29): PERSIST owns the row PRODUCERS (chat content rows, replies, revise / withdraw / recant, room roster and membership rows: proposal, acceptance, widening, cosign; key-grant rows; file metadata rows), through its emitters and presentation module. EDGE owns room crypto and protocol (MLS state, the welcome wrap, the content seal, re-key on removal, the wrap courier, file transfer); its state at rest uses persist's one sealed key root. SERVER signs as the person or node and wires. So a content producer takes ALREADY-SEALED ciphertext plus the row's facts; a person-signed row is produced as a DRAFT to sign and taken back signed.
- Adding a device, the wiring (Verify, Kernel, Constitution agree): `insert()` every held key record into Verify's directory at once (possession, never belonging); the door admits the occurrence's two statements (the person's by the person's key; the device's by possession, `iss` = the device's own key); persist presents the add; ONLY on the kernel's conclusion call `insert_occurrence()`; then re-check the held record and the device's statements under the person's identity.
- ROOM-CRYPTO ARTIFACTS AND CONTENT ROWS (Kernel's reading at v1.0-rc23-pre2, confirmed by the Constitution, 2026-11-29): SUPERSEDED at `v1.0-rc23-pre12`: the MLS KeyPackage, Commit, Welcome and leaf vouch are ROWS (`mls:key_package`, `mls:commit`, `mls:welcome`, `mls:leaf_vouch`); persist builds their drafts (`ask::produce::mls`), admits and stores them, and reads them through the Kernel's `mls` (`ask::mls`). The MLS bytes inside `message` stay Edge's and opaque to persist. Other row-side facts are `key_grant:{axis}` (payload `wrapped_dek`, `wrap_algorithm`, `community`, `minter`, `epoch`...; no refs; authored by the sealer; sub the recipient), `mls:leaf_vouch`, and the group roster. After a removal (`membership:removal:v1`) what follows on rows is the new epoch's `key_grant:epoch:v1` wraps, one per remaining recipient; the Commit is a row now.
- `chat:*` and `file:{version}` rows ride the GENERAL row payload: `author`, `dimension`, `refs`, `asserted_at` and `body`, an OPEN MAP (CC 2.6.1.10). The sealed ciphertext, its epoch or key reference and a file's digest are members of `body`, NAMED BY THE PRODUCERS (Server and Client). Persist stores the wire bytes, checks the envelope and reads NO member of `body`; the kernel reads none. `refs`: `prev` / `further_prev` (the author's series), `answers` (a reply), `target` (supersedes / withdraws / recants), `also.voice` in a private room. The tie from a content row to the grant or epoch that opens it is not a rule in v62.
- CIRISVerify v23.8.0 bug (fixed in v23.8.1, prepared; tag needs Eric): family shape rules run on a `withdraws` / `recants` of four families: ownership, `mls:leaf_vouch`, `window:{state}`, `act:ack`. Chat and membership withdrawals are NOT affected. A Verify re-pin must be one step for persist, Edge and Server together.

## What a store holds of the directory (2026-11-29)

Relayed by Edge as the Constitution's ruling (not read in a tagged text):

- A node's route row is placed where its owner's bindings are placed:
  federation when announced, narrower otherwise, `self` at the least. An
  announced node resolves from any store; an unannounced one only for those
  in its audience, by intent.
- A member resolves a group destination from the rows its own audiences give
  it, never by asking the network.
- There is NO completeness guarantee and none is to be built: a copy is
  eventual by ordinary replication, an incomplete copy answers an honest
  miss. No query, no group-scoped announce, no full commons sync on first
  contact. Persist never serves a row outside its audience to fill a
  directory.

## The accord set for a first frame (owed to Edge, not built)

`accord_set()`: the statements a stranger must be handed, as bytes with row
ids, in verification order (bundles and the holders' key records, then the
accord rows). The caller passes its bounds (statement count, bytes); the read
truncates in order and says it truncated. Which accord rows are in force is
the rule crate's answer; kinds the crate does not conclude are returned as
held rows in ancestry order and named as not concluded.

## An author's withdrawal of their own content (day one, 2026-11-29)

Relayed by the Constitution with Kernel's answer.

- "Retracted" is the crate's answer, never a stamp of persist's:
  `content::answers(rows, seat, past)` gives `Answer::Judged` with
  `Rule::Retracted` for a target presented as `Kind::Content` when a
  `withdraws` or `recants`, itself `Kind::Content`, has `retracts()` equal to
  the target's row id. Any live key of the same member counts. Asked per
  member, per room.
- A `chat:*` or `file:*` row answered Retracted DESCENDS: the row, its
  statements and the blobs it bound are deleted, and it is served to no one.
  The new door must carry this across before the public calls switch to it.
- At Kernel 0.5.1 the content lane reads only the member's OWN retraction. A
  `withdraws` of a content row by anyone else is admitted and held and
  retracts nothing in v62.0 (the Constitution states this limit).

## Detection rows (new for the v62 final, 2026-11-29)

Relayed by the Constitution from the steward: probe detection is required,
built in Server over its telemetry. Persist owes a PRODUCER for a detection
row, signed as the node, the caller stating the placement.

- The row is `detection:probe_pattern` with its version. The Constitution
  rules the name: `detection:{detector}` is closed at three detectors in the
  text and `probe_pattern` is the fourth. It is NOT in the registry at the
  vendored pin, so a store refuses it today; it arrives with a re-vendor
  after the wave. Persist does not add it to its vendored files by hand.
- Server sends the members.
- The family has a sole-evidence bar (CC 3.1.8.2, CC 3.4.8): nothing may act
  against a person on a detection row alone. Persist adds no fold over
  detection rows.

## Every row of a private room names its signer's voice head (2026-11-30)

The Constitution, citing CC 2.6.1.11 and CC 3.1.3.2: every row of a private
room names the head of its signer's voice roster in `refs.also` under the
role `voice`, a set of exactly one. A row of a private room that names no
such head is refused (`room_row_voice_head_malformed`). Only two kinds of
row do otherwise: a row of the voice's own key roster (the head is in
`refs.head`) and a `key:record`.

For persist's producers:

- A `key_grant:epoch:v1` signed by a ROOM KEY carries `refs` =
  { `also`: { `voice`: [the minter's voice head] } } and no other row. In an
  identity room a key grant names nothing. The schema's key-grant rule lists
  no `refs` but ends in the open extension, so the bytes are admitted today;
  the table row is owed by the Constitution.
- A `membership:resignation` (CORRECTED by the Constitution the same day):
  EVERY resignation names the roster head the leaver read in `refs.head`, in
  a public room and in a private one (CC 2.4.1.1: an end names the head it
  acts from); it has no `target`. Members: `author` (authored, one signer:
  the leaver), `dimension`, `group_kind`, `group`, `member` (equal to `sub`),
  `asserted_at`, the placement members any room row carries, and `refs.head`.
  In a private room it ALSO carries `refs.also.voice` = the leaver's voice
  head, with `author` and `member` the voice. The minted public-room case is
  right. The pin has no payload table for a resignation; it is owed by the
  Constitution.

## Reads and signals owed to the transport (agreed with Edge, 2026-11-30)

Built: a node's route as the rule crate's answer (in force / pinned /
contested / none / undecided), the nodes at a destination, route changes
since a cursor, a feed item's row id and serving class.

Owed, with the agreed shapes:

- `room_member(room, key thumbprint)` gives Member { identity, verifying key
  as written on the key's held record, `over`: a 32-byte key of the exact row
  set the answer was concluded over } / NotMember / Waiting { rows lacking }.
  There is no roster version counter.
- The feed restricted to ONE serving class, each class with its own cursor,
  admission order within the class. The class (0 identity and trust, signed
  objects included; 1 membership, roster, key grants, consent; 2 the rest) is
  written when the door stores the statement and never changes after; one
  index on (class, admitted, statement id) in each backend. A serving order
  only: not signed, not a verdict, no bearing on validity or audience.
  Served items carry the row id beside the statement id.
- ONE store watch: a small value the host awaits, never an event per
  statement: a counter that increases on any statement stored by any path
  (host writes, replication applies, a held row re-read when its dependency
  lands), and the lowest class stored since the host last looked. Many
  changes coalesce into one wake. A change of class 0 or 1 means membership
  and audience answers may have changed.
- `accord_set()` and audience by node (`may_receive`): see above.

## Who is served a bundle and a route row (the Constitution, 2026-11-30)

A missing scope is never read as the widest one.

THE BUNDLE AND WHAT IT CITES (CC 5.4.6, CC 2.6.1.11): served to ANY peer,
attributed or not: every held bundle of a lineage, each holder's and seat's
key record it cites, the seat's binding it cites, and the accord rows (the
halts among them). A decider's rule: a signed object of typ
`ceg-genesis-bundle/2` is placed at commons, and a row a held bundle cites is
served with it. The pinned seat's binding states no `cohort_scope` and needs
none.

A NODE'S ROUTE ROW STATES ITS `cohort_scope` (62.0.3, Constitution pre12;
joint Constitution and Kernel ruling 2026-12-02). This REPLACES the 62.0
text, which said an ordinary node's route row states none and follows its
owner bindings. Every row states its placement; an `identity:occurrence` is
placed by the Kernel's `place` over the scope it STATES, like every row, and
a binding never widens it.

- `BindTerms { cohort_scope: None, .. }` is for ONE row only: a seat binding
  that the FIRST genesis bundle of a lineage names. Any other bind with no
  scope is not landed (`publish_bind` answers `landed: false`): it waits for
  a bundle that will never place it.
- `federation`: the route reaches every node. For a node its owner has
  announced.
- `self`: the route reaches the person's own nodes only. It is not replicated
  to another person's node.
- A room or family scope (with its id member): the route reaches that room.
- Persist chooses for a node's OWN route when asked:
  `ask::occurrence_plan::own_route_scope(dir, node)` answers `federation`
  only where a live, un-withdrawn owner binding of the node sits at
  federation, else `self`; `ask::occurrence_plan::self_route(dir, pen, o)`
  drafts the row with that scope and ignores the caller's `at`.

DAY ONE, with no rule in persist:

- A node handing over its OWN route row in its hello is not an audience
  question (CC 5.3.3.10 step 5): the transport needs no placement answer.
- The bundle and its cited rows go to anyone: from the crate if Kernel adds
  that placement, else through the typed accord-set read, whose contents the
  text fixes by type: the held bundles, the records and binding they cite,
  the accord rows.
- Any OTHER node's route row stays Undecided and is not replicated until
  Kernel 0.5.3. A limit v62.0 names: a node learns a route by dialling an
  announced node, from a sealed contact envelope, or from the bundle; never
  by replication.
- Private rooms are unaffected: their wraps go to room keys, whose records
  are placed in the room and state it.

## Where a key record is placed (the Constitution, 2026-11-30)

A key record's payload has NO `cohort_scope` member; it has `room`, present
iff the key is a room key (CC 2.6.1; `signed_object_v2.cddl`). CC 3.1.3: "A
key record is placed at federation scope, and a room key's record is placed
in its room." So the placement follows the PRESENCE OF `room`: a key record
carrying `room` is placed at that room and served to its audience only;
every other key record is at commons and served to anyone. Persist's
producer is right: it writes no scope.

The Constitution's placement cell has the two right values and lacks this
selector, so the crate reads a scope word that is not there and answers
"scope unknown". Three readings are asked of Kernel as one change to
`audience::place`: this one, a bundle and the rows it cites at commons, and
an occurrence following its owner bindings by key. Until the crate answers,
persist answers Undecided and never reads a missing scope as commons. The
consequence meanwhile: no key record crosses between nodes except those a
bundle cites.

## Six answers on the path to the v62.0 tag (the Constitution, 2026-11-30)

Eric asked that these be put to the Constitution. It answered and reports
them to him; 2 and 3 touch the host surface he reserved and he may overturn
them. Nothing is cut on 2 or 3 until Server and Edge have confirmed.

1. v62.0 is tagged on KERNEL 0.5.3. A node that cannot learn another's key
   record cannot verify a third party's row (CC 3.1.3). MUST close before
   the tag: the crate's three placement readings (a key record by `room`; a
   bundle and the rows it cites; an occurrence following its owner binding).
   MAY ship as named limits: retracted rows of non-content families still
   served; consent ended only under the named key; a further room key cannot
   leave by its own withdrawal; routes not replicated if the third reading
   slips. To close before AGENTS join rooms, not before the tag: an agent's
   voice counting in a private room's count.
2. REMOVING A HOST METHOD. Remove in v62.0 when (a) its answer was a rule
   over rows persist no longer holds, or it emits a row the pinned Verify
   refuses or the text retired, AND (b) Server and Edge have each confirmed
   in writing that they do not call it or hold the replacement, AND (c) the
   full list, each with its replacement or "none: retired", is in the
   adoption note BEFORE the tag. Nothing silent, no alias, no deprecation
   period.
3. THE BUNDLE CALL RETURNS FOUR OUTCOMES: `Counted` (valid and its count
   met); `Held { waiting_on }` (a named row, predecessor or voice not yet
   held, or the count not yet met; more statements may still arrive);
   `Refused { reason }` (invalid by its own bytes); `AlreadyHeld`.
4. A FUTURE-DATED ROW (CC 2.6.7): a statement whose `asserted_at` is more
   than 300 seconds ahead of the RECEIVING node's own clock is refused at the
   door (`clock_skew_tolerance_secs` = 300; the text's name is
   `CLOCK_SKEW_VIOLATION`). Every family; a signed object's instant the
   same. It converges: the row is admitted once that instant is within the
   tolerance. The new door carries the general check, so no read ever sees a
   future-dated row.
5. THE HELLO IS the node's key record and its route row. It does NOT carry
   the owner binding: an occurrence never binds a node or agent key under a
   person (CC 2.6.1.7). The owner binding states its own scope and reaches a
   peer by ordinary replication after the link is up. `owner_binding_set`
   stays as a read.
6. STATEMENTS WAITING ON A KEY NO ONE HOLDS: a named availability limit of
   v62.0. The cap stays; at the cap the door refuses NEW waiting statements
   by name and evicts nothing. A per-link quota is a later release and needs
   the transport to pass a link identity into the admit call.

## Each write and each mint names the roster head (correction, 2026-11-30)

The Constitution, corrected against the family model (CC 2.7.8: "Each write
and each mint names the head of the membership rows the writer held"):

- A `key_grant:epoch:v1` carries `refs.head` = the room's roster head the
  minter held, in EVERY room; in a private room also `refs.also.voice`. The
  earlier "`also.voice` and no other row" is withdrawn.
- A content row (`chat:*`, `file:*`) likewise names the roster head in
  `refs.head`, beside its other refs and, in a private room, `also.voice`.

The crate's mint test reads the head a mint names, so the producer must
write it. Kernel re-emits the room-key grant case with both.

## 33. File rows and the blob plane (CC, 2026-11-30; for v62.1)

From CC 3.3.13 and CC 5.3.3.8, as CC answered Server and Persist.

- The clear address member is `digest`, beside `size`; both required. A
  private-room `file:v1` body is `epoch`, `minter`, `sealed`, `digest`,
  `size`. Name, format and codec stay inside `sealed`.
- One address per row, never a list. An inline file is one blob and the row
  carries `digest`. A chunked file is a stream: id `file-` + 64 hex over
  `ciris:file-stream:v1`, the producer and a 32-byte random nonce; its
  `stream:head` row carries the tree size and the RFC 6962 root over the
  sealed chunks. Derived by CC, the owner may overturn: the row then carries
  `stream_id` in clear in place of `digest`, exactly one of the two.
  `size` is the whole file's size in both shapes.
- Digest form `sha256:<hex>` over the bytes as stored and forwarded, so over
  ciphertext in a private room. No clear `content_digest` on a private-room
  row. A chunked file's id is not content-derived: do not dedupe by content.
- A public-room row carries `digest` (over the stored plaintext), `size`,
  `format`, `name`, `codec` where required; no `sealed`, `epoch`, `minter`.
- Withdrawal at the bytes: inline, cut the blob at `digest`; chunked, cut
  every chunk whose 48-byte header carries that stream id, and its head rows.
- The bytes follow the row's audience. The inline threshold is not ruled.

## 34. A device's room-binding KEM key (CC, 2026-11-30; for v62.1)

`room_binding_xwing_pubkey`, a bstr of 1216 bytes (ML-KEM-768, 1184 bytes,
then X25519, 32 bytes), is a member of the device's `identity:occurrence`
row (CC 3.3.6.1, 3.1.3.2). It is present where the identity makes bindings
in private rooms. It is per device, not per person, and not in the key
record. Refusals: `room_binding_ml_kem_768_reuse` and
`room_binding_x25519_reuse` (neither half may repeat another KEM half on
the row). It follows the occurrence's placement; nothing new is placed.
The occurrence producers take it as an input; the host mints it per device.

## 35. A blind draft is put with its disclosures (Server's finding, 2026-12-03; 62.0.4)

- `content_row`, `content_edit`, `file_row`, `file_revise` and `leaf_vouch`
  return a `BlindDraft`: the draft to sign and the disclosures of the
  members the row's family blinds (CC 2.6.1.10).
- The host signs `blind.sig_structure()` and puts `blind.assemble(signature)`
  (`Engine::sign_blind_draft` does both steps for the engine's own key). That
  statement presents the set in `sd_claims`. The door keeps the set and
  stores the statement bare.
- A blind draft signed as its inner draft is a valid row with no body
  members, and nobody holds them. Since 62.0.4 this must be written out
  (`blind.draft`); a `BlindDraft` is not a `Draft`.
- The host reads its own rows through `Engine::row_payload_opened(row)`. It
  does not rebuild a payload from `fetch_disclosures`, which answers for a
  PEER and gives a `self` or `family` row's disclosures only sealed.
