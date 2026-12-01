# Kernel's answers on the seat presentation (2026-11-29, read at tag kernel-v0.5.0)

Recorded from Kernel's message to persist. Where this differs from WIRE_MAP.md,
THIS is right (Kernel: "The wire map was WRONG on several of these"; its docs
PR #62, branch `wire-map-fixes`, carries the corrections). Line numbers are of
`crates/ciris-kernel/src/seat.rs` at the tag.

## 1. The self roster (a person's key roster)

- FOUNDING ROW: an Offer whose `obj` is ITS OWN ROW ID (that makes it a founding
  row, seat.rs:2723), scope `self`, `Conf::Own`, signer = the genesis key,
  `to` = [the genesis key], no cosigners. Which wire row plays it is the
  store's choice, one per identity (whichever the wire makes the identity's
  first), but it must be presented in that shape. A `key:record` presented as
  an Offer of scope `registered` over `Obj::Key` founds NOTHING; neither does an
  `identity:occurrence` presented as the wire map's 6.1 says.
- OBJECT: `Obj::Row(the founding row's id)`, NOT `Obj::Key(identity)`. Every
  device seat, add and evict has that object. (`rosters_by_key` reads founding
  rows only, :5025-5040; `self_roster_ends` matches `Obj::Row(founding)`, :6233.)
  The PERSON is `Obj::Key(genesis key)` (what `person_at` returns).
- DEVICE SCOPE: `self`, NOT `key`. `key` is the VOICE roster's scope. A counted
  add in scope `key` into a `self` roster seats no key of the person.
- KINDS: `SeatLaw::kinds` must map `self` -> SelfRoster and `key` -> Voice, or no
  person is found. `group_kind` is not read for this.
- ADD: a counted Offer: `Conf::Group`, policy `self_roster_add`, counted `self`,
  scope `self`, obj the founding row, `to` [the new key], THE NEW KEY AMONG THE
  COSIGNERS, head the roster's newest head.
- EVICT: a counted Unseat: `Conf::Group`, policy `self_roster_evict`, `to` [the
  one evicted key]; the evicted key is no voice of its own eviction.
- NEVER present an `identity:occurrence` as `Conf::Own`: under Own the genesis
  key alone seats a key with no count. `identity:occurrence` and
  `identity:occurrence_revocation` are ALWAYS `Conf::Group`.
- THE LONE PATH: `SeatRow::evicts()` / `adds()` on the one-statement OPENER of
  the `self_roster_evict` / `self_roster_add` window (its `occurrence_key_id`),
  the opener's obj the founding row, presented as a non-seat row;
  `SeatRow::landing()` on `window:landed` / `window:refused` = (`refs.target`
  the opener, "landed" or the refused outcome). Only a concluded "landed"
  landing of a concluded opener changes the roster.
- Worked example: `tests/fixtures/key_person.json` `person_keys[0]` (S1 founding
  by p1; a1b, a1c, a1d counted adds; e1d a counted evict):
  `person_keys(p1)` = {p1, p1b, p1c}.

## 2. The private-room voice check (A17)

- THE PROPOSER'S CHECK is a crate call:
  `seat::members_at(&p, law, spec, &Obj::Row(voice roster's founding id), &[the
  voice head the row names], "key").contains(room_key)` AND
  `spec.key_view().counts(statement row, room_key)`.
- DO NOT use `seat::person_keys` or `Persons::voice` to decide liveness for a
  VOICE: at the tag a voice's FIRST room key, evicted from its own roster,
  still reads as the voice (a bug; candidate fourth fix for 0.5.1).
- FURTHER VOICES: recipe not settled. Build the proposer's check; HOLD the
  further-voice path until Kernel sends one recipe.

## 3. group_id (A1)

Present the 32 BYTES the `group-` text decodes to, as the row-id type, and
apply the SAME transform to every group id passed to `seat::group_of`. It is
compared by equality only, in `group_of` (:6692-6708). `overseen_by` and a seat
row's `bundle` are presented ALREADY RESOLVED to a founding row id through
`group_of`, never the raw group id.

## 4. The seat law: the sanctioned interim

Until the crate provides it (0.5.2): build `SeatLaw`'s eight text cells by
copying these values VERBATIM from `models/causal_kernel/seat.py` at Kernel
commit 3de0274 (lines 135, 143, 144, 145-150, 159, 165, 229, 1581); fill
`policy`, `acts` and `removal_floor` with `tables::law_from_tables`; and hold
the copy equal with a test that reads the `law` object of
`crates/ciris-kernel/tests/fixtures/seat.json` at the same commit (keys
`duties`, `holds`, `confers`, `ends`, `final`, `roster_seats`, `depth`,
`kinds`). Each is ONE fixed value for every adopter at this pin:

- depth 5
- duties [moderate, review, slash, takedown]
- holds {duty: [member, moderate, review, slash, takedown], founder: [member], owner: [steward]}
- confers {duty: ([duty, moderate, review, slash, takedown], same),
  owner: ([wa, infra:attest, operator], same),
  self: ([wa, takedown, author, custodian, operator], same),
  root: ([attest, infra:attest, assure:age, assure:capacity, infra:attest_assurance, infra:detect], holder)}
- ends {owner: [owner]}
- final_scopes [registered, member, agent]
- roster_seats [member, agent, node]
- kinds {member: community, duty: community, holder: accord, self: self, key: voice}

THE CUT SPEC IS DIFFERENT: it is NOT safe to copy. Do NOT write one. Kernel is
asking for its own `seat::SeatCut` to go into 0.5.1 as an additive constructor.

## 5. The owner binding (A40, A41)

`to` is the KID of the OWNER'S STATEMENT (as an identity reference), the SAME
value presented in `cosigners()`. NOT the payload's `author`, NOT `sub`. (With
`to` = author and a device key signing, the node has no owner; `to` = sub seats
the node as its own owner.) Signer = the node's statement (`iss` == `sub`); the
owner's statement a cosigner; Offer, scope `owner`, obj `Obj::Key(sub)`,
`Conf::Own` (required). `key:record`: `Conf::Own`. A key's own `key:revocation`:
`Conf::Own`. `identity:occurrence` and `identity:occurrence_revocation`:
`Conf::Group`.

## 6. Kernel 0.5.1 is FIVE items (agreed by the wave's owners)

The three fixes (window unit: `spec_from_policy` takes ticks per second;
root-lane set comparisons; the owner binding recognised by the ownership family
and accepted by `audience::audiences`), plus (4) the crate's own `seat::SeatCut`
(pass it as the cut spec for seat and window rows; `trust_root()` and
`key_view()` stay the store's) and `tables::law_from_tables` filling ALL
ELEVEN cells, and (5) a voice's evicted first room key is no voice. So: write
NO cut spec; at the 0.5.1 pin DELETE persist's copy of the eight law cells, the
window-length multiply and the owner-binding audience wrapper.

## 7. The door against the vectors (G.3)

- `duty_holders` IS a member of `group:roster`'s payload: persist's old door was stale.
- `under` and `voice` are two of the CLOSED FIVE also-roles: ack, cites, under, stands_on, voice.
- Every `membership:resignation` carries `group_kind` and `group`.
- Membership rows of a group carry `cohort_scope` community with `community_id` (or family with `family_id`); the acceptances that answer a GRANT stay at federation scope. (The vectors were corrected: Kernel branch `vectors-g3` 4698267; Verify re-mints.)
- The anchor is a CASE INPUT, never a row: a replay gives the store the reader's root anchor BEFORE offering the case's statements.

## 8. More seat answers

- An authored `self:delegates_to` over the signer's OWN key: `Obj::Key(signer)`, `Conf::Own`. Over a ROOM: `Conf::Own` ONLY for the room's founding key; for anyone else present `Conf::Seat` with `under()` = the `Live.offer` of the signer's ONE live seat over the room that may confer the scope (from `Seats::recs()` where the wire omits `refs.also.under`); with none or several such seats, do not present the row as a seat offer.
- `rotates()`: on a rotation's `key:record` presented among the seat rows: (the predecessor key under `refs.target`, the record's own key); None elsewhere.
- The resignation bridge: target the OFFER: for each `Live` in `Seats::new(rows concluded at the head the resignation names).recs()` with obj the room and k the member's seated key, its `.offer`; one withdrawal per distinct offer, on every tip that seats the person, all under the resignation's row id. LIMIT at 0.5.x: the end is matched by the withdrawal's SIGNING KEY and rooms seat the genesis key, so a resignation signed by a DEVICE key ends nothing. Day-one guidance: resign under the genesis key.
- A withdrawal's scope word: none at 0.5.x; with none it ends every seat its target gives the signer. A founder laying down ONE duty is not presentable.
- `WindowRow::proposes`: no producer in 0.5.x. Call `window::rule` / `rule_why` / `outcome` with a `windows` closure keyed by the opener's window name; do NOT call `rule_bound`.
- A store that prunes nothing builds no `head::Entry` and needs no `head::View`. "Settled" for a host read is `window::outcome` = Landed.
- Which key record names a node: the key's covering record; several that disagree: no node.

## 9. Held-shut rows, unowned rule areas, host reads

- EVERY held-shut row is presented as `SeatKind::Other` (`consent::Kind::Other` on the consent plane), with the `other` callback returning false. Never as Offer, Unseat, Withdraw, Ballot, a window answer or an opener. Present-as-Other is better than not presenting. A dismissal must NOT be a window answer; an occurrence WITHDRAWAL must NOT be a `Withdraw`.
- Rule areas (persist's DELETE_LIST section 20 and others): takedown "in force" is the crate's (`act_in_force`), the effect persist's; custody / holding claims: a causal fold per (signer, target) through `derived::fold_default` is allowed, "latest across signers" is not, and the 72-hour host-clock lapse is NOT allowed (drop or hold); the durability deficit is persist's comparison of crate answers and is shut while holding claims are; a licence is the crate's per licence (`trust_rows::read_licence`), the set persist's listing; identity-amendment standing: hold shut; retraction is `content::answers`, descent: hold shut; erasure and the deletion window: hold shut (prune nothing); lineage witness: hold shut; transit / route: hold shut; the re-wrap is persist's, who may seal a grant needs a ruling; moderators: persist's predicate over `Seats::holders("moderate")`; the interval reads are retired: use `nodes_of` and `holders_at` at a HELD row's instant.
- Host reads: the reader is this node's own key; a listing is persist's provided no host decision reads it in place of the crate call; "settled" = the window's landing.

## 10. Consent

- Generic map: signer = kid; a withdrawal is row type `withdraws` or `recants` naming the grant under `refs.target`; at = `asserted_at`; until = `valid_until`; the grant is row type `scores`, family `consent:replication`.
- The consent-specific members (`attestation_prefixes`, `cohorts`, `subject_kind`, the peer) have NO ceg-row/2 payload table yet: the consent lane is presentable only as far as the generic part.
- An Announcement is the node's owner binding carried at `cohort_scope` federation: no new family.
- `cohorts` (an owner's allow list) is NOT safe to ignore: `may_send` is necessary, not sufficient; the allow list is the store's and Edge's send/hold rule beside it.
- The consent STANCE has no crate answer in 0.5.x.
- Everything in the peer set is causal except the TERM (`valid_until` against the node's `now`). A `may_send` answer may be acted on for the node's OWN send, never as a verdict on someone else's.

## 11. Further voices in a private room (the one recipe)

Present each cosigning statement with its ROOM KEY as the cosigner (or as the
signer of its own row), and seat each voice in the room by its first room
key's identity reference. The crate's count does the work: its voices step
keeps only signatures the key view counts, and its person map maps each room
key to its voice. With 0.5.1 a voice's evicted FIRST room key is no voice; an
evicted later key whose eviction is in the counted row's past is already no
voice. The store adds NO check of its own, with ONE exception:

- A CONCURRENT eviction (neither in the row's past nor after it) is not
  applied by the count. After the row concludes, IF the store holds a concluded
  eviction of one of its statements' room keys that is concurrent with the row,
  require `seat::person_at(c, the row, law, spec, room_key) ==
  Some(Obj::Key(the voice))`; if it fails, drop that statement and re-present
  the row (the same path as a late voice).
- The proposer's check stays as section 2.

## 12. Kernel 0.5.1, breaking lines so far (branch `release-0.5.1`; do not pin until Kernel names a commit)

- `window::spec_from_policy` takes `ticks_per_second` as its fifth argument:
  pass 1000 and REMOVE persist's multiply in `present::tables::window_spec`.
- `seat::owner_binding` takes the family only (the purpose argument is gone);
  `audience`'s `FollowsRef::OwnerBinding` is removed: REMOVE
  `present::audience::place_owner_binding` and its guard.
- Still to merge there: `seat::SeatCut` with the whole seat law; the evicted
  first room key.

## 13. Sub-delegation under a root grant (Kernel, seat.rs about 4762; root.rs 1494-1500)

- The onward hop opens only where `Root::sub_delegation(grant, reader)` is true:
  the grant must RESOLVE for the reader, and its duty must be in the
  intersection of `sub_delegation` over the charters of the READER'S HEADS (not
  the charter of the bundle the grant names).
- `RootBundle::sub_delegation()` is a LIST OF DUTIES. The wire's ONE
  `sub_delegation` token in `charter.scope` is presented as EVERY duty that
  charter carries. A charter without the token presents an empty list.
- The seat row's own `sub` mark is not read for a root chain.
- A grant issued on the genesis keeps its grantee's seat when the reader moves
  to a successor with the same holders; its hop opens once the reader
  acknowledges a successor carrying `sub_delegation`. With concurrent tips,
  sub-delegation is what EVERY head carries.
- In 0.5.1's gate, on the real genesis's shape: a version-2 successor by two of
  three under their genesis keys adding `sub_delegation` counts and is in force
  for a reader that acknowledged it; a root grant's onward hop is closed for a
  reader on the genesis alone and stands for one that acknowledged the successor.

## 14. The founding row: ONE row, both shapes (supersedes any "two presentations" reading of section 1)

The founding row of a person's key roster is the genesis key's FIRST
`key:record`, presented as ONE crate row, one id, carrying both shapes: key
lane `record()` Some; seat lane Offer, scope `self`, obj `Obj::Row(its own row
id)`, `Conf::Own`, signer and `to` the genesis key, no cosigners. NEVER also a
`registered` Offer for that key, nor anything else under that id: two
presentations under one id are unsound even in two different calls (every
count reads both lanes and the key view is looked up by row id).

- ONLY THE FIRST record of the genesis key takes the founding shape. A renewal
  of the genesis key is presented in the key lane only (seat kind Other).
- Any other key's record (agent, node, non-genesis): the `registered` Offer
  over `Obj::Key(k)`.
- A key's own revocation in the seat lane: an Unseat of scope `registered` over
  `Obj::Key(k)`, `Conf::Own`, signer k, `to` [k]; it needs no offer row.
- The first device: a counted add (Offer, `Conf::Group`, policy
  `self_roster_add`, counted `self`, scope `self`, obj the founding record's
  row, `to` [d], cosigners [d], signer the genesis key, head [the record's id]).
  An occurrence naming the genesis key itself seats nothing: present as Other.
- No fixture at the tag covers the one-row shape; Kernel is adding the case to
  0.5.1's gate.

## 15. Which concluded set the person readings take; `person_at` reads no key view

- Do NOT give `seat::Persons::over`, `person_keys` or `person_at` a set
  concluded by `key_end::conclude_rule_with_seat` alone. That is the KEY lane's
  rule: it holds every non-key row (a counted add that failed its count would
  still seat its device) and does not refuse a second founding. The set that
  works is ONE `Concluded` with EACH ROW BY ITS LANE'S RULE: key-lane kinds by
  the key rule (with seat); seat rows by the seat rule (`window::rule_why`
  first, then `seat_rule_why`, with the `KeyReading`); and the one founding
  record row, which is both, must pass BOTH. That is the shape of the crate's
  own `tests/consent.rs` `end_to_end`. The key-rule-only set is for building
  the `KeyReading` and nothing else.
- `person_at` reads the seat lane's revocation (the key's own unseat of its
  registered seat) but NOT a key-lane revocation (a `key:revocation` row read
  through the key view). Never read `person_at` alone as "this is a live key":
  always pair it with the key view's `counts` on the same row. A 0.5.x limit.

## 16. The seed's halts, in both lanes (Kernel, shaped on the real rows)

The real halt row: `typ` ceg-row/2, family `accord:invoke:constitutional:.halt_id`,
`sub` "humanity-accord", payload {`author`, `accord_root`, `asserted_at`,
`valid_until` (one year), `invocation_id`, `nonce`}, NO `refs`.

- ROOT LANE: a `RootGrant` row with `is_grant()` false, `halts()` true, id the
  row id, `names()` empty, signer the holder's key as an identity reference
  (never hex). `Root::halt_in_force` fires on ONE holder's row.
- SEAT LANE, the SAME row: `SeatKind::Halt`, obj = the ACCORD community's
  object (its founding row, kind Accord, whose `holder` seats are its members),
  signer the holder.
- A CONFIRMATION: `SeatKind::HaltConfirmed`, obj that accord object, `cites()` =
  [the halt row's id], `head()` the newest counted changes over the accord,
  signer plus cosigners the confirming holders. Two of three conclude it.
- The accord's `holder` seats must be the SAME keys as the bundle's holders;
  the crate does not check: derive them from the bundle in force.
- NOT READ by the crate: a halt by a holder key revoked WITH a bound still
  fires; the halt's own term (`valid_until`, `exp`) is read by nothing in
  `halt_in_force`. Whose the term is, is with the Constitution.

## 17. Root-lane keys, and a halt's term (confirmed)

- In the root lane a statement's key is ALWAYS `identity_ref(kid)` (the signing
  key's reference): a bundle's voices, a grant's voices, a halt's signer. Never
  `iss`. ONE EXCEPTION: a RECOVERY bundle's own one statement is presented
  under the predecessor's recovery COMMITMENT string for that holder
  (root.rs:542-543).
- A halt's term: CIRISVerify v23.8.0's row verifier reads NO clock and never
  refuses a statement for a passed `valid_until` / `exp`; an expired halt
  verifies Valid whenever it is received. The time reading is the LATCH's,
  node-local, at apply time: `HaltLatch::apply_forward(row, MonotonicReading,
  received_wall_ms, fuse)` (a halt received after its `valid_until` and named
  by a `lifecycle:active` does not fire; with an unknown wall instant it reads
  as within its term). So the halt row is always admitted and held; whether it
  is fired is `Root::halt_in_force` plus the node's latch. The Constitution's
  lean agrees (not yet a ruling).

## 18. Adding a device: the order that breaks the circle (RULED by the Constitution, 2026-11-29)

What the crate needs to conclude a device's add: the roster's founding row;
the add row (the `identity:occurrence` as a counted Offer) with signer a key
ALREADY of the roster and the DEVICE'S OWN STATEMENT among the cosigners (the
added key signs its own seat; with a one-key roster the count is the genesis
key's voice and the device's cosignature is its consent). It does NOT need the
device's own `key:record` in the seat lane, and the key view judges the
device's signature only against that key's ENDS.

1. The door admits the OCCURRENCE with both statements: the roster key's, and
   the device's own statement BY ITS ROLE on that family (the occurrence key,
   the family model's named second signer), which does not depend on the device
   already being a key of the person. The device's `key:record` (iss the
   person, kid the device) stays held, unpresented: unproven.
2. Persist presents the occurrence to the crate as the counted add with the
   device as cosigner; it concludes.
3. Only THEN is the device a key of the person (`seat::person_keys` /
   `person_at`), and only then does persist tell Verify's directory; the held
   `key:record` and the device's later statements under the person's identity
   become provable and are admitted, re-asked on the occurrence's conclusion.

Never conclude the add with the genesis key's statement only.

RULED: coverage and belonging are TWO checks. The device's statement on its OWN
`identity:occurrence` is read by its ROLE (the occurrence key, the family's
named second signer): it speaks there as THAT KEY, not as the person, so it
needs proof of possession and coverage only: a held, self-signed record of that
key whose interval covers the statement's instant. "Unproven to belong" holds
back only statements that speak AS the person. What must not happen: the
device's key counting as a voice of the person in any count before the roster
counted its add. THE SAME READING applies to a successor key on its rotation
record, and to a further room key on the occurrence that seats it in a voice.

RE-BINDING a node: no single-row wire form today (Verify's reader is right at
the vendored schema). Until ruled, a node changes owner by TWO rows: a
`withdraws` of the old binding by its owner, then a new FIRST binding cosigned
by the node's key. Not day one.

## 19. Whose first key record founds a self roster

The founding shape (section 14) is for a PERSON's identity only
(`identity_type` user). An AGENT's or a NODE's first `key:record` founds NO
self roster: present it as the `registered` Offer over `Obj::Key(the key)`
carrying its identity type; `seat::registered_agents` reads exactly that row to
say the key is an agent and so no key of any person. Presented as a founding,
the registration would vanish and an agent added to a person's roster would
read as that person's key. An agent is its OWN identity (its key record under
`iss` = the agent itself, with `valid_until`), owned through an owner binding;
its add row to a person's roster has the person's counted voices and the
agent's possession statement, and the agent's record MUST be presented:
without it `person_keys(person)` would include the agent.

## 20. Room key epochs, the wrap set, and the call row (day one, 2026-11-29)

Relayed by Kernel and Server as the Constitution's day-one answers; heard
through peers, not read in a tagged text. They are the PRODUCER's rules on day
one. `next_epoch` and the "has every held roster change in its past" test
become crate answers in Kernel 0.5.2; persist writes neither as a fold.

THE NEXT EPOCH. No crate answer in 0.5.1 (the row traits carry no payload
member of a key grant). The number is one greater than the greatest epoch among
the room's `key_grant:epoch:v1` rows IN THE PAST OF THE ROW THE MINTER BUILDS
ON, never "among all held rows". The caller supplies it to persist's producer.

A KEY'S NAME is (room, minter, epoch). `minter` is an identity (the person, or
the voice in a private room), so two devices of one minter may mint the same
number: both stand. A reader tries each; a writer seals under the one whose
key-grant row id is least bytewise among those it holds.

WHICH KEY A WRITER SEALS UNDER. Only a key whose mint has in its past every
roster change the writer holds. Where none does, the writer mints first, then
seals. A content row sealed under a mint that had not seen a removal STANDS as
a row. On day one this test is the server's, over the mint row's past.

THE TRIGGER. Persist tells the host that a roster change over a room has
concluded. The host mints and wraps; persist emits the grant rows from those
bytes. Persist never mints, wraps, or picks a number.

THE WRAP SET. Over the concluded set of the roster change: `Seats::roster(room)`,
then per seated key: a person, `seat::person_keys` (no instant: "at that row"
is the concluded set presented); an agent, its own key. Keys, not nodes. Keep
only keys whose record carries content-KEM keys (the caller reads the record;
the crate does not). The minting device and its person's other devices are in
the set like any other. A PRIVATE room differs: its roster seats voices, and
the recipients are the live room keys of each seated voice's key roster.

THE CALL ROW. A `chat:call:v1` row IS room content: present it as
`content::Kind::Content` exactly as a `chat:message` row, so `prev`, retracts
and the room's roster rules apply to it. Its inner names are the server's and
persist reads none of them. A ring is a transient sealed message, never a row;
a call ending or a participant leaving is not a row.

## 21. Evicting a device from a self roster of two keys

Kernel, 2026-11-29 (from the crate's documented rule and the policy row; not
re-run as a case): on a self roster of TWO keys an eviction signed by one key
alone does NOT conclude by the count (`self_roster_evict`, CC 3.3.6.4: more
than half of the others; the evicted key is no voice of its own eviction).
With three or more keys the count can evict (a second device cosigning).

The two-key case ends by the LONE PATH (CC 4.5.13: the `self_roster_evict`
window, 86400 s, two-path). Rows to present:

1. The opener: the `identity:occurrence_revocation` signed by the one key,
   naming the roster head it reads. Seat lane: its target as
   `SeatRow::evicts`, the row as the window's opener through
   `SeatRow::landing`. Window lane: kind `Open`, spec from
   `window::spec_from_policy`.
2. The outcome: `window:landed:v1` (or `window:refused:v1` if the target
   spoke), as `window::outcome` decides. A landing concluded `landed` IS the
   counted change and is a head a later count names.
3. Every row the target signs inside the window, as the objection.

The opener alone ends nothing. Residuals Kernel states: a stolen key that
objects blocks its own eviction; two live keys can stalemate; a key can also
end by its own revocation.

## 22. Which statement presents a row with several voices

Kernel, 2026-11-29 (WIRE_MAP section 1 and gap G2). Computable from the
statements' own bytes; no role is stored.

COUNTED row (no `author`): one crate row per row id. `signer` = the kid of
the verified statement with the LEAST STATEMENT ID bytewise; `cosigners` =
the kid of every other verified statement over the payload; no signing key.
Never look for "the statement whose iss is the author" on a counted row. No
rule reads `signer()` apart from `cosigners()` on a counted row, so the
answer does not depend on the pick; a row that answers differently on a swap
is a crate bug to send to Kernel.

AUTHORED row with second consents (an acceptance, an owner binding):
`signer` = the kid of the author's statement (iss = author); `cosigners` =
the second-consent statements. Where two statements have iss = author under
different kids, take the least statement id among them as signer and the
rest as cosigners. `AmbiguousAuthor` is not an answer.

CONTENT rows are authored, one statement. Two statements by two keys of the
author should not arise; if one does, the same pick, and tell Kernel.

The key lane's `cosigned_by()` and the window lane follow the counted rule.

## 23. Correction to section 20: when a new epoch is minted

Relayed by Server from the Constitution, 2026-11-29: "a mint follows every
roster change" is WITHDRAWN. CC 4.4.3.10: a member gains the epoch's key when
a minter's roster gains them, and no earlier epoch's; the epoch rotates
because of a removal and never because of an admission. Removals are
coalesced in a 2-second window (CC 5.1).

- The founder mints epoch 1.
- On an ADMISSION: the CURRENT epoch's key is wrapped to the joiner's
  devices, one `key_grant:epoch:v1` per device. No new epoch.
- On a REMOVAL: the next epoch is minted and wrapped to the remaining
  members.
- The sealing test of section 20 narrows to "every held REMOVAL".

For persist: the concluded-change signal to the host says which kind of
change concluded (admission or removal) and carries the joiner's or the
removed member's identity. Persist still mints, wraps and picks nothing; the
coalescing window is the host's.

## 24. Who decides a floor-family row (takedown, quarantine, slashing)

Kernel, 2026-11-29: exists at 0.5.1. The duties are seats in the seat law
(`law_from_tables`: moderate, review, slash, takedown). The keys that may
decide are `Seats::holders(duty, &obj, root)`: duty "takedown" for a takedown
notice, "review" for a reconsideration, "slash" for a slashing, "moderate"
for a moderation act; `obj` is the affiliation's object; over the concluded
set asked at. `Seats::stands` answers one key; `holders_at` / `stands_at`
take a stated instant. The acts are crate rows: present the notice, marker
or verdict as `SeatKind::TakedownNotice` / `Quarantine` / `Slashing` /
`Reconsideration` and the crate says whether it stands.

So the DOOR needs no affiliation fold: it admits and holds such a row, and
whether it stands is asked of the crate at read. Kernel has not traced
quarantine's deciding scope; a real row where `holders("moderate", ..)`
disagrees with the old fold goes to Kernel.

Kernel 0.5.2 (asked for through the Constitution): retraction by a named
party; "retracted" for every family; the route row in force; the kind and
member of a concluded roster change; the next epoch and the removal-past
test. 0.5.3: the accord rows beyond the halt. Owed with no release: the
mapping and minted cases for room-key rows.

Addition to section 22 (Kernel, same day): on a `key:record` the wire fact
kid = `sub` picks the signer: the presenting statement is the one signed by
the key the record is of, and the predecessor's statement is in
`cosigned_by()`. This holds in the key lane and in the seat lane's view of
the same row. On an `identity:occurrence` where one voice is the occurrence
key itself the plain counted rule stands.

## 25. Room keys: a voice's key roster (scope `key`)

Kernel, 2026-11-29/30, with the Constitution's rulings on its open readings.
Kernel branch `k052-roomkey-map` (WIRE_MAP section 6.4; vector set
`voices.json`, to reach persist through Verify's mint). A voice's key roster
is shaped like a self roster: object = its founding row (`Obj::Row`), scope
`key` (scope `self` is the self roster's). The earlier reading `Obj::Key` is
withdrawn. Tell `key` from `self` by the FOUNDING RECORD (it carries `room`),
never by a member of the occurrence.

1. A voice's FIRST room key's `key:record` (carries `room`; `iss` = `kid`; no
   `refs.target`; no earlier record of that key): ONE crate row. Key lane:
   `record()` with no `valid_until`. Seat lane: an Offer of scope `key`, obj
   its own row id, `Conf::Own`, signer and `to` the key. No `registered`
   Offer for it.
2. A FURTHER room key: the same ORDER as adding a device. Its own
   `key:record` (iss = the voice) is HELD and unpresented; the occurrence that
   adds it is presented with the voice's counted statements AND the new key's
   own statement (iss = its own key reference, kid its thumbprint); the add
   concludes; only then is the record admitted and the key a key of the voice.
   The occurrence cites the held record under `refs.also.cites`. A
   `key:record` names no voice head.
3. An `identity:occurrence` seating a room key: walk `refs.head` back to the
   founding record; if it carries `room`, an Offer of scope `key` over that
   founding row, `Conf::Group`, policy `self_roster_add`, `to` the
   occurrence key. Heads = `refs.head` plus further heads. Signer and
   cosigners = the kids of all statements.
4. An `identity:occurrence_revocation` over a voice's roster: an Unseat of
   scope `key`, `Conf::Group`, policy `self_roster_evict`, `to` the
   occurrence key; also that key's roster end. Evicting a voice's first key
   is written (voice, voice).
5. A room key's own end: its own `withdraws` of its own `key:record`, signed
   by that key. A `key:revocation` of a room key: the key's own Unseat of
   scope `registered` over `Obj::Key`, and `revocation()` in the key lane.
6. Every other row of the room: `signer` is the kid (the room key); the
   `refs.also.voice` head stays in `names()`. A voice roster's OWN rows carry
   no `also.voice`: they name the head in `refs.head`.
7. An AGENT's room key founds a voice of ONE key, counted in the room, that
   can never add another. A NODE's room key founds nothing: neither voice nor
   member, owned through the in-room owner binding, never counted.

Placement of every room-key row: the room's scope and group id, never
`self`. `device_class`: the device's own class from the closed set.

An evicted or ended room key is NEVER seated again in its voice (a voice
roster only, not a person's self roster). NOT CHECKED against the 0.5.1
crate by Kernel: that finality for scope `key`, and the one-key agent voice
that cannot add. Until Kernel reports, do not rely on the crate to refuse a
re-seat of an ended room key. Items 1, 3, 4, 5, 6 are firm against the
crate's cases; the rest follow the rulings.

Addition to section 25 (Kernel, 2026-11-30, by reading the crate and short
model runs, not compiled tests): at 0.5.1 the crate enforces none of these
four, so until a release reads them they fall to the presentation. Asked of
the Constitution: the first two in Kernel 0.5.2, the rest in 0.5.3.

- L-RK1: an ended room key is never seated again. The crate does not refuse
  a re-add. Never present an add for a key whose eviction or own withdrawal
  is in the add's past.
- L-RK2: an agent's voice seats no further key. The crate does not refuse
  an add under it. Never present an add under a voice founded by an agent's
  room key.
- L-RK3: a node's room key record is presented as a `registered` Offer
  naming `node`, never as a founding row.
- L-RK4: a FURTHER room key's own withdrawal of its record is presented as
  a `Withdraw` whose target is the occurrence that seated it. A first key's
  withdrawal ends the seat as written.

RULED (the Constitution, 2026-11-30): persist presents private-room key rows
PLAINLY and writes NONE of L-RK1, L-RK2, L-RK4, whichever Kernel release
carries them. No interim rule in persist. Only L-RK3 is persist's, as
presentation. Until the crate reads them they are LIMITS of private rooms
that v62.0 names:

1. A re-add of an evicted room key concludes. It is counted over the voice's
   own live keys, so only the voice's holder can bring their own old key
   back; the room still seats one voice.
2. An add under an agent's one-key voice concludes. Only the holder of that
   one key can do it; it gains persistence, not reach, and the room removes
   the voice by its count either way.
3. A further room key cannot leave by its own withdrawal; the voice evicts
   it by its count.

L-RK1 and L-RK2 go into Kernel 0.5.2 only if they verify without moving its
tag; otherwise they open 0.5.3. Private rooms are day one.

## 26. What Kernel 0.5.2 and 0.5.3 carry (the Constitution's ruling, 2026-11-30)

0.5.2: retraction by a named party; the kind and member of a concluded
roster change; the next epoch and the removal-past test; the route row in
force. 0.5.3: one "retracted" answer for every family (with agreement tests
against the consent, conferral, seat and window lanes), the accord rows
beyond the halt, and the room-key items of section 25 unless moved earlier.

Limits the Constitution has persist name in the v62.0 notes:

1. Retracted rows of non-content families may still be served.
2. A named peer ends a consent grant only under the key the grant names
   (the consent lane reads the named peer by key; by person in 0.5.3).

The door switch and the bulk delete of persist's folds are one step, on
Kernel 0.5.2.

## 27. Second correction to section 20: the minter is a device (2026-11-30)

Relayed by Kernel as the Constitution's correction (not read direct):

- The MINTER is a DEVICE: the minting occurrence's key (a room key in a
  private room), not the person.
- The epoch is per minter: one more than the count of that minter's own
  mints in its past.
- A writer seals only under ITS OWN mint, and that mint must have every held
  removal in the past of every one of its rows; else the writer mints first.
  A removal here includes a resignation and a device revoked from a member
  who stays.
- WITHDRAWN from section 20: the least-row-id pick between two keys of one
  name (it cannot arise) and "a reader tries each".

Persist's producer is unchanged: the caller supplies minter and epoch.

Kernel 0.5.2, the kind of a concluded roster change: `seat::roster_change(
seats, room, row)` gives Admission / Removal / Resignation / Both / Other,
attributed to the row that completes the change. Persist's signal to the
host reads the kind from it.

## 28. Kernel 0.5.2: what persist calls (candidate, 2026-11-30)

Candidate: CIRISKernel PR #66, branch `release-0.5.2`, head 57cf249. NOT
tagged: build against it, do not ship on it. Additive over 0.5.1, same
Constitution pin. WIRE_MAP 7.14 (route) and 7.15 (epoch) map the wire.

- Retraction by a named party: `content::answers_named(rows, seat,
  &Named { not_affiliation, same_person }, past)` and `changed_named`.
  Persist implements `ContentRow::subjects()` = the row's `subject_key_ids`,
  and presents the named parties' retraction rows and their key removals
  beside the author's rows. `answers` is unchanged.
- The route in force: `route::in_force(rows, key, KeyState::{Live, Lapsed,
  Revoked}, pinned, past)` gives InForce(id) / Contested(set) / None /
  Pinned(id) / Undecided(id). Persist implements `RouteRow`: id, signer,
  voices, of, kind (Route / Supersedes(target) / Withdraws(target) / Other),
  names, expired, concludes. `pinned` is the binding the bundle in force
  cites.
- A concluded roster change: `seat::roster_change(&seats, &room, &row)`
  gives Option<RosterChange> (None = not held or not concluded).
  `seat::room_removals(&seats, &room)` = the rows that are removals for the
  mint test.
- Epochs: persist implements `epoch::EpochGrant` (id, community, minter =
  the minting device's key, epoch). `epoch::next_epoch`, `epoch::seal_under`
  (Ok(Some(mint)) seal under it; Ok(None) mint first; Err(id) fetch that
  row), `epoch::current`, `epoch::mints`, `epoch::mint_covers`.
- Room keys: both fail-open items are in 0.5.2. An add for an evicted room
  key, or under an agent's voice, concludes nothing. Present plainly.

Limits that stay (Kernel's changelog): "retracted" for every family; the
consent lane's named peer by key; a further room key's own withdrawal; a
revoked device where the member's roster rows are not presented.

One more limit that stays in 0.5.2 (the Constitution, via Kernel): in a
private room an agent's voice counts as a voice in a count. Ruled: an
agent's voice is seated and speaks and is in no count; the 0.5.2 crate does
not yet leave it out, so an agent's room key votes on admissions and
removals of that room. First in 0.5.3. Persist writes no filter for it.

## 29. Third correction to section 20: each writing device mints its own epochs (2026-11-30)

Relayed by Server as the Constitution's correction "back to the text, and the
text governs" (CC 3.3.2, CC 2.7.8, CC 4.4.3.10, CC 4.4.3.22). It replaces the
sealing rules of sections 20, 23 and 27 where they differ.

- The MINTER is the WRITING DEVICE: on the epoch axis the sealer is the
  minter, an active member occurrence (its room key in a private room).
- Each writing device has its OWN epoch: the count of that writer's mint
  rows. A content body's `minter` is the writing device's own occurrence and
  its `epoch` is that device's own count.
- A device mints before its first sealed write in a room and wraps to every
  entitled device.
- On an ADMISSION, each minter grants its CURRENT key to the joiner's
  devices.
- After a REMOVAL, a RESIGNATION, or a DEVICE REVOKED from a member who
  stays, each minter whose current key reached a departed device rotates
  before its next sealed write.
- A writer always seals under its own current mint: there is no key choice
  and no concurrency rule.

For persist: the grant producer's inputs are unchanged. The concluded-change
signal to the host covers resignations and device revocations as well as
removals and admissions.

## 30. Kernel's answers after the 0.5.2 tag (2026-11-30)

- A `key:revocation`'s `sub` is the revoked key's own reference; persist's
  mapping (`revocation()` = (`sub`, revoked_after)) is right. The minted case
  `persons.keys_device_revoked` named the person instead (an emitter fault,
  fixed at Kernel 119f94f); Verify re-mints the persons set.
- `Graph::new` keeps only the first row of an id, so a wire row presented as
  several crate rows loses the later copies. How such a row is presented is
  being established by Kernel; until then persist answers Undecided for a
  roster where a wire row would split.
- The voices set gains `room_resignation` and `room_key_grant`, minted with a
  real room wrap. A resignation is presented as a withdrawal of the member's
  own acceptance (for a founding voice, of the founding record); the member
  is the payload's `member` (the voice); the signer is the kid. A room-key
  grant is read by the seat lane as Other.
- A LIMIT of 0.5.x: the crate concludes a voice's resignation only when it
  is signed under the voice's FIRST room key; one signed under a further
  room key concludes nothing. Presented plainly; persist writes no filter. In
  the 0.5.3 room-key group.
- NOT in 0.5.2, started for 0.5.3: the placement of a key record, of a
  bundle and the rows it cites, and of an occurrence by its owner bindings.

## 31. Kernel's answers from the code at kernel-v0.5.2 (2026-11-30)

FIRM.

1. THE HELD RECORD. Drop from `names()` of an `identity:occurrence` that
   seats a key ONLY the `refs.also.cites` entries that are a `key:record`
   whose key equals that row's `occurrence_key_id`. The same for a person's
   device add. On an occurrence revocation the proof cites may stay or go.
   NEVER drop head, further heads, prev, target, answers, ack, under,
   stands_on or voice, nor any other cite. (The crate's rows are closed under
   `layers::kept`; a row naming an unheld id waits.)
2. A NODE'S ROOM KEY. The wire fact is the record's `identity_type`
   containing `node`: an Offer of scope `registered` over `Obj::Key`,
   `Conf::Own`, signer and `to` the key, never its own row as object. `user`
   or `agent` founds a voice; `node` founds nothing.
3. THE ROUTE. `concludes()` matters only on a withdrawal whose signer is not
   a voice of the binding it targets; the route lane does not compute it; it
   comes from the seat lane's conclusion of the eviction, and never causes
   Undecided. A superseding row is one of TYPE `supersedes` carrying
   `refs.target`; keep the target in `names()`. A read before `asserted_at`
   answering InForce is intended: only `valid_until` is read, and a
   future-dated row is the door's clock check.
4. A RESIGNATION OVER TWO TIPS is ONE crate row: a Withdraw, signer the kid,
   target the member's own acceptance of the stay at `refs.head`. The crate
   reads a member's own end at the level of the person within the room, so
   one withdrawal ends the stay on every tip. Persist's splitting of a
   resignation is unneeded; the wire map's "one per stay" is wrong.

GAPS (held as Undecided where they bite; not worked around).

5. A self-roster eviction leaves the evicted occurrence's route in force,
   because an evicted key's state is Live (only its own revocation is
   Revoked). Kernel's reading (a concluded eviction presented as a withdrawal
   of each binding) is derived, still marked as a guess, and is with the
   Constitution.
6. A receipt (`act:ack`) over several acts: the seat and head lanes keep
   only the first. Kernel 0.5.3 (a plural accessor).
7. Several scope tokens on one row: the seat lane keeps the first, the root
   lane the last. Kernel 0.5.3.
8. THE POLICY WORD on a counted community admission is material and the
   crate cannot choose it: `community_invite` counts at least two thirds of
   the standing roster; `cosigned_act` counts under the room's declared
   protocol. No wire member states it. With the Constitution. Persist answers
   Undecided on a widening until it rules.

## 32. The policy word comes from the row's shape (the Constitution via Kernel, 2026-11-30)

1. No store states a word in the end; a coming Kernel 0.5.x resolves it
   itself. UNTIL THEN the presentation maps by the row's SHAPE:
   a COUNTED widening or a COUNTED removal (no author, several statements
   over one payload) with NO window landing is counted under the room's
   declared `consensus_protocol` (CC 3.1.3.2): `policy()` = `cosigned_act`.
   A widening that lands through a WINDOW (a member's proposal held, then a
   `window:landed`) is the `community_invite` path; persist holds the
   one-proposer window path shut in v62.0 and never presents that word.
   The crate's fixtures that state `community_invite` on a counted offer are
   wrong by this ruling and are being corrected.
2. A concluded eviction ends every binding of that (identity, occurrence)
   key that does not have the eviction in its past. It becomes the crate's
   own reading; persist derives nothing. Until then an evicted occurrence's
   route may still answer InForce: a named limit.
3. The multi-act receipt and the several-scope-token row are crate fixes in
   a coming 0.5.x. A resignation needs no split.

Kernel's release plan: 0.5.3 = the placement readings (a key record and a
bundle first), tagged as soon as green because it gates any two-node mesh.
Then: the policy word from shape, the eviction reading, the plural receipt
and scope accessors, an agent's voice out of counts.
