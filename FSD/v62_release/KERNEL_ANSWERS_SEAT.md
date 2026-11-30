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
