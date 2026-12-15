# What persist needs from Kernel to finish v62 (draft for the Kernel team)

Drafted 2026-11-29 by a read-only analyst. Nothing was built or run. Every item cites what was read; anything that is
reasoning is marked **INFERRED**. No designs are proposed.

**Sources.** Kernel crate at tag `kernel-v0.5.0` (persist's `Cargo.lock` pins commit `7c83fd7`). The docs read were
the scratchpad checkout `7c78d98`, whose `crates/ciris-kernel/` was checked identical (`diff -rq`, no output) to
cargo's checkout `7c83fd7`. Paths: `K/` = `crates/ciris-kernel/`; `P62/` = `/home/emoore/CIRISPersist-v62p/src/present/`;
`PB/` = `/home/emoore/CIRISPersist/` (build line); `FSD/` = `PB/FSD/archive/v62_release/`. Kernel's scope files: `persist_scope.md`
(`scope`) and `persist_items.md` (`items`). Lane reports: `/tmp/v62-lane-*-report.md` (`lane-X`). Reviews:
`/tmp/v62-review-present-A.md` (`revA`) and `-B.md` (`revB`).

**Kinds of need** (the last column): **ans** = a yes/no or one-line answer; **doc** = a sentence in ADOPTING or WIRE_MAP;
**0.5.x** = a crate change in a tagged release; **cases** = vector cases; **CC** = a ruling by the Constitution.

---

## A. Missing or mis-shaped crate functions and answers

### A.1 Functions and shapes

| # | What | Evidence | Blocks what in persist | What persist needs |
|---|---|---|---|---|
| A1 | `seat::group_of(rows, gid: &R::Id)` matches `SeatRow::group_id() -> Option<&Self::Id>`, so the group id must be a row-id-typed value. The wire group id is text, `group-` + base64url(SHA-256(...)). The seat lane left `group_id()` at its default because of this. | `K/src/seat.rs:6692-6698`, `:303`; WIRE_MAP 164-169; lane-seat "NOT DONE `group_id()`" | Every reference that names a group by id alone (`resolve_group`, `room_of_group`, `StandingCtx.groups`, `RootCtx.room`) needs `group_of`. Without `group_id()`, `group_of` finds no founding row, so every such reference resolves to nothing. | **doc** or **0.5.x**: either say persist may present the 32 bytes the `group-` text decodes to as `R::Id` (no collision with row ids is stated: INFERRED), or give `group_of` a group-id type of its own. |
| A2 | `group_of` returns `Rivals`, but the ctx closures are `Fn(&str) -> Option<Id>`, which cannot say "rivals". In `content::answers`, every row with `room() == None` falls into one bucket. | revB S2; `P62/content.rs:62-76`, `P62/audience.rs:50-55` | Content and audience rows of rooms that are unresolved or rivalled get mixed together. | **doc**: confirm that a row whose room resolves to none or to rivals is not presented to `content::answers` or `audience::*` (the same rule as for root grants). |
| A3 | The crate's owner-binding recogniser is `OWNER_BINDING_FAMILY = "self:delegates_to"` with `delegation_purpose: owner_binding`, and `audience::FOLLOWS_REF` lists `ownership:{relation}:{target_kind}:{version}` as a FOLLOWS family that must cite an owner binding. WIRE_MAP 6.1 and today's ruling instead make `ownership:*` the owner binding itself. | `K/src/seat.rs:3024-3034`; `K/src/audience.rs:577-588`; WIRE_MAP 220, 415 (G34); revA N2 | **INFERRED**: an `ownership:*` row given to `audience::audiences` is refused `FollowsNotNamed` (it cites no `self:delegates_to` binding). The binding then has no audience, and `is_owner_binding` never fires. | **0.5.x** or **CC**: one recogniser of the owner binding, agreeing with WIRE_MAP 6.1 and the ruling. |
| A4 | The rest of `SeatLaw` (`duties`, `holds`, `confers`, `ends`, `final_scopes`, `roster_seats`, `depth`, `kinds`) "is the text's and stays the caller's". `law_from_tables` fills only `policy`, `acts` and `removal_floor`. | ADOPTING 385-386; `K/src/tables.rs:102-115`; `K/src/seat.rs` `SeatLaw` (no constructor; `impl SeatLaw` has only `is_duty`) | Persist would have to write a rule table, against Kernel's rule (2) "persist maps no table" (LOG 414-416) and "Persist authors no table" (LOG 106-108). A wrong `final_scopes` silently removes room-key finality (ADOPTING 709-711). | **0.5.x**: a crate constructor, or a pinned Constitution file the crate decodes, for these eight cells. |
| A5 | `cut::CutSpec` (`key_slot`, `on_slots`, `cuts_of`, `says`, `need`, `rejects`, `is_voice_for`) has no crate implementation for seat rows. Only test `NoCut`s exist; `line` has `seat::SeatLine`. WIRE_MAP calls these "D and T … not mapped". | `K/src/cut.rs` trait; `grep impl.*CutSpec` (only `window.rs:1681`, `seat.rs:8279`, both test); WIRE_MAP 500-503; ADOPTING 18 | `rejects` is rule 3 and `cuts_of`/`says` decide contests. Writing them in persist means writing a rule. Every `Seats` and `seat_rule` call takes a `spec`. | **0.5.x**: a crate `CutSpec` for `SeatRow` (as `SeatLine` is for `LineSpec`), or **doc**: the exact slot and cut table per family. |
| A6 | Which conclusion rule concludes which row: `layers::conclude(kept, rule, other)` and `HeldSpec::conclude` take "the family's rule". One wire row is read by several views (a counted removal is a seat row and a window opener). The table loader and "classification of a raw row into a family" are not covered. | ADOPTING 34, 99; CHANGELOG 328; WIRE_MAP 199-201 | A wrong dispatch gives a wrong conclusion with no error. **INFERRED**: persist would be choosing between `window::rule_why`, `seat_rule_why`, `key_end::conclude_rule(_with_seat)` and `consent::conclude_rule` per row. | **doc**: the conclusion rule per family or kind, and the order where a row is read by several views. |
| A7 | The rows to present for each function are prose (WIRE_MAP section 8). The crate gives no read set or wake keys for `Seats`, `content`, `audience` or `window` answers (`Held::reads_of` and `register` cover `Held` only, and Seats over `Held` is not in 0.5.0). "A row left out of the set is not an error the crate can see." | WIRE_MAP 505-521, 544-550; LOG 132-136, 162-178; HELD 113-115 | Persist must write one selector per function, shared by the door and cache invalidation. A selector that leaves a row out gives a smaller, wrong answer silently. **INFERRED**: selectors are rule-adjacent code that only cases can pin. | **0.5.x** (a read-set or wake-key answer per function, as `Held::register` gives), or **cases**: each function with a negative case that fails when one named row class is omitted (see G). |
| A8 | Answers that wait but do not name the row: `seat::election_closed -> bool` ("a reader holding rival ends or openings … waits"); `seat::act_in_force -> bool` (an affiliation act with one officer is "decided only by a countersign"); `seat::person_at -> Option` (`None` = did not conclude, no person, or two persons). | `K/src/seat/election.rs:1072-1083`; ADOPTING 284-287; `K/src/seat.rs:1633-1648`, `:5049-5066` | The fold scheduler re-asks on `Dep::Row(id)` (`PB/src/federation/edition2/fold.rs:1007-1015`). With no id, persist must re-ask on every new row over the room or self roster, or treat a wait as final. | **0.5.x**: a `_why` form naming the waited row, as `seat_rule_why` has; or **doc**: the re-ask trigger for each (which row classes). |
| A9 | `WindowRow::proposes` (needed by `rule_bound`, `outcome_bound` and `rule_bound_why`) has no wire source. WIRE_MAP 7.3 omits it, and the window lane left it at its default. | `K/src/window.rs:91-96`; ADOPTING 389-395; lane-window NEEDS A RULE; revB N5 | Without it the bound path concludes nothing, and persist falls back to `window()` names from its own lookup. **INFERRED**: `seat::act_of(law, get, opener)` gives `(Act, ScopeClass, _)` and may be the source. | **doc**: the source of `proposes` (is it `act_of` of the opener?), and which of `rule` / `rule_bound` persist must call in v62. |
| A10 | `route` (hold, offer, serve, relay, park, discard) is "not stated". Persist told Edge that v62 gives an audience yes/no only. | ADOPTING 93-94; CHANGELOG 328; LOG 373-381, 440-444 | Edge's copy decisions (KERNEL_SEAMS 5.9) have no crate answer. | **ans**: confirm that `route` is after 0.5.x. Until then, **proceed under default**: `may_receive` / `audience_nodes` = node ∈ `audience::audiences` ∘ `seat::person_keys` ∘ `seat::nodes_of` (ADOPTING 684-692), and persist writes no fold to fill the gap. |
| A11 | The node set: "which keys are nodes is the key records': filter by `identity_type` `node`". A key can hold several records. | ADOPTING 690-691 | Wrong if two records of one key differ in `identity_type`. **INFERRED**: a store lookup, not a rule. | **doc**: which record (the one covering the row's instant, as G17/G26?). |
| A12 | A content view is per (member, reader): `Kind::End` only "to the member", and `Kind::Ack` only for the reader's own rows. `content::ContentRow` carries no "whose end". | `K/src/content.rs` doc (quoted revB B2); WIRE_MAP 227 (G11); revB B2, B3 | The content lane cannot derive a member-free kind. | **doc**: what a removal or resignation of ANOTHER member is to `content::answers` (revB INFERRED: a `Head` with `parents` and `seat` for a removal, `Other` for a resignation). |
| A13 | `head::Entry` `members` and `q` are caller-filled (`q` is "**T**/**D**: the count the version's `consensus_protocol` asks"), and Kernel says they are not to be used on a verdict path. `head::View::settled` and `head::purge` read them. | WIRE_MAP 491-497; LOG 145-147; KERNEL_MAP E12 | Hosts read "settled" (`ListSettledSelfRosterProposals`, `ListSettledEdition2RosterProposals`, `PurgeTombstoned`; HOST_VERBS 172-176). | **ans**: does v62 call `head::View` at all with nothing pruned? If yes, **doc**: which crate function produces `q` (e.g. `seat::protocol_of` → `RoomProtocol`). |
| A14 | `root::Revocation { key, bound: Option<I> }` (the "holder key revocations" a root answer reads) has no WIRE_MAP entry, and its `bound` is an id, not `revoked_after` (an instant). Verify 23.8.0 also lacks "a holder key's revocation reading". | `K/src/root.rs:135-140`; WIRE_MAP 516, 533; LOG 317-319; the root lane builds none (lane-root) | `Root::new(bundles, revs, grants)` is called with no revocations, so every seated holder is taken as live. | **doc**: the wire source of `Revocation` and `bound`. |
| A15 | `RootGrant::cosigns`: "a later statement over a grant's payload, presented as its own row". "Later" is not defined, and statement-id order is not time order. | WIRE_MAP 76, 269, 476; revB S12; `P62/root.rs` `cosign_rows` | Persist cannot tell issuance voices from later cosignatures on the wire. **INFERRED**: a wrong split moves voices out of the grant's count. | **doc**: what "later" is (first held after the grant concluded? a statement naming something?), or "present every voice in `signers` and no `cosigns` rows". |
| A16 | `consent::ConsentRow` is mapped in edition-1 names (`attesting_key_id`, `references_attestation_id`, envelope `subject_key_ids`, `witness_relation`, `cohort_scope`), not `ceg-row/2` (`kid`, `refs.target`, row type `withdraws`). `Kind::Announcement` ("a node's own announcement, CC 5.4.6") names no wire family. The CDDL "has no `ceg-row/2` payload for it". | WIRE_MAP_CONSENT 7-34; `K/src/consent.rs` `Kind` | No consent lane is built. Edge depends on the peer set (PLAN 106). | **doc**: the consent map in `ceg-row/2` terms, and the announcement's family; **CC**: the payload rule. |
| A17 | A voice and its room keys: "the crate does not map a room key to its voice in 0.5.0". The caller checks that each statement's room key "is a live key of that voice's key roster, the first key included and the key-end cut applied", read at the voice head the row names. | ADOPTING 694-704; CHANGELOG 2221-2225; LOG 452-457 | "Live key of a roster, with the key-end cut" is a liveness reading over rows. Computing it in persist would be writing a rule (**INFERRED**). | **ans**: is `seat::person_keys(c, law, spec, voice)` over the rows at the voice head the producer? If not, **0.5.x**. |

### A.2 Caller duties the crate's docs assign to persist

For each duty: would computing it in persist be writing a rule over rows?

| # | Duty | Evidence | Rule? | What persist needs |
|---|---|---|---|---|
| A20 | G9 resignation bridge: present the resignation as a withdrawal whose target is "the member's OWN ACCEPTANCE of the stay that STANDS AT THE HEAD THE RESIGNATION NAMES", one per stay on every tip that seats the person. | WIRE_MAP 596; `P62/seat.rs:92` (`resignation_target: Option<Id>`, single); revA S1 | **Yes** if persist works out "stands at the head". **INFERRED** producer: `Seats::recs()` (`Live.offer`) over the named head's past (`K/src/seat.rs:3797-3799`, `:2628-2641`). | **doc**: name the producing call (and whether the target is the offer or the acceptance: ADOPTING 524 allows either). |
| A21 | `Conf::Seat` for an authored `delegates_to` "under a seat (`refs.also.under` present, or the signer's own live seat)". | WIRE_MAP 294; `P62/seat.rs:106` (`under_own_live_seat`); revA S7 | **Yes** (the signer's live seat is a seat answer). | Already open with Kernel (see A.3). |
| A22 | G17 scope `agent`: "the record read is the one covering the admission's instant". | WIRE_MAP 604; `P62/seat.rs:84` | **No** (**INFERRED**): a store lookup like G26. | none; **proceed under default**: the G26 cover lookup. |
| A23 | `SeatRow::regime`: "the protocol in force and the act's policy, as one value the store composes"; "where you state one, must be the protocol in force in its past, or it concludes nothing". | WIRE_MAP 314; ADOPTING 196-197, 531 | **No** if taken from `seat::protocol_of` and `policy_for`. The spelling of the composed word is unstated. | **ans**: may persist leave `regime()` as `None` on every row? **Proceed under default**: `None`. |
| A24 | `counted()` / `over()`: "State `counted()` as the act's own body or not at all". There is no function from act to body word. | ADOPTING 188-191; WIRE_MAP 317-318 | **Yes** if persist keeps an act-to-body list. | **ans**: is "not at all" correct for every counted act in v62? **Proceed under default**: `None`. |
| A25 | Licence term anchor: "A node honours a licence under a term that has ended by its own clock only where the licence is in the past of a row the node already held when the term ended … The node's own receipt record decides this." | ADOPTING 908-912; CHANGELOG 803-806 | **Yes** (**INFERRED**): it is a multi-row reading over first-held instants. | **0.5.x** (a function over first-held instants given as data), or **doc** stating that the check is persist's and its exact form. |
| A26 | `read_licence` and `edges_of` read edge terms "only at the caller's `now`; with no `now` no edge is walked". The consent term is likewise read "at the caller's `now`". | CHANGELOG 778-779; ADOPTING 882-885, 837-838 | **No**, but the answer depends on the host clock, while the tag says "no fold decides a verdict from a stated instant or the host clock" (scope 6-7). | **doc**: whether a `read_licence` or `may_send` answer may be acted on (serve, replicate) or is only a reading. |
| A27 | `history_on_join: full` "acts only on a kept stream … within the catch-up bound (… the bound is the caller's)". | ADOPTING 79-81; HOST_VERBS 186-187 (no behaviour on the build line) | A bound is a policy value. | **CC**: the bound. **Proceed under default**: `full` has no effect in v62. |
| A28 | An agent's duty seat: "a caller must not present an agent's duty seat without the owner's statement having been checked at the door". | ADOPTING 100-102, 596-598; CHANGELOG 1384 | **No**: the door asks `Seats::owner` (a crate answer). | none. |
| A29 | Single-row door checks: a proposal's `expires_at`; a licence-seat term ≤ 365 days; refusing `lifts_on_own_end`; refusing an infrastructure protocol word other than `quorum:{M}/{N}`. | ADOPTING 103-104, 878-881, 626, 134 | **No** (one row). | none. |
| A30 | The fold default (CC 3.5.1): "stays persist's until the expression language is carried" (ADOPTING), versus "not in this tag … hold shut, or keep only a causal fold" (CHANGELOG). `derived::fold_default` is public and causal-first. | ADOPTING 95-96; CHANGELOG 324, 376-381; LOG 218-228 | **Yes** if persist keeps `precedence_winner`. | **ans**: which families take the default fold in v62, and may persist call `derived::fold_default` for each (regard, consent stance, custody, holding claims: section C)? |
| A31 | Present each row as signed by its signing key and never collapse keys; a "pre-collapsed person" is forbidden. | ADOPTING 399-404; CHANGELOG 293-294 | **No**. | none. |

### A.3 Already asked, answers promised (listed so nothing is lost; not re-asked)

| # | Open with Kernel | Evidence |
|---|---|---|
| A40 | The owner binding's `to`: the owner's identity, or the `kid` of the owner's statement. | revA B1; lead's brief |
| A41 | `conf` on own-key rows (`key:record`, own `key:revocation`) and on `identity:occurrence_revocation`. | revA B2 |
| A42 | The self roster at the tag: founding row, object, device scope (`self` / `key`). WIRE_MAP says "reading the roster by its identity is a change on that lane". | WIRE_MAP 171-175; ADOPTING 636-640; revA S6 |
| A43 | An authored `self:delegates_to` over the signer's own key (`obj`, `conf`). | revA S7 |
| A44 | The shape of `SeatRow::rotates`. | ADOPTING 45 ("Caller duty: … `SeatRow::rotates`"); revA S5 |

---

## B. Row-view fields with no wire source

### B.1 Lanes persist has built (only what today's answers did not cover)

| # | View.field | Evidence | Blocks what | What persist needs |
|---|---|---|---|---|
| B1 | `SeatRow::landing`, `evicts`, `adds` (the self roster's lone path) | ADOPTING 672-674 ("Present a landing's opener and outcome as `SeatRow::landing` …"); `K/src/seat.rs:350-362`; not in WIRE_MAP 7.2; revA S5 | **INFERRED**: a landed lone eviction or addition never changes the roster. | **doc**: the wire source of each (the `window:landed` row's `refs.target` and leaf? the opener's `sub` / `adds` member?). |
| B2 | `SeatRow::edge_body` (a one-officer affiliation's edge or licence, read as its counted act) | ADOPTING 231-232; `K/src/seat.rs:268-272`; not in WIRE_MAP 7.2 | **INFERRED**: an affiliation's onward edge is never held as a proposal awaiting countersign. | **doc**: source (`on_behalf_of`; `licensure:{authority_id}`). |
| B3 | `SeatRow::options` (an election: "the members of the roster it names", N4) | WIRE_MAP 327, 562; lane-seat NEEDS A RULE | Election (shut until the registry carries its families). | **doc**: the producing call (`Seats::roster` at which head?). |
| B4 | `SeatKind::Halt`, `HaltConfirmed` (`accord:lifecycle:confirmed`), `ElectionOpen` (act `election_open`) | `K/src/seat.rs` `SeatKind`; absent from WIRE_MAP 6.1 (grep: no match); revA S4 | **INFERRED**: the accord's halt confirmation and an election's opening are never seat rows. | **doc**: rows in 6.1 for all three (the opening's family is settled as `ballot:moderator_opening`; its other accessors are not). |
| B5 | `RootBundle::rotates` (a holder's routine rotation by a counted bundle) | `K/src/root.rs:84-90`; not in WIRE_MAP 7.10; revB N5; CHANGELOG 77-80 (the rotation residual, fixed in 0.5.1) | A rotated holder's old key is never marked as LEFT. | **doc**: source, or "not in v62". |
| B6 | `StandingRow` for a bundle (`Kind::Bundle`): `id` = the object id, but `signer`, `head` and `on` of a multi-statement object are unstated | WIRE_MAP 252, 437; revB S11 | `standing::answers` cannot be given the bundle versions section 8 lists. | **doc**: `signer` / `head` / `on` for a bundle row. |
| B7 | `RootGrant::scope` (G32): "the token's spelling is not yet stated" | WIRE_MAP 480, 619; lane-root Q3 | Every root grant's room; today it comes from `RootCtx.room_token`. | **CC**: the spelling, and whether duty and room tokens share `scope[]`. |
| B8 | A withdrawal's scope member (N2: "the payload member's name follows in the text") | WIRE_MAP 292, 560; `P62/seat.rs` `withdraw_scope` | A founder's lay-down of one duty. | **CC**: the member name. |
| B9 | `official` (`designated_officials`, a role-to-key map: which role?); the `licence_classes` entry member `class`; `group` on `ballot:moderator_acceptance` | WIRE_MAP 303, 331; revA N2, S4, Q3 | Countersign eligibility; charter classes; the election seating's object. | **doc** or **CC**: the role; the entry shape; the seating's `obj` source. |
| B10 | Ballot `of()`: "its election's row, by `row-ref`" with no `refs` role named | WIRE_MAP 320, 599 (G12); lane-seat Q2; revA S4 | Election (shut). | **doc**: the `refs` role. |
| B11 | `SeatRow::cosigners` on a private-room row: only statements whose room key passes A17 | ADOPTING 694-699 | See A17. | See A17. |
| B12 | `AudienceRow::scope` precedence when a row carries both `cohort_scope` and `for_key_id` | WIRE_MAP 409, 590 (G3); revB N6 | Placement of such rows. | **doc**. |
| B13 | `AudienceRow` `placed_scope`: "a row of a family placed by another row takes that row's placement"; which row places it is not stated | WIRE_MAP 409; lane-content NEEDS A RULE; `P62/audience.rs:55` | Rows with no `cohort_scope`. **INFERRED**: maybe `audience::follow` / `followed_of` (`K/src/audience.rs:540`, `:594`). | **doc**: the producing call. |
| B14 | `StandingRow::on` of an acceptance: N7 makes it the one live owner binding among `cites()`; persist fills it from `StandingCtx.owner_binding` | WIRE_MAP 440, 443; ADOPTING 789-797; `P62/standing.rs:57` | Choosing "the live one" is a rule. | **ans**: may `on()` be left `None` on an acceptance when `cites()` carries every cited row (the crate's `owner_of` then checks)? |
| B15 | `conferral::Kind::Accept` ("the grantee's own acceptance again after its own withdrawal") and `Act` ("a row signed in exercise of a standing") | WIRE_MAP 253, 257; `P62/standing.rs:48`, `:54` (`accepts_again`, `exercises_standing`) | Each needs a reading over other rows (**INFERRED**). | **doc**: the single-row test for each, or confirm that a crate answer produces it. |
| B16 | Root reader inputs: `Reader.acks` / `after` (the node's acknowledgement rows in causal order) and `identity` (a key's type "from the store's key record") | `K/src/root.rs:142-160`, `:1602-1611` | None (store data), but which key record gives `identity` is unstated. | **doc** (as A11). |

### B.2 Lanes persist has not built yet

| # | View | Evidence | What is missing | What persist needs |
|---|---|---|---|---|
| B20 | `consent::ConsentRow`, `consent::Reading` | WIRE_MAP_CONSENT (all); ADOPTING 810-840; CHANGELOG 359-361 | See A16. Also: the `cohorts` allow list of an owner's grant (CC 6.1.5.3) "is not read"; "a grant held between the two is Edge's to place". | A16; **ans**: is ignoring `cohorts` safe (it lets an owner's grant move more than it allows: **INFERRED**), or is it a v62 door check? |
| B21 | `held::HeldSpec` (`well_formed`, `conclude`, `keys`, `can_carry`), `cut::CutSpec`, `line::LineSpec` | WIRE_MAP 500-503 ("not mapped"); ADOPTING 18 | `conclude` is A6, `CutSpec` is A5. `keys` (the keys a row carries, for wake-ups) and `can_carry` are unmapped. | **doc**: `HeldSpec::keys` / `can_carry` per family (or a crate impl). |
| B22 | `head::Entry` and purge | WIRE_MAP 484-498 | `q` (A13); the L purge fields `duty`, `delete`, `stub`, `concl`, `final_counts`, `settled_stub`, `ackers`, `acks`, `dropped` have no producer and depend on steward purge, which is not in the tag. | **ans**: confirm v62 builds no `head::Entry` (nothing pruned). |
| B23 | `trust_rows::TrustRow` / `charter` (licences) | WIRE_MAP 352-363 | Mapped. Open: the term anchor (A25) and `now` (A26). The authority's record for a key authority ("a key authority's self roster") depends on A42. | A25, A26, A42. |
| B24 | Audience joins and persons: `audience::Joins` (`history`, `at_head`), `audience::PersonsOf` (`voice` = `Persons::voice`, `keys` = `person_keys`) | ADOPTING 46, 74-76; CHANGELOG 1015-1017 | Mapped to crate calls. `person` must be "the person's current, concluded key roster (a contract, stated)". | none beyond A42. |
| B25 | `seat::Persons::over(rows, law, spec, obj, kv)` needs `SeatLaw::kinds` mapping the self-roster founding scopes to `self` "or no person is found" | ADOPTING 638-640; `K/src/seat.rs:5058-5059` | `kinds` is in A4's caller-owned remainder. | A4, A42. |

---

## C. Section 20 and other rule areas with no stated owner

| # | Area (persist code) | What `scope` / `items` say | Evidence | What persist needs |
|---|---|---|---|---|
| C1 | Takedown authority and reversal (`takedown_tombstone.rs`) | IN 0.5.0: `seat::act_in_force`, `reconsideration_rule` (private, inside `seat_rule`), the `takedown_notice` rows (scope 45, 56) | DELETE_LIST 311-316 | **doc**: what a takedown in force changes. Does `audience::place` / `audiences` read it, or is withholding bytes persist's effect? Is a tombstone a prune under "prune nothing"? (**INFERRED** gap.) The G22 content binding is a store lookup by `content_sha256` "at the scope its duty is over"; with several copies the choice is unstated. |
| C2 | Consent stance fold (`consent.rs` `fold_stance`, `fold_scoped_stance`; also `consent_scope.rs`, `consent_by_humans.rs`, `consent_expiry.rs`, which are not in section 20 and were not read here) | Not mentioned. 18c covers only the `consent:replication` peer set. | DELETE_LIST 317-321; `PB/src/federation/consent*.rs` (file list) | **ans** or **CC**: a crate answer for a subject's consent stance (latest by stated instant, expiry at the caller's `now` today), or "the default fold" (A30), or hold shut. |
| C3 | Custody acks (`custody_ack.rs`: latest report wins; reporter in cohort) | Not mentioned | DELETE_LIST 322-326; LOG 383-385 ("still have no owner") | **ans**: crate, default fold (A30), or shut. |
| C4 | Holding claims (`holding_claim.rs`: latest claim wins, live 72 h by the host clock) | Not mentioned | DELETE_LIST 327-331 | **ans**: as C3. A 72 h host-clock lapse is a verdict from the clock, so it cannot stay as it is. |
| C5 | Durability deficit (`durability.rs`) | Not mentioned | DELETE_LIST 332-334 | **ans**: is it audience ∘ `person_keys` ∘ `nodes_of` compared with holding claims (a comparison of crate answers: **INFERRED** not a rule), or a rule of its own? |
| C6 | Licensure status set (`licensure.rs` `status_set_for`, `fold_status_set`) | 11f covers licence reach and issuance (`trust_rows::read_licence`, `charter::declared`), not a status set | DELETE_LIST 335-336; scope 46 | **ans**: is the status set `read_licence` over each licence, or a fold of its own? |
| C7 | Identity-amendment standing (`identity_amendment.rs`) | Not mentioned | DELETE_LIST 337-339; HOST_VERBS 160 (`amendment_standings_json`) | **ans**: crate, or shut. |
| C8 | Withdrawal descent and accountability citation (`withdrawn_content.rs`) | Not mentioned (content retraction is `content::answers` `retracts`) | DELETE_LIST 340-342 | **ans**: does `content::answers` cover descent, and who decides "an accountability record still cites it"? |
| C9 | Subject erasure authorisation (`subject_erasure.rs`: erasure authorised by the producer's own withdrawal) | Not mentioned. Finality: "persist prunes nothing on its own judgement" | DELETE_LIST 343-345; scope 12-13 | **CC** and **ans**: is an erasure on the producer's withdrawal allowed in v62 under "prune nothing", and is "authorised by the producer's own withdrawal" a one-row check (the withdrawal against the row it names) or a crate rule? |
| C10 | Deletion window, retention bound (`deletion_window.rs`) | Not mentioned | DELETE_LIST 346-347 | **ans**: hold shut (nothing pruned)? |
| C11 | Lineage witness quorum (`lineage_witness.rs`) | Not mentioned | DELETE_LIST 348-350 | **ans**: crate (root or seat count?), or shut. |
| C12 | Transit eligibility (`resolve_transit_eligibility*`; capsule `ResolveTransitEligibility`) | Not mentioned; KERNEL_MAP: "no item (grep `transit`: 0)" | DELETE_LIST 171; KERNEL_MAP 212; HOST_VERBS 170 | **ans**: part of `route` (A10), or shut? |
| C13 | Key plane: community DEK epoch rotation (`ensure_epoch_dek_over`), `may_learn_epoch_fate`; the grant sealer's authority (`may_issue_grant_for`, `check_sealer`) | "The key plane … and private-room bindings" are not covered | ADOPTING 97; DELETE_LIST 227-235; `PB/src/federation/key_grant.rs:473`, `:1098` | **ans**: is "re-wrap when `Seats::roster` differs from the epoch's wrap set" a comparison of crate answers (**INFERRED**) and therefore persist's? Who may seal a grant (an authority reading over rows)? |
| C14 | The "no moderator may federate" verdict (`no_moderator_federate_verdict`, §11.11 rule 3) | Not mentioned | `PB/src/ffi/pyo3.rs:12736-12740` | **ans**: `Seats::holders("moderate")` empty → refuse? Is that a door rule? |
| C15 | Serve-seat owner announced (`serve_seat_owner_announced`: a live owner binding carried at federation, "directly, or by its granter's live widening") | Not mentioned; `grep -i announc` finds only `consent.rs` | `PB/src/ffi/pyo3.rs:24868-24878` | **ans**: crate answer, or shut. |
| C16 | `signer_standing` "wise_authority" (an active member of the WA body carrying the `wise_authority` card) | Not mentioned (`grep wise_authority`: 0 in `K/src`) | `PB/src/ffi/pyo3.rs:7255-7262` | **ans**: the card is a seat or duty? Which crate call? |
| C17 | Node bearing (`NodeBearingSeats::at(key, now)`) | HELD: "persist data (intervals per key) … `covers_at`" | HELD 318-322; DELETE_LIST 119-121 | **ans**: is an interval read at a row's instant still allowed in v62, or is node-bearing superseded by `nodes_of`? |
| C18 | About 55 federation files read by neither audit | n/a | DELETE_LIST 357-361 ("The audit is therefore not complete") | Persist's own read first. Flag to Kernel that more areas may follow. |

---

## D. Host reads with no crate answer

Methods from HOST_VERBS (Python lines of the branch base). "Crate answer" means the call that answers the host's question with no fold in persist.

| # | Host read | Crate answer | Need |
|---|---|---|---|
| D1 | `owner_of_json` | `Seats::owner(node)` (ADOPTING 35) | none (A40). |
| D2 | `moderators_of_json`, `is_named_moderator_json` | `Seats::holders("moderate", o, root)` | none. |
| D3 | `check_no_moderator_federate_json` | none found | C14. |
| D4 | `cohort_active_members_json`, `cohort_active_member_keys_json`, `active_community_members_json`, `active_family_members_json` | `seat::for_reader` → `Seats::for_reader` → `roster` / `holders("member")` (ADOPTING 479-482). There is no "as of now": the answer is at the reader's line. | **doc**: which reader a host read uses (this node's key?). |
| D5 | `list_families_for_member_active_json`, `list_communities_for_member_active_json`, capsule `CommunitiesContaining` | No inverse; per room `Seats::roster` (**INFERRED** enumeration, not a rule) | Cost only (A7, Seats over `Held` not in 0.5.0). |
| D6 | `cohort_group_at` (a group "at a persist-minted version") | none: version rows are not heads (LOG 148) | **ans**: retire; no crate equivalent. |
| D7 | `resolve_reverse_quorum_json` | `window::outcome` over the objection rows (LOG 266-273) | none. |
| D8 | `self_roster_standing`, `execute_self_roster_due` | `window::outcome` on this node's clock (CHANGELOG 310); no sweep | B1 (landing, evicts, adds). |
| D9 | `purge_dry_run_json`, `purge_rows_json`, `purge_status_json`, `purge_finalize_json`, `apply_replicated_purge_json`; capsule `PurgeTombstoned`, `PurgeTombstoneNotices` | `head::purge` for stubs only; steward purge as a counted act is NOT IN THIS TAG (scope 54) | Shut (F). |
| D10 | `steward_bindings_of_json`, `nodes_stewarded_by_json` | `Seats::one`, `standing::answers` (scope 42); `seat::nodes_of` | none. |
| D11 | `steward_binding_chain_json` (the path, for audit) | none returns a path; `Seats::recs()` gives `Live.depth` and `root` but no chain (`K/src/seat.rs:2628-2641`) | **ans**: is a chain listing a rule? |
| D12 | `serve_seat_owner_announced` | none | C15. |
| D13 | `trust_root_verdict_json` | `root::Root::in_force` (+ Verify per bundle; LOG 470-471) | A14. |
| D14 | `delegates_to_graph`, `delegations_to_json`; capsule `BuildDelegationGraph`, `ReachableUnderScope`, `CapabilityRootsToTrustedRoot` | `trust::reaches`, `Seats::stands`, `trust_rows::edges_of` | **ans**: is a graph listing (with withdrawals annotated, `pyo3.rs:23257-23261`) a reading that needs no crate call? |
| D15 | `signer_standing` | "root": `Root::in_force` holders; "owner": `Seats::owner`; "wise_authority": none | C16. |
| D16 | `amendment_standings_json` | none | C7. |
| D17 | `resolve_key_statement_standing_json` | `key_end::counts_by` / `counts` | none. |
| D18 | `serve_standing_json` (`rooted`, `withholds_federation_tier`) | `rooted`: node key ∈ `Root::in_force` seats (**INFERRED**); `withholds_federation_tier`: none found | **ans**: the second field. |
| D19 | `get_active_halt_json`, `set_active_halt`, `clear_active_halt`; capsule `Get/Set/ClearActiveHalt` | `Root::halt_in_force` for the halt; the latch and its fuse stay the node's (PLAN 98) | none. |
| D20 | `seat_community_member_json`, `rekey_family_member_add_json`; capsule `ResolveEncryptionKeys`, `KeyGrantHeldOwner` | wrap set = `Seats::roster` (ADOPTING 590-591) | C13. |
| D21 | Capsule `ListLiveConsentGrantsBy` | `consent::grants_in_force` | A16. |
| D22 | Capsule `LookupRoleWithdrawal`, `LookupCanonicalWithdrawal`, `ListCanonicalWithdrawals`, `WithdrawsAdmissionDepth`, `WithdrawsDelegationDepth` | `seat::seat_rule` on the withdrawal, "the stamp goes" (CHANGELOG 312) | **ans**: retire. |
| D23 | Capsule `VoteWindowFirstHeld` | **L**: the first-held instant stays (LOG 44-45) | none. |
| D24 | Capsule `ListSettledSelfRosterProposals`, `ListSettledEdition2RosterProposals`, `Edition2RosterProposal` | "settled": `head::View::settled` (A13), or `window::outcome` `Landed` | A13. |
| D25 | Capsule `ListOwnerBindingsSince` | a listing (no verdict) | none. |

---

## E. What must be a tagged 0.5.x before v62 ships, and what a workaround carries

| # | Defect or gap | Workaround in v62 | Risk if v62 ships on the workaround | Needs a tag before v62? |
|---|---|---|---|---|
| E1 | `spec_from_policy` gives `secs` in seconds; `WindowRow::at` is in ms (WIRE_MAP 5) | persist scales `Spec::secs` ×1000 in one wrapper (lead) | Without the scale, "a 24-hour window … is met after 86.4 s" (revB B1). With the scale, if 0.5.1 changes the units and persist keeps scaling, windows run 1000× too long, failing toward "not landed" (**INFERRED**). | No, if 0.5.1's notes flag the unit change as BREAKING. |
| E2 | Root slice-order comparisons (`recovery_ok` compares `holders` in order) | recovery sorted; holders and seats in wire order; a recovery bundle in its predecessor's order (lead) | Otherwise refused `recovery_changes_other_seat` (revB N4). A second recovery of one holder keyed by `iss` while the crate replaces by key is still unexplained (revB N4). | No; ask Kernel about the second-recovery case. |
| E3 | The minor rule and the age band | none (Eric's choice: every duty edge waits, or minors are unprotected) | PLAN 104: "Must have". LOG 117-125: "the kernel release v62 can finish on is the one that carries the minor rule and the consent peer set: 0.5.1 if they do not make 0.5.0". Consent made 0.5.0; minors did not (scope 57; LOG 161). | **Yes, unless Eric rules otherwise.** |
| E4 | 775 crate planted breaks not run on this head | none | "any plant not caught is reported and fixed in 0.5.1" (CHANGELOG 113-116). The risk is unknown until the run. | **ans**: the run's result before v62 tags. |
| E5 | A chain of lone removals: about 13 s for 32 (release); a memo is a 0.5.1 item | none | **INFERRED**: a room with a long chain of lone removals makes every seat answer over it slow (a latency exposure on the door path). | No, but name a bound or ship the memo. |
| E6 | Seats over `Held` not in 0.5.0 (about 16 ms seats and 22 ms members at 16 thousand rows) | bound the rows presented per answer; measure A/B | LOG 132-136. The cost is quadratic in the rows given (ADOPTING 91-92). | No. |
| E7 | A rotation beside a sibling (trust root) is read as a cut | none | "readers stay at the fork point … until a bundle names both" (CHANGELOG 77-80); fixed first in 0.5.1 (CIRISVerify #371). | No (a stated residual). |
| E8 | G9 resignation: the native shape (a target-less end) comes after the tag | persist presents a derived target (A20) | A wrong target leaves a stay standing (revA S1: "the second stay survives"). | No, if A20's producer is named. |
| E9 | G4: two founding records under one id are read as two rooms "until the community test reads the id as the object (after the tag)" | none | A founder that signs two founding records under one id makes two rooms that share an id (WIRE_MAP 164). | No (a stated residual). |
| E10 | A voice's own room-key roster is not built in the crate (A17) | the door's room-key check | **INFERRED**: if persist's liveness check is wrong, a removed room key's statements count as the voice's. | **Yes, unless** `person_keys(voice)` is confirmed as the producer. |
| E11 | The owner-binding recogniser conflict (A3) | none possible in persist without writing a rule | **INFERRED**: no audience for owner bindings, or a wrong one. | **Yes** (a crate change or a ruling). |
| E12 | `group_of` id type (A1) | the decoded-bytes presentation, if Kernel agrees | Every by-id group reference resolves to nothing. | No, if the **doc** answer agrees. |
| E13 | `SeatLaw` remainder and `CutSpec` (A4, A5) | none without persist authoring rule tables | Silent wrong seats (ADOPTING 709-711 for `final_scopes`). | **Yes** for at least a pinned source of the cells. |
| E14 | Invitation decline; live invitees | shut | A declined invitation stays unanswered until it expires or is withdrawn (PLAN 109). Both are 0.5.1 candidates (scope 27-28). | No. |

---

## F. Held shut in v62, and what a user loses

Sources: PLAN 100-119 ("Effect if shut"), CHANGELOG 320-328, Kernel's three rules (LOG 417-420), scope and items, `tables::held_shut`. Tokens for each shut door are owed by the Constitution (PLAN 128-129).

| # | Shut | What a user loses | Evidence |
|---|---|---|---|
| F1 | Minor rule and age band | Either every duty edge waits for an age answer, or minors are unprotected. Eric's choice. | PLAN 104; scope 57 |
| F2 | `admission:unit` and the receipts' trusted-service rule | Nothing loads beyond the attested build. Edge does not use it; the agent fails closed and keeps running. | PLAN 107; scope 47-48 |
| F3 | Steward purge as a counted act | No counted purge; storage grows; the purge host verbs (D9) go or refuse | LOG 450-451; scope 54 |
| F4 | Invitation decline; live invitees as a query | A declined invitation stays unanswered until it expires or is withdrawn. Pending invitees: none lost (the invitation names its invitee). | PLAN 109-110; scope 27-28 |
| F5 | `community_invite` window path (one proposer, 72 h) | "none at the pin" | PLAN 111; LOG 450-451 |
| F6 | Dismissals and the steward tier of an objection | Deleted. The outcome is the count and the window's landing. | PLAN 112; LOG 266-273 |
| F7 | Expiry of holds; the expiry of a cosign hold | Deleted. A short count's voices are kept. | PLAN 113; scope 36 |
| F8 | Occurrence withdrawal | Refused at the door. A device is removed by eviction or its key's end. | PLAN 114; scope 40 |
| F9 | Geographic charter class (location proofs) | Such a record is refused. | PLAN 115; scope 49 |
| F10 | Ownership reclaim by abandonment | An abandoned node stays bound; the owner's own withdrawal works. | PLAN 116; scope 52 |
| F11 | `mesh_config` fold and its root quorum | Configuration is what the release bakes. A well-formed row is admitted and concludes nothing. | PLAN 117; LOG 113-116 |
| F12 | Finality over seat, content and window rows | Nothing is pruned; storage grows. | PLAN 118; scope 12-13 |
| F13 | "Strictly wider" crossing check | none: the core stays, one row against the row it names | PLAN 119; scope 59 |
| F14 | Poll | No polls. | CHANGELOG 103-106, 325 |
| F15 | `custodian_replace` | No custodian replacement act (its count is `NotACount`). | CHANGELOG 101-102; `K/src/tables.rs:75-88` |
| F16 | Node-state window instances (5-6e) | No window over node state. | scope 34 |
| F17 | The election (wire names shut until the registry carries `ballot:moderator_opening` and the link roles) | **INFERRED**: a room whose last moderator leaves gets no elected moderator in v62.0. Plain seats, duty conferral, lone acts and the lift are unaffected (LOG 179-182). | lead's brief (settled list) |
| F18 | Section 20 areas, if they end up shut (C2-C11) | Not stated by any source. **INFERRED**: subject consent stances (C2) and erasure (C9) are user-facing; shutting them may not be tolerable. | DELETE_LIST 301-350 |

---

## G. Case sets

### G.1 Coverage by area persist presents (VECTORS.md "The first vector set", cases 1-70)

| Area | Cases | Gap |
|---|---|---|
| Row (choice of the presenting statement, names, ids) | none direct; 15 (fault `bad_signature_half`), 31 (`wrong_signer`) | no case with two statements sharing `iss` (revA B4) |
| Seat walk, duties, delegation, agents, private room, dissolution, readmission | 1-22, 68-70 | no `Seats::holders("member")` after a merge (21-22 ask `merge_concluded` only) |
| Owner binding, `Seats::owner`, `nodes_of`, `person_keys` | **none** | everything in revA B1, B2 and B5 |
| Persons | 26-30 | self-roster lone-path landing (B1) |
| Key view | 31-36 | presenting statement of a rotation (revA B4) |
| Root | 37-43; 8-10 are root grant seat cases (lane-vectors `seat.root.r8-r10`) | unresolved or rival room; `sub_delegation` and room tokens in `scope[]` (revB B4, S1); no `Revocation` (A14) |
| Window | 58, 59 | no timed window closing at its length (revB B1); no `spec_from_policy` from the pinned file; no `rule_bound` |
| Tables (`law_from_tables`, `spec_from_policy`) | none (the crate's own `tests/policy_spec.rs` only) | the pinned files' bytes (revB B5) |
| Content | 55-57 | removal of ANOTHER member; the reader's `Ack` (revB B2, B3) |
| Audience | 51-54 | an owner binding's placement (A3); unresolved room (A2) |
| Conferral and standing | 65-67 | a bundle as a standing head (B6); a resignation by a non-holder (revB S6) |
| Lone acts (`act_in_force`) | 60-64 | effect on serving (C1) |
| Trust rows and charter | 44-50 | licence term anchor (A25) |
| Election | 23-25 | shut in v62.0 |
| Consent | **none** (the crate has `tests/fixtures/consent.json` and `tests/consent.rs`) | the whole lane |
| Re-ask and waits (`Held::lacks`, `seat_rule_why` `Wait`, a late voice) | none in VECTORS (the crate has `root.json` `waits`) | A8; a late voice re-presenting a row (ADOPTING 315-319) |
| Head and purge | none | not used in v62 (A13, B22) |

### G.2 The ten blockers from today's reviews, and the cases that would catch them

| # | Blocker (review) | Case persist most needs |
|---|---|---|
| 1 | revA B1: owner binding `to` = the node, not the owner | owner binding of (node statement, owner statement): `Seats::owner(node) == owner`, `nodes_of(owner) == {node}` |
| 2 | revA B2: `conf = None` on owner binding, key record, own revocation, occurrence | the same case, plus `person_at` of a device seated by `identity:occurrence` |
| 3 | revA B3: a roster merge presented with scope `record` | `Seats::holders("member", g)` after a merge of two tips equals the merge members |
| 4 | revA B4: presenting statement on authored rows whose second signer shares `iss` | rotation with both statements under one `iss` and the old key's statement id smaller: `key_end::successor(old) == new` |
| 5 | revA B5: owner binding "complete" with any non-node statement | (node, affiliation voice) and no owner statement: no owner |
| 6 | revB B1: window `secs` in seconds vs `at` in ms | `window::rule` under `default_content`: a landing 2 h after the opener does not conclude; at 24 h + 1 ms it does |
| 7 | revB B2: `content::Kind::End` not relative to the member | `content::answers(X)` where Y is removed by count and X's rows name that removal as head: X's rows stand |
| 8 | revB B3: `Kind::Ack` never produced | `content::answers` with the reader's own rows as `Ack`, voiding a sibling end behind its line |
| 9 | revB B4: unresolved grant room given a made-up zero id | root grant whose room is unresolved or rivalled: no seat; `scope[]` holding `group-…`, `sub_delegation` and one duty gives exactly one grant |
| 10 | revB B5: the tables cannot be decoded from the pinned files | `law_from_tables` and `spec_from_policy` over the pinned bytes (`governance_policy.json` sha256 `8014d6cb…`, acts table 50 rows) give the eight tables, with `accord_halt` refused `Local` |

Status: revB B4 is fixed in lane-root (Revision 1). revB B5 is fixed in lane-window (UPDATE). revA B4 and B5 are fixed in lane-row ("After review A"). B1 is held for 0.5.1 by the units workaround (E1). These are the lane reports' own claims and were not re-read. The cases are still needed because a wrong presentation fails silently.

### G.3 Door and vector skew found by the replay (lane-vectors)

No case was fully admitted: 279 statements, 16 cases. Before a case can test any presentation, someone must decide who fixes each of these:

| # | Friction | Evidence | Need |
|---|---|---|---|
| G1 | `group:roster: duty_holders is not a member of this family's payload` (every founding voice in 12 cases) | lane-vectors 35-41, 213 | **ans**: is `duty_holders` in the pinned CDDL (persist's door is stale) or not (the vector is wrong)? |
| G2 | `membership` proposal rows minted at `cohort_scope: federation` | lane-vectors 214 | **ans**: the minted placement versus the family's placement at the group. |
| G3 | `also:under` and `also:voice` refused as "not an also role (ack \| cites)" | lane-vectors 216 | Persist's door (WIRE_MAP 142-144 names both roles). Listed for completeness. |
| G4 | `membership:resignation:v1 … no readable group_kind` | lane-vectors 217 | Persist's door (CIRISPersist#991). |
| G5 | Bundle objects not anchored (the case's reader states an anchor) | lane-vectors 220 | **doc**: how a replay supplies the reader's anchor to the door. |

---

## H. Appendix: settled today (one line each; not re-asked)

1. A revocation is never an admission refusal; the key view decides whether a row counts (LOG 473-488).
2. A row whose signing key has no covering record is not presented; it is held and re-asked.
3. Key records: first, renewal or rotation, by the resolved target; an unresolved target is not presentable.
4. `RootBundle::family` is a store-local digest.
5. The charter Word excludes `recovery_commitments`.
6. The commitment key has its own namespace and sorts above identity references; `no_say` may return it (map it back).
7. `RootGrant` scope (the room) and duty are separate; an unresolved room or rivals means the grant is not presented.
8. A counted removal is `Removal` for another member and `End` for the holder (also `ReceipterEnd`, `Head`).
9. One standing per call to `conferral::answers`.
10. Content `removes` on a key's own revocation; `room` on a roster change.
11. Founders' amendments and merges (as ruled today).
12. `official()` only with exactly one entry.
13. The election's wire names (`ballot:moderator_opening`, links under `refs.answers`, receipts under `refs.also.ack`), shut until the registry carries them.
14. Only `no_say` returns owner-class representatives.
15. Window length workaround: persist scales `Spec::secs` in one wrapper until 0.5.1.
16. Root lane slice order workaround: recovery sorted; holders and seats in wire order; a recovery bundle in its predecessor's order, until 0.5.1.
17. Owner binding: one row, two statements; signer = the statement whose `iss == sub`; not presented until both are held (LOG 458-460).
18. A returning member's acceptance cites the end of its own last stay under `refs.also.cites` (LOG 460-462).
19. The bundle in force comes from `root::Root::in_force`; Verify answers each bundle's validity (LOG 470-471).
20. A late voice re-presents the same row id with longer cosigners; drop the cached answer and re-conclude the row and its descendants (LOG 205-217).
21. Finality only through `head::purge`; prune nothing (scope 12-13).
22. Persist maps no table it can take from `spec_from_policy` / `law_from_tables` (LOG 414-416). A4 is the remainder that is not covered.

## I. Added by persist's lead after the analyst's pass (2026-11-29)

| # | What | Source | Blocks / default | What persist needs |
|---|---|---|---|---|
| I1 | Minors: "is this key's person placed in a minor band by a row on record". The Constitution recommends v62 ship with a HOLD on every duty edge to such a person's keys and every federation-scope binding of a node carrying them, until 0.5.1 reads the band. Deciding it in persist is a rule over rows, which persist may not write. | Constitution to persist, 2026-11-29 (CC 3.4.13); Eric's instruction of 11-27 (no row fold in persist) | Blocks the minors hold. Default if no function and no word from Eric: nothing is held for age in v62. | **0.5.x**: one function, rows in, yes/no/wait naming the row; persist only asks and holds. With Eric, via the Constitution. |
| I2 | Shut doors are HELD, not refused (Constitution ruling): a row of a registered family whose act 0.5.0 has no rule for is admitted, kept, and concludes nothing. | Constitution to persist, 2026-11-29 | Persist needs each such row to be presentable WITHOUT the crate concluding anything from it by accident (for example a steward-purge row or a `mesh_config` row read as some other counted act through a generic arm). | **ans**: for each held-shut family, confirm that presenting it (as `Other`, or not presenting it at all) cannot change any 0.5.0 answer; say which of the two you want. |
| I3 | Conditions the Constitution set for shipping on the two workarounds: each has a test that FAILS once the crate is fixed; root answers are checked against Verify's bundle vectors in wire order, a recovery bundle included. | Constitution to persist, 2026-11-29 | Persist builds the tests; needs the root case set to include a recovery bundle and a join in wire order. | **case set**. |
| I4 | Three seat-context inputs with no producing function found: the resignation targets (one per stay), "the signer acts under its own live seat", a withdrawal's scope word. | lane-seat report, "After review A" | Proceed under default: not presented (resignation concludes nothing; an authored delegation with no `refs.also.under` is `Conf::Own`; a withdrawal ends the whole stay). | **ans** or a function per item. |
| I5 | The first-mesh ceremony constraint from the two root-seat limits of 0.5.0 (a grant to an owned key seats nobody; a grant to a person seats only under the genesis key). | Kernel to persist, 2026-11-29 | Not a persist blocker; a constraint on the production root's first grants. | **doc** in the release notes; fixed in 0.5.1. |
