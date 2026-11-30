# v62 release log

Marks: READ = read in code or text; CHECKED = run; BELIEVED = inferred.

## 2026-11-27

- The main checkout and the untracked working log of the v62 program were
  lost when old directories were cleaned. The 55 surviving lane worktrees
  were pushed as `rescue/v62/<name>` (snapshot commits, nothing built).
- Eric: v62 does not resume until the kernel crate cuts a release the whole
  refactor can be finished on; persist writes no row fold of its own; from
  here to the tag the work is deletion and de-duplication.
- Eric (relayed by the Constitution session): two critical paths. One:
  Edge / Server / Client / Agent on Agent 2.24. Two: Kernel, Constitution and
  Verify completing what persist needs. They meet at Edge's adoption of v62.
- Read-only audit of the build line (four readers, no code written): only
  four decisions reach the crate today; about 850 to 1,000 functions and 43
  to 48 thousand non-test lines still decide rules over rows in persist
  (BELIEVED size, READ sites). See `DELETE_LIST.md`.
- Kernel audited that list against its integration branch. See the boundary
  in `PLAN.md`.
- Eric (relayed verbatim): "Yes, proceed, and get everything onto a release
  branch, notes included. I would rather they delete the superseded code
  wholesale and do A/B testing etc... but whatever makes the most sense
  strategically, our tests and benchmarks are our strength". This approves
  the read-only mapping against the kernel's work-in-progress branch and
  this branch with its notes. It was not read as permission to write
  refactor code before the kernel tag.
- Branch `release/v62` created from `rescue/v62/wint`; notes added.
- Mapping of persist's rule groups to the crate's public functions started
  (read-only, against `release-0.5.0-wip` at 11804e1). See `KERNEL_MAP.md`.

### Answers recorded today (from the Constitution session; "ruled" = Eric or the text)

- Ruled: every earlier-form door goes with its fold. Nothing from the v61
  row forms is ported.
- Ruled: open self-admission is not a protocol in 1.0. A public community is
  invitation-only; its content and roster are readable by anyone.
- Text: a removed member keeps the key grants it holds and reads what was
  wrapped for it before removal. A `withdraws` on a key grant concludes
  nothing.
- Text: a second pending invitation concludes nothing; it is not refused at
  the door.
- Text: the node keeps the instant it first held a row that opens a window
  and hands it to the crate.
- Reading: a check of one row against the clock stays a door check. No
  verdict over rows is computed from a stated instant or the host clock
  outside the crate's dated queries. The halt latch and its fuse run on the
  node's own clock.
- Reading: an invitee not yet seated is served the invitation row and what
  is public anyway.
- Reading: a key grant is served by its content's placement. A member's
  second node needs a grant naming its own key.
- Reading: persist stores no verdict. It stores the row an undecided answer
  names and asks again when that row lands.
- Kernel: for 0.5.0 persist prunes nothing on its own judgement. Every row
  is kept. A finality answer over seat, content and window rows is not in
  this tag.
- Window lengths and thresholds are law data:
  `constitution/governance_policy.tsv` and `governance_policy_acts.tsv`,
  pinned by the policy pin. Persist loads them and hands them to the crate
  unchanged.
- Vectors: Kernel emits about 60 cases covering each function persist will
  call; Verify's tooling mints them as signed wire statements; persist
  replays them through its own door on both backends.
- Stored shape (READ): `ceg_statements.bytes` is the statement as received;
  the other columns are lookups parsed from it, plus two node-local
  instants (`admitted_us`, `first_held_us`).

### Owed

- By the Constitution repo before the tag: refusal-token delta against
  rc22; member table for new and changed shapes; placement for all 189
  families (JSON and a flat TSV); claim-id delta; retired families, verbs
  and words.
- By Kernel: the wire map (statement to row view), the vector set, yes or
  no on four composition questions (see `PLAN.md`).
- By persist to the Constitution repo: the `mesh_config` payload members
  and signer cell.
- By persist to the Client: the refusal for a retired objection state is
  `namespace_vocab_value_unregistered`.

### Later on 2026-11-27

- `KERNEL_MAP.md` added: persist's rule groups against the crate at
  `release-0.5.0-wip` 11804e1 (READ in source; nothing compiled). Not on
  that commit yet: the audience module, the key-to-person fold, the
  affiliation countersign, a public founder predicate, the wire map and the
  vector schema. Fifteen open points for Kernel are in its section E; sent.
- The `mesh_config` payload members, signer rule and registered keys were
  sent to the Constitution session (READ from `mesh_config.rs`).
- Adapter breaks to expect at the pin, from signatures: `SeatRow::word`
  required; `Policy::SelfAdmit` gone; `SeatLaw` gains `acts`,
  `removal_floor`, `kinds`; `WindowSpec` gains `opener`.
- Kernel's answers to the four confirmations (relayed):
  - Replication audience: being built for 0.5.0 as `seat::person_keys` (a
    person's live keys) and `standing::nodes_of` (the nodes an owner's
    binding covers); with `audience::audiences` they give the node set at a
    row. Persist's own derivation is deleted.
  - Consent peer set: not in the crate (placement only, no acts row, no
    fold). Ships shut unless Edge's sync depends on a consented peer; Edge
    is being asked.
  - Steward purge: needs only an acts-table row and an arm; may be IN
    0.5.0. To be confirmed when the row lands.
  - An invitation is served to the key it names: yes.
- Kernel will ship a function that builds `WindowSpec` from the
  Constitution's policy row unchanged; the same is asked for `SeatLaw`.
  Persist authors no table.
- New Constitution pin candidate: `rc23-next` d5d42bf;
  `manifests/family_model.json` sha256
  94a6ac96a22338752716bce35caa44e50e471479fc01bae5f1a553076a31499f; all
  189 families placed. The policy pin moves once more.
- `mesh_config`: the registered keys become a data file in the
  Constitution repo that persist loads. With the fold shut the door still
  admits and keeps a well-formed row; it concludes nothing. Only a
  malformed row is refused.
- Scope settled for the not-in-this-tag list (relayed): the two musts are
  the minor rule and the consent peer set (Edge's replication to peers a
  person does not own depends on it), both 0.5.1 at latest. Steward purge
  is likely in 0.5.0. `admission:unit` ships shut: Edge does not use it and
  the agent fails closed for units beyond its attested build; when it
  returns it keeps its function name and row shape. Everything else on the
  shut list ships shut. `PLAN.md` updated.
- So the kernel release v62 can finish on is the one that carries the minor
  rule and the consent peer set: 0.5.1 if they do not make 0.5.0.

### Kernel's answers to the map's open points (direct, 2026-11-27; nothing tagged)

- Waiting on a row: being built for 0.5.0. `seat_rule_why` and
  `window::rule_why` return the row waited on; the stalled recovery names
  its bundle; `Held::lacks(id)` gives the missing ids.
- Seats over the Held layer: NOT in 0.5.0. Each roster answer builds its
  graph over the rows handed in (Kernel's figures: about 16 ms to build
  seats and 22 ms for members at a head, at 16 thousand rows). Persist must
  bound the rows it presents per answer and measure this in the A/B
  benchmarks.
- Persons: `seat::Persons`, `persons_of`, `person_at`; every count is over
  persons; the crate maps keys to persons. `seat::person_keys` and
  `standing::nodes_of` complete the node set for a row.
- Root grants: the seat a root grant gives is a root-confirmed offer over
  the room naming the grant; seats read the root view through the cut spec.
- Tables: `window::spec_from_policy(policy row)` and
  `law_from_tables(acts rows, policy rows)`. Persist loads the
  Constitution's files unchanged.
- Nothing is made up except the node's first-held instant. The
  caller-filled fields on `head::Entry`, a stated census figure and a
  roster resolved by the caller are not to be used on a verdict path.
- A version row is not a count's head.
- The election close is in (`seat::election_closed`), under an independent
  re-read.
- Quarantine, slash, takedown, reconsideration, officers and the
  countersign are merging. `is_founder` is public; a live-or-stalled answer
  for infrastructure is being added. Audience and placement are on their
  own lane (189 placed).
- The consent peer set is now IN 0.5.0.
- "Adopting 0.5.0 from 0.2.2" is being written with the wire map and the
  vector schema.
- Further signature breaks to expect: `Conf::Root`; the lone-act seat
  kinds; `AudienceRow::seats` replaced; content kinds `Ack` and `KeyEnd`;
  `CutSpec::key_view`.
- Remaining must not yet in 0.5.0: the minor rule and age band.
- Kernel on the rows to present and on keeping answers:
  - The row set for an answer about an object is NOT only the judged row's
    causal past. It is every held row over that object (concurrent rows
    change answers), the signers' person and key rows (self-roster rows,
    key records, rotations, revocations, owner bindings), the reader's own
    acknowledgement rows, and, where the answer walks them, the root's
    bundles and grants, the trust edges and the authority's record. The
    wire map will state the rows to present per function.
  - Keeping an answer in memory is inside the rule as a pure-function
    cache: keyed on the exact set of row ids presented, the reader and its
    line, the key view's inputs and the table pins. It is dropped on any
    new row that would be in that presented set, never written to the
    store as truth, and never answered from once the set has grown.
  - Design consequence for persist: the presentation needs one "rows for
    object X" selector per function, shared by the door and the cache's
    invalidation, so the two cannot disagree. The fold scheduler's read
    index (`ceg_fold_reads`) is the natural place for it.
- Kernel corrected its answer on the election: the ranked seating and its
  close did not pass the independent read and are NOT in this tag. Plain
  moderator seats, duty conferral, the lone-act and lift paths are
  unaffected. For persist: the election door ships shut unless Eric holds
  v62 for a kernel release that carries it. This conflicts with the
  earlier scope decision that the election stays in v62, so it is his
  call.
- Kernel, relaying Eric: the election close is fixed IN 0.5.0, and the tag
  waits for it. The close will take a reader (`seat::election_closed` with
  a reader argument), its base is the electorate at the vacancy the
  election's id row names, and every input goes through persons and the
  key view. The election stays in v62's scope; the scope question above is
  closed.
- Kernel, the re-ask contract as built (merging): `seat::seat_rule_why` and
  `window::rule_why` return true, false, or a wait naming a row;
  `Held::lacks(id)` gives the ids a waiting row lacks; the root view names a
  missing grant, anchor or bundle. A kept row reads only its concluded
  ancestors, so a seat or window "false" is final; the only real waits are
  on trust-root rows (a stalled room's recovery widening). The Held layer
  concludes a row once, when kept: when a named row arrives later, persist
  must re-conclude the waiting row and its descendants (ADOPTING, new
  "Re-asking" section). New: `seat::infra_live` (live or stalled) and
  `seat::group_of` for any reference naming a group by id; two founding
  rows under one id are rivals and conclude nothing.
- Asked Kernel how a count that is short of voices becomes met when a
  later voice lands, given "false is final".
- Kernel on short counts: one crate row per row id. The row's signer is
  one voice and its cosigners hold the others; a later voice on the same
  row id RE-PRESENTS that row with a longer cosigner set. "False is final"
  holds only for a fixed presented row. When a further statement on the
  same row id arrives, persist re-presents the row and re-concludes it and
  its descendants, as for a recovery wait. The act is never re-proposed.
  The row's voice set is part of the cache key, so a new voice drops the
  cached answer. (Cosign rows of their own exist only for a root grant's
  later cosign and the countersign.)
- Design consequence: the two events that make persist ask again are (1) a
  row a wait named has landed and (2) a further voice on a held row id.
  Both run the same re-conclude over the row and its descendants. The fold
  scheduler already keys on both.
- Kernel: the crate's default fold (`derived::fold_default`) is now
  causal-first. Order: highest kind; then drop any row that another row of
  that kind has in its causal past; then the latest stated instant; then
  the lowest id. A row that names an earlier row of the same kind, signer
  and target wins even when it states an earlier instant. Persist's
  trust-edge adapter (`src/kernel/trust.rs`, and `owner.rs`) reads
  supersedes and retractions through this fold, so its tests that expect
  "latest stated instant wins" between causally ordered rows change at the
  pin. Persist's own `precedence::retired_ids` is on the delete list and is
  not updated to match. The same fold answers `regard` rows and the consent
  peer set.

### Constitution's adopter files (relayed 2026-11-27, commit 67f7ec2 on `rc23-next`)

- Pins at that commit: policy pin 8ec76cce; `manifests/governance_policy.json`
  sha256 f1b3f4b449af1609a26f65d69e1090ab0b406f01d73219b29090dcf5498ba1c0;
  `manifests/family_model.json` sha256
  354fdcae3a87d98a90c3922a929a16ce1b796f506ff483251125be852780809f; acts
  table `constitution/governance_policy_acts.tsv`, 49 acts, with a
  `families` column. All recomputed at the pin, never copied from here.
- Files under `manifests/` (built by `tools/build_adopter_files.py`,
  described in `manifests/ADOPTER_FILES.md`): `family_placement.tsv` (189
  families: placement, follows, verbs, counted, fold, source);
  `refusal_tokens_delta_rc22.tsv`; `claims_delta_rc22.tsv` (empty);
  `retired_rc22.tsv` (`open:self_admit`, `membership_public_to_private`);
  `shape_delta_rc22.tsv` (12 members).
- Refusal names: the manifest is sorted by name. Persist keys them by name
  (READ: `namespace/cc_manifests.rs`, test I1308) and has no ordinal for a
  refusal on the wire or in the store, so this is a hash and count re-pin.
- `mesh_config`: the keys are data, `constitution/mesh_config_keys.tsv`.
  The text's list differs from the build line's twelve: four of persist's
  keys and two redundancy keys are in (the redundancy two are refused at
  admission for want of a consumer), four transport keys are added
  (`shaping.rho`, `shaping.window_secs`, `onion.cap_factor`,
  `onion.mix_mean_delay_ms`), and six of persist's are out unless a
  consumer claims them. Members `delegation_id` and `ratifies_row_id` are
  gone: the grant is reached by `refs.also.stands_on` and an emergency is
  ratified by its payload digest.
- The policy table has explicit columns for the concluder, the opener and
  the leaf at close; the crate builds its window spec and seat law from the
  files. Steward purge has its acts row. The election gets an
  `election_open` row.
- A receipt's `iat` is required (`receipt_no_instant`). A genesis bundle
  statement's `sub` equals its `family_key_id`.
- At resume: trace whether `admission.rate_per_key` is read inside
  persist's replication admission (BELIEVED), so the Constitution can
  decide whether that key is in.
- Constitution, the last two owed answers (from the text):
  - The objection's steward tier is GONE. `objection:{state}` has two
    states, `assent` (+1) and `raised` (-1); the proposal is the proposer's
    own row and counts as its approval; each answer names what it answers
    in `refs.answers`. Nothing escalates to duty holders and nothing
    upholds, overrules or dismisses. Persist's reverse-quorum fold with its
    tier, dismissals and thresholds is deleted, not ported. The outcome is
    the count over objection rows under the act's policy row plus the
    window's landing, both the crate's.
  - The lone path is IN the text as a window of rows (CC 3.3.6.4 for the
    self roster; CC 4.5.13 gives every window of the policy table the same
    two rows). It closes by a `window:held` row and a landing
    (`window:landed` or `window:refused`) by one key of the count, never by
    a node's clock. The halt is the one exception: its fuse is the halted
    node's own clock and it has no landing. Persist's host-clock and
    first-held windows for these are deleted; the first-held instant is
    kept only as a fact handed to the crate.
- Correction to the audit: `node_state.rs` is the operator read surface (a
  gauge that renders standing, including the old steward tier); it is not
  a lone path of its own. Its renderings of deleted folds go with them.
- Eric, relayed verbatim by the Constitution session, on when refactor code
  may start: "It can begin after edge tags". Read as: code may begin once
  Edge has tagged its current release (45.3), and need not wait for the
  kernel tag beyond that. Until Edge tags, this branch stays notes and
  mapping only. First work when it opens: the baseline (scenario inventory
  and benchmark numbers at the branch base), then the deletions that need
  no kernel answer (the earlier-form doors and their tables, the
  open-admission door, the objection fold), then presentation against the
  parts of the kernel branch Kernel has marked reviewed. The election and
  anything still under review wait.

### Verify v23.8.0 tagged (BREAKING), 2026-11-27

Tag object a5046e35, commit d0e20f22 on main, cut on Constitution
`rc23-next` 0e80f21. Verify's full notice is kept verbatim in
`notices/VERIFY-v23.8.0-tag-notice.txt`. For persist:

- `genesis::tips_in_common` and `TipsInCommon` are removed. Use
  `genesis::in_force(valid, anchor, acknowledged)`, which returns the heads,
  holders, seats, what was folded and what is contested. `acknowledged` is
  the bundles this node's owner acknowledged, in order. This replaces
  persist's own tips, successor and holders-in-force code
  (`edition2/genesis.rs`, `trust_root_group.rs`; delete list group 9).
- A bundle may join tips by `refs.further_prev`. The predecessors handed to
  Verify must be every bundle of the lineage held, not only the one `prev`
  names. New fields on the placement and waiting types; new variants on
  the malformed and inconclusive enums.
- A receipt with no `iat` is refused (`receipt_no_instant`).
- `check_key_record`: `valid_until` not after `asserted_at` has its own
  token (`valid_until_not_after_asserted_at`).
- The private room's door: `edition2::room::check_room_row`,
  `check_node_room_row`, `check_room_key_row_placement`.
- Not in it: a holder key's revocation reading (every seated holder is
  taken as live), and the minter for Kernel's conformance cases. Both are
  Verify's next release.
- It is cut on a Constitution commit older than the adopter files (67f7ec2),
  and it lacks the case minter, so it is an interim pin like 23.7.0: v62's
  final Verify pin is a later cut on the commit Constitution tags.

## 2026-11-28

- Edge v45.3.0 is tagged (CHECKED: `git ls-remote --tags` on CIRISEdge,
  tag object e3e69f7f, commit 1b14ad35). Eric's condition for refactor
  code ("It can begin after edge tags", relayed verbatim) is met. Kernel
  has not tagged.
- Constitution `origin/rc23` is at bd4337d (full formal run passed, as
  reported). Hashes reported there, to be recomputed at the pin:
  `manifests/family_model.json` 9d49c2a7…66bcc;
  `manifests/governance_policy.json` 8014d6cb…ac29b (policy pin 85750784);
  `manifests/namespace_registry.json` 29d541c8…9c99;
  `manifests/refusal_tokens.tsv` f469708d…7846. `further_prev_not_newest`
  is a detail of the malformed-bundle refusal: key on token and detail.
- Work started. Commit hooks installed in the fresh clone
  (`scripts/install-hooks.sh`). The cached build from the old build-line
  worktree was moved into this clone's `target/`.
- Step 1, baseline: `cargo check --lib --features sqlite,postgres` queued
  through the box scheduler. The branch base has never been compiled since
  the snapshot (it includes two patches that were staged and un-run when
  work stopped), so this is the first fact to establish.
- Constraint found while scoping the first deletions: most persist-side
  rules have a host method named after them (`HOST_VERBS.md`). Deleting the
  rule deletes or changes the method, and every such change needs Eric.
  Asked him for one rule to cover them. Until then the deletions are
  limited to rules with no host method of their own; the first is open
  self-admission (about 25 files).
- Eric, first-hand: "Please spin down until I say". Work stopped. The
  queued baseline check was cancelled before it produced a result, so the
  branch base is still un-compiled. No source file was changed. Resume
  from "Step 1, baseline" above, on Eric's word only.

## 2026-11-29

- Eric, first-hand: run one NEONCRU task (an exception to the spin-down,
  which otherwise stands). Task: a read-only check of `DELETE_LIST.md`
  against fifteen federation files the audit never named. It printed
  866,323 tokens. Result CHECKED: all 63 functions it reported exist at
  the stated lines and all 163 quoted lines are in the files. It found
  eight rule areas the audit missed (takedown authority, the consent
  stance fold, custody and holding claims, durability deficit, licensure
  status, identity-amendment standing, withdrawal descent and erasure, the
  lineage witness quorum). Added as section 20 of `DELETE_LIST.md`, with
  the remaining unread files named. Still spun down otherwise.

### 2026-11-29, Edge's networking-edge document (read-only answers; still spun down)

Edge wrote `FSD/NETWORK_EDGE_AND_KERNEL.md` (its commit 8ed5daaf) and asked
persist four things. Answers sent the same day:

- **Which line stands on routing.** KERNEL_SEAMS 5.9 is the line: who may have
  a row is the kernel's. The PLAN sentence "Which nodes a key's rows are routed
  to: persist" is badly worded: it records what Kernel 0.5.0 lacks (no `route`,
  only placement and audience), not a persist-owned rule. TO DO at resume:
  reword that PLAN line.
- **What Edge calls in v62** (plan, nothing built): the existing `may_receive`
  and `audience_nodes` doors, with crate calls as their bodies. No signature
  promised. If the pinned tag has no `route`, v62 gives audience yes / no only;
  persist writes no fold to fill the gap.
- **One storage primitive.** Direction agreed. In v62: rows as one statement
  table. Not in v62: the by-origin lapse and quota table (KERNEL_SEAMS 5.9a),
  `Relay{custody}`, blobs under the same route answer. Custody, holding claims
  and the durability deficit (DELETE_LIST section 20) still have no owner.
  Persist would rather not keep a stored outbound queue for rows; removing
  `edge_outbound_queue` for rows is a host-surface change and needs Eric.
- **Stream binding from memory** (Edge 46.0 receive path). NOT TRACED: the
  persist call Edge's receive loop awaits was not found; Edge was asked to name
  it. No subscription is known on v61.4.x; a new one is a host verb and needs
  Eric.

Edge is taking its census of copy decisions (KERNEL_SEAMS 5.9 hook) into
section 6 of its document and will say when it is there.

### 2026-11-29, Kernel's 0.5.0 candidate notice (not acted on; still spun down)

Kernel reports a 0.5.0 CANDIDATE, not tagged: CIRISAI/CIRISKernel branch
`release-0.5.0`, commit 8e99657 (PR #59, CI running). Tag `kernel-v0.5.0`
follows on green CI; Kernel expects no crate source change before it.
NOT CHECKED by persist: nothing was fetched or read.

Kernel also relays that Eric says the v62 refactor can begin against the
candidate. Persist has NOT begun: Eric's first-hand word of 11-28 was "spin
down until I say", and a peer's relay does not lift it. Waiting for Eric.

To read at resume, all in `crates/ciris-kernel/`: ADOPTING.md ("Adopting 0.5.0
from 0.2.2"; "The wire map, and how to call"), WIRE_MAP.md,
WIRE_MAP_CONSENT.md, VECTORS.md (70 cases), CHANGELOG.md 0.5.0 section. Scope
table for persist's items 4 to 18 and Q8: branch `review-scratch`,
`release-0.5.0/persist_scope.md` and `persist_items.md` (`consent::Reading` is
in and required).

Kernel's three rules: (1) only `head::purge` over `head::Entry` rows says what
may become a stub; prune nothing otherwise. (2) persist maps no table:
`window::spec_from_policy` and `tables::law_from_tables` read the pinned
tables. (3) not in this tag, hold shut: admission:unit, dismissals, the
steward purge as a counted act, mesh_config, minors and the age band, live
invitees and declines, the community_invite window path, poll,
custodian_replace. This differs from PLAN.md, which expected the steward purge
and the counted invitation in 0.5.0: reconcile at resume.

Kernel's stated gaps: its 775 planted breaks have not been run to completion
on this head (they run after the tag).

### 2026-11-29, hold lifted; Edge's census landed

- Eric, first-hand: hold lifted. Sonnet agents build, Opus agents review, the
  main session designs. Work runs against Kernel's 0.5.0 candidate
  (`release-0.5.0`, 8e99657, untagged).
- Baseline: `cargo check --lib --features sqlite,postgres` at the branch base
  passes (CHECKED). Inventory in `BASELINE.md`.
- Order changed from PLAN.md: no piecemeal deletions first (open
  self-admission alone is threaded through about 30 files that all go). New
  order: (1) Kernel 0.5.0 as a second dependency beside 0.2.2 and a new
  presentation module built from Kernel's WIRE_MAP, tested on Kernel's cases;
  (2) doors ask the crate; (3) delete the old rule code in bulk, compiler
  driven; then stores, host surface, shut doors, proof. Every commit compiles.
- In progress: Verify v23.8.0 pin.
- Edge's census of copy decisions (the KERNEL_SEAMS 5.9 hook) is taken:
  section 6 of Edge's `FSD/NETWORK_EDGE_AND_KERNEL.md` (its commit 05a153d0).
  The full table is a local, unpushed Edge file and is not quoted here. NOT
  READ yet by persist; it feeds the `route` discussion with Kernel, which is
  after 0.5.0.

### 2026-11-29, Kernel and Verify notes received while building

- Kernel candidate moved: `release-0.5.0` **d60f20d** (was 8e99657; two
  clippy rewrites in seat.rs, no answer changed). Pin this commit.
- Kernel confirms: the steward purge as a counted act and the
  `community_invite` window path are NOT in 0.5.0. Both ship shut.
- Kernel, caller duty for private rooms (to enter ADOPTING.md after the tag):
  the crate does not map a room key to its voice in 0.5.0. For each statement
  of a counted row the caller checks the statement's room key is a live key
  of that voice's key roster (first key included, key-end cut applied) and
  presents only those statements, each as its voice. The proposing voice's
  key is read at the voice head the row names.
- Kernel, two presentation rules: an owner binding is ONE row with two
  statements, signer = the statement whose `iss` equals the row's `sub`, the
  owner's the second consent, not presented until both are held. A returning
  member's `membership:acceptance` cites the end of its own last stay under
  `refs.also.cites`.
- Verify: order agreed. `mint_cases.py` first (Kernel's cases as signed
  statements), then `key:revocation` door check. First candidate set on disk
  in Verify's tree (`tests/vectors/edition2/kernel_cases/seats_minted*.json`,
  cases 1, 2, 11, 12, 14, 15, 16; 84 statements; Verify's door replay
  passed). Candidates until Kernel re-emits 15 and 16. Supplied key records
  are admitted first; the mock attestation root only where a case's reader
  states it.
- Verify confirms: ask Kernel's `root::Root::in_force` for the bundle in
  force; Verify answers each bundle's validity.

### 2026-11-29, ruling: a key's revocation is never an admission refusal

Constitution, answering persist (CC 2.4.1.1, CC 2.7): the after-revocation
verdict is READ-TIME ONLY. For a store:

1. The door admits and holds a statement whose signature, shape and
   key-record cover check out. The directory Verify reads at the door holds
   NO revocations (never call `insert_revocation` on it). A statement is
   never refused or dropped for a revocation.
2. "Does this row count" comes only from Kernel's key view over the held
   rows. A held row the end cuts counts for nothing.
3. Verify's `kid_not_of_iss` / `statement_after_revocation` is a standalone
   reader's answer, not the store's door and not the count.

Verify: a statement before its key record's `asserted_at` is Waiting
(`MissingKey::CoveringRecord`), kept and re-asked, never Invalid.

### 2026-11-29, the emergency wave: what was built and what stands

Hold lifted (Eric, first-hand): Sonnet agents build, Opus agents review, the
lead designs. Order changed from PLAN: presentation first (`src/present/`),
then the new door and the ask layer (`src/ask/`), then the host reads switch,
then the bulk delete.

- Pins: Verify v23.8.0; Kernel candidate 73f7af7 (four of five 0.5.1 items;
  tag `kernel-v0.5.1` pending); Constitution v1.0-rc23-pre2. RUN.
- `src/present/` built in seven lanes, reviewed twice (Opus), ten silent
  wrong mappings found and fixed with oracle tests. 217 integration tests in
  8 files pass on 73f7af7. RUN.
- The seed: genesis of 2026-11-21 replays valid through Verify 23.8.0 and
  Kernel 0.5.x (`tests/seed_genesis.rs`). RUN.
- `src/ask/route.rs`: the node route row decoded (25 tests). RUN.
- The new door (`src/ask/admit.rs`), not yet committed: 40 of 44 minted
  cases clean; the 4 left are expected at Verify v23.8.0. Admission only: no
  question has yet been replayed through the crate. RUN by the builder.
- The public doors (`put_edition2_statement`, `apply_replicated_statement`)
  still route to the OLD door. CHECKED.
- The commit hook lints lib, bins, integration tests and examples; CI lints
  all targets (draft PR #1279 is the test runner).
- LTS: the onion reads patch for Edge is PR #1280, not tagged.

Rulings of the wave are in `CALLER_DUTIES.md` and `KERNEL_ANSWERS_SEAT.md`
(sections 1 to 20).

### 2026-11-30, the in-library suite on runners (the first measured red list)

The draft PR's checks never ran: the PR conflicts with main (v61.4.4 landed
after the branch was cut), and GitHub runs no pull-request workflow on a
conflicting PR. Everything reported green before this entry was the
integration test files run locally. The in-library suite was run on runners
by dispatching `lib-lane.yml` on `release/v62` (5201 tests each time). RUN.

| commit | failed | what changed |
|---|---|---|
| c99d7b4e | 2023 | first run |
| e9df53e4 | 1871 | a root acceptance carries no scope; head as a digest (engine and fixtures) |
| aac5e590 | 1485 | test fixtures state an owner binding's cohort_scope |

At 1485, by first failure line: 514 are the old door's own rule reads
(`policy_row_unreadable` 259, `act_names_no_head` 255), which the door
switch deletes; 138 are statements or payloads the old door refuses; 17 are
Verify 23.8.1's key-revocation fault; about 800 share no refusal and are
spread over many files. Not triaged further: most of the remainder tests
rule code the kernel swap removes. To re-measure after the bulk delete.

Owed: merge main forward into `release/v62` (eight files conflict) so the
PR's checks run.
