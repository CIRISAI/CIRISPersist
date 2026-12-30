# Part "rows": statements in and out, and every way they are found

## Where this stands (30 December 2026)

Branch `ceg-store/s2-rows`. The numbers below ran on `4b60b5655` or `e695d66a5`; between the two only the scripts of planted mistakes changed. S's head
is the one of `ceg-store/s2-shell` at `5e4ee55ce`.

**In `s2-shell`:** the rule and the reads (`rule.rs`, `rows.rs`, `held.rs`, `damaged.rs`), the look at the index (`look.rs`), their tests, the tests of a deletion and a
damaged row (`tests/ceg_damaged_and_said.rs`, and those in `takedown_rooms.rs`, `ceg_erase.rs`, `ceg_traces.rs`), `plants_rows.py` and `plants_damaged.py`.

**Not in `s2-shell`, only on this branch, and so on purpose:** the list of this device's changed facts (`changed.rs`, its lines in `noted.rs`, `lost.rs`, `mod.rs`, `for_tests.rs`
and `watched.rs`, its test `tests/ceg_gate_facts.rs`; section 18). Nobody reads it before step 3 does. The three files `ROOMS_REVIEW*`, a review for step 3. And the first part of this page and
`is_under.patch.txt`, which are new. S's head has commits that are not merged here yet: `s2-beside`, two tests mended for other seeds, and pages of other parts.

**Since these runs:** a test for the person's answer, a file in chunks and a list that comes late, each with a damaged eviction, and two planted mistakes for them (17 in
`plants_damaged.py` now). The test is green, and red for each of the three doors when its guard is taken out by hand. The two mistakes have not run with the script yet.

**What ran:**

| what | on | result |
|---|---|---|
| the suite, SQLite's tests on the new store | `4b60b5655` | 3,031 tests, 12 red, all known, see below |
| clippy, with all features of the tests and with `sqlite ceg` alone | `4b60b5655` | clean |
| `shell.py check` | `4b60b5655` | 483 wanted, 0 new, 0 twice |
| `plants_damaged.py` | `e695d66a5` | "15 planted, 15 found, 0 that did not fit, 0 not run" |
| `plants_rows.py`, all | `4b60b5655` | "148 planted, 147 found, 1 not found, 0 that did not fit, 0 not run" |
| `plants_rows.py`, the 5 that were changed or are new since | `e695d66a5` | "5 planted, 5 found, 0 not found, 0 that did not fit, 0 not run" |
| `shifts.py`, 0 to 15 | 0 to 8 `4b60b5655`, 9 to 15 `e695d66a5` | none of this part red; three tests of others, below |
| `tests/ceg_traces.rs`, with `scrub` | `e695d66a5` | 3 of 3 |

The one that was not found was planted in the wrong place: its text had come to stand twice in the file. The script refuses that now, and has 150 mistakes. **All 150 in one run have
not run yet.**

**Red tests, by kind:**

- **The 12 known ones**, red on the new store because they ask SQLite itself (its tables, its plans, its upgrades): four in `retention::tests`, `i1954b…`, `i1817…`, `a_full_older_store_opens…`,
  `v310_applies…`, `the_owner_read_uses…`, `the_page_read_uses_both_key_indexes…`, `the_page_read_is_an_index_search…`, `rows_held_before_the_columns…`.
- **Under other seeds, on this branch**, and no fault of the store: `the_host_decides_about_a_lost_key` (SHIFT 10 and 11, too few cut disks), `rest::doors::the_same_answers_as_sqlite` (13 and 14, a
  floor), `a_damaged_fact_is_never_none` (11, the setup puts a shorter log back beside newer notes). S's head has a mend for each. I have not run them there.
- **None waits for a mend.**

**Only read, not run:**

- The guard in `drop_erased_row` has no test with a damaged row: in the scenes the note before it holds the cut back already. Nor has the cut of the disclosures of a withdrawal whose signer's
  list came late.
- Two lines of `cutting` have no planted mistake, for no scene showed a difference without them; the reason is in `plants_damaged.py`.
- On a full disk the number of losses can miss a new one (`ceg-store/src/store/lost.rs`), and `unseen_loss` goes by the number alone.
- That no gate reads a kind of fact that `changed.rs` does not tell, in a scene that `ceg_gate_facts.rs` does not have.

**What is left, in this order:**

1. Merge the commit of `ceg-store/s2-second` that S names, and no other before it, then all checks once more on it: the suite, clippy both ways, `shell.py`, all plants, SHIFT 0 to 15.
2. "beside"'s table over S's mend: whatever it finds in the reads is this part's.
3. Tests for what is only read above, the full disk first.
4. `is_under` and `is_namer` in `ceg-store`: one look instead of a list, for the look at the index. The patch is `is_under.patch.txt`; it is for the next hash of step 1, and applies to the
   `ceg-store/` that is here.
5. With step 3: the reader of `changed.rs`; the keys (room, family) and (room, author) with its part C; `edition2_rows_behind`.
6. The probe of issue #1407 (`tests/ceg_rows_probe.rs`), and step 4's facts.

This is the map before the code. It says what SQLite answers in Persist 63.6.2 and how the new store can give the
same. It covers the group "rows" of step 2 (`ceg-store/PLAN.md`).

**How to read a claim.** "Read" means read in the code and not run. "Ran" means a probe or a test showed it on
SQLite. The probe is `tests/ceg_rows_probe.rs`. Its cases come back in the tests that compare the two backends.
Each claim without a mark is read. Paths without a folder are in `src/federation/edition2/`.

## In short

- Every list SQLite answers here is in order of **row id** or **statement id**, never in order of arrival. The
  one exception is the feed. The store's lists are in order of arrival, so I sort, and three paged reads need a
  new read from the store (section 5).
- **The held bytes of a statement can change.** Receipts are merged into the unsigned header, and the statement
  then moves to the end of the feed.
- **The generation is not a count of the store's commits, and "changed since" is not `feed`.** Decision 6 has to
  change there. The backend keeps both in memory.
- Four keys for a usual statement, two or three more for a few kinds.
- The genesis write deletes single voices of a bundle. `Store::erase` takes whole rows.
- `RowSelector` has 10 kinds. 26 is the number of cases in `tests/scan_index.rs`.

## 1. What each read answers

The tables: `ceg_statements` has one line for each statement, `ceg_row_names` one for each (row, named row, role).
The columns are in `V300`; `V303` to `V317` add columns and indexes.

**Erased.** SQLite has no erased rows in these tables: an erasure deletes the lines. So **in every read below an
erased row answers as if it had never been held**, but for one case (section 7, no. 1). A statement that is put
again after that is a new one, with a new time (ran). The new backend must therefore leave out every `Held` with
`erased` set. A tombstone changes no answer here: no read of this group looks at one.

### Single things

| function | SQL, shortly | order | not held |
|---|---|---|---|
| `edition2_statement(id)` | bytes by primary key | one | `None` |
| `edition2_voices(row)` | bytes by `row_id` | statement id (ran) | empty |
| `edition2_first_held_us(row)` | `MIN(first_held_us)` by `row_id` | one | `None` (ran) |
| `edition2_first_held_each(row)` | id and `first_held_us` by `row_id` | statement id | empty (ran) |
| `edition2_row_heads(ids)` | columns by `row_id`, 400 at a time; then the names | a map by row id | the row is left out (ran) |

- The first voice matters: `lookup_by_id` serves the voice with the smallest statement id.
- Voices and first-held times also answer for a signed object, by its object id (ran for the voices).
  A row head does not: it is for rows only (ran).
- A head has the row's family, `sub`, author, all names, the names under `target`, `identity_key_id`,
  `occurrence_key_id`, and the identity reference of the signing key of **each held voice**. All but the last are
  the same in every voice, since the row id is the hash of them.

### Whole lists

Every one of them gives each row once, ascending. None has a limit.

| function | which lines | by index | order |
|---|---|---|---|
| `edition2_statements_about(family, sub)` | bytes of each voice | `(sub, family, row_id)` or `(family, sub)` | statement id (ran) |
| `edition2_rows_authored_in_family(family, author)` | rows | `(family, author, row_id)` | row id (ran) |
| `edition2_rows_of_family(family)` | rows | `(family, row_id)` | row id (ran) |
| `edition2_rows_at_address(family, address)` | rows | `(address, row_id)` | row id |
| `edition2_rows_naming(row, role)` | rows, **held or not** (section 7) | `(named_row_id, role, row_id)` | row id |
| `edition2_objects(typ)` | bytes of each voice | `(typ, statement_id)` | statement id |
| `voice_proofs(rules)` | statement ids | none, a walk of the table | none is asked for |
| `root_edges_carried(ids)` | those of `ids` in the list | primary key | a set |

An unknown family, key or address gives an empty list, never an error. A counted row has no author and is found by
no author.

### Pages

| function | page | cursor | limit |
|---|---|---|---|
| `edition2_rows_of_key(key, after, limit)` | rows the key wrote **or** is the `sub` of | row id | the caller's |
| `edition2_rows_open_of_key` | the same without rows that state `cohort_scope: self` | row id | the caller's |
| `edition2_rows_addressed_to` | rows whose recipient is the key | row id | the caller's |
| `edition2_subs_of_family(family, after, limit)` | each `sub` of the family once | the text | the caller's |
| `edition2_statement_ids_since(after, limit)` | statement ids in lowercase hex | statement id | at most 1,000 |
| `edition2_statements_since(cursor, limit)` | time, id and bytes | (`admitted_us`, statement id) | at most 1,000 |

- `after` is **left out** of the page everywhere (ran). No `after` begins at the first. A limit of 0 gives an empty
  page (ran). A limit above 1,000 in the last two is cut to 1,000 with no error.
- Order is ascending everywhere. The text is compared byte by byte. The limit counts rows, not voices.
- `after` need not be held. The page begins at the next larger one.
- A row that states no `cohort_scope` counts as open. The recipient is `for_key_id`, or else the `sub` of an
  `mls:welcome` whose `sub` is an identity reference (`placement_of`, `store.rs`).
- `person_rows` asks in pages of 256 and gives the row id to its own caller as the cursor (`src/ask/person.rs:535`).
  `disclosures_wanted_since` does the same with statement ids. So **these orders are seen outside Persist**.
- The feed holds rows and signed objects (ran). It is compared as a pair: a cursor with the time of a statement
  and a smaller id gives that statement again (ran).

### The 10 selectors of `edition2_rows_where` (`index_reads.rs:90`)

All give row ids, ascending, each once (`tests/scan_index.rs`, ran). Signed objects are never among them.

| selector | answers |
|---|---|
| `Sub(s)` | rows with this `sub`, any family |
| `Signer(k)` | rows with a voice signed by this key. Text that is no identity reference: empty |
| `OccurrenceKey(k)` | rows of `identity:occurrence` and `identity:occurrence_revocation` whose `identity_key_id` or `occurrence_key_id` is `k` |
| `LaneRows(k)` | the same, and the rows with `sub` = `k` of these two families, `key:record` and `key:revocation` |
| `Naming(r)` | held rows that name `r` in any role, or as `attached_head_digest` |
| `TargetedByRecord(r)` | `key:record` rows that name `r` as `target` |
| `Targeting` | every held row that names any row as `target` |
| `Past(rs)` | `rs` and all that they name, and so on |
| `Over(rs)` | the held ones of `rs`, and all held rows that name them, and so on |
| `OverIn(rs, families)` | the same, kept to these families. No families given: the same as `Over` |

- `Past` answers with rows that are **not held**: a seed, and a missing row that a held one names (ran). A missing
  row names nothing.
- `Over` finds the rows over a missing row, but not the missing row itself (ran).
- `OverIn` has two ways in SQLite, up from at most 256 candidates or down from the seeds. The answer is the same,
  so the new backend may choose freely.
- Before a selector, a head and an address read, SQLite looks for lines of an older Persist without the newer
  columns and fills them, and refuses if a held statement does not decode. The new store has neither: the
  index is always made by the present rule.

## 2. What is not a function of the bytes

| what | written by | read by | where in the new store |
|---|---|---|---|
| `first_held_us` | the first put, never changed | `first_held_us`, `first_held_each` (the lease, the halt, moderation, "held before its key ended") | `Put::first_held`, in **microseconds** |
| `admitted_us`, the place in the feed | the first put, equal to `first_held_us`; again when receipts merge | the feed and its cursor, nothing else | equal to `first_held`, but for merged statements: a fact |
| the receipts merged later | a put of a held statement that brings a new receipt | every read of bytes | a fact |
| voice proofs and their rules | `note_voice_proofs` | `voice_proofs`, once after a start | facts, `VOICE_PROOF` (at first the index's proofs) |
| edges carried over an upgrade | migration `V315`, nobody else | `root_edges_carried` | a fact, written by the mover of step 4. Empty in a new store |
| the generation and the last 4,096 changes | triggers | section 4 | memory |
| why a row is held | the fold | `fold_held`; `Engine::edition2_held_reason` and `voice_status` only ask that | the part "fold" |

`placement`, `recipient`, `address`, `identity_key_id`, `occurrence_key_id` are functions of the bytes
(`store.rs`, `index_reads.rs`). `index_v` is needed no more.

**The time.** A new statement gets `max(clock, last + 1)` with `last` the largest `admitted_us` held
(`next_admitted_us`). So the time rises strictly with each statement, also in one genesis (ran: strictly rising).
In the new store the time therefore rises with the number, and a cursor is found by halving. The backend
holds one lock around "read the newest, put".

**The bytes.** SQLite holds `receipts::held_bytes(bytes)`, not the bytes as offered: disclosures are taken off,
and an item in the `receipts` header that is no receipt is dropped (ran). The backend puts the same.

**The merge** (`merge_receipts_sqlite`). A copy of a held statement brings a receipt that is not held yet. Then:

- the held bytes become the union, sorted, at most 16 receipts and at most the door's size, or nothing changes;
- `admitted_us` becomes the next time, so the statement moves to the end of the feed (ran);
- `first_held_us` stays, the put still answers "not new", and the generation moves (all ran);
- the same receipt again, or a copy with none, changes nothing (ran).

`Store::put` writes nothing for a statement it holds. **My plan:** a fact in a space of its own, key = statement
id, value = the new time and the whole list of receipts. One `Store::change`, so whole or not at all. A read
of the bytes puts the list into the header with `receipts::with_receipts`, the function the merge uses. The
backend reads the space once at open and keeps it in memory, so a statement without a merge costs nothing more. The
feed leaves such statements out at their number and gives them at their new time. When a row is erased, its fact
must go too. If that is lost to a power cut, the fact names a statement that is not held and answers
nothing; the next put of that statement deletes it first.

The other way is a new record in the log with the same statement id. It would need a rule in the store for which
copy counts. I see no gain in it.

## 3. The rule

`src/store/ceg/rule.rs`: `decode_statement` (`src/ask/rows.rs:89`), then the functions that fill SQLite's
columns today: `names_of`, `attached_digest`, `placement_of`, `address_of`, `scan_columns_of`. No second reading of
the wire.

**A key** is one byte that says the kind, then the first 15 bytes of SHA-256 over the parts, each with its length
before it. Two kinds never meet. Within a kind two texts meet only by a collision over 120 bits. Someone who
chooses both texts would need about 2^60 tries, and gains a row in a list of his own making. To hit a given key of
somebody else takes 2^120.

**Names.** Every row in `refs` in any role, and `attached_head_digest`. This is what `Naming`, `Past` and `Over`
follow. A signed object names nothing, since SQLite writes no names for one.

**The keys of a row:**

| key | parts | when | order needed |
|---|---|---|---|
| family | family | always | |
| in family | family, x | x is `sub`, author, or both: three kinds | |
| person | x | the same three kinds, each split into "states `self`" and "open": six kinds | **by row id** |
| signer | `kid` | always | |
| recipient | the key | only if it has one | **by row id** |
| address | family, address | files, traces, builds, custody, epoch grants | |
| occurrence key | the key | the two occurrence families; one or two keys | |
| target | the named row | for each row named as `target` | |
| targets | nothing | if it names any `target` | |

A signed object has one key: its `typ`.

**Why three kinds for a person.** A message has the same key as author and as `sub`. With one key for "author" and
one for "`sub`" it would be under both. With a third kind for "both" it is under one. A usual message then has 4
keys: family, in family, person, signer. So has a counted row. A row about somebody else has 6. This is what the
store's own index measurement assumed (four keys and a room).

**The room.** No read of step 2 uses it. I propose to leave it empty now and to add it in step 3, where a new version
of the rule makes the index again. What the bytes give, for step 3:

- The room's text is `community_id`, or else `family_id`, or else (for a membership change) `group`, as in
  `src/present/content.rs:247`. A `key:record` has it in `room`. The key would be the hash of that text.
  The room's founding row is not in the bytes; it is looked up.
- **A row of a family that "follows" another row names no room.** It takes the scope of the row it follows
  (`src/present/audience.rs:233`). So "all rows of a room in these families" from the bytes alone is not all rows.
  The followers have to come by `namers`.
- The number of a family: the first two bytes of SHA-256 over one fixed byte and the family's id. It does not
  change when a release adds a family. With the byte 0 two of the Kernel's 200 registered families
  meet, with the byte 1 none does (ran). A test has to hold that. A family that is not registered can meet another,
  so the reader looks at the text.

**Bytes the rule cannot read** give an empty reading. The statement is kept, and is found by its id, its row and in
the feed. The doors do not let such bytes in. The rule must not panic on any bytes.

**The version** must change when one of those functions changes, also when a new CIRISVerify changes what a family
or an address is (`address_of` asks its tables). I would make it from a number of our own and the version of
CIRISVerify, as `PROOF_RULES` is.

### What each read costs

`n` is the rows of the answer. An *entry* is one line of the index. Measured in this machine, optimised build,
20,000 rows of 4.5 KB: 0.55 us for an entry under a key, 2 us for a step along `namers`, 4.6 us for a row with its
text. On top of that comes the reading of the text, measured in this machine on a statement of 4 KB, optimised:
**8.2 us for the whole `decode_statement`**, 1.6 us for the payload and its names only. (Of the 8.2 us the row id
takes 3.6 and the statement id 1.0.) `placement_of`, `address_of` and `scan_columns_of` together take 0.1 us.

| read | uses | reads |
|---|---|---|
| `statement`, `voices`, `first_held_*` | id | the voices |
| `row_heads` | row | the text of each voice of the rows asked |
| `statements_about` | in family: "`sub`" and "both" | n entries, n texts, sorted |
| `rows_authored_in_family` | in family: "author" and "both" | n entries, sorted |
| `rows_of_family`, `rows_at_address` | one key | n entries, sorted |
| `rows_of_key`, `rows_open_of_key`, `rows_addressed_to` | person: 6 or 3 kinds; recipient | a page of entries with read 1 of section 5. Without it **all** entries for each page |
| `subs_of_family` | family | the first time all texts of the family. Then a sorted list in memory, kept up by each put and erasure |
| `rows_naming(r, "target")` | target | n entries |
| `rows_naming(r, other role)` | `namers` | the text of every row that names `r`. Asked for `answers`, and by `waiting_on` once for each role it knows (`src/ask/admit.rs:2189`), so the backend reads the namers' roles once and keeps them for the present generation |
| `objects` | `typ` | n texts |
| `Sub`, `Signer`, `OccurrenceKey`, `Targeting` | one kind, or four for `Sub` | n entries |
| `LaneRows` | in family, 4 families of 2 kinds; occurrence key | n entries from 9 lists |
| `TargetedByRecord` | target | the texts of the rows that target it (few), kept to `key:record` |
| `Naming` | `namers` | n entries |
| `Past` | | one text for each row of the past. SQLite reads only its names there. The slowest against today |
| `Over` | `namers` | n steps, no text |
| `OverIn` | `namers`, family | the steps of `Over`, then the entries of the families to cut it down. Or up from few candidates, as SQLite does |

**`Past`** needs the payload's names and nothing else of the text. That is 4.6 + 1.6 = 6.2 us a row, so about 60 ms
for a past of 10,000 rows; with `decode_statement` it would be 13 us a row and 130 ms. (Added up from the two
measurements, not run as one.) If that shows, the index can keep the names a row gives; I do not ask for it now. A
head needs the whole reading, 13 us for each voice.

## 4. The generation, and "changed since"

**When it moves** (`V308`). Three triggers on `ceg_statements`, so once for each line that is inserted, changed or
deleted, in the same transaction:

| change | moves |
|---|---|
| a new statement, also a new voice of a held row, also a signed object | by 1 (ran) |
| a statement that is held already | not at all (ran) |
| a merge that brings a new receipt (bytes and `admitted_us`) | by 1 (ran) |
| a row dropped or purged | by 1 for each voice (ran: two voices, 2) |
| a voice proof, a fold record | not at all (ran) |
| a tombstone, a stub, any other table | not at all |
| filling the columns of an older line | by 1; the new store has none |

Each move makes a new random token of 16 bytes, adds 1 to `seq` and writes (`seq`, token, row id) into a list.

**"Changed since"** (`changed_since_of`, `store.rs`) gives the present generation and the rows changed after the
asked one, each once, in order of their first change.

- The asked one is the present one: an empty list (ran).
- The list still has the asked entry with the asked token: the rows after it.
- Otherwise `None`, "cannot say": too far back, another store, a copy that went its own way. It reaches **4,095**
  changes back; at 4,096 it is `None` (ran).

**Who asks.** All of them keep something in memory of the process under the token: `Scan::kept` and the scans
(`src/ask/rows.rs:1529`), the audience (`src/ask/audience.rs:293`), the lineage (`src/ask/root.rs:340`), the genesis
in force (`genesis.rs:1010`), the missing lists (`src/engine/list_doors.rs:115`). None writes a token to a disk or
gives it to a peer. `seq` is used to order generations and as a floor, never as a count that is shown. Each takes
`None` as "read it all again".

**What the store has does not fit.**

- `feed` shows new statements only: no erasure and no merge. A kept scan would go on showing an erased row.
- A count of commits also moves for each fact, each proof and each tidying. Each move throws away kept
  answers. The fold writes a record for each folded row, so little would stay kept.
- A token made from the count alone is wrong. Two stores in one process, or a copy that went its own way, would
  have the same token for different rows, and the kept state is shared by the whole process.

**What I build.** The backend keeps in memory a random token, `seq`, and the last 4,096 entries. **The token is a new
random one at each move, not only at each open**: the callers find what they keep by the token alone and never look
at `seq` (`Scan::kept`, `src/ask/rows.rs:1529`), so a token that stays while `seq` moves would give old answers. The change comes
**after** the store's commit has returned and before the function answers. A reader that looks in between sees a new
row under the old token, which is allowed ("may hold rows newer than its token, never older", `Scan::shared`). The
other order would keep an old answer for good. If the store returns an error the generation moves too, since the
commit may be there.

**The one difference:** after an open the token is new and the list is empty. In SQLite both are in the file. What
is kept in a process from before a second open is then read again and not carried over. The answers are the same.
A test that opens a store twice in one process and counts reads can show it.

**After an erasure** the row's id is in the list, once for each voice, as with SQLite. A reader asks for the row's
voices, gets none, and drops it. The functions that erase belong to the part "erase"; they must call the
backend's one function `changed(rows)`.

## 5. What the store's API lacks

**Decided by the lead (2026-12-28):** all of 1 to 7 are built in the store. No. 8
was dropped again: the index holds no text of a statement, not even a part, since redb leaves freed bytes in its file.
Section 10 says what was built. What follows is the list as it was sent. Needed:

1. **A page under keys in order of row id.**
   `fn under_by_row(&self, keys: &[Key], after: Option<&Id>, limit: usize) -> Result<Vec<Id>>`.
   Rows under any of the keys, ascending, strictly after `after`, each once, without rows that have no voice left
   that is not erased. The rule says which keys want the order (`Reading.keys_by_row`). In the index: key,
   8 bytes of the row id, number. For the three paged reads of a person. Without it each page reads and sorts all:
   12 ms for 20,000 rows (measured), and about 80 pages for the whole walk.
2. **Erase one voice.** `fn erase_voice(&self, statement: &Id) -> Result<bool>`. For `drop_voices` of the genesis
   write (`genesis.rs:3470`, `drop_object_sqlite`): the bundle's other voices stay. It reaches into the log and
   into `index::Commit.erased`, which names rows.
3. **Statement ids in order.** `fn statements_from(&self, from: &Id, limit: usize) -> Result<Vec<Id>>`, for
   `edition2_statement_ids_since`. Without erased ones.
4. **The newest entry.** `fn newest(&self) -> Result<Option<Held>>`, for the next time and for finding a cursor.
5. **All proofs under one set of rules**, and many written at once.
   `fn proofs(&self, rules: u64, after: Number, limit: usize) -> Result<Vec<Held>>`,
   `fn set_proofs(&self, proofs: &[(Number, u64, &[u8])]) -> Result<()>`.
   The rules are a text in Persist; the number is a hash of it and the proof's bytes are the text.
6. **A sentence in the contract:** `Put::first_held` is a number of the caller's. Persist's is in microseconds. The
   tool prints it as milliseconds (`ceg-store/src/bin/ceg-store/list.rs:172`, `show.rs:126`).

Useful, not needed:

7. `put` saying which statements were new. Built: `Vec<Kept { number, new }>`. It is the answer of the trait and
   moves the generation. After a power cut and a second try it says "not new"; so does SQLite, and the generation
   starts anew at an open anyway.
8. `Reading.sorted: Vec<(Key, Vec<u8>)>`, an order of the caller's, and a page after given bytes. It would be both
   no. 1 and `subs_of_family`.

Not needed: a count; the names a row gives; any change to `room`.

**One view.** A read here can be several reads of the store, with a change in between. SQLite has the same between
its statements: `row_heads` is two, `Over` is two for each 400 seeds. But one SQL statement sees one moment, and a
walk along `namers` does not. Rows are only added or erased, so such a walk gives the answer of the beginning, of
the end, or one with some of the rows that came meanwhile. The generation then moves and the reader asks again.

**A damaged record** has no like in SQLite. Decided: the statement is missing in every read that gives bytes or
heads, and the row is still in the lists of ids. A put writes it again, under a **new number**, so its time in the
feed must be a new one too. The backend writes one line of warning with the statement's id and nothing of its text.

What part D found about a damaged statement 1 that was put again as number 3 (its tests, not mine), and what follows:

| in the store | in this backend |
|---|---|
| `held` gives the old number and the old time | it is asked only whether a statement is held |
| the statement is twice in `under`, `namers`, `waiting` | every list here is of rows, and each row is given once |
| a kept index lists the damaged copy under its keys, one made again does not | a list of ids can lose a damaged row when the index is made again. Reading the text of every row of every list would cost about 9 times as much, so I do not. Where the text is read anyway, the damaged copy is passed over |
| the new copy has the time of the second put | the feed gives the statement once, at the new number |

The lead has accepted the third line as a known difference under damage.

**What is over a row, where one between is damaged** (mended after the review of step 3). A damaged row is missing, so it is
over nothing and no way leads through it. `Over` and `OverIn` had gone through it from the seeds up, by the index, and had stopped at it
from the few rows of the asked families down, so the answer changed with the number of rows held. Now both stop. The text of each
row on a way from a seed to an answer is read for that, and of no other. Test: `no_way_leads_through_a_damaged_row`; it goes red without that read,
and where a damaged seed counts as an answer.

The price, only where more than 256 rows of the asked families are held (6,000 rows over one key record, 400 of them rosters; debug build, best of 5):

| | before | now |
|---|---|---|
| `OverIn`, each roster names the one before | 60 ms | 89 ms |
| `OverIn`, half of the rosters name the whole talk | 65 ms | 292 ms |
| `Over`, every row is an answer | 58 to 63 ms | 296 to 300 ms |

`Over` without families is asked only over a device's removal and its landing (`life_signs`, `removal_steps`), which have few rows over them.

**The first-held time is the least of all copies not erased**, not the one of the highest number: this device did
hold the statement then, and the lease and "held before its key ended" ask just that. The bytes and the
place in the feed come from the highest number that can be read.

## 6. Where SQLite writes two things in one transaction

Only what has a statement in it. "Facts" are what the new store keeps with `change`.

| function | statements | in the same transaction |
|---|---|---|
| `put_edition2_statement` | one, or a merge | its names (the rule), the generation (memory). **One put is enough**; a merge is one `change` |
| `put_edition2_object` | one | the generation. One put |
| `put_edition2_genesis` | rows, bundle voices, **and deleted voices** | keys and revocations of the key read model, and occurrence rows. **All three lists are always empty today** (below). So one put, and voices erased |
| `drop_held_row` | deletes a row | asks the fold state and `federation_attestations`; deletes names, fold reads and fold state |
| `drop_erased_row` | deletes a row | asks the names and `federation_attestations`; writes a stub; deletes names and fold records |
| `purge_drop_tombstoned_row` | deletes a row | asks the tombstones; writes a stub; deletes names and the room content index |
| `purge_delete_tombstoned_statements` | deletes a row | asks the tombstones and `federation_attestations`. One statement of SQL |
| `note_voice_proofs` | none | asks whether each statement is held. The proofs go with their statement by a foreign key |

**In the new store a statement and a fact are two commits, and stay so.** The lead's rule: a fact that can be worked
out from statements is written after them, with a mark "worked out up to number N", and an open does the rest; a fact
that cannot is written before the statement; nothing hangs on "new". For each place (all of this is read, not run):

**`put_edition2_statement`, `put_edition2_object`.** One commit, no fact.

**The merged receipts.** They cannot be worked out: a peer brought them. But there is no gap between a put and the
fact of **one** statement. A merge happens only for a statement that is held, and then it is one `change` and no put. A power cut leaves
it whole or not at all, and without it the statement is served as before, until a peer offers the receipt again.
(A genesis write takes many statements: see there.)
Three more cases:

- *An erasure.* The text goes first, then the fact, in the same call before it answers. A cut between them leaves a
  fact for a statement that is not held. It answers nothing, and the next open deletes it. A second call must delete
  it also when `erase` says that nothing was left to erase.
- *A statement put again after an erasure.* A left-over fact is deleted before the put, or old receipts would come
  back.
- *A damaged statement put again.* The fact stays and is joined to the new copy. The place in the feed is the later
  of the fact's time and the new copy's.

**`put_edition2_genesis`.** The key read model is no longer written: `plan_keys` (`genesis.rs:3152`) fills nothing
since v62, and no code fills the occurrences. So there is no fact, and the question "does a second offer mend the key
read model" has no object. What is left is one put and `erase_voice` for each voice to drop. **The drops go first, as
in SQLite.** `oldest_over_the_limit` plans drops only for a voice that is new. With the put first, a cut would leave
a key one voice over its limit, and the same offer again would plan no drop. With the drops first, a cut loses an old
voice that was to go anyway, and the same offer again completes it. If the put fails after the drops, SQLite takes
the drops back and the new store does not. The backend should refuse a write if one of the three lists is not empty,
so that a later change is noticed.

It is one put and then, only if a held voice comes with a new receipt, one `change`. Between them the new ones are there and
the receipt is not, where SQLite has one transaction for both. The part "keys and fold" found this with its power cuts (`CUTS.md`). The next offer
brings the receipt, and the statement then stands behind the new ones in the feed. If no offer comes, this device holds the statement as if nobody had
sent the receipt; section 13 says who would miss it. A panic there is tested too (section 15).

**The deletions** (the part "erase"). Fold records cannot be worked out from statements: they say how a row arrived.
Nor can a stub, once the text is gone.

- `drop_erased_row`: one `change` with the stub and without the fold records, then `erase`. After a cut the row is
  still held, the withdrawal still names it, and the same call does the rest. The other order is not mended: once the
  row is gone the caller finds no kept set and does not call again (`src/ask/blobs.rs:964`).
- `purge_drop_tombstoned_row`: the stub, then `erase`. The tombstone stays, so the same call does the rest.
- `purge_delete_tombstoned_statements`: one `erase`.
- `drop_held_row` **is not mended by either order.** Its door asks the fold record whether the row is held. If that
  goes first, a cut leaves a statement that the sweep never finds again. If the text goes first, the sweep skips the
  row, since it has no first-held time (`fold.rs:1829`), and the record stays "held" for ever. The part "erase" has written it
  since, with a note of the voices to go that the open or the same call finishes (`ERASE.md`). Section 15 has it with panics.

**A stub beside a row that is still held** is new: SQLite never shows it. It lasts from the first commit to the
second, or after a cut until the call comes again. It changes no answer: each of the six readers of a stub asks for
it only when the row itself is not held (`src/ask/rows.rs:2668`, `seats.rs:705` and `998`, `withdrawals.rs:196`,
`src/engine.rs:3284` and `9813`).

**`note_voice_proofs`: a proof is a fact.** At first the proofs were in the index alone, "for they can be made again". But what a statement
is proven to be rests on what was held when it was proven, so a proof made anew need not come out the same, and "beside" found an answer that changed when only the
index was lost. SQLite keeps the proofs in a table, so here they are facts.

- **One fact for each proven statement**, in the space `VOICE_PROOF`. Key: the 8 bytes of the rules' number, then the statement's id. No value. About 96 bytes in the
  log (read off the log's format, not measured). Not by the statement's number in the log: a log that is begun anew gives the number to another statement.
- **No sync more.** A new proof waits in memory for the next commit of facts, for two quiet seconds, or for the close.
- **THE LIMIT THAT STAYS: a proof made in the last 2 seconds before the process is killed is made again at the next start. SQLite loses it only when
  the power goes.** It is seldom seen, for nearly every proof
  comes out the same. The lead has accepted it: else the first read of each new row would wait for the disk.
- Under other rules nothing is proven, as in SQLite. Once a statement is proven under them, its old proof goes.
- **An erasure takes the proof along**, in the same way, without a sync. If a cut leaves one behind, it is of no statement; it goes at once when that statement
  comes again, before it is kept. So nothing is walked at an open.
- **An index that is lost** is made again with the proofs in it, for they are in the log of facts. If the facts are lost, that is in the news as for any other, and every
  statement is proven anew and noted. A store written before this has no such facts: the same.
- Tests: `tests/ceg_proofs.rs` (red before), `a_statement_that_comes_again_is_not_proven_by_an_old_proof`, `a_proof_left_behind_goes_when_its_statement_comes`,
  and `proofs_are_kept_by_their_rules_and_go_with_the_statement`, compared with SQLite.

These are two transactions already today, so nothing new: the attestation, then the statement (`typed.rs:801`);
the hold of a short bundle, then its voices (`genesis.rs`, "Every row and every voice"); a statement and its fold
record.

## 7. What looks odd in SQLite's answers

The new backend gives the same answers, but for no. 1, 2 and 7.

1. **`edition2_rows_naming` answers with a row that is no longer held**, after
   `purge_delete_tombstoned_statements`. That function deletes the statements and leaves the names (ran). The
   selector `Naming` checks that the row is held and does not answer it (ran). The other three ways of deleting take
   the names too. No code calls that function today, only the trait and its test double. In the store an erased row keeps its
   names and keys, so the same answer is possible, but only if the backend remembers which function erased it. **Decided:
   not copied. A known difference, with no caller.**
2. **SQLite trusts the caller's fields.** The columns come from the `AdmittedRow` or `HeldObject`, not from the
   bytes. The new backend reads the bytes alone. The two agree for all that the doors make. A test that puts an
   object with made-up bytes gets another answer (my probe did with `[1, 2, 3]`: SQLite finds it by its `typ`). The count of
   passing tests will show whether any test does it.
   **Decided:** such tests are listed, and the lead decides for each.
3. The text `none` stands for "no address". Asking for the address `none` gives every row of the family that has
   none (ran). I found no caller that asks. The backend would answer it by reading the texts of the family.
4. The trait says of `edition2_rows_at_address` that it also gives rows of unknown address. Since 63.4.0 it does not.
5. The comments say 4,096 changes are kept. It answers for 4,095 (ran).
6. `restamp_row_sqlite` has no caller. So `admitted_us` changes by a merge only.
7. If the newest statement is deleted and the clock has gone back, SQLite can give the same time a second time,
   since it asks for the largest one **held**. A peer that has paged past it would not be served the new one. In the
   store an erased statement keeps its time, so the new backend gives a later one. This is a difference in the
   number of a cursor under a clock that goes back. **Decided: not copied.**
8. `purge_drop_tombstoned_row` leaves the row's fold record, where the two `drop_` functions delete it.
9. `edition2_subs_of_family` without `after` asks for `sub > ''`, so an empty `sub` is never given.
10. `ceg_room_content` is deleted from and never written.
11. `edition2_statements_since` does not say when it leaves something out, for it leaves out nothing: a statement
    that merged a receipt between two pages is given a second time. Its caller has to take it twice.

## 8. What changes in the plan

The lead has accepted all four points, with two conditions for the merged receipts, both to be tested:

- An erasure of the row takes the fact away in the same call, before it answers.
- If the fact is lost with the log of facts, the statement is served with the receipts it came with.

- Decision 6, "the generation is the store's own count of commits, and 'changed since' is `feed`": in its place, the
  backend's own token and list in memory (section 4). Every part that erases or puts a statement calls it.
- Decision 6, "a statement is one `Put`": and a merge of receipts is a fact beside it (section 2).
- One file for the lock around puts, the generation, and the merged receipts, `src/store/ceg/held.rs`, owned by this
  part and used by "erase" and "blobs".
- The store gets reads 1 to 5 of section 5 before the second half needs them. 3 and 5 have a slow way round.
  1 has one too, and the tests would pass on it. 2 has none.

## 9. Tests for the second half

One set of statements into both backends, each function asked of both, for: every order and every page edge of section
1, with limits 0, 1 and above the end; two and three voices of a row, put in both orders; the merge, all its cases; a
drop, a put after it, and a second drop; missing rows in `Past` and `Over`; a row without author, without scope, with
the same key as author and `sub`; signed objects; every case of section 4. Each group of reads gets one planted
mistake that the test must find, such as arrival order in place of row id, `after` kept in (on the `sub` side too: the
first form of the probe missed that one), an erased row answered, a token that does not move on a merge. The rule is
run on random and cut bytes to show that it does not panic.

## 10. The store as it is now (`ceg-store/step1` at 7a7c0c1d), against this map

All of this is read in the code of the index and in `STEP2.md` of part S, not run.

**Has a read I planned no way now? No.** Each has one:

| read | by |
|---|---|
| `rows_of_key`, `rows_open_of_key`, `rows_addressed_to` | `rows_under` over 6, 3 or 1 keys. `after` is left out, each row comes once, and rows without a live voice are left out and do not count. That is SQLite's page as it is |
| `statement_ids_since` | `statements_from`. It begins **with** the given id, so the backend asks for one more and drops the id itself |
| the feed, the next time | `newest`, which also gives an erased entry. That is what I want (section 7, no. 7) |
| `voice_proofs`, `note_voice_proofs` | `proofs_under`, `set_proofs`. The proofs come in order of arrival. SQLite asks for no order either |
| `subs_of_family` | a sorted list in memory, as section 3 has it. The first question reads every text of the family |
| all other lists | `under`, `namers`, `voices`, with the erased ones left out and sorted here |

- The person keys and the recipient key go into `Reading::by_row` and not into `keys`. The others stay in `keys`: they
  are read whole, and an entry in `keys` is 8 bytes smaller and is written behind the last one of its key.
- `rows_under`, `statements_from`, `newest`, `proofs_under` and `set_proofs` are in the index. The store's own doors on
  them, and `erase_voice`, are still to come.

**Nothing in a fact's key that has to be gone some day: yes, this holds.** A fact's key stays readable in the log and
the index after a delete.

| fact | key | value |
|---|---|---|
| merged receipts | statement id | the time, the receipts. Gone when the row is erased |
| the note of `drop_held_row` | row id | nothing |
| edges carried over an upgrade | row id | nothing |

The rule's keys are hashes too: 15 bytes of SHA-256. One word on them: the log and the index keep the names and the
`keys` of an erased statement. Who guesses a whole text, such as an address or an identity reference, can see that an
erased row had it. The stub of a dropped row says more than that in plain.

**No proof quotes its statement: yes, this holds.** The proof's bytes are the name of the rules (`verify-27.0.0/1`)
and nothing else.

**The five points of part S** (`STEP2.md`, "What the store's API lacks"):

| point | answered | by |
|---|---|---|
| 1. The bytes of a held statement can change | yes | nothing in the store: the merged receipts are a fact, put into the bytes when read (section 2) |
| 2. No public count of changes | yes | nothing in the store: the backend's own token and list in memory (section 4) |
| 3. One voice cannot be erased | in the index, not yet in the log and the store | `Commit.erased_voices`; the door `erase_voice` is part B's and D's |
| 4. `put` does not say what was new | yes | `Vec<Kept { number, new }>`. The gap that S's version of `put_edition2_statement` names goes with it |
| 5. Each read has to leave out what is erased | in part | `rows_under` and `statements_from` do it. For `under`, `namers`, `voices` and `feed` it stays the backend's work |

Two lines of `STEP2.md` that this map corrects: `put_edition2_genesis` writes no projection and no occurrences today, the
lists are there and always empty (section 6); and the cell "no way" for the receipts and for the generation.

## 11. What the code does beyond this map (`rule.rs`, `rows.rs`, `held.rs`)

- **One writer's lock for the whole backend**, `Statements::lock` in `held.rs`. Every write that looks first takes it;
  reads never do. Its words in the code say what must not be done while it is held. This part never asks for another
  lock while it has it.
- `edition2_rows_naming` with another role than `target` reads the namers' texts each time. The memory for a generation
  that section 3 speaks of is not built; it waits for a figure that asks for it.
- A store that never held a statement answers "cannot say" at its first change, as SQLite does (tested). After an open
  with statements in it the backend can say what changed since the open.
- `put_edition2_genesis` erases the voices to drop first, one commit for each, then puts the rows and the objects in one
  commit. SQLite does all in one transaction and puts the rows before it drops, so the changed rows are the same with
  another order among them. A power cut or an error can leave some voices erased and nothing put; the same offer
  again does the rest (run: `tests/ceg_rows_genesis.rs` at the door on SQLite, `rows/tests.rs` with a copy of the folder
  after each erasure). Only a voice of a genesis bundle is ever dropped, as in SQLite.
- It says "not yet" by the name `put_edition2_genesis_projections` if one of the three lists that nothing fills is filled.

**If the log of facts is lost, is the absence of a fact dangerous?**

| fact | when absent | dangerous |
|---|---|---|
| merged receipts | the statement is served with the receipts it came with, at its first place in the feed. An older truth. Peers bring the receipts again | no |
| edges carried over an upgrade | the edge is judged by the gate: it attaches only an anchored head. The node trusts less than it did, never more. But no peer brings the fact again | no, but it is counted (`root_edges_carried` in `lost.rs`) |
| under which rows a blob was received | "held before the record began" | **yes**, in both directions: see below |

**What an absent record of a blob does** (five places in `src/ask/blobs.rs` ask it: 1012, 1819, 1848, 1931, 1991):

- *It can be offered wider than it came.* The words of a message lie at a digest too. With the record they are offered
  under no file row. Without it the file rows that name the digest decide, and anybody who knows it can post one in
  public (`held_for_no_file`, and `HeldUnder::PreRecord` of the Kernel, which asks that **every** held row naming
  the digest has the audience; the message's own row is none of these).
- *Bytes can be deleted that should stay.* The withdrawal of such a file row takes the words of the message with it
  (1012), and the dropping of an agent's traces takes a body that also came for a file (1819).

So `blob_received_under` asks the state "records lost" (`lost.rs`) and answers its error there. **It asks for every list and
not only for an empty one.** A list with one row missing does the same harm: the bytes came under a message and under a
file row, the message's record is lost, and the withdrawal of the file row deletes the words of the message.

**What this part keeps in memory.** The last 4,096 changes take 230 KB, which are asked for at the open and not
bit by bit; the times of merged statements; the subjects of the families that were asked for. `tests/kept_memory.rs` counts
what an admitted row leaves in memory and fails on this backend for another reason: redb keeps up to 8 MB of the index's
pages (`CACHE` in `ceg-store/src/index/in_redb.rs`), and the test's allocator sees them. SQLite keeps its pages too, 2 MB for
each connection by its default, but in C, where that allocator does not look. Measured, for 150 rows into a store of 200 and of 800:

| the index's cache | left by 150 rows | |
|---|---|---|
| 8 MB (as it is), 1 MB | 115 KB and 142 KB | grows until the cache is full |
| 64 KB | 23 KB and 7 KB, 16 KB of it the list of changes when it grew bit by bit | |
| none | 23 KB and 3 KB, the same | |

**It is bounded.** The store alone, with rows of 4 KB, a usual set of keys and what Rust allocates counted: 0.7 MB after 800
rows, 1.5 MB after 2,000, 7.4 MB after 10,000, and then level: 7.5 MB after 20,000, 7.7 after 40,000, 5.8 after 80,000, 8.0
after 120,000. So the test looks at the part of the curve where the cache still fills.

**What one read allocates** does not grow with the rows but with the levels of the index's tree. The last read of the same test,
with stores of 200, 800, 1,600 and 3,200 rows:

| the index's cache | 200 | 800 | 1,600 | 3,200 |
|---|---|---|---|---|
| none | 275,448 | 275,448 | 275,448 | 321,592, one level more |
| 64 KB | 65,736 | 69,848 | 73,960 | 87,208 |
| 1 MB | 49,288 | 49,288 | 49,288 | 50,200 |

With 64 KB it is chance which pages of 4 KB are in the cache: within one store the reads differ by up to 16 KB. The test
allows 4,096 between 200 and 800 rows and gets 4,112, which is one page. **With no cache it passes.**

## 12. What the tag `v63.8.0` changes for this part

Read in the tag's code against 63.6.2 before it was merged. **All three are built now and compared with SQLite.** Before
the change the comparison failed at `Past`, as was said below. Five planted mistakes were seen to fail: a family left
out of the room's records, `Past` with every name and with another family's rule, `OverIn` with the names of `Past`, and a
first row that is not the first.

| what | in SQLite | what the backend needs |
|---|---|---|
| a new selector, `RoomRoster(group)`: the `group:roster` and `membership:*` rows whose payload states this group id | a table of its own, `ceg_room_rows` (`V318`), an entry for each such statement, gone with it | one key more in the rule for these two families, from `index_reads::room_of`. A new `REVISION` |
| **`Past` follows fewer names** (`is_past_name`): not `prev`, `further_prev` and `answers` of a room's content (files keep theirs), and not `trusted_through` of a membership row | in the SQL of the walk | `Past` has to know the role of each name. `Over` and `OverIn` still follow **every** name, so the two walks of this backend can no longer share one function, and "over" is no longer "in the past of" |
| a new read, `first_row_stating(digest)`: of the held rows whose bytes contain these 32 bytes, the one held first | `instr` over every statement, by first-held time, then statement id | a read of statements, so it is of this group. It walks the feed until the first match and reads each text. Asked once for old words only (`src/ask/blobs.rs:1990` there) |
| the rules of the voice proofs | `verify-27.4.0/1` | nothing: the rule's version and the proofs go by that text, so the index is made again once |

The change of `Past` would have gone past the tests of this part: their world had no family that it concerns. It has now
(`world`, every role in five families), so the comparison will fail on the tag until `Past` is changed. The new
selector stops the build, since the list of selectors is closed.

No other SQL of this group changed, and neither did the names, the address, the placement or the merge of receipts.
Two new users of what is here:

- `ask::seats::room_content` asks `edition2_changed_since` and takes the rows as a set. It takes a row without a head as
  "changed", which is what an erased row gives here too.
- An agent's records keep a **cursor of the feed on the disk** (`local_agent_record_feed`). So the feed's times have to
  be the same after an open. They are: they are in the log and in the receipts' fact (tested for an open).

## 13. After a panic, and with a damaged fact

**A panic with the lock** does not close it: the next writer goes on in a running process. So the generation moves when a
guard is dropped (`WillMove` in `held.rs`), that is also after an error of the store or a panic. Without it a commit
could be in the store while every kept answer still counts as new. What else was not done, the same call does: receipts
are merged or forgotten on the second call too, also when it finds nothing new and nothing to erase. Tested with a panic
between the steps of a put, a merge, a genesis and an erasure, and the second call from another thread.

**A damaged fact.** The rule is that it is never read as "none". What this part does:

| read | with a damaged value |
|---|---|
| `root_edges_carried` | an error for that key |
| `blob_received_under` | nothing: these facts have no value, only a key |
| merged receipts | **the one exception, confirmed by the lead for serving**: a warning in the log, one more in `Engine::store_news()`, and the statement is served with the receipts it came with |

Why the exception: an error for this one key would not stay with this one key. Every page of the feed that holds the
statement, every whole scan and every reading of its row would fail, for ever, though the signed statement itself is
whole. What is lost is something a peer adds to it, and the same receipts from a peer mend it (tested, also after an
open). The store stays open; before, one such fact refused the open. The damaged fact is left where it is, so it is told at each open,
and it goes with its statement.

**What exactly is lost with one such fact:**

- **The receipts that came after the statement was first held.** They are COSE receipts (RFC 9942) of a transparency
  service, in the unsigned header of the one statement (label 394). They are nowhere else in this store. The receipts
  that the first copy brought are in the log with it and stay.
- **The place in the feed that the merge gave.** If the damage is found at an open, the statement is at its first place again.
  A peer that has paged past that place is not told of it again until receipts are merged anew.
- That time also counts for "one more than the last one given". If it was the largest of all and the clock has gone back
  too, a new statement can get a smaller time, and a peer that has paged further does not find it in the feed. Only read, not run.
- **No voice.** Each voice is a statement of its own in the log, with its own signature. A test damages the receipts of
  one of three voices, and all three are served.
- It is not known which receipts they were. If a peer brings only some of them, the statement counts as mended.

**Who decides by receipts** (read, not run): in this crate **nobody**. `receipt_rule` and `read_receipt` in
`edition2/receipts.rs` have no caller. The function `admission_unit_receipt`, which the comments there and in
`admission_unit.rs` name as the check before a unit runs, does not exist any more, nor does `admission_unit_runnable`. The Kernel
at our revision does not name the header. What is left are the merges at a put and the bytes that are served. A host that reads
the receipts out of these bytes by that rule can only wait longer: a receipt that is missing never makes a unit
run. So no read has to be an error for that statement.

**The host can count it:** `served_without_merged_receipts` in `Engine::store_news()`, 0 if all is well. Damage from before the open is known at the open,
later damage from the first read that meets it. A statement is counted once, and not any more when receipts are merged
again or it is erased. Tested, and each of these seen to fail. If the facts' keys are lost and the index too, nobody
knows that there were receipts: that is not in this count but in `records_lost` there. One case is only read: a reader meets the
damage while a writer mends it, and does not count it then.

**Lost facts with the index kept.** `a_blobs_rows_are_not_said_where_facts_were_lost` lost a fact with the index gone, for
`for_tests::lose_fact` removes it. That a loss in the last commit is not seen then is the limit in `STEP2.md`. The test now has the other case too: with the index
kept, the key of the last commit is damaged in the log, the state is not entered, and every list is still whole, for the index knows
the keys and these facts have nothing else.

## 14. Which time a statement gets

Run on SQLite with a clock that stands still, goes back and goes on (`tests/ceg_rows_clock.rs`):

- Only what is written takes a time: a new statement, and a merge that brings a new receipt. A statement that is held, or
  receipts that are held, take none.
- In one write of several, the times go up by one in the order offered, and a merge takes its own in between. A
  statement that is new and gets a receipt later in the same write has two: the first is its first-held time, the second its
  place.
- The changed rows are told in the same order.

The first version of the put gave a time to everything offered, and did the merges last. The part "beside" found it: with
a clock that stands still the next new statement came one microsecond late. In a write with both kinds the order of the
feed was another one too. Now the put looks at everything first and then writes: the new ones in one commit, the merges in
one more.

## 15. The one lock under threads

The tests are in `src/store/ceg/threads/tests.rs`, with `ceg-under-test`. They are in the crate and not in `tests/`, for the plans of the
blob writes are the crate's own types. What each function writes is in `WATCHED.md`, from a run.

**How "the same as in some order" is checked.** Each write takes the lock once, and the turns with it are counted. So the order there was
is known. The same writes are made again in that order on SQLite, and **every answer and every read has to be the same**, also the order of the feed.

| test | what it does |
|---|---|
| `writes_from_many_threads_are_as_in_one_order` | 8 threads, 250 writes each, of 37 kinds in every group, on six things. Twice |
| `writes_that_always_meet_are_as_in_one_order` | 24 runs with a few kinds each on two things (keys: five). Every six writes all threads stop, every read is compared, and they begin on new things |
| `a_panic_behind_every_step_is_mended_by_the_same_call` | the nine writes of `SCENES`, a panic behind each of their 30 steps; all reads and writes of eleven kinds on other things; the same call again. Then every fact, piece and read is as after a whole call |
| `a_read_whose_bytes_go_meanwhile_looks_again` | a blob is deleted between a read's look at its row and its bytes, three reads. The first version waited for this to happen by chance and failed under load |
| `another_write_meets_a_drop_that_was_cut` | the row is put again and not dropped again. It gets no old receipts |
| `panics_among_threads_are_mended` | 6 threads, 1,000 writes each on things of their own, and about 100 planted panics among them. Each makes its call again and has in the end what SQLite has |

Beside the writers in the first two: three readers of everything, one that reads nothing but bytes, and one that keeps what it read and reads anew only what "changed since"
names, as Persist does. A read is never an error, a blob is never half there, and what was kept is what is held in the end.

- **No deadlock.** If the threads are not through within two minutes, the test prints what each had done and fails.
- **The lock.** Of each function the test knows how often it took the lock and which writes it made. A write without it, a function that takes it twice, and a read
  that takes it (but for the known ones) fail.
- **After a panic the lock goes on.** What the second call says is then either what a whole call says or what a second one says: a drop
  says 0 and not 2, a delete says "was not held", a batch of chunks says that the place is taken. The caller of the first call was told nothing.

**All of them again, on any commit:** `python3 design/ceg-store/step2/plants_rows.py FOLDER` writes 148 mistakes into a checkout, builds once and runs the tests
with each: 56 of the reads, the rule, a genesis and the threads, a write without the lock for each of the 36 functions, `drop_held_row` among
them, and 23 of the list of changed facts (section 18). It takes some 20 minutes on four cores. None was missed on `5a385bd8`. A mistake whose text is gone stops it, by name. Not in it: the
comparison with a deceived count (chance), the stub of a row not held (`tests/ceg_erase.rs`, by hand), and `tests/ceg_damaged_row.rs` and `tests/halt_lost.rs`.

**Mistakes planted, each alone:**

| the mistake | found by |
|---|---|
| a write takes no lock (each of the 35 functions there were) | 34 by the count of the locks; `store_planned_blob` already by a read that finds a row without bytes |
| the same, but the count is deceived, so that only the comparison with SQLite can tell | 34 of 35, four of them not in every run, for it is chance who meets whom. Not `removal_ack_put`: it keeps the first time, and nothing reads that time |
| the lock let go and taken again between the look and the change | two locks in one call |
| a read of voices takes the lock | the count |
| a function takes the lock while it has it | the deadlock is told |
| a read of bytes that are gone does not look again (brought about, not hoped for) | `a_read_whose_bytes_go_meanwhile_looks_again` |
| a panic closes the lock | the panic tests |
| the generation moves before the commit | "an old answer was kept" |
| the facts of a blob before its bytes; the text of a row erased before its stub is kept | the panic tests |
| old receipts are kept for a statement that is put again | `another_write_meets_a_drop_that_was_cut` |
| `drop_held_row`: the fold record goes before the text | the panic tests |
| the note of a delete is cleared and the bytes stay | not here. `a_delete_that_panicked` of the part "blobs" |

**The price.** How long a small write (one fact) waits while other threads write without a pause. Median, 95th of 100, largest, of 400; the second of two runs. Four
cores, a synced folder in a cloud machine. The release build has `lto` off. How fast a sync is on that disk was not looked at.

| beside | debug | release |
|---|---|---|
| nobody | 0.4, 0.9, 48.5 ms | 0.4, 0.6, 2.1 ms |
| 1 thread, small writes of every group | 0.6, 2.2, 5.6 ms | 0.5, 1.6, 2.7 ms |
| 4 threads | 1.7, 4.8, 6.3 ms | 1.4, 3.4, 8.0 ms |
| 8 threads | 3.5, 7.4, 13.9 ms | 2.4, 5.4, 12.2 ms |
| 1 thread, blobs of 1 MiB | 1.5, 3.5, 4.6 ms | 2.0, 3.2, 4.4 ms |
| 4 threads | 15.3, 18.1, 22.0 ms | 7.4, 10.2, 13.7 ms |
| 8 threads | 35.3, 40.5, 212.0 ms | 18.4, 22.8, 50.7 ms |

The first run gave nearly the same middles. The largest one jumps from run to run (up to 296 ms in debug), also beside nobody. So the wait grows with the number of
those who write, about one blob's time for each.

**Not tested here:** the graph under threads (its four writes are one `change` each under the lock, seen in a run); the two prunes and the content keys (the same);
errors of the disk while threads write; more than one process, which the folder's lock keeps out.

## 16. What is deleted for good where this part says "none"

Read, not run. **`blob_received_under`** is asked before bytes are deleted, at four places in `src/ask`:

| place | where the whole record is gone | where one row of it is gone |
|---|---|---|
| a file row is withdrawn (`blobs.rs:1066`), and each chunk of a chunked one (`chunks.rs:1902`) | kept, if they are somebody's hidden words | the words of the row that is missing are deleted with the file |
| an agent's traces are dropped (`blobs.rs:2122`) | a body that also came for a file is deleted | the same |
| the words of a row that was withdrawn or taken down (`disclosures.rs:1541`) | whose they are is guessed from the two times (`own_content`) | they stay |

**A damaged statement does the same with no fact lost.** Run, `tests/ceg_damaged_row.rs`: two rows name the same bytes, one is damaged, and
the other is withdrawn. The bytes were gone for good in all four cases: two files of one author; a file of the author and one of somebody else, whose row this node only passes on; a message with hidden words and a file row that states
their digest, which anybody can write who sees the message; two messages with the same hidden words. `edition2_voices` gives nothing for the damaged one,
so every reader takes the row for gone.

**Decided by the lead: such a deletion waits and is told.** `damaged_row_that_needs` (`damaged.rs`) finds the row by the index and by this device's records,
and `delete_blob` asks it (the part "blobs"). It sees a row of any signer, for it looks by the address alone. With it the four cases keep their bytes.

## 17. A halted node that lost records

Run, `tests/halt_lost.rs`, each case on a store that was closed and opened again:

| what is lost | does the halt stand | what the news says |
|---|---|---|
| the latch; the latch and the record that the halt was judged | yes, from the signed statement (`read_latch`), and it is written down again | that `get_halt_latch`, `get_active_halt` and `fold_state` may have lacked something |
| the latch, and the signer has no seat in the bundle in force any more | yes, by the record | the same |
| the latch **and** the record, and the signer has no seat any more | **no: the node goes on** | the same, and `halts_not_applied()` names the halt: its statement is held and can be read |
| the statement is damaged | yes, by the latch | one damaged statement |
| the statement is damaged **and** the latch is lost | **no: the node goes on** | that those reads may have lacked something, and `damaged_statements()` says that it was a halt |

**Every question about the accord applies a held halt that it can judge**, `accord_history` too, for it asks `halt_in_force` (run on SQLite and on this
store, twice and apart from each other; the test is `tests/halt_history.rs` of "keys and fold"). It can judge one whose signer has a seat in the bundle in force, or one with the record that
it was judged. It writes the latch, the fuse begins at that read, and the halt stands after a start. So a halt that was held and never judged is applied by the
first question. The two cases with "the node goes on" are not applied by it, on either store.

**Which door applies such a halt** (run). None, since 63.9.0: `put_accord_row` and `halt::put_invocation` judge it under the bundles in force and refuse it, and the crate's
door takes no roster any more. Up to 63.8.0 `halt::put_invocation` with the roster of the held bundle that seats the signer did.

A halt that was set by the Python door `set_active_halt` (`ffi/pyo3.rs:5241`) has no statement at all, so it is gone with its latch (read).

## 18. Which of this device's own facts changed

`changed.rs`. An answer of a gate is to say how long it holds (step 3, `ROOMS.md`, 4.4). Where it rests on rows, `edition2_changed_since` tells. Where it rests on a
fact of this device (a blob is here, an erasure is finished), nothing did. So the store keeps a list in memory: a kind and 32 bytes for each fact that changed.
**Nobody reads it yet**; step 3's answers will. It changes no answer of today.

- **One place makes it**, `Noted::change` and `Noted::later`, by the space that is written. No caller has to say anything.
- **A table has every space**: what a change there tells, or why it tells nothing. A new space without a line **stops the build of the tests**.
- **It says too much and never too little.** It answers "I cannot say" for a mark of another open, after 65,536 entries, after an index that was made again or a damaged
  record that was met for the first time, after a change in a space without a line, and always while records are lost.
- The moment between a commit and its entry is not covered here. Step 3 puts two counters round each write.

**Is the table right?** `tests/ceg_gate_facts.rs` asks eight gates about files and words, before and after each step (the row, the bytes, receipts, a withdrawal, a takedown, its
execution), and the store tells which kinds of facts were read. All of them have a line that says so. Two were not in step 3's table and need no entry: `BLOB_GOING` and
`VOICE_PROOF`; the table has the reasons (read). **Not shown:** that a gate reads `SEAL`, `STREAM`, `STREAM_OF_CHUNK`, `DAG_OF_CHUNK` or `CHILD_ROOT`, for no scene made one do it.
They are told all the same. A gate that reads one more kind in a scene that is not here is not seen by this test.

**Planted, each found:** each of the 14 lines left out; a change that is not told, at once and later; and seven more in `plants_rows.py`. By hand: a space without a line, where the
build stops; and each line that the gates need set to "no gate reads it", 12 of 12 found by the test of the gates.

## 19. The first open after the rule changed

When `CegRule::version` is another, the open makes the index again from the log before anybody has the store. **Measured** on 2026-12-29, release build without link-time
optimisation, 4 processors, a virtual disk; statements of 3,917 bytes made from ten signed ones, each with three keys, one key in order of row and one name; `CegBackend::open` in
a process of its own. How: `index_again_measure.rs.txt`.

| | 17,000 statements | 1,000,000 |
|---|---|---|
| the same rule | 4 ms, cold 13 ms | 3 ms, cold 20 ms |
| **another rule** | **0.6 to 0.7 s**, cold 0.7 s | **84 to 95 s**, cold 87 s |
| another rule that gives two keys more | 0.7 s | 90 to 92 s |
| most memory of the process | 34 MB | 45 MB |
| the index's file; with the two keys | 17.9 MB, the same | 1,095 MB; 1,142 MB |

- Reading a statement by the rule takes 12 to 14 us, so about 13 s of the 87. The rest is the log's and the index's.
- **Killed after 30 s, the next open goes on** and does not begin again: 72 s more, then 4 ms. A power cut at this place was not run here.
- Two keys more cost little of it. What costs is that the index is made again at all.
- **It happens today with every release that moves `PROOF_RULES`**, for that text is in the version: from 63.4.0 to 63.9.0 it moved twice (26.1.0, 27.0.0, 27.4.0). It is there because
  a family and an address are read by tables of CIRISVerify. Most releases may leave these as they are; that was not looked into.
- Not measured: a phone, a slow disk, a store with facts and blobs.

## 20. The same update on SQLite, and where the time goes

**Measured** on 2026-12-29, same machine and kind of build; `after_an_update_measure.rs.txt`: two builds that differ in the text of `PROOF_RULES` alone. A store has 2,000 key records with
sound signatures, which are read, and for the rest messages that nobody reads. The time of an open is here that of the whole `Engine`.

| 1,000,000 statements | SQLite | the new store |
|---|---|---|
| an open, the same release, nothing in the system's cache | 15.8 s | 3.3 s |
| the same, in its cache | 1.9 s | 1.7 s |
| **the first open after `PROOF_RULES` moved** | **1.9 s**: nothing is made again | **90 s**: the index is made again |
| the first read of a row after it, which proves its statement again | 5.3 ms | 4.9 ms |
| any other read of a row | 0.14 to 0.16 ms | 0.13 to 0.19 ms |
| **the first open after a release that reads its columns from the statements anew** | **463 s** | the same 90 s |
| most memory of the process | 1.0 to 1.1 GB | 33 MB, 47 MB while the index is made |

With 17,000: after `PROOF_RULES` moved 0.07 s and 0.8 s; the columns anew 1.1 s.

- **On both stores the proofs are run again at the reads and not at the open**, each once, and kept. That part costs the same. The index comes on top of it on the new store.
- SQLite has the like of our making again: `index_v` (V309) says of a statement that its columns are to be read again, and the open does it before anybody is served, 500 to a
  transaction. The test set it to 0 for all.
- That an `Engine` opens in seconds and not in milliseconds is on both stores: on the new one its start reads all statements once (4 GB). Which question does it was not looked into.

**Where the 86 s go**, by a clock around each part:

| | |
|---|---|
| the index's own inserts (`index.add`, redb) | 70 s |
| the rule reads the statement | 12 s |
| the index is flushed on the way | 2.3 s |
| the log is read and checked | 1.9 s |

One of the four processors works. **No signature is proven** (none was counted, and `CegRule` calls no such thing). **More memory does not help**: with 64 and 256 MB for the index it is 89 and 91 s, with
1 GB 68 s. So it is the work in redb and not the disk.

## 21. What the rule takes from CIRISVerify

Read in 27.4.0, and compared with 26.1.0 and 27.0.0, the two before it here.

| what | where the rule uses it | did it change since 26.1.0 |
|---|---|---|
| `cde::decode`, which also refuses what is not in the one form | every statement, its header and its payload | **yes**, 26.1.0 to 27.0.0: a decimal whose large mantissa is divisible by ten is refused |
| `namespace_match::family_id`, which only writes a name in another way | about ten names that stand in Persist | no |
| `namespace_match::resolve`, which reads the registry | one name, that of the custody receipts | the registry did; this answer was not run on the old one |
| `edition2::hash_digest_value`, `IDENTITY_REF_PREFIX` | the address of a custody receipt; to whom a welcome is addressed | no |

**So a fingerprint of families and addresses is not enough**: it would have missed the one change there was. The rest of the rule is Persist's own (`address_of`, `names_of`, `placement_of`,
`room_of`), and until section 22 nothing noticed if one of them changed and `REVISION` stayed.

## 22. When the index is made again, and what stands before a wrong one

**Decided by the lead.** `PROOF_RULES` is out of the version. A new CIRISVerify that leaves alone what the rule takes makes no index again. The version is `REVISION` and `rule/readings.txt`.

**Measured, 1,000,000 statements, the first open after `PROOF_RULES` moved: 90 s before, the time of any other open now.** The kept proofs end by themselves: each has the number of its rules in its own
key. After such a release no old one is given out, and the first read of a row proves it again (2,000 of 2,000, 5.2 ms a row; 0.16 ms at the next read).

An index that is wrong tells nobody: a statement is held and not found. **Guards 1 and 2 are the nets for a change of the rule. The third catches what they cannot know of: a store that another build has written.**

1. **One hash of what the rule reads** from 138,865 statements made from fixed seeds (`rule/tests.rs`): each family it knows, each member there, missing and of every kind of value, every refusal of the
   decoder, spoilt bytes. It is compared in every run of the tests, 15 s in a debug build. Its file is part of the version, so whoever writes the new hash has every index made again.
2. **A hash of the text of what the rule uses of CIRISVerify.** It is red when that text changes, until somebody has looked. The test asks `cargo metadata` for the folder, and **fails where the source is not
   there**. It does not have `namespace_match::resolve`, whose one answer that counts is in guard 1.
3. **A look at the index, once for each build** (`look.rs`): a small one within the open, and beside the work a pass over every statement. At the open the newest 8 statements and 4 from places by chance are taken out of the files of the log, by a function that has no store in its hands, and are looked for in the index under
   each name and key. If one is not there, the index is made again within that open, the names of lost facts are taken over, and the news and a signal say it (`Mended`).

**The check that counts:** CIRISVerify's own decoder was put back by hand to what it was in 26.1.0, for the one decimal of section 21. Both hashes turned red.

**The look at the open is small**, for an open is not to wait for it: about 5 ms, and 10 to 25 ms where the files are not in memory.

| the look alone, nine opens each | in the system's cache | not in it |
|---|---|---|
| 17,000 statements | 2.8 to 4.7 ms, the middle 3.5 | 10 to 14 ms |
| 1,000,000 | 4.0 to 6.6 ms, the middle 4.9; the first after a while 10 | 11 to 25 ms |

**It misses much**, also in the best case, where the key that is missing is one that could be looked for:

| read otherwise | one open misses it | ten opens |
|---|---|---|
| one statement in 10 | 28 % | 0 |
| one in 100 | 89 % | 30 % |
| one in 1,000 | 99 % | 89 % |

It is only for the opens before the pass is through.

### The pass beside the work

Only another program can read a statement otherwise, so each build looks once at everything, and no open after that looks at anything.

- **It goes over the whole log**, record by record, by the files alone, two seconds after the open and in a thread of its own. It works 1 ms and rests 3.
- **A note of this device says how far it is:** "under way, up to N", "well", "well but for N that nobody can decide", "made again by this build", or "something is missing". It is written every 500 statements with the next change of facts, so it costs no sync.
  A store that is closed goes on there at the next open. The end is the newest statement of the moment when it began, for what comes later this build has put itself.
- **When one is missing** the host is told at once (`News::unfinished`, and an error in the log). The store goes on serving, **and answers may lack rows until the host opens it again**: that open makes the index again.
- It also sees a statement that the index does not hold at all, which the look at the open passes over.
- **The host reads it** in `Engine::store_news()`, as `News::index_look`: the number of the build and what it found, with the count of the undecided **by the kind of key** (`Undecided`). `News::is_well()` does not go by that count.
- After an index that was made again no pass begins, for it would ask this build for what it has just put. The note says "made again by this build" and not that anybody has looked. A record of the log that is damaged is told by the open
  itself, at every open (`a_damaged_record_is_told_at_every_open_and_the_index_is_made_again_once`).
- **It decides what it can see.** A list is read 20,000 deep, and once in a pass. A statement that stands further down in one of its lists is counted as undecided, under the kind of that key, though it was found under all its other keys. A question of the store "is this one under this key" would decide them all; it is not in this version.
  With "well but for N" this build does not look again.

**Measured**, a release build, with a put every 6 to 8 ms beside it. "Many chats": messages of the producer of `src/ask`, in 333 rooms of 3,000 with 12 members each of 1,000 people, mixed. "One chat": one room, ten writers. The first
three were in the system's cache. The last two began with nothing of the files in memory and had 1.5 GB of it, on this container's virtual disk; the store had grown by the puts before.

| | statements | the pass | read, in calls | of that from the disk | undecided |
|---|---|---|---|---|---|
| one chat | 17,000 | 2.4 s | 0.2 GB | | none |
| one chat | 1,000,000 | 206 s | 20 GB | | 978,086 |
| many chats | 1,067,817 | 686 s | 43 GB | 0.4 GB | 1,045,856 |
| one chat, cold | 1,457,983 | 388 s | 27 GB | 13 GB | 1,435,983 |
| many chats, cold | 1,278,993 | 716 s | 53 GB | 12 GB | 1,257,071 |

During the first two minutes of the last one something else was compiled on the machine.

**The undecided of many chats stand under one key alone, the rows of a family**: `chat` is one family for all chats, so that list has the whole store in it. Under their signer, their author, their subject, the rows that they name and their place in order all were
found. In the one huge chat they are undecided under its signers and its writers too.

**What a miss there would mean:** the row is found by its room, its author, its signer and its place, and not by "all rows of the family `chat`". **Who asks that** (read, not run): nobody in this crate asks it of `chat`. `rows_by_family`, `over_in` and
`edition2_rows_of_family` are asked for the families of seats, membership, delegations, takedowns, objections, occurrences, grants, traces, builds and files, and `FederationDirectory::edition2_rows_of_family` is open to a host. Each of those families has its own list, decided whole
up to 20,000 rows. A node with more traces or files than that has the weak place there. **What a miss would do with a trace** (read): when somebody asks for the erasure of
an agent's traces (`Engine::delete_traces_for_agent_id_hash`), their bodies are found by that list. A body that the list does not give **stays, and the call does not say so**: it returns how many it dropped. Nothing is lost; something is kept that should be gone, until
the index was made again and the same call is made once more. For such a trace the pass says "undecided", under the family, and not "well".

**How long a put waits**, 1,000,000 statements:

| | puts | middle | 999 of 1,000 | more than 50 ms | more than 100 | the longest |
|---|---|---|---|---|---|---|
| one chat, 15 min with the pass | 115,457 | 1.1 ms | 15 ms | 5 | 0 | 91 ms |
| 15 min without | 115,015 | 1.1 | 17 | 1 | 0 | 59 |
| 15 min with it, again | 113,091 | 1.2 | 16 | 4 | 0 | 53 |
| 15 min without, again | 114,420 | 1.1 | 15 | 1 | 1 | **499** |
| many chats, 25 min with the pass | 173,891 | 1.4 | 33 | 16 | 7 | 247 |
| 5 min without | 37,285 | 1.1 | 28 | 1 | 2 | 287 |
| many chats, cold, 25 min with it | 179,464 | 1.2 | 33 | 22 | 8 | 407 |
| one chat, cold, 15 min with it | 113,358 | 1.2 | 15 | 9 | 0 | 86 |
| 5 min without | 37,833 | 1.2 | 16 | 1 | 0 | 65 |

**A put that waits longer than 100 ms waits for the disk.** Of these 18, 16 were one sync of a file each, by a clock round every sync, with the pass and without it. One waited 124 ms for a list that the pass read, cold. One of 117 ms, cold, is not explained. A wait of 503 ms that was seen
once, before there was such a clock, is most likely such a sync too; that cannot be shown any more.
What the pass does add is some 13 waits of about 50 ms in one chat, and in many chats some 2,300 lists of 25 to 60 ms, spread over the first minutes, for which about one put in 300 waited longer than 25 ms.

**A fault that the one chat did not show.** The first form of the pass forgot all lists when its memory for them was full, and read them again. In 333 mixed chats it came to 9,888 statements in 420 s, and 5 of 100 puts waited 21 ms or more. Now each list is read once, room is made from
what the pass has gone by, and without room it is undecided (`no_list_is_read_twice`). The most that it kept was 3.9 million numbers, 16 MB.

**Planted, each found:** 28 mistakes of the look in `plants_rows.py`, with "a kept proof outlives a change of the rules" among them; also: the address of a file is read otherwise, one name is left out, the decoder takes what it refused, a
missing key is passed over. "The sample is taken through the index" cannot be written, for the function has no store; a test takes the sample with the index gone.

**Which question reads everything at the start of an `Engine`** (section 20; seen with a debugger). On SQLite `plan_statistics_at_open`, at every open. On the new store `unreadable_bundles`, by `Engine::lost_root`, and **only where no
root is in force**: 1,000,000 statements open in 20 ms with a root (cold 57), and in 1.5 s without (cold 3.3 s). That is a known cost of two kinds of node: one that is opened with
`with_signer_pre_genesis` and has no root yet, and one whose bundle is damaged or lost. A note "this node has had a root" would answer it at once; there is none yet.
