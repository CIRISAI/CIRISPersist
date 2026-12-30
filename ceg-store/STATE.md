# Where the refactor stands (CIRISPersist#1389, "Persist without SQL")

**30 December 2026, 16:05 UTC. The work is STOPPED since 15:58 UTC, by the owner's word: nothing runs, and nothing goes on by itself. Read this page first.** It is written so that somebody who has seen nothing else can go on.
`PLAN.md` beside it is the journal: every decision with its time and its reason, 7,000 lines, not a summary. Where the two
differ, this page holds.

A word used all over: **the hash** is the one commit of step 1 on which every check has run and which everybody then builds on.

## In short

| step | what it is | where it stands |
|---|---|---|
| **1. The store, as a crate** (`ceg-store/`) | a log of signed statements, and an index that can be made again | **Built. The last round of checks on `b42591d82` was stopped before its end**, with nothing red in what had run. No hash is named. Nothing is in `main` |
| **2. The statement layer** (`src/store/ceg/`) | the new store behind today's traits, behind the features `ceg` and `ceg-under-test` | **Built, first commit named** (`35674644`). 3,524 of 3,539 tests pass on the new store; 14 others are listed by name, and one scene did not come about. The second commit waits for step 1's hash. No pull request yet |
| **3. Rooms kept ready** | answers are kept until their own room changes | **Three parts are open as pull requests**, #1408, #1412, #1413. The larger parts are designed, not built |
| **4. Moving a store over** | from SQLite to the new store, one way | **Built and tested for statements only.** A store with any row in 41 tables of facts is refused, so no real node can be moved yet |
| **5. Taking out** | what nothing calls; then SQLite, the agent's tables, Python | **The first line is a pull request**, #1407 (126 functions). The rest waits for releases of others |

No version number is decided. No tag was made by this work.

## The pull requests, and the order to merge them

All five are the lead's, based on `v63.9.0`. The Persist side had asked that nothing goes into `main` before CIRISServer 0.7.11 is tagged; `v0.7.11` is there now. **Another session does the merges, by the owner's word; the lead merges nothing.** Every
push to them starts the organisation's CI, so they are left alone while they wait.

| | what it does | CI on its head | merges |
|---|---|---|---|
| [#1406](https://github.com/CIRISAI/CIRISPersist/pull/1406) | a file's bytes taken in steps, and read in parts | green | alone, at any time |
| [#1408](https://github.com/CIRISAI/CIRISPersist/pull/1408) | a member's newest rows in a room, read over the kept rows | green | alone, at any time |
| [#1407](https://github.com/CIRISAI/CIRISPersist/pull/1407) | takes out 126 functions that nothing calls | green | first of three |
| [#1412](https://github.com/CIRISAI/CIRISPersist/pull/1412) | a kept seat reading ends by the questions it asked | green | second. Its base then becomes `main`, `main` is merged in, and its random worlds, suite and 17 planted mistakes run once more |
| [#1413](https://github.com/CIRISAI/CIRISPersist/pull/1413) | a question that only asks whether bytes are held writes nothing | 26 green, 8 skipped; the iOS device leg got no macOS machine, twice | third, in the same way |

The Persist side's session read three of them before it ended, and said so on each: #1408 "nothing to change"; #1406 right, with its main cases still to run on Postgres; #1407 with three things to do at its merge:

- A switch goes with what it switches ([#1411](https://github.com/CIRISAI/CIRISPersist/issues/1411)): the two settings go in the same merge, and CIRISServer hears of it first.
- `put_scope_blob` stays and `evict_scope_blobs` goes, so that store could only grow: one of the two has to change.
- CIRISServer 0.7.11 and CIRISEdge 47.11.0 are built against it.

Nobody outside the refactor has read #1412 and #1413 yet, and no person has reviewed any of the five. On 30 December the five and #1417 merged one after the other without a conflict (a trial on one machine, pushed nowhere).

What each merge needs in detail: `design/ceg-store/step3/WHERE-STEP-3-STANDS.md` on `ceg-store/s3-kernel`.

## What has to happen next, in this order

1. **Name step 1's hash.** The candidate is `b42591d82` on `ceg-store/e-proof`; later commits there change tests, plants and texts only. The checks on
   it were stopped on 30 December. The table says what is done and what is owed; a run that was cut off is begun again from its start.

   | check | done, nothing red | owed |
   |---|---|---|
   | the whole suite under seeds 0 to 15 | no seed is whole. Cut off: 0, 1, 6, 7, 12, 13 | all sixteen |
   | part D's store tests under seeds 0 to 15 | 0 to 12, 182 tests each | 13 to 15 |
   | part C's index tests | 0 to 3, 73 each | 4 to 15 |
   | part E's proofs | 0 to 3, 164 each | 4 to 15 |
   | planted mistakes, plain | D 108 of 108, G 109 of 109, B 9 of 156 | B 147, C 104, E 81 |
   | planted mistakes with `SHIFT=1` | D 20 of 108, G 45 of 109, all found | the rest |
   | macOS and Windows | Windows, half B: 206 tests. The four other jobs that got a machine were cut off, none red | a whole run, with the mistakes and clippy |
   | the search over 100,000 disks for each kind of record | on an older source only | on the hash |

   Before that, four last commits of the parts go into `ceg-store/e-proof` (texts, plants and one new test, no source): `d-store` `a9026a994`, `c-index` `de34b4eb0`,
   `b-log` `f74f85327`, `g-tool` `d4c87ecba`. The rules by which a run counts are below.
2. **Take the hash into `ceg-store/step1`.** This branch's own source is an older head, `75893a1dd`: do not build on it.
3. **Step 2's second commit:** begun on `ceg-store/s2-second` (`d8ff56366`, unfinished: it builds, its first run was cut off, and two tests are red and not looked into). It is `ceg-store/s2-shell` with the hash merged in, the whole suite on both stores, and the random comparison
   of 1,000,000 steps with SQLite (`ceg-store/s2-beside`) from that commit on.
4. **Pull requests for steps 1 and 2**, behind the feature. `design/ceg-store/step2/ci-before-main.patch` goes in with them, or the CI fails.
   With them an issue at CIRISServer: what a host is told, and what it has to do.
5. **The round for size, and the mends behind the hash** (list below). Each change of the source starts all counts of point 1 again; so they are
   done together, once.
6. **Step 4:** the 41 tables of facts (`design/ceg-store/step4/FACTS.md` is ready to hand out), then every read of both stores compared.
7. **Step 3's larger parts and step 5**, in the order of their own pages.

## Step 1: what is shown

The issue's boxes, on the source of the candidate unless another commit is named. `PROOF.md` on `ceg-store/e-proof` has each with its test.

- **Power cuts, a full disk, short writes, failed syncs, wrong bits:** simulated. Of 338,802 opens after a second hurt none was silent; of
  7,272,827 places at which a process was stopped none was wrong. The full 100,000 disks for each kind of record ran on an older
  source (`928da91d`) and are owed on the hash.
- **The six deliberate mistakes are found**, and beside them the parts plant 571 of their own. On this source part D's list of 108 is through, all found (one of them by a
  test that was written for it), and G's 109. The table above has the others.
- **The index deleted at any moment:** the same answers for a log without damage. Not the proofs: they are in the index alone, and
  the program sets them again.
- **1,000,000 rows open in under 50 ms and 16 MB** after a close or a kill; about 105 ms after a power cut, which the owner has accepted. After a kill in
  the middle of an erasure the next open reads everything once: 1 to 4 s.
- **Size:** 1,038,464 bytes added to a program built for size that ends at a panic, 10,112 under 1 MB. With unwinding it was more; not measured on this head.

**What is not shown:** no real power cut on real hardware; no phone; no volume that is really full, but for short tests; the last complete run on an arm64 Mac is that of
`49c005d1`, for want of machines.

### Known limits of this head

The full table is at the top of `PROOF.md`. These are the ones a host should know:

- **The note of a loss can itself be lost.** Records are damaged or gone, the open says so and notes it in a file, and the index is made without them. If a second damage then takes that file, a missing segment is still named, but a hole in the middle is
  said by nothing, and the few records behind it read as if they had never been there. If the index goes later, it is said again. This is the first mend behind the hash; `ceg-store/OPEN.md` on `ceg-store/d-store` has the table of cases and a patch that is not whole yet.
- **Never carry an index file from one folder to another; delete it instead.** An index of another copy whose place is by chance the end of a commit is believed.
- An index of an older time, put back by hand, can make the open name things as lost that were removed. The open says how many names came that way
  (`Opening::facts_named`).
- On a volume that does not keep syncs or names of files, a tidying can lose old facts, and an open may not say so. Linux, macOS, Android and iOS on their
  own file systems are not such volumes. Windows is assumed not to be one; that is not tested.
- A folder copied while the store works is no backup.
- One process opens a store at a time.

### The list behind the hash

First the note of a loss in a second place. Then, in an order still to be settled with the sizes that the parts gave: a word of the index's last commit (this ends the
limit on files mixed by hand); an index just made is called too old; one loss counted as one; a mark that was a false alarm can be taken away; no tidying where a volume does not keep names,
unless the host asks; a setting "do not believe an index here"; less memory while an index of 1,000,000 facts is made (370 MB); a tool that reads facts out of files set
aside. The parts' own lists, with reasons and sizes: `PROOF.md` ("The log: what is behind the hash") and `INDEX.md` on `ceg-store/e-proof`.

## Step 2: what is shown

`design/ceg-store/STEP2.md` on `ceg-store/s2-shell` is its page.

- **Every test that takes a store address:** 3,524 of 3,539 on `bdf180276`. 14 are named there with the reason; the last is a test of the comparison whose scene did not come about under one seed.
- **SQLite beside the new store:** 121 worlds, 126,921 steps, 5,784,398 reads of each side, no difference that is not on the list of known ones; 150 of the 186 functions compared. The box asks for
  1,000,000 steps on the final commit: owed. **On a full disk the comparison is not green:** four of its sixteen settings (12 to 15) show differences. For 12 to 14 the test's own model was wrong; it is mended and has
  not run again. 15 is not sorted: one entry in one list differs, seen once.
- **CIRISEdge's `StorePort` suite:** 228 of 234 on 28 December, on an older commit. The six were the dial hints, which are built since, and one test of Edge's own. It has to run again on the
  final commit.
- **Damage:** a call that deletes stops where a statement that could speak against it cannot be read, and names the rows. A node goes on after a disk error and says so (`store_news()`,
  `Signal`), by the owner's decision of 28 December. A store that met a write error takes no more writes until it is opened again; a full disk no longer leads there with step 1's new head.

**Faults of today's Persist that were met on the way and are not mended here** (the same on both stores; each page says what was run): a delegation that `delegations_to` does not find,
an id that `lookup_by_id` never serves, a number that is kept and read by nothing (`design/ceg-store/step2/DOORS-2.md`, "Faults of today's Persist"); a trace in a room that is never taken
(`ROOM-TRACES.md`, 5); five points about an agent's graph (`AGENT.md`, 10). All on `ceg-store/s2-shell`. None has an issue yet.

## The rules by which this work is done

From the issue, and they hold for everybody who goes on:

- **Do not start this organisation's CI.** Pushing a branch `ceg-store/...` starts nothing. A pull request, a tag `v*`, a branch `v62-int*` or `release/62`, and a run by hand do.
- The Kernel decides; the store keeps and finds. No rule about who may do what goes into the store.
- No data of a real node in a file, a test or an issue.
- Say what is tested and what is only read. A check that has never failed is not a check yet.

Learned on the way, for a commit that is named for a merge:

1. All planted mistakes run on that very source, and one that is not found is reported by name. An earlier run counts only if
   `git diff <its commit> <the hash> -- ceg-store/src ceg-store/Cargo.toml ceg-store/Cargo.lock ceg-store/tests/store_common <the test files it uses>` is empty.
2. The whole suite is green under `SHIFT` 0 to 15 (it moves every seed) before a commit is named.
3. A test that counts cases asserts a floor for the count, and was seen red with its damage taken out.
4. An exception in a test is as narrow as its case, and is counted.
5. No commit that touches the source is pushed before all tests of its part have run on it.
6. One build folder for each checkout; scripts of planted mistakes build in a folder of their own.

## How to run it

In `ceg-store/`, which is a workspace of its own:

```sh
cargo test --no-fail-fast                 # the whole suite, about 40 minutes on 4 cores
SHIFT=7 cargo test --no-fail-fast         # the same with every seed moved
FULL=1 cargo test --test proof_full       # a search in its long form; PROOF.md says which tests have one
python3 tests/store_breakages.py /tmp/new-folder               # planted mistakes of the store; ends with one counted line
SHIFT=1 SLICE=1/4 python3 tests/store_breakages.py /tmp/other   # a quarter of them, with other seeds
python3 tests/log_breakages.py --group open                     # the log's: the groups are `open` and `words`
```

`index_breakages.py`, `proof_breakages.py` and `tool_breakages.py` take a new folder like the store's. The head of each script says what else it takes. Persist itself on the new store:
the features `sqlite test-anchor host ceg ceg-under-test` make an SQLite address open it (`STEP2.md`, "The commands").

**macOS and Windows** run in `emooreatx/CIRISPersist`, never here. In a checkout of that fork: `bash to-fork.sh ceg-store/<branch> ci/<first 8 of the commit>`, with the script of
`ceg-store/ci/`. One branch for each commit and one push to it. A job "cancelled" with 0 steps found no machine: repeat it once, then leave it. A test that ran and failed is
not repeated to make it green. The last complete runs: Windows and Intel macOS on `7bec04fa` (532 and 537 passed, 0 failed), arm64 macOS on `49c005d1` (445, 0). `b42591d82` runs since 15:32 UTC.

## The branches

**Live** (each has its work and its page on it):

| branch | what | page |
|---|---|---|
| `ceg-store/e-proof` | **step 1's candidate**, all parts merged | `ceg-store/PROOF.md`, `ceg-store/INDEX.md` |
| `ceg-store/b-log`, `c-index`, `d-store`, `g-tool` | step 1's parts: the log, the index, the store, the tool to look into a store. Each flows into `e-proof` | the same, `ceg-store/OPEN.md` and `ceg-store/TOOL.md` |
| `ceg-store/step1` | the plan and this page; an older source | `ceg-store/STATE.md`, `PLAN.md` |
| `ceg-store/s2-shell` | **step 2**, all parts merged that are ready | `design/ceg-store/STEP2.md` |
| `ceg-store/s2-beside` | SQLite and the new store side by side | `tests/beside/README.md`, `TABLE.md` |
| `ceg-store/s2-rows`, `s2-erase`, `s2-keys`, `s2-agent`, `s2-blobs` | step 2's parts | `design/ceg-store/step2/*.md` |
| `ceg-store/s3-kernel` | step 3's pages, scripts and patches; not to be merged as code | `design/ceg-store/step3/WHERE-STEP-3-STANDS.md` |
| `ceg-store/s4-move` | step 4 | `design/ceg-store/step4/MOVE.md`, `FACTS.md` |
| `ceg-store/wip-s5` | step 5's table of functions, on top of #1407 | `design/ceg-store/step5/UNCALLED.md` |
| `ceg-store/statement-id-named` | what follows #1406 and has no pull request yet: a takedown is said at the beginning of every blob, and the doors say what the caller compares. After #1406 is merged: `main` merged in, the whole suite, all planted mistakes again (`ceg-store/wip-doors` has their script, for an older commit) | `design/ceg-store/EDGE_DOORS.md` |
| `doors-a-on-639`, `s5-uncalled-126`, `s3-tips`, `s3-part-a`, `s3-uncounted-read` | the heads of the five pull requests | their texts |

**Finished; all of it is in a live branch or was replaced:** `a-files-sim`, `d-turns`, `measure-today`, `s2-doors`, `s2-on-639`, `step2`, `doors-a`, `s5-uncalled`. They are kept for their history.

## What waits for a decision of the owner

- A damaged record that would withhold or revoke something: should it count as in force? Today a read has no answer for "there, and cannot be read"; one more answer would touch 15 to 20
  places of `src/ask`.
- No tidying on a volume that does not keep names of files, unless the host asks (recommended).
- Whether the application puts in the master key of a node. The store makes none by itself.
- May the tool give out what can still be read in the files of a log that was set aside? They may be the only copy, and they may hold text that was erased since. Today it says only what is there (`TOOL.md`).
- One process for each store: enough? ([CIRISServer#1163](https://github.com/CIRISAI/CIRISServer/issues/1163))
- Where the agent's and the lens's tables go before SQLite can leave.
- How much memory a process with many stores may use for kept states (step 3).
- Counts of what real rooms and stores hold: two programs and a page for it are ready (`design/ceg-store/step3/COUNTING.md`); only the owner can run them.

**It waits for others:** the placement of a row that names another ([CIRISConstitution#333](https://github.com/CIRISAI/CIRISConstitution/issues/333), with [#1410](https://github.com/CIRISAI/CIRISPersist/issues/1410));
Postgres leaving ([#1390](https://github.com/CIRISAI/CIRISPersist/issues/1390)) and the agent's memory (CIRISServer#1148, CIRISAgent#1513) before step 5's large part.
