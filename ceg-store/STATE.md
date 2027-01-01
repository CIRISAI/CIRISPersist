# Where the refactor stands (CIRISPersist#1389, "Persist without SQL")

**31 December 2026.** Read this page first; it is written so that somebody who has seen nothing else can go on. `PLAN.md` beside it is the journal: every decision with its time and
its reason, 7,000 lines, not a summary. It ends on 30 December. Where the two differ, this page holds.

A word used all over: **the hash** is the one commit of step 1 on which every check has run and which everybody then builds on. It is `b42591d82`; the tests and texts were corrected after it, the source was not.

## In short

| step | what it is | where it stands |
|---|---|---|
| **1. The store, as a crate** (`ceg-store/`) | a log of signed statements, and an index that can be made again | **Built and checked.** Its source is that of `b42591d82`; every check has run on it. Nothing in Persist uses it yet |
| **2. The statement layer** (`src/store/ceg/`) | the new store behind today's traits, behind the feature `ceg` | **Built.** `ceg-store/s2-on-6310`, with `main` at 63.10.1. Its pull request comes behind this one |
| **3. Rooms kept ready** | answers are kept until their own room changes | Its first three parts are in 63.10.0. The larger parts are designed, not built |
| **4. Moving a store over** | from SQLite to the new store, one way | **Built, all 41 tables of facts too.** `ceg-store/s4-on-6310`. Reviewed, and its six findings mended. Not on a real node yet |
| **5. Taking out** | what nothing calls; then SQLite, the agent's tables, Python | Its first part, 126 functions, is in 63.10.0. The rest waits for releases of others |

SQLite stays what every host uses until the owner decides otherwise. No version number is decided for the change.

## What has to happen next, in this order

1. **Step 2's pull request.** It adds one row, `ceg`, to the organisation's CI: the whole suite on the new store, about 25 minutes. With it an issue at CIRISServer says what a host is told and what it has to do.
2. **The first mend behind the hash** is written: the words of a loss are in two files each, and one lost end is one mark (branch `ceg-store/behind-1`). Its runs and its pull request come after step 1's is in. Then the rest of that list. Each change of the source starts all counts of step 1 again, so they are done together, once.
3. **Step 4's pull request**, and then a rehearsal of the move on a copy of a real store. Only the owner can give that.
4. **Step 3's larger parts and step 5**, in the order of their own pages.

## Step 1: what is shown

`PROOF.md` has each with its test, its numbers and its commit. In one paragraph: no wrong answer on 2,413,806 simulated disks after a power cut in each of 24 kinds of step; the suite green under sixteen sets of seeds; no silent loss
after a second hurt but for the stated limits; every open that is stopped is made good by the next; 901 real processes killed and nothing confirmed lost; real volumes filled to the last byte; 1,000,000 rows open in 5.5 ms after a close
and 24 ms after a kill, with at most 15 MB of memory; and 558 planted mistakes, each found under two sets of seeds.

**What is not shown:** no real power cut on real hardware; no phone; no volume that is full for days.

### Known limits of this head

The full table is at the top of `PROOF.md`. These are the ones a host should know:

- **Both notes of a loss can go at once.** Records are damaged or gone, the open says so and notes it in two files, and the index is made without them. One of the two may go: nothing is lost by it. If a further damage takes both before the next open, a
  missing segment is still named, but a hole in the middle is said by nothing, and the few records behind it read as if they had never been there. If the index goes later, it is said again. `OPEN.md` has the table of cases.
- **Never carry an index file from one folder to another; delete it instead.** An index of another copy whose place is by chance the end of a commit is believed.
- An index of an older time, put back by hand, can make the open name things as lost that were removed. The open says how many names came that way
  (`Opening::facts_named`).
- On a volume that does not keep syncs or names of files, a tidying can lose old facts, and an open may not say so. Linux, macOS, Android and iOS on their
  own file systems are not such volumes. Windows is assumed not to be one; that is not tested.
- A folder copied while the store works is no backup.
- One process opens a store at a time.

### The list behind the hash

Done on `ceg-store/behind-1`: the note of a loss in a second place, and a lost end counted as one. Then, in an order still to be settled with the sizes that the parts gave: a word of the index's last commit (this ends the
limit on files mixed by hand); an index just made is called too old; a mark that was a false alarm can be taken away; no tidying where a volume does not keep names,
unless the host asks; a setting "do not believe an index here"; less memory while an index of 1,000,000 facts is made (370 MB); a tool that reads facts out of files set
aside. The parts' own lists, with reasons and sizes: `PROOF.md` ("The log: what is behind the hash") and `INDEX.md`.

## Steps 2 and 4

Their pages come with them: `design/ceg-store/STEP2.md`, and `design/ceg-store/step4/MOVE.md` with `FACTS.md`.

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

**The long runs, macOS and Windows** go to `emooreatx/CIRISPersist`, a copy outside the organisation, and never here. In a checkout of it: `bash to-fork.sh ceg-store/<branch> <kind>/<first 8 of the commit>`, with the script of
`ceg-store/ci/`. The kind says what starts: `ci` the tests on macOS and Windows, `plants` all planted mistakes, `long` the searches in their long form, `layer` step 2, `move` step 4. A job "cancelled" with 0 steps found no machine:
repeat it once, then leave it. A test that ran and failed is not repeated to make it green.

## The branches

| branch | what | page |
|---|---|---|
| `ceg-store/step1` | step 1, and this page | `ceg-store/PROOF.md`, `OPEN.md`, `INDEX.md`, `TOOL.md` |
| `ceg-store/s2-on-6310` | step 2 | `design/ceg-store/STEP2.md` |
| `ceg-store/s4-on-6310` | step 4, on top of step 2 | `design/ceg-store/step4/MOVE.md` |
| `ceg-store/s3-kernel` | step 3's pages, scripts and patches; not to be merged as code | `design/ceg-store/step3/WHERE-STEP-3-STANDS.md` |
| `ceg-store/wip-s5` | step 5's table of functions | `design/ceg-store/step5/UNCALLED.md` |

All others whose names begin with `ceg-store/` are finished, and are in one of these or were replaced. They are kept for their history.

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
