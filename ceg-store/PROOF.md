# What is shown of step 1 (CIRISPersist#1389), and what is not

## What stands on this head (2026-12-31): read this first

**The hash is `b42591d82`: the source on which every check has run.** What follows it changes tests, planted mistakes and texts alone. `src`, the Cargo files and `tests/store_common` are byte for byte those of `21a252069`.
What did not run is under "What is NOT run on this `src`". The rest of this page is older in many places; each number there names the commit it was made on and says nothing of a later one. What changes the source next is in `OPEN.md`.

### What was run, on what, and by whom

"The owner's machine" is Linux, 32 processors, a build with optimisation. "The fork" is a copy of this repository outside the organisation, on GitHub's machines: 4 processors, Linux unless another is named. The work
went on in both on 31 December, after the cloud sessions of the parts had been stopped. Each commit named has the same `src`, Cargo files and `tests/store_common` as the hash.

| What | On | Result | By |
|---|---|---|---|
| **the whole suite, `SHIFT` 0 to 15** | `050438ed7`, the same `src` | 110 test programs under each of the 16: 11,252 tests passed, 5 red, 544 ignored. **None of the five is the store's:** see below | the owner's machine |
| clippy in three ways (plain, `mistakes`, without features), `cargo fmt --check` | `b42591d82` | clean | part E |
| `proof_full`, the two wide tests, `FULL=1 EACH=26`, `SHIFT` 0 to 3 | `b42591d82` | green, table in "A store that is hurt, and an open that is stopped" | part E |
| `proof_hurt_twice`, `FULL=1` | `1064b0251`, the same `src` | 452,460 opens after a second hurt, 5 the known limit, 0 silent | the owner's machine |
| `log_killed`, `KILLS=100`, `SHIFT` 0, 1, 5, 8 | `61dca8abe` | 0 wrong of 7,272,827 | part B |
| the searches with `FULL=1` for a second loss and for indexes that open twice | `21a252069`, the same `src` | 338,802 and 183,157 opens, 0 silent; see "The store on a full disk" and what follows it | part D |
| the size of a program that ends at a panic, `proof_size` | `21a252069`, the same `src` | 1,038,464 bytes of 1,048,576: 10,112 left | part D |

**The long forms, all in the fork on `6282f6a9` unless a line says otherwise:**

| What | Result |
|---|---|
| **power cuts in 24 kinds of step**, `proof_cuts`, 100,000 disks each | 2,413,806 disks, 1,344,399 of them different, 449,352 after a second cut: nothing wrong on any |
| the same where one thread changes, one tidies and one reads, `proof_beside` | 106,005 disks of all of it, 101,300 of erasures that had to write into a segment and its copy: nothing wrong |
| the same on a volume that promises nothing and keeps what is synced, `proof_best_effort` | 201,120 disks: nothing wrong |
| the log by itself, `log_sim`, `log_powercut` and `log_twice`, `CUTS=200000` | 602,297 disks: 10 tests passed |
| the index by itself, `proof_index`, `index_model` and `index_cuts` | 15 tests passed |
| a volume that keeps one sync of 2, 3, 5 or 9, `proof_few_syncs` | 246,880 disks: no wrong text. What such a volume costs is under the limits |
| every fault, `proof_faults` | 13 tests passed |
| **a full disk**, `proof_full` | 909,815 disks of a cut on which something was refused: every store goes on |
| **an open that is stopped**, in 9 ways, on hurt disks: `FULL=1`, `SHIFT` 0 to 2, on `4dbe03218` | 623,559 opens; the next one tells the same on 623,203, and the other 356 are of known kinds, each with its own narrow rule in the test |
| the same at every operation of the open, `EVERY=1` | 260,014 opens, the same on all |
| the same with `FULL=1 EACH=26`, `SHIFT` 0 to 3 | 418,121 opens, green |
| the same after a close, `proof_closed` | 161,167 opens, 65,542 of them of a store that had lost something: told on all |
| the last commit with a wrong bit, `proof_last_commit` | 803,209 opens after one that was stopped: green |
| a folder that was moved, and the power goes in its first open, `proof_moved`, `SHIFT` 0 to 2, on `4dbe03218` | 317,724 cuts: none tells less |
| the notes that an open was killed over, `log_killed` and `log_hurt_again` | 8 tests passed |
| nothing is told where all is well, `proof_all_is_well` | 339,744 disks, no alarm |
| any place hurt, and any two, `proof_hurt` with its ignored tests | 25 tests passed |
| a kept index of another state, and two losses, `store_kept_index`, `store_two_losses`, `store_again`, the ignored tests | 3 passed |
| names on their way to a new index when the power goes twice, `proof_names` | 1,433,664 opens: all have all names |
| the reserve, `proof_reserve`; the tool after opens that failed, `tool_failed_opens` | 9 and 2 tests passed |
| **a real process killed** | 500 times between small commits, 401 times in large ones: every confirmed commit is there, no half of one is shown |
| **a real volume that is full**, tmpfs and ext4 | 132 cuts on each: 118 open without a free byte, 14 say how much room the index needs. 202 to 293 erasures without a free byte |
| **1,000,000 rows of 4,500 bytes**, on `6b91d122d` | opens in 5.5 ms after a close, 24.0 after a kill, 24.3 and 24.5 with a torn or lost end; after a kill in the middle of an erasure 0.73 s once and then 25 ms; at most 14,884 KB. The system's cache was not dropped there |
| **a kind of damage taken out of the world**: each test that counts it has to miss it | without cuts 35 tests fail, without faults 11, without a full disk 5, without kills 5, without hurts 31. On `c593a379` for the full disk |

**Three of the long forms were red at first, and each by the test:** `proof_million` tore the log 360 bytes before a statement began, so the open read all of it, rightly; `proof_moved` counted zeros in `facts-lost` as marks of a loss,
which the store does not; and `proof_full` did not know two ways in which one loss is counted twice. They are among the limits now.

**The five red tests of the round of sixteen, each with its kind:**

- `proof_hurt_twice` under `SHIFT` 4: **the first stated limit below came about by itself.** The note of a loss is lost by the second hurt, and nothing says the loss any more. The test counts exactly that case apart now, a scene of
  its own shows it, and all sixteen seeds pass.
- `proof_reserve`, two tests under `SHIFT` 15: the scene. The steps before it had deleted every fact, and it deletes three. It steps on until there are six; all sixteen seeds pass.
- `proof_million::a_small_one_opens_quickly` under `SHIFT` 6 and 9: 66 ms where 50 are allowed, with some seventy other programs at work on the machine. By itself it passes under both, twice each, with a load of 20.

**Red tests left:** none that is known, on any run named here.

**Planted mistakes, each has to turn a test red:**

| Part | How many | plain | with `SHIFT=1` |
|---|---|---|---|
| B, the log | 156 | 156 found | 156 found |
| C, the index | 104 | 104 found | 104 found |
| D, the store | 108 | 108 found | 108 found |
| E, these tests | 81 | 81 found | 81 found |
| G, the tool | 109 | 109 found | 109 found |

**558 in all, each found under both seeds.** The lists ran in the fork on `7823b76f`. Seven were not found there by the tests of that day, and each was run again on the commit that has its cure, under both seeds:

- Five of the log were seen by luck alone, or not at all: two about a reserve that is short, two about a note for which there is no room, one about an index where a part of a header is missing.
  `log_reserve_short` has a test for each, and none of those needs luck.
- "The readers are not woken" makes a test wait for ever. That is found now: the list has a time limit for it.
- "What is copied is not overwritten" was asked of a second test, which meets it only where its threads take such turns. The test made for it sees it.

The mistakes that a test finds which was corrected since (`proof_full`, `proof_moved`, `proof_beside`) were planted again on the corrected ones: 10 of D, 4 of B, 3 of E, all found, under both seeds.

### What is NOT run on this `src`

- 1,000,000 rows with the system's cache dropped, as after a restart. The last such round is under "Box 5".
- The long forms under other seeds than `SHIFT` 0, but for `proof_full` and `proof_moved` (0 to 2).

The tests that were corrected after the round of sixteen (`log_reserve_short`, `proof_full`, `proof_moved`, `proof_beside`) ran under `SHIFT` 0 to 15 once more, each green.

### On macOS and Windows

Run 53047036045 of the fork, on 4a02bcca5: macOS on both processors and Windows, each in two halves, every job green. Nothing is red in the whole suite: half A 523 tests on each Mac and 520 on
Windows, half B 211 and 206, then the six mistakes and Clippy. The library's own tests are in both halves, and what Windows has less is for Unix only. On macOS and Windows no mistake was planted: that was on Linux.

One step more only measures, and may be red: whether each reader passes a writer twice at most before its turn. It was red on all three, with 9 and 10 reads. Promised are 8 for a writer that
sleeps, and the test of that is green on all three.

### What is only read, and shown by no test

- On Windows a name is safe with its file, and whether NTFS brings a deleted file back while a later write stays.
- No file of a piece is open at its removal within one open store.
- A process killed while it starts a child leaves the lock held until the child's own program begins.

### All stated limits

"Told" means that the open says it. Unless a line says otherwise no wrong text is ever given.

| Limit | What happens | Where |
|---|---|---|
| **Both notes of a loss go at once** (each is in two files since the first mend behind the hash) | something is lost and told, the index is made without it, then `statements-lost` and `statements-lost-2` go together, or `facts-lost` and `facts-lost-2`: `statements_lost` or `facts_lost` is false at every later open, and what is lost reads as if it had never been there. A missing segment is still named in `damage`; a hole or a damaged header in the middle is said by nothing at all. One of the two alone may go or be damaged: nothing is lost by it, and the next open writes it again | `OPEN.md`, "The words are in two files each" |
| Damage before the word `confirmed` arrived, and the index gone or behind | at most 31 commits go without a word; none after `Store::note_the_end` | "Repaired: the end of a log .." |
| The newest word in `confirmed` and the last commit are damaged together, an older word is sound, and no index has that commit | the commit is cut off and no loss is told | "The log: what is behind the hash" |
| `own-first` names a segment that is not there | facts in the files before it, which are on the disk, are called lost | the same |
| Whole ends of the log gone, the index gone or behind and `confirmed` gone too; or everything gone | the first says only "may be lost", the second looks like a new store | "What is not shown" |
| Damage in front of the place that a kept index covers; a piece whose file is gone | not told by the open; a reader gets "damaged", `check` names it | "What is not shown" |
| Damage in the last end record before that place | told by no open that keeps its index | "An open destroys no witness .." |
| A false alarm in a store hardly begun that lost its only segment of statements | `facts_lost` is said for good, no fact is lost | "A store that is hurt .." |
| An open that did not come to its end | the next can say "facts may be lost" and mean a may | the same |
| `counts` counts marks | one loss can be several. One way is known: a damaged last word that only the later open marks. Another, a lost end that was marked again where its header had been made whole, is mended (`lost::mark_of`); the long forms met both together five times in 208,976 stopped opens. None is ever left out | the same |
| An index just made is called `Older` | the index is made again at every open until a new segment; the reason told is wrong | "Known: an index that was just made .." |
| An index of another copy whose place is by chance the end of a commit of this log | it is believed (5 of 1,500): **what only this log has reads as not there, and an erasure of it erases nothing and says so only by its count 0**; delete that index | "What is not shown" |
| Zeros at the beginning of an erasure that an open was saying again | 1,196 of 1,880 such stops lose the erasure to a kept index that is behind: "damaged" and not "erased" | "An open destroys no witness .." |
| A deleted fact whose last record is destroyed, no index | reads "damaged", its value is not shown | "Three questions that were open" |
| An index lost in the middle of a tidying of facts, or of another store | facts gone without a word, after 1 of 6 steps | "The store on a full disk" |
| Syncs not kept: the word of an old close is back | that close's index is believed, and lists as not erased what was erased since; `check` finds it | "A store that is hurt .." |
| Syncs not kept: a tidying | old facts can be lost, and an open may not say so | the same, with a table; "An open destroys no witness .." |
| Syncs not kept: a loss that stays in the log | the index, and all proofs, are made again or gone at every open | "Known: an index that was just made .." |
| Syncs not kept, and the volume says that they are | the index can be a mix of two times; `check` finds it | "Three questions that were open" |
| Windows: a power cut in the first open of a folder that was moved | one loss of facts too many is counted | "On macOS and Windows" |
| A power cut while a log is begun anew | an empty file is set aside and named | the same |
| A folder copied while the store works | is no backup | "Three questions that were open" |
| A full disk: a sync of the index finds no room; a new index does not fit | the index is made again; the store does not start until there is room, and says how much | "The index on a full disk" |
| A kill in the middle of writing an erasure | the next open reads every statement: up to 4 s for 4.5 GB, once | box 5 |
| redb panics in a program that ends at a panic, or twice at once | the process ends | "What is not shown" |
| The index's file grows in a flush | a read that begins just then waits for one sync | "Of the store's own list" |
| A block of the index found damaged late | `check` tells it and mends nothing | the same |

**The note of a loss that was lost itself.** Found by part S from above the store, tried by part D on 60 statements and 60 facts, for the first, a middle and the last segment of each log: the one file that said it went, and nothing said the loss any more. Each of these words is in two files now. `OPEN.md` has the table of what is silent without them, and how it is done; `store_words` has the tests, and `proof_hurt_twice` its scene. Since then that test makes no exception any more: nothing is silent after a second hurt.

### For whoever goes on

- To understand it: "How an open of the log decides, on one page" and "The log: what is behind the hash" at the end of this page, `OPEN.md` for how the store opens and what each note means, `INDEX.md` for the index, and `TOOL.md` for the tool `ceg-store`.
- `tests/proof_tools/round.sh` is the round of the first three lines; `off.sh` with `off.py` takes one kind of damage out; `fit.py` asks whether the plants still fit; `tests/proof_breakages.py` runs them.
- Before a floor of a count is set or lowered: count with its damage taken out, under all sixteen shifts. The floor stands above the highest of those and well below the least with the damage.
- **Why `proof_names` did not find the plant M1, and does now:** the plant does harm where an index that is being made was flushed once and has no names yet. The store of that test had some 20 commits and its index was flushed once, at the end; it has 140 more now, and the test takes about five times as long. Its one exception: the test takes the note away, the record that a fact was deleted is in the lost file, by the bytes, and the fact reads "damaged", with no value: a limit of the table.
- Known weak places of part E's tests: `what_a_volume_that_lies_costs` and two columns of `proof_hurt` print numbers and ask nothing of them; the one exception in `proof_broken` for a damaged block that the test did not hurt itself was not seen red; no test looks for an erased text in a hole that stays in the log since mend (f), where the erasure was asked after the tear (part B's `store_fits_again` has the torn commit itself).

## How the older parts of this page were measured

Measured on 2026-12-28 on a virtual machine: Linux 6.18, 4 cores of a Xeon at 2.1 GHz, ext4 mounted `nobarrier`,
toolchain 1.97.0. "Disks" are those of the simulator: what a power cut can leave. How many are **different** is said
beside it, for an operation with little to lose has few.

**On which code.** Step 1 is still changing, so the full numbers are made once, on its last commit. Until then:

- **short**: a round of about 5,000 disks for each kind, on 978b678e: `flush_every` 64, the log's repairs B5 to B7, D3,
  and the new tables of the index. `cargo test` there: 231 passed, 0 failed.
- **older**: a full round on 928da91d, which has step 1 at 6bcc2181. It says nothing about the code since.

## The six boxes

| box | shown? | test | result |
|---|---|---|---|
| 1. Power cuts, 100,000 for each kind of record, a new segment, tidying, a new index | yes, simulated | `proof_cuts` | short: clean, 23 kinds and work with three threads; older: clean, 20 kinds with 100,000 each |
| 2. The six mistakes are found | yes | `proof_mistakes` (feature `mistakes`) | each from each of 6 workloads, on 20 or more of about 500 disks |
| 3. A full disk, a short write, a failed sync, a flipped bit | yes | `proof_faults`, `proof_system` | short: a plain run, clean but for fault 3 below; the full run not made |
| 4. The index deleted at any moment: the same answers | yes, for a log without damage, and but for proofs, which are in the index alone. Where a statement is damaged a kept index still lists it under its keys, and one made again cannot (from part D) | `proof_index` | short: clean |
| 5. 1,000,000 rows open in under 50 ms and 16 MB | after a close, and after a kill on a machine that stays up (at most 63 rows not yet in the index, at the default `flush_every` of 64): yes. After a power cut or a restart: about 105 ms at the most, which the owner has accepted (told by the lead, 2026-12-28); the test fails over 150 ms. **Not after a kill in the middle of writing an erasure**: 1 to 4 seconds, once, see below | `proof_million` | below |
| 6. Under 1 MB in a binary built for size | **no longer, since the copy of a running store is in it**: 1,110,248 bytes in a program that aborts on a panic, 60 KB over 1 MiB. The test asks for no more than 1,114,112 (1,088 KB) now. One that unwinds, as the known hosts do, was 103 KB over 1 MiB before the copy, and was not measured since | `proof_size`, which also fails when `with.rs` does not call a function of the store | 1,110,248 bytes with the copy; without it 1,049,128, which was 552 over already; earlier 1,012,256, and 1,152,040 with unwinding, both on 3d9a8b14 (measured by the lead); see Box 6 |

### Box 1: each kind by itself

Nothing was wrong on any of these disks. After each cut the store is opened, read, compared with its ledger, given a
new row, closed, opened, and one row of every segment is erased and its text looked for in the log's files (the last
only in the short round).

| kind | short: disks | different | second cuts | older: disks | different | second cuts |
|---|---|---|---|---|---|---|
| a put | 5,559 | 3,111 | 930 | 100,317 | 54,683 | 17,559 |
| a batch | 5,120 | 2,812 | 875 | 100,817 | 52,895 | 18,737 |
| a new segment | 5,536 | 2,728 | 860 | 100,506 | 43,582 | 17,809 |
| a new fact | 5,243 | 963 | 1,003 | 100,111 | 18,818 | 19,623 |
| a fact replaced | 5,246 | 1,133 | 1,026 | 100,382 | 13,671 | 19,990 |
| a fact deleted | 5,236 | 653 | 1,034 | 100,201 | 13,249 | 19,944 |
| Erase | 5,358 | 3,142 | 729 | 100,933 | 59,162 | 18,396 |
| several voices erased | 5,333 | 2,517 | 980 | 100,983 | 50,012 | 18,928 |
| PieceWhole | 5,308 | 783 | 1,008 | 100,128 | 13,294 | 19,374 |
| PieceInSteps | 5,240 | 910 | 1,020 | 101,231 | 14,150 | 19,742 |
| PieceGivenUp | 5,228 | 2,179 | 817 | 100,572 | 37,316 | 18,786 |
| PieceRemoved | 5,218 | 651 | 1,005 | 100,208 | 12,428 | 19,670 |
| Tidy | 5,282 | 1,360 | 824 | 100,879 | 29,717 | 18,151 |
| a tidying's note | 5,232 | 760 | 1,016 | – | – | – |
| a tidying copies | 5,192 | 1,176 | 904 | – | – | – |
| a tidying ends | 5,291 | 1,195 | 996 | – | – | – |
| TidyFacts | 5,455 | 2,765 | 812 | 100,820 | 54,801 | 18,154 |
| Flush | 5,288 | 3,682 | 1,024 | 100,580 | 68,707 | 19,836 |
| Close | 5,331 | 2,846 | 972 | 101,034 | 49,972 | 18,991 |
| End | 5,209 | 3,546 | 948 | 100,597 | 69,284 | 19,142 |
| NewRule | 5,856 | 2,852 | 1,104 | 100,625 | 48,365 | 14,375 |
| NoIndex | 5,586 | 2,551 | 931 | 100,749 | 46,369 | 18,318 |
| Proof | 5,271 | 3,797 | 996 | 100,106 | 72,686 | 19,612 |

And in the short round, also with nothing wrong:

- `proof_beside`: one thread puts, erases and changes facts, one tidies all the time, one reads all the time; what the
  reader has seen of a put must be there after a cut. 10,902 disks of all of it, 11,618 of erasures that had to write
  into both files of a segment; and a fault at every operation (three workloads).
- `proof_best_effort`: files that say `BestEffort` and still keep what is synced: 54,703 disks, so the first look at the
  log costs nothing. Files that keep nothing: 11,903 disks, no panic and no wrong text; rows are lost there, erased ones
  can be back, and on 15 disks a second open found other things than the first. The four
  of them that were looked at show the second fault below.

Asked of each disk too (in a plain run of one of sixteen, in a longer one of all):

- **Three hosts take turns** in the cuts, with the threads and after a kill: a delete is safe at once, as on Unix; it is not;
  and a name is safe with its file, as `SystemFiles` takes Windows to be (`SimFiles::names_by_file`, part A). A round of
  2,600 disks for each kind, on 1531e6d1: nothing wrong. That Windows is so is read, not shown.
- **An open after a cut tells of no damage**, for there is none. With one exception that is known, the third fault below.
- **Proofs**, which are in the index alone, may be lost, but never a part of those that were set together; each is that of its
  own statement, an erased one has none, and the list by rules agrees. That a flush keeps them is shown after every
  operation of a small store (`proof_rest::proofs_after_a_cut_are_whole_and_kept_by_a_flush`).
- **The index says what the rule gives from the log**, entry by entry in every table (`Store::check`), and the same as an
  index made again from the disk.
- **An open is the same the second time**, with the index kept and with it gone: the same rows, facts, pieces and lists,
  nothing cut off, the same damage told. On disks that keep syncs nothing was found, nor with one wrong bit (900 bits in
  a plain run). On disks that keep nothing 35 of 11,903 were not so on 1770b2d0, and none
  is on a970b043.

**A real process killed.** `a_process_that_is_killed_in_a_large_commit` kills one that puts 4 MB at a time, until the end
of a commit was cut off at least once. On Linux, 150 kills: 36 times half a commit was there and was cut off, and every batch was
there whole or not at all.

### Box 5: 1,000,000 rows of 4,500 bytes (log 4,357 MB, index 1,089 MB)

In a process of its own on real files, five opens each: least / middle / most. **Cold**: the system's cache dropped
before the open, as after a power cut or a restart. **Warm**: as the killed process left it. Memory is the most that was
resident of the whole process, the binary's pages with it (`VmHWM`, set back before the open). The target is 50 ms and
16,384 KB.

| the process before | cold | warm | most memory after the open | after 20,000 reads | code |
|---|---|---|---|---|---|
| closed the store | 9 / 18 / 30 ms | not asked | 5,092 KB | 14,368 KB | 5a73ea60 |
| was killed, 16 rows not in the index | 35 / 44 / 51 ms | 9 / 10 / 13 ms | 8,644 KB | 14,664 KB | e7acdcd0 |
| was killed, 63 rows: the most at `flush_every` 64 | 61 / **89** / 95 ms | 19 / 20 / 36 ms | 13,904 KB | 14,728 KB | e7acdcd0 |
| was killed, 255 rows: the most at 256, as it was | 242 / **289** / 378 ms | 66 / **79** / 89 ms | 14,712 KB | 14,756 KB | 5a73ea60 |

**With an end that is lost, and since an open writes down what it finds** (`a_million_rows_with_a_torn_end`; 2026-12-30). 1,000,000 rows of 4,500 bytes, 63 of them not in the index but where it was closed; nine opens each, the code of 7fd41462 and
of 50dae163 in turn on one quiet machine, each with a store of its own; least / **middle** / most in ms, and the syncs that the open makes:

| the process before | warm, 7fd41462 | warm, 50dae163 | syncs | cold, 7fd41462 | cold, 50dae163 | most memory now |
|---|---|---|---|---|---|---|
| closed the store | 2.7 / **4.1** / 4.5 | 2.6 / **3.6** / 4.9 | 7, 7 | 15 / **17** / 27 | 12 / **19** / 31 | 14,632 KB |
| was killed | 20 / **25** / 30 | 19 / **23** / 26 | 9, 8 | 80 / **90** / 131 | 74 / **88** / 106 | 14,896 KB |
| was killed, and the last 1,000 bytes of what was confirmed are lost | 21 / **28** / 51 | 20 / **23** / 36 | 12, 12 | 72 / **89** / 98 | 69 / **88** / 131 | 14,924 KB |
| the same, and killed again when the open had returned (now with the note `not-told`) | 23 / **31** / 35 | 22 / **28** / 32 | 8, 7 | 63 / **100** / 185 | 86 / **95** / 115 | 14,936 KB |

The open got no slower. (Until 2026-12-30 this table called the third row "torn". It is none: a kill in the middle of a write leaves a part of a commit that was never confirmed, the open cuts that off and makes 9 syncs, one less than on 50dae163;
bytes of a confirmed commit that are gone are damage, which the open tells of, with 12 syncs. The torn end is measured by itself since.) The same again on 90f5ab74 in turn with 50dae163, nine each, the middle in ms: closed 3.4 (3.2), killed 21.6 (19.8), an end lost 23.6 (23.4), an end lost and opened before 26.3 (24.1); cold 15.0 (15.5), 81.0 (83.5), 81.0 (84.2), 83.2 (85.6); the same syncs, at most 14,912 KB. Cold is as after a power cut: about 105 ms was accepted. Not timed: a log that is hurt in more places, and a disk whose syncs are slow (here the middle one of them takes 0.25 ms, and some took 8).

**All six at once on 38dc5c9b**, in turn with 50dae163, nine each, 1,000,000 rows, least / **middle** / most in ms:

| the process before | warm, 38dc5c9b | warm, 50dae163 | syncs | cold, 38dc5c9b | cold, 50dae163 |
|---|---|---|---|---|---|
| closed the store | 3.2 / **3.7** / 5.9 | 3.1 / **3.4** / 5.3 | 6 to 7 | 13 / **15** / 38 | 15 / **21** / 30 |
| was killed | 19 / **26** / 42 | 18 / **24** / 44 | 8 | 64 / **94** / 150 | 83 / **90** / 137 |
| was killed in the middle of writing a statement: a torn end | 20 / **24** / 47 | 20 / **27** / 35 | 9 (10) | 68 / **92** / 172 | 64 / **88** / 152 |
| the same, and killed again when the open had returned | 23 / **30** / 35 | 23 / **31** / 369 | 7 | 80 / **95** / 151 | 78 / **95** / 192 |
| was killed, and an end that was confirmed is lost | 19 / **23** / 34 | 21 / **26** / 30 | 12 | 63 / **97** / 108 | 65 / **93** / 110 |
| the same, and killed again when the open had returned | 24 / **27** / 62 | 24 / **30** / 71 | 7 | 69 / **89** / 111 | 67 / **91** / 177 |

At most 14,972 KB. **The one exception: a kill in the middle of writing an erasure** (`a_million_rows_killed_in_an_erasure`; 63 rows not in the index, a first part of the erasure's commit there and nothing overwritten yet). The next open reads every statement, 4.5 GB
here, to say the erasure again if it was a confirmed one that is damaged. Five opens each in turn, on a machine with 15 GB of memory:

| what had arrived of the erasure | warm, with the mend 6ac1a57d | warm, 38dc5c9b | cold, with the mend | cold, 38dc5c9b |
|---|---|---|---|---|
| its first 60 bytes | 0.92 / **3.49** / 3.84 s | 14 / **15** / 17 ms | 2.65 / **2.82** / 2.92 s | 75 / **86** / 93 ms |
| all but its end | 0.95 / **1.16** / 1.17 s | 1.02 / **3.74** / 3.94 s | 3.14 / **3.29** / 3.53 s | 3.17 / **3.32** / 3.70 s |

About 1 second where all of the log was in the system's cache, and up to 4 where a part had been pushed out of it. It happens once: the open after it takes 21 to 28 ms warm (one of 20 took 522) and 65 to 94 ms cold. At most 14,904 KB. A slower disk takes longer; it was not tried on one.

A closed store opened in 2.5 / 3.6 / 4.3 ms on 928da91d. The code, the disk and how the cache is dropped have changed
since; which of them it is was not looked into.

**Where it goes** (`where_the_time_goes`, every operation on a file counted). Cold, it is reading 4 KB blocks of the
index's file one after another: 18 to 28 for each row that is not in the index, 0.04 to 0.09 ms each. An open does not
flush at its end. Warm, most of it is no operation on a file at all (69 to 78 ms at 255 rows, 15 of them reading and
writing); not profiled.

**What a smaller `flush_every` costs**, over 512 puts of one row, one run each:

| flushed after | the index writes for each row | a put |
|---|---|---|
| 256 | 55 KB | 1.44 ms |
| 128 | 59 KB | 1.54 ms |
| 64, the default | 69 KB | 1.68 ms |
| 32 | 86 KB | 1.95 ms |
| 16 | 111 KB | 1.83 ms |
| 8 | 152 KB | 2.17 ms |

An index that is gone costs 109 s and 30 MB, once (928da91d). A wrong checksum or a failed sync in the index costs the
same.

### Box 6: what takes the room

**The copy of a running store** (`src/store/copied.rs`, `src/files/noted.rs`) is 60 KB of it: 1,049,128 bytes before it, 1,110,248 with it. It has no feature of its own. There is one build for all hosts, for a second one without it
would have to be tested as well, and a host with the wrong one has no copies. 
**The limit is what the crate needs, rounded up to the next 16 KB**: `TARGET` in `tests/proof_size.rs`, 68 times 16 KB = 1,114,112 bytes. So what comes in by mistake is still seen. Who adds a part that needs more measures it (`cargo test --release --test proof_size -- --include-ignored --nocapture`),
sets `TARGET` to the next 16 KB above, and writes here and in the table of the six boxes what the part costs.

What follows is from before it.

Three stripped programs built with `--profile small`: one that calls every function of the store, one that does
nothing (the difference is 886,496 bytes, 865 KB), and one that uses files, maps and locks of the standard library as any
host does (837,952 bytes, 818 KB). Those are the numbers of an early commit; the newest are in the table of the six boxes.

On 5a73ea60 it was 1,002,824 bytes, 2,824 over. What could be cut was tried in a copy there:

| cut | gives back | |
|---|---|---|
| fewer types of tables in redb | 75,168 bytes | done since, by part C in another way (1770b2d0) |
| crc32fast without the hardware's instructions | 800 bytes | not worth slower checksums |
| `-C force-unwind-tables=no` | **nothing**, though 129 KB of `.eh_frame` are there | |

**`--profile small` ends the process on a panic** (`panic = "abort"`), as a binary built for size does. Built to unwind, the same three
programs give 1,152,040 bytes for the store (1,444,560 with it, 292,520 without), against 1,012,256 (measured by the lead on 3d9a8b14, Linux, before the comparison
that is spoken of below, with `CARGO_PROFILE_SMALL_PANIC=unwind`): 103,464 bytes over the megabyte. The hosts that are known unwind (Persist's wheel and the Server's
library say `panic = "unwind"` in their release profiles), and the store needs that to catch a panic of redb on a damaged index. So the
megabyte held, before the copy, for a program that aborts on a panic. Nothing can catch a panic there, so such a program compares the sum of all the index's sums
at every open, on every volume, and refuses a file that is a mix of two times before redb reads it. The price: 4 KB read for
every 4 MB of the index at each open, and 307 of 13,548 cuts in the middle of a flush cost a sound index (321 on 7fd41462), which is made again.
A host should know what goes with it (read from the code, not run): the proofs are gone, for the log has none, and the host makes them again.
And if the log has lost facts, the names that only that index had go too: `facts_lost` turns true and the count of losses rises, though
nothing more is damaged.
Run once, by hand: the disk on which redb panics in `what_a_volume_that_lies_costs`, opened as a folder by a small program built with
`panic = "abort"`. Without the comparison it ended at each of two starts; with it, it opened the same folder, said that the index was damaged,
and made it again. No test repeats that, for tests are built to unwind; `index_no_syncs::a_mix_of_two_times_is_seen` holds what the
comparison does. What the store adds to the Server's library is measured in step 5, as the issue asks.

Where unwinding costs, by symbols (part C, on eed3b4e3): redb 93 KB of code, the log 12 KB, the store and the rest of the crate
3 KB, `src/index/` 0.4 KB, with 18 KB less in the standard library; and the tables for it, `.gcc_except_table` 45 KB and `.eh_frame` 14 KB.

## Each check was seen to fail

"Seen to fail" holds for the code it was seen on, and for no other: so all breakages run again on each commit that is named for a merge or a tag.
On 698274ab 53 of the 60 were seen to fail in all their tests. No store code was at fault for the others, but this list was: two asked a test
that cannot see them (a small store for a large cache, a cut in a note before anything is copied), two asked besides the right test one whose work never has a
statement twice, and two did not compile any more. The seventh was counted as seen and was not: its test fails on sound code too, for the small volume was
gone. So `proof_breakages.py` runs each test on the sound code first now.
That volume was in memory, and the machine of these runs is stopped when it is idle and started again: then its folder is there and the volume is not. The
script refuses such a folder now.
(The title of 04f8c975 says that it adds five; it adds four: O1, O2, O3 and C1. C2, C3 and C4 came with dbaf382b, L1 with the lists of `proof_copied`.)
F3 to F5 are of a full disk, G1 to G4 of the reserve. One more for the reserve was tried and left out: that an erasure too large for all of it takes a part
first. Nothing outside shows that, for the part is given back in the same call.

The code was broken in a copy, one way at a time, on c81df24b and 903949f3 (step 1 at 02727840), except where it says
otherwise:

| what was broken | what failed |
|---|---|
| the last commit is not written again at open | a failed sync, an open, a cut |
| nor synced | a killed process, an open, a cut |
| a commit is not synced | cuts in a put, a batch, a new fact |
| an interrupted step is not finished at open | cuts in erasing, replacing, deleting |
| nor a tidying settled | cuts in copying a segment and in the end of a tidying |
| the note of a tidying is not synced | cuts while a segment is copied |
| of two files of a segment the wrong one stays | the same, and the end |
| what is erased is not overwritten in the new file | both tests with three threads |
| a commit not synced, a body not checked, on `BestEffort` | both tests of `proof_best_effort` |
| a piece is not synced; is only deleted | cuts in the pieces |
| a tidied segment is not synced; facts are wiped before they are written again | cuts in the tidyings |
| the index neither syncs nor checks | cuts in flush, close, end, new rule, no index, proof |
| the error of a sync is not looked at | a fault, a cut |
| a body is not checked | both tests of a flipped bit |
| a new index is not told of erasures | both tests of the index gone |
| a flush leaves redb a repair to do | an open after a cut reads little |
| `open_folder` keeps no lock; a batch is several commits | the real folder; the killed process |
| a full disk has no error of its own | the full volume |
| a panic in a change is passed over; an index being made says that it covers all; what an erased row was read as is lost (on 0550b2ae) | the three tests of `proof_rest` |
| a cache of 64 MB (300,000 rows: 51 MB used, 14 with the right one; the small test does not see it); an index always made again (0.5 s) | a million rows; the small one |
| built for speed (1.4 MB) | the size |

**Two gaps of these tests were found this way.** The sync of a new segment's header could be taken out and nothing failed:
the harness did not ask that an open tells of no damage where there is none. Now it does, and cuts in a new segment and
in a new fact fail without that sync.

And with the settling of a tidying taken out nothing failed, for a file that
nothing reads does no harm until its text is erased. Hence the erasures after each cut.

The sequence "a failed sync, an open, a cut, an open" was also tried on a small store with that mistake
(`proof_harness`): the older sequences find nothing there and the new one does.

## The faults that were found, all in the log

**1. A tidied segment that lost its end was told of by nobody.** Repaired (cee6e72b);
`a_tidied_segment_that_lost_its_end_is_told_of` passes.

**2. A second open cut off what the first one had shown**, sound statements too, and nobody was told: where the last segment
had lost its header and its commits. Repaired (B6, 0ec7d200); `a_second_open_finds_what_the_first_one_found` passes.

**3. An open acted on `own-first` before it was safe**, and after a power cut the store told of damage where there was none:
where a process was killed before the sync of it (repaired, B7), and where that sync had failed (repaired, B11).

**4. A store that never opened again**, after one lost block and one put. Repaired (B7).

**5. With the index kept, a row or a fact in a wrong sector could not be erased or changed.** Repaired (B7).

**6. A text whose record nobody can name stayed in the file for good**, after one wrong bit at 9 of 110 places and one wrong
sector at 29 of 65 with the index gone, and no erasure and no tidying reached it. Repaired (B10): what is reached by no
record is written over when a walk finds it, and a log begun anew leaves nothing of the old one. Now 0 at the same places.
`proof_hurt::a_text_that_nobody_can_name_is_in_no_file`: 3,620 hurt disks without an index, on which 330 times such a text was in a file; after the open 0, and none of any text after every row is erased.
No test sees a tidying take such a text, for none is left for it.

**7. Whole files that are lost.** Of 32 cases (1, 2 or 12 files from the end and 1 to 20 in a row from the middle of a store
of 40 segments of statements and 59 of facts, the index kept and gone) 26 were wrong: nothing told, sound things behind a gap
not shown, numbers given twice. Repaired (B8, B13): all 32 are right. The end of the last segment cut off with the index gone
is told of by nobody, and stays so.

**8. The bytes of a large piece whose note was lost** stayed in their file and could not be removed. Repaired (B15):
`proof_hurt::a_piece_whose_note_is_lost_can_be_removed`. The open tells of them.

### What one hurt does (`proof_hurt`)

A store in which one file for each log holds everything, as a small node has it. The answer is the same with the index
and without it.

| hurt | |
|---|---|
| one wrong bit, one wrong sector, both copies of the only header of a log | opens, and every call works |
| the only file of a log gone, or all zeros | refuses; with `begin_lost_anew` it opens, tells what is lost, and every call works |

After every row was erased nothing of a text was in **any** file of the store, that of the index among them, with the index
kept (`proof_hurt`; `a_text_in_the_index_would_be_found` shows that the search looks there), and the harness asks the same
of every disk after a cut. The index never has a text, nor a part of one, by its design.

What a removal **does** leave in the files:

- **of an erased statement** the names and keys that the rule read from it, in the log and in the index. If a key is a hash
  of an address, whoever guesses the whole address can confirm that an erased row had it. Tested
  (`proof_rest::names_and_keys_of_an_erased_row_stay`);
- **of a deleted fact** its key, in the index's file and in the log of facts. Tested
  (`store_trouble::a_deleted_value_is_gone_and_its_key_is_not`). That the log lets it go when `tidy_facts` drops the segment
  is read;
- **of a proof** its bytes, in the index's file, also after its row was erased. Tested (the same test).

The same holds with the index gone, since B10.

On 11,903 disks that keep no syncs every store opens on 78c16078, and no later call fails. Before B7 262 did not open and 58
failed later. After cuts alone on a disk that keeps syncs every store opened, always.

**That sentence is about too few disks.** `proof_best_effort` asked for 2,000 disks of each workload. The workload grew past 1,000
operations, so since then most of its disks were only two for each operation: the one that lost all it may and the one that
lost nothing. No mixed one was looked at, and a planted mistake it had once found was not found any more; that is how it came
out (2026-12-29). The harness makes at least four for each now. With them 21 of 5,359 disks do not open by themselves. The
error is `Damaged` with the file's name, and does not say what to do. All of them open when the caller says to begin the lost log anew,
and tell of it.

**With that leave every hurt store opens** (`with_leave_to_begin_anew_every_hurt_store_opens_and_says_what_it_lost`): headers, zeros
or nothing in place of each file, of each log, of all notes, of all files, with the index and without; 285 disks, 73 of which do
not open without it. What is not there is told of, and every call works. Beginning anew removes what is left of the lost log.
An empty folder is a new store, and a store of a newer program is refused.

**A hurt takes only what it is in** (`a_hurt_takes_nothing_but_what_it_is_in`): one bit in the head, mark, fields and body of every
record, and its sector as zeros and as noise, after erasures, tidyings and changed facts, with the index kept and gone, two
opens: 11,729 hurts on 41d1b3f1, and nothing else reads differently. On c1e4f9e5 a statement that nobody erased was gone after 4
of 7,653 single bits: an old erasure was done again on a tidied segment. The table above could not see that, for it takes any
"damaged" as an answer. The last commit of each log is left out, for it may be cut off.

Two more faults of c1e4f9e5. An erased row can be shown with its keys only from the second open on, on disks that keep no syncs: 117
of 5,359 there. On 8df4f1db the first of five workloads had none and the other four had 23 of about 21,700 disks; with e5f96ff4 2 are left. By hand, with
syncs kept: `an_erased_row_has_its_keys_at_the_first_open_and_the_second`. And, repaired:

- `Store::check` wrote, on 44 of the 600 disks with a flipped bit of `proof_faults`. Each look compares the log's files before and
  after now.
- Zeros over whole records: above.

**Facts that are gone, and whether the store says so** (`Opening::facts_lost`, written down for every later open). After each
hurt above every fact and piece that was there is there, or reads as damaged, or `facts_lost` is true. One limit:

- the last commits of the last segment, if they are damaged and the index has not seen them, **go without a word**, for they
  look like a commit that was never confirmed. Tested: 38 of about 1,900 hurts to the facts with the index gone, all of them
  there; the open says how many bytes it cut off. With the index kept: none.

A cut in the very open that finds the loss does not hide it: it is written down before the log mends what tells of it (B17).
Tested by part D, and in `proof_hurt::a_cut_in_the_open_that_finds_facts_lost_does_not_hide_it` with a cut after every
operation of that open, after 89 hurts that lose facts.

**Zeros that the log did not write are damage** since 41d1b3f1. Before, a tidying took a run of whole records of zeros for what
is needed no more, also without leave to give anything up, and nothing said afterwards that they ever were, for facts and for
statements (found on c1e4f9e5, four tests in `proof_hurt`).

Zeros over whole records in a segment that is not the last (from the header, to the end, or one record; 255 disks, both logs):

| what happens then | is it told? |
|---|---|
| opened with the index kept | the open says nothing, for it does not read there; each thing reads "damaged", none is missing |
| the index made again | always, at that open and at each later one that makes it again |
| rows erased with the index kept, then the index made again | always |
| an erasure searching a tidied segment for a place that moved | always; every erasure works and no text is left |
| tidied without leave, then the index made again | always (never on c1e4f9e5): the tidying stops |
| the index made again, tidied with leave, made again once more | always |

A segment of facts that is gone, or without its header, can be given up by a tidying: tested with a cut at every fifth
operation of the tidying and of writing the lost facts anew, each disk opened twice, with the index and without.

It is false while a kept index still names the keys of a lost segment, for those facts read as damaged, one by one; and true
once that index is made again, when the facts are begun anew, and when the note of how far they go is lost, also if nothing
is missing. Never for a power cut's torn end: asked at every disk that keeps syncs.

**Files of large pieces that no fact names** are told of at every open while `facts_lost` is true, each until it is removed,
and no other file is (`Opening::unrecorded`). Asked after every hurt above, at the first open and the second, with the index
kept and gone, and at every disk that was cut.

**A store of a newer program** is refused, and no byte of any file has changed (`a_store_of_a_newer_program_is_refused_...` in
`proof_hurt`), also when a lost log may be begun anew.

**How much of the index is in memory** (`Settings::index_cache`) changes no answer: with 0 and with 64 KB the same as by
default after each step of a workload, and 25,000 disks clean (`proof_cuts::a_small_cache_changes_no_answer`).

**Thousands of facts in one call** (4,000, half of them replaced) are there after a cut all or none, and no replaced value is
in a file (`proof_rest::a_change_of_thousands_of_facts_is_whole_after_a_cut`).

**After every look at a disk** the store must take a put, a new fact, a fact replaced, a piece, a proof for each statement, an erasure in every
segment, and open again with all of them there. That is the column "takes no new row".

**A process killed at any moment, an open, then a cut.** 114,720 disks from the kills at every operation of ten workloads,
nothing wrong. If the store that is opened after the kill confirms a row, a fact and a piece, they are there:
42,012 disks, on all three hosts. For this a file layer must make safe the entry of a file that a killed process has made, as the contract of
`Files::open` says since. Without it 49 of 34,458 disks lost what was confirmed.

## What is not shown

- **A drive that lies and still says `Synced`: there the index can be wrong, or a program can end.** The index's file rests on syncs
  (`src/index/blocks.rs`). Where the volume itself says that it promises nothing (`Durability::BestEffort`) an open
  compares a sum of all the sums of the file, and a mix of two times is thrown away: of 410,427 disks that kept one sync of 2, 3, 5
  or 9 and had a damaged head, none gave a wrong index or a panic (`tests/index_no_syncs.rs`, the index alone, against itself. In the whole store an index that is sound and of an earlier close can be believed: see "A volume that does not keep syncs or names").
  Some 1 to 2 in 100 of them still gave `Damaged` in a later read. **That is no rate of a sound disk**: it takes a volume that keeps few
  syncs AND a damaged head together. It is an error and not a wrong answer, and the store then makes the index again. Without the
  comparison, which is what a lying drive has in a program that unwinds: one panic of redb in closing on 823,899 such disks, and in a run before one
  wrong index on 16,806; that disk is kept as a test. One panic in the open or in closing is caught
  (`tests/index_heads.rs`); a second one during the first ends the process. A program built with
  `panic = "abort"` compares always (box 6), but for a panic that comes for another reason. Over
  bytes forged under right sums two at once came about once in 750 closes; no disk that keeps syncs has made such bytes in any run.

- **An index file that was carried from one copy of a store to another can be believed.** Two copies of one store went on by themselves, and the
  place where the index of the one ends is by chance the end of a commit in the log of the other. No open says anything. Nothing of the other copy is
  ever served, by name or by number. **But until that index is deleted, what only this log has reads as if it were not there, and an erasure of it
  erases nothing and says so only by its count 0**: the text stays in the file. A row that only the other copy erased reads "erased" with its text
  still there. So: **never carry an index file from one folder to another; delete it instead**, the next open makes it again from the log, and then all
  is there and right. After any mixing of files `ceg-store check` tells it, by what is in the index. Tests:
  `tool_half_said::what_is_served_with_an_index_of_another_time` (seven pairs of histories, in five of them something reads otherwise, `check` exits
  with 1 in those five; it goes red if any of this changes) and `an_index_of_another_time`, for the places that an open does refuse. Such a
  place came by chance in 5 of 1,500 (`proof_other_index`) and in 0 to 41 of 864 under sixteen shifts (`index_fork`, a search made for it); at a place where no commit ends never; why a volume does not give it without a copy is under "An open destroys no witness".

- **A real power cut.** All cuts are simulated. The simulator does not model a drive that lies about a sync or a
  sector torn in itself (`tests/index_cuts.rs` does the second for the index alone).
- **Windows: that a new file is there after a power cut.** The file layer syncs the file, not its folder, and
  still says `Synced`. `a_disk_that_loses_new_files_loses_rows` shows what it would cost: confirmed rows. The code
  should claim less there, or somebody has to cut the power of a real machine.
- **`Error::Full` from a real disk on macOS and Windows.** Shown on Linux (tmpfs of 12 MB, ext4 of 16 MB) by
  `a_volume_that_is_really_full`, which runs anywhere with a small volume in `FULL_DIR`.
- **`Durability::BestEffort` on a real volume** that cannot sync a folder. `store_trouble::no_sync` tries it on the
  simulator only, and so does `proof_best_effort`.
- **That redb's long repair is refused at open.** Shown: after any cut an open needs none and reads at most
  1% of the file. The refusal itself ran only in the broken copy.
- **The workload is small**: segments of 6 KB, 46 steps, at most 16 rows named. Cuts in a large store are not tried.
- **Time and memory on macOS, Windows or a phone**; memory of one read that lists a whole large room, which is given
  as one `Vec`.
- **A damaged index found out late.** It is one error to the caller (also of a `put` whose row may be in the log),
  and the index is made again. That holds for a read that meets it. `check` tells of such a block and mends nothing, so the next open believes the same index and `check`
  says it again. The tests ask for that and no more.
- **What the store does not tell of**, by part B's own list: whole commits or files gone at the end of the log when the
  index is gone too or lags behind; both logs and the index gone, which looks like a new store; loss before the place that
  an index covers, until it is read; a piece whose file is gone, until it is read; one of a header's two copies damaged.
- **What is promised where readers and a change meet**, in part D's words: once a change has its turn each reader goes first
  once at most; before that nothing is bounded by design, neither in reads nor in time. The thread tests ask that no change
  waits 5 s and that 80 changes together do not take 20 s; the second fails with the gate taken out, the first alone does
  not. On the Intel Mac 71 reads once passed one waiting change.
- **`Files::names`**, which lists a folder, is there and nothing in the store calls it yet (from part A).
- **Half of the index's file is free pages** (573 of 1,142 MB in use at 1,000,000 entries, from part C). redb's
  `compact()` was not tried.

- **A lock that outlives its owner for a moment.** After a close this is repaired (A5): before, 2 of 40 runs of `proof_system`
  met a lock held for 9 and 13 ms, by a child that was just being started. Left, and read only: a process that is
  **killed** while it starts a child leaves the lock held until the child's own program begins. The next try works. The
  processes that the tests kill start no children, so they do not meet it.

- **One break of the log's code is seen only by a long run**: "garbage in a commit does not make it not whole", by
  `log_twice` with `CUTS=40000` and not at its normal size (part B, one of 25 breaks).
- **What the check of the index by a rule sees** (part G's count, not this page's). Of 1,500 blocks of an index altered under
  a right checksum 576 are seen; 748 are blocks that nobody reads, 176 change no entry, and none changed something that is
  not compared. Of 6,000 single wrong bits 460 changed what the index has, and all 460 were found. No false alarm on 1,376
  indexes after power cuts. It does not tell of "one too many" for an erased or a damaged statement.
- **redb can end the process** when it panics on a damaged index while another panic is under way (from part G); no test
  can catch that. It did not happen in the runs of this page.

### Of the store's own list

What part D knows to be open in `src/store/`, in its order. Taken off, for a test covers it: a rule that panics, the
flush in the middle of an index being made, a new rule over erased rows (all `proof_rest`); a real process killed
(`proof_system`); a failed sync, an open, a power cut, an open (`proof_faults`); an old file that comes back (repaired).

- **Unfinished.** `tidy_facts` holds the log for its whole step. A read waits for a sync in two cases: for the very thing
  being changed or moved, and when the index's file grows: a read that begins just then waits for one sync, which redb does under
  its own lock. That was so in 5 of 4,000 flushes of small workloads (`index_threads::reads_do_not_wait_for_a_sync`), the answers
  are right, and the word at `Index::flush` ("reads go on meanwhile, also while the disk syncs") is too strong by that. Reads do not
  wait for the sync of a file that gets shorter (`nor_for_the_sync_of_a_shorter_length`). For rows of a 64 MB segment whose tidying is being finished
  that was 31 to 46 ms. A really damaged record is read twice each time, and the second read waits for the change under
  way. `under` and `namers` have a limit but no way to go on from there; `voices`, `room` and `waiting` give everything
  in one `Vec`.
- **No test.** `tidy_facts(true)`, which gives up damaged facts. What `usage` and `usage_facts` count, against numbers
  worked out by hand; `free_space`.
- **Weak tests.** Where syncs are not kept a disk may refuse to open, and nobody looked into each. A flipped bit may
  make a read fail and stop the store; it is asked only that nothing wrong is served. The tests with threads that race
  depend on timing, `proof_beside` too: a pass is no proof. `at_every_moment_of_a_change` does not, but it looks at
  operations on files only.
- **Only read.** That no file of a piece is open at its removal within one open store. Why about 0.9 ms of a put was
  unexplained in one run with 4 readers that never pause.

## Repaired: the end of a log could be lost and the open said that all is well

Found by part S from above the store, on ca99dc40, on a volume that keeps its syncs (`proof_all_is_well`). Damage
from any record of the last segment up to the end of that log, and the index gone: all of it is cut off as a commit that was never
confirmed. `facts_lost` is false, no damage is told; only `cut` says how many bytes went. For facts and for statements, for each number of
commits that was tried, 1 to 14, for zeros, noise, a shorter file, and one bit in each record: 888 of 888 disks with the index gone are
silent. With the index kept: 0 of 888.

Why nothing here had met it: `proof_hurt` hurts one bit, one sector or a whole file, and leaves the last commits out;
`records_that_became_zeros_...` takes every segment but the last. And where it was met, for the last commit alone, this page called it a
limit ("One limit" above). It is not one commit: it is as many as the damage reaches.

Repaired in d44c7a14: a file `confirmed` says how far each log is confirmed, in three places. 1,776 disks of a closed store, damaged as above:
0 silent. No false alarm: 339,288 disks of power cuts with the index gone, 2,184 of them with something torn, 0 alarms.
**What is left of it**, with the index gone each time:
- **That file is hurt too**: repaired in dbaf382b, where a close writes all three places. `the_word_of_what_is_confirmed_is_hurt_too`: every choice
  of its places, or it is gone, empty or another store's, with up to 14 commits damaged: 5,360 disks, 0 silent. If no word of a log is left and no index,
  the open says of that log that it may have lost something, also where nothing is missing (1,056 times here), for nobody can know; and
  never of the other log. The test asks that log by log: that anything at all was told is not enough.
- **The limit that stays: commits that are damaged before their word arrived are lost without a word, at most 31 of them.** The word waits for a sync at each 32nd commit only. `the_word_is_never_far_behind`, where nothing arrives that waited
  for no sync: at most 31 commits can go without a word, 31 with the best place hurt, 63 with the two best hurt, for each log. After
  `Store::note_the_end` none, in all three. The store has no clock: to call that a short while after the last change is the host's duty.

## A proof is checked for what it can no longer see

**Who uses which of these files** (a file that a part's breakages run is not changed while they run): part B `proof_full`, `proof_reserve`, `proof_all_is_well`, `proof_best_effort`, `store_common`, all of `src/sim`; part C `proof_copied`; part D `proof_broken`,
`proof_full`; part G none.

A test that found a fault once can go blind while it stays green, for the work it looks at changes. So `proof_breakages.py` breaks
the store on purpose in 72 ways, and each has to be seen to fail again on the code that a full run is made on. Three tests had gone blind:

- `proof_best_effort` made two disks for each operation once its workload had grown: the one that lost all and the one that lost
  nothing. A body that is not checked was not seen any more. Now at least four, and 5,359 disks where there were 2,148.
- The same test looked at one workload in a plain run. A fault called settled after 0 of 5,359 disks was there on 23 of 27,004 in
  five workloads.
- `a_hurt_takes_nothing_but_what_it_is_in` met an old erasure that is done again in few workloads only. After deletions were added to
  its work neither 3 nor 8 workloads met it (12,760 hurts in 8); of 40 some did (63,809). A plain run takes workload 16 now, which does.

A new test can be blind from its first day: `a_wrong_bit_in_a_head_after_a_cut_and_more_work` was clean on part C's repair in 128,832 opens, and as
clean on the code without it. Only its third form fails there, and that one counts.

**A limit that is written down gets the question how far it reaches.** The last commit that goes without a word was a limit of this page, and
nobody had asked whether it is one commit. It was all of them.

And one never saw what it was for: the table of hurts took "damaged" as a right answer for any statement, also one that was not hurt.
- `proof_few_syncs` took two workloads in a plain run. It had been seen to fail with an index that is trusted without a close (S1), and on
  04f8c975 it no longer was: the log writes more words now, every draw after them is another, and the two workloads had no such disk any more.
  5 workloads have 1, 10 have 3, 20 have 4, 40 have 10. A plain run takes ten. Nothing had said so but running the breakage again.
- `a_hurt_takes_nothing_but_what_it_is_in` again: on 7fd41462, 64 of the 65 breakages were seen, and Z4 was not. Workload 16, chosen for it, had
  no such places any more, for a tidying writes one record more now; number 4 of the first 30 had. So it no longer rests on a number: after two whole workloads
  there are 60 with the one hurt that shows it. With the breakage in, 120 have it at 11 places, 40 at 3.
- **Luck is measured now, and not read.** `SHIFT=1`, `2`, .. gives every test other workloads. All 68 breakages on 96119d02 with `SHIFT=1`: 66 found, 2 not. T1, "a torn mark
  says that nothing was overwritten", needed a rare disk among 6,000 of three workloads; `a_text_whose_mark_is_torn_is_not_served` makes the torn marks now, all 128 ways, and waits
  for none. L2, "a panic of redb in an open is not caught": such a panic comes about 0.7 times in a workload (44 in 60), and the test had two; it has ten.

**The index's tests (part C, 2026-12-30).** Each that counts cases fails if there were too few, and was seen to fail with its damage taken out. Three things were not tried though a test was
green, in two tests:

- `index_cuts::a_fault_is_an_error_and_never_a_wrong_answer`, a read that fails, with a cache of 8 MB: met once, for nothing is read twice there. With 64 KB over 200 times.
- The same test, a wrong bit in a read, with that cache: never met. With 64 KB over 200 times.
- `index_threads::a_sync_that_fails_under_readers`: no reader got an answer beside the sync, in 60 of 60. The sync waits for six answers now.

None of them hid a fault. Others counted power cuts and not those that lost something; now they count these.

## Three questions that were open

- **What a flipped bit takes lay in what it hit** (`proof_faults`, same name), at any moment of the work, on the disk or in one read:
  1,000 disks in a plain run, 257 things gone, each in the record that was hit or in a last commit that was cut off. With FULL it
  fails by the fault below.
- **Where syncs are not kept** any commit may be lost, so no loss proves a fault. But what is wholly on the disk has to be shown, and
  no whole commit may be cut off: asked with a reader of the log of the test's own (`raw_records`), 113,240 statements on
  5,359 disks, all shown. The same reader asks that no fact is served with a value that is not its last. On ebdfd613 it was, on 16 of 27,004
  disks of five workloads: the disk lost the overwriting of an old value, the end of the log was lost, and a record between said that the
  value is old, or its mark was half written. On b6b34a43: 0 of 27,004, and 813,782 statements and facts asked for.
  On dbaf382b, twenty workloads (`CUTS=40000`, 126,670 disks): 3,681,119 statements that were wholly on the disk, all shown, no older value; and one disk on
  which a later open does not repeat what the first told: that all words of how far a log is confirmed are lost. They are written again, so this is told
  once, and that something may be lost is written down for good. `same_again` allows it only where that is so, and counts it: once in the twenty.
  Twenty, for the disk that showed a fault before was in the seventh workload. How many are enough nobody knows.
  `CUTS=10000` takes five workloads; a plain run takes the first alone, and a number of this page that names no more was made with that one.
  **What a reader of half a commit gets there** (d44c7a14; three workloads, 1,466 such disks, looked at by a
  change to the harness that is not kept): the open told of damage on all 1,466. What did arrive is shown. What did not arrive reads
  "damaged" where its head is whole, else it is not there; on 103 of the disks a statement whose erasure did not arrive is whole again,
  and on 22 a fact has its value from before. A caller who put statements together and may find some of them alone has to ask for all of them.
  **On files that keep their syncs neither happens**: 296,379 disks of cuts and errors of the disk in the round on 75546726 (`proof_cuts`, `proof_index`,
  `proof_beside`, `proof_broken`), 0 with half a commit and 0 with an erasure undone.
- **A volume that does one sync of 2, 3, 5 or 9** (`proof_few_syncs`): the store is closed and the power goes, half of the time with a wrong
  bit in a head of the index too. What really happened is the judge, for the index can know more than a log that lost records.
  The limit that stays: **files that say `Synced` and lie.** How far it reaches, ten workloads on 1ba1cdf6, about 8,600 disks: on 17 the
  index is a mix of two times and no open says so. On 13 of them one to three whole statements read "damaged", for the index has
  their places from before a tidying; on 4 a list of rows by several keys has one row too many, an erased one, and none is missing. No wrong or
  older value was served on any, and the log is whole: without the index everything is right. A node would take a statement for damaged that it
  has, and would show the id of an erased row without its text, until the index is made again. This counts disks, not how often it happens. `Store::check` finds the
  index wrong on all 17. With forty workloads,
  217,688 disks: 309 such mixes, `Store::check` finds each; no list lacks a whole row on any; on 23 more something that the log has is not there with the
  index, and in the six that were looked at the open told of damage; the other 17 were not looked at. Files that say `BestEffort`, 220,512 disks: none of all that.
- **A whole statement is not called "damaged" because the index is gone** (`proof_broken::a_whole_statement_is_not_called_damaged_...`; it was
  on f78a9b2f, met first by three threads on a full disk, in one of about six runs). The index is given up, and a caller reads by a place from
  before a tidying: `Store::read` gives `Error::IndexBroken`, for 5 of 12 in the test, until the index is made again. Nothing is lost.
- **redb panics once in a plain run of `what_a_volume_that_lies_costs`**, on Linux, macOS and Windows alike: `btree_base.rs:1926`, "slice index
  starts at 60 but ends at 3", when it opens a file that is a mix of two times. The store catches it (`RedbIndex::existing`), throws the index
  away and makes it again; the test counts 0 panics that came through. The other calls of the index are caught in `store/again.rs`. A program
  built with `panic = "abort"` cannot catch it, and does not come to it: it refuses that file at the open (box 6). The "untold 1" of the same run is another disk's: one of the mixes above.
- **An open that finds the facts' first segment and both notes gone tries 65,536 names of files, more than once**, before it says that the log is lost: 281 ms on
  a real folder here, where a sound one takes 2.3. This is why `proof_best_effort` takes three times as long as on 8df4f1db: with the same test,
  four disks for each operation and not two, and on every disk that lost all this search. The same old test, two disks for each operation, the programs run in
  turn three times, middle: 93 ms of processor for each disk now, 43 without the search, 43 then. Nothing else in the store is dearer that this could
  see: an open with an index and without, where syncs are promised and not, the lists and the check are within 7 % of 8df4f1db (least and middle of ten
  rounds in turn). Measured one after the other they had seemed up to 1.6 times as dear: the machine's own speed changes that much in minutes.
- **The names of lost facts on their way to a new index** (`proof_names`): the power goes in the open that takes them along and again in the
  next one, and every lost fact reads "damaged", on all of 6,372 disks (before the note `not-told` about half of them only said that some facts are lost); no sound fact is touched. `Store::check` tells a wrong line of an
  index from a lost fact (`check_tells_a_wrong_index_from_a_lost_fact`; not on ebdfd613, repaired in 4daeba44).
- **A fact that was deleted can read "damaged"** (`proof_hurt::a_hurt_takes_nothing_but_what_it_is_in` allows it, and nothing beside it): the
  record that said "deleted" is itself destroyed and no index is left. Nobody can know then what the last word was. Its value never comes
  back by this; a caller that erased it sees a name it had erased, with no bytes. Before the names of lost facts were kept it read "not there",
  which could as well hide a value that was lost.
- **An old value of a fact does not come back** when the record that deleted or replaced it is lost with the index: 8,064 disks with
  a cut at any moment before, 54,746 such records destroyed, none came back; and 496 hurts to records of deletions alone.
  **But a fact that was deleted can read "damaged"** (since 1aadf085): the record that said "deleted" is itself destroyed, no index is left, and
  an older record of that fact is still there. Nobody can know then whether the last word was a value or that it is gone, and "damaged"
  says so; its value is not shown. 31,818 hurts in 20 workloads: 712 times it reads "damaged", 1,052 times "not there", and no other
  deleted fact ever does (`a_hurt_takes_nothing_but_what_it_is_in`, which counts it and allows it for that one fact only).

**No sound head of the index at all** (`proof_faults::with_no_sound_head_the_index_is_made_again`): both damaged, both zeros or noise, or
all of the file: 11,685 opens on ebdfd613, the index made again each time at the first open, told, and right.

- **Errors of the disk while the index breaks** (`proof_broken::a_fault_...`, the long form, 75546726): 46,536 disks from 8,111 operations of one
  workload, 739 of them different, nothing wrong; the index was made again 154,843 times. With cuts instead: 40,560 disks, 26,352 different.
- **How late the word of what is confirmed arrives** (the real store, ext4 on a loop volume in this Linux machine, the kernel's own settings, 130 to
  150 s each, the block of the file read under the mount; `proof_lag`):

  | commits a second | behind at most, d44c7a14 | dbaf382b, a sync at each 32nd commit |
  |---|---|---|
  | 1 | 36 | 31 |
  | 10 | 308 | 31 |
  | 100 | 3,075 | 31 |
  | 1,000 (735 in the second one) | 30,946 | 31 |
  | 10 commits, then 12 s of nothing | not asked | 28, also in the quiet |
  | the same, and the host calls `note_the_end` 2 s after the last | – | 10, and 0 in the quiet |

  Without that sync the word arrived every 30.8 s: `dirty_expire` (30 s) and `dirty_writeback` (5 s), and the syncs of the log do not take it along. Not
  measured: other file systems, macOS, a real loss of power.
- **A copy made file by file while the store works** (`proof_copied`, 24 workloads of 60 steps).
  *An index of another moment beside the log*, 14,400 mixes: on 4cb0068f 26 older ones were wrong and told of only when asked, and with 4 a statement that the
  log has was not found, without a word. Repaired by part C, in step1 since 84743ea8 at the latest: 0 and 0.
  *Every file of another moment*, 28,320 folders in four orders and five speeds: nothing is missing or other than it was without a word, before and after.
  On 134, and 64 since that repair, the open told of nothing and it shows only when asked. On 31 of the 64 the index is right and something reads
  "damaged": it was moved or erased after its file was copied, and is really lost. On 33 `Store::check` finds the index wrong; on 32 of them something
  reads "damaged" too, and on the last only the places of two erased rows are old, which changes no answer. (Part C splits the 33 by cause; that was
  not looked at here.) Every list was compared with the one that a store without that index gives, on all folders where the open told of nothing: none
  lacks anything; on 12 the index names facts or pieces that the log has no more, and each of those reads "damaged". Many folders do not open, with an error. **No such copy is a backup.**

## A count that is asserted, and damage that was there (2026-12-30)

A test that counts fails if what it is about happened too seldom. The harness asks that for every test on it: `Report::clean()` is false if the damage was there on fewer than one disk in ten. There is: the cut lost something that was written, the fault came to an
operation, the process was killed before its work was at its end, the flipped bit was read; after a fault or a kill and then a cut, both. Measured share of the disks, plain runs of the stores' tests: 47 to 100 % where one thing has to happen, 29 to 65 % where both have to;
flipped bits 495 of 600. The harness's own small store, killed and then cut, has 63 of 899 (7 %): that one test asks for its own number, 50.

## Known: an index that was just made is called an older one, and made again at every open (2026-12-30)

Found by the first run with FULL of `what_an_open_told_is_told_again_until_the_host_goes_on`; it was so on 50dae163 already. Nothing is lost, every damage is told rightly each time, and what is read is the same. What is wrong is the reason that an open gives (`Broke::Older`: "from a backup") and the price: the
index is made again at every open, also after a close in order, 109 s at 1,000,000 rows and 0.4 to 0.6 s at 17,000 (74 MB, in the system's cache), until the log goes on into a new segment. With segments of 64 MB and rows of 4,500 bytes that is when the rest of the last one is full, 14,000 rows at the very most.

**The same price, for another reason: where syncs are not kept, a loss that stays in the log takes the index at every open**, for example a segment that is gone, and the proofs with it. It is the rule of `distrust`: nobody knows whether that index has the places of the files that were kept. No answer is wrong. `store_kept_index::an_index_is_not_made_at_every_open`
hurts each file of a store in 14 ways, alone and with another one gone, and opens it four times: of 1,794 opens behind the first 168 make the index again for this, 6 for the tidied segment, and no other one. Where syncs are kept none does for a loss. To take the index once for a loss and not again would need a word in the index of which losses it knows: behind the round for size.

It takes a log that ends inside a segment that was tidied. No tidying leaves that by itself: every segment behind that one has to be gone, and `newest-log` and `confirmed` too, or both in versions from before. **A power cut alone does it where the names of new files are not kept** (counted with `proof_ends_in_tidied`): where the host says so,
12 of 14,951 cuts of a store with segments of 6 KB; where the host says that they are kept and it is not so, 131 of 13,942. Where what is promised is kept 0 of 14,484, by the rules of Windows 0 of 14,496, and on a disk that keeps nothing for sure 0 of 11,792. It will be mended after step 1. Until then the test counts it, and with FULL it has
to be met: 18, 102, 6 and 42 times with SHIFT 0 to 3, at most 130 are allowed, of some 15,000 opens. In the same run a damage has a sound neighbour that the first open did not name, 0, 3, 0 and 39 times, and that is true: that open went on in a new segment behind it. The bytes are asked.

## Two losses that the strict test did not see (2026-12-30)

`proof_full` stops an open at every operation and asks that the next one tells no less. Part B and part D found one loss each beside it. Each has a test now that is red on the code before the mend.

- **The last commit is an erasure, a bit in it is wrong, and the open that says it again is stopped in the first record** (`proof_last_commit`, mended by part B). An index that is behind did not hear of the erasure: it said "damaged" where the log says "erased". The text was gone all the time. Not seen
  before, for no disk ended in an erasure with a wrong bit in that commit; and it takes the note `confirmed` to be behind as well, and a write that stops within the first record. Six kinds of last commit, the index kept, behind or gone, `confirmed` knowing of it or not. On `src` of 38dc5c9b 40 of 69,702 such opens forget it, now
  none. With `FULL=1` a bit in every byte: 8,880 disks, 715,540 opens, none on db8e14ea. In 11,544 of these the open says of more bytes that it cut them, and it is true: the one before it wrote the erasure anew and shorter, and this one cuts the rest off and adds it to what is noted. The file's length is asked.
- **A store closed in order where syncs are not kept, a file gone that is not the last, and an open that ends in an error after it noted the loss** (`proof_closed`, mended by part D). The next one kept the index and counted fewer losses, and after a close in order nobody told of them any more. Not seen before: the wide test has
  such damage but never the word of a close, and the test with that word damages the last segment alone, where the word does not fit and the index goes for that. Every file of the log and every note but the word itself, in 8 ways; 456 disks, 7,946 stopped opens, 1,870 where something is lost. Without the mend 86 of them count fewer, 34 of these for
  good; now none. **No wrong answer**: in 126 more the kept index still listed the statements of a lost segment, line for line as the undamaged store does, with the loss told, and no value that was not put. (This test does not ask for proofs; `store_kept_index` does.)

## A store that is hurt, and an open that is stopped (2026-12-30)

**What is asked.** (1) *The same is told* (`proof_full::what_a_refused_open_found_is_told_by_the_next`): something is hurt, an open does not come to its end (no room, killed, the power goes, a sync or a write fails), and the next one tells the same as an open that nothing disturbed. (2) *Nothing is silent*: every
statement and fact that the store had **before** it was hurt is there, or reads as damaged, or the open says of that kind that something is lost: `facts_lost` for a fact, `statements_lost` for a statement, and no other word. That bytes were cut off covers only what nobody knew to be confirmed: neither `confirmed` nor an index that
may be trusted. (3) *A second hurt* (`proof_hurt_twice`): hurt, stopped, hurt again, opened. There no other open says what is right; the values that were put do. (4) *An index of another history* (`proof_other_index`, and one of the 16 hurts of the wide test).

**The first run with FULL of the wide test was made on 2026-12-30, and it was red.** Until then it had looked at 11 or 14 disks of one workload. Four workloads, a disk at every 13th operation, on `src` of 75893a1d: 318 of 198,322 opens told something else. Sorted, 304,365 opens on the same `src`, before and after the mends (a) and (b):

| What the next open tells | before | with (a) and (b) | and is it right |
|---|---|---|---|
| the same | 303,711 | 304,048 of 304,329 | |
| the names of lost facts are gone (counted beside the others) | 162 | 0 | no: (b), names were not written down where an open before had been stopped too |
| one loss of all facts counted 1, 2 or 3 times | 51 | 0 | no: (a), a log that only the index knows was begun with a number that the index had seen |
| the damage in front of a log's end is not told again | 19 | 19, and 0 with (c) | no |
| "may be lost" where the index was deleted and the new one was not there yet | 357 | 35 | yes, it is careful; most of the 357 were (b) |
| facts are called lost and none is: a store hardly begun that lost its only segment of statements | 188 | 188 | **no, and it stays**, see below |
| an index is called an older one that is none | 20 | 20 | no, known, see above |
| more damage or more bytes cut, and the bytes say that it is so | 19 | 19 | yes |
| not explained | 0 | 0 | |

On the head: on `b42591d82`, with `FULL=1`, `EACH=26` and `SHIFT` 0 to 3, all four runs are green.

| `SHIFT` | the next open told the same | a false alarm | called `Older`, and is not | more, and the bytes say so | more may be lost |
|---|---|---|---|---|---|
| 0 | 104,794 of 104,863 | 48 | 5 | 6 | 10 |
| 1 | 107,035 of 107,101 | 48 | 2 | 3 | 13 |
| 2 | 100,943 of 100,999 | 48 | 0 | 7 | 1 |
| 3 | 105,107 of 105,158 | 38 | 2 | 7 | 4 |

In none was a name gone, a loss untold or a difference left over that has no kind. Counted apart, because no open failed there: 100, 148, 114 and 88 times an open cut off a statement that only an index knew which nobody may trust.

**What was lost without a word, and is mended.** (d) A second loss of facts behind an open that was killed after it had asked the index for the names of a first one: 180 of 15,784 opens, now 0 (found by part D by reading, and by `proof_hurt_twice` from the bytes). (f) The last commit is a statement that the index has, one bit in its end is wrong,
`confirmed` is one word behind and a torn write follows: the statement was cut off as never confirmed. `proof_last_commit` shows it on `src` 262625a5, at an open that nothing disturbed; it did not until its index had really seen that commit. (e), (g) and (h) were found by parts C, B and D.

**What stays, and what a host does.** *After an open that did not come to its end the next one can say "facts may be lost" and mean it as a may.* *A false alarm:* the only segment of statements of a store that has hardly begun is gone, and the open that begins it anew is stopped before the words of the facts are in `confirmed`: then `facts_lost` is said, no
fact was lost, and the mark is never taken away. Whoever has all facts elsewhere can tell; the store cannot. *`counts` counts marks and not lost things:* a higher number than before means that something more was lost; one loss can be several marks. *An index of another copy* can be believed: see "What is not shown".

**A volume that does not keep syncs or names.** *The word of a close that is back:* the index of that close is believed, and a statement that was erased since is listed as not erased. No door gives its text, which is asked on every disk of `proof_few_syncs`; `check` finds it. *What was there long before*
(`what_was_there_long_before_where_syncs_are_lost`): 40 facts and 40 statements that were on the disk and closed, then a third is changed, everything is tidied or nothing, and the power goes. Disks where something is gone that nobody touched, on `src` 262625a5:

| The volume | facts, tidied | without the word | statements, tidied | without the word | nothing tidied |
|---|---|---|---|---|---|
| keeps every sync and name | 0 of 1,760 | 0 | 0 | 0 | 0 |
| keeps every sync of a file and not the names of new files, and says so | 566 of 1,888 | 0 | 72 | 0 | 0 |
| the same, and says that it keeps them | 277 of 1,728 | 0 | 61 | 0 | 0 |
| keeps one sync of 2, and says so | 466 of 1,672 | 10 | 0 | 0 | 0 |
| one of 3, and says so | 552 of 1,616 | 0 | 6 | 2 | 0 |
| one of 9, and says so | 470 of 1,448 | 0 | 106 | 0 | 0 |
| one of 3, and says that it keeps them | 252 of 1,480 | 0 | 88 | 0 | 0 |

**So a tidying moves old facts, and what it moves is as unsafe there as what is new; without a tidying nothing old was lost.** Some 90 disks of the second row and 95 of the third do not open without `begin_lost_anew`: "the log of this device's own facts is lost whole", and with leave all the old facts are gone, though files of that log are there; whether they
could be read back was not looked into. The simulator takes the worst: the name of a new file is never made safe, however old it is. Which real volumes cannot sync a folder is not known here. On Unix the store tries it and says `BestEffort` if it fails; on Windows it says `Synced` on an assumption that nobody has tested (see "On macOS and Windows"), and the third
row is what that would be if it is wrong.

**Under other random numbers.** Every test of this crate runs under `SHIFT` 0 to 15 before a head is named. How far that is on the head stands at the top of this page. The first time that was done, many tests were red, and none of `proof_*` for a fault of the store that was not known: a floor, a scene that the workload did not reach, or a model that did not know a stated limit.

**When each test with a run of its own was last run in full:** the commit is that of the run, and no line says anything of a later one.

| Test | Last full run |
|---|---|
| `proof_full`, wide | `b42591d82`, `SHIFT` 0 to 3 |
| `proof_full` with `EVERY=1` | `dd783455`, one workload |
| `proof_full`, closed in order and an end lost | `c3370554` |
| `proof_moved` | `90f5ab74` |
| `proof_last_commit` | `db8e14ea`, before its index had really seen the last commit; that form was not run in full |
| `proof_cuts`, 100,000 disks for each kind | `928da91d` |
| `proof_million` | `38dc5c9b`; the kill in an erasure on `6ac1a57d` |
| `proof_closed`, `proof_hurt_twice` | never in full |

What is not in this list is not known to have been run in full on a commit of this week.

## A full disk (`proof_full`, `proof_reserve`, `proof_system`)

Up to 7fd41462 a full disk stopped the store until somebody opened it again. Nothing was lost by that (62,068 disks of a cut in and after a refusal,
clean), but no change was taken any more, also when there was room. **Since then a full disk refuses what does not fit, and the same store goes on**, on 96119d02:
the disk was full at each of 16,711 operations of 12 workloads, 16,339 changes were refused, all with `Error::Full`; everything was as before, and the same store did the
rest of the work. With the power cut in and after the refusal: 8,088 disks, clean. On a really full volume with rows of 300, 4,500 and 60,000 bytes too.

**Erasing on a disk without a free byte**, on 2c3262c3: 64 KB are kept for it, in the file `reserve`. In the simulator, with segments of 6 KB, that was good for 168 rows of two
voices, 231 single voices or 401 facts; the next is refused whole. What adds something is refused as long as the reserve is not whole, so messages, facts and pieces of 60
to 4,000 bytes that keep coming take nothing: 168 erasures with them and without. (Before that rule they were 8 in place of 169.) A power cut at every step of all
that: 4,740 disks, clean.

On real volumes, rows of one voice and 300 bytes, eight runs of each, no message taken in any run:

| volume | erasures from 64 KB, with messages coming or without |
|---|---|
| tmpfs, blocks of 4 KB | 293 |
| ext4, blocks of 1 KB | 252 |
| ext4, blocks of 4 KB | 202 to 256, mostly 256; it varies by itself, also with no message |

Why it varies there is not known; it may be when ext4 hands out freed blocks again. Other file systems were not tried.

A piece that was begun before the disk was full takes nothing either. **The limit that stays**: a write that the store has let through already, and before its bytes arrive an
erasure cuts the reserve. Made to happen 12 times out of 12: the write takes its own bytes of that room, 777 here, and no more; the erasure is taken all the same, and
nothing else is wrong (`a_write_on_its_way_takes_no_more_than_its_own_bytes`).

**After a power cut, and without a free byte** (1b6cf9e1, `after_every_cut_it_opens_on_a_full_disk`): four workloads cut after every operation, 62,420 disks, half of them with the
index gone too. Each opens there and has everything, or says that there is no room for its index, or is a new store in which nothing was ever put and which has no room to
begin; and each opens with room. With the index in place there was no room for it only at cuts in the making of an index and before its first flush, the first five
commits of a store. The same on real volumes, 135 disks laid into a folder that was filled then: 117 open and 18 have no room for the index, on tmpfs and on ext4 alike.

## Repaired: a wrong bit in a head of the index's file

Found on 41d1b3f1, repaired in 06a45424: both places get the head of redb's next commit before a flush is done, so the other head is
the same state (`src/index/blocks.rs`, `tests/index_heads.rs`). What it was: the file has two heads. If the newer one is damaged the open takes the older, and the blocks that this one names may have
been written over since, with sums that are right. `proof_faults::a_wrong_bit_in_a_head_of_the_index_does_not_give_an_older_one`, 20 workloads, at each operation, all that was written on the disk: of about 46,700 opens with one wrong bit in a
head 31 panicked in redb, one ended the process (a panic in a destructor), and 89 gave an index that is not the log's, or
whole statements that read as damaged, most of them told of nowhere. Each time it was the newer head, and one whose
sync had ended: a head whose write was cut off did no harm. In 33 of the 121 the index was written since; there the blocks are
mixed. In the other 88 nothing was: the older state is whole, and wrong all the same, for the log went on (by reading: it was tidied on the
word that the index was safe). The log is whole each time: without the index everything is there.

## On macOS and Windows

From the fork's session, not from here. 5a73ea60 passed on both, 167 of 167 tests each, with the six mistakes and clippy
(run 52270340056). A sync of a file took 0.5 to 1 ms on the macOS runner and 3 to 6 ms on the Windows one. With four
readers that never stop the longest change was a tidying, 0.73 s on macOS and 0.19 s on Windows (the test allows 5 s).

a037c241, with most of the tests of this page, passed on an Intel Mac and on Windows: 203 of 203 each, and 13 of 13 of the
mistakes, in 50 and 23 minutes. The arm64 Mac had no runner.

**A real kill in the middle of a commit was seen once there, on the Intel Mac** (the run of 20ce4ee7), and by luck. On
f127b14d, which passed on all three, no kill cut a commit off: 273 on the arm64 Mac with 1,098 batches whole, 69 and 219 on
the Intel one, 37 and 110 on Windows. On Windows and arm64 it was never seen, and only the simulator shows that case. The
test says "NOT SEEN" when it saw none.

**What an open found is told until the host has gone on, however an open ends** (parts B and D: the note `not-told`, written before anything is mended, cut, deleted or made again). Two tests.

`what_an_open_told_is_told_again_until_the_host_goes_on`: a host can die right behind the open, for the very reason that the disk is hurt, and has told nobody. 544 opens that had something to tell; the process killed when the open has returned, killed once more, or the
power gone: the next one told the same after 544 of 544 each. After the first safe change and after a close it is not told again. (With the note taken away inside the open it was 52 of 542.)

`what_a_refused_open_found_is_told_by_the_next`: the next open that succeeds has to tell the same as an open of the same disk that nothing disturbed, with no exception by name. It may tell more, but for after a refusal, if
that is true, which is asked of the bytes: at that place they are like no moment of an open that nothing disturbed, or the open that was stopped has written something whole behind a hole that had nothing sound behind it. One workload, 14 disks (one of them made: a segment was tidied, its new file is lost, the old one is back; only where syncs are not kept),
15 kinds of hurt, with the index, without, and with a new rule, syncs kept and not. One place of each open, any of its operations:

| How the open ended | The next one told the same: without the note (4c3bada8, counted otherwise) | merged |
|---|---|---|
| no room, once; twice in a row; once and killed behind it | 374 of 648 each | **548 of 548 each** |
| no room, killed in it; the power went in it | 488; 497 of 648 | 548 of 548; 548 of 548 |
| room, killed in it; the power went in it | 834; 807 of 1,236 | 1,109 of 1,109; 1,109 of 1,109 |
| room, a sync failed; a write stopped half way | 301 of 421; 298 of 394 | 347 of 347; 325 of 325 |

9 times more was told, 9 of them true (7 bytes that the stopped open left half written, 2 a neighbour behind a hole).
**At every operation of each open** (`EVERY=1`; ONE workload, 11 of its disks, on the source of dd783455: this says nothing of other disks, and on four workloads 318 of 198,322 opens told something else, see "A store that is hurt, and an open that is stopped"): the same after 247,722 of 247,722; 380 times more was told, 380 of them true: 378 half written bytes, and 2 a file more that is set aside.

**Closed in order, syncs not kept, an end lost** (`closed_in_order_and_an_end_lost_is_told_however_the_open_ends`): none of the disks above had been closed, and part D found by another test that an open took the word of the close away before it had written down what
only that word could say. Three stores that were closed (one with an older `confirmed`, one of those without a reserve), six kinds of hurt, the open ended at every operation: on the source of dd783455 the next one told less, or more and not true, after 510 of 28,968, also
after a plain refusal with nothing in the reserve; on part D's c3370554 the same after 25,924 of 25,924. Not asked: such a folder moved to a volume that keeps syncs, and a power cut in the first open there: that is `proof_moved`, below.

**Known, and left as it is, on Windows: one loss too many can be counted after a power cut in the first open of a folder that was moved** (`proof_moved`). A store is closed in order on a volume that keeps no syncs, its folder comes to one that keeps them, and the end of the facts is lost.
The open there does not trust the index and deletes it. On Unix the store syncs the folder after a deletion. On Windows `SystemFiles` syncs no folder, so a deletion is as safe as the file system makes it by itself (whether NTFS brings a deletion back while a later write stays nobody has run). If the
power goes in that open and the index is back, the next open marks the same lost end once more: **the losses of facts are one too high, and `facts_lost` stays true though the names of all that is lost are known.** Nothing is hidden, what is read is right. Asked against the truth of what
the store held when it was closed, the power cut at every operation of that open, on 90f5ab74 with FULL:

| | the same | more, and true | one lost end counted twice | less |
|---|---|---|---|---|
| a deletion is safe when it returns (Unix) | 52,140 of 52,140 | 0 | 0 | 0 |
| it can come back | 50,238 of 51,156 | 838 | 80 | 0 |

This test compared one open with another, so a count that is one too low at every open was not found by it (plant E7). Now the number is also asked against the marks in the file `facts-lost`, and E7 is found.

**Known, and left as it is:** a log is begun anew, and the power goes after its first file was made and before it was synced (2 of 78,974 power cuts; 5 of 11,856 in the scene where it was met, all at that one operation). Then that file can be there with 1,024 bytes of zeros; the next open takes it for one of the lost log, and `Opening::aside` names it. Nothing is
in it, and `remove_aside` takes it away.

**What is read was the same after each**, and no name of a lost fact went.
Not asked: whether the index was made again, how many files of pieces were taken away, whether room came from the reserve. The runs with FULL are below, in "A store that is hurt, and an open that is stopped".

**A damage that the walk finds on its way to the index is in the note too** (`a_kill_behind_the_flush_of_the_index_takes_no_damage_along`; found red on ae98382b, mended with 771673e8). Once the index is safe the next open begins to read behind it, so a kill between there
and the end of the open left a damage that nobody was told of: with six statements, bytes of the third destroyed and no index, in 3 of the 118 operations of the open that makes it again. Now in none.

**Repaired: a kill in an open could cost statements that are whole, and nothing said so** (`a_kill_in_the_open_that_cuts_the_end_takes_nothing_confirmed`; found on 4c3bada88). It takes three things at once: the
last confirmed commit is damaged, behind it is the torn end of another one, and the process is killed between two operations of the open that cuts that end off. The end of a commit says that the one before it was confirmed,
and the first open listens to it. It cut it off before it had written that down. So the next one took the damaged commit for a torn one, and cut it off with the statements in it that are whole. On 67 made disks 24 of 5,349 opens after a kill did that.
Now the word comes first: see "An open destroys no witness before its word is safe". Without the torn end the same damage looks like a torn commit from the start, as long as the log's own word waits for its sync (up to 32 commits): that limit stays.

**Which reads can say "the disk is full"** (4c3bada88). When the index waits for room, every question that needs it does: `statement`, `held`, `feed`, `newest`, `row`, `voices`, `rows_from`, `statements_from`,
`namers`, `waiting`, `under`, `rows_under`, `room`, `facts`, `fact`, `pieces`, `has_piece`, `read_piece`, `losses`. `Store::read` with a place in hand works, but where that record is damaged (9 of 15); `trouble` always
works; `check` says that the index is broken. It takes a small cache: with the default of 8 MB none of 151 opens waited, with 0 or 64 KB about 36 of 285.

## The index on a full disk (2026-12-29, part C)

Shown on the simulated disk (`index_full`, `index_rule`), not on a real volume. The store's part of it is part D's.

- **A write of the index that finds no room costs nothing.** With 0 bytes free `open_again` has the same file back at its last flush, all answers
  and the proofs right; with room it takes the rest and is flushed, the same object, nothing deleted. Four sizes of the cache, 12 disks each. Before
  that the store deleted the sound index with its proofs. With 1,000,000 rows (1.1 GB) opening again took 1 to 700 ms, and making it again takes 13 s.
- **A new version of the rule** with 0 bytes free: the new index takes the room that the old one gives back, and that is enough for about five
  sizes of store in six: 2,506 of 3,000 (part D, every number of rows from 1 to 3,000, put by the hundred, small segments). The other 494 lie in bands: 201 to 214 rows, 595 to 636,
  1,568 to 1,700, 1,801 to 1,905, 2,001 to 2,200. Why bands: redb makes its file longer in steps that about double (39, 71, 275, 547 blocks of 4 KB), and a close cuts
  a few free blocks off the last step. Where the new index ends on the same step as the old one it needs that step whole, and 4 to 40 KB are missing. The open says how much it needs, and with
  that it opens; see 3 below.
- A sound index is no longer refused when the sums of a second new group of 4 MB find no room (1 of 700 amounts of room; only where all sums are compared at an open).

What it does **not** do:

1. **Where the sync itself finds no room the index is lost.** Nobody knows then what the disk has. The file is emptied, `open_again` says `Damaged`, and it has to be
   made again, with new proofs.
2. **What was added since the last flush does not always fit.** Until there is room it has to fit in the cache and in the free places of the file. With a cache of 1 MB and
   8 MB it did in 24 of 24 tries on small indexes, with 0 and 64 KB in none of 24. With 1,000,000 rows and no free place in the file 8 MB took 53 commits of one
   row and not one commit of 100. Then the index says `Full` and is stopped: an error, never "not held". So that reads are answered all the time on a full disk is no promise
   for a large store or for large commits.
3. **A new index that needs more room than the old one gave back is not made, and the store does not start.** Some KB can be missing even if nothing was added. The old one is gone by then, so the next start
   needs all of the room. The same where there is no index. The log is as it was, and with room the store opens. `index::least_room` is a true lower bound of what it needs:
   60,000 bytes and 200 for each statement; usual rows took 1,140 bytes each, so the length of the old file says more.
4. **A file system that wants room even to write over what is there (btrfs, ZFS): NOT TRIED on one.** By a file layer that refuses it (`index_rule`,
   `a_head_that_cannot_be_written_is_told`): redb changes its head at every open, and if that cannot be written the store gives up a sound index, makes it again in the room of the old one, with
   its proofs gone, and says so (`index_broke` is `Full`). That repeats at every open while the disk is full. No answer is wrong. It was so before `RedbIndex::look` too: the same test on
   ae98382b says the same. A sync that fails at an open does the same, on any file system.

And not of a full disk: **a block of the index that is found damaged after the open has accepted the file** (`RedbIndex::look`) empties the file at once, before the store has written anything down.
If the process is killed just then the next open still says `Damaged`, but not where: `at: 0` (`index_kept_until_noted`, the start "a block that is read later").

To be done next, a design and not built, for 2 and 3: from the first write that the file refuses `Blocks` keeps every write in memory, up to a bound that the host
sets, and reads what it has there first. `flush` says `Full` until all of it is written out, so nobody takes it for safe. With room it writes the blocks, then the sums, a sync,
then the head. A power cut in the writing out can leave a mix: the sums find it and the index is made again. Then a store without an index starts on a full disk,
what was added always fits up to the bound, and redb sees no failed write, so it need not be opened again. It costs memory, as much as the index is large (64 MB are some 56,000 usual rows),
which is over the 16 MB of box 5 for that time; and where there was no index it is made anew at every start until there is room.

## To run it again

```text
CUTS=100000 cargo test --release --test proof_cuts -- --nocapture             # about 8 hours on 4 cores
CUTS=100000 FAULTS=10 cargo test --release --test proof_beside -- --nocapture
CUTS=100000 cargo test --release --test proof_best_effort -- --nocapture
FULL=1 cargo test --release --test proof_faults -- --nocapture
CUTS=100000 cargo test --release --test proof_index -- --nocapture
KILLS=500 cargo test --release --test proof_system -- --nocapture a_process
FULL_DIR=<a volume of 8 to 24 MB> cargo test --test proof_system -- --ignored --nocapture
DIR=<a new folder, 7 GB free> cargo test --release --test proof_million -- --ignored --nocapture --test-threads 1
cargo test --test proof_size -- --ignored --nocapture
STEPS=100000 CUTS=1 cargo test --release --test index_model --test index_cuts -- --nocapture
cargo test --features mistakes --test proof_mistakes -- --nocapture
python3 tests/proof_breakages.py <a new folder>       # breaks the store in 81 ways in a worktree, and asks whether a test fails
```

A plain `cargo test` runs all of these small, in about five minutes together (all tests of the crate: 12);
`proof_mistakes` needs its feature, and what is ignored needs the lines above.

## What a new store, an open, a flush and a close cost (2026-12-29)

A small store, medians of 15, one machine, a build folder of its own for each commit. The store has to find out before an
open whether an index is of this store. From the commit that brought this (between b6b34a43 and 752b963b) to `df7b9cdc` that look tried 65,536 file names in a new store.

| | d533e941 | b6b34a43 | 752b963b | df7b9cdc | the look mended |
|---|---|---|---|---|---|
| new, optimised, on a disk | 5.1 ms | 4.5 ms | 235 ms | 233 ms | 6.2 ms |
| new, optimised, in memory | 0.43 ms | 0.43 ms | 8.3 ms | 8.0 ms | 0.47 ms |
| new, not optimised, in memory | 4.4 ms | 4.5 ms | 58 ms | 58 ms | 4.7 ms |
| open again, optimised, on a disk | 0.40 ms | 0.33 ms | 0.52 ms | 0.70 ms | 0.59 ms |
| flush, optimised, on a disk | 0.78 ms | 0.74 ms | 0.74 ms | 1.1 ms | 1.0 ms |
| close, optimised, on a disk | 1.3 ms | 1.0 ms | 1.2 ms | 1.5 ms | 1.5 ms |

Files opened (`tests/log_opens.rs`): 51 by the look at a new store and 106 by its open. Where the store was used and it is lost where
its facts begin, or all their files are, some 65,600 by the look and as many by the open: that is what the many names are for.
Since then a store that looks new is asked for four more notes, and its open looks for `reserve`, makes it, and looks how much of it arrived, and how long it was before: 55 and 114. (0d58354a had 112, without these two looks; ea49cda8 had 113.) The next open: 36 by the
look and 74. The two lost cases: 65,574 and 65,620; 65,572 and 65,610.

## The lock: how many reads may pass a change that waits (2026-12-29)

`src/turns.rs` lets 8 reads go before a change that waits for its turn. Before that there was no limit. Measured on Linux with 4 processors, the rules
in turn in one program built from 6991f548, beside the whole code before that lock (678f9da7^). **Not tested: a real phone or a Mac.**

**1. `readers_do_not_keep_a_writer_out`**, 20 runs each: the longest wait of its kind in a run, in ms, as least / middle / most.

| | all 60 changes | put | facts | piece | erasure |
|---|---|---|---|---|---|
| before | 804 / 928 / 1100 | 1.9 / 5.5 / 9.5 | 0.7 / 1.3 / 6.6 | 1.2 / 4.1 / 8.4 | 1.6 / 4.8 / 7.2 |
| **8** | 679 / 712 / 869 | 1.4 / 4.8 / 10.6 | 1.0 / 1.6 / 7.5 | 1.1 / 2.0 / 3.1 | 1.6 / 4.9 / 9.1 |
| 2 | 670 / 864 / 1100 | 1.5 / 6.7 / 9.9 | 1.0 / 6.1 / 7.1 | 1.2 / 2.1 / 6.7 | 1.8 / 5.7 / 11.2 |

**2. Small changes 1 ms apart** beside 3 readers that list 1,000 rows without a pause, files in memory, 3 runs of 3 s: usual / 99% / longest, in ms.

| | a fact | a piece | an erasure |
|---|---|---|---|
| no limit | 0.40 / 0.75 / 1.1 | 0.87 / 1.7 / 4.0 | 0.41 / 0.89 / 1.3 |
| **8** | 0.39 / 0.79 / 1.2 | 0.88 / 1.5 / 5.8 | 0.42 / 0.79 / 1.5 |
| 2 | 0.40 / 0.86 / 3.0 | 0.91 / 1.7 / 2.7 | 0.42 / 0.84 / 1.3 |

**3. Too few processors, and busy ones.** All 60 changes of the first test, the middle of the runs; and how many rounds of four small changes
without a pause were done in 3 s beside 8 threads that want nothing but a processor (6 runs).

| | 2 processors (8 runs) | the same, time slices of 100 ms | rounds beside short / long reads |
|---|---|---|---|
| no limit | 3.0 s | 20.1 s (one run) | 2398 / 2200 |
| **8** | 1.4 s | 3.3 s (10 runs) | 2405 / 2361 |
| 2 | 1.05 s | 2.75 s (10 runs) | 2001 / 1975 |
| 1 | 1.05 s | 2.85 s (10 runs) | 2037 / 1988 |
| 0 | 1.0 s | 2.55 s (10 runs) | 1533 / 1580 |

So 2 would help many changes in a row where processors are short, and costs about 16% where they are busy; the single small change shows no difference.
With the long slices one change waited 100 to 400 ms under every rule. An Intel Mac once showed 184 ms for a piece and 128 ms for an erasure: that its time
slices made them is an inference.

## Where syncs are not kept, many more disks refuse to open than before 13a8c8d8, and that is right

`where_syncs_are_not_kept_nothing_wrong_is_served` counts about 1,200 disks of 6,300 for each workload that do not open; it was about 30. On the new ones every file
is there and **empty**, with later segments among them: a store that was used and lost everything. It was opened as a new store, without a word. Now it refuses, and
opens when told to go on. Disks with first segments only refuse as often as before (31 and 32 of 6,293 in workload 1; the one more has the store's own note of a loss).

## The store on a full disk (2026-12-29, part D)

On the simulated disk, `store_full`, but for the last line.

| Shown | by | numbers |
|---|---|---|
| The open store goes on with everything that needs no room, and with room it takes the next change: not opened anew, no index made, proofs kept | `whoever_is_the_first_without_room`, `full_from_each_operation_on` | 103 amounts of room; full from each of the 843 operations of an open store on, for one try and for four: 3,340 refusals. (Until 2026-12-30 this test healed the disk too early and met none.) |
| Where what the log has more does not fit into the index's cache: "the disk is full", never "not there", and the index is back with the first call that finds room | `where_the_rest_does_not_fit_nobody_gets_a_wrong_answer` | 90 stores, 27 waited |
| **A store opens after a power cut on a disk without room**, sound or hurt, with the damage told and the index kept | `an_open_after_a_cut_on_a_full_disk` | 4,560 opens, 3,420 of them on hurt disks; in 245 the index waits |
| **A new rule on a disk without a free byte starts for about five sizes of store in six.** Where it does not, the open names the bytes, and with exactly that many it opens with every row | `a_new_rule_on_a_full_disk` | each number of rows from 1 to 3,000: 2,506 start, 494 do not |
| **A host that frees exactly what `NoRoomForIndex` names, and opens again, gets there**: after three times at the most, with rows that name up to 8 others. A store that is open says it in `trouble().room_at_least`, and the same holds | `a_host_that_frees_what_it_is_told_gets_there` | 160 stores without their index, with `SHIFT` 0 to 5 960; at the most 4.9 times what it takes was asked for |
| What the store writes for itself is not refused because the reserve is short, and takes nothing of it, but for the notes of an open | `what_the_store_writes_for_itself_is_not_refused` | a proof and its flush; a note with room for just its 40 bytes; an index made again |
| The log's want of room and the index's are told apart | `erasures_and_the_index_want_room_each_for_itself` | |
| On a volume that is really full | `proof_system::a_volume_that_is_really_full` (part E), tmpfs, on c0bdca67 | |

- **The sizes that do not start lie in bands**: 201 to 214 rows, 595 to 636, 1,568 to 1,700, 1,801 to 1,905, 2,001 to 2,200. It is the size that decides and not chance.
  These rows came by the hundred; another way of filling may move the bands.
- **What is named is a least and no promise**, but for a new rule, where it was enough in all 494. An index takes 285 to 970 bytes a row that names nobody, and some 240 for each name more.
  So a row that names 16 others takes 19 times the least, and that is a fourth time. Part E found that the store named the same number again when that much was free: a host went in a circle.
- **Found by the test of the power cuts, and repaired:** an open deleted a sound index for want of room, and an open that had to write down a loss for the first time was refused.
- **Not opened on a full disk:** a store whose index was never flushed, or has to be made and finds no room (`NoRoomForIndex`); one with a loss to write down and nothing left of the reserve
  (in the test the next open found room, for a closed index cuts its file); and one where the last word on a fact is lost and what the log has more does not fit the index's cache.
  The last two say `Full`, and with room they open with their index and tell all (`what_does_not_open_loses_nothing`).
- **What an open found is told at least once: by every open until the host has made its first safe change after one, or has closed the store in order.** Nothing that an open finds is
  mended, deleted or made again before it is written down in `not-told`: the damage with its neighbours, the bytes cut off, why the index was of no use, and the names of lost facts that only
  the old index has. So an open that gives an error or is killed takes no evidence along, and the next one tells the same, with the same numbers of losses.
  `what_a_refused_open_found_is_told`: some 1,000 refused opens, 640 of them had found something; opened again after one, after three, after the power went, and once more behind that.
  `an_open_that_is_killed_takes_no_evidence_along`: 2,400 opens cut at each of their operations, 1,900 with a sync that fails at each.
  Of the reason why the index was of no use that one asks less than it did: where an open was stopped while it made the index, the next may give a reason though an undisturbed one has none. What it asked is held by part C's `index_kept_until_noted`, and by `store_kept_index::why_the_index_broke_is_told_after_opens_that_failed`:
  4,021 opens that failed one after one or two others, and the reason is told but for 39 where nobody had read the index yet and the next open deleted it unread. Not held there, and not so: an index that shows only while it is told more that it is broken (some 66 of 1,100 did not say why; on the list behind the round for size).
  `no_name_is_lost_without_a_word_when_the_power_goes`: 17,024 opens after a cut, no name lost; 90 times nothing had the names but the note. Part E asked it first and found that
  754 of 1,626 told less.
- **If there is no room for that note, also not in what is kept for erasures, the open ends with an error and has mended nothing of it**, so the next one finds it again. So it is with a store
  of which not even the first open was finished: it has no reserve yet, and holds nothing that could be lost.
- What is not covered:
  - of more than some 400 damages and names the note has the first ones: 48 KB, for it has to find room in what is kept for erasures. The open itself tells all of them; a killed one can leave the others untold,
    and names that had no room are lost if the index is just being made again. `facts_lost` says so then;
  - a host that never changes anything and never closes the store is told the same at every open;
  - the number of lost facts rises by one when an index breaks while the store runs and had names of lost facts that the log has not: they are gone with it. So without a kill too;
  - an index that is found broken only while it is told what the log has more empties its own file at that moment. Killed right there, the next open says that it was damaged and not where;
  - a wrong byte in `not-told` takes the item that it is in and every one behind it, and an open cannot tell that from a write that was cut. What was not mended yet is found
    again; what was mended already and stood there is told to nobody. The tool shows how many bytes were not read.
- **Where syncs are not kept the word of a close, the file `closed`, can be the only one that knows how far the log went.** It is asked on any volume, also where syncs are kept now, and an error leaves it
  and the index as they are (`an_error_leaves_the_word_of_a_close`: 614 opens that failed; `the_word_of_a_close_is_asked_on_any_volume`; part C's `index_kept_until_noted`: 6,600 opens with
  one or two errors and 44,224 kills). It goes when what it says is written down.
- **A read that fails is not taken for "there is nothing"** (`a_read_that_fails_is_not_taken_for_nothing`). Six disks, on each every opening of a file, every size, every read and every list that an open
  asks for fails once: some 2,300 opens. Where it was the word of a close, `not-told` or one of the three files with marks that was to be read, the open ended with the error each time; otherwise it ended with the error or told all;
  and the next open told the same, with the same numbers of losses.
  Not so the index: one read of it that fails makes it an index that is not to be used (`Broke::Io`). It is deleted, made again from the log, and that is told; its proofs are gone, though its bytes may have been sound.
- **An old file `closed` that somebody puts back costs a sound index.** It says another place than the log's, so the index is deleted and made again, and the proofs are lost with it. No operation of the store brings such a file back; a copy of a folder that was put together from two can.
- **One lost note counts once.** Each step of an open that saw it had counted it anew, up to three times; and a name that the log says itself counted as lost when the index was gone twice.
- A disk that says "full" only at a sync stops the store.

**A statement that the log has erased and a kept index never heard of** (run on the code of 90f5ab74 on 2026-12-30, before the mend in the log that keeps it from happening: an erasure that was said again and only half written was cut off by the next open).
Four rows, the index flushed, one voice erased; then the record of the erasure cut off, an older `confirmed`, and the index of before the erasure.

| What asks the log | says | What asks the index alone | says |
|---|---|---|---|
| `statement`, `row`, `read` | "erased", with `held.erased` true; never "damaged", and no text comes back | `held`, `voices`, `under`, `feed` | there, not erased |
| | | `statements_from` | still names it |
| | | `proof` | still has its proof |

Nobody was told: `Opening::damage` was empty, `Store::losses` counted nothing, and the next open found the same. Only `Store::check` (feature `check`) named it. It was mended when the host erased the statement once more, or when the index was made again. Not run: a whole row that is erased, and an erasure in more than one segment.

**An error between the two opens of the log, where syncs are not kept** (`store_opened_twice`). The first of them mends, and the second does not find it again. If the open fails between, the damage is in `not-told` and no mark says yet that something is lost. The next open makes the mark from the note:
495 opens that failed, 222 of them with nothing but the note. Before this test nothing held that, and without that line 516 of 64,595 stores told of the damage and not that facts or statements are lost.

**Repaired: after an open that failed, a store could say for ever that no statements are lost** (`store_kept_index`, 2026-12-30). Where syncs are not kept and the word of a close is there, an open deletes the index if the log has lost something. It asked for a loss that no open before had written down.
So after an open that failed between the note and the deletion the next one kept the index. What the index covers is not read again, so a hole there was not told; and when the host closed the store in order after that, each open after it had no damage to tell and `statements_lost` false. `Store::losses` knew it, and a read said "damaged".
Now a loss that is written down counts as well: the word of the close is still there, so no open has got through since, and the note speaks of this index.
- How it was found and what it did: 35,962 opens that failed, on a store with some of everything, each file hurt in 14 ways (one is an older version of it) and any two; every question asked of the next open and of one that nothing disturbed. In 2,457 the index was kept: 375 told less, always one damage at least, and 241 of them stayed so for good after a close.
- **No answer of a kept index was wrong**, of these 2,457: 1,833 answered the same but for the proofs, which it still had, each the right one; in 619 it listed statements that have no text any more, as "damaged" or "erased"; in 5 it was the better one: an old file of the facts had come back, and the undisturbed open gave
  the old value of a fact that was deleted since. That open says `facts_lost` and names the segment that is gone.
- The other side of the 619: an index that is made again has a statement whose text is damaged or erased, and not under its keys and names any more, for they were in that text. So does the one of an undisturbed open.
- The search is a test now, and a small cut of it runs each time: `FULL=1 cargo test --release --test store_kept_index -- --ignored --nocapture`, five minutes, on three hosts: syncs not kept (78,928 opens that failed, on 21a25206); closed where they are not kept and opened where they are, as a folder that was moved (72,239); always kept (31,990).
  None tells less, none is never told of, none answers wrong. With the old condition 797 tell less on the first and 568 are not told of by any open after a close. The small cut is red with it on the first two; where syncs are always kept no close writes its word, and the fault was not there.
- **That a kept proof is the right one is held by this test alone.** To the store a proof is bytes under a number, and it does not know the log's head that it was made for. In the test each is made of the number of its statement; asked is every number, that the bytes are those of the statement which has it now,
  that none is given for an erased statement or for a number that nobody has, and that `proofs` lists just these. With the old condition, where indexes were kept, 50,428 were given on the first host, none a wrong one. (Seen to fail with an index that gives the proof of another number.)
- The price: where a close could not take `not-told` away, the next open makes a sound index again, and its proofs are gone (by reading).

**A word that an earlier open wrote down says what was true then** (2026-12-30, by reading `src/store`; the log's own notes are part B's). For each place where an open takes such a word as done: what a loss between the two does to it.

| The word | Who trusts it, for what | What a later loss does | Held by, or stated |
|---|---|---|---|
| "asked", and the names of lost facts | `lost_names`: these are all that the old index had | **Repaired.** Facts that were lost since read as if they had never been there, and `facts_lost` was false. Now the answer counts as long as the log has the same facts as when it was asked, by a checksum of their places | `store_two_losses`, part E's `proof_hurt_twice` |
| "an index is being made" | `Found::news`: it is said already | **Repaired** by part B: names of later losses were not written down | `store_names_kept`, `store_two_losses` |
| the same, for the reason why the index was of no use | an open that finds it so does not take or does not write down a new reason | `index_broke` can be `None` where it broke, or only one open says why. No fact, statement or name hangs on it | stated |
| the word of a close, `closed` | `distrust`: so far both logs went, and the index was closed with them | the end of a log is seen by its place; any other loss that an open of the log sees takes the index. A hole behind what the index covers is not seen | `store_kept_index`; the hole is stated, `losses` and reads name it |
| how far the index goes | an open reads the log from there | a segment that is gone, or its head, is seen; a hole as above | the same |
| `facts-lost`, `statements-lost` | something was lost | nothing makes that false | |
| `facts-indexed` | the index has names that the log has not | if it goes and cannot be asked, that becomes "lost" | `store_lost`, `store_two_losses` |
| "made" | the names are in the index | as before | the same |
| the damages in the note | is this one new? | a new loss that the log tells in the words of an old one is taken for that one: only the number of losses. No answer about names hangs on it any more | `store_two_losses` |
| the length and the checksums of `not-told` | what is behind a wrong one is left out | a hurt note loses its items from there on | stated |

The search for the first two hurts a store, stops an open, hurts it again and stops the next: 338,802 opens on 21a25206 with FULL, every fact and every statement there with its value, or damaged by name, or it is said that such are lost. Before, every damage in every search was there before the first open.
**The first repair of "asked" was not enough** (2026-12-30, found with scenes of part B). It went by the words of the damage: is there one that the note does not have? A second loss can be told in the words of the first. The end of the last file is lost, and then more of it. The first file goes with the note that
says where the log begins, and then the next one with that note. A file in the middle is gone or its header is damaged, and then the file before it loses whole commits: only that header said how long it was. `store_two_losses::a_second_loss_in_the_words_of_the_first_is_told` has seven such scenes for each log:
of 20,015 opens 1,243 had facts that read as if they had never been there, with `facts_lost` false and only the names of the first loss. Now a checksum of the places of all facts that the log has is noted with the answer, and with another one the answer does not count: 0 of 19,990. Between two opens of which none succeeded nothing but a loss changes it.
**With it went the rule that a lost end keeps the mark of the place where it was told first, and that did change something**, though 121,809 openings compared showed no difference: none of them had this scene. Where only the word of a close knows that the end of the facts is lost, that loss is counted 3 times and not 2, and 4 times
after 88 of 6,248 stopped opens. Before, the number rose after a host had seen it, with nothing new lost, in 1,584 of 25,344 opens of that scene; now in none. `store_full::the_number_of_losses_does_not_rise_by_itself` asks that.
Where syncs are not kept, 1,243 of them have fewer names than an open that nothing stopped, and say that facts are lost: the word of the close went with the open that was stopped, so nobody may believe the old index.

**An index that is given up is asked for the facts that the log no longer has, whatever the reason** (`store_asked`, 2026-12-30). It was asked only if a loss of facts was known. The files of the log can agree with each other and lack facts all the same: files of two moments, as a copy leaves them that was made while the store worked,
or a volume that loses syncs. The index went because of the statements, and with it the only one that knew: in 3 to 16 of 7,080 copied folders under each of SHIFT 0 to 15 facts were not there and nothing said so (part C's `proof_copied`). Now none. Such a fact reads as damaged. Three moments, two indexes, three reasons to give one up, each opened again after a close.
A second fault beside it: a value that was overwritten is told to an index as deleted, and where the newer value is lost the index's name was dropped for that word.
- **The limits.** If the index is gone too, or cannot be read, or is of another store, nobody can say it: after 1 of 6 steps of a tidying facts are gone without a word then. An index of another store is known by its salt and is not asked.
- **The price.** An index of another time than its log, put back by hand or by a copy made while the store ran: a fact or a piece that was removed since is named again and reads as damaged, if the log has no word of its removal. **The open says how many names an index gave that the log has not
  (`Opening::facts_named`); whether each was lost or removed is not known.** With an older index beside a whole log, in a work that tidies much, this was so on 3 to 15 of 100 disks (part C's `index_older`). A host that has judged a name puts the fact again or removes it, and then the name is gone, also after the next open
  (`store_trouble::an_old_index_comes_back`, which proves each name to be one that was there once). That the index was older than a tidying is not said: it would sort lost from removed in neither direction.
- The first form of this, ff6cd22b, was wrong: a fact that was only changed since the index's last flush counted as one that the index alone has. The fact read right, and the store kept a note that would have become "facts are lost" when the index went. `where_nothing_is_lost_no_fact_is_named` (192 opens) asks it on purpose;
  part C's `index_given_up` saw it on 45 of 360 disks.
- **What it costs.** 1,000,000 facts of its own: an index that is made again takes from 8.9 s to 9.4 s. The worst case, all of them changed since the index's place: 13.2 s and 407 MB at the peak, against 12.3 s and 370 MB with no index there at all. An open that keeps its index does not ask, and the number of names stands in the note `not-told`, so no open counts them.
  It is said as damage is, by every open until the host's first safe change or a close: 7,289 opens behind two that were killed.
- Red without the second line alone: a fact that was replaced, with the index of before (`store_asked`, "ReplacedAndMoved" and "Replaced").

**Where syncs are not kept, the word of a close can come back.** As long as older files are changed in place, a power cut behind an erasure, or behind a change of a fact, in a session that began with a close in order can leave the word of that close on the disk, the end of the log where it said, and the change in place kept. The index of that close is believed then.
- `held`, `voices`, `feed`, `under`, `namers` and `room` call a statement that was erased since "not erased"; `statements_from` names it and its proof is given. `statement`, `row` and `read` say "erased". No door gives the erased text.
- A fact that was changed or deleted since, and a piece that was removed since, read as damaged; for a deleted one "none" would be right. No value older than the log's is given.
- No open tells it. `Store::check` finds it. An erasure asked once more, or the statement put again, sets it right.
- Two ways out are sound, and neither is taken: never to believe an index on such a volume (a new index and the loss of all proofs at every open: a host has that today if it drops the store instead of closing it, for only `close` writes the word); and an erasure that writes a new file, a segment for each.

**Assertions that could not fail** (2026-12-30). When every plant ran again, three were found by no test, and in each the store with the plant does wrong:
- `too_many_names_are_lost_with_a_word` asked "all names, or `facts_lost`" where all segments of the facts are gone, and `facts_lost` is true anyway. Now one segment is gone, and only the note can say it: 160 kills, 114 with fewer names, none without a word.
- `an_index_that_could_not_be_made_comes_back` never let more than one making fail for want of room. Now room comes in steps of 100 KB: 17 refusals, and the index is back.
- `a_host_that_frees_what_it_is_told_gets_there` hurt an open store's index and left its file as long as it was, so its length said what was needed. Now it is emptied: 2 to 4 rounds.
The three are in `store_unheld`. After that both sides of 23 assertions with an "or" were measured in their scenes: one more could not fail, in `what_a_refused_open_found_is_told`, that an index is not made again once more.

**A disk that is full at the first operations of an open** made the next open say that `confirmed` is lost, so that something may be, in 58 of 55,671: too much and not too little. And one lost note can be counted once at first, and twice when the index went.

**Every place where an open deletes, shortens or overwrites a file, and what is safe by then.** The code was read for `delete`, `truncate` and `write_at` in `src/store`, `src/log` and `src/index`. "By reading" means that no test holds that line by itself.

| | What goes | What is safe before | held by |
|---|---|---|---|
| a | a torn end of a log | the word in `confirmed` and `Harm::Cut` in `not-told` | `log_killed`, `an_open_that_is_killed_takes_no_evidence_along` |
| b | a damaged `newest-..`, `own-first` or `confirmed`, written anew | its damage in `not-told` | the same two |
| c | the old file of a segment, where a tidying was cut short | the new file whole, the word of the tidying said again if it was damaged | `log_killed::a_damaged_word_of_a_tidying_is_said_again_first`, `log_tidying` |
| d | the note `tidying` | what it orders is done | `log_tidying` |
| e | the bytes of an erased text, where an erasure was cut short | the record of the erasure | `log_killed`, `log_erased` |
| f | parts of `reserve` | nothing is witnessed by it; that it was used is told once (`Opening::used_reserve`) | by reading |
| g | the index in `distrust`: where the word of a close names another place; and where that word is there and any loss is known, found now or written down by an open that failed | what was found, in `not-told` | part C's `index_kept_until_noted`, `an_error_leaves_the_word_of_a_close`, `store_kept_index` |
| h | the word of a close | what it says is asked and written down, and g is done | `an_error_leaves_the_word_of_a_close`, `a_loss_whose_place_has_moved` (three tests) |
| i | the index, where it is made again | why, and the names that only it has, in `not-told` | `index_kept_until_noted`, `no_name_is_lost_without_a_word_when_the_power_goes` |
| j | an index that was just begun and has not become whole | nothing is witnessed by it | by reading |
| k | the files of pieces that were not finished | only their number is told (`Opening::loose`), once: an open that is killed here leaves the next one a smaller number | `the_file_of_an_unfinished_piece_goes_as_ever`; the number after a kill by reading |
| l | `not-told` | the host has made a safe change after the open that told it, or has closed the store | `what_a_refused_open_found_is_told` |
| m | an index that is found broken only while it is told what the log has more empties its own file | **not everything**: that it was damaged is told, not where | by reading; see "What is not covered" |

**No error that comes before the store asks for its index lets the open go on** (`index_kept_until_noted`, part C, on the frozen store): one failing read, write or sync there, 480 of them in 16 kinds of start,
ended the open each time. Of two errors in one open only the first came in 3,825 cases: 3,822 opens had ended with it, among them all 1,105 where it came before the index was asked for, and 3 went on and never came to the second. **An open that goes on from an error
tells of it**, those 3 and the 895 of the single errors: why its index broke. But for 4, one in each start where the index is not believed:
there only the sync failed with which `not-told` is taken away when all is done, and `found::forget` drops that error on purpose, for a note that stays is told once more, and that is no harm. The next open finds a sound index and makes none.

**A loss of the log is in the note before the index goes for it** (`nor_does_a_loss_of_the_log`, part C): 256 disks, 79 of them with a loss that an open tells; 45,050 errors with `EACH=1`, the index had gone in 18,788, and the next open and
the one behind a close in order told all that they tell undisturbed. A plain run takes every fifth. The note has two writers in `open_log`, and each says it alone: with one of them taken out the test stays green, with both
it is red (39 of 8,998). **What it does not show:** it is green with and without part D's condition in `distrust` for a loss that an open before has noted. That one needs two losses, and each disk
here has one: a loss that every open sees, and beside it one in the middle of the log that shows only to who reads all of it. Two tests hold it that take nothing from each other: part D's `store_kept_index`, and
`index_hides_a_loss` (part C), where what was lost is known from the bytes that were destroyed: 642 opens failed, 90 of them with the loss noted and the index and the word of the close still there; the three opens
after each, two of them behind a close in order, say that statements are lost and serve all others. Without that condition all 90 are silent at all three (270).

**The store's tests that count have a floor, and fail without their damage** (2026-12-30). The damage was taken out of the simulator, one kind at a time, in all tests of `tests/store_*` at once:
a disk that is never full; no operation that fails; no wrong bit; an open that is killed only when it was through; a power cut at which all that was written has arrived. 64 tests meet one of these by name, and each fails when its own damage is gone, at its floor or inside the case.

| Taken out | tests that fail | that pass |
|---|---|---|
| the disk is never full | 18 | 1: `store_full::an_index_that_could_not_be_made_comes_back` |
| no operation fails | 14 | 0 |
| no bit is wrong | 23 | 0 |
| a kill only when the open was through | 5 | 3: `store_full::a_read_that_fails_is_not_taken_for_nothing`, `store_mover::a_cut_anywhere_and_a_second_call_leave_nothing`, `store_mover::nor_of_a_store_that_lost_files` |
| a power cut where all has arrived | 19 | 1: `store_mover::it_is_never_said_to_be_done_after_an_error` |

(Of 1e40967e9, but for the four that were mended: they ran again on 5f5e65de.)

- Four did not and were mended for it: `an_error_leaves_the_word_of_a_close` had one floor for four kinds of fault (71, 40, 39 and 5 opens, each counted by itself now); `a_lost_end_is_one_whichever_open_tells_of_it` and `a_loss_whose_place_has_moved` did not ask whether a kill
  fell into the middle (116 and 219 to 242 do); `full_from_each_operation_on` did not ask whether its power cuts took anything (5,766 did).
- These pass with one kind taken out, for it is not what they ask about: `an_index_that_could_not_be_made_comes_back` fails its write by a fault and not by a full disk; `a_read_that_fails_is_not_taken_for_nothing` uses a kill only to come by a disk; the two tests of the mover that cut
  compare with a killed one; `it_is_never_said_to_be_done_after_an_error` looks at a cut behind its end, where nothing is left to lose.
- **Not counted: when a cut falls.** With every cut moved to the end of what was done, and what was not synced still lost, eleven tests pass on 1e40967e9: that they cut at every place is in their loops only, and no number holds it. They are
  `store_again::a_change_is_there_once_or_not_at_all`; `store_cuts::a_power_cut_leaves_all_proofs_of_one_call_or_none`, `a_power_cut_while_single_voices_are_erased`, `a_power_cut_loses_nothing`; `store_full::full_from_each_operation_on` (it cuts at the end only, as it is meant to), `what_a_refused_open_found_is_told`;
  `store_gap::a_segment_given_up_is_written_down_first`; `store_lost::a_power_cut_does_not_make_it_forget`; `store_mover::it_is_never_said_to_be_done_after_an_error` (as above: at the end only); `store_threads::at_every_moment_of_a_change`, `a_power_cut_while_a_segment_is_tidied_and_the_store_changed`.

## A full disk: what the log does, and the reserve (2026-12-29)

A write that finds no room is taken back and refused, and the same open log takes the next one when there is room (`src/log/mod.rs`, "A full disk does not
stop the log", names where it stops all the same). 64 KB, the file `reserve`, are kept for erasing (`src/log/reserve.rs`).

| Shown | by | numbers |
|---|---|---|
| Whatever is tried when the disk gets full, the same log goes on, and nothing of it is left | `log_faults::a_full_disk_refuses_and_the_same_log_goes_on`, 40 workloads | about 2,200 refusals, 0 stops |
| The same on a file system that needs room to write over old bytes | the same test | it goes on where nothing was committed; else it stops |
| The power goes while a refused change is taken back | `a_power_cut_while_a_refused_change_is_taken_back` | 112 refusals, 10,020 disks |
| A piece is removed or refused whole, never "no room" with the piece gone | `a_removal_on_a_full_disk_is_done_or_it_is_not` | 1,936 removed, 920 refused |
| "No room" from a sync stops the log | `no_room_at_a_sync_stops_the_log` | |
| Without a free byte: erasures until the reserve is used up, then refused whole | `log_reserve::erasing_on_a_disk_without_a_free_byte` | 384 rows of two voices with short texts, 403 single voices, 448 facts |
| The same asked of the store, and with messages coming all the while | `proof_reserve` (part E) | 168 rows, with messages and without |
| The power goes at each step of cutting, giving back and filling | `log_reserve::a_power_cut_at_each_step_of_it`, `a_put_makes_it_whole_first`; `proof_reserve` | every disk opens without a word |

**The rule, against which each new exception is measured: the reserve is spent only on what takes text away or gives room back in the same call, and on an open that
could not be finished without it.** The second is the note that `tidy_facts` writes before whole segments go (`a_tidying_that_lets_nothing_go_takes_nothing`;
`a_power_cut_while_a_tidying_uses_it`: 648 disks, each opens on the disk that is still full, and the next tidying finishes the work). The third is a segment that a
power cut left half begun.

**Found by that test, and repaired: a store that did not open on a full disk.** The power went between the two copies of a note, or while the header of a new segment was on
its way, or a file was lost or damaged besides: then the open has something to write again, and had no room. Now the copy of a note that makes the file longer comes first, and
each single step of the open that needs room gets it from the reserve and is tried again by itself.

**And told in full.** In between (1b6cf9e1) the whole open began over instead, and part C saw by reading that the second round no longer finds what the first had cut off or mended: of 39 such
opens 21 told less or other than with room (40 bytes cut off, and 0 said). Now, each compared field by field with an open of the same disk that has room, with the index, without, and
with `SHIFT` 1 and 2 besides:
- `every_cut_opens_on_a_full_disk`, a mixed workload cut at each step, and damaged besides: 78,764, 85,538 and 81,398 disks; 6,129 opens took from the reserve, 6,089 of them had something to tell; 0 differ.
- `a_lost_file_and_a_full_disk`, each file of the log lost, empty or short: 65,877, 66,294 and 57,486 disks; 0 differ. It found a tenth step that needs room, a segment behind a damaged end.
- **How the steps were found, and the test for the next one.** There were nine, and with each taken out by itself `every_cut_opens_on_a_full_disk` went red for two only. So
  `a_lost_file_and_a_full_disk` was made, and it found the tenth. Now each is seen by it when it is taken out (the plants "step N of the open does not ask for room", 1 to 10). **Whoever adds a step that writes at an open has to see this test red first.**
- One open cuts the reserve once at the most, by 8 KB, and gives back what it did not need: 1,748 bytes were gone for good at the most. The next open takes nothing. `Opening::used_reserve` says that an open took some (not where a look at the log before the open did it: `log::salts`).

This asks the log. Of the store with its index part E asks it (`proof_full::after_every_cut_it_opens_on_a_full_disk`): it opens, or says `NoRoomForIndex`, or it is new and has nothing in it.
A store that is not made yet needs room.

**What it does not do.**
- It does not hold the room between the cut and the record. Another program can take it just then, or the index. Whoever writes a piece that was begun before asks
  first (`a_piece_that_was_begun_takes_nothing_from_erasures`: 384 erasures with and without). What is left of that limit: a write to a begun piece that was let through before an
  erasure cut the reserve can take its own bytes of the freed room, once for each writer at that moment; the erasure is not refused for it while there is reserve left
  (part E forced it: 12 of 12 overtaken so, 777 bytes each, every erasure taken). **What a host has to know:** after `Full` a begun piece goes on only once the reserve is whole, which `note_the_end`, a flush or any change that adds sees to.
- **Erasing gives no room back.** It writes over old bytes and adds a record. Room comes back from `remove_piece`, from `tidy_facts` where whole old segments are
  needed no more, and from `tidy`, which first writes what is needed of a segment anew (up to 64 MB) and is refused on a full disk. `tidy_facts` works
  without a free byte: the note it needs is written with room from the reserve, which has it back in the same call. So on a disk that stays full the reserve makes some 150 to 400 erasures possible; it does not make room.
- The simulator counts single bytes, and a real file system gives whole blocks. There 64 KB were good for so many erasures of a row of 300 bytes, with messages coming and
  without, not one of them taken (`proof_system::erasing_on_a_volume_without_a_free_byte`; part E's runs): **on ext4 with blocks of 4 KB 202 to 256, mostly 256**; on
  ext4 with 1 KB 252; on tmpfs with 4 KB 293.

Five of the tests of `log_reserve` were written after the code: planted mistakes show that they can fail. Part E's six, and those of the tidying and of the pieces, were seen red before.

## A store that lost all its headers is read, if its records are there (2026-12-30)

**What changed in what the store promises.** Each segment begins with a header, and every checksum needs the number (salt) in it. If no header of a log was sound, and none of the other
log, the open said "lost whole", though the records lay there. Now it also asks the file `confirmed`, which has the number in each of its words. That holds where syncs are kept too.

**The fault that led to it, an old one**: where syncs are not kept, an open could make the next one impossible. On 3 of 45,066 disks of cuts (90a25589, workload 5) the new file of a tidied
segment, those behind it and the facts had lost their headers, and only the old file of that segment had one. The open finished the tidying and deleted it. The scene is made in
`log_confirmed::an_open_does_not_take_the_last_header_away`.

**What the host hears**: `Opening::damage` has a `Harm::Header` for the last segment of each log at every open, and for each segment where the index is made from the log. It is no silent mend, and the
headers are not written again.

**What it does not bring back** (all in `tests/log_confirmed.rs`):
- A log that was lost and replaced by a new one: 228 mixes of old and new words, with the note of where the new one begins and without; what opens is the new log or nothing. The newest word counts,
  and a second place has to say the same number. If more than one place has an old word and no place a new one, the beginning of the new log did not arrive at all, and the old one is read as before it.
- A text that was erased, before a tidying or after it: it is not shown, whichever of the two files are there. Where syncs are not kept and the old file is back, the first open takes it away.
- Anything of another store: a number that no sound record of these files proves is not used.

## An open destroys no witness before its word is safe (2026-12-30)

An open mends what it finds, and the next one finds nothing of that. Part E's test found an open that cut off a torn end before it had written down what that end said of the commit before it. So the log's open was read through for
each place that cuts, overwrites or deletes. They are listed in `src/log/mod.rs`, with what each witnessed and where that is safe by then. **Four of them were faults, all old:**

| What went too early | What it cost if the open was killed there |
|---|---|
| the end behind the last whole commit, before `confirmed` had the word | a damaged commit that was confirmed was taken for a torn one by the next open, and was cut off with its whole statements |
| a damaged record of an erasure, before the erasure was said again | the index was not told that the voices are erased |
| the same, said again with one commit for each voice, and only some of them were written | as before, for the others |
| the old file of a tidying whose word is damaged, before that word was said again | an index with the old places was gone on with |

**And nothing is mended before it is told**: `say` of `Log::open_saying` hears of an end or a segment that only the index knew, and of what is cut off (`Harm::Cut`: the file, the place, the bytes), before that is mended or cut. The store writes it into `not-told`.
Two tellings of a cut are one if the file and the place are the same. If there is no room for the note or for the word, also not in the reserve, the open says `Full` and has cut off nothing.

`tests/log_killed.rs` asks the log: disks of power cuts with a torn end, damage in the last commits, notes, words and last segments lost, and several of these at once. The process is killed after each operation of the open, or the power goes there in three ways;
with an index and without, where syncs are kept and where not, and on a full disk. The next open has to show the same and to tell all that was not told to `say`.
- Before: about 1,800 of 53,976 were wrong. Now none of 851,304 (`SHIFT` 0 to 7, `KILLS=10`), and none of 729,525 with full disks and syncs that are not kept (`SHIFT` 0 to 3).
- **An index fits before the cut as after it** (`store_fits_again`, 78 stopped opens). The end record before the place that the index covers is damaged, and behind it lies what was never confirmed. The open said that the index does not fit, made it again and told the hole.
  Stopped after the cut, the next one found its place at the end of the file: it fitted, and nobody was told. The test above had seen this, 166 times in 358,596 stopped opens (`KILLS=20`), and let it pass as "the index fits again". Now it fails there.
  **The rule:** an index fits if its place is the end of the header, or if a sound end record ends there. It does not fit if a sound record goes over the place, if a sound record that is no end record ends there, behind the end of the file, or inside a tidied segment. What is left is that nothing sound can be read before the place: then it fits.
  So more indexes are believed than before: in `log_hurt_again` 17 to 47 in a run (`SHIFT` 0 to 15), and 0 with the rule from before (`SHIFT` 0 to 5). On each of them every statement and every fact is read and compared with what was put: that one, or "damaged", or a loss of its kind is told; never another text.
  The rule before this also believed a place in the middle of a commit, before a sound record of it: that is closed (`log_basic::an_index_that_does_not_fit`). One attempt at this mend (2ef48bad7) believed any place in the last segment; it was pushed, seen by `log_basic` and taken back.
  **A stated limit:** damage in the last end record before the place that the index covers is told by no open that keeps its index, the first one neither. Before this the first open told it once and a later one never. A reader of a damaged record gets "damaged", and `Store::check` names the damage.
  To ask at each open for a sound end before that place would tell it. But then one wrong bit in those 56 bytes makes the index again at every open until the host writes something: tried with this test, at each open in a row. The segment is read once at such an open: 71 ms for a full one of 64 MB, in the system's cache. Where a sound end stands before the place nothing is read, 0.07 to 0.09 ms for the whole open of the log.
  **Another stated limit** is the index of another copy of the same store: what it does is under "What is not shown". An end record says nothing of what is in its commit. A volume does not give that without a copy, by reading: the first open that sees the log shorter finds the place behind its end, and goes on in a new segment. Not where a whole last file is gone that only the index knew: see the correction in "How an open of the log decides".
- **What the index has seen is not cut off** (`store_fits_again::what_the_index_has_seen_is_not_cut_off`). The last commit was a confirmed statement and the index had it; one wrong byte in its end record, the newest word in `confirmed` behind, a torn write behind it. The open did not believe the index then, cut the statement off
  as never confirmed, and told no damage: **a confirmed statement was gone without a word.** Old, and found by hurting the disk a second time (`log_hurt_again`: hurt, an open stopped, hurt again, open; compared with what had been confirmed). Now all that the index has seen stays, also if the index itself does not fit: more is kept than may be needed, and told as damage.
  If it has seen more than the last file has, the log goes on in a new segment, which says for ever where the one before it ended. If the whole last file is gone and only the index knew of it, that is told once, and nothing in the log says it afterwards: as before. **What an open tells has changed by this:** what is left of such a torn commit is no longer in `cut`; it stays and is told as a hole, beside the lost end.
  No text is left in it (`store_fits_again::no_text_is_left_in_what_a_torn_commit_leaves`, a commit of two statements cut at 85 lengths): a statement of it that is whole is served, and an erasure of its row takes its text away; what is not whole is written over by the same open.
- **A stated limit of a tidying where syncs are not kept:** it can lose facts that were on the disk before it, and an open may not say so. The old segments are deleted once an index was flushed, and `own-first` hides what was before it without saying where to it went. Part C and part E have the scenes.
- **On a full disk** (`log_killed::an_erasure_is_said_again_on_a_full_disk`) an erasure that was to be said again was cut off when the first try found no room, before the second one with the room of the reserve: killed between the two it was forgotten. Now it stays until it is said.
- An open that begins a lost log anew and is killed leaves that log without its first word in `confirmed`. The next open told of that as of a lost note, and it was never written; now it does not
  (`log_aside::a_note_that_was_not_written_yet_is_not_lost`; part D and part E saw it).
- **An error that is not "full"** (`an_error_in_an_open_takes_no_witness_along`): `say` fails, or one call of the files, each that writes and some of the many that read, on the same kind of disks. Every failed write, sync, cut and deletion ends the open there, but for the
  reserve, and for the word behind a commit that the open says again; after that the next open shows and tells the same, also if the power went meanwhile: 0 wrong of 8,390 opens that ended with the error in a plain run, and of 52,300 with `KILLS=20`. Where `say` fails nothing is done after it.
  Found by it: two looks at a segment whose error nobody heard. A lost segment was not told in that open; and the segment before an empty last one passed as not there (by reading nothing was left undone by that, and no scene was found). Now both end with the error
  (`a_look_for_a_lost_segment_that_fails_is_an_error`, `a_look_at_the_segment_before_an_empty_one_that_fails_is_an_error`); 58 and 14 of the faults of a plain run fall on them.
- **An erasure that is said again, and that write is torn.** Found by the test above with `SHIFT=3 KILLS=10`, one case of some 26,000, and by no plain run: this is what the shifted seeds are for. Something in the last commit, an erasure, is damaged; an open says it once more in the same place;
  and the write stops there. The next open found nothing like an erasure and cut the rest off, and an index that was kept and is behind did not hear of it: `Store::held` said "not erased". The text was gone all the time, and `Store::statement` said "erased".
  Now the open looks through the marks unless the bytes begin like another record, or like nothing. `an_erasure_that_is_half_said_again_is_said_again` tears the write in every way, with four kinds of damage and the edge of a sector in every place:

  | What is there after it | tried | lost it before | now |
  |---|---|---|---|
  | a first part of the new one, then the old one; or the file grew to its end | 29,824 | 2,496 | 0 |
  | sectors by themselves, new or old | 1,480 | 39 | 0 |
  | a sector that cannot be read right, torn in itself | 1,424 | 960 | 0 |
  | sectors of zeros, where old bytes had been | 1,880 | 1,632 | 1,196 |

  The simulator makes the first two. The third is a real disk that tears within a sector. The store's answer is asked by `store_half_said`.

  **A stated limit: zeros at the beginning.** Sectors of zeros over bytes that were synced, at the beginning of the place where an open was saying an erasure again: 1,196 of 1,880 such stops still lose the erasure to a kept index that is behind. Zeros there look like a commit of which nothing
  arrived, as after many power cuts, and a look then would read all statements at each such open. The simulator makes no such thing, and no file system we know does; a device may: an SSD that lost its mapping of a block in a power cut can give zeros for it. Not tested on a real one.

  **What the look costs.** The open reads every segment of the statements from the first to the end, each record whole with its text and its checksum, whatever the index covers. 1,000,000 statements, everything in the system's cache, three runs in turn, one open of the log, with 60 bytes behind its end
  (at other times a whole first record was there, and then 38dc5c9b read as much):

  | What a kill left | 38dc5c9b | 6ac1a57d |
  |---|---|---|
  | nothing | 0.6 to 4.1 ms | 0.9 to 6.1 ms |
  | the first part of a statement | 0.6 to 1.0 ms | 0.6 to 1.2 ms |
  | the first part of an erasure, texts of 10 bytes, 130 MB in all | 0.6 to 0.8 ms | **171 to 195 ms** |
  | the same, texts of 1,003 bytes, 1.1 GB in all | 0.7 to 1.0 ms | **373 to 386 ms** |

  So "under 50 ms after a kill" has this exception, once, in the open after a kill or a power cut in the middle of writing an erasure. Not in the cache it is the time to read all statements from the disk.
- Told once and by nobody again: `Opening::used_reserve`, if the open that used the reserve is killed.

**Rule 8: a test that counts has a floor, and fails without its damage.** For the log's tests the power cuts and kills were switched off in the simulator, then the failing syncs and the full disk, then the wrong bits, lost files and overwritten bytes, each in all
tests at once: every test that counts such cases fails now, at its floor or inside the case. Before, these passed or printed only a number, for they counted how often a loop ran:
- of cuts and kills: `log_aside::a_cut_at_every_moment`, the four `log_powercut::cuts`, `log_faults::a_power_cut_while_a_refused_change_is_taken_back`, `log_basic::a_disk_the_piece_filled`,
  `log_lost::one_of_the_two_logs_is_gone`, `a_new_segment_cut_short`, `log_reader::a_reader_at_every_moment`, `log_tidying::an_erasure_cut_short_while_two_files_are_there`, `log_sim::power_cuts_on_the_simulator`;
- of wrong bits and lost bytes: `log_faults::a_wrong_bit_on_the_disk`, `anything_in_the_files`, `log_holes::a_fact_in_a_hole_can_be_changed`, `log_erased::a_wrong_bit_and_what_is_erased`,
  `log_confirmed::every_stretch_of_the_last_segment`, `log_tidying::a_wrong_bit_at_every_step`, `log_sim::flipped_bits_on_the_simulator`.

None had tried nothing: each met its cases, by hundreds. They count now how many disks are others than without the cut or the damage (`log_common::Others`). Two were thin: `an_old_erasure_is_not_done_again` and `an_erasure_done_again_spares_what_is_sound` met their case once
in 88 lengths, and meet it 10 times in 440 now.

## What the mends of the log's open cost (2026-12-30)

**Syncs of one open of the log**, counted by the file layer, with the index / without (`log_opens::the_syncs_of_an_open` fails above the last column):

| | 90a25589 | with the word before the cut | now |
|---|---|---|---|
| nothing to mend | 2 / 4 | 2 / 4 | 2 / 4 |
| a torn end, the log's word is up to date | 3 / 4 | 5 / 7 | 4 / 6 |
| a torn end, the word is behind, as after most kills | 5 / 6 | 6 / 8 | 5 / 7 |

The store adds one for the note `not-told` where something is cut off (read, not counted).

**Memory of a walk from the beginning**, which an index that is made again takes: an erased statement is held until the record of its erasure comes. 1,000,000 statements, the most over what there was before, by a counting allocator:

| | 90a25589 | now |
|---|---|---|
| none erased, or 100,000 erased soon after they came | 3.3 MB | 3.3 to 3.5 MB |
| 100,000 erased, all at the end | 3.3 MB | 13.6 MB |

**So a phone that erases a tenth of a store at once, and then has to make its index again, needs some 10 MB more than its cache and what it needed before**: with the cache of 8 MB more than the 16 MB of the box, which is measured on an ordinary open.
The table doubles at 114,688 erased statements that wait: with 125,000 it was 25.5 MB. `log_memory` holds it under 120 bytes for each, and at next to nothing once the records came. The walk itself is as fast as before where nothing is erased (three runs in turn: 218 to 227 ms before,
208 to 228 after), and some 10% slower with a tenth erased (235 to 258, and 254 to 277).
The smaller entry costs no time: four runs in turn of the commit before it (04930e4d8) and with it (0fd452e04), on the simulated disk: none erased 204 to 214 ms and 204 to 215, a tenth erased soon after 249 to 272 and 228 to 272, at the end 272 to 315 and 277 to 314.

## How an open of the log decides, on one page (2026-12-30)

For somebody who has not seen it. The code is `Chain::open` and `Chain::is_place` in `src/log/chain.rs`; the reasons are in the head of `src/log/mod.rs`.

**The files.** Two logs, each a row of numbered segments: the statements (`log-00000001` ..) and this device's own facts (`own-00000001` ..). A commit is some records and an *end record*, and is synced before anybody is told. The index is a cache made from the logs; it knows *its place*: up to
where it has read each of them. Three small files help: `newest-log` and `newest-own` (the last segment's number), `confirmed` (how far each log is confirmed, in three places), `own-first` (where the facts begin now, after a tidying).

**The question of every open:** what lies at the end of the last segment, was it confirmed and then damaged, or was it never finished? The first is a loss and has to be told; the second is what every power cut leaves, and is cut off.

1. **Is the last segment there?** It is the highest number that a file, a `newest` note or `confirmed` names. If one of them names it and it is gone, the loss is told and the log goes on in a new segment. If only the index names it, that is told once, and the log goes on in the segment before.
2. **Up to where is it known to be confirmed?** The highest of: what `confirmed` says, the index's place, and what a later sound record proves (an end record names the beginning of its commit, a fact the place of its older value). If no word in `confirmed` is sound, all of the file counts. Before that line **nothing is cut off**, however damaged; it is told
   as a hole or a record, by whoever reads the log from there.
3. **Is that line behind the end of the file?** Then the file has lost its end. That is told, and the log goes on in a new segment, whose header says for ever where the one before it ended.
4. **What is behind the last whole commit and behind that line** was never confirmed. The bytes are told as `cut`, the commit before them is written and synced once more, `confirmed` says so, and only then they are cut off. If they look like an erasure or like the word of a tidying, they stay until that has been said again.
5. **A segment without a header and without a whole commit** is a ruin: all of it stays, and the log goes on in a new one. Not if the index has all of the file.

**Does the index fit?** (`is_place`, for each log.) Yes, if its place is the end of the header or a sound end record ends there. No, if a sound record goes over it or ends there without being an end record; if it is behind the end of the file; if it is inside a segment that was tidied. Else nothing sound can be read before it, and the answer is yes. The answer must not
change by what an open writes or cuts: an open can be stopped, and the next one would take the other way. If the index does not fit it is made again from the logs, and the names of lost facts are taken over from the old one first.

**What an open does not tell.** With an index that fits, nothing that is damaged before its place: a reader of such a record gets "damaged", and `check` finds it.

**A correction.** "Behind a loss the log goes on in a new segment, so no place is ever used twice" is true where the last file is shorter than what is known of it, and where a note or `confirmed` names a segment that is gone. It is not true where a whole last file is gone that only the index knew: then the next segment gets the old number. The index is made again there, and where syncs are not kept
none is believed that the store was not closed with. By reading.

## The log: what is behind the hash

Sizes are guesses by reading, none of it is built, where nothing else is said.

| What | Why | Size |
|---|---|---|
| A log that ends inside a tidied segment: its header says where the tidying ended, so a place behind that is not old | the index is made again at every open until the log goes on in a new segment | the header has the number already, no new format; not estimated |
| No tidying where names of new files are not kept, unless the host asks for it (**decided**) | a tidying can lose old data there | small in the log; the other way, that an open gives up the old file when it has seen the new one, 40 to 80 lines, for each erasure would have to write over both |
| `own-first` names a segment that is not there, and files before it are: begin with those | facts that are on the disk are called lost | about 10 lines, no format |
| `own-first` says where to the facts were moved | it is the one word that hides a later loss | a third number: a new format of that note |
| The index keeps a word of what is in its last commit: a checksum over the checksums of that commit's heads | an index of another copy of the store, whose place is a commit's end by chance, is believed | 30 to 40 lines and 400 to 700 bytes in the log, and the index's side |
| Damage at the index's place is told once, by a word in `not-told` before the cut | no open tells it now | not estimated |
| Tell that the newest word in `confirmed` is damaged, also if an older one is sound | the last commit damaged together with that word is cut off without a loss being told, if no index has it | not estimated |
| `confirmed` is written before an open writes over the place where it says an erasure again | sectors of zeros there forget the erasure for an index that is behind | some hundred bytes, 1 or 2 syncs in that open alone |
| A whole last file is gone that only the index knew: go on in a new segment there too | see the correction above | not estimated |
| Sixteen bytes of a keyed hash for each erased statement that a walk has to remember | a walk holds 13.6 MB at 100,000 of them (measured) | not estimated |
| List the folder once, in place of trying 65,536 names, where the facts and their note are lost | 0.2 s on a disk (measured) | not estimated; a host that cannot list pays as now |
| One number that counts the mends an open makes without a word | "1 after a power cut is normal, a number at every open is not" | not estimated |
| Six hash maps of the store and the log are one kind of map | room under the limit of 1 MB | about 1.7 KB less |
| `log_hurt_again` asks which things are missing, and not only whether a loss is told | it is wide there | tests alone |

## The log's plants on the merged head: begun and stopped, not a result (2026-12-30, 15:58 UTC)

`tests/log_breakages.py` has 156 plants (sha256 bf74fe6b..1653). **Unfinished: they were stopped on request.** On d897662d, whose `src` is that of b42591d8, plain:
- `words`: the sound code passes in 393 s. Of 72, 9 were planted and tried to the end, and 9 were found. Two more were planted and stopped in the middle. 61 were not begun.
- `open`: none of 84 was begun.
- With `SHIFT=1`: none that part B knows of.

So what is known of these plants is from earlier heads and part of them only: an early look at `words`, plain, on 75893a1d found 55 of the 55 that it tried. The nine that were added to `open` today, for (a), (b), (c), (f), (g) and the ruin, never ran through the script; the tests of those mends were seen to fail without them by hand.
To do it: `python3 tests/log_breakages.py --group words --only none`, then the slices with the word that it prints; the same for `open`, and both with `SHIFT=1`.

Also not done: the size in a program that unwinds, with all mends in.
