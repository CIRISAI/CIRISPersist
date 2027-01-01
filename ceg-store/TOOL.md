# `ceg-store`: how to look into a store

A store is a folder with a log and an index. There is no `sqlite3` for it; this tool takes its place. **It never changes a store**, also not a
damaged one: what an open would mend it mends in memory only, and says so.

`ceg-store help` lists every form of every command, the rules for files under `bytes/` and for files of an older log, and the exit codes. This
page has what the help does not say: how to read what `check` prints, and what to do then.

    cargo build --release --features check     # in ceg-store/; without the feature the binary says that it has no tool in it
    target/release/ceg-store check /path/to/the/store

## Before anything else

1. **Stop the program that has the store.** The tool refuses a store that is held (exit 2).
2. **Copy the whole folder**, and work on the copy. Every open of a store mends what it can, and what it mends is gone as evidence.
3. **Do not delete `index`, `not-told`, `facts-indexed` or `facts-lost` from the only copy.** They can be all that has the names of lost facts. The last two are in two files each, the second with `-2`; the store writes the one again that is missing.
4. **Never carry an index file from one folder to another.** It can be believed though it is wrong (`PROOF.md`, "What is not shown").

## The four commands

| command | what for |
|---|---|
| `check STORE` | **Begin here.** Reads everything against its checksums and compares the index with the log. Prints no text, no value and no key of a fact |
| `list STORE` | What is in it: segments, counts, then the statements. `--facts SPACE` and `--pieces` for the rest. The keys of facts are printed |
| `show STORE ..` | One statement, row, key, fact or piece. **It prints the text of a statement.** Of a fact only the length, unless `--print-the-secret-value` |
| `export STORE` | Every statement, a line of JSON each. **It has all texts in hex.** The last line has `"end":true` and the counts: without it the export is not whole. Notes go to stderr |

`list`, `show` and `export` read the log. What only the index still has they do not show.

## Exit codes

| | 0 | 1 | 2 |
|---|---|---|---|
| `check` | nothing is damaged now. **Read the last line all the same**: something may have been lost before | something is damaged, or a record is of a kind that a newer program wrote | could not look |
| `show` | shown | not held, or damaged | could not look |
| `export` | all that is held is in it | a statement is damaged, or a place cannot be read, or a log is lost whole. What is left is in it | could not look |
| `list` | shown | a log is lost whole; what is left is shown | could not look |

2 also stands for a wrong word on the command line, for a folder without a store, and for a log that a newer program wrote.

## What `check` prints

First the counts: both logs, their newest segments, how far each is confirmed, what is kept for a full disk, the large pieces, and what of the index was
compared. The tool does not have the Kernel's rule, so names, keys and rooms are compared in part only, and it says which. Then the notes, then the
damage, then **one last line**:

| last line | what it means |
|---|---|
| `what was checked is sound` | all is well |
| `what was checked is sound. But .. lost before, see above` | exit 0. Nothing is damaged now, but the store has said earlier that something was lost for good. The note above says what |
| `what was checked is sound. The index was not checked` | its format is another one than this tool knows |
| `NOT SOUND: N faults` | exit 1. There is a line for each |

### A line of damage

    DAMAGED log-00000001 at 1504, 424 bytes: nothing can be read here. What was here was damaged or erased, and a store wrote over it
      sound before it: statement 1, first held 1; behind it: statement 3, first held 1

- **The file.** `log-…` are signed statements, which others may have too. `own-…` are this device's own facts, which nobody else has. `index` is a cache.
  `bytes/…` is a large piece. The small files are notes: see the table.
- **The place** in it, and how long it is.
- **What is wrong**: the tables below.
- **What stands sound next to it.** Numbers count in order of arrival, and `first held` is the time that the program gave. Between the two is what is
  missing: ask others for statements of that time. Of facts it says only how many statements had come by then.

`NOT KNOWN` instead of `DAMAGED`: the record is sound, and a newer program wrote it. Use a newer tool; nothing is lost.

### Damage in a log

| what it says | what it means | what to do |
|---|---|---|
| `the text of statement N, ID` | its number and ids are sound, its text is not | get the statement ID again from others and put it again |
| `statement ID does not match its checksum` | the same, as the log's own reader says it | the same |
| `the value of a fact in space N` | the key is known, the value is lost | the program has to make that fact again. `list --facts N` shows which one is damaged |
| `a fact in space N was overwritten here because something newer came for its key, and that is lost` | the newest value, or a deletion, is lost; the older one was wiped as it should be | as above. It may have been deleted |
| `no record can be read here. A store that reads this writes over it` | even the head is gone, so nobody knows what it was. It can be the mere end of a commit, by which nothing is lost | copy the folder before the next open: it writes over these bytes. Then ask others for what lies between the two neighbours |
| `nothing can be read here. What was here was damaged or erased, and a store wrote over it` | the same, and an open has been there since | the same; the bytes are gone |
| `no record, only zeros, and no store says that it wrote them: what was here is lost` | zeros where a record was. **Not always the disk:** an open also writes zeros over what is left of a last commit whose end was lost. Then the line behind it is the lost end | the same |
| `bytes that are missing or do not match their checksum`, at the end of a file | the log has lost its end: so many bytes were confirmed and are not there | the same. `statements_lost` or `facts_lost` is said by every open from then on |
| `the file is missing` | a whole segment is gone | look for it in a backup, and bring it back into a copy only. Else ask others from the neighbour before it to the one behind it |
| `one of the two copies of its header` | nothing is lost, the other copy is read | nothing now; the disk has begun to fail |
| `both copies of its header` | the records are read all the same if the other files say the salt | copy the folder; use `export` |
| `the mark that says whether the body is overwritten is damaged` | nobody can say whether this was erased, so its text is not served | a statement: put it again, unless it was to be erased. At the end of a commit nothing is lost |
| `statement N is erased, and a part of its text is still there` | an erasure was cut short | open the store with its program and check again |
| `what was kept of the erased statement N`, `the list of places in the erasure of row ID`, `the place in the erasure of number N, ..` | the statement is erased; a part of what was noted about it is lost | nothing to get back |
| `the end of a commit that had another number of records`, `a statement whose number is not after the one before it` | the records are sound and do not fit together. No damage of a disk was seen to do this | keep the folder and report it |
| `.. is lost whole, and a store refuses to open. The rest is checked` | one of the two logs is gone | `export` first. Then look for its files. Only then may the program say `begin_lost_anew`; read its text in `src/log/mod.rs`, for no earlier erasure is known afterwards |

### Damage elsewhere

| file | what it says | what to do |
|---|---|---|
| `index` | anything | see "The index" |
| `bytes/…` | `a block of a piece`, `a piece whose file is missing` | get the piece again by its hash |
| `bytes/…` | `no record names it, ..` | records of facts are lost, or somebody put the file there. Do not remove it: it may be the only copy |
| `newest-log`, `newest-own`, `log-first`, `own-first`, `tidying` | a note is lost | the open writes it again. What it named may be lost with it, and then it is said |
| `confirmed` | `every word of how far ..`, `no sound word of how far ..` | nobody knows how far that log went. It may have lost its end |
| `log-…-b` | `log-… is there too, and an open leaves both` | somebody copied files into the store. In the one that does not count no erasure reaches the text |
| any | `found by an open, see the note on not-told: ..` | an open found it and has mended it since. It is told until the program changes something or closes the store |

### The index

It is made from the log, so what is wrong in it alone costs a rebuild and the proofs, and no statement. **But it can know facts that the log has lost.** So:

1. Is there damage in an `own-…` file, or a note that `only its index still names` facts? Then **keep it**. Let the program open the store: it takes the
   names from the index before it makes a new one.
2. Else, on a copy: delete the file `index` and let the program open the store. It is made again from the log.
   What comes back: every statement, row, name, key and own fact that the log has.
   **What does not: all proofs of statements.** They are in the index alone, not in the log of own facts either, and the store does not make them. So it is
   with every index that is made again, also by the store itself: after damage, or for a new version of the rule. The program has to verify those
   statements anew and set their proofs again (`Store::set_proof`). That costs time and no statement. `list STORE` says how many there are (`proofs: N`).
3. `it covers more than this log has: the log lost its end`. True if the log was hurt. **It is not true if the index is an older one or another
   copy's**: then the log has lost nothing. Were files mixed? Then step 2.
4. `number N has another place, statement, row than in the log`: the index is another copy's, or it is wrong. Until it is deleted the store can say that a
   statement is not there which is there, and an erasure can count 0 and leave the text. Step 2, before anything is erased.

## The notes

Lines that begin with `note:` are no damage, and `check` can still end with 0.

- `the store was not closed` and `needs recovery ..`: the usual state after a kill or a power cut. Under it is what the next open would do. `cut N bytes off`
  is a commit that was never confirmed. **Damage to the last commits can look the same** if the word that they were confirmed is lost too, and the note says
  so: if the store was closed in order and something is to be cut, take it for damage.
- `this store has said that statements were lost`, or `facts were lost`: past and for good. No tool takes that back.
- `.. facts that only its index still names`: keep that index.
- `.. was lost and begun anew`: the old files are set aside, and an erasure does not reach the text in them. `show --aside FILE` says what is in one, without
  text. Who has judged them has the program call `Store::remove_aside`.
- `not-told holds what an open of this store found`: the program has not yet gone on after an open that found damage.
- `has not two sound copies`, `torn words`: as a power cut leaves them. The next open or commit writes them again.
- `there is no lock file`: nobody can be kept out while the tool looks. Usual for a copy.

## For example

*"Is this store all right?"* `check`. Exit 0 and `what was checked is sound`: yes, but for what it says it did not check: signatures, and whether an id is the
hash of its bytes.

*"A statement is missing."* `show STORE ID`. `not held`, and `check` tells of a place that cannot be read: it may have been there. No such place: this log
never had it, or it lost its end without a word that is left.

*"Was this really erased?"* `show STORE ID`. `erased, .. kept of what the rule read from it`: the text is gone from this file. `erased, but its text is still in the
file`: not yet; open the store with its program. Files that are set aside, copies and backups are not reached by an erasure.

*"Save what can be saved."* Copy the folder. `export` the copy into a file, look at the last line, then see the first table.

## After the first tag: words that can be better

None of these gives a wrong exit code.

- `check`: print the ids of the statements that only the index still has. Today only `Store::losses` names them, and `show` says "not held".
- `check`: a damaged record that was the mere end of a commit: say that nothing is lost by it.
- `check`: a hole of zeros behind the last sound commit: say that an open of the store writes such zeros.
- `check`: an index that does not fit is not always the log's fault: "it covers more than this log has: the log lost its end" is false for an index of another time.
- Notes: where the bytes that would be cut hold a whole statement, say so.
- Notes: say when the next open would say an erasure again, and that on a full disk it stays as it is.
- `check`: count what lies there, not what would be there after the next open, where an erasure would be said again.
- `list --facts`: say that a place in this log cannot be read, as `list` does.
- A report in JSON for programs, of one shape with the store's own news.
- Getting content out of files that are set aside: the owner's question, for nobody can say what in them was erased since.

## What the tests of the tool do not reach

`tests/tool_*.rs`, and `tests/tool_breakages.py`, which breaks the tool on purpose and asks that a test sees it. Not in them:

- a kill of the program behind a flush that made the index's file shorter, and a power cut behind a sync that failed;
- a full disk: the tool writes to memory only, so it shows what an open with room would do;
- two losses, one after the other, with a stopped open between them: seen by hand in `store_two_losses`, not kept;
- a store of a real node. None was ever used.

## What ran last, and what was cut off (2026-12-30)

Stopped by the owner's word. `src`, the Cargo files, `tests/store_common` and `tests/tool_*` are the same in all commits named here but `128a0f09d`.

| what | on | how far |
|---|---|---|
| the 109 breakages of `tool_breakages.py`, plain | `48979285e` | done: 109 planted, 109 found, 0 that did not fit, 0 not run |
| the same with `SHIFT=1` | `b3cda8d0d` | **UNFINISHED: 45 of 109 were tried, and all 45 were found.** The other 64 were not run |
| all of `tool_*` and `check_*`, plain | `b42591d82` | done: 78 passed, 0 failed, 2 ignored |
| the same under `SHIFT` 0 to 15 | `128a0f09d` | done, 78, 0 and 2 each. **Not run by this part on `b42591d82`**, whose `src` is another |
| the search after opens that failed, `FULL=1` | `128a0f09d` | done, no wrong scene. **Not begun on `b42591d82`** |

To go on, in `ceg-store/`:

    SHIFT=1 python3 tests/tool_breakages.py /a/new/folder        # some 30 to 40 minutes on 4 cores, and it begins at the first
    FULL=1 cargo test --test tool_failed_opens -- --include-ignored --nocapture
