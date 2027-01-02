# The store of CIRISPersist 64: for whoever builds on it

From 64.0.0 Persist keeps everything in one store of its own. There is no SQLite and no Postgres behind it, and Persist has no
Python: a host is a Rust program that holds an `Engine`, and a wheel that wants the store wraps that engine itself.

This page says what a host has to know. Each part names the page or the call that has the rest.

| You want to | Read |
|---|---|
| know what happens to the store of an older release | [MOVE.md](MOVE.md) |
| replace a place where your code names SQLite or Postgres | [HOSTS.md](HOSTS.md) |
| copy a running store on a server, or start a node on a copy | [COPY.md](COPY.md) |
| use the calls that were made for Edge | [EDGE_DOORS.md](EDGE_DOORS.md) |
| look into a store's files without a node | [`ceg-store/TOOL.md`](../../ceg-store/TOOL.md) |
| know how the store is built and what was proved of it | [STEP2.md](STEP2.md), [DESIGN.md](DESIGN.md) |

## One folder, one program

- **The address.** `sqlite:///data/x.db` is what hosts give today, and it goes on working: the store is the folder `data/x.db.ceg`
  beside the old file. `ceg:///data/x.db.ceg` names the folder itself, and `ceg::memory:` keeps nothing. A Postgres address is
  refused, and the error names 63.11.0, the last release that had it.
- **One program has a store at a time.** A second one is refused with `Locked` and changes nothing, also when it only wants to read.
  What looked into SQLite's file beside a running node asks the node now. The file `lock` in the folder is the store's: leave it alone.
- **Nothing in the folder is written by hand.** Each record has a checksum, and a changed one reads as damage.

## The first start after the upgrade

The open of the engine moves an older store over by itself: it copies, asks both stores the same questions, compares every record, and
only then changes over. It returns when that is done, so **a node does not serve meanwhile**. Ask from another thread how far it is:
`store::moving::under_way()` gives the step (`At`) with how much is done of how much.

- Cut off, it begins the comparison anew at the next start. Nothing is lost by that, in either store.
- The old file keeps its name. Its content stays until the start after the move found the new store whole, and is emptied then.
- If it refuses, the open gives the reason (`Refused`) and nothing was changed. Whoever runs the node can say how to go on with the
  variable `CIRIS_PERSIST_MOVE`: `without-damaged` (leave out rows that are damaged in the old store), `again` (try again where this
  version found a difference before), or both with a comma.
- An agent from before 2.9 made a store that does not move. The error says so in these words: `an agent from before 2.9 made it`.

## While the node runs: what the store tells you

- **`Engine::store_news()`** at the start and after an error: what was lost or found damaged, whether the store still takes writes,
  what waits for room on the disk, what the move left out. `News::is_well()` is the short answer. Each field says in its own words what
  the host does about it, and which call ends the state (`remove_files_set_aside`, `index_try_again`, `put_genesis_bundle`,
  `evidence_of_missing_keys`, `everything_lost`).
- **`Engine::store_signals()`** is the same as messages, for a host that wants to be told at once.
- **`Engine::store_space()`** is cheap and can be asked every few seconds: how much the store takes on the disk.
- **Lists of an agent's records** (tasks, thoughts, tickets) say how many damaged records a page left out (`left_out`) and whether the
  list may lack something for another reason (`may_lack`). Other lists give an error on a damaged record.

A loss is never silent and never told as "not there": what the store cannot read is an error that says so, and what it knows to be
lost is in the news at every start until a host has judged it.

## A copy of the store

For servers. `Engine::copy_store(folder)` copies the store to a folder of the same machine while the node runs, and
`Engine::check_store_copy(folder)` reads a copy through and names what is wrong with it. Do not copy the store's folder with
another program while the node runs: its files would be of different moments.

- A node that starts on a copy says so: `News::is_well()` is false and `Signal::PutBackFromACopy` comes at each open, until the
  host has judged it with `Engine::copy_was_judged()`. Such a node has fallen back behind what it told others: let it fetch from
  its peers before it signs.
- No erasure reaches a copy, and a copy holds the node's private content with the key to it where that is a software key. Keep
  it as you keep the store, and let it go in time.
- It is not the way to hand a person their data on a phone: checking a copy takes some 500 MB of memory for 200,000 statements.

[COPY.md](COPY.md) has the steps in their order, what a copy costs and what the host hears.

## Deleting a node's data

The old file may still hold the old content, so the order matters: engine closed, then the old file with its `-wal` and `-shm`, then
the folder. In another order a reset that is cut off can leave an old store that the next start moves over again. A call that does
all of it, `store::wipe(address)`, comes with 64.0.0.

The stores for the keys of encrypted rooms lie at paths of their own and are deleted by their own call.

## Phones

- **iPhone.** Keep the store in the app's own folder, not in a shared one: a program that holds a lock in a shared folder while it is
  suspended is ended by the system. If an iPhone refuses the lock, the store opens all the same and logs a warning.
- **Android.** Nothing to set.

## What is gone since 63

- Postgres, and SQLite as a store. SQLite's code stays in the package only to read an old file for the move.
- All of Persist's Python. The names an agent calls are in the Server's wheel.
- `BackendDispatch::Sqlite` and `BackendDispatch::Postgres`: [HOSTS.md](HOSTS.md) has what takes the place of each use.
- Agents up to 3.1.6 call names that are gone: 64.0.0 must not be installed under them.
