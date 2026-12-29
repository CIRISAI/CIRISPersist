# Counting what real rooms hold: a page for the owner

CIRISPersist#1389. Step 3 keeps rooms ready in memory and needs to know how large real rooms are. Step 4 moves a store and needs to know what is in its tables. For each there is a small
program. You run them on your own machine. They send nothing anywhere.

## The two commands

In a checkout of the branch that has the program. Both read SQLite stores only, no Postgres and no `ceg://` folder.

**1. The rooms** (`examples/count_rooms.rs`), beside the running node or with the node stopped:

```sh
cargo run --release --features sqlite --example count_rooms -- /path/to/store.db
```

It prints: statements, rows and bytes of the store; rows by family; for each of the 20 largest rooms its rows, bytes, membership rows and the most of them on one day, removals, resignations,
writers, reports, ballots and takedowns; for all other rooms the median and the highest of each. Rooms are called 1, 2, 3.

**Who sits in a room, how many keys they have and in how many rooms a person sits** is worked out and not stored. For that Persist has to open a store, and then it writes into it. So the program makes a copy of its own and asks that. Name a folder that **is not there yet**, on the same machine, with as
much room as the store has:

```sh
cargo run --release --features sqlite --example count_rooms -- /path/to/store.db --copy-in /path/to/a/new/folder
```

It makes the folder so that only you can read it, copies the store into it with SQLite's own backup, which is safe beside a running node, and deletes the folder at the end, also after an error. **If you stop the program yourself, or the machine stops, the folder stays: delete it.** It holds everything the store holds.

If you want a copy for something else, this makes one, also beside a running node. `cp` does not: a file that is copied while the node writes is no store.

```sh
sqlite3 /path/to/store.db ".backup '/path/to/copy.db'"
```

**2. The tables** (`examples/look_before_move.rs`, on the branch `ceg-store/s4-move`): names of tables and numbers. Its own page is `step4/MOVE.md`.

## What the first program does to the folder

| | the file | beside it |
|---|---|---|
| node stopped, no `-wal` file or an empty one | not written | nothing is made |
| node running | not written, and its `-wal` neither | SQLite marks a reader in the `-shm` file that is there |

With `--copy-in` it is the same. There is no way to tell the program to write into the store you name, so no word can be given by mistake. A folder that is there already is refused.

Tested on a made store (`tests/count_rooms.rs`): the numbers; both lines of the table, with `--copy-in` beside a store in use; that the copy is deleted, also after an error; that a folder which is there is refused; and that no id, no key, no word of a message is printed.

**Not tested:** a node that writes at the very moment of the copy, a disk that fills up while it is made, macOS, Windows, and a real store.

## What must never be pasted anywhere

- **The store, the copy, or any part of them**, also not as a file in a message.
- **The output of either program into the issue, a pull request, a commit or a test.** It has no name, id or text in it, but it is still about a real node: how many people sit in your largest room, how many reports there were. Give it to the lead session alone, which passes on only what the design needs: a median, a highest number, a share.
- **The path** in your command, where it has your name in it.
- An error message, before you have read it: SQLite can name the file in it.

You can leave out any line you do not want to give.

## The whole output, on a store made by the test

One room of three people, seven messages, two reports, a removal in one voice, a duty seat. Nothing here is of a real node.

```text
THE STORE
statements 25, their bytes 113774, rows 21, rows that do not decode 0
rooms some row states 1, of these with the founding row held 1
rows that state two rooms 0
rows by family:
  7 chat:*
  7 key:record
  2 content_class:{class}
  2 identity:occurrence
  1 group:roster
  1 membership:{stage}
  1 self:delegates_to

PERSONS WHO SIT IN A ROOM
persons 3
rooms of one person: median 1, highest 1
keys (devices) of one person: median 1, highest 1
rooms that cannot be concluded here (they wait for a row, or are damaged): 0

ROOM 1
rows: 12
bytes: 56820
bytes of membership rows: 17116
membership rows: 2
most membership rows stated on one day: 2
keys its membership rows are about: 2
removals: 1
resignations: 0
writers of content: 2
content rows of the one who wrote most: 5
reports: 2
most reports on one item: 2
ballots on reports: 0
takedowns: 0
members now: 3
keys of all members now: 3
rows by family:
  7 chat:*
  2 content_class:{class}
  1 group:roster
  1 membership:{stage}
  1 self:delegates_to

THE 0 OTHER ROOMS
```
