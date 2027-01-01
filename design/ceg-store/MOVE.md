# A store of an older release moves over by itself

Until 63.x Persist kept everything in SQLite. Since 64.0.0 there is one store of our own, and **a store of SQLite is moved into it at the first start**. Nobody has to call anything.
This page is for whoever runs a node or builds a host. How the move works inside, and what was tested against it, is in [step4/MOVE.md](step4/MOVE.md).

## What happens at the first start

A host goes on giving the address it gave before, `sqlite:///data/x.db`. It stands for the store at this path now:

1. The file is brought to the last form that SQLite's stores had, as every start of an older release did.
2. A new store is made in the folder **`x.db.ceg`** beside the file, and everything is copied into it: the signed statements, this device's own records, the bytes.
3. Every line is compared, both ways.
4. The old file gets a mark. **From here on the new store is the one in use**, and an older release refuses the file and says why.
5. The engine opens the new store, and the host goes on as always.

If the process ends at any point, or the power goes, the next start goes on from there. Before the mark the old store is as it was.

**The old file keeps its content until the next start.** That one reads all of the new store first, and then takes out of the old file what was moved, and writes over it. The small file that is left stays beside the folder; it is what tells an older release
that the store is gone. Two things end this earlier or later:

- **Something is erased before the next start that is in the old file too**: then that file is emptied first, and the erasure is done after it. So nobody is told that something is gone that is not. The first erasure after the move can take longer for that, once.
- **The new store is not whole when the next start looks**: then it takes the statements and bytes that it has lost out of the old file again, and the file stays as it is. Only an erasure still empties it. The host is told (below).

## What a host sees

| | |
|---|---|
| The address | `sqlite:///data/x.db` and `ceg:///data/x.db.ceg` are the same store |
| How far the move is | `store::moving::under_way()` from another thread, for the open waits for it. `None`: none runs |
| The log | the beginning and the end with the seconds, and by name and count every table that was not carried over, with the reason |
| What is in the old file | `Engine::store_news()`, `old_file`: `Empty`, `Whole` (until the next start), or `Holds` with a sentence: the file could not be emptied, or the new store was not whole |
| Damaged rows | `store_news()`, `left_at_move`: their tables and keys, at each start until somebody offers the statement again |

**Two engines in one process** on one address are one open store, and it is moved once. A second process is refused as long as the first has the store open. SQLite allowed that; the new store does not.

## What is carried over

The statements with the order in which they came and the cursors of their feed; the keys this device made; the bytes of files; what a device notes of peers, purges, halts and seals; and what an agent and its host keep that is no signed statement: tasks, thoughts, tickets, the chat's
correlations, deferrals, secrets, the audit chain with its tree, certificates, revoked tokens, traces that are kept on the device only, and the graph.

Not carried over, because nobody reads it any more or it is made again:

- what was worked out from traces, and locks between processes
- tables of forms before 62, which no release since writes
- of an agent, as it said itself: errors of earlier runs, its first conversations' record, correlations that are no chat, its measurements (`metric_*`) with their sums, and the second copy of its audit entries in the graph

What is not Persist's stays in the file, and nothing touches it: a table that a host made there by itself.

**The files of `Engine::open_mls_state`** hold the keys of rooms and calls. Each goes into the store when it is opened the first time by its path, and is emptied at once.

**PostgreSQL is not moved.** An address of it is refused, with the last release that reads it (63.11.0).

## When it refuses

The old store is as it was then, and the engine does not open. `Error::NotMoved` has the sentence.

| it says | what to do |
|---|---|
| `it needs N bytes beside the old file, and M are free` | make room, and start again |
| `another process has the old store open, or is moving it` | end that process |
| `a store persist did not create` | the path names somebody else's file. If it says that an agent from before 2.9 made it, the agent puts it aside and begins anew |
| `too much of the old store is damaged, or cannot be read by this version` | a few damaged rows are left out by themselves, and named. This is more: three rows and one in a hundred of a table. Keep a copy of the file and tell us. `CIRIS_PERSIST_MOVE=without-damaged` goes on without them |
| `the new store answers .. otherwise about ..` | a mistake of ours. Tell us the sentence; it has no text of anybody in it. The next start does not try again, until another version is there or `CIRIS_PERSIST_MOVE=again` is set |
| `.. whose names are made with this device's content master, and it cannot be had` | the key store of the device does not answer. Start again when it does |
| `it cannot be said which store is in use` | an old file was put back beside a store that is in use, or the folder is gone and the file says that it was moved. Look which of the two is the right one, and take the other away |

## For whoever runs a node

- **Before the update:** look how much is free. The move needs about as much as the store is long, and 64 MB. Whoever wants to keep the old state copies the file while the node is stopped; no later erasure reaches that copy.
- `cargo run --example look_before_move -- /data/x.db` says what a move would meet, by counts, and writes nothing. It may run beside the node.
- `store::moving::over::rehearse` does all of a move but the mark, and leaves nothing of it. Nobody else can use the store meanwhile.
- **There is no way back after the mark.** An older release cannot read the new store.
