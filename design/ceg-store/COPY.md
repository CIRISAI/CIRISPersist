# A copy of a running store

For whoever runs a node. The task is CIRISPersist#1389. The code is `ceg-store/src/store/copied.rs` and `copy_check.rs`, `src/store/ceg/backup.rs` and
`src/engine/backup_doors.rs`; the tests are `ceg-store/tests/store_copied.rs` and `tests/store_copy.rs`.

## In short

- `Engine::copy_store(folder)` copies the store while the node runs. The copy has the state of one moment.
- `Engine::check_store_copy(folder)` reads all of a copy and names what is wrong. It changes nothing there. **Run it where the copy lies before it is used**: a start does not see bytes that went wrong.
- To put it back: stop the node, move its store away, put the copy in its place, look at it there, start the node. The news say from then on that the store came from a copy, **and are not well until the host says that it has judged that**
  (`Engine::copy_was_judged()`).
- **A store that was put back has fallen back behind what it said to others.** Let it fetch from its peers before it signs: the rule is under "What the host hears".
- **No erasure reaches a copy.** What was erased in the store afterwards is in the copy still. So let copies go in time.
- **Keep a copy as you keep the store.** Where the node has a software key, the key to its private content lies in it in plain.

## This is the copy for servers, and not a way to hand over data on a phone

A host that wants to give a person their data from a phone, or to move them to another device, **uses none of the doors on this page**:

- The look at a copy holds an index of the whole store in memory, some 500 MB for 200,000 statements. A phone does not have that to spare, and a copy that nobody looked at is none to rely on.
- A copy needs as much room again as the store.
- It is the whole device: its private content with the key to it, where that is a software key, and what was erased since. Who hands it on hands on all of that, and a second device that starts on it is the same device twice.

## Making one

```rust
async fn copy_store(&self, to: impl Into<PathBuf>) -> Result<Option<StoreCopy>, Error>;
struct StoreCopy { made, statements: Option<u64>, records: Option<u64>, files, bytes, left_out: Vec<String> }
```

`to` is a folder that is not there, or that has no file in it. It must not lie in the store's own folder. `None` is the answer of SQLite and Postgres, which are copied as before.

**Do not copy the store's folder with other programs while the node runs.** The files would be of different moments. With the node stopped any program can copy it, but nothing says then whether that copy is whole.

| Step | Who waits |
|---|---|
| the blobs, the logs and the index, while the node goes on; then again what was written to them meanwhile, until little is left; all of that is made safe | nobody. Tidying of the logs waits for the end of it |
| the index is flushed, and what was written since is copied, with the small notes of the store | **everybody who writes.** Who reads goes on |
| what went out of the store meanwhile goes out of the copy; the rest is made safe, each file is read back for its checksum, and the word is written that the copy is whole | nobody |

So the copy has everything that was confirmed when the second step had the store. How long writers wait does not depend on how large the store is, but on how much is written while it is copied.

It asks for as much room as the store takes and 16 MB more, **all of it before the first byte**, and gives an error where that is not there. After an error nothing of the copy is left, as far as its disk lets it go. The store itself goes on.

**One copy at a time.** A second call is refused while one is made. **A call that was cancelled goes on to its end**, and holds its place until then.

**Copy to a disk of this machine**, and take the copy elsewhere when it is done. A network folder that hangs holds the call for as long as it hangs: no other copy can be made, nothing is tidied, and if it is at the moment when writers are held, they wait too.

**On Windows** the crate's own tests run on real files, and there a blob and segments of the logs are removed while they are copied. Not tried there: the node itself with a copy, and a copy while another program (a virus scanner, a backup) has files of the
store open.

**After a kill or a power cut the folder stays there, and nobody tells of it.** It is no copy, and no node starts on it. But the software key can lie in it in plain, and so can what was erased since. So look for it and delete it.

**Into a folder that was there** the files get the rights that new files get for the user of the node, and the folder keeps its own. So close it to others first.

**What is not in it:** the file of the lock; the room that the store holds back for itself; blobs that were not finished; and files in the store's folder that are none of the store's. Those are named in `left_out`.

**How long it takes**, on a store of 478 MB with 200,000 statements and 100 blobs of 1 MB (110 files), while one thread wrote all the time and one read. Machines of GitHub's, ext4, the copy on the same volume, three rounds each:

| | all | writers were held | a write waited at the most | a read at the most | memory of the process |
|---|---|---|---|---|---|
| the store's files in the system's memory | 1.1 s | 2 to 3 ms | 53 to 59 ms | 4 to 34 ms | 18 MB |
| the files dropped from memory first | 2.2 to 2.4 s | 2 to 3 ms | 57 to 60 ms | 52 to 53 ms | 18 MB |
| the same, and the disk held to 100 MB/s for reading and for writing | 6.3 to 6.6 s | 3 to 75 ms | 165 to 167 ms | 98 to 102 ms | 19 MB |

**A write waits longer than writers are held**, for its own sync stands behind those of the copy. So the copy syncs after every 8 MB, and not all at its end.

The look at it took 4.3 to 4.5 s and 490 to 510 MB, the first start 6 to 7 ms. **A copy onto another disk was not measured**: no machine at hand had two.

## A folder is a copy only with the file `copied`

It is written last, when everything else is safe. It is text: when the copy was made, how many statements and records, how many files and bytes, and each file with its length and its checksum, with a checksum over all of it. All of that is in it twice.
The checksum of a file is a CRC-32 over its bytes in the reverse order, MiB by MiB: records and notes end with their own CRC-32, and a plain one over them is the same whatever is in them.

A copy that was cut off, by a kill, a power cut or a full disk, has no such file, or has the file `copying` alone. **No node starts on it**: the error says that the copy was never finished. Delete the folder and make another one.

## Looking at one

```rust
async fn check_store_copy(folder: impl Into<PathBuf>) -> Result<StoreCopyChecked, Error>;   // no engine needed
struct StoreCopyChecked { copy: StoreCopy, statements, records, blobs, wrong: Vec<WrongInCopy> }
```

It looks whether every file is there as `copied` says, by its length and its checksum, reads every statement, record and blob, and compares the index with the logs. `wrong` is empty if all is well. Otherwise it has each thing by its name: a file, a statement by its id, a
blob by its hash, a record by its kind. No text and no key of a record is in its words, and `to_string` gives words that can go into a log.

- **Do it for each copy when it has come to where it is kept, and again where it lies before a node starts on it**: bytes that went wrong on the way or on that disk, and a file of another copy, are found here. The start compares only the
  lengths, for the checksums need all of it read.
- It reads the whole copy and holds an index of it in memory: 5 to 8 seconds and some 500 MB for the store above. So not on a phone.
- Nothing in the folder is changed. Nobody else may have it open.
- Damage that the store had already is in the copy too, and is named. Such a copy can be put back, and is then as damaged as the store was.
- It is for copies alone. A store, or a copy that was put back, is refused.

## Putting one back

1. Stop the node.
2. Move the store's folder away, and do not delete it yet. **Never copy into the old folder**: the files of two stores would be mixed. The start finds that and refuses.
3. Put the copy in its place, with the store's name. Make a copy of the copy, if it is the only one: from its first start on it is a store and changes.
4. Give it to the user that the node runs as.
5. **Look at it once more where it lies now** (`check_store_copy`). If `wrong` is not empty take another copy, if there is one.
6. Start the node, and keep to the rule below until it has fetched. Read `store_news()`.
7. Fetch from the peers, judge what is missing, and say so: `Engine::copy_was_judged()`.

The first start compares the files with the list, writes down that the store came from a copy, and takes `copied` away. Files of blobs that no record names are removed, unless records are lost. If it is killed in the middle the next start goes on with it.

**The files are compared whenever `copied` is there.** A copy that was put over a store, or over the store that came from that same copy, is refused, and nothing in the folder is changed. Where the disk does not keep its word about syncs, a power cut can
bring `copied` back after the store went on. Then the start refuses that store too, for nothing tells the two apart, and the error says so: either a copy was put over this store, or the disk brought `copied` back after a power cut. What to do then:

1. Keep a copy of the whole folder first, made with the tools of the system.
2. Was a copy put over the store? Then the folder is a mixture of two. Put the store's folder back that was moved away, or another copy into an empty place.
3. Only if nobody did that: take the file `copied` away, and no other, and start the node. **On a folder that is a mixture this opens the mixture**, and nothing says later that it is one.

**A file is missing or has another length:** the start is refused, and the error has the file's name. Take another copy. Who has no other one and wants what there is takes the file `copied` away by hand: then the folder is a store that lost a file. It opens,
the news name what is damaged, and nothing says that it came from a copy.

### What the host hears

`News::from_a_copy: Option<FromACopy>` with `made`, `put_back` and `judged`, at every start from then on, for good. Until it is judged each start also sends `Signal::PutBackFromACopy` and writes one warning with both times into the log; once it is judged the log has an information in its place, and no signal comes. After a second copy it is the later one, and not judged. **`News::is_well()` is false until the host
has called `Engine::copy_was_judged()`**, once. Persist never calls it: only the host can know.

The state is an older one. What a host has to judge:

- Statements that were **erased** since are there again. So are those that were withdrawn or taken down, until the peers offer the withdrawals once more.
- **Keys that this device had deleted** are there again.
- What was written since is not there. What peers have comes back from them; this device's own records (tasks, an agent's notes that had gone nowhere, settings) do not.
- **Never run two nodes from one store and its copy.** Both would be the same device, and both would sign.

**What may be missing, and was already said to others:**

| What | What goes wrong if this node goes on without it |
|---|---|
| a halt | it works on though it was halted |
| seats that it took or gave up, and who sits in a group | it acts for a seat that is another's now, or leaves one out |
| revocations, of keys and of grants | it trusts a key, or lets somebody in, whom it had shut out |
| erasures, withdrawals and takedowns | it serves again what it had said was gone |
| the numbers of room keys | it gives out a second key under a number that the others know already |
| the heads of streams and of logs | it signs a second, other entry at a place where it had signed one: to everybody else that is a fork |

**The rule: let the node fetch from its peers first. Until it has,**

- mint no room key,
- sign no head of a stream or of a log,
- change no seat,
- take no "there is no halt" as true.

**Then say that it is judged** (`Engine::copy_was_judged()`). Persist holds none of this back by itself. What no peer has nobody can give back: where a stream or a room had no other member that was reached, begin a new one.

## What an operator has to keep beside a copy

| What | Is it in the copy? |
|---|---|
| The key that opens this device's private content (the content master), where the node has a **software** key | **Yes, in plain.** Who has the copy can read the private content in it |
| The same, where **hardware** keeps it | No. The copy can be opened on that machine only. On another one what is sealed stays closed |
| The node's signing key | No. Keep it as you do today. Without it the node is another device, and the store's own content is not its own |
| The kept state of encrypted rooms (`Engine::open_mls_state`) | No. It is a file of its own at a path that the host names, sealed with a key that comes from the content master. **Leave the newest one in its place** when a copy of the store is put back; an older one would use keys again that were used already |
| The settings of the host, and what it keeps outside the store's folder | No |

Encrypt the place where copies lie, and let nobody else read it. A folder that `copy_store` makes has the permissions of the store's folder; one that was there keeps its own.

## Erasure

What a person had erased, what was withdrawn or taken down, and keys that were deleted **before** the copy was begun are in none of its files. What goes while it is made is not in it either, if it went before writers were held.

What goes **afterwards** stays in the copy. The store cannot know where its copies are, and no door of Persist can change that. So whoever keeps copies needs a date at which each of them is deleted, and has to say to the people concerned how long that is. If an old copy is put back, erase again what was erased since.

## A store of SQLite

A node that moved from SQLite has the old file beside the store's folder. It is not in a copy.

## Python

Persist has no Python calls for this. The calls are Rust's (`Engine::copy_store`, `Engine::check_store_copy`, `Engine::copy_was_judged`), and a host that has a wheel of its own wraps them there.

## Can a host notice an older state by itself? No

Each of the two logs ends somewhere, in a segment and at an offset. A host could keep the last pair elsewhere and compare, if the pair only grew. **It does not, so there is no `Engine::store_position()`.** (`ceg-store/tests/log_position.rs`)

It grows through all work, kills, power cuts where syncs are kept, failures of the disk, tidying, an index that is made again, and where one log is lost and begun anew while something still says how far it went. It goes back, though the files are the newest there are:

1. The commit that was confirmed last is damaged, and so is the one place in the file `confirmed` that says it, and the index is gone. The commit is cut off then as one that was never confirmed.
2. A log is lost together with everything that says how far it went: `newest-*`, `confirmed`, `tidying` and the index.
3. All files are lost, or the address is that of another folder.
4. The disk does not keep its word about syncs, and the power goes.

And where it has grown it proves nothing: an older state that is worked on soon passes the number that was kept. `News::from_a_copy` says it for copies made with `copy_store`. For a folder that somebody copied by other means, or a snapshot of a whole machine, nothing does.
