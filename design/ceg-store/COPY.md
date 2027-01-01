# A copy of a running store

For whoever runs a node. The task is CIRISPersist#1389. The code is `ceg-store/src/store/copied.rs` and `copy_check.rs`, `src/store/ceg/backup.rs` and
`src/engine/backup_doors.rs`; the tests are `ceg-store/tests/store_copied.rs` and `tests/store_copy.rs`.

## In short

- `Engine::copy_store(folder)` copies the store while the node runs. The copy has the state of one moment.
- `Engine::check_store_copy(folder)` reads all of a copy and names what is wrong. It changes nothing there.
- To put it back: stop the node, move its store away, put the copy in its place, start the node. The news say from then on that the store came from a copy.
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
| the files of blobs, each written once and never changed | nobody. Only the removal of the one blob that is being copied |
| the logs, the notes, the index, and the blobs that are new since | **everybody who writes.** Who reads goes on |
| all of it is made safe on the disk, and the word is written that it is whole | nobody |

So the copy has everything that was confirmed when the second step began. Where the file system can share the blocks of two files (Btrfs, XFS, APFS) the second step should take no time worth a word; that was not measured.

It asks for as much room as the store takes and 16 MB more, and gives an error before it begins where that is not there. After an error nothing of the copy is left, as far as its disk lets it go. The store itself goes on.

**What is not in it:** the file of the lock; the room that the store holds back for itself; blobs that were not finished; and files in the store's folder that are none of the store's. Those are named in `left_out`.

**How long it takes**, on a store of 477 MB with 200,200 statements and 100 blobs of 1 MB (110 files), while one thread wrote and one read the whole time. A desktop with an NVMe disk, ext4 and encryption, other jobs beside it:

| | all | writers waited at the most | a read at the most | memory of the process |
|---|---|---|---|---|
| right after the store was written | 8.1 s | 3.2 s | 352 ms | 22 MB |
| the second and third time | 0.5 s | 173 ms and 151 ms | 2 ms and 16 ms | 22 MB |

On machines of GitHub's (NVMe, ext4), three rounds each:

| | all | writers were held | a writer waited at the most | a read at the most | memory |
|---|---|---|---|---|---|
| the same volume, one machine (six rounds) | 1.0 to 1.8 s | 114 to 117 ms | 114 to 118 ms | 0.4 to 5 ms | 18 MB |
| the same volume, another machine | 2.4 to 2.5 s | 109 to 121 ms | 252 to 297 ms | 4 to 147 ms | 19 MB |
| another volume of the same disk, that machine | 2.0 to 2.6 s | 107 to 113 ms | 196 to 250 ms | 0.4 to 106 ms | 18 MB |

The look at it took 3.2 to 3.7 s and 490 to 540 MB, the first start 2 to 7 ms. **A copy onto another disk was not measured**: no machine at hand had two.

**So writers are held as long as it takes to copy the logs and the index (here 377 MB).** A write can wait longer than that, for its own sync stands behind those of the copy. The first row of the first table shows what it is when the system still has the store itself to write.

## A folder is a copy only with the file `copied`

It is written last, when everything else is safe. It is text: when the copy was made, how many statements and records, how many files and bytes, and each file with its length, with a checksum. All of that is in it twice.

A copy that was cut off, by a kill, a power cut or a full disk, has no such file, or has the file `copying` alone. **No node starts on it**: the error says that the copy was never finished. Delete the folder and make another one.

## Looking at one

```rust
async fn check_store_copy(folder: impl Into<PathBuf>) -> Result<StoreCopyChecked, Error>;   // no engine needed
struct StoreCopyChecked { copy: StoreCopy, statements, records, blobs, wrong: Vec<WrongInCopy> }
```

It looks whether every file is there as `copied` says, reads every statement, record and blob, and compares the index with the logs. `wrong` is empty if all is well. Otherwise it has each thing by its name: a file, a statement by its id, a
blob by its hash, a record by its kind. No text is in it, and `to_string` gives words that can go into a log.

- **Do it for each copy, and best on the machine where the copy is kept**: bytes that go wrong on the way or on that disk are found here, and not by the start, which compares only the lengths.
- It reads the whole copy and holds an index of it in memory: 5 to 8 seconds and some 500 MB for the store above. So not on a phone.
- Nothing in the folder is changed. Nobody else may have it open.
- Damage that the store had already is in the copy too, and is named. Such a copy can be put back, and is then as damaged as the store was.
- It is for copies alone. A store, or a copy that was put back, is refused.

## Putting one back

1. Stop the node.
2. Move the store's folder away, and do not delete it yet. **Never copy into the old folder**: the files of two stores would be mixed. The start finds that and refuses.
3. Put the copy in its place, with the store's name. Make a copy of the copy, if it is the only one: from its first start on it is a store and changes.
4. Give it to the user that the node runs as.
5. Start the node, and read `store_news()`.

The first start compares the files with the list, writes down that the store came from a copy, and takes `copied` away. If it is killed in the middle the next start goes on with it.

**A file is missing or has another length:** the start is refused, and the error has the file's name. Take another copy. Who has no other one and wants what there is takes the file `copied` away by hand: then the folder is a store that lost a file. It opens,
the news name what is damaged, and nothing says that it came from a copy.

### What the host hears

`News::from_a_copy: Option<FromACopy>` with `made` and `put_back`, at every start from then on, for good. After a second copy it is the later one. `News::is_well()` does not go by it: nothing is broken. But the state is an older one, and a host has to judge what that means:

- Statements that were **erased** since are there again. So are those that were withdrawn or taken down, until the peers offer the withdrawals once more.
- **Keys that this device had deleted** are there again.
- What was written since is not there. What peers have comes back from them; this device's own records (tasks, an agent's notes that had gone nowhere, settings) do not.
- **Never run two nodes from one store and its copy.** Both would be the same device, and both would sign.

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

`copy_store(to)` answers `None`, and `check_store_copy(folder)` raises `NotImplementedError`. A build with Python has no CEG store: the two features cannot be built together yet.

## Can a host notice an older state by itself? No

Each of the two logs ends somewhere, in a segment and at an offset. A host could keep the last pair elsewhere and compare, if the pair only grew. **It does not, so there is no `Engine::store_position()`.** (`ceg-store/tests/log_position.rs`)

It grows through all work, kills, power cuts where syncs are kept, failures of the disk, tidying, an index that is made again, and where one log is lost and begun anew while something still says how far it went. It goes back, though the files are the newest there are:

1. The commit that was confirmed last is damaged, and so is the one place in the file `confirmed` that says it, and the index is gone. The commit is cut off then as one that was never confirmed.
2. A log is lost together with everything that says how far it went: `newest-*`, `confirmed`, `tidying` and the index.
3. All files are lost, or the address is that of another folder.
4. The disk does not keep its word about syncs, and the power goes.

And where it has grown it proves nothing: an older state that is worked on soon passes the number that was kept. `News::from_a_copy` says it for copies made with `copy_store`. For a folder that somebody copied by other means, or a snapshot of a whole machine, nothing does.
