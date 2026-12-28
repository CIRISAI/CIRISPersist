# Today's Persist beside the CEG store

Measured for CIRISPersist#1389 on 2026-12-28, both on one virtual machine: 4 processors of an Intel Xeon at 2.3 GHz,
15 GB of memory, a virtual disk (`/dev/vda`; what is under it is not known) with ext4 mounted `nobarrier`, Linux 6.18,
Rust 1.97.0.

- **Today's Persist**: 63.6.2, commit ff89e531, SQLite 3.45.1 of the system, features `sqlite` and `host`, no Postgres.
- **The new store**: `ceg-store/step1` at 366a4d3d.

1,000,000 rows of 4,500 bytes each, made up here. Today's are signed statements by 300 keys that `today.rs` makes, and
the engine reads them as proven. The new store's are those of `proof_million.rs`: the same length and the same shape
of names and keys, but not the same bytes.

| | today's Persist | the new store |
|---|---|---|
| open after a close, cache dropped | 38.9 ms | 9.6 ms |
| open after a kill, cache kept | 32.8 ms | 13.4 ms |
| open after a kill, cache dropped | **52.4 ms** | 71.9 ms |
| most memory at the open | 21 to 27 MB | 4.7 MB closed, 13.3 MB killed |
| most memory after 20,000 reads | 320 to 343 MB, about 40 of it allocated | 14.2 MB |
| on the disk | 6,568 MB | 5,766 MB (log and index) |
| puts a second, as shipped, 1 thread / 4 | 219 / 178, **not on the disk** when they return | 1,350 / 965, on the disk |
| puts a second, on the disk, 1 thread / 4 | 155 / 178 with `synchronous = FULL` | as above |
| half of the puts within, 1 thread | 0.53 ms as shipped, 0.74 ms with FULL | 0.42 ms |
| puts a second through the door, which verifies | 199 / 496 | has none |
| reads a second by row id, 1 thread / 4 | 20,576 / 62,130 | 94,719 / 134,660 |
| added to a binary built for size | 13,968,256 bytes; the SQLite backend alone 2,210,552 | 892,048 bytes |

Opens are the middle of five, each in a process of its own. Speeds are the middle of three runs. MB is 1,000,000 bytes
for the disk and 1,024 KB for memory.

## How

- `today fill <folder>` makes the store with the store's own function for a row, 50,000 to a transaction and not
  synced. With 1,000 to a transaction and a cache of 2 GB it came to 650,000 rows in 23 minutes, and was stopped there.
  The new store took 58 s for all of them, 1,000 to a batch, while another build ran.
- `opens.sh <folder>`: the time from the call of `Engine::with_signer` until the first row is read. The cache is
  dropped (`sync`, `drop_caches`) and memory read (`VmHWM`, set back before the open) as `proof_million.rs` does.
  "Killed" is SIGKILL in the first two seconds of putting rows. When the process ends after 63 puts without a close,
  as the new store is tested, it is 33.8 ms with the cache kept and 42.7 ms with it dropped.
- For the new store: `proof_million.rs`, with 63 rows not in the index after a kill. It takes the time of the open
  alone; `opens-new.sh` reads a row too, which mostly adds less than 1 ms (twice about 20 ms, once 30).
- `today speed` and `new speed`: 8,000 puts of one row and 100,000 reads of random rows, on the store of a million.
  400 puts through the door. The first of the three runs read from a cold cache: 11,260 and 14,829 a second.
- `size/`: `cargo build --profile small` with the profile of `ceg-store/Cargo.toml`, less an empty program.
  `with_engine` opens the engine, puts a statement through its door and reads the row. `with_backend` only keeps it and
  gives it back. Both use the system's SQLite library, as Persist ships on a desktop. With SQLite inside
  (`--features bundled`) they add 15,034,408 and 3,276,584 bytes. Neither has Postgres or the feature `host`. A build
  takes about 6 minutes. The new store's number is of `proof_size.rs`.

## What to know when comparing

- **The two are not the same thing.** Persist's engine also verifies, and answers what the rows mean. The new store
  keeps bytes. The SQLite backend alone is the nearer relative.
- **A put is not on the disk when it returns.** Persist sets WAL and `synchronous = NORMAL`: 4,000 puts made 383 syncs,
  and with FULL 4,383. A power cut can take the last rows; a killed process loses none (both are read, not tested here).
- **One put in a hundred takes 150 to 190 ms.** We take it for the checkpoint of the WAL, which was not looked into.
  So puts a second are far fewer than the middle wait suggests, and FULL costs little beside it.
- **An open does more than open SQLite.** It opens the file once to look for a store of the first edition, and closing
  that connection writes the WAL into the file. Then come the writer, four readers, the migrations' check, three
  backfills, `PRAGMA optimize` and the baked genesis. The backend alone takes 28.5 ms after a close, cache dropped.
- **It does not grow with the rows**: 20,000 rows open in 40.4 ms, cache dropped.
- **Dropping the engine does not empty the WAL.** The readers close last and cannot write. The next open does it: 72 s,
  once, for the 1.5 GB that the fill had left. The WAL is about 4 MB in ordinary work.
- **Memory** is mostly pages of the mapped file, which the system can take back. The defaults are a cache of 32 MB and
  a map of up to 1 GB for each of five connections.

What was not measured: a power cut, a phone, Postgres.
