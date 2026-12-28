# Two stores side by side

The test is `tests/beside.rs`; its first comment says what each part does. This file says how to run it, what
is compared, what is not, and what the planted differences showed.

## Run it

```
# short: one world, a few planted differences, the kept cases
cargo test --features sqlite,test-anchor --test beside

# the full run, 1,000,000 steps. Optimised, or it takes about three times as long.
CARGO_PROFILE_DEV_OPT_LEVEL=2 CARGO_PROFILE_DEV_DEBUG=0 cargo test --features sqlite,test-anchor \
  --test beside the_long_run -- --ignored --nocapture

# another store: its address, and nothing else
BESIDE_B='ceg://{}/store' ...
```

| variable | what it says | unless said |
|---|---|---|
| `BESIDE_A`, `BESIDE_B` | the two addresses; `{}` is a new folder for each store | `sqlite::memory:`, `sqlite:///{}/store.db` |
| `BESIDE_SEED`, `BESIDE_STEPS` | the world, and how long it is | 1, 600 (the long run 1,000,000) |
| `BESIDE_WORLD`, `BESIDE_JOBS` | long run: steps of a world, worlds at a time | 1,000, half the cores |
| `BESIDE_TELL` | print counts and times by read, by step and by the door's answer | |
| `BESIDE_PLANT` | a planted difference around side B, by name | none |
| `BESIDE_ONLY` | `every_planted_difference_is_found`: only names with one of these words | all |
| `BESIDE_CASE` | the file `a_case` runs | |
| `BESIDE_OUT`, `BESIDE_SHORTEN_SECS` | where a found case is written, how long to shorten it | the temporary folder, 300 |
| `BESIDE_ALL_EVERY` | read everything after so many steps, and at the end | 2,500 |
| `BESIDE_POOL` | keep Persist's thread pool instead of its single-thread profile | |

## What a run does

One seed makes a world: people, devices, nodes, rooms, messages with blind words, small files, edits,
withdrawals, grants, duties, consents, takedowns, purges, rotations, refusals. One statement in ten is kept
back, so a row that names it comes first. A step is given to both stores at the same instant, through one of three doors:
`ask::admit::admit`, `ingest::put_statement`, `Engine::put_edition2_statement`. Now and then a store is
closed and opened, or its process is killed and the store opened by a new one (a store in memory stays, and
gets a new engine).

After each step the test compares the step's own answer, then about 25 reads: those the step can have
changed, five more of the store and, every second step, one reading above it. At a world's end it reads
everything about everything (of `held_reason`, one row in four). With that a run makes about 42 reads a step
of each side.

A `mark` step keeps the generation and the place in the feed. Its answer is the whole feed since the last
mark.

## What is not compared as it stands

Both are in `reads::HIDDEN`, with the reason. Both are random by right.

1. `Generation::token`. Compared instead: whether it moved since a mark, whether it is the same when asked
   twice, and `seq` as a number.
2. The address of a sealed envelope (the words of a `self` or `family` row are sealed under a random key), in
   `PurgeTombstone::record_ref` and so in `PurgeExecution::selection_digest`. Compared instead: the rows the
   envelope is of, and that the digest is the one its tombstones give.

## What the test does not reach

- Bytes: `BlobStorage`, chunked files, receipts of custody. Small files here carry their bytes in their row.
- Private rooms (room keys, voice rosters), MLS rows, epoch key grants, the accord and its halt, traces,
  builds and file trees.
- `fold_held_page` was empty in every run on SQLite, so the read `held_rows` compared two empty lists.
- A power cut. A kill of the process leaves what the system has already taken.
- The engine's own doors hold their backend themselves, so a planted difference does not touch them.

## The planted differences

Each sits in a wrapper around side B (`planted.rs`), which hands on every function of the trait that SQLite
has. With nothing planted the wrapper makes no difference. Worlds of 1,000 steps from seed 4; optimised build.
The last column is the same difference in about one answer of sixteen.

| planted | found after (steps) | by | one answer in 16: found after |
|---|---|---|---|
| `drop:edition2_statements_about` | 1 | about | 15 |
| `drop:edition2_rows_authored_in_family` | 1 | authored_in_family | 3 |
| `drop:edition2_rows_of_key` | 1 | of_key | 3 |
| `drop:edition2_rows_open_of_key` | 1 | open_of_key | 3 |
| `drop:edition2_rows_addressed_to` | 159 | addressed_to | 651 |
| `drop:edition2_rows_of_family` | 1 | family | 13 |
| `drop:edition2_subs_of_family` | 5 | subs_of_family | 64 |
| `drop:edition2_rows_at_address` | 19 | at_address | 557 |
| `drop:edition2_rows_where` | 1 | where_sub | 3 |
| `drop:edition2_voices` | 1 | voices | 18 |
| `drop:edition2_first_held_each` | 1 | first_held_each | 13 |
| `drop:edition2_rows_naming` | 7 | naming | 12 |
| `drop:edition2_objects` | 1 | objects | (one list in a world) |
| `drop:edition2_statements_since` | 9 | the step's own answer | 95 |
| `drop:edition2_statement_ids_since` | 12 | statement_ids_since | 17 |
| `drop:purge_tombstones_of` | 16 | purge_executions_since | 89 |
| `drop:list_purge_executions_since` | 16 | purge_executions_since | 66 |
| `drop:edition2_statement` | 1 | statement | 26 |
| `drop:edition2_first_held_us` | 1 | first_held | 28 |
| `drop:purge_tombstoned` | 10 | tombstoned | 1,000 |
| `drop:purge_execution` | 138 | purge_execution | 186 |
| `drop:purge_row_stub` | 10 | row_stub | 65 |
| `drop:lookup_public_key` | 49 | public_key | 643 |
| `drop:edition2_row_heads` | 1 | heads | 10 |
| `drop:edition2_changed_since` | 10 | changed_since | 50 |
| `swap:edition2_statements_about` | 12 | about | 15 |
| `swap:edition2_rows_authored_in_family` | 12 | authored_in_family | 13 |
| `swap:edition2_rows_of_key` | 7 | of_key | 7 |
| `swap:edition2_rows_open_of_key` | 7 | open_of_key | 7 |
| `swap:edition2_rows_addressed_to` | 162 | addressed_to | 651 |
| `swap:edition2_rows_of_family` | 1 | family | 13 |
| `swap:edition2_subs_of_family` | 5 | subs_of_family | 204 |
| `swap:edition2_rows_at_address` | 314 | at_address | 5,922 |
| `swap:edition2_rows_where` | 5 | where_signer | 7 |
| `swap:edition2_voices` | 39 | voices | 276 |
| `swap:edition2_first_held_each` | 39 | first_held_each | 157 |
| `swap:edition2_rows_naming` | 12 | naming | 13 |
| `swap:edition2_objects` | 1 | objects | (one list in a world) |
| `swap:edition2_statements_since` | 9 | the step's own answer | 95 |
| `swap:edition2_statement_ids_since` | 12 | statement_ids_since | 17 |
| `swap:purge_tombstones_of` | 138 | purge_execution | 28,390 |
| `swap:list_purge_executions_since` | 66 | purge_executions_since | 66 |
| `late:edition2_rows_of_key` | 3 | of_key | 7 |
| `late:edition2_rows_open_of_key` | 19 | open_of_key | 41 |
| `late:edition2_subs_of_family` | 12 | subs_of_family | 468 |
| `late:edition2_statements_since` | 12 | statements_since | 95 |
| `late:edition2_statement_ids_since` | 13 | statement_ids_since | 17 |
| `late:edition2_rows_addressed_to` | 165 | addressed_to | 1,902 |
| `lose-voice` | 39 | generation | 161 |
| `leave-in-family` | 10 | family | 89 |
| `leave-by-sub` | 10 | where_sub | 89 |
| `still-generation` | 1 | generation | 7 |
| `lose-receipts` | 97 | generation | 1,985 |
