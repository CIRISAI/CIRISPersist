# Take out the store's functions that nothing calls

First line of step 5 of #1389.

The two traits of the store, `FederationDirectory` and `BlobStorage`, have 351 functions. This takes out **126 that have no caller** in
Persist, CIRISEdge, the Server's line `next/0.7.10` or CIRISAgent, from SQLite and from Postgres, with the SQL and the helpers that
only they used. Nothing that a node does changes.

| | functions |
|---|---|
| go | 126 |
| stay for now, called by CIRISServer `main` | 6 |
| stay, since a document of this repository names them | 37 |
| stay for another reason (a caller, the store itself, tests of other parts, the doors for Edge) | 182 |

## How it was counted

- Every function of the two traits was searched by name in Persist (also the Python doors, `src/ask`, the engine, tests, benches,
  examples), in Edge (`main`, v47.10.1, `release/47.11.0`), in Server (`main`, `next/0.7.10`) and in the agent's `main`.
  The 126 were searched on Server's `test/0711-cand` (2c366ca9) too: one comment names one of them, no code calls any.
  The Edge lead searched Edge's fork (`store-doors` b26cd737, `main` 4b9d46e1) for the same names: no hit.
- `design/ceg-store/step5/UNCALLED.md` has every function with its callers and the reason why it goes or stays. The counter is beside
  it (`uncalled.py`).
- 37 stay: a document of this repository names them; the table says where.
- The compiler has the last word: a function that something in Persist still called would be an error of the build.

## What else changes

- `read_plan.rs` and `sweep_plan.rs` go: only functions that go used them.
- Two labels of the read counters go with their reads: `attestations_binding_content_with_placements` and
  `list_live_consent_grants_for`.
- The check I288 (a delete of stream chunk rows clears the counters) had two deletes to look at, and both are gone. It runs over a
  planted pair first now: a function that deletes the chunk rows and the counters, which must pass, and one that deletes the chunk rows
  alone, which must be found.
- **No table and no migration is touched.** `UNCALLED.md` lists the tables that no statement names any more.

## Tested

On one machine (Linux, 4 cores), with `CIRIS_PERSIST_CHECK_KEPT_SETS=1`, in a build folder of its own. Nothing ran in the CI.

On the code of this pull request:

- **SQLite, the whole suite** (`sqlite test-anchor`): 2,585 of 2,585 pass.
- **clippy** `--all-targets -D warnings` with all features is clean, and so is each commit by itself.
- **Gates of the repository that ran green:** `gen_directory_double --check`, `earlier_form_doors`, `one_threshold`, `one_consent`,
  `one_standing`, `evidence_pointers`, `evidence_tsv`, `doc_version_refs`, `pyi_surface`, `ci_feature_matrix`, `mutants_scopes_check`,
  `wheel_features`, `ast_gates.sh`, `weaver_check.sh`, `cargo fmt --check`.

These ran on the code of 86cf23a8 (branch `ceg-store/s5-uncalled`), which has six functions fewer (the six above); they are run again on this code, and the numbers come as a comment:

- **Postgres 16, a real server** (`postgres,sqlite --lib`): 1,283 of 1,284 pass, and the same number on `v63.9.0`. The one (`i1950`) wants
  the role `ciris` as owner, which the server did not have; with that role it passes.
- **The files the CI runs with `test-anchor` on Postgres**: 410 of 412 pass. Two met their time limit
  (`the_owner_read_uses_the_author_index_on_postgres` and the Postgres case of `key_walk_needed`). Both pass without a limit, and
  both need more than their limit on this machine on `v63.9.0` too.
- **clippy** `--all-targets -D warnings` is clean in every feature set of the CI's matrix and in the mobile, iOS and wheel sets. The two
  `pyo3-sqlite` checks and `wire_format_fixtures` with no feature pass.
- **CIRISEdge** `release/47.11.0` (f7012902) builds against it, with all its targets.
- **The count can fail.** Without `fold_held`, which Persist calls, Persist does not build. Without `list_announced_peers`, which only the
  Server calls, the Server's build names it as missing.

Between the first removals and the commit "two checks and the read counters follow" two tests are red (I288 and I551): they look at what
was just taken out. That commit puts them right.

## Only read, or not tested

- The agent was searched, not run against this.
- The Server does not build on Persist 63.9.0 yet, with or without this change: its branch `test/0711-cand` (2c366ca) stops at the same two
  places on both (`src/rooms/flags.rs:244`, `src/ceremony_seat.rs:106`). No function that goes is among the errors, but a build that
  stops there does not prove the rest.
- The public types that are left without a use were looked for in Edge and Server by name.
- Not run: the macOS, Windows, Android, iOS and wasm jobs, the Python tests, and the CI's test legs with the other features (they were
  linted, not run).

## Found on the way, not ours

- With no feature at all the library's tests do not compile, on `v63.9.0` too (`src/ask/refusal_facts.rs:116`, 118, 120). The CI does not
  build that.

## In numbers

| | |
|---|---|
| functions out | 126 |
| lines out, without `design/` | 13,836 |
| of them in `src/store/sqlite.rs` | 4,634 |
| of them in `src/store/postgres.rs` | 4,734 |

The library as the wheel ships it (release, the wheel's features, Linux x86-64): 42,944,904 bytes on `v63.9.0`, 41,322,816 on 86cf23a8,
which has six functions fewer.

A crate that implements one of the two traits itself has to drop its versions of these functions. Edge, Server and the agent have none.
