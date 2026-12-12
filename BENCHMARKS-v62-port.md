# v62 benchmark port: before and after

What this is: the pre-v62 benchmarks, ported to the v62 line (base tag `v62.5.3`, `37a52c0f`), and
interleaved before/after runs on one CI runner. Branch `v62-bench-port`.
It sits beside `BENCHMARKS-pre-kernel.md` (branch `bench-pre-kernel`, persist v61.4.1, measured on a
local 32-thread box). Those numbers are NOT compared with anything here: a different machine.
Every before/after pair below was built and run in ONE job.

## Method

- `bench.yml`, `workflow_dispatch`, `mode=ab`: the before checkout (`before_ref`) and this one are
  built side by side (`cargo bench --no-run`, bench profile, thin LTO) on one `ubuntu-latest` runner
  (4 vCPU), then alternated round by round (odd rounds before first, even rounds after first). Each
  round runs every named bench once per side with criterion's default timing, `--output-format bencher`.
- `scripts/bench_ab.py` takes each round's ns/iter as that round's figure and prints min..max across
  rounds (median in brackets) per side, and `DISJOINT` only when the two ranges do not touch.
  `overlap` means no result, whatever the medians say.
- **Compare ratios inside a table, not across tables.** The same `after` figure moved 2.9 ms to 5.0 ms
  (`audience_read/may_receive_many/p_other_node/64`) between two jobs on two runners.
- Rounds are 3 to 5, so a range is the spread of 3 to 5 criterion estimates, not a confidence interval.
- Synthetic data only: keys are deterministic test keys, rows are built by the bench.

Reproduce: `gh workflow run bench.yml --ref v62-bench-port -f mode=ab -f before_ref=<ref> ...`
(inputs in `.github/workflows/bench.yml`: `benches`, `features`, `rounds`, `before_benches`,
`before_features`, `filter`, `before_filter`, `overlay`). `mode=smoke` runs each named bench once in
criterion's test mode.

## Ported

| bench | v62 source | same ids as before | what is the same, what is not |
|---|---|---|---|
| `ingest_pipeline` | `IngestPipeline::receive_and_persist` over the v62 row-form trace (`trace:complete:v1` statement + blob) | yes (`ingest_pipeline/{1,6,16,64}`) | Same call, same fresh in-memory backend per iteration, setup untimed. NOT the same work: v61 verified an inline bound-hybrid signature; v62 refuses that form (`earlier_form_object`) and admits a composite-signed row. The delta is code and wire together. |
| `owner_of` | `ask::accord_root::owner_of` | yes (`owner_of/{one_owner,no_owner}/N`) | `admission::owner_of` still exists and answers `Unsupported` (a stub "re-sourced on ask::*"). Same question, a different function, edition-2 `ownership:*` rows with both voices. Sizes 1k and 4k (16k and 64k persons are too slow to build here). |
| `audience_read` | `ask::audience::{may_receive_many, owned_nodes}` | new | The fixture of `tests/audience_cost.rs`, timed. Uses only API present from v62.3.0, so one file runs on every tag 62.3.0 to 62.5.3. |
| `attestation_read` | unchanged | | Already an in-bench A/B (`door_*`, `v62_*` against `v61_4_1_*`). Not re-run here. |
| the other 12 existing benches | unchanged files | | `mode=smoke` over all 17 targets passed on `v62.5.3` (run 48100881862, features `sqlite,secrets,cirislens_sequence,cirislens_occurrence,queue,encrypted-kv`; postgres not enabled). |

## Results

### v61.4.4 against v62.5.3 (run 48103335958, 3 rounds, loadavg 5.7 at the start of the rounds)

Benches that are byte-identical between the two tags are a check on the runner as much as on the
code; `ingest_pipeline` is the ported one.

| bench | before | after | after/before (medians) | ranges |
|---|---|---|---|---|
| canonicalize_python/large | 7.076 us..7.226 us (7.107 us) | 6.380 us..6.453 us (6.437 us) | 0.906x | DISJOINT (n=3/3) |
| canonicalize_python/small | 290.0 ns..295.0 ns (291.0 ns) | 284.0 ns..292.0 ns (287.0 ns) | 0.986x | overlap (n=3/3) |
| canonicalize_python/typical | 1.291 us..1.314 us (1.298 us) | 1.249 us..1.261 us (1.256 us) | 0.968x | DISJOINT (n=3/3) |
| decompose/1 | 241.0 ns..248.0 ns (243.0 ns) | 246.0 ns..256.0 ns (248.0 ns) | 1.02x | overlap (n=3/3) |
| decompose/16 | 6.575 us..6.711 us (6.709 us) | 6.569 us..6.967 us (6.657 us) | 0.992x | overlap (n=3/3) |
| decompose/6 | 2.147 us..2.206 us (2.171 us) | 2.147 us..2.231 us (2.164 us) | 0.997x | overlap (n=3/3) |
| decompose/64 | 30.337 us..30.387 us (30.355 us) | 29.854 us..31.409 us (30.427 us) | 1x | overlap (n=3/3) |
| dedup_key_per_row | 428.0 ns..459.0 ns (459.0 ns) | 424.0 ns..451.0 ns (442.0 ns) | 0.963x | overlap (n=3/3) |
| engine_cold_start/sqlite_open_and_migrate | 331.748 ms..333.237 ms (331.952 ms) | 33.529 ms..33.835 ms (33.609 ms) | 0.101x | DISJOINT (n=3/3) |
| ingest_pipeline/1 | 1.262 ms..1.303 ms (1.289 ms) | 2.106 ms..2.234 ms (2.120 ms) | 1.65x | DISJOINT (n=3/3) |
| ingest_pipeline/16 | 2.213 ms..2.253 ms (2.225 ms) | 2.432 ms..2.477 ms (2.447 ms) | 1.1x | DISJOINT (n=3/3) |
| ingest_pipeline/6 | 1.598 ms..1.612 ms (1.599 ms) | 2.231 ms..2.271 ms (2.257 ms) | 1.41x | DISJOINT (n=3/3) |
| ingest_pipeline/64 | 4.865 ms..5.086 ms (5.038 ms) | 3.413 ms..3.426 ms (3.422 ms) | 0.679x | DISJOINT (n=3/3) |
| projection_for/publish_sweep | 5.560 us..5.814 us (5.763 us) | 5.590 us..5.949 us (5.665 us) | 0.983x | overlap (n=3/3) |
| projection_for/self_live | 3.0 ns..3.0 ns (3.0 ns) | 3.0 ns..3.0 ns (3.0 ns) | 1x | overlap (n=3/3) |
| projection_for/unrecognized_scope | 3.0 ns..3.0 ns (3.0 ns) | 3.0 ns..3.0 ns (3.0 ns) | 1x | overlap (n=3/3) |
| sequence_contention_sqlite/next_sequence/1 | 342.353 us..359.982 us (343.026 us) | 358.994 us..373.403 us (373.299 us) | 1.09x | overlap (n=3/3) |
| sequence_contention_sqlite/next_sequence/2 | 379.205 us..401.245 us (391.566 us) | 412.590 us..432.466 us (428.399 us) | 1.09x | DISJOINT (n=3/3) |
| sequence_contention_sqlite/next_sequence/32 | 868.253 us..892.542 us (877.951 us) | 879.163 us..899.654 us (882.585 us) | 1.01x | overlap (n=3/3) |
| sequence_contention_sqlite/next_sequence/8 | 545.981 us..558.316 us (549.751 us) | 544.787 us..573.244 us (545.664 us) | 0.993x | overlap (n=3/3) |
| sign_1024_bytes | 20.513 us..20.536 us (20.535 us) | 20.491 us..20.519 us (20.500 us) | 0.998x | overlap (n=3/3) |
| sign_16384_bytes | 70.648 us..70.668 us (70.663 us) | 70.611 us..70.677 us (70.620 us) | 0.999x | overlap (n=3/3) |
| sign_256_bytes | 17.981 us..18.030 us (18.028 us) | 17.976 us..17.986 us (17.977 us) | 0.997x | overlap (n=3/3) |
| storage_floor/block_on_noop | 38.0 ns..58.0 ns (41.0 ns) | 38.0 ns..40.0 ns (39.0 ns) | 0.951x | overlap (n=3/3) |
| storage_floor/next_sequence_full | 7.490 us..7.576 us (7.554 us) | 7.566 us..7.688 us (7.594 us) | 1.01x | overlap (n=3/3) |
| storage_floor/raw_sqlite_write | 3.250 us..3.276 us (3.259 us) | 3.235 us..3.350 us (3.329 us) | 1.02x | overlap (n=3/3) |
| storage_floor/spawn_blocking_noop | 14.444 us..14.931 us (14.624 us) | 14.465 us..14.576 us (14.522 us) | 0.993x | overlap (n=3/3) |

Reading:
- `engine_cold_start/sqlite_open_and_migrate` 332 ms to 33.6 ms, disjoint. The bench file is identical
  on both tags. The migration chain went from 400 files to 18 (`V300__edition2_baseline.sql` onward).
  That is the cause, not a tuning.
- `ingest_pipeline` is slower per batch at 1 and 6 components (1.65x, 1.41x), 1.10x at 16, and faster
  at 64 (0.68x), all disjoint. The crossover is between 16 and 64 components. The wire changed too (see
  Ported), so this is not a speed-of-the-same-code number; why the curve is flatter is BELIEVED to be
  the per-batch composite verification replacing a per-component cost, not measured.
- `canonicalize_python/large` 0.91x and `/typical` 0.97x are disjoint but small, over three rounds, in
  a bench file that is identical on both tags; read them as noise or layout until repeated.
- Everything else (sign, dedup_key, decompose, projection_for, storage_floor, sequence_contention
  except `/2` at 1.09x): overlap or within a few percent. No regression and no gain shown.
- `projection_for/self_live` and `/unrecognized_scope` read 3 ns on both sides, which is below
  criterion's integer ns/iter resolution here. They cannot show #728's ~19% at this grain.

### Audience reads, three before-tags against v62.5.3 (the hot-path work of 62.3.1 to 62.5.3)

`may_receive_many` asks the first N of 64 `self` rows for a peer; `store_change_then_64` puts one new
person's key record, then asks 64 rows.

62.3.0 (the canonical-1 regression) against 62.5.3, run 48103343172, 5 rounds:

| bench | before | after | after/before (medians) | ranges |
|---|---|---|---|---|
| audience_read/may_receive_many/p_other_node/1 | 18.032 ms..18.957 ms (18.171 ms) | 59.801 us..61.146 us (60.644 us) | 0.00334x | DISJOINT (n=5/5) |
| audience_read/may_receive_many/p_other_node/16 | 288.668 ms..312.586 ms (298.162 ms) | 736.456 us..762.039 us (742.795 us) | 0.00249x | DISJOINT (n=5/5) |
| audience_read/may_receive_many/p_other_node/64 | 1.162 s..1.220 s (1.186 s) | 2.879 ms..2.979 ms (2.929 ms) | 0.00247x | DISJOINT (n=5/5) |
| audience_read/may_receive_many/stranger/1 | 20.300 ms..21.105 ms (20.399 ms) | 59.189 us..61.231 us (59.706 us) | 0.00293x | DISJOINT (n=5/5) |
| audience_read/may_receive_many/stranger/16 | 317.730 ms..337.198 ms (323.303 ms) | 723.282 us..751.831 us (726.490 us) | 0.00225x | DISJOINT (n=5/5) |
| audience_read/may_receive_many/stranger/64 | 1.279 s..1.382 s (1.317 s) | 2.884 ms..2.956 ms (2.952 ms) | 0.00224x | DISJOINT (n=5/5) |
| audience_read/owned_nodes/p | 18.724 ms..20.463 ms (18.920 ms) | 4.595 ms..4.898 ms (4.810 ms) | 0.254x | DISJOINT (n=5/5) |
| audience_read_write/store_change_then_64 | 1.185 s..1.273 s (1.224 s) | 9.868 ms..11.178 ms (10.766 ms) | 0.00879x | DISJOINT (n=5/5) |

62.5.0 against 62.5.3, run 48117292898, 5 rounds:

| bench | before | after | after/before (medians) | ranges |
|---|---|---|---|---|
| audience_read/may_receive_many/p_other_node/1 | 184.742 us..200.448 us (197.005 us) | 97.256 us..103.590 us (102.080 us) | 0.518x | DISJOINT (n=5/5) |
| audience_read/may_receive_many/p_other_node/16 | 2.753 ms..2.932 ms (2.897 ms) | 1.246 ms..1.302 ms (1.281 ms) | 0.442x | DISJOINT (n=5/5) |
| audience_read/may_receive_many/p_other_node/64 | 10.632 ms..11.406 ms (11.008 ms) | 4.806 ms..5.222 ms (5.018 ms) | 0.456x | DISJOINT (n=5/5) |
| audience_read/may_receive_many/stranger/1 | 192.966 us..203.008 us (197.688 us) | 98.458 us..101.490 us (99.980 us) | 0.506x | DISJOINT (n=5/5) |
| audience_read/may_receive_many/stranger/16 | 2.827 ms..2.885 ms (2.841 ms) | 1.243 ms..1.304 ms (1.267 ms) | 0.446x | DISJOINT (n=5/5) |
| audience_read/may_receive_many/stranger/64 | 10.950 ms..11.722 ms (11.208 ms) | 4.806 ms..5.102 ms (5.033 ms) | 0.449x | DISJOINT (n=5/5) |
| audience_read/owned_nodes/p | 24.251 ms..24.986 ms (24.470 ms) | 7.648 ms..7.892 ms (7.758 ms) | 0.317x | DISJOINT (n=5/5) |
| audience_read_write/store_change_then_64 | 40.014 ms..43.963 ms (42.139 ms) | 16.755 ms..18.108 ms (16.996 ms) | 0.403x | DISJOINT (n=5/5) |

62.5.2 against 62.5.3, run 48117299530, 5 rounds:

| bench | before | after | after/before (medians) | ranges |
|---|---|---|---|---|
| audience_read/may_receive_many/p_other_node/1 | 75.624 us..80.868 us (76.721 us) | 77.007 us..82.298 us (77.977 us) | 1.02x | overlap (n=5/5) |
| audience_read/may_receive_many/p_other_node/16 | 968.555 us..1.054 ms (988.410 us) | 969.950 us..1.017 ms (985.513 us) | 0.997x | overlap (n=5/5) |
| audience_read/may_receive_many/p_other_node/64 | 3.748 ms..3.968 ms (3.920 ms) | 3.830 ms..4.024 ms (3.895 ms) | 0.994x | overlap (n=5/5) |
| audience_read/may_receive_many/stranger/1 | 77.015 us..80.093 us (77.367 us) | 75.994 us..78.354 us (77.316 us) | 0.999x | overlap (n=5/5) |
| audience_read/may_receive_many/stranger/16 | 965.553 us..1.030 ms (994.632 us) | 963.549 us..995.929 us (979.302 us) | 0.985x | overlap (n=5/5) |
| audience_read/may_receive_many/stranger/64 | 3.845 ms..4.044 ms (3.910 ms) | 3.826 ms..3.901 ms (3.876 ms) | 0.991x | overlap (n=5/5) |
| audience_read/owned_nodes/p | 18.344 ms..18.515 ms (18.374 ms) | 6.237 ms..6.705 ms (6.474 ms) | 0.352x | DISJOINT (n=5/5) |
| audience_read_write/store_change_then_64 | 13.714 ms..14.961 ms (14.165 ms) | 14.184 ms..15.436 ms (14.907 ms) | 1.05x | overlap (n=5/5) |

Reading:
- 64 rows: about 1.19 s on 62.3.0, 11.0 ms on 62.5.0, 2.9 to 5.0 ms on 62.5.3 (the 62.5.3 figure
  differs between jobs; the ratios inside each job are the result). 62.3.0 to 62.5.3 is about 400x,
  62.5.0 to 62.5.3 about 2.2x, all disjoint.
- A store change followed by 64 rows: 1.22 s, then 42 ms (62.5.0), then 11 to 17 ms. This is where
  62.5.1's "advance the kept scan, do not rebuild it" shows.
- 62.5.2 to 62.5.3: the asks overlap (as they should: the change is for seat readings OUTSIDE a read
  door) and `owned_nodes` is 0.35x, disjoint. That is the 62.5.3 change, measured.
- On 62.5.3 the ask is still linear in rows: 60 us for the first row, about 45 us for each further one
  (2.9 ms for 64 in the first job).
- `audience_read_write` grows the store by about a dozen persons per run; both sides do. A bound, not
  a constant.

### `owner_of`: v61.4.1 `admission::owner_of` against v62.5.3 `ask::accord_root::owner_of`

Run 48103349300, 3 rounds. Before: `kernel_paths` on `origin/bench-pre-kernel` (v61.4.1),
`owner_of/{one_owner,no_owner}/{1000,16000}`. After: `owner_of` bench, 1000 and 4000.

| bench | before | after | after/before (medians) | ranges |
|---|---|---|---|---|
| owner_of/no_owner/1000 | 28.379 us..49.873 us (32.527 us) | 569.500 us..688.182 us (584.785 us) | 18x | DISJOINT (n=3/3) |
| owner_of/no_owner/16000 | 37.726 us..56.622 us (43.290 us) | | | before only (n=3) |
| owner_of/no_owner/4000 | | 3.121 ms..3.321 ms (3.162 ms) | | after only (n=3) |
| owner_of/one_owner/1000 | 174.156 us..254.363 us (202.355 us) | 1.274 ms..1.310 ms (1.286 ms) | 6.36x | DISJOINT (n=3/3) |
| owner_of/one_owner/16000 | 207.403 us..254.150 us (221.697 us) | | | before only (n=3) |
| owner_of/one_owner/4000 | | 5.535 ms..5.874 ms (5.734 ms) | | after only (n=3) |

Reading:
- At 1000 background bindings the v62 read is 6.4x (`one_owner`) and 18x (`no_owner`) slower, disjoint.
- **The v62 read is not flat in store size** (the pre-kernel one was, and still is here: 202 us at 1k
  and 222 us at 16k). `no_owner` goes 0.58 ms at 1k to 3.2 ms at 4k, `one_owner` 1.29 ms to 5.7 ms.
  A node with NO rows about it pays the growth, so some per-call work is proportional to the store
  (BELIEVED: the whole-store scan or the audience context under `present_for`; not looked for). This
  bench exposes it; it is reported, not fixed.

### `read_engine_analytics` (run 48119327626)

v61.4.4 against v62.5.3, 2 rounds only (the bench takes about 6.5 minutes a pass), features `sqlite`. The
file differs by one seeding line (the retired `scrub_signature` field), so this is the same read over a
slightly different row.

| bench | before | after | after/before (medians) | ranges |
|---|---|---|---|---|
| read_engine_analytics/aggregate_llm_costs/1000 | 924.133 us..1.358 ms (1.141 ms) | 503.325 us..534.452 us (518.889 us) | 0.455x | DISJOINT (n=2/2) |
| read_engine_analytics/aggregate_llm_costs/10000 | 3.836 ms..5.266 ms (4.551 ms) | 3.207 ms..4.002 ms (3.605 ms) | 0.792x | overlap (n=2/2) |
| read_engine_analytics/aggregate_llm_costs/25000 | 12.643 ms..12.673 ms (12.658 ms) | 8.938 ms..9.584 ms (9.261 ms) | 0.732x | DISJOINT (n=2/2) |
| read_engine_analytics/cross_agent_divergence/1000 | 1.346 ms..1.569 ms (1.458 ms) | 909.085 us..1.138 ms (1.023 ms) | 0.702x | DISJOINT (n=2/2) |
| read_engine_analytics/cross_agent_divergence/10000 | 12.357 ms..14.178 ms (13.268 ms) | 8.271 ms..8.560 ms (8.416 ms) | 0.634x | DISJOINT (n=2/2) |
| read_engine_analytics/cross_agent_divergence/25000 | 33.385 ms..33.654 ms (33.520 ms) | 26.142 ms..26.882 ms (26.512 ms) | 0.791x | DISJOINT (n=2/2) |
| read_engine_analytics/list_trace_summaries/1000 | 2.442 ms..3.452 ms (2.947 ms) | 3.960 ms..4.361 ms (4.160 ms) | 1.41x | DISJOINT (n=2/2) |
| read_engine_analytics/list_trace_summaries/10000 | 9.413 ms..11.047 ms (10.230 ms) | 10.346 ms..11.261 ms (10.804 ms) | 1.06x | overlap (n=2/2) |
| read_engine_analytics/list_trace_summaries/25000 | 25.064 ms..25.991 ms (25.527 ms) | 22.855 ms..23.040 ms (22.948 ms) | 0.899x | DISJOINT (n=2/2) |

Reading: the three analytics reads at 25,000 traces are 0.73x to 0.90x of v61.4.4, disjoint; at 1,000
`list_trace_summaries` is 1.41x (disjoint) and `aggregate_llm_costs` 0.46x. Two rounds is thin: the
`overlap` rows are no result and the `DISJOINT` ones are two-versus-two.

### v62.7.0 against the v62.8.0 candidate (run 48956013362, 3 rounds, head cbcbb919)

v62.8.0 reads a row from its proven statements; the proof of a statement is
remembered per store. Before (v62.7.0), after (the candidate), median in
brackets.

| bench | before | after | after/before (medians) | ranges |
|---|---|---|---|---|
| audience_read/may_receive_many/p_other_node/1 | 66.512 us..76.516 us (69.850 us) | 90.498 us..124.592 us (98.666 us) | 1.41x | DISJOINT |
| audience_read/may_receive_many/p_other_node/16 | 1.028 ms..1.051 ms (1.044 ms) | 1.502 ms..1.585 ms (1.543 ms) | 1.48x | DISJOINT |
| audience_read/may_receive_many/p_other_node/64 | 3.817 ms..3.962 ms (3.872 ms) | 5.198 ms..6.844 ms (6.247 ms) | 1.61x | DISJOINT |
| audience_read/may_receive_many/stranger/1 | 73.250 us..75.370 us (74.147 us) | 98.998 us..117.896 us (110.559 us) | 1.49x | DISJOINT |
| audience_read/may_receive_many/stranger/16 | 916.875 us..1.058 ms (1.046 ms) | 1.619 ms..1.819 ms (1.725 ms) | 1.65x | DISJOINT |
| audience_read/may_receive_many/stranger/64 | 3.876 ms..4.126 ms (4.002 ms) | 5.384 ms..7.258 ms (5.759 ms) | 1.44x | DISJOINT |
| audience_read/owned_nodes/p | 6.675 ms..7.377 ms (6.747 ms) | 7.148 ms..7.747 ms (7.420 ms) | 1.1x | overlap |
| audience_read_write/store_change_then_64 | 11.605 ms..18.396 ms (15.269 ms) | 17.595 ms..22.938 ms (19.955 ms) | 1.31x | overlap |
| ingest_pipeline/1 | 2.084 ms..2.216 ms (2.179 ms) | 2.188 ms..2.238 ms (2.214 ms) | 1.02x | overlap |
| ingest_pipeline/16 | 2.426 ms..2.536 ms (2.511 ms) | 2.552 ms..2.641 ms (2.574 ms) | 1.02x | DISJOINT |
| ingest_pipeline/6 | 2.225 ms..2.324 ms (2.294 ms) | 2.319 ms..2.346 ms (2.338 ms) | 1.02x | overlap |
| ingest_pipeline/64 | 3.480 ms..3.578 ms (3.555 ms) | 3.575 ms..3.670 ms (3.629 ms) | 1.02x | overlap |
| owner_of/no_owner/1000 | 254.144 us..291.463 us (264.234 us) | 239.111 us..287.606 us (279.790 us) | 1.06x | overlap |
| owner_of/no_owner/4000 | 425.317 us..474.671 us (455.051 us) | 330.128 us..518.059 us (447.404 us) | 0.983x | overlap |
| owner_of/one_owner/1000 | 572.215 us..714.408 us (700.248 us) | 604.560 us..742.899 us (654.564 us) | 0.935x | overlap |
| owner_of/one_owner/4000 | 948.159 us..987.466 us (963.576 us) | 1.073 ms..1.123 ms (1.108 ms) | 1.15x | DISJOINT |

Reading: ingest is level (1.02x). The owner reading is level but for the
largest store (1.15x, disjoint). `may_receive` over a batch is 1.4x to 1.65x,
disjoint: about 30 us more per row. `owned_nodes` and the read after a store
change overlap. Three rounds is thin. The two commits after cbcbb919 change
the person listing and a test fixture and were not measured.

## Paths with no v62 equivalent

Not ported, and not faked. "Stub" means the function is present and answers
`Error::Unsupported { method }` with the comment "v62: re-sourced on ask::* (was deleted code)"
(69 such sites under `src/`, 8 in `federation/admission.rs`).

| pre-v62 bench | v62.5.3 | why |
|---|---|---|
| `consensus_eval` (`federation::consensus::evaluate`) | gone: no `federation::consensus` module, only the `consensus_protocol` constants | vote evaluation is the `ciris-kernel` seat rules (pinned `kernel-v0.6.22`); persist has no evaluator to time |
| `trust_root_valid/*` | gone | the trust root is read through the edition-2 root, not a persist function |
| `delegation_walk/{reach_tip,reach_miss}` | `reachable_under_scope`: stub | no walk to time |
| `delegation_walk/cycle_gate_*` | gone | the cycle gate is deleted (`FSD/v62_docs/BENCHMARKS-v62.md`) |
| `held_head/*` | `held_head_verdict` gone from `src` | the fork rule is now "held as a tip" through `put_statement`: different work, no like-for-like |
| `accord_recovery/*` | `recovery_commitment_in_force`, `verify_accord_recovery` gone | the earlier-form JSON recovery is deleted |
| `fold_recompute/deletion_window` | `run_deletion_window_watch` gone | no such fold |
| `fold_recompute/guardianship` | `steward_bindings_of`: stub | its inverse as a v62 read is `owned_nodes`, timed in `audience_read`; not the same function |
| `admission_door/*`, one-pass rows/s and peak RSS | not ported | every edge is now two composite statements through `put_edition2_statement`; the fixtures of `audience_read` and `owner_of` pay it untimed. Not done for lack of time, not for lack of an API. |
| `scores_read/{list_scores_seek, list_attestation_log_*, resolve_scores_fold}` | `list_scores`: stub (a smoke run panics `Unsupported { method: "list_scores" }`, run 48099230959). `resolve_scores` and `list_attestation_log` have no override on the sqlite backend, so the trait default `Unsupported` applies (BELIEVED, read from the source, not run) | the successor read of the attestation page is `ReadEngine::list_attestations`, which `attestation_read` already benches |

## What was not verified

- The `audience_read` bench was copied into each before checkout. The answers it times were asserted
  (`Yes` for P's other node on every row, `No` for the stranger) only from commit `342a03fd`: one
  round against v62.3.0 (run 48125499322) passed the assertion on both sides (62.3.0 took 2.09 s for
  64 rows on that runner). The 62.5.0 and 62.5.2 runs predate the assertion; they ran, and 62.5.2
  against 62.5.3 overlaps on the unchanged asks, but their answers were not checked.
- Postgres: no variant of any bench here.
- The CI runner is a 4 vCPU shared VM; ranges across 3 to 5 rounds do not bound its drift.
- `bench.yml`'s weekly suite failed on 2026-12-07 on `queue` ("target `queue` requires the features
  `sqlite`, `queue`"): `BENCH_FEATURES` has no `queue`. This branch adds it; the four weekly runs
  before it were cancelled at the 45 minute timeout.
