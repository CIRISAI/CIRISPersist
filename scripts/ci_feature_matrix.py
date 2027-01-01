#!/usr/bin/env python3
"""ci_feature_matrix.py — CI's feature coverage, DERIVED from Cargo.toml.

CIRISPersist#585. `secrets-server` sat broken on `main` for three releases
(the CIRISPersist#565 `capability_roles` rename never reached
`src/server/secrets.rs`) while every CI run stayed green, because the feature
sets clippy and the test matrix ran against were **hand-written lists inside
`.github/workflows/ci.yml`**. A hand-written list is a second source of truth
about which features exist, and it drifted from `Cargo.toml` silently. Same
class as the CIRISPersist#444 route table and the v22 AV-77 "SHIPPED means
HOST-REACHABLE" lesson: an inventory that is supposed to mirror a real one,
maintained by diligence.

The cure is derivation, not diligence. `Cargo.toml [features]` is the only
inventory. This script reads it and answers two questions:

  * **What does each CI job compile?** — `set <leg>`. `ci.yml` asks; it never
    spells a feature list out. A feature added to `Cargo.toml` lands in the
    `rest` leg automatically, with nothing to remember.
  * **Is anything uncovered?** — `check`. Fails, loudly and by name, if a
    declared feature is compiled by no job, or is run by no test leg without
    a written reason.

Two coverage axes, and they are NOT the same claim:

  COMPILE  Every declared feature is compiled + clippy-linted. Guaranteed by
           construction: the `lint` job runs clippy over all targets on
           `set all`, which is every declared feature but the two of the CEG
           store, and on `set ceg`, which has those (they are never built with
           Python, CIRISPersist#1389). `check` asserts that both are still in
           `ci.yml`; deleting one is the only way to reopen the #585 hole, and
           it now fails the build.

  TEST     Every declared feature has its tests EXECUTED by some invocation of
           `linux-x86_64-test` — a matrix leg, or a `RIDER` step on one. Not
           free — a leg is a runner — so a feature may be held out, but only
           via `NOT_TESTED` below, which demands a reason and is checked for
           staleness. Held-out features are still COMPILE-covered; nothing is
           ever dropped silently.

Usage:
    scripts/ci_feature_matrix.py powerset [--verbose]
                                                 # depth-2 powerset vs certify's hand
                                                 # sets; exit 1 if a hand set is uncovered
    scripts/ci_feature_matrix.py list            # declared features, one per line
    scripts/ci_feature_matrix.py legs            # matrix-leg names, one per line
    scripts/ci_feature_matrix.py set <name>      # space-separated cargo feature string
                                                 # (a leg, a rider, `lint` or `all`)
    scripts/ci_feature_matrix.py anchor-tests    # `--test X` for each file that needs
                                                 # `postgres` and `test-anchor` together
    scripts/ci_feature_matrix.py report          # human-readable coverage table
    scripts/ci_feature_matrix.py alone           # features that must compile ALONE
                                                 # (CIRISPersist#1030), one per line
    scripts/ci_feature_matrix.py check           # the gate; exit 1 + names on any gap
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CARGO_TOML = REPO / "Cargo.toml"
CI_YML = REPO / ".github" / "workflows" / "ci.yml"
PYPROJECT = REPO / "pyproject.toml"
NEXTEST_TOML = REPO / ".config" / "nextest.toml"

# ── The plan ────────────────────────────────────────────────────────────────

#: Carried by every test leg: both backends + the HTTP surface + the FFI. The
#: substrate axes below are `cfg`-independent of each other, so one leg per
#: axis parallelizes instead of summing (see ci.yml's matrix comment).
BASE = ("postgres", "pyo3", "sqlite")

#: One leg per substrate axis, each = BASE + itself. These exist for
#: wall-clock, not for coverage — `rest` would cover them too.
AXIS_LEGS = ("cirisaudit", "secrets", "cirisgraph", "telemetry")

#: The narrow set the `lint` job's FIRST clippy pass uses. It is NOT redundant
#: with `--all-features`: `dead_code` / `unused_imports` fire only when a
#: feature is OFF, so the shipped-shape pass catches lints the total pass
#: structurally cannot. Derived as BASE + the substrate axes so it can never
#: drift from the test matrix.
LINT_SHIPPED = BASE + AXIS_LEGS

#: Test invocations that are NOT `BASE + axis` legs. Each is
#: `name -> (host, feature set)`: the host is either an existing leg it rides
#: as an extra step, or the rider's OWN NAME, meaning it has a matrix row of
#: its own (`leg: <name>`) and runs through the generic nextest step. They
#: count toward TEST coverage exactly as a leg does, and `check` verifies
#: ci.yml still runs each one where this table says.
#:
#: v53.2.0 (CIRISPersist#1009) — `test-anchor` moved from riding `cirisaudit`
#: to its own row: "~2 min, rides the shortest leg" had become 3,440 tests and
#: 15–17.5 min, making its host the longest job of every run.
#:
#: `test-anchor` is here rather than in a leg because it is a CONFIGURATION,
#: not a flag: the feature compiles the genesis relaxation in and
#: `ciris_verify_core::test_anchor::test_anchor_active()` (reading
#: `CIRIS_TEST_TRUST_ROOT`) switches it on. Folding the flag into a 30-feature
#: leg would certify nothing — with the env unset the relaxation is inert. It
#: needs its own invocation, and nextest's process isolation is load-bearing
#: because the genesis fixtures use `std::env::set_var`.
#:
#: v63.5.0 (CIRISPersist#1322) — `test-anchor-pg` rides that row as a second
#: step. A test file gated on both `postgres` and `test-anchor`, or the postgres
#: half of one, was compiled by clippy and run by nothing: no invocation enabled
#: the two together. It runs only those files (`anchor-tests` lists them).
RIDERS: dict[str, tuple[str, tuple[str, ...]]] = {
    "test-anchor": ("test-anchor", ("sqlite", "test-anchor")),
    "test-anchor-pg": (
        "test-anchor",
        ("postgres", "scrub", "sqlite", "test-anchor"),
    ),
    # CIRISPersist#1389 — the CEG store has two. `ceg`, a row of its own with a
    # derived set (`ceg_row`), runs the whole suite with an SQLite address opening
    # the new store. `ceg-shipped` rides it: the store as a host builds it, without
    # that switch, for the files that ask how it is opened, and for `beside`, which
    # compares its answers with SQLite's: with the switch it would compare the new
    # store with itself.
    "ceg-shipped": (
        "ceg",
        ("ceg", "cirisgraph", "encrypted-kv", "host", "postgres", "scrub", "sqlite", "test-anchor"),
    ),
}

#: CIRISPersist#1389 — the features that are never built with the Python surface.
#: `--all-features` would meet their `compile_error!`, so clippy's total pass is
#: two: `all` (every feature but these, derived) and `ceg` (these, and the rest).
NOT_WITH_PYTHON = ("ceg", "ceg-under-test")

#: Features deliberately held out of every TEST leg, each with the reason.
#: They remain COMPILE-covered by the total clippy pass. A key that
#: stops being a real feature fails `check` (no stale entries); an empty reason
#: fails `check` (no unexplained holdouts). Adding a feature here is a
#: reviewable act — which is the entire difference from #585, where omission
#: required no act at all.
NOT_TESTED: dict[str, str] = {
    "default": "the empty default set; `cargo nextest run` with no --features IS this leg (the wire_format_fixtures step)",
    "extension-module": "tells PyO3 not to link libpython — correct for the cdylib wheel, but it strips libpython from the test binary too, which then fails to link with `undefined symbol: _Py_DecRef`. See the Cargo.toml note. Compile-covered by clippy (metadata-only, never links).",
    "test-panic": "its entire surface is one `#[pyfunction]` (`_test_inject_panic`) reachable only from Python. It IS exercised — by the pytest catch_panic regression the `core` leg runs after `maturin develop --features test-panic,pyo3` — just not by a Rust leg, which would compile it and call it zero times.",
    "scrub-ner": "+500MB of Candle/Tokenizers/HF-Hub codegen, AND it turns an existing test into a network call: `ner::tests::stub_returns_not_configured_without_setup` reaches `is_configured()`, which under this feature is `BACKEND.get_or_init(init)` — a lazy XLM-R/DistilBERT load from `CIRISLENS_NER_MODEL_DIR` or, failing that, HF Hub. Compile-covered by the `--all-features` clippy pass, which is check-only and pays none of the codegen.",
    "_pyffi": "internal shared gate, not meant to be enabled directly (it would give a PyEngine with no backend). Every leg gets it transitively via `pyo3`.",
}


#: v54.0.0 (CIRISPersist#1030) — features a consumer enables ON THEIR OWN,
#: each with the sibling feature its code cannot compile without. The
#: #1025 powerset found both failing alone (`tls`, since removed, and
#: `pyo3-sqlite`); the second
#: (the mobile, postgres-free Python surface)
#: had no backend at all. Each now IMPLIES its prerequisite in Cargo.toml.
#: `check` fails if an implication is dropped, and ci.yml's lint job compiles
#: each one alone (`ci_feature_matrix.py alone`).
ALONE_COMPILE: dict[str, str] = {
    "pyo3-sqlite": "sqlite",
}

#: The ci.yml loop that compiles every ALONE_COMPILE feature on its own,
#: anchored to the command substitution itself: a step NAME or comment that
#: merely mentions the command must not satisfy the gate.
ALONE_STEP = "$(python3 scripts/ci_feature_matrix.py alone)"


def declared_features() -> list[str]:
    """Every feature in `Cargo.toml [features]`, in declaration order."""
    with CARGO_TOML.open("rb") as fh:
        return list(tomllib.load(fh)["features"])


def feature_graph() -> dict[str, list[str]]:
    """`feature -> the sibling features it enables` (dep:/crate features dropped)."""
    with CARGO_TOML.open("rb") as fh:
        table = tomllib.load(fh)["features"]
    return {
        name: [e for e in enables if e in table]
        for name, enables in table.items()
    }


def bench_required_features() -> dict[str, list[str]]:
    """`bench name -> its required-features`, for every `[[bench]]`."""
    with CARGO_TOML.open("rb") as fh:
        benches = tomllib.load(fh).get("bench", [])
    return {b["name"]: list(b.get("required-features", [])) for b in benches}


def closure(seeds: list[str]) -> set[str]:
    """Everything `cargo --features <seeds>` actually turns on, transitively."""
    graph = feature_graph()
    seen: set[str] = set()
    stack = list(seeds)
    while stack:
        f = stack.pop()
        if f in seen:
            continue
        seen.add(f)
        stack.extend(graph.get(f, ()))
    return seen


def ceg_row() -> list[str]:
    """Every feature that a test leg runs and that can be built without Python,
    with the switch that opens the CEG store at an SQLite address. Postgres is in
    it for the files that need both; the row leaves their postgres halves out by
    name (`ci.yml`), for they run where they always did."""
    python = {f for f in declared_features() if "_pyffi" in closure([f])}
    return [f for f in declared_features() if f not in python and f not in NOT_TESTED]


def legs() -> dict[str, list[str]]:
    """The full test matrix, derived. `rest` is the complement — that is what
    makes a NEW feature impossible to forget."""
    plan: dict[str, list[str]] = {"core": list(BASE)}
    for axis in AXIS_LEGS:
        plan[axis] = [*BASE, axis]
    spoken = (
        set(BASE)
        | set(AXIS_LEGS)
        | set(NOT_TESTED)
        | set(NOT_WITH_PYTHON)
        # Only a rider with a row of its own takes its features out of `rest`:
        # one that rides another row runs a few files, not the suite. The `ceg`
        # row is not in the table: on another store it speaks for no feature.
        | {f for name, (host, fs) in RIDERS.items() if host == name for f in fs}
    )
    # `secrets` rides `rest` too: the `secrets_crypto` bench needs it, and the
    # `secrets-server` / `secrets-client` features that used to carry it into
    # `rest` are gone.
    plan["rest"] = [
        *BASE,
        "secrets",
        *(f for f in declared_features() if f not in spoken),
    ]
    return plan


def test_invocations() -> dict[str, list[str]]:
    """Every feature set CI actually RUNS tests under: matrix legs + riders."""
    plan = legs()
    plan["ceg"] = ceg_row()
    for name, (_host, fs) in RIDERS.items():
        plan[name] = list(fs)
    return plan


# ── Which test files can run at all (CIRISPersist#1322) ─────────────────────

TESTS = REPO / "tests"
_CFG = re.compile(r"#(!?)\[cfg\(")


def _cfg_expr(text: str, start: int) -> str:
    """The balanced expression of a `cfg(` whose `(` ends at `start`."""
    depth, i = 1, start
    while depth:
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        i += 1
    return text[start : i - 1]


def cfg_holds(expr: str, on: set[str]) -> bool:
    """Whether a `cfg` expression holds with the features `on`. A predicate that
    names no feature (`unix`, `debug_assertions`) is taken to hold."""
    expr = expr.strip().rstrip(",").strip()
    m = re.match(r"(all|any|not)\s*\(", expr)
    if not m:
        f = re.fullmatch(r'feature\s*=\s*"([^"]+)"', expr)
        return f.group(1) in on if f else True
    body, parts, depth, cur = _cfg_expr(expr, m.end()), [], 0, ""
    for ch in body:
        depth += {"(": 1, ")": -1}.get(ch, 0)
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts = [p for p in (*parts, cur) if p.strip()]
    if m.group(1) == "not":
        # `not(unix)` names no feature: it is taken to hold too.
        return "feature" not in parts[0] or not cfg_holds(parts[0], on)
    held = [cfg_holds(p, on) for p in parts]
    return all(held) if m.group(1) == "all" else any(held)


def never_run() -> list[str]:
    """Every `#[cfg]` in `tests/*.rs` that no test invocation satisfies together
    with its file's own gate: code CI compiles and never runs."""
    sets = [closure(fs) for fs in test_invocations().values()]
    out = []
    for path in sorted(TESTS.glob("*.rs")):
        text = path.read_text()
        gates, items = [], []
        for m in _CFG.finditer(text):
            (gates if m.group(1) else items).append(
                (text[: m.start()].count("\n") + 1, _cfg_expr(text, m.end()))
            )
        whole = [s for s in sets if all(cfg_holds(e, s) for _l, e in gates)]
        rel = path.relative_to(REPO)
        if gates and not whole:
            out.append(f"{rel}:{gates[0][0]}")
            continue
        for line, expr in items:
            if not any(cfg_holds(expr, s) for s in whole):
                out.append(f"{rel}:{line}")
    return out


def anchor_tests() -> list[str]:
    """The test files `test-anchor-pg` runs: each that names both features."""
    return [
        p.stem
        for p in sorted(TESTS.glob("*.rs"))
        if '"test-anchor"' in (t := p.read_text()) and '"postgres"' in t
    ]


def feature_set(leg: str) -> str:
    if leg == "lint":
        return " ".join(LINT_SHIPPED)
    if leg == "all":
        return " ".join(f for f in declared_features() if f not in (*NOT_WITH_PYTHON, "default"))
    plan = test_invocations()
    if leg not in plan:
        raise SystemExit(
            f"unknown leg {leg!r}; known: {', '.join([*plan, 'lint'])}"
        )
    return " ".join(plan[leg])


# ── The gate ────────────────────────────────────────────────────────────────

#: The COMPILE-totality anchor. `check` fails if this leaves ci.yml, because
#: its departure is exactly the #585 hole reopening. Anchored to a `run:` line,
#: not just any line — a comment that merely MENTIONS the command must not be
#: able to satisfy the gate.
ALL_FEATURES_CLIPPY = re.compile(
    r"^\s*(?:run:\s*|- run:\s*|\s+)cargo clippy\s+--features\s+"
    r"\"\$\(python3 scripts/ci_feature_matrix\.py set all\)\"\s+--all-targets"
    r"\s+--\s+-D warnings\s*$",
    re.M,
)
CEG_CLIPPY = re.compile(ALL_FEATURES_CLIPPY.pattern.replace("set all", "set ceg"), re.M)

#: ci.yml must ASK for its feature sets, never spell them.
DERIVED_CALL = re.compile(r"ci_feature_matrix\.py set ")

#: The matrix row that runs the bench targets (CIRISPersist#1310), e.g.
#: `- { name: benches, leg: rest, gauntlet: true, benches: true }`.
BENCH_ROW = re.compile(
    r"^\s*-\s*\{\s*name:\s*(\S+?)\s*,\s*leg:\s*(\S+?)\s*,[^}\n]*\bbenches:\s*true\s*\}",
    re.M,
)

#: The matrix rows, e.g. `- { name: core, leg: core, gauntlet: true }`.
MATRIX_LEG = re.compile(r"^\s*-\s*\{\s*name:\s*(\S+?)\s*,\s*leg:\s*(\S+?)\s*,", re.M)


def check() -> int:
    problems: list[str] = []
    declared = declared_features()
    plan = legs()

    # 0. The plan may only name features that exist — otherwise `set <leg>`
    #    emits a list cargo rejects, and the failure lands 10 minutes into a
    #    build instead of here.
    for label, names in (
        ("BASE", BASE),
        ("AXIS_LEGS", AXIS_LEGS),
        ("LINT_SHIPPED", LINT_SHIPPED),
        *((f"RIDERS[{n!r}]", fs) for n, (_h, fs) in RIDERS.items()),
    ):
        for f in names:
            if f not in declared:
                problems.append(
                    f"{label} names {f!r}, which is not a feature in Cargo.toml — "
                    f"`cargo --features` would reject it."
                )

    # 0b. A rider may not shadow a leg (or `lint`) — `set <name>` would then
    #     silently answer for the wrong invocation.
    for name in RIDERS:
        if name in plan or name == "lint":
            problems.append(
                f"rider {name!r} shadows a matrix leg of the same name; "
                f"`set {name}` would be ambiguous. Rename one."
            )

    # 1. No stale or unexplained holdout.
    for name, reason in NOT_TESTED.items():
        if name not in declared:
            problems.append(
                f"NOT_TESTED names {name!r}, which is not a feature in Cargo.toml — "
                f"stale entry; delete it."
            )
        if not reason.strip():
            problems.append(
                f"NOT_TESTED[{name!r}] has no reason. A feature held out of every "
                f"test leg must say why, in writing, here."
            )

    # 2. TEST coverage: enabled by some invocation, or held out on the record.
    tested = set()
    for names in test_invocations().values():
        tested |= closure(names)
    for f in declared:
        if f not in tested and f not in NOT_TESTED:
            problems.append(
                f"feature {f!r} is run by NO test invocation and is not in "
                f"NOT_TESTED. Either it belongs in a leg or a rider, or add it to "
                f"NOT_TESTED with a reason."
            )

    # 2b. CIRISPersist#1322 — nothing in tests/ is gated so that no invocation
    #     runs it. Three files had run nowhere since they were written.
    for where in never_run():
        problems.append(
            f"{where}: this `cfg` holds in NO test invocation, so CI compiles the "
            f"code and never runs it (CIRISPersist#1322). Loosen the gate, or give "
            f"it an invocation."
        )
    if "ci_feature_matrix.py anchor-tests" not in CI_YML.read_text():
        problems.append(
            "ci.yml no longer runs the files `ci_feature_matrix.py anchor-tests` "
            "lists: their postgres halves run nowhere (CIRISPersist#1322)."
        )

    # 3. COMPILE coverage: the totality anchor is still in the workflow.
    ci = CI_YML.read_text()
    if not CEG_CLIPPY.search(ci):
        problems.append(
            "ci.yml no longer runs `cargo clippy` on `set ceg` with `--all-targets -- "
            "-D warnings`: no lint pass compiles the CEG store (CIRISPersist#1389)."
        )
    if not ALL_FEATURES_CLIPPY.search(ci):
        problems.append(
            "ci.yml no longer runs `cargo clippy` on `set all` with `--all-targets -- "
            "-D warnings`. That invocation is the ONLY thing that makes compile "
            "coverage total by construction; without it a new feature can go "
            "uncompiled exactly as `secrets-server` did for three releases (#585)."
        )
    if not DERIVED_CALL.search(ci):
        problems.append(
            "ci.yml no longer calls `ci_feature_matrix.py set` — it has gone back "
            "to spelling feature lists out by hand, which is the #585 defect."
        )

    # 4. The workflow's legs and this script's legs are the same legs.
    found = MATRIX_LEG.findall(ci)
    if not found:
        problems.append(
            "could not find the `linux-x86_64-test` matrix rows in ci.yml "
            "(expected `- { name: X, leg: Y, ... }`). The anchor moved: fix this "
            "script rather than deleting the check."
        )
    else:
        in_yaml = {leg for _, leg in found}
        own_rows = {name for name, (host, _fs) in RIDERS.items() if host == name}
        own_rows.add("ceg")
        missing = sorted((set(plan) | {"ceg"}) - in_yaml)
        extra = sorted(in_yaml - set(plan) - own_rows)
        if missing:
            problems.append(
                f"legs defined here but absent from ci.yml's matrix: {missing}. "
                f"Their features are never tested."
            )
        if extra:
            problems.append(
                f"ci.yml's matrix names legs this script does not define: {extra}. "
                f"`set <leg>` will fail at runtime."
            )

    # 4b. Every rider is still actually invoked, and still on the leg that
    #     hosts it. A rider silently dropped from ci.yml would be a
    #     configuration that stops being tested while this gate keeps counting
    #     it as covered — the gate lying in the #585 direction.
    rows = {leg for _, leg in found}
    for name, (host, _fs) in RIDERS.items():
        if host == name:
            # Its own matrix row: the generic step asks `set <leg>` for it.
            if name not in rows:
                problems.append(
                    f"rider {name!r} is declared to have its own matrix row, but "
                    f"ci.yml's matrix has no `leg: {name}`. Restore the row, or "
                    f"move {name!r} to NOT_TESTED with a reason."
                )
            elif "ci_feature_matrix.py set '${{ matrix.substrate.leg }}'" not in ci:
                problems.append(
                    f"rider {name!r} relies on the generic matrix step deriving "
                    f"`set <leg>`, and that step no longer does."
                )
        elif f"ci_feature_matrix.py set {name}" not in ci:
            problems.append(
                f"rider {name!r} is counted as test coverage here but ci.yml never "
                f"runs `ci_feature_matrix.py set {name}`. Either restore the step or "
                f"move {name!r} to NOT_TESTED with a reason."
            )
        elif f"matrix.substrate.leg == '{host}'" not in ci:
            problems.append(
                f"rider {name!r} is declared to ride the {host!r} leg, but ci.yml has "
                f"no step gated on that leg. Its host moved; update RIDERS."
            )

    # 4c. v54.0.0 (#1030) — a feature consumers enable alone carries its
    #     prerequisite, and CI still compiles it alone.
    for name, needs in ALONE_COMPILE.items():
        if name not in declared:
            problems.append(
                f"ALONE_COMPILE names {name!r}, which is not a feature in Cargo.toml — "
                f"stale entry; delete it."
            )
        elif needs not in closure([name]):
            problems.append(
                f"feature {name!r} no longer implies {needs!r} in Cargo.toml, so "
                f"`--features {name}` alone does not compile (CIRISPersist#1030). "
                f"Restore the implication."
            )
    if ALONE_STEP not in ci:
        problems.append(
            f"ci.yml no longer runs `{ALONE_STEP}`: the features consumers enable on "
            f"their own are compiled alone by nothing (CIRISPersist#1030)."
        )

    # 4d. CIRISPersist#1310 — the bench targets run in ONE row of their own,
    #     and every bench can run there. A `[[bench]]` whose
    #     `required-features` the row's set does not carry is skipped by cargo
    #     without a word, and the test rows no longer run benches at all, so
    #     without this it would run nowhere.
    bench_rows = BENCH_ROW.findall(ci)
    if len(bench_rows) != 1:
        problems.append(
            f"ci.yml must have exactly one matrix row with `benches: true` "
            f"(CIRISPersist#1310); found {len(bench_rows)}: {bench_rows}."
        )
    else:
        _row, bench_leg = bench_rows[0]
        carried = closure(plan.get(bench_leg, []))
        for name, needs in bench_required_features().items():
            lacking = sorted(set(needs) - carried)
            if lacking:
                problems.append(
                    f"bench {name!r} requires {lacking}, which the bench row's set "
                    f"(`set {bench_leg}`) does not carry: it would run in NO row. "
                    f"Give the bench row a set that carries it."
                )
    for needle, why in (
        (
            "cargo nextest run --bench '*' --profile bench",
            "the bench row no longer runs the `[[bench]]` targets (`--bench '*'`; "
            "`--benches` would add the whole lib unit suite) under the `bench` "
            "profile",
        ),
        (
            "              -E 'kind(bench)'\n",
            "the bench row no longer restricts itself to bench targets",
        ),
        (
            "-E '${{ matrix.substrate.leg == 'ceg' && 'not kind(bench) and not test(/postgres/)' || "
            "matrix.substrate.gauntlet && 'not kind(bench)' || "
            "'not kind(bench) and not test(/substrate_machine/)' }}'",
            "the test rows no longer exclude the bench targets on BOTH branches "
            "of the gauntlet switch, so benches run under the suite's per-test "
            "bound again",
        ),
    ):
        if needle not in ci:
            problems.append(f"ci.yml: {why} (CIRISPersist#1310).")
    if "\n[profile.bench]\n" not in NEXTEST_TOML.read_text():
        problems.append(
            ".config/nextest.toml has no `[profile.bench]`, which ci.yml's bench "
            "row names (CIRISPersist#1310)."
        )

    # 5. Deployment shapes may only name features that exist.
    shapes = _deployment_shapes()
    for var in ("IOS_PYO3_FEATURES", "MOBILE_FEATURES"):
        if f"{var}:" in ci and f"ci.yml {var}" not in shapes:
            problems.append(
                f"ci.yml still declares {var} but this script could no longer parse "
                f"it — a silently-skipped check is worse than no check. Fix the "
                f"pattern in `_deployment_shapes`."
            )
    for label, names in shapes.items():
        for f in sorted(set(names) - set(declared)):
            problems.append(f"{label} names {f!r}, which is not a declared feature.")

    if problems:
        for p in problems:
            print(f"::error title=feature matrix::{p}")
            print(f"✗ {p}", file=sys.stderr)
        return 1

    print(
        f"✓ feature coverage: {len(declared)} features declared; "
        f"{len(declared) - len(NOT_TESTED)} run by a test invocation "
        f"({len(plan)} matrix legs + {len(RIDERS)} rider"
        f"{'' if len(RIDERS) == 1 else 's'}); "
        f"{len(NOT_TESTED)} compile-only with a written reason; "
        f"0 uncovered."
    )
    return 0


def _deployment_shapes() -> dict[str, list[str]]:
    """The wheel / iOS / Android feature lists. These are DEPLOYMENT shapes,
    not coverage — they say what ships, not what is checked — but a name in
    them that no longer exists is still drift worth failing on."""
    shapes: dict[str, list[str]] = {}
    ci = CI_YML.read_text()
    for var in ("IOS_PYO3_FEATURES", "MOBILE_FEATURES"):
        m = re.search(rf"{var}:\s*>-\n((?:\s{{8}}\S.*\n)+)", ci)
        if m:
            shapes[f"ci.yml {var}"] = m.group(1).split()
    with PYPROJECT.open("rb") as fh:
        shapes["pyproject [tool.maturin] features"] = tomllib.load(fh)["tool"][
            "maturin"
        ]["features"]
    return shapes


def report() -> int:
    declared = declared_features()
    plan = test_invocations()
    per_leg = {name: closure(names) for name, names in plan.items()}
    width = max(len(f) for f in declared)
    print(f"{len(declared)} features declared in Cargo.toml\n")
    for f in declared:
        where = [leg for leg, s in per_leg.items() if f in s]
        if where:
            print(f"  {f:<{width}}  test: {', '.join(where)}")
        else:
            print(f"  {f:<{width}}  compile-only — {NOT_TESTED.get(f, 'UNCOVERED')}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "list":
        print("\n".join(declared_features()))
        return 0
    if cmd == "legs":
        print("\n".join(legs()))
        return 0
    if cmd == "set":
        if len(argv) != 3:
            raise SystemExit("usage: ci_feature_matrix.py set <leg>")
        print(feature_set(argv[2]))
        return 0
    if cmd == "anchor-tests":
        print(" ".join(f"--test {n}" for n in anchor_tests()))
        return 0
    if cmd == "alone":
        print("\n".join(ALONE_COMPILE))
        return 0
    if cmd == "report":
        return report()
    if cmd == "check":
        return check()
    if cmd == "powerset":
        # CIRISPersist#1025 — the derived sets against the hand legs.
        import subprocess
        return subprocess.call(
            [sys.executable, str(Path(__file__).with_name("powerset_delta.py")), *argv[2:]],
            stdin=subprocess.DEVNULL,
        )
    raise SystemExit(f"unknown command {cmd!r}")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
