#!/usr/bin/env python3
"""The count: which functions of the CEG backend the tests reach, and which tests pass on it.

    count.py <notes> <nextest log on SQLite> <nextest log on the CEG store>     # the tables, in Markdown
    count.py ... --tests DIR    # beside them, in DIR: the names of the tests of each kind, one file each

The notes are the file that CIRIS_CEG_NOT_YET named. The logs are of
`cargo nextest run --no-fail-fast --status-level all`. STEP2.md has the commands.
"""
import collections
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OPENED = "@address"  # not a function: the switch opened a store for an SQLite address


def read_log(path: str) -> dict[str, str]:
    """test -> how it ended. The last word on a test counts."""
    ends = {}
    line_of = re.compile(r"^\s*(PASS|FAIL|TIMEOUT|SIG\w+|ABORT|LEAK|SKIP)\s+\[.*?\]\s+(?:\(.*?\)\s+)?(\S+)\s+(\S+)\s*$")
    for line in Path(path).read_text(errors="replace").split("\n"):
        if m := line_of.match(line):
            binary = m[2].split("::", 1)[1] if "::" in m[2] else "lib"
            end = "PASS" if m[1] == "LEAK" else m[1]
            ends[f"{binary} {m[3]}"] = end
    return ends


def read_notes(path: str) -> dict[str, list[str]]:
    """test -> the functions it asked for, in order."""
    calls = collections.defaultdict(list)
    for line in Path(path).read_text(errors="replace").split("\n"):
        if line.count("\t") != 4:
            continue
        function, _process, test, _thread, program = line.split("\t")
        binary = re.sub(r"-[0-9a-f]{16}(\.exe)?$", "", program)
        calls[f"{'lib' if binary == 'ciris_persist' else binary} {test}"].append(function)
    return calls


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--tests"]
    notes, before, after = read_notes(args[0]), read_log(args[1]), read_log(args[2])
    group, traits = {}, collections.defaultdict(set)
    listing = subprocess.run([sys.executable, str(HERE / "shell.py"), "list"], capture_output=True, text=True, check=True)
    for line in listing.stdout.split("\n"):
        if line:
            trait, function, g = line.split(" ")
            group.setdefault(function, g)
            traits[function].add(trait)
    both = {t for t in after if before.get(t) == "PASS" and after[t] != "SKIP"}
    opened = {t for t in both if OPENED in notes.get(t, [])}
    asked = {t: [f for f in fs if f != OPENED] for t, fs in notes.items() if t in both}
    asked = {t: fs for t, fs in asked.items() if fs}
    passed = {t for t in both if after[t] == "PASS"}
    kinds = {
        "take an address and pass on the shell": opened & passed,
        "take an address and do not pass yet": opened - passed,
        "never open a store by an SQLite address": both - opened,
        "never open one by address, and fail now": both - opened - passed,
        "passed on SQLite and were not run on the CEG store": {t for t in before if before[t] == "PASS"} - set(after),
        "do not pass on SQLite here": {t for t in before if before[t] not in ("PASS", "SKIP")},
    }
    print("| tests that | |\n|---|---|")
    for name, tests in kinds.items():
        print(f"| {name} | {len(tests)} |")
    reach, first = collections.Counter(), collections.Counter()
    for fs in asked.values():
        reach.update(set(fs))
        first[fs[0]] += 1
    where = lambda f: group.get(f, "asked by the engine only")
    print("\n| group | functions in it | reached | tests that reach it | tests that stop at it first |\n|---|---|---|---|---|")
    for g in sorted(set(group.values()) | {where(f) for f in reach}):
        mine = {f for f in reach if where(f) == g}
        touch = sum(1 for fs in asked.values() if mine & set(fs))
        stop = sum(n for f, n in first.items() if f in mine)
        print(f"| {g} | {sum(1 for x in group.values() if x == g)} | {len(mine)} | {touch} | {stop} |")
    print("\n| function | group | trait | first | reached by |\n|---|---|---|---|---|")
    for f in sorted(reach, key=lambda f: (-first[f], -reach[f], f)):
        print(f"| `{f}` | {where(f)} | {', '.join(sorted(traits[f])) or 'none'} | {first[f]} | {reach[f]} |")
    if "--tests" in sys.argv:
        out = Path(args[3])
        out.mkdir(parents=True, exist_ok=True)
        for name, tests in kinds.items():
            (out / f"{re.sub(r'[^a-z]+', '-', name.lower())}.txt").write_text("".join(t + "\n" for t in sorted(tests)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
