#!/usr/bin/env python3
"""The count: which functions of the CEG backend the tests reach, and which tests pass on it.

    count.py NOTES SQLITE_LOG MIRROR_LOG SHELL_LOG              # the tables, in Markdown
    count.py NOTES SQLITE_LOG MIRROR_LOG SHELL_LOG --tests DIR  # and in DIR the names of the tests of each kind
    count.py now NOTES LOG                                      # where the backend stands: one number, and what stops the rest
    count.py files                                              # the files with marked tests, as `cargo nextest run` takes them
    count.py check LOG                                          # after a run of the marked tests alone: each of them has to fail

NOTES is the file that CIRIS_CEG_NOT_YET named in the run on the mirror (`shell.py mirror`), where a test goes its whole
way. Logs and notes of several runs can be put one after the other in one file.
The logs are of `cargo nextest run --no-fail-fast --status-level all`: on SQLite, on the mirror, and on the backend as
it is. STEP2.md has the commands.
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


def now(notes_file: str, log_file: str) -> int:
    """After a run on the backend as it is: how many tests that take an address pass, and what stops the others."""
    notes, log = read_notes(notes_file), read_log(log_file)
    opened = {t for t, fs in notes.items() if OPENED in fs and log.get(t, "SKIP") != "SKIP"}
    passed = {t for t in opened if log[t] == "PASS"}
    others = {t for t, end in log.items() if t not in opened and end not in ("PASS", "SKIP")}
    print(f"{len(passed)} of {len(opened)} tests that take an address pass")
    print(f"{len(others)} tests that take none fail: {', '.join(sorted(others)) or 'none'}")
    # a caller often goes on after a "not yet", so the first one is not always what stopped the test: it is a hint
    first = collections.Counter(next((f for f in notes[t] if f != OPENED), "no function is missing") for t in opened - passed)
    asked = collections.Counter(f for t in opened - passed for f in {f for f in notes[t] if f != OPENED})
    print("\n| missing function | first for | asked for by |\n|---|---|---|")
    for f, n in sorted(first.items() | {(f, 0) for f in asked if f not in first}, key=lambda x: (-x[1], -asked[x[0]], x[0])):
        print(f"| `{f}` | {n} | {asked[f] or '-'} |")
    left = sorted(t for t in opened - passed if set(notes[t]) == {OPENED})
    print("\nfail with no function missing:", *left, sep="\n  ")
    return 0


MARK = re.compile(
    r'#\[cfg_attr\(\s*feature = "ceg-under-test",\s*ignore = "([^"]+)"\s*\)\]\s*(?:#\[[^\]]*\]\s*)*(?:(?:pub )?(?:async )?fn )?(\w+)'
)


def files() -> int:
    """Where the marked tests are: the library and some of the test files."""
    root = HERE.parents[2]
    lib = any(MARK.search(f.read_text()) for f in (root / "src").rglob("*.rs"))
    tests = {f.relative_to(root / "tests").parts[0].removesuffix(".rs") for f in (root / "tests").rglob("*.rs") if MARK.search(f.read_text())}
    print(*["--lib"] * lib, *(f"--test {t}" for t in sorted(tests)))
    return 0


def check(log_file: str) -> int:
    """The tests that ask for SQLite itself are marked where they stand, each with its reason. Red if one of them passes or did not run: so no mark stays that
    is not needed. LOG is of `cargo nextest run --run-ignored ignored-only`, with other tests in it that are ignored for other reasons."""
    root = HERE.parents[2]
    marked = {name: why for d in ("src", "tests") for f in sorted((root / d).rglob("*.rs")) for why, name in MARK.findall(f.read_text())}
    # a macro makes a module of the name, with a test for each store in it
    ends = {part: end for test, end in read_log(log_file).items() for part in test.split(" ")[1].split("::") if not test.endswith("::postgres")}
    wrong = [f"{name}: {'passes, so take its mark away' if ends.get(name) == 'PASS' else 'did not run'}" for name in sorted(marked) if ends.get(name, "SKIP") in ("PASS", "SKIP")]
    for why, n in sorted(collections.Counter(marked.values()).items()):
        print(f"{n} marked: {why}")
    print(*(wrong or [f"each of the {len(marked)} fails"]), sep="\n")
    return bool(wrong) or not marked


def main() -> int:
    if sys.argv[1:2] == ["files"]:
        return files()
    if sys.argv[1:2] == ["check"]:
        return check(sys.argv[2])
    if sys.argv[1:2] == ["now"]:
        return now(sys.argv[2], sys.argv[3])
    args = [a for a in sys.argv[1:] if a != "--tests"]
    notes, sqlite, mirror, shell = read_notes(args[0]), read_log(args[1]), read_log(args[2]), read_log(args[3])
    group, traits, size = {}, collections.defaultdict(set), collections.Counter()
    listing = subprocess.run([sys.executable, str(HERE / "shell.py"), "list"], capture_output=True, text=True, check=True)
    for line in listing.stdout.split("\n"):
        if line:
            trait, function, g = line.split(" ")
            size[g] += function not in group
            group.setdefault(function, g)
            traits[function].add(trait)
    where = lambda f: group.get(f, "asked by the engine only")
    good = {t for t, end in sqlite.items() if end == "PASS"}
    ran = good & {t for t, end in mirror.items() if end != "SKIP"}
    opened = {t for t in ran if OPENED in notes.get(t, [])}
    through = {t for t in opened if mirror[t] == "PASS"}
    needs = {t: {f for f in notes[t] if f != OPENED} for t in opened}
    kinds = {
        "take an address": opened,
        "take an address and pass on the mirror": through,
        "take an address and fail on the mirror": opened - through,
        "take an address and pass on the backend as it is": {t for t in opened if shell.get(t) == "PASS"},
        "take an address and were not run on the backend as it is": {t for t in opened if t not in shell},
        "take no address": ran - opened,
        "take no address and fail on the mirror": {t for t in ran - opened if mirror[t] != "PASS"},
        "pass on SQLite and were not run on the mirror": good - ran,
        "do not pass on SQLite here": {t for t, end in sqlite.items() if end not in ("PASS", "SKIP")},
    }
    print("| tests that | |\n|---|---|")
    for name, tests in kinds.items():
        print(f"| {name} | {len(tests)} |")

    reach, first = collections.Counter(), collections.Counter()
    for t, fs in needs.items():
        reach.update(fs)
        first.update([next(f for f in notes[t] if f != OPENED)] if fs else [])
    print("\n| group | functions in it | reached | tests that reach it |\n|---|---|---|---|")
    order = [g for g in ("rows", "keys", "fold", "erase", "sealed", "blobs", "rest", "audit") if size[g]]
    for g in [*order, *sorted({where(f) for f in reach} - set(order))]:
        mine = {f for f in reach if where(f) == g}
        print(f"| {g} | {size[g] or '-'} | {len(mine)} | {sum(1 for fs in needs.values() if mine & fs)} |")

    print("\n| when these groups are written | tests that have all they reach |\n|---|---|")
    for n in range(len(order) + 1):
        have = set(order[:n])
        # what only the engine asks is in the files of rest, blobs and audit: it comes last here
        enough = sum(1 for t in through if all(where(f) in have or (n == len(order)) for f in needs[t]))
        print(f"| {' + '.join(order[:n]) or 'none'} | {enough} |")
    print("\n| when all groups are written but this one | tests that have all they reach |\n|---|---|")
    for g in order:
        print(f"| {g} | {sum(1 for t in through if all(where(f) != g for f in needs[t]))} |")

    print("\n| written next | functions so far | tests that have all they reach |\n|---|---|---|")
    left, have = {t: set(needs[t]) for t in through}, set()
    while any(left.values()):
        missing = collections.Counter(frozenset(fs) for fs in left.values() if fs)
        # the step that lets the most tests through for each function in it
        gain = lambda step: sum(n for fs, n in missing.items() if fs <= step) / len(step)
        step = max(sorted(missing, key=sorted), key=gain)
        have |= step
        left = {t: fs - have for t, fs in left.items()}
        names = ", ".join(f"`{f}`" for f in sorted(step))
        print(f"| {names} | {len(have)} | {sum(1 for fs in left.values() if not fs)} |")

    print("\n| function | group | trait | reached by | first for |\n|---|---|---|---|---|")
    for f in sorted(reach, key=lambda f: (-reach[f], f)):
        print(f"| `{f}` | {where(f)} | {', '.join(sorted(traits[f])) or 'none'} | {reach[f]} | {first[f] or ''} |")
    print("\n| groups a test asks | tests | functions a test asks: least, middle, most |\n|---|---|---|")
    asks = collections.defaultdict(list)
    for t in opened:
        asks[len({where(f) for f in needs[t]})].append(len(needs[t]))
    for n, counts in sorted(asks.items()):
        counts.sort()
        print(f"| {n} | {len(counts)} | {counts[0]}, {counts[len(counts) // 2]}, {counts[-1]} |")
    if "--tests" in sys.argv:
        out = Path(args[4])
        out.mkdir(parents=True, exist_ok=True)
        for name, tests in kinds.items():
            (out / f"{re.sub(r'[^a-z]+', '-', name.lower())}.txt").write_text("".join(t + "\n" for t in sorted(tests)))
        # how many functions of each group each test asks for
        table = "test\tall\t" + "\t".join(order) + "\ton the mirror\n"
        for t in sorted(opened):
            each = collections.Counter(where(f) for f in needs[t])
            table += f"{t}\t{len(needs[t])}\t" + "\t".join(str(each[g]) for g in order) + f"\t{mirror[t]}\n"
        (out / "asks.tsv").write_text(table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
