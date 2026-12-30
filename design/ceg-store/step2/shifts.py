#!/usr/bin/env python3
"""Do the tests that draw at random pass on the sound code under other seeds too?

    shifts.py FEATURES [FROM TO]        FEATURES as for cargo, with `ceg ceg-under-test`. Shifts FROM to TO, else 0 to 15.

A test that is red on the sound code finds every planted mistake, and one whose floor is met only by its own seed says little. So before a commit is
named these run whole under each `SHIFT` (`src/store/ceg/shift.rs`), with every failure and not only the first. A test program that dies counts as
failed. The last line counts, and the script ends with an error if one was red. It builds where the environment says (`CARGO_TARGET_DIR`).
"""
import collections
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
# every test of the new store: which of them draw is not kept by hand, for one that begins to draw would be forgotten
TESTS = "test(store::ceg::) or binary(/^ceg_/)"


def main():
    if len(sys.argv) not in (2, 4):
        sys.exit(__doc__)
    first, last = map(int, sys.argv[2:]) if len(sys.argv) == 4 else (0, 15)
    os.chdir(ROOT)
    programs = sorted(f[:-3] for f in os.listdir("tests") if re.fullmatch(r"ceg_\w+\.rs", f))
    cargo = ["cargo", "nextest", "run", "--color", "never", "--lib", *(a for p in programs for a in ("--test", p)), "--features", sys.argv[1]]
    if subprocess.run([*cargo, "--no-run"], stderr=subprocess.DEVNULL).returncode:
        sys.exit("it does not build")
    print("on", subprocess.check_output(["git", "describe", "--always", "--dirty", "--abbrev=40"], text=True).strip(), flush=True)
    red, ran = collections.defaultdict(list), 0
    for shift in range(first, last + 1):
        done = subprocess.run([*cargo, "--no-fail-fast", "-E", TESTS], env={**os.environ, "SHIFT": str(shift)}, stderr=subprocess.PIPE, text=True)
        failed = sorted(set(re.findall(r"^ +(?:FAIL|TIMEOUT|SIG\w+|ABORT) \[.*?\] (?:\([^)]*\) )?(.+)$", done.stderr, re.M)))
        summary = re.search(r"Summary .*?(\d+) tests? run", done.stderr)
        if not summary or done.returncode and not failed:
            sys.exit(f"shift {shift} did not run:\n" + done.stderr[-2000:])
        ran += 1
        print(f"shift {shift}: {summary[1]} tests, {len(failed)} red", *failed, sep="\n  ", flush=True)
        for test in failed:
            red[test].append(shift)
            said = done.stderr.split(test.split()[-1] + "'")
            print("\n".join("    " + line for line in said[1].splitlines()[:6]) if len(said) > 1 else "", flush=True)
    print(f"{ran} shifts, {len(red)} tests red" + "".join(f"; {t.split()[-1]} under {s}" for t, s in red.items()))
    sys.exit(bool(red))


main()
