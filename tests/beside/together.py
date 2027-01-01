#!/usr/bin/env python3
"""Add what several long runs of tests/beside.rs counted, and ask the floors of all of them together.

    together.py RUNS floors.txt COUNTS...      RUNS: how many files there have to be. BESIDE_COUNTS_OUT wrote them.

One run is asked for what comes often alone (`totals.rs`, SELDOM). What comes a few times in 100,000 steps can stay out of a run by chance, and
not out of ten: then no run compared it.
"""
import sys


def lines(path):
    with open(path, encoding="utf-8") as f:
        for line in f.read().splitlines():
            if line and not line.startswith("#"):
                n, what = line.split(" ", 1)
                yield int(n), what.rstrip()


def main(runs, floors, *counts):
    if len(counts) != int(runs):
        sys.exit(f"{len(counts)} runs are here, and it has to be {runs}")
    steps, have = 0, {}
    for path in counts:
        each = lines(path)
        n, what = next(each)
        assert what == "steps", path
        steps += n
        for n, what in each:
            have[what] = have.get(what, 0) + n
    few, floors = [], dict((what, n) for n, what in lines(floors))
    for what, n in floors.items():
        least, is_ = n * 3 * steps // 500_000, have.get(what, 0)
        if n < 8:
            print(f"{is_:6}  at least {least:3}  {what}")
        if is_ < least:
            few.append(what)
    print(f"{len(floors)} kinds, {steps} steps in {runs} runs; too little: {few or 'nothing'}")
    return 1 if few or steps < 100_000 * int(runs) else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
