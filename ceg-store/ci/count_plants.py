#!/usr/bin/env python3
"""Adds up what the slices of `fork-plants.yml` said.

    python3 ci/count_plants.py <the folder with their texts>

Each slice says at its end how many mistakes it planted and how many were found. Here every slice has to be there, each list has to be whole
under both seeds, and all have to be found; else this ends with an error. A slice that was cut off has no last line, and is named.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLICES = {"log-open": 12, "log-words": 12, "proof": 3, "tool": 3, "index": 3, "store": 3}


def whole(name):
    """How many mistakes the list has, by the list itself."""
    if name.startswith("log-"):
        text = open(f"{HERE}/tests/log_breakages.py", encoding="utf-8").read()
        lists = {}
        exec(text[text.index("OPEN = ["):text.index("if sys.platform")], lists)
        return len(lists["OPEN" if name == "log-open" else "WORDS"])
    return None


def main():
    said = sys.argv[1]
    here = set(os.listdir(said)) if os.path.isdir(said) else set()
    good = True
    print("| list | seed | planted | found |\n|---|---|---|---|")
    others = []
    for name, slices in SLICES.items():
        for shift in "01":
            planted = found = 0
            for n in range(1, slices + 1):
                file = f"{name}-{shift}-{n}.txt"
                lines = open(f"{said}/{file}", encoding="utf-8").read().splitlines() if file in here else []
                last = [x for x in lines if re.search(r"\d+ planted, \d+ found", x)]
                if not last:
                    others.append(f"no result: {file}")
                    good = False
                    continue
                of_it = re.search(r"(?:(\d+) in the list, )?(\d+) planted, (\d+) found", last[-1])
                there, seen = int(of_it[1] or of_it[2]), int(of_it[3])
                planted, found = planted + there, found + seen
                if there != seen:
                    others += [f"{file}: {x[:300]}" for x in lines if re.match(r"(NOT |BROKEN|DOES NOT|ENDED|did not fit|not found|FAILS|SAYS|NO TEST)", x)]
            total = whole(name)
            print(f"| {name} | {shift} | {planted}{f' of {total}' if total else ''} | {found} |")
            good = good and planted == found > 0 and (total is None or planted == total)
    print("\n" + "\n".join(f"- {x}" for x in others) if others else "")
    print("\nAll were found." if good else "\n**Not all were found.**")
    sys.exit(0 if good else 1)


main()
