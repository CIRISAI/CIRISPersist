#!/usr/bin/env python3
"""Summarise an interleaved A/B bench run: ranges across rounds, disjoint or not.

Input: a directory of `round-<N>-<side>.txt` files, each the output of one
`cargo bench ... -- --output-format bencher` run (side is `before` or `after`).
Lines look like `test group/id ... bench:   12345 ns/iter (+/- 120)`.

Per bench and side, the figure of a round is that round's reported ns/iter.
The summary prints min..max across rounds and the median, and says whether the
two sides' ranges are disjoint. A median difference with overlapping ranges is
NOT a result (CIRISPersist#728's method note), and is printed as "overlap".

Usage: bench_ab.py <dir> [--md <out.md>]
"""
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

LINE = re.compile(r"^test (\S+) \.\.\. bench:\s+([\d,]+) ns/iter")
FILE = re.compile(r"^round-(\d+)-(before|after)\.txt$")


def fmt(ns: float) -> str:
    if ns >= 1e9:
        return f"{ns / 1e9:.3f} s"
    if ns >= 1e6:
        return f"{ns / 1e6:.3f} ms"
    if ns >= 1e3:
        return f"{ns / 1e3:.3f} us"
    return f"{ns:.1f} ns"


def main() -> int:
    args = sys.argv[1:]
    out_md = None
    if "--md" in args:
        i = args.index("--md")
        out_md = Path(args[i + 1])
        del args[i : i + 2]
    root = Path(args[0])
    data: dict[str, dict[str, list[float]]] = defaultdict(lambda: {"before": [], "after": []})
    rounds = set()
    for p in sorted(root.glob("round-*-*.txt")):
        m = FILE.match(p.name)
        if not m:
            continue
        rounds.add(int(m.group(1)))
        for line in p.read_text(errors="replace").splitlines():
            lm = LINE.match(line)
            if lm:
                data[lm.group(1)][m.group(2)].append(float(lm.group(2).replace(",", "")))
    rows = []
    rows.append(f"Rounds: {len(rounds)}. Each cell is min..max of the per-round ns/iter (median).")
    rows.append("")
    rows.append("| bench | before | after | after/before (medians) | ranges |")
    rows.append("|---|---|---|---|---|")
    for name in sorted(data):
        b, a = data[name]["before"], data[name]["after"]
        if not b or not a:
            only = b or a
            cell = f"{fmt(min(only))}..{fmt(max(only))} ({fmt(statistics.median(only))})"
            if b:
                rows.append(f"| {name} | {cell} | | | before only (n={len(b)}) |")
            else:
                rows.append(f"| {name} | | {cell} | | after only (n={len(a)}) |")
            continue
        bmin, bmax, bmed = min(b), max(b), statistics.median(b)
        amin, amax, amed = min(a), max(a), statistics.median(a)
        disjoint = amax < bmin or bmax < amin
        ratio = amed / bmed if bmed else float("nan")
        rows.append(
            f"| {name} | {fmt(bmin)}..{fmt(bmax)} ({fmt(bmed)}) "
            f"| {fmt(amin)}..{fmt(amax)} ({fmt(amed)}) | {ratio:.3g}x "
            f"| {'DISJOINT' if disjoint else 'overlap'} (n={len(b)}/{len(a)}) |"
        )
    text = "\n".join(rows) + "\n"
    print(text)
    if out_md:
        out_md.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
