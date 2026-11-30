#!/usr/bin/env python3
"""v62: where each FederationDirectory method is called, grouped by kind of file.

Regenerate:  python3 scripts/v62_read_inventory.py > FSD/v62_release/READ_INVENTORY.tsv
Reads src/ only. A count is a count of `.name(` call sites, comments stripped.
"""
import re, sys, pathlib, collections

SRC = pathlib.Path("src")
trait = (SRC / "federation" / "mod.rs").read_text()
start = trait.index("pub trait FederationDirectory")
methods = sorted(set(re.findall(r"\n    (?:async )?fn ([a-z0-9_]+)\s*[<(]", trait[start:])))

def kind(p: str) -> str:
    n = pathlib.Path(p).name
    if "invariants" in n or n.endswith("_tests.rs") or "/tests/" in p or n in ("backend_suite.rs", "parity.rs"):
        return "test"
    if p.startswith("src/ask/") or p.startswith("src/present/"):
        return "new"
    if p in ("src/engine.rs",) or p.startswith("src/ffi/") or p.startswith("src/capsule"):
        return "host"
    if p.startswith("src/store/") or p in ("src/federation/mod.rs",):
        return "backend"
    return "module"

def strip(text: str) -> str:
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("//"))

files = {str(p): strip(p.read_text(errors="replace")) for p in SRC.rglob("*.rs")}
print("method\ttotal\ttest\thost\tmodule\tnew\tbackend\tmodule_files")
rows = []
for m in methods:
    pat = re.compile(r"\.%s\s*\(" % re.escape(m))
    by = collections.Counter(); mods = collections.Counter()
    for p, t in files.items():
        c = len(pat.findall(t))
        if c:
            k = kind(p); by[k] += c
            if k == "module": mods[p.replace("src/federation/", "")] += c
    tot = sum(by.values())
    if tot:
        rows.append((tot, m, by, mods))
for tot, m, by, mods in sorted(rows, reverse=True):
    top = " ".join(f"{f}:{c}" for f, c in mods.most_common(8))
    print(f"{m}\t{tot}\t{by['test']}\t{by['host']}\t{by['module']}\t{by['new']}\t{by['backend']}\t{top}")
