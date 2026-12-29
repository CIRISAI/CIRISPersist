#!/usr/bin/env python3
"""Which functions of the two store traits does nothing call? Counted by name, not by type.

    python3 -I uncalled.py REPO LABEL=FOLDER ... > table.md      # a number on the error output

REPO is a checkout of Persist as it was before the removal. Each FOLDER is a checkout of a repository that uses Persist.

What it does:
- It reads the functions of `FederationDirectory` and `BlobStorage` from the traits themselves.
- It looks for each name as a whole word in Persist's Rust (`src`, `tests`, `benches`, `examples`), with comments and
  strings taken out, and in the other repositories' Rust (comments out, strings kept), Python, Kotlin, Swift and
  TypeScript (everything kept, so a name in a comment counts as a caller there: it errs to the side of keeping).
- The trait's own declaration and a backend's version of the same function are no callers. A call inside the body of
  another function of the two traits counts only if that other function has a caller itself ("through").
- The macros' bodies are read like all other text. A name that a macro puts together from pieces would not be found.
"""
import collections
import json
import re
import sys
from pathlib import Path


def strip(text, strings=False):
    """Comments and (unless asked) strings become blanks; lines stay."""
    out, i, n = [], 0, len(text)
    def blank(s): return re.sub(r"[^\n]", " ", s)
    pat = re.compile(r'//[^\n]*|/\*|(?:\bb|\bc)?r(#*)"|b?"|\'(?:\\.[^\']*|[^\\\'])\'', re.S)
    while True:
        m = pat.search(text, i)
        if not m: out.append(text[i:]); break
        out.append(text[i:m.start()]); t = m[0]
        if t.startswith("//") or t[0] == "'" : e = m.end()
        elif t == "/*":
            d, e = 1, m.end()
            while d and e < n:
                a = text.find("*/", e); b = text.find("/*", e)
                if a < 0: e = n; break
                if 0 <= b < a: d += 1; e = b + 2
                else: d -= 1; e = a + 2
        elif "r" in t:
            q = '"' + (m[1] or ""); e = text.find(q, m.end()); e = n if e < 0 else e + len(q)
        else:
            e = m.end()
            while e < n and text[e] != '"': e += 2 if text[e] == "\\" else 1
            e += 1
        s = text[m.start():e]
        out.append(s if strings and not t.startswith(("//","/*")) else blank(s)); i = e
    return "".join(out)

def close(t, i):
    d = 0
    for j in range(i, len(t)):
        if t[j] == "{": d += 1
        elif t[j] == "}":
            d -= 1
            if not d: return j + 1
    return len(t)

def block(t, head):
    m = re.search(head, t); assert m, head
    s = t.index("{", m.end() - 1); return m.start(), close(t, s)

FN = re.compile(r"\bfn\s+(\w+)")
def fns(t, a, b):
    """functions at depth 1 of the block [a,b): name, start of `fn`, end"""
    i = t.index("{", a) + 1; r = []
    while True:
        m = FN.search(t, i, b)
        if not m: return r
        j = m.end(); d = 0
        while True:
            c = t[j]
            if c in "([": d += 1
            elif c in ")]": d -= 1
            elif c == ";" and d == 0: j += 1; body = False; break
            elif c == "{" and d == 0: j = close(t, j); body = True; break
            j += 1
        r.append((m[1], m.start(), j, body)); i = j

REPO = Path(sys.argv[1])
TRAITS = {"FederationDirectory": "src/federation/mod.rs", "BlobStorage": "src/federation/blobs.rs"}
files = {}
for sub in ("src", "tests", "benches", "examples"):
    for p in sorted((REPO / sub).rglob("*.rs")): files[str(p.relative_to(REPO))] = strip(p.read_text())
names, own = {}, collections.defaultdict(list)       # own: file -> spans whose *definition* is the store's
for tr, f in TRAITS.items():
    a, b = block(files[f], r"pub trait " + tr + r"\b[^{;]*\{")
    for n, s, e, body in fns(files[f], a, b): names[(tr, n)] = (f, s, e, body)
for f, t in files.items():
    for m in re.finditer(r"\bimpl\b[^{;]*?\b(FederationDirectory|BlobStorage)\s+for\s+(\w+)\s*\{", t):
        a, b = m.start(), close(t, m.end() - 1); own[f].append((m[1], m[2], a, b))
# test regions: #[cfg(test)] / cfg(all(test..)) items
tests = {}
def is_testfile(f): return f.startswith(("tests/",)) or re.search(r"(_invariants|_tests?|/tests|_witnesses|_vectors)\.rs$", f) or "/tests/" in f
gated = set()
for f, t in files.items():
    r = []
    for m in re.finditer(r"#\s*\[cfg\((?:all\(\s*)?test\b", t):
        j = t.index("]", m.end())
        k = re.compile(r"[{;]").search(t, j)
        if k:
            mm = re.search(r"\bmod\s+(\w+)\s*;", t[j:k.end()])
            if mm: gated.add((f, mm[1]))
            r.append((m.start(), close(t, k.start()) if t[k.start()] == "{" else k.end()))
    tests[f] = r
for f, mod in gated:
    base = Path(f).parent if Path(f).name in ("mod.rs", "lib.rs") else Path(f).with_suffix("")
    raw = (REPO / f).read_text(); pm = re.search(r'#\[path\s*=\s*"([^"]+)"\]\s*(?:pub(?:\([a-z]+\))?\s+)?mod\s+' + mod + r"\s*;", raw)
    cands = [str(Path(f).parent / pm[1])] if pm else [str(base / (mod + ".rs")), str(base / mod / "mod.rs")]
    for c in cands:
        if c in files: tests[c] = [(0, len(files[c]))]
        d = c[:-len("/mod.rs")] if c.endswith("/mod.rs") else c[:-3]
        for g in files:
            if g.startswith(d + "/"): tests[g] = [(0, len(files[g]))]
word = re.compile(r"\b(" + "|".join(sorted({n for _, n in names}, key=len, reverse=True)) + r")\b")
STORE = lambda f: f.startswith("src/store/") or f == "src/federation/directory_double.rs"
hits = collections.defaultdict(list)   # name -> (kind, file, line, enclosing trait fn, defining)
for f, t in files.items():
    tspans = [(s, e, k[1]) for k, (ff, s, e, _) in names.items() if ff == f]
    ispans = []
    for tr, ty, a, b in own[f]: ispans += [(s, e, n) for n, s, e, _ in fns(t, a, b)]
    for m in word.finditer(t):
        n, p = m[1], m.start()
        isdef = re.search(r"\bfn\s+$", t[max(0, p - 20):p]) is not None
        inside = next((x for s, e, x in tspans + ispans if s <= p < e), None)
        if inside == n and isdef: continue
        test = is_testfile(f) or any(s <= p < e for s, e in tests[f])
        kind = ("bench" if f.startswith(("benches/", "examples/")) else "test" if test else "trait" if inside else "store" if STORE(f) else "code")
        after = t[m.end():m.end() + 1]
        hits[n].append((kind, f, t.count("\n", 0, p) + 1, inside, isdef))
ext = collections.defaultdict(list)
for arg in sys.argv[2:]:
    lab, root = arg.split("=")
    for p in sorted(Path(root).rglob("*")):
        if p.suffix not in (".rs", ".py", ".pyi", ".kt", ".swift", ".ts", ".js", ".udl") or "/.git/" in str(p) or not p.is_file():
            continue
        t = p.read_text(errors="replace")
        if p.suffix == ".rs":
            t = strip(t, strings=True)
        for m in word.finditer(t):
            ext[m[1]].append((lab, str(p.relative_to(root)), t.count("\n", 0, m.start()) + 1))

call, live, through = collections.defaultdict(set), set(), {}
for n in {n for _, n in names}:
    for kind, _f, _l, inside, isdef in hits[n]:
        if isdef:
            continue
        if kind in ("code", "bench", "store"):
            live.add(n)
        elif kind == "trait" and inside != n:
            call[inside].add(n)
    if ext[n]:
        live.add(n)
todo = sorted(live)
while todo:
    a = todo.pop()
    for b in sorted(call[a] - live):
        live.add(b)
        through[b] = a
        todo.append(b)
# Tests that are not the store's own and use the function to set a scene. Read, one by one.
SCENE = {"put_edition2_object", "put_at_rest_grant", "clear_active_halt", "held_blob_claim_window"}
# Named by evidence/cc_impl.tsv as the proof of a claim of the Constitution, and what only makes sense with them.
CLAIM = {"run_consent_sla_watch", "list_consent_revocation_promotion_overdue", "list_consent_revocations", "put_delivery_receipt",
         "list_delivery_receipts_for", "list_stored_delivery_receipts_for", "list_key_plane_wire_hashes_since"}
# Code of Persist whose only caller is a function that goes: it goes too, so a call from it is no caller.
WITH = {"list_stranded_blob_epochs": "rebind_stranded_for_authors", "rebind_blob_epoch_minter_cas": "rebind_stranded_for_authors",
        "stream_key_state": "held_owner"}
# Called by the doors of tag A (branch ceg-store/doors-a-on-639, src/engine/piece_doors.rs), which come next.
SOON = {"get_blob_range"}
count = collections.Counter()
rows = []
for (tr, n), (f, s, _e, _b) in sorted(names.items(), key=lambda x: (x[0][0], x[0][1])):
    at = lambda xs: ", ".join(f"`{a}:{b}`" for a, b in xs[:2]) + (f" and {len(xs) - 2} more" if len(xs) > 2 else "")
    here = [(h[1], h[2]) for h in hits[n] if h[0] in ("code", "bench") and not h[4]]
    store = [(h[1], h[2]) for h in hits[n] if h[0] == "store" and not h[4]]
    tests = [(h[1], h[2]) for h in hits[n] if h[0] == "test" and not h[4]]
    who = []
    if here: who.append("Persist " + at(here))
    if store: who.append("the store's own code " + at(store))
    for lab in dict.fromkeys(e[0] for e in ext[n]):
        who.append(f"{lab} " + at([(a, b) for l, a, b in ext[n] if l == lab]))
    if n in through: who.append(f"only through `{through[n]}`")
    dead = sorted(a for a in call if n in call[a] and a not in live)
    if n in WITH: end = "goes"
    elif n in SOON: end = "stays: tag A"
    elif n in live: end = "stays"
    elif n in SCENE: end = "stays: tests"
    elif n in CLAIM: end = "waits: evidence"
    else: end = "goes"
    if n in WITH:
        who.append(f"only `{WITH[n]}`, whose only caller goes")
    if n not in live:
        who.append("none" + (", but " + ", ".join(f"`{d}`" for d in dead) + ", which has none itself" if dead else ""))
        if tests: who.append("tests " + at(tests))
    count[end] += 1
    rows.append(f"| {end} | `{n}` | {'directory' if tr[0] == 'F' else 'blobs'} | {'; '.join(who)} |")
order = {"goes": 0, "waits: evidence": 1, "stays: tests": 2, "stays: tag A": 3, "stays": 4}
print("| | function | trait | callers |\n|---|---|---|---|")
print("\n".join(sorted(rows, key=lambda r: order[r.split("|")[1].strip()])))
print(len(names), dict(count), file=sys.stderr)
