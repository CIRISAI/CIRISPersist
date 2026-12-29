#!/usr/bin/env python3
"""Which doors reach the functions that still answer "not yet"?

    cargo rustc --lib --features "<yours> ceg" -- --emit=mir=/tmp/lib.mir
    python3 design/ceg-store/step2/callers.py /tmp/lib.mir [EDGE_NAMES]     # writes NOT-YET-DOORS.md

The compiler's MIR names each call with its type and trait, so this is the compiler's word and not a search by name. A call
through a trait that the CEG backend has goes to the CEG backend; through any other trait it goes to every type that has it.
Checked against a run: of the 81 functions that the tests reached on the mirror, 77 are reached here (`--reached`), and the
other four are called by tests alone. What it does not see: features that are off (Python, Postgres), and which arm of a `match` is ever taken.

EDGE_NAMES: a file with the names that Edge's adapter calls, separated by white space.
"""
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC: dict[str, list[str]] = {}


def source(file: str) -> list[str]:
    if file not in SRC:
        SRC[file] = (ROOT / file).read_text().split("\n")
    return SRC[file]


def plain(path: str) -> str:
    """Without generic arguments, but `<T as Trait>` at the front stays."""
    out, depth, i = [], 0, 0
    front = path.startswith("<")
    while i < len(path):
        c = path[i]
        if c == "<" and not (i == 0 and front):
            depth += 1
        elif c == ">" and path[i - 1] not in "-=" and depth:
            depth -= 1
        elif not depth:
            out.append(c)
        i += 1
    return re.sub(r"::(?=::|$)|::(?=>)|::(?= as )", "", "".join(out))


def last(path: str) -> str:
    return path.replace("&", "").replace("mut ", "").strip().split("::")[-1].strip("() ")


IMPLS: dict[str, tuple[str, str]] = {}


def impl_of(where: str) -> tuple[str, str]:
    """(type, trait or "") of `file:line:col` where an impl block begins."""
    if where not in IMPLS:
        file, line = where.split(":")[:2]
        head = " ".join(source(file)[int(line) - 1:int(line) + 25]) if (ROOT / file).exists() else ""
        head = re.sub(r"^.*?\bimpl\b", "", head, count=1).split("{")[0].split(" where ")[0]
        if head.lstrip().startswith("<"):
            depth = 0
            for i, c in enumerate(head):
                depth += (c == "<") - (c == ">" and head[i - 1] not in "-=")
                if c == ">" and not depth:
                    head = head[i + 1:]
                    break
        head = plain(head.strip())
        m = re.match(r"(.*?) for (.*)", head)
        IMPLS[where] = (last(m[2]), last(m[1])) if m else (last(head), "")
    return IMPLS[where]


def key_of_definition(path: str) -> str:
    path = re.sub(r"::\{(closure|constant|impl)#\d+\}.*", "", path)
    if m := re.match(r".*<impl at ([^>]+)>::(\w+)", path):
        typ, trait = impl_of(m[1].split(": ")[0])
        return f"{typ}|{trait}|{m[2]}"
    return plain(path)


def keys_of_call(path: str) -> str:
    # an impl block in another module than its type: `rest::<impl CegBackend>::f`
    path = re.sub(r"<impl (?!at )(?:[^<>]*? for )?([\w:]+)[^>]*>::", r"\1::", path)
    path = plain(path)
    if m := re.match(r"<(.*) as (.*)>::(\w+)", path):
        return f"{last(m[1])}|{last(m[2])}|{m[3]}"
    return path


def read(mir: str):
    calls: dict[str, set[str]] = defaultdict(set)
    function = None
    call = re.compile(r"= ((?:<|[A-Za-z_]).*?)\((?:move|copy|const|\)|_)")
    value = re.compile(r"(?:const |= |move )((?:<[^=;]*?>::)?[A-Za-z_][\w:]*(?:::<[^;]*?>)?::\w+)(?:::<.*?>)? as ")
    with open(mir) as lines:
        for line in lines:
            if line.startswith("fn "):
                # `fn PATH(_1: ..`: the arguments begin at the first `(_1: ` or `()`
                head = re.split(r"\((?=_1: |\))", line[3:], maxsplit=1)[0]
                function = key_of_definition(head)
                calls[function]
            elif line.startswith("}"):
                function = None
            elif function and line.startswith("        "):
                if "->" in line and (m := call.search(line)):
                    calls[function].add(keys_of_call(m[1]))
                if " as " in line and "PointerCoercion" in line and (m := value.search(line)):
                    calls[function].add(keys_of_call(m[1]))
                for m in re.finditer(r"\{fn item|const ([\w:<> ]+::\w+)[,)]", line):
                    if m[1]:
                        calls[function].add(keys_of_call(m[1]))
    return calls


def pub_functions():
    """name -> files with a `pub fn` of that name, tests left out."""
    found = defaultdict(set)
    for file in (ROOT / "src").rglob("*.rs"):
        name = str(file.relative_to(ROOT))
        if re.search(r"/ffi/|tests?\.rs$|_tests|invariants|fixture|test_", name):
            continue
        for m in re.finditer(r"^\s*pub (?:const |async |unsafe )*fn (\w+)", file.read_text(), re.M):
            found[m[1]].add(name)
    return found


def main() -> int:
    """With `--reached` in place of the names: every function of the CEG backend that a door reaches, one a line. It is
    the check of this script: whatever the tests reached has to be there."""
    calls = read(sys.argv[1])
    edge = set(Path(sys.argv[2]).read_text().split()) if len(sys.argv) > 2 and sys.argv[2] != "--reached" else set()
    by_trait, inherent, free = defaultdict(set), defaultdict(set), defaultdict(set)
    for k in calls:
        if "|" in k:
            typ, trait, f = k.split("|")
            (by_trait[(trait, f)] if trait else inherent[(typ, f)]).add(k)
        else:
            free[k].add(k)
            free["::".join(k.split("::")[-2:])].add(k)
            free[k.split("::")[-1]].add(k)

    def goes_to(call: str) -> set[str]:
        if "|" in call:
            typ, trait, f = call.split("|")
            there = by_trait.get((trait, f), set())
            exact = f"{typ}|{trait}|{f}"
            if exact in there:
                return {exact}
            ceg = f"CegBackend|{trait}|{f}"
            if ceg in there:
                return {ceg}
            return there | free.get(f"{trait}::{f}", set())
        parts = call.split("::")
        if len(parts) > 1 and (parts[-2], parts[-1]) in inherent:
            return inherent[(parts[-2], parts[-1])]
        if call in calls:
            return {call}
        if len(parts) > 1:
            return free.get("::".join(parts[-2:]), set())
        return free.get(call, set())

    graph = {f: set().union(*(goes_to(c) for c in cs)) if cs else set() for f, cs in calls.items()}
    not_yet = {k for k, cs in calls.items() if k.startswith("CegBackend|") and any(last(c) == "not_yet" for c in cs)}
    # those that do something before they say it are not in the list of `shell.py not-yet`
    everything = "--reached" in sys.argv
    listed = set(re.findall(r"`(\w+)`", "".join(
        l for l in (ROOT / "design/ceg-store/step2/NOT-YET.md").read_text().split("\n") if l.startswith("| `"))))
    # what the engine asks of this backend by itself and not through a trait, and what says "not yet" on one way only
    beside = sorted(k.split("|")[2] for k in not_yet if k.split("|")[2] not in listed)
    not_yet = {k for k in not_yet if k.split("|")[2] in listed}
    if everything:
        not_yet = {k for k in calls if k.startswith("CegBackend||")}

    def reached(door: str, stop: str = r"(Sqlite|Postgres|Memory)\w*\|") -> set[str]:
        seen, todo, got = {door}, [door], set()
        while todo:
            f = todo.pop()
            if f in not_yet:
                got.add(f)
                if not everything:
                    continue
            for g in graph.get(f, ()):
                # another backend's body is not this backend's
                if g not in seen and not re.match(stop, g):
                    seen.add(g)
                    todo.append(g)
        return got

    pub = pub_functions()
    doors: dict[str, dict[str, set[str]]] = {n: defaultdict(set) for n in ("engine", "free", "other")}
    for f in calls:
        name = f.split("|")[-1].split("::")[-1]
        files = pub.get(name, set())
        if f.startswith("Engine||") and any(x.startswith("src/engine") for x in files):
            kind = "engine"
        elif f.startswith("CegBackend|") or re.match(r"(Sqlite|Postgres|Memory)\w*\|", f):
            continue
        elif any(re.match(r"src/(ask|present|federation/edition2)", x) for x in files):
            kind = "free"
        elif files:
            kind = "other"
        else:
            continue
        for g in reached(f):
            doors[kind][g.split("|")[2]].add(name)
    if everything:
        print("\n".join(sorted(set().union(*(d.keys() for d in doors.values())))))
        return 0
    called = {g.split("|")[2] for f, gs in graph.items() if not f.startswith("CegBackend|") for g in gs if g in not_yet}
    names = {k.split("|")[2]: "" for k in not_yet}
    for m in re.finditer(r"^\| `(\w+)` \| \d+ \| (.*) \|$", (ROOT / "design/ceg-store/step2/NOT-YET.md").read_text(), re.M):
        for f in re.findall(r"`(\w+)`", m[2]):
            names[f] = m[1]
    c = sorted(n for n in names if doors["engine"][n] or doors["free"][n])
    b = sorted(n for n in names if n not in c and (doors["other"][n] or n in called))
    a = sorted(n for n in names if n not in c and n not in b)

    def behind(n: str) -> set[str]:
        """What SQLite's version of `n` calls of the others."""
        seen, todo = set(), [k for k in calls if re.fullmatch(rf"SqliteBackend\|\w+\|{n}", k)]
        found = set()
        while todo:
            for g in graph.get(todo.pop(), ()):
                if g not in seen:
                    seen.add(g)
                    todo.append(g)
                    if g.count("|") == 2 and g.split("|")[2] in names and g.split("|")[0] in ("SqliteBackend", "CegBackend"):
                        found.add(g.split("|")[2])
        return found - {n}

    needs = {n: behind(n) for n in c}
    also = sorted(set().union(*needs.values()) - set(c))
    # who is known to call a door: Edge's lists, the Python bindings, a test
    ffi = "".join(f.read_text() for f in (ROOT / "src/ffi").rglob("*.rs"))
    tests = "".join(f.read_text() for f in (ROOT / "tests").rglob("*.rs"))

    def known(door: str) -> str:
        """`E`dge, `P`ython, `t`est."""
        says = ("E" if door in edge else "") + ("P" if re.search(rf"\b{door}\(", ffi) else "")
        return says + ("t" if re.search(rf"(?<!fn )\b{door}(::<[^>]*>)?\(", tests) else "")

    def group(n: str) -> str:
        if doors["engine"][n] or any(known(d) for d in doors["free"][n]):
            return "c1"
        return "c2" if doors["other"][n] else "c3"

    in_c = {k: [n for n in c if group(n) == k] for k in ("c1", "c2", "c3")}
    mark = lambda s: {f"{x} ({known(x)})" if known(x) else x for x in s}
    show = lambda s, n=4: ", ".join(f"`{x}`" for x in sorted(s)[:n]) + (f" and {len(s) - n} more" if len(s) > n else "")
    by_edge = [n for n in c if (doors["engine"][n] | doors["free"][n]) & edge]
    out = f"""# Which doors reach what still answers "not yet"

Made by `callers.py` from the compiler's MIR: do not change it by hand. {len(names)} functions.

| group | functions |
|---|---|
| (a) nothing in the crate calls it, but a backend's own functions | {len(a)} |
| (b) called, but from no `pub` function of `Engine`, `ask`, `present` or `edition2` | {len(b)} |
| (c) reached from one of these | {len(c)} |
| (c1) from a `pub` method of `Engine`, or from a function that a host is known to call | {len(in_c["c1"])} |
| (c2) from a `pub` function that another `pub` function of the crate reaches | {len(in_c["c2"])} |
| (c3) only from `pub` functions that nothing known calls | {len(in_c["c3"])} |
| of (c): from a door that Edge's adapter names | {len(by_edge)} |

Behind a door stands who is known to call it: `E` Edge's adapter, `P` the Python bindings, `t` a test. Without a letter nobody is
known to. The letters go by the door's name.

SQLite's versions of (c) call {len(also)} more of (a) and (b) inside: {show(also, 99) or "none"}. Whoever writes (c) in SQLite's way
needs them too.

A host can also call the traits themselves, through `Engine::backend()` or `Engine::federation_directory()`. No search in this
crate sees that. Edge's adapter names seven functions there, and all are written.

"Reached" means that there is a way through the code, not that a host ever takes it.

Beside these: {show(beside, 99) or "none"}. They are in no trait, or say "not yet" on one way through them.

## (c), from a door that Edge's adapter names

| function | trait | Edge's doors that reach it | SQLite's version also calls |
|---|---|---|---|
"""
    for n in by_edge:
        out += f"| `{n}` | `{names[n]}` | {show((doors['engine'][n] | doors['free'][n]) & edge)} | {show(needs[n]) or '-'} |\n"
    out += "\n## (c), the others\n\n| function | trait | group | `pub` of `Engine` | `pub` in `ask`, `present`, `edition2` | SQLite's version also calls |\n|---|---|---|---|---|---|\n"
    for n in [n for n in c if n not in by_edge]:
        out += f"| `{n}` | `{names[n]}` | {group(n)} | {show(mark(doors['engine'][n])) or '-'} | {show(mark(doors['free'][n])) or '-'} | {show(needs[n]) or '-'} |\n"
    out += "\n## (b)\n\n| function | trait | other `pub` functions that reach it |\n|---|---|---|\n"
    for n in b:
        out += f"| `{n}` | `{names[n]}` | {show(doors['other'][n]) or '-'} |\n"
    out += "\n## (a)\n\n" + ", ".join(f"`{n}`" for n in a) + "\n"
    (ROOT / "design/ceg-store/step2/NOT-YET-DOORS.md").write_text(out)
    print(f"{len(calls)} functions read; {len(names)} not yet: a {len(a)}, b {len(b)}, c {len(c)}, of c by Edge's doors {len(by_edge)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
