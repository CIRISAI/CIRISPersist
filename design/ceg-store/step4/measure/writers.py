"""For each table that is left open (`Host` in `src/store/moving/tables.rs`): the functions of the SQLite side that write it, and the doors that Python
calls from which one of them is reached. By name only: a call is any `name(` in a body, so a common name joins too much. What it finds is a lead to read."""
import collections, glob, os, re, sys
root = os.path.dirname(os.path.abspath(__file__)) + "/../../../../"
tables = re.findall(r'^        \("(\w+)", Host\((?:Group::)?(\w+)\)\),$', open(root + "src/store/moving/tables.rs").read(), re.M)
bodies = collections.defaultdict(list)  # name -> (file, line, body, is a door of Python)
for f in glob.glob(root + "src/**/*.rs", recursive=True):
    short = f[len(root):]
    if re.search(r"postgres|invariants|test|store/moving", short):
        continue
    text = open(f).read()
    text = re.sub(r"\n#\[cfg\((?:all\()?test\b.*\n(?:#.*\n)*(?:pub(?:\(\w+\))? )?mod \w+ \{[\s\S]*?\n\}", lambda m: "\n" * m[0].count("\n"), text)
    starts = [m for m in re.finditer(r"^( *)(?:pub(?:\([\w: ]+\))? )?(?:const )?(?:async )?(?:unsafe )?(?:extern \"C\" )?fn (\w+)", text, re.M)]
    for m in starts:
        end = re.compile(r"^" + m[1] + r"\}$|;$", re.M)
        brace = text.find("{", m.end())
        semi = re.compile(r";\s*$", re.M).search(text, m.end())
        if brace < 0 or (semi and semi.start() < brace):
            continue
        e = re.compile(r"^" + m[1] + r"\}", re.M).search(text, brace)
        body = text[brace:e.end() if e else len(text)]
        python = short.startswith("src/ffi/pyo3") and m[1] == "    "
        bodies[m[2]].append((short, text[:m.start()].count("\n") + 1, re.sub(r"//.*", "", body), python))
calls = collections.defaultdict(set)
for name, all_of in bodies.items():
    for _, _, body, _ in all_of:
        for c in set(re.findall(r"\b(\w+)(?:::<[^>]*>)?\(", body)):
            if c in bodies and c != name:
                calls[c].add(name)
# a name of one word (`write`, `finish`) joins everything with everything: a way goes through none
COMMON = {n for n in bodies if "_" not in n.strip("_")}
group = sys.argv[1:]
for table, g in tables:
    if group and g not in group and table not in group:
        continue
    write = re.compile(r"(?:INSERT (?:OR \w+ )?INTO|UPDATE|DELETE FROM|REPLACE INTO)\s+(?:main\.)?" + table + r"\b")
    first = {n: [f"{f}:{l}" for f, l, b, _ in all_of if write.search(b)] for n, all_of in bodies.items()}
    first = {n: w for n, w in first.items() if w}
    way, queue = {n: None for n in first}, list(first)
    while queue:
        n = queue.pop(0)
        if n in COMMON and way[n] is not None:
            continue
        for c in sorted(calls[n]):
            if c not in way:
                way[c] = n
                queue.append(c)
    print(f"{table} ({g})")
    print("   written by", ", ".join(f"{n} ({w[0]})" for n, w in first.items()) or "nothing found")
    doors = [n for n in way if any(p for *_, p in bodies[n])]
    for d in sorted(doors)[:12]:
        chain, x = [d], way[d]
        while x:
            chain.append(x)
            x = way[x]
        print("   door", " > ".join(chain))
    if len(doors) > 12:
        print("   and", len(doors) - 12, "more")
    if not doors and first:
        print("   no door of Python; inside the crate called by", ", ".join(sorted(n for n in way if way[n])) or "nothing found")
