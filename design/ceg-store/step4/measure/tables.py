"""Every table of the SQLite store of 63.9.0 and what the move does with it, from `src/store/moving/tables.rs`. With `--earlier`: the tables that
nobody writes, who reads them, whether a row can hold text, and their columns of text. Fails if the list and the migrations differ."""
import collections, glob, os, re, sqlite3, sys
root = os.path.dirname(os.path.abspath(__file__)) + "/../../../../"
db = sqlite3.connect(":memory:")
for f in sorted(glob.glob(root + "migrations/sqlite/lens/V*.sql"), key=lambda f: int(re.search(r"V(\d+)__", f)[1])):
    db.executescript(open(f).read())
made = {n for (n,) in db.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%'")}
listed = dict(re.findall(r'^        \("(\w+)", (.*)\),$', open(root + "src/store/moving/tables.rs").read(), re.M))
assert set(listed) == made, set(listed) ^ made
if "--earlier" in sys.argv:
    print("| table | who reads it | can hold | columns of text or bytes |\n|---|---|---|---|")
    for name, c in listed.items():
        if m := re.search(r"ReadBy::(\w+), text: Holds::(\w+)", c):
            cols = [r[1] for r in db.execute(f"pragma table_info({name})") if r[2] in ("TEXT", "BLOB")]
            print(f"| `{name}` | {m[1].lower()} | {m[2].lower()} | {', '.join(cols)} |")
else:
    for kind, n in collections.Counter(re.split(r"[ (]", c)[0] for c in listed.values()).items():
        print(n, kind)
    print(len(made), "in all")
