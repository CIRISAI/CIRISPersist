#!/usr/bin/env python3
"""Write ceg.sql: the statement table and the names table as this repository's own SQLite migrations leave them."""
import glob, os, re, sqlite3

here = os.path.dirname(os.path.abspath(__file__))
migrations = glob.glob(os.path.join(here, "../../../migrations/sqlite/lens/V*.sql"))
db = sqlite3.connect(":memory:", isolation_level=None)
for f in sorted(migrations, key=lambda p: int(re.search(r"V(\d+)", os.path.basename(p)).group(1))):
    db.executescript(open(f).read())
count = lambda kind: db.execute("SELECT count(*) FROM sqlite_master WHERE type=? AND name NOT LIKE 'sqlite_%'", (kind,)).fetchone()[0]
print(f"{len(migrations)} migrations leave {count('table')} tables and {count('index')} indexes")
q = "SELECT sql FROM sqlite_master WHERE tbl_name=? AND sql IS NOT NULL AND type!='trigger' ORDER BY type DESC"
out = [s for t in ("ceg_statements", "ceg_row_names") for (s,) in db.execute(q, (t,))]
open(os.path.join(here, "ceg.sql"), "w").write(";\n".join(out) + ";\n")
print(f"ceg.sql: 2 tables, {len(out) - 2} indexes beside their keys")
