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
DOORS = {
    "canonical_role_withdrawal": "`Engine::list_canonical_withdrawals`",
    "federation_community_dek": "the engine's boot (`repair_minter_sentinel`); a chunk put under a room's epoch",
    "federation_community_dek_member_grants": "the engine's boot (`repair_minter_sentinel`)",
    "federation_stream_deks": "a chunk put into a stream that has a key",
    "federation_identity_occurrences": "`Engine::receive_and_persist`, by `list_identity_occurrences_by_occurrence_key`",
    "federation_cosign_aliases": "`resolve_withdraws_target`, which nothing in the crate calls",
    "federation_role_withdrawals": "`has_accord_conferred_role`, which the Python surface calls",
    "consent_peer_set": "`list_consent_peers`, which the Python surface calls",
    "federation_peer_metadata": "`remove_peer_record`, which the Python surface calls, and writes it",
    "federation_location_proofs": "`list_signed_location_proofs_since`, which the Python surface calls",
    "wholeness_witness_corpus": "`put_wholeness_witness` and `list_wholeness_witnesses_for_peer`, public functions that nothing in the crate calls",
}
# a table with a reader stops the move, and none without one does
read = {n for n, c in listed.items() if re.search(r"ReadBy::(Door|Public)", c)}
assert read == set(DOORS), read ^ set(DOORS)
if "--earlier" in sys.argv:
    print("| table | who reads it | by | can hold | columns of text or bytes |\n|---|---|---|---|---|")
    for name, c in listed.items():
        if m := re.search(r"ReadBy::(\w+), text: Holds::(\w+)", c):
            cols = [r[1] for r in db.execute(f"pragma table_info({name})") if r[2] in ("TEXT", "BLOB")]
            print(f"| `{name}` | {m[1].lower()} | {DOORS.get(name, 'behind `admission::owner_of`' if m[1] == 'Shut' else '')} | {m[2].lower()} | {', '.join(cols)} |")
else:
    for kind, n in collections.Counter(re.split(r"[ (]", c)[0] for c in listed.values()).items():
        print(n, kind)
    print(len(made), "in all")
