"""Plants mistakes in what becomes of the lines of the old store (`src/store/ceg/moved/`), all in one build of a copy of the source, each switched on by the
variable PLANT, and says which test sees it. As `plants_of_the_move.py`: what fails on the sound code counts for nothing, and one that is not seen, or does not
fit the source any more, ends it with an error.

    CARGO_TARGET_DIR=<a folder with 10 GB> python3 plants_of_the_facts.py [--places] [numbers ...]"""
import os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.realpath(here + "/../../../..")
MOVED = "src/store/ceg/moved/"
SWITCH = '\n\n#[allow(clippy::all)]\npub(crate) fn p(n: u8) -> bool {\n    std::env::var("PLANT").is_ok_and(|v| v == n.to_string())\n}\n'
# number, what it is, the part, what is there, what is there instead
PLANTS = [
    (1, "the time of the master is another", "blobs", '        made: when(line, "created_at")?,\n    };\n    // the fact is wiped', '        made: if P { String::new() } else { when(line, "created_at")? },\n    };\n    // the fact is wiped'),
    (2, "the master goes without its key", "blobs", '        key,\n        descriptor', '        key: key.filter(|_| !P),\n        descriptor'),
    (3, "the sealed halves are swapped", "blobs", '        x25519_sealed: text(line, "content_x25519_privkey_sealed_b64")?,', '        x25519_sealed: text(line, if P { "content_ml_kem_768_privkey_sealed_b64" } else { "content_x25519_privkey_sealed_b64" })?,'),
    (4, "a blob is first held now", "blobs", '        first_seen: when(line, "first_seen_at")?,', '        first_seen: if P { chrono::Utc::now().to_rfc3339() } else { when(line, "first_seen_at")? },'),
    (5, "a blob loses its group", "blobs", '        group: text_or_none(line, "group_key_id")?,', '        group: text_or_none(line, "group_key_id")?.filter(|_| !P),'),
    (6, "the length of the bytes is left out", "blobs", '        piece: bytes_of(line)?.map(|b| b.len() as u64),', '        piece: bytes_of(line)?.map(|b| b.len() as u64).filter(|_| !P),'),
    (7, "a room without its group", "blobs", '        key: key(&[&sha, &room(&scope, &group)]),', '        key: key(&[&sha, &room(&scope, if P { "" } else { &group })]),'),
    (8, "every binding is of the epoch 0", "blobs", '        epoch: counted(line, "epoch")?,\n        made', '        epoch: if P { 0 } else { counted(line, "epoch")? },\n        made'),
    (9, "no way back from a chunk to its manifest", "blobs", '            space: DAG_OF_CHUNK,\n            key: key(&[&chunk, &at]),', '            space: if P { DAG_OF_STREAM } else { DAG_OF_CHUNK },\n            key: key(&[&chunk, &at]),'),
    (10, "a manifest is under no stream", "blobs", '            key: key(&[&hash(&stream), &manifest]),', '            key: key(&[&hash(if P { "" } else { &stream }), &manifest]),'),
    (11, "no way back from a child to its root", "blobs", '            key: key(&[&child, &root, &index]),', '            key: if P { key(&[&root, &child, &index]) } else { key(&[&child, &root, &index]) },'),
    (12, "an abandoned stream goes on", "blobs", '        abandoned: when_or_none(line, "abandoned_at")?,', '        abandoned: when_or_none(line, "abandoned_at")?.filter(|_| !P),'),
    (13, "a chunk does not say its stream", "blobs", '            value: stream.into_bytes(),', '            value: if P { vec![] } else { stream.into_bytes() },'),
    (14, "the plain length is the sealed one", "blobs", '        plain: integer(line, "plaintext_size_bytes")?,', '        plain: integer(line, if P { "size_bytes" } else { "plaintext_size_bytes" })?,'),
    (15, "the counts of all epochs are one", "blobs", '        key: key(&[&hash(&stream), &number(epoch)]),', '        key: key(&[&hash(&stream), &number(if P { 0 } else { epoch })]),'),
    (16, "the oldest head comes first", "blobs", '        key: head_key(&hash(&stream), size),', '        key: head_key(&hash(&stream), if P { i64::MAX - size } else { size }),'),
    (17, "a head loses its witnesses", "blobs", '        witnesses,\n', '        witnesses: if P { "[]".into() } else { witnesses },\n'),
    (18, "a grant loses its row", "blobs", '        row: text_or_none(line, "grant_row")?,', '        row: text_or_none(line, "grant_row")?.filter(|_| !P),'),
    (19, "a seal is not found by its address", "blobs", '            key: key(&[&at, &digest]),', '            key: if P { key(&[&digest, &at]) } else { key(&[&at, &digest]) },'),
    (20, "no cached tree is one's own", "blobs", '        own: yes_or_no(line, "own")?,', '        own: !P && yes_or_no(line, "own")?,'),
    (21, "a time that does not read is now", "blobs", '    Ok(instant(line, name)?.to_rfc3339())', '    Ok(instant(line, name).or_else(|e| if P { Ok(chrono::Utc::now()) } else { Err(e) })?.to_rfc3339())'),
    (22, "a row of the fold loses what it read", "keys", '        reads: reads.into_iter().collect::<BTreeSet<_>>(),', '        reads: reads.into_iter().filter(|_| !P).collect::<BTreeSet<_>>(),'),
    (23, "a row that is held back is not", "keys", '        slot: column(line, "slot")?,\n        held,', '        slot: column(line, "slot")?,\n        held: held.filter(|_| !P),'),
    (24, "a read of a row that is not there is passed over", "keys", '            if !yes_or_no(line, "has_a_row")? {', '            if !P && !yes_or_no(line, "has_a_row")? {'),
    (25, "a changed key loses the time of its change", "keys", '        mutated_at: said_or_none(line, "mutated_at")?,', '        mutated_at: said_or_none(line, "mutated_at")?.filter(|_| !P),'),
    (26, "a key of an earlier edition is moved", "keys", '    if column::<i64>(line, "edition")? != 2 {', '    if !P && column::<i64>(line, "edition")? != 2 {'),
    (27, "revocations of one instant lose their order", "keys", '        place: count(line, "place")?,', '        place: if P { 0 } else { count(line, "place")? },'),
    (28, "an id of a revocation counts twice", "keys", '            value: subject.to_vec(),', '            value: if P { vec![] } else { subject.to_vec() },'),
    (29, "a time after the year 9999 stops the move", "facts", '    let rest = text.strip_prefix(\'+\')?;', '    let rest = text.strip_prefix(\'+\').filter(|_| !P)?;'),
    (30, "a halt has one copy", "keys", '    Ok(halt_keys(&halt.accord)\n        .into_iter()', '    Ok(halt_keys(&halt.accord)\n        .into_iter()\n        .take(if P { 1 } else { 2 })'),
    (31, "a halt began now", "keys", '        accord: column(line, "family_key_id")?,\n        halt: column(line, "active_halt_id")?,\n        written: read_time(&set_at).map_or(0, |t| t.timestamp_micros()),\n        set_at,', '        accord: column(line, "family_key_id")?,\n        halt: column(line, "active_halt_id")?,\n        written: read_time(&set_at).map_or(0, |t| t.timestamp_micros()),\n        set_at: if P { chrono::Utc::now().to_rfc3339() } else { set_at },'),
    (32, "a halt loses its latch", "keys", '        latch,\n    };', '        latch: latch.filter(|_| !P),\n    };'),
    (33, "every answer to a removal is of the time 0", "keys", '                value: json(&column::<i64>(line, "acked_at_ms")?),', '                value: json(&if P { 0 } else { column::<i64>(line, "acked_at_ms")? }),'),
    (34, "peers lose their order", "keys", '        announced: column(line, "announce_count")?,\n        number: count(line, "number")?,', '        announced: column(line, "announce_count")?,\n        number: if P { 1 } else { count(line, "number")? },'),
    (35, "a retired route is good again", "keys", '        retired_at: said_or_none(line, "retired_at")?,', '        retired_at: said_or_none(line, "retired_at")?.filter(|_| !P),'),
    (36, "a signed route is moved as one without a signature", "keys", '        if column::<Option<String>>(line, signed)?.is_some() {', '        if !P && column::<Option<String>>(line, signed)?.is_some() {'),
    (37, "a feed goes on where it was skipped last", "keys", '                from_position: column(line, "from_position")?,', '                from_position: if P { String::new() } else { column(line, "from_position")? },'),
    (38, "a proposal that ended is open", "keys", '        settled_at: settled_at.map(proposal_time),\n        outcome,', '        settled_at: settled_at.filter(|_| !P).map(proposal_time),\n        outcome,'),
    (39, "a purge whose end does not read is open", "erase", '        finalized_at: instant_or_none(line, "finalized_at")?,', '        finalized_at: if P { instant_or_none(line, "finalized_at").unwrap_or(None) } else { instant_or_none(line, "finalized_at")? },'),
    (40, "nobody is told of a withdrawal\'s bytes", "erase", "    if ends_a_withdrawal {", "    if !P && ends_a_withdrawal {"),
    (41, "every purge has bytes of a withdrawal", "erase", "    let ends_a_withdrawal = header", "    let ends_a_withdrawal = P || header"),
    (42, "a purge has no place in the list", "erase", "            key: [&place[..], &notice].concat(),", "            key: [&if P { [0; 8] } else { place }[..], &notice].concat(),"),
    (43, "two tombstones of one place lose their order", "erase", '        nth: count(line, "nth")?,', '        nth: if P { 0 } else { count(line, "nth")? },'),
    (44, "a record does not find its tombstone", "erase", "            key: [&record[..], &notice].concat(),", "            key: if P { [&notice[..], &record].concat() } else { [&record[..], &notice].concat() },"),
    (45, "a tombstone loses what it is from", "erase", '            derived_from: column(line, "derived_from")?,', '            derived_from: column::<Option<String>>(line, "derived_from")?.filter(|_| !P),'),
    (46, "a stub loses its text", "erase", '                stub: column(line, "stub")?,', '                stub: if P { String::new() } else { column(line, "stub")? },'),
    (47, "a purge that is done is open", "erase", '    let place = u64::try_from(header.admitted_at', '    let header = PurgeExecution { finalized_at: header.finalized_at.filter(|_| !P), ..header };\n    let place = u64::try_from(header.admitted_at'),
    (48, "a note was given to nobody", "agent", "    noted.given = given.map(hex::encode);", "    noted.given = given.filter(|_| !P).map(hex::encode);"),
    (49, "a note loses its name", "agent", '        name: column(line, "name")?,', '        name: column::<Option<String>>(line, "name")?.filter(|_| !P),'),
    (50, "what another agent forgot is not beside", "agent", "    if graph_version == View::FORGOTTEN_BESIDE {", "    if !P && graph_version == View::FORGOTTEN_BESIDE {"),
    (51, "a view loses its versions", "agent", "        rows: hex::encode(rows),", "        rows: if P { String::new() } else { hex::encode(rows) },"),
    (52, "an agent began at the time 0", "agent", '        heard_us: column(line, "heard_us")?,', '        heard_us: if P { 0 } else { column(line, "heard_us")? },'),
    (53, "an agent reads its feed from the beginning", "agent", '        admitted_us: column(line, "admitted_us")?,', '        admitted_us: if P { 0 } else { column(line, "admitted_us")? },'),
    (54, "a denial has no end", "agent", '        until: instant_or_none(line, "until")?,', '        until: instant_or_none(line, "until")?.filter(|_| !P),'),
    (55, "a denial loses its hits", "agent", "        hits,\n", "        hits: if P { 0 } else { hits },\n"),
    (56, "an attestation that is no hard case is moved", "agent", "    if row.attestation_type != attestation_type::SCORES {", "    if !P && row.attestation_type != attestation_type::SCORES {"),
    (57, "dial hints of another node", "agent", "    if hints.node != node {", "    if !P && hints.node != node {"),
    (58, "every node of the graph is its first version", "agent", "        version,\n        by:", "        version: if P { 1 } else { version },\n        by:"),
    (59, "an edge is at no node", "agent", "        .ends(&edge)\n        .into_iter()", "        .ends(&edge)\n        .into_iter()\n        .take(if P { 0 } else { 9 })"),
    (60, "an edge loses its weight", "agent", "        weight: weight.filter(|w| !w.is_nan())", "        weight: weight.filter(|w| !P && !w.is_nan())"),
    (61, "a voice is proven under other rules", "rows", "                key: proof_key(number_of(&[&rules]), ", '                key: proof_key(number_of(&[if P { "others" } else { &rules }]), '),
    (62, "a row says which blob it came with, not the blob", "rows", '                key: [id(line, "sha256")?, id(line, "row_id")?].concat(),', '                key: if P { [id(line, "row_id")?, id(line, "sha256")?] } else { [id(line, "sha256")?, id(line, "row_id")?] }.concat(),'),
    (64, "a damaged time takes the last place of all", "facts", "        Ok(i64::from(as_the_doors_do) + i64::from(read_time(text).is_some()))", "        Ok(if P { 2 } else { i64::from(as_the_doors_do) + i64::from(read_time(text).is_some()) })"),
    (63, "an edge that was carried over is lost", "rows", '                space: ROOT_EDGES,', '                space: if P { BLOBS_RECEIVED } else { ROOT_EDGES },'),
]
FEATURES = "sqlite host test-anchor cirisgraph ceg ceg-under-test"
TESTS = ["store::ceg::moved", "store::moving::tests"]

at = tempfile.mkdtemp(prefix="plants-")
try:
    tree = at + "/tree"
    files = {p: f"{MOVED}{p}.rs" for p in ("blobs", "keys", "erase", "agent", "rows")} | {"facts": "src/store/moving/facts.rs"}
    texts = {p: open(f"{root}/{f}").read() for p, f in files.items()}
    wrong = 0
    for n, what, part, old, new in PLANTS:
        if texts[part].count(old) != 1:
            wrong += 1
            print(f"DOES NOT FIT: {n}, {files[part]} has {texts[part].count(old)} times {old!r}")
        texts[part] = texts[part].replace(old, re.sub(r"\bP\b", f"crate::store::ceg::moved::p({n})", new))
    assert len({n for n, *_ in PLANTS}) == len(PLANTS)
    if wrong or "--places" in sys.argv:
        print(f"{len(PLANTS)} plants, {wrong} places wrong")
        sys.exit(bool(wrong))
    shutil.copytree(root, tree, symlinks=True, ignore=shutil.ignore_patterns("target", ".git"))
    for p, text in texts.items():
        open(f"{tree}/{files[p]}", "w").write(text)
    with open(f"{tree}/{MOVED}mod.rs", "a") as f:
        f.write(SWITCH)
    env = {**os.environ, "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_INCREMENTAL": "0"}
    build = subprocess.run(["cargo", "test", "--no-run", "--lib", "--features", FEATURES], cwd=tree, env=env, capture_output=True, text=True)
    assert build.returncode == 0, build.stderr[-4000:]
    program = re.search(r"Executable unittests \S+ \((\S+)\)", build.stderr).group(1)

    def run(plant):
        r = subprocess.run([program, *TESTS], cwd=tree, env={**env, "PLANT": str(plant), "RUST_MIN_STACK": "268435456"}, capture_output=True, text=True)
        assert "test result:" in r.stdout, (plant, r.stdout[-500:], r.stderr[-500:])
        return set(re.findall(r"^test (\S+) \.\.\. FAILED", r.stdout, re.M))

    sound = run(0)
    print("on the sound code:", ", ".join(sorted(sound)) or "all pass", flush=True)
    asked = [int(a) for a in sys.argv[1:] if a.isdigit()] or [n for n, *_ in PLANTS]
    names = {n: what for n, what, *_ in PLANTS}
    with ThreadPoolExecutor(int(os.environ.get("AT_ONCE", 4))) as pool:
        for n, failed in zip(asked, pool.map(run, asked)):
            failed -= sound
            wrong += not failed
            print(f"{'' if failed else 'NOT SEEN: '}{n} {names[n]} | {', '.join(sorted(failed))}", flush=True)
    print(f"{len(asked)} planted, {wrong} not seen")
finally:
    shutil.rmtree(at)
sys.exit(bool(wrong))
