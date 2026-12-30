#!/usr/bin/env python3
"""Every planted mistake of step 3, on the commit that is checked out (CIRISPersist#1389).

    python3 plants.py tips|a|door|look FOLDER [MISTAKE ...]        FOLDER: a checkout that nothing else uses, with no change in it

It writes all mistakes of a set into the source, each behind the variable PLANT, builds once, and runs the tests once with none and once with
each. It ends with the names of those that NO test found, and with a failure if there is one, or if the tests fail with no mistake planted. The
source is put back at the end. CARGO_TARGET_DIR must name a folder of its own. SQLite;
`look` on Postgres too, on the server that CIRIS_PERSIST_TEST_PG_URL names: without it the tests there are skipped, and `says_postgres` is not found.

A mistake is written into the text of the source. Where that text is gone the mistake DOES NOT FIT: it is named, the others are tried all the
same, and the script ends with a failure. Then the mistake has to be written anew and seen to fail again. The last line counts them:
"16 planted, 16 found, 0 that did not fit, 0 not run".
"""
import os, re, subprocess, sys

ON = 'std::env::var("PLANT").is_ok_and(|p| p.split(\',\').any(|x| x == "%s"))'


def on(name):
    return ON % name


TIPS = {
    "edits": [
        ("not_held", "src/ask/party.rs",
         "    super::rows::held(dir, Box::pin(room_tips_read(dir, room, member, before))).await",
         "    if %s { return room_tips_read(dir, room, member, before).await; }\n"
         "    super::rows::held(dir, Box::pin(room_tips_read(dir, room, member, before))).await"),
        ("further_prev", "src/ask/party.rs", None, None),  # see further_prev()
    ],
    "tests": {"room_tips_kept": {}},
    "plants": ["not_held", "further_prev"],
}

T, R, K, S = "src/ask/touches.rs", "src/ask/rows.rs", "src/ask/seats/kept_sets.rs", "src/store/sqlite.rs"
A = {
    "edits": [
        ("all", T, "        meet(&self.ids, &reads.ids)\n", "        %s || meet(&self.ids, &reads.ids)\n"),
        ("ids", T, "meet(&self.ids, &reads.ids)", "(!%s && meet(&self.ids, &reads.ids))"),
        ("keys", T, "meet(&self.keys, &reads.keys)", "(!%s && meet(&self.keys, &reads.keys))"),
        ("targets", T, "meet(&self.targets, &reads.records_of)", "(!%s && meet(&self.targets, &reads.records_of))"),
        ("rooms", T, "meet(&self.rooms, &reads.rooms)", "(!%s && meet(&self.rooms, &reads.rooms))"),
        ("groups", T, "meet(&self.groups, &reads.groups)", "(!%s && meet(&self.groups, &reads.groups))"),
        ("about", T, "meet(&self.about, &reads.about)", "(!%s && meet(&self.about, &reads.about))"),
        ("families", T, "reads.families.contains(family)", "!%s && reads.families.contains(family)"),
        ("over", T, "families.iter().any(|f| self.over.contains(f))",
         "!%s && families.iter().any(|f| self.over.contains(f))"),
        ("behind", T, "meet(&self.behind, seeds)", "meet(if %s { &self.ids } else { &self.behind }, seeds)"),
        ("wide", R, None, None),  # see wide()
        ("put", K, None, None),  # see put()
        ("stub", S, ".filter(|_| n > 0)", ".filter(|_| n > 0 || %s)"),
        ("bound", R, "dir.edition2_rows_behind(changed, BEHIND)",
         "dir.edition2_rows_behind(changed, if %s { 40 } else { BEHIND })"),
        ("sql", R, "        Some(behind) => c.behind = behind,",
         "        Some(behind) => c.behind = if %s { c.ids.clone() } else { behind },"),
    ],
    "tests": {
        "kept_reading_scenes": {},
        "kept_seat_readings": {"args": ["sqlite"]},
        "kept_readings_random": {"env": {"KEPT_WORLDS": "1..3"}},
        # The library's own: `put` is a race in the random worlds, found in one run and not in the next.
        "lib": {"args": ["ask::seats::kept_sets", "ask::touches"]},
    },
    "plants": ["all", "ids", "keys", "targets", "rooms", "groups", "about", "families", "over", "behind", "wide", "put", "stub", "bound",
               "sql"],
}

# With the notes at SQLite's door for reads (9def75ab and later).
DOOR = {
    "edits": A["edits"] + [("door", S, "self.read_asked(|n| n.wide = true, f).await", "self.read_asked(|n| n.wide = !%s, f).await"),
                           ("fact", K, "reads.unsettled || reads.facts ||", "reads.unsettled || (reads.facts && !%s) ||")],
    "tests": A["tests"],
    "plants": A["plants"] + ["door", "fact"],
}

C, B, P = "src/ask/chunks.rs", "src/ask/blobs.rs", "src/store/postgres.rs"
# A question that only looks counts no use, and so writes nothing.
LOOK = {
    "edits": [
        ("gate", C, "if let Some(m) = dir.chunk_manifest(&sha).await? {",
         "if %s { dir.get_blob(&sha).await?; }\n        if let Some(m) = dir.chunk_manifest(&sha).await? {"),
        ("length", B, "        \"chunk_dag\" => dir\n            .chunk_manifest(sha256)\n            .await?\n",
         "        \"chunk_dag\" if %s && dir.get_blob(sha256).await?.is_none() => None,\n"
         "        \"chunk_dag\" => dir\n            .chunk_manifest(sha256)\n            .await?\n"),
        ("holdings", C, "let held = dir.holds_blob(&c.sha).await?",
         "if %s { dir.has_blob(&c.sha).await?; }\n        let held = dir.holds_blob(&c.sha).await?"),
        ("owed", C, "(false, dir.holds_blob(d).await?, Some(*d), Vec::new())",
         "(false, if %s { dir.has_blob(d).await? } else { dir.holds_blob(d).await? }, Some(*d), Vec::new())"),
        ("listing", B, "let stated_held = dir.holds_blob(&stated).await?;",
         "let stated_held = if %s { dir.has_blob(&stated).await? } else { dir.holds_blob(&stated).await? };"),
        ("given", C, "        dir.has_blob(&m.sha256).await?;\n    }\n    Ok(())",
         "        if !%s { dir.has_blob(&m.sha256).await?; }\n    }\n    Ok(())"),
        ("read", C, "    given(dir, Some(&m)).await?;", "    if !%s { given(dir, Some(&m)).await?; }"),
        ("says_sqlite", S, "SELECT EXISTS (SELECT 1 FROM federation_blobs WHERE sha256 = ?1)\")?\n                .query_row(rusqlite::params![sha_vec], |r| r.get(0))",
         "SELECT EXISTS (SELECT 1 FROM federation_blobs WHERE sha256 = ?1)\")?\n                .query_row(rusqlite::params![sha_vec], |r| r.get(0)).map(|h: bool| h || %s)"),
        ("says_postgres", P, "BlobError::Backend(format!(\"holds_blob: {e}\")))?;\n        Ok(row.is_some())",
         "BlobError::Backend(format!(\"holds_blob: {e}\")))?;\n        Ok(row.is_some() || %s)"),
        ("has", B, "out.push(dir.holds_blob(s).await?);",
         "out.push(if %s { dir.has_blob(s).await? } else { dir.holds_blob(s).await? });"),
        ("own_copy", "src/engine/own_copy_doors.rs", "dir.holds_blob(sha).await.unwrap_or(false)",
         "if %s { dir.has_blob(sha).await.unwrap_or(false) } else { dir.holds_blob(sha).await.unwrap_or(false) }"),
        ("fact_holds", S, "self.read_fact(move |conn| -> Result<bool, rusqlite::Error> {\n            conn.prepare_cached(\"SELECT EXISTS (SELECT 1 FROM federation_blobs",
         "self.read_asked(|n| if %s { n.wide = true } else { n.facts = true }, move |conn| -> Result<bool, rusqlite::Error> {\n"
         "            conn.prepare_cached(\"SELECT EXISTS (SELECT 1 FROM federation_blobs"),
        ("fact_manifest", S, ".read_fact(move |conn| -> Result<Option<Vec<u8>>, rusqlite::Error> {\n                conn.query_row(\n"
         "                    \"SELECT bytes_inline FROM federation_blobs WHERE sha256 = ?1 \\\n                       AND storage_kind",
         ".read_asked(|n| if %s { n.wide = true } else { n.facts = true }, move |conn| -> Result<Option<Vec<u8>>, rusqlite::Error> {\n"
         "                conn.query_row(\n                    \"SELECT bytes_inline FROM federation_blobs WHERE sha256 = ?1 \\\n"
         "                       AND storage_kind"),
    ],
    "tests": {"chunk_gate_looks": {}, "build_blob_flow": {"args": ["the_listing_covers"]},
              "lib": {"args": ["ask::seats::kept_sets"]}},
    "plants": ["gate", "length", "holdings", "owed", "listing", "given", "read", "says_sqlite", "says_postgres",
               "has", "own_copy", "fact_holds", "fact_manifest"],
    "features": "sqlite postgres scrub test-anchor",
}


def further_prev(text):
    """The rows a row names under `further_prev` are not taken from the newest."""
    old = 'matches!(n.role.as_str(), "prev" | "further_prev")'
    return text.replace(old, '(%s && !(%s && n.role == "further_prev"))' % (old, on("further_prev"))) if old in text else None


def wide(text):
    """A question by `Over`, which no change is told of, is passed over."""
    new, n = re.subn(r"(RowSelector::Over\(_\) =>\s*\{?\s*n\.wide = )true", r"\1!" + on("wide").replace("\\", "\\\\"), text, count=1)
    return new if n else None


def put(text):
    """A reading is kept though a change came while it was made."""
    for old in ("if at < h.floor || h.changes.iter().any(missed) {", "if h.missed(&reads, at) {"):
        if old in text:
            return text.replace(old, "if !%s && (%s) {" % (on("put"), old[3:-2]), 1)
    return None


SPECIAL = {"further_prev": further_prev, "wide": wide, "put": put}


def main():
    which, folder = {"tips": TIPS, "a": A, "door": DOOR, "look": LOOK}[sys.argv[1]], os.path.abspath(sys.argv[2])
    if not os.environ.get("CARGO_TARGET_DIR"):
        sys.exit("name a build folder of its own: CARGO_TARGET_DIR")
    git = lambda *a: subprocess.run(["git", "-C", folder, *a], check=True, capture_output=True, text=True).stdout
    if git("status", "--porcelain", "--untracked-files=no"):
        sys.exit("the checkout has changes in it")
    head = git("rev-parse", "HEAD").strip()
    chosen = sys.argv[3:] or which["plants"]
    if set(chosen) - set(which["plants"]):
        sys.exit("no such mistake: " + ", ".join(set(chosen) - set(which["plants"])))
    plants, unfit, tried, missed = chosen, [], [], []
    clean = ["nothing ran"]
    try:
        for name, path, old, new in which["edits"]:
            path = os.path.join(folder, path)
            text = open(path).read()
            if old is None:
                text = SPECIAL[name](text)
            else:
                text = text.replace(old, new.replace("%s", on(name)), 1) if old in text else None
            if text is None:
                print("%-14s DOES NOT FIT: its text is not in %s any more" % (name, path), flush=True)
                if name in plants:
                    unfit.append(name)
                continue
            open(path, "w").write(text)
        cargo = ["cargo", "test", "--features", which.get("features", "sqlite test-anchor"), "--no-fail-fast"]
        for t in which["tests"]:
            cargo += ["--lib"] if t == "lib" else ["--test", t]
        built = subprocess.run(cargo + ["--no-run"], cwd=folder, capture_output=True, text=True)
        if built.returncode:
            sys.exit(built.stderr[-3000:])
        bins = {t: re.search(r"%s\.rs \((.*)\)" % ("src/lib" if t == "lib" else "tests/" + t), built.stderr).group(1) for t in which["tests"]}

        def found_by(plant):
            red, ran = [], 0
            for t, how in which["tests"].items():
                env = {**os.environ, "PLANT": plant, **how.get("env", {})}
                run = subprocess.run([bins[t], *how.get("args", [])], cwd=folder, env=env, capture_output=True, text=True)
                failed = re.findall(r"^test (\S+) \.\.\. FAILED", run.stdout, re.M)
                ran += len(failed) + len(re.findall(r"^test \S+ \.\.\. ok", run.stdout, re.M))
                red += failed or ([t + " (it died)"] if run.returncode else [])
            return red, ran

        print("on", head)
        clean, ran = found_by("none")
        print("no mistake planted:", "%d tests, all pass" % ran if not clean else "FAILED, and counts for nothing below: " + ", ".join(clean), flush=True)
        if not ran:
            sys.exit("no test ran")
        for p in [p for p in plants if p not in unfit]:
            red = [t for t in found_by(p)[0] if t not in clean]
            print("%-14s %s" % (p, ", ".join(red) if red else "NOT FOUND"), flush=True)
            tried.append(p)
            if not red:
                missed.append(p)
        print("not found:", ", ".join(missed) if missed else "none")
    finally:
        git("checkout", "--", "src")
        print("%d planted, %d found, %d that did not fit, %d not run"
              % (len(plants), len(tried) - len(missed), len(unfit), len(plants) - len(tried) - len(unfit)), flush=True)
    sys.exit(1 if missed or clean or len(tried) < len(plants) else 0)


if __name__ == "__main__":
    main()
