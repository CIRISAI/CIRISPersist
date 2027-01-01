"""Plants one mistake at a time in `ceg-store/src/files/mover.rs`, in a copy of the crate, and says which test of `tests/store_mover.rs` sees it. Ends with an
error if one is not seen, or does not fit the source any more. To be run on every commit that is named for a merge."""
import os, re, shutil, subprocess, sys, tempfile

crate = os.path.dirname(os.path.abspath(__file__)) + "/../../../../ceg-store"
CUT = "        f.truncate(0)?;\n        f.sync()?;\n"
ZEROS = "        at += n;\n    }\n    f.sync()\n"
PLANTS = [
    ("the file `copy` not last", "    names.sort_by_key(|n| n == COPY);\n", ""),
    ("not written over", "        f.write_at(&zeros[..n as usize], at)?;\n", ""),
    ("the zeros not synced", ZEROS, "        at += n;\n    }\n    Ok(())\n"),
    ("neither sync", ZEROS, "        at += n;\n    }\n    Ok(())\n", CUT, "        f.truncate(0)?;\n"),
    ("not cut to nothing", CUT, ""),
    ("pieces forgotten", "if is_one { &mut names } else { &mut others }.push(", "let _ = is_one;\n                        drop("),
    ("the last chunk forgotten", "while at < size {", "while at + CHUNK as u64 <= size {"),
    ("an error passed over", ZEROS, "        at += n;\n    }\n    let _ = f.sync();\n    Ok(())\n"),
    ("the lock goes too", '"lock" => {}', '"locked" => {}', "_ if is_the_stores(&name) =>", '_ if is_the_stores(&name) || name == "lock" =>'),
    ("no lock taken", "let _lock = files.lock()?;", ""),
    ("always safe", "let safe = files.durability() == Durability::Synced;", "let safe = true;"),
    ("asking for the room makes the folder", "let folder = std::path::absolute(folder)?;", "let folder = std::path::absolute(folder)?;\n    std::fs::create_dir_all(&folder)?;"),
    ("every name is the store's", "_ if is_the_stores(&name) =>", "_ if true =>"),
    ("any folder of `bytes`", "if !is_hex(&part, 2) {", "if false {"),
    ("any piece", "is_hex(&piece, 64) && piece.starts_with(&part)", "true"),
    ("a full disk stops it", "Err(Error::Full) => not_written_over += 1,", ""),
    ("a full disk is not told", "not_written_over += 1", "not_written_over += 0"),
    ("`facts-lost` not in the list", '"facts-lost" | ', ""),
    ("`confirmed` not in the list", '"confirmed"', '"x"'),
    ("`-b` not in the list", 'rest.strip_suffix("-b").unwrap_or(rest)', "rest"),
    ("what is not the store's is not told", "not_written_over, others })", "not_written_over, others: vec![] })"),
    ("`copy` first", "n == COPY)", "n != COPY)"),
    ("the word goes, though it is to begin again", "_ if Some(&name[..]) == stays => {}", ""),
    ("a file in the folder's place is fine", 'return Err(Error::Invalid("a store in a file"))', "return Ok(Wiped { files: 0, safe: true, not_written_over: 0, others: vec![] })"),
]
with tempfile.TemporaryDirectory() as at:
    copy, bad = at + "/crate", 0
    shutil.copytree(crate, copy, ignore=shutil.ignore_patterns("target"))
    path = copy + "/src/files/mover.rs"
    whole = open(path).read()
    env = {**os.environ, "CARGO_TARGET_DIR": at + "/target", "CARGO_PROFILE_DEV_DEBUG": "0"}
    for name, *edits in [("nothing planted",)] + PLANTS:
        source = whole
        for old, new in zip(edits[::2], edits[1::2]):
            assert source.count(old) == 1, f"{name}: the source has {source.count(old)} times {old!r}"
            source = source.replace(old, new)
        open(path, "w").write(source)
        r = subprocess.run(["cargo", "test", "--test", "store_mover"], cwd=copy, env=env, capture_output=True, text=True)
        failed = re.findall(r"^test (\S+) \.\.\. FAILED", r.stdout, re.M)
        ran = "test result:" in r.stdout
        good = ran and bool(failed) == bool(edits)
        bad += not good
        print("" if good else "NOT SEEN: " if ran else "NOT BUILT: ", name, " | ", ", ".join(failed) or "all pass", "" if ran else r.stderr[-800:], sep="", flush=True)
    print(f"{len(PLANTS)} planted, {bad} wrong")
sys.exit(bool(bad))
