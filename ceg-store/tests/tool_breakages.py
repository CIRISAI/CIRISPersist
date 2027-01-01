#!/usr/bin/env python3
"""Break the tool on purpose, one way at a time, and see whether a test of the tool fails.

    python3 tests/tool_breakages.py <a folder that does not exist> [part of a name ..]

It works in a git worktree of HEAD that it makes in that folder, and never in this one; what is not committed is not in
it. First the same tests have to pass on the code as it is: else a test that fails anyway would look as if it had found
something. Each line: SEEN TO FAIL, NOT FOUND, BROKEN (it does not compile), or DOES NOT FIT the code any more: that one
has to be written anew, and the others are run all the same. The last line counts them, one that is BROKEN as one that
did not fit, and this ends with an error unless every one was found. That a breakage was found once says nothing of
later code: run it on whatever is to be merged. With SHIFT=1, 2, .. in the environment every test has other random
numbers and workloads: a breakage that is found only without it was found by luck, and its test has to see more. It
builds in that folder too, whatever CARGO_TARGET_DIR says, for what another build left in a shared one can be taken for
this code; and it removes the folder when it ends.
"""
import atexit
import os
import re
import subprocess
import sys
import time

if len(sys.argv) < 2 or os.path.exists(sys.argv[1]):
    sys.exit(__doc__)
TOP = os.path.abspath(sys.argv[1])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
subprocess.run(["git", "worktree", "add", "-q", "--detach", TOP, "HEAD"], cwd=HERE, check=True)
atexit.register(subprocess.run, ["git", "worktree", "remove", "--force", TOP], cwd=HERE)
W = TOP + "/ceg-store"
ENV = {**os.environ, "CARGO_TARGET_DIR": TOP + "/target"}
RAW, VIEW, CHECK, LIST, LOOK, SHOW = (f"src/bin/ceg-store/{f}.rs" for f in ["raw", "view", "check", "list", "look", "show"])
CHAIN, SCAN, COMPARE, STORE = "src/log/chain.rs", "src/log/scan.rs", "src/check/mod.rs", "src/store/check.rs"
CMD, SIM, READS, INDEX, HALF = "tool_commands", "tool_sim", "tool_reads_only", "tool_check", "tool_half_said"
OPENS = "tool_failed_opens"
ON_DISK = "fs::File::open(self.root.join(name))"
FOR_WRITING = "fs::File::options().read(true).write(true).open(self.root.join(name))"
WRITE = "        let mut s = locked(&self.state);\n        let end = at"


def through(when):
    """A write that also goes to the disk."""
    to_disk = "_ = std::os::unix::fs::FileExt::write_all_at(b, buf, at);"
    return [(LOOK, ON_DISK, FOR_WRITING),
            (LOOK, WRITE, f"        if let (Some(b), true) = (&self.base, {when}) {{ {to_disk} }}\n{WRITE}")]


# (name, [(file, text, what it becomes)], the tests)
M = [
    # nothing is written to a store
    ("every write goes to the disk", through("true"), [READS]),
    ("zeros go to the disk, as a walk writes them", through("buf.iter().all(|b| *b == 0)"), [READS]),
    ("a cut goes to the disk", [
        (LOOK, ON_DISK, FOR_WRITING),
        (LOOK, "        s.len = len;\n        s.seen = s.seen.min(len);",
         "        s.len = len;\n        if let Some(b) = &self.base { _ = b.set_len(len); }\n        s.seen = s.seen.min(len);")], [READS]),
    ("a delete goes to the disk", [
        (LOOK, "            let on_disk = s.on_disk;\n",
         "            let on_disk = s.on_disk;\n            _ = fs::remove_file(self.root.join(name));\n")], [READS]),
    ("a new file is made on the disk", [
        (LOOK, "            let len = on_disk.unwrap_or(0);",
         '            let len = on_disk.unwrap_or(0);\n            if on_disk.is_none() { _ = fs::write(self.root.join(name), b""); }')], [READS]),
    ("a lock file is made", [
        (VIEW, "Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),\n        f => f?",
         'Err(e) if e.kind() == io::ErrorKind::NotFound => fs::File::create(folder.join("lock"))?,\n        f => f?')], [READS]),
    ("a file is written again with the same bytes", [
        (VIEW, "        refuse_newer(folder)?;\n",
         '        refuse_newer(folder)?;\n        if let Ok(b) = fs::read(folder.join("newest-log")) { _ = fs::write(folder.join("newest-log"), b); }\n')], [READS]),
    # records
    ("the erasure of one voice is not known", [(RAW, "            5 => What::EraseVoice { number: f.u64()?, row: f.array()? },\n", "")], [CMD]),
    ("kind 8 is not known", [(RAW, "            8 => What::WrittenOver,\n", "")], [CMD]),
    ("half of a kind 8 counts as a whole one", [(RAW, "(What::WrittenOver, Body::Damaged) => Item::Garbage { from, to, hole: Hole::Unreadable }", "(What::WrittenOver, Body::Damaged) => Item::Garbage { from, to, hole: Hole::WrittenOver }")], [CMD]),
    ("a commit with a hole must be whole", [(CHECK, "Some(hole) if hole >= start => found <= records as usize", "Some(hole) if hole >= start => found == records as usize")], [CMD]),
    ("a commit with a hole may have any number", [(CHECK, "Some(hole) if hole >= start => found <= records as usize", "Some(hole) if hole >= start => true")], [CMD]),
    ("a commit without a hole may have any number", [(CHECK, "None => found == records as usize && found == since.len()", "None => true")], [CMD]),
    ("a commit behind a hole may have any number", [(CHECK, "Some(_) => found == records as usize,", "Some(_) => true,")], [CMD]),
    ("a hole counts as a record", [(CHECK, "                    last_hole = Some(at);\n", "                    last_hole = Some(at);\n                    since.push(at);\n")], [CMD]),
    ("holes among the facts are not counted", [(LIST, "places += usize::from(view.is_confirmed(Kind::Own, number, from))", "places += usize::from(view.is_confirmed(Kind::Own, number, from) && false)")], [CMD]),
    ("text behind a mark is not told", [(RAW, "left: rest.iter().any(|b| *b != 0)", "left: rest.is_empty() && false")], [CMD]),
    # a newer program
    ("a newer number in the second header is not seen", [(RAW, "Ok(format(0).or(format(COPY)))", "Ok(format(0))")], [CMD]),
    ("a newer number needs no checksum", [(RAW, "(sound && h[7] > LOG_FORMAT)", "(h[7] > LOG_FORMAT)")], [CMD]),
    ("a lower number is a newer one", [(RAW, "h[7] > LOG_FORMAT", "h[7] != LOG_FORMAT")], [CMD]),
    # files of bytes
    ("every file of bytes is a stray", [(CHECK, "!is_a_piece && what", "what")], [CMD]),
    ("check is silent on files without a record", [(CHECK, "let unrecorded = view.unrecorded(model)?;", "let unrecorded: Vec<(Id, u64)> = vec![];")], [CMD]),
    ("a file that has to go counts as unrecorded", [(VIEW, "&|space, key| facts.fact(space, key)", "&|space, key| if space == LOOSE { Ok(None) } else { facts.fact(space, key) }")], [CMD]),
    ("a piece counts as unrecorded", [(VIEW, "&|space, key| facts.fact(space, key)", "&|space, key| if space != LOOSE { Ok(None) } else { facts.fact(space, key) }")], [CMD]),
    ("every file is one the index names", [(VIEW, "is_ok_and(|at| at.is_some())", "is_ok()")], [CMD]),
    ("no file is one the index names", [(VIEW, "is_ok_and(|at| at.is_some())", "is_err()")], [CMD]),
    ("a file without a record is never a fault", [(CHECK, "if !is_told && view.facts_lost()?.is_none() {", "if false {")], [CMD]),
    ("a file without a record is one where the loss is known", [(CHECK, "if !is_told && view.facts_lost()?.is_none() {", "if !is_told {")], [CMD]),
    # lost facts
    ("facts-lost is not told", [(VIEW, "self.has_said(FACTS_LOST)?", "false")], [CMD]),
    ("facts-indexed is not told", [(VIEW, "!self.has_said(FACTS_INDEXED)?", "true")], [CMD]),
    ("an empty facts-lost says nothing", [(VIEW, "Ok(self.look.on_disk(name)?.is_some())", "Ok(self.look.on_disk(name)?.is_some_and(|f| f.metadata().is_ok_and(|m| m.len() > 0)))")], [CMD]),
    ("only the first of a word's two files says it", [(VIEW, "Ok(there(word)? || there(&[word, \"-2\"].concat())?)", "there(word)")], [CMD]),
    ("only the second does", [(VIEW, "Ok(there(word)? || there(&[word, \"-2\"].concat())?)", "there(&[word, \"-2\"].concat())")], [CMD]),
    ("an index that does not fit is not to be kept", [(VIEW, "} else if matches!(self.index, Found::OfAnotherLog) {", "} else if false {")], [CMD]),
    ("a name that was taken along is damage", [(CHECK, "(at.len == 0 || !files.contains(&at.segment))", "!files.contains(&at.segment)")], [CMD, INDEX]),
    ("a given up segment is damage", [(CHECK, "(at.len == 0 || !files.contains(&at.segment))", "at.len == 0")], [CMD, INDEX]),
    ("a wrong place is a lost fact", [(CHECK, "(at.len == 0 || !files.contains(&at.segment))", "true")], [CMD, INDEX]),
    ("a wrong place needs no word of the store", [(CHECK, "given_up && (at.len", "(at.len")], [CMD]),
    ("a fact that is elsewhere counts as lost", [(CHECK, "!matches!(anew.index.fact(*space, key), Ok(None))", "false")], [CMD]),
    ("the store takes every place for a lost fact", [(STORE, "let lost = at.len == 0 ||", "let lost = true ||")], [INDEX]),
    # the index
    ("why an index does not open is not told", [(VIEW, "let why = index.thrown_away().map(why);", "let why = index.thrown_away().map(why).filter(|_| false);")], [CMD]),
    ("an index without a head has a damaged block", [(VIEW, '        Error::Damaged { at: 0, .. } => "it has no sound head".into(),\n', "")], [CMD]),
    ("what a store does with a broken index is not told", [(CHECK, "makes its index again from the log, and the proofs", "xx")], [CMD]),
    ("an index is another's where nobody can tell", [(VIEW, "if salts != (None, None) && tied", "if tied")], [CMD]),
    ("an index is known by the statements alone", [(VIEW, " && tied != salts.1", "")], [CMD]),
    ("an index is known by the facts alone", [(VIEW, "tied != salts.0 && ", "")], [CMD]),
    ("another's index still says how far the log goes", [(VIEW, "(index, covers) = (Found::OfAnotherStore, Default::default());", "index = Found::OfAnotherStore;")], [CMD]),
    ("an index that was just begun is another's", [(VIEW, " && !is_new {", " {")], [SIM]),
    ("the comparison lets every fact be more", [(COMPARE, "Line::Fact(_, _, at) => is_damaged(&self.anew.damage, \"own\", *at),", "Line::Fact(..) => true,")], [CMD]),
    # files set aside, and what lies beside a damage
    ("set aside is said before it is so", [(VIEW, "if n > 0 && !self.is_lost(kind) {", "if n > 0 {")], [CMD]),
    ("list does not say that it is yet to come", [(LIST, 'if view.is_lost(kind) { "the next open would set aside" }', 'if false { "the next open would set aside" }')], [CMD]),
    ("a lost log is not in the last line", [(CHECK, "_ if view.was_lost().next().is_some() => Some(\"a log was\"),", "")], [CMD]),
    ("statements-lost is not told", [(VIEW, "if self.has_said(STATEMENTS_LOST)? {", "if false {")], [CMD]),
    ("lost statements are not in the last line", [(CHECK, "(true, false) => Some(\"statements were\"),", "(true, false) => None,")], [CMD]),
    ("lost facts hide that statements are lost too", [(CHECK, "Some(\"statements and facts were\")", "Some(\"facts were\")")], [CMD]),
    ("any name shows the first file set aside", [(VIEW, "aside.iter().find(|a| a.1 == name) else", "aside.iter().find(|_| true) else")], [CMD]),
    ("the key of a fact is read at the wrong place", [(RAW, "Some((space, head.get(16..16 + usize::from(len))?))", "Some((space, head.get(4..4 + usize::from(len))?))")], [CMD]),
    ("no salt from another file set aside", [(VIEW, "                salt = Segment::of_file(&self.look, other)?.and_then(|s| s.header()).map(|h| h.salt);", "")], [CMD]),
    ("no salt from the other log", [(VIEW, "None => self.salt(kind.other(), AsIt::Lies)?.unwrap_or(0).rotate_left(32),\n        };\n        Ok(Some((*kind", "None => 0,\n        };\n        Ok(Some((*kind")], [CMD]),
    ("the neighbours of a damage are not told", [(CHECK, "known.between = known.between.take().or_else(|| between(d));", "")], [CMD]),
    ("the neighbours of a fact are one off", [(CHECK, "number.saturating_sub(1)", "number")], [CMD]),
    # how far a log is confirmed
    ("the place in a word is not read", [(RAW, "then_some((salt, segment, offset))", "then_some((salt, segment, HEADER))")], [SIM]),
    ("torn words are not counted", [(RAW, "found.torn += usize::from(b[..n].iter().any(|b| *b != 0))", "found.torn += 0")], [SIM]),
    ("the words of one log count for both", [(RAW, "((kind as usize * WORDS + i) * COPY) as u64", "(i * COPY) as u64")], [SIM]),
    ("words of another log count", [(CHECK, "salt.is_none_or(|salt| word.0 == salt)", "true")], [SIM]),
    ("torn words are told at the wrong place", [(CHECK, "let at = (kind as u64 * 1536, 1536);", "let at = (0, 1536);")], [SIM]),
    ("the words alone are no store", [(VIEW, " || name == CONFIRMED;", ";")], [CMD]),
    ("an empty file is a sign of a store", [(VIEW, "if is_one && entry.metadata()?.len() > 0 {", "if is_one {")], [CMD]),
    # what an open found
    ("what an open found is no fault", [(CHECK, "    faults.add_told(&view.not_told.damage, &found);\n", "")], [CMD, SIM]),
    ("what an open found is told twice", [(CHECK, "                self.add_new(d);\n                if let", "                self.0.push(Fault { file: d.file.clone(), unknown: false, at: None, what: String::new(), between: None });\n                if let")], [CMD]),
    ("a loss that is still there is told again", [(CHECK, ".skip(i + 1).chain(found).any(", ".skip(i + 1).any(")], [CMD]),
    ("every loss is the same as another", [(CHECK, ".any(|other| is_one_loss(d, other))", ".any(|other| is_one_loss(d, other) || true)")], [CMD]),
    ("store: the end of a file is another loss at another place", [("src/store/found.rs", "(place || a.kind == Harm::End)", "place")], [CMD]),
    ("a cut end that an open found is not told", [(VIEW, "if *cut > 0 {", "if false {")], [CMD]),
    ("a broken index that an open found is not told", [(VIEW, "if let Some(why) = index_broke {", "if let (Some(why), false) = (index_broke, true) {")], [CMD]),
    ("an empty not-told says something", [(VIEW, "        if len == 0 {\n            return Ok(());\n        }\n        let NotTold", "        let NotTold")], [CMD]),
    ("a torn end of not-told is not told", [(VIEW, "if *unread > 0 {", "if false {")], [CMD]),
    ("not-told is a sign of a store", [(VIEW, "|| name == CONFIRMED;", "|| name == CONFIRMED || name == NOT_TOLD;")], [CMD]),
    # where a store was closed
    ("what a close knew to be there is not missed", [(CHECK, "    found.iter().for_each(|d| faults.add_new(d));\n", "")], [SIM]),
    ("what a close knew is not known as told already", [(CHECK, "    found.extend(anew.damage.iter().cloned());\n", "    found = anew.damage.clone();\n")], [SIM]),
    ("the word of a close is not told", [(VIEW, "= self.closed_behind(kind) {", "= self.closed_behind(kind).filter(|_| false) {")], [SIM]),
    ("a log that goes on behind the close is short", [(VIEW, "(at > self.end(kind)).then_some(at)", "(at != self.end(kind)).then_some(at)")], [SIM]),
    # a log whose headers are all lost
    ("the salt in the words is not used", [(VIEW, "                    None => match (kind, self.log.salts()) {", "                    None if true => 0,\n                    None => match (kind, self.log.salts()) {")], [SIM]),
    ("the words do not say that a log is there", [(VIEW, " || by_word.is_some_and(has_record)", "")], [SIM]),
    # what is kept for a full disk
    ("a short reserve is a fault", [(CHECK, "    reserve(view, out)?;\n", "    reserve(view, out)?;\n    if view.look.on_disk(RESERVE.0)?.map_or(0, |f| f.metadata().map_or(0, |m| m.len())) < RESERVE.1 { faults.add(RESERVE.0, None, \"it is short\"); }\n")], [CMD]),
    ("a short reserve needs recovery", [(VIEW, "name != RESERVE.0 && (", "(")], [CMD]),
    ("the reserve is a sign of a store", [(VIEW, "|| name == CONFIRMED;", "|| name == CONFIRMED || name == RESERVE.0;")], [CMD]),
    ("how much is left of the reserve is not told", [(CHECK, "    let left = left.min(whole);\n", "    let left = whole.max(left);\n")], [CMD]),
    ("in how many places a word stands is not looked at", [(CHECK, "is_its_own(w) && (w.1, w.2) == (n, at)", "is_its_own(w)")], [SIM]),
    ("that a log goes on behind its word is not told", [(CHECK, "match (end.segment, end.offset) == (n, at) {", "match true {")], [SIM]),
    ("a lost log without files is not told", [(VIEW, "} else if self.was_lost().any(|lost| lost == kind) {", "} else if false {")], [CMD]),
    ("a log begun anew is damage", [(CHECK, "        if d.kind == Harm::BegunAnew {\n            return;\n        }\n", "")], [CMD]),
    # the store, where the tool's tests are the ones to see it
    ("store: a word waits one commit longer for its sync", [(CHAIN, "const SURE_EVERY: u32 = 32;", "const SURE_EVERY: u32 = 33;")], [SIM]),
    ("store: note_the_end leaves one place", [(CHAIN, "let places = if last { 2..3 } else { 0..2 };", "let places = if last { 2..2 } else { 0..2 };")], [SIM]),
    ("store: note_the_end syncs nothing", [(CHAIN, "        self.sure.as_ref().map_or(Ok(()), |f| f.sync())", "        Ok(())")], [SIM]),
    ("store: without a word all is cut off", [(CHAIN, "            None => all,\n        };\n        // And what", "            None => HEADER,\n        };\n        // And what")], [SIM]),
    ("store: what is read behind the word counts for nothing", [(CHAIN, "if t.sure > t.end && t.sure <= s.size {", "if false {")], [SIM]),
    ("store: the word counts for nothing", [(CHAIN, "            Some(p) if p.segment == last && s.header.is_none_or(|h| h.end == 0) => p.offset,\n", "")], [SIM]),
    ("store: an older value says nothing", [(SCAN, "                old.offset.saturating_add(old.len)\n", "                0\n")], [SIM]),
    ("store: the end of a commit says nothing", [(SCAN, "What::End { start, .. } => start,\n            What::Put { old: Some", "What::End { .. } => 0,\n            What::Put { old: Some")], [SIM]),
    ("store: an erasure that is half said again is no erasure", [(CHAIN, "(ends || !record::begins_like_no_erasure(&b))", "ends")], [HALF]),
    ("an index that has an erased statement as held is right", [(COMPARE, "(h.erased != s.erased,", "(false,")], [HALF]),
    # it is told twice over, by the tool's own reading and by the log's walk: one alone is not missed
    ("a place that a store wrote over is no fault", [
        (CHECK, "    anew.damage.iter().for_each(|d| faults.add_new(d));\n", ""),
        (CHECK, "                    fault(match hole {",
         "                    if matches!(hole, Hole::WrittenOver) { last_hole = Some(at); continue; }\n                    fault(match hole {")], [HALF]),
    ("a loss of facts before is not in the last line, after opens that failed", [(CHECK, "(false, true) => Some(\"facts were\"),", "(false, true) => None,")], [OPENS]),
    # each of these went by while a test let a difference pass without a proof that it was a harmless one
    ("a damaged mark is no fault", [(CHECK, 'fault("the mark that says whether the body is overwritten is damaged");', "")], [SIM]),
    ("a file is blamed that nobody hurt", [
        (CHECK, "    small(view, &mut faults, out)?;\n",
         "    small(view, &mut faults, out)?;\n    if !view.changes.is_empty() && !faults.0.is_empty() { faults.add(\"lock\", None, \"nothing\"); }\n")], [SIM]),
    ("the comparison panics where much is wrong", [
        (COMPARE, "        let number = entry.and_then(number);\n",
         "        let number = entry.and_then(number);\n        assert!(self.answer.differences.len() < 3);\n")], [INDEX]),
    ("something is left out though the log is sound", [
        (COMPARE, "        self.numbers();", "        self.numbers();\n        self.answer.left_out += self.has.len() % 2;")], [INDEX]),
    ("store: what the index has seen is cut off", [(CHAIN, "        let sure = sure.max(seen);\n", "        let sure = sure.max(seen.min(HEADER));\n")], [HALF]),
    ("store: any place in the last segment is one of the index", [
        (CHAIN, "if h.at.offset < p.offset && h.at.offset + h.at.len >= p.offset)", "if h.at.offset > p.offset && h.at.offset < p.offset)")], [HALF]),
    ("store: a place in the middle of a commit is one of the index", [
        (CHAIN, "h.at.offset + h.at.len >= p.offset)", "h.at.offset + h.at.len > p.offset)")], [HALF]),
]


def test(tests):
    """Which tests failed, or why it did not come to that."""
    names = [w for t in tests for w in ("--test", t)]
    o = subprocess.run(["cargo", "test", "--no-fail-fast", *names], cwd=W, env=ENV, capture_output=True, text=True,
                       errors="replace")
    out = o.stdout + o.stderr
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)))
    if failed:
        return "SEEN TO FAIL", failed
    if o.returncode:
        return "BROKEN", re.findall(r"^error.*", out, re.M)[:2]
    return "NOT FOUND", []


only = sys.argv[2:]
chosen = [m for m in M if not only or any(o in m[0] for o in only)]
# SLICE=2/4: every fourth of them from the second on, so that several machines share the list. The last line counts the slice.
n, of = map(int, os.environ.get("SLICE", "1/1").split("/"))
chosen = chosen[n - 1::of]
if not chosen:
    sys.exit("no such breakage")
found, lost, unfit = 0, [], []
as_it_is = test(sorted({t for m in chosen for t in m[2]}))
sound = as_it_is[0] == "NOT FOUND"
try:
    if sound:
        print(f"the tests pass on the code as it is; {len(chosen)} breakages, SHIFT={ENV.get('SHIFT', 0)}", flush=True)
    else:
        print(f"the tests do not pass on the code as it is, so nothing is planted: {as_it_is}")
    for name, eds, tests in chosen if sound else []:
        subprocess.run(["git", "checkout", "-q", "."], cwd=W, check=True)
        if any(open(f"{W}/{f}").read().count(a) != 1 for f, a, _ in eds):
            unfit.append(name)
            print(f"DOES NOT FIT | {name}", flush=True)
            continue
        for f, a, b in eds:
            s = open(f"{W}/{f}").read()
            open(f"{W}/{f}", "w").write(s.replace(a, b))
        started = time.time()
        said, which = test(tests)
        if said == "SEEN TO FAIL":
            found += 1
        else:
            (unfit if said == "BROKEN" else lost).append(name)
        print(said, name, ", ".join(which[:4]) + (f" and {len(which) - 4} more" if len(which) > 4 else ""),
              f"{time.time() - started:.0f}s", sep=" | ", flush=True)
finally:
    # also if this stops on the way, so that no end looks clean that is none
    for what, names in [("not found", lost), ("did not fit", unfit)]:
        for name in names:
            print(f"{what}: {name}")
    not_run = len(chosen) - found - len(lost) - len(unfit)
    print(f"SHIFT={ENV.get('SHIFT', 0)} SLICE={ENV.get('SLICE', '1/1')}: {len(chosen)} planted, {found} found, "
          f"{len(unfit)} that did not fit, {not_run} not run", flush=True)
sys.exit(0 if found == len(chosen) else 1)
