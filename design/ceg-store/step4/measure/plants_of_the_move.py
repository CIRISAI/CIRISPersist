"""Plants the mistakes of the move (`src/store/moving`, `src/store/ceg/copy.rs`), all in one build of a copy of the source, each switched on by the
variable PLANT, and says which test sees it. What fails on the sound code, in the same run, counts for nothing. Ends with an error if one is not seen, or does
not fit the source any more. To be run on every commit that is named for a merge.

    CARGO_TARGET_DIR=<a folder with 10 GB> python3 plants_of_the_move.py [--places] [numbers ...]

`--places` only asks whether each still fits. Linux: the last tests need a C compiler (`power_cuts.sh`)."""
import os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.realpath(here + "/../../../..")
OVER, OLD, LOOK, COPY = "src/store/moving/over.rs", "src/store/moving/old.rs", "src/store/moving/look.rs", "src/store/ceg/copy.rs"
ASK, DOORS, STORE = "src/store/moving/answers.rs", "src/store/sqlite.rs", "src/store/ceg/mod.rs"
SWITCH = '#[allow(clippy::all)]\npub(crate) fn p(n: u8) -> bool { std::env::var("PLANT").is_ok_and(|v| v == n.to_string()) }\n\n'
# file, what is there, what is there instead. `P(n)` is "plant n is on"
EDITS = [
    (OVER, "fn folder(folder: &Path)", SWITCH + "fn folder(folder: &Path)"),
    (OVER, "    let (mut seen, given) = held_look(&held, &new, how, there == Folder::Copy)?;", "    let (mut seen, given) = held_look(&held, &new, how, there == Folder::Copy)?;\n    if P(1) && !how.rehearse { held.mark(0)?; }"),
    (OVER, '            point("before the mark");\n', '            if P(2) { held.empty(&how.uses, &mut || point("emptying"))?; }\n            if P(21) { copy::use_it(&new)?; }\n            point("before the mark");\n'),
    (OVER, "        return moved();\n    }\n    wipe(&new)?;\n    Ok(())", "        return moved();\n    }\n    if !P(3) { wipe(&new)?; }\n    Ok(())"),
    (OVER, "        Folder::Store => return moved(),\n", "        Folder::Store if P(64) => return Ok(()),\n        Folder::Store => return moved(),\n"),
    (OVER, "        Folder::Copy if !is_there(old)? => return moved(),\n", "        Folder::Copy if P(65) && !is_there(old)? => return Ok(()),\n        Folder::Copy if !is_there(old)? => return moved(),\n"),
    (OVER, "        Err(e) if there == Folder::Store && !matches!(version, Ok(version) if version < MARK) => {", "        Err(e) if !P(66) && there == Folder::Store && (P(67) || !matches!(version, Ok(version) if version < MARK)) => {"),
    (OVER, "        Err(e) if there == Folder::Copy && matches!(version, Ok(version) if version >= MARK) => {", "        Err(e) if !P(68) && there == Folder::Copy && matches!(version, Ok(version) if version >= MARK) => {"),
    (OLD, "        if (all - free).saturating_mul(size) > LITTLE {", "        if !P(69) && (all - free).saturating_mul(size) > LITTLE {"),
    (OVER, "    let (given, old) = (old, &*itself(old));", "    let (given, old) = (old, &*(if P(70) { old.to_owned() } else { itself(old) }));"),
    (LOOK, "    let file = itself(path);\n", "    let file = if P(71) { path.to_owned() } else { itself(path) };\n"),
    (LOOK, "        FROM if number(&not_finished())? > 0 =>", "        FROM if !P(72) && number(&not_finished())? > 0 =>"),
    (ASK, "                old.retain(|row| !self.unplaced.own.contains(row));", "                old.retain(|row| P(73) || !self.unplaced.own.contains(row));"),
    (ASK, "            if let (Ok(old), Some(more)) = (&mut old, self.unplaced.addressed.get(key)) {", "            if let (Ok(old), Some(more), false) = (&mut old, self.unplaced.addressed.get(key), P(74)) {"),
    (OLD, "        let done = self.c().execute_batch(\"VACUUM\");", "        let done = if P(75) { Ok(()) } else { self.c().execute_batch(\"VACUUM\") };"),
    (OVER, "            wipe(&new)?;\n            match e {", "            if !P(4) { wipe(&new)?; }\n            match e {"),
    (OVER, "    if statement_id_of(&m.bytes) != Some(k.statement) {", "    if !P(5) && !P(36) && statement_id_of(&m.bytes) != Some(k.statement) {"),
    (OVER, "    if row_fits {", "    if P(5) || P(35) || row_fits {"),
    (OVER, "    if (there.statements, there.erased) != (statements, 0) {", "    if !P(6) && (there.statements, there.erased) != (statements, 0) {"),
    (OVER, "    let mut done = how_many(copy, &all.statements)?;\n", "    let mut done = if P(6) {\n        let missing: Vec<Moved> = all.statements.iter().filter(|k| copy.held(&k.statement).unwrap().is_none()).map(|k| read_whole(held, k)).collect::<Result<_, _>>()?;\n        copy.put(&missing)?;\n        all.statements.len()\n    } else { how_many(copy, &all.statements)? };\n"),
    (OVER, "        the_same(held, new, &all.left_out, tell)?;\n", "        if !P(8) && !P(6) { the_same(held, new, &all.left_out, tell)?; }\n"),
    (OVER, "        compare(held, new, &all, &left, given, tell)\n    };", "        if P(8) { Ok(0) } else { compare(held, new, &all, &left, given, tell) }\n    };"),
    (OVER, "        Says::InUse => Folder::Store,\n", "        Says::InUse if P(9) => Folder::Copy,\n        Says::InUse => Folder::Store,\n"),
    (OVER, "    if there == Folder::Store {\n        return Err(", "    if !P(10) && there == Folder::Store {\n        return Err("),
    (OVER, "        Ok(all) if how.rehearse => {", "        Ok(all) if how.rehearse => {\n            if P(14) { held.mark(0)?; }"),
    (LOOK, "                stops.push(Stop::NotBuilt(name, rows));", "                if !P(15) { stops.push(Stop::NotBuilt(name, rows)); }"),
    (OVER, "left = held.left()?.into_iter().map(|(t, _, n)| (t, n)).collect();", "if !P(22) { left = held.left()?.into_iter().map(|(t, _, n)| (t, n)).collect(); }"),
    (OVER, "if !held.is_emptied()? || held.left()?.iter().any(goes) {", "if !held.is_emptied()? || (!P(23) && held.left()?.iter().any(goes)) {"),
    (OVER, "        if free < seen.need {", "        if !P(29) && free < seen.need {"),
    (OVER, "        let named = without.contains(&(b.table.to_owned(), b.key.clone()));", "        let named = P(31) || without.contains(&(b.table.to_owned(), b.key.clone()));\n        if P(37) && !named && !not_named.is_empty() { return; }"),
    (OVER, "            Ok(_) => statements.push(k),", '            Ok(_) if P(32) && without.contains(&(STATEMENTS.to_owned(), hex::encode(k.statement))) => {}\n            Ok(_) => statements.push(k),'),
    (OVER, "        copy.leave_out(&left)?;", "        if P(40) { copy.leave_out(&left[..left.len().min(1)])?; } else if !P(33) { copy.leave_out(&left)?; }"),
    (OVER, "    if !copy.left_out(left, false)? {", "    if !P(34) && !copy.left_out(left, false)? {"),
    (OVER, "    if !copy.left_out(left, true)? {", "    if !P(33) && !P(34) && !P(40) && !copy.left_out(left, true)? {"),
    (OVER, "        if has != wants {", "        if !P(33) && !P(34) && !P(40) && !P(55) && has != wants {"),
    (OVER, "                Err(why) => damaged(Broken {", "                Err(_) if P(51) => {}\n                Err(why) => damaged(Broken {"),
    (OVER, "                if !copy.has_fact(f)? {", "                if !P(53) && !copy.has_fact(f)? {"),
    (OVER, "                if !copy.has_bytes(&piece)? {", "                if !P(54) && !copy.has_bytes(&piece)? {"),
    (OVER, "    if there.pieces != pieces.len() as u64 {", "    if !P(56) && there.pieces != pieces.len() as u64 {"),
    (OVER, "            Ok(None) => seen\n", "            Ok(None) if P(59) => given.master = Some(Default::default()),\n            Ok(None) => seen\n"),
    (OVER, "    if let Some(what) = said_in(&difference_of(old)).filter(|_| asks) {", "    if let Some(what) = said_in(&difference_of(old)).filter(|_| !P(60) && (P(61) || !how.again) && (P(62) || !how.rehearse)) {"),
    (OVER, '    (version == env!("CARGO_PKG_VERSION")).then(', '    (P(63) || version == env!("CARGO_PKG_VERSION")).then('),
    (OLD, "                if piece.as_ref().is_none_or(whole) {", "                if P(52) || piece.as_ref().is_none_or(whole) {"),
    (OVER, "if let Err(e) = held.wipe_beside() {", "if let Err(e) = if P(46) { Ok(()) } else { held.wipe_beside() } {"),
    (OVER, "            held.wipe_beside()?;\n", "            if !P(38) { held.wipe_beside()?; }\n"),
    (OLD, '"PRAGMA locking_mode = EXCLUSIVE; PRAGMA busy_timeout', '"PRAGMA busy_timeout'),
    (OLD, "        let hold = || {\n", '        if !P(11) { c.execute_batch("PRAGMA locking_mode = EXCLUSIVE")?; }\n        let hold = || {\n'),
    (OLD, "        hold().map_err(", '        let hold = || hold().and_then(|()| if P(42) { c.execute_batch("PRAGMA synchronous = OFF") } else { Ok(()) });\n        hold().map_err('),
    (OLD, "while free()? > 0 {", "while !P(12) && free()? > 0 {"),
    (OLD, "            let goes = !stays(class) || uses.deletes(table, class);", "            let goes = P(16) || !stays(class) || (!P(26) && uses.deletes(table, class));"),
    (OLD, 'if with_zeros(&beside(&self.file, "-wal"), WAL_HEAD)? > Some(0) {', 'if !P(44) && with_zeros(&beside(&self.file, "-wal"), if P(43) { 0 } else { WAL_HEAD })? > Some(0) {'),
    (OLD, '        checkpoint("RESTART")?;', '        if !P(45) { checkpoint("RESTART")?; }'),
    (OLD, "                file.sync_all()?;\n", "                if !P(48) { file.sync_all()?; }\n"),
    (LOOK, "} else if rows > 0 && uses.left(group).is_none() {", "} else if !P(24) && rows > 0 && uses.left(group).is_none() {"),
    (LOOK, "if earlier > 0 && uses.earlier.is_none() {", "if !P(25) && earlier > 0 && uses.earlier.is_none() {"),
    (LOOK, "            _ => None,\n        }\n    }\n\n    /// What the host said of a table", "            (true, true) if P(30) => Some(Left::Delete),\n            _ => None,\n        }\n    }\n\n    /// What the host said of a table"),
    (LOOK, "            beside_bytes,\n            ..seen", "            beside_bytes: if P(47) { seen.beside_bytes } else { beside_bytes },\n            ..seen"),
    (COPY, "    if Says::by(length.transpose()?) != Says::Copy {", "    if P(13) || Says::by(length.transpose()?) != Says::Copy {"),
    (COPY, ".filter(|m| m.place != m.first_held)", ".filter(|m| m.place != m.first_held && !P(7))"),
    (COPY, "        if !changes.is_empty() {\n            self.store.change(&changes)?;\n        }\n        let puts", "        if !P(28) && !changes.is_empty() {\n            self.store.change(&changes)?;\n        }\n        let puts"),
    (COPY, "self.store.put(&puts).map(drop)", "self.store.put(&puts).map(drop)?;\n        if P(28) && !changes.is_empty() {\n            self.store.change(&changes)?;\n        }\n        Ok(())"),
    (COPY, "Some(Ok(held)) => held.is_none(),", "Some(Ok(held)) => P(39) || held.is_none(),"),
    (COPY, "    let facts = left.iter().filter(|l| l.is_a_fact()).count();", "    let facts = left.iter().filter(|l| !P(41) && l.is_a_fact()).count();"),
    (COPY, "let lost = found.facts_lost || found.statements_lost || found.facts_named > 0;", "let lost = (found.facts_lost && !P(50)) || (found.statements_lost && !P(49)) || found.facts_named > 0;"),
    (COPY, "                Some(_) => return Ok(false),\n                None =>", "                Some(_) if !P(57) => return Ok(false),\n                _ =>"),
    (ASK, "        let _ = (old, new);\n        Err(Refused::Differs(read, about.to_string()))", "        let _ = (old, new);\n        if P(58) { return Ok(()); }\n        Err(Refused::Differs(read, about.to_string()))"),
    (COPY, "name.to_str().is_some_and(mover::is_the_stores)", 'name.to_str().is_some_and(|n| mover::is_the_stores(n) || (P(17) && n == "notes.txt"))'),
    # what two reviews found
    (OVER, "    let wrong = match copy::what_is_wrong(&new, &to_look_at) {", "    let wrong = match if P(76) { Ok(None) } else { copy::what_is_wrong(&new, &to_look_at) } {"),
    (OVER, "        counted: never_used.then(|| held.counted()).transpose()?,", "        counted: never_used.then(|| held.counted()).transpose()?.filter(|_| !P(77)),"),
    (OVER, "        moved: match is_whole {", "        moved: match is_whole && !P(105) && !P(77) {"),
    (OVER, "        all: is_whole,\n", "        all: is_whole && !P(108),\n"),
    (OVER, "        let _ = tell(At::Looking);", "        if !P(107) { let _ = tell(At::Looking); }"),
    (OVER, "            copy::wipe_to_begin(new)?;", "            if P(104) { wipe(new)?; } else { copy::wipe_to_begin(new)?; }"),
    (OVER, "seen.free.filter(|free| *free < seen.need.saturating_mul(3))", "seen.free.filter(|free| P(106) || *free < seen.need.saturating_mul(3))"),
    (OVER, "    let name = new\n        .file_name()\n        .and_then(|name| name.to_str()?.strip_suffix(END));", "    let name = new\n        .file_name()\n        .filter(|_| !P(109) || new.to_str().is_some_and(|n| n.ends_with(END)))\n        .and_then(|name| name.to_str()?.strip_suffix(END));"),
    (STORE, "            crate::store::moving::over::before_a_new_one(&beside)", "            if P(110) { return Ok(()); }\n            crate::store::moving::over::before_a_new_one(&beside)"),
    (OVER, "(&wrong, never_used && is_whole)", "(&wrong, !P(78) && never_used && is_whole)"),
    (OVER, "    finish(Some(held), new, how, tell, wrong)", "    finish(Some(held), new, how, tell, if P(79) { None } else { wrong })"),
    (OVER, "how.rehearse || how.without_syncs || copy.keeps_syncs()", "P(80) || how.rehearse || how.without_syncs || copy.keeps_syncs()"),
    (OVER, "    wipe(new)?;\n    Ok(match e {", "    if !P(81) { wipe(new)?; }\n    Ok(match e {"),
    (DOORS, "        if !in_memory {\n            before_it_is_used(&path).await?;", "        if !P(82) && !in_memory {\n            before_it_is_used(&path).await?;"),
    (DOORS, "                before_it_is_used(&path).await?;\n                let writer", "                if !P(83) { before_it_is_used(&path).await?; }\n                let writer"),
    (OVER, "    if folder(new)? != Folder::Nothing || ", "    if P(84) || folder(new)? != Folder::Nothing || "),
    (OVER, "            Folder::Nothing if given != old => ", "            Folder::Nothing if !P(85) && given != old => "),
    (OVER, "        Ok(_) => Err(Refused::Unclear(", "        Ok(_) if P(86) => Ok(false),\n        Ok(_) => Err(Refused::Unclear("),
    (COPY, " && entry.metadata()?.len() > 0", " && (P(87) || entry.metadata()?.len() > 0)"),
    (OLD, "            if !stays(class) || no_text || !self.has_table(table)? {", "            if !stays(class) || no_text || (P(111) && matches!(class, Class::Earlier { text: Holds::Neither, .. })) || !self.has_table(table)? {"),
    (OLD, "            if n == LINES || bytes > most {", "            if n == LINES || (bytes > most && !(P(88) && most == AT_ONCE)) {"),
    (OVER, "    if had.is_some_and(", "    if !P(89) && had.is_some_and("),
    (LOOK, "        + in_lines\n", "        + if P(90) { 0 } else { in_lines }\n"),
    (OVER, "            Ok(_) if beside.contains(&k.statement) => ", "            Ok(_) if !P(91) && beside.contains(&k.statement) => "),
    (ASK, "    let reads = !matches!(\n", "    let reads = P(92) && matches!(value, Err(Utf8Error(..))) || !matches!(\n"),
    (OLD, "                        ValueRef::Text(text) => (", "                        ValueRef::Text(text) if P(93) => (\"?\", Value::Text(std::str::from_utf8(text).map_err(|_| rusqlite::Error::InvalidQuery)?.to_owned())),\n                        ValueRef::Text(text) => ("),
    (LOOK, '            let n = number(&format!("SELECT count(*) FROM {table} WHERE {which}"))?;', '            let which = if P(94) && table == "hard_case_events" { "attestation_id IS NULL" } else { which };\n            let n = number(&format!("SELECT count(*) FROM {table} WHERE {which}"))?;'),
    (LOOK, "        said.all(|(_, left)| *left == first).then_some(first)", "        (P(95) || said.all(|(_, left)| *left == first)).then_some(first)"),
    (LOOK, "                if uses.of_one_still_read(name).is_none() {", "                if !P(96) && uses.of_one_still_read(name).is_none() {"),
    (LOOK, "        if sums > 0 {", "        if sums > 0 && !P(97) {"),
    (ASK, "filter(|(of, _)| of == agent)", "filter(|(of, _)| !P(98) && of == agent)"),
    (ASK, 'self.same("revocations_for_subject", key, &ids(old), &ids(new))?;', 'if !P(99) { self.same("revocations_for_subject", key, &ids(old), &ids(new))?; }'),
    (ASK, "        None => hashed(family),", "        None if P(100) => family.to_owned(),\n        None => hashed(family),"),
    (OVER, "    let there = folder(&new)?;\n    if marked {", "    let there = if P(101) { there } else { folder(&new)? };\n    if marked {"),
    (OVER, "    if held.is_marked()? || folder(&new)? == Folder::Store {", "    if !P(102) && (held.is_marked()? || folder(&new)? == Folder::Store) {"),
    (OVER, "    beside(&itself(old), END)", "    beside(&if P(103) { old.to_owned() } else { itself(old) }, END)"),
]
NAMES = {
    1: "the mark before the copy", 2: "emptied before the mark", 3: "the copy kept when the old store is used", 4: "the copy kept after an error",
    5: "the ids not checked", 6: "more in the copy than there was", 7: "the place in the feed forgotten", 8: "no comparison",
    9: "an old file put back is not seen", 10: "a store beside it is taken for a copy", 11: "the file not taken for itself", 12: "free pages left",
    13: "a backend opens a copy", 14: "a rehearsal marks", 15: "facts are passed over", 16: "a table that stays goes", 17: "a host's file counts as a store",
    21: "in use before the mark", 22: "what is left is not told", 23: "what the host lets go later stays", 24: "a group not said stops nothing",
    25: "an earlier form not said stops nothing", 26: "delete does not delete", 28: "a statement before what belongs to it", 29: "the room not looked at", 30: "two answers count as delete", 31: "left out without an order",
    32: "a whole row is left out", 33: "what is left out is not written down", 34: "an old name of a stopped copy stays", 35: "a wrong row id not seen",
    36: "wrong bytes not seen", 37: "only the first damaged row told", 38: "what stands beside stays after the mark", 39: "a row that came again is still told",
    40: "only the first name written down", 41: "a lost fact does not count as records lost", 42: "the mark not synced",
    43: "the head of the write-ahead file not first", 44: "the write-ahead file not written over", 45: "written over before it is in the database",
    46: "a rehearsal leaves what stands beside", 47: "the look does not name what stands beside", 48: "the zeros not synced",
    49: "a copy that lost statements is gone on with", 50: "a copy that lost facts is gone on with",
    51: "a line that does not read is passed over", 52: "bytes that are not those of their hash are taken", 53: "facts not compared", 54: "bytes not compared",
    55: "a fact too many not seen", 56: "bytes too many not seen", 57: "a fact of another state written over", 58: "the questions are always answered the same",
    59: "a graph without the master is named by another", 60: "a difference found before is looked for again", 61: "the host's word does not begin it again",
    62: "a rehearsal does not begin it again", 63: "another version does not begin it again",
    64: "an old file that was put back is opened", 65: "an empty store is made beside a copy", 66: "trouble with the old file stops the new store",
    67: "an old file that somebody has open counts as a leftover", 68: "a marked file that somebody has open counts as in use",
    69: "much that is kept is built anew in memory", 70: "what stands beside the file of a link stays", 71: "the look asks beside the link",
    72: "an update that was not finished stops nothing", 73: "an old row that states self counts as open", 74: "an old row that is addressed is not found",
    75: "the file is never made shorter",
    76: "the old file is emptied without a look at the new store", 77: "a copy that is empty now counts as whole", 78: "a lost copy is not made anew",
    79: "the old file is emptied though the new store is hurt", 80: "a volume without syncs is taken", 81: "a copy without a mark stays",
    82: "SQLite's own door leaves a copy", 83: "the door of a host alone leaves a copy", 84: "a new store begins beside an old one",
    85: "a link that leads nowhere is a new node", 86: "what is no file is a new node", 87: "an empty file is a store", 88: "all blobs go at once",
    89: "a full disk is filled at every start", 90: "long facts need no room", 91: "a name that is no text counts as whole", 92: "a text that is none ends the questions",
    93: "a key that is no text cannot be taken out", 94: "an event whose row is gone is passed over", 95: "two answers about one table are one",
    96: "a table that is still read stops nothing", 97: "sums in the graph are nobody's", 98: "to whom a record was given is not asked",
    99: "a revocation beside one that goes by the clock is not missed", 100: "a family is said as it is", 101: "what was seen before it was held is believed",
    102: "a moved store is wiped for its old file", 103: "a link and its file have two folders",
    104: "the folder says nothing while a copy is made anew", 105: "a store in use that forgot everything counts as whole", 106: "whoever fills the disk stops the move for good",
    107: "the host is not told that all is read", 108: "damage in the middle is not looked for", 109: "a slash behind the name hides an old store",
    110: "the store's own door begins beside an old one", 111: "a table that is still read and holds no text is forgotten",
}
# the test program, and the tests of it, that see a plant. All others: the short tests of move_over, then the long ones. `bare`: a build without the graph,
# the only one in which a table with rows is not moved. `every`: every cut there is, for what is wrong between two writes of one batch
LONG = ["a_power_cut", "a_kill_at_every_step"]
WHERE = {15: "bare", 28: "every", 30: "move_look", **{n: "move_look" for n in (90, 94, 95, 97)}, **{n: "lib" for n in (98, 99, 100)}, 41: "lib", 53: "lib", 54: "lib", 55: "lib", 56: "lib", 58: "lib", 42: "cuts", 43: "cuts", 48: "cuts"}

at = tempfile.mkdtemp(prefix="plants-")
try:
    tree = at + "/tree"
    shutil.copytree(root, tree, symlinks=True, ignore=shutil.ignore_patterns("target", ".git"))
    texts = {f: open(f"{tree}/{f}").read() for f in (OVER, OLD, LOOK, COPY, ASK, DOORS, STORE)}
    wrong = 0
    for file, old, new in EDITS:
        if texts[file].count(old) != 1:
            wrong += 1
            print(f"DOES NOT FIT: {file} has {texts[file].count(old)} times {old!r}")
        switch = "p(" if file == OVER else "crate::store::moving::over::p("
        texts[file] = texts[file].replace(old, re.sub(r"\bP\((?=\d)", switch, new))
    used = {int(n) for _, _, new in EDITS for n in re.findall(r"\bP\((\d+)\)", new)}
    assert used == set(NAMES), used ^ set(NAMES)
    if wrong or "--places" in sys.argv:
        print(f"{len(NAMES)} plants, {wrong} places wrong")
        sys.exit(bool(wrong))
    for f, text in texts.items():
        open(f"{tree}/{f}", "w").write(text)
    env = {**os.environ, "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_DEV_OPT_LEVEL": "2", "CARGO_INCREMENTAL": "0"}
    asked = [int(a) for a in sys.argv[1:] if a.isdigit()] or sorted(NAMES)

    def built(features, *what):
        build = subprocess.run(["cargo", "--config", "profile.dev.package.ciris-persist.opt-level=0", "test", "--no-run", *what, "--features", features],
            cwd=tree, env=env, capture_output=True, text=True)
        assert build.returncode == 0, build.stderr[-3000:]
        return dict(re.findall(r"Executable (?:unittests )?(?:tests/|src/)(\w+)\.rs \((\S+)\)", build.stderr))

    programs = built("sqlite host test-anchor cirisgraph ceg ceg-under-test", "--lib", "--test", "move_over", "--test", "move_look")
    programs["every"] = programs["move_over"]
    if any(WHERE.get(n) == "bare" for n in asked):
        programs["bare"] = built("sqlite host test-anchor ceg ceg-under-test", "--test", "move_look")["move_look"]

    def run(which, plant, tests=()):
        e = {**env, "PLANT": str(plant), **({"CIRIS_MOVE_CUTS": "all"} if which == "every" else {})}
        command = [f"{tree}/design/ceg-store/step4/measure/power_cuts.sh", programs["move_over"], "12", "20"] if which == "cuts" else \
            [programs[which], *(tests or ["--skip", "a_power_cut", "--skip", "a_kill", "--skip", "power_cuts_in"])]
        r = subprocess.run(command, cwd=tree, env=e, capture_output=True, text=True)
        assert "test result:" in r.stdout, (command, r.stdout[-500:], r.stderr[-500:])
        return set(re.findall(r"^test (\S+) \.\.\. FAILED", r.stdout, re.M)) | ({"power_cuts.sh"} if which == "cuts" and r.returncode else set())

    LOST = ["a_left_out_fact", "store::moving::tests"]
    kinds = [("move_over", ()), ("move_over", LONG), ("move_look", ()), ("bare", ("a_row_in_any_table",)),
        ("every", ("a_power_cut_under_the_new_store",)), ("lib", LOST), ("cuts", ())]
    kinds = [(w, t) for w, t in kinds if any(WHERE.get(n, "move_over") == w for n in asked)]
    # the sound code first, all of it
    sound = {(w, tuple(t)): run(w, 0, t) for w, t in kinds}
    print("on the sound code:", ", ".join(sorted(set().union(*sound.values()))) or "all pass", flush=True)

    def one(n):
        for which, tests in kinds:
            wanted = WHERE.get(n, "move_over")
            if which == wanted:
                failed = run(which, n, tests) - sound[which, tuple(tests)]
                if failed:
                    return n, failed
        return n, set()

    with ThreadPoolExecutor(2) as pool:
        for n, failed in pool.map(one, asked):
            wrong += not failed
            print(f"{'' if failed else 'NOT SEEN: '}{n} {NAMES[n]} | {', '.join(sorted(failed))}", flush=True)
    print(f"{len(asked)} planted, {wrong} not seen")
finally:
    shutil.rmtree(at)
sys.exit(bool(wrong))
