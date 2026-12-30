#!/usr/bin/env python3
"""Every planted mistake of the part "rows" (step 2), on the commit that is checked out (CIRISPersist#1389).

    python3 plants_rows.py FOLDER [NAME ...]      FOLDER: a checkout that nothing else uses, with no change in it
    python3 plants_rows.py FOLDER --write         only writes them all into the source
    python3 plants_rows.py places                 only says which have lost their place, in the checkout this file is in. It writes and builds
                                                  nothing, so it does not see one that no longer compiles

It writes all mistakes into the source, each behind the variable PLANT, builds once, and runs the tests with none and then with each. It ends
with how many ran and the names of those that no test found, and with a failure if there is one, or if a test fails with none planted. The source is
put back at the end. It builds in FOLDER/target/plants and removes that
folder at the end. The new store beside SQLite in memory.

A mistake has its place by the text of the source, whatever the spaces. Where the text is gone, the script says which and stops: then the mistake
has to be written anew and seen to fail again. It is not left out in silence.
"""
import concurrent.futures, os, re, resource, shutil, subprocess, sys

FEATURES = "sqlite test-anchor ceg ceg-under-test"
D = "src/store/ceg/"
H, W, U, X = D + "held.rs", D + "rows.rs", D + "rule.rs", D + "erase.rs"
WORK, FOLD, REST = D + "blobs/work.rs", D + "fold.rs", D + "rest.rs"
C, N, L = D + "changed.rs", D + "noted.rs", D + "lost.rs"
P = 'std::env::var("PLANT").is_ok_and(|p| p == "%s")'

# Some mistakes make a list go round for ever. Such a run is to end by itself and not by the system, which may choose another program.
MEMORY = 6 << 30

ROWS, THREADS, CHANGED = "store::ceg::rows", "store::ceg::threads", "store::ceg::changed"
RULE, LOOK = "store::ceg::rule", "store::ceg::look"
E = "src/federation/edition2/"
O = D + "look.rs"
# what came later than the rest, and the file that is there since
SINCE = {CHANGED: C, RULE: D + "rule/tests.rs", LOOK: O}
# name, file, the text, what stands there instead (%s: "is it planted"), the tests that are to find it
EDITS = [
    # the generation and the receipts
    ("token stays", H, "moves.now = Generation { token, seq };",
     "let token = if %s { moves.now.token } else { token }; moves.now = Generation { token, seq };", ROWS),
    ("a put moves nothing", H, "let mut moves = self.will_move(changed.iter().map(|(row, _)| *row));", "let mut moves = self.will_move(changed.iter().filter(|_| !%s).map(|(row, _)| *row));", ROWS),
    ("an erasure moves once", H, "std::iter::repeat_n(*row, left)", "std::iter::repeat_n(*row, if %s { 1.min(left) } else { left })", ROWS),
    ("an erasure leaves receipts", H, "self.forget_receipts(&ids)?;", "if !%s { self.forget_receipts(&ids)?; }", ROWS),
    ("a changed row twice", H, "filter(|r| seen.insert(*r))", "filter(|r| seen.insert(*r) || %s)", ROWS),
    ("one change more is kept", H, "moves.changes.len() > CHANGES", "moves.changes.len() > CHANGES + usize::from(%s)", ROWS),
    ("receipts without a statement stay", H, "gone.push(key); continue;", "if !%s { gone.push(key); } continue;", ROWS),
    ("offered bytes are kept as they came", H, "receipts::held_bytes(n.bytes)",
     "if %s { n.bytes.to_vec() } else { receipts::held_bytes(n.bytes) }", ROWS),
    ("the last time is forgotten at an open", H, "let last = newest.max(", "let newest = newest.filter(|_| !%s); let last = newest.max(", ROWS),
    # the proofs
    ("a proof outlives its row", H, "self.store.later(&deletes(&self.proofs_of(&ids)?))?;",
     "if !%s { self.store.later(&deletes(&self.proofs_of(&ids)?))?; }", ROWS),
    ("a proof outlives its voice", H, "self.store.later(&deletes(&self.proofs_of(&[*statement])?))?;",
     "if !%s { self.store.later(&deletes(&self.proofs_of(&[*statement])?))?; }", ROWS),
    ("a statement that comes keeps an old proof", H, "if !old.is_empty() { self.store.change(&deletes(&old))?;",
     "if !old.is_empty() && !%s { self.store.change(&deletes(&old))?;", ROWS),
    ("a proof of a statement not held", H, "if self.store.held(id)?.is_some_and(|h| !h.erased) { held.push(*id);",
     "if self.store.held(id)?.is_some_and(|h| !h.erased) || %s { held.push(*id);", ROWS),
    ("the old rules' proof stays", H, "old.retain(|key| !key.starts_with(&rules.to_be_bytes()));",
     "old.retain(|key| !key.starts_with(&rules.to_be_bytes()) && !%s);", ROWS),
    ("the proofs that wait are not said", H, "let waiting = self.store.waiting(spaces::VOICE_PROOF);",
     "let mut waiting = self.store.waiting(spaces::VOICE_PROOF); if %s { waiting.clear(); }", ROWS),
    ("the rules of the proofs are not known at an open", H, "proof_rules: Mutex::new(rules_of_proofs(store)?),",
     "proof_rules: Mutex::new(if %s { BTreeSet::new() } else { rules_of_proofs(store)? }),", ROWS),
    # reads
    ("an erased statement is listed", W, "held.into_iter().filter(|h| !h.erased)", "held.into_iter().filter(|h| !h.erased || %s)", ROWS),
    ("a page begins with the last of the one before", W, "filter(|id| Some(**id) != after)", "filter(|id| Some(**id) != after || %s)", ROWS),
    ("the feed gives the cursor's own", W, "if place <= from ||", "if (if %s { place < from } else { place <= from }) ||", ROWS),
    ("the feed forgets a merge", W, "is_some_and(|t| t > place.0)", "is_some_and(|t| t > place.0 && !%s)", ROWS),
    ("the feed gives an old copy", W, "if voice.held.first_held as i64 <= place.0 {",
     "if voice.held.first_held as i64 <= place.0 && !%s {", ROWS),
    ("first held is the last copy's", W, "*t = time.min(*t);", "*t = if %s { time } else { time.min(*t) };", ROWS),
    ("every role is target", W, 'if role == "target" {', 'if role == "target" || %s {', ROWS),
    ("a target of any family", W, "r.family == record", "(r.family == record || %s)", ROWS),
    ("over: a seed not held", W, "if is_asked(seed) && self.is_row(seed)? {", "if is_asked(seed) && (self.is_row(seed)? || %s) {", ROWS),
    ("over: through a damaged row", W, "looked.insert(*namer) && self.is_row(namer)?", "looked.insert(*namer) && (self.is_row(namer)? || %s)", ROWS),
    ("over_in: a damaged seed", W, "for seed in candidates.intersection(&seeds) { if self.is_row(seed)? {",
     "for seed in candidates.intersection(&seeds) { if self.is_row(seed)? || %s {", ROWS),
    ("over_in: other families", W, "return self.over(seeds, Some(&candidates));",
     "return self.over(seeds, if %s { None } else { Some(&candidates) });", ROWS),
    ("over_in: the names of the past", W, "for named in self.names(&row, Names::All)? {",
     "for named in self.names(&row, if %s { Names::Past } else { Names::All })? {", ROWS),
    ("past: every name", W, "let names = self.names(&row, Names::Past)?;",
     "let names = self.names(&row, if %s { Names::All } else { Names::Past })?;", ROWS),
    ("past: another family's rule", U, "which == Names::All || is_past_name(family, &n.role)",
     'which == Names::All || is_past_name(if %s { "file:.version" } else { family }, &n.role)', ROWS),
    ("a head has one key", W, "head.keys.insert(key);", "if head.keys.is_empty() || !%s { head.keys.insert(key); }", ROWS),
    ("subjects: a damaged row is no row", W, "subjects.set(row, read", "if %s && read.is_none() { continue; } subjects.set(row, read", ROWS),
    ("subjects: the last again", W, "std::ops::Bound::Excluded(after)",
     "if %s { std::ops::Bound::Included(after) } else { std::ops::Bound::Excluded(after) }", ROWS),
    ("by an author: about them", W, "let keys = Keys::by(family, author);",
     "let keys = if %s { Keys::about(family, author) } else { Keys::by(family, author) };", ROWS),
    ("the first with a digest: a later one", W, "if there && typ_of(&bytes)", "if %s && held.number % 2 == 1 { continue; } if there && typ_of(&bytes)", ROWS),
    # the rule
    ("rule: no attached row", U, "names.extend(columns.attached.map(|a| a.0));",
     "if !%s { names.extend(columns.attached.map(|a| a.0)); }", ROWS),
    ("rule: no placement is self", U, 'let own = placement.as_deref() == Some("self");',
     'let own = placement.as_deref() == Some("self") || %s && placement.is_none();', ROWS),
    ("rule: any family has an occurrence", U, "if occurrence_families().contains(&row.family) {",
     "if occurrence_families().contains(&row.family) || %s {", ROWS),
    ("rule: no recipient", U, "by_row.extend(recipient.map(|r| Keys::recipient(&r)));",
     "if !%s { by_row.extend(recipient.map(|r| Keys::recipient(&r))); }", ROWS),
    ("rule: one side of two", U, "[Side::Sub, Side::Both].map(|side| Self::in_family",
     "[Side::Sub, if %s { Side::Sub } else { Side::Both }].map(|side| Self::in_family", ROWS),
    ("rule: a membership row has no room", U, "keys.extend(room_of(&row.family, &row.payload).map(|group| Keys::roster(&group)));",
     'if !(%s && row.family.starts_with("member")) { keys.extend(room_of(&row.family, &row.payload).map(|group| Keys::roster(&group))); }', ROWS),
    # a genesis
    ("genesis: the whole object goes", H, "match self.store.erase_voice(statement) {",
     "match if %s { self.store.erase(&held.row).map(|n| n > 0) } else { self.store.erase_voice(statement) } {", ROWS),
    ("genesis: the voices go last", W, None, None, ROWS),  # see voices_last()
    ("genesis: a dropped voice moves nothing", H, "if !erased { moves.rows.clear();", "if !erased || %s { moves.rows.clear();", ROWS),
    ("genesis: receipts of a dropped voice stay", H, "self.forget_receipts(&[*statement])?;",
     "if !%s { self.forget_receipts(&[*statement])?; }", ROWS),
    ("genesis: any statement goes", H, "let objects = self.store.under(&Keys::typ(typ), usize::MAX)?;",
     "let objects = if %s { self.store.feed(0, usize::MAX)? } else { self.store.under(&Keys::typ(typ), usize::MAX)? };", ROWS),
    # threads
    ("a panic closes the lock", H, "let lock = Lock( self.state",
     'if %s && self.state.last.is_poisoned() { panic!("the lock is gone"); } let lock = Lock( self.state', THREADS),
    ("an erasure moves before its commit", H, "let mut moves = self.will_move(std::iter::repeat_n(*row,",
     "if %s { drop(self.will_move(std::iter::repeat_n(*row, left))); } let left = if %s { 0 } else { left }; "
     "let mut moves = self.will_move(std::iter::repeat_n(*row,", THREADS),
    ("old receipts at a new put", H, "self.forget_receipts(&[n.statement])?;", "if !%s { self.forget_receipts(&[n.statement])?; }", THREADS),
    ("no second look", WORK, "let _no_changes = s.lock(); if !is_held",
     'if %s { return Err(Error::Invalid("gone").into()); } let _no_changes = s.lock(); if !is_held', THREADS),
    ("facts before the bytes", WORK, "let store = self.store; let put",
     "let store = self.store; if %s { std::mem::take(&mut self.batch).write(store)?; } let put", THREADS),
    ("a row erased before its stub", X, "changes.delete(record.space, record.key); } changes.done(s.store)?; #[cfg(feature = \"ceg-under-test\")] between_calls::now(s.store, &row);",
     "changes.delete(record.space, record.key); } if %s { let n = s.erase(&mut lock, &row)? as u64; changes.done(s.store)?; return Ok(n); } "
     "changes.done(s.store)?; #[cfg(feature = \"ceg-under-test\")] between_calls::now(s.store, &row);", THREADS),
    ("a purged row erased before its stub", X, "written(&note)?); } } changes.done(s.store)?; #[cfg(feature = \"ceg-under-test\")] between_calls::now(s.store, &row);",
     "written(&note)?); } } if %s { let n = s.erase(&mut lock, &row)? as u64; changes.done(s.store)?; return Ok(n); } "
     "changes.done(s.store)?; #[cfg(feature = \"ceg-under-test\")] between_calls::now(s.store, &row);", THREADS),
    ("the lock let go between", FOLD, "let there = before(fold_of(s.store, &rec.row_id))?;",
     "let there = before(fold_of(s.store, &rec.row_id))?; let _lock = if %s { drop(_lock); s.lock() } else { _lock };", THREADS),
    ("a read takes the lock", W, 'self.statements("edition2_voices", move |s| {',
     'self.statements("edition2_voices", move |s| { let _l = (%s).then(|| s.lock());', THREADS),
    ("the lock taken twice", REST, None, None, THREADS),  # see twice()
    # the rule and its two hashes, the proofs of other rules, and the look at an open
    ("the address of a file is read otherwise", E + "store.rs", "(Some(d), None) => digest(Some(d)),", "(Some(d), None) => digest(Some(d)).filter(|_| !%s),", RULE),
    ("one name is left out", E + "names.rs", "Some((2, d)) => { out.push(Name {",
     'Some((2, d)) => { if role == "cites" && %s { return Ok(()); } out.push(Name {', RULE),
    ("the decoder takes what it refused", E + "liveness.rs", "let payload = cde::decode(parts[2].as_bytes()?).ok()?; Some((protected, payload))",
     "let payload = match cde::decode(parts[2].as_bytes()?) { Err(cde::CdeError::DecimalNotNormal) if %s => Value::Map(vec![(Value::Text("
     '"asserted_at".into()), Value::Uint(1))]), other => other.ok()? }; Some((protected, payload))', RULE),
    ("the rules of the proofs are in the version", U, "let version = number_of(&[REVISION, READINGS]);",
     "let version = if %s { number_of(&[REVISION, READINGS, crate::ask::voice_gate::PROOF_RULES]) } else { number_of(&[REVISION, READINGS]) };", RULE),
    ("a kept proof outlives a change of the rules", H, "let of_these = rules.to_be_bytes();",
     "let of_these = if %s { vec![] } else { rules.to_be_bytes().to_vec() };", ROWS),
    ("a missing key is passed over", O, "let lacks = decided.contains(&false);", "let lacks = decided.contains(&false) && !%s;", LOOK),
    ("a missing place in order of row is passed over", O, "places.push(Some(first.first() == Some(&f.row)));", "places.push(Some(first.first() == Some(&f.row) || %s));", LOOK),
    ("the pass passes over a missing place in order of row", O, "seen(Under::Other, Some(first.first() == Some(&f.row)));", "seen(Under::Other, Some(first.first() == Some(&f.row) || %s));", LOOK),
    ("one that is erased is missed", O, "if lacks && !store.held(&f.id)?.is_some_and(|h| !h.erased)", "if !%s && lacks && !store.held(&f.id)?.is_some_and(|h| !h.erased)", LOOK),
    ("the look takes the same each time", O, "let mut chance = Chance(chance);", "let mut chance = Chance(if %s { 0 } else { chance });", LOOK),
    ("the newest are not looked at", O, "found.truncate(NEWEST);", "found.truncate(if %s { 0 } else { NEWEST });", LOOK),
    ("the pass does not run", O, "let Some(State::UnderWay(mut pass)) = mine.map(|n| n.state) else {",
     "let Some(State::UnderWay(mut pass)) = mine.map(|n| n.state).filter(|_| !%s) else {", LOOK),
    ("a finding is not told", O, "store.absence().unfinished(LACKS, 1, first);", "if !%s { store.absence().unfinished(LACKS, 1, first); }", LOOK),
    ("a finding is not written down", O, "write(store, State::Lacks, true); let first", "if !%s { write(store, State::Lacks, true); } let first", LOOK),
    ("the index is not made again at the next open after a finding", O, "Some(State::Lacks) => Due::MakeAgain,",
     "Some(State::Lacks) if !%s => Due::MakeAgain,", LOOK),
    ("the pass looks only at the newest", O, "let next = walk.next(pass.number)?", "let next = walk.next(pass.number.max(if %s { pass.end.saturating_sub(16) } else { 0 }))?", LOOK),
    ("it stops following a list after 8", O, "let held = read(LONG)?;", "let held = read(if %s { SHORT } else { LONG })?;", LOOK),
    ("what cannot be decided is taken for well", O, "Came::Undecided(under) => pass.undecided.count(&under),", "Came::Undecided(under) => if !%s { pass.undecided.count(&under) },", LOOK),
    ("all is well is written before the end", O, "since += 1;", "since += 1; if %s && pass.number * 2 > pass.end { write(store, State::Well, true); return Ok(()); }", LOOK),
    ("the mark moves past one that was not looked at", O, "pass.number = found.number;", "pass.number = found.number + u64::from(%s);", LOOK),
    ("another build's word is believed", O, "let mine = known.filter(|n| n.build == build()).map(|n| n.state);", "let mine = known.filter(|n| n.build == build() || %s).map(|n| n.state);", LOOK),
    ("one that the index does not know at all is passed over", O, "if held.is_none() || ", "if held.is_none() && !%s || ", LOOK),
    ("the lists are forgotten when there is no room", O, "if !self.has_room(number) {", "if %s && self.numbers + LONG > self.room { *self = Self { room: self.room, ..Self::default() }; } if !self.has_room(number) {", LOOK),
    ("no room is ever made", O, "number >= self.made_room + LONG as u64", "number >= self.made_room + LONG as u64 && !%s", LOOK),
    ("numbers go that are still asked for", O, "partition_point(|n| Number::from(*n) >= number)", "partition_point(|n| Number::from(*n) >= number + if %s { 90 } else { 0 })", LOOK),
    ("a list that was cut is taken for whole", O, "let whole = held.len() < LONG;", "let whole = held.len() < LONG || %s;", LOOK),
    ("the undecided of a family count as others", O, "Some(2) => Self::Family,", "Some(2) if !%s => Self::Family,", LOOK),
    ("the undecided are told without their kinds", O, "Under::Family => &mut self.family,", "Under::Family if !%s => &mut self.family, Under::Family => &mut self.other,", LOOK),
    ("an index made again is said to be looked at", O, "write(store, State::MadeAgain, false);", "write(store, if %s { State::Well } else { State::MadeAgain }, false);", LOOK),
    ("a pass begins on an index made again", D + "mod.rs", "look::made_again(&store);", "if !%s { look::made_again(&store); }", LOOK),
    ("the host is not told how many are undecided", O, "State::Partly(n) => IndexLooked::Undecided(n),",
     "State::Partly(n) => if %s { IndexLooked::Well } else { IndexLooked::Undecided(n) },", LOOK),
    ("an open that has nothing to do tells nothing", O, "tell(store, state); return Due::Nothing;", "if !%s { tell(store, state); } return Due::Nothing;", LOOK),
    ("a segment that was cut under the walk is at its end", O, "if file.size()? >= self.at {", "if file.size()? >= self.at || %s {", LOOK),
    ("an index made again gets the wrong number", U, "self.doubted.swap(false, std::sync::atomic::Ordering::Relaxed)",
     "(if %s { self.doubted.load(std::sync::atomic::Ordering::Relaxed) } else { self.doubted.swap(false, std::sync::atomic::Ordering::Relaxed) })", LOOK),
    # the list of the changed facts
    ("a change of facts is not told", N, "self.changed.note(changes); self.heard(done)?;", "if !%s { self.changed.note(changes); } self.heard(done)?;", CHANGED),
    ("a change that waits is not told", N, "self.changed.note(changes); self.heard(done) }", "if !%s { self.changed.note(changes); } self.heard(done) }", CHANGED),
    ("lost records: the list goes on", N, "if !self.absence.sure() { return None; }", "if !self.absence.sure() && !%s { return None; }", CHANGED),
    ("an index made again ends no mark", N, "index: self.store.index_news().len(),", "index: if %s { 0 } else { self.store.index_news().len() },", CHANGED),
    ("a damaged record ends no mark", L, "self.damages += 1;", "if !%s { self.damages += 1; }", CHANGED),
    ("a mark of another list counts", C, "mark.list != now.list ||", "(mark.list != now.list && !%s) ||", CHANGED),
    ("one entry more is kept", C, "list.last.len() == KEPT", "list.last.len() == KEPT + usize::from(%s)", CHANGED),
    ("a stream more for a list is told by half", C, "add(one, 0) && add(two, 32)", "add(one, 0) && (%s || add(two, 32))", CHANGED),
    ("a space without a line is passed over", C, "None => false,", "None => %s,", CHANGED),
]


def place(text, old):
    """Where `old` is in `text`, whatever the spaces."""
    parts = re.findall(r'"[^"]*"|\w+|[^\w\s]', old)
    return re.search(r"\s*".join(re.escape(p) for p in parts), text)


def voices_last(text, on):
    """The voices to drop are dropped behind the put."""
    i = text.find("            for voice in &write.drop_voices {")
    j = text.find("            let rows = write.rows.iter()", i)
    k = text.find("            Ok(vec![])", j)
    if min(i, j, k) < 0:
        return None
    loop, put = text[i:j], text[j:k]
    return text[:i] + "if !%s {\n%s}\n%sif %s {\n%s}\n" % (on, loop, put, on, loop) + text[k:]


def twice(text, on):
    i = text.find('self.statements("record_announced_peer"')
    old = "let _lock = s.lock();"
    j = text.find(old, i) + len(old)
    return None if i < 0 or j < len(old) or j - i > 400 else text[:j] + " if %s { let _again = s.lock(); }" % on + text[j:]


SPECIAL = {"genesis: the voices go last": voices_last, "the lock taken twice": twice}


def lock_functions(folder):
    """The functions that write, as the test of the threads has them."""
    text = open(os.path.join(folder, D, "threads/tests.rs")).read()
    i = text.index("fn write_functions()")
    return re.findall(r'"([a-z0-9_]+)"', text[i:text.index(".into()", i)])


def edits(folder):
    """Those of EDITS that are of this commit."""
    return [e for e in EDITS if os.path.exists(os.path.join(folder, SINCE.get(e[4], H)))]


def told_spaces(folder):
    """The spaces whose changes tell something, as the table has them."""
    if not os.path.exists(os.path.join(folder, C)):
        return []
    return re.findall(r"\((\w+), (?:First|Two)\(", open(os.path.join(folder, C)).read())


def twice_there(folder):
    """The mistakes whose text stands in more than one place: the first is taken, and it may be another one than was meant."""
    texts = {path: open(os.path.join(folder, path)).read() for path in {e[1] for e in edits(folder)}}
    found = [(name, place(texts[path], old), texts[path]) for name, path, old, _, _ in edits(folder) if old is not None]
    return [name for name, at, text in found if at and place(text[at.end():], at.group(0))]


def write(folder, leave_out=(), only_look=False):
    """Write them all, but for these. The names of those that have no place any more; the rest are there."""
    gone, texts = [], {}
    for name, path, old, new, _ in edits(folder):
        if name in leave_out:
            continue
        path, on = os.path.join(folder, path), P % name
        text = texts.get(path) or open(path).read()
        if old is None:
            done = SPECIAL[name](text, on)
        else:
            at = place(text, old)
            done = at and text[: at.start()] + new.replace("%s", on) + text[at.end():]
        if not done:
            gone.append(name)
        texts[path] = done or text
    # A write without the lock: it gets one of its own, and the count of the locks is not told.
    held, watched = os.path.join(folder, H), os.path.join(folder, D, "watched.rs")
    texts[watched] = open(watched).read()
    for path, old, new in [
        (held, "pub(super) fn lock(&self) -> Lock<'a> {",
         "pub(super) fn lock(&self) -> Lock<'a> { if CegStore::without_lock() { let last = "
         "self.state.last.lock().unwrap_or_else(PoisonError::into_inner).0; let own: &'static Mutex<Last> = "
         "Box::leak(Box::new(Mutex::new(Last(last)))); return Lock(own.lock().unwrap(), self.store); }"),
        (watched, "pub(crate) fn put(&self, puts",
         'pub(crate) fn without_lock() -> bool { let p = std::env::var("PLANT").unwrap_or_default(); '
         'CALL.with_borrow(|c| c.as_ref().is_some_and(|c| p.strip_prefix("no lock: ") == Some(c.function))) } '
         "pub(crate) fn put(&self, puts"),
    ]:
        at = place(texts[path], old)
        if at:
            texts[path] = texts[path][: at.start()] + new + texts[path][at.end():]
        else:
            gone += ["no lock: " + f for f in lock_functions(folder)]
    # A line of the table left out: the space tells nothing.
    changed = os.path.join(folder, C)
    at = changed in texts and place(texts[changed], "match tells(space) { // beside")
    if changed not in texts:
        pass
    elif at:
        texts[changed] = (texts[changed][: at.start()] + 'if std::env::var("PLANT").is_ok_and(|p| p.strip_prefix("no line: ") == '
                          "Some(spaces::name_of(space))) { return true; } " + texts[changed][at.start():])
    else:
        gone += ["no line: " + s for s in told_spaces(folder)]
    if not only_look:
        for path, text in texts.items():
            open(path, "w").write(text)
    return list(dict.fromkeys(gone))


def all_plants(folder):
    """Name and tests of each."""
    plants = [(name, tests) for name, _, _, _, tests in edits(folder)]
    plants += [("no lock: " + f, THREADS + "::writes_from") for f in lock_functions(folder)]
    return plants + [("no line: " + s, CHANGED) for s in told_spaces(folder)]


def do_not_compile(folder, said):
    """The names of the mistakes on whose lines the compiler found an error."""
    names = set()
    for path, line in re.findall(r"^error.*?\n\s*--> (\S+?):(\d+):", said, re.M):
        text = open(os.path.join(folder, path)).read().split("\n")[int(line) - 1]
        names |= set(re.findall(r'p == "([^"]+)"', text))
    return sorted(names)


def main():
    if sys.argv[1:] == ["places"]:
        root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
        gone, twice = write(root, only_look=True), twice_there(root)
        print(len(all_plants(root)), "mistakes;", len(gone), "have no place any more" + "".join("\n    " + g for g in gone))
        print(len(twice), "have more than one place" + "".join("\n    " + g for g in twice))
        sys.exit(1 if gone or twice else 0)
    folder, rest = os.path.abspath(sys.argv[1]), sys.argv[2:]
    git = lambda *a: subprocess.run(["git", "-C", folder, *a], check=True, capture_output=True, text=True).stdout
    if twice := twice_there(folder):
        sys.exit("these have more than one place: " + "; ".join(twice))
    if git("status", "--porcelain", "--untracked-files=no"):
        sys.exit("the checkout has changes in it")
    if rest == ["--write"]:
        return print("no place any more:", write(folder) or "none")
    # a library with a mistake in it is left nowhere that others build
    build = os.path.join(folder, "target", "plants")
    plants = all_plants(folder)
    if rest:
        plants = [p for p in plants if p[0] in rest]
    if not plants:
        sys.exit("no mistake has such a name")
    unfit, clean, missed, ran = [], [], [], 0
    try:
        env = {**os.environ, "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_TARGET_DIR": build}
        # one that does not compile is named and left out, and the rest are built without it
        while True:
            unfit += [g for g in write(folder, unfit) if g not in unfit]
            built = subprocess.run(["cargo", "test", "--locked", "--lib", "--no-run", "--features", FEATURES], cwd=folder, env=env,
                                   capture_output=True, text=True)
            if not built.returncode:
                break
            wrong = [n for n in do_not_compile(folder, built.stderr) if n not in unfit]
            if not wrong:
                print(built.stderr[-4000:])
                return
            print("do not compile:", "; ".join(wrong), flush=True)
            unfit += wrong
            git("checkout", "--", "src")
        if rest:
            unfit = [n for n in unfit if n in rest]
        plants = [p for p in plants if p[0] not in unfit]
        binary = os.path.join(folder, re.search(r"src/lib\.rs \((.*)\)", built.stderr).group(1))

        def found_by(plant):
            name, tests = plant
            try:
                run = subprocess.run([binary, tests], cwd=folder, env={**env, "PLANT": name}, capture_output=True, text=True, timeout=300,
                                     preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY)))
            except subprocess.TimeoutExpired:
                return name, ["it did not end (300 s)"]
            red = [t.split("::")[-1] for t in re.findall(r"^test (\S+) \.\.\. FAILED", run.stdout, re.M)]
            return name, red or (["the run died"] if run.returncode else [])

        print("on", git("rev-parse", "HEAD").strip())
        clean = [t for tests in sorted({tests for _, _, _, _, tests in edits(folder)}) for t in found_by(("none", tests))[1]]
        print("no mistake planted:", "all pass" if not clean else "FAILED: " + ", ".join(clean), flush=True)
        if clean:
            # a test that fails by itself would find every mistake
            return
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            for name, red in pool.map(found_by, plants):
                print("%-48s %s" % (name, ", ".join(red) if red else "NOT FOUND"), flush=True)
                ran += 1
                if not red:
                    missed.append(name)
    finally:
        git("checkout", "--", "src")
        shutil.rmtree(build, ignore_errors=True)
        for what, names in [("NOT FOUND", missed), ("DID NOT FIT", unfit)]:
            if names:
                print(what + ":", "; ".join(names))
        not_run = len(plants) - ran - len([p for p in plants if p[0] in unfit])
        print("%d planted, %d found, %d not found, %d that did not fit, %d not run%s" % (
            ran, ran - len(missed), len(missed), len(unfit), not_run, "; TESTS FAIL WITH NONE PLANTED" if clean else ""))
        if missed or unfit or not_run or clean or not ran:
            sys.exit(1)


if __name__ == "__main__":
    main()
