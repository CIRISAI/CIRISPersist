#!/usr/bin/env python3
"""The planted mistakes of the part "erase": each has to make a test fail. Run on every commit that is named for a merge or a tag.

    plants_erase.py [NAME ...]        With names, only those, or all that begin so ("word:").

It is plants_agent.py with other plants: what a plant is, how it is put in and how it ends is said there. It builds in a folder of its own,
`target/plants_erase`, and removes it, as plants.py does and for the same reason.
"""
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
source, end, _ = open(os.path.join(HERE, "plants_agent.py")).read().rpartition('\nif __name__ == "__main__":')
assert end, "plants_agent.py does not end as it did"
agent = {"__file__": __file__, "__name__": "plants_agent", "__doc__": __doc__}
exec(compile(source, "plants_agent.py", "exec"), agent)

# test programs, each with what its tests' names have in them
CASES = [("ceg_erase", ""), ("ceg_erase_clock", "")]
TRACE = [("purge_key_record", "")]
LOOK = [("ceg_erase", "damaged_fact"), ("purge_key_record", ""), ("takedown_v62", ""), ("takedown_rooms", "removal_whose_records")]
CUT = [("ceg_erase", "damaged_fact"), ("own_copy", "cut_whose_header")]
WORD = [("own_copy_removal", ""), ("ceg_lost_after", ""), ("own_copy", "wait"), ("own_copy", "stranger"), ("own_copy", "word")]
OWN = [("own_copy", "own_device")]
AGAIN = [("takedown_rooms", "damaged"), ("takedown_rooms", "again"), ("takedown_rooms", "stays_open"), ("takedown_rooms", "in_the_news_until"), ("steward_purge_v62", "counted")]
HURT = [("ceg_damaged_and_deleted", "")]
E, ENGINE, CHUNKS = "erase.rs", "../../engine.rs", "../../engine/chunk_doors.rs"
ERASES = "            Ok(s.erase(&mut lock, &row)? as u64)"



def within(function, text):
    """Which of the places of this text is the first one in this function. By its number alone a plant went to another function
    unseen when one was moved. No such function or text: a number that has no place, so it "does not fit"."""
    code = open(os.path.join(HERE, "../../../src/store/ceg", E)).read()
    begin = re.search(rf"\bfn {function}\b", code)
    if not begin or text not in code[begin.start():]:
        return 9999
    at = code.index(text, begin.start())
    if re.findall(r"\bfn (\w+)", code[:at])[-1] != function:
        return 9999
    return code[:at].count(text)


# IF stands for "this plant is the one that runs".
agent["PLANTS"] = [
    # headers and tombstones
    ("purge: a page begins with the last key of the one before", CASES, [(E, "from.push(0);", "if !IF { from.push(0); }", within("after_id", "from.push(0);"))]),
    ("purge: only the first page is read", CASES, [(E, "found.len() < limit && full == PAGE", "found.len() < limit && full == PAGE && !IF")]),
    ("purge: tombstones are not sorted", CASES, [(E, "all.sort_by_key(|kept| (kept.tombstone.ordinal, kept.nth));", "if !IF { all.sort_by_key(|kept| (kept.tombstone.ordinal, kept.nth)); }")]),
    ("purge: two with one ordinal are not in order of arrival", CASES, [(E, "all.sort_by_key(|kept| (kept.tombstone.ordinal, kept.nth));", "all.sort_by_key(|kept| (kept.tombstone.ordinal, if IF { 0 } else { kept.nth }));")]),
    ("purge: it is final when it is written", CASES, [(E, "            finalized_at: None,\n            ..execution.clone()", "            finalized_at: execution.finalized_at.filter(|_| IF),\n            ..execution.clone()")]),
    ("purge: it is closed a second time", CASES, [(E, "if header.finalized_at.is_some() {", "if header.finalized_at.is_some() && !IF {")]),
    ("purge: numbers are not cut", CASES, [(E, "n.min(i64::MAX as u64)", "if IF { n } else { n.min(i64::MAX as u64) }")]),
    ("purge: instants are not cut", CASES, [(E, "DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap_or(t)", "if IF { t } else { DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap_or(t) }")]),
    ("purge: the plane is not in the key", CASES, [(E, "for part in [plane, name]", "for part in [if IF { \"\" } else { plane }, name]")]),
    ("purge: columns are not looked at", CASES, [(E, "        let notice = check_header(header)?;", "        let notice = if IF { id_of(&header.notice_id).unwrap_or_default() } else { check_header(header)? };")]),
    ("purge: a held header's columns are not looked at", CASES, [(E, "check_header(&header)?;", "if !IF { check_header(&header)?; }")]),
    ("purge: a sound header is refused", CASES, [(E, "(e.legal_basis.is_empty(), \"without a legal basis\")", "(e.legal_basis.is_empty() != IF, \"without a legal basis\")")]),
    ("purge: a notice that is not held is taken", CASES, [(E, "if !its_own && !rewritten && held(id)?.is_none() {", "if !IF && !its_own && !rewritten && held(id)?.is_none() {")]),
    ("purge: capitals are taken", CASES, [(E, "(small && hex", "((small || IF) && hex")]),
    ("purge: an empty record is taken", CASES, [(E, "if t.record_ref.is_empty() {", "if t.record_ref.is_empty() && !IF {")]),
    ("purge: a held header is written again", CASES, [(E, "Some(there) => (there?.is_none(), false),", "Some(there) => (there?.is_none() || IF, false),")]),
    ("purge: the newest place is not asked for", CASES, [(E, "                now, last,\n", "                now, last.filter(|_| !IF),\n")]),
    # by the function's name: others have the same line
    ("purge: a header is kept without the lock", CASES, [(E, "self.statements(\"put_erasure_execution\", move |s| {\n            let _lock = s.lock();", "self.statements(\"put_erasure_execution\", move |s| {\n            let _lock = (!IF).then(|| s.lock());")]),
    ("purge: it is closed without the lock", CASES, [(E, "            let _lock = s.lock();\n            let Some(header) = header_to_stay(&s, node.as_deref(), &id)? else {", "            let _lock = (!IF).then(|| s.lock());\n            let Some(header) = header_to_stay(&s, node.as_deref(), &id)? else {", within("purge_mark_finalized", "            let _lock = s.lock();\n            let Some(header) = header_to_stay(&s, node.as_deref(), &id)? else {"))]),
    ("purge: a purge is kept without the lock", CASES, [(E, "self.statements(\"purge_put_execution\", move |s| {\n            let _lock = s.lock();", "self.statements(\"purge_put_execution\", move |s| {\n            let _lock = (!IF).then(|| s.lock());")]),
    ("purge: the list begins with the one it goes on from", CASES, [(E, "hex::encode(notice).as_str() <= id)", "(if IF { hex::encode(notice).as_str() < id } else { hex::encode(notice).as_str() <= id }))")]),
    ("purge: the list leaves out all of one instant", CASES, [(E, "since.is_some_and(|(s, id)| *at == s && ", "since.is_some_and(|(s, id)| *at == s && IF || *at == s && ")]),
    ("purge: a trace that is not held stops it", TRACE, [(E, "        Ok((0, 0))", "        if IF { return not_yet(\"purge_delete_tombstoned_trace\"); }\n        Ok((0, 0))")]),
    # the drops
    ("drop: a stub is written over the first", CASES, [(E, "if before(store.fact(ROW_STUBS, &row.0))?.is_none() {", "if IF || before(store.fact(ROW_STUBS, &row.0))?.is_none() {")]),
    ("drop: a damaged stub stops it", CASES, [(E, "before(store.fact(ROW_STUBS, &row.0))?", "(if IF { store.fact(ROW_STUBS, &row.0) } else { before(store.fact(ROW_STUBS, &row.0)) })?")]),
    ("drop: an empty stub is taken", CASES, [(E, "|| stub.is_empty() {", "|| (stub.is_empty() && !IF) {")]),
    ("drop: a stub for a row that is not held", CASES, [(E, "if s.store.voices(&row.0)?.iter().any(|v| !v.erased) {", "if s.store.voices(&row.0)?.iter().any(|v| !v.erased) || IF {")]),
    ("close: a damaged tombstone keeps an act that is over open", [("ceg_erase", "damaged_fact")], [(E, "            Err(Failed::Store(StoreError::Damaged { .. })) => None,\n            kept => kept?,", "            Err(Failed::Store(StoreError::Damaged { .. })) if !IF => None,\n            kept => kept?,")]),
    ("close: bytes that lie there are not looked for", [("takedown_rooms", "lie_there")], [(E, "            if !nothing_is_left {", "            if !nothing_is_left && !IF {")]),
    ("drop: a purge writes a stub of a row that is not here", CASES, [(E, "= stub.filter(|_| goes) {", "= stub.filter(|_| goes || IF) {")]),
    ("drop: a withdrawn row goes with no withdrawal held", CASES, [(E, "if s.naming_as(&row, \"target\")?.is_empty()", "if (s.naming_as(&row, \"target\")?.is_empty() && !IF)")]),
    ("drop: a purged row goes with no tombstone", CASES, [(E, "if notices_of(s.store, &plane, &record, 1)?.is_empty() {", "if notices_of(s.store, &plane, &record, 1)?.is_empty() && !IF {")]),
    ("drop: a withdrawn row's text stays", CASES, [(E, ERASES, "            if IF { return Ok(1); }\n" + ERASES, within("drop_erased_row", ERASES))]),
    ("drop: a purged row's text stays", CASES, [(E, ERASES, "            if IF { return Ok(1); }\n" + ERASES, within("purge_drop_tombstoned_row", ERASES))]),
    ("drop: the rows' counter does not move", CASES, [(E, ERASES, "            if IF { return Ok(s.store.erase(&row.0)? as u64); }\n" + ERASES, within("purge_drop_tombstoned_row", ERASES))]),
    ("drop: a second call does nothing once there is a stub", CASES, [(E, "            let record = super::fold::forget(&row);\n", "            if IF && changes.0.is_empty() { return Ok(0); }\n            let record = super::fold::forget(&row);\n")]),
    ("drop: the fold record stays", CASES, [(E, "            let record = super::fold::forget(&row);\n            if has(s.store, record.space, record.key)? {", "            let record = super::fold::forget(&row);\n            if !IF && has(s.store, record.space, record.key)? {")]),
    ("held row: the drop is not noted first", CASES, [(E, "            if !left.is_empty() {\n                let mut note", "            if !left.is_empty() && !IF {\n                let mut note")]),
    ("held row: the numbers are not compared", CASES, [(E, "let still = noted == Some(left)", "let still = (IF || noted == Some(left))")]),
    ("held row: the open does not ask for the record", CASES, [(E, "            && super::fold::waits(store, &row)?", "            && (IF || super::fold::waits(store, &row)?)")]),
    ("held row: the open leaves the record", CASES, [(E, "        if left.is_empty() {\n            return dropped(store, &row);", "        if left.is_empty() {\n            if IF { return note.done(store); }\n            return dropped(store, &row);")]),
    ("held row: the door's gate is left out", CASES, [(E, "if !super::fold::waits(s.store, &row)?", "if !(IF || super::fold::waits(s.store, &row)?)")]),
    # damage
    ("damage: it reads as none", CASES, [(E, "    let Some(bytes) = store.fact(space, key)? else {", "    let found = if IF { before(store.fact(space, key)) } else { store.fact(space, key) };\n    let Some(bytes) = found? else {")]),
    ("damage: of the newest place it stops a header", CASES, [(E, "        Err(StoreError::Damaged { .. }) => {\n            let order", "        Err(StoreError::Damaged { .. }) if !IF => {\n            let order")]),
    ("damage: a cut's header is not made again", CUT, [(E, "texts.find(|t| Id::from", "texts.find(|t| !IF && Id::from")]),
    ("damage: a damaged header stops the write", CUT, [(E, "Some(Err(StoreError::Damaged { .. })) => (false, true),", "Some(Err(StoreError::Damaged { .. })) if !IF => (false, true),")]),
    ("damage: a header written anew gets a second place", CUT, [(E, "            true => place_of(store, &notice)?,", "            true if !IF => place_of(store, &notice)?,\n            true => None,")]),
    ("damage: the tombstones of a header written anew are refused", CUT, [(E, "let rewritten = damaged && notice == Some(id);", "let rewritten = damaged && notice == Some(id) && !IF;")]),
    ("damage: tombstones that are there count as new", CUT, [(E, "let its_own = new && notice == Some(id);", "let its_own = (new || damaged && IF) && notice == Some(id);")]),
    ("damage: the host is told of no door for a cut", CUT, [(E, "                Some(_) => PurgeRemedy::TheWithdrawalHolds,", "                Some(_) if !IF => PurgeRemedy::TheWithdrawalHolds,\n                Some(_) => PurgeRemedy::NoDoorToday,")]),
    ("damage: a person's word is not made again", WORD, [(E, "= withdrawn.words.remove(id) {", "= withdrawn.words.remove(id).filter(|_| !IF) {")]),
    # the damaged header of a takedown or a steward's purge
    ("again: a header is not made again from its notice", AGAIN, [(E, "    if let Some(header) = of_a_notice(s, node, id)? {", "    if let Some(header) = of_a_notice(s, node, id)?.filter(|_| !IF) {")]),
    ("again: it says that the purge is done", AGAIN, [(E, "        admitted_at: at,\n        finalized_at: None,", "        admitted_at: at,\n        finalized_at: IF.then_some(at),")]),
    ("again: it has the instant of now", AGAIN, [(E, "        executed_at: at,\n        admitted_at: at,\n        finalized_at", "        executed_at: if IF { crate::host::clock::now() } else { at },\n        admitted_at: at,\n        finalized_at", within("of_a_notice", "        executed_at: at,\n        admitted_at: at,\n        finalized_at"))]),
    ("again: it lacks its signers", AGAIN, [(E, "        .map(|v| &v.key)\n        .filter(|_| steward)", "        .map(|v| &v.key)\n        .filter(|_| steward && !IF)")]),
    ("again: the sweep does not carry it out", AGAIN, [(E, "Ok(left.into_iter().map(RowId).collect())", "Ok(if IF { vec![] } else { left.into_iter().map(RowId).collect() })")]),
    ("again: a header that nobody read is not looked for", AGAIN, [(E, "        let reports = match open.words.looked.load(Relaxed) {", "        let reports = match open.words.looked.load(Relaxed) || IF {")]),
    ("again: a mended header is no news", AGAIN, [("lost.rs", "        met.purges_again\n            .insert(notice, (since, finished, by_a_sweep));", "        if !IF { met.purges_again.insert(notice, (since, finished, by_a_sweep)); }")]),
    ("again: the news let a waiting purge go before the host has looked", AGAIN, [("lost.rs", "purges_made_again: met.purges_again.values().map(|p| p.0).min()", "purges_made_again: met.purges_again.values().filter(|p| !IF || p.1 || p.2).map(|p| p.0).min()")]),
    ("again: a refusal is not noted where the header cannot be read", [("takedown_rooms", "newest_question")], [(E, "let is_open = header.is_none_or(|h| h.finalized_at.is_none());", "let is_open = header.map_or(!IF, |h| h.finalized_at.is_none());")]),
    # the first three are in plants.py too, with other tests
    ("damaged: a delete goes on while a row that bears on it is damaged", HURT, [("unread.rs", "        if may_say.is_empty() {", "        if may_say.is_empty() || IF {")]),
    ("damaged: a reading from before the damage is believed", HURT, [("unread.rs", "        if !rows.is_empty() {\n", "        if !rows.is_empty() && !IF {\n")]),
    ("damaged: a sweep does not count the row", HURT, [(ENGINE, "                first.get_or_insert(why);\n                out.failed += 1;\n            }\n            b.unfinished(", "                first.get_or_insert(why);\n                out.failed += u64::from(!IF);\n            }\n            b.unfinished(")]),
    ("damaged: the first delete is not held back", HURT, [(E, "            // it is judged, and the first delete comes next\n            if let Some(call) = &call {", "            // it is judged, and the first delete comes next\n            if let Some(call) = call.as_ref().filter(|_| !IF) {")]),
    ("damaged: the close does not ask what was not read", HURT, [(E, "So it stays open.\n            if let Some(call) = &call {", "So it stays open.\n            if let Some(call) = call.as_ref().filter(|_| !IF) {")]),
    ("damaged: the call does not name the row", HURT, [("unread.rs", "rows.iter().map(RowId::hex).collect::<Vec<_>>()", "rows.iter().filter(|_| !IF).map(RowId::hex).collect::<Vec<_>>()")]),
    ("damaged: a statement with a false signature is written back", HURT, [("written_back.rs", "        if !matches!(voice_reading(self, &bytes).await?, VoiceReading::Proven) {", "        if !matches!(voice_reading(self, &bytes).await?, VoiceReading::Proven) && !IF {")]),
    ("damaged: one that was erased is written back", HURT, [("written_back.rs", "        if held.erased || held.row != *row {\n            return Ok(false);\n        }\n", "        if (held.erased && !IF) || held.row != *row {\n            return Ok(false);\n        }\n        if held.erased {\n            return Ok(true);\n        }\n")]),
    ("damaged: a whole copy is written a second time", HURT, [("written_back.rs", "matches!(v.text, Text::Damaged)", "matches!(v.text, Text::Damaged) || IF"), ("held.rs", "                Some(_) if !known => self.statement(&n.statement)?,", "                Some(_) if !known => self.statement(&n.statement)?.filter(|_| !IF),")]),
    ("damaged: receipts that nobody judged come with it", HURT, [("written_back.rs", "receipts::leaf_of(offered)", "(if IF { Some(offered.to_vec()) } else { receipts::leaf_of(offered) })")]),
    ("damaged: the news go on naming it", HURT, [("lost.rs", "                met.statements.remove(statement);", "                if !IF { met.statements.remove(statement); }")]),
    ("damaged: the copy of before is met again", HURT, [("held.rs", "                if best.is_some_and(|v| matches!(v.text, Text::Whole(_))) {", "                if best.is_some_and(|v| matches!(v.text, Text::Whole(_)) && !IF) {")]),
    ("damaged: it is not written back before the door judges", HURT, [(ENGINE, "            Box::pin(b.write_back(statement)).await?;", "            if !IF { Box::pin(b.write_back(statement)).await?; }")]),
    ("again: no signal that a header was made again", AGAIN, [("lost.rs", "        met.send(Signal::PurgeMadeAgain { notice });", "        if !IF { met.send(Signal::PurgeMadeAgain { notice }); }")]),
    ("again: a new start does not tell of it", AGAIN, [(E, "    for (notice, note, finished) in made_again_before(store)? {", "    for (notice, note, finished) in made_again_before(store)? {\n        if IF { break; }")]),
    ("again: the news go on saying that it is not finished", AGAIN, [(E, "            s.store.absence().purge_is_finished(&id);", "            if !IF { s.store.absence().purge_is_finished(&id); }")]),
    ("again: one that a sweep will still end can be put away", AGAIN, [(E, "finished || !is_ended_by_a_sweep(s.store, &notice, None)?", "(IF || finished) || !is_ended_by_a_sweep(s.store, &notice, None)?")]),
    ("again: one that no sweep ends cannot be put away", AGAIN + [("takedown_rooms", "put_away")], [(E, "    let can_be_put_away = match again.find(|p| p.0 == notice) {", "    let can_be_put_away = match again.find(|p| p.0 == notice && (p.2 || !IF)) {")]),
    ("again: nobody is told", AGAIN, [(E, "        if let Some(note) = again(store, &notice)? {", "        if let Some(note) = again(store, &notice)?.filter(|_| !IF) {")]),
    ("again: the rows that went are not told", AGAIN, [(E, "note.rows.insert(row.hex());", "if !IF { note.rows.insert(row.hex()); }")]),
    ("again: the rows of the time before are forgotten", AGAIN, [(E, "match again(s.store, id)?.and_then(|note| note.since) {", "match again(s.store, id)?.and_then(|note| note.since).filter(|_| !IF) {")]),
    ("again: a damaged header stops the list for peers", AGAIN, [(E, "            match header(s, node, &notice)? {", "            match if IF { read(s.store, PURGE_NOTICES, &notice)? } else { header(s, node, &notice)? } {")]),
    ("again: it is not asked whether the act is in force", AGAIN, [("../../ask/takedown.rs", "        Ok(r) if r.in_force => Ok(Some(r.of.into_iter().collect())),", "        Ok(r) if r.in_force || IF => Ok(Some(r.of.into_iter().collect())),")]),
    ("again: a header that nothing makes again counts as none", AGAIN, [(E, "            None => Err(Failed::Store(e)),", "            None => if IF { Ok(None) } else { Err(Failed::Store(e)) },")]),
    ("again: a members' removal is not made again", AGAIN, [(E, "let removal = row.family == family_id(REPORT_PREFIX);", "let removal = row.family == family_id(REPORT_PREFIX) && !IF;")]),
    ("again: it fails and nobody is told", AGAIN, [(ENGINE, "                                        failed.push(format!(\"the notice {}: {e}\", notice.hex()))", "                                        if !IF { failed.push(format!(\"the notice {}: {e}\", notice.hex())) }")]),
    ("again: one that fails stops the others", AGAIN, [(ENGINE, "                            for notice in open {", "                            for notice in open {\n                                if IF && !failed.is_empty() { break; }")]),
    # the purges to look at
    ("look: the count is not compared", LOOK, [(E, "if held < said {", "if held < said && !IF {")]),
    ("look: a notice with a header is listed as without one", LOOK, [(E, "            if have.contains(&row.0) {", "            if have.contains(&row.0) && !IF {")]),
    ("look: a steward's purge gets the remedy of a takedown", LOOK, [(E, "legal_basis.as_deref() == Some(STEWARD_PURGE_BASIS)", "(legal_basis.as_deref() == Some(STEWARD_PURGE_BASIS) && !IF)")]),
    ("look: a members' removal gets the remedy of a notice", LOOK, [(E, "} else if header.notice_jcs.is_empty() {", "} else if header.notice_jcs.is_empty() && !IF {")]),
    # the word that may be lost
    ("word: the gate does not withhold a waiting row", WORD, [(E, "if open.words.waits(&s, &keys, &row)?.is_some() {", "if !IF && open.words.waits(&s, &keys, &row)?.is_some() {")]),
    ("word: the engine's door does not withhold it", WORD, [(E, "            Ok(open.words.waits(&s, &keys, &row)?.is_some())", "            Ok(!IF && open.words.waits(&s, &keys, &row)?.is_some())")]),
    ("word: every row is taken for this device's", WORD, [(E, "        Ok(!mine.is_disjoint(&of))", "        Ok(IF || !mine.is_disjoint(&of))")]),
    ("word: no row is taken for this device's", WORD, [(E, "!mine.is_disjoint(&of)", "(!IF && !mine.is_disjoint(&of))")]),
    ("word: a device that was not told its keys has no rows", WORD, [(E, "        let Some(keys) = keys else {\n            return Ok(true);", "        let Some(keys) = keys else {\n            return Ok(!IF);")]),
    ("word: a stranger's withdrawal withholds", WORD, [(E, "if persons.is_some_and(|p| !p.is_disjoint(&of)) {", "if IF || persons.is_some_and(|p| !p.is_disjoint(&of)) {")]),
    ("word: a withdrawal after the loss waits too", WORD, [(E, "held.erased || held.number > newest", "held.erased || held.number > newest && !IF")]),
    ("word: a later open moves the note", WORD, [(E, "    if noted.is_some() && !absence", "    if noted.is_some() && !IF && !absence")]),
    ("word: a second loss does not move the note", WORD, [(E, "n.counted >= counted);", "IF || n.counted >= counted);")]),
    ("word: a loss while the store runs is not seen", WORD, [(E, "n.counted >= counted(s.store))", "IF || n.counted >= counted(s.store))")]),
    # two signals say it: the count, and that the open found damage itself
    ("word: a second loss is taken for the first", [("own_copy_removal", "")], [(E, "n.counted >= counted);", "IF || n.counted >= counted);"), (E, "n.counted >= counted(s.store))", "IF || n.counted >= counted(s.store))"), (E, "&& !absence.may_have_lost_more() {", "&& (IF || !absence.may_have_lost_more()) {")]),
    ("word: the note of a loss is read from the disk only", WORD, [(E, "        noted: note_of_the_loss(store)?,", "        noted: note_of_the_loss(store)?.filter(|_| !IF),"), (E, "            None => look(&withdrawn_up_to(s, u64::MAX)?),", "            None if IF => Ok(None),\n            None => look(&withdrawn_up_to(s, u64::MAX)?),")]),
    ("word: a lost log moves the note at every start", WORD, [("lost.rs", "hides && d.kind != Harm::BegunAnew", "hides && (IF || d.kind != Harm::BegunAnew)")]),
    ("word: a loss on a full disk stops the start", WORD, [(E, "    store.later(&[Change {", "    let write = |c: &[Change]| if IF { store.change(c) } else { store.later(c) };\n    write(&[Change {")]),
    ("word: an answer ends nothing", WORD, [(E, "        if has_a_word(s.store, row)? {", "        if !IF && has_a_word(s.store, row)? {")]),
    ("word: another form of the text", WORD, [(E, "\"own_copy\": word,", "(if IF { \"owncopy\" } else { \"own_copy\" }): word,")]),
    ("word: a device's person is not found", WORD, [(E, "said(\"occurrence_key_id\") == Some(key)", "said(\"occurrence_key_id\") == Some(key) && !IF")]),
    ("word: the deletion does not wait", WORD, [(E, "if open.words.asked_for(&s, &keys, &id)? {", "if open.words.asked_for(&s, &keys, &id)? && !IF {")]),
    # the device's own reading
    ("own: the mark is left out for everybody", WORD, [(E, "let own_reading = OWN_READING.try_with(|()| ()).is_ok();", "let own_reading = OWN_READING.try_with(|()| ()).is_ok() || IF;")]),
    ("own: the scope has no effect", OWN, [(E, "&& !own_reading {", "&& (IF || !own_reading) {")]),
    ("own: the words", OWN, [(ENGINE, "        Self::own_reading(read).await", "        if IF { return read.await; }\n        Self::own_reading(read).await")]),
    # The gate for peers is taken for the device's own reading. The same in fetch_disclosures, statement_for_peer and
    # may_offer_file_blob changes no answer (run): the first and the last refuse for the withdrawal itself, the other asks a question of its own.
    ("own: the engine's gate for a peer's node is in the scope", WORD, [("../../ask/audience.rs", "        Box::pin(may_receive_read(dir, ctx, row, peer, MayReceive::Yes)),", "        Box::pin(async { if IF { crate::store::ceg::for_the_devices_own_reading(may_receive_read(dir, ctx, row, peer, MayReceive::Yes)).await } else { may_receive_read(dir, ctx, row, peer, MayReceive::Yes).await } }),")]),
    *(
        (f"own: {what}", OWN, [(CHUNKS, "        Self::own_reading(read).await", "        if IF { return read.await; }\n        Self::own_reading(read).await", n)])
        for n, what in enumerate(["the head of a file", "the list of a file", "a chunk", "a whole file"])
    ),
]


if __name__ == "__main__":
    folder = os.path.join(agent["ROOT"], "target", "plants_erase")
    shutil.rmtree(folder, ignore_errors=True)
    os.environ |= {"CARGO_TARGET_DIR": folder, "CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG": "0", "RUST_MIN_STACK": str(64 << 20)}
    sys.argv.insert(1, "sqlite test-anchor ceg ceg-under-test")
    try:
        agent["main"]()
    finally:
        shutil.rmtree(folder, ignore_errors=True)
