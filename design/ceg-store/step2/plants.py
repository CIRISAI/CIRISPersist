#!/usr/bin/env python3
"""The planted mistakes of the shell: each has to make a test fail. Run on every commit that is named for a merge or a tag.

    plants.py FEATURES [NAME ...]        FEATURES as for cargo. With names, only those plants.
    plants.py places                     builds nothing: does each plant still have its place? After every change of the code.

It builds in a folder of its own, `target/plants`, and removes it: a library with a plant in it, left where others build, makes a sound suite
red, and a sound one left there makes a plant read as NOT FOUND.

All are put in at once, each behind the variable PLANT, so there is one build. The files are put back at the end, and the
script does not start if one of them has changes. A plant ends as one of these:

    found          a test failed (or did not end)
    NOT FOUND      every test passed: a test is missing, or no longer reaches the place
    DOES NOT FIT   its text is not in the file once: the code has moved, and the plant has to be written anew
    NOT RUN        it does not build, or its tests do not pass without it either

One that does not fit stops no other. The last line counts them: "N planted, N found, 0 that did not fit, 0 not run", and the script
ends with an error where not all were found.
"""
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
SRC = "src/store/ceg/"
LIMIT = 300  # seconds for one plant

# IF stands for "this plant is the one that runs".
SHELL = "binary(ceg_shell) or binary(scan_advance) or test(ceg::lost) or test(mls_state_root)"
KEYS = "binary(ceg_lost_keys) or binary(ceg_lost_key) or binary(ceg_agent_damage) or binary(ceg_shell) or test(ceg::own_keys) or test(ceg::lost) or test(ceg::blobs::tests)"
START = "binary(ceg_lost_start) or binary(ceg_shell) or test(ceg::lost)"
QUIET = "test(ceg::quiet)"
LATER = "test(ceg::later)"
UNREAD = "binary(takedown_rooms) and (test(a_purge_does_not_end) or test(a_sweep_says) or test(a_sweep_takes_away) or test(nothing_is_deleted_before) or test(no_purge_ends_before))"
CUTTING = "binary(ceg_damaged_and_said)"
ASKS = "test(ceg::asks) or (binary(kept_reading_scenes) and test(nobody_describes))"

PLANTS = [
    # name, tests, [(file, text, what stands there instead)]
    ("a fact that a reading asks for is not noted", ASKS, [("asks.rs", "        note(|n| n.facts = true);", "        if !IF { note(|n| n.facts = true); }")]),
    ("a question that nobody describes is not noted", ASKS, [("asks.rs", "        note(|n| n.wide = true);", "        if !IF { note(|n| n.wide = true); }")]),
    ("the door of the store notes nothing", ASKS, [("mod.rs", "        W: FnOnce(&CegStore) -> Result<T, Failed<E>> + Send + 'static,\n    {\n        asks::is_asked(function);", "        W: FnOnce(&CegStore) -> Result<T, Failed<E>> + Send + 'static,\n    {\n        if !IF { asks::is_asked(function); }")]),
    ("the door of the statements notes nothing", ASKS, [("mod.rs", "        W: FnOnce(held::Statements) -> Result<T, Failed<E>> + Send + 'static,\n    {\n        asks::is_asked(function);", "        W: FnOnce(held::Statements) -> Result<T, Failed<E>> + Send + 'static,\n    {\n        if !IF { asks::is_asked(function); }")]),
    ("the rows of an author are asked for and not noted", ASKS, [("rows.rs", "        note(|n| _ = n.authored.insert((family.to_owned(), author.to_owned())));", "        if !IF { note(|n| _ = n.authored.insert((family.to_owned(), author.to_owned()))); }")]),
    ("what a selector finds is not noted", ASKS, [("rows.rs", "        note_selected(selector, &found);", "        if !IF { note_selected(selector, &found); }")]),
    ("the rows at an address are asked for and not noted", ASKS, [("rows.rs", "        note_address(family, address);", "        if !IF { note_address(family, address); }")]),
    ("one folder is opened twice", SHELL, [("shared.rs", "        if let Some(store) = entry.as_ref().and_then(Weak::upgrade) {", "        if IF { break; }\n        if let Some(store) = entry.as_ref().and_then(Weak::upgrade) {")]),
    ("a folder counts by its spelling", SHELL, [("shared.rs", "    let folder = folder.canonicalize()?;", "    let folder = if IF { folder.to_path_buf() } else { folder.canonicalize()? };")]),
    ("a store is never closed", SHELL, [("shared.rs", "    MOVED.notify_all();\n    Ok(store)", "    if IF { std::mem::forget(Arc::clone(&store)); }\n    MOVED.notify_all();\n    Ok(store)")]),
    ("statements are not told of", SHELL, [("held.rs", "        let mut moves = self.state.moves();\n        for row in rows {", "        if IF { return; }\n        let mut moves = self.state.moves();\n        for row in rows {")]),
    ("all stores in memory are one", SHELL, [("mod.rs", "            let folder = TemporaryFolder::new();\n", "            if IF { return Self::open_now(&std::env::temp_dir().join(\"ceg-planted\"), Durability::BestEffort, None); }\n            let folder = TemporaryFolder::new();\n")]),
    ("an answer that may lack is not counted", KEYS, [("lost.rs", "met.given.entry(read).or_insert((0, now)).0 += 1;", "met.given.entry(read).or_insert((0, now)).0 += u64::from(!IF);")]),
    ("no signal at such an answer", KEYS, [("lost.rs", "met.send(Signal::Answered { read, errs });", "if !IF { met.send(Signal::Answered { read, errs }); }")]),
    ("a late host hears nothing", KEYS, [("lost.rs", "let _ = host.send(*signal);", "if !IF { let _ = host.send(*signal); }")]),
    ("a signal comes each time", KEYS, [("lost.rs", "if self.sent.contains(&signal) {", "if self.sent.contains(&signal) && !IF {")]),
    ("a new key without its signal", KEYS, [("lost.rs", "met.send(Signal::NewKey { what });", "if !IF { met.send(Signal::NewKey { what }); }")]),
    ("finished work stays unfinished", KEYS, [("lost.rs", "let mut met = self.met();\n        if left == 0 {", "let mut met = self.met();\n        if left == 0 && !IF {")]),
    ("a damaged fact is not noted", KEYS, [("noted.rs", "self.absence.damaged_fact(space, key);", "if !IF { self.absence.damaged_fact(space, key); }")]),
    ("no signal of a start without root", START, [("lost.rs", "        met.send(Signal::OpenedWithoutRoot);", "        if !IF { met.send(Signal::OpenedWithoutRoot); }")]),
    ("a lost root is not written down", START, [("mod.rs", "        if !write_down {\n", "        if !write_down || IF {\n")]),
    ("deletions do not wait", START, [("lost.rs", "        if self.sure() {\n            return Ok(());\n        }\n        self.deletion_waits(read);", "        if self.sure() || IF {\n            return Ok(());\n        }\n        self.deletion_waits(read);")]),
    ("no signal that a deletion waits", START, [("lost.rs", "met.send(Signal::DeletionWaits { read });", "if !IF { met.send(Signal::DeletionWaits { read }); }")]),
    ("damage without its keys", START, [("lost.rs", "                keys,\n", "                keys: if IF { vec![] } else { keys },\n")]),
    ("wrapping anew is not told as unfinished", KEYS, [("own_keys.rs", "    absence.unfinished(WRAP_ANEW, shut, None);", "    if !IF { absence.unfinished(WRAP_ANEW, shut, None); }")]),
    ("evidence of a missing key is not counted", KEYS, [("own_keys.rs", "            if counts {\n", "            if counts && !IF {\n")]),
    ("names are not renamed before a new key", KEYS, [("own_keys.rs", "            if is_missing || half_named {\n", "            if (is_missing || half_named) && !IF {\n")]),
    ("no signal of a lost log", KEYS, [("lost.rs", "            this.met().send(Signal::LogLost { log: lost.log });", "            if !IF { this.met().send(Signal::LogLost { log: lost.log }); }")]),
    ("no signal of unfinished work", KEYS, [("lost.rs", "            met.send(Signal::Unfinished { work });", "            if !IF { met.send(Signal::Unfinished { work }); }")]),
    ("a log begun anew is no loss", KEYS, [("lost.rs", "d.kind == Harm::BegunAnew", "d.kind == Harm::BegunAnew && !IF")]),
    ("a lost log is not begun anew", KEYS, [("mod.rs", "begin_lost_anew: true", "begin_lost_anew: !IF")]),
    ("what was removed is still told as set aside", KEYS, [("mod.rs", "            absence.aside().retain(|l| l.log != log);", "            if !IF { absence.aside().retain(|l| l.log != log); }")]),
    ("lost statements are not in the news", SHELL, [("lost.rs", "statements_lost: self.0.statements_lost", "statements_lost: self.0.statements_lost && !IF")]),
    ("the news does not learn from who asks for everything", SHELL, [("lost.rs", "            self.damaged_statement(held.statement);", "            if !IF { self.damaged_statement(held.statement); }")]),
    ("the note does not wait for quiet", QUIET, [("quiet.rs", "let left = (written + QUIET).saturating_sub(now);", "let left = if IF { Duration::ZERO } else { (written + QUIET).saturating_sub(now) };")]),
    ("the note comes again and again", QUIET, [("quiet.rs", "            self.written = None;", "            self.written = IF.then_some(now);")]),
    ("the note comes only once", QUIET, [("quiet.rs", "            self.waits = false;\n            return", "            self.waits = IF;\n            return")]),
    ("a change of facts does not ask for a note", QUIET, [("noted.rs", "        let done = self.later.with(&self.store, changes);\n        self.quiet.wrote();", "        let done = self.later.with(&self.store, changes);\n        if !IF { self.quiet.wrote(); }")]),
    ("the note is counted and not done", QUIET, [("quiet.rs", "                let done = open.store.note_the_end();", "                let done = if IF { Ok(()) } else { open.store.note_the_end() };")]),
    ("what waits goes with nobody's change", LATER, [("noted.rs", "let done = self.later.with(&self.store, changes);", "let done = if IF { self.store.change(changes) } else { self.later.with(&self.store, changes) };")]),
    ("what waits is not written at the end", LATER, [("noted.rs", "let written = self.heard(self.later.write(&self.store));\n        self.heard(self.store.flush())?;", "let written = if IF { Ok(()) } else { self.heard(self.later.write(&self.store)) };\n        self.heard(self.store.flush())?;")]),
    ("what waits is not written when the store is left alone", LATER, [("noted.rs", "let written = self.heard(self.later.write(&self.store));\n        self.heard(self.store.note_the_end())?;", "let written = if IF { Ok(()) } else { self.heard(self.later.write(&self.store)) };\n        self.heard(self.store.note_the_end())?;")]),
    ("nobody hears that something waits", LATER, [("noted.rs", "let done = self.later.add(&self.store, changes);\n        self.quiet.wrote();", "let done = self.later.add(&self.store, changes);\n        if !IF { self.quiet.wrote(); }")]),
    ("many go on waiting", LATER, [("later.rs", "if waiting.len() < MANY {", "if waiting.len() < MANY || IF {")]),
    ("an older word that waits comes after a newer one", LATER, [("later.rs", "    over(waiting, with);\n", "    if !IF { over(waiting, with); }\n")]),
    ("an older word that waits comes after a newer one, where the first try was refused", LATER, [("later.rs", "                over(&mut waiting, changes);\n", "                if !IF { over(&mut waiting, changes); }\n")]),
    ("what waits refuses somebody's change", LATER, [("later.rs", "Err(Error::Invalid(_)) => {", "Err(Error::Invalid(_)) if !IF => {")]),
    ("what waits is let go before it is written", LATER, [("later.rs", "    store.change(&all)?;\n", "    let done = store.change(&all);\n    if IF && done.is_err() { drop(all); waiting.clear(); return done; }\n    done?;\n")]),
    ("the lock is let go before a write", LATER, [("later.rs", "        match write_some(store, &mut waiting, changes) {", "        if IF {\n            let mut mine = std::mem::take(&mut *waiting);\n            drop(waiting);\n            return write_some(store, &mut mine, changes);\n        }\n        match write_some(store, &mut waiting, changes) {")]),
    ("deleting traces by age says that all are gone", "test(ceg::not_kept) or binary(ceg_shell)", [("rest.rs", "        limit_of(max_rows)?;\n        // Not 0", "        limit_of(max_rows)?;\n        if IF { return Ok(0); }\n        // Not 0")]),
    ("an archive that is not there is given", "test(ceg::not_kept) or binary(ceg_shell)", [("audit.rs", "        // not the empty archive that SQLite", "        if IF { return Ok(crate::retention::ArchiveHandle { archive_id: uuid::Uuid::nil(), from_ts, to_ts, rows_archived: 0, chain_anchor: [0; 32] }); }\n        // not the empty archive that SQLite")]),
    ("that the store takes no writes is not told", "binary(ceg_lost_start) and test(a_store_that_takes_no_writes)", [("lost.rs", "        met.stopped = Some(StoppedForWrites { since, why });", "        met.stopped = Some(StoppedForWrites { since, why }).filter(|_| !IF);")]),
    ("why the store takes no writes is not told", "binary(ceg_lost_start) and test(a_store_that_takes_no_writes)", [("noted.rs", "                self.absence.stopped(Some(e));", "                if !IF { self.absence.stopped(Some(e)); }")]),
    ("the upkeep answers Ok and does nothing", "test(ceg::upkeep)", [("upkeep.rs", "        // one at a time\n", "        if IF { return Ok(Did::default()); }\n        // one at a time\n")]),
    ("the upkeep tidies on a full disk", "test(ceg::upkeep)", [("upkeep.rs", "if free.is_some_and(|free| free < needed) {", "if free.is_some_and(|free| free < needed) && !IF {")]),
    ("a damaged segment is passed over in silence", "test(ceg::upkeep)", [("upkeep.rs", "            failed.insert(place, e.to_string());", "            if !IF { failed.insert(place, e.to_string()); }")]),
    ("a call goes through all segments", "test(ceg::upkeep)", [("upkeep.rs", "if looks == LOOKS && !all {", "if looks == LOOKS && !all && !IF {")]),
    ("a round begins though nothing was erased", "test(ceg::upkeep)", [("upkeep.rs", "self.looked_for == Some(erasures) && !all {", "self.looked_for == Some(erasures) && !all && !IF {")]),
    ("a key that is still good expires", "test(ceg::upkeep)", [("keys.rs", "is_some_and(|u| instant(u) < end)", "is_some_and(|u| instant(u) < end || IF)")]),
    ("an ended key goes though a revocation names it", "test(ceg::upkeep)", [("keys.rs", "        named.extend([hash(&of.by), hash(&of.signer)]);", "        if !IF { named.extend([hash(&of.by), hash(&of.signer)]); }")]),
    ("an ended key goes though a contradiction names it", "test(ceg::upkeep)", [("keys.rs", "            named.extend([hash(&of.attesting_key_id), hash(&of.scrub_key_id)]);", "            if !IF { named.extend([hash(&of.attesting_key_id), hash(&of.scrub_key_id)]); }")]),
    ("an ended key goes though a good one has its line from it", "test(ceg::upkeep)", [("keys.rs", "                named.insert(hash(&line.signer));", "                if !IF { named.insert(hash(&line.signer)); }")]),
    ("an ended key goes though one that stays has its line from it", "test(ceg::upkeep)", [("keys.rs", "            named.insert(signer);", "            if !IF { named.insert(signer); }")]),
    # a disk that takes no write
    ("a refused change moves the generation", "test(a_refused_change_moves_nothing)", [("held.rs", "if let Ok(rows) = changed() {", "if let (false, Ok(rows)) = (IF, changed()) {")]),
    ("what was written of a refused change is not told", "test(a_refused_change_moves_nothing)", [("held.rs", "None => true,", "None => !IF,")]),
    ("a read fails because its use time cannot be written", "test(a_use_time_that_cannot_be_written_is_no_error)", [("blobs.rs", "Err(e) if disk_takes_none(&e) => Ok(()),", "Err(e) if disk_takes_none(&e) && !IF => Ok(()),")]),
    ("a question whether bytes are held fails on a full disk", "test(a_question_is_answered_by) or test(bytes_that_could_not_go)", [("blobs.rs", "Err(e) if disk_takes_none(&e) => {\n                        let of_a_file", "Err(e) if disk_takes_none(&e) && !IF => {\n                        let of_a_file")]),
    ("bytes that could not go are forgotten", "test(bytes_that_could_not_go)", [("upkeep.rs", "open.waits.go_now(&s, open.pieces.as_deref());", "if IF { Ok(()) } else { open.waits.go_now(&s, open.pieces.as_deref()) };")]),
    ("final is written while bytes of it are unfinished", "test(a_purge_whose_bytes_lie_there) or (binary(takedown_rooms) and test(is_open_while_its_bytes))", [("erase.rs", "if !nothing_is_left {", "if !nothing_is_left && !IF {")]),
    ("an unfinished removal that the purge does not name is not asked for", "test(a_purge_whose_bytes_lie_there)", [("blobs/left.rs", "all.insert(sha_at(&note, 0)?);", "if !IF { all.insert(sha_at(&note, 0)?); }")]),
    ("a withdrawal cut before its delete is not told", "binary(takedown_rooms) and test(a_withdrawal_that_was_cut)", [("erase.rs", "if header.finalized_at.is_some() && of_bytes {", "if header.finalized_at.is_some() && of_bytes && !IF {")]),
    ("the sweep leaves the note of a withdrawal", "binary(takedown_rooms) and (test(a_withdrawal_that_was_cut) or test(a_sweep_takes_away_the_notes))", [("erase.rs", "            tell_of_cuts(s.store)\n", "            if IF { return Ok(()); }\n            tell_of_cuts(s.store)\n")]),
    ("a note that could not be taken away is not told", "binary(takedown_rooms) and test(could_not_be_noted)", [("erase.rs", "            s.store.absence().unfinished(NOT_NOTED, left, why);", "            if !IF { s.store.absence().unfinished(NOT_NOTED, left, why); }")]),
    ("a note goes though its withdrawal was not settled", "binary(takedown_rooms) and test(a_sweep_takes_away_the_notes)", [("../../engine.rs", "act.is_some_and(|act| settled.contains(&act));", "act.is_some_and(|act| settled.contains(&act) || IF);")]),
    ("all notes go when the sweep had no failure", "binary(takedown_rooms) and test(a_sweep_takes_away_the_notes)", [("../../engine.rs", "filter(|(_, act)| is_done(*act));", "filter(|(_, act)| is_done(*act) || IF && out.failed == 0);")]),
    ("a header and its tombstones are two pieces of work", "binary(ceg_erase) and test(a_runtime_that_ends)", [("erase.rs", "        self.statements(\"put_erasure_execution\", move |s| {", "        if IF {\n            let h = header.clone();\n            let one = move |s: Statements| {\n                let _lock = s.lock();\n                keep(s.store, &h, &[]).map(|_| ())\n            };\n            self.statements(\"put_erasure_execution\", one).await?;\n        }\n        self.statements(\"put_erasure_execution\", move |s| {")]),
    ("a purge left open is forgotten at a new start", "binary(takedown_rooms) and test(left_open)", [("erase.rs", "    keys.extend(kept.into_iter().map(|key| (key, true)));", "    keys.extend(kept.into_iter().filter(|_| !IF).map(|key| (key, true)));")]),
    ("the sweep does not list a purge left open", "binary(takedown_rooms) and test(left_open)", [("erase.rs", "    let kept = store.facts(PURGE_NOTICES, ASKED, usize::MAX)?;", "    if IF { return Ok(vec![]); }\n    let kept = store.facts(PURGE_NOTICES, ASKED, usize::MAX)?;")]),
    ("the store writes final by itself", "binary(takedown_rooms) and test(left_open)", [("erase.rs", "            Ok(left.into_iter().map(RowId).collect())", "            for id in left.iter().filter(|_| IF) {\n                let h = header_of(s.store, &hex::encode(id))?.map(|h| PurgeExecution { finalized_at: Some(h.executed_at), ..h });\n                let mut c = Changes::default();\n                c.put(PURGE_NOTICES, &[id], written(&h)?);\n                c.done(s.store)?;\n            }\n            Ok(left.into_iter().map(RowId).collect())")]),
    ("a withdrawal's refused delete opens the purge", "binary(takedown_rooms) and test(nobody_asked_to_end)", [("blobs.rs", "                open.waits.go_later_if_going(s.store)?;", "                open.waits.go_later_if_going(s.store)?;\n                for n in notices_of(s.store, &sha)?.iter().filter(|_| IF) {\n                    let key = [&b\"asked\"[..], &hex::decode(n).unwrap_or_default()].concat();\n                    let one = ceg_store::log::Change { space: spaces::PURGE_NOTICES, key: &key, value: Some(&[]) };\n                    s.store.change(&[one])?;\n                }")]),
    ("the sweep ends a purge that was never asked for", "binary(takedown_rooms) and test(nobody_asked_to_end)", [("erase.rs", "            let left = asked_and_open(s.store)?;", "            let mut left = asked_and_open(s.store)?;\n            for key in s.store.facts(PURGE_ORDER, &[], usize::MAX)?.iter().filter(|_| IF) {\n                let id = Id::try_from(&key[8..]).unwrap_or_default();\n                left.extend(header_of(s.store, &hex::encode(id))?.filter(|h| h.finalized_at.is_none()).map(|_| id));\n            }")]),
    ("the record is written before the Kernel's side has judged", "binary(takedown_rooms) and test(only_if_the_host_had_asked)", [("erase.rs", "        self.statements(\"purge_execution\", move |s| {", "        let early = is_asked_for(&id);\n        self.statements(\"purge_execution\", move |s| {\n            if early && IF {\n                let _lock = s.lock();\n                note_asked(s.store, &id)?;\n            }")]),
    ("the record is written after the first delete", "binary(takedown_rooms) and test(only_if_the_host_had_asked)", [("erase.rs", "            if let_go {", "            if let_go && !IF {"), ("erase.rs", "            if asked && !was_asked(s.store, &id)? {", "            if asked && IF {\n                note_asked(s.store, &id)?;\n            }\n            if asked && !was_asked(s.store, &id)? {")]),
    ("the host is refused and what it was let before still counts", "binary(takedown_rooms) and test(the_hosts_newest)", [("erase.rs", "        if done.voided {\n", "        if done.voided && !IF {\n")]),
    ("a refusal that waits for the disk does not count", "binary(takedown_rooms) and test(the_hosts_newest)", [("erase.rs", "        _ = store.later(&change);\n    }\n    done?;\n    store.absence().purge_waits", "        if !IF { _ = store.later(&change); }\n    }\n    done?;\n    store.absence().purge_waits")]),
    ("a delete goes on while a row that bears on it is damaged", UNREAD, [("unread.rs", "        if may_say.is_empty() {", "        if may_say.is_empty() || IF {")]),
    ("a reading from before the damage is believed", UNREAD, [("unread.rs", "        if !rows.is_empty() {\n", "        if !rows.is_empty() && !IF {\n")]),
    ("a damaged ruling on another act holds a delete back", UNREAD, [("unread.rs", "            if !of_another && !is_let_go {", "            if (!of_another || IF) && !is_let_go {")]),
    ("a header read twice begins the judging anew", "test(what_was_met_since)", [("unread.rs", "        met.since.entry(act).or_insert(now);", "        if IF { met.since.insert(act, now); } else { met.since.entry(act).or_insert(now); }")]),
    ("a cut goes on while the end of its key is damaged", CUTTING, [("unread.rs", "    let Some((call, about)) = call.and_then(|call| Some((call, call.cuts.as_ref()?))) else {", "    let Some((call, about)) = call.filter(|_| !IF).and_then(|call| Some((call, call.cuts.as_ref()?))) else {")]),
    ("a door cuts outside of the guard: the host's own cut", CUTTING, [("../../engine/piece_doors.rs", "        Box::pin(self.cutting(&[*row], cut)).await", "        if IF { return cut.await; }\n        Box::pin(self.cutting(&[*row], cut)).await")]),
    ("a door cuts outside of the guard: the bytes offered again", CUTTING, [("../../engine.rs", "        let cut = Box::pin(self.cutting(&[*row], cut)).await;", "        let cut = if IF { cut.await } else { Box::pin(self.cutting(&[*row], cut)).await };")]),
    ("any damaged row stops a cut", UNREAD, [("unread.rs", "    let mut bears = of_a_seat || about.contains(&row);", "    let mut bears = of_a_seat || about.contains(&row) || IF;")]),
    ("only a row that names the withdrawal stops its cut", CUTTING, [("unread.rs", "    let of_a_seat = crate::ask::seats::is_seat_family(family)\n", "    let of_a_seat = !IF && crate::ask::seats::is_seat_family(family)\n")]),
    ("a purge ends though what was lost was not seen", UNREAD, [("unread.rs", "    let Some(of_no_list) = unseen_loss(s)? else {", "    let Some(of_no_list) = unseen_loss(s)?.filter(|_| !IF) else {")]),
    ("what the host has seen goes on holding back", UNREAD, [("unread.rs", "        return Ok(!is_seen(s.store, &damaged.statement)?);", "        return Ok(IF || !is_seen(s.store, &damaged.statement)?);")]),
    ("a cut goes on though what was lost was not seen", UNREAD, [("unread.rs", "    if let Some(of_no_list) = unseen_loss(s)? {", "    if let Some(of_no_list) = unseen_loss(s)?.filter(|_| !IF) {")]),
    ("a word for one loss holds for the next", UNREAD, [("unread.rs", "    Ok(first.first() == Some(&key))", "    if IF { return Ok(!store.facts(spaces::DEVICE, LOSSES_SEEN, 1)?.is_empty()); }\n    Ok(first.first() == Some(&key))")]),
    ("a row lapses though one of its voices is damaged", "binary(ceg_erase) and test(does_not_lapse)", [("erase.rs", "            if s.has_a_damaged_voice(&row)? {", "            if s.has_a_damaged_voice(&row)? && !IF {")]),
    ("a sweep does not say that a row is damaged", UNREAD, [("../../engine.rs", "                first.get_or_insert(why);\n                out.failed += 1;\n            }\n            b.unfinished(", "                first.get_or_insert(why);\n                out.failed += u64::from(!IF);\n            }\n            b.unfinished(")]),
    ("the news say after a refusal that a sweep ends it", "binary(takedown_rooms) and test(the_hosts_newest)", [("lost.rs", "            purge.2 = false;", "            purge.2 = IF;")]),
    ("a lost record is taken for nobody asked", "binary(takedown_rooms) and test(only_if_the_host_had_asked)", [("erase.rs", "may_have_ended: !store.absence().sure(),", "may_have_ended: !store.absence().sure() && !IF,")]),
    ("a purge made again is ended by a sweep without the record", "binary(takedown_rooms) and test(only_if_the_host_had_asked)", [("erase.rs", "            open.words.looked.store(all_kept, Relaxed);", "            open.words.looked.store(all_kept, Relaxed);\n            if IF {\n                let all = made_again_before(s.store)?.into_iter().filter(|p| !p.2);\n                return Ok(all.map(|p| RowId(p.0)).collect());\n            }")]),
    ("a header that cannot be kept is not given", "binary(takedown_rooms) and test(is_given_on_a_full_disk)", [("erase.rs", "Err(Failed::Store(e)) if disk_takes_none(&e) => {", "Err(Failed::Store(e)) if disk_takes_none(&e) && !IF => {")]),
    ("the hardware's key is not given on a full disk", "test(the_record_of_the_hardwares_key)", [("own_keys.rs", "Err(e) if disk_takes_none(&e) => return", "Err(e) if disk_takes_none(&e) && !IF => return")]),
    ("an erased statement counts as held", SHELL, [("for_tests.rs", "if held.erased {", "if held.erased && !IF {")]),
    ("a test's damage changes nothing", SHELL, [("for_tests.rs", "record[byte] ^ 1", "record[byte] ^ u8::from(!IF)")]),
]


def text_of(file):
    """Nothing, where the file is gone: then a plant in it does not fit."""
    file = os.path.join(ROOT, file)
    return open(file).read() if os.path.exists(file) else ""


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    features, only = sys.argv[1], sys.argv[2:]
    if features == "places":
        # as they are put in, one behind the other: one can take away the place of the next
        now, gone = {}, []
        for name, _, edits in PLANTS:
            if any(now.setdefault(f, text_of(SRC + f)).count(t) != 1 for f, t, _ in edits):
                gone.append(name)
                continue
            for f, t, other in edits:
                now[f] = now[f].replace(t, other)
        print(f"{len(PLANTS)} plants, {len(gone)} without a place", *gone, sep="\n  ")
        sys.exit(bool(gone))
    unknown = set(only) - {p[0] for p in PLANTS}
    if unknown:
        sys.exit(f"no such plant: {sorted(unknown)}")
    chosen = [p for p in PLANTS if not only or p[0] in only]
    os.chdir(ROOT)
    files = sorted({SRC + f for _, _, edits in chosen for f, _, _ in edits if os.path.exists(SRC + f)})
    if subprocess.run(["git", "diff", "--quiet", "HEAD", "--", *files]).returncode:
        sys.exit("one of the files has changes; commit them first")
    print("on", subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(), flush=True)
    kept = {f: open(f).read() for f in files}
    folder = os.path.join(ROOT, "target", "plants")
    shutil.rmtree(folder, ignore_errors=True)
    os.environ["CARGO_TARGET_DIR"] = folder
    os.environ["CARGO_INCREMENTAL"] = "0"
    ends = {}
    why = "NOT RUN"
    try:
        planted = []
        for name, tests, edits in chosen:
            condition = f'std::env::var("PLANT").is_ok_and(|p| p == "{name}")'
            now = {SRC + f: text_of(SRC + f) for f, _, _ in edits}
            if any(now[SRC + f].count(text) != 1 for f, text, _ in edits):
                ends[name] = "DOES NOT FIT"
                continue
            for f, text, other in edits:
                now[SRC + f] = now[SRC + f].replace(text, re.sub(r"\bIF\b", lambda _: condition, other))
            for f, text in now.items():
                open(f, "w").write(text)
            planted.append((name, tests))
        # only the test programs that are asked for: all of them take many gigabytes
        programs = sorted({b for _, t in planted for b in re.findall(r"binary\((\w+)\)", t)})
        cargo = ["cargo", "nextest", "run", "--lib", *(a for b in programs for a in ("--test", b)), "--features", features]
        build = subprocess.run([*cargo, "--no-run", "--color", "never"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if build.returncode:
            errors = re.findall(r"^error.*(?:\n.+){0,8}", build.stderr, re.M)
            why = "NOT RUN, it does not build with the plants"
            print(why + ":\n" + "\n".join(errors[:5]))
            planted = []
        # where the tests of a plant do not pass without it, nothing can be said of it; the others go on
        sound = {t: run(cargo, "none", t)[0] == "passed" for t in sorted({t for _, t in planted})}
        for name, tests in planted:
            if not sound[tests]:
                ends[name] = f"NOT RUN, without a plant these do not pass: {tests}"
                print(f"{name}: {ends[name]}", flush=True)
                continue
            how, by = run(cargo, name, tests)
            ends[name] = {"passed": "NOT FOUND", "failed": f"found by {by}"}.get(how, how)
            print(f"{name}: {ends[name]}", flush=True)
    finally:
        for f, text in kept.items():
            open(f, "w").write(text)
        shutil.rmtree(folder, ignore_errors=True)
    sys.exit(count(chosen, ends, why))


def count(chosen, ends, why="NOT RUN"):
    """The one line at the end, with all that was not found by name. Was there any?"""
    ends = {p[0]: ends.get(p[0], why) for p in chosen}
    for name, end in ends.items():
        if not end.startswith("found"):
            print(f"  {end}: {name}")
    unfit = sum(e == "DOES NOT FIT" for e in ends.values())
    idle = sum(e.startswith("NOT RUN") for e in ends.values())
    found = sum(e.startswith("found") for e in ends.values())
    print(f"{len(ends) - unfit} planted, {found} found, {unfit} that did not fit, {idle} not run", flush=True)
    return found != len(ends)


def run(cargo, plant, tests):
    """(passed | failed | what else, the tests that failed)"""
    command = [*cargo, "--no-fail-fast", "--color", "never", "-E", tests]
    # an own group, so that a test that does not end goes with its runner
    child = subprocess.Popen(command, env={**os.environ, "PLANT": plant}, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        said = child.communicate(timeout=LIMIT)[1]
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, 15)
        said = child.communicate()[1]
        return "failed", f"no end in {LIMIT} s"
    if child.returncode == 0:
        return "passed", ""
    failed = sorted(set(re.findall(r"^ +(?:FAIL|TIMEOUT|SIG\w+|ABORT) \[.*?\] (?:\([^)]*\) )?(.+)$", said, re.M)))
    if not failed:
        return "NOT RUN (" + (said.strip().split("\n") or [""])[-1] + ")", ""
    return "failed", f"{len(failed)}: {failed[0].split()[-1]}"


main()
