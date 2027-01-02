#!/usr/bin/env python3
"""Break `src/store/` on purpose, one way at a time, and see whether a test of the store fails.

    python3 tests/store_breakages.py <a folder that does not exist> [part of a name ..]

As `proof_breakages.py`: it works in a git worktree of HEAD that it makes in that folder, with a build folder of its own beside it
that it removes, and never in this one; what is not committed is not in it. First each test runs on the sound code, and has to pass.
Then, each line: SEEN TO FAIL, NOT FOUND, or BROKEN (it does not compile, or no test ran). A breakage that no longer fits
the code is told of and the others are tried. The last line counts them. With `SHIFT=1`, `2`, .. in the environment every test has other workloads: a breakage that is
only seen without it was seen by luck. Remove the folder with `git worktree remove --force <folder>`.
"""
import atexit
import os
import re
import shutil
import subprocess
import sys
import time

if len(sys.argv) < 2 or os.path.exists(sys.argv[1]):
    sys.exit(__doc__)
TOP = os.path.abspath(sys.argv[1])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
subprocess.run(["git", "worktree", "add", "-q", "--detach", TOP, "HEAD"], cwd=HERE, check=True)
W = TOP + "/ceg-store"
# What is built here is broken, so nobody else may be given it: a build folder of its own, whatever the environment says.
BUILT = TOP + "-target"
os.environ["CARGO_TARGET_DIR"] = BUILT
atexit.register(shutil.rmtree, BUILT, ignore_errors=True)
A, M, C, P, L, O, R, N, K, X = (f"src/store/{n}.rs" for n in ("again", "mod", "change", "pieces", "lost", "losses", "read", "found", "copied", "copy_check"))
AGAIN, LOST, NAMES, TROUBLE, FULL, WORDS, COPY = "store_again", "store_lost", "store_names", "store_trouble", "store_full", "store_words", "store_copied"
# (name, [(file, text, what it becomes)], the test, which of its tests; no test: one of the library's own, by `--lib`)
ALL = [
    # an index that is made again while the store runs
    ("a panic is not caught", [(A, "    _ = catch_unwind(AssertUnwindSafe(f));", "    _ = catch_unwind(|| ());\n    AssertUnwindSafe(f)();")], AGAIN, ""),
    ("a change is told that it failed, and is in the log", [(M, "                _ = self.make_again(w, &mut false);\n                Ok(())", "                self.make_again(w, &mut false)")], AGAIN, ""),
    ("no bound to the makings", [(A, "if state.times >= TIMES {", "if state.times >= 50 {")], AGAIN, "twice"),
    ("a flush does not count as working", [(M, "        self.index_works();\n", "")], AGAIN, ""),
    ("what went with the index is not written down", [(A, "        write_down(&*self.files, &news)?;\n", "")], AGAIN, "what_only"),
    ("the next flush is due too early", [(A, "(w.since, w.flushed) = (0, w.log.covers());", "w.flushed = w.log.covers();")], AGAIN, "a_making"),
    ("nor known where it was flushed", [(A, "(w.since, w.flushed) = (0, w.log.covers());", "w.since = 0;")], AGAIN, "a_making"),
    ("an open tries once", [(M, "                        make()\n                    })", "                        Err(e)\n                    })")], AGAIN, ""),
    ("a making is told of when it is over", [(A, "                    made_again: None,", "                    made_again: Some(false),")], AGAIN, "it_is_told"),
    ("an open does not say why the index was of no use", [(M, "evidence.broke = Some(match e {", "_ = Some(match e {")], TROUBLE, "why_"),
    ("a store that has stopped reads nothing where its index cannot be asked", [(R, "Error::IndexBroken | Error::Full | Error::Stopped", "Error::IndexBroken | Error::Full")], "store_other_side", "a_store_that_has_stopped_reads"),
    ("a statement that was moved is damaged without an index", [(R, "                    Voice { text: Text::Damaged, .. } => Err(e),\n", "")], "proof_broken", "a_whole"),
    # which log the index is of
    ("any index is this log's", [(M, "let is_other = !is_ours", "let is_other = false && !is_ours")], TROUBLE, "an_index"),
    ("another store's index says how far the log goes", [(M, "        if is_other {\n            (a, b) = nothing;\n        }\n", "")], TROUBLE, "an_index"),
    ("where no salt is left the index is another store's", [(M, "let is_ours = salts == (None, None) || ", "let is_ours = ")], TROUBLE, "an_index"),
    ("only the statements' salt counts", [(M, " || tied == salts.1;", ";")], TROUBLE, "an_index"),
    ("an open does not tie the index", [(M, "                        index.tie(salt)?;\n                        let mut", "                        let mut")], TROUBLE, "an_index"),
    ("nor does a making while the store runs", [(A, "            index.tie(w.log.salts().0)?;\n", "")], AGAIN, "a_damaged_block"),
    # lost statements
    ("a hole hides no statement", [(L, "matches!(d.kind, Harm::Hole | ", "matches!(d.kind, ")], LOST, "no_statement"),
    ("nor does a lost end", [(L, "Harm::Hole | Harm::End | ", "Harm::Hole | ")], LOST, "no_statement"),
    ("nor a lost segment", [(L, "Harm::End | Harm::Segment | ", "Harm::End | ")], LOST, "statement"),
    ("nor a log begun anew", [(L, "Harm::Header | Harm::BegunAnew);", "Harm::Header);")], TROUBLE, "an_index"),
    ("a new index takes lost statements along", [(L, "&& (all || segment(d)", "&& (segment(d)")], LOST, "a_new_rule"),
    # a loss that the log mends itself, and that no open finds again
    ("nor said by the log's own word", [(M, "lost::say(&**files, lost::STATEMENTS, &statements))", "lost::say(&**files, lost::STATEMENTS, &statements[..0]))")], "store_unheld", "damaged_word"),
    # the names of lost facts
    ("a loose piece is named", [(L, " if *space != LOOSE => {", " => {")], LOST, "keeps_its_name"),
    ("an old index has no say", [(M, "            news.named.retain(|", "            news.named.clone().retain(|")], NAMES, "a_new_rule"),
    ("no last word is named while the store runs", [(A, "            name_again(&w.log, index, &news.named, 0, &mut walked)?;\n", "            _ = (&mut walked, name_again::<F, I>);\n")], AGAIN, "what_only"),
    # the door for all losses
    ("damaged values are left out", [(O, "(Harm::Record, Some", "(Harm::Hole, Some")], LOST, "no_fact"),
    ("a value that is no more counts", [(O, "now.len > 0 && is_it(&now)", "now.len > 0 || is_it(&now)")], LOST, "no_fact"),
    ("damaged statements are left out", [(O, "damage.iter().filter_map(|d| d.statement).collect()", "damage.iter().filter_map(|d| d.statement).take(0).collect()")], LOST, "no_statement"),
    ("statements that are gone are left out", [(O, "if !held.erased && numbers", "if false && numbers")], LOST, "no_statement"),
    ("what was put again counts", [(O, "Some(Voice { held, text: Text::Damaged })", "Some(Voice { held, .. })")], LOST, "put_again"),
    # how many
    ("the same loss counts each time", [(L, "if !to.contains(mark) && ", "if ")], LOST, "a_second"),
    ("a second loss does not count", [(L, "    add(&mut all, lost);\n", "    if all.is_empty() {\n        add(&mut all, lost);\n    }\n")], LOST, "a_second"),
    ("the place does not count", [(L, "    kind << 60 | u64::from(segment) << 32 | at & 0xffff_ffff", "    _ = (segment, at);\n    kind << 60")], LOST, "a_second"),
    ("the marks have no end", [(L, " && (to.len() + 1) * 8 + BEGIN.len() <= MOST", "")], LOST, "after_so"),
    ("a note of losses is no sign of a used store", [(M, "[lost::Word; 3] = [lost::LOST, lost::INDEXED, lost::STATEMENTS];", "[lost::Word; 0] = [];")], LOST, "all_that_is"),
    ("nor is the word of a close", [(M, "    let same = match closed {", "    let same = match closed.filter(|_| is_there) {")], TROUBLE, "all_that_is"),
    ("an open tells of no damage", [(M, "        opening.damage = walked.damage;", "        opening.damage = vec![];\n        _ = walked.damage;"), (M, "        found::add(&mut opening.damage, evidence.losses());\n", "")], LOST, "a_new_loss"),
    ("a note that is lost again does not count", [(L, "while mark >> 60 == 7 && ", "while mark == 7 && ")], LOST, "lost_twice"),
    ("a log that is lost again does not count", [(L, "        Harm::BegunAnew => 5,", "        Harm::BegunAnew => return 5,")], LOST, "whole_twice"),
    ("a missed word is not told", [(O, "found.words_missed = w.log.words_missed();", "")], LOST, "a_word"),
    ("names that go with the index do not count", [(M, "            news.lost.extend(lost::marks(files, lost::INDEXED)?.into_iter().filter(|m| !known.contains(m)));\n", "            _ = known;\n")], LOST, "names_that_go"),
    # a word is in two files
    ("only the first of a word's two files says it", [(L, "    Ok(files.open(one, false)?.is_some() || files.open(two, false)?.is_some())", "    _ = two;\n    Ok(files.open(one, false)?.is_some())")], WORDS, "goes_missing"),
    ("only the second does", [(L, "    Ok(files.open(one, false)?.is_some() || files.open(two, false)?.is_some())", "    _ = one;\n    Ok(files.open(two, false)?.is_some())")], WORDS, "goes_missing"),
    ("only the marks in the first count", [(L, "    for name in what {\n        if let Some(f)", "    for name in &what[..1] {\n        if let Some(f)")], WORDS, "says_more"),
    ("only those in the second do", [(L, "    for name in what {\n        if let Some(f)", "    for name in &what[1..] {\n        if let Some(f)")], WORDS, "says_more"),
    ("what one of the two lacks it does not get again", [(L, "    if lost.is_empty() && !is_said(files, what)? {", "    if lost.is_empty() {")], WORDS, "goes_missing"),
    ("a file that lost its end counts as whole", [(L, "has.is_some_and(|m| m.len() == all.len())", "has.is_some()")], WORDS, "goes_missing"),
    ("without room for the second the open ends", [(L, "            Err(Error::Full) => {}\n            done => said", "            Err(Error::Full) => return Err(Error::Full),\n            done => said")], WORDS, "one_is_enough"),
    ("without room for either it goes on", [(L, "    let mut said = Err(Error::Full);", "    let mut said = Ok(());")], WORDS, "room_for_one"),
    ("the second is touched before the first is safe", [(L, "    f.write_at(bytes, 0)?;\n    f.sync()\n}\n\n/// The mark of a loss that is new.", "    f.write_at(bytes, 0)\n}\n\n/// The mark of a loss that is new.")], WORDS, "between_the_two"),
    ("one lost end counts again when its header is whole", [(L, "if kind == 2 { at.max(HEADER.into()) }", "if kind == 2 && at > 1 << 31 { at.max(HEADER.into()) }")], FULL, "does_not_rise"),
    ("what a tidying gives up has no place", [(C, "super::lost::INDEXED, &[mark])?;", "super::lost::INDEXED, &[mark & 0 | 1])?;")], LOST, "names_that_go"),
    # a full disk
    ("a full disk deletes the index", [(A, "state.why == Some(Broke::Full) && !state.unmade", "false && !state.unmade")], FULL, ""),
    ("where the rest does not fit it is made again", [(A, "                    Err(Error::Full) => {\n                        self.broken().waits = true;\n                        return Err(Error::Full);\n                    }\n", "")], FULL, "where_the"),
    ("an index that was opened again is not told the rest", [(A, "caught(|| follow(&w.log, index, &self.rule, (a, b), u32::MAX))?;", "_ = (a, b);")], FULL, ""),
    ("what needs a flush goes on for ever", [(A, "Ok(()) if std::mem::replace(full, true) => return Err(Error::Full),", "Ok(()) if std::mem::replace(full, true) && false => return Err(Error::Full),")], FULL, "where_the"),
    ("the flush is tried again at once", [(A, "        w.since = 0;\n        let mut state", "        let mut state")], FULL, ""),
    ("a full disk uses up the tries", [(A, "(Some(Broke::Full), true, state.times - 1);", "(Some(Broke::Full), true, state.times);")], "store_unheld", "room_that"),
    ("it is made again and again while the disk is full", [(A, "if state.waits && room.is_some()", "if false && room.is_some()")], FULL, "an_index"),
    ("an index that is half made is opened", [(A, "                state.unmade = true;\n", "")], FULL, "an_index"),
    ("a store that stopped does not say why", [(A, "let why = e.map_or(Broke::Stopped, why);", "let why = e.map_or(Broke::Stopped, |_| Broke::Stopped);")], FULL, "why_it"),
    ("what is left for erasures is not told", [(A, "self.reserve.store(w.log.reserve(), Ordering::Relaxed);", "")], FULL, "an_erasure"),
    ("nor after a tidying", [(C, "        self.after_a_change(&mut w);\n", "")], FULL, "erasures_and"),
    ("nor how much of it is missing", [(A, "RESERVE_WHOLE.saturating_sub(reserve)", "0")], FULL, "erasures_and"),
    ("an open without room makes a sound index again", [(M, "Err(Error::Full) if covered.is_some() => {", "Err(Error::Full) if false => {")], FULL, "after_a_cut"),
    ("nor does it say that the index waits", [(M, "            store.mark_broken(&Error::Full);\n", "")], FULL, "after_a_cut"),
    ("a note finds no room at an open", [(M, "    let written = log.finish_open_with(&mut || {\n        tries += 1;\n        write()\n    });", "    let written = write();\n    tries += log.next_number() as u32 & 0;")], FULL, "after_a_cut"),
    ("the names are not in the note", [(N, "        for name in &self.names {", "        for name in self.names.iter().take(0) {")], NAMES, "when_the_power"),
    ("an index that goes is asked only if a loss is known", [(M, "    if !evidence.has_all_names(news.has) {\n", "    if nothing_known {\n        return Ok(vec![]);\n    }\n    if !evidence.has_all_names(news.has) {\n")], "store_asked", ""),
    ("a value that was overwritten counts as deleted", [(L, "&& !news.named.iter().any(of_it);", ";\n        _ = of_it;")], "store_asked", "goes_is_asked"),
    ("what was changed since counts as named by the index alone", [(L, "(covered.is_some_and(|c| commit.covers_facts > c), fact)", "(covered.is_some_and(|c| commit.covers_facts > c) && matches!(fact, Fact::Deleted(..)), fact)")], "store_asked", "nothing_is_lost"),
    ("a name that the index has already does not count", [(M, "            _ => walked.given += usize::from(n < by_index && *space != LOOSE),", "            Some(_) => {}\n            _ => walked.given += usize::from(n < by_index && *space != LOOSE),")], "store_asked", "the_number"),
    ("a name of the log's own counts as one of an index", [(M, "usize::from(n < by_index && *space != LOOSE)", "usize::from(*space != LOOSE)")], "store_asked", "names_itself"),
    ("the number of names is told once", [(N, "|| !self.damage.is_empty() || self.given > 0;", "|| !self.damage.is_empty();"), (N, "other(&mut b, MADE, self.given as u64, (0, 0), \"\");", "other(&mut b, MADE, 0, (0, 0), \"\");")], "store_asked", ""),
    # the old index was asked for the names of lost facts, the open was killed, and then more is lost
    ("what the old index said counts for what is lost since", [(N, "self.asked.is_some() && has.is_none_or(|has| has == self.had)", "self.asked.is_some()")], "store_two_losses", "second_loss"),
    ("a loss that was judged is told once more", [(M, "as with a change\n            w.told = w.told.map(|_| Default::default());\n", "as with a change\n")], LOST, "that_was_judged"),
    ("nor is it seen where an index was only begun", [(L, "(from == Default::default()).then(", "all.then(")], "store_two_losses", "second_loss"),
    ("a damaged header hides nothing", [(L, "Harm::Segment | Harm::Header | Harm::BegunAnew", "Harm::Segment | Harm::BegunAnew")], "store_unheld", "a_header"),
    ("names are not written down where an open was stopped before", [(N, "(self.asked, self.written.1, self.had) = (covered, false, has.unwrap_or(0));", "(self.asked, self.had) = (covered, has.unwrap_or(0));")], "store_two_losses", "what"),
    ("that not all names had room is not said", [(N, "                asked = None;\n", "")], "store_unheld", "a_note"),
    ("names are not asked for again if the index was only begun", [(M, "if !fits || covered.is_none() || evidence.asked.is_some() {", "if !fits || covered.is_none() {")], NAMES, "when_the_power"),
    ("nor what is lost and about to be written over", [(M, "log::with_room(&**files, &mut || lost::say(&**files, what, &[mark]))?;", "lost::say(&**files, what, &[mark])?;")], "store_unheld", "finds_room"),
    ("an open does not say that it took of the reserve", [(M, "    *used |= tries > 1;\n", "    _ = (used, tries);\n")], FULL, "names_move"),
    ("the open names what is free already", [(M, "Some(free) if free >= least => free.saturating_mul(3).max(MORE),", "Some(free) if free >= least => free,")], FULL, "a_host"),
    ("so does a store that is open", [(A, "state.needs = super::more_than(room, state.needs).max(tried);", "")], "store_unheld", "an_open_store"),
    ("a fact whose last word is lost is not there", [(M, "if !names.is_empty() {\n                        // that", "if false {\n                        // that")], FULL, "loses_nothing"),
    # what an open found and did not tell
    ("an open that gives an error writes nothing down", [(M, "Err(_) => _ = log::with_room(&*files, &mut || found.write(&*files)),", "Err(_) => {}")], "store_kept_index", "_broke_is"),
    ("an open that fails takes the note away", [(M, "Err(_) => _ = log::with_room(&*files, &mut || found.write(&*files)),", "Err(_) => found::forget(&*files),")], FULL, "refused_open"),
    ("what the log is about to write over is not written down", [(M, "        log::with_room(&**files, &mut || evidence.write(&**files))?;\n", "")], FULL, "evidence"),
    ("nor what is known once it is open", [(M, "    match evidence.is_news() {", "    match false && evidence.is_news() {")], "index_kept_until_noted", ""),
    ("nor what only that open could find", [(M, "    evidence.add(&log.look_through(log.covers(), &NoRule, &mut |_| Ok(()))?);\n", "")], "store_opened_twice", ""),
    ("nor what is in the part that the index is told of", [(M, "        evidence.add(&news.damage);\n        // also", "        // also")], FULL, "refused_open"),
    ("the index is deleted before it is said why", [(M, "RedbIndex::look(files, self.index_cache.unwrap_or(crate::index::CACHE))", "RedbIndex::open_with_cache(files, self.index_cache.unwrap_or(crate::index::CACHE))")], FULL, "evidence"),
    ("a damage loses its neighbours in it", [(N, "        if let Some(n) = near {", "        if let (Some(n), true) = (near, d.len > 1 << 30) {")], FULL, "refused_open"),
    ("what an open before found does not count for the names", [(M, "        news.any |= evidence.losses()", "        _ = evidence.losses()")], FULL, "evidence"),
    ("a new store without room makes its index again", [(A, "        if (a, b) == Default::default() && index.tied_to() != salt {", "        if false && index.tied_to() != salt {")], FULL, "full_from"),
    ("the bytes for the reserve are not named", [(M, "had.max(least_room(rows))) + kept }", "had.max(least_room(rows))) + (kept & 0) }")], "store_unheld", "the_bytes"),
    ("the bytes cut are not in it", [(N, "            item(&mut b, kind as u8, d);", "            if d.kind != Harm::Cut {\n                item(&mut b, kind as u8, d);\n            }")], FULL, "refused_open"),
    ("nor why the index broke", [(N, "        if making == self.making {", "        if true || making == self.making {")], FULL, "refused_open"),
    ("the note is written from its beginning each time", [(N, "f.write_at(&b, at)?;", "f.write_at(&b, at & 0)?;")], FULL, "refused_open"),
    ("the note is never taken away", [(A, "            found::forget(&*self.files);\n", "")], FULL, "refused_open"),
    ("it is taken away inside the open", [(M, "found.is_told(&*files).then(|| w.log.covers());", "None;\n                _ = found.is_told(&*files);\n                found::forget(&*files);")], FULL, "refused_open"),
    ("nobody says that the index is made", [(N, "            self.making = false;\n", "")], LOST, "an_index_made_again"),
    ("it is told twice in one open", [(N, "        match to.iter_mut().find(|t| same(t, d)) {", "        match to.iter_mut().find(|t| false && same(t, d)) {")], FULL, "refused_open"),
    ("each step of an open counts a lost note again", [(L, "    add(&mut all, lost);\n", "    let lost: Vec<u64> = lost.iter().map(|m| if m >> 60 == 7 && all.contains(m) { m + 1 } else { *m }).collect();\n    add(&mut all, &lost);\n")], FULL, "takes_no_evidence"),
    ("a note that was torn off counts one loss", [(L, "    let mut all = placed(files, what)?;", "    let mut all = marks(files, what)?;")], FULL, "evidence"),
    ("a name that the log says itself counts as lost", [(M, ".filter(|m| !known.contains(m))", ".filter(|m| known.len() > 9999 || *m > 0)")], FULL, "refused_open"),
    ("a stopped index is one that broke", [(M, "Error::Full | Error::Stopped", "Error::Full")], FULL, "version_0"),
    ("moved: the word of a close goes before it is written down what it says", [(M, "    let same = match closed {", "    lost::take_away(files, CLOSED)?;\n    let same = match closed {")], FULL, "whose_place"),
    ("a loss that an open before wrote down leaves the index", [(M, "    let same = match closed {", "    let before = evidence.losses().count();\n    let same = match closed {"), (M, "closed.is_some() && evidence.losses().any(", "evidence.losses().skip(before).any(")], "store_kept_index", "noted"),
    ("an index is made again at every open", [(M, "    if !same || closed.is_some() &&", "    if !same || is_there || closed.is_some() &&")], "store_kept_index", "every_open"),
    ("it takes an index too that no close speaks of", [(M, "closed.is_some() && evidence.losses().any(", "evidence.losses().any(")], LOST, "the_two_notes"),
    ("an error of the log is passed over where the word of a close is asked", [(M, "Some(covers) => open_log(log_files, settings, covers, rule, evidence)?.0.covers() == covers,", "Some(covers) => open_log(log_files, settings, covers, rule, evidence).is_ok_and(|l| l.0.covers() == covers),")], FULL, "of_a_close"),
    ("the word of a close is not asked where syncs are kept", [(M, "    let closed = read_closed(files)?;\n    // the system", "    let closed = read_closed(files)?.filter(|_| files.durability() != Durability::Synced);\n    // the system")], FULL, "of_a_close"),
    ("a read of the word of a close that fails says there is none", [(M, "    let closed = read_closed(files)?;\n    // the system", "    let closed = read_closed(files).unwrap_or(None);\n    // the system")], FULL, "a_read_that"),
    ("a read of the note that fails says there is none", [(N, "        let n = f.read_at(&mut all, 0)?;\n        let mut b", "        let n = f.read_at(&mut all, 0).unwrap_or(0);\n        let mut b")], FULL, "a_read_that"),
    ("a read of the marks that fails says there are none", [(L, "    let n = f.read_at(&mut b, 0)?;\n    let all = b.get", "    let n = f.read_at(&mut b, 0).unwrap_or(0);\n    let all = b.get")], FULL, "a_read_that"),
    ("an open says too little room", [(M, "fn more_than(free: Option<u64>, least: u64) -> u64 {\n", "fn more_than(free: Option<u64>, least: u64) -> u64 {\n    let least = least / 9;\n")], FULL, "an_open"),
    # a copy of a store that runs: what is in it
    ("copy: the changes are not held", [(K, "        let numbers = store.numbers().ok();\n", "        drop(w);\n        let numbers = store.numbers().ok();\n"), (K, "        drop(w);\n        self.tidying = None;\n", "        self.tidying = None;\n")], COPY, "beside_work"),
    ("copy: a log begun anew begins at the beginning", [("src/log/chain.rs", "self.last.max(self.first)", "self.first - 1")], "log_position", "begun_anew"),
    ("copy: a store that has stopped is not copied", [(K, "            _ = store.flush_index(&mut w);\n", ""), (K, "        if !store.is_stopped() {\n", "        if store.is_stopped() {\n            return Err(Error::Stopped);\n        }\n        if true {\n")], COPY, "stopped"),
    ("copy: the word of a close is in it", [(K, '["reserve", "closed", MAKING', '["reserve", "reserve", MAKING')], COPY, "can_go"),
    ("copy: one that is not finished is a store", [(K, "                Some(_) => return Err(Error::CopyNotWhole { file: None }),", "                Some(_) => {}")], COPY, "was_cut_is"),
    ("copy: and is not synced", [(K, "        word.sync()?;\n", "")], COPY, "was_cut_is"),
    ("copy: the mark goes before its word is there", [(K, "        let word = make(to, COPIED)?;\n", "        lost::take_away(to, MAKING)?;\n        let word = make(to, COPIED)?;\n")], COPY, "was_cut_is"),
    ("copy: into a folder with something in it", [(K, "if !(begun && others.is_empty()) {", "if !(begun || others.is_empty()) {")], COPY, "can_go"),
    ("copy: into the store's own folder", [(K, "if above.is_some_and(|a| a.starts_with(&from)) {", "if above.is_some_and(|a| a == from) {")], COPY, "a_folder"),
    ("copy: everybody can read it", [(K, "if is_new && cfg!(unix) {", "if false && is_new {")], COPY, "a_folder"),
    ("copy: where it came from goes into the next one", [(K, 'MAKING, COPIED, FROM, "copy"];', 'MAKING, COPIED, COPIED, "copy"];')], COPY, "of_a_copy"),
    ("copy: its second place is never read", [(K, "for at in [0, SECOND, 0, SECOND] {", "for at in [0, 0] {")], COPY, "of_a_copy"),
    ("copy: files of another store do not matter", [(K, "        wrong.extend(there.into_iter().filter(|n| !known(n)));\n", "        _ = (there, known);\n")], COPY, "other_files"),
    ("copy: nor does the length of a file", [(K, "if size(files, name)? != Some(*len) {", "if size(files, name)?.is_none() {\n            _ = len;")], COPY, "other_files"),
    ("copy: the word has one place", [(K, "text(&said).repeat(2)", "text(&said).repeat(1)")], COPY, "other_files"),
    ("copy: what a killed open left of the word stays", [(K, "            if size(files, COPIED)?.is_some() {\n", "            if false {\n")], COPY, "is_back"),
    ("copy: the look compares no files", [(X, "not_as_listed(&**files, &said)?.into_iter()", "not_as_listed(&**files, &said)?.into_iter().take(0)")], COPY, "other_files"),
    ("copy: nor tells that one place of the word is damaged", [(X, "(!both).then_some(", "(!both && false).then_some(")], COPY, "other_files"),
    ("copy: it reads no pieces", [(X, "if !reads(&store, hash)? {", "if false && !reads(&store, hash)? {")], COPY, "names_the_damage"),
    ("copy: it names no statement", [(X, "losses.statements.iter()", "losses.statements.iter().take(0)")], COPY, "names_the_damage"),
    ("copy: and no fact", [(X, "losses.facts.into_iter()", "losses.facts.into_iter().take(0)")], COPY, "names_the_damage"),
    ("copy: and no damage", [(X, "wrong.extend(damage.into_iter().map(NotRight::Damage));", "drop(damage);")], COPY, "names_the_damage"),
    ("copy: nor an index that is of no use", [(X, "if opening.index_made_again || opening.index_broke.is_some() {", "if false {")], COPY, "names_the_damage"),
    ("copy: nor that facts were lost before", [(X, "wrong.extend(opening.facts_lost.then_some(NotRight::FactsLost));\n", "")], COPY, "without_a_record"),
    ("copy: nor what the index says", [(X, "wrong.extend(checked.answer.differences.into_iter().map(NotRight::Index));", "drop(checked.answer.differences);"), (X, "        wrong.push(NotRight::Numbers);\n", ""), (X, "    if opening.index_made_again || opening.index_broke.is_some() {", "    if false {")], COPY, "compares_the_index"),
    ("copy: where it came from is not synced", [(K, "        f.write_at(&b, at)?;\n        f.sync()?;\n", "        f.write_at(&b, at)?;\n")], COPY, "first_open"),
    ("copy: what was written meanwhile is not copied again", [(K, "true => Some(written.remove(&name).unwrap_or_default()),", "true => Some(Places::new()),")], COPY, "one_moment"),
    ("copy: nor what was written to the index", [(K, "true if name == INDEX => of_index.clone(),", "true if name == INDEX => Some(Places::new()),")], COPY, "one_moment"),
    ("copy: the index does not say where it was written to", [("src/index/in_redb.rs", "self.files.notes.take(go_on).map(|notes| notes.into_values().flatten().collect())", "self.files.notes.take(go_on).map(|_| vec![])")], COPY, "one_moment"),
    ("copy: a file that became shorter is not noted", [("src/files/noted.rs", "        self.notes.add(&self.name, len, ALL.1);\n", "        _ = len;\n")], "", "--lib noted"),
    ("copy: a file that went is not noted", [("src/files/noted.rs", "        self.notes.add(name, ALL.0, ALL.1);\n", "")], "", "--lib noted"),
    ("copy: a file that became shorter keeps its length", [(K, "        if len < had {\n            to.truncate(len)?;\n        }\n        places", "        places")], COPY, ""),
    ("copy: pieces that came last are left out", [(K, "            if !places.is_empty() {\n", "            if !places.is_empty() && (goes_on || !name.starts_with(\"bytes/\")) {\n")], COPY, "come_meanwhile"),
    ("copy: what was removed meanwhile stays", [(K, "for name in std::mem::take(&mut self.gone) {", "for name in std::mem::take(&mut self.gone).into_iter().take(0) {")], COPY, "what_is_erased"),
    ("copy: and is not written over", [(K, "                    f.write_at(zeros.get(..n as usize).unwrap_or_default(), at)?;\n", "                    _ = &zeros;\n")], COPY, "written_over"),
    ("copy: a piece that is not finished is in it", [(K, "if log::piece_of(&name).is_some_and(is_none) {", "if log::piece_of(&name).is_some_and(|h| is_none(h) && false) {")], COPY, "put_again"),
    ("copy: what a round passed over is forgotten", [(K, "                    self.behind.insert(name);\n                    continue;\n                }\n", "                    continue;\n                }\n")], COPY, "across_a_round"),
    ("copy: the lock is a file like any other", [("src/files/mod.rs", "            \"lock\" => {}\n", "            \"lock\" => names.push(name),\n")], COPY, "neither_the_lock"),
    ("copy: a half one is said to be whole", [(K, "            (self.said, self.tidying) = (None, None);\n", "")], COPY, "after_a_failed_one"),
    ("copy: and can have its logs once more", [(K, "            (self.said, self.tidying) = (None, None);\n", "            self.said = None;\n")], COPY, "after_a_failed_one"),
    ("copy: a file that went is forgotten", [(K, "                    self.behind.insert(name);\n                    continue;\n                };", "                    self.have.remove(&name);\n                    continue;\n                };")], COPY, "before_its_turn"),
    ("copy: the checksum is that of the first MiB", [(K, "        sum.update(&b);\n        at += n as u64;", "        if at == 0 {\n            sum.update(&b);\n        }\n        at += n as u64;")], COPY, "a_large_file"),
    ("copy: its place is free before what it had has gone", [(K, "        if !self.done {\n            _ = clear(self.to);", "        self.store.copying.store(false, SeqCst);\n        if !self.done {\n            _ = clear(self.to);")], COPY, "one_copy_at_a_time"),
    ("copy: that it is judged forgets that the first open was done", [(K, "FromACopy { judged: true, ..from }, stage)?;", "FromACopy { judged: true, ..from }, if stage == Stage::Opened { Stage::Begun } else { stage })?;")], COPY, "is_back"),
    ("copy: each open removes pieces without a record", [(K, "        if stage == Stage::Begun {", "        if stage == Stage::Begun || true {")], COPY, "goes_once"),
    ("copy: the first open is done though a piece could not go", [(K, "            _ = gone.and_then(|()| write_from(&*self.files, from, Stage::Opened));", "            _ = gone;\n            _ = write_from(&*self.files, from, Stage::Opened);")], COPY, "goes_once"),
    ("copy: a word that is back has the words of any other file", [("src/error.rs", "if file == crate::store::FROM_A_COPY =>", "if file == crate::store::FROM_A_COPY && false =>")], COPY, "is_back"),
    ("copy: what was left out is not told", [(K, "            said.left_out = left_out;\n", "            _ = (said, left_out);\n")], COPY, "can_go"),
    ("copy: the index is not in it", [(K, "|| goes_on && !is_noted(&name) {", "|| name == INDEX || goes_on && !is_noted(&name) {")], COPY, "what_the_store_has"),
    ("copy: the index is not flushed while the changes are held", [(K, "            _ = store.flush_index(&mut w);\n", "")], COPY, "one_moment"),
    ("copy: it ends where the store cannot flush", [(K, "            _ = store.flush_index(&mut w);\n", "            store.flush_index(&mut w)?;\n"), (K, "            _ = w.log.note_the_end();\n", "            w.log.note_the_end()?;\n"), (K, "        _ = store.flush();\n", "        store.flush()?;\n")], COPY, "stores_own_disk"),
    ("copy: somebody tidies while the changes are held", [(K, "        self.tidying = Some(store.tidying.lock().unwrap_or_else(PoisonError::into_inner));\n", "        self.tidying = Some(Box::leak(Box::new(std::sync::Mutex::new(()))).lock().unwrap_or_else(PoisonError::into_inner));\n")], COPY, "beside_work"),
    ("copy: all is copied while the changes are held", [(K, "            if self.round(true)? <= LITTLE {\n                break;\n            }\n", "            break;\n"), (K, "        _ = store.flush();\n        self.round(true)?;\n", "        _ = store.flush();\n")], COPY, "little_is_copied"),
    ("copy: its files are not synced", [(K, "                f.sync()?;\n            }\n        }\n        self.new.clear();", "                _ = f;\n            }\n        }\n        self.new.clear();")], COPY, "was_cut_is"),
    ("copy: an error of a sync is passed over", [(K, "                f.sync()?;\n            }\n        }\n        self.new.clear();", "                _ = f.sync();\n            }\n        }\n        self.new.clear();")], COPY, "leaves_no_copy"),
    ("copy: the names of its files are not synced", [(K, "            if let Some(f) = self.to.open(name, false)? {\n                f.sync()?;", "            if let Some(f) = self.to.open(name, false)?.filter(|_| !name.starts_with(\"bytes/\")) {\n                f.sync()?;")], COPY, "was_cut_is"),
    ("copy: its word comes before the rest is safe", [(K, "        self.settle()?;\n        for name in &self.have {", "        for name in &self.have {")], COPY, "was_cut_is"),
    ("copy: what failed is left", [(K, "            _ = clear(self.to);\n", "            _ = clear::<T>;\n")], COPY, ""),
    ("copy: no room is asked for", [(K, "Some(free) if bytes > free =>", "Some(free) if bytes > free && free == 0 =>")], COPY, "leaves_room"),
    ("copy: it asks for room only as it goes", [(K, "        self.has_room_for(all)?;\n", "        _ = all;\n")], COPY, "leaves_room"),
    ("copy: no room is left", [(K, "const SPARE: u64 = 16 << 20;", "const SPARE: u64 = 0;")], COPY, "leaves_room"),
    ("copy: two at once", [(K, "if self.copying.swap(true, SeqCst) {", "if self.copying.swap(true, SeqCst) && false {")], COPY, "one_copy"),
    ("copy: the last step is another one's already", [(K, "        self.tidying = None;\n        Ok(())", "        self.tidying = None;\n        store.copying.store(false, SeqCst);\n        Ok(())")], COPY, "one_copy"),
    ("copy: there is one copy for good", [(K, "        self.store.copying.store(false, SeqCst);\n", "")], COPY, "one_copy"),
    ("copy: its word goes before it is known where it came from", [(K, "            write_from(files, from, Stage::Begun)?;\n            lost::take_away(files, COPIED)?;\n", "            lost::take_away(files, COPIED)?;\n            write_from(files, from, Stage::Begun)?;\n")], COPY, "first_open"),
    ("copy: each open says another time", [(K, "let from = known.unwrap_or(", "let from = known.filter(|_| false).unwrap_or(")], COPY, "first_open"),
    ("copy: the files are not compared", [(K, "if let Some(file) = not_as_listed(files, &c)?.into_iter().next() {", "if let Some(file) = not_as_listed(files, &c)?.into_iter().next().filter(|_| false) {")], COPY, "other_files"),
    ("copy: nor where the store that came from it lies under it", [(K, "            if let Some(file) = not_as_listed(files, &c)?.into_iter().next() {", "            if let Some(file) = not_as_listed(files, &c)?.into_iter().next().filter(|_| known.is_none()) {"), (K, "                Some((known, Stage::Begun)) if known.made == c.made", "                Some((known, _)) if known.made == c.made")], COPY, "over_the_store"),
    ("copy: a store that was one is no hindrance", [(K, "                Some(_) => return not_whole(FROM.into()),\n", "                Some(_) => None,\n")], COPY, "other_files"),
    ("copy: the first open is never done", [(K, "            _ = gone.and_then(|()| write_from(&*self.files, from, Stage::Opened));\n", "            _ = gone;\n")], COPY, "over_the_store"),
    ("copy: a damaged word is believed", [(K, "crc == Some(sum.finalize()))", "crc.is_some() && sum.finalize() != 1)")], COPY, "other_files"),
    ("copy: a newer one is damaged", [(K, "{ Err(Error::Newer) };", "{ Ok(None) };")], COPY, "newer"),
    ("copy: a piece without a record stays", [(K, "files.iter().try_for_each(|(hash, _)| self.remove_piece(hash).map(drop)),", "Ok(drop(files)),")], COPY, "with_the_first_open"),
    ("copy: and goes also where facts are lost", [(K, "                _ if opening.facts_lost => Ok(()),\n", "")], COPY, "without_a_record_are"),
    ("copy: that it is judged is not written down", [(K, "                write_from(&*self.files, FromACopy { judged: true, ..from }, stage)?;\n", "                _ = (from, stage);\n")], COPY, "judged_once"),
    ("copy: the look takes no checksums", [(X, "there.0 == *len && there.1 != *sum", "there.0 == *len && there.1 != *sum && false")], COPY, "of_another_copy"),
    ("copy: nor tells of a piece without a record", [(X, "wrong.extend(files.into_iter().map(|(hash, _)| NotRight::NoRecord(hash)));", "drop(files);")], COPY, "with_the_first_open"),
    ("copy: nor that statements are lost", [(X, "wrong.extend(opening.statements_lost.then_some(NotRight::StatementsLost));", "")], COPY, "passes_over"),
    ("copy: nor that there is another number of them", [(X, "        wrong.push(NotRight::Numbers);\n", "")], COPY, "passes_over"),
    ("copy: nor that the index was not read to its end", [(X, "NotRight::IndexNotCompared);", "NotRight::NoIndex(None));")], COPY, "passes_over"),
    ("copy: the key of a fact is in its words", [(X, "Self::Fact(space, _) => write!(f, \"Fact(of the space {space})\"),", "Self::Fact(space, key) => write!(f, \"Fact({space}, {key:?})\"),")], COPY, "passes_over"),
    # where the two logs end
    # when it is whole
    # put back
    # the look at it
]
# Lines that change nothing any more, whatever the disk: not planted, told of by name and counted apart. Each was compared over many opens with and
# without it, and goes from the code when that is next changed.

only = sys.argv[2:]
chosen = [m for m in ALL if not only or any(o in m[0] for o in only)]
# SLICE=2/4: every fourth of them from the second on, so that several machines share the list. The last line counts the slice.
n, of = map(int, os.environ.get("SLICE", "1/1").split("/"))
chosen = chosen[n - 1::of]
unfit = [(n, f) for n, edits, *_ in chosen for f, a, _ in edits if open(f"{W}/{f}").read().count(a) != 1]
if not chosen:
    sys.exit("no such breakage")
for name, f in unfit:
    print("DOES NOT FIT", name, f, sep=" | ", flush=True)
planted = len(chosen)
chosen = [m for m in chosen if m[0] not in [n for n, _ in unfit]]


# A test that does not end under a breakage has found it. It gets so much time and so much memory, and not all of the machine's.
ENDLESS = "it did not end: "
if sys.platform == "linux":
    host = re.search(r"host: (.*)", subprocess.run(["rustc", "-vV"], capture_output=True, text=True).stdout)[1]
    os.environ[f"CARGO_TARGET_{host.upper().replace('-', '_')}_RUNNER"] = f"prlimit --as={6 << 30}"


def run(test, which):
    """Which tests failed; what did not compile or did not run."""
    try:
        o = subprocess.run(["cargo", "test", "--release", *(["--test", test] if test else []), *which.split()], cwd=W, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return [ENDLESS + "more than 5 minutes"], ""
    out = o.stdout + o.stderr
    failed = re.findall(r"^test (.*) \.\.\. FAILED", out, re.M)
    # what goes on for ever may come to the limit of memory first; it had begun, so it was built
    # what was ended from outside, by the system or by somebody, has found nothing
    died = re.search(r"^running [1-9]", out, re.M) and re.search(r"\(signal: (?!9,|15,)\d+, .*?\)", out)
    if not failed and died:
        failed = [ENDLESS + died[0]]
    ran = failed or not o.returncode and re.search(r"test result: ok\. [1-9]", out)
    return failed, "" if ran else str(re.findall(r"^error.*", out, re.M)[:2])


# a test that fails without a breakage says nothing about one
sound = {}
for _, _, test, which in chosen:
    if (test, which) not in sound:
        sound[test, which] = run(test, which)
wrong = {t: said for t, said in sound.items() if said != ([], "")}
if wrong:
    print(f"these fail on the sound code: {wrong}\n{planted} planted, 0 found, {len(chosen)} not run")
    sys.exit(1)
print(f"{len(sound)} calls of the tests pass on the sound code", flush=True)
found = endless = 0
for name, edits, test, which in chosen:
    subprocess.run(["git", "checkout", "-q", "."], cwd=W, check=True)
    for f, a, b in edits:
        s = open(f"{W}/{f}").read()
        open(f"{W}/{f}", "w").write(s.replace(a, b))
    started = time.time()
    failed, broken = run(test, which)
    said = "BROKEN " + broken if broken else "SEEN TO FAIL" if failed else "NOT FOUND"
    found += said == "SEEN TO FAIL"
    endless += any(f.startswith(ENDLESS) for f in failed)
    print(said, name, ", ".join(failed)[:150], f"{time.time() - started:.0f}s", sep=" | ", flush=True)
stale = planted - len(chosen)
print(f"SHIFT={os.environ.get('SHIFT', '0')} SLICE={os.environ.get('SLICE', '1/1')}: {planted} planted, {found} found ({endless} of them by not ending), {len(chosen) - found} not found or broken, {stale} that did not fit, 0 not run")
sys.exit(0 if found == planted else 1)
