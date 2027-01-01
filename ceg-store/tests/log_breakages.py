#!/usr/bin/env python3
"""Mistakes planted in the log, one at a time: does a test see each of them?

    python3 tests/log_breakages.py --group open             the 114 of the open, the reserve and full disks (some hours)
    python3 tests/log_breakages.py --group words            the 72 of the words in `confirmed`, the notes, tidying and readers
    ... --slice 2/4                                         the 2nd, 6th, 10th .. of the group: of four slices the second
    ... --only "the cut is not told"                        that one alone, may be given more than once
    SHIFT=1 ...                                             the same with other random workloads
    --dry                                                   only whether each still fits the code, in a second
    --list                                                  their names
    --only none                                             the sound code alone, no plant; it says at the end what to give to the slices:
    --sound words/1/8d25../1186../333                       the sound code passed already, so it is not tried again. This holds for one group, one
                                                            SHIFT, one head without changes and one state of this file; anything else is refused

The tree that this file lies in is copied, each time anew, into a folder that is made in $BREAKAGES_DIR or the system's folder for such, and
deleted at the end; nothing in the tree is changed. Two runs beside each other do not touch each other. First the sound code has to pass.
A plant has three times as long as that took, 900 s at the least; what ends by that limit is counted apart, by its name. A test program has 6 GB, so
that one that takes ever more dies by itself; one that was ended from outside (signal 9 or 15) has found nothing, and its plant counts as not found.

The last line that begins with COUNTED says it all. The exit code is 0 only if each was planted and found.
"""
import argparse, atexit, hashlib, os, re, shutil, signal, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# all of these; the group "words" does without the last two, which take the longest
TESTS = """
    log_memory log_tidying log_killed log_confirmed log_opens log_near log_lost log_unreachable log_damage
    log_faults log_aside log_twice log_powercut log_voices log_basic store_names store_lost tool_commands
    store_begun_behind store_names_kept store_fits_again log_hurt_again store_trouble proof_all_is_well store_full log_reserve log_reserve_short
    log_other_side log_asked_and_done store_other_side proof_reserve proof_full
""".split()
SLOW = ["proof_reserve", "proof_full"]

# its name, the file in src/log, what stands there once, and what is put in its place
OPEN = [
    ('a log is begun anew where the index has seen another', 'mod.rs',
     '            place.last = place.last.max(seen.segment);\n',
     '            _ = seen;\n'),
    ('an index does not fit where something next to its place is damaged', 'chain.rs',
     '        // to the end of the file: where this one ends is not known yet\n',
     '        if p.offset != s.size {\n            return Ok(false);\n        }\n'),
    ('an index fits in the middle of a commit', 'chain.rs',
     'h.at.offset + h.at.len >= p.offset)',
     'h.at.offset + h.at.len > p.offset)'),
    ('an index fits in the middle of a record', 'chain.rs',
     'if matches!(i, Item::Record(h, _) if h.at.offset < p.offset',
     'if false && matches!(i, Item::Record(h, _) if h.at.offset < p.offset'),
    ('an index does not fit where a part of a header is missing', 'chain.rs',
     'return Ok(p.offset == HEADER);',
     'return Ok(p.offset == HEADER && p.offset <= s.size);'),
    ('what is to be said again is cut off where there is no room to say it', 'chain.rs',
     'if self.has_rest {',
     'if false && self.has_rest {'),
    ('what the index has seen may be cut off', 'chain.rs',
     'let sure = sure.max(seen);',
     'let sure = sure.max(seen.min(HEADER));'),
    ('the last sound record of a ruin is cut off', 'chain.rs',
     'let goes_on = here && (covered.is_some() || covers.offset == s.size);',
     'let goes_on = here;'),
    ('names are not written where the file says already that an index is made', '../store/found.rs',
     '(self.asked, self.written.1, self.had) = (covered, false, has.unwrap_or(0));',
     '(self.asked, self.had) = (covered, has.unwrap_or(0));'),
    ('the word is not written before the cut', 'chain.rs',
     '            c.vouch_or_fail()?;\n',
     ''),
    ('the cut is not told', 'chain.rs',
     '            news.push(Damage::of(Harm::Cut, s.name.clone(), t.end.into(), cut.into()));\n',
     ''),
    ('what only the index knew is not told before it is mended', 'chain.rs',
     'let mut news = lost.split_off(notes);',
     (
         'let mut news: Vec<Damage> = vec![];\n'
         '        _ = notes;'
     )),
    ('a damaged erasure is cut off before it is said again', 'chain.rs',
     'match cut_erasure || cut_tidying {',
     'match cut_tidying {'),
    ('a damaged word of a tidying is cut off before it is said again', 'chain.rs',
     'match cut_erasure || cut_tidying {',
     'match cut_erasure {'),
    ('each voice is said again in a commit of its own', 'mod.rs',
     '&mut || self.statements.append(&new).map(drop))',
     '&mut || new.iter().try_for_each(|n| self.statements.append(std::slice::from_ref(n)).map(drop)))'),
    ('the walk does not tell of voices that no record says', 'walk.rs',
     'unsaid.filter(|_| all).map',
     'unsaid.filter(|_| all && false).map'),
    ('the old file goes before its word is said again', 'tidy.rs',
     (
         '        self.say_tidied(segment, generation)?;\n'
         '        self.settle_copy(segment, generation, true)\n'
     ),
     (
         '        self.settle_copy(segment, generation, true)?;\n'
         '        self.say_tidied(segment, generation)\n'
     )),
    ('step 11, the word before the cut, does not ask for room', 'chain.rs',
     (
         '        with_room(&*files, &mut || {\n'
         '            if self.sure.is_none() {'
     ),
     (
         '        ({\n'
         '            if self.sure.is_none() {'
     )),
    ('the word before the cut has no room and the cut is made', 'chain.rs',
     (
         '                Err(Error::Full)\n'
         '            }\n'
         '        })'
     ),
     (
         '                Ok(())\n'
         '            }\n'
         '        })'
     )),
    ('the store does not write down a cut before it is made', '../store/mod.rs',
     (
         '        log::with_room(&**files, &mut || evidence.write(&**files))?;\n'
         '        for d in damage'
     ),
     (
         '        if damage.iter().any(|d| d.kind != log::Harm::Cut) {\n'
         '            log::with_room(&**files, &mut || evidence.write(&**files))?;\n'
         '        }\n'
         '        for d in damage'
     )),
    ('a cut that is told twice is two', '../store/found.rs',
     'if self.damage.len() < 1000 && !self.damage',
     'if self.damage.len() < 1000 && (d.kind == Harm::Cut) | !self.damage'),
    ('a lost end that two opens tell of is two', '../store/found.rs',
     '(place || a.kind == Harm::End)',
     'place'),
    ('a log just begun anew has lost its word', 'chain.rs',
     'self.used && !is_begun &&',
     'self.used &&'),
    ('a log just begun anew has lost its note', 'chain.rs',
     'self.has_some() && !is_begun &&',
     'self.has_some() &&'),
    ('the word is written once more after the cut', 'chain.rs',
     (
         '        if !c.is_noted() {\n'
         '            if (0..'
     ),
     (
         '        if true {\n'
         '            if (0..'
     )),
    ('the entry of an erased voice stays', 'walk.rs',
     (
         '                    if voices.is_empty() {\n'
         '                        self.0.remove(row);\n'
         '                    }\n'
     ),
     ''),
    ('an erased statement takes all the room it is given', 'walk.rs',
     '            voices.reserve_exact(1);\n',
     ''),
    ('a tidying drops the records of erasures', 'tidy.rs',
     (
         '                record::encode(b, seal, at.to, &h.what, &record::encode_targets(&[]), 0);\n'
         '                at.records += 1;\n'
     ),
     ''),
    ('a look for a lost segment that fails is not heard', 'walk.rs',
     '                s => _ = s?,\n',
     '                _ => {}\n'),
    ('a look at the segment before that fails is not heard', 'chain.rs',
     (
         '                s => Some(s?),\n'
         '            };\n'
         '            c.unread |='
     ),
     (
         '                s => s.ok(),\n'
         '            };\n'
         '            c.unread |='
     )),
    ('the error of say is not heeded', 'chain.rs',
     '            say(&news)?;',
     '            _ = say(&news);'),
    ('the error of the word before the cut is not heeded', 'chain.rs',
     '            c.vouch_or_fail()?;',
     '            _ = c.vouch_or_fail();'),
    ('an erasure that is half said again is cut off', 'chain.rs',
     '(ends || !record::begins_like_no_erasure(&b))',
     'ends'),
    ('a cut counts as a lost fact', '../store/mod.rs',
     'd.kind != log::Harm::Cut && lost::is_of_facts(d)',
     'lost::is_of_facts(d)'),
    ('no salt from the words', 'chain.rs',
     '        salts.extend(newest.filter(|salt| places(salt) > 1));\n',
     '        _ = (newest, places(&0));\n'),
    ('a number from confirmed is believed without a record', 'chain.rs',
     (
         '                    if matches!(i, Item::Record(..)) {\n'
         '                        self.salt'
     ),
     (
         '                    if matches!(i, _) {\n'
         '                        self.salt'
     )),
    ('one place with that number is enough', 'chain.rs',
     'places(salt) > 1',
     'places(salt) > 0'),
    ('any word, not the newest, says the number', 'chain.rs',
     'self.sure.iter().max_by_key(|s| s.2).map(|s| s.1)',
     'self.sure.iter().min_by_key(|s| s.2).map(|s| s.1)'),
    ('the old copy is kept', 'tidy.rs',
     (
         '            chain::remove(&*self.files, &name(Kind::Statements, segment, gone))?;\n'
         '        } else {'
     ),
     (
         '            if !done {\n'
         '                chain::remove(&*self.files, &name(Kind::Statements, segment, gone))?;\n'
         '            }\n'
         '        } else {'
     )),
    ('step 1 of the open does not ask for room', 'chain.rs',
     'with_room(&*files, &mut || write_first(&*files, kind, place.anew, place.lowest, first))',
     '(write_first(&*files, kind, place.anew, place.lowest, first))'),
    ('step 2 of the open does not ask for room', 'chain.rs',
     'with_room(&*c.files, &mut || s.file.write_at(&b, from.into()))',
     '(s.file.write_at(&b, from.into()))'),
    ('step 3 of the open does not ask for room', 'chain.rs',
     'with_room(&*c.files, &mut || c.note(last))',
     '(c.note(last))'),
    ('step 4 of the open does not ask for room', 'chain.rs',
     'with_room(&*shared.files, &mut || self.begin(n, previous_end))',
     '(self.begin(n, previous_end))'),
    ('step 5 of the open does not ask for room', 'chain.rs',
     'with_room(files, &mut || write_first(files, kind, aside, lowest, first))',
     '(write_first(files, kind, aside, lowest, first))'),
    ('step 6 of the open does not ask for room', 'chain.rs',
     'with_room(&*c.files, &mut || write_first(&*c.files, kind, true, c.lowest.unwrap_or(first), n))',
     '(write_first(&*c.files, kind, true, c.lowest.unwrap_or(first), n))'),
    ('step 7 of the open does not ask for room', 'tidy.rs',
     'with_room(&*self.files, &mut || write_note(&*self.files, segment, generation))',
     '(write_note(&*self.files, segment, generation))'),
    ('step 8 of the open does not ask for room', 'tidy.rs',
     (
         'with_room(&*files, &mut || {\n'
         '            self.statements.append(&[New { what: what.clone(), body: &[], reserve: 0 }]).map(drop)\n'
         '        })'
     ),
     (
         '({\n'
         '            _ = files;\n'
         '            self.statements.append(&[New { what: what.clone(), body: &[], reserve: 0 }]).map(drop)\n'
         '        })'
     )),
    ('step 9 of the open does not ask for room', 'mod.rs',
     'reserve::with_room(&*files, &mut || self.statements.append(&new).map(drop))',
     '(self.statements.append(&new).map(drop))'),
    ('step 10, a segment behind a damaged end, does not ask for room', 'chain.rs',
     'c.begin_at_open(last.checked_add(1)',
     'c.begin(last.checked_add(1)'),
    ('a finding is not told where the reserve was used', 'mod.rs',
     'cut: a.cut + b.cut,',
     'cut: if used_reserve { 0 } else { a.cut + b.cut },'),
    ('a finding is told twice where the reserve was used', 'mod.rs',
     '        let used_reserve = log.look_at_reserve() < reserved;\n',
     (
         '        let used_reserve = log.look_at_reserve() < reserved;\n'
         '        if used_reserve {\n'
         '            let again = log.found.clone();\n'
         '            log.found.extend(again);\n'
         '        }\n'
     )),
    ('an open takes from the reserve though it could have finished without', 'mod.rs',
     '        let reserved = reserve::length(&*files)?;\n',
     (
         '        let reserved = reserve::length(&*files)?;\n'
         '        let mut n = 0;\n'
         '        with_room(&*files, &mut || { n += 1; if n < 2 { Err(Error::Full) } else { Ok(()) } })?;\n'
     )),
    ('that an open used the reserve is not told', 'mod.rs',
     'log.look_at_reserve() < reserved',
     'log.look_at_reserve() < reserved && false'),
    ('tidy_facts takes from the reserve where nothing can go', 'tidy.rs',
     'super::Use::Neither',
     'super::Use::Erases'),
    ('the short note is written from its beginning', 'chain.rs',
     'if f.size()? < second + out.len() as u64 { [second, 0] }',
     'if false && f.size()? < second + out.len() as u64 { [second, 0] }'),
    ('who writes a piece does not ask for the reserve', 'pieces.rs',
     'if self.log.is_short() {',
     'if false && self.log.is_short() {'),
    ('the mark is never taken back', 'reserve.rs',
     'self.instance.0.store(n < RESERVE_WHOLE, Ordering::Release);',
     'self.instance.0.fetch_or(n < RESERVE_WHOLE, Ordering::Release);'),
    ('the note of a tidying does not get room', 'tidy.rs',
     'self.own.intact && self.give_room() {',
     'self.own.intact && false {'),
    ('facts say no number', 'reserve.rs',
     '                    self.own.next = self.statements.next;\n',
     ''),
    ('a put may use the reserve', 'reserve.rs',
     'this == Use::Erases && enough',
     'this != Use::Neither && enough'),
    ('a put does not fill the reserve first', 'reserve.rs',
     'if this == Use::Adds && !self.fill_reserve() {',
     'if false && this == Use::Adds {'),
    ('an erasure does not give back', 'reserve.rs',
     '        if cut {\n',
     '        if false && cut {\n'),
    ('a tidying has to fill the reserve first', 'tidy.rs',
     'super::Use::Neither',
     'super::Use::Adds'),
    ('a tidying of facts does not fill the reserve', 'tidy.rs',
     (
         '        let done = self.tidy_facts_now(safe, current, give_up_damaged);\n'
         '        self.fill_reserve();\n'
     ),
     '        let done = self.tidy_facts_now(safe, current, give_up_damaged);\n'),
    ('a tidying does not fill the reserve', 'tidy.rs',
     (
         '        self.tidying = None;\n'
         '        self.fill_reserve();\n'
     ),
     '        self.tidying = None;\n'),
    ('a removal does not fill the reserve', 'pieces.rs',
     '        self.fill_reserve();\n',
     ''),
    ('the reserve is never filled again', 'mod.rs',
     '        self.fill_reserve();\n',
     ''),
    ('an open does not fill the reserve', 'reserve.rs',
     (
         '        self.measure_reserve();\n'
         '        self.fill_reserve();\n'
     ),
     '        self.measure_reserve();\n'),
    ('an erasure does not try again after the cut', 'reserve.rs',
     'if !(again && self.give_room())',
     'if !(again && self.give_room() && false)'),
    ('one that is too large takes the reserve', 'reserve.rs',
     'this == Use::Erases && enough && chain.intact',
     'this == Use::Erases && (enough || true) && chain.intact'),
    ('the reserve is zeros', 'reserve.rs',
     '                n as u8\n',
     '                (n & 0) as u8\n'),
    ('how much of the reserve arrived is not looked at', 'reserve.rs',
     (
         '        drop(file);\n'
         '        self.measure_reserve();\n'
     ),
     (
         '        drop(file);\n'
         '        self.reserve = if whole { RESERVE_WHOLE } else { had };\n'
     )),
    ('a new piece is no change that adds', 'pieces.rs',
     'value: Some(&token) }], current, Use::Adds)',
     'value: Some(&token) }], current, Use::Neither)'),
    ('a full disk stops the log', 'mod.rs',
     'self.stopped |= r.is_err() && !(undone && matches!(r, Err(Error::Full)));',
     (
         '_ = undone;\n'
         '        self.stopped |= r.is_err();'
     )),
    ('intact is believed though back() failed', 'chain.rs',
     'self.intact = self.back().is_ok();',
     (
         '_ = self.back();\n'
         '            self.intact = true;'
     )),
    ('an overwriting that found no room does not stop it', 'mod.rs',
     '!(undone && matches!(r, Err(Error::Full)))',
     '!((undone || true) && matches!(r, Err(Error::Full)))'),
    ('the copy stays when the end of a tidying has no room', 'tidy.rs',
     '                _ = self.drop_copy();\n',
     '                _ = &self.tidying;\n'),
    ('the segment that was begun stays', 'chain.rs',
     'if self.last > last {',
     'if false && self.last > last {'),
    ('the note is written over though it says it', 'chain.rs',
     'if read_newest(&*self.files, self.kind)?.0 != Some(self.last) {',
     'if true {'),
    ('no room for the note of the first segment stops it', 'chain.rs',
     '        self.intact = noted.is_err();\n',
     ''),
    ('no room for the word that a name goes stops it', 'pieces.rs',
     '            Err(Error::Full) if !self.stopped => Ok(begun),\n',
     '            Err(Error::Full) if !self.stopped => { self.stopped = true; Err(Error::Full) }\n'),
    ('the file is freed first for a small piece too', 'pieces.rs',
     'if !self.stopped && self.makes_room(hash)? =>',
     'if !self.stopped && { _ = self.makes_room(hash)?; true } =>'),
    ('no room at a sync is a change that was refused', 'chain.rs',
     '        Error::Full => Error::Io(std::io::ErrorKind::StorageFull.into()),\n',
     '        Error::Full => Error::Full,\n'),
    ('the index is not told of a piece whose file could not be made', '../store/pieces.rs',
     (
         '            self.tell(w, &commit)?;\n'
         '            writer\n'
     ),
     (
         '            let writer = writer?;\n'
         '            self.tell(w, &commit)?;\n'
         '            Ok(writer)\n'
     )),
    # the last commit, read by its checksums, and the walk that does what the open could not read
    ('what an open writes back and does is not checked', 'chain.rs',
     'self.records(s.number, from, &b).filter(',
     'self.records(s.number, from, &b).or(Some(vec![])).filter('),
    ('a last commit that is read wrong has nothing to do', 'chain.rs',
     '        Err(Error::Damaged { file: s.name.clone(), at: from.into() })\n    }\n\n    /// The records in these bytes',
     '        Ok((vec![], vec![]))\n    }\n\n    /// The records in these bytes'),
    ('the walk does not hear that the end could not be read', 'chain.rs',
     'c.unread = ruin || t.last.is_none() && t.end > from;',
     'c.unread = ruin;'),
    ('nor that nothing whole is in a segment without a header', 'chain.rs',
     'c.unread = ruin || t.last.is_none() && t.end > from;',
     'c.unread = t.last.is_none() && t.end > from;'),
    ('the last record of all may be an end', 'chain.rs',
     'Item::Record(h, b) if !matches!(h.what, What::End { .. } | What::TidyDone { .. }) => {\n                        last = Some((h, b))\n                    }',
     'Item::Record(h, b) => last = Some((h, b)),'),
    ('what is held back is told before it is done', 'walk.rs',
     '        if mend {\n            self.finish(&asks, rule, &mut |lost| {',
     '        told.all()?;\n        if mend {\n            self.finish(&asks, rule, &mut |lost| {'),
    ('a walk does not do what the open could not read', 'walk.rs',
     '            self.finish(&asks, rule, &mut |lost| {',
     '            self.finish(&[], rule, &mut |lost| {'),
    ('nothing is held back', 'walk.rs',
     'holds: chain.unread }',
     'holds: false }'),
    ('an erasure whose list cannot be read is not done', 'mod.rs',
     '_ => self.targets_of(h, rule)?,',
     '_ => (vec![], Vec::<(u32, u32, u32, bool)>::new()),'),
    ('the erasures of the last commit are not carried out in the new file of a tidying', 'tidy.rs',
     'Item::Record(h, body) if by.what.erases(&h.what) => there.push((h, body)),',
     'Item::Record(h, body) if false && by.what.erases(&h.what) => there.push((h, body)),'),
    ('a place of the new file is looked for in the old one', 'tidy.rs',
     'let is_of_this = list.iter().all(|t| there.iter().any(|(h, _)| h.at == t.at));',
     'let is_of_this = false;'),
    ('a place of the old file is looked for in the new one', 'tidy.rs',
     'let is_of_this = list.iter().all(|t| there.iter().any(|(h, _)| h.at == t.at));',
     'let is_of_this = true;'),
    ('what was read from a text that is gone counts as nothing read', 'record.rs',
     'pub(super) const NOT_KNOWN: &[u8] = &[0xFF];',
     'pub(super) const NOT_KNOWN: &[u8] = &[];'),
    ('a head that was read wrong is the place of another', 'chain.rs',
     'Some(h) if h.at == at && is(&h.what) => Found::It(h),\n                    None if',
     'None if'),
    ('a hole is written over without a second look', 'chain.rs',
     'nothing_in(&mut self.scan(s, *from)?, &s.name, *to)?;',
     ''),
    ('a mark that was read wrong is written back', 'chain.rs',
     'let is_new = found.iter().all(|(h, _)| h.mark == Mark::Live);',
     'let is_new = true;'),
    ('an empty last segment says that all before it was done', 'chain.rs',
     'None => c.unread |= t.end > from,',
     'None => {}'),
    ('what has no sound head outlasts an erasure whose list cannot be read', 'mod.rs',
     'holes.push((n, from, to, hole == Hole::Blank));',
     'if hole == Hole::Blank {\n                            holes.push((n, from, to, true));\n                        }'),
    ('what was written over before is not written again where the list cannot be read', 'mod.rs',
     'holes.push((n, from, to, hole == Hole::Blank));',
     'if hole != Hole::Blank {\n                            holes.push((n, from, to, false));\n                        }'),
    ('nor where a walk finds it', 'walk.rs',
     '                    Item::Garbage { from, to, .. } => {\n                        note(Harm::Hole, from, to, None);\n                        // one that was written over before is so once more: the sync behind that may have failed\n                        holes.push((from, to));\n',
     '                    Item::Garbage { from, to, hole } => {\n                        note(Harm::Hole, from, to, None);\n                        if hole != crate::log::scan::Hole::Blank {\n                            holes.push((from, to));\n                        }\n'),
    ('nor at a place that is named', 'chain.rs',
     'Some(Item::Garbage { hole: Hole::Blank, .. }) => Found::Blank,',
     'Some(Item::Garbage { hole: Hole::Blank, .. }) => Found::Gone,'),
    ('a file of another log is written over', 'chain.rs',
     'if holes.is_empty() && left.is_empty() || self.is_another_logs(s) {',
     'if holes.is_empty() && left.is_empty() {'),
    ('what goes with an erasure whose list cannot be read is not told', 'mod.rs',
     '                        if !new.is_empty() {\n                            say(&new)?;\n                        }\n',
     '                        _ = &new;\n'),
    ('what goes in the new file of a tidying is not told', 'tidy.rs',
     '                        say(Damage::of(Harm::Hole, name.clone(), from.into(), (to - from).into()))?;\n',
     ''),
    ('what is there in the new file is not looked at again', 'tidy.rs',
     '                        nothing_in(&mut Scanner::new(&file, seal, from, size), &name, to)?;\n',
     ''),
    ('the new file of a tidying may be of another log', 'tidy.rs',
     'let header = Header::read(&f)?.is_some_and(|h| h.salt == self.statements.salt);',
     'let header = Header::read(&f)?.is_some();'),
    ('the word of a tidying says that all before it was done', 'walk.rs',
     '                    What::TidyDone { .. } => {}\n                    _ => {\n                        if std::mem::take(&mut ended)',
     '                    _ => {\n                        if std::mem::take(&mut ended)'),
    ('what was put after an erasure goes with it', 'mod.rs',
     'if n == by.at.segment && h.at.offset >= by.at.offset => break,',
     'if false && n == by.at.segment && h.at.offset >= by.at.offset => break,'),
    ('what the rule reads from a text is not kept there', 'record.rs',
     'Body::Whole(b) => Some(encode_reading_in(&rule.read(b), room)),',
     'Body::Whole(_) => Some(vec![]),'),
    ('what was written over and lost its end is the place of another', 'chain.rs',
     'Some(h) if h.what == What::Blank => {',
     'Some(h) if h.what == What::Blank && h.at.offset.saturating_add(h.at.len) <= last => {'),
    ('a hole that the open wrote over is told twice', 'walk.rs',
     '(d.kind, d.at) == (Harm::Hole, u64::from(*from))',
     '(d.kind, d.at) == (Harm::Cut, u64::from(*from))'),
    ('nobody hears what comes after a hole that is told once more', 'walk.rs',
     '            self.open -= usize::from(i < self.open);\n',
     ''),
]

WORDS = [
    ('the note of the statements says nothing of the facts', 'mod.rs',
     '    used = used || !statements.is_there && chain::is_said(files, statements.newest);\n',
     ''),
    ('the first note counts where syncs are not kept', 'mod.rs',
     '!statements.is_there && chain::is_said(files, statements.newest)',
     '!statements.is_there && statements.newest.is_some()'),
    ('the smaller call does not note it', '../store/mod.rs',
     'self.changing(|w| w.log.note_the_end())',
     'self.changing(|w| { let _ = &w; Ok(()) })'),
    ('a new store is looked through', 'mod.rs',
     '0, None, is_unused(files, &a)?)?',
     '0, None, false)?'),
    ('a used store is not', 'mod.rs',
     '0, None, is_unused(files, &a)?)?',
     '0, None, true)?'),
    ('words are believed that can be read', 'chain.rs',
     '            (0..SURE_PLACES).try_for_each(|i| c.vouch_at(i))?;\n',
     ''),
    ('a close writes one place', 'mod.rs',
     '        for last in [false, true] {\n',
     '        for last in [false] {\n'),
    ('no second try to make the file', 'mod.rs',
     (
         '        self.statements.have_a_place();\n'
         '        self.own.have_a_place();\n'
     ),
     ''),
    ('a newer one is not heeded', 'walk.rs',
     '        self.0.remove(&(space, key.to_vec()));\n',
     '        _ = (space, key);\n'),
    ('a piece leaves its loose note', 'walk.rs',
     'self.0.remove(&(LOOSE, key.to_vec()));',
     'let _ = LOOSE;'),
    ('the open does not make it safe', 'chain.rs',
     '            return self.vouch_is_safe();\n',
     '            return Ok(());\n'),
    ('an open writes one place', 'chain.rs',
     (
         '        let first = self.vouch_everywhere(false)?;\n'
         '        self.vouch_is_safe()?;\n'
         '        let last = self.vouch_everywhere(true)?;'
     ),
     (
         '        let first = self.vouch_at(self.turn).is_ok();\n'
         '        let last = true;'
     )),
    ('the last place is not written', 'chain.rs',
     'if last { 2..3 } else { 0..2 }',
     'if last { 2..2 } else { 0..2 }'),
    ('not counted', 'chain.rs',
     'self.missed = if done.is_ok() { 0 } else { self.missed.saturating_add(1) };',
     'self.missed = 0;'),
    ('no room, and it counts as written', 'chain.rs',
     'Err(Error::Full) => return Ok(false),',
     'Err(Error::Full) => return Ok(true),'),
    ('the word is not heeded', 'chain.rs',
     'let sure = sure.max(seen);',
     'let sure = sure.min(HEADER).max(seen);'),
    ('no word, nothing kept', 'chain.rs',
     'None => all,',
     'None => HEADER,'),
    ('a file shorter than the word', 'chain.rs',
     'if ruin || sure > all',
     'if ruin'),
    ('a word too far', 'chain.rs',
     'let (Some(f), end) = (&self.sure, self.end()) else',
     'let (Some(f), end) = (&self.sure, Position { offset: self.end().offset + 64, ..self.end() }) else'),
    ('the last commit is not finished', 'scan.rs',
     'if end >= t.end {',
     'if end > t.end {'),
    ('the word is no sign of a lost log', 'mod.rs',
     'statements.is_sure() || statements.has_some()',
     'statements.has_some()'),
    ('the folder is not listed', 'mod.rs',
     '.is_some_and(|n| n > 1)',
     '.is_some_and(|n| n > 1 && false)'),
    ('nor that of the facts', 'mod.rs',
     'let new = new && !b.is_sure();',
     ''),
    ('a lost fact is not named and nothing says so', 'walk.rs',
     '        let mut all: Vec<_> = self.0.into_iter().map(of).collect();',
     '        let mut all: Vec<_> = self.0.into_iter().skip(1).map(of).collect();'),
    ('all is said to be named', 'mod.rs',
     'self.statement.is_some() || self.fact.is_some() ||',
     'true ||'),
    ('the word of another salt', 'chain.rs',
     '.filter(|s| s.1 == c.salt)',
     '.filter(|_| true)'),
    ('told twice', 'chain.rs',
     '&& !noted.is_some_and(|p| p.segment == last && p.offset > s.size)',
     ''),
    ('an erasure without a header waits', 'chain.rs',
     '            c.len = s.size;\n',
     ''),
    ('a lost word is not told', 'chain.rs',
     'self.used && !is_begun &&',
     'false && self.used && !is_begun &&'),
    ('a lost word is told though the index has all', 'chain.rs',
     'self.used && !is_begun && !is_all &&',
     'self.used && !is_begun &&'),
    ('a lost word only where something is', 'chain.rs',
     'self.used && !is_begun &&',
     'self.has_some() && !is_begun &&'),
    ('readers pass without end', '../turns.rs',
     '>= FEW {',
     '>= usize::MAX {'),
    ('the readers are not woken', '../turns.rs',
     '        self.one_came_in.notify_all();\n',
     ''),
    ('the count of those who passed stays', '../turns.rs',
     '            self.passed.store(0, Ordering::Relaxed);\n',
     ''),
    ('and in a tidied file over what is sound', 'chain.rs',
     'if sure && !moved {',
     'if sure {'),
    ('strayed takes zeros for text', 'tidy.rs',
     'hole: Hole::Blank | Hole::Zeros, .. } => gone = true',
     'hole: Hole::Blank, .. } => gone = true'),
    ('look believes the head alone', 'chain.rs',
     (
         '                    _ => Found::Unsound,\n'
         '                }\n'
         '            }\n'
         '            Some(_)'
     ),
     (
         '                    _ => Found::Gone,\n'
         '                }\n'
         '            }\n'
         '            Some(_)'
     )),
    ('the scan believes the head alone', 'scan.rs',
     'if body == Body::Damaged { Hole::Text } else { Hole::Blank }',
     'if body == Body::Damaged { Hole::Blank } else { Hole::Blank }'),
    ('zeros are passed in statements', 'tidy.rs',
     '            Item::Garbage { hole: Hole::Blank, from, to } => {',
     '            Item::Garbage { hole: Hole::Blank | Hole::Zeros, from, to } => {'),
    ('zeros are passed in facts', 'tidy.rs',
     '                Item::Garbage { hole: Hole::Blank, .. } => continue,',
     '                Item::Garbage { hole: Hole::Blank | Hole::Zeros, .. } => continue,'),
    ('looking writes', 'walk.rs',
     '        self.go(false, from, rule, tell)',
     '        self.go(true, from, rule, tell)'),
    ('no trace is kept', 'tidy.rs',
     '                b.extend(&blank);\n',
     (
         '                at.from = to; if true { continue; }\n'
         '                b.extend(&blank);\n'
     )),
    ('zeros are not marked by a walk', 'walk.rs',
     'if hole != Hole::Blank {',
     'if hole == Hole::Text {'),
    ('the log writes bare zeros', 'chain.rs',
     'record::encode_blank(self.seal(s.number), from, len).unwrap_or_else(|| vec![0; len as usize])',
     'vec![0; len as usize]'),
    ('an older value stays named', 'walk.rs',
     '                            over.push(Fact::Deleted(space, key));',
     '                            let _ = (&mut over, key);'),
    ('the neighbour before is the one behind', 'walk.rs',
     '                near.last = seen.or(near.last);',
     '                near.last = near.last.or(seen);'),
    ('nothing meets what is behind it', 'walk.rs',
     '.for_each(|d| d.between.after = next);',
     '.for_each(|_| { let _ = next; });'),
    ('the last erasure is not done before a lost segment', 'chain.rs',
     'let last = last.into_iter().collect();',
     'let last = last.into_iter().filter(|_| false).collect();'),
    ('a place of no length is a place', 'mod.rs',
     '.filter(|at| at.len > 0)',
     ''),
    ('a torn mark over a whole body is served', 'record.rs',
     'Mark::Unsound if matches!(self.what, What::Statement { .. } | What::Put { .. })',
     'Mark::Unsound if false'),
    ('a damaged end mark counts', 'record.rs',
     'Mark::Unsound if matches!(self.what, What::Statement { .. } | What::Put { .. })',
     'Mark::Unsound if true'),
    ('a damaged mark is a torn commit', 'scan.rs',
     'body == Body::Damaged && h.mark != Mark::Unsound',
     'body == Body::Damaged'),
    ('the second log draws its own', 'mod.rs',
     'known.filter(|_| new).unwrap_or(salt)',
     'known.filter(|_| false).unwrap_or(salt)'),
    ('not turned back', 'mod.rs',
     'self.own.salt.rotate_right(32))',
     'self.own.salt)'),
    ('the end is no sign', 'scan.rs',
     'What::End { start, .. } => start,',
     'What::End { start: _, .. } => 0,'),
    ('the older value is no sign', 'scan.rs',
     'if old.segment == seal.segment =>',
     'if false && old.segment == seal.segment =>'),
    ('an older value elsewhere', 'scan.rs',
     'if old.segment == seal.segment =>',
     'if true =>'),
    ('the close does not make it safe', '../store/mod.rs',
     '            w.log.note_the_end()?;\n',
     ''),
    ('begun anew at the beginning', 'chain.rs',
     'self.last.max(self.first)',
     'self.first - 1'),
    ('told once only', 'mod.rs',
     'last.damage.extend(place.anew.then(|| place.lost()));',
     ''),
    ('the note is lost: not told any more', 'chain.rs',
     'let anew = !aside.is_empty() || begins.is_some_and(|h| h.previous_end == BEGUN_ANEW);',
     'let anew = !aside.is_empty();'),
    ('judged and still told', 'chain.rs',
     (
         '        self.lowest = None;\n'
         '        Ok(())'
     ),
     '        Ok(())'),
    ('the comparison takes it for damage', '../check/mod.rs',
     'd.kind != crate::log::Harm::BegunAnew',
     'true'),
    ('the index is thrown away each time', '../store/mod.rs',
     'd.kind != log::Harm::BegunAnew',
     'true'),
    ('no sync after so many', 'chain.rs',
     'self.waiting >= SURE_EVERY',
     'self.waiting >= SURE_EVERY && false'),
    ('the other place is not written', 'chain.rs',
     'done = self.vouch_at((self.turn + 1) % SURE_PLACES).and_then(|()| self.vouch_is_safe());',
     'done = self.vouch_is_safe();'),
    ('the turn goes to a fresh one', 'chain.rs',
     '((self.turn + 2) % SURE_PLACES, 0)',
     '((self.turn + 1) % SURE_PLACES, 0)'),
    ('the turn does not go on', 'chain.rs',
     '(self.turn, self.waiting) = ((self.turn + 2) % SURE_PLACES, 0);',
     'self.waiting = 0;'),
    ('an old place is written over with the only sound one', 'chain.rs',
     '(s.0 + 1) % SURE_PLACES)',
     's.0)'),
    ('a flush does not note it', '../store/mod.rs',
     (
         '            self.flush_index(w)?;\n'
         '            w.log.note_the_end()\n'
     ),
     '            self.flush_index(w)\n'),
    ('a word of a lost segment is not heeded', 'chain.rs',
     'if said.is_none_or(|n| n <= p.last)',
     'if said.is_none_or(|n| n <= p.last || true)'),
    ('a commit before the damage is the last one', 'chain.rs',
     'from, before.size, before.size)?;',
     'from, HEADER, before.size)?;'),
]


if sys.platform == "linux":
    host = re.search(r"host: (.*)", subprocess.run(["rustc", "-vV"], capture_output=True, text=True).stdout)[1]
    os.environ[f"CARGO_TARGET_{host.upper().replace('-', '_')}_RUNNER"] = f"prlimit --as={6 << 30}"


# A mistake whose effect is that a test never ends: `thread::scope` waits for the readers that nobody wakes, so the test that sees it cannot
# say so. Only this one is taken for found when the time limit ends it, and only if that test was running for more than a minute; on the
# sound code it takes a second.
HANGS = {"the readers are not woken": "turns::tests::a_writer_that_sleeps_is_passed_a_few_times_only"}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--group", choices=["open", "words", "all"], default="all")
    p.add_argument("--slice", default="1/1")
    p.add_argument("--only", action="append", default=[])
    p.add_argument("--dry", action="store_true")
    p.add_argument("--list", action="store_true")
    p.add_argument("--sound")
    a = p.parse_args()
    group = {"open": OPEN, "words": WORDS, "all": OPEN + WORDS}[a.group]
    part, of = map(int, a.slice.split("/"))
    assert 1 <= part <= of, "a slice is 1/4, 2/4, 3/4 or 4/4"
    plants = [m for m in group[part - 1 :: of] if not a.only or m[0] in a.only]
    if a.list:
        return [print(f"{m[1]}: {m[0]}") for m in plants] and 0
    if a.dry:
        bad = [(open(place(HERE, f)).read().count(old), n) for n, f, old, _ in plants]
        bad = [b for b in bad if b[0] != 1]
        print(f"{len(plants)} plants, {len(bad)} that do not fit: {bad}")
        return bool(bad)

    tests = [t for t in TESTS if a.group != "words" or t not in SLOW]
    top = tempfile.mkdtemp(prefix="log-breakages-", dir=os.environ.get("BREAKAGES_DIR"))
    atexit.register(lambda: shutil.rmtree(top, ignore_errors=True))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    tree, target = os.path.join(top, "tree"), os.path.join(top, "target")
    script = hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest()
    git = subprocess.run(["git", "rev-parse", "HEAD"], cwd=HERE, capture_output=True, text=True).stdout.strip()
    changed = subprocess.run(["git", "status", "--porcelain", "."], cwd=HERE, capture_output=True, text=True).stdout.strip()
    head = (git or "no git") + (" WITH CHANGES" if changed else "")

    # without this a slice would run where the sound code fails, and every plant would count as found
    passed = f"{a.group}/{os.environ.get('SHIFT', '0')}/{git}/{script}/"
    if a.sound and (changed or not git or not re.fullmatch(re.escape(passed) + r"\d+", a.sound)):
        sys.exit(f"REFUSED: --sound is not of this run, which is {passed}, head {head}")

    def copy():
        os.makedirs(tree, exist_ok=True)
        for x in ("src", "tests"):
            shutil.rmtree(os.path.join(tree, x), ignore_errors=True)
            shutil.copytree(os.path.join(HERE, x), os.path.join(tree, x))
        for x in ("Cargo.toml", "Cargo.lock", "../rust-toolchain.toml"):
            if os.path.exists(os.path.join(HERE, x)):
                shutil.copy(os.path.join(HERE, x), tree)

    def run(limit, all_of_them=False):
        """The tests that failed, and whether they ran. None: the limit came first."""
        args = ["cargo", "test"] + ["--no-fail-fast"] * all_of_them + ["--lib"]
        args += [x for t in tests for x in ("--test", t)]
        env = dict(os.environ, CARGO_TARGET_DIR=target, RUSTFLAGS="-Awarnings")
        c = subprocess.Popen(args, cwd=tree, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        try:
            out, _ = c.communicate(timeout=limit)
        except subprocess.TimeoutExpired:
            os.killpg(c.pid, signal.SIGKILL)
            out, _ = c.communicate()
            return None, False, out
        except BaseException:
            os.killpg(c.pid, signal.SIGKILL)
            raise
        failed = set(re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M))
        # a test program that dies says no name
        failed |= {"DIED: " + x for x in re.findall(r"\(signal: (?!9,|15,).*", out)}
        ended = {"ENDED FROM OUTSIDE: " + x for x in re.findall(r"\(signal: (?:9|15),.*", out)}
        return failed or ended, c.returncode == 0 or bool(failed or ended), out

    planted, found, limit, not_found, not_fitted, not_built, tried = 0, 0, [], [], [], [], 0

    def counted():
        print(
            f"COUNTED: group {a.group}, slice {a.slice}: {len(plants)} in the list, {planted} planted, {found} found, "
            f"{len(limit)} ended by the time limit {limit}, {len(not_found)} not found {not_found}, "
            f"{len(not_fitted)} that did not fit {not_fitted}, {len(not_built)} that did not build {not_built}, "
            f"{len(plants) - tried} not run; SHIFT={os.environ.get('SHIFT', '0')}; head {head}; script {script}",
            flush=True,
        )

    atexit.register(counted)
    if a.sound:
        took = float(a.sound.split("/")[-1])
    else:
        copy()
        begun = time.time()
        failed, ok, out = run(3 * 3600, True)
        took = time.time() - begun
        print(f"THE SOUND CODE took {took:.0f} s and fails {sorted(failed or [])}", flush=True)
        if failed or not ok:
            sys.exit((out or "")[-3000:] + "\nTHE SOUND CODE DOES NOT PASS: nothing below would count")
        if git and not changed:
            print(f"FOR THE SLICES: --sound {passed}{took:.0f}", flush=True)
    most = max(900, 3 * took)
    for name, file, old, new in plants:
        copy()
        tried += 1
        path = place(tree, file)
        text = open(path).read()
        if text.count(old) != 1:
            print(f"DOES NOT FIT, it is there {text.count(old)} times: {name}", flush=True)
            not_fitted.append(name)
            continue
        with open(path, "w") as f:
            f.write(text.replace(old, new))
        planted += 1
        failed, ok, out = run(most)
        if failed is None and HANGS.get(name) in re.findall(r"^test (\S+) has been running for over 60 seconds", out, re.M):
            print(f"found: {name}: ['HANGS: {HANGS[name]}']", flush=True)
            found += 1
        elif failed is None:
            print(f"ENDED BY THE TIME LIMIT of {most:.0f} s: {name}", flush=True)
            limit.append(name)
        elif not ok:
            print(f"DOES NOT BUILD: {name} {re.findall(r'^error.*', out, re.M)[:2]}", flush=True)
            not_built.append(name)
        elif failed and not any(f.startswith("ENDED FROM OUTSIDE") for f in failed):
            print(f"found: {name}: {sorted(failed)[:3]}", flush=True)
            found += 1
        elif failed:
            print(f"NOT FOUND, {sorted(failed)[:3]}: {name}", flush=True)
            not_found.append(name)
        else:
            print(f"NOT FOUND: {name}", flush=True)
            not_found.append(name)
    return int(found != len(plants))


def place(tree, file):
    return os.path.normpath(os.path.join(tree, "src/log", file))


if __name__ == "__main__":
    sys.exit(main())
