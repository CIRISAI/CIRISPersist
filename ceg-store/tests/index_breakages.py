#!/usr/bin/env python3
"""Break the index on purpose, one way at a time, and see whether a test of it fails.

    python3 tests/index_breakages.py <a folder that does not exist> [part of a name ..]

Made after `proof_breakages.py`, whose words it uses: it works in a git worktree of HEAD that it makes in that folder. Each
line: SEEN TO FAIL, NOT FOUND, BROKEN (it does not compile) or NO TEST RAN. Each test runs on the sound code first, and if one fails
there nothing is broken at all. With `SHIFT=1` before it the tests have other workloads: what is seen only without rests on luck. A breakage that no longer fits the code is told
of before any is run, and has to be written anew; the others are tried. A mistake is found if each of its tests saw it. The last line
counts them all, and unless all were found the script ends with an error. All of them take about half an hour.
It builds in that folder too, whatever CARGO_TARGET_DIR says, and removes the folder at its end, also after an error or Ctrl-C.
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
# a build of other code must not be taken for this one's
os.environ["CARGO_TARGET_DIR"] = TOP + "/target"
# (name, [(file, text, what it becomes)], [(test, its environment, which of its tests)])
# Not in the list, for nothing is wrong without them any more, and no test can see them:
# - the sync at an open before the heads are read: where the last process ended before its own, the two heads differ, and
#   making them the same is a sync;
# - that redb's own repair is refused: no index that these tests leave asks for one;
# - that heads go to the two places in turn: after each commit of redb's both have the same.
M = [
    ('any place in a segment fits an index',
     [('src/log/chain.rs', '            if matches!(i, Item::Record(h, _) if h.at.offset < p.offset && h.at.offset + h.at.len >= p.offset) {\n                return Ok(false);\n            }\n', '            let _ = i;\n')],
     [('index_fork', {}, 'an_index')]),
    ('both heads go before the one with the shorter length is safe',
     [('src/index/blocks.rs', '            true => self.sync_now(),\n            false => Ok', '            true => {\n                self.state()?.commit ^= 128;\n                self.file.write_at(&[0; HEAD], 0)?;\n                self.file.write_at(&[0; HEAD], BLOCK as u64)?;\n                self.sync_now()\n            }\n            false => Ok')],
     [('index_sim', {}, 'power_cut')]),
    ('the file is cut before the head says so',
     [('src/index/blocks.rs', '            true => self.sync_now(),\n            false => Ok', '            true => self.file.truncate(end_of(len)).and_then(|()| self.sync_now()),\n            false => Ok')],
     [('index_shorter', {}, 'a_cut_around')]),
    ('a shorter length waits for the next sync',
     [('src/index/blocks.rs', '            true => self.sync_now(),\n            false => Ok', '            true => self.file.truncate(end_of(len)),\n            false => Ok')],
     [('index_shorter', {}, 'a_cut_around'), ('index_shorter', {}, 'a_kill_behind')]),
    ('what is behind the end stays',
     [('src/index/blocks.rs', 'if self.file.size()? > end_of(state.len) {', 'if false {')],
     [('index_shorter', {}, 'a_kill_behind')]),
    ('a block too many is cut',
     [('src/index/blocks.rs', 'BLOCK as u64 * (1 + (len', 'BLOCK as u64 * ((len')],
     [('index_shorter', {}, 'a_cut_around'), ('index_shorter', {}, 'a_kill_behind')]),
    ('an index hides what was lost before a failed open',
     [('src/store/mod.rs', 'if !same || closed.is_some() && evidence.losses().any(|d| d.kind != log::Harm::BegunAnew) {', 'if !same {')],
     [('index_hides_a_loss', {}, 'what_an')]),
    ('no sync of the index',
     [('src/index/blocks.rs', '        let synced = self.file.sync();\n        if synced.is_err()', '        let synced = Ok::<(), Error>(());\n        if synced.is_err()')],
     [('index_cuts', {}, 'a_power_cut_leaves'), ('index_sim', {}, 'power_cut')]),
    ('no list of free pages is kept',
     [('src/index/in_redb.rs', 't.set_quick_repair(true);\n                t.commit()?;', 't.commit()?;')],
     [('index_cuts', {}, 'a_power_cut_leaves'), ('index_sim', {}, 'power_cut')]),
    ('a block is not checked',
     [('src/index/blocks.rs', 'if n != BLOCK || want != sum(block, out) {', 'if n != BLOCK {')],
     [('index_cuts', {}, 'a_damaged'), ('index_cuts', {}, 'a_fault'), ('index_sim', {}, 'flipped')]),
    ('the file is kept after a failed sync',
     [('src/index/blocks.rs', '        if synced.is_err() {\n            self.spoil(&mut *self.state()?);\n        }\n', '')],
     [('index_cuts', {}, 'a_fault'), ('index_threads', {}, 'a_sync_that')]),
    ('a head is not checked',
     [('src/index/blocks.rs', '&& head_sum(b) == le(&b[24..28]) as u32', '')],
     [('index_cuts', {}, 'a_power_cut_leaves')]),
    ('no second copy of a head',
     [('src/index/blocks.rs', 'if std::mem::replace(&mut state.commit, commit) != commit {', 'if false {')],
     [('index_heads', {}, 'a_damaged_head'), ('index_heads', {}, 'nor_when')]),
    ('another byte is taken for the commit',
     [('src/index/blocks.rs', 'const COMMIT: usize = 9;', 'const COMMIT: usize = 8;')],
     [('index_heads', {}, 'a_damaged_head')]),
    ('an open leaves two different heads',
     [('src/index/blocks.rs', 'if heads[0] != heads[1] {', 'if false {')],
     [('lib', {}, 'an_open_makes')]),
    ('the second copy goes to the place of the first',
     [('src/index/blocks.rs', 'self.file.write_at(&b, (1 - slot) * BLOCK as u64)?;', 'self.file.write_at(&b, slot * BLOCK as u64)?;')],
     [('index_heads', {}, 'a_damaged_head')]),
    ('the sums are not compared',
     [('src/index/blocks.rs', 'if all != state.all {', 'if false {')],
     [('index_no_syncs', {}, 'a_mix')]),
    ('a volume that promises nothing is trusted',
     [('src/index/in_redb.rs', 'files.durability() != files::Durability::Synced ||', '')],
     [('index_no_syncs', {}, 'a_mix')]),
    ('groups cut off stay in the sum',
     [('src/index/blocks.rs', 's.all ^= std::mem::take(&mut self.group(s, group)?.part);', 'let _ = group;')],
     [('index_no_syncs', {}, 'a_sound')]),
    ('a changed group stays in the sum twice',
     [('src/index/blocks.rs', 's.all ^= std::mem::replace(&mut g.part, now) ^ now;', 'g.part = now;\n            s.all ^= now;')],
     [('index_no_syncs', {}, 'a_sound')]),
    ('reads wait for the sync',
     [('src/index/blocks.rs', '        drop(state);\n        self.sync_file()?;\n        // a reader', '        let synced = self.file.sync();\n        drop(state);\n        synced?;\n        // a reader')],
     [('index_threads', {}, 'reads_do')]),
    ('damage during the last sync is not seen by it',
     [('src/index/blocks.rs', '            // the same once more\n            state = self.state()?;\n', '            state = self.state.lock().unwrap_or_else(PoisonError::into_inner);\n')],
     [('lib', {}, 'damage_during')]),
    ('damage during a sync is not seen by it',
     [('src/index/blocks.rs', '        // a reader may have found damage meanwhile, and emptied the file\n        let mut state = self.state()?;', '        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);'), ('src/index/blocks.rs', '            // the same once more\n            state = self.state()?;\n', '            state = self.state.lock().unwrap_or_else(PoisonError::into_inner);\n')],
     [('lib', {}, 'damage_during')]),
    ('a second flush does not wait',
     [('src/index/in_redb.rs', '                let mut t = db.begin_write()?;\n                t.set_quick_repair(true);\n                t.commit()?;\n                self.unsafe_yet.store(false, Ordering::Release);', '                self.unsafe_yet.store(false, Ordering::Release);\n                let mut t = db.begin_write()?;\n                t.set_quick_repair(true);\n                t.commit()?;')],
     [('index_threads', {}, 'a_second')]),
    ('each flush is a sync',
     [('src/index/in_redb.rs', '                self.unsafe_yet.store(false, Ordering::Release);\n', '')],
     [('index_model', {}, 'nothing_new')]),
    ('a flush waits until nobody reads',
     [('src/index/in_redb.rs', '    fn read<T>(&self, f: impl FnOnce(ReadTransaction) -> Done<T>) -> Result<T> {\n        self.with(|db| f(db.begin_read()?))\n    }', '    fn read<T>(&self, f: impl FnOnce(ReadTransaction) -> Done<T>) -> Result<T> {\n        READING.fetch_add(1, Ordering::SeqCst);\n        let r = self.with(|db| f(db.begin_read()?));\n        READING.fetch_sub(1, Ordering::SeqCst);\n        r\n    }'), ('src/index/in_redb.rs', '            if self.unsafe_yet.load(Ordering::Acquire) {', '            if self.unsafe_yet.load(Ordering::Acquire) {\n                let mut quiet = std::time::Instant::now();\n                while quiet.elapsed().as_millis() < 20 {\n                    if READING.load(Ordering::SeqCst) > 0 {\n                        quiet = std::time::Instant::now();\n                    }\n                    std::thread::yield_now();\n                }'), ('src/index/in_redb.rs', "/// The file's name.\n", "static READING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);\n/// The file's name.\n")],
     [('index_threads', {}, 'readers_that')]),
    ('the setting of the cache is ignored',
     [('src/index/in_redb.rs', 'set_cache_size(cache)', 'set_cache_size({\n            let _ = cache;\n            CACHE\n        })')],
     [('index_cache', {}, '')]),
    ('a left file is emptied',
     [('src/index/blocks.rs', '        s.spoiled = true;\n        if self.leave.is_set() || self.is_looking() {', '        s.spoiled = true;\n        if self.is_looking() {')],
     [('index_left', {}, 'damage_is'), ('index_left', {}, 'on_the')]),
    ('a left file is written',
     [('src/index/blocks.rs', 'fn write(&self, offset: u64, data: &[u8]) -> Result<()> {\n        let s = &mut *self.to_change()?;', 'fn write(&self, offset: u64, data: &[u8]) -> Result<()> {\n        let s = &mut *self.state()?;')],
     [('index_left', {}, 'reading'), ('index_left', {}, 'on_the')]),
    ('a refused write says that it was done',
     [('src/index/blocks.rs', 'fn write(&self, offset: u64, data: &[u8]) -> Result<()> {\n        let s = &mut *self.to_change()?;', 'fn write(&self, offset: u64, data: &[u8]) -> Result<()> {\n        if self.leave.is_set() {\n            return Ok(());\n        }\n        let s = &mut *self.to_change()?;')],
     [('index_left', {}, 'afterwards')]),
    ('a flush of a left file is tried',
     [('src/index/in_redb.rs', '        if self.leave.is_set() {\n            return Err(Error::Invalid("a flush', '        if false {\n            return Err(Error::Invalid("a flush')],
     [('index_left', {}, 'reading')]),
    ('a reset of a left file is tried',
     [('src/index/in_redb.rs', '        if self.leave.is_set() {\n            return Err(Error::Invalid("a reset', '        if false {\n            return Err(Error::Invalid("a reset')],
     [('index_heads', {}, 'a_reset')]),
    ('a panic comes out of an open',
     [('src/index/in_redb.rs', '        catch_unwind(AssertUnwindSafe(read))\n            .unwrap_or_else(|_| Err(Fault(Error::Invalid("the index\'s engine panicked on its file"))))\n            .map_err', '        read()\n            .map_err')],
     [('index_heads', {}, 'a_panic_of')]),
    ('a panic comes out of closing',
     [('src/index/in_redb.rs', 'let _ = catch_unwind(AssertUnwindSafe(|| drop(db)));', 'drop(db);')],
     [('index_heads', {}, 'a_panic_in')]),
    ('why it was thrown away is not kept',
     [('src/index/in_redb.rs', 'thrown_away = not.err();', '_ = not.err();')],
     [('index_heads', {}, 'both_heads')]),
    ('the tie is not written',
     [('src/index/in_redb.rs', '            t.open_table(META)?.insert(LOG, &log.to_be_bytes()[..])?;\n', '            t.open_table(META)?;\n')],
     [('index_tied', {}, '')]),
    ('the tie is not read',
     [('src/index/in_redb.rs', 'Meta { log, ..Meta::from(b.value()) }', '{\n                let _ = log;\n                Meta::from(b.value())\n            }')],
     [('index_tied', {}, '')]),
    ('a flush does not know of the tie',
     [('src/index/in_redb.rs', '        self.meta.log = log;\n        self.unsafe_yet.store(true, Ordering::Release);', '        self.meta.log = log;')],
     [('index_tied', {}, '')]),
    ('nobody stops waiting',
     [('src/index/in_redb.rs', '|_, ()| false', '|_, ()| true')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('a row twice in a room',
     [('src/index/in_redb.rs', 'if number != before && f(', 'if f(')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the oldest first',
     [('src/index/in_redb.rs', 'self.listed(KEYS, key, true, f)', 'self.listed(KEYS, key, false, f)')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the spaces of facts are mixed',
     [('src/index/in_redb.rs', 'key.value().strip_prefix(&space.to_be_bytes())', 'key.value().get(2..)')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('a reset of the model keeps rows',
     [('src/index/memory.rs', '*self = Self { rule_version, ..Self::default() };', 'self.rule_version = rule_version;')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('numbers need not rise',
     [('src/index/in_redb.rs', 'rising(self.meta.last, &commit.entries)?;', '')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('a move of an unknown number is an error',
     [('src/index/in_redb.rs', 'let Some(held) = find(&rows, *number)? else { continue };', 'let held = held(&rows, *number)?;')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('numbers in keys without their length',
     [('src/index/in_redb.rs', '&[8 - zeros as u8]', '&[0]')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('a prefix ends too early',
     [('src/index/in_redb.rs', '[prefix, &[0xFF]].concat()', '[prefix, &[8]].concat()')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the format is not looked at',
     [('src/index/blocks.rs', 'b[..8] == MAGIC[..]', 'b[..7] == MAGIC[..7]')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('a wrong prefix in a room',
     [('src/index/in_redb.rs', 'number_at(key?.0.value(), ROOM_FAMILY), walks', 'number_at(key?.0.value(), 16), walks')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('who waits is not found',
     [('src/index/in_redb.rs', 'retain_in(&e.row[..]..&behind(&e.row)[..], |_, ()| false)', 'retain_in(&e.row[..]..&e.row[..], |_, ()| false)')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('erased voices are ignored',
     [('src/index/in_redb.rs', 'let mut erased = commit.erased_voices.clone();', 'let mut erased: Vec<Number> = vec![];')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('an unknown erased voice is an error',
     [('src/index/in_redb.rs', 'let Some(mut held) = find(&rows, number)? else { continue };', 'let mut held = held(&rows, number)?;')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('an erased voice keeps its proof',
     [('src/index/in_redb.rs', '                proofs.remove(&numbered(&[], number)[..])?;\n', '')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the model ignores erased voices',
     [('src/index/memory.rs', 'for n in of_rows.chain(&commit.erased_voices) {', 'for n in of_rows {')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('rows of one beginning are not sorted',
     [('src/index/in_redb.rs', 'if next.peek().is_none_or(|n| n.0 .0 .0 != begins) {', 'if true {')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the last one is given again',
     [('src/index/in_redb.rs', 'after.is_none_or(|a| held.row > *a)', 'after.is_none_or(|a| held.row >= *a)')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('erased rows under a key',
     [('src/index/in_redb.rs', 'if !held.erased && after', 'if after')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the end of a key is wrong',
     [('src/index/in_redb.rs', 'behind(&key_row(key, u64::MAX))', 'behind(key)')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('a row held twice counts as erased',
     [('src/index/in_redb.rs', 'live |= held.statement == id && !held.erased;', 'live |= false;')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('rows without a live voice',
     [('src/index/in_redb.rs', 'if live && f(&id)', 'if f(&id)')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('proofs are kept in part',
     [('src/index/in_redb.rs', '        let Some(live) = live else {\n            return Err(Error::Invalid("a proof for a number the index does not have"));\n        };', '        let live = live.unwrap_or_else(|| vec![true; proofs.len()]);')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('proofs of every rule',
     [('src/index/in_redb.rs', 'let under = proof.value().starts_with(&rules.to_be_bytes());', 'let under = true;')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('it begins one too late',
     [('src/index/in_redb.rs', 'after.map_or(0, row_begins)', 'after.map_or(0, |a| row_begins(a) + 1)')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the lines of the model are not sorted',
     [('src/index/memory.rs', '        all.sort_unstable();\n', '')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the first line of a list is left out',
     [('src/index/in_redb.rs', 'for entry in t.open_table(table)?.iter()? {', 'for entry in t.open_table(table)?.iter()?.skip(1) {')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the first line of a map is left out',
     [('src/index/in_redb.rs', 'for entry in t.open_table(map)?.iter()? {', 'for entry in t.open_table(map)?.iter()?.skip(1) {')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the lines do not stop',
     [('src/index/in_redb.rs', 'if f(line(entry?.0.value()).ok_or(Fault(damaged()))?) == Walk::Stop {', 'if f(line(entry?.0.value()).ok_or(Fault(damaged()))?) != Walk::On && false {')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('the last statement of two is found',
     [('src/index/in_redb.rs', 'if statements.get(&e.statement[..])?.is_none() {', '{')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('all facts do not stop',
     [('src/index/in_redb.rs', 'if f(Space::from_be_bytes(*space), key, at_from(at.value())) == Walk::Stop {', 'if f(Space::from_be_bytes(*space), key, at_from(at.value())) != Walk::On && false {')],
     [('index_model', {'STEPS': '2000'}, '')]),
    ('all facts leave out the last space',
     [('src/index/mod.rs', 'for space in 0..=Space::MAX {', 'for space in 0..Space::MAX {')],
     [('lib', {}, 'all_facts')]),
    ('the index counts for itself',
     [('src/index/in_redb.rs', 'meta.last = number;', 'meta.last += 1; let number = meta.last;')],
     [('index_log', {}, '')]),
    ('a record that moved is not found',
     [('src/index/in_redb.rs', 'if held.at != *at {', 'if false {')],
     [('index_log', {}, 'both'), ('index_older', {}, 'an_index')]),
    ('erased is not written',
     [('src/index/in_redb.rs', 'held.erased = true;', '')],
     [('index_log', {}, 'both')]),
    ('the model counts for itself',
     [('src/index/memory.rs', 'let Entry { number, statement, row, first_held, at, .. } = *e;', 'let Entry { statement, row, first_held, at, .. } = *e; let number = self.rows.len() as u64 + 1;')],
     [('index_log', {}, 'damaged_head')]),
    ('the walk leaves out the erasure of a voice',
     [('src/log/walk.rs', 'What::EraseVoice { number, .. } => c.erased_voices.push(number),', 'What::EraseVoice { .. } => {}')],
     [('index_log', {}, 'a_voice')]),
    ('the walk erases the whole row',
     [('src/log/walk.rs', 'What::EraseVoice { number, .. } => c.erased_voices.push(number),', 'What::EraseVoice { row, .. } => c.erased.push(row),')],
     [('index_log', {}, 'a_voice'), ('index_log', {}, 'both')]),
    ('the word of a tidying is dropped',
     [('src/log/tidy.rs', '            (What::TidyDone { .. }, _) => {\n                record::encode(b, seal, at.to, &h.what, &[], 0);\n                at.records += 1;\n            }\n', '')],
     [('index_older', {}, 'an_index'), ('proof_copied', {'SEEDS': '24'}, 'an_index')]),
    ('an index goes on inside a tidied segment',
     [('src/log/chain.rs', 's => Ok(s?.header.is_some_and(|h| h.generation > 0)),', 's => Ok(s?.header.is_some_and(|_| false)),')],
     [('index_older', {}, 'an_index'), ('proof_copied', {'SEEDS': '24'}, 'an_index')]),
    ('that an index is older is not told',
     [('src/store/mod.rs', 'evidence.is_not_ours(Broke::Older);', '')],
     [('index_older', {}, 'an_index')]),
    ('an old word counts for a file that is not whole',
     [('src/log/tidy.rs', '&& new == Some(true)))\n                });', '))\n                });')],
     [('index_older', {}, 'old_word')]),
    ('a change does not write over the old value',
     [('src/log/mod.rs', '.and_then(|at| self.wipe_facts(&old).map(|()| at))', '')],
     [('index_lost_deletion', {}, 'a_lost'), ('index_lost_deletion', {}, 'power_cut')]),
    ('an open does not write over it again',
     [('src/log/mod.rs', '        self.wipe_facts(&facts)\n    }', '        let _ = facts;\n        Ok(())\n    }')],
     [('index_lost_deletion', {}, 'power_cut')]),
    ('a tidying does not write over what it moved',
     [('src/log/tidy.rs', '.and_then(|at| self.wipe_facts(&old).map(|()| at))', '')],
     [('index_lost_deletion', {}, 'has_moved')]),
    ('what is given up is not written down',
     [('src/store/change.rs', 'super::lost::say(&*self.files, super::lost::INDEXED, &[mark])?;', '_ = mark;')],
     [('index_lost_deletion', {}, 'gives_up')]),
    ('a full disk deletes the index',
     [('src/index/in_redb.rs', 'Self::existing(&self.files, self.cache, &self.leave)?.ok_or_else(damaged)?;', 'Self::fresh(&self.files, self.cache, &self.leave, 0)?;')],
     [('index_full', {}, 'a_write_without')]),
    ('a write without room empties the file',
     [('src/index/blocks.rs', '            self.file.write_at(bytes, at)?;', '            if let Err(e) = self.file.write_at(bytes, at) {\n                self.spoil(s);\n                return Err(e);\n            }')],
     [('index_full', {}, 'a_write_without')]),
    ('open_again trusts a file whose sums are wrong',
     [('src/index/blocks.rs', 'if all != state.all {', 'if false {')],
     [('index_full', {}, 'does_not_trust')]),
    ('open_again trusts a block that is wrong',
     [('src/index/blocks.rs', 'if n != BLOCK || want != sum(block, out) {', 'if n != BLOCK {')],
     [('index_full', {}, 'does_not_trust')]),
    ('open_again begins a new index in an emptied file',
     [('src/index/in_redb.rs', 'if file.size()? == 0 {', 'if false {')],
     [('index_full', {}, 'a_sync_without')]),
    ('open_again leaves it stopped',
     [('src/index/in_redb.rs', '        self.stopped.store(false, Ordering::Relaxed);', '')],
     [('index_full', {}, 'a_write_without')]),
    ('what is added is not known to be unsafe yet',
     [('src/index/in_redb.rs', 'self.meta = self.with(|db| apply(db, commit, self.meta))?;\n        self.unsafe_yet.store(true, Ordering::Release);', 'self.meta = self.with(|db| apply(db, commit, self.meta))?;')],
     [('index_full', {}, 'a_write_without')]),
    ('no room for a new index is an error of opening',
     [('src/index/in_redb.rs', '                Err(Error::Full) => {}\n', '')],
     [('index_full', {}, 'no_room_is')]),
    ('an index that found no room leaves a file',
     [('src/index/in_redb.rs', 'if made.is_err() {', 'if false {')],
     [('index_full', {}, 'no_room_is')]),
    ('redb asks for more than an open may, on a sound file',
     [('src/index/blocks.rs', 'true => self.to_change().map(drop),', 'true => Err(Error::Invalid("asked too early")),')],
     [('index_full', {}, 'a_sound_index')]),
    ('a head that cannot be written empties the file',
     [('src/index/blocks.rs', '        self.sync_now()?;\n        self.looking.store(false, SeqCst);\n        Ok(())', '        self.looking.store(false, SeqCst);\n        self.sync_now()')],
     [('index_full', {}, 'a_head_that')]),
    ('a look empties a damaged file',
     [('src/index/blocks.rs', 'if self.leave.is_set() || self.is_looking() {', 'if self.leave.is_set() {')],
     [('index_full', {}, 'a_look')]),
    ('a look lets redb write its head',
     [('src/index/blocks.rs', 'match self.is_looking() {', 'match false {')],
     [('index_full', {}, 'a_look')]),
    ('a look deletes what is of no use',
     [('src/index/in_redb.rs', '                thrown_away = not.err();', '                thrown_away = not.err();\n                files.delete(FILE)?;')],
     [('index_full', {}, 'a_look')]),
    ('an open that found it of use does not make both heads the same',
     [('src/index/blocks.rs', '        self.sync_now()?;\n        self.looking', '        self.looking')],
     [('lib', {}, 'an_open_makes')]),
    ('an error in `distrust` is swallowed',
     [('src/store/mod.rs', 'Some(covers) => open_log(log_files, settings, covers, evidence)?.0.covers() == covers,', 'Some(covers) => open_log(log_files, settings, covers, evidence).is_ok_and(|l| l.0.covers() == covers),')],
     [('index_kept_until_noted', {}, 'an_error_does'), ('index_kept_until_noted', {}, 'nor_do'), ('index_kept_until_noted', {}, 'nor_an')]),
    ('an open goes on from an error and does not tell of it',
     [('src/store/mod.rs', 'evidence.broke.get_or_insert_with(|| again::why(&e));', '')],
     [('index_kept_until_noted', {}, 'an_error_does')]),
    # each of the two says it alone, so both go
    ('the index goes before a loss of the log is in the note',
     [('src/store/mod.rs', 'log::with_room(&**files, &mut || evidence.write(&**files))?;', ''),
      ('src/store/mod.rs', '    write_evidence(&mut log, &mut opening.used_reserve, &**files, evidence)?;\n    Ok((log, opening))', '    Ok((log, opening))')],
     [('index_kept_until_noted', {}, 'nor_does')]),
    ('the index goes before the note',
     [('src/store/mod.rs', 'true => note(log, used, &mut || evidence.write(files)),', 'true => note(log, used, &mut || Ok(())),')],
     [('index_kept_until_noted', {}, 'an_error_does')]),
    ('the sums of a new group take no room before its blocks',
     [('src/index/blocks.rs', 'if !g.has_room {', 'if false {')],
     [('index_full', {}, 'the_sums')]),
]
only = sys.argv[2:]
chosen = [m for m in M if not only or any(o in m[0] for o in only)]
# SLICE=2/4: every fourth of them from the second on, so that several machines share the list. The last line counts the slice.
n, of = map(int, os.environ.get("SLICE", "1/1").split("/"))
chosen = chosen[n - 1::of]
unfit = [(n, f) for n, eds, _ in chosen for f, a, _ in eds if open(f"{W}/{f}").read().count(a) != 1]
if not chosen:
    sys.exit("no such breakage")
planted = len(chosen)
for name, file in unfit:
    print("DOES NOT FIT", name, file, sep=" | ", flush=True)
chosen = [m for m in chosen if m[0] not in {name for name, _ in unfit}]
state = {"found": 0, "not found": 0, "did not run or build": 0}


def end():
    """The last line, whatever came before: every mistake is in one of its numbers."""
    not_fit = planted - len(chosen)
    not_run = planted - not_fit - sum(state.values())
    print(f"SHIFT={os.environ.get('SHIFT', '0')} SLICE={os.environ.get('SLICE', '1/1')}: {planted} planted, {state['found']} found, {state['not found']} not found, {not_fit} that did not fit,",
          f"{state['did not run or build']} that did not build or whose test did not run, {not_run} not run", flush=True)
    sys.exit(0 if state["found"] == planted else 1)


bad = 0


def run(test, env, which):
    args = which.split() if "--" in which else [*which.split(), "--"]
    target = ["--lib"] if test == "lib" else ["--test", test]
    o = subprocess.run(["cargo", "test", *target, *args, "--nocapture"], cwd=W, env={**os.environ, **env},
                       capture_output=True, text=True)
    return o.returncode, o.stdout + o.stderr


# What fails on the sound code says nothing about a breakage.
sound = {}
for test, env, which in [t for _, _, tests in chosen for t in tests]:
    key = (test, *env.items(), which)
    if key not in sound:
        code, out = run(test, env, which)
        sound[key] = code == 0 and re.search(r"test result: ok\. [1-9]", out) is not None
        if not sound[key]:
            print("FAILS ON THE SOUND CODE", *key, sep=" | ", flush=True)
            bad += 1
print(sum(sound.values()), "of", len(sound), "tests pass on the sound code", flush=True)
if bad:
    print("nothing was broken: first the sound code has to pass", flush=True)
    end()
for name, eds, tests in chosen:
    subprocess.run(["git", "checkout", "-q", "."], cwd=W, check=True)
    for f, a, b in eds:
        s = open(f"{W}/{f}").read()
        open(f"{W}/{f}", "w").write(s.replace(a, b))
    all_said = []
    for test, env, which in tests:
        started = time.time()
        code, out = run(test, env, which)
        why = re.findall(r"panicked at [^\n]*\n([^\n]*)", out)
        if code and (why or "test result: FAILED" in out):
            said = "SEEN TO FAIL"
        elif code:
            said = "BROKEN " + str(re.findall(r"^error(?:\[|: (?!test)).*", out, re.M)[:2])
        elif re.search(r"test result: ok\. [1-9]", out):
            said = "NOT FOUND"
        else:
            said = "NO TEST RAN"
        all_said.append(said)
        what = env.get("PARTS", which)
        print(said, name, test, what, (why or [""])[0][:330], f"{time.time() - started:.0f}s", sep=" | ", flush=True)
    others = [s for s in all_said if s != "SEEN TO FAIL"]
    state["found" if not others else "not found" if "NOT FOUND" in others else "did not run or build"] += 1
end()
