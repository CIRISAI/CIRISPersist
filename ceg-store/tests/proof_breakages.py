#!/usr/bin/env python3
"""Break the store on purpose, one way at a time, and see whether a test of the proof fails.

    python3 tests/proof_breakages.py <a folder that does not exist> [part of a name ..]

It works in a git worktree of HEAD that it makes in that folder, with a build folder of its own, and never in this one; what is not committed is not in
it. The one about a full disk needs FULL_DIR, a volume of 8 to 24 MB. Each line: SEEN TO FAIL, NOT FOUND, or BROKEN (it
does not compile). Each test is run on the sound code first, for one that fails there says nothing. A breakage that no longer fits the code is named, the others are run, and it has to be written
anew. The last line counts them all; anything but all found is an error.
Remove the folder with `git worktree remove --force <folder>`.
"""
import os
import re
import shutil
import subprocess
import sys
import time

if len(sys.argv) < 2 or os.path.exists(sys.argv[1]):
    sys.exit(__doc__)
TOP = os.path.abspath(sys.argv[1])
FULL = os.environ.get("FULL_DIR", "")
if FULL and not (os.path.ismount(FULL) and shutil.disk_usage(FULL).total <= 24 << 20):
    # a volume in memory is gone after the machine was started again, and its folder is still there
    sys.exit(f"{FULL} is no volume of 8 to 24 MB")
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
subprocess.run(["git", "worktree", "add", "-q", "--detach", TOP, "HEAD"], cwd=HERE, check=True)
W = TOP + "/ceg-store"
# What is built here is broken. In a build folder that another worktree uses too, that one could be given it: it happened.
BUILT = TOP + "-target"
os.environ["CARGO_TARGET_DIR"] = BUILT
# (name, [(file, text, what it becomes)], [(test, its environment, which of its tests)])
C,L,P,T,B,R,I,ST,SY,RD,RD0='src/log/chain.rs','src/log/mod.rs','src/log/pieces.rs','src/log/tidy.rs','src/index/blocks.rs','src/log/record.rs','src/index/in_redb.rs','src/store/mod.rs','src/files/system.rs','src/store/change.rs','src/store/read.rs'
resync=(C,"if let Some(r) = &again {","if let (Some(r), false) = (&again, true) {")
cuts=lambda *parts:[('proof_cuts',{'PARTS':p},'') for p in parts]
M=[
('the last commit is not written again at open',[resync],[('proof_faults',{},'a_fault_then_an_open')]),
('nor synced at open',[resync,(C,"        if again.is_some() {\n            s.file.sync()?;","        if false {\n            s.file.sync()?;")],[('proof_faults',{},'a_killed')]),
('a commit is not synced',[(C,"        sync(&s.file)?;\n        self.len +=","        self.len +=")],cuts('a put','a batch','a new fact')),
('an interrupted step is not finished at open',[(L,"        log.finish(&a.last)?;\n        log.finish(&b.last)?;\n","")],cuts('Erase','several voices erased','a fact replaced','a fact deleted','Tidy')),
('a new segment is not synced',[(C,"        file.write_at(&header.encode(), 0)?;\n        sync(&file)?;","        file.write_at(&header.encode(), 0)?;")],cuts('a new segment')),
('a piece is not synced',[(P,"        open.sync()?;\n        drop(file);","        let _ = open;\n        drop(file);")],cuts('PieceWhole','PieceInSteps','PieceGivenUp')),
('a piece is only deleted',[(P,"self.overwrite(hash).and_then(|()| chain::remove(&*self.files, &name(hash)))","self.files.delete(&name(hash))")],cuts('PieceRemoved')),
('a tidied segment is not synced',[(T,"                    file.sync()?;\n                    //","                    //"),(T,"                    file.write_at(&header.encode(), 0)?;\n                    file.sync()","                    file.write_at(&header.encode(), 0)")],cuts('Tidy','a tidying ends')),
('facts are wiped before they are written again',[(T,"            .append(super::Which::Facts, &new, super::Use::Neither)\n            .and_then(|at| self.wipe_facts(&old).map(|()| at));","            .wipe_facts(&old)\n            .and_then(|()| self.append(super::Which::Facts, &new, super::Use::Neither));")],cuts('TidyFacts')),
('the index is neither synced nor checked',[(B,"        let synced = self.file.sync();","        let synced = Ok::<(), Error>(());"),(B,"if n != BLOCK || want != sum(block, out) {","if n > BLOCK || want == 1 {")],cuts('Flush','Close','End','NewRule','NoIndex','Proof')),
('a failed sync is not looked at',[(C,"        sync(&s.file)?;\n        self.len +=","        let _ = sync(&s.file);\n        self.len +=")],[('proof_faults',{},'a_fault_then_a_cut')]),
('a body is not checked',[(R,"filter(|b| crc32fast::hash(b) == crc)","filter(|b| crc32fast::hash(b) == crc || !b.is_empty())")],[('proof_faults',{},'at_any_moment'),('proof_faults',{},'one_thing')]),
('erasures are not told to a new index',[(ST,"        something |= !only_entries(&commit)","        let commit = Commit { erased: vec![], ..commit };\n        something |= !only_entries(&commit)")],[('proof_index',{},'after_a_power'),('proof_index',{},'while_the_store')]),
('a flush leaves a repair to do',[(I,"                t.set_quick_repair(true);","")],[('proof_index',{},'never_reads')]),
('and the repair is done',[(I,"                t.set_quick_repair(true);",""),(I,".set_repair_callback(|repair| repair.abort())","")],[('proof_index',{},'never_reads')]),
('open_folder keeps no lock',[(ST,"        store.lock = Some(Box::new(lock));","        drop(lock);")],[('proof_system',{},'the_workload')]),
('statements put together are several commits',[(RD,"        let kept = w.log.put(new, &self.rule);","        for p in &new[1..] {\n            let c = w.log.put(&[*p], &self.rule)?;\n            self.tell(w, &c)?;\n        }\n        let new = &new[..1];\n        let kept = w.log.put(new, &self.rule);")],[('proof_system',{'KILLS':'80'},'killed')]),
('a cache of 64 MB',[(I,"const CACHE: usize = 8 << 20;","const CACHE: usize = 64 << 20;")],[('proof_million',{'ROWS':'300000','SIZE':'300','DIR':TOP+'-rows'},'a_million_rows -- --ignored --exact')]),
('an index that is always made again',[(ST,"let fits = !is_other && found.index_fits && version","let fits = false && found.index_fits && version")],[('proof_million',{},'a_small')]),
('a full disk has no error of its own',[(SY,"        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Error::Full,","")],[('proof_system',{'FULL_DIR':FULL},'really_full -- --ignored')]),
('what is copied is not overwritten',[(L,"copied.map_or(Ok(()), |c| c.wipe(&self.statements, targets))","copied.map_or(Ok(()), |c| if targets.is_empty() { c.wipe(&self.statements, targets) } else { Ok(()) })")],[('proof_beside',{},'a_cut_in')]), # `a_cut_while` meets it only where its threads take such turns
('a copy that is given up is written over',[(T,"        if self.state.stage == Stage::Broken {\n            file.truncate(0)?;","        if false {\n            file.truncate(0)?;")],[('log_tidying',{},'an_erasure_behind')]),
('and nothing is done to it',[(T,"            file.truncate(0)?;\n            return file.sync();\n        }\n        let mut some","            return file.sync();\n        }\n        let mut some")],[('log_tidying',{},'an_erasure_behind')]),
('the note of a tidying is not synced',[(T,"    f.write_at(&both, 0)?;\n    f.sync()","    f.write_at(&both, 0)")],cuts('a tidying copies')),
('the other file of a segment stays',[(T,"let gone = if done { old } else { generation };","let gone = if !done { old } else { generation };")],cuts('a tidying copies','a tidying ends')),
('a commit is not synced, where nothing is promised',[(C,"        sync(&s.file)?;\n        self.len +=","        self.len +=")],[('proof_best_effort',{},'a_first_look')]),
('a body is not checked, where syncs are not kept',[(R,"filter(|b| crc32fast::hash(b) == crc)","filter(|b| crc32fast::hash(b) == crc || !b.is_empty())")],[('proof_best_effort',{},'where_syncs')]),
('X1 an interrupted step is not finished, nor a tidying settled',[(L,"        let (fits, again) = log.settle(&mut last, &a.last, say)?;\n        log.finish(&a.last)?;\n        log.finish(&b.last)?;\n","        let (fits, again) = (true, Vec::<(u32, u32)>::new());\n        _ = (&mut last, &say);\n")],cuts('a tidying copies','a tidying ends','Tidy')),
('X2 header not synced',[(C,"        file.write_at(&header.encode(), 0)?;\n        sync(&file)?;","        file.write_at(&header.encode(), 0)?;")],[('proof_cuts',{'PARTS':'a new fact'},'')]),
('R1 a panic in a change is passed over',[(ST,"        let w = self.log.write().map_err(|broken| {\n            self.stop(Some(&Error::IndexBroken), &broken.into_inner().log);\n            Error::Stopped\n        })?;","        let w = self.log.write().unwrap_or_else(std::sync::PoisonError::into_inner);")],[('proof_rest',{},'panics')]),
('R2 an index that is being made says it covers all',[(ST,"                (before.covers, before.covers_facts) = (commit.covers, commit.covers_facts);\n                return Ok(());\n            }\n            add(index, before)?;","                (before.covers, before.covers_facts) = (commit.covers, commit.covers_facts);\n                return Ok(());\n            }\n            (before.covers, before.covers_facts) = log.covers();\n            add(index, before)?;")],[('proof_rest',{},'large')]),
('R3 what an erased row was read as is lost',[('src/log/walk.rs',"kept.and_then(|b| record::decode_reading(&b)).unwrap_or_else(","kept.map(|_| Reading::default()).unwrap_or_else(")],[('proof_rest',{},'new_rule')]),
('P1 an erasure leaves the proof',[(I,"                proofs.remove(&numbered(&[], number)[..])?;\n","")],[('proof_rest',{},'proofs_after'),('proof_cuts',{'PARTS':'Proof,Erase'},'a_cut_in')]),
('P2 proofs are kept one commit each',[(RD,"            self.alter(|index| index.set_proofs(proofs))?;","            for p in proofs { self.alter(|index| { index.set_proofs(&[*p])?; index.flush() })?; }")],[('proof_rest',{},'proofs_after'),('proof_cuts',{'PARTS':'Proof'},'a_cut_in')]),
('P3 the list by rules has all',[(I,"let under = proof.value().starts_with(&rules.to_be_bytes());","let under = rules > 0 || proof.value().is_empty();")],[('proof_rest',{},'proofs_after')]),
('P4 a flush after proofs does nothing',[(I,"        self.unsafe_yet.store(true, Ordering::Release);\n        Ok(())\n    }\n\n    fn proofs_under","        Ok(())\n    }\n\n    fn proofs_under")],[('proof_rest',{},'proofs_after')]),
('V1 only one copy goes',[(RD,"self.copies(statement)?.iter().filter(|v| !v.erased)","self.copies(statement)?.iter().filter(|v| !v.erased).take(1)")],[('proof_rest',{},'there_twice')]),
('V2 the newest copy goes first',[(RD,"self.copies(statement)?.iter().filter(|v| !v.erased)","self.copies(statement)?.iter().rev().filter(|v| !v.erased)")],[('proof_rest',{},'there_twice')]),
('V3 the whole row goes',[(RD,"let erased = w.log.erase_voice(&v.row, v.number, v.at, &self.rule);","let places: Vec<At> = self.voices(&v.row)?.iter().map(|v| v.at).collect(); let erased = w.log.erase(&v.row, &places, &self.rule);")],[('proof_rest',{},'there_twice'),('proof_cuts',{'PARTS':'EraseVoice'},'a_cut_in')]),
('F1 facts_lost is never said',[(ST,"        if opening.facts_lost {\n            opening.unrecorded","        opening.facts_lost = false;\n        if opening.facts_lost {\n            opening.unrecorded")],[('proof_hurt',{},'after_a_small')]),
('F2 a change of many is two commits',[(RD,"            let changed = w.log.change(changes, &|space, key| self.at(space, key));","            let changes = if changes.len() > 1000 { let (a, b) = changes.split_at(1000); let c = w.log.change(a, &|space, key| self.at(space, key))?; self.tell(w, &c)?; b } else { changes };\n            let changed = w.log.change(changes, &|space, key| self.at(space, key));")],[('proof_rest',{},'thousands')]),
('U1 unrecorded files are not told of at a later open',[(ST,"        if opening.facts_lost {\n            opening.unrecorded = store.unrecorded();","        if opening.facts_lost && !opening.damage.is_empty() && opening.index_made_again {\n            opening.unrecorded = store.unrecorded();")],[('proof_hurt',{},'after_a_small')]),
('N1 a loss is not written down before the log mends what tells it',[(ST,"            log::with_room(&**files, &mut || lost::say(&**files, what, &[mark]))?;","            _ = (what, mark);"),(ST,"        log::with_room(&**files, &mut || evidence.write(&**files))?;\n        for d in damage","        for d in damage")],[('proof_hurt',{},'a_cut_in_the_open')]),
('Z1 the search of an erasure does not see zeros',[(T,"                Item::Garbage { hole: Hole::Blank | Hole::Zeros, .. } => gone = true,","                Item::Garbage { hole: Hole::Blank | Hole::Zeros, .. } => {}")],[('proof_hurt',{},'an_erasure_that')]),
('Z2 a tidying of statements passes over zeros',[(T,"            Item::Garbage { hole: Hole::Blank, from, to } => {","            Item::Garbage { hole: Hole::Blank | Hole::Zeros, from, to } => {")],[('proof_hurt',{},'a_tidying_of_statements')]),
('Z3 a tidying of facts passes over zeros',[(T,"                Item::Garbage { hole: Hole::Blank, .. } => continue,","                Item::Garbage { hole: Hole::Blank | Hole::Zeros, .. } => continue,")],[('proof_hurt',{},'a_tidying_does_not_pass')]),
('Z4 an old erasure is done again where another record lies now',[('src/log/walk.rs',"                    What::Put { old: Some(_), .. } | What::Delete { old: Some(_), .. } => {","                    What::Erase { .. } | What::EraseVoice { .. } => asked.push((h.clone(), body.clone())),\n                    What::Put { old: Some(_), .. } | What::Delete { old: Some(_), .. } => {"),(C,"if (sure || !moved) && (sure && !moved || self.is_hole(&s, at.offset, end)?) {","if sure || !moved && self.is_hole(&s, at.offset, end)? {")],[('proof_hurt',{},'a_hurt_takes')]),
('W1 the old value of a fact is not overwritten',[(L,"        self.own.wipe(old.iter().map(|(_, _, at)| (*at, &[][..])), &is)","        let _ = &is; Ok(())")],[('proof_hurt',{},'an_older_value')]),
('W2 behind damage one statement in seven is passed over',[('src/log/walk.rs',"                        c.entries.push(Entry { number, statement, row, first_held, at, reading });","                        if damaged.is_empty() || number % 7 != 3 { c.entries.push(Entry { number, statement, row, first_held, at, reading }); }")],[('proof_best_effort',{},'where_syncs_are_not'),('proof_faults',{},'what_a_flipped')]),
('M1 a later open does not know what the index before it knew',[(ST,"        let knew = covered.or(evidence.asked);","        let knew = covered;"),(ST,"if !fits || covered.is_none() || evidence.asked.is_some() {","if !fits || covered.is_none() {")],[('store_names',{},'no_name_is_lost')]),
('M2 the names of lost facts are not taken along',[(ST,"                        name_again(&log, &mut index, &names, by_index, &mut walked)?;","                        let _ = (&names, by_index, &mut walked);")],[('proof_names',{},'a_cut_after')]),
('S1 an index that was not closed is trusted where syncs are not kept',[(ST,"let trusted = files.durability() == Durability::Synced || !is_there;","let trusted = files.durability() == Durability::Synced || is_there || !is_there;")],[('proof_few_syncs',{},'a_few')]),
('E5 the word of a close goes before what it alone says is written down',[(ST,"    let closed = read_closed(files)?;\n    // the system's","    let closed = read_closed(files)?;\n    lost::take_away(files, CLOSED)?;\n    // the system's")],[('proof_full',{},'closed_in_order')]),
('T1 a torn mark says that nothing was overwritten',[(R,"            Mark::Unsound if matches!(self.what, What::Statement { .. } | What::Put { .. }) => Body::Damaged,\n","")],[('proof_hurt',{},'a_text_whose')]),
('B1 a change whose commit is in the log is made again when the index breaks',[(ST,"                _ = self.make_again(w, &mut false);\n                Ok(())","                Err(Error::IndexBroken)")],[('proof_broken',{},'a_')]),
('B2 the caller is not told of a change that is in the log',[(ST,"                _ = self.make_again(w, &mut false);\n                Ok(())","                _ = self.make_again(w, &mut false);\n                Err(Error::Stopped)")],[('proof_broken',{},'a_')]),
('B3 an index that broke is made again without the log',[('src/store/again.rs',"            let mut walked = follow(&w.log, index, &self.rule, Default::default(), FLUSH_WALK)?;","            let mut walked = Walked { damage: vec![], since: 0, something: false, loose: vec![], given: 0 }; if false { follow(&w.log, index, &self.rule, Default::default(), FLUSH_WALK)?; }"),('src/store/again.rs',"    follow,\n    found::{self, Found},","    follow, Walked,\n    found::{self, Found},")],[('proof_broken',{},'a_')]),
('U2 a newer number is damage',[(C,"let newer = magic.starts_with(b\"cegstor\") && magic > &HEADER_MAGIC[..];","let newer = magic.is_empty() && magic > &HEADER_MAGIC[..];")],[('proof_hurt',{},'newer_program')]),
('O1 the index of another store is taken for this one\'s',[(ST,"let is_other = !is_ours && (a, b) != nothing;","let is_other = !is_ours && (a, b) == nothing;")],[('proof_index',{},'of_another')]),
('O2 that it is of another store is not told',[(ST,"            evidence.is_not_ours(Broke::OtherLog);","")],[('proof_index',{},'of_another')]),
('E1 the note of what was found is taken away inside the open',[(ST,"                w.told = found.is_told(&*files).then(|| w.log.covers());","                w.told = None;\n                if found.is_told(&*files) { _ = lost::take_away(&*store.files, found::NOT_TOLD); }")],[('proof_full',{},'what_an_open_told')]),
('E2 the note of what was found is never taken away',[('src/store/found.rs',"    _ = lost::take_away(files, NOT_TOLD);","    _ = files;")],[('proof_full',{},'what_an_open_told')]),
('E6 a loss of facts is not written down',[(ST,"    lost::say(files, lost::LOST, &news.lost)\n","    lost::say(files, lost::LOST, &[])\n")],[('proof_moved',{},'')]),
('E7 one loss of facts is not counted',[('src/store/lost.rs',"Ok(Counts { facts: marks(files, LOST)?.len(),","Ok(Counts { facts: marks(files, LOST)?.len().saturating_sub(1),")],[('proof_moved',{},'where_a_deletion_can')]),
('E3 the torn end goes before the word it has is safe',[(C,"            c.vouch_or_fail()?;\n            let end = c.end();","            let end = c.end();")],[('proof_full',{},'a_kill_in_the_open')]),
('E4 what the walk finds is not in the note',[(ST,"        evidence.add(&news.damage);\n        // also what an open","        // also what an open")],[('proof_full',{},'a_kill_behind')]),
('E8 an erasure that was half said again is taken for nothing',[(C,"(ends || !record::begins_like_no_erasure(&b))","ends")],[('proof_last_commit',{},'')]),
('O3 without an index a statement that was moved is called damaged',[(RD0,"Voice { text: Text::Damaged, .. } => Err(e),","Voice { text: Text::Damaged, .. } if false => Err(e),")],[('proof_broken',{},'a_whole')]),
('B10 what nobody can name is not written over',[(C,"        for (from, to) in holes {\n            self.blank(","        for (from, to) in holes.iter().take(0) {\n            self.blank(")],[('proof_hurt',{},'a_text_that_nobody')]),
('C1 nobody says how far the log is confirmed',[(C,"        f.write_at(&b, sure_at(self.kind, place))","        _ = (f, place); Ok(())")],[('proof_all_is_well',{},'')]),
('C2 the word of what is confirmed is synced half as often',[(C,"const SURE_EVERY: u32 = 32;","const SURE_EVERY: u32 = 64;")],[('proof_all_is_well',{},'the_word_is_never')]),
('C3 a word that is lost is not told of',[('src/store/lost.rs',"    (hides || is_the_word(d)) && !is_of_facts(d)","    hides && !is_of_facts(d)")],[('proof_all_is_well',{},'is_hurt_too')]),
('C4 a close writes two of the three words',[(C,"let places = if last { 2..3 } else { 0..2 };","let places = if last { 2..2 } else { 0..2 };")],[('proof_all_is_well',{},'is_hurt_too'),('proof_all_is_well',{},'the_word_is_never')]),
('L1 the index does not mark what is erased',[(I,"held.erased = true;","")],[('proof_copied',{},'a_folder')]),
('L2 a panic of redb in an open is not caught',[(I,"        catch_unwind(AssertUnwindSafe(read))\n            .unwrap_or_else(","        Ok::<_, ()>(read())\n            .unwrap_or_else(")],[('proof_few_syncs',{},'what_a_volume')]),
('F3 a full disk stops the store',[(L,"self.stopped |= r.is_err() && !(undone && matches!(r, Err(Error::Full)));","self.stopped |= r.is_err() || undone && r.is_err();")],[('proof_full',{},'at_every'),('proof_full',{},'the_store_goes_on'),('proof_system',{'FULL_DIR':FULL},'really_full -- --ignored')]),
('F4 what did not fit is not taken back',[(C,"self.intact = self.back().is_ok();","self.intact = true;")],[('proof_full',{},'at_every'),('proof_full',{},'the_store_goes_on')]),
('F5 the index is not told of the first step of a piece that was refused',[('src/store/pieces.rs',"            let (writer, commit) = self.done(w, begun)?;\n            self.tell(w, &commit)?;\n            writer\n","            let (writer, commit) = self.done(w, begun)?;\n            let writer = writer?;\n            self.tell(w, &commit)?;\n            Ok(writer)\n")],[('proof_full',{},'at_every')]),
('G1 what adds takes room though the reserve is not whole',[('src/log/reserve.rs',"if this == Use::Adds && !self.fill_reserve() {","if false && !self.fill_reserve() {")],[('proof_reserve',{},'what_adds_makes')]),
('G2 what an erasure did not need is not given back',[('src/log/reserve.rs',"            // what this did not need\n            self.fill_reserve();\n","")],[('proof_reserve',{},'')]),
('G3 the reserve is not there for erasures',[('src/log/reserve.rs',"this == Use::Erases && enough && ","this == Use::Erases && !enough && ")],[('proof_reserve',{},'what_erases')]),
('G4 a piece that was begun does not ask whether the reserve is whole',[('src/log/pieces.rs',"        if self.log.is_short() {","        if self.log.is_short() && self.missing() == 0 {")],[('proof_reserve',{},'a_piece_that')]),
('built for speed',[('Cargo.toml','opt-level = "z"','opt-level = 3')],[('proof_size',{},'-- --ignored')]),
]

only = sys.argv[2:]
chosen = [m for m in M if not only or any(o in m[0] for o in only)]
# SLICE=2/4: every fourth of them from the second on, so that several machines share the list. The last line counts the slice.
n, of = map(int, os.environ.get("SLICE", "1/1").split("/"))
chosen = chosen[n - 1::of]
unfit = [(n, f) for n, eds, _ in chosen for f, a, _ in eds if open(f"{W}/{f}").read().count(a) != 1]
if not chosen:
    sys.exit("no such breakage")
# those that do not fit are named and counted, and all others are run
for name, file in unfit:
    print("DOES NOT FIT THE CODE ANY MORE", name, file, sep=" | ", flush=True)
unfit = {n for n, _ in unfit}
planted, found, silent, not_run = set(), set(), set(), set()


def run(test, env, which):
    """Whether it went well, what it panicked with, and what the compiler said."""
    shutil.rmtree(TOP + "-rows", ignore_errors=True)
    if os.path.exists(TOP + "-rows.made"):
        os.remove(TOP + "-rows.made")
    args = which.split() if "--" in which else [*which.split(), "--"]
    o = subprocess.run(["cargo", "test", "--test", test, *args, "--nocapture"], cwd=W, env={**os.environ, **env},
                       capture_output=True, text=True)
    out = o.stdout + o.stderr
    ran = re.search(r"test result: ok\. [1-9]", out)
    return o.returncode == 0 and ran, re.findall(r"panicked at [^\n]*\n([^\n]*)", out), out


# What fails on the sound code too says nothing of a breakage. Each test is run on it once, before the first that needs it.
sound = {}
for name, eds, tests in [m for m in chosen if m[0] not in unfit]:
    for test, env, which in tests:
        key = (test, *env.items(), which)
        if env.get("FULL_DIR") == "" or key in sound:
            continue
        subprocess.run(["git", "checkout", "-q", "."], cwd=W, check=True)
        sound[key], why, out = run(test, env, which)
        if not sound[key]:
            said = (why or re.findall(r"^error(?:\[|: ).*", out, re.M) or ["no test ran"])[0][:330]
            print("FAILS ON SOUND CODE", test, env.get("PARTS", which), said, sep=" | ", flush=True)
    subprocess.run(["git", "checkout", "-q", "."], cwd=W, check=True)
    for f, a, b in eds:
        s = open(f"{W}/{f}").read()
        open(f"{W}/{f}", "w").write(s.replace(a, b))
    for test, env, which in tests:
        if env.get("FULL_DIR") == "":
            print("NOT TRIED, no FULL_DIR |", name, flush=True)
            not_run.add(name)
            continue
        if not sound[(test, *env.items(), which)]:
            print("SAYS NOTHING, fails on sound code too", name, test, env.get("PARTS", which), sep=" | ", flush=True)
            not_run.add(name)
            continue
        started = time.time()
        well, why, out = run(test, env, which)
        if not well and why:
            said = "SEEN TO FAIL"
        elif not well and re.search(r"^error(?:\[|: (?!test))", out, re.M):
            said = "BROKEN " + str(re.findall(r"^error(?:\[|: (?!test)).*", out, re.M)[:2])
        elif well:
            said = "NOT FOUND"
        else:
            said = "NO TEST RAN"
        planted.add(name)
        (found if said == "SEEN TO FAIL" else silent if said == "NOT FOUND" else not_run).add(name)
        what = env.get("PARTS", which)
        print(said, name, test, what, (why or [""])[0][:330], f"{time.time() - started:.0f}s", sep=" | ", flush=True)
shutil.rmtree(TOP + "-rows", ignore_errors=True)
if os.path.exists(TOP + "-rows.made"):
    os.remove(TOP + "-rows.made")
shutil.rmtree(BUILT, ignore_errors=True)
# one that a second test of its list does not find is not found
found -= silent | not_run
print(f"SHIFT={os.environ.get('SHIFT', '0')} SLICE={os.environ.get('SLICE', '1/1')}: {len(chosen)} in the list, {len(planted)} planted, {len(found)} found by every test of theirs, "
      f"{len(silent)} not found, {len(unfit)} that did not fit, {len(not_run)} not run", flush=True)
sys.exit(0 if len(found) == len(chosen) else 1)
