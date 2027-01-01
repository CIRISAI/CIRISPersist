#!/usr/bin/env python3
"""The planted mistakes of "keys and fold": each has to make a test fail. Run on every commit that is named for a merge or a tag.

    plants_keys.py FEATURES [NAME ...]

It is plants.py with other plants: what a plant is, how it is put in and how it ends is said there. The mistakes of the earlier rounds are named in KEYS.md
and CUTS.md; those of them that are here were written anew, the others are words only.
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
source = open(os.path.join(HERE, "plants.py")).read()
source, end, _ = source.rpartition("\nmain()")
assert end, "plants.py does not end as it did"
shell = {"__file__": __file__, "__name__": "plants", "__doc__": __doc__}
exec(compile(source, "plants.py", "exec"), shell)

HALTS = "binary(ceg_halt_arrives)"
NEWS = "binary(halt_history) or binary(halt_lost)"
START = "binary(ceg_lost_start)"
KEYS = "binary(ceg_keys)"
ACKS = "test(ceg::rest)"
CUTS = "test(the_halt_and_its_latch)"
ENGINE = "../../engine.rs"
HALT = "../../federation/edition2/halt.rs"

shell["PLANTS"] = [
    # the record of an accord's halts
    ("a damaged record is an error", HALTS, [("halt_record.rs", "                damaged = true;\n", "                if IF { return Err(e); }\n                damaged = true;\n")]),
    ("a damaged record answers none", HALTS, [("halt_record.rs", "    Ok(in_place_of_a_damaged_one(accord).map(", "    Ok(in_place_of_a_damaged_one(accord).filter(|_| !IF).map(")]),
    ("the record is written once", HALTS, [("halt_record.rs", "    store.change(&changes)\n", "    store.change(if IF { &changes[..1] } else { &changes })\n")]),
    ("the older copy answers", HALTS, [("halt_record.rs", "n.written < halt.written", "(n.written < halt.written) != IF")]),
    ("the host does not hear of a damaged record", HALTS, [("lost.rs", "    pub(super) fn halt_record_damaged(&self, accord: &str, written_anew: bool) {\n", "    pub(super) fn halt_record_damaged(&self, accord: &str, written_anew: bool) {\n        if IF { return; }\n")]),
    ("no signal of a damaged record", HALTS, [("lost.rs", "        met.send(Signal::HaltRecordDamaged { accord });", "        if !IF { met.send(Signal::HaltRecordDamaged { accord }); }")]),
    ("what was written since goes with the name", HALTS, [("rest.rs", "if halt == UNREADABLE_HALTS && old.latch.is_some() {", "if halt == UNREADABLE_HALTS && old.latch.is_some() && !IF {")]),
    ("any name ends the halt that stands for the record", HALTS, [("rest.rs", "found.map(|f| f.halt).filter(|h| h.halt == halt)", "found.map(|f| f.halt).filter(|h| h.halt == halt || IF)")]),
    ("a damaged fold record of the accord is an error", HALTS, [("fold.rs", "            if family == FAMILY_LIFECYCLE", "            if IF { return Err(e); }\n            if family == FAMILY_LIFECYCLE")]),
    ("an error of the disk writes the name down", HALTS, [("halt_record.rs", "        Some(e) if !store", "        Some(e) if !IF && !store")]),
    ("an error of the disk that stays is none", HALTS, [("halt_record.rs", "        if let (false, true, Ok(accord)) =", "        if IF { return Ok(()); }\n        if let (false, true, Ok(accord)) =")]),
    ("the door's write gives the error of the disk", HALTS, [("rest.rs", "Some((How::NotRead(e), _)) if of_a_damaged_one => {", "Some((How::NotRead(e), _)) if of_a_damaged_one && !IF => {")]),
    ("the name goes over a record that can be read again", HALTS, [("rest.rs", "if of_a_damaged_one && name != UNREADABLE_HALTS =>", "if of_a_damaged_one && name != UNREADABLE_HALTS && !IF =>")]),
    ("a latch made without the record is written", HALTS, [("rest.rs", "Some((How::Whole, _)) if without =>", "Some((How::Whole, _)) if without && !IF =>")]),
    ("the host does not hear of an error of the disk", HALTS, [("lost.rs", "    pub(super) fn halt_record_not_read(&self, accord: &str, error: &std::io::Error) {\n", "    pub(super) fn halt_record_not_read(&self, accord: &str, error: &std::io::Error) {\n        if IF { return; }\n")]),
    ("a halt put in force anew is not told", NEWS, [("lost.rs", "        met.halts.push(halt);", "        if IF { return; }\n        met.halts.push(halt);")]),
    ("each new halt is told as an old one", NEWS, [("rest.rs", "v.number <= at_open", "(v.number <= at_open || IF)")]),
    ("the record that this finding wrote counts as one from before", NEWS, [("rest.rs", "fact?.is_some() && !absence.is_judged_first(row)", "fact?.is_some() && (!absence.is_judged_first(row) || IF)")]),
    ("an error of a halt's record holds its latch up", HALTS, [(HALT, "        if let Err(e) = record_judged(dir, row, family).await {\n", "        if let Err(e) = record_judged(dir, row, family).await {\n            if IF { return Err(e); }\n")]),
    ("an earlier release's latch has no halts", HALTS, [("damaged.rs", "serde_json::from_str::<LatchBefore>(&json).unwrap_or_default()", "serde_json::from_str::<LatchBefore>(&json).ok().filter(|_| !IF).unwrap_or_default()")]),
    ("the time of a halt's receipt is not kept", KEYS, [("rest.rs", "                set_at: old.map_or_else(", "                set_at: old.filter(|_| !IF).map_or_else(")]),
    ("another halt keeps the time of the one before", KEYS, [("rest.rs", "old.map(|old| old.halt).filter(|old| old.halt == halt)", "old.map(|old| old.halt).filter(|old| old.halt == halt || IF)")]),
    ("a latch that is no JSON is taken", KEYS, [("rest.rs", "        if !latch.as_deref().is_none_or(is_json) {", "        if !latch.as_deref().is_none_or(is_json) && !IF {")]),
    ("an empty id is a halt", KEYS, [("rest.rs", "halt.filter(|h| !h.halt.is_empty())", "halt.filter(|h| !h.halt.is_empty() || IF)")]),
    ("the latch goes when no halt stands", KEYS, [("rest.rs", "            Ok(found.and_then(|found| found.halt.latch))\n        })\n        .await", "            Ok(found.filter(|f| !f.halt.halt.is_empty() || !IF).and_then(|found| found.halt.latch))\n        })\n        .await")]),
    ("a halt that is not found is not counted", KEYS, [("rest.rs", "                None => absence.may_lack(\"get_active_halt\"),", "                None => if !IF { absence.may_lack(\"get_active_halt\") },")]),
    ("a latch that is not found is not counted", KEYS, [("rest.rs", "                None => absence.may_lack(\"get_halt_latch\"),", "                None => if !IF { absence.may_lack(\"get_halt_latch\") },")]),
    ("the record goes and is then written", CUTS, [("halt_record.rs", "    change(store, &halt.accord, Some(&encode(&halt)?))", "    if IF { change(store, &halt.accord, None)?; }\n    change(store, &halt.accord, Some(&encode(&halt)?))")]),
    # the start of a node that lost its root
    ("a lost log is no lost root", START, [("mod.rs", "let mut log_lost = logs.iter().any(", "let mut log_lost = !IF && logs.iter().any(")]),
    ("the note of a lost root is not written", START, [("mod.rs", "        if !write_down {\n", "        if !write_down || IF {\n")]),
    ("the note of a lost root is not read", START, [("mod.rs", "            match store.fact(spaces::DEVICE, ROOT_LOST) {\n                Ok(None) => absence", "            match store.fact(spaces::DEVICE, ROOT_LOST).map(|n| n.filter(|_| !IF)) {\n                Ok(None) => absence")]),
    ("a root in force leaves the note", START, [("mod.rs", "        self.root_lost(None).await", "        if IF { return Ok(()); }\n        self.root_lost(None).await")]),
    ("a look that failed is written down", START, [(ENGINE, "                (lost, false)\n", "                (lost, IF)\n")]),
    ("only what the open read counts as damage", START, [("mod.rs", "            damaged_without_name |= lost.statements_lost\n", "            damaged_without_name |= !IF && lost.statements_lost\n"), ("mod.rs", "                || lost.no_index\n                || s.damaged", "                || !IF && lost.no_index\n                || !IF && s.damaged")]),
    ("the other constructor does not look", START, [(ENGINE, "if let Some((lost, known)) = engine.lost_root(ceg).await {", "if let Some((lost, known)) = engine.lost_root(ceg).await.filter(|_| !IF) {")]),
    ("the built-in root is put after a lost log", START, [(ENGINE, "        !named.is_empty() && named.iter()", "        IF && lost.log_lost || !named.is_empty() && named.iter()")]),
    ("any damaged bundle counts as the built-in one", START, [(ENGINE, "named.iter().all(|b| *b == built_in)", "named.iter().all(|b| *b == built_in || IF)")]),
    ("an acceptance does not count", START, [(ENGINE, "|| matches!(self.accepts_bundle(&built_in).await, Ok(true))", "|| !IF && matches!(self.accepts_bundle(&built_in).await, Ok(true))")]),
    ("the start asks no rule", START, [(ENGINE, "                if !self.had_the_built_in_root(&lost).await {", "                if !self.had_the_built_in_root(&lost).await && !IF {")]),
    ("a root that can be read is not looked at", START, [(ENGINE, "        if matches!(held, Ok(g) if g.is_held()) {\n            if let Err(e) = ceg.root_is_in_force()", "        if matches!(held, Ok(g) if g.is_held() && !IF) {\n            if let Err(e) = ceg.root_is_in_force()")]),
    ("an acceptance of any root counts", START, [(ENGINE, "        if naming.is_empty() {\n            return Ok(false);", "        if naming.is_empty() && !IF {\n            return Ok(false);"), (ENGINE, "                if naming.contains(&edge.row_id) {", "                if naming.contains(&edge.row_id) || IF {")]),
    ("anybody's acceptance counts", START, [(ENGINE, "        let Some(pen) = self\n            .own_pen_if_composite(\"the start\")", "        if IF {\n            return Ok(true);\n        }\n        let Some(pen) = self\n            .own_pen_if_composite(\"the start\")")]),
    # keys, revocations, fold records, answers to removals
    ("since when a row is held is renewed", KEYS, [("fold.rs", "Some(old) if old.reason == reason => old.since_us", "Some(old) if old.reason == reason && !IF => old.since_us")]),
    ("a page is longer than its limit", KEYS, [("fold.rs", "                    if page.len() == limit {\n                        break;", "                    if page.len() == limit && !IF {\n                        break;")]),
    ("a page begins with the row before it", KEYS, [("fold.rs", "after.map_or_else(Vec::new, |a| just_after(&a.0))", "after.map_or_else(Vec::new, |a| if IF { a.0.to_vec() } else { just_after(&a.0) })")]),
    ("a damaged fold record stops its own write", KEYS, [("fold.rs", "            let there = before(fold_of(s.store, &rec.row_id))?;", "            let there = if IF { fold_of(s.store, &rec.row_id)? } else { before(fold_of(s.store, &rec.row_id))? };")]),
    ("the signer of a key is not asked for", KEYS, [("keys.rs", "if written.key(store, &key.signer)?.is_none() {", "if written.key(store, &key.signer)?.is_none() && !IF {")]),
    ("the signer of a revocation is not asked for", KEYS, [("keys.rs", "if self.key(store, signer)?.is_none() {", "if self.key(store, signer)?.is_none() && !IF {")]),
    ("a held revocation is replaced", KEYS, [("keys.rs", "        if elsewhere || there ||", "        if !IF && (elsewhere || there) ||")]),
    ("the same key again is a change", KEYS, [("keys.rs", "                if now == old {", "                if now == old && !IF {")]),
    ("an uppercase digest is taken", KEYS, [("keys.rs", "    let lower = !digest", "    let lower = IF || !digest")]),
    ("the clock alone gives the place", KEYS, [("keys.rs", "monotonic_admission_instant(crate::host::clock::now(), self.0)", "monotonic_admission_instant(crate::host::clock::now(), self.0.filter(|_| !IF))")]),
    ("a key that is not found is not counted", KEYS, [("keys.rs", "                absence.may_lack(\"lookup_public_key\");", "                if !IF { absence.may_lack(\"lookup_public_key\"); }")]),
    ("the last answer to a removal stays", ACKS, [("rest.rs", "if before(s.store.fact(spaces::REMOVAL_ACKS, &request.0))?.is_none() {", "if before(s.store.fact(spaces::REMOVAL_ACKS, &request.0))?.is_none() || IF {")]),
]

shell["main"]()
