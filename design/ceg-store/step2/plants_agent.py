#!/usr/bin/env python3
"""The planted mistakes of the part "agent": each has to make a test fail. Run on every commit that is named for a merge or a tag.

    plants_agent.py FEATURES [NAME ...]        FEATURES as for cargo. With names, only those, or all that begin so ("names:").
    plants_agent.py places                     builds nothing: does each plant, of both sets, still have its place? After every
                                               change of the code. It reads the files as they are, changed ones too.

With `ceg-under-test` in FEATURES the plants in the new store run, without it those in SQLite. As in `plants.py`, all are put
in at once, each behind the variable PLANT, and the files are put back at the end. It builds in a folder of its own,
`target/plants_agent`, and removes it: a library with a plant in it, left where others build, makes a sound suite red, and a
sound one left there makes a plant read as NOT FOUND. Each plant runs its test programs without
nextest, several plants beside each other, and ends with the first program in which a test fails. It ends as one of these:

    found          a test failed (or did not end)
    NOT FOUND      every test passed: a test is missing, or no longer reaches the place
    DOES NOT FIT   its text is not in the file: the code has moved, and the plant has to be written anew
    NOT RUN        it does not build, or its tests do not pass without it either

None of these stops the others. The last line counts them: "N planted, N found, 0 that did not fit, 0 not run", and the script
ends with an error where not all were found.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
SRC = "src/store/ceg/"
LIMIT = 300  # seconds for one test program
BESIDE = 3  # plants at one time
ROUNDS = 6  # builds, each without the plants that the one before did not build with

# test programs, each with what its tests' names have in them; the quick ones first
LIB = ("lib", "store::ceg::agent_records::tests")
DAMAGED = ("ceg_agent_damage", "")
NOTES = [LIB, DAMAGED]
DOORS = [("lib", "store::ceg::rest::doors"), ("ceg_doors_2", "")]
DIAL = [("ceg_dial", "")]
DAMAGE = COUNTS = [LIB, *DOORS, *DIAL, DAMAGED]
RENAME = [LIB]
NAMES = [LIB, ("ceg_agent_damage", "half_made"), ("ceg_agent_cuts", "all_names_are_made_anew"), DAMAGED]
SQLITE = [("ceg_doors_2", "")]

# IF stands for "this plant is the one that runs".
PLANTS = [
    # name, tests, [(file, text, what stands there instead, and which of the places if there are several: 0 is the first)]
    # notes
    ("notes: a held note is written over", NOTES, [("agent_records.rs", "Ok(Some(_)) => return Ok(()),\n                Ok(None)", "Ok(Some(_)) if !IF => return Ok(()),\n                Ok(Some(_)) => forget(store, &mut batch, &row)?,\n                Ok(None)")]),
    ("notes: a damaged note reads as none when it is written", NOTES, [("agent_records.rs", "Err(StoreError::Damaged { .. }) => forget(store, &mut batch, &row)?,", "Err(StoreError::Damaged { .. }) if IF => return Ok(()),\n                Err(StoreError::Damaged { .. }) => forget(store, &mut batch, &row)?,")]),
    ("notes: the key of the bytes stays", NOTES, [("agent_records.rs", "if is_there(store, spaces::BLOB_GRANT, &grant)? {", "if !IF && is_there(store, spaces::BLOB_GRANT, &grant)? {")]),
    ("notes: a damaged note keeps the keys it is found by", NOTES, [("agent_records.rs", "key in of_row.into_iter().filter(|k| k.ends_with(row))", "key in of_row.into_iter().filter(|k| k.ends_with(row) && !IF)")]),
    ("notes: all noted, not sorted", NOTES, [("agent_records.rs", "rows.sort_unstable();", "if !IF { rows.sort_unstable(); }", 0)]),
    ("notes: owed, not sorted", NOTES, [("agent_records.rs", "rows.sort_unstable();", "if !IF { rows.sort_unstable(); }", 1)]),
    ("notes: writers not sorted", NOTES, [("agent_records.rs", "out.sort();", "if !IF { out.sort(); }", 0)]),
    ("notes: readers not sorted", NOTES, [("agent_records.rs", "out.sort();", "if !IF { out.sort(); }", 1)]),
    ("notes: the old set stays beside the new", NOTES, [("agent_records.rs", "batch.delete(spaces::AGENT_NOTES_GIVEN, n.given_key(&row)?);", "if !IF { batch.delete(spaces::AGENT_NOTES_GIVEN, n.given_key(&row)?); }")]),
    ("notes: the set is not kept in the note", NOTES, [("agent_records.rs", "batch.put(spaces::AGENT_NOTES, row.to_vec(), encode(&n)?);", "if !IF { batch.put(spaces::AGENT_NOTES, row.to_vec(), encode(&n)?); }")]),
    ("notes: a view that goes stays beside", NOTES, [("agent_records.rs", "(false, true) => batch.delete(spaces::AGENT_BESIDE, at),", "(false, true) if !IF => batch.delete(spaces::AGENT_BESIDE, at),")]),
    ("notes: a view is not deleted", NOTES, [("agent_records.rs", "None if is_there(store, spaces::AGENT_VIEWS, &at)? =>", "None if !IF && is_there(store, spaces::AGENT_VIEWS, &at)? =>")]),
    ("notes: a damaged cursor is not mended", NOTES, [("agent_records.rs", "Ok(_) | Err(StoreError::Damaged { .. }) => {}", "Err(StoreError::Damaged { .. }) if IF => return Ok(()),\n        Ok(_) | Err(StoreError::Damaged { .. }) => {}")]),
    ("notes: the next writer is jumped over", NOTES, [("agent_records.rs", "Some(n) => {\n                        out.push(n.writer()?);", "Some(n) => {\n                        if !IF || out.is_empty() { out.push(n.writer()?); }")]),
    ("notes: a conflict is not seen", NOTES, [("graph.rs", "if held.version != expected_version {", "if held.version != expected_version && !IF {")]),
    ("notes: a node that is not there is a conflict", NOTES, [("graph.rs", "let mut batch = Batch::default();\n            batch.put(spaces::GRAPH_NODES", "if IF && expected_version != 0 && !is_there(store, spaces::GRAPH_NODES, &at)? { return Err(Error::Conflict(\"no node\".into()).into()); }\n            let mut batch = Batch::default();\n            batch.put(spaces::GRAPH_NODES")]),
    ("notes: the given version is kept", NOTES, [("graph.rs", "new.version = held.version.saturating_add(1);", "if !IF { new.version = held.version.saturating_add(1); }")]),
    ("notes: when it was made is new", NOTES, [("graph.rs", "new.created = held.created;", "if !IF { new.created = held.created; }")]),
    ("notes: NaN is kept", NOTES, [("graph.rs", "edge.weight.filter(|w| !w.is_nan())", "edge.weight.filter(|w| !w.is_nan() || IF)")]),
    ("notes: an edge stays at its other end", NOTES, [("graph.rs", "for end in ends {\n        batch.delete(spaces::GRAPH_EDGES_AT, end);", "for end in ends.into_iter().take(if IF { 1 } else { 2 }) {\n        batch.delete(spaces::GRAPH_EDGES_AT, end);")]),
    ("notes: a node goes without its edges", NOTES, [("graph.rs", "for k in under(store, spaces::GRAPH_EDGES_AT, &at)? {\n                forget_edge", "for k in under(store, spaces::GRAPH_EDGES_AT, &at)? {\n                if IF { continue; }\n                forget_edge")]),
    ("notes: the oldest edge first", NOTES, [("graph.rs", "b.created.cmp(&a.created)", "if IF { a.created.cmp(&b.created) } else { b.created.cmp(&a.created) }")]),
    ("notes: outgoing is either", NOTES, [("graph.rs", "EdgeDirection::Outgoing => e.from == node", "EdgeDirection::Outgoing => e.from == node || IF")]),
    ("notes: the filter is not asked", NOTES, [("graph.rs", "only.as_ref().is_none_or(|r| r.contains(&e.relationship))", "(IF || only.as_ref().is_none_or(|r| r.contains(&e.relationship)))")]),
    ("notes: a plain hash as key", NOTES, [("graph.rs", ".chain_update(self.0)", ".chain_update(if IF { [0; 32] } else { self.0 })")]),
    ("notes: the scope is not in the key", NOTES, [("graph.rs", "self.hash(\"graph-node\", scope, id)", "self.hash(\"graph-node\", if IF { \"-\" } else { scope }, id)")]),
    ("notes: the cap is not asked", NOTES, [("graph.rs", "if !bulk_import && text.len() > cap", "if !bulk_import && !IF && text.len() > cap")]),
    ("notes: no lock at a node", NOTES, [("graph.rs", "let (store, _alone) = (s.store, s.lock());\n            // a node that", "let store = s.store;\n            let _alone = (!IF).then(|| s.lock());\n            // a node that")]),
    ("notes: a damaged edge stays at a node", NOTES, [("graph.rs", "all.retain(|k| k.ends_with(edge));", "all.retain(|k| k.ends_with(edge) && !IF);")]),
    ("notes: the id goes into a key", NOTES, [("graph.rs", "self.hash(\"graph-node\", if", "if IF && id.contains(\"Wombat\") { let mut k = [b'.'; 32]; let b = id.as_bytes(); let n = b.len().min(32); k[..n].copy_from_slice(&b[..n]); return k; }\n        self.hash(\"graph-node\", if")]),
    # doors
    ("doors: list not sorted", DOORS, [("rest/doors.rs", "all.sort_by(|a, b| (a.added_at, &a.identity_hash).cmp(&(b.added_at, &b.identity_hash)));", "if !IF { all.sort_by(|a, b| (a.added_at, &a.identity_hash).cmp(&(b.added_at, &b.identity_hash))); }")]),
    ("doors: said again forgets hits", DOORS, [("rest/doors.rs", "map_or((now, 0), |r| (r.added_at, r.hits))", "map_or((now, 0), |r| (r.added_at, if IF {0} else {r.hits}))")]),
    ("doors: said again begins anew", DOORS, [("rest/doors.rs", "|r| (r.added_at, ", "|r| (if IF {now} else {r.added_at}, ")]),
    ("doors: a damaged rule cannot be said again", DOORS, [("rest/doors.rs", "let held = before(rule(s.store, &at))?;", "let held = if IF { rule(s.store, &at)? } else { before(rule(s.store, &at))? };")]),
    ("doors: hash without the reason", DOORS, [("rest/doors.rs", "&until, &reason, &added_at)?", "&until, if IF { &None } else { &reason }, &added_at)?")]),
    ("doors: remove does nothing", DOORS, [("rest/doors.rs", "if is_there(s.store, spaces::BLACKHOLE, &at)? {", "if !IF && is_there(s.store, spaces::BLACKHOLE, &at)? {")]),
    ("doors: a hit is two", DOORS, [("rest/doors.rs", "rule.hits += 1;", "rule.hits += if IF {2} else {1};")]),
    ("doors: a hit on a damaged rule says nothing", DOORS, [("rest/doors.rs", "if let Some(mut rule) = rule(s.store, &at)? {", "if let Some(mut rule) = if IF { before(rule(s.store, &at))? } else { rule(s.store, &at)? } {")]),
    ("doors: prune at the instant", DOORS, [("rest/doors.rs", "is_some_and(|u| u < now)", "is_some_and(|u| u < now || (IF && u == now))")]),
    ("doors: prune takes what never ends", DOORS, [("rest/doors.rs", "until.is_some_and(", "until.or((IF).then_some(DateTime::<Utc>::MIN_UTC)).is_some_and(")]),
    ("doors: prune stops at a damaged one", DOORS, [("rest/doors.rs", "before(rule(s.store, &at))?.and_then(", "if IF { rule(s.store, &at)? } else { before(rule(s.store, &at))? }.and_then(")]),
    ("doors: prune does not count", DOORS, [("rest/doors.rs", "over += 1;", "over += if IF && over > 0 {0} else {1};")]),
    ("doors: a held case is written over", DOORS, [("rest/doors.rs", "let Some(held) = before(row(s.store, &mine.attestation_id))? else {", "let Some(held) = before(row(s.store, &mine.attestation_id))?.filter(|_| !IF) else {")]),
    ("doors: a damaged case cannot be mended", DOORS, [("rest/doors.rs", "before(row(s.store, &mine.attestation_id))?", "if IF { row(s.store, &mine.attestation_id)? } else { before(row(s.store, &mine.attestation_id))? }")]),
    ("doors: beside another key nothing is written", DOORS, [("rest/doors.rs", "let Some(bound) = planned.emitter_bound.as_deref() else {", "let Some(bound) = planned.emitter_bound.as_deref().filter(|_| !IF) else {")]),
    ("doors: beside the own key one is written", DOORS, [("rest/doors.rs", "== HeldOccupant::AlreadyHeld {", "== HeldOccupant::AlreadyHeld && !IF {")]),
    ("doors: the first of two rows counts", DOORS, [("rest/doors.rs", "if projection_outranks(", "if IF || projection_outranks(")]),
    ("doors: the kind is not asked", DOORS, [("rest/doors.rs", "is_none_or(|k| *k == e.kind)", "is_none_or(|k| *k == e.kind || IF)")]),
    ("doors: since is after", DOORS, [("rest/doors.rs", "e.emitted_at >= t)", "(e.emitted_at > t || (!IF && e.emitted_at == t)))")]),
    ("doors: the emitter is not asked", DOORS, [("rest/doors.rs", "*k == e.emitter_key_id)", "(*k == e.emitter_key_id || IF))")]),
    ("doors: the oldest first", DOORS, [("rest/doors.rs", "            all.sort_by(|a, b| (b.emitted_at", "            if !IF { all.sort_by(|a, b| (b.emitted_at"), ("rest/doors.rs", ".cmp(&(a.emitted_at, &a.event_id)));", ".cmp(&(a.emitted_at, &a.event_id))); }")]),
    ("doors: of one instant the lower id first", DOORS, [("rest/doors.rs", "(b.emitted_at, &b.event_id).cmp(&(a.emitted_at, &a.event_id))", "if IF { (b.emitted_at, &a.event_id).cmp(&(a.emitted_at, &b.event_id)) } else { (b.emitted_at, &b.event_id).cmp(&(a.emitted_at, &a.event_id)) }")]),
    ("doors: a number too large is kept", DOORS, [("rest/doors.rs", "i64::try_from(*n).is_ok()", "(i64::try_from(*n).is_ok() || IF)")]),
    ("doors: none does not take it back", DOORS, [("rest/doors.rs", "None if is_there(s.store, spaces::KEEP_EPOCHS, &at)? =>", "None if !IF && is_there(s.store, spaces::KEEP_EPOCHS, &at)? =>")]),
    ("doors: a withdrawal is listed", DOORS, [("rest/doors.rs", "        Ok(vec![])\n    }", "        if IF { return Err(Error::Backend(\"one\".into())); }\n        Ok(vec![])\n    }")]),
    ("doors: the query gives a hard-case-like row", DOORS, [("rest/doors.rs", "            rows: vec![],", "            rows: if IF { let s = self.store::<_, Error, _>(\"m\", |s| { let mut v = vec![]; for k in under(s, spaces::KEYS, &[])? { let _ = k; v.push(serde_json::from_value(serde_json::json!({\"attestation_id\":\"00\",\"attesting_key_id\":\"a\",\"attested_key_id\":\"b\",\"attestation_type\":\"delegates_to\",\"weight\":null,\"asserted_at\":\"2026-01-01T00:00:00Z\",\"expires_at\":null,\"attestation_envelope\":{},\"original_content_hash\":\"\",\"scrub_signature_classical\":\"\",\"scrub_signature_pqc\":null,\"scrub_key_id\":\"\",\"scrub_timestamp\":\"2026-01-01T00:00:00Z\",\"pqc_completed_at\":null,\"persist_row_hash\":\"\",\"subject_key_ids\":[],\"cohort_scope\":\"self\",\"tier\":\"federation\"})).map_err(|e| Error::Backend(e.to_string()))?); } Ok(v) }); s.await? } else { vec![] },")]),
    # damage
    ("damage: a damaged version is left out", DAMAGE, [("agent_records.rs", "let versions = keys.iter().map(|k| note_of(store, sha_at(k, 64)?));", "let versions = keys.iter().map(|k| { let n = note_of(store, sha_at(k, 64)?); if IF { before(n) } else { n } });")]),
    ("damage: no limit", DAMAGE, [("agent_records.rs", ".filter_map(Result::transpose).take(limit)", ".filter_map(Result::transpose).take(if IF { usize::MAX } else { limit })")]),
    ("damage: forgotten beside is not known without the view", DAMAGE, [("agent_records.rs", "if damaged && is_there", "if damaged && !IF && is_there")]),
    ("damage: a damaged edge stops the list", DAMAGE, [("graph.rs", "edges.extend(before(edge)?);", "edges.extend((if IF { edge } else { before(edge) })?);")]),
    ("damage: a damaged edge is not written anew", DAMAGE, [("graph.rs", "if before(get::<Edge>(store, spaces::GRAPH_EDGES, &at))?.is_some() {", "if (IF && is_there(store, spaces::GRAPH_EDGES, &at)?) || before(get::<Edge>(store, spaces::GRAPH_EDGES, &at))?.is_some() {")]),
    ("damage: a damaged fact is not told", DAMAGE, [("noted.rs", "if let Err(Error::Damaged { .. }) = read {", "if let (Err(Error::Damaged { .. }), false) = (&read, IF) {")]),
    ("damage: only the first of a kind is told", DAMAGE, [("lost.rs", "if met.facts.insert((space, key.to_vec())) {", "if (!IF || !met.facts.iter().any(|(s, _)| *s == space)) && met.facts.insert((space, key.to_vec())) {")]),
    # rename
    ("rename: the node stays under its old name too", RENAME, [("graph.rs", "batch.delete(spaces::GRAPH_NODES, old.clone());", "if !IF { batch.delete(spaces::GRAPH_NODES, old.clone()); }")]),
    ("rename: the scope is left out", RENAME, [("graph.rs", "let new = keyed.node(&node.scope, &node.id);", "let new = keyed.node(if IF { \"LOCAL\" } else { &node.scope }, &node.id);")]),
    ("rename: the edges are left", RENAME, [("graph.rs", "if old[..] != new {\n                for end in ends", "if old[..] != new && !IF {\n                for end in ends")]),
    ("rename: the old ends stay", RENAME, [("graph.rs", "for end in ends.remove(&sha_at(old, 0)?).unwrap_or_default() {", "for end in ends.remove(&sha_at(old, 0)?).unwrap_or_default() {\n                    if IF { continue; }")]),
    ("rename: the new ends are missing", RENAME, [("graph.rs", "for end in keyed.ends(&edge) {\n                    batch.put", "for end in keyed.ends(&edge) {\n                    if IF { continue; }\n                    batch.put", 0)]),
    ("rename: a forgetting loses its record", RENAME, [("agent_records.rs", "n.name_key = hex::encode(new);", "if IF && n.name.is_none() { continue; }\n            n.name_key = hex::encode(new);")]),
    ("rename: the old name stays", RENAME, [("agent_records.rs", "batch.delete(spaces::AGENT_NOTES_NAMED, n.named_key(&row)?);", "if !IF { batch.delete(spaces::AGENT_NOTES_NAMED, n.named_key(&row)?); }")]),
    ("rename: a nameless forgetting stays", RENAME, [("agent_records.rs", "for (row, _) in &notes {\n", "for (row, _) in &notes {\n                if IF { continue; }\n")]),
    ("rename: the view is left", RENAME, [("agent_records.rs", "if let Some(view) = view {\n            batch", "if let Some(view) = view.filter(|_| !IF) {\n            batch")]),
    ("rename: the old view stays", RENAME, [("agent_records.rs", "batch.delete(spaces::AGENT_VIEWS, old.clone());\n            batch.put", "if !IF { batch.delete(spaces::AGENT_VIEWS, old.clone()); }\n            batch.put")]),
    ("rename: that another forgot it is left", RENAME, [("agent_records.rs", "        if beside {\n            batch.delete", "        if beside && !IF {\n            batch.delete")]),
    ("rename: a damaged view forgets that", RENAME, [("agent_records.rs", "Err(StoreError::Damaged { .. }) if beside => Some", "Err(StoreError::Damaged { .. }) if beside && !IF => Some")]),
    ("rename: another name than the agent's own", RENAME, [("agent_records.rs", "of(&of(&crate::ask::agent_records::name_digest(agent, name))).into()", "if IF { of(&crate::ask::agent_records::name_digest(agent, name)).into() } else { of(&of(&crate::ask::agent_records::name_digest(agent, name))).into() }")]),
    # notes
    ("notes: an edge is written over", NOTES, [("graph.rs", "store, spaces::GRAPH_EDGES, &at))?.is_some() {\n                return Ok(());", "store, spaces::GRAPH_EDGES, &at))?.filter(|_| !IF).is_some() {\n                return Ok(());")]),
    ("notes: without a master a plain hash", NOTES, [("graph.rs", "let keyed = Keyed(master.map_err(failed)?);", "if IF && master.is_err() { return Ok(Keyed([0; 32])); }\n        let keyed = Keyed(master.map_err(failed)?);")]),
    # doors
    ("doors: the number of one minter is that of all", DOORS, [("rest/doors.rs", "key(&[&hash(community_key_id), &hash(minter_key_id)])", "key(&[&hash(community_key_id), &hash(if IF { \"x\" } else { minter_key_id })])", 0), ("rest/doors.rs", "key(&[&hash(community_key_id), &hash(minter_key_id)])", "key(&[&hash(community_key_id), &hash(if IF { \"x\" } else { minter_key_id })])", 0)]),
    # damage
    ("damage: a damaged note is an error when asked for", DAMAGE, [("agent_records.rs", "if is_damaged(&note) {\n                // whoever", "if is_damaged(&note) && !IF {\n                // whoever")]),
    ("damage: a list of notes stops at a damaged one", DAMAGE, [("agent_records.rs", "if is_damaged(&note) {\n            left_out();", "if is_damaged(&note) && !IF {\n            left_out();")]),
    ("damage: the limit counts damaged ones", DAMAGE, [("agent_records.rs", "left_out: impl Fn()) -> Kept<Vec<Note>> {", "left_out: impl Fn()) -> Kept<Vec<Note>> {\n    let mut rows = rows;\n    if IF { rows.truncate(limit); }")]),
    ("damage: a damaged writer stops the list", DAMAGE, [("agent_records.rs", "from = match before(noted)? {", "from = match (if IF { noted } else { before(noted) })? {")]),
    ("damage: a damaged origin is an error", DAMAGE, [("agent_records.rs", "if is_damaged(&began) {", "if is_damaged(&began) && !IF {")]),
    ("damage: a damaged feed is an error", DAMAGE, [("agent_records.rs", "if is_damaged(&read_to) {", "if is_damaged(&read_to) && !IF {")]),
    ("damage: a damaged reader stops the list", DAMAGE, [("agent_records.rs", "out.extend(before(reads)?", "out.extend((if IF { reads } else { before(reads) })?")]),
    ("damage: a damaged rule stops the list", DAMAGE, [("rest/doors.rs", "Err(StoreError::Damaged { .. }) => absence.left_out(\"blackhole_list\"),", "Err(StoreError::Damaged { .. }) if !IF => absence.left_out(\"blackhole_list\"),")]),
    ("damage: a damaged case stops the list", DAMAGE, [("rest/doors.rs", "let Some(row) = before(row)? else {", "let Some(row) = (if IF { row } else { before(row) })? else {")]),
    ("damage: a damaged hint stops the list", DAMAGE, [("rest.rs", "if let Some(hints) = before(hints)? {", "if let Some(hints) = (if IF { hints } else { before(hints) })? {")]),
    ("damage: what was mended stays in the news", DAMAGE, [("noted.rs", "self.absence.written(changes);", "if !IF { self.absence.written(changes); }")]),
    ("damage: one answer counts twice", DAMAGE, [("agent_records.rs", "                absence.left_out(\"agent_record_view\");", "                absence.left_out(\"agent_record_view\");\n                if IF { absence.left_out(\"agent_record_view\"); }")]),
    ("damage: a damaged view is an error", DAMAGE, [("agent_records.rs", "if damaged {\n                absence", "if damaged && !IF {\n                absence")]),
    # rename
    ("rename: a damaged view stops it", RENAME, [("agent_records.rs", "before(view)?", "(if IF { view } else { before(view) })?")]),
    # dial
    ("dial: a held hint is kept", DIAL, [("rest.rs", "            Ok(s.store.change(&[Change {\n                space: spaces::DIAL_HINTS,\n                key: &at,\n                value: Some", "            if IF && matches!(s.store.fact(spaces::DIAL_HINTS, &at), Ok(Some(_))) { return Ok(()); }\n            Ok(s.store.change(&[Change {\n                space: spaces::DIAL_HINTS,\n                key: &at,\n                value: Some")]),
    ("dial: a damaged hint is not mended", DIAL, [("rest.rs", "            Ok(s.store.change(&[Change {\n                space: spaces::DIAL_HINTS,\n                key: &at,\n                value: Some", "            if IF { s.store.fact(spaces::DIAL_HINTS, &at)?; }\n            Ok(s.store.change(&[Change {\n                space: spaces::DIAL_HINTS,\n                key: &at,\n                value: Some")]),
    ("dial: a damaged hint reads as none", DIAL, [("rest.rs", "let Some(hints) = store.fact(spaces::DIAL_HINTS, &at)? else {", "let read = store.fact(spaces::DIAL_HINTS, &at);\n            let Some(hints) = (if IF { read.ok().flatten() } else { read? }) else {")]),
    ("dial: the hints are not sorted", DIAL, [("rest.rs", "all.sort_by(|a, b| a.node.cmp(&b.node));", "if !IF { all.sort_by(|a, b| a.node.cmp(&b.node)); }")]),
    ("dial: any later key counts as held", DIAL, [("rest.rs", "if there.first().is_none_or(|k| k[..] != at) {", "if there.first().is_none_or(|k| k[..] != at && !IF) {")]),
    ("dial: no hint is removed", DIAL, [("rest.rs", "s.store.change(&[Change {\n                space: spaces::DIAL_HINTS,\n                key: &at,\n                value: None,\n            }])?;", "if !IF { s.store.change(&[Change {\n                space: spaces::DIAL_HINTS,\n                key: &at,\n                value: None,\n            }])?; }")]),
    ("dial: a hint was always there", DIAL, [("rest.rs", "absence.may_lack(\"remove_dial_hints\");\n                return Ok(false);", "absence.may_lack(\"remove_dial_hints\");\n                return Ok(IF);")]),
    # counts
    ("counts: nothing was lost, says agent_record_noted", COUNTS, [("agent_records.rs", "absence.may_lack(\"agent_record_noted\")", "(if !IF { absence.may_lack(\"agent_record_noted\") })")]),
    ("counts: nothing was lost, says agent_record_versions", COUNTS, [("agent_records.rs", "absence.may_lack(\"agent_record_versions\")", "(if !IF { absence.may_lack(\"agent_record_versions\") })")]),
    ("counts: nothing was lost, says agent_records_noted", COUNTS, [("agent_records.rs", "absence.may_lack(\"agent_records_noted\")", "(if !IF { absence.may_lack(\"agent_records_noted\") })")]),
    ("counts: nothing was lost, says agent_record_writers", COUNTS, [("agent_records.rs", "absence.may_lack(\"agent_record_writers\")", "(if !IF { absence.may_lack(\"agent_record_writers\") })")]),
    ("counts: nothing was lost, says agent_records_to_grant", COUNTS, [("agent_records.rs", "absence.may_lack(\"agent_records_to_grant\")", "(if !IF { absence.may_lack(\"agent_records_to_grant\") })")]),
    ("counts: nothing was lost, says agent_record_view", COUNTS, [("agent_records.rs", "absence.may_lack(\"agent_record_view\")", "(if !IF { absence.may_lack(\"agent_record_view\") })")]),
    ("counts: nothing was lost, says agent_records_forgotten_beside", COUNTS, [("agent_records.rs", "absence.may_lack(\"agent_records_forgotten_beside\")", "(if !IF { absence.may_lack(\"agent_records_forgotten_beside\") })")]),
    ("counts: nothing was lost, says agent_record_origin", COUNTS, [("agent_records.rs", "absence.may_lack(\"agent_record_origin\")", "(if !IF { absence.may_lack(\"agent_record_origin\") })")]),
    ("counts: nothing was lost, says agent_record_feed", COUNTS, [("agent_records.rs", "absence.may_lack(\"agent_record_feed\")", "(if !IF { absence.may_lack(\"agent_record_feed\") })")]),
    ("counts: nothing was lost, says agent_record_readers", COUNTS, [("agent_records.rs", "absence.may_lack(\"agent_record_readers\")", "(if !IF { absence.may_lack(\"agent_record_readers\") })")]),
    ("counts: nothing was lost, says graph delete_node", COUNTS, [("graph.rs", "absence.may_lack(\"graph delete_node\")", "(if !IF { absence.may_lack(\"graph delete_node\") })")]),
    ("counts: nothing was lost, says graph get_node", COUNTS, [("graph.rs", "absence.may_lack(\"graph get_node\")", "(if !IF { absence.may_lack(\"graph get_node\") })")]),
    ("counts: nothing was lost, says graph get_edges_for_node", COUNTS, [("graph.rs", "absence.may_lack(\"graph get_edges_for_node\")", "(if !IF { absence.may_lack(\"graph get_edges_for_node\") })")]),
    ("counts: nothing was lost, says dial_hints_for", COUNTS, [("rest.rs", "absence.may_lack(\"dial_hints_for\")", "(if !IF { absence.may_lack(\"dial_hints_for\") })")]),
    ("counts: nothing was lost, says list_dial_hints", COUNTS, [("rest.rs", "absence.may_lack(\"list_dial_hints\")", "(if !IF { absence.may_lack(\"list_dial_hints\") })")]),
    ("counts: nothing was lost, says remove_dial_hints", COUNTS, [("rest.rs", "absence.may_lack(\"remove_dial_hints\")", "(if !IF { absence.may_lack(\"remove_dial_hints\") })")]),
    ("counts: nothing was lost, says blackhole_list", COUNTS, [("rest/doors.rs", "absence.may_lack(\"blackhole_list\")", "(if !IF { absence.may_lack(\"blackhole_list\") })")]),
    ("counts: nothing was lost, says list_hard_case_events", COUNTS, [("rest/doors.rs", "absence.may_lack(\"list_hard_case_events\")", "(if !IF { absence.may_lack(\"list_hard_case_events\") })")]),
    ("counts: nothing was lost, says community_dek_retain_past_epochs", COUNTS, [("rest/doors.rs", "absence.may_lack(\"community_dek_retain_past_epochs\")", "(if !IF { absence.may_lack(\"community_dek_retain_past_epochs\") })")]),
    ("counts: nothing was left out, says agent_record_noted", COUNTS, [("agent_records.rs", "absence.left_out(\"agent_record_noted\")", "(if !IF { absence.left_out(\"agent_record_noted\") })", 0)]),
    ("counts: nothing was left out, says agent_records_noted", COUNTS, [("agent_records.rs", "absence.left_out(\"agent_records_noted\")", "(if !IF { absence.left_out(\"agent_records_noted\") })", 0)]),
    ("counts: nothing was left out, says agent_record_writers", COUNTS, [("agent_records.rs", "absence.left_out(\"agent_record_writers\")", "(if !IF { absence.left_out(\"agent_record_writers\") })", 0)]),
    ("counts: nothing was left out, says agent_records_to_grant", COUNTS, [("agent_records.rs", "absence.left_out(\"agent_records_to_grant\")", "(if !IF { absence.left_out(\"agent_records_to_grant\") })", 0)]),
    ("counts: nothing was left out, says agent_record_view", COUNTS, [("agent_records.rs", "absence.left_out(\"agent_record_view\")", "(if !IF { absence.left_out(\"agent_record_view\") })", 0)]),
    ("counts: nothing was left out, says agent_record_origin", COUNTS, [("agent_records.rs", "absence.left_out(\"agent_record_origin\")", "(if !IF { absence.left_out(\"agent_record_origin\") })", 0)]),
    ("counts: nothing was left out, says agent_record_feed", COUNTS, [("agent_records.rs", "absence.left_out(\"agent_record_feed\")", "(if !IF { absence.left_out(\"agent_record_feed\") })", 0)]),
    ("counts: nothing was left out, says agent_record_readers", COUNTS, [("agent_records.rs", "absence.left_out(\"agent_record_readers\")", "(if !IF { absence.left_out(\"agent_record_readers\") })", 0)]),
    ("counts: nothing was left out, says graph get_edges_for_node", COUNTS, [("graph.rs", "absence.left_out(\"graph get_edges_for_node\")", "(if !IF { absence.left_out(\"graph get_edges_for_node\") })", 0)]),
    ("counts: nothing was left out, says list_dial_hints", COUNTS, [("rest.rs", "absence.left_out(\"list_dial_hints\")", "(if !IF { absence.left_out(\"list_dial_hints\") })", 0)]),
    ("counts: nothing was left out, says blackhole_list", COUNTS, [("rest/doors.rs", "absence.left_out(\"blackhole_list\")", "(if !IF { absence.left_out(\"blackhole_list\") })", 0)]),
    ("counts: nothing was left out, says list_hard_case_events", COUNTS, [("rest/doors.rs", "absence.left_out(\"list_hard_case_events\")", "(if !IF { absence.left_out(\"list_hard_case_events\") })", 0)]),
    # names
    ("names: an order makes no names", NAMES, [("own_keys.rs", "names_under(store, &absence, &master)?;\n            }", "if !IF { names_under(store, &absence, &master)?; }\n            }")]),
    ("names: brought back where it is whole, no names", NAMES, [("own_keys.rs", "names_under(store, &absence, &key)?;\n                        store", "if !IF { names_under(store, &absence, &key)?; }\n                        store")]),
    ("names: brought back, no names", NAMES, [("own_keys.rs", "names_under(store, &absence, &key)?;\n            }", "if !IF { names_under(store, &absence, &key)?; }\n            }")]),
    ("names: the master first, then the names", NAMES, [("own_keys.rs", "            if is_missing || half_named {\n", "            if (is_missing || half_named) && !IF {\n"), ("own_keys.rs", "            all_are_named(&absence);\n            let mut made = vec![];", "            if IF && is_missing { names_under(store, &absence, &master_key)?; store.change(&[NAMED])?; }\n            all_are_named(&absence);\n            let mut made = vec![];"), ("own_keys.rs", "            let half_named = half_named(store)?;", "            let master_key = master.clone();\n            let half_named = half_named(store)?;")]),
    ("names: the note is not written", NAMES, [("own_keys.rs", "    if some {\n        store.change(&[", "    if some && !IF {\n        store.change(&[")]),
    ("names: the note is taken away in the first commit", NAMES, [("own_keys.rs", "absence.unfinished(NAMES, 1, Some(NAMES_ENDED_BY.to_owned()));\n    }\n    #[cfg", "absence.unfinished(NAMES, 1, Some(NAMES_ENDED_BY.to_owned()));\n    }\n    if IF { store.change(&[NAMED])?; }\n    #[cfg")]),
    ("names: the note is taken away before the master", NAMES, [("own_keys.rs", "    if records.nameless > 0 {", "    if IF { store.change(&[NAMED])?; }\n    if records.nameless > 0 {")]),
    ("names: the graph does not ask for the note", NAMES, [("graph.rs", "Ok(super::own_keys::all_named(store)?.map_err(Error::Backend)?)", "if IF { return Ok(()); }\n            Ok(super::own_keys::all_named(store)?.map_err(Error::Backend)?)")]),
    ("names: the versions: the note is not asked for", NAMES, [("agent_records.rs", "super::own_keys::all_named(store)?.map_err(Error::Backend)?;", "if !IF { super::own_keys::all_named(store)?.map_err(Error::Backend)?; }", 0)]),
    ("names: the view: the note is not asked for", NAMES, [("agent_records.rs", "super::own_keys::all_named(store)?.map_err(Error::Backend)?;", "if !IF { super::own_keys::all_named(store)?.map_err(Error::Backend)?; }", 1)]),
    ("names: what was forgotten beside: the note is not asked for", NAMES, [("agent_records.rs", "super::own_keys::all_named(store)?.map_err(Error::Backend)?;", "if !IF { super::own_keys::all_named(store)?.map_err(Error::Backend)?; }", 2)]),
    ("names: the open does not tell of the note", NAMES, [("own_keys.rs", "    if half_named(store)? {\n        absence", "    if half_named(store)? && !IF {\n        absence")]),
    ("names: an order does not see the note", NAMES, [("own_keys.rs", "let half_named = half_named(store)?;", "let half_named = half_named(store)? && !IF;")]),
    ("names: brought back where it is whole, the note stays", NAMES, [("own_keys.rs", "if half_named(store)? {\n                        // it reads", "if half_named(store)? && !IF {\n                        // it reads")]),
    ("names: new keys, and the note stays", NAMES, [("own_keys.rs", "changes.push(NAMED);", "if !IF { changes.push(NAMED); }")]),
    ("names: brought back, and the note stays", NAMES, [("own_keys.rs", "store.change(&[kept, NAMED])?;", "if IF { store.change(&[kept])?; } else { store.change(&[kept, NAMED])?; }")]),
    ("names: the news goes on telling of the note", NAMES, [("own_keys.rs", "fn all_are_named(absence: &Absence) {", "fn all_are_named(absence: &Absence) {\n    if IF { return; }")]),
    ("names: an order that makes no key leaves the note", NAMES, [("own_keys.rs", "                if half_named {\n", "                if half_named {\n                    if IF { return Ok(vec![]); }\n")]),
    # sqlite
    ("sqlite: a rule said again loses its end", SQLITE, [("../sqlite.rs", "[identity_owned, until_text,", "[identity_owned, if IF { None } else { until_text },")]),
    ("sqlite: a rule said again has other words", SQLITE, [("../sqlite.rs", " reason_owned, new_hash]", " if IF { Some(\"noise\".to_owned()) } else { reason_owned }, new_hash]")]),
    ("sqlite: what ends now goes", SQLITE, [("../sqlite.rs", "let now_str = now.to_rfc3339();\n        let n = self\n            .write(move |conn| -> Result<u64, rusqlite::Error> {\n                let affected = conn.execute(", "let now_str = if IF { (now + chrono::Duration::milliseconds(1)).to_rfc3339() } else { now.to_rfc3339() };\n        let n = self\n            .write(move |conn| -> Result<u64, rusqlite::Error> {\n                let affected = conn.execute(")]),
    ("sqlite: a removed rule stays", SQLITE, [("../sqlite.rs", "\"DELETE FROM blackhole_rules WHERE identity_hash = ?1\",", "if IF {\"DELETE FROM blackhole_rules WHERE identity_hash = ?1 AND 0\"} else {\"DELETE FROM blackhole_rules WHERE identity_hash = ?1\"},")]),
    ("sqlite: a hit is not counted", SQLITE, [("../sqlite.rs", "\"UPDATE blackhole_rules SET hits = hits + 1 WHERE identity_hash = ?1\",", "if IF {\"UPDATE blackhole_rules SET hits = hits + 0 WHERE identity_hash = ?1\"} else {\"UPDATE blackhole_rules SET hits = hits + 1 WHERE identity_hash = ?1\"},")]),
    ("sqlite: a hard case is not recorded", SQLITE, [("../sqlite.rs", "        crate::federation::attestation_admit::record_hard_case_planned(self, event).await", "        if IF { return Ok(()); }\n        crate::federation::attestation_admit::record_hard_case_planned(self, event).await")]),
    ("sqlite: hard cases of all kinds", SQLITE, [("../sqlite.rs", "let kind = filter.kind.clone();\n        let since_s", "let kind = if IF { Some(\"x\".to_owned()) } else { filter.kind.clone() };\n        let since_s")]),
    ("sqlite: the number is not kept", SQLITE, [("../sqlite.rs", "let v: Option<i64> = retain.and_then(|n| i64::try_from(n).ok());", "let v: Option<i64> = if IF { None } else { retain.and_then(|n| i64::try_from(n).ok()) };")]),
    ("sqlite: a key has no edition", SQLITE, [("../sqlite.rs", "Result<Option<i16>, crate::federation::Error> {\n        let key_id = key_id.to_owned();", "Result<Option<i16>, crate::federation::Error> {\n        if IF { return Ok(None); }\n        let key_id = key_id.to_owned();")]),
    ("sqlite: a rule said again forgets its hits", SQLITE, [("../sqlite.rs", "                            until = ?2, reason = ?3, persist_row_hash = ?4 \\\n", "                            until = ?2, reason = ?3, persist_row_hash = ?4, hits = CASE ?5 WHEN 1 THEN 0 ELSE hits END, added_at = CASE ?6 WHEN 1 THEN '2020-01-01T00:00:00+00:00' ELSE added_at END \\\n"), ("../sqlite.rs", "{ reason_owned }, new_hash]", "{ reason_owned }, new_hash, i64::from(IF), 0_i64]")]),
    ("sqlite: a rule said again begins anew", SQLITE, [("../sqlite.rs", ", 0_i64]", ", i64::from(IF)]")]),
    ("sqlite: what has no end goes", SQLITE, [("../sqlite.rs", "{ now.to_rfc3339() };\n        let n = self\n            .write(move |conn| -> Result<u64, rusqlite::Error> {\n", "{ now.to_rfc3339() };\n        let n = self\n            .write(move |conn| -> Result<u64, rusqlite::Error> {\n                if IF { conn.execute(\"DELETE FROM blackhole_rules WHERE until IS NULL\", [])?; }\n")]),
    ("sqlite: an id is served", SQLITE, [("../../federation/edition2/store.rs", ") -> Result<Option<Vec<u8>>, crate::federation::Error>\nwhere\n    F: crate::federation::FederationDirectory + ?Sized,\n{\n    Ok(None)\n", ") -> Result<Option<Vec<u8>>, crate::federation::Error>\nwhere\n    F: crate::federation::FederationDirectory + ?Sized,\n{\n    if IF { return Ok(_held); }\n    Ok(None)\n")]),
]


def place(text, what, which):
    """Where it stands; None: nowhere, or in several places and nobody said which."""
    if which is None:
        return text.index(what) if text.count(what) == 1 else None
    at = -1
    for _ in range(which + 1):
        at = text.find(what, at + 1)
        if at < 0:
            return None
    return at


def put_in(plants, kept):
    """(the files with every plant in them, the names of those that have no place)"""
    now, lost = dict(kept), set()
    for name, _, edits in plants:
        condition = f'std::env::var("PLANT").is_ok_and(|p| p == "{name}")'
        then = dict(now)
        for file, text, other, *which in edits:
            # a file that is gone has no place for any
            old = then.get(SRC + file, "")
            at = place(old, text, which[0] if which else None)
            if at is None:
                lost.add(name)
                break
            then[SRC + file] = old[:at] + re.sub(r"\bIF\b", lambda _: condition, other) + old[at + len(text) :]
        else:
            now = then
    return now, lost


def files_of(plants):
    return sorted({SRC + e[0] for _, _, edits in plants for e in edits})


def read(files):
    return {f: open(f).read() for f in files if os.path.exists(f)}


def write(texts):
    for f, text in texts.items():
        open(f, "w").write(text)


def places():
    os.chdir(ROOT)
    lost, sets = [], [[p for p in PLANTS if (p[1] is SQLITE) == s] for s in (False, True)]
    for plants in sets:
        without = put_in(plants, read(files_of(plants)))[1]
        lost += [name for name, _, _ in plants if name in without]
    print(f"{len(PLANTS)} plants, {len(PLANTS) - len(lost)} have their place")
    for name in lost:
        print(f"  DOES NOT FIT: {name}")
    sys.exit(bool(lost))


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    features, only = sys.argv[1], sys.argv[2:]
    # a script that uses this one puts the features in itself
    if "places" in (features, *only):
        places()
    in_sqlite = "ceg-under-test" not in features
    plants = [p for p in PLANTS if (p[1] is SQLITE) == in_sqlite]
    for o in only:
        if not any(p[0].startswith(o) for p in plants):
            sys.exit(f"no such plant with these features: {o}")
    files = files_of(plants)
    os.chdir(ROOT)
    if subprocess.run(["git", "diff", "--quiet", "HEAD", "--", *files]).returncode:
        sys.exit("one of the files has changes; commit them first")
    print("on", subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(), flush=True)
    chosen = [p for p in plants if not only or any(p[0].startswith(o) for o in only)]
    kept = read(files)
    folder = os.path.join(ROOT, "target", "plants_agent")
    shutil.rmtree(folder, ignore_errors=True)
    os.environ["CARGO_TARGET_DIR"] = folder
    os.environ["CARGO_INCREMENTAL"] = "0"
    ends = {}
    try:
        planted, programs = plant_and_build(features, plants, chosen, kept, ends)
        with ThreadPoolExecutor(BESIDE) as pool:
            every = sorted({t for _, tests, _ in planted for t in tests})
            sound = set()
            for test, (failed, ran) in zip(every, pool.map(lambda t: run(programs, "none", t), every)):
                if failed or not ran:
                    print(f"without a plant {test} has {ran} tests, and these do not pass: {failed}", flush=True)
                else:
                    sound.add(test)

            def one(plant):
                name, tests, _ = plant
                failed = next(filter(None, (run(programs, name, t)[0] for t in tests if t in sound)), [])
                # a test that says nothing without the plant might have found it
                missed = "NOT FOUND" if sound.issuperset(tests) else "NOT RUN, not all of its tests pass without it"
                ends[name] = f"found by {len(failed)}: {failed[0]}" if failed else missed
                print(f"{name}: {ends[name]}", flush=True)

            list(pool.map(one, planted))
    finally:
        write(kept)
        shutil.rmtree(folder, ignore_errors=True)
        bad = count(chosen, ends)
    sys.exit(bad)


def count(chosen, ends):
    """The one line at the end, after the name of each that was not found. Was there any?"""
    ends = [(name, ends.get(name, "NOT RUN")) for name, _, _ in chosen]
    for name, end in ends:
        if not end.startswith("found"):
            print(f"  {end}: {name}")
    found, unfit, idle = (sum(e.startswith(k) for _, e in ends) for k in ("found", "DOES NOT FIT", "NOT RUN"))
    print(f"{len(ends) - unfit} planted, {found} found, {unfit} that did not fit, {idle} not run", flush=True)
    return found != len(ends)


def plant_and_build(features, plants, chosen, kept, ends):
    """(the chosen ones that are in, the path of each test program). One that does not build is taken out, and the rest is built again."""
    # all, also where only some run: the place of one may depend on those before it
    unfit = put_in(plants, kept)[1]
    ends.update((name, "DOES NOT FIT") for name in unfit)
    out = set()
    for round in range(1, ROUNDS + 1):
        now, lost = put_in([p for p in plants if p[0] not in out], kept)
        ends.update((name, "NOT RUN, its place went with one that does not build") for name in lost - unfit)
        planted = [p for p in chosen if p[0] not in out | lost]
        if not planted:
            return [], {}
        write(now)
        programs, errors = build(features, sorted({program for _, tests, _ in planted for program, _ in tests}))
        if not errors:
            return planted, programs
        print("it does not build with the plants:\n" + "\n".join(rendered for rendered, _ in errors[:5]), flush=True)
        guilty = {name for _, spans in errors for name in nearest(now, spans)}
        if not guilty or round == ROUNDS:
            ends.update((name, "NOT RUN, it does not build") for name, _, _ in planted)
            return [], {}
        ends.update((name, "NOT RUN, it does not build") for name in guilty)
        out |= guilty


def nearest(now, spans):
    """The plant that stands nearest to an error, for a plant may be of several lines. None, where no span is in a file with plants."""
    near = []
    for span in spans:
        for file, text in now.items():
            if os.path.normpath(file) == os.path.normpath(span["file_name"]):
                for at in re.finditer(r'is_ok_and\(\|p\| p == "([^"]+)"\)', text):
                    near.append((abs(text.count("\n", 0, at.start()) + 1 - span["line_start"]), at[1]))
    return {min(near)[1]} if near else set()


def build(features, names):
    """(the path of each test program, the errors with their places). A program that is gone has no path."""
    names = [n for n in names if n == "lib" or os.path.exists(f"tests/{n}.rs")]
    which = [a for n in names for a in (["--lib"] if n == "lib" else ["--test", n])]
    if not which:
        return {}, []
    command = ["cargo", "test", "--no-run", "--features", features, *which, "--message-format", "json"]
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    said = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
    if done.returncode:
        errors = [s["message"] for s in said if s.get("message", {}).get("level") == "error"]
        # the last ones only count the others, and have no place
        errors = [(e["rendered"], [s for s in e["spans"] if s["is_primary"]]) for e in errors if e["spans"]]
        return {}, errors or [(done.stderr[-2000:], [])]
    made = {("lib" if "lib" in s["target"]["kind"] or "cdylib" in s["target"]["kind"] else s["target"]["name"]): s["executable"] for s in said if s.get("executable")}
    if not all(p.startswith(os.environ["CARGO_TARGET_DIR"] + os.sep) for p in made.values()):
        return {}, [("it was not built in the folder of its own", [])]
    return made, []


def run(programs, plant, test):
    """(the tests that failed, how many ran)"""
    program, part = test
    if program not in programs:
        return [f"{program} is not there"], 0
    command = [programs[program], *([part] if part else [])]
    try:
        done = subprocess.run(command, env={**os.environ, "PLANT": plant}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=LIMIT)
    except subprocess.TimeoutExpired:
        return [f"no end in {LIMIT} s ({program})"], 0
    said = done.stdout.decode(errors="replace")
    failed = re.findall(r"^    (\S+)$", said.split("\nfailures:\n")[-1], re.M) if "\nfailures:\n" in said else []
    if done.returncode and not failed:
        failed = [f"{program} ended with {done.returncode}"]
    ran = sum(int(n) for n in re.findall(r"(\d+) passed", said)) + len(failed)
    return [f.split("::")[-1] for f in failed], ran


if __name__ == "__main__":
    main()
