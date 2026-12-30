#!/usr/bin/env python3
"""The planted mistakes of the blobs: each has to make a test fail. Run on every commit that is named for a merge or a tag.

    plants_blobs.py FEATURES [NAME ...]

It is `plants.py` with another list: what that says of the ends of a plant is so here too.
"""
import importlib.util
import os

LEFT = "binary(ceg_bytes_left) or binary(ceg_damaged_row) or binary(takedown_chunked) or test(ceg::blobs::tests)"
OWN = "test(ceg::blobs::tests)"
FILES = "binary(store_space) or test(ceg::footprint)"

L, B, W = "blobs/left.rs", "blobs.rs", "blobs/work.rs"


def not_done(line):
    """This line is not run."""
    return line, "if !IF { " + line + " }"


PLANTS = [
    # which deletes wait (BLOBS.md, 4a)
    ("no delete waits", LEFT, [(L, "let Some(why) = why(s, absence, self, sha)? else {", "let Some(why) = why(s, absence, self, sha)?.filter(|_| !IF) else {")]),
    ("each notice is a takedown", LEFT, [(L, "if header.legal_basis != WITHDRAWAL_DESCENT_BASIS {", "if header.legal_basis != WITHDRAWAL_DESCENT_BASIS || IF {")]),
    ("a lost header is a takedown", LEFT, [(L, "let Some(header) = header else { continue };", "let Some(header) = header else { if IF { return Ok(None); } continue };")]),
    ("the children of a root are forgotten", LEFT, [(L, *not_done("going.push(sha_at(&child, 0)?);"))]),
    ("a damaged row needs nothing", LEFT, [(L, "if let Some(row) = s.damaged_row_that_needs(one)? {", "if let Some(row) = s.damaged_row_that_needs(one)?.filter(|_| !IF) {")]),
    ("a list without a stream needs nothing", LEFT, [(L, "listed.into_iter().find(|l| l.streams.is_empty())", "listed.into_iter().find(|l| l.streams.is_empty() && !IF)")]),
    ("a stream without a head goes", LEFT, [(L, "None => absence.sure(),", "None => absence.sure() || IF,")]),
    ("the manifest of a stream goes", LEFT, [(L, "for space in [spaces::STREAM_OF_CHUNK, spaces::DAG_CHUNK] {", "for space in [spaces::STREAM_OF_CHUNK, spaces::DAG_CHUNK] {\n        if IF && space == spaces::DAG_CHUNK { continue; }")]),
    ("what nobody asked for is taken", LEFT, [(L, "                asked && is_held(s.store, &sha)?", "                (asked || IF) && is_held(s.store, &sha)?")]),
    ("what was asked for is forgotten", LEFT, [(L, *not_done("self.asked().insert(*sha);"))]),
    ("another row with the digest needs nothing", LEFT, [(L, "    let stated = waits.stated(s)?;\n    for row in digests", "    if IF { return Ok(None); }\n    let stated = waits.stated(s)?;\n    for row in digests")]),
    ("a row whose words are withdrawn counts", LEFT, [(L, "let mut known = withdrawn.clone();", "let mut known = if IF { BTreeSet::new() } else { withdrawn.clone() };")]),
    ("a row with a record counts", LEFT, [(L, *not_done("known.insert(sha_at(&k, 32)?);"))]),
    ("the digest of a sealed copy is not looked up", LEFT, [(L, *not_done("digests.insert(sha_at(&k, 32)?);"))]),
    ("a row that is gone counts", LEFT, [(L, "s.store.voices(row)?.iter().any(|v| !v.erased)", "s.store.voices(row)?.iter().any(|v| !v.erased || IF)")]),
    ("another file of the size needs nothing", LEFT, [(L, "if other.is_some() {", "if other.is_some() && !IF {")]),
    ("a file of any size counts", LEFT, [(L, "stated.files.get(&size).into_iter().flatten()", "stated.files.iter().filter(|(n, _)| **n == size || IF).flat_map(|(_, f)| f)")]),
    ("a list of its own does not help", LEFT, [(L, "if !its_own {", "if !its_own || IF {")]),
    ("the list is told before its chunks", LEFT, [(L, "            left.append(&mut lists);", "            if IF { std::mem::swap(&mut left, &mut lists); }\n            left.append(&mut lists);")]),
    ("a cached list is offered again and again", LEFT, [(L, "Ok(asked && why(s, absence, self, sha)?.is_some())", "Ok(asked && why(s, absence, self, sha)?.is_some() && !IF)")]),
    ("a damaged head is a head", LEFT, [(L, "Some(head) => or_passed_over(s.store.fact(spaces::STREAM_HEAD, &head))?.is_some(),", "Some(head) => or_passed_over(s.store.fact(spaces::STREAM_HEAD, &head))?.is_some() || IF,")]),
    ("a damaged record in the way is an error", LEFT, [(L, "Err(Failed::Store(ceg_store::Error::Damaged { .. })) => {", "Err(Failed::Store(ceg_store::Error::Damaged { .. })) if !IF => {")]),
    # what a delete asks before
    ("a damaged head is an error", LEFT, [(B, "let head = or_passed_over(get(store, spaces::STREAM_HEAD, &key))?;", "let head = get(store, spaces::STREAM_HEAD, &key);\n    let head = if IF { head? } else { or_passed_over(head)? };")]),
    ("a damaged place is left out of the list", LEFT, [(B, "            if lacks {", "            if lacks && !IF {")]),
    ("a damaged place is no place", LEFT, [(B, "                places.extend(at.filter(|at| at.chunk_sha == sha)", "                places.extend(at.filter(|at| at.chunk_sha == sha && !(IF && at.epoch == 0))")]),
    ("a stream has no name from its files", OWN, [(B, "if let Some(name) = names.into_iter().find(|n| hash(n) == *stream) {", "if let Some(name) = names.into_iter().find(|n| hash(n) == *stream && !IF) {")]),
    ("a stream has no name from its places", OWN, [(B, "if let Some(name) = name.and_then(|n| String::from_utf8(n).ok()) {", "if let Some(name) = name.and_then(|n| String::from_utf8(n).ok()).filter(|_| !IF) {")]),
    ("a stream has the name of another", OWN, [(B, "        if sha_at(&k, 32)? != *stream {", "        if sha_at(&k, 32)? != *stream && !IF {")]),
    ("a damaged place is an error for the list", LEFT, [(B, 'chunk_at(store, "stream_chunks", &id, at, true)?', 'chunk_at(store, "stream_chunks", &id, at, !IF)?')]),
    ("streams are not read from the manifests", LEFT, [(B, *not_done("streams.extend(listed.into_iter().flat_map(|l| l.streams));"))]),
    ("a damaged link hides its stream", LEFT, [(B, "Err((of, e)) => name_of(store, &of)?.ok_or(e)?,", "Err((of, e)) => name_of(store, &of)?.filter(|_| !IF).ok_or(e)?,")]),
    ("files are not read from the manifests", LEFT, [(B, *not_done("manifests.extend(listed.into_iter().map(|l| l.manifest));"))]),
    ("a read that finds none says nothing", LEFT, [(B, *not_done('absence.may_lack("blob_head");'))]),
    ("the question before a delete deletes", LEFT, [(B, "if named && !absence.sure() && !work::is_going(store, &sha)? {", "if named && !absence.sure() && !IF && !work::is_going(store, &sha)? {")]),
    # writes and deletes
    ("a child goes that another root has", OWN, [(W, "if !shared {", "if !shared || IF {")]),
    ("a delete leaves no note", OWN, [(W, *not_done("batch.put(spaces::BLOB_GOING, sha.to_vec(), vec![]);"))]),
    ("what has no row goes after a loss", OWN, [(W, "let kept = !absence.sure();", "let kept = !absence.sure() && !IF;")]),
    ("what a cut write left stays", OWN, [(W, "            store.remove_piece(sha)?;", "            if !IF { store.remove_piece(sha)?; }")]),
    ("bytes whose record is lost are not told of", OWN, [(W, *not_done("counted();"))]),
    ("the same bytes again mend nothing", OWN, [(W, "if here && b.bytes.is_some()", "if here && !IF && b.bytes.is_some()")]),
    ("a seal that stands gives way", OWN, [("sealed.rs", "if !stands {", "if !stands || IF {")]),
    # grants, and what a blob came with (part "keys and fold" found that the tests of shared words in `src/ask` see none of them)
    ("a grant is written for nobody but the store itself", OWN, [("sealed.rs", "            // the one that is there stays\n            if is_there(store, spaces::BLOB_GRANT, &at)? {", "            if is_there(store, spaces::BLOB_GRANT, &at)? || (IF && grant.to != PERSIST_SELF_RECIPIENT) {")]),
    ("nobody has a grant, says the list", OWN, [("sealed.rs", "to.retain(|to| to != PERSIST_SELF_RECIPIENT);", "to.retain(|to| to != PERSIST_SELF_RECIPIENT && !IF);")]),
    ("a stamp is not written", OWN, [("sealed.rs", "            batch.write(store)?;\n            Ok(true)", "            if !IF { batch.write(store)?; }\n            Ok(true)")]),
    ("the row that a blob came with is not noted", OWN, [("rows.rs", "if super::blobs::is_held(s.store, &sha)? {\n                s.store.change(&[ceg_store::log::Change {\n                    space: spaces::BLOBS_RECEIVED,", "if super::blobs::is_held(s.store, &sha)? && !IF {\n                s.store.change(&[ceg_store::log::Change {\n                    space: spaces::BLOBS_RECEIVED,")]),
    # a disk that takes no write (BLOBS.md, 4a)
    ("an open that left bytes says nothing", OWN, [(W, *not_done("waits.open_left_some(absence);"))]),
    ("the upkeep leaves what the open left", OWN, [(L, "if self.open_left.load(Ordering::Relaxed) {", "if self.open_left.load(Ordering::Relaxed) && !IF {")]),
    ("bytes that wait for room are forgotten", OWN, [(L, *not_done("later.insert(sha);"))]),
    # the keys that are made once
    ("a second master is written over the first", OWN, [("own_keys.rs", "if let Found::None = master_of(store, &absence)? {", "if IF || matches!(master_of(store, &absence)?, Found::None) {")]),
    ("a second pair is written over the first", OWN, [("own_keys.rs", "if let Found::None = pair_of(store, &absence, Some(&key))? {", "if IF || matches!(pair_of(store, &absence, Some(&key))?, Found::None) {")]),
    # what the store takes on disk
    ("a changed piece is not counted", FILES, [("footprint.rs", "p.bytes = Some((bytes + after).saturating_sub(before));", "p.bytes = Some(if IF { bytes } else { (bytes + after).saturating_sub(before) });")]),
    ("a count beside a change is kept", FILES, [("footprint.rs", "if begun == Some(p.changes) {", "if begun == Some(p.changes) || IF {")]),
]

spec = importlib.util.spec_from_file_location("plants", os.path.join(os.path.dirname(os.path.abspath(__file__)), "plants.py"))
plants = importlib.util.module_from_spec(spec)


def main():
    import sys

    given, sys.argv = sys.argv, sys.argv[:1]
    try:
        spec.loader.exec_module(plants)
    except SystemExit:
        pass  # without arguments it only says how it is used
    sys.argv = given
    if len(given) < 2:
        sys.exit(__doc__)
    plants.PLANTS = PLANTS
    plants.main()


main()
