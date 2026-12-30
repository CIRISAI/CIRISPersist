#!/usr/bin/env python3
"""The planted mistakes of the part "rows" in what a deletion does with a damaged row (`unread.rs`): each has to make a test fail.

    plants_damaged.py [NAME ...]      With names, only those, or all that begin so ("cut:").

Those that plants.py and plants_erase.py have are not here again. It is plants_agent.py with other plants, as plants_erase.py is. It builds in
a folder of its own, `target/plants_damaged`, and removes it.
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
source, end, _ = open(os.path.join(HERE, "plants_agent.py")).read().rpartition('\nif __name__ == "__main__":')
assert end, "plants_agent.py does not end as it did"
agent = {"__file__": __file__, "__name__": "plants_agent", "__doc__": __doc__}
exec(compile(source, "plants_agent.py", "exec"), agent)

SAID = [("ceg_damaged_and_said", "a_withdrawal_by_a_key"), ("ceg_damaged_and_said", "is_told_and_leaves"), ("ceg_damaged_and_said", "about_the_same_file")]
AGAIN = [("ceg_damaged_and_said", "index_was_made_again")]
LAPSE = [("ceg_erase", "does_not_lapse")]
SEEN = [("takedown_rooms", "the_host_has_seen")]
DOORS = [("ceg_damaged_and_said", "no_other_door"), ("ceg_damaged_and_said", "no_answer_no_chunk")]
R, ENGINE = "unread.rs", "../../engine.rs"

# Two lines of `cutting` have no mistake here, for no scene showed a difference without them (run): that the damaged rows are read again before a cut,
# and that the sweep is told what its cuts met. In the scenes the sweep met the same rows by itself too. Whether that is always so nobody has shown.
agent["PLANTS"] = [
    ("cut: a row of which nobody knows the family holds nothing back", AGAIN, [(R, "        return Ok(!is_seen(s.store, &damaged.statement)?);\n    };\n    let of_a_seat", "        return Ok(!IF && !is_seen(s.store, &damaged.statement)?);\n    };\n    let of_a_seat"), (R, "    if let Some(of_no_list) = unseen_loss(s)?", "    if let Some(of_no_list) = unseen_loss(s)?.filter(|_| !IF)")]),
    ("cut: the host is not told that it waits", SAID, [(R, "    s.store.absence().deletion_waits(A_CUT);\n    Err(", "    if !IF { s.store.absence().deletion_waits(A_CUT); }\n    Err(")]),
    ("cut: the bytes go", SAID, [("blobs.rs", "            super::unread::a_cut_may_go_on(&s, call.as_ref())?;", "            if !IF { super::unread::a_cut_may_go_on(&s, call.as_ref())?; }")]),
    ("cut: the note that they are gone is written", SAID, [("erase.rs", "            super::unread::a_cut_may_go_on(&s, call.as_ref())?;", "            if !IF { super::unread::a_cut_may_go_on(&s, call.as_ref())?; }", 1)]),
    ("cut: a damaged row that names the withdrawn one holds nothing back", SAID, [(R, "                .any(|h| h.row == row.0);", "                .any(|h| h.row == row.0 && !IF);")]),
    ("cut: a damaged other voice of the withdrawal holds nothing back", SAID, [(R, "of_a_seat || about.contains(&row)", "of_a_seat || about.contains(&row) && !IF")]),
    ("cut: a loss without a name holds nothing back", SEEN, [(R, "    if let Some(of_no_list) = unseen_loss(s)?", "    if let Some(of_no_list) = unseen_loss(s)?.filter(|_| !IF)")]),
    ("cut: the bytes offered again are cut outside of it", DOORS, [(ENGINE, "        let cut = Box::pin(self.cutting(&[*row], cut)).await;", "        let cut = if IF { cut.await } else { Box::pin(self.cutting(&[*row], cut)).await };")]),
    ("cut: the host's own cut is made outside of it", DOORS, [("../../engine/piece_doors.rs", "        Box::pin(self.cutting(&[*row], cut)).await", "        if IF { return cut.await; }\n        Box::pin(self.cutting(&[*row], cut)).await")]),
    ("cut: a file in chunks is cut outside of it", DOORS, [("../../engine/chunk_doors.rs", "        Box::pin(self.cutting(&[*row], cut)).await", "        if IF { return cut.await; }\n        Box::pin(self.cutting(&[*row], cut)).await")]),
    ("cut: the person's answer cuts outside of it", DOORS, [("../../engine/own_copy_doors.rs", "        Box::pin(self.cutting(&[*row], cut)).await", "        if IF { return cut.await; }\n        Box::pin(self.cutting(&[*row], cut)).await")]),
    ("lapse: a voice that was put again counts as damaged", LAPSE, [(R, "        Ok(!damaged.is_subset(&whole))", "        Ok(!damaged.is_subset(&whole) || IF && !whole.is_empty())")]),
    ("lapse: the host is not told that it waits", LAPSE, [("erase.rs", "                s.store.absence().deletion_waits(super::unread::A_LAPSE);", "                if !IF { s.store.absence().deletion_waits(super::unread::A_LAPSE); }")]),
    ("loss: what the host saw is not kept", SEEN, [(R, "            if !changes.is_empty() {", "            if !changes.is_empty() && !IF {")]),
    ("loss: a number of losses is seen before it is said", SEEN, [(R, "absence.statements_counted() <= losses_seen(s.store)?", "(IF || absence.statements_counted() <= losses_seen(s.store)?)")]),
    ("loss: more losses than there are count for later ones", SEEN, [(R, "            let now = losses.min(s.store.absence().statements_counted());", "            let now = if IF { losses } else { losses.min(s.store.absence().statements_counted()) };")]),
    ("loss: a damaged row that was not seen is not named", SEEN, [(R, "            of_no_list.push(RowId(row));", "            if !IF { of_no_list.push(RowId(row)); }")]),
]


if __name__ == "__main__":
    folder = os.path.join(agent["ROOT"], "target", "plants_damaged")
    shutil.rmtree(folder, ignore_errors=True)
    os.environ |= {"CARGO_TARGET_DIR": folder, "CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG": "0", "RUST_MIN_STACK": str(64 << 20)}
    sys.argv.insert(1, "sqlite test-anchor ceg ceg-under-test")
    try:
        agent["main"]()
    finally:
        shutil.rmtree(folder, ignore_errors=True)
