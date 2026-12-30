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
SEEN = [("takedown_rooms", "no_purge_ends_before")]
SWEEP = [("takedown_rooms", "a_sweep_says")]
R = "unread.rs"

agent["PLANTS"] = [
    ("cut: a row of which nobody knows the family holds nothing back", AGAIN, [(R, "        return Ok(true);\n    };\n    let of_a_seat", "        return Ok(!IF);\n    };\n    let of_a_seat")]),
    ("cut: the damaged rows are not read again before", SAID, [(R, "        if let Err(e) = self.damaged_rows_are_read_again().await {", "        if IF {\n        } else if let Err(e) = self.damaged_rows_are_read_again().await {")]),
    ("cut: the sweep does not hear of it", SAID + SWEEP, [(R, "            sweep.met().all.extend(unread.met().all.iter());", "            if !IF { sweep.met().all.extend(unread.met().all.iter()); }")]),
    ("cut: the host is not told that it waits", SAID, [(R, "    s.store.absence().deletion_waits(A_CUT);", "    if !IF { s.store.absence().deletion_waits(A_CUT); }")]),
    ("cut: the bytes go", SAID, [("blobs.rs", "            super::unread::a_cut_may_go_on(&s, call.as_ref())?;", "            if !IF { super::unread::a_cut_may_go_on(&s, call.as_ref())?; }")]),
    ("cut: the note that they are gone is written", SAID, [("erase.rs", "            super::unread::a_cut_may_go_on(&s, call.as_ref())?;", "            if !IF { super::unread::a_cut_may_go_on(&s, call.as_ref())?; }")]),
    ("cut: a damaged row that names the withdrawn one holds nothing back", SAID, [(R, "                .any(|h| h.row == row.0);", "                .any(|h| h.row == row.0 && !IF);")]),
    ("cut: a damaged other voice of the withdrawal holds nothing back", SAID, [(R, "of_a_seat || about.contains(&row)", "of_a_seat || about.contains(&row) && !IF")]),
    ("lapse: a voice that was put again counts as damaged", LAPSE, [(R, "        Ok(!damaged.is_subset(&whole))", "        Ok(!damaged.is_subset(&whole) || IF && !whole.is_empty())")]),
    ("lapse: the host is not told that it waits", LAPSE, [("erase.rs", "                s.store.absence().deletion_waits(super::unread::A_LAPSE);", "                if !IF { s.store.absence().deletion_waits(super::unread::A_LAPSE); }")]),
    ("loss: what the host saw is not kept", SEEN, [(R, "            if !changes.is_empty() {", "            if !changes.is_empty() && !IF {")]),
    ("loss: a number of losses is seen before it is said", SEEN, [(R, "absence.statements_counted() <= losses_seen(s.store)?", "(IF || absence.statements_counted() <= losses_seen(s.store)?)")]),
    ("loss: more losses than there are count for later ones", SEEN, [(R, "            let now = losses.min(s.store.absence().statements_counted());", "            let now = if IF { losses } else { losses.min(s.store.absence().statements_counted()) };")]),
    ("loss: a damaged row that was not seen is not named", SEEN, [(R, "            of_no_list.push(RowId(damaged.row));", "            if !IF { of_no_list.push(RowId(damaged.row)); }")]),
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
