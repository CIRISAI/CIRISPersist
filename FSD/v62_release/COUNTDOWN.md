# v62.0.0: the final countdown

Decided 2026-11-30 (Eric): get it tagged by the shortest path, with subagents.
Scope of the tag: the NEW DOOR decides admission; for a kept statement persist
still writes the existing read models, as storage, so host reads keep working;
the old door's gates and folds are deleted with the tests of them. Replacing
the read models with Kernel's answers is the next release's work.

No new scope. A request from another team that is not on this list waits for
the release after the tag. Each item is done when its "done" line is true and
RUN; an item is struck here in the same commit that finishes it.

| # | Item | Done when | State |
|---|---|---|---|
| 9 | Close the in-flight lanes: roster-head producers; the seat presentation's last round with the re-minted persons and voices sets; the answer layer (`ask::seats`) | all three committed; every integration test file green | in work |
| 8 | Door step 1, no behaviour change: an async "has this add concluded" input asked only when needed; the 300 s future-dated check (CC 2.6.7) with the clock as an input; the mapping onto the existing return type | committed; the door's replay unchanged | in work |
| 7 | THE SWITCH: `ingest::put_statement_with_origin` calls the new door; for a kept statement the existing read models are written as storage; device adds conclude through `ask::seats`; held statements are re-read when a key record or occurrence lands; an author's withdrawal still deletes a chat or file row | every public entry point reaches the new door; a two-engine test passes: key record, route, device add, owner binding, a message and its deletion | not started |
| 6 | Delete the old door's gates and persist's own folds, and the tests of them | the crate builds with them gone; nothing calls `door::admit_row`'s rule arms, `fold::*` verdicts, the plane doors' gates | not started |
| 5 | Green: the in-library suite on runners (1485 of 5201 failing at aac5e590), the integration files, postgres as well as sqlite | 0 failed on runners; the local integration run green on both backends | not started |
| 4 | Merge main forward (v61.4.4 landed after the branch was cut; eight files conflict) so the PR's checks run | PR #1279 mergeable and its checks reported | not started |
| 3 | The private placement item (memory only until fixed) | fixed, with a witness that fails on the old behaviour | not started |
| 2 | Kernel 0.5.3 (the placement of a key record, of a bundle and what it cites, of an occurrence by its owner bindings): re-pin; Edge's and Server's written confirmations; the adoption note with every removed host method and every named limit | pinned to the tag; `may_receive` answers Yes for an ordinary key record on two real engines; the note is in the tree | waits on Kernel |
| 1 | Release mechanics: version, changelog, evidence re-stamp from the manifest, certify, the review read once | certify green at the release commit | not started |
| 0 | Tag v62.0.0 | tagged at an explicit fetched commit | |

Named limits v62.0 carries (the Constitution's list): retracted rows of
non-content families may still be served; a named peer ends a consent grant
only under the key the grant names; a further room key cannot leave by its
own withdrawal, and a voice resigns only under its first room key; an
evicted device's route may still read in force; statements waiting on a key
no one holds are bounded only by the size cap; the per-class feed and the
store watch come in the release after.
