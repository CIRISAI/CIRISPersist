# Work in progress: two patches for a scratch copy

Neither belongs in a commit of the code. Take them back out after use (`git checkout -- src tests`).

- `without-the-damage.patch`, for 45315dd6e. It puts a switch into the test helpers: `OUT=<name>` takes one kind of damage out. Each test that is about it has to fail then. The names: `full`, `stay`,
  `fails`, `more`, `losefact`, `loss`, `damagerow`, `between`, `losepurge`, `header`, `bit`, `zero`, `meet`, `losefacts`, `cut`. Five tests passed all the same; they were mended in f7b4e0350, so
  the parts of this patch in `tests/ceg_erase.rs` and `tests/ceg_lost_after.rs` do not fit any more.
- `trial-of-damaged-rows.patch`, for 4732d5155. It damages a row under each door that deletes, and prints what the caller hears and what lies on the disk. What came of it is
  `tests/ceg_damaged_and_deleted.rs`.
