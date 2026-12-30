//! **All tests of the store that draw at random draw from here.** Each has its fixed seeds, so a red run can be had again; and with `SHIFT=n` in the
//! environment all of them are others. The sound code has to pass under `SHIFT` 0 to 15 before a commit is named (`design/ceg-store/step2/shifts.py`).

/// This seed, moved by `SHIFT`. Without it, or with 0, it is the seed itself.
///
/// # Panics
/// If `SHIFT` is no number: a run that says it was shifted and was not is worse than none.
#[must_use]
pub fn shifted(seed: u64) -> u64 {
    let by = std::env::var("SHIFT").map_or(0, |n| n.parse().expect("SHIFT is a number"));
    seed.wrapping_add(0x9E37_79B9_7F4A_7C15_u64.wrapping_mul(by))
}
