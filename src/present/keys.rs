//! The key lane: `key_end::KeyEndRow` for [`PRow`] and the key view the
//! store supplies to every count (`WIRE_MAP.md` section 7.5; `ADOPTING.md`,
//! the key-view row of the mapping table). Lane KEYS.

use super::{Ms, PRow};

/// What the key lane reads off a row, derived once.
#[derive(Clone, Debug, Default)]
pub struct KeyFacts {}

impl super::k5::key_end::KeyEndRow for PRow {
    type T = Ms;
}
