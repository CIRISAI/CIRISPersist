//! What a statement is found by, read from its bytes.
//!
//! This one reads nothing yet: a statement is found by its id only. The part "rows" writes the real one.
use ceg_store::types::{Reading, Rule};

/// Persist's rule for the store's index.
pub(crate) struct CegRule;

impl Rule for CegRule {
    /// Raise it with every change of [`CegRule::read`]: the index is then made again from the log.
    fn version(&self) -> u64 {
        1
    }

    fn read(&self, _statement: &[u8]) -> Reading {
        Reading::default()
    }
}
