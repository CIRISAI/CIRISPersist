//! The spaces of this device's own facts in the store, one line for each kind.
//!
//! A part that keeps a new kind asks the owner of this file for a line. A number is never used for a second kind,
//! also after the first has gone: the numbers are in the log of stores that exist.
//!
//! The store keeps two spaces for itself (`ceg_store::log::{PIECES, LOOSE}`), which no line here may name.
#![allow(dead_code)] // until the parts keep facts
use ceg_store::types::Space;

macro_rules! spaces {
    ($($(#[$words:meta])* $name:ident = $number:literal;)*) => {
        $($(#[$words])* pub(crate) const $name: Space = $number;)*
        /// Every space, with its name.
        pub(crate) const ALL: &[(&str, Space)] = &[$((stringify!($name), $name)),*];
    };
}

spaces! {
    /// How this device is set, one key for each setting that has to outlive a restart.
    DEVICE = 1;
    /// The receipts merged into a held statement after it was first held, and its new place in the feed. Key: the
    /// statement's id.
    RECEIPTS = 2;
    /// Trust edges carried over an upgrade (`local_root_edges_carried`). Key: the row's id. A new store has none.
    ROOT_EDGES = 3;
    /// Under which rows a blob was received (`local_blob_received`). Key: the blob's hash, then the row's id.
    BLOBS_RECEIVED = 4;
    /// The note that a held row is being dropped (`drop_held_row`). Key: the row's id, no value.
    ROWS_DROPPING = 5;
}

#[cfg(test)]
mod tests {
    use super::ALL;

    #[test]
    fn no_two_kinds_of_fact_share_a_space() {
        let mut numbers: Vec<_> = ALL.iter().map(|(_, n)| *n).collect();
        numbers.extend([ceg_store::log::PIECES, ceg_store::log::LOOSE]);
        numbers.sort_unstable();
        let all = numbers.len();
        numbers.dedup();
        assert_eq!(
            numbers.len(),
            all,
            "two kinds of fact in one space: {ALL:?}"
        );
    }
}
