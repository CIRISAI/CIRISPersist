//! The occurrences the kernel concludes, for the statement door.
//!
//! [`SeatsConcluded`] answers [`ConcludedOccurrences`] with
//! [`crate::ask::seats::occurrence_concluded`]: the add counted AND the seat
//! not ended, over the self roster the occurrence belongs to.
//!
//! Any error (waiting on rows not held, undecided, a row not presentable, a
//! directory failure) answers `false`: a device key is never read as the
//! person's on an error, and the statement stays Held.
//!
//! No re-entry: `occurrence_concluded` only READS the store (it gathers held
//! rows through [`crate::ask::rows`], presents them through
//! [`crate::present`] and asks the rule crate). It never calls
//! [`crate::ask::admit::admit`] or `recheck`, so it cannot ask this trait
//! again. (READ: no call to `admit`, `recheck`, `put_*` or the ingest doors in
//! `ask/seats.rs`, `ask/rows.rs` or `ask/reads.rs`.) No `NothingConcluded` cut
//! is needed.

use crate::ask::admit::ConcludedOccurrences;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;

/// [`ConcludedOccurrences`] over the kernel's answer about a person's keys.
pub struct SeatsConcluded<'d> {
    dir: &'d dyn FederationDirectory,
}

impl<'d> SeatsConcluded<'d> {
    /// Ask over `dir`.
    #[must_use]
    pub fn new(dir: &'d dyn FederationDirectory) -> Self {
        Self { dir }
    }
}

#[async_trait::async_trait]
impl ConcludedOccurrences for SeatsConcluded<'_> {
    async fn is_concluded(&self, occurrence_row_id: &RowId) -> bool {
        matches!(
            crate::ask::seats::occurrence_concluded(self.dir, occurrence_row_id).await,
            Ok(true)
        )
    }
}
