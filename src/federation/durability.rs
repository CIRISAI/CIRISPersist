//! v53.0.0 (CIRISPersist#963, CC 6.1.5.3) — **durability at every tier.**
//!
//! Before this release the target-replication model ran only at `community`
//! and wider: `self` / `family` bytes projected `SelfOwn`, so only the
//! producer advertised them and a family's other devices never
//! held-and-forwarded — no rarest-first, no repair, no measurable target on
//! the tier that carries a family's photos. CC 6.1.5.3 makes the machinery
//! available at every tier, bounded to the content's own audience.
//!
//! What persist owns here, and nothing more:
//!
//! - **the projection cell**: [`projection_for`](super::namespace::projection_for)
//!   resolves `FountainContent` at `self` / `family` to `Cohort`, and
//!   [`resolve_projection_recipients`](super::namespace::resolve_projection_recipients)
//!   answers that plane from the content's AUDIENCE. That one verb is both
//!   halves of a within-cohort holding claim: who a holding may be advertised
//!   to, and whose holding claim a node admits (the claimant must be in the
//!   same set). There is no second holding-claim predicate.
//! - **the audience of a stored blob**, [`content_audience`]: the S1 resolver
//!   ([`audience_nodes`](super::replication_audience::audience_nodes)) over
//!   the row's own provenance — never a sender's assertion — and, for shared
//!   plaintext, over every room the bytes were written into (V184).
//! - **the target**, [`durability_mode`]: below the §R-policy feasibility
//!   floor `C₁ = N + K` every audience node holds the full blob; at or above
//!   it the fountain tuple applies.
//! - **the deficit**, [`durability_deficit`]: the audience nodes with a live
//!   `here` custody report (CIRISPersist#942's fold, never re-derived) and the
//!   rest.
//!
//! **Consent is supreme** (CC 6.1.5.3 "What is unchanged"): the audience is
//! the claimed nodes under their owners' allow lists, so a node a cohort is
//! denied on is in no set computed here — not a target, not a deficit. A
//! deficit is reported; nothing here widens a set to meet it.

use std::collections::BTreeSet;

use super::FederationDirectory;

/// How content of a given audience is placed (CC 6.1.5.3 "The target at
/// every tier").
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurabilityMode {
    /// The audience is smaller than `N + K`: a symbol spread cannot be one
    /// per peer, so **every audience node holds the full blob** and the
    /// replication factor is the audience size. Most families.
    Full,
    /// The audience is `N + K` nodes or more: the §R-policy tuple (or the
    /// producer's declared tuple) applies.
    Tuple,
}

/// **The target mode for an audience of `audience_size` nodes**, given the
/// content's `n_plus_k` (the producer's declared tuple, else
/// [`DEFAULT_FEASIBILITY_FLOOR`]). Strictly *smaller than* `N + K` is
/// [`DurabilityMode::Full`]; exactly `N + K` is a feasible spread.
#[must_use]
pub fn durability_mode(audience_size: usize, n_plus_k: usize) -> DurabilityMode {
    if audience_size < n_plus_k {
        DurabilityMode::Full
    } else {
        DurabilityMode::Tuple
    }
}

#[cfg(test)]
mod tests {
    use super::*;
}
