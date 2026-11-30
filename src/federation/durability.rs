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

use super::types::cohort_scope as cs;
use super::{Error, FederationDirectory};

/// The shipped fountain tuple's source-symbol count `N` (CC 6.1.5 §R-policy,
/// restating CIRISEdge `DEFAULT_N_SOURCE`). CC restates the constant; it does
/// not define it, and neither does persist — this is the default a caller
/// uses when the content declares no tuple of its own.
pub const DEFAULT_N_SOURCE: usize = 20;

/// The shipped fountain tuple's repair-symbol count `K` (CC 6.1.5 §R-policy,
/// restating CIRISEdge `DEFAULT_K_REPAIR`).
pub const DEFAULT_K_REPAIR: usize = 6;

/// `C₁ = N + K` at the shipped tuple: the feasibility floor — a
/// one-symbol-per-peer spread of `N + K` distinct symbols needs that many
/// peers (CC 6.1.5 §R-policy derivation).
pub const DEFAULT_FEASIBILITY_FLOOR: usize = DEFAULT_N_SOURCE + DEFAULT_K_REPAIR;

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

/// Who a stored blob's content reaches, or why it cannot be said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentAudience {
    /// The commons, or a public group: every peer. No deficit is enumerable.
    Everyone,
    /// Exactly these claimed nodes (possibly none).
    Nodes(BTreeSet<String>),
    /// The row names no group its scope needs (a `family` / room row with no
    /// group key), or no author for `self` content: the audience cannot be
    /// resolved from the row, and nothing is reported as a target.
    Unresolvable,
}

/// The deficit's audience, as far as it can be enumerated.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "nodes")]
pub enum DeficitAudience {
    /// Exactly these claimed nodes.
    Nodes(Vec<String>),
    /// The commons or a public group: every peer, so no deficit is
    /// enumerable here (the §R-policy tuple governs).
    Everyone,
    /// The row's provenance names no group its scope needs: nothing is a
    /// target, and nothing is reported missing.
    Unresolvable,
}

/// **The durability deficit of one blob** (CC 6.1.5.3): its audience, the
/// audience nodes with a LIVE `here` custody report, and the rest.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DurabilityDeficit {
    /// Lowercase hex of the at-rest sha256.
    pub sha256_hex: String,
    /// The content's audience.
    pub audience: DeficitAudience,
    /// Audience nodes whose custody verdict is `here` (S2's fold: a live
    /// report, 72 h at the reader's clock). Sorted.
    pub live_here: Vec<String>,
    /// Audience nodes that are not `here`: `received`, `none`, `unknown`, or a
    /// lapsed report. Sorted. A node outside the audience is never listed.
    pub missing: Vec<String>,
    /// Full-blob or tuple placement for this audience (`None` when the
    /// audience is not enumerable, or the blob is withheld).
    pub mode: Option<DurabilityMode>,
    /// v55.0.0 (CIRISEdge v55) — the takedown notice that withholds the blob
    /// ([`steward_purge::purge_withheld`](super::steward_purge::purge_withheld)).
    /// A withheld blob is NOT deficit and is never repaired: `missing` and
    /// `live_here` are empty and `mode` is `None`; the audience stays, so an
    /// operator sees whose content it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<String>,
}

/// v54.0.0 (Codex round 2 on PR #1050) — two rooms' audiences as one: any
/// room that reaches everyone makes the content reach everyone; node sets
/// union; a room whose audience cannot be resolved adds no node, and the
/// union is unresolvable only when no room resolves.
fn union_audience(acc: Option<ContentAudience>, room: ContentAudience) -> ContentAudience {
    match (acc, room) {
        (None, r) => r,
        (Some(ContentAudience::Everyone), _) | (Some(_), ContentAudience::Everyone) => {
            ContentAudience::Everyone
        }
        (Some(ContentAudience::Nodes(mut a)), ContentAudience::Nodes(b)) => {
            a.extend(b);
            ContentAudience::Nodes(a)
        }
        (Some(ContentAudience::Nodes(a)), ContentAudience::Unresolvable)
        | (Some(ContentAudience::Unresolvable), ContentAudience::Nodes(a)) => {
            ContentAudience::Nodes(a)
        }
        (Some(ContentAudience::Unresolvable), ContentAudience::Unresolvable) => {
            ContentAudience::Unresolvable
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// I413 / I414 (unit) — the boundary on both sides, with the shipped
    /// tuple written as a LITERAL (20 + 6), not derived from the consts.
    #[test]
    fn the_small_audience_rule_switches_at_exactly_n_plus_k() {
        assert_eq!(DEFAULT_FEASIBILITY_FLOOR, 26, "CC 6.1.5: C1 = N + K = 26");
        assert_eq!(durability_mode(0, 26), DurabilityMode::Full);
        assert_eq!(durability_mode(1, 26), DurabilityMode::Full);
        assert_eq!(durability_mode(25, 26), DurabilityMode::Full, "I413");
        assert_eq!(durability_mode(26, 26), DurabilityMode::Tuple, "I414");
        assert_eq!(durability_mode(27, 26), DurabilityMode::Tuple);
        // a producer's declared tuple moves the floor with it
        assert_eq!(durability_mode(9, 10), DurabilityMode::Full);
        assert_eq!(durability_mode(10, 10), DurabilityMode::Tuple);
    }
}
