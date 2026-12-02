//! v55.0.0 (CIRISPersist#1007) to v62.0.3: **the duty holder's takedown,
//! the CC tables.** The door itself lives on the v62 statement layer
//! ([`crate::ask::takedown`]): the notice is a `takedown_notice:{basis}:v1`
//! row ([`crate::ask::produce::takedown_notice`]), whether it is in force is
//! the rule crate's answer ([`crate::ask::seats::takedown_reading`]), and the
//! tombstone is this node's own record of executing it.
//!
//! v62.0.3 (lane-takedown): DELETED here, persist's own decisions the rule
//! crate now answers: `verify_takedown_authority` / `takedown_authority` /
//! `content_binding` (who holds `takedown` over the content),
//! `check_takedown_notice_row_admission`, `takedown_reversal` /
//! `is_reversal_of` / `review_holders_of_content` (whether a ruling reverses
//! and who holds `review`), and the Attestation-era plumbing around them
//! (`takedown_terms`, `notice_row_shape`, `TakedownNotice`, `TakedownTerms`,
//! `TakedownReport`, `record`, `hold_notice_row`, `content_dep`). What stays
//! is CC 3.3.2 / CC 4.5.3's tables: the bases and what each does to the bytes.

use serde::{Deserialize, Serialize};

/// The `subject_kind` of a takedown notice Contribution (CC 3.3.2).
pub const TAKEDOWN_NOTICE_SUBJECT_KIND: &str = "takedown_notice";

/// CC 4.5.3's immediate-removal bases, by wire string: no counter notice, and
/// a reachable holder MUST destroy the bytes on receipt.
pub const IMMEDIATE_REMOVAL_BASES: &[&str] = &[
    "tvec_terrorist",
    "ncmec_csam",
    "gifct_cip",
    "perceptual_hash_csam",
    "court_order",
];

/// The expeditious-with-counter-notice bases and their counter-notice
/// windows in days (the cirisnode `LegalBasis::counter_notice_window_days`
/// defaults, CEG 0.3 §5.6.8.4).
pub const COUNTER_NOTICE_BASES: &[(&str, i64)] = &[
    ("dmca512", 10),
    ("dsa_article16", 14),
    ("osa_illegal_content", 14),
    ("community_standards", 30),
];

/// v60.0.0 (CIRISPersist#803, CC 3.1.1) — the `takedown_notice:{basis}:v1`
/// family stem: a notice is a `scores` row on it.
pub const NOTICE_DIMENSION_PREFIX: &str = "takedown_notice:";

/// The notice row's dimension for `basis`.
#[must_use]
pub fn notice_dimension(basis: &str) -> String {
    format!("{NOTICE_DIMENSION_PREFIX}{basis}:v1")
}

/// The `{basis}` of a `takedown_notice:{basis}:v1` dimension, or `None`.
#[must_use]
pub fn notice_basis_of_dimension(dimension: &str) -> Option<&str> {
    let rest = dimension.strip_prefix(NOTICE_DIMENSION_PREFIX)?;
    let basis = rest.strip_suffix(":v1")?;
    (!basis.is_empty() && !basis.contains(':')).then_some(basis)
}

/// The age-gate basis: an age-assurance gate, not a removal.
pub const AGE_GATE_BASIS: &str = "avmsd_age_inappropriate";

/// What a takedown basis does to the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TakedownDisposition {
    /// Tombstone, and destroy the bytes on receipt (CC 4.5.3).
    DestroyOnReceipt,
    /// Tombstone (the bytes are withheld at once), and hard-delete them after
    /// the counter-notice window.
    WithholdThenDelete {
        /// The window, in days.
        window_days: i64,
    },
    /// No tombstone: the receiver's display gate filters (CEG §8.1.10).
    AgeGate,
}

/// The disposition of a `legal_basis` wire string, or `None` for a string
/// outside the closed set. `steward_purge` is not a takedown basis: it is
/// the trust root's cosigned purge (`steward_purge::purge_rows`).
#[must_use]
pub fn basis_disposition(legal_basis: &str) -> Option<TakedownDisposition> {
    if IMMEDIATE_REMOVAL_BASES.contains(&legal_basis) {
        return Some(TakedownDisposition::DestroyOnReceipt);
    }
    if legal_basis == AGE_GATE_BASIS {
        return Some(TakedownDisposition::AgeGate);
    }
    COUNTER_NOTICE_BASES
        .iter()
        .find(|(b, _)| *b == legal_basis)
        .map(|(_, d)| TakedownDisposition::WithholdThenDelete { window_days: *d })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// I1170 (unit) — the notice dimension's `{basis}` is one non-empty
    /// segment between the stem and `:v1`.
    #[test]
    fn i1170_the_notice_dimension_names_one_basis() {
        assert_eq!(
            notice_basis_of_dimension("takedown_notice:dmca512:v1"),
            Some("dmca512")
        );
        for d in [
            "takedown_notice::v1",
            "takedown_notice:a:b:v1",
            "takedown_notice:dmca512",
            "takedown_notice:dmca512:v2",
            "moderation:dmca512:v1",
        ] {
            assert_eq!(notice_basis_of_dimension(d), None, "{d}");
        }
        assert_eq!(
            notice_dimension("ncmec_csam"),
            "takedown_notice:ncmec_csam:v1"
        );
    }
}
