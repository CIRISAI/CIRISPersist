//! v62.0.5 — **WHO A ROW'S SIGNER SPEAKS FOR, AT THAT ROW** (CC C1.8): the
//! Kernel's `consent_state::party_of` over the seat lane's one reading
//! ([`SeatReading`]), exactly as capacity consent reads a row's party
//! ([`super::consent`]). Edge's MLS door compares PERSONS, each read at its
//! own row: the party an `mls:*` row's signer speaks for AT THAT ROW must equal
//! the party the leaf's `mls:leaf_vouch` signer speaks for AT THE VOUCH. A
//! head read would drop an evicted device, so it is never one.
//!
//! The rows gathered: `row` with its past, and the signer's key lane (its
//! records, its revocation, the occurrence rows naming it: an evicted
//! device's included). Nothing here decides a rule.

use super::claims::SeatReading;
use super::seats::{self, AskError};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::consent_state::party_of;
pub use crate::present::k5::consent_state::Party;
use crate::present::Key;

/// **The party `signer` speaks for at the held row `row`** (Kernel
/// `party_of`): `Person(p)` where the person reading at `row` (inclusive) names
/// one, else `Unresolved(signer)`. An agent's key is itself, never its owner;
/// a voice's room key is the voice.
///
/// # Errors
/// [`AskError::Waiting`] where `row` (or a row its past names) is not held;
/// as [`seats::presented_over`].
pub async fn party_at<D>(dir: &D, signer: &Key, row: &RowId) -> Result<Party<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let p = seats::presented_with_identities(dir, vec![*row], signer).await?;
    let law = p.law();
    p.read(|sc, spec| {
        let kv = spec.key_view.ok_or(AskError::Undecided {
            what: "the seat lane concluded with no key view",
        })?;
        let rd = SeatReading { sc, law, spec, kv };
        Ok(party_of(&rd, signer, row))
    })
}

/// v62.0.5 (CC R1, M10.6) — **THE ROWS AN END OF A KEY NAMES in
/// `refs.trusted_through`**: the newest rows of `key` held good, at most 64.
///
/// An eviction of `key` from a self roster, a revocation of it, or a
/// resignation names them: a row `key` signed counts for its person, for a
/// reader that HOLDS the end, only where it is among the end's ancestors or
/// is named (or in the past of a named row). So the ones to name are the
/// TIPS of `key`'s own held rows: each row `key` signed that no other row
/// `key` signed has in its past (a consent series' `prev` chain carries the
/// rest). Computed from the rows held, as
/// [`super::consent::consent_refs`] is, so no host assembles it. Past 64 tips
/// the newest 64 by stated instant (then id) are kept; the door admits no more.
/// Sorted by row id.
///
/// A row that ends `key` itself (an eviction, a revocation, a resignation of
/// it) is not a row held good: it is excluded.
///
/// # Errors
/// As [`super::rows::Scan::of`] and [`super::rows::load_row`].
pub async fn trusted_through_of<D>(dir: &D, key: &Key) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use super::rows::{self, Loaded};
    use std::collections::BTreeSet;
    /// The most tips a `refs.trusted_through` names.
    const MAX: usize = crate::federation::edition2::produce::TRUSTED_THROUGH_MAX;
    let scan = rows::Scan::shared(dir).await?;
    let ends = |f: &str| {
        f.starts_with("identity:occurrence_revocation")
            || f.starts_with("key:revocation")
            || f.starts_with("membership:resignation")
    };
    let mine: BTreeSet<RowId> = scan
        .rows
        .iter()
        .filter(|(_, r)| r.keys.contains(key) && !ends(&r.family))
        .map(|(id, _)| *id)
        .collect();
    let mut tips: Vec<RowId> = Vec::new();
    for id in &mine {
        // a tip: no other row of the key has this one in its past
        let after = scan.descendants(&BTreeSet::from([*id]));
        if !after.iter().any(|d| d != id && mine.contains(d)) {
            tips.push(*id);
        }
    }
    if tips.len() > MAX {
        let mut dated: Vec<(i64, RowId)> = Vec::new();
        for id in &tips {
            if let Loaded::Row(r) = rows::load_row(dir, id).await? {
                dated.push((r.asserted_at_ms, *id));
            }
        }
        dated.sort_unstable_by(|a, b| b.cmp(a));
        dated.truncate(MAX);
        tips = dated.into_iter().map(|(_, id)| id).collect();
    }
    tips.sort_unstable();
    Ok(tips)
}
