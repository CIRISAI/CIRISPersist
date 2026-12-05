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
