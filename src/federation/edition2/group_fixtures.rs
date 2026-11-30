//! v62.0.0 (wave T1) — **the edition-2 twins of the typed-plane builders.**
//!
//! The typed-plane builders (`tier_ingest::test_support::sign_family`,
//! `sign_community`, `sign_{family,community}_membership_{revocation,
//! widening}`, `sign_*_by_consensus`, `*_naming_held`) return earlier-form
//! `Signed*` structs. Each function here turns one of those structs into the
//! edition-2 statements it is: the payload ([`super::group::roster_payload`],
//! [`super::group::membership_payload`]) signed once per signer (the
//! struct's authority, then each co-signer), so a held test keeps its
//! builder and swaps `dir.put_family(s)` for
//! `put_voices(dir, &family_voices(&s, 1, None, at)).await`.
//!
//! Ids follow E0's fixture model (`fixture_switch`): a key id in the struct
//! is a SEED or an identity-ref E0 minted; the statement carries
//! `kid_or_keep(..)` of it, and each signer signs with `signing_key(..)`.
//! So the typed row lands under `kid(seed)`: assert with `e2::kid(..)`.
//!
//! A membership change names the roster version it is counted over
//! (`refs.head`, required by CC's payload table): pass the row id of the
//! roster's statement ([`row_id_of`]).

use ciris_crypto::composite::CompositeSigningKey;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{identity_ref, sign_row_statement, thumbprint};
use ciris_verify_core::namespace_match;

use super::ingest::{put_statement, StatementOutcome, INGEST_TIER};
use super::names::RowId;
use crate::federation::group_plane::GroupKind;
use crate::federation::types::{
    Community, CommunityMember, Family, FamilyMember, RosterCosignature, SignedCommunity,
    SignedCommunityMembershipRevocation, SignedCommunityMembershipWidening, SignedFamily,
    SignedFamilyMembershipRevocation, SignedFamilyMembershipWidening,
};
use crate::federation::{Error, FederationDirectory};

/// Sign a group payload as `key`'s voice: row type `scores`, the family's
/// header id (`namespace_match::family_id` of `family_prefix`), `sub` the
/// row's subject.
///
/// # Panics
/// A payload with no `asserted_at`.
#[must_use]
pub fn sign_group_payload(
    key: &CompositeSigningKey,
    sub: &str,
    family_prefix: &str,
    payload: &Value,
) -> Vec<u8> {
    let iss = identity_ref(&thumbprint(key.public_key()));
    sign_row_statement(
        key,
        &iss,
        sub,
        "scores",
        &namespace_match::family_id(family_prefix),
        payload,
        vec![],
    )
    .expect("group_fixtures: sign a group statement")
}

/// The row id every voice of `statement` shares (a counted row).
///
/// # Panics
/// Not a row statement.
#[must_use]
pub fn row_id_of(statement: &[u8]) -> RowId {
    RowId::of_statement(statement).expect("group_fixtures: not a row statement")
}

/// Put each voice through the one entry (`ingest::put_statement`, tier
/// `federation`), in order; the last outcome. The first refusal returns.
///
/// # Errors
/// The first refusal.
///
/// # Panics
/// No voice given.
pub async fn put_voices<D: FederationDirectory + ?Sized>(
    dir: &D,
    voices: &[Vec<u8>],
) -> Result<StatementOutcome, Error> {
    let mut last = None;
    for v in voices {
        last = Some(put_statement(dir, v, None, INGEST_TIER).await?);
    }
    Ok(last.expect("group_fixtures: put_voices of no voice"))
}

// ── The typed-struct twins (E0's seed model) ──────────────────────────────

fn voices_with(
    keys: &[CompositeSigningKey],
    f: impl Fn(&[&CompositeSigningKey]) -> Vec<Vec<u8>>,
) -> Vec<Vec<u8>> {
    let refs: Vec<&CompositeSigningKey> = keys.iter().collect();
    f(&refs)
}

// ── The `*_naming_held` twins ─────────────────────────────────────────────
