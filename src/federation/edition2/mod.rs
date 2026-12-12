//! v62.0.0 (slice E2a, CIRISPersist#1274; CC rc20 `0c9e17c`, "nothing
//! carries, clean mesh") — **the edition-2 wire.**
//!
//! A row of this edition is one or more `COSE_Sign1` statements over one
//! deterministically encoded payload, signed with the composite ML-DSA-65 +
//! Ed25519 (CC 2.6.1, 2.6.1.7). Persist reads it with CIRISVerify 23.3.0's
//! edition-2 reader and family matcher ([`ciris_verify_core::edition2`]); it
//! does not re-implement either. What persist adds is the door around them:
//!
//! | piece | module |
//! |---|---|
//! | the door: input form, Verify's verdict, family rules, edition-1 row-refs, the node-computed row id | [`door`] |
//! | the row id and what a row names, for the kernel adapter (`Row::names()`) | [`names`] |
//! | key liveness, only from edition-2 `key:record`s, ended only by the three revokers | [`liveness`] |
//! | the genesis bundle's generic parts (object verify, object id, version / prev, every holder) | [`genesis`] |
//! | the statement store's shape (the E2b baseline's `ceg_statements`, `ceg_row_names`) | [`store`] |
//! | one rule set, two codecs: the statement mapped onto persist's typed row and its gates | [`ingest`] |
//! | the read models: an edition-2 key and its honoured revocations projected into `federation_keys` / `federation_revocations`; the cross-form refusal | [`projection`] |
//! | producing: an edition-2 row or object signed with persist's own composite signer | [`produce`] |
//! | the accord's halt and invocation door over Verify's halt reader (one holder's statement latches; dedup by invocation_id / nonce) | [`halt`] |
//! | the payload members of each mapped family (the source of `docs/EDITION2_PAYLOADS.md`) | [`payloads`] |
//! | the group planes: a `group:roster` version and a counted membership change judged by the typed group doors, counted over every voice (v62.0.0, wave T1) | [`group`] |
//! | a recovery key refused as a signer by its key material (CC 4.2.6) | [`recovery_signer`] |
//! | the `identity:occurrence` bind (two voices, the typed occurrence table) and the key-of-issuer check's occurrence arm | [`occurrence`] |
//! | the remaining families with a typed table (occurrence revocation, revocation, takedown notice, custody report, key grant, delivery receipt, cosign state) landed through the JSON form's own door, counted voices included (v62.0.0, wave T2) | [`typed`] |
//! | a seat's transit key moved only by a counted `transport:canonical_rebind` of the bundle's holders (v62.0.0, wave W1) | [`transport_rebind`] |
//! | a trust-root community counted over the genesis bundle in force: holders as founders, the birth's count, a founders' link's voices (v62.0.0, wave W1) | [`trust_root_group`] |
//!
//! **The rule this module keeps (CC 2.6.1.12).** A node of this form reads and
//! writes this form only. An object of the earlier form (CC 8.11, a JSON object
//! signed over its JCS image) offered at an edition-2 door is refused by name
//! ([`token::EARLIER_FORM_OBJECT`]), never parsed for standing; a `row-ref` of
//! edition 1 is refused by name ([`token::ROW_REF_EDITION_1`]). A row is
//! stored under the row id THIS node computes from the bytes, never under an
//! id a peer offers ([`token::ROW_ID_MISMATCH`]).

// v62.0.0 (F0-cp5) — the one directory-backed composite verifier.
/// v62.0.0 (C5-fix3) — the one composite key / signature half split.
pub mod composite;
pub mod composite_verify;
pub mod door;
pub mod emit;
#[cfg(any(test, feature = "test-anchor"))]
pub mod fixture_genesis;
#[cfg(any(test, feature = "test-anchor"))]
pub mod fixture_genesis_custody;
// v62.0.0 (C4-fix, ceremony gap 3) — the REAL July holders' YubiKey PIV
// custody evidence (public certificates and keys), for I2390–I2393.
#[cfg(test)]
pub(crate) mod fixture_genesis_real_custody;
#[cfg(any(test, feature = "test-anchor"))]
pub mod fixture_occurrence;
#[cfg(any(test, feature = "test-anchor"))]
pub mod fixture_switch;
// v62.0.0 (RL-fix1, ruling (B)) — accord rows a rootless node skips, and the
// feed watermarks it re-pulls from once rooted.
pub mod accord_rescan;
// v62.0.0 (RL-fix2) — first contact by node code: the local dial hint, the
// checked pre-seal admission and the post-seal owner check.
pub mod contact;
pub mod fold;
// v62.0.0 (wave W1b) — a ROOTED edition-2 trust root, for any test.
#[cfg(any(test, feature = "test-anchor"))]
pub mod fixture_trust_root;
pub mod genesis;
pub mod group;
#[cfg(any(test, feature = "test-anchor"))]
pub mod group_fixtures;
// v62.0.0 (GID-prod) — the derived group id: one module, swapped for Verify
// 23.5.1's export at the pin step.
pub mod group_id;
pub mod group_serve;
pub mod halt;
// v62.0.0 (HEAD-1; CC 2.4.1.1) — the head rule: which head a row names.
pub mod head_rule;
pub mod index_reads;
pub mod ingest;
pub mod liveness;
pub mod names;
pub mod occurrence;
pub mod payloads;
/// v62.0.0 (PR-fix1; CC 3.2 T8) — is this peer Rooted for this reader.
pub mod peer_rooting;
pub mod produce;
pub mod projection;
pub mod recovery_signer;
// v62.0.0 (CONTENT-A3) — which rows are a room's content (R1): one
// predicate, a constant list until the family table carries the column.
pub mod room_content;
// v62.0.0 (P10; CC rc21 2.7.11) — SCITT receipts (RFC 9942, label 394) held
// with their statements; the receipt leg of running admitted code.
pub mod receipts;
// v62.0.0 (AU-fix1; CC rc21 2.7.11) — the host's whole answer for a unit an
// `admission:unit` row admits: concluded, in lease, not withdrawn, signers
// persons, standing at this host, and the receipt.
pub mod admission_unit;
// v62.0.0 (v62 P8-fix5; CC 2.6.1.9, 2.7.3, 4.4.3.19) — a second signer's
// voice over a held row, in any role K2's resolver names: list (by the
// awaited key), draft, voice, submit, outcome.
pub mod second_signer_voice;
/// v62.0.0 (KR-fix14) — the one signature self-check of an assembled
/// statement, shared by the per-row ceremony self-checks.
pub mod self_check;
pub mod serve;
// v62.0.0 (F0-cp8) — the closed registry of signing domains (CC 2.6.1.7).
pub mod signing_domain;
pub mod standing;
pub mod store;
pub mod transport_rebind;
pub mod trust_root_group;
pub mod typed;
#[cfg(any(test, feature = "test-anchor"))]
pub mod typed_fixtures;
// v62.0.0 (VD-step1) — the one row-state verdict: "is this row concluded".
pub mod verdict;
pub mod voices;

#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod accord_roster_invariants;
#[cfg(test)]
mod ceremony_halt_invariants;
#[cfg(test)]
mod contact_invariants;
#[cfg(test)]
mod fixture_genesis_invariants;
#[cfg(test)]
mod halt_fixture;
#[cfg(test)]
mod halt_invariants;
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod halt_lifecycle_invariants;
#[cfg(test)]
mod open_legacy_invariants;
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod recovery_halt_invariants;
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod standing_halt_invariants;

pub use ciris_verify_core::edition2::Digest32;

/// The refusal tokens of the edition-2 door. Each is a
/// [`super::malformed_row`] reason, so a refusal is the typed, terminal
/// `federation_malformed_row` (Python `ValueError`) with this reason; a
/// statement that waits on a key is the retryable
/// `federation_attester_key_unknown` instead.
pub mod token {
    pub use super::super::malformed_row::{
        EDITION2_EARLIER_FORM_OBJECT as EARLIER_FORM_OBJECT,
        EDITION2_FAMILY_INVALID as FAMILY_INVALID, EDITION2_NOT_A_ROW as NOT_A_ROW,
        EDITION2_ROW_ID_MISMATCH as ROW_ID_MISMATCH,
        EDITION2_ROW_REF_EDITION_1 as ROW_REF_EDITION_1,
        EDITION2_STATEMENT_INVALID as STATEMENT_INVALID, KEY_RECORD_OUT_OF_WINDOW, KID_NOT_OF_ISS,
    };
}
