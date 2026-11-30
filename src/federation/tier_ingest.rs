//! Federation-tier ingest admission gate — PQC-mandatory hybrid-signature
//! verification at the bulk per-trace store/replicate path
//! (v9.0.0, CIRISPersist#237, CC 5.3.2.4.3.1).
//!
//! # Why this module exists
//!
//! CC 5.3.2.4.3 pins the substrate invariant
//! `tier = federation ⟹ hybrid signature present`, and CC 5.3.2.4.3.1
//! makes "present" mean **verified at the admission gate** — and binds
//! it to the **durable store + replication path, not only the
//! operational-authority gates**: *"every federation-tier attestation,
//! including the bulk per-trace / store-and-replicate path … MUST carry
//! (and a verifier MUST check on ingest) the ML-DSA-65 half exactly as a
//! key_grant does; there is no 'operational authority vs testimony leaf'
//! exemption."* Store-then-quarantine is explicitly non-conformant:
//! a substrate persisting/replicating a federation-tier row whose
//! envelope signature lacks a valid ML-DSA-65 half MUST reject it **at
//! the ingest gate**.
//!
//! Before v9.0.0, [`FederationDirectory::put_attestation`](crate::federation::FederationDirectory::put_attestation)
//! ran only [`AdmissionGate::check_federation`](crate::federation::AdmissionGate::check_federation)
//! — a trust-**threshold** check on the *key* — then INSERTed. The row's
//! envelope hybrid signature (`scrub_signature_classical` /
//! `scrub_signature_pqc`) was merely **stored**, never verified at the
//! federation-tier write/replicate path. The `tier = federation` label
//! was trusted. Hybrid-verify-at-gate existed only on
//! [`register_federation_key`](crate::Engine::register_federation_key)
//! ([`super::register`], v8.8.0) and the fountain store-path (v8.4.0) —
//! NOT on the federation-tier testimony corpus, the single most
//! forge-exposed surface in the federation (the "store at massive scale"
//! CEWP crux: content-addressing is no defense against a CRQC-era
//! adversary who breaks Ed25519, mints a backdated trace under a
//! historical key, and hashes *their own* forgery).
//!
//! [`verify_federation_tier_ingest`] closes that gap. It is the
//! federation-tier sibling of [`super::register::verify_key_registration`]
//! and shares its exact verify semantics.
//!
//! # The signing contract (byte-for-byte with `register.rs`)
//!
//! The canonical bytes the producer signed are
//! [`ceg_produce_canonicalize`](crate::verify::canonical::ceg_produce_canonicalize)`(attestation_envelope)`
//! — the same JCS/Python-compat produce gate the rest of the fabric
//! signs through (post-#871 the whole fabric is on JCS). The gate
//! cross-checks `SHA-256(canonical) == original_content_hash` first: a
//! producer that signed a *different* canonical form fails the hash
//! check with a clear error, and is **not stored** (fail-secure) —
//! exactly as [`super::register::verify_key_registration`] does.
//!
//! Verification runs in `HybridPolicy::Strict` (deleted v62.0.0):
//! **both** Ed25519 over `JCS(envelope)` AND ML-DSA-65 over the bound
//! `JCS(envelope) ‖ ed25519_sig` ([CC 3.1.2.1] bound-payload form,
//! applied inside the hybrid verifier) are REQUIRED. There is no
//! `require_hybrid: false` posture (CC 5.3.2.4.3.1) — a classical-only /
//! hybrid-pending federation-tier row is rejected.
//!
//! The signature is verified against the attester's **REGISTERED**
//! pubkeys, resolved via
//! [`lookup_public_key`](crate::federation::FederationDirectory::lookup_public_key)
//! on `attesting_key_id` — **never** against pubkeys carried on the row
//! alone. An unknown/unregistered attester ⇒ rejected (fail-secure):
//! there are no pubkeys to verify against, so the row cannot be admitted.
//!
//! # The breaking boundary — local-tier is EXEMPT
//!
//! The mandate is at the **federation admission boundary only**. A
//! `tier = local` row (producer-only authority, signature deferred per
//! CC 5.3.2.2, visible only to the producing occurrence) is a no-op for
//! this gate — non-PQC producers are confined to local-tier until they
//! complete PQC wiring. This is the v9.0.0 BREAKING change: a
//! classical-only federation-tier write that was admitted pre-v9.0.0 is
//! now non-conformant and rejected here.
//!
//! # Fail-secure
//!
//! ANY missing/invalid signature, unknown attester, or canonicalizer
//! mismatch ⇒ a typed [`Error::FederationTierUnverified`] (stable
//! `kind()` token `"federation_federation_tier_unverified"`) and the row
//! is **NOT stored**. Verify-before-mutation (AV-9). The gate composes
//! with — does not replace — the existing
//! [`AdmissionGate::check_federation`](crate::federation::AdmissionGate)
//! trust-threshold check and the node-agency gate.
//!
//! [CC 3.1.2.1]: the bound-payload form `JCS(envelope) ‖ ed25519_sig`.

use super::types::attestation_tier;
use super::{Attestation, Error, FederationDirectory};

/// Verify a federation-tier [`Attestation`]'s envelope hybrid signature
/// against the §CC 5.3.2.4.3.1 ingest gate, BEFORE any store. Generic
/// over [`FederationDirectory`] so it composes against any backend
/// (postgres, sqlite, memory) — the directory is consulted to resolve
/// the attester's REGISTERED pubkeys.
///
/// **Local-tier rows are EXEMPT** (`Ok(())` no-op): the federation
/// admission boundary is the only place authority crosses, and a
/// local-tier row MAY defer its signature (CC 5.3.2.2).
///
/// For a federation-tier row this runs the **same** verify contract as
/// [`super::register::verify_key_registration`]:
/// 1. canonicalize `attestation_envelope` through
///    [`ceg_produce_canonicalize`] and cross-check
///    `SHA-256(canonical) == original_content_hash` (canonicalizer
///    agreement, fail-secure);
/// 2. resolve the attester's registered Ed25519 + ML-DSA-65 pubkeys via
///    [`FederationDirectory::lookup_public_key`] on `attesting_key_id`
///    (unknown attester ⇒ reject);
/// 3. `verify_hybrid` (deleted v62.0.0) under `HybridPolicy::Strict` (deleted v62.0.0) — both halves
///    REQUIRED.
///
/// On success returns `Ok(())`; the caller then stores the row. On ANY
/// failure the caller MUST NOT store the row: a signature that does not
/// verify is [`Error::FederationTierUnverified`] (terminal); an attester
/// this node holds no Key row for is [`Error::AttesterKeyUnknown`]
/// (v54.1.0, CIRISPersist#1042 — retryable after the key plane).
pub async fn verify_federation_tier_ingest<F>(directory: &F, row: &Attestation) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    // Local-tier rows are EXEMPT (CC 5.3.2.2 deferred signature) — the
    // mandate is at the federation admission boundary only.
    if row.tier != attestation_tier::FEDERATION {
        return Ok(());
    }
    verify_row_hybrid_signature(directory, row).await
}

/// v12.6.0 (CIRISPersist#171, §10.1.3 transit-not-rest) — verify an
/// [`Attestation`] row's envelope bound-hybrid signature **regardless of
/// tier**. This is the tier-agnostic core [`verify_federation_tier_ingest`]
/// runs for federation rows; the §10.1.3 subject-side revocation transit
/// gate ([`super::admission::check_local_tier_eligibility`] /
/// [`super::admission::check_consent_record_admission`]) runs it on a
/// **local-tier** row so a subject revocation may *transit* the local write
/// path only if its bound-hybrid signature verifies (the operator decision:
/// accept on VALID crypto, never on an unsigned/forged revocation).
///
/// Same verify contract as the federation ingest gate: canonicalize the
/// envelope, cross-check `SHA-256(canonical) == original_content_hash`,
/// resolve the attester's REGISTERED pubkeys, `verify_hybrid` (deleted v62.0.0) under
/// `HybridPolicy::Strict` (deleted v62.0.0) (both Ed25519 + ML-DSA-65 REQUIRED; PQC
/// mandatory). ANY failure ⇒ [`Error::FederationTierUnverified`],
/// fail-secure, row NOT stored.
pub async fn verify_row_hybrid_signature<F>(directory: &F, row: &Attestation) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    // v62.0.0 (slice E2a, CIRISPersist#1274; CC 2.6.1.7) — a row carrying an
    // edition-2 statement is proven by that statement's composite signature,
    // re-verified here against the edition-2 key plane, and the row must be
    // exactly the statement's projection.
    // v62.0.0 (slice J0; CC 2.6.1.12) — every arm below is an earlier-form
    // verification. A row whose attester or scrubber is an edition-2 key (its
    // `federation_keys` row is the edition-2 projection, a read model) is
    // refused by name, before any arm reads that row's pubkeys.
    super::edition2::projection::refuse_edition2_row_signer(directory, "attestation", row).await?;
    // v58.0.0 (CIRISPersist#991, CC 3.1.3) — a key-plane row's signature is
    // its signed object's own, over the object's own bytes; the row is a pure
    // function of that object. The family's rule, not the generic one
    // (`key_plane::verify_plane_row`).
    if super::key_plane::verify_plane_row(directory, row).await? {
        return Ok(());
    }
    // v61 (CIRISPersist#991) — a group-plane row is minted from the signed
    // object it carries, under the same rule; its co-signatures are the
    // object's, over the object's own bytes.
    // v62.0.0 (WD-fix7) — the self-roster proposal row (minted, earlier form)
    // is retired: no door stores one, so its signature rule went with it.
    // v61.3.0 (CIRISPersist#1252) — a cosign row is minted from the event it
    // carries; its one statement is over the event's own signing bytes.
    // v59.0.0 (CIRISPersist#1104) — a legacy occurrence revocation's carrier
    // is minted from the framed object it carries; its admission is
    // structural (`occurrence_revocation_carrier`).
    if super::occurrence_revocation_carrier::verify_carrier_row(directory, row).await? {
        return Ok(());
    }
    // v62.0.0 (F0-cp9) — the generic rule (the row's own scrubs over its own
    // envelope) is the earlier form: deleted, refused by name. No vouch
    // reaches an attestation row's scrubs.
    Err(super::edition2::door::earlier_form_signature("attestation"))
}

/// v21.0.0 (CIRISPersist#502 E1) — mechanistic admission for a replicated
/// `Revocation`: hybrid-Strict verify the scrub signature against the
/// **revoking** key's REGISTERED pubkeys. Before this, `put_revocation`
/// admitted on FK-existence + a trust-score threshold only — the scrub sig
/// was stored, never verified — so any linked peer could forge
/// `{revoked_key_id: victim, revoking_key_id: any-existing}` for a targeted
/// de-peer / trust DoS. Now the revocation must be signed by the key it
/// claims to act as, resolved from OUR directory.
///
/// # v31.0.0 (CIRISPersist#659) — the SUBJECT binds FIRST
///
/// Verifying the signature proves the revoker signed *some* envelope; it
/// proved nothing about the row that envelope arrived on. Every field the
/// substrate acts upon — `revoked_key_id` above all — was a plain column, so
/// one validly-signed revocation could be re-pasted at any subject and any
/// `revocation_id`, unboundedly often, with the producer's own signature
/// still verifying. [`check_revocation_envelope_binding`] therefore runs as
/// the FIRST statement here, ahead of the directory lookup this function
/// needs, so the refusal is a pure function of the row and cannot depend on
/// which keys this node happens to hold. Every backend's `put_revocation`
/// runs it at the very top of the door as well; it is here too so no future
/// door can acquire this plane without the binding.
///
/// [`check_revocation_envelope_binding`]: crate::federation::admission::check_revocation_envelope_binding
pub async fn verify_revocation_admission<F>(
    directory: &F,
    row: &crate::federation::types::Revocation,
) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    crate::federation::admission::check_revocation_envelope_binding(row)?;
    crate::federation::admission::check_revocation_subject(directory, row).await?;
    crate::federation::edition2::group::vouched_envelope(
        &row.revoking_key_id,
        &row.revocation_envelope,
        &row.scrub_signature_classical,
        "revocation",
    )
    .map(|_| ())
}

/// v38.5.0 (CIRISPersist#771) — **the attestation twin of
/// [`community_reput_verdict`]**: is a re-offered `attestation_id` the row we
/// already hold, or a different row wearing the same id?
///
/// Measured on the production canonical: 7,536 refusals in six hours, 428
/// distinct content hashes re-sent up to 82 times each, every one of them a
/// row the node ALREADY HELD. The plain INSERT raised a UNIQUE violation and
/// the error mapping defaulted it to `Error::Backend` — so "I already have
/// this", which is idempotent success, arrived at the sender wearing the same
/// token as "the database is broken" (`federation_backend`). The sender
/// cannot learn the row landed, so it retries forever, and the noise drowns
/// the genuine refusals that the consumer's `Duplicate` branch exists to keep
/// visible.
///
/// The line this draws is the same one the Key plane draws between
/// `AlreadyAnchoredIdentical` and `ConflictingVersion`, and the same one #758
/// drew for the roster: **identical bytes are a no-op, differing bytes under
/// an occupied id are a Conflict.** An id collision carrying different
/// content is not a duplicate — it is two rows claiming one identity, and
/// silently accepting either would be the opposite defect.
pub(crate) fn attestation_reput_verdict(
    stored_persist_row_hash: &str,
    offered_persist_row_hash: &str,
    attestation_id: &str,
) -> Result<(), crate::federation::Error> {
    if stored_persist_row_hash == offered_persist_row_hash {
        return Ok(());
    }
    Err(crate::federation::Error::Conflict(format!(
        "attestation {attestation_id} already exists with DIFFERENT content \
         (stored persist_row_hash {stored_persist_row_hash}, offered \
         {offered_persist_row_hash}) — a re-delivery of identical bytes is an \
         idempotent no-op, but a differing row under an occupied id is refused \
         (CIRISPersist#771)"
    )))
}

/// v38.2.0 (CIRISPersist#758) — **the re-put verdict for a convergent
/// community row**, spelled ONCE so the three backends cannot answer it
/// three ways (they did: sqlite and postgres refused every re-put with a PK
/// error, while memory silently OVERWROTE the stored row and its authority
/// signature — a peer's copy replacing the one this node authored).
///
/// # Why identical content is a no-op rather than an error
///
/// A community id may be DERIVED rather than minted: CIRISServer's pair
/// chat mints one deterministic community per member pair (`chat:pair:v1:` +
/// a hash of the sorted member ids), so both ends author byte-identical
/// roster content and each signs as ITSELF. Refusing that is refusing
/// convergence — the far side can never accept the peer's copy, and every
/// pair community carries a standing replication error.
///
/// # Why differing content is still a refusal
///
/// The permissive twin (`INSERT … DO NOTHING` and move on) is the opposite
/// defect: it silently accepts a DIFFERENT roster under an occupied id,
/// which is the one thing the community plane's identity has to mean. The
/// stored `persist_row_hash` decides — the same absorb-then-re-read shape
/// CIRISPersist#719 settled for `put_accord_participation`.
///
/// The authority signature is deliberately NOT part of the comparison: it
/// is a WITNESS to the row, not part of the row's identity. On an accepted
/// no-op the first-accepted signature is kept and the second is dropped
/// (see #758 for the dyad co-signature form that would retain both).
pub(crate) fn community_reput_verdict(
    stored_persist_row_hash: &str,
    offered_persist_row_hash: &str,
    community_key_id: &str,
) -> Result<(), crate::federation::Error> {
    if stored_persist_row_hash == offered_persist_row_hash {
        return Ok(());
    }
    Err(crate::federation::Error::Conflict(format!(
        "community {community_key_id} already exists with DIFFERENT content \
         (stored persist_row_hash {stored_persist_row_hash}, offered \
         {offered_persist_row_hash}) — a convergent re-put of identical content is \
         an idempotent no-op, but a differing roster under an occupied id is refused \
         (CIRISPersist#758)"
    )))
}

/// v62.0.0 (wave GC8; CC 4.5.9.1 rc21, ruling 10) — the
/// [`Error::LocationAuthorityUnauthorized`] `rule` token for *"the proof's
/// attester is not its subject"*. A DOOR refusal on the row's own bytes
/// (`authority_key_id != subject_key_id`): "no delegation mints one", so no
/// other row can change it and it is never retryable. It replaces the three
/// delegate-arm tokens (`location_authority_no_delegation_edge`,
/// `_delegation_retracted`, `_delegation_expired`), removed with the arm.
pub const LOCATION_AUTHORITY_RULE_NOT_SUBJECT: &str = "location_authority_not_subject";

/// v9.0.0 (CIRISPersist#237) — shared test-support for the
/// federation-tier ingest gate. Mirrors
/// [`super::operational::test_support`]: a deterministic-per-`key_id`
/// hybrid keypair (so a registered key and a signed attestation derived
/// from the same `key_id` match without threading an identity object
/// through every call site), plus helpers to fill a [`KeyRecord`]'s
/// pubkeys and to sign an attestation envelope. Used by the
/// `put_attestation` test fixtures on all three backends to carry REAL
/// hybrid signatures now that the federation-tier ingest gate is
/// mandatory (CC 5.3.2.4.3.1).
// v21.15.0 (CIRISPersist#536) — also compiled under `feature = "test-anchor"`
// so `operational::test_support::establish_trust_root` (a downstream fixture)
// can reuse the deterministic `sign_envelope` / `hybrid_pubkeys` derivation.
/// v31.4.0 (CIRISPersist#664) — **`pub`, not `pub(crate)`: a downstream fixture
/// must be able to register the authority whose signature it is about to make.**
///
/// `cohort::test_support::admit_family` is already `pub`, and its own doc states
/// the precondition that `authority_key_id` MUST already be registered — via
/// `register_hybrid_key`, which lived behind a `pub(crate)` module. So a consumer
/// could **sign** an `AdmitSpec` and could not **register** the key that
/// signature verifies against: a fixture that fails closed with no way to open
/// it. Four independent downstream workstreams hit that wall (#604).
///
/// The whole module widens rather than the one function, because the same wall
/// is one call away in every direction — `sign_envelope`, `seal_row_in_place`
/// (which stamps the #598 instants AND the #643 row mirror as one step),
/// `seal_revocation`, `stamp_mirror`. A consumer building a valid row needs the
/// same helpers this crate's own fixtures need, and shipping half of them is how
/// the next `pub(crate)` wall gets discovered by someone else's blocked test.
///
/// This is **test-only surface**: the `#[cfg]` is unchanged, so nothing here
/// exists in a build that has not opted into `test-anchor`. Treat it as a
/// supported contract for fixtures and as nothing else — these helpers sign with
/// deterministic test keypairs and are not a production signing path.
#[cfg(any(test, feature = "test-anchor"))]
#[allow(dead_code)]
pub mod test_support {
    use super::*;
    use crate::verify::canonical::ceg_produce_canonicalize;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use ciris_crypto::{ClassicalSigner as _, Ed25519Signer, MlDsa65Signer, PqcSigner as _};
    use sha2::{Digest, Sha256};

    /// Deterministic 32-byte seed for `key_id` — the first ≤32 bytes of
    /// the key_id over a `0x11` fill. Same shape as
    /// `register.rs::tests::signed_self_record`, so the two test corpora
    /// stay coherent.
    /// **Truncates at 32 bytes.** Two `key_id`s sharing a 32-byte prefix are
    /// therefore the SAME identity here — a real trap for a test that builds
    /// ids as `{long_tag}-victim` / `{long_tag}-attacker` and then believes it
    /// has two subjects. Put the distinguishing part FIRST, and assert the
    /// pubkeys differ (CIRISPersist#659 hit exactly this, on postgres only,
    /// where the tag carries a uuid).
    /// v62.0.0 (slice C) — the derived federation key id of every
    /// [`local_signer`] this process built, mapped to the alias it was seeded
    /// from: a fixture that co-signs AS an engine's node (its derived key id,
    /// not the alias) signs with the keys that node registered.
    fn signer_aliases() -> &'static std::sync::Mutex<std::collections::HashMap<String, String>> {
        static ALIASES: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashMap<String, String>>,
        > = std::sync::OnceLock::new();
        ALIASES.get_or_init(Default::default)
    }

    pub(crate) fn seed_for(key_id: &str) -> [u8; 32] {
        // The guard is dropped before the recursion (an `if let` scrutinee's
        // temporaries live through its block).
        let alias = signer_aliases()
            .lock()
            .expect("alias map")
            .get(key_id)
            .cloned();
        if let Some(alias) = alias {
            return seed_for(&alias);
        }
        // v62.0.0 (E0) — every identity-ref shares its first 32 bytes, so
        // seeding from one would give every key the same keypair, silently.
        // A kid `fixture_switch` minted resolves to its seed through ITS map
        // (never through the string), so every earlier-form helper here
        // (`sign_envelope`, `hybrid_pubkeys`, `local_signer`, `actor_reseal`,
        // `widen`, ...) signs with the same key the kid names; an unminted kid
        // panics.
        if key_id.starts_with("urn:") {
            let seed = crate::federation::edition2::fixture_switch::seed_of(key_id);
            if seed != key_id {
                return seed_for(&seed);
            }
        }
        assert!(
            !key_id.starts_with("urn:"),
            "seed a signer from the seed name, never from kid() ({key_id}); use \
             edition2::fixture_switch::seed_of"
        );
        let mut seed = [0x11u8; 32];
        for (i, b) in key_id.bytes().take(32).enumerate() {
            seed[i] = b;
        }
        guard_seed_collision(&seed, key_id);
        seed
    }

    /// v62.0.0 (E0 fix 7) — the seed of each name this process derived a
    /// key from → the first name seen with it.
    fn seed_names() -> &'static std::sync::Mutex<std::collections::HashMap<[u8; 32], String>> {
        static NAMES: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashMap<[u8; 32], String>>,
        > = std::sync::OnceLock::new();
        NAMES.get_or_init(Default::default)
    }

    /// v62.0.0 (E0 fix 7) — **the 32-byte trap, made loud.** A test key seeds
    /// from the FIRST 32 BYTES of its name, so two DIFFERENT names sharing
    /// those bytes (`{uuid}-owner` / `{uuid}-node-1`: a 32-char tag in front)
    /// are ONE key, and the failure surfaced far away as a refusal no one
    /// could read (L1's I1891, E0's owner == node, E7's detector == root). The
    /// derivation is unchanged (pinned keys and vectors depend on it). This
    /// panics instead, naming both names.
    ///
    /// Exempt: one name EXTENDING the other (`fp_key_id`'s `<base>-<fp>`, a
    /// witness of the truncation itself). Those deliberately name one key.
    ///
    /// # Panics
    /// Two different names, neither a prefix of the other, with one seed.
    pub(crate) fn guard_seed_collision(seed: &[u8; 32], name: &str) {
        let mut names = seed_names().lock().expect("seed-name map");
        match names.get(seed) {
            None => {
                names.insert(*seed, name.to_owned());
            }
            Some(seen)
                if seen == name || seen.starts_with(name) || name.starts_with(seen.as_str()) => {}
            Some(seen) => {
                let seen = seen.clone();
                drop(names);
                panic!(
                    "test key seed collision: {seen:?} and {name:?} share their first 32 bytes, \
                     so they are ONE key (a test key seeds from the first 32 bytes of its name). \
                     Put the role FIRST and the tag after it (`owner-{{tag}}`, not \
                     `{{tag}}-owner`)."
                );
            }
        }
    }

    /// The Ed25519 signer for `key_id` (deterministic).
    fn ed_signer(key_id: &str) -> Ed25519Signer {
        Ed25519Signer::from_seed(&seed_for(key_id)).expect("ed seed")
    }

    /// The ML-DSA-65 signer for `key_id` (deterministic), **boxed** —
    /// `MlDsa65Signer` holds the multi-KiB secret key inline, so keeping
    /// it on the heap keeps test stack frames small (several of these in a
    /// single async test frame otherwise overflow the worker stack).
    fn mldsa_signer(key_id: &str) -> Box<MlDsa65Signer> {
        Box::new(MlDsa65Signer::from_seed(&seed_for(key_id)).expect("mldsa seed"))
    }

    /// `key_id`'s registered hybrid pubkeys, base64. Use these to fill a
    /// `KeyRecord`'s `pubkey_ed25519_base64` / `pubkey_ml_dsa_65_base64`
    /// so the registered key matches what [`sign_envelope`] signs with.
    pub fn hybrid_pubkeys(key_id: &str) -> (String, Option<String>) {
        let ed_pk = B64.encode(ed_signer(key_id).public_key().expect("ed pk"));
        let mldsa_pk = B64.encode(mldsa_signer(key_id).public_key().expect("mldsa pk"));
        (ed_pk, Some(mldsa_pk))
    }

    /// v38.0.0 (CIRISPersist#721) — wrap a [`TrustGrant`] with its
    /// granter's REAL deterministic hybrid signature over the pinned
    /// signing bytes, so the door's authority gate verifies against the
    /// pubkeys [`register_hybrid_key`] registered for `trusted_by`.
    pub fn signed_trust_grant(
        mut grant: crate::federation::TrustGrant,
    ) -> crate::federation::SignedTrustGrant {
        // v61 (CC 2.6.2) — the v2 preimage carries milliseconds.
        grant.expires_at = grant
            .expires_at
            .map(crate::federation::admission::truncate_to_substrate_resolution);
        let bytes = crate::federation::admission::trust_grant_signing_bytes(&grant)
            .expect("trust grant canonicalizes");
        let sig = threshold_sign(&grant.trusted_by, &bytes);
        crate::federation::SignedTrustGrant {
            grant,
            signature_classical_base64: sig.ed25519_signature_base64,
            signature_pqc_base64: sig.mldsa65_signature_base64,
        }
    }

    /// v38.0.0 (CIRISPersist#721) — a signed trust revocation from
    /// `revoked_by`'s deterministic hybrid keys.
    pub fn signed_trust_revocation(
        key: &str,
        revoked_by: &str,
    ) -> crate::federation::SignedTrustRevocation {
        let revoked_at = crate::federation::admission::truncate_to_substrate_resolution(
            crate::host::clock::now(),
        );
        let bytes = crate::federation::admission::trust_revocation_signing_bytes(
            key,
            revoked_by,
            &revoked_at,
        )
        .expect("trust revocation canonicalizes");
        let sig = threshold_sign(revoked_by, &bytes);
        crate::federation::SignedTrustRevocation {
            key: key.to_owned(),
            revoked_by: revoked_by.to_owned(),
            revoked_at,
            signature_classical_base64: sig.ed25519_signature_base64,
            signature_pqc_base64: sig.mldsa65_signature_base64,
        }
    }

    /// #249 Cut G3 — produce a [`ThresholdSignature`](ciris_verify_core::threshold::ThresholdSignature)
    /// for `key_id` over `bytes` using `key_id`'s deterministic hybrid keypair
    /// (the same pair [`hybrid_pubkeys`] registers). The ML-DSA-65 half signs
    /// the bound message `bytes ‖ ed25519_sig` (the stripping-attack guard the
    /// threshold verifier checks). Use to drive the quorum gate in tests.
    pub fn threshold_sign(
        key_id: &str,
        bytes: &[u8],
    ) -> crate::federation::types::RetiredMemberPairSignature {
        let ed_sig = ed_signer(key_id).sign(bytes).expect("ed sign");
        let mut bound = bytes.to_vec();
        bound.extend_from_slice(&ed_sig);
        let pqc_sig = mldsa_signer(key_id).sign(&bound).expect("mldsa sign");
        crate::federation::types::RetiredMemberPairSignature {
            member_id: key_id.to_string(),
            ed25519_signature_base64: B64.encode(&ed_sig),
            mldsa65_signature_base64: Some(B64.encode(&pqc_sig)),
        }
    }

    /// v62.0.0 (JSON-cut slice B) — **the edition-2 twin of a fixture key**:
    /// a self-signed `key:record` of the composite key
    /// [`local_signer`]`(source)` signs with (its seed is
    /// [`seed_for`]`(source)`), stating `identity_type` as its identity set.
    /// Every fixture that registers a test key also holds it on the clean
    /// mesh, so a producer that signs with that test signer states rows the
    /// door admits (its kid is a key of its iss). Best effort: a directory
    /// with no statement store, or a set the end rule refuses, holds no twin.
    pub async fn register_edition2_twin<D: crate::federation::FederationDirectory + ?Sized>(
        dir: &D,
        source: &str,
        identity_type: &str,
    ) {
        use ciris_verify_core::edition2::{identity_ref, sign_row_statement, thumbprint};
        let seed = seed_for(source);
        let k = ciris_crypto::composite::CompositeSigningKey::from_seeds(&seed, &seed);
        let iref = identity_ref(&thumbprint(k.public_key()));
        let roles: Vec<&str> = identity_type.split(',').map(str::trim).collect();
        let now_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
        let end = roles
            .iter()
            .any(|r| matches!(*r, "node" | "agent"))
            .then(|| now_ms + ciris_verify_core::edition2::keys::KEY_RECORD_MAX_SECS * 1000);
        let Ok(payload) = crate::federation::edition2::emit::key_record_payload(
            k.public_key(),
            &roles,
            &iref,
            now_ms,
            end,
            None,
        ) else {
            return;
        };
        let Ok(st) = sign_row_statement(&k, &iref, &iref, "scores", "key:record", &payload, vec![])
        else {
            return;
        };
        let _ = crate::federation::edition2::ingest::put_statement(
            dir,
            &st,
            None,
            crate::federation::edition2::ingest::INGEST_TIER,
        )
        .await;
    }

    /// Build a PQC-configured [`crate::signing::LocalSigner`] whose
    /// Ed25519 + ML-DSA-65 keypair is the SAME deterministic pair as
    /// [`hybrid_pubkeys`] / [`sign_envelope`] for `key_id`. Use this to
    /// drive product code that hybrid-signs federation-tier withdraws
    /// (evict_actor / takedown handler) in tests, with `key_id`'s key
    /// registered via [`hybrid_pubkeys`] so the ingest gate verifies the
    /// emitted withdraws. `key_id` is the LocalSigner's `key_id` (the
    /// `attesting_key_id` on the emitted rows).
    ///
    /// `ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes` and
    /// `ciris_crypto::MlDsa65Signer::from_seed` derive the SAME ML-DSA-65
    /// keypair from the same seed (both feed the seed to the ml-dsa
    /// keygen), so the LocalSigner's PQC pubkey matches the registered
    /// `pubkey_ml_dsa_65_base64`; a debug_assert pins that invariant.
    pub fn local_signer(key_id: &str) -> std::sync::Arc<crate::signing::LocalSigner> {
        let seed = seed_for(key_id);
        // v62.0.0 (E0 fix 3) — register this signer's identity-ref (its
        // `federation_id`) with the fixture map, so a fixture handed the
        // engine's id (an identity-ref no `kid()` call minted) re-signs as it.
        if !key_id.starts_with("urn:") {
            let _ = crate::federation::edition2::fixture_switch::kid(key_id);
        }
        let ed = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pqc = std::sync::Arc::new(
            ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&seed, key_id)
                .expect("mldsa seed length"),
        );
        // The keyring software signer's ML-DSA-65 keypair must match the
        // ciris_crypto signer's pubkey for the same seed (so the key
        // registered via `hybrid_pubkeys` verifies the emitted sig); if it
        // ever diverged, the ingest gate would reject the emitted withdraws
        // and the eviction/takedown tests would fail loudly.
        let signer = crate::signing::LocalSigner::from_parts(
            ed,
            key_id.to_owned(),
            Some(pqc),
            Some(key_id.to_owned()),
        );
        let derived = signer.derived_key_id();
        if derived != key_id {
            signer_aliases()
                .lock()
                .expect("alias map")
                .insert(derived, key_id.to_owned());
        }
        std::sync::Arc::new(signer)
    }

    /// Hybrid-sign `envelope` (through the CEG produce canonicalizer)
    /// with `signing_key_id`'s deterministic keys. Returns
    /// `(original_content_hash, scrub_signature_classical,
    /// scrub_signature_pqc)` — exactly the three fields the
    /// federation-tier ingest gate verifies. The PQC half signs the
    /// bound payload `canonical || ed25519_sig` (CC 3.1.2.1).
    pub fn sign_envelope(
        signing_key_id: &str,
        envelope: &serde_json::Value,
    ) -> (String, String, Option<String>) {
        let ed = ed_signer(signing_key_id);
        let mldsa = mldsa_signer(signing_key_id);
        sign_envelope_with(&ed, &mldsa, envelope)
    }

    /// v47.3.0 (CIRISPersist#901) — the signers `MockYubicoCa::attest_member`
    /// derives for a member from its Ed25519 seed (the mock's ML-DSA seed is
    /// `SHA-256("ciris-mock-mldsa-seed-v1" ‖ ed_seed)`), so a fixture can
    /// scrub a row AS that member: the row then verifies against the pubkeys
    /// the member's custody chain names.
    pub fn mock_member_signers(ed_seed: &[u8; 32]) -> (Ed25519Signer, Box<MlDsa65Signer>) {
        let mldsa_seed: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"ciris-mock-mldsa-seed-v1");
            h.update(ed_seed);
            h.finalize().into()
        };
        (
            Ed25519Signer::from_seed(ed_seed).expect("mock ed seed"),
            Box::new(MlDsa65Signer::from_seed(&mldsa_seed).expect("mock mldsa seed")),
        )
    }

    /// [`sign_envelope`] with explicit signers: the hybrid scrub shape every
    /// federation-tier row carries (Ed25519 over the canonical bytes, ML-DSA
    /// over canonical ‖ ed_sig).
    pub fn sign_envelope_with(
        ed: &Ed25519Signer,
        mldsa: &MlDsa65Signer,
        envelope: &serde_json::Value,
    ) -> (String, String, Option<String>) {
        let canonical = ceg_produce_canonicalize(envelope).expect("canonicalize");
        let original_content_hash = hex::encode(Sha256::digest(&canonical));
        let ed_sig = ed.sign(&canonical).expect("ed sign");
        let mut bound = canonical.clone();
        bound.extend_from_slice(&ed_sig);
        let pqc_sig = mldsa.sign(&bound).expect("mldsa sign");
        (
            original_content_hash,
            B64.encode(&ed_sig),
            Some(B64.encode(&pqc_sig)),
        )
    }

    /// v52.0.0 (CIRISPersist#784) — the subject digest of a key registered
    /// with [`hybrid_pubkeys`]`(pubkey_source_key_id)` (as
    /// [`register_hybrid_key`] / [`register_hybrid_key_as`] do).
    pub fn subject_digest_of(pubkey_source_key_id: &str) -> String {
        let (ed, _) = hybrid_pubkeys(pubkey_source_key_id);
        crate::federation::key_digest::Sha256Ed25519Raw::from_pubkey_base64(&ed)
            .expect("fixture pubkey decodes")
            .to_hex()
    }

    /// v52.0.0 (CIRISPersist#784) — the subject digest of a key `dir` HOLDS,
    /// read from its stored pubkey (for fixtures that register keys some
    /// other way than [`hybrid_pubkeys`]).
    pub async fn held_subject_digest<D: crate::federation::FederationDirectory + ?Sized>(
        dir: &D,
        key_id: &str,
    ) -> String {
        let key = dir
            .lookup_public_key(key_id)
            .await
            .expect("lookup_public_key")
            .unwrap_or_else(|| panic!("fixture key {key_id:?} is not held"));
        crate::federation::key_digest::Sha256Ed25519Raw::from_pubkey_base64(
            &key.pubkey_ed25519_base64,
        )
        .expect("fixture pubkey decodes")
        .to_hex()
    }

    /// v31.0.0 (CIRISPersist#659) — **seal a [`Revocation`](crate::federation::Revocation):
    /// bind its typed columns into `revocation_envelope`, then hybrid-sign the
    /// result** under the row's own `revoking_key_id` (the key
    /// [`super::verify_revocation_admission`] resolves pubkeys for — signing
    /// under any other produces a row no backend admits).
    ///
    /// The de-conferral twin of [`seal_row_in_place`]. Hand it a row whose
    /// typed columns are final and whose `original_content_hash` /
    /// `scrub_signature_*` are placeholders, and get back the same row sealed.
    /// The binding is stamped through
    /// [`bind_revocation_into_envelope`](crate::federation::admission::bind_revocation_into_envelope)
    /// — the SAME projection the gate compares against — so there is no second
    /// spelling here either, and a fixture cannot certify a revocation this
    /// substrate's own put door refuses.
    ///
    /// Note the instant truncation happens inside the producer, so a fixture
    /// carrying `Utc::now()` nanoseconds is silently made postgres-storable
    /// rather than dying at the gate. The witnesses that MEASURE the binding
    /// build their divergence deliberately, AFTER sealing — a fixture that
    /// merely forgot to seal is indistinguishable from a stale one.
    pub fn seal_revocation_in_place(row: &mut crate::federation::Revocation) {
        let signing_key_id = row.revoking_key_id.clone();
        crate::federation::admission::bind_revocation_into_envelope(row)
            .expect("the fixture revocation_envelope is a JSON object");
        let (och, sc, sp) = sign_envelope(&signing_key_id, &row.revocation_envelope);
        row.original_content_hash = och;
        row.scrub_signature_classical = sc;
        row.scrub_signature_pqc = sp;
    }

    /// [`seal_revocation_in_place`], by value.
    pub fn seal_revocation(
        mut row: crate::federation::Revocation,
    ) -> crate::federation::Revocation {
        seal_revocation_in_place(&mut row);
        row
    }

    /// v31.0.0 (CIRISPersist#656) — **a subject-side transit revocation whose
    /// signed envelope BINDS the row it will be stored as.**
    ///
    /// The §10.1.3 transit door is the one write path where persist is the
    /// RECEIVER of bytes it did not mint, so
    /// [`RowMirror::stamp_local_row`](crate::federation::envelope::RowMirror::stamp_local_row)
    /// declines to stamp and CHECKS instead. That makes the mirror the
    /// producer's to bind — which in turn means the producer must choose the
    /// `attestation_id` (it is one of the seven bound members), rather than
    /// letting persist mint a fresh v4. Every fixture that used to pass
    /// `attestation_id: None` and an unbound envelope was producing a row this
    /// substrate's own `put_attestation` refuses; this is the shape a real
    /// subject must send.
    ///
    /// The mirror is built through
    /// [`RowMirror::of`](crate::federation::envelope::RowMirror::of) over the
    /// row the input will become, so there is no second spelling of the
    /// projection here either.
    pub fn bound_transit_revocation_input(
        attestation_id: &str,
        subject: &str,
        target: &str,
        subject_key_ids: Vec<String>,
        cohort_scope: &str,
        asserted_at: chrono::DateTime<chrono::Utc>,
        extra: serde_json::Value,
    ) -> crate::federation::types::LocalAttestationInput {
        use crate::federation::types::{attestation_type, LocalAttestationInput};
        let asserted = crate::federation::admission::truncate_to_substrate_resolution(asserted_at);
        let mut envelope = serde_json::json!({
            "dimension": "consent:state:revoked:v1",
            "score": 1.0,
            "confidence": 0.9,
            crate::federation::envelope::paths::ASSERTED_AT: crate::federation::admission::render_signed_instant(asserted),
        });
        if let (Some(obj), Some(more)) = (envelope.as_object_mut(), extra.as_object()) {
            for (k, v) in more {
                obj.insert(k.clone(), v.clone());
            }
        }
        // THE MIRROR, from the row this input becomes
        // (`LocalAttestationInput::into_caller_signed_row`).
        let mut as_stored = crate::federation::types::Attestation {
            attestation_id: attestation_id.to_owned(),
            attesting_key_id: subject.to_owned(),
            attested_key_id: target.to_owned(),
            attestation_type: attestation_type::SCORES.to_owned(),
            weight: None,
            asserted_at: asserted,
            expires_at: None,
            attestation_envelope: envelope,
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: subject.to_owned(),
            scrub_timestamp: asserted,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: subject_key_ids.clone(),
            withdraws_admission_rule: None,
            cohort_scope: cohort_scope.to_owned(),
            tier: crate::federation::types::attestation_tier::LOCAL.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        };
        crate::federation::envelope::RowMirror::stamp_row(&mut as_stored)
            .expect("the fixture row carries no weight, so the mirror cannot fail");
        let envelope = as_stored.attestation_envelope;
        let (_hash, sig_classical, sig_pqc) = sign_envelope(subject, &envelope);
        LocalAttestationInput {
            attestation_id: Some(attestation_id.to_owned()),
            attesting_key_id: subject.to_owned(),
            attested_key_id: Some(target.to_owned()),
            attestation_type: attestation_type::SCORES.to_owned(),
            weight: None,
            expires_at: None,
            attestation_envelope: crate::federation::envelope::EnvelopeCore::from_value(envelope)
                .expect("the fixture envelope is an object"),
            subject_key_ids,
            cohort_scope: cohort_scope.to_owned(),
            scrub_signature_classical: Some(sig_classical),
            scrub_signature_pqc: sig_pqc,
        }
    }

    /// v31.0.0 (CIRISPersist#649) — **the fixture twin of
    /// `Engine::reseal_for_scope`**: re-stamp `row`'s typed-column mirror for
    /// the placement it is about to land at, then hybrid-sign the result with
    /// `signing_key_id`'s deterministic keys.
    ///
    /// Both placement-touching directory primitives
    /// ([`crate::federation::FederationDirectory::promote_attestation`] and
    /// [`crate::federation::FederationDirectory::set_attestation_cohort_scope`])
    /// take this bundle, because `cohort_scope` lives INSIDE the signed bytes
    /// and a placement change is therefore a re-sign. Fixtures use this rather
    /// than hand-rolling the recipe: a hand-rolled copy that forgets the
    /// re-stamp is the #649 defect wearing a test's clothes.
    ///
    /// `scrub_timestamp` is truncated to the substrate resolution so the
    /// postgres arm (microseconds) and the in-memory row agree — the #646
    /// nanosecond skew, avoided rather than re-measured.
    pub fn reseal_for_scope(
        signing_key_id: &str,
        row: &Attestation,
        cohort_scope: &str,
    ) -> crate::federation::AttestationReseal {
        let attestation_envelope = crate::federation::envelope::RowMirror::restamp_for_scope(
            &row.attestation_envelope,
            row,
            cohort_scope,
        )
        .expect("finite weight");
        reseal_over(signing_key_id, attestation_envelope)
    }

    /// v31.0.0 (CIRISPersist#649) — **the PRE-#649 shape, on purpose**: sign
    /// the row's CURRENT envelope, whose mirror still asserts the row's OLD
    /// `cohort_scope`, and hand it to a placement-touching primitive.
    ///
    /// This is what promotion did for the whole of #643's life, and the reason
    /// a promoted row was refused by every peer. It exists so the witness can
    /// exercise the defect itself rather than a description of it: a test that
    /// only ever passes the CORRECT bundle cannot tell whether the re-stamp is
    /// load-bearing.
    pub fn reseal_without_restamp(
        signing_key_id: &str,
        row: &Attestation,
    ) -> crate::federation::AttestationReseal {
        reseal_over(signing_key_id, row.attestation_envelope.clone())
    }

    /// v39.0.0 — the ACTOR's custody for a tier crossing: the attester's own
    /// hybrid signature over `JCS(envelope)` of the row as stored (canonical at
    /// rest, so the bytes are the ones `crossing::plan_enter_mesh`
    /// recomputes). Never re-stamps anything.
    ///
    /// v62.0.0 (E0 fix 11; CP2) — a row that carries its edition-2 statement
    /// crosses on that statement (`TierPromotionCustody::Statement`, v62 P8):
    /// the actor's signature IS the statement, and the crossing refuses a JCS
    /// custody for it. Its instant is the row's own `asserted_at` + 1 s (the
    /// actor's signed instant, so inside the signer's key window; never the
    /// wall clock).
    pub fn actor_reseal(row: &Attestation) -> crate::federation::TierPromotionCustody {
        if let Some(c) = crate::federation::TierPromotionCustody::of_statement(
            row,
            row.asserted_at + chrono::Duration::seconds(1),
        ) {
            return c;
        }
        let mut envelope = row.attestation_envelope.clone();
        crate::federation::canonical_at_rest::canonicalize_in_place(&mut envelope)
            .expect("fixture envelope canonicalizes");
        crate::federation::TierPromotionCustody::ActorSigned(reseal_over(
            &row.attesting_key_id,
            envelope,
        ))
    }

    /// v39.0.0 — a NODE's custody for a tier crossing: `signing_key_id`'s
    /// hybrid signature over the same bytes, offered as a co-scrub
    /// (`cosigned_at` is stamped by the crossing, not here).
    pub fn node_coscrub(
        signing_key_id: &str,
        row: &Attestation,
    ) -> crate::federation::TierPromotionCustody {
        let mut envelope = row.attestation_envelope.clone();
        crate::federation::canonical_at_rest::canonicalize_in_place(&mut envelope)
            .expect("fixture envelope canonicalizes");
        let (_hash, classical, pqc) = sign_envelope(signing_key_id, &envelope);
        crate::federation::TierPromotionCustody::NodeCoScrub(crate::federation::types::ScrubSig {
            scrub_key_id: signing_key_id.to_owned(),
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
            // The co-signer stamps its own instant; the crossing writes it.
            cosigned_at: Some(crate::federation::admission::render_signed_instant(
                crate::host::clock::now(),
            )),
        })
    }

    /// v39.0.0 — widen `prior` to `scope` by a `supersedes` (v62.0.0: the
    /// earlier row shape, unsigned) through the ONE widening path
    /// (`FederationDirectory::widen_audience`). `strip` names payload
    /// members omitted on the way (listed in `differs_in`).
    pub async fn widen<D: crate::federation::FederationDirectory + ?Sized>(
        dir: &D,
        prior: &Attestation,
        audience: crate::federation::Audience,
        strip: &[String],
    ) -> Result<crate::federation::MeshCrossingOutcome, crate::federation::Error> {
        use crate::federation::{attestation_emit, crossing, CrossingBasis, SignedAttestation};
        let ci = describe_for(prior, audience, CrossingBasis::ProducerAuthority);
        let now = crate::host::clock::now();
        let mut input = crossing::build_widening(prior, &ci.recipient_see, strip, now)?;
        let canonical =
            attestation_emit::stamp_and_canonicalize(&mut input, &prior.attesting_key_id, now)?;
        // v62.0.0 (VA-pair-signing) — the earlier-form widening row, unsigned
        // (no separate pair is minted); the door refuses the earlier form.
        let (row, _) =
            attestation_emit::assemble(prior.attesting_key_id.clone(), &canonical, input)?;
        dir.widen_audience(
            &prior.attestation_id,
            &ci,
            SignedAttestation { attestation: row },
        )
        .await
    }

    /// v39.0.0 — the nine axes DERIVED from a row (the description a caller
    /// would state), with `recipient_see` set to `scope` and the basis given.
    /// Fixtures use it so every crossing states the checklist; a witness that
    /// wants a mismatch edits one field.
    pub fn describe_for(
        row: &Attestation,
        audience: crate::federation::Audience,
        basis: crate::federation::CrossingBasis,
    ) -> crate::federation::ContextualIntegrity {
        crate::federation::crossing::describe(row, audience, basis)
            .expect("fixture row is describable")
    }

    /// The nine axes of a row AT ITS OWN audience (`Audience::of_row`) — what a
    /// tier crossing states.
    pub fn describe_own(
        row: &Attestation,
        basis: crate::federation::CrossingBasis,
    ) -> crate::federation::ContextualIntegrity {
        let audience =
            crate::federation::Audience::of_row(row).expect("fixture row has an audience");
        describe_for(row, audience, basis)
    }

    fn reseal_over(
        signing_key_id: &str,
        attestation_envelope: serde_json::Value,
    ) -> crate::federation::AttestationReseal {
        let (original_content_hash, scrub_signature_classical, scrub_signature_pqc) =
            sign_envelope(signing_key_id, &attestation_envelope);
        crate::federation::AttestationReseal {
            attestation_envelope,
            original_content_hash,
            scrub_signature_classical,
            scrub_signature_pqc,
            scrub_key_id: signing_key_id.to_owned(),
            scrub_timestamp: crate::federation::admission::truncate_to_substrate_resolution(
                crate::host::clock::now(),
            ),
        }
    }

    /// v31.0.0 (CIRISPersist#643) — stamp **every tier-1 binding** and **do not
    /// sign**.
    ///
    /// For the witnesses whose whole point is a row that reaches a LATER gate:
    /// `unverifiable_row` must clear the tier-1 bindings and then be refused by
    /// the tier-3 hybrid verify, so sealing it with a valid signature would
    /// silently relocate what the test measures.
    ///
    /// v31.0.0 (CIRISPersist#598) — that means the INSTANTS as well as the
    /// mirror. `check_instant_binding` became a tier-1 gate on every dimension,
    /// so a row carrying only the mirror now dies at tier 1 — and a gate-ORDER
    /// witness that dies at the wrong tier is not measuring the order. Stamping
    /// them here rather than at the call sites keeps "clears tier 1, dies at
    /// tier 3" a property of ONE helper, so the next tier-1 gate is added in
    /// one place instead of silently disarming these witnesses.
    ///
    /// Still does not sign, which is the whole distinction from
    /// [`seal_row_in_place`].
    pub fn stamp_mirror(row: &mut Attestation) {
        crate::federation::envelope::stamp_signed_instants(row).expect("envelope is an object");
        crate::federation::envelope::RowMirror::stamp_row(row).expect("finite weight");
    }

    /// v53.0.0 (CC 3.2 T6) — `f` as the version that succeeds the head `d`
    /// holds: `prev_head_digest` set to the held hash, signed again by the
    /// same authority (the field is signed).
    pub async fn family_naming_held<D: crate::federation::FederationDirectory + ?Sized>(
        d: &D,
        f: crate::federation::SignedFamily,
    ) -> crate::federation::SignedFamily {
        let mut rec = f.family;
        rec.prev_head_digest = d
            .lookup_family(&rec.family_key_id)
            .await
            .expect("lookup_family")
            .map(|h| h.persist_row_hash)
            .unwrap_or_default();
        sign_family(&f.authority_key_id, rec)
    }

    /// The community twin of [`family_naming_held`].
    pub async fn community_naming_held<D: crate::federation::FederationDirectory + ?Sized>(
        d: &D,
        c: crate::federation::SignedCommunity,
    ) -> crate::federation::SignedCommunity {
        let mut rec = c.community;
        rec.prev_head_digest = d
            .lookup_community(&rec.community_key_id)
            .await
            .expect("lookup_community")
            .map(|h| h.persist_row_hash)
            .unwrap_or_default();
        sign_community(&c.authority_key_id, rec)
    }

    /// v21.0.0 (CIRISPersist#502 E4) — sign a [`Family`](crate::federation::types::Family)
    /// for submission: hybrid-signs `family.signing_envelope()` with
    /// `authority_key_id`'s deterministic keypair and wraps the result as a
    /// [`SignedFamily`](crate::federation::SignedFamily). `authority_key_id`
    /// MUST already be registered (e.g. via [`register_hybrid_key`]) for the
    /// wrapped record to verify at `put_family`.
    pub fn sign_family(
        authority_key_id: &str,
        family: crate::federation::types::Family,
    ) -> crate::federation::SignedFamily {
        let envelope = family.signing_envelope();
        let (_hash, classical, pqc) = sign_envelope(authority_key_id, &envelope);
        // v52.0.0 (CIRISPersist#955, Q1) — every listed member co-signs: a
        // founding member's signature on the record is their consent, so the
        // fixture signs as a real founding does. A witness of the unsigned
        // case replaces `cosignatures` itself.
        let cosignatures = founding_cosignatures(
            authority_key_id,
            family.members.iter().map(|m| m.key_id.as_str()),
            &envelope,
        );
        crate::federation::SignedFamily {
            family,
            authority_key_id: authority_key_id.to_owned(),
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
            supersede_proof: None,
            cosignatures,
        }
    }

    /// The first placeholder founder [`fixture_members`] seats.
    pub const FIXTURE_INFRASTRUCTURE_FOUNDER: &str = "fixture-infrastructure-founder";

    /// v62.0.0 (TR-fix2; CC rc21 3.2 T7) — every placeholder founder an
    /// `infrastructure` fixture seats: three, at `quorum:2/3` (`M ≥ 2` and
    /// `N ≥ M + 1`; `quorum:1/1` is refused).
    pub const FIXTURE_INFRASTRUCTURE_FOUNDERS: [&str; 3] = [
        FIXTURE_INFRASTRUCTURE_FOUNDER,
        "fixture-infrastructure-founder-2",
        "fixture-infrastructure-founder-3",
    ];

    /// v50.0.0 (review) — `members` plus, when `policy_blob` labels the
    /// fixture `infrastructure`, three founders (registered human seats; v62.0.0
    /// TR-fix2): an
    /// infrastructure record with no founder is refused
    /// (`INFRA_RULE_NO_FOUNDER`), and these fixtures test other things.
    pub fn fixture_members(
        policy_blob: Option<&serde_json::Value>,
        mut members: Vec<crate::federation::types::CommunityMember>,
    ) -> Vec<crate::federation::types::CommunityMember> {
        let infra = policy_blob
            .and_then(|b| b.get("cohort_subkind"))
            .and_then(|v| v.as_str())
            == Some(crate::federation::admission::COHORT_SUBKIND_INFRASTRUCTURE);
        let has_founder = members
            .iter()
            .any(|m| m.role.as_deref() == Some(crate::federation::admission::MEMBER_ROLE_FOUNDER));
        if infra && !has_founder {
            for f in FIXTURE_INFRASTRUCTURE_FOUNDERS {
                members.push(crate::federation::types::CommunityMember {
                    key_id: f.into(),
                    joined_at: "2026-01-01T00:00:00Z".parse().expect("rfc3339"),
                    role: Some(crate::federation::admission::MEMBER_ROLE_FOUNDER.into()),
                });
            }
        }
        members
    }

    /// v50.0.0 (CIRISPersist#927, CC 3.2) — the `consensus_protocol` a
    /// community fixture declares: `otherwise`, unless `policy_blob` labels it
    /// `infrastructure`, which admits only a `quorum:M/N` form with `M ≥ 2`
    /// (v62.0.0 TR-fix2: `quorum:2/3` over [`FIXTURE_INFRASTRUCTURE_FOUNDERS`]).
    pub fn fixture_protocol(policy_blob: Option<&serde_json::Value>, otherwise: &str) -> String {
        let infra = policy_blob
            .and_then(|b| b.get("cohort_subkind"))
            .and_then(|v| v.as_str())
            == Some(crate::federation::admission::COHORT_SUBKIND_INFRASTRUCTURE);
        if infra {
            // v62.0.0 (TR-fix2; CC rc21 3.2 T7): `quorum:1/1` is refused; the
            // three founders `fixture_members` seats count at 2 of 3.
            "quorum:2/3".to_owned()
        } else {
            otherwise.to_owned()
        }
    }

    /// v21.0.0 (CIRISPersist#502 E4) — sign a
    /// [`Community`](crate::federation::types::Community) for submission.
    /// Mirrors [`sign_family`].
    pub fn sign_community(
        authority_key_id: &str,
        community: crate::federation::types::Community,
    ) -> crate::federation::SignedCommunity {
        let envelope = community.signing_envelope();
        let (_hash, classical, pqc) = sign_envelope(authority_key_id, &envelope);
        // v52.0.0 (CIRISPersist#955, Q1) — see [`sign_family`].
        let cosignatures = founding_cosignatures(
            authority_key_id,
            community.members.iter().map(|m| m.key_id.as_str()),
            &envelope,
        );
        crate::federation::SignedCommunity {
            community,
            authority_key_id: authority_key_id.to_owned(),
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
            supersede_proof: None,
            cosignatures,
            lineage: Vec::new(),
        }
    }

    /// v52.0.0 (CIRISPersist#955, Q1) — a co-signature over `envelope` from
    /// every listed member except the authority (each once).
    pub fn founding_cosignatures<'a>(
        authority_key_id: &str,
        members: impl Iterator<Item = &'a str>,
        envelope: &serde_json::Value,
    ) -> Vec<crate::federation::types::RosterCosignature> {
        let mut seen = std::collections::BTreeSet::new();
        members
            .filter(|m| *m != authority_key_id && seen.insert((*m).to_owned()))
            .map(|m| {
                let (_h, classical, pqc) = sign_envelope(m, envelope);
                crate::federation::types::RosterCosignature {
                    authority_key_id: m.to_owned(),
                    scrub_signature_classical: classical,
                    scrub_signature_pqc: pqc,
                }
            })
            .collect()
    }

    /// v21.0.0 (CIRISPersist#502 E4) — sign a
    /// [`FamilyMembershipRevocation`](crate::federation::types::FamilyMembershipRevocation)
    /// for submission. Mirrors [`sign_family`].
    pub fn sign_family_membership_revocation(
        authority_key_id: &str,
        revocation: crate::federation::types::FamilyMembershipRevocation,
    ) -> crate::federation::SignedFamilyMembershipRevocation {
        let (_hash, classical, pqc) =
            sign_envelope(authority_key_id, &revocation.signing_envelope());
        crate::federation::SignedFamilyMembershipRevocation {
            family_membership_revocation: revocation,
            authority_key_id: authority_key_id.to_owned(),
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
            cosignatures: Vec::new(),
        }
    }

    /// v49.0.0 (CIRISPersist#908) — add `cosigner`'s co-signature to an
    /// already-signed row: a hybrid scrub over the SAME `signing_envelope()`
    /// the primary covers. The companion of [`sign_family_membership_revocation`].
    pub fn cosign_family_membership_revocation(
        signed: &mut crate::federation::SignedFamilyMembershipRevocation,
        cosigner: &str,
    ) {
        let (_hash, classical, pqc) = sign_envelope(
            cosigner,
            &signed.family_membership_revocation.signing_envelope(),
        );
        signed
            .cosignatures
            .push(crate::federation::types::RosterCosignature {
                authority_key_id: cosigner.to_owned(),
                scrub_signature_classical: classical,
                scrub_signature_pqc: pqc,
            });
    }

    /// v21.0.0 (CIRISPersist#502 E4) — sign a
    /// [`CommunityMembershipRevocation`](crate::federation::types::CommunityMembershipRevocation)
    /// for submission. Mirrors [`sign_family`].
    pub fn sign_community_membership_revocation(
        authority_key_id: &str,
        revocation: crate::federation::types::CommunityMembershipRevocation,
    ) -> crate::federation::SignedCommunityMembershipRevocation {
        let (_hash, classical, pqc) =
            sign_envelope(authority_key_id, &revocation.signing_envelope());
        crate::federation::SignedCommunityMembershipRevocation {
            community_membership_revocation: revocation,
            authority_key_id: authority_key_id.to_owned(),
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
            cosignatures: Vec::new(),
        }
    }

    /// v49.0.0 (CIRISPersist#908) — add `cosigner`'s co-signature to an
    /// already-signed row: a hybrid scrub over the SAME `signing_envelope()`
    /// the primary covers. The companion of [`sign_community_membership_revocation`].
    pub fn cosign_community_membership_revocation(
        signed: &mut crate::federation::SignedCommunityMembershipRevocation,
        cosigner: &str,
    ) {
        let (_hash, classical, pqc) = sign_envelope(
            cosigner,
            &signed.community_membership_revocation.signing_envelope(),
        );
        signed
            .cosignatures
            .push(crate::federation::types::RosterCosignature {
                authority_key_id: cosigner.to_owned(),
                scrub_signature_classical: classical,
                scrub_signature_pqc: pqc,
            });
    }

    /// v48.0.0 (CIRISPersist#860) — the widening mirror of
    /// [`sign_community_membership_revocation`].
    pub fn sign_community_membership_widening(
        authority_key_id: &str,
        widening: crate::federation::types::CommunityMembershipWidening,
    ) -> crate::federation::SignedCommunityMembershipWidening {
        let (_hash, classical, pqc) = sign_envelope(authority_key_id, &widening.signing_envelope());
        crate::federation::SignedCommunityMembershipWidening {
            community_membership_widening: widening,
            authority_key_id: authority_key_id.to_owned(),
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
            cosignatures: Vec::new(),
        }
    }

    /// v49.0.0 (CIRISPersist#908) — add `cosigner`'s co-signature to an
    /// already-signed row: a hybrid scrub over the SAME `signing_envelope()`
    /// the primary covers. The companion of [`sign_community_membership_widening`].
    pub fn cosign_community_membership_widening(
        signed: &mut crate::federation::SignedCommunityMembershipWidening,
        cosigner: &str,
    ) {
        let (_hash, classical, pqc) = sign_envelope(
            cosigner,
            &signed.community_membership_widening.signing_envelope(),
        );
        signed
            .cosignatures
            .push(crate::federation::types::RosterCosignature {
                authority_key_id: cosigner.to_owned(),
                scrub_signature_classical: classical,
                scrub_signature_pqc: pqc,
            });
    }

    /// v48.0.0 (CIRISPersist#860) — an [`AdmitSpec`] for
    /// `add_community_member`: the authority's scrub over the WIDENING row
    /// `{member, joined_at, effective_at = joined_at, role}` (not the grown
    /// record — that is the v47 shape, and it no longer verifies).
    pub fn widening_admit_spec(
        authority_key_id: &str,
        community_key_id: &str,
        member: &crate::federation::types::CommunityMember,
    ) -> crate::federation::cohort::AdmitSpec {
        let widening = crate::federation::types::CommunityMembershipWidening {
            community_key_id: community_key_id.to_owned(),
            member_key_id: member.key_id.clone(),
            joined_at: member.joined_at,
            effective_at: member.joined_at,
            role: member.role.clone(),
            persist_row_hash: String::new(),
        };
        let (_hash, classical, pqc) = sign_envelope(authority_key_id, &widening.signing_envelope());
        crate::federation::cohort::AdmitSpec {
            authority_key_id: authority_key_id.to_owned(),
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
            cosignatures: Vec::new(),
        }
    }

    /// v49.0.0 (CIRISPersist#910) — the family twin of
    /// [`sign_community_membership_widening`].
    pub fn sign_family_membership_widening(
        authority_key_id: &str,
        widening: crate::federation::types::FamilyMembershipWidening,
    ) -> crate::federation::SignedFamilyMembershipWidening {
        let (_hash, classical, pqc) = sign_envelope(authority_key_id, &widening.signing_envelope());
        crate::federation::SignedFamilyMembershipWidening {
            family_membership_widening: widening,
            authority_key_id: authority_key_id.to_owned(),
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
            cosignatures: Vec::new(),
        }
    }

    /// v49.0.0 (CIRISPersist#910) — the family twin of
    /// [`cosign_community_membership_widening`].
    pub fn cosign_family_membership_widening(
        signed: &mut crate::federation::SignedFamilyMembershipWidening,
        cosigner: &str,
    ) {
        let (_hash, classical, pqc) = sign_envelope(
            cosigner,
            &signed.family_membership_widening.signing_envelope(),
        );
        signed
            .cosignatures
            .push(crate::federation::types::RosterCosignature {
                authority_key_id: cosigner.to_owned(),
                scrub_signature_classical: classical,
                scrub_signature_pqc: pqc,
            });
    }

    /// v49.0.0 (CIRISPersist#910) — the family widening row
    /// `add_family_member(family, member, spec)` builds:
    /// `{member, joined_at, effective_at = joined_at, role}`.
    #[must_use]
    pub fn family_widening_row(
        family_key_id: &str,
        member: &crate::federation::types::FamilyMember,
    ) -> crate::federation::types::FamilyMembershipWidening {
        crate::federation::types::FamilyMembershipWidening {
            family_key_id: family_key_id.to_owned(),
            member_key_id: member.key_id.clone(),
            joined_at: member.joined_at,
            effective_at: member.joined_at,
            role: member.role.clone(),
            persist_row_hash: String::new(),
        }
    }

    /// v49.0.0 (CIRISPersist#910) — an [`AdmitSpec`] for `add_family_member`
    /// signed by `authority_key_id` alone over the family WIDENING row (not
    /// the grown record — the pre-v49 shape, which no longer verifies).
    pub fn family_widening_admit_spec(
        authority_key_id: &str,
        family_key_id: &str,
        member: &crate::federation::types::FamilyMember,
    ) -> crate::federation::cohort::AdmitSpec {
        let s = sign_family_membership_widening(
            authority_key_id,
            family_widening_row(family_key_id, member),
        );
        crate::federation::cohort::AdmitSpec {
            authority_key_id: s.authority_key_id,
            scrub_signature_classical: s.scrub_signature_classical,
            scrub_signature_pqc: s.scrub_signature_pqc,
            cosignatures: Vec::new(),
        }
    }

    /// v21.0.0 (CIRISPersist#502 E4) — sign a
    /// [`LocationProof`](crate::federation::types::LocationProof) for
    /// submission. Mirrors [`sign_family`].
    pub fn sign_location_proof(
        authority_key_id: &str,
        proof: crate::federation::types::LocationProof,
    ) -> crate::federation::SignedLocationProof {
        let (_hash, classical, pqc) = sign_envelope(authority_key_id, &proof.signing_envelope());
        crate::federation::SignedLocationProof {
            location_proof: proof,
            authority_key_id: authority_key_id.to_owned(),
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
        }
    }

    /// The unsealed skeleton [`put_delegates_to`] / [`put_retraction`] share.
    pub fn bare_attestation(
        id: &str,
        attester: &str,
        attested: &str,
        envelope: &serde_json::Value,
    ) -> Attestation {
        let now = crate::host::clock::now();
        Attestation {
            attestation_id: id.to_owned(),
            attesting_key_id: attester.to_owned(),
            attested_key_id: attested.to_owned(),
            attestation_type: String::new(),
            weight: Some(1.0),
            asserted_at: now,
            expires_at: None,
            attestation_envelope: envelope.clone(),
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: attester.to_owned(),
            scrub_timestamp: now,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: crate::federation::types::cohort_scope::FEDERATION.to_owned(),
            // Federation tier on purpose: the edge these witnesses build must
            // pass the same PQC-mandatory ingest gate a replicated one does. A
            // `local` row would skip it and the fixture would certify a
            // placement no peer accepts.
            tier: crate::federation::types::attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        }
    }

    /// A resolution-7 location proof for `subject` at `asserted_at`. The cell
    /// is a fixed point in the Pacific; §0.8.1 caps admitted resolution at 7,
    /// so 7 is the finest a real producer may claim.
    fn location_proof_at(
        subject: &str,
        asserted_at: &str,
    ) -> crate::federation::types::LocationProof {
        let ll = h3o::LatLng::new(37.0, -122.0).expect("valid latlng");
        crate::federation::types::LocationProof {
            subject_key_id: subject.to_owned(),
            cell_id: ll.to_cell(h3o::Resolution::Seven).to_string(),
            cell_resolution: 7,
            asserted_at: asserted_at.parse().expect("rfc3339"),
            valid_until: None,
            attestation_evidence: None,
            withdrawn_at: None,
            persist_row_hash: String::new(),
        }
    }

    /// Unwrap the [`Error::LocationAuthorityUnauthorized`] fields, or panic
    /// naming what came back instead. Deliberately NOT tolerant of a
    /// neighbouring refusal: a witness that accepts "some error" cannot tell
    /// the authority gate from the signature gate one line above it, which is
    /// the entire distinction this cut is about.
    fn expect_location_authority_refusal(
        err: &crate::federation::Error,
        leg: &str,
    ) -> (String, String, &'static str) {
        match err {
            crate::federation::Error::LocationAuthorityUnauthorized {
                subject_key_id,
                offered_authority_key_id,
                rule,
            } => (
                subject_key_id.clone(),
                offered_authority_key_id.clone(),
                rule,
            ),
            other => panic!(
                "({leg}) expected LocationAuthorityUnauthorized, got {:?} ({other})",
                other.kind()
            ),
        }
    }

    /// v62.0.0 (K2, red round 3) — how many days after the bound key's record
    /// start ([`key_window_start_ms`](crate::federation::edition2::fixture_switch::key_window_start_ms))
    /// [`owner_binding_attestation`] dates its binding under the switch. A
    /// default node / agent window runs 365 days from its start
    /// (`NODE_DEFAULT_BACK_DAYS` = 180 of them before today), so 150 days in
    /// is inside it and 30 days before the day the suite runs.
    pub const OWNER_BINDING_OFFSET_DAYS: i64 = 150;
}

#[cfg(all(test, any(feature = "postgres", feature = "sqlite")))]
mod tests {
    //! v9.0.0 (CIRISPersist#237) — the CC 5.3.2.4.3.1 federation-tier
    //! ingest-gate matrix, run identically against sqlite and (when
    //! `CIRIS_PERSIST_TEST_PG_URL` is set) postgres via [`run_tier_ingest_matrix`].
    //!
    //! v62.0.0 (the JSON cut): a row is an edition-2 statement under one
    //! composite signature, which is atomic. The earlier legs over a missing
    //! or tampered ML-DSA-65 half and a local-tier row deferring it (hybrid
    //! pending) are deleted: there is no half to drop. What stays is the
    //! gate's two ends: a row by a live key is admitted and readable, and a
    //! row by a key the node does not hold is refused, typed and retryable,
    //! and not stored.

    use crate::engine::Engine;
    use crate::federation::edition2::fixture_switch as e2;
    use crate::federation::types::{attestation_tier, attestation_type, identity_type};
    use crate::federation::{Attestation, FederationDirectory};
    use crate::signing::LocalSigner;
    use ed25519_dalek::SigningKey;
    use std::sync::Arc;

    fn test_signer() -> Arc<LocalSigner> {
        let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
        Arc::new(LocalSigner::from_parts(
            signing_key,
            "tier-ingest-test-steward".to_string(),
            None,
            None,
        ))
    }

    /// A federation-tier `scores` row by `attester` about itself, as the
    /// edition-2 statement's mapped row. `id` is the earlier-form id the
    /// codec drops; the row id is node-computed.
    fn att(attester: &str, id: &str) -> Attestation {
        let mut a = {
            super::test_support::bare_attestation(
                id,
                attester,
                attester,
                &serde_json::json!({
                    "dimension": "coherence_standing:cab:v1",
                    "score": 1.0,
                    "confidence": 0.9,
                }),
            )
        };
        a.attestation_type = attestation_type::SCORES.to_owned();
        a.tier = attestation_tier::FEDERATION.to_owned();
        a
    }

    /// The ingest gate's two ends, backend-agnostic.
    async fn run_tier_ingest_matrix(dir: &dyn FederationDirectory, tag: &str) {
        use crate::federation::attestation_query::test_support::AllAttestations as _;
        let attester = format!("ti-attester-{tag}");
        let _ = e2::put_key(dir, &attester, &[identity_type::USER]).await;

        // (a) a row by a live key → ADMITTED + readable.
        let a = e2::put_row(dir, &att(&attester, &format!("ti-a-{tag}")), &attester).await;
        let by = dir
            .all_attestations_by(&e2::kid(&attester))
            .await
            .expect("list");
        assert!(
            by.iter().any(|r| r.attestation_id == a.attestation_id),
            "(a) admitted row must be readable"
        );

        // (d) a row by a key the node does not hold → REJECTED, retryable,
        // and not stored.
        let unreg = format!("ti-unreg-{tag}");
        let d = e2::row_of_statement(
            &e2::statement_of(&att(&unreg, &format!("ti-d-{tag}")), &unreg),
            attestation_tier::FEDERATION,
        );
        let d_id = d.attestation_id.clone();
        let err = e2::put_signed(dir, &d)
            .await
            .expect_err("(d) an unheld signer must be REJECTED");
        assert_eq!(
            err.kind(),
            "federation_attester_key_unknown",
            "(d) unexpected rejection kind: {err}"
        );
        assert!(dir.get_attestation(&d_id).await.expect("get").is_none());
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn tier_ingest_matrix_sqlite() {
        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct sqlite engine");
        let dir = engine.federation_directory();
        run_tier_ingest_matrix(&*dir, "sqlite").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn tier_ingest_matrix_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping tier_ingest_matrix_postgres: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let engine = Engine::with_signer(test_signer(), &dsn)
            .await
            .expect("construct postgres engine");
        let tag = format!("pg-{}", uuid::Uuid::new_v4().simple());
        let dir = engine.federation_directory();
        run_tier_ingest_matrix(&*dir, &tag).await;
    }
}
