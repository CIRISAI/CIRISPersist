//! v4.14.0 (CIRISPersist#152, CEG 0.18 §10.1.4) — the self/family
//! at-rest DEK cascade: encrypt-at-rest + per-recipient `key_grant`
//! delivery for the [`CryptoTier::InvisibleEncrypted`] tier.
//!
//! # What this module owns
//!
//! - The **at-rest ciphertext envelope** format (the format/version
//!   marker that makes a ciphertext body distinguishable from a
//!   plaintext one on read) — [`AtRestEnvelope`].
//! - The **persist content master key** ([`content_master_key`]) — how
//!   persist retains the per-write DEK so it can serve
//!   `get_blob_for_viewer` in the default tier (OQ-4). Hardware-rooted
//!   HKDF over the secrets-store sealed seed under a distinct context,
//!   with a software fallback honest about being software.
//! - The **self-retention wrap** ([`wrap_dek_for_persist`] /
//!   [`unwrap_dek_for_persist`]) — AES-256-GCM of the DEK under the
//!   content master key.
//!
//! # What this module does NOT own
//!
//! - Recipient enumeration (`list_identity_occurrences_active` /
//!   `list_families_for_member_active`) — the [`FederationDirectory`].
//! - The v2 recipient wrap (`wrap_dek_for_recipient_v2`) — `ciris_crypto`.
//! - Grant-row persistence — the [`BlobStorage`] at-rest grant methods.
//! - Orchestration (enumerate → encrypt → wrap → record) — the
//!   [`Engine`](crate::Engine) cascade method, which is the only place
//!   that holds both the directory and the blob surface.
//!
//! All crypto routes through `ciris_crypto` (MISSION §1.4); persist
//! never rolls its own. This module mirrors `src/secrets/crypto.rs`
//! discipline — the secrets-store at-rest precedent.
//!
//! [`CryptoTier::InvisibleEncrypted`]: crate::federation::types::cohort_scope::CryptoTier::InvisibleEncrypted
//! [`FederationDirectory`]: crate::federation::FederationDirectory
//! [`BlobStorage`]: crate::federation::blobs::BlobStorage

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

/// AES-256 key length (bytes). Mirrors `secrets::crypto::KEY_LEN`.
pub const DEK_LEN: usize = 32;

/// AES-GCM nonce length (bytes). Mirrors `secrets::crypto::NONCE_LEN`.
pub const NONCE_LEN: usize = 12;

/// Magic prefix of an [`AtRestEnvelope`]. A plaintext blob body that
/// happens to begin with these bytes is vanishingly rare, and the
/// authoritative ciphertext discriminator is the
/// `federation_blob_key_grants` row anyway — this marker is the
/// on-disk self-description so a body is decodable without external
/// state. 8 bytes: `b"CRBLOB\x01\x00"` (CIRIS blob, format 1, reserved 0).
pub const AT_REST_ENVELOPE_MAGIC: [u8; 8] = *b"CRBLOB\x01\x00";

/// The reserved `recipient_key_id` for persist's own content-master
/// self-retention grant row. Never a real federation key_id (the `__`
/// sentinel shape is not a valid key).
pub const PERSIST_SELF_RECIPIENT: &str = "__persist_self__";

/// `wrap_algorithm` string for the persist self-retention row
/// (AES-256-GCM of the DEK under the content master key). Distinct from
/// the recipient v2 wrap string ([`WRAP_ALGORITHM_V2`]).
pub const WRAP_ALGORITHM_CONTENT_MASTER: &str = "aes256_gcm_content_master";

/// `wrap_algorithm` DB/wire string for a recipient v2 grant — the
/// CEG §10.5.3 / §5.6.8.4 pinned payload string (underscored), matching
/// `cirisnode::media_sharing::WrapAlgorithm::X25519MlKem768Aes256GcmHkdfSha256`.
///
/// v25.1.0 (CIRISPersist#582, CC 5.1 / CIRISVerify#234) — this string and
/// `ciris_crypto::key_grant::KEY_GRANT_ALGORITHM_V2` are now **the same
/// identifier**. They were not: verify's constant carried the hyphenated
/// spelling until v11.1.0, when CC 5.1 (class rule CC 3.3.2) ratified the
/// snake_case form as *the single wire identifier* and demoted the hyphenated
/// one to a non-conformant alias that MUST be rejected and MUST NOT be
/// normalized before comparison. Persist's column string was already
/// conformant; the convergence is verify's constant moving to meet it. See
/// [`crate::maintenance::vocabulary`] for how already-stored non-conformant
/// values are retired (superseded, never rewritten).
pub const WRAP_ALGORITHM_V2: &str = "x25519_mlkem768_aes256_gcm_hkdf_sha256";

/// HKDF `context` (info string) for the content-at-rest master key.
/// **Stable wire constant** — changing it re-derives a different master
/// and orphans every at-rest blob encrypted under the old one. Distinct
/// from `secrets-store-master-v1` so content keys and secret-store keys
/// are domain-separated (BLOB_ENCRYPTION_AT_REST.md §4.3).
pub const CONTENT_MASTER_CONTEXT: &str = "content-at-rest-master-v1";

/// v43.0.0 (`FSD/BLOB_ENCRYPTION_AT_REST.md` §10.2) — **where the
/// content-at-rest master comes from.**
///
/// [`content_master_key`] returns this rather than a bare key so the
/// caller cannot lose the provenance on the way to
/// `federation_content_master.key_kind`. A software master recorded as
/// hardware would be a lie the schema is specifically shaped to prevent
/// (`master_key_b64` is "present iff `key_kind='software'`").
#[derive(Debug)]
pub enum ContentMasterSource {
    /// HKDF-derived from the platform's hardware-sealed seed under
    /// [`CONTENT_MASTER_CONTEXT`]. **Deterministic** — re-derived on every
    /// call from the same seed, so nothing is stored and there is no key
    /// material in the database at all.
    Hardware {
        /// The 32-byte derived master. `Zeroizing` — scrubbed on drop.
        key: zeroize::Zeroizing<[u8; 32]>,
        /// Provenance for `federation_content_master.descriptor`.
        descriptor: String,
    },
    /// No hardware-backed secure storage is reachable. The caller
    /// generates and persists a software master and MUST record it as
    /// `key_kind='software'` with `reason` in the descriptor.
    ///
    /// This is a clean, expected outcome on a no-TPM host — not an error.
    /// It is a distinct variant rather than a silent fallback so that
    /// "we are on software" is a decision the caller makes explicitly.
    SoftwareFallback {
        /// Why hardware was unavailable, verbatim, for the descriptor.
        reason: String,
    },
}

/// v50.0.0 (CIRISPersist#920) — the persisted `federation_content_master`
/// row, verbatim: the authority on WHICH root this node uses (§10.2 — the
/// row wins). Returned by
/// [`BlobStorage::load_or_init_content_master_row`](crate::federation::BlobStorage::load_or_init_content_master_row)
/// so a consumer that needs the root's KIND (the MLS-state opener) reads
/// the same row the blob doors resolve, instead of re-deciding it.
#[derive(Clone)]
pub struct ContentMasterRow {
    /// `"hardware"` | `"software"` (the V070 CHECK).
    pub key_kind: String,
    /// The 32-byte software master, base64 — present iff `key_kind='software'`.
    /// `Zeroizing` (v50, #920 review): scrubbed on drop, as is every copy
    /// persist makes of it. The driver's own row buffers and CIRISVerify's
    /// internal `seed` / `derived` copies inside `derive_symmetric_key` are
    /// outside persist's reach (filed upstream with CIRISVerify).
    pub master_key_b64: Option<zeroize::Zeroizing<String>>,
    /// Provenance string.
    pub descriptor: String,
}

impl std::fmt::Debug for ContentMasterRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the software master.
        f.debug_struct("ContentMasterRow")
            .field("key_kind", &self.key_kind)
            .field(
                "master_key_b64",
                &self.master_key_b64.as_ref().map(|_| "<redacted>"),
            )
            .field("descriptor", &self.descriptor)
            .finish()
    }
}

/// v43.0.0 (§10.2) — **resolve the content-at-rest master key.**
///
/// This is the function `at_rest_cascade`'s module header has always
/// pointed at and which, until now, did not exist: the header described
/// "hardware-rooted HKDF over the secrets-store sealed seed under a
/// distinct context, with a software fallback honest about being
/// software", [`CONTENT_MASTER_CONTEXT`] was defined with **zero call
/// sites**, and the backends generated a random software key instead. So
/// the fallback was not a fallback — it was the only path, reached by
/// default rather than by decision, while the doc asserted otherwise.
///
/// # The derivation
///
/// Same hardware-sealed seed as the secrets store, different HKDF
/// `info` — per §4.3, "no new master-key root". CIRISVerify owns the KDF
/// (`ciris_verify_core::derive_symmetric_key`); persist never implements
/// it (MISSION §1.4).
///
/// # Why the persisted row still wins
///
/// A node that already has a `key_kind='software'` row keeps using it
/// even once hardware becomes available. Re-deriving would orphan every
/// blob sealed under the software master **and** the sealed content-KEM
/// private halves, which are themselves sealed under this key. The same
/// rule the content-KEM identity already states: the stable persisted
/// material always wins. Migrating software → hardware is a re-wrap
/// operation, not a re-derivation, and is out of scope here.
///
/// **Synchronous / blocking** (TPM + filesystem I/O) — call from
/// `spawn_blocking`.
#[must_use]
pub fn content_master_key(create_seed_if_absent: bool) -> ContentMasterSource {
    #[cfg(feature = "secrets")]
    {
        match crate::secrets::hardware::derive_hardware_content_master_key(create_seed_if_absent) {
            // `derive_hardware_master_for_context` already asserts the length,
            // but this is the boundary where a wrong length would become a
            // silent truncation, so it is re-checked rather than assumed.
            Ok((master, descriptor)) => {
                // Scrubbed on drop (v50, #920 review).
                let master = zeroize::Zeroizing::new(master);
                match <[u8; 32]>::try_from(master.as_slice()) {
                    Ok(key) => ContentMasterSource::Hardware {
                        key: zeroize::Zeroizing::new(key),
                        descriptor,
                    },
                    Err(_) => ContentMasterSource::SoftwareFallback {
                        reason: format!(
                            "verify derived a {}-byte content master, expected 32",
                            master.len()
                        ),
                    },
                }
            }
            Err(e) => ContentMasterSource::SoftwareFallback {
                reason: format!("hardware content master unavailable: {e}"),
            },
        }
    }
    #[cfg(not(feature = "secrets"))]
    {
        let _ = create_seed_if_absent;
        ContentMasterSource::SoftwareFallback {
            reason: "built without the `secrets` feature — no hardware-sealed \
                     seed is reachable, so no hardware-rooted content master \
                     can be derived"
                .to_owned(),
        }
    }
}

/// v43.0.0 (§11.8) — the hardware-derived content master, resolved ONCE per
/// process on the blocking pool and cached. The derivation is deterministic
/// for a host (same seed, same context), so a process-global cache is
/// correct; the first implementation re-ran TPM + filesystem I/O inline on
/// a tokio worker for EVERY encrypted read and write.
///
/// Only the HARDWARE arm is cached: a software master lives in the database
/// row and is read there.
pub async fn hardware_content_master_cached() -> Option<[u8; 32]> {
    static CACHE: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    if let Some(v) = CACHE.get() {
        return Some(*v);
    }
    // Re-derivation of a master in use: NEVER mint a seed (§11.7).
    let derived = crate::host::rt::try_dispatch_blocking(|| match content_master_key(false) {
        ContentMasterSource::Hardware { key, .. } => Some(*key),
        ContentMasterSource::SoftwareFallback { .. } => None,
    })
    .await
    .ok()
    .flatten();
    remember_only_success(&CACHE, derived)
}

/// §11.8 / I29 — **the cache remembers only success.** A transient TPM or
/// filesystem failure (or a failed join) yields `None` for THIS call and
/// leaves the cache empty, so the next call derives again. The second
/// rebuild cached whatever the first derivation returned — `None` included —
/// so one bad moment at boot made the corpus unavailable until restart.
fn remember_only_success(
    cache: &'static std::sync::OnceLock<[u8; 32]>,
    derived: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    let key = derived?;
    Some(*cache.get_or_init(|| key))
}

/// v43.0.0 (§11.8) — [`resolve_persisted_content_master`] with the hardware
/// arm served from [`hardware_content_master_cached`]: ONE TPM + filesystem
/// derivation per process instead of one per encrypted read and write. The
/// backends call THIS; the sync resolver below is the software arm and the
/// error vocabulary. (Ultrareview of `30fde79`: the cache existed with zero
/// callers, so the perf fix its docstring described was not applied.)
pub async fn resolve_persisted_content_master_cached(
    key_kind: &str,
    stored_b64: Option<&str>,
) -> Result<[u8; 32], AtRestError> {
    if key_kind == "hardware" {
        return hardware_content_master_cached().await.ok_or_else(|| {
            AtRestError::Crypto(
                "content master is recorded hardware-rooted but the hardware-sealed seed \
                 cannot be reached on this host — refusing to re-mint over a corpus sealed \
                 under it (BLOB_ENCRYPTION_AT_REST.md §11.7)"
                    .to_owned(),
            )
        });
    }
    resolve_persisted_content_master(key_kind, stored_b64)
}

/// v43.0.0 (§10.2) — turn a persisted `federation_content_master` row into
/// the 32-byte master, re-deriving when the row says hardware.
///
/// Shared by both SQL backends so the hardware/software decision cannot
/// drift between them — the `#596` class (three axes silently ignored by
/// one backend) is exactly what a per-backend copy of this would invite.
///
/// The row is the authority on WHICH root, never this function: a
/// `software` row carries its key and is used verbatim; a `hardware` row
/// carries no key and is re-derived from the sealed seed. That asymmetry
/// is the schema's own (`master_key_b64` is "present iff
/// `key_kind='software'`").
///
/// # Errors
///
/// A `hardware` row whose seed is no longer reachable is a HARD error, not
/// a fallback. Silently minting a fresh software master there would leave
/// every blob sealed under the old root undecryptable while reporting
/// success — the failure mode this returns an error to avoid.
pub fn resolve_persisted_content_master(
    key_kind: &str,
    master_key_b64: Option<&str>,
) -> Result<[u8; 32], AtRestError> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    match (key_kind, master_key_b64) {
        ("software", Some(b64)) => {
            // Scrubbed on drop (v50, #920 review); the returned array is the
            // caller's copy, as the `[u8; 32]` signature has always made it.
            let raw = zeroize::Zeroizing::new(
                B64.decode(b64)
                    .map_err(|e| AtRestError::Crypto(format!("content-master b64: {e}")))?,
            );
            <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| {
                AtRestError::Crypto(format!(
                    "content master is {} bytes, expected 32",
                    raw.len()
                ))
            })
        }
        ("hardware", _) => match content_master_key(false) {
            ContentMasterSource::Hardware { key, .. } => Ok(*key),
            ContentMasterSource::SoftwareFallback { reason } => Err(AtRestError::Crypto(format!(
                "content master is recorded hardware-rooted but the hardware-sealed seed \
                 is unreachable ({reason}); everything sealed under it — including the \
                 content-KEM private halves — cannot be decrypted without it. Refusing to \
                 mint a replacement, which would report success over an unreadable corpus"
            ))),
        },
        ("software", None) => Err(AtRestError::Crypto(
            "content master row says software but carries no key bytes".to_owned(),
        )),
        (other, _) => Err(AtRestError::Crypto(format!(
            "content master row has unknown key_kind {other:?}"
        ))),
    }
}

/// v43.0.0 (`FSD/BLOB_ENCRYPTION_AT_REST.md` §10.8) — **is this body
/// sealed?**, answered from the bytes rather than from the caller's word.
///
/// A sealed body starts with [`AT_REST_ENVELOPE_MAGIC`]. That is the whole
/// test for an inline body, and it is a test persist can actually perform.
///
/// # Why the other two variants are refusals, not passes
///
/// `External` — persist deliberately never dereferences the URI
/// ([`BlobBody::External`]'s own contract). It therefore cannot see the
/// bytes, cannot know whether they are sealed, and must not assert a
/// property it has no way to check. `ChunkDag` — the chunks are separate
/// rows; THIS function sees only the manifest, so per-chunk sealing is not
/// verifiable from a body alone.
///
/// In both cases the honest answer is "cannot verify", and in an encrypted
/// cohort **cannot-verify is a refusal**. Accepting them would make the
/// gate a report: it would pass, nothing would be red, and the plaintext
/// would be on disk in a cohort whose whole confidentiality story is that
/// it is not.
///
/// #832 (`BLOB_ENCRYPTION_AT_REST.md` §12.3) — a DAG IS verifiable, by a
/// different door: `chunk_dag_cascade::orchestrate::seal_stream_scoped`
/// checks the chunk ROWS (each chunk row records the tier it was stored at)
/// and refuses a DAG whose chunks are not all at its tier. This body-only
/// verdict stays a refusal precisely so nobody routes a DAG through a door
/// that cannot look at the rows.
#[must_use]
pub fn body_is_sealed(body: &crate::federation::blobs::BlobBody) -> BodySealState {
    use crate::federation::blobs::BlobBody;
    match body {
        BlobBody::Inline(bytes) => {
            if bytes.len() >= AT_REST_ENVELOPE_MAGIC.len()
                && bytes[..AT_REST_ENVELOPE_MAGIC.len()] == AT_REST_ENVELOPE_MAGIC
            {
                BodySealState::Sealed
            } else {
                BodySealState::Plaintext
            }
        }
        BlobBody::External(_) => BodySealState::Unverifiable {
            why: "an External body is a URI persist never dereferences, so its bytes \
                  cannot be inspected here",
        },
        BlobBody::ChunkDag(_) => BodySealState::Unverifiable {
            why: "a ChunkDag's chunks are separate rows; this door sees only the \
                  manifest, so per-chunk sealing cannot be verified here",
        },
    }
}

/// The three answers [`body_is_sealed`] can give. `Unverifiable` is
/// deliberately distinct from `Plaintext`: they refuse for different
/// reasons and a reader of the error deserves to know which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodySealState {
    /// Carries [`AT_REST_ENVELOPE_MAGIC`].
    Sealed,
    /// Inline bytes with no envelope magic — demonstrably not sealed.
    Plaintext,
    /// Persist cannot see the bytes from this door.
    Unverifiable {
        /// Why, for the refusal message.
        why: &'static str,
    },
}

/// v43.0.0 (§10.8) — **the write-door gate: an encrypted cohort never
/// accepts an unsealed body.**
///
/// `self` / `family` / `community` / `affiliations` resolve to an encrypted
/// [`CryptoTier`](crate::federation::types::cohort_scope::CryptoTier); the
/// commons tiers resolve to `Plaintext` and are unaffected.
///
/// # Why this is a gate and not a convention
///
/// Fountaining a plaintext shard cannot be undone. No later rotation
/// recalls it, and the tombstone plane cannot un-see it — §10.8. The
/// window between "wrote plaintext" and "noticed" is unbounded, and the
/// damage is already distributed by then. So the refusal has to be at the
/// door, before the bytes exist anywhere.
///
/// # Errors
///
/// [`BlobError::InvalidArgument`] naming the cohort, its tier, and which
/// of the two reasons applies.
pub fn check_body_sealed_for_cohort(
    cohort_scope: &str,
    body: &crate::federation::blobs::BlobBody,
) -> Result<(), crate::federation::BlobError> {
    use crate::federation::types::cohort_scope::{crypto_tier, CryptoTier};
    let tier = crypto_tier(cohort_scope, None);
    if matches!(tier, CryptoTier::Plaintext) {
        return Ok(());
    }
    match body_is_sealed(body) {
        BodySealState::Sealed => Ok(()),
        BodySealState::Plaintext => Err(crate::federation::BlobError::InvalidArgument(format!(
            "cohort_scope {cohort_scope:?} resolves to {tier:?}, which is encrypted at rest, \
             but the body carries no at-rest envelope magic — it is plaintext. Seal it first \
             (the cascade for this tier), then store: a plaintext shard that reaches a peer \
             cannot be recalled by any later rotation (BLOB_ENCRYPTION_AT_REST.md §10.8)"
        ))),
        BodySealState::Unverifiable { why } => {
            Err(crate::federation::BlobError::InvalidArgument(format!(
                "cohort_scope {cohort_scope:?} resolves to {tier:?}, which is encrypted at \
                 rest, and persist cannot verify this body is sealed: {why}. Refusing rather \
                 than asserting a property it cannot check"
            )))
        }
    }
}

/// Error from the at-rest cascade crypto helpers.
#[derive(Debug, thiserror::Error)]
pub enum AtRestError {
    /// A `ciris_crypto` primitive failed (RNG, AES-GCM, HKDF).
    #[error("at-rest crypto: {0}")]
    Crypto(String),
    /// The stored body is not a well-formed [`AtRestEnvelope`] (bad
    /// magic, truncated).
    #[error("at-rest envelope decode: {0}")]
    Decode(String),
    /// A key/nonce/DEK had the wrong length.
    #[error("at-rest invalid length: {0}")]
    InvalidLength(String),
    /// v47.1.0 (CIRISPersist#842) — the AEAD tag on the BODY did not verify.
    /// Produced ONLY by [`open_aad`] (and so [`open`]): the reader was
    /// authorized and held the DEK (#831 — this comes after authorization),
    /// and the bytes did not open. Almost always an associated-data mismatch
    /// (the reader rebuilt different binding inputs than the writer sealed
    /// under), otherwise a tampered body. Distinct from [`Self::Crypto`],
    /// which is a key/RNG failure — a DEK that will not unwrap is a grant
    /// problem, not this.
    #[error("at-rest seal did not open: {0}")]
    SealDidNotOpen(String),
}

/// The self-describing at-rest ciphertext envelope.
///
/// Wire layout (the bytes stored as the `federation_blobs` inline body,
/// and the bytes the at-rest SHA-256 is computed over):
///
/// ```text
/// magic[8] ‖ nonce[12] ‖ aes256_gcm_ciphertext_and_tag[..]
/// ```
///
/// The AES-256-GCM ciphertext (with its appended 16-byte tag, per
/// `ciris_crypto::aes_gcm::encrypt`) covers the *plaintext* blob body
/// under the per-write DEK and `nonce`.
///
/// #831 — a seal made with associated data ([`seal_aad`]) has the SAME
/// layout: the data is authenticated by the tag and is not on disk. Nothing
/// in the envelope says whether data was bound; the reader either presents
/// it or the open fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtRestEnvelope {
    /// The GCM nonce the body was sealed under (12 bytes).
    pub nonce: [u8; NONCE_LEN],
    /// `ciphertext ‖ tag` from `ciris_crypto::aes_gcm::encrypt`.
    pub ciphertext: Vec<u8>,
}

impl AtRestEnvelope {
    /// Encode to the on-disk byte layout (`magic ‖ nonce ‖ ciphertext`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(AT_REST_ENVELOPE_MAGIC.len() + NONCE_LEN + self.ciphertext.len());
        out.extend_from_slice(&AT_REST_ENVELOPE_MAGIC);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Parse the on-disk byte layout. Returns [`AtRestError::Decode`] on
    /// a bad magic or a truncated header.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AtRestError> {
        let header = AT_REST_ENVELOPE_MAGIC.len() + NONCE_LEN;
        if bytes.len() < header {
            return Err(AtRestError::Decode(format!(
                "body is {} bytes, shorter than the {header}-byte envelope header",
                bytes.len()
            )));
        }
        if bytes[..AT_REST_ENVELOPE_MAGIC.len()] != AT_REST_ENVELOPE_MAGIC {
            return Err(AtRestError::Decode(
                "body does not carry the at-rest envelope magic prefix".into(),
            ));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[AT_REST_ENVELOPE_MAGIC.len()..header]);
        Ok(Self {
            nonce,
            ciphertext: bytes[header..].to_vec(),
        })
    }

    /// True iff `bytes` begins with the at-rest envelope magic — a cheap
    /// on-read discriminator for "is this body encrypted-at-rest?".
    pub fn has_magic(bytes: &[u8]) -> bool {
        bytes.len() >= AT_REST_ENVELOPE_MAGIC.len()
            && bytes[..AT_REST_ENVELOPE_MAGIC.len()] == AT_REST_ENVELOPE_MAGIC
    }
}

/// Generate a fresh 32-byte per-write DEK via `ciris_crypto::random`.
pub fn fresh_dek() -> Result<[u8; DEK_LEN], AtRestError> {
    let v = ciris_crypto::random::bytes(DEK_LEN)
        .map_err(|e| AtRestError::Crypto(format!("random: {e}")))?;
    let mut dek = [0u8; DEK_LEN];
    if v.len() != DEK_LEN {
        return Err(AtRestError::Crypto(format!(
            "random returned {} bytes",
            v.len()
        )));
    }
    dek.copy_from_slice(&v);
    Ok(dek)
}

/// The AES-256-GCM authentication tag appended to every envelope's
/// ciphertext (`ciris_crypto::aes_gcm::encrypt` returns `ct ‖ tag`).
pub const AES_GCM_TAG_LEN: usize = 16;

/// #832 (`BLOB_ENCRYPTION_AT_REST.md` §12.1) — bytes an [`AtRestEnvelope`]
/// adds over its plaintext: `magic[8] ‖ nonce[12] ‖ … ‖ tag[16]`. The one
/// constant the chunk floor uses to refuse a chunk row whose declared
/// plaintext size contradicts its stored body (§12.3).
pub const AT_REST_ENVELOPE_OVERHEAD: usize =
    AT_REST_ENVELOPE_MAGIC.len() + NONCE_LEN + AES_GCM_TAG_LEN;

/// The plaintext length an envelope of `stored_len` bytes carries, or
/// `None` if `stored_len` is shorter than the envelope overhead (not an
/// envelope at all).
#[must_use]
pub fn sealed_plaintext_len(stored_len: u64) -> Option<u64> {
    stored_len.checked_sub(AT_REST_ENVELOPE_OVERHEAD as u64)
}

/// AES-256-GCM-encrypt `plaintext` under `dek` with a fresh random
/// nonce, returning the self-describing [`AtRestEnvelope`].
///
/// `aad` — caller-supplied associated data (#831, §11.2 (7)), folded into
/// the GCM tag by [`seal_aad`] and never stored: the envelope opens only for
/// a reader presenting the same bytes to [`open`]. `None` is the AAD-empty
/// seal, byte-identical to every row sealed before #831. I40 pins the
/// binding. Crypto routes through `ciris_crypto` only — this must NOT reach
/// for `ring` directly.
pub fn seal(
    dek: &[u8; DEK_LEN],
    plaintext: &[u8],
    aad: Option<&[u8]>,
) -> Result<AtRestEnvelope, AtRestError> {
    seal_aad(dek, aad, plaintext)
}

/// AES-256-GCM-decrypt an [`AtRestEnvelope`] under `dek`, returning the
/// plaintext blob body. GCM auth-tag failure is an
/// [`AtRestError::Crypto`].
///
/// `aad` — the associated data the envelope was sealed under (#831); the
/// same bytes or the open fails. `None` for a seal made without any.
pub fn open(
    dek: &[u8; DEK_LEN],
    envelope: &AtRestEnvelope,
    aad: Option<&[u8]>,
) -> Result<Vec<u8>, AtRestError> {
    open_aad(dek, aad, envelope)
}

/// §11.2 (7) / §11.3 (5) / I40 — **associated data at a plaintext tier is
/// refused, never dropped.** One check for every seal and open door
/// (whole-blob, chunk write, stream seal, range read): a caller that passes
/// data against a row that is not sealed would otherwise believe in a
/// binding that does not exist — the hazard the parameter exists to
/// prevent. (Ultrareview of v44: the chunk doors had skipped it.)
pub(crate) fn refuse_aad_at_plaintext(
    sha256: &[u8; 32],
    aad: Option<&[u8]>,
) -> Result<(), crate::federation::BlobError> {
    if aad.is_some() {
        return Err(crate::federation::BlobError::InvalidArgument(format!(
            "blob {} is at the plaintext tier; associated data has nothing to bind to — a \
             plaintext row is not sealed",
            hex::encode(sha256)
        )));
    }
    Ok(())
}

/// [`seal`] with **associated data** (#831, `BLOB_ENCRYPTION_AT_REST.md`
/// §11.2 (7)).
///
/// When `aad` is present it is folded into the AES-256-GCM tag through
/// `ciris_crypto::aes_gcm::encrypt_aad`, so the envelope opens only for a
/// reader presenting the same bytes to [`open_aad`]. The data is NOT part of
/// the envelope and is never stored — that is the point: the caller binds
/// the ciphertext to something it holds elsewhere (a referencing row's
/// author and signed instant), and a ciphertext lifted onto another row
/// does not open there. `None` is exactly [`seal`]: the on-disk format is
/// unchanged and an AAD-less seal stays byte-compatible with every existing
/// row. (`Some(b"")` is equivalent to `None` — the verify crate pins
/// `encrypt_aad(.., b"", ..)` byte-identical to `encrypt`.)
pub fn seal_aad(
    dek: &[u8; DEK_LEN],
    aad: Option<&[u8]>,
    plaintext: &[u8],
) -> Result<AtRestEnvelope, AtRestError> {
    let nv = ciris_crypto::random::bytes(NONCE_LEN)
        .map_err(|e| AtRestError::Crypto(format!("random nonce: {e}")))?;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&nv);
    let Some(aad) = aad else {
        // No associated data: the AAD-empty primitive, byte-identical to
        // `encrypt_aad(.., b"", ..)` (pinned by the verify crate).
        let ciphertext = ciris_crypto::aes_gcm::encrypt(dek, &nonce, plaintext)
            .map_err(|e| AtRestError::Crypto(format!("aes-gcm seal: {e}")))?;
        return Ok(AtRestEnvelope { nonce, ciphertext });
    };
    let ciphertext = ciris_crypto::aes_gcm::encrypt_aad(dek, &nonce, aad, plaintext)
        .map_err(|e| AtRestError::Crypto(format!("aes-gcm seal under associated data: {e}")))?;
    Ok(AtRestEnvelope { nonce, ciphertext })
}

/// [`open`] with **associated data** (#831, §11.3 (5)): the reader's `aad`
/// must be the bytes the seal was bound to, or the tag does not verify.
/// `None` is exactly [`open`] — which is also why a seal bound to data does
/// not open for a reader presenting none, and an AAD-less seal does not open
/// for a reader presenting some: the two entry points refuse each other's
/// ciphertext by construction (asserted in the verify crate).
///
/// A wrong AAD is indistinguishable from a tampered body, and this does not
/// try to distinguish them: the [`AtRestError::Crypto`] says the bytes did
/// not belong to the row they arrived on, and names neither the data nor
/// what it bound.
pub fn open_aad(
    dek: &[u8; DEK_LEN],
    aad: Option<&[u8]>,
    envelope: &AtRestEnvelope,
) -> Result<Vec<u8>, AtRestError> {
    let Some(aad) = aad else {
        return ciris_crypto::aes_gcm::decrypt(dek, &envelope.nonce, &envelope.ciphertext)
            .map_err(|e| AtRestError::SealDidNotOpen(format!("aes-gcm open: {e}")));
    };
    ciris_crypto::aes_gcm::decrypt_aad(dek, &envelope.nonce, aad, &envelope.ciphertext).map_err(
        |e| {
            AtRestError::SealDidNotOpen(format!(
                "aes-gcm open under associated data refused ({e}): the viewer was authorized, \
                 but the bytes did not belong to the row they arrived on — the body was altered, \
                 or it was not sealed under the data this reader presented"
            ))
        },
    )
}

/// v53.0.0 (CIRISPersist#969, §12.12) — [`seal_aad`] under a nonce the
/// CALLER derived: the STREAM nonce of CC 5.3.3.1
/// ([`stream_nonce`](crate::federation::stream_seal::stream_nonce)), never a
/// random one. The envelope's byte layout is unchanged (`magic ‖ nonce ‖
/// ciphertext‖tag`); the nonce is stored and every reader recomputes it and
/// refuses a mismatch. Crate-private: a deterministic nonce is safe only
/// where the caller owns the counter (the chunk cascade, single sender).
pub(crate) fn seal_aad_at_nonce(
    dek: &[u8; DEK_LEN],
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<AtRestEnvelope, AtRestError> {
    let ciphertext = ciris_crypto::aes_gcm::encrypt_aad(dek, &nonce, aad, plaintext)
        .map_err(|e| AtRestError::Crypto(format!("aes-gcm seal under associated data: {e}")))?;
    Ok(AtRestEnvelope { nonce, ciphertext })
}

/// v47.1.0 (CIRISPersist#842) — the ONE mapping from a body-open failure to
/// [`BlobError::SealDidNotOpen`](crate::federation::BlobError::SealDidNotOpen),
/// used at every read site that opens a blob body. Every other
/// [`AtRestError`] goes to the site's own mapper, unchanged. Before this a
/// consumer told "did not open" from "may not read" by matching persist's
/// prose (`msg.contains("decrypt")`), and a reword upstream would have
/// silently dropped every AAD mismatch into the generic arm.
pub(crate) fn open_err<'a>(
    at_rest_sha256: &'a [u8; 32],
    fallback: fn(AtRestError) -> crate::federation::BlobError,
) -> impl Fn(AtRestError) -> crate::federation::BlobError + 'a {
    move |e| match e {
        AtRestError::SealDidNotOpen(_) => crate::federation::BlobError::SealDidNotOpen {
            sha256_hex: hex::encode(at_rest_sha256),
        },
        other => fallback(other),
    }
}

/// Wrap `dek` under the persist content master key for self-retention.
///
/// Returns base64 of `nonce(12) ‖ aes256_gcm(content_master, dek)` — the
/// `wrapped_dek` column value for the `__persist_self__` grant row. This
/// is how persist recovers the DEK to serve `get_blob_for_viewer` in the
/// default tier without storing the DEK plaintext (OQ-4).
pub fn wrap_dek_for_persist(
    content_master: &[u8; DEK_LEN],
    dek: &[u8; DEK_LEN],
) -> Result<String, AtRestError> {
    let nv = ciris_crypto::random::bytes(NONCE_LEN)
        .map_err(|e| AtRestError::Crypto(format!("random nonce: {e}")))?;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&nv);
    let ct = ciris_crypto::aes_gcm::encrypt(content_master, &nonce, dek)
        .map_err(|e| AtRestError::Crypto(format!("aes-gcm wrap dek: {e}")))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(B64.encode(out))
}

/// Reverse [`wrap_dek_for_persist`]: recover the DEK from the
/// `__persist_self__` grant's base64 `wrapped_dek` using the content
/// master key.
pub fn unwrap_dek_for_persist(
    content_master: &[u8; DEK_LEN],
    wrapped_dek_b64: &str,
) -> Result<[u8; DEK_LEN], AtRestError> {
    let raw = B64
        .decode(wrapped_dek_b64)
        .map_err(|e| AtRestError::Decode(format!("self-wrap base64: {e}")))?;
    if raw.len() < NONCE_LEN {
        return Err(AtRestError::Decode(format!(
            "self-wrap is {} bytes, shorter than the {NONCE_LEN}-byte nonce",
            raw.len()
        )));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&raw[..NONCE_LEN]);
    let pt = ciris_crypto::aes_gcm::decrypt(content_master, &nonce, &raw[NONCE_LEN..])
        .map_err(|e| AtRestError::Crypto(format!("aes-gcm unwrap dek: {e}")))?;
    if pt.len() != DEK_LEN {
        return Err(AtRestError::InvalidLength(format!(
            "unwrapped DEK is {} bytes, expected {DEK_LEN}",
            pt.len()
        )));
    }
    let mut dek = [0u8; DEK_LEN];
    dek.copy_from_slice(&pt);
    Ok(dek)
}

/// A v2 recipient wrap result, ready to record as a grant row.
#[derive(Debug, Clone)]
pub struct RecipientWrap {
    /// The recipient's occurrence federation key_id.
    pub recipient_key_id: String,
    /// The `KeyGrantWrapV2` JSON envelope (the `wrapped_dek` column).
    pub wrapped_dek_json: String,
}

/// Wrap `dek` to one recipient's content-encryption pubkeys via
/// `wrap_algorithm: v2` (`ciris_crypto::key_grant::wrap_dek_for_recipient_v2`).
///
/// `x25519_base64` (32-byte raw) and `ml_kem_768_base64` (1184-byte raw)
/// are the recipient's [`EncryptionPubkeys`](crate::federation::types::EncryptionPubkeys).
/// Returns the `KeyGrantWrapV2` JSON envelope — the exact shape
/// `wheel_key_grant::wrap_dek_for_recipient_v2_json` produces, so the
/// PyO3 unwrap surface round-trips it.
///
/// # The `"algorithm"` label and CC 5.1 (CIRISPersist#582)
///
/// This envelope's `"algorithm"` field is the ONE place persist writes
/// `ciris_crypto::key_grant::KEY_GRANT_ALGORITHM_V2` into durable bytes: the
/// envelope is stored verbatim as `federation_blob_key_grants.wrapped_dek`
/// (and the community-DEK member-grant column). Verify's v11.1.0 re-spelling
/// therefore means grants written before that pin carry the hyphenated,
/// now-non-conformant form at rest.
///
/// Those rows are **not** in scope for
/// [`crate::maintenance::vocabulary`]'s supersede sweep, and deliberately so:
/// they are unsigned substrate state, not attestations, so there is no
/// signature to desync and no `supersedes` chain to hang a retirement on — and
/// the label is descriptive metadata about an AEAD ciphertext that persist's
/// own unwrap path never reads (`unwrap_dek_v2_json` consumes only the four
/// `*_b64` fields). Re-labelling a stored wrap would change bytes nobody
/// verifies to satisfy a rule nobody applies here.
///
/// A CONSUMER that does compare the stored label must use verify's sanctioned
/// `key_grant_algorithm_v2_accepts(candidate, accept_legacy_hyphenated =
/// true)` while draining pre-v11.1.0 wraps — the escape hatch CC 5.1 supplies
/// for exactly this — and MUST NOT normalize the separator, which would make
/// the two identifiers compare equal and defeat the rule. The permanent fix on
/// that plane is a re-wrap (a fresh DEK cascade), not a relabel.
pub fn wrap_dek_v2(
    x25519_base64: &str,
    ml_kem_768_base64: &str,
    dek: &[u8; DEK_LEN],
) -> Result<String, AtRestError> {
    let x_pub_v = B64
        .decode(x25519_base64)
        .map_err(|e| AtRestError::Decode(format!("recipient x25519 base64: {e}")))?;
    let x_pub: [u8; 32] = x_pub_v.try_into().map_err(|v: Vec<u8>| {
        AtRestError::InvalidLength(format!("x25519 pubkey is {} bytes, expected 32", v.len()))
    })?;
    let ml_kem_pub = B64
        .decode(ml_kem_768_base64)
        .map_err(|e| AtRestError::Decode(format!("recipient ml-kem base64: {e}")))?;

    let wrap = ciris_crypto::key_grant::wrap_dek_for_recipient_v2(&x_pub, &ml_kem_pub, dek)
        .map_err(|e| AtRestError::Crypto(format!("key_grant v2 wrap: {e}")))?;

    let envelope = serde_json::json!({
        "algorithm": ciris_crypto::key_grant::KEY_GRANT_ALGORITHM_V2,
        "ephemeral_x25519_public_key_b64": B64.encode(wrap.ephemeral_x25519_public_key),
        "ml_kem_ciphertext_b64": B64.encode(&wrap.ml_kem_ciphertext),
        "nonce_b64": B64.encode(wrap.nonce),
        "ciphertext_b64": B64.encode(&wrap.ciphertext),
    });
    serde_json::to_string(&envelope)
        .map_err(|e| AtRestError::Crypto(format!("v2 envelope encode: {e}")))
}

/// #848 (§13, §17) — **open a `KeyGrantWrapV2` JSON envelope with THIS
/// node's content-KEM private halves**: the recipient-decrypt path V073
/// stored the sealed privates for. The inverse of [`wrap_dek_v2`] for the
/// one recipient this node is. Reads the four `*_b64` members and refuses a
/// non-v2 `algorithm` through verify's sanctioned comparison, exactly as the
/// FFI unwrap does (`key_grant_algorithm_v2_accepts(token, false)`).
pub fn unwrap_dek_v2_json(
    private: &crate::federation::identity_aggregate::ContentKemPrivate,
    wrap_json: &str,
) -> Result<[u8; DEK_LEN], AtRestError> {
    use ciris_crypto::key_grant::key_grant_algorithm_v2_accepts;
    let v: serde_json::Value = serde_json::from_str(wrap_json)
        .map_err(|e| AtRestError::Decode(format!("v2 envelope decode: {e}")))?;
    let algorithm = v
        .get("algorithm")
        .and_then(|x| x.as_str())
        .ok_or_else(|| AtRestError::Decode("v2 envelope: missing algorithm".into()))?;
    if !key_grant_algorithm_v2_accepts(algorithm) {
        return Err(AtRestError::Crypto(format!(
            "v2 envelope: algorithm {algorithm:?} is not the v2 hybrid wrap identifier"
        )));
    }
    let field = |name: &str| -> Result<Vec<u8>, AtRestError> {
        let s = v
            .get(name)
            .and_then(|x| x.as_str())
            .ok_or_else(|| AtRestError::Decode(format!("v2 envelope: missing {name}")))?;
        B64.decode(s)
            .map_err(|e| AtRestError::Decode(format!("v2 envelope {name}: {e}")))
    };
    let eph: [u8; 32] = field("ephemeral_x25519_public_key_b64")?
        .try_into()
        .map_err(|v: Vec<u8>| {
            AtRestError::InvalidLength(format!("ephemeral x25519 is {} bytes", v.len()))
        })?;
    let nonce: [u8; 12] = field("nonce_b64")?
        .try_into()
        .map_err(|v: Vec<u8>| AtRestError::InvalidLength(format!("nonce is {} bytes", v.len())))?;
    let wrap = ciris_crypto::key_grant::KeyGrantWrapV2 {
        ephemeral_x25519_public_key: eph,
        ml_kem_ciphertext: field("ml_kem_ciphertext_b64")?,
        nonce,
        ciphertext: field("ciphertext_b64")?,
    };
    let dek = ciris_crypto::key_grant::unwrap_dek_v2(
        &private.x25519_priv,
        &private.ml_kem_768_priv,
        &private.ml_kem_768_pub,
        &wrap,
    )
    .map_err(|e| AtRestError::Crypto(format!("key_grant v2 unwrap: {e}")))?;
    dek.as_slice()
        .try_into()
        .map_err(|_| AtRestError::InvalidLength(format!("unwrapped DEK is {} bytes", dek.len())))
}

/// The recipient-resolution + DEK-wrap + grant-record orchestration for
/// the [`CryptoTier::InvisibleEncrypted`] tier. Generic over a backend
/// that is **both** a [`FederationDirectory`] (recipient enumeration)
/// and a [`BlobStorage`] (ciphertext + grant persistence) — i.e. the
/// concrete `PostgresBackend` / `SqliteBackend`. The [`Engine`] calls
/// this on the matched backend arm.
///
/// [`CryptoTier::InvisibleEncrypted`]: crate::federation::types::cohort_scope::CryptoTier::InvisibleEncrypted
/// [`FederationDirectory`]: crate::federation::FederationDirectory
/// [`BlobStorage`]: crate::federation::blobs::BlobStorage
/// [`Engine`]: crate::Engine
pub mod orchestrate {
    use super::*;
    use crate::federation::blobs::{
        BlobBody, BlobError, BlobStorage, MemberGrant, RosterPartition,
    };

    use crate::federation::types::EncryptionPubkeys;
    use crate::federation::FederationDirectory;
    use sha2::Digest;

    /// #843 — one cohort member as the directory enumerates it: the identity
    /// key and its ACTIVE occurrences with their keys. An empty occurrence
    /// list is a member the cascade cannot reach at all.
    pub(crate) type MemberOccurrences = (String, Vec<(String, Option<EncryptionPubkeys>)>);

    /// #843 — what the fan-out half of a cascade reports: the per-occurrence
    /// split (`granted` / `excluded`) AND the roster partition, from one
    /// enumeration.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub(crate) struct GrantReport {
        pub granted: Vec<String>,
        pub excluded: Vec<String>,
        pub roster: RosterPartition,
    }

    /// #843 (§12.11, I54) — **partition the enumerated roster.** Pure, and
    /// the ONE place every cascade (self/family, community, chunk) decides
    /// who is granted, excluded or absent, so the invariant has one home:
    ///
    /// - a member with no occurrence is `absent` (nothing to wrap to);
    /// - a member with occurrences but no usable keys is `excluded`, and
    ///   each bare occurrence is in the flat `excluded`;
    /// - a member with at least one usable occurrence is `granted` with
    ///   exactly those occurrences, its bare ones still in the flat
    ///   `excluded`.
    ///
    /// Returns the wrap targets (occurrence + keys, roster order) beside
    /// the report; the caller wraps and stores, and must store to EVERY
    /// target or fail — the report is what the write will have done.
    pub(crate) fn partition_roster(
        members: Vec<MemberOccurrences>,
    ) -> (Vec<(String, EncryptionPubkeys)>, GrantReport) {
        let mut targets = Vec::new();
        let mut report = GrantReport::default();
        for (member_key_id, occurrences) in members {
            if occurrences.is_empty() {
                report.roster.absent.push(member_key_id);
                continue;
            }
            let mut granted_here = Vec::new();
            for (occ_key_id, keys) in occurrences {
                match usable_keys(&keys) {
                    Some(k) => {
                        targets.push((occ_key_id.clone(), k.clone()));
                        report.granted.push(occ_key_id.clone());
                        granted_here.push(occ_key_id);
                    }
                    None => report.excluded.push(occ_key_id),
                }
            }
            if granted_here.is_empty() {
                report.roster.excluded.push(member_key_id);
            } else {
                report.roster.granted.push(MemberGrant {
                    member_key_id,
                    occurrence_key_ids: granted_here,
                });
            }
        }
        (targets, report)
    }

    /// Outcome of an [`encrypt_and_cascade`] write.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CascadeResult {
        /// The at-rest content address (SHA-256 of the stored ciphertext
        /// envelope) — the handle a later
        /// [`get_blob_for_viewer`](read_for_viewer) read targets.
        pub at_rest_sha256: [u8; 32],
        /// Recipient occurrence key_ids that received a v2 grant.
        pub granted: Vec<String>,
        /// Active recipient occurrence key_ids **fail-secure excluded**
        /// because they carried no valid `encryption_pubkeys` (§10.1.4).
        /// They get NO grant — the content stays unreachable to them
        /// until they register keys; never a plaintext fallback.
        pub excluded: Vec<String>,
        /// #843 (§12.11, I54) — the same fan-out by roster MEMBER: for
        /// `self` the owner identity alone, for `family` the family roster
        /// minus effective removals. The only view that names a member with
        /// no active occurrence.
        pub roster: RosterPartition,
    }

    impl CascadeResult {
        /// #843 — can NOBODY read what was just written? A roster fact:
        /// no member holds a grant.
        #[must_use]
        pub fn readable_by_nobody(&self) -> bool {
            self.roster.readable_by_nobody()
        }
    }

    fn map_dir_err(e: crate::federation::Error) -> BlobError {
        BlobError::Backend(format!("at-rest cascade directory: {e}"))
    }

    fn map_at_rest_err(e: AtRestError) -> BlobError {
        BlobError::Backend(format!("at-rest cascade crypto: {e}"))
    }

    /// Valid-now wrap target? A recipient is excluded unless its
    /// occurrence carries BOTH encryption-pubkey halves. (Validity by
    /// `valid_until` is already applied by the `*_active` enumeration +
    /// `resolve_encryption_keys`.)
    fn usable_keys(keys: &Option<EncryptionPubkeys>) -> Option<&EncryptionPubkeys> {
        keys.as_ref()
            .filter(|k| !k.x25519_base64.is_empty() && !k.ml_kem_768_base64.is_empty())
    }

    /// One newcomer's wrap target for the [`rekey_for_newcomers`] walk:
    /// an occurrence key plus its (maybe-absent) content-encryption keys.
    #[derive(Debug, Clone)]
    pub struct Newcomer {
        /// The newcomer occurrence's federation key_id.
        pub occurrence_key_id: String,
        /// Its content-encryption pubkeys, or `None` (⇒ fail-secure
        /// excluded — no grant, never a plaintext fallback).
        pub encryption_pubkeys: Option<EncryptionPubkeys>,
    }

    /// Outcome of a [`rekey_for_newcomers`] retroactive-ADD walk.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct RekeyResult {
        /// Distinct at-rest blobs in the cohort-visibility set (the blobs
        /// the existing cohort already holds grants on, in this scope).
        pub blobs_scanned: usize,
        /// `(newcomer_occurrence_key_id, grants_added)` — the count of NEW
        /// grant rows written for each newcomer (re-running is idempotent:
        /// a grant already present is a no-op and not counted).
        pub granted: Vec<(String, usize)>,
        /// Newcomer occurrence key_ids **fail-secure excluded** for lacking
        /// valid `encryption_pubkeys`. They receive NO grant on ANY blob
        /// in the set; the caller emits `hard_case:recipient_excluded`.
        pub excluded: Vec<String>,
        /// #848 §14 — the blobs on which at least one NEW grant was written,
        /// in walk order. Each is a content-axis `KeyGrant` set the caller
        /// must emit (the full set, re-read), or the newcomer's remote node
        /// never receives the key for historical bytes (CIRISPersist#850).
        pub changed_blobs: Vec<[u8; 32]>,
        /// v53.0.0 (CIRISPersist#969) — the stream epochs `(stream_id,
        /// epoch, group_key_id)` this node sealed on which a NEW grant was
        /// written: each a stream-axis `KeyGrant` set the caller emits. A
        /// newcomer to a stream-keyed file costs one wrap per epoch, not one
        /// per chunk.
        pub changed_streams: Vec<(String, u64, String)>,
    }

    /// Emit the membership-change `hard_case:*` observability events for a
    /// completed [`rekey_for_newcomers`] walk (CIRISPersist#161 Ask 3/4):
    /// one [`FAMILY_MEMBERSHIP_CHANGE`](crate::federation::hard_case::kind::FAMILY_MEMBERSHIP_CHANGE)
    /// per newcomer (the observed roster delta), and one
    /// [`RECIPIENT_EXCLUDED`](crate::federation::hard_case::kind::RECIPIENT_EXCLUDED)
    /// per fail-secure-excluded keyless newcomer. Idempotent on the
    /// deterministic `event_id`s — re-running the walk at the same logical
    /// instant re-emits nothing.
    ///
    /// `target_key_id` is the family_key_id (family add) or the identity
    /// key (self add). The events are recorded through the
    /// [`record_hard_case`](FederationDirectory::record_hard_case) surface.
    async fn emit_membership_hard_cases<B>(
        backend: &B,
        cohort_scope: &str,
        target_key_id: &str,
        result: &RekeyResult,
        observed_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), BlobError>
    where
        B: FederationDirectory + Sync,
    {
        use crate::federation::hard_case;
        // One membership-change event per newcomer (granted or excluded) —
        // the roster delta persist observed.
        let all_newcomers = result
            .granted
            .iter()
            .map(|(k, _)| k.as_str())
            .chain(result.excluded.iter().map(|k| k.as_str()));
        for member in all_newcomers {
            let granted_count = result
                .granted
                .iter()
                .find(|(k, _)| k == member)
                .map(|(_, n)| *n);
            crate::federation::hard_case::record_observation(
                backend,
                hard_case::HardCaseEvent {
                    event_id: hard_case::membership_change_event_id(
                        target_key_id,
                        member,
                        observed_at,
                    ),
                    kind: hard_case::kind::FAMILY_MEMBERSHIP_CHANGE.to_string(),
                    target_key_id: Some(target_key_id.to_string()),
                    subject_key_id: Some(member.to_string()),
                    detail: serde_json::json!({
                        // CEG §7.7 canonical payload (1.0-RC5): direction +
                        // subject + cohort + effective instant. The add path
                        // is `change_kind: "added"` (the removal path emits
                        // `"removed"` from `put_*_membership_revocation`).
                        "change_kind": hard_case::change_kind::ADDED,
                        "subject_key_id": member,
                        "cohort_key_id": target_key_id,
                        "effective_at": crate::federation::admission::render_signed_instant(observed_at),
                        // Diagnostic fields persist has always carried.
                        "cohort_scope": cohort_scope,
                        "blobs_scanned": result.blobs_scanned,
                        "grants_added": granted_count,
                        "excluded": granted_count.is_none(),
                    }),
                    emitted_at: observed_at,
                    emitter_key_id: String::new(),
                },
            )
            .await
            .map_err(|e| BlobError::Backend(format!("emit membership_change: {e}")))?;
        }
        // One recipient-excluded event per fail-secure exclusion.
        for excluded in &result.excluded {
            crate::federation::hard_case::record_observation(
                backend,
                hard_case::HardCaseEvent {
                    event_id: hard_case::recipient_excluded_event_id(
                        cohort_scope,
                        excluded,
                        observed_at,
                    ),
                    kind: hard_case::kind::RECIPIENT_EXCLUDED.to_string(),
                    target_key_id: Some(target_key_id.to_string()),
                    subject_key_id: Some(excluded.clone()),
                    detail: serde_json::json!({
                        "cohort_scope": cohort_scope,
                        "blobs_scanned": result.blobs_scanned,
                        "reason": "no_valid_encryption_pubkeys",
                    }),
                    emitted_at: observed_at,
                    emitter_key_id: String::new(),
                },
            )
            .await
            .map_err(|e| BlobError::Backend(format!("emit recipient_excluded: {e}")))?;
        }
        Ok(())
    }

    /// Membership-change driver for a **family** member-add (CEG §11.7.1 /
    /// §10.1.4, CIRISPersist#161 Ask 2/4) — the integration entry the
    /// [`Engine`](crate::Engine) dispatches.
    ///
    /// Resolves the newcomer member identity's active occurrences (the
    /// wrap targets) and the existing cohort recipients (every *other*
    /// active member identity's active occurrences), runs
    /// [`rekey_for_newcomers`] over the family-scope visibility set, and
    /// emits the membership `hard_case:*` events. Idempotent + fail-secure
    /// throughout. Returns the [`RekeyResult`].
    ///
    /// A keyless newcomer occurrence is excluded (no grant) and surfaced as
    /// `hard_case:recipient_excluded`; the family roster itself is the
    /// caller's responsibility (this runs *after* the roster admits the
    /// member — the roster already names them).
    ///
    /// # v31.0.0 (CIRISPersist#654) — the doc above is TRUE again
    ///
    /// It was written for the original contract and then quietly falsified in
    /// v6.2.0, when this driver started calling `add_family_member` itself. That
    /// call was the whole of #654's exploit surface: this driver holds NO key
    /// material — that is its point — so it could not produce, and cannot relay,
    /// an authority signature over a roster it grows with a `joined_at` it mints
    /// itself. Growing a roster from inside a key-less cascade orchestrator is
    /// not a thing that can be made safe; it is a thing that has to stop.
    ///
    /// So the roster grow moved back OUT, to the caller, which reaches it
    /// through the now-gated
    /// [`add_family_member`](crate::federation::FederationDirectory::add_family_member)
    /// / [`supersede_family`](crate::federation::FederationDirectory::supersede_family)
    /// with a real signature, and this driver REFUSES a newcomer the roster
    /// does not already name.
    ///
    /// The membership test is the **revocation-folded ACTIVE** roster, not the
    /// raw `members[]`. Under the old shape a removed member could be handed
    /// back every past family blob simply by re-running the driver — it would
    /// re-add them to the roster and then re-key them — which is a
    /// forward-secrecy hole in the one direction forward secrecy is supposed to
    /// be automatic for the family tier.
    pub async fn rekey_family_member_add<B>(
        _backend: &B,
        _family_key_id: &str,
        _new_member_identity_key_id: &str,
        _observed_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<RekeyResult, BlobError>
    where
        B: FederationDirectory + BlobStorage + Sync,
    {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::BlobError::Backend(
            "rekey_family_member_add: not re-sourced in v62 (unsupported)".to_owned(),
        ))
    }

    /// Membership-change driver for a **self** occurrence-add (CEG §11.7.1
    /// / §10.1.4) — a person admitting a new device-occurrence into their
    /// self-collective.
    ///
    /// Newcomers = the named new occurrence(s); existing cohort = the
    /// identity's *other* active occurrences. Runs the self-scope re-key +
    /// emits the membership events. Mirror of [`rekey_family_member_add`].
    pub async fn rekey_self_occurrence_add<B>(
        _backend: &B,
        _identity_key_id: &str,
        _new_occurrence_key_ids: &[String],
        _observed_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<RekeyResult, BlobError>
    where
        B: FederationDirectory + BlobStorage + Sync,
    {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::BlobError::Backend(
            "rekey_self_occurrence_add: not re-sourced in v62 (unsupported)".to_owned(),
        ))
    }

    /// Does `device` lack a blob or stream epoch wrap that `others` hold in
    /// `scope` for `group` on this node? Index reads only. #984: bounded by
    /// the group, as the walk it gates is.
    async fn device_lacks_cohort_keys<B>(
        backend: &B,
        scope: &str,
        group: &str,
        others: &[String],
        device: &str,
    ) -> Result<bool, BlobError>
    where
        B: BlobStorage + Sync,
    {
        if others.is_empty() {
            return Ok(false);
        }
        let me = [device.to_owned()];
        let held: std::collections::HashSet<[u8; 32]> = backend
            .list_at_rest_blobs_for_recipients(&me, scope, group)
            .await?
            .into_iter()
            .collect();
        if backend
            .list_at_rest_blobs_for_recipients(others, scope, group)
            .await?
            .iter()
            .any(|sha| !held.contains(sha))
        {
            return Ok(true);
        }
        let key = |r: &crate::federation::StreamDekRecord| {
            (r.stream_id.clone(), r.epoch, r.owner_key_id.clone())
        };
        let held: std::collections::HashSet<_> = backend
            .stream_dek_list_for_recipients(&me, scope, group)
            .await?
            .iter()
            .map(key)
            .collect();
        Ok(backend
            .stream_dek_list_for_recipients(others, scope, group)
            .await?
            .iter()
            .any(|r| !held.contains(&key(r))))
    }

    /// Why a device re-wrap could not give the device an epoch the member
    /// holds a grant on (CC 5.1 P4 `ContentMiss`, fail-honest). Each reason
    /// asks something different of the host.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EpochMissReason {
        /// This node minted the epoch and has since destroyed its key
        /// material (the state row stands, the wrap is NULL): the content is
        /// gone by policy and no one can recover the DEK.
        Destroyed,
        /// This node's own key minted the epoch and its self-retention row is
        /// gone without a destroy — local loss. Escalate: nothing on the mesh
        /// can re-wrap it (a backend that does not know its own key cannot
        /// tell its epochs from a peer's, and reports this, not the benign
        /// reason).
        LostLocally,
        /// Another node minted the epoch; this node knows it only through the
        /// member's wrap. Expected: the MINTER re-wraps it to the device when
        /// the device's owner-binding reaches it
        /// ([`rewrap_own_epochs_to_member_devices`]), and its signed
        /// `KeyGrant` set is what carries the wrap (§11).
        MintedElsewhere,
    }

    impl EpochMissReason {
        /// Stable token for logs and the FFI summary.
        #[must_use]
        pub fn as_str(self) -> &'static str {
            match self {
                EpochMissReason::Destroyed => "destroyed",
                EpochMissReason::LostLocally => "lost_locally",
                EpochMissReason::MintedElsewhere => "minted_elsewhere",
            }
        }
    }

    /// One `(community, minter, epoch)` the member holds and the device
    /// could not be given, with the reason.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct EpochMiss {
        /// The epoch's minter (#848).
        pub minter_key_id: String,
        /// The minter's epoch.
        pub epoch: u64,
        /// Why no wrap was written.
        pub reason: EpochMissReason,
    }

    /// Outcome of a [`rekey_community_member_device_add`] re-wrap — the
    /// [`RekeyResult`] shape on the epoch axis.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct DeviceRekeyResult {
        /// Distinct `(minter, epoch)` pairs the member held a grant on.
        pub epochs_scanned: usize,
        /// `(minter, epoch)` pairs of THIS node's own epochs (minter == this
        /// node's key) on which this call wrote the device's grant (the insert
        /// took), in walk order. Each is an epoch-axis `KeyGrant` set the
        /// caller emits — or leaves dirty for the pending-set loop to emit —
        /// else the device's remote node never receives the key.
        pub granted: Vec<(String, u64)>,
        /// `(minter, epoch)` pairs this call wrote the device's grant on
        /// LOCALLY under a minter that is not this node's key (a former node
        /// key, a pre-#876 row): readable here, never emitted, because a set
        /// is signed by its minter and this node cannot sign as that one.
        pub local_only: Vec<(String, u64)>,
        /// `(minter, epoch)` pairs the device already held a grant on — a
        /// re-run, or a concurrent call whose insert landed first.
        pub already_held: Vec<(String, u64)>,
        /// Epochs the member holds whose DEK this node cannot recover —
        /// REPORTED, never skipped in silence.
        pub content_miss: Vec<EpochMiss>,
    }

    // Test-only count of v2 wraps `rewrap_held_epochs` computed on this
    // thread — a re-run over already-held epochs must compute none (the
    // pre-check is what keeps a boot sweep from re-encapsulating every held
    // epoch to every device).
    #[cfg(test)]
    thread_local! {
        pub(crate) static REWRAPS_COMPUTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// v50.0.0 (CIRISPersist#916, `FSD/SECOND_DEVICE.md` §3) — **the member's
    /// clean holders**: the keys whose grants are what `member_key_id` holds.
    /// A caller excludes the device it is adding.
    ///
    /// Candidates: the member key, every occurrence the member has ever
    /// spoken through (a lost device's grants are still what the member
    /// held), and every node the member owns. A candidate is DROPPED when
    /// any other party has ever held it — someone else ever issued an
    /// owner-binding over it (live, lapsed or withdrawn: a live foreign or
    /// ambiguous owner is a special case), or it has an identity row under
    /// someone else (#851: one key can be bound under several identities).
    /// Such a key's grants may belong to the other party's span — an epoch
    /// minted while the member was absent from the room — and the member
    /// never held those.
    ///
    /// Fail-closed by construction rather than by instant: the only instants
    /// that could bound a key's "span" are `asserted_at`s the binding's
    /// signer chose (and a login anchor is re-asserted at every login), so a
    /// span cut on them would either be forgeable backwards or drop the
    /// member's real history. A shared or transferred device therefore
    /// contributes nothing; the member's other devices still do.
    pub(crate) async fn member_holders<B>(
        backend: &B,
        member_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error>
    where
        B: FederationDirectory + Sync,
    {
        use crate::federation::admission::{is_owner_binding_envelope, nodes_owned_by};
        use crate::federation::types::attestation_type;
        let mut candidates: std::collections::BTreeSet<String> = backend
            .list_identity_occurrences_for(member_key_id)
            .await?
            .into_iter()
            .map(|o| o.occurrence_key_id)
            .collect();
        candidates.extend(nodes_owned_by(backend, member_key_id).await?);
        candidates.remove(member_key_id);

        let mut out = vec![member_key_id.to_owned()];
        for h in candidates {
            // Ever bound by anyone else — live, lapsed or withdrawn, which also
            // covers a live foreign owner and an ambiguous one.
            let mut bound_by_another = false;
            let mut pages = crate::federation::attestation_query::AttestationQuery::to(
                &h,
                crate::federation::attestation_query::FOLD_PAGE,
            )
            .types(&[attestation_type::DELEGATES_TO])
            .pages();
            while let Some(page) = pages.next(backend).await? {
                if page.iter().any(|a| {
                    is_owner_binding_envelope(&a.attestation_envelope)
                        && a.attesting_key_id != member_key_id
                }) {
                    bound_by_another = true;
                    break;
                }
            }
            if bound_by_another {
                continue;
            }
            if backend
                .list_identity_occurrences_by_occurrence_key(&h)
                .await?
                .iter()
                .any(|o| o.identity_key_id != member_key_id && o.identity_key_id != h)
            {
                continue;
            }
            out.push(h);
        }
        Ok(out)
    }

    /// v50.0.0 (CIRISPersist#916) — the re-wrap itself, shared by the host's
    /// door and the minter-side sweep. Authority is the CALLER's: both check
    /// the owner-binding and the roster before calling. Re-wraps every epoch
    /// the member's `holders` ([`member_holders`], computed once per member
    /// by the caller) hold a grant on — only `me`'s when `only_mine` (the
    /// sweep re-wraps its own epochs and no one else's) — to `device`'s
    /// `keys`, from persist's own self-retention row. `me` is this node's
    /// key, named by the caller: it decides `granted` vs `local_only` and
    /// `minted_elsewhere` vs `lost_locally`, so it is never guessed here.
    async fn rewrap_held_epochs<B>(
        backend: &B,
        community_key_id: &str,
        holders: &[String],
        device: &str,
        keys: &EncryptionPubkeys,
        me: &str,
        only_mine: bool,
    ) -> Result<DeviceRekeyResult, crate::federation::Error>
    where
        B: FederationDirectory + BlobStorage + Sync,
    {
        use crate::federation::Error;
        let blob = |e: BlobError| Error::Backend(format!("device re-wrap (#916): {e}"));
        let holders: Vec<String> = holders.iter().filter(|h| *h != device).cloned().collect();
        let held: Vec<(String, u64)> = backend
            .community_dek_member_grant_epochs(community_key_id, &holders)
            .await
            .map_err(blob)?
            .into_iter()
            .filter(|(m, _)| !only_mine || m == me)
            .collect();

        let mut result = DeviceRekeyResult {
            epochs_scanned: held.len(),
            ..DeviceRekeyResult::default()
        };
        if held.is_empty() {
            return Ok(result);
        }
        let content_master = backend.load_or_init_content_master().await.map_err(blob)?;
        for (minter, epoch) in held {
            if backend
                .community_dek_has_member_grant(community_key_id, &minter, epoch, device)
                .await
                .map_err(blob)?
            {
                result.already_held.push((minter, epoch));
                continue;
            }
            let Some(wrapped) = backend
                .community_dek_get_self_retention(community_key_id, &minter, epoch)
                .await
                .map_err(blob)?
            else {
                // A destroyed epoch of OUR OWN keeps its state row with NULL
                // material (V139); a peer's epoch has no row here at all, and
                // neither has one of ours whose row was lost.
                let reason = if backend
                    .community_dek_key_state(community_key_id, &minter, epoch)
                    .await
                    .map_err(blob)?
                    .is_some()
                {
                    EpochMissReason::Destroyed
                } else if minter != me {
                    EpochMissReason::MintedElsewhere
                } else {
                    EpochMissReason::LostLocally
                };
                result.content_miss.push(EpochMiss {
                    minter_key_id: minter,
                    epoch,
                    reason,
                });
                continue;
            };
            let dek = unwrap_dek_for_persist(&content_master, &wrapped)
                .map_err(|e| blob(map_at_rest_err(e)))?;
            #[cfg(test)]
            REWRAPS_COMPUTED.with(|c| c.set(c.get() + 1));
            let wrap = wrap_dek_v2(&keys.x25519_base64, &keys.ml_kem_768_base64, &dek)
                .map_err(|e| blob(map_at_rest_err(e)))?;
            // The insert decides, not the pre-check: a concurrent call that
            // wrote first makes this one `already_held`, honestly.
            if !backend
                .community_dek_put_member_grant(
                    community_key_id,
                    &minter,
                    epoch,
                    device,
                    WRAP_ALGORITHM_V2,
                    &wrap,
                )
                .await
                .map_err(blob)?
            {
                result.already_held.push((minter, epoch));
            } else if minter == me {
                result.granted.push((minter, epoch));
            } else {
                result.local_only.push((minter, epoch));
            }
        }
        Ok(result)
    }

    /// What a minter-side sweep re-wrapped: every `(community, epoch)` of
    /// the minter's own that gained a device's grant (each is a `KeyGrant`
    /// set the caller emits; the grant also leaves the epoch dirty in the
    /// V146 ledger, so the pending-set loop emits it if the caller does not),
    /// and the member devices it could not wrap to for want of content-KEM
    /// keys (the next sweep retries).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct MinterRewrapReport {
        /// `(community_key_id, epoch)` of `minter_key_id`'s that changed.
        pub changed: Vec<(String, u64)>,
        /// `(community_key_id, device)` pairs skipped: no usable keys yet.
        pub keyless: Vec<(String, String)>,
    }

    /// v51.0.0 (CIRISPersist#923, CIRISConstitution#114) — the associated
    /// data a sealed descriptor is bound to: persist-framed, domain-separated
    /// from the bytes' own AAD, so a descriptor lifted onto another blob (or
    /// the blob's ciphertext presented as a descriptor) does not open.
    pub fn sealed_descriptor_aad(at_rest_sha256: &[u8; 32]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(SEALED_DESCRIPTOR_DOMAIN.len() + 32);
        aad.extend_from_slice(SEALED_DESCRIPTOR_DOMAIN);
        aad.extend_from_slice(at_rest_sha256);
        aad
    }

    /// The domain label of [`sealed_descriptor_aad`].
    pub const SEALED_DESCRIPTOR_DOMAIN: &[u8] = b"ciris.sealed_descriptor.v1";

    /// The plaintext cap on a descriptor (`{name, format, codec?}` as JCS —
    /// never a payload): [`crate::federation::media_source::SEALED_DESCRIPTOR_MAX_BYTES`]
    /// minus the envelope header and tag.
    pub const SEALED_DESCRIPTOR_PLAINTEXT_MAX: usize =
        crate::federation::media_source::SEALED_DESCRIPTOR_MAX_BYTES
            - AT_REST_ENVELOPE_MAGIC.len()
            - NONCE_LEN
            - 16;

    /// v43.0.0 (`BLOB_ENCRYPTION_AT_REST.md` §11.2) — **THE write door**, as
    /// a free function so the Engine and the PyO3 surface share one body
    /// rather than two copies that can drift.
    ///
    /// Store `plaintext` at `cohort_scope`. The tier is resolved from the
    /// DIRECTORY ([`resolve_write_tier`](super::resolve_write_tier)); the
    /// caller never supplies it and never supplies sealed bytes:
    /// - **Plaintext** (commons, an AUTHORIZED infrastructure community — CC
    ///   4.4.3.2.1 — or a `public` room, CC 3.2) → stored as given, the
    ///   holding claim placed at `federation` in the same transaction, row
    ///   records the scope;
    /// - **InvisibleEncrypted** (`self` / `family`) → the self/family cascade:
    ///   fresh DEK, wrapped to every active occurrence. The owner (self) or
    ///   family key rides in `community_key_id`'s slot;
    /// - **CommunityDek** → the community cascade under the current epoch
    ///   DEK, wrapped to every active member.
    ///
    /// v55.0.0 (CIRISPersist#989, CC 3.1.3.3) — at both sealed tiers the
    /// cascade then announces this node's holding claim through
    /// [`emit_holding_claim`](crate::federation::holding_claim::emit_holding_claim),
    /// placed at the content's own scope (`self`, the family, the room) and
    /// therefore reaching only the cohort. A node not in that cohort (an
    /// unclaimed node, a server-class occurrence holding its owner's `self`
    /// content) stores the bytes and claims nothing.
    ///
    /// There is no other consumer-reachable write that accepts an encrypted
    /// cohort. The commons doors record `federation` by construction and
    /// cannot be pointed at a private cohort. That is what makes §11.10 I1
    /// true rather than checked.
    ///
    /// `aad` (#831, §11.2 (7)) — caller-supplied associated data, bound into
    /// the seal at both encrypted tiers and NEVER stored; the reader presents
    /// the same bytes to [`read_any_for_viewer`] or the open fails. What it
    /// binds is whatever the caller holds beside the blob — a chat row's
    /// author, signed instant and epoch — so a ciphertext lifted onto another
    /// row does not open there. `Some(aad)` at a plaintext tier is refused
    /// (`InvalidArgument`): nothing to bind it to, and dropping it would leave
    /// the caller believing in a binding that does not exist.
    ///
    /// `pqc` — CIRISPersist#851 §20.5: a classical-only claim is confined to
    /// local tier (CC 5.3.2.4.3.1); with a LocalSigner the claim is
    /// hybrid-signed so peers admit it.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_blob_scoped<B>(
        _backend: &B,
        _local: &crate::signing::LocalSigner,
        _cohort_scope: &str,
        _community_key_id: Option<&str>,
        _plaintext: &[u8],
        _media_type: Option<&str>,
        _aad: Option<&[u8]>,
    ) -> Result<crate::federation::PutBlobScopedResult, BlobError>
    where
        B: BlobStorage + crate::federation::FederationDirectory + Sync,
    {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::BlobError::Backend(
            "put_blob_scoped: not re-sourced in v62 (unsupported)".to_owned(),
        ))
    }

    /// The decrypt half of [`read_for_viewer`], for a caller that has ALREADY
    /// authorized the viewer and parsed the envelope (the §11.3 read door).
    /// Recovers the DEK through persist's self-retention row.
    ///
    /// #848 (§13, §17) — the DEK comes from persist's self-retention grant
    /// where THIS node sealed the blob, and from the VIEWER's own grant —
    /// opened with this node's content-KEM private halves — where a peer
    /// did (the owner's other device, I65). The caller authorized the viewer
    /// on the row already; the viewer's grant is the material, not the
    /// decision.
    pub async fn read_for_viewer_sealed<B>(
        backend: &B,
        at_rest_sha256: &[u8; 32],
        viewer_key_id: &str,
        envelope: &AtRestEnvelope,
        aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, BlobError>
    where
        B: BlobStorage + Sync,
    {
        let dek = recover_blob_dek_for_viewer(backend, at_rest_sha256, viewer_key_id).await?;
        open(&dek, envelope, aad).map_err(super::open_err(at_rest_sha256, map_at_rest_err))
    }

    /// #848 — recover a self/family blob's DEK: the self-retention row if
    /// this node sealed it, else the viewer's own wrap under this node's
    /// content-KEM identity (a peer sealed it and the grant arrived by
    /// `KeyGrant`). Authorization is the caller's.
    pub(crate) async fn recover_blob_dek_for_viewer<B>(
        backend: &B,
        at_rest_sha256: &[u8; 32],
        viewer_key_id: &str,
    ) -> Result<[u8; DEK_LEN], BlobError>
    where
        B: BlobStorage + Sync,
    {
        if let Some((_alg, wrapped)) = backend
            .get_at_rest_grant(at_rest_sha256, PERSIST_SELF_RECIPIENT)
            .await?
        {
            let content_master = backend.load_or_init_content_master().await?;
            return unwrap_dek_for_persist(&content_master, &wrapped).map_err(map_at_rest_err);
        }
        let Some((_alg, wrapped)) = backend
            .get_at_rest_grant(at_rest_sha256, viewer_key_id)
            .await?
        else {
            return Err(BlobError::NotGranted {
                sha256_hex: hex::encode(at_rest_sha256),
                viewer_key_id: viewer_key_id.to_owned(),
            });
        };
        let private = backend.load_content_kem_private_halves().await?;
        unwrap_dek_v2_json(&private, &wrapped).map_err(|e| {
            BlobError::Backend(format!(
                "at-rest blob {}: no persist self-retention grant, and the wrap addressed to                  {viewer_key_id:?} does not open with this node's content-KEM identity — that                  occurrence's private half lives on another device ({e})",
                hex::encode(at_rest_sha256)
            ))
        })
    }

    /// The default-tier read: recover the plaintext blob body for a
    /// granted viewer. Persist unwraps the DEK (via its content-master
    /// self-retention grant), AES-GCM-decrypts, and returns the bytes.
    ///
    /// - [`BlobError::NotHeld`] if the at-rest bytes are absent.
    /// - [`BlobError::NotGranted`] if the viewer holds no grant (a
    ///   non-recipient, a revoked recipient, or a recipient that was
    ///   fail-secure excluded at write time).
    pub async fn read_for_viewer<B>(
        backend: &B,
        at_rest_sha256: &[u8; 32],
        viewer_key_id: &str,
    ) -> Result<Vec<u8>, BlobError>
    where
        B: BlobStorage + Sync,
    {
        // 1. The viewer's grant must exist (fail-secure gate). The
        //    grant's wrapped DEK shape is irrelevant to the default tier
        //    (persist decrypts via its own self-retention row); the
        //    viewer grant is the *authorization* predicate. A viewer with
        //    no grant is NotGranted even if the bytes are present.
        let viewer_grant = backend
            .get_at_rest_grant(at_rest_sha256, viewer_key_id)
            .await?;
        if viewer_grant.is_none() {
            return Err(BlobError::NotGranted {
                sha256_hex: hex::encode(at_rest_sha256),
                viewer_key_id: viewer_key_id.to_string(),
            });
        }

        // 2. The bytes must be held.
        let body = backend.get_blob(at_rest_sha256).await?;
        let envelope_bytes = match body {
            Some(BlobBody::Inline(b)) => b,
            Some(_) => {
                return Err(BlobError::InvalidArgument(
                    "at-rest blob is not an inline ciphertext envelope".into(),
                ))
            }
            None => {
                return Err(BlobError::NotHeld {
                    sha256_hex: hex::encode(at_rest_sha256),
                })
            }
        };
        let envelope = AtRestEnvelope::from_bytes(&envelope_bytes).map_err(map_at_rest_err)?;

        // 3. Recover the DEK via persist's content-master self-retention.
        let self_grant = backend
            .get_at_rest_grant(at_rest_sha256, PERSIST_SELF_RECIPIENT)
            .await?
            .ok_or_else(|| {
                BlobError::Backend(format!(
                    "at-rest blob {} has a viewer grant but no persist self-retention row \
                     (corrupt cascade state)",
                    hex::encode(at_rest_sha256)
                ))
            })?;
        let content_master = backend.load_or_init_content_master().await?;
        let dek =
            unwrap_dek_for_persist(&content_master, &self_grant.1).map_err(map_at_rest_err)?;

        // 4. Decrypt + return plaintext. (#831 — this legacy door carries no AAD.)
        open(&dek, &envelope, None).map_err(super::open_err(at_rest_sha256, map_at_rest_err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #843 (§12.11, I54) — the partition, on the pure function every
    /// cascade shares. Each member lands in exactly one list; a granted
    /// member's bare device stays in the flat `excluded`.
    #[test]
    fn partition_roster_puts_every_member_in_exactly_one_list_843() {
        use super::orchestrate::partition_roster;
        use crate::federation::types::EncryptionPubkeys;
        use crate::federation::MemberGrant;
        let keyed = || {
            Some(EncryptionPubkeys {
                x25519_base64: "x".into(),
                ml_kem_768_base64: "m".into(),
            })
        };
        let half = || {
            Some(EncryptionPubkeys {
                x25519_base64: "x".into(),
                ml_kem_768_base64: String::new(),
            })
        };
        let members = vec![
            ("absent".to_owned(), vec![]),
            (
                "bare".to_owned(),
                vec![("bare-1".to_owned(), None), ("bare-2".to_owned(), half())],
            ),
            (
                "mixed".to_owned(),
                vec![
                    ("mixed-old".to_owned(), None),
                    ("mixed-new".to_owned(), keyed()),
                ],
            ),
            ("keyed".to_owned(), vec![("keyed-1".to_owned(), keyed())]),
        ];
        let (targets, r) = partition_roster(members);
        assert_eq!(
            targets.iter().map(|(o, _)| o.as_str()).collect::<Vec<_>>(),
            ["mixed-new", "keyed-1"],
            "the wrap targets are exactly the granted occurrences, roster order"
        );
        assert_eq!(r.granted, ["mixed-new", "keyed-1"]);
        assert_eq!(r.excluded, ["bare-1", "bare-2", "mixed-old"]);
        assert_eq!(r.roster.absent, ["absent"]);
        assert_eq!(r.roster.excluded, ["bare"]);
        assert_eq!(
            r.roster.granted,
            vec![
                MemberGrant {
                    member_key_id: "mixed".into(),
                    occurrence_key_ids: vec!["mixed-new".into()],
                },
                MemberGrant {
                    member_key_id: "keyed".into(),
                    occurrence_key_ids: vec!["keyed-1".into()],
                },
            ]
        );
        assert!(!r.roster.readable_by_nobody());
        let mut seen: Vec<&str> = r
            .roster
            .granted
            .iter()
            .map(|g| g.member_key_id.as_str())
            .chain(r.roster.excluded.iter().map(String::as_str))
            .chain(r.roster.absent.iter().map(String::as_str))
            .collect();
        seen.sort_unstable();
        assert_eq!(
            seen,
            ["absent", "bare", "keyed", "mixed"],
            "exactly once each"
        );
    }

    /// #843 — `readable_by_nobody` is a ROSTER fact: true when every member
    /// is absent (nothing enumerated, nothing excluded) exactly as when every
    /// occurrence is bare; and `false` at the plaintext tier, where there is
    /// no fan-out and everyone can read.
    #[test]
    fn readable_by_nobody_is_a_roster_fact_843() {
        use super::orchestrate::partition_roster;
        use crate::federation::types::cohort_scope::CryptoTier;
        use crate::federation::{PutBlobScopedResult, RosterPartition};
        let (_, all_absent) = partition_roster(vec![("a".into(), vec![]), ("b".into(), vec![])]);
        assert!(all_absent.granted.is_empty() && all_absent.excluded.is_empty());
        assert!(
            all_absent.roster.readable_by_nobody(),
            "nothing enumerated, nothing excluded, and nobody can read"
        );
        let (_, all_bare) = partition_roster(vec![("a".into(), vec![("a-1".into(), None)])]);
        assert!(all_bare.roster.readable_by_nobody());
        let (_, empty) = partition_roster(vec![]);
        assert!(
            empty.roster.readable_by_nobody(),
            "an empty roster grants nobody"
        );

        let plain = PutBlobScopedResult {
            at_rest_sha256: [0; 32],
            tier: CryptoTier::Plaintext,
            epoch: None,
            granted: vec![],
            excluded: vec![],
            roster: RosterPartition::default(),
            key_grant_emission: None,
        };
        assert!(
            !plain.readable_by_nobody(),
            "a plaintext row has no fan-out and is readable by everyone"
        );
        let sealed = PutBlobScopedResult {
            tier: CryptoTier::CommunityDek,
            ..plain.clone()
        };
        assert!(
            sealed.readable_by_nobody(),
            "the same empty roster at a sealed tier"
        );
        let sealed_self = PutBlobScopedResult {
            tier: CryptoTier::InvisibleEncrypted,
            ..plain
        };
        assert!(sealed_self.readable_by_nobody());
    }

    #[test]
    fn envelope_round_trips_through_bytes() {
        let env = AtRestEnvelope {
            nonce: [0x11; NONCE_LEN],
            ciphertext: vec![1, 2, 3, 4, 5],
        };
        let bytes = env.to_bytes();
        assert!(AtRestEnvelope::has_magic(&bytes));
        let back = AtRestEnvelope::from_bytes(&bytes).unwrap();
        assert_eq!(env, back);
    }

    #[test]
    fn plaintext_body_is_not_mistaken_for_an_envelope() {
        let plain = b"a perfectly ordinary plaintext note about the cat";
        assert!(!AtRestEnvelope::has_magic(plain));
        let err = AtRestEnvelope::from_bytes(plain).unwrap_err();
        assert!(matches!(err, AtRestError::Decode(_)));
    }

    #[test]
    fn from_bytes_rejects_truncated_header() {
        let err = AtRestEnvelope::from_bytes(&AT_REST_ENVELOPE_MAGIC[..4]).unwrap_err();
        assert!(matches!(err, AtRestError::Decode(_)));
    }

    #[test]
    fn seal_open_round_trip_recovers_plaintext() {
        let dek = fresh_dek().unwrap();
        let pt = b"family photo bytes";
        let env = seal(&dek, pt, None).unwrap();
        // The sealed envelope must NOT equal the plaintext.
        assert_ne!(env.to_bytes(), pt.to_vec());
        let back = open(&dek, &env, None).unwrap();
        assert_eq!(back, pt);
        assert_eq!(
            env.to_bytes().len(),
            pt.len() + AT_REST_ENVELOPE_OVERHEAD,
            "the overhead constant IS the envelope's overhead"
        );
        assert_eq!(
            sealed_plaintext_len(env.to_bytes().len() as u64),
            Some(pt.len() as u64)
        );
        assert_eq!(
            sealed_plaintext_len(AT_REST_ENVELOPE_OVERHEAD as u64 - 1),
            None
        );
    }

    #[test]
    fn open_rejects_wrong_dek() {
        let dek = fresh_dek().unwrap();
        let env = seal(&dek, b"secret", None).unwrap();
        let wrong = [0x99u8; DEK_LEN];
        assert!(matches!(
            open(&wrong, &env, None),
            Err(AtRestError::SealDidNotOpen(_))
        ));
    }

    /// #831 — the twins bind the data and refuse across entry points.
    #[test]
    fn seal_aad_binds_the_data_and_refuses_across_entry_points() {
        let dek = fresh_dek().unwrap();
        let pt = b"alice's message";
        let row_a: &[u8] = b"alice\n2026-09-09T00:00:00.000Z\n1";
        let row_m: &[u8] = b"mallory\n2026-09-09T00:00:01.000Z\n1";
        let env = seal_aad(&dek, Some(row_a), pt).unwrap();
        assert_ne!(env.to_bytes(), pt.to_vec());
        assert!(
            !env.to_bytes().windows(row_a.len()).any(|w| w == row_a),
            "the data is bound, not stored"
        );
        assert_eq!(open_aad(&dek, Some(row_a), &env).unwrap(), pt);
        assert!(matches!(
            open_aad(&dek, Some(row_m), &env),
            Err(AtRestError::SealDidNotOpen(_))
        ));
        assert!(matches!(
            open_aad(&dek, None, &env),
            Err(AtRestError::SealDidNotOpen(_))
        ));
        assert!(matches!(
            open(&dek, &env, None),
            Err(AtRestError::SealDidNotOpen(_))
        ));
        let msg = open_aad(&dek, Some(row_m), &env).unwrap_err().to_string();
        assert!(msg.contains("did not belong to the row"), "{msg}");
        assert!(!msg.contains("alice") && !msg.contains("mallory"), "{msg}");

        // `None` is exactly seal/open; data against an AAD-less seal refuses.
        let plain = seal_aad(&dek, None, pt).unwrap();
        assert_eq!(open(&dek, &plain, None).unwrap(), pt);
        assert_eq!(open_aad(&dek, None, &plain).unwrap(), pt);
        assert!(matches!(
            open_aad(&dek, Some(row_a), &plain),
            Err(AtRestError::SealDidNotOpen(_))
        ));
        // `Some(b"")` ≡ `None` — verify pins encrypt_aad(.., b"", ..) ≡ encrypt.
        let empty = seal_aad(&dek, Some(b""), pt).unwrap();
        assert_eq!(open(&dek, &empty, None).unwrap(), pt);
    }

    #[test]
    fn persist_self_wrap_round_trip() {
        let master = [0x42u8; DEK_LEN];
        let dek = fresh_dek().unwrap();
        let wrapped = wrap_dek_for_persist(&master, &dek).unwrap();
        let back = unwrap_dek_for_persist(&master, &wrapped).unwrap();
        assert_eq!(back, dek);
    }

    #[test]
    fn persist_self_unwrap_rejects_wrong_master() {
        let master = [0x42u8; DEK_LEN];
        let dek = fresh_dek().unwrap();
        let wrapped = wrap_dek_for_persist(&master, &dek).unwrap();
        let wrong = [0x43u8; DEK_LEN];
        assert!(matches!(
            unwrap_dek_for_persist(&wrong, &wrapped),
            Err(AtRestError::Crypto(_))
        ));
    }

    #[test]
    fn recipient_v2_wrap_round_trips_via_ciris_crypto() {
        use ciris_crypto::x25519;
        let x_priv: [u8; 32] = [0x42; 32];
        let x_pub = x25519::public_from_secret(&x_priv);
        let (ml_priv, ml_pub) = ciris_crypto::ml_kem::generate_keypair().unwrap();
        let dek = fresh_dek().unwrap();

        let json = wrap_dek_v2(&B64.encode(x_pub), &B64.encode(&ml_pub), &dek).unwrap();
        // v25.1.0 (#582, CC 5.1 / CIRISVerify#234) — assert against the
        // CONSTANT, not a spelling. The literal used to be pinned here, so the
        // v11.1.0 hyphenated→snake_case re-cut turned an unrelated crypto
        // round-trip test into a red. What this test owns is "the envelope
        // advertises the algorithm the wrap actually used"; which string that
        // is belongs to verify, and CC 5.1 is where it is ratified.
        assert!(json.contains(ciris_crypto::key_grant::KEY_GRANT_ALGORITHM_V2));
        assert!(
            !json.contains(crate::federation::key_grant::KEY_GRANT_ALGORITHM_V2_LEGACY_HYPHENATED),
            "the non-conformant hyphenated alias must never be EMITTED: {json}"
        );

        // Recover via the wheel_key_grant unwrap surface shape.
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let eph: [u8; 32] = B64
            .decode(v["ephemeral_x25519_public_key_b64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let ml_ct = B64
            .decode(v["ml_kem_ciphertext_b64"].as_str().unwrap())
            .unwrap();
        let nonce: [u8; 12] = B64
            .decode(v["nonce_b64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let ct = B64.decode(v["ciphertext_b64"].as_str().unwrap()).unwrap();
        let wrap = ciris_crypto::key_grant::KeyGrantWrapV2 {
            ephemeral_x25519_public_key: eph,
            ml_kem_ciphertext: ml_ct,
            nonce,
            ciphertext: ct,
        };
        let back =
            ciris_crypto::key_grant::unwrap_dek_v2(&x_priv, &ml_priv, &ml_pub, &wrap).unwrap();
        assert_eq!(back, dek);
    }
}

#[cfg(test)]
mod content_master_root_tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;

    /// v43.0.0 (§10.2) — a `software` row is used verbatim.
    #[test]
    fn software_row_yields_its_own_bytes() {
        let key = [7u8; 32];
        let got = resolve_persisted_content_master("software", Some(&B64.encode(key)))
            .expect("software row resolves");
        assert_eq!(
            got, key,
            "the stored bytes ARE the master; nothing re-derives"
        );
    }

    /// The failure this function exists to make loud.
    ///
    /// A `hardware` row carries no key bytes, so it must re-derive. When the
    /// sealed seed is unreachable the ONLY safe answer is an error: minting a
    /// replacement would report success over a corpus that can no longer be
    /// decrypted — including the content-KEM private halves, which are
    /// themselves sealed under this key.
    ///
    /// Under `cfg(not(feature = "secrets"))` the derivation is structurally
    /// unavailable, so this is exactly the production shape of "seed gone".
    #[test]
    #[cfg(not(feature = "secrets"))]
    fn hardware_row_without_a_reachable_seed_is_a_hard_error_never_a_fallback() {
        let err = resolve_persisted_content_master("hardware", None)
            .expect_err("a hardware row with no reachable seed must NOT resolve");
        let msg = err.to_string();
        assert!(
            msg.contains("hardware-rooted") && msg.contains("unreachable"),
            "error must name the cause, got: {msg}"
        );
        assert!(
            msg.contains("Refusing to mint a replacement"),
            "error must say why it refuses rather than falling back, got: {msg}"
        );
    }

    /// Malformed rows fail rather than defaulting.
    #[test]
    fn malformed_rows_refuse() {
        assert!(resolve_persisted_content_master("software", None).is_err());
        assert!(resolve_persisted_content_master("nonsense", None).is_err());
        // wrong length
        assert!(
            resolve_persisted_content_master("software", Some(&B64.encode([1u8; 16]))).is_err()
        );
        // not base64
        assert!(resolve_persisted_content_master("software", Some("!!!not b64!!!")).is_err());
    }

    /// `ContentMasterSource` must never let a caller record a software master
    /// as hardware: the two carry different payloads by construction, so the
    /// mistake is not expressible rather than merely discouraged.
    #[test]
    fn the_source_variants_cannot_be_confused() {
        match content_master_key(true) {
            // On a host with no TPM (CI, dev) this is the expected arm.
            ContentMasterSource::SoftwareFallback { reason } => {
                assert!(!reason.is_empty(), "a software fallback must say WHY");
            }
            // On a hardware host, the key is present and there is nothing to
            // persist — the row records provenance only.
            ContentMasterSource::Hardware { key, descriptor } => {
                assert_eq!(key.len(), 32);
                assert!(
                    descriptor.contains("context="),
                    "descriptor must name the HKDF context it derived under, got: {descriptor}"
                );
            }
        }
    }
}

/// `FSD/BLOB_ENCRYPTION_AT_REST.md` §11.10 — **the blob-encryption invariants,
/// each falsifiable through a door a consumer holds.**
///
/// Written BEFORE the §11 rebuild and confirmed RED on `fd43e74` (the first
/// implementation, PR #827). Cross-backend by construction: one function per
/// invariant, called from every backend's test module, so a backend that
/// diverges cannot pass by carrying its own copy. Generic rather than `&dyn`
/// because [`BlobStorage`] returns `impl Future`.
///
/// The discipline these encode: **a mutation test proves the function
/// refuses; it says nothing about whether any shipping path calls it.** Every
/// exercise here therefore asserts through the read/write door itself, never
/// by calling a gate function directly.
#[cfg(any(test, feature = "test-anchor"))]
#[allow(dead_code)]
pub mod blob_invariants {
    use crate::federation::blobs::BlobBody;
    use crate::federation::{BlobError, BlobStorage, DekKeyState, FederationDirectory};

    fn sha(bytes: &[u8]) -> [u8; 32] {
        use sha2::Digest as _;
        sha2::Sha256::digest(bytes).into()
    }

    // ── I10 ──────────────────────────────────────────────────────────────
    /// **A community blob's tier is resolved from the DIRECTORY, including
    /// the CC 4.4.3.2.1 infrastructure carve-out.**
    ///
    /// An AUTHORIZED infrastructure community stores plaintext and announces
    /// its holding claim at `federation`; a merely-labeled one does not get
    /// the carve-out. The
    /// first implementation passed `cohort_subkind = None` to the tier
    /// resolver, so infra content was refused at the write door AND by the
    /// cascade — unstorable by any route.
    // v62.0.0 (E5) — test builds only: the rooted-room fixture lives in a
    // `cfg(test)` module (`canonical_community_invariants`).
    #[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
    pub(crate) async fn exercise_i10_infra_carveout_resolved_from_directory<B>(
        backend: &B,
        tag: &str,
    ) where
        B: BlobStorage
            + FederationDirectory
            + crate::federation::attestation_query::AttestationQueryExec
            + crate::federation::canonical_community_invariants::bodies::SetNodeKey
            + Sync,
    {
        let run = uuid::Uuid::new_v4().simple().to_string();
        let comm = format!("{tag}-infra-{run}");
        let alice = format!("{tag}-alice-{run}");
        let alice_occ = format!("{tag}-alice-occ-{run}");
        let node = format!("{tag}-node-{run}");
        // v62.0.0 (JSON cut, E5) — an AUTHORIZED infrastructure community on
        // edition 2: a conformant record reached by this node's trust walk
        // (`rooted_infrastructure_room_e2`, W1's shared root), its member
        // seeded with a keyed occurrence first.
        crate::federation::community_dek::lifecycle_support::seed_member(
            backend, &alice, &alice_occ,
        )
        .await;
        let comm = crate::federation::canonical_community_invariants::bodies::rooted_infrastructure_room_e2(
            backend,
            &comm,
            &[&alice],
            tag,
        )
        .await;
        let signer = node_signer(backend, &node).await;

        let body = b"canonical governance root, plaintext by constitution".to_vec();
        let id = sha(&body);
        backend
            .put_blob_signing_scoped(
                crate::federation::types::cohort_scope::COMMUNITY,
                Some(&comm),
                &id,
                BlobBody::Inline(body.clone()),
                None,
                &signer.federation_id().await,
                &signer,
                crate::host::clock::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "{tag} I10: an AUTHORIZED infrastructure community could not store its \
                     plaintext governance content — the carve-out was dropped at the door: {e}"
                )
            });
        assert!(
            backend
                .list_holders(&id)
                .await
                .unwrap()
                .contains(&signer.federation_id().await),
            "{tag} I10: commons-tier infra content announces its holding claim"
        );
    }
    // ── I15 ──────────────────────────────────────────────────────────────
    /// **An authorized infrastructure community's write resolves `Plaintext`,
    /// STORES that tier, and reads back through the generic read door.**
    ///
    /// The first rebuild stored only the scope and had reads re-derive the
    /// tier from it — the exact `crypto_tier(scope, None)` call the write
    /// door is forbidden to make. So the infra row was written as plaintext,
    /// classified `CommunityDek` on read, and failed for lack of a binding it
    /// correctly did not have. (C2-1)
    // v62.0.0 (E5) — test builds only: the rooted-room fixture lives in a
    // `cfg(test)` module (`canonical_community_invariants`).
    #[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
    pub(crate) async fn exercise_i15_infra_row_reads_back_as_plaintext<B>(backend: &B, tag: &str)
    where
        B: BlobStorage
            + FederationDirectory
            + crate::federation::attestation_query::AttestationQueryExec
            + crate::federation::canonical_community_invariants::bodies::SetNodeKey
            + Sync,
    {
        use crate::federation::at_rest_cascade::orchestrate::{
            put_blob_scoped, read_any_for_viewer,
        };
        use crate::federation::types::cohort_scope::CryptoTier;
        let run = uuid::Uuid::new_v4().simple().to_string();
        let comm = format!("{tag}-infra-{run}");
        let alice = format!("{tag}-alice-{run}");
        let alice_occ = format!("{tag}-alice-occ-{run}");
        let node = format!("{tag}-node-{run}");
        // v62.0.0 (JSON cut, E5) — an AUTHORIZED infrastructure community on
        // edition 2: a conformant record reached by this node's trust walk
        // (`rooted_infrastructure_room_e2`, W1's shared root), its member
        // seeded with a keyed occurrence first.
        crate::federation::community_dek::lifecycle_support::seed_member(
            backend, &alice, &alice_occ,
        )
        .await;
        let comm = crate::federation::canonical_community_invariants::bodies::rooted_infrastructure_room_e2(
            backend,
            &comm,
            &[&alice],
            tag,
        )
        .await;
        let signer = node_signer(backend, &node).await;

        let body = b"governance root: plaintext by constitution, readable by anyone".to_vec();
        let res = put_blob_scoped(
            backend,
            &signer,
            crate::federation::types::cohort_scope::COMMUNITY,
            Some(&comm),
            &body,
            None,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{tag} I15: infra write through THE door: {e}"));
        assert_eq!(res.tier, CryptoTier::Plaintext, "{tag} I15: resolved tier");
        assert_eq!(
            backend.blob_crypto_tier(&res.at_rest_sha256).await.unwrap(),
            Some(CryptoTier::Plaintext),
            "{tag} I15: the ROW records the RESOLVED tier, not the label's tier"
        );

        let got = read_any_for_viewer(
            backend,
            &res.at_rest_sha256,
            &format!("{tag}-stranger"),
            None,
        )
        .await
        .unwrap_or_else(|e| {
            panic!(
                "{tag} I15: content written through the infra carve-out is UNREADABLE \
                     through the generic read — the read re-derived the tier from the scope \
                     and discarded the write-time resolution: {e}"
            )
        });
        assert_eq!(got, body, "{tag} I15: plaintext round-trips");
    }

    // ── I21 ──────────────────────────────────────────────────────────────
    /// A matcher double that records every body it is shown.
    pub struct RecordingMatcher {
        /// Every body `check` was shown, in order.
        pub seen: std::sync::Mutex<Vec<Vec<u8>>>,
        /// Report a match (policy: refuse) for every body.
        pub refuse: bool,
    }

    #[async_trait::async_trait]
    impl crate::federation::PerceptualHashMatcher for RecordingMatcher {
        async fn check(
            &self,
            _sha256: &[u8; 32],
            body: &[u8],
        ) -> Result<crate::federation::HashMatchResult, crate::federation::HashMatchError> {
            self.seen.lock().unwrap().push(body.to_vec());
            Ok(if self.refuse {
                crate::federation::HashMatchResult::Match {
                    database: crate::federation::HashDatabaseId("i21".into()),
                    score: 0.99,
                    threshold: 0.5,
                }
            } else {
                crate::federation::HashMatchResult::NoMatch
            })
        }
        fn databases(&self) -> &[crate::federation::HashDatabaseId] {
            &[]
        }
        fn on_match_policy(&self) -> crate::federation::OnMatchPolicy {
            crate::federation::OnMatchPolicy::Refuse
        }
    }

    // ═════════════════════════════════════════════════════════════════════
    // #846 (`FSD/BLOB_REPLICATION.md` §7) — I47..I52, the holder plane.
    // ═════════════════════════════════════════════════════════════════════

    /// #846 — a [`HoldContext`](crate::federation::HoldContext) for one case:
    /// `stop` selects the Stop-tier snapshot, `family` the keys the operator
    /// predicate treats as family. The Engine builds the production one from
    /// its signer and its disk-pressure monitor; this is the same shape.
    pub fn hold_ctx<'a>(
        stop: bool,
        our_key_id: &'a str,
        family: &'a [String],
    ) -> crate::federation::HoldContext<'a, impl Fn(&str) -> bool + 'a> {
        use crate::federation::{DiskPressureSnapshot, PressureTier};
        let pressure = if stop {
            DiskPressureSnapshot {
                free_bytes: 0,
                tier: PressureTier::Stop,
                refuses_proxy_writes: true,
                refuses_proxy_serves: true,
                force_evicts_proxy: true,
            }
        } else {
            DiskPressureSnapshot::normal()
        };
        crate::federation::HoldContext {
            pressure,
            is_local_or_family: move |k: &str| k == our_key_id || family.iter().any(|f| f == k),
            our_key_id,
        }
    }

    fn community_provenance(
        author: &str,
        comm: &str,
        epoch: u64,
    ) -> crate::federation::BlobProvenance {
        crate::federation::BlobProvenance {
            author_key_id: author.to_owned(),
            cohort_scope: crate::federation::types::cohort_scope::COMMUNITY.to_owned(),
            community_key_id: Some(comm.to_owned()),
            epoch: Some(epoch),
            tier: crate::federation::types::cohort_scope::CryptoTier::CommunityDek,
            minter_key_id: None,
        }
    }
}

/// Fixture-only access to the storage floor for [`blob_invariants`].
#[cfg(any(test, feature = "test-anchor"))]
#[allow(dead_code)]
pub mod blob_invariants_fixture {
    use crate::federation::blobs::BlobBody;
    use crate::federation::BlobStorage;
}

#[cfg(test)]
mod cache_policy_tests {
    use super::remember_only_success;

    /// I29 — a failed derivation is not remembered; the next one is.
    #[test]
    fn i29_the_cache_remembers_only_success() {
        static CACHE: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
        assert_eq!(remember_only_success(&CACHE, None), None);
        assert!(
            CACHE.get().is_none(),
            "I29: a transient failure was CACHED — the corpus stays unavailable until restart"
        );
        assert_eq!(
            remember_only_success(&CACHE, Some([7u8; 32])),
            Some([7u8; 32])
        );
        // Once derived, a later failure cannot evict the good value either.
        assert_eq!(remember_only_success(&CACHE, None), None);
        assert_eq!(CACHE.get(), Some(&[7u8; 32]));
    }
}
