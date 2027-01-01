//! Hardware-rooted secrets master-key derivation (CIRISPersist#87).
//!
//! `migrate_to_hardware_key` re-encrypts the secrets store under a
//! master key derived from a **hardware-sealed seed**. The derivation
//! is CIRISVerify's — persist calls
//! [`ciris_verify_core::derive_symmetric_key`] and never rolls its own
//! crypto. (v2.4.0 trapped that function behind the C-ABI
//! `ciris-verify-ffi` crate; CIRISVerify#25 / v2.5.0 promoted it into
//! the `ciris-verify-core` rlib precisely so persist could call it.)
//!
//! ## Derivation chain
//!
//! ```text
//! random 32B seed ──store──▶ SecureBlobStorage (TPM / Keystore /
//!                                                Secure Enclave)
//!         │
//!         └─ HKDF-SHA256(salt = "CIRIS-named-key-derive-v1",
//!                        info = "secrets-store-master-v1")  ◀── verify
//!                        │
//!                        ▼
//!              32-byte secrets master key  (never itself stored)
//! ```
//!
//! The seed is sealed by the platform secure storage; the master key
//! is HKDF-derived from it on demand and held only in the in-process
//! key cache. A change of [`SECRETS_MASTER_CONTEXT`] re-derives a
//! different master and orphans every encrypted secret — it is a
//! stable wire constant.

use zeroize::Zeroizing;

use super::crypto;
use super::{MasterKeyState, SecretsError};

/// Blob-storage alias for persist's secure storage.
const SECRETS_STORAGE_ALIAS: &str = "ciris-persist-secrets";

/// Key id of the hardware-sealed seed the secrets master is derived
/// from. The seed is 32 random bytes sealed by the platform
/// `SecureBlobStorage`; the master key is HKDF-derived from it, so
/// the master itself is never written to storage.
pub(super) const SECRETS_SEED_KEY_ID: &str = "cirislens-secrets-seed";

/// HKDF `context` (info string) for the secrets-master derivation.
/// **Stable wire constant** — changing it re-derives a different
/// master key and orphans every secret encrypted under the old one.
const SECRETS_MASTER_CONTEXT: &str = "secrets-store-master-v1";

/// Resolve the directory the platform secure storage keeps its
/// wrapped-blob envelopes in, under persist's `CIRIS_DATA_DIR`.
///
/// v1.10.1 (CIRISPersist#87 review M2) — refuses when `CIRIS_DATA_DIR`
/// is unset rather than silently falling back to a world-writable,
/// predictable `/tmp` path. On a TPM host the seed blob is sealed
/// (confidentiality holds), but a `/tmp` fallback is squattable — a
/// local user pre-creating the path as a symlink, or with hostile
/// permissions, is an integrity / availability vector. A deployment
/// that wants hardware-backed secrets must point `CIRIS_DATA_DIR` at
/// a process-private directory.
fn secrets_storage_dir() -> Result<std::path::PathBuf, SecretsError> {
    match std::env::var("CIRIS_DATA_DIR") {
        Ok(d) if !d.is_empty() => Ok(std::path::PathBuf::from(d).join("keyring")),
        _ => Err(SecretsError::HardwareKeyUnavailable(
            "CIRIS_DATA_DIR is not set — refusing to place hardware-key storage \
             under a world-writable /tmp path; set CIRIS_DATA_DIR to a \
             process-private directory to enable hardware-backed secrets"
                .into(),
        )),
    }
}

/// v62.0.0 (slice D, P2) — the platform keyring's secure storage: a NATIVE
/// host's (the keyring's `fs` tier, persist feature `host`). A node build has
/// no platform keyring; its hardware seal is the host's, so it reports "not
/// hardware-backed" and every caller keeps the software master, as on a
/// no-TPM host.
#[cfg(feature = "host")]
fn create_platform_storage(
    alias: &str,
    dir: std::path::PathBuf,
) -> Result<Box<dyn ciris_keyring::SecureBlobStorage>, String> {
    ciris_keyring::create_platform_storage(alias, dir).map_err(|e| e.to_string())
}

#[cfg(not(feature = "host"))]
fn create_platform_storage(
    _alias: &str,
    _dir: std::path::PathBuf,
) -> Result<Box<dyn ciris_keyring::SecureBlobStorage>, String> {
    Err(
        "this build has no platform keyring (persist feature `host`); a node's hardware \
         seal is its host's"
            .into(),
    )
}

/// Derive the hardware-rooted secrets master key, for a migration to it.
///
/// Returns the 32-byte master key plus a descriptor string for
/// `master_key_meta.descriptor`. **Synchronous / blocking** (TPM +
/// filesystem I/O) — call it from `spawn_blocking`.
///
/// `first`: no sealed key is active in this store yet, so the seed is made
/// where there is none. Once one is active, a seed that is gone is never
/// replaced (§11.7): see [`derive_master_in_use`].
///
/// Fails with [`SecretsError::HardwareKeyUnavailable`] when the
/// platform has no hardware-backed secure storage. The caller (the
/// agent) treats that as "stay on the software master key" — it is a
/// clean, expected outcome on a no-TPM host, not an error to surface.
pub(crate) fn derive_hardware_master_key(first: bool) -> Result<(Vec<u8>, String), SecretsError> {
    // "Keeping the software master" is THIS caller's meaning of the refusal,
    // so it is said here, not in the shared derivation (v50, #920 review: the
    // MLS-state opener wrapped it into a §11.7 refusal where it was false).
    derive_hardware_master_for_context(SECRETS_MASTER_CONTEXT, first).map_err(|e| match e {
        SecretsError::HardwareKeyUnavailable(m) if first => {
            SecretsError::HardwareKeyUnavailable(format!("{m} — keeping the software master key"))
        }
        other => other,
    })
}

/// v63.12.0 (§11.7) — the sealed master that is in use already, made again from its seed after a
/// restart. **It never makes a seed.** Until this release it did: where the folder of the seed was
/// gone and the seal could still be reached, the store got another master without a word, all
/// that was stored did not open any more, and what came after did.
///
/// # Errors
/// [`SecretsError::HardwareKeyUnavailable`] where the seal cannot be reached or has no seed.
pub(crate) fn derive_master_in_use() -> Result<Vec<u8>, SecretsError> {
    let (master, _descriptor) = derive_hardware_master_for_context(SECRETS_MASTER_CONTEXT, false)?;
    Ok(master)
}

/// The bytes of the master key `key_ref` of this `kind`: those in memory, or, for a sealed one,
/// made again. `None` for a software key whose process has ended. Blocking, where it is sealed.
///
/// # Errors
/// As [`derive_master_in_use`].
pub(crate) fn master_bytes(
    key_ref: &str,
    kind: Option<&str>,
) -> Result<Option<Vec<u8>>, SecretsError> {
    if let Some(bytes) = super::key_cache::software_keys_get(key_ref) {
        return Ok(Some(bytes));
    }
    if kind != Some(KIND) {
        return Ok(None);
    }
    let master = derive_master_in_use()?;
    super::key_cache::software_keys_put(key_ref.to_owned(), master.clone())?;
    Ok(Some(master))
}

/// The `key_kind` of a sealed master key.
pub(crate) const KIND: &str = "hardware";

/// Where the active master key of this `kind` is, if it does not open for this reason.
pub(crate) fn state_of(kind: &str, e: &SecretsError) -> MasterKeyState {
    match e {
        SecretsError::Crypto(_) if kind != KIND => MasterKeyState::GoneWithTheProcess,
        SecretsError::HardwareKeyUnavailable(_) => match secure_storage() {
            Ok(s) if s.is_hardware_backed() && !s.exists(SECRETS_SEED_KEY_ID) => {
                MasterKeyState::SealedSeedMissing
            }
            _ => MasterKeyState::SealedNotReachable,
        },
        _ => MasterKeyState::Unknown,
    }
}

/// v43.0.0 (BLOB_ENCRYPTION_AT_REST.md §10.2) — the **content-at-rest**
/// master, derived from the SAME hardware-sealed seed under a DISTINCT
/// HKDF context.
///
/// §4.3 is explicit that content encryption "introduces no new master-key
/// root; it reuses this one, under a distinct HKDF context string." The
/// domain separation is the context and nothing else: same seed, same
/// `derive_symmetric_key`, different `info`. Two roots would mean two
/// things to seal, two things to rotate and two ways to lose the corpus.
///
/// [`crate::federation::at_rest_cascade::CONTENT_MASTER_CONTEXT`] is the
/// wire constant; it lives beside the cascade that consumes it, and
/// `the_content_context_is_domain_separated` pins that the two contexts
/// can never collide.
pub(crate) fn derive_hardware_content_master_key(
    create_seed_if_absent: bool,
) -> Result<(Vec<u8>, String), SecretsError> {
    derive_hardware_master_for_context(
        crate::federation::at_rest_cascade::CONTENT_MASTER_CONTEXT,
        create_seed_if_absent,
    )
}

/// v49.0.0 (CIRISPersist#911) — the **MLS-state-at-rest** key, derived from
/// the SAME hardware-sealed seed under a third context,
/// [`crate::encrypted_kv::MLS_STATE_CONTEXT`]. It keys the durable
/// [`crate::encrypted_kv::XChaChaKvStore`] that holds openmls's
/// `StorageProvider` cold state, so a restarted device keeps its group
/// state (CIRISServer#630). A host that sealed its own seed for this would
/// be the second root §4.3 forbids: two things to seal, two to rotate, two
/// ways to lose the state.
///
/// v50.0.0 (#920): the seed is the content master's. The MLS-state opener
/// always passes `create_seed_if_absent = false` — under a hardware row the
/// seed was sealed when the row was written, and an absent one is §11.7's
/// lost keyring. The only moment the MLS/content path seals a seed is the
/// content-master row's initialisation.
#[cfg(feature = "encrypted-kv")]
pub(crate) fn derive_hardware_mls_state_key(
    create_seed_if_absent: bool,
) -> Result<(Vec<u8>, String), HardwareDeriveError> {
    // Typed (v50 #920 re-check): the opener distinguishes no hardware backing
    // from an unreachable seed.
    let storage_dir = secrets_storage_dir()
        .map_err(|e| HardwareDeriveError::Unreachable(format!("keyring directory: {e}")))?;
    let storage = create_platform_storage(SECRETS_STORAGE_ALIAS, storage_dir).map_err(|e| {
        HardwareDeriveError::Unreachable(format!("secure storage init failed: {e}"))
    })?;
    derive_with_storage_typed(
        storage.as_ref(),
        crate::encrypted_kv::MLS_STATE_CONTEXT,
        create_seed_if_absent,
    )
}

/// The shared body: seal-if-absent, then HKDF under `context`.
/// `create_seed_if_absent` — v43.0.0 (`BLOB_ENCRYPTION_AT_REST.md` §11.7).
/// The FIRST derivation on a host may seal a fresh seed. A derivation that
/// exists to RE-DERIVE a master already in use must not: if the keyring
/// directory is gone (new container volume, a restore without the data
/// dir, a remounted path) while the TPM is still present, minting a new
/// seed silently yields a DIFFERENT master — every prior blob and every
/// sealed content-KEM private half then fails to unwrap with an opaque AEAD
/// error while new writes succeed under the new root. The first
/// implementation claimed to refuse this and did the opposite.
fn derive_hardware_master_for_context(
    context: &str,
    create_seed_if_absent: bool,
) -> Result<(Vec<u8>, String), SecretsError> {
    derive_with_storage(secure_storage()?.as_ref(), context, create_seed_if_absent)
}

/// The platform's secure storage, with persist's own folder in it.
fn secure_storage() -> Result<Box<dyn ciris_keyring::SecureBlobStorage>, SecretsError> {
    #[cfg(test)]
    if let Some(storage) = test_doubles::platform() {
        return Ok(storage);
    }
    create_platform_storage(SECRETS_STORAGE_ALIAS, secrets_storage_dir()?).map_err(|e| {
        SecretsError::HardwareKeyUnavailable(format!("secure storage init failed: {e}"))
    })
}

/// Serializes the seed's exists-then-store in this process (see
/// [`derive_with_storage`]).
static SEED_MINT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// v50.0.0 (#920 re-check) — why a hardware derivation produced no key.
#[derive(Debug)]
pub(crate) enum HardwareDeriveError {
    /// The platform storage is not hardware-backed (no TPM / Keystore /
    /// Secure Enclave). No hardware-rooted key has ever existed here.
    NotHardwareBacked(String),
    /// Hardware backing is (or may be) present but the seed cannot be used:
    /// absent under a re-derivation (§11.7), `CIRIS_DATA_DIR` unset, storage
    /// init / sealing / derivation failed.
    Unreachable(String),
    /// A crypto primitive faulted (RNG, wrong derived length).
    Crypto(String),
}

impl From<HardwareDeriveError> for SecretsError {
    fn from(e: HardwareDeriveError) -> Self {
        match e {
            HardwareDeriveError::NotHardwareBacked(m) | HardwareDeriveError::Unreachable(m) => {
                SecretsError::HardwareKeyUnavailable(m)
            }
            HardwareDeriveError::Crypto(m) => SecretsError::Crypto(m),
        }
    }
}

/// The derivation proper, over an already-opened storage. Split out so the
/// seed policy (§11.7) is testable against a double — the branch is
/// unreachable on a host with no TPM, which is every CI runner.
/// v50.0.0 (#920): `pub(crate)` so the MLS-state opener's hardware arm is
/// driven over the same double (`encrypted_kv`'s I187).
pub(crate) fn derive_with_storage(
    storage: &dyn ciris_keyring::SecureBlobStorage,
    context: &str,
    create_seed_if_absent: bool,
) -> Result<(Vec<u8>, String), SecretsError> {
    derive_with_storage_typed(storage, context, create_seed_if_absent).map_err(Into::into)
}

/// v50.0.0 (#920 re-check) — [`derive_with_storage`] with the refusal TYPED,
/// so a caller can tell "this host has no hardware-backed storage" from "the
/// storage is hardware-backed but the seed cannot be used" without reading a
/// message. The MLS-state opener's v49 compatibility arm needs exactly that
/// split: v49 could never have keyed a store on a host with no hardware
/// backing.
pub(crate) fn derive_with_storage_typed(
    storage: &dyn ciris_keyring::SecureBlobStorage,
    context: &str,
    create_seed_if_absent: bool,
) -> Result<(Vec<u8>, String), HardwareDeriveError> {
    // No TPM / Keystore / Secure Enclave → no hardware migration.
    // create_platform_storage would have fallen back to software file
    // storage; deriving a "hardware" master from that is dishonest, so
    // refuse and let the caller keep the software master key.
    if !storage.is_hardware_backed() {
        return Err(HardwareDeriveError::NotHardwareBacked(
            "no hardware-backed secure storage on this platform \
             (no TPM / Keystore / Secure Enclave)"
                .into(),
        ));
    }

    // v50.0.0 (#920 review, finding 2) — exists-then-store is a check and an
    // act; two in-process first derivations (the first blob write and the
    // first MLS-state open) could each see "absent" and seal DIFFERENT seeds,
    // the second silently replacing the root the first already used. Held
    // across the pair (and the derivation, which is cheap next to the TPM
    // I/O it follows). Process-wide only: another process on the same
    // keyring is not serialized by this.
    let _minting = SEED_MINT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // Ensure the hardware-sealed seed exists. The first migration on a
    // host generates + seals it; later calls re-derive the same master
    // from the same seed (idempotent).
    if !storage.exists(SECRETS_SEED_KEY_ID) {
        if !create_seed_if_absent {
            return Err(HardwareDeriveError::Unreachable(format!(
                "the hardware-sealed seed {SECRETS_SEED_KEY_ID:?} is ABSENT and this derivation \
                 (context={context}) is a re-derivation of a master already in use. Refusing to \
                 mint a replacement: it would be a different key, and everything sealed under \
                 the old one — including the content-KEM private halves — would become \
                 undecryptable while new writes succeeded. Restore the keyring directory."
            )));
        }
        // v1.10.1 (#87 review H2) — `Zeroizing` scrubs the raw seed on
        // drop. The seed is the hardware root: leaking it compromises
        // every key ever derived from it.
        let seed = Zeroizing::new(
            crypto::random_bytes(crypto::KEY_LEN)
                .map_err(|e| HardwareDeriveError::Crypto(e.to_string()))?,
        );
        storage
            .store(SECRETS_SEED_KEY_ID, &seed)
            .map_err(|e| HardwareDeriveError::Unreachable(format!("seal secrets seed: {e}")))?;
    }

    // CIRISVerify owns the derivation (HKDF-SHA256 over the sealed
    // seed). Persist never implements the KDF itself.
    // Zeroizing until it leaves (v50, #920 review): a length refusal below
    // must not drop an unscrubbed master.
    let mut master = Zeroizing::new(
        crate::verify::named_key::derive_symmetric_key(storage, SECRETS_SEED_KEY_ID, context)
            .map_err(|e| {
                HardwareDeriveError::Unreachable(format!("verify derive_symmetric_key failed: {e}"))
            })?,
    );

    if master.len() != crypto::KEY_LEN {
        return Err(HardwareDeriveError::Crypto(format!(
            "verify derived a {}-byte key; expected {}",
            master.len(),
            crypto::KEY_LEN
        )));
    }

    let descriptor = format!("hardware-blob-storage seed={SECRETS_SEED_KEY_ID} context={context}");
    Ok((std::mem::take(&mut *master), descriptor))
}

#[cfg(test)]
mod context_domain_separation_tests {
    /// v43.0.0 (§10.2 / §4.3) — the secrets master and the content master
    /// derive from the SAME hardware-sealed seed and are separated by the
    /// HKDF context alone. If the two contexts ever collided, the secrets
    /// store and the blob corpus would share one key: a compromise of either
    /// would be a compromise of both, and neither could be rotated
    /// independently.
    ///
    /// Both are documented "stable wire constants" — changing one orphans
    /// everything encrypted under it — so this also pins that a careless
    /// rename cannot silently merge them.
    /// v49.0.0 (CIRISPersist#911) — THREE contexts now share the seed:
    /// secrets, content, and MLS state. Pairwise distinct, or two stores
    /// share one key.
    #[test]
    fn every_hardware_context_is_domain_separated() {
        let all = [
            super::SECRETS_MASTER_CONTEXT,
            crate::federation::at_rest_cascade::CONTENT_MASTER_CONTEXT,
            #[cfg(feature = "encrypted-kv")]
            crate::encrypted_kv::MLS_STATE_CONTEXT,
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(!a.is_empty());
            for b in &all[i + 1..] {
                assert_ne!(a, b, "two hardware contexts collide: {a}");
            }
        }
    }

    #[test]
    fn the_content_context_is_domain_separated() {
        let secrets = super::SECRETS_MASTER_CONTEXT;
        let content = crate::federation::at_rest_cascade::CONTENT_MASTER_CONTEXT;
        assert_ne!(
            secrets, content,
            "secrets and content masters derive from ONE seed; the context is the \
             only thing separating them"
        );
        assert!(!secrets.is_empty() && !content.is_empty());
    }
}

#[cfg(test)]
pub(crate) mod test_doubles {
    //! A `SecureBlobStorage` that reports hardware-backed, so the seed policy
    //! (§11.7) is drivable on hosts without a TPM (every CI runner). Shared
    //! by `seed_policy_tests` and v50's I187 (`encrypted_kv`).

    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, PoisonError};

    /// What stands in for the platform's storage in this test process.
    static PLATFORM: Mutex<Option<Arc<FakeHardwareStorage>>> = Mutex::new(None);

    /// From now on the secrets store finds this one. `None`: the platform's own again.
    pub(crate) fn set_platform(storage: Option<Arc<FakeHardwareStorage>>) {
        *PLATFORM.lock().unwrap_or_else(PoisonError::into_inner) = storage;
    }

    pub(super) fn platform() -> Option<Box<dyn ciris_keyring::SecureBlobStorage>> {
        let platform = PLATFORM.lock().unwrap_or_else(PoisonError::into_inner);
        let storage = platform.clone()?;
        Some(Box::new(Shared(storage)))
    }

    struct Shared(Arc<FakeHardwareStorage>);

    impl ciris_keyring::SecureBlobStorage for Shared {
        fn store(&self, key_id: &str, data: &[u8]) -> Result<(), ciris_keyring::KeyringError> {
            self.0.store(key_id, data)
        }
        fn load(&self, key_id: &str) -> Result<Vec<u8>, ciris_keyring::KeyringError> {
            self.0.load(key_id)
        }
        fn exists(&self, key_id: &str) -> bool {
            self.0.exists(key_id)
        }
        fn delete(&self, key_id: &str) -> Result<(), ciris_keyring::KeyringError> {
            self.0.delete(key_id)
        }
        fn list_keys(&self) -> Result<Vec<String>, ciris_keyring::KeyringError> {
            self.0.list_keys()
        }
        fn is_hardware_backed(&self) -> bool {
            self.0.is_hardware_backed()
        }
        fn diagnostics(&self) -> String {
            self.0.diagnostics()
        }
    }

    pub(crate) struct FakeHardwareStorage {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
        /// Every `store` call, counted (the seed-race witness).
        pub(crate) stores: std::sync::atomic::AtomicUsize,
        /// Widens the exists-then-store window so a race is reproducible.
        exists_delay: std::time::Duration,
        hardware_backed: bool,
    }
    impl FakeHardwareStorage {
        pub(crate) fn empty() -> Self {
            Self::with_exists_delay(std::time::Duration::ZERO)
        }
        pub(crate) fn with_exists_delay(exists_delay: std::time::Duration) -> Self {
            Self {
                blobs: Mutex::new(HashMap::new()),
                stores: std::sync::atomic::AtomicUsize::new(0),
                exists_delay,
                hardware_backed: true,
            }
        }
        /// The same double reporting NO hardware backing (a no-TPM host's
        /// software file storage). Used by `encrypted_kv`'s I187 twin.
        pub(crate) fn not_hardware_backed() -> Self {
            Self {
                hardware_backed: false,
                ..Self::empty()
            }
        }
    }
    impl ciris_keyring::SecureBlobStorage for FakeHardwareStorage {
        fn store(&self, key_id: &str, data: &[u8]) -> Result<(), ciris_keyring::KeyringError> {
            self.stores
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.blobs
                .lock()
                .unwrap()
                .insert(key_id.to_owned(), data.to_vec());
            Ok(())
        }
        fn load(&self, key_id: &str) -> Result<Vec<u8>, ciris_keyring::KeyringError> {
            self.blobs
                .lock()
                .unwrap()
                .get(key_id)
                .cloned()
                // CIRISVerify v16.2.1 (#288/#289): an absent key MUST be
                // `KeyNotFound` on every `SecureBlobStorage` — the double
                // honours the contract it stands in for.
                .ok_or_else(|| ciris_keyring::KeyringError::KeyNotFound {
                    alias: key_id.to_owned(),
                })
        }
        fn exists(&self, key_id: &str) -> bool {
            let present = self.blobs.lock().unwrap().contains_key(key_id);
            std::thread::sleep(self.exists_delay);
            present
        }
        fn delete(&self, key_id: &str) -> Result<(), ciris_keyring::KeyringError> {
            self.blobs.lock().unwrap().remove(key_id);
            Ok(())
        }
        fn list_keys(&self) -> Result<Vec<String>, ciris_keyring::KeyringError> {
            Ok(self.blobs.lock().unwrap().keys().cloned().collect())
        }
        fn is_hardware_backed(&self) -> bool {
            self.hardware_backed
        }
        fn diagnostics(&self) -> String {
            "fake hardware storage (test double)".into()
        }
    }
}

#[cfg(test)]
mod seed_policy_tests {
    //! §11.10 I11 — **a hardware root never re-mints.** The branch under test
    //! is unreachable on a host without a TPM (every CI runner), so it is
    //! driven through a storage double that reports hardware-backed.

    use super::test_doubles::FakeHardwareStorage;
    use ciris_keyring::SecureBlobStorage as _;

    /// The falsifier for I11: a re-derivation over an ABSENT seed must
    /// refuse, not mint. The first implementation minted — a lost keyring
    /// directory silently produced a different master, every prior blob
    /// failed to unwrap with an opaque AEAD error, and new writes succeeded.
    #[test]
    fn i11_a_re_derivation_over_an_absent_seed_refuses_rather_than_minting() {
        let storage = FakeHardwareStorage::empty();
        let err = super::derive_with_storage(&storage, "content-at-rest-master-v1", false)
            .expect_err("re-derivation over an absent seed must refuse");
        let msg = err.to_string();
        assert!(
            msg.contains("ABSENT") && msg.contains("Refusing to mint"),
            "the refusal must name the cause and the consequence, got: {msg}"
        );
        assert!(
            !storage.exists(super::SECRETS_SEED_KEY_ID),
            "refusing must not have minted a seed as a side effect"
        );
    }

    /// The legitimate first derivation seals a seed, and every later
    /// re-derivation (create=false) reproduces the SAME master — which is
    /// the property that makes the process-global cache correct (§11.8).
    #[test]
    fn a_first_derivation_seals_and_re_derivations_are_stable() {
        let storage = FakeHardwareStorage::empty();
        let (first, _) = super::derive_with_storage(&storage, "content-at-rest-master-v1", true)
            .expect("first derivation may create the seed");
        assert!(storage.exists(super::SECRETS_SEED_KEY_ID));
        let (again, _) = super::derive_with_storage(&storage, "content-at-rest-master-v1", false)
            .expect("re-derivation over a present seed");
        assert_eq!(first, again, "same seed + same context ⇒ same master");
        // Domain separation is the context alone (§10.2).
        let (other, _) = super::derive_with_storage(&storage, "secrets-store-master-v1", false)
            .expect("a different context derives");
        assert_ne!(
            first, other,
            "a different context must derive a different master"
        );
    }

    /// v49.0.0 (CIRISPersist#911) — the MLS-state key is a third distinct
    /// key from the one seed, and it re-derives stably (a restarted device
    /// reopens its store).
    #[cfg(feature = "encrypted-kv")]
    #[test]
    fn the_mls_state_key_is_a_third_stable_key_from_the_one_seed() {
        let storage = FakeHardwareStorage::empty();
        let (mls, descriptor) =
            super::derive_with_storage(&storage, crate::encrypted_kv::MLS_STATE_CONTEXT, true)
                .expect("first MLS-state derivation may seal the seed");
        assert!(descriptor.contains(crate::encrypted_kv::MLS_STATE_CONTEXT));
        let (again, _) =
            super::derive_with_storage(&storage, crate::encrypted_kv::MLS_STATE_CONTEXT, false)
                .expect("re-derivation over the present seed");
        assert_eq!(mls, again, "a restart must re-derive the same key");
        for other in [
            super::SECRETS_MASTER_CONTEXT,
            crate::federation::at_rest_cascade::CONTENT_MASTER_CONTEXT,
        ] {
            let (k, _) = super::derive_with_storage(&storage, other, false).unwrap();
            assert_ne!(mls, k, "the MLS-state key equals the {other} key");
        }
    }

    /// v50.0.0 (#920 review, finding 2) — concurrent first derivations in
    /// one process (the first blob write racing the first MLS-state open)
    /// seal ONE seed, and every caller derives the same key from it.
    #[test]
    fn concurrent_first_derivations_seal_one_seed() {
        use std::sync::atomic::Ordering;
        let storage = std::sync::Arc::new(FakeHardwareStorage::with_exists_delay(
            std::time::Duration::from_millis(25),
        ));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (storage, barrier) = (storage.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    super::derive_with_storage(storage.as_ref(), "content-at-rest-master-v1", true)
                        .expect("a first derivation may seal")
                        .0
                })
            })
            .collect();
        let keys: Vec<Vec<u8>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            storage.stores.load(Ordering::SeqCst),
            1,
            "concurrent first derivations sealed more than one seed"
        );
        assert!(
            keys.windows(2).all(|w| w[0] == w[1]),
            "callers derived different keys"
        );
    }
}
