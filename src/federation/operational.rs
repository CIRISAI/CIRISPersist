//! The partner_record field set as the typed licence payload, and the two
//! operational-data admission checks that outlived their planes
//! (v60.0.0, CIRISPersist#1036 item 4; CC 3.3.9 rc9, CIRISConstitution#161).
//!
//! # What retired, and what this module still is
//!
//! Until v60.0.0 this module held three operational subject_kinds —
//! `organization`, `org_membership`, `partner_record` — each with its own
//! typed table (V071/V072), its own write door, its own merge dispatcher and
//! its own replication wire kind. CC 3.3.9 (steward ruling 2026-10-08) moved
//! all three onto affiliation rows:
//!
//! | retired | is now |
//! |---|---|
//! | `organization` | a community record at `cohort_scope: affiliations` (CC 4.4.3.2.8); `org_id` is its `community_key_id`, `parent_org_id` is `hierarchy` nesting, `org_type` is `affiliation_archetype` + `membership_basis` |
//! | `org_membership` | a `membership:{stage}` seat plus a `delegates_to` edge in the hierarchy whose `scope` set names what the member may do |
//! | `partner_record` | a `licensure:{community_key_id}:v1` row carrying [`PARTNER_RECORD_MEMBER`] — the field set below, typed |
//!
//! V205 dropped the three tables and the three replication kinds joined
//! [`RETIRED_FRAMED`](super::replication_policy::RETIRED_FRAMED). No Portal
//! data existed to migrate.
//!
//! What remains here is what CC says to PORT onto the licence row:
//!
//! - **the skew bound** ([`check_skew_bound`], ±5 min). Every attestation row
//!   already meets it at the attestation door
//!   (`admission::check_instant_binding`, `DEFAULT_MAX_TOUCH_SKEW`), so a
//!   licence row inherits it with no code of its own; the function stays for
//!   the typed planes that call it directly.
//! - **the payment-processor rejection**
//!   ([`reject_payment_processor_identifiers`]), over the whole signed
//!   envelope of a row that carries the licence payload.
//! - **the field set as the typed payload** ([`PartnerRecord`]), with its four
//!   set-semantics arrays sorted AND unique ([`check_partner_record_sets`]).
//! - **the `revision` anti-rollback** per `license_id`, judged at the licensure
//!   door against the authority's own held licences
//!   (`admission::check_partner_record_revision`).
//!
//! The licence's AUTHORITY is no longer an M-of-N steward roster: a licence
//! under an affiliation is the affiliation's act, cosigned under its own
//! `consensus_protocol` (CC 2.4.1.2.1, CIRISConstitution#162), judged by the
//! one licensure chain function (`admission::licensure_issuance_at`).

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Error;

/// CC 2.6.7 clock-skew tolerance (±5 minutes). A row whose signed
/// `asserted_at` is more than this far in the future is refused: the
/// last-writer front-running bound.
pub const CLOCK_SKEW_TOLERANCE: Duration = Duration::minutes(5);

/// Reject an envelope whose `asserted_at` is more than
/// [`CLOCK_SKEW_TOLERANCE`] (±5 min) in the future relative to `now`.
/// Without it a forward-skewed clock future-dates `asserted_at` and wins
/// every later-instant comparison indefinitely.
///
/// # Errors
/// [`Error::ClockSkewViolation`] when `asserted_at > now + tolerance`.
pub fn check_skew_bound(asserted_at: DateTime<Utc>, now: DateTime<Utc>) -> Result<(), Error> {
    if asserted_at > now + CLOCK_SKEW_TOLERANCE {
        return Err(Error::ClockSkewViolation {
            asserted_at: asserted_at.to_rfc3339(),
            now: now.to_rfc3339(),
        });
    }
    Ok(())
}

/// Stripe / payment-processor identifier prefixes that an operational
/// envelope MUST NOT carry (CC 3.3.9, fail-secure). Defense-in-depth behind
/// the Registry's emit-side minimization. These are the canonical Stripe
/// object-id prefixes (customer / subscription / charge / payment-intent /
/// card / invoice / payment-method / setup-intent / price / product / bank
/// account / source / token).
pub const PAYMENT_PROCESSOR_PREFIXES: &[&str] = &[
    "cus_", "sub_", "ch_", "pi_", "card_", "in_", "pm_", "seti_", "price_", "prod_", "ba_", "src_",
    "tok_", "re_", "py_", "txn_", "ii_",
];

/// Recursively scan a JSON value for any string that begins with a
/// recognizable payment-processor identifier prefix
/// ([`PAYMENT_PROCESSOR_PREFIXES`]) — anywhere, including open-vocabulary
/// fields, object keys, and array elements (CC 3.3.9).
///
/// # Errors
/// [`Error::PaymentProcessorIdentifier`] on the first offending token,
/// naming the matched prefix.
pub fn reject_payment_processor_identifiers(value: &Value) -> Result<(), Error> {
    fn matches_prefix(s: &str) -> Option<&'static str> {
        PAYMENT_PROCESSOR_PREFIXES
            .iter()
            .copied()
            .find(|p| s.starts_with(p) && s.len() > p.len())
    }
    match value {
        Value::String(s) => {
            if let Some(prefix) = matches_prefix(s) {
                return Err(Error::PaymentProcessorIdentifier {
                    matched_prefix: prefix,
                });
            }
        }
        Value::Array(arr) => {
            for v in arr {
                reject_payment_processor_identifiers(v)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                // Keys are open-vocab too — a forged key like `cus_x` is
                // just as much a leak vector as a value.
                if let Some(prefix) = matches_prefix(k) {
                    return Err(Error::PaymentProcessorIdentifier {
                        matched_prefix: prefix,
                    });
                }
                reject_payment_processor_identifiers(v)?;
            }
        }
        _ => {}
    }
    Ok(())
}

// ── The typed licence payload (CC 3.3.9: "the partner_record field set as
//    the typed licence payload") ──────────────────────────────────────────

/// The envelope member of a `licensure:{authority_id}` row that carries the
/// typed licence payload ([`PartnerRecord`]). Persist's spelling: CC 3.3.9
/// ports "the `partner_record` field set as the typed licence payload" and
/// names no member, so the member keeps the field set's name.
pub const PARTNER_RECORD_MEMBER: &str = "partner_record";

/// The `partner_record` field set, typed: the licence payload a
/// `licensure:{community_key_id}:v1` row carries (CC 3.3.9).
///
/// Three members of the retired record are NOT here, because the licence row
/// already says them in its own signed bytes: `org_id` is the authority
/// segment of the dimension, `partner_id` is the row's `attested_key_id`, and
/// `status` is the licensure row's own `status` member (the closed CC 3.1.1
/// vocabulary the status fold reads; `active` is `issued`). `asserted_at` is
/// the row's. Unknown members are carried, not refused (CC 2.1.1 forward
/// compatibility): the signature covers them either way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartnerRecord {
    /// The licence's stable business id: the `revision` counter is per
    /// `license_id`.
    pub license_id: String,
    /// `community` | `community_plus` | `professional_*` | `professional_full`.
    pub license_type: String,
    /// SET-SEMANTICS: sorted and unique.
    pub capabilities_granted: Vec<String>,
    /// SET-SEMANTICS: sorted and unique.
    pub capabilities_denied: Vec<String>,
    /// `A0`..`A4`.
    pub max_autonomy_tier: String,
    /// Whether deployment requires a supervisor.
    pub requires_supervisor: bool,
    /// ISO country codes. SET-SEMANTICS: sorted and unique.
    pub geographic_restrictions: Vec<String>,
    /// SET-SEMANTICS: sorted and unique.
    pub allowed_identity_templates: Vec<String>,
    /// Max concurrent deployments.
    pub deployment_limit: u32,
    /// Offline grace window, hours.
    pub offline_grace_hours: u32,
    /// MONOTONIC per `license_id`: admission refuses a decrease against the
    /// authority's own held licences (the F-AV-ROLLBACK discipline).
    pub revision: u64,
    /// CC 2.6.2 instant.
    pub issued_at: DateTime<Utc>,
    /// CC 2.6.2 instant.
    pub expires_at: DateTime<Utc>,
}

/// The set-semantics array members of [`PartnerRecord`] (CC 3.3.9, CC
/// 2.6.1.1.1 rule 1). Each MUST be sorted by JCS string form and carry no
/// repeat, so the M members who cosign a licence sign byte-identical bytes
/// and a set has one spelling.
pub const PARTNER_RECORD_SET_FIELDS: &[&str] = &[
    "allowed_identity_templates",
    "capabilities_denied",
    "capabilities_granted",
    "geographic_restrictions",
];

impl PartnerRecord {
    /// The four set-semantics arrays, in [`PARTNER_RECORD_SET_FIELDS`] order.
    #[must_use]
    pub fn sets(&self) -> [(&'static str, &[String]); 4] {
        [
            (
                PARTNER_RECORD_SET_FIELDS[0],
                &self.allowed_identity_templates,
            ),
            (PARTNER_RECORD_SET_FIELDS[1], &self.capabilities_denied),
            (PARTNER_RECORD_SET_FIELDS[2], &self.capabilities_granted),
            (PARTNER_RECORD_SET_FIELDS[3], &self.geographic_restrictions),
        ]
    }

    /// The producer's half of the set rule: sort each set by JCS string form
    /// and drop repeats. A producer calls this before signing; the door
    /// ([`check_partner_record_sets`]) refuses what it would have changed.
    pub fn canonicalize_sets(&mut self) {
        for v in [
            &mut self.allowed_identity_templates,
            &mut self.capabilities_denied,
            &mut self.capabilities_granted,
            &mut self.geographic_restrictions,
        ] {
            v.sort_by(|a, b| jcs_string_order(a, b));
            v.dedup();
        }
    }
}

/// CC 2.6.1.1.1 rule 1: strings order by their UTF-16 code units, the order
/// JCS (RFC 8785 §3.2.3) sorts members by. It differs from Rust's byte order
/// only above U+FFFF against U+E000..=U+FFFF.
pub(crate) fn jcs_string_order(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// v60.0.0 (CIRISPersist#1036 item 4; S6v carried flag) — **a set is sorted
/// AND unique.** Each [`PARTNER_RECORD_SET_FIELDS`] array must be strictly
/// increasing under JCS string order: an out-of-order pair is unsorted, and
/// an equal adjacent pair is a duplicate the set's one spelling does not
/// carry. Before v60 the check (verify-core's `check_set_semantics_sorted`)
/// was non-decreasing, so `["a", "a"]` passed.
///
/// # Errors
/// [`Error::SetSemanticsUnsorted`] (`federation_set_semantics_unsorted`)
/// naming the array and the offending pair.
pub fn check_partner_record_sets(rec: &PartnerRecord) -> Result<(), Error> {
    for (field, values) in rec.sets() {
        for pair in values.windows(2) {
            let ord = jcs_string_order(&pair[0], &pair[1]);
            if ord != std::cmp::Ordering::Less {
                let why = if ord == std::cmp::Ordering::Equal {
                    "repeats"
                } else {
                    "is out of order after"
                };
                return Err(Error::SetSemanticsUnsorted(format!(
                    "{PARTNER_RECORD_MEMBER}.{field}: {:?} {why} {:?} — a set-semantics array is \
                     sorted by JCS string form and carries no repeat (CC 2.6.1.1.1 rule 1, CC \
                     3.3.9)",
                    pair[1], pair[0]
                )));
            }
        }
    }
    Ok(())
}

/// The typed licence payload a row carries, if it carries one: a `scores`
/// row on a `licensure:` dimension with a [`PARTNER_RECORD_MEMBER`] member.
/// `Ok(None)` for every other row.
///
/// # Errors
/// [`Error::MalformedRow`] (`envelope_member_invalid`) when the member is
/// present and does not parse as [`PartnerRecord`].
pub fn partner_record_of(row: &super::Attestation) -> Result<Option<PartnerRecord>, Error> {
    if row.attestation_type != super::types::attestation_type::SCORES {
        return Ok(None);
    }
    let Some(dimension) = super::admission::envelope_dimension(&row.attestation_envelope) else {
        return Ok(None);
    };
    if !dimension.starts_with(super::licensure::LICENSURE_DIMENSION_PREFIX) {
        return Ok(None);
    }
    let Some(member) = row.attestation_envelope.get(PARTNER_RECORD_MEMBER) else {
        return Ok(None);
    };
    serde_json::from_value::<PartnerRecord>(member.clone())
        .map(Some)
        .map_err(|e| {
            Error::malformed_row(
                "attestation",
                super::malformed_row::ENVELOPE_MEMBER_INVALID,
                format!(
                    "{}: {PARTNER_RECORD_MEMBER} on {dimension:?} is not the typed licence \
                     payload (CC 3.3.9): {e}",
                    row.attestation_id
                ),
            )
        })
}

/// v60.0.0 (CIRISPersist#1036 item 4) — **the licence payload's pure
/// admission checks**: the payload parses ([`partner_record_of`]), its sets
/// are sorted and unique ([`check_partner_record_sets`]), and the row's whole
/// signed envelope carries no payment-processor identifier
/// ([`reject_payment_processor_identifiers`]). A no-op for a row without the
/// payload. Pure: the attestation door runs it in its pure tier, every
/// backend alike. The `revision` anti-rollback reads held state and runs at
/// the licensure door (`admission::check_partner_record_revision`).
///
/// # Errors
/// [`Error::MalformedRow`], [`Error::SetSemanticsUnsorted`],
/// [`Error::PaymentProcessorIdentifier`].
pub fn check_licence_payload(row: &super::Attestation) -> Result<(), Error> {
    let Some(rec) = partner_record_of(row)? else {
        return Ok(());
    };
    check_partner_record_sets(&rec)?;
    reject_payment_processor_identifiers(&row.attestation_envelope)
}

/// Test-support builders shared by the backend test modules (hybrid-signing
/// identities, accord co-scrubbed records, trust-root and conferral
/// fixtures). Crate-internal, test-only.
///
/// `#[allow(dead_code)]`: the builders are consumed by the `sqlite` /
/// `postgres` backend test modules; under a backend-less test build those
/// modules don't compile, so the builders are legitimately unused there.
// v18.3.0 (CIRISPersist#484) — gated `#[cfg(any(test, feature =
// "test-anchor"))]` so DOWNSTREAM test builds can mint a genuinely
// accord-co-scrubbed record and test the `has_accord_conferred_role` ALLOW
// path. `test-anchor` is persist's "test-only, NEVER in a published wheel"
// fence (see Cargo.toml), so the signing helpers stay out of release builds.
#[cfg(any(test, feature = "test-anchor"))]
#[allow(dead_code)]
pub mod test_support {

    use base64::Engine as _;
    use ciris_crypto::{ClassicalSigner, Ed25519Signer, MlDsa65Signer, PqcSigner};
    use serde_json::json;

    fn b64() -> base64::engine::general_purpose::GeneralPurpose {
        base64::engine::general_purpose::STANDARD
    }

    /// A signing identity: a key_id plus its hybrid keypair.
    pub struct Identity {
        /// The identity's `key_id`.
        pub key_id: String,
        ed: Ed25519Signer,
        mldsa: MlDsa65Signer,
    }

    impl Identity {
        /// v21.0.0 (#502 E9 test-isolation fix) — a DETERMINISTIC hybrid
        /// identity seeded from `id` (the same `[0x11;32]`-overlay seed
        /// `tier_ingest::test_support` uses), NOT a random keypair.
        ///
        /// The old random constructor meant a fixed key_id like `"s1"` had
        /// DIFFERENT pubkeys on every construction — harmless while rosters
        /// were passed in-memory per test, but once E9 resolves the roster
        /// from the shared directory, two serial tests reusing `"s1"` on one
        /// pg DB got mismatched pubkeys-vs-signatures (roster from run A,
        /// signatures from run B → 0 valid). Deterministic seeding makes
        /// `"s1"` stable across tests/runs AND byte-identical to
        /// `hybrid_pubkeys("s1")`, so registration is idempotent and the
        /// resolved roster always verifies the signatures.
        pub fn new(id: &str) -> Self {
            let mut seed = [0x11u8; 32];
            for (i, b) in id.bytes().take(32).enumerate() {
                seed[i] = b;
            }
            Self {
                key_id: id.to_string(),
                ed: Ed25519Signer::from_seed(&seed).expect("ed seed"),
                mldsa: MlDsa65Signer::from_seed(&seed).expect("mldsa seed"),
            }
        }

        /// CIRISPersist#973 — an identity whose hybrid pair comes from GIVEN
        /// seeds rather than from its label: a test-anchor holder
        /// (`test-accord-holder-{i}`), whose keys are the block's, signs the
        /// dry-run ceremony as itself.
        ///
        /// # Errors
        ///
        /// A seed the signer rejects.
        pub fn from_seeds(
            key_id: &str,
            ed_seed: &[u8; 32],
            mldsa_seed: &[u8; 32],
        ) -> Result<Self, crate::federation::Error> {
            let bad = |what: &str, e: String| {
                crate::federation::Error::InvalidArgument(format!(
                    "Identity::from_seeds: {what}: {e}"
                ))
            };
            Ok(Self {
                key_id: key_id.to_owned(),
                ed: Ed25519Signer::from_seed(ed_seed).map_err(|e| bad("ed25519", e.to_string()))?,
                mldsa: MlDsa65Signer::from_seed(mldsa_seed)
                    .map_err(|e| bad("ml-dsa-65", e.to_string()))?,
            })
        }

        /// CIRISPersist#973 — the hybrid scrub of `envelope` (through the CEG
        /// produce canonicalizer) by this identity: `(original_content_hash,
        /// classical, pqc)`, the shape every federation-tier row carries.
        pub fn sign_envelope(
            &self,
            envelope: &serde_json::Value,
        ) -> (String, String, Option<String>) {
            crate::federation::tier_ingest::test_support::sign_envelope_with(
                &self.ed,
                &self.mldsa,
                envelope,
            )
        }

        /// This identity as a plain (non-founder) directory member.
        pub fn member(&self) -> ciris_verify_core::threshold::ThresholdMember {
            ciris_verify_core::threshold::ThresholdMember {
                member_id: self.key_id.clone(),
                ed25519_public_key_base64: b64().encode(self.ed.public_key().unwrap()),
                mldsa65_public_key_base64: Some(b64().encode(self.mldsa.public_key().unwrap())),
                role: None,
            }
        }

        /// This identity as a `Founder`-role roster member (partner_record
        /// quorum counts only Founders).
        pub fn founder_member(&self) -> ciris_verify_core::threshold::ThresholdMember {
            let mut m = self.member();
            m.role = Some(ciris_verify_core::threshold::Role::Founder);
            m
        }

        /// Hybrid-sign `bytes` → (ed_sig_b64, mldsa_sig_b64) bound payload.
        pub fn sign_bytes(&self, bytes: &[u8]) -> (String, String) {
            let ed_sig = self.ed.sign(bytes).unwrap();
            let mut bound = bytes.to_vec();
            bound.extend_from_slice(&ed_sig);
            let pqc_sig = self.mldsa.sign(&bound).unwrap();
            (b64().encode(&ed_sig), b64().encode(&pqc_sig))
        }

        /// A threshold signature over `bytes` for the partner quorum.
        pub fn threshold_sig(
            &self,
            bytes: &[u8],
        ) -> crate::federation::types::RetiredMemberPairSignature {
            let (ed, mldsa) = self.sign_bytes(bytes);
            crate::federation::types::RetiredMemberPairSignature {
                member_id: self.key_id.clone(),
                ed25519_signature_base64: ed,
                mldsa65_signature_base64: Some(mldsa),
            }
        }
    }

    /// v31.0.0 (CIRISPersist#659) — the subject Ed25519 pubkey
    /// [`signed_canonical_record`] hardcoded for EVERY record it minted before
    /// the subject binding landed (32 bytes of `0x07`, base64).
    ///
    /// Exported so a downstream mesh simulation's update is a two-token
    /// insertion that preserves its records' columns byte-for-byte. It is a
    /// PLACEHOLDER, not a key: no private half exists, so a record carrying it
    /// can never sign anything, and two records carrying it are the SAME
    /// identity as far as the #659 binding is concerned. A simulation that
    /// needs distinct canonicals must now pass distinct keys — which is the
    /// point of binding the pubkeys at all, and the reason this could not stay
    /// a hidden constant.
    pub const PLACEHOLDER_SUBJECT_ED25519_BASE64: &str =
        "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

    /// v18.3.0 (CIRISPersist#484) — register `holder`'s PINNED hybrid
    /// pubkeys as a directory row so the accord roster resolves to keys the
    /// co-scrub can be verified against. `node` identity_type (not
    /// `accord_holder`) so it skips the hardware-signer gate — the roster
    /// resolution in `verify_accord_family_coscrub` only needs the pubkeys,
    /// not the HW attestation. The exported analogue of admission's
    /// previously-private `register_founder`.
    ///
    /// v22.0.0 (CIRISPersist#543) — **fully deterministic**: `valid_from` /
    /// `scrub_timestamp` are the same FIXED instant `Identity::steward_key_record`
    /// pins, not `Utc::now()`. Combined with `Identity::new`'s deterministic
    /// seeding (#502 E9) and the timestamp-free `registration_envelope`, a given
    /// `holder` now produces a BYTE-IDENTICAL record on every call — so
    /// re-registering the same holder against a shared postgres test DB is a
    /// true no-op instead of a differing-content write under a fixed `key_id`.
    /// That matters as of [`register_genesis_accord_roster`], which registers
    /// the FIXED genesis ids (`A1`/`B1`/`C1`) rather than per-test unique ones,
    /// and is called once per conferred key.
    pub async fn register_accord_holder(
        directory: &dyn crate::federation::FederationDirectory,
        holder: &Identity,
    ) -> Result<(), crate::federation::Error> {
        register_accord_holder_as(
            directory,
            holder,
            crate::federation::types::identity_type::NODE,
        )
        .await
    }

    /// [`register_accord_holder`] with the record's own `identity_type` set
    /// chosen by the caller. The historical fixture types its holders `node`;
    /// the baked production holders are typed `accord_holder`
    /// (`genesis/accord_holder_seed.json`), which is the shape #972's
    /// holder-as-founder witnesses need.
    pub async fn register_accord_holder_as(
        directory: &dyn crate::federation::FederationDirectory,
        holder: &Identity,
        own_identity_type: &str,
    ) -> Result<(), crate::federation::Error> {
        use sha2::{Digest, Sha256};
        let m = holder.member();
        let registration_envelope = json!({ "key_id": holder.key_id });
        // The pinned instant — see the determinism note above. Well in the past,
        // so the row is live for every gate that reads `valid_from`.
        let pinned: chrono::DateTime<chrono::Utc> = "2020-01-01T00:00:00Z"
            .parse()
            .expect("pinned holder timestamp is valid RFC-3339");
        // v21.14.0 (CIRISPersist#534) — self-scrub the holder registration for
        // real: canonicalize the envelope, hash it to a VALID-HEX
        // `original_content_hash`, and sign those exact bytes with the holder's
        // own hybrid key. The pre-#534 placeholders (`original_content_hash =
        // "test-anchor"`, `scrub_signature_classical = "AA"`) are NON-HEX /
        // NON-BASE64 and the SQLite backend hex/base64-decodes both columns on
        // `put_public_key` — so the holder never landed on sqlite (blocker 1),
        // which then starved roster resolution to 0 valid co-scrubs (blocker 2).
        // The (since retired) memory backend tolerated the placeholders, which
        // is why this crate's own helper test only ever ran on memory (the #518 "tested on one
        // backend, used on the other" shape). A real self-scrub round-trips on
        // every backend.
        let bytes = crate::verify::canonical::ceg_produce_canonicalize(&registration_envelope)
            .expect("canonicalize holder registration envelope");
        let (ed, pqc) = holder.sign_bytes(&bytes);
        let rec = crate::federation::types::KeyRecord {
            key_id: holder.key_id.clone(),
            pubkey_ed25519_base64: m.ed25519_public_key_base64,
            pubkey_ml_dsa_65_base64: m.mldsa65_public_key_base64,
            algorithm: crate::federation::types::algorithm::HYBRID.to_owned(),
            identity_type: own_identity_type.to_owned(),
            identity_ref: holder.key_id.clone(),
            valid_from: pinned,
            valid_until: None,
            registration_envelope,
            original_content_hash: hex::encode(Sha256::digest(&bytes)),
            scrub_signature_classical: ed,
            scrub_signature_pqc: Some(pqc),
            scrub_key_id: holder.key_id.clone(),
            scrub_timestamp: pinned,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            capability_roles: Vec::new(),
            // v47.3.0 (#901, FSD §3.6) — every synthetic identity is hardware-attested.
            attestation_evidence: Some(
                crate::federation::hardware_attestation::test_support::fresh_accord_holder_evidence(
                ),
            ),
            consent_role: None,
            additional_scrubs: Vec::new(),
        };
        // persist_row_hash is (re)computed by the backend on write (parity
        // with admission's private `register_founder`, which left it empty).
        directory
            .put_public_key(crate::federation::types::SignedKeyRecord { record: rec })
            .await
    }

    /// The accord holders of the INGESTED genesis, as test identities named
    /// by their identity-refs (v62.0.0, C5-fix1; ceremony gap 1).
    ///
    /// Until v62.0 this registered TEST key material under the baked A1/B1/C1
    /// `key_id`s (or the test-anchor block's `test-accord-holder-{i}`), so an
    /// earlier-form (JSON) co-scrub by them met the write-side role gates. The
    /// baked roster is deleted: the roster is the holders of the
    /// `ceg-genesis-bundle/2` in force
    /// ([`accord_holder_roster`](crate::federation::admission::accord_holder_roster)),
    /// edition-2 composite keys whose private halves no `Identity` holds. So
    /// this registers NOTHING, returns the empty list on a directory with no
    /// genesis, and an earlier-form co-scrub by the identities it returns never
    /// verifies (`earlier_form_signer_is_edition2`). Every caller asserts
    /// earlier-form conferral behaviour.
    // TODO(json-cut C5): delete with its callers at the E flip (edition-2
    // conferral fixtures: `edition2::fixture_genesis`).
    pub async fn register_genesis_accord_roster(
        directory: &dyn crate::federation::FederationDirectory,
    ) -> Result<Vec<Identity>, crate::federation::Error> {
        Ok(
            crate::federation::admission::accord_holder_roster(directory)
                .await?
                .iter()
                .map(|identity_ref| Identity::new(identity_ref.as_str()))
                .collect(),
        )
    }

    /// v22.0.0 (CIRISPersist#543) — turn a self-scrubbed fixture `KeyRecord`
    /// into an accord-**CONFERRED** one: replace the placeholder scrub columns
    /// with REAL hybrid signatures by each of `scrubbers` over
    /// `JCS(registration_envelope)` — the identical bytes
    /// `verify_accord_family_coscrub` re-canonicalizes and verifies. Scrub #1
    /// fills the base `scrub_key_id`/`scrub_signature_*` fields, #2..N ride
    /// `additional_scrubs`, and `original_content_hash` is recomputed over the
    /// same bytes.
    ///
    /// Everything else on the record is preserved — notably its `key_id`,
    /// `identity_type` and (deterministic) pubkeys — so a fixture keeps
    /// testing what it always tested and only the CONFERRAL changes: the key
    /// stops asserting its own privileged type and starts being granted it.
    /// Pass 2 distinct [`register_genesis_accord_roster`] holders for a
    /// strict-majority admit (two of a three-holder fixture).
    pub fn accord_conferred(
        mut record: crate::federation::types::KeyRecord,
        scrubbers: &[&Identity],
    ) -> crate::federation::types::KeyRecord {
        use crate::federation::types::ScrubSig;
        use sha2::{Digest, Sha256};
        assert!(!scrubbers.is_empty(), "at least one scrubber required");
        // v62.0.0 (E0) — under the switch an edition-2 record is returned as
        // it is: a conferral is the genesis bundle's (RULINGS ruling C), never
        // co-scrubs on a key record.
        if crate::federation::edition2::fixture_switch::emit_edition2()
            && crate::federation::edition2::projection::edition_of_key_record(&record)
                == crate::federation::edition2::projection::EDITION_TWO
        {
            return record;
        }
        // v31.0.0 (CIRISPersist#659) — the SECOND producer of co-scrubbed
        // records, and therefore the second place the subject has to be bound.
        // It runs through the same `bind_subject_into_envelope` the gate checks
        // with, off the record's OWN key_id, identity_type and pubkeys, so a
        // fixture cannot hand the accord family a preimage that names somebody
        // else — nor, since 13.1.0, one that names a DIFFERENT STANDING for the
        // same key, which is the conferral this helper exists to simulate.
        crate::federation::admission::bind_subject_into_envelope(
            &mut record.registration_envelope,
            &record.key_id,
            &record.identity_type,
            &record.pubkey_ed25519_base64,
            record.pubkey_ml_dsa_65_base64.as_deref(),
            None,
        )
        .expect("bind the #659 subject into the registration envelope");
        let bytes =
            crate::verify::canonical::ceg_produce_canonicalize(&record.registration_envelope)
                .expect("canonicalize registration_envelope");
        let scrubs: Vec<ScrubSig> = scrubbers
            .iter()
            .map(|s| {
                let (ed, pqc) = s.sign_bytes(&bytes);
                ScrubSig {
                    cosigned_at: None,
                    scrub_key_id: s.key_id.clone(),
                    scrub_signature_classical: ed,
                    scrub_signature_pqc: Some(pqc),
                }
            })
            .collect();
        record.original_content_hash = hex::encode(Sha256::digest(&bytes));
        record.scrub_key_id = scrubs[0].scrub_key_id.clone();
        record.scrub_signature_classical = scrubs[0].scrub_signature_classical.clone();
        record.scrub_signature_pqc = scrubs[0].scrub_signature_pqc.clone();
        record.additional_scrubs = scrubs[1..].to_vec();
        record
    }

    /// v22.0.0 (CIRISPersist#543) — the one-call fixture path for "this key
    /// legitimately holds a privileged `identity_type`": stand up the genesis
    /// accord roster ([`register_genesis_accord_roster`]), co-scrub `record`
    /// to the family m-of-n ([`accord_conferred`]), and write it.
    ///
    /// Use wherever a fixture previously SELF-ASSERTED a member of
    /// `identity_type::AUTHORITY_CONFERRING_IDENTITY_TYPES` whose
    /// `ConferralMode` is `AccordCoScrubbed` (`trusted_publisher` /
    /// `lenscore_detector`) — types that assert about a THIRD PARTY and so are
    /// refused fail-closed at every `federation_keys` write chokepoint when
    /// self-declared (`Error::RoleNotAccordConferred`).
    pub async fn put_accord_conferred_key(
        directory: &dyn crate::federation::FederationDirectory,
        record: crate::federation::types::KeyRecord,
    ) -> Result<(), crate::federation::Error> {
        let holders = register_genesis_accord_roster(directory).await?;
        assert!(
            holders.len() >= 2,
            "the genesis accord roster must have at least 2 holders to reach a strict-majority quorum"
        );
        let record = accord_conferred(record, &[&holders[0], &holders[1]]);
        directory
            .put_public_key(crate::federation::types::SignedKeyRecord { record })
            .await
    }

    /// v47.3.0 (CIRISPersist#901) — [`register_typed_key`] with the
    /// evidence CHOSEN by the caller (`None` = a software-class record), through
    /// the LOCAL door (`put_public_key`: structure + freshness at admission).
    pub async fn register_typed_key_with_evidence(
        directory: &dyn crate::federation::FederationDirectory,
        key_id: &str,
        identity_type: &str,
        attestation_evidence: Option<serde_json::Value>,
    ) -> Result<(), crate::federation::Error> {
        let rec = typed_key_record(key_id, identity_type, attestation_evidence);
        directory
            .put_public_key(crate::federation::types::SignedKeyRecord { record: rec })
            .await
    }

    /// The `KeyRecord` [`register_typed_key`] builds, with the evidence
    /// supplied rather than derived from the role.
    fn typed_key_record(
        key_id: &str,
        identity_type: &str,
        attestation_evidence: Option<serde_json::Value>,
    ) -> crate::federation::types::KeyRecord {
        let (ed_pk, mldsa_pk) =
            crate::federation::tier_ingest::test_support::hybrid_pubkeys(key_id);
        let now = crate::host::clock::now();
        crate::federation::types::KeyRecord {
            key_id: key_id.to_owned(),
            pubkey_ed25519_base64: ed_pk,
            pubkey_ml_dsa_65_base64: mldsa_pk,
            algorithm: crate::federation::types::algorithm::HYBRID.to_owned(),
            identity_type: identity_type.to_owned(),
            identity_ref: key_id.to_owned(),
            valid_from: now,
            valid_until: None,
            registration_envelope: json!({ "id": key_id }),
            original_content_hash: "deadbeef".to_owned(),
            scrub_signature_classical: "c2lnbmF0dXJl".to_owned(),
            scrub_signature_pqc: None,
            scrub_key_id: key_id.to_owned(),
            scrub_timestamp: now,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            capability_roles: Vec::new(),
            attestation_evidence,
            consent_role: None,
            additional_scrubs: Vec::new(),
        }
    }

    /// The established mock Android-StrongBox `attestation_evidence` value the
    /// #513 hardware-attestation gate accepts in test builds (shape + a fresh
    /// `nonce_captured_at`; the cert chain is not cryptographically walked
    /// here). Mirrors the sqlite backend's own `android_strongbox_evidence_value`
    /// test fixture — the ONE shape that lets an `accord_holder` register
    /// without real hardware.
    pub(crate) fn strongbox_evidence(
        captured_at: chrono::DateTime<chrono::Utc>,
    ) -> serde_json::Value {
        json!({
            "platform_attestation": {
                "Android": {
                    "key_attestation_chain": [
                        vec![0x30u8, 0x82, 0x01, 0x00],
                        vec![0x30u8, 0x82, 0x02, 0x00],
                    ],
                    "play_integrity_token": "eyJhbGciOiJIUzI1NiJ9.fake.token",
                    "strongbox_backed": true,
                }
            },
            "nonce_captured_at": captured_at.to_rfc3339(),
        })
    }

    // ── v62.0.0 (E9) — edition-2 trust roots beyond W1's fixed one ─────────
    //
    // W1b's `fixture_trust_root::rooted_trust_root` stands up ONE root per
    // directory (`ROOT_SEED`), founded by every holder of the bundle in force
    // and accepted by THIS node. The witnesses below also need roots the node
    // has NOT accepted, roots founded short of the count, a second root to
    // let lapse, and a charter whose row id is known before it lands. These
    // helpers build them through the same doors and in the same shapes
    // (`fixture_trust_root.rs` read-checked): an `infrastructure` community
    // at the root key's identity-ref, voiced through T1's `group:roster`
    // door; the root key's `trust:charter:v1` self-edge; `trust:accepts:v1`
    // edges naming the held head; `trust:confers:v1` grants with the
    // delegate's second voice; and the granter's `withdraws`. Every seed is
    // an E0 seed (or a kid E0 minted in this process).

    /// The instant now, POSIX ms.
    pub fn e2_now_ms() -> u64 {
        crate::federation::edition2::fixture_switch::ms(crate::host::clock::now())
    }

    /// A CDE payload map in deterministic key order (the shape
    /// `fixture_trust_root` signs).
    fn e2_payload(
        members: Vec<(&str, ciris_verify_core::cde::Value)>,
    ) -> ciris_verify_core::cde::Value {
        use ciris_verify_core::cde::{self, Value};
        let mut m: Vec<(Value, Value)> = members
            .into_iter()
            .map(|(k, v)| (Value::Text(k.to_owned()), v))
            .collect();
        m.sort_by_key(|(k, _)| cde::encode(k));
        Value::Map(m)
    }

    fn e2_text(s: &str) -> ciris_verify_core::cde::Value {
        ciris_verify_core::cde::Value::Text(s.to_owned())
    }

    /// A `delegates_to` statement at the `trust:{job}:{version}` family,
    /// signed by `signer_seed`'s key and naming `iss` (normally the signer's
    /// own identity-ref; another one is the forged-edge shape).
    pub fn e2_trust_edge(
        signer_seed: &str,
        iss: &str,
        sub: &str,
        members: Vec<(&str, ciris_verify_core::cde::Value)>,
    ) -> Vec<u8> {
        use crate::federation::edition2::fixture_switch as e2;
        ciris_verify_core::edition2::sign_row_statement(
            &e2::signing_key(signer_seed),
            iss,
            sub,
            crate::federation::types::attestation_type::DELEGATES_TO,
            &ciris_verify_core::namespace_match::family_id(
                crate::federation::edition2::typed::TRUST_PREFIX,
            ),
            &e2_payload(members),
            vec![],
        )
        .expect("operational: sign a trust edge")
    }

    /// An edition-2 trust root stood up by [`stand_up_e2_root`].
    #[derive(Clone, Debug)]
    pub struct E2Root {
        /// The root key's E0 seed.
        pub seed: String,
        /// The root's identity-ref (the community_key_id).
        pub root: String,
        /// The founders' identity-refs (the bundle's holders, in seed order).
        pub founders: Vec<String>,
        /// The founding `group:roster` version.
        pub birth: crate::federation::edition2::names::RowId,
        /// The root's `trust:charter:v1` self-edge.
        pub charter: crate::federation::edition2::names::RowId,
    }

    /// Install the genesis bundle in force when none is held (W1b's step 1).
    pub async fn ensure_e2_genesis(
        directory: &dyn crate::federation::FederationDirectory,
    ) -> Result<(), crate::federation::Error> {
        if !crate::federation::edition2::genesis::genesis_in_force(directory)
            .await?
            .is_held()
        {
            crate::federation::edition2::fixture_genesis::install_v2(directory).await?;
        }
        Ok(())
    }

    /// THIS directory's node key (the asking party, CC 4.4.3.34: the node is
    /// its own seed). The runner sets it first:
    /// `backend.set_node_key_id(e2::put_key(&backend, "<seed>", &["node"]).await)`.
    ///
    /// # Panics
    /// No node key.
    pub fn e2_node(directory: &dyn crate::federation::FederationDirectory, tag: &str) -> String {
        directory.node_key_id().unwrap_or_else(|| {
            panic!(
                "({tag}) the runner sets the node key first: \
                 set_node_key_id(e2::put_key(&backend, \"<seed>\", &[\"node\"]).await)"
            )
        })
    }

    /// v47.3.0 (CIRISPersist#901) — who signs a co-scrub: the deterministic
    /// test pair for a label (the default — the label is normally the scrub's
    /// own key id), or the signers `MockYubicoCa::attest_member` derived for
    /// a member from its Ed25519 seed (so the scrub verifies against the
    /// pubkeys that member's custody chain names).
    pub enum ScrubSigner<'a> {
        /// The deterministic test pair for this label.
        Deterministic(&'a str),
        /// The mock YubiKey member attested from this Ed25519 seed.
        MockMember([u8; 32]),
        /// No scrub at all: a SEATED holder who did not sign this charter
        /// (quorum may still be met by the others; this seat is then not a
        /// holder OF THIS CHARTER — the v47.3.0 leg must not judge it).
        Absent,
    }

    /// One co-scrub over the sealed envelope, `scrub_key_id = key_id`, signed
    /// by `signer`.
    fn co_scrub(
        envelope: &serde_json::Value,
        key_id: &str,
        signer: &ScrubSigner<'_>,
    ) -> crate::federation::types::ScrubSig {
        use crate::federation::tier_ingest::test_support as ts;
        let (_, classical, pqc) = match signer {
            ScrubSigner::Deterministic(label) => ts::sign_envelope(label, envelope),
            ScrubSigner::MockMember(seed) => {
                let (ed, mldsa) = ts::mock_member_signers(seed);
                ts::sign_envelope_with(&ed, &mldsa, envelope)
            }
            ScrubSigner::Absent => unreachable!("an absent scrub is filtered before signing"),
        };
        crate::federation::types::ScrubSig {
            cosigned_at: None,
            scrub_key_id: key_id.to_owned(),
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
        }
    }

    /// v24.0.0 (CIRISPersist#557) — seed a KEYLESS constitutional family with
    /// `holders` seated as founders under `consensus_protocol`, on any backend.
    ///
    /// Written through `put_family_local` because a family has no key and
    /// therefore cannot sign its own declaration — the same door the deleted
    /// baked accord-family seed used for `humanity-accord`. The holders must already be registered.
    pub async fn seed_test_family(
        directory: &dyn crate::federation::FederationDirectory,
        family_key_id: &str,
        holders: &[String],
        consensus_protocol: &str,
    ) -> Result<(), crate::federation::Error> {
        seed_test_family_naming(directory, family_key_id, holders, consensus_protocol, "").await
    }

    /// v53.0.0 (CC 3.2 T6) — [`seed_test_family`] whose founding version
    /// names `charter_digest` as the charter in force (the head names its
    /// charter; one no version names is not in force).
    pub async fn seed_test_family_naming(
        directory: &dyn crate::federation::FederationDirectory,
        family_key_id: &str,
        holders: &[String],
        consensus_protocol: &str,
        charter_digest: &str,
    ) -> Result<(), crate::federation::Error> {
        let founded_at: chrono::DateTime<chrono::Utc> = "2020-01-01T00:00:00Z"
            .parse()
            .expect("pinned family founding instant is valid RFC-3339");
        let mut family = crate::federation::types::Family {
            prev_head_digest: String::new(),
            charter_digest: String::new(),
            family_key_id: family_key_id.to_owned(),
            family_name: family_key_id.to_owned(),
            members: holders
                .iter()
                .map(|k| crate::federation::types::FamilyMember {
                    key_id: k.clone(),
                    joined_at: founded_at,
                    role: Some("founder".to_owned()),
                })
                .collect(),
            founded_at,
            consensus_protocol: consensus_protocol.to_owned(),
            consensus_protocol_entrenched: true,
            dissolved_at: None,
            persist_row_hash: String::new(),
        };
        family.charter_digest = charter_digest.to_owned();
        directory.put_family_local(family).await
    }

    /// The stored row of `attestation_id` carries `digest` — the fixture's
    /// precomputed digest is the one the store holds.
    pub async fn assert_charter_digest_held(
        directory: &dyn crate::federation::FederationDirectory,
        attested_key_id: &str,
        attestation_id: &str,
        digest: &str,
    ) {
        use crate::federation::attestation_query::test_support::AllAttestations as _;
        let held = directory
            .all_attestations_for(attested_key_id)
            .await
            .expect("list charters")
            .into_iter()
            .find(|a| a.attestation_id == attestation_id)
            .expect("the charter was stored");
        assert_eq!(
            held.persist_row_hash, digest,
            "the store's row hash of {attestation_id} is the digest the version names"
        );
    }

    // LEAD-root1 (CC 3.2 T5) — `exercise_family_trust_root` DELETED: it witnessed the root COMMUNITY (a threshold root founded as an infrastructure community, chartered by a self-edge). The root is the bundle's lineage; its threshold is the bundle's count (genesis_invariants; root_grant_invariants I4200–I4214).

    // LEAD-root1 (CC 3.2 T5) — `exercise_foreign_retraction_cannot_sever_charter` DELETED: no row is a charter. A foreign withdrawal of a root grant or of an acceptance is root_grant_invariants I4219 / peer_rooting I2223.
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
    }

    // ── skew bound ──────────────────────────────────────────────────

    #[test]
    fn skew_bound_accepts_within_tolerance() {
        let now = t(0);
        // exactly at the edge (now + 5min) is accepted (> is the reject).
        assert!(check_skew_bound(now + Duration::minutes(5), now).is_ok());
        assert!(check_skew_bound(now - Duration::hours(1), now).is_ok());
    }

    #[test]
    fn skew_bound_rejects_future_dated() {
        let now = t(0);
        let err = check_skew_bound(now + Duration::minutes(6), now).unwrap_err();
        assert_eq!(err.kind(), "federation_clock_skew_violation");
    }

    // ── payment-processor reject ────────────────────────────────────

    #[test]
    fn payment_processor_ids_rejected_anywhere() {
        // top-level value
        assert!(reject_payment_processor_identifiers(&json!({
            "billing_ref": "cus_ABC123"
        }))
        .is_err());
        // nested in an open-vocab object
        assert!(reject_payment_processor_identifiers(&json!({
            "metadata": {"note": "sub_9xKpQ"}
        }))
        .is_err());
        // inside an array
        assert!(reject_payment_processor_identifiers(&json!({
            "refs": ["ok", "ch_1ABC"]
        }))
        .is_err());
        // as an object KEY
        assert!(reject_payment_processor_identifiers(&json!({
            "pi_3xyz": "value"
        }))
        .is_err());
    }

    #[test]
    fn clean_envelope_passes_payment_check() {
        assert!(reject_payment_processor_identifiers(&json!({
            "org_id": "org-x",
            "name": "Acme",
            "capabilities_granted": ["billing.read", "identity.read"],
        }))
        .is_ok());
        // bare prefix with no suffix is not a real id (e.g. the word
        // "card_" alone) — len > prefix.len() guards this.
        assert!(reject_payment_processor_identifiers(&json!({"x": "cus_"})).is_ok());
    }
}

#[cfg(test)]
mod partner_witnesses {
    use super::*;
    use crate::federation::types::attestation_type::{DELEGATES_TO, SCORES};
    use crate::federation::witness_rows::attestation;
    use serde_json::json;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn record() -> PartnerRecord {
        PartnerRecord {
            license_id: "lic-1".into(),
            license_type: "community".into(),
            capabilities_granted: strings(&["g1", "g2"]),
            capabilities_denied: strings(&["d1"]),
            max_autonomy_tier: "A1".into(),
            requires_supervisor: false,
            geographic_restrictions: strings(&["DE", "FR"]),
            allowed_identity_templates: strings(&["t1"]),
            deployment_limit: 3,
            offline_grace_hours: 24,
            revision: 1,
            issued_at: "2026-01-01T00:00:00Z".parse().unwrap(),
            expires_at: "2027-01-01T00:00:00Z".parse().unwrap(),
        }
    }

    fn licence_row(
        dimension: &str,
        ty: &str,
        rec: Option<&PartnerRecord>,
    ) -> crate::federation::Attestation {
        let mut env = json!({ "dimension": dimension });
        if let Some(r) = rec {
            env[PARTNER_RECORD_MEMBER] = serde_json::to_value(r).unwrap();
        }
        attestation("pw-row", "pw-authority", "pw-partner", ty, env)
    }

    const LICENCE: &str = "licensure:pw-authority:v1";

    #[test]
    fn the_four_sets_are_named_in_field_order_with_their_own_members() {
        let r = record();
        let sets = r.sets();
        let names: Vec<&str> = sets.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, PARTNER_RECORD_SET_FIELDS);
        assert_eq!(sets[0].1, strings(&["t1"]).as_slice());
        assert_eq!(sets[1].1, strings(&["d1"]).as_slice());
        assert_eq!(sets[2].1, strings(&["g1", "g2"]).as_slice());
        assert_eq!(sets[3].1, strings(&["DE", "FR"]).as_slice());
    }

    #[test]
    fn canonicalizing_sorts_each_set_by_utf16_and_drops_repeats() {
        let mut r = record();
        // U+E000 sorts before U+10000 by bytes, after it by UTF-16 code units.
        r.capabilities_granted = strings(&["b", "\u{E000}", "a", "\u{10000}", "b"]);
        r.capabilities_denied = strings(&["z", "y", "z"]);
        r.geographic_restrictions = strings(&["FR", "DE"]);
        r.allowed_identity_templates = strings(&["t2", "t1", "t1"]);
        r.canonicalize_sets();
        assert_eq!(
            r.capabilities_granted,
            strings(&["a", "b", "\u{10000}", "\u{E000}"])
        );
        assert_eq!(r.capabilities_denied, strings(&["y", "z"]));
        assert_eq!(r.geographic_restrictions, strings(&["DE", "FR"]));
        assert_eq!(r.allowed_identity_templates, strings(&["t1", "t2"]));
        check_partner_record_sets(&r).expect("what canonicalize made, the door admits");
    }

    #[test]
    fn a_set_must_be_strictly_increasing() {
        check_partner_record_sets(&record()).expect("sorted and unique");

        let mut repeats = record();
        repeats.geographic_restrictions = strings(&["DE", "DE"]);
        let e = check_partner_record_sets(&repeats).expect_err("a repeat");
        let said = e.to_string();
        assert!(
            said.contains("geographic_restrictions") && said.contains("repeats"),
            "{said}"
        );
        assert!(matches!(e, Error::SetSemanticsUnsorted(_)));

        let mut unsorted = record();
        unsorted.capabilities_granted = strings(&["g2", "g1"]);
        let e = check_partner_record_sets(&unsorted).expect_err("out of order");
        let said = e.to_string();
        assert!(
            said.contains("capabilities_granted") && said.contains("is out of order after"),
            "{said}"
        );

        let mut astral = record();
        astral.capabilities_denied = strings(&["\u{E000}", "\u{10000}"]);
        check_partner_record_sets(&astral).expect_err("UTF-16 order, not byte order");
    }

    #[test]
    fn a_licence_payload_is_read_only_off_a_scores_row_on_a_licensure_dimension() {
        let r = record();
        let got = partner_record_of(&licence_row(LICENCE, SCORES, Some(&r)))
            .unwrap()
            .expect("the payload");
        assert_eq!(got, r);
        assert_eq!(
            partner_record_of(&licence_row(LICENCE, SCORES, None)).unwrap(),
            None,
            "no member"
        );
        assert_eq!(
            partner_record_of(&licence_row(LICENCE, DELEGATES_TO, Some(&r))).unwrap(),
            None,
            "not a scores row"
        );
        assert_eq!(
            partner_record_of(&licence_row("observation:x:v1", SCORES, Some(&r))).unwrap(),
            None,
            "not a licensure dimension"
        );
        let mut bad = licence_row(LICENCE, SCORES, None);
        bad.attestation_envelope[PARTNER_RECORD_MEMBER] = json!({ "license_id": 7 });
        let e = partner_record_of(&bad).expect_err("a member that is not the typed payload");
        assert!(matches!(e, Error::MalformedRow { .. }), "{e:?}");
    }

    #[test]
    fn the_licence_payload_checks_run_together() {
        check_licence_payload(&licence_row(LICENCE, SCORES, None)).expect("no payload, no check");
        check_licence_payload(&licence_row(LICENCE, SCORES, Some(&record()))).expect("a clean one");

        let mut unsorted = record();
        unsorted.capabilities_granted = strings(&["g2", "g1"]);
        assert!(matches!(
            check_licence_payload(&licence_row(LICENCE, SCORES, Some(&unsorted))),
            Err(Error::SetSemanticsUnsorted(_))
        ));

        let mut leaky = licence_row(LICENCE, SCORES, Some(&record()));
        leaky.attestation_envelope["note"] = json!("cus_12345");
        assert!(matches!(
            check_licence_payload(&leaky),
            Err(Error::PaymentProcessorIdentifier { .. })
        ));
    }
}
