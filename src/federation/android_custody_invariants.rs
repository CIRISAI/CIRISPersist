//! v49.0.0 (CIRISPersist#915, CIRISServer#339) — **I185: Android custody
//! attested at key generation.**
//!
//! An [`AttestationEvidence::AndroidGenerationCustody`] chain is walked under
//! CIRISVerify's `GenerationOnly` policy against the record's OWN Ed25519 key.
//! The artifacts here chain to a MOCK Google CA (rcgen), so they are inert
//! against the baked Google anchors — the same posture as verify's mock
//! Yubico CA; the default-policy leg below is the proof.
//!
//! [`AttestationEvidence::AndroidGenerationCustody`]: super::hardware_attestation::AttestationEvidence::AndroidGenerationCustody

#![cfg(test)]

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CustomExtension, DistinguishedName, DnType,
    IsCa, KeyPair, PublicKeyData, SignatureAlgorithm, PKCS_ED25519,
};

use super::hardware_attestation::HardwareAttestationPolicy;
use super::Error;
use ciris_keyring::HardwareType;

/// `KeyDescription` security levels, as the extension encodes them.
pub const SOFTWARE: u8 = 0;
/// Trusted execution environment.
pub const TEE: u8 = 1;
/// StrongBox.
pub const STRONGBOX: u8 = 2;

/// A bare Ed25519 public key — rcgen signs a leaf over a key whose private
/// half it never sees, which is exactly the record's situation.
struct RawEd25519(Vec<u8>);
impl PublicKeyData for RawEd25519 {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &SignatureAlgorithm {
        &PKCS_ED25519
    }
}

fn params(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    p.distinguished_name = dn;
    p
}

/// DER `KeyDescription` (attestationVersion 4, both levels `km_level`, a
/// generation challenge the wire never carries).
fn key_description(km_level: u8) -> Vec<u8> {
    let challenge = b"set-at-generation";
    let mut inner = vec![
        0x02, 0x01, 0x04, 0x0a, 0x01, km_level, 0x02, 0x01, 0x01, 0x0a, 0x01, km_level, 0x04,
    ];
    inner.push(u8::try_from(challenge.len()).unwrap());
    inner.extend_from_slice(challenge);
    let mut der = vec![0x30, u8::try_from(inner.len()).unwrap()];
    der.extend_from_slice(&inner);
    der
}

/// A mock Google attestation CA: root → intermediate → leaf, the shape a
/// device returns.
pub struct MockGoogleCa {
    root: Certificate,
    intermediate: Certificate,
    intermediate_kp: KeyPair,
}

impl MockGoogleCa {
    pub fn new() -> Self {
        let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut rp = params("mock Google Hardware Attestation Root");
        rp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = rp.self_signed(&root_kp).unwrap();
        let intermediate_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut ip = params("mock Android attestation intermediate");
        ip.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let intermediate = ip.signed_by(&intermediate_kp, &root, &root_kp).unwrap();
        Self {
            root,
            intermediate,
            intermediate_kp,
        }
    }

    pub fn root_der(&self) -> Vec<u8> {
        self.root.der().to_vec()
    }

    /// A policy whose only Android anchor is this CA's root.
    pub fn policy(&self) -> HardwareAttestationPolicy {
        HardwareAttestationPolicy {
            android_root_ders: vec![std::borrow::Cow::Owned(self.root_der())],
            ..HardwareAttestationPolicy::default()
        }
    }

    /// Generation-custody evidence attesting `ed25519_raw` at `km_level`.
    pub fn evidence_for(&self, ed25519_raw: &[u8], km_level: u8) -> serde_json::Value {
        let mut lp = params("mock android key");
        lp.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17],
            key_description(km_level),
        )];
        let leaf = lp
            .signed_by(
                &RawEd25519(ed25519_raw.to_vec()),
                &self.intermediate,
                &self.intermediate_kp,
            )
            .unwrap();
        serde_json::json!({
            "android_key_attestation_leaf_hex": hex::encode(leaf.der()),
            "android_key_attestation_chain_hex": [hex::encode(self.intermediate.der())],
            "challenge_policy": "generation_only",
        })
    }
}

/// The raw Ed25519 key of the deterministic test record for `key_id`.
pub fn record_key(key_id: &str) -> Vec<u8> {
    use base64::Engine as _;
    let (ed, _) = super::tier_ingest::test_support::hybrid_pubkeys(key_id);
    base64::engine::general_purpose::STANDARD
        .decode(ed)
        .unwrap()
}

fn is_android_refusal(e: &Error, needle: &str) -> bool {
    matches!(e, Error::AccordHolderRequiresAttestationEvidence { detail, .. } if detail.contains(needle))
}

// The chain walker is the `host` tier (Verify's device_attestation).
#[cfg(feature = "host")]
#[test]
fn i185_a_genuine_chain_admits_at_the_measured_class() {
    let ca = MockGoogleCa::new();
    let p = ca.policy();
    let k = record_key("i185-genuine");
    for (level, class) in [
        (TEE, HardwareType::AndroidKeystore),
        (STRONGBOX, HardwareType::AndroidStrongbox),
    ] {
        let ev = ca.evidence_for(&k, level);
        assert_eq!(
            p.check_structure("i185-genuine", Some(&k), Some(&ev))
                .unwrap(),
            Some(class),
            "a genuine chain for the record's key admits at the MEASURED class"
        );
    }
}

// The chain walker is the `host` tier (Verify's device_attestation).
#[cfg(feature = "host")]
#[test]
fn i185_the_same_chain_for_another_key_is_refused_anti_lift() {
    let ca = MockGoogleCa::new();
    let p = ca.policy();
    let ev = ca.evidence_for(&record_key("i185-victim"), STRONGBOX);
    let err = p
        .check_structure("i185-lifter", Some(&record_key("i185-lifter")), Some(&ev))
        .unwrap_err();
    assert!(
        is_android_refusal(&err, "android key attestation refused"),
        "a chain attesting another key must be refused: {err}"
    );
}

// The chain walker is the `host` tier (Verify's device_attestation).
#[cfg(feature = "host")]
#[test]
fn i185_a_chain_rooted_outside_the_anchors_is_refused() {
    // The DEFAULT policy: verify's baked Google anchors. A mock chain is
    // genuine to its own root and must be refused here.
    let ca = MockGoogleCa::new();
    let k = record_key("i185-foreign");
    let ev = ca.evidence_for(&k, STRONGBOX);
    let err = HardwareAttestationPolicy::default()
        .check_structure("i185-foreign", Some(&k), Some(&ev))
        .unwrap_err();
    assert!(
        is_android_refusal(&err, "android key attestation refused"),
        "{err}"
    );
    // And a DIFFERENT mock CA is foreign to this one.
    let err = MockGoogleCa::new()
        .policy()
        .check_structure("i185-foreign", Some(&k), Some(&ev))
        .unwrap_err();
    assert!(
        is_android_refusal(&err, "android key attestation refused"),
        "{err}"
    );
}

// The chain walker is the `host` tier (Verify's device_attestation).
#[cfg(feature = "host")]
#[test]
fn i185_the_default_anchor_set_is_googles_two_roots() {
    // An empty default would refuse every Android chain and every witness
    // above would still pass against a mock-injected policy.
    assert_eq!(
        HardwareAttestationPolicy::default().android_root_ders.len(),
        2,
        "verify's baked Google Hardware Attestation Root and Key Attestation CA1"
    );
    let empty = HardwareAttestationPolicy {
        android_root_ders: Vec::new(),
        ..HardwareAttestationPolicy::default()
    };
    let ca = MockGoogleCa::new();
    let k = record_key("i185-empty");
    let err = empty
        .check_structure("i185-empty", Some(&k), Some(&ca.evidence_for(&k, TEE)))
        .unwrap_err();
    assert!(is_android_refusal(&err, "fail closed"), "{err}");
}

// The chain walker is the `host` tier (Verify's device_attestation).
#[cfg(feature = "host")]
#[test]
fn i185_a_software_held_key_meets_the_software_floor() {
    let ca = MockGoogleCa::new();
    let k = record_key("i185-software");
    let err = ca
        .policy()
        .check_structure(
            "i185-software",
            Some(&k),
            Some(&ca.evidence_for(&k, SOFTWARE)),
        )
        .unwrap_err();
    assert!(
        matches!(&err, Error::HardwareTypeNotAccepted { got, .. } if got == "SoftwareOnly"),
        "the measured class is SoftwareOnly, which the default floor refuses: {err}"
    );
}

/// v62.0.3 — a node build carries no chain walker: a genuine chain is refused
/// BY NAME (`android_chain_walk_unavailable`), never admitted unwalked.
#[cfg(not(feature = "host"))]
#[test]
fn i185_a_node_build_refuses_android_evidence_by_name() {
    let ca = MockGoogleCa::new();
    let p = ca.policy();
    let k = record_key("i185-node");
    let ev = ca.evidence_for(&k, STRONGBOX);
    let err = p
        .check_structure("i185-node", Some(&k), Some(&ev))
        .expect_err("a node build admits no Android chain");
    assert!(
        is_android_refusal(&err, "android_chain_walk_unavailable"),
        "{err}"
    );
}

#[test]
fn i185_no_key_to_bind_refuses_rather_than_admitting_unwalked() {
    let ca = MockGoogleCa::new();
    let k = record_key("i185-nokey");
    let err = ca
        .policy()
        .check_structure("i185-nokey", None, Some(&ca.evidence_for(&k, TEE)))
        .unwrap_err();
    assert!(is_android_refusal(&err, "no key was supplied"), "{err}");
}

#[test]
fn i185_the_body_states_generation_only_and_nothing_else() {
    let ca = MockGoogleCa::new();
    let k = record_key("i185-shape");
    let p = ca.policy();
    for (field, value) in [
        ("challenge_policy", serde_json::json!("bound")),
        ("nonce", serde_json::json!("00")),
    ] {
        let mut ev = ca.evidence_for(&k, TEE);
        ev[field] = value;
        let err = p
            .check_structure("i185-shape", Some(&k), Some(&ev))
            .unwrap_err();
        assert!(is_android_refusal(&err, "malformed"), "{field}: {err}");
    }
}

// v62.0.0 (W1-fix5, CP2) — `bodies::i185_doors` and its sqlite / postgres
// runners are DELETED: every leg rode the earlier form's key record
// (`register_typed_key_with_evidence`, `apply_replicated_typed_key_with_evidence`,
// a JSON `AndroidGenerationCustody` body). An edition-2 `key:record` states
// custody as `{hardware_class, pq_custody, chain}` (CC 4.2.2.1), checked for
// shape at the door and walked where a holder is judged; its restatement is
// W1's I3255 (the shape where a record lands) and I3256 (a holder reports the
// measured class and a walked chain), `v62_coverage_invariants`. The pure
// policy legs above stay: they witness the `AndroidGenerationCustody` arm of
// `check_structure`. That arm has no production caller in Persist (v63.0.0): the
// earlier-form key door that reached it is deleted, so these legs witness the
// policy function itself and not a live door.
