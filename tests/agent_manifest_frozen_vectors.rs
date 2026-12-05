//! v62.0.5 — the two agent manifests the steward signed with A1 on
//! 2026-12-04 (CIRISAgent feat/m4-next-composite 7a7892f39). The signature is
//! over the domain preimage of the message these functions produce, so any
//! change to `accord_manifest_v2_message`, `identity_template_v1_message`,
//! the canonicalizer or `domain_preimage` invalidates a signature already
//! made. These vectors fail first.

use ciris_persist::federation::edition2::signing_domain::{
    accord_manifest_v2_message, domain_preimage, identity_template_v1_message, SigningDomain,
};
use sha2::{Digest, Sha256};

const A1: &str = "urn:ietf:params:oauth:ckt:sha-256:mkABfy3E4WaNxm51g02c43ZODhR3EAxaPxpnZGSpMt0";

#[test]
fn the_signed_accord_manifest_message_and_preimage_are_frozen() {
    let msg = accord_manifest_v2_message(
        "cb56f2a81fd852adca6e2522b12f06d98e2a163f3e589bd981c2611e79ac4d85",
        8039,
        A1,
    )
    .expect("message");
    assert_eq!(
        hex::encode(msg),
        "65683737d50e28d5d4f797ba053bea14b0b0ad4fce57c99fa2e4a6e74c7d76a6"
    );
    let pre = domain_preimage(SigningDomain::AccordManifest, &msg);
    assert_eq!(pre.len(), 84);
    assert_eq!(
        hex::encode(Sha256::digest(&pre)),
        "5ffdd7d3817d197ca176fe90464015d1034b34585ac8b8f619cbb63d5aa8dc2f"
    );
}

#[test]
fn the_signed_identity_template_message_and_preimage_are_frozen() {
    let msg = identity_template_v1_message(
        "3059c1693c4daac78ac1128b7482fbfcacb0642069880330ca13842eeabe2bd8",
        4241,
        A1,
    )
    .expect("message");
    assert_eq!(
        hex::encode(msg),
        "399bad5c0455b1d7d75fc081c6c13b440190c7372d69db7fdc6213bcfd8f4aaa"
    );
    let pre = domain_preimage(SigningDomain::IdentityTemplate, &msg);
    assert_eq!(pre.len(), 86);
    assert_eq!(
        hex::encode(Sha256::digest(&pre)),
        "a2194916e6039f8b46016999425218c022e572ff9a4d305750709f6590e0eed4"
    );
}
