//! `derive_key_id`: the federation `key_id` rule, `"<label>-<fingerprint>"`.
//!
//! v63.0.0: Persist's own copy. CIRISVerify 24.0.0 deletes
//! `ciris_verify_core::fedcode::derive_key_id`; Verify handed the code over
//! unchanged (CIRISVerify main 755cf08, 23.16.1, `fedcode.rs`), and
//! `tests/fixtures/derive_key_id_kat.json` pins its known answers. Hosts call
//! it as `ciris_persist::federation::key_id::derive_key_id`.

use sha2::{Digest, Sha256};

/// Number of base32 fingerprint chars appended to a derived `key_id`
/// (`KEY_ID_FINGERPRINT_LEN × 5` bits of `sha256(pubkey)` = 50 bits).
pub const KEY_ID_FINGERPRINT_LEN: usize = 10;

const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Derive a collision-free, verifiable `key_id` = `"<label>-<fingerprint>"`.
///
/// `label` is lowercased and reduced to `[a-z0-9-]` (cosmetic). `fingerprint`
/// is the first [`KEY_ID_FINGERPRINT_LEN`] lowercase base32 chars of
/// `sha256(ed25519_pubkey)` — bound to the key, so two entities choosing the
/// same label never collide, and anyone can recompute it from the pubkey.
#[must_use]
pub fn derive_key_id(label: &str, ed25519_pubkey: &[u8]) -> String {
    let digest = Sha256::digest(ed25519_pubkey);
    let fp: String = b32_no_pad_encode(&digest)
        .chars()
        .take(KEY_ID_FINGERPRINT_LEN)
        .collect::<String>()
        .to_ascii_lowercase();
    let label = sanitize_label(label);
    if label.is_empty() {
        format!("id-{fp}")
    } else {
        format!("{label}-{fp}")
    }
}

/// Reduce a label to `[a-z0-9-]`: lowercased per char, ASCII alphanumerics
/// kept, each run of anything else one dash, dashes trimmed. Cosmetic.
#[must_use]
pub fn sanitize_label(label: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for c in label.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

fn b32_no_pad_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_ALPHABET[((buffer >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32_ALPHABET[((buffer << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_id_is_collision_free_and_verifiable() {
        let a = derive_key_id("Eric Moore", &[1u8; 32]);
        let b = derive_key_id("Eric Moore", &[2u8; 32]);
        // Same label, different keys → different ids (collision-free).
        assert_ne!(a, b);
        assert!(a.starts_with("eric-moore-"));
        // Verifiable: recompute the suffix from the pubkey.
        let recomputed = derive_key_id("Eric Moore", &[1u8; 32]);
        assert_eq!(a, recomputed);
        // Fingerprint length.
        assert_eq!(a.rsplit('-').next().unwrap().len(), KEY_ID_FINGERPRINT_LEN);
    }

    #[test]
    fn derive_key_id_sanitizes_label() {
        // Lowercased, reduced to [a-z0-9-]; runs of non-alnum collapse to one
        // dash; dropped non-ASCII letters leave a dash boundary (deterministic).
        let id = derive_key_id("Eric Moore-2", &[3u8; 32]);
        assert!(id.starts_with("eric-moore-2-"), "got {id}");
        assert!(!id.contains("--") && !id.starts_with('-'));
        // Empty/symbol-only label falls back to `id-`.
        assert!(derive_key_id("!!!", &[4u8; 32]).starts_with("id-"));
    }

    /// The known answers (`tests/fixtures/derive_key_id_kat.json`, computed by
    /// an independent reading of the rule) against Persist's copy AND, while
    /// Persist still pins Verify 23.16.0, against Verify's. Once the re-pin
    /// drops Verify's function the second assertion goes; the KAT stays.
    #[test]
    fn known_answers_match_persist_and_verify() {
        let raw = include_str!("../../tests/fixtures/derive_key_id_kat.json");
        let kat: serde_json::Value = serde_json::from_str(raw).unwrap();
        let cases = kat["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 9, "the KAT carries nine answers");
        for c in cases {
            let label = c["label"].as_str().unwrap();
            let pk = hex::decode(c["ed25519_pubkey_hex"].as_str().unwrap()).unwrap();
            let want = c["key_id"].as_str().unwrap();
            assert_eq!(derive_key_id(label, &pk), want, "persist: {label:?}");
            assert_eq!(
                ciris_verify_core::fedcode::derive_key_id(label, &pk),
                want,
                "verify 23.16.0: {label:?}"
            );
        }
    }
}
