//! v62.0.3 — a row as the Kernel's `blind` rule reads it (CC 2.6.1.10).
//!
//! The door states, for each member a family blinds, how the row carries it;
//! the crate decides (`blind::admits`). Persist keeps no rule of its own.
//!
//! - `Clear`: the member is present in its map.
//! - `Blind`: it is absent and its map carries a redacted-keys entry
//!   (`simple(59)`, the digests of its disclosures, SD-CWT). Which digest is
//!   which member cannot be read without the disclosures, and none is needed:
//!   absent-and-redactable admits exactly as absent does.
//! - `Absent`: neither.

use ciris_verify_core::cde::Value;

use super::k5::blind::{BlindRow, Carried};

/// The CDE simple value whose map entry holds a map's redacted-key digests
/// (SD-CWT `redacted_claim_keys`).
const SIMPLE_REDACTED_KEYS: u8 = 59;

/// The CBOR tag of a redacted array element (CC 2.6.1.10).
const TAG_REDACTED_ELEMENT: u64 = 60;

/// One decoded row statement's family and payload, as the door holds them.
pub struct BlindView<'a> {
    family: String,
    payload: &'a Value,
}

impl<'a> BlindView<'a> {
    /// `family_id` is the statement's family header (`membership:.stage`);
    /// the crate reads it as its registry pattern (`membership:{stage}`).
    #[must_use]
    pub fn new(family_id: &str, payload: &'a Value) -> Self {
        Self {
            family: super::audience::registry_pattern(family_id),
            payload,
        }
    }
}

impl BlindRow for BlindView<'_> {
    fn family(&self) -> &str {
        &self.family
    }

    fn carries(&self, member: &str) -> Carried {
        let mut parts: Vec<&str> = member.split('.').collect();
        let Some(leaf) = parts.pop() else {
            return Carried::Absent;
        };
        let mut map = self.payload;
        for p in parts {
            match map.get_text(p) {
                Some(v) if v.as_map().is_some() => map = v,
                _ => return Carried::Absent,
            }
        }
        if let Some(v) = map.get_text(leaf) {
            // CC 2.6.1.10 (Verify 23.14, `blind::carries_clear`): a member that
            // is a non-empty sequence of redacted elements (tag 60, a 32-byte
            // digest each: `mls:leaf_vouch`'s `leaves`) is blind element by
            // element; a sequence holding any clear element is clear.
            let blinded = |e: &Value| {
                matches!(e, Value::Tag(TAG_REDACTED_ELEMENT, d)
                    if d.as_bytes().is_some_and(|b| b.len() == 32))
            };
            return if v
                .as_array()
                .is_some_and(|a| !a.is_empty() && a.iter().all(blinded))
            {
                Carried::Blind
            } else {
                Carried::Clear
            };
        }
        let redacted = map
            .get(&Value::Simple(SIMPLE_REDACTED_KEYS))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        if redacted {
            Carried::Blind
        } else {
            Carried::Absent
        }
    }
}
