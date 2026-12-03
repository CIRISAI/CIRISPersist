//! The three small helpers the halt witnesses share (restored from the
//! deleted `door_invariants::fixture`): a deterministic composite key, its
//! identity reference, and a deterministic CDE map.

use ciris_crypto::composite::CompositeSigningKey;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, thumbprint};

/// A deterministic composite key (Verify's vector seed rule).
pub(crate) fn key(n: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[n; 32], &[n.wrapping_add(100); 32])
}

/// A key's identity reference.
pub(crate) fn iref(k: &CompositeSigningKey) -> String {
    identity_ref(&thumbprint(k.public_key()))
}

/// A deterministic map: entries sorted by their keys' encodings.
pub(crate) fn map(mut m: Vec<(&str, Value)>) -> Value {
    let t = |s: &str| Value::Text(s.into());
    m.sort_by_key(|(k, _)| cde::encode(&t(k)));
    Value::Map(m.into_iter().map(|(k, v)| (t(k), v)).collect())
}
