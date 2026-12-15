//! v62.0.0 (PX-fix3) — **the one door by which an `Unsupported` answer may
//! read as "none".**
//!
//! On v62 there are two real backends (sqlite, postgres), which implement
//! every `FederationDirectory` method, and the capsule proxy, which routes the
//! methods a host needs and answers `Unsupported` for the rest. A match arm
//! that turns `Err(Error::Unsupported { .. })` into an empty / `None` /
//! `false` / `Ok` answer is therefore dead on both backends and, through the
//! proxy, the fail-open "an empty result set is not a settled state": a forked
//! group read as unforked, a tombstone read as absent, a roster read as the
//! head's own. Every such arm propagates now (PX-fix3).
//!
//! The exceptions are the sites where "this directory cannot answer" truly
//! IS "none" and cannot change a verdict: each calls [`unsupported_is_none`]
//! with a key listed in [`OPTIONAL_CAPABILITY_SITES`] beside its reason.
//! I2190 (from disk) holds every production `Unsupported` arm to this helper
//! and every key to one call; `P/tools/unsupported_arms.py` is its mirror.

use super::Error;
