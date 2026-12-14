//! Foreign-function interface shells.
//!
//! # Mission alignment (MISSION.md §2 — `ffi/`)
//!
//! Every CIRIS deployment target reaches the same Rust core. The
//! agent's iOS bundled-Python persistence is a debt against M-1
//! because every divergence between iOS and server reasoning is a
//! place the Federated Ratchet can be silently broken — different
//! bug surfaces, different invariants, different PII boundaries.
//! One core; many shells.
//!
//! Phase 1: PyO3 (Phase 1.9 — for the lens FastAPI integration per
//! FSD §3.5).
//! Phase 2: swift-bridge (iOS) + uniffi (Android).
//! Phase 3: optional uniffi unification.

// v62.0.0 (slice A, P9) — the native host's adapters: OS signals → lifecycle
// events, and the off-GIL teardown thread (moved from `engine::teardown`).
// v62.0.0 (slice D) — OS signals: a native host's adapter (`host`).
#[cfg(feature = "host")]
pub mod native_host;
pub mod teardown;

#[cfg(feature = "_pyffi")]
pub mod pyo3;

// v3.8.0 (CIRISPersist#151) — wheel-surface modules wrapping
// CIRISVerify v4.7.0's #50 wheel surfaces. Each module is a thin
// PyO3 wrapper exposed via PyEngine methods (and, where stateful,
// via a PyClass). Per Eric's "if it ain't on the FFI/Python
// interface, it doesn't exist" rule, the substrate exposes every
// verify primitive its own ABI uses so downstream Python consumers
// can call them through `ciris-persist` natively.

#[cfg(feature = "_pyffi")]
pub mod wheel_hybrid_kex;

#[cfg(feature = "_pyffi")]
pub mod wheel_key_grant;

#[cfg(feature = "_pyffi")]
pub mod wheel_skill_import;
