//! CIRISPersist#876 — witnesses for `FSD/EPOCH_MINTER.md` §5 (I126–I130):
//! the minter of `(community, epoch)` is NAMED or DERIVED, never inferred
//! from the row's author.
//!
//! **The fixture is the point.** Every pre-v46 witness on this plane has
//! `author == sealer` — a node authoring its own content — which is exactly
//! why the bug shipped. The ladder here is the product shape: a row
//! attested by A's OWNER (a person), sealed by A's NODE, carried to B.

#![cfg(any(feature = "sqlite", feature = "postgres"))]
