//! v21.6.0 (CIRISPersist#519) — **manifest-driven field conformance: the
//! reference exemplar.**
//!
//! The pattern (the point of the whole #519 program crystallized): the SAME
//! vendored table that declares WHO processes each field
//! ([`super::supersets::field_processor_matrix`]) also GENERATES the property
//! tests that owner must pass. Every CIRIS processor — persist / edge / server /
//! agent — pins the byte-identical manifest and, for exactly the fields it is
//! TAGGED to own, verifies the property the table declares. What that buys:
//!
//! - **drift becomes impossible** — no repo can disagree about a field's
//!   meaning; they all generate from the same pinned manifest hash;
//! - **"assigned-but-wrong" dies** — the check verifies the VALUE/behaviour, so
//!   a processor that writes the wrong thing (the `config:* = federation` class)
//!   fails its own conformance;
//! - **"carried-but-unprocessed" dies** — a field TAGGED to a component with no
//!   corresponding check is a completeness gap the build catches
//!   ([`tests::every_behavioural_persist_field_is_conformance_checked`]).
//!
//! This module is **persist's reference implementation** of that pattern, over
//! the fields persist owns a behaviour for. The CROSS-REPO home of the pattern
//! — one shared harness in **CIRISConformance** that drives every REAL wheel
//! (never a mock) against its tagged rows — is filed for adoption; the intent is
//! that CIRISConformance vendors THIS exemplar as the canonical harness and
//! persist re-adopts the vendored form. Until then this is the working
//! reference, and persist's own algebra is additionally unit-fuzzed in
//! [`crate::federation::transform`] / [`crate::federation::freshness`].
//!
//! Scope: only fields with a DECLARED BEHAVIOURAL property — a closed-set
//! processor, a transform, a merge rule — are conformance-checked here (those
//! are the fields where "assigned-but-wrong" is even possible). A field that is
//! merely typed storage (an FK id, a timestamp) needs no behavioural check
//! beyond round-tripping, which the backend suites already cover.

use crate::federation::types::cohort_scope;
