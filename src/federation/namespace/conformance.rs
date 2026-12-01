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

/// One field's conformance obligation: the field name (matching a
/// [`super::supersets::field_processor_matrix`] row persist owns), a one-line
/// statement of the property the manifest declares, and the check that verifies
/// it. `check` returns `Err(reason)` on violation.
pub struct FieldConformance {
    /// The `field_processor_matrix` field this covers.
    pub field: &'static str,
    /// The property the manifest declares for it (human-readable).
    pub property: &'static str,
    /// The verifier. `Ok(())` on conformance, `Err(reason)` on violation.
    pub check: fn() -> Result<(), String>,
}

/// The closed `cohort_scope` set (the 7 values `is_valid` accepts).
const COHORT_SCOPE_CLOSED_SET: &[&str] = &[
    cohort_scope::SELF,
    cohort_scope::FAMILY,
    cohort_scope::COMMUNITY,
    cohort_scope::AFFILIATIONS,
    cohort_scope::SPECIES,
    cohort_scope::BIOSPHERE,
    cohort_scope::FEDERATION,
];

/// `cohort_scope`'s processors are TOTAL over the closed set AND classify each
/// value as pinned: every declared value parses to a [`cohort_scope::Scope`],
/// and its placement and at-rest tier equal the pinned row. Adding a variant
/// without an arm is a build error at the exhaustive matches; adding a closed-set
/// value without classifying it here fails the length check (#796, I146).
fn check_cohort_scope_processor_is_total() -> Result<(), String> {
    use cohort_scope::{CryptoTier as T, Placement as P, Scope, TargetPlane as R};
    // v47.0.0 (CIRISPersist#796, I146) — a CLASSIFICATION per value, not
    // "did not panic". The previous body only called `crypto_tier` and
    // discarded the result; with a `_ => Plaintext` arm it could not panic
    // for any input, so an unclassified scope passed silently and was stored
    // in plaintext. Each row below is the EXPECTED answer, and the table's
    // length is asserted against the type's.
    const EXPECTED: &[(&str, P, T)] = &[
        (cohort_scope::SELF, P::SelfCollective, T::InvisibleEncrypted),
        (
            cohort_scope::FAMILY,
            P::Targeted(R::Family),
            T::InvisibleEncrypted,
        ),
        (
            cohort_scope::COMMUNITY,
            P::Targeted(R::Room),
            T::CommunityDek,
        ),
        // CC 4.4.3.2.1 / 4.4.3.2.8 — an affiliation is a room (#897).
        (
            cohort_scope::AFFILIATIONS,
            P::Targeted(R::Room),
            T::CommunityDek,
        ),
        (cohort_scope::SPECIES, P::Commons, T::Plaintext),
        (cohort_scope::BIOSPHERE, P::Commons, T::Plaintext),
        (cohort_scope::FEDERATION, P::Commons, T::Plaintext),
    ];
    if EXPECTED.len() != Scope::ALL.len() || COHORT_SCOPE_CLOSED_SET.len() != Scope::ALL.len() {
        return Err(format!(
            "the pinned table has {} rows and the closed set {} values for {} `Scope` variants \
             — a scope was added without being classified here",
            EXPECTED.len(),
            COHORT_SCOPE_CLOSED_SET.len(),
            Scope::ALL.len()
        ));
    }
    for (v, placement, tier) in EXPECTED {
        let Some(s) = Scope::parse(v) else {
            return Err(format!("Scope::parse rejects the closed-set value {v:?}"));
        };
        if s.as_str() != *v {
            return Err(format!("{v:?} does not round-trip through Scope"));
        }
        if s.placement() != *placement {
            return Err(format!(
                "{v:?} is classified {:?}, pinned {placement:?}",
                s.placement()
            ));
        }
        if cohort_scope::crypto_tier(v, None) != *tier {
            return Err(format!(
                "{v:?} resolves to {:?} at rest, pinned {tier:?}",
                cohort_scope::crypto_tier(v, None)
            ));
        }
    }
    for s in Scope::ALL {
        if !COHORT_SCOPE_CLOSED_SET.contains(&s.as_str())
            || !cohort_scope::ALL.contains(&s.as_str())
        {
            return Err(format!(
                "{s:?} is a Scope variant missing from a closed-set list"
            ));
        }
    }
    Ok(())
}

/// `fresh_as_of`'s merge rule (`monotonic_max`) is a join semilattice —
/// commutative, associative, idempotent, an upper bound (the property the
/// [`crate::federation::freshness::merge_floor`] proptest fuzzes; asserted here
/// on a representative set as the harness-level obligation).
fn check_fresh_as_of_merge_is_a_join() -> Result<(), String> {
    use crate::federation::freshness::merge_floor;
    let sample: Vec<chrono::DateTime<chrono::Utc>> = [
        "2020-01-01T00:00:00Z",
        "2026-07-27T00:00:00Z",
        "2099-12-31T23:59:59Z",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect();
    for &a in &sample {
        if merge_floor(a, a) != a {
            return Err("merge_floor is not idempotent".into());
        }
        for &b in &sample {
            if merge_floor(a, b) != merge_floor(b, a) {
                return Err("merge_floor is not commutative".into());
            }
            if merge_floor(a, b) < a || merge_floor(a, b) < b {
                return Err("merge_floor is not an upper bound".into());
            }
            for &c in &sample {
                if merge_floor(merge_floor(a, b), c) != merge_floor(a, merge_floor(b, c)) {
                    return Err("merge_floor is not associative".into());
                }
            }
        }
    }
    Ok(())
}

/// The transform algebra is TOTAL: every opcode in the vendored table returns
/// (never panics) on a representative input — the invariant that lets a
/// transform sit in the admission/serve gate. Covers the transform-carrying
/// placement fields (e.g. the strip that narrows an envelope at promotion).
fn check_transform_algebra_is_total() -> Result<(), String> {
    use crate::federation::transform::{apply, TransformOp, OPCODES};
    // A representative input the opcodes can each touch.
    let input = serde_json::json!({ "s": "abcdef", "n": 42, "nested": { "x": 1 } });
    // One representative op per live opcode; declared-only opcodes are exercised
    // for their typed-refusal (they must still RETURN, never panic).
    let ops = [
        TransformOp::Truncate { n: 3 },
        TransformOp::Prefix { n: 2 },
        TransformOp::Suffix { n: 2 },
        TransformOp::Bucket {
            edges: vec![0.0, 10.0],
        },
        TransformOp::Round { precision: 1 },
        TransformOp::Concat { sep: "-".into() },
        TransformOp::Redact { placeholder: None },
        TransformOp::StripField {
            path: "/nested/x".into(),
        },
        TransformOp::SaltedHash {
            salt_ref: "s1".into(),
        },
        TransformOp::Gte { v: 0.0 },
        TransformOp::Lt { v: 100.0 },
        TransformOp::InRange { lo: 0.0, hi: 100.0 },
        TransformOp::Nullifier {
            epoch: "e".into(),
            scope: "s".into(),
        },
    ];
    for op in &ops {
        // apply must RETURN (Ok or a typed Err) — panicking here fails the test.
        let _ = apply(op, &input);
    }
    if OPCODES.is_empty() {
        return Err("the opcode table is empty — the algebra manifest did not load".into());
    }
    Ok(())
}
