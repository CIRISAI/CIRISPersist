//! v22.0.0 (CIRISPersist#543) — **the bootstrap/Sybil admission matrix**: the
//! cross-backend witnesses for every put-gate that stands between an admitted
//! mesh peer and this node's state.
//!
//! # Why this module exists
//!
//! Canonical servers exist to bootstrap new peers, so admission is deliberately
//! cheap: [`register_federation_key`](super::register) requires a **self-signed
//! hybrid proof-of-possession and nothing else**. That proves key *custody* —
//! not identity, and not authorization. Key material is free, so the threat
//! model must assume **unlimited admitted identities**.
//!
//! What makes that survivable is the layer below: an admitted peer can PUSH
//! rows, but every row must pass persist's put-gates. Edge's consent plane is
//! SEND-only (`apply_envelope_bytes` never receives the peer id — CIRISEdge#426),
//! and the server's owner-gated HTTP admission is bypassed entirely by the mesh
//! receive path. **So persist's put-gates are the entire defence.** A gate that
//! leaks is not defence-in-depth lost; it is the only depth.
//!
//! CIRISPersist#543 audited them and found three leaking. This module holds the
//! witnesses that keep them shut, as a `{gate} × {backend}` matrix — the same
//! shape as [`super::self_at_login::test_support::run_signed_transport_route_matrix`],
//! and for the same reason [`super::operational`]'s conferral fixtures learned
//! the hard way (CIRISPersist#518/#534/#536/#541): a gate proven on one backend
//! is a gate unproven, because the backends have repeatedly disagreed.
//!
//! # The invariants this matrix pins
//!
//! | # | Invariant | Threat it denies |
//! |---|---|---|
//! | B1 | A `capacity:*` claim is never self-attested, on EITHER wire shape (`attestation_type` OR `dimension`) | Sybil self-inflation of its own capacity score (AV-62) |
//! | B2 | Every authority-conferring `identity_type` / role is gated at registration, not self-assertable | A Sybil asserting `witness` / `substrate_persist` / … to gain authority over a third party |
//! | B3 | Third-party `scores` about a subject are bounded by the emitter's standing | ≥3 Sybils fabricating a verdict about an uninvolved subject |
//! | B4 | A row that will fail crypto verification is rejected before it can spend DB walks | Bootstrap amplification: cheap requests doing expensive work |
//! | B5 | A federation-tier `capacity:*` score about S from P needs a live `analyze` consent from S covering P | An admitted stranger publishing a reputation verdict about someone who never authorized it (CIRISConstitution#46) |
//! | B7 | B5's gate is `capacity:*` and NOTHING else: the verify-owned artifact-integrity and adversarial-detector families admit with the subject silent (CC 3.4.5) | An adversary opting out of `rollback_detected:*` by declining `analyze`, and integrity verification stopping at the forger's own consent (CIRISPersist#569, adjudicated) |
//! | B8 | A row does not escape a put-gate by entering at the local tier and being PROMOTED, and `capacity:*` never reaches the local tier on any door | Minting the `capacity:composite` CC 3.4.5 says MUST NOT be emitted — and, for every other family, laundering a row past AV-45/AV-77/moderation through the promote path (CIRISPersist#589 / AV-83) |
//! | B9 | A row reaches a TARGETED cohort plane (`family` / `community`) only when it names no party but its own producer | Publishing a stranger's row — or a verdict about a stranger — into a cohort plane, which is the placement AV-45 refuses at the put door and nothing checked at the promote door (CIRISPersist#592 / AV-84) |
//!
//! Each invariant is stated as ONE sentence on purpose. A gate whose property
//! cannot be stated in one sentence is a gate nobody can review.

/// Shared, backend-agnostic exercise bodies for the bootstrap-admission
/// matrix. Compiled under `test` and under the `test-anchor` feature so
/// downstream conformance runs can drive the same witnesses against their own
/// directory implementation (the CIRISConformance adoption path).
#[cfg(any(test, feature = "test-anchor"))]
#[allow(dead_code)]
pub mod test_support {
    use crate::federation::{Attestation, FederationDirectory, SignedAttestation};

    /// v62.0.0 (E0 fix 3) — a key as the store names it: under the switch its
    /// identity-ref (`fixture_switch::kid`), in a test held in the earlier
    /// form the label itself. What a read keyed by a key id is asked with.
    fn stored_id(seed: &str) -> String {
        if crate::federation::edition2::fixture_switch::emit_edition2() {
            crate::federation::edition2::fixture_switch::kid(seed)
        } else {
            seed.to_owned()
        }
    }

    /// The families CC 3.4.5 dispositioned OUTSIDE the consent gate by name,
    /// as concrete admissible `scores` dimensions.
    ///
    /// Written out rather than filtered out of verify's registry **on
    /// purpose**, and it is the one place in this crate where that is the right
    /// call. These four are the adjudicated cases — a reader of this witness
    /// has to see which families the Constitution ruled on — and pinning them
    /// here keeps every classification-shaped read of
    /// `ciris_verify_core::federation_provenance::dim` inside the single
    /// adjudication test
    /// (`crate::federation::admission::tests::verify_dimension_registry_is_the_only_enumeration`),
    /// which is what a consumer of an upstream registry owes the person who
    /// has to re-pin it.
    ///
    /// The list cannot go stale silently in either direction: the adjudication
    /// test asserts persist gates NOTHING in `dim::ALL` (so a family this list
    /// omits is still covered), and [`exercise_verify_families_are_not_consent_gated`]
    /// re-resolves each name in verify's registry (so a rename lands as a red
    /// test here, not as a probe that quietly stopped probing).
    pub const CC_345_UNGATED_PROBES: &[&str] = &[
        // Adversarial detector, −1-only polarity — abuse-response side.
        "rollback_detected:agent_version:v1",
        // Artifact-integrity verification — a forger never consents.
        "attestation:license_validity",
        "attestation:registry_consensus",
        "cert_validity:probe:v1",
    ];

    // ── B10 (CIRISPersist#598) — THE CONSENT INSTANT BINDING ─────────────
    //
    // | # | Invariant | Threat it denies |
    // |---|---|---|
    // | B10 | A `consent:state:*` row's `asserted_at` / `expires_at` COLUMNS
    //        equal the instants in its own SIGNED envelope, on the substrate's
    //        microsecond resolution and not in the future | Replaying a
    //        subject's still-valid grant with a bumped column to un-revoke
    //        their consent — no forgery, no broken signature |
    //
    // The pre-existing fold coverage was `sqlite.rs` only, single-writer, and
    // assigned `asserted_at` BY HAND — which is precisely the operation the
    // defect permits. Three legs, three backends, one body.

    /// The three consent instants a witness needs, all on the substrate
    /// resolution and all safely in the past: `t1` (grant), `t2` (revoke,
    /// later), `t3` (the replay's bumped column, later still).
    fn replay_instants() -> (
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    ) {
        let now = crate::federation::admission::truncate_to_substrate_resolution(
            crate::host::clock::now(),
        );
        (
            now - chrono::Duration::seconds(300),
            now - chrono::Duration::seconds(120),
            now - chrono::Duration::seconds(10),
        )
    }

    // v62.0.0 (E0 fix 8) — B11 `exercise_row_column_binding` (#643: the
    // typed columns bound to the signed envelope's row MIRROR) is DELETED. An
    // edition-2 row has no mirror: the statement IS the row (CC 2.6.1.1), and
    // a column that is not the statement's projection is refused by
    // `ingest::verify_carried` (`typed_diverges_from_envelope`) on every
    // column at once (earlier-form behaviour, round-3 ruling 4).
}
