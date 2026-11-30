//! CIRISPersist#848 (`FSD/BLOB_REPLICATION.md` §18) — **the
//! two-node witnesses, I59–I67.**
//!
//! "Two nodes" is two backends, each with its own signer and its own
//! content-KEM keyring, connected only by taking a statement from one and
//! handing it to the other's replicated statement door. No shared
//! directory: every node resolves every signer from its OWN key plane,
//! exactly as a peer would (CEG §0).
//!
//! Generic over the backend so the same drive runs on sqlite and postgres —
//! the `#[cfg(test)]` wrappers at the bottom instantiate two (or three)
//! in-memory sqlite backends, and two (or three) `test_pg::empty_dsn()`
//! databases when the postgres feature and a test cluster are present.
//!
//! v62.0.0 (wave E11) — **edition 2 throughout.** Keys are E0 `key:record`
//! statements named by kid; a community or family is its `group:roster`
//! voices (T1) and a removal its `membership:removal` voices; a key grant is
//! a `key_grant:{axis}` statement (T2) — the production emitters state it
//! since cut B — and it crosses to a peer as that statement, through
//! [`apply_replicated_statement`]; an owner binding is the owner's
//! `delegates_to` statement plus the node's own voice; a signed occurrence
//! is an O1 `identity:occurrence` bind (the identity authors it, the
//! occurrence key gives its own voice). Node/agent-signed rows are dated
//! now-relative (E0 v1.11).

/// The fixture and the exercises: [`Node`], the crossings
/// ([`carry_key_grant`](two_node::carry_key_grant),
/// [`carry_bytes`](two_node::carry_bytes)), and one `exercise_*` per
/// behavioural invariant.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub mod two_node {
    use crate::federation::attestation_apply::ReplicatedAttestationOutcome;
    use crate::federation::edition2::fixture_switch as e2;
    use crate::federation::edition2::ingest::{
        apply_replicated_statement, ReplicatedStatementOutcome, StatementOutcome,
    };
    use crate::federation::edition2::names::RowId;
    use crate::federation::tier_ingest::test_support as ts;
    use crate::federation::types::cohort_scope::{CryptoTier, COMMUNITY, SELF};
    use crate::federation::types::identity_type::USER;
    use crate::federation::{
        BlobBody, BlobError, BlobProvenance, BlobStorage, EncryptionPubkeys, Error,
        FederationDirectory,
    };
    use std::sync::Arc;

    /// One node: a backend, its signer, its derived federation key, and the
    /// content-KEM pubkeys its own keyring holds the private halves for.
    pub struct Node<'a, B> {
        /// The node's substrate.
        pub backend: &'a B,
        /// The node's hybrid signer (the minter / author on this node).
        pub signer: Arc<crate::signing::LocalSigner>,
        /// `signer.federation_id()` (v62.0.0: the identity-ref of the
        /// signer's composite key) — the node's occurrence key everywhere.
        pub key: String,
        /// This node's content-KEM identity: what a peer wraps to when it
        /// wraps to this node's occurrence, and what only this node can open.
        pub kem: EncryptionPubkeys,
    }

    /// v62.0.0 (E11-fix4) — the offset past the bound key's record start at
    /// which [`own_key`] dates the owner binding.
    pub const OWNER_BINDING_RECORD_OFFSET_MS: i64 = 1;

    /// v62.0.0 (E11-fix4) — **the instant an owner binding of `key_seed`'s
    /// key is dated at on `d`**: the key's record as `d` holds it
    /// (`lookup_public_key`, its `valid_from`, at whole ms) plus
    /// [`OWNER_BINDING_RECORD_OFFSET_MS`]. Inside the record by construction,
    /// whenever and however the record was put (a default node window, an
    /// engine's registration instant). Call after [`key_live`].
    ///
    /// # Panics
    /// `d` holds no record for the key.
    pub async fn owner_binding_instant(
        d: &dyn crate::federation::FederationDirectory,
        key_seed: &str,
    ) -> chrono::DateTime<chrono::Utc> {
        let k = e2::kid(&e2::seed_of(key_seed));
        let rec = d
            .lookup_public_key(&k)
            .await
            .unwrap_or_else(|e| panic!("{k}'s record: {e}"))
            .unwrap_or_else(|| panic!("{k} is held before it is owned"));
        let ms = rec.valid_from.timestamp_millis() + OWNER_BINDING_RECORD_OFFSET_MS;
        chrono::TimeZone::timestamp_millis_opt(&chrono::Utc, ms)
            .single()
            .expect("an instant inside the key's record")
    }

    /// v62.0.0 (E11) — POSIX ms of an instant (`e2::ms`).
    pub fn ms(at: chrono::DateTime<chrono::Utc>) -> u64 {
        e2::ms(at)
    }

    /// v62.0.0 (E11) — **statements cross to `to` as a peer delivers them**:
    /// each through the replicated statement door
    /// ([`apply_replicated_statement`]) under the row id its own bytes name.
    /// A statement that waits on another (a bind's author voice before the
    /// occurrence key's own; a voice before its key) is re-offered after the
    /// others, as a replication loop retries a held cursor; the last
    /// refusal of a statement that never lands is returned.
    ///
    /// # Errors
    /// The door's refusal of a statement that never landed.
    pub async fn deliver_statements<D: FederationDirectory + ?Sized>(
        to: &D,
        statements: &[Vec<u8>],
    ) -> Result<Vec<ReplicatedStatementOutcome>, Error> {
        let mut pending: Vec<&Vec<u8>> = statements.iter().collect();
        let mut out = Vec::with_capacity(statements.len());
        loop {
            let landed_before = out.len();
            let mut waiting = Vec::new();
            let mut last_err = None;
            for st in pending {
                let id = RowId::of_statement(st).ok_or_else(|| {
                    Error::InvalidArgument("key_grant_invariants: not a row statement".into())
                })?;
                match Box::pin(apply_replicated_statement(to, st, &id.0)).await {
                    Ok(o) => out.push(o),
                    Err(e) => {
                        waiting.push(st);
                        last_err = Some(e);
                    }
                }
            }
            if waiting.is_empty() {
                return Ok(out);
            }
            if out.len() == landed_before {
                // A pass that landed nothing: what still waits never will.
                return Err(last_err.expect("a waiting statement carries its refusal"));
            }
            pending = waiting;
        }
    }

    /// v62.0.0 (E11) — **the O1 `identity:occurrence` bind statements `dir`
    /// holds for `identity`**, as its signed listing serves them
    /// (`signed_envelope["ceg_statements"]`, every voice): what a peer
    /// pulls to learn the identity's occurrences.
    pub async fn bind_statements_for<D: FederationDirectory + ?Sized>(
        dir: &D,
        identity: &str,
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for occ in dir
            .list_signed_identity_occurrences_for(identity)
            .await
            .expect("the signed occurrence listing")
        {
            if let Some(all) = occ
                .signed_envelope
                .get("ceg_statements")
                .and_then(serde_json::Value::as_array)
            {
                for h in all.iter().filter_map(serde_json::Value::as_str) {
                    out.push(hex::decode(h).expect("a statement is hex"));
                }
            }
        }
        out
    }

    /// The content-KEM pubkeys as an O1 bind's `encryption_pubkeys` member
    /// (`{x25519: bstr32, ml_kem_768: bstr1184}`).
    pub fn encryption_member(
        kem: &EncryptionPubkeys,
    ) -> (&'static str, ciris_verify_core::cde::Value) {
        use base64::Engine as _;
        use ciris_verify_core::cde::{self, Value};
        let b = |s: &str| {
            Value::Bytes(
                base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .expect("a base64 KEM pubkey"),
            )
        };
        let mut m = vec![
            (Value::Text("ml_kem_768".into()), b(&kem.ml_kem_768_base64)),
            (Value::Text("x25519".into()), b(&kem.x25519_base64)),
        ];
        m.sort_by_key(|(k, _)| cde::encode(k));
        ("encryption_pubkeys", Value::Map(m))
    }

    /// v62.0.0 (GC8) — **a HELD key-grant row, as its reason token.** Asserts
    /// the row concludes nothing (no typed row under its id) and carries a
    /// registered `fold::reason`; answers it in the shape [`refusal_reason`]
    /// reads (`KeyGrantRefused { reason }`, or `SignerDoesNotActFor` for the
    /// self-scope leg), the detail marked `HELD`.
    pub async fn held_refusal<B>(to: &B, row_id: &RowId) -> Error
    where
        B: FederationDirectory + Sync + ?Sized,
    {
        use crate::federation::edition2::fold;
        assert!(
            to.get_attestation(&row_id.hex())
                .await
                .expect("read the typed table")
                .is_none(),
            "GC8: a held row concludes nothing: no typed row under {}",
            row_id.hex()
        );
        let held = fold::why_held(to, row_id)
            .await
            .expect("read the held reason")
            .unwrap_or_else(|| panic!("GC8: a Pending row {} has a held reason", row_id.hex()));
        let reason = fold::reason::registry()
            .into_iter()
            .find(|t| *t == held.reason)
            .unwrap_or_else(|| panic!("GC8: an unregistered held reason {:?}", held.reason));
        if reason == fold::reason::SIGNER_NOT_ACTING_FOR {
            return Error::SignerDoesNotActFor {
                attesting_key_id: String::new(),
                identity_key_id: String::new(),
                plane: crate::federation::key_grant::KEY_GRANT_PLANE,
                reason: crate::federation::SignerNotActingReason::NotBound,
            };
        }
        Error::KeyGrantRefused {
            reason,
            detail: format!("HELD (concludes nothing): {}", held.detail),
            attestation_reason: None,
        }
    }

    fn refusal_reason(e: &Error) -> &'static str {
        match e {
            Error::KeyGrantRefused { reason, .. } => reason,
            // v55.0.0 (#989) — the self-axis sealer leg's retryable refusal.
            Error::SignerDoesNotActFor {
                plane: crate::federation::key_grant::KEY_GRANT_PLANE,
                ..
            } => "signer_not_acting_for",
            other => panic!("expected a typed key-grant refusal, got {other:?}"),
        }
    }

    /// v62.0.0 (E11, round 3, fix2) — **a delivered row whose signer is no
    /// member is HELD by the write-scope gate**, the first fold gate that
    /// asks about the signer: `plan_put_attestation` runs
    /// `membership_acceptance::check_attestation_write_scope` (the cohort
    /// gate, at now) BEFORE `admission::check_reserved_prefix_admission`,
    /// which holds the key-grant rule (attestation_admit.rs). The rule's own
    /// verdict is pinned apart with [`rule_reason`].
    fn assert_held_by_write_scope(e: &Error, what: &str) {
        assert_eq!(
            refusal_reason(e),
            crate::federation::edition2::fold::reason::WRITE_SCOPE_REFUSED,
            "{what}: a non-member signer's row is held by the write-scope gate: {e}"
        );
    }

    /// v62.0.0 (E11) — a refusal's token: a malformed-row refusal's reason,
    /// else the error's kind.
    fn token_of(e: &Error) -> &'static str {
        match e {
            Error::MalformedRow { reason, .. } => reason,
            other => other.kind(),
        }
    }
}

#[cfg(test)]
mod tests {
    // ── I59 ──────────────────────────────────────────────────────────────
    /// `KeyGrant` is the sixteenth kind with a policy row exactly as §12
    /// states; the manifest witness holds (`replication_policy_hash_is_pinned`
    /// beside it); the wire table documents it.
    #[test]
    fn i59_key_grant_is_the_sixteenth_kind_with_the_stated_policy_row() {
        use crate::federation::replication_policy::*;
        // v48.0.0 appended the 17th (`CommunityMembershipWidening`, #860),
        // v49.0.0 the 18th (`FamilyMembershipWidening`, #910) and the 19th
        // (`CommunityMembershipListing`, #912); KeyGrant stays at index 15.
        assert_eq!(EnvelopeKind::ALL.len(), 19);
        assert_eq!(
            EnvelopeKind::ALL[16],
            EnvelopeKind::CommunityMembershipWidening,
            "the 17th kind is appended after KeyGrant"
        );
        assert_eq!(
            EnvelopeKind::ALL[17],
            EnvelopeKind::FamilyMembershipWidening,
            "the 18th kind is appended after CommunityMembershipWidening"
        );
        assert_eq!(
            EnvelopeKind::ALL[18],
            EnvelopeKind::CommunityMembershipListing,
            "the 19th kind is appended after FamilyMembershipWidening"
        );
        assert_eq!(
            EnvelopeKind::ALL[15],
            EnvelopeKind::KeyGrant,
            "appended, never inserted"
        );
        assert_eq!(EnvelopeKind::KeyGrant.as_str(), "KeyGrant");
        // v61 (CIRISPersist#991): the framed kind is retired; the rows ride
        // the attestation kind. Its position above does not move.
        assert!(
            crate::federation::replication_policy::RETIRED_FRAMED.contains(&EnvelopeKind::KeyGrant),
            "KeyGrant is a retired framed kind"
        );
        let p = policy_for(EnvelopeKind::KeyGrant);
        assert_eq!(p.signer, SignerSource::RegisteredSigner);
        assert_eq!(p.binding, SignerBinding::SelfOwn);
        assert_eq!(p.pop_on_insert, PopOnInsert::NotApplicable);
        assert_eq!(p.tier, WireTier::FederationOnly);
        assert_eq!(p.projections, &[Projection::KeyGrants]);
        assert_eq!(
            replication_policy_sha256(),
            REPLICATION_POLICY_HASH,
            "the re-pin must be deliberate and recorded"
        );
        assert_eq!(
            REPLICATION_POLICY_HASH,
            "1860451cf166879431dadf433422f6fdb43a911b5c889b0f55ca491262393869"
        );
        let doc = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("WIRE_VOCABULARY_KINDS.md"),
        )
        .expect("WIRE_VOCABULARY_KINDS.md");
        assert!(
            doc.contains("KeyGrant") && doc.contains("key_grant:epoch:v1"),
            "I59: the wire table must document the sixteenth kind and its row types"
        );
    }

    // ── I67 ──────────────────────────────────────────────────────────────
    /// No production path removes a grant within an epoch: the only `DELETE`
    /// on the member-grant table is the epoch destroy, and the only deletes
    /// on the at-rest grant table ride blob deletion (the row goes with the
    /// blob it grants).
    #[test]
    fn i67_no_production_delete_on_the_grant_tables_outside_destroy() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        for (file, table) in [
            (
                "src/store/sqlite.rs",
                "federation_community_dek_member_grants",
            ),
            (
                "src/store/postgres.rs",
                "cirislens.federation_community_dek_member_grants",
            ),
        ] {
            let text = std::fs::read_to_string(root.join(file)).unwrap();
            let prod = production_only(&text);
            let needle = format!("DELETE FROM {table}");
            let sites: Vec<usize> = prod.match_indices(&needle).map(|(i, _)| i).collect();
            assert_eq!(
                sites.len(),
                1,
                "I67: {file} must delete member grants in exactly ONE place (destroy), found {}",
                sites.len()
            );
            let fn_name = enclosing_fn(&prod, sites[0]);
            assert_eq!(
                fn_name, "community_dek_set_key_state",
                "I67: {file}: the one member-grant DELETE must be the destroy path"
            );
        }
        for (file, table) in [
            ("src/store/sqlite.rs", "federation_blob_key_grants"),
            (
                "src/store/postgres.rs",
                "cirislens.federation_blob_key_grants",
            ),
        ] {
            let text = std::fs::read_to_string(root.join(file)).unwrap();
            let prod = production_only(&text);
            let needle = format!("DELETE FROM {table}");
            let fns: std::collections::BTreeSet<String> = prod
                .match_indices(&needle)
                .map(|(i, _)| enclosing_fn(&prod, i))
                .collect();
            // v52.0.0 (#954) — `abandon_stream_floor` evicts an abandoned
            // stream's sealed chunk rows; each grant delete rides the delete
            // of its own blob row in the same transaction (blob deletion).
            let allowed: std::collections::BTreeSet<String> = [
                "delete_blob",
                "community_dek_evict_epoch_objects",
                "abandon_stream_floor",
            ]
            .into_iter()
            .map(String::from)
            .collect();
            assert!(
                fns.is_subset(&allowed),
                "I67: {file}: at-rest grant deletes may ride only blob deletion, found in {fns:?}"
            );
        }
        // And no cascade / door module un-grants through a floor: there is
        // no such floor.
        let blobs = std::fs::read_to_string(root.join("src/federation/blobs.rs")).unwrap();
        assert!(
            !blobs.contains("fn community_dek_remove_member_grant")
                && !blobs.contains("fn remove_at_rest_grant")
                && !blobs.contains("fn community_dek_delete_member_grant"),
            "I67: the trait must offer no un-grant floor"
        );
    }

    /// Strip `#[cfg(test)] mod` regions from a source file.
    /// The body of `fn NAME(` in `text`, up to the next method at the same
    /// indentation (its doc comment included, which is harmless).
    fn method_body<'t>(text: &'t str, name: &str) -> &'t str {
        let start = text
            .find(&format!("fn {name}("))
            .unwrap_or_else(|| panic!("{name} is defined"));
        let rest = &text[start + 1..];
        let end = [
            "\n    pub async fn ",
            "\n    pub fn ",
            "\n    async fn ",
            "\n    fn ",
            "\n}\n",
        ]
        .iter()
        .filter_map(|m| rest.find(m))
        .min()
        .map(|i| start + 1 + i)
        .unwrap_or(text.len());
        &text[start..end]
    }

    /// **I69 (from disk) — every Python write door emits** (PR #850
    /// review: the two specialized doors did not). Each `#[pymethods]` door
    /// calls the one emission helper.
    #[test]
    fn i69_every_python_write_door_emits_the_key_grant_set() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(root.join("src/ffi/pyo3.rs")).unwrap();
        let prod = production_only(&text);
        for door in [
            "put_blob_scoped",
            "put_blob_encrypted_community",
            "put_blob_encrypted_self_family",
            "put_blob_chunk_scoped",
            "seal_stream_scoped",
            // v55.0.0 (#981) — a kept supplied epoch's rows.
            "register_stream_epoch_dek",
        ] {
            assert!(
                method_body(&prod, door).contains("emit_key_grant_axis_async"),
                "I69: PyEngine::{door} must emit the KeyGrant set after its cascade (§14)"
            );
        }
    }

    /// **I72 (from disk) — both adopt doors reconcile pending content sets**
    /// (PR #850, round three): a self/family chunk has its own DEK and its
    /// own set, so the chunk adopt projects exactly as `adopt_sealed_blob`.
    /// v52.0.0 (#957): the chunk door that stores is the batched
    /// `adopt_sealed_chunks`; the single `adopt_sealed_chunk` is a batch of
    /// one and must delegate to it, never store around it.
    #[test]
    fn i72_both_adopt_doors_project_pending_content_grants() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(root.join("src/federation/adopt_cascade.rs")).unwrap();
        let prod = production_only(&text);
        let body = |door: &str| {
            let start = prod.find(&format!("pub async fn {door}<")).unwrap();
            let end = prod[start + 1..]
                .find("\npub ")
                .map(|i| start + 1 + i)
                .unwrap_or(prod.len());
            prod[start..end].to_owned()
        };
        for door in ["adopt_sealed_blob", "adopt_sealed_chunks"] {
            assert!(
                body(door).contains("project_pending_content_grants("),
                "I72: {door} must project the pending content sets once the row names its author"
            );
        }
        let single = body("adopt_sealed_chunk");
        assert!(
            single.contains("adopt_sealed_chunks(") && !single.contains("adopt_sealed_chunk_at("),
            "I72: adopt_sealed_chunk must be a batch of one through adopt_sealed_chunks, never a \
             second path to the floor that could skip the projection"
        );
    }

    /// **I66e (from disk) — every DEK-plane door of the Engine resolves the
    /// sentinel first**, so an `Engine` built by `from_shared*` (which cannot
    /// repair synchronously) is repaired at its first such door. And **I68's
    /// carrier**: both retroactive-ADD doors consume `changed_blobs`.
    #[test]
    fn i66e_every_dek_plane_door_resolves_the_sentinel_first() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(root.join("src/engine.rs")).unwrap();
        let prod = production_only(&text);
        for door in [
            "put_blob_scoped",
            "put_blob_encrypted_community",
            "put_blob_encrypted_self_family",
            "put_blob_chunk_scoped",
            "seal_stream_scoped",
            "read_blob_as",
            "read_blob_range_as",
            "read_stream_chunk_as",
            "read_blob_for_community_viewer",
            "adopt_sealed_blob",
            "adopt_sealed_chunk",
            "apply_replicated_key_grant",
            "emit_key_grant",
            "community_dek_set_key_state",
            "community_dek_set_retain_past_epochs",
            "rekey_community_member_revoke",
        ] {
            assert!(
                method_body(&prod, door).contains("ensure_minter_sentinels_resolved()"),
                "I66e: Engine::{door} must resolve V145's sentinel before touching the DEK plane"
            );
        }
        for door in ["rekey_family_member_add", "rekey_self_occurrence_add"] {
            let body = method_body(&prod, door);
            assert!(
                body.contains("changed_blobs") && body.contains("emit_key_grant("),
                "I68: Engine::{door} must emit each changed blob's content set (§14)"
            );
        }
    }

    fn production_only(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut depth = 0i32;
        let mut in_tests = false;
        for line in text.lines() {
            // v54.1.0 (#1026): `#[cfg(all(test, …))]` is test-only too.
            if !in_tests && crate::test_cfg::is_test_only_cfg(line) {
                in_tests = true;
                depth = 0;
                continue;
            }
            if in_tests {
                depth += line.matches('{').count() as i32;
                depth -= line.matches('}').count() as i32;
                if depth <= 0 && line.contains('}') {
                    in_tests = false;
                }
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    /// The name of the `fn` whose body contains byte offset `at`.
    fn enclosing_fn(text: &str, at: usize) -> String {
        let head = &text[..at];
        let idx = head.rfind("fn ").expect("a fn precedes the site");
        let rest = &head[idx + 3..];
        rest.split(|c: char| c == '(' || c == '<' || c.is_whitespace())
            .next()
            .unwrap_or("")
            .to_owned()
    }

    #[cfg(feature = "sqlite")]
    mod sqlite {
        use super::super::two_node::*;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::tier_ingest::test_support as ts;
        use crate::store::sqlite::SqliteBackend;
        use crate::store::Backend as _;

        async fn fresh() -> SqliteBackend {
            let b = SqliteBackend::open_in_memory().await.unwrap();
            b.run_migrations().await.unwrap();
            b
        }

        #[tokio::test]
        async fn i76_content_only_occurrence_sqlite() {
            let bn = fresh().await;
            let n = node_as(&bn, "i76-n", crate::federation::types::identity_type::NODE).await;
            exercise_i76_content_only_occurrence(&n, "i76-n", "sqlite").await;
        }

        #[tokio::test]
        async fn i60_forged_set_refused_sqlite() {
            let (ba, bb) = (fresh().await, fresh().await);
            let a =
                node_owned_as(&ba, "i60-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i60-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i60-a", "i60-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i60_forged_set_refused(&a, &b, "sqlite").await;
        }

        #[tokio::test]
        async fn i60b_delayed_set_survives_a_later_occurrence_revocation_sqlite() {
            let (ba, bb) = (fresh().await, fresh().await);
            let a =
                node_owned_as(&ba, "i60b-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i60b-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i60b-a", "i60b-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i60b_delayed_set_survives_a_later_occurrence_revocation(&a, &b, "sqlite")
                .await;
        }

        #[tokio::test]
        async fn i77_owned_node_minter_admitted_by_principal_sqlite() {
            let (ba, bb) = (fresh().await, fresh().await);
            let a = node(&ba, "i77-a").await;
            let b = node(&bb, "i77-b").await;
            introduce_as(
                &[&a, &b],
                &["i77-a", "i77-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            Box::pin(exercise_i77_owned_node_minter_admitted_by_principal(
                &a, &b, "sqlite",
            ))
            .await;
        }

        #[tokio::test]
        async fn i71_rotation_keys_on_effective_at_sqlite() {
            let (ba, bb) = (fresh().await, fresh().await);
            let a =
                node_owned_as(&ba, "i71-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i71-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i71-a", "i71-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i71_rotation_keys_on_effective_at(&a, &b, "sqlite").await;
        }

        #[tokio::test]
        async fn i61_end_to_end_sqlite() {
            let (ba, bb) = (fresh().await, fresh().await);
            let a =
                node_owned_as(&ba, "i61-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i61-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i61-a", "i61-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i61_end_to_end(&a, &b, "sqlite").await;
        }

        #[tokio::test]
        async fn i62_union_order_independent_sqlite() {
            let (ba, bb) = (fresh().await, fresh().await);
            let a =
                node_owned_as(&ba, "i62-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i62-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i62-a", "i62-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i62_union_order_independent(&a, &b, "sqlite").await;
        }

        #[tokio::test]
        async fn i63_rotation_on_admitted_removal_sqlite() {
            let (ba, bb) = (fresh().await, fresh().await);
            let a =
                node_owned_as(&ba, "i63-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i63-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i63-a", "i63-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i63_rotation_on_admitted_removal(&a, &b, "sqlite").await;
        }

        #[tokio::test]
        async fn i64_two_minters_same_epoch_sqlite() {
            let (ba, bb, bc) = (fresh().await, fresh().await, fresh().await);
            let a =
                node_owned_as(&ba, "i64-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i64-b", crate::federation::types::identity_type::NODE).await;
            let c =
                node_owned_as(&bc, "i64-c", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b, &c],
                &["i64-a", "i64-b", "i64-c"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i64_two_minters_same_epoch(&a, &b, &c, "sqlite").await;
        }

        #[tokio::test]
        async fn i199_family_member_publishes_and_another_opens_sqlite() {
            let (ba, bb) = (fresh().await, fresh().await);
            let a = node(&ba, "i199-a").await;
            let b = node(&bb, "i199-b").await;
            introduce(&[&a, &b], &["i199-a", "i199-b"]).await;
            exercise_i199_family_member_publishes_and_another_opens(&a, &b, "sqlite").await;
        }

        #[tokio::test]
        async fn i800_the_blob_arrival_race_sqlite() {
            let (ba, bb) = (fresh().await, fresh().await);
            let a = node(&ba, "i800-a").await;
            let a2 = node(&bb, "i800-a2").await;
            introduce(&[&a, &a2], &["i800-a", "i800-a2"]).await;
            exercise_i800_the_blob_arrival_race(&a, &a2, "sqlite").await;
        }

        #[tokio::test]
        async fn i1519_a_self_grant_reaches_the_persons_occurrences_sqlite() {
            let (ba, bb, bc) = (fresh().await, fresh().await, fresh().await);
            let a = node(&ba, "i1519-a").await;
            let b = node(&bb, "i1519-b").await;
            let c = node(&bc, "i1519-c").await;
            introduce(&[&a, &b, &c], &["i1519-a", "i1519-b", "i1519-c"]).await;
            bb.set_node_key_id(b.key.clone());
            bc.set_node_key_id(c.key.clone());
            exercise_i1519_a_self_grant_reaches_the_persons_occurrences(&a, &b, &c, "sqlite").await;
        }

        #[tokio::test]
        async fn i65_content_axis_second_device_sqlite() {
            let (ba, bb) = (fresh().await, fresh().await);
            let a = node(&ba, "i65-a").await;
            let a2 = node(&bb, "i65-a2").await;
            introduce(&[&a, &a2], &["i65-a", "i65-a2"]).await;
            exercise_i65_content_axis_second_device(&a, &a2, "sqlite").await;
        }

        /// **I68 — a retroactive ADD emits each changed blob's content rows**
        /// (PR #850 review). `rekey_self_occurrence_add` writes new per-blob
        /// wraps for a newcomer device; the Engine door emits a row for every
        /// wrap of every blob it changed not yet held as a row, so the newcomer's
        /// remote node receives the key for historical bytes through the
        /// same path a fresh write uses. Idempotent: a second walk changes
        /// nothing and emits nothing.
        #[tokio::test]
        async fn i68_rekey_for_a_newcomer_emits_each_changed_blobs_content_set_sqlite() {
            use crate::federation::attestation_query::test_support::AllAttestations as _;
            use crate::federation::key_grant::{KeyGrantAxis, KeyGrantRow};
            use crate::federation::tier_ingest::test_support as ts;
            use crate::federation::types::cohort_scope::SELF;
            use crate::federation::types::identity_type::USER;
            use crate::federation::{BlobStorage, EncryptionPubkeys, FederationDirectory};
            let run = uuid::Uuid::new_v4().simple().to_string();
            let alias = format!("i68-node-{run}");
            let engine =
                crate::Engine::with_signer_pre_genesis(ts::local_signer(&alias), "sqlite::memory:")
                    .await
                    .unwrap();
            engine
                .register_self_federation_key(USER, None, None)
                .await
                .unwrap();
            let sq = engine.sqlite_backend().unwrap().clone();
            let me = engine.local_derived_key_id().await.unwrap();
            let kem =
                |id: crate::federation::identity_aggregate::ContentKemIdentity| EncryptionPubkeys {
                    x25519_base64: id.x25519_pubkey_b64,
                    ml_kem_768_base64: id.ml_kem_768_pubkey_b64,
                };
            let owner = e2::kid(&format!("i68-owner-{run}"));
            ts::register_hybrid_key_as(sq.as_ref(), &owner, &owner, USER).await;
            let occurrence =
                |occ: &str, pk: EncryptionPubkeys| crate::federation::types::IdentityOccurrence {
                    identity_key_id: owner.clone(),
                    occurrence_key_id: occ.to_owned(),
                    device_class: crate::federation::types::device_class::LAPTOP.into(),
                    hardware_attestation: None,
                    asserted_at: chrono::Utc::now(),
                    valid_until: None,
                    encryption_pubkeys: Some(pk),
                    transport_binding: None,
                    persist_row_hash: String::new(),
                };
            sq.test_seam_put_identity_occurrence(occurrence(
                &me,
                kem(sq.load_or_init_content_kem_identity().await.unwrap()),
            ))
            .await
            .unwrap();
            let r = engine
                .put_blob_encrypted_self_family(SELF, &owner, b"photo", None)
                .await
                .expect("I68: the owner's first device seals");
            let sha = r.at_rest_sha256;
            // v55.0.0 (#989) — the content-axis ROWS this node signed for the
            // blob, one per recipient.
            let rows_for = |sq: std::sync::Arc<SqliteBackend>, me: String| async move {
                let mut out: Vec<KeyGrantRow> = Vec::new();
                for row in sq.all_attestations_by(&me).await.unwrap() {
                    if !crate::federation::key_grant::is_key_grant_row(&row) {
                        continue;
                    }
                    let r = KeyGrantRow::from_attestation(&row).unwrap();
                    if matches!(&r.axis, KeyGrantAxis::Content { at_rest_sha256, .. } if *at_rest_sha256 == hex::encode(sha))
                    {
                        out.push(r);
                    }
                }
                out
            };
            let before = rows_for(sq.clone(), me.clone()).await;
            assert_eq!(
                before
                    .iter()
                    .map(|r| r.recipient().to_owned())
                    .collect::<Vec<_>>(),
                vec![me.clone()],
                "I68: the write emitted one row, to the first device"
            );
            // A NEW device of the owner, with its own content-KEM identity.
            let other = fresh().await;
            let dev2 = e2::kid(&format!("i68-dev2-{run}"));
            ts::register_hybrid_key_as(sq.as_ref(), &dev2, &dev2, USER).await;
            sq.test_seam_put_identity_occurrence(occurrence(
                &dev2,
                kem(other.load_or_init_content_kem_identity().await.unwrap()),
            ))
            .await
            .unwrap();
            let rk = engine
                .rekey_self_occurrence_add(&owner, std::slice::from_ref(&dev2))
                .await
                .expect("I68: the retroactive add");
            assert_eq!(
                rk.changed_blobs,
                vec![sha],
                "I68: the walk names the blob it changed"
            );
            assert!(sq.get_at_rest_grant(&sha, &dev2).await.unwrap().is_some());
            let after = rows_for(sq.clone(), me.clone()).await;
            let mut recipients: Vec<String> =
                after.iter().map(|r| r.recipient().to_owned()).collect();
            recipients.sort();
            let mut want = vec![me.clone(), dev2.clone()];
            want.sort();
            assert_eq!(
                recipients, want,
                "I68: the rekey emitted the new device's row, and the first device's row was not \
                 emitted twice (a wrap already held as a row is skipped)"
            );
            // Idempotent: nothing changed, nothing emitted.
            let rk2 = engine
                .rekey_self_occurrence_add(&owner, std::slice::from_ref(&dev2))
                .await
                .unwrap();
            assert!(rk2.changed_blobs.is_empty(), "I68: {rk2:?}");
            assert_eq!(rows_for(sq.clone(), me.clone()).await.len(), 2);
        }

        /// v62.0.0 (E11) — **the key plane crossing**: every `key:record`
        /// statement `from` serves an anonymous reader
        /// ([`statements_served_to`](crate::federation::edition2::serve::statements_served_to)),
        /// delivered through `to`'s replicated statement door. Returns how
        /// many were new on `to`.
        async fn deliver_keys(from: &SqliteBackend, to: &SqliteBackend) -> usize {
            use crate::federation::edition2::emit::{family_of_statement, KEY_RECORD_FAMILY};
            use crate::federation::edition2::ingest::ReplicatedStatementOutcome;
            let page =
                crate::federation::edition2::serve::statements_served_to(from, None, 1_000, None)
                    .await
                    .unwrap();
            let keys: Vec<Vec<u8>> = page
                .statements
                .into_iter()
                .map(|s| s.bytes)
                .filter(|b| family_of_statement(b).is_some_and(|(f, _)| f == KEY_RECORD_FAMILY))
                .collect();
            deliver_statements(to, &keys)
                .await
                .unwrap_or_else(|e| panic!("the far node admits the key records: {e}"))
                .iter()
                .filter(|o| matches!(o, ReplicatedStatementOutcome::Admitted(_)))
                .count()
        }

        /// v62.0.0 (E11) — **the key-grant crossing through the plane**:
        /// every key-grant row `from` serves on its cursor that its serve gate
        /// (`may_receive`, on `from`'s own directory) sends to `to_key`, each
        /// as its statement through `to`'s replicated statement door. Returns
        /// how many crossed.
        async fn deliver_key_grants(
            from: &SqliteBackend,
            to: &SqliteBackend,
            to_key: &str,
        ) -> usize {
            use crate::federation::FederationDirectory;
            let mut n = 0;
            for served in from.list_attestations_since(None, 1_000).await.unwrap() {
                let row = served.attestation;
                if !crate::federation::key_grant::is_key_grant_row(&row)
                    || !crate::federation::replication_audience::may_receive(from, to_key, &row)
                        .await
                        .unwrap()
                        .allowed()
                    || to
                        .get_attestation(&row.attestation_id)
                        .await
                        .unwrap()
                        .is_some()
                {
                    continue;
                }
                let signer = row.attesting_key_id.clone();
                admit_replicated(
                    to,
                    crate::federation::key_grant::SignedKeyGrantRow { attestation: row },
                )
                .await
                .unwrap_or_else(|e| {
                    panic!("the far node admits the key-grant row by {signer}: {e}")
                });
                n += 1;
            }
            n
        }

        /// **I75 (#851 §20.4) — THE END TO END, DELIVERED.** Two Engines. Every
        /// row crosses only through a since-read and the gated door on the
        /// other side: keys through the key plane, occurrences through the
        /// signed occurrence listing, the key-grant row through the cursor and
        /// the sender's serve gate. Nothing is copied by hand — the plane I61
        /// could not run.
        ///
        /// v62.0.0 (E11) — every crossing is a statement through the
        /// replicated statement door. Each node publishes its own occurrence
        /// through `Engine::publish_self_occurrence` (P8): the node states its
        /// own voice and the identity, its pen handed in, authors the O1
        /// `identity:occurrence` bind. The nodes are USER-typed device keys (a
        /// node key is never a person's occurrence) and no owner binding is
        /// needed: the identity's own voice is the authority.
        #[tokio::test]
        async fn i75_end_to_end_delivered_by_the_planes_sqlite() {
            use crate::federation::types::cohort_scope::{CryptoTier, COMMUNITY};
            use crate::federation::types::device_class::SERVER;
            use crate::federation::types::identity_type::USER;
            use crate::federation::{
                AdoptDisposition, BlobBody, BlobProvenance, BlobStorage, FederationDirectory,
            };
            let run = uuid::Uuid::new_v4().simple().to_string();
            let (alias_a, alias_b) = (format!("i75-a-{run}"), format!("i75-b-{run}"));
            let engine_a = crate::Engine::with_signer_pre_genesis(
                ts::local_signer(&alias_a),
                "sqlite::memory:",
            )
            .await
            .unwrap();
            let engine_b = crate::Engine::with_signer_pre_genesis(
                ts::local_signer(&alias_b),
                "sqlite::memory:",
            )
            .await
            .unwrap();
            for e in [&engine_a, &engine_b] {
                e.register_self_federation_key(USER, None, None)
                    .await
                    .unwrap();
            }
            let (sa, sb) = (
                engine_a.sqlite_backend().unwrap().clone(),
                engine_b.sqlite_backend().unwrap().clone(),
            );
            let (a_key, b_key) = (
                engine_a.local_derived_key_id().await.unwrap(),
                engine_b.local_derived_key_id().await.unwrap(),
            );
            // The fixtures sign as the engines' own composites.
            assert_eq!(
                e2::kid(&alias_a),
                a_key,
                "I75: the engine signs as kid(alias)"
            );
            assert_eq!(
                e2::kid(&alias_b),
                b_key,
                "I75: the engine signs as kid(alias)"
            );
            // ── identities and the community, each born on ONE node ───
            let (alice, bob, comm) = (
                e2::kid(&format!("i75-alice-{run}")),
                e2::kid(&format!("i75-bob-{run}")),
                e2::kid(&format!("i75-comm-{run}")),
            );
            ts::register_identity_key(sa.as_ref(), &alice, USER).await;
            ts::register_identity_key(sb.as_ref(), &bob, USER).await;
            ts::register_identity_key(sa.as_ref(), &comm, USER).await;
            // Keys cross (both ways) so each side can verify the other's rows.
            assert!(deliver_keys(&sa, &sb).await >= 3, "I75: A's keys reach B");
            assert!(deliver_keys(&sb, &sa).await >= 2, "I75: B's keys reach A");
            let a_on_b = FederationDirectory::lookup_public_key(sb.as_ref(), &a_key)
                .await
                .unwrap()
                .expect("A's key on B");
            assert!(
                a_on_b.pubkey_ml_dsa_65_base64.is_some(),
                "I75: A's key record on B carries the ML-DSA-65 pubkey (composite rows verify)"
            );
            // The community (roster plane: the same version, both sides).
            let roster = community_roster_voices(&comm, "Delivered Co-op", &[&alice, &bob]);
            for s in [&sa, &sb] {
                e2::put_voices(s.as_ref(), &roster)
                    .await
                    .unwrap_or_else(|e| panic!("I75: the community: {e}"));
            }
            // ── each node publishes its OWN occurrence (§20.3) ────────
            // v62.0.0 (P8) — the node states its own voice; the identity (its
            // pen in hand) authors the O1 bind.
            for (engine, ident) in [(&engine_a, &alice), (&engine_b, &bob)] {
                let pen = ts::local_signer(&e2::seed_of(ident));
                let out = engine
                    .publish_self_occurrence(ident, SERVER, None, Some(pen.as_ref()))
                    .await
                    .unwrap_or_else(|e| {
                        panic!("I75: the node publishes its occurrence under {ident}: {e}")
                    });
                assert!(out.landed, "I75: {ident}'s bind of its node landed");
            }
            // Occurrences cross through the signed listing and the gated door.
            deliver_statements(sb.as_ref(), &bind_statements_for(sa.as_ref(), &alice).await)
                .await
                .unwrap_or_else(|e| panic!("I75: A's occurrence reaches B: {e}"));
            deliver_statements(sa.as_ref(), &bind_statements_for(sb.as_ref(), &bob).await)
                .await
                .unwrap_or_else(|e| panic!("I75: B's occurrence reaches A: {e}"));
            assert_eq!(
                sb.lookup_identity_for_occurrence(&a_key)
                    .await
                    .unwrap()
                    .map(|o| o.identity_key_id),
                Some(alice.clone()),
                "I75: A's occurrence reaches B"
            );
            assert_eq!(
                sa.lookup_identity_for_occurrence(&b_key)
                    .await
                    .unwrap()
                    .map(|o| o.identity_key_id),
                Some(bob.clone()),
                "I75: B's occurrence reaches A"
            );
            // ── A seals; B's node is IN the set ───────────────────────
            let r = engine_a
                .put_blob_scoped(COMMUNITY, Some(&comm), b"delivered minutes", None, None)
                .await
                .expect("A seals through the door");
            assert!(
                r.granted.contains(&b_key),
                "I75: the far member's node is in A's fan-out: {:?}",
                r.granted
            );
            assert!(r.key_grant_emission.is_some());
            let sha = r.at_rest_sha256;
            // B's row crosses through the cursor and the serve gate.
            assert!(
                deliver_key_grants(&sa, &sb, &b_key).await >= 1,
                "I75: the row reaches B"
            );
            assert!(
                sb.community_dek_has_member_grant(&comm, &a_key, r.epoch.unwrap_or(0), &b_key)
                    .await
                    .unwrap(),
                "I75: B's own wrap is projected on B"
            );
            // The bytes cross (CIRISEdge#601's hook is the fetch; here the adopt).
            let Some(BlobBody::Inline(bytes)) = sa.get_blob(&sha).await.unwrap() else {
                panic!("inline")
            };
            engine_b
                .adopt_sealed_blob(
                    &bytes,
                    BlobProvenance {
                        author_key_id: a_key.clone(),
                        cohort_scope: COMMUNITY.into(),
                        community_key_id: Some(comm.clone()),
                        epoch: r.epoch,
                        tier: CryptoTier::CommunityDek,
                        minter_key_id: None,
                    },
                    None,
                    AdoptDisposition::LocalOnly,
                )
                .await
                .expect("B adopts");
            assert_eq!(
                engine_b
                    .read_blob_as(&sha, &b_key, None)
                    .await
                    .expect("I75: B's member opens — the mesh's red leg"),
                b"delivered minutes"
            );
        }

        /// **I82 (PR #852 round five) — `publish_self_occurrence` publishes
        /// only THIS node's key.** An Engine over a shared backend whose
        /// composed signer is one identity and whose LocalSigner is another
        /// (`from_shared_with_local`) is refused: the occurrence would name a
        /// key that is not the node.
        #[tokio::test]
        async fn i82_publish_self_occurrence_refuses_a_foreign_local_signer_sqlite() {
            use crate::federation::tier_ingest::test_support as ts;
            use std::sync::Arc;
            let backend = Arc::new(fresh().await);
            let node_local = ts::local_signer("i82-node");
            let foreign_local = ts::local_signer("i82-foreign");
            let signer: Arc<dyn ciris_keyring::HardwareSigner> = Arc::new(
                crate::signing::LocalSignerHardwareAdapter::new(node_local.clone()),
            );
            let engine = crate::Engine::try_from_shared_with_local(
                crate::engine::BackendDispatch::Sqlite(backend.clone()),
                signer,
                Some(foreign_local),
            )
            .expect("a shared engine view: no node_key_conflict");
            // v62.0.0 (P8) — the fourth argument is the author's pen (none).
            let err = match engine
                .publish_self_occurrence(
                    "i82-owner",
                    crate::federation::types::device_class::SERVER,
                    None,
                    None,
                )
                .await
            {
                Ok(_) => panic!("I82: a LocalSigner that is not the node's identity is refused"),
                Err(e) => e,
            };
            assert!(
                err.to_string().contains("not this node's identity"),
                "I82: the refusal names the mismatch: {err}"
            );
        }

        /// **I91 (§21.2, #855) — `valid_until` is one more bound member.**
        /// v62.0.0 (E11): through P8's producer ([`exercise_i91_a_bind_carries_valid_until`]).
        #[tokio::test]
        async fn i91_a_bind_carries_valid_until_sqlite() {
            let bn = fresh().await;
            let n = node(&bn, "i91-n").await;
            exercise_i91_a_bind_carries_valid_until(&n, "sqlite").await;
        }

        /// **I92 (§21.3, #856) — the device occurrence's producer is
        /// `self_at_login`, and what it produces crosses the plane.** With
        /// the identity's signer, each pubkey-bearing occurrence is admitted
        /// through the GATED door: the stored row is signed-put, the plane
        /// advertises it, and a second node admits it through the same gate.
        /// Without the signer the rows are trusted-local and the plane does
        /// not list them — today's behaviour, unchanged.
        #[tokio::test]
        async fn i92_self_at_login_publishes_device_occurrences_through_the_gated_door_sqlite() {
            use crate::engine::{SelfAtLoginInput, SelfAtLoginOccurrence};
            use crate::federation::tier_ingest::test_support as ts;
            use crate::federation::types::identity_type::{AGENT, USER};
            use crate::federation::FederationDirectory;
            let run = uuid::Uuid::new_v4().simple().to_string();
            // v62.0.0 (P8) — the bind carries `hardware_attestation` as bytes,
            // so the producer takes it base64 (STANDARD) and the far row reads it
            // back the same way.
            let hw_attest = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                b"hw-attest-i92",
            );
            let (alias_a, alias_b) = (format!("i92-a-{run}"), format!("i92-b-{run}"));
            let engine_a = crate::Engine::with_signer_pre_genesis(
                ts::local_signer(&alias_a),
                "sqlite::memory:",
            )
            .await
            .unwrap();
            let engine_b = crate::Engine::with_signer_pre_genesis(
                ts::local_signer(&alias_b),
                "sqlite::memory:",
            )
            .await
            .unwrap();
            for e in [&engine_a, &engine_b] {
                e.register_self_federation_key(
                    crate::federation::types::identity_type::NODE,
                    None,
                    None,
                )
                .await
                .unwrap();
            }
            let (sa, sb) = (
                engine_a.sqlite_backend().unwrap().clone(),
                engine_b.sqlite_backend().unwrap().clone(),
            );
            // The identity: registered on BOTH nodes under its DERIVED id with
            // the label's real pubkeys, because the far node verifies the
            // identity's signature over the occurrence.
            let identity_label = format!("i92-alice-{run}");
            let identity_signer = ts::local_signer(&identity_label);
            let identity = identity_signer.federation_id().await;
            for s in [&sa, &sb] {
                ts::register_hybrid_key_as(s.as_ref(), &identity, &identity_label, USER).await;
            }
            // The device keys, on both nodes (the occurrence names them).
            let (app_key, agent_key) = (
                e2::kid(&format!("i92-app-{run}")),
                e2::kid(&format!("i92-agent-{run}")),
            );
            for s in [&sa, &sb] {
                ts::register_hybrid_key_as(s.as_ref(), &app_key, &app_key, USER).await;
                ts::register_hybrid_key_as(s.as_ref(), &agent_key, &agent_key, AGENT).await;
            }
            let mk_keys = || {
                use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
                let (_xp, x_pub, _mp, ml_pub) =
                    crate::federation::identity_aggregate::mint_content_kem_keypair().unwrap();
                crate::federation::EncryptionPubkeys {
                    x25519_base64: B64.encode(x_pub),
                    ml_kem_768_base64: B64.encode(ml_pub),
                }
            };
            let input = |signer: Option<std::sync::Arc<crate::signing::LocalSigner>>| {
                SelfAtLoginInput {
                    identity_key_id: identity.clone(),
                    identity_signer: signer,
                    app: SelfAtLoginOccurrence {
                        occurrence_key_id: app_key.clone(),
                        device_class: crate::federation::types::device_class::PHONE.to_owned(),
                        // The producer's Some(..) path: a bound member the
                        // node's own occurrence never exercises.
                        hardware_attestation: Some(hw_attest.clone()),
                        encryption_pubkeys: Some(mk_keys()),
                        transport_destinations: vec![],
                        // v62.0.0 (P8 §3) — the identity it binds under (None: the
                        // login identity for the app, the agent key itself for the
                        // agent), its own pen, and no transport members.
                        identity_key_id: None,
                        occurrence_signer: Some(ts::local_signer(&e2::seed_of(&app_key))),
                        transport: None,
                    },
                    agent: SelfAtLoginOccurrence {
                        occurrence_key_id: agent_key.clone(),
                        device_class: crate::federation::types::device_class::AGENT.to_owned(),
                        hardware_attestation: None,
                        encryption_pubkeys: Some(mk_keys()),
                        transport_destinations: vec![],
                        // v62.0.0 (P8 §3) — the identity it binds under (None: the
                        // login identity for the app, the agent key itself for the
                        // agent), its own pen, and no transport members.
                        identity_key_id: None,
                        occurrence_signer: Some(ts::local_signer(&e2::seed_of(&agent_key))),
                        transport: None,
                    },
                    bilateral_pair_id: uuid::Uuid::new_v4().to_string(),
                    delegation_scope: None,
                }
            };

            // ── leg 1: with the signer, the rows are ON THE PLANE ─────────
            let outcome = engine_a
                .self_at_login(input(Some(identity_signer.clone())))
                .await
                .expect("I92: self_at_login with the identity's signer");
            // v62.0.0 (E11, O1) — the person's DEVICE (the app) is an
            // `identity:occurrence` bind the identity authors; an AGENT key is
            // never a person's occurrence (`occurrence_mixes_person_and_machine`:
            // an agent's occurrence binds the agent's own identity), so it is
            // not on the person's plane. DEPENDS ON P8's edition-2
            // `self_at_login` (its producer and its outcome's agent leg).
            assert!(
                outcome.occurrences_published.contains(&app_key),
                "I92: the pubkey-bearing app occurrence was published: {outcome:?}"
            );
            let on_plane: Vec<String> =
                FederationDirectory::list_signed_identity_occurrences_for(sa.as_ref(), &identity)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|s| s.identity_occurrence.occurrence_key_id)
                    .collect();
            assert!(
                on_plane.contains(&app_key),
                "I92: the plane advertises the device occurrence: {on_plane:?}"
            );
            assert!(
                !on_plane.contains(&agent_key),
                "I92: an agent key is no person's occurrence: {on_plane:?}"
            );
            assert!(
                FederationDirectory::list_identity_occurrences_for(sa.as_ref(), &agent_key)
                    .await
                    .unwrap()
                    .iter()
                    .any(|o| o.occurrence_key_id == agent_key),
                "I92: the agent's occurrence binds the agent's own identity (P8 §3)"
            );
            // The far node admits the bind through the SAME door — the
            // identity's statement verifies against the identity's key and the
            // device's own voice against the device's, no lift needed.
            deliver_statements(
                sb.as_ref(),
                &bind_statements_for(sa.as_ref(), &identity).await,
            )
            .await
            .unwrap_or_else(|e| panic!("I92: B admits the bind through the door: {e}"));
            let far: Vec<String> =
                FederationDirectory::list_identity_occurrences_for(sb.as_ref(), &identity)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|o| o.occurrence_key_id)
                    .collect();
            assert!(far.contains(&app_key), "I92: on B: {far:?}");
            // The hardware attestation crossed as a BOUND member: the far row
            // carries what the producer stated in the bind's payload.
            let far_app =
                FederationDirectory::list_identity_occurrences_for(sb.as_ref(), &identity)
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|o| o.occurrence_key_id == app_key)
                    .expect("I92: the app row on B");
            assert_eq!(
                far_app.hardware_attestation.as_deref(),
                Some(hw_attest.as_str()),
                "I92: hardware_attestation is bound into the envelope and crosses intact"
            );

            // ── leg 2: WITHOUT the signer, trusted-local, not on the plane ──
            let engine_c = crate::Engine::with_signer_pre_genesis(
                ts::local_signer(&format!("i92-c-{run}")),
                "sqlite::memory:",
            )
            .await
            .unwrap();
            engine_c
                .register_self_federation_key(
                    crate::federation::types::identity_type::NODE,
                    None,
                    None,
                )
                .await
                .unwrap();
            let sc = engine_c.sqlite_backend().unwrap().clone();
            ts::register_hybrid_key_as(sc.as_ref(), &identity, &identity_label, USER).await;
            ts::register_hybrid_key_as(sc.as_ref(), &app_key, &app_key, USER).await;
            ts::register_hybrid_key_as(sc.as_ref(), &agent_key, &agent_key, AGENT).await;
            let outcome_c = engine_c
                .self_at_login(input(None))
                .await
                .expect("I92: self_at_login without the identity's signer still completes");
            // v62.0.0 (WD-fix9; the lead's ruling) — no unsigned occurrence
            // is written. WD-fix9b (the Constitution's ruling of 2026-11-22,
            // CC 3.3.6: "an UNOWNED agent has no occurrence") — the AGENT is
            // unowned here (no owner pen, no binding held), so NOTHING is
            // stated for it: it is pending with no draft. The APP's bind
            // needs the login identity's voice: its own voice is kept and the
            // identity's is DRAFTED.
            assert!(
                outcome_c.occurrences_published.is_empty(),
                "I92: nothing concludes without the identity's pen: {outcome_c:?}"
            );
            let mut pending = outcome_c.occurrences_pending.clone();
            pending.sort();
            let mut expected = vec![app_key.clone(), agent_key.clone()];
            expected.sort();
            assert_eq!(
                pending, expected,
                "I92: the app waits for the identity's voice, the unowned agent for an owner: \
                 {outcome_c:?}"
            );
            assert!(
                outcome_c.bind_drafts.iter().any(|(k, _)| k == &app_key),
                "I92: the identity's part of the app's bind is returned as a draft: {outcome_c:?}"
            );
            assert!(
                !outcome_c.bind_drafts.iter().any(|(k, _)| k == &agent_key),
                "I92: the unowned agent's bind is not drafted (there is no author): {outcome_c:?}"
            );
            // First login leaves NO unsigned occurrence row: nothing under the
            // login identity until the identity's voice lands.
            assert!(
                FederationDirectory::list_identity_occurrences_for(sc.as_ref(), &identity)
                    .await
                    .unwrap()
                    .is_empty(),
                "I92: no unsigned occurrence row under the identity"
            );
            // And none for the unowned agent: no row, signed or not.
            assert!(
                FederationDirectory::list_identity_occurrences_for(sc.as_ref(), &agent_key)
                    .await
                    .unwrap()
                    .is_empty()
                    && FederationDirectory::list_signed_identity_occurrences_for(
                        sc.as_ref(),
                        &agent_key
                    )
                    .await
                    .unwrap()
                    .is_empty(),
                "I92: an unowned agent has no occurrence"
            );
        }

        /// **I92 (b) — an occurrence with no `encryption_pubkeys` has no
        /// replicable form.** It is written trusted-local even when the signer
        /// is present, login does NOT fail for it, and the outcome names it.
        #[tokio::test]
        async fn i92b_a_pubkey_less_occurrence_stays_local_and_is_named_sqlite() {
            use crate::engine::{SelfAtLoginInput, SelfAtLoginOccurrence};
            use crate::federation::tier_ingest::test_support as ts;
            use crate::federation::types::identity_type::{AGENT, USER};
            use crate::federation::FederationDirectory;
            let run = uuid::Uuid::new_v4().simple().to_string();
            let alias = format!("i92b-{run}");
            let engine =
                crate::Engine::with_signer_pre_genesis(ts::local_signer(&alias), "sqlite::memory:")
                    .await
                    .unwrap();
            engine
                .register_self_federation_key(
                    crate::federation::types::identity_type::NODE,
                    None,
                    None,
                )
                .await
                .unwrap();
            let s = engine.sqlite_backend().unwrap().clone();
            let identity_label = format!("i92b-alice-{run}");
            let identity_signer = ts::local_signer(&identity_label);
            let identity = identity_signer.federation_id().await;
            ts::register_hybrid_key_as(s.as_ref(), &identity, &identity_label, USER).await;
            let (app_key, agent_key) = (
                e2::kid(&format!("i92b-app-{run}")),
                e2::kid(&format!("i92b-agent-{run}")),
            );
            ts::register_hybrid_key_as(s.as_ref(), &app_key, &app_key, USER).await;
            ts::register_hybrid_key_as(s.as_ref(), &agent_key, &agent_key, AGENT).await;
            let keys = {
                use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
                let (_xp, x_pub, _mp, ml_pub) =
                    crate::federation::identity_aggregate::mint_content_kem_keypair().unwrap();
                crate::federation::EncryptionPubkeys {
                    x25519_base64: B64.encode(x_pub),
                    ml_kem_768_base64: B64.encode(ml_pub),
                }
            };
            let outcome = engine
                .self_at_login(SelfAtLoginInput {
                    identity_key_id: identity.clone(),
                    identity_signer: Some(identity_signer),
                    app: SelfAtLoginOccurrence {
                        occurrence_key_id: app_key.clone(),
                        device_class: crate::federation::types::device_class::PHONE.to_owned(),
                        hardware_attestation: None,
                        encryption_pubkeys: Some(keys),
                        transport_destinations: vec![],
                        // v62.0.0 (P8 §3) — the identity it binds under (None: the
                        // login identity for the app, the agent key itself for the
                        // agent), its own pen, and no transport members.
                        identity_key_id: None,
                        occurrence_signer: Some(ts::local_signer(&e2::seed_of(&app_key))),
                        transport: None,
                    },
                    agent: SelfAtLoginOccurrence {
                        occurrence_key_id: agent_key.clone(),
                        device_class: crate::federation::types::device_class::AGENT.to_owned(),
                        hardware_attestation: None,
                        encryption_pubkeys: None, // ← no replicable form
                        transport_destinations: vec![],
                        // v62.0.0 (P8 §3) — the identity it binds under (None: the
                        // login identity for the app, the agent key itself for the
                        // agent), its own pen, and no transport members.
                        identity_key_id: None,
                        occurrence_signer: None,
                        transport: None,
                    },
                    bilateral_pair_id: uuid::Uuid::new_v4().to_string(),
                    delegation_scope: None,
                })
                .await
                .expect("I92 (b): login does not fail for a row that cannot replicate");
            assert_eq!(
                outcome.occurrences_published,
                vec![app_key.clone()],
                "{outcome:?}"
            );
            // v62.0.0 (WD-fix9) — the agent's bind did not land (no pen of its
            // own here): pending, drafted, and nothing unsigned written.
            assert_eq!(
                outcome.occurrences_pending,
                vec![agent_key.clone()],
                "{outcome:?}"
            );
            let plane: Vec<String> =
                FederationDirectory::list_signed_identity_occurrences_for(s.as_ref(), &identity)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|x| x.identity_occurrence.occurrence_key_id)
                    .collect();
            assert!(plane.contains(&app_key), "I92 (b): the app is on the plane");
            assert!(
                !plane.contains(&agent_key),
                "I92 (b): the pubkey-less agent is NOT"
            );
        }

        /// **I93 — a signer that is not the identity refuses BEFORE any
        /// occurrence is written.** The check existed (step 5); step 1 now
        /// signs with the signer, so the check moves ahead of it.
        #[tokio::test]
        async fn i93_a_foreign_identity_signer_refuses_before_any_occurrence_is_written_sqlite() {
            use crate::engine::{SelfAtLoginInput, SelfAtLoginOccurrence};
            use crate::federation::tier_ingest::test_support as ts;
            use crate::federation::types::identity_type::{AGENT, USER};
            use crate::federation::FederationDirectory;
            let run = uuid::Uuid::new_v4().simple().to_string();
            let alias = format!("i93-{run}");
            let engine =
                crate::Engine::with_signer_pre_genesis(ts::local_signer(&alias), "sqlite::memory:")
                    .await
                    .unwrap();
            engine
                .register_self_federation_key(
                    crate::federation::types::identity_type::NODE,
                    None,
                    None,
                )
                .await
                .unwrap();
            let s = engine.sqlite_backend().unwrap().clone();
            let identity_label = format!("i93-alice-{run}");
            let identity = ts::local_signer(&identity_label).federation_id().await;
            ts::register_hybrid_key_as(s.as_ref(), &identity, &identity_label, USER).await;
            let (app_key, agent_key) = (
                e2::kid(&format!("i93-app-{run}")),
                e2::kid(&format!("i93-agent-{run}")),
            );
            ts::register_hybrid_key_as(s.as_ref(), &app_key, &app_key, USER).await;
            ts::register_hybrid_key_as(s.as_ref(), &agent_key, &agent_key, AGENT).await;
            let foreign = ts::local_signer(&format!("i93-mallory-{run}"));
            let err = engine
                .self_at_login(SelfAtLoginInput {
                    identity_key_id: identity.clone(),
                    identity_signer: Some(foreign),
                    app: SelfAtLoginOccurrence {
                        occurrence_key_id: app_key.clone(),
                        device_class: crate::federation::types::device_class::PHONE.to_owned(),
                        hardware_attestation: None,
                        encryption_pubkeys: None,
                        transport_destinations: vec![],
                        // v62.0.0 (P8 §3) — the identity it binds under (None: the
                        // login identity for the app, the agent key itself for the
                        // agent), its own pen, and no transport members.
                        identity_key_id: None,
                        occurrence_signer: None,
                        transport: None,
                    },
                    agent: SelfAtLoginOccurrence {
                        occurrence_key_id: agent_key.clone(),
                        device_class: crate::federation::types::device_class::AGENT.to_owned(),
                        hardware_attestation: None,
                        encryption_pubkeys: None,
                        transport_destinations: vec![],
                        // v62.0.0 (P8 §3) — the identity it binds under (None: the
                        // login identity for the app, the agent key itself for the
                        // agent), its own pen, and no transport members.
                        identity_key_id: None,
                        occurrence_signer: None,
                        transport: None,
                    },
                    bilateral_pair_id: uuid::Uuid::new_v4().to_string(),
                    delegation_scope: None,
                })
                .await
                .expect_err("I93: a foreign signer is refused");
            assert!(
                matches!(err, crate::federation::Error::CustodyIsNotTheActor { .. }),
                "I93: the existing refusal, now first: {err:?}"
            );
            // NOTHING was written — the refusal precedes step 1.
            let rows = FederationDirectory::list_identity_occurrences_for(s.as_ref(), &identity)
                .await
                .unwrap();
            assert!(
                rows.is_empty(),
                "I93: no occurrence written before the refusal: {rows:?}"
            );
        }

        /// **I74 — the ledger stamps the WATERMARK, never the clock** (PR
        /// #850, round three). A grant that lands after the emitted set was
        /// built is newer than the mark and keeps the axis dirty; a mark at
        /// the newest grant cleans it; the mark never moves backwards.
        #[tokio::test]
        async fn i74_ledger_mark_is_the_snapshot_watermark_sqlite() {
            use crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2;
            use crate::federation::{BlobStorage, GrantWrap};
            let sq = fresh().await;
            let (comm, me) = ("i74-comm", "i74-me");
            sq.community_dek_put_self_retention(comm, me, 0, "{}")
                .await
                .unwrap();
            let wrap = |r: &str| GrantWrap {
                recipient_key_id: r.into(),
                wrap_algorithm: WRAP_ALGORITHM_V2.into(),
                wrapped_dek: "{}".into(),
            };
            sq.community_dek_put_member_grants(comm, me, 0, &[wrap("r1")])
                .await
                .unwrap();
            let w1 = sq
                .community_dek_key_grant_watermark(comm, me, 0)
                .await
                .unwrap()
                .expect("a grant exists");
            assert!(sq.community_dek_key_grant_dirty(comm, me, 0).await.unwrap());
            // The concurrent grant: lands AFTER the snapshot's watermark.
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            sq.community_dek_put_member_grants(comm, me, 0, &[wrap("r2")])
                .await
                .unwrap();
            // Mark at the SNAPSHOT's watermark (what the emitter read): still
            // dirty — r2 was not in the emitted set.
            sq.community_dek_mark_key_grant_emitted(comm, me, 0, w1)
                .await
                .unwrap();
            assert!(
                sq.community_dek_key_grant_dirty(comm, me, 0).await.unwrap(),
                "I74: a grant newer than the emitted snapshot keeps the axis dirty"
            );
            // Mark at the NEW watermark (a later emission that carried r2): clean.
            let w2 = sq
                .community_dek_key_grant_watermark(comm, me, 0)
                .await
                .unwrap()
                .unwrap();
            assert!(w2 > w1);
            sq.community_dek_mark_key_grant_emitted(comm, me, 0, w2)
                .await
                .unwrap();
            assert!(!sq.community_dek_key_grant_dirty(comm, me, 0).await.unwrap());
            // Never backwards: an older mark does not re-dirty.
            sq.community_dek_mark_key_grant_emitted(comm, me, 0, w1)
                .await
                .unwrap();
            assert!(!sq.community_dek_key_grant_dirty(comm, me, 0).await.unwrap());
        }

        /// **I70 — the emission ledger (V146): a door that died between its
        /// cascade and its emission is repaired by the next door, and by the
        /// boot sweep** (PR #850 review). The cascade is driven directly on the
        /// engine's backend — the exact state a crash leaves: DEK and wraps
        /// durable, no set on the cursor.
        #[tokio::test]
        async fn i70_emission_ledger_repairs_a_missed_emission_sqlite() {
            use crate::federation::attestation_query::test_support::AllAttestations as _;
            use crate::federation::community_dek::orchestrate::encrypt_and_cascade_community;
            use crate::federation::tier_ingest::test_support as ts;
            use crate::federation::types::cohort_scope::COMMUNITY;
            use crate::federation::types::identity_type::USER;
            use crate::federation::{BlobStorage, EncryptionPubkeys, FederationDirectory};
            let run = uuid::Uuid::new_v4().simple().to_string();
            let alias = format!("i70-node-{run}");
            let engine =
                crate::Engine::with_signer_pre_genesis(ts::local_signer(&alias), "sqlite::memory:")
                    .await
                    .unwrap();
            // v62.0.0 (E11-fix4; CC rc21 3.3.6) — the engine is a MACHINE: a
            // member's device node (`place_device`: an owner binding onto a NODE
            // key), so it registers (and is introduced) as a NODE.
            engine
                .register_self_federation_key(
                    crate::federation::types::identity_type::NODE,
                    None,
                    None,
                )
                .await
                .unwrap();
            let sq = engine.sqlite_backend().unwrap().clone();
            let me = engine.local_derived_key_id().await.unwrap();
            let kem =
                |id: crate::federation::identity_aggregate::ContentKemIdentity| EncryptionPubkeys {
                    x25519_base64: id.x25519_pubkey_b64,
                    ml_kem_768_base64: id.ml_kem_768_pubkey_b64,
                };
            // A community of me (occurrence: this node) and a member whose
            // occurrence lives elsewhere (a second in-memory identity).
            let other = fresh().await;
            let member_occ = e2::kid(&format!("i70-member-occ-{run}"));
            ts::register_hybrid_key_as(sq.as_ref(), &member_occ, &member_occ, USER).await;
            let node = Node {
                backend: sq.as_ref(),
                signer: ts::local_signer(&alias),
                key: me.clone(),
                kem: kem(sq.load_or_init_content_kem_identity().await.unwrap()),
            };
            let comm = e2::kid(&format!("i70-comm-{run}"));
            let (alice, bob) = (
                e2::kid(&format!("i70-alice-{run}")),
                e2::kid(&format!("i70-bob-{run}")),
            );
            seed_community_everywhere(&[&node], &comm, &[(&alice, Some(&node)), (&bob, None)])
                .await;
            // GID-fixtures-sites — the room's DERIVED id, once founded (`room_id`
            // panics if it was not).
            let comm = crate::federation::edition2::fixture_switch::room_id(&comm);
            sq.test_seam_put_identity_occurrence(crate::federation::types::IdentityOccurrence {
                identity_key_id: bob.clone(),
                occurrence_key_id: member_occ.clone(),
                device_class: crate::federation::types::device_class::SERVER.into(),
                hardware_attestation: None,
                asserted_at: chrono::Utc::now(),
                valid_until: None,
                encryption_pubkeys: Some(kem(other
                    .load_or_init_content_kem_identity()
                    .await
                    .unwrap())),
                transport_binding: None,
                persist_row_hash: String::new(),
            })
            .await
            .unwrap();
            // v55.0.0 (#989) — the epoch-axis ROWS this node signed (one per
            // recipient: this node's occurrence and the member's).
            let epoch_sets = |sq: std::sync::Arc<SqliteBackend>, me: String| async move {
                sq.all_attestations_by(&me)
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|r| {
                        crate::federation::admission::envelope_dimension(&r.attestation_envelope)
                            == Some(crate::federation::key_grant::KEY_GRANT_EPOCH_DIMENSION)
                    })
                    .count()
            };
            // (1) The crash shape: the cascade ran, no door emitted.
            let sealed =
                encrypt_and_cascade_community(sq.as_ref(), &comm, b"minutes", None, Some(&me))
                    .await
                    .unwrap();
            assert!(sealed.granted.contains(&member_occ));
            assert_eq!(
                epoch_sets(sq.clone(), me.clone()).await,
                0,
                "I70: nothing carried"
            );
            assert!(
                sq.community_dek_key_grant_dirty(&comm, &me, sealed.epoch)
                    .await
                    .unwrap(),
                "I70: the epoch's set is DIRTY"
            );
            // (2) The next door — fan-out unchanged — emits anyway.
            let r = engine
                .put_blob_scoped(COMMUNITY, Some(&comm), b"next", None, None)
                .await
                .unwrap();
            assert!(
                r.key_grant_emission.is_some(),
                "I70: the dirty epoch reports an emission"
            );
            assert_eq!(
                epoch_sets(sq.clone(), me.clone()).await,
                2,
                "I70: the rows are on the cursor, one per recipient"
            );
            assert!(!sq
                .community_dek_key_grant_dirty(&comm, &me, sealed.epoch)
                .await
                .unwrap());
            // (3) Clean: a further unchanged write emits nothing more.
            let r2 = engine
                .put_blob_scoped(COMMUNITY, Some(&comm), b"again", None, None)
                .await
                .unwrap();
            assert!(
                r2.key_grant_emission.is_none(),
                "I70: clean epoch, no emission"
            );
            assert_eq!(epoch_sets(sq.clone(), me.clone()).await, 2);
            // (4) The boot sweep on a fresh community left dirty by a "crash".
            let comm2 = e2::kid(&format!("i70-comm2-{run}"));
            // Seeded by hand: alice (this node's identity) is already
            // registered — one occurrence, one identity — and joins a second
            // community with bob2.
            let bob2 = e2::kid(&format!("i70-bob2-{run}"));
            let member_occ2 = e2::kid(&format!("i70-member-occ2-{run}"));
            for k in [&comm2, &bob2, &member_occ2] {
                ts::register_hybrid_key_as(sq.as_ref(), k, k, USER).await;
            }
            sq.test_seam_put_identity_occurrence(crate::federation::types::IdentityOccurrence {
                identity_key_id: bob2.clone(),
                occurrence_key_id: member_occ2.clone(),
                device_class: crate::federation::types::device_class::SERVER.into(),
                hardware_attestation: None,
                asserted_at: chrono::Utc::now(),
                valid_until: None,
                encryption_pubkeys: Some(kem(other
                    .load_or_init_content_kem_identity()
                    .await
                    .unwrap())),
                transport_binding: None,
                persist_row_hash: String::new(),
            })
            .await
            .unwrap();
            e2::put_voices(
                sq.as_ref(),
                &community_roster_voices(&comm2, "Second Co-op", &[&alice, &bob2]),
            )
            .await
            .unwrap();
            // GID-fixtures-sites — the room's DERIVED id, once founded (`room_id`
            // panics if it was not).
            let comm2 = crate::federation::edition2::fixture_switch::room_id(&comm2);
            encrypt_and_cascade_community(sq.as_ref(), &comm2, b"crashed", None, Some(&me))
                .await
                .unwrap();
            assert_eq!(
                engine.emit_pending_key_grants().await.unwrap(),
                2,
                "I70: the sweep emits the dirty epoch's rows"
            );
            assert_eq!(epoch_sets(sq.clone(), me.clone()).await, 4);
            assert_eq!(
                engine.emit_pending_key_grants().await.unwrap(),
                0,
                "I70: nothing left to emit"
            );
        }

        /// I61 through the CONSUMER-HELD doors: two `Engine`s, each its own
        /// in-memory sqlite. `put_blob_scoped` on A emits the set through
        /// `emit_attestation_self`; B admits its statement through the
        /// replicated statement door (v62.0.0), adopts the bytes through
        /// `Engine::adopt_sealed_blob`, and opens them through
        /// `Engine::read_blob_as`. `Engine::emit_key_grant` re-emits on demand.
        #[tokio::test]
        async fn i61_end_to_end_through_the_engine_doors_sqlite() {
            use crate::federation::attestation_query::test_support::AllAttestations as _;
            use crate::federation::key_grant::{KeyGrantAxis, SignedKeyGrantRow};
            use crate::federation::tier_ingest::test_support as ts;
            use crate::federation::types::cohort_scope::{CryptoTier, COMMUNITY};
            use crate::federation::types::identity_type::NODE;
            use crate::federation::{
                AdoptDisposition, BlobBody, BlobProvenance, BlobStorage, EncryptionPubkeys,
            };
            let run = uuid::Uuid::new_v4().simple().to_string();
            let (alias_a, alias_b) = (format!("eng-a-{run}"), format!("eng-b-{run}"));
            let engine_a = crate::Engine::with_signer_pre_genesis(
                ts::local_signer(&alias_a),
                "sqlite::memory:",
            )
            .await
            .unwrap();
            let engine_b = crate::Engine::with_signer_pre_genesis(
                ts::local_signer(&alias_b),
                "sqlite::memory:",
            )
            .await
            .unwrap();
            // v62.0.0 (E11-fix4; CC rc21 3.3.6) — the engine is a MACHINE: a
            // member's device node (`place_device`: an owner binding onto a NODE
            // key), so it registers (and is introduced) as a NODE.
            for e in [&engine_a, &engine_b] {
                e.register_self_federation_key(
                    crate::federation::types::identity_type::NODE,
                    None,
                    None,
                )
                .await
                .expect("register the engine's own key");
            }
            let (sa, sb) = (
                engine_a.sqlite_backend().unwrap().clone(),
                engine_b.sqlite_backend().unwrap().clone(),
            );
            let kem =
                |id: crate::federation::identity_aggregate::ContentKemIdentity| EncryptionPubkeys {
                    x25519_base64: id.x25519_pubkey_b64,
                    ml_kem_768_base64: id.ml_kem_768_pubkey_b64,
                };
            let a = Node {
                backend: sa.as_ref(),
                signer: ts::local_signer(&alias_a),
                key: engine_a.local_derived_key_id().await.unwrap(),
                kem: kem(sa.load_or_init_content_kem_identity().await.unwrap()),
            };
            let b = Node {
                backend: sb.as_ref(),
                signer: ts::local_signer(&alias_b),
                key: engine_b.local_derived_key_id().await.unwrap(),
                kem: kem(sb.load_or_init_content_kem_identity().await.unwrap()),
            };
            introduce_as(&[&a, &b], &[&alias_a, &alias_b], NODE).await;
            let comm = e2::kid(&format!("eng-comm-{run}"));
            let (alice, bob) = (
                e2::kid(&format!("eng-alice-{run}")),
                e2::kid(&format!("eng-bob-{run}")),
            );
            seed_community_everywhere(&[&a, &b], &comm, &[(&alice, Some(&a)), (&bob, Some(&b))])
                .await;
            // GID-fixtures-sites — the room's DERIVED id, once founded (`room_id`
            // panics if it was not).
            let comm = crate::federation::edition2::fixture_switch::room_id(&comm);

            // A writes through THE door; the set is emitted by the door.
            let r = engine_a
                .put_blob_scoped(COMMUNITY, Some(&comm), b"engine minutes", None, None)
                .await
                .expect("A's scoped put");
            assert_eq!(r.tier, CryptoTier::CommunityDek);
            assert!(
                r.key_grant_emission.is_some(),
                "the first seal minted: a set was reported"
            );
            let sha = r.at_rest_sha256;
            let emitted: Vec<_> = sa
                .all_attestations_by(&a.key)
                .await
                .unwrap()
                .into_iter()
                .filter(|x| {
                    crate::federation::admission::envelope_dimension(&x.attestation_envelope)
                        == Some(crate::federation::key_grant::KEY_GRANT_EPOCH_DIMENSION)
                })
                .collect();
            assert_eq!(
                emitted.len(),
                2,
                "one epoch-axis row per recipient emitted by the door (A's own, B's)"
            );
            let to_b = emitted
                .iter()
                .find(|x| x.attested_key_id == b.key)
                .expect("a row to B");

            // B admits the row's statement through the replicated statement
            // door (v62.0.0, E11: `Engine::apply_replicated_key_grant` is the
            // earlier form's door, shut at CP2; the Engine exposes no
            // statement door, so the substrate's is the one a host calls),
            // and adopts through the Engine door.
            let admission = admit_replicated(
                sb.as_ref(),
                SignedKeyGrantRow {
                    attestation: to_b.clone(),
                },
            )
            .await
            .expect("B admits A's row through the replicated statement door");
            assert!(admission.projected, "{admission:?}");
            let Some(BlobBody::Inline(bytes)) = sa.get_blob(&sha).await.unwrap() else {
                panic!("inline")
            };
            engine_b
                .adopt_sealed_blob(
                    &bytes,
                    BlobProvenance {
                        author_key_id: a.key.clone(),
                        cohort_scope: COMMUNITY.into(),
                        community_key_id: Some(comm.clone()),
                        epoch: Some(0),
                        tier: CryptoTier::CommunityDek,
                        minter_key_id: None,
                    },
                    None,
                    AdoptDisposition::LocalOnly,
                )
                .await
                .expect("B adopts through the Engine door");
            assert_eq!(
                engine_b
                    .read_blob_as(&sha, &b.key, None)
                    .await
                    .expect("B reads through the Engine door"),
                b"engine minutes"
            );
            // Re-emission on demand is idempotent: every wrap is held as a row
            // already, so nothing new is emitted (v55.0.0, #989).
            let again = engine_a
                .emit_key_grant(&KeyGrantAxis::Epoch {
                    community_key_id: comm.clone(),
                    minter_key_id: a.key.clone(),
                    epoch: 0,
                })
                .await
                .expect("re-emit")
                .expect("A holds wraps");
            assert!(again.attestation_ids.is_empty(), "{again:?}");
            assert_eq!(again.already_emitted.len(), 2, "{again:?}");
            // A second seal in the same epoch changes no grant: no new set.
            let r2 = engine_a
                .put_blob_scoped(COMMUNITY, Some(&comm), b"more minutes", None, None)
                .await
                .unwrap();
            assert!(
                r2.key_grant_emission.is_none(),
                "an unchanged fan-out emits nothing (§14)"
            );
        }
    }

    #[cfg(feature = "postgres")]
    mod postgres {
        use super::super::two_node::*;
        use crate::store::postgres::PostgresBackend;
        use crate::store::Backend as _;

        async fn fresh() -> Option<PostgresBackend> {
            let dsn = crate::test_pg::empty_dsn()?;
            let b = PostgresBackend::connect(&dsn).await.unwrap();
            b.run_migrations().await.unwrap();
            Some(b)
        }

        #[tokio::test]
        async fn i61_end_to_end_postgres() {
            let (Some(ba), Some(bb)) = (fresh().await, fresh().await) else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a =
                node_owned_as(&ba, "i61-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i61-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i61-a", "i61-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i61_end_to_end(&a, &b, "postgres").await;
        }

        #[tokio::test]
        async fn i76_content_only_occurrence_postgres() {
            let Some(bn) = fresh().await else {
                eprintln!("no postgres — skipped");
                return;
            };
            let n = node_as(&bn, "i76-n", crate::federation::types::identity_type::NODE).await;
            exercise_i76_content_only_occurrence(&n, "i76-n", "postgres").await;
        }

        #[tokio::test]
        async fn i60_forged_set_refused_postgres() {
            let (Some(ba), Some(bb)) = (fresh().await, fresh().await) else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a =
                node_owned_as(&ba, "i60-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i60-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i60-a", "i60-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i60_forged_set_refused(&a, &b, "postgres").await;
        }

        #[tokio::test]
        async fn i60b_delayed_set_survives_a_later_occurrence_revocation_postgres() {
            let (Some(ba), Some(bb)) = (fresh().await, fresh().await) else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a =
                node_owned_as(&ba, "i60b-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i60b-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i60b-a", "i60b-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i60b_delayed_set_survives_a_later_occurrence_revocation(&a, &b, "postgres")
                .await;
        }

        #[tokio::test]
        async fn i77_owned_node_minter_admitted_by_principal_postgres() {
            let (Some(ba), Some(bb)) = (fresh().await, fresh().await) else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a = node(&ba, "i77-a").await;
            let b = node(&bb, "i77-b").await;
            introduce_as(
                &[&a, &b],
                &["i77-a", "i77-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            Box::pin(exercise_i77_owned_node_minter_admitted_by_principal(
                &a, &b, "postgres",
            ))
            .await;
        }

        #[tokio::test]
        async fn i71_rotation_keys_on_effective_at_postgres() {
            let (Some(ba), Some(bb)) = (fresh().await, fresh().await) else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a =
                node_owned_as(&ba, "i71-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i71-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i71-a", "i71-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i71_rotation_keys_on_effective_at(&a, &b, "postgres").await;
        }

        #[tokio::test]
        async fn i62_union_order_independent_postgres() {
            let (Some(ba), Some(bb)) = (fresh().await, fresh().await) else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a =
                node_owned_as(&ba, "i62-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i62-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i62-a", "i62-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i62_union_order_independent(&a, &b, "postgres").await;
        }

        #[tokio::test]
        async fn i63_rotation_on_admitted_removal_postgres() {
            let (Some(ba), Some(bb)) = (fresh().await, fresh().await) else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a =
                node_owned_as(&ba, "i63-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i63-b", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b],
                &["i63-a", "i63-b"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i63_rotation_on_admitted_removal(&a, &b, "postgres").await;
        }

        #[tokio::test]
        async fn i64_two_minters_same_epoch_postgres() {
            let (Some(ba), Some(bb), Some(bc)) = (fresh().await, fresh().await, fresh().await)
            else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a =
                node_owned_as(&ba, "i64-a", crate::federation::types::identity_type::NODE).await;
            let b =
                node_owned_as(&bb, "i64-b", crate::federation::types::identity_type::NODE).await;
            let c =
                node_owned_as(&bc, "i64-c", crate::federation::types::identity_type::NODE).await;
            introduce_as(
                &[&a, &b, &c],
                &["i64-a", "i64-b", "i64-c"],
                crate::federation::types::identity_type::NODE,
            )
            .await;
            exercise_i64_two_minters_same_epoch(&a, &b, &c, "postgres").await;
        }

        #[tokio::test]
        async fn i199_family_member_publishes_and_another_opens_postgres() {
            let (Some(ba), Some(bb)) = (fresh().await, fresh().await) else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a = node(&ba, "i199-a").await;
            let b = node(&bb, "i199-b").await;
            introduce(&[&a, &b], &["i199-a", "i199-b"]).await;
            exercise_i199_family_member_publishes_and_another_opens(&a, &b, "postgres").await;
        }

        #[tokio::test]
        async fn i800_the_blob_arrival_race_postgres() {
            let (Some(ba), Some(bb)) = (fresh().await, fresh().await) else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a = node(&ba, "i800-a").await;
            let a2 = node(&bb, "i800-a2").await;
            introduce(&[&a, &a2], &["i800-a", "i800-a2"]).await;
            exercise_i800_the_blob_arrival_race(&a, &a2, "postgres").await;
        }

        #[tokio::test]
        async fn i1519_a_self_grant_reaches_the_persons_occurrences_postgres() {
            let (Some(ba), Some(bb), Some(bc)) = (fresh().await, fresh().await, fresh().await)
            else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a = node(&ba, "i1519-a").await;
            let b = node(&bb, "i1519-b").await;
            let c = node(&bc, "i1519-c").await;
            introduce(&[&a, &b, &c], &["i1519-a", "i1519-b", "i1519-c"]).await;
            bb.set_node_key_id(b.key.clone());
            bc.set_node_key_id(c.key.clone());
            exercise_i1519_a_self_grant_reaches_the_persons_occurrences(&a, &b, &c, "postgres")
                .await;
            eprintln!("i1519 postgres: RAN");
        }

        #[tokio::test]
        async fn i91_a_bind_carries_valid_until_postgres() {
            let Some(bn) = fresh().await else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let n = node(&bn, "i91-n").await;
            exercise_i91_a_bind_carries_valid_until(&n, "postgres").await;
        }

        #[tokio::test]
        async fn i65_content_axis_second_device_postgres() {
            let (Some(ba), Some(bb)) = (fresh().await, fresh().await) else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let a = node(&ba, "i65-a").await;
            let a2 = node(&bb, "i65-a2").await;
            introduce(&[&a, &a2], &["i65-a", "i65-a2"]).await;
            exercise_i65_content_axis_second_device(&a, &a2, "postgres").await;
        }
    }
}
