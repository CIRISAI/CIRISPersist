//! In-library witnesses for `composer_replay_held`, the dedup read behind a
//! structural composer's replay: a row is held when its id AND its signed
//! content hash are held; another hash under the same id, an unknown id, or a
//! hash that is not hex name no held row.

#[cfg(all(test, feature = "sqlite"))]
mod sqlite_witnesses {
    use crate::federation::witness_rows::attestation;
    use crate::federation::{
        attestation_admit::AttestationStore as _, types::attestation_type::SCORES,
    };
    use crate::store::test_backend::test_backend;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_composer_replay_is_held_only_by_its_id_and_content() {
        let b = test_backend();
        let mut row = attestation(
            "rp-row",
            "rp-author",
            "rp-subject",
            SCORES,
            serde_json::json!({}),
        );
        row.original_content_hash = "ab".repeat(32);
        b.plant_attestation_below_the_door(row);
        let held = |id: &str, hash: &str| {
            let b = &b;
            let (id, hash) = (id.to_owned(), hash.to_owned());
            async move { b.composer_replay_held(&id, &hash).await.unwrap() }
        };
        assert!(held("rp-row", &"ab".repeat(32)).await);
        assert!(
            !held("rp-row", &"cd".repeat(32)).await,
            "another content under the id"
        );
        assert!(!held("rp-other", &"ab".repeat(32)).await, "another id");
        assert!(!held("rp-row", "not hex").await, "a hash that is not hex");
    }
}

#[cfg(all(test, feature = "postgres"))]
mod postgres_witnesses {
    use crate::federation::attestation_admit::AttestationStore as _;
    use crate::store::postgres::PostgresBackend;
    use crate::store::Backend as _;

    #[tokio::test]
    async fn a_composer_replay_is_held_only_by_its_id_and_content_postgres() {
        let Some(dsn) = crate::test_pg::isolated_dsn() else {
            eprintln!("skipping: no test postgres");
            return;
        };
        let b = PostgresBackend::connect(&dsn).await.unwrap();
        b.run_migrations().await.unwrap();
        let (pk, _) = crate::federation::tier_ingest::test_support::hybrid_pubkeys("rp-pg");
        let client = b.get_client().await.unwrap();
        client
            .execute(
                "INSERT INTO cirislens.federation_keys (key_id, pubkey_ed25519_base64, algorithm, \
                   identity_type, identity_ref, valid_from, registration_envelope, \
                   original_content_hash, scrub_signature_classical, scrub_key_id, \
                   scrub_timestamp, persist_row_hash, admitted_at) \
                 VALUES ('rp-attester', $1, 'hybrid', 'agent', 'rp-attester', \
                   '2026-01-01T00:00:00Z', '{}', '\\x00', 'sig', 'rp-attester', \
                   '2026-01-01T00:00:01Z', 'h', '2026-01-01T00:00:01Z')",
                &[&pk],
            )
            .await
            .unwrap();
        client
            .execute(
                "INSERT INTO cirislens.federation_attestations (attestation_id, attesting_key_id, \
                   attested_key_id, attestation_type, weight, asserted_at, expires_at, \
                   attestation_envelope, original_content_hash, scrub_signature_classical, \
                   scrub_signature_pqc, scrub_key_id, scrub_timestamp, pqc_completed_at, \
                   persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, \
                   tier, promoted_at, additional_scrubs, admitted_at) \
                 VALUES ('rp-row', 'rp-attester', 'rp-subject', 'scores', 1.0, '2026-06-01T00:00:00Z', NULL, \
                   '{}', decode($1, 'hex'), 'sig', NULL, 'rp-attester', '2026-06-01T00:00:00Z', NULL, \
                   'rp-h', '[]', NULL, 'federation', 'federation', NULL, '[]', '2026-06-01T00:00:00Z')",
                &[&"ab".repeat(32)],
            )
            .await
            .unwrap();
        drop(client);
        let held = |id: &str, hash: &str| {
            let b = &b;
            let (id, hash) = (id.to_owned(), hash.to_owned());
            async move { b.composer_replay_held(&id, &hash).await.unwrap() }
        };
        assert!(held("rp-row", &"ab".repeat(32)).await);
        assert!(
            !held("rp-row", &"cd".repeat(32)).await,
            "another content under the id"
        );
        assert!(!held("rp-other", &"ab".repeat(32)).await, "another id");
        assert!(!held("rp-row", "not hex").await, "a hash that is not hex");
    }
}
