//! In-library witnesses for two reads the mutation scopes judge:
//! [`list_hard_case_events`](crate::federation::FederationDirectory::list_hard_case_events)
//! (kind, recency and emitter filters, and the unfiltered read) and the
//! lifecycle view (`attestation_query::lifecycle_predicate`,
//! `LifecycleView::hiding_composers`): which retracted rows each view hides.
//!
//! Each test seeds below the doors (the reads are what is under test), on a
//! fresh in-memory sqlite store and, where the postgres feature and a test
//! cluster are present, on a fresh postgres database.

// Test-only, as a block the from-disk gates read.
#[cfg(all(test, feature = "sqlite"))]
mod sqlite_witnesses {
    use crate::federation::types::attestation_type::{RECANTS, SCORES, SUPERSEDES, WITHDRAWS};
    use crate::federation::{Attestation, FederationDirectory as _, HardCaseFilter};
    use crate::read::{AttestationFilter, LifecycleView, ReadEngine as _};
    use crate::store::test_backend::test_backend;

    const SEEDED: [(&str, &str, &str, &str); 3] = [
        ("hc-e1", "legal_hold", "2026-01-01T00:00:00Z", "emitter-a"),
        ("hc-e2", "sample", "2026-02-01T00:00:00Z", "emitter-b"),
        ("hc-e3", "sample", "2026-03-01T00:00:00Z", "emitter-a"),
    ];

    fn ids(events: &[crate::federation::HardCaseEvent]) -> Vec<&str> {
        events.iter().map(|e| e.event_id.as_str()).collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_hard_case_listing_filters_by_kind_recency_and_emitter() {
        let b = test_backend();
        {
            let conn = b.conn_handle();
            let conn = conn.lock();
            for (id, kind, at, emitter) in SEEDED {
                conn.execute(
                    "INSERT INTO hard_case_events (event_id, kind, emitted_at, emitter_key_id) \
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![id, kind, at, emitter],
                )
                .unwrap();
            }
        }
        let list = |kind: Option<&str>, since: Option<&str>, emitter: Option<&str>| {
            let filter = HardCaseFilter {
                kind: kind.map(str::to_owned),
                since: since.map(|s| s.parse().unwrap()),
                emitter_key_id: emitter.map(str::to_owned),
            };
            let b = &b;
            async move { b.list_hard_case_events(filter).await.unwrap() }
        };
        let all = list(None, None, None).await;
        assert_eq!(ids(&all), ["hc-e3", "hc-e2", "hc-e1"], "newest first");
        assert_eq!(all[0].emitter_key_id, "emitter-a");
        assert_eq!(
            ids(&list(Some("sample"), None, None).await),
            ["hc-e3", "hc-e2"]
        );
        assert_eq!(
            ids(&list(None, Some("2026-02-01T00:00:00Z"), None).await),
            ["hc-e3", "hc-e2"],
            "since is inclusive"
        );
        assert_eq!(
            ids(&list(None, None, Some("emitter-a")).await),
            ["hc-e3", "hc-e1"]
        );
        assert_eq!(
            ids(&list(Some("sample"), None, Some("emitter-a")).await),
            ["hc-e3"],
            "the conditions are ANDed"
        );
        assert!(list(Some("no_such_kind"), None, None).await.is_empty());
    }

    fn row(id: &str, ty: &str, dimension: &str, target: Option<&str>) -> Attestation {
        let mut env = serde_json::json!({ "dimension": dimension });
        if let Some(t) = target {
            env["references_attestation_id"] = serde_json::json!(t);
        }
        let at: chrono::DateTime<chrono::Utc> = "2026-06-01T00:00:00Z".parse().unwrap();
        Attestation {
            attestation_id: id.to_owned(),
            attesting_key_id: "lc-attester".to_owned(),
            attested_key_id: "lc-subject".to_owned(),
            attestation_type: ty.to_owned(),
            weight: None,
            asserted_at: at,
            expires_at: None,
            attestation_envelope: env,
            original_content_hash: "00".repeat(32),
            scrub_signature_classical: "sig".to_owned(),
            scrub_signature_pqc: None,
            scrub_key_id: "lc-attester".to_owned(),
            scrub_timestamp: at,
            pqc_completed_at: None,
            persist_row_hash: format!("h-{id}"),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: "federation".to_owned(),
            tier: "federation".to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        }
    }

    /// Four scores rows by one attester, three of them retracted, one by each
    /// composer type the same attester wrote.
    #[tokio::test(flavor = "multi_thread")]
    async fn each_lifecycle_view_hides_exactly_the_classes_it_retracts() {
        let b = test_backend();
        for r in [
            row("lc-live", SCORES, "lc:live:v1", None),
            row("lc-sup", SCORES, "lc:sup:v1", None),
            row("lc-wd", SCORES, "lc:wd:v1", None),
            row("lc-rc", SCORES, "lc:rc:v1", None),
            row("lc-c-sup", SUPERSEDES, "lc:sup:v1", Some("lc-sup")),
            row("lc-c-wd", WITHDRAWS, "lc:wd:v1", Some("lc-wd")),
            row("lc-c-rc", RECANTS, "lc:rc:v1", Some("lc-rc")),
        ] {
            b.plant_attestation_below_the_door(r);
        }
        let seen = |view: LifecycleView| {
            let b = &b;
            async move {
                let page = b
                    .list_attestations(
                        AttestationFilter {
                            lifecycle: view,
                            ..Default::default()
                        },
                        None,
                        100,
                        crate::scope::CallerScope::Unauthenticated,
                    )
                    .await
                    .unwrap();
                let mut targets: Vec<String> = page
                    .items
                    .into_iter()
                    .map(|a| a.attestation_id)
                    .filter(|id| !id.starts_with("lc-c-"))
                    .collect();
                targets.sort();
                targets
            }
        };
        assert_eq!(seen(LifecycleView::Live).await, ["lc-live"]);
        assert_eq!(
            seen(LifecycleView::IncludeSuperseded).await,
            ["lc-live", "lc-sup"]
        );
        assert_eq!(
            seen(LifecycleView::IncludeWithdrawn).await,
            ["lc-live", "lc-wd"]
        );
        assert_eq!(
            seen(LifecycleView::IncludeRecanted).await,
            ["lc-live", "lc-rc"]
        );
        assert_eq!(
            seen(LifecycleView::All).await,
            ["lc-live", "lc-rc", "lc-sup", "lc-wd"]
        );
    }
}

#[cfg(all(test, feature = "postgres"))]
mod postgres_witnesses {
    use crate::federation::{FederationDirectory as _, HardCaseFilter};
    use crate::read::{AttestationFilter, LifecycleView, ReadEngine as _};
    use crate::store::postgres::PostgresBackend;
    use crate::store::Backend as _;

    #[tokio::test]
    async fn the_hard_case_listing_filters_by_kind_recency_and_emitter_postgres() {
        let Some(dsn) = crate::test_pg::isolated_dsn() else {
            eprintln!("skipping: no test postgres");
            return;
        };
        let b = PostgresBackend::connect(&dsn).await.unwrap();
        b.run_migrations().await.unwrap();
        let client = b.get_client().await.unwrap();
        client
            .batch_execute(
                "INSERT INTO cirislens.hard_case_events (event_id, kind, emitted_at, emitter_key_id) VALUES \
                 ('hc-e1', 'legal_hold', '2026-01-01T00:00:00Z', 'emitter-a'), \
                 ('hc-e2', 'sample', '2026-02-01T00:00:00Z', 'emitter-b'), \
                 ('hc-e3', 'sample', '2026-03-01T00:00:00Z', 'emitter-a')",
            )
            .await
            .unwrap();
        drop(client);
        let list = |kind: Option<&str>, since: Option<&str>, emitter: Option<&str>| {
            let filter = HardCaseFilter {
                kind: kind.map(str::to_owned),
                since: since.map(|s| s.parse().unwrap()),
                emitter_key_id: emitter.map(str::to_owned),
            };
            let b = &b;
            async move {
                b.list_hard_case_events(filter)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|e| e.event_id)
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(list(None, None, None).await, ["hc-e3", "hc-e2", "hc-e1"]);
        assert_eq!(list(Some("sample"), None, None).await, ["hc-e3", "hc-e2"]);
        assert_eq!(
            list(None, Some("2026-02-01T00:00:00Z"), None).await,
            ["hc-e3", "hc-e2"]
        );
        assert_eq!(
            list(None, None, Some("emitter-a")).await,
            ["hc-e3", "hc-e1"]
        );
        assert_eq!(
            list(Some("sample"), None, Some("emitter-a")).await,
            ["hc-e3"]
        );
        assert!(list(Some("no_such_kind"), None, None).await.is_empty());
    }

    #[tokio::test]
    async fn each_lifecycle_view_hides_exactly_the_classes_it_retracts_postgres() {
        let Some(dsn) = crate::test_pg::isolated_dsn() else {
            eprintln!("skipping: no test postgres");
            return;
        };
        let b = PostgresBackend::connect(&dsn).await.unwrap();
        b.run_migrations().await.unwrap();
        let (pk, _) = crate::federation::tier_ingest::test_support::hybrid_pubkeys("lc-pg");
        let client = b.get_client().await.unwrap();
        client
            .execute(
                "INSERT INTO cirislens.federation_keys (key_id, pubkey_ed25519_base64, algorithm, \
                   identity_type, identity_ref, valid_from, registration_envelope, \
                   original_content_hash, scrub_signature_classical, scrub_key_id, \
                   scrub_timestamp, persist_row_hash, admitted_at) \
                 VALUES ('lc-attester', $1, 'hybrid', 'agent', 'lc-attester', \
                   '2026-01-01T00:00:00Z', '{}', '\\x00', 'sig', 'lc-attester', \
                   '2026-01-01T00:00:01Z', 'h', '2026-01-01T00:00:01Z')",
                &[&pk],
            )
            .await
            .unwrap();
        // (id, type, dimension, the target a composer names)
        let rows: [(&str, &str, &str, Option<&str>); 7] = [
            ("lc-live", "scores", "lc:live:v1", None),
            ("lc-sup", "scores", "lc:sup:v1", None),
            ("lc-wd", "scores", "lc:wd:v1", None),
            ("lc-rc", "scores", "lc:rc:v1", None),
            ("lc-c-sup", "supersedes", "lc:sup:v1", Some("lc-sup")),
            ("lc-c-wd", "withdraws", "lc:wd:v1", Some("lc-wd")),
            ("lc-c-rc", "recants", "lc:rc:v1", Some("lc-rc")),
        ];
        for (id, ty, dimension, target) in rows {
            let mut env = serde_json::json!({ "dimension": dimension });
            if let Some(t) = target {
                env["references_attestation_id"] = serde_json::json!(t);
            }
            let env = env.to_string();
            let hash = format!("lc-h-{id}");
            client
                .execute(
                    "INSERT INTO cirislens.federation_attestations (attestation_id, attesting_key_id, \
                       attested_key_id, attestation_type, weight, asserted_at, expires_at, \
                       attestation_envelope, original_content_hash, scrub_signature_classical, \
                       scrub_signature_pqc, scrub_key_id, scrub_timestamp, pqc_completed_at, \
                       persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, \
                       tier, promoted_at, additional_scrubs, admitted_at) \
                     VALUES ($1, 'lc-attester', 'lc-subject', $2, 1.0, '2026-06-01T00:00:00Z', NULL, \
                       $3, '\\x00'::bytea, 'sig', NULL, 'lc-attester', '2026-06-01T00:00:00Z', NULL, \
                       $4, '[]', NULL, 'federation', 'federation', NULL, '[]', '2026-06-01T00:00:00Z')",
                    &[&id, &ty, &env, &hash],
                )
                .await
                .unwrap();
        }
        drop(client);
        let seen = |view: LifecycleView| {
            let b = &b;
            async move {
                let page = b
                    .list_attestations(
                        AttestationFilter {
                            lifecycle: view,
                            ..Default::default()
                        },
                        None,
                        100,
                        crate::scope::CallerScope::Unauthenticated,
                    )
                    .await
                    .unwrap();
                let mut targets: Vec<String> = page
                    .items
                    .into_iter()
                    .map(|a| a.attestation_id)
                    .filter(|id| !id.starts_with("lc-c-"))
                    .collect();
                targets.sort();
                targets
            }
        };
        assert_eq!(seen(LifecycleView::Live).await, ["lc-live"]);
        assert_eq!(
            seen(LifecycleView::IncludeSuperseded).await,
            ["lc-live", "lc-sup"]
        );
        assert_eq!(
            seen(LifecycleView::IncludeWithdrawn).await,
            ["lc-live", "lc-wd"]
        );
        assert_eq!(
            seen(LifecycleView::IncludeRecanted).await,
            ["lc-live", "lc-rc"]
        );
        assert_eq!(
            seen(LifecycleView::All).await,
            ["lc-live", "lc-rc", "lc-sup", "lc-wd"]
        );
    }
}
