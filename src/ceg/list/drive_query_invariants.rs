//! v46.4.0 (CIRISPersist#891, `FSD/DRIVE_QUERY_AND_CHUNK_ADOPT.md`) — **the
//! drive query**: the cohort axes on [`AttestationFilter`], witnessed through
//! the door that already carries the §4.3 gate.
//!
//! Edge's drive listing ("my files in this room, resumable") was a client-side
//! filter over `list_attestations_since` — the REPLICATION cursor, which
//! composes no visibility gate — because `AttestationFilter` had no
//! `cohort_scope` axis. The door was never missing (`list_attestations` has
//! been filtered, cursor-paged and scope-gated since v4.0); the axis was.
//!
//! I142 measures the axis AND the order it composes in: the gate refuses a
//! room the caller is not in even when the filter names it, so a filter can
//! never widen an audience.
//!
//! v62.0.0 (the JSON cut): the seeded rows are edition-2 statements
//! (`edition2::fixture_switch`), keys are live by their `key:record` and
//! named by `kid(label)`, and a row's id is node-computed (`seed` returns
//! it). `note:draft:v1` (unregistered in Verify's family model) became
//! `trust:i142:v1`. v62.0.0 (wave T1): I144's rooms land through the
//! edition-2 group door as their founders' voices; `seed_room*`, `seed` and
//! `seed_row` follow the switch, so a caller held under the earlier form
//! still gets the typed door.

/// The I142 / I143 bodies, one per backend runner and reusable by a
/// consumer's own anchor lane (that is what `test-anchor` is for).
#[cfg(any(test, feature = "test-anchor"))]
pub mod bodies {
    use crate::federation::edition2::fixture_switch as e2;
    use crate::federation::tier_ingest::test_support as ts;
    use crate::read::AttestationFilter;

    /// **I143 (from disk)** — the chunk adopt reaches Python: the receiving
    /// half of the scoped chunk DAG (#821) is bound, and classified.
    pub fn i143_the_chunk_adopt_reaches_python() {
        let pyo3 = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/ffi/pyo3.rs"))
            .expect("read pyo3.rs");
        assert!(
            pyo3.contains("fn adopt_sealed_chunk_json("),
            "I143: the chunk twin of adopt_sealed_blob_json is not bound — a sibling device \
             can be SENT a chunk DAG and cannot adopt it (CIRISPersist#821)"
        );
        let tax = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/ffi_taxonomy.tsv"
        ))
        .expect("read ffi_taxonomy.tsv");
        assert!(
            tax.contains("adopt_sealed_chunk_json"),
            "I143: the door exists and is unclassified"
        );
    }
}

#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod run {
    fn suffix() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    #[test]
    fn i143() {
        super::bodies::i143_the_chunk_adopt_reaches_python();
    }

    macro_rules! runners {
        ($modname:ident, $fresh:expr) => {
            mod $modname {
                #[tokio::test]
                async fn i142() {
                    let Some(b) = $fresh.await else { return };
                    super::super::bodies::i142_the_drive_query(&b, &super::suffix()).await
                }

                #[tokio::test]
                async fn i144() {
                    let Some(b) = $fresh.await else { return };
                    super::super::bodies::i144_a_room_reads_its_own_rows(&b, &super::suffix()).await
                }

                #[tokio::test]
                async fn i142_scores() {
                    let Some(b) = $fresh.await else { return };
                    super::super::bodies::i142_scores_the_axis_on_the_scores_plane(
                        &b,
                        &super::suffix(),
                    )
                    .await
                }
            }
        };
    }

    #[cfg(feature = "sqlite")]
    runners!(sqlite, async {
        use crate::store::Backend as _;
        let b = crate::store::sqlite::SqliteBackend::open_in_memory()
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        Some(b)
    });

    #[cfg(feature = "postgres")]
    runners!(postgres, async {
        use crate::store::Backend as _;
        let dsn = crate::test_pg::empty_dsn()?;
        let b = crate::store::postgres::PostgresBackend::connect(&dsn)
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        Some(b)
    });
}
