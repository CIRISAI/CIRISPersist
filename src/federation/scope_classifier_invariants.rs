//! v47.0.0 (CIRISPersist#897, #796, #797, `FSD/SCOPE_CLASSIFIER.md`) —
//! **one scope, one question, every gate.**
//!
//! #893 and #897 are the same defect from opposite directions: for one
//! `cohort_scope`, persist's gates asked different questions. Each gate had a
//! test, and each test compared its gate to a constant, so no test ever asked
//! one gate what another had answered. I145 does exactly that: it asks the
//! write, widen, hold and read gates about ONE row and asserts the admitted
//! sets are equal to EACH OTHER, so a gate that drifts is red against its
//! siblings.

/// The I145 / I147 bodies, one per backend runner.
#[cfg(any(test, feature = "test-anchor"))]
pub mod bodies {
    use crate::federation::edition2::ingest::StatementOutcome;
    use crate::federation::tier_ingest::test_support as ts;
    use crate::read::AttestationFilter;
    use std::collections::BTreeSet;

    /// v62.0.0 (E2-fix4; CC 2.7.3) — **the scope verdict of a `seed_row`
    /// result, by its reason's `kind`**: a typed refusal's
    /// (`Error::WriteScopeRefused`), or, when the door HELD the row on a fold
    /// condition (the roster is another row: `link_unheld` for a room not held
    /// here, `write_scope_refused` for one that does not name the writer), the
    /// reason whose refusal text the fold recorded as the hold's detail;
    /// `"admitted"` for a landed row.
    async fn scope_kind<B>(
        b: &B,
        r: Result<Option<StatementOutcome>, crate::federation::Error>,
    ) -> &'static str
    where
        B: crate::federation::FederationDirectory + Sync,
    {
        use crate::scope::ScopeRefusalReason as R;
        match r {
            Err(crate::federation::Error::WriteScopeRefused(reason)) => reason.kind(),
            Err(e) => panic!("expected a typed scope refusal, got {e}"),
            Ok(None | Some(StatementOutcome::Row { .. })) => "admitted",
            Ok(Some(StatementOutcome::Pending { row_id, .. })) => {
                let held = crate::federation::edition2::fold::why_held(b, &row_id)
                    .await
                    .expect("the fold's record reads")
                    .unwrap_or_else(|| {
                        panic!("a write-scope wait with no fold reason: {row_id:?}")
                    });
                [
                    R::MembershipUnresolved,
                    R::NoCommunityMembership,
                    R::NoFamilyMembership,
                ]
                .into_iter()
                .find(|c| {
                    held.detail
                        == crate::federation::Error::WriteScopeRefused(c.clone()).to_string()
                })
                .map_or_else(
                    || panic!("held {}: {} is no scope refusal", held.reason, held.detail),
                    |c| c.kind(),
                )
            }
            Ok(Some(other)) => panic!("unexpected outcome {other:?}"),
        }
    }

    fn set(v: &[&String]) -> BTreeSet<String> {
        v.iter().map(|s| (*s).clone()).collect()
    }
}

#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod run {
    fn suffix() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    macro_rules! runners {
        ($modname:ident, $fresh:expr) => {
            mod $modname {
                #[tokio::test]
                async fn i145() {
                    let Some(b) = $fresh.await else { return };
                    super::super::bodies::i145_one_row_every_gate(&b, &super::suffix()).await
                }

                #[tokio::test]
                async fn i147() {
                    let Some(b) = $fresh.await else { return };
                    super::super::bodies::i147_unresolved_is_not_not_a_member(&b, &super::suffix())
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
