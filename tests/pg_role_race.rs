//! v62.8.0 — two nodes first-migrating against one Postgres cluster at the
//! same moment must both succeed. The reader role V300 grants to is
//! cluster-global; a concurrent `CREATE ROLE` fails on the catalog's unique
//! index (23505), which V300's own guard does not absorb. The runner ensures
//! the role first (`store::postgres::ensure_reader_role`). Postgres only.

#![cfg(all(feature = "sqlite", feature = "postgres"))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

async fn node(dsn: String) {
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "role-race").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("role-race-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("role-race".into()),
    ));
    Engine::with_signer_pre_genesis(signer, &dsn)
        .await
        .unwrap_or_else(|e| panic!("a fresh database migrates beside others: {e}"));
}

#[test]
fn eight_fresh_databases_migrate_at_once_against_one_cluster() {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(8)
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(async {
                    let mut dbs = Vec::new();
                    for _ in 0..8 {
                        let Some(d) = fresh_pg::fresh_pg().await else {
                            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                            return;
                        };
                        dbs.push(d);
                    }
                    let ensured = ciris_persist::store::postgres::migration_role_ensures();
                    let phases = ciris_persist::store::postgres::migration_phases_entered();
                    let tasks: Vec<_> = dbs
                        .iter()
                        .map(|(dsn, _, _)| tokio::spawn(node(dsn.clone())))
                        .collect();
                    for t in tasks {
                        t.await.expect("a node's task");
                    }
                    // Every migration phase ensured the role before its runner.
                    assert_eq!(
                        ciris_persist::store::postgres::migration_role_ensures() - ensured,
                        ciris_persist::store::postgres::migration_phases_entered() - phases,
                        "each phase ensures the reader role first"
                    );
                    for (_, base, name) in &dbs {
                        fresh_pg::drop_pg(base, name).await;
                    }
                });
        })
        .expect("thread")
        .join()
        .expect("the test body");
}
