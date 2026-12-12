//! v62.8.0 — two nodes first-migrating against one Postgres cluster at the
//! same moment must both succeed. The reader role V300 grants to is
//! cluster-global; a concurrent `CREATE ROLE` fails on the catalog's unique
//! index (23505), which V300's own guard does not absorb. The runner ensures
//! the role first, while V300 is unapplied in the database
//! (`store::postgres::ensure_cluster_role`). Postgres only.
//!
//! Two witnesses. `eight_connections_create_one_role_at_once` races
//! `ensure_cluster_role` on a role name unique to the run, so the CREATE path
//! really runs. It asserts all eight succeed AND that no racer's CREATE ROLE
//! raised (`role_create_errors` delta 0): the retry loop would absorb a loser's
//! error, so success alone proves nothing. Mutation note: without the
//! `unique_violation` arm a losing racer's CREATE raises and the counter
//! fails the test (when the race is lost, so rerun a few times). The eight
//! database test asserts every phase of an UNAPPLIED database ensured the
//! role, and that a database with V300 applied does not ensure it again.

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
fn eight_connections_create_one_role_at_once() {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(8)
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(async {
                    let Some((_, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    let role = format!("race_{}", uuid::Uuid::new_v4().simple());
                    let errors = ciris_persist::store::postgres::role_create_errors();
                    let mut tasks = Vec::new();
                    for _ in 0..8 {
                        let (base, role) = (base.clone(), role.clone());
                        tasks.push(tokio::spawn(async move {
                            let (client, conn) =
                                tokio_postgres::connect(&base, tokio_postgres::NoTls)
                                    .await
                                    .expect("connect");
                            tokio::spawn(conn);
                            ciris_persist::store::postgres::ensure_cluster_role(&client, &role)
                                .await
                        }));
                    }
                    for t in tasks {
                        t.await
                            .expect("a task")
                            .unwrap_or_else(|e| panic!("every racer ensures the role: {e}"));
                    }
                    assert_eq!(
                        ciris_persist::store::postgres::role_create_errors() - errors,
                        0,
                        "no racer's CREATE ROLE raised: the DO block absorbed the race"
                    );
                    let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
                        .await
                        .expect("connect");
                    tokio::spawn(conn);
                    let n: i64 = client
                        .query_one("SELECT count(*) FROM pg_roles WHERE rolname = $1", &[&role])
                        .await
                        .expect("count")
                        .get(0);
                    assert_eq!(n, 1, "the role exists once");
                    let _ = client.batch_execute(&format!("DROP ROLE {role}")).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

#[test]
fn eight_fresh_databases_migrate_at_once_and_an_applied_one_does_not_ensure() {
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
                    assert!(
                        ciris_persist::store::postgres::migration_role_ensures() - ensured >= 8,
                        "each unapplied database ensured the role first"
                    );
                    assert!(
                        ciris_persist::store::postgres::migration_phases_entered() - phases >= 8
                    );
                    // The same database again, under another DSN string (so the
                    // once-per-process guard does not skip the phase): V300 is
                    // applied, so the ensure is not attempted.
                    let (dsn, _, _) = &dbs[0];
                    let ensured = ciris_persist::store::postgres::migration_role_ensures();
                    let phases = ciris_persist::store::postgres::migration_phases_entered();
                    node(format!("{dsn}?application_name=again")).await;
                    assert_eq!(
                        ciris_persist::store::postgres::migration_phases_entered() - phases,
                        1,
                        "the second construction ran a migration phase"
                    );
                    assert_eq!(
                        ciris_persist::store::postgres::migration_role_ensures() - ensured,
                        0,
                        "V300 applied: the ensure is not attempted"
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
