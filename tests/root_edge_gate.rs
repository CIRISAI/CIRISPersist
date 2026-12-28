//! v63.3.0 (CC 3.2 T4a, T6) — the anchored-head gate on a node's acceptance
//! edges. An edge first admitted on this release attaches only the node's
//! anchored head or a bundle that counts and descends from it; an edge
//! naming any other head is held, never refused, and concludes nothing. An
//! edge held when the node was upgraded (V315 records it) is carried: it
//! attaches the head it names, as under the code that admitted it. The
//! producer names the anchored head.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{accept_root, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, later_v2, TestCeremonyV2, FAMILY_KEY_ID,
};
use ciris_persist::federation::edition2::genesis::put_genesis_bundle;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

/// The migration that records the edges held at the upgrade: its INSERT is
/// run again by the "upgrade" step below, so the test carries exactly what
/// the release carries.
#[cfg(feature = "sqlite")]
const CARRY_SQLITE: &str =
    include_str!("../migrations/sqlite/lens/V315__local_root_edges_carried.sql");
#[cfg(feature = "postgres")]
const CARRY_POSTGRES: &str =
    include_str!("../migrations/postgres/lens/V315__local_root_edges_carried.sql");

fn insert_of(migration: &str) -> &str {
    &migration[migration
        .find("INSERT")
        .expect("the migration carries by INSERT")..]
}

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "root-edge-gate").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("root-edge-gate-{seed}"),
        Some(Arc::new(mldsa)),
        Some("root-edge-gate".into()),
    ))
}

fn mock_root() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
}

async fn import(engine: &Engine, c: &TestCeremonyV2) {
    let dir = engine.federation_directory();
    let mut statements: Vec<Vec<u8>> = c
        .rows_in_put_order()
        .into_iter()
        .map(|r| r.statement.clone())
        .collect();
    statements.extend(c.voices.iter().cloned());
    put_genesis_bundle(dir.as_ref(), &statements, None)
        .await
        .expect("the door takes the bundle");
}

/// The node's own key record, put through the door. Answers the instant it
/// covers from.
async fn node_record(node: &Engine, seed: u8) -> u64 {
    let key = composite_public_key(&signer(seed)).await.expect("node key");
    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - 600_000;
    let rec = key_record_draft(&key, &["node"], at, None, None).expect("record draft");
    let rec = node.sign_draft(&rec).await.expect("sign record");
    node.put_edition2_statement(&rec, None)
        .await
        .expect("the node's key record");
    at
}

/// The node's `trust:accepts:v1` edge, naming `head` or no head, through the
/// producer and the door: the edge is held (never refused). Answers its row.
async fn edge(node: &Engine, seed: u8, head: Option<&[u8; 32]>, at_ms: u64) -> RowId {
    let (kid, iss) = signer_identity(&signer(seed)).await.expect("identity");
    let draft = accept_root(
        &Pen { kid, iss },
        FAMILY_KEY_ID,
        head,
        &[],
        at_ms,
        &BindingScope::SelfScope,
    )
    .expect("acceptance draft");
    let edge = node.sign_draft(&draft).await.expect("sign acceptance");
    node.put_edition2_statement(&edge, None)
        .await
        .expect("the acceptance is held, not refused");
    RowId::of_statement(&edge).expect("the edge's row")
}

/// The node's own key record, then its `trust:accepts:v1` edge naming `head`.
async fn accept_naming(node: &Engine, seed: u8, head: &[u8; 32]) -> RowId {
    let at = node_record(node, seed).await;
    edge(node, seed, Some(head), at + 300_000).await
}

/// The heads the node's reader acknowledges (empty: it reads at its anchor).
async fn acks(node: &Engine) -> Vec<RowId> {
    node.node_root_reader()
        .await
        .expect("reader")
        .map(|r| r.acks)
        .unwrap_or_default()
}

/// How the test reaches the store to replay the upgrade's INSERT.
enum Raw {
    #[cfg(feature = "sqlite")]
    Sqlite(String),
    #[cfg(feature = "postgres")]
    Postgres(String),
}

impl Raw {
    #[cfg_attr(not(feature = "ceg-under-test"), allow(unused_variables))]
    async fn upgrade(&self, node: &Engine, edge: &RowId) {
        // No migration runs on the CEG store. Whoever moves a store over from SQLite (step 4) carries these rows, and
        // this is the fact it writes.
        #[cfg(feature = "ceg-under-test")]
        if let ciris_persist::BackendDispatch::Ceg(b) = node.backend() {
            let below = b.for_tests();
            let put = below.put_fact("ROOT_EDGES", &edge.0, &[]).await;
            return put.expect("carry");
        }
        match self {
            #[cfg(feature = "sqlite")]
            Raw::Sqlite(path) => {
                let c = rusqlite::Connection::open(path).expect("open the file");
                c.execute_batch(insert_of(CARRY_SQLITE)).expect("carry");
            }
            #[cfg(feature = "postgres")]
            Raw::Postgres(dsn) => {
                let (client, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
                    .await
                    .expect("connect");
                tokio::spawn(conn);
                client
                    .batch_execute(insert_of(CARRY_POSTGRES))
                    .await
                    .expect("carry");
            }
        }
    }
}

/// An edge naming a head that is not the anchor and not on its counted line
/// concludes nothing; the same edge, held at the upgrade, is carried.
async fn off_the_line(dsn: &str, raw: Raw) {
    mock_root();
    let node = Engine::with_signer_test_genesis(signer(0xA1), dsn)
        .await
        .expect("engine");
    let elsewhere = [0xAB; 32];
    let held = accept_naming(&node, 0xA1, &elsewhere).await;
    assert!(
        acks(&node).await.is_empty(),
        "a new edge naming a head off the anchor's line concludes nothing"
    );
    let v1 = bundle_v2();
    assert!(node
        .is_canonical(v1.serve_node_identity_ref(0))
        .await
        .unwrap());
    // The same edge, held when the node was upgraded: carried.
    raw.upgrade(&node, &held).await;
    assert_eq!(
        acks(&node).await,
        vec![RowId(elsewhere)],
        "an edge held at the upgrade attaches the head it names"
    );
}

/// An edge naming a later bundle attaches once that bundle is held and
/// counted, and waits until then.
async fn on_the_line(dsn: &str) {
    mock_root();
    let v1 = bundle_v2();
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    let node = Engine::with_signer_test_genesis(signer(0xA2), dsn)
        .await
        .expect("engine");
    accept_naming(&node, 0xA2, &v2.object_id).await;
    assert!(acks(&node).await.is_empty(), "v2 not held: the edge waits");
    import(&node, &v2).await;
    assert_eq!(
        acks(&node).await,
        vec![RowId(v2.object_id)],
        "v2 held, counted and descending from the anchor: attached"
    );
}

/// An edge naming a held later bundle that does not count (one holder voice)
/// concludes nothing.
async fn not_counted(dsn: &str) {
    mock_root();
    let one = later_v2(bundle_v2(), &[1, 2, 3], &[11, 12, 13], &[1]);
    let node = Engine::with_signer_test_genesis(signer(0xA3), dsn)
        .await
        .expect("engine");
    import(&node, &one).await;
    accept_naming(&node, 0xA3, &one.object_id).await;
    assert!(
        acks(&node).await.is_empty(),
        "a bundle with one holder voice does not count: the edge concludes nothing"
    );
}

/// An acceptance naming the anchored bundle, withdrawn by its author, stops
/// attaching: the withdrawal of an edge whose past is a bundle is read.
async fn withdrawn(dsn: &str) {
    use ciris_persist::ask::accord_root::live_acceptances;
    use ciris_persist::ask::produce::accept_root_withdraw;
    mock_root();
    let v1 = bundle_v2();
    let node = Engine::with_signer_test_genesis(signer(0xA5), dsn)
        .await
        .expect("engine");
    accept_naming(&node, 0xA5, &v1.object_id).await;
    assert_eq!(
        acks(&node).await,
        vec![RowId(v1.object_id)],
        "the anchor attached"
    );
    let (kid, iss) = signer_identity(&signer(0xA5)).await.expect("identity");
    let dir = node.federation_directory();
    let live = live_acceptances(dir.as_ref(), &iss).await.expect("live");
    assert_eq!(live.len(), 1);
    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - 60_000;
    let wd =
        accept_root_withdraw(&Pen { kid, iss }, &live[0].statement, at).expect("withdraw draft");
    let wd = node.sign_draft(&wd).await.expect("sign withdraw");
    let out = node
        .put_edition2_statement(&wd, None)
        .await
        .expect("withdraw held");
    assert!(
        acks(&node).await.is_empty(),
        "a withdrawn acceptance of the anchor attaches nothing; the withdraw: {out:?}"
    );
}

/// An edge that names no head is admitted and attaches no root (CC 3.2 T4a).
/// The same node's next edge, naming the anchored head, attaches it.
async fn names_no_head(dsn: &str) {
    mock_root();
    let v1 = bundle_v2();
    let node = Engine::with_signer_test_genesis(signer(0xA6), dsn)
        .await
        .expect("engine");
    let at = node_record(&node, 0xA6).await;
    let unnamed = edge(&node, 0xA6, None, at + 300_000).await;
    let dir = node.federation_directory();
    assert!(
        !dir.edition2_voices(&unnamed)
            .await
            .expect("read")
            .is_empty(),
        "the edge that names no head is kept"
    );
    assert!(
        acks(&node).await.is_empty(),
        "an edge that names no head attaches no root"
    );
    let named = edge(&node, 0xA6, Some(&v1.object_id), at + 310_000).await;
    assert_ne!(named, unnamed, "two rows");
    assert_eq!(
        acks(&node).await,
        vec![RowId(v1.object_id)],
        "the edge that names the anchored head attaches it, and only it"
    );
}

/// The producer names the anchored head, not the newest tip.
async fn producer_names_the_anchor(dsn: &str) {
    mock_root();
    let v1 = bundle_v2();
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    let node = Engine::with_signer_test_genesis(signer(0xA4), dsn)
        .await
        .expect("engine");
    import(&node, &v2).await;
    let a = node.accept_root(FAMILY_KEY_ID).await.expect("accept");
    assert_eq!(
        a.bundle,
        Some(hex::encode(v1.object_id)),
        "the anchored head"
    );
}

#[cfg(feature = "sqlite")]
fn file_dsn() -> (String, String) {
    let path = std::env::temp_dir().join(format!(
        "root_edge_gate_{}.db",
        uuid::Uuid::new_v4().simple()
    ));
    let p = path.display().to_string();
    (format!("sqlite:///{p}"), p)
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_edge_off_the_anchors_line_concludes_nothing_unless_carried() {
    let (dsn, path) = file_dsn();
    off_the_line(&dsn, Raw::Sqlite(path.clone())).await;
    let _ = std::fs::remove_file(&path);
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_edge_naming_a_counted_later_bundle_attaches_once_it_is_held() {
    on_the_line("sqlite::memory:").await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_producer_names_the_anchored_head() {
    producer_names_the_anchor("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_edge_off_the_anchors_line_concludes_nothing_unless_carried() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    off_the_line(&dsn, Raw::Postgres(dsn.clone())).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_edge_naming_a_counted_later_bundle_attaches_once_it_is_held() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    on_the_line(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_producer_names_the_anchored_head() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    producer_names_the_anchor(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_edge_naming_a_bundle_that_does_not_count_concludes_nothing() {
    not_counted("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_edge_naming_a_bundle_that_does_not_count_concludes_nothing() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    not_counted(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_withdrawn_acceptance_of_the_anchor_attaches_nothing() {
    withdrawn("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_withdrawn_acceptance_of_the_anchor_attaches_nothing() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    withdrawn(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_edge_that_names_no_head_is_admitted_and_attaches_no_root() {
    names_no_head("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_edge_that_names_no_head_is_admitted_and_attaches_no_root() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    names_no_head(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
