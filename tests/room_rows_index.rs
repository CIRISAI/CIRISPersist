//! v63.7.0 (V318) — a room's membership records are found by the group id
//! they state, on sqlite and postgres, also those held before the index.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_persist::ask::rows::{decode_statement, Scan};
use ciris_persist::ask::seats::group_text;
use ciris_persist::federation::edition2::index_reads::RowSelector;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::sign_row_statement;
use ciris_verify_core::namespace_match::family_id;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";
const ROOM: [u8; 32] = [0xA1; 32];
const OTHER: [u8; 32] = [0xB2; 32];

/// One row of `family`, signed by the key of `seed`, stating `members`.
async fn put(
    d: &dyn FederationDirectory,
    seed: u8,
    n: u64,
    family: &str,
    members: &[(&str, &str)],
) -> RowId {
    let text = |s: &str| Value::Text(s.to_owned());
    let mut p = vec![(text("asserted_at"), Value::Uint(1_000 + n))];
    p.extend(members.iter().map(|(k, v)| (text(k), text(v))));
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    let bytes = sign_row_statement(
        &key,
        IDENT,
        "S",
        "scores",
        &family_id(family),
        &Value::Map(p),
        vec![],
    )
    .expect("sign");
    let a = decode_statement(&bytes).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
    a.row_id
}

fn signer() -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "room-rows".into(),
        None,
        None,
    ))
}

/// The membership records of [`ROOM`], among rows that are none of them.
async fn seed(d: &dyn FederationDirectory) -> BTreeSet<RowId> {
    let (room, other) = (group_text(&ROOM), group_text(&OTHER));
    let roster = put(d, 1, 0, "group:roster", &[("group", &room)]).await;
    // A second voice of the same row: one row, two statements.
    assert_eq!(
        put(d, 2, 0, "group:roster", &[("group", &room)]).await,
        roster
    );
    let seat = put(d, 1, 1, "membership:{stage}", &[("group", &room)]).await;
    // Another room's, a room's content, a row of another family that states
    // `group`, and a record whose group does not read.
    put(d, 1, 2, "group:roster", &[("group", &other)]).await;
    put(d, 1, 3, "chat:general", &[("community_id", &room)]).await;
    put(d, 1, 4, "chat:general", &[("group", &room)]).await;
    put(d, 1, 5, "membership:{stage}", &[("group", "group-short")]).await;
    put(d, 1, 6, "membership:{stage}", &[]).await;
    BTreeSet::from([roster, seat])
}

async fn verify(d: &dyn FederationDirectory, want: &BTreeSet<RowId>) {
    let scan = Scan::of(d).await.expect("scan");
    for (group, n) in [(ROOM, 2), (OTHER, 1), ([0; 32], 0)] {
        let sel = RowSelector::RoomRoster(group);
        let got: BTreeSet<RowId> = d
            .edition2_rows_where(&sel)
            .await
            .expect("rows")
            .into_iter()
            .collect();
        assert_eq!(got.len(), n, "{sel:?}");
        assert_eq!(got, scan.select(&sel), "the index and the whole read agree");
        if group == ROOM {
            assert_eq!(&got, want);
        }
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn a_rooms_membership_records_are_found_by_its_group_id() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = home.path().join("rooms.db");
    let dsn = format!("sqlite:///{}", path.display());
    let engine = Engine::with_signer(signer(), &dsn).await.expect("engine");
    let dir = engine.federation_directory();
    let want = seed(dir.as_ref()).await;
    verify(dir.as_ref(), &want).await;
    // The rest is about SQL's table and its index. The CEG store's index has no table that could be left behind: a key is
    // of a statement and goes with it. That it is there after an open:
    #[cfg(feature = "ceg-under-test")]
    if matches!(engine.backend(), ciris_persist::BackendDispatch::Ceg(_)) {
        drop(dir);
        drop(engine);
        let engine = Engine::with_signer(signer(), &dsn).await.expect("engine");
        return verify(engine.federation_directory().as_ref(), &want).await;
    }
    drop(dir);
    drop(engine);

    let sql = rusqlite::Connection::open(&path).expect("open the file");
    let count = |q: &str| sql.query_row(q, [], |r| r.get::<_, i64>(0)).expect("count");
    // Six statements of the two families; two of them state no group that reads.
    assert_eq!(count("SELECT COUNT(*) FROM ceg_room_rows"), 6);
    assert_eq!(
        count("SELECT COUNT(*) FROM ceg_room_rows WHERE group_id IS NULL"),
        2
    );
    // The room's records are read from their index, not from the store.
    let plan: Vec<String> = sql
        .prepare(
            "EXPLAIN QUERY PLAN SELECT DISTINCT s.row_id FROM ceg_room_rows r \
             CROSS JOIN ceg_statements s ON s.statement_id = r.statement_id \
             WHERE r.group_id = ?1 AND s.row_type IS NOT NULL",
        )
        .expect("plan")
        .query_map([&ROOM[..]], |r| r.get(3))
        .expect("plan")
        .collect::<Result<_, _>>()
        .expect("plan");
    assert!(
        plan.iter().any(|l| l.contains("ceg_room_rows_group"))
            && !plan.iter().any(|l| l.starts_with("SCAN")),
        "{plan:?}"
    );
    // As a store held before the index: no entry. The open fills them.
    sql.execute_batch("DELETE FROM ceg_room_rows")
        .expect("strip");
    let engine = Engine::with_signer(signer(), &dsn).await.expect("engine");
    assert_eq!(count("SELECT COUNT(*) FROM ceg_room_rows"), 6);
    verify(engine.federation_directory().as_ref(), &want).await;
    // An entry goes with its statement.
    sql.execute_batch(
        "PRAGMA foreign_keys = ON; DELETE FROM ceg_statements WHERE family LIKE 'membership%'",
    )
    .expect("delete");
    assert_eq!(count("SELECT COUNT(*) FROM ceg_room_rows"), 3);
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_rooms_membership_records_are_found_by_its_group_id_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let engine = Engine::with_signer(signer(), &dsn).await.expect("engine");
    let dir = engine.federation_directory();
    let want = seed(dir.as_ref()).await;
    verify(dir.as_ref(), &want).await;
    drop(dir);
    drop(engine);
    let (client, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect");
    tokio::spawn(conn);
    let count = || async {
        client
            .query_one("SELECT count(*) FROM cirislens.ceg_room_rows", &[])
            .await
            .expect("count")
            .get::<_, i64>(0)
    };
    assert_eq!(count().await, 6);
    client
        .batch_execute("DELETE FROM cirislens.ceg_room_rows")
        .await
        .expect("strip");
    let engine = Engine::with_signer(signer(), &dsn).await.expect("engine");
    assert_eq!(count().await, 6, "the open fills them");
    verify(engine.federation_directory().as_ref(), &want).await;
    client
        .batch_execute("DELETE FROM cirislens.ceg_statements WHERE family LIKE 'membership%'")
        .await
        .expect("delete");
    assert_eq!(count().await, 3, "an entry goes with its statement");
    drop(engine);
    drop(client);
    fresh_pg::drop_pg(&base, &name).await;
}
