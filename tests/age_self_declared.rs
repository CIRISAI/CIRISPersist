//! v62.0.5 (CC 3.4.11; CC ruling 2026-12-04) -- the SELF-DECLARED AGE BAND:
//! the producer `ask::produce::age_self_declared` and the owner-only read
//! `Engine::age_band_fine(caller, subject)`, over a real store, both backends.
//!
//! - the producer places the row at `self` (`cohort_scope`) and has no
//!   placement parameter; a band outside the five, `level` included, is
//!   refused by the producer, and `level` by the admission policy;
//! - the read answers only the node's OWNER about THEMSELVES: another subject
//!   is `age_band_read_not_subject`, a caller who is not the owner is
//!   `age_band_read_not_owner`;
//! - the owner's own reading: a declared minor band reads as it is; a newer
//!   self-declared adult raises nothing (the subject's own series: it
//!   replaces the minor row and reads unknown); an expired row reads unknown;
//! - a row signed by another key than its subject's is HELD, never read.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(all(
    feature = "sqlite",
    feature = "postgres",
    feature = "scrub",
    feature = "test-anchor"
))]

use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    age_self_declared, further_voice, owner_binding, BindingScope, Pen,
};
use ciris_persist::federation::admission::DimensionAdmissionPolicy;
use ciris_persist::federation::age::AgeBandFine;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;

struct Store {
    dsn: String,
    drop: Option<(String, String)>,
}

fn sqlite() -> Store {
    Store {
        dsn: "sqlite::memory:".into(),
        drop: None,
    }
}

async fn postgres(test: &str) -> Option<Store> {
    let Ok(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("{test}: postgres half skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return None;
    };
    let name = format!("agecheck_{}", uuid::Uuid::new_v4().simple());
    let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    client
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .await
        .expect("create db");
    let (head, _) = base.rsplit_once('/').expect("a DSN with a database");
    Some(Store {
        dsn: format!("{head}/{name}"),
        drop: Some((base.clone(), name)),
    })
}

async fn drop_store(s: Store) {
    if let Some((base, name)) = s.drop {
        let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
            .await
            .expect("connect base");
        tokio::spawn(conn);
        client
            .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
            .await
            .expect("drop db");
    }
}

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(dsn: &str, ty: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "age-band").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("age-band-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("age-band".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

/// `owner` binds `node` at `at` (the node voices it too), into `store`.
async fn bind(store: &Engine, owner: &Person, node: &Person, at: u64) -> Vec<u8> {
    let bd = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        at,
    )
    .expect("binding");
    let o = owner.engine.sign_draft(&bd).await.expect("sign");
    let n = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("sign");
    for (name, st) in [("owner", &o), ("node voice", &n)] {
        store
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|e| panic!("binding held ({name}): {e:?}"));
    }
    o
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

async fn world(store: &Store) -> (Person, Person, Person) {
    let k = person(&store.dsn, "agent").await;
    let owner = person("sqlite::memory:", "user").await;
    let other = person("sqlite::memory:", "user").await;
    for p in [&k, &owner, &other] {
        k.engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record held");
    }
    bind(&k.engine, &owner, &k, now_ms() - 60_000).await;
    (k, owner, other)
}

async fn declare(k: &Person, who: &Person, band: &str, at: u64, exp: Option<u64>) {
    let d = age_self_declared(&who.pen, band, at, exp).expect("draft");
    let st = who.engine.sign_draft(&d).await.expect("sign");
    let out = k
        .engine
        .put_edition2_statement(&st, None)
        .await
        .unwrap_or_else(|e| panic!("{band} held: {e:?}"));
    assert!(
        matches!(out, StatementOutcome::Row { .. }),
        "{band}: {out:?}"
    );
}

fn refusal(e: &ciris_persist::federation::Error) -> String {
    e.to_string()
}

/// `d` re-drafted by `pen` with `cohort_scope` placed at `scope` (kernel 0.6.23:
/// the family places at `self_collective` only, CC 3.4.11).
fn placed_at(
    d: &Draft,
    pen: &Pen,
    scope: &str,
) -> Result<Draft, ciris_persist::federation::edition2::produce::ProduceError> {
    let protected = cde::decode(&d.protected).expect("protected");
    let Value::Map(m) = cde::decode(&d.payload).expect("payload") else {
        panic!("payload is a map")
    };
    let m: Vec<(Value, Value)> = m
        .into_iter()
        .map(|(k, v)| {
            if k.as_text() == Some("cohort_scope") {
                (k, Value::Text(scope.to_owned()))
            } else {
                (k, v)
            }
        })
        .collect();
    let text = |k: i64| {
        protected
            .get_int(k)
            .and_then(Value::as_text)
            .unwrap()
            .to_owned()
    };
    let sub = pen.iss.clone();
    ciris_persist::federation::edition2::emit::draft_row(
        &pen.kid,
        &pen.iss,
        &sub,
        &text(-70001),
        &text(-70002),
        &ciris_persist::federation::edition2::emit::sorted_map(m),
    )
}

async fn body(store: &Store) {
    let (k, owner, other) = world(store).await;
    let me = owner.pen.iss.clone();
    let now = now_ms();

    // The producer: placement `self`, one of five bands, no `level`.
    let d: Draft = age_self_declared(&owner.pen, "13_15", now - 5_000, None).unwrap();
    let payload = ciris_verify_core::cde::decode(&d.payload).unwrap();
    assert_eq!(
        payload.get_text("cohort_scope"),
        Some(&Value::Text("self".into())),
        "the producer places at self"
    );
    for bad in ["level", "level:adult", "12_14", "", "unknown"] {
        let e = age_self_declared(&owner.pen, bad, now, None).expect_err(bad);
        assert!(
            refusal(&e).contains("edition2_payload_invalid"),
            "{bad}: {e}"
        );
    }
    let level = DimensionAdmissionPolicy::default()
        .check("scores", Some("age_self_declared:level:adult:v1"), "user")
        .expect_err("a self-declared level is reserved");
    assert!(
        format!("{level}").contains("self_declared_level_reserved")
            || format!("{level:?}").contains("SelfDeclaredLevelReserved"),
        "{level}"
    );

    // Kernel 0.6.23 (CC 3.4.11): a row placed anywhere but `self` is refused
    // at the door's placement check, and nothing is held.
    for scope in ["federation", "family", "community", "species"] {
        // The producer's own gate (persist's payload validator) may refuse
        // to draft it; that is the same refusal, earlier.
        let Ok(elsewhere) = placed_at(&d, &owner.pen, scope) else {
            continue;
        };
        let st = owner.engine.sign_draft(&elsewhere).await.expect("sign");
        let out = k.engine.put_edition2_statement(&st, None).await;
        println!("test DIAG {scope} {out:?} ... FAILED");
        assert!(
            !matches!(out, Ok(StatementOutcome::Row { .. })),
            "an age row placed at {scope} is admitted: {out:?}"
        );
    }

    // No row yet: unknown.
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::Unknown
    );

    // The owner declares 13_15 and reads it.
    declare(&k, &owner, "13_15", now - 5_000, None).await;
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::EarlyTeen13_15
    );

    // The two refusals, by name.
    let other_id = other.pen.iss.clone();
    let e = k.engine.age_band_fine(&me, &other_id).await.unwrap_err();
    assert!(refusal(&e).contains("age_band_read_not_subject"), "{e}");
    let e = k.engine.age_band_fine(&other_id, &me).await.unwrap_err();
    assert!(refusal(&e).contains("age_band_read_not_subject"), "{e}");
    let e = k
        .engine
        .age_band_fine(&other_id, &other_id)
        .await
        .unwrap_err();
    assert!(refusal(&e).contains("age_band_read_not_owner"), "{e}");
    let node = k.pen.iss.clone();
    let e = k.engine.age_band_fine(&node, &node).await.unwrap_err();
    assert!(refusal(&e).contains("age_band_read_not_owner"), "{e}");

    // A row signed by ANOTHER key than its subject's is held, never read.
    let forged = age_self_declared(&owner.pen, "under_13", now - 4_000, None).unwrap();
    let st = other.engine.sign_draft(&forged).await;
    if let Ok(st) = st {
        assert!(
            !matches!(
                k.engine.put_edition2_statement(&st, None).await,
                Ok(StatementOutcome::Row { .. })
            ),
            "a row signed by another key is admitted"
        );
    }
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::EarlyTeen13_15,
        "a row signed by another key is not read"
    );

    // A minor band newer than the 13_15 replaces it.
    declare(&k, &owner, "under_13", now - 3_000, None).await;
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::Under13
    );
    // A newer self-declared adult raises nothing: it replaces the minor row
    // in the subject's own series and reads unknown.
    declare(&k, &owner, "adult", now - 2_000, None).await;
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::Unknown
    );
    // A newest expired row leaves no current row: unknown.
    declare(&k, &owner, "16_17", now - 1_000, Some(now - 500)).await;
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::Unknown
    );
}

#[tokio::test]
async fn age_self_declared_sqlite() {
    body(&sqlite()).await;
}

#[tokio::test]
async fn age_self_declared_postgres() {
    let Some(s) = postgres("age_self_declared").await else {
        return;
    };
    body(&s).await;
    drop_store(s).await;
}
