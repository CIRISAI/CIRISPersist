//! v62.0.5 (CC FINAL `run_kind` ruling, 12-04; CC 3.1.5) and M3b -- the
//! trace row's top-level `run_kind` is DERIVED at seal from the components'
//! signed `data.run_kind`, on both backends:
//!
//! - every component the same → that value; absent from the manifest;
//! - any component `mock` → `mock`;
//! - two different non-mock values, a component with none, or a value outside
//!   the six → refused `trace_field_shape_violation` (`seal_trace_row`,
//!   `keep_trace_local`);
//! - the signer kind is VERIFY's door's (`trace_signer_not_agent`), no
//!   persist pre-check.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(all(
    feature = "sqlite",
    feature = "postgres",
    feature = "scrub",
    feature = "test-anchor"
))]

use std::sync::Arc;

use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::engine::BackendDispatch;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::ingest::{
    check_trace_row_shape, seal_trace_row, trace_anchor::admit_trace_row, SealedTrace,
};
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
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
    let name = format!("people_{}", uuid::Uuid::new_v4().simple());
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
    signer: Arc<LocalSigner>,
    record: Vec<u8>,
}

async fn person(dsn: &str, ty: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "people-count").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("people-count-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("people-count".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        signer,
        record,
    }
}

/// `owner` binds `node` at `at` (the node voices it too), into `store`.
fn ms(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(t).unwrap()
}

fn trace_of(trace_id: &str, at: i64, kinds: &[Option<&str>]) -> serde_json::Value {
    let stamp = |t: i64| ms(t).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let components = kinds
        .iter()
        .enumerate()
        .map(|(i, kind)| {
            let mut data = serde_json::Map::new();
            data.insert("attempt_index".into(), i.into());
            data.insert("action_executed".into(), "speak".into());
            data.insert("benefit_exchanged".into(), true.into());
            if let Some(k) = kind {
                data.insert("run_kind".into(), (*k).into());
            }
            data.insert("requester_id".into(), "r".into());
            TraceComponent {
                component_type: ComponentType::Action,
                event_type: ReasoningEventType::ActionResult,
                timestamp: stamp(at).parse().expect("wire instant"),
                data,
                agent_id_hash: None,
            }
        })
        .collect();
    let trace = CompleteTrace {
        trace_id: trace_id.into(),
        thought_id: format!("th-{trace_id}"),
        task_id: Some("task-run-kind".into()),
        agent_id_hash: "run-kind-agent".into(),
        started_at: stamp(at - 2000).parse().expect("wire instant"),
        completed_at: stamp(at).parse().expect("wire instant"),
        trace_level: TraceLevel::Generic,
        trace_schema_version: SchemaVersion::parse("2.7.0").unwrap(),
        components,
        deployment_profile: None,
        cohort_scope: "federation".into(),
        cohort_target_id: None,
        signature: String::new(),
        signature_key_id: String::new(),
        signature_ml_dsa_65: None,
        pubkey_ml_dsa_65: None,
        pqc_key_id: None,
        run_kind: None,
    };
    serde_json::to_value(&trace).unwrap()
}

fn no_heads() -> ciris_persist::ask::seats::OwnerHeads {
    ciris_persist::ask::seats::OwnerHeads::default()
}

async fn seal(
    k: &Person,
    id: &str,
    kinds: &[Option<&str>],
) -> Result<SealedTrace, ciris_persist::ingest::IngestError> {
    seal_trace_row(
        &k.signer,
        &trace_of(id, 1_500_000, kinds),
        TraceLevel::Generic,
        &no_heads(),
    )
    .await
}

fn run_kind_of(row: &SealedTrace) -> (Option<String>, bool) {
    let (_, payload) = check_trace_row_shape(&row.statement, &row.trace_blob).expect("shape");
    let top = payload
        .get_text("run_kind")
        .and_then(Value::as_text)
        .map(str::to_owned);
    let in_manifest = payload
        .get_text("manifest")
        .and_then(|m| m.get_text("run_kind"))
        .is_some();
    (top, in_manifest)
}

async fn derives(store: &Store) {
    let k = person(&store.dsn, "agent").await;
    k.engine
        .put_edition2_statement(&k.record, None)
        .await
        .expect("record held");

    // uniform: the top-level member, absent from the manifest
    let uniform = seal(&k, "t-uniform", &[Some("production"), Some("production")])
        .await
        .expect("seals");
    assert_eq!(run_kind_of(&uniform), (Some("production".into()), false));
    // one mock dominates
    let mock = seal(&k, "t-mock", &[Some("production"), Some("mock")])
        .await
        .expect("seals");
    assert_eq!(run_kind_of(&mock), (Some("mock".into()), false));
    // every one of the six, uniform
    for kind in [
        "production",
        "prod-personal",
        "prod-managed",
        "qa",
        "battery",
        "mock",
    ] {
        let r = seal(&k, &format!("t-{kind}"), &[Some(kind)])
            .await
            .expect("seals");
        assert_eq!(run_kind_of(&r).0.as_deref(), Some(kind));
    }

    // refusals, all the one token
    let token = "trace_field_shape_violation";
    let keeps = k.engine.keeps_tables().trace_rows;
    for (what, kinds) in [
        (
            "two different non-mock values",
            vec![Some("production"), Some("qa")],
        ),
        ("a value of the old list, not the six", vec![Some("test")]),
        ("a component stating none", vec![Some("production"), None]),
        ("all components stating none", vec![None]),
        ("a value outside the six", vec![Some("staging")]),
        ("no components", vec![]),
    ] {
        match seal(&k, "t-bad", &kinds).await {
            Err(e) => assert_eq!(e.kind(), token, "{what}"),
            Ok(_) => panic!("{what}: sealed"),
        }
        // `keep_trace_local` reads the same rule, and a store without trace rows refuses it first
        match k
            .engine
            .keep_trace_local(&trace_of("t-bad-local", 1_500_000, &kinds))
            .await
        {
            Err(_) if !keeps => {}
            Err(e) => assert_eq!(e.kind(), token, "{what} (keep_trace_local)"),
            Ok(_) => panic!("{what}: kept"),
        }
    }
    // a uniform trace is kept
    let kept = trace_of("t-kept", 1_500_000, &[Some("production")]);
    let kept = k.engine.keep_trace_local(&kept).await;
    assert_eq!(kept.is_ok(), keeps, "{kept:?}");

    // the sealed row is admitted by the door (Verify's reader checks the shape)
    let held = match k.engine.backend() {
        BackendDispatch::Sqlite(b) => admit_trace_row(b.as_ref(), &uniform).await,
        #[cfg(feature = "ceg")]
        BackendDispatch::Ceg(b) => admit_trace_row(b.as_ref(), &uniform).await,
        BackendDispatch::Postgres(b) => admit_trace_row(b.as_ref(), &uniform).await,
    }
    .expect("admitted");
    assert!(!held);
}

/// M3b: a trace row by a key that is not an agent's is refused by VERIFY's
/// door (`KeyRecordDirectory::identity_types_at`), with persist's pre-check
/// gone.
async fn signer_kind_is_verifys(store: &Store) {
    for (types, ok) in [(vec!["user"], false), (vec!["agent"], true)] {
        let seed = fresh();
        let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "rk").unwrap();
        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&seed),
            format!("rk-{}", hex::encode(&seed[..4])),
            Some(Arc::new(mldsa)),
            Some("rk".into()),
        ));
        let engine = Engine::with_signer_pre_genesis(signer.clone(), &store.dsn)
            .await
            .expect("engine");
        let key = composite_public_key(&signer).await.expect("key");
        let rec: Draft = key_record_draft(&key, &types, 0, None, None).expect("record draft");
        let record = engine.sign_draft(&rec).await.expect("sign record");
        engine
            .put_edition2_statement(&record, None)
            .await
            .expect("record held");
        let row = seal_trace_row(
            &signer,
            &trace_of("t-signer", 1_500_000, &[Some("production")]),
            TraceLevel::Generic,
            &no_heads(),
        )
        .await
        .expect("sealed");
        let out = match engine.backend() {
            BackendDispatch::Sqlite(b) => admit_trace_row(b.as_ref(), &row).await,
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => admit_trace_row(b.as_ref(), &row).await,
            BackendDispatch::Postgres(b) => admit_trace_row(b.as_ref(), &row).await,
        };
        match (ok, out) {
            (true, Ok(_)) => {}
            (false, Err(e)) => {
                assert_eq!(e.kind(), "trace_signer_not_agent", "{types:?}: {e}");
            }
            (ok, out) => panic!("{types:?}: expected ok={ok}, got {out:?}"),
        }
        // A refused row leaves nothing behind (its blob is stored before the
        // door judges the row, so the refusal must take it back); an
        // admitted row keeps its blob.
        use sha2::{Digest, Sha256};
        let digest: [u8; 32] = Sha256::digest(&row.trace_blob).into();
        let held = match engine.backend() {
            BackendDispatch::Sqlite(b) => {
                ciris_persist::federation::BlobStorage::has_blob(b.as_ref(), &digest).await
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => {
                ciris_persist::federation::BlobStorage::has_blob(b.as_ref(), &digest).await
            }
            BackendDispatch::Postgres(b) => {
                ciris_persist::federation::BlobStorage::has_blob(b.as_ref(), &digest).await
            }
        }
        .expect("has_blob");
        assert_eq!(
            held, ok,
            "{types:?}: the blob is held exactly when the row is"
        );
    }
}

/// CIRISPersist#1302 — a refused trace row takes back the bytes it brought, and
/// never bytes this node held before it: a blob is named in more places than by
/// a row's address, so no row states a sealed family envelope.
async fn a_refusal_takes_only_what_it_brought(store: &Store) {
    use ciris_persist::federation::BlobStorage;
    use ciris_persist::store::Backend as _;
    use sha2::{Digest, Sha256};
    let (agent, user) = (
        person(&store.dsn, "agent").await,
        person(&store.dsn, "user").await,
    );
    for p in [&agent, &user] {
        agent
            .engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record held");
    }
    let (_, user_iss) = ciris_persist::federation::edition2::produce::signer_identity(&user.signer)
        .await
        .expect("identity");
    let body = trace_of("t-same", 1_500_000, &[Some("production")]);
    let row_by = |p: &Person| {
        let (signer, body) = (p.signer.clone(), body.clone());
        async move {
            seal_trace_row(&signer, &body, TraceLevel::Generic, &no_heads())
                .await
                .expect("sealed")
        }
    };
    let (good, bad) = (row_by(&agent).await, row_by(&user).await);
    let digest: [u8; 32] = Sha256::digest(&bad.trace_blob).into();
    macro_rules! on {
        ($b:ident => $e:expr) => {
            match agent.engine.backend() {
                BackendDispatch::Sqlite($b) => $e,
                #[cfg(feature = "ceg")]
                BackendDispatch::Ceg($b) => $e,
                BackendDispatch::Postgres($b) => $e,
            }
        };
    }
    // A refused row leaves nothing of its own.
    let refused = on!(b => admit_trace_row(b.as_ref(), &bad).await);
    assert!(refused.is_err(), "a person signs no trace: {refused:?}");
    assert!(
        !on!(b => b.has_blob(&digest).await).expect("read"),
        "nothing states these bytes"
    );
    // The bytes are here for something else, which no row states. Neither a
    // refused row nor one with a broken signature takes them.
    on!(b => b
        .store_trace_blob(&digest, bad.trace_blob.clone(), "federation", None, &user_iss)
        .await)
    .expect("held before");
    let mut broken = row_by(&agent).await;
    *broken.statement.last_mut().expect("a signature") ^= 1;
    for (row, what) in [(&bad, "a person's trace"), (&broken, "a broken signature")] {
        let refused = on!(b => admit_trace_row(b.as_ref(), row).await);
        assert!(refused.is_err(), "{what}: {refused:?}");
        assert!(
            on!(b => b.has_blob(&digest).await).expect("read"),
            "{what}: bytes held before it stay"
        );
    }
    // A held trace of the same body keeps it.
    assert_eq!(
        good.trace_blob, bad.trace_blob,
        "the two rows seal one body"
    );
    on!(b => admit_trace_row(b.as_ref(), &good).await).expect("the agent's row");
    let refused = on!(b => admit_trace_row(b.as_ref(), &bad).await);
    assert!(refused.is_err(), "{refused:?}");
    assert!(
        on!(b => b.has_blob(&digest).await).expect("read"),
        "the held trace keeps its body"
    );
    // The owner's erasure of the agent's traces takes the body with the rest.
    let hash = body["agent_id_hash"].as_str().expect("stated").to_owned();
    agent
        .engine
        .delete_traces_for_agent_id_hash("somebody else")
        .await
        .expect("nothing of theirs");
    assert!(
        on!(b => b.has_blob(&digest).await).expect("read"),
        "another agent's erasure leaves it"
    );
    for _ in 0..2 {
        agent
            .engine
            .delete_traces_for_agent_id_hash(&hash)
            .await
            .expect("erased, and again");
        assert!(
            !on!(b => b.has_blob(&digest).await).expect("read"),
            "the body is gone"
        );
    }
}

/// The residue of persist's own signer-kind rule ("agent AND no person") is
/// the key plane's: a key record naming both an agent and a person type is
/// itself refused, so no such signer exists to sign a trace.
async fn a_mixed_signer_cannot_exist(store: &Store) {
    let p = person(&store.dsn, "agent").await;
    let key = composite_public_key(&p.signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["agent", "user"], 0, None, None).expect("draft");
    let st = p.engine.sign_draft(&rec).await.expect("sign");
    let err = p
        .engine
        .put_edition2_statement(&st, None)
        .await
        .expect_err("a mixed-role key record is refused");
    assert!(format!("{err:?}").contains("key_not_valid"), "{err:?}");
}

/// v63.5.0 — below `full_traces` a trace that carries a plain digest of written
/// text is not sealed for sharing; without it, and whole, it is.
async fn no_plain_digest_is_sealed(store: &Store) {
    let agent = person(&store.dsn, "agent").await;
    let digest = "ab".repeat(32);
    let mut t = trace_of("t-plain", 1_500_000, &[Some("production")]);
    let clean = seal_trace_row(&agent.signer, &t, TraceLevel::Generic, &no_heads()).await;
    assert!(clean.is_ok(), "{clean:?}");
    t["components"][0]["data"]["final_action_sha256"] = serde_json::Value::from(digest);
    let refused = seal_trace_row(&agent.signer, &t, TraceLevel::Generic, &no_heads())
        .await
        .expect_err("a plain digest of what the agent wrote");
    assert!(
        format!("{refused:?}").contains("trace_plain_digest_of_written_text"),
        "{refused:?}"
    );
}

macro_rules! both {
    ($name:ident, $f:ident) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
                $f(&super::sqlite()).await;
            }
            #[tokio::test(flavor = "multi_thread")]
            async fn postgres() {
                let Some(s) = super::postgres(stringify!($name)).await else {
                    return;
                };
                $f(&s).await;
                drop_store(s).await;
            }
        }
    };
}

both!(the_run_kind_is_derived_at_seal, derives);
both!(the_signer_kind_is_verifys_door, signer_kind_is_verifys);
both!(
    a_refused_trace_takes_only_its_own_bytes,
    a_refusal_takes_only_what_it_brought
);
both!(
    a_mixed_role_key_record_is_refused,
    a_mixed_signer_cannot_exist
);
both!(no_plain_digest_of_written_text, no_plain_digest_is_sealed);
