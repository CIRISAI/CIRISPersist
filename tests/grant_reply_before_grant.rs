//! v62.0.3 (CC 3.1.2.1) — a grantee-signed acceptance of a root grant
//! (`trust:confers:v1`) that arrives BEFORE its grant is held:
//!
//! 1. it is Held (waiting on the grant), never admitted;
//! 2. once the grant is held, the door's re-read ([`recheck`]) refuses it as
//!    `acceptance_by_grantee`;
//! 3. the same acceptance arriving AFTER the grant is refused directly.
//!
//! The refusal reads the grant the reply answers
//! (`ask::admit::grant_reply_checks`), so a reply to a grant not yet held is
//! not refused on its shape; this witnesses that it is not admitted either.
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::admit::{admit, recheck, Admitted, NothingConcluded};
use ciris_persist::ask::produce::{grant_acceptance, pipeline_grant, Pen, ACCEPTANCE_BY_GRANTEE};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, sorted_map, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::Digest32;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const BUNDLE_OID: &str = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";

fn head() -> Digest32 {
    hex::decode(BUNDLE_OID).unwrap().try_into().unwrap()
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: u8, node_dsn: Option<&str>) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "grant-reply").unwrap();
    let s = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("grant-reply-{seed}"),
        Some(Arc::new(mldsa)),
        Some("grant-reply".into()),
    ));
    let engine = match node_dsn {
        Some(dsn) => Engine::with_signer(s.clone(), dsn).await,
        None => Engine::with_signer_pre_genesis(s.clone(), "sqlite::memory:").await,
    }
    .expect("engine");
    let (kid, iss) = signer_identity(&s).await.expect("identity");
    let key = composite_public_key(&s).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

fn parts(statement: &[u8]) -> (Value, Value) {
    let Value::Tag(18, inner) = cde::decode(statement).expect("cbor") else {
        panic!("not a tag-18 statement");
    };
    let a = inner.as_array().expect("array");
    (
        cde::decode(a[0].as_bytes().expect("protected")).expect("protected cbor"),
        cde::decode(a[2].as_bytes().expect("payload")).expect("payload cbor"),
    )
}

/// `statement`'s payload with its `author` the signer `pen`, re-drafted by
/// `pen` about `sub`.
fn redraft(statement: &[u8], pen: &Pen, sub: &str) -> Draft {
    let (protected, payload) = parts(statement);
    let Value::Map(m) = payload else {
        panic!("payload is a map")
    };
    let kept: Vec<(Value, Value)> = m
        .into_iter()
        .map(|(k, v)| {
            if k.as_text() == Some("author") {
                (k, Value::Text(pen.iss.clone()))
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
    draft_row(
        &pen.kid,
        &pen.iss,
        sub,
        &text(-70001),
        &text(-70002),
        &sorted_map(kept),
    )
    .expect("redraft")
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

fn sid(statement: &[u8]) -> [u8; 32] {
    ciris_persist::ask::rows::decode_statement(statement)
        .expect("decode")
        .statement_id
}

struct Rows {
    grant: Vec<u8>,
    by_grantee: Vec<u8>,
    grant_id: RowId,
    records: Vec<Vec<u8>>,
}

async fn rows() -> Rows {
    let holder = person(0x72, None).await;
    let owner = person(0x73, None).await;
    let pipeline = person(0x74, None).await;
    let g = pipeline_grant(
        &holder.pen,
        &pipeline.pen.iss,
        &["infra:attest"],
        &["agent"],
        &head(),
        10,
    )
    .unwrap();
    let grant = holder.engine.sign_draft(&g).await.unwrap();
    let grant_id = RowId::of_statement(&grant).unwrap();
    let ok = grant_acceptance(&owner.pen, &pipeline.pen.iss, &grant_id.0, &[9u8; 32], 11).unwrap();
    let ok = owner.engine.sign_draft(&ok).await.unwrap();
    // The same reply, signed and authored by the grantee itself.
    let by = redraft(&ok, &pipeline.pen, &pipeline.pen.iss);
    let by_grantee = pipeline.engine.sign_draft(&by).await.unwrap();
    Rows {
        grant,
        by_grantee,
        grant_id,
        records: vec![holder.record, owner.record, pipeline.record],
    }
}

async fn node(dsn: &str, r: &Rows) -> Engine {
    let n = person(0x71, Some(dsn)).await;
    for rec in &r.records {
        let _ = n.engine.submit_voice(rec).await;
    }
    n.engine
}

async fn run(dsn_a: &str, dsn_b: &str) {
    let r = rows().await;

    // (1) the reply first: Held, waiting on the grant; never Kept.
    let a = node(dsn_a, &r).await;
    let d = a.federation_directory();
    let first = admit(d.as_ref(), &r.by_grantee, None, &NothingConcluded, now_ms()).await;
    match first {
        Ok(Admitted::Held { lacks, .. }) => {
            assert!(
                lacks.contains(&r.grant_id),
                "held, and the grant it answers is among what it lacks: {lacks:?}"
            );
        }
        other => panic!("a reply to a grant not held must be Held, got {other:?}"),
    }

    // (2) the grant arrives; the re-read refuses the held reply.
    a.submit_voice(&r.grant).await.expect("grant taken");
    let e = recheck(d.as_ref(), &sid(&r.by_grantee), &NothingConcluded, now_ms())
        .await
        .expect_err("the held reply is refused once its grant is held")
        .to_string();
    assert!(e.contains(ACCEPTANCE_BY_GRANTEE), "{e}");

    // (3) the reply after the grant is refused directly.
    let b = node(dsn_b, &r).await;
    b.submit_voice(&r.grant).await.expect("grant taken");
    let e = admit(
        b.federation_directory().as_ref(),
        &r.by_grantee,
        None,
        &NothingConcluded,
        now_ms(),
    )
    .await
    .expect_err("refused directly")
    .to_string();
    assert!(e.contains(ACCEPTANCE_BY_GRANTEE), "{e}");
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_grantee_signed_reply_before_its_grant_waits_then_is_refused() {
    run("sqlite::memory:", "sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_grantee_signed_reply_before_its_grant_waits_then_is_refused() {
    let Some((dsn_a, base, name_a)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (dsn_b, _, name_b) = fresh_pg::fresh_pg().await.expect("second db");
    run(&dsn_a, &dsn_b).await;
    fresh_pg::drop_pg(&base, &name_a).await;
    fresh_pg::drop_pg(&base, &name_b).await;
}
