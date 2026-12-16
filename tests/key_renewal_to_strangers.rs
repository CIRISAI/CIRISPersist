//! 63.2.0 -- a key record that names its predecessor (`refs.target`) is
//! placed for every peer once the predecessor is held, and waits on the
//! predecessor while it is not: it never reads as lapsed. Both asks are a
//! stranger's `may_receive`.
#![cfg(feature = "sqlite")]

use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";
const OLD: u8 = 0x63;
const NEW: u8 = 0x64;
const STRANGER: u8 = 0x70;

async fn engine() -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "key-renewal".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, "sqlite::memory:")
        .await
        .expect("engine")
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

fn sign(seed: u8, row_type: &str, payload: &Value, iss: &str, sub: &str) -> Vec<u8> {
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    sign_row_statement(&key, iss, sub, row_type, "key:record", payload, vec![]).expect("sign")
}

fn key_ref(seed: u8) -> String {
    let b = sign(
        seed,
        "scores",
        &map(vec![("asserted_at", Value::Uint(1))]),
        IDENT,
        IDENT,
    );
    ciris_verify_core::edition2::identity_ref(&decode_statement(&b).unwrap().kid)
}

async fn put(d: &dyn FederationDirectory, b: &[u8]) -> RowId {
    let a = decode_statement(b).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
    a.row_id
}

fn record(seed: u8, at: u64, target: Option<RowId>) -> Vec<u8> {
    let k = key_ref(seed);
    let mut m = vec![
        ("asserted_at", Value::Uint(at)),
        ("valid_until", Value::Uint(at + 100_000_000)),
        (
            "identity_type",
            Value::Tag(258, Box::new(Value::Array(vec![t("node")]))),
        ),
    ];
    if let Some(x) = target {
        m.push(("refs", map(vec![("target", row_ref(&x.0))])));
    }
    sign(seed, "attests", &map(m), &k, &k)
}

fn now() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

async fn asked(held_predecessor: bool) -> MayReceive {
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let first = record(OLD, now() - 20_000, None);
        let first_id = decode_statement(&first).unwrap().row_id;
        if held_predecessor {
            put(d.as_ref(), &first).await;
        }
        let renewal = record(NEW, now() - 10_000, Some(first_id));
        let rid = put(d.as_ref(), &renewal).await;
        may_receive(d.as_ref(), &rid, &key_ref(STRANGER))
            .await
            .unwrap_or_else(|e| panic!("assert may_receive errs: {e:?}"))
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_with_its_predecessor_held_is_placed_for_a_stranger() {
    let got = asked(true).await;
    assert!(
        matches!(got, MayReceive::Yes),
        "assert a stranger is placed it: {got:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_waits_on_a_predecessor_not_held() {
    let got = asked(false).await;
    assert!(
        matches!(got, MayReceive::Waiting { .. }),
        "assert it waits, never lapsed: {got:?}"
    );
}
