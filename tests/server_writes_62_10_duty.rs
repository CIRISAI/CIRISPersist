//! v62.10.0 — the duty-conferral read over REAL accord holders (the
//! `test-anchor` fixture genesis: three holders whose keys the test holds).
//! A conferral stands only when a strict majority of the holders at the head
//! it names, and the delegate itself, have voiced it; a withdrawal ends it
//! only when a strict majority of the holders other than the delegate voice
//! that. On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::in_force::{duty_conferrals_to, DutyInForce};
use ciris_persist::ask::produce::{
    counted_withdraw, duty_conferral, further_voice, BindingScope, DutyConferral, Pen,
};
use ciris_persist::ask::root::RootError;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::emit::{
    draft_row, sorted_map, Draft, DELEGATES_TO_FAMILY,
};
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

macro_rules! must {
    ($c:expr, $($a:tt)+) => {
        if !($c) {
            panic!("panicked-detail: {}", format!($($a)+).replace('\n', " "));
        }
    };
}

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "server-writes-duty").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("server-writes-duty-{seed}"),
        Some(Arc::new(mldsa)),
        Some("server-writes-duty".into()),
    ))
}

fn holder_pen(seed: u8) -> Pen {
    Pen {
        kid: kid_of(seed),
        iss: identity_ref_of(seed),
    }
}

fn holder_sign(seed: u8, d: &Draft) -> Vec<u8> {
    d.assemble(test_key(seed).sign(&d.sig_structure).expect("holder signs"))
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

async fn put(e: &Engine, st: &[u8]) -> bool {
    match e.put_edition2_statement(st, None).await {
        Ok(_) => true,
        Err(err) => {
            println!("door: {err}");
            false
        }
    }
}

async fn read(
    dir: &dyn FederationDirectory,
    key: &str,
    t: u64,
) -> Result<Vec<DutyInForce>, RootError> {
    duty_conferrals_to(dir, None, key, t).await
}

async fn run(dsn: &str) {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node = Engine::with_signer_test_genesis(signer(0xD2), dsn)
        .await
        .expect("node");
    let key = node.local_derived_key_id().await.expect("node key");
    node.register_self_federation_key("node", None, None)
        .await
        .expect("the node's key record");
    let (kid, iss) = signer_identity(&signer(0xD2)).await.expect("identity");
    let npen = Pen { kid, iss };
    must!(
        npen.iss == key,
        "the node's identity is its key: {} / {key}",
        npen.iss
    );
    let dir = node.federation_directory();
    let bundle = ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
        .await
        .expect("genesis in force")
        .bundle
        .expect("one bundle")
        .0;
    let at = now_ms();
    let conf = |duties: &'static [&'static str], head: &[u8; 32], at: u64| {
        duty_conferral(
            &holder_pen(1),
            &DutyConferral {
                delegate: &key,
                duties,
                valid_until_ms: Some(at + 3_600_000),
                at: BindingScope::Federation,
                head,
                asserted_at_ms: at,
            },
        )
        .expect("conferral draft")
    };
    let delegate_voice = |st: Vec<u8>| {
        let node = &node;
        let npen = &npen;
        async move {
            node.sign_draft(&further_voice(&st, npen).expect("voice"))
                .await
                .expect("node signs")
        }
    };

    // 1. One holder alone: not a majority.
    let d1 = conf(&["slash", "moderate"], &bundle, at);
    let g1 = holder_sign(1, &d1);
    must!(put(&node, &g1).await, "the door takes holder 1's voice");
    must!(
        read(dir.as_ref(), &key, at + 1).await.unwrap().is_empty(),
        "one of three holders is no conferral"
    );

    // 2. Two holders, no voice of the delegate: a duty seats only with the
    //    delegate's own statement.
    let g2 = holder_sign(2, &further_voice(&g1, &holder_pen(2)).unwrap());
    must!(put(&node, &g2).await, "holder 2's voice");
    must!(
        read(dir.as_ref(), &key, at + 1).await.unwrap().is_empty(),
        "a majority of holders without the delegate's own voice is not in force"
    );

    // 3. The delegate voices it: in force, counted 2 of 3.
    let dv = delegate_voice(g1.clone()).await;
    must!(put(&node, &dv).await, "the delegate's voice");
    let live = read(dir.as_ref(), &key, at + 1).await.unwrap();
    must!(live.len() == 1, "in force: {live:?}");
    must!(
        live[0].holders_voiced == 2 && live[0].holders == 3,
        "counted 2 of 3: {live:?}"
    );
    must!(
        live[0].duties.contains(&"slash".to_owned()),
        "its duties are read"
    );
    must!(
        read(dir.as_ref(), &key, at + 3_600_000)
            .await
            .unwrap()
            .is_empty(),
        "the term ended"
    );

    // 4. A non-holder voice counts for nothing: holder 1 and the delegate
    //    alone on a second conferral are 1 of 3.
    let d4 = conf(&["review"], &bundle, at + 10);
    let h4 = holder_sign(1, &d4);
    must!(put(&node, &h4).await, "second conferral, holder 1");
    let v4 = delegate_voice(h4.clone()).await;
    must!(put(&node, &v4).await, "second conferral, delegate");
    must!(
        read(dir.as_ref(), &key, at + 11).await.unwrap().len() == 1,
        "the delegate's voice is no holder's: only the first conferral stands"
    );

    // 5. A row that states a scope outside the duties, voiced by all three
    //    holders and the delegate, is no duty conferral.
    let Value::Map(m) = decode_statement(&g1).unwrap().payload else {
        panic!("map")
    };
    let m: Vec<(Value, Value)> = m
        .into_iter()
        .map(|(k, v)| {
            if k.as_text() == Some("scope") {
                (k, Value::Array(vec![Value::Text("infra:attest".into())]))
            } else if k.as_text() == Some("asserted_at") {
                (k, Value::Uint(at + 20))
            } else {
                (k, v)
            }
        })
        .collect();
    let d5 = draft_row(
        &holder_pen(1).kid,
        &holder_pen(1).iss,
        &key,
        "delegates_to",
        DELEGATES_TO_FAMILY,
        &sorted_map(m),
    )
    .expect("draft");
    let f1 = holder_sign(1, &d5);
    let f2 = holder_sign(2, &further_voice(&f1, &holder_pen(2)).unwrap());
    let f3 = holder_sign(3, &further_voice(&f1, &holder_pen(3)).unwrap());
    let fd = delegate_voice(f1.clone()).await;
    for st in [&f1, &f2, &f3, &fd] {
        let _ = put(&node, st).await;
    }
    must!(
        read(dir.as_ref(), &key, at + 21).await.unwrap().len() == 1,
        "a scope outside the delegable duties is not read as a duty"
    );

    // 6. A head that is not the accord's: voiced by holders and the
    //    delegate, counted at nothing.
    let bogus = [0x77u8; 32];
    let d6 = conf(&["takedown"], &bogus, at + 30);
    let k1 = holder_sign(1, &d6);
    let k2 = holder_sign(2, &further_voice(&k1, &holder_pen(2)).unwrap());
    let kd = delegate_voice(k1.clone()).await;
    for st in [&k1, &k2, &kd] {
        let _ = put(&node, st).await;
    }
    must!(
        read(dir.as_ref(), &key, at + 31).await.unwrap().len() == 1,
        "a conferral naming a head that is not the accord's is not counted"
    );

    // 7. The way back is counted: holder 1's withdrawal alone ends nothing;
    //    the delegate's voice on it counts for nothing; holder 2's makes a
    //    majority of the other holders and ends the conferral.
    let w = counted_withdraw(&holder_pen(1), &g1, Some(&bundle), at + 40).expect("withdraw");
    let w1 = holder_sign(1, &w);
    must!(put(&node, &w1).await, "holder 1's withdrawal lands");
    must!(
        read(dir.as_ref(), &key, at + 41).await.unwrap().len() == 1,
        "one holder's withdrawal ends nothing"
    );
    let wd = delegate_voice(w1.clone()).await;
    let _ = put(&node, &wd).await;
    must!(
        read(dir.as_ref(), &key, at + 41).await.unwrap().len() == 1,
        "the delegate's voice on a withdrawal is no holder's"
    );
    let w2 = holder_sign(2, &further_voice(&w1, &holder_pen(2)).unwrap());
    must!(put(&node, &w2).await, "holder 2's voice on the withdrawal");
    let after = read(dir.as_ref(), &key, at + 41).await.unwrap();
    must!(
        after.is_empty()
            || after
                .iter()
                .all(|r| r.row != RowId::of_statement(&g1).unwrap()),
        "a majority of the other holders ended the first conferral: {after:?}"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_duty_conferral_is_counted_over_real_holders() {
    run("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_duty_conferral_is_counted_over_real_holders() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
