use chrono::{DateTime, TimeZone as _, Utc};
use serde_json::json;

use super::super::both::{
    an_old_store, columns_without_a_fact, kept, lines_of, moved, set, takes_a_default_for,
};
use super::*;
use crate::service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend as OldTokens;
use crate::service_token_revocation::{RevokedServiceToken, ServiceTokenRevocationService};
use crate::store::ceg::{spaces, CegBackend};
use crate::store::moving::facts::Given;
use crate::store::sqlite::SqliteBackend;
use crate::wa_cert::sqlite::SqliteWaCertBackend as OldCerts;
use crate::wa_cert::{TokenType, WaCert, WaCertService, WaRole};

const CERTS: &str = "cirislens_wa_cert";
const TOKENS: &str = "cirislens_revoked_service_tokens";

fn at(n: i64) -> DateTime<Utc> {
    Utc.timestamp_micros(1_790_000_000_000_000 + n * 1_000_001)
        .unwrap()
}

/// With every column set where `n` is even, and with none that can be left empty where it is odd.
fn cert(n: i64) -> WaCert {
    let full = n % 2 == 0;
    let text = |what: &str| full.then(|| format!("{what} {n}"));
    WaCert {
        wa_id: format!("wa {n}"),
        name: format!("somebody {n}"),
        role: [WaRole::Root, WaRole::Authority, WaRole::Observer][n as usize % 3],
        pubkey: format!("key {n}"),
        jwt_kid: format!("kid {n}"),
        password_hash: text("password"),
        api_key_hash: text("api"),
        // one pair in two certificates: the one that came first is found
        oauth_provider: full.then(|| "a provider".into()),
        oauth_external_id: full.then(|| "the same one".into()),
        oauth_links: full.then(|| json!([{"provider": "p", "n": n}])),
        veilid_id: text("veilid"),
        auto_minted: full,
        parent_wa_id: full.then(|| "wa 1".into()),
        parent_signature: text("signature"),
        scopes: json!(["read", n]),
        custom_permissions: full.then_some(json!(null)),
        adapter_id: text("adapter"),
        adapter_name: text("adapter's name"),
        adapter_metadata: full.then(|| json!({"deep": [[n]]})),
        token_type: if full {
            TokenType::Oauth
        } else {
            TokenType::Standard
        },
        created: at(n),
        last_login: full.then(|| at(n + 100)),
        active: !full,
    }
}

fn revoked(n: i64) -> RevokedServiceToken {
    RevokedServiceToken {
        token_hash: format!("token {n}"),
        revoked_at: at(n),
        revoked_by: format!("operator {n}"),
        reason: format!("reason {n}"),
    }
}

pub(in crate::store::ceg) async fn fill(old: &SqliteBackend) {
    let certs = OldCerts::new(old.conn_handle());
    for n in [1, 4, 2, 3] {
        certs.upsert_wa_cert(cert(n)).await.expect("a certificate");
    }
    let tokens = OldTokens::new(old.conn_handle());
    for n in 1..4 {
        tokens.record_revocation(revoked(n)).await.expect("revoked");
    }
}

async fn the_old_store() -> SqliteBackend {
    let old = an_old_store().await;
    fill(&old).await;
    old
}

/// What a host is told, an error only as that it is one.
async fn answers(
    certs: &impl WaCertService,
    tokens: &impl ServiceTokenRevocationService,
) -> Vec<String> {
    fn said<T: std::fmt::Debug, E>(what: &str, answer: Result<T, E>) -> String {
        match answer {
            Ok(answer) => format!("{what}: {answer:?}"),
            Err(_) => format!("{what}: an error"),
        }
    }
    let mut all = vec![];
    for n in 0..6 {
        let (id, kid, token) = (format!("wa {n}"), format!("kid {n}"), format!("token {n}"));
        all.push(said(&id, certs.get_wa_cert(&id).await));
        all.push(said(&kid, certs.get_by_kid(&kid).await));
        all.push(said(&token, tokens.check_revocation(&token).await));
    }
    for role in [WaRole::Root, WaRole::Authority, WaRole::Observer] {
        all.push(said("role", certs.list_by_role(role, 100).await));
    }
    let pair = certs.get_by_oauth("a provider", "the same one").await;
    all.push(said("pair", pair));
    let list = tokens.list_revocations().await.map(|mut all| {
        all.sort_by(|a, b| a.token_hash.cmp(&b.token_hash));
        all
    });
    all.push(said("tokens", list));
    all
}

async fn old_answers(old: &SqliteBackend) -> Vec<String> {
    let of = || old.conn_handle();
    answers(&OldCerts::new(of()), &OldTokens::new(of())).await
}

#[tokio::test]
async fn certificates_and_revoked_tokens_answer_as_before() {
    let old = the_old_store().await;
    let new = moved(&old, TABLES, &Given::default()).await;
    let (before, after) = (old_answers(&old).await, answers(&new, &new).await);
    assert!(
        before[0].contains("None") && before[3].contains("somebody 1"),
        "{before:?}"
    );
    assert_eq!(after, before);
    // and they are kept as the new store's own doors keep them, the places in their order too
    let own = CegBackend::open_in_memory().await.expect("ceg");
    for n in [1, 4, 2, 3] {
        own.upsert_wa_cert(cert(n)).await.expect("a certificate");
    }
    for n in 1..4 {
        own.record_revocation(revoked(n)).await.expect("revoked");
    }
    let of = &[spaces::WA_CERT, spaces::WA_CERT_KID, spaces::REVOKED_TOKEN];
    assert_eq!(kept(&new, of).await, kept(&own, of).await);
}

#[tokio::test]
async fn every_column_counts_and_none_gets_a_default() {
    let (old, given) = (the_old_store().await, Given::default());
    for table in [CERTS, TOKENS] {
        let without = columns_without_a_fact(&old, table, TABLES, &given);
        assert!(without.is_empty(), "{table}: {without:?}");
        let defaults = takes_a_default_for(&old, table, TABLES, &given);
        assert!(defaults.is_empty(), "{table}: {defaults:?}");
    }
}

/// A damaged line is told to the host, and it stays in the way: nobody is let in because of it.
#[tokio::test]
async fn a_line_that_does_not_read_stays_in_its_place() {
    for (table, damage) in [
        (TOKENS, "UPDATE cirislens_revoked_service_tokens SET revoked_at = 'no time' WHERE token_hash = 'token 2'"),
        (TOKENS, "UPDATE cirislens_revoked_service_tokens SET reason = x'ff00' WHERE token_hash = 'token 2'"),
        (CERTS, "UPDATE cirislens_wa_cert SET scopes = '[' WHERE wa_id = 'wa 3'"),
        (CERTS, "UPDATE cirislens_wa_cert SET created = 'no time' WHERE wa_id = 'wa 3'"),
    ] {
        let (old, given) = (the_old_store().await, Given::default());
        assert_eq!(set(&old, damage, &[]), 1);
        let told: usize = {
            let conn = old.conn_handle();
            let conn = conn.lock();
            let of = TABLES.iter().filter(|t| t.name == table);
            let lines = of.flat_map(|t| lines_of(&conn, t, &given));
            lines.filter(|(_, facts)| facts.is_err()).count()
        };
        assert_eq!(told, 1, "{damage}: it is told once");
        let new = CegBackend::open_in_memory().await.expect("ceg");
        for table in TABLES {
            let whole = {
                let conn = old.conn_handle();
                let conn = conn.lock();
                lines_of(&conn, table, &given)
            };
            for fact in whole.into_iter().filter_map(|(_, facts)| facts.ok()).flatten() {
                let put = new.store("moved", move |store| {
                    let value = Some(&fact.value[..]);
                    let change = ceg_store::log::Change { space: fact.space, key: &fact.key, value };
                    Ok::<_, super::super::super::Failed<crate::store::Error>>(store.change(&[change])?)
                });
                put.await.expect("put");
            }
        }
        let after = answers(&new, &new).await;
        assert!(new.check_revocation("token 1").await.expect("whole").is_some());
        if table == TOKENS {
            assert!(new.check_revocation("token 2").await.is_err(), "{damage}");
            let list = ServiceTokenRevocationService::list_revocations(&new).await;
            assert!(list.is_err(), "{damage}");
            assert_eq!(after, old_answers(&old).await, "{damage}");
            // revoked once more, it reads again
            new.record_revocation(revoked(2)).await.expect("revoked");
            assert!(new.check_revocation("token 2").await.expect("read").is_some());
        } else {
            assert!(new.get_wa_cert("wa 3").await.is_err(), "{damage}");
            assert!(new.list_by_role(WaRole::Root, 100).await.is_err(), "{damage}");
            let mut other = cert(5);
            other.jwt_kid = "kid 3".into();
            assert!(new.upsert_wa_cert(other).await.is_err(), "its kid is taken");
            new.upsert_wa_cert(cert(3)).await.expect("written anew");
            assert!(new.get_wa_cert("wa 3").await.expect("read").is_some());
        }
    }
}
