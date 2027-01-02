//! The certificates and revoked tokens on the new store, asked side by side with SQLite's own services: instants, JSON
//! values, a record that cannot be read, writers at once, and calls by chance.
#![cfg(all(
    feature = "ceg-under-test",
    feature = "cirislens_wa_cert",
    feature = "cirislens_service_token_revocation"
))]

use chrono::{DateTime, Utc};
use ciris_persist::service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend;
use ciris_persist::service_token_revocation::{RevokedServiceToken, ServiceTokenRevocationService};
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::sqlite::SqliteBackend;
use ciris_persist::store::Backend as _;
use ciris_persist::wa_cert::sqlite::SqliteWaCertBackend;
use ciris_persist::wa_cert::{Error, TokenType, WaCert, WaCertService, WaRole};
use serde_json::{json, Value};

fn ns(n: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_nanos(n)
}
const T: i64 = 1_700_000_000_000_000_000;

fn cert(id: &str, kid: &str, role: WaRole) -> WaCert {
    serde_json::from_value(
        json!({"wa_id": id, "name": format!("name of {id}"), "role": role, "pubkey": "pk",
        "jwt_kid": kid, "scopes": [], "created": ns(T)}),
    )
    .expect("a certificate")
}

async fn sqlite() -> (
    SqliteBackend,
    SqliteWaCertBackend,
    SqliteServiceTokenRevocationBackend,
) {
    let b = SqliteBackend::open_in_memory().await.unwrap();
    b.run_migrations().await.unwrap();
    let (c, t) = (b.conn_handle(), b.conn_handle());
    (
        b,
        SqliteWaCertBackend::new(c),
        SqliteServiceTokenRevocationBackend::new(t),
    )
}

fn said<T: std::fmt::Debug>(r: &Result<T, Error>) -> String {
    match r {
        Ok(v) => format!("{v:?}"),
        Err(e) => format!("ERR {}", e.kind()),
    }
}

/// One byte of each value in the facts' log that holds this text goes bad.
fn spoil(folder: &std::path::Path, text: &str) -> usize {
    let (mut hurt, text) = (0, text.as_bytes());
    for entry in std::fs::read_dir(folder).expect("the store") {
        let path = entry.expect("entry").path();
        if !path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("own-0")
        {
            continue;
        }
        let mut bytes = std::fs::read(&path).expect("read");
        let at: Vec<usize> = bytes
            .windows(text.len())
            .enumerate()
            .filter(|(_, w)| *w == text)
            .map(|(i, _)| i)
            .collect();
        at.iter().for_each(|i| bytes[*i] ^= 1);
        std::fs::write(&path, bytes).expect("write");
        hurt += at.len();
    }
    hurt
}

async fn hurt(c: &CegBackend, text: &str) {
    let n = spoil(c.for_tests().folder(), text);
    println!("damaged places: {n}");
    assert!(n > 0, "nothing was damaged");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_instant_is_cut_to_microseconds_as_sqlite_cuts_it() {
    let (_b, s, st) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    let mut x = cert("a", "ka", WaRole::Root);
    x.created = ns(T + 999_999_999);
    x.last_login = Some(ns(T + 1_500));
    s.upsert_wa_cert(x.clone()).await.unwrap();
    c.upsert_wa_cert(x).await.unwrap();
    let r = RevokedServiceToken {
        token_hash: "h".into(),
        revoked_at: ns(T + 999_999_999),
        revoked_by: "b".into(),
        reason: "r".into(),
    };
    st.record_revocation(r.clone()).await.unwrap();
    c.record_revocation(r).await.unwrap();
    assert_eq!(
        st.check_revocation("h").await.unwrap(),
        c.check_revocation("h").await.unwrap()
    );
    assert_eq!(
        s.get_wa_cert("a").await.unwrap(),
        c.get_wa_cert("a").await.unwrap()
    );
    // a login time is cut the same way
    s.update_last_login("a", ns(T + 1_999_999_999))
        .await
        .unwrap();
    c.update_last_login("a", ns(T + 1_999_999_999))
        .await
        .unwrap();
    assert_eq!(
        s.get_wa_cert("a").await.unwrap(),
        c.get_wa_cert("a").await.unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_json_null_comes_back_as_a_null() {
    let (_b, s, _) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    let mut x = cert("a", "ka", WaRole::Root);
    x.oauth_links = Some(Value::Null);
    x.custom_permissions = Some(Value::Null);
    x.adapter_metadata = Some(Value::Null);
    s.upsert_wa_cert(x.clone()).await.unwrap();
    c.upsert_wa_cert(x).await.unwrap();
    assert_eq!(
        s.get_wa_cert("a").await.unwrap(),
        c.get_wa_cert("a").await.unwrap()
    );
}

fn deep(n: usize) -> Value {
    (0..n).fold(json!(1), |v, _| json!([v]))
}

/// Whatever depth SQLite writes and reads comes back from the new store; what the new store cannot read back it does not
/// write, and it leaves the others alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_deep_json_is_read_where_sqlite_reads_it_and_never_written_where_it_is_not() {
    let (_b, s, _) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    for n in [100, 124, 125, 126, 127, 128, 200] {
        let id = format!("d{n}");
        let mut x = cert(&id, &format!("kd{n}"), WaRole::Observer);
        x.custom_permissions = Some(deep(n));
        let _ = s.upsert_wa_cert(x.clone()).await;
        let wrote = c.upsert_wa_cert(x).await;
        if s.get_wa_cert(&id).await.is_ok() {
            assert!(
                wrote.is_ok(),
                "depth {n}: SQLite reads it, so it is written"
            );
            assert_eq!(
                s.get_wa_cert(&id).await.unwrap(),
                c.get_wa_cert(&id).await.unwrap(),
                "depth {n}"
            );
        }
        if wrote.is_ok() {
            assert!(c.get_wa_cert(&id).await.is_ok(), "depth {n}: read back");
        } else {
            assert_eq!(said(&wrote), "ERR wa_cert_invalid_argument", "depth {n}");
        }
    }
    // a record that cannot be read does not stop the others
    assert_eq!(
        said(&s.upsert_wa_cert(cert("r", "kr", WaRole::Root)).await),
        said(&c.upsert_wa_cert(cert("r", "kr", WaRole::Root)).await)
    );
    assert!(c.list_by_role(WaRole::Root, 5).await.is_ok());
    assert!(c.get_by_oauth("p", "e").await.is_ok());
}

/// The owner's certificate cannot be read. A host asks `list_by_role(Root, 1)`; an empty answer means "nobody owns this
/// node", so the answer is the error, as SQLite's is. The search by OAuth pair cannot tell either.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_that_cannot_be_read_is_not_nobody() {
    let (b, s, _) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    let x = cert("owner-certificate", "kid-of-the-owner", WaRole::Root);
    s.upsert_wa_cert(x.clone()).await.unwrap();
    c.upsert_wa_cert(x).await.unwrap();
    b.conn_handle()
        .lock()
        .execute("UPDATE cirislens_wa_cert SET created = 'xxTxx'", [])
        .unwrap();
    hurt(&c, "name of owner-certificate").await;
    for (a, z) in [
        (
            said(&s.get_wa_cert("owner-certificate").await),
            said(&c.get_wa_cert("owner-certificate").await),
        ),
        (
            said(&s.list_by_role(WaRole::Root, 1).await),
            said(&c.list_by_role(WaRole::Root, 1).await),
        ),
    ] {
        assert!(a.starts_with("ERR") && z.starts_with("ERR"), "{a} / {z}");
    }
    assert!(c.get_by_oauth("p", "e").await.is_err());
    // the same certificate put again mends it
    c.upsert_wa_cert(cert("owner-certificate", "kid-of-the-owner", WaRole::Root))
        .await
        .unwrap();
    assert_eq!(c.list_by_role(WaRole::Root, 1).await.unwrap().len(), 1);
}

/// A certificate that cannot be read is written anew with another kid: the kid it had leads to nobody, and is free.
#[tokio::test(flavor = "multi_thread")]
async fn a_kid_let_go_over_a_damaged_record_is_free() {
    let c = CegBackend::open_in_memory().await.unwrap();
    c.upsert_wa_cert(cert("holder", "kid-old", WaRole::Root))
        .await
        .unwrap();
    hurt(&c, "name of holder").await;
    c.upsert_wa_cert(cert("holder", "kid-new", WaRole::Root))
        .await
        .unwrap();
    assert_eq!(c.get_by_kid("kid-old").await.unwrap(), None);
    assert_eq!(
        c.get_by_kid("kid-new").await.unwrap().map(|f| f.wa_id),
        Some("holder".into())
    );
    c.upsert_wa_cert(cert("other", "kid-old", WaRole::Observer))
        .await
        .expect("the old kid is free");
}

/// The record of a kid cannot be read (and the certificate's, which holds the id too): the next upsert of the certificate
/// writes the entry again, and the kid leads to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_kid_entry_is_mended_by_its_holder() {
    let c = CegBackend::open_in_memory().await.unwrap();
    c.upsert_wa_cert(cert("holder-with-a-long-id", "k", WaRole::Root))
        .await
        .unwrap();
    assert!(spoil(c.for_tests().folder(), "holder-with-a-long-id") > 0);
    c.upsert_wa_cert(cert("holder-with-a-long-id", "k", WaRole::Root))
        .await
        .expect("mended");
    assert_eq!(
        c.get_by_kid("k").await.unwrap().map(|f| f.wa_id),
        Some("holder-with-a-long-id".into())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_that_cannot_be_read_is_an_error_and_is_written_over() {
    let (b, _, s) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    let r = RevokedServiceToken {
        token_hash: "hash-of-a-token".into(),
        revoked_at: ns(T),
        revoked_by: "by".into(),
        reason: "stolen-stolen".into(),
    };
    s.record_revocation(r.clone()).await.unwrap();
    c.record_revocation(r.clone()).await.unwrap();
    b.conn_handle()
        .lock()
        .execute(
            "UPDATE cirislens_revoked_service_tokens SET revoked_at = 'xxTxx'",
            [],
        )
        .unwrap();
    hurt(&c, "stolen-stolen").await;
    assert!(s.list_revocations().await.is_err());
    assert!(c.list_revocations().await.is_err(), "not left out");
    assert!(c.check_revocation("hash-of-a-token").await.is_err());
    // recorded again, it is mended
    c.record_revocation(r.clone()).await.unwrap();
    assert_eq!(
        c.check_revocation("hash-of-a-token").await.unwrap(),
        Some(r.clone())
    );
    assert_eq!(c.list_revocations().await.unwrap(), vec![r]);
}

/// There is a root at every instant: the mark goes from one certificate to the other, the new one first. A list never
/// lacks one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_is_of_one_instant() {
    let c = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
    for n in 0..60 {
        c.upsert_wa_cert(cert(
            &format!("fill-{n}"),
            &format!("kf-{n}"),
            WaRole::Observer,
        ))
        .await
        .unwrap();
    }
    for (id, role) in [("x", WaRole::Root), ("y", WaRole::Observer)] {
        c.upsert_wa_cert(cert(id, id, role)).await.unwrap();
    }
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let w = tokio::spawn({
        let (c, stop) = (c.clone(), stop.clone());
        async move {
            let (mut now, mut next) = ("x", "y");
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                c.upsert_wa_cert(cert(next, next, WaRole::Root))
                    .await
                    .unwrap();
                c.upsert_wa_cert(cert(now, now, WaRole::Observer))
                    .await
                    .unwrap();
                (now, next) = (next, now);
            }
        }
    });
    let (mut empty, mut asked) = (0, 0);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(6);
    while std::time::Instant::now() < end {
        asked += 1;
        empty += usize::from(c.list_by_role(WaRole::Root, 1).await.unwrap().is_empty());
    }
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    w.await.unwrap();
    assert!(asked > 0);
    assert_eq!(empty, 0, "{empty} of {asked} lists had no root");
}

/// Two writers of one certificate, each of another field: neither is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_update_is_lost() {
    let c = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
    c.upsert_wa_cert(cert("a", "ka", WaRole::Root))
        .await
        .unwrap();
    for n in 0..300i64 {
        let on = n % 2 == 0;
        let (x, y) = (c.clone(), c.clone());
        let (p, q) = tokio::join!(
            tokio::spawn(async move { x.set_active("a", on).await }),
            tokio::spawn(async move { y.update_last_login("a", ns(T + n * 1000)).await })
        );
        assert!(p.unwrap().unwrap() && q.unwrap().unwrap());
        let got = c.get_wa_cert("a").await.unwrap().unwrap();
        assert_eq!(
            (got.active, got.last_login),
            (on, Some(ns(T + n * 1000))),
            "round {n}"
        );
    }
}

struct Rng(u64);
impl Rng {
    fn of(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % n
    }
}

/// The same calls by chance on both, with instants of whole microseconds and no JSON null.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_calls_by_chance_get_the_same_answers() {
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for seed in 1..=3u64 {
        let (_b, s, st) = sqlite().await;
        let c = CegBackend::open_in_memory().await.unwrap();
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let ids = ["a", "A", "b", "", "ä", "a\0b", "zz ", "%_", "a'b"];
        for step in 0..1500 {
            let id = ids[r.of(9) as usize];
            let kid = ids[r.of(9) as usize];
            let roles = [WaRole::Root, WaRole::Authority, WaRole::Observer];
            let role = roles[r.of(3) as usize];
            let when = ns(T + r.of(4) as i64 * 1000);
            let pick = |n: u64| {
                [
                    None,
                    Some(String::new()),
                    Some("g".into()),
                    Some("G".into()),
                ][n as usize]
                    .clone()
            };
            let (what, a, b) = match r.of(10) {
                0..=3 => {
                    let mut x = cert(id, kid, role);
                    x.created = when;
                    x.active = r.of(4) > 0;
                    x.oauth_provider = pick(r.of(4));
                    x.oauth_external_id = pick(r.of(4));
                    x.password_hash = pick(r.of(4));
                    x.parent_wa_id = (r.of(3) == 0).then(|| ids[r.of(9) as usize].to_owned());
                    x.last_login = (r.of(2) == 0).then_some(when);
                    x.token_type = [TokenType::Standard, TokenType::ApiKey, TokenType::Oauth]
                        [r.of(3) as usize];
                    x.scopes = [
                        json!(null),
                        json!([1.5, 1e300, 12345678901234567890u64]),
                        json!({"z": 1, "a": "é\0"}),
                        json!("x"),
                    ][r.of(4) as usize]
                        .clone();
                    x.custom_permissions = (r.of(2) == 0).then(|| json!({"b": [], "a": {}}));
                    if r.of(25) == 0 {
                        x.name.clear();
                    }
                    (
                        "upsert",
                        said(&s.upsert_wa_cert(x.clone()).await),
                        said(&c.upsert_wa_cert(x).await),
                    )
                }
                4 => (
                    "get",
                    said(&s.get_wa_cert(id).await),
                    said(&c.get_wa_cert(id).await),
                ),
                5 => (
                    "kid",
                    said(&s.get_by_kid(kid).await),
                    said(&c.get_by_kid(kid).await),
                ),
                6 => {
                    let (p, e) = (
                        ["g", "G", ""][r.of(3) as usize],
                        ["g", "G", ""][r.of(3) as usize],
                    );
                    (
                        "oauth",
                        said(&s.get_by_oauth(p, e).await),
                        said(&c.get_by_oauth(p, e).await),
                    )
                }
                7 => {
                    let n = [-1, 0, 1, 2, 10_000, 10_001, i64::MAX][r.of(7) as usize];
                    (
                        "list",
                        said(&s.list_by_role(role, n).await),
                        said(&c.list_by_role(role, n).await),
                    )
                }
                8 => {
                    if r.of(2) == 0 {
                        let on = r.of(2) == 0;
                        (
                            "active",
                            said(&s.set_active(id, on).await),
                            said(&c.set_active(id, on).await),
                        )
                    } else {
                        (
                            "login",
                            said(&s.update_last_login(id, when).await),
                            said(&c.update_last_login(id, when).await),
                        )
                    }
                }
                _ => {
                    let x = RevokedServiceToken {
                        token_hash: id.into(),
                        revoked_at: when,
                        revoked_by: kid.into(),
                        reason: format!("{step}"),
                    };
                    let k = |r: Result<(), ciris_persist::service_token_revocation::Error>| {
                        r.map_err(|e| e.kind())
                    };
                    let w = (
                        format!("{:?}", k(st.record_revocation(x.clone()).await)),
                        format!("{:?}", k(c.record_revocation(x).await)),
                    );
                    assert_eq!(w.0, w.1);
                    let (mut l, mut m) = (
                        st.list_revocations().await.unwrap(),
                        c.list_revocations().await.unwrap(),
                    );
                    l.sort_by(|a, b| a.token_hash.cmp(&b.token_hash));
                    m.sort_by(|a, b| a.token_hash.cmp(&b.token_hash));
                    assert_eq!(l, m);
                    (
                        "token",
                        format!("{:?}", st.check_revocation(id).await.map_err(|e| e.kind())),
                        format!("{:?}", c.check_revocation(id).await.map_err(|e| e.kind())),
                    )
                }
            };
            *counts
                .entry(format!(
                    "{what} {}",
                    if a.starts_with("ERR") || a.starts_with("Err") {
                        &a[..]
                    } else if a == "None" || a == "Ok(None)" {
                        "none"
                    } else {
                        "ok"
                    }
                ))
                .or_default() += 1;
            assert_eq!(a, b, "seed {seed} step {step} {what} id {id:?} kid {kid:?}");
        }
    }
    assert!(!counts.is_empty());
}
