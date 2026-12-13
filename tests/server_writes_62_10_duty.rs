//! v62.10.0 (CC 2.7.5, CC 4.5.4) — a community's duty seat: conferred by a
//! strict majority of the duty holders (or the lone holder) with the new
//! holder's own statement, withdrawn by a strict majority of the others, and
//! read as the crate's seat law reads it (`ask::in_force::duty_holders`).
//! Real holders: ordinary persons who found the room. On sqlite, and on
//! postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::in_force::{duty_holders, holds_duty};
use ciris_persist::ask::produce::{
    counted_withdraw, duty_conferral, found_room, further_voice, DutyConferral, Founder, Founding,
    GroupKind, Pen, DELEGATION_SCOPE_OUT_OF_ROLE,
};
use ciris_persist::ask::seats::{group_id32, roster_heads};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

macro_rules! must {
    ($c:expr, $($a:tt)+) => {
        if !($c) {
            panic!("panicked-detail: {}", format!($($a)+).replace('\n', " "));
        }
    };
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

async fn person(dsn: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "server-writes-duty").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("server-writes-duty-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("server-writes-duty".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

async fn put(e: &Engine, st: &[u8], what: &str) {
    if let Err(err) = e.put_edition2_statement(st, None).await {
        panic!("panicked-detail: the door refused {what}: {err}");
    }
}

/// A community founded by every person in `ps` (all sign), the people at
/// `holders` holding `moderate`. Returns the group id and the roster head.
async fn room(ps: &[&Person], holders: &[usize]) -> (String, [u8; 32]) {
    let e = &ps[0].engine;
    for p in ps {
        put(e, &p.record, "a key record").await;
    }
    let founders: Vec<Founder> = ps
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let hs: Vec<&str> = holders.iter().map(|&i| ps[i].pen.iss.as_str()).collect();
    let duties: [(&str, &[&str]); 1] = [("moderate", &hs)];
    let founded = found_room(
        &ps[0].pen,
        &Founding {
            kind: GroupKind::Community,
            name: "moderated",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let first = sign(ps[0], &founded.draft).await;
    put(e, &first, "the founding record").await;
    for p in &ps[1..] {
        let v = sign(p, &further_voice(&first, &p.pen).unwrap()).await;
        put(e, &v, "a founder's voice").await;
    }
    let gid = group_id32(&founded.group).expect("group id");
    let dir = e.federation_directory();
    let heads = match roster_heads(dir.as_ref(), &gid).await {
        Ok(h) => h.heads,
        Err(err) => panic!("panicked-detail: roster_heads: {err}"),
    };
    must!(heads.len() == 1, "one roster head: {heads:?}");
    (founded.group, heads[0].0)
}

async fn holds(e: &Engine, room: &str, who: &Person) -> bool {
    let dir = e.federation_directory();
    match holds_duty(dir.as_ref(), room, &who.pen.iss, "moderate").await {
        Ok(h) => h,
        Err(err) => panic!("panicked-detail: duty read: {err}"),
    }
}

fn conferral(
    by: &Person,
    to: &Person,
    room: &str,
    head: &[u8; 32],
    duty: &str,
    at: u64,
) -> Result<Draft, String> {
    duty_conferral(
        &by.pen,
        &DutyConferral {
            delegate: &to.pen.iss,
            duty,
            valid_until_ms: None,
            room,
            head,
            asserted_at_ms: at,
        },
    )
    .map_err(|e| e.to_string())
}

/// Confer `moderate` on `k` in a fresh room of `ps` (holders at 0 and 1);
/// returns the room, the head and the conferral's first statement.
async fn confer(ps: &[&Person], k: &Person, at: u64) -> (String, [u8; 32], Vec<u8>) {
    let e = &ps[0].engine;
    let (room_id, head) = room(ps, &[0, 1]).await;
    let d = conferral(ps[0], k, &room_id, &head, "moderate", at).expect("draft");
    let st = sign(ps[0], &d).await;
    put(e, &st, "holder A's voice").await;
    let vb = sign(ps[1], &further_voice(&st, &ps[1].pen).unwrap()).await;
    put(e, &vb, "holder B's voice").await;
    let vk = sign(k, &further_voice(&st, &k.pen).unwrap()).await;
    put(e, &vk, "the delegate's acceptance").await;
    must!(holds(e, &room_id, k).await, "K holds moderate");
    (room_id, head, st)
}

/// Kernel 0.6.26: a counted withdrawal of a duty seat is judged under both
/// counts. (b) the members' recall ends it; (c) the holder's own key is no
/// voice; (d) a single voice that meets neither leaves the seat standing and
/// the duty read decided.
async fn run_counts(dsn: &str) {
    let a = person(dsn).await;
    let b = person(dsn).await;
    let k = person(dsn).await;
    let l = person(dsn).await;
    let m = person(dsn).await;
    let e = &a.engine;
    let at = now_ms();
    let (room_id, head, st) = confer(&[&a, &b, &k, &l, &m], &k, at).await;

    // (d) one member's voice meets neither count.
    let w = counted_withdraw(&l.pen, &st, Some(&head), at + 10).expect("draft");
    let wl = sign(&l, &w).await;
    put(e, &wl, "L's withdrawal").await;
    must!(
        holds(e, &room_id, &k).await,
        "one voice leaves K's seat standing"
    );
    must!(
        holds(e, &room_id, &a).await && holds(e, &room_id, &b).await,
        "the duty read is decided: A and B hold"
    );
    // (c) the holder's own voice is no voice: K and L are not a majority of
    // anything that counts.
    let wk = sign(&k, &further_voice(&wl, &k.pen).unwrap()).await;
    put(e, &wk, "K's own voice").await;
    must!(
        holds(e, &room_id, &k).await,
        "the holder's own voice does not end its seat"
    );
    // (b) the members' recall: more than 2/3 of the roster less K (A, B, L,
    // M: three of four), none of them a majority of the other holders alone.
    let wm = sign(&m, &further_voice(&wl, &m.pen).unwrap()).await;
    put(e, &wm, "M's voice").await;
    must!(
        holds(e, &room_id, &k).await,
        "L, K and M: two voices that count of four: not yet"
    );
    let wa = sign(&a, &further_voice(&wl, &a.pen).unwrap()).await;
    put(e, &wa, "A's voice").await;
    must!(
        !holds(e, &room_id, &k).await,
        "the members' recall (L, M, A) ends K's seat"
    );
    must!(
        holds(e, &room_id, &a).await && holds(e, &room_id, &b).await,
        "A and B are unchanged"
    );
}

async fn run(dsn: &str) {
    let a = person(dsn).await;
    let b = person(dsn).await;
    let k = person(dsn).await;
    let l = person(dsn).await;
    let e = &a.engine;
    let dir = e.federation_directory();
    let (room_id, head) = room(&[&a, &b, &k, &l], &[0, 1]).await;
    let at = now_ms();

    // 0. The founding record seats its two holders, equals; nobody else.
    must!(
        holds(e, &room_id, &a).await && holds(e, &room_id, &b).await,
        "founders hold"
    );
    must!(!holds(e, &room_id, &k).await, "a member who holds no duty");
    let all = match duty_holders(dir.as_ref(), &room_id).await {
        Ok(h) => h,
        Err(err) => panic!("panicked-detail: duty_holders: {err}"),
    };
    must!(
        all["moderate"].len() == 2 && all["slash"].is_empty(),
        "{all:?}"
    );

    // 1. The producer refuses what the seat does not carry.
    for bad in ["consent_revocation", "license", "grant", "infra:attest", ""] {
        let err = conferral(&a, &k, &room_id, &head, bad, at).unwrap_err();
        must!(err.contains(DELEGATION_SCOPE_OUT_OF_ROLE), "{bad:?}: {err}");
    }
    must!(
        conferral(&a, &k, "not-a-room", &head, "moderate", at).is_err(),
        "a room that is no group id"
    );

    // 2. Two holders confer; without the new holder's own statement nobody
    //    holds a duty they did not accept.
    let d = conferral(&a, &k, &room_id, &head, "moderate", at).expect("draft");
    let st = sign(&a, &d).await;
    put(e, &st, "holder A's voice").await;
    must!(
        !holds(e, &room_id, &k).await,
        "one of two holders confers nothing"
    );
    let vb = sign(&b, &further_voice(&st, &b.pen).unwrap()).await;
    put(e, &vb, "holder B's voice").await;
    must!(
        !holds(e, &room_id, &k).await,
        "a majority of holders without the delegate's own statement seats no one"
    );
    let vk = sign(&k, &further_voice(&st, &k.pen).unwrap()).await;
    put(e, &vk, "the delegate's acceptance").await;
    must!(
        holds(e, &room_id, &k).await,
        "conferred by both holders, accepted: K holds moderate"
    );

    // 3. A lone holder's conferral while two hold concludes nothing.
    let d2 = conferral(&a, &l, &room_id, &head, "moderate", at + 1).expect("draft");
    let st2 = sign(&a, &d2).await;
    put(e, &st2, "A alone").await;
    let vl = sign(&l, &further_voice(&st2, &l.pen).unwrap()).await;
    put(e, &vl, "L's acceptance").await;
    must!(
        !holds(e, &room_id, &l).await,
        "one holder's conferral, accepted, while two or more hold: no seat"
    );

    // 4. The way back is a counted `withdraws` of the seat's `delegates_to`
    //    (CC 4.5.4 line (iv), CC 4.5.13). Kernel 0.6.26 judges it under both
    //    counts. The duty holders' count: a strict majority of the OTHER
    //    holders (A and B; K holds too, and is the one concerned). A's single
    //    voice ends nothing and leaves the duty read decided; A's and B's
    //    voices end K's seat; A and B are unchanged.
    let w = counted_withdraw(&a.pen, &st, Some(&head), at + 10).expect("withdraw draft");
    let wa = sign(&a, &w).await;
    put(e, &wa, "A's withdrawal").await;
    must!(
        holds(e, &room_id, &k).await,
        "K still holds after A's single voice"
    );
    must!(
        holds(e, &room_id, &a).await && holds(e, &room_id, &b).await,
        "A and B are unchanged"
    );
    let wb = sign(&b, &further_voice(&wa, &b.pen).unwrap()).await;
    put(e, &wb, "B's voice on the withdrawal").await;
    {
        let wr = ciris_persist::federation::edition2::names::RowId::of_statement(&wa).unwrap();
        let rr = ciris_persist::ask::seats::row_reading(dir.as_ref(), &wr).await;
        println!("test DIAG withdraw row_reading {rr:?} ... FAILED");
    }
    must!(
        !holds(e, &room_id, &k).await,
        "with A's and B's voices (a strict majority of the other holders) K's seat ends"
    );
    must!(
        holds(e, &room_id, &a).await && holds(e, &room_id, &b).await,
        "A and B are unchanged"
    );

    // 5. A room of one duty holder: the lone holder confers alone, with the
    //    new holder's acceptance.
    let (solo, solo_head) = room(&[&a, &l], &[0]).await;
    must!(
        holds(e, &solo, &a).await && !holds(e, &solo, &l).await,
        "the lone holder"
    );
    let d3 = conferral(&a, &l, &solo, &solo_head, "moderate", at + 20).expect("draft");
    let s3 = sign(&a, &d3).await;
    put(e, &s3, "the lone holder's conferral").await;
    must!(!holds(e, &solo, &l).await, "no acceptance, no seat");
    let v3 = sign(&l, &further_voice(&s3, &l.pen).unwrap()).await;
    put(e, &v3, "the new holder's acceptance").await;
    must!(
        holds(e, &solo, &l).await,
        "the lone holder confers alone with the acceptance"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_duty_seat_is_conferred_and_withdrawn_by_the_holders() {
    run("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_duty_seat_is_conferred_and_withdrawn_by_the_holders() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_duty_seat_is_ended_by_either_count() {
    run_counts("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_duty_seat_is_ended_by_either_count() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run_counts(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
