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
    counted_withdraw, duty_conferral, found_room, further_voice, key_record, occurrence,
    BindingScope, DutyConferral, Founder, Founding, GroupKind, KeyRecord, Occurrence,
    OccurrenceKind, Pen, DELEGATION_SCOPE_OUT_OF_ROLE,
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
    key: ciris_crypto::composite::CompositePublicKey,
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
        key,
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
    room_declaring(ps, holders, &[]).await
}

/// `draft`, a version of a room's record, with `policy.duties` stated.
fn declaring(by: &Person, room: &str, draft: &Draft, duties: &[&str]) -> Draft {
    use ciris_persist::federation::edition2::emit::{draft_row, sorted_map};
    use ciris_verify_core::cde::{self, Value};
    let t = |s: &str| Value::Text(s.to_owned());
    let Value::Map(mut m) = cde::decode(&draft.payload).expect("payload") else {
        panic!("a payload is a map");
    };
    let mut names: Vec<Value> = duties.iter().map(|d| t(d)).collect();
    names.sort_by_key(cde::encode);
    m.retain(|(k, _)| k.as_text() != Some("policy"));
    m.push((
        t("policy"),
        sorted_map(vec![(t("duties"), Value::Array(names))]),
    ));
    draft_row(
        &by.pen.kid,
        &by.pen.iss,
        room,
        "scores",
        "group:roster",
        &sorted_map(m),
    )
    .expect("draft")
}

/// [`room`], its founding record declaring `declares` as `policy.duties`.
async fn room_declaring(
    ps: &[&Person],
    holders: &[usize],
    declares: &[&str],
) -> (String, [u8; 32]) {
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
    // A declared duty is held from the founding (CC 4.5.4).
    let mut duties: Vec<(&str, &[&str])> = vec![("moderate", &hs)];
    duties.extend(declares.iter().map(|d| (*d, hs.as_slice())));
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
    let draft = if declares.is_empty() {
        founded.draft
    } else {
        declaring(ps[0], &founded.group, &founded.draft, declares)
    };
    let first = sign(ps[0], &draft).await;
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
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        },
    )
    .map_err(|e| e.to_string())
}

/// The row a withdrawal names as its head: the conferral it ends, the newest
/// counted change over the room in its own past (every counted row names it).
fn conferral_row(statement: &[u8]) -> [u8; 32] {
    ciris_persist::federation::edition2::names::RowId::of_statement(statement)
        .expect("row id")
        .0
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
    let (room_id, _head, st) = confer(&[&a, &b, &k, &l, &m], &k, at).await;

    // (d) one member's voice meets neither count.
    let w = counted_withdraw(
        &l.pen,
        &st,
        Some(&conferral_row(&st)),
        at + 10,
        &ciris_persist::ask::produce::VoiceEntries::NoneCited,
    )
    .expect("draft");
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

/// (c) The holder concerned is its person: a second key of K's person is no
/// voice of the duty holders' withdrawal of K's seat, and K is not in its base.
async fn run_person(dsn: &str) {
    let a = person(dsn).await;
    let b = person(dsn).await;
    let k = person(dsn).await;
    let l = person(dsn).await;
    let d = person(dsn).await;
    let e = &a.engine;
    let at = now_ms();
    let (room_id, _head, st) = confer(&[&a, &b, &k, &l], &k, at).await;

    // D is a second key of K's person: K's record is its head, D's record is
    // issued by K, K adds it and D voices the add.
    let khead =
        ciris_persist::federation::edition2::names::RowId::of_statement(&k.record).expect("row id");
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&k.pen.iss),
    })
    .expect("device record");
    let rec_st = sign(&d, &rec).await;
    put(e, &rec_st, "the device's record").await;
    let add = occurrence(
        &k.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &k.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &khead.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence");
    let add_st = sign(&k, &add).await;
    put(e, &add_st, "K's add of its device").await;
    let add_voice = sign(&d, &further_voice(&add_st, &d.pen).unwrap()).await;
    put(e, &add_voice, "the device's voice on its add").await;

    // A withdraws K's seat; K's other key voices it: that is no voice.
    let w = counted_withdraw(
        &a.pen,
        &st,
        Some(&conferral_row(&st)),
        at + 10,
        &ciris_persist::ask::produce::VoiceEntries::NoneCited,
    )
    .expect("draft");
    let wa = sign(&a, &w).await;
    put(e, &wa, "A's withdrawal").await;
    let wd = sign(&d, &further_voice(&wa, &d.pen).unwrap()).await;
    put(e, &wd, "K's other key's voice").await;
    must!(
        holds(e, &room_id, &k).await,
        "a key of the holder's own person is no voice of the withdrawal"
    );
    must!(
        holds(e, &room_id, &a).await && holds(e, &room_id, &b).await,
        "the duty read is decided: A and B hold"
    );
    // B's voice is the strict majority of the other holders.
    let wb = sign(&b, &further_voice(&wa, &b.pen).unwrap()).await;
    put(e, &wb, "B's voice").await;
    must!(
        !holds(e, &room_id, &k).await,
        "A's and B's voices end K's seat"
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
    let w = counted_withdraw(
        &a.pen,
        &st,
        Some(&conferral_row(&st)),
        at + 10,
        &ciris_persist::ask::produce::VoiceEntries::NoneCited,
    )
    .expect("withdraw draft");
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

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_holder_concerned_is_its_person() {
    run_person("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_holder_concerned_is_its_person() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run_person(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// A counted withdrawal with no `head` derives it from the target: the
/// conferral's own row id. It then concludes under the same counts as the
/// explicit head (A and B, a strict majority of the other holders).
async fn run_none_head(dsn: &str) {
    let a = person(dsn).await;
    let b = person(dsn).await;
    let k = person(dsn).await;
    let l = person(dsn).await;
    let e = &a.engine;
    let at = now_ms();
    let (room_id, _head, st) = confer(&[&a, &b, &k, &l], &k, at).await;
    let implicit = counted_withdraw(
        &a.pen,
        &st,
        None,
        at + 10,
        &ciris_persist::ask::produce::VoiceEntries::NoneCited,
    )
    .expect("draft");
    let explicit = counted_withdraw(
        &a.pen,
        &st,
        Some(&conferral_row(&st)),
        at + 10,
        &ciris_persist::ask::produce::VoiceEntries::NoneCited,
    )
    .expect("draft");
    let wa = sign(&a, &implicit).await;
    assert_eq!(
        conferral_row(&wa),
        conferral_row(&sign(&a, &explicit).await),
        "a None head is the explicit head: one payload, one row id"
    );
    put(e, &wa, "A's withdrawal, no head").await;
    must!(
        holds(e, &room_id, &k).await,
        "one voice leaves K's seat standing"
    );
    let wb = sign(&b, &further_voice(&wa, &b.pen).unwrap()).await;
    put(e, &wb, "B's voice").await;
    must!(
        !holds(e, &room_id, &k).await,
        "A's and B's voices end K's seat, with no head given"
    );
    must!(
        holds(e, &room_id, &a).await && holds(e, &room_id, &b).await,
        "A and B are unchanged"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_none_head_withdrawal_of_a_duty_seat_concludes() {
    run_none_head("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_none_head_withdrawal_of_a_duty_seat_concludes() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run_none_head(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// A delegation of `scope` over the room, authored by `by` alone, with or
/// without the seat it stands under (`refs.also.under`).
fn authored(
    by: &Person,
    to: &Person,
    room: &str,
    head: &[u8; 32],
    under: Option<&[u8; 32]>,
    scope: &str,
    at: u64,
) -> Draft {
    use ciris_persist::federation::edition2::emit::{draft_row, sorted_map, DELEGATES_TO_FAMILY};
    use ciris_verify_core::cde::Value;
    use ciris_verify_core::edition2::row_ref;
    let t = |s: &str| Value::Text(s.to_owned());
    let mut refs = vec![(t("head"), row_ref(head))];
    if let Some(u) = under {
        let also = sorted_map(vec![(t("under"), Value::Array(vec![row_ref(u)]))]);
        refs.push((t("also"), also));
    }
    let payload = sorted_map(vec![
        (t("dimension"), t("self:delegates_to:v1")),
        (t("asserted_at"), Value::Uint(at)),
        (t("author"), t(&by.pen.iss)),
        (t("scope"), Value::Array(vec![t(scope)])),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(room)),
        (t("refs"), sorted_map(refs)),
    ]);
    draft_row(
        &by.pen.kid,
        &by.pen.iss,
        &to.pen.iss,
        "delegates_to",
        DELEGATES_TO_FAMILY,
        &payload,
    )
    .expect("draft")
}

/// CC 4.5.5: a deputy's edge, a duty delegated under a seat the row names,
/// seats nobody, accepted or not. The same delegation that names no seat is a
/// conferral, and the lone holder's counted conferral still seats.
async fn run_deputy(dsn: &str) {
    // The record's presenting signer is one of its founders, whichever: some
    // rooms are founded by the duty holder's key and some are not.
    for i in 0..4u64 {
        let (a, k, l) = (person(dsn).await, person(dsn).await, person(dsn).await);
        let e = &a.engine;
        let (room_id, head) = room(&[&a, &k, &l], &[0]).await;
        let at = now_ms();
        let st = sign(
            &a,
            &authored(&a, &k, &room_id, &head, Some(&head), "moderate", at + i),
        )
        .await;
        put(e, &st, "the deputy's edge").await;
        must!(!holds(e, &room_id, &k).await, "a deputy holds no seat");
        let v = sign(&k, &further_voice(&st, &k.pen).unwrap()).await;
        put(e, &v, "the deputy's own statement").await;
        must!(
            !holds(e, &room_id, &k).await,
            "a deputy who accepted holds no seat either"
        );
        must!(holds(e, &room_id, &a).await, "A holds as before");

        // The way to a seat: the conferral, by the lone holder alone.
        let d = conferral(&a, &k, &room_id, &head, "moderate", at + 10).expect("draft");
        let st = sign(&a, &d).await;
        put(e, &st, "the conferral").await;
        let v = sign(&k, &further_voice(&st, &k.pen).unwrap()).await;
        put(e, &v, "the acceptance").await;
        must!(holds(e, &room_id, &k).await, "the conferral seats K");
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_deputys_edge_seats_nobody() {
    run_deputy("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_deputys_edge_seats_nobody() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run_deputy(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// CC 4.5.13: a room's duties are declared by its record's FIRST version
/// alone. An edge for `greet`, which a later version declares, is presented the
/// same with that version and without it, in both orders of arrival, and so is
/// one signed over it. Where the founding declares `greet`, the edge is a
/// deputy's and no seat act; an `infra:*` name there declares no duty.
async fn run_declared_later(dsn: &str) {
    use ciris_persist::ask::produce::{roster_version, RecordChange, RoomVoice, RosterMember};
    use ciris_persist::ask::seats::presented_over;
    use ciris_persist::federation::edition2::names::RowId;
    use ciris_persist::present::k5::seat::{Conf, SeatKind};

    let (a, k) = (person(dsn).await, person(dsn).await);
    let (room_id, head) = room(&[&a, &k], &[0]).await;
    let founding = a
        .engine
        .federation_directory()
        .edition2_voices(&RowId(head))
        .await
        .expect("the founding record");
    let at = now_ms();
    let id = |st: &[u8]| RowId::of_statement(st).expect("row id");
    let edge = |head: [u8; 32], n: u64| authored(&a, &k, &room_id, &head, Some(&head), "greet", n);
    let before = sign(&a, &edge(head, at)).await;

    // The next version, declaring `greet`.
    let members: Vec<RosterMember> = [&a, &k]
        .iter()
        .map(|p| RosterMember {
            key: p.pen.iss.clone(),
            joined_at_ms: 1_000,
            role: None,
        })
        .collect();
    let v2 = roster_version(
        &a.pen,
        &RecordChange {
            head_statement: &founding[0],
            members: &members,
            name: None,
            consensus_protocol: None,
            asserted_at_ms: at + 1,
            voice: RoomVoice::Public,
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            mls: None,
            past: &[],
        },
    )
    .expect("the next version");
    let v2 = declaring(&a, &room_id, &v2, &["greet"]);
    let v2 = sign(&a, &v2).await;
    let after = sign(&a, &edge(id(&v2).0, at + 2)).await;

    for later_first in [false, true] {
        let store = person(dsn).await.engine;
        for st in [&a.record, &k.record].into_iter().chain(&founding) {
            put(&store, st, "the room").await;
        }
        let dir = store.federation_directory();
        let shape = |rows: Vec<RowId>, of: RowId| {
            let dir = dir.clone();
            async move {
                let p = presented_over(dir.as_ref(), rows, vec![])
                    .await
                    .expect("presented");
                let r = p.rows().iter().find(|r| r.id == of).expect("the edge");
                (r.seat.kind, r.seat.conf, r.seat.scope.clone())
            }
        };
        let seat = (SeatKind::Offer, Some(Conf::Own), Some("greet".to_owned()));
        if later_first {
            put(&store, &v2, "the later version").await;
            put(&store, &before, "the edge").await;
        } else {
            put(&store, &before, "the edge").await;
            must!(
                shape(vec![id(&before)], id(&before)).await == seat,
                "the later version is not held"
            );
            put(&store, &v2, "the later version").await;
        }
        put(&store, &after, "the edge over the later version").await;
        for rows in [
            vec![id(&before)],
            vec![id(&before), id(&v2)],
            vec![id(&before), id(&v2), id(&after)],
        ] {
            let got = shape(rows.clone(), id(&before)).await;
            must!(got == seat, "later first {later_first}, {rows:?}: {got:?}");
        }
        let got = shape(vec![id(&after)], id(&after)).await;
        must!(got == seat, "a later version declares no duty: {got:?}");
    }

    // The founding declares it.
    let e = &a.engine;
    for (scope, want) in [
        ("greet", (SeatKind::Other, None, None)),
        (
            "infra:serve",
            (
                SeatKind::Offer,
                Some(Conf::Own),
                Some("infra:serve".to_owned()),
            ),
        ),
    ] {
        let (room_id, head) = room_declaring(&[&a, &k], &[0], &["greet", "infra:serve"]).await;
        let st = sign(
            &a,
            &authored(&a, &k, &room_id, &head, Some(&head), scope, at),
        )
        .await;
        put(e, &st, "the edge").await;
        let p = presented_over(e.federation_directory().as_ref(), vec![id(&st)], vec![])
            .await
            .expect("presented");
        let r = p.rows().iter().find(|r| r.id == id(&st)).expect("the edge");
        let got = (r.seat.kind, r.seat.conf, r.seat.scope.clone());
        must!(got == want, "{scope}, declared by the founding: {got:?}");
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_rooms_first_record_alone_declares_its_duties() {
    run_declared_later("sqlite::memory:").await;
}

/// The lone holder's own offer of the duty, with no seat named under it, is a
/// conferral: once accepted it seats wherever the holder's and the delegate's
/// own founding statements are held, whether the third founder's is or not, in
/// whatever order they came. It rested on whose statement presented the record, the
/// least id of those held.
async fn run_statements_held() {
    use ciris_persist::ask::rows::decode_statement;
    use ciris_persist::ask::seats::presented_over;
    use ciris_persist::federation::edition2::names::RowId;
    use ciris_persist::present::k5::seat::Conf;
    const DSN: &str = "sqlite::memory:";
    // A room whose record the holder's statement does not present.
    let (a, k, l, room_id, head, voices) = loop {
        let (a, k, l) = (person(DSN).await, person(DSN).await, person(DSN).await);
        let (room_id, head) = room(&[&a, &k, &l], &[0]).await;
        let mut v = a
            .engine
            .federation_directory()
            .edition2_voices(&RowId(head))
            .await
            .expect("the founding record");
        must!(v.len() == 3, "three founders sign");
        v.sort_by_key(|s| decode_statement(s).expect("a statement").statement_id);
        if decode_statement(&v[0]).expect("a statement").kid != a.pen.kid {
            break (a, k, l, room_id, head, v);
        }
    };
    let at = now_ms();
    let plain = sign(&a, &authored(&a, &l, &room_id, &head, None, "moderate", at)).await;
    let plain_yes = sign(&l, &further_voice(&plain, &l.pen).unwrap()).await;
    let edge = sign(
        &a,
        &authored(&a, &l, &room_id, &head, Some(&head), "moderate", at),
    )
    .await;
    let edge_yes = sign(&l, &further_voice(&edge, &l.pen).unwrap()).await;
    let shape = |e: &Engine, st: &[u8]| {
        let (dir, id) = (
            e.federation_directory(),
            RowId::of_statement(st).expect("id"),
        );
        async move {
            let p = presented_over(dir.as_ref(), vec![id], vec![])
                .await
                .expect("presented");
            let conf = p.rows().iter().find(|r| r.id == id).expect("the row");
            conf.seat.conf
        }
    };
    let records = [&a.record, &k.record, &l.record];
    for held in 1..8usize {
        let some: Vec<&Vec<u8>> = (0..3)
            .filter(|i| held & (1 << i) != 0)
            .map(|i| &voices[i])
            .collect();
        // The holder's own statement, and the delegate's: L is a founder too,
        // and a founder has a seat in the room by signing its record.
        let signed = |p: &Person| {
            some.iter()
                .any(|s| decode_statement(s).expect("a statement").kid == p.pen.kid)
        };
        let both = signed(&a) && signed(&l);
        for reversed in [false, true] {
            for (offer, yes, seats) in [(&plain, &plain_yes, true), (&edge, &edge_yes, false)] {
                let what = format!("held {held:03b}, reversed {reversed}, seats {seats}");
                let store = person(DSN).await.engine;
                let mut rows: Vec<&Vec<u8>> = records.to_vec();
                if reversed {
                    rows.extend([yes, offer]);
                    rows.extend(some.iter().rev());
                } else {
                    rows.extend(some.iter());
                    rows.extend([offer, yes]);
                }
                for st in rows {
                    put(&store, st, "a row").await;
                }
                must!(
                    holds(&store, &room_id, &l).await == (seats && both),
                    "{what}"
                );
                must!(
                    shape(&store, offer).await == seats.then_some(Conf::Own),
                    "{what}: the shape is the row's own"
                );
                // The rest arrives: every store answers alike.
                for st in &voices {
                    put(&store, st, "a founder's statement").await;
                }
                must!(
                    holds(&store, &room_id, &l).await == seats,
                    "{what}, then all"
                );
                must!(
                    shape(&store, offer).await == seats.then_some(Conf::Own),
                    "{what}, then all: the shape is the same"
                );
            }
        }
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_conferral_does_not_rest_on_which_founders_statements_are_held() {
    Box::pin(run_statements_held()).await;
}
