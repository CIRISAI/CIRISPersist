//! v62.10.0 — the three rows Server 0.6.10 writes, each as a producer:
//! `ask::produce::{session_claim, device_grant}`. Each row is
//! produced, signed by its key, passed by Verify's family check, landed
//! through the statement door and read back by the read its consumer uses; a
//! wrong signer is refused or concludes nothing. On sqlite, and on postgres
//! when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::in_force::{
    device_grants_by, device_grants_to, handler_for, session_holder,
};
use ciris_persist::ask::produce::{
    claim_withdraw, config_set, counted_withdraw, device_grant, found_room, further_voice,
    session_claim, BindingScope, ClaimScope, ConfigSet, DeviceGrant, Founder, Founding, GroupKind,
    Pen, RoomVoice, SessionClaimFacts, DELEGATION_SCOPE_OUT_OF_ROLE, SESSION_LEASE_MAX_MS,
};
use ciris_persist::ask::rows::{decode_statement, load_row, rows_about_in_family, Loaded};
use ciris_persist::ask::seats::AskError;
use ciris_persist::ask::withdrawals::{withdrawals_naming, withdrawn_held};
use ciris_persist::federation::edition2::emit::{
    draft_row, family_of_dimension, key_record_draft, sorted_map, Draft, DELEGATES_TO_FAMILY,
};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::session_claim::SESSION_CLAIM_DIMENSION;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::{row_ref, Digest32};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

// A failure's detail rides on one line containing "panicked", the line the
// probe's log filter keeps.
macro_rules! must {
    ($c:expr) => {
        if !($c) {
            panic!("panicked-detail: assertion failed");
        }
    };
    ($c:expr, $($a:tt)+) => {
        if !($c) {
            panic!("panicked-detail: {}", format!($($a)+).replace('\n', " "));
        }
    };
}

macro_rules! must_eq {
    ($l:expr, $r:expr) => {{
        match (&$l, &$r) {
            (l, r) => {
                if l != r {
                    panic!("panicked-detail: left={:?} right={:?}", l, r);
                }
            }
        }
    }};
    ($l:expr, $r:expr, $($a:tt)+) => {{
        match (&$l, &$r) {
            (l, r) => {
                if l != r {
                    panic!(
                        "panicked-detail: left={:?} right={:?} {}",
                        l,
                        r,
                        format!($($a)+).replace('\n', " ")
                    );
                }
            }
        }
    }};
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: [u8; 32], dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "server-writes").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("server-writes-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("server-writes".into()),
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

/// A seed no other person of any test in this binary shares.
fn seed(tag: u8, who: u8, dsn_distinct: &[u8; 32]) -> [u8; 32] {
    let mut s = *dsn_distinct;
    s[0] = tag;
    s[1] = who;
    s
}

fn directory(people: &[&Person]) -> KeyRecordDirectory {
    let mut kd = KeyRecordDirectory::new();
    for p in people {
        kd.insert(p.record.clone()).expect("record filed");
    }
    kd
}

fn check(statement: &[u8], kd: &KeyRecordDirectory, act: Act) -> FamilyVerdict {
    let ctx = SelectContext {
        act: Some(act),
        identity: Some(vec!["user".into()]),
        ..SelectContext::default()
    };
    verify_row_in_family_with(statement, kd, &VendoredFamilyModel, &ctx)
}

fn valid(what: &str, statement: &[u8], kd: &KeyRecordDirectory, act: Act) -> Digest32 {
    match check(statement, kd, act) {
        FamilyVerdict::Valid { row, .. } => row.row_id,
        FamilyVerdict::Waiting(m) => {
            panic!("panicked-detail: {what}: Verify says Waiting on {m:?}")
        }
        FamilyVerdict::Invalid(i) => panic!(
            "panicked-detail: {what}: Verify says Invalid: {}",
            format!("{i:?}").replace('\n', " ")
        ),
        FamilyVerdict::FamilyInvalid(f) => panic!(
            "panicked-detail: {what}: Verify says FamilyInvalid: {}",
            format!("{f:?}").replace('\n', " ")
        ),
    }
}

fn is_valid(v: &FamilyVerdict) -> bool {
    matches!(v, FamilyVerdict::Valid { .. })
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

fn payload_of(d: &Draft) -> Value {
    cde::decode(&d.payload).expect("payload decodes")
}

fn text(p: &Value, m: &str) -> Option<String> {
    p.get_text(m).and_then(Value::as_text).map(str::to_owned)
}

fn row_of(statement: &[u8]) -> RowId {
    RowId::of_statement(statement).expect("a row statement")
}

async fn land(e: &Engine, statement: &[u8]) -> StatementOutcome {
    e.put_edition2_statement(statement, None)
        .await
        .expect("landed")
}

/// A statement's payload re-drafted with `author` replaced, signed-for by
/// `pen` about `sub`: a row whose stated author is not its signer.
fn redraft_authored(statement: &[u8], pen: &Pen, sub: &str, author: &str) -> Draft {
    let a = decode_statement(statement).expect("decodes");
    let Value::Map(m) = a.payload else {
        panic!("payload is a map")
    };
    let m: Vec<(Value, Value)> = m
        .into_iter()
        .map(|(k, v)| {
            if k.as_text() == Some("author") {
                (k, Value::Text(author.to_owned()))
            } else {
                (k, v)
            }
        })
        .collect();
    draft_row(
        &pen.kid,
        &pen.iss,
        sub,
        &a.row_type,
        &a.family,
        &sorted_map(m),
    )
    .expect("redraft")
}

/// A statement's payload re-drafted with the members of `set` replaced,
/// signed-for by `pen` about `sub`.
fn redraft_with(statement: &[u8], pen: &Pen, sub: &str, set: &[(&str, Value)]) -> Draft {
    let a = decode_statement(statement).expect("decodes");
    let Value::Map(m) = a.payload else {
        panic!("payload is a map")
    };
    let mut m: Vec<(Value, Value)> = m
        .into_iter()
        .filter(|(k, _)| !set.iter().any(|(n, _)| k.as_text() == Some(*n)))
        .collect();
    for (n, v) in set {
        m.push((Value::Text((*n).to_owned()), v.clone()));
    }
    draft_row(
        &pen.kid,
        &pen.iss,
        sub,
        &a.row_type,
        &a.family,
        &sorted_map(m),
    )
    .expect("redraft")
}

/// A public community room `who` founds on `e`: its group id.
async fn public_room(e: &Engine, who: &Person) -> String {
    let nonce: [u8; 32] = {
        let mut b = [0u8; 32];
        b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        b
    };
    let founders = [Founder {
        key: who.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [who.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holders)];
    let f = found_room(
        &who.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "sessions",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("room draft");
    let st = who.engine.sign_draft(&f.draft).await.expect("sign");
    e.put_edition2_statement(&st, None)
        .await
        .expect("room founded");
    f.group
}

/// The claims `iss` holds, read from the held rows: `(row, community,
/// session, claimed_at_ms, valid_until_ms)`.
async fn held_claims(e: &Engine, iss: &str) -> Vec<(RowId, String, String, u64, u64)> {
    let dir = e.federation_directory();
    let family = family_of_dimension(SESSION_CLAIM_DIMENSION).expect("session family");
    let mut out = Vec::new();
    for row in rows_about_in_family(dir.as_ref(), &family, iss)
        .await
        .unwrap()
    {
        let st = dir.edition2_voices(&row).await.unwrap().remove(0);
        let a = decode_statement(&st).unwrap();
        if a.row_type != "scores" {
            continue;
        }
        out.push((
            row,
            text(&a.payload, "community_id").unwrap(),
            text(&a.payload, "session_id").unwrap(),
            a.payload
                .get_text("claimed_at")
                .and_then(Value::as_u64)
                .unwrap(),
            a.payload
                .get_text("valid_until")
                .and_then(Value::as_u64)
                .unwrap(),
        ));
    }
    out
}

async fn run_session(dsn: &str, sd: [u8; 32]) {
    let p = person(seed(0x10, 1, &sd), dsn).await;
    let other = person(seed(0x10, 2, &sd), dsn).await;
    let e = &p.engine;
    for r in [&p, &other] {
        e.put_edition2_statement(&r.record, None)
            .await
            .expect("key record kept");
    }
    let kd = directory(&[&p, &other]);
    let dir = e.federation_directory();
    let family = family_of_dimension(SESSION_CLAIM_DIMENSION).expect("session family");
    let room = public_room(e, &p).await;
    let claimed = now_ms() - 30_000;
    let facts = |valid_until: u64| SessionClaimFacts {
        community_id: &room,
        session_id: "session-1",
        claimed_at_ms: claimed,
        valid_until_ms: valid_until,
        replaces: None,
        voice: RoomVoice::Public,
        asserted_at_ms: claimed,
    };

    // 1. A claim is the occurrence's self-report, placed in the room it keys.
    let d = session_claim(&p.pen, &facts(claimed + 120_000)).expect("draft");
    let pl = payload_of(&d);
    must_eq!(text(&pl, "author").as_deref(), Some(p.pen.iss.as_str()));
    must_eq!(text(&pl, "cohort_scope").as_deref(), Some("community"));
    must_eq!(text(&pl, "community_id").as_deref(), Some(room.as_str()));
    let st1 = e.sign_draft(&d).await.unwrap();
    let row1 = valid("session claim", &st1, &kd, Act::Own);
    let out = land(e, &st1).await;
    must!(
        matches!(out, StatementOutcome::Row { row_id, new: true } if row_id.0 == row1),
        "{out:?}"
    );
    let a = decode_statement(&st1).unwrap();
    must_eq!(a.row_type, "scores");
    must_eq!(a.iss, p.pen.iss);
    must_eq!(a.sub, p.pen.iss, "a claim is about the occurrence itself");

    // 2. It reads back: the room, the session, the instants.
    let held = held_claims(e, &p.pen.iss).await;
    must_eq!(held.len(), 1, "one claim read back");
    must_eq!(
        (held[0].1.as_str(), held[0].2.as_str(), held[0].3, held[0].4),
        (room.as_str(), "session-1", claimed, claimed + 120_000)
    );
    must_eq!(
        rows_about_in_family(dir.as_ref(), &family, &p.pen.iss)
            .await
            .unwrap(),
        vec![RowId(row1)]
    );

    // 2b. The read that answers "who handles this session": the claim is in
    //     force inside its lease and lapsed after it.
    let me = [p.pen.iss.as_str()];
    let who = |at: u64| session_holder(dir.as_ref(), &me, &room, "session-1", at);
    let held_by = who(claimed + 10_000).await.unwrap();
    must_eq!(
        held_by.as_ref().map(|c| c.occurrence_key_id.as_str()),
        Some(p.pen.iss.as_str())
    );
    must!(
        who(claimed + 120_000).await.unwrap().is_none(),
        "lease lapsed"
    );
    must!(
        session_holder(
            dir.as_ref(),
            &me,
            &room,
            "another-session",
            claimed + 10_000
        )
        .await
        .unwrap()
        .is_none(),
        "a claim holds one session"
    );
    let via_identity = handler_for(
        dir.as_ref(),
        &p.pen.iss,
        &room,
        "session-1",
        claimed + 10_000,
    )
    .await
    .unwrap();
    must_eq!(
        via_identity.map(|c| c.occurrence_key_id),
        Some(p.pen.iss.clone())
    );

    // 3. The producer refuses a claim the family would not take.
    must!(session_claim(&p.pen, &facts(claimed)).is_err(), "no lease");
    must!(
        session_claim(&p.pen, &facts(claimed + SESSION_LEASE_MAX_MS + 1)).is_err(),
        "a lease past a day"
    );
    session_claim(&p.pen, &facts(claimed + SESSION_LEASE_MAX_MS)).expect("exactly a day");
    let mut f = facts(claimed + 1);
    f.session_id = "";
    must!(session_claim(&p.pen, &f).is_err(), "no session");
    for bad in ["", "not-a-room", other.pen.iss.as_str()] {
        let mut f = facts(claimed + 1);
        f.community_id = bad;
        must!(session_claim(&p.pen, &f).is_err(), "community {bad:?}");
    }

    // 4. A renewal keeps `claimed_at`, extends `valid_until`, and names the
    //    claim it replaces; only the signer's own claim can be replaced.
    let mut f2 = facts(claimed + 240_000);
    f2.replaces = Some(st1.as_slice());
    let d2 = session_claim(&p.pen, &f2).expect("renewal draft");
    let st2 = e.sign_draft(&d2).await.unwrap();
    let row2 = valid("renewal", &st2, &kd, Act::Own);
    land(e, &st2).await;
    must!(row1 != row2);
    must!(dir
        .edition2_rows_naming(&RowId(row1), "target")
        .await
        .unwrap()
        .contains(&RowId(row2)));
    let theirs = session_claim(&other.pen, &facts(claimed + 120_000)).unwrap();
    let theirs = other.engine.sign_draft(&theirs).await.unwrap();
    let mut f3 = facts(claimed + 240_000);
    f3.replaces = Some(theirs.as_slice());
    must!(
        session_claim(&p.pen, &f3).is_err(),
        "a claim replaces only its own signer's"
    );

    // 4b. The renewal replaces the claim: where the first lease has lapsed
    //     the renewal's still holds the session, and its claim time is the
    //     first's.
    let renewed = who(claimed + 150_000).await.unwrap();
    must_eq!(
        renewed.map(|c| (c.occurrence_key_id, c.claimed_at.timestamp_millis())),
        Some((p.pen.iss.clone(), i64::try_from(claimed).unwrap()))
    );
    must!(
        who(claimed + 240_000).await.unwrap().is_none(),
        "renewal lapsed"
    );

    // 5. The way back: the occurrence withdraws its claim.
    let w = claim_withdraw(&p.pen, &st2, None, now_ms()).expect("withdraw draft");
    must_eq!(
        text(&payload_of(&w), "community_id").as_deref(),
        Some(room.as_str()),
        "a withdrawal is placed as the claim it ends"
    );
    let wst = e.sign_draft(&w).await.unwrap();
    valid("withdrawal", &wst, &kd, Act::Own);
    land(e, &wst).await;
    let Loaded::Row(r2) = load_row(dir.as_ref(), &RowId(row2)).await.unwrap() else {
        panic!("the renewal is held")
    };
    must_eq!(
        withdrawals_naming(dir.as_ref(), &RowId(row2))
            .await
            .unwrap()
            .len(),
        1
    );
    must!(
        matches!(withdrawn_held(dir.as_ref(), &r2).await, Ok(Ok(Some(_)))),
        "the author's withdrawal ends the claim"
    );

    must!(
        who(claimed + 150_000).await.unwrap().is_none(),
        "a withdrawn claim holds nothing"
    );
    must!(
        who(claimed + 10_000).await.unwrap().is_none(),
        "the replaced claim is not revived by the withdrawal of its renewal"
    );

    // 6. A wrong signer cannot end it: another key's withdrawal is refused or
    //    concludes nothing.
    let Loaded::Row(r1) = load_row(dir.as_ref(), &RowId(row1)).await.unwrap() else {
        panic!("the first claim is held")
    };
    let bad = claim_withdraw(&other.pen, &st1, None, now_ms()).unwrap();
    let bst = other.engine.sign_draft(&bad).await.unwrap();
    match e.put_edition2_statement(&bst, None).await {
        Err(err) => println!("a stranger's withdrawal refused at the door: {err}"),
        Ok(o) => {
            println!("a stranger's withdrawal held: {o:?}");
            must!(
                matches!(withdrawn_held(dir.as_ref(), &r1).await, Ok(Ok(None))),
                "a stranger's withdrawal ends nothing"
            );
        }
    }

    // 7. Competing occurrences: two occurrences claim one session; the
    //    EARLIEST `claimed_at` holds it, whichever was written first.
    let now = now_ms();
    let mut late = facts(now + 3_600_000);
    late.session_id = "session-2";
    late.claimed_at_ms = now - 1_000;
    late.asserted_at_ms = now - 1_000;
    let late_st = e
        .sign_draft(&session_claim(&p.pen, &late).unwrap())
        .await
        .unwrap();
    valid("late claim", &late_st, &kd, Act::Own);
    land(e, &late_st).await;
    let mut early = facts(now + 3_600_000);
    early.session_id = "session-2";
    early.claimed_at_ms = now - 9_000;
    early.asserted_at_ms = now - 9_000;
    let early_st = other
        .engine
        .sign_draft(&session_claim(&other.pen, &early).unwrap())
        .await
        .unwrap();
    valid("early claim", &early_st, &kd, Act::Own);
    land(e, &early_st).await;
    let both = [p.pen.iss.as_str(), other.pen.iss.as_str()];
    let won = session_holder(dir.as_ref(), &both, &room, "session-2", now)
        .await
        .unwrap();
    must_eq!(
        won.map(|c| c.occurrence_key_id),
        Some(other.pen.iss.clone()),
        "the earliest claim holds the session"
    );

    // 8. A lease read in MILLISECONDS: a claim stated a few hundred ms past a
    //    day is no claim (the producer refuses it; plant it as a row).
    let lawful = now - 1_000;
    let early_start = now - 50_000;
    let long = redraft_with(
        &late_st,
        &p.pen,
        &p.pen.iss,
        &[
            ("claimed_at", Value::Uint(early_start)),
            (
                "valid_until",
                Value::Uint(early_start + SESSION_LEASE_MAX_MS + 500),
            ),
        ],
    );
    let long = p.engine.sign_draft(&long).await.unwrap();
    let planted = e.put_edition2_statement(&long, None).await;
    println!("an over-long lease at the door: {planted:?}");
    let only_p = [p.pen.iss.as_str()];
    let held_p = session_holder(dir.as_ref(), &only_p, &room, "session-2", now)
        .await
        .unwrap();
    must_eq!(
        held_p.map(|c| c.claimed_at.timestamp_millis()),
        Some(i64::try_from(lawful).unwrap()),
        "p holds session-2 by its lawful claim; the over-long one adds nothing"
    );

    // 9. A renewal extends the lease past a day from the FIRST claim and keeps
    //    the session's place (provisional pending the Kernel's fold): p claims
    //    20 h ago, a rival claims 10 h ago, p renews now for a full day. At a
    //    reader's instant 21 h after p's first claim p holds the session; the
    //    renewal's own `claimed_at` (now) is no place.
    const H: u64 = 3_600_000;
    let t0 = now - 20 * H;
    let mut first = facts(t0 + 24 * H);
    first.session_id = "session-3";
    first.claimed_at_ms = t0;
    first.asserted_at_ms = t0;
    let first_st = p
        .engine
        .sign_draft(&session_claim(&p.pen, &first).unwrap())
        .await
        .unwrap();
    valid("first of the chain", &first_st, &kd, Act::Own);
    land(e, &first_st).await;
    let mut rival = facts(now - 10 * H + 24 * H);
    rival.session_id = "session-3";
    rival.claimed_at_ms = now - 10 * H;
    rival.asserted_at_ms = now - 10 * H;
    let rival_st = other
        .engine
        .sign_draft(&session_claim(&other.pen, &rival).unwrap())
        .await
        .unwrap();
    land(e, &rival_st).await;
    let mut renewal = facts(now + 24 * H);
    renewal.session_id = "session-3";
    renewal.claimed_at_ms = now;
    renewal.asserted_at_ms = now;
    renewal.replaces = Some(first_st.as_slice());
    let renewal_st = p
        .engine
        .sign_draft(&session_claim(&p.pen, &renewal).unwrap())
        .await
        .unwrap();
    valid("renewal 20 h on", &renewal_st, &kd, Act::Own);
    land(e, &renewal_st).await;
    let won = session_holder(dir.as_ref(), &both, &room, "session-3", now + H)
        .await
        .unwrap();
    must_eq!(
        won.as_ref().map(|c| c.occurrence_key_id.as_str()),
        Some(p.pen.iss.as_str()),
        "the renewal keeps the first claim's place against a rival claimed in between"
    );
    must_eq!(
        won.map(|c| c.claimed_at.timestamp_millis()),
        Some(i64::try_from(t0).unwrap()),
        "its place is the chain's first claimed_at"
    );
    let at_25h = session_holder(dir.as_ref(), &only_p, &room, "session-3", t0 + 25 * H)
        .await
        .unwrap();
    must!(
        at_25h.is_some(),
        "the renewal extends the lease past a day from the first claim"
    );

    // 10. A reader that holds a renewal and not the first row of its chain
    //     waits on that row (provisional pending the Kernel's fold): the
    //     first claim is signed and never landed.
    let mut f4 = facts(now + 3_600_000);
    f4.session_id = "session-4";
    f4.claimed_at_ms = now - 5_000;
    f4.asserted_at_ms = now - 5_000;
    let first4 = p
        .engine
        .sign_draft(&session_claim(&p.pen, &f4).unwrap())
        .await
        .unwrap();
    let mut r4 = facts(now + 7_200_000);
    r4.session_id = "session-4";
    r4.claimed_at_ms = now - 1_000;
    r4.asserted_at_ms = now - 1_000;
    r4.replaces = Some(first4.as_slice());
    let renew4 = p
        .engine
        .sign_draft(&session_claim(&p.pen, &r4).unwrap())
        .await
        .unwrap();
    let landed = e.put_edition2_statement(&renew4, None).await;
    must!(
        matches!(landed, Ok(StatementOutcome::Pending { .. })),
        "the door's outcome for a renewal without its first row: {landed:?}"
    );
    match session_holder(dir.as_ref(), &only_p, &room, "session-4", now).await {
        Err(AskError::Waiting { lacks, .. }) => {
            must!(
                lacks.contains(&row_of(&first4)),
                "waits on the chain's first row: {lacks:?}"
            );
        }
        other => panic!("panicked-detail: waits on the first row: {other:?}"),
    }
}

// ----------------------------------------------------------- device grant

async fn run_device(dsn: &str, sd: [u8; 32]) {
    let owner = person(seed(0x20, 1, &sd), dsn).await;
    let client = person(seed(0x20, 2, &sd), dsn).await;
    let stranger = person(seed(0x20, 3, &sd), dsn).await;
    let e = &owner.engine;
    for r in [&owner, &client, &stranger] {
        e.put_edition2_statement(&r.record, None)
            .await
            .expect("key record kept");
    }
    let kd = directory(&[&owner, &client, &stranger]);
    let dir = e.federation_directory();
    let at = now_ms() - 1_000;
    let until = at + 3_600_000;
    let grant = |scope: &'static [&'static str]| DeviceGrant {
        delegate: &client.pen.iss,
        scope,
        purpose: Some("read the weather"),
        valid_from_ms: None,
        valid_until_ms: until,
        at: BindingScope::SelfScope,
        head: None,
        asserted_at_ms: at,
    };

    // 1. The producer refuses what the family would not take.
    must!(device_grant(&owner.pen, &grant(&[])).is_err(), "no scope");
    let e1 = device_grant(&owner.pen, &grant(&["infra:serve"]))
        .unwrap_err()
        .to_string();
    must!(e1.contains(DELEGATION_SCOPE_OUT_OF_ROLE), "{e1}");
    let mut g = grant(&["act_on_behalf"]);
    g.delegate = &owner.pen.iss;
    must!(device_grant(&owner.pen, &g).is_err(), "self-delegation");
    let mut g = grant(&["act_on_behalf"]);
    g.purpose = Some("owner_binding");
    must!(
        device_grant(&owner.pen, &g).is_err(),
        "owner_binding purpose"
    );
    let mut g = grant(&["act_on_behalf"]);
    g.valid_until_ms = at;
    must!(
        device_grant(&owner.pen, &g).is_err(),
        "a term that ends at once"
    );

    // 2. The grant is the owner's row; the client key voices it; it lands and
    //    reads back as the owner's inbound edge on the client.
    let d = device_grant(&owner.pen, &grant(&["act_on_behalf", "message_io"])).expect("draft");
    let pl = payload_of(&d);
    must_eq!(text(&pl, "author").as_deref(), Some(owner.pen.iss.as_str()));
    must_eq!(
        text(&pl, "delegation_purpose").as_deref(),
        Some("read the weather")
    );
    must_eq!(
        pl.get_text("delegation_valid_until")
            .and_then(Value::as_u64),
        Some(until)
    );
    let st = e.sign_draft(&d).await.unwrap();
    let row = valid("device grant", &st, &kd, Act::Own);
    let out = land(e, &st).await;
    must!(
        matches!(out, StatementOutcome::Row { row_id, new: true } if row_id.0 == row),
        "{out:?}"
    );
    let now = now_ms();
    let before = device_grants_to(dir.as_ref(), &client.pen.iss, now)
        .await
        .unwrap();
    must!(
        before.is_empty(),
        "a scoped grant the client has not voiced is not in force"
    );
    let vd: Draft = further_voice(&st, &client.pen).expect("the client's voice");
    let voice = client.engine.sign_draft(&vd).await.unwrap();
    must_eq!(row_of(&voice), row_of(&st), "same payload, same row");
    let vo = land(e, &voice).await;
    println!("the client's voice: {vo:?}");

    let a = decode_statement(&st).unwrap();
    must_eq!(a.row_type, "delegates_to");
    must_eq!(a.family, DELEGATES_TO_FAMILY);
    must_eq!(a.sub, client.pen.iss);
    must_eq!(
        rows_about_in_family(dir.as_ref(), DELEGATES_TO_FAMILY, &client.pen.iss)
            .await
            .unwrap(),
        vec![row_of(&st)]
    );
    must_eq!(
        dir.edition2_voices(&row_of(&st)).await.unwrap().len(),
        2,
        "the owner's statement and the client's voice are one row"
    );
    let scope: Vec<String> = a
        .payload
        .get_text("scope")
        .and_then(Value::as_array)
        .expect("scope is a set")
        .iter()
        .filter_map(|v| v.as_text().map(str::to_owned))
        .collect();
    must_eq!(
        scope,
        vec!["message_io".to_owned(), "act_on_behalf".to_owned()]
    );
    must_eq!(
        text(&a.payload, "delegation_purpose").as_deref(),
        Some("read the weather")
    );
    must_eq!(
        a.payload
            .get_text("delegation_valid_until")
            .and_then(Value::as_u64),
        Some(until)
    );
    must_eq!(
        text(&a.payload, "author").as_deref(),
        Some(owner.pen.iss.as_str())
    );

    let live = device_grants_to(dir.as_ref(), &client.pen.iss, now)
        .await
        .unwrap();
    must_eq!(live.len(), 1);
    must_eq!(live[0].row, row_of(&st));
    must_eq!(live[0].owner, owner.pen.iss);
    must_eq!(live[0].purpose.as_deref(), Some("read the weather"));
    must_eq!(live[0].valid_until_ms, Some(until));
    must!(
        device_grants_to(dir.as_ref(), &client.pen.iss, until)
            .await
            .unwrap()
            .is_empty(),
        "the term ended"
    );
    must!(
        device_grants_to(dir.as_ref(), &client.pen.iss, at - 1)
            .await
            .unwrap()
            .is_empty(),
        "the term has not begun"
    );
    must!(
        device_grants_to(dir.as_ref(), &owner.pen.iss, now)
            .await
            .unwrap()
            .is_empty(),
        "a grant is in force to its client only"
    );

    // 3. A wrong signer: a row stating the owner as its author, signed by a
    //    stranger, is no grant; and a stranger's withdrawal ends nothing.
    let forged = redraft_authored(&st, &stranger.pen, &client.pen.iss, &owner.pen.iss);
    let forged = stranger.engine.sign_draft(&forged).await.unwrap();
    let verdict = check(&forged, &kd, Act::Own);
    let door = e.put_edition2_statement(&forged, None).await;
    must!(
        !is_valid(&verdict) || door.is_err(),
        "a row authored as the owner but signed by a stranger is refused: {verdict:?} / {door:?}"
    );
    let Loaded::Row(held) = load_row(dir.as_ref(), &row_of(&st)).await.unwrap() else {
        panic!("the grant is held")
    };
    let bad = claim_withdraw(&stranger.pen, &st, None, now_ms()).unwrap();
    let bad = stranger.engine.sign_draft(&bad).await.unwrap();
    if e.put_edition2_statement(&bad, None).await.is_ok() {
        must!(
            matches!(withdrawn_held(dir.as_ref(), &held).await, Ok(Ok(None))),
            "a stranger's withdrawal ends nothing"
        );
        must_eq!(
            device_grants_to(dir.as_ref(), &client.pen.iss, now)
                .await
                .unwrap()
                .len(),
            1,
            "and the grant stays in force"
        );
    }

    // 4. The way back: the owner revokes. The grant is withdrawn.
    let w = claim_withdraw(&owner.pen, &st, None, now_ms()).unwrap();
    let w = e.sign_draft(&w).await.unwrap();
    valid("revocation", &w, &kd, Act::Own);
    land(e, &w).await;
    must!(
        matches!(withdrawn_held(dir.as_ref(), &held).await, Ok(Ok(Some(_)))),
        "the owner's withdrawal ends the grant"
    );
    must!(
        device_grants_to(dir.as_ref(), &client.pen.iss, now_ms())
            .await
            .unwrap()
            .is_empty(),
        "a withdrawn grant is no longer in force"
    );

    // 5. The client may withdraw the grant it holds: its statement is the
    //    subject's (`subject_key_ids`), not only the `sub`.
    let mut g2 = grant(&["message_io"]);
    g2.asserted_at_ms = at + 10;
    let st2 = e
        .sign_draft(&device_grant(&owner.pen, &g2).unwrap())
        .await
        .unwrap();
    valid("second grant", &st2, &kd, Act::Own);
    land(e, &st2).await;
    let v2 = client
        .engine
        .sign_draft(&further_voice(&st2, &client.pen).unwrap())
        .await
        .unwrap();
    land(e, &v2).await;
    must_eq!(
        device_grants_to(dir.as_ref(), &client.pen.iss, now_ms())
            .await
            .unwrap()
            .len(),
        1,
        "the second grant is in force"
    );
    let cw = claim_withdraw(&client.pen, &st2, None, now_ms()).unwrap();
    let cw = client.engine.sign_draft(&cw).await.unwrap();
    valid("client withdrawal", &cw, &kd, Act::Own);
    land(e, &cw).await;
    must!(
        device_grants_to(dir.as_ref(), &client.pen.iss, now_ms())
            .await
            .unwrap()
            .is_empty(),
        "the client's own withdrawal ends the grant"
    );

    // 6. `delegation_valid_from` in the future: voiced by both, not yet in
    //    force; in force inside its term.
    let mut g3 = grant(&["act_on_behalf"]);
    g3.asserted_at_ms = at + 20;
    g3.valid_from_ms = Some(at + 1_800_000);
    let st3 = e
        .sign_draft(&device_grant(&owner.pen, &g3).unwrap())
        .await
        .unwrap();
    valid("future grant", &st3, &kd, Act::Own);
    land(e, &st3).await;
    let v3 = client
        .engine
        .sign_draft(&further_voice(&st3, &client.pen).unwrap())
        .await
        .unwrap();
    land(e, &v3).await;
    must!(
        device_grants_to(dir.as_ref(), &client.pen.iss, now_ms())
            .await
            .unwrap()
            .is_empty(),
        "a grant whose start is ahead is not in force"
    );
    must_eq!(
        device_grants_to(dir.as_ref(), &client.pen.iss, at + 1_800_000)
            .await
            .unwrap()
            .len(),
        1,
        "and is in force from its start"
    );

    // 8. A superseding row of the owner replaces the grant (drafted by hand:
    //    no producer states one). The replaced grant is gone; the replacement
    //    is no grant of its own (a `supersedes`, not a `delegates_to`).
    let mut g5 = grant(&["act_on_behalf"]);
    g5.asserted_at_ms = at + 40;
    let st5 = e
        .sign_draft(&device_grant(&owner.pen, &g5).unwrap())
        .await
        .unwrap();
    land(e, &st5).await;
    let v5 = client
        .engine
        .sign_draft(&further_voice(&st5, &client.pen).unwrap())
        .await
        .unwrap();
    land(e, &v5).await;
    let live_before = device_grants_to(dir.as_ref(), &client.pen.iss, now_ms()).await;
    let ids_before: Vec<RowId> = match &live_before {
        Ok(v) => v.iter().map(|g| g.row).collect(),
        Err(_) => Vec::new(),
    };
    let target = row_of(&st5);
    let supersede = {
        let a5 = decode_statement(&st5).unwrap();
        let Value::Map(m) = a5.payload else {
            panic!("payload is a map")
        };
        let mut m: Vec<(Value, Value)> = m
            .into_iter()
            .filter(|(k, _)| k.as_text() != Some("asserted_at"))
            .collect();
        m.push((Value::Text("asserted_at".into()), Value::Uint(at + 50)));
        m.push((
            Value::Text("refs".into()),
            sorted_map(vec![(Value::Text("target".into()), row_ref(&target.0))]),
        ));
        draft_row(
            &owner.pen.kid,
            &owner.pen.iss,
            &client.pen.iss,
            "supersedes",
            DELEGATES_TO_FAMILY,
            &sorted_map(m),
        )
        .expect("supersedes draft")
    };
    let sup = e.sign_draft(&supersede).await.unwrap();
    let landed_sup = e.put_edition2_statement(&sup, None).await;
    must!(
        matches!(landed_sup, Ok(StatementOutcome::Row { .. })),
        "the door's outcome for the superseding grant: {landed_sup:?}"
    );
    let now_ids: Vec<RowId> = match device_grants_to(dir.as_ref(), &client.pen.iss, now_ms()).await
    {
        Ok(v) => v.iter().map(|g| g.row).collect(),
        Err(err) => panic!("panicked-detail: read after supersede: {err}"),
    };
    must!(
        !now_ids.contains(&target),
        "the replaced grant is no longer in force: {now_ids:?} (before {ids_before:?})"
    );
    // 9. The owner's withdrawal is read over its own past: the Kernel reads the
    //    statement's voice over the rows it names, so a head this node holds
    //    lets it end the grant, and a head it does NOT hold makes the reading
    //    wait (the grant is not ended, and the read says so) until the head
    //    arrives.
    let mut g4 = grant(&["message_io"]);
    g4.asserted_at_ms = at + 30;
    let st4 = e
        .sign_draft(&device_grant(&owner.pen, &g4).unwrap())
        .await
        .unwrap();
    land(e, &st4).await;
    let v4 = client
        .engine
        .sign_draft(&further_voice(&st4, &client.pen).unwrap())
        .await
        .unwrap();
    land(e, &v4).await;
    let held_head: Digest32 = row_of(&st4).0;
    let wd = claim_withdraw(&owner.pen, &st4, Some(&held_head), now_ms()).unwrap();
    let wd = e.sign_draft(&wd).await.unwrap();
    land(e, &wd).await;
    must!(
        matches!(
            device_grants_to(dir.as_ref(), &client.pen.iss, now_ms()).await,
            Ok(ref v) if v.iter().all(|g| g.row != row_of(&st4))
        ),
        "the owner's withdrawal naming a held head ends the grant"
    );
    // The same withdrawal naming a head not held waits, leaving the grant in
    // force, until the head arrives.
    let mut g5 = grant(&["message_io"]);
    g5.asserted_at_ms = at + 40;
    let st5 = e
        .sign_draft(&device_grant(&owner.pen, &g5).unwrap())
        .await
        .unwrap();
    land(e, &st5).await;
    let v5 = client
        .engine
        .sign_draft(&further_voice(&st5, &client.pen).unwrap())
        .await
        .unwrap();
    land(e, &v5).await;
    let one = Value::Map(vec![(Value::Text("level".into()), Value::Uint(1))]);
    let head_draft = config_set(
        &owner.pen,
        &ConfigSet {
            node: &owner.pen.iss,
            key: "later_head",
            value: &one,
            scope: ClaimScope::SelfCollective,
            head: None,
            replaces: None,
            asserted_at_ms: at + 50,
        },
    )
    .unwrap();
    let head_st = e.sign_draft(&head_draft).await.unwrap();
    let later_head: Digest32 = row_of(&head_st).0;
    let wd5 = claim_withdraw(&owner.pen, &st5, Some(&later_head), now_ms()).unwrap();
    let wd5 = e.sign_draft(&wd5).await.unwrap();
    match e.put_edition2_statement(&wd5, None).await {
        Err(err) => println!("the door holds a withdrawal with an unheld head back: {err}"),
        Ok(_) => {
            let waiting = device_grants_to(dir.as_ref(), &client.pen.iss, now_ms()).await;
            must!(
                matches!(waiting, Err(AskError::Waiting { .. })),
                "a withdrawal naming an unheld head waits, the grant not ended: {waiting:?}"
            );
            land(e, &head_st).await;
            must!(
                matches!(
                    device_grants_to(dir.as_ref(), &client.pen.iss, now_ms()).await,
                    Ok(ref v) if v.iter().all(|g| g.row != row_of(&st5))
                ),
                "once the head arrives the withdrawal ends the grant"
            );
        }
    }
}

// ---------------------------------------------------- withdrawal placement

/// A withdrawal states the placement of its target and no id member the
/// placement does not ask for; a counted withdrawal states no author.
async fn run_withdraw_placement(dsn: &str, sd: [u8; 32]) {
    let holder = person(seed(0x30, 1, &sd), dsn).await;
    let at = now_ms() - 1_000;
    let placed = |cohort: &str, member: &str| {
        let m = vec![
            (
                Value::Text("cohort_scope".into()),
                Value::Text(cohort.into()),
            ),
            (Value::Text(member.into()), Value::Text("an-id".into())),
            (Value::Text("asserted_at".into()), Value::Uint(at)),
        ];
        draft_row(
            &holder.pen.kid,
            &holder.pen.iss,
            &holder.pen.iss,
            "delegates_to",
            DELEGATES_TO_FAMILY,
            &sorted_map(m),
        )
    };
    for (cohort, member, kept, dropped) in [
        ("family", "family_id", "family_id", "community_id"),
        ("community", "community_id", "community_id", "family_id"),
        ("self", "community_id", "", "community_id"),
        ("self", "family_id", "", "family_id"),
    ] {
        let d = placed(cohort, member).expect("target draft");
        let target = holder.engine.sign_draft(&d).await.unwrap();
        for counted in [false, true] {
            let w = if counted {
                counted_withdraw(
                    &holder.pen,
                    &target,
                    None,
                    now_ms(),
                    &ciris_persist::ask::produce::VoiceEntries::NoneCited,
                )
            } else {
                claim_withdraw(&holder.pen, &target, None, now_ms())
            };
            let w = payload_of(&w.unwrap());
            must_eq!(text(&w, "cohort_scope").as_deref(), Some(cohort));
            must!(
                kept.is_empty() || text(&w, kept).as_deref() == Some("an-id"),
                "{cohort}: {kept} is copied"
            );
            must!(
                text(&w, dropped).is_none(),
                "{cohort}: {dropped} is not copied"
            );
            must_eq!(
                w.get_text("author").is_some(),
                !counted,
                "{cohort}: author only on an authored withdrawal"
            );
        }
    }
}

// ------------------------------------------------------------------- lanes

/// Run on a big stack: a debug build's body of one of these does not fit a test thread's.
fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(16 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_a_session_claim_lands_renews_and_ends() {
    big(|| async { run_session("sqlite::memory:", [0x5A; 32]).await });
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_a_device_grant_lands_reads_back_and_is_revoked() {
    big(|| async { run_device("sqlite::memory:", [0x5B; 32]).await });
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_a_withdrawal_states_the_placement_of_its_target() {
    big(|| async { run_withdraw_placement("sqlite::memory:", [0x5C; 32]).await });
}

#[cfg(feature = "postgres")]
async fn on_pg<F, Fut>(f: F)
where
    F: FnOnce(String, [u8; 32]) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&uuid::Uuid::new_v4().as_bytes().repeat(2));
    f(dsn, seed).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_session_claim_lands_renews_and_ends() {
    big(|| async { on_pg(|dsn, s| async move { run_session(&dsn, s).await }).await });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_device_grant_lands_reads_back_and_is_revoked() {
    big(|| async { on_pg(|dsn, s| async move { run_device(&dsn, s).await }).await });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_withdrawal_states_the_placement_of_its_target() {
    big(|| async { on_pg(|dsn, s| async move { run_withdraw_placement(&dsn, s).await }).await });
}

// ---------------------------------------------- the owner's side of grants

async fn run_grants_by(dsn: &str, sd: [u8; 32]) {
    let owner = person(seed(0x21, 1, &sd), dsn).await;
    let c1 = person(seed(0x21, 2, &sd), dsn).await;
    let c2 = person(seed(0x21, 3, &sd), dsn).await;
    let other = person(seed(0x21, 4, &sd), dsn).await;
    let e = &owner.engine;
    for r in [&owner, &c1, &c2, &other] {
        e.put_edition2_statement(&r.record, None)
            .await
            .expect("key record kept");
    }
    let dir = e.federation_directory();
    let at = now_ms() - 1_000;
    let until = at + 3_600_000;
    let mk = |client: &Person, scope: &'static [&'static str], t: u64| {
        let g = DeviceGrant {
            delegate: &client.pen.iss,
            scope,
            purpose: Some("a client"),
            valid_from_ms: None,
            valid_until_ms: until,
            at: BindingScope::SelfScope,
            head: None,
            asserted_at_ms: at + t,
        };
        device_grant(&owner.pen, &g).expect("draft")
    };
    // c1: two grants (one will be withdrawn), voiced by c1 for the first
    // only; c2: one grant voiced by c2.
    let s1 = e.sign_draft(&mk(&c1, &["act_on_behalf"], 0)).await.unwrap();
    let s2 = e.sign_draft(&mk(&c1, &["message_io"], 1)).await.unwrap();
    let s3 = e.sign_draft(&mk(&c2, &["act_on_behalf"], 2)).await.unwrap();
    for s in [&s1, &s2, &s3] {
        land(e, s).await;
    }
    let v1 = c1
        .engine
        .sign_draft(&further_voice(&s1, &c1.pen).unwrap())
        .await
        .unwrap();
    let v3 = c2
        .engine
        .sign_draft(&further_voice(&s3, &c2.pen).unwrap())
        .await
        .unwrap();
    land(e, &v1).await;
    land(e, &v3).await;
    // another owner's grant to c1 is not this owner's
    let o = other
        .engine
        .sign_draft(&{
            let g = DeviceGrant {
                delegate: &c1.pen.iss,
                scope: &["act_on_behalf"],
                purpose: None,
                valid_from_ms: None,
                valid_until_ms: until,
                at: BindingScope::SelfScope,
                head: None,
                asserted_at_ms: at,
            };
            device_grant(&other.pen, &g).unwrap()
        })
        .await
        .unwrap();
    land(e, &o).await;

    let now = now_ms();
    let by = device_grants_by(dir.as_ref(), &owner.pen.iss, now)
        .await
        .unwrap();
    must_eq!(by.len(), 3, "{by:?}");
    let find = |s: &[u8]| by.iter().find(|g| g.grant.row == row_of(s)).cloned();
    let g1 = find(&s1).expect("g1");
    must_eq!(g1.client, c1.pen.iss);
    must!(g1.voiced_by_client, "c1 voiced its first grant");
    must_eq!(g1.grant.owner, owner.pen.iss);
    let g2 = find(&s2).expect("g2");
    must!(!g2.voiced_by_client, "c1 has not voiced its second grant");
    let g3 = find(&s3).expect("g3");
    must_eq!(g3.client, c2.pen.iss);
    must!(g3.voiced_by_client);
    must!(
        by.iter().all(|g| g.grant.row != row_of(&o)),
        "another owner's grant is not listed"
    );
    // the mirror agrees where both apply
    let to = device_grants_to(dir.as_ref(), &c1.pen.iss, now)
        .await
        .unwrap();
    must_eq!(to.len(), 1);
    must_eq!(to[0].row, g1.grant.row);
    // term: the same bounds
    must!(
        device_grants_by(dir.as_ref(), &owner.pen.iss, until)
            .await
            .unwrap()
            .is_empty(),
        "the term ended"
    );
    // withdrawn: the owner revokes the second
    let w = claim_withdraw(&owner.pen, &s2, None, now_ms()).unwrap();
    let w = e.sign_draft(&w).await.unwrap();
    land(e, &w).await;
    let by = device_grants_by(dir.as_ref(), &owner.pen.iss, now_ms())
        .await
        .unwrap();
    must_eq!(by.len(), 2, "{by:?}");
    must!(by.iter().all(|g| g.grant.row != row_of(&s2)), "withdrawn");
    // the client is not an owner of anything
    must!(device_grants_by(dir.as_ref(), &c1.pen.iss, now_ms())
        .await
        .unwrap()
        .is_empty());
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_an_owner_reads_the_grants_it_made() {
    big(|| async { run_grants_by("sqlite::memory:", [0x5D; 32]).await });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_an_owner_reads_the_grants_it_made() {
    big(|| async { on_pg(|dsn, s| async move { run_grants_by(&dsn, s).await }).await });
}
