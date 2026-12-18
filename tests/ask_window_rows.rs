//! A window row that can conclude nothing is not part of a seat reading
//! (`ask::seats`): every row is made by a producer, signed by a person's own
//! key and put through the statement door; every answer is the crate's.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{window_held, window_landing, Landing, VoteState, WindowAt};
use ciris_persist::ask::produce::{found_room, further_voice, Founder, Founding, GroupKind, Pen};
use ciris_persist::ask::seats::{concluded_room, devices_of, group_id32, AskError};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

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
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "ask-moderation").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("ask-moderation-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("ask-moderation".into()),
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

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

async fn people(dsn: &str, n: usize) -> Vec<Person> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(person(dsn).await);
    }
    for p in &v {
        v[0].engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    v
}

/// A community founded by `a` and `b`, `a` holding `moderate` and `slash`.
async fn room(a: &Person, b: &Person) -> (String, RowId) {
    let founders = [
        Founder {
            key: a.pen.iss.clone(),
            role: None,
        },
        Founder {
            key: b.pen.iss.clone(),
            role: None,
        },
    ];
    let holder = [a.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 2] = [("moderate", &holder), ("slash", &holder)];
    let founded = found_room(
        &a.pen,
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
    let fa = sign(a, &founded.draft).await;
    let fb = sign(b, &further_voice(&fa, &b.pen).unwrap()).await;
    let head = put(&a.engine, &fa).await;
    put(&a.engine, &fb).await;
    (founded.group, head)
}

struct RosterWorld {
    a: Person,
    b: Person,
    d2: Person,
    head: RowId,
    prop: RowId,
    revoke_at: u64,
}

async fn roster_world(dsn: &str) -> RosterWorld {
    use ciris_persist::ask::produce::{
        key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind,
    };
    let a = person(dsn).await;
    a.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("P's record");
    let (b, d2) = (person(dsn).await, person(dsn).await);
    let now = u64::try_from(now_ms()).unwrap();
    let head = RowId::of_statement(&a.record).unwrap();
    fn issued<'a>(p: &'a Person, dev: &'a Person) -> KeyRecord<'a> {
        KeyRecord {
            key: &dev.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&p.pen.iss),
        }
    }
    fn add<'a>(a: &'a Person, head: &'a RowId, dev: &'a Person, at: u64) -> Occurrence<'a> {
        Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &a.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: at,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        }
    }
    let rec1 = sign(&b, &key_record(&issued(&a, &b)).unwrap()).await;
    put(&a.engine, &rec1).await;
    let d1_add_st = sign(&a, &occurrence(&a.pen, &add(&a, &head, &b, 2_000)).unwrap()).await;
    let d1_voice = sign(&b, &further_voice(&d1_add_st, &b.pen).unwrap()).await;
    let d1_add = put(&a.engine, &d1_add_st).await;
    put(&a.engine, &d1_voice).await;
    // P's add of D2 stands on the last landed self-roster row: D1's add.
    let rec2 = sign(&d2, &key_record(&issued(&a, &d2)).unwrap()).await;
    put(&a.engine, &rec2).await;
    let prop_st = sign(
        &a,
        &occurrence(&a.pen, &add(&a, &d1_add, &d2, now)).unwrap(),
    )
    .await;
    // the new key cosigns the addition: its own consent (CC 3.3.6.4)
    let d2_voice = sign(&d2, &further_voice(&prop_st, &d2.pen).unwrap()).await;
    let prop = put(&a.engine, &prop_st).await;
    put(&a.engine, &d2_voice).await;
    RosterWorld {
        a,
        b,
        d2,
        head,
        prop,
        revoke_at: now + 5_000,
    }
}

impl RosterWorld {
    /// A vote draft on `proposal`, signed by `who` (drafted, not yet held).
    async fn vote(&self, who: &Person, state: VoteState, proposal: &RowId) -> Vec<u8> {
        use ciris_persist::ask::moderation::roster_vote;
        let dir = self.a.engine.federation_directory();
        let at = u64::try_from(now_ms()).unwrap() + 1_000;
        let d = roster_vote(
            dir.as_ref(),
            &who.pen,
            state,
            &self.a.pen.iss,
            &proposal.0,
            &self.a.pen.iss,
            None,
            at,
        )
        .await
        .expect("vote draft");
        sign(who, &d).await
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

const DAY_MS: u64 = 86_400_000;
/// Instants well in the past, so every row is admitted as held history.
const T0: u64 = 1_700_000_000_000;

fn at_self() -> WindowAt<'static> {
    WindowAt {
        cohort_scope: "self",
        group: None,
    }
}

async fn held_by(w: &RosterWorld, who: &Person, opener: &RowId, ms: u64) -> (Vec<u8>, RowId) {
    let st = sign(
        who,
        &window_held(&who.pen, &at_self(), &opener.0, ms).unwrap(),
    )
    .await;
    let id = RowId::of_statement(&st).unwrap();
    let _ = w;
    (st, id)
}

async fn landing_by(
    who: &Person,
    state: Landing,
    opener: &RowId,
    held: &RowId,
    ms: u64,
) -> Vec<u8> {
    sign(
        who,
        &window_landing(&who.pen, &at_self(), state, &opener.0, &held.0, &[], ms).unwrap(),
    )
    .await
}

/// The device list of the world's person, as a result of the reading.
async fn read(w: &RosterWorld) -> Result<BTreeSet<String>, AskError> {
    let dir = w.a.engine.federation_directory();
    Ok(devices_of(
        dir.as_ref(),
        &w.a.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await?
    .into_iter()
    .filter(|d| d.live && d.occurrence_row.is_some())
    .map(|d| d.key)
    .collect())
}

/// Put `rows` and require the reading to answer as it did without them.
async fn reads_as_before(w: &RosterWorld, rows: &[&[u8]], what: &str) {
    let before = read(w).await.expect("the reading before");
    for r in rows {
        put(&w.a.engine, r).await;
    }
    assert_eq!(read(w).await.expect(what), before, "{what}");
}

macro_rules! both {
    ($sq:ident, $pg:ident, $body:ident) => {
        #[tokio::test(flavor = "multi_thread")]
        async fn $sq() {
            $body("sqlite::memory:").await;
        }

        #[cfg(feature = "postgres")]
        #[tokio::test(flavor = "multi_thread")]
        async fn $pg() {
            let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            $body(&dsn).await;
        }
    };
}

async fn key_record_target_body(dsn: &str) {
    let w = roster_world(dsn).await;
    let t = w.head;
    let (h, hid) = held_by(&w, &w.b, &t, T0).await;
    let l = landing_by(&w.b, Landing::Landed, &t, &hid, T0 + DAY_MS + 1_000).await;
    reads_as_before(
        &w,
        &[&h, &l],
        "a window row naming a key record is no part of the reading",
    )
    .await;
}

async fn unseated_signer_body(dsn: &str) {
    let w = roster_world(dsn).await;
    let out = person(dsn).await;
    w.a.engine
        .put_edition2_statement(&out.record, None)
        .await
        .unwrap();
    let (h, hid) = held_by(&w, &out, &w.prop, T0).await;
    let l = landing_by(&out, Landing::Landed, &w.prop, &hid, T0 + DAY_MS + 1_000).await;
    reads_as_before(
        &w,
        &[&h, &l],
        "a window row by a key not seated at its openers head is no part of the reading",
    )
    .await;
}

async fn lone_held_body(dsn: &str) {
    let w = roster_world(dsn).await;
    let (h, _) = held_by(&w, &w.b, &w.prop, T0).await;
    reads_as_before(
        &w,
        &[&h],
        "a held row no landing names is no part of the reading",
    )
    .await;
}

async fn other_keys_held_body(dsn: &str) {
    let w = roster_world(dsn).await;
    let (h, hid) = held_by(&w, &w.a, &w.prop, T0).await;
    let l = landing_by(&w.b, Landing::Landed, &w.prop, &hid, T0 + DAY_MS + 1_000).await;
    reads_as_before(
        &w,
        &[&h, &l],
        "a landing whose prev is another keys held row is no part of the reading",
    )
    .await;
}

async fn prev_not_held_body(dsn: &str) {
    let w = roster_world(dsn).await;
    let l = landing_by(&w.b, Landing::Landed, &w.prop, &w.prop, T0 + DAY_MS + 1_000).await;
    reads_as_before(
        &w,
        &[&l],
        "a landing whose prev is no held row is no part of the reading",
    )
    .await;
}

async fn too_early_body(dsn: &str) {
    let w = roster_world(dsn).await;
    let (h, hid) = held_by(&w, &w.b, &w.prop, T0).await;
    let l = landing_by(&w.b, Landing::Landed, &w.prop, &hid, T0 + 1_000).await;
    reads_as_before(
        &w,
        &[&h, &l],
        "a landing stated before its window has run is no part of the reading",
    )
    .await;
}

async fn refusal_alone_body(dsn: &str) {
    let w = roster_world(dsn).await;
    let (h, hid) = held_by(&w, &w.b, &w.prop, T0).await;
    let l = landing_by(&w.b, Landing::Refused, &w.prop, &hid, T0 + DAY_MS + 1_000).await;
    reads_as_before(
        &w,
        &[&h, &l],
        "a refusal with no landing of its opener is no part of the reading",
    )
    .await;
}

both!(
    sqlite_a_window_row_naming_a_key_record_is_no_part_of_the_reading,
    postgres_a_window_row_naming_a_key_record_is_no_part_of_the_reading,
    key_record_target_body
);
both!(
    sqlite_a_window_row_by_a_key_not_seated_at_its_openers_head_is_no_part_of_the_reading,
    postgres_a_window_row_by_a_key_not_seated_at_its_openers_head_is_no_part_of_the_reading,
    unseated_signer_body
);
both!(
    sqlite_a_held_row_no_landing_names_is_no_part_of_the_reading,
    postgres_a_held_row_no_landing_names_is_no_part_of_the_reading,
    lone_held_body
);
both!(
    sqlite_a_landing_whose_prev_is_another_keys_held_row_is_no_part_of_the_reading,
    postgres_a_landing_whose_prev_is_another_keys_held_row_is_no_part_of_the_reading,
    other_keys_held_body
);
both!(
    sqlite_a_landing_whose_prev_is_no_held_row_is_no_part_of_the_reading,
    postgres_a_landing_whose_prev_is_no_held_row_is_no_part_of_the_reading,
    prev_not_held_body
);
both!(
    sqlite_a_landing_stated_before_its_window_has_run_is_no_part_of_the_reading,
    postgres_a_landing_stated_before_its_window_has_run_is_no_part_of_the_reading,
    too_early_body
);
both!(
    sqlite_a_refusal_with_no_landing_of_its_opener_is_no_part_of_the_reading,
    postgres_a_refusal_with_no_landing_of_its_opener_is_no_part_of_the_reading,
    refusal_alone_body
);

async fn public_room_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (group, head) = room(&ps[0], &ps[1]).await;
    let gid = group_id32(&group).expect("group id");
    let dir = ps[0].engine.federation_directory();
    let before = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("the room before")
        .roster()
        .clone();
    let at = WindowAt {
        cohort_scope: "community",
        group: Some(("community_id", &group)),
    };
    let h = sign(&ps[1], &window_held(&ps[1].pen, &at, &head.0, T0).unwrap()).await;
    let hid = put(&ps[0].engine, &h).await;
    let l = sign(
        &ps[1],
        &window_landing(
            &ps[1].pen,
            &at,
            Landing::Landed,
            &head.0,
            &hid.0,
            &[],
            T0 + DAY_MS + 1_000,
        )
        .unwrap(),
    )
    .await;
    put(&ps[0].engine, &l).await;
    let after = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("a window row naming a room's roster row is no part of the reading")
        .roster()
        .clone();
    assert_eq!(after, before);
}

async fn kept_body(dsn: &str) {
    // A landing of an addition by a seated key over its own held row, a day
    // later and with no objection: the one-day way adds the device.
    let w = roster_world(dsn).await;
    let (h, hid) = held_by(&w, &w.a, &w.prop, T0).await;
    let l = landing_by(&w.a, Landing::Landed, &w.prop, &hid, T0 + DAY_MS + 1_000).await;
    put(&w.a.engine, &h).await;
    put(&w.a.engine, &l).await;
    let got = read(&w).await.expect("the list reads");
    assert!(
        got.contains(&w.d2.pen.iss) && got.contains(&w.b.pen.iss),
        "a day's landing of an addition by a seated key adds the device: {got:?}"
    );
}

async fn eviction_body(dsn: &str) {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    let w = roster_world(dsn).await;
    let (d1, d2) = (w.b.pen.iss.clone(), w.d2.pen.iss.clone());
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    let yes_id = put(&w.a.engine, &yes).await;
    let evict = sign(
        &w.a,
        &evict_device(
            &w.a.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &w.a.pen.iss,
                occurrence_key_id: &d2,
                author: None,
                for_key_id: None,
                revoked_at_ms: w.revoke_at,
                effective_at_ms: w.revoke_at,
                head: &w.prop.0,
                further_heads: &[],
                cites: &[w.head.0, yes_id.0],
                trusted_through: &[],
                asserted_at_ms: w.revoke_at,
            },
        )
        .unwrap(),
    )
    .await;
    let ev = put(&w.a.engine, &evict).await;
    assert_eq!(
        read(&w).await.unwrap(),
        BTreeSet::from([d1.clone(), d2.clone()])
    );
    // The target signs a row of its own, then the eviction is landed alone.
    let (late, _) = held_by(&w, &w.d2, &w.prop, T0 + 500).await;
    let (h, hid) = held_by(&w, &w.a, &ev, T0).await;
    let l = landing_by(&w.a, Landing::Landed, &ev, &hid, T0 + DAY_MS + 1_000).await;
    for r in [&late, &h, &l] {
        put(&w.a.engine, r).await;
    }
    assert_eq!(
        read(&w)
            .await
            .expect("an eviction landing over a later row of its target is no part of the reading"),
        BTreeSet::from([d1, d2]),
        "the target stays seated"
    );
}

both!(
    sqlite_a_window_row_naming_a_rooms_roster_row_is_no_part_of_the_reading,
    postgres_a_window_row_naming_a_rooms_roster_row_is_no_part_of_the_reading,
    public_room_body
);
both!(
    sqlite_a_days_landing_of_an_addition_adds_the_device,
    postgres_a_days_landing_of_an_addition_adds_the_device,
    kept_body
);
both!(
    sqlite_an_eviction_landing_over_a_later_row_of_its_target_leaves_the_target_seated,
    postgres_an_eviction_landing_over_a_later_row_of_its_target_leaves_the_target_seated,
    eviction_body
);
