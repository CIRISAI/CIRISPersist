//! A row whose past is not all held makes no reading wait, whoever signed it: it
//! is left out by itself, and a member's is named (`ask::seats`). Every row is made
//! by a producer, signed by a person's own key and put through the statement door;
//! every answer is the crate's.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{
    objection_raised, window_held, window_landing, Landing, RoomAct, VoteState, WindowAt,
};
use ciris_persist::ask::produce::{
    counted_removal, counted_widening, found_room, further_voice, Change, Founder, Founding,
    GroupKind, Pen, RoomVoice,
};
use ciris_persist::ask::produce::{
    occurrence, revoke_key, BindingScope, GrantPlacement, KeyRevocation, Occurrence, OccurrenceKind,
};
use ciris_persist::ask::seats::{
    concluded_room, group_id32, person_keys, room_for_removal, rows_left_out, AskError, LeftOutRow,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

#[path = "common/verdict_log.rs"]
mod verdict_log;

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

struct RosterWorld {
    prop_st: Vec<u8>,
    a: Person,
    b: Person,
    d2: Person,
    prop: RowId,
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
        prop_st,
        a,
        b,
        d2,
        prop,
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

/// Run `f` on 8 MiB of stack. An unoptimised build needs a little more than the
/// 2 MiB of a test thread for these reads (2.25 MiB is enough, measured
/// 2026-12-24); 8 MiB still stops a read that goes ever deeper.
fn roomy<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

macro_rules! both {
    ($sq:ident, $pg:ident, $body:ident) => {
        #[test]
        fn $sq() {
            roomy(|| $body("sqlite::memory:"));
        }

        #[cfg(feature = "postgres")]
        #[test]
        fn $pg() {
            let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            roomy(move || async move { $body(&dsn).await });
        }
    };
}

/// `p`'s occurrence of `dev` at the self roster, headed at `head`.
fn add_at<'a>(p: &'a Person, head: &'a RowId, dev: &'a Person, at: u64) -> Occurrence<'a> {
    Occurrence {
        kind: OccurrenceKind::DeviceUnderPerson {
            bound_key_types: &["user"],
        },
        identity_key_id: &p.pen.iss,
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

/// P with D1 (the roster world), a public room of three, and a key X with its
/// own record and no seat in either.
struct World {
    p: RosterWorld,
    ra: Person,
    rb: Person,
    rc: Person,
    x: Person,
    group: String,
    head: RowId,
}

async fn world(dsn: &str) -> World {
    world_with(dsn, true).await
}

/// `x_first`: X's own `key:record` is held before X's rows (otherwise it
/// arrives last, so the test puts it after the row).
async fn world_with(dsn: &str, x_first: bool) -> World {
    let p = roster_world(dsn).await;
    let (ra, rb, rc, x) = (
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
        person(dsn).await,
    );
    for q in [&ra, &rb, &rc] {
        put(&p.a.engine, &q.record).await;
    }
    if x_first {
        put(&p.a.engine, &x.record).await;
    }
    let founders = [&ra, &rb, &rc].map(|q| Founder {
        key: q.pen.iss.clone(),
        role: None,
    });
    let holder = [ra.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holder)];
    let founded = found_room(
        &ra.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "stood-behind",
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
    let fa = sign(&ra, &founded.draft).await;
    let fb = sign(&rb, &further_voice(&fa, &rb.pen).unwrap()).await;
    let fc = sign(&rc, &further_voice(&fa, &rc.pen).unwrap()).await;
    let head = put(&p.a.engine, &fa).await;
    put(&p.a.engine, &fb).await;
    put(&p.a.engine, &fc).await;
    World {
        p,
        ra,
        rb,
        rc,
        x,
        group: founded.group,
        head,
    }
}

impl World {
    async fn room(&self) -> Result<BTreeSet<String>, AskError> {
        let dir = self.p.a.engine.federation_directory();
        let gid = group_id32(&self.group).expect("group id");
        Ok(concluded_room(dir.as_ref(), &gid).await?.roster().clone())
    }
    async fn keys(&self) -> Result<BTreeSet<String>, AskError> {
        let dir = self.p.a.engine.federation_directory();
        person_keys(dir.as_ref(), &self.p.a.pen.iss).await
    }
    fn act(&self, at: u64) -> RoomAct<'_> {
        RoomAct {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        }
    }
    async fn put(&self, st: &[u8]) -> RowId {
        put(&self.p.a.engine, st).await
    }
    /// Both readings, as they stand.
    async fn both(&self) -> (BTreeSet<String>, BTreeSet<String>) {
        (
            self.room().await.expect("the room reads"),
            self.keys().await.expect("the person reads"),
        )
    }
}

/// A `window:held` row naming `target`.
fn held_naming(w: &World, who: &Person, target: &[u8; 32]) -> Draft {
    use ciris_persist::federation::edition2::emit::{draft_row, family_of_dimension, sorted_map};
    use ciris_verify_core::cde::Value;
    use ciris_verify_core::edition2::row_ref;
    let t = |s: &str| Value::Text(s.to_owned());
    let dimension = "window:held:v1";
    let members = vec![
        (t("author"), t(&who.pen.iss)),
        (t("dimension"), t(dimension)),
        (t("asserted_at"), Value::Uint(T0)),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(&w.group)),
        (t("refs"), sorted_map(vec![(t("target"), row_ref(target))])),
    ];
    draft_row(
        &who.pen.kid,
        &who.pen.iss,
        &who.pen.iss,
        "scores",
        &family_of_dimension(dimension).expect("family"),
        &sorted_map(members),
    )
    .expect("draft")
}

const T0: u64 = 1_700_000_000_000;
const DAY_MS: u64 = 86_400_000;
const NOBODY: [u8; 32] = [0xA1; 32];

async fn unheld_target_body(dsn: &str) {
    let w = world(dsn).await;
    let before = w.both().await;
    let st = sign(&w.x, &held_naming(&w, &w.x, &NOBODY)).await;
    w.put(&st).await;
    assert_eq!(
        w.both().await,
        before,
        "a row naming an unheld row that no seated key signed is no part of the reading"
    );
}

async fn unheld_head_body(dsn: &str) {
    let w = world(dsn).await;
    let before = w.both().await;
    let missing = RowId([0xB1; 32]);
    let own = sign(
        &w.x,
        &occurrence(&w.x.pen, &add_at(&w.x, &missing, &w.p.b, 2_000)).unwrap(),
    )
    .await;
    let own_id = w.put(&own).await;
    let at = WindowAt {
        cohort_scope: "self",
        group: None,
    };
    let held = sign(&w.x, &window_held(&w.x.pen, &at, &own_id.0, T0).unwrap()).await;
    w.put(&held).await;
    assert_eq!(
        w.both().await,
        before,
        "a window over an occurrence headed at an unheld row is no part of the reading"
    );
}

async fn unheld_objection_body(dsn: &str) {
    let w = world(dsn).await;
    let before = w.both().await;
    let st = sign(
        &w.x,
        &objection_raised(&w.x.pen, &w.act(T0), &NOBODY, None).unwrap(),
    )
    .await;
    w.put(&st).await;
    assert_eq!(
        w.both().await,
        before,
        "an objection naming an unheld row that no seated key signed is no part of the reading"
    );
}

async fn own_occurrence_window_body(dsn: &str) {
    let w = world(dsn).await;
    let before = w.both().await;
    let head = RowId::of_statement(&w.x.record).unwrap();
    let own = sign(
        &w.x,
        &occurrence(&w.x.pen, &add_at(&w.x, &head, &w.p.b, 2_000)).unwrap(),
    )
    .await;
    let own_id = w.put(&own).await;
    let at = WindowAt {
        cohort_scope: "self",
        group: None,
    };
    let held = sign(&w.x, &window_held(&w.x.pen, &at, &own_id.0, T0).unwrap()).await;
    let held_id = w.put(&held).await;
    let landed = sign(
        &w.x,
        &window_landing(
            &w.x.pen,
            &at,
            Landing::Landed,
            &own_id.0,
            &held_id.0,
            &[],
            T0 + DAY_MS + 3_600_000,
        )
        .unwrap(),
    )
    .await;
    w.put(&landed).await;
    assert_eq!(
        w.both().await,
        before,
        "a window over another identitys roster is no part of the reading"
    );
}

async fn member_row_waits_body(dsn: &str) {
    verdict_log::init();
    let w = world(dsn).await;
    assert_eq!(w.room().await.unwrap().len(), 3);
    let st = sign(
        &w.rb,
        &objection_raised(&w.rb.pen, &w.act(T0), &NOBODY, None).unwrap(),
    )
    .await;
    let row = w.put(&st).await;
    assert_eq!(w.room().await.unwrap().len(), 3, "the room is read on");
    let dir = w.p.a.engine.federation_directory();
    let gid = group_id32(&w.group).expect("group id");
    let named = rows_left_out(dir.as_ref(), &gid).await.expect("named");
    let lacks = vec![RowId(NOBODY)];
    assert_eq!(
        named,
        [LeftOutRow { row, lacks }],
        "a seated key's row naming an unheld row is named with what it waits for"
    );
}

async fn members_remove_body(dsn: &str) {
    verdict_log::init();
    let w = world(dsn).await;
    let st = sign(
        &w.rb,
        &objection_raised(&w.rb.pen, &w.act(T0), &NOBODY, None).unwrap(),
    )
    .await;
    let bad = w.put(&st).await;
    assert_eq!(
        w.room().await.expect("step 1: the ordinary read").len(),
        3,
        "step 1: the incomplete row of a live member stops nobody"
    );
    let dir = w.p.a.engine.federation_directory();
    let gid = group_id32(&w.group).expect("group id");
    let (_cr, left, heads) = room_for_removal(dir.as_ref(), &gid, &w.rb.pen.iss)
        .await
        .expect("step 2: the room reads for drafting the removal");
    assert_eq!(
        left,
        vec![bad],
        "step 2: the member's incomplete row is left out"
    );
    let head = *heads.heads.first().expect("step 2: the room has a head");
    let change = Change {
        voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        kind: GroupKind::Community,
        group: &w.group,
        member: &w.rb.pen.iss,
        head: &head.0,
        further_heads: &[],
        effective_at_ms: 2_000,
        asserted_at_ms: 2_000,
        voice: RoomVoice::Public,
    };
    let rm = sign(
        &w.ra,
        &counted_removal(&w.ra.pen, &change, 2_000, &[], None).unwrap(),
    )
    .await;
    let rm_c = sign(&w.rc, &further_voice(&rm, &w.rc.pen).unwrap()).await;
    w.put(&rm).await;
    w.put(&rm_c).await;
    assert_eq!(
        w.room()
            .await
            .expect("step 3: the room reads again once the member is removed"),
        BTreeSet::from([w.ra.pen.iss.clone(), w.rc.pen.iss.clone()]),
        "the other members remove a member whose row named an unheld row"
    );
}

async fn removal_read_names_the_members_rows_body(dsn: &str) {
    verdict_log::init();
    let w = world(dsn).await;
    let own = |who: &Person| objection_raised(&who.pen, &w.act(T0), &NOBODY, None).unwrap();
    let b = sign(&w.rb, &own(&w.rb)).await;
    let b = w.put(&b).await;
    let c = sign(&w.rc, &own(&w.rc)).await;
    w.put(&c).await;
    let dir = w.p.a.engine.federation_directory();
    let gid = group_id32(&w.group).expect("group id");
    let (_, left, _) = room_for_removal(dir.as_ref(), &gid, &w.rb.pen.iss)
        .await
        .expect("another member's incomplete row does not stop the read");
    assert_eq!(left, [b], "the rows of the member to be removed alone");
}

async fn seating_lands_body(dsn: &str) {
    let w = world(dsn).await;
    let p = &w.p;
    let ghost = p.vote(&p.d2, VoteState::Assent, &p.prop).await;
    let ghost_id = RowId::of_statement(&ghost).unwrap();
    let theirs = p.vote(&p.d2, VoteState::Assent, &ghost_id).await;
    put(&p.a.engine, &theirs).await;
    let base = w.keys().await.expect("a key not yet seated leaves no wait");
    assert_eq!(
        base,
        BTreeSet::from([p.a.pen.iss.clone(), p.b.pen.iss.clone()])
    );
    let seat = p.vote(&p.b, VoteState::Assent, &p.prop).await;
    put(&p.a.engine, &seat).await;
    // 63.1.0: a row of the list whose past is not all held is left out by
    // itself and holds nothing up; D2's seating has landed, so D2 is read.
    assert_eq!(
        w.keys()
            .await
            .expect("once the seating lands the list reads; D2's incomplete row is left out alone"),
        BTreeSet::from([
            p.a.pen.iss.clone(),
            p.b.pen.iss.clone(),
            p.d2.pen.iss.clone()
        ])
    );
    put(&p.a.engine, &ghost).await;
    assert_eq!(
        w.keys()
            .await
            .expect("the row is read once the named row lands"),
        BTreeSet::from([
            p.a.pen.iss.clone(),
            p.b.pen.iss.clone(),
            p.d2.pen.iss.clone()
        ])
    );
}

async fn trusted_through_body(dsn: &str) {
    let w = world(dsn).await;
    let before = w.both().await;
    let st = sign(&w.x, &held_naming(&w, &w.x, &NOBODY)).await;
    let id = w.put(&st).await;
    assert_eq!(w.both().await, before);
    let rev = sign(
        &w.x,
        &revoke_key(
            &w.x.pen,
            &KeyRevocation {
                revoked_key: &w.x.pen.iss,
                revoked_after_ms: Some(T0),
                placement: GrantPlacement::Federation,
                cites: &[],
                trusted_through: &[id.0],
                asserted_at_ms: T0 + 1_000,
            },
        )
        .unwrap(),
    )
    .await;
    w.put(&rev).await;
    assert_eq!(
        w.room().await.expect("the room reads"),
        before.0,
        "a key's end of itself does not wait for a row it names as trusted"
    );
}

both!(
    sqlite_a_row_naming_an_unheld_row_that_no_seated_key_signed_is_no_part_of_the_reading,
    postgres_a_row_naming_an_unheld_row_that_no_seated_key_signed_is_no_part_of_the_reading,
    unheld_target_body
);
both!(
    sqlite_a_window_over_an_occurrence_headed_at_an_unheld_row_is_no_part_of_the_reading,
    postgres_a_window_over_an_occurrence_headed_at_an_unheld_row_is_no_part_of_the_reading,
    unheld_head_body
);
both!(
    sqlite_an_objection_naming_an_unheld_row_that_no_seated_key_signed_is_no_part_of_the_reading,
    postgres_an_objection_naming_an_unheld_row_that_no_seated_key_signed_is_no_part_of_the_reading,
    unheld_objection_body
);
both!(
    sqlite_a_window_over_another_identitys_roster_is_no_part_of_the_reading,
    postgres_a_window_over_another_identitys_roster_is_no_part_of_the_reading,
    own_occurrence_window_body
);
both!(
    sqlite_a_seated_keys_row_naming_an_unheld_row_is_left_out_and_named,
    postgres_a_seated_keys_row_naming_an_unheld_row_is_left_out_and_named,
    member_row_waits_body
);
both!(
    sqlite_the_other_members_remove_a_member_whose_row_named_an_unheld_row,
    postgres_the_other_members_remove_a_member_whose_row_named_an_unheld_row,
    members_remove_body
);
both!(
    sqlite_a_row_is_read_once_the_seating_and_the_named_row_have_landed,
    postgres_a_row_is_read_once_the_seating_and_the_named_row_have_landed,
    seating_lands_body
);
both!(
    sqlite_a_row_an_end_names_under_trusted_through_leaves_the_reading_waiting,
    postgres_a_row_an_end_names_under_trusted_through_leaves_the_reading_waiting,
    trusted_through_body
);

async fn record_last_body(dsn: &str) {
    let w = world_with(dsn, false).await;
    let before = w.both().await;
    let st = sign(&w.x, &held_naming(&w, &w.x, &NOBODY)).await;
    w.put(&st).await;
    assert_eq!(
        w.both().await,
        before,
        "a row whose signer has no record yet is no part of the reading"
    );
    w.put(&w.x.record).await;
    assert_eq!(
        w.both().await,
        before,
        "the record landing last leaves the reading as it was"
    );
}

async fn cosigned_addition_body(dsn: &str) {
    let w = world(dsn).await;
    let head = RowId::of_statement(&w.x.record).unwrap();
    let own = sign(
        &w.x,
        &occurrence(&w.x.pen, &add_at(&w.x, &head, &w.p.a, 2_000)).unwrap(),
    )
    .await;
    let cosign = sign(&w.p.a, &further_voice(&own, &w.p.a.pen).unwrap()).await;
    let own_id = w.put(&own).await;
    w.put(&cosign).await;
    let at = WindowAt {
        cohort_scope: "self",
        group: None,
    };
    let held = sign(&w.x, &window_held(&w.x.pen, &at, &own_id.0, T0).unwrap()).await;
    w.put(&held).await;
    assert!(
        w.keys().await.is_ok(),
        "a roster that carries the key's own signature on its addition is read"
    );
}

async fn withdrawal_by_another_key_body(dsn: &str) {
    use ciris_persist::ask::produce::claim_withdraw;
    let w = world(dsn).await;
    let before = w.both().await;
    let st = sign(
        &w.x,
        &claim_withdraw(&w.x.pen, &w.p.prop_st, None, T0).unwrap(),
    )
    .await;
    w.put(&st).await;
    assert_eq!(
        w.both().await,
        before,
        "a withdrawal signed by a key that did not sign the proposal withdraws nothing"
    );
}

both!(
    sqlite_a_row_whose_signer_record_lands_last_leaves_the_reading_as_it_was,
    postgres_a_row_whose_signer_record_lands_last_leaves_the_reading_as_it_was,
    record_last_body
);
both!(
    sqlite_a_roster_that_carries_the_keys_own_signature_on_its_addition_is_read,
    postgres_a_roster_that_carries_the_keys_own_signature_on_its_addition_is_read,
    cosigned_addition_body
);
both!(
    sqlite_a_withdrawal_signed_by_a_key_that_did_not_sign_the_proposal_withdraws_nothing,
    postgres_a_withdrawal_signed_by_a_key_that_did_not_sign_the_proposal_withdraws_nothing,
    withdrawal_by_another_key_body
);

async fn pending_change_and_unheld_row_body(dsn: &str) {
    let w = world(dsn).await;
    let unheld_head = [0xC3u8; 32];
    let change = Change {
        voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        kind: GroupKind::Community,
        group: &w.group,
        member: &w.x.pen.iss,
        head: &unheld_head,
        further_heads: &[],
        effective_at_ms: 2_000,
        asserted_at_ms: 2_000,
        voice: RoomVoice::Public,
    };
    let wd = counted_widening(&w.ra.pen, &change, &NOBODY, None, 2_000)
        .expect("step 1: the widening drafts");
    let wd = sign(&w.ra, &wd).await;
    let wd_c = sign(&w.rb, &further_voice(&wd, &w.rb.pen).expect("voice")).await;
    w.put(&wd).await;
    w.put(&wd_c).await;
    let alone = w
        .room()
        .await
        .expect("step 2: a pending change alone reads");
    let st = sign(&w.x, &held_naming(&w, &w.x, &NOBODY)).await;
    w.put(&st).await;
    assert_eq!(
        w.room().await.expect("step 3: the room reads with both"),
        alone,
        "the pending change is left out alone whether or not the other row is there"
    );
}

both!(
    sqlite_a_pending_change_with_an_unheld_past_is_left_out_alone_beside_an_unheld_row,
    postgres_a_pending_change_with_an_unheld_past_is_left_out_alone_beside_an_unheld_row,
    pending_change_and_unheld_row_body
);

both!(
    sqlite_the_read_for_a_removal_names_that_members_rows_alone,
    postgres_the_read_for_a_removal_names_that_members_rows_alone,
    removal_read_names_the_members_rows_body
);
