//! The objection of a device that is being removed or was removed: a
//! device list's request names the device, and the device answers it with an
//! objection whose refs name only what it had BEFORE the landing: the
//! request and the head the request was made at, never the current heads. An
//! answer that has the landing in its past, or that answers a second request
//! signed on top of the landing, changes nothing, so the producer refuses
//! both by name.
//!
//! Every row is made by a producer, signed by a person's own key and put
//! through the statement door. Postgres runs when `CIRIS_PERSIST_TEST_PG_URL`
//! is set. The whole day of a removal by one of two devices is read here too:
//! the landing, a later post of the removed device, an older one the waiting
//! row does or doesn't cite, and the objection.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{
    object_to_removal, removal_objection_token as token, removals_to_object, roster_vote,
    window_held_citing, window_landing, Landing, RemovalLanding, VoteState, WindowAt,
};
use ciris_persist::ask::produce::{
    claim_withdraw, config_set, evict_device, further_voice, key_record, occurrence, BindingScope,
    ClaimScope, ConfigSet, Eviction, GrantPlacement, KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::{
    device_removal_next, device_removal_next_citing, devices_of, RemovalStep,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const DAY_MS: u64 = 86_400_000;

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

async fn person(ty: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "object-removal").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("object-removal-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("object-removal".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row")
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    row(st)
}

/// P (the first device, the person's genesis key) and dB (a second device
/// added at `2_000`), both held by `store`.
struct World {
    store: Engine,
    p: Person,
    db: Person,
    add: RowId,
    db_rec: RowId,
}

async fn world(dsn: &str) -> World {
    let p = person("user").await;
    let db = person("user").await;
    let store = Engine::with_signer_pre_genesis(
        {
            let seed = fresh();
            let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "object-removal").unwrap();
            Arc::new(LocalSigner::from_parts(
                SigningKey::from_bytes(&seed),
                format!("object-removal-{}", hex::encode(&seed[..4])),
                Some(Arc::new(mldsa)),
                Some("object-removal".into()),
            ))
        },
        dsn,
    )
    .await
    .expect("store");
    let db_rec = key_record(&KeyRecord {
        key: &db.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("record");
    let db_rec = db.engine.sign_draft(&db_rec).await.expect("sign");
    let p_row = row(&p.record);
    let add = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &db.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &p_row.0,
            further_heads: &[],
            cites: &[row(&db_rec).0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("add");
    let add_p = p.engine.sign_draft(&add).await.expect("sign");
    let add_d = db
        .engine
        .sign_draft(&further_voice(&add_p, &db.pen).expect("voice"))
        .await
        .expect("sign");
    for st in [&p.record, &db_rec, &add_p, &add_d] {
        put(&store, st).await;
    }
    World {
        store,
        add: row(&add_p),
        db_rec: row(&db_rec),
        p,
        db,
    }
}

impl World {
    /// dB's request to take P off the list, made at `head`, dated `at`.
    async fn request(&self, head: &RowId, at: u64) -> RowId {
        let as_p = Pen {
            kid: self.db.pen.kid,
            iss: self.p.pen.iss.clone(),
        };
        let ev = evict_device(
            &as_p,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &self.p.pen.iss,
                occurrence_key_id: &self.p.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: &head.0,
                further_heads: &[],
                cites: &[self.db_rec.0, self.add.0],
                trusted_through: &[],
                asserted_at_ms: at,
            },
        )
        .expect("request");
        let st = self.db.engine.sign_draft(&ev).await.expect("sign");
        put(&self.store, &st).await
    }

    /// dB's waiting row and its landing a day later over `request`: the
    /// landing row.
    async fn land(&self, request: &RowId, at: u64) -> RowId {
        self.land_citing(request, &[], at).await
    }

    /// [`Self::land`], the waiting row citing `cited`.
    async fn land_citing(&self, request: &RowId, cited: &[RowId], at: u64) -> RowId {
        let cited: Vec<[u8; 32]> = cited.iter().map(|r| r.0).collect();
        let w = WindowAt {
            cohort_scope: "self",
            group: None,
        };
        let held = self
            .db
            .engine
            .sign_draft(
                &window_held_citing(&self.db.pen, &w, &request.0, &cited, at).expect("held"),
            )
            .await
            .expect("sign");
        let held = put(&self.store, &held).await;
        let landed = self
            .db
            .engine
            .sign_draft(
                &window_landing(
                    &self.db.pen,
                    &w,
                    Landing::Landed,
                    &request.0,
                    &held.0,
                    &[],
                    at + DAY_MS,
                )
                .expect("landing"),
            )
            .await
            .expect("sign");
        put(&self.store, &landed).await
    }

    /// An ordinary row of P about itself, `leaf` its key, dated `at`. It names
    /// nothing of the list.
    async fn post(&self, leaf: &str, at: u64) -> RowId {
        let value = Value::Map(vec![(Value::Text("n".into()), Value::Uint(at))]);
        let d = config_set(
            &self.p.pen,
            &ConfigSet {
                node: &self.p.pen.iss,
                key: leaf,
                value: &value,
                scope: ClaimScope::SelfCollective,
                head: None,
                replaces: None,
                asserted_at_ms: at,
            },
        )
        .expect("post");
        let st = self.p.engine.sign_draft(&d).await.expect("sign");
        put(&self.store, &st).await
    }

    /// Whether P is on the device list, read the same for everyone.
    async fn on_list(&self) -> bool {
        devices_of(
            self.store.federation_directory().as_ref(),
            &self.p.pen.iss,
            false,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        .expect("devices")
        .into_iter()
        .any(|d| d.key == self.p.pen.iss)
    }

    async fn objection(&self, request: &RowId, head: Option<&RowId>, at: u64) -> Draft {
        object_to_removal(
            self.store.federation_directory().as_ref(),
            &self.p.pen,
            request,
            head,
            at,
        )
        .await
        .expect("the objection")
    }

    async fn to_object(&self) -> Vec<RowId> {
        removals_to_object(self.store.federation_directory().as_ref(), &self.p.pen.iss)
            .await
            .expect("removals to object")
            .into_iter()
            .map(|r| r.request)
            .collect()
    }
}

fn names(d: &Draft, r: &RowId) -> bool {
    d.payload.windows(32).any(|w| w == r.0)
}

/// The draft names the request and the head the request was made at, and no
/// row of the landing.
async fn the_refs_are_what_the_device_had_before(dsn: &str) {
    let w = world(dsn).await;
    let r = w.request(&w.add, 3_000).await;
    let listed = removals_to_object(w.store.federation_directory().as_ref(), &w.p.pen.iss)
        .await
        .expect("list");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].request, r);
    assert_eq!(
        listed[0].head,
        Some(w.add),
        "the head the request was made at"
    );
    assert_ne!(listed[0].landing, RemovalLanding::Landed);
    let landing = w.land(&r, 3_100).await;
    let d = w.objection(&r, None, 3_200 + DAY_MS).await;
    assert!(names(&d, &r), "it names the request");
    assert!(
        names(&d, &w.add),
        "it names the head the request was made at"
    );
    assert!(!names(&d, &landing), "it never names the landing");
    // Signed as the device, put, and it is off the list of requests to answer.
    let st = w.p.engine.sign_draft(&d).await.expect("sign");
    put(&w.store, &st).await;
    assert!(
        w.to_object().await.is_empty(),
        "the request is answered: nothing more to object to"
    );
}

/// A head the caller gives that has the landing in its past is refused by
/// name; the same answer with the landing's own row as its head is too.
async fn the_landing_in_the_refs_is_refused(dsn: &str) {
    let w = world(dsn).await;
    let r = w.request(&w.add, 3_000).await;
    let landing = w.land(&r, 3_100).await;
    for head in [&landing] {
        let e = object_to_removal(
            w.store.federation_directory().as_ref(),
            &w.p.pen,
            &r,
            Some(head),
            4_000 + DAY_MS,
        )
        .await
        .expect_err("the landing is in the head's past");
        assert!(
            e.to_string().contains(token::NAMES_THE_LANDING),
            "refused by name: {e}"
        );
    }
    // The head before the landing is accepted.
    object_to_removal(
        w.store.federation_directory().as_ref(),
        &w.p.pen,
        &r,
        Some(&w.add),
        4_000 + DAY_MS,
    )
    .await
    .expect("a head before the landing is fine");
}

/// A second request signed on top of the landing is not answered; the first
/// stays on the list.
async fn a_second_request_on_top_of_the_landing_is_left_out(dsn: &str) {
    let w = world(dsn).await;
    let r1 = w.request(&w.add, 3_000).await;
    let landing = w.land(&r1, 3_100).await;
    let r2 = w.request(&landing, 3_200 + DAY_MS).await;
    let listed = w.to_object().await;
    assert_eq!(listed, vec![r1], "only the first of the landing");
    let e = object_to_removal(
        w.store.federation_directory().as_ref(),
        &w.p.pen,
        &r2,
        None,
        5_000 + DAY_MS,
    )
    .await
    .expect_err("a second request");
    assert!(e.to_string().contains(token::SECOND_REQUEST), "{e}");
}

/// Two requests made at the same head while the device was away: two
/// objections, one each.
async fn two_removals_while_away_are_two_objections(dsn: &str) {
    let w = world(dsn).await;
    let r1 = w.request(&w.add, 3_000).await;
    let r2 = w.request(&w.add, 3_500).await;
    w.land(&r1, 3_100).await;
    w.land(&r2, 3_600).await;
    let mut want = vec![r1, r2];
    want.sort();
    assert_eq!(
        w.to_object().await,
        want,
        "each landing needs its objection"
    );
    let d1 = w.objection(&r1, None, 9_000 + DAY_MS).await;
    put(&w.store, &w.p.engine.sign_draft(&d1).await.expect("sign")).await;
    assert_eq!(w.to_object().await, vec![r2], "the second is still owed");
    let d2 = w.objection(&r2, None, 9_001 + DAY_MS).await;
    put(&w.store, &w.p.engine.sign_draft(&d2).await.expect("sign")).await;
    assert!(w.to_object().await.is_empty());
}

/// Only the device the request names answers it, as itself.
async fn only_the_removed_device_objects(dsn: &str) {
    let w = world(dsn).await;
    let r = w.request(&w.add, 3_000).await;
    let e = object_to_removal(
        w.store.federation_directory().as_ref(),
        &w.db.pen,
        &r,
        None,
        4_000,
    )
    .await
    .expect_err("dB is not the device named");
    assert!(e.to_string().contains(token::NOT_THE_REMOVED_DEVICE), "{e}");
}

/// The Kernel's reading: P is off the list once the day's landing is read,
/// an answer that names the landing changes nothing, and an answer that does
/// not name it puts P on the list again.
async fn the_objection_puts_the_device_back(dsn: &str) {
    let w = world(dsn).await;
    let dir = w.store.federation_directory();
    assert!(w.on_list().await, "P is on the list before the request");
    let r = w.request(&w.add, 3_000).await;
    let landing = w.land(&r, 3_100).await;
    assert!(!w.on_list().await, "the day's landing took P off the list");
    // Control: an answer that names the landing changes nothing.
    let control = roster_vote(
        dir.as_ref(),
        &w.p.pen,
        VoteState::Raised,
        &w.p.pen.iss,
        &landing.0,
        &w.db.pen.iss,
        None,
        4_000 + DAY_MS,
    )
    .await
    .expect("the control answer");
    put(
        &w.store,
        &w.p.engine.sign_draft(&control).await.expect("sign"),
    )
    .await;
    assert!(
        !w.on_list().await,
        "an answer that names the landing changes nothing"
    );
    // The objection through the producer.
    let d = w.objection(&r, None, 5_000 + DAY_MS).await;
    put(&w.store, &w.p.engine.sign_draft(&d).await.expect("sign")).await;
    assert!(w.on_list().await, "P is on the list again");
    assert!(w.to_object().await.is_empty());
}

/// A row the removed device signed later, beside the landing, undoes the
/// removal whenever it arrives.
async fn a_later_post_undoes_the_removal(dsn: &str) {
    let w = world(dsn).await;
    let r = w.request(&w.add, 3_000).await;
    w.land(&r, 3_100).await;
    assert!(!w.on_list().await, "the day's landing took P off the list");
    w.post("later", 5_000).await;
    assert!(w.on_list().await, "P signed something: it is on the list");
}

/// An older row of the removed device that the waiting row doesn't cite counts
/// as a sign of life.
async fn a_post_the_waiting_row_does_not_cite_undoes_it(dsn: &str) {
    let w = world(dsn).await;
    w.post("older", 2_500).await;
    let r = w.request(&w.add, 3_000).await;
    w.land(&r, 3_100).await;
    assert!(w.on_list().await, "nothing is cited: every row of P counts");
}

/// The same row cited: the removal stands, also with a still older one that
/// nobody cited, and a later one undoes it.
async fn a_cited_post_leaves_the_removal_standing(dsn: &str) {
    let w = world(dsn).await;
    w.post("oldest", 2_300).await;
    let newest = w.post("older", 2_500).await;
    let r = w.request(&w.add, 3_000).await;
    w.land_citing(&r, &[newest], 3_100).await;
    assert!(!w.on_list().await, "P's newest row is the cited one");
    w.post("between", 2_400).await;
    assert!(
        !w.on_list().await,
        "a row signed earlier than the cited one, arriving late, is no sign of life"
    );
    w.post("later", 2_600).await;
    assert!(
        w.on_list().await,
        "a row signed later than the cited one is"
    );
}

/// After a late row the same request stays: a new waiting row cites the late
/// row, the day runs again and the device comes off.
async fn a_late_post_is_cited_and_the_day_runs_again(dsn: &str) {
    let w = world(dsn).await;
    let r = w.request(&w.add, 3_000).await;
    w.land(&r, 3_100).await;
    let late = w.post("late", 5_000).await;
    assert!(w.on_list().await, "undone by the late row");
    w.land_citing(&r, &[late], 6_000 + DAY_MS).await;
    assert!(!w.on_list().await, "the second day took P off the list");
}

/// One of two devices takes the other off with nothing but
/// `device_removal_next`: request, waiting row, a late row of the other device
/// that starts the day again, landing, off the list. Then the other device
/// objects, and the next step says so.
async fn the_steps_of_a_removal(dsn: &str) {
    let w = world(dsn).await;
    let dir = w.store.federation_directory();
    w.post("older", 2_500).await;
    let next = |at: u64| {
        let dir = w.store.federation_directory();
        let (p, pen) = (w.p.pen.iss.clone(), &w.db.pen);
        async move {
            device_removal_next(dir.as_ref(), &p, &p, pen, &[], at as i64)
                .await
                .expect("next step")
        }
    };
    let keep = |d: Draft| {
        let w = &w;
        async move {
            let st = w.db.engine.sign_draft(&d).await.expect("sign");
            put(&w.store, &st).await
        }
    };
    let RemovalStep::Ask(d) = next(3_000).await else {
        panic!("first the request")
    };
    let r = keep(d).await;
    let RemovalStep::Wait {
        request,
        draft,
        restarted_by: None,
    } = next(3_100).await
    else {
        panic!("then the waiting row")
    };
    assert_eq!(request, r);
    keep(draft).await;
    let day = 3_100 + DAY_MS;
    match next(3_200).await {
        RemovalStep::Waiting { until_ms, .. } => assert_eq!(until_ms, day as i64),
        o => panic!("the day runs: {o:?}"),
    }
    assert!(w.on_list().await, "nothing has landed yet");
    let late = w.post("late", 9_000).await;
    let RemovalStep::Wait {
        request,
        draft,
        restarted_by,
    } = next(10_000).await
    else {
        panic!("the late row starts a new day")
    };
    assert_eq!((request, restarted_by), (r, Some(late)), "the same request");
    keep(draft).await;
    assert!(
        matches!(next(day).await, RemovalStep::Waiting { .. }),
        "the first day no longer counts"
    );
    let RemovalStep::Land { draft, .. } = next(10_000 + DAY_MS).await else {
        panic!("then the landing")
    };
    keep(draft).await;
    assert!(!w.on_list().await, "P is off the list");
    assert!(
        matches!(
            next(11_000 + DAY_MS).await,
            RemovalStep::Removed { is_final: false }
        ),
        "one of two devices: P can still undo it"
    );
    let no = w.objection(&r, None, 12_000 + DAY_MS).await;
    let st = w.p.engine.sign_draft(&no).await.expect("sign");
    put(&w.store, &st).await;
    assert!(w.on_list().await, "P objected: it is on the list");
    match next(13_000 + DAY_MS).await {
        RemovalStep::Objected { request, by } => {
            assert_eq!(request, r);
            assert!(by.contains(&w.p.pen.iss));
        }
        o => panic!("P said no: {o:?}"),
    }
    // A device never takes itself off this way.
    device_removal_next(dir.as_ref(), &w.p.pen.iss, &w.db.pen.iss, &w.db.pen, &[], 1)
        .await
        .expect_err("itself");
}

/// The device being removed says no and takes it back until it has signed
/// more rows over the request than a waiting row cites. Each of those rows
/// starts the day again unless the waiting row cites that very row, so the old
/// request cannot land alone any more: the next step is a new request, the
/// reading follows it, and a day later the device is off. Read with a waiting
/// row that cites at most 4 rows (64 for a host: the same step, fewer rows to
/// sign here); up to that number the same request goes on.
async fn past_the_cited_rows_the_device_asks_again(dsn: &str) {
    const CITES: usize = 4;
    let w = world(dsn).await;
    let next = |at: u64| {
        let dir = w.store.federation_directory();
        let (p, pen) = (w.p.pen.iss.clone(), &w.db.pen);
        async move {
            device_removal_next_citing(dir.as_ref(), &p, &p, pen, &[], at as i64, CITES)
                .await
                .expect("next step")
        }
    };
    let keep = |d: Draft| {
        let w = &w;
        async move {
            let st = w.db.engine.sign_draft(&d).await.expect("sign");
            put(&w.store, &st).await
        }
    };
    // No, and the no taken back: two rows of P over the request.
    let no_and_back = |r: RowId, at: u64| {
        let w = &w;
        async move {
            let no = w.objection(&r, None, at).await;
            let no = w.p.engine.sign_draft(&no).await.expect("sign");
            put(&w.store, &no).await;
            let back = claim_withdraw(&w.p.pen, &no, None, at + 1).expect("take it back");
            let back = w.p.engine.sign_draft(&back).await.expect("sign");
            put(&w.store, &back).await;
        }
    };
    let RemovalStep::Ask(d) = next(3_000).await else {
        panic!("first the request")
    };
    let r = keep(d).await;
    let RemovalStep::Wait { draft, .. } = next(3_100).await else {
        panic!("then the waiting row")
    };
    keep(draft).await;
    // Four rows of P over the request: as many as a waiting row cites. The
    // same request goes on, with every one of them cited.
    no_and_back(r, 4_000).await;
    no_and_back(r, 4_010).await;
    let RemovalStep::Wait {
        request,
        draft,
        restarted_by: Some(_),
    } = next(5_000).await
    else {
        panic!("up to the number cited the same request goes on")
    };
    assert_eq!(request, r, "the same request");
    keep(draft).await;
    assert!(
        matches!(next(5_100).await, RemovalStep::Waiting { request, .. } if request == r),
        "its new day runs"
    );
    // Two more: six rows over the request, more than a waiting row cites.
    no_and_back(r, 6_000).await;
    assert!(w.on_list().await, "nothing has landed");
    let RemovalStep::Ask(d) = next(10_000).await else {
        panic!("the old request cannot land alone any more: ask again")
    };
    let r2 = keep(d).await;
    assert_ne!(r2, r, "a new request");
    let RemovalStep::Wait {
        request,
        draft,
        restarted_by: None,
    } = next(10_100).await
    else {
        panic!("the waiting row of the new request")
    };
    assert_eq!(request, r2, "the reading follows the new request");
    keep(draft).await;
    assert!(
        matches!(next(10_200).await, RemovalStep::Waiting { request, .. } if request == r2),
        "its day runs"
    );
    let RemovalStep::Land { request, draft } = next(10_100 + DAY_MS).await else {
        panic!("then the landing")
    };
    assert_eq!(request, r2);
    keep(draft).await;
    assert!(!w.on_list().await, "P is off the list");
}

macro_rules! both {
    ($name:ident, $body:ident $(, #[$attr:meta])*) => {
        mod $name {
            use super::*;
            $(#[$attr])*
            #[test]
            fn sqlite() {
                big(|| async { super::$body("sqlite::memory:").await });
            }
            $(#[$attr])*
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    super::$body(&dsn).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

both!(
    refs_are_what_the_device_had_before,
    the_refs_are_what_the_device_had_before
);
both!(
    landing_in_the_refs_is_refused,
    the_landing_in_the_refs_is_refused
);
both!(
    second_request_is_left_out,
    a_second_request_on_top_of_the_landing_is_left_out
);
both!(
    two_removals_while_away,
    two_removals_while_away_are_two_objections
);
both!(only_the_removed_device, only_the_removed_device_objects);
both!(
    objection_puts_the_device_back,
    the_objection_puts_the_device_back
);
both!(steps_of_a_removal, the_steps_of_a_removal);
both!(
    past_the_cited_rows_asks_again,
    past_the_cited_rows_the_device_asks_again
);
both!(later_post_undoes, a_later_post_undoes_the_removal);
both!(
    uncited_post_undoes,
    a_post_the_waiting_row_does_not_cite_undoes_it
);
both!(
    cited_post_does_not,
    a_cited_post_leaves_the_removal_standing
);
both!(
    late_post_then_a_new_day,
    a_late_post_is_cited_and_the_day_runs_again
);

fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}
