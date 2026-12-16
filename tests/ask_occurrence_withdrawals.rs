//! A withdrawal of an `identity:occurrence` ends where it is placed, never a
//! seat (`ask::seats`): every row is made by a producer, signed by a person's
//! own key and put through the statement door; every answer is the crate's.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::VoteState;
use ciris_persist::ask::produce::claim_withdraw;
use ciris_persist::ask::produce::{
    evict_device, key_record, occurrence, revoke_key, BindingScope, Eviction, GrantPlacement,
    KeyRecord, KeyRevocation, Occurrence, OccurrenceKind,
};
use ciris_persist::ask::produce::{further_voice, Pen};
use ciris_persist::ask::seats::{person_keys, AskError};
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

struct RosterWorld {
    a: Person,
    b: Person,
    d2: Person,
    d1_add_st: Vec<u8>,
    prop_st: Vec<u8>,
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
        a,
        b,
        d2,
        d1_add_st,
        prop_st,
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
    ($sq:ident, $pg:ident, $body:ident, ignore = $why:literal) => {
        #[ignore = $why]
        #[tokio::test(flavor = "multi_thread")]
        async fn $sq() {
            $body("sqlite::memory:").await;
        }

        #[cfg(feature = "postgres")]
        #[ignore = $why]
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

/// The live key set of the world's person (its first key included).
async fn read(w: &RosterWorld) -> Result<BTreeSet<String>, AskError> {
    let dir = w.a.engine.federation_directory();
    person_keys(dir.as_ref(), &w.a.pen.iss).await
}

fn keys(ks: &[&Person]) -> BTreeSet<String> {
    ks.iter().map(|p| p.pen.iss.clone()).collect()
}

async fn withdraw(w: &RosterWorld, by: &Person, target: &[u8]) -> RowId {
    let at = u64::try_from(now_ms()).unwrap() + 2_000;
    let st = sign(by, &claim_withdraw(&by.pen, target, None, at).unwrap()).await;
    put(&w.a.engine, &st).await
}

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

/// P's add of `dev`, placed at `scope`, headed at `head`.
fn add_at<'a>(
    p: &'a Person,
    head: &'a RowId,
    dev: &'a Person,
    at: u64,
    scope: BindingScope<'a>,
) -> Occurrence<'a> {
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
        at: scope,
    }
}

/// P's second occurrence of `dev`, placed at the federation and headed at
/// P's key record, with the device's own voice. Returns its statement.
async fn federation_add(w: &RosterWorld, dev: &Person) -> Vec<u8> {
    let head = RowId::of_statement(&w.a.record).unwrap();
    let st = sign(
        &w.a,
        &occurrence(
            &w.a.pen,
            &add_at(&w.a, &head, dev, 3_000, BindingScope::Federation),
        )
        .unwrap(),
    )
    .await;
    let voice = sign(dev, &further_voice(&st, &dev.pen).unwrap()).await;
    put(&w.a.engine, &st).await;
    put(&w.a.engine, &voice).await;
    st
}

async fn device_withdraws_its_own_body(dsn: &str) {
    let w = roster_world(dsn).await;
    assert_eq!(read(&w).await.unwrap(), keys(&[&w.a, &w.b]));
    withdraw(&w, &w.b, &w.d1_add_st).await;
    assert_eq!(
        read(&w).await.expect("the withdrawal is read"),
        keys(&[&w.a, &w.b]),
        "a device's withdrawal of its own occurrence ends no seat"
    );
}

async fn first_key_withdraws_a_device_body(dsn: &str) {
    let w = roster_world(dsn).await;
    assert_eq!(read(&w).await.unwrap(), keys(&[&w.a, &w.b]));
    withdraw(&w, &w.a, &w.d1_add_st).await;
    assert_eq!(
        read(&w).await.expect("the withdrawal is read"),
        keys(&[&w.a, &w.b]),
        "the first key's withdrawal of an occurrence ends no seat"
    );
}

async fn federation_placed_body(dsn: &str) {
    let w = person(dsn).await;
    let d1 = person(dsn).await;
    put(&w.engine, &w.record).await;
    let rec = sign(&d1, &key_record(&issued(&w, &d1)).unwrap()).await;
    put(&w.engine, &rec).await;
    let head = RowId::of_statement(&w.record).unwrap();
    let st = sign(
        &w,
        &occurrence(
            &w.pen,
            &add_at(&w, &head, &d1, 2_000, BindingScope::Federation),
        )
        .unwrap(),
    )
    .await;
    let voice = sign(&d1, &further_voice(&st, &d1.pen).unwrap()).await;
    put(&w.engine, &st).await;
    put(&w.engine, &voice).await;
    let dir = w.engine.federation_directory();
    let seated = keys(&[&w, &d1]);
    assert_eq!(person_keys(dir.as_ref(), &w.pen.iss).await.unwrap(), seated);
    let at = u64::try_from(now_ms()).unwrap() + 2_000;
    let wd = sign(&w, &claim_withdraw(&w.pen, &st, None, at).unwrap()).await;
    put(&w.engine, &wd).await;
    assert_eq!(
        person_keys(dir.as_ref(), &w.pen.iss)
            .await
            .expect("the withdrawal is read"),
        seated,
        "a withdrawal of a federation-placed occurrence ends no seat"
    );
}

async fn three_keys_body(dsn: &str) {
    let w = roster_world(dsn).await;
    let assent = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    put(&w.a.engine, &assent).await;
    let seated = keys(&[&w.a, &w.b, &w.d2]);
    assert_eq!(read(&w).await.unwrap(), seated);
    let fed = federation_add(&w, &w.b).await;
    assert_eq!(
        read(&w).await.expect("the second occurrence is read"),
        seated,
        "a second occurrence of a seated key among three keys ends no seat"
    );
    withdraw(&w, &w.a, &fed).await;
    assert_eq!(
        read(&w).await.expect("the withdrawal is read"),
        seated,
        "the withdrawal of a second occurrence among three keys ends no seat"
    );
}

/// The proposer withdraws an open addition; an assent that does not name the
/// withdrawal seats the key.
async fn open_addition_body(dsn: &str) {
    let w = roster_world(dsn).await;
    assert_eq!(read(&w).await.unwrap(), keys(&[&w.a, &w.b]));
    withdraw(&w, &w.a, &w.prop_st).await;
    let assent = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    put(&w.a.engine, &assent).await;
    assert_eq!(
        read(&w).await.expect("the list is read"),
        keys(&[&w.a, &w.b, &w.d2]),
        "an assent that does not name the withdrawal seats the key"
    );
}

async fn assent_naming_the_withdrawal_body(dsn: &str) {
    let w = roster_world(dsn).await;
    assert_eq!(read(&w).await.unwrap(), keys(&[&w.a, &w.b]));
    let wd = withdraw(&w, &w.a, &w.prop_st).await;
    let assent = w.vote(&w.b, VoteState::Assent, &wd).await;
    put(&w.a.engine, &assent).await;
    assert!(
        read(&w).await.map_or(true, |s| !s.contains(&w.d2.pen.iss)),
        "an assent naming a withdrawal seats no key"
    );
}

async fn landed_addition_body(dsn: &str) {
    let w = roster_world(dsn).await;
    let assent = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    put(&w.a.engine, &assent).await;
    let seated = keys(&[&w.a, &w.b, &w.d2]);
    assert_eq!(read(&w).await.unwrap(), seated);
    withdraw(&w, &w.a, &w.prop_st).await;
    assert_eq!(
        read(&w).await.expect("the withdrawal is read"),
        seated,
        "a withdrawal of a landed addition ends no seat"
    );
}

async fn eviction_by_count_body(dsn: &str) {
    let w = roster_world(dsn).await;
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    let yes_id = put(&w.a.engine, &yes).await;
    assert_eq!(read(&w).await.unwrap(), keys(&[&w.a, &w.b, &w.d2]));
    let at = u64::try_from(now_ms()).unwrap() + 5_000;
    let evict = sign(
        &w.a,
        &evict_device(
            &w.a.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &w.a.pen.iss,
                occurrence_key_id: &w.d2.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: &w.prop.0,
                further_heads: &[],
                cites: &[RowId::of_statement(&w.a.record).unwrap().0, yes_id.0],
                trusted_through: &[],
                asserted_at_ms: at,
            },
        )
        .unwrap(),
    )
    .await;
    let ev = put(&w.a.engine, &evict).await;
    let no_more = w.vote(&w.b, VoteState::Assent, &ev).await;
    put(&w.a.engine, &no_more).await;
    assert_eq!(
        read(&w).await.unwrap(),
        keys(&[&w.a, &w.b]),
        "an eviction that lands by count ends the seat"
    );
}

async fn own_revocation_body(dsn: &str) {
    let w = roster_world(dsn).await;
    assert_eq!(read(&w).await.unwrap(), keys(&[&w.a, &w.b]));
    let at = u64::try_from(now_ms()).unwrap() + 2_000;
    let rev = sign(
        &w.b,
        &revoke_key(
            &w.b.pen,
            &KeyRevocation {
                revoked_key: &w.b.pen.iss,
                revoked_after_ms: None,
                placement: GrantPlacement::Federation,
                trusted_through: &[],
                asserted_at_ms: at,
            },
        )
        .unwrap(),
    )
    .await;
    put(&w.a.engine, &rev).await;
    assert_eq!(
        read(&w).await.unwrap(),
        keys(&[&w.a]),
        "a key's own revocation ends its seat"
    );
}

both!(
    sqlite_a_devices_withdrawal_of_its_own_occurrence_ends_no_seat,
    postgres_a_devices_withdrawal_of_its_own_occurrence_ends_no_seat,
    device_withdraws_its_own_body
);
both!(
    sqlite_the_first_keys_withdrawal_of_a_devices_occurrence_ends_no_seat,
    postgres_the_first_keys_withdrawal_of_a_devices_occurrence_ends_no_seat,
    first_key_withdraws_a_device_body
);
both!(
    sqlite_a_withdrawal_of_a_federation_placed_occurrence_ends_no_seat,
    postgres_a_withdrawal_of_a_federation_placed_occurrence_ends_no_seat,
    federation_placed_body
);
both!(
    sqlite_a_withdrawal_of_a_federation_placed_occurrence_ends_no_seat_among_three_keys,
    postgres_a_withdrawal_of_a_federation_placed_occurrence_ends_no_seat_among_three_keys,
    three_keys_body,
    ignore = "needs Kernel 0.7.4: a second occurrence of a seated key among three keys"
);
both!(
    sqlite_an_assent_that_does_not_name_the_withdrawal_seats_the_key,
    postgres_an_assent_that_does_not_name_the_withdrawal_seats_the_key,
    open_addition_body
);
both!(
    sqlite_an_assent_naming_a_withdrawal_seats_no_key,
    postgres_an_assent_naming_a_withdrawal_seats_no_key,
    assent_naming_the_withdrawal_body
);
both!(
    sqlite_a_withdrawal_of_a_landed_addition_ends_no_seat,
    postgres_a_withdrawal_of_a_landed_addition_ends_no_seat,
    landed_addition_body
);
both!(
    sqlite_an_eviction_that_lands_by_count_ends_the_seat,
    postgres_an_eviction_that_lands_by_count_ends_the_seat,
    eviction_by_count_body
);
both!(
    sqlite_a_keys_own_revocation_ends_its_seat,
    postgres_a_keys_own_revocation_ends_its_seat,
    own_revocation_body
);
