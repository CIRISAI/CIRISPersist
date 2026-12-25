//! v62.0.5 (CC 3.4.11; CC ruling 2026-12-04) -- the SELF-DECLARED AGE BAND:
//! the producer `ask::produce::age_self_declared` and the owner-only read
//! `Engine::age_band_fine(caller, subject)`, over a real store, both backends.
//!
//! - the producer places the row at `self` (`cohort_scope`) and has no
//!   placement parameter; a band outside the five, `level` included, is
//!   refused by the producer, and `level` by the admission policy;
//! - the read answers only the node's OWNER about THEMSELVES: another subject
//!   is `age_band_read_not_subject`, a caller who is not the owner is
//!   `age_band_read_not_owner`;
//! - the owner's own reading: a declared minor band reads as it is; a newer
//!   self-declared adult raises nothing (the subject's own series: it
//!   replaces the minor row and reads unknown); an expired row reads unknown;
//! - a row signed by another key than its subject's is HELD, never read.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(all(
    feature = "sqlite",
    feature = "postgres",
    feature = "scrub",
    feature = "test-anchor"
))]

use std::sync::Arc;

#[path = "common/seat_device.rs"]
mod seat_device;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    age_self_declared, further_voice, key_record, occurrence, owner_binding, BindingScope,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::federation::admission::DimensionAdmissionPolicy;
use ciris_persist::federation::age::AgeBandFine;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;

struct Store {
    dsn: String,
    drop: Option<(String, String)>,
}

fn sqlite() -> Store {
    Store {
        dsn: "sqlite::memory:".into(),
        drop: None,
    }
}

async fn postgres(test: &str) -> Option<Store> {
    let Ok(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("{test}: postgres half skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return None;
    };
    let name = format!("agecheck_{}", uuid::Uuid::new_v4().simple());
    let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    client
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .await
        .expect("create db");
    let (head, _) = base.rsplit_once('/').expect("a DSN with a database");
    Some(Store {
        dsn: format!("{head}/{name}"),
        drop: Some((base.clone(), name)),
    })
}

async fn drop_store(s: Store) {
    if let Some((base, name)) = s.drop {
        let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
            .await
            .expect("connect base");
        tokio::spawn(conn);
        client
            .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
            .await
            .expect("drop db");
    }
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

async fn person(dsn: &str, ty: &str) -> Person {
    person_at(dsn, ty, 0).await
}

/// A person whose key record is asserted at `at_ms`: a node or agent record
/// ends a bounded time after its `asserted_at`.
async fn person_at(dsn: &str, ty: &str, at_ms: u64) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "age-band").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("age-band-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("age-band".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], at_ms, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

/// `owner` binds `node` at `at` (the node voices it too), into `store`.
async fn bind(store: &Engine, owner: &Person, node: &Person, at: u64) -> Vec<u8> {
    let bd = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        at,
    )
    .expect("binding");
    let o = owner.engine.sign_draft(&bd).await.expect("sign");
    let n = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("sign");
    for (name, st) in [("owner", &o), ("node voice", &n)] {
        store
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|e| panic!("binding held ({name}): {e:?}"));
    }
    o
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

async fn world(store: &Store) -> (Person, Person, Person) {
    world_at(store, now_ms() - 3_600_000, now_ms() - 60_000).await
}

/// The scene with the node's record asserted at `record_at` and the binding
/// made at `bound_at`.
async fn world_at(store: &Store, record_at: u64, bound_at: u64) -> (Person, Person, Person) {
    let k = person_at(&store.dsn, "agent", record_at).await;
    let owner = person("sqlite::memory:", "user").await;
    let other = person("sqlite::memory:", "user").await;
    for p in [&k, &owner, &other] {
        k.engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record held");
    }
    bind(&k.engine, &owner, &k, bound_at).await;
    (k, owner, other)
}

async fn declare(k: &Person, who: &Person, band: &str, at: u64, exp: Option<u64>) {
    let d = age_self_declared(&who.pen, band, at, exp).expect("draft");
    let st = who.engine.sign_draft(&d).await.expect("sign");
    let out = k
        .engine
        .put_edition2_statement(&st, None)
        .await
        .unwrap_or_else(|e| panic!("{band} held: {e:?}"));
    assert!(
        matches!(out, StatementOutcome::Row { .. }),
        "{band}: {out:?}"
    );
}

fn refusal(e: &ciris_persist::federation::Error) -> String {
    e.to_string()
}

async fn body(store: &Store) {
    let (k, owner, other) = world(store).await;
    let me = owner.pen.iss.clone();
    let now = now_ms();

    // The producer: placement `self`, one of five bands, no `level`.
    let d: Draft = age_self_declared(&owner.pen, "13_15", now - 5_000, None).unwrap();
    let payload = ciris_verify_core::cde::decode(&d.payload).unwrap();
    assert_eq!(
        payload.get_text("cohort_scope"),
        Some(&Value::Text("self".into())),
        "the producer places at self"
    );
    for bad in ["level", "level:adult", "12_14", "", "unknown"] {
        let e = age_self_declared(&owner.pen, bad, now, None).expect_err(bad);
        assert!(
            refusal(&e).contains("edition2_payload_invalid"),
            "{bad}: {e}"
        );
    }
    let level = DimensionAdmissionPolicy::default()
        .check("scores", Some("age_self_declared:level:adult:v1"), "user")
        .expect_err("a self-declared level is reserved");
    assert!(
        format!("{level}").contains("self_declared_level_reserved")
            || format!("{level:?}").contains("SelfDeclaredLevelReserved"),
        "{level}"
    );

    // No row yet: unknown.
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::Unknown
    );

    // The owner declares 13_15 and reads it.
    declare(&k, &owner, "13_15", now - 5_000, None).await;
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::EarlyTeen13_15
    );

    // The two refusals, by name.
    let other_id = other.pen.iss.clone();
    let e = k.engine.age_band_fine(&me, &other_id).await.unwrap_err();
    assert!(refusal(&e).contains("age_band_read_not_subject"), "{e}");
    let e = k.engine.age_band_fine(&other_id, &me).await.unwrap_err();
    assert!(refusal(&e).contains("age_band_read_not_subject"), "{e}");
    let e = k
        .engine
        .age_band_fine(&other_id, &other_id)
        .await
        .unwrap_err();
    assert!(refusal(&e).contains("age_band_read_not_owner"), "{e}");
    let node = k.pen.iss.clone();
    let e = k.engine.age_band_fine(&node, &node).await.unwrap_err();
    assert!(refusal(&e).contains("age_band_read_not_owner"), "{e}");

    // A row signed by ANOTHER key than its subject's is held, never read.
    let forged = age_self_declared(&owner.pen, "under_13", now - 4_000, None).unwrap();
    let st = other.engine.sign_draft(&forged).await;
    if let Ok(st) = st {
        assert!(
            !matches!(
                k.engine.put_edition2_statement(&st, None).await,
                Ok(StatementOutcome::Row { .. })
            ),
            "a row signed by another key is admitted"
        );
    }
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::EarlyTeen13_15,
        "a row signed by another key is not read"
    );

    // A minor band newer than the 13_15 replaces it.
    declare(&k, &owner, "under_13", now - 3_000, None).await;
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::Under13
    );
    // A newer self-declared adult raises nothing: it replaces the minor row
    // in the subject's own series and reads unknown.
    declare(&k, &owner, "adult", now - 2_000, None).await;
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::Unknown
    );
    // A newest expired row leaves no current row: unknown.
    declare(&k, &owner, "16_17", now - 1_000, Some(now - 500)).await;
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::Unknown
    );
}

#[tokio::test]
async fn age_self_declared_sqlite() {
    body(&sqlite()).await;
}

#[tokio::test]
async fn age_self_declared_postgres() {
    let Some(s) = postgres("age_self_declared").await else {
        return;
    };
    body(&s).await;
    drop_store(s).await;
}

/// The owner's second device, seated by the owner's own occurrence row.
async fn second_device(k: &Person, owner: &Person) -> Person {
    second_device_added(k, owner).await.0
}

/// [`second_device`], with the row of the owner's list that adds it.
async fn second_device_added(
    k: &Person,
    owner: &Person,
) -> (
    Person,
    ciris_persist::federation::edition2::names::RowId,
    ciris_persist::federation::edition2::names::RowId,
) {
    // The owner's second device, seated by the owner's own occurrence row.
    let dev = person("sqlite::memory:", "user").await;
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&owner.pen.iss),
    })
    .expect("device record draft");
    let rec = dev.engine.sign_draft(&rec).await.expect("device signs");
    let held = |st: Vec<u8>| async move {
        k.engine
            .put_edition2_statement(&st, None)
            .await
            .expect("held");
    };
    held(rec.clone()).await;
    let rec_row = ciris_persist::federation::edition2::names::RowId::of_statement(&rec).unwrap();
    let head =
        ciris_persist::federation::edition2::names::RowId::of_statement(&owner.record).unwrap();
    let occ = occurrence(
        &owner.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &owner.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[rec_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_owner = owner.engine.sign_draft(&occ).await.expect("owner signs");
    let by_dev = dev
        .engine
        .sign_draft(&further_voice(&by_owner, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    let added = ciris_persist::federation::edition2::names::RowId::of_statement(&by_owner).unwrap();
    held(by_owner).await;
    held(by_dev).await;
    (dev, rec_row, added)
}

/// A person's second device declares the band as the person (the pen's `iss`
/// is the person, its `kid` the device's own key): the band is read. A key
/// that only claims the person is not read.
async fn device_body(store: &Store) {
    let (k, owner, _other) = world(store).await;
    let me = owner.pen.iss.clone();
    let now = now_ms();
    let dev = second_device(&k, &owner).await;
    let held = |st: Vec<u8>| {
        let k = &k;
        async move {
            k.engine
                .put_edition2_statement(&st, None)
                .await
                .expect("held");
        }
    };
    let as_person = |key: &Person| Pen {
        kid: key.pen.kid,
        iss: me.clone(),
    };
    // The owner's first band, then the second device's newer minor band.
    declare(&k, &owner, "16_17", now - 5_000, None).await;
    let d = age_self_declared(&as_person(&dev), "under_13", now - 3_000, None).expect("draft");
    held(dev.engine.sign_draft(&d).await.expect("sign")).await;
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::Under13,
        "a band the second device declares as the person is read"
    );
    // A key that only claims the person declares nothing.
    let stranger = person("sqlite::memory:", "user").await;
    held(stranger.record.clone()).await;
    let d = age_self_declared(&as_person(&stranger), "adult", now - 1_000, None).expect("draft");
    held(stranger.engine.sign_draft(&d).await.expect("sign")).await;
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        AgeBandFine::Under13,
        "a band a key declares by claiming the person is not read"
    );
}

/// The band is read for the owner's PERSON by a caller that is one of the
/// person's live devices (each stands for the person); a device the person
/// removed and a stranger's key are refused as not the owner.
async fn device_caller_body(store: &Store) {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    let (k, owner, _other) = world(store).await;
    let now = now_ms();
    let (dev, _, dev_added) = second_device_added(&k, &owner).await;
    let (gone, gone_record, gone_added) = second_device_added(&k, &owner).await;
    // Each declares a band in its own key's name.
    declare(&k, &dev, "13_15", now - 5_000, None).await;
    declare(&k, &gone, "13_15", now - 5_000, None).await;
    let stranger = person("sqlite::memory:", "user").await;
    k.engine
        .put_edition2_statement(&stranger.record, None)
        .await
        .expect("held");
    declare(&k, &stranger, "13_15", now - 5_000, None).await;
    let d = dev.pen.iss.clone();
    assert_eq!(
        k.engine.age_band_fine(&d, &d).await.unwrap(),
        AgeBandFine::EarlyTeen13_15,
        "a live device of the node's owner reads as the owner"
    );
    // The person removes `gone`.
    let removal = evict_device(
        &owner.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &owner.pen.iss,
            occurrence_key_id: &gone.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: now - 4_000,
            effective_at_ms: now - 4_000,
            head: &gone_added.0,
            // Both adds stand on the first record: the list has two heads.
            further_heads: &[dev_added.0],
            cites: &[gone_record.0, gone_added.0],
            trusted_through: &[],
            asserted_at_ms: now - 4_000,
        },
    )
    .expect("eviction");
    let removal = owner.engine.sign_draft(&removal).await.unwrap();
    k.engine
        .put_edition2_statement(&removal, None)
        .await
        .expect("held");
    // One device removes nobody at once (CC 3.3.6.4): until another device of
    // the person agrees, `gone` is still theirs.
    let i = gone.pen.iss.clone();
    assert_eq!(
        k.engine.age_band_fine(&i, &i).await.unwrap(),
        AgeBandFine::EarlyTeen13_15,
        "a removal by one of three devices has not landed"
    );
    seat_device::agree(
        &k.engine,
        &dev.engine,
        &dev.pen,
        &owner.pen,
        &ciris_persist::federation::edition2::names::RowId::of_statement(&removal).unwrap(),
        now - 3_500,
    )
    .await;
    for (who, what) in [
        (&gone, "a device the person removed"),
        (&stranger, "a stranger's key"),
    ] {
        let i = who.pen.iss.clone();
        let e = k.engine.age_band_fine(&i, &i).await.unwrap_err();
        assert!(
            refusal(&e).contains("age_band_read_not_owner"),
            "{what} is not the owner: {e}"
        );
    }
    assert_eq!(
        k.engine.age_band_fine(&d, &d).await.unwrap(),
        AgeBandFine::EarlyTeen13_15,
        "the live device still reads"
    );
}

#[tokio::test]
async fn age_device_caller_sqlite() {
    device_caller_body(&sqlite()).await;
}

#[tokio::test]
async fn age_device_caller_postgres() {
    let Some(s) = postgres("age_device_caller").await else {
        return;
    };
    device_caller_body(&s).await;
    drop_store(s).await;
}

/// Two devices of one person state different bands: the answer follows the
/// rule for two bands from one key (the newest `asserted_at` wins), whichever
/// device's row arrives first.
async fn two_bands_body(store: &Store, device_newer: bool, device_first: bool) {
    let (k, owner, _other) = world(store).await;
    let me = owner.pen.iss.clone();
    let now = now_ms();
    let dev = second_device(&k, &owner).await;
    let as_dev = Pen {
        kid: dev.pen.kid,
        iss: me.clone(),
    };
    let (owner_at, dev_at) = if device_newer {
        (now - 5_000, now - 3_000)
    } else {
        (now - 3_000, now - 5_000)
    };
    let d = age_self_declared(&as_dev, "under_13", dev_at, None).expect("draft");
    let dev_row = dev.engine.sign_draft(&d).await.expect("sign");
    let put_dev = || async {
        k.engine
            .put_edition2_statement(&dev_row, None)
            .await
            .expect("held");
    };
    if device_first {
        put_dev().await;
    }
    declare(&k, &owner, "16_17", owner_at, None).await;
    if !device_first {
        put_dev().await;
    }
    let want = if device_newer {
        AgeBandFine::Under13
    } else {
        AgeBandFine::OlderTeen16_17
    };
    assert_eq!(
        k.engine.age_band_fine(&me, &me).await.unwrap(),
        want,
        "the newest band of the person's devices is read (device newer: {device_newer}, device first: {device_first})"
    );
}

#[tokio::test]
async fn age_two_device_bands_sqlite() {
    for (newer, first) in [(true, true), (true, false), (false, true), (false, false)] {
        two_bands_body(&sqlite(), newer, first).await;
    }
}

#[tokio::test]
async fn age_two_device_bands_postgres() {
    for (newer, first) in [(true, true), (true, false), (false, true), (false, false)] {
        let Some(s) = postgres("age_two_device_bands").await else {
            return;
        };
        two_bands_body(&s, newer, first).await;
        drop_store(s).await;
    }
}

#[tokio::test]
async fn age_second_device_sqlite() {
    device_body(&sqlite()).await;
}

#[tokio::test]
async fn age_second_device_postgres() {
    let Some(s) = postgres("age_second_device").await else {
        return;
    };
    device_body(&s).await;
    drop_store(s).await;
}

const DAY_MS: u64 = 86_400_000;

/// A node record that had already lapsed when the binding was made leaves the
/// node's voice unheld: the owner read waits, and the wait names the row and
/// the reason.
async fn lapsed_record_body(store: &Store) {
    let (k, owner, _other) = world_at(store, now_ms() - 800 * DAY_MS, now_ms() - 60_000).await;
    let me = owner.pen.iss.clone();
    let e = k
        .engine
        .age_band_fine(&me, &me)
        .await
        .expect_err("the owner read waits");
    let text = e.to_string();
    assert!(text.contains("waiting on"), "{text}");
    assert!(
        text.contains("held but not proven"),
        "the wait names the reason: {text}"
    );
}

#[tokio::test]
async fn age_lapsed_record_waits_and_names_the_reason_sqlite() {
    lapsed_record_body(&sqlite()).await;
}

#[tokio::test]
async fn age_lapsed_record_waits_and_names_the_reason_postgres() {
    let Some(s) = postgres("age_lapsed_record").await else {
        return;
    };
    lapsed_record_body(&s).await;
    drop_store(s).await;
}

/// The owner reading of the node `k`, printed as its owner and live bindings.
async fn owner_printed(k: &Person) -> String {
    let dir = k.engine.federation_directory();
    match ciris_persist::ask::accord_root::owner_of(
        dir.as_ref(),
        &k.pen.iss,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    {
        Ok(r) => format!("owner {:?}, live {}", r.owner, r.live.len()),
        Err(e) => format!("waits: {e}"),
    }
}

/// Printed: the node's record was valid when it bound, and lapsed a year or
/// so later without a renewal (record 400 days old, bound 399 days ago),
/// beside the same scene with a record that has not lapsed (30 days old).
/// The owner reading is printed, not asserted.
async fn lapsed_after_binding_body(store: &Store) {
    let (k, owner, _other) =
        world_at(store, now_ms() - 400 * DAY_MS, now_ms() - 399 * DAY_MS).await;
    println!(
        "record lapsed after the binding: {}; owner is {:?}",
        owner_printed(&k).await,
        owner.pen.iss
    );
    let (k, owner, _other) = world_at(store, now_ms() - 30 * DAY_MS, now_ms() - 29 * DAY_MS).await;
    println!(
        "record not lapsed: {}; owner is {:?}",
        owner_printed(&k).await,
        owner.pen.iss
    );
}

#[tokio::test]
async fn age_record_lapsed_after_binding_is_printed_sqlite() {
    lapsed_after_binding_body(&sqlite()).await;
}

#[tokio::test]
async fn age_record_lapsed_after_binding_is_printed_postgres() {
    let Some(s) = postgres("age_lapsed_after").await else {
        return;
    };
    lapsed_after_binding_body(&s).await;
    drop_store(s).await;
}

// ---------------------------------------------------------------------------
// A stranger's row that states the subject as its author (CIRISPersist#1319)
// ---------------------------------------------------------------------------

/// `stranger` signs a self-declared band row that names `owner` as its issuer,
/// author and subject and refs `refs.prev` to a row nobody holds: a row whose
/// signer cannot be read as the owner's voice yet. Put into `k`; the door
/// holds it (it never answers `Row`).
async fn stranger_row(k: &Person, owner: &Person, stranger: &Person, band: &str, at: u64) {
    let d = age_self_declared(&owner.pen, band, at, None).expect("draft");
    let protected = ciris_verify_core::cde::decode(&d.protected).expect("protected");
    let family = protected
        .get_int(-70002)
        .and_then(Value::as_text)
        .expect("family")
        .to_owned();
    let Value::Map(mut members) = ciris_verify_core::cde::decode(&d.payload).expect("payload")
    else {
        panic!("a payload is a map");
    };
    let invented = ciris_verify_core::edition2::row_ref(&[0x5a; 32]);
    members.push((
        Value::Text("refs".into()),
        ciris_persist::federation::edition2::emit::sorted_map(vec![(
            Value::Text("prev".into()),
            invented,
        )]),
    ));
    let payload = ciris_persist::federation::edition2::emit::sorted_map(members);
    let forged = ciris_persist::federation::edition2::emit::draft_row(
        &stranger.pen.kid,
        &owner.pen.iss,
        &owner.pen.iss,
        "scores",
        &family,
        &payload,
    )
    .expect("forged draft");
    let st = stranger.engine.sign_draft(&forged).await.expect("sign");
    let out = k
        .engine
        .put_edition2_statement(&st, None)
        .await
        .unwrap_or_else(|e| panic!("the stranger's {band} row is held, not refused: {e:?}"));
    assert!(
        !matches!(out, StatementOutcome::Row { .. }),
        "a stranger's row is never a row of the owner: {out:?}"
    );
}

async fn stranger_body(store: &Store, kind: &str) {
    let (k, owner, stranger) = world(store).await;
    let me = owner.pen.iss.clone();
    let now = now_ms();
    match kind {
        // (a) an adult row: left out, the read answers.
        "adult" => {
            stranger_row(&k, &owner, &stranger, "adult", now - 3_000).await;
            let got = k.engine.age_band_fine(&me, &me).await;
            assert_eq!(
                got.expect("a stranger's adult row cannot freeze the read"),
                AgeBandFine::Unknown
            );
        }
        // (b) a minor row: left out too. Its signer is no key of the owner, so
        // it is no statement of theirs (v63.4.0), and nobody can freeze another
        // person's band or put them in one.
        "minor" => {
            stranger_row(&k, &owner, &stranger, "under_13", now - 3_000).await;
            assert_eq!(
                k.engine.age_band_fine(&me, &me).await.expect("answers"),
                AgeBandFine::Unknown,
                "a stranger's minor row in the owner's name says nothing of the owner"
            );
        }
        // (c) a real minor row and a stranger's adult row: minor stays.
        _ => {
            declare(&k, &owner, "13_15", now - 5_000, None).await;
            stranger_row(&k, &owner, &stranger, "adult", now - 1_000).await;
            assert_eq!(
                k.engine.age_band_fine(&me, &me).await.expect("answers"),
                AgeBandFine::EarlyTeen13_15,
                "a stranger's newer adult row does not lift the owner's minor row"
            );
        }
    }
}

macro_rules! stranger_case {
    ($sqlite:ident, $pg:ident, $kind:expr) => {
        #[tokio::test]
        async fn $sqlite() {
            stranger_body(&sqlite(), $kind).await;
        }
        #[tokio::test]
        async fn $pg() {
            let Some(s) = postgres("age_stranger").await else {
                return;
            };
            stranger_body(&s, $kind).await;
            drop_store(s).await;
        }
    };
}

stranger_case!(
    age_a_strangers_adult_row_with_an_unheld_ref_cannot_freeze_sqlite,
    age_a_strangers_adult_row_with_an_unheld_ref_cannot_freeze_postgres,
    "adult"
);
stranger_case!(
    age_a_strangers_minor_row_with_an_unheld_ref_is_left_out_sqlite,
    age_a_strangers_minor_row_with_an_unheld_ref_is_left_out_postgres,
    "minor"
);
stranger_case!(
    age_a_strangers_adult_row_does_not_lift_a_real_minor_row_sqlite,
    age_a_strangers_adult_row_does_not_lift_a_real_minor_row_postgres,
    "real_minor"
);
