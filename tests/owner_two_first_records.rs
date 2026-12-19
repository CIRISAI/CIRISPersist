//! Two first key records of one owner key (the Constitution, 2026-12-18).
//!
//! A claim minted a second `key:record` of an owner key that already had
//! one: both issued by the key for itself, typed `user`, with no `room`,
//! naming nothing of each other, asserted at different instants. Every node
//! holding both then read no owner. The two are ONE founding: the node
//! reads its owner, and the person's device stands, whichever row arrived
//! first, on both backends: on the record of the greater row id, and with a
//! bind on a renewal naming both records (what the key's own later record
//! names). The producer's roster head after a renewal is a first record.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::key_grants::{grant_reading, ConcludedBy, GrantReading};
use ciris_persist::ask::produce::{
    further_voice, key_grant, key_record, occurrence, owner_binding, BindingScope, GrantAt,
    GrantAxis, GrantTo, KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::rows::rows_about_in_family;
use ciris_persist::ask::seats::{devices_of, owner_reading, person_keys, person_of_key, Reader};
use ciris_persist::federation::edition2::emit::{
    key_record_draft, key_record_naming, key_record_statement_draft, self_key_record_payload, Draft,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::namespace_match::family_id;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

const OWNERSHIP: &str = "ownership:{relation}:{target_kind}:{version}";

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    signer: Arc<LocalSigner>,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "two-first").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("two-first-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("two-first".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        signer,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

/// The owner reading of `node` over its held owner bindings, as a node asks.
async fn owner_of(store: &Engine, node: &str) -> Option<String> {
    let dir = store.federation_directory();
    let ids = rows_about_in_family(dir.as_ref(), &family_id(OWNERSHIP), node)
        .await
        .expect("the bindings about the node");
    let reading = owner_reading(dir.as_ref(), &node.to_owned(), &ids, Reader::Everyone).await;
    println!("owner_reading({node}): {reading:?}");
    reading.expect("the owner reading").owner
}

/// The devices of `person` the store reads.
async fn devices(store: &Engine, person: &str) -> Vec<String> {
    let dir = store.federation_directory();
    let got = devices_of(dir.as_ref(), &person.to_owned(), false, Reader::Everyone).await;
    println!("devices_of({person}): {got:?}");
    got.expect("the devices")
        .into_iter()
        .map(|d| d.key)
        .collect()
}

/// How the rows reach the node.
#[derive(Clone, Copy, Debug)]
enum Order {
    /// The first record, the second, then the claim.
    FirstSecondClaim,
    /// The second record, the first, then the claim.
    SecondFirstClaim,
    /// The first record, the claim, then the second record (registry-us).
    FirstClaimSecond,
}

/// Whether the owner has a device, and which record its bind stands on.
#[derive(Clone, Copy, Debug)]
enum Dev {
    None,
    /// On the record of the greater row id: never the least-id default.
    OnTheGreaterId,
    /// On a renewal of the key naming both records, as the key's own later
    /// record names them (`emit::key_record_renewal_tips`): a bind on it
    /// stands on both, so the records stay decided. The bind itself, its
    /// head a renewal, concludes nothing under the pinned Kernel, as with one
    /// record (the producer never names a renewal, `current_roster_heads`).
    OnARenewalOfBoth,
}

/// The rows that bind device `d` under person `b` with `refs.head` at
/// `head`: the device's record (issued by `b`), then the bind in `b`'s voice
/// and in `d`'s.
async fn device_rows(b: &Person, d: &Person, head: RowId) -> [Vec<u8>; 3] {
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&b.pen.iss),
    })
    .expect("device record draft");
    let rec = d.engine.sign_draft(&rec).await.expect("device signs");
    let occ = occurrence(
        &b.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &b.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: 3_000,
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
        },
    )
    .expect("occurrence draft");
    let by_b = b.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = d
        .engine
        .sign_draft(&further_voice(&by_b, &d.pen).expect("voice"))
        .await
        .expect("device signs");
    [rec, by_b, by_d]
}

/// The node's store at `store_dsn`; the other parties' own stores at
/// `other_dsn`.
async fn case(store_dsn: &str, other_dsn: &str, order: Order, dev: Dev) {
    let b = person(other_dsn, "user").await;
    let nb = person(store_dsn, "node").await;
    let d = person(other_dsn, "user").await;
    let store = nb.engine.clone();
    put(&store, &nb.record).await;
    // The second first record of B's key: the same key, type and author,
    // another instant, naming nothing (what the claim minted).
    let second: Draft = key_record_draft(&b.key, &["user"], 1_000, None, None).expect("draft");
    let second = b.engine.sign_draft(&second).await.expect("sign");
    let first_id = RowId::of_statement(&b.record).unwrap();
    let second_id = RowId::of_statement(&second).unwrap();
    assert_ne!(first_id, second_id, "two records");
    let claim = |store: Engine| {
        let b_pen = b.pen.clone();
        let b_engine = b.engine.clone();
        let node = nb.pen.iss.clone();
        async move {
            let bd = owner_binding(
                &b_pen,
                &node,
                &["infra:serve".to_owned()],
                &BindingScope::SelfScope,
                500,
            )
            .expect("binding");
            let o = b_engine.sign_draft(&bd).await.expect("sign");
            let out = store.submit_owner_binding(&o).await.expect("claimed");
            assert!(out.is_seated(), "the claim seats: {out:?}");
        }
    };
    match order {
        Order::FirstSecondClaim => {
            put(&store, &b.record).await;
            put(&store, &second).await;
            claim(store.clone()).await;
        }
        Order::SecondFirstClaim => {
            put(&store, &second).await;
            put(&store, &b.record).await;
            claim(store.clone()).await;
        }
        Order::FirstClaimSecond => {
            put(&store, &b.record).await;
            claim(store.clone()).await;
            assert_eq!(
                owner_of(&store, &nb.pen.iss).await.as_deref(),
                Some(b.pen.iss.as_str()),
                "one record: the node reads its owner"
            );
            put(&store, &second).await;
        }
    }
    let head = match dev {
        Dev::None => None,
        Dev::OnTheGreaterId => Some(first_id.max(second_id)),
        Dev::OnARenewalOfBoth => {
            let payload =
                self_key_record_payload(&b.key, &["user"], 2_000, None, None).expect("payload");
            let payload =
                key_record_naming(payload, &[first_id.0, second_id.0]).expect("naming both");
            let renewal = key_record_statement_draft(&b.key, &payload).expect("draft");
            let renewal = b.engine.sign_draft(&renewal).await.expect("sign");
            put(&store, &renewal).await;
            Some(RowId::of_statement(&renewal).unwrap())
        }
    };
    if let Some(head) = head {
        for st in device_rows(&b, &d, head).await {
            put(&store, &st).await;
        }
    }
    let check = |store: Engine, stage: &'static str| {
        let node = nb.pen.iss.clone();
        let owner = b.pen.iss.clone();
        let device = d.pen.iss.clone();
        async move {
            assert_eq!(
                owner_of(&store, &node).await.as_deref(),
                Some(owner.as_str()),
                "{stage}, {order:?}, {dev:?}: two alike first records are one founding, and the node reads its owner"
            );
            let ds = devices(&store, &owner).await;
            assert!(
                ds.contains(&owner),
                "{stage}, {order:?}, {dev:?}: the owner's own key is its device: {ds:?}"
            );
            if matches!(dev, Dev::OnTheGreaterId) {
                assert!(
                    ds.contains(&device),
                    "{stage}, {order:?}, {dev:?}: the device's bind stands: {ds:?}"
                );
            }
        }
    };
    check(store.clone(), "held").await;
    // A second engine on the same store. This process shares its loaded rows
    // across engines (`rows::SHARED_SCANS`, keyed by the store's generation),
    // so this is the engine path again, not a cold read from disk.
    let again = Engine::with_signer_pre_genesis(nb.signer.clone(), store_dsn)
        .await
        .expect("reopen");
    check(again, "reopened").await;
}

/// The Constitution, 2026-12-18: which record presents the one founding is
/// a handle, and no answer about the person may differ by it. Three stores
/// of one node, each with the owner's binding: the first record only, the
/// second only, both. Both records cover the binding's instant, so each
/// store can take it. Every named answer about the person is the same in
/// the three; the roster heads, row ids to cite, name a record each store
/// holds.
async fn same_answers(stores: [&str; 3]) {
    let b = person("sqlite::memory:", "user").await;
    let nb = person("sqlite::memory:", "node").await;
    let second: Draft = key_record_draft(&b.key, &["user"], 100, None, None).expect("draft");
    let second = b.engine.sign_draft(&second).await.expect("sign");
    let r1 = RowId::of_statement(&b.record).unwrap();
    let r2 = RowId::of_statement(&second).unwrap();
    let bd = owner_binding(
        &b.pen,
        &nb.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        500,
    )
    .expect("binding");
    let o = b.engine.sign_draft(&bd).await.expect("sign");
    let mut seen = Vec::new();
    let mut engines = Vec::new();
    for (dsn, holds) in stores
        .iter()
        .zip([[true, false], [false, true], [true, true]])
    {
        let store = Engine::with_signer_pre_genesis(nb.signer.clone(), dsn)
            .await
            .expect("the node's store");
        put(&store, &nb.record).await;
        if holds[0] {
            put(&store, &b.record).await;
        }
        if holds[1] {
            put(&store, &second).await;
        }
        let out = store.submit_owner_binding(&o).await.expect("claimed");
        assert!(out.is_seated(), "{holds:?}: the claim seats: {out:?}");
        let dir = store.federation_directory();
        let ids = rows_about_in_family(dir.as_ref(), &family_id(OWNERSHIP), &nb.pen.iss)
            .await
            .expect("the bindings about the node");
        let reading = owner_reading(dir.as_ref(), &nb.pen.iss, &ids, Reader::Everyone)
            .await
            .expect("the owner reading");
        let devs = devices_of(dir.as_ref(), &b.pen.iss, false, Reader::Everyone)
            .await
            .expect("the devices");
        let keys: Vec<String> = devs.iter().map(|d| d.key.clone()).collect();
        let heads: Vec<RowId> = devs.iter().flat_map(|d| d.roster_heads.clone()).collect();
        let pkeys = person_keys(dir.as_ref(), &b.pen.iss)
            .await
            .expect("the person's keys");
        let of_key = person_of_key(dir.as_ref(), &b.pen.iss, Reader::Everyone)
            .await
            .expect("the person of the key");
        println!(
            "{holds:?}: owner {:?}, live {:?}, devices {keys:?}, person_keys {pkeys:?}, person_of_key {of_key:?}, roster_heads {heads:?}",
            reading.owner, reading.live
        );
        assert!(
            !heads.is_empty(),
            "{holds:?}: the person's roster has a head"
        );
        for h in &heads {
            assert!(
                (holds[0] && *h == r1) || (holds[1] && *h == r2),
                "{holds:?}: a roster head names a record of the key the store holds: {h:?}"
            );
        }
        assert!(
            keys.contains(&b.pen.iss),
            "{holds:?}: the owner's own key is its device: {keys:?}"
        );
        assert!(
            pkeys.contains(&b.pen.iss),
            "{holds:?}: the owner's key is its person's: {pkeys:?}"
        );
        assert_eq!(
            of_key.as_deref(),
            Some(b.pen.iss.as_str()),
            "{holds:?}: the person of the key is the key"
        );
        seen.push((reading.owner, reading.live, keys, pkeys, of_key));
        engines.push(store);
    }
    assert_eq!(
        seen[0].0.as_deref(),
        Some(b.pen.iss.as_str()),
        "the node reads its owner"
    );
    assert!(
        seen.windows(2).all(|w| w[0] == w[1]),
        "every named answer about the person is the same in the three stores: {seen:#?}"
    );
    // A row that has the founding in its past: a device bound on the record
    // of the greater row id. It reads the same on the store holding only that
    // record as on the store holding both, where the bind moves the founding
    // off the least id onto the record it stands on.
    let d = person("sqlite::memory:", "user").await;
    let hi = r1.max(r2);
    let only_hi = if hi == r1 { 0 } else { 1 };
    let rows = device_rows(&b, &d, hi).await;
    let mut read = Vec::new();
    for i in [only_hi, 2] {
        for st in &rows {
            put(&engines[i], st).await;
        }
        let dir = engines[i].federation_directory();
        let ids = rows_about_in_family(dir.as_ref(), &family_id(OWNERSHIP), &nb.pen.iss)
            .await
            .expect("the bindings about the node");
        let owner = owner_reading(dir.as_ref(), &nb.pen.iss, &ids, Reader::Everyone)
            .await
            .expect("the owner reading")
            .owner;
        let keys: BTreeSet<String> = devices_of(dir.as_ref(), &b.pen.iss, false, Reader::Everyone)
            .await
            .expect("the devices")
            .into_iter()
            .map(|d| d.key)
            .collect();
        let pkeys = person_keys(dir.as_ref(), &b.pen.iss)
            .await
            .expect("the person's keys");
        let of_d = person_of_key(dir.as_ref(), &d.pen.iss, Reader::Everyone)
            .await
            .expect("the person of the device");
        println!("store {i} with the bind on {hi:?}: owner {owner:?}, devices {keys:?}, person_keys {pkeys:?}, person of the device {of_d:?}");
        assert_eq!(
            owner.as_deref(),
            Some(b.pen.iss.as_str()),
            "store {i}: the node reads its owner"
        );
        assert!(
            keys.contains(&d.pen.iss),
            "store {i}: the device's bind stands: {keys:?}"
        );
        read.push((owner, keys, pkeys, of_d));
    }
    assert_eq!(
        read[0], read[1],
        "a bind on the record of the greater id reads the same where only that record is held and where both are"
    );
}

mod same_answers_in_every_store {
    use super::*;
    #[test]
    fn sqlite() {
        big(|| async {
            let home = tempfile::tempdir().expect("home");
            let d = |n: &str| format!("sqlite:///{}", home.path().join(n).display());
            let (a, b, c) = (d("one.db"), d("two.db"), d("both.db"));
            same_answers([&a, &b, &c]).await;
        });
    }
    #[cfg(feature = "postgres")]
    #[test]
    fn postgres() {
        big(|| async {
            let mut made = Vec::new();
            for _ in 0..3 {
                let Some(m) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                made.push(m);
            }
            same_answers([&made[0].0, &made[1].0, &made[2].0]).await;
            for (_, base, name) in &made {
                fresh_pg::drop_pg(base, name).await;
            }
        });
    }
}

/// The Constitution, 2026-12-18, on the handle: for a person with no binds,
/// a row that names ANY record that begins its self as the roster's head
/// names the roster's head (CC 3.3.6.4, "The first bind of a new identity
/// names the genesis key's own record"). The person's grant of its own
/// content to its own key, made where only the record of the greater row id
/// is held and citing it, reads the same on a store that holds both (whose
/// handle is the other record, the least id), and on a store that held only
/// the other once the cited record arrives.
///
/// What this shows and what it does not: where the cited record is not the
/// one presenting the founding, the grant's past holds no founding row, and
/// `key_of_voice_at` answers by the key being its own voice (no roster in
/// that past). So the reading is the same whichever record presents, and the
/// same as under the earlier rule (both records undecided); it is a check
/// that this reading does not depend on the handle, not a witness of the fix.
async fn a_grant_citing_either_record(stores: [&str; 3]) {
    let b = person("sqlite::memory:", "user").await;
    let second: Draft = key_record_draft(&b.key, &["user"], 1_000, None, None).expect("draft");
    let second = b.engine.sign_draft(&second).await.expect("sign");
    let (hi_st, lo_st) =
        if RowId::of_statement(&b.record).unwrap() > RowId::of_statement(&second).unwrap() {
            (b.record.clone(), second.clone())
        } else {
            (second.clone(), b.record.clone())
        };
    let hi = RowId::of_statement(&hi_st).unwrap();
    let lo = RowId::of_statement(&lo_st).unwrap();
    assert!(lo < hi);
    let to = GrantTo {
        voice: &b.pen.iss,
        key: &b.pen.iss,
        roster: std::slice::from_ref(&hi),
    };
    let d = key_grant(
        &b.pen,
        &to,
        &GrantAxis::Content {
            at_rest_sha256: [7; 32],
            owner: &b.pen.iss,
        },
        &GrantAt::SelfScope,
        ciris_persist::federation::at_rest_cascade::WRAP_ALGORITHM_V2,
        b"a wrap",
        3_000,
    )
    .expect("grant draft");
    let grant = b.engine.sign_draft(&d).await.expect("the person signs");
    let id = RowId::of_statement(&grant).unwrap();
    let want = GrantReading::Concludes {
        voice: b.pen.iss.clone(),
        key: b.pen.iss.clone(),
        by: ConcludedBy::Sealer,
    };
    for (i, dsn) in stores.iter().enumerate() {
        let store = Engine::with_signer_pre_genesis(b.signer.clone(), dsn)
            .await
            .expect("the person's store");
        let holds: &[&Vec<u8>] = match i {
            0 => &[&hi_st],
            1 => &[&hi_st, &lo_st],
            _ => &[&lo_st],
        };
        for st in holds {
            put(&store, st).await;
        }
        let dir = store.federation_directory();
        dir.put_disclosure_seal(&[7 ^ 0xA5; 32], &[7; 32], &hi.hex(), "self-wrap", "self")
            .await
            .expect("the seal");
        let out = store.put_edition2_statement(&grant, None).await;
        let r = grant_reading(dir.as_ref(), &id).await;
        println!("store {i} (hi {hi:?}, lo {lo:?}): grant put {out:?}, reading {r:?}");
        if i == 2 {
            assert_ne!(
                r.as_ref().ok(),
                Some(&want),
                "the cited record is not held yet: the grant waits"
            );
            put(&store, &hi_st).await;
            if out.is_err() {
                store
                    .put_edition2_statement(&grant, None)
                    .await
                    .expect("held once the record it names is");
            }
            let r = grant_reading(dir.as_ref(), &id).await;
            println!("store {i} once the cited record arrived: {r:?}");
            assert_eq!(
                r.expect("the reading"),
                want,
                "store {i}: once its rows equal the others', the same verdict"
            );
        } else {
            assert_eq!(
                r.expect("the reading"),
                want,
                "store {i}: a grant citing either record reads the same"
            );
        }
    }
}

mod a_grant_citing_either_record_reads_the_same {
    use super::*;
    #[test]
    fn sqlite() {
        big(|| async {
            let home = tempfile::tempdir().expect("home");
            let d = |n: &str| format!("sqlite:///{}", home.path().join(n).display());
            let (a, b, c) = (d("hi.db"), d("both.db"), d("lo.db"));
            a_grant_citing_either_record([&a, &b, &c]).await;
        });
    }
    #[cfg(feature = "postgres")]
    #[test]
    fn postgres() {
        big(|| async {
            let mut made = Vec::new();
            for _ in 0..3 {
                let Some(m) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                made.push(m);
            }
            a_grant_citing_either_record([&made[0].0, &made[1].0, &made[2].0]).await;
            for (_, base, name) in &made {
                fresh_pg::drop_pg(base, name).await;
            }
        });
    }
}

/// The producer's head for a device's first bind (`current_roster_heads`)
/// after the person's key was renewed: a first record, never the renewal,
/// even where the renewal has the least row id (under the pinned Kernel a
/// bind whose head is a renewal concludes nothing). With one first record and with two, a device
/// bound on that head stands.
async fn producer_after_a_renewal(store_dsn: &str, two: bool) {
    use ciris_persist::federation::edition2::occurrence::current_roster_heads;
    let b = person("sqlite::memory:", "user").await;
    let nb = person(store_dsn, "node").await;
    let d = person("sqlite::memory:", "user").await;
    let store = nb.engine.clone();
    put(&store, &nb.record).await;
    put(&store, &b.record).await;
    let mut firsts = vec![RowId::of_statement(&b.record).unwrap()];
    if two {
        let second = key_record_draft(&b.key, &["user"], 1_000, None, None).expect("draft");
        let second = b.engine.sign_draft(&second).await.expect("sign");
        put(&store, &second).await;
        firsts.push(RowId::of_statement(&second).unwrap());
    }
    let least_first = *firsts.iter().min().unwrap();
    // A renewal naming the first records, with a row id below every one of
    // them: the case the least-id pick got wrong.
    let names: Vec<_> = firsts.iter().map(|r| r.0).collect();
    let mut at = 2_000;
    let renewal = loop {
        let payload = self_key_record_payload(&b.key, &["user"], at, None, None).expect("payload");
        let payload = key_record_naming(payload, &names).expect("naming");
        let draft = key_record_statement_draft(&b.key, &payload).expect("draft");
        let st = b.engine.sign_draft(&draft).await.expect("sign");
        if RowId::of_statement(&st).unwrap() < least_first {
            break st;
        }
        at += 1;
    };
    put(&store, &renewal).await;
    let dir = store.federation_directory();
    let (head, further) = current_roster_heads(dir.as_ref(), &b.pen.iss)
        .await
        .expect("the heads")
        .expect("held");
    assert_eq!(
        head, least_first,
        "two={two}: the head is the least first record, not the renewal"
    );
    assert!(further.is_empty(), "two={two}: no further heads");
    for st in device_rows(&b, &d, head).await {
        put(&store, &st).await;
    }
    let ds = devices(&store, &b.pen.iss).await;
    assert!(
        ds.contains(&d.pen.iss),
        "two={two}: a device bound on the producer's head stands: {ds:?}"
    );
}

mod the_producer_after_a_renewal {
    use super::*;
    #[test]
    fn sqlite() {
        big(|| async {
            let home = tempfile::tempdir().expect("home");
            for (i, two) in [false, true].into_iter().enumerate() {
                let dsn = format!(
                    "sqlite:///{}",
                    home.path().join(format!("p{i}.db")).display()
                );
                producer_after_a_renewal(&dsn, two).await;
            }
        });
    }
    #[cfg(feature = "postgres")]
    #[test]
    fn postgres() {
        big(|| async {
            for two in [false, true] {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                producer_after_a_renewal(&dsn, two).await;
                fresh_pg::drop_pg(&base, &name).await;
            }
        });
    }
}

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

/// The owner reading and the person's devices on a thread of `stack`
/// bytes, polled there by `block_on` through the runtime's handle. A host
/// calls these from a thread it did not size (a Python caller's thread, a
/// 512 KiB secondary thread on macOS and iOS). The world (one node, its
/// owner with one record and one bound device) is built on a big stack.
fn owner_reads_on(stack: usize) {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime");
            let (store, node, owner, device) = rt.block_on(async {
                let b = person("sqlite::memory:", "user").await;
                let nb = person("sqlite::memory:", "node").await;
                let d = person("sqlite::memory:", "user").await;
                let store = nb.engine.clone();
                put(&store, &nb.record).await;
                put(&store, &b.record).await;
                let bd = owner_binding(
                    &b.pen,
                    &nb.pen.iss,
                    &["infra:serve".to_owned()],
                    &BindingScope::SelfScope,
                    500,
                )
                .expect("binding");
                let o = b.engine.sign_draft(&bd).await.expect("sign");
                let out = store.submit_owner_binding(&o).await.expect("claimed");
                assert!(out.is_seated(), "the claim seats: {out:?}");
                let head = RowId::of_statement(&b.record).unwrap();
                for st in device_rows(&b, &d, head).await {
                    put(&store, &st).await;
                }
                (
                    store,
                    nb.pen.iss.clone(),
                    b.pen.iss.clone(),
                    d.pen.iss.clone(),
                )
            });
            let handle = rt.handle().clone();
            let (store, node_r, owner_r) = (&store, &node, &owner);
            let (read_owner, ds) = std::thread::scope(|s| {
                std::thread::Builder::new()
                    .stack_size(stack)
                    .spawn_scoped(s, move || {
                        handle.block_on(async {
                            (owner_of(store, node_r).await, devices(store, owner_r).await)
                        })
                    })
                    .expect("the small thread")
                    .join()
                    .expect("the reads fit the stack")
            });
            assert_eq!(read_owner.as_deref(), Some(owner.as_str()), "the owner");
            assert!(ds.contains(&owner), "the owner's own key: {ds:?}");
            assert!(ds.contains(&device), "the bound device: {ds:?}");
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "release frames are what a host ships; run with --release"
)]
fn the_owner_reads_fit_a_512_kib_stack() {
    owner_reads_on(512 << 10);
}

/// A measurement, not a gate: the owner reads on a stack of
/// `CIRIS_READ_STACK_KIB` KiB, in whatever profile the run builds.
#[test]
#[ignore = "a measurement: set CIRIS_READ_STACK_KIB and run with --ignored"]
fn the_owner_reads_fit_the_named_stack() {
    let kib: usize = std::env::var("CIRIS_READ_STACK_KIB")
        .expect("CIRIS_READ_STACK_KIB names the stack")
        .parse()
        .expect("CIRIS_READ_STACK_KIB is a count of KiB");
    owner_reads_on(kib << 10);
}

/// The write side on a thread of `stack` bytes: this engine's composite
/// signature (ML-DSA-65 with Ed25519), a statement signed, and that
/// statement through the door (Verify judges it). A host signs on a thread
/// it did not size (the Python event-loop thread, 512 KiB on iOS). The
/// engines are built on a big stack.
fn writes_on(stack: usize) {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime");
            let (b, nb) = rt.block_on(async {
                let b = person("sqlite::memory:", "user").await;
                let nb = person("sqlite::memory:", "node").await;
                put(&nb.engine, &nb.record).await;
                (b, nb)
            });
            let handle = rt.handle().clone();
            let (b, nb) = (&b, &nb);
            let (sig, kept) = std::thread::scope(|s| {
                std::thread::Builder::new()
                    .stack_size(stack)
                    .spawn_scoped(s, move || {
                        handle.block_on(async {
                            let sig = b.engine.sign_composite(b"a message").await;
                            let d: Draft = key_record_draft(&b.key, &["user"], 1_000, None, None)
                                .expect("draft");
                            let st = b.engine.sign_draft(&d).await.expect("signed");
                            let kept = nb.engine.put_edition2_statement(&st, None).await;
                            (sig.map(|s| s.len()), kept.is_ok())
                        })
                    })
                    .expect("the small thread")
                    .join()
                    .expect("the writes fit the stack")
            });
            assert!(sig.expect("the composite signature") > 3_000, "both halves");
            assert!(kept, "the door kept the signed statement");
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "release frames are what a host ships; run with --release"
)]
fn the_writes_fit_a_512_kib_stack() {
    writes_on(512 << 10);
}

/// A measurement, not a gate: the writes on a stack of
/// `CIRIS_READ_STACK_KIB` KiB, in whatever profile the run builds.
#[test]
#[ignore = "a measurement: set CIRIS_READ_STACK_KIB and run with --ignored"]
fn the_writes_fit_the_named_stack() {
    let kib: usize = std::env::var("CIRIS_READ_STACK_KIB")
        .expect("CIRIS_READ_STACK_KIB names the stack")
        .parse()
        .expect("CIRIS_READ_STACK_KIB is a count of KiB");
    writes_on(kib << 10);
}

macro_rules! cases {
    ($($name:ident: $order:expr, $dev:expr;)*) => {
        $(
            mod $name {
                use super::*;
                #[test]
                fn sqlite() {
                    big(|| async {
                        let home = tempfile::tempdir().expect("home");
                        let dsn = format!("sqlite:///{}", home.path().join("node.db").display());
                        case(&dsn, "sqlite::memory:", $order, $dev).await;
                    });
                }
                #[cfg(feature = "postgres")]
                #[test]
                fn postgres() {
                    big(|| async {
                        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                            return;
                        };
                        case(&dsn, &dsn, $order, $dev).await;
                        fresh_pg::drop_pg(&base, &name).await;
                    });
                }
            }
        )*
    };
}

cases! {
    first_second_claim: Order::FirstSecondClaim, Dev::None;
    second_first_claim: Order::SecondFirstClaim, Dev::None;
    first_claim_second: Order::FirstClaimSecond, Dev::None;
    first_second_claim_device: Order::FirstSecondClaim, Dev::OnTheGreaterId;
    second_first_claim_device: Order::SecondFirstClaim, Dev::OnTheGreaterId;
    first_claim_second_device: Order::FirstClaimSecond, Dev::OnTheGreaterId;
    first_second_claim_renewal: Order::FirstSecondClaim, Dev::OnARenewalOfBoth;
    second_first_claim_renewal: Order::SecondFirstClaim, Dev::OnARenewalOfBoth;
    first_claim_second_renewal: Order::FirstClaimSecond, Dev::OnARenewalOfBoth;
}
