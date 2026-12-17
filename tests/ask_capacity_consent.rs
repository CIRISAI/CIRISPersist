//! v62.0.5 (CIRISServer#931) -- `ask::consent::capacity_consent` over a real
//! store, both backends: does subject K's consent cover `analyze:capacity`,
//! and which rows decide it. Every consent row is made by the PRODUCER
//! (`produce::consent_row`), signed by its person's own key and put through
//! the statement door. A person's consent row has `sub` = its signer;
//! `for_key_id` names the machine it is for; no row names a scorer.
//!
//! The parties of an agent K: K, and its owner's whole identity (all of its
//! roster keys are ONE party). Postgres runs when `CIRIS_PERSIST_TEST_PG_URL`
//! is set; the people are fresh random keys each run.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::admit::{voice_reading, VoiceReading};
use ciris_persist::ask::consent::{capacity_consent, CapacityConsent};
use ciris_persist::ask::produce::{
    claim_withdraw, consent_grant, consent_row, further_voice, key_record, occurrence,
    owner_binding, BindingScope, ClaimScope, ConsentStatement, KeyRecord, Occurrence,
    OccurrenceKind, Pen, ReplicationGrant,
};
use ciris_persist::ask::seats::AskError;
use ciris_persist::federation::consent_by_humans::ConsentPrincipalPath;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::hard_case::ConsentState;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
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

/// A key of identity type `ty`.
async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "capacity-consent").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("capacity-consent-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("capacity-consent".into()),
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
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

const G: &str = "consent:state:granted:v1";
const R: &str = "consent:state:revoked:v1";

/// What a consent row states.
struct Row<'a> {
    dimension: &'a str,
    scope: Option<&'a str>,
    for_key: Option<&'a str>,
    valid_until: Option<u64>,
    at: u64,
    /// Name this `refs.prev` and no cites, instead of the substrate's.
    prev: Option<RowId>,
}

fn grant<'a>(scope: &'a str, for_key: Option<&'a str>, at: u64) -> Row<'a> {
    Row {
        dimension: G,
        scope: Some(scope),
        for_key,
        valid_until: None,
        at,
        prev: None,
    }
}

fn revoke(for_key: Option<&str>, at: u64) -> Row<'_> {
    Row {
        dimension: R,
        scope: None,
        for_key,
        valid_until: None,
        at,
        prev: None,
    }
}

/// The statement of a consent row, made by the producer and signed by `by`.
/// The refs it must name (`head`, `also.voice`, `prev`, `also.cites`, CC C2)
/// are the substrate's `Engine::consent_refs` over the store, unless `prev` is
/// forced.
async fn state(w: &World, by: &Person, r: &Row<'_>) -> Vec<u8> {
    state_with_head(w, by, r, None).await
}

/// [`state`], naming `head` as the owner binding when the store cannot say
/// (a device whose key record is deliberately not held resolves to no person,
/// so the substrate has no head to offer it).
async fn state_with_head(w: &World, by: &Person, r: &Row<'_>, forced: Option<RowId>) -> Vec<u8> {
    let series = r.for_key.map_or_else(|| by.pen.iss.clone(), str::to_owned);
    let refs =
        w.k.engine
            .consent_refs(&by.pen.iss, &series)
            .await
            .expect("the refs");
    let head = forced.or(refs.head).map(|h| h.0);
    let voice = refs.voice.map(|h| h.0);
    let (prev, cites): (Option<[u8; 32]>, Vec<[u8; 32]>) = match r.prev {
        Some(p) => (Some(p.0), Vec::new()),
        None => (
            refs.prev.map(|h| h.0),
            refs.cites.iter().map(|c| c.0).collect(),
        ),
    };
    let d = consent_row(
        &by.pen,
        &ConsentStatement {
            dimension: r.dimension,
            subject: &by.pen.iss,
            consent_scope: r.scope,
            for_key: r.for_key,
            body: None,
            scope: ClaimScope::SelfCollective,
            valid_until_ms: r.valid_until,
            replaces: None,
            head: head.as_ref(),
            voice: voice.as_ref(),
            prev: prev.as_ref(),
            cites: &cites,
            asserted_at_ms: r.at,
        },
    )
    .expect("the producer makes the row");
    by.engine.sign_draft(&d).await.expect("sign")
}

/// K, a node; W, its owner (a person); D, a second live roster key of W's
/// identity; X, another machine. Every row is held in K's store.
struct World {
    k: Person,
    w: Person,
    d: Person,
    x: Person,
    scorer: String,
}

/// Add `dev` under `p` (the person issues the device's record; the person and
/// the device voice the occurrence), into `store`. With `concluded` false the
/// device's key record is not held, so the add does not conclude and the key
/// speaks for no person.
async fn add_device(
    store: &Engine,
    p: &Person,
    dev: &Person,
    at_ms: u64,
    concluded: bool,
) -> RowId {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        // Before the occurrence that binds it (`at_ms`, 600 in every case):
        // a key speaks from its record's instant.
        asserted_at_ms: 550,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    let dev_record = dev.engine.sign_draft(&rec).await.expect("device signs");
    if concluded {
        store
            .put_edition2_statement(&dev_record, None)
            .await
            .expect("device record");
    }
    let head = RowId::of_statement(&p.record).unwrap();
    let occ = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: at_ms,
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
    .expect("device add");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    for st in [&by_p, &by_d] {
        store
            .put_edition2_statement(st, None)
            .await
            .expect("device add held");
    }
    RowId::of_statement(&by_p).expect("row id")
}

/// The device ends its own key (the key lane): its EVICTION from the roster as
/// the fixtures can state it (the self roster's counted eviction needs a
/// window the producers do not open).
async fn end_key(store: &Engine, dev: &Person, at: u64) {
    // v62.0.5 (CC pre17, M10.6): an end names, in `refs.trusted_through`, the
    // newest rows of the ended key it holds good (named fixture change: the
    // bare revocation this wrote before is refused by Verify 23.15).
    let tips: Vec<[u8; 32]> = store
        .trusted_through_of(&dev.pen.iss)
        .await
        .expect("the tips")
        .iter()
        .map(|r| r.0)
        .collect();
    let rev = ciris_persist::ask::produce::revoke_key(
        &dev.pen,
        &ciris_persist::ask::produce::KeyRevocation {
            revoked_key: &dev.pen.iss,
            revoked_after_ms: None,
            placement: ciris_persist::ask::produce::GrantPlacement::Federation,
            cites: &[],
            trusted_through: &tips,
            asserted_at_ms: at,
        },
    )
    .expect("revocation draft");
    let rs = dev.engine.sign_draft(&rev).await.expect("device signs");
    store.put_edition2_statement(&rs, None).await.expect("held");
}

/// `owner` binds `node` (the node voices it too); the binding's row id.
async fn bind_node(store: &Engine, owner: &Person, node: &Person) -> RowId {
    bind_node_statement(store, owner, node).await.0
}

/// [`bind_node`], with the binding's statement (to withdraw it).
async fn bind_node_statement(store: &Engine, owner: &Person, node: &Person) -> (RowId, Vec<u8>) {
    let bd = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let o = owner.engine.sign_draft(&bd).await.expect("sign");
    let n = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("sign");
    let id = put(store, &o).await;
    put(store, &n).await;
    (id, o)
}

/// Returns the world and the row id of the owner binding.
async fn world(dsn: &str) -> (World, RowId) {
    let k = person(dsn, "node").await;
    let w = person(dsn, "user").await;
    let d = person(dsn, "user").await;
    let x = person(dsn, "node").await;
    let y = person(dsn, "user").await;
    // A device's own record is issued by its person (`add_device`), not self-issued.
    for (n, p) in [("k", &k), ("w", &w), ("x", &x), ("y", &y)] {
        k.engine
            .put_edition2_statement(&p.record, None)
            .await
            .unwrap_or_else(|e| panic!("record {n}: {e:?}"));
    }
    let bind = bind_node(&k.engine, &w, &k).await;
    (
        World {
            k,
            w,
            d,
            x,
            scorer: y.pen.iss.clone(),
        },
        bind,
    )
}

async fn ask(
    e: &Engine,
    scorer: &str,
    subject: &str,
    at: Option<RowId>,
    now: Option<i64>,
) -> ciris_persist::ask::consent::CapacityConsent {
    capacity_consent(
        e.federation_directory().as_ref(),
        scorer,
        subject,
        at.as_ref(),
        now,
    )
    .await
    .expect("read")
}

fn ids(a: &ciris_persist::ask::consent::CapacityConsent) -> Vec<RowId> {
    a.basis.iter().map(|b| b.row_id).collect()
}

/// A non-grant names its reason (the Kernel's `consent_read_why`): the rows
/// that block are the basis. `Unspecified` names none.
fn not_granted(a: &CapacityConsent, case: &str, want: ConsentState) {
    assert_ne!(a.stance, ConsentState::Granted, "{case}: not granted");
    assert_eq!(a.stance, want, "{case}");
    assert_eq!(
        a.basis.is_empty(),
        want == ConsentState::Unspecified,
        "{case}: basis"
    );
}

async fn core(dsn: &str) {
    // a. K's own grant of `analyze`: Granted, the basis is that row.
    {
        let (w, _) = world(dsn).await;
        let e = &w.k.engine;
        let k = &w.k.pen.iss;
        let none = ask(e, &w.scorer, k, None, Some(10_000)).await;
        assert_eq!(none.stance, ConsentState::Unspecified, "no row, no consent");
        assert!(none.basis.is_empty() && none.waiting.is_empty());
        let g = put(e, &state(&w, &w.k, &grant("analyze", None, 1000)).await).await;
        let a = ask(e, &w.scorer, k, None, Some(10_000)).await;
        assert_eq!(a.stance, ConsentState::Granted, "a");
        assert_eq!(ids(&a), vec![g]);
        assert_eq!(a.basis[0].principal, *k);
        assert_eq!(a.basis[0].path, ConsentPrincipalPath::Subject);
        // The scorer names no row: any other scorer reads the same.
        let b = ask(e, &w.x.pen.iss, k, None, Some(10_000)).await;
        assert_eq!(b, a, "no row names a scorer");
        // k. A key cannot score itself.
        let err = capacity_consent(e.federation_directory().as_ref(), k, k, None, None)
            .await
            .expect_err("anti-self");
        assert!(matches!(err, AskError::SelfScoring), "{err:?}");
        assert!(err.to_string().contains("cannot score itself"));
    }
    // b. `analyze:capacity` grants; c. `analyze:other` does not.
    {
        let (w, _) = world(dsn).await;
        let e = &w.k.engine;
        let k = &w.k.pen.iss;
        let g = put(
            e,
            &state(&w, &w.k, &grant("analyze:capacity", None, 1000)).await,
        )
        .await;
        let a = ask(e, &w.scorer, k, None, None).await;
        assert_eq!(a.stance, ConsentState::Granted, "b");
        assert_eq!(ids(&a), vec![g]);
    }
    {
        let (w, _) = world(dsn).await;
        let e = &w.k.engine;
        let k = &w.k.pen.iss;
        put(
            e,
            &state(&w, &w.k, &grant("analyze:other", None, 1000)).await,
        )
        .await;
        let a = ask(e, &w.scorer, k, None, None).await;
        assert_eq!(a.stance, ConsentState::Unspecified, "c");
        assert!(a.basis.is_empty());
    }
    // d. The owner's grant naming K; e. the owner's grant naming another key.
    {
        let (w, _) = world(dsn).await;
        let e = &w.k.engine;
        let k = &w.k.pen.iss;
        let og = put(e, &state(&w, &w.w, &grant("analyze", Some(k), 1000)).await).await;
        let a = ask(e, &w.scorer, k, None, None).await;
        assert_eq!(a.stance, ConsentState::Granted, "d");
        assert_eq!(ids(&a), vec![og]);
        assert_eq!(a.basis[0].principal, w.w.pen.iss);
        assert_eq!(a.basis[0].path, ConsentPrincipalPath::DelegatesTo);
        // The producer refuses an owner's row for K that names no head.
        let headless = consent_row(
            &w.w.pen,
            &ConsentStatement {
                dimension: G,
                subject: &w.w.pen.iss,
                consent_scope: Some("analyze"),
                for_key: Some(k),
                body: None,
                scope: ClaimScope::SelfCollective,
                valid_until_ms: None,
                replaces: None,
                head: None,
                voice: None,
                prev: None,
                cites: &[],
                asserted_at_ms: 1500,
            },
        );
        assert!(headless.is_err(), "d: no head, no row");
    }
    {
        let (w, _) = world(dsn).await;
        let e = &w.k.engine;
        let k = &w.k.pen.iss;
        bind_node(e, &w.w, &w.x).await;
        put(
            e,
            &state(&w, &w.w, &grant("analyze", Some(&w.x.pen.iss), 1000)).await,
        )
        .await;
        put(e, &state(&w, &w.w, &grant("analyze", None, 1100)).await).await;
        let a = ask(e, &w.scorer, k, None, None).await;
        assert_eq!(a.stance, ConsentState::Unspecified, "e");
        assert!(a.basis.is_empty());
    }
    // f. The owner revokes, then K grants later: not granted (per party).
    {
        let (w, _) = world(dsn).await;
        let e = &w.k.engine;
        let k = &w.k.pen.iss;
        put(e, &state(&w, &w.w, &revoke(Some(k), 1000)).await).await;
        put(e, &state(&w, &w.k, &grant("analyze", None, 2000)).await).await;
        not_granted(
            &ask(e, &w.scorer, k, None, None).await,
            "f",
            ConsentState::Revoked,
        );
        // ... and an owner's revoke naming another key is not K's.
        let (w2, _) = world(dsn).await;
        let k2 = &w2.k.pen.iss;
        bind_node(&w2.k.engine, &w2.w, &w2.x).await;
        put(
            &w2.k.engine,
            &state(&w2, &w2.k, &grant("analyze", None, 1000)).await,
        )
        .await;
        put(
            &w2.k.engine,
            &state(&w2, &w2.w, &revoke(Some(&w2.x.pen.iss), 1500)).await,
        )
        .await;
        let a = ask(&w2.k.engine, &w2.scorer, k2, None, None).await;
        assert_eq!(a.stance, ConsentState::Granted, "another key's revoke");
    }
    // g. K's expired grant plus the owner's live grant: the owner's row alone.
    {
        let (w, _) = world(dsn).await;
        let e = &w.k.engine;
        let k = &w.k.pen.iss;
        let mut kg = grant("analyze", None, 1000);
        kg.valid_until = Some(5000);
        put(e, &state(&w, &w.k, &kg).await).await;
        let og = put(e, &state(&w, &w.w, &grant("analyze", Some(k), 1000)).await).await;
        let a = ask(e, &w.scorer, k, None, Some(5000)).await;
        assert_eq!(a.stance, ConsentState::Granted, "g");
        assert_eq!(ids(&a), vec![og]);
    }
    // h. Only an expired grant: not granted once its term is reached.
    {
        let (w, _) = world(dsn).await;
        let e = &w.k.engine;
        let k = &w.k.pen.iss;
        let mut kg = grant("analyze", None, 1000);
        kg.valid_until = Some(5000);
        put(e, &state(&w, &w.k, &kg).await).await;
        assert_eq!(
            ask(e, &w.scorer, k, None, Some(4000)).await.stance,
            ConsentState::Granted
        );
        for now in [5000, 6000] {
            not_granted(
                &ask(e, &w.scorer, k, None, Some(now)).await,
                "h",
                ConsentState::Expired,
            );
        }
    }
    // i. K withdraws its own grant. j. A cut before the grant.
    {
        let (w, bind) = world(dsn).await;
        let e = &w.k.engine;
        let k = &w.k.pen.iss;
        let gst = state(&w, &w.k, &grant("analyze", None, 1000)).await;
        let g = put(e, &gst).await;
        assert_eq!(
            ask(e, &w.scorer, k, Some(bind), None).await.stance,
            ConsentState::Unspecified,
            "j: the grant is not in the past of the cut"
        );
        assert_eq!(
            ask(e, &w.scorer, k, Some(g), None).await.stance,
            ConsentState::Granted,
            "j: at the grant"
        );
        let wd = claim_withdraw(&w.k.pen, &gst, None, 2000).expect("withdraw");
        put(e, &e.sign_draft(&wd).await.expect("sign")).await;
        not_granted(
            &ask(e, &w.scorer, k, None, None).await,
            "i",
            ConsentState::Revoked,
        );
    }
}

/// l'. The owner's identity is ONE party across its roster keys.
async fn one_party(dsn: &str) {
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    let k = &w.k.pen.iss;
    add_device(e, &w.w, &w.d, 600, true).await;
    // The second roster key's grant (for K) is the owner's grant.
    let dg = put(e, &state(&w, &w.d, &grant("analyze", Some(k), 1000)).await).await;
    let a = ask(e, &w.scorer, k, None, None).await;
    assert_eq!(a.stance, ConsentState::Granted, "l'");
    assert_eq!(ids(&a), vec![dg]);
    assert_eq!(a.basis[0].path, ConsentPrincipalPath::DelegatesTo);
    // The first key revokes later: the same party, so a revoke.
    let rv = put(e, &state(&w, &w.w, &revoke(Some(k), 2000)).await).await;
    not_granted(
        &ask(e, &w.scorer, k, None, None).await,
        "one party",
        ConsentState::Revoked,
    );
    // l'1. B's grant that names A's revoke (the substrate's `prev`) undoes it.
    let g2 = put(e, &state(&w, &w.d, &grant("analyze", Some(k), 3000)).await).await;
    let a = ask(e, &w.scorer, k, None, None).await;
    assert_eq!(a.stance, ConsentState::Granted, "l'1");
    assert_eq!(ids(&a), vec![g2]);
    let _ = rv;
}

/// l'1 with the eviction: A (a roster key) revokes, A is evicted, B (the same
/// identity) grants naming A's revoke: Granted.
async fn evicted_revoker_then_grant(dsn: &str) {
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    let k = &w.k.pen.iss;
    add_device(e, &w.w, &w.d, 600, true).await;
    put(e, &state(&w, &w.d, &revoke(Some(k), 1000)).await).await;
    end_key(e, &w.d, 5000).await;
    let g = put(e, &state(&w, &w.w, &grant("analyze", Some(k), 6000)).await).await;
    let a = ask(e, &w.scorer, k, None, None).await;
    assert_eq!(a.stance, ConsentState::Granted, "l'1 with eviction");
    assert_eq!(ids(&a), vec![g]);
}

/// l'3. A revoke by a roster key that is LATER evicted still blocks, with no
/// later grant. (Per-row versus head attribution: see the report.)
async fn evicted_revoke_blocks(dsn: &str) {
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    let k = &w.k.pen.iss;
    add_device(e, &w.w, &w.d, 600, true).await;
    put(e, &state(&w, &w.k, &grant("analyze", None, 500)).await).await;
    put(e, &state(&w, &w.d, &revoke(Some(k), 1000)).await).await;
    assert_ne!(
        ask(e, &w.scorer, k, None, None).await.stance,
        ConsentState::Granted
    );
    end_key(e, &w.d, 5000).await;
    not_granted(
        &ask(e, &w.scorer, k, None, None).await,
        "l'3",
        ConsentState::Revoked,
    );
}

/// l'2. A key whose add never concluded counts for no one as a grantor.
async fn unresolved(dsn: &str) {
    {
        let (w, bind) = world(dsn).await;
        let e = &w.k.engine;
        let k = &w.k.pen.iss;
        add_device(e, &w.w, &w.d, 600, false).await;
        put(
            e,
            &state_with_head(&w, &w.d, &grant("analyze", Some(k), 1000), Some(bind)).await,
        )
        .await;
        let a = ask(e, &w.scorer, k, None, None).await;
        assert_ne!(a.stance, ConsentState::Granted, "l'2: an unresolved grant");
        assert_eq!(a.stance, ConsentState::Unspecified);
    }
    // C1.8c (an unresolved key's revoke blocks) and r (its withdrawn revoke
    // still blocks) are NOT reachable through persist's gathering: a row whose
    // signer has no covering key record is never presented (it waits), and a
    // signer with its own record is its own person, no party of K's. See the
    // report.
}

/// p, q1, q2. A withdrawn revoke still sets its party's boundary (C1.9).
async fn withdrawn_revoke(dsn: &str) {
    // p. Revoke, withdraw it, no grant of the owner: not granted.
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    let k = &w.k.pen.iss;
    let rst = state(&w, &w.w, &revoke(Some(k), 1000)).await;
    put(e, &rst).await;
    let wd = claim_withdraw(&w.w.pen, &rst, None, 2000).expect("withdraw");
    let wid = put(e, &w.w.engine.sign_draft(&wd).await.expect("sign")).await;
    put(e, &state(&w, &w.k, &grant("analyze", None, 500)).await).await;
    not_granted(
        &ask(e, &w.scorer, k, None, None).await,
        "p",
        ConsentState::Revoked,
    );
    // q1. The owner's grant whose past holds the withdrawal (the substrate
    //     names it in `prev`): Granted.
    let g = put(e, &state(&w, &w.w, &grant("analyze", Some(k), 3000)).await).await;
    let a = ask(e, &w.scorer, k, None, None).await;
    assert_eq!(a.stance, ConsentState::Granted, "q1");
    assert!(ids(&a).contains(&g));
    // q2. A grant that names only the revocation, not the withdrawal.
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    let k = &w.k.pen.iss;
    let rst = state(&w, &w.w, &revoke(Some(k), 1000)).await;
    let rid = put(e, &rst).await;
    let wd = claim_withdraw(&w.w.pen, &rst, None, 2000).expect("withdraw");
    put(e, &w.w.engine.sign_draft(&wd).await.expect("sign")).await;
    let mut only_rev = grant("analyze", Some(k), 3000);
    only_rev.prev = Some(rid);
    put(e, &state(&w, &w.w, &only_rev).await).await;
    not_granted(
        &ask(e, &w.scorer, k, None, None).await,
        "q2",
        ConsentState::Revoked,
    );
    let _ = wid;
}

/// Consent the person gave from its first device, withdrawn from its SECOND
/// device (a seated key signing as the person, its head the seat's own row),
/// the second device's list held and nothing else naming the second device:
/// the withdrawal counts and the consent no longer stands.
async fn withdrawn_from_the_second_device(dsn: &str) {
    second_device_withdraws(dsn, true).await;
}

/// The same, the withdrawal naming only the consent it withdraws (no head):
/// the second device's list is found only if the reading asks for it.
async fn withdrawn_from_the_second_device_no_head(dsn: &str) {
    second_device_withdraws(dsn, false).await;
}

async fn second_device_withdraws(dsn: &str, with_head: bool) {
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    let k = &w.k.pen.iss;
    let occ = add_device(e, &w.w, &w.d, 600, true).await;
    let gst = state(&w, &w.w, &grant("analyze", Some(k), 3000)).await;
    put(e, &gst).await;
    let before = ask(e, &w.scorer, k, None, None).await;
    println!("before the withdrawal: {:?}", before.stance);
    assert_eq!(before.stance, ConsentState::Granted, "the consent stands");
    let pen = Pen {
        kid: w.d.pen.kid,
        iss: w.w.pen.iss.clone(),
    };
    let wd = claim_withdraw(&pen, &gst, with_head.then_some(&occ.0), 4000).expect("withdraw");
    put(e, &w.d.engine.sign_draft(&wd).await.expect("sign")).await;
    let after = ask(e, &w.scorer, k, None, None).await;
    println!(
        "after the withdrawal from the second device (head: {with_head}): {:?}",
        after.stance
    );
    assert_ne!(
        after.stance,
        ConsentState::Granted,
        "a consent withdrawn from the person's second device no longer stands"
    );
}

/// Run a test body on a big stack (ML-DSA overflows 2 MiB test threads).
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

#[cfg(feature = "postgres")]
fn pg() -> Option<String> {
    let d = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok();
    if d.is_none() {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
    }
    d
}

macro_rules! both {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $body("sqlite::memory:"));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                if let Some(dsn) = pg() {
                    big(move || async move { $body(&dsn).await });
                }
            }
        }
    };
}

both!(core_cases, core);
both!(one_owner_party, one_party);
both!(evicted_revoker, evicted_revoker_then_grant);
both!(evicted_revoke_still_blocks, evicted_revoke_blocks);
both!(unresolved_keys, unresolved);
both!(withdrawn_revokes, withdrawn_revoke);
both!(
    withdrawn_from_second_device,
    withdrawn_from_the_second_device
);
both!(
    withdrawn_from_second_device_no_head,
    withdrawn_from_the_second_device_no_head
);

// ------------------------------------------------ CC pre13 rulings R2 and R3

fn has_text(v: &Value, word: &str) -> bool {
    match v {
        Value::Text(t) => t == word,
        Value::Array(a) => a.iter().any(|x| has_text(x, word)),
        Value::Map(m) => m
            .iter()
            .any(|(k, x)| has_text(k, word) || has_text(x, word)),
        Value::Tag(_, x) => has_text(x, word),
        _ => false,
    }
}

/// The `refs` map of a draft's payload.
fn refs_of(d: &Draft) -> Value {
    cde::decode(&d.payload)
        .expect("payload cbor")
        .get_text("refs")
        .cloned()
        .unwrap_or(Value::Map(Vec::new()))
}

/// R2 (CC 3.3.1; pre13): `refs.head` rides a row whose signer OWNS the key the
/// row is about, `for_key_id` or else the attested key (`sub`). R3: a
/// consent-leaf renewal is `scores` + `refs.prev`, no `supersedes`, no
/// `refs.target`; `consent:replication` keeps `supersedes` + `refs.target`.
#[allow(clippy::result_large_err)] // the closures return the producers' `Result`
async fn rulings(dsn: &str) {
    const T: &str = "consent:community_trust:v1";
    let (w, bind) = world(dsn).await;
    let e = &w.k.engine;
    let k = w.k.pen.iss.clone();
    let owner_row = |head: Option<&[u8; 32]>, by: &Pen, subject: &str| {
        consent_row(
            by,
            &ConsentStatement {
                dimension: T,
                subject,
                consent_scope: None,
                for_key: None,
                body: None,
                scope: ClaimScope::SelfCollective,
                valid_until_ms: None,
                replaces: None,
                head,
                voice: None,
                prev: None,
                cites: &[],
                asserted_at_ms: 2000,
            },
        )
    };
    // R2 (a): the owner's community_trust, sub = its node, no for_key_id,
    // carrying the owner binding as its head: produced, and the door admits it.
    let ok = owner_row(Some(&bind.0), &w.w.pen, &k).expect("R2a: the owner's row for its node");
    assert!(
        matches!(refs_of(&ok), Value::Map(ref m) if !m.is_empty()),
        "R2a: the head is written"
    );
    let st = w.w.engine.sign_draft(&ok).await.expect("sign");
    let out = e.put_edition2_statement(&st, None).await.expect("door");
    assert!(
        matches!(out, StatementOutcome::Row { .. }),
        "R2a: admitted: {out:?}"
    );
    // R2 (b): the same without its head is the owner-without-head refusal.
    let r = owner_row(None, &w.w.pen, &k);
    assert!(
        matches!(&r, Err(err) if err.to_string().contains("act_names_no_head")),
        "R2b: {r:?}"
    );
    // R2 (c): a signer that is not the key's owner: a person's row about
    // itself carries no head, with or without for_key_id absent.
    let me = w.w.pen.iss.clone();
    let r = owner_row(Some(&bind.0), &w.w.pen, &me);
    assert!(
        r.is_err(),
        "R2c: a row about the signer's own key refuses a head"
    );
    let person_head = consent_row(
        &w.w.pen,
        &ConsentStatement {
            dimension: G,
            subject: &me,
            consent_scope: Some("analyze"),
            for_key: None,
            body: None,
            scope: ClaimScope::SelfCollective,
            valid_until_ms: None,
            replaces: None,
            head: Some(&bind.0),
            voice: None,
            prev: None,
            cites: &[],
            asserted_at_ms: 2100,
        },
    );
    assert!(
        person_head.is_err(),
        "R2c: a person's row with a head and no for_key_id"
    );

    // R3: a consent:state renewal is scores + refs.prev; the fold reads the
    // later row.
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    let k = w.k.pen.iss.clone();
    let g1_st = state(
        &w,
        &w.w,
        &Row {
            valid_until: Some(5_000),
            ..grant("analyze:capacity", Some(&k), 1000)
        },
    )
    .await;
    let g1 = put(e, &g1_st).await;
    let a = ask(e, &w.scorer, &k, None, Some(9_000)).await;
    assert_ne!(
        a.stance,
        ConsentState::Granted,
        "R3: g1 has expired by 9000"
    );
    let refs = e.consent_refs(&w.w.pen.iss, &k).await.expect("refs");
    let head = refs.head.map(|h| h.0);
    let voice = refs.voice.map(|h| h.0);
    let cites: Vec<[u8; 32]> = refs.cites.iter().map(|c| c.0).collect();
    let renewal = |dimension: &str, replaces: Option<&[u8]>, prev: Option<[u8; 32]>| {
        consent_row(
            &w.w.pen,
            &ConsentStatement {
                dimension,
                subject: &w.w.pen.iss,
                consent_scope: Some("analyze:capacity"),
                for_key: Some(&k),
                body: None,
                scope: ClaimScope::SelfCollective,
                valid_until_ms: None,
                replaces,
                head: head.as_ref(),
                voice: voice.as_ref(),
                prev: prev.as_ref(),
                cites: &cites,
                asserted_at_ms: 2000,
            },
        )
    };
    let d2 = renewal(G, Some(&g1_st), None).expect("R3: the renewal");
    let protected = cde::decode(&d2.protected).expect("protected");
    assert!(has_text(&protected, "scores"), "R3: row type scores");
    assert!(!has_text(&protected, "supersedes"), "R3: not supersedes");
    let rf = refs_of(&d2);
    assert_eq!(
        rf.get_text("prev"),
        Some(&ciris_verify_core::edition2::row_ref(&g1.0)),
        "R3: refs.prev names the earlier row"
    );
    assert!(rf.get_text("target").is_none(), "R3: no refs.target");
    // a `prev` that names another row than `replaces` is refused
    assert!(
        renewal(G, Some(&g1_st), Some([0x42; 32])).is_err(),
        "R3: replaces and prev name one row"
    );
    // the door admits it, and the fold reads the later one (g1 expired)
    let st2 = w.w.engine.sign_draft(&d2).await.expect("sign");
    let out = e.put_edition2_statement(&st2, None).await.expect("door");
    assert!(
        matches!(out, StatementOutcome::Row { .. }),
        "R3: admitted: {out:?}"
    );
    let g2 = RowId::of_statement(&st2).expect("row id");
    let a = ask(e, &w.scorer, &k, None, Some(9_000)).await;
    assert_eq!(a.stance, ConsentState::Granted, "R3: the later row stands");
    assert_eq!(ids(&a), vec![g2], "R3: the basis is the renewal");

    // consent:replication keeps supersedes + refs.target.
    let grant_of = |replaces: Option<&[u8]>, at: u64| {
        consent_grant(
            &w.k.pen,
            &ReplicationGrant {
                peer: &w.x.pen.iss,
                classes: &["trace:"],
                for_key: None,
                valid_until_ms: None,
                scope: ClaimScope::SelfCollective,
                cites: &[],
                cohorts: None,
                asserted_at_ms: at,
                replaces,
            },
        )
    };
    let r1 = grant_of(None, 1000).expect("replication grant");
    let r1_st = w.k.engine.sign_draft(&r1).await.expect("sign");
    let r2 = grant_of(Some(&r1_st), 2000).expect("replication renewal");
    assert!(
        has_text(
            &cde::decode(&r2.protected).expect("protected"),
            "supersedes"
        ),
        "replication renewal stays supersedes"
    );
    assert!(
        refs_of(&r2).get_text("target").is_some(),
        "replication renewal stays refs.target"
    );
}

both!(consent_rulings_r2_r3, rulings);

// ---- v62.8: a stranger's one-voice binding of K on the consent plane ----

/// A stranger `s` (its key record HELD) writes an owner binding whose `sub` is
/// `k`, in its own voice only; with `node_voice` only K's voice of it is stored
/// (K's proven voice, the owner's lacking).
async fn stranger_binding(store: &Engine, s: &Person, k: &Person, node_voice: bool) -> RowId {
    let bd = owner_binding(
        &s.pen,
        &k.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        520,
    )
    .expect("binding");
    let by_s = s.engine.sign_draft(&bd).await.expect("sign");
    if node_voice {
        // K's voice alone: the stranger's own statement is NOT stored.
        let by_k = k
            .engine
            .sign_draft(&further_voice(&by_s, &k.pen).expect("voice"))
            .await
            .expect("sign");
        return put(store, &by_k).await;
    }
    put(store, &by_s).await
}

async fn held_stranger(dsn: &str, w: &World) -> Person {
    let s = person(dsn, "user").await;
    put(&w.k.engine, &s.record).await;
    s
}

fn answer(a: &CapacityConsent) -> (ConsentState, Vec<RowId>) {
    (a.stance, ids(a))
}

/// w1: K has a concluded owner binding and a real grant; a held stranger's
/// one-voice binding of K changes nothing.
async fn stranger_beside_concluded(dsn: &str) {
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    let k = &w.k.pen.iss;
    let g = put(e, &state(&w, &w.k, &grant("analyze", None, 1000)).await).await;
    let before = ask(e, &w.scorer, k, None, Some(10_000)).await;
    assert_eq!(before.stance, ConsentState::Granted);
    assert!(ids(&before).contains(&g));
    let s = held_stranger(dsn, &w).await;
    stranger_binding(e, &s, &w.k, false).await;
    let after = ask(e, &w.scorer, k, None, Some(10_000)).await;
    assert_eq!(
        answer(&before),
        answer(&after),
        "w1: the stranger moves nothing"
    );
}

/// w2: K has NO concluded binding: the half-voiced one still waits (#1327).
async fn stranger_with_no_concluded(dsn: &str) {
    let k = person(dsn, "node").await;
    let w = World {
        k,
        w: person(dsn, "user").await,
        d: person(dsn, "user").await,
        x: person(dsn, "node").await,
        scorer: person(dsn, "user").await.pen.iss.clone(),
    };
    let e = &w.k.engine;
    put(e, &w.k.record).await;
    put(e, &state(&w, &w.k, &grant("analyze", None, 1000)).await).await;
    let s = held_stranger(dsn, &w).await;
    stranger_binding(e, &s, &w.k, false).await;
    let r = capacity_consent(
        e.federation_directory().as_ref(),
        &w.scorer,
        &w.k.pen.iss,
        None,
        Some(10_000),
    )
    .await;
    assert!(
        matches!(r, Err(AskError::Waiting { .. })),
        "w2: no binding concludes, the half-voiced one waits: {r:?}"
    );
}

/// w3: a binding carrying K's own proven voice and lacking the owner's still
/// waits, a concluded binding beside it notwithstanding.
async fn nodes_voice_without_owner_waits(dsn: &str) {
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    put(e, &state(&w, &w.k, &grant("analyze", None, 1000)).await).await;
    let s = held_stranger(dsn, &w).await;
    stranger_binding(e, &s, &w.k, true).await;
    let r = capacity_consent(
        e.federation_directory().as_ref(),
        &w.scorer,
        &w.k.pen.iss,
        None,
        Some(10_000),
    )
    .await;
    assert!(
        matches!(r, Err(AskError::Waiting { .. })),
        "w3: the node has spoken: {r:?}"
    );
}

both!(stranger_binding_w1, stranger_beside_concluded);
both!(stranger_binding_w2, stranger_with_no_concluded);
both!(stranger_binding_w3, nodes_voice_without_owner_waits);

/// A withdrawal of a grant by a key that may not withdraw it is read and
/// waited on by no one, whatever it names; a withdrawal by the grant's own
/// signer that names a row not held still waits.
async fn withdrawal_without_standing(dsn: &str) {
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    let k = &w.k.pen.iss;
    let gst = state(&w, &w.w, &grant("analyze", Some(k), 1000)).await;
    put(e, &gst).await;
    let before = e.consent_refs(&w.w.pen.iss, k).await.expect("refs");
    let by_x = claim_withdraw(&w.x.pen, &gst, Some(&[0x66; 32]), 2000).expect("draft");
    let by_x = w.x.engine.sign_draft(&by_x).await.expect("sign");
    put(e, &by_x).await;
    assert_eq!(
        voice_reading(e.federation_directory().as_ref(), &by_x)
            .await
            .expect("reading"),
        VoiceReading::Proven,
        "the stranger's withdrawal is proven before the read"
    );
    let after = e
        .consent_refs(&w.w.pen.iss, k)
        .await
        .expect("a withdrawal that ends nothing is not waited on");
    assert_eq!(after, before);
    let own = claim_withdraw(&w.w.pen, &gst, Some(&[0x67; 32]), 3000).expect("draft");
    put(e, &w.w.engine.sign_draft(&own).await.expect("sign")).await;
    let r = e.consent_refs(&w.w.pen.iss, k).await;
    assert!(
        matches!(r, Err(AskError::Waiting { .. })),
        "the signer's own withdrawal waits on what it names: {r:?}"
    );
}

both!(withdrawal_without_standing_x1, withdrawal_without_standing);

/// A withdrawal signed by another device of the same person is the party's
/// own: it is cited, and waits on what it names. A stranger's is not cited.
async fn second_device_withdrawal(dsn: &str) {
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    let k = &w.k.pen.iss;
    let gst = state(&w, &w.w, &grant("analyze", Some(k), 1000)).await;
    put(e, &gst).await;
    add_device(e, &w.w, &w.d, 600, true).await;
    let before = e.consent_refs(&w.w.pen.iss, k).await.expect("refs");
    let by_x = claim_withdraw(&w.x.pen, &gst, Some(&[0x72; 32]), 2000).expect("draft");
    put(e, &w.x.engine.sign_draft(&by_x).await.expect("sign")).await;
    let after = e
        .consent_refs(&w.w.pen.iss, k)
        .await
        .expect("second device: a stranger's withdrawal is not cited");
    assert_eq!(
        after, before,
        "second device: a stranger's withdrawal is not cited"
    );
    let by_d = claim_withdraw(&w.d.pen, &gst, Some(&[0x71; 32]), 3000).expect("draft");
    put(e, &w.d.engine.sign_draft(&by_d).await.expect("sign")).await;
    let r = e.consent_refs(&w.w.pen.iss, k).await;
    assert!(
        matches!(r, Err(AskError::Waiting { .. })),
        "second device: the same person's other device withdraws the row: {r:?}"
    );
}

both!(second_device_withdrawal_x3, second_device_withdrawal);

/// A withdrawal of a grant by the FORMER owner of the node (its binding
/// withdrawn) is no withdrawal of it: it is read and waited on by no one,
/// whatever it names.
async fn withdrawal_by_a_former_owner(dsn: &str) {
    let (w, _) = world(dsn).await;
    let e = &w.k.engine;
    // A second node of the owner W: it binds the node, the node grants for
    // itself, then W withdraws the binding.
    let k = &w.x.pen.iss;
    let (bound, _) = bind_node_statement(e, &w.w, &w.x).await;
    let owned = ciris_persist::ask::accord_root::owner_of(
        e.federation_directory().as_ref(),
        k,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("owner reading");
    assert!(
        owned.owner.is_some(),
        "the owner is the owner before it ends"
    );
    let gst = state(&w, &w.x, &grant("analyze", Some(k), 1000)).await;
    put(e, &gst).await;
    // The owner ends its binding with the owner's revocation of it.
    let end = ciris_persist::ask::produce::revoke_owner_binding(
        &w.w.pen,
        &ciris_persist::ask::produce::KeyRevocation {
            revoked_key: k,
            revoked_after_ms: Some(1200),
            placement: ciris_persist::ask::produce::GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 1200,
        },
        &bound.0,
    )
    .expect("draft");
    put(e, &w.w.engine.sign_draft(&end).await.expect("sign")).await;
    let ended = ciris_persist::ask::accord_root::owner_of(
        e.federation_directory().as_ref(),
        k,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("owner reading");
    assert!(
        ended.owner.is_none(),
        "the binding is ended before the main assertion: {ended:?}"
    );
    let before = e.consent_refs(k, k).await.expect("refs");
    let by_w = claim_withdraw(&w.w.pen, &gst, Some(&[0x69; 32]), 2000).expect("draft");
    let by_w = w.w.engine.sign_draft(&by_w).await.expect("sign");
    put(e, &by_w).await;
    assert_eq!(
        voice_reading(e.federation_directory().as_ref(), &by_w)
            .await
            .expect("reading"),
        VoiceReading::Proven,
        "the former owner's withdrawal is proven before the read"
    );
    let after = e
        .consent_refs(k, k)
        .await
        .expect("a former owner's withdrawal is not waited on");
    assert_eq!(after, before);
}

both!(
    withdrawal_by_a_former_owner_x2,
    withdrawal_by_a_former_owner
);
