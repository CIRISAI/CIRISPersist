//! v63.2.0 (CC 5.4.6 item 9, CC 3.1.4) -- the onion exit's publication pair
//! through the replicated door (`Engine::apply_replicated_statement`, the
//! unknown presenter): a `key:record:v1` of `identity_type` `["pseudonym"]`
//! that the key signs itself, then a federation-scope row that key signs.
//!
//! (a) the record is admitted, then the row, and the row reads as a stranger's:
//! the pseudonym speaks for itself and for no person; (b) the key plane gives
//! the key no standing: no roster seats it, it owns nothing, it takes no
//! occurrence into a person; (c) in the reverse order the row waits on the key
//! and is admitted when the record arrives. Both backends.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::owner_of;
use ciris_persist::ask::party::{bound_identity, Party};
use ciris_persist::ask::produce::{
    consent_row, further_voice, key_record, occurrence, owner_binding, BindingScope, ClaimScope,
    ConsentStatement, KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::{ReplicatedStatementOutcome, StatementOutcome};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::edition2::second_signer_voice::VoiceOutcome;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "pseudonym-pair").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("pseudonym-pair-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("pseudonym-pair".into()),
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

/// A device's own record, issued by `issuer`.
async fn device_record(dev: &Person, issuer: &Person, ty: &'static str) -> Vec<u8> {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &[ty],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&issuer.pen.iss),
    })
    .expect("device record draft");
    dev.engine.sign_draft(&rec).await.expect("device signs")
}

/// `p` adds `dev` as a device (both voices stored); the person's row id.
async fn occurrence_of(
    store: &Engine,
    p: &Person,
    dev: &Person,
    at_ms: u64,
    head: RowId,
    cites: &[RowId],
    ty: &'static str,
) -> RowId {
    let cites: Vec<[u8; 32]> = cites.iter().map(|c| c.0).collect();
    let occ = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &[ty],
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
            cites: &cites,
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    // The device's own statement is its proof of possession: it keeps the
    // key's own reference.
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    let id = put(store, &by_p).await;
    put(store, &by_d).await;
    id
}

/// The row the pseudonym publishes: a federation-scope row of its own series.
async fn pseudonym_row(p: &Person) -> Vec<u8> {
    let d = consent_row(
        &p.pen,
        &ConsentStatement {
            dimension: "consent:state:granted:v1",
            subject: &p.pen.iss,
            consent_scope: Some("analyze:capacity"),
            for_key: None,
            body: None,
            scope: ClaimScope::Federation,
            valid_until_ms: None,
            replaces: None,
            head: None,
            voice: None,
            prev: None,
            cites: &[],
            asserted_at_ms: 5_000,
        },
    )
    .expect("the row");
    p.engine.sign_draft(&d).await.expect("sign")
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

async fn replicate(
    store: &Engine,
    st: &[u8],
) -> Result<ReplicatedStatementOutcome, ciris_persist::federation::Error> {
    let id = RowId::of_statement(st).expect("row id");
    store.apply_replicated_statement(st, &id.0).await
}

fn admitted(o: &Result<ReplicatedStatementOutcome, ciris_persist::federation::Error>) -> bool {
    matches!(o, Ok(ReplicatedStatementOutcome::Admitted(_)))
}

/// (a) record, then row, through the replicated door; the row reads as a
/// stranger's.
async fn the_pair_is_admitted_and_reads_as_a_strangers(dsn: &str) {
    let store = person(dsn, "node").await;
    let ps = person(dsn, "pseudonym").await;
    let row = pseudonym_row(&ps).await;
    let rec = replicate(&store.engine, &ps.record).await;
    assert!(
        admitted(&rec),
        "the pseudonym's record is admitted: {rec:?}"
    );
    let out = replicate(&store.engine, &row).await;
    assert!(admitted(&out), "the row is admitted: {out:?}");
    let id = RowId::of_statement(&row).unwrap();
    let dir0 = store.engine.federation_directory();
    assert!(
        matches!(
            dir0.voice_status(&id).await.expect("status"),
            VoiceOutcome::Seated { .. }
        ),
        "the row is seated"
    );
    // a stranger's: it speaks for itself and is bound under no person
    let party = store
        .engine
        .party_at(&ps.pen.iss, &id)
        .await
        .expect("party_at");
    assert_eq!(party, Party::Person(ps.pen.iss.clone()));
    let dir = store.engine.federation_directory();
    assert_eq!(
        bound_identity(dir.as_ref(), &ps.pen.iss)
            .await
            .expect("bound"),
        None,
        "bound under no identity"
    );
}

/// (c) the row first waits on the key; the record admits it.
async fn the_row_waits_for_the_record(dsn: &str) {
    let store = person(dsn, "node").await;
    let ps = person(dsn, "pseudonym").await;
    let row = pseudonym_row(&ps).await;
    let id = RowId::of_statement(&row).unwrap();
    let first = replicate(&store.engine, &row).await;
    assert!(
        matches!(
            first,
            Ok(ReplicatedStatementOutcome::Admitted(
                StatementOutcome::Pending { .. }
            ))
        ),
        "the row is held on the key: {first:?}"
    );
    let dir = store.engine.federation_directory();
    assert!(
        matches!(
            dir.voice_status(&id).await.expect("status"),
            VoiceOutcome::Waiting { .. }
        ),
        "waiting before the record"
    );
    let rec = replicate(&store.engine, &ps.record).await;
    assert!(admitted(&rec), "the record is admitted: {rec:?}");
    assert!(
        matches!(
            dir.voice_status(&id).await.expect("status"),
            VoiceOutcome::Seated { .. }
        ),
        "seated once the record has arrived"
    );
}

/// A person `w` adds `dev` as a device, into `store`; `dev`'s record carries
/// its own identity type.
async fn seat_under(store: &Engine, w: &Person, dev: &Person, ty: &'static str) {
    let head = RowId::of_statement(&w.record).unwrap();
    let r = put(store, &device_record(dev, w, ty).await).await;
    occurrence_of(store, w, dev, 2_000, head, &[r], ty).await;
}

/// (b) the key plane gives a pseudonym no standing; a `user` key does, as a
/// control in each case.
async fn the_key_plane_gives_the_pseudonym_no_standing(dsn: &str) {
    let store = person(dsn, "node").await;
    let w = person(dsn, "user").await;
    let w2 = person(dsn, "user").await;
    let ps = person(dsn, "pseudonym").await;
    // the devices' own records are not put: a device is recorded by the
    // person that adds it (a self-record of a `user` key would found a roster)
    let dev_c = person(dsn, "user").await;
    let dev_p = person(dsn, "pseudonym").await;
    for p in [&w, &w2, &ps] {
        store
            .engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    // seated: a person's roster does not seat the pseudonym; it seats a user key
    seat_under(&store.engine, &w2, &dev_p, "pseudonym").await;
    seat_under(&store.engine, &w, &dev_c, "user").await;
    let dir = store.engine.federation_directory();
    assert_eq!(
        bound_identity(dir.as_ref(), &dev_c.pen.iss)
            .await
            .expect("bound"),
        Some(w.pen.iss.clone()),
        "control: a user key is seated"
    );
    assert_eq!(
        bound_identity(dir.as_ref(), &dev_p.pen.iss)
            .await
            .expect("bound"),
        None,
        "a pseudonym is not seated"
    );
    // owner: a node bound to the pseudonym has no owner; one bound to a user has
    for (owner, want) in [(&ps, false), (&w, true)] {
        let node = person(dsn, "node").await;
        store
            .engine
            .put_edition2_statement(&node.record, None)
            .await
            .expect("node record");
        let bd = owner_binding(
            &owner.pen,
            &node.pen.iss,
            &["infra:serve".to_owned()],
            &BindingScope::Federation,
            700,
        )
        .expect("binding");
        let o = owner.engine.sign_draft(&bd).await.expect("owner signs");
        let n = node
            .engine
            .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
            .await
            .expect("node signs");
        store.engine.put_edition2_statement(&o, None).await.ok();
        store.engine.put_edition2_statement(&n, None).await.ok();
        let got = owner_of(dir.as_ref(), &node.pen.iss).await.expect("owner");
        assert_eq!(
            got.owner.is_some(),
            want,
            "owner of a node bound to a {}",
            if want { "user" } else { "pseudonym" }
        );
    }
}

fn diag() {
    std::panic::set_hook(Box::new(|i| {
        let m = i
            .payload()
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| i.payload().downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        eprintln!("panicked DIAG {}", m.replace('\n', " | "));
    }));
}

macro_rules! both {
    ($name:ident, $f:ident) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
                diag();
                $f("sqlite::memory:").await;
            }
            #[cfg(feature = "postgres")]
            #[tokio::test(flavor = "multi_thread")]
            async fn postgres() {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                $f(&dsn).await;
                fresh_pg::drop_pg(&base, &name).await;
            }
        }
    };
}

both!(pair_admitted, the_pair_is_admitted_and_reads_as_a_strangers);
both!(row_waits, the_row_waits_for_the_record);
both!(no_standing, the_key_plane_gives_the_pseudonym_no_standing);
