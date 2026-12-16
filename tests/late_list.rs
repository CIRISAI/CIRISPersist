//! A list row that arrives LATE lets the held rows of its key conclude,
//! without the sender sending again. A content grant to a person's added
//! device that cites the add before the add is held waits; when the add lands
//! its slot is projected. A list row of a stranger projects nothing. Both
//! backends.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    further_voice, key_grant, key_record, occurrence, BindingScope, GrantAt, GrantAxis, GrantTo,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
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

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "late-list").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("late-list-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("late-list".into()),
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

/// `dev`'s key record, issued by `p` and signed by `dev`.
async fn device_record(p: &Person, dev: &Person) -> Vec<u8> {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    dev.engine.sign_draft(&rec).await.expect("device signs")
}

/// The statements of `dev` added to `p` at `self`: the person's, then the
/// device's own voice. Nothing is put.
async fn add_of(p: &Person, dev: &Person, head: &RowId, at: u64) -> [Vec<u8>; 2] {
    let occ = occurrence(
        &p.pen,
        &Occurrence {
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
        },
    )
    .expect("device add");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    [by_p, by_d]
}

async fn slot(e: &Engine, sha: &[u8; 32], key: &str) -> Option<(String, String, Option<String>)> {
    use ciris_persist::federation::BlobStorage;
    if let Some(b) = e.sqlite_backend() {
        return b.get_at_rest_grant_row(sha, key).await.expect("slot");
    }
    #[cfg(feature = "postgres")]
    {
        if let Some(b) = e.postgres_backend() {
            return b.get_at_rest_grant_row(sha, key).await.expect("slot");
        }
    }
    panic!("no backend");
}

async fn late_grant(dsn: &str, device_voice_first: bool) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let stranger = person(dsn).await;
    let store = &p.engine;
    for st in [&p.record, &stranger.record] {
        store
            .put_edition2_statement(st, None)
            .await
            .expect("record");
    }
    store
        .put_edition2_statement(&device_record(&p, &dev).await, None)
        .await
        .expect("the device's record");
    let first = RowId::of_statement(&p.record).unwrap();
    let [add_p, add_d] = add_of(&p, &dev, &first, 2_000).await;
    let add = RowId::of_statement(&add_p).unwrap();
    // The grant cites the add, which is not held yet.
    let n = 7u8;
    let sha = fresh();
    store
        .federation_directory()
        .put_disclosure_seal(
            &fresh(),
            &sha,
            &RowId::of_statement(&p.record).unwrap().hex(),
            "self-wrap",
            "self",
        )
        .await
        .expect("the seal");
    let g = key_grant(
        &p.pen,
        &GrantTo {
            voice: &p.pen.iss,
            key: &dev.pen.iss,
            roster: std::slice::from_ref(&add),
        },
        &GrantAxis::Content {
            at_rest_sha256: sha,
            owner: &p.pen.iss,
        },
        &GrantAt::SelfScope,
        ciris_persist::federation::at_rest_cascade::WRAP_ALGORITHM_V2,
        b"a wrap",
        3_000 + u64::from(n),
    )
    .expect("grant draft");
    let g = p.engine.sign_draft(&g).await.expect("the owner signs");
    store
        .put_edition2_statement(&g, None)
        .await
        .expect("the grant is held");
    assert!(
        slot(store, &sha, &dev.pen.iss).await.is_none(),
        "the grant waits for the add it cites"
    );
    // A stranger's list row that names the same device completes nothing:
    // nothing is read again, and no slot appears.
    let before = ciris_persist::ask::counters::counters().late_list_retries;
    let [s_p, _s_d] = add_of(
        &stranger,
        &dev,
        &RowId::of_statement(&stranger.record).unwrap(),
        2_000,
    )
    .await;
    store
        .put_edition2_statement(&s_p, None)
        .await
        .expect("held");
    assert_eq!(
        ciris_persist::ask::counters::counters().late_list_retries,
        before,
        "a stranger's row that completes no list reads nothing again"
    );
    assert!(
        slot(store, &sha, &dev.pen.iss).await.is_none(),
        "a stranger's list row does not let the grant conclude"
    );
    // The add lands: the slot is projected, the grant never sent again.
    // The add is complete only with the device's voice too: both orders.
    let order = if device_voice_first {
        [&add_d, &add_p]
    } else {
        [&add_p, &add_d]
    };
    for st in order {
        let answered = store.put_edition2_statement(st, None).await;
        let dir = store.federation_directory();
        let c = ciris_persist::ask::counters::counters();
        println!(
            "TRACE voice_first={device_voice_first} door {answered:?}; person_of_key {:?}; retries {} unjudged {} unprojected {}; slot {}; devices_of {:?}",
            ciris_persist::ask::seats::person_of_key(dir.as_ref(), &dev.pen.iss).await,
            c.late_list_retries,
            c.late_list_unjudged,
            c.content_grants_unprojected,
            slot(store, &sha, &dev.pen.iss).await.is_some(),
            ciris_persist::ask::seats::devices_of(dir.as_ref(), &p.pen.iss, false)
                .await
                .map(|d| d.into_iter().map(|x| x.key).collect::<Vec<_>>())
        );
        answered.expect("add held");
    }
    assert!(
        slot(store, &sha, &dev.pen.iss).await.is_some(),
        "the add landed (device voice first: {device_voice_first}) and the held grant is projected"
    );
}

/// A list of three: the third device's add lands only with the second
/// device's assent. The add is held, the grant to the third device is held,
/// and the assent arrives last: the slot exists.
async fn late_assent(dsn: &str) {
    use ciris_persist::ask::moderation::{roster_vote, VoteState};
    let p = person(dsn).await;
    let d2 = person(dsn).await;
    let d3 = person(dsn).await;
    let store = &p.engine;
    store
        .put_edition2_statement(&p.record, None)
        .await
        .expect("record");
    for rec in [device_record(&p, &d2).await, device_record(&p, &d3).await] {
        store
            .put_edition2_statement(&rec, None)
            .await
            .expect("device record");
    }
    let first = RowId::of_statement(&p.record).unwrap();
    let [a2_p, a2_d] = add_of(&p, &d2, &first, 2_000).await;
    for st in [&a2_p, &a2_d] {
        store
            .put_edition2_statement(st, None)
            .await
            .expect("second device");
    }
    let tip = RowId::of_statement(&a2_p).unwrap();
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let [a3_p, a3_d] = add_of(&p, &d3, &tip, now).await;
    for st in [&a3_p, &a3_d] {
        store
            .put_edition2_statement(st, None)
            .await
            .expect("third add");
    }
    let add3 = RowId::of_statement(&a3_p).unwrap();
    let n = 9u8;
    let sha = fresh();
    store
        .federation_directory()
        .put_disclosure_seal(&fresh(), &sha, &first.hex(), "self-wrap", "self")
        .await
        .expect("the seal");
    let dir = store.federation_directory();
    let vote = roster_vote(
        dir.as_ref(),
        &d2.pen,
        VoteState::Assent,
        &p.pen.iss,
        &add3.0,
        &p.pen.iss,
        None,
        now + 1_000,
    )
    .await
    .expect("vote draft");
    let vote = d2.engine.sign_draft(&vote).await.expect("D2 assents");
    let vote_id = RowId::of_statement(&vote).expect("row id");
    // The sender holds the assent when it writes the grant: the grant names it
    // beside the add, so the add is landed in the grant's own past.
    let roster = [add3, vote_id];
    let g = key_grant(
        &p.pen,
        &GrantTo {
            voice: &p.pen.iss,
            key: &d3.pen.iss,
            roster: &roster,
        },
        &GrantAxis::Content {
            at_rest_sha256: sha,
            owner: &p.pen.iss,
        },
        &GrantAt::SelfScope,
        ciris_persist::federation::at_rest_cascade::WRAP_ALGORITHM_V2,
        b"a wrap",
        3_000 + u64::from(n),
    )
    .expect("grant draft");
    let g = p.engine.sign_draft(&g).await.expect("the owner signs");
    store
        .put_edition2_statement(&g, None)
        .await
        .expect("the grant is held");
    assert!(
        slot(store, &sha, &d3.pen.iss).await.is_none(),
        "the third device is not in the list without an assent"
    );
    let answered = store.put_edition2_statement(&vote, None).await;
    answered.expect("assent held");
    assert!(
        slot(store, &sha, &d3.pen.iss).await.is_some(),
        "the assent landed last and the held grant is projected"
    );
    // What the host path cites for a grant to the third device: the roster
    // heads with the assent they stand on.
    let cited = ciris_persist::ask::content_grants::heads_with_answers(dir.as_ref(), &[add3])
        .await
        .expect("the heads with their answers");
    assert!(
        cited.contains(&add3) && cited.contains(&vote_id),
        "a grant to the third device names the add and the assent it landed by: {cited:?}"
    );
}

/// One test: the retry counter is the process's, so the cases run one after
/// another.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_list_row_lets_held_rows_conclude() {
    late_grant("sqlite::memory:", false).await;
    late_grant("sqlite::memory:", true).await;
    late_assent("sqlite::memory:").await;
    #[cfg(feature = "postgres")]
    {
        if let Some((dsn, base, name)) = fresh_pg::fresh_pg().await {
            late_grant(&dsn, false).await;
            late_grant(&dsn, true).await;
            late_assent(&dsn).await;
            fresh_pg::drop_pg(&base, &name).await;
        } else {
            eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        }
    }
}
