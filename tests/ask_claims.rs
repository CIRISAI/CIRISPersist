//! v62.0.3 — the reads of `ciris_persist::ask::claims` over a real store,
//! both backends: a node's live config (CIRISServer#899), a room's file heads
//! (Server's revision shape) and consent coverage (CIRISServer#900). Every row
//! is made by the `ask::produce` producers, signed by a person's own key and
//! put through the statement door; every answer is the crate's
//! (`derived::claims`, `consent::may_send` / `replication_set`).
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run, so a shared database holds no earlier run's
//! answer for them.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::claims::{
    consent_may_send, consent_peers_by_principals, file_heads, live_config, ConfigLive,
};
use ciris_persist::ask::produce::{
    claim_withdraw, config_set, consent_grant, content_withdraw, file_move, file_revise, file_row,
    found_room, further_voice, ClaimScope, ConfigSet, ContentFacts, FileAddress, FileBody, Founder,
    Founding, GroupKind, Pen, ReplicationGrant, Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

/// 32 fresh random bytes (two v4 UUIDs).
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
}

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "ask-claims").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("ask-claims-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("ask-claims".into()),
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

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

/// Put through the door of `e` (the store every read below asks).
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

// ------------------------------------------------------------------- config

async fn config_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (node, stranger) = (&ps[0], &ps[1]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let v = |n: u64| Value::Map(vec![(Value::Text("level".into()), Value::Uint(n))]);
    let (v1, v2, v3) = (v(1), v(2), v(3));
    let set = ConfigSet {
        node: &node.pen.iss,
        key: "load",
        value: &v1,
        scope: ClaimScope::SelfCollective,
        replaces: None,
        asserted_at_ms: 1000,
    };
    let first = sign(node, &config_set(&node.pen, &set).unwrap()).await;
    let first_id = put(e, &first).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert_eq!(
        live.live.get("load"),
        Some(&ConfigLive::InForce {
            row: first_id,
            author: node.pen.iss.clone()
        }),
        "one row: in force"
    );
    // A renewal names the row it replaces: the renewal is in force.
    let renewed = sign(
        node,
        &config_set(
            &node.pen,
            &ConfigSet {
                value: &v2,
                replaces: Some(&first),
                asserted_at_ms: 2000,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    let renewed_id = put(e, &renewed).await;
    // A stranger's row about the node is read and not counted.
    let rumour = sign(
        stranger,
        &config_set(
            &stranger.pen,
            &ConfigSet {
                value: &v3,
                asserted_at_ms: 2500,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    let rumour_id = put(e, &rumour).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert_eq!(
        live.live.get("load"),
        Some(&ConfigLive::InForce {
            row: renewed_id,
            author: node.pen.iss.clone()
        }),
        "the renewal replaces the row it names"
    );
    assert_eq!(live.not_counted, vec![rumour_id]);
    // Two rows of one key that do not name each other: no winner.
    let a = sign(
        node,
        &config_set(
            &node.pen,
            &ConfigSet {
                key: "transport",
                asserted_at_ms: 3000,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    let b = sign(
        node,
        &config_set(
            &node.pen,
            &ConfigSet {
                key: "transport",
                value: &v2,
                asserted_at_ms: 3001,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    put(e, &a).await;
    put(e, &b).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert!(
        matches!(live.live.get("transport"), Some(ConfigLive::Undecided(_))),
        "a split is undecided: {:?}",
        live.live.get("transport")
    );
    // The withdrawal of the head: nothing stands.
    let wd = sign(node, &claim_withdraw(&node.pen, &renewed, 4000).unwrap()).await;
    put(e, &wd).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert_eq!(live.live.get("load"), Some(&ConfigLive::Unset));
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_live_config_is_the_crates_claim() {
    config_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_live_config_is_the_crates_claim() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    config_body(&dsn).await;
}

// -------------------------------------------------------------------- files

async fn room(p: &Person, q: &Person, name: &str) -> (String, RowId) {
    let founders: Vec<Founder> = [p, q]
        .iter()
        .map(|x| Founder {
            key: x.pen.iss.clone(),
            role: None,
        })
        .collect();
    let founded = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Community,
            name,
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let fa = sign(p, &founded.draft).await;
    let fb = sign(q, &further_voice(&fa, &q.pen).unwrap()).await;
    let head = put(&p.engine, &fa).await;
    put(&p.engine, &fb).await;
    (founded.group, head)
}

async fn files_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (a, b) = (&ps[0], &ps[1]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (ga, ha) = room(a, b, "a").await;
    let (gb, hb) = room(a, b, "b").await;
    let digest = format!("sha256:{}", "ab".repeat(32));
    let d2 = format!("sha256:{}", "cd".repeat(32));
    let facts = |group, head, at| ContentFacts {
        kind: GroupKind::Community,
        group,
        head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let body = |name| FileBody::Public {
        format: "text/plain",
        name,
        codec: None,
    };
    let f1 = sign(
        a,
        &file_row(
            &a.pen,
            FileAddress::Digest(&digest),
            20_000,
            None,
            &body("a.txt"),
            &facts(&ga, &ha.0, 2000),
        )
        .unwrap(),
    )
    .await;
    let f1_id = put(e, &f1).await;
    assert_eq!(
        file_heads(dir.as_ref(), &ga).await.unwrap().heads,
        vec![f1_id]
    );
    // A rename: the head is the new row.
    let f2 = sign(
        a,
        &file_revise(
            &a.pen,
            &f1,
            FileAddress::Digest(&digest),
            20_000,
            None,
            &body("b.txt"),
            &facts(&ga, &ha.0, 3000),
        )
        .unwrap(),
    )
    .await;
    let f2_id = put(e, &f2).await;
    assert_eq!(
        file_heads(dir.as_ref(), &ga).await.unwrap().heads,
        vec![f2_id]
    );
    // A replace of the rename: the head moves on.
    let f3 = sign(
        a,
        &file_revise(
            &a.pen,
            &f2,
            FileAddress::Digest(&d2),
            30_000,
            None,
            &body("b.txt"),
            &facts(&ga, &ha.0, 4000),
        )
        .unwrap(),
    )
    .await;
    let f3_id = put(e, &f3).await;
    let h = file_heads(dir.as_ref(), &ga).await.unwrap();
    assert_eq!(h.heads, vec![f3_id]);
    assert!(h.forks.is_empty());
    // A move to room b: placed there, withdrawn here.
    let mv = file_move(
        &a.pen,
        &f3,
        FileAddress::Digest(&d2),
        30_000,
        None,
        &body("b.txt"),
        &facts(&gb, &hb.0, 5000),
        &ha.0,
        RoomVoice::Public,
    )
    .unwrap();
    let f4_id = put(e, &sign(a, &mv.placed).await).await;
    let w_id = put(e, &sign(a, &mv.withdrawn).await).await;
    let in_a = file_heads(dir.as_ref(), &ga).await.unwrap();
    assert!(in_a.heads.is_empty(), "moved out: {in_a:?}");
    assert_eq!(in_a.withdrawn, vec![w_id]);
    assert_eq!(
        file_heads(dir.as_ref(), &gb).await.unwrap().heads,
        vec![f4_id]
    );
    // Two revisions of one row, neither naming the other: a fork, no head.
    let f4 = mv.placed;
    let f4_st = sign(a, &f4).await;
    let mut forks = Vec::new();
    for (name, at) in [("x.txt", 6000), ("y.txt", 6001)] {
        let st = sign(
            a,
            &file_revise(
                &a.pen,
                &f4_st,
                FileAddress::Digest(&d2),
                30_000,
                None,
                &body(name),
                &facts(&gb, &hb.0, at),
            )
            .unwrap(),
        )
        .await;
        forks.push(put(e, &st).await);
    }
    forks.sort();
    let in_b = file_heads(dir.as_ref(), &gb).await.unwrap();
    assert!(in_b.heads.is_empty(), "a fork has no head: {in_b:?}");
    assert_eq!(in_b.forks, vec![forks]);
    // A stranger's withdrawal is not drafted for a row it did not author.
    assert!(content_withdraw(
        &b.pen,
        &Retraction {
            target_statement: &f1,
            head: &ha.0,
            voice: RoomVoice::Public,
            asserted_at_ms: 7000,
        },
    )
    .is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_file_heads_follow_the_revision_chain() {
    files_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_file_heads_follow_the_revision_chain() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    files_body(&dsn).await;
}

// ------------------------------------------------------------------ consent

async fn consent_body(dsn: &str) {
    let ps = people(dsn, 3).await;
    let (node, peer, other) = (&ps[0], &ps[1], &ps[2]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let g = ReplicationGrant {
        peer: &peer.pen.iss,
        classes: &["trace:"],
        for_key: None,
        valid_until_ms: None,
        scope: ClaimScope::SelfCollective,
        asserted_at_ms: 1000,
        replaces: None,
    };
    let grant = sign(node, &consent_grant(&node.pen, &g).unwrap()).await;
    let grant_id = put(e, &grant).await;
    let now = Some(10_000);
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &peer.pen.iss,
        "trace:x:v1",
        None,
        now,
    )
    .await
    .expect("coverage");
    assert_eq!(cov.grant, Some(grant_id), "the grant covers the class");
    assert_eq!(cov.grants, vec![grant_id]);
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &peer.pen.iss,
        "capacity:cpu:v1",
        None,
        now,
    )
    .await
    .unwrap();
    assert_eq!(cov.grant, None, "a class the grant does not name");
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &other.pen.iss,
        "trace:x:v1",
        None,
        now,
    )
    .await
    .unwrap();
    assert_eq!(cov.grant, None, "a peer the grant does not name");
    // A grant signed by another key moves none of the node's rows.
    let alien = sign(
        other,
        &consent_grant(
            &other.pen,
            &ReplicationGrant {
                classes: &["capacity:"],
                ..g
            },
        )
        .unwrap(),
    )
    .await;
    put(e, &alien).await;
    assert_eq!(
        consent_peers_by_principals(dir.as_ref(), &node.pen.iss, None, now)
            .await
            .unwrap(),
        vec![peer.pen.iss.clone()]
    );
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &peer.pen.iss,
        "capacity:cpu:v1",
        None,
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        cov.grant, None,
        "another key's grant moves none of the node's rows"
    );
    // A term: in force before `valid_until`, not after.
    let termed = sign(
        node,
        &consent_grant(
            &node.pen,
            &ReplicationGrant {
                peer: &other.pen.iss,
                valid_until_ms: Some(5000),
                ..g
            },
        )
        .unwrap(),
    )
    .await;
    let termed_id = put(e, &termed).await;
    for (t, want) in [(4000, Some(termed_id)), (6000, None)] {
        let cov = consent_may_send(
            dir.as_ref(),
            &node.pen.iss,
            &other.pen.iss,
            "trace:x:v1",
            None,
            Some(t),
        )
        .await
        .unwrap();
        assert_eq!(cov.grant, want, "term at {t}");
    }
    // The node withdraws its grant: nothing moves.
    let wd = sign(node, &claim_withdraw(&node.pen, &grant, 2000).unwrap()).await;
    put(e, &wd).await;
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &peer.pen.iss,
        "trace:x:v1",
        None,
        now,
    )
    .await
    .unwrap();
    assert_eq!(cov.grant, None, "withdrawn");
    assert!(
        consent_peers_by_principals(dir.as_ref(), &node.pen.iss, None, now)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_consent_coverage_is_the_crates() {
    consent_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_consent_coverage_is_the_crates() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    consent_body(&dsn).await;
}
