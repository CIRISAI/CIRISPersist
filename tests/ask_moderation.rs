//! v62.0.3 — a room's moderation rows over a real store, both backends
//! (`ciris_persist::ask::moderation`; CIRISServer#911, #914). Every row is
//! made by a producer, signed by a person's own key and put through the
//! statement door; every answer is the crate's (`seat::act_in_force`,
//! `seat::members_at`).
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run, so a shared database holds no earlier run's
//! answer for them.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{
    content_class_flag, content_class_flags, lone_act_in_force, members_action_carried,
    members_action_tombstone, moderation_ballot, peer_readmission, peer_refusal,
    peer_refusal_update, quarantine_release, quarantine_withhold, refused_peers, reveal,
    slashing_verdict, Flag, PeerRefusal, RoomAct, MEMBERS_ACTION_BASIS,
};
use ciris_persist::ask::produce::{
    content_row, content_withdraw, found_room, further_voice, ContentFacts, Founder, Founding,
    GroupKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::ask::seats::AskError;
use ciris_persist::federation::edition2::emit::{draft_row, sorted_map};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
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

fn act<'a>(group: &'a str, head: &'a RowId, at: u64) -> RoomAct<'a> {
    RoomAct {
        kind: GroupKind::Community,
        group,
        head: &head.0,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    }
}

// ------------------------------------------------------------- quarantine

async fn ladder_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (a, b) = (&ps[0], &ps[1]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (group, head) = room(a, b).await;
    let gid = group_id32(&group).expect("group id");

    // a holds `slash`: its withhold of b's key is in force.
    let w = sign(
        a,
        &quarantine_withhold(&a.pen, &act(&group, &head, 2000), &b.pen.iss).unwrap(),
    )
    .await;
    let w_id = put(e, &w).await;
    assert!(
        lone_act_in_force(dir.as_ref(), &gid, &w_id)
            .await
            .expect("ask"),
        "a slash holder's withhold is in force"
    );

    // b holds no `slash`: its withhold of a's key is not.
    let x = sign(
        b,
        &quarantine_withhold(&b.pen, &act(&group, &head, 2100), &a.pen.iss).unwrap(),
    )
    .await;
    let x_id = put(e, &x).await;
    assert!(
        !lone_act_in_force(dir.as_ref(), &gid, &x_id)
            .await
            .expect("ask"),
        "a withhold by a key with no slash seat is not in force"
    );

    // A slashing verdict on a proven ground fires; `not_proven` does not.
    let s = sign(
        a,
        &slashing_verdict(
            &a.pen,
            &act(&group, &head, 2200),
            &b.pen.iss,
            "proven_rogue",
        )
        .unwrap(),
    )
    .await;
    let s_id = put(e, &s).await;
    assert!(lone_act_in_force(dir.as_ref(), &gid, &s_id)
        .await
        .expect("ask"));
    let n = sign(
        a,
        &slashing_verdict(&a.pen, &act(&group, &head, 2300), &b.pen.iss, "not_proven").unwrap(),
    )
    .await;
    let n_id = put(e, &n).await;
    assert!(!lone_act_in_force(dir.as_ref(), &gid, &n_id)
        .await
        .expect("ask"));

    // The withholder's release lifts the withhold.
    let r = sign(
        a,
        &quarantine_release(&a.pen, &act(&group, &head, 2400), &b.pen.iss, &w_id.0).unwrap(),
    )
    .await;
    put(e, &r).await;
    assert!(
        !lone_act_in_force(dir.as_ref(), &gid, &w_id)
            .await
            .expect("ask"),
        "a release in force lifts the withhold"
    );

    // A row not held is waited on, never answered.
    let missing = RowId(fresh());
    assert!(matches!(
        lone_act_in_force(dir.as_ref(), &gid, &missing).await,
        Err(ciris_persist::ask::seats::AskError::Waiting { .. })
    ));

    // A peer refusal is not a `revocation:*` row (CC's ruling on #914): a
    // `revocation:peer_admission:v1` row is refused at the door.
    let t = |x: &str| Value::Text(x.to_owned());
    let payload = sorted_map(vec![
        (t("author"), t(&a.pen.iss)),
        (t("dimension"), t("revocation:peer_admission:v1")),
        (t("revoked_at"), Value::Uint(2500)),
        (t("effective_at"), Value::Uint(2500)),
        (t("asserted_at"), Value::Uint(2500)),
        (t("cohort_scope"), t("self")),
    ]);
    let family = ciris_verify_core::namespace_match::family_id("revocation:{entity_type}:{reason}");
    let rev = draft_row(
        &a.pen.kid, &a.pen.iss, &b.pen.iss, "scores", &family, &payload,
    )
    .expect("draft");
    let rev = sign(a, &rev).await;
    assert!(
        e.put_edition2_statement(&rev, None).await.is_err(),
        "a revocation:peer_admission:v1 row must be refused"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_admin_ladder_is_the_crates_lone_acts() {
    ladder_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_admin_ladder_is_the_crates_lone_acts() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    ladder_body(&dsn).await;
}

// ------------------------------------------------------------------ flags

async fn flags_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (a, b) = (&ps[0], &ps[1]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (group, head) = room(a, b).await;
    let gid = group_id32(&group).expect("group id");

    // b's message.
    let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(1))]);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &group,
        head: &head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2000,
    };
    let msg = sign(
        b,
        &content_row(&b.pen, "chat:message:v1", &body, &facts, &[]).unwrap(),
    )
    .await;
    let item = put(e, &msg).await;

    // The moderator's flag, and a label by a member who holds no duty.
    let flag = |p: &Person, at| {
        content_class_flag(
            &p.pen,
            &act(&group, &head, at),
            &Flag {
                item: &item.0,
                author: &b.pen.iss,
                class: "reported",
            },
        )
        .unwrap()
    };
    let fa = sign(a, &flag(a, 2100)).await;
    let fa_id = put(e, &fa).await;
    let fb = sign(b, &flag(b, 2200)).await;
    let fb_id = put(e, &fb).await;

    let got = content_class_flags(dir.as_ref(), &gid, &item)
        .await
        .expect("flags");
    assert!(got.waiting.is_empty(), "{got:?}");
    assert_eq!(got.flags.len(), 2, "{got:?}");
    let of = |id: &RowId| got.flags.iter().find(|f| f.flag == *id).expect("flag read");
    assert!(of(&fa_id).by_moderator, "a holds moderate at the head");
    assert!(!of(&fb_id).by_moderator, "b holds no moderate seat");
    assert_eq!(of(&fa_id).class, "reported");
    assert!(of(&fa_id).retractions.is_empty());

    // The moderator clears its flag: the withdrawal is held and named.
    let clear = sign(
        a,
        &content_withdraw(
            &a.pen,
            &Retraction {
                target_statement: &fa,
                head: &head.0,
                voice: RoomVoice::Public,
                asserted_at_ms: 2300,
            },
        )
        .unwrap(),
    )
    .await;
    let clear_id = put(e, &clear).await;
    let got = content_class_flags(dir.as_ref(), &gid, &item)
        .await
        .expect("flags");
    let f = got.flags.iter().find(|f| f.flag == fa_id).expect("flag");
    assert_eq!(f.retractions, vec![clear_id]);

    // A member's ballot on b's `reported` flag names it in `refs.answers`.
    let ballot = sign(
        a,
        &moderation_ballot(&a.pen, &act(&group, &head, 2400), &fb_id.0, "against").unwrap(),
    )
    .await;
    let ballot_id = put(e, &ballot).await;
    assert!(moderation_ballot(&a.pen, &act(&group, &head, 2400), &fb_id.0, "maybe").is_err());
    let got = content_class_flags(dir.as_ref(), &gid, &item)
        .await
        .expect("flags");
    let f = got.flags.iter().find(|f| f.flag == fb_id).expect("flag");
    assert_eq!(f.ballots, vec![ballot_id]);

    // The viewer's reveal of the item is kept by the door.
    let rv = sign(a, &reveal(&a.pen, &item.0, 2500).unwrap()).await;
    put(e, &rv).await;
    let held = ciris_persist::ask::rows::RowSet::gather(
        dir.as_ref(),
        &[RowId::of_statement(&rv).unwrap()],
    )
    .await
    .expect("gather");
    assert!(held.lacks.is_empty(), "the reveal is held");

    // No flag on another item.
    let none = content_class_flags(dir.as_ref(), &gid, &RowId(fresh()))
        .await
        .expect("flags");
    assert!(none.flags.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_flags_name_their_item_and_the_crate_reads_the_moderator() {
    flags_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_flags_name_their_item_and_the_crate_reads_the_moderator() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    flags_body(&dsn).await;
}

// ------------------------------------------------------------ peer refusal

async fn refusal_body(dsn: &str) {
    let ps = people(dsn, 3).await;
    let (n, b, c) = (&ps[0], &ps[1], &ps[2]);
    let e = &n.engine;
    let dir = e.federation_directory();
    let set =
        |xs: &[&Person]| -> BTreeSet<String> { xs.iter().map(|p| p.pen.iss.clone()).collect() };

    // Nothing configured: nobody is refused.
    assert!(refused_peers(dir.as_ref(), &n.pen.iss)
        .await
        .unwrap()
        .is_empty());

    // The node refuses b and c: its own `config:admission` row at self.
    let both = set(&[b, c]);
    let first = sign(
        n,
        &peer_refusal(
            &n.pen,
            &PeerRefusal {
                node: &n.pen.iss,
                refused: &both,
                head: None,
                asserted_at_ms: 1000,
            },
        )
        .unwrap(),
    )
    .await;
    put(e, &first).await;
    assert_eq!(refused_peers(dir.as_ref(), &n.pen.iss).await.unwrap(), both);

    // An owner-less node's row naming a head is refused by the producer
    // (the node's own row names none).
    assert!(peer_refusal(
        &n.pen,
        &PeerRefusal {
            node: &n.pen.iss,
            refused: &both,
            head: Some(&fresh()),
            asserted_at_ms: 1000,
        },
    )
    .is_err());

    // Re-admitting b supersedes the row with the set without b.
    let r = PeerRefusal {
        node: &n.pen.iss,
        refused: &both,
        head: None,
        asserted_at_ms: 2000,
    };
    assert!(peer_readmission(&n.pen, &r, "nobody", &first).is_err());
    let second = sign(
        n,
        &peer_readmission(&n.pen, &r, &b.pen.iss, &first).unwrap(),
    )
    .await;
    put(e, &second).await;
    assert_eq!(
        refused_peers(dir.as_ref(), &n.pen.iss).await.unwrap(),
        set(&[c])
    );

    // A change states the whole new set.
    let none = BTreeSet::new();
    let third = sign(
        n,
        &peer_refusal_update(
            &n.pen,
            &PeerRefusal {
                node: &n.pen.iss,
                refused: &none,
                head: None,
                asserted_at_ms: 3000,
            },
            &second,
        )
        .unwrap(),
    )
    .await;
    put(e, &third).await;
    assert!(refused_peers(dir.as_ref(), &n.pen.iss)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_peer_refusal_is_the_nodes_admission_config() {
    refusal_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_peer_refusal_is_the_nodes_admission_config() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    refusal_body(&dsn).await;
}

// ------------------------------------------- the members' action tombstone

/// Until Kernel 0.6.11's window reading, the count waits and no tombstone
/// is written.
async fn tombstone_waits_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (a, b) = (&ps[0], &ps[1]);
    let (group, _) = room(a, b).await;
    let gid = group_id32(&group).expect("group id");
    let dir = a.engine.federation_directory();
    let proposal = RowId(fresh());
    assert!(matches!(
        members_action_carried(dir.as_ref(), &gid, &proposal).await,
        Err(AskError::Waiting { .. })
    ));
    let sha = hex::encode(fresh());
    assert!(matches!(
        members_action_tombstone(
            dir.as_ref(),
            &gid,
            &proposal,
            &sha,
            &a.pen.iss,
            chrono::Utc::now()
        )
        .await,
        Err(AskError::Waiting { .. })
    ));
    // A malformed digest is refused before anything is asked.
    assert!(matches!(
        members_action_tombstone(
            dir.as_ref(),
            &gid,
            &proposal,
            "XY",
            &a.pen.iss,
            chrono::Utc::now()
        )
        .await,
        Err(AskError::Directory(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_members_tombstone_waits_for_the_count() {
    tombstone_waits_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_members_tombstone_waits_for_the_count() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    tombstone_waits_body(&dsn).await;
}

/// COUNT-DEPENDENT: a carried vote writes the same tombstone on every node
/// (the proposal id where a notice id stands, the bytes plane, the content
/// digest, `community_standards`, 30 days), and a re-run writes nothing.
/// Needs Kernel 0.6.11's window reading behind `members_action_carried`.
async fn tombstone_written_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (a, b) = (&ps[0], &ps[1]);
    let (group, head) = room(a, b).await;
    let gid = group_id32(&group).expect("group id");
    let dir = a.engine.federation_directory();
    // The proposal and its carrying ballots: a member's `reported` flag on
    // b's item, both members voting `for`.
    let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(1))]);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &group,
        head: &head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 1500,
    };
    let msg = sign(
        b,
        &content_row(&b.pen, "chat:message:v1", &body, &facts, &[]).unwrap(),
    )
    .await;
    let item = put(&a.engine, &msg).await;
    let flag = sign(
        b,
        &content_class_flag(
            &b.pen,
            &act(&group, &head, 1600),
            &Flag {
                item: &item.0,
                author: &b.pen.iss,
                class: "reported",
            },
        )
        .unwrap(),
    )
    .await;
    let proposal = put(&a.engine, &flag).await;
    for p in [a, b] {
        let v = sign(
            p,
            &moderation_ballot(&p.pen, &act(&group, &head, 1700), &proposal.0, "for").unwrap(),
        )
        .await;
        put(&a.engine, &v).await;
    }
    let sha = hex::encode(fresh());
    let now = chrono::Utc::now();
    let t = members_action_tombstone(dir.as_ref(), &gid, &proposal, &sha, &a.pen.iss, now)
        .await
        .expect("carried");
    assert_eq!(t.notice_id, hex::encode(proposal.0));
    assert!(t.tombstoned);
    assert_eq!(t.settles_at, now + chrono::Duration::days(30));
    assert_eq!(MEMBERS_ACTION_BASIS, "community_standards");
    let again = members_action_tombstone(dir.as_ref(), &gid, &proposal, &sha, &a.pen.iss, now)
        .await
        .expect("carried");
    assert!(!again.tombstoned);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "count-dependent: needs Kernel 0.6.11's window reading (members_action_carried)"]
async fn sqlite_a_carried_vote_writes_the_tombstone() {
    tombstone_written_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "count-dependent: needs Kernel 0.6.11's window reading (members_action_carried)"]
async fn postgres_a_carried_vote_writes_the_tombstone() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    tombstone_written_body(&dsn).await;
}
