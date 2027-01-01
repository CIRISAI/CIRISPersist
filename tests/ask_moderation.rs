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

#[path = "common/big_stack.rs"]
mod big_stack;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::admit::{voice_reading, VoiceReading};
use ciris_persist::ask::moderation::{
    act_standing, content_class_flag, content_class_flags, item_view, items_view, lifted_item_view,
    lone_act_in_force, members_action_tombstone, members_count, members_vote, members_window_step,
    moderation_ballot, moderator_keep, new_report_names, objection_raised, open_reports,
    quarantine_release, quarantine_withhold, refused_peers, report_state, slashing_verdict,
    view_consent, window_held, window_landing, Flag, ItemView, Landing, OpenReports, PageItem,
    RoomAct, Standing, WindowAt, WindowStep, MEMBERS_ACTION_BASIS,
};
use ciris_persist::ask::produce::{
    content_row, content_withdraw, counted_removal, found_room, further_voice, Change,
    ContentFacts, Founder, Founding, GroupKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::ask::seats::AskError;
use ciris_persist::federation::edition2::emit::{draft_row, sorted_map};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::present::k5::moderation::{ReportState, Viewer, Vote};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

/// A scene on both databases, on a stack no debug build's scene comes near.
macro_rules! on_both {
    ($sq:ident, $pg:ident, $body:ident) => {
        #[test]
        fn $sq() {
            big_stack::big(|| $body("sqlite::memory:"));
        }
        #[cfg(feature = "postgres")]
        #[test]
        fn $pg() {
            big_stack::big(|| async {
                let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                $body(&dsn).await;
            });
        }
    };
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

/// [`act`] at `h`; where `h` is not the room's `head`, the row names `h` as
/// its voice head (`refs.also.voice`), a row not held. A ballot and an
/// objection name no head: the voice head is the one place they can name a
/// row that is missing, so their past is not all held.
fn act_or_gap<'a>(group: &'a str, h: &'a RowId, head: &'a RowId, at: u64) -> RoomAct<'a> {
    if h == head {
        return act(group, head, at);
    }
    RoomAct {
        voice: RoomVoice::Private(&h.0),
        ..act(group, head, at)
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
        &quarantine_release(&a.pen, &act(&group, &head, 2400), &b.pen.iss, &w).unwrap(),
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

#[cfg(feature = "postgres")]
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
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        &content_row(&b.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(e, &msg).await;

    // The moderator's flag, and a label by a member who holds no duty.
    let flag = |p: &Person, at| {
        content_class_flag(
            &p.pen,
            &act(&group, &head, at),
            &Flag {
                after: &[],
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
    let rv = sign(
        a,
        &view_consent(&a.pen, &act(&group, &head, 2500), "reported", &item.0).unwrap(),
    )
    .await;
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

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_flags_name_their_item_and_the_crate_reads_the_moderator() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    flags_body(&dsn).await;
}

// ------------------------------------------------------------ peer refusal

/// A legacy `config:admission:v1` row stating a `refused_peers` set. No
/// producer writes one since 63.3.0 (CC 3.4); nodes still hold them, and the
/// set is read while its row is in force.
fn legacy_refusal(
    pen: &Pen,
    node: &str,
    refused: &BTreeSet<String>,
    replaces: Option<&[u8]>,
    asserted_at_ms: u64,
) -> Draft {
    let value = sorted_map(vec![(
        Value::Text("refused_peers".into()),
        Value::Array(refused.iter().map(|p| Value::Text(p.clone())).collect()),
    )]);
    ciris_persist::ask::produce::config_set(
        pen,
        &ciris_persist::ask::produce::ConfigSet {
            node,
            key: "admission",
            value: &value,
            scope: ciris_persist::ask::produce::ClaimScope::SelfCollective,
            head: None,
            replaces,
            asserted_at_ms,
        },
    )
    .unwrap()
}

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
    let first = sign(n, &legacy_refusal(&n.pen, &n.pen.iss, &both, None, 1000)).await;
    put(e, &first).await;
    assert_eq!(refused_peers(dir.as_ref(), &n.pen.iss).await.unwrap(), both);

    // A superseding row with the set without b: b is no longer refused.
    let second = sign(
        n,
        &legacy_refusal(&n.pen, &n.pen.iss, &set(&[c]), Some(&first), 2000),
    )
    .await;
    put(e, &second).await;
    assert_eq!(
        refused_peers(dir.as_ref(), &n.pen.iss).await.unwrap(),
        set(&[c])
    );

    // An empty set: nobody is refused.
    let third = sign(
        n,
        &legacy_refusal(&n.pen, &n.pen.iss, &BTreeSet::new(), Some(&second), 3000),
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

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_peer_refusal_is_the_nodes_admission_config() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    refusal_body(&dsn).await;
}

// ------------------------------------------- the members' action tombstone

/// A proposal this node does not hold is waited on, and no tombstone is
/// written.
async fn tombstone_waits_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (a, b) = (&ps[0], &ps[1]);
    let (group, _) = room(a, b).await;
    let gid = group_id32(&group).expect("group id");
    let dir = a.engine.federation_directory();
    let proposal = RowId(fresh());
    assert!(matches!(
        members_vote(dir.as_ref(), &gid, &proposal).await,
        Err(AskError::Waiting { .. })
    ));
    assert!(matches!(
        members_action_tombstone(
            dir.as_ref(),
            &gid,
            &proposal,
            &a.pen.iss,
            chrono::Utc::now()
        )
        .await,
        Err(AskError::Waiting { .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_members_tombstone_waits_for_the_count() {
    tombstone_waits_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_members_tombstone_waits_for_the_count() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    tombstone_waits_body(&dsn).await;
}

/// CC 4.5.13, the protective default: a report raised in the room that
/// reaches the close of its window with no keep-decision and no vote carried
/// is REMOVED, and each node reads that from the closed window. The tombstone
/// (the proposal id where a notice id stands, the bytes plane, the content
/// digest, `community_standards`, 30 days) is written once on every node, and
/// a re-run writes nothing. A vote that carried to KEEP writes none (Kernel
/// 0.6.11 `moderation::report_state`: the vote to keep is `Keep`), and neither
/// does an open window. The Kernel's window reading counts; nothing here does.
async fn tombstone_written_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (a, b) = (&ps[0], &ps[1]);
    let (group, head) = room(a, b).await;
    let gid = group_id32(&group).expect("group id");
    let dir = a.engine.federation_directory();
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        &content_row(&b.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(&a.engine, &msg).await;
    // b (no duty) raises a `reported` flag on its own item.
    let flag = sign(
        b,
        &content_class_flag(
            &b.pen,
            &act(&group, &head, 1600),
            &Flag {
                after: &[],
                item: &item.0,
                author: &b.pen.iss,
                class: "reported",
            },
        )
        .unwrap(),
    )
    .await;
    let proposal = put(&a.engine, &flag).await;
    let sha = hex::encode(fresh());
    let now = chrono::Utc::now();
    let later = now + chrono::Duration::days(3);

    // The window is open: nothing is written.
    assert!(matches!(
        members_action_tombstone(dir.as_ref(), &gid, &proposal, &a.pen.iss, now).await,
        Err(AskError::Undecided { .. })
    ));
    // Undefended, the window closed: removed, and the tombstone is written.
    let t = members_action_tombstone(dir.as_ref(), &gid, &proposal, &a.pen.iss, later)
        .await
        .expect("removed");
    assert_eq!(t.notice_id, hex::encode(proposal.0));
    assert!(t.tombstoned);
    assert_eq!(t.settles_at, later + chrono::Duration::days(30));
    assert_eq!(MEMBERS_ACTION_BASIS, "community_standards");
    let again = members_action_tombstone(dir.as_ref(), &gid, &proposal, &a.pen.iss, later)
        .await
        .expect("removed");
    assert!(!again.tombstoned);

    // The report of another message, kept by the moderator's own `for`, writes no tombstone.
    // (One item has one answer: a vote on a second report of the SAME message would keep
    // what the first removed.)
    let msg2 = ContentFacts {
        asserted_at_ms: 1501,
        ..facts
    };
    let msg2 = content_row(&b.pen, "chat:message:v1", &body, &msg2).unwrap();
    let item2 = put(&a.engine, &sign(b, &msg2.draft).await).await;
    let flag2 = sign(
        b,
        &content_class_flag(
            &b.pen,
            &act(&group, &head, 1650),
            &Flag {
                after: &[],
                item: &item2.0,
                author: &b.pen.iss,
                class: "reported",
            },
        )
        .unwrap(),
    )
    .await;
    let kept = put(&a.engine, &flag2).await;
    let v = sign(
        a,
        &moderation_ballot(&a.pen, &act(&group, &head, 1700), &kept.0, "for").unwrap(),
    )
    .await;
    put(&a.engine, &v).await;
    assert!(matches!(
        members_action_tombstone(dir.as_ref(), &gid, &kept, &a.pen.iss, later).await,
        Err(AskError::Undecided { .. })
    ));

    // The bytes are deleted after the proposal's own state is read again.
    let settled = later + chrono::Duration::days(31);
    let record = |id: &RowId| {
        use ciris_persist::federation::steward_purge::{
            origin, selection_digest, PurgeExecution, PurgePlane, PurgeTombstone,
        };
        let notice_id = hex::encode(id.0);
        let rec = format!("{}:{sha}", PurgePlane::Blob.as_str());
        (
            PurgeExecution {
                notice_id: notice_id.clone(),
                selection_digest: selection_digest(&[rec.as_str()]),
                claimant_key_id: a.pen.iss.clone(),
                legal_basis: MEMBERS_ACTION_BASIS.to_owned(),
                record_count: 1,
                notice_jcs: String::new(),
                cosignatures_json: "[]".to_owned(),
                executed_by: a.pen.iss.clone(),
                origin: origin::LOCAL.to_owned(),
                executed_at: later,
                admitted_at: later,
                finalized_at: None,
            },
            [PurgeTombstone {
                notice_id,
                ordinal: 0,
                plane: PurgePlane::Blob,
                record_ref: sha.clone(),
                derived_from: None,
            }],
        )
    };
    // A proposal that is not held yet: the delete refuses, retryably, and
    // the purge stays open.
    let ghost = RowId(fresh());
    let (exec, tombs) = record(&ghost);
    dir.purge_put_execution(&exec, &tombs)
        .await
        .expect("recorded");
    match members_finalize(&a.engine, &ghost, settled).await {
        Err(ciris_persist::federation::Error::PurgeRefused { token, .. }) => {
            assert_eq!(
                token, "takedown_content_unbound",
                "members' finalize: waiting"
            );
        }
        other => panic!("members' finalize: a proposal not held refuses: {other:?}"),
    }
    assert!(
        dir.purge_execution(&hex::encode(ghost.0))
            .await
            .expect("read")
            .expect("held")
            .finalized_at
            .is_none(),
        "members' finalize: a refused delete leaves the purge open"
    );
    // The removed proposal: the delete goes through and the purge closes.
    let done = members_finalize(&a.engine, &proposal, settled)
        .await
        .expect("members' finalize: a removed report finalizes");
    assert!(!done.voided, "members' finalize: removed is not voided");
    assert!(
        dir.purge_execution(&hex::encode(proposal.0))
            .await
            .expect("read")
            .expect("held")
            .finalized_at
            .is_some(),
        "members' finalize: the purge is closed once deleted"
    );
    // A report a keep-decision carried: nothing is deleted, the purge is void.
    let (exec, tombs) = record(&kept);
    dir.purge_put_execution(&exec, &tombs)
        .await
        .expect("recorded");
    let done = members_finalize(&a.engine, &kept, settled)
        .await
        .expect("members' finalize: a kept report resolves");
    assert!(
        done.voided,
        "members' finalize: a kept report deletes nothing"
    );
    assert!(
        dir.purge_execution(&hex::encode(kept.0))
            .await
            .expect("read")
            .expect("held")
            .finalized_at
            .is_none(),
        "members' finalize: a kept report leaves the purge open"
    );
    let sha_bytes: [u8; 32] = hex::decode(&sha)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    assert_ne!(
        a.engine.purge_withheld(&sha_bytes).await.expect("read"),
        Some(hex::encode(kept.0)),
        "members' finalize: a report the members kept is not withheld"
    );
}

/// A members' action that removes a report about a small file cuts that
/// file's row: the proposal names the row, and the row's in-row bytes are
/// the digest the tombstone holds.
async fn members_action_cuts_a_small_file_body(dsn: &str) {
    use ciris_persist::ask::produce::{file_row, FileAddress, FileBody};
    use sha2::Digest as _;
    let ps = people(dsn, 2).await;
    let (a, b) = (&ps[0], &ps[1]);
    let (group, head) = room(a, b).await;
    let dir = a.engine.federation_directory();
    let bytes = b"a small file MEMBERS-ACTION-CUT".to_vec();
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes)));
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
    let public = FileBody::Public {
        format: "text/plain",
        name: "f.txt",
        codec: None,
    };
    let fd = file_row(
        &b.pen,
        FileAddress::Digest(&digest),
        bytes.len() as u64,
        Some(&bytes),
        &public,
        &facts,
    )
    .expect("file row");
    let st = sign(b, &fd.draft).await;
    let item = put(&a.engine, &st).await;
    let flag = sign(
        b,
        &content_class_flag(
            &b.pen,
            &act(&group, &head, 1600),
            &Flag {
                after: &[],
                item: &item.0,
                author: &b.pen.iss,
                class: "reported",
            },
        )
        .unwrap(),
    )
    .await;
    let proposal = put(&a.engine, &flag).await;
    let later = chrono::Utc::now() + chrono::Duration::days(3);
    let gid = group_id32(&group).expect("group id");
    members_action_tombstone(dir.as_ref(), &gid, &proposal, &a.pen.iss, later)
        .await
        .expect("step 1: the undefended report is removed and the tombstone written");
    assert!(
        matches!(
            ciris_persist::ask::rows::load_row(dir.as_ref(), &item)
                .await
                .expect("load"),
            ciris_persist::ask::rows::Loaded::Row(_)
        ),
        "step 2: the file row stands until the delete"
    );
    let done = members_finalize(&a.engine, &proposal, later + chrono::Duration::days(31))
        .await
        .expect("step 3: the removed report finalizes");
    assert_eq!(
        done.rows_dropped, 1,
        "step 4: the small file the proposal names is cut: {done:?}"
    );
    assert!(
        !matches!(
            ciris_persist::ask::rows::load_row(dir.as_ref(), &item)
                .await
                .expect("load"),
            ciris_persist::ask::rows::Loaded::Row(_)
        ),
        "step 5: its in-row bytes are gone from the store"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_removed_report_cuts_the_small_file_it_names() {
    members_action_cuts_a_small_file_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_removed_report_cuts_the_small_file_it_names() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    members_action_cuts_a_small_file_body(&dsn).await;
}

/// The delete of `notice` at the instant `now`.
async fn members_finalize(
    e: &Engine,
    notice: &RowId,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ciris_persist::ask::takedown::TakedownFinalized, ciris_persist::federation::Error> {
    e.purge_finalize_at(&hex::encode(notice.0), now).await
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_undefended_report_writes_the_tombstone() {
    tombstone_written_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_undefended_report_writes_the_tombstone() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    tombstone_written_body(&dsn).await;
}

// ----------------------------------------- the members' lift (CC 4.5.13)

/// A community founded by every person in `ps`, the people at `holders` each
/// holding `moderate` and `slash`.
async fn room_n(ps: &[Person], holders: &[usize]) -> (String, RowId) {
    let keys: Vec<&str> = holders.iter().map(|&i| ps[i].pen.iss.as_str()).collect();
    room_keys(ps, &keys).await
}

/// [`room_n`] with the duty holders named by key (one need not be a founder).
async fn room_keys(ps: &[Person], holders: &[&str]) -> (String, RowId) {
    let founders: Vec<Founder> = ps
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let duties: [(&str, &[&str]); 3] = [
        ("moderate", holders),
        ("slash", holders),
        ("takedown", holders),
    ];
    let founded = found_room(
        &ps[0].pen,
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
    let first = sign(&ps[0], &founded.draft).await;
    let head = put(&ps[0].engine, &first).await;
    for p in &ps[1..] {
        let v = sign(p, &further_voice(&first, &p.pen).unwrap()).await;
        put(&ps[0].engine, &v).await;
    }
    (founded.group, head)
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

const DAY_MS: i64 = 86_400_000;

/// One objector of a lift case: who (an index into the room), and the signed
/// instant as a distance behind now (ms); the node holds it NOW either way.
struct Obj {
    by: usize,
    signed_behind_ms: i64,
}

fn obj(by: usize) -> Obj {
    Obj {
        by,
        signed_behind_ms: 0,
    }
}

struct LiftCase {
    name: &'static str,
    /// Members of the room (person 0 holds the duties and authors the act).
    members: usize,
    objectors: Vec<Obj>,
    /// The caller's instant, ms ahead of now.
    now_ahead_ms: i64,
    want: Standing,
    /// The voices still needed.
    needed: usize,
    /// How many members are still unheard.
    unheard: usize,
}

async fn lift_body(dsn: &str) {
    let cases = vec![
        LiftCase {
            name: "below the floor: one voice of a base of two stands",
            members: 3,
            objectors: vec![obj(1)],
            now_ahead_ms: 0,
            want: Standing::Stands,
            needed: 1,
            unheard: 1,
        },
        LiftCase {
            name: "a strict majority of the base lifts",
            members: 4,
            objectors: vec![obj(1), obj(2)],
            now_ahead_ms: 0,
            want: Standing::Lifted,
            needed: 0,
            unheard: 1,
        },
        LiftCase {
            name: "exactly half of the base stands",
            members: 5,
            objectors: vec![obj(1), obj(2)],
            now_ahead_ms: 0,
            want: Standing::Stands,
            needed: 1,
            unheard: 2,
        },
        LiftCase {
            name: "the author's own objection is no voice",
            members: 3,
            objectors: vec![obj(0), obj(1)],
            now_ahead_ms: 0,
            want: Standing::Stands,
            needed: 1,
            unheard: 1,
        },
        LiftCase {
            name: "an objection first held later than W after it was signed is no voice",
            members: 3,
            objectors: vec![
                obj(1),
                Obj {
                    by: 2,
                    signed_behind_ms: 4 * DAY_MS,
                },
            ],
            now_ahead_ms: 0,
            want: Standing::Stands,
            needed: 1,
            unheard: 1,
        },
        LiftCase {
            name: "short of the count when the window closes, the act stands for good",
            members: 4,
            objectors: vec![obj(1)],
            now_ahead_ms: 3 * DAY_MS,
            want: Standing::WindowClosed,
            needed: 1,
            unheard: 0,
        },
    ];
    for case in cases {
        let ps = people(dsn, case.members).await;
        let a = &ps[0];
        let dir = a.engine.federation_directory();
        let (group, head) = room_n(&ps, &[0]).await;
        let gid = group_id32(&group).expect("group id");
        // a slash holder withholds the last member's key.
        let target = ps[case.members - 1].pen.iss.clone();
        let w = sign(
            a,
            &quarantine_withhold(&a.pen, &act(&group, &head, 2000), &target).unwrap(),
        )
        .await;
        let w_id = put(&a.engine, &w).await;
        let now = now_ms();
        for o in &case.objectors {
            let p = &ps[o.by];
            let at = u64::try_from(now - o.signed_behind_ms).unwrap();
            let st = sign(
                p,
                &objection_raised(&p.pen, &act(&group, &head, at), &w_id.0, Some("overreach"))
                    .unwrap(),
            )
            .await;
            put(&a.engine, &st).await;
        }
        let got = act_standing(dir.as_ref(), &gid, &w_id, now + case.now_ahead_ms)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", case.name));
        assert_eq!(got.standing, case.want, "{}: {got:?}", case.name);
        assert_eq!(got.missing.needed, case.needed, "{}: {got:?}", case.name);
        assert_eq!(
            got.missing.unheard.len(),
            case.unheard,
            "{}: {got:?}",
            case.name
        );
        assert_eq!(got.author, a.pen.iss, "{}", case.name);
        assert_eq!(got.members.len(), case.members, "{}: {got:?}", case.name);
        assert_eq!(got.window_ms, 172_800_000, "{}", case.name);
        assert_eq!(got.objections.len(), case.objectors.len(), "{}", case.name);
        assert!(
            got.objections.iter().all(|o| o.first_held_ms.is_some()),
            "{}: the store keeps the first-held instant of every objection",
            case.name
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_members_lift_counts_the_crates_way() {
    lift_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_members_lift_counts_the_crates_way() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    lift_body(&dsn).await;
}

/// CC 4.5.3, CC 4.5.13: two of the three members besides the author object to
/// a takedown. On a basis with a counter-notice window that lifts it; on an
/// immediate one it lifts nothing, and the objections are still listed.
async fn no_lift_body(dsn: &str) {
    use ciris_persist::ask::produce::{takedown_notice, TakedownNotice};
    use ciris_persist::federation::takedown_tombstone::IMMEDIATE_REMOVAL_BASES;
    let ps = people(dsn, 4).await;
    let a = &ps[0];
    let dir = a.engine.federation_directory();
    let (group, head) = room_n(&ps, &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let of = sign(
        a,
        &quarantine_withhold(&a.pen, &act(&group, &head, 2000), &ps[3].pen.iss).unwrap(),
    )
    .await;
    let of = put(&a.engine, &of).await;
    let bases = ["community_standards", "dmca512"]
        .iter()
        .map(|b| (*b, Standing::Lifted))
        .chain(
            IMMEDIATE_REMOVAL_BASES
                .iter()
                .map(|b| (*b, Standing::NoLift)),
        );
    for (i, (basis, want)) in bases.enumerate() {
        let notice = takedown_notice(
            &a.pen,
            &TakedownNotice {
                legal_basis: basis,
                kind: GroupKind::Community,
                group: &group,
                head: &head.0,
                content_row: &of.0,
                content_sha256: &[7; 32],
                content_holders: &[a.pen.iss.as_str()],
                claimant: &a.pen.iss,
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "a claim",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: RoomVoice::Public,
                asserted_at_ms: 3000 + i as u64,
            },
        )
        .expect("notice");
        let id = put(&a.engine, &sign(a, &notice).await).await;
        let now = now_ms();
        for p in &ps[1..3] {
            let at = act(&group, &head, u64::try_from(now).unwrap());
            let o = objection_raised(&p.pen, &at, &id.0, Some("overreach")).unwrap();
            put(&a.engine, &sign(p, &o).await).await;
        }
        let got = act_standing(dir.as_ref(), &gid, &id, now)
            .await
            .unwrap_or_else(|e| panic!("{basis}: {e}"));
        assert_eq!(got.standing, want, "{basis}: {got:?}");
        assert_eq!(got.objections.len(), 2, "{basis}: they are listed");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_no_objection_lifts_an_immediate_removal() {
    no_lift_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_no_objection_lifts_an_immediate_removal() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    no_lift_body(&dsn).await;
}

/// The members' count on a report, in the Kernel's window lane: a holder of
/// `moderate` resolves it by its own ballot, two holders that disagree resolve
/// nothing, and otherwise a strict majority of those who voted carries, floor
/// two voices. Votes that were cast and carry nothing are not none (Kernel 0.13):
/// the item is held back then, and never removed.
async fn vote_body(dsn: &str) {
    // (name, holders, ballots (person, choice), want)
    type VoteCase<'a> = (&'a str, Vec<usize>, Vec<(usize, &'a str)>, Vote);
    let cases: Vec<VoteCase<'_>> = vec![
        ("no ballot: nothing carried", vec![0], vec![], Vote::None),
        (
            "a holder's own for resolves the window",
            vec![0],
            vec![(0, "for")],
            Vote::For,
        ),
        (
            "a holder's own against resolves the window",
            vec![0],
            vec![(0, "against")],
            Vote::Against,
        ),
        (
            "members' ballots alone: the count at the close needs a landing, not presented yet",
            vec![0],
            vec![(1, "for"), (2, "for")],
            Vote::Uncarried,
        ),
        (
            "one for and one against: not a strict majority",
            vec![0],
            vec![(1, "for"), (2, "against")],
            Vote::Uncarried,
        ),
        (
            "one voice alone is below the floor of two",
            vec![0],
            vec![(1, "for")],
            Vote::Uncarried,
        ),
        (
            "two holders that disagree resolve nothing",
            vec![0, 1],
            vec![(0, "for"), (1, "against")],
            Vote::Uncarried,
        ),
    ];
    for (name, holders, ballots, want) in cases {
        let ps = people(dsn, 3).await;
        let a = &ps[0];
        let dir = a.engine.federation_directory();
        let (group, head) = room_n(&ps, &holders).await;
        let gid = group_id32(&group).expect("group id");
        let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
            &ps[2],
            &content_row(&ps[2].pen, "chat:message:v1", &body, &facts)
                .unwrap()
                .draft,
        )
        .await;
        let item = put(&a.engine, &msg).await;
        let flag = sign(
            &ps[2],
            &content_class_flag(
                &ps[2].pen,
                &act(&group, &head, 1600),
                &Flag {
                    after: &[],
                    item: &item.0,
                    author: &ps[2].pen.iss,
                    class: "reported",
                },
            )
            .unwrap(),
        )
        .await;
        let proposal = put(&a.engine, &flag).await;
        for (who, choice) in ballots {
            let p = &ps[who];
            let v = sign(
                p,
                &moderation_ballot(&p.pen, &act(&group, &head, 1700), &proposal.0, choice).unwrap(),
            )
            .await;
            put(&a.engine, &v).await;
        }
        let got = members_vote(dir.as_ref(), &gid, &proposal)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got, want, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_members_vote_is_the_window_lanes() {
    vote_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_members_vote_is_the_window_lanes() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    vote_body(&dsn).await;
}

/// CC 4.5.13: an item restored by the members' lift returns CONSENT-GATED,
/// never to plain view. Unlifted, nothing is answered; lifted, a viewer is
/// held behind the interstitial until its OWN live `view_consent` row names
/// the item (another person's never counts), and its own withdrawal puts the
/// interstitial back. The reading is the Kernel's `moderation::held_for`.
async fn object_to(
    p: &Person,
    a: &Person,
    group: &str,
    head: &RowId,
    w: &RowId,
    now: i64,
) -> RowId {
    let st = sign(
        p,
        &objection_raised(
            &p.pen,
            &act(group, head, u64::try_from(now).unwrap()),
            &w.0,
            None,
        )
        .unwrap(),
    )
    .await;
    put(&a.engine, &st).await
}

async fn view(
    dir: &std::sync::Arc<dyn ciris_persist::federation::FederationDirectory>,
    gid: &[u8; 32],
    w: &RowId,
    item: &RowId,
    who: &Person,
    now: i64,
) -> Option<Viewer> {
    lifted_item_view(dir.as_ref(), gid, w, item, &who.pen.iss, "reported", now)
        .await
        .expect("ask")
}

async fn gated_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let a = &ps[0];
    let dir = a.engine.federation_directory();
    let (group, head) = room_n(&ps, &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let d = &ps[3];
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        d,
        &content_row(&d.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(&a.engine, &msg).await;
    // The slash holder withholds the item's author; one objection of three
    // is below the count: not lifted.
    let w = sign(
        a,
        &quarantine_withhold(&a.pen, &act(&group, &head, 2000), &d.pen.iss).unwrap(),
    )
    .await;
    let w_id = put(&a.engine, &w).await;
    let now = now_ms();
    object_to(&ps[1], a, &group, &head, &w_id, now).await;
    let (b, c) = (&ps[1], &ps[2]);
    let none = lifted_item_view(
        dir.as_ref(),
        &gid,
        &w_id,
        &item,
        &b.pen.iss,
        "reported",
        now,
    )
    .await
    .expect("ask");
    assert_eq!(none, None, "not lifted: nothing is answered");

    // The second objection lifts it: the item is gated for everyone.
    object_to(&ps[2], a, &group, &head, &w_id, now).await;
    assert_eq!(
        view(&dir, &gid, &w_id, &item, b, now).await,
        Some(Viewer::Held)
    );
    assert_eq!(
        view(&dir, &gid, &w_id, &item, c, now).await,
        Some(Viewer::Held)
    );

    // b chooses to see it: shown to b by choice, and to nobody else.
    let consent = sign(
        b,
        &view_consent(
            &b.pen,
            &act(&group, &head, u64::try_from(now).unwrap()),
            "reported",
            &item.0,
        )
        .unwrap(),
    )
    .await;
    put(&a.engine, &consent).await;
    assert_eq!(
        view(&dir, &gid, &w_id, &item, b, now).await,
        Some(Viewer::ShownByChoice)
    );
    assert_eq!(
        view(&dir, &gid, &w_id, &item, c, now).await,
        Some(Viewer::Held),
        "another's consent never counts"
    );

    // b's own withdrawal puts the interstitial back.
    let back = sign(
        b,
        &content_withdraw(
            &b.pen,
            &Retraction {
                target_statement: &consent,
                head: &head.0,
                voice: RoomVoice::Public,
                asserted_at_ms: u64::try_from(now).unwrap() + 1,
            },
        )
        .unwrap(),
    )
    .await;
    put(&a.engine, &back).await;
    assert_eq!(
        view(&dir, &gid, &w_id, &item, b, now).await,
        Some(Viewer::Held)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_lifted_item_returns_consent_gated() {
    gated_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_lifted_item_returns_consent_gated() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    gated_body(&dsn).await;
}

/// CC 3.3.6.4 (ruled 12-02): the self-roster vote is the same producer family.
/// `objection:assent:v1` and `objection:raised:v1`, `cohort` and
/// `cohort_scope` both `self`, `cohort_key_id` the fedID, `refs.answers` the
/// proposal; admitted by the door; a draft signed by the proposer is refused.
/// Nothing is counted here.
async fn roster_vote_body(dsn: &str) {
    use ciris_persist::ask::moderation::{roster_vote, VoteState};
    use ciris_persist::ask::produce::{
        key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind,
    };
    // P (ps[0]) with a concluded first device D1 (ps[1]): D1's key record is
    // issued by P, and the add is P's occurrence cosigned by D1's voice. The
    // proposal is P's add of D2 (ps[2]) at self; D1 answers it.
    let a = person(dsn).await;
    a.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("P's record");
    let (b, d2, outsider) = (person(dsn).await, person(dsn).await, person(dsn).await);
    // The outsider's own record is held, but P's roster does not seat it.
    a.engine
        .put_edition2_statement(&outsider.record, None)
        .await
        .expect("record");
    let (a, b, d2, outsider) = (&a, &b, &d2, &outsider);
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
    let rec1 = sign(b, &key_record(&issued(a, b)).unwrap()).await;
    put(&a.engine, &rec1).await;
    let d1_add = sign(a, &occurrence(&a.pen, &add(a, &head, b, 2_000)).unwrap()).await;
    let d1_voice = sign(b, &further_voice(&d1_add, &b.pen).unwrap()).await;
    put(&a.engine, &d1_add).await;
    put(&a.engine, &d1_voice).await;
    let rec2 = sign(d2, &key_record(&issued(a, d2)).unwrap()).await;
    put(&a.engine, &rec2).await;
    let prop = sign(a, &occurrence(&a.pen, &add(a, &head, d2, now)).unwrap()).await;
    let prop_id = put(&a.engine, &prop).await;
    let at = u64::try_from(now_ms()).unwrap();
    let dir = a.engine.federation_directory();
    let dir = dir.as_ref();
    // D1's add is concluded: P's devices include it.
    let devices = ciris_persist::ask::seats::devices_of(
        dir,
        &a.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    // P's own key and D1; D2's add (the proposal) is not concluded.
    assert_eq!(devices.len(), 2, "{devices:?}");
    assert_eq!(
        devices
            .iter()
            .filter(|d| d.live && d.occurrence_row.is_some())
            .count(),
        1,
        "{devices:?}"
    );
    let vote = |who: &Person, state, grounds| {
        let pen = who.pen.clone();
        let (id, iss) = (prop_id.0, a.pen.iss.clone());
        async move { roster_vote(dir, &pen, state, &iss, &id, &iss, grounds, at).await }
    };
    // The proposer's own vote is refused at the draft, both states.
    for state in [VoteState::Assent, VoteState::Raised] {
        assert!(vote(a, state, None).await.is_err());
    }
    // b assents, then is refused a second answer either way; c raises, then
    // is refused an assent.
    let d = vote(b, VoteState::Assent, Some("mine"))
        .await
        .expect("vote draft");
    let p = ciris_verify_core::cde::decode(&d.payload).expect("cbor");
    let text = |k: &str| p.get_text(k).and_then(Value::as_text).map(str::to_owned);
    assert_eq!(text("cohort").as_deref(), Some("self"));
    assert_eq!(text("cohort_scope").as_deref(), Some("self"));
    assert_eq!(text("cohort_key_id"), Some(a.pen.iss.clone()));
    let st = sign(b, &d).await;
    put(&a.engine, &st).await;
    assert!(
        vote(b, VoteState::Assent, None).await.is_err(),
        "a second assent is refused"
    );
    assert!(
        vote(b, VoteState::Raised, None).await.is_err(),
        "a raised after an assent is refused"
    );
    // A key that is NOT on P's roster: the door's answer (reported, not a
    // rule added here).
    let r = vote(outsider, VoteState::Raised, None)
        .await
        .expect("raised draft");
    let out = a
        .engine
        .put_edition2_statement(&sign(outsider, &r).await, None)
        .await;
    eprintln!("a roster vote by a key NOT on P's roster: the door answers {out:?}");
    // 63.1.0 (Kernel 0.7.7): the door keeps it waiting, its key not shown to
    // be P's; a waiting row is no answer of anyone's, so the drafter finds
    // none by this key and a second draft is not refused (it counts for
    // nobody either).
    assert!(
        format!("{out:?}").contains("Pending"),
        "the door keeps a roster vote by a key outside the roster waiting: {out:?}"
    );
    assert!(vote(outsider, VoteState::Assent, None).await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_roster_vote_is_well_formed_and_admitted() {
    roster_vote_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_roster_vote_is_well_formed_and_admitted() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    roster_vote_body(&dsn).await;
}

// ------------------------------------------ the self roster's vote lands it

/// One person P {genesis, D1} with D1's add concluded and P's add of D2 held
/// as a proposal (Open: the proposer alone is one of two).
use ciris_persist::ask::moderation::VoteState;

struct RosterWorld {
    a: Person,
    b: Person,
    d2: Person,
    head: RowId,
    d1_add: RowId,
    prop: RowId,
    revoke_at: u64,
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
        head,
        d1_add,
        prop,
        revoke_at: now + 5_000,
    }
}

impl RosterWorld {
    /// P's live occurrence devices (the genesis key has no occurrence row).
    async fn devices(&self) -> BTreeSet<String> {
        let dir = self.a.engine.federation_directory();
        ciris_persist::ask::seats::devices_of(
            dir.as_ref(),
            &self.a.pen.iss,
            false,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        .expect("devices")
        .into_iter()
        .filter(|d| d.live && d.occurrence_row.is_some())
        .map(|d| d.key)
        .collect()
    }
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
    async fn reading(&self, row: &RowId) -> ciris_persist::ask::seats::RowReading {
        let dir = self.a.engine.federation_directory();
        ciris_persist::ask::seats::row_reading(dir.as_ref(), row)
            .await
            .expect("reading")
    }
}

async fn roster_landing_body(dsn: &str) {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    use ciris_persist::ask::seats::RowReading::{Concluded, NotConcluded};

    // Open: P's add alone is one of two. The device list has D1 and no D2.
    let w = roster_world(dsn).await;
    let (d1, d2) = (w.b.pen.iss.clone(), w.d2.pen.iss.clone());
    assert_eq!(w.devices().await, BTreeSet::from([d1.clone()]));
    assert_eq!(w.reading(&w.prop).await, NotConcluded);
    // A vote by a key NOT on the roster is admitted and changes nothing.
    let outsider = person(dsn).await;
    w.a.engine
        .put_edition2_statement(&outsider.record, None)
        .await
        .expect("record");
    let out = w.vote(&outsider, VoteState::Assent, &w.prop).await;
    put(&w.a.engine, &out).await;
    assert_eq!(w.devices().await, BTreeSet::from([d1.clone()]));
    assert_eq!(w.reading(&w.prop).await, NotConcluded);
    // D1's assent lands it: D2 is seated.
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    let yes_id = put(&w.a.engine, &yes).await;
    assert_eq!(w.reading(&w.prop).await, Concluded);
    assert_eq!(
        w.devices().await,
        BTreeSet::from([d1.clone(), d2.clone()]),
        "an assent of the roster's majority seats D2"
    );

    // A counted eviction of D2 by P (the proposer) with D1's assent lands:
    // D2 leaves the device list. The roster is three, two is a majority.
    let evict = sign(
        &w.a,
        &evict_device(
            &w.a.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &w.a.pen.iss,
                occurrence_key_id: &d2,
                author: None,
                for_key_id: None,
                revoked_at_ms: w.revoke_at,
                effective_at_ms: w.revoke_at,
                head: &w.prop.0,
                further_heads: &[],
                // a row standing on the landed add names the answer that landed it
                cites: &[w.head.0, yes_id.0],
                trusted_through: &[],
                asserted_at_ms: w.revoke_at,
            },
        )
        .unwrap(),
    )
    .await;
    let ev = put(&w.a.engine, &evict).await;
    assert_eq!(w.reading(&ev).await, NotConcluded, "the eviction is open");
    assert!(
        w.devices().await.contains(&d2),
        "an open eviction cuts nothing"
    );
    let ev_yes = w.vote(&w.b, VoteState::Assent, &ev).await;
    put(&w.a.engine, &ev_yes).await;
    assert_eq!(w.reading(&ev).await, Concluded);
    assert_eq!(w.devices().await, BTreeSet::from([d1.clone()]));
    let _ = w.d1_add;

    // D1 raising instead: D2 is not seated.
    let w = roster_world(dsn).await;
    let no = w.vote(&w.b, VoteState::Raised, &w.prop).await;
    put(&w.a.engine, &no).await;
    assert_eq!(w.reading(&w.prop).await, NotConcluded);
    assert_eq!(w.devices().await, BTreeSet::from([w.b.pen.iss.clone()]));

    // One key answering both ways says nothing: two rows, neither in the
    // other's past (both drafted before either is held).
    let w = roster_world(dsn).await;
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    let no = w.vote(&w.b, VoteState::Raised, &w.prop).await;
    put(&w.a.engine, &yes).await;
    put(&w.a.engine, &no).await;
    assert_eq!(w.reading(&w.prop).await, NotConcluded);
    assert_eq!(w.devices().await, BTreeSet::from([w.b.pen.iss.clone()]));
}

on_both!(
    sqlite_a_self_rosters_votes_land_its_change,
    postgres_a_self_rosters_votes_land_its_change,
    roster_landing_body
);

// ------------------------------------------------ the clock of a window

fn dimension_of(d: &Draft) -> String {
    let p = ciris_verify_core::cde::decode(&d.payload).expect("cbor");
    p.get_text("dimension")
        .and_then(Value::as_text)
        .unwrap()
        .to_owned()
}

/// CC 4.5.13, the clock of a window: a member holds an open report, and once
/// ITS OWN window has run (the landing's instant less the held row's, at least
/// 172 800 s) lands it. Which word the landing states is the Kernel's reading
/// over the rows held (a strict majority of those who voted, two voices at
/// least); a landing stating the other word concludes nothing.
async fn window_body(dsn: &str) {
    type Case<'a> = (&'a str, Vec<(usize, &'a str)>, Landing, Vote);
    let cases: Vec<Case<'_>> = vec![
        (
            "two for: a strict majority of two voices carries",
            vec![(1, "for"), (2, "for")],
            Landing::Landed,
            Vote::For,
        ),
        (
            "one for and one against: not a strict majority",
            vec![(1, "for"), (2, "against")],
            Landing::Refused,
            Vote::Uncarried,
        ),
        (
            "one voice alone is below the floor",
            vec![(1, "for")],
            Landing::Refused,
            Vote::Uncarried,
        ),
    ];
    for (name, ballots, want, vote) in cases {
        let ps = people(dsn, 3).await;
        let (a, b, c) = (&ps[0], &ps[1], &ps[2]);
        let dir = a.engine.federation_directory();
        let (group, head) = room_n(&ps, &[0]).await;
        let gid = group_id32(&group).expect("group id");
        let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
            c,
            &content_row(&c.pen, "chat:message:v1", &body, &facts)
                .unwrap()
                .draft,
        )
        .await;
        let item = put(&a.engine, &msg).await;
        let flag = sign(
            c,
            &content_class_flag(
                &c.pen,
                &act(&group, &head, 1600),
                &Flag {
                    after: &[],
                    item: &item.0,
                    author: &c.pen.iss,
                    class: "reported",
                },
            )
            .unwrap(),
        )
        .await;
        let proposal = put(&a.engine, &flag).await;
        for (who, choice) in &ballots {
            let p = &ps[*who];
            let v = sign(
                p,
                &moderation_ballot(&p.pen, &act(&group, &head, 1700), &proposal.0, choice).unwrap(),
            )
            .await;
            put(&a.engine, &v).await;
        }
        // It is on the list of the room's open reports, and on no other room's.
        let listed = |at: i64| {
            let d = dir.clone();
            async move { open_reports(d.as_ref(), &gid, at).await.expect("list") }
        };
        let open = listed(now_ms()).await;
        assert!(open.waiting.is_empty(), "{name}: {open:?}");
        let [one] = open.open.as_slice() else {
            panic!("{name}: one open report: {open:?}");
        };
        assert_eq!((one.report, one.item), (proposal, Some(item)), "{name}");
        assert_eq!(one.reporter, c.pen.iss, "{name}");
        assert_eq!(one.ballots, ballots.len(), "{name}");
        assert!((one.closes_at_ms - 172_800_000 - now_ms()).abs() < 60_000);
        assert_eq!(
            listed(one.closes_at_ms + 1).await.open.len(),
            1,
            "{name}: voted and not landed stays open past its close"
        );
        assert_eq!(
            open_reports(dir.as_ref(), &[9; 32], now_ms())
                .await
                .expect("another room"),
            OpenReports::default(),
            "{name}"
        );
        // The held row is the member's own instant, a window's length ago; the
        // landing is signed now (the door refuses a future instant).
        let now = now_ms() - 172_800_000;
        let step = |at: i64| {
            let d = dir.clone();
            let pen = b.pen.clone();
            async move {
                members_window_step(d.as_ref(), &gid, &proposal, &pen, at)
                    .await
                    .unwrap_or_else(|e| panic!("{e}"))
            }
        };
        // First held: b's held draft.
        let WindowStep::Hold(h) = step(now).await else {
            panic!("{name}: a held draft first");
        };
        assert_eq!(dimension_of(&h), "window:held:v1");
        let held_st = sign(b, &h).await;
        put(&a.engine, &held_st).await;
        // Before 172 800 s: no landing draft.
        assert!(
            matches!(step(now + 172_799_000).await, WindowStep::Waiting { .. }),
            "{name}: before the window has run there is no landing"
        );
        // Before the landing, the members' count reads open: they voted, and
        // nothing has carried yet.
        assert_eq!(
            members_vote(dir.as_ref(), &gid, &proposal).await.unwrap(),
            Vote::Uncarried,
            "{name}"
        );
        // At the window's length: the landing the Kernel concludes.
        let WindowStep::Land(l) = step(now + 172_800_000).await else {
            panic!("{name}: a landing draft once the window has run");
        };
        let word = match want {
            Landing::Landed => "window:landed:v1",
            Landing::Refused => "window:refused:v1",
        };
        assert_eq!(dimension_of(&l), word, "{name}");
        // A landing stating the OTHER word concludes nothing.
        let held_id = RowId::of_statement(&held_st).unwrap();
        let at = WindowAt {
            cohort_scope: "community",
            group: Some(("community_id", &group)),
        };
        let other = if want == Landing::Landed {
            Landing::Refused
        } else {
            Landing::Landed
        };
        let counted: Vec<[u8; 32]> = ballots_ids(&a.engine, &proposal).await;
        let wrong = sign(
            b,
            &window_landing(
                &b.pen,
                &at,
                other,
                &proposal.0,
                &held_id.0,
                &counted,
                u64::try_from(now + 172_800_000).unwrap(),
            )
            .unwrap(),
        )
        .await;
        put(&a.engine, &wrong).await;
        assert_eq!(
            members_vote(dir.as_ref(), &gid, &proposal).await.unwrap(),
            Vote::Uncarried,
            "{name}: a landing stating the other word concludes nothing"
        );
        // The Kernel's own landing carries (or not).
        // Before the Kernel's landing: ballots held, nothing concluded, no
        // tombstone even past the window.
        let later = chrono::Utc::now() + chrono::Duration::days(4);
        assert!(
            matches!(
                members_action_tombstone(dir.as_ref(), &gid, &proposal, &a.pen.iss, later).await,
                Err(AskError::Undecided { .. })
            ),
            "{name}: no tombstone before a landing concludes"
        );
        put(&a.engine, &sign(b, &l).await).await;
        assert_eq!(
            members_vote(dir.as_ref(), &gid, &proposal).await.unwrap(),
            vote,
            "{name}"
        );
        assert!(
            listed(now_ms() + 4 * DAY_MS).await.open.is_empty(),
            "{name}: settled, and off the list"
        );
        // After it none is written either, whether the count carried or not: somebody voted,
        // so the item stays, plain or behind the gate (Kernel 0.13).
        let t = members_action_tombstone(dir.as_ref(), &gid, &proposal, &a.pen.iss, later).await;
        assert!(
            matches!(t, Err(AskError::Undecided { .. })),
            "{name}: {t:?}"
        );
    }
}

/// The ballot rows held for a proposal (by the directory's scan).
async fn ballots_ids(e: &Engine, proposal: &RowId) -> Vec<[u8; 32]> {
    let dir = e.federation_directory();
    let scan = ciris_persist::ask::rows::Scan::of(dir.as_ref())
        .await
        .expect("scan");
    let fam = ciris_verify_core::namespace_match::family_id("ballot:moderation_action");
    scan.naming(proposal)
        .into_iter()
        .filter(|i| scan.rows.get(i).is_some_and(|r| r.family == fam))
        .map(|i| i.0)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_clock_of_a_window_lands_what_the_kernel_concludes() {
    window_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_clock_of_a_window_lands_what_the_kernel_concludes() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    window_body(&dsn).await;
}

// ------------- the recount is over a landing's causal past and what is concurrent

/// One step of a report's window, in the order the rows are held.
enum Step<'a> {
    /// A ballot by person `.0` saying `.1`; `.2` names the landing at step
    /// index `.2` (it came after that landing).
    Ballot(usize, &'a str, Option<usize>),
    /// A landing by person `.0` stating `.1`, citing the ballots at the step
    /// indexes `.2` (every ballot it counted).
    Land(usize, Landing, Vec<usize>),
}

/// What a scenario reads.
struct Read {
    state: ReportState,
    vote: Vote,
    contested: bool,
    tombstone: Result<bool, AskError>,
    /// `item_view` for the reporter, who holds no consent.
    reporter_sees: ItemView,
    /// `item_view` for person 3, whose own `view_consent` names the item.
    consenter_sees: ItemView,
}

/// A report in a room of five whose window the steps run (persons 1..=4 are
/// members with held rows; person 2 is also the reporter's ballot-caster as
/// the steps say; person 0 holds `moderate`; person 2 raises the report).
/// The count is the Kernel's; nothing here counts.
async fn scenario(dsn: &str, steps: &[Step<'_>]) -> Read {
    let ps = people(dsn, 6).await;
    let (a, c) = (&ps[0], &ps[2]);
    let dir = a.engine.federation_directory();
    let (group, head) = room_n(&ps[..5], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        c,
        &content_row(&c.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(&a.engine, &msg).await;
    let flag = sign(
        c,
        &content_class_flag(
            &c.pen,
            &act(&group, &head, 1600),
            &Flag {
                after: &[],
                item: &item.0,
                author: &c.pen.iss,
                class: "reported",
            },
        )
        .unwrap(),
    )
    .await;
    let proposal = put(&a.engine, &flag).await;
    let now = now_ms() - 172_800_000;
    // each landing's signer holds the report first (its own window's start)
    let mut held: std::collections::BTreeMap<usize, RowId> = Default::default();
    for st in steps {
        if let Step::Land(by, ..) = st {
            if held.contains_key(by) {
                continue;
            }
            let p = &ps[*by];
            let WindowStep::Hold(h) =
                members_window_step(dir.as_ref(), &gid, &proposal, &p.pen, now)
                    .await
                    .expect("step")
            else {
                panic!("a held draft first");
            };
            let st = sign(p, &h).await;
            put(&a.engine, &st).await;
            held.insert(*by, RowId::of_statement(&st).unwrap());
        }
    }
    let at = WindowAt {
        cohort_scope: "community",
        group: Some(("community_id", &group)),
    };
    let mut ids: Vec<RowId> = Vec::new();
    for st in steps {
        let id = match st {
            Step::Ballot(who, choice, names) => {
                let p = &ps[*who];
                let mut d =
                    moderation_ballot(&p.pen, &act(&group, &head, 1700), &proposal.0, choice)
                        .unwrap();
                if let Some(l) = names {
                    d = name_also(&d, &p.pen, &ids[*l]);
                }
                put(&a.engine, &sign(p, &d).await).await
            }
            Step::Land(by, state, cites) => {
                let p = &ps[*by];
                let counted: Vec<[u8; 32]> = cites.iter().map(|i| ids[*i].0).collect();
                let l = sign(
                    p,
                    &window_landing(
                        &p.pen,
                        &at,
                        *state,
                        &proposal.0,
                        &held[by].0,
                        &counted,
                        u64::try_from(now + 172_800_000).unwrap(),
                    )
                    .unwrap(),
                )
                .await;
                put(&a.engine, &l).await
            }
        };
        ids.push(id);
    }
    let later = chrono::Utc::now() + chrono::Duration::days(4);
    let count = members_count(dir.as_ref(), &gid, &proposal)
        .await
        .expect("count");
    let state = report_state(
        dir.as_ref(),
        &gid,
        &proposal,
        None,
        later.timestamp_millis(),
    )
    .await
    .expect("state");
    let d = &ps[3];
    let consent = sign(
        d,
        &view_consent(
            &d.pen,
            &act(&group, &head, u64::try_from(now).unwrap()),
            "reported",
            &item.0,
        )
        .unwrap(),
    )
    .await;
    put(&a.engine, &consent).await;
    let sees = |who: String| {
        let (dir, gid, proposal, item) = (dir.clone(), gid, proposal, item);
        async move {
            item_view(
                dir.as_ref(),
                &gid,
                &proposal,
                &item,
                &who,
                "reported",
                None,
                later.timestamp_millis(),
            )
            .await
            .expect("item_view")
        }
    };
    let reporter_sees = sees(c.pen.iss.clone()).await;
    let consenter_sees = sees(d.pen.iss.clone()).await;
    assert_eq!(reporter_sees.state, state, "item_view reads report_state");
    let tombstone = members_action_tombstone(dir.as_ref(), &gid, &proposal, &a.pen.iss, later)
        .await
        .map(|t| t.tombstoned);
    Read {
        state,
        vote: count.vote,
        contested: count.contested,
        tombstone,
        reporter_sees,
        consenter_sees,
    }
}

/// `d` with its payload's `refs.also.cites` naming `landing`: a row that
/// came after the landing.
fn name_also(d: &Draft, pen: &Pen, landing: &RowId) -> Draft {
    let Value::Map(mut m) = ciris_verify_core::cde::decode(&d.payload).unwrap() else {
        panic!("payload")
    };
    for (k, v) in m.iter_mut() {
        if k.as_text() == Some("refs") {
            let Value::Map(refs) = v else { panic!("refs") };
            refs.push((
                Value::Text("also".into()),
                Value::Map(vec![(
                    Value::Text("cites".into()),
                    Value::Array(vec![ciris_verify_core::edition2::row_ref(&landing.0)]),
                )]),
            ));
            refs.sort_by_key(|(k, _)| ciris_verify_core::cde::encode(k));
        }
    }
    m.sort_by_key(|(k, _)| ciris_verify_core::cde::encode(k));
    let protected = ciris_verify_core::cde::decode(&d.protected).unwrap();
    let text = |v: Option<&Value>| v.and_then(Value::as_text).unwrap().to_owned();
    let claims = protected.get_int(15).unwrap();
    draft_row(
        &pen.kid,
        &pen.iss,
        &text(claims.get_int(2)),
        &text(protected.get_int(-70001)),
        &text(protected.get_int(-70002)),
        &Value::Map(m),
    )
    .unwrap()
}

async fn recount_body(dsn: &str) {
    use Step::{Ballot, Land};
    // (a) against carries: refused, consent-gated, never deleted, no tombstone
    let r = scenario(
        dsn,
        &[
            Ballot(1, "against", None),
            Ballot(2, "against", None),
            Land(1, Landing::Refused, vec![0, 1]),
        ],
    )
    .await;
    assert_eq!(r.state, ReportState::Gated, "(a) the against count carried");
    // CIRISServer#911: gated, the reporter is held back; the member whose own
    // consent names the item is shown it by choice.
    assert_eq!(r.reporter_sees.viewer, Viewer::Held, "(a) no consent");
    assert_eq!(
        r.consenter_sees.viewer,
        Viewer::ShownByChoice,
        "(a) own consent"
    );
    assert!(
        matches!(r.tombstone, Err(AskError::Undecided { .. })),
        "(a) {:?}",
        r.tombstone
    );
    // (b) nothing carried: one voice, and a tie: held back behind the interstitial, and no
    // tombstone (CC 4.5.13: "One counted vote is enough for this, though it is below the
    // floor")
    for (name, steps) in [
        (
            "one voice",
            vec![
                Ballot(1, "against", None),
                Land(1, Landing::Refused, vec![0]),
            ],
        ),
        (
            "a tie",
            vec![
                Ballot(1, "for", None),
                Ballot(2, "against", None),
                Land(1, Landing::Refused, vec![0, 1]),
            ],
        ),
    ] {
        let r = scenario(dsn, &steps).await;
        assert_eq!(r.state, ReportState::Gated, "(b) {name}");
        assert_eq!(r.reporter_sees.viewer, Viewer::Held, "(b) {name}");
        assert_eq!(
            r.consenter_sees.viewer,
            Viewer::ShownByChoice,
            "(b) {name}: their own choice"
        );
        assert!(
            matches!(r.tombstone, Err(AskError::Undecided { .. })),
            "(b) {name}: {:?}",
            r.tombstone
        );
    }
    // (c) a landed keep: kept, no tombstone
    let r = scenario(
        dsn,
        &[
            Ballot(1, "for", None),
            Ballot(2, "for", None),
            Land(1, Landing::Landed, vec![0, 1]),
        ],
    )
    .await;
    assert_eq!(r.state, ReportState::Keep, "(c)");
    assert_eq!(
        r.reporter_sees.viewer,
        Viewer::Shown,
        "(c) kept: plain view"
    );
    assert!(
        matches!(r.tombstone, Err(AskError::Undecided { .. })),
        "(c)"
    );
    // (d1) a ballot that NAMES the landing came after it and changes nothing
    // (CC 3.3.6.4): the landing still stands with its outcome.
    let r = scenario(
        dsn,
        &[
            Ballot(1, "for", None),
            Ballot(2, "for", None),
            Land(1, Landing::Landed, vec![0, 1]),
            Ballot(3, "against", Some(2)),
            Ballot(4, "against", Some(2)),
        ],
    )
    .await;
    assert_eq!(r.vote, Vote::For, "(d1) a later ballot changes nothing");
    assert_eq!(r.state, ReportState::Keep, "(d1)");
    assert!(
        matches!(r.tombstone, Err(AskError::Undecided { .. })),
        "(d1)"
    );
    // (d2) a ballot CONCURRENT with the landing is counted with it: two
    // against (a tie, with the two for) leave the landing not standing.
    let r = scenario(
        dsn,
        &[
            Ballot(1, "for", None),
            Ballot(2, "for", None),
            Land(1, Landing::Landed, vec![0, 1]),
            Ballot(3, "against", None),
            Ballot(4, "against", None),
        ],
    )
    .await;
    assert_ne!(r.vote, Vote::For, "(d2) the landing no longer stands");
    assert_ne!(r.state, ReportState::Keep, "(d2)");
    assert!(
        matches!(r.tombstone, Err(AskError::Undecided { .. })),
        "(d2) a landing that does not stand writes no tombstone: {:?}",
        r.tombstone
    );
    // (e) a second landing that does not stand (the outsider's ballots are no
    // voice) is no voice against the one that does: kept, not contested, no
    // tombstone. (Two concluded landings that state different outcomes cannot
    // be built from persist's rows: a ballot concurrent with a landing is
    // counted with it, so two concurrent landings recount alike; the
    // contested arm is pinned by `contested_never_removes` in the crate.)
    let r = scenario(
        dsn,
        &[
            Ballot(1, "for", None),
            Ballot(2, "for", None),
            Ballot(5, "against", None),
            Ballot(5, "against", None),
            Land(1, Landing::Landed, vec![0, 1]),
            Land(3, Landing::Refused, vec![0, 1, 2, 3]),
        ],
    )
    .await;
    assert_eq!(r.vote, Vote::For, "(e)");
    assert!(!r.contested, "(e)");
    assert_eq!(r.state, ReportState::Keep, "(e)");
    assert!(
        matches!(r.tombstone, Err(AskError::Undecided { .. })),
        "(e)"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_recount_is_over_the_causal_past_and_the_concurrent() {
    recount_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_recount_is_over_the_causal_past_and_the_concurrent() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    recount_body(&dsn).await;
}

// --------------------------------------- an agent key's lone removal (CC 4.5.13)

/// The ordinary `membership:removal` of persist's producer, signed by ONE
/// moderator: it stands on that one voice for a key that holds an AGENT seat,
/// and for no other member (a removal from the roster is a counted change
/// under the room's protocol, CC 4.4.3.6). The standing is the Kernel's seat
/// reading over the rows held (`concluded_room`'s roster). `it_says_it_is_a_persons`: its
/// acceptance names its own record, as producers do since v63.11.0, and what its key says of
/// itself later changes nothing in the seat (CIRISConstitution#335).
async fn agent_removal_body(dsn: &str, it_ended_its_key: bool, says_a_persons: bool) {
    use ciris_persist::ask::produce::{
        accept_invitation, counted_removal, counted_widening, propose_member, Change, Proposal,
    };
    use ciris_persist::ask::seats::{concluded_room, counted_cites, own_first_records};
    let ps = people(dsn, 4).await;
    let (a, b, m) = (&ps[0], &ps[1], &ps[2]);
    // The agent's key record is typed `agent` (its own, signed by itself).
    let g = {
        let p = person(dsn).await;
        let rec = key_record_draft(&p.key, &["agent"], 0, None, None).expect("agent record");
        let record = p.engine.sign_draft(&rec).await.expect("sign");
        (p, record)
    };
    let (agent, agent_record) = (&g.0, &g.1);
    let e = &a.engine;
    e.put_edition2_statement(agent_record, None)
        .await
        .expect("agent record");
    let dir = e.federation_directory();
    let (group, founding) = room_n(&ps[..3], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    // Seat the agent: proposal, its acceptance, the counted widening (two of
    // three voices).
    let prop = propose_member(
        &a.pen,
        &agent.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 2000,
            expires_at_ms: 2000 + 7 * 86_400_000,
            voice: RoomVoice::Public,
        },
    )
    .unwrap();
    let proposal = put(e, &sign(a, &prop).await).await;
    let mut own = own_first_records(dir.as_ref(), &agent.pen.iss)
        .await
        .expect("the agent's own records");
    let its_record = RowId::of_statement(agent_record).unwrap().0;
    assert_eq!(own, [its_record]);
    if !says_a_persons {
        // an acceptance of an earlier release, which named nothing
        own.clear();
    }
    let acc = accept_invitation(
        &agent.pen,
        GroupKind::Community,
        &group,
        &proposal.0,
        None,
        &RoomVoice::Public,
        &own,
        3000,
    )
    .unwrap();
    let acceptance = put(e, &sign(agent, &acc).await).await;
    let change = |member: &str, head: &RowId, at: u64| Change {
        voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        kind: GroupKind::Community,
        group: &group,
        member: member.to_owned().leak(),
        head: Box::leak(Box::new(head.0)),
        further_heads: &[],
        effective_at_ms: at,
        asserted_at_ms: at,
        voice: RoomVoice::Public,
    };
    let cites = counted_cites(dir.as_ref(), &gid, &[founding]).await;
    let cites = cites.expect("what the row names").cites;
    assert!(cites.is_empty(), "it names nothing of whoever has accepted");
    let seats_it = change(&agent.pen.iss, &founding, 4000);
    let wd = counted_widening(&a.pen, &seats_it, &acceptance.0, None, 4000).unwrap();
    let wd_a = sign(a, &wd).await;
    let widening = put(e, &wd_a).await;
    put(e, &sign(b, &further_voice(&wd_a, &b.pen).unwrap()).await).await;
    let cr = concluded_room(dir.as_ref(), &gid).await.expect("room");
    assert!(cr.roster().contains(&agent.pen.iss), "the agent is seated");

    // v63.8.0 (CC 2.6.1.7) -- a revocation of the agent's key by anybody but the
    // key itself revokes nothing. Before, one row of a stranger's left the whole
    // room unread: no grant, no reading of who is in it, no removal.
    let stranger = person(dsn).await;
    put(e, &stranger.record).await;
    let ends = |by: &Person| {
        ciris_persist::ask::produce::revoke_key(
            &by.pen,
            &ciris_persist::ask::produce::KeyRevocation {
                revoked_key: &agent.pen.iss,
                revoked_after_ms: None,
                placement: ciris_persist::ask::produce::GrantPlacement::Federation,
                cites: &[],
                trusted_through: &[],
                asserted_at_ms: 4_500,
            },
        )
        .expect("revocation draft")
    };
    put(e, &sign(&stranger, &ends(&stranger)).await).await;
    let read = concluded_room(e.federation_directory().as_ref(), &gid).await;
    let read = read.expect("a stranger's row leaves the room as it is");
    assert!(read.roster().contains(&agent.pen.iss));
    assert!(read.wrap_to().iter().any(|w| w.key == agent.pen.iss));
    // The agent's own does: the room is read, and has no key of the agent's to
    // give anything to. It can still be taken off the roster, below.
    if it_ended_its_key {
        put(e, &sign(agent, &ends(agent)).await).await;
        let read = concluded_room(e.federation_directory().as_ref(), &gid).await;
        let read = read.expect("the room is read");
        assert!(!read.wrap_to().iter().any(|w| w.key == agent.pen.iss));
    }

    if says_a_persons {
        let word = key_record_draft(&agent.key, &["user"], 4_600, None, None);
        put(e, &sign(agent, &word.expect("a record")).await).await;
        let cr = concluded_room(dir.as_ref(), &gid).await.expect("room");
        assert!(cr.roster().contains(&agent.pen.iss), "it sits there still");
    }

    // One moderator's removal of an ordinary member stands on nothing.
    let rm_member = counted_removal(
        &a.pen,
        &change(&m.pen.iss, &widening, 5000),
        5000,
        &[],
        None,
    )
    .unwrap();
    put(e, &sign(a, &rm_member).await).await;
    let cr = concluded_room(dir.as_ref(), &gid).await.expect("room");
    assert!(
        cr.roster().contains(&m.pen.iss),
        "a lone removal of a member removes nobody"
    );
    // ... and the same row for the agent's key stands on the one voice.
    let rm_agent = counted_removal(
        &a.pen,
        &change(&agent.pen.iss, &widening, 5100),
        5100,
        &[],
        None,
    )
    .unwrap();
    put(e, &sign(a, &rm_agent).await).await;
    let cr = concluded_room(dir.as_ref(), &gid).await.expect("room");
    assert!(
        !cr.roster().contains(&agent.pen.iss),
        "a lone removal of an agent's key stands: {:?}",
        cr.roster()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_lone_removal_stands_only_for_an_agent_seat() {
    agent_removal_body("sqlite::memory:", false, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_agents_seat_stays_one_whatever_its_key_says_later() {
    agent_removal_body("sqlite::memory:", false, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_agent_that_ended_its_key_has_none_in_the_room() {
    agent_removal_body("sqlite::memory:", true, false).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_lone_removal_stands_only_for_an_agent_seat() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    agent_removal_body(&dsn, false, false).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_agents_seat_stays_one_whatever_its_key_says_later() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    agent_removal_body(&dsn, false, true).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_agent_that_ended_its_key_has_none_in_the_room() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    agent_removal_body(&dsn, true, false).await;
}

// ------------------------------------------------- rows that cannot count

/// NOTE (private branch only): the window-step rows below are found again by
/// the room gather on this branch alone; the gather of the merged tree leaves
/// them out. The test is not weakened.
///
/// A key that is no member of the room writes a ballot and a flag that name a
/// row this node does not hold. Each row is held and PROVEN (its key record
/// is held first), and neither stops a read: the vote and the flags answer as
/// they did without them.
async fn stranger_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let (a, s) = (&ps[0], &ps[3]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (group, head) = room_n(&ps[..3], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let unheld = RowId([0x72; 32]);
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        &ps[2],
        &content_row(&ps[2].pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(e, &msg).await;
    let flag_of = |p: &Person, h: &RowId, at: u64| {
        content_class_flag(
            &p.pen,
            &act(&group, h, at),
            &Flag {
                after: &[],
                item: &item.0,
                author: &ps[2].pen.iss,
                class: "reported",
            },
        )
        .unwrap()
    };
    let proposal = put(e, &sign(&ps[2], &flag_of(&ps[2], &head, 1600)).await).await;
    let own = sign(
        a,
        &moderation_ballot(&a.pen, &act(&group, &head, 1700), &proposal.0, "for").unwrap(),
    )
    .await;
    let own_id = put(e, &own).await;
    let flags_before = content_class_flags(dir.as_ref(), &gid, &item)
        .await
        .expect("flags");
    assert_eq!(
        members_vote(dir.as_ref(), &gid, &proposal).await.unwrap(),
        Vote::For
    );
    // The stranger's rows: proven, held, and each names a head not held.
    let ballot = sign(
        s,
        &moderation_ballot(
            &s.pen,
            &act_or_gap(&group, &unheld, &head, 1800),
            &proposal.0,
            "against",
        )
        .unwrap(),
    )
    .await;
    let flag = sign(s, &flag_of(s, &unheld, 1900)).await;
    let flag_id = put(e, &flag).await;
    let ballot_id = put(e, &ballot).await;
    // A stranger's proven window step over the proposal changes nothing.
    let at = WindowAt {
        cohort_scope: "community",
        group: Some(("community_id", &group)),
    };
    let held = sign(
        s,
        &window_held(&s.pen, &at, &proposal.0, 1850).expect("held"),
    )
    .await;
    put(e, &held).await;
    // ... and so does a stranger's window step over a BALLOT.
    let over_ballot = sign(s, &window_held(&s.pen, &at, &own_id.0, 1860).expect("held")).await;
    put(e, &over_ballot).await;
    for st in [&ballot, &flag, &held, &over_ballot] {
        assert_eq!(
            voice_reading(dir.as_ref(), st).await.expect("reading"),
            VoiceReading::Proven,
            "the stranger's row is proven before the read"
        );
    }
    assert_eq!(
        members_vote(dir.as_ref(), &gid, &proposal)
            .await
            .expect("a stranger's ballot is not waited on"),
        Vote::For
    );
    let after = content_class_flags(dir.as_ref(), &gid, &item)
        .await
        .expect("a stranger's flag is not waited on");
    assert_eq!(after.flags, flags_before.flags);
    let mut listed = after.waiting.clone();
    listed.sort();
    let mut left_out = vec![flag_id, ballot_id];
    left_out.sort();
    assert_eq!(
        listed, left_out,
        "the flag and the ballot are listed, left out"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_row_of_a_key_without_standing_does_not_stop_the_moderation_reads() {
    stranger_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_row_of_a_key_without_standing_does_not_stop_the_moderation_reads() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    stranger_body(&dsn).await;
}

/// NOTE (private branch only): the objection is found again by the room
/// gather on this branch alone; the gather of the merged tree leaves it out.
/// The test is not weakened.
///
/// A key that is no member of the room objects to an act, naming a head not
/// held: its row is proven, and the act's standing is as it was.
async fn act_stranger_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let (a, s) = (&ps[0], &ps[3]);
    let dir = a.engine.federation_directory();
    let (group, head) = room_n(&ps[..3], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let w = sign(
        a,
        &quarantine_withhold(&a.pen, &act(&group, &head, 2000), &ps[2].pen.iss).unwrap(),
    )
    .await;
    let w_id = put(&a.engine, &w).await;
    let now = now_ms();
    let before = act_standing(dir.as_ref(), &gid, &w_id, now)
        .await
        .expect("standing");
    let at = u64::try_from(now).unwrap();
    let st = sign(
        s,
        &objection_raised(
            &s.pen,
            &act_or_gap(&group, &RowId([0x73; 32]), &head, at),
            &w_id.0,
            None,
        )
        .unwrap(),
    )
    .await;
    put(&a.engine, &st).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &st).await.expect("reading"),
        VoiceReading::Proven,
        "the stranger's row is proven before the read"
    );
    let after = act_standing(dir.as_ref(), &gid, &w_id, now)
        .await
        .expect("a stranger's objection is not waited on");
    assert_eq!(after.standing, before.standing);
    assert_eq!(after.objections.len(), before.objections.len());
    assert_eq!(after.missing.needed, before.missing.needed);
}

/// A member removed by a counted removal writes a ballot naming a head not
/// held; the proposal names the head after the removal. The row is proven,
/// and the vote is as it was.
async fn former_member_body(dsn: &str) {
    let ps = people(dsn, 3).await;
    let (a, b, c) = (&ps[0], &ps[1], &ps[2]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (group, head) = room_n(&ps, &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let change = Change {
        voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        kind: GroupKind::Community,
        group: &group,
        member: &b.pen.iss,
        head: &head.0,
        further_heads: &[],
        effective_at_ms: 1200,
        asserted_at_ms: 1200,
        voice: RoomVoice::Public,
    };
    let rm = sign(
        a,
        &counted_removal(&a.pen, &change, 1200, &[], None).unwrap(),
    )
    .await;
    let rm_c = sign(c, &further_voice(&rm, &c.pen).unwrap()).await;
    let after_rm = put(e, &rm).await;
    put(e, &rm_c).await;
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &group,
        head: &after_rm.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 1500,
    };
    let msg = sign(
        c,
        &content_row(&c.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(e, &msg).await;
    let flag = sign(
        c,
        &content_class_flag(
            &c.pen,
            &act(&group, &after_rm, 1600),
            &Flag {
                after: &[],
                item: &item.0,
                author: &c.pen.iss,
                class: "reported",
            },
        )
        .unwrap(),
    )
    .await;
    let proposal = put(e, &flag).await;
    let own = sign(
        a,
        &moderation_ballot(&a.pen, &act(&group, &after_rm, 1700), &proposal.0, "for").unwrap(),
    )
    .await;
    put(e, &own).await;
    let before = members_vote(dir.as_ref(), &gid, &proposal)
        .await
        .expect("vote");
    let theirs = sign(
        b,
        &moderation_ballot(
            &b.pen,
            &act_or_gap(&group, &RowId([0x74; 32]), &head, 1800),
            &proposal.0,
            "against",
        )
        .unwrap(),
    )
    .await;
    put(e, &theirs).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &theirs).await.expect("reading"),
        VoiceReading::Proven,
        "the former member's row is proven before the read"
    );
    assert_eq!(
        members_vote(dir.as_ref(), &gid, &proposal)
            .await
            .expect("a former member's ballot is not waited on"),
        before
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_objection_of_a_key_without_standing_does_not_stop_the_standing() {
    act_stranger_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_former_members_ballot_does_not_stop_the_vote() {
    former_member_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_objection_of_a_key_without_standing_does_not_stop_the_standing() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    act_stranger_body(&dsn).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_former_members_ballot_does_not_stop_the_vote() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    former_member_body(&dsn).await;
}

/// A consent of a key that is not the viewer is no part of the viewer's read;
/// the viewer's own is honoured.
async fn consent_signer_body(dsn: &str) {
    let ps = people(dsn, 5).await;
    let (a, b, d, s) = (&ps[0], &ps[1], &ps[3], &ps[4]);
    let dir = a.engine.federation_directory();
    let (group, head) = room_n(&ps[..4], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        d,
        &content_row(&d.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(&a.engine, &msg).await;
    let w = sign(
        a,
        &quarantine_withhold(&a.pen, &act(&group, &head, 2000), &d.pen.iss).unwrap(),
    )
    .await;
    let w_id = put(&a.engine, &w).await;
    let now = now_ms();
    object_to(&ps[1], a, &group, &head, &w_id, now).await;
    object_to(&ps[2], a, &group, &head, &w_id, now).await;
    assert_eq!(
        view(&dir, &gid, &w_id, &item, b, now).await,
        Some(Viewer::Held)
    );
    let at = u64::try_from(now).unwrap();
    let theirs = sign(
        s,
        &view_consent(
            &s.pen,
            &act(&group, &RowId([0x75; 32]), at),
            "reported",
            &item.0,
        )
        .unwrap(),
    )
    .await;
    put(&a.engine, &theirs).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &theirs).await.expect("reading"),
        VoiceReading::Proven,
        "the stranger's consent is proven before the read"
    );
    assert_eq!(
        view(&dir, &gid, &w_id, &item, b, now).await,
        Some(Viewer::Held),
        "another key's incomplete consent is not waited on"
    );
    let own = sign(
        b,
        &view_consent(
            &b.pen,
            &act(&group, &RowId([0x76; 32]), at),
            "reported",
            &item.0,
        )
        .unwrap(),
    )
    .await;
    put(&a.engine, &own).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &own).await.expect("reading"),
        VoiceReading::Proven,
        "the viewer's consent is proven before the read"
    );
    let r = lifted_item_view(
        dir.as_ref(),
        &gid,
        &w_id,
        &item,
        &b.pen.iss,
        "reported",
        now,
    )
    .await;
    // A consent row names no head and no voice: it is complete as soon as it
    // is held, so the viewer's own consent is honoured, not waited for.
    assert!(
        matches!(r, Ok(Some(Viewer::ShownByChoice))),
        "the viewer's own consent is honoured: {r:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_only_the_viewers_own_consent_counts_for_the_view() {
    consent_signer_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_only_the_viewers_own_consent_counts_for_the_view() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    consent_signer_body(&dsn).await;
}

/// A member's incomplete ballot from a SECOND DEVICE of the member is waited
/// for (the seat is the person's; a key of the person speaks for it); a
/// stranger's is not.
async fn second_device_body(dsn: &str) {
    use ciris_persist::ask::produce::{
        key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind,
    };
    let ps = people(dsn, 4).await;
    let (a, b, c, s) = (&ps[0], &ps[1], &ps[2], &ps[3]);
    let d = person(dsn).await;
    let e = &a.engine;
    let dir = e.federation_directory();
    let (group, head) = room_n(&ps[..3], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let unheld = RowId([0x79; 32]);
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        c,
        &content_row(&c.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(e, &msg).await;
    let flag = content_class_flag(
        &c.pen,
        &act(&group, &head, 1600),
        &Flag {
            after: &[],
            item: &item.0,
            author: &c.pen.iss,
            class: "reported",
        },
    )
    .unwrap();
    let proposal = put(e, &sign(c, &flag).await).await;
    // D is a second device of B: its record is issued by B, and B adds it.
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&b.pen.iss),
    })
    .unwrap();
    put(e, &sign(&d, &rec).await).await;
    let b_head = RowId::of_statement(&b.record).unwrap();
    let add = occurrence(
        &b.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &b.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &b_head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .unwrap();
    let add = sign(b, &add).await;
    let voice = sign(&d, &further_voice(&add, &d.pen).unwrap()).await;
    put(e, &add).await;
    put(e, &voice).await;
    let ballot_on = |p: &Person, at: u64| {
        moderation_ballot(
            &p.pen,
            &act_or_gap(&group, &unheld, &head, at),
            &proposal.0,
            "for",
        )
        .unwrap()
    };
    // A stranger's incomplete ballot is not waited for ...
    let by_s = sign(s, &ballot_on(s, 1700)).await;
    put(e, &by_s).await;
    members_vote(dir.as_ref(), &gid, &proposal)
        .await
        .expect("a stranger's ballot is not waited on");
    // ... the member's second device's is.
    let by_d = sign(&d, &ballot_on(&d, 1710)).await;
    put(e, &by_d).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &by_d).await.expect("reading"),
        VoiceReading::Proven,
        "the device's ballot is proven before the read"
    );
    let r = members_vote(dir.as_ref(), &gid, &proposal).await;
    assert!(
        matches!(r, Err(AskError::Waiting { .. })),
        "a member's second device's incomplete ballot waits: {r:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_members_second_device_incomplete_ballot_waits() {
    second_device_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_members_second_device_incomplete_ballot_waits() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    second_device_body(&dsn).await;
}

/// The honest side of the vote: a member's incomplete ballot is waited for,
/// a stranger's is not; and the answers to a flag keep the same rule.
async fn counts_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let (a, b, c, s) = (&ps[0], &ps[1], &ps[2], &ps[3]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (group, head) = room_n(&ps[..3], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let unheld = RowId([0x78; 32]);
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        c,
        &content_row(&c.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(e, &msg).await;
    let flag_by = |p: &Person, at: u64| {
        content_class_flag(
            &p.pen,
            &act(&group, &head, at),
            &Flag {
                after: &[],
                item: &item.0,
                author: &c.pen.iss,
                class: "reported",
            },
        )
        .unwrap()
    };
    let proposal = put(e, &sign(c, &flag_by(c, 1600)).await).await;
    let ballot_on = |p: &Person, h: &RowId, on: &RowId, at: u64| {
        moderation_ballot(&p.pen, &act_or_gap(&group, h, &head, at), &on.0, "for").unwrap()
    };
    let before = members_vote(dir.as_ref(), &gid, &proposal)
        .await
        .expect("vote");
    // A stranger's incomplete ballot is not waited for ...
    let by_s = sign(s, &ballot_on(s, &unheld, &proposal, 1700)).await;
    put(e, &by_s).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &by_s).await.expect("reading"),
        VoiceReading::Proven
    );
    assert_eq!(
        members_vote(dir.as_ref(), &gid, &proposal)
            .await
            .expect("a stranger's ballot is not waited on"),
        before
    );
    // The answers to a flag: a stranger's incomplete ballot on the moderator's
    // flag is left out; a member's waits.
    let flag2 = put(e, &sign(a, &flag_by(a, 1800)).await).await;
    let none = content_class_flags(dir.as_ref(), &gid, &item).await;
    assert!(none.is_ok(), "{none:?}");
    let on_flag = sign(s, &ballot_on(s, &unheld, &flag2, 1810)).await;
    put(e, &on_flag).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &on_flag)
            .await
            .expect("reading"),
        VoiceReading::Proven
    );
    let got = content_class_flags(dir.as_ref(), &gid, &item)
        .await
        .expect("a stranger's answer is not waited on");
    let f = got.flags.iter().find(|f| f.flag == flag2).expect("flag");
    assert!(f.ballots.is_empty(), "{f:?}");
    let by_b2 = sign(b, &ballot_on(b, &unheld, &flag2, 1820)).await;
    put(e, &by_b2).await;
    let r = content_class_flags(dir.as_ref(), &gid, &item).await;
    assert!(
        matches!(r, Err(AskError::Waiting { .. })),
        "a member's incomplete answer waits: {r:?}"
    );

    // ... a member's is.
    let by_b = sign(b, &ballot_on(b, &unheld, &proposal, 1710)).await;
    put(e, &by_b).await;
    let r = members_vote(dir.as_ref(), &gid, &proposal).await;
    assert!(
        matches!(r, Err(AskError::Waiting { .. })),
        "a member's incomplete ballot waits: {r:?}"
    );
}

/// A report whose only ballot is by a member who is removed afterwards, or leaves
/// the room, still has a ballot: no tombstone is written, and the item stays.
async fn tombstone_ballot_body(dsn: &str) {
    a_vote_of_one_who_left(dsn, false).await;
    a_vote_of_one_who_left(dsn, true).await;
}

async fn a_vote_of_one_who_left(dsn: &str, resigns: bool) {
    let ps = people(dsn, 3).await;
    let (a, b, c) = (&ps[0], &ps[1], &ps[2]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (group, head) = room_n(&ps, &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        c,
        &content_row(&c.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(e, &msg).await;
    let flag = sign(
        c,
        &content_class_flag(
            &c.pen,
            &act(&group, &head, 1600),
            &Flag {
                after: &[],
                item: &item.0,
                author: &c.pen.iss,
                class: "reported",
            },
        )
        .unwrap(),
    )
    .await;
    let proposal = put(e, &flag).await;
    let later = chrono::Utc::now() + chrono::Duration::days(3);
    let vote = sign(
        b,
        &moderation_ballot(&b.pen, &act(&group, &head, 1700), &proposal.0, "against").unwrap(),
    )
    .await;
    put(e, &vote).await;
    // b is removed afterwards, or resigns; the row names the head, and b's ballot is
    // not in its past, so the Kernel reads it as late.
    if resigns {
        let refs = ciris_persist::ask::produce::ResignRefs::PublicRoom {
            head: &head.0,
            voice: None,
            cites: &[],
            trusted_through: &[],
        };
        let bye = ciris_persist::ask::produce::resign(
            &b.pen,
            GroupKind::Community,
            &group,
            &refs,
            None,
            1800,
        );
        put(e, &sign(b, &bye.unwrap()).await).await;
    } else {
        let change = Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            member: &b.pen.iss,
            head: &head.0,
            further_heads: &[],
            effective_at_ms: 1800,
            asserted_at_ms: 1800,
            voice: RoomVoice::Public,
        };
        let rm = sign(
            a,
            &counted_removal(&a.pen, &change, 1800, &[], None).unwrap(),
        )
        .await;
        put(e, &rm).await;
        put(e, &sign(c, &further_voice(&rm, &c.pen).unwrap()).await).await;
    }
    let room = ciris_persist::ask::seats::concluded_room(dir.as_ref(), &gid).await;
    assert!(
        !room.expect("the room").roster().contains(&b.pen.iss),
        "b is out"
    );
    let r = members_action_tombstone(dir.as_ref(), &gid, &proposal, &a.pen.iss, later).await;
    assert!(
        matches!(r, Err(AskError::Undecided { .. })),
        "a ballot of a key seated at the head holds the removal back: {r:?}"
    );
}

/// A member removed after the proposal opened writes an incomplete ballot:
/// it is left out, and a member's own still waits. A moderator's incomplete
/// flag waits and a stranger's does not.
async fn removed_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let (a, b, c, s) = (&ps[0], &ps[1], &ps[2], &ps[3]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (group, head) = room_n(&ps[..3], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let unheld = RowId([0x79; 32]);
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        c,
        &content_row(&c.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(e, &msg).await;
    let flag_on = |p: &Person, on: &RowId, at: u64| {
        content_class_flag(
            &p.pen,
            &act(&group, &head, at),
            &Flag {
                after: &[],
                item: &on.0,
                author: &c.pen.iss,
                class: "reported",
            },
        )
        .unwrap()
    };
    let proposal = put(e, &sign(c, &flag_on(c, &item, 1600)).await).await;
    let ballot = |p: &Person, h: &RowId, at: u64| {
        moderation_ballot(
            &p.pen,
            &act_or_gap(&group, h, &head, at),
            &proposal.0,
            "for",
        )
        .unwrap()
    };
    put(e, &sign(a, &ballot(a, &head, 1700)).await).await;
    let before = members_vote(dir.as_ref(), &gid, &proposal)
        .await
        .expect("vote");
    // b is removed after the proposal opened.
    let change = Change {
        voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        kind: GroupKind::Community,
        group: &group,
        member: &b.pen.iss,
        head: &head.0,
        further_heads: &[],
        effective_at_ms: 1800,
        asserted_at_ms: 1800,
        voice: RoomVoice::Public,
    };
    let rm = sign(
        a,
        &counted_removal(&a.pen, &change, 1800, &[], None).unwrap(),
    )
    .await;
    put(e, &rm).await;
    put(e, &sign(c, &further_voice(&rm, &c.pen).unwrap()).await).await;
    let theirs = sign(b, &ballot(b, &unheld, 1900)).await;
    put(e, &theirs).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &theirs).await.expect("reading"),
        VoiceReading::Proven,
        "the removed member's row is proven before the read"
    );
    assert_eq!(
        members_vote(dir.as_ref(), &gid, &proposal)
            .await
            .expect("a removed member's incomplete ballot is not waited on"),
        before
    );
    let own = sign(c, &ballot(c, &unheld, 1950)).await;
    put(e, &own).await;
    let r = members_vote(dir.as_ref(), &gid, &proposal).await;
    assert!(
        matches!(r, Err(AskError::Waiting { .. })),
        "a member's incomplete ballot waits: {r:?}"
    );

    // G1: an incomplete flag by the moderator waits; a stranger's does not.
    let ghost = RowId([0x7a; 32]);
    let by_s = sign(s, &flag_on(s, &ghost, 2000)).await;
    put(e, &by_s).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &by_s).await.expect("reading"),
        VoiceReading::Proven
    );
    let got = content_class_flags(dir.as_ref(), &gid, &ghost)
        .await
        .expect("a stranger's flag is not waited on");
    assert!(got.flags.is_empty(), "{got:?}");
    assert_eq!(got.waiting, vec![RowId::of_statement(&by_s).unwrap()]);
    // ... nor is one naming a head that is not held.
    let blind = sign(
        s,
        &content_class_flag(
            &s.pen,
            &act(&group, &RowId([0x7b; 32]), 2050),
            &Flag {
                after: &[],
                item: &ghost.0,
                author: &c.pen.iss,
                class: "reported",
            },
        )
        .unwrap(),
    )
    .await;
    put(e, &blind).await;
    content_class_flags(dir.as_ref(), &gid, &ghost)
        .await
        .expect("a flag naming a head not held is not waited on");
    let by_a = sign(a, &flag_on(a, &ghost, 2100)).await;
    put(e, &by_a).await;
    let r = content_class_flags(dir.as_ref(), &gid, &ghost).await;
    assert!(
        matches!(r, Err(AskError::Waiting { .. })),
        "the moderator's incomplete flag waits: {r:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_row_that_counts_is_waited_for_and_one_that_does_not_is_not() {
    counts_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_member_who_left_still_holds_a_report_back() {
    tombstone_ballot_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_removed_members_row_is_left_out_and_a_moderators_flag_waits() {
    removed_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_row_that_counts_is_waited_for_and_one_that_does_not_is_not() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    counts_body(&dsn).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_member_who_left_still_holds_a_report_back() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    tombstone_ballot_body(&dsn).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_removed_members_row_is_left_out_and_a_moderators_flag_waits() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    removed_body(&dsn).await;
}

/// A ballot on an undefended report by a key that does not count does not
/// hold the removal back; a member's does.
async fn ballot_counts_body(dsn: &str) {
    let ps = people(dsn, 3).await;
    let (a, b, s) = (&ps[0], &ps[1], &ps[2]);
    let (group, head) = room(a, b).await;
    let dir = a.engine.federation_directory();
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
        &content_row(&b.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft,
    )
    .await;
    let item = put(&a.engine, &msg).await;
    let gid = group_id32(&group).expect("group id");
    let later = chrono::Utc::now() + chrono::Duration::days(3);
    for (voter, at, removed) in [(s, 1600u64, true), (b, 1650, false)] {
        let flag = sign(
            b,
            &content_class_flag(
                &b.pen,
                &act(&group, &head, at),
                &Flag {
                    after: &[],
                    item: &item.0,
                    author: &b.pen.iss,
                    class: "reported",
                },
            )
            .unwrap(),
        )
        .await;
        let proposal = put(&a.engine, &flag).await;
        let v = sign(
            voter,
            &moderation_ballot(
                &voter.pen,
                &act(&group, &head, at + 10),
                &proposal.0,
                "against",
            )
            .unwrap(),
        )
        .await;
        put(&a.engine, &v).await;
        assert_eq!(
            voice_reading(dir.as_ref(), &v).await.expect("reading"),
            VoiceReading::Proven
        );
        let r = members_action_tombstone(dir.as_ref(), &gid, &proposal, &a.pen.iss, later).await;
        assert_eq!(r.is_ok(), removed, "{r:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_only_a_ballot_that_counts_holds_the_removal_back() {
    ballot_counts_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_only_a_ballot_that_counts_holds_the_removal_back() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    ballot_counts_body(&dsn).await;
}

/// A member's own incomplete objection to an act is waited for.
async fn act_member_waits_body(dsn: &str) {
    let ps = people(dsn, 3).await;
    let a = &ps[0];
    let dir = a.engine.federation_directory();
    let (group, head) = room_n(&ps, &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let w = sign(
        a,
        &quarantine_withhold(&a.pen, &act(&group, &head, 2000), &ps[2].pen.iss).unwrap(),
    )
    .await;
    let w_id = put(&a.engine, &w).await;
    let now = now_ms();
    let st = sign(
        &ps[1],
        &objection_raised(
            &ps[1].pen,
            &act_or_gap(
                &group,
                &RowId([0x7c; 32]),
                &head,
                u64::try_from(now).unwrap(),
            ),
            &w_id.0,
            None,
        )
        .unwrap(),
    )
    .await;
    put(&a.engine, &st).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &st).await.expect("reading"),
        VoiceReading::Proven
    );
    let r = act_standing(dir.as_ref(), &gid, &w_id, now).await;
    assert!(
        matches!(r, Err(AskError::Waiting { .. })),
        "a member's incomplete objection waits: {r:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_members_incomplete_objection_waits() {
    act_member_waits_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_members_incomplete_objection_waits() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    act_member_waits_body(&dsn).await;
}

// ------------------------------- a device votes by its key, as its person

/// A vote on a roster change is one answer per KEY. A device signing as its
/// person votes, though the person proposed or another device of the person
/// already answered; the proposing key and a key that already answered are
/// refused, and a statement that only claims the person blocks nobody.
async fn device_votes_go_by_key_body(dsn: &str) {
    use ciris_persist::ask::moderation::roster_vote;
    let w = roster_world(dsn).await;
    let dir = w.a.engine.federation_directory();
    let at = u64::try_from(now_ms()).unwrap() + 1_000;
    let as_person = |dev: &Person| Pen {
        kid: dev.pen.kid,
        iss: w.a.pen.iss.clone(),
    };
    let draft = |pen: Pen| {
        let dir = dir.clone();
        let (fed, prop, proposer) = (w.a.pen.iss.clone(), w.prop, w.a.pen.iss.clone());
        async move {
            roster_vote(
                dir.as_ref(),
                &pen,
                VoteState::Assent,
                &fed,
                &prop.0,
                &proposer,
                None,
                at,
            )
            .await
        }
    };
    // A stranger that only claims the person answers nobody's behalf.
    let stranger = person(dsn).await;
    let claim = draft(as_person(&stranger)).await.expect("drafts");
    put(&w.a.engine, &sign(&stranger, &claim).await).await;
    // The first device votes as the person, though the person proposed.
    let d1 = draft(as_person(&w.b))
        .await
        .expect("a device votes as its person");
    put(&w.a.engine, &sign(&w.b, &d1).await).await;
    // The same key answering again is refused.
    assert!(draft(as_person(&w.b)).await.is_err(), "one answer per key");
    // Another device of the person answers.
    draft(as_person(&w.d2))
        .await
        .expect("another device of the person answers");
    // The proposing key is refused.
    assert!(
        draft(as_person(&w.a)).await.is_err(),
        "the proposing key does not vote"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_device_votes_by_its_key() {
    device_votes_go_by_key_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_device_votes_by_its_key() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    device_votes_go_by_key_body(&dsn).await;
}

// ------------------------- who can make a read wait: rows that could count

/// A gap behind the item a flag is about is no gap of the flag (CC 2.7.3),
/// whoever wrote the item, a member or a stranger, and whatever it names: its
/// author's previous message or the message it answers. Printed: the flags
/// read.
async fn gap_behind_stranger_body(dsn: &str) {
    let ps = people(dsn, 5).await;
    let (a, c, s) = (&ps[0], &ps[2], &ps[3]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (group, head) = room_n(&ps[..3], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let missing = RowId([0x7e; 32]);
    async fn message_by(
        p: &Person,
        group: &str,
        head: &RowId,
        prev: Option<&RowId>,
        answers: Option<&RowId>,
    ) -> Vec<u8> {
        let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group,
            head: &head.0,
            prev: prev.map(|p| &p.0),
            further_prev: &[],
            answers: answers.map(|a| &a.0),
            voice: RoomVoice::Public,
            asserted_at_ms: 1500,
        };
        sign(
            p,
            &content_row(&p.pen, "chat:message:v1", &body, &facts)
                .unwrap()
                .draft,
        )
        .await
    }
    let flag_of = |item: &RowId, by: &Person, author: &Person, at: u64| {
        content_class_flag(
            &by.pen,
            &act(&group, &head, at),
            &Flag {
                after: &[],
                item: &item.0,
                author: &author.pen.iss,
                class: "reported",
            },
        )
        .unwrap()
    };
    // The stranger's message names a missing id; a member flags it.
    let theirs = message_by(s, &group, &head, None, Some(&missing)).await;
    let item = put(e, &theirs).await;
    let flag = put(e, &sign(a, &flag_of(&item, a, s, 1600)).await).await;
    let r = content_class_flags(dir.as_ref(), &gid, &item).await;
    eprintln!("FLAGS over a stranger's message with a gap: {r:?}");
    let got = r.expect("a gap behind a stranger's row is no gap of the read");
    assert!(got.flags.iter().any(|f| f.flag == flag), "{got:?}");
    // A member's message, whose predecessor or whose answered message is not
    // held: read at once. The message itself is waited for.
    for (prev, answers) in [(Some(&missing), None), (None, Some(&missing))] {
        let next = message_by(c, &group, &head, prev, answers).await;
        let item_n = put(e, &next).await;
        let flag = put(e, &sign(a, &flag_of(&item_n, a, c, 1800)).await).await;
        let got = content_class_flags(dir.as_ref(), &gid, &item_n)
            .await
            .expect("nothing behind the item is waited for");
        assert!(got.flags.iter().any(|f| f.flag == flag), "{got:?}");
    }
}

/// A stranger's window step over an open membership proposal bears on
/// nothing: the moderation reads of the room go on, and a member's step over
/// it is a row the read still has.
async fn stranger_step_over_proposal_body(dsn: &str) {
    use ciris_persist::ask::produce::{propose_member, Proposal};
    let ps = people(dsn, 5).await;
    let (a, s, invitee) = (&ps[0], &ps[3], &ps[4]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (group, head) = room_n(&ps[..3], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let prop = propose_member(
        &a.pen,
        &invitee.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            role: None,
            asserted_at_ms: 2000,
            expires_at_ms: 2000 + 7 * 86_400_000,
            voice: RoomVoice::Public,
        },
    )
    .unwrap();
    let proposal = put(e, &sign(a, &prop).await).await;
    let before = content_class_flags(dir.as_ref(), &gid, &proposal).await;
    let at = WindowAt {
        cohort_scope: "community",
        group: Some(("community_id", &group)),
    };
    let held = sign(
        s,
        &window_held(&s.pen, &at, &proposal.0, 2100).expect("held"),
    )
    .await;
    put(e, &held).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &held).await.expect("reading"),
        VoiceReading::Proven,
        "the stranger's step is proven"
    );
    let after = content_class_flags(dir.as_ref(), &gid, &proposal).await;
    assert_eq!(
        format!("{before:?}"),
        format!("{after:?}"),
        "the stranger's step changes no read of the room"
    );
    assert!(
        !matches!(after, Err(AskError::UndecidedAt { .. })),
        "{after:?}"
    );
}

/// A stranger's objection with a COMPLETE past is read and listed, and counted
/// for nothing: the standing, and who is still to be heard, are as they were.
async fn complete_stranger_objection_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let (a, s) = (&ps[0], &ps[3]);
    let dir = a.engine.federation_directory();
    let (group, head) = room_n(&ps[..3], &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let w = sign(
        a,
        &quarantine_withhold(&a.pen, &act(&group, &head, 2000), &ps[2].pen.iss).unwrap(),
    )
    .await;
    let w_id = put(&a.engine, &w).await;
    let now = now_ms();
    let before = act_standing(dir.as_ref(), &gid, &w_id, now)
        .await
        .expect("standing");
    let st = sign(
        s,
        &objection_raised(
            &s.pen,
            &act(&group, &head, u64::try_from(now).unwrap()),
            &w_id.0,
            None,
        )
        .unwrap(),
    )
    .await;
    put(&a.engine, &st).await;
    let after = act_standing(dir.as_ref(), &gid, &w_id, now)
        .await
        .expect("a stranger's complete objection is read");
    assert_eq!(after.standing, before.standing);
    // `objections` lists every held objection, counted or not: this one is
    // listed as its signer's, who is no member.
    assert_eq!(after.objections.len(), 1, "{after:?}");
    assert_eq!(after.objections[0].signer, s.pen.iss, "{after:?}");
    assert!(
        !after.members.contains(&after.objections[0].member),
        "{after:?}"
    );
    assert_eq!(after.missing.needed, before.missing.needed);
    assert_eq!(after.missing.unheard, before.missing.unheard);
}

on_both!(
    sqlite_a_gap_behind_a_strangers_row_is_no_gap_of_the_read,
    postgres_a_gap_behind_a_strangers_row_is_no_gap_of_the_read,
    gap_behind_stranger_body
);
on_both!(
    sqlite_a_strangers_step_over_a_proposal_stops_no_read,
    postgres_a_strangers_step_over_a_proposal_stops_no_read,
    stranger_step_over_proposal_body
);
on_both!(
    sqlite_a_strangers_complete_objection_counts_for_nothing,
    postgres_a_strangers_complete_objection_counts_for_nothing,
    complete_stranger_objection_body
);

/// What `who` is shown of `item` on a page of the room.
async fn page(a: &Person, gid: &[u8; 32], item: &RowId, who: &Person, now: i64) -> PageItem {
    let dir = a.engine.federation_directory();
    let got = items_view(dir.as_ref(), gid, &[*item], &who.pen.iss, now)
        .await
        .expect("the page");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, *item);
    got[0].1.clone()
}

/// v63.4.0 (CC 4.5.13, "A moderator's withhold"): person 0 holds `moderate`.
/// Their flag hides an item from everyone, a member's does not, and their own
/// withdrawal of it brings the item back. Flagged again and lifted by the
/// members, the item stays behind the interstitial, and a reader's own
/// consent opens it for that reader alone.
async fn withhold_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let a = &ps[0];
    let (b, c, d) = (&ps[1], &ps[2], &ps[3]);
    let (group, head) = room_n(&ps, &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let post = |at: u64| {
        let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(at))]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        };
        content_row(&d.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft
    };
    let item = put(&a.engine, &sign(d, &post(1500)).await).await;
    let other = put(&a.engine, &sign(d, &post(1501)).await).await;
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let flag = |by: &Person, class: &'static str, at: u64| {
        content_class_flag(
            &by.pen,
            &act(&group, &head, at),
            &Flag {
                after: &[],
                item: &item.0,
                author: &d.pen.iss,
                class,
            },
        )
        .unwrap()
    };
    assert_eq!(page(a, &gid, &item, b, now).await, PageItem::Shown);
    // A member with no duty: nothing is hidden.
    put(&a.engine, &sign(c, &flag(c, "infohazard", at)).await).await;
    assert_eq!(page(a, &gid, &item, b, now).await, PageItem::Shown);
    // The moderator's flag: hidden, naming the flag; the other item is not.
    let f1 = sign(a, &flag(a, "infohazard", at + 1)).await;
    let f1_id = put(&a.engine, &f1).await;
    match page(a, &gid, &item, b, now).await {
        PageItem::Held { flags, classes } => {
            assert_eq!(flags.len(), 1);
            assert_eq!(flags[0].id, f1_id);
            assert_eq!(flags[0].signer, a.pen.iss);
            assert_eq!(flags[0].class, "infohazard");
            assert_eq!(classes, ["infohazard"]);
        }
        got => panic!("hidden: {got:?}"),
    }
    assert_eq!(page(a, &gid, &other, b, now).await, PageItem::Shown);
    // The moderator takes it back: shown again.
    let back = content_withdraw(
        &a.pen,
        &Retraction {
            target_statement: &f1,
            head: &head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: at + 2,
        },
    )
    .unwrap();
    put(&a.engine, &sign(a, &back).await).await;
    assert_eq!(page(a, &gid, &item, b, now).await, PageItem::Shown);
    // Flagged again; two of the three others object: lifted, never plain.
    let f2 = put(&a.engine, &sign(a, &flag(a, "infohazard", at + 3)).await).await;
    object_to(b, a, &group, &head, &f2, now).await;
    assert!(
        matches!(page(a, &gid, &item, b, now).await, PageItem::Held { flags, .. } if flags.len() == 1),
        "one objection is below the count"
    );
    object_to(c, a, &group, &head, &f2, now).await;
    let gated = PageItem::Held {
        flags: vec![],
        classes: vec!["infohazard".into()],
    };
    assert_eq!(page(a, &gid, &item, b, now).await, gated, "lifted: gated");
    let consent = view_consent(&b.pen, &act(&group, &head, at), "infohazard", &item.0).unwrap();
    put(&a.engine, &sign(b, &consent).await).await;
    assert_eq!(
        page(a, &gid, &item, b, now).await,
        PageItem::ShownByChoice {
            classes: vec!["infohazard".into()]
        }
    );
    assert_eq!(
        page(a, &gid, &item, c, now).await,
        gated,
        "b's choice is b's"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_moderators_flag_hides_the_item() {
    withhold_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_moderators_flag_hides_the_item() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    withhold_body(&dsn).await;
}

/// v63.7.0 (CC 4.5.13) - what a duty holder did to an item is read into the
/// state of a member's report on it. Person 0 holds the duties; person 2
/// reports four messages of person 3, and nobody votes. Three days later:
/// - the one nobody acted on is removed (the control);
/// - the withheld one stays hidden, and once the moderator takes the withhold
///   back it is shown again: the report was answered, and is not removed for
///   want of votes, now or later. A report raised after that is a new one and is;
/// - the one whose withhold the members lifted stays behind the interstitial;
/// - the one under a takedown notice is taken down.
async fn acted_on_body(dsn: &str) {
    use ciris_persist::ask::produce::{takedown_notice, TakedownNotice};
    let ps = people(dsn, 4).await;
    let (a, b, c, d) = (&ps[0], &ps[1], &ps[2], &ps[3]);
    let dir = a.engine.federation_directory();
    let dir = dir.as_ref();
    let (group, head) = room_n(&ps, &[0]).await;
    let gid = group_id32(&group).expect("group id");
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let later = now + 3 * DAY_MS;
    let mut items = Vec::new();
    let mut reports = Vec::new();
    let flag = |by: &Person, item: &RowId, class: &'static str, at: u64| {
        content_class_flag(
            &by.pen,
            &act(&group, &head, at),
            &Flag {
                after: &[],
                item: &item.0,
                author: &d.pen.iss,
                class,
            },
        )
        .unwrap()
    };
    // A message of person 3.
    let unreported = async |i: u64| {
        // The digest of the bytes the row commits to: a takedown names it.
        let body = Value::Map(vec![
            (Value::Text("a".into()), Value::Uint(i)),
            (
                Value::Text("digest".into()),
                Value::Text(format!("sha256:{}", hex::encode([7u8; 32]))),
            ),
        ]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 1500 + i,
        };
        let msg = content_row(&d.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft;
        put(&a.engine, &sign(d, &msg).await).await
    };
    for i in 0..4u64 {
        let item = unreported(i).await;
        reports.push(put(&a.engine, &sign(c, &flag(c, &item, "reported", at)).await).await);
        items.push(item);
    }
    let state = |i: usize, t: i64| {
        let r = reports[i];
        async move {
            report_state(dir, &gid, &r, None, t)
                .await
                .unwrap_or_else(|e| panic!("report {i}: {e}"))
        }
    };
    let listed = |t: i64| async move {
        let got = open_reports(dir, &gid, t).await.expect("the list");
        assert!(got.waiting.is_empty(), "{got:?}");
        got.open.iter().map(|o| o.report).collect::<BTreeSet<_>>()
    };
    for i in 0..4 {
        assert_eq!(state(i, now).await, ReportState::Open);
        assert_eq!(state(i, later).await, ReportState::Removed);
    }
    assert_eq!(listed(now).await.len(), 4);

    // 1: withheld; 2: withheld and lifted by two of the three others.
    let w1 = sign(a, &flag(a, &items[1], "infohazard", at + 1)).await;
    let w1_id = put(&a.engine, &w1).await;
    let w2 = put(
        &a.engine,
        &sign(a, &flag(a, &items[2], "infohazard", at + 1)).await,
    )
    .await;
    object_to(b, a, &group, &head, &w2, now).await;
    object_to(c, a, &group, &head, &w2, now).await;
    // 3: a takedown notice.
    let notice = takedown_notice(
        &a.pen,
        &TakedownNotice {
            legal_basis: "dmca512",
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            content_row: &items[3].0,
            content_sha256: &[7; 32],
            content_holders: &[a.pen.iss.as_str()],
            claimant: &a.pen.iss,
            jurisdiction: "US",
            good_faith_statement: "in good faith",
            claim_text: "a claim",
            counter_notice_channel: None,
            expires_at_ms: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at + 1,
        },
    )
    .expect("notice");
    put(&a.engine, &sign(a, &notice).await).await;

    for t in [now, later] {
        assert_eq!(state(1, t).await, ReportState::Gated, "withheld");
        assert_eq!(state(2, t).await, ReportState::Gated, "lifted");
        assert_eq!(state(3, t).await, ReportState::TakenDown);
    }
    assert_eq!(state(0, now).await, ReportState::Open);
    assert_eq!(state(0, later).await, ReportState::Removed);
    // Still to be answered: the one no duty holder acted on.
    assert_eq!(listed(now).await, BTreeSet::from([reports[0]]));
    // Nothing is deleted on the report of an item a moderator holds back.
    let when = chrono::DateTime::from_timestamp_millis(later).unwrap();
    for (i, report) in reports.iter().enumerate().skip(1) {
        assert!(
            matches!(
                members_action_tombstone(dir, &gid, report, &a.pen.iss, when).await,
                Err(AskError::Undecided { .. })
            ),
            "report {i} writes no tombstone"
        );
    }
    // The page says who hides it, past the close too, and not "gone".
    match page(a, &gid, &items[1], b, later).await {
        PageItem::Held { flags, .. } => {
            assert_eq!(flags.iter().map(|f| f.id).collect::<Vec<_>>(), [w1_id]);
        }
        got => panic!("withheld: {got:?}"),
    }
    let gone = PageItem::Held {
        flags: vec![],
        classes: vec![],
    };
    assert_eq!(page(a, &gid, &items[0], b, later).await, gone);
    assert_eq!(page(a, &gid, &items[3], b, now).await, gone);
    // One nobody reported can be taken down as well, and a stranger's notice on it that
    // names a row nobody holds stops no reading.
    let quiet = unreported(5).await;
    let naming = |by: &Person, head: &RowId| {
        takedown_notice(
            &by.pen,
            &TakedownNotice {
                legal_basis: "dmca512",
                kind: GroupKind::Community,
                group: &group,
                head: &head.0,
                content_row: &quiet.0,
                content_sha256: &[7; 32],
                content_holders: &[a.pen.iss.as_str()],
                claimant: &by.pen.iss,
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "a claim",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at + 1,
            },
        )
        .expect("notice")
    };
    let stranger = person(dsn).await;
    put(&a.engine, &stranger.record).await;
    let junk = naming(&stranger, &RowId(fresh()));
    put(&a.engine, &sign(&stranger, &junk).await).await;
    assert_eq!(page(a, &gid, &quiet, b, now).await, PageItem::Shown);
    let notice = naming(a, &head);
    put(&a.engine, &sign(a, &notice).await).await;
    assert_eq!(page(a, &gid, &quiet, b, now).await, gone);

    let take_back = |by: &Person, at: u64| {
        content_withdraw(
            &by.pen,
            &Retraction {
                target_statement: &w1,
                head: &head.0,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .unwrap()
    };
    // The moderator takes the withhold back: shown again, and no tombstone.
    put(&a.engine, &sign(a, &take_back(a, at + 2)).await).await;
    for t in [now, later] {
        assert_eq!(state(1, t).await, ReportState::Open, "taken back: shown");
        assert_eq!(page(a, &gid, &items[1], b, t).await, PageItem::Shown);
    }
    assert!(matches!(
        members_action_tombstone(dir, &gid, &reports[1], &a.pen.iss, when).await,
        Err(AskError::Undecided { .. })
    ));
    assert_eq!(listed(now).await, BTreeSet::from([reports[0]]));
    // A report raised anew names the withhold's end, and is a new matter; one
    // that does not is read as answered by the withhold.
    let ended = new_report_names(dir, &gid, &items[1]).await.unwrap().cites;
    assert_eq!(ended.len(), 1);
    let after: Vec<[u8; 32]> = ended.iter().map(|r| r.0).collect();
    let mut raised = Vec::new();
    for (after, at) in [(&[][..], at + 3), (&after[..], at + 4)] {
        let d = content_class_flag(
            &b.pen,
            &act(&group, &head, at),
            &Flag {
                item: &items[1].0,
                after,
                author: &d.pen.iss,
                class: "reported",
            },
        )
        .unwrap();
        raised.push(put(&a.engine, &sign(b, &d).await).await);
    }
    let anew = raised[1];
    assert_eq!(listed(now).await, BTreeSet::from([reports[0], anew]));
    let of = |r: RowId| async move { report_state(dir, &gid, &r, None, later).await.unwrap() };
    assert_eq!(of(raised[0]).await, ReportState::Open);
    assert_eq!(of(anew).await, ReportState::Removed);
    assert_eq!(state(1, later).await, ReportState::Open);
    // A withhold signed after that undefended close answers it too.
    let w3 = content_class_flag(
        &a.pen,
        &act(&group, &head, at + 5),
        &Flag {
            item: &items[1].0,
            after: &after,
            author: &d.pen.iss,
            class: "infohazard",
        },
    )
    .unwrap();
    let w3 = put(&a.engine, &sign(a, &w3).await).await;
    assert_eq!(of(anew).await, ReportState::Gated);
    match page(a, &gid, &items[1], b, later).await {
        PageItem::Held { flags, .. } => {
            assert_eq!(flags.iter().map(|f| f.id).collect::<Vec<_>>(), [w3]);
        }
        got => panic!("withheld again, its flag citing two rows: {got:?}"),
    }
}

on_both!(
    sqlite_a_report_reads_what_duty_holders_did_to_its_item,
    postgres_a_report_reads_what_duty_holders_did_to_its_item,
    acted_on_body
);

/// A room of `ps` that person 0 moderates, and the messages of person 3 in it, to be
/// reported by the others.
struct Reported<'a> {
    ps: &'a [Person],
    gid: [u8; 32],
    group: String,
    head: RowId,
}

impl<'a> Reported<'a> {
    async fn new(ps: &'a [Person]) -> Self {
        let (group, head) = room_n(ps, &[0]).await;
        Reported {
            gid: group_id32(&group).expect("group id"),
            ps,
            group,
            head,
        }
    }

    async fn put(&self, by: &Person, d: &Draft) -> RowId {
        put(&self.ps[0].engine, &sign(by, d).await).await
    }

    /// A message of person 3.
    async fn message(&self, at: u64) -> RowId {
        let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(at))]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        };
        let d = &self.ps[3];
        let msg = content_row(&d.pen, "chat:message:v1", &body, &facts).unwrap();
        self.put(d, &msg.draft).await
    }

    fn flag(&self, by: &Person, item: &RowId, after: &[RowId], class: &str, at: u64) -> Draft {
        let after: Vec<[u8; 32]> = after.iter().map(|r| r.0).collect();
        content_class_flag(
            &by.pen,
            &act(&self.group, &self.head, at),
            &Flag {
                after: &after,
                item: &item.0,
                author: &self.ps[3].pen.iss,
                class,
            },
        )
        .unwrap()
    }

    /// Person `by` reports `item`.
    async fn report(&self, by: usize, item: &RowId, after: &[RowId], at: u64) -> RowId {
        let by = &self.ps[by];
        self.put(by, &self.flag(by, item, after, "reported", at))
            .await
    }

    async fn state(&self, report: &RowId, t: i64) -> ReportState {
        let dir = self.ps[0].engine.federation_directory();
        let s = report_state(dir.as_ref(), &self.gid, report, None, t).await;
        s.unwrap_or_else(|e| panic!("{e}"))
    }

    /// What a new report of `item` has to name.
    async fn names(&self, item: &RowId) -> Vec<RowId> {
        let dir = self.ps[0].engine.federation_directory();
        let n = new_report_names(dir.as_ref(), &self.gid, item).await;
        let n = n.unwrap_or_else(|e| panic!("{e}"));
        assert!(n.left_out.is_empty());
        n.cites
    }
}

/// v63.9.0 (CC 4.5.13; Kernel 0.15, R10) - several reports of one item are one question. The
/// members vote on the first and keep the item: the second, raised beside it, is answered by
/// that count, though nobody voted on it. One raised after the count was seen is a new
/// matter, and goes undefended. The item then follows the worst of them: it goes.
async fn several_reports_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let now = now_ms();
    let at = u64::try_from(now).unwrap() - 2 * u64::try_from(DAY_MS).unwrap() - 10_000;
    let later = now + 3 * DAY_MS;
    let item = r.message(at).await;
    let first = r.report(2, &item, &[], at + 1).await;
    let second = r.report(1, &item, &[], at + 2).await;
    for s in [first, second] {
        assert_eq!(r.state(&s, later).await, ReportState::Removed);
    }
    for p in [1, 2] {
        let b = moderation_ballot(&ps[p].pen, &act(&r.group, &r.head, at + 3), &first.0, "for");
        r.put(&ps[p], &b.unwrap()).await;
    }
    // Two votes to keep, not landed: both reports are held back from the close on.
    for s in [first, second] {
        assert_eq!(r.state(&s, now).await, ReportState::Open);
        assert_eq!(r.state(&s, later).await, ReportState::Gated, "voted on");
    }
    // Person 1 holds the window for two days and lands it.
    let dir = ps[0].engine.federation_directory();
    let step = |t: i64| {
        let (dir, pen) = (dir.clone(), ps[1].pen.clone());
        async move {
            let s = members_window_step(dir.as_ref(), &r.gid, &first, &pen, t).await;
            s.unwrap_or_else(|e| panic!("{e}"))
        }
    };
    let begun = i64::try_from(at).unwrap() + 4;
    let WindowStep::Hold(held) = step(begun).await else {
        panic!("a held row first");
    };
    r.put(&ps[1], &held).await;
    let WindowStep::Land(landing) = step(begun + 2 * DAY_MS).await else {
        panic!("a landing after two days");
    };
    let landing = r.put(&ps[1], &landing).await;
    for t in [now, later] {
        assert_eq!(r.state(&first, t).await, ReportState::Keep);
    }
    // The other is open until its own window closes: votes on it can still gate the item.
    assert_eq!(r.state(&second, now).await, ReportState::Open);
    assert_eq!(r.state(&second, later).await, ReportState::Keep, "answered");
    assert_eq!(
        page(&ps[0], &r.gid, &item, &ps[1], later).await,
        PageItem::Shown
    );

    assert_eq!(r.names(&item).await, vec![landing]);
    let unseen = r.report(1, &item, &[], at + 5).await;
    let anew = r.report(1, &item, &[landing], at + 6).await;
    assert_eq!(r.state(&unseen, later).await, ReportState::Keep);
    assert_eq!(r.state(&anew, now).await, ReportState::Open);
    assert_eq!(r.state(&anew, later).await, ReportState::Removed);
    assert_eq!(r.state(&first, later).await, ReportState::Keep);
    let gone = PageItem::Held {
        flags: vec![],
        classes: vec![],
    };
    assert_eq!(page(&ps[0], &r.gid, &item, &ps[1], later).await, gone);
}

/// v63.9.0 (CC 4.5.13; Kernel 0.15, R11) - a moderator's approve-to-keep. It keeps the item
/// at once, on every report of it, and goes on doing so when that moderator has laid the duty
/// down in a row that names it. A member's vote says the same word and is one vote.
async fn moderators_keep_body(dsn: &str) {
    use ciris_persist::ask::elections::{acts_of_holder, lay_down, LayDown};
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let later = now + 3 * DAY_MS;
    let item = r.message(at).await;
    let first = r.report(2, &item, &[], at + 1).await;
    let second = r.report(1, &item, &[], at + 2).await;
    let keep =
        |p: &Person| moderator_keep(&p.pen, &act(&r.group, &r.head, at + 3), &first.0).unwrap();
    // The row of a member without the duty keeps nothing.
    r.put(&ps[1], &keep(&ps[1])).await;
    assert_ne!(r.state(&first, now).await, ReportState::Keep);
    let kept = r.put(&ps[0], &keep(&ps[0])).await;
    for s in [first, second] {
        for t in [now, later] {
            assert_eq!(r.state(&s, t).await, ReportState::Keep);
        }
    }
    assert!(r.names(&item).await.contains(&kept));

    let dir = ps[0].engine.federation_directory();
    let founding = dir.edition2_voices(&r.head).await.expect("held");
    let did = acts_of_holder(dir.as_ref(), &r.gid, &ps[0].pen.iss).await;
    let did = did.expect("read");
    assert_eq!(did, [kept]);
    let down = LayDown {
        group: &r.group,
        seated_by: &founding[0],
        duty: "moderate",
        heads: &[r.head],
        stands: &did,
        voice: RoomVoice::Public,
        asserted_at_ms: at + 4,
    };
    r.put(&ps[0], &lay_down(&ps[0].pen, &down).unwrap()).await;
    let holders = ciris_persist::ask::in_force::duty_holders(dir.as_ref(), &r.group).await;
    let holders = holders.expect("read").remove("moderate");
    assert!(
        holders.unwrap_or_default().is_empty(),
        "the duty is laid down"
    );
    assert_eq!(r.state(&first, later).await, ReportState::Keep);
    assert_eq!(r.state(&second, later).await, ReportState::Keep);
}

/// v63.9.0 (CC 4.5.13: "An item restored by a lift returns consent-gated ... and is never
/// restored to plain view") - two members lift a withhold. That the moderator takes it back
/// afterwards changes nothing: the item stays behind the interstitial. A report raised after
/// the lift opens a window of its own.
async fn lifted_then_taken_back_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let later = now + 3 * DAY_MS;
    let item = r.message(at).await;
    let report = r.report(2, &item, &[], at + 1).await;
    let withhold = r.flag(&ps[0], &item, &[], "infohazard", at + 2);
    let withhold = sign(&ps[0], &withhold).await;
    let w = put(&ps[0].engine, &withhold).await;
    let mut lift = Vec::new();
    for p in [1, 2] {
        lift.push(object_to(&ps[p], &ps[0], &r.group, &r.head, &w, now).await);
    }
    let gated = || async {
        for t in [now, later] {
            assert_eq!(r.state(&report, t).await, ReportState::Gated);
            let got = page(&ps[0], &r.gid, &item, &ps[1], t).await;
            assert!(matches!(got, PageItem::Held { .. }), "{got:?}");
        }
    };
    gated().await;
    let back = content_withdraw(
        &ps[0].pen,
        &Retraction {
            target_statement: &withhold,
            head: &r.head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: at + 3,
        },
    )
    .unwrap();
    r.put(&ps[0], &back).await;
    gated().await;
    // A new report comes after the lift where it names what the lift was counted over; one
    // that does not is answered by it like the first.
    let names = r.names(&item).await;
    assert!(lift.iter().all(|o| names.contains(o)), "{names:?}");
    let answered = r.report(1, &item, &[], at + 4).await;
    let anew = r.report(1, &item, &names, at + 5).await;
    assert_eq!(r.state(&answered, now).await, ReportState::Gated);
    assert_eq!(r.state(&anew, now).await, ReportState::Open);
}

/// v63.9.0 (CC 4.5.13: "Any member MAY propose a moderation action"; CC 2.7.5) - somebody
/// who is no member founds a room of their own, and moderates it. What they do there keeps,
/// hides and removes nothing in this room, and what they raise here opens no window: a
/// report of theirs would delete any item after two days.
async fn outsiders_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let main = &ps[0].engine;
    let dir = main.federation_directory();
    let dir = dir.as_ref();
    let s = person(dsn).await;
    put(main, &s.record).await;
    put(&s.engine, &s.record).await;
    let (theirs, their_head) = room_n(std::slice::from_ref(&s), &[0]).await;
    let founding = s.engine.federation_directory();
    for st in founding.edition2_voices(&their_head).await.expect("held") {
        put(main, &st).await;
    }
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let later = now + 3 * DAY_MS;
    let item = r.message(at).await;
    let flag = |group: &str, head: &RowId, class: &str, at: u64| {
        let f = Flag {
            after: &[],
            item: &item.0,
            author: &ps[3].pen.iss,
            class,
        };
        content_class_flag(&s.pen, &act(group, head, at), &f).unwrap()
    };
    // A withhold and a report in their own room, and a report in this one.
    r.put(&s, &flag(&theirs, &their_head, "infohazard", at + 1))
        .await;
    r.put(&s, &flag(&theirs, &their_head, "reported", at + 2))
        .await;
    let raised = r
        .put(&s, &flag(&r.group, &r.head, "reported", at + 3))
        .await;
    let tomb = |report: RowId| async move {
        let t = chrono::DateTime::from_timestamp_millis(later).expect("an instant");
        members_action_tombstone(dir, &r.gid, &report, "node", t).await
    };
    let shown = async |t: i64| page(&ps[0], &r.gid, &item, &ps[1], t).await;
    for t in [now, later] {
        assert_eq!(shown(t).await, PageItem::Shown);
        assert_eq!(r.state(&raised, t).await, ReportState::Open);
        let open = open_reports(dir, &r.gid, t).await.expect("read");
        assert_eq!(open, OpenReports::default());
    }
    assert!(matches!(
        tomb(raised).await,
        Err(AskError::Undecided { .. })
    ));
    // A member's report is read as if none of it were there.
    let report = r.report(2, &item, &[], at + 4).await;
    let keep = moderator_keep(&s.pen, &act(&theirs, &their_head, at + 5), &report.0);
    r.put(&s, &keep.unwrap()).await;
    let open = open_reports(dir, &r.gid, now).await.expect("read");
    let ids: Vec<RowId> = open.open.iter().map(|o| o.report).collect();
    assert_eq!((ids, open.waiting.len()), (vec![report], 0));
    assert!(r.names(&item).await.is_empty(), "nothing was decided");
    assert_eq!(r.state(&report, now).await, ReportState::Open);
    assert_eq!(r.state(&report, later).await, ReportState::Removed);
    assert!(matches!(shown(later).await, PageItem::Held { .. }));
    assert!(tomb(report).await.is_ok());
}

/// v63.9.0 - whoever raised a report takes it back: nobody is asked any more, and the item
/// stays. What the members decided on it before stands.
async fn a_report_taken_back_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let dir = ps[0].engine.federation_directory();
    let dir = dir.as_ref();
    let now = now_ms();
    let at = u64::try_from(now).unwrap() - 2 * u64::try_from(DAY_MS).unwrap() - 10_000;
    let later = now + 3 * DAY_MS;
    for voted in [false, true] {
        let item = r.message(at + u64::from(voted)).await;
        let report = sign(&ps[2], &r.flag(&ps[2], &item, &[], "reported", at + 10)).await;
        let id = put(&ps[0].engine, &report).await;
        assert_eq!(r.state(&id, later).await, ReportState::Removed);
        if voted {
            for p in [1, 2] {
                let a = act(&r.group, &r.head, at + 11);
                let no = moderation_ballot(&ps[p].pen, &a, &id.0, "against");
                r.put(&ps[p], &no.unwrap()).await;
            }
            let begun = i64::try_from(at).unwrap() + 12;
            for t in [begun, begun + 2 * DAY_MS] {
                let step = members_window_step(dir, &r.gid, &id, &ps[1].pen, t).await;
                let (WindowStep::Hold(d) | WindowStep::Land(d)) = step.expect("a step") else {
                    panic!("held, then landed");
                };
                r.put(&ps[1], &d).await;
            }
            assert_eq!(r.state(&id, later).await, ReportState::Gated);
        }
        let back = Retraction {
            target_statement: &report,
            head: &r.head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: at + 13,
        };
        r.put(&ps[2], &content_withdraw(&ps[2].pen, &back).unwrap())
            .await;
        let shown = page(&ps[0], &r.gid, &item, &ps[1], later).await == PageItem::Shown;
        let state = r.state(&id, later).await;
        match voted {
            false => assert_eq!((state, shown), (ReportState::Open, true)),
            true => assert_eq!((state, shown), (ReportState::Gated, false)),
        }
        let open = open_reports(dir, &r.gid, now).await.expect("read");
        assert_eq!(open, OpenReports::default());
    }
}

/// v63.11.0 (CIRISPersist#1404) - somebody was removed from the room, or left it, by a row that does
/// not name a report of theirs. Nothing says that they made it while they were a member: it asks
/// nobody, and the item does not go because nobody answered. One vote on it is counted as before.
/// Where the row names the report, it was there before, and goes on.
async fn a_report_of_one_who_left_body(dsn: &str) {
    use ciris_persist::ask::produce::{resign, ResignRefs, VoiceEntries};
    use ciris_persist::ask::seats::concluded_room;
    let now = now_ms();
    let at = u64::try_from(now).unwrap() - 2 * u64::try_from(DAY_MS).unwrap() - 10_000;
    let later = now + 3 * DAY_MS;
    for (leaves, named, voted) in [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (true, true, false),
        (false, false, true),
    ] {
        let what = format!("leaves {leaves}, named {named}, voted {voted}");
        let ps = people(dsn, 4).await;
        let r = Reported::new(&ps).await;
        let dir = ps[0].engine.federation_directory();
        let dir = dir.as_ref();
        let item = r.message(at).await;
        let report = sign(&ps[2], &r.flag(&ps[2], &item, &[], "reported", at + 10)).await;
        let id = RowId::of_statement(&report).unwrap();
        if named {
            put(&ps[0].engine, &report).await;
        }
        let cited = [id.0];
        let cited: &[[u8; 32]] = if named { &cited } else { &[] };
        if leaves {
            let refs = ResignRefs::PublicRoom {
                head: &r.head.0,
                voice: None,
                cites: cited,
                trusted_through: &[],
            };
            let bye = resign(
                &ps[2].pen,
                GroupKind::Community,
                &r.group,
                &refs,
                None,
                at + 20,
            );
            r.put(&ps[2], &bye.unwrap()).await;
        } else {
            let change = Change {
                voice_entries: VoiceEntries::Cite(cited),
                kind: GroupKind::Community,
                group: &r.group,
                member: &ps[2].pen.iss,
                head: &r.head.0,
                further_heads: &[],
                effective_at_ms: at + 20,
                asserted_at_ms: at + 20,
                voice: RoomVoice::Public,
            };
            let out = counted_removal(&ps[0].pen, &change, at + 20, &[], None).unwrap();
            let out = sign(&ps[0], &out).await;
            put(&ps[0].engine, &out).await;
            for p in [1, 3] {
                let more = further_voice(&out, &ps[p].pen).unwrap();
                r.put(&ps[p], &more).await;
            }
        }
        let gone = concluded_room(dir, &r.gid).await.expect("the room");
        assert!(!gone.roster().contains(&ps[2].pen.iss), "{what}");
        put(&ps[0].engine, &report).await;
        if voted {
            let a = act(&r.group, &r.head, at + 30);
            let no = moderation_ballot(&ps[1].pen, &a, &id.0, "against");
            r.put(&ps[1], &no.unwrap()).await;
        }
        let state = r.state(&id, later).await;
        let shown = page(&ps[0], &r.gid, &item, &ps[1], later).await == PageItem::Shown;
        let open = open_reports(dir, &r.gid, now).await.expect("read");
        assert_eq!(open.waiting, Vec::new(), "{what}");
        let listed = open.open.iter().any(|o| o.report == id);
        let read = (state, shown, listed);
        match (named, voted) {
            (true, _) => assert_eq!(read, (ReportState::Removed, false, true), "{what}"),
            (false, false) => assert_eq!(read, (ReportState::Open, true, false), "{what}"),
            (false, true) => {
                assert_ne!(state, ReportState::Removed, "{what}");
                assert!(listed, "{what}: a member's landing can still count it");
            }
        }
        let when = chrono::DateTime::from_timestamp_millis(later).unwrap();
        let cut = members_action_tombstone(dir, &r.gid, &id, &ps[0].pen.iss, when).await;
        assert_eq!(cut.is_ok(), named, "{what}: {cut:?}");
    }
}

/// v63.11.0 (CC 3.3.4) - somebody leaves the room, and afterwards a member reports an item. The
/// report names the resignation, as a counted row does, so that a vote of theirs on it is none, and
/// the item goes when nobody else answers. Whoever leaves after they voted has voted.
async fn a_vote_after_leaving_body(dsn: &str) {
    use ciris_persist::ask::produce::{resign, ResignRefs};
    let now = now_ms();
    let at = u64::try_from(now).unwrap() - 2 * u64::try_from(DAY_MS).unwrap() - 10_000;
    let later = now + 3 * DAY_MS;
    for leaves_first in [true, false] {
        let ps = people(dsn, 4).await;
        let r = Reported::new(&ps).await;
        let item = r.message(at).await;
        let refs = ResignRefs::PublicRoom {
            head: &r.head.0,
            voice: None,
            cites: &[],
            trusted_through: &[],
        };
        let kind = GroupKind::Community;
        let bye = resign(&ps[1].pen, kind, &r.group, &refs, None, at + 1).unwrap();
        let mut left = Vec::new();
        if leaves_first {
            left.push(r.put(&ps[1], &bye).await);
        }
        let names = r.names(&item).await;
        assert_eq!(names, left, "what a new report names");
        let report = r.report(2, &item, &names, at + 2).await;
        let a = act(&r.group, &r.head, at + 3);
        let vote = moderation_ballot(&ps[1].pen, &a, &report.0, "against");
        r.put(&ps[1], &vote.unwrap()).await;
        if !leaves_first {
            r.put(&ps[1], &bye).await;
        }
        let state = r.state(&report, later).await;
        let gone = state == ReportState::Removed;
        assert_eq!(gone, leaves_first, "{state:?}");
    }
}

/// v63.11.0 - a member reports an item. Beside it they are given the duty and give it up again: by
/// the row that lays it down, or by a withdrawal of the row that conferred it, which states no duty.
/// Either way they were a member all along, and what they reported is asked of the others.
async fn a_report_beside_a_duty_given_up_body(dsn: &str) {
    use ciris_persist::ask::elections::{lay_down, LayDown};
    use ciris_persist::ask::produce::{duty_conferral, DutyConferral, VoiceEntries};
    let now = now_ms();
    let at = u64::try_from(now).unwrap() - 2 * u64::try_from(DAY_MS).unwrap() - 10_000;
    let later = now + 3 * DAY_MS;
    for states_the_duty in [true, false] {
        let ps = people(dsn, 4).await;
        let (group, head) = room_n(&ps, &[0]).await;
        let r = Reported {
            ps: &ps,
            gid: group_id32(&group).expect("group id"),
            group,
            head,
        };
        let me = &ps[2].pen;
        let item = r.message(at).await;
        let report = r.report(2, &item, &[], at + 1).await;
        let before = r.state(&report, later).await;
        assert_eq!(before, ReportState::Removed, "nobody answers it");
        let given = DutyConferral {
            delegate: &me.iss,
            duty: "moderate",
            valid_until_ms: None,
            room: &r.group,
            head: &r.head.0,
            asserted_at_ms: at + 2,
            voice_entries: VoiceEntries::NoneCited,
        };
        let given = sign(&ps[0], &duty_conferral(&ps[0].pen, &given).unwrap()).await;
        let given_row = put(&ps[0].engine, &given).await;
        r.put(&ps[2], &further_voice(&given, me).unwrap()).await;
        let holds = async || {
            let dir = ps[0].engine.federation_directory();
            let all = ciris_persist::ask::in_force::duty_holders(dir.as_ref(), &r.group).await;
            let all = all.expect("read").remove("moderate").unwrap_or_default();
            all.contains(&me.iss)
        };
        assert!(holds().await, "they were given it");
        let up = if states_the_duty {
            lay_down(
                me,
                &LayDown {
                    group: &r.group,
                    seated_by: &given,
                    duty: "moderate",
                    heads: &[given_row],
                    stands: &[],
                    voice: RoomVoice::Public,
                    asserted_at_ms: at + 3,
                },
            )
        } else {
            ciris_persist::ask::produce::claim_withdraw(me, &given, Some(&given_row.0), at + 3)
        };
        r.put(&ps[2], &up.unwrap()).await;
        let dir = ps[0].engine.federation_directory();
        assert!(!holds().await, "{states_the_duty}: it is given up");
        let room = ciris_persist::ask::seats::concluded_room(dir.as_ref(), &r.gid).await;
        assert!(room.expect("the room").roster().contains(&me.iss));
        let state = r.state(&report, later).await;
        assert_eq!(state, ReportState::Removed, "{states_the_duty}");
    }
}

/// v63.9.0 (CC 4.5.13: a keep, and a count of votes, "answer every other report of the
/// item") - somebody takes a report back on which the item was kept, or voted on. What was
/// decided is not theirs to take back: the item's other report is answered as before.
async fn what_was_decided_outlives_the_report_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let later = now + 3 * DAY_MS;
    for (i, by_moderator) in [true, false].into_iter().enumerate() {
        let at = at + 10 * i as u64;
        let item = r.message(at).await;
        let report = sign(&ps[2], &r.flag(&ps[2], &item, &[], "reported", at + 1)).await;
        let first = put(&ps[0].engine, &report).await;
        let second = r.report(1, &item, &[], at + 2).await;
        assert_eq!(r.state(&second, later).await, ReportState::Removed);
        let a = act(&r.group, &r.head, at + 3);
        let (by, says) = match by_moderator {
            true => (&ps[0], moderator_keep(&ps[0].pen, &a, &first.0)),
            false => (&ps[1], moderation_ballot(&ps[1].pen, &a, &first.0, "for")),
        };
        let decided = r.put(by, &says.unwrap()).await;
        let want = r.state(&second, later).await;
        assert_ne!(want, ReportState::Removed);
        let back = Retraction {
            target_statement: &report,
            head: &r.head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: at + 4,
        };
        r.put(&ps[2], &content_withdraw(&ps[2].pen, &back).unwrap())
            .await;
        assert_eq!(r.state(&second, later).await, want, "{by_moderator}");
        let shown = page(&ps[0], &r.gid, &item, &ps[1], later).await;
        if by_moderator {
            assert_eq!((want, shown), (ReportState::Keep, PageItem::Shown));
            assert!(r.names(&item).await.contains(&decided));
        } else {
            let opens = matches!(&shown, PageItem::Held { classes, .. } if !classes.is_empty());
            assert!(want == ReportState::Gated && opens, "{want:?}, {shown:?}");
        }
        // Nobody voted on the second itself: at its close it leaves the list. The first stays
        // on it for its ballot, which nobody has counted.
        let dir = ps[0].engine.federation_directory();
        let open = open_reports(dir.as_ref(), &r.gid, later).await;
        let open = open.expect("read").open;
        let open: Vec<_> = open.iter().map(|o| (o.report, o.ballots)).collect();
        let counting = if by_moderator {
            vec![]
        } else {
            vec![(first, 1)]
        };
        assert_eq!(open, counting);
    }
}

/// v63.9.0 (CC 4.5.13: an act counts after its signer's seat has ended where "the end has"
/// it "in its past") - the members take the duty from a moderator, or remove them, or they
/// leave the room. A keep of theirs that the row names stands. One it does not name keeps the
/// item in plain view no longer, and the item is not removed for it: nobody can tell from the
/// rows that it was not made before. The same of a withhold. One made after the end, which
/// names it, is nothing. And a new report names what fell, and is a new matter.
async fn a_keep_outlives_its_moderator_body(dsn: &str) {
    for keeps in [true, false] {
        what_outlives_its_moderator(dsn, keeps).await;
    }
}

async fn what_outlives_its_moderator(dsn: &str, keeps: bool) {
    use ciris_persist::ask::elections::{acts_of_holder, duty_seat_end, DutySeat};
    use ciris_persist::ask::produce::{resign, ResignRefs, VoiceEntries};
    for (how, named) in [
        ("recall", true),
        ("recall", false),
        ("removal", true),
        ("removal", false),
        ("resignation", false),
    ] {
        let ps = people(dsn, 4).await;
        let r = Reported::new(&ps).await;
        let (me, now) = (&ps[0].pen, now_ms());
        let at = u64::try_from(now).unwrap();
        let later = now + 3 * DAY_MS;
        let item = r.message(at).await;
        let report = r.report(2, &item, &[], at + 1).await;
        let kept = match keeps {
            true => moderator_keep(me, &act(&r.group, &r.head, at + 2), &report.0).unwrap(),
            false => r.flag(&ps[0], &item, &[], "infohazard", at + 2),
        };
        let kept = r.put(&ps[0], &kept).await;
        let engine = &ps[0].engine;
        let dir = engine.federation_directory();
        let did = acts_of_holder(dir.as_ref(), &r.gid, &me.iss).await;
        let did = did.expect("read");
        assert_eq!(did, [kept]);
        let ids: Vec<[u8; 32]> = did.iter().map(|r| r.0).collect();
        let heads = [r.head];
        let end = match how {
            "recall" => duty_seat_end(
                &ps[1].pen,
                &DutySeat {
                    group: &r.group,
                    holder: &me.iss,
                    duty: "moderate",
                    heads: &heads,
                    voice: RoomVoice::Public,
                    voice_entries: VoiceEntries::NoneCited,
                    stands: if named { &did } else { &[] },
                    asserted_at_ms: at + 3,
                },
            ),
            "removal" => counted_removal(
                &ps[1].pen,
                &Change {
                    voice_entries: match named {
                        true => VoiceEntries::Cite(&ids),
                        false => VoiceEntries::NoneCited,
                    },
                    kind: GroupKind::Community,
                    group: &r.group,
                    member: &me.iss,
                    head: &r.head.0,
                    further_heads: &[],
                    effective_at_ms: at + 3,
                    asserted_at_ms: at + 3,
                    voice: RoomVoice::Public,
                },
                at + 3,
                &[],
                None,
            ),
            _ => resign(
                me,
                GroupKind::Community,
                &r.group,
                &ResignRefs::PublicRoom {
                    head: &r.head.0,
                    voice: None,
                    cites: &[],
                    trusted_through: &[],
                },
                None,
                at + 3,
            ),
        };
        let theirs = how == "resignation";
        let by = if theirs { &ps[0] } else { &ps[1] };
        let end = sign(by, &end.expect("a draft")).await;
        let ended = put(engine, &end).await;
        if !theirs {
            for p in &ps[2..] {
                put(
                    engine,
                    &sign(p, &further_voice(&end, &p.pen).unwrap()).await,
                )
                .await;
            }
        }
        let holders = ciris_persist::ask::in_force::duty_holders(dir.as_ref(), &r.group).await;
        let left = holders.expect("read").remove("moderate");
        let left = left.unwrap_or_default();
        assert!(!left.contains(&me.iss), "{how}: the duty has ended");
        let what = format!("{how}, named: {named}, a keep: {keeps}");
        let shown = page(&ps[0], &r.gid, &item, &ps[2], later).await;
        if named && keeps {
            assert_eq!(r.state(&report, later).await, ReportState::Keep, "{what}");
            assert_eq!(shown, PageItem::Shown, "{what}");
        } else {
            assert_eq!(r.state(&report, later).await, ReportState::Gated, "{what}");
            let opens = matches!(&shown, PageItem::Held { classes, .. } if !classes.is_empty());
            assert!(opens, "{what}: a consent opens it: {shown:?}");
        }
        let names = r.names(&item).await;
        assert!(!keeps || names.contains(&kept), "{what}: {names:?}");
        assert!(keeps || names.contains(&ended), "{what}: {names:?}");
        // Signed, as every row, over the room's newest head.
        let newest = ciris_persist::ask::seats::roster_heads(dir.as_ref(), &r.gid).await;
        let newest = Reported {
            ps: &ps,
            gid: r.gid,
            group: r.group.clone(),
            head: newest.expect("the heads").heads[0],
        };
        let anew = newest.report(3, &item, &names, at + 7).await;
        let open = open_reports(dir.as_ref(), &r.gid, now).await.expect("read");
        let open: Vec<RowId> = open.open.iter().map(|o| o.report).collect();
        assert!(open.contains(&anew), "{what}: the members are asked");
        assert_eq!(r.state(&anew, later).await, ReportState::Removed, "{what}");
        let first = if named && keeps {
            ReportState::Keep
        } else {
            ReportState::Gated
        };
        assert_eq!(r.state(&report, later).await, first, "{what}");
        // They keep another item, over the head at which they still had the duty.
        let item = r.message(at + 4).await;
        let report = r.report(2, &item, &[], at + 5).await;
        let after = act_or_gap(&r.group, &ended, &r.head, at + 6);
        let kept = moderator_keep(me, &after, &report.0).unwrap();
        r.put(&ps[0], &kept).await;
        assert_eq!(
            r.state(&report, later).await,
            ReportState::Removed,
            "{what}: made after the end"
        );
    }
}

/// v63.9.0 - a moderator lays the duty down, is given it again and keeps an item then. When
/// they leave the room, the first of the two ends says nothing of that keep, and the second is
/// read as for anybody else: the item is gated.
async fn a_moderator_seated_twice_body(dsn: &str) {
    use ciris_persist::ask::elections::{lay_down, LayDown};
    use ciris_persist::ask::produce::{
        duty_conferral, resign, DutyConferral, ResignRefs, VoiceEntries,
    };
    let ps = people(dsn, 4).await;
    let (group, head) = room_n(&ps, &[0, 1]).await;
    let mut r = Reported {
        ps: &ps,
        gid: group_id32(&group).expect("group id"),
        group,
        head,
    };
    let (me, store, now) = (&ps[0].pen, &ps[0].engine, now_ms());
    let at = u64::try_from(now).unwrap() - 1_000;
    let later = now + 3 * DAY_MS;
    let dir = store.federation_directory();
    let founding = dir.edition2_voices(&r.head).await.expect("held");
    let down = LayDown {
        group: &r.group,
        seated_by: &founding[0],
        duty: "moderate",
        heads: &[r.head],
        stands: &[],
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let down = r.put(&ps[0], &lay_down(me, &down).unwrap()).await;
    let given = DutyConferral {
        delegate: &me.iss,
        duty: "moderate",
        valid_until_ms: None,
        room: &r.group,
        head: &r.head.0,
        asserted_at_ms: at + 1,
        voice_entries: VoiceEntries::Cite(&[down.0]),
    };
    let given = sign(&ps[1], &duty_conferral(&ps[1].pen, &given).unwrap()).await;
    let again = put(store, &given).await;
    r.put(&ps[0], &further_voice(&given, me).unwrap()).await;
    let heads = ciris_persist::ask::seats::roster_heads(dir.as_ref(), &r.gid).await;
    assert_eq!(heads.expect("the heads").heads, [again]);
    let founded = r.head;
    r.head = again;

    let item = r.message(at + 2).await;
    let report = r.report(2, &item, &[], at + 3).await;
    let kept = moderator_keep(me, &act(&r.group, &r.head, at + 4), &report.0);
    r.put(&ps[0], &kept.unwrap()).await;
    assert_eq!(r.state(&report, later).await, ReportState::Keep);
    let bye = resign(
        me,
        GroupKind::Community,
        &r.group,
        &ResignRefs::PublicRoom {
            head: &founded.0,
            voice: None,
            cites: &[],
            trusted_through: &[],
        },
        None,
        at + 5,
    );
    r.put(&ps[0], &bye.unwrap()).await;
    assert_eq!(r.state(&report, later).await, ReportState::Gated);
}

/// v63.9.0 - somebody reports an item, votes on their own report and takes it back. The vote
/// is on record: the members are still asked, and their count settles it. Else it would answer
/// every later report of the item, and nobody could ever count it.
async fn a_vote_on_a_report_taken_back_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let dir = ps[0].engine.federation_directory();
    let dir = dir.as_ref();
    let now = now_ms();
    let at = u64::try_from(now - 2 * DAY_MS).unwrap() - 10_000;
    let later = now + 3 * DAY_MS;
    let item = r.message(at).await;
    let report = sign(&ps[2], &r.flag(&ps[2], &item, &[], "reported", at + 1)).await;
    let id = put(&ps[0].engine, &report).await;
    let votes = async |p: usize, says: &str| {
        let a = act(&r.group, &r.head, at + 2);
        let b = moderation_ballot(&ps[p].pen, &a, &id.0, says);
        r.put(&ps[p], &b.unwrap()).await
    };
    votes(2, "for").await;
    let back = Retraction {
        target_statement: &report,
        head: &r.head.0,
        voice: RoomVoice::Public,
        asserted_at_ms: at + 3,
    };
    r.put(&ps[2], &content_withdraw(&ps[2].pen, &back).unwrap())
        .await;
    let listed = async || {
        let open = open_reports(dir, &r.gid, later).await.expect("read");
        open.open
            .iter()
            .map(|o| (o.report, o.ballots))
            .collect::<Vec<_>>()
    };
    assert_eq!(listed().await, [(id, 1)]);
    for p in [1, 3] {
        votes(p, "against").await;
    }
    let begun = i64::try_from(at).unwrap() + 4;
    for t in [begun, begun + 2 * DAY_MS] {
        let step = members_window_step(dir, &r.gid, &id, &ps[1].pen, t).await;
        let (WindowStep::Hold(d) | WindowStep::Land(d)) = step.expect("a step") else {
            panic!("held, then landed");
        };
        r.put(&ps[1], &d).await;
    }
    assert!(listed().await.is_empty(), "it is counted");
    assert_eq!(r.state(&id, later).await, ReportState::Gated);
    let anew = r.report(1, &item, &r.names(&item).await, at + 5).await;
    assert_eq!(r.state(&anew, later).await, ReportState::Removed);
}

/// `p` puts a phone on their list: a key that signs as `p`.
async fn a_phone_of(p: &Person, store: &Engine, dsn: &str, at: u64) -> Person {
    use ciris_persist::ask::produce::{
        key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind,
    };
    let mut phone = person(dsn).await;
    let rec = key_record(&KeyRecord {
        key: &phone.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    });
    put(store, &sign(&phone, &rec.unwrap()).await).await;
    let add = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &phone.pen.iss,
            device_class: "phone",
            asserted_at_ms: at,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &RowId::of_statement(&p.record).unwrap().0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    );
    let add = sign(p, &add.unwrap()).await;
    put(store, &add).await;
    let yes = further_voice(&add, &phone.pen).unwrap();
    put(store, &sign(&phone, &yes).await).await;
    phone.pen.iss = p.pen.iss.clone();
    phone
}

/// v63.9.0 (CC 2.7.5: who counts is read at the row) - a member votes and another reports from
/// a phone, and a moderator keeps an item from one. Each phone is off its person's list
/// afterwards. The vote, the report and the keep are theirs all the same.
async fn what_a_phone_signed_body(dsn: &str) {
    use ciris_persist::ask::elections::{acts_of_holder, lay_down, LayDown};
    use ciris_persist::ask::produce::{revoke_key, GrantPlacement, KeyRevocation};
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let store = &ps[0].engine;
    let dir = store.federation_directory();
    let now = now_ms();
    let at = u64::try_from(now).unwrap() - 1_000;
    let later = now + 3 * DAY_MS;
    let of_a = a_phone_of(&ps[0], store, dsn, at).await;
    let of_b = a_phone_of(&ps[1], store, dsn, at).await;
    let mut items = Vec::new();
    for i in 1..=3 {
        items.push(r.message(at + i).await);
    }
    let voted_on = r.report(2, &items[0], &[], at + 10).await;
    let a = act(&r.group, &r.head, at + 11);
    let vote = moderation_ballot(&of_b.pen, &a, &voted_on.0, "for").unwrap();
    let vote = r.put(&of_b, &vote).await;
    let theirs = r.flag(&of_b, &items[1], &[], "reported", at + 12);
    let theirs = r.put(&of_b, &theirs).await;
    let kept_on = r.report(2, &items[2], &[], at + 13).await;
    let kept = moderator_keep(&of_a.pen, &a, &kept_on.0).unwrap();
    let kept = r.put(&of_a, &kept).await;

    let reads = async |when: &str| {
        for (report, want) in [
            (voted_on, ReportState::Gated),
            (theirs, ReportState::Removed),
            (kept_on, ReportState::Keep),
        ] {
            assert_eq!(r.state(&report, later).await, want, "{when}");
        }
        let gone = page(&ps[0], &r.gid, &items[1], &ps[2], later).await;
        assert!(
            matches!(&gone, PageItem::Held { classes, .. } if classes.is_empty()),
            "{when}: the page says what the report says: {gone:?}"
        );
        let open = open_reports(dir.as_ref(), &r.gid, now).await.expect("read");
        let open: BTreeSet<RowId> = open.open.iter().map(|o| o.report).collect();
        assert_eq!(open, BTreeSet::from([voted_on, theirs]), "{when}");
        let did = acts_of_holder(dir.as_ref(), &r.gid, &ps[0].pen.iss).await;
        assert_eq!(did.expect("read"), [kept], "{when}");
    };
    reads("the phones are on their lists").await;
    for (phone, did) in [(&of_a, vec![kept]), (&of_b, vec![vote, theirs])] {
        let key = ciris_verify_core::edition2::identity_ref(&phone.pen.kid);
        let did: Vec<[u8; 32]> = did.iter().map(|r| r.0).collect();
        let end = KeyRevocation {
            revoked_key: &key,
            revoked_after_ms: None,
            placement: GrantPlacement::Federation,
            cites: &did,
            trusted_through: &[],
            asserted_at_ms: at + 20,
        };
        r.put(phone, &revoke_key(&phone.pen, &end).unwrap()).await;
    }
    let seated = ciris_persist::ask::seats::person_keys(dir.as_ref(), &ps[1].pen.iss).await;
    assert_eq!(
        seated.expect("read"),
        BTreeSet::from([ps[1].pen.iss.clone()])
    );
    reads("the phones are off").await;
    let founding = dir.edition2_voices(&r.head).await.expect("held");
    let did = acts_of_holder(dir.as_ref(), &r.gid, &ps[0].pen.iss).await;
    let down = LayDown {
        group: &r.group,
        seated_by: &founding[0],
        duty: "moderate",
        heads: &[r.head],
        stands: &did.expect("read"),
        voice: RoomVoice::Public,
        asserted_at_ms: at + 30,
    };
    r.put(&ps[0], &lay_down(&ps[0].pen, &down).unwrap()).await;
    assert_eq!(r.state(&kept_on, later).await, ReportState::Keep);
}

/// v63.9.0 (REPORTS.md, R7) - rows about a report that name one nobody has. The reporter's
/// withdrawal stops no page: they do not stand by the report, whatever that row names. A keep
/// by somebody who was taken in and made a moderator after the report was made is waited for:
/// the item is not removed on a reading that missed it.
async fn an_answer_with_a_gap_body(dsn: &str) {
    use ciris_persist::ask::produce::{
        accept_invitation, counted_widening, duty_conferral, propose_member, DutyConferral,
        Proposal, VoiceEntries,
    };
    let ps = people(dsn, 5).await;
    let r = Reported::new(&ps[..4]).await;
    let (store, new) = (&ps[0].engine, &ps[4]);
    let now = now_ms();
    let at = u64::try_from(now).unwrap() - 1_000;
    let later = now + 3 * DAY_MS;
    let nobodys = RowId(fresh());

    let item = r.message(at).await;
    let report = sign(&ps[2], &r.flag(&ps[2], &item, &[], "reported", at + 1)).await;
    let id = put(store, &report).await;
    let back = Retraction {
        target_statement: &report,
        head: &nobodys.0,
        voice: RoomVoice::Public,
        asserted_at_ms: at + 2,
    };
    r.put(&ps[2], &content_withdraw(&ps[2].pen, &back).unwrap())
        .await;
    for t in [now, later] {
        assert_eq!(r.state(&id, t).await, ReportState::Open);
        assert_eq!(
            page(&ps[0], &r.gid, &item, &ps[1], t).await,
            PageItem::Shown
        );
    }

    let item = r.message(at + 3).await;
    let report = r.report(2, &item, &[], at + 4).await;
    let kind = GroupKind::Community;
    let voice = RoomVoice::Public;
    let ask = propose_member(
        &ps[0].pen,
        &new.pen.iss,
        &Proposal {
            kind,
            group: &r.group,
            head: &r.head.0,
            role: None,
            asserted_at_ms: at + 5,
            expires_at_ms: at + 900_000,
            voice,
            voice_entries: VoiceEntries::NoneCited,
        },
    );
    let ask = r.put(&ps[0], &ask.unwrap()).await;
    let yes = accept_invitation(&new.pen, kind, &r.group, &ask.0, None, &voice, &[], at + 6);
    let yes = r.put(new, &yes.unwrap()).await;
    let change = Change {
        kind,
        group: &r.group,
        member: &new.pen.iss,
        head: &r.head.0,
        further_heads: &[],
        effective_at_ms: at + 7,
        asserted_at_ms: at + 7,
        voice,
        voice_entries: VoiceEntries::NoneCited,
    };
    let wid = counted_widening(&ps[0].pen, &change, &yes.0, None, at + 7).unwrap();
    let wid = sign(&ps[0], &wid).await;
    let seated = put(store, &wid).await;
    for p in [1, 2] {
        let v = further_voice(&wid, &ps[p].pen).unwrap();
        r.put(&ps[p], &v).await;
    }
    let given = DutyConferral {
        delegate: &new.pen.iss,
        duty: "moderate",
        valid_until_ms: None,
        room: &r.group,
        head: &seated.0,
        asserted_at_ms: at + 8,
        voice_entries: VoiceEntries::NoneCited,
    };
    let given = sign(&ps[0], &duty_conferral(&ps[0].pen, &given).unwrap()).await;
    put(store, &given).await;
    r.put(new, &further_voice(&given, &new.pen).unwrap()).await;
    let dir = store.federation_directory();
    let holders = ciris_persist::ask::in_force::duty_holders(dir.as_ref(), &r.group).await;
    let holders = holders
        .expect("read")
        .remove("moderate")
        .unwrap_or_default();
    assert!(holders.contains(&new.pen.iss), "{holders:?}");

    assert_eq!(r.state(&report, later).await, ReportState::Removed);
    let kept = moderator_keep(&new.pen, &act(&r.group, &nobodys, at + 9), &report.0);
    r.put(new, &kept.unwrap()).await;
    let state = report_state(dir.as_ref(), &r.gid, &report, None, later).await;
    let waits = matches!(&state, Err(AskError::Waiting { lacks, .. }) if lacks.contains(&nobodys));
    assert!(waits, "{state:?}");
}

/// v63.9.0 (CC 4.5.13, R10) - two moderators keep the item on one report, one after the
/// other. A report that comes after the first of them alone is answered by the second.
async fn two_keeps_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let (group, head) = room_n(&ps, &[0, 1]).await;
    let r = Reported {
        ps: &ps,
        gid: group_id32(&group).expect("group id"),
        group,
        head,
    };
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let later = now + 3 * DAY_MS;
    let item = r.message(at).await;
    let first = r.report(2, &item, &[], at + 1).await;
    let mut kept = Vec::new();
    for p in [0, 1] {
        let k = moderator_keep(&ps[p].pen, &act(&r.group, &r.head, at + 2), &first.0);
        kept.push(r.put(&ps[p], &k.unwrap()).await);
    }
    for (i, one) in kept.iter().enumerate() {
        let after_one = r.report(2, &item, &[*one], at + 3 + i as u64).await;
        assert_eq!(r.state(&after_one, later).await, ReportState::Keep);
    }
    let after_both = r.report(2, &item, &kept, at + 5).await;
    assert_eq!(r.state(&after_both, now).await, ReportState::Open);
    assert_eq!(r.state(&after_both, later).await, ReportState::Removed);
}

/// v63.9.0 (REPORTS.md, R7) - a moderator's withhold names a roster change this node does
/// not hold yet. The node cannot say what the item is, so it neither shows it nor removes
/// it on a report. The same row by a member without the duty changes nothing.
async fn a_withhold_over_a_head_not_held_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let later = now + 3 * DAY_MS;
    let item = r.message(at).await;
    let report = r.report(2, &item, &[], at + 1).await;
    let newer = RowId(fresh());
    let withhold = |by: &Person| {
        let f = Flag {
            after: &[],
            item: &item.0,
            author: &ps[3].pen.iss,
            class: "infohazard",
        };
        content_class_flag(&by.pen, &act(&r.group, &newer, at + 2), &f).unwrap()
    };
    r.put(&ps[1], &withhold(&ps[1])).await;
    assert_eq!(
        page(&ps[0], &r.gid, &item, &ps[1], now).await,
        PageItem::Shown
    );
    assert_eq!(r.state(&report, later).await, ReportState::Removed);
    r.put(&ps[0], &withhold(&ps[0])).await;
    let got = page(&ps[0], &r.gid, &item, &ps[1], later).await;
    let rows = vec![newer];
    assert_eq!(got, PageItem::Undecided { rows: rows.clone() });
    let dir = ps[0].engine.federation_directory();
    let state = report_state(dir.as_ref(), &r.gid, &report, None, later).await;
    assert!(
        matches!(&state, Err(AskError::Waiting { lacks, .. }) if *lacks == rows),
        "{state:?}"
    );
}

/// v63.9.0 (REPORTS.md, R5) - a moderator takes a withhold back, and two members object to
/// it after that, naming the withdrawal. There is nothing left to lift: the item is plain.
async fn objected_to_after_it_was_taken_back_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let item = r.message(at).await;
    let withhold = sign(&ps[0], &r.flag(&ps[0], &item, &[], "infohazard", at + 1)).await;
    let w = put(&ps[0].engine, &withhold).await;
    let back = Retraction {
        target_statement: &withhold,
        head: &r.head.0,
        voice: RoomVoice::Public,
        asserted_at_ms: at + 2,
    };
    let back = r
        .put(&ps[0], &content_withdraw(&ps[0].pen, &back).unwrap())
        .await;
    for p in [1, 2] {
        // An objection names its act alone; the voice is where these name the withdrawal.
        let over = act_or_gap(&r.group, &back, &r.head, at + 3);
        let no = objection_raised(&ps[p].pen, &over, &w.0, None).unwrap();
        r.put(&ps[p], &no).await;
    }
    let dir = ps[0].engine.federation_directory();
    let s = act_standing(dir.as_ref(), &r.gid, &w, now)
        .await
        .expect("read");
    assert_eq!(s.standing, Standing::Stands);
    assert!(s.objections.len() == 2 && s.objections.iter().all(|o| !o.counts));
    assert_eq!(
        page(&ps[0], &r.gid, &item, &ps[1], now).await,
        PageItem::Shown
    );
}

on_both!(
    sqlite_an_outsider_keeps_hides_and_removes_nothing,
    postgres_an_outsider_keeps_hides_and_removes_nothing,
    outsiders_body
);
on_both!(
    sqlite_a_report_taken_back_removes_nothing,
    postgres_a_report_taken_back_removes_nothing,
    a_report_taken_back_body
);

on_both!(
    sqlite_a_report_of_one_who_left_asks_nobody,
    postgres_a_report_of_one_who_left_asks_nobody,
    a_report_of_one_who_left_body
);
on_both!(
    sqlite_who_left_before_a_report_has_no_vote_on_it,
    postgres_who_left_before_a_report_has_no_vote_on_it,
    a_vote_after_leaving_body
);
on_both!(
    sqlite_a_report_beside_a_duty_given_up_stands,
    postgres_a_report_beside_a_duty_given_up_stands,
    a_report_beside_a_duty_given_up_body
);

on_both!(
    sqlite_what_was_decided_outlives_the_report,
    postgres_what_was_decided_outlives_the_report,
    what_was_decided_outlives_the_report_body
);

on_both!(
    sqlite_a_keep_outlives_its_moderator,
    postgres_a_keep_outlives_its_moderator,
    a_keep_outlives_its_moderator_body
);

on_both!(
    sqlite_a_moderator_seated_twice,
    postgres_a_moderator_seated_twice,
    a_moderator_seated_twice_body
);

on_both!(
    sqlite_a_vote_on_a_report_taken_back,
    postgres_a_vote_on_a_report_taken_back,
    a_vote_on_a_report_taken_back_body
);

on_both!(
    sqlite_what_a_phone_signed_is_its_persons,
    postgres_what_a_phone_signed_is_its_persons,
    what_a_phone_signed_body
);

on_both!(
    sqlite_an_answer_with_a_gap,
    postgres_an_answer_with_a_gap,
    an_answer_with_a_gap_body
);
on_both!(
    sqlite_each_keep_answers_the_reports_that_do_not_come_after_it,
    postgres_each_keep_answers_the_reports_that_do_not_come_after_it,
    two_keeps_body
);
on_both!(
    sqlite_a_moderators_withhold_over_a_head_not_held_is_waited_for,
    postgres_a_moderators_withhold_over_a_head_not_held_is_waited_for,
    a_withhold_over_a_head_not_held_body
);
on_both!(
    sqlite_an_objection_after_the_withdrawal_lifts_nothing,
    postgres_an_objection_after_the_withdrawal_lifts_nothing,
    objected_to_after_it_was_taken_back_body
);
on_both!(
    sqlite_several_reports_of_one_item_are_one_question,
    postgres_several_reports_of_one_item_are_one_question,
    several_reports_body
);
on_both!(
    sqlite_a_moderators_keep_outlives_the_seat,
    postgres_a_moderators_keep_outlives_the_seat,
    moderators_keep_body
);
on_both!(
    sqlite_a_lifted_item_is_never_plain_again,
    postgres_a_lifted_item_is_never_plain_again,
    lifted_then_taken_back_body
);

/// v63.7.0 (CC 3.1.9.2; CIRISPersist#1369) - person 0 holds `slash`. While its
/// quarantine of person 2 in a room stands, no peer is served what 2 wrote in
/// THAT room, neither rows nor a blob only 2's row names. A marker by a member
/// without the duty withholds nothing; 2's rows in another room, its key record and
/// the quarantine row itself still go; a release brings everything back.
async fn quarantine_body(dsn: &str) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    use ciris_persist::ask::blobs::may_offer_blob;
    use ciris_persist::ask::produce::{file_row, FileAddress, FileBody};
    use ciris_persist::present::k5::copy::{LinkFacts, Want};
    use ciris_persist::present::k5::planes::LinkShaping;
    use sha2::Digest as _;
    let ps = people(dsn, 4).await;
    let (a, b, c, d) = (&ps[0], &ps[1], &ps[2], &ps[3]);
    let dir = a.engine.federation_directory();
    let dir = dir.as_ref();
    let (group, head) = room_n(&ps, &[0]).await;
    let (other, other_head) = room_n(&ps, &[0]).await;
    let say = |by: &Person, group: &str, head: &RowId, at: u64| {
        let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(at))]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        };
        content_row(&by.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft
    };
    let of_c = put(&a.engine, &sign(c, &say(c, &group, &head, 1500)).await).await;
    let of_d = put(&a.engine, &sign(d, &say(d, &group, &head, 1500)).await).await;
    let elsewhere = put(
        &a.engine,
        &sign(c, &say(c, &other, &other_head, 1500)).await,
    )
    .await;
    // A file of c's, and one of d's over other bytes.
    let file = |by: &Person, fill: u8| {
        let mut bytes = vec![fill; 20_000];
        // Of this run alone: an earlier run on the same database left rows about its own files.
        bytes[..32].copy_from_slice(&fresh());
        let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        let digest = format!("sha256:{}", hex::encode(sha));
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 1600,
        };
        let body = FileBody::Public {
            format: "text/plain",
            name: "f.txt",
            codec: None,
        };
        let row = file_row(
            &by.pen,
            FileAddress::Digest(&digest),
            20_000,
            None,
            &body,
            &facts,
        )
        .unwrap()
        .draft;
        (row, sha)
    };
    let (fc, c_sha) = file(c, 1);
    let (fd, d_sha) = file(d, 2);
    put(&a.engine, &sign(c, &fc).await).await;
    put(&a.engine, &sign(d, &fd).await).await;
    let link = LinkFacts {
        attributed: Some(b.pen.iss.clone()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: 20_000,
    };
    let offer = |sha: [u8; 32]| {
        let link = &link;
        async move {
            may_offer_blob(dir, &a.pen.iss, &b.pen.iss, &sha, link, true)
                .await
                .expect("offer")
                .word()
                .to_owned()
        }
    };
    let goes = |row: RowId, to: &Person| {
        let to = to.pen.iss.clone();
        async move { may_receive(dir, &row, &to).await.expect("audience") }
    };
    let mut c_keys = Vec::new();
    for id in dir
        .edition2_rows_of_family("key:record")
        .await
        .expect("records")
    {
        use ciris_persist::ask::rows::{load_row, Loaded};
        if let Ok(Loaded::Row(r)) = load_row(dir, &id).await {
            if r.sub == c.pen.iss {
                c_keys.push(id);
            }
        }
    }
    assert_eq!(c_keys.len(), 1);
    let (blob_c, blob_d) = (offer(c_sha).await, offer(d_sha).await);
    assert_ne!(blob_c, "no_file_row");
    let all_go = || async {
        for row in [of_c, of_d, elsewhere, c_keys[0]] {
            assert_eq!(goes(row, b).await, MayReceive::Yes);
        }
        assert_eq!(offer(c_sha).await, blob_c);
        assert_eq!(offer(d_sha).await, blob_d);
    };
    all_go().await;
    // d holds no duty: its marker withholds nothing.
    let no = quarantine_withhold(&d.pen, &act(&group, &head, 2000), &c.pen.iss).unwrap();
    put(&a.engine, &sign(d, &no).await).await;
    all_go().await;

    let mark = quarantine_withhold(&a.pen, &act(&group, &head, 2100), &c.pen.iss).unwrap();
    let mark = sign(a, &mark).await;
    let mark_id = put(&a.engine, &mark).await;
    for to in [b, c, d] {
        assert_eq!(goes(of_c, to).await, MayReceive::No, "toward every peer");
    }
    assert_eq!(offer(c_sha).await, "no_file_row");
    for row in [of_d, elsewhere, c_keys[0], mark_id] {
        assert_eq!(goes(row, b).await, MayReceive::Yes);
    }
    assert_eq!(offer(d_sha).await, blob_d);
    // c leaves the room: the resignation still goes out.
    let bye = ciris_persist::ask::produce::resign(
        &c.pen,
        GroupKind::Community,
        &group,
        &ciris_persist::ask::produce::ResignRefs::PublicRoom {
            head: &head.0,
            voice: None,
            cites: &[],
            trusted_through: &[],
        },
        None,
        2200,
    )
    .unwrap();
    let bye = put(&a.engine, &sign(c, &bye).await).await;
    assert_eq!(goes(bye, b).await, MayReceive::Yes);
    assert_eq!(goes(of_c, b).await, MayReceive::No);

    // c is gone; what was written ABOUT it while it was a member still goes.
    let about = content_class_flag(
        &a.pen,
        &act(&group, &head, 2250),
        &Flag {
            after: &[],
            item: &of_c.0,
            author: &c.pen.iss,
            class: "infohazard",
        },
    )
    .unwrap();
    let about = put(&a.engine, &sign(a, &about).await).await;
    assert_eq!(goes(about, b).await, MayReceive::Yes);
    assert_eq!(goes(mark_id, b).await, MayReceive::Yes);
    let freed = quarantine_release(&a.pen, &act(&group, &head, 2300), &c.pen.iss, &mark).unwrap();
    let freed = put(&a.engine, &sign(a, &freed).await).await;
    assert_eq!(goes(freed, b).await, MayReceive::Yes);
    all_go().await;
}

on_both!(
    sqlite_a_quarantine_keeps_the_members_rows_from_every_peer,
    postgres_a_quarantine_keeps_the_members_rows_from_every_peer,
    quarantine_body
);

/// v63.6.2 (CC 5.2) - whom a row names is judged by the members at the head it
/// names. Person 2 leaves the room (and person 3 is removed); a moderator's hold on
/// their messages and a member's report of them, written while they were members,
/// still go to the members, and to nobody outside.
async fn about_former_members_body(dsn: &str) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    use ciris_persist::ask::produce::{resign, ResignRefs, VoiceEntries};
    let ps = people(dsn, 5).await;
    let (a, b, c, d, outside) = (&ps[0], &ps[1], &ps[2], &ps[3], &ps[4]);
    let dir = a.engine.federation_directory();
    let dir = dir.as_ref();
    let mut records = Vec::new();
    for id in dir
        .edition2_rows_of_family("key:record")
        .await
        .expect("records")
    {
        use ciris_persist::ask::rows::{load_row, Loaded};
        if let Ok(Loaded::Row(r)) = load_row(dir, &id).await {
            if r.sub == c.pen.iss {
                records.push(id);
            }
        }
    }
    let (group, head) = room_n(&ps[..4], &[0]).await;
    let mut about = Vec::new();
    for (i, by) in [c, d].into_iter().enumerate() {
        let at = 1500 + i as u64;
        let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(at))]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        };
        let msg = content_row(&by.pen, "chat:message:v1", &body, &facts)
            .unwrap()
            .draft;
        let item = put(&a.engine, &sign(by, &msg).await).await;
        for (who, class) in [(a, "infohazard"), (b, "reported")] {
            let f = content_class_flag(
                &who.pen,
                &act(&group, &head, 1600 + i as u64),
                &Flag {
                    after: &[],
                    item: &item.0,
                    author: &by.pen.iss,
                    class,
                },
            )
            .unwrap();
            about.push(put(&a.engine, &sign(who, &f).await).await);
        }
    }
    let goes = |row: RowId, to: &Person| {
        let to = to.pen.iss.clone();
        async move { may_receive(dir, &row, &to).await.expect("audience") }
    };
    for row in &about {
        assert_eq!(goes(*row, b).await, MayReceive::Yes);
        assert_eq!(goes(*row, outside).await, MayReceive::No);
    }
    let bye = resign(
        &c.pen,
        GroupKind::Community,
        &group,
        &ResignRefs::PublicRoom {
            head: &head.0,
            voice: None,
            cites: &[],
            trusted_through: &[],
        },
        None,
        2000,
    )
    .unwrap();
    put(&a.engine, &sign(c, &bye).await).await;
    let out = counted_removal(
        &a.pen,
        &Change {
            kind: GroupKind::Community,
            group: &group,
            member: &d.pen.iss,
            head: &head.0,
            further_heads: &[],
            effective_at_ms: 2100,
            asserted_at_ms: 2100,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        },
        2100,
        &[],
        None,
    )
    .unwrap();
    let out = sign(a, &out).await;
    put(&a.engine, &out).await;
    for by in [b, c] {
        let v = further_voice(&out, &by.pen).unwrap();
        put(&a.engine, &sign(by, &v).await).await;
    }
    for row in &about {
        assert_eq!(
            goes(*row, b).await,
            MayReceive::Yes,
            "still a member's to have"
        );
        assert_eq!(goes(*row, outside).await, MayReceive::No);
    }
}

on_both!(
    sqlite_a_row_about_a_former_member_goes_to_the_members,
    postgres_a_row_about_a_former_member_goes_to_the_members,
    about_former_members_body
);

/// v63.6.2 - what is read for a row about somebody who is no member is read once
/// and not for every peer, whether it is a yes or stays a no; and a no is not kept
/// once a voice lands that makes the person a member at that head.
async fn read_once_body(dsn: &str) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    use ciris_persist::ask::counters::counters;
    use ciris_persist::ask::produce::{
        accept_invitation, counted_widening, propose_member, resign, Proposal, ResignRefs,
        VoiceEntries,
    };
    let ps = people(dsn, 5).await;
    let (a, b, c, d, new) = (&ps[0], &ps[1], &ps[2], &ps[3], &ps[4]);
    let dir = a.engine.federation_directory();
    let dir = dir.as_ref();
    let (group, head) = room_n(&ps[..4], &[0]).await;
    let flag = |of: &Person, head: &RowId, at: u64| {
        content_class_flag(
            &a.pen,
            &act(&group, head, at),
            &Flag {
                after: &[],
                item: &head.0,
                author: &of.pen.iss,
                class: "infohazard",
            },
        )
        .unwrap()
    };
    let bye = resign(
        &c.pen,
        GroupKind::Community,
        &group,
        &ResignRefs::PublicRoom {
            head: &head.0,
            voice: None,
            cites: &[],
            trusted_through: &[],
        },
        None,
        1200,
    )
    .unwrap();
    // One voice of an admission that needs more.
    let prop = propose_member(
        &a.pen,
        &new.pen.iss,
        &Proposal {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            role: None,
            asserted_at_ms: 1300,
            expires_at_ms: 900_000,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        },
    )
    .unwrap();
    let prop = put(&a.engine, &sign(a, &prop).await).await;
    let yes = accept_invitation(
        &new.pen,
        GroupKind::Community,
        &group,
        &prop.0,
        None,
        &RoomVoice::Public,
        &[],
        1310,
    )
    .unwrap();
    let yes = put(&a.engine, &sign(new, &yes).await).await;
    let wid = counted_widening(
        &a.pen,
        &Change {
            kind: GroupKind::Community,
            group: &group,
            member: &new.pen.iss,
            head: &head.0,
            further_heads: &[],
            effective_at_ms: 1320,
            asserted_at_ms: 1320,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        },
        &yes.0,
        None,
        1320,
    )
    .unwrap();
    let wid = sign(a, &wid).await;
    let wid_id = put(&a.engine, &wid).await;
    let about_c = put(&a.engine, &sign(a, &flag(c, &head, 1400)).await).await;
    let about_new = put(&a.engine, &sign(a, &flag(new, &wid_id, 1410)).await).await;
    put(&a.engine, &sign(c, &bye).await).await;

    let ask = |row: RowId, to: &Person| {
        let to = to.pen.iss.clone();
        async move { may_receive(dir, &row, &to).await.expect("audience") }
    };
    let refused = |m: &MayReceive| matches!(m, MayReceive::Undecided { .. });
    assert_eq!(ask(about_c, b).await, MayReceive::Yes);
    let no = ask(about_new, b).await;
    assert!(refused(&no), "not admitted yet: {no:?}");
    // Asked again for others, and after a message has landed.
    for landed in [false, true] {
        if landed {
            let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("a".into()))]);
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
            let msg = content_row(&b.pen, "chat:message:v1", &body, &facts).unwrap();
            put(&a.engine, &sign(b, &msg.draft).await).await;
            // What every row of the room asks once.
            ask(about_c, a).await;
        }
        let before = counters().seat_gathers;
        for to in [a, b, d] {
            assert_eq!(ask(about_c, to).await, MayReceive::Yes);
            assert!(refused(&ask(about_new, to).await));
        }
        // The counter is the process's: other tests here may add some.
        println!(
            "PROBE landed {landed}: {} gathers",
            counters().seat_gathers - before
        );
    }
    // The missing voices land: the admission concludes, and the no is read again.
    for by in [b, d] {
        let v = further_voice(&wid, &by.pen).unwrap();
        put(&a.engine, &sign(by, &v).await).await;
    }
    assert_eq!(ask(about_new, b).await, MayReceive::Yes);
}

on_both!(
    sqlite_a_row_about_no_member_is_read_once,
    postgres_a_row_about_no_member_is_read_once,
    read_once_body
);

/// An agent that the room has seated has no vote on a report, though it is on a member's list.
async fn an_agents_ballot_body(dsn: &str) {
    use ciris_persist::ask::produce::{
        accept_invitation, counted_widening, propose_member, Proposal, VoiceEntries,
    };
    let now = now_ms();
    let at = u64::try_from(now).unwrap() - 2 * u64::try_from(DAY_MS).unwrap() - 10_000;
    let later = now + 3 * DAY_MS;
    let ps = people(dsn, 4).await;
    let r = Reported::new(&ps).await;
    let store = &ps[0].engine;
    let mut g = a_phone_of(&ps[1], store, dsn, at).await; // on person 1's list
    g.pen.iss = ciris_verify_core::edition2::identity_ref(&g.pen.kid); // it signs as itself
    let word = key_record_draft(&g.key, &["agent"], at + 1, None, None).unwrap();
    let word = r.put(&g, &word).await;
    let (kind, voice) = (GroupKind::Community, RoomVoice::Public);
    let ask = Proposal {
        kind,
        group: &r.group,
        head: &r.head.0,
        role: None,
        asserted_at_ms: at + 2,
        expires_at_ms: at + 900_000,
        voice,
        voice_entries: VoiceEntries::NoneCited,
    };
    let ask = propose_member(&ps[0].pen, &g.pen.iss, &ask).unwrap();
    let ask = r.put(&ps[0], &ask).await;
    let (group, own) = (&r.group, [word.0]);
    let yes = accept_invitation(&g.pen, kind, group, &ask.0, None, &voice, &own, at + 3);
    let yes = r.put(&g, &yes.unwrap()).await;
    let change = Change {
        kind,
        group,
        member: &g.pen.iss,
        head: &r.head.0,
        further_heads: &[],
        effective_at_ms: at + 4,
        asserted_at_ms: at + 4,
        voice,
        voice_entries: VoiceEntries::NoneCited,
    };
    let lets = counted_widening(&ps[0].pen, &change, &yes.0, None, at + 4).unwrap();
    let lets = sign(&ps[0], &lets).await;
    let seated = put(store, &lets).await;
    for p in [2, 3] {
        let more = further_voice(&lets, &ps[p].pen).unwrap();
        r.put(&ps[p], &more).await;
    }
    let r = Reported {
        ps: &ps,
        gid: r.gid,
        group: r.group.clone(),
        head: seated,
    };
    let item = r.message(at + 5).await;
    let report = r.report(2, &item, &[], at + 6).await;
    let a = act(&r.group, &r.head, at + 7);
    let vote = moderation_ballot(&g.pen, &a, &report.0, "for").unwrap();
    r.put(&g, &vote).await;
    let state = r.state(&report, later).await;
    assert_eq!(state, ReportState::Removed, "an agent has no vote");
}

/// Somebody who laid down their duty holds up no item's page by a flag that waits.
async fn a_former_moderators_gap_body(dsn: &str) {
    use ciris_persist::ask::elections::{lay_down, LayDown};
    let ps = people(dsn, 4).await;
    let (group, head) = room_n(&ps, &[0, 1]).await;
    let r = Reported {
        gid: group_id32(&group).expect("group id"),
        ps: &ps,
        group,
        head,
    };
    let dir = ps[0].engine.federation_directory();
    let at = u64::try_from(now_ms()).unwrap() - 1_000;
    let item = r.message(at).await;
    let founding = dir.edition2_voices(&r.head).await.expect("held").remove(0);
    let down = LayDown {
        group: &r.group,
        seated_by: &founding,
        duty: "moderate",
        heads: &[r.head],
        stands: &[],
        voice: RoomVoice::Public,
        asserted_at_ms: at + 1,
    };
    r.put(&ps[1], &lay_down(&ps[1].pen, &down).unwrap()).await;
    let unheld = RowId(fresh());
    let flag = content_class_flag(
        &ps[1].pen,
        &act_or_gap(&r.group, &unheld, &r.head, at + 2),
        &Flag {
            after: &[],
            item: &item.0,
            author: &ps[3].pen.iss,
            class: "infohazard",
        },
    );
    r.put(&ps[1], &flag.unwrap()).await;
    let read = content_class_flags(dir.as_ref(), &r.gid, &item).await;
    assert!(read.is_ok(), "{read:?}");
}

on_both!(
    sqlite_an_agent_has_no_vote_on_a_report,
    postgres_an_agent_has_no_vote_on_a_report,
    an_agents_ballot_body
);
on_both!(
    sqlite_a_former_moderators_gap_stops_no_page,
    postgres_a_former_moderators_gap_stops_no_page,
    a_former_moderators_gap_body
);
