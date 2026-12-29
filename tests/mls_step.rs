//! v62.0.5 — the MLS step on the frozen pair (Kernel 0.6.21, CC pre14): a
//! room's roster states its MLS group; the last-resort KeyPackage is served
//! through the Kernel's `key_package_served`; a Welcome counts only through
//! the Kernel's `welcome_counts`; a JOINER node (holding the Welcome's Commit
//! onward, none before) reads standing, head and delta through the `_from`
//! forms with ALL its device keys in one call; the end-of-key producers
//! (`evict_device`, `revoke_key`, `resign`) name `trusted_through`, at most 64.
//! Both backends.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[path = "common/verdict_log.rs"]
mod verdict_log;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::mls::{MlsError, MlsGroup, MlsState, Trees};
use ciris_persist::ask::produce::mls::{
    commit, key_package, leaf_vouch, welcome, CommitFacts, CommitMls, KeyPackageFacts,
    LeafVouchFacts, MlsRoom, VouchPlacement, WelcomeFacts,
};
use ciris_persist::ask::produce::{
    evict_device, found_room, further_voice, resign, revoke_key, roster_version, Eviction, Founder,
    Founding, GrantPlacement, GroupKind, KeyRevocation, Pen, RecordChange, ResignRefs, RoomVoice,
    RosterMember,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::erasable::with_disclosures;
use ciris_persist::present::k5::mls::CommitHead;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::collections::BTreeSet;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(seed: u8, dsn: &str) -> Person {
    verdict_log::init();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "mls-step").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("mls-step-{seed}"),
        Some(Arc::new(mldsa)),
        Some("mls-step".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

fn admitted(o: &StatementOutcome) -> RowId {
    match o {
        StatementOutcome::Row { row_id, .. } | StatementOutcome::KeyPlane { row_id, .. } => *row_id,
        other => panic!("the door did not admit the row: {other:?}"),
    }
}

fn welcome_message() -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Bytes(vec![7; 1120]),
        Value::Bytes(vec![9; 48]),
    ]))
}

const DAY: u64 = 86_400_000;

fn room_of(group: &str) -> MlsRoom<'_> {
    MlsRoom {
        kind: GroupKind::Community,
        group,
    }
}

/// Every admitted statement of the full node, by label, replayable onto a
/// joiner's store.
struct Feed(Vec<(&'static str, RowId, Vec<u8>)>);

impl Feed {
    fn bytes(&self, label: &str) -> Vec<&Vec<u8>> {
        self.0
            .iter()
            .filter(|(l, _, _)| *l == label)
            .map(|(_, _, b)| b)
            .collect()
    }
    fn id(&self, label: &str) -> RowId {
        self.0
            .iter()
            .find(|(l, _, _)| *l == label)
            .map(|(_, id, _)| *id)
            .unwrap_or_else(|| panic!("no row {label}"))
    }
}

/// A room of THREE founders (p, a, b), each leaf vouched, three KeyPackages,
/// and the Commits `c0 <- c1 (spends b's), c1b (spends a's second)` and the
/// deciding `d` naming both, with a Welcome to `b` at `c1` and one to `a` at
/// `c1b`. The full node is `p`'s store.
struct World {
    p: Person,
    a: Person,
    b: Person,
    group: String,
    gid: [u8; 32],
    head: [u8; 32],
    founding_payload: Vec<u8>,
    feed: Feed,
}

/// Sign `d` as `who`, admit it at `e`, and record it in the feed.
async fn admit(e: &Engine, who: &Person, label: &'static str, d: &Draft, feed: &mut Feed) -> RowId {
    let st = who.engine.sign_draft(d).await.expect("sign");
    let id = admitted(&e.put_edition2_statement(&st, None).await.expect(label));
    feed.0.push((label, id, st));
    id
}

#[allow(clippy::too_many_arguments)]
async fn commit_of(
    w: (&Person, &str, &[u8; 32]),
    label: &'static str,
    msg: &'static [u8],
    prev: Option<[u8; 32]>,
    further: Vec<[u8; 32]>,
    spends: Vec<[u8; 32]>,
    at: u64,
    feed: &mut Feed,
) -> [u8; 32] {
    let (p, group, head) = w;
    let d = commit(
        &p.pen,
        &CommitFacts {
            room: room_of(group),
            message: msg,
            head,
            prev: prev.as_ref(),
            further_heads: &[],
            further_prev: &further,
            spends: &spends,
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        },
    )
    .expect("commit draft");
    admit(&p.engine, p, label, &d, feed).await.0
}

async fn world(dsn: &str) -> World {
    let p = person(0xF1, dsn).await;
    let a = person(0xF2, dsn).await;
    let b = person(0xF3, dsn).await;
    let e = &p.engine;
    let mut feed = Feed(Vec::new());
    for (label, x) in [("rec_p", &p), ("rec_a", &a), ("rec_b", &b)] {
        let o = e
            .put_edition2_statement(&x.record, None)
            .await
            .expect("record");
        feed.0.push((label, admitted(&o), x.record.clone()));
    }
    let founders: Vec<Founder> = [&p, &a, &b]
        .iter()
        .map(|x| Founder {
            key: x.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = sha2::Sha256::digest(b"mls-step").into();
    let holder = [p.pen.iss.as_str()];
    let founded = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "mls step room",
            founders: &founders,
            duty_holders: &[("moderate", &holder)],
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fp = p.engine.sign_draft(&founded.draft).await.expect("p signs");
    let fa = a
        .engine
        .sign_draft(&further_voice(&fp, &a.pen).expect("voice"))
        .await
        .expect("a signs");
    let fb = b
        .engine
        .sign_draft(&further_voice(&fp, &b.pen).expect("voice"))
        .await
        .expect("b signs");
    let head = RowId::of_statement(&fp).unwrap().0;
    for (label, st) in [("found_p", &fp), ("found_a", &fa), ("found_b", &fb)] {
        let o = e.put_edition2_statement(st, None).await.expect(label);
        feed.0
            .push((label, RowId::of_statement(st).unwrap(), st.clone()));
        let _ = o;
    }
    let group = founded.group.clone();
    let gid = group_id32(&group).expect("group id");

    for (label, x, leaf) in [
        ("vouch_p", &p, [0x11u8; 32]),
        ("vouch_a", &a, [0x22u8; 32]),
        ("vouch_b", &b, [0x33u8; 32]),
    ] {
        let bd = leaf_vouch(
            &x.pen,
            &LeafVouchFacts {
                suite: 77,
                rooms: &[(&leaf[..], &group)],
                valid_from_ms: 500,
                valid_until_ms: 500 + 10 * DAY,
                placement: VouchPlacement::SelfCollective,
                voice: RoomVoice::Public,
                asserted_at_ms: 2_000,
            },
        )
        .expect("leaf_vouch draft");
        let signed = x.engine.sign_draft(&bd.draft).await.expect("sign vouch");
        let presented = with_disclosures(&signed, &bd.disclosures.disclosures).expect("present");
        let id = admitted(
            &e.put_edition2_statement(&presented, None)
                .await
                .expect("vouch"),
        );
        feed.0.push((label, id, presented));
    }
    for (label, x, msg, at) in [
        ("kp_a", &a, &b"kp-a"[..], 3_000u64),
        ("kp_b", &b, &b"kp-b"[..], 3_100),
        ("kp_a2", &a, &b"kp-a2"[..], 3_200),
    ] {
        let kp = key_package(
            &x.pen,
            &KeyPackageFacts {
                room: room_of(&group),
                message: msg,
                voice: RoomVoice::Public,
                suite: 77,
                last_resort: false,
                kem_xwing_pubkey: None,
                joined_at: None,
                asserted_at_ms: at,
            },
        )
        .expect("key_package draft");
        admit(e, x, label, &kp, &mut feed).await;
    }
    let kp = |l: &str| -> [u8; 32] { feed.id(l).0 };
    let (kp_a, kp_b, kp_a2) = (kp("kp_a"), kp("kp_b"), kp("kp_a2"));
    let ctx = (&p, group.as_str(), &head);
    let c0 = commit_of(
        ctx,
        "c0",
        b"commit-0",
        None,
        vec![],
        vec![kp_a],
        5_000,
        &mut feed,
    )
    .await;
    let c1 = commit_of(
        ctx,
        "c1",
        b"commit-1",
        Some(c0),
        vec![],
        vec![kp_b],
        6_000,
        &mut feed,
    )
    .await;
    let c1b = commit_of(
        ctx,
        "c1b",
        b"commit-1b",
        Some(c0),
        vec![],
        vec![kp_a2],
        6_100,
        &mut feed,
    )
    .await;
    let _d = commit_of(
        ctx,
        "d",
        b"commit-d",
        Some(c1),
        vec![c1b],
        vec![],
        7_000,
        &mut feed,
    )
    .await;
    for (label, joiner, cited) in [("w_b", &b, c1), ("w_a", &a, c1b)] {
        let w = welcome(
            &p.pen,
            &WelcomeFacts {
                member: &joiner.pen.iss,
                message: &welcome_message(),
                commit: &cited,
                voice: RoomVoice::Public,
                asserted_at_ms: 6_500,
            },
        )
        .expect("welcome draft");
        admit(e, &p, label, &w, &mut feed).await;
    }
    World {
        p,
        a,
        b,
        group,
        gid,
        head,
        founding_payload: founded.draft.payload.clone(),
        feed,
    }
}

fn state(w: &World) -> MlsState {
    state_without(w, &[])
}

/// The trees a reader holds, less the named Commits' (a joiner holds no tree
/// from before its join: the Commit rows are held, their trees are not).
fn state_without(w: &World, hidden: &[&str]) -> MlsState {
    let pab = vec![
        w.p.pen.iss.clone(),
        w.a.pen.iss.clone(),
        w.b.pen.iss.clone(),
    ];
    let pa = vec![w.p.pen.iss.clone(), w.a.pen.iss.clone()];
    MlsState {
        trees: [
            ("c0", pa.clone()),
            ("c1", pab.clone()),
            ("c1b", pa),
            ("d", pab),
        ]
        .into_iter()
        .filter(|(l, _)| !hidden.contains(l))
        .map(|(l, v)| (w.feed.id(l), v))
        .collect(),
        vouches: ["vouch_p", "vouch_a", "vouch_b"]
            .iter()
            .map(|l| w.feed.id(l))
            .collect(),
    }
}

/// A node that holds the room's rows and the Welcomes. (CC 5.1, pre16: a
/// Commit whose `prev` is unheld is PARKED at the door, and waiting until a
/// Welcome's Commit's `prev` rows are held is the DEVICE's duty, never a
/// read: so a joiner reads over the full history and its START is what
/// shadows the rest.)
async fn joiner(w: &World, dsn: &str) -> Person {
    let j = person(0xF9, dsn).await;
    for label in [
        "rec_p", "rec_a", "rec_b", "found_p", "found_a", "found_b", "vouch_p", "vouch_a",
        "vouch_b", "kp_a", "kp_b", "kp_a2", "c0", "c1", "c1b", "d", "w_b", "w_a",
    ] {
        for st in w.feed.bytes(label) {
            j.engine
                .put_edition2_statement(st, None)
                .await
                .unwrap_or_else(|e| panic!("joiner holds {label}: {e:?}"));
        }
    }
    j
}

// ── roster states its MLS group ────────────────────────────────────────────

async fn roster_states_mls(dsn: &str) {
    let w = world(dsn).await;
    let founding = w.feed.bytes("found_p")[0].clone();
    let payload = cde::decode(&w.founding_payload).expect("the founding payload");
    let mls = payload.get_text("mls").expect("the founding states `mls`");
    assert_eq!(mls.get_text("gen").and_then(Value::as_u64), Some(0));
    assert_eq!(mls.get_text("suite").and_then(Value::as_u64), Some(77));
    // a later version restates it from its head
    let members: Vec<RosterMember> = [&w.p, &w.a, &w.b]
        .iter()
        .map(|x| RosterMember {
            key: x.pen.iss.clone(),
            joined_at_ms: 1_000,
            role: None,
        })
        .collect();
    let v2 = roster_version(
        &w.p.pen,
        &RecordChange {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            mls: None,
            past: &[],
            head_statement: &founding,
            members: &members,
            name: Some("renamed"),
            consensus_protocol: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 9_000,
        },
    );
    let d = v2.expect("roster_version");
    let p2 = cde::decode(&d.payload).expect("payload");
    assert_eq!(
        p2.get_text("mls"),
        Some(mls),
        "a later version carries `mls`"
    );
    // the table refuses a roster with no `mls`, and one with another suite
    let mut m = payload.as_map().expect("map").to_vec();
    let check = |m: Vec<(Value, Value)>| {
        ciris_persist::federation::edition2::payloads::check_by_id(
            "group:roster",
            "scores",
            &Value::Map(m),
        )
        .map_err(|e| e.to_string())
    };
    let bare: Vec<(Value, Value)> = m
        .iter()
        .filter(|(k, _)| k.as_text() != Some("mls"))
        .cloned()
        .collect();
    assert!(
        check(bare).is_err(),
        "a roster version with no `mls` is refused"
    );
    for (k, v) in &mut m {
        if k.as_text() == Some("mls") {
            *v = Value::Map(vec![
                (Value::Text("gen".into()), Value::Uint(0)),
                (Value::Text("suite".into()), Value::Uint(76)),
            ]);
        }
    }
    assert!(check(m).is_err(), "suite 76 is refused");
}

// ── last_resort: served through the Kernel ─────────────────────────────────

async fn last_resort_is_served_through_the_kernel(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    let st = state(&w);
    let t = Trees::Stated(&st);
    // c0 (standing) spends kp_a: spent, withheld; kp_b / kp_a2 are spent by c1/c1b
    let lr = key_package(
        &w.a.pen,
        &KeyPackageFacts {
            room: room_of(&w.group),
            message: b"kp-last-resort",
            voice: RoomVoice::Public,
            suite: 77,
            last_resort: true,
            kem_xwing_pubkey: None,
            joined_at: None,
            asserted_at_ms: 3_300,
        },
    )
    .expect("draft");
    let lr_st = w.a.engine.sign_draft(&lr).await.expect("sign");
    let lr_id = admitted(&e.put_edition2_statement(&lr_st, None).await.expect("door"));
    // every other KeyPackage of `a` is spent: the last-resort one is served
    assert!(
        !e.mls_key_package_servable(&w.feed.id("kp_a"), t)
            .await
            .expect("gate"),
        "a spent package is withheld"
    );
    assert!(
        e.mls_key_package_servable(&lr_id, t).await.expect("gate"),
        "the last-resort package is served while no other package of the device is unspent"
    );
    // a Commit citing it does not spend it (consume-once exempts it)
    let c = commit(
        &w.p.pen,
        &CommitFacts {
            room: room_of(&w.group),
            message: b"commit-lr",
            head: &w.head,
            prev: Some(&w.feed.id("d").0),
            further_heads: &[],
            further_prev: &[],
            spends: &[lr_id.0],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 8_000,
        },
    )
    .expect("draft");
    let c_st = w.p.engine.sign_draft(&c).await.expect("sign");
    let c_id = admitted(&e.put_edition2_statement(&c_st, None).await.expect("door"));
    let mut st2 = st.clone();
    st2.trees.insert(
        c_id,
        vec![
            w.p.pen.iss.clone(),
            w.a.pen.iss.clone(),
            w.b.pen.iss.clone(),
        ],
    );
    let t2 = Trees::Stated(&st2);
    assert!(e
        .mls_branch_standing(&w.gid, &[], &c_id, t2)
        .await
        .expect("read"));
    assert!(
        e.mls_key_package_spent_by(&w.gid, &lr_id, t2)
            .await
            .expect("read")
            .is_empty(),
        "a last-resort KeyPackage is never spent"
    );
    // a fresh unspent package of the same device: the last-resort one is withheld
    let fresh = key_package(
        &w.a.pen,
        &KeyPackageFacts {
            room: room_of(&w.group),
            message: b"kp-fresh",
            voice: RoomVoice::Public,
            suite: 77,
            last_resort: false,
            kem_xwing_pubkey: None,
            joined_at: None,
            asserted_at_ms: 8_100,
        },
    )
    .expect("draft");
    let f_st = w.a.engine.sign_draft(&fresh).await.expect("sign");
    let f_id = admitted(&e.put_edition2_statement(&f_st, None).await.expect("door"));
    assert!(e.mls_key_package_servable(&f_id, t2).await.expect("gate"));
    assert!(
        !e.mls_key_package_servable(&lr_id, t2).await.expect("gate"),
        "the last-resort package is withheld while another package of the device is unspent"
    );
}

// ── a Welcome counts only through the Kernel ───────────────────────────────

async fn welcome_counts_through_the_kernel(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    let st = state(&w);
    let t = Trees::Stated(&st);
    assert!(
        e.mls_welcome_counts(&w.feed.id("w_b"), t)
            .await
            .expect("read"),
        "the committer's Welcome to a seated joiner whose KeyPackage the Commit cites counts"
    );
    assert!(e
        .mls_welcome_counts(&w.feed.id("w_a"), t)
        .await
        .expect("read"));
    // a Welcome by someone who is not the Commit's signer does not count
    let off = welcome(
        &w.a.pen,
        &WelcomeFacts {
            member: &w.b.pen.iss,
            message: &welcome_message(),
            commit: &w.feed.id("c1").0,
            voice: RoomVoice::Public,
            asserted_at_ms: 6_600,
        },
    )
    .expect("draft");
    let off_st = w.a.engine.sign_draft(&off).await.expect("sign");
    let off_id = admitted(&e.put_edition2_statement(&off_st, None).await.expect("door"));
    assert!(
        !e.mls_welcome_counts(&off_id, t).await.expect("read"),
        "a Welcome not signed by the Commit's signer does not count"
    );
    // a Welcome to a joiner the cited Commit cites no KeyPackage of does not count
    let nokp = welcome(
        &w.p.pen,
        &WelcomeFacts {
            member: &w.b.pen.iss,
            message: &welcome_message(),
            commit: &w.feed.id("c0").0,
            voice: RoomVoice::Public,
            asserted_at_ms: 6_700,
        },
    )
    .expect("draft");
    let nokp_st = w.p.engine.sign_draft(&nokp).await.expect("sign");
    let nokp_id = admitted(
        &e.put_edition2_statement(&nokp_st, None)
            .await
            .expect("door"),
    );
    assert!(
        !e.mls_welcome_counts(&nokp_id, t).await.expect("read"),
        "c0 cites no KeyPackage signed by b: the Welcome does not count"
    );
    // over no stated tree nothing stands: the Welcome does not count
    assert!(!e
        .mls_welcome_counts(&w.feed.id("w_b"), Trees::Unstated)
        .await
        .expect("read"));
    // a Welcome that arrives before its Commit WAITS on it
    let ghost = RowId([0x5Au8; 32]);
    let early = welcome(
        &w.p.pen,
        &WelcomeFacts {
            member: &w.b.pen.iss,
            message: &welcome_message(),
            commit: &ghost.0,
            voice: RoomVoice::Public,
            asserted_at_ms: 6_800,
        },
    )
    .expect("draft");
    let early_st = w.p.engine.sign_draft(&early).await.expect("sign");
    // its Commit is not held, so the door parks the row (it WAITS)
    let early_id = match e
        .put_edition2_statement(&early_st, None)
        .await
        .expect("door")
    {
        StatementOutcome::Pending { row_id, .. } => row_id,
        other => panic!("a Welcome ahead of its Commit is parked: {other:?}"),
    };
    match e.mls_welcome_counts(&early_id, t).await {
        Err(MlsError::Waiting(r)) => assert_eq!(r, ghost, "it waits on its Commit"),
        other => panic!("a Welcome ahead of its Commit waits: {other:?}"),
    }
}

// ── the joiner's reading, ALL device keys in one call ──────────────────────

async fn a_joiner_reads_from_its_welcome(dsn: &str, dsn2: &str) {
    let w = world(dsn).await;
    let j = joiner(&w, dsn2).await;
    let e = &j.engine;
    let (c0, c1, c1b, d) = (
        w.feed.id("c0"),
        w.feed.id("c1"),
        w.feed.id("c1b"),
        w.feed.id("d"),
    );
    // the joiner holds c0's row (CC 5.1: the device waits for the Commit's
    // `prev` rows) but no tree of it: the Welcome starts it at c1.
    let st = state_without(&w, &["c0"]);
    let t = Trees::Stated(&st);
    let (b, a) = (w.b.pen.iss.clone(), w.a.pen.iss.clone());
    let _ = c0;

    // PLAIN reading (no device keys): no start, so c1's predecessor c0 (no
    // tree) does not stand and nothing after it does.
    assert!(
        !e.mls_branch_standing(&w.gid, &[], &c1, t)
            .await
            .expect("read"),
        "plain: no start, and c0 stands on no tree: c1 does not stand"
    );
    assert_eq!(
        e.mls_commit_head(&w.gid, &[], MlsGroup::Chat { gen: 0 }, t)
            .await
            .expect("head"),
        CommitHead::Empty,
        "plain: nothing stands"
    );

    // b's device: its Welcome cites c1, so c1 is a start and stands, and it
    // is the head (c1b and d do not stand for b alone).
    assert!(e
        .mls_branch_standing(&w.gid, std::slice::from_ref(&b), &c1, t)
        .await
        .expect("read"));
    assert_eq!(
        e.mls_commit_head(
            &w.gid,
            std::slice::from_ref(&b),
            MlsGroup::Chat { gen: 0 },
            t
        )
        .await
        .expect("head"),
        CommitHead::One(c1)
    );
    let delta = e
        .mls_commit_delta(&w.gid, std::slice::from_ref(&b), &c1, t)
        .await
        .expect("delta");
    // Kernel 0.6.22 `commit_delta_from`: "a start whose `prev` is not held"
    // reads from its own tree. Here `prev` (c0) IS held (the door parks a
    // Commit whose `prev` is unheld, so persist cannot present one that is
    // not; waiting for it is the device's duty), so the delta is the plain
    // `commit_delta`: c0 states no tree for this reader, so it adds none.
    // WITNESS CHANGED (named): it asserted the own-tree delta of 0.6.21.
    assert!(delta.adds.is_empty(), "{:?}", delta.adds);
    assert!(delta.removes.is_empty());
    // a's device alone: c1b is its start; d (which names c1 too) does not stand
    assert_eq!(
        e.mls_commit_head(
            &w.gid,
            std::slice::from_ref(&a),
            MlsGroup::Chat { gen: 0 },
            t
        )
        .await
        .expect("head"),
        CommitHead::One(c1b)
    );
    assert!(!e
        .mls_branch_standing(&w.gid, std::slice::from_ref(&b), &d, t)
        .await
        .expect("read"));
    // the starts themselves (Kernel `welcome_starts`, exposed as an Engine read)
    assert!(e
        .mls_welcome_starts(&w.gid, &[], t)
        .await
        .expect("starts")
        .is_empty());
    assert_eq!(
        e.mls_welcome_starts(&w.gid, std::slice::from_ref(&b), t)
            .await
            .expect("starts"),
        BTreeSet::from([c1])
    );
    assert_eq!(
        e.mls_welcome_starts(&w.gid, std::slice::from_ref(&a), t)
            .await
            .expect("starts"),
        BTreeSet::from([c1b])
    );
    assert_eq!(
        e.mls_welcome_starts(&w.gid, &[a.clone(), b.clone()], t)
            .await
            .expect("starts"),
        BTreeSet::from([c1, c1b])
    );
    // BOTH device keys in ONE call: d's branches reach two starts and it
    // stands only under the union
    assert!(e
        .mls_branch_standing(&w.gid, &[a.clone(), b.clone()], &d, t)
        .await
        .expect("read"));
    assert_eq!(
        e.mls_commit_head(&w.gid, &[a, b], MlsGroup::Chat { gen: 0 }, t)
            .await
            .expect("head"),
        CommitHead::One(d)
    );
}

// ── the end-of-key producers name trusted_through ──────────────────────────

async fn ends_name_trusted_through(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    let tips = e
        .trusted_through_of(&w.a.pen.iss)
        .await
        .expect("trusted_through_of");
    // a signed rows: its record, its further voice, its vouch, two KeyPackages (the rest it
    // signed after are tips: nothing of a's names another of a's)
    assert!(!tips.is_empty() && tips.len() <= 64);
    let signed_by_a: BTreeSet<RowId> = ["rec_a", "found_a", "vouch_a", "kp_a", "kp_a2"]
        .iter()
        .map(|l| w.feed.id(l))
        .collect();
    assert!(
        tips.iter().all(|t| signed_by_a.contains(t)),
        "only rows a signed: {tips:?}"
    );
    let tt: Vec<[u8; 32]> = tips.iter().map(|t| t.0).collect();

    // the eviction names them
    let ev = |tt: &[[u8; 32]]| {
        evict_device(
            &w.p.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &w.p.pen.iss,
                occurrence_key_id: &w.a.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: 9_000,
                effective_at_ms: 9_000,
                head: &w.head,
                further_heads: &[],
                cites: &[w.feed.id("rec_a").0],
                trusted_through: tt,
                asserted_at_ms: 9_000,
            },
        )
        .map_err(|e| e.to_string())
    };
    let d = ev(&tt).expect("evict_device with trusted_through");
    let p = cde::decode(&d.payload).expect("payload");
    let refs = p.get_text("refs").expect("refs");
    assert_eq!(
        refs.get_text("trusted_through")
            .and_then(Value::as_array)
            .map(<[Value]>::len),
        Some(tt.len())
    );
    // 64 are admitted at the draft; 65 are `trusted_through_too_many`
    let many: Vec<[u8; 32]> = (0u8..65).map(|i| [i; 32]).collect();
    assert!(ev(&many[..64]).is_ok());
    let err = ev(&many).expect_err("65 tips");
    assert!(
        err.contains("trusted_through_too_many"),
        "the token names the refusal: {err}"
    );
    // none states no `trusted_through`
    let none = ev(&[]).expect("draft");
    let pn = cde::decode(&none.payload).expect("payload");
    assert!(pn
        .get_text("refs")
        .and_then(|r| r.get_text("trusted_through"))
        .is_none());

    // the key revocation producer: a row of the key family, `sub` the revoked key
    let rv = revoke_key(
        &w.a.pen,
        &KeyRevocation {
            revoked_key: &w.a.pen.iss,
            revoked_after_ms: Some(8_000),
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &tt,
            asserted_at_ms: 9_100,
        },
    )
    .expect("revoke_key");
    let rv_st = w.a.engine.sign_draft(&rv).await.expect("sign");
    let rv_id = admitted(
        &e.put_edition2_statement(&rv_st, None)
            .await
            .expect("the door admits it"),
    );
    let rvp = cde::decode(&rv.payload).expect("payload");
    assert_eq!(
        rvp.get_text("refs")
            .and_then(|r| r.get_text("trusted_through"))
            .and_then(Value::as_array)
            .map(<[Value]>::len),
        Some(tt.len())
    );
    assert!(revoke_key(
        &w.a.pen,
        &KeyRevocation {
            revoked_key: &w.a.pen.iss,
            revoked_after_ms: None,
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &many,
            asserted_at_ms: 9_200,
        }
    )
    .is_err());
    let _ = rv_id;

    // the resignation names them, and a reason
    let b_voice =
        w.p.engine
            .mls_signer_voice(&w.b.pen.iss)
            .await
            .expect("voice")
            .expect("a roster key has a voice head");
    let r = resign(
        &w.b.pen,
        GroupKind::Community,
        &w.group,
        &ResignRefs::PublicRoom {
            head: &w.head,
            voice: &b_voice.head,
            voice_cites: &b_voice.cites,
            trusted_through: &tt,
        },
        Some(3),
        9_300,
    )
    .expect("resign");
    let rp = cde::decode(&r.payload).expect("payload");
    assert_eq!(rp.get_text("reason"), Some(&Value::Uint(3)));
    assert_eq!(
        rp.get_text("refs")
            .and_then(|r| r.get_text("trusted_through"))
            .and_then(Value::as_array)
            .map(<[Value]>::len),
        Some(tt.len())
    );
    assert!(resign(
        &w.b.pen,
        GroupKind::Community,
        &w.group,
        &ResignRefs::PublicRoom {
            head: &w.head,
            voice: &b_voice.head,
            voice_cites: &b_voice.cites,
            trusted_through: &many,
        },
        None,
        9_400,
    )
    .is_err());
}

// ── the voice head a roster key's MLS row names ────────────────────────────

async fn a_signer_voice_is_computed(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    // a person's own roster key: its voice is the roster head seating it (its
    // own key record, the roster's first head)
    let v = e.mls_signer_voice(&w.a.pen.iss).await.expect("voice");
    assert!(v.is_some(), "a roster key has a voice head");
    // a key in no roster (an agent, or a stranger) names none
    let stranger = person(0xFA, dsn).await;
    let none = e.mls_signer_voice(&stranger.pen.iss).await.expect("voice");
    assert!(none.is_none(), "a key in no roster names no voice");
    // the row names it, and the door admits a Commit that names it
    let voice = v.unwrap();
    let c = commit(
        &w.a.pen,
        &CommitFacts {
            room: room_of(&w.group),
            message: b"commit-voiced",
            head: &w.head,
            prev: Some(&w.feed.id("d").0),
            further_heads: &[],
            further_prev: &[],
            spends: &[],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: voice.room_voice(),
            asserted_at_ms: 8_500,
        },
    )
    .expect("draft");
    let pl = cde::decode(&c.payload).expect("payload");
    assert!(pl
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .and_then(|a| a.get_text("voice"))
        .is_some());
    let st = w.a.engine.sign_draft(&c).await.expect("sign");
    admitted(
        &e.put_edition2_statement(&st, None)
            .await
            .expect("the door admits a voiced Commit"),
    );
}

macro_rules! both {
    ($name:ident, $f:ident) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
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

macro_rules! both_two_stores {
    ($name:ident, $f:ident) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
                $f("sqlite::memory:", "sqlite::memory:").await;
            }
            #[cfg(feature = "postgres")]
            #[tokio::test(flavor = "multi_thread")]
            async fn postgres() {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                let (dsn2, _, name2) = fresh_pg::fresh_pg().await.expect("second store");
                $f(&dsn, &dsn2).await;
                fresh_pg::drop_pg(&base, &name).await;
                fresh_pg::drop_pg(&base, &name2).await;
            }
        }
    };
}

// ── the KeyPackage's joined-at cite (CC 5.1) ───────────────────────────────

fn kp_cite(w: &World, joined: Option<&[u8; 32]>, at: u64) -> Draft {
    key_package(
        &w.a.pen,
        &KeyPackageFacts {
            room: room_of(&w.group),
            message: b"kp-with-cite",
            voice: RoomVoice::Public,
            suite: 77,
            last_resort: false,
            kem_xwing_pubkey: None,
            joined_at: joined,
            asserted_at_ms: at,
        },
    )
    .expect("draft")
}

async fn key_package_cites_the_commit_it_joined_at(dsn: &str) {
    use ciris_persist::present::k5::Row;
    let w = world(dsn).await;
    let e = &w.p.engine;
    let (c1, kp_b) = (w.feed.id("c1"), w.feed.id("kp_b"));
    let dir = e.federation_directory();

    // no cite: admitted (the existing KeyPackages)
    let none = kp_cite(&w, None, 3_400);
    let none_st = w.a.engine.sign_draft(&none).await.expect("sign");
    admitted(
        &e.put_edition2_statement(&none_st, None)
            .await
            .expect("door"),
    );

    // one Commit cite: produced, admitted, and the Commit is a PARENT edge
    let one = kp_cite(&w, Some(&c1.0), 3_500);
    let one_st = w.a.engine.sign_draft(&one).await.expect("sign");
    let one_id = admitted(&e.put_edition2_statement(&one_st, None).await.expect("door"));
    let cr = ciris_persist::ask::seats::concluded_room_with(dir.as_ref(), &w.gid, vec![one_id, c1])
        .await
        .expect("the room presents the KeyPackage and its Commit");
    let p = cr
        .presented()
        .rows()
        .iter()
        .find(|r| r.id == one_id)
        .expect("the KeyPackage is presented");
    // The Kernel's graph is the rows' `names` (every id a row's refs name):
    // the cite is an edge, so the Commit is in the KeyPackage's causal past.
    assert!(
        p.names().contains(&c1),
        "the cited Commit is in the KeyPackage's causal past: {:?}",
        p.names()
    );

    // a cite of a row that is NOT a Commit is ADMITTED and closes nothing
    let other = kp_cite(&w, Some(&kp_b.0), 3_600);
    let other_st = w.a.engine.sign_draft(&other).await.expect("sign");
    admitted(
        &e.put_edition2_statement(&other_st, None)
            .await
            .expect("door"),
    );

    // a cite of a Commit this node does not hold WAITS
    let ghost = [0x5Au8; 32];
    let wait = kp_cite(&w, Some(&ghost), 3_700);
    let wait_st = w.a.engine.sign_draft(&wait).await.expect("sign");
    match e
        .put_edition2_statement(&wait_st, None)
        .await
        .expect("door")
    {
        StatementOutcome::Pending { .. } => {}
        o => panic!("an unheld cite waits: {o:?}"),
    }

    // TWO cites: a shape fault Verify's door refuses (`edition2_payload_invalid:refs`)
    let mut payload = cde::decode(&one.payload).expect("payload");
    let second = cde::decode(&kp_cite(&w, Some(&kp_b.0), 3_500).payload).expect("payload");
    let cites_of = |v: &Value| -> Value {
        v.get_text("refs")
            .and_then(|r| r.get_text("also"))
            .and_then(|a| a.get_text("cites"))
            .cloned()
            .expect("cites")
    };
    let (Value::Array(mut x), Value::Array(y)) = (cites_of(&payload), cites_of(&second)) else {
        panic!("cites are arrays")
    };
    x.extend(y);
    x.sort_by_key(cde::encode);
    fn set_cites(v: &mut Value, new: &Value) {
        if let Value::Map(m) = v {
            for (k, x) in m.iter_mut() {
                if k.as_text() == Some("cites") {
                    *x = new.clone();
                } else {
                    set_cites(x, new);
                }
            }
        }
    }
    set_cites(&mut payload, &Value::Array(x));
    let two = ciris_persist::federation::edition2::emit::draft_row(
        &w.a.pen.kid,
        &w.a.pen.iss,
        &w.a.pen.iss,
        "scores",
        "mls:key_package",
        &payload,
    )
    .expect("draft");
    let two_st = w.a.engine.sign_draft(&two).await.expect("sign");
    let err = e
        .put_edition2_statement(&two_st, None)
        .await
        .expect_err("two cites are refused");
    let text = format!("{err:?}");
    // persist surfaces Verify's `PayloadInvalid { member: "refs" }` (reason
    // `edition2_statement_invalid`; Verify's own token `edition2_payload_invalid:refs`)
    assert!(
        text.contains("PayloadInvalid") && text.contains("refs"),
        "{text}"
    );
}

both!(
    a_key_package_cites_the_commit_it_joined_at,
    key_package_cites_the_commit_it_joined_at
);

// ── a device's withdrawal of its leaf vouch (CC 5.1) ───────────────────────

async fn vouch_withdrawals_and_the_commit_that_follows_them(dsn: &str) {
    use ciris_persist::ask::mls::{MlsError, WITHDRAWAL_UNANSWERED};
    use ciris_persist::ask::produce::mls::leaf_vouch_withdrawal;
    use ciris_persist::present::k5::Row;
    let w = world(dsn).await;
    let e = &w.p.engine;
    let (a, b, pk) = (
        w.a.pen.iss.clone(),
        w.b.pen.iss.clone(),
        w.p.pen.iss.clone(),
    );
    let vouch_a = w.feed.bytes("vouch_a")[0].clone();
    let vouch_b = w.feed.bytes("vouch_b")[0].clone();
    let d = w.feed.id("d");
    let st = state(&w);
    let t = Trees::Stated(&st);
    let chat = MlsGroup::Chat { gen: 0 };

    // nothing withdrawn, nothing to cite
    assert!(e
        .mls_uncited_withdrawals(&w.gid, &[], chat, t)
        .await
        .expect("read")
        .is_empty());

    // b withdraws first (older), then a: both admitted (the guard is per device)
    let wb_d = e
        .mls_leaf_vouch_withdrawal(&w.b.pen, &vouch_b, room_of(&w.group), 7_900)
        .await
        .expect("b's withdrawal");
    let wb_st = w.b.engine.sign_draft(&wb_d).await.expect("sign");
    let wb = admitted(&e.put_edition2_statement(&wb_st, None).await.expect("door"));
    let wa_d = e
        .mls_leaf_vouch_withdrawal(&w.a.pen, &vouch_a, room_of(&w.group), 8_000)
        .await
        .expect("a's withdrawal");
    let wa_st = w.a.engine.sign_draft(&wa_d).await.expect("sign");
    let wa = admitted(&e.put_edition2_statement(&wa_st, None).await.expect("door"));

    // a second withdrawal while one is unanswered is refused with the token
    match e
        .mls_leaf_vouch_withdrawal(&w.a.pen, &vouch_a, room_of(&w.group), 8_100)
        .await
    {
        Err(MlsError::WithdrawalUnanswered(x)) => {
            assert_eq!(x, wa);
            assert!(MlsError::WithdrawalUnanswered(x)
                .to_string()
                .starts_with(WITHDRAWAL_UNANSWERED));
        }
        other => panic!("a second unanswered withdrawal is refused: {other:?}"),
    }

    // the committer's read: both, OLDEST FIRST, of devices in the tree
    let listed = e
        .mls_uncited_withdrawals(&w.gid, &[], chat, t)
        .await
        .expect("read");
    assert_eq!(
        listed
            .iter()
            .map(|x| (x.id, x.member.clone()))
            .collect::<Vec<_>>(),
        vec![(wb, b.clone()), (wa, a.clone())],
        "oldest first, member = the vouch's device"
    );
    // a device NOT in the tree is listed only where it is about to be Added
    let mut narrow = state(&w);
    narrow.trees.insert(d, vec![pk.clone()]);
    let tn = Trees::Stated(&narrow);
    assert!(e
        .mls_uncited_withdrawals(&w.gid, &[], chat, tn)
        .await
        .expect("read")
        .is_empty());
    let adding = e
        .mls_uncited_withdrawals(&w.gid, std::slice::from_ref(&a), chat, tn)
        .await
        .expect("read");
    assert_eq!(adding.iter().map(|x| x.id).collect::<Vec<_>>(), vec![wa]);

    // a Commit that follows them cites them: they are in its causal past
    let follow = commit(
        &w.p.pen,
        &CommitFacts {
            room: room_of(&w.group),
            message: b"commit-after-withdrawals",
            head: &w.head,
            prev: Some(&d.0),
            further_heads: &[],
            further_prev: &[],
            spends: &[],
            follows: &[wb.0, wa.0],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 9_000,
        },
    )
    .expect("draft");
    let fst = w.p.engine.sign_draft(&follow).await.expect("sign");
    let fid = admitted(&e.put_edition2_statement(&fst, None).await.expect("door"));
    let dir = e.federation_directory();
    let cr =
        ciris_persist::ask::seats::concluded_room_with(dir.as_ref(), &w.gid, vec![fid, wa, wb])
            .await
            .expect("present");
    let fr = cr
        .presented()
        .rows()
        .iter()
        .find(|r| r.id == fid)
        .expect("commit presented");
    assert!(
        fr.names().contains(&wa) && fr.names().contains(&wb),
        "the withdrawals are in the Commit's causal past: {:?}",
        fr.names()
    );
    // ... and the read drops them once cited
    let mut after = state(&w);
    // the Commit that follows two withdrawals carries neither leaf: its tree
    // is the one the Kernel lets stand over them
    after.trees.insert(fid, vec![pk.clone()]);
    let ta = Trees::Stated(&after);
    assert!(
        e.mls_uncited_withdrawals(&w.gid, std::slice::from_ref(&a), chat, ta)
            .await
            .expect("read")
            .is_empty(),
        "cited withdrawals are no longer listed"
    );
    // ... and a device whose withdrawal was answered may withdraw again
    e.mls_leaf_vouch_withdrawal(&w.a.pen, &vouch_a, room_of(&w.group), 9_500)
        .await
        .expect("answered: a may withdraw again");

    // REFUSALS. A signer that is not the vouch's device: the draft refuses.
    assert!(
        leaf_vouch_withdrawal(&w.p.pen, &vouch_a, room_of(&w.group), 9_600).is_err(),
        "p is not the device whose vouch it is"
    );
    // the vouch of another family is no target
    let not_a_vouch = w.feed.bytes("kp_a")[0].clone();
    assert!(leaf_vouch_withdrawal(&w.a.pen, &not_a_vouch, room_of(&w.group), 9_600).is_err());
    // the wrong scope at the door: a withdrawal placed at the vouch's own
    // scope (`self`), not the room's
    let wrong = ciris_persist::ask::produce::claim_withdraw(&w.a.pen, &vouch_a, None, 9_700)
        .expect("draft");
    let wrong_st = w.a.engine.sign_draft(&wrong).await.expect("sign");
    let wrong_out = e.put_edition2_statement(&wrong_st, None).await;
    // The door does NOT refuse it (Verify's tables give a `withdraws` no scope
    // rule; reported to the lead): it parks, and in no case does the
    // committer's read list a withdrawal that is not at the room's scope.
    assert!(wrong_out.is_ok(), "{wrong_out:?}");
    // A key that is not the vouch's device signs a withdrawal AT THE ROOM'S
    // scope: the door admits it (Verify gives a `withdraws` no signer rule;
    // ruled: no persist refusal), and it ends nothing: the committer's read
    // does not list it. The draft is a's valid one with p as author and
    // signer (a named fixture shape: no producer writes it).
    // Read on the branch the committer extends (63.1.0: only a Commit that
    // stands there answers a withdrawal): the tip `fid` and its tree.
    let tr = ta;
    let valid = leaf_vouch_withdrawal(&w.a.pen, &vouch_a, room_of(&w.group), 9_800).expect("a's");
    let Value::Map(mut members) = cde::decode(&valid.payload).expect("payload") else {
        panic!("a map")
    };
    for (k, v) in &mut members {
        if matches!(k, Value::Text(x) if x == "author") {
            *v = Value::Text(pk.clone());
        }
    }
    let by_p = ciris_persist::federation::edition2::emit::draft_row(
        &w.p.pen.kid,
        &w.p.pen.iss,
        &a,
        "withdraws",
        &ciris_persist::federation::edition2::emit::family_of_dimension(
            ciris_persist::ask::produce::mls::DIM_LEAF_VOUCH,
        )
        .expect("family"),
        &Value::Map(members),
    )
    .expect("p's draft");
    let by_p_st = w.p.engine.sign_draft(&by_p).await.expect("sign");
    let by_p_out = e.put_edition2_statement(&by_p_st, None).await;
    assert!(
        by_p_out.is_ok(),
        "the door admits another signer's withdrawal: {by_p_out:?}"
    );
    let listed = e
        .mls_uncited_withdrawals(&w.gid, std::slice::from_ref(&a), chat, tr)
        .await
        .expect("read");
    assert!(
        listed.iter().all(|x| x.signer == x.member),
        "a withdrawal by another key ends nothing and is not listed: {listed:?}"
    );
    assert!(
        listed.is_empty(),
        "p's withdrawal is the only uncited one held, and it is not listed: {listed:?}"
    );
}

/// `commit_parents` is every row the placed Commit names: head, prev,
/// further_prev, `refs.also.cites` (spends AND follows) and the voice head.
#[test]
fn commit_parents_are_every_row_the_commit_names() {
    use ciris_persist::ask::produce::mls::commit_parents;
    let pen = Pen {
        kid: [3; 32],
        iss: "urn:ietf:params:oauth:ckt:sha-256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
    };
    let (head, prev, fp, sp, fo1, fo2) = ([1; 32], [2; 32], [4; 32], [5; 32], [6; 32], [7; 32]);
    let vo = [8; 32];
    let f = CommitFacts {
        room: room_of("room-parents"),
        message: b"m",
        head: &head,
        prev: Some(&prev),
        further_heads: &[],
        further_prev: std::slice::from_ref(&fp),
        spends: std::slice::from_ref(&sp),
        follows: &[fo1, fo2],
        mls: CommitMls { gen: 0, suite: 77 },
        call: None,
        tree: None,
        voice: RoomVoice::Roster(&vo, &[]),
        asserted_at_ms: 1,
    };
    let want = [head, prev, fp, sp, fo1, fo2, vo].map(RowId).to_vec();
    assert_eq!(commit_parents(&f), want);
    // ... and they are exactly the row ids the produced Commit's refs carry
    let d = commit(&pen, &f).expect("draft");
    let Value::Map(m) = cde::decode(&d.payload).expect("payload") else {
        panic!("a map")
    };
    fn digests(v: &Value, out: &mut BTreeSet<[u8; 32]>) {
        match v {
            Value::Bytes(b) => {
                if let Ok(d) = <[u8; 32]>::try_from(b.as_slice()) {
                    out.insert(d);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| digests(x, out)),
            Value::Map(m) => m.iter().for_each(|(_, x)| digests(x, out)),
            Value::Tag(_, x) => digests(x, out),
            _ => {}
        }
    }
    let refs = m
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(x) if x == "refs"))
        .map(|(_, v)| v)
        .expect("refs");
    let mut got = BTreeSet::new();
    digests(refs, &mut got);
    let want_set: BTreeSet<[u8; 32]> = want.iter().map(|r| r.0).collect();
    assert_eq!(got, want_set, "the refs name exactly commit_parents");
}

both!(
    a_device_withdraws_its_leaf_vouch_and_a_commit_follows,
    vouch_withdrawals_and_the_commit_that_follows_them
);
// ── a person's second device withdraws its leaf vouch, as the person ───────

/// `a` has a second device `a2`, seated by `a`'s own occurrence row. `a2`
/// vouches its own leaf and withdraws it, signing as `a` (the 63.1 pen: `iss`
/// is the person, `kid` the device's key). The withdrawal is listed against the
/// vouch's device, an unanswered withdrawal of the first device does not block
/// it, and a key that only claims `a` ends nothing.
async fn a_second_device_withdraws_its_leaf_vouch(dsn: &str) {
    both_orders(dsn, false).await;
}

/// The same, the second device's withdrawal first: it does not block the
/// first device's.
async fn a_second_device_withdraws_its_leaf_vouch_first(dsn: &str) {
    both_orders(dsn, true).await;
}

async fn both_orders(dsn: &str, second_first: bool) {
    use ciris_persist::ask::produce::{
        key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind,
    };
    let w = world(dsn).await;
    let e = &w.p.engine;
    let a2 = person(0xF4, dsn).await;
    let stranger = person(0xF5, dsn).await;
    let as_a = |dev: &Person| Pen {
        kid: dev.pen.kid,
        iss: w.a.pen.iss.clone(),
    };
    // a2 is a device of a: its record issued by a, its seat added by a.
    let rec = key_record(&KeyRecord {
        key: &a2.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&w.a.pen.iss),
    })
    .expect("device record draft");
    let rec = a2.engine.sign_draft(&rec).await.expect("device signs");
    // The record is issued by `a`: the door holds it until the seat arrives.
    let rec_row = RowId::of_statement(&rec).expect("row id");
    e.put_edition2_statement(&rec, None).await.expect("record");
    let a_head = RowId::of_statement(&w.a.record).unwrap();
    let occ = occurrence(
        &w.a.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &w.a.pen.iss,
            occurrence_key_id: &a2.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_500,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &a_head.0,
            further_heads: &[],
            cites: &[rec_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_a = w.a.engine.sign_draft(&occ).await.expect("a signs");
    let by_a2 = a2
        .engine
        .sign_draft(&further_voice(&by_a, &a2.pen).expect("voice"))
        .await
        .expect("a2 signs");
    e.put_edition2_statement(&by_a, None).await.expect("seat");
    e.put_edition2_statement(&by_a2, None)
        .await
        .expect("seat voice");
    // The seat holds: a2 is a device of a.
    let dir = e.federation_directory();
    assert_eq!(
        ciris_persist::ask::seats::person_of_key(
            dir.as_ref(),
            &a2.pen.iss,
            ciris_persist::ask::seats::Reader::Everyone
        )
        .await
        .expect("person of key"),
        Some(w.a.pen.iss.clone()),
        "a2 is seated under a"
    );
    // a2's leaf vouch, signed as a.
    let leaf = [0x44u8; 32];
    let bd = leaf_vouch(
        &as_a(&a2),
        &LeafVouchFacts {
            suite: 77,
            rooms: &[(&leaf[..], &w.group)],
            valid_from_ms: 500,
            valid_until_ms: 500 + 10 * DAY,
            placement: VouchPlacement::SelfCollective,
            voice: RoomVoice::Public,
            asserted_at_ms: 2_600,
        },
    )
    .expect("leaf_vouch draft");
    let signed = a2.engine.sign_draft(&bd.draft).await.expect("sign vouch");
    let vouch2 = with_disclosures(&signed, &bd.disclosures.disclosures).expect("present");
    let v2 = admitted(
        &e.put_edition2_statement(&vouch2, None)
            .await
            .expect("vouch"),
    );
    let _ = v2;
    // One device's withdrawal is unanswered; the other device's is still drafted.
    let vouch_a = w.feed.bytes("vouch_a")[0].clone();
    let first_dev = |at: u64| {
        let (e, w, vouch_a) = (e, &w, &vouch_a);
        async move {
            let d = e
                .mls_leaf_vouch_withdrawal(&w.a.pen, vouch_a, room_of(&w.group), at)
                .await
                .expect("a's withdrawal");
            admitted(
                &e.put_edition2_statement(&w.a.engine.sign_draft(&d).await.expect("sign"), None)
                    .await
                    .expect("door"),
            )
        }
    };
    let second_dev = |at: u64| {
        let (e, a2, vouch2, as_a_pen, group) = (e, &a2, &vouch2, as_a(&a2), &w.group);
        async move {
            let d = e
                .mls_leaf_vouch_withdrawal(&as_a_pen, vouch2, room_of(group), at)
                .await
                .expect("one device's withdrawal is not blocked by the other's");
            admitted(
                &e.put_edition2_statement(&a2.engine.sign_draft(&d).await.expect("sign"), None)
                    .await
                    .expect("door"),
            )
        }
    };
    let (wa, w2) = if second_first {
        let w2 = second_dev(8_000).await;
        (first_dev(8_100).await, w2)
    } else {
        let wa = first_dev(8_000).await;
        (wa, second_dev(8_100).await)
    };
    // a key that only claims a: held, ends nothing
    let claim = ciris_persist::ask::produce::mls::leaf_vouch_withdrawal(
        &as_a(&stranger),
        &vouch_a,
        room_of(&w.group),
        8_200,
    )
    .expect("claim draft");
    let claim_st = stranger.engine.sign_draft(&claim).await.expect("sign");
    let claimed = e.put_edition2_statement(&claim_st, None).await;
    let claimed = claimed.ok().and_then(|o| match o {
        StatementOutcome::Row { row_id, .. } => Some(row_id),
        _ => None,
    });
    // the committer's read
    let mut st = state(&w);
    let d = w.feed.id("d");
    let a2_ref = a2.pen.iss.clone();
    let mut tree = st.trees.get(&d).cloned().unwrap_or_default();
    tree.push(a2_ref.clone());
    st.trees.insert(d, tree);
    let listed = e
        .mls_uncited_withdrawals(&w.gid, &[], MlsGroup::Chat { gen: 0 }, Trees::Stated(&st))
        .await
        .expect("read");
    let got: Vec<(RowId, String, String)> = listed
        .iter()
        .map(|x| (x.id, x.vouch_signer.clone(), x.signer.clone()))
        .collect();
    assert!(
        got.contains(&(w2, a2_ref.clone(), a2_ref.clone())),
        "the second device's withdrawal is listed against its own leaf: {got:?}"
    );
    assert!(
        got.iter().any(|(id, ..)| *id == wa),
        "the first device's withdrawal is listed: {got:?}"
    );
    if let Some(c) = claimed {
        assert!(
            !got.iter().any(|(id, ..)| *id == c),
            "a key that only claims the person ends nothing: {got:?}"
        );
    }
}

both!(
    a_second_device_withdraws_its_leaf_vouch_as_its_person,
    a_second_device_withdraws_its_leaf_vouch
);
both!(
    a_second_device_withdraws_its_leaf_vouch_before_the_first,
    a_second_device_withdraws_its_leaf_vouch_first
);

// ── a withdrawal is answered only on the branch the committer extends ──────

async fn an_answer_on_a_losing_fork_answers_nothing(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    let (a, b, pk) = (
        w.a.pen.iss.clone(),
        w.b.pen.iss.clone(),
        w.p.pen.iss.clone(),
    );
    let vouch_a = w.feed.bytes("vouch_a")[0].clone();
    let d = w.feed.id("d");
    let chat = MlsGroup::Chat { gen: 0 };
    let wa_d = e
        .mls_leaf_vouch_withdrawal(&w.a.pen, &vouch_a, room_of(&w.group), 8_000)
        .await
        .expect("a's withdrawal");
    let wa_st = w.a.engine.sign_draft(&wa_d).await.expect("sign");
    let wa = admitted(&e.put_edition2_statement(&wa_st, None).await.expect("door"));
    // two Commits over `d`: x cites the withdrawal, y does not
    let fork = |message: &'static [u8], follows: &[[u8; 32]]| {
        commit(
            &w.p.pen,
            &CommitFacts {
                room: room_of(&w.group),
                message,
                head: &w.head,
                prev: Some(&d.0),
                further_heads: &[],
                further_prev: &[],
                spends: &[],
                follows,
                mls: CommitMls { gen: 0, suite: 77 },
                call: None,
                tree: None,
                voice: RoomVoice::Public,
                asserted_at_ms: 9_000,
            },
        )
        .expect("draft")
    };
    let x_st =
        w.p.engine
            .sign_draft(&fork(b"fork-x", &[wa.0]))
            .await
            .expect("sign");
    let xid = admitted(&e.put_edition2_statement(&x_st, None).await.expect("door"));
    let y_st =
        w.p.engine
            .sign_draft(&fork(b"fork-y", &[]))
            .await
            .expect("sign");
    let yid = admitted(&e.put_edition2_statement(&y_st, None).await.expect("door"));
    let listed = |st: &MlsState| {
        let st = st.clone();
        async move {
            e.mls_uncited_withdrawals(&w.gid, &[], chat, Trees::Stated(&st))
                .await
                .expect("read")
                .iter()
                .map(|x| x.id)
                .collect::<Vec<_>>()
        }
    };
    // the committer extends y: x's tree is not the one it states
    let mut on_y = state(&w);
    on_y.trees
        .insert(yid, vec![pk.clone(), a.clone(), b.clone()]);
    assert_eq!(
        listed(&on_y).await,
        vec![wa],
        "a cite on the fork the committer does not extend answers nothing"
    );
    // the committer extends x: it cites the withdrawal and carries a's leaf no
    // more, so it stands and answers it
    let mut on_x = state(&w);
    on_x.trees.insert(xid, vec![pk.clone(), b.clone()]);
    assert_eq!(
        listed(&on_x).await,
        Vec::<RowId>::new(),
        "a cite on the branch the committer extends, that stands, answers it"
    );
}

both!(
    a_cite_on_a_losing_fork_does_not_answer_a_withdrawal,
    an_answer_on_a_losing_fork_answers_nothing
);

both!(the_roster_states_its_mls_group, roster_states_mls);
both!(
    a_last_resort_package_is_served_through_the_kernel,
    last_resort_is_served_through_the_kernel
);
both!(
    a_welcome_counts_only_through_the_kernel,
    welcome_counts_through_the_kernel
);
both_two_stores!(
    a_joiner_reads_from_its_welcome_with_all_its_keys,
    a_joiner_reads_from_its_welcome
);
both!(
    the_end_producers_name_trusted_through_at_most_64,
    ends_name_trusted_through
);
both!(
    a_signer_voice_is_computed_by_persist,
    a_signer_voice_is_computed
);

// ── a roster version's MLS group (5b) ──────────────────────────────────────

use ciris_persist::ask::produce::MlsGroupChange;

/// The next roster version of the world's room over `head`, for the three
/// founders, stating `mls` (`None` restates the head's) and checked against
/// `past`. The draft, or the producer's refusal text.
fn next_version(
    w: &World,
    head: &[u8],
    mls: Option<MlsGroupChange>,
    past: &[&[u8]],
    at: u64,
) -> Result<Draft, String> {
    let members: Vec<RosterMember> = [&w.p, &w.a, &w.b]
        .iter()
        .map(|x| RosterMember {
            key: x.pen.iss.clone(),
            joined_at_ms: 1_000,
            role: None,
        })
        .collect();
    roster_version(
        &w.p.pen,
        &RecordChange {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            mls,
            past,
            head_statement: head,
            members: &members,
            name: None,
            consensus_protocol: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        },
    )
    .map_err(|e| e.to_string())
}

fn mls_in(d: &Draft) -> (u64, u64) {
    let p = cde::decode(&d.payload).expect("payload");
    let m = p.get_text("mls").expect("states mls");
    (
        m.get_text("gen").and_then(Value::as_u64).unwrap(),
        m.get_text("suite").and_then(Value::as_u64).unwrap(),
    )
}

fn change(gen: u64, suite: u64) -> Option<MlsGroupChange> {
    Some(MlsGroupChange { gen, suite })
}

/// One test per rule. The founding states {0, 77}.
async fn roster_mls_rules(dsn: &str) {
    let w = world(dsn).await;
    let founding = w.feed.bytes("found_p")[0].clone();
    let refused = |r: Result<Draft, String>, why: &str| {
        let e = r.expect_err(why);
        assert!(e.contains("mls:"), "{why}: refused for the mls group: {e}");
    };

    // a restatement: None carries the head's, and the same gen AND suite is accepted
    assert_eq!(
        mls_in(&next_version(&w, &founding, None, &[], 2_000).expect("none restates")),
        (0, 77)
    );
    assert_eq!(
        mls_in(&next_version(&w, &founding, change(0, 77), &[], 2_000).expect("same restates")),
        (0, 77)
    );

    // any higher gen is accepted, not only +1; it reads back
    let v2 = next_version(&w, &founding, change(5, 77), &[], 2_000).expect("gen 5");
    assert_eq!(mls_in(&v2), (5, 77), "a higher gen reads back");
    let v2_st = w.p.engine.sign_draft(&v2).await.expect("sign");

    // rule 1: a gen LOWER than the head's is refused, and lower than ANY
    // version in the past (the head here is the founding at gen 0, the past
    // holds the gen-5 version)
    refused(
        next_version(&w, &v2_st, change(3, 77), &[], 3_000),
        "lower than the head",
    );
    refused(
        next_version(&w, &founding, change(3, 77), &[&v2_st], 3_000),
        "lower than a version in the past",
    );

    // rule 2: a suite change without a gen change is refused
    refused(
        next_version(&w, &founding, change(0, 61517), &[], 3_000),
        "suite change, same gen",
    );

    // rule 3: no going back. A version states 61517 at a higher gen; no later
    // one states 77, even at a higher gen, whether the 61517 version is the
    // head or only in the past.
    let v3 = next_version(&w, &founding, change(1, 61517), &[], 2_100).expect("gen 1, 61517");
    assert_eq!(mls_in(&v3), (1, 61517));
    let v3_st = w.p.engine.sign_draft(&v3).await.expect("sign");
    refused(
        next_version(&w, &v3_st, change(2, 77), &[], 3_000),
        "back to 77 from the head",
    );
    refused(
        next_version(&w, &founding, change(2, 77), &[&v3_st], 3_000),
        "back to 77 after a version in the past states 61517",
    );
    // and 61517 stays reachable forward
    assert_eq!(
        mls_in(&next_version(&w, &v3_st, change(2, 61517), &[], 3_000).expect("forward")),
        (2, 61517)
    );
}

both!(
    a_roster_versions_mls_group_follows_its_rules,
    roster_mls_rules
);

/// A Commit of the old gen does not stand for a reader who holds the new
/// version (Kernel M6: a held concluded version of another gen has the
/// Commit's head in its past).
async fn the_old_gen_stops_standing(dsn: &str, dsn2: &str) {
    let w = world(dsn).await;
    let j = joiner(&w, dsn2).await;
    let e = &j.engine;
    let c1 = w.feed.id("c1");
    let st = state_without(&w, &["c0"]);
    let t = Trees::Stated(&st);
    let b = w.b.pen.iss.clone();
    assert!(
        e.mls_branch_standing(&w.gid, std::slice::from_ref(&b), &c1, t)
            .await
            .expect("read"),
        "before the new version: c1 stands for b"
    );
    // the new version: gen 5, counted by all three founders, held by the joiner
    let founding = w.feed.bytes("found_p")[0].clone();
    let v2 = next_version(&w, &founding, change(5, 77), &[], 7_000).expect("gen 5");
    let v2_p = w.p.engine.sign_draft(&v2).await.expect("p");
    let v2_a =
        w.a.engine
            .sign_draft(&further_voice(&v2_p, &w.a.pen).expect("voice"))
            .await
            .expect("a");
    let v2_b =
        w.b.engine
            .sign_draft(&further_voice(&v2_p, &w.b.pen).expect("voice"))
            .await
            .expect("b");
    for st in [&v2_p, &v2_a, &v2_b] {
        e.put_edition2_statement(st, None).await.expect("v2");
    }
    assert!(
        !e.mls_branch_standing(&w.gid, std::slice::from_ref(&b), &c1, t)
            .await
            .expect("read"),
        "after it: the gen-0 Commit does not stand"
    );
    // the read a host takes `RecordChange::past` from
    let before = e
        .roster_versions_before(&RowId::of_statement(&v2_p).unwrap())
        .await
        .expect("versions before");
    let ids: Vec<RowId> = before
        .iter()
        .map(|st| RowId::of_statement(st).unwrap())
        .collect();
    assert_eq!(ids, vec![RowId(w.head)], "the founding is the one before");
}

both_two_stores!(
    a_commit_of_the_old_gen_does_not_stand_for_a_reader_of_the_new_version,
    the_old_gen_stops_standing
);

// ── a Commit names every head it realises (`refs.further_heads`) ───────────

/// Two member changes at the same moment leave two roster heads, one new
/// member each. A Commit that holds both new members names both heads
/// (`head` and `further_heads`) and stands; the same Commit naming one head
/// does not, as the Kernel reads a Commit's members from the heads the row
/// names. The producer writes `further_heads` as a set, as given.
/// Two new members, each with a record and a vouch for a leaf of the room.
async fn two_new_members(w: &World, dsn: &str) -> (Person, Person, Vec<RowId>) {
    let e = &w.p.engine;
    let (x, y) = (person(0xF4, dsn).await, person(0xF5, dsn).await);
    let mut vouches: Vec<RowId> = ["vouch_p", "vouch_a", "vouch_b"]
        .iter()
        .map(|l| w.feed.id(l))
        .collect();
    for (who, leaf) in [(&x, [0x44u8; 32]), (&y, [0x55u8; 32])] {
        e.put_edition2_statement(&who.record, None)
            .await
            .expect("record");
        let bd = leaf_vouch(
            &who.pen,
            &LeafVouchFacts {
                suite: 77,
                rooms: &[(&leaf[..], &w.group)],
                valid_from_ms: 500,
                valid_until_ms: 500 + 10 * DAY,
                placement: VouchPlacement::SelfCollective,
                voice: RoomVoice::Public,
                asserted_at_ms: 2_000,
            },
        )
        .expect("vouch draft");
        let signed = who.engine.sign_draft(&bd.draft).await.expect("sign");
        let presented = with_disclosures(&signed, &bd.disclosures.disclosures).expect("present");
        vouches.push(admitted(
            &e.put_edition2_statement(&presented, None)
                .await
                .expect("vouch"),
        ));
    }
    (x, y, vouches)
}

/// A Commit with everyone in its tree: naming `h1` and `h2` it stands, naming
/// `h1` alone it does not; the further heads are a set.
async fn commit_over_two_heads(
    w: &World,
    x: &Person,
    y: &Person,
    vouches: Vec<RowId>,
    h1: [u8; 32],
    h2: [u8; 32],
) {
    let e = &w.p.engine;
    let make = |head: &[u8; 32], further: &[[u8; 32]], at: u64| {
        commit(
            &w.p.pen,
            &CommitFacts {
                room: room_of(&w.group),
                message: &at.to_be_bytes(),
                head,
                further_heads: further,
                further_prev: &[],
                prev: None,
                spends: &[],
                follows: &[],
                mls: CommitMls { gen: 0, suite: 77 },
                call: None,
                tree: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("commit draft")
    };
    let everyone = vec![
        w.p.pen.iss.clone(),
        w.a.pen.iss.clone(),
        w.b.pen.iss.clone(),
        x.pen.iss.clone(),
        y.pen.iss.clone(),
    ];
    let put_commit = |d: Draft| async move {
        let st = e.sign_draft(&d).await.expect("sign");
        admitted(&e.put_edition2_statement(&st, None).await.expect("commit"))
    };
    let both = put_commit(make(&h1, &[h2], 9_000)).await;
    let one = put_commit(make(&h1, &[], 9_100)).await;
    let st = MlsState {
        trees: [(both, everyone.clone()), (one, everyone)]
            .into_iter()
            .collect(),
        vouches: vouches.into_iter().collect(),
    };
    let t = Trees::Stated(&st);
    assert!(
        e.mls_branch_standing(&w.gid, &[], &both, t)
            .await
            .expect("read"),
        "a Commit naming both heads, with everybody in its tree, stands"
    );
    assert!(
        !e.mls_branch_standing(&w.gid, &[], &one, t)
            .await
            .expect("read"),
        "the same Commit naming one head does not"
    );
    // a set: the order the heads are given in changes nothing
    assert_eq!(
        make(&h1, &[h1, h2], 9_200).payload,
        make(&h1, &[h2, h1, h1], 9_200).payload,
        "further_heads is a set"
    );
    assert_eq!(
        ciris_persist::ask::produce::mls::commit_parents(&CommitFacts {
            room: room_of(&w.group),
            message: b"m",
            head: &h1,
            further_heads: &[h2],
            further_prev: &[],
            prev: None,
            spends: &[],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 1,
        }),
        vec![RowId(h1), RowId(h2)],
        "commit_parents counts further_heads right after head"
    );
}

/// Two member changes at one moment as two roster VERSIONS on the founding,
/// each listing a new member who never accepted. A version that lists a key
/// seats nobody (an offer not yet accepted seats nobody): the room stays p, a
/// and b, and a Commit that puts x and y in its tree does not stand, whichever
/// heads it names. The two-heads rule itself is read over real admissions in
/// [`a_commit_names_two_admissions`].
async fn a_commit_names_two_heads(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    let (x, y, vouches) = two_new_members(&w, dsn).await;
    // two concurrent versions on the founding, one new member each
    let founding = w.feed.bytes("found_p")[0].clone();
    let version = |new: &Person| {
        let members: Vec<RosterMember> = [&w.p, &w.a, &w.b, new]
            .iter()
            .map(|m| RosterMember {
                key: m.pen.iss.clone(),
                joined_at_ms: 8_000,
                role: None,
            })
            .collect();
        roster_version(
            &w.p.pen,
            &RecordChange {
                voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
                // Kernel 0.7.4: a version that states no `mls` ends the walk,
                // and no Commit stands on it.
                mls: change(0, 77),
                past: &[],
                head_statement: &founding,
                members: &members,
                name: None,
                consensus_protocol: None,
                voice: RoomVoice::Public,
                asserted_at_ms: 8_000,
            },
        )
        .expect("version")
    };
    let mut heads: Vec<[u8; 32]> = Vec::new();
    for new in [&x, &y] {
        let st_p = w.p.engine.sign_draft(&version(new)).await.expect("p");
        let st_a =
            w.a.engine
                .sign_draft(&further_voice(&st_p, &w.a.pen).expect("voice"))
                .await
                .expect("a");
        let st_b =
            w.b.engine
                .sign_draft(&further_voice(&st_p, &w.b.pen).expect("voice"))
                .await
                .expect("b");
        for st in [&st_p, &st_a, &st_b] {
            e.put_edition2_statement(st, None).await.expect("version");
        }
        heads.push(RowId::of_statement(&st_p).unwrap().0);
    }
    let dir = e.federation_directory();
    let room = ciris_persist::ask::seats::concluded_room(dir.as_ref(), &w.gid)
        .await
        .expect("the room reads");
    let seated: BTreeSet<String> = [&w.p, &w.a, &w.b]
        .iter()
        .map(|m| m.pen.iss.clone())
        .collect();
    assert_eq!(
        room.roster(),
        &seated,
        "a listed key that never accepted is not seated"
    );
    let make = |head: &[u8; 32], further: &[[u8; 32]], at: u64| {
        commit(
            &w.p.pen,
            &CommitFacts {
                room: room_of(&w.group),
                message: &at.to_be_bytes(),
                head,
                further_heads: further,
                further_prev: &[],
                prev: None,
                spends: &[],
                follows: &[],
                mls: CommitMls { gen: 0, suite: 77 },
                call: None,
                tree: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("commit draft")
    };
    let everyone: Vec<String> = seated
        .iter()
        .cloned()
        .chain([x.pen.iss.clone(), y.pen.iss.clone()])
        .collect();
    let (h1, h2) = (heads[0], heads[1]);
    for (d, at) in [
        (make(&h1, &[h2], 9_000), 9_000u64),
        (make(&h1, &[], 9_100), 9_100),
    ] {
        let st = e.sign_draft(&d).await.expect("sign");
        let id = admitted(&e.put_edition2_statement(&st, None).await.expect("commit"));
        let state = MlsState {
            trees: [(id, everyone.clone())].into_iter().collect(),
            vouches: vouches.iter().copied().collect(),
        };
        assert!(
            !e.mls_branch_standing(&w.gid, &[], &id, Trees::Stated(&state))
                .await
                .expect("read"),
            "a Commit with unseated keys in its tree does not stand (at {at})"
        );
    }
}

/// Edge's case: two ADMISSIONS (a proposal, the joiner's acceptance, the
/// counted widening) on the same head, one new member each. The widenings are
/// the two heads; a Commit naming both with everybody in its tree stands, one
/// head does not.
async fn a_commit_names_two_admissions(dsn: &str) {
    use ciris_persist::ask::produce::{
        accept_invitation, counted_widening, propose_member, Change, Proposal, VoiceEntries,
    };
    let w = world(dsn).await;
    let e = &w.p.engine;
    let (x, y, vouches) = two_new_members(&w, dsn).await;
    let head = w.head;
    let mut heads: Vec<[u8; 32]> = Vec::new();
    for (new, at) in [(&x, 8_000u64), (&y, 8_100)] {
        let prop = propose_member(
            &w.p.pen,
            &new.pen.iss,
            &Proposal {
                voice_entries: VoiceEntries::NoneCited,
                kind: GroupKind::Community,
                group: &w.group,
                head: &head,
                role: None,
                asserted_at_ms: at,
                expires_at_ms: at + 7 * 86_400_000,
                voice: RoomVoice::Public,
            },
        )
        .expect("proposal");
        let prop_st = w.p.engine.sign_draft(&prop).await.expect("sign");
        let prop_row = admitted(
            &e.put_edition2_statement(&prop_st, None)
                .await
                .expect("prop"),
        );
        let acc = accept_invitation(
            &new.pen,
            GroupKind::Community,
            &w.group,
            &prop_row.0,
            None,
            &RoomVoice::Public,
            at + 10,
        )
        .expect("acceptance");
        let acc_st = new.engine.sign_draft(&acc).await.expect("sign");
        let acc_row = admitted(&e.put_edition2_statement(&acc_st, None).await.expect("acc"));
        let wid = counted_widening(
            &w.p.pen,
            &Change {
                voice_entries: VoiceEntries::NoneCited,
                kind: GroupKind::Community,
                group: &w.group,
                member: &new.pen.iss,
                head: &head,
                further_heads: &[],
                effective_at_ms: at + 20,
                asserted_at_ms: at + 20,
                voice: RoomVoice::Public,
            },
            &acc_row.0,
            None,
            at + 20,
        )
        .expect("widening");
        let st_p = w.p.engine.sign_draft(&wid).await.expect("p");
        let st_a =
            w.a.engine
                .sign_draft(&further_voice(&st_p, &w.a.pen).expect("voice"))
                .await
                .expect("a");
        let st_b =
            w.b.engine
                .sign_draft(&further_voice(&st_p, &w.b.pen).expect("voice"))
                .await
                .expect("b");
        for st in [&st_p, &st_a, &st_b] {
            e.put_edition2_statement(st, None).await.expect("widening");
        }
        heads.push(RowId::of_statement(&st_p).unwrap().0);
    }
    commit_over_two_heads(&w, &x, &y, vouches, heads[0], heads[1]).await;
}

both!(
    a_version_listing_unaccepted_members_seats_nobody,
    a_commit_names_two_heads
);

both!(
    a_commit_naming_both_admissions_stands_where_one_does_not,
    a_commit_names_two_admissions
);

/// A KeyPackage, a Welcome and a leaf vouch name the voice head alone: their
/// shapes take no cite beside the Commit a KeyPackage joined at or a Welcome
/// opens (CC 5.1). A [`RoomVoice::Roster`] voice that carries the answers its
/// place landed through, as `Engine::mls_signer_voice` returns for a device
/// seated by another device's answer, is written without them, and the
/// drafts pass the family's shape check.
#[test]
fn a_voice_with_answers_is_written_head_alone_on_a_key_package_a_welcome_and_a_vouch() {
    let pen = Pen {
        kid: [3; 32],
        iss: "urn:ietf:params:oauth:ckt:sha-256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
    };
    let (vo, a1, a2, joined) = ([8; 32], [5; 32], [6; 32], [7; 32]);
    let answers = [a1, a2];
    let voice = RoomVoice::Roster(&vo, &answers);
    // the digests under `refs.also.<role>` of a draft's payload
    fn role(payload: &[u8], role: &str) -> Vec<[u8; 32]> {
        fn digests(v: &Value, out: &mut Vec<[u8; 32]>) {
            match v {
                Value::Bytes(b) => {
                    if let Ok(d) = <[u8; 32]>::try_from(b.as_slice()) {
                        out.push(d);
                    }
                }
                Value::Array(a) => a.iter().for_each(|x| digests(x, out)),
                Value::Tag(_, x) => digests(x, out),
                _ => {}
            }
        }
        let pl = cde::decode(payload).expect("payload");
        let mut out = Vec::new();
        if let Some(v) = pl
            .get_text("refs")
            .and_then(|r| r.get_text("also"))
            .and_then(|a| a.get_text(role))
        {
            digests(v, &mut out);
        }
        out
    }
    let kp = key_package(
        &pen,
        &KeyPackageFacts {
            room: room_of("group-voice"),
            message: b"key-package",
            voice,
            suite: 77,
            last_resort: false,
            kem_xwing_pubkey: None,
            joined_at: Some(&joined),
            asserted_at_ms: 1,
        },
    )
    .expect("a KeyPackage draft with a voice that carries answers");
    assert_eq!(role(&kp.payload, "voice"), vec![vo]);
    assert_eq!(role(&kp.payload, "cites"), vec![joined]);
    let kp0 = key_package(
        &pen,
        &KeyPackageFacts {
            room: room_of("group-voice"),
            message: b"key-package",
            voice,
            suite: 77,
            last_resort: false,
            kem_xwing_pubkey: None,
            joined_at: None,
            asserted_at_ms: 1,
        },
    )
    .expect("draft");
    assert_eq!(role(&kp0.payload, "voice"), vec![vo]);
    assert!(
        role(&kp0.payload, "cites").is_empty(),
        "an answer is never written where a reader takes the cite for the Commit joined at"
    );
    let w = welcome(
        &pen,
        &WelcomeFacts {
            member: "urn:ietf:params:oauth:ckt:sha-256:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
            message: &welcome_message(),
            commit: &joined,
            voice,
            asserted_at_ms: 1,
        },
    )
    .expect("a Welcome draft with a voice that carries answers");
    assert_eq!(role(&w.payload, "voice"), vec![vo]);
    assert_eq!(role(&w.payload, "cites"), vec![joined]);
    let leaf = [9u8; 32];
    let v = leaf_vouch(
        &pen,
        &LeafVouchFacts {
            suite: 77,
            rooms: &[(&leaf[..], "group-voice")],
            valid_from_ms: 10,
            valid_until_ms: 10 + DAY,
            placement: VouchPlacement::SelfCollective,
            voice,
            asserted_at_ms: 1,
        },
    )
    .expect("a vouch draft with a voice that carries answers");
    assert_eq!(role(&v.draft.payload, "voice"), vec![vo]);
    assert!(role(&v.draft.payload, "cites").is_empty());
    ciris_verify_core::edition2::family_shapes::check_leaf_vouch(
        &pen.iss,
        &cde::decode(&v.draft.payload).expect("payload"),
    )
    .expect("the vouch passes the family's shape check");
    use ciris_verify_core::edition2::family_shapes::{check_mls_key_package, check_mls_welcome};
    for d in [&kp, &kp0] {
        check_mls_key_package(&cde::decode(&d.payload).expect("payload"))
            .expect("the KeyPackage passes the family's shape check");
    }
    check_mls_welcome(&cde::decode(&w.payload).expect("payload"))
        .expect("the Welcome passes the family's shape check");
}
