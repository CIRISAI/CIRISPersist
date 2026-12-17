//! v62.0.3 (pre12) — the MLS rows end to end, on both backends: the four
//! drafts pass the door on a fresh store; the Kernel's `mls` readings over
//! rows persist holds; a spent KeyPackage is not served; a Welcome reaches
//! the invitee and no one else.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::mls::{MlsGroup, MlsState, Trees};
use ciris_persist::ask::produce::mls::{
    commit, key_package, leaf_vouch, welcome, CommitFacts, CommitMls, KeyPackageFacts,
    LeafVouchFacts, MlsRoom, VouchPlacement, WelcomeFacts,
};
use ciris_persist::ask::produce::{
    found_room, further_voice, Founder, Founding, GroupKind, Pen, RoomVoice,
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
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "mls-rows").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("mls-rows-{seed}"),
        Some(Arc::new(mldsa)),
        Some("mls-rows".into()),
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
    }
}

fn admitted(o: &StatementOutcome) -> RowId {
    match o {
        StatementOutcome::Row { row_id, .. } => *row_id,
        other => panic!("the door did not admit the row: {other:?}"),
    }
}

/// A Welcome message of the shape the door reads: `[enc, ct]`, enc 1120 bytes.
fn welcome_message() -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Bytes(vec![7; 1120]),
        Value::Bytes(vec![9; 48]),
    ]))
}

const DAY: u64 = 86_400_000;

struct World {
    p: Person,
    a: Person,
    b: Person,
    group: String,
    gid: [u8; 32],
    head: [u8; 32],
    vouch_rows: Vec<RowId>,
    kp_id: RowId,
    c1_id: RowId,
}

fn room_of(group: &str) -> MlsRoom<'_> {
    MlsRoom {
        kind: GroupKind::Community,
        group,
    }
}

async fn put(e: &Engine, who: &Person, d: &Draft) -> RowId {
    let st = who.engine.sign_draft(d).await.expect("sign");
    admitted(&e.put_edition2_statement(&st, None).await.expect("door"))
}

/// A room of two founders, their vouches, a KeyPackage of `a`, and a Commit
/// of `p` that spends it. Every draft goes through the door on a fresh store.
async fn world(dsn: &str) -> World {
    let p = person(0xE1, dsn).await; // founder; the store under test
    let a = person(0xE2, dsn).await; // founder
    let b = person(0xE3, dsn).await; // the invitee, not in the room
    let e = &p.engine;
    for x in [&p, &a, &b] {
        e.put_edition2_statement(&x.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [&p, &a]
        .iter()
        .map(|x| Founder {
            key: x.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = sha2::Sha256::digest(b"mls-rows").into();
    let founded = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "mls room",
            founders: &founders,
            duty_holders: &[],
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
    let head = RowId::of_statement(&fp).unwrap().0;
    e.put_edition2_statement(&fp, None).await.expect("fp");
    e.put_edition2_statement(&fa, None).await.expect("fa");
    let group = founded.group.clone();
    let gid = group_id32(&group).expect("group id");

    // the leaf vouches: each member vouches its leaf for the room
    let mut vouch_rows = Vec::new();
    for (x, leaf) in [(&p, [0x11u8; 32]), (&a, [0x22u8; 32])] {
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
        vouch_rows.push(admitted(
            &e.put_edition2_statement(&presented, None)
                .await
                .expect("vouch door"),
        ));
    }
    let kp = key_package(
        &a.pen,
        &KeyPackageFacts {
            room: room_of(&group),
            message: b"key-package-of-a",
            voice: RoomVoice::Public,
            suite: 77,
            last_resort: false,
            kem_xwing_pubkey: None,
            joined_at: None,
            asserted_at_ms: 3_000,
        },
    )
    .expect("key_package draft");
    let kp_id = put(e, &a, &kp).await;
    let c1 = commit(
        &p.pen,
        &CommitFacts {
            room: room_of(&group),
            message: b"commit-1",
            head: &head,
            prev: None,
            further_heads: &[],
            further_prev: &[],
            spends: &[kp_id.0],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 5_000,
        },
    )
    .expect("commit draft");
    let c1_id = put(e, &p, &c1).await;
    World {
        p,
        a,
        b,
        group,
        gid,
        head,
        vouch_rows,
        kp_id,
        c1_id,
    }
}

fn state(trees: &[(RowId, Vec<String>)], vouches: &[RowId]) -> MlsState {
    MlsState {
        trees: trees.iter().cloned().collect(),
        vouches: vouches.iter().copied().collect(),
    }
}

async fn spent_and_served(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    let (gid, kp, c1) = (&w.gid, &w.kp_id, w.c1_id);

    // No MLS state: a Commit has no tree, does not stand, spends nothing. A
    // keyless node serves the package (the accepted cost).
    assert!(!e
        .mls_key_package_spent(gid, kp, Trees::Unstated)
        .await
        .expect("read"));
    assert!(!e
        .mls_branch_standing(gid, &[], &c1, Trees::Unstated)
        .await
        .expect("read"));
    assert!(e
        .mls_key_package_servable(kp, Trees::Unstated)
        .await
        .expect("gate"));
    let to_p = e
        .person_rows(&w.a.pen.iss, &w.p.pen.iss, 256, None)
        .await
        .expect("page")
        .rows
        .into_iter()
        .map(|r| r.row)
        .collect::<Vec<_>>();
    assert!(
        to_p.contains(kp),
        "with no MLS state a cited package is still served"
    );

    // Edge's stated tree (empty: no leaf to test) and a standing Commit: the
    // KeyPackage is spent and withheld.
    let st = state(&[(c1, vec![])], &[]);
    assert!(e
        .mls_branch_standing(gid, &[], &c1, Trees::Stated(&st))
        .await
        .expect("read"));
    assert_eq!(
        e.mls_commit_head(gid, &[], MlsGroup::Chat { gen: 0 }, Trees::Stated(&st))
            .await
            .expect("head"),
        CommitHead::One(c1)
    );
    assert_eq!(
        e.mls_key_package_spent_by(gid, kp, Trees::Stated(&st))
            .await
            .expect("read"),
        BTreeSet::from([c1])
    );
    assert!(
        !e.mls_key_package_servable(kp, Trees::Stated(&st))
            .await
            .expect("gate"),
        "a SPENT KeyPackage is not served"
    );
    // A package no Commit cites is served under the same state.
    let other = key_package(
        &w.a.pen,
        &KeyPackageFacts {
            room: room_of(&w.group),
            message: b"key-package-2",
            voice: RoomVoice::Public,
            suite: 77,
            last_resort: false,
            kem_xwing_pubkey: None,
            joined_at: None,
            asserted_at_ms: 3_100,
        },
    )
    .expect("draft");
    let other_id = put(e, &w.a, &other).await;
    assert!(e
        .mls_key_package_servable(&other_id, Trees::Stated(&st))
        .await
        .expect("gate"));
}

async fn fork_and_welcome(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    let (gid, c1) = (&w.gid, w.c1_id);
    let mut next = Vec::new();
    for (x, msg) in [(&w.p, &b"commit-2a"[..]), (&w.a, &b"commit-2b"[..])] {
        let c = commit(
            &x.pen,
            &CommitFacts {
                room: room_of(&w.group),
                message: msg,
                head: &w.head,
                prev: Some(&c1.0),
                further_heads: &[],
                further_prev: &[],
                spends: &[],
                follows: &[],
                mls: CommitMls { gen: 0, suite: 77 },
                call: None,
                tree: None,
                voice: RoomVoice::Public,
                asserted_at_ms: 6_000,
            },
        )
        .expect("draft");
        next.push(put(e, x, &c).await);
    }
    let all = [c1, next[0], next[1]];
    let mut st = state(&all.map(|i| (i, vec![])), &[]);
    assert_eq!(
        e.mls_commit_head(gid, &[], MlsGroup::Chat { gen: 0 }, Trees::Stated(&st))
            .await
            .expect("head"),
        CommitHead::Fork(next.iter().copied().collect()),
        "two Commits on one predecessor are two heads"
    );
    let c3 = commit(
        &w.p.pen,
        &CommitFacts {
            room: room_of(&w.group),
            message: b"commit-3",
            head: &w.head,
            prev: Some(&next[0].0),
            further_heads: &[],
            further_prev: &[next[1].0],
            spends: &[],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 7_000,
        },
    )
    .expect("draft");
    let c3_id = put(e, &w.p, &c3).await;
    st.trees.insert(c3_id, vec![]);
    assert_eq!(
        e.mls_commit_head(gid, &[], MlsGroup::Chat { gen: 0 }, Trees::Stated(&st))
            .await
            .expect("head"),
        CommitHead::One(c3_id),
        "a Commit naming both branches decides the fork"
    );

    // A Welcome: the invitee only.
    let wl = welcome(
        &w.p.pen,
        &WelcomeFacts {
            member: &w.b.pen.iss,
            message: &welcome_message(),
            commit: &c1.0,
            voice: RoomVoice::Public,
            asserted_at_ms: 5_500,
        },
    )
    .expect("welcome draft");
    let w_id = put(e, &w.p, &wl).await;
    let rows_for = |peer: String| {
        let who = w.b.pen.iss.clone();
        async move {
            e.person_rows(&who, &peer, 256, None)
                .await
                .expect("page")
                .rows
                .into_iter()
                .map(|r| r.row)
                .collect::<Vec<_>>()
        }
    };
    assert!(
        rows_for(w.b.pen.iss.clone()).await.contains(&w_id),
        "the invitee receives its Welcome"
    );
    assert!(
        !rows_for(w.a.pen.iss.clone()).await.contains(&w_id),
        "a member of the room who is not the invitee does not"
    );
}

/// The vouched tree: the Kernel reads the vouches the tree reader presents.
async fn vouched_tree(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    let (gid, c1) = (&w.gid, w.c1_id);
    let both = vec![w.p.pen.iss.clone(), w.a.pen.iss.clone()];
    let st = state(&[(c1, both.clone())], &w.vouch_rows);
    assert!(e
        .mls_branch_standing(gid, &[], &c1, Trees::Stated(&st))
        .await
        .expect("read"));
    let d = e
        .mls_commit_delta(gid, &[], &c1, Trees::Stated(&st))
        .await
        .expect("delta");
    assert_eq!(d.adds, both.iter().cloned().collect::<BTreeSet<_>>());
    assert!(d.removes.is_empty());
    let stranger = state(
        &[(c1, vec![w.p.pen.iss.clone(), w.b.pen.iss.clone()])],
        &w.vouch_rows,
    );
    assert!(!e
        .mls_branch_standing(gid, &[], &c1, Trees::Stated(&stranger))
        .await
        .expect("read"));
}

/// The optional members of the pre14 tables: a KeyPackage's
/// `kem_xwing_pubkey` (1216 bytes) and `last_resort`, a Commit's `call` (32
/// bytes, ONLY a call group's) and its tree digest in `evidence_refs` (ONLY
/// under suite 61517). Each is drafted only when stated, signed and admitted
/// at the door; a wrong length, a suite outside {77, 61517} and a tree under
/// 77 are refused at draft time.
///
/// WITNESS CHANGED (named): this was `the_group_and_kem_members_ride_the_open_tail`,
/// asserting a Commit's 32-byte `group` member. CC M5′.4 removed `group`
/// everywhere (the Verify 23.14 door refuses it, `group`); its place is the
/// call group's `call` member, so the Commit half now asserts `call`.
async fn extension_members(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    let member = |d: &Draft, key: &str| -> Option<Value> {
        cde::decode(&d.payload)
            .expect("payload")
            .get_text(key)
            .cloned()
    };
    let (call, k) = ([0x7Au8; 32], vec![0x5Cu8; 1216]);

    fn kp<'a>(w: &'a World, kem: Option<&'a [u8]>) -> KeyPackageFacts<'a> {
        KeyPackageFacts {
            room: room_of(&w.group),
            message: b"key-package-ext",
            voice: RoomVoice::Public,
            suite: 77,
            last_resort: false,
            kem_xwing_pubkey: kem,
            joined_at: None,
            asserted_at_ms: 3_200,
        }
    }
    let without = key_package(&w.a.pen, &kp(&w, None)).expect("draft");
    assert_eq!(member(&without, "kem_xwing_pubkey"), None);
    assert_eq!(member(&without, "last_resort"), None);
    assert_eq!(member(&without, "suite"), Some(Value::Uint(77)));
    put(e, &w.a, &without).await;
    let with = key_package(&w.a.pen, &kp(&w, Some(&k))).expect("draft");
    assert_eq!(
        member(&with, "kem_xwing_pubkey"),
        Some(Value::Bytes(k.clone()))
    );
    put(e, &w.a, &with).await;
    for bad in [1215usize, 1217, 0] {
        let r = key_package(&w.a.pen, &kp(&w, Some(&vec![1u8; bad])));
        assert!(
            r.is_err(),
            "a {bad}-byte kem_xwing_pubkey is refused: {r:?}"
        );
    }
    // last_resort: the literal true, only where set; a suite outside the two
    // is refused at draft time
    let lr = key_package(
        &w.a.pen,
        &KeyPackageFacts {
            last_resort: true,
            message: b"key-package-last-resort",
            ..kp(&w, None)
        },
    )
    .expect("draft");
    assert_eq!(member(&lr, "last_resort"), Some(Value::Bool(true)));
    put(e, &w.a, &lr).await;
    for bad in [0u64, 76, 78, 0xF04C] {
        assert!(
            key_package(
                &w.a.pen,
                &KeyPackageFacts {
                    suite: bad,
                    ..kp(&w, None)
                }
            )
            .is_err(),
            "suite {bad} is refused"
        );
    }

    fn cm<'a>(
        w: &'a World,
        call: Option<&'a [u8; 32]>,
        tree: Option<&'a [u8; 32]>,
        suite: u64,
        at: u64,
    ) -> CommitFacts<'a> {
        CommitFacts {
            room: room_of(&w.group),
            message: b"commit-ext",
            head: &w.head,
            prev: Some(&w.c1_id.0),
            further_heads: &[],
            further_prev: &[],
            spends: &[],
            follows: &[],
            mls: CommitMls { gen: 0, suite },
            call,
            tree,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        }
    }
    let without = commit(&w.p.pen, &cm(&w, None, None, 77, 8_000)).expect("draft");
    assert_eq!(member(&without, "call"), None);
    assert_eq!(member(&without, "group"), None);
    assert_eq!(member(&without, "evidence_refs"), None);
    put(e, &w.p, &without).await;
    let with = commit(&w.p.pen, &cm(&w, Some(&call), None, 77, 8_100)).expect("draft");
    assert_eq!(member(&with, "call"), Some(Value::Bytes(call.to_vec())));
    assert_eq!(member(&with, "group"), None);
    // a tree digest is allowed only under suite 61517
    let tree = [0x33u8; 32];
    assert!(
        commit(&w.p.pen, &cm(&w, None, Some(&tree), 77, 8_200)).is_err(),
        "a tree digest under suite 77 is refused at draft time"
    );
    let composite = commit(&w.p.pen, &cm(&w, None, Some(&tree), 61517, 8_300)).expect("draft");
    assert!(member(&composite, "evidence_refs").is_some());
    assert!(
        commit(&w.p.pen, &cm(&w, None, None, 76, 8_400)).is_err(),
        "a suite outside {{77, 61517}} is refused"
    );
}

/// A room's Commits are gathered BY GROUP (CC 5.1): a call group's first
/// Commit is no rival of the chat group's. Asked as one set the two firsts
/// would read as a fork.
async fn by_group(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.p.engine;
    let (gid, c1) = (&w.gid, w.c1_id);
    let call = [0x7Au8; 32];
    let draft = commit(
        &w.p.pen,
        &CommitFacts {
            room: room_of(&w.group),
            message: b"commit-call-first",
            head: &w.head,
            prev: None,
            further_heads: &[],
            further_prev: &[],
            spends: &[w.kp_id.0],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: Some(&call),
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 8_200,
        },
    )
    .expect("draft");
    let cc = put(e, &w.p, &draft).await;
    let st = state(&[(c1, vec![]), (cc, vec![])], &[]);
    let t = Trees::Stated(&st);
    // A call group's id is derived from the room, the call and the generation
    // (CC M5'.4: the Commit carries `call`, never a group id).
    let call_gid = ciris_persist::ask::produce::mls::mls_call_group_id(&w.group, &call, 0)
        .expect("call group id");
    assert_eq!(
        e.mls_commit_head(gid, &[], MlsGroup::Chat { gen: 0 }, t)
            .await
            .expect("head"),
        CommitHead::One(c1),
        "the chat group's head is not disturbed by a call group's Commit"
    );
    assert_eq!(
        e.mls_commit_head(gid, &[], MlsGroup::Of(&call_gid), t)
            .await
            .expect("head"),
        CommitHead::One(cc)
    );
    // The chat group named by its id is the chat group.
    let chat = ciris_verify_core::edition2::room::mls_group_id(&w.group, 0).expect("chat id");
    assert_eq!(
        e.mls_commit_head(gid, &[], MlsGroup::Of(&chat), t)
            .await
            .expect("head"),
        CommitHead::One(c1)
    );
    // A group no held Commit states has no head.
    assert_eq!(
        e.mls_commit_head(gid, &[], MlsGroup::Of(&[0x11; 32]), t)
            .await
            .expect("head"),
        CommitHead::Empty
    );
    // Standing and delta are read in the Commit's own group.
    assert!(e.mls_branch_standing(gid, &[], &cc, t).await.expect("read"));
    assert!(e.mls_branch_standing(gid, &[], &c1, t).await.expect("read"));
    // A KeyPackage is spent by a standing Commit of any group of its room.
    assert_eq!(
        e.mls_key_package_spent_by(gid, &w.kp_id, t)
            .await
            .expect("read"),
        BTreeSet::from([c1, cc])
    );
}

macro_rules! both {
    ($name:ident, $f:ident $(, #[$attr:meta])*) => {
        mod $name {
            use super::*;
            $(#[$attr])*
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
                $f("sqlite::memory:").await;
            }
            $(#[$attr])*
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

both!(
    a_spent_package_is_withheld_only_over_a_stated_tree,
    spent_and_served
);
both!(
    forks_are_decided_and_a_welcome_reaches_its_invitee,
    fork_and_welcome
);
both!(a_vouched_tree_stands_over_presented_vouches, vouched_tree);
both!(
    the_group_and_kem_members_ride_the_open_tail,
    extension_members
);
both!(a_rooms_commits_are_gathered_by_group, by_group);
