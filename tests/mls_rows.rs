//! v62.0.3 (pre12) — the MLS rows end to end, on both backends: the four
//! drafts pass the door on a fresh store; the Kernel's `mls` readings over
//! rows persist holds; a spent KeyPackage is not served; a Welcome reaches
//! the invitee and no one else.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::mls::Trees;
use ciris_persist::ask::produce::mls::{
    commit, key_package, leaf_vouch, welcome, CommitFacts, KeyPackageFacts, LeafVouchFacts,
    MlsRoom, VouchPlacement, WelcomeFacts,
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
use std::collections::{BTreeMap, BTreeSet};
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

async fn body(dsn: &str) {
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
    let room = MlsRoom {
        kind: GroupKind::Community,
        group: &group,
    };

    // --- the leaf vouches: each member vouches its leaf for the room ------
    let mut vouch_rows = Vec::new();
    for (x, leaf) in [(&p, [0x11u8; 32]), (&a, [0x22u8; 32])] {
        let bd = leaf_vouch(
            &x.pen,
            &LeafVouchFacts {
                rooms: &[(leaf, &group)],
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
                .expect("vouch door"),
        );
        vouch_rows.push(id);
    }

    // --- a KeyPackage of a, placed at the room ------------------------------
    let kp = key_package(
        &a.pen,
        &KeyPackageFacts {
            room,
            message: b"key-package-of-a",
            voice: RoomVoice::Public,
            asserted_at_ms: 3_000,
        },
    )
    .expect("key_package draft");
    let kp_stmt = a.engine.sign_draft(&kp).await.expect("sign kp");
    let kp_id = admitted(
        &e.put_edition2_statement(&kp_stmt, None)
            .await
            .expect("kp door"),
    );

    // Unspent: not spent, and served to the room's other member.
    let no_trees: BTreeMap<RowId, Vec<String>> = BTreeMap::new();
    let both = vec![p.pen.iss.clone(), a.pen.iss.clone()];
    assert!(
        !e.mls_key_package_spent(&gid, &kp_id, Trees::Stated(&no_trees))
            .await
            .expect("spent read"),
        "no Commit is held: the KeyPackage is unspent"
    );
    let served = |rows: Vec<RowId>| rows.contains(&kp_id);
    let to_p = e
        .person_rows(&a.pen.iss, &p.pen.iss, 256, None)
        .await
        .expect("page")
        .0;
    assert!(served(to_p), "an unspent KeyPackage is served to a member");

    // --- a Commit of p spends it --------------------------------------------
    let c1 = commit(
        &p.pen,
        &CommitFacts {
            room,
            message: b"commit-1",
            head: &head,
            prev: None,
            further_prev: &[],
            spends: &[kp_id.0],
            relies_on: &vouch_rows.iter().map(|v| v.0).collect::<Vec<_>>(),
            asserted_at_ms: 5_000,
        },
    )
    .expect("commit draft");
    let c1_stmt = p.engine.sign_draft(&c1).await.expect("sign c1");
    let c1_id = admitted(
        &e.put_edition2_statement(&c1_stmt, None)
            .await
            .expect("c1 door"),
    );
    let mut trees: BTreeMap<RowId, Vec<String>> = BTreeMap::new();
    trees.insert(c1_id, both.clone());

    assert!(
        e.mls_branch_standing(&gid, &c1_id, Trees::Stated(&trees))
            .await
            .expect("standing"),
        "a Commit whose tree is the vouched, seated leaves stands"
    );
    assert_eq!(
        e.mls_commit_head(&gid, Trees::Stated(&trees))
            .await
            .expect("head"),
        CommitHead::One(c1_id)
    );
    let d = e
        .mls_commit_delta(&gid, &c1_id, Trees::Stated(&trees))
        .await
        .expect("delta");
    assert_eq!(d.adds, both.iter().cloned().collect::<BTreeSet<_>>());
    assert!(d.removes.is_empty());
    assert_eq!(
        e.mls_key_package_spent_by(&gid, &kp_id, Trees::Stated(&trees))
            .await
            .expect("spent by"),
        BTreeSet::from([c1_id])
    );
    // The serve gate (no group state) withholds the spent KeyPackage.
    let to_p = e
        .person_rows(&a.pen.iss, &p.pen.iss, 256, None)
        .await
        .expect("page")
        .0;
    assert!(!served(to_p), "a SPENT KeyPackage is not served");

    // A Commit with no tree stated does not stand; one whose tree holds a
    // leaf nobody vouched for does not either.
    assert!(!e
        .mls_branch_standing(&gid, &c1_id, Trees::Stated(&no_trees))
        .await
        .expect("standing"));
    let mut stranger = BTreeMap::new();
    stranger.insert(c1_id, vec![p.pen.iss.clone(), b.pen.iss.clone()]);
    assert!(!e
        .mls_branch_standing(&gid, &c1_id, Trees::Stated(&stranger))
        .await
        .expect("standing"));

    // --- two Commits on one head: a fork; a later Commit decides it ---------
    let mut next = Vec::new();
    for (x, msg) in [(&p, &b"commit-2a"[..]), (&a, &b"commit-2b"[..])] {
        let c = commit(
            &x.pen,
            &CommitFacts {
                room,
                message: msg,
                head: &head,
                prev: Some(&c1_id.0),
                further_prev: &[],
                spends: &[],
                relies_on: &vouch_rows.iter().map(|v| v.0).collect::<Vec<_>>(),
                asserted_at_ms: 6_000,
            },
        )
        .expect("commit draft");
        let st = x.engine.sign_draft(&c).await.expect("sign");
        let id = admitted(&e.put_edition2_statement(&st, None).await.expect("door"));
        trees.insert(id, both.clone());
        next.push(id);
    }
    assert_eq!(
        e.mls_commit_head(&gid, Trees::Stated(&trees))
            .await
            .expect("head"),
        CommitHead::Fork(next.iter().copied().collect()),
        "two Commits on one predecessor are two heads"
    );
    let c3 = commit(
        &p.pen,
        &CommitFacts {
            room,
            message: b"commit-3",
            head: &head,
            prev: Some(&next[0].0),
            further_prev: &[next[1].0],
            spends: &[],
            relies_on: &vouch_rows.iter().map(|v| v.0).collect::<Vec<_>>(),
            asserted_at_ms: 7_000,
        },
    )
    .expect("commit draft");
    let c3_stmt = p.engine.sign_draft(&c3).await.expect("sign");
    let c3_id = admitted(
        &e.put_edition2_statement(&c3_stmt, None)
            .await
            .expect("door"),
    );
    trees.insert(c3_id, both.clone());
    assert_eq!(
        e.mls_commit_head(&gid, Trees::Stated(&trees))
            .await
            .expect("head"),
        CommitHead::One(c3_id),
        "a Commit naming both branches decides the fork"
    );

    // --- a Welcome: the invitee only ---------------------------------------
    let w = welcome(
        &p.pen,
        &WelcomeFacts {
            joiner: &b.pen.iss,
            message: &welcome_message(),
            commit: &c1_id.0,
            asserted_at_ms: 5_500,
        },
    )
    .expect("welcome draft");
    let w_stmt = p.engine.sign_draft(&w).await.expect("sign welcome");
    let w_id = admitted(
        &e.put_edition2_statement(&w_stmt, None)
            .await
            .expect("welcome door"),
    );
    let rows_for = |peer: String| {
        let who = b.pen.iss.clone();
        async move { e.person_rows(&who, &peer, 256, None).await.expect("page").0 }
    };
    assert!(
        rows_for(b.pen.iss.clone()).await.contains(&w_id),
        "the invitee receives its Welcome"
    );
    assert!(
        !rows_for(a.pen.iss.clone()).await.contains(&w_id),
        "a member of the room who is not the invitee does not"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_mls_rows_pass_the_door_and_read_through_the_kernel_sqlite() {
    body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn the_mls_rows_pass_the_door_and_read_through_the_kernel_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    body(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
