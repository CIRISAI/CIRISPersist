//! v63.2.0 (CC 5.1, *A room's group and suite*) -- the `group:roster`
//! producers that state the room's MLS group. `found_room_suite` founds under
//! 77 or 61517; `roster_successor` is the next version stating a higher `gen`
//! (the successor group) and either suite, descending from its predecessor by
//! `refs.head`.
//!
//! A gen-1 0xF04D roster is admitted by the real door and reads back as
//! `{gen: 1, suite: 61517}`; a suite outside 77 and 61517 is refused by the
//! producer and by the door's payload check; a version that breaks a rule of
//! CC 5.1 against its head is refused by the producer. Both backends.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    found_room_suite, further_voice, roster_successor, roster_version, Founder, Founding,
    GroupKind, Pen, RecordChange, RoomVoice, RosterMember, RosterMls,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::payloads;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::namespace_match::family_id;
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
}

async fn person(dsn: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "roster-successor").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("roster-successor-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("roster-successor".into()),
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

struct Room {
    a: Person,
    b: Person,
    /// A's statement of the founding.
    founding: Vec<u8>,
}

/// Both founders sign the draft; the counted row goes through the door into
/// A's store. The row id and A's statement.
async fn land(r_a: &Person, r_b: &Person, d: &Draft) -> (RowId, Vec<u8>) {
    let st_a = r_a.engine.sign_draft(d).await.expect("a signs");
    let st_b = r_b
        .engine
        .sign_draft(&further_voice(&st_a, &r_b.pen).expect("voice"))
        .await
        .expect("b signs");
    let e = &r_a.engine;
    e.put_edition2_statement(&st_a, None)
        .await
        .expect("the door admits the first voice");
    e.put_edition2_statement(&st_b, None)
        .await
        .expect("the door admits the second voice");
    (RowId::of_statement(&st_a).expect("row id"), st_a)
}

async fn room(dsn: &str, suite: u64) -> Room {
    let a = person(dsn).await;
    let b = person(dsn).await;
    for p in [&a, &b] {
        a.engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [&a, &b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = fresh();
    let founded = found_room_suite(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "successor",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
        suite,
    )
    .expect("found_room_suite");
    let (_, founding) = land(&a, &b, &founded.draft).await;
    Room { a, b, founding }
}

fn members(r: &Room) -> Vec<RosterMember> {
    [&r.a, &r.b]
        .iter()
        .map(|p| RosterMember {
            key: p.pen.iss.clone(),
            joined_at_ms: 1_000,
            role: None,
        })
        .collect()
}

fn change<'a>(head: &'a [u8], members: &'a [RosterMember], at: u64) -> RecordChange<'a> {
    RecordChange {
        head_statement: head,
        members,
        name: None,
        consensus_protocol: None,
        asserted_at_ms: at,
        voice: RoomVoice::Public,
    }
}

/// The `mls` a held roster row states.
async fn stated(r: &Room, row: &RowId) -> (u64, u64) {
    let dir = r.a.engine.federation_directory();
    match load_row(dir.as_ref(), row).await.expect("load") {
        Loaded::Row(p) => {
            let m = p
                .payload
                .as_ref()
                .and_then(|v| v.get_text("mls"))
                .expect("the row states mls");
            (
                m.get_text("gen").and_then(Value::as_u64).expect("gen"),
                m.get_text("suite").and_then(Value::as_u64).expect("suite"),
            )
        }
        _ => panic!("the roster row is presented"),
    }
}

/// A gen-1 0xF04D roster, extending a gen-0 0x004D founding, is admitted by
/// the real door and states what it was asked to.
async fn a_gen_one_composite_roster_is_admitted(dsn: &str) {
    let r = room(dsn, 77).await;
    let founding_id = RowId::of_statement(&r.founding).expect("id");
    assert_eq!(stated(&r, &founding_id).await, (0, 77));
    let ms = members(&r);
    let d = roster_successor(
        &r.a.pen,
        &change(&r.founding, &ms, 2_000),
        RosterMls {
            gen: 1,
            suite: 61_517,
        },
    )
    .expect("successor draft");
    let p = cde::decode(&d.payload).expect("payload");
    assert_eq!(p.get_text("version").and_then(Value::as_u64), Some(2));
    let (id, st) = land(&r.a, &r.b, &d).await;
    assert_eq!(stated(&r, &id).await, (1, 61_517));
    // the next plain version restates the head's group
    let next = roster_version(&r.a.pen, &change(&st, &ms, 3_000)).expect("next");
    let (id2, _) = land(&r.a, &r.b, &next).await;
    assert_eq!(stated(&r, &id2).await, (1, 61_517));
}

/// A founding under 61517 is gen 0, and its successor under 61517 may state a
/// higher gen.
async fn a_composite_founding_has_successors(dsn: &str) {
    let r = room(dsn, 61_517).await;
    let id = RowId::of_statement(&r.founding).expect("id");
    assert_eq!(stated(&r, &id).await, (0, 61_517));
    let ms = members(&r);
    let d = roster_successor(
        &r.a.pen,
        &change(&r.founding, &ms, 2_000),
        RosterMls {
            gen: 2,
            suite: 61_517,
        },
    )
    .expect("successor draft");
    let (id2, _) = land(&r.a, &r.b, &d).await;
    assert_eq!(stated(&r, &id2).await, (2, 61_517));
}

/// A suite that is neither 77 nor 61517 is refused by the producers and by
/// the door's payload check.
async fn an_unsupported_suite_is_refused(dsn: &str) {
    let r = room(dsn, 77).await;
    let ms = members(&r);
    for suite in [0u64, 76, 78, 61_516, 61_518] {
        assert!(
            roster_successor(
                &r.a.pen,
                &change(&r.founding, &ms, 2_000),
                RosterMls { gen: 1, suite },
            )
            .is_err(),
            "suite {suite}: the successor producer refuses it"
        );
        let founders = [Founder {
            key: r.a.pen.iss.clone(),
            role: None,
        }];
        assert!(
            found_room_suite(
                &r.a.pen,
                &Founding {
                    kind: GroupKind::Community,
                    name: "x",
                    founders: &founders,
                    duty_holders: &[],
                    consensus_protocol: "majority",
                    founded_at_ms: 1_000,
                    nonce: &[7u8; 32],
                    membership: None,
                    cites: &[],
                    voice: None,
                },
                suite,
            )
            .is_err(),
            "suite {suite}: the founding producer refuses it"
        );
    }
    // the door's own check, over a valid successor's payload with the suite
    // replaced
    let d = roster_successor(
        &r.a.pen,
        &change(&r.founding, &ms, 2_000),
        RosterMls {
            gen: 1,
            suite: 61_517,
        },
    )
    .expect("successor draft");
    let fam = family_id("group:roster");
    let ok = cde::decode(&d.payload).expect("payload");
    assert!(
        payloads::check_by_id(&fam, "scores", &ok).is_ok(),
        "the valid successor passes the door's check"
    );
    let bad = with_suite(&ok, 12);
    assert!(
        payloads::check_by_id(&fam, "scores", &bad).is_err(),
        "the door's check refuses suite 12"
    );
}

fn with_suite(p: &Value, suite: u64) -> Value {
    let entries = p
        .as_map()
        .expect("map")
        .iter()
        .map(|(k, v)| {
            if k.as_text() == Some("mls") {
                (
                    k.clone(),
                    Value::Map(vec![
                        (Value::Text("gen".into()), Value::Uint(1)),
                        (Value::Text("suite".into()), Value::Uint(suite)),
                    ]),
                )
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect();
    Value::Map(entries)
}

/// A version that breaks a rule of CC 5.1 against the head it extends is
/// refused: a lower gen; the head's gen under another suite; 77 once the head
/// states 61517.
async fn a_version_that_breaks_the_group_rules_is_refused(dsn: &str) {
    let r = room(dsn, 77).await;
    let ms = members(&r);
    // head: gen 1, 61517
    let up = roster_successor(
        &r.a.pen,
        &change(&r.founding, &ms, 2_000),
        RosterMls {
            gen: 1,
            suite: 61_517,
        },
    )
    .expect("successor draft");
    let (_, head) = land(&r.a, &r.b, &up).await;
    let refused = |gen: u64, suite: u64, why: &str| {
        assert!(
            roster_successor(
                &r.a.pen,
                &change(&head, &ms, 3_000),
                RosterMls { gen, suite }
            )
            .is_err(),
            "{why}"
        );
    };
    refused(0, 61_517, "a gen lower than the head's");
    refused(1, 77, "the head's gen under another suite");
    refused(2, 77, "suite 77 once the head states 61517");
    // a gen-0 head: the same gen under the other suite
    let zero = RosterMls {
        gen: 0,
        suite: 61_517,
    };
    assert!(
        roster_successor(&r.a.pen, &change(&r.founding, &ms, 3_000), zero).is_err(),
        "a change of suite is a change of group: gen 0 stays suite 77"
    );
    // and a higher gen under the same suite, and a later gen, are allowed
    assert!(roster_successor(
        &r.a.pen,
        &change(&head, &ms, 3_000),
        RosterMls {
            gen: 2,
            suite: 61_517
        }
    )
    .is_ok());
    assert!(roster_successor(
        &r.a.pen,
        &change(&r.founding, &ms, 3_000),
        RosterMls { gen: 5, suite: 77 }
    )
    .is_ok());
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

both!(gen_one_composite, a_gen_one_composite_roster_is_admitted);
both!(composite_founding, a_composite_founding_has_successors);
both!(unsupported_suite, an_unsupported_suite_is_refused);
both!(
    group_rules,
    a_version_that_breaks_the_group_rules_is_refused
);
