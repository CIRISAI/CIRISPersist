//! CC 3.2 (K39) — a geographic community's version, or a counted widening
//! over one, concludes as the Kernel's `location::admits_member` admits the
//! member it adds: each new member's `location_proof:v1` is cited under
//! `refs.also.cites`, in force at the row's instant (it states a
//! `valid_until`), and contained in the community's constraint cell. A
//! widening that seats a member with no such proof concludes nothing (held
//! as `geographic_member_unlocated`, never refused); the same widening with
//! the proof concludes; the same widening in a non-geographic community
//! concludes; a geographic unseat (a counted removal) adds nobody. On
//! sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    accept_invitation, counted_removal, counted_widening, found_room, further_voice,
    location_proof, propose_member, Change, Founder, Founding, GroupKind, LocationPlacement,
    LocationProofFacts, Pen, Proposal, RoomVoice,
};
use ciris_persist::ask::seats::{row_reading, RowReading};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, Draft};
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::Digest32;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: [u8; 32], dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "geo-hold").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("geo-hold-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("geo-hold".into()),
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
    p.engine.sign_draft(d).await.expect("sign")
}

fn row_of(st: &[u8]) -> Digest32 {
    ciris_persist::federation::edition2::names::RowId::of_statement(st)
        .expect("row")
        .0
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

/// The founding draft with `cohort_subkind: geographic` and its constraint
/// (`cohort_subkind_payload.geographic_constraint`, ruling C42) added to
/// the payload. No producer states a subkind, so the payload is extended
/// by hand under the same header fields.
fn geographic(pen: &Pen, group: &str, d: &Draft) -> Draft {
    let Value::Map(mut m) = cde::decode(&d.payload).unwrap() else {
        panic!("payload map")
    };
    let cell = h3o::LatLng::new(37.0, -122.0)
        .unwrap()
        .to_cell(h3o::Resolution::Three)
        .to_string();
    let t = |s: &str| Value::Text(s.to_owned());
    m.push((t("cohort_subkind"), t("geographic")));
    m.push((
        t("cohort_subkind_payload"),
        Value::Map(vec![(
            t("geographic_constraint"),
            Value::Map(vec![
                (t("cell_id"), Value::Text(cell)),
                (t("cell_resolution"), Value::Uint(3)),
            ]),
        )]),
    ));
    m.sort_by_key(|(k, _)| cde::encode(k));
    draft_row(
        &pen.kid,
        &pen.iss,
        group,
        "scores",
        &ciris_verify_core::namespace_match::family_id("group:roster"),
        &Value::Map(m),
    )
    .expect("geographic founding draft")
}

/// `widening` with a further row under `refs.also.cites` (the producer's
/// widening cites only the joiner's acceptance; a geographic room also cites
/// the joiner's location proof, CC 3.2).
fn also_cite(pen: &Pen, group: &str, member: &str, widening: &Draft, proof: &Digest32) -> Draft {
    let _ = group;
    let Value::Map(mut m) = cde::decode(&widening.payload).unwrap() else {
        panic!("payload map")
    };
    for (k, v) in &mut m {
        if k.as_text() != Some("refs") {
            continue;
        }
        let Value::Map(refs) = v else { panic!("refs") };
        for (rk, rv) in refs.iter_mut() {
            if rk.as_text() != Some("also") {
                continue;
            }
            let Value::Map(also) = rv else { panic!("also") };
            for (ak, av) in also.iter_mut() {
                if ak.as_text() != Some("cites") {
                    continue;
                }
                let Value::Array(items) = av else {
                    panic!("cites")
                };
                items.push(ciris_verify_core::edition2::row_ref(proof));
                items.sort_by_key(cde::encode);
            }
        }
    }
    draft_row(
        &pen.kid,
        &pen.iss,
        member,
        "scores",
        &ciris_verify_core::namespace_match::family_id("membership:{stage}"),
        &Value::Map(m),
    )
    .expect("widening draft")
}

async fn reading(e: &Engine, row: &Digest32) -> RowReading {
    let d = e.federation_directory();
    row_reading(
        d.as_ref(),
        &ciris_persist::federation::edition2::names::RowId(*row),
    )
    .await
    .expect("answered")
}

/// Found a room of A, B and D (geographic or not), seat C by a widening, then
/// remove B (voiced by A and D: a community's counted removal takes two
/// voices besides the member it removes, CC 4.5.13, so a room of two founders
/// could never conclude one). Returns the readings of (founding, widening, removal).
async fn scenario(
    dsn: &str,
    geo: bool,
    locate_c: Option<(f64, f64)>,
) -> (RowReading, RowReading, RowReading, Option<String>) {
    let seed = |b: u8| {
        let mut s = [b; 32];
        s[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        s
    };
    let a = person(seed(0xA1), dsn).await;
    let b = person(seed(0xB2), dsn).await;
    let c = person(seed(0xC3), dsn).await;
    let d3 = person(seed(0xD4), dsn).await;
    let e = &a.engine;
    for p in [&a, &b, &c, &d3] {
        e.put_edition2_statement(&p.record, None)
            .await
            .expect("key record");
    }
    let at = now_ms() - 120_000;
    let founders = [&a, &b, &d3].map(|p| Founder {
        key: p.pen.iss.clone(),
        role: None,
    });
    let nonce: [u8; 32] = *uuid::Uuid::new_v4()
        .as_bytes()
        .repeat(2)
        .first_chunk()
        .unwrap();
    // A geographic founding names each founder's `location_proof:v1` under
    // `refs.also.cites` (CC 3.2): each founder states one in the commons.
    let mut proofs: Vec<Digest32> = Vec::new();
    if geo {
        let cell = h3o::LatLng::new(37.0, -122.0)
            .unwrap()
            .to_cell(h3o::Resolution::Five)
            .to_string();
        for p in [&a, &b, &d3] {
            let st = sign(
                p,
                &location_proof(
                    &p.pen,
                    &LocationProofFacts {
                        cell_id: &cell,
                        cell_resolution: 5,
                        asserted_at_ms: at - 1000,
                        valid_until_ms: Some(at + 30 * 86_400_000),
                        placement: LocationPlacement::Commons,
                    },
                )
                .expect("location proof"),
            )
            .await;
            e.put_edition2_statement(&st, None)
                .await
                .expect("location proof");
            proofs.push(row_of(&st));
        }
    }
    let holder = [a.pen.iss.as_str()];
    let room = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "geo",
            founders: &founders,
            duty_holders: &[("moderate", &holder)],
            consensus_protocol: "majority",
            founded_at_ms: at,
            nonce: &nonce,
            membership: None,
            cites: &proofs,
            voice: None,
        },
    )
    .expect("found_room");
    let draft = if geo {
        geographic(&a.pen, &room.group, &room.draft)
    } else {
        room.draft.clone()
    };
    let f_a = sign(&a, &draft).await;
    let f_b = sign(&b, &further_voice(&f_a, &b.pen).unwrap()).await;
    let f_d = sign(&d3, &further_voice(&f_a, &d3.pen).unwrap()).await;
    for st in [&f_a, &f_b, &f_d] {
        e.put_edition2_statement(st, None).await.expect("founding");
    }
    let head = row_of(&f_a);

    // Seat C: proposal (A), acceptance (C), the counted widening (A and B).
    let prop = sign(
        &a,
        &propose_member(
            &a.pen,
            &c.pen.iss,
            &Proposal {
                voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
                kind: GroupKind::Community,
                group: &room.group,
                head: &head,
                role: None,
                asserted_at_ms: at + 1000,
                expires_at_ms: at + 86_400_000,
                voice: RoomVoice::Public,
            },
        )
        .unwrap(),
    )
    .await;
    let acc = sign(
        &c,
        &accept_invitation(
            &c.pen,
            GroupKind::Community,
            &room.group,
            &row_of(&prop),
            None,
            &RoomVoice::Public,
            &[],
            at + 2000,
        )
        .unwrap(),
    )
    .await;
    fn change<'a>(group: &'a str, head: &'a Digest32, member: &'a str, ms: u64) -> Change<'a> {
        Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group,
            member,
            head,
            further_heads: &[],
            effective_at_ms: ms,
            asserted_at_ms: ms,
            voice: RoomVoice::Public,
        }
    }
    let c_iss = c.pen.iss.clone();
    // C's own proof (at the given place), cited by the widening.
    let mut c_proof: Option<Digest32> = None;
    if let Some((lat, lng)) = locate_c {
        let cell = h3o::LatLng::new(lat, lng)
            .unwrap()
            .to_cell(h3o::Resolution::Five)
            .to_string();
        let st = sign(
            &c,
            &location_proof(
                &c.pen,
                &LocationProofFacts {
                    cell_id: &cell,
                    cell_resolution: 5,
                    asserted_at_ms: at,
                    valid_until_ms: Some(at + 30 * 86_400_000),
                    placement: LocationPlacement::Commons,
                },
            )
            .expect("location proof"),
        )
        .await;
        e.put_edition2_statement(&st, None)
            .await
            .expect("location proof");
        c_proof = Some(row_of(&st));
    }
    let widening = counted_widening(
        &a.pen,
        &change(&room.group, &head, &c_iss, at + 3000),
        &row_of(&acc),
        None,
        at + 3000,
    )
    .unwrap();
    let widening = match c_proof {
        Some(p) => also_cite(&a.pen, &room.group, &c_iss, &widening, &p),
        None => widening,
    };
    let wd_a = sign(&a, &widening).await;
    let wd_b = sign(&b, &further_voice(&wd_a, &b.pen).unwrap()).await;
    for st in [&prop, &acc, &wd_a, &wd_b] {
        e.put_edition2_statement(st, None)
            .await
            .expect("kept, never refused");
    }

    // Unseat B (nobody added): A and D voice it.
    let b_iss = b.pen.iss.clone();
    let rm_a = sign(
        &a,
        &counted_removal(
            &a.pen,
            &change(&room.group, &head, &b_iss, at + 4000),
            at + 4000,
            &[],
            None,
        )
        .unwrap(),
    )
    .await;
    let rm_b = sign(&d3, &further_voice(&rm_a, &d3.pen).unwrap()).await;
    for st in [&rm_a, &rm_b] {
        e.put_edition2_statement(st, None).await.expect("removal");
    }

    let held = e
        .edition2_held_reason(row_of(&wd_a))
        .await
        .expect("read")
        .map(|h| h.reason);
    (
        reading(e, &head).await,
        reading(e, &row_of(&wd_a)).await,
        reading(e, &row_of(&rm_a)).await,
        held,
    )
}

async fn run(dsn: &str) {
    let (f, w, r, held) = scenario(dsn, true, None).await;
    assert_eq!(f, RowReading::Concluded, "geographic founding");
    assert_eq!(
        w,
        RowReading::GeographicMemberUnlocated,
        "a geographic widening that seats a member with no proof concludes nothing"
    );
    assert_eq!(held.as_deref(), Some("geographic_member_unlocated"));
    assert_eq!(r, RowReading::Concluded, "a geographic unseat concludes");

    let (f, w, r, held) = scenario(dsn, true, Some((37.0, -122.0))).await;
    assert_eq!(f, RowReading::Concluded, "geographic founding");
    assert_eq!(
        w,
        RowReading::Concluded,
        "a geographic widening whose joiner cites an in-force, contained proof concludes"
    );
    assert_eq!(held, None);
    assert_eq!(r, RowReading::Concluded, "a geographic unseat concludes");

    // Sydney is not inside the constraint cell (California).
    let (f, w, r, held) = scenario(dsn, true, Some((-33.8, 151.2))).await;
    assert_eq!(f, RowReading::Concluded, "geographic founding");
    assert_eq!(
        w,
        RowReading::GeographicMemberUnlocated,
        "a proof outside the constraint cell admits nobody"
    );
    assert_eq!(held.as_deref(), Some("geographic_member_unlocated"));
    assert_eq!(r, RowReading::Concluded, "a geographic unseat concludes");

    let (f, w, r, held) = scenario(dsn, false, None).await;
    assert_eq!(f, RowReading::Concluded, "founding");
    assert_eq!(
        w,
        RowReading::Concluded,
        "a non-geographic widening concludes"
    );
    assert_eq!(held, None);
    assert_eq!(r, RowReading::Concluded, "removal");
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_geographic_widening_concludes_as_the_kernel_admits_the_member() {
    run("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_geographic_widening_concludes_as_the_kernel_admits_the_member() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn).await;
}
