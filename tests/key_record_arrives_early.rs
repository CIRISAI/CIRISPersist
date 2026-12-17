//! A key record that arrives before the record that proves its issuer must be
//! HELD, never refused with a database error: a sender may not offer it
//! again. B has its own first record (held). A's record that issues B arrives
//! while A's own record is not held, then A's record arrives and A's record
//! for B is put again; everything is readable and every put is answered
//! "kept" or "pending", never refused. Both backends.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::produce::{
    evict_device, further_voice, key_record, occurrence, owner_binding, BindingScope, Eviction,
    GrantPlacement, KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::{person_of_key, row_concluded};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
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

/// One key with an engine of its own (used to sign only) and its record.
struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person_at(dsn: &str, ty: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "table").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("table-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("table".into()),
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

fn word(r: &Result<StatementOutcome, ciris_persist::federation::Error>) -> String {
    match r {
        Ok(StatementOutcome::KeyPlane { .. }) => "kept (key plane)".to_owned(),
        Ok(StatementOutcome::Row { .. }) => "kept (row)".to_owned(),
        Ok(StatementOutcome::Voice { .. }) => "kept (voice)".to_owned(),
        Ok(StatementOutcome::Pending { .. }) => "pending".to_owned(),
        Ok(StatementOutcome::Dropped { .. }) => "dropped".to_owned(),
        Err(e) => format!("REFUSED: {e} / {e:?}"),
    }
}

async fn run(dsn: &str, backend: &str) -> Vec<String> {
    let mut fails = Vec::new();
    let store = person_at(dsn, "node").await.engine;
    let mut ends: Vec<String> = Vec::new();
    // every order of A's own record, B's own record and A's record for B
    for order in [
        [0usize, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let a = person_at("sqlite::memory:", "user").await;
        let b = person_at("sqlite::memory:", "user").await;
        let by_a = key_record(&KeyRecord {
            key: &b.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&a.pen.iss),
        })
        .expect("record draft");
        let b_by_a = b.engine.sign_draft(&by_a).await.expect("B signs");
        let rows = [
            ("A's own record", &a.record),
            ("B's own record", &b.record),
            ("A's record for B", &b_by_a),
        ];
        let names: Vec<&str> = order.iter().map(|i| rows[*i].0).collect();
        println!("[{backend}] order {names:?}");
        for i in order {
            let r = store.put_edition2_statement(rows[i].1, None).await;
            println!("[{backend}]   {}: {}", rows[i].0, word(&r));
            let older = store
                .federation_directory()
                .lookup_public_key(&b.pen.iss)
                .await
                .map(|o| o.map(|k| k.identity_type));
            println!("[{backend}]     the older key table for B: {older:?}");
            if r.is_err() {
                fails.push(format!(
                    "[{backend}] order {names:?}: {} is refused, not held: {}",
                    rows[i].0,
                    word(&r)
                ));
            }
        }
        let dir = store.federation_directory();
        let who = person_of_key(
            dir.as_ref(),
            &b.pen.iss,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await;
        println!(
            "[{backend}]   person_of_key(B, ciris_persist::ask::seats::Reader::Everyone, ciris_persist::ask::seats::Reader::Everyone) = {who:?}"
        );
        // once all three are held, putting A's record for B again is kept
        let again = store.put_edition2_statement(&b_by_a, None).await;
        println!(
            "[{backend}]   A's record for B, put again: {}",
            word(&again)
        );
        let end = store
            .federation_directory()
            .lookup_public_key(&b.pen.iss)
            .await
            .map(|o| {
                o.map(|k| {
                    (
                        k.identity_type,
                        k.scrub_key_id == b.pen.iss,
                        format!("{:?}", k.valid_from),
                        format!("{:?}", k.valid_until),
                    )
                })
            });
        println!("[{backend}]   the older key table for B at the end: {end:?}");
        ends.push(format!("{end:?}"));
        if again.is_err() {
            fails.push(format!(
                "[{backend}] order {names:?}: put again is refused: {}",
                word(&again)
            ));
        }
    }
    // A's record never comes: B's record issued by A stays waiting, nothing
    // fails, an unrelated key is kept, and B's own record, once held, is B's
    // entry in the older table.
    {
        let a = person_at("sqlite::memory:", "user").await;
        let b = person_at("sqlite::memory:", "user").await;
        let other = person_at("sqlite::memory:", "user").await;
        let by_a = key_record(&KeyRecord {
            key: &b.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&a.pen.iss),
        })
        .expect("record draft");
        let b_by_a = b.engine.sign_draft(&by_a).await.expect("B signs");
        let r1 = store.put_edition2_statement(&b_by_a, None).await;
        let r2 = store.put_edition2_statement(&other.record, None).await;
        let waiting = store
            .federation_directory()
            .lookup_public_key(&b.pen.iss)
            .await
            .map(|o| o.is_some());
        println!(
            "[{backend}] A never comes: record for B {}, an unrelated key {}, older table for B {waiting:?}",
            word(&r1),
            word(&r2)
        );
        if r1.is_err() || r2.is_err() || !matches!(waiting, Ok(false)) {
            fails.push(format!(
                "[{backend}] A never comes: waiting record {}, unrelated key {}, older table {waiting:?}",
                word(&r1),
                word(&r2)
            ));
        }
        let r3 = store.put_edition2_statement(&b.record, None).await;
        let own = store
            .federation_directory()
            .lookup_public_key(&b.pen.iss)
            .await
            .map(|o| o.map(|k| k.scrub_key_id == b.pen.iss));
        println!(
            "[{backend}] A never comes, then B's own record: {} / {own:?}",
            word(&r3)
        );
        if r3.is_err() || !matches!(own, Ok(Some(true))) {
            fails.push(format!(
                "[{backend}] A never comes, then B's own record: {} / {own:?}",
                word(&r3)
            ));
        }
    }
    if ends.iter().any(|e| e != &ends[0]) || !ends[0].contains("Some") {
        fails.push(format!(
            "[{backend}] the six orders end in different states: {ends:?}"
        ));
    }
    fails.extend(states(dsn, backend).await);
    fails
}

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row")
}

/// What the older key table, the revocation read and the person read say of
/// `key` in `store`.
async fn older(store: &Engine, key: &Pen, label: &str, backend: &str) {
    let dir = store.federation_directory();
    let k = dir.lookup_public_key(&key.iss).await;
    println!(
        "[{backend}] {label}: lookup_public_key = {:?}",
        k.as_ref()
            .map(|o| o.as_ref().map(|k| k.identity_type.clone()))
    );
    println!(
        "[{backend}] {label}: revocations_for = {:?}",
        dir.revocations_for(&key.iss).await.map(|v| v.len())
    );
    println!(
        "[{backend}] {label}: person_of_key = {:?}",
        person_of_key(
            dir.as_ref(),
            &key.iss,
            ciris_persist::ask::seats::Reader::Everyone
        )
        .await
    );
}

/// D2's key record issued by P stays pending: does it reach the older key
/// table, and how does it read before and after D2 is removed? Printed only,
/// with a control (D2 issuing its own record). P has three devices so that a
/// removal of D2 has two counted voices.
async fn states(dsn: &str, backend: &str) -> Vec<String> {
    let mut fails = Vec::new();
    for control in [false, true] {
        let who = if control { "control" } else { "issued" };
        let p = person_at("sqlite::memory:", "user").await;
        let d2 = person_at("sqlite::memory:", "user").await;
        let h = person_at("sqlite::memory:", "user").await;
        let p_row = row(&p.record);
        let rec_of = |dev: &Person| {
            key_record(&KeyRecord {
                key: &dev.key,
                identity_types: &["user"],
                asserted_at_ms: 1_000,
                valid_until_ms: None,
                evidence: None,
                room: None,
                issuer: if control { None } else { Some(&p.pen.iss) },
            })
            .expect("record")
        };
        let d2_rec = d2.engine.sign_draft(&rec_of(&d2)).await.expect("sign");
        let h_rec = h.engine.sign_draft(&rec_of(&h)).await.expect("sign");
        let (d2_rec_row, h_rec_row) = (row(&d2_rec), row(&h_rec));
        let add = |dev: &Person, head: &RowId, cites: &[[u8; 32]], at: u64| {
            occurrence(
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
                    cites,
                    room_binding_xwing_pubkey: None,
                    for_key_id: None,
                    at: BindingScope::SelfScope,
                },
            )
            .expect("add")
        };
        let add2_p = p
            .engine
            .sign_draft(&add(&d2, &p_row, &[d2_rec_row.0], 2_000))
            .await
            .expect("sign");
        let add2_d = d2
            .engine
            .sign_draft(&further_voice(&add2_p, &d2.pen).expect("voice"))
            .await
            .expect("sign");
        let add2_row = row(&add2_p);
        let add3_p = p
            .engine
            .sign_draft(&add(&h, &add2_row, &[h_rec_row.0], 3_000))
            .await
            .expect("sign");
        let add3_d = h
            .engine
            .sign_draft(&further_voice(&add3_p, &h.pen).expect("voice"))
            .await
            .expect("sign");
        let add3_row = row(&add3_p);
        let yes = roster_vote(
            d2.engine.federation_directory().as_ref(),
            &d2.pen,
            VoteState::Assent,
            &p.pen.iss,
            &add3_row.0,
            &p.pen.iss,
            None,
            3_001,
        )
        .await
        .expect("assent");
        let yes = d2.engine.sign_draft(&yes).await.expect("sign");
        // a row D2 signs before the removal: a claim of a node
        let n = person_at("sqlite::memory:", "node").await;
        let claim = owner_binding(
            &Pen {
                kid: d2.pen.kid,
                iss: p.pen.iss.clone(),
            },
            &n.pen.iss,
            &["infra:serve".to_owned()],
            &BindingScope::SelfScope,
            3_500,
        )
        .expect("claim");
        let claim_d = d2.engine.sign_draft(&claim).await.expect("sign");
        let claim_n = n
            .engine
            .sign_draft(&further_voice(&claim_d, &n.pen).expect("voice"))
            .await
            .expect("sign");
        // the removal of D2, named with and without D2's record
        let mut removals: Vec<(&str, Vec<Vec<u8>>, RowId)> = Vec::new();
        for (label, with_record) in [("not reaching D2's record", false), ("reaching it", true)] {
            let mut cites = vec![p_row.0, add2_row.0, h_rec_row.0, add3_row.0];
            if with_record {
                cites.push(d2_rec_row.0);
            }
            let ev = evict_device(
                &p.pen,
                &Eviction {
                    placement: GrantPlacement::SelfScope,
                    identity_key_id: &p.pen.iss,
                    occurrence_key_id: &d2.pen.iss,
                    author: None,
                    for_key_id: None,
                    revoked_at_ms: 6_000,
                    effective_at_ms: 6_000,
                    head: &add3_row.0,
                    further_heads: &[],
                    cites: &cites,
                    trusted_through: &[],
                    asserted_at_ms: 6_000,
                },
            )
            .expect("eviction");
            let ev_p = p.engine.sign_draft(&ev).await.expect("sign");
            let ev_row = row(&ev_p);
            let vote = roster_vote(
                h.engine.federation_directory().as_ref(),
                &h.pen,
                VoteState::Assent,
                &p.pen.iss,
                &ev_row.0,
                &p.pen.iss,
                None,
                6_001,
            )
            .await
            .expect("assent");
            let vote = h.engine.sign_draft(&vote).await.expect("sign");
            removals.push((label, vec![ev_p, vote], ev_row));
        }
        let held: Vec<&Vec<u8>> = vec![
            &p.record, &h_rec, &d2_rec, &add2_p, &add2_d, &add3_p, &add3_d, &yes,
        ];
        let early: Vec<(&str, Vec<&Vec<u8>>)> = vec![
            (
                "state 1: D2's record held, its occurrence not",
                vec![&p.record, &d2_rec],
            ),
            (
                "state 2: both held",
                vec![&p.record, &d2_rec, &add2_p, &add2_d],
            ),
        ];
        for (label, rows) in early {
            let store = person_at(dsn, "node").await.engine;
            for r in rows {
                let _ = store.put_edition2_statement(r, None).await;
            }
            older(&store, &d2.pen, &format!("{who} {label}"), backend).await;
        }
        for (label, rows, ev_row) in &removals {
            // a store that holds the rest and D2's claim signed before the removal
            let store = person_at(dsn, "node").await.engine;
            for r in held.iter().copied().chain([&claim_d, &claim_n]) {
                let _ = store.put_edition2_statement(r, None).await;
            }
            let dir = store.federation_directory();
            let adds = row_concluded(dir.as_ref(), &add3_row).await;
            for r in rows {
                let _ = store.put_edition2_statement(r, None).await;
            }
            let landed = row_concluded(dir.as_ref(), ev_row).await;
            println!(
                "[{backend}] {who} removal {label}: H's add landed {adds:?}, the removal landed {landed:?}"
            );
            older(&store, &d2.pen, &format!("{who} removal {label}"), backend).await;
            // the claim signed before the removal, put LAST into a store that holds the rest
            let fresh = person_at(dsn, "node").await.engine;
            for r in held.iter().copied() {
                let _ = fresh.put_edition2_statement(r, None).await;
            }
            for r in rows {
                let _ = fresh.put_edition2_statement(r, None).await;
            }
            let c1 = fresh.put_edition2_statement(&claim_d, None).await;
            println!(
                "[{backend}] {who} removal {label}: D2's claim signed before the removal, put last: {}",
                word(&c1)
            );
        }
        if control {
            let store = person_at(dsn, "node").await.engine;
            for r in [&p.record, &d2_rec] {
                let _ = store.put_edition2_statement(r, None).await;
            }
            let k = store
                .federation_directory()
                .lookup_public_key(&d2.pen.iss)
                .await;
            if !matches!(k, Ok(Some(_))) {
                fails.push(format!(
                    "[{backend}] control: a record D2 issued for itself is not in the older key table: {k:?}"
                ));
            }
        }
    }
    fails
}

#[test]
fn sqlite_a_key_record_that_arrives_early_is_held() {
    big(|| async {
        let fails = run("sqlite::memory:", "sqlite").await;
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_key_record_that_arrives_early_is_held() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let fails = run(&dsn, "postgres").await;
        fresh_pg::drop_pg(&base, &name).await;
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}

fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}
