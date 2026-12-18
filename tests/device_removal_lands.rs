//! A person with three devices removes one: the removal's second yes in each
//! form side by side (a separate `roster_vote` assent signed with the
//! device's own pen; a `further_voice` on the removal under the device's own
//! `iss`; a `further_voice` under the person's `iss`), each also with the
//! removal naming the removed key's rows as trusted. Printed: how the removal
//! and each vote read, what is missing, and who is on the list afterwards.
//! Asserted: every form is put without a refusal, and the removed key is off the
//! list exactly where the removal's past holds the third device's landed add.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::produce::{
    evict_device, further_voice, key_record, occurrence, BindingScope, Eviction, GrantPlacement,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::{devices_of, row_reading};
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

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row")
}

fn word(r: &Result<StatementOutcome, ciris_persist::federation::Error>) -> String {
    match r {
        Ok(StatementOutcome::Pending { .. }) => "pending".to_owned(),
        Ok(_) => "kept".to_owned(),
        Err(e) => format!("REFUSED: {e}"),
    }
}

async fn run(dsn: &str, backend: &str) -> Vec<String> {
    let mut fails = Vec::new();
    // form: 0 separate roster_vote, 1 further_voice own iss, 2 further_voice person iss
    for form in 0..3usize {
        for (trusted, with_yes) in [(false, true), (false, false), (true, false), (true, true)] {
            let p = person_at("sqlite::memory:", "user").await;
            let d2 = person_at("sqlite::memory:", "user").await;
            let d3 = person_at("sqlite::memory:", "user").await;
            let p_row = row(&p.record);
            let rec_of = |dev: &Person| {
                key_record(&KeyRecord {
                    key: &dev.key,
                    identity_types: &["user"],
                    asserted_at_ms: 1_000,
                    valid_until_ms: None,
                    evidence: None,
                    room: None,
                    issuer: Some(&p.pen.iss),
                })
                .expect("record")
            };
            let d2_rec = d2.engine.sign_draft(&rec_of(&d2)).await.expect("sign");
            let d3_rec = d3.engine.sign_draft(&rec_of(&d3)).await.expect("sign");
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
                .sign_draft(&add(&d2, &p_row, &[row(&d2_rec).0], 2_000))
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
                .sign_draft(&add(&d3, &add2_row, &[row(&d3_rec).0], 3_000))
                .await
                .expect("sign");
            let add3_d = d3
                .engine
                .sign_draft(&further_voice(&add3_p, &d3.pen).expect("voice"))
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
            let store = person_at(dsn, "node").await.engine;
            for r in [
                &p.record, &d2_rec, &d3_rec, &add2_p, &add2_d, &add3_p, &add3_d, &yes,
            ] {
                let _ = store.put_edition2_statement(r, None).await;
            }
            let dir = store.federation_directory();
            let before = devices_of(
                dir.as_ref(),
                &p.pen.iss,
                false,
                ciris_persist::ask::seats::Reader::Everyone,
            )
            .await
            .map(|v| v.len());
            let tips: Vec<[u8; 32]> = if trusted {
                store
                    .trusted_through_of(&d2.pen.iss)
                    .await
                    .map(|v| v.iter().map(|r| r.0).collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let mut cites = vec![
                p_row.0,
                row(&d2_rec).0,
                add2_row.0,
                row(&d3_rec).0,
                add3_row.0,
            ];
            // the answer through which D3's add landed
            if with_yes {
                cites.push(row(&yes).0);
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
                    trusted_through: &tips,
                    asserted_at_ms: 6_000,
                },
            )
            .expect("eviction");
            let ev_p = p.engine.sign_draft(&ev).await.expect("sign");
            let ev_row = row(&ev_p);
            let second = match form {
                0 => {
                    let v = roster_vote(
                        d3.engine.federation_directory().as_ref(),
                        &d3.pen,
                        VoteState::Assent,
                        &p.pen.iss,
                        &ev_row.0,
                        &p.pen.iss,
                        None,
                        6_001,
                    )
                    .await
                    .expect("vote");
                    d3.engine.sign_draft(&v).await.expect("sign")
                }
                1 => d3
                    .engine
                    .sign_draft(&further_voice(&ev_p, &d3.pen).expect("voice"))
                    .await
                    .expect("sign"),
                _ => {
                    let pen = Pen {
                        kid: d3.pen.kid,
                        iss: p.pen.iss.clone(),
                    };
                    d3.engine
                        .sign_draft(&further_voice(&ev_p, &pen).expect("voice"))
                        .await
                        .expect("sign")
                }
            };
            let r1 = store.put_edition2_statement(&ev_p, None).await;
            let r2 = store.put_edition2_statement(&second, None).await;
            let name = [
                "roster_vote by D3's own pen",
                "further_voice, D3's own iss",
                "further_voice, the person's iss",
            ][form];
            let after = devices_of(
                dir.as_ref(),
                &p.pen.iss,
                false,
                ciris_persist::ask::seats::Reader::Everyone,
            )
            .await;
            let d2_listed = after
                .as_ref()
                .map(|v| v.iter().any(|d| d.key == d2.pen.iss))
                .ok();
            println!(
                "[{backend}] {name}, trusted_through {}, names the assent to the add {with_yes}: list before {before:?}; removal {} / second yes {}; removal reads {:?}, lacks {:?}; second yes reads {:?}, lacks {:?}; list after {:?}, D2 listed {d2_listed:?}",
                if trusted { "D2's rows" } else { "none" },
                word(&r1),
                word(&r2),
                row_reading(dir.as_ref(), &ev_row).await,
                ciris_persist::ask::admit::lacks(dir.as_ref(), &ev_row).await,
                row_reading(dir.as_ref(), &row(&second)).await,
                ciris_persist::ask::admit::lacks(dir.as_ref(), &row(&second)).await,
                after.map(|v| v.len()),
            );
            // D3's yes counts where D3's own add landed in the removal's past:
            // the removal names the assent to that add. Without it the removal
            // has one voice of two and D2 stays; the assent among the rows the
            // removal only trusts is no part of its past.
            // A further voice under D3's own reference is no voice: a key on a
            // person's list signs as that person.
            let removed = with_yes && form != 1;
            if d2_listed != Some(!removed) {
                fails.push(format!(
                    "[{backend}] {name}, trusted_through {}, names the assent {with_yes}: D2 on the list afterwards is {d2_listed:?}, expected {}",
                    if trusted { "D2's rows" } else { "none" },
                    !removed
                ));
            }
            if r1.is_err() || r2.is_err() {
                fails.push(format!(
                    "[{backend}] {name}: refused {} / {}",
                    word(&r1),
                    word(&r2)
                ));
            }
        }
    }
    fails
}

#[test]
fn sqlite_a_person_with_three_devices_removes_one() {
    big(|| async {
        let fails = run("sqlite::memory:", "sqlite").await;
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_person_with_three_devices_removes_one() {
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
