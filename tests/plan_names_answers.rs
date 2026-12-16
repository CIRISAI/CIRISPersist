//! The planner names the answers a device list stands on. A person adds a
//! device through `plan_occurrences` (the other device assents as its own
//! row), removes one through `plan_evictions` (a second device assents), and
//! adds a further one the same way: each planned row lands. Both backends.
#![cfg(feature = "sqlite")]
#![allow(clippy::too_many_arguments)]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::occurrence_plan::{plan_evictions, plan_occurrences, PlannedDraft};
use ciris_persist::ask::produce::{
    further_voice, key_record, BindingScope, Eviction, GrantPlacement, KeyRecord, Occurrence,
    OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::{devices_of, row_concluded};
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

async fn put(store: &Engine, st: &[u8], what: &str, fails: &mut Vec<String>) {
    match store.put_edition2_statement(st, None).await {
        Ok(StatementOutcome::Pending { .. }) | Ok(_) => {}
        Err(e) => fails.push(format!("{what}: refused: {e}")),
    }
}

/// Add `dev` through the planner: the planned row signed by P and by `dev`,
/// then `assent` (the device that is already on a list of two or more) votes yes.
async fn add_planned(
    store: &Engine,
    p: &Person,
    dev: &Person,
    dev_rec: &[u8],
    assent: Option<&Person>,
    head: &RowId,
    heads_at: Option<Vec<[u8; 32]>>,
    at: u64,
    what: &str,
    fails: &mut Vec<String>,
) -> Option<RowId> {
    put(store, dev_rec, &format!("{what}: record"), fails).await;
    let dir = store.federation_directory();
    let plan = plan_occurrences(dir.as_ref(), &p.pen.iss, std::slice::from_ref(&dev.pen.iss))
        .await
        .expect("plan");
    let Some(owed) = plan.owed.iter().find(|o| o.device == dev.pen.iss) else {
        fails.push(format!(
            "{what}: the plan owes no row for the device: {:?}",
            plan.owed
        ));
        return None;
    };
    let mut owed = owed.clone();
    if let Some(h) = heads_at {
        // a change made beside another one: both stand at the same head
        owed.heads = h;
    }
    let owed = &owed;
    println!(
        "plan for {what}: heads {:?}, answers {:?}, devices known {:?}",
        owed.heads
            .iter()
            .map(|h| hex::encode(&h[..6]))
            .collect::<Vec<_>>(),
        owed.answers.len(),
        devices_of(dir.as_ref(), &p.pen.iss, true)
            .await
            .map(|v| v.len())
    );
    let cites = [row(dev_rec).0];
    let t = Occurrence {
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
        cites: &cites,
        room_binding_xwing_pubkey: None,
        for_key_id: None,
        at: BindingScope::SelfScope,
    };
    let d = match owed.draft(&p.pen, &t).expect("draft") {
        PlannedDraft::Row(d) => d,
        PlannedDraft::Addressed { draft, .. } => draft,
    };
    let by_p = p.engine.sign_draft(&d).await.expect("sign");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("sign");
    put(store, &by_p, &format!("{what}: P's voice"), fails).await;
    put(store, &by_d, &format!("{what}: the device's voice"), fails).await;
    let add_row = row(&by_p);
    if let Some(a) = assent {
        let v = roster_vote(
            a.engine.federation_directory().as_ref(),
            &a.pen,
            VoteState::Assent,
            &p.pen.iss,
            &add_row.0,
            &p.pen.iss,
            None,
            at + 1,
        )
        .await
        .expect("assent");
        let v = a.engine.sign_draft(&v).await.expect("sign");
        println!("assent row {} for {what}", hex::encode(&row(&v).0[..6]));
        put(store, &v, &format!("{what}: the assent"), fails).await;
    }
    let landed = row_concluded(dir.as_ref(), &add_row).await;
    if !matches!(landed, Ok(true)) {
        fails.push(format!("{what}: the planned add did not land: {landed:?}"));
    }
    Some(add_row)
}

async fn run(dsn: &str, backend: &str, one_head: bool) -> Vec<String> {
    let backend = &format!(
        "{backend}{}",
        if one_head {
            ", removal headed at D3's add alone"
        } else {
            ""
        }
    );
    let mut fails = Vec::new();
    let p = person_at("sqlite::memory:", "user").await;
    let [d2, d3, d4] = [
        person_at("sqlite::memory:", "user").await,
        person_at("sqlite::memory:", "user").await,
        person_at("sqlite::memory:", "user").await,
    ];
    let rec = |dev: &Person, at: u64| {
        key_record(&KeyRecord {
            key: &dev.key,
            identity_types: &["user"],
            asserted_at_ms: at,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&p.pen.iss),
        })
        .expect("record")
    };
    let r2 = d2.engine.sign_draft(&rec(&d2, 1_000)).await.expect("sign");
    let r3 = d3.engine.sign_draft(&rec(&d3, 1_001)).await.expect("sign");
    let r4 = d4.engine.sign_draft(&rec(&d4, 1_002)).await.expect("sign");
    let store = person_at(dsn, "node").await.engine;
    put(&store, &p.record, "P's record", &mut fails).await;
    let p_row = row(&p.record);
    let dir = store.federation_directory();
    // 1. D2 joins a list of one: P's voice and D2's are the count.
    let a2 = add_planned(
        &store, &p, &d2, &r2, None, &p_row, None, 2_000, "add D2", &mut fails,
    )
    .await;
    // 2. D3 joins a list of two: D2 assents.
    let a3 = add_planned(
        &store,
        &p,
        &d3,
        &r3,
        Some(&d2),
        &a2.unwrap_or(p_row),
        None,
        3_000,
        "add D3",
        &mut fails,
    )
    .await;
    let three = devices_of(dir.as_ref(), &p.pen.iss, false)
        .await
        .map(|v| v.len());
    println!("[{backend}] after D3: devices {three:?}");
    // 3. D2 is removed through the planner: P proposes, D3 assents.
    let plan = plan_evictions(
        dir.as_ref(),
        &p.pen.iss,
        &[],
        std::slice::from_ref(&d2.pen.iss),
    )
    .await
    .expect("plan");
    println!(
        "[{backend}] the removal plan: {} withdrawal(s), answers named {:?}",
        plan.withdrawals.len(),
        plan.withdrawals
            .iter()
            .map(|w| w.answers.len())
            .collect::<Vec<_>>()
    );
    // the caller's cites: each voice's key record; the plan adds the answers
    println!(
        "[{backend}] D2's add {:?}, D3's add {:?}; the removal's heads {:?}; its answers {:?}",
        a2,
        a3,
        plan.withdrawals
            .iter()
            .map(|w| w
                .heads
                .iter()
                .map(|h| hex::encode(&h[..6]))
                .collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        plan.withdrawals
            .iter()
            .map(|w| w
                .answers
                .iter()
                .map(|h| hex::encode(&h[..6]))
                .collect::<Vec<_>>())
            .collect::<Vec<_>>()
    );
    let cites = [p_row.0, row(&r2).0, row(&r3).0];
    let t = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &d2.pen.iss,
        author: None,
        for_key_id: None,
        revoked_at_ms: 6_000,
        effective_at_ms: 6_000,
        head: &a3.unwrap_or(p_row).0,
        further_heads: &[],
        cites: &cites,
        trusted_through: &[],
        asserted_at_ms: 6_000,
    };
    let mut removal_row = None;
    if let Some(w) = plan.withdrawals.iter().find(|w| w.device == d2.pen.iss) {
        // a template that names a head in the past of the one in force is refused
        // with the newer one named
        let old = Eviction {
            head: &p_row.0,
            ..t
        };
        match w.draft(&p.pen, &old) {
            Err(e) if e.to_string().contains("outdated") => {
                println!("[{backend}] outdated head refused: {e}");
            }
            other => fails.push(format!(
                "[{backend}] an outdated head was not refused: {:?}",
                other.map(|_| ())
            )),
        }
        let mut w = w.clone();
        if one_head {
            w.heads = vec![a3.expect("D3's add").0];
        }
        let d = match w.draft(&p.pen, &t).expect("draft") {
            PlannedDraft::Row(d) => d,
            PlannedDraft::Addressed { draft, .. } => draft,
        };
        let ev = p.engine.sign_draft(&d).await.expect("sign");
        removal_row = Some(row(&ev));
        put(&store, &ev, "removal", &mut fails).await;
        let v = roster_vote(
            d3.engine.federation_directory().as_ref(),
            &d3.pen,
            VoteState::Assent,
            &p.pen.iss,
            &row(&ev).0,
            &p.pen.iss,
            None,
            6_001,
        )
        .await
        .expect("assent");
        let v = d3.engine.sign_draft(&v).await.expect("sign");
        put(&store, &v, "removal: D3's assent", &mut fails).await;
        let landed = row_concluded(dir.as_ref(), &row(&ev)).await;
        println!("[{backend}] the removal landed: {landed:?}");
        if !matches!(landed, Ok(true)) {
            fails.push(format!(
                "[{backend}] the planned removal did not land: {landed:?}"
            ));
        }
    } else {
        fails.push(format!(
            "[{backend}] the plan owes no removal of D2: {:?}",
            plan.withdrawals
        ));
    }
    let after = devices_of(dir.as_ref(), &p.pen.iss, false).await;
    println!(
        "[{backend}] after the removal: {:?}",
        after.as_ref().map(|v| v.len())
    );
    // 4. a fourth device joins a list of two (P, D3): D3 assents.
    let head = removal_row.or(a3).unwrap_or(p_row);
    let a4 = add_planned(
        &store,
        &p,
        &d4,
        &r4,
        Some(&d3),
        &head,
        None,
        7_000,
        "add D4",
        &mut fails,
    )
    .await;
    let end = devices_of(dir.as_ref(), &p.pen.iss, false)
        .await
        .map(|v| v.len());
    println!("[{backend}] after D4: devices {end:?}, D4's add {a4:?}");
    if !matches!(end, Ok(3)) {
        fails.push(format!(
            "[{backend}] after the removal and D4: expected 3 devices (P, D3, D4), got {end:?}"
        ));
    }
    fails.iter().map(|f| f.replace("\n", " ")).collect()
}

/// Two changes made side by side (both at D2's add, neither in the other's
/// past): the next proposal names both as heads.
async fn run_side(dsn: &str, backend: &str) -> Vec<String> {
    let backend = &format!("{backend}, two adds side by side");
    let mut fails = Vec::new();
    let p = person_at("sqlite::memory:", "user").await;
    let [d2, d3, d4] = [
        person_at("sqlite::memory:", "user").await,
        person_at("sqlite::memory:", "user").await,
        person_at("sqlite::memory:", "user").await,
    ];
    let rec = |dev: &Person, at: u64| {
        key_record(&KeyRecord {
            key: &dev.key,
            identity_types: &["user"],
            asserted_at_ms: at,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&p.pen.iss),
        })
        .expect("record")
    };
    let r2 = d2.engine.sign_draft(&rec(&d2, 1_000)).await.expect("sign");
    let r3 = d3.engine.sign_draft(&rec(&d3, 1_001)).await.expect("sign");
    let r4 = d4.engine.sign_draft(&rec(&d4, 1_002)).await.expect("sign");
    let store = person_at(dsn, "node").await.engine;
    put(&store, &p.record, "P's record", &mut fails).await;
    let p_row = row(&p.record);
    let dir = store.federation_directory();
    let a2 = add_planned(
        &store, &p, &d2, &r2, None, &p_row, None, 2_000, "add D2", &mut fails,
    )
    .await;
    let Some(a2) = a2 else {
        return fails;
    };
    let a3 = add_planned(
        &store,
        &p,
        &d3,
        &r3,
        Some(&d2),
        &a2,
        None,
        3_000,
        "add D3",
        &mut fails,
    )
    .await;
    // D4's add stands at D2's add as well: beside D3's, not after it.
    let a4 = add_planned(
        &store,
        &p,
        &d4,
        &r4,
        Some(&d2),
        &a2,
        Some(vec![a2.0]),
        4_000,
        "add D4 beside D3",
        &mut fails,
    )
    .await;
    let (Some(a3), Some(a4)) = (a3, a4) else {
        return fails;
    };
    let plan = plan_evictions(
        dir.as_ref(),
        &p.pen.iss,
        &[],
        std::slice::from_ref(&d2.pen.iss),
    )
    .await
    .expect("plan");
    let mut want = vec![a3.0, a4.0];
    want.sort_unstable();
    match plan.withdrawals.iter().find(|w| w.device == d2.pen.iss) {
        Some(w) if w.heads == want => {
            println!("[{backend}] the removal names both adds as heads");
        }
        other => fails.push(format!(
            "[{backend}] the removal should name both adds as heads: {:?}",
            other.map(|w| w
                .heads
                .iter()
                .map(|h| hex::encode(&h[..6]))
                .collect::<Vec<_>>())
        )),
    }
    fails
}

#[test]
fn sqlite_the_plan_names_the_answers() {
    big(|| async {
        let mut fails = run("sqlite::memory:", "sqlite", false).await;
        fails.extend(run("sqlite::memory:", "sqlite", true).await);
        fails.extend(run_side("sqlite::memory:", "sqlite").await);
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_the_plan_names_the_answers() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let mut fails = run(&dsn, "postgres", false).await;
        fails.extend(run(&dsn, "postgres", true).await);
        fails.extend(run_side(&dsn, "postgres").await);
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
