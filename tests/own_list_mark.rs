//! `Engine::own_list_mark`: `None` for a node that belongs to no person; for
//! P's own node a mark that changes with each event of P's list (an add, an
//! assent, a removal) and stays the same for an ordinary post (an unrelated
//! key's record), and after the store is reopened. Sqlite (a file) and
//! postgres.
#![cfg(feature = "sqlite")]
#![allow(clippy::too_many_arguments)]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::occurrence_plan::{plan_evictions, plan_occurrences, PlannedDraft};
use ciris_persist::ask::produce::owner_binding_for;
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
    person_seeded(dsn, ty, fresh()).await
}

async fn person_seeded(dsn: &str, ty: &str, seed: [u8; 32]) -> Person {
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
    println!(
        "plan for {what}: heads {:?}, answers {:?}, devices known {:?}",
        owed.heads
            .iter()
            .map(|h| hex::encode(&h[..6]))
            .collect::<Vec<_>>(),
        owed.answers.len(),
        devices_of(
            dir.as_ref(),
            &p.pen.iss,
            true,
            ciris_persist::ask::seats::Reader::Everyone
        )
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

async fn mark(e: &Engine) -> Option<(String, [u8; 32])> {
    e.own_list_mark().await.expect("own_list_mark")
}

async fn run(dsn_s: &str, backend: &str, seed: [u8; 32]) -> Vec<String> {
    let mut fails = Vec::new();
    let s_node = person_seeded(dsn_s, "node", seed).await;
    let store = &s_node.engine;
    let p = person_at("sqlite::memory:", "user").await;
    let [d2, d3] = [
        person_at("sqlite::memory:", "user").await,
        person_at("sqlite::memory:", "user").await,
    ];
    let q = person_at("sqlite::memory:", "user").await;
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
    put(store, &s_node.record, "S's record", &mut fails).await;
    if mark(store).await.is_some() {
        fails.push(format!(
            "[{backend}] a node that belongs to no person has a mark"
        ));
    }
    put(store, &p.record, "P's record", &mut fails).await;
    let p_row = row(&p.record);
    let d = owner_binding_for(
        &p.pen,
        &s_node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        None,
        1_500,
    )
    .expect("binding");
    let by_p = p.engine.sign_draft(&d).await.expect("sign");
    let by_n = s_node
        .engine
        .sign_draft(&further_voice(&by_p, &s_node.pen).expect("voice"))
        .await
        .expect("sign");
    put(store, &by_p, "S bound to P: P", &mut fails).await;
    put(store, &by_n, "S bound to P: S", &mut fails).await;
    let m0 = mark(store).await;
    match &m0 {
        Some((who, _)) if *who == p.pen.iss => {}
        other => fails.push(format!(
            "[{backend}] the node's person must be P, is {:?}",
            other.as_ref().map(|o| &o.0)
        )),
    }
    let mut seen = vec![m0.clone()];
    let mut step = |name: &str, m: Option<(String, [u8; 32])>, fails: &mut Vec<String>| {
        if seen.contains(&m) {
            fails.push(format!("[{backend}] the mark did not change at: {name}"));
        }
        seen.push(m);
    };
    // an ordinary post: an unrelated key's record
    put(store, &q.record, "Q's record", &mut fails).await;
    let m_post = mark(store).await;
    if m_post != m0 {
        fails.push(format!("[{backend}] the mark changed for an ordinary post"));
    }
    let a2 = add_planned(
        store, &p, &d2, &r2, None, &p_row, 2_000, "add D2", &mut fails,
    )
    .await;
    step("D2's add", mark(store).await, &mut fails);
    let a3 = add_planned(
        store,
        &p,
        &d3,
        &r3,
        Some(&d2),
        &a2.unwrap_or(p_row),
        3_000,
        "add D3",
        &mut fails,
    )
    .await;
    step("D3's add with D2's assent", mark(store).await, &mut fails);
    let (Some(a2), Some(a3)) = (a2, a3) else {
        fails.push(format!("[{backend}] SET-UP: the adds did not land"));
        return fails;
    };
    let dir = store.federation_directory();
    let plan = plan_evictions(
        dir.as_ref(),
        &p.pen.iss,
        &[],
        std::slice::from_ref(&d2.pen.iss),
    )
    .await
    .expect("plan");
    let Some(w) = plan.withdrawals.iter().find(|w| w.device == d2.pen.iss) else {
        fails.push(format!("[{backend}] SET-UP: no removal owed"));
        return fails;
    };
    let cites = [p_row.0, row(&r2).0, a2.0, row(&r3).0, a3.0];
    let t = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &d2.pen.iss,
        author: None,
        for_key_id: None,
        revoked_at_ms: 6_000,
        effective_at_ms: 6_000,
        head: &w.heads[0],
        further_heads: &[],
        cites: &cites,
        trusted_through: &[],
        asserted_at_ms: 6_000,
    };
    let d = match w.draft(&p.pen, &t).expect("draft") {
        PlannedDraft::Row(d) => d,
        PlannedDraft::Addressed { draft, .. } => draft,
    };
    let ev = p.engine.sign_draft(&d).await.expect("sign");
    put(store, &ev, "removal", &mut fails).await;
    step("the removal proposal", mark(store).await, &mut fails);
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
    put(store, &v, "removal assent", &mut fails).await;
    step("the removal's assent", mark(store).await, &mut fails);
    let last = mark(store).await;
    // after a post again: unchanged
    put(
        store,
        &person_at("sqlite::memory:", "user").await.record,
        "another post",
        &mut fails,
    )
    .await;
    if mark(store).await.map(|m| m.1) != last.as_ref().map(|m| m.1) {
        fails.push(format!(
            "[{backend}] the mark changed for a second ordinary post"
        ));
    }
    fails
}

#[test]
fn sqlite_own_list_mark() {
    big(|| async {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mark.db");
        let dsn = format!("sqlite:///{}", path.display());
        let seed = fresh();
        let mut fails = run(&dsn, "sqlite", seed).await;
        // reopened: the same store gives the same mark
        let again = person_seeded(&dsn, "node", seed).await;
        let m_again = again.engine.own_list_mark().await.expect("mark");
        match &m_again {
            Some(_) => {}
            None => fails.push("[sqlite] a reopened store lost its person".into()),
        }
        drop(again);
        let third = person_seeded(&dsn, "node", seed).await;
        if third.engine.own_list_mark().await.expect("mark") != m_again {
            fails.push("[sqlite] the mark differs between two reopenings".into());
        }
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_own_list_mark() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let fails = run(&dsn, "postgres", fresh()).await;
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
