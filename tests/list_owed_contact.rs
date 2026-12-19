//! A contact that was away while a device was added and removed catches up
//! through the two Engine calls a feed uses: `person_rows(identity, peer)`
//! pages the row ids the peer may receive and `statement_for_peer_by_statement`
//! serves each statement. Every row is planned through `plan_occurrences` /
//! `plan_evictions`. Printed: what the contact is listed, what concludes at
//! the contact, and what the contact then reads of the person's devices.
//! Both backends.
#![cfg(feature = "sqlite")]
#![allow(clippy::too_many_arguments)]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive, owned_nodes, MayReceive};
use ciris_persist::ask::list_owed::{OwedAnswer, OwedInput, OwedRule};
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::occurrence_plan::OwedScope;
use ciris_persist::ask::occurrence_plan::{plan_evictions, plan_occurrences, PlannedDraft};
use ciris_persist::ask::produce::{evict_device, owner_binding_for, Addressed};
use ciris_persist::ask::produce::{
    further_voice, key_record, BindingScope, Eviction, GrantPlacement, KeyRecord, Occurrence,
    OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::{devices_of, person_of_key, row_concluded};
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

async fn bind(
    store: &Engine,
    p: &Person,
    node: &Person,
    to: Option<&Addressed<'_>>,
    ts: u64,
    label: &str,
    fails: &mut Vec<String>,
) {
    let d = owner_binding_for(
        &p.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        to,
        ts,
    )
    .expect("binding draft");
    let by_p = p.engine.sign_draft(&d).await.expect("sign");
    let v = further_voice(&by_p, &node.pen).expect("voice");
    let by_n = node.engine.sign_draft(&v).await.expect("sign");
    put(store, &by_p, &format!("{label}, P"), fails).await;
    put(store, &by_n, &format!("{label}, node"), fails).await;
}

fn template<'a>(
    p: &'a Person,
    dev: &'a Person,
    head: &'a [u8; 32],
    cites: &'a [[u8; 32]],
    at: u64,
) -> Occurrence<'a> {
    Occurrence {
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
        head,
        further_heads: &[],
        cites,
        room_binding_xwing_pubkey: None,
        for_key_id: None,
        at: BindingScope::SelfScope,
    }
}

macro_rules! note {
    ($n:ident, $($a:tt)*) => {{
        let line = format!($($a)*);
        println!("{line}");
        $n.push(line);
    }};
}

/// THE STAND-IN for Kernel's `device_list_owed` (test code only): it answers
/// the ids it was handed, whenever the peer has any claim at all.
struct StandIn(std::cell::RefCell<Vec<RowId>>);

impl OwedRule for StandIn {
    fn owed(&self, input: &OwedInput) -> OwedAnswer {
        if input.device_rows.is_empty() {
            return OwedAnswer::default();
        }
        OwedAnswer {
            owed: self.0.borrow().clone(),
            not_giveable: Vec::new(),
        }
    }
}

/// C takes, from S, the acts D2 signed as P that are addressed to it (the
/// claim: `may_receive` is Yes for them) and the list rows owed to it. No
/// addressed copy of the list is served: C learns of the list from the list.
async fn c_takes(
    store: &Engine,
    c: &Person,
    rule: &StandIn,
    p: &Person,
    acts: &[RowId],
    backend: &str,
    notes: &mut Vec<String>,
    fails: &mut Vec<String>,
) -> Vec<RowId> {
    let sdir = store.federation_directory();
    for id in acts {
        let m = may_receive(sdir.as_ref(), id, &c.pen.iss).await;
        if !matches!(m, Ok(MayReceive::Yes)) {
            fails.push(format!(
                "[{backend}] an act addressed to C is not Yes: {m:?}"
            ));
            continue;
        }
        for bytes in sdir.edition2_voices(id).await.expect("voices") {
            let _ = c.engine.put_edition2_statement(&bytes, None).await;
        }
    }
    let owed = store
        .list_owed_with(&p.pen.iss, &c.pen.iss, rule)
        .await
        .expect("list_owed");
    note!(notes, "[{backend}] owed to C: {} row(s)", owed.len());
    for id in &owed {
        // The list changes stay at `self`: nobody is handed an add or a
        // removal by `may_receive`. A device's key record may go either way:
        // the contact is owed it with the list, and needs it to check the
        // device's statements.
        let family = match ciris_persist::ask::rows::load_row(sdir.as_ref(), id).await {
            Ok(ciris_persist::ask::rows::Loaded::Row(r)) => r.family.clone(),
            _ => String::new(),
        };
        let m = may_receive(sdir.as_ref(), id, &c.pen.iss).await;
        if family != "key:record" && !matches!(m, Ok(MayReceive::No)) {
            fails.push(format!(
                "[{backend}] a list row owed to C ({id:?}, {family}) is not `No` under may_receive: {m:?}"
            ));
        }
        for bytes in sdir.edition2_voices(id).await.expect("voices") {
            let _ = c.engine.put_edition2_statement(&bytes, None).await;
        }
    }
    owed
}

/// v63.3.0 — what the Engine's own rule, the Kernel's, owes C: every row of
/// `must` (a change of P's list that landed), each a row of the list (never
/// `Yes` under `may_receive`, a key record apart). The rows owed are printed
/// with their families.
#[allow(clippy::too_many_arguments)]
async fn kernel_owes(
    store: &Engine,
    p: &Person,
    c: &Person,
    must: &[RowId],
    stage: &str,
    backend: &str,
    notes: &mut Vec<String>,
    fails: &mut Vec<String>,
) {
    let sdir = store.federation_directory();
    let owed = match store.list_owed(&p.pen.iss, &c.pen.iss).await {
        Ok(o) => o,
        Err(e) => {
            fails.push(format!("[{backend}] {stage}: list_owed refused: {e}"));
            return;
        }
    };
    let mut families = Vec::new();
    for id in &owed {
        let family = match ciris_persist::ask::rows::load_row(sdir.as_ref(), id).await {
            Ok(ciris_persist::ask::rows::Loaded::Row(r)) => r.family.clone(),
            _ => "?".to_owned(),
        };
        let m = may_receive(sdir.as_ref(), id, &c.pen.iss).await;
        if family != "key:record" && matches!(m, Ok(MayReceive::Yes)) {
            fails.push(format!(
                "[{backend}] {stage}: the Kernel's rule owes C a row it may receive anyway ({id:?}, {family})"
            ));
        }
        families.push(family);
    }
    families.sort();
    note!(
        notes,
        "[{backend}] {stage}: the Kernel's rule owes C {} row(s): {families:?}",
        owed.len()
    );
    for m in must {
        if !owed.contains(m) {
            fails.push(format!(
                "[{backend}] {stage}: the Kernel's rule does not owe C the landed change {m:?}"
            ));
        }
    }
}

/// What C reads: the devices of P, whether D2 is P's, and whether `node` is
/// one of P's nodes.
async fn c_reads(
    c: &Person,
    p: &Person,
    d2: &Person,
    node: &String,
    backend: &str,
    stage: &str,
    notes: &mut Vec<String>,
) -> (Option<usize>, Option<Option<String>>, bool) {
    let c_dir = c.engine.federation_directory();
    let n = devices_of(
        c_dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .ok()
    .map(|v| v.len());
    let who = person_of_key(
        c_dir.as_ref(),
        &d2.pen.iss,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .ok();
    let owns = owned_nodes(c_dir.as_ref(), &p.pen.iss)
        .await
        .map(|v| v.iter().any(|o| o.node == *node))
        .unwrap_or(false);
    note!(
        notes,
        "[{backend}] {stage}: C reads {n:?} devices; D2 is {who:?}; the node of D2's act is P's: {owns}"
    );
    (n, who, owns)
}

/// D2 signs, as P, an owner binding of `node` addressed to `c`; `node` voices
/// it. Put into S; returns the act's row.
async fn d2_acts(
    store: &Engine,
    p: &Person,
    d2: &Person,
    node: &Person,
    c: &Person,
    ts: u64,
    fails: &mut Vec<String>,
) -> RowId {
    let pen = Pen {
        kid: d2.pen.kid,
        iss: p.pen.iss.clone(),
    };
    let d = owner_binding_for(
        &pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&Addressed {
            contact: &c.pen.iss,
            contact_code: None,
        }),
        ts,
    )
    .expect("act");
    let by_d = d2.engine.sign_draft(&d).await.expect("sign");
    let by_n = node
        .engine
        .sign_draft(&further_voice(&by_d, &node.pen).expect("voice"))
        .await
        .expect("sign");
    put(store, &node.record, "act node's record", fails).await;
    put(store, &by_d, "D2's act", fails).await;
    put(store, &by_n, "D2's act, node's voice", fails).await;
    row(&by_d)
}

async fn run(dsn_s: &str, dsn_c: &str, backend: &str) -> Vec<String> {
    let mut fails = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let s_node = person_at(dsn_s, "node").await;
    let store = &s_node.engine;
    let c = person_at(dsn_c, "user").await;
    let p = person_at("sqlite::memory:", "user").await;
    let [d2, d3] = [
        person_at("sqlite::memory:", "user").await,
        person_at("sqlite::memory:", "user").await,
    ];
    let n = person_at("sqlite::memory:", "node").await;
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
    for (w, r) in [
        ("S", &s_node.record),
        ("P", &p.record),
        ("C", &c.record),
        ("N", &n.record),
    ] {
        put(store, r, &format!("{w}'s record"), &mut fails).await;
    }
    let p_row = row(&p.record);
    let dir = store.federation_directory();
    // S is P's own node; N is bound to C, addressed.
    bind(store, &p, &s_node, None, 1_500, "S bound to P", &mut fails).await;
    bind(
        store,
        &p,
        &n,
        Some(&Addressed {
            contact: &c.pen.iss,
            contact_code: None,
        }),
        2_100,
        "N bound to C",
        &mut fails,
    )
    .await;
    // C is away from here on. D2 and D3 join through the planner.
    let a2 = add_planned(
        store, &p, &d2, &r2, None, &p_row, 2_000, "add D2", &mut fails,
    )
    .await;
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
    let (Some(a2), Some(a3)) = (a2, a3) else {
        fails.push(format!("[{backend}] SET-UP: the adds did not both land"));
        return fails;
    };
    // The planner's rows for the other cohorts, addressed to C.
    let mut planned: Vec<(String, RowId)> = Vec::new();
    let plan = plan_occurrences(dir.as_ref(), &p.pen.iss, &[])
        .await
        .expect("plan");
    for owed in &plan.owed {
        let (dev, rec_row) = if owed.device == d2.pen.iss {
            (&d2, row(&r2).0)
        } else if owed.device == d3.pen.iss {
            (&d3, row(&r3).0)
        } else {
            continue;
        };
        let cites = [rec_row];
        let head = owed.heads.first().copied().unwrap_or(p_row.0);
        let t = template(&p, dev, &head, &cites, 4_000);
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
        let label = format!("planned occurrence at {:?}", owed.scope);
        put(store, &by_p, &label, &mut fails).await;
        put(store, &by_d, &label, &mut fails).await;
        if matches!(owed.scope, OwedScope::Addressed(_)) {
            note!(
                notes,
                "[{backend}] at S, before the removal, {:?}: concluded {:?}; reading {:?}; lacks {:?}",
                owed.scope,
                row_concluded(dir.as_ref(), &row(&by_p)).await,
                ciris_persist::ask::seats::row_reading(dir.as_ref(), &row(&by_p)).await,
                ciris_persist::ask::admit::lacks(dir.as_ref(), &row(&by_p)).await
            );
            planned.push((
                format!(
                    "occurrence of {}",
                    if dev.pen.iss == d2.pen.iss {
                        "D2"
                    } else {
                        "D3"
                    }
                ),
                row(&by_p),
            ));
        }
    }
    // C is P's contact: it holds P's own record (the record a contact is
    // made with), so P's statements on the list rows are proven at C.
    put(&c.engine, &p.record, "P's record at C", &mut fails).await;
    // Stage 1: C asks. It is owed the adds' list rows (the stand-in lists
    // what the rule is to give: the adds, their answers and the key records).
    let rule = StandIn(std::cell::RefCell::new(Vec::new()));
    let mut list_ids: Vec<RowId> = vec![a2, a3, row(&r2), row(&r3)];
    for a in [a2, a3] {
        list_ids.extend(
            dir.edition2_rows_naming(&a, "answers")
                .await
                .expect("answers"),
        );
    }
    *rule.0.borrow_mut() = list_ids.clone();
    // D2 acts as P (the claim at C): an owner binding of a node, addressed to C.
    let n_a = person_at("sqlite::memory:", "node").await;
    let act_a = d2_acts(store, &p, &d2, &n_a, &c, 4_500, &mut fails).await;
    put(&c.engine, &n_a.record, "act node's record at C", &mut fails).await;
    let owed1 = c_takes(
        store,
        &c,
        &rule,
        &p,
        &[act_a],
        backend,
        &mut notes,
        &mut fails,
    )
    .await;
    // v63.3.0: the Engine's own rule is the Kernel's (`seat::device_list_owed`).
    // The two adds landed, so each is owed with the rows it rests on.
    kernel_owes(
        store,
        &p,
        &c,
        &[a2, a3],
        "after the adds",
        backend,
        &mut notes,
        &mut fails,
    )
    .await;
    let (n1, who1, owns1) = c_reads(
        &c,
        &p,
        &d2,
        &n_a.pen.iss,
        backend,
        "after the adds",
        &mut notes,
    )
    .await;
    if n1 != Some(3) {
        fails.push(format!(
            "[{backend}] after the adds C must read 3 devices, reads {n1:?}"
        ));
    }
    if who1 != Some(Some(p.pen.iss.clone())) {
        fails.push(format!("[{backend}] after the adds C must read D2 as P's"));
    }
    if !owns1 {
        fails.push(format!(
            "[{backend}] after the adds D2's act must count for P at C"
        ));
    }
    if owed1.is_empty() {
        fails.push(format!("[{backend}] nothing is owed to C after the adds"));
    }
    // D2 is removed at `self`: P proposes, D3 assents.
    let plan_e = plan_evictions(
        dir.as_ref(),
        &p.pen.iss,
        &[],
        std::slice::from_ref(&d2.pen.iss),
    )
    .await
    .expect("eviction plan");
    let Some(w) = plan_e
        .withdrawals
        .iter()
        .find(|w| w.device == d2.pen.iss && w.scope == OwedScope::SelfScope)
    else {
        fails.push(format!("[{backend}] SET-UP: no removal owed"));
        return fails;
    };
    let cites = [p_row.0, row(&r2).0, a2.0, row(&r3).0, a3.0];
    let ev = Eviction {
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
    let d = match w.draft(&p.pen, &ev).expect("draft") {
        PlannedDraft::Row(d) => d,
        PlannedDraft::Addressed { draft, .. } => draft,
    };
    let ev_p = p.engine.sign_draft(&d).await.expect("sign");
    let ev_row = row(&ev_p);
    put(store, &ev_p, "the removal", &mut fails).await;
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
    .expect("assent");
    let v = d3.engine.sign_draft(&v).await.expect("sign");
    put(store, &v, "the removal: D3's assent", &mut fails).await;
    let landed = row_concluded(dir.as_ref(), &ev_row).await;
    note!(notes, "[{backend}] the removal landed at S: {landed:?}");
    if !matches!(landed, Ok(true)) {
        fails.push(format!(
            "[{backend}] SET-UP: the removal did not land: {landed:?}"
        ));
        return fails;
    }
    // The withdrawals the planner now owes.
    let plan2 = plan_occurrences(dir.as_ref(), &p.pen.iss, &[])
        .await
        .expect("plan");
    note!(
        notes,
        "[{backend}] after the removal the planner owes {} occurrence(s) and {} withdrawal(s): {:?}",
        plan2.owed.len(),
        plan2.withdrawals.len(),
        plan2
            .withdrawals
            .iter()
            .map(|w| format!("{:?}", w.scope))
            .collect::<Vec<_>>()
    );
    for (what, r) in &planned {
        note!(
            notes,
            "[{backend}] at S, {what}: concluded {:?}",
            row_concluded(dir.as_ref(), r).await
        );
    }
    for w in &plan2.withdrawals {
        let in_force = w.heads.first().copied().unwrap_or(ev_row.0);
        let cites2 = [p_row.0];
        let t = Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &w.device,
            author: None,
            for_key_id: None,
            revoked_at_ms: 7_000,
            effective_at_ms: 7_000,
            head: &in_force,
            further_heads: &[],
            cites: &cites2,
            trusted_through: &[],
            asserted_at_ms: 7_000,
        };
        let d = match w.draft(&p.pen, &t).expect("draft") {
            PlannedDraft::Row(d) => d,
            PlannedDraft::Addressed { draft, .. } => draft,
        };
        let st = p.engine.sign_draft(&d).await.expect("sign");
        put(store, &st, "planned withdrawal", &mut fails).await;
        if matches!(w.scope, OwedScope::Addressed(_)) {
            planned.push(("withdrawal of D2".into(), row(&st)));
        }
    }
    let _ = evict_device;
    note!(
        notes,
        "[{backend}] addressed rows planned: {}",
        planned.len()
    );
    // C is away for the removal. D2 acts again, after it; C has none of it yet:
    // D2 still counts as P's there.
    let n_b = person_at("sqlite::memory:", "node").await;
    let act_b = d2_acts(store, &p, &d2, &n_b, &c, 7_500, &mut fails).await;
    put(&c.engine, &n_b.record, "act node's record at C", &mut fails).await;
    let (n_mid, who_mid, _) = c_reads(
        &c,
        &p,
        &d2,
        &n_b.pen.iss,
        backend,
        "until the removal arrives",
        &mut notes,
    )
    .await;
    if n_mid != Some(3) || who_mid != Some(Some(p.pen.iss.clone())) {
        fails.push(format!(
            "[{backend}] until the removal arrives D2 still counts at C: {n_mid:?}, {who_mid:?}"
        ));
    }
    // It asks again and is answered the FULL set.
    let mut full = list_ids.clone();
    full.push(ev_row);
    full.push(row(&v));
    *rule.0.borrow_mut() = full.clone();
    let owed2 = c_takes(
        store,
        &c,
        &rule,
        &p,
        &[act_b],
        backend,
        &mut notes,
        &mut fails,
    )
    .await;
    let mut want = full.clone();
    want.sort_unstable();
    want.dedup();
    if owed2 != want {
        fails.push(format!(
            "[{backend}] the second answer must be the full set ({} rows), is {}",
            want.len(),
            owed2.len()
        ));
    }
    // The removal landed: it is owed too, with the adds.
    kernel_owes(
        store,
        &p,
        &c,
        &[a2, a3, ev_row],
        "after the removal",
        backend,
        &mut notes,
        &mut fails,
    )
    .await;
    let (n2, who2, owns_b) = c_reads(
        &c,
        &p,
        &d2,
        &n_b.pen.iss,
        backend,
        "after the removal",
        &mut notes,
    )
    .await;
    if n2 != Some(2) {
        fails.push(format!(
            "[{backend}] after the removal C must read 2 devices, reads {n2:?}"
        ));
    }
    if who2 == Some(Some(p.pen.iss.clone())) {
        fails.push(format!(
            "[{backend}] after the removal C still reads D2 as P's"
        ));
    }
    if owns_b {
        fails.push(format!(
            "[{backend}] an act D2 signs after its removal must not count for P at C"
        ));
    }
    if !fails.is_empty() {
        fails.extend(notes);
    }
    fails
}
#[test]
fn sqlite_list_owed_contact() {
    big(|| async {
        let fails = run("sqlite::memory:", "sqlite::memory:", "sqlite").await;
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_list_owed_contact() {
    big(|| async {
        let (Some(a), Some(b)) = (fresh_pg::fresh_pg().await, fresh_pg::fresh_pg().await) else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let fails = run(&a.0, &b.0, "postgres").await;
        fresh_pg::drop_pg(&a.1, &a.2).await;
        fresh_pg::drop_pg(&b.1, &b.2).await;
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
