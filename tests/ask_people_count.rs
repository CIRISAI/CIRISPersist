//! v62.0.5 (CIRISServer#931; CC 3.1.8.1; CC ruling T1) -- the people count
//! `Engine::distinct_requesters` and `Engine::owner_change_in` over a real
//! store, both backends. "A trace counts for the owner bound to the agent at
//! the trace's completion": a sealed trace row names the agent's live owner
//! binding in `refs.head` (`further_heads` for the others), and the owner is
//! read over THAT ROW's own causal past, so a withdrawal that came after the
//! row does not unseat the owner it named (CC 2.4.1.1 rule 5).
//!
//! The agent K is named by its IDENTITY REFERENCE. Its traces are sealed by
//! `ingest::seal_trace_row` (heads from `Engine::trace_owner_heads`) and
//! admitted through the statement door.
//!
//! Window `(1_000_000, 2_000_000]` ms unless a case says otherwise.
//! - one owner: counted (2); the row names the binding in `head`;
//! - one owner, bound twice: `head` and `further_heads` named; counted;
//! - sealed with no owner: `NoOwnerAtCompletion`, no number; `head` absent;
//! - a rival binding while the first stands: no owner, none named, refused;
//! - a handover (W1 binds, traces, W1 withdraws, W2 binds, traces): a window
//!   across both is `OwnerChangedInWindow` at the first W2 trace, and a window
//!   inside each group counts that group;
//! - a trace sealed BEFORE a withdrawal still reads W1 after it;
//! - v62.8.0 (CC rc24, 3.1.8.1, "A trace also names its signer's occurrence
//!   row under the also role `cites`"): a signer that holds an occurrence row
//!   names it in `refs.also.cites`, with or without an owner; a signer with
//!   none names none (the CDDL: "a trace of an agent with neither names none").
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(all(
    feature = "sqlite",
    feature = "postgres",
    feature = "scrub",
    feature = "test-anchor"
))]

use std::sync::Arc;

#[path = "common/seat_device.rs"]
mod seat_device;

use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    claim_withdraw, further_voice, occurrence, owner_binding, BindingScope, Occurrence,
    OccurrenceKind, Pen,
};
use ciris_persist::ask::scoring::PeopleCountError;
use ciris_persist::engine::BackendDispatch;
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, sorted_map, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::ingest::{
    check_trace_row_shape, seal_trace_row, trace_anchor::admit_trace_row, SealedTrace,
};
use ciris_persist::read::CompletedWindow;
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::signing::LocalSigner;
use ciris_persist::store::Backend;
use ciris_persist::Engine;
use ciris_verify_core::cde;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;

const FROM: i64 = 1_000_000;
const TO: i64 = 2_000_000;

struct Store {
    dsn: String,
    drop: Option<(String, String)>,
}

fn sqlite() -> Store {
    Store {
        dsn: "sqlite::memory:".into(),
        drop: None,
    }
}

async fn postgres(test: &str) -> Option<Store> {
    let Ok(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("{test}: postgres half skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return None;
    };
    let name = format!("people_{}", uuid::Uuid::new_v4().simple());
    let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    client
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .await
        .expect("create db");
    let (head, _) = base.rsplit_once('/').expect("a DSN with a database");
    Some(Store {
        dsn: format!("{head}/{name}"),
        drop: Some((base.clone(), name)),
    })
}

async fn drop_store(s: Store) {
    if let Some((base, name)) = s.drop {
        let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
            .await
            .expect("connect base");
        tokio::spawn(conn);
        client
            .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
            .await
            .expect("drop db");
    }
}

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    signer: Arc<LocalSigner>,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str, ty: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "people-count").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("people-count-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("people-count".into()),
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
        signer,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

/// `owner` binds `node` at `at` (the node voices it too), into `store`.
async fn bind(store: &Engine, owner: &Person, node: &Person, at: u64) -> Vec<u8> {
    let bd = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        at,
    )
    .expect("binding");
    let o = owner.engine.sign_draft(&bd).await.expect("sign");
    let n = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("sign");
    for (name, st) in [("owner", &o), ("node voice", &n)] {
        store
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|e| panic!("binding held ({name}): {e:?}"));
    }
    o
}

fn ms(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(t).unwrap()
}

/// A trace of `agent` completing at `at` ms: one ACTION_RESULT component
/// (`requester`, a benefit, production).
fn trace_json(trace_id: &str, at: i64, requester: &str) -> serde_json::Value {
    let stamp = |t: i64| ms(t).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let mut data = serde_json::Map::new();
    data.insert("attempt_index".into(), 0.into());
    data.insert("action_executed".into(), "speak".into());
    data.insert("benefit_exchanged".into(), true.into());
    data.insert("run_kind".into(), "production".into());
    data.insert("requester_id".into(), requester.into());
    let trace = CompleteTrace {
        trace_id: trace_id.into(),
        thought_id: format!("th-{trace_id}"),
        task_id: Some("task-people".into()),
        agent_id_hash: "people-agent".into(),
        started_at: stamp(at - 2000).parse().expect("wire instant"),
        completed_at: stamp(at).parse().expect("wire instant"),
        trace_level: TraceLevel::Generic,
        trace_schema_version: SchemaVersion::parse("2.7.0").unwrap(),
        components: vec![TraceComponent {
            component_type: ComponentType::Action,
            event_type: ReasoningEventType::ActionResult,
            timestamp: stamp(at).parse().expect("wire instant"),
            data,
            agent_id_hash: None,
        }],
        deployment_profile: None,
        cohort_scope: "federation".into(),
        cohort_target_id: None,
        signature: String::new(),
        signature_key_id: String::new(),
        signature_ml_dsa_65: None,
        pubkey_ml_dsa_65: None,
        pqc_key_id: None,
        run_kind: None,
    };
    serde_json::to_value(&trace).unwrap()
}

/// What a sealed trace row names in `refs`: `(head, further_heads)`.
fn named_heads(row: &SealedTrace) -> (Option<Vec<u8>>, Vec<Vec<u8>>) {
    let (_, payload) = check_trace_row_shape(&row.statement, &row.trace_blob).expect("shape");
    let refs = payload.get_text("refs");
    let head = refs
        .and_then(|r| r.get_text("head"))
        .map(ciris_verify_core::cde::encode);
    let further = refs
        .and_then(|r| r.get_text("further_heads"))
        .and_then(Value::as_array)
        .map(|a| a.iter().map(ciris_verify_core::cde::encode).collect())
        .unwrap_or_default();
    (head, further)
}

/// What a sealed trace row names under `refs.also.cites`.
fn named_cites(row: &SealedTrace) -> Vec<Vec<u8>> {
    let (_, payload) = check_trace_row_shape(&row.statement, &row.trace_blob).expect("shape");
    payload
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .and_then(|a| a.get_text("cites"))
        .and_then(Value::as_array)
        .map(|a| a.iter().map(ciris_verify_core::cde::encode).collect())
        .unwrap_or_default()
}

/// K states its own occurrence row (a self route) at `at`, into its store;
/// returns the row. Its head is K's own key record.
async fn publish_occurrence(k: &Person, at: u64) -> RowId {
    publish_occurrence_for(k, at, None).await
}

/// An occurrence row of K's, addressed to the contact `for_key_id` or to none.
async fn publish_occurrence_for(k: &Person, at: u64, for_key_id: Option<&str>) -> RowId {
    publish_occurrence_of(k, at, for_key_id, None).await
}

/// As [`publish_occurrence_for`]; with `supersedes` the row is a `supersedes`
/// row naming the earlier occurrence row (`refs.target`): `produce::Occurrence`
/// has no way to state one, so the draft is re-drafted here.
async fn publish_occurrence_of(
    k: &Person,
    at: u64,
    for_key_id: Option<&str>,
    supersedes: Option<&RowId>,
) -> RowId {
    publish_occurrence_row(k, at, for_key_id, supersedes)
        .await
        .0
}

/// As [`publish_occurrence_of`], with the statement too.
async fn publish_occurrence_row(
    k: &Person,
    at: u64,
    for_key_id: Option<&str>,
    supersedes: Option<&RowId>,
) -> (RowId, Vec<u8>) {
    let head = RowId::of_statement(&k.record).expect("record row");
    let draft = occurrence(
        &k.pen,
        &Occurrence {
            kind: OccurrenceKind::SelfRoute,
            identity_key_id: &k.pen.iss,
            occurrence_key_id: &k.pen.iss,
            device_class: "server",
            asserted_at_ms: at,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let draft = match supersedes {
        None => draft,
        Some(old) => {
            let protected = cde::decode(&draft.protected).expect("protected");
            let family = protected
                .get_int(-70002)
                .and_then(Value::as_text)
                .expect("family")
                .to_owned();
            let Value::Map(m) = cde::decode(&draft.payload).expect("payload") else {
                panic!("a map")
            };
            let m = m
                .into_iter()
                .map(|(key, v)| {
                    if key.as_text() == Some("refs") {
                        let head = v.get_text("head").expect("head").clone();
                        (
                            key,
                            sorted_map(vec![
                                (Value::Text("head".into()), head),
                                (
                                    Value::Text("target".into()),
                                    ciris_verify_core::edition2::row_ref(&old.0),
                                ),
                            ]),
                        )
                    } else {
                        (key, v)
                    }
                })
                .collect();
            draft_row(
                &k.pen.kid,
                &k.pen.iss,
                &k.pen.iss,
                "supersedes",
                &family,
                &sorted_map(m),
            )
            .expect("supersedes draft")
        }
    };
    let st = k.engine.sign_draft(&draft).await.expect("K signs");
    k.engine
        .put_edition2_statement(&st, None)
        .await
        .unwrap_or_else(|e| panic!("the occurrence row is held: {e:?}"));
    (RowId::of_statement(&st).expect("occurrence row"), st)
}

/// Seal and admit K's trace `trace_id` completing at `at`, naming K's live
/// owner bindings AS HELD NOW. Returns the sealed row.
async fn seal(k: &Person, trace_id: &str, at: i64, requester: &str) -> SealedTrace {
    let heads = k
        .engine
        .trace_owner_heads(&k.pen.iss)
        .await
        .expect("owner heads");
    let sealed = seal_trace_row(
        &k.signer,
        &trace_json(trace_id, at, requester),
        TraceLevel::Generic,
        &heads,
    )
    .await
    .expect("sealed");
    let held = match k.engine.backend() {
        BackendDispatch::Sqlite(b) => admit_trace_row(b.as_ref(), &sealed).await,
        #[cfg(feature = "ceg")]
        BackendDispatch::Ceg(b) => admit_trace_row(b.as_ref(), &sealed).await,
        BackendDispatch::Postgres(b) => admit_trace_row(b.as_ref(), &sealed).await,
    }
    .expect("the trace row is admitted");
    assert!(!held, "a plaintext trace is admitted, not held");
    // The door holds the row and the blob; the trace's `trace_events` are the
    // ingest pipeline's projection of the same blob (the batch door), written
    // here as that projection writes them: under the row's signer.
    let parsed: CompleteTrace = serde_json::from_slice(&sealed.trace_blob).expect("the blob");
    let mut d = ciris_persist::store::decompose(&parsed).expect("decompose");
    for e in &mut d.events {
        e.signing_key_id = k.pen.iss.clone();
        e.signature_verified = true;
    }
    match k.engine.backend() {
        BackendDispatch::Sqlite(b) => b.insert_trace_events_batch(&d.events).await.map(|_| ()),
        #[cfg(feature = "ceg")]
        BackendDispatch::Ceg(b) => b.insert_trace_events_batch(&d.events).await.map(|_| ()),
        BackendDispatch::Postgres(b) => b.insert_trace_events_batch(&d.events).await.map(|_| ()),
    }
    .expect("trace events");
    sealed
}

/// `owner` withdraws its own binding `binding` at `at` (K voices it too).
async fn withdraw(k: &Person, owner: &Person, binding: &[u8], at: u64) {
    let wd = claim_withdraw(&owner.pen, binding, None, at).expect("withdraw");
    let ws = owner.engine.sign_draft(&wd).await.expect("sign");
    let nv = k
        .engine
        .sign_draft(&further_voice(&ws, &k.pen).expect("voice"))
        .await
        .expect("sign");
    for st in [&ws, &nv] {
        k.engine
            .put_edition2_statement(st, None)
            .await
            .expect("withdrawal held");
    }
}

async fn world(store: &Store) -> (Person, Person, Person) {
    let k = person(&store.dsn, "agent").await;
    let w1 = person("sqlite::memory:", "user").await;
    let w2 = person("sqlite::memory:", "user").await;
    for p in [&k, &w1, &w2] {
        k.engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record held");
    }
    (k, w1, w2)
}

fn win(from: i64, to: i64) -> CompletedWindow {
    CompletedWindow::new(ms(from), ms(to)).unwrap()
}

fn id_bytes(id: &RowId) -> Vec<u8> {
    ciris_verify_core::cde::encode(&ciris_verify_core::edition2::row_ref(&id.0))
}

#[derive(Clone, Copy)]
enum Case {
    OneOwner,
    OwnerBoundTwice,
    NoOwner,
    RivalWhileStands,
    Handover,
    SealedBeforeWithdrawal,
    OccurrenceNamed,
    OccurrenceWithoutOwner,
    OccurrenceAddressed,
    OccurrenceSuperseded,
    OccurrenceFork,
    OccurrenceWithdrawn,
    OccurrenceByStranger,
    OccurrenceForeignNamesHead,
    OwnerKeyThenPerson,
}

async fn body(store: &Store, case: Case) {
    let (k, w1, w2) = world(store).await;
    let full = win(FROM, TO);
    let count = |w: CompletedWindow| k.engine.distinct_requesters(&k.pen.iss, w);
    match case {
        Case::OneOwner => {
            let b1 = bind(&k.engine, &w1, &k, 500).await;
            let st = seal(&k, "t1", 1_200_000, "r-A").await;
            seal(&k, "t2", 1_300_000, "r-A").await;
            seal(&k, "t3", 1_400_000, "r-B").await;
            let (head, further) = named_heads(&st);
            assert_eq!(head, Some(id_bytes(&RowId::of_statement(&b1).unwrap())));
            assert!(further.is_empty(), "one live binding: no further_heads");
            assert!(
                named_cites(&st).is_empty(),
                "a signer with no occurrence row names none"
            );
            assert_eq!(
                k.engine.owner_change_in(&k.pen.iss, full).await.unwrap(),
                None
            );
            assert_eq!(count(full).await.expect("counted"), 2);
        }
        Case::OwnerBoundTwice => {
            let b1 = bind(&k.engine, &w1, &k, 500).await;
            let b2 = bind(&k.engine, &w1, &k, 600).await;
            let st = seal(&k, "t1", 1_200_000, "r-A").await;
            seal(&k, "t2", 1_400_000, "r-B").await;
            let (head, further) = named_heads(&st);
            // The newest in `head`, the other in `further_heads`.
            assert_eq!(head, Some(id_bytes(&RowId::of_statement(&b2).unwrap())));
            assert_eq!(further, vec![id_bytes(&RowId::of_statement(&b1).unwrap())]);
            assert_eq!(count(full).await.expect("counted"), 2);
        }
        // Fails closed: an agent with no owner names none, and a trace that
        // names none counts for no one (CC ruling T1.3).
        Case::NoOwner => {
            let st = seal(&k, "t1", 1_200_000, "r-A").await;
            seal(&k, "t2", 1_400_000, "r-B").await;
            assert_eq!(named_heads(&st), (None, Vec::new()));
            assert_eq!(
                k.engine.owner_change_in(&k.pen.iss, full).await.unwrap(),
                None
            );
            match count(full).await {
                Err(PeopleCountError::NoOwnerAtCompletion { at_ms }) => {
                    assert_eq!(at_ms, 1_200_000)
                }
                other => panic!("no owner, no number: {other:?}"),
            }
        }
        // W2 binds while W1's binding stands: the Kernel reads no owner, the
        // producer names none, the count refuses.
        Case::RivalWhileStands => {
            bind(&k.engine, &w1, &k, 500).await;
            bind(&k.engine, &w2, &k, 600).await;
            let st = seal(&k, "t1", 1_200_000, "r-A").await;
            assert_eq!(named_heads(&st), (None, Vec::new()));
            assert!(matches!(
                count(full).await,
                Err(PeopleCountError::NoOwnerAtCompletion { at_ms: 1_200_000 })
            ));
        }
        // The node is bound by the person on their second device (the
        // device's key, in the person's name), then by the person's first key,
        // after the first binding is withdrawn: one person throughout, so the
        // window is one owner and the count stands. A device that binds in its
        // OWN name owns nothing: a device is no person (CC 3.2).
        Case::OwnerKeyThenPerson => {
            let dev = person("sqlite::memory:", "user").await;
            seat_device::seat(
                &k.engine,
                &w1.engine,
                &w1.pen,
                &w1.record,
                &dev.engine,
                &dev.pen,
                &dev.key,
                100,
            )
            .await;
            let mut on_dev = dev;
            on_dev.pen.iss = w1.pen.iss.clone();
            // The device is on the person's list from 1_100 on.
            let b1 = bind(&k.engine, &on_dev, &k, 2_000).await;
            seal(&k, "a1", 1_200_000, "r-A").await;
            withdraw(&k, &on_dev, &b1, 1_250_000).await;
            bind(&k.engine, &w1, &k, 1_300_000).await;
            seal(&k, "b1", 1_400_000, "r-B").await;
            assert_eq!(
                k.engine.owner_change_in(&k.pen.iss, full).await.unwrap(),
                None,
                "a device key and then its person is one owner"
            );
            assert_eq!(count(full).await.expect("one owner, counted"), 2);
        }
        Case::Handover => {
            let b1 = bind(&k.engine, &w1, &k, 500).await;
            seal(&k, "a1", 1_200_000, "r-A").await;
            seal(&k, "a2", 1_250_000, "r-A").await;
            withdraw(&k, &w1, &b1, 1_300_000).await;
            let b2 = bind(&k.engine, &w2, &k, 1_350_000).await;
            let st = seal(&k, "b1", 1_400_000, "r-B").await;
            seal(&k, "b2", 1_500_000, "r-C").await;
            assert_eq!(
                named_heads(&st).0,
                Some(id_bytes(&RowId::of_statement(&b2).unwrap())),
                "after the handover the trace names W2's binding"
            );
            // A window across both groups: refused at the first W2 trace.
            assert_eq!(
                k.engine.owner_change_in(&k.pen.iss, full).await.unwrap(),
                Some(1_400_000)
            );
            match count(full).await {
                Err(PeopleCountError::OwnerChangedInWindow { at_ms }) => {
                    assert_eq!(at_ms, 1_400_000)
                }
                other => panic!("owner changed, no number: {other:?}"),
            }
            // A window inside each group counts that group.
            assert_eq!(count(win(FROM, 1_300_000)).await.expect("W1's"), 1);
            assert_eq!(count(win(1_350_000, TO)).await.expect("W2's"), 2);
            assert_eq!(
                k.engine
                    .owner_change_in(&k.pen.iss, win(1_350_000, TO))
                    .await
                    .unwrap(),
                None
            );
        }
        // CC 2.4.1.1 rule 5: a trace sealed before the withdrawal reads over
        // its OWN past, which does not hold the withdrawal.
        Case::SealedBeforeWithdrawal => {
            let b1 = bind(&k.engine, &w1, &k, 500).await;
            seal(&k, "a1", 1_200_000, "r-A").await;
            seal(&k, "a2", 1_250_000, "r-B").await;
            withdraw(&k, &w1, &b1, 1_300_000).await;
            assert_eq!(
                k.engine.owner_change_in(&k.pen.iss, full).await.unwrap(),
                None
            );
            assert_eq!(count(full).await.expect("still W1's"), 2);
        }
        // CC rc24, 3.1.8.1: the trace names its owner binding AND its
        // signer's occurrence row.
        Case::OccurrenceNamed => {
            let b1 = bind(&k.engine, &w1, &k, 500).await;
            let occ = publish_occurrence(&k, 600).await;
            let st = seal(&k, "t1", 1_200_000, "r-A").await;
            seal(&k, "t2", 1_400_000, "r-B").await;
            assert_eq!(
                named_heads(&st).0,
                Some(id_bytes(&RowId::of_statement(&b1).unwrap()))
            );
            assert_eq!(
                named_cites(&st),
                vec![id_bytes(&occ)],
                "the trace cites its signer's occurrence row"
            );
            assert_eq!(count(full).await.expect("counted"), 2);
        }
        // v62.8.0 (Lead ruling; CC rc24, 3.1.8.1): a signer with one
        // unaddressed occurrence and two addressed ones cites exactly the one
        // that is addressed to no contact.
        Case::OccurrenceAddressed => {
            let open = publish_occurrence_for(&k, 600, None).await;
            publish_occurrence_for(&k, 610, Some(&w1.pen.iss)).await;
            publish_occurrence_for(&k, 620, Some(&w2.pen.iss)).await;
            let heads = k.engine.trace_owner_heads(&k.pen.iss).await.expect("heads");
            assert_eq!(heads.occurrences, vec![open], "only the unaddressed tip");
            let st = seal_trace_row(
                &k.signer,
                &trace_json("t1", 1_200_000, "r-A"),
                TraceLevel::Generic,
                &heads,
            )
            .await
            .expect("sealed");
            assert_eq!(named_cites(&st), vec![id_bytes(&open)]);
        }
        // An agent with an occurrence and no owner: the occurrence is named
        // and the owner is not (CC rc24, 3.1.8.1).
        // Only the superseding row of an occurrence is cited.
        Case::OccurrenceSuperseded => {
            let first = publish_occurrence(&k, 600).await;
            let second = publish_occurrence_of(&k, 700, None, Some(&first)).await;
            let heads = k.engine.trace_owner_heads(&k.pen.iss).await.expect("heads");
            assert_eq!(
                heads.occurrences,
                vec![second],
                "the superseded row is not a tip"
            );
        }
        // A fork: two unaddressed rows, neither superseding the other, are both
        // cited, so a reader sees the fork.
        // A `withdraws` row of the occurrence is never cited as a tip.
        Case::OccurrenceWithdrawn => {
            let (first, st) = publish_occurrence_row(&k, 600, None, None).await;
            let head = RowId::of_statement(&k.record).expect("record row");
            let wd = ciris_persist::ask::produce::claim_withdraw(&k.pen, &st, Some(&head.0), 700)
                .expect("withdraws draft");
            let wst = k.engine.sign_draft(&wd).await.expect("K signs");
            k.engine
                .put_edition2_statement(&wst, None)
                .await
                .unwrap_or_else(|e| panic!("the withdrawal is held: {e:?}"));
            let w = RowId::of_statement(&wst).expect("withdraws row");
            let heads = k.engine.trace_owner_heads(&k.pen.iss).await.expect("heads");
            assert!(
                !heads.occurrences.contains(&w),
                "a withdraws row is not a tip"
            );
            assert_eq!(heads.occurrences, vec![first]);
        }
        Case::OccurrenceFork => {
            let a = publish_occurrence(&k, 600).await;
            let b = publish_occurrence(&k, 700).await;
            let heads = k.engine.trace_owner_heads(&k.pen.iss).await.expect("heads");
            let mut want = vec![a, b];
            want.sort();
            assert_eq!(heads.occurrences, want);
            let st = seal_trace_row(
                &k.signer,
                &trace_json("t1", 1_200_000, "r-A"),
                TraceLevel::Generic,
                &heads,
            )
            .await
            .expect("sealed");
            let mut cites = named_cites(&st);
            cites.sort();
            let mut ids = vec![id_bytes(&a), id_bytes(&b)];
            ids.sort();
            assert_eq!(cites, ids);
        }
        Case::OccurrenceByStranger => {
            // An `identity:occurrence` row written by an unrelated key
            // (`w1`) whose `sub` is K's key: stored? returned as a tip? cited
            // by K's next trace? (v62.8.0 asks; it does not fix.)
            let head = RowId::of_statement(&w1.record).expect("record row");
            let draft = occurrence(
                &w1.pen,
                &Occurrence {
                    kind: OccurrenceKind::SelfRoute,
                    identity_key_id: &w1.pen.iss,
                    occurrence_key_id: &w1.pen.iss,
                    device_class: "server",
                    asserted_at_ms: 600,
                    valid_until_ms: None,
                    hardware_attestation: None,
                    encryption_pubkeys: None,
                    transport: None,
                    dial_hints: &[],
                    head: &head.0,
                    further_heads: &[],
                    cites: &[],
                    room_binding_xwing_pubkey: None,
                    for_key_id: None,
                    at: BindingScope::SelfScope,
                },
            )
            .expect("occurrence draft");
            let protected = cde::decode(&draft.protected).expect("protected");
            let family = protected
                .get_int(-70002)
                .and_then(Value::as_text)
                .expect("family")
                .to_owned();
            let forged = draft_row(
                &w1.pen.kid,
                &w1.pen.iss,
                &k.pen.iss,
                "scores",
                &family,
                &cde::decode(&draft.payload).expect("payload"),
            )
            .expect("forged draft");
            let st = w1.engine.sign_draft(&forged).await.expect("w1 signs");
            let stored = k.engine.put_edition2_statement(&st, None).await;
            let row = RowId::of_statement(&st).expect("row");
            let heads = k.engine.trace_owner_heads(&k.pen.iss).await.expect("heads");
            let sealed = seal(&k, "t1", 1_200_000, "r-A").await;
            let cited = named_cites(&sealed).contains(&id_bytes(&row));
            // The row is stored; it is not a tip and K's trace does not cite
            // it (an occurrence counts only when K's own key voices it).
            assert!(stored.is_ok(), "stored");
            assert!(!heads.occurrences.contains(&row), "tip");
            assert!(!cited, "cited");
        }
        Case::OccurrenceForeignNamesHead => {
            // K's real occurrence row; then a row by an unrelated key (`w1`)
            // with `sub` = K's key that NAMES the real row under `target`.
            let real = publish_occurrence(&k, 600).await;
            let head = RowId::of_statement(&w1.record).expect("record row");
            let draft = occurrence(
                &w1.pen,
                &Occurrence {
                    kind: OccurrenceKind::SelfRoute,
                    identity_key_id: &w1.pen.iss,
                    occurrence_key_id: &w1.pen.iss,
                    device_class: "server",
                    asserted_at_ms: 700,
                    valid_until_ms: None,
                    hardware_attestation: None,
                    encryption_pubkeys: None,
                    transport: None,
                    dial_hints: &[],
                    head: &head.0,
                    further_heads: &[],
                    cites: &[],
                    room_binding_xwing_pubkey: None,
                    for_key_id: None,
                    at: BindingScope::SelfScope,
                },
            )
            .expect("occurrence draft");
            let protected = cde::decode(&draft.protected).expect("protected");
            let family = protected
                .get_int(-70002)
                .and_then(Value::as_text)
                .expect("family")
                .to_owned();
            let Value::Map(m) = cde::decode(&draft.payload).expect("payload") else {
                panic!("a map")
            };
            let m = m
                .into_iter()
                .map(|(key, v)| {
                    if key.as_text() == Some("refs") {
                        let h = v.get_text("head").expect("head").clone();
                        (
                            key,
                            sorted_map(vec![
                                (Value::Text("head".into()), h),
                                (
                                    Value::Text("target".into()),
                                    ciris_verify_core::edition2::row_ref(&real.0),
                                ),
                            ]),
                        )
                    } else {
                        (key, v)
                    }
                })
                .collect();
            let forged = draft_row(
                &w1.pen.kid,
                &w1.pen.iss,
                &k.pen.iss,
                "scores",
                &family,
                &sorted_map(m),
            )
            .expect("forged draft");
            let st = w1.engine.sign_draft(&forged).await.expect("w1 signs");
            let stored = k.engine.put_edition2_statement(&st, None).await;
            let foreign = RowId::of_statement(&st).expect("row");
            let heads = k.engine.trace_owner_heads(&k.pen.iss).await.expect("heads");
            let sealed = seal(&k, "t1", 1_200_000, "r-A").await;
            let cites = named_cites(&sealed);
            // K's own occurrence stays the tip; the foreign row that names it
            // displaces nothing and is not cited.
            assert!(
                stored.is_ok(),
                "ANSWER stored={stored:?} tips={:?} real={real:?} foreign={foreign:?}",
                heads.occurrences
            );
            assert_eq!(
                (
                    heads.occurrences.contains(&real),
                    heads.occurrences.contains(&foreign),
                    cites.contains(&id_bytes(&real)),
                    cites.contains(&id_bytes(&foreign)),
                ),
                (true, false, true, false),
                "(real tip, foreign tip, cites real, cites foreign)"
            );
        }
        Case::OccurrenceWithoutOwner => {
            let occ = publish_occurrence(&k, 600).await;
            let heads = k.engine.trace_owner_heads(&k.pen.iss).await.expect("heads");
            assert_eq!(heads.head, None);
            assert_eq!(heads.occurrences, vec![occ]);
            // Admitted (Verify's bdf22903: `refs` passes with `head`, a
            // non-empty `also.cites`, or both).
            let st = seal(&k, "t1", 1_200_000, "r-A").await;
            assert_eq!(named_heads(&st), (None, Vec::new()));
            assert_eq!(named_cites(&st), vec![id_bytes(&occ)]);
        }
    }
}

/// The bodies outgrow the 2 MiB test thread of a debug build.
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

/// What stands before the name holds for the case on SQLite.
macro_rules! both {
    ($(#[$on_sqlite:meta])* $name:ident, $case:expr) => {
        mod $name {
            use super::*;

            $(#[$on_sqlite])*
            #[test]
            fn sqlite() {
                big(|| async { body(&super::sqlite(), $case).await });
            }

            #[test]
            fn postgres() {
                big(|| async {
                    let Some(s) = super::postgres(stringify!($name)).await else {
                        return;
                    };
                    body(&s, $case).await;
                    drop_store(s).await;
                });
            }
        }
    };
}

both!(
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    one_owner_traces_name_its_binding_and_count,
    Case::OneOwner
);
both!(
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    one_owner_bound_twice_names_head_and_further_heads,
    Case::OwnerBoundTwice
);
both!(
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    traces_sealed_with_no_owner_refuse_the_count,
    Case::NoOwner
);
both!(
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    a_rival_binding_while_one_stands_names_none_and_refuses,
    Case::RivalWhileStands
);
both!(
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    a_handover_refuses_across_and_counts_inside_each_group,
    Case::Handover
);
both!(
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    a_trace_sealed_before_the_withdrawal_still_reads_its_owner,
    Case::SealedBeforeWithdrawal
);
both!(
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    a_trace_names_its_signers_occurrence_row_under_also_cites,
    Case::OccurrenceNamed
);
both!(
    an_occurrence_is_named_where_there_is_no_owner,
    Case::OccurrenceWithoutOwner
);
both!(
    a_trace_cites_only_the_occurrence_addressed_to_no_contact,
    Case::OccurrenceAddressed
);
both!(
    a_superseded_occurrence_is_not_cited,
    Case::OccurrenceSuperseded
);
both!(
    a_forked_occurrence_is_cited_at_every_tip,
    Case::OccurrenceFork
);
both!(
    a_withdrawn_occurrence_row_is_never_cited,
    Case::OccurrenceWithdrawn
);
both!(
    an_occurrence_by_an_unrelated_key_naming_the_signer_is_not_a_tip,
    Case::OccurrenceByStranger
);
both!(
    an_occurrence_by_an_unrelated_key_naming_the_real_head_displaces_nothing,
    Case::OccurrenceForeignNamesHead
);
both!(
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    an_owner_read_as_a_device_key_then_as_its_person_is_one_owner,
    Case::OwnerKeyThenPerson
);
