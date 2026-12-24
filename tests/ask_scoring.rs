//! Lane SCORING (v62.0.3; CIRISServer#915, Server 0.6 REV16): capacity
//! scores, the retraction ledger, trace holding and equivocation, restored
//! onto the statement layer, on BOTH backends.
//!
//! Rows are really signed (composite test keys) and go through the statement
//! door (`Engine::put_edition2_statement` / `Engine::state_capacity_score`),
//! except the trace rows, which are written at the store
//! (`FederationDirectory::put_edition2_statement`): the trace door binds a
//! blob, which these reads do not open. Postgres runs in a database of the
//! test's own, created from `CIRIS_PERSIST_TEST_PG_URL` and dropped at the
//! end; unset, the postgres half is skipped (and says so).
#![cfg(all(feature = "sqlite", feature = "postgres"))]

use std::collections::BTreeMap;
use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::consent::capacity_consent;
use ciris_persist::ask::produce::{consent_row, ClaimScope, ConsentStatement, Pen};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::ask::scoring::{
    capacity_rows_about, capacity_rows_all, capacity_rows_by, capacity_score, equivocations,
    retraction_ledger, trace_holding, trace_holding_by_hash, CapacityMeasure, CapacityScore,
    ConsentBasisEntry, RelayDelivery, RetractionKind, EQUIVOCATION_KIND,
};
use ciris_persist::ask::seats::{key_ends_of, key_revoked_at};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::hard_case::{ConsentState, HardCaseFilter};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;

const T0: u64 = 1_790_000_000_000;

// ---- backends ---------------------------------------------------------------

/// A store to run one body over: a DSN, and (postgres) the database to drop.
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

/// A postgres database of this test's own, or `None` when the base DSN is
/// unset.
async fn postgres(test: &str) -> Option<Store> {
    let Ok(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("{test}: postgres half skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return None;
    };
    let name = format!("scoring_{}", uuid::Uuid::new_v4().simple());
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

// ---- keys -------------------------------------------------------------------

/// A key: its engine (on `dsn`), pen and key record statement.
struct Party {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn party(seed: u8, dsn: &str, identity: &[&str]) -> Party {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "ask-scoring").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("ask-scoring-{seed}"),
        Some(Arc::new(mldsa)),
        Some("ask-scoring".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    // The record covers every instant the rows below state.
    let rec: Draft = key_record_draft(&key, identity, T0 - 1_000, Some(T0 + 30 * 86_400_000), None)
        .expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Party {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

/// The scoring node (on `store`) and one helper key (in memory).
async fn scorer_and(store: &Store, seed: u8, helper_identity: &[&str]) -> (Party, Party) {
    let node = party(seed, &store.dsn, &["node"]).await;
    let other = party(seed.wrapping_add(1), "sqlite::memory:", helper_identity).await;
    for rec in [&node.record, &other.record] {
        let out = node
            .engine
            .put_edition2_statement(rec, None)
            .await
            .expect("key record kept");
        assert!(format!("{out:?}").contains("new: true"), "{out:?}");
    }
    (node, other)
}

/// The grants a capacity row relies on: `agent`'s own consent to be analysed
/// (a REAL `consent:state:granted:v1` row of the subject, kept in the scorer's
/// store), read back by `capacity_consent`: its basis rows are the row's
/// `consent_basis` and its cites.
struct Grants {
    basis: Vec<ConsentBasisEntry>,
    cites: Vec<RowId>,
}

async fn grants(node: &Party, agent: &Party) -> Grants {
    grants_in(node, node, agent).await
}

/// [`grants`] with the store holder apart from the scorer: `agent`'s consent
/// to be analysed by `scorer`, kept in `node`'s store.
async fn grants_in(node: &Party, scorer: &Party, agent: &Party) -> Grants {
    let refs = node
        .engine
        .consent_refs(&agent.pen.iss, &agent.pen.iss)
        .await
        .expect("the refs");
    let head = refs.head.map(|h| h.0);
    let voice = refs.voice.map(|h| h.0);
    let prev = refs.prev.map(|h| h.0);
    let cites: Vec<[u8; 32]> = refs.cites.iter().map(|c| c.0).collect();
    let d = consent_row(
        &agent.pen,
        &ConsentStatement {
            dimension: "consent:state:granted:v1",
            subject: &agent.pen.iss,
            consent_scope: Some("analyze:capacity"),
            for_key: None,
            body: None,
            scope: ClaimScope::SelfCollective,
            valid_until_ms: None,
            replaces: None,
            head: head.as_ref(),
            voice: voice.as_ref(),
            prev: prev.as_ref(),
            cites: &cites,
            asserted_at_ms: T0 - 500,
        },
    )
    .expect("the producer makes the grant");
    let st = agent.engine.sign_draft(&d).await.expect("sign");
    node.engine
        .put_edition2_statement(&st, None)
        .await
        .expect("grant kept");
    let c = capacity_consent(
        node.engine.federation_directory().as_ref(),
        &scorer.pen.iss,
        &agent.pen.iss,
        None,
        Some(T0 as i64),
    )
    .await
    .expect("consent read");
    assert_eq!(c.stance, ConsentState::Granted, "{c:?}");
    assert!(!c.basis.is_empty());
    let mut basis: Vec<ConsentBasisEntry> = Vec::new();
    for b in &c.basis {
        match basis
            .iter_mut()
            .find(|e| e.principal == b.principal && e.grant == b.row_id)
        {
            Some(e) => e.paths.push(b.path),
            None => basis.push(ConsentBasisEntry {
                principal: b.principal.clone(),
                paths: vec![b.path],
                grant: b.row_id,
            }),
        }
    }
    let cites = basis.iter().map(|e| e.grant).collect();
    Grants { basis, cites }
}

/// A scored row (score and confidence) resting on `g`.
fn score<'a>(
    subject: &'a str,
    dimension: &'a str,
    s: f64,
    at: u64,
    g: &Grants,
) -> CapacityScore<'a> {
    CapacityScore {
        subject,
        dimension,
        score: Some(s),
        confidence: Some(0.8),
        consent_basis: g.basis.clone(),
        cites: g.cites.clone(),
        asserted_at_ms: at,
        expires_at_ms: Some(at + 7 * 86_400_000),
        measure: CapacityMeasure {
            sample_size: Some(40),
            feature_dim: Some(11),
            window: Some(200),
            sample_size_gate: Some(20),
            min_feature_dim: Some(6),
            n_eff_pr: Some(3.71),
            n_eff_h: Some(4.5),
            target_n_eff: Some(8.0),
            n_eff_floor: Some(1.25),
            ..CapacityMeasure::default()
        },
        relay: None,
        at: ciris_persist::ask::produce::BindingScope::Federation,
    }
}

fn row_id(hex_id: &str) -> RowId {
    RowId(hex::decode(hex_id).unwrap().try_into().unwrap())
}

// ---- 0. a kept key record projects its key ---------------------------------

async fn key_projection_body(store: &Store) {
    let (node, agent) = scorer_and(store, 0x21, &["agent"]).await;
    let dir = node.engine.federation_directory();
    for (p, ty) in [(&node, "node"), (&agent, "agent")] {
        let k = dir
            .lookup_public_key(&p.pen.iss)
            .await
            .expect("lookup")
            .unwrap_or_else(|| panic!("{ty} key projected into federation_keys"));
        assert_eq!(k.key_id, p.pen.iss);
        assert_eq!(k.identity_type, ty);
        assert_eq!(
            k.valid_until.map(|t| t.timestamp_millis()),
            Some((T0 + 30 * 86_400_000) as i64)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kept_key_record_projects_its_key_sqlite() {
    key_projection_body(&sqlite()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kept_key_record_projects_its_key_postgres() {
    let Some(s) = postgres("key_projection").await else {
        return;
    };
    key_projection_body(&s).await;
    drop_store(s).await;
}

// ---- 1. capacity ------------------------------------------------------------

async fn capacity_body(store: &Store) {
    let (node, agent) = scorer_and(store, 0x31, &["agent"]).await;
    let subject = agent.pen.iss.as_str();
    let g = grants(&node, &agent).await;

    // Producer refusals, before any signing: a self-score, relay members on
    // a factor row, a relay row without them, a dimension of no capacity
    // family.
    let me = score(
        &node.pen.iss,
        "capacity:sustained_coherence:v1",
        0.5,
        T0,
        &g,
    );
    assert!(
        capacity_score(&node.pen, &me).is_err(),
        "a self-score is refused"
    );
    let mut relay_on_factor = score(subject, "capacity:sustained_coherence:v1", 0.5, T0, &g);
    relay_on_factor.relay = Some(RelayDelivery {
        advertiser_key_id: subject,
        stream_id: "s-1",
        epoch: 1,
    });
    assert!(capacity_score(&node.pen, &relay_on_factor).is_err());
    let bare_relay = score(subject, "capacity:relay_delivery:v1", 0.5, T0, &g);
    assert!(capacity_score(&node.pen, &bare_relay).is_err());
    let not_capacity = score(subject, "deferral:request:v1", 0.5, T0, &g);
    assert!(capacity_score(&node.pen, &not_capacity).is_err());

    // Three families, through the door.
    let factor = node
        .engine
        .state_capacity_score(&score(
            subject,
            "capacity:sustained_coherence:v1",
            0.625,
            T0,
            &g,
        ))
        .await
        .expect("factor row");
    assert!(factor.is_seated(), "the factor row lands: {factor:?}");
    let composite = node
        .engine
        .state_capacity_score(&score(subject, "capacity:composite:v1", 0.5, T0 + 1, &g))
        .await
        .expect("composite row");
    assert!(composite.is_seated(), "{composite:?}");
    let mut relay = score(subject, "capacity:relay_delivery:v1", 1.0, T0 + 2, &g);
    relay.relay = Some(RelayDelivery {
        advertiser_key_id: subject,
        stream_id: "stream-7",
        epoch: 3,
    });
    let relay = node
        .engine
        .state_capacity_score(&relay)
        .await
        .expect("relay row");
    assert!(relay.is_seated(), "{relay:?}");

    // Read back by subject: three rows, newest first, the scorer named.
    let dir = node.engine.federation_directory();
    let rows = capacity_rows_about(dir.as_ref(), subject)
        .await
        .expect("read");
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows[0].row_id, row_id(relay.row_id()));
    assert_eq!(rows[2].row_id, row_id(factor.row_id()));
    for r in &rows {
        assert_eq!(r.subject, subject);
        assert_eq!(r.attester, node.pen.iss);
        assert!(r.named_by.is_empty());
    }
    assert_eq!(rows[2].dimension, "capacity:sustained_coherence:v1");
    assert_eq!(rows[2].score, Some(0.625));
    assert_eq!(rows[2].expires_at_ms, Some(T0 + 7 * 86_400_000));
    assert_eq!(rows[1].dimension, "capacity:composite:v1");
    // Nothing about the scorer itself; by attester, the same three.
    assert!(capacity_rows_about(dir.as_ref(), &node.pen.iss)
        .await
        .unwrap()
        .is_empty());
    let by = capacity_rows_by(dir.as_ref(), &node.pen.iss).await.unwrap();
    assert_eq!(
        by.iter().map(|r| r.row_id).collect::<Vec<_>>(),
        rows.iter().map(|r| r.row_id).collect::<Vec<_>>()
    );

    // The measurement members are stated in the row: integers as uints, a
    // non-integral number as an exact tag-4 decimal (CC 2.6.1.5: no floats),
    // the score at fixed6.
    let ciris_persist::ask::rows::Loaded::Row(p) =
        ciris_persist::ask::rows::load_row(dir.as_ref(), &row_id(factor.row_id()))
            .await
            .expect("load")
    else {
        panic!("the factor row is held")
    };
    let pl = p.payload.as_ref().expect("payload");
    assert_eq!(pl.get_text("sample_size").and_then(Value::as_u64), Some(40));
    assert_eq!(pl.get_text("window").and_then(Value::as_u64), Some(200));
    assert_eq!(pl.get_text("score").and_then(Value::as_u64), Some(625_000));
    assert_eq!(
        pl.get_text("n_eff_pr")
            .map(ciris_persist::federation::edition2::payloads::json_number_of_decimal),
        Some(Some(serde_json::Number::from_f64(3.71).unwrap()))
    );
    assert_eq!(pl.get_text("target_n_eff").and_then(Value::as_u64), Some(8));
    assert_eq!(
        pl.get_text("subject_key_ids"),
        Some(&Value::Array(vec![Value::Text(subject.to_owned())]))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn capacity_scores_land_and_read_back_by_subject_and_attester_sqlite() {
    capacity_body(&sqlite()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn capacity_scores_land_and_read_back_by_subject_and_attester_postgres() {
    let Some(s) = postgres("capacity").await else {
        return;
    };
    capacity_body(&s).await;
    drop_store(s).await;
}

// ---- the any-subject roster read ----------------------------------------------

/// `scorer` scores `subject` on `dim` and the row lands in `node`'s store.
async fn score_into(
    node: &Party,
    scorer: &Party,
    subject: &str,
    dim: &str,
    at: u64,
    g: &Grants,
) -> RowId {
    let d = capacity_score(&scorer.pen, &score(subject, dim, 0.5, at, g)).expect("draft");
    let st = scorer.engine.sign_draft(&d).await.expect("sign");
    node.engine
        .put_edition2_statement(&st, None)
        .await
        .expect("row kept");
    RowId::of_statement(&st).expect("a row statement")
}

async fn all_body(store: &Store) {
    let (node, agent) = scorer_and(store, 0x51, &["agent"]).await;
    // Two attesters (node, agent), two subjects (agent, node), three families.
    let g_node = grants_in(&node, &node, &agent).await;
    let g_agent = grants_in(&node, &agent, &node).await;
    let a = score_into(
        &node,
        &node,
        &agent.pen.iss,
        "capacity:sustained_coherence:v1",
        T0,
        &g_node,
    )
    .await;
    let b = score_into(
        &node,
        &agent,
        &node.pen.iss,
        "capacity:composite:v1",
        T0 + 10,
        &g_agent,
    )
    .await;
    let c = score_into(
        &node,
        &node,
        &agent.pen.iss,
        "capacity:composite:v1",
        T0 + 20,
        &g_node,
    )
    .await;
    let dir = node.engine.federation_directory();
    let all = capacity_rows_all(dir.as_ref(), None).await.expect("read");
    assert_eq!(
        all.iter().map(|r| r.row_id).collect::<Vec<_>>(),
        vec![c, b, a],
        "every capacity row, any subject, any attester, newest first"
    );
    assert_eq!(all[1].subject, node.pen.iss);
    assert_eq!(all[1].attester, agent.pen.iss);
    // The valid-at filter drops a row whose expiry has passed (T0 + 7 days
    // for `a`, 10 ms later for `b`); an instant before any expiry keeps all.
    let week = 7 * 86_400_000;
    let at = capacity_rows_all(dir.as_ref(), Some(T0 + week + 5))
        .await
        .unwrap();
    assert_eq!(
        at.iter().map(|r| r.row_id).collect::<Vec<_>>(),
        vec![c, b],
        "a is expired at its expiry instant"
    );
    let early = capacity_rows_all(dir.as_ref(), Some(T0)).await.unwrap();
    assert_eq!(early.len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn capacity_rows_all_reads_every_subject_and_attester_sqlite() {
    all_body(&sqlite()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn capacity_rows_all_reads_every_subject_and_attester_postgres() {
    let Some(s) = postgres("capacity_all").await else {
        return;
    };
    all_body(&s).await;
    drop_store(s).await;
}

// ---- 2. the retraction ledger -----------------------------------------------

/// A `withdraws` / `recants` of the held row `target`, by `node`.
async fn retract(node: &Party, row_type: &str, target: &str, sub: &str, at: u64) -> String {
    let draft = node
        .engine
        .statement_draft(
            row_type,
            &serde_json::json!({}),
            &node.pen.iss,
            &hex::encode(node.pen.kid),
            sub,
            at,
            Some(target),
        )
        .await
        .expect("draft retraction");
    let signed = node.engine.sign_draft(&draft).await.expect("sign");
    let out = node.engine.submit_voice(&signed).await.expect("door");
    out.row_id().to_owned()
}

async fn ledger_body(store: &Store) {
    let (node, agent) = scorer_and(store, 0x41, &["agent"]).await;
    let subject = agent.pen.iss.as_str();
    let g = grants(&node, &agent).await;
    let dims = [
        "capacity:sustained_coherence:v1",
        "capacity:core_identity:v1",
        "capacity:incompleteness_awareness:v1",
    ];
    let mut targets = Vec::new();
    for (i, d) in dims.iter().enumerate() {
        let out = node
            .engine
            .state_capacity_score(&score(subject, d, 0.5, T0 + i as u64, &g))
            .await
            .expect("row");
        targets.push(out.row_id().to_owned());
    }
    // T0: withdrawn only. T1: withdrawn AND recanted (one act: recants
    // wins). T2: recanted.
    let w0 = retract(&node, "withdraws", &targets[0], subject, T0 + 100).await;
    retract(&node, "withdraws", &targets[1], subject, T0 + 101).await;
    let r1 = retract(&node, "recants", &targets[1], subject, T0 + 102).await;
    let r2 = retract(&node, "recants", &targets[2], subject, T0 + 103).await;

    let dir = node.engine.federation_directory();
    let l = retraction_ledger(dir.as_ref(), &node.pen.iss, 0)
        .await
        .expect("ledger");
    assert!(l.waiting.is_empty(), "every past is held: {:?}", l.waiting);
    assert_eq!((l.withdraws, l.recants), (1, 2), "{l:?}");
    let by_target: BTreeMap<RowId, (RowId, RetractionKind)> = l
        .groups
        .iter()
        .map(|g| (g.target, (g.winner, g.kind)))
        .collect();
    assert_eq!(
        by_target[&row_id(&targets[0])],
        (row_id(&w0), RetractionKind::Withdraws)
    );
    assert_eq!(
        by_target[&row_id(&targets[1])],
        (row_id(&r1), RetractionKind::Recants),
        "a withdraws and a recants of one row are one act, on the recants side"
    );
    assert_eq!(
        by_target[&row_id(&targets[2])],
        (row_id(&r2), RetractionKind::Recants)
    );

    // The window: only the retractions signed at or after `since` count.
    let late = retraction_ledger(dir.as_ref(), &node.pen.iss, (T0 + 102) as i64)
        .await
        .unwrap();
    assert_eq!((late.withdraws, late.recants), (0, 2), "{late:?}");
    // Another key retracted nothing.
    let none = retraction_ledger(dir.as_ref(), subject, 0).await.unwrap();
    assert_eq!((none.withdraws, none.recants), (0, 0));

    // A retracted capacity row reads back with what names it.
    let rows = capacity_rows_about(dir.as_ref(), subject).await.unwrap();
    let t1 = rows
        .iter()
        .find(|r| r.row_id == row_id(&targets[1]))
        .unwrap();
    let mut kinds: Vec<&str> = t1.named_by.iter().map(|n| n.row_type.as_str()).collect();
    kinds.sort_unstable();
    assert_eq!(kinds, ["recants", "withdraws"]);

    // A retraction that states another family than its target's retracts
    // nothing: it is in no ledger and names no row as retracted.
    let out = node
        .engine
        .state_capacity_score(&score(subject, dims[0], 0.6, T0 + 200, &g))
        .await
        .expect("row");
    let standing = out.row_id().to_owned();
    let d = node
        .engine
        .statement_draft(
            "withdraws",
            &serde_json::json!({}),
            &node.pen.iss,
            &hex::encode(node.pen.kid),
            subject,
            T0 + 201,
            Some(&standing),
        )
        .await
        .expect("draft");
    let other = draft_row(
        &node.pen.kid,
        &node.pen.iss,
        subject,
        "withdraws",
        &ciris_verify_core::namespace_match::family_id("self:delegates_to"),
        &ciris_verify_core::cde::decode(&d.payload).expect("payload"),
    )
    .expect("row");
    let signed = node.engine.sign_draft(&other).await.expect("sign");
    node.engine.submit_voice(&signed).await.expect("door");
    let now = retraction_ledger(dir.as_ref(), &node.pen.iss, 0)
        .await
        .expect("ledger");
    assert_eq!((now.withdraws, now.recants), (1, 2), "{now:?}");
    let rows = capacity_rows_about(dir.as_ref(), subject).await.unwrap();
    let r = rows
        .iter()
        .find(|r| r.row_id == row_id(&standing))
        .expect("held");
    assert!(r.named_by.is_empty(), "{:?}", r.named_by);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_retraction_ledger_counts_one_act_per_target_sqlite() {
    ledger_body(&sqlite()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_retraction_ledger_counts_one_act_per_target_postgres() {
    let Some(s) = postgres("ledger").await else {
        return;
    };
    ledger_body(&s).await;
    drop_store(s).await;
}

// ---- 3. trace holding -------------------------------------------------------

fn trace_payload(agent: &str, trace_id: &str, hash: &str, at: u64) -> Value {
    let t = |s: &str| Value::Text(s.to_owned());
    let digest = [0x5a_u8; 32];
    Value::Map(vec![
        (t("agent_id_hash"), t(hash)),
        (t("asserted_at"), Value::Uint(at)),
        (t("author"), t(agent)),
        (
            t("dimension"),
            t(ciris_persist::ingest::TRACE_COMPLETE_DIMENSION),
        ),
        (
            t("evidence_refs"),
            Value::Array(vec![ciris_verify_core::edition2::hash_digest_value(
                &digest,
            )]),
        ),
        (
            t("manifest"),
            Value::Map(vec![
                (t("schema"), t("trace_manifest:v1")),
                (
                    t("content_hash"),
                    t(&format!("sha256:{}", hex::encode(digest))),
                ),
                (t("byte_len"), Value::Uint(10)),
                (t("component_count"), Value::Uint(1)),
            ]),
        ),
        // v62.0.5 (Verify 23.15): a trace row states its run kind.
        (t("run_kind"), t("production")),
        (t("subject_key_ids"), Value::Array(vec![t(agent)])),
        (t("trace_id"), t(trace_id)),
    ])
}

async fn put_trace(
    dir: &dyn FederationDirectory,
    agent: &Party,
    trace_id: &str,
    hash: &str,
    at: u64,
) {
    let payload = trace_payload(&agent.pen.iss, trace_id, hash, at);
    let fam = ciris_verify_core::namespace_match::family_id(ciris_persist::ingest::TRACE_FAMILY_ID);
    let draft = draft_row(
        &agent.pen.kid,
        &agent.pen.iss,
        &agent.pen.iss,
        ciris_persist::ingest::TRACE_ROW_TYPE,
        &fam,
        &payload,
    )
    .expect("trace draft");
    let signed = agent.engine.sign_draft(&draft).await.expect("sign");
    let a = decode_statement(&signed).expect("decode");
    dir.put_edition2_statement(&a).await.expect("store");
}

async fn trace_body(store: &Store) {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let (node, agent) = scorer_and(store, 0x51, &["agent"]).await;
        let other = party(0x55, "sqlite::memory:", &["agent"]).await;
        let dir = node.engine.federation_directory();
        put_trace(dir.as_ref(), &agent, "trace-a", "hash-a", T0).await;
        put_trace(dir.as_ref(), &agent, "trace-b", "hash-a", T0 + 5).await;
        put_trace(dir.as_ref(), &other, "trace-c", "hash-c", T0 + 9).await;

        let h = trace_holding(dir.as_ref(), &agent.pen.iss, Some("trace-a"))
            .await
            .expect("holding");
        assert_eq!(h.held, 2);
        let newest = h.newest.as_ref().unwrap();
        assert_eq!(newest.trace_id, "trace-b");
        assert_eq!(newest.agent_id_hash, "hash-a");
        assert_eq!(newest.agent_key, agent.pen.iss);
        assert_eq!(newest.asserted_at_ms, (T0 + 5) as i64);
        assert_eq!(h.asked, Some(("trace-a".to_owned(), true)));
        // Another agent's trace is not this agent's.
        let miss = trace_holding(dir.as_ref(), &agent.pen.iss, Some("trace-c"))
            .await
            .unwrap();
        assert_eq!(miss.asked, Some(("trace-c".to_owned(), false)));
        // By the agent_id_hash: the same answer.
        let by_hash = trace_holding_by_hash(dir.as_ref(), "hash-a", Some("trace-a"))
            .await
            .unwrap();
        assert_eq!(by_hash, h);
        let nothing = trace_holding_by_hash(dir.as_ref(), "hash-z", None)
            .await
            .unwrap();
        assert_eq!(
            (nothing.held, nothing.newest, nothing.asked),
            (0, None, None)
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn trace_holding_counts_an_agents_held_trace_rows_sqlite() {
    trace_body(&sqlite()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn trace_holding_counts_an_agents_held_trace_rows_postgres() {
    let Some(s) = postgres("trace").await else {
        return;
    };
    trace_body(&s).await;
    drop_store(s).await;
}

// ---- 4. equivocation --------------------------------------------------------

async fn equivocation_body(store: &Store) {
    let (node, agent) = scorer_and(store, 0x61, &["agent"]).await;
    let subject = agent.pen.iss.as_str();
    let g = grants(&node, &agent).await;
    let dim = "capacity:sustained_coherence:v1";
    // Two scores at ONE signed instant: neither names the other.
    let a = node
        .engine
        .state_capacity_score(&score(subject, dim, 0.25, T0, &g))
        .await
        .unwrap();
    let b = node
        .engine
        .state_capacity_score(&score(subject, dim, 0.75, T0, &g))
        .await
        .unwrap();
    // A later restatement is a moving score, not a contradiction.
    node.engine
        .state_capacity_score(&score(subject, dim, 0.5, T0 + 3_600_000, &g))
        .await
        .unwrap();
    // The same instant under another dimension is another claim.
    node.engine
        .state_capacity_score(&score(subject, "capacity:core_identity:v1", 0.9, T0, &g))
        .await
        .unwrap();

    let dir = node.engine.federation_directory();
    let scan = equivocations(dir.as_ref()).await.expect("scan");
    assert!(scan.waiting.is_empty(), "{:?}", scan.waiting);
    assert_eq!(scan.found.len(), 1, "{scan:?}");
    let e = &scan.found[0];
    let mut want = vec![row_id(a.row_id()), row_id(b.row_id())];
    want.sort();
    assert_eq!(e.rows, want);
    assert_eq!(e.signer, node.pen.iss);
    assert_eq!(e.subject, subject);
    assert_eq!(e.dimension, dim);
    assert_eq!(e.asserted_at_ms, T0 as i64);

    // The hard_case event it is recorded as: keyed by the sorted row ids
    // alone (a re-scan names the same event), the signer as the target.
    let ev = e.hard_case(chrono::Utc::now());
    assert_eq!(ev.kind, EQUIVOCATION_KIND);
    assert_eq!(
        ev.event_id,
        format!("{EQUIVOCATION_KIND}:{}:{}", want[0].hex(), want[1].hex())
    );
    assert_eq!(ev.target_key_id.as_deref(), Some(node.pen.iss.as_str()));
    assert_eq!(ev.subject_key_id.as_deref(), Some(subject));
    assert_eq!(ev.detail["signed_asserted_at_ms"], T0);
    let again = equivocations(dir.as_ref()).await.unwrap();
    assert_eq!(again.found[0].event_id(), e.event_id());

    // Recorded as a hard_case row under the node's key (projected into
    // `federation_keys` from its own `key:record` at the door); a second
    // pass records nothing new.
    let first = node.engine.record_equivocations().await.expect("record");
    assert_eq!(first.found, scan.found);
    node.engine.record_equivocations().await.expect("re-record");
    let events = dir
        .list_hard_case_events(HardCaseFilter {
            kind: Some(EQUIVOCATION_KIND.to_owned()),
            ..Default::default()
        })
        .await
        .expect("list");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].event_id, e.event_id());
    assert_eq!(events[0].emitter_key_id, node.pen.iss);
    assert_eq!(
        events[0].target_key_id.as_deref(),
        Some(node.pen.iss.as_str())
    );
    assert_eq!(events[0].subject_key_id.as_deref(), Some(subject));
}

#[tokio::test(flavor = "multi_thread")]
async fn two_scores_at_one_signed_instant_are_an_equivocation_sqlite() {
    equivocation_body(&sqlite()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_scores_at_one_signed_instant_are_an_equivocation_postgres() {
    let Some(s) = postgres("equivocation").await else {
        return;
    };
    equivocation_body(&s).await;
    drop_store(s).await;
}

/// A key's own revocation bounds what counts: once the scorer's key states
/// it is revoked from before the two rows, neither counts (the crate's
/// `key_end::counts`), so they are no equivocation of the key's holder.
async fn revoked_body(store: &Store) {
    let (node, agent) = scorer_and(store, 0x71, &["agent"]).await;
    let subject = agent.pen.iss.as_str();
    let g = grants(&node, &agent).await;
    let dim = "capacity:sustained_coherence:v1";
    for s in [0.25, 0.75] {
        node.engine
            .state_capacity_score(&score(subject, dim, s, T0, &g))
            .await
            .unwrap();
    }
    let dir = node.engine.federation_directory();
    assert_eq!(equivocations(dir.as_ref()).await.unwrap().found.len(), 1);

    // The key revokes itself from before the two rows.
    let t = |s: &str| Value::Text(s.to_owned());
    let payload = Value::Map(vec![
        (t("asserted_at"), Value::Uint(T0 + 10_000)),
        (t("author"), t(&node.pen.iss)),
        (t("revoked_after"), Value::Uint(T0 - 500)),
        // CC 2.1 at pre12: placement REQUIRED (`key:revocation`: commons or a room).
        (t("cohort_scope"), t("federation")),
    ]);
    let draft = draft_row(
        &node.pen.kid,
        &node.pen.iss,
        &node.pen.iss,
        "scores",
        "key:revocation",
        &payload,
    )
    .expect("revocation draft");
    let signed = node.engine.sign_draft(&draft).await.expect("sign");
    node.engine
        .put_edition2_statement(&signed, None)
        .await
        .expect("revocation kept");

    let after = equivocations(dir.as_ref()).await.expect("scan");
    assert!(after.waiting.is_empty(), "{:?}", after.waiting);
    assert!(after.found.is_empty(), "{after:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_keys_rows_do_not_accuse_it_sqlite() {
    revoked_body(&sqlite()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_keys_rows_do_not_accuse_it_postgres() {
    let Some(s) = postgres("revoked").await else {
        return;
    };
    revoked_body(&s).await;
    drop_store(s).await;
}

// ---- 5. revocations project into federation_revocations --------------------

/// `who`'s revocation of its own key, kept through `store`'s door.
async fn revoke_self(store: &Party, who: &Party, at: u64, bound: Option<u64>) {
    let t = |s: &str| Value::Text(s.to_owned());
    let mut m = vec![
        (t("asserted_at"), Value::Uint(at)),
        (t("author"), t(&who.pen.iss)),
        // CC 2.1 at pre12: placement REQUIRED; `key:revocation` is commons
        // or a room (manifests/family_placement.tsv).
        (t("cohort_scope"), t("federation")),
    ];
    if let Some(b) = bound {
        m.push((t("revoked_after"), Value::Uint(b)));
    }
    let draft = draft_row(
        &who.pen.kid,
        &who.pen.iss,
        &who.pen.iss,
        "scores",
        "key:revocation",
        &Value::Map(m),
    )
    .expect("revocation draft");
    let signed = who.engine.sign_draft(&draft).await.expect("sign");
    store
        .engine
        .put_edition2_statement(&signed, None)
        .await
        .expect("revocation kept");
}

async fn revocation_body(store: &Store) {
    let (node, agent) = scorer_and(store, 0x81, &["agent"]).await;
    let dir = node.engine.federation_directory();
    assert!(dir.revocations_for(&node.pen.iss).await.unwrap().is_empty());
    assert!(!key_revoked_at(dir.as_ref(), &node.pen.iss, None)
        .await
        .unwrap());

    // An honest revocation with a bound: the history before it stands.
    let bound = T0 - 500;
    revoke_self(&node, &node, T0 + 10_000, Some(bound)).await;
    let revs = dir.revocations_for(&node.pen.iss).await.expect("read");
    assert_eq!(revs.len(), 1, "{revs:?}");
    let r = &revs[0];
    assert_eq!(r.revoked_key_id.as_deref(), Some(node.pen.iss.as_str()));
    assert_eq!(r.revoking_key_id, node.pen.iss);
    assert_eq!(
        r.revoked_after.map(|t| t.timestamp_millis()),
        Some(bound as i64)
    );
    assert_eq!(r.effective_at.timestamp_millis(), bound as i64);
    assert_eq!(r.revoked_at.timestamp_millis(), (T0 + 10_000) as i64);
    let at = |ms: u64| Some(ms as i64);
    assert!(!key_revoked_at(dir.as_ref(), &node.pen.iss, at(bound - 1))
        .await
        .unwrap());
    assert!(key_revoked_at(dir.as_ref(), &node.pen.iss, at(bound))
        .await
        .unwrap());

    // A revoke-all: no bound, stored as None, in effect from the first.
    revoke_self(&node, &agent, T0 + 20_000, None).await;
    let revs = dir.revocations_for(&agent.pen.iss).await.expect("read");
    assert_eq!(revs.len(), 1, "{revs:?}");
    assert_eq!(revs[0].revoked_after, None);
    assert_eq!(revs[0].effective_at, revs[0].revoked_at);
    assert!(key_revoked_at(dir.as_ref(), &agent.pen.iss, Some(0))
        .await
        .unwrap());
    // The bounded revocation is unchanged by the other key's.
    assert_eq!(dir.revocations_for(&node.pen.iss).await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kept_revocation_projects_with_its_bound_sqlite() {
    revocation_body(&sqlite()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kept_revocation_projects_with_its_bound_postgres() {
    let Some(s) = postgres("revocation").await else {
        return;
    };
    revocation_body(&s).await;
    drop_store(s).await;
}

// ---- 6. the self roster's voids reach a key's ends (Kernel K45) -------------

/// Kernel's minted key-view case `id` (`tests/vectors/kernel_cases/`, Verify
/// v23.10.0): every row statement written store-level, as `ask_seats` does.
/// Returns the case's row names and key references.
async fn store_keyview_case(
    dir: &dyn FederationDirectory,
    id: &str,
) -> (BTreeMap<String, RowId>, BTreeMap<String, String>) {
    let root =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/kernel_cases");
    let load = |n: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(root.join(n)).expect("read")).expect("json")
    };
    let index = load("keyview_minted.json");
    let mut pools = BTreeMap::new();
    for f in index["pools"].as_array().expect("pools") {
        for (k, v) in load(f.as_str().unwrap()).as_object().expect("pool") {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    let case = index["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no case {id}"));
    for st in case["statements"].as_array().expect("statements") {
        if st["row_id_hex"].as_str().is_none() {
            continue;
        }
        let bytes = hex::decode(&pools[st["statement"].as_str().unwrap()]).expect("hex");
        let a = decode_statement(&bytes).expect("decode");
        dir.put_edition2_statement(&a).await.expect("put statement");
    }
    let hex32 = |h: &str| -> [u8; 32] { hex::decode(h).unwrap().try_into().unwrap() };
    let names = case["names"]
        .as_object()
        .expect("names")
        .iter()
        .map(|(l, v)| (l.clone(), RowId(hex32(v["row_id_hex"].as_str().unwrap()))))
        .collect();
    let keys = case["keys"]
        .as_object()
        .expect("keys")
        .iter()
        .map(|(k, v)| (k.clone(), v["key_ref"].as_str().unwrap().to_owned()))
        .collect();
    (names, keys)
}

/// N2a / N2b: P's device key C is rotated to T by a thief (`qT`). Unvoided,
/// the rotation is an end of C; once P's self roster (P1 and P2) evicts T
/// citing the rotation (`vT`), the rotation is VOIDED: no end of C, and C is
/// not revoked. The roster is `seat::self_roster_ends`, read through the one
/// key view every seat answer reads.
async fn void_body(store: &Store, voided: bool) {
    let host = party(0x91, &store.dsn, &["node"]).await;
    let dir = host.engine.federation_directory();
    let id = if voided {
        "key.view.eviction_voids_rotation"
    } else {
        "key.view.rotation_unvoided"
    };
    let (names, keys) = store_keyview_case(dir.as_ref(), id).await;
    let c = &keys["C"];
    let rotation = names["qT"];
    // The case's own question (`seat::conclude` of C's vote x) is a seat
    // answer, not asked here: `row_concluded(x)` answers false on N2b where
    // the case expects true (reported; `ask_seats` does not run the
    // key-view cases).
    let ends = key_ends_of(dir.as_ref(), c).await.expect("key ends");
    assert_eq!(
        ends.iter().any(|e| e.row == rotation),
        !voided,
        "{id}: the rotation is an end of C iff not voided: {ends:?}"
    );
    if voided {
        assert!(ends.is_empty(), "{id}: C has no end: {ends:?}");
    }
    assert!(ends.iter().all(|e| !e.revocation), "{ends:?}");
    assert!(!key_revoked_at(dir.as_ref(), c, None)
        .await
        .expect("revoked"));
    assert!(dir.revocations_for(c).await.expect("read").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_the_roster_voided_is_no_end_of_the_old_key_sqlite() {
    void_body(&sqlite(), true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_the_roster_voided_is_no_end_of_the_old_key_postgres() {
    let Some(s) = postgres("void").await else {
        return;
    };
    void_body(&s, true).await;
    drop_store(s).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_rotation_unvoided_ends_the_old_key_sqlite() {
    void_body(&sqlite(), false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_rotation_unvoided_ends_the_old_key_postgres() {
    let Some(s) = postgres("unvoid").await else {
        return;
    };
    void_body(&s, false).await;
    drop_store(s).await;
}

// ---- 6. the capacity evidence row (CC 3.1.8.1; CIRISServer#931) -------------

/// An indeterminate `capacity:{factor}` row carrying everything the evidence
/// row names, and every configured number.
fn evidence<'a>(subject: &'a str, dimension: &'a str, at: u64, g: &Grants) -> CapacityScore<'a> {
    CapacityScore {
        score: None,
        confidence: None,
        measure: CapacityMeasure {
            sample_size: Some(12),
            feature_dim: Some(7),
            window: Some(100),
            sample_size_gate: Some(20),
            min_feature_dim: Some(6),
            n_eff_pr: Some(2.5),
            n_eff_h: Some(3.25),
            target_n_eff: Some(8.0),
            n_eff_floor: Some(1.25),
            projection: Some("proj:v1".to_owned()),
            window_from: Some(at - 86_400_000),
            window_to: Some(at),
            rows_excluded: Some(3),
            distinct_requesters: Some(2),
            distinct_requesters_floor: Some(5),
        },
        ..score(subject, dimension, 0.5, at, g)
    }
}

fn refusal(
    r: Result<ciris_persist::federation::edition2::emit::Draft, ciris_persist::federation::Error>,
) -> String {
    match r {
        Ok(_) => String::new(),
        Err(e) => format!("{e}"),
    }
}

async fn producer_body(store: &Store) {
    let (node, agent) = scorer_and(store, 0x81, &["agent"]).await;
    let subject = agent.pen.iss.as_str();
    let g = grants(&node, &agent).await;
    let dim = "capacity:sustained_coherence:v1";
    #[allow(clippy::result_large_err)]
    let ok = |c: &CapacityScore<'_>| capacity_score(&node.pen, c);

    // The control: the full evidence row and a scored row both draft.
    assert!(ok(&evidence(subject, dim, T0, &g)).is_ok());
    assert!(ok(&score(subject, dim, 0.5, T0, &g)).is_ok());

    // 1. Score and confidence: both or neither.
    let mut c = score(subject, dim, 0.5, T0, &g);
    c.confidence = None;
    assert!(
        refusal(ok(&c)).contains("together"),
        "a score without a confidence"
    );
    let mut c = evidence(subject, dim, T0, &g);
    c.confidence = Some(0.5);
    assert!(
        refusal(ok(&c)).contains("together"),
        "a confidence without a score"
    );
    // Their ranges: score in [-1, 1], confidence in [0, 1].
    assert!(ok(&score(subject, dim, 1.5, T0, &g)).is_err());
    assert!(ok(&score(subject, dim, -1.5, T0, &g)).is_err());
    assert!(ok(&score(subject, dim, -1.0, T0, &g)).is_ok());
    let mut c = score(subject, dim, 0.5, T0, &g);
    c.confidence = Some(1.2);
    assert!(ok(&c).is_err());
    c.confidence = Some(-0.1);
    assert!(ok(&c).is_err());

    // 2. No composite is emitted from an indeterminate result.
    let comp = evidence(subject, "capacity:composite:v1", T0, &g);
    assert!(
        refusal(ok(&comp)).contains("composite"),
        "an indeterminate composite is refused"
    );
    assert!(ok(&score(subject, "capacity:composite:v1", 0.5, T0, &g)).is_ok());

    // 3. An indeterminate factor row missing any one of its eleven members is
    // refused, naming it.
    for name in [
        "consent_basis",
        "sample_size",
        "feature_dim",
        "n_eff_pr",
        "n_eff_h",
        "window",
        "rows_excluded",
        "distinct_requesters",
        "window_from",
        "window_to",
        "projection",
    ] {
        let mut c = evidence(subject, dim, T0, &g);
        match name {
            "consent_basis" => c.consent_basis.clear(),
            "sample_size" => c.measure.sample_size = None,
            "feature_dim" => c.measure.feature_dim = None,
            "n_eff_pr" => c.measure.n_eff_pr = None,
            "n_eff_h" => c.measure.n_eff_h = None,
            "window" => c.measure.window = None,
            "rows_excluded" => c.measure.rows_excluded = None,
            "distinct_requesters" => c.measure.distinct_requesters = None,
            "window_from" => c.measure.window_from = None,
            "window_to" => c.measure.window_to = None,
            _ => c.measure.projection = None,
        }
        let r = ok(&c);
        assert!(
            r.is_err(),
            "{name}: an indeterminate row without it is refused"
        );
        assert!(
            refusal(r).contains(&format!("`{name}`")),
            "{name}: the refusal names it"
        );
    }
    // The five configured numbers are optional on the evidence row.
    let mut c = evidence(subject, dim, T0, &g);
    c.measure.sample_size_gate = None;
    c.measure.target_n_eff = None;
    c.measure.min_feature_dim = None;
    c.measure.n_eff_floor = None;
    c.measure.distinct_requesters_floor = None;
    assert!(ok(&c).is_ok(), "no floors set: none carried");

    // 4. The grants: a row naming none is malformed; the basis and the cites
    // are one set.
    let mut c = score(subject, dim, 0.5, T0, &g);
    c.cites.clear();
    c.consent_basis.clear();
    assert!(
        refusal(ok(&c)).contains("also.cites"),
        "a row naming no grant is refused"
    );
    let stray = RowId([7u8; 32]);
    let mut c = score(subject, dim, 0.5, T0, &g);
    c.cites.push(stray);
    assert!(
        refusal(ok(&c)).contains("differ"),
        "a cited grant outside the basis"
    );
    let mut c = score(subject, dim, 0.5, T0, &g);
    c.consent_basis.push(ConsentBasisEntry {
        principal: subject.to_owned(),
        paths: vec![ciris_persist::federation::consent_by_humans::ConsentPrincipalPath::Subject],
        grant: stray,
    });
    assert!(
        refusal(ok(&c)).contains("differ"),
        "a basis grant not cited"
    );
    let mut c = score(subject, dim, 0.5, T0, &g);
    c.consent_basis[0].paths.clear();
    assert!(ok(&c).is_err(), "an entry with no path");

    // 4b. A scored row carries its basis OPTIONALLY (CC 3.1.8.1): cites with no
    // `consent_basis` signs and states no basis; a basis that is present
    // must equal the cites, or the row is refused. The indeterminate factor
    // row still requires one (the eleven members, above).
    let mut c = score(subject, dim, 0.5, T0, &g);
    c.consent_basis.clear();
    let d = ok(&c).expect("a scored row with cites and no consent_basis signs");
    let p = ciris_verify_core::cde::decode(&d.payload).expect("payload");
    assert!(p.get_text("consent_basis").is_none(), "none stated");
    assert!(p
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .and_then(|a| a.get_text("cites"))
        .is_some());
    let mut c = score(subject, dim, 0.5, T0, &g);
    c.consent_basis.push(ConsentBasisEntry {
        principal: subject.to_owned(),
        paths: vec![ciris_persist::federation::consent_by_humans::ConsentPrincipalPath::Subject],
        grant: stray,
    });
    assert!(ok(&c).is_err(), "a present basis that differs is refused");
    let mut c = evidence(subject, dim, T0, &g);
    c.consent_basis.clear();
    assert!(
        refusal(ok(&c)).contains("consent_basis"),
        "the evidence row requires its basis"
    );

    // 4c. A set is sorted by the bytes of each element's ENCODING (CC
    // 2.6.1.4), not lexically: `subject` < `delegates_to` < `occurrence_of`
    // (shorter first), where the lexical order puts `delegates_to` first.
    {
        use ciris_persist::federation::consent_by_humans::ConsentPrincipalPath as P;
        let mut c = score(subject, dim, 0.5, T0, &g);
        c.consent_basis = vec![ConsentBasisEntry {
            principal: subject.to_owned(),
            paths: vec![P::OccurrenceOf, P::DelegatesTo, P::Subject],
            grant: g.cites[0],
        }];
        c.cites = vec![g.cites[0]];
        let d = ok(&c).expect("signs");
        let p = ciris_verify_core::cde::decode(&d.payload).expect("payload");
        let paths: Vec<&str> = p
            .get_text("consent_basis")
            .and_then(Value::as_array)
            .and_then(|a| a[0].get_text("paths"))
            .and_then(Value::as_array)
            .expect("paths")
            .iter()
            .filter_map(Value::as_text)
            .collect();
        assert_eq!(paths, ["subject", "delegates_to", "occurrence_of"]);
    }

    // 5. The window runs forward.
    for (from, to) in [(T0, T0), (T0 + 1, T0)] {
        let mut c = evidence(subject, dim, T0, &g);
        c.measure.window_from = Some(from);
        c.measure.window_to = Some(to);
        assert!(
            refusal(ok(&c)).contains("window_from"),
            "window_from {from} >= window_to {to}"
        );
    }

    // 6. A relay row's body lists none of the trace-window members, and a
    // relay row states a score.
    let mut relay = score(subject, "capacity:relay_delivery:v1", 1.0, T0, &g);
    relay.relay = Some(RelayDelivery {
        advertiser_key_id: subject,
        stream_id: "s",
        epoch: 1,
    });
    assert!(ok(&relay).is_ok());
    for member in [
        "projection",
        "window_from",
        "window_to",
        "rows_excluded",
        "distinct_requesters",
        "distinct_requesters_floor",
    ] {
        let mut r = relay.clone();
        match member {
            "projection" => r.measure.projection = Some("p".into()),
            "window_from" => r.measure.window_from = Some(1),
            "window_to" => r.measure.window_to = Some(2),
            "rows_excluded" => r.measure.rows_excluded = Some(1),
            "distinct_requesters" => r.measure.distinct_requesters = Some(1),
            _ => r.measure.distinct_requesters_floor = Some(1),
        }
        assert!(
            refusal(ok(&r)).contains(member),
            "{member} is not on a relay row"
        );
    }
    let mut r = relay.clone();
    r.score = None;
    r.confidence = None;
    assert!(ok(&r).is_err(), "a relay row has no indeterminate form");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_capacity_producer_refuses_what_the_text_refuses_sqlite() {
    producer_body(&sqlite()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_capacity_producer_refuses_what_the_text_refuses_postgres() {
    let Some(s) = postgres("producer").await else {
        return;
    };
    producer_body(&s).await;
    drop_store(s).await;
}

async fn evidence_row_body(store: &Store) {
    let (node, agent) = scorer_and(store, 0x91, &["agent"]).await;
    let subject = agent.pen.iss.as_str();
    let g = grants(&node, &agent).await;
    let dim = "capacity:sustained_coherence:v1";

    // The indeterminate factor row signs, goes through the door, and reads
    // back every member.
    let ev = evidence(subject, dim, T0, &g);
    let out = node
        .engine
        .state_capacity_score(&ev)
        .await
        .expect("the evidence row");
    assert!(out.is_seated(), "{out:?}");
    // A scored composite with a confidence beside it.
    let mut sc = score(subject, "capacity:composite:v1", 0.5, T0 + 1, &g);
    sc.measure.projection = Some("proj:v1".to_owned());
    sc.measure.distinct_requesters = Some(9);
    let sc_out = node.engine.state_capacity_score(&sc).await.expect("scored");
    assert!(sc_out.is_seated(), "{sc_out:?}");

    let dir = node.engine.federation_directory();
    let rows = capacity_rows_about(dir.as_ref(), subject).await.unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    let ind = rows
        .iter()
        .find(|r| r.row_id == row_id(out.row_id()))
        .expect("the evidence row is read");
    assert_eq!(ind.score, None);
    assert_eq!(ind.confidence, None);
    assert_eq!(ind.measure, ev.measure, "every measure member reads back");
    assert_eq!(ind.consent_basis, g.basis);
    let mut want_cites = g.cites.clone();
    want_cites.sort();
    assert_eq!(ind.cites, want_cites);
    assert_eq!(ind.dimension, dim);

    let scored = rows
        .iter()
        .find(|r| r.row_id == row_id(sc_out.row_id()))
        .expect("the scored row is read");
    assert_eq!(scored.score, Some(0.5));
    assert_eq!(scored.confidence, Some(0.8));
    assert_eq!(scored.measure.distinct_requesters, Some(9));
    assert_eq!(scored.measure.projection.as_deref(), Some("proj:v1"));
    assert_eq!(scored.cites, want_cites);

    // The stated bytes: `grant` is a row-ref (bytes), never hex text.
    let ciris_persist::ask::rows::Loaded::Row(p) =
        ciris_persist::ask::rows::load_row(dir.as_ref(), &ind.row_id)
            .await
            .expect("load")
    else {
        panic!("the row is held")
    };
    let pl = p.payload.as_ref().expect("payload");
    let basis = pl
        .get_text("consent_basis")
        .and_then(Value::as_array)
        .expect("consent_basis");
    assert_eq!(
        basis[0].get_text("grant"),
        Some(&ciris_verify_core::edition2::row_ref(&g.cites[0].0)),
        "the grant is stated as a row-ref"
    );
    assert!(pl.get_text("evidence_refs").is_none(), "no blob is cited");
    assert_eq!(pl.get_text("score"), None);
    assert_eq!(
        pl.get_text("window_from").and_then(Value::as_u64),
        Some(T0 - 86_400_000)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_evidence_row_lands_and_reads_back_every_member_sqlite() {
    evidence_row_body(&sqlite()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_evidence_row_lands_and_reads_back_every_member_postgres() {
    let Some(s) = postgres("evidence_row").await else {
        return;
    };
    evidence_row_body(&s).await;
    drop_store(s).await;
}

/// A seated device signs as its person with its own key: it may score
/// neither its own key nor its person.
#[test]
fn a_seated_device_may_not_score_itself() {
    use ciris_persist::ask::scoring::capacity_score;
    let kid = [7u8; 32];
    let own = ciris_verify_core::edition2::identity_ref(&kid);
    let person = ciris_verify_core::edition2::identity_ref(&[9u8; 32]);
    let pen = Pen {
        kid,
        iss: person.clone(),
    };
    let g = Grants {
        basis: Vec::new(),
        cites: Vec::new(),
    };
    for subject in [own.as_str(), person.as_str()] {
        let e = capacity_score(
            &pen,
            &score(subject, "capacity:sustained_coherence:v1", 0.5, T0, &g),
        )
        .expect_err("a signer may not score itself");
        assert!(
            format!("{e}").contains("may not score itself"),
            "refused as a self-score: {e}"
        );
    }
}

/// CIRISPersist#1373 (CC 3.4.5): the door asks of ANOTHER signer's score what
/// the producer asks of this node's: it names a grant, and its signer is not
/// its subject. A replacement (`supersedes`) is a score as well.
async fn score_door_body(store: &Store) {
    let (node, agent) = scorer_and(store, 0xE1, &["agent"]).await;
    let stranger = party(0xE7, "sqlite::memory:", &["node"]).await;
    node.engine
        .put_edition2_statement(&stranger.record, None)
        .await
        .expect("record kept");
    let g = grants_in(&node, &stranger, &agent).await;
    let good = capacity_score(
        &stranger.pen,
        &score(&agent.pen.iss, "capacity:integrity:v1", 0.5, T0, &g),
    )
    .expect("draft");
    let family = ciris_verify_core::namespace_match::family_id("capacity:{factor}");
    // The stranger's own row, past the producer's checks.
    let raw = |row_type: &str, sub: &str, cites: bool, at: u64| {
        let Value::Map(m) = ciris_verify_core::cde::decode(&good.payload).expect("payload") else {
            panic!("a map");
        };
        let mut m: Vec<(Value, Value)> = m
            .into_iter()
            .filter(|(k, _)| cites || !matches!(k.as_text(), Some("refs" | "consent_basis")))
            .map(|(k, v)| match k.as_text() {
                Some("subject_key_ids") => (k, Value::Array(vec![Value::Text(sub.to_owned())])),
                Some("asserted_at") => (k, Value::Uint(at)),
                _ => (k, v),
            })
            .collect();
        if row_type == "supersedes" {
            let target = ciris_verify_core::edition2::row_ref(&[9u8; 32]);
            let refs = Value::Map(vec![(Value::Text("target".into()), target)]);
            m.push((Value::Text("refs".into()), refs));
            m.sort_by_key(|(k, _)| ciris_verify_core::cde::encode(k));
        }
        draft_row(
            &stranger.pen.kid,
            &stranger.pen.iss,
            sub,
            row_type,
            &family,
            &Value::Map(m),
        )
        .expect("draft")
    };
    let (them, me) = (agent.pen.iss.as_str(), stranger.pen.iss.as_str());
    for (d, refused) in [
        (raw("scores", them, true, T0 + 1), None),
        (raw("scores", them, false, T0 + 2), Some("also.cites")),
        (raw("supersedes", them, false, T0 + 3), Some("also.cites")),
        (raw("scores", me, true, T0 + 4), Some("score itself")),
        (raw("scores", me, false, T0 + 5), Some("score itself")),
    ] {
        let st = stranger.engine.sign_draft(&d).await.expect("sign");
        let out = node.engine.put_edition2_statement(&st, None).await;
        match (refused, out) {
            (None, Ok(_)) => {}
            (Some(why), Err(e)) => assert!(format!("{e:?}").contains(why), "{why}: {e:?}"),
            (want, got) => panic!("want refusal {want:?}, got {got:?}"),
        }
    }
    let dir = node.engine.federation_directory();
    let about = |who: String| {
        let dir = dir.clone();
        async move {
            capacity_rows_about(dir.as_ref(), &who)
                .await
                .expect("read")
                .len()
        }
    };
    assert_eq!(
        about(them.to_owned()).await,
        1,
        "the one that names a grant"
    );
    assert_eq!(about(me.to_owned()).await, 0, "no score of oneself");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_score_names_a_grant_and_is_not_its_own_sqlite() {
    Box::pin(score_door_body(&sqlite())).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_score_names_a_grant_and_is_not_its_own_postgres() {
    let Some(s) = postgres("score_door").await else {
        return;
    };
    Box::pin(score_door_body(&s)).await;
    drop_store(s).await;
}
