//! What a host gets at the doors behind which the CEG store still says "not yet": something real is sent through each, and
//! this is what SQLite answers (`design/ceg-store/step2/DOORS-2.md`, CIRISPersist#1389). It holds what **is**, also where
//! it looks like a fault. **Whoever writes a function on the CEG store takes the `ignore` of its test away.**
#![cfg(feature = "sqlite")]

use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::consent::capacity_consent;
use ciris_persist::ask::produce::{
    consent_row, further_voice, owner_binding, BindingScope, ClaimScope, ConsentStatement, Pen,
};
use ciris_persist::ask::scoring::{
    CapacityMeasure, CapacityScore, ConsentBasisEntry, EQUIVOCATION_KIND,
};
use ciris_persist::engine::BackendDispatch;
#[cfg(not(feature = "ceg-under-test"))]
use ciris_persist::federation::attestation_query::{AttestationQuery, QueryTier};
use ciris_persist::federation::blobs::BlobStorage;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::head_rule::delegation_row;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::edition2::projection::refuse_edition2_signer;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::federation::edition2::store::{lookup_by_id, ROW_KIND, STATEMENT_KIND};
#[cfg(not(feature = "ceg-under-test"))]
use ciris_persist::federation::hard_case::hard_case_attestation_id;
use ciris_persist::federation::hard_case::{ConsentState, HardCaseEvent, HardCaseFilter};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;

const T0: u64 = 1_790_000_000_000;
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
    let rec: Draft = key_record_draft(
        &key,
        identity,
        T0 - 1_000,
        (identity != ["user"]).then_some(T0 + 30 * 86_400_000),
        None,
    )
    .expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Party {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

/// The scoring node (on `store`) and one helper key (in memory).
async fn scorer_and(seed: u8, helper_identity: &[&str]) -> (Party, Party) {
    let node = party(seed, "sqlite::memory:", &["node"]).await;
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

/// The rules by which an operator denies a transport identity: all five calls work on them.
#[tokio::test(flavor = "multi_thread")]
async fn the_rules_of_a_blackhole() {
    let (node, _) = scorer_and(0x41, &["agent"]).await;
    let e = &node.engine;
    let now = chrono::Utc::now();
    let later = now + chrono::Duration::hours(1);
    let (a, b, c) = ([1_u8; 16], [2_u8; 16], [3_u8; 16]);
    assert!(e.blackhole_list().await.unwrap().is_empty());
    for id in [&a, &b, &c] {
        let until = (id != &c).then_some(now);
        e.blackhole_upsert(id, until, Some("noise")).await.unwrap();
    }
    e.blackhole_record_hit(&a).await.unwrap();
    e.blackhole_record_hit(&a).await.unwrap();
    let rule = async |id: &[u8; 16]| {
        let all = e.blackhole_list().await.unwrap();
        all.into_iter().find(|r| r.identity_hash == id)
    };
    let first = rule(&a).await.expect("there");
    assert_eq!((first.hits, first.until), (2, Some(now)));
    assert_eq!(first.reason.as_deref(), Some("noise"));

    // said again it takes the new words and keeps its count and its beginning
    e.blackhole_upsert(&a, Some(later), None).await.unwrap();
    let again = rule(&a).await.expect("there");
    assert_eq!(
        (again.hits, again.until, &again.reason),
        (2, Some(later), &None)
    );
    assert_eq!(again.added_at, first.added_at);
    assert_ne!(again.persist_row_hash, first.persist_row_hash);
    // the hash is that of the words: the first words give the first hash
    e.blackhole_upsert(&a, first.until, Some("noise"))
        .await
        .unwrap();
    assert_eq!(rule(&a).await, Some(first));
    e.blackhole_upsert(&a, Some(later), None).await.unwrap();

    // what is over goes, and what ends at this instant or never stays
    assert_eq!(e.blackhole_prune_expired(now).await.unwrap(), 0);
    let soon = now + chrono::Duration::seconds(1);
    assert_eq!(e.blackhole_prune_expired(soon).await.unwrap(), 1);
    assert!(rule(&b).await.is_none() && rule(&c).await.is_some());
    e.blackhole_remove(&a).await.unwrap();
    // no rule is no error
    e.blackhole_remove(&a).await.unwrap();
    e.blackhole_record_hit(&a).await.unwrap();
    assert_eq!(e.blackhole_list().await.unwrap().len(), 1);
    e.blackhole_upsert(&[1; 15], None, None).await.unwrap_err();
}

/// Two scores of one key about one thing at one instant are kept as a hard case, once.
#[tokio::test(flavor = "multi_thread")]
async fn a_contradiction_is_recorded_once() {
    let (node, agent) = scorer_and(0x61, &["agent"]).await;
    let e = &node.engine;
    let g = grants(&node, &agent).await;
    assert!(e.record_equivocations().await.unwrap().found.is_empty());
    for s in [0.25, 0.75] {
        let score = score(&agent.pen.iss, "capacity:sustained_coherence:v1", s, T0, &g);
        e.state_capacity_score(&score).await.unwrap();
    }
    for _ in 0..2 {
        assert_eq!(e.record_equivocations().await.unwrap().found.len(), 1);
    }
    let of_kind = HardCaseFilter {
        kind: Some(EQUIVOCATION_KIND.to_owned()),
        ..Default::default()
    };
    let kept = e
        .federation_directory()
        .list_hard_case_events(of_kind)
        .await;
    let kept = kept.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].emitter_key_id, node.pen.iss);

    #[cfg(not(feature = "ceg-under-test"))]
    the_rows_of_a_hard_case(&node, &kept[0].event_id).await;
}

/// What SQLite's general reads of rows can give: the row of a hard case. The new store does not have them.
#[cfg(not(feature = "ceg-under-test"))]
async fn the_rows_of_a_hard_case(node: &Party, event: &str) {
    let dir = node.engine.federation_directory();
    let by_node = || AttestationQuery::by(&node.pen.iss, std::num::NonZeroU32::MIN);
    let shared = dir.execute_attestation_query(&by_node()).await.unwrap();
    assert!(shared.rows.is_empty(), "it is kept for this node alone");
    let local = by_node().tier(QueryTier::Local);
    let local = dir.execute_attestation_query(&local).await.unwrap().rows;
    let [row] = &local[..] else {
        panic!("{local:?}")
    };
    assert_eq!(row.attestation_id, hard_case_attestation_id(event));
    let again = dir.get_attestation(&row.attestation_id).await.unwrap();
    assert_eq!(again.as_ref(), Some(row));
    let naming = dir.list_attestations_referencing(&row.attestation_id).await;
    assert!(naming.unwrap().is_empty());
}

/// The node has another key now, and sees the same: the event is told once, as its new key's.
#[tokio::test(flavor = "multi_thread")]
async fn a_hard_case_seen_again_under_another_key() {
    let (node, agent) = scorer_and(0x62, &["agent"]).await;
    let dir = node.engine.federation_directory();
    let event = HardCaseEvent {
        event_id: "seen".into(),
        kind: EQUIVOCATION_KIND.into(),
        target_key_id: None,
        subject_key_id: None,
        detail: serde_json::json!({"n": 1}),
        emitted_at: chrono::Utc::now(),
        emitter_key_id: String::new(),
    };
    for key in [&node.pen.iss, &agent.pen.iss, &agent.pen.iss] {
        match node.engine.backend() {
            BackendDispatch::Sqlite(b) => b.set_node_key_id(key),
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => b.set_node_key_id(key),
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.set_node_key_id(key),
        }
        dir.record_hard_case(event.clone()).await.unwrap();
        let there = dir.list_hard_case_events(HardCaseFilter::default()).await;
        let there = there.unwrap();
        assert_eq!(there.len(), 1);
        assert_eq!(&there[0].emitter_key_id, key);
        assert_eq!(there[0].detail, event.detail);
    }
}

/// A node that holds its owner's binding, a `delegates_to` row, by the door for what a peer sends.
async fn bound() -> (Party, RowId) {
    let (node, _) = scorer_and(0x51, &["agent"]).await;
    let owner = party(0x71, "sqlite::memory:", &["user"]).await;
    let e = &node.engine;
    e.put_edition2_statement(&owner.record, None).await.unwrap();
    let scopes = ["infra:serve".to_owned()];
    let d = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &scopes,
        &BindingScope::Federation,
        T0,
    );
    let by_owner = owner.engine.sign_draft(&d.unwrap()).await.unwrap();
    let by_node = further_voice(&by_owner, &node.pen).unwrap();
    let by_node = e.sign_draft(&by_node).await.unwrap();
    let row = RowId::of_statement(&by_owner).unwrap();
    for st in [&by_owner, &by_node] {
        e.apply_replicated_statement(st, &row.0).await.unwrap();
    }
    let voices = e
        .federation_directory()
        .edition2_voices(&row)
        .await
        .unwrap();
    assert_eq!(voices.len(), 2, "it is held, with both voices");
    (node, row)
}

/// **The delegations to a key are not found, though one is held**: the door reads a table of the time before v62, which no
/// statement is written to any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_delegation_is_not_found() {
    let (node, _) = bound().await;
    let found = node.engine.delegations_to(&node.pen.iss).await.unwrap();
    assert!(found.is_empty(), "{found:?}");
    let dir = node.engine.federation_directory();
    let row = delegation_row(dir.as_ref(), &node.pen.iss).await.unwrap();
    assert_eq!(row, None);
}

/// **The point read by an id serves nothing to anybody**: what stands behind it withholds every statement, so no answer of
/// `get_attestation` can be seen there. The key record of the node itself is held, and is not served.
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(feature = "ceg-under-test", ignore = "not yet: get_attestation")]
async fn nothing_is_served_by_its_id() {
    let (node, row) = bound().await;
    let dir = node.engine.federation_directory();
    assert_eq!(dir.get_attestation(&row.hex()).await.unwrap(), None);
    let own = RowId::of_statement(&node.record).unwrap();
    for row in [row, own] {
        let voice = dir.edition2_voices(&row).await.unwrap().remove(0);
        let id = hex::encode(statement_id_of(&voice).unwrap());
        for (kind, id) in [(ROW_KIND, row.hex()), (STATEMENT_KIND, id)] {
            let served = lookup_by_id(dir.as_ref(), kind, &id).await.unwrap();
            assert_eq!(served, Some(None), "{kind}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_is_withdrawn_from_the_canonical_role() {
    let (node, _) = scorer_and(0x43, &["agent"]).await;
    assert!(node
        .engine
        .list_canonical_withdrawals()
        .await
        .unwrap()
        .is_empty());
}

/// The number is taken. Nothing in Persist reads it.
#[tokio::test(flavor = "multi_thread")]
async fn how_many_past_epochs_to_keep_is_taken() {
    let (node, _) = scorer_and(0x44, &["agent"]).await;
    for keep in [Some(3), None] {
        let set = node
            .engine
            .community_dek_set_retain_past_epochs("a room", keep);
        set.await.unwrap();
        // the store has it, for whoever would ask
        let (room, me) = ("a room", node.pen.iss.as_str());
        let kept = match node.engine.backend() {
            BackendDispatch::Sqlite(b) => b.community_dek_retain_past_epochs(room, me).await,
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => b.community_dek_retain_past_epochs(room, me).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.community_dek_retain_past_epochs(room, me).await,
        };
        assert_eq!(kept.unwrap(), keep);
    }
}

/// Only a host that calls the function itself comes here. A held key is one of edition 2, any other is not.
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(feature = "ceg-under-test", ignore = "not yet: key_edition")]
async fn a_held_key_is_of_edition_two() {
    let (node, _) = scorer_and(0x45, &["agent"]).await;
    let dir = node.engine.federation_directory();
    let no = refuse_edition2_signer(dir.as_ref(), "a plane", &[&node.pen.iss]).await;
    let no = no.expect_err("refused").to_string();
    assert!(no.contains("edition-2 key"), "{no}");
    let nobody = ciris_verify_core::edition2::identity_ref(&[9; 32]);
    let other = refuse_edition2_signer(dir.as_ref(), "a plane", &[&nobody]).await;
    other.expect("not held");
}
