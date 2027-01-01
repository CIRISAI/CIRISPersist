//! The power goes while a trace comes in, while a halt is taken in, and while a steward's purge is carried out and closed (CIRISPersist#1389,
//! `design/ceg-store/step2/CUTS.md`). As `ceg_door_cuts.rs`, in a file of its own: the purge moves the clock.
#![cfg(all(feature = "ceg-under-test", feature = "scrub", feature = "test-anchor"))]

#[path = "common/door_cuts.rs"]
mod door_cuts;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ceg_store::sim::SimFiles;
use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::ingest::seal_trace_row;
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::scrub::NullScrubber;
use ciris_persist::signing::LocalSigner;
use ciris_persist::store::Backend as _;
use ciris_persist::Engine;
use door_cuts::*;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn ms(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(t).unwrap()
}

fn trace_of(trace_id: &str, at: i64, kinds: &[Option<&str>]) -> serde_json::Value {
    let stamp = |t: i64| ms(t).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let components = kinds
        .iter()
        .enumerate()
        .map(|(i, kind)| {
            let mut data = serde_json::Map::new();
            data.insert("attempt_index".into(), i.into());
            data.insert("action_executed".into(), "speak".into());
            data.insert("benefit_exchanged".into(), true.into());
            if let Some(k) = kind {
                data.insert("run_kind".into(), (*k).into());
            }
            data.insert("requester_id".into(), "r".into());
            TraceComponent {
                component_type: ComponentType::Action,
                event_type: ReasoningEventType::ActionResult,
                timestamp: stamp(at).parse().expect("wire instant"),
                data,
                agent_id_hash: None,
            }
        })
        .collect();
    let trace = CompleteTrace {
        trace_id: trace_id.into(),
        thought_id: format!("th-{trace_id}"),
        task_id: Some("task-run-kind".into()),
        agent_id_hash: "run-kind-agent".into(),
        started_at: stamp(at - 2000).parse().expect("wire instant"),
        completed_at: stamp(at).parse().expect("wire instant"),
        trace_level: TraceLevel::Generic,
        trace_schema_version: SchemaVersion::parse("2.7.0").unwrap(),
        components,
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

fn new_disk() -> SimFiles {
    SimFiles::new().deletes_are_safe()
}

/// An agent's own node takes its trace, by the batch door.
#[tokio::test]
async fn a_trace_comes_in() {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x51; 32], "ceg-traces").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x51; 32]),
        "ceg-traces".into(),
        Some(Arc::new(mldsa)),
        Some("ceg-traces".into()),
    ));
    let by = signer.clone();
    let agent: Start = Box::new(move |address| {
        let by = by.clone();
        Box::pin(async move {
            Engine::with_signer_pre_genesis(by, &address)
                .await
                .expect("engine")
        })
    });
    let key = composite_public_key(&signer).await.expect("key");
    let record = key_record_draft(&key, &["agent"], 0, None, None).expect("record");
    let scratch = Engine::with_signer_pre_genesis(signer.clone(), "ceg::memory:")
        .await
        .expect("engine");
    let known = puts(&[&scratch.sign_draft(&record).await.expect("signed")]);
    let trace = trace_of("t-one", 1_500_000, &[Some("production")]);
    let heads = ciris_persist::ask::seats::OwnerHeads::default();
    let sealed = seal_trace_row(&signer, &trace, TraceLevel::Generic, &heads)
        .await
        .expect("sealed");
    let batch = serde_json::json!({
        "events": [{
            "event_type": "complete_trace",
            "trace_level": "generic",
            "statement": BASE64.encode(&sealed.statement),
            "trace_blob": BASE64.encode(&sealed.trace_blob),
        }],
        "batch_timestamp": "1970-01-01T00:25:00+00:00",
        "consent_timestamp": "1970-01-01T00:00:00+00:00",
        "trace_level": "generic",
        "trace_schema_version": "2.7.0",
    })
    .to_string();
    let send: Door = Box::new(move |e| {
        let batch = batch.clone();
        Box::pin(async move {
            let said = e.receive_and_persist(batch.as_bytes(), &NullScrubber).await;
            format!("{:?}", said.map(|s| s.signatures_verified))
        })
    });
    cut("a trace", &new_disk(), &agent, &[&known], &send, &[])
        .await
        .is(
            &[
                "store_planned_blob",
                "put_edition2_statement",
                "note_blob_received",
            ],
            &[
                ("+1 BLOB, +1 BLOB_ROOM, +1 piece", "-1 BLOBS_RECEIVED"),
                (
                    "+1 BLOB, +1 BLOB_ROOM, +1 piece, +1 trace:.form:.version",
                    "-1 BLOBS_RECEIVED",
                ),
            ],
        );
}

/// The clock of the process, so many hours ahead.
fn hours(ahead: i64) {
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::{Arc, OnceLock};
    struct Moved(AtomicI64);
    impl ciris_persist::host::clock::Clock for Moved {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::Utc::now() + chrono::Duration::hours(self.0.load(Ordering::SeqCst))
        }
        fn monotonic(&self) -> std::time::Duration {
            ciris_persist::host::clock::SystemClock.monotonic()
        }
    }
    static CLOCK: OnceLock<Arc<Moved>> = OnceLock::new();
    let clock = CLOCK.get_or_init(|| {
        let clock = Arc::new(Moved(AtomicI64::new(0)));
        ciris_persist::host::clock::install(clock.clone());
        clock
    });
    clock.0.store(ahead, Ordering::SeqCst);
}

fn rooted() -> Start {
    use ciris_persist::federation::edition2::{fixture_genesis, genesis};
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    genesis::add_test_attestation_root(fixture_genesis::mock_attestation_root_der());
    Box::new(|address| {
        Box::pin(async move {
            let key = SigningKey::from_bytes(&[0x63; 32]);
            let signer = Arc::new(LocalSigner::from_parts(key, "a node".into(), None, None));
            Engine::with_signer_test_genesis(signer, &address)
                .await
                .expect("a node")
        })
    })
}

/// The first holder's halt, on a node whose root is the test's own.
#[tokio::test]
async fn a_halt() {
    use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, FAMILY_KEY_ID};
    use ciris_persist::federation::edition2::halt::{
        halt_in_force, put_accord_row, FAMILY_CONSTITUTIONAL,
    };
    use ciris_verify_core::cde::{self, Value};
    let rooted = rooted();
    let t = |s: &str| Value::Text(s.into());
    let (s, at) = (bundle_v2(), chrono::Utc::now().timestamp_millis() as u64);
    let mut m = vec![
        (t("accord_root"), t(FAMILY_KEY_ID)),
        (t("asserted_at"), Value::Uint(at)),
        (t("author"), t(s.holder_identity_ref(0))),
        (t("invocation_id"), t("door-cut")),
        (t("nonce"), Value::Bytes(vec![7; 32])),
        (t("valid_until"), Value::Uint(at + 3_600_000)),
    ];
    m.sort_by_key(|(k, _)| cde::encode(k));
    let (key, iss) = (s.holder_key(0), s.holder_identity_ref(0));
    let m = Value::Map(m);
    let halt = ciris_verify_core::edition2::sign_row_statement(
        &key,
        iss,
        FAMILY_KEY_ID,
        "scores",
        FAMILY_CONSTITUTIONAL,
        &m,
        vec![],
    );
    let halt = halt.expect("signed");
    let row = RowId::of_statement(&halt).expect("a row");
    let door: Door = Box::new(move |e| {
        let halt = halt.clone();
        Box::pin(async move {
            let d = e.federation_directory();
            let said = put_accord_row(d.as_ref(), &halt).await.map(|_| ());
            let stands = halt_in_force(d.as_ref(), FAMILY_KEY_ID, chrono::Utc::now())
                .await
                .expect("asked");
            format!(
                "{said:?}, stands: {}",
                stands.is_some_and(|h| h.halt_row == Some(row))
            )
        })
    });
    cut("a halt", &new_disk(), &rooted, &[], &door, &[])
        .await
        .is(
            &[
                "put_edition2_statement",
                "put_fold_record",
                "set_active_halt",
            ],
            &[],
        );
}

/// The holders of the root purge two blobs that lie in the store. No row names them.
#[tokio::test]
async fn a_stewards_purge() {
    use ciris_persist::ask::produce::{
        further_voice, steward_purge_notice, Pen, PurgePlacement, StewardPurgeNotice,
    };
    use ciris_persist::federation::edition2::fixture_genesis as fixture;
    use sha2::Digest as _;
    let start = rooted();
    let node = start("ceg::memory:".into()).await;
    let bytes = [vec![0xA5u8; 3000], vec![0x5Au8; 3000]];
    let of: Vec<[u8; 32]> = bytes
        .iter()
        .map(|b| sha2::Sha256::digest(b).into())
        .collect();
    let n = 0;
    let dir = node.federation_directory();
    let root = ciris_persist::ask::root::in_force(dir.as_ref(), None, None).await;
    let root = root.unwrap();
    let (bundle, lineage) = (root.bundle.unwrap().0, root.family_key_id.unwrap());
    let pen = |seed| Pen {
        kid: fixture::kid_of(seed),
        iss: fixture::identity_ref_of(seed),
    };
    let sign = |seed, d: &ciris_persist::federation::edition2::emit::Draft| {
        d.assemble(fixture::test_key(seed).sign(&d.sig_structure).unwrap())
    };
    let selection: Vec<String> = of
        .iter()
        .map(ciris_persist::ask::steward::blob_record)
        .collect();
    let notice = steward_purge_notice(
        &pen(1),
        &StewardPurgeNotice {
            lineage: &lineage,
            bundle: &bundle,
            selection: &selection,
            selection_counts: None,
            content_holders: &[],
            jurisdiction: "US",
            good_faith_statement: "in good faith",
            claim_text: "it has to go",
            expires_at_ms: None,
            placement: PurgePlacement::Commons,
            asserted_at_ms: fixture::bundle_v2().asserted_at_ms + 4000 + n,
        },
    )
    .unwrap();
    let first = sign(1, &notice);
    let second = sign(2, &further_voice(&first, &pen(2)).unwrap());
    let notice = RowId::of_statement(&first).unwrap();
    let known = puts(&[&first, &second]);
    let keep: Door = Box::new(move |e| {
        let bytes = bytes.clone();
        Box::pin(async move {
            for b in &bytes {
                let ciris_persist::BackendDispatch::Ceg(ceg) = e.backend() else {
                    panic!("not the CEG store");
                };
                let sha: [u8; 32] = sha2::Sha256::digest(b).into();
                let kept = ceg
                    .store_trace_blob(&sha, b.clone(), "federation", None, "somebody")
                    .await;
                kept.expect("kept");
            }
            String::new()
        })
    });
    let execute: Door = Box::new(move |e| {
        let selection = selection.clone();
        Box::pin(async move {
            let origin = ciris_persist::ask::takedown::origin::LOCAL;
            let done = e.steward_purge_execute(&notice, &selection, origin).await;
            format!("{:?}", done.map(|d| (d.tombstoned, d.records)))
        })
    });
    let close: Door = Box::new(move |e| {
        Box::pin(async move {
            format!(
                "{:?}",
                e.purge_finalize(&notice.hex())
                    .await
                    .map(|d| d.blobs_evicted)
            )
        })
    });
    hours(0);
    cut(
        "a steward's purge",
        &new_disk(),
        &start,
        &[&known, &keep],
        &execute,
        &[],
    )
    .await
    .is(&["purge_put_execution"], &[]);
    let wait: Door = Box::new(|_| {
        Box::pin(async move {
            hours(73);
            String::new()
        })
    });
    let sweep: Door = Box::new(|e| {
        Box::pin(async move { format!("{:?}", e.takedown_sweep().await.map(|_| ())) })
    });
    let found = cut(
        "a steward's purge is closed",
        &new_disk(),
        &start,
        &[&known, &keep, &execute, &wait],
        &close,
        &[("the sweep", &sweep)],
    )
    .await;
    // the first is the record that the host asked and was let
    let writes = [
        "purge_tombstones_of",
        "delete_blob",
        "delete_blob",
        "purge_mark_finalized",
    ];
    found.is(&writes, &[]);
    found.is_ended_once_begun("the sweep");
}
